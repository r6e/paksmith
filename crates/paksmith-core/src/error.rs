//! Error types for paksmith operations.

use std::collections::TryReserveError;
use std::fmt;
use std::io;
use std::path::PathBuf;

// Layering note: this top-level error module imports
// `CompressionMethod` from the pak container, while
// `container::pak::index::compression` imports `IndexParseFault` and
// `PaksmithError` from here. Rust accepts the use-path cycle (use-paths
// aren't compile-cycles), and the `CompressionMethod` type itself is a
// leaf with no further deps. The alternatives — re-export through a
// neutral `crate::types` module, or project to an owned label string
// — were considered and rejected on these grounds:
//
//   - The wire-stable Display arm for `UnsupportedMethod` already
//     renders via `{method:?}` (i.e. the `Debug` derive output of
//     `CompressionMethod`), so Debug-derive coupling exists on the
//     chosen path too — operator log greps see Debug-formatted text
//     regardless of which alternative we picked. The deciding factor
//     for rejecting label projection is that it would ADD a second
//     coupling site at the test layer (assertions matching on
//     `String` labels would also be tied to Debug output), doubling
//     the surface where a CompressionMethod variant rename silently
//     propagates. Keeping the rich type at the match site limits the
//     coupling to the Display layer, where the wire-stability
//     contract is already documented and the substring it produces
//     is the operator-visible truth anyway.
//   - The re-export module would exist only for this one type. It
//     either stays one type forever (low value, friction at every
//     future fault-payload decision) or grows into a kitchen-sink
//     leaf, at which point both `error` and `container` reach into
//     it — the same inversion plus an extra hop.
//
// Re-evaluate this trade-off if any of the following lands:
//   - The `iostore` container parser introduces a parallel
//     compression-method type (then a `crate::types` shim houses two
//     types instead of one and the accretion argument inverts).
//   - A non-container module (e.g., Phase-2 asset parsing) needs to
//     construct `DecompressionFault::UnsupportedMethod` from outside
//     the `container::pak` tree.
//   - The `compression` module grows a non-trivial dep that would
//     transitively pollute consumers of `error::DecompressionFault`.
use crate::container::pak::index::CompressionMethod;
use crate::untrusted::{clamp, clamp_fs_path, clamp_path};

/// Render the optional path on `Decryption`. `Some(p)` → ` for `<p>``;
/// `None` → empty string (so the message reads "decryption failed:
/// invalid or missing AES key" without a stray `for `<...>` `).
fn path_for_display(path: Option<&String>) -> String {
    match path {
        Some(p) => format!(" for `{p}`", p = clamp_path(p)),
        None => String::new(),
    }
}

/// Top-level error type for all paksmith-core operations.
///
/// A message shows at most the first 1,024 characters of a path it names; a
/// variant's path field keeps it whole.
///
/// Marked `#[non_exhaustive]` so adding new variants (Phase 3+
/// format-handler / extraction / profile faults) does not break
/// downstream `match` statements — consumers must include a `_`
/// arm. Every nested sub-fault enum is already `#[non_exhaustive]`;
/// the top-level type lines up with that discipline.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PaksmithError {
    /// AES decryption failed because the key is missing or wrong.
    ///
    /// `path` is `None` for the in-memory entry points
    /// (`PakReader::from_reader`, `PakReader::from_bytes`) where no
    /// filesystem path exists. `Some(...)` for the path-based
    /// `PakReader::open` path and for per-entry decryption failures
    /// during read.
    #[error(
        "decryption failed{}: invalid or missing AES key",
        path_for_display(path.as_ref())
    )]
    Decryption {
        /// Archive or entry path that could not be decrypted; `None`
        /// for in-memory sources.
        path: Option<String>,
    },

    /// The pak file format version is not recognized or not supported.
    #[error("unsupported pak version {version}")]
    UnsupportedVersion {
        /// Raw version number read from the footer.
        version: u32,
    },

    /// Decompression of an entry's data failed.
    ///
    /// `fault` categorizes the failure mode (unsupported method,
    /// decompression bomb, per-block size mismatch, allocation
    /// failure, zlib stream error, size underrun). Issue #112
    /// promoted this from a free-form `reason: String` so tests
    /// can `matches!` on typed variants rather than substring-grep
    /// on the Display string. The Display impl on `DecompressionFault`
    /// preserves the wire-stable operator-facing token shapes from
    /// the prior `reason` form, so log greps + monitoring rules
    /// keep working.
    #[error("decompression failed for `{}` at offset {offset}: {fault}", clamp_path(.path))]
    Decompression {
        /// Path of the entry whose data could not be decompressed.
        path: String,
        /// Byte offset within the archive where decompression failed.
        offset: u64,
        /// Structured category + payload for the decompression fault.
        fault: DecompressionFault,
    },

    /// Asset deserialization failed.
    ///
    /// `fault` categorizes the failure mode (invalid magic, unsupported
    /// version, bounds violations, allocation pressure, EOF). The
    /// [`Display`] impl on [`AssetParseFault`] preserves the wire-stable
    /// operator-facing message shape; per-variant unit tests pin the
    /// exact strings so log greps + monitoring rules survive future
    /// variant additions.
    ///
    /// Promoted from the Phase-1 placeholder `reason: String` shape so
    /// tests can `matches!` on typed variants rather than substring-grep,
    /// matching the precedent set by [`IndexParseFault`] (issue #94),
    /// [`DecompressionFault`] (issue #112), and [`InvalidFooterFault`]
    /// (issue #64).
    ///
    /// [`Display`]: std::fmt::Display
    #[error("asset deserialization failed for `{}`: {fault}", clamp_path(.asset_path))]
    AssetParse {
        /// Structured category + payload for the parse fault.
        fault: AssetParseFault,
        /// Asset path that could not be parsed.
        asset_path: String,
    },

    /// A `.usmap` mappings file could not be deserialized.
    ///
    /// `fault` categorizes the wire-format failure (invalid magic,
    /// unsupported version/compression, truncation, size-cap overflow,
    /// mismatched decompressed size). The
    /// [`Display`] impl on [`MappingsParseFault`] is derived via
    /// `thiserror`; per-variant unit tests pin the exact strings so log
    /// greps + monitoring rules survive future variant additions.
    ///
    /// Phase 2f introduces this surface so the `.usmap` parser
    /// (`crate::asset::mappings::Usmap`, planned) can report
    /// structured wire-format faults that consumers can `matches!` on,
    /// instead of substring-scanning a `reason: String` placeholder.
    ///
    /// [`Display`]: std::fmt::Display
    #[error("usmap deserialization failed: {fault}")]
    MappingsParse {
        /// Structured category + payload for the mappings parse fault.
        fault: MappingsParseFault,
    },

    /// A `.locres` (FTextLocalizationResource) file failed to parse.
    /// The structured fault pinpoints the wire field (#646).
    #[error("locres deserialization failed: {fault}")]
    LocresParse {
        /// Structured category + payload for the locres parse fault.
        fault: LocresParseFault,
    },

    /// The pak footer is malformed or unreadable. The structured
    /// `fault` carries category-specific detail so consumers can
    /// match exhaustively rather than substring-scanning a `String`
    /// reason; the [`Display`] impl on [`InvalidFooterFault`] reproduces
    /// the same operator-visible shape the prior `reason: String`
    /// form had.
    ///
    /// Issue #64 promoted the index-bounds-check sites to typed
    /// [`InvalidFooterFault::IndexRegionOffsetOverflow`] and
    /// [`InvalidFooterFault::IndexRegionPastFileSize`] variants;
    /// the magic / FName-table sites still use
    /// [`InvalidFooterFault::OtherUnpromoted`] until they justify
    /// their own typed variants (likely when the iostore `.utoc`
    /// footer parser lands and creates a second site for each).
    ///
    /// [`Display`]: std::fmt::Display
    #[error("invalid pak footer: {fault}")]
    InvalidFooter {
        /// Structured category + payload for the footer fault.
        fault: InvalidFooterFault,
    },

    /// The pak index is malformed, allocation-bombed, or otherwise
    /// rejects parsing, or a pak reader's read budget
    /// ([`PakReader::with_read_budget`](crate::container::pak::PakReader::with_read_budget))
    /// refuses a read, or a pak's or a loose container's
    /// ([`LooseOptions::with_read_budget`](crate::container::LooseOptions::with_read_budget))
    /// can't reserve its read counts, or
    /// [`MountedSet::winning_paths`](crate::container::MountedSet::winning_paths)
    /// can't reserve its winner lists, virtual paths or served-path set, or
    /// [`open_loose`](crate::container::open_loose) can't reserve its index
    /// (`AllocationContext::LooseIndex`). A loose container's budget
    /// refuses a read as [`PaksmithError::LooseEntry`] with
    /// [`LooseEntryFault::ReadBudget`] instead. The structured
    /// `fault` carries category-specific detail so consumers can match
    /// exhaustively rather than substring-scanning a `String` reason; the
    /// [`Display`] impl on [`IndexParseFault`] reproduces the same
    /// operator-visible shape the prior `reason: String` form had.
    ///
    /// [`Display`]: std::fmt::Display
    #[error("invalid pak index: {fault}")]
    InvalidIndex {
        /// Structured category + payload for the parse failure.
        fault: IndexParseFault,
    },

    /// A requested entry was not found in the archive.
    #[error("entry not found: `{}`", clamp_path(.path))]
    EntryNotFound {
        /// Path that was looked up.
        path: String,
    },

    /// An archive's mount point, or the one a loose container was opened
    /// with, cannot name a virtual root.
    #[error(
        "invalid mount point `{}` in `{}`: {fault}",
        clamp_path(.mount_point),
        clamp_fs_path(.archive)
    )]
    MountPoint {
        /// The archive that names the mount point, or the loose root it
        /// was given for.
        archive: PathBuf,
        /// The mount point as read or given; paksmith's producers clamp
        /// it past 1,024 characters.
        mount_point: String,
        /// What is wrong with it.
        fault: MountPointFault,
    },

    /// A user-supplied argument was invalid.
    ///
    /// `arg` is the compile-time argument name (e.g. `"--filter"`); using
    /// `&'static str` enforces that runtime input never lands in this slot.
    #[error("invalid argument `{arg}`: {reason}")]
    InvalidArgument {
        /// Name of the argument (e.g. `--filter`).
        arg: &'static str,
        /// Human-readable reason describing what's wrong with the argument.
        reason: String,
    },

    /// SHA1 verification of an index or entry's bytes failed: the stored
    /// hash and the recomputed hash disagree.
    ///
    /// `target` identifies what was being verified — see [`HashTarget`]
    /// for the variants ([`HashTarget::Index`], [`HashTarget::Entry`]
    /// carrying the entry path, [`HashTarget::Fdi`], [`HashTarget::Phi`]).
    /// Splitting `target` into a typed enum prevents the previous
    /// (kind="index", path=Some(...)) nonsensical combination at the
    /// type level.
    ///
    /// `expected` and `actual` are hex-encoded SHA1 digests, always 40 hex
    /// characters; they are safe to log because they reveal a fixed-length
    /// hash, not entry contents. For the case where the entry's stored hash
    /// slot is zero but the archive *does* claim integrity (an attacker
    /// stripped the tag, not "no claim recorded"), see [`Self::IntegrityStripped`]
    /// instead — that's a structurally different signal worth a dedicated
    /// variant for monitoring/alerting.
    #[error("SHA1 mismatch: {target} expected={expected} actual={actual}")]
    HashMismatch {
        /// What was being verified.
        target: HashTarget,
        /// Hex-encoded SHA1 expected from the parsed metadata. Always
        /// 40 hex chars.
        expected: String,
        /// Hex-encoded SHA1 of the actual bytes read from disk. Always
        /// 40 hex chars.
        actual: String,
    },

    /// An entry's stored SHA1 slot is zeroed but the archive's index hash
    /// is non-zero — i.e., the archive records an integrity claim of its
    /// own while this one entry's hash slot is empty. That mixed state is
    /// the shape an attacker stripping a single entry's integrity tag
    /// would leave, and it is why this is an error rather than a skip;
    /// but it is an observation about two fields, not a finding of
    /// tampering (see
    /// [`EntryIntegrity::Stripped`](crate::container::EntryIntegrity),
    /// which scopes what the state does and does not establish).
    ///
    /// Distinct from [`Self::HashMismatch`] because there is nothing to
    /// compare digests against — no digest was recorded, rather than a
    /// recorded one disagreeing. Monitoring rules can alert on this
    /// variant separately, since random corruption almost never zeroes
    /// 20 contiguous bytes.
    #[error(
        "integrity tag stripped for {target}: archive index is hashed but \
         this slot was zeroed (possible tampering)"
    )]
    IntegrityStripped {
        /// What was being verified. Constructed for [`HashTarget::Entry`]
        /// (per-entry slot zeroed by `verify_entry`) and for
        /// [`HashTarget::Fdi`] / [`HashTarget::Phi`] (region slot zeroed
        /// by `verify_region`, issue #86). The footer's main-index hash
        /// is the *reference* for the all-or-nothing policy, so
        /// [`HashTarget::Index`] is never the stripped target — there's
        /// no other slot to compare it against.
        target: HashTarget,
    },

    /// Underlying I/O failure.
    #[error(transparent)]
    Io(#[from] io::Error),

    /// Internal contract violation — a defensive error variant for
    /// states that should be unreachable in production but warrant a
    /// typed error (rather than `panic!`) per paksmith's
    /// no-panics-in-core invariant.
    ///
    /// Phase 3a introduced this for the [`crate::export::FormatHandler`]
    /// registry-contract guard: a handler whose
    /// [`crate::export::FormatHandler::supports`] returned `true`
    /// but whose
    /// [`crate::export::FormatHandler::export`] then fails because
    /// the `Asset` variant doesn't match what the handler expects.
    /// This SHOULD be unreachable because the registry filters by
    /// variant discriminant before calling `export` — but the
    /// defensive branch protects against future contract drift,
    /// e.g. a handler that lies about `supports`.
    ///
    /// `context` carries a human-readable description of the
    /// violation (which handler, which asset, what went wrong) for
    /// debugging.
    #[error("internal error: {context}")]
    Internal {
        /// Human-readable description of the contract violation.
        context: String,
    },

    /// A well-formed asset uses a feature paksmith does not yet decode —
    /// a deliberate not-yet-implemented limitation, NOT a bug or malformed
    /// input. Distinct from [`Self::Internal`] (a contract violation that
    /// should be unreachable) so the CLI surfaces it as a clear capability
    /// gap (`unsupported feature: …`) rather than an alarming
    /// `internal error: …`. Introduced for the 3e-VT-a `PngHandler` virtual-
    /// texture branch; reusable by later milestones' not-yet-decoded paths
    /// (e.g. a virtual-texture tile codec, a future asset class).
    ///
    /// `context` names the feature and, where useful, the milestone that
    /// will add support.
    #[error("unsupported feature: {context}")]
    UnsupportedFeature {
        /// Human-readable description of the unsupported feature.
        context: String,
    },

    /// A game-profile / key-store operation failed.
    #[error("profile error: {fault}")]
    Profile {
        /// Structured category + payload.
        fault: ProfileFault,
    },

    /// Finding the archives under a directory failed.
    #[error("cannot discover archives under `{}`: {fault}", clamp_fs_path(.root))]
    Discovery {
        /// The directory searched.
        root: PathBuf,
        /// What went wrong.
        fault: DiscoveryFault,
    },

    /// Listing the loose files under a directory failed.
    #[error("cannot list loose files under `{}`: {fault}", clamp_fs_path(.root))]
    LooseListing {
        /// The directory listed.
        root: PathBuf,
        /// What went wrong.
        fault: DiscoveryFault,
    },

    /// A loose file listed under a directory can't be read as listed.
    /// Never raised for a path the listing doesn't hold, which is
    /// [`Self::EntryNotFound`].
    #[error(
        "loose file `{}` under `{}`: {fault}",
        clamp_path(.path),
        clamp_fs_path(.root)
    )]
    LooseEntry {
        /// The directory the file was listed under.
        root: PathBuf,
        /// The entry's path, as the listing names it.
        path: String,
        /// What went wrong.
        fault: LooseEntryFault,
    },
}

/// Structured category + payload for [`PaksmithError::InvalidFooter`].
///
/// Mirrors [`IndexParseFault`] for footer-level violations: the
/// previous `InvalidFooter { reason: String }` shape was a
/// string-bag that consumers had to substring-scan. Issue #64
/// promoted the index-bounds-check sites to the structured
/// `IndexRegion*` variants so tests can match exhaustively
/// (`matches!(err, ... InvalidFooterFault::IndexRegionPastFileSize { .. })`).
///
/// **Display format** mirrors the prior `reason: String` text shapes
/// so operator-visible messages are stable across the refactor —
/// log greps and dashboards keep working.
///
/// `#[non_exhaustive]` because new categories will be added as the
/// remaining magic / FName-table sites get promoted out
/// of [`Self::OtherUnpromoted`] (likely when iostore's `.utoc`
/// footer parser lands a second site for each).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidFooterFault {
    /// Transitional free-form reason for footer faults that haven't
    /// been promoted to typed variants yet (magic-not-found,
    /// file-too-small, FName-table malformations, etc.). Each
    /// remaining call site is a candidate for promotion when a
    /// second instance of the same shape lands.
    ///
    /// Named `OtherUnpromoted` (rather than `Other`) as a friction
    /// signal: the explicit "Unpromoted" suffix makes contributors
    /// reaching for a fallback at construction sites pause to ask
    /// "should this be its own typed variant?" before defaulting to
    /// the string-bag.
    OtherUnpromoted {
        /// Human-readable reason describing what's wrong with the
        /// footer.
        reason: String,
    },
    /// `index_offset + index_size` overflows u64 — the footer
    /// claims an index region that's unrepresentable as a u64
    /// byte range. Practically only reachable with a malicious
    /// archive (a UE writer never emits this shape).
    IndexRegionOffsetOverflow {
        /// The footer-claimed index_offset.
        offset: u64,
        /// The footer-claimed index_size.
        size: u64,
    },
    /// `index_offset + index_size > file_size` — the footer claims
    /// an index region that extends past the actual end of the
    /// archive. Conceptually the archive-region analog of
    /// [`IndexParseFault::OffsetPastFileSize`] (per-entry
    /// granularity); they're kept as separate variants because the
    /// two have different per-entry vs archive-level invariants and
    /// distinct top-level error categories (`InvalidFooter` vs
    /// `InvalidIndex`).
    ///
    /// Carries the raw `(offset, size, file_size)` rather than a
    /// computed `observed` so an operator can see *which* of the
    /// two footer fields was the lying one — this matches the
    /// pre-#64 string content (`"index extends past EOF: offset=…
    /// size=… file_size=…"`).
    IndexRegionPastFileSize {
        /// The footer-claimed index_offset.
        offset: u64,
        /// The footer-claimed index_size.
        size: u64,
        /// The actual archive file size — the upper bound that
        /// `offset + size` exceeded.
        file_size: u64,
    },
}

impl std::fmt::Display for InvalidFooterFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Wire-stable strings: match the prior `reason: String`
        // shape so log greps / dashboards keep working.
        match self {
            Self::OtherUnpromoted { reason } => f.write_str(reason),
            Self::IndexRegionOffsetOverflow { offset, size } => {
                write!(
                    f,
                    "index_offset + index_size overflows u64 (offset={offset} size={size})"
                )
            }
            Self::IndexRegionPastFileSize {
                offset,
                size,
                file_size,
            } => {
                write!(
                    f,
                    "index extends past EOF: offset={offset} size={size} file_size={file_size}"
                )
            }
        }
    }
}

/// Structured category + payload for [`PaksmithError::Decompression`].
///
/// Issue #112: replaces the prior `Decompression { reason: String }`
/// shape so tests can `matches!` on typed variants instead of
/// substring-grep on the Display string. Tests in
/// `tests/pak_integration.rs` previously used `reason.contains(...)`
/// to discriminate which decompression case fired; they now match on
/// these typed variants.
///
/// **Display format** mirrors the prior `reason: String` text shapes
/// so operator-visible messages are stable across the refactor.
///
/// `#[non_exhaustive]` for the same forward-compat rationale as
/// [`InvalidFooterFault`] / [`IndexParseFault`] — new categories
/// will land as new compression methods or parse paths are added.
///
/// `PartialEq + Eq` to enable `assert_eq!(err, expected)` in tests
/// alongside `matches!`. All payload types are equality-comparable:
/// [`CompressionMethod`] derives PartialEq, primitives are trivial,
/// `TryReserveError` got PartialEq in stdlib 1.66, and
/// [`io::ErrorKind`] is `Copy + Eq` (we store `kind + message`
/// rather than the full `io::Error` because the latter isn't
/// Clone/PartialEq).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecompressionFault {
    /// The entry's compression method isn't supported by paksmith.
    /// A read currently fires it for Oodle, Unknown(_), and
    /// UnknownByName(_); None, Zlib, Gzip, LZ4 and Zstd are wired up. A read
    /// (`read_entry` or `read_entry_to`) rejects these methods in
    /// `PakReader::check_read`, after an encrypted entry's key check,
    /// rather than returning bytes it can't decode. A verify hashes the
    /// compressed blocks of every method paksmith recognises (in a v3-v4
    /// archive, whose block offsets are file-relative, it refuses them
    /// with `UnsupportedVersion`), so it fires this only for a plaintext
    /// entry in Unknown(_) or UnknownByName(_).
    UnsupportedMethod {
        /// The unsupported method's typed value, as parsed from the
        /// entry header (or resolved through the v8+ FName slot).
        method: CompressionMethod,
    },
    /// A compression block decompressed beyond the entry's claimed
    /// `uncompressed_size`. The decoder is bounded to
    /// `uncompressed_size + 1` bytes per block, so this fires the
    /// moment the lie is detectable.
    DecompressionBomb {
        /// 0-based index of the offending block.
        block_index: usize,
        /// Cumulative decompressed bytes after this block — the
        /// value that exceeded the claim.
        actual: u64,
        /// The entry's wire-claimed `uncompressed_size`.
        claimed_uncompressed: u64,
    },
    /// A non-final compression block decompressed to a size other
    /// than the entry's declared `compression_block_size`. Without
    /// this check, a malicious pak could deliver truncated payloads
    /// that still summed to the claimed `uncompressed_size` by
    /// padding the final block.
    NonFinalBlockSizeMismatch {
        /// 0-based index of the offending block.
        block_index: usize,
        /// The entry's declared `compression_block_size`.
        expected: u32,
        /// Actual decompressed length of this block.
        actual: u64,
    },
    /// Cumulative decompressed total fell short of the entry's
    /// claimed `uncompressed_size` after the decompression loop
    /// terminated. The per-block bomb check catches `actual >
    /// claimed`; this catches the `actual < claimed` underrun.
    SizeUnderrun {
        /// Bytes actually written.
        actual: u64,
        /// Bytes the entry claimed.
        expected: u64,
    },
    /// Per-block compressed-bytes buffer reservation failed before
    /// any decompression has started. Fired by the
    /// `try_reserve_exact(block_len_usize)` site in
    /// `read_compressed_block` — the compressed-input read shared by
    /// the zlib, LZ4, Zstd and Gzip paths. Distinct from a generic OOM because the
    /// path is bounded by `MAX_UNCOMPRESSED_ENTRY_BYTES` upstream
    /// — surfacing here means a fallible reservation legitimately
    /// failed at the pre-decode stage.
    CompressedBlockReserveFailed {
        /// 0-based block index for context.
        block_index: usize,
        /// Bytes the reservation requested.
        requested: usize,
        /// Underlying `try_reserve_exact` failure reason.
        source: TryReserveError,
    },
    /// Mid-decompression scratch buffer reservation failed AFTER
    /// some bytes were already committed to the per-block output.
    /// Fired by the `try_reserve(n)` site inside `stream_zlib_to`'s
    /// inner read loop. Distinct from
    /// [`Self::CompressedBlockReserveFailed`] because the
    /// `already_committed` value tells operators triaging an OOM
    /// whether the failure happened at the first chunk (small
    /// allocator pressure) or after gigabytes had accumulated
    /// (genuine large-entry OOM).
    ZlibScratchReserveFailed {
        /// 0-based block index for context.
        block_index: usize,
        /// Bytes the (failing) reservation requested.
        requested: usize,
        /// Bytes already committed to the per-block output buffer
        /// when the reservation failed (i.e. `block_out.len()` at
        /// the moment of failure). Pre-promotion this was rendered
        /// in the message text only; now structurally preserved.
        already_committed: usize,
        /// Underlying `try_reserve` failure reason.
        source: TryReserveError,
    },
    /// The underlying zlib decoder produced an error (corrupt zlib
    /// stream, unexpected EOF mid-block, etc.). [`io::Error`] isn't
    /// `Clone` or `PartialEq`, so the [`io::ErrorKind`] + message
    /// string are preserved rather than the full error. The `kind`
    /// field enables typed matching against e.g. `InvalidData` or
    /// `UnexpectedEof`; the `message` field preserves the upstream
    /// context for Display rendering and operator log greps.
    ZlibStreamError {
        /// 0-based index of the block that failed.
        block_index: usize,
        /// Kind of the underlying [`io::Error`].
        kind: io::ErrorKind,
        /// Display string of the underlying error.
        message: String,
    },
    /// Per-block decompressed-output buffer reservation failed in
    /// `stream_block_codec_to`, BEFORE decoding. LZ4 raw blocks decode into
    /// a buffer pre-sized to the block's decode budget
    /// (`min(remaining, compression_block_size)` for non-final
    /// blocks, the remaining output for the final block — see
    /// `block_codec_budget`),
    /// capped input-proportionally by `block_output_cap` at
    /// `compressed_len × 255` so a crafted claim cannot force a huge
    /// eager allocation. Unlike zlib there is no mid-decode growth
    /// site — this is the LZ4 path's only output-side reservation.
    /// Issue #636.
    Lz4OutputReserveFailed {
        /// 0-based block index for context.
        block_index: usize,
        /// Bytes the reservation requested (the block's capped
        /// expected output; see `block_output_cap`).
        requested: usize,
        /// Underlying `try_reserve_exact` failure reason.
        source: TryReserveError,
    },
    /// The LZ4 raw-block decoder rejected the block (corrupt
    /// compressed bytes, or a block that would expand past its
    /// expected output size — the pre-sized output buffer is a hard
    /// cap, so over-expansion surfaces here rather than as a
    /// [`Self::DecompressionBomb`]). `lz4_flex`'s error type isn't
    /// `Clone`/`PartialEq`; its Display string is preserved.
    /// Issue #636.
    Lz4DecodeError {
        /// 0-based index of the block that failed.
        block_index: usize,
        /// Display string of the underlying `lz4_flex` error.
        message: String,
    },
    /// [`Self::Lz4OutputReserveFailed`] for a block codec without a
    /// codec-named pair (Zstd, Gzip): a reservation for the block's
    /// output failed, before decoding (Zstd) or as it decoded (Gzip).
    BlockOutputReserveFailed {
        /// The codec's lowercase name, such as `"zstd"`.
        codec: &'static str,
        /// 0-based block index for context.
        block_index: usize,
        /// Bytes the reservation requested.
        requested: usize,
        /// Underlying `try_reserve_exact` failure reason.
        source: TryReserveError,
    },
    /// [`Self::Lz4DecodeError`] for a block codec without a codec-named
    /// pair (Zstd, Gzip): the decoder rejected the block, and its error
    /// is kept as its Display string.
    BlockDecodeFailed {
        /// The codec's lowercase name, such as `"zstd"`.
        codec: &'static str,
        /// 0-based index of the block that failed.
        block_index: usize,
        /// Display string of the decoder's error.
        message: String,
    },
    /// The block codec's decoder could not allocate its state before
    /// decoding the block: libzstd returned no decompression context.
    BlockContextUnavailable {
        /// The codec's lowercase name, such as `"zstd"`.
        codec: &'static str,
        /// 0-based index of the block it was to decode.
        block_index: usize,
    },
}

impl fmt::Display for DecompressionFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Wire-stable strings: match the prior `reason: String` text
        // shapes so log greps / dashboard regexes / monitoring
        // alerts continue to match.
        match self {
            Self::UnsupportedMethod { method } => {
                write!(f, "unsupported compression method {method:?}")
            }
            Self::DecompressionBomb {
                block_index,
                actual,
                claimed_uncompressed,
            } => write!(
                f,
                "block {block_index} pushed total to {actual} bytes, exceeding uncompressed_size {claimed_uncompressed}"
            ),
            Self::NonFinalBlockSizeMismatch {
                block_index,
                expected,
                actual,
            } => write!(
                f,
                "non-final block {block_index} decompressed to {actual} bytes, expected {expected}"
            ),
            Self::SizeUnderrun { actual, expected } => {
                write!(f, "decompressed {actual} bytes, expected {expected}")
            }
            // Wire-stable: matches the pre-promotion `format!` text
            // verbatim ("could not reserve N bytes for block I: e").
            Self::CompressedBlockReserveFailed {
                block_index,
                requested,
                source,
            } => write!(
                f,
                "could not reserve {requested} bytes for block {block_index}: {source}"
            ),
            // Wire-stable: matches the pre-promotion text verbatim,
            // including the `block_out.len() = K` segment that
            // operator log greps may key on.
            Self::ZlibScratchReserveFailed {
                block_index,
                requested,
                already_committed,
                source,
            } => write!(
                f,
                "could not reserve {requested} more bytes for zlib block {block_index} \
                 (block_out.len() = {already_committed}): {source}"
            ),
            Self::ZlibStreamError {
                block_index,
                message,
                ..
            } => write!(f, "zlib block {block_index}: {message}"),
            // Mirrors the CompressedBlockReserveFailed text shape with
            // the method named, so operator log greps anchored on
            // "could not reserve" match both paths.
            Self::Lz4OutputReserveFailed {
                block_index,
                requested,
                source,
            } => write!(
                f,
                "could not reserve {requested} output bytes for lz4 block {block_index}: {source}"
            ),
            Self::Lz4DecodeError {
                block_index,
                message,
            } => write!(f, "lz4 block {block_index}: {message}"),
            Self::BlockOutputReserveFailed {
                codec,
                block_index,
                requested,
                source,
            } => write!(
                f,
                "could not reserve {requested} output bytes for {codec} block {block_index}: {source}"
            ),
            Self::BlockDecodeFailed {
                codec,
                block_index,
                message,
            } => write!(f, "{codec} block {block_index}: {message}"),
            Self::BlockContextUnavailable { codec, block_index } => write!(
                f,
                "{codec} could not create a decompression context for block {block_index}"
            ),
        }
    }
}

/// Structured category + payload for [`PaksmithError::InvalidIndex`].
///
/// Each variant captures the operation that detected the fault plus
/// enough machine-readable context to identify it without parsing a
/// human-readable string. Tests can match exhaustively
/// (`assert!(matches!(err, PaksmithError::InvalidIndex { fault:
/// IndexParseFault::BoundsExceeded { field: WireField::FdiFileCount, .. } }))`)
/// rather than substring-scanning a `String` reason.
///
/// **Display format** mirrors the prior `reason: String` text shapes
/// so operator-visible messages are stable across the refactor — with
/// one documented exception: [`Self::AllocationFailed`] gained a
/// `unit: BoundsUnit` field in #133 (so operators can disambiguate
/// "65535 bytes" from "65535 items"), and the rendered text now reads
/// `"could not reserve N {unit} for {context}: {source}"` rather than
/// the pre-#133 `"could not reserve N {context}: {source}"`. Operator
/// log greps anchored on the *full* pre-#133 shape need a one-time
/// update; greps anchored on substrings like
/// `"could not reserve \d+ bytes"` or `"compression blocks"` keep
/// matching.
///
/// `#[non_exhaustive]` because new categories will be added as new
/// parse paths land (e.g., Phase 2 UAsset parsing); downstream
/// `match` statements survive without source breakage.
///
/// `PartialEq + Eq` (issue #94): all payload types are
/// equality-comparable as of stdlib 1.66 (`TryReserveError` got
/// `PartialEq` in that release, which had been the only blocker).
/// Enables `assert_eq!(err, expected)` in tests, complementing the
/// existing `matches!` patterns. Mirrors `InvalidFooterFault`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IndexParseFault {
    /// A header-claimed count or size, a running total of them, or a
    /// budgeted pak reader's reads of one entry, exceeds a structural cap.
    /// E.g. `block_count > MAX_BLOCKS_PER_ENTRY`,
    /// `file_count > fdi_size / 9`,
    /// `entry_count > index_size / entry_min_record_bytes(version)`,
    /// `encoded_entries_size > index_size`,
    /// `fdi_size > MAX_FDI_BYTES`, the FDI walk's running totals of
    /// encoded blocks `> encoded_entries_size / 4` and of full-path bytes
    /// `> 16 * fdi_size`, a
    /// [`PayloadLedger`](crate::container::PayloadLedger)'s charged total
    /// plus the in-file part of the extent it refuses `>` the archive's
    /// size, or a budgeted pak reader's reads of one entry `> 2`.
    ///
    /// Construction invariant (caller-enforced): `value > limit`.
    BoundsExceeded {
        /// Wire-format field name. Closed set per [`WireField`] (#134).
        field: WireField,
        /// The header-claimed value, or the running total.
        value: u64,
        /// The cap it exceeds.
        limit: u64,
        /// Unit of `value`/`limit`. Lets monitoring/dashboards group
        /// alerts by units rather than parsing the `field` string.
        ///
        /// Unlike [`AllocationFailed`](Self::AllocationFailed) (where
        /// [`AllocationContext::unit`] derives the unit from the
        /// variant), `WireField` spans non-metric fields
        /// (`Sha1`, `IsEncrypted`, `CompressionMethod`) whose
        /// `BoundsExceeded` instances don't carry a meaningful
        /// bytes-vs-items distinction, so the unit stays an explicit
        /// field at the call site.
        unit: BoundsUnit,
        /// Path of the entry the bound applies to, when the field is
        /// per-entry (e.g. [`WireField::UncompressedSize`]), or of the
        /// path whose claim took an archive-level running total past
        /// its bound ([`WireField::V10EncodedBlockTotal`],
        /// [`WireField::PayloadExtentTotal`], and
        /// [`WireField::FdiFullPathTotal`] when that path's bytes can be
        /// reserved). `None` for other archive-level bounds (e.g.
        /// [`WireField::FdiSize`]).
        path: Option<String>,
    },
    /// A `try_reserve` / `try_reserve_exact` call returned `Err`.
    /// Surfaced rather than letting the allocator abort the process.
    AllocationFailed {
        /// What was being reserved. Closed set per
        /// [`AllocationContext`] (#134). The unit (bytes vs items)
        /// is derived from the context's variant via
        /// [`AllocationContext::unit`].
        context: AllocationContext,
        /// Number of `context.unit()`s we tried to reserve.
        requested: usize,
        /// Underlying allocator error, carrying OS-level detail.
        source: TryReserveError,
        /// Path of the entry whose payload allocation failed, when
        /// the reservation was per-entry. `None` for index-level
        /// reservations.
        path: Option<String>,
    },
    /// A header-claimed `u64` size doesn't fit in `usize` on the
    /// current platform. Practically a 32-bit-target concern.
    U64ExceedsPlatformUsize {
        /// Wire-format field name. Closed set per [`WireField`] (#134).
        field: WireField,
        /// The u64 value that didn't fit.
        value: u64,
        /// Path of the entry the field applies to, when per-entry
        /// (e.g. [`WireField::UncompressedSize`]). `None` for
        /// archive-level (e.g. [`WireField::IndexSize`]).
        path: Option<String>,
    },
    /// Two views of the same entry's metadata (in-data record vs.
    /// index header) disagreed on a specific field. This is the
    /// canonical tampering signal — UE writers don't emit
    /// inconsistent records on the happy path.
    FieldMismatch {
        /// Path of the entry whose records disagreed.
        path: String,
        /// Wire-format field name. Closed set per [`WireField`] (#134).
        field: WireField,
        /// Display of the index-header value.
        index_value: String,
        /// Display of the in-data-record value.
        payload_value: String,
    },
    /// An FString length-prefix or contents was malformed.
    FStringMalformed {
        /// Sub-category of the malformation.
        kind: FStringFault,
    },
    /// Encoded-entry / FDI sub-fault wrapper. Groups all v10+
    /// encoded-path faults under a single top-level variant. See
    /// [`EncodedFault`] for the full sub-category set and the
    /// motivation; this variant is the wrapper that carries them.
    Encoded {
        /// Sub-category of the encoded-path fault.
        kind: EncodedFault,
    },
    /// A v10+ archive's main index header declared no full directory
    /// index. Required for paksmith's filename-recovery path.
    MissingFullDirectoryIndex,
    /// A `u64` offset or running-total computation overflowed. Surfaced
    /// rather than wrapping silently.
    U64ArithmeticOverflow {
        /// Path of the entry whose computation overflowed. `None` for
        /// sites parsed before the path is resolved (e.g., the
        /// encoded-entries blob walk in `PakEntryHeader::read_encoded`,
        /// where paths are reconstructed later via the FDI). Matches
        /// the `Option<String>` shape used by `BoundsExceeded` and
        /// `U64ExceedsPlatformUsize` for the same reason.
        path: Option<String>,
        /// Which site produced the overflow. See [`OverflowSite`] for the
        /// closed set.
        operation: OverflowSite,
    },
    /// An entry read produced fewer bytes than the entry claimed.
    ShortEntryRead {
        /// Path of the entry whose read came up short.
        path: String,
        /// Bytes actually written.
        written: u64,
        /// Bytes the entry claimed.
        expected: u64,
    },
    /// A compression block had `start > end`.
    CompressionBlockInvalid {
        /// The bad start offset.
        start: u64,
        /// The (smaller) end offset.
        end: u64,
    },
    /// A `verify_*_region` call returned `SkippedEncrypted` despite
    /// the open-time check that rejects encrypted indices. The three
    /// call sites (main / fdi / phi) all carry distinct semantic
    /// meaning the operator can act on.
    ///
    /// Discriminated by [`IndexRegionKind`] so monitoring/dashboards
    /// can group on the typed `region` value rather than substring-
    /// grepping the wire-stable Display string.
    UnexpectedSkippedEncrypted {
        /// Which region's `verify_*` returned `SkippedEncrypted`
        /// unexpectedly.
        region: IndexRegionKind,
    },
    /// A read's early-reject of unsupported compression methods
    /// (`PakReader::check_read`, before the read's I/O) was bypassed, and
    /// `stream_entry_to`'s dispatch fell through to a method arm with no
    /// streaming implementation.
    StreamEntryToDispatchedUnsupportedCompression {
        /// The [`CompressionMethod`] that reached the unsupported
        /// arm. Carries the full typed value so operators see whether
        /// the dispatch hit `Oodle` /
        /// `Unknown(...)` / `UnknownByName(...)` without needing to
        /// re-derive the variant from log context. (`Lz4`, `Zstd` and
        /// `Gzip` no longer route here: they decode as blocks, #636 and
        /// #1082.)
        method: CompressionMethod,
    },
    /// An encoded entry declared a compression method but
    /// `block_count == 0` — structurally nonsensical (no blocks back
    /// the `compressed_size` claim). UE writers never emit this
    /// shape; rejected at parse time so an attacker can't slip a
    /// fabricated `compressed_size` past consumers reading it
    /// without extracting.
    EncodedEntryZeroBlocks,
    /// An entry's offset (or computed payload end) is past the
    /// archive's file size. Offending values + their upper bound
    /// are carried by the per-variant payload of
    /// [`OffsetPastFileSizeKind`] — same struct-variant pattern as
    /// [`Self::BlockBoundsViolation`] (issue #216).
    OffsetPastFileSize {
        /// Path of the entry whose offset check failed.
        path: String,
        /// Which computation surfaced the violation, with the
        /// offending value + bound carried as struct-variant fields.
        kind: OffsetPastFileSizeKind,
    },
    /// A compression block's start/end disagreed with the entry's
    /// payload region or the file. Offending values + their
    /// directional bound are carried by the per-variant payload of
    /// [`BlockBoundsKind`].
    BlockBoundsViolation {
        /// Path of the entry whose block check failed.
        path: String,
        /// 0-based index of the offending block within the entry.
        block_index: usize,
        /// Sub-category of the violation with directional payload.
        kind: BlockBoundsKind,
    },
    /// A v10+ index sub-region (FDI or PHI) declared by the
    /// main-index header would seek/read past the archive's
    /// `file_size`. Distinct from
    /// [`InvalidFooterFault::IndexRegionPastFileSize`] (which only
    /// covers the main-index region declared in the footer) — the
    /// FDI/PHI regions live at independent offsets controlled by
    /// the wire, and were previously surfacing as bare
    /// `PaksmithError::Io(UnexpectedEof)` at read time. Issue #127.
    ///
    /// Cap fires BEFORE the `MAX_FDI_BYTES`/`MAX_INDEX_BYTES`
    /// allocation, defusing the amplification where a malicious
    /// archive could force a cap-sized `Vec::resize` per
    /// `PakReader::open` call.
    RegionPastFileSize {
        /// Which sub-region's offset/size violated the file bound.
        /// In practice only `Fdi` / `Phi` — the main-index region's
        /// bounds are footer-validated separately via
        /// [`InvalidFooterFault::IndexRegionPastFileSize`]. The
        /// shared `IndexRegionKind` is structurally able to carry
        /// `Main` but no production site constructs that combination.
        region: IndexRegionKind,
        /// Which check fired — the offset alone or the offset+size end.
        kind: RegionPastFileSizeKind,
        /// The wire-declared region offset.
        offset: u64,
        /// The wire-declared region size.
        size: u64,
        /// The archive's actual file size — the upper bound.
        file_size: u64,
    },
    /// V10+ Path-Hash Index (PHI) disagrees with the Full Directory
    /// Index (FDI). The FDI provides the path → encoded_offset
    /// mapping authoritatively; the PHI is the hash-keyed
    /// O(1)-lookup mirror. UE writers populate them from the same
    /// source map, so any disagreement is a corruption signal — or
    /// a tampering signal in the threat model where an attacker has
    /// rewritten the PHI's stored SHA-1 (which we already verify
    /// against the main-index header per #86) to redirect a known
    /// hash to a different offset. Issue #131.
    ///
    /// The four sub-kinds discriminate via [`PhiFdiInconsistencyKind`]:
    /// missing, offset-mismatch, extra, and duplicate. Sentinel `0`
    /// values for fields that don't apply to a given kind — see the
    /// per-field docs and the kind enum's variant docs for which
    /// fields are load-bearing per kind.
    PhiFdiInconsistency {
        /// FDI-derived virtual path. Empty for [`PhiFdiInconsistencyKind::ExtraPhiEntries`]
        /// and [`PhiFdiInconsistencyKind::DuplicateHash`] (those
        /// kinds detect PHI-side anomalies that don't map back to
        /// any FDI path).
        path: String,
        /// Which class of inconsistency fired.
        kind: PhiFdiInconsistencyKind,
        /// FNV-64 of the path with the wire-stored `path_hash_seed`
        /// for [`PhiFdiInconsistencyKind::MissingPhiEntry`] /
        /// [`PhiFdiInconsistencyKind::OffsetMismatch`]; the offending
        /// PHI hash for [`PhiFdiInconsistencyKind::ExtraPhiEntries`]
        /// / [`PhiFdiInconsistencyKind::DuplicateHash`].
        expected_hash: u64,
        /// FDI's claimed `encoded_offset` for the path. `0` for kinds
        /// where no FDI counterpart exists
        /// ([`PhiFdiInconsistencyKind::ExtraPhiEntries`],
        /// [`PhiFdiInconsistencyKind::DuplicateHash`]).
        fdi_offset: i32,
        /// PHI's stored `encoded_offset`. `0` for
        /// [`PhiFdiInconsistencyKind::MissingPhiEntry`] (no unclaimed
        /// PHI entry to read an offset from); the PHI's value for
        /// [`PhiFdiInconsistencyKind::OffsetMismatch`] /
        /// [`PhiFdiInconsistencyKind::ExtraPhiEntries`]; the second
        /// occurrence's offset for
        /// [`PhiFdiInconsistencyKind::DuplicateHash`].
        phi_offset: i32,
    },
}

/// Sub-category of [`IndexParseFault::Encoded`].
///
/// Groups the v10+ encoded-path / FDI-walk faults that previously
/// lived as distinct top-level `IndexParseFault` variants. Issue #60
/// nesting reduced the top-level variant count and made the encoded
/// vs. inline distinction structural — when a code path is logically
/// "v10+ encoded sub-fault," it constructs `IndexParseFault::Encoded
/// { kind: EncodedFault::... }`, mirroring how
/// [`IndexParseFault::FStringMalformed`] nests [`FStringFault`].
///
/// Display strings are wire-stable (operators / log greps / dashboard
/// regexes match against these), so renaming variants here is fine
/// but rewording the Display arm is a breaking change.
///
/// `PartialEq + Eq` (issue #94): same rationale as
/// [`IndexParseFault`] — all payload types are equality-comparable;
/// `assert_eq!` in tests complements `matches!`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodedFault {
    /// A v10+ encoded-entry's offset into the encoded-entries blob is
    /// out of bounds. Was `IndexParseFault::EncodedOffsetOob`.
    OffsetOob {
        /// Path of the entry whose encoded_offset was out of bounds.
        /// Populated inline at the FDI-walk construction site (where
        /// `full_path` is in scope), so unlike
        /// [`Self::CompressedSizeMismatch`] this variant doesn't need
        /// `Option`-typed enrichment via `with_index_path`.
        path: String,
        /// The offset the FDI claimed.
        offset: usize,
        /// The actual size of the encoded-entries blob.
        blob_size: usize,
    },
    /// A v10+ FDI's negative encoded_offset (1-based index into the
    /// non-encoded-entries fallback) is out of range. `i32::MIN` is not:
    /// the walk skips its file.
    NonEncodedIndexOob {
        /// Path of the entry whose negative offset was out of range.
        /// Populated inline at the FDI-walk site.
        path: String,
        /// The 0-based index derived from the negative offset.
        index: usize,
        /// The actual count of non-encoded entries.
        count: usize,
    },
    /// A v10+ `encoded_offset` doesn't fit in `usize` on this
    /// platform (negative values that overflow on conversion).
    /// Distinct from `IndexParseFault::U64ExceedsPlatformUsize`
    /// because the source value is `i32`, not `u64`. Was
    /// `IndexParseFault::EncodedOffsetUsizeOverflow`.
    OffsetUsizeOverflow {
        /// Path of the entry whose offset didn't fit. Populated
        /// inline at the FDI-walk site.
        path: String,
        /// The signed `i32` offset that didn't fit.
        offset: i32,
    },
    /// A v10+ multi-block encoded entry's wire `compressed_size`
    /// disagrees with the sum of its per-block compressed sizes.
    /// `compressed_size` is read off the wire as a (potentially
    /// u64-wide) varint and is otherwise structurally orphaned —
    /// the cursor walk uses per-block u32 sizes for boundaries, not
    /// `compressed_size`. Without this cross-check, a malicious
    /// archive could claim e.g. `compressed_size = u64::MAX - 1`
    /// while the per-block sizes sum to a few KiB, and the lie
    /// would propagate to `PakEntryHeader::compressed_size()` and
    /// any downstream consumer (the CLI `list` command, future
    /// JSON/GUI surfaces) that reports it as the entry's payload
    /// size. Fired by `PakEntryHeader::read_encoded`'s multi-block
    /// path; the single-block path is structurally exempt because
    /// it derives the block from `compressed_size` itself. Was
    /// `IndexParseFault::EncodedCompressedSizeMismatch`.
    CompressedSizeMismatch {
        /// The `compressed_size` claimed on the wire.
        claimed: u64,
        /// The sum of per-block (unaligned) compressed sizes the
        /// parser actually walked. For encrypted entries this is
        /// the unaligned total — block cursors advance by the
        /// AES-aligned size on disk, but the wire `compressed_size`
        /// is the logical (unaligned) payload size.
        computed: u64,
        /// Path of the entry whose claim mismatched. `None` at
        /// `read_encoded`'s parse site (paths come from the FDI
        /// walk later); enriched by `with_index_path`
        /// at the FDI-walk caller.
        path: Option<String>,
    },
    /// The full-directory-index walk produced more entries than the
    /// main-index `file_count` claimed; the files it skips at
    /// `encoded_offset` `i32::MIN` produce none. Caught by the per-push
    /// budget guard added in PR #29. Was
    /// `IndexParseFault::FdiFileCountOverflow`; renamed to
    /// `Exceeded` during the #60 nesting to align with
    /// `BoundsExceeded` vocabulary (the original "Overflow"
    /// suffix collided with arithmetic-overflow concepts).
    ///
    /// No `actual` field: the per-push guard fires the moment the
    /// (N+1)th entry would be pushed past `file_count`, so the
    /// actual count is always `file_count + 1` by construction —
    /// carrying it would add no information. Contrast with the
    /// post-walk reconciliation in [`Self::FdiFileCountShort`],
    /// where the discrepancy can be any positive amount and the
    /// `actual` field is meaningful.
    FdiFileCountExceeded {
        /// The main-index claimed file count that the FDI overflowed.
        /// Field name `claimed` (not `file_count`) disambiguates from
        /// [`Self::FdiFileCountShort::claimed`] — both variants carry
        /// the wire-claimed value, and a stale `matches!(.., { file_count:
        /// 42, .. })` clause would silently match both variants without
        /// the rename.
        claimed: u32,
    },
    /// The full-directory-index walk produced FEWER entries than the
    /// main-index `file_count` claimed, even counting the files it
    /// skips at `encoded_offset` `i32::MIN`. Symmetric counterpart to
    /// [`Self::FdiFileCountExceeded`] for truncated FDIs (writer
    /// crash, bit-flip in a `dir_count`, hand-crafted truncated
    /// archive). Without this check, downstream consumers see a
    /// smaller archive than the original. Added in issue #87.
    ///
    /// Named `Short` (not `Underflow`) deliberately: the
    /// `Exceeded`/`Overflow` rename in #76 was specifically to
    /// escape arithmetic-overflow vocabulary (`U64ArithmeticOverflow`,
    /// `OverflowSite`); reintroducing `Underflow` here would put
    /// that mistake back into the enum. `Short` is a comparison
    /// verb like `Exceeded` and pairs naturally with it.
    FdiFileCountShort {
        /// The main-index claimed file count. See
        /// [`Self::FdiFileCountExceeded::claimed`] for the naming
        /// rationale.
        claimed: u32,
        /// The entries the FDI walk produced, skipped files not
        /// included. Always strictly less than `claimed` (the per-push
        /// guard catches a walk producing more as
        /// [`Self::FdiFileCountExceeded`]). `u64` so a future
        /// `entries.len() > u32::MAX` can't truncate to match
        /// `claimed` (#136).
        actual: u64,
    },
}

impl PaksmithError {
    /// Fill in the virtual entry path on an `InvalidIndex` error whose
    /// inner fault carries `path: Option<String>` and is currently
    /// `None`. Used by the v10+ FDI walk to enrich errors thrown by
    /// [`crate::container::pak::index::PakEntryHeader::read_encoded`]
    /// before they escape: that parser can't know the full path
    /// (paths are reconstructed later by the FDI), but the FDI walk
    /// can — and an operator-visible error with a full virtual path
    /// is more actionable than one without. No-op for non-`InvalidIndex`
    /// errors, for variants that don't carry a path field, and for
    /// variants that carry `path: String` (those are populated at
    /// construction — there's nothing to fill in).
    #[must_use]
    pub(crate) fn with_index_path(mut self, path: &str) -> Self {
        if let PaksmithError::InvalidIndex { fault } = &mut self {
            fault.set_path_if_unset(path);
        }
        self
    }

    /// An owned copy of this error, for reporting a remembered failure
    /// again (#839). The variant, fields and `Display` are unchanged,
    /// except that an `Io` error keeps its `ErrorKind`, message and OS
    /// error code but not an inner error, which `io::Error` cannot
    /// clone.
    #[must_use]
    pub(crate) fn replay(&self) -> Self {
        // Closed match, not `_ =>`, so a new variant forces a decision.
        match self {
            Self::Decryption { path } => Self::Decryption { path: path.clone() },
            Self::UnsupportedVersion { version } => Self::UnsupportedVersion { version: *version },
            Self::Decompression {
                path,
                offset,
                fault,
            } => Self::Decompression {
                path: path.clone(),
                offset: *offset,
                fault: fault.clone(),
            },
            Self::AssetParse { fault, asset_path } => Self::AssetParse {
                fault: fault.clone(),
                asset_path: asset_path.clone(),
            },
            Self::MappingsParse { fault } => Self::MappingsParse {
                fault: fault.clone(),
            },
            Self::LocresParse { fault } => Self::LocresParse {
                fault: fault.clone(),
            },
            Self::InvalidFooter { fault } => Self::InvalidFooter {
                fault: fault.clone(),
            },
            Self::InvalidIndex { fault } => Self::InvalidIndex {
                fault: fault.clone(),
            },
            Self::EntryNotFound { path } => Self::EntryNotFound { path: path.clone() },
            Self::MountPoint {
                archive,
                mount_point,
                fault,
            } => Self::MountPoint {
                archive: archive.clone(),
                mount_point: mount_point.clone(),
                fault: *fault,
            },
            Self::InvalidArgument { arg, reason } => Self::InvalidArgument {
                arg,
                reason: reason.clone(),
            },
            Self::HashMismatch {
                target,
                expected,
                actual,
            } => Self::HashMismatch {
                target: target.clone(),
                expected: expected.clone(),
                actual: actual.clone(),
            },
            Self::IntegrityStripped { target } => Self::IntegrityStripped {
                target: target.clone(),
            },
            Self::Io(e) => Self::Io(replay_io(e)),
            Self::Internal { context } => Self::Internal {
                context: context.clone(),
            },
            Self::UnsupportedFeature { context } => Self::UnsupportedFeature {
                context: context.clone(),
            },
            Self::Profile { fault } => Self::Profile {
                fault: fault.clone(),
            },
            Self::Discovery { root, fault } => Self::Discovery {
                root: root.clone(),
                fault: fault.replay(),
            },
            Self::LooseListing { root, fault } => Self::LooseListing {
                root: root.clone(),
                fault: fault.replay(),
            },
            Self::LooseEntry { root, path, fault } => Self::LooseEntry {
                root: root.clone(),
                path: path.clone(),
                fault: fault.replay(),
            },
        }
    }
}

impl IndexParseFault {
    /// If this fault carries `path: Option<String>` and the path is
    /// currently `None`, set it to `Some(path.to_owned())`. No-op for
    /// variants without a path field, for variants whose `Option<String>`
    /// path is already populated, and for variants that carry
    /// `path: String` unconditionally (already populated at
    /// construction). Caller in [`PaksmithError::with_index_path`].
    fn set_path_if_unset(&mut self, p: &str) {
        // Closed match, not `_ =>`, so a future variant gains a
        // visible decision point: enrich here, or document why not.
        // Includes nested `EncodedFault` variants: adding a sixth
        // sub-fault requires a deliberate decision in this match,
        // not just an `EncodedFault` enum-level addition.
        match self {
            Self::BoundsExceeded { path, .. }
            | Self::AllocationFailed { path, .. }
            | Self::U64ExceedsPlatformUsize { path, .. }
            | Self::U64ArithmeticOverflow { path, .. }
            | Self::Encoded {
                kind: EncodedFault::CompressedSizeMismatch { path, .. },
            } => {
                if path.is_none() {
                    *path = Some(p.to_owned());
                }
            }
            Self::BlockBoundsViolation { .. }
            | Self::CompressionBlockInvalid { .. }
            | Self::Encoded {
                kind:
                    EncodedFault::OffsetOob { .. }
                    | EncodedFault::OffsetUsizeOverflow { .. }
                    | EncodedFault::NonEncodedIndexOob { .. }
                    | EncodedFault::FdiFileCountExceeded { .. }
                    | EncodedFault::FdiFileCountShort { .. },
            }
            | Self::FieldMismatch { .. }
            | Self::FStringMalformed { .. }
            | Self::UnexpectedSkippedEncrypted { .. }
            | Self::StreamEntryToDispatchedUnsupportedCompression { .. }
            | Self::EncodedEntryZeroBlocks
            | Self::MissingFullDirectoryIndex
            | Self::OffsetPastFileSize { .. }
            | Self::RegionPastFileSize { .. }
            | Self::PhiFdiInconsistency { .. }
            | Self::ShortEntryRead { .. } => {}
        }
    }
}

/// Why [`PaksmithError::MountPoint`] refuses a mount point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MountPointFault {
    /// Longer than the cap, which is checked before any other rule.
    #[error("{len} bytes, over the {max}-byte limit")]
    TooLong {
        /// The mount point's length in bytes.
        len: usize,
        /// The cap in bytes.
        max: usize,
    },
    /// Its first three segments are not `..`.
    #[error("does not start with `../../../`")]
    NotEngineRelative,
    /// A `..` segment follows the leading three.
    #[error("has a `..` segment after the leading `../../../`")]
    EscapesRoot,
    /// A segment is `.`, or holds `\`, `:` or a control character.
    #[error("has a `.` segment, or one holding `\\`, `:` or a control character")]
    InvalidSegment,
    /// A segment ends in `.` or a space, which Windows trims, so the root
    /// would name another directory there.
    #[error("has a segment ending in `.` or a space")]
    UnportableSegment,
}

/// Why [`PaksmithError::Discovery`] or [`PaksmithError::LooseListing`]
/// failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DiscoveryFault {
    /// The root isn't a directory.
    #[error("not a directory")]
    NotADirectory,
    /// The root couldn't be read, or reading below it failed in a way
    /// that says nothing about the entry being read, such as running out
    /// of file handles.
    #[error("unreadable: {source}")]
    Unreadable {
        /// The I/O error.
        source: io::Error,
    },
    /// The tree holds more directory entries than the cap.
    #[error("more than {cap} directory entries")]
    TooManyEntries {
        /// The cap.
        cap: usize,
    },
    /// The tree nests directories deeper than the cap below the root.
    #[error("directories nested deeper than {cap}")]
    TooDeep {
        /// The cap.
        cap: usize,
    },
    /// The paths the walk has charged total more bytes than the cap.
    #[error("more than {cap} bytes of paths")]
    TooManyPathBytes {
        /// The cap.
        cap: usize,
    },
}

impl DiscoveryFault {
    /// An owned copy, as [`PaksmithError::replay`] makes one.
    fn replay(&self) -> Self {
        match self {
            Self::NotADirectory => Self::NotADirectory,
            Self::Unreadable { source } => Self::Unreadable {
                source: replay_io(source),
            },
            Self::TooManyEntries { cap } => Self::TooManyEntries { cap: *cap },
            Self::TooDeep { cap } => Self::TooDeep { cap: *cap },
            Self::TooManyPathBytes { cap } => Self::TooManyPathBytes { cap: *cap },
        }
    }
}

/// Why [`PaksmithError::LooseEntry`] refused a read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LooseEntryFault {
    /// The file, or a directory above it, is gone.
    #[error("gone since it was listed: {source}")]
    Vanished {
        /// The I/O error.
        source: io::Error,
    },
    /// The path no longer names the file listed: it is now a link, a
    /// directory or a special file, or on unix another file.
    #[error("replaced by another file since it was listed")]
    Replaced,
    /// The file's size differs from the size listed.
    #[error("listed at {listed} bytes, found {found}")]
    Resized {
        /// The size listed, in bytes.
        listed: u64,
        /// The size found: the opened file's length, or the bytes read,
        /// which stop one past `listed`.
        found: u64,
    },
    /// The file is larger than a loose file may be read.
    #[error("{size} bytes, over the {cap}-byte limit")]
    TooLarge {
        /// The size listed, in bytes.
        size: u64,
        /// The cap, in bytes.
        cap: u64,
    },
    /// Checking, opening or reading the file failed otherwise.
    #[error("unreadable: {source}")]
    Unreadable {
        /// The I/O error.
        source: io::Error,
    },
    /// The container's read budget refused the read: a third read of the
    /// entry, or a first whose charge would pass the budget's bytes.
    #[error("refused by the read budget: {fault}")]
    ReadBudget {
        /// The bound the read would pass, as a pak's read budget reports
        /// it; boxed to keep [`PaksmithError`] small.
        fault: Box<IndexParseFault>,
    },
}

impl LooseEntryFault {
    /// An owned copy, as [`PaksmithError::replay`] makes one.
    fn replay(&self) -> Self {
        match self {
            Self::Vanished { source } => Self::Vanished {
                source: replay_io(source),
            },
            Self::Replaced => Self::Replaced,
            Self::Resized { listed, found } => Self::Resized {
                listed: *listed,
                found: *found,
            },
            Self::TooLarge { size, cap } => Self::TooLarge {
                size: *size,
                cap: *cap,
            },
            Self::Unreadable { source } => Self::Unreadable {
                source: replay_io(source),
            },
            Self::ReadBudget { fault } => Self::ReadBudget {
                fault: fault.clone(),
            },
        }
    }
}

/// A copy of `e` with its `ErrorKind`, message and OS error code, but
/// not an inner error, which `io::Error` cannot clone.
fn replay_io(e: &io::Error) -> io::Error {
    e.raw_os_error().map_or_else(
        || io::Error::new(e.kind(), e.to_string()),
        io::Error::from_raw_os_error,
    )
}

/// Structured category + payload for [`PaksmithError::Profile`].
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum ProfileFault {
    /// No config directory could be resolved (no `PAKSMITH_CONFIG_DIR`, and
    /// the platform config dir is unavailable).
    #[error("no config directory available (set PAKSMITH_CONFIG_DIR)")]
    NoConfigDir,
    /// The store file exists but could not be parsed as a valid profile TOML.
    #[error("profile store is corrupt: {reason}")]
    CorruptStore {
        /// Parser-supplied detail (no key material).
        reason: String,
    },
    /// Reading or writing the store file failed.
    #[error("profile store I/O failed: {reason}")]
    Io {
        /// I/O detail.
        reason: String,
    },
    /// No profile with the given id exists.
    #[error("no profile named `{id}`")]
    ProfileNotFound {
        /// The requested id.
        id: String,
    },
    /// The profile has no key for the pak's encryption-key GUID.
    #[error("profile `{id}` has no key for GUID {guid}")]
    NoKeyForGuid {
        /// Profile id.
        id: String,
        /// 32-hex GUID that was looked up.
        guid: String,
    },
    /// The selected profile records no `pak_paths` patterns, so a
    /// profile-paks invocation (no explicit pak path) cannot proceed.
    /// Registry-sourced profiles always fault here — `RegistryProfile`
    /// carries no such field.
    #[error(
        "profile `{id}` has no pak_paths patterns; set them with `paksmith profile add \
         --pak-path <GLOB>` for a new profile, or add a `pak_paths` array to the profile \
         in profiles.toml for an existing one (registry profiles cannot carry patterns — \
         define a local profile with the same id)"
    )]
    NoPakPaths {
        /// Profile id.
        id: String,
    },
    /// The registry payload's ed25519 signature did not verify against the
    /// trusted key. Carries no payload or key material.
    #[error("registry signature verification failed")]
    SignatureInvalid,
    /// The registry payload could not be parsed or violated a size cap.
    #[error("registry parse error: {reason}")]
    RegistryParse {
        /// Detail (no key material).
        reason: String,
    },
    /// A network/HTTP error fetching the registry.
    #[error("registry network error: {reason}")]
    Network {
        /// Detail (URL/status; no key material).
        reason: String,
    },
    /// The registry URL was not https.
    #[error("registry URL must be https: {url}")]
    InsecureUrl {
        /// The rejected URL.
        url: String,
    },
    /// The registry response body exceeded the size cap.
    #[error("registry response exceeded {limit} bytes")]
    ResponseTooLarge {
        /// The cap in bytes.
        limit: usize,
    },
    /// The registry cache file exists but could not be parsed.
    #[error("registry cache is corrupt: {reason}")]
    CacheCorrupt {
        /// Detail (no key material).
        reason: String,
    },
    /// A custom registry endpoint was configured but the trusted public key is
    /// still the built-in non-secret placeholder, which provides zero integrity.
    #[error(
        "configure [registry] public_key for a custom registry; the built-in key is a non-secret placeholder"
    )]
    PlaceholderKeyForCustomRegistry,
    /// `--detect` found no matching game profile for the directory.
    #[error("no game profile matched directory `{dir}`")]
    DetectionNoMatch {
        /// The directory that was probed.
        dir: String,
    },
    /// `--detect` matched more than one game; the user must disambiguate.
    #[error("directory `{dir}` matched multiple game profiles: {ids}; pass --game to choose")]
    DetectionAmbiguous {
        /// The directory that was probed.
        dir: String,
        /// The first eight matched ids, each clamped to 64 chars plus an
        /// ellipsis, joined with `", "`, then `… and N more` for any beyond
        /// them.
        ids: String,
    },
}

/// Unit qualifier for [`IndexParseFault::BoundsExceeded`] and
/// [`IndexParseFault::AllocationFailed`].
/// Lets monitoring/dashboards group alerts by unit without parsing
/// the `field` / `context` string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BoundsUnit {
    /// `value`/`limit`/`requested` are byte counts.
    Bytes,
    /// `value`/`limit`/`requested` are item counts (entries, blocks, slots, etc.).
    Items,
}

/// Wire-format field name for [`IndexParseFault`] variants that pin a
/// specific field. Replaces the prior `field: &'static str` stringly-typed
/// pattern (closes #134).
///
/// Closed set of names rather than `&'static str` so callers and tests
/// get compile-time exhaustiveness: a typo at a callsite is a compile
/// error, and tests using `matches!(err, ... { field:
/// WireField::FdiFileCount, .. })` cannot silently pass against a stale
/// string. Same precedent as [`OverflowSite`].
///
/// `Display` emits the canonical wire-stable snake_case name. Operator
/// log greps and downstream tooling that hard-coded the previous
/// `&'static str` values keep working: every variant Displays to the
/// exact string the call site previously passed.
///
/// Derives mirror the [`OverflowSite`] / [`AllocationContext`] precedent
/// (`Debug + Clone + Copy + PartialEq + Eq`, no `Hash`). No in-tree
/// caller uses these as `HashMap` keys or in `HashSet`; add `Hash` only
/// when a real consumer materializes.
///
/// **Naming convention** (mirrors [`AllocationContext`]):
/// - `Flat` prefix for v3-v9 flat-index sites (`FlatEntryCount`).
/// - `V10` prefix for v10+-specific sites (`V10NonEncodedCount`,
///   `V10EncodedEntriesSize`).
/// - `Fdi` prefix for Full Directory Index region sites
///   (`FdiSize`, `FdiFileCount`, `FdiDirCount`).
/// - `Phi` prefix for Path Hash Index region sites (`PhiSize`,
///   `PhiEntryCount`). `Fdi`/`Phi` are v10+-exclusive by definition,
///   so the bare region prefix carries the same scope information
///   without a redundant `V10` qualifier.
/// - Bare names for per-entry fields that apply across layout versions
///   (`UncompressedSize`, `CompressedSize`, `Sha1`, `IsEncrypted`,
///   etc.) — the lack of prefix means "applies regardless of layout".
///
/// **Variant identifier ≠ Display token.** Variant names carry the
/// prefix discipline above; Display strings are wire-stable snake_case
/// (`FlatEntryCount` → `"entry_count"`, `V10EncodedEntriesSize` →
/// `"encoded_entries_size"`). A future contributor adding a new
/// prefixed variant should preserve the unprefixed Display form so
/// operator log greps and dashboards survive the rename. The pin test
/// `wire_field_display_tokens_are_wire_stable` enforces this (a typo
/// or accidental Display-rename breaks the build).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireField {
    /// Per-entry: declared decompressed size.
    UncompressedSize,
    /// Per-entry: declared compressed (on-disk) size.
    CompressedSize,
    /// Per-entry: per-block compressed length (block end − block start).
    BlockLength,
    /// Per-entry: declared compression-block size (uniform per non-final block).
    CompressionBlockSize,
    /// Per-entry: number of compression blocks.
    BlockCount,
    /// Per-entry: SHA-1 digest field.
    Sha1,
    /// Per-entry: encryption flag. Carries a boolean rendering.
    IsEncrypted,
    /// Per-entry: the whole flags byte, rendered as a decimal u8.
    /// Distinct from [`Self::IsEncrypted`] so one field token never
    /// carries two value domains.
    Flags,
    /// Per-entry: compression method discriminant.
    CompressionMethod,
    /// Per-entry: full compression-block layout (used by
    /// [`IndexParseFault::FieldMismatch`] when individual blocks differ).
    CompressionBlocks,
    /// Archive-level: number of entries in a flat (v3-v9) index.
    FlatEntryCount,
    /// Archive-level: number of non-encoded entries in a v10+ main index.
    V10NonEncodedCount,
    /// Archive-level: number of files in a v10+ Full Directory Index.
    FdiFileCount,
    /// Archive-level: number of directories in a v10+ Full Directory Index.
    FdiDirCount,
    /// Archive-level: byte size of the Full Directory Index region.
    FdiSize,
    /// Archive-level: byte size of the Path Hash Index region
    /// (issue #131). Distinct from `FdiSize` so operators grepping
    /// for PHI-region bounds violations see the right region tag
    /// in log lines / dashboards.
    PhiSize,
    /// Archive-level: entry count in the Path Hash Index body
    /// header (issue #131). Distinct from `FdiFileCount` (the FDI's
    /// file count) — surfaces when a forged PHI `count` u32
    /// exceeds the PHI byte budget.
    PhiEntryCount,
    /// Archive-level: byte size of the encoded-entries blob in a v10+ main index.
    V10EncodedEntriesSize,
    /// Archive-level: compression blocks claimed by the encoded records
    /// the v10+ FDI walk's paths name, summed over the paths read so far,
    /// including the one that took the total past its limit.
    V10EncodedBlockTotal,
    /// Archive-level: bytes of the full paths the v10+ FDI walk has
    /// charged, summed over the paths read so far, including the one that
    /// took the total past its limit.
    FdiFullPathTotal,
    /// Archive-level: bytes of the entries' payload extents a
    /// [`PayloadLedger`](crate::container::PayloadLedger) has charged,
    /// including the entry that took the total past its budget.
    PayloadExtentTotal,
    /// Per-entry: reads of an entry a budgeted reader's (pak or loose)
    /// read budget has admitted, including the one it refuses.
    EntryReads,
    /// Per-entry: byte size of an FPakEntry record. An in-data copy whose
    /// parse needs bytes past its index record's size is a
    /// [`IndexParseFault::FieldMismatch`] on it.
    RecordSize,
    /// Archive-level: byte size of the main index (footer-declared).
    IndexSize,
}

impl fmt::Display for WireField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Wire-stable snake_case names. Match the `&'static str` values
        // that the call sites passed before #134 typified the field.
        let s = match self {
            Self::UncompressedSize => "uncompressed_size",
            Self::CompressedSize => "compressed_size",
            Self::BlockLength => "block_length",
            Self::CompressionBlockSize => "compression_block_size",
            Self::BlockCount => "block_count",
            Self::Sha1 => "sha1",
            Self::IsEncrypted => "is_encrypted",
            Self::Flags => "flags",
            Self::CompressionMethod => "compression_method",
            Self::CompressionBlocks => "compression_blocks",
            Self::FlatEntryCount => "entry_count",
            Self::V10NonEncodedCount => "non_encoded_count",
            Self::FdiFileCount => "file_count",
            Self::FdiDirCount => "dir_count",
            Self::FdiSize => "fdi_size",
            Self::PhiSize => "phi_size",
            Self::PhiEntryCount => "phi_entry_count",
            Self::V10EncodedEntriesSize => "encoded_entries_size",
            Self::V10EncodedBlockTotal => "encoded_block_total",
            Self::FdiFullPathTotal => "full_path_total",
            Self::PayloadExtentTotal => "payload_extent_total",
            Self::EntryReads => "entry_reads",
            Self::RecordSize => "record_size",
            Self::IndexSize => "index_size",
        };
        f.write_str(s)
    }
}

/// What was being allocated when [`IndexParseFault::AllocationFailed`]
/// fires. Replaces the prior `context: &'static str` stringly-typed
/// pattern (closes #134).
///
/// Closed set of allocation sites rather than free-form labels so a
/// new reservation site requires explicitly extending this enum (caught
/// at compile time) rather than typing a fresh ad-hoc string.
///
/// `Display` emits a bare noun-phrase label naming WHAT was being
/// reserved (no leading unit word). The unit is rendered separately
/// by the `AllocationFailed` Display arm via [`Self::unit`], so the
/// rendered shape is `"could not reserve N {unit} for {context}:
/// {source}"` — e.g. `"could not reserve 65536 bytes for v10+ index:
/// ..."` or `"could not reserve 32 items for compression blocks:
/// ..."`. The bare-label convention prevents the `"bytes for bytes
/// for v10+ index"` stutter that would result from contexts whose
/// pre-#134 strings already led with the unit word.
///
/// **Wire-stability vs pre-PR #144 (#134):** for the `*Bytes`
/// variants, the rendered text gains a `for {label}` suffix that
/// disambiguates the unit (the operator alert grep
/// `"could not reserve \d+ bytes"` keeps matching, just with more
/// detail after). For the `*Items`-unit variants, the pre-#134
/// `&'static str` strings already contained the noun-phrase the unit
/// suggests ("compression blocks"), so the rendered shape is
/// `"could not reserve N items for compression blocks: ..."` — also
/// a one-time text change from `"compression blocks: ..."`. Operator
/// log greps that anchored on the *full* `"could not reserve N {old-
/// context}: ..."` shape will need a one-time update.
///
/// **Naming convention** (for new variants — applied uniformly here):
/// - Prefix `V10` for v10+-specific allocation sites (`V10MainIndexBytes`,
///   `V10IndexEntries`, etc.).
/// - Prefix `Inline`/`Encoded` for the two compression-block read paths.
/// - Prefix `Flat` for v3-v9 flat-layout sites.
/// - Suffix `Bytes` for raw byte buffers (paired with `BoundsUnit::Bytes`).
/// - Suffix with a domain plural noun for typed-element collections.
/// - Bare names (no scope prefix) for version-agnostic sites: utility
///   allocations like `DedupTracker` and `ByPathLookup`, and per-entry
///   buffers like `EntryPayloadBytes` (the `Bytes` suffix marks the
///   raw-byte-buffer shape; "bare" refers to the absent layout-version
///   prefix, not the absent suffix).
///
/// **Suffix is load-bearing for [`Self::unit`].** A variant whose
/// reservation is byte-keyed MUST end in `Bytes`; everything else maps
/// to `BoundsUnit::Items`. Naming a u16-slot reservation `*Bytes` or a
/// byte-buffer reservation without the `Bytes` suffix silently mislabels
/// the rendered fault. The mapping is pinned by
/// `allocation_context_unit_mapping_is_pinned`; if a new variant breaks
/// the suffix↔unit contract, the test catches it but the warning is
/// here so the naming choice is deliberate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AllocationContext {
    /// Per-entry payload byte buffer.
    /// Constructed in `PakReader::read_entry` (the `ContainerReader`
    /// trait override at `container/pak/mod.rs`'s `read_entry`
    /// implementation), which allocates the output Vec upfront before
    /// streaming into it.
    EntryPayloadBytes,
    /// Per-entry compression-block records, inline-header read path.
    InlineCompressionBlocks,
    /// Per-entry compression-block records, encoded-header read path.
    EncodedCompressionBlocks,
    /// Flat-index entries vector (v3-v9 sequential index).
    FlatIndexEntries,
    /// Per-walk dedup tracker (HashSet of seen filenames).
    DedupTracker,
    /// `by_path` lookup HashMap for fast entry resolution.
    ByPathLookup,
    /// v10+ main-index byte buffer (slurp before parsing).
    V10MainIndexBytes,
    /// v10+ encoded-entries blob byte buffer.
    V10EncodedEntriesBytes,
    /// v10+ non-encoded entries vector.
    V10NonEncodedEntries,
    /// v10+ Full Directory Index byte buffer.
    V10FdiBytes,
    /// v10+ Path Hash Index byte buffer (issue #131). Slurped at
    /// parse time so the FDI/PHI cross-validation can resolve hash
    /// keys against the path-walk. Bounded by `MAX_FDI_BYTES`
    /// (the PHI's worst case is roughly proportional to the FDI
    /// path count — 12 bytes per entry plus 4 for the count header).
    V10PhiBytes,
    /// v10+ Path Hash Index entries `HashMap<u64, i32>` (issue
    /// #146 R1 finding): the parsed PHI table is reserved as a
    /// HashMap with count entries, distinct from the byte-buffer
    /// slurp [`Self::V10PhiBytes`]. Split into its own variant so
    /// `unit()` returns the structurally-correct
    /// [`BoundsUnit::Items`].
    V10PhiEntries,
    /// v10+ entries vector (combined encoded + non-encoded view).
    V10IndexEntries,
    /// FString UTF-8 byte buffer (issue #132 item 3). Allocated in
    /// `fstring::read_fstring` for positive-length (UTF-8) FStrings.
    /// Bounded by `FSTRING_MAX_LEN = 65 536` bytes.
    FStringUtf8Bytes,
    /// FString UTF-16 code-unit buffer (issue #132 item 3).
    /// Allocated in `fstring::read_fstring` for negative-length
    /// (UTF-16) FStrings. Bounded by `FSTRING_MAX_LEN = 65 536`
    /// code units (= 131 072 bytes). `unit: BoundsUnit::Items`
    /// since the reservation is in u16 slots, not bytes.
    FStringUtf16CodeUnits,
    /// v10+ FDI full-path string buffer (issue #132 item 3).
    /// Allocated per FDI walk iteration when joining
    /// `dir_prefix + file_name`, at most 393,210 bytes (two FStrings of
    /// 65,535 UTF-16 code units, 3 bytes each once decoded). The walk's
    /// running total ([`WireField::FdiFullPathTotal`]) bounds their sum.
    FdiFullPathBytes,
    /// Encrypted-index byte buffer (Phase 5a). The on-disk encrypted
    /// index region is slurped (16-aligned) before AES-256-ECB
    /// decryption and parse. Bounded by `MAX_INDEX_BYTES` (1 GiB),
    /// capped on the decrypt path before the reservation.
    EncryptedIndexBytes,
    /// Per-walk survivor flags, one per entry, marking which entries the
    /// dedup keeps.
    DedupSurvivorFlags,
    /// One surviving filename copied as its `by_path` lookup key.
    ByPathKeyBytes,
    /// A budgeted reader's (pak or loose) count of reads, one per entry.
    EntryReadCounts,
    /// `MountedSet::winning_paths`' per-mount path lists and its set of
    /// paths a later mount already serves.
    MountedSetWinners,
    /// `MountedSet::winning_paths`' room for a mount's virtual root in
    /// front of one entry's path.
    MountedSetPathBytes,
    /// A loose-file container's index, one item per file listed.
    LooseIndex,
}

impl AllocationContext {
    /// Unit of the `requested` field on
    /// [`IndexParseFault::AllocationFailed`]. Derived structurally
    /// from the variant naming: `*Bytes` variants reserve byte
    /// buffers; `FStringUtf16CodeUnits` reserves u16 slots
    /// (`BoundsUnit::Items`); the remaining variants reserve item
    /// vectors / map entries. Single source of truth — call sites
    /// cannot pair the wrong unit with a context.
    #[must_use]
    pub fn unit(&self) -> BoundsUnit {
        match self {
            Self::EntryPayloadBytes
            | Self::V10MainIndexBytes
            | Self::V10EncodedEntriesBytes
            | Self::V10FdiBytes
            | Self::V10PhiBytes
            | Self::FStringUtf8Bytes
            | Self::FdiFullPathBytes
            | Self::EncryptedIndexBytes
            | Self::ByPathKeyBytes
            | Self::MountedSetPathBytes => BoundsUnit::Bytes,
            Self::InlineCompressionBlocks
            | Self::EncodedCompressionBlocks
            | Self::FlatIndexEntries
            | Self::DedupTracker
            | Self::DedupSurvivorFlags
            | Self::EntryReadCounts
            | Self::MountedSetWinners
            | Self::LooseIndex
            | Self::ByPathLookup
            | Self::V10NonEncodedEntries
            | Self::V10PhiEntries
            | Self::V10IndexEntries
            | Self::FStringUtf16CodeUnits => BoundsUnit::Items,
        }
    }
}

impl fmt::Display for AllocationContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Bare noun-phrase labels — the unit is rendered separately by
        // the `AllocationFailed` Display arm so this string MUST NOT
        // begin with the unit word, or the rendered text stutters
        // (e.g. "bytes for bytes for v10+ index").
        //
        // Pinned per-variant by `allocation_context_display_tokens_are_wire_stable`.
        let s = match self {
            Self::EntryPayloadBytes => "entry payload",
            Self::InlineCompressionBlocks => "compression blocks",
            Self::EncodedCompressionBlocks => "encoded compression blocks",
            Self::FlatIndexEntries => "entries",
            Self::DedupTracker => "dedup tracker for entries",
            Self::ByPathLookup => "by-path lookup entries",
            Self::V10MainIndexBytes => "v10+ index",
            Self::V10EncodedEntriesBytes => "v10+ encoded entries",
            Self::V10NonEncodedEntries => "non-encoded entries for v10+ index",
            Self::V10FdiBytes => "v10+ full directory index",
            Self::V10PhiBytes => "v10+ path hash index",
            Self::V10PhiEntries => "entries for v10+ path hash index",
            Self::V10IndexEntries => "entries for v10+ index",
            Self::FStringUtf8Bytes => "FString UTF-8 buffer",
            Self::FStringUtf16CodeUnits => "FString UTF-16 code units",
            Self::FdiFullPathBytes => "FDI full-path buffer",
            Self::EncryptedIndexBytes => "encrypted index",
            Self::DedupSurvivorFlags => "dedup survivor flags for entries",
            Self::ByPathKeyBytes => "by-path lookup key",
            Self::EntryReadCounts => "read counts for entries",
            Self::MountedSetWinners => "mounted-set winner entries",
            Self::MountedSetPathBytes => "mounted-set virtual path",
            Self::LooseIndex => "loose-file index entries",
        };
        f.write_str(s)
    }
}

/// Site that produced an [`IndexParseFault::U64ArithmeticOverflow`].
///
/// Closed set of names rather than `&'static str` so callers and tests
/// get compile-time exhaustiveness: a typo at a callsite is a
/// compile error, and tests using `matches!(err, ...
/// U64ArithmeticOverflow { operation: OverflowSite::EncodedBlockEnd, .. })`
/// cannot silently pass a stale string. Sites are named after the
/// computation that overflowed.
///
/// `Display` emits the canonical wire-stable name (snake_case for new
/// names, `+`-prefixed for the original `offset+header` token retained
/// for log/dashboard stability).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OverflowSite {
    /// `entry.header().offset() + in_data.wire_size()` — the absolute
    /// file offset of the entry's payload. Computed before every
    /// per-block read in `verify_entry` and `read_entry`.
    OffsetPlusHeader,
    /// `entry.header().offset() + block.start()` — the absolute file
    /// offset of a compression block's first byte.
    BlockStart,
    /// `entry.header().offset() + block.end()` — the absolute file
    /// offset of a compression block's one-past-last byte.
    BlockEnd,
    /// `payload_start + payload_size` — the absolute file offset of
    /// the entry's payload-end. Paired with the
    /// [`IndexParseFault::OffsetPastFileSize`] bounds check
    /// (variant [`OffsetPastFileSizeKind::PayloadEndBounds`]): this
    /// overflow site fires when the arithmetic itself wraps; that
    /// one fires when the (non-wrapping) result exceeds `file_size`.
    PayloadEnd,
    /// Encoded-entry single-block trivial path:
    /// `in_data_record_size + compressed_size`. The actually-triggerable
    /// overflow site addressed by issue #44.
    EncodedSingleBlockEnd,
    /// Encoded-entry multi-block loop: `cursor + block_compressed_size`.
    /// Defensive — bounded by `u32::MAX × 65 535` from the wire format
    /// today, but checked for discipline-consistency.
    EncodedBlockEnd,
    /// Encoded-entry multi-block loop: `start + advance` (cursor
    /// advance, AES-aligned for encrypted blocks). Defensive for the
    /// same reason as [`Self::EncodedBlockEnd`].
    EncodedBlockCursor,
    /// `charged` plus the in-file part of an extent in a
    /// [`PayloadLedger`](crate::container::PayloadLedger): a running total
    /// past `u64::MAX`, which only a ledger for an archive over half that
    /// size can reach.
    PayloadExtentTotal,
}

impl fmt::Display for OverflowSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Stable, wire-grep-able names. Operator-facing logs and any
        // downstream tooling that hard-codes the previous `&'static str`
        // values (e.g., dashboards, regression tests in dependent
        // projects) keep working.
        let s = match self {
            Self::OffsetPlusHeader => "offset+header",
            Self::BlockStart => "block_start",
            Self::BlockEnd => "block_end",
            Self::PayloadEnd => "payload_end",
            Self::EncodedSingleBlockEnd => "encoded_single_block_end",
            Self::EncodedBlockEnd => "encoded_block_end",
            Self::EncodedBlockCursor => "encoded_block_cursor",
            Self::PayloadExtentTotal => "payload_extent_total",
        };
        f.write_str(s)
    }
}

/// Sub-category of [`IndexParseFault::OffsetPastFileSize`].
///
/// Discriminates which offset computation surfaced the violation.
/// Both cases are "this entry would read bytes that don't exist in
/// the archive", but the diagnostic varies: the header-offset case
/// is the index claiming a header at an impossible location, while
/// the payload-end case is the entry header internally consistent
/// but the payload computation walking past EOF.
///
/// **Naming note**: the `PayloadEndBounds` variant name carries the
/// `Bounds` suffix to disambiguate from
/// [`OverflowSite::PayloadEnd`] — that one names the *arithmetic*
/// overflow site (`offset + size` wraps), this one names the
/// *bounds-check* site (`offset + size` exceeds `file_size`). Both
/// flow through [`IndexParseFault`] and a stale `use` would
/// otherwise pattern-match the wrong one silently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OffsetPastFileSizeKind {
    /// The entry header's recorded `offset` field is at-or-past the
    /// archive's `file_size`. The header itself can't even be read.
    /// **Comparator**: `entry_offset >= file_size_max` (inclusive
    /// — equality means the header would start AT EOF, can't be
    /// read).
    EntryHeaderOffset {
        /// The entry header's declared `offset` field on the wire.
        entry_offset: u64,
        /// The archive's recorded file size — the upper bound
        /// `entry_offset` must stay strictly less than.
        file_size_max: u64,
    },
    /// The entry's payload-end (computed from header `offset + size`)
    /// is past `file_size`. The header reads fine but its payload
    /// region extends past EOF.
    /// **Comparator**: `payload_end > file_size_max` (strict —
    /// equality means the payload ends exactly at EOF, which is
    /// fine; the upper bound is exclusive).
    PayloadEndBounds {
        /// The computed payload-end byte offset
        /// (`entry_offset + in_data + compressed_size`).
        payload_end: u64,
        /// The archive's recorded file size — the upper bound
        /// `payload_end` must stay at-or-below.
        file_size_max: u64,
    },
}

impl fmt::Display for OffsetPastFileSizeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Wire-stable strings: the operator-facing diagnostic
        // distinguishes the two cases via these tokens, so log
        // greps / dashboards keep working across refactors. The
        // per-variant struct payload is rendered by the parent
        // `OffsetPastFileSize` Display arm as `observed=`/`limit=`,
        // not here.
        let s = match self {
            Self::EntryHeaderOffset { .. } => "header offset past file_size",
            Self::PayloadEndBounds { .. } => "payload end past file_size",
        };
        f.write_str(s)
    }
}

/// Sub-category of [`IndexParseFault::BlockBoundsViolation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlockBoundsKind {
    /// Block start was below the payload region (overlapping the
    /// in-data FPakEntry header). Failure condition:
    /// `block_start < payload_start_min`.
    StartOverlapsHeader {
        /// The block's absolute start offset on disk.
        block_start: u64,
        /// The minimum legal start (payload region begin).
        /// `block_start` must be `>=` this.
        payload_start_min: u64,
    },
    /// Block end was past the file's recorded size. Failure
    /// condition: `block_end > file_size_max`.
    EndPastFileSize {
        /// The block's absolute end offset on disk (exclusive).
        block_end: u64,
        /// The maximum legal end (recorded file size). `block_end`
        /// must be `<=` this.
        file_size_max: u64,
    },
    /// Block start was less than the previous block's end —
    /// blocks must be declared in strictly monotonically-increasing
    /// file order (overlapping or backward-ordered blocks would
    /// decompress fine but make `verify_entry`'s "same archive ⇒
    /// same hash" guarantee dependent on the declared (mutable)
    /// block order rather than on payload content). Issue #129.
    /// Failure condition: `block_start < prev_block_end_min`.
    OutOfOrder {
        /// The offending block's absolute start offset.
        block_start: u64,
        /// The preceding block's absolute end offset — the lower
        /// bound `block_start` must equal-or-exceed.
        prev_block_end_min: u64,
    },
}

/// Discriminator for any verifiable pak-index region. The v10+
/// sub-region consumers ([`IndexParseFault::RegionPastFileSize`])
/// use only [`Self::Fdi`] / [`Self::Phi`]; the parent main-index
/// region is represented by [`Self::Main`] for the
/// [`IndexParseFault::UnexpectedSkippedEncrypted`] verify-site
/// discriminator.
///
/// Display tokens are wire-stable — operators / log greps match on
/// `"main"` / `"fdi"` / `"phi"` to filter by region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IndexRegionKind {
    /// Main-index byte range declared by the footer
    /// (`footer.index_offset .. footer.index_offset + index_size`).
    /// Sibling of the FDI/PHI sub-regions, but covers the parent
    /// container rather than the v10+ sub-regions declared inside it.
    Main,
    /// Full Directory Index. Carries the `(dir_name, [(file_name,
    /// encoded_offset)])` walk used for path recovery.
    Fdi,
    /// Path Hash Index. Optional FNV-64 `(hash, encoded_offset)`
    /// table; paksmith skips parsing it today but still hashes its
    /// bytes for tamper-detection via [`Self::Fdi`]'s sibling
    /// verification path.
    Phi,
}

impl IndexRegionKind {
    /// Human-readable region name for the diagnostic `path` slot of the
    /// encrypted index-region bounds faults ([`IndexParseFault::
    /// OffsetPastFileSize`] / [`IndexParseFault::U64ArithmeticOverflow`],
    /// #635). Distinct from the wire-stable [`fmt::Display`] tokens
    /// (`"main"`/`"fdi"`/`"phi"`, which operators grep on) — this is a
    /// prose label for a human reading a fault, never matched on. Single
    /// home so the three encrypted-index read/verify sites can't drift.
    pub(crate) fn human_label(self) -> &'static str {
        match self {
            Self::Main => "index",
            Self::Fdi => "full-directory index",
            Self::Phi => "path-hash index",
        }
    }
}

/// Discriminator for [`IndexParseFault::RegionPastFileSize`]: which
/// check fired. Symmetric with [`OffsetPastFileSizeKind`] but at
/// region scope rather than entry scope.
///
/// Display tokens are wire-stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegionPastFileSizeKind {
    /// The region's declared `offset` alone is at-or-past
    /// `file_size`. Comparator: `offset >= file_size` (inclusive —
    /// equality means the region would start AT EOF, can't be read).
    OffsetPastEof,
    /// The region's `offset` is in-range but `offset + size`
    /// exceeds `file_size`. Comparator: `offset + size > file_size`
    /// (strict — equality means the region ends exactly at EOF,
    /// which is fine; the upper bound is exclusive).
    RegionEndPastEof,
}

/// Discriminator for [`IndexParseFault::PhiFdiInconsistency`]:
/// which class of PHI/FDI disagreement fired. Issue #131.
///
/// Wire-stable Display tokens. Operators / log greps filter on
/// `"missing PHI entry"`, `"PHI/FDI offset mismatch"`, etc.
///
/// All four kinds are corruption signals — UE writers populate
/// the PHI and FDI from the same source map, so a well-formed
/// archive can never produce any of them. In the attacker model
/// where the PHI's stored SHA-1 in the main-index header has also
/// been rewritten (the only way to make the bytes hash-clean while
/// disagreeing with FDI), this variant is the only line of defense.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PhiFdiInconsistencyKind {
    /// An FDI file record found no unclaimed PHI entry for its path's
    /// FNV-64 hash: the PHI has none, or another record already
    /// claimed it. A record whose `encoded_offset` is `i32::MIN` and
    /// whose hash has no PHI entry at all is accepted instead.
    /// `phi_offset` is carried as `0` (no unclaimed entry to read).
    MissingPhiEntry,
    /// PHI's stored offset for the path's hash disagrees with the
    /// FDI's offset for that path. This is the canonical "redirect
    /// a known hash to a different offset" attack the issue #131
    /// pathological-input section describes.
    OffsetMismatch,
    /// PHI contains entries whose FNV-64 hashes do not correspond
    /// to any FDI-walked path. Catches the "stuff PHI with extras
    /// pointing nowhere" amplification. `path` is empty and
    /// `fdi_offset` is `0` (no FDI counterpart to reference).
    ExtraPhiEntries,
    /// PHI contains two or more entries with the same FNV-64 hash.
    /// UE's writer (per repak's `generate_path_hash_index`) emits
    /// one entry per source path; collisions in FNV-64 over
    /// realistic UE path counts (~10⁻¹⁰ for 100K paths) are
    /// astronomical, so a duplicate is structural malformation.
    /// `path` is empty and `fdi_offset` is `0`; `expected_hash`
    /// is the colliding hash and `phi_offset` is the second
    /// occurrence's offset.
    DuplicateHash,
}

/// Sub-category of [`IndexParseFault::FStringMalformed`].
///
/// `PartialEq + Eq` (issue #94 transitive): `FStringFault` is nested
/// inside [`IndexParseFault::FStringMalformed`], so the parent's
/// `PartialEq + Eq` derives require the same on the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FStringFault {
    /// Length prefix was `0`. UE's writer convention represents an
    /// empty FString as `len=1, byte=0x00` (one-byte null terminator
    /// only), never `len=0`. The historical "len=0 → empty string"
    /// short-circuit was a footgun: it accepted a 4-byte record
    /// shape never produced by UE writers, and made
    /// `MIN_FDI_*_RECORD_BYTES = 9` (which assumes the 5-byte
    /// minimum FString) loose by ~12.5% against an adversarial
    /// FDI packing `len=0` records. Issue #104.
    LengthIsZero,
    /// Length prefix was `i32::MIN` — has no positive counterpart so
    /// can't be converted via `checked_abs`.
    LengthIsI32Min,
    /// Length-prefix's absolute value exceeds the per-FString
    /// hard-cap (anti-OOM).
    LengthExceedsMaximum {
        /// The bad length value (always positive — already absolute).
        length: u32,
        /// The configured cap.
        maximum: u32,
    },
    /// FString bytes ended without the expected null terminator.
    MissingNullTerminator {
        /// Which encoding's null-rule was violated.
        encoding: FStringEncoding,
    },
    /// FString bytes failed to decode in the declared encoding.
    InvalidEncoding {
        /// Which encoding the parse attempted.
        encoding: FStringEncoding,
    },
    /// FString payload contained an embedded null *before* the trailing
    /// terminator. UE writers never emit embedded NULs in FName/FString
    /// payloads — they're a path-truncation vector at filesystem
    /// boundaries (POSIX `open(2)` truncates at NUL, NTFS preserves), so
    /// rejection here is defense-in-depth for Phase 4+ extraction.
    /// Currently safe inside paksmith (FName-as-HashMap-key carries the
    /// embedded NUL transparently), but the parser is the right
    /// chokepoint to gate filesystem leakage at.
    EmbeddedNul {
        /// Encoding the embedded NUL was found in.
        encoding: FStringEncoding,
        /// Index of the embedded NUL within the decoded payload. For
        /// [`FStringEncoding::Utf8`], this is a byte index into the
        /// length-prefixed buffer *before* the trailing-null pop, so
        /// `at < abs_len - 1`. For [`FStringEncoding::Utf16`], this is
        /// the u16 code-unit index within the same window.
        at: usize,
    },
}

impl std::fmt::Display for FStringFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LengthIsZero => {
                write!(f, "FString length is zero (UE writes empty as len=1+nul)")
            }
            Self::LengthIsI32Min => write!(f, "FString length i32::MIN overflows"),
            Self::LengthExceedsMaximum { length, maximum } => {
                write!(f, "FString length {length} exceeds maximum {maximum}")
            }
            Self::MissingNullTerminator { encoding } => {
                write!(f, "{encoding} FString missing null terminator")
            }
            Self::InvalidEncoding { encoding } => {
                write!(f, "invalid {encoding} string in index")
            }
            Self::EmbeddedNul { encoding, at } => {
                write!(f, "{encoding} FString has embedded NUL at index {at}")
            }
        }
    }
}

/// FString text encoding. Not `#[non_exhaustive]`: the wire format
/// only ever distinguishes UTF-8 (positive length) and UTF-16
/// (negative length); a third variant would require a wire-format
/// extension and a deliberate update here.
///
/// `PartialEq + Eq` (issue #94 transitive): `FStringEncoding` is
/// nested inside [`FStringFault::MissingNullTerminator`] and
/// [`FStringFault::InvalidEncoding`], so the chain back to
/// `IndexParseFault`'s `PartialEq + Eq` derives requires it here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FStringEncoding {
    /// Positive-length FString: UTF-8 bytes + null terminator.
    Utf8,
    /// Negative-length FString: UTF-16 LE code units + null terminator.
    Utf16,
}

impl std::fmt::Display for BoundsUnit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bytes => write!(f, "bytes"),
            Self::Items => write!(f, "items"),
        }
    }
}

impl std::fmt::Display for BlockBoundsKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Wire-stable tokens — pinned by the
        // `index_parse_fault_display_block_bounds_*` tests. The
        // per-variant struct payload is rendered by the parent
        // `BlockBoundsViolation` Display arm as `observed=`/`limit=`,
        // not here.
        match self {
            Self::StartOverlapsHeader { .. } => write!(f, "start overlaps in-data header"),
            Self::EndPastFileSize { .. } => write!(f, "end exceeds file_size"),
            Self::OutOfOrder { .. } => write!(f, "out of order with previous block"),
        }
    }
}

impl std::fmt::Display for IndexRegionKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Main => "main",
            Self::Fdi => "fdi",
            Self::Phi => "phi",
        };
        f.write_str(s)
    }
}

impl std::fmt::Display for RegionPastFileSizeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::OffsetPastEof => "offset past EOF",
            Self::RegionEndPastEof => "extends past EOF",
        };
        f.write_str(s)
    }
}

impl std::fmt::Display for PhiFdiInconsistencyKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::MissingPhiEntry => "missing PHI entry",
            Self::OffsetMismatch => "PHI/FDI offset mismatch",
            Self::ExtraPhiEntries => "extra PHI entries",
            Self::DuplicateHash => "duplicate PHI hash",
        };
        f.write_str(s)
    }
}

impl std::fmt::Display for FStringEncoding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Utf8 => write!(f, "UTF-8"),
            Self::Utf16 => write!(f, "UTF-16"),
        }
    }
}

impl std::fmt::Display for IndexParseFault {
    // Long match-arm-per-variant body; the variant count IS the
    // function's complexity. Splitting would just hide it.
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BoundsExceeded {
                field,
                value,
                limit,
                unit,
                path,
            } => {
                if let Some(p) = path {
                    write!(
                        f,
                        "entry `{p}` {field} {value} exceeds maximum {limit} {unit}",
                        p = clamp_path(p)
                    )
                } else {
                    write!(f, "{field} {value} exceeds maximum {limit} {unit}")
                }
            }
            Self::AllocationFailed {
                context,
                requested,
                source,
                path,
            } => {
                // Wire format: include the unit so operators sizing
                // budget alerts can distinguish "{N} bytes for X"
                // from "{N} items for X". Unit derived from the
                // context per [`AllocationContext::unit`].
                if let Some(p) = path {
                    write!(
                        f,
                        "could not reserve {requested} {unit} for {context} for entry `{p}`: {source}",
                        unit = context.unit(),
                        p = clamp_path(p)
                    )
                } else {
                    write!(
                        f,
                        "could not reserve {requested} {unit} for {context}: {source}",
                        unit = context.unit(),
                    )
                }
            }
            Self::U64ExceedsPlatformUsize { field, value, path } => {
                if let Some(p) = path {
                    write!(
                        f,
                        "entry `{p}` {field} {value} exceeds platform usize",
                        p = clamp_path(p)
                    )
                } else {
                    write!(f, "{field} {value} exceeds platform usize")
                }
            }
            Self::FieldMismatch {
                path,
                field,
                index_value,
                payload_value,
            } => {
                write!(
                    f,
                    "in-data header mismatch for `{path}`: {field} index={index_value} data={payload_value}",
                    path = clamp_path(path)
                )
            }
            Self::FStringMalformed { kind } => write!(f, "{kind}"),
            Self::Encoded { kind } => write!(f, "{kind}"),
            Self::MissingFullDirectoryIndex => {
                write!(f, "v10+ archive must have a full directory index")
            }
            Self::U64ArithmeticOverflow { path, operation } => match path {
                Some(p) => write!(
                    f,
                    "entry `{p}` {operation} overflows u64",
                    p = clamp_path(p)
                ),
                None => write!(f, "{operation} overflows u64"),
            },
            Self::ShortEntryRead {
                path,
                written,
                expected,
            } => {
                write!(
                    f,
                    "entry `{path}` short read: wrote {written} of {expected} expected bytes",
                    path = clamp_path(path)
                )
            }
            Self::CompressionBlockInvalid { start, end } => {
                write!(f, "compression block start {start} exceeds end {end}")
            }
            // Wire-stable Display strings reproduce the pre-promotion
            // reason strings byte-for-byte so operator log greps
            // survive the type-design refactor.
            Self::UnexpectedSkippedEncrypted { region } => {
                let region_fn = match region {
                    IndexRegionKind::Main => "verify_main_index_region",
                    IndexRegionKind::Fdi => "verify_fdi_region",
                    IndexRegionKind::Phi => "verify_phi_region",
                };
                write!(
                    f,
                    "{region_fn} returned SkippedEncrypted (internal invariant violated)"
                )
            }
            Self::StreamEntryToDispatchedUnsupportedCompression { method } => {
                write!(
                    f,
                    "stream_entry_to dispatch reached an unsupported \
                     CompressionMethod arm — the read's early-reject in \
                     check_read was bypassed (method: {method:?})"
                )
            }
            Self::EncodedEntryZeroBlocks => write!(
                f,
                "encoded entry has compression method but block_count == 0"
            ),
            Self::OffsetPastFileSize { path, kind } => {
                // Map per-variant struct payload back to the wire-
                // stable `observed=`/`limit=` tokens — see the
                // `BlockBoundsViolation` arm above for the same
                // pattern + rationale (issues #135 / #216).
                let (observed, limit) = match *kind {
                    OffsetPastFileSizeKind::EntryHeaderOffset {
                        entry_offset,
                        file_size_max,
                    } => (entry_offset, file_size_max),
                    OffsetPastFileSizeKind::PayloadEndBounds {
                        payload_end,
                        file_size_max,
                    } => (payload_end, file_size_max),
                };
                write!(
                    f,
                    "entry `{path}` {kind}: observed={observed} limit={limit}",
                    path = clamp_path(path)
                )
            }
            Self::BlockBoundsViolation {
                path,
                block_index,
                kind,
            } => {
                // Map per-variant struct payload back to the wire-
                // stable `observed=`/`limit=` tokens that log greps
                // and operator dashboards pin on — see the
                // `index_parse_fault_display_block_bounds_*` tests
                // for the byte-for-byte assertions. Kept inline (vs
                // a `BlockBoundsKind::observed_and_limit()` accessor)
                // so the projection lives at the only consumer site
                // instead of being frozen as a stable API surface
                // that would re-introduce the implicit-direction
                // contract one level deeper.
                let (observed, limit) = match *kind {
                    BlockBoundsKind::StartOverlapsHeader {
                        block_start,
                        payload_start_min,
                    } => (block_start, payload_start_min),
                    BlockBoundsKind::EndPastFileSize {
                        block_end,
                        file_size_max,
                    } => (block_end, file_size_max),
                    BlockBoundsKind::OutOfOrder {
                        block_start,
                        prev_block_end_min,
                    } => (block_start, prev_block_end_min),
                };
                write!(
                    f,
                    "entry `{path}` block {block_index} {kind}: observed={observed} limit={limit}",
                    path = clamp_path(path)
                )
            }
            Self::RegionPastFileSize {
                region,
                kind,
                offset,
                size,
                file_size,
            } => {
                write!(
                    f,
                    "{region} {kind}: offset={offset} size={size} file_size={file_size}"
                )
            }
            Self::PhiFdiInconsistency {
                path,
                kind,
                expected_hash,
                fdi_offset,
                phi_offset,
            } => {
                // Uniform shape across all four kinds so log greps can
                // pattern-match on `{kind}: ` consistently. `path` is
                // empty for Extra/Duplicate; the rendered text reads
                // sensibly either way (`""` quotes empty for those
                // kinds, making it obvious no path is implicated).
                write!(
                    f,
                    "{kind} at path \"{path}\" (hash=0x{expected_hash:016x} fdi_offset={fdi_offset} phi_offset={phi_offset})",
                    path = clamp_path(path)
                )
            }
        }
    }
}

impl std::fmt::Display for EncodedFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Wire-stable strings: operators / dashboards / log greps
        // match against these. Renaming an arm is a breaking change
        // for downstream consumers; preserve the pre-#60 text.
        match self {
            Self::OffsetOob {
                path,
                offset,
                blob_size,
            } => {
                write!(
                    f,
                    "entry `{path}` v10+ encoded_offset {offset} >= encoded_entries_size {blob_size}",
                    path = clamp_path(path)
                )
            }
            Self::NonEncodedIndexOob { path, index, count } => {
                write!(
                    f,
                    "entry `{path}` v10+ non-encoded index {index} >= count {count}",
                    path = clamp_path(path)
                )
            }
            Self::OffsetUsizeOverflow { path, offset } => {
                write!(
                    f,
                    "entry `{path}` v10+ encoded_offset {offset} doesn't fit in usize",
                    path = clamp_path(path)
                )
            }
            Self::CompressedSizeMismatch {
                claimed,
                computed,
                path,
            } => {
                if let Some(p) = path {
                    write!(
                        f,
                        "entry `{p}` encoded compressed_size mismatch: \
                         wire claim {claimed} != sum of per-block sizes {computed}",
                        p = clamp_path(p)
                    )
                } else {
                    write!(
                        f,
                        "encoded compressed_size mismatch: \
                         wire claim {claimed} != sum of per-block sizes {computed}"
                    )
                }
            }
            Self::FdiFileCountExceeded { claimed } => {
                write!(
                    f,
                    "v10+ FDI carries more files than file_count claims ({claimed})"
                )
            }
            Self::FdiFileCountShort { claimed, actual } => {
                write!(
                    f,
                    "v10+ FDI walk yielded {actual} entries but file_count claims {claimed}"
                )
            }
        }
    }
}

/// What was being SHA1-verified when a [`PaksmithError::HashMismatch`]
/// fired. Splitting "index vs entry" into a typed enum makes nonsensical
/// combinations (entry without path, index with path) unrepresentable.
///
/// `#[non_exhaustive]` so future targets (e.g., the IoStore manifest
/// region, or per-block compressed-data hashes that some UE versions
/// emit) can be added without breaking downstream pattern-matchers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HashTarget {
    /// The pak index region (footer's stored hash vs computed hash of the
    /// index bytes).
    Index,
    /// A specific entry's stored bytes (entry's stored SHA1 vs computed
    /// hash of the on-disk bytes — compressed for zlib entries, raw
    /// payload for uncompressed).
    Entry {
        /// Path of the entry whose hash failed to verify.
        path: String,
    },
    /// V10+ full directory index region. Lives at an arbitrary file
    /// offset outside the main-index byte range; the main-index header
    /// carries an independent SHA1 slot for it. The pre-#86 reader
    /// discarded the slot, leaving FDI bytes covered by nothing — a
    /// silent tamper-detection gap closed by hashing this region in
    /// [`crate::container::pak::PakReader::verify_index`].
    Fdi,
    /// V10+ path hash index region (optional). Same shape as [`Self::Fdi`];
    /// only present when the archive's main-index header recorded
    /// `has_path_hash_index = true`. paksmith doesn't consult the
    /// path-hash table at parse time (the FDI provides full paths
    /// directly), so the hash slot is the ONLY line of defense for
    /// PHI bytes.
    Phi,
}

impl std::fmt::Display for HashTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Index => f.write_str("index"),
            Self::Entry { path } => write!(f, "entry `{path}`", path = clamp_path(path)),
            Self::Fdi => f.write_str("v10+ full directory index"),
            Self::Phi => f.write_str("v10+ path hash index"),
        }
    }
}

// Mapping from the source-region discriminator to its hash-target.
// The `Main` and `Fdi`/`Phi` arms answer different questions today
// (`verify_main_index_region` constructs `HashTarget::Index` directly
// without going through this `From`, while `verify_region` uses it for
// the FDI/PHI sub-regions). The `Main → Index` arm exists to keep the
// `From` impl total — future refactors that route the main-index
// verify path through the shared helper get it for free.
impl From<IndexRegionKind> for HashTarget {
    fn from(region: IndexRegionKind) -> Self {
        match region {
            IndexRegionKind::Main => Self::Index,
            IndexRegionKind::Fdi => Self::Fdi,
            IndexRegionKind::Phi => Self::Phi,
        }
    }
}

/// Defense-in-depth helper: validate a v10+ index sub-region's
/// `(offset, size)` against `file_size` before any seek/read/alloc.
/// Returns the typed [`IndexParseFault::RegionPastFileSize`] fault on
/// violation, distinguishing `OffsetPastEof` (offset alone past EOF;
/// no `read_exact` can succeed) from `RegionEndPastEof` (offset
/// in-range but `offset + size` exceeds the file or overflows `u64`).
///
/// Used at FDI parse time (in the v10+ index parser) AND FDI/PHI
/// verify time ([`crate::container::pak::PakReader::verify_index`]) —
/// colocated here so both call sites share one comparator definition
/// and one Display shape. Issue #127.
pub(crate) fn check_region_bounds(
    region: IndexRegionKind,
    offset: u64,
    size: u64,
    file_size: u64,
) -> Result<(), IndexParseFault> {
    if offset >= file_size {
        return Err(IndexParseFault::RegionPastFileSize {
            region,
            kind: RegionPastFileSizeKind::OffsetPastEof,
            offset,
            size,
            file_size,
        });
    }
    if offset.checked_add(size).is_none_or(|end| end > file_size) {
        return Err(IndexParseFault::RegionPastFileSize {
            region,
            kind: RegionPastFileSizeKind::RegionEndPastEof,
            offset,
            size,
            file_size,
        });
    }
    Ok(())
}

/// Structured category + payload for [`PaksmithError::AssetParse`].
///
/// `#[non_exhaustive]` because Phase 2b–2e will land additional
/// variants (FPropertyTag faults, container-property OOM, recursion-
/// depth violations); downstream `match` arms survive without source
/// breakage. `PartialEq + Eq + Clone` mirrors [`IndexParseFault`]
/// (issue #94) so tests can use `assert_eq!` alongside `matches!`.
///
/// **Display format** is wire-stable — every variant has a dedicated
/// `asset_parse_display_*` unit test that pins the exact string.
/// Names read from the archive or its `.usmap` mappings render clamped
/// to 64 chars plus an ellipsis; the fields keep the full value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AssetParseFault {
    /// The first 4 bytes of the asset weren't the UE package magic
    /// (`0x9E2A83C1`). Either the file isn't a uasset, or the
    /// preceding pak-level decompression returned garbage.
    InvalidMagic {
        /// The u32 read from offset 0 of the asset bytes.
        observed: u32,
        /// The expected magic (`0x9E2A83C1`). Carried explicitly so
        /// the Display message is self-contained for log greps.
        expected: u32,
    },
    /// The `LegacyFileVersion` (an `i32` read from offset 4) isn't one
    /// of the values Phase 2a supports (`-7`, `-8`, or `-9`). Earlier
    /// values (`-6` and shallower) shipped with UE 4.13 and below;
    /// later values (`-10` and beyond) don't exist yet. Rejected
    /// explicitly rather than risking silent misparse of a divergent
    /// on-disk layout.
    UnsupportedLegacyFileVersion {
        /// The legacy file version read from the asset.
        version: i32,
    },
    /// The asset is uncooked (`PKG_FilterEditorOnly` NOT set in
    /// `package_flags`) and the `FileVersionUE4` is at or above
    /// `VER_UE4_NON_OUTER_PACKAGE_IMPORT (520)`. At that version,
    /// uncooked `FObjectImport` carries an extra `PackageName` FName
    /// that paksmith's import reader does NOT consume; the cursor
    /// would silently mis-align by 8 bytes per record. Phase 2a's
    /// primary target is pak-extracted (cooked) assets, so this
    /// variant exists to reject uncooked input at the summary
    /// boundary rather than silently misparse downstream.
    UncookedAsset {
        /// The `package_flags` value as read from the wire.
        package_flags: u32,
        /// The `file_version_ue4` value as read from the wire.
        file_version_ue4: i32,
    },
    /// `FileVersionUE4` is below the Phase 2a floor (`504`,
    /// `VER_UE4_NAME_HASHES_SERIALIZED`). Pre-floor archives lack the
    /// dual-CityHash16 name hash format Phase 2a requires.
    UnsupportedFileVersionUE4 {
        /// The UE4 object version read from the asset.
        version: i32,
        /// The Phase 2a floor.
        minimum: i32,
    },
    /// The summary records no object version: `FileVersionUE4`,
    /// `FileVersionUE5` (where present) and the licensee version are all
    /// 0, as in a package cooked unversioned. Its layout is that of the
    /// engine that cooked it, which the bytes do not name (#985).
    UnversionedPackage {
        /// The `LegacyFileVersion` read from the asset.
        legacy_file_version: i32,
    },
    /// `FileVersionUE5` is at/above
    /// [`FIRST_UNSUPPORTED_UE5_VERSION`](crate::asset::summary::FIRST_UNSUPPORTED_UE5_VERSION)
    /// (1014 as of #643 — UE 5.0-5.5 accepted). At 1014
    /// (`METADATA_SERIALIZATION_OFFSET`) the summary gains a field the
    /// reader does not consume; 1015/1016 add further summary-shape
    /// breaks (cell tables; FGuid → FIoHash). The variant exists so
    /// `PackageSummary` rejects out-of-range assets at the summary
    /// boundary before downstream readers misparse.
    UnsupportedFileVersionUE5 {
        /// The UE5 version read from the asset.
        version: i32,
        /// The ceiling (exclusive — first unsupported value).
        first_unsupported: i32,
    },
    /// An indexed `FByteBulkData` record's `i32` index is negative or
    /// past the end of the package's `FObjectDataResource` table
    /// (#642). CUE4Parse rewinds 4 bytes and re-parses as a classic
    /// header on this condition — a guessing heuristic paksmith
    /// deliberately does not copy: a well-formed UE 5.2+ package with
    /// a populated table always emits in-range indices, so an
    /// out-of-range one is corruption or crafted input.
    DataResourceIndexOob {
        /// The out-of-range index as read from the wire.
        index: i32,
        /// The table's entry count.
        entry_count: usize,
    },
    /// A count, size or total exceeds its limit. Same
    /// shape as [`IndexParseFault::BoundsExceeded`] (issue #133);
    /// separate variant because the field set is asset-specific.
    /// Carries `unit` so operators can disambiguate bytes-bounded
    /// fields (`TotalHeaderSize`, etc.) from
    /// items-bounded fields (`NameCount`, `ImportCount`, etc.) at
    /// log-grep time.
    BoundsExceeded {
        /// Wire-format field name.
        field: AssetWireField,
        /// The offending value.
        value: u64,
        /// The limit it exceeds.
        limit: u64,
        /// Unit the cap is expressed in.
        unit: BoundsUnit,
    },
    /// A wire-claimed `i32` or `u32` offset/count is negative when the
    /// field is documented non-negative, or it points past the end of
    /// the asset bytes. Distinct from [`Self::BoundsExceeded`], which
    /// covers counts, sizes and totals rather than a single offset.
    InvalidOffset {
        /// Wire-format field name.
        field: AssetWireField,
        /// The offset value as read.
        offset: i64,
        /// Length of the asset bytes — the upper bound `offset`
        /// exceeded (or `0` for the "negative offset" case).
        asset_size: u64,
    },
    /// A wire-claimed signed value (count/offset/size) was negative when
    /// the field is documented non-negative. Distinct from
    /// [`Self::InvalidOffset`] (which is non-negative-but-out-of-bounds)
    /// because the sign violation is a structural decode failure with no
    /// upper bound to compare against — the value didn't reach far enough
    /// into the field's domain to be meaningful. UE writers never emit
    /// negative counts/offsets/sizes; produced only by malicious or
    /// corrupted archives.
    ///
    /// Covers negative `NameCount`/`ImportCount`/`ExportCount`/
    /// `CustomVersionCount`, negative `NameOffset`/`ImportOffset`/
    /// `ExportOffset`/`ExportSerialOffset`, and negative
    /// `ExportSerialSize`. The wire-read `i32`/`i64` is widened to `i64`
    /// so the operator-visible string preserves the on-wire signedness.
    NegativeValue {
        /// Wire-format field name.
        field: AssetWireField,
        /// The wire-read negative value (widened to i64 from i32 where
        /// applicable to preserve sign).
        value: i64,
    },
    /// A `PackageIndex` resolved to an import/export table slot that
    /// doesn't exist. Fires from the import-walk (when an
    /// `OuterIndex` references a missing import) and from the
    /// export-walk symmetrically.
    PackageIndexOob {
        /// Wire-format field name (e.g. `ImportOuterIndex`,
        /// `ExportClassIndex`).
        field: AssetWireField,
        /// The 0-based table index derived from the on-wire i32.
        index: u32,
        /// The size of the table being indexed.
        table_size: u32,
    },
    /// A wire-read `i32` was `i32::MIN`, which has no representable
    /// positive counterpart and so cannot be decoded as either an
    /// import or an export reference. Distinct from
    /// [`Self::PackageIndexOob`] because there is no in-range
    /// alternative for the operator to consider — the value was
    /// structurally undecodable. UE writers never emit this; produced
    /// only by malicious / corrupted archives.
    PackageIndexUnderflow {
        /// Wire-format field name.
        field: AssetWireField,
    },
    /// The package summary's `compression_flags` was non-zero or
    /// `compressed_chunks_count` was non-zero — Phase 2a rejects
    /// in-summary compression because the trailing payload regions
    /// would be transformed and the offset arithmetic in the asset
    /// `Package` wouldn't apply directly. Modern UE writers always
    /// emit `0` here; non-zero signals an older or non-standard
    /// cooker.
    UnsupportedCompressionInSummary {
        /// Which of the two summary slots tripped.
        site: CompressionInSummarySite,
        /// The observed value at the site (the flags value or the
        /// chunks count). Signed so a negative `compressed_chunks_count`
        /// — itself a wire-format violation — surfaces with its actual
        /// value rather than being clamped to zero. `compression_flags`
        /// is a `u32` on the wire and always fits non-negatively.
        observed: i64,
    },
    /// An FString within the asset header was malformed. Reuses the
    /// existing [`FStringFault`] sub-enum so the FString decoder
    /// (`crate::container::pak::index::fstring::read_fstring_with`),
    /// shared by the pak index and the asset reader, can surface its
    /// faults uniformly into either the pak-index or the asset-parse
    /// top-level.
    FStringMalformed {
        /// Sub-category of the malformation.
        kind: FStringFault,
    },
    /// A header-claimed `u32`/`i32` size doesn't fit in `usize` on
    /// this platform. Practically a 32-bit-target concern (or a
    /// malicious archive on 64-bit hosts).
    U64ExceedsPlatformUsize {
        /// Wire-format field name.
        field: AssetWireField,
        /// The value that didn't fit.
        value: u64,
    },
    /// A `try_reserve` / `try_reserve_exact` call returned `Err`.
    /// Surfaced as a typed error rather than letting the allocator
    /// abort the process — mirrors the pak parser's approach.
    AllocationFailed {
        /// What was being reserved. Unit (bytes vs items) is derived
        /// from the context's variant via
        /// [`AssetAllocationContext::unit`].
        context: AssetAllocationContext,
        /// Number of `context.unit()`s the reservation requested.
        requested: usize,
        /// Underlying allocator failure.
        source: TryReserveError,
    },
    /// An offset arithmetic operation overflowed.
    U64ArithmeticOverflow {
        /// Which parse site produced the overflow.
        operation: AssetOverflowSite,
    },
    /// The bytes ran out mid-record. Distinct from
    /// [`Self::InvalidOffset`] because no offset is at fault — the
    /// reader simply reached EOF inside a record whose structural
    /// size implied more bytes available.
    UnexpectedEof {
        /// Which record was being read when EOF hit.
        field: AssetWireField,
    },
    /// A UE bool32 wire-field carried a value other than 0 or 1.
    /// CUE4Parse's `FArchive.ReadBoolean` rejects any other value;
    /// paksmith now matches that contract rather than collapsing
    /// non-zero bytes to `true`. Produced only by malicious or
    /// corrupted archives — UE writers always emit 0 or 1.
    InvalidBool32 {
        /// Which wire-field carried the invalid value.
        field: AssetWireField,
        /// The raw i32 read from the wire.
        observed: i32,
    },
    /// The asset's `PKG_UnversionedProperties` flag is set, but no
    /// `.usmap` mappings were provided to `Package::read_from`.
    ///
    /// Phase 2f's `.usmap`-driven unversioned-property decoder is
    /// reachable only when the caller supplies a parsed `Usmap`
    /// alongside the asset bytes; without it the schema lookup has
    /// nothing to resolve, so the parser fires this fault rather than
    /// silently mis-decoding the property stream.
    UnversionedWithoutMappings,
    /// An unversioned property's schema-declared type byte is one
    /// paksmith doesn't yet decode (the `type_byte` names the specific
    /// one — currently delegates, interfaces, field paths, optionals,
    /// weak/lazy/asset-object references, enums whose `.usmap` underlying
    /// type is not an integer (type byte 26) and type bytes above 28;
    /// Array / Map / Set / Struct / scalars all decode). The decoder
    /// stops the property walk and returns the partial tree rather than
    /// mis-decoding subsequent properties whose offsets depend on the
    /// failed read's byte count.
    UnversionedTypeNotSupported {
        /// The unsupported `EPropertyType` discriminant byte.
        type_byte: u8,
        /// The schema name of the property where decoding stopped.
        property_name: String,
    },
    /// An export's class, or a nested `StructProperty`'s struct, has no
    /// schema in the loaded `.usmap`, or one that lists no properties. Its
    /// property block cannot be safely skipped — its length is
    /// schema-defined — so the parser stops the property walk rather than
    /// mis-positioning the cursor onto subsequent property bytes.
    UnversionedSchemaMissing {
        /// The class or struct whose schema lookup returned no properties.
        class_name: String,
    },
    /// An unversioned header marks a slot that carries a value but has no
    /// entry in the loaded `.usmap`, which is almost always one made for
    /// another build of the game. The value's width is unknown, so the
    /// parser stops the property walk there rather than reading every
    /// later value from the wrong offset.
    UnversionedSlotUnmapped {
        /// The class or struct whose header marks the slot.
        class_name: String,
        /// The slot's absolute index across the inheritance chain.
        slot: u32,
    },
    /// An unversioned value is an engine struct that serializes its own
    /// binary layout (a `Guid`, a `DateTime`, a `SoftObjectPath`, …)
    /// rather than a property list alone, and paksmith has no decoder for
    /// it yet. Its width is unknown, so the parser stops the property walk
    /// rather than reading the struct's bytes as a `.usmap` schema.
    UnversionedNativeStructUnsupported {
        /// The struct's name.
        struct_name: String,
    },
    /// One package's unversioned reads would pass
    /// `MAX_UNVERSIONED_VALUES_PER_PACKAGE` values: properties at any
    /// depth plus collection elements, a map entry counting as two, text
    /// format arguments, and struct-fallback bodies. A zero-masked value
    /// costs as little as one
    /// header bit, so this bounds what a crafted package can make the
    /// decoder allocate. The walk stops at the property whose values pass
    /// the budget, and each later export's walk at the first value it
    /// would decode. Unlike [`Self::DerivedStringBudgetExceeded`], which
    /// fails the read, it keeps each walk's prefix, as the walk's other
    /// stops do.
    UnversionedValueBudgetExceeded {
        /// The budget (`MAX_UNVERSIONED_VALUES_PER_PACKAGE = 16_777_216`).
        limit: usize,
    },
    /// Below UE5 1012 (`PROPERTY_TAG_COMPLETE_TYPE_NAME`, which elides the
    /// header), an `ArrayProperty` whose `inner_type == "StructProperty"`
    /// declared in its outer tag must be followed (per the
    /// inner-array-tag-info wire format gated on
    /// `VER_UE4_INNER_ARRAY_TAG_INFO = 500`; paksmith's UE4 floor is
    /// 504, so the gate is structurally always met) by a one-shot
    /// `FPropertyTag` header describing the struct's name, GUID,
    /// per-element size, and `has_property_guid` flag. Reading that
    /// header returned `None` — the FName pair was `(0, 0)`, which is
    /// structurally impossible for a valid inner-array header (the
    /// header is never a None-terminator). Either the asset is
    /// malformed or the outer tag's `inner_type` is wrong.
    ArrayOfStructHeaderMissing {
        /// The array property's name, resolved from the outer tag.
        array_name: String,
    },
    /// `Array<StructProperty>` inline header advertised a non-
    /// `StructProperty` `type_name`. `read_tag` consumes a
    /// type-specific count of extras bytes per `type_name`; if the
    /// inner header lies about its type, the cursor desynchronizes by
    /// the difference between the lying type's extras and
    /// `StructProperty`'s extras, and the bytes the writer intended as
    /// the first struct element body are misread as the next
    /// `FPropertyTag`.
    ///
    /// Attacker-controlled if the asset is hostile (#361).
    ArrayOfStructHeaderTypeMismatch {
        /// The array property's name, resolved from the outer tag.
        array_name: String,
        /// The wire-declared `type_name` of the inline header (the
        /// value that should have been `"StructProperty"`).
        got_type: String,
    },
    /// After reading a property value, the stream cursor was not at
    /// `value_start + tag.size`. Indicates version skew (a
    /// type-specific reader consumed the wrong byte count) or a
    /// malicious archive.
    ///
    /// `actual_pos > expected_end` is the structurally dangerous case:
    /// a value reader over-consumed into bytes belonging to the next
    /// tag, so the property stream is desynchronized — every
    /// subsequent tag read is suspect. `actual_pos < expected_end`
    /// indicates an under-read; the iterator could in principle salvage
    /// by seeking forward to `expected_end`, but Phase 2b treats both
    /// directions as hard errors per Decision #5 in
    /// `docs/plans/phase-2b-tagged-properties.md`.
    PropertyTagSizeMismatch {
        /// Expected cursor position (`value_start + tag.size`).
        expected_end: u64,
        /// Actual cursor position after the value read.
        actual_pos: u64,
    },
    /// The property iteration depth exceeded `MAX_PROPERTY_DEPTH`.
    /// Guards against stack overflows from adversarially nested
    /// struct properties (Phase 2c+). Reported even though Phase 2b
    /// itself never recurses, so the variant exists before 2c lands.
    PropertyDepthExceeded {
        /// Depth at which the limit was hit.
        depth: usize,
        /// The cap (`MAX_PROPERTY_DEPTH = 128`).
        limit: usize,
    },
    /// The number of `FPropertyTag` entries in a single export
    /// exceeded `MAX_TAGS_PER_EXPORT`. Guards against a missing
    /// "None" terminator causing an unbounded iteration loop.
    PropertyTagCountExceeded {
        /// The cap (`MAX_TAGS_PER_EXPORT = 65_536`).
        limit: usize,
    },
    /// Names and paths copied out of the name table while decoding one
    /// package exceeded `MAX_DERIVED_STRING_BYTES`. A copied name costs
    /// a few wire bytes but can be 64 Ki characters long, so this caps
    /// the total a small crafted asset can make the decoder allocate.
    /// Fails the whole package read.
    DerivedStringBudgetExceeded {
        /// The per-package budget in bytes.
        limit: u64,
    },
    /// An array/map/set's on-wire element count exceeds
    /// `MAX_COLLECTION_ELEMENTS` or is negative. Prevents adversarial
    /// cooked assets from forcing unbounded Vec allocation.
    CollectionElementCountExceeded {
        /// Which collection wire field tripped the cap.
        collection: CollectionKind,
        /// The on-wire i32 count (may be negative).
        count: i32,
        /// The cap (`MAX_COLLECTION_ELEMENTS = 65_536`).
        limit: usize,
    },
    /// A `TextProperty` in a size-less context (an Array/Map/Set
    /// element, an unversioned property, or an `FText` NESTED inside a
    /// `NamedFormat`/`OrderedFormat` pattern or argument — #641) used an
    /// FText history type that cannot be decoded without per-element
    /// size info.
    ///
    /// In those contexts `tag_size` is 0; for `FTextHistory::Unknown`
    /// this would skip 0 bytes and silently corrupt the reader cursor.
    /// Returning this error prevents that.
    TextHistoryUnsupportedInElement {
        /// The unknown history-type discriminant byte (i8) the reader hit.
        history_type: i8,
    },
    /// An `FFormatArgumentValue` inside a `NamedFormat`/`OrderedFormat`
    /// FText history carried an `EFormatArgumentType` paksmith doesn't
    /// decode: `Gender (5)` — which no community reference implements
    /// (CUE4Parse throws; UAssetAPI has no arm) — or an unknown byte.
    /// Fail-closed: the payload width is unknowable, so continuing
    /// would desync the reader. #641.
    TextFormatArgUnsupported {
        /// The `EFormatArgumentType` discriminant byte (i8) the reader hit.
        arg_type: i8,
    },
    /// An `FSoftObjectPath` uses the UE5 >= 1008 index-serialized form —
    /// its leading slot is an `i32` index into the summary's
    /// `SoftObjectPaths` list rather than an inline path. paksmith decodes
    /// the inline `FTopLevelAssetPath` form (>= 1007) but not the
    /// index-list indirection, so it fails closed here rather than
    /// mis-decode the index as an FName. This form is guarded by
    /// `!PKG_FilterEditorOnly && soft_object_paths_count != 0` (paksmith's
    /// hardening of the CUE4Parse `SoftObjectPaths.Length > 0` condition,
    /// so a crafted negative count also fails closed); it is unreachable
    /// for any well-formed asset
    /// (an uncooked asset at `file_version_ue4 >= 520` is already rejected
    /// as [`UncookedAsset`](AssetParseFault::UncookedAsset)), so this only
    /// fires for a version-inconsistent crafted asset (UE5 >= 1008 with
    /// `file_version_ue4 < 520`). See
    /// `AssetContext::soft_object_paths_indexed`. #638.
    UnsupportedSoftObjectPathLayout {
        /// The `FileVersionUE5` value as read from the asset summary.
        ue5_version: i32,
    },
    /// A required companion file was not present in the pak when the asset
    /// header's export table indicated it was needed.
    ///
    /// For `.uexp`: fired when an export's payload region extends past
    /// `uasset.len()` (so the payload bytes must live in a separate
    /// `.uexp` file) but no `.uexp` slice was provided to
    /// [`Package::read_from`](crate::asset::Package::read_from).
    MissingCompanionFile {
        /// Which companion file type was missing.
        kind: CompanionFileKind,
    },
    /// A split asset's `.uasset` file does not have length equal to
    /// `total_header_size`. Phase 2e's `[uasset || uexp]` concatenation
    /// relies on this UE-convention invariant; pathological writers
    /// that embed trailing data in `.uasset` after the header region
    /// would produce misaligned `serial_offset` values when stitched.
    SplitAssetSizeMismatch {
        /// Length of the `.uasset` slice as provided to
        /// [`Package::read_from`](crate::asset::Package::read_from).
        uasset_len: usize,
        /// `total_header_size` from the parsed package summary.
        total_header_size: i32,
    },
    /// Resolved bulk-data offset + size overruns the source file
    /// (`.uasset`, `.uexp`, `.ubulk`, or `.uptnl`).
    BulkDataOffsetOob {
        /// Which storage tier was the read targeting.
        tier: crate::asset::bulk_data::BulkDataTier,
        /// Resolved offset: an in-stream payload's position, else `OffsetInFile` as step 2 resolves it.
        offset: u64,
        /// `SizeOnDisk` from the wire record.
        size: u64,
        /// Length of the source file / slice that the read targeted.
        file_size: u64,
    },
    /// `OffsetInFile + BulkDataStartOffset` overflowed during the
    /// offset fix-up step (`BULKDATA_NoOffsetFixUp` was unset). The
    /// inputs are `i64` on the wire; overflow indicates a crafted
    /// package or wire-corruption.
    BulkDataOffsetFixupOverflow {
        /// `FByteBulkData::OffsetInFile` from the wire record.
        offset: i64,
        /// `PackageSummary::bulk_data_start_offset` for this package.
        fixup: i64,
    },
    /// `resolved_offset + size_on_disk` overflowed when computing
    /// the end-of-payload position. Separate from the fix-up step
    /// (`BulkDataOffsetFixupOverflow`) — this fires AFTER the
    /// fix-up has been applied.
    BulkDataEndOffsetOverflow {
        /// Resolved offset (post-fixup or absolute).
        offset: u64,
        /// `SizeOnDisk` from the wire record.
        size: u64,
    },
    /// A bulk-data size claim exceeds `MAX_BULK_DATA_SIZE` (8 GiB;
    /// defined in `crate::asset::bulk_data`). Two firing sites: the
    /// wire reader caps `FByteBulkData::SizeOnDisk` for uncompressed
    /// records (compressed records hit the tighter 512 MiB
    /// `BulkDataCompressedSizeExceeded` on `SizeOnDisk` first), and
    /// `decompress_zlib` caps the decompressed claim (`ElementCount`)
    /// for compressed records before parsing the chunk framing — the
    /// per-record transient-output ceiling.
    BulkDataSizeExceeded {
        /// The wire record's claimed size: `SizeOnDisk` at the
        /// read-side cap, or `ElementCount`'s decompressed-byte
        /// claim at the decompression boundary.
        size: u64,
        /// The compile-time cap.
        cap: u64,
    },
    /// `FByteBulkData::SizeOnDisk` exceeds
    /// `MAX_BULK_DATA_COMPRESSED_SIZE` (512 MiB; defined in
    /// `crate::asset::bulk_data`). Fires for compressed records
    /// (`BULKDATA_SerializeCompressedZLIB` or other compression
    /// flags) BEFORE any decompression attempt — limits the bytes
    /// read off disk into a compressed-input buffer. The separate
    /// 8 GiB `BulkDataSizeExceeded` cap bounds the post-decompression
    /// buffer.
    BulkDataCompressedSizeExceeded {
        /// The wire record's claimed `SizeOnDisk` (compressed bytes).
        size: u64,
        /// The compile-time cap (512 MiB).
        cap: u64,
    },
    /// `FByteBulkData::ElementCount` is negative. The count is
    /// `i32`/`i64` on the wire; a negative value is a
    /// sign-extension attack or wire-corruption indicator and must
    /// reject before any consumer treats the count as a buffer
    /// length.
    BulkDataElementCountNegative {
        /// Signed count as read from the wire.
        count: i64,
    },
    /// Export carries more `FByteBulkData` records than
    /// `MAX_BULK_DATA_RECORDS_PER_EXPORT` (256; defined in
    /// `crate::asset::bulk_data`). Fires at
    /// `Package::insert_bulk_records` (the single storage-side
    /// boundary) and at the typed-reader sites in 3e/3g/3h.
    BulkDataRecordsExceeded {
        /// Records claimed by the export.
        count: usize,
        /// Compile-time cap.
        cap: usize,
    },
    /// Cumulative resolved bulk-data bytes across all records in
    /// one Package exceeds `MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE`
    /// (16 GiB; defined in `crate::asset::bulk_data`). The resolver
    /// fires this BEFORE allocation so peak heap stays within the
    /// cap.
    BulkDataPackageBudgetExceeded {
        /// Bytes resolved so far in this Package (inclusive of
        /// the would-be allocation that triggered the fire).
        resolved: u64,
        /// Compile-time cap.
        cap: u64,
    },
    /// `BulkDataFlags` is valid (all bits in the catalog) but has
    /// neither tier-routing bit set: no
    /// `BULKDATA_PayloadAtEndOfFile` AND no
    /// `BULKDATA_PayloadInSeperateFile`, and no in-stream position was
    /// recorded, so the resolver has no source for the payload.
    /// Distinguished from `UnknownBulkDataFlags` which surfaces
    /// reserved-bit violations.
    BulkDataNoTierFlag {
        /// Flags as read from the wire.
        flags: u32,
    },
    /// No longer returned. Cooked separate-file records set both
    /// `BULKDATA_PayloadAtEndOfFile` and `BULKDATA_PayloadInSeperateFile`,
    /// and the resolver reads them from the companion file (#971).
    #[deprecated(
        since = "0.2.0",
        note = "no longer returned; both-tier-bit records resolve (#971)"
    )]
    BulkDataConflictingTierFlags {
        /// Flags as read from the wire (both tier bits set).
        flags: u32,
    },
    /// A `BULKDATA_SerializeCompressedZLIB` payload's framing
    /// summary claims a decompressed byte total different from what
    /// `ElementCount` claims — the two wire-level size claims for
    /// the same record disagree, a corruption / crafted-input
    /// signal caught before any decompression. (A chunk stream that
    /// DECODES to the wrong byte count surfaces
    /// `BulkDataCompressionDecodeFailed` instead.)
    BulkDataDecompressLengthMismatch {
        /// `ElementCount` from the wire record.
        expected: i64,
        /// Decompressed-byte total claimed by the
        /// `FCompressedChunkInfo` framing summary.
        actual: usize,
    },
    /// `BulkDataFlags` carries bits outside the documented catalog
    /// (bits 19–27 or bit 31). Distinguished from
    /// `BulkDataNoTierFlag` which surfaces missing tier-routing
    /// bits.
    UnknownBulkDataFlags {
        /// Raw flags as read from the wire (the unknown bits are
        /// included; the parser does not mask).
        bits: u32,
    },
    /// `FByteBulkData` requested a compression method paksmith
    /// doesn't decode. LZO + BitWindow are fail-closed by design
    /// (#559): LZO is a UE3-era codec, out of paksmith's UE4.14+
    /// cooked-asset scope and with no in-scope oracle, and BitWindow
    /// is a deprecated, inert flag with no codec to decode. Oodle
    /// ships in Phase 8 via the runtime-SDK loader.
    UnsupportedBulkCompression {
        /// Compression method name — one of the fixed `&'static str`
        /// labels the two producer sites emit: `"LZO"` / `"BitWindow"`
        /// (the resolver's fail-closed rejection) and `"Oodle"` (the v2
        /// `FCompressedChunkInfo` framing's inline format byte in
        /// `decompress_zlib`).
        /// `&'static str` rather than an enum because every label is
        /// compile-time known and used only for `Display`.
        method: &'static str,
    },
    /// Failure decoding a compressed bulk-data payload (the chunked
    /// `FCompressedChunkInfo` framing and its zlib, None, LZ4 or Gzip
    /// chunks; LZO, BitWindow and Oodle are not decoded — see
    /// `UnsupportedBulkCompression`). Covers structural
    /// framing violations (truncated or invalid headers, bad tags,
    /// negative sizes, chunk-table sum mismatches, trailing bytes)
    /// AND codec-level stream failures — including a chunk that
    /// decodes to a byte count different from its table entry; the
    /// `reason` names the specific violation. Distinguished from
    /// `BulkDataDecompressLengthMismatch` (which fires when the
    /// framing summary's total disagrees with `ElementCount`,
    /// before any decoding) and `BulkDataChunkSizeTooSmall` (a record
    /// of more than one chunk under the chunk-size floor).
    BulkDataCompressionDecodeFailed {
        /// Compression method that failed: `"zlib"` for a framing fault
        /// or a zlib chunk's, and `"None"`, `"LZ4"` or `"Gzip"` for a
        /// chunk of that format.
        /// `&'static str` for the same forward-compat reason as
        /// `UnsupportedBulkCompression::method`.
        method: &'static str,
        /// Underlying error message from the codec. Owned `String`
        /// because `flate2`'s `io::Error::to_string()` returns an
        /// owned value; we don't carry a `&'static` constant.
        reason: String,
    },
    /// A `BULKDATA_SerializeCompressedZLIB` record of more than one chunk
    /// names a chunk size under `MIN_BULK_DATA_CHUNK_SIZE` (32 KiB;
    /// defined in `crate::asset::bulk_data`), caught before its chunk
    /// table is read (#846). The floor does not apply to a record of at
    /// most one chunk; a chunk size of zero or less surfaces
    /// `BulkDataCompressionDecodeFailed` instead.
    BulkDataChunkSizeTooSmall {
        /// The tag record's chunk size.
        chunk_size: i64,
        /// Chunks the summary's uncompressed total needs at that size.
        chunk_count: usize,
        /// The compile-time floor (32 KiB).
        minimum: i64,
    },
    /// `.ubulk` or `.uptnl` companion file exceeds
    /// `MAX_UBULK_FILE_SIZE` (16 GiB; defined in
    /// `crate::asset::bulk_data`). Fires at the lazy-load boundary
    /// so a pathologically-large companion never reaches the
    /// resolver's seek logic — defense-in-depth alongside the
    /// per-record `MAX_BULK_DATA_SIZE` cap.
    BulkDataCompanionTooLarge {
        /// Which companion file blew the cap (Ubulk or Uptnl).
        kind: CompanionFileKind,
        /// Actual file size as returned by the loader.
        size: u64,
        /// The compile-time cap (16 GiB).
        cap: u64,
    },
    /// Bulk-data records resolved while decoding a package charged more
    /// bytes against one source than it holds, so their regions repeat
    /// or overlap (#841). Inline and uexp-resident records share the
    /// stitched buffer's limit. The mesh reader that hits this degrades
    /// its export to the generic property bag; that export is the one
    /// whose charge crosses the limit, which need not be one that repeats
    /// a region.
    BulkDataParseReadsExceedSource {
        /// The tier of the record that crossed the limit.
        tier: crate::asset::bulk_data::BulkDataTier,
        /// Bytes charged against the source, this record and earlier
        /// refused charges included.
        charged: u64,
        /// Length of the source.
        source_len: u64,
    },
    /// [`Self::BulkDataParseReadsExceedSource`] for the records one
    /// `Package::resolve_bulk_for_export` call resolves, after the package
    /// read (#846). The call fails and caches nothing.
    BulkDataExportReadsExceedSource {
        /// The tier of the record that crossed the limit.
        tier: crate::asset::bulk_data::BulkDataTier,
        /// Bytes this export's records charged against the source, the
        /// refused record included.
        charged: u64,
        /// Length of the source.
        source_len: u64,
    },
    /// A Phase 3c typed-struct decoder finished its read but the
    /// stream position is BELOW `expected_end` — the caller's
    /// declared size for this struct was larger than the wire
    /// shape we know how to decode. Indicates a version mismatch
    /// (e.g. an unknown trailing field added in a newer UE
    /// release) rather than a malformed asset.
    TypedStructTrailingBytes {
        /// The struct's Rust type name (e.g. `"FVector"`).
        struct_name: &'static str,
        /// Number of bytes between the decoder's stream position
        /// and `expected_end`.
        trailing: u64,
    },
    /// A Phase 3c typed-struct decoder finished its read but the
    /// stream position is ABOVE `expected_end` — the decoder
    /// consumed bytes that belonged to the next property. Hard
    /// error: the property tree's bounds are now corrupted and
    /// continuing would mis-parse downstream tags.
    TypedStructOverrun {
        /// The struct's Rust type name (e.g. `"FVector"`).
        struct_name: &'static str,
        /// Number of bytes the decoder over-read past `expected_end`.
        overrun: u64,
    },
    /// A `UDataTable`'s segment-2 `NumRows` prefix exceeds
    /// `MAX_ROWS_PER_DATATABLE`. Guards against an adversarial cooked
    /// asset forcing unbounded `Vec<DataTableRow>` allocation (Phase 3d).
    DataTableRowCountExceeded {
        /// The on-wire row count.
        count: usize,
        /// The cap (`MAX_ROWS_PER_DATATABLE`).
        cap: usize,
    },
    /// A `UDataTable`'s segment-2 `NumRows` prefix is negative — a
    /// sign-extension attack or corrupt asset (the `i32` count is read
    /// before the cap check, so a negative value is rejected first).
    DataTableRowCountNegative {
        /// The raw on-wire `i32` count.
        count: i32,
    },
    // NOTE: a row-name-OOB and a row-body-overrun fault were considered
    // here but deferred to 3d Task 2 (the parser), which produces the
    // actual error: a `RowName` FName resolves through the existing
    // name-table path (its OOB surfaces as `PackageIndex*` /
    // name-resolution faults), and per-row body iteration is bounded by
    // `read_properties`, which already enforces `cursor <= export_end`
    // (overrun surfaces as `PropertyTagSizeMismatch`). `AssetParseFault`
    // is `#[non_exhaustive]`, so Task 2 can add a DataTable-specific
    // fault if it turns out to produce one the existing variants don't
    // cover — rather than shipping a possibly-unreachable variant now.
    /// A `UTexture2D`'s `FTexturePlatformData` `SizeX` / `SizeY` is
    /// negative or exceeds `MAX_TEXTURE_DIMENSION`. Guards a corrupt
    /// dimension field from driving a multi-GB intermediate buffer in
    /// the (later) pixel decoder (Phase 3e-2). `field` is
    /// [`AssetWireField::TextureSizeX`] / [`AssetWireField::TextureSizeY`].
    TextureDimensionExceeded {
        /// Which dimension field.
        field: AssetWireField,
        /// The on-wire `i32` value (may be negative).
        value: i32,
        /// The cap (`MAX_TEXTURE_DIMENSION`).
        cap: i32,
    },
    /// A `UTexture2D` (UE 5.2+) sets the `bUsingDerivedData` flag,
    /// meaning its `FTexturePlatformData` lives in the editor-only
    /// derived-data cache, not on disk. Neither paksmith nor the
    /// CUE4Parse oracle can recover the mip chain in this case — the
    /// asset must be re-cooked with inline/streamed mips (Phase 3e-2).
    TextureDerivedDataNotAvailable,
    /// A `UTexture2D`'s `FTexturePlatformData` mip-count prefix is
    /// negative or exceeds `MAX_MIP_COUNT`. A real texture has
    /// ~`log2(16384) ≈ 14` mips; an `i32::MAX` claim would otherwise
    /// drive an unbounded per-mip allocation in 3e-3 (Phase 3e-2b).
    TextureMipCountExceeded {
        /// The on-wire `i32` mip count (may be negative).
        count: i32,
        /// The cap (`MAX_MIP_COUNT`).
        cap: i32,
    },
    /// A `UTexture2D`'s `FOptTexturePlatformData::NumMipsInTail` exceeds
    /// `MAX_MIPS_IN_TAIL` (Phase 3e-2b).
    TextureMipsInTailExceeded {
        /// The on-wire `u32` count.
        count: u32,
        /// The cap (`MAX_MIPS_IN_TAIL`).
        cap: u32,
    },
    /// An `FVirtualTextureBuiltData::NumLayers` exceeds the engine's
    /// `VIRTUALTEXTURE_DATA_MAXLAYERS` (8). Bounds the fixed-length
    /// `LayerTypes` / `LayerFallbackColors` arrays (Phase 3e-VT-b1).
    VirtualTextureLayerCountExceeded {
        /// The on-wire `u32` layer count.
        count: u32,
        /// The cap (8).
        cap: u32,
    },
    /// An `FVirtualTextureBuiltData` counted array (a dispatch `u32[]` or a
    /// `TileOffsetData` record count) is negative or exceeds its cap — an
    /// allocation-bomb guard on attacker-controlled wire counts
    /// (Phase 3e-VT-b1).
    VirtualTextureArrayCountExceeded {
        /// Which counted array's prefix was out of range.
        field: AssetWireField,
        /// The on-wire `i32` count (may be negative).
        count: i32,
        /// The cap that was exceeded.
        cap: i32,
    },
    /// A `UTexture2D`'s `FSharedImage` (CPU-copy) `RawDataLen` is
    /// negative or exceeds `MAX_CPU_COPY_RAW_DATA_LEN`. The inline
    /// decoded-copy payload is attacker-controllable (Phase 3e-2b).
    TextureCpuCopyDataLenExceeded {
        /// The on-wire `i64` length (may be negative).
        len: i64,
        /// The cap (`MAX_CPU_COPY_RAW_DATA_LEN`).
        cap: u64,
    },
    /// A `UTexture`'s leading `FStripDataFlags` indicate editor data is
    /// **not** stripped — i.e. the package carries editor-only texture
    /// source/bulk data. paksmith reads cooked content only (pak /
    /// IoStore containers hold cooked assets); an unstripped texture is
    /// out-of-domain input rather than something to parse (Phase 3e-3
    /// segment-2 entry).
    TextureEditorDataNotStripped,
    /// A `UTexture2D` has no cooked `FTexturePlatformData`: either the
    /// owner-level `bCooked` flag is `false`, or the
    /// `DeserializeCookedPlatformData` loop opens with a `None`
    /// `pixelFormatName` (empty platform-data set). paksmith's domain is
    /// cooked textures; both are out-of-domain (Phase 3e-3 segment-2
    /// entry / platform-data key).
    TextureNotCooked,
    /// A `UTexture2D` owner-level `u32`-encoded bool (`bCooked` /
    /// `bSerializeMipData`) is neither `0` nor `1`. CUE4Parse's
    /// `ReadBoolean` rejects such values; paksmith does too, since a
    /// non-bool here is the earliest sign the segment-2 entry layout has
    /// desynced (Phase 3e-3 segment-2 entry). `field` is
    /// [`AssetWireField::TextureOwnerCooked`] /
    /// [`AssetWireField::TextureSerializeMipData`].
    TextureInvalidCookedBool {
        /// Which owner-level flag.
        field: AssetWireField,
        /// The on-wire `u32` value (not `0` or `1`).
        value: u32,
    },
    /// A `UTexture2D`'s `PixelFormat` (the `EPixelFormat` name, e.g.
    /// `"PF_DXT5"`) is not one paksmith can decode. Covers both genuinely
    /// unknown names and known-but-not-yet-decodable formats (paksmith adds
    /// decoders per family across Phase 3e).
    UnsupportedPixelFormat {
        /// The `EPixelFormat` variant name from the wire.
        name: String,
    },
    /// A texture mip's encoded byte length does not match the size implied
    /// by `(width, height, pixel_format)` — `width × height × bytes_per_pixel`
    /// for uncompressed formats. A mismatch means corrupt / version-skewed
    /// wire data or a wrong format dispatch (Phase 3e-4).
    TextureMipSizeMismatch {
        /// Expected encoded byte length for the format + dimensions.
        expected: u64,
        /// Actual encoded byte length supplied.
        actual: usize,
    },
    /// A multidim texture's slice count is unusable for export
    /// composition: a `TextureCube` whose `PackedData` slice count (with
    /// the overlapping `HasCpuCopy` bit masked) is not exactly 6, or a
    /// `Texture2DArray` / `VolumeTexture` whose exported mip has a zero
    /// `SizeZ` (no layers/depth to compose). Out-of-spec wire data —
    /// fail closed rather than mis-slice the mip bulk bytes (#648).
    TextureSliceCountInvalid {
        /// The texture class family (`"TextureCube"`, `"Texture2DArray"`,
        /// or `"VolumeTexture"`).
        kind: &'static str,
        /// The offending slice count.
        count: u32,
    },
    /// A texture mip's decoded RGBA8 buffer (`width × height × 4`) would
    /// exceed `MAX_DECODED_TEXTURE_BYTES` (the crate-private per-call decode
    /// cap, 1 GiB) — a corrupt dimension driving an over-large decode buffer
    /// (also covers `u64` overflow on the `width × height × 4` product).
    /// Phase 3e-4.
    DecodedTextureBytesExceeded {
        /// The would-be decoded byte count (`u64::MAX` when the product
        /// overflowed).
        bytes: u64,
        /// The cap (`MAX_DECODED_TEXTURE_BYTES`).
        cap: u64,
    },
    /// A block-compressed texture decoder rejected the mip's encoded bytes.
    /// Phase 3e-6 introduced this for the fallible `texture2ddecoder` ASTC /
    /// ETC path (`bcdec_rs` for BC is infallible); `reason` is the decoder
    /// library's own message. Through `decode_mip` this is a defensive
    /// backstop — the encoded length is validated and the output buffer sized
    /// before the call — but a future decoder rejecting malformed block bytes
    /// would surface here.
    PixelFormatDecodeFailed {
        /// The `EPixelFormat` variant name (e.g. `"PF_ASTC_6x6"`).
        format: String,
        /// The decoder library's failure message.
        reason: String,
    },
    /// A vertex-buffer `Stride` was not in the codec's allow-list
    /// (`{12, 24}` for `FPositionVertexBuffer`, `{4}` for `FColorVertexBuffer`)
    /// — Phase 3g render data.
    VertexBufferStrideInvalid {
        /// The field whose stride was invalid.
        field: AssetWireField,
        /// The on-wire stride.
        observed: i32,
        /// The allowed strides, e.g. `"12 or 24"`.
        allowed: &'static str,
    },
    /// `FStaticMeshVertexBuffer::NumTexCoords` was outside the wire-imposed
    /// `1..=4` range (`vertex-formats.md` §Caps) — Phase 3g render data.
    MeshNumTexCoordsOob {
        /// The on-wire `NumTexCoords`.
        observed: i32,
    },
    /// `FRawStaticIndexBuffer::elementSize` was not `1` (the only value emitted
    /// by `ReadBulkArray<byte>`) — Phase 3g render data.
    IndexBufferElementSizeInvalid {
        /// The on-wire element size.
        observed: i32,
    },
    /// `FRawStaticIndexBuffer::byteCount` was not a whole multiple of the index
    /// size (2 or 4) — corrupt index payload (Phase 3g render data).
    IndexBufferByteCountMismatch {
        /// The on-wire byte count.
        byte_count: i32,
        /// The per-index size (2 for 16-bit, 4 for 32-bit).
        index_size: u32,
    },
    /// An `FStaticMeshLODResources` position-buffer vertex count did not match
    /// the normal/tangent-buffer vertex count — Phase 3g render data.
    MeshVertexBufferLengthMismatch {
        /// `FPositionVertexBuffer::NumVertices`.
        positions: u32,
        /// `FStaticMeshVertexBuffer` decoded vertex count.
        tangents: u32,
    },
    /// A mesh `BulkSerialize` array's `elementCount` header disagreed with the
    /// count derived from the surrounding metadata (the oracle throws on the
    /// same mismatch). Covers the `FStaticMeshVertexBuffer` tangent / UV arrays
    /// (vs `NumVertices` / `texCoordNumVerts × NumTexCoords`) and the per-LOD
    /// `FColorVertexBuffer` count (vs the position count) — Phase 3g render data.
    MeshBulkArrayCountMismatch {
        /// Which bulk array's header disagreed.
        field: AssetWireField,
        /// The count the surrounding metadata implies.
        expected: u32,
        /// The `elementCount` the bulk header carried.
        observed: u32,
    },
    /// `FReferenceSkeleton::FinalRefBoneInfo` bone-count prefix was negative —
    /// Phase 3h skeletal mesh.
    SkeletonBoneCountNegative {
        /// The on-wire bone count.
        count: i32,
    },
    /// `FReferenceSkeleton` bone count exceeded the `MAX_BONES_PER_SKELETON`
    /// cap (the 16-bit bone-index ceiling) — Phase 3h skeletal mesh.
    SkeletonBoneCountExceeded {
        /// The on-wire bone count.
        count: i64,
        /// The enforced cap.
        cap: usize,
    },
    /// `FReferenceSkeleton::FinalRefBonePose` or `FinalNameToIndexMap` length
    /// disagreed with the `FinalRefBoneInfo` bone count — Phase 3h skeletal mesh.
    SkeletonArrayLengthMismatch {
        /// Which parallel array's count disagreed (`"FinalRefBonePose"` /
        /// `"FinalNameToIndexMap"`).
        which: &'static str,
        /// The on-wire count.
        got: i64,
        /// The `FinalRefBoneInfo` bone count it had to equal.
        expected: usize,
    },
    /// An `FMeshBoneInfo::ParentIndex` was neither root (`-1`) nor a
    /// strictly-earlier bone — rejects cycles and forward references (Phase 3h
    /// skeletal mesh).
    BoneParentIndexInvalid {
        /// The bone's own index.
        bone: usize,
        /// The invalid parent index it carried.
        parent: i32,
    },
    /// A `FReferenceSkeleton::FinalNameToIndexMap` value was outside
    /// `[0, bone_count)` — Phase 3h skeletal mesh.
    NameToIndexValueOob {
        /// The on-wire map value.
        value: i32,
        /// The `FinalRefBoneInfo` bone count.
        bone_count: usize,
    },
    /// An `FSkelMeshSection::MaxBoneInfluences` was negative or exceeded the
    /// `MAX_INFLUENCES_PER_VERTEX` cap — Phase 3h skeletal mesh. The `i32` count
    /// is checked before any consumer treats it as a per-vertex influence width.
    SectionInfluenceCountInvalid {
        /// The on-wire `i32` value (may be negative).
        count: i32,
        /// The enforced cap.
        cap: usize,
    },
    /// An `FSkelMeshSection` `i32` count prefix was negative — a
    /// sign-extension attack or corrupt asset. `field` names which prefix
    /// (`"NumTriangles"`, `"NumVertices"`, …) so triage points at the right
    /// read site — Phase 3h skeletal mesh.
    SectionCountNegative {
        /// Which `i32` count prefix was negative.
        field: &'static str,
        /// The raw on-wire `i32` count.
        count: i32,
    },
    /// An `FMultisizeIndexContainer::DataSize` byte was neither `2` (u16
    /// indices) nor `4` (u32 indices) — Phase 3h skeletal mesh. NOTE: this is
    /// STRICTER than CUE4Parse, which treats any `DataSize != 2` as 4-byte; we
    /// reject the ambiguous value outright so a corrupt byte can't silently
    /// widen the index stride.
    MultisizeIndexDataSizeInvalid {
        /// The on-wire `DataSize` byte (must be 2 or 4).
        data_size: u8,
    },
    /// The `USkeletalMesh` segment-2 cursor failed to land on the export
    /// payload end after iterating the inlined LODs + the post-loop tail —
    /// Phase 3h skeletal mesh. Raised by the `BuffersSize`-seek bound (a
    /// hostile / wrong size would seek past `total_len`) and by the
    /// cursor-landing sentinel (the LODs + tail did not consume exactly the
    /// payload). Degrades the asset to a generic property bag.
    SkeletalLodCursorDesync {
        /// The cursor position at the point of detection.
        position: u64,
        /// The expected landing offset (the export payload `total_len`).
        expected: u64,
    },
}

impl fmt::Display for AssetParseFault {
    #[allow(
        clippy::too_many_lines,
        reason = "single match over a closed, wire-stable variant set; splitting would harm readability and break the 1:1 variant→arm mapping that wire-stable Display tests rely on"
    )]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { observed, expected } => write!(
                f,
                "invalid uasset magic: observed {observed:#010x}, expected {expected:#010x}"
            ),
            Self::UnsupportedLegacyFileVersion { version } => write!(
                f,
                "unsupported legacy file version {version} \
                 (paksmith Phase 2a accepts -7, -8, and -9)"
            ),
            Self::UncookedAsset {
                package_flags,
                file_version_ue4,
            } => write!(
                f,
                "uncooked asset (package_flags=0x{package_flags:08x}, file_version_ue4={file_version_ue4}); \
                 paksmith requires PKG_FilterEditorOnly to be set on assets at \
                 FileVersionUE4 >= 520"
            ),
            Self::UnsupportedFileVersionUE4 { version, minimum } => write!(
                f,
                "unsupported FileVersionUE4 {version} (minimum {minimum})"
            ),
            Self::UnversionedPackage {
                legacy_file_version,
            } => write!(
                f,
                "unversioned package (legacy file version {legacy_file_version}): its summary \
                 records no object version"
            ),
            Self::UnsupportedFileVersionUE5 {
                version,
                first_unsupported,
            } => write!(
                f,
                "unsupported FileVersionUE5 {version} (paksmith supports up to {})",
                first_unsupported - 1
            ),
            Self::DataResourceIndexOob { index, entry_count } => write!(
                f,
                "bulk-data resource index {index} is out of range for the \
                 {entry_count}-entry FObjectDataResource table"
            ),
            Self::BoundsExceeded {
                field,
                value,
                limit,
                unit,
            } => {
                write!(f, "{field} {value} exceeds maximum {limit} {unit}")
            }
            Self::InvalidOffset {
                field,
                offset,
                asset_size,
            } => write!(
                f,
                "{field} offset {offset} out of bounds (asset size {asset_size})"
            ),
            Self::NegativeValue { field, value } => write!(f, "{field} value {value} is negative"),
            Self::PackageIndexOob {
                field,
                index,
                table_size,
            } => write!(
                f,
                "{field} {index} out of bounds (table has {table_size} entries)"
            ),
            Self::PackageIndexUnderflow { field } => write!(
                f,
                "{field} value was i32::MIN (structurally undecodable as PackageIndex)"
            ),
            Self::UnsupportedCompressionInSummary { site, observed } => write!(
                f,
                "unsupported in-summary compression: {site} = {observed} (modern UE writers emit 0)"
            ),
            Self::FStringMalformed { kind } => write!(f, "{kind}"),
            Self::U64ExceedsPlatformUsize { field, value } => {
                write!(f, "{field} value {value} exceeds platform usize")
            }
            Self::AllocationFailed {
                context,
                requested,
                source,
            } => write!(
                f,
                "could not reserve {requested} {unit} for {context}: {source}",
                unit = context.unit(),
            ),
            Self::U64ArithmeticOverflow { operation } => {
                write!(f, "u64 arithmetic overflow during {operation}")
            }
            Self::UnexpectedEof { field } => {
                write!(f, "unexpected EOF reading {field}")
            }
            Self::InvalidBool32 { field, observed } => write!(
                f,
                "{field} bool32 value {observed} is not 0 or 1 (CUE4Parse's \
                 FArchive.ReadBoolean rejects any other value)"
            ),
            Self::UnversionedWithoutMappings => f.write_str(
                "asset has PKG_UnversionedProperties but no .usmap mappings were provided",
            ),
            Self::UnversionedTypeNotSupported {
                type_byte,
                property_name,
            } => write!(
                f,
                "unversioned property `{property_name}` has unsupported type byte {type_byte} \
                 (this property type is not yet decoded in unversioned mode)",
                property_name = clamp(property_name),
            ),
            Self::UnversionedSchemaMissing { class_name } => write!(
                f,
                "no unversioned schema found for class `{class_name}`, or one with no properties \
                 (its values cannot be decoded without them; supply a .usmap that lists them)",
                class_name = clamp(class_name),
            ),
            Self::UnversionedSlotUnmapped { class_name, slot } => write!(
                f,
                "unversioned slot {slot} of class `{class_name}` has a value but no .usmap \
                 entry (the mappings are likely for another build of the game)",
                class_name = clamp(class_name),
            ),
            Self::UnversionedNativeStructUnsupported { struct_name } => write!(
                f,
                "unversioned struct `{struct_name}` has an engine binary layout \
                 that is not yet decoded in unversioned mode",
                struct_name = clamp(struct_name),
            ),
            Self::UnversionedValueBudgetExceeded { limit } => write!(
                f,
                "unversioned values decoded from one package exceeded limit {limit}"
            ),
            Self::ArrayOfStructHeaderMissing { array_name } => write!(
                f,
                "array `{array_name}` declared inner_type=StructProperty but the \
                 inner-array-tag-info header is a (0, 0) None-terminator (asset \
                 is malformed or the outer tag's inner_type is wrong)",
                array_name = clamp(array_name),
            ),
            Self::ArrayOfStructHeaderTypeMismatch {
                array_name,
                got_type,
            } => write!(
                f,
                "array `{array_name}` declared inner_type=StructProperty but the \
                 inline header's type_name is `{got_type}` — header would consume \
                 the wrong extras byte count and desynchronize the cursor",
                array_name = clamp(array_name),
                got_type = clamp(got_type),
            ),
            Self::PropertyTagSizeMismatch {
                expected_end,
                actual_pos,
            } => write!(
                f,
                "property tag size mismatch: expected cursor at {expected_end}, \
                 was at {actual_pos}"
            ),
            Self::PropertyDepthExceeded { depth, limit } => {
                write!(f, "property depth {depth} exceeds limit {limit}")
            }
            Self::PropertyTagCountExceeded { limit } => {
                write!(
                    f,
                    "property tag count exceeded limit {limit} (missing None terminator?)"
                )
            }
            Self::DerivedStringBudgetExceeded { limit } => {
                write!(
                    f,
                    "copied names and paths exceeded the per-package budget of {limit} bytes"
                )
            }
            Self::CollectionElementCountExceeded {
                collection,
                count,
                limit,
            } => {
                write!(f, "{collection} element count {count} exceeds cap {limit}")
            }
            Self::TextHistoryUnsupportedInElement { history_type } => write!(
                f,
                "text history type {history_type} is not supported in this \
                 context (no tag size available to skip it)"
            ),
            Self::TextFormatArgUnsupported { arg_type } => write!(
                f,
                "FText format-argument type {arg_type} is not supported \
                 (Gender and unknown argument types fail closed)"
            ),
            Self::UnsupportedSoftObjectPathLayout { ue5_version } => write!(
                f,
                "unsupported index-serialized FSoftObjectPath at UE5 version \
                 {ue5_version}: the leading slot is an i32 index into the \
                 summary's SoftObjectPaths list (paksmith decodes the inline \
                 FTopLevelAssetPath form, not the index-list indirection)"
            ),
            Self::MissingCompanionFile { kind } => {
                write!(f, "missing required .{kind} companion file")
            }
            Self::SplitAssetSizeMismatch {
                uasset_len,
                total_header_size,
            } => write!(
                f,
                "split-asset size invariant violated: uasset length {uasset_len} \
                 != total_header_size {total_header_size}"
            ),
            Self::BulkDataOffsetOob {
                tier,
                offset,
                size,
                file_size,
            } => write!(
                f,
                "bulk-data record overruns {tier} source: offset {offset} + size {size} \
                 > file size {file_size}"
            ),
            Self::BulkDataOffsetFixupOverflow { offset, fixup } => write!(
                f,
                "bulk-data offset fix-up overflowed: {offset} + {fixup} > i64::MAX"
            ),
            Self::BulkDataEndOffsetOverflow { offset, size } => write!(
                f,
                "bulk-data end-of-payload computation overflowed: resolved offset {offset} \
                 + size {size} > u64::MAX"
            ),
            Self::BulkDataSizeExceeded { size, cap } => {
                // Site-neutral label: `size` is SizeOnDisk at the
                // read-side cap but ElementCount's decompressed claim
                // at the decompression boundary (see the variant doc).
                write!(f, "bulk-data size claim {size} exceeds cap {cap}")
            }
            Self::BulkDataCompressedSizeExceeded { size, cap } => write!(
                f,
                "compressed bulk-data SizeOnDisk {size} exceeds compressed cap {cap}"
            ),
            Self::BulkDataElementCountNegative { count } => write!(
                f,
                "bulk-data ElementCount {count} is negative (sign-extension or corrupt asset)"
            ),
            Self::BulkDataRecordsExceeded { count, cap } => write!(
                f,
                "export has {count} FByteBulkData records, exceeds cap {cap}"
            ),
            Self::BulkDataPackageBudgetExceeded { resolved, cap } => write!(
                f,
                "cumulative bulk-data bytes resolved ({resolved}) exceeds per-package cap ({cap})"
            ),
            Self::BulkDataNoTierFlag { flags } => write!(
                f,
                "BulkDataFlags 0x{flags:08x} sets no tier-routing bit \
                 (need PayloadAtEndOfFile=0x01 or PayloadInSeperateFile=0x100)"
            ),
            #[allow(deprecated, reason = "the retired variant keeps its Display")]
            Self::BulkDataConflictingTierFlags { flags } => write!(
                f,
                "BulkDataFlags 0x{flags:08x} sets both PayloadAtEndOfFile=0x01 \
                 and PayloadInSeperateFile=0x100; exactly one tier-routing bit is required"
            ),
            Self::BulkDataDecompressLengthMismatch { expected, actual } => write!(
                f,
                "zlib bulk-data framing summary claims {actual} decompressed bytes; \
                 record ElementCount claims {expected}"
            ),
            Self::UnknownBulkDataFlags { bits } => write!(
                f,
                "BulkDataFlags carries unknown bits 0x{bits:08x} \
                 (allocated bits: 0-18, 28-30; bits 19-27 and 31 are reserved)"
            ),
            Self::UnsupportedBulkCompression { method } => write!(
                f,
                "bulk-data compression method {method} is not yet supported"
            ),
            Self::BulkDataCompressionDecodeFailed { method, reason } => {
                write!(f, "bulk-data {method} decode failed: {reason}")
            }
            Self::BulkDataChunkSizeTooSmall {
                chunk_size,
                chunk_count,
                minimum,
            } => write!(
                f,
                "zlib bulk-data framing claims {chunk_count} chunks at chunk size {chunk_size}; \
                 a record of more than one chunk needs a chunk size of at least {minimum}"
            ),
            Self::BulkDataCompanionTooLarge { kind, size, cap } => {
                write!(f, ".{kind} companion file size {size} exceeds cap {cap}")
            }
            Self::BulkDataParseReadsExceedSource {
                tier,
                charged,
                source_len,
            } => write!(
                f,
                "bulk-data records resolved while parsing charged {charged} bytes against \
                 a {source_len}-byte {tier} source; records name overlapping or repeated regions"
            ),
            Self::BulkDataExportReadsExceedSource {
                tier,
                charged,
                source_len,
            } => write!(
                f,
                "one export's bulk-data records charged {charged} bytes against a \
                 {source_len}-byte {tier} source; records name overlapping or repeated regions"
            ),
            Self::TypedStructTrailingBytes {
                struct_name,
                trailing,
            } => write!(
                f,
                "typed-struct decoder {struct_name} finished {trailing} bytes \
                 before expected_end (version mismatch — wire layout has \
                 trailing fields the decoder doesn't know about)"
            ),
            Self::TypedStructOverrun {
                struct_name,
                overrun,
            } => write!(
                f,
                "typed-struct decoder {struct_name} overran expected_end by \
                 {overrun} bytes (consumed bytes belonging to the next property — \
                 property tree bounds are corrupted)"
            ),
            Self::DataTableRowCountExceeded { count, cap } => {
                write!(f, "DataTable NumRows {count} exceeds cap {cap}")
            }
            Self::DataTableRowCountNegative { count } => write!(
                f,
                "DataTable NumRows {count} is negative (sign-extension or corrupt asset)"
            ),
            Self::TextureDimensionExceeded { field, value, cap } => {
                write!(f, "Texture {field} {value} out of range [0, {cap}]")
            }
            Self::TextureDerivedDataNotAvailable => write!(
                f,
                "Texture platform data lives in the editor-only derived-data cache \
                 (bUsingDerivedData set); mip chain is not recoverable from the cooked asset"
            ),
            Self::TextureMipCountExceeded { count, cap } => {
                write!(f, "Texture mip count {count} out of range [0, {cap}]")
            }
            Self::TextureMipsInTailExceeded { count, cap } => {
                write!(f, "Texture NumMipsInTail {count} exceeds cap {cap}")
            }
            Self::VirtualTextureLayerCountExceeded { count, cap } => {
                write!(f, "Virtual texture NumLayers {count} exceeds cap {cap}")
            }
            Self::VirtualTextureArrayCountExceeded { field, count, cap } => {
                write!(
                    f,
                    "Virtual texture {field} count {count} out of range [0, {cap}]"
                )
            }
            Self::TextureCpuCopyDataLenExceeded { len, cap } => {
                write!(
                    f,
                    "Texture CPU-copy RawDataLen {len} out of range [0, {cap}]"
                )
            }
            Self::TextureEditorDataNotStripped => write!(
                f,
                "Texture editor data is not stripped (uncooked or editor asset); \
                 paksmith reads cooked content only"
            ),
            Self::TextureNotCooked => write!(
                f,
                "Texture has no cooked platform data (owner bCooked is false \
                 or the cooked platform-data loop is empty)"
            ),
            Self::TextureInvalidCookedBool { field, value } => {
                write!(
                    f,
                    "Texture {field} has invalid bool value {value} (expected 0 or 1)"
                )
            }
            Self::UnsupportedPixelFormat { name } => {
                write!(
                    f,
                    "Texture pixel format `{name}` is not supported (no decoder)",
                    name = clamp(name),
                )
            }
            Self::TextureMipSizeMismatch { expected, actual } => write!(
                f,
                "Texture mip encoded size {actual} does not match the {expected} bytes \
                 implied by its dimensions and pixel format"
            ),
            Self::TextureSliceCountInvalid { kind, count } => write!(
                f,
                "Texture slice count {count} is invalid for {kind} export composition \
                 (a cube must have exactly 6 faces; an array/volume mip at least 1 slice)"
            ),
            Self::DecodedTextureBytesExceeded { bytes, cap } => {
                write!(f, "Texture decoded RGBA size {bytes} exceeds cap {cap}")
            }
            Self::PixelFormatDecodeFailed { format, reason } => write!(
                f,
                "Texture pixel format `{format}` block decode failed: {reason}",
                format = clamp(format),
            ),
            Self::VertexBufferStrideInvalid {
                field,
                observed,
                allowed,
            } => write!(
                f,
                "{field} stride {observed} is invalid (expected {allowed})"
            ),
            Self::MeshNumTexCoordsOob { observed } => write!(
                f,
                "FStaticMeshVertexBuffer NumTexCoords {observed} out of range 1..=4"
            ),
            Self::IndexBufferElementSizeInvalid { observed } => write!(
                f,
                "FRawStaticIndexBuffer elementSize {observed} invalid (expected 1)"
            ),
            Self::IndexBufferByteCountMismatch {
                byte_count,
                index_size,
            } => write!(
                f,
                "FRawStaticIndexBuffer byteCount {byte_count} is not a multiple of index size {index_size}"
            ),
            Self::MeshVertexBufferLengthMismatch {
                positions,
                tangents,
            } => write!(
                f,
                "FStaticMeshLODResources position count {positions} != tangent-basis count {tangents}"
            ),
            Self::MeshBulkArrayCountMismatch {
                field,
                expected,
                observed,
            } => write!(
                f,
                "mesh bulk array {field} element count {observed} != expected {expected}"
            ),
            Self::SkeletonBoneCountNegative { count } => {
                write!(f, "skeleton bone count {count} is negative")
            }
            Self::SkeletonBoneCountExceeded { count, cap } => {
                write!(f, "skeleton bone count {count} exceeds cap {cap}")
            }
            Self::SkeletonArrayLengthMismatch {
                which,
                got,
                expected,
            } => write!(
                f,
                "skeleton array length {got} does not match bone count {expected} ({which})"
            ),
            Self::BoneParentIndexInvalid { bone, parent } => write!(
                f,
                "bone {bone} parent index {parent} is invalid (must be -1 or < {bone})"
            ),
            Self::NameToIndexValueOob { value, bone_count } => write!(
                f,
                "name-to-index map value {value} out of range for {bone_count} bones"
            ),
            Self::SectionInfluenceCountInvalid { count, cap } => write!(
                f,
                "section max bone influences {count} is invalid (must be 0..={cap})"
            ),
            Self::SectionCountNegative { field, count } => {
                write!(f, "section count {count} is negative ({field})")
            }
            Self::MultisizeIndexDataSizeInvalid { data_size } => {
                write!(
                    f,
                    "multisize index data size {data_size} is invalid (must be 2 or 4)"
                )
            }
            Self::SkeletalLodCursorDesync { position, expected } => write!(
                f,
                "skeletal LOD cursor desync at {position}, expected payload end {expected}"
            ),
        }
    }
}

/// Wire-format field names referenced by [`AssetParseFault`] variants.
///
/// Closed set: each variant maps 1:1 to a specific UE on-disk field.
/// `Display` renders the snake_case name operators see in error messages.
/// `#[non_exhaustive]` so 2b–2e can extend the set without source breakage
/// in downstream `match` arms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AssetWireField {
    /// `FPackageFileSummary::NameCount`.
    NameCount,
    /// `FPackageFileSummary::NameOffset`.
    NameOffset,
    /// `FPackageFileSummary::ImportCount`.
    ImportCount,
    /// `FPackageFileSummary::ImportOffset`.
    ImportOffset,
    /// `FPackageFileSummary::ExportCount`.
    ExportCount,
    /// `FPackageFileSummary::ExportOffset`.
    ExportOffset,
    /// `FPackageFileSummary::TotalHeaderSize`.
    TotalHeaderSize,
    /// `FPackageFileSummary::CustomVersionContainer` element count.
    CustomVersionCount,
    /// `FObjectImport::OuterIndex` package-index slot.
    ImportOuterIndex,
    /// `FObjectExport::ClassIndex` package-index slot.
    ExportClassIndex,
    /// `FObjectExport::SuperIndex` package-index slot.
    ExportSuperIndex,
    /// `FObjectExport::OuterIndex` package-index slot.
    ExportOuterIndex,
    /// `FObjectExport::TemplateIndex` package-index slot.
    ExportTemplateIndex,
    /// `FObjectExport::SerialOffset`.
    ExportSerialOffset,
    /// `FObjectExport::SerialSize`.
    ExportSerialSize,
    /// The sum of every export's `SerialSize`, which can only pass the
    /// bytes the exports address (the `.uasset`, plus the `.uexp` when
    /// they reach into it) when export ranges overlap.
    ExportSerialSizeTotal,
    /// An FName index referenced anywhere in the header (import/export
    /// name slot, custom-version name, folder name, etc.).
    NameIndex,
    /// `FPackageFileSummary::GenerationCount` (an `i32` count for the
    /// `FGenerationInfo` array; rows are discarded by paksmith).
    GenerationCount,
    /// `FPackageFileSummary::AdditionalPackagesToCookCount` (an `i32`
    /// count for the `additional_packages_to_cook` FString array; rows
    /// are discarded by paksmith).
    AdditionalPackagesToCookCount,
    /// One FString entry in `FPackageFileSummary::AdditionalPackagesToCook`
    /// — read-and-discard. Surfaced by the internal `skip_asset_fstring`
    /// helper on a length-envelope rejection or short payload read (#372).
    AdditionalPackagesToCookEntry,
    /// `FPackageFileSummary::ChunkIdCount` (an `i32` count for the
    /// chunk-ids `i32` array; rows are discarded by paksmith).
    ChunkIdCount,
    /// The UE 5.2+ object data-resource table (version/entry reads). #642.
    DataResourceTable,
    /// The data-resource table's `i32` entry count. #642.
    DataResourceCount,
    /// An indexed bulk record's `i32` data-resource index. #642.
    DataResourceIndex,
    /// `FObjectExport::bForcedExport` — UE bool32.
    ExportForcedExport,
    /// `FObjectExport::bNotForClient` — UE bool32.
    ExportNotForClient,
    /// `FObjectExport::bNotForServer` — UE bool32.
    ExportNotForServer,
    /// `FObjectExport::bIsInheritedInstance` — UE bool32 (UE5 >= 1006).
    ExportIsInheritedInstance,
    /// `FObjectExport::bNotAlwaysLoadedForEditorGame` — UE bool32.
    ExportNotAlwaysLoadedForEditorGame,
    /// `FObjectExport::bIsAsset` — UE bool32.
    ExportIsAsset,
    /// `FObjectExport::bGeneratePublicHash` — UE bool32 (UE5 >= 1003).
    ExportGeneratePublicHash,
    /// `FObjectImport::bImportOptional` — UE bool32 (UE5 >= 1003).
    ImportOptional,
    /// `FPropertyTag::Name` — the on-wire (index, number) FName pair
    /// identifying the property.
    PropertyTagName,
    /// `FPropertyTag::Type` — the on-wire type-name FName pair.
    PropertyTagType,
    /// `FPropertyTag::Size` — the serialized value size in bytes.
    PropertyTagSize,
    /// `FPropertyTag::ArrayIndex` — the array element index.
    PropertyTagArrayIndex,
    /// `FPropertyTag::StructName` — the struct type FName
    /// (StructProperty only).
    PropertyTagStructName,
    /// `FPropertyTag::EnumName` — the enum type FName
    /// (ByteProperty / EnumProperty).
    PropertyTagEnumName,
    /// `FPropertyTag::InnerType` — the inner element type FName
    /// (ArrayProperty / SetProperty / MapProperty key).
    PropertyTagInnerType,
    /// `FPropertyTag::ValueType` — the value type FName
    /// (MapProperty value).
    PropertyTagValueType,
    /// `FPropertyTag::BoolVal` — the u8 value for `BoolProperty`
    /// (carried in the tag header).
    PropertyTagBoolVal,
    /// `FPropertyTag::StructGuid` — the 16-byte struct-type GUID
    /// (StructProperty only).
    PropertyTagStructGuid,
    /// `FPropertyTag::HasPropertyGuid` — the u8 flag indicating
    /// whether a per-property GUID follows.
    PropertyTagHasGuid,
    /// The `u8 EPropertyTagExtension` flags byte (UE5 >= 1011) and its
    /// conditional OverridableInformation payload. #643.
    PropertyTagExtension,
    /// The per-object `u8 EClassSerializationControlExtension` byte
    /// (UE5 >= 1011) before an export root's tagged stream, and its
    /// conditional operation byte. #643.
    ClassSerializationControl,
    /// The `u8 EPropertyTagFlags` byte of a UE5 >= 1012 property tag.
    /// #643.
    PropertyTagFlags,
    /// The UE 5.4+ cooked `USoundWave` cue-point array (i32 count +
    /// struct bodies in the export's property encoding). #643.
    SoundWaveCuePoints,
    /// `FPropertyTag::PropertyGuid` — the 16-byte trailing GUID
    /// (present only when `HasPropertyGuid != 0`).
    PropertyTagGuid,
    /// `FText::history_type` discriminant byte.
    FTextHistoryType,
    /// Any FText body field (namespace, key, source_string) — used
    /// for `UnexpectedEof` when reading the text body.
    FTextField,
    /// `ArrayProperty` on-wire element count (`i32`).
    ArrayElementCount,
    /// `MapProperty` on-wire entry count (`i32`, after `num_to_remove`).
    MapEntryCount,
    /// `SetProperty` on-wire element count (`i32`, after `num_to_remove`).
    SetElementCount,
    /// `MapProperty` `num_to_remove` prefix (`i32`, read and discarded).
    MapNumToRemove,
    /// `SetProperty` `num_to_remove` prefix (`i32`, read and discarded).
    SetNumToRemove,
    /// Bytes of one Array element value (post-header, primitive payload).
    ArrayElementBody,
    /// Bytes of one Map entry's key value.
    MapKey,
    /// Bytes of one Map entry's value payload.
    MapValue,
    /// Bytes of one Set element value.
    SetElement,
    /// The first slot of an `FSoftObjectPath` payload — the `(index,
    /// number)` FName pair naming the asset (UE4 and UE5 < 1007 shape).
    SoftObjectAssetPath,
    /// The `i32` package index in an `ObjectProperty` payload.
    ObjectPropertyIndex,
    /// The `(index, number)` FName pair stored in an `EnumProperty` collection element.
    EnumElementFName,
    /// Byte size of the `.uexp` companion file slice passed to
    /// [`Package::read_from`](crate::asset::Package::read_from). Capped
    /// by [`MAX_UEXP_SIZE`](crate::asset::package::MAX_UEXP_SIZE) at
    /// the stitch boundary; oversized values surface as
    /// [`AssetParseFault::BoundsExceeded`] before any allocation runs.
    UexpSize,
    /// A u16 fragment in an `FUnversionedHeader`.
    UnversionedFragment,
    /// One of the zero-mask bytes trailing an `FUnversionedHeader`.
    UnversionedZeroMask,
    /// A serialised primitive value in an unversioned property stream
    /// (bool / int / uint / float / double / byte / enum-ordinal / etc.).
    UnversionedValue,
    /// `FByteBulkData::BulkDataFlags` — the 4-byte u32 bitfield at
    /// the start of every record (Phase 3b).
    BulkDataFlags,
    /// `FByteBulkData::ElementCount` — i32 or i64 (gated by
    /// `BULKDATA_Size64Bit`); rejected when negative.
    BulkDataElementCount,
    /// `FByteBulkData::SizeOnDisk` — u32 or u64 (gated by
    /// `BULKDATA_Size64Bit`); capped per the cap chain.
    BulkDataSizeOnDisk,
    /// `FByteBulkData::OffsetInFile` — i64 (UE 4.14+ floor, always
    /// 8 bytes per paksmith's accepted version range).
    BulkDataOffsetInFile,
    /// The 2-byte ushort that trails `OffsetInFile` when
    /// `BULKDATA_BadDataVersion` is set; discarded and the flag is
    /// cleared after reading.
    BulkDataBadDataVersionTail,
    /// The duplicate-record block trailing `OffsetInFile` when
    /// `BULKDATA_DuplicateNonOptionalPayload` is set; consumed and
    /// discarded (the primary record's payload is what's used).
    BulkDataDuplicateBlock,
    /// The in-stream inline payload bytes (`SizeOnDisk` long) captured when a
    /// record is `payload_is_inline`; surfaces a truncated payload as EOF.
    BulkDataInlinePayload,
    /// One component (e.g. x / y / z / w / pitch / yaw / roll) of
    /// a Phase 3c typed-struct decoder's per-element read. The
    /// `struct_name` carries the decoder identity so operators
    /// see precisely which decoder hit EOF (e.g.
    /// `typed_struct_component(FVector)` vs `(FQuat)`).
    ///
    /// Neutral across the vector-family decoders (FVector,
    /// FVector2D, FVector4, FRotator, FQuat, etc.). Mirrors the
    /// payload-carrying shape of
    /// `AssetParseFault::TypedStructTrailingBytes` /
    /// `TypedStructOverrun` — same `struct_name: &'static str`
    /// discriminator, same EOF dispatch.
    ///
    /// Per-component width is f32 (UE4, 4 bytes) or f64 (UE5 LWC,
    /// 8 bytes) dispatched via
    /// [`AssetVersion::is_lwc`](crate::asset::AssetVersion::is_lwc).
    ///
    /// Phase 3c Task 5 collapsed four per-struct variants
    /// (`FVectorComponent`, `FVector2DComponent`, `FVector4Component`,
    /// `FRotatorComponent`) into this neutral form. Tasks 5-9 add
    /// callers without growing the variant set.
    TypedStructComponent {
        /// The decoder's struct name (e.g. `"FVector"`, `"FQuat"`).
        struct_name: &'static str,
    },
    /// The `Read + Seek` cursor position queried by a Phase 3c
    /// typed-struct decoder's `verify_at_end` post-read check.
    /// Neutral across all decoders (FVector / FQuat / FBox / …)
    /// so a seek-failure path doesn't misroute as a struct-specific
    /// field when called from a sibling decoder. Practically
    /// unreachable — `Cursor` / `File` `stream_position` impls
    /// don't fail — but planted as a typed surface for the dead
    /// path.
    TypedStructPosition,
    /// The `i32` `NumRows` prefix of a `UDataTable`'s segment-2 row
    /// blob (Phase 3d).
    DataTableNumRows,
    /// A `UDataTable` row's `RowName` FName pair (Phase 3d). Resolved
    /// via the package name table; an out-of-range index surfaces as
    /// `PackageIndexOob` tagged with this field.
    DataTableRowName,
    /// The UE 5.0+ `FTexturePlatformData` stripped-data prefix (the
    /// 16-byte `PlaceholderDerivedDataSize` skip; Phase 3e-2).
    TextureStrippedDataPrefix,
    /// The UE 5.2+ `bUsingDerivedData` flag byte preceding the
    /// `FTexturePlatformData` header (Phase 3e-2).
    TextureUsingDerivedDataFlag,
    /// `FTexturePlatformData::SizeX` — top-mip width (`i32`; Phase 3e-2).
    TextureSizeX,
    /// `FTexturePlatformData::SizeY` — top-mip height (`i32`; Phase 3e-2).
    TextureSizeY,
    /// `FTexturePlatformData::PackedData` — bit-packed cubemap / opt-data /
    /// cpu-copy flags + `NumSlices` (`u32`; Phase 3e-2).
    TexturePackedData,
    /// `FOptTexturePlatformData` — the `ExtData` + `NumMipsInTail` pair
    /// (present when `PackedData` bit 30 is set; Phase 3e-2b).
    TextureOptData,
    /// `FSharedImage` (CPU-copy) fixed header — `SizeX`/`SizeY`/`SizeZ` +
    /// `Format` + `GammaSpace` (Phase 3e-2b).
    TextureCpuCopyHeader,
    /// `FSharedImage::RawDataLen` — the `i64` CPU-copy payload length
    /// (Phase 3e-2b).
    TextureCpuCopyRawDataLen,
    /// `FSharedImage::RawData` — the CPU-copy payload bytes that 3e-2b
    /// skips (Phase 3e-2b).
    TextureCpuCopyData,
    /// `FTexturePlatformData::FirstMipToSerialize` (`i32`; Phase 3e-2b).
    TextureFirstMipToSerialize,
    /// `FTexturePlatformData` mip-count prefix (`i32`; Phase 3e-2b).
    TextureMipCount,
    /// `FTexture2DMipMap::bCooked` — the per-mip UE4 cooked flag
    /// (`u32`-encoded bool, read-and-ignored; Phase 3e-3).
    TextureMipCooked,
    /// An `FTexture2DMipMap` per-mip `SizeX` / `SizeY` / `SizeZ`
    /// dimension (`i32`; Phase 3e-3). Shared across the three so the
    /// `AssetWireField` set doesn't balloon with per-axis variants.
    TextureMipDimension,
    /// A `UTexture` / `UTexture2D` `FStripDataFlags` pair
    /// (`GlobalStripFlags` + `ClassStripFlags`, 2 bytes) preceding the
    /// `FTexturePlatformData` (Phase 3e-3 segment-2 entry). Shared across
    /// both the `UTexture`-base and `UTexture2D` reads.
    TextureStripFlags,
    /// `UTexture2D`'s owner-level `bCooked` (`u32`-encoded bool) gating
    /// whether cooked `FTexturePlatformData` follows (Phase 3e-3
    /// segment-2 entry).
    TextureOwnerCooked,
    /// `UTexture2D`'s owner-level `bSerializeMipData` (`u32`-encoded bool,
    /// UE 5.3+) gating whether each mip carries an inline `FByteBulkData`
    /// (Phase 3e-3 segment-2 entry).
    TextureSerializeMipData,
    /// `DeserializeCookedPlatformData`'s leading `pixelFormatName`
    /// (`FName` = `i32` index + `i32` number) — the running-platform key
    /// before the `FTexturePlatformData`. Consumed-ignored except for its
    /// `None`-ness (Phase 3e-3 platform-data key).
    TexturePlatformFormatName,
    /// `DeserializeCookedPlatformData`'s per-entry `skipOffset` (`i64`) —
    /// the offset CUE4Parse uses to skip alternate cooked formats; paksmith
    /// consumes but does not interpret it (Phase 3e-3 platform-data key).
    TexturePlatformSkipOffset,
    /// `UTexture2D::bIsVirtual` (`u32`-encoded bool, UE 4.23+) trailing the
    /// mip records — `true` marks the texture as a virtual (paged/tiled)
    /// texture whose pixels live in an `FVirtualTextureBuiltData` blob
    /// (Phase 3e-VT).
    TextureIsVirtual,
    /// An `FVirtualTextureBuiltData` fixed-header field (`bCooked`,
    /// `NumLayers`, the block/tile dimensions, `NumMips`, `Width`, `Height`)
    /// — Phase 3e-VT-b1.
    VirtualTextureHeader,
    /// An `FVirtualTextureBuiltData` counted `u32[]` dispatch array (its
    /// `i32` length prefix or a `u32` element) — Phase 3e-VT-b1.
    VirtualTextureDispatchArray,
    /// An `FVirtualTextureTileOffsetData` sub-record field (its count, the 3
    /// fixed `u32`s, or an inner counted array) — Phase 3e-VT-b1.
    VirtualTextureTileOffsetData,
    /// An `FVirtualTextureBuiltData` per-layer `FLinearColor` fallback color
    /// (`f32` channel; UE5.0+) — Phase 3e-VT-b1.
    VirtualTextureLayerFallbackColor,
    /// An `FVirtualTextureDataChunk` header field (the `Chunks` count, the
    /// UE5.0+ `bulkDataHash`, `SizeInBytes`, or `CodecPayloadSize`)
    /// — Phase 3e-VT-b2.
    VirtualTextureChunk,
    /// An `FVirtualTextureDataChunk` per-layer codec entry (`CodecType` `u8`
    /// or `CodecPayloadOffset` `u32`/`u16`) — Phase 3e-VT-b2.
    VirtualTextureChunkCodec,
    /// The `USoundWave` binary-header `Flags` (`ESoundWaveFlag` `u32`, carrying
    /// `bCooked` in bit 0) — Phase 3f-2.
    SoundWaveFlags,
    /// The `USoundWave` `DummyCompressionName` — a discarded `FName` (two
    /// `i32`s) present only when the package's `FFrameworkObjectVersion`
    /// predates `RemoveSoundWaveCompressionName` — Phase 3f.
    SoundWaveDummyCompressionName,
    /// The `USoundWave` non-streaming `FFormatContainer` entry count
    /// (`numFormats`, `i32`) — Phase 3f-3.
    SoundWaveFormatCount,
    /// A `USoundWave` `FFormatContainer` per-format codec key (`FName`) —
    /// Phase 3f-3.
    SoundWaveFormatKey,
    /// The `USoundWave` `CompressedDataGuid` (`FGuid`, 16 bytes) — read on both
    /// the non-streaming (3f-3) and streaming (3f-4) platform-data branches.
    SoundWaveCompressedDataGuid,
    /// The `USoundWave` streaming `FStreamedAudioPlatformData` chunk count
    /// (`NumChunks`, `i32`) — Phase 3f-4.
    SoundWaveChunkCount,
    /// The `USoundWave` streaming `AudioFormat` codec key (`FName`) — Phase 3f-4.
    SoundWaveAudioFormat,
    /// A `USoundWave` `FStreamedAudioChunk` body field (`Flags` `u32`, `DataSize`
    /// / `AudioDataSize` `i32`, or the optional `SeekOffsetInAudioFrames` `u32`)
    /// — Phase 3f-4.
    SoundWaveChunk,
    /// A `UStaticMesh` `FStripDataFlags` pair (`GlobalStripFlags` +
    /// `ClassStripFlags`, 2 bytes) at the start of `UStaticMesh.Deserialize`,
    /// after the tagged-property stream — Phase 3g1.
    StaticMeshStripFlags,
    /// `UStaticMesh`'s `bCooked` (`u32`-encoded bool) gating whether
    /// `FStaticMeshRenderData` follows — Phase 3g1.
    StaticMeshBCooked,
    /// `UStaticMesh`'s `BodySetup` (`FPackageIndex`) — the collision
    /// `UBodySetup` reference — Phase 3g1.
    StaticMeshBodySetup,
    /// The `bSerializeGuid` bool32 `UObject::Serialize` writes after a top-level
    /// export's root property block (the tagged `None` terminator, or the
    /// unversioned values) and before class-specific binary fields, gating an
    /// optional 16-byte object `FGuid`, and that `FGuid` when it would run past
    /// the export. Shared by every typed reader's
    /// `read_object_guid_tail` step — Phase 3g1.
    ObjectGuidTail,
    // ===== Phase 3g render data (UStaticMesh.Deserialize tail + FStaticMeshRenderData) =====
    /// `UStaticMesh::NavCollision` (`FPackageIndex`, version-gated).
    StaticMeshNavCollision,
    /// `UStaticMesh::LightingGuid` (`FGuid`, 16 bytes).
    StaticMeshLightingGuid,
    /// `UStaticMesh::Sockets` counted-array prefix (`i32`).
    StaticMeshSocketCount,
    /// A `UStaticMesh::Sockets` entry (`FPackageIndex`).
    StaticMeshSocketEntry,
    /// `FStaticMeshRenderData` LOD-array count prefix (`i32`).
    MeshLodCount,
    /// `FStaticMeshRenderData::numInlinedLODs` (`u8`, UE 4.23+).
    MeshNumInlinedLods,
    /// `FStaticMeshRenderData::bLODsShareStaticLighting` (`u32` bool).
    MeshLodShareLighting,
    /// `FStaticMeshRenderData::ScreenSize` per-LOD entry (`f32` / `FPerPlatformFloat`).
    MeshScreenSize,
    /// `FStaticMeshLODResources` / `SerializeBuffers` `FStripDataFlags` pair.
    MeshLodResStripFlags,
    /// `FStaticMeshLODResources::bIsLODCookedOut` (`u32` bool, new cooked format).
    MeshLodCookedOut,
    /// `FStaticMeshLODResources::bInlined` (`u32` bool, new cooked format).
    MeshLodInlined,
    /// `FStaticMeshLODResources` section-array count prefix (`i32`).
    MeshSectionCount,
    /// An `FStaticMeshSection` field (`MaterialIndex` … the bool flags).
    MeshSection,
    /// `FStaticMeshLODResources::MaxDeviation` (`f32`).
    MeshLodMaxDeviation,
    /// `FPositionVertexBuffer::Stride` (`i32`).
    MeshPositionStride,
    /// A per-LOD vertex count (`FPositionVertexBuffer` / `FStaticMeshVertexBuffer`
    /// / `FColorVertexBuffer` `NumVertices`, `i32`).
    MeshVertexCount,
    /// `FStaticMeshVertexBuffer::NumTexCoords` (`i32`).
    MeshNumTexCoords,
    /// `FStaticMeshVertexBuffer::Strides` (pre-UE-4.19 only). No longer
    /// emitted: the reader refuses a pre-4.19 buffer before this field.
    MeshVertexStrides,
    /// `FStaticMeshVertexBuffer` `FStripDataFlags` pair.
    MeshVertexStripFlags,
    /// `FStaticMeshVertexBuffer` precision bool32s (`bUseFullPrecisionUVs`,
    /// `bUseHighPrecisionTangentBasis`).
    MeshVertexPrecisionFlags,
    /// `FStaticMeshVertexBuffer` per-vertex tangent-basis bulk array.
    MeshVertexTangents,
    /// `FStaticMeshVertexBuffer` per-vertex UV bulk array.
    MeshVertexTexCoords,
    /// `FColorVertexBuffer` `FStripDataFlags` pair.
    MeshColorStripFlags,
    /// `FColorVertexBuffer::Stride` (`i32`).
    MeshColorStride,
    /// `FColorVertexBuffer` per-vertex `FColor` bulk array.
    MeshColorData,
    /// `FRawStaticIndexBuffer::is32bit` (`u32` bool, strict 0/1).
    MeshIndexIs32Bit,
    /// `FRawStaticIndexBuffer::elementSize` (`i32`; always 1).
    MeshIndexElementSize,
    /// `FRawStaticIndexBuffer::byteCount` (`i32`).
    MeshIndexByteCount,
    /// `FRawStaticIndexBuffer` raw index `u8[]` payload.
    MeshIndexData,
    /// `FRawStaticIndexBuffer::bShouldExpandTo32Bit` (`u32` bool, strict 0/1, UE 4.25+).
    MeshIndexShouldExpand,
    /// An `FWeightedRandomSampler` (`SerializeBuffers` area-weighted samplers):
    /// `Prob` (`float[]`) + `Alias` (`int[]`) + `TotalWeight` (`f32`).
    MeshLodSampler,
    /// `FStaticMeshLODResources` ray-tracing geometry bulk array (UE 4.25+,
    /// read-and-discarded).
    MeshRayTracingGeometry,
    /// `FStaticMeshBuffersSize` trailer (3 × `u32`, read-and-discarded) closing
    /// an inlined `FStaticMeshLODResources`.
    MeshLodBuffersSize,
    /// The in-stream availability-info trailer of a NON-inlined (streamed)
    /// `FStaticMeshLODResources`: `DepthOnlyNumTriangles + Packed` (8 B) + the
    /// buffer-count/stride stats (72 B) + the optional `AdjacencyIndexBuffer`
    /// stats (8 B, while tessellation adjacency is still serialised). Consumed
    /// (read-and-discarded) from the main cursor after the `FByteBulkData` header.
    MeshLodAvailabilityInfo,
    /// `FStaticMeshRenderData` per-LOD distance-field block (`FStripDataFlags`
    /// + per-LOD `bValid` `u32` bool).
    MeshDistanceField,
    /// A present `FDistanceFieldVolumeData` payload (UE4.16+ layout: the
    /// `CompressedDistanceFieldVolume` `TArray<byte>` count/data, the fixed
    /// `Size`/`LocalBoundingBox`/`DistanceMinMax` block, and the trailing
    /// `bMeshWas*` bool32s) — validated-skipped after a `true` `bValid`.
    MeshDistanceFieldVolume,
    // ===== Phase 3h skeletal mesh (FSkeletalMaterial / FReferenceSkeleton) =====
    /// An `FMeshUVChannelInfo` struct (`bInitialized` + `bOverrideDensities`
    /// bool32s + 4 × `f32` `LocalUVDensities`, 24 bytes) inside an
    /// `FSkeletalMaterial`/`FStaticMaterial`.
    MeshUvChannelInfo,
    /// An `FMeshBoneInfo::Name` (`FName`, 8 bytes).
    SkeletonBoneName,
    /// `FReferenceSkeleton::FinalRefBoneInfo` count prefix (`i32`).
    SkeletonBoneCount,
    /// An `FMeshBoneInfo::ParentIndex` (`i32`).
    SkeletonBoneParent,
    /// `FReferenceSkeleton::FinalRefBonePose` count prefix (`i32`).
    SkeletonBonePoseCount,
    /// `FReferenceSkeleton::FinalNameToIndexMap` count prefix (`i32`).
    SkeletonNameMapCount,
    /// An `FReferenceSkeleton::FinalNameToIndexMap` key (`FName`, 8 bytes).
    SkeletonNameMapKey,
    /// An `FReferenceSkeleton::FinalNameToIndexMap` value (`i32`).
    SkeletonNameMapValue,
    /// An `FSkeletalMaterial::MaterialInterface` `FPackageIndex` (`i32`).
    SkeletalMaterialInterface,
    /// An `FSkeletalMaterial::OverlayMaterial` `FPackageIndex` (`i32`, UE5 only).
    SkeletalMaterialOverlayInterface,
    /// An `FSkeletalMaterial::MaterialSlotName` (`FName`, 8 bytes).
    SkeletalMaterialSlotName,
    /// `FSkeletalMaterial::bSerializeImportedMaterialSlotName` (`u32` bool).
    SkeletalMaterialSerializeImportedSlotName,
    /// `FSkeletalMaterial::ImportedMaterialSlotName` (`FName`, 8 bytes), present
    /// iff `bSerializeImportedMaterialSlotName` reads `true`.
    SkeletalMaterialImportedSlotName,
    /// `USkeletalMesh.Deserialize` leading `FStripDataFlags` pair (`2 × u8`).
    SkeletalMeshStripFlags,
    /// `USkeletalMesh::Materials` (`SkeletalMaterials`) array count prefix (`i32`).
    SkeletalMaterialCount,
    /// `USkeletalMesh.Deserialize` `bCooked` flag (`u32` bool).
    SkeletalMeshCooked,
    /// `FSkelMeshSection::MaterialIndex` (`u16`/`i32` widened).
    SkelSectionMaterialIndex,
    /// `FSkelMeshSection::BaseIndex` (`u32`/`i32`).
    SkelSectionBaseIndex,
    /// `FSkelMeshSection::NumTriangles` (`i32`/`u32`).
    SkelSectionNumTriangles,
    /// `FSkelMeshSection::BaseVertexIndex` (`u32`).
    SkelSectionBaseVertexIndex,
    /// `FSkelMeshSection::BoneMap` array count prefix (`i32`).
    SkelSectionBoneMapCount,
    /// `FSkelMeshSection::NumVertices` (`i32`).
    SkelSectionNumVertices,
    /// `FSkelMeshSection::MaxBoneInfluences` (`i32`).
    SkelSectionMaxBoneInfluences,
    /// `FSkelMeshSection::CorrespondClothAssetIndex` (`i16`).
    SkelSectionCorrespondCloth,
    /// An `FSkelMeshSection` `FClothingSectionData` GUID/index field.
    SkelSectionClothingData,
    /// `FSkelMeshSection::ClothMappingDataLODs` per-LOD-bias count prefix (`i32`).
    SkelSectionClothLodCount,
    /// An `FSkelMeshSection` cloth-mapping per-vertex count prefix (`i32`).
    SkelSectionClothVertCount,
    /// `FSkelMeshSection::DupVertData`/`DupVertIndexData` count prefix (`i32`).
    SkelSectionDupVertCount,
    /// `FSkelMeshSection` `FStripDataFlags` (`2 × u8`) on the cooked render path.
    SkelSectionStripFlags,
    /// `FSkelMeshSection::bRecomputeTangent` (`u32` bool).
    SkelSectionRecomputeTangent,
    /// `FSkelMeshSection::RecomputeTangentsVertexMaskChannel` (`u8`).
    SkelSectionRecomputeTangentMask,
    /// `FSkelMeshSection::bCastShadow` (`u32` bool).
    SkelSectionCastShadow,
    /// `FSkelMeshSection::bVisibleInRayTracing` (`u32` bool).
    SkelSectionVisibleInRayTracing,
    /// `FSkelMeshSection::bDisabled` (`u32` bool).
    SkelSectionDisabled,
    /// `USkeletalMesh` `LODModels` array count prefix (`i32`).
    SkelLodCount,
    /// `FStaticLODModel::bIsLODCookedOut` (`u32` bool).
    SkelLodCookedOut,
    /// `FStaticLODModel::bInlined` (`u32` bool).
    SkelLodInlined,
    /// `FStaticLODModel::RequiredBones` array count prefix (`i32`).
    SkelLodRequiredBonesCount,
    /// `FStaticLODModel::Sections` array count prefix (`i32`).
    SkelLodSectionCount,
    /// `FStaticLODModel::ActiveBoneIndices` array count prefix (`i32`).
    SkelLodActiveBonesCount,
    /// `FStaticLODModel::BuffersSize` (`u32`) — marks the streamed-blob start.
    SkelLodBuffersSize,
    /// `FMultisizeIndexContainer::DataSize` (`u8`, 2 or 4) — skeletal index
    /// stride selector.
    SkelMeshIndexDataSize,
    /// An `FMultisizeIndexContainer` index element (`u16`/`u32` widened) — the
    /// skeletal `Indices` / `AdjacencyIndexBuffer` payload.
    SkelMeshIndexElement,
    /// `FSkinWeightVertexBuffer::bExtraBoneInfluences` (`u32` bool, legacy
    /// path) / `bVariableBonesPerVertex` (`u32` bool, new path).
    SkinWeightFlags,
    /// `FSkinWeightVertexBuffer::NumVertices` (`u32`) — the per-vertex
    /// influence count.
    SkinWeightVertexCount,
    /// `FSkinWeightVertexBuffer::Stride` (`u32`, read-and-discarded on the
    /// legacy `SplitModelAndRenderData`+ path).
    SkinWeightStride,
    /// `FSkinWeightVertexBuffer::MaxBoneInfluences` (`u32`, new path).
    SkinWeightMaxInfluences,
    /// `FSkinWeightVertexBuffer::NumBones` (`u32`, new path).
    SkinWeightNumBones,
    /// `FSkinWeightVertexBuffer::bUse16BitBoneIndex` /
    /// `bUse16BitBoneWeight` (`u32` bool, new path).
    SkinWeightPrecisionFlags,
    /// An `FSkinWeightInfo` per-vertex bone index (`u8`/`u16` widened).
    SkinWeightBoneIndex,
    /// An `FSkinWeightInfo` per-vertex bone weight (`u8`/`u16`).
    SkinWeightBoneWeight,
    /// `FSkinWeightVertexBuffer` new-format raw influence blob
    /// (`ReadBulkArray<byte>`).
    SkinWeightNewData,
    /// `FSkinWeightVertexBuffer::NumLookupVertices` (`i32`, new path).
    SkinWeightLookupCount,
    /// `FSkinWeightVertexBuffer` `LookupData` (`ReadBulkArray<uint>`, new path).
    SkinWeightLookupData,
    /// `FStaticLODModel::SerializeStreamedData` leading inner `FStripDataFlags`
    /// (`2 × u8`) — the `class` byte drives the adjacency-buffer gate.
    SkelStreamStripFlags,
    /// `FStaticLODModel::Indices` (`FMultisizeIndexContainer`) bulk-array count
    /// prefix (`i32`) — the streamed-blob triangle index buffer.
    SkelLodIndexCount,
    /// `FStaticLODModel::AdjacencyIndexBuffer` (`FMultisizeIndexContainer`)
    /// bulk-array count prefix (`i32`) — read-and-discarded tessellation indices.
    SkelLodAdjacencyIndexCount,
    /// `FSkeletalMeshVertexClothBuffer` inner `FStripDataFlags` (`2 × u8`).
    SkelClothStripFlags,
    /// `FSkeletalMeshVertexClothBuffer` skipped bulk-array (`SkipBulkArrayData`)
    /// header / payload.
    SkelClothBulkData,
    /// `FSkeletalMeshVertexClothBuffer::ClothIndexMapping` (`TArray<uint64>`)
    /// count prefix (`i32`) — read-and-discarded cloth-vertex mapping.
    SkelClothIndexMappingCount,
    /// `FStaticLODModel::SerializeStreamedData` `FSkinWeightProfilesData` map
    /// count prefix (`i32`). Negative → `NegativeValue` fault; a non-empty map
    /// body is NOT decoded — it sits inside the `BuffersSize`-measured blob and
    /// is skipped by `read_typed`'s `blob_start + BuffersSize` seek (the override
    /// weights are unused by the glTF exporter).
    SkelSkinWeightProfileCount,
    /// `USkeletalMesh` post-LOD-loop `numInlinedLODs` (`u8`, `useNewCookedFormat`)
    /// — read-and-discarded.
    SkelLodNumInlined,
    /// `USkeletalMesh` post-LOD-loop `numNonOptionalLODs` (`u8`,
    /// `useNewCookedFormat`) — read-and-discarded.
    SkelLodNumNonOptional,
    /// `USkeletalMesh` post-LOD-loop `dummyObjs` count prefix (`i32`) — the
    /// trailing `FPackageIndex[]` is read-and-discarded.
    SkelDummyObjCount,
    /// `USkeletalMesh` post-LOD-loop UV-channel `SkipFixedArray(4)` count prefix
    /// (`i32`, gated `FRenderingObjectVersion < TextureStreamingMeshUVChannelData`)
    /// — read-and-discarded.
    SkelUvChannelSkipCount,
    /// `FStaticLODModel::SerializeAvailabilityInfo` constant metadata region of a
    /// non-inlined (bulk) LOD — the index/adjacency/vertex/position/color/skin
    /// metadata bytes skipped before the live cloth/profile counts.
    SkelAvailabilityInfo,
    /// `FStaticLODModel::SerializeAvailabilityInfo` cloth-buffer vertex count
    /// prefix (`i32`) for a non-inlined (bulk) LOD — drives a `num × 8 (+ 8)
    /// [+ num × 4]` skip.
    SkelLodBulkClothCount,
    /// `FStaticLODModel::SerializeAvailabilityInfo` `FSkinWeightProfilesData`
    /// profile count prefix (`i32`) for a non-inlined (bulk) LOD — drives a
    /// `count × 8` (`FName`-pair) skip.
    SkelLodSkinProfileCount,
}

impl fmt::Display for AssetWireField {
    // One flat arm per wire-field variant; the match is long but trivial.
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::NameCount => "name_count",
            Self::NameOffset => "name_offset",
            Self::ImportCount => "import_count",
            Self::ImportOffset => "import_offset",
            Self::ExportCount => "export_count",
            Self::ExportOffset => "export_offset",
            Self::TotalHeaderSize => "total_header_size",
            Self::CustomVersionCount => "custom_version_count",
            Self::ImportOuterIndex => "import_outer_index",
            Self::ExportClassIndex => "export_class_index",
            Self::ExportSuperIndex => "export_super_index",
            Self::ExportOuterIndex => "export_outer_index",
            Self::ExportTemplateIndex => "export_template_index",
            Self::ExportSerialOffset => "export_serial_offset",
            Self::ExportSerialSize => "export_serial_size",
            Self::ExportSerialSizeTotal => "export_serial_size_total",
            Self::NameIndex => "name_index",
            Self::GenerationCount => "generation_count",
            Self::AdditionalPackagesToCookCount => "additional_packages_to_cook_count",
            Self::AdditionalPackagesToCookEntry => "additional_packages_to_cook_entry",
            Self::ChunkIdCount => "chunk_id_count",
            Self::DataResourceTable => "data_resource_table",
            Self::DataResourceCount => "data_resource_count",
            Self::DataResourceIndex => "data_resource_index",
            Self::ExportForcedExport => "export_forced_export",
            Self::ExportNotForClient => "export_not_for_client",
            Self::ExportNotForServer => "export_not_for_server",
            Self::ExportIsInheritedInstance => "export_is_inherited_instance",
            Self::ExportNotAlwaysLoadedForEditorGame => "export_not_always_loaded_for_editor_game",
            Self::ExportIsAsset => "export_is_asset",
            Self::ExportGeneratePublicHash => "export_generate_public_hash",
            Self::ImportOptional => "import_optional",
            Self::PropertyTagName => "property_tag_name",
            Self::PropertyTagType => "property_tag_type",
            Self::PropertyTagSize => "property_tag_size",
            Self::PropertyTagArrayIndex => "property_tag_array_index",
            Self::PropertyTagStructName => "property_tag_struct_name",
            Self::PropertyTagEnumName => "property_tag_enum_name",
            Self::PropertyTagInnerType => "property_tag_inner_type",
            Self::PropertyTagValueType => "property_tag_value_type",
            Self::PropertyTagBoolVal => "property_tag_bool_val",
            Self::PropertyTagStructGuid => "property_tag_struct_guid",
            Self::PropertyTagHasGuid => "property_tag_has_guid",
            Self::PropertyTagExtension => "property_tag_extension",
            Self::ClassSerializationControl => "class_serialization_control",
            Self::PropertyTagFlags => "property_tag_flags",
            Self::SoundWaveCuePoints => "sound_wave_cue_points",
            Self::PropertyTagGuid => "property_tag_guid",
            Self::FTextHistoryType => "ftext_history_type",
            Self::FTextField => "ftext_field",
            Self::ArrayElementCount => "array_element_count",
            Self::MapEntryCount => "map_entry_count",
            Self::SetElementCount => "set_element_count",
            Self::MapNumToRemove => "map_num_to_remove",
            Self::SetNumToRemove => "set_num_to_remove",
            Self::ArrayElementBody => "array_element_body",
            Self::MapKey => "map_key",
            Self::MapValue => "map_value",
            Self::SetElement => "set_element",
            Self::SoftObjectAssetPath => "soft_object_asset_path",
            Self::ObjectPropertyIndex => "object_property_index",
            Self::EnumElementFName => "enum_element_fname",
            Self::UexpSize => "uexp_size",
            Self::UnversionedFragment => "unversioned_fragment",
            Self::UnversionedZeroMask => "unversioned_zero_mask",
            Self::UnversionedValue => "unversioned_value",
            Self::BulkDataFlags => "bulk_data_flags",
            Self::BulkDataElementCount => "bulk_data_element_count",
            Self::BulkDataSizeOnDisk => "bulk_data_size_on_disk",
            Self::BulkDataOffsetInFile => "bulk_data_offset_in_file",
            Self::BulkDataBadDataVersionTail => "bulk_data_bad_data_version_tail",
            Self::BulkDataDuplicateBlock => "bulk_data_duplicate_block",
            Self::BulkDataInlinePayload => "bulk_data_inline_payload",
            Self::TypedStructComponent { struct_name } => {
                return write!(f, "typed_struct_component({struct_name})");
            }
            Self::TypedStructPosition => "typed_struct_position",
            Self::DataTableNumRows => "data_table_num_rows",
            Self::DataTableRowName => "data_table_row_name",
            Self::TextureStrippedDataPrefix => "texture_stripped_data_prefix",
            Self::TextureUsingDerivedDataFlag => "texture_using_derived_data_flag",
            Self::TextureSizeX => "texture_size_x",
            Self::TextureSizeY => "texture_size_y",
            Self::TexturePackedData => "texture_packed_data",
            Self::TextureOptData => "texture_opt_data",
            Self::TextureCpuCopyHeader => "texture_cpu_copy_header",
            Self::TextureCpuCopyRawDataLen => "texture_cpu_copy_raw_data_len",
            Self::TextureCpuCopyData => "texture_cpu_copy_data",
            Self::TextureFirstMipToSerialize => "texture_first_mip_to_serialize",
            Self::TextureMipCount => "texture_mip_count",
            Self::TextureMipCooked => "texture_mip_cooked",
            Self::TextureMipDimension => "texture_mip_dimension",
            Self::TextureStripFlags => "texture_strip_flags",
            Self::TextureOwnerCooked => "texture_owner_cooked",
            Self::TextureSerializeMipData => "texture_serialize_mip_data",
            Self::TexturePlatformFormatName => "texture_platform_format_name",
            Self::TexturePlatformSkipOffset => "texture_platform_skip_offset",
            Self::TextureIsVirtual => "texture_is_virtual",
            Self::VirtualTextureHeader => "virtual_texture_header",
            Self::VirtualTextureDispatchArray => "virtual_texture_dispatch_array",
            Self::VirtualTextureTileOffsetData => "virtual_texture_tile_offset_data",
            Self::VirtualTextureLayerFallbackColor => "virtual_texture_layer_fallback_color",
            Self::VirtualTextureChunk => "virtual_texture_chunk",
            Self::VirtualTextureChunkCodec => "virtual_texture_chunk_codec",
            Self::SoundWaveFlags => "sound_wave_flags",
            Self::SoundWaveDummyCompressionName => "sound_wave_dummy_compression_name",
            Self::SoundWaveFormatCount => "sound_wave_format_count",
            Self::SoundWaveFormatKey => "sound_wave_format_key",
            Self::SoundWaveCompressedDataGuid => "sound_wave_compressed_data_guid",
            Self::SoundWaveChunkCount => "sound_wave_chunk_count",
            Self::SoundWaveAudioFormat => "sound_wave_audio_format",
            Self::SoundWaveChunk => "sound_wave_chunk",
            Self::StaticMeshStripFlags => "static_mesh_strip_flags",
            Self::StaticMeshBCooked => "static_mesh_b_cooked",
            Self::StaticMeshBodySetup => "static_mesh_body_setup",
            Self::ObjectGuidTail => "object_guid_tail",
            Self::StaticMeshNavCollision => "static_mesh_nav_collision",
            Self::StaticMeshLightingGuid => "static_mesh_lighting_guid",
            Self::StaticMeshSocketCount => "static_mesh_socket_count",
            Self::StaticMeshSocketEntry => "static_mesh_socket_entry",
            Self::MeshLodCount => "mesh_lod_count",
            Self::MeshNumInlinedLods => "mesh_num_inlined_lods",
            Self::MeshLodShareLighting => "mesh_lod_share_lighting",
            Self::MeshScreenSize => "mesh_screen_size",
            Self::MeshLodResStripFlags => "mesh_lod_res_strip_flags",
            Self::MeshLodCookedOut => "mesh_lod_cooked_out",
            Self::MeshLodInlined => "mesh_lod_inlined",
            Self::MeshSectionCount => "mesh_section_count",
            Self::MeshSection => "mesh_section",
            Self::MeshLodMaxDeviation => "mesh_lod_max_deviation",
            Self::MeshPositionStride => "mesh_position_stride",
            Self::MeshVertexCount => "mesh_vertex_count",
            Self::MeshNumTexCoords => "mesh_num_tex_coords",
            Self::MeshVertexStrides => "mesh_vertex_strides",
            Self::MeshVertexStripFlags => "mesh_vertex_strip_flags",
            Self::MeshVertexPrecisionFlags => "mesh_vertex_precision_flags",
            Self::MeshVertexTangents => "mesh_vertex_tangents",
            Self::MeshVertexTexCoords => "mesh_vertex_tex_coords",
            Self::MeshColorStripFlags => "mesh_color_strip_flags",
            Self::MeshColorStride => "mesh_color_stride",
            Self::MeshColorData => "mesh_color_data",
            Self::MeshIndexIs32Bit => "mesh_index_is_32_bit",
            Self::MeshIndexElementSize => "mesh_index_element_size",
            Self::MeshIndexByteCount => "mesh_index_byte_count",
            Self::MeshIndexData => "mesh_index_data",
            Self::MeshIndexShouldExpand => "mesh_index_should_expand",
            Self::MeshLodSampler => "mesh_lod_sampler",
            Self::MeshRayTracingGeometry => "mesh_ray_tracing_geometry",
            Self::MeshLodBuffersSize => "mesh_lod_buffers_size",
            Self::MeshLodAvailabilityInfo => "mesh_lod_availability_info",
            Self::MeshDistanceField => "mesh_distance_field",
            Self::MeshDistanceFieldVolume => "mesh_distance_field_volume",
            Self::MeshUvChannelInfo => "mesh_uv_channel_info",
            Self::SkeletonBoneName => "skeleton_bone_name",
            Self::SkeletonBoneCount => "skeleton_bone_count",
            Self::SkeletonBoneParent => "skeleton_bone_parent",
            Self::SkeletonBonePoseCount => "skeleton_bone_pose_count",
            Self::SkeletonNameMapCount => "skeleton_name_map_count",
            Self::SkeletonNameMapKey => "skeleton_name_map_key",
            Self::SkeletonNameMapValue => "skeleton_name_map_value",
            Self::SkeletalMaterialInterface => "skeletal_material_interface",
            Self::SkeletalMaterialOverlayInterface => "skeletal_material_overlay_interface",
            Self::SkeletalMaterialSlotName => "skeletal_material_slot_name",
            Self::SkeletalMaterialImportedSlotName => "skeletal_material_imported_slot_name",
            Self::SkeletalMeshStripFlags => "skeletal_mesh_strip_flags",
            Self::SkeletalMaterialCount => "skeletal_material_count",
            Self::SkeletalMeshCooked => "skeletal_mesh_cooked",
            Self::SkeletalMaterialSerializeImportedSlotName => {
                "skeletal_material_serialize_imported_slot_name"
            }
            Self::SkelSectionMaterialIndex => "skel_section_material_index",
            Self::SkelSectionBaseIndex => "skel_section_base_index",
            Self::SkelSectionNumTriangles => "skel_section_num_triangles",
            Self::SkelSectionBaseVertexIndex => "skel_section_base_vertex_index",
            Self::SkelSectionBoneMapCount => "skel_section_bone_map_count",
            Self::SkelSectionNumVertices => "skel_section_num_vertices",
            Self::SkelSectionMaxBoneInfluences => "skel_section_max_bone_influences",
            Self::SkelSectionCorrespondCloth => "skel_section_correspond_cloth",
            Self::SkelSectionClothingData => "skel_section_clothing_data",
            Self::SkelSectionClothLodCount => "skel_section_cloth_lod_count",
            Self::SkelSectionClothVertCount => "skel_section_cloth_vert_count",
            Self::SkelSectionDupVertCount => "skel_section_dup_vert_count",
            Self::SkelSectionStripFlags => "skel_section_strip_flags",
            Self::SkelSectionRecomputeTangent => "skel_section_recompute_tangent",
            Self::SkelSectionRecomputeTangentMask => "skel_section_recompute_tangent_mask",
            Self::SkelSectionCastShadow => "skel_section_cast_shadow",
            Self::SkelSectionVisibleInRayTracing => "skel_section_visible_in_ray_tracing",
            Self::SkelSectionDisabled => "skel_section_disabled",
            Self::SkelLodCount => "skel_lod_count",
            Self::SkelLodCookedOut => "skel_lod_cooked_out",
            Self::SkelLodInlined => "skel_lod_inlined",
            Self::SkelLodRequiredBonesCount => "skel_lod_required_bones_count",
            Self::SkelLodSectionCount => "skel_lod_section_count",
            Self::SkelLodActiveBonesCount => "skel_lod_active_bones_count",
            Self::SkelLodBuffersSize => "skel_lod_buffers_size",
            Self::SkelMeshIndexDataSize => "skel_mesh_index_data_size",
            Self::SkelMeshIndexElement => "skel_mesh_index_element",
            Self::SkinWeightFlags => "skin_weight_flags",
            Self::SkinWeightVertexCount => "skin_weight_vertex_count",
            Self::SkinWeightStride => "skin_weight_stride",
            Self::SkinWeightMaxInfluences => "skin_weight_max_influences",
            Self::SkinWeightNumBones => "skin_weight_num_bones",
            Self::SkinWeightPrecisionFlags => "skin_weight_precision_flags",
            Self::SkinWeightBoneIndex => "skin_weight_bone_index",
            Self::SkinWeightBoneWeight => "skin_weight_bone_weight",
            Self::SkinWeightNewData => "skin_weight_new_data",
            Self::SkinWeightLookupCount => "skin_weight_lookup_count",
            Self::SkinWeightLookupData => "skin_weight_lookup_data",
            Self::SkelStreamStripFlags => "skel_stream_strip_flags",
            Self::SkelLodIndexCount => "skel_lod_index_count",
            Self::SkelLodAdjacencyIndexCount => "skel_lod_adjacency_index_count",
            Self::SkelClothStripFlags => "skel_cloth_strip_flags",
            Self::SkelClothBulkData => "skel_cloth_bulk_data",
            Self::SkelClothIndexMappingCount => "skel_cloth_index_mapping_count",
            Self::SkelSkinWeightProfileCount => "skel_skin_weight_profile_count",
            Self::SkelLodNumInlined => "skel_lod_num_inlined",
            Self::SkelLodNumNonOptional => "skel_lod_num_non_optional",
            Self::SkelDummyObjCount => "skel_dummy_obj_count",
            Self::SkelUvChannelSkipCount => "skel_uv_channel_skip_count",
            Self::SkelAvailabilityInfo => "skel_availability_info",
            Self::SkelLodBulkClothCount => "skel_lod_bulk_cloth_count",
            Self::SkelLodSkinProfileCount => "skel_lod_skin_profile_count",
        };
        f.write_str(s)
    }
}

/// Closed set of overflow sites in the asset parser. Same shape as
/// [`OverflowSite`] for the pak parser; kept separate so each variant
/// names an asset-specific computation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AssetOverflowSite {
    /// `NameOffset + NameCount * record_size` overflowed.
    NameTableExtent,
    /// `ImportOffset + ImportCount * record_size` overflowed.
    ImportTableExtent,
    /// `ExportOffset + ExportCount * record_size` overflowed.
    ExportTableExtent,
    /// An export's `SerialOffset + SerialSize` overflowed.
    ExportPayloadExtent,
    /// `uasset.len() + uexp.len()` overflowed during the Phase 2e
    /// companion-file stitch inside
    /// [`Package::read_from`](crate::asset::Package::read_from).
    /// Practically a 32-bit-target concern; on 64-bit hosts the
    /// individual `MAX_UEXP_SIZE` cap (1 GiB) and `total_header_size`
    /// cap (256 MiB) ensure the sum fits.
    SplitAssetConcatExtent,
}

impl fmt::Display for AssetOverflowSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::NameTableExtent => "name-table extent computation",
            Self::ImportTableExtent => "import-table extent computation",
            Self::ExportTableExtent => "export-table extent computation",
            Self::ExportPayloadExtent => "export-payload extent computation",
            Self::SplitAssetConcatExtent => "split-asset concat extent computation",
        };
        f.write_str(s)
    }
}

/// Closed set of collection-kind discriminators for
/// [`AssetParseFault::CollectionElementCountExceeded`].
///
/// Names the on-wire collection whose element count or
/// `num_to_remove` prefix tripped `MAX_COLLECTION_ELEMENTS`. Each
/// variant Displays as a wire-stable snake_case token operators
/// rely on for log greps and dashboards.
///
/// Closed set with typed Display matches the project-wide
/// discriminator precedent (PR #134) established for [`WireField`],
/// [`AllocationContext`], [`AssetWireField`], [`AssetAllocationContext`],
/// [`OverflowSite`], [`AssetOverflowSite`], and
/// [`CompressionInSummarySite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CollectionKind {
    /// `ArrayProperty` body's element count exceeded.
    Array,
    /// `MapProperty` body's main entry count exceeded.
    Map,
    /// `SetProperty` body's main element count exceeded.
    Set,
    /// `MapProperty` body's `num_to_remove` prefix exceeded the cap.
    MapNumToRemove,
    /// `SetProperty` body's `num_to_remove` prefix exceeded the cap.
    SetNumToRemove,
    /// A `NamedFormat`/`OrderedFormat` FText history's format-argument
    /// count exceeded the cap (#641).
    TextFormatArguments,
}

impl fmt::Display for CollectionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Array => "array",
            Self::Map => "map",
            Self::Set => "set",
            Self::MapNumToRemove => "map_num_to_remove",
            Self::SetNumToRemove => "set_num_to_remove",
            Self::TextFormatArguments => "text_format_arguments",
        };
        f.write_str(s)
    }
}

/// Closed set of allocation contexts in the `.usmap` parser. Same
/// intent as [`AllocationContext`] / [`AssetAllocationContext`];
/// separate enum because the contexts are mappings-specific.
///
/// `#[non_exhaustive]` so future mappings reservation sites can land
/// as a non-breaking variant addition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MappingsAllocationContext {
    /// `Vec<Arc<str>>` for the `.usmap` name table.
    NameTable,
    /// `HashMap<Arc<str>, HashMap<u64, Arc<str>>>` for the enum table.
    EnumTable,
    /// `HashMap<u64, Arc<str>>` for one enum's value map.
    EnumValues,
    /// `HashMap<String, ClassSchema>` for the schema table.
    SchemaTable,
    /// `Vec<MappedProperty>` for one schema's `array_size`-expanded
    /// property list.
    SchemaProperties,
    /// The flattened-property cache build: one class's
    /// `Vec<ResolvedProperty>` flat list, the outer
    /// `HashMap<String, Vec<ResolvedProperty>>` holding every class's flat
    /// list, the schema graph's class, position and parent tables, and one
    /// class's inheritance walk. See `Usmap::compute_flattened` /
    /// `Usmap::build_flattened_cache` (#370).
    FlattenedCache,
    /// `Vec<u8>` a Brotli or ZStandard payload decodes into: the declared
    /// decompressed size plus one spare byte.
    DecompressedDataBytes,
    /// `String` copy of a class or super-type name, for a `ClassSchema`
    /// and the schema-table and flattened-cache keys.
    SchemaNameBytes,
    /// A block of a Brotli decoder's working memory: its ring buffer,
    /// Huffman tables, context maps or context modes.
    BrotliDecoderBytes,
}

impl MappingsAllocationContext {
    /// Unit of the `requested` field on
    /// [`MappingsParseFault::AllocationFailed`]. Mirrors
    /// [`AssetAllocationContext::unit`]: byte-buffer contexts count bytes,
    /// the rest count items.
    #[must_use]
    pub fn unit(&self) -> BoundsUnit {
        match self {
            Self::DecompressedDataBytes | Self::SchemaNameBytes | Self::BrotliDecoderBytes => {
                BoundsUnit::Bytes
            }
            Self::NameTable
            | Self::EnumTable
            | Self::EnumValues
            | Self::SchemaTable
            | Self::SchemaProperties
            | Self::FlattenedCache => BoundsUnit::Items,
        }
    }
}

impl fmt::Display for MappingsAllocationContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::NameTable => "name table",
            Self::EnumTable => "enum table",
            Self::EnumValues => "enum values",
            Self::SchemaTable => "schema table",
            Self::SchemaProperties => "schema properties",
            Self::FlattenedCache => "flattened-property cache",
            Self::DecompressedDataBytes => "decompressed data",
            Self::SchemaNameBytes => "schema name",
            Self::BrotliDecoderBytes => "brotli decoder",
        };
        f.write_str(s)
    }
}

/// Closed set of allocation contexts in the asset parser. Same intent
/// as [`AllocationContext`]; separate enum because the contexts are
/// asset-specific.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AssetAllocationContext {
    /// `Vec<Arc<str>>` for the name table.
    NameTable,
    /// `Vec<ObjectImport>` for the import table.
    ImportTable,
    /// `Vec<ObjectExport>` for the export table.
    ExportTable,
    /// `Vec<CustomVersion>` for the custom-version container.
    CustomVersionContainer,
    /// `Vec<u8>` for an export's opaque payload bytes.
    ExportPayloadBytes,
    /// `Vec<PropertyBag>` for the per-export payload collection.
    ExportPayloads,
    /// `Vec<PropertyValue>` or `Vec<MapEntry>` for a decoded
    /// array/set/map element list.
    CollectionElements,
    /// `Vec<u8>` for the buffer a package read copies the `.uasset`
    /// into, followed by the `.uexp` when one is given (see
    /// [`Package::read_from`](crate::asset::Package::read_from)). A
    /// monolithic read reports it too; the name and Display string are
    /// kept for wire stability.
    SplitAssetCombined,
    /// `Vec<DataTableRow>` for a `UDataTable`'s row list (Phase 3d).
    DataTableRows,
    /// `Vec<FObjectDataResource>` for the UE 5.2+ data-resource
    /// table (#642).
    DataResourceTable,
    /// `Vec<u8>` for a resolved uncompressed bulk-data record, or for an
    /// inline record's payload captured from its export.
    BulkDataBytes,
    /// `Vec<u8>` for a compressed bulk-data record's decoded output:
    /// reserved for the smaller of the compressed length and
    /// `ElementCount + 1` (the record's claimed decoded size plus one),
    /// then grown as its chunks decode, never past `ElementCount + 1`.
    DecompressedBulkDataBytes,
    /// `HashMap` entry for the per-read memo of resolved enum value
    /// tables.
    EnumTableMemo,
    /// `Vec<u8>` for an asset FString's UTF-8 bytes.
    FStringUtf8Bytes,
    /// `Vec<u16>` for an asset FString's UTF-16 code units.
    FStringUtf16CodeUnits,
    /// `HashMap` entry for the per-read memo of resolved struct layouts.
    StructLayoutMemo,
    /// `HashMap` entry for the per-read memo of resolved class schemas.
    ClassSchemaMemo,
    /// `Vec<u8>` for an audio passthrough's codec container.
    AudioContainerBytes,
    /// `Vec<u8>` for a skeletal LOD's new-format skin-weight data
    /// (`newData`).
    SkinWeightDataBytes,
}

impl AssetAllocationContext {
    /// Unit of the `requested` field on
    /// [`AssetParseFault::AllocationFailed`]. Same derivation as
    /// [`AllocationContext::unit`]: byte-buffer contexts count bytes,
    /// the rest count items.
    #[must_use]
    pub fn unit(&self) -> BoundsUnit {
        match self {
            Self::ExportPayloadBytes
            | Self::SplitAssetCombined
            | Self::BulkDataBytes
            | Self::DecompressedBulkDataBytes
            | Self::FStringUtf8Bytes
            | Self::AudioContainerBytes
            | Self::SkinWeightDataBytes => BoundsUnit::Bytes,
            Self::NameTable
            | Self::ImportTable
            | Self::ExportTable
            | Self::CustomVersionContainer
            | Self::ExportPayloads
            | Self::CollectionElements
            | Self::DataTableRows
            | Self::DataResourceTable
            | Self::EnumTableMemo
            | Self::FStringUtf16CodeUnits
            | Self::StructLayoutMemo
            | Self::ClassSchemaMemo => BoundsUnit::Items,
        }
    }
}

impl fmt::Display for AssetAllocationContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::NameTable => "name table",
            Self::ImportTable => "import table",
            Self::ExportTable => "export table",
            Self::CustomVersionContainer => "custom-version container",
            Self::ExportPayloadBytes => "export payload bytes",
            Self::ExportPayloads => "export payloads",
            Self::CollectionElements => "collection elements",
            Self::SplitAssetCombined => "combined .uasset+.uexp buffer",
            Self::DataTableRows => "data table rows",
            Self::DataResourceTable => "data resource entries",
            Self::BulkDataBytes => "bulk data bytes",
            Self::DecompressedBulkDataBytes => "decompressed bulk data bytes",
            Self::EnumTableMemo => "enum table memo",
            Self::FStringUtf8Bytes => "FString UTF-8 buffer",
            Self::FStringUtf16CodeUnits => "FString UTF-16 code units",
            Self::StructLayoutMemo => "struct layout memo",
            Self::ClassSchemaMemo => "class schema memo",
            Self::AudioContainerBytes => "audio container bytes",
            Self::SkinWeightDataBytes => "skin weight data bytes",
        };
        f.write_str(s)
    }
}

/// Discriminator for [`AssetParseFault::UnsupportedCompressionInSummary`].
///
/// Two distinct sites in the summary can carry "compression is on":
/// the `compression_flags` u32 and the `compressed_chunks_count` i32.
/// Phase 2a rejects both at zero; this enum tells operators which one
/// tripped. Closed set with `Display` rendering the wire-field name so
/// log greps look the same whether triage starts from the typed
/// variant or the rendered string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CompressionInSummarySite {
    /// The `compression_flags` u32 slot was non-zero.
    CompressionFlags,
    /// The `compressed_chunks` `TArray` was non-empty.
    CompressedChunksCount,
}

impl fmt::Display for CompressionInSummarySite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::CompressionFlags => "compression_flags",
            Self::CompressedChunksCount => "compressed_chunks_count",
        };
        f.write_str(s)
    }
}

/// Identifies which companion file type is referenced in
/// [`AssetParseFault::MissingCompanionFile`].
///
/// `#[non_exhaustive]` because additional companion file types
/// (e.g., `.uexpbulk` in IoStore) may be added in future phases.
/// `Display` produces the raw extension string so the parent error
/// message reads `.uexp` or `.ubulk` naturally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CompanionFileKind {
    /// `.uexp` — export payload bytes split out of the `.uasset` header.
    Uexp,
    /// `.ubulk` — additional bulk data (texture mips, etc.).
    /// Phase 3b's `BulkDataResolver` fires
    /// [`AssetParseFault::MissingCompanionFile { kind: Ubulk }`]
    /// when an `FByteBulkData` record's flags route to streaming
    /// but the `.ubulk` slice is absent.
    Ubulk,
    /// `.uptnl` — optional-streaming bulk data (the
    /// `BULKDATA_OptionalPayload` tier in Phase 3b). Common for
    /// IoStore-cooked optional mip chains. Absence when a record
    /// routes to optional-streaming fires
    /// [`AssetParseFault::MissingCompanionFile { kind: Uptnl }`].
    Uptnl,
}

impl fmt::Display for CompanionFileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Uexp => "uexp",
            Self::Ubulk => "ubulk",
            Self::Uptnl => "uptnl",
        };
        f.write_str(s)
    }
}

/// Structured fault categories for `.locres`
/// (`FTextLocalizationResource`) parsing (#646). Wire recipe per
/// CUE4Parse `FTextLocalizationResource.cs` / `FTextKey.cs` /
/// `FTextLocalizationResourceString.cs`; see
/// `docs/formats/data/locres.md`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LocresParseFault {
    /// Version byte above the latest supported version (3 =
    /// `Optimized_CityHash64_UTF16`). Mirrors CUE4Parse's
    /// `ParserException` on `version > Latest`.
    #[error(
        "unsupported locres version {found} (paksmith accepts 0-3; 0 only without the magic prefix)"
    )]
    UnsupportedVersion {
        /// The version byte read after the magic GUID.
        found: u8,
    },

    /// A wire field ran past the end of the file.
    #[error("unexpected EOF reading locres {field}")]
    UnexpectedEof {
        /// Which field ran short.
        field: LocresWireField,
    },

    /// An on-wire count or length is negative.
    #[error("negative locres {field}: {value}")]
    NegativeValue {
        /// Which field was negative.
        field: LocresWireField,
        /// The value read.
        value: i64,
    },

    /// An on-wire count exceeds its allocation cap.
    #[error("locres {field} {value} exceeds maximum {limit}")]
    CountExceeded {
        /// Which count exceeded.
        field: LocresWireField,
        /// The value read.
        value: u64,
        /// The cap.
        limit: u64,
    },

    /// The strings-array offset is not a valid strings-array position:
    /// negative (non-`-1`), past EOF, inside the 25-byte header prefix
    /// (stage-1), or overlapping the namespace table (stage-2).
    /// CUE4Parse seeks blindly; paksmith runs the two-stage check.
    #[error(
        "locres strings-array offset {offset} is not a valid strings-array position in a {file_len}-byte file"
    )]
    StringsOffsetOutOfBounds {
        /// The i64 offset read from the header.
        offset: i64,
        /// Total file length.
        file_len: u64,
    },

    /// A key entry's string index is negative or past the end of the
    /// strings array. CUE4Parse warns on over-range but CRASHES
    /// (uncaught `IndexOutOfRangeException`) on negative — paksmith
    /// fails closed on both.
    #[error("locres string index {index} out of range for the {count}-entry strings array")]
    StringIndexOutOfRange {
        /// The i32 index read from the entry.
        index: i32,
        /// Strings-array entry count.
        count: usize,
    },

    /// The localized strings copied out of the strings array, summed
    /// across the file, passed `MAX_LOCRES_RESOLVED_BYTES`.
    #[error("locres strings resolved from the strings array exceed {limit} bytes")]
    ResolvedStringsExceeded {
        /// The per-file cap in bytes.
        limit: u64,
    },

    /// An `FString` field is malformed (length `i32::MIN`, length
    /// exceeding the remaining bytes, or a missing null terminator).
    #[error("malformed locres FString in {field}: {detail}")]
    MalformedString {
        /// Which field held the string.
        field: LocresWireField,
        /// What was wrong.
        detail: LocresStringFault,
    },

    /// A collection reservation failed (allocator refusal). The
    /// context names the collection.
    #[error("locres allocation failed for {context}")]
    AllocationFailed {
        /// Which collection could not be reserved.
        context: LocresAllocationContext,
    },
}

/// Wire fields named by [`LocresParseFault`] diagnostics (#646).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LocresWireField {
    /// The 16-byte magic GUID / version byte header.
    Header,
    /// The `i64` localized-strings-array offset.
    StringsArrayOffset,
    /// The `i32` strings-array entry count.
    StringsArrayCount,
    /// One strings-array entry (`FString` + v2+ `i32 RefCount`).
    StringsArrayEntry,
    /// The 4-byte `EntriesCount` field (v2+, skipped).
    EntriesCount,
    /// The `u32` namespace count.
    NamespaceCount,
    /// A namespace record (v2+ `u32` hash + `FString`).
    Namespace,
    /// The `u32` per-namespace key count.
    KeyCount,
    /// A key record (v2+ `u32` hash + `FString`).
    Key,
    /// The `u32` per-entry source-string hash.
    SourceStringHash,
    /// The `i32` string index (v1+) or inline `FString` (v0).
    LocalizedString,
}

impl fmt::Display for LocresWireField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Header => "header",
            Self::StringsArrayOffset => "strings_array_offset",
            Self::StringsArrayCount => "strings_array_count",
            Self::StringsArrayEntry => "strings_array_entry",
            Self::EntriesCount => "entries_count",
            Self::NamespaceCount => "namespace_count",
            Self::Namespace => "namespace",
            Self::KeyCount => "key_count",
            Self::Key => "key",
            Self::SourceStringHash => "source_string_hash",
            Self::LocalizedString => "localized_string",
        };
        f.write_str(s)
    }
}

/// What was wrong with a malformed locres `FString` (#646).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LocresStringFault {
    /// Length was `i32::MIN` (negation would overflow).
    LengthOverflow,
    /// Length (absolute value, ×2 for UTF-16) exceeds remaining bytes.
    LengthExceedsFile,
    /// Length exceeds the per-string cap
    /// (`MAX_LOCRES_STRING_LEN = 65_536`), before allocation.
    LengthExceedsCap,
    /// A `0` code unit / byte appears before the terminator. UE never
    /// emits embedded NULs; paksmith fails closed (the oracle would
    /// keep them).
    EmbeddedNull,
    /// The UTF-16 body is not valid Unicode (an unpaired surrogate).
    /// Paksmith fails closed rather than lossy-replacing, matching the
    /// pak index reader (the oracle stores the raw units).
    InvalidUtf16,
    /// A positive-length (UTF-8) body is not valid UTF-8. Positive
    /// FStrings are UTF-8 per the codebase's FString contract; paksmith
    /// fails closed (matching the pak index reader).
    InvalidUtf8,
    /// The final character was not the required null terminator.
    MissingNullTerminator,
}

impl fmt::Display for LocresStringFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::LengthOverflow => "length is i32::MIN",
            Self::LengthExceedsFile => "length exceeds remaining bytes",
            Self::LengthExceedsCap => "length exceeds the 65536-unit cap",
            Self::EmbeddedNull => "embedded null before the terminator",
            Self::InvalidUtf16 => "invalid UTF-16 (unpaired surrogate)",
            Self::InvalidUtf8 => "invalid UTF-8",
            Self::MissingNullTerminator => "missing null terminator",
        };
        f.write_str(s)
    }
}

/// Collections named by [`LocresParseFault::AllocationFailed`] (#646).
/// Mirrors [`MappingsAllocationContext`]'s closed-set pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LocresAllocationContext {
    /// The localized-strings array.
    StringsArray,
    /// The namespace list.
    Namespaces,
    /// One namespace's key-entry list.
    KeyEntries,
}

impl fmt::Display for LocresAllocationContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::StringsArray => "strings array",
            Self::Namespaces => "namespaces",
            Self::KeyEntries => "key entries",
        };
        f.write_str(s)
    }
}

/// Carried by [`PaksmithError::MappingsParse`]. Unlike [`AssetParseFault`]
/// (hand-rolled `Display`), this enum derives `thiserror::Error`, so each
/// variant's `#[error(...)]` attribute drives the rendered string directly.
///
/// `#[non_exhaustive]` because Phase 2f tasks 2+ may add further wire-fault
/// shapes as the `.usmap` parser grows; downstream `match` arms survive
/// without source breakage.
///
/// `PartialEq + Eq + Clone` mirrors the other fault sub-enums so tests can
/// use `assert_eq!` alongside `matches!`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MappingsParseFault {
    /// Magic bytes did not match `0x30C4`.
    #[error("invalid usmap magic: found {found:#06x}, expected 0x30c4")]
    InvalidMagic {
        /// The u16 read from the start of the `.usmap` bytes.
        found: u16,
    },

    /// Version byte is not in the supported range (0–5).
    #[error("unsupported usmap version {found} (paksmith accepts 0–5)")]
    UnsupportedVersion {
        /// The version byte read from the header.
        found: u8,
    },

    /// Compression method is not supported (Oodle = 1).
    #[error(
        "unsupported usmap compression method {method} \
         (Oodle requires Phase 8 system-library support)"
    )]
    UsmapCompressionUnsupported {
        /// The compression-method byte read from the header.
        method: u8,
    },

    /// The Brotli stream uses the large-window extension. It is not part of
    /// RFC 7932, and a decoder that accepts it may size its ring buffer from
    /// the header, at up to 1 GiB, before any output is produced.
    #[error(
        "brotli large-window streams are not supported \
         (RFC 7932 caps the window at 16 MiB)"
    )]
    BrotliLargeWindowUnsupported,

    /// The Brotli stream ended before the stored payload did.
    #[error("brotli stream ends at offset {offset}, before the end of the usmap payload")]
    BrotliTrailingBytes {
        /// The file offset where the stream ended.
        offset: usize,
    },

    /// libzstd could not allocate a decompression context.
    #[error("zstd could not create a decompression context")]
    ZstdContextUnavailable,

    /// Decompressed output length did not match the header's declared size.
    #[error("decompressed size mismatch: expected {expected} bytes, got {found}")]
    DecompressedSizeMismatch {
        /// The decompressed size declared in the header.
        expected: u32,
        /// The output's length: the stored payload's for an uncompressed
        /// file, otherwise the bytes decoded, counted to at most one past the
        /// declared size.
        found: usize,
    },

    /// Wire-claimed `compressed_size` exceeds the structural cap, which
    /// refuses a malicious header claiming a multi-GiB compressed payload.
    #[error("compressed size {size} exceeds cap {limit}")]
    CompressedSizeTooLarge {
        /// The wire-claimed `compressed_size`.
        size: u32,
        /// The structural cap the value exceeded.
        limit: u32,
    },

    /// Wire-claimed `decompressed_size` exceeds the structural cap.
    /// Independent of the decompressed bytes actually produced — even
    /// if the compressed input is tiny, this header field gates the
    /// output `Vec`'s capacity.
    #[error("decompressed size {size} exceeds cap {limit}")]
    DecompressedSizeTooLarge {
        /// The wire-claimed `decompressed_size`.
        size: u32,
        /// The structural cap the value exceeded.
        limit: u32,
    },

    /// Wire-claimed `enum_count` exceeds the structural cap.
    #[error("usmap enum_count {count} exceeds cap {limit}")]
    EnumCountTooLarge {
        /// The wire-claimed `enum_count`.
        count: u32,
        /// The structural cap the value exceeded.
        limit: u32,
    },

    /// Per-enum `value_count` exceeds the structural cap.
    #[error("usmap enum value_count {count} exceeds cap {limit}")]
    EnumValueCountTooLarge {
        /// The wire-claimed `value_count`.
        count: u32,
        /// The structural cap the value exceeded.
        limit: u32,
    },

    /// A schema's `array_size`-expanded property count exceeds the
    /// structural cap. The wire encodes per-row `(schema_index,
    /// array_size, name, type)`; each row expands into `array_size`
    /// (u8) `MappedProperty` entries. The product `serial_count ×
    /// array_size` reaches ~16.7M unguarded entries (~1 GiB heap)
    /// without this cap.
    #[error("usmap schema {schema:?} expanded property count {requested} exceeds cap {limit}")]
    ExpandedPropertiesExceeded {
        /// The schema name whose expansion overflowed.
        schema: String,
        /// The post-expansion property count that would have been
        /// pushed.
        requested: u32,
        /// The structural cap the value exceeded.
        limit: u32,
    },

    /// Expanded properties summed across every schema row exceed the
    /// flattened-property cache cap.
    #[error("usmap expanded property total {requested} exceeds cap {limit}")]
    ExpandedPropertiesTotalExceeded {
        /// The running total that would have been reached.
        requested: u64,
        /// The structural cap the value exceeded.
        limit: u64,
    },

    /// Type-tree nodes summed across every schema row exceed the cap.
    #[error("usmap type-node total {requested} exceeds cap {limit}")]
    TypeNodesExceeded {
        /// The running total that would have been reached.
        requested: u64,
        /// The structural cap the value exceeded.
        limit: u64,
    },

    /// The heap estimate one load is charged would pass the cap. Each
    /// charge comes before the allocation it pays for, so that allocation
    /// is never made.
    #[error("usmap heap estimate {requested} bytes exceeds cap {limit}")]
    HeapBudgetExceeded {
        /// The running estimate that would have been reached, in bytes.
        requested: u64,
        /// The cap the estimate exceeded, in bytes.
        limit: u64,
    },

    /// Wire-claimed `schema_count` exceeds the structural cap.
    #[error("usmap schema_count {count} exceeds cap {limit}")]
    SchemaCountTooLarge {
        /// The wire-claimed `schema_count`.
        count: u32,
        /// The structural cap the value exceeded.
        limit: u32,
    },

    /// Flattened-property cache (#370) total-entry count exceeds the
    /// structural cap. Each class's flattened list concatenates its
    /// own properties with every ancestor's properties up to
    /// `MAX_INHERITANCE_DEPTH = 64` levels, so the per-class cap
    /// (`MAX_USMAP_EXPANDED_PROPERTIES_PER_SCHEMA = 65_536`) allows
    /// per-class flat lists of up to `depth × per_class` = ~4M entries.
    /// With the schema-table cap (`MAX_USMAP_SCHEMA_COUNT`), the two caps
    /// alone allow a total cache far larger than the heap budget. Found
    /// by security-review on PR #444.
    #[error(
        "usmap flattened-property cache total entries {total} exceeds cap {limit} \
         (sum of every class's inheritance-flattened property list)"
    )]
    FlattenedCacheTooLarge {
        /// The total entry count summed across every class's flattened
        /// list at the point the cap fired.
        total: u64,
        /// The structural cap the value exceeded.
        limit: u64,
    },

    /// `read_mapped_type` recursion depth exceeded
    /// `MAX_USMAP_ARRAY_NESTING_DEPTH`. The wire's `ArrayProperty`
    /// type byte (`0x08`) is followed by its inner type byte, which
    /// itself may be `0x08` — a recursive structure. Set, Map, Optional
    /// and an Enum's underlying type recurse the same way and count
    /// against the same cap. A `.usmap`
    /// claiming a few thousand sequential `0x08` bytes inside the
    /// 256 MiB `MAX_USMAP_DECOMPRESSED_SIZE` budget walks the
    /// default 8 MiB runner stack to SIGSEGV. The cap fires before
    /// the recursion hits the OS-level stack limit. Discovered by
    /// retroactive security-review on PR #443.
    #[error("usmap ArrayProperty nesting depth {depth} exceeds cap {limit}")]
    ArrayNestingTooDeep {
        /// The recursion depth at which the cap fired.
        depth: usize,
        /// The structural cap the value exceeded.
        limit: usize,
    },

    /// Wire-claimed `name_count` exceeds the structural cap.
    #[error("usmap name_count {count} exceeds cap {limit}")]
    NameCountTooLarge {
        /// The wire-claimed `name_count`.
        count: u32,
        /// The structural cap the value exceeded.
        limit: u32,
    },

    /// Wire-claimed `cv_count` (in the versioning block) exceeds the
    /// structural cap. Real `CustomVersionContainer`s top out in the
    /// low tens; the cap refuses an absurd count before the array is
    /// read.
    #[error("usmap cv_count {count} exceeds cap {limit}")]
    CvCountTooLarge {
        /// The wire-claimed `cv_count`.
        count: u32,
        /// The structural cap the value exceeded.
        limit: u32,
    },

    /// The versioning flag, a bool32, is neither 0 nor 1.
    #[error("usmap versioning flag {found} is neither 0 nor 1")]
    InvalidVersioningFlag {
        /// The flag's wire value.
        found: i32,
    },

    /// The engine version's branch, an FString in a version-5+ versioning
    /// block, is malformed: its length is `i32::MIN` or past the branch-length
    /// cap (in code units), or its last code unit is not zero.
    #[error("usmap engine-version branch: {kind}")]
    EngineBranchMalformed {
        /// What is wrong with it.
        kind: FStringFault,
    },

    /// No longer returned. An entry with `array_size` 0 emits no slot, so a
    /// schema may list more entries than its `prop_count`; a slot at or
    /// past `prop_count` is [`Self::PropCountBelowMaxSchemaIndex`] (#817).
    #[deprecated(
        since = "0.2.0",
        note = "no longer returned; a slot at or past prop_count is \
                PropCountBelowMaxSchemaIndex (#817)"
    )]
    #[error(
        "usmap schema {schema:?} declares prop_count {prop_count} < serial_count {serial_count}"
    )]
    PropCountBelowSerialCount {
        /// The schema's name.
        schema: String,
        /// The wire-declared `prop_count`.
        prop_count: u16,
        /// The wire-declared `serial_count` (number of property rows
        /// that follow).
        serial_count: u16,
    },

    /// A schema's declared `prop_count` is `<=` its largest slot: an
    /// entry's `schema_index` plus the slot's array offset. Every
    /// per-class slot index must lie in `[0, prop_count)`; a slot at
    /// or above `prop_count` would break the child-first-concat
    /// inheritance offset arithmetic in
    /// [`crate::asset::Usmap::get_all_properties`]. Issue #413.
    #[error(
        "usmap schema {schema:?} declares prop_count {prop_count} <= max emitted schema_index {max_schema_index}"
    )]
    PropCountBelowMaxSchemaIndex {
        /// The schema name whose `prop_count` was under-claimed.
        schema: String,
        /// The wire-declared `prop_count`.
        prop_count: u16,
        /// The schema's largest slot, an entry's `schema_index` plus the
        /// slot's array offset.
        max_schema_index: u16,
    },

    /// A wire-encoded name index references a slot outside the
    /// parsed name table. Distinct from [`Self::Truncated`] (short
    /// read on the wire) — the wire was fully readable, but it
    /// lied about which name-table slot to look up.
    ///
    /// `idx` carries the raw wire `i32` rather than a `usize` so the
    /// "negative idx (which wraps to a huge `usize` on the cast)" and
    /// "positive idx beyond table_len" cases are both observable from
    /// the variant payload. Issue #417 — historically these failures
    /// surfaced as [`Self::Truncated`] before the asset-side
    /// `AllocationFailed` migration removed the OOM uses of
    /// `Truncated` and made the misnomer visible.
    #[error("usmap name index {idx} out of range for {table_len}-entry name table")]
    NameIndexOutOfRange {
        /// The wire-claimed name index (signed; negative values fall
        /// through the `as usize` cast and also reach this arm).
        idx: i32,
        /// The actual name table length at lookup time.
        table_len: usize,
    },

    /// The `.usmap` ran out of bytes, or its stored payload did not decode.
    #[error("usmap data truncated at offset {offset}")]
    Truncated {
        /// Where the read that ran out began: a file offset in the header,
        /// an offset into the decompressed schema data in the tables. For
        /// the stored payload, a file offset: its start when the file is
        /// shorter than its size claims, its end when it does not decode.
        offset: usize,
    },

    /// Allocator refused a wire-driven reservation. Mirrors
    /// [`AssetParseFault::AllocationFailed`] — surfaces post-cap OOM
    /// pressure cleanly rather than collapsing it into the
    /// [`Self::Truncated`] short-read misnomer the helpers used to
    /// emit.
    #[error(
        "usmap allocation failed for {context} ({requested} {unit}): {source}",
        unit = .context.unit()
    )]
    AllocationFailed {
        /// Which table, sub-collection or buffer failed to reserve.
        context: MappingsAllocationContext,
        /// The reservation that was refused, in
        /// [`MappingsAllocationContext::unit`]s.
        requested: usize,
        /// The underlying allocator error.
        source: std::collections::TryReserveError,
    },
}

/// Fallibly reserve `count` slots on `vec`, routing any allocator
/// failure through [`IndexParseFault::AllocationFailed`] with the
/// caller-supplied [`AllocationContext`]. Sets `path: None` —
/// archive-level reservations.
///
/// `seam`: names the [`crate::seams::PakSeam`] variant paired with
/// this reservation. Mandatory (no `Option`) — every helper-routed
/// allocation is structurally bound to one of the 13 helper-routed
/// [`crate::seams::PakSeam`] variants (the index parser's, a read
/// budget's read counts, a loose read budget's identity scratch, and a
/// mounted set's winner lists). Armed from
/// integration tests via `crate::testing::oom::arm_at`; the seam
/// check is `__test_utils`-gated and production builds discard the
/// dispatch.
///
/// Covers the canonical pak-index allocation shape: `Vec<T>`
/// receiver, no per-entry path. Variable sites take another route:
///
/// - **HashMap/HashSet receivers** (`mod.rs::DedupTracker`,
///   `ByPathLookup`, `path_hash.rs::V10PhiEntries`, and
///   `mounted.rs::MountedSetWinners`' served-path set) use
///   `try_reserve` rather than `try_reserve_exact`; all but the PHI
///   map pass it to [`check_index_reserve`], and the PHI map's stays
///   inline.
/// - **Growing lists** (`mounted.rs::MountedSetWinners`' winner
///   lists, `discover.rs::Loose::file`'s `LooseIndex`) reserve one slot
///   per push with `try_reserve`, so growth stays amortized, through
///   [`check_index_reserve`]. The same context's outer list goes
///   through this helper, so `MountedSetWinners` takes both routes, and
///   a loose read budget's identity scratch reserves `LooseIndex`
///   through it, so `LooseIndex` does too.
/// - **String receivers** (`path_hash.rs` FDI full-path, `mod.rs`
///   `by_path` keys) go through [`try_index_string`]; this helper
///   specializes on `Vec<T>`.
/// - **Per-entry reservations** (`pak::read_entry` payload) carry
///   `path: Some(...)` and a `warn!()` log call alongside; kept
///   inline so the log macro stays at the failure site.
///
/// The FString UTF-8/UTF-16 buffers are reserved by a decoder shared
/// with the asset reader, which takes its check from the caller; the
/// pak index passes [`check_index_reserve`], this helper's tail.
///
/// # Asymmetry with `try_reserve_asset`
///
/// The asset-side helper drops its `context` parameter and derives
/// it from the seam via [`crate::seams::AssetSeam::context`]. The
/// index-side helper keeps `context` separate because five `PakSeam`
/// variants (`CompressedReserve`, `ScratchReserve`, `Lz4OutputReserve`,
/// `BlockOutputReserve`, `BlockGrowReserve`) surface as `DecompressionFault`, not
/// `IndexParseFault`, so a unified
/// `PakSeam::context() -> AllocationContext` accessor would be a
/// partial function. Those direct-call variants never reach this
/// helper, and neither do `FdiFullPath` and `ByPathKey` (through
/// [`try_index_string`]) or `DedupTracker`, `ByPathLookup`,
/// `MountedSetPathBytes`, `FstringUtf16` and `FstringUtf8` (through
/// [`check_index_reserve`] directly), so the remaining 13 helper-routed
/// variants do pair 1:1 with their contexts — but the structural binding lives in
/// [`crate::seams::PakSeam`]'s per-variant doc-comments rather than
/// a `const fn` accessor. Future cleanup path: split `PakSeam` into
/// `PakIndexSeam` + `PakDirectSeam` so the type system rejects
/// non-helper-routed variants at the boundary; left out of scope
/// for #276 since it's a separable rename.
///
/// Security reviewers grep for `AllocationContext::` to enumerate
/// every reservation site — the helper preserves that discipline
/// because each call site still names its variant explicitly.
pub(crate) fn try_reserve_index<T>(
    vec: &mut Vec<T>,
    count: usize,
    context: AllocationContext,
    seam: crate::seams::PakSeam,
) -> crate::Result<()> {
    check_index_reserve(vec.try_reserve_exact(count), count, context, seam)
}

/// `reserve`, a reservation of `count` slots, run through `seam`'s OOM
/// injection and mapped to [`IndexParseFault::AllocationFailed`] with
/// `context` and `path: None`. [`try_reserve_index`] calls it for a
/// `Vec` and [`try_index_string`] for a `String`; the pak index's
/// FString reads call it with the shared decoder's reservation, and
/// `PakIndex::from_entries` with its hash tables', and
/// `MountedSet::winning_paths` with its winner lists', virtual paths' and
/// served-path set's, and a loose listing (`discover.rs::Loose::file`)
/// with its index's.
pub(crate) fn check_index_reserve(
    reserve: Result<(), std::collections::TryReserveError>,
    count: usize,
    context: AllocationContext,
    // Underscore prefix silences the unused-parameter warning in
    // non-`__test_utils` builds, where `seam_check!` expands to nothing.
    _seam: crate::seams::PakSeam,
) -> crate::Result<()> {
    crate::seams::seam_check!(reserve, crate::seams::SeamSite::Pak(_seam));
    reserve.map_err(|source| PaksmithError::InvalidIndex {
        fault: IndexParseFault::AllocationFailed {
            context,
            requested: count,
            source,
            path: None,
        },
    })
}

/// An empty `String` with exactly `capacity` bytes reserved through
/// [`check_index_reserve`] at `seam`, for the caller to fill with
/// `push_str`, where `to_owned` or `format!` would abort on allocation
/// failure.
pub(crate) fn try_index_string(
    capacity: usize,
    context: AllocationContext,
    seam: crate::seams::PakSeam,
) -> crate::Result<String> {
    let mut s = String::new();
    check_index_reserve(s.try_reserve_exact(capacity), capacity, context, seam)?;
    Ok(s)
}

/// Fallibly reserve `count` slots on `vec`, routing any allocator
/// failure through [`AssetParseFault::AllocationFailed`] wrapped in
/// [`PaksmithError::AssetParse`] carrying the asset's source path.
///
/// Asset-side counterpart to [`try_reserve_index`], for the canonical
/// `Vec<T>` receiver; see [`check_asset_reserve`].
pub(crate) fn try_reserve_asset<T>(
    vec: &mut Vec<T>,
    count: usize,
    asset_path: &str,
    seam: crate::seams::AssetSeam,
) -> crate::Result<()> {
    check_asset_reserve(vec.try_reserve_exact(count), count, asset_path, seam)
}

/// `reserve`, a reservation of `count` slots on any receiver, run
/// through `seam`'s OOM injection and mapped to
/// [`AssetParseFault::AllocationFailed`]. Every asset-side seam is
/// reached through here: through [`try_reserve_asset`] for a `Vec`, or
/// directly with a reservation made elsewhere (a `HashMap`'s, the
/// FString decoder's, a growth in
/// [`crate::fallible_read::read_to_end_within`] or
/// [`crate::fallible_read::grow_within`], or a
/// [`crate::codec::decode_block`] output reservation). `seam` is mandatory
/// and the [`crate::error::AssetAllocationContext`] comes from
/// [`crate::seams::AssetSeam::context`], so one variant sets both the
/// OOM-injection slot and the wire-stable fault context.
pub(crate) fn check_asset_reserve(
    reserve: Result<(), std::collections::TryReserveError>,
    count: usize,
    asset_path: &str,
    seam: crate::seams::AssetSeam,
) -> crate::Result<()> {
    crate::seams::seam_check!(reserve, crate::seams::SeamSite::Asset(seam));
    reserve.map_err(|source| PaksmithError::AssetParse {
        asset_path: asset_path.to_string(),
        fault: AssetParseFault::AllocationFailed {
            context: seam.context(),
            requested: count,
            source,
        },
    })
}

/// [`check_asset_reserve`] at `seam`, as the `reserved` callback of
/// [`crate::fallible_read::read_to_end_within`] or
/// [`crate::fallible_read::grow_within`], or the `reserve` callback of
/// [`crate::codec::decode_block`].
pub(crate) fn asset_reserved(
    asset_path: &str,
    seam: crate::seams::AssetSeam,
) -> impl FnMut(Result<(), std::collections::TryReserveError>, usize) -> crate::Result<()> + '_ {
    move |reserve, count| check_asset_reserve(reserve, count, asset_path, seam)
}

/// `src` copied into a buffer reserved by [`try_reserve_asset`] at
/// `seam`, where `to_vec` would abort on allocation failure.
pub(crate) fn try_copy_asset(
    src: &[u8],
    asset_path: &str,
    seam: crate::seams::AssetSeam,
) -> crate::Result<Vec<u8>> {
    let mut copy = Vec::new();
    try_reserve_asset(&mut copy, src.len(), asset_path, seam)?;
    copy.extend_from_slice(src);
    Ok(copy)
}

/// Build a [`PaksmithError::MappingsParse`] wrapping
/// [`MappingsParseFault::AllocationFailed`] for an OOM site in the
/// `.usmap` parser. Used by every `try_reserve` call site in
/// `asset/mappings.rs`, directly or through [`check_mappings_reserve`],
/// to route allocator-refused reservations through the typed fault
/// variant rather than collapsing them into the
/// [`MappingsParseFault::Truncated`] short-read misnomer the helpers
/// historically emitted.
///
/// Open-coded constructor (rather than a generic
/// `try_reserve_mappings<T>` helper) so the same path serves both
/// `Vec` and `HashMap` reservations: each caller makes its own
/// `try_reserve` and `mappings_alloc_failed` wraps the returned
/// `TryReserveError`.
pub(crate) fn mappings_alloc_failed(
    context: MappingsAllocationContext,
    requested: usize,
    source: TryReserveError,
) -> PaksmithError {
    PaksmithError::MappingsParse {
        fault: MappingsParseFault::AllocationFailed {
            context,
            requested,
            source,
        },
    }
}

/// `reserve`, a reservation of `requested` units, run through `seam`'s
/// OOM injection and mapped to [`MappingsParseFault::AllocationFailed`]
/// with the context [`crate::seams::MappingsSeam::context`] pairs it with.
pub(crate) fn check_mappings_reserve(
    reserve: Result<(), TryReserveError>,
    requested: usize,
    seam: crate::seams::MappingsSeam,
) -> crate::Result<()> {
    crate::seams::seam_check!(reserve, crate::seams::SeamSite::Mappings(seam));
    reserve.map_err(|source| mappings_alloc_failed(seam.context(), requested, source))
}

/// A real refused reservation, for tests that build an allocation fault.
#[cfg(test)]
pub(crate) fn refused_reservation() -> TryReserveError {
    Vec::<u8>::new().try_reserve(usize::MAX).unwrap_err()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_parse_display_clamps_name_fields() {
        use crate::untrusted::test_support::hostile_name;

        let faults = [
            (
                "PROP",
                AssetParseFault::UnversionedTypeNotSupported {
                    type_byte: 0xEE,
                    property_name: hostile_name("PROP"),
                },
            ),
            (
                "CLS",
                AssetParseFault::UnversionedSchemaMissing {
                    class_name: hostile_name("CLS"),
                },
            ),
            (
                "STRUCT",
                AssetParseFault::UnversionedNativeStructUnsupported {
                    struct_name: hostile_name("STRUCT"),
                },
            ),
            (
                "CLS",
                AssetParseFault::UnversionedSlotUnmapped {
                    class_name: hostile_name("CLS"),
                    slot: 7,
                },
            ),
            (
                "ARR",
                AssetParseFault::ArrayOfStructHeaderMissing {
                    array_name: hostile_name("ARR"),
                },
            ),
            (
                "ARR",
                AssetParseFault::ArrayOfStructHeaderTypeMismatch {
                    array_name: hostile_name("ARR"),
                    got_type: "IntProperty".into(),
                },
            ),
            (
                "GOT",
                AssetParseFault::ArrayOfStructHeaderTypeMismatch {
                    array_name: "Items".into(),
                    got_type: hostile_name("GOT"),
                },
            ),
            (
                "PIX",
                AssetParseFault::UnsupportedPixelFormat {
                    name: hostile_name("PIX"),
                },
            ),
            (
                "FMT",
                AssetParseFault::PixelFormatDecodeFailed {
                    format: hostile_name("FMT"),
                    reason: "bad block".into(),
                },
            ),
        ];
        for (tag, fault) in faults {
            let shown = fault.to_string();
            assert!(shown.contains(&format!("{tag}KEPT")), "{shown:?}");
            assert!(shown.contains('…'), "{shown:?}");
            assert!(!shown.contains(&format!("{tag}CUT")), "{shown:?}");
        }
    }

    #[test]
    fn replay_keeps_variant_and_display() {
        let alloc_failure = refused_reservation();
        let errors = [
            PaksmithError::Decryption {
                path: Some("a.pak".into()),
            },
            PaksmithError::UnsupportedVersion { version: 99 },
            PaksmithError::Decompression {
                path: "a.ubulk".into(),
                offset: 7,
                fault: DecompressionFault::SizeUnderrun {
                    actual: 1,
                    expected: 2,
                },
            },
            PaksmithError::AssetParse {
                fault: AssetParseFault::MissingCompanionFile {
                    kind: CompanionFileKind::Ubulk,
                },
                asset_path: "a.uasset".into(),
            },
            PaksmithError::MappingsParse {
                fault: MappingsParseFault::InvalidMagic { found: 0x1234 },
            },
            PaksmithError::LocresParse {
                fault: LocresParseFault::UnsupportedVersion { found: 9 },
            },
            PaksmithError::InvalidFooter {
                fault: InvalidFooterFault::OtherUnpromoted {
                    reason: "bad magic".into(),
                },
            },
            PaksmithError::InvalidIndex {
                fault: IndexParseFault::AllocationFailed {
                    context: AllocationContext::EntryPayloadBytes,
                    requested: usize::MAX,
                    source: alloc_failure,
                    path: Some("a/b.uasset".into()),
                },
            },
            PaksmithError::EntryNotFound {
                path: "a/b.uasset".into(),
            },
            PaksmithError::MountPoint {
                archive: "a.pak".into(),
                mount_point: "/Game/".into(),
                fault: MountPointFault::TooLong { len: 9, max: 8 },
            },
            PaksmithError::InvalidArgument {
                arg: "key",
                reason: "not hex".into(),
            },
            PaksmithError::HashMismatch {
                target: HashTarget::Index,
                expected: "aa".into(),
                actual: "bb".into(),
            },
            PaksmithError::IntegrityStripped {
                target: HashTarget::Fdi,
            },
            PaksmithError::Io(io::Error::from_raw_os_error(2)),
            PaksmithError::Io(io::Error::new(io::ErrorKind::InvalidData, "bad block")),
            PaksmithError::Io(io::Error::from(io::ErrorKind::UnexpectedEof)),
            PaksmithError::Internal {
                context: "contract".into(),
            },
            PaksmithError::UnsupportedFeature {
                context: "tiles".into(),
            },
            PaksmithError::Profile {
                fault: ProfileFault::NoKeyForGuid {
                    id: "game".into(),
                    guid: "00".into(),
                },
            },
        ];
        for err in &errors {
            let replayed = err.replay();
            assert_eq!(
                std::mem::discriminant(&replayed),
                std::mem::discriminant(err)
            );
            assert_eq!(replayed.to_string(), err.to_string());
            if let (PaksmithError::Io(original), PaksmithError::Io(copy)) = (err, &replayed) {
                assert_eq!(copy.kind(), original.kind());
                assert_eq!(copy.raw_os_error(), original.raw_os_error());
            }
        }
    }

    #[test]
    fn replay_keeps_a_discovery_fault_and_its_io_error() {
        fn io_detail(err: &PaksmithError) -> Option<(io::ErrorKind, Option<i32>)> {
            match err {
                PaksmithError::Discovery {
                    fault: DiscoveryFault::Unreadable { source },
                    ..
                } => Some((source.kind(), source.raw_os_error())),
                _ => None,
            }
        }

        let faults = [
            DiscoveryFault::NotADirectory,
            DiscoveryFault::TooManyEntries { cap: 3 },
            DiscoveryFault::TooDeep { cap: 32 },
            DiscoveryFault::TooManyPathBytes { cap: 64 },
            DiscoveryFault::Unreadable {
                source: io::Error::from_raw_os_error(13),
            },
            DiscoveryFault::Unreadable {
                source: io::Error::new(io::ErrorKind::OutOfMemory, "reading `Paks/a`"),
            },
        ];
        for err in faults.map(discovery_error) {
            let replayed = err.replay();
            assert_eq!(replayed.to_string(), err.to_string());
            assert_eq!(io_detail(&replayed), io_detail(&err), "{err}");
        }
    }

    /// `with_index_path` MUST preserve any path the inner fault
    /// already carries. The FDI walk is one of potentially several
    /// future enrichment boundaries; if a deeper layer happens to
    /// know the path first, we don't want the FDI walk to clobber
    /// it. Pin the runtime check in `set_path_if_unset`'s
    /// `if path.is_none()` arms.
    #[test]
    fn with_index_path_does_not_overwrite_existing_path() {
        let err = PaksmithError::InvalidIndex {
            fault: IndexParseFault::BoundsExceeded {
                field: WireField::UncompressedSize,
                value: 100,
                limit: 50,
                unit: BoundsUnit::Bytes,
                path: Some("Original/path.uasset".into()),
            },
        };
        let enriched = err.with_index_path("New/path.uasset");
        let PaksmithError::InvalidIndex {
            fault: IndexParseFault::BoundsExceeded { path: Some(p), .. },
        } = enriched
        else {
            panic!("expected enriched BoundsExceeded with Some(path)");
        };
        assert_eq!(p, "Original/path.uasset");
    }

    /// `with_index_path` MUST be a no-op for fault variants that
    /// don't carry a `path` field. Pin the closed match in
    /// `set_path_if_unset` so a future contributor accidentally
    /// adding `EncodedFault::OffsetUsizeOverflow` (or any other
    /// no-path variant) to the enriching arm gets caught here, not
    /// by an operator confused why an offset-overflow error suddenly
    /// claims a path.
    #[test]
    fn with_index_path_is_no_op_on_non_path_carrying_variant() {
        // `MissingFullDirectoryIndex` is unambiguously path-less:
        // it's an archive-level fault (no per-entry context) and
        // the variant carries no fields at all. Any future
        // contributor accidentally moving it to the enriching arm
        // would break this test.
        let err = PaksmithError::InvalidIndex {
            fault: IndexParseFault::MissingFullDirectoryIndex,
        };
        let enriched = err.with_index_path("Some/path.uasset");
        assert!(
            !enriched.to_string().contains("Some/path.uasset"),
            "MissingFullDirectoryIndex has no path field; \
             with_index_path must not introduce one. Display was: {enriched}"
        );
    }

    #[test]
    fn error_display_decryption_with_path() {
        let err = PaksmithError::Decryption {
            path: Some("Game/Content.pak".into()),
        };
        assert_eq!(
            err.to_string(),
            "decryption failed for `Game/Content.pak`: invalid or missing AES key"
        );
    }

    #[test]
    fn error_display_decryption_in_memory() {
        let err = PaksmithError::Decryption { path: None };
        assert_eq!(
            err.to_string(),
            "decryption failed: invalid or missing AES key"
        );
    }

    #[test]
    fn error_display_unsupported_version() {
        let err = PaksmithError::UnsupportedVersion { version: 99 };
        assert_eq!(err.to_string(), "unsupported pak version 99");
    }

    #[test]
    fn error_display_invalid_footer_other() {
        let err = PaksmithError::InvalidFooter {
            fault: InvalidFooterFault::OtherUnpromoted {
                reason: "magic mismatch".into(),
            },
        };
        assert_eq!(err.to_string(), "invalid pak footer: magic mismatch");
    }

    /// Issue #64: pin the new typed-variant Display strings for the
    /// two index-bounds-check sites. Companion to the typed-`matches!`
    /// regression tests in footer.rs's tests module.
    #[test]
    fn error_display_invalid_footer_index_region_offset_overflow() {
        let err = PaksmithError::InvalidFooter {
            fault: InvalidFooterFault::IndexRegionOffsetOverflow {
                offset: u64::MAX,
                size: 1,
            },
        };
        let s = err.to_string();
        assert!(s.contains("invalid pak footer:"), "got: {s}");
        assert!(s.contains("overflows u64"), "got: {s}");
        assert!(s.contains("offset="), "got: {s}");
        assert!(s.contains("size="), "got: {s}");
    }

    #[test]
    fn error_display_invalid_footer_index_region_past_file_size() {
        let err = PaksmithError::InvalidFooter {
            fault: InvalidFooterFault::IndexRegionPastFileSize {
                offset: 1_536,
                size: 512,
                file_size: 1_024,
            },
        };
        let s = err.to_string();
        assert!(s.contains("invalid pak footer:"), "got: {s}");
        assert!(s.contains("past EOF"), "got: {s}");
        // Pin all three raw inputs (#64 type-design HIGH: must
        // expose offset+size separately, not just the computed sum,
        // so operators can spot which footer field was lying).
        assert!(s.contains("offset=1536"), "got: {s}");
        assert!(s.contains("size=512"), "got: {s}");
        assert!(s.contains("file_size=1024"), "got: {s}");
    }

    #[test]
    fn error_display_decompression_includes_path_and_fault() {
        // Use ZlibStreamError as a representative variant; the
        // wire-stable Display string mirrors the prior `reason: String`
        // shape ("zlib block N: <message>").
        let err = PaksmithError::Decompression {
            path: "Content/X.uasset".into(),
            offset: 1024,
            fault: DecompressionFault::ZlibStreamError {
                block_index: 0,
                kind: io::ErrorKind::InvalidData,
                message: "invalid zlib stream".into(),
            },
        };
        assert_eq!(
            err.to_string(),
            "decompression failed for `Content/X.uasset` at offset 1024: zlib block 0: invalid zlib stream"
        );
    }

    // Per-variant Display assertions for DecompressionFault. The
    // `Display` impl carries a wire-stable contract (operator log
    // greps and monitoring rules key on these strings); these tests
    // pin every variant's rendered output against the pre-promotion
    // `format!` text so accidental drift fails CI rather than
    // silently breaking downstream observability. Mirrors the
    // per-variant test pattern used for `InvalidFooterFault` above.

    #[test]
    fn decompression_fault_display_unsupported_method() {
        let fault = DecompressionFault::UnsupportedMethod {
            method: CompressionMethod::Oodle,
        };
        assert_eq!(fault.to_string(), "unsupported compression method Oodle");
    }

    /// The wire-stable arm renders the method with `{method:?}`, whose
    /// output differs from the operator-facing prose
    /// `CompressionMethod::display_name` produces — most visibly for
    /// the unknown variants (`UnknownByName("LZMA")` vs
    /// `unknown ("LZMA")`), but also for two known codecs (`Lz4` vs
    /// `LZ4`, `None` vs `none`).
    ///
    /// The primary guard against swapping them is that
    /// `CompressionMethod` has NO `Display` impl, so `{method}` here is
    /// a compile error (see `display_name`'s doc for why that absence
    /// is deliberate). This test is the belt to that braces: it pins
    /// the exact operator-visible string, so any future rewrite of the
    /// rendering — including one that re-adds `Display` first — fails
    /// here rather than silently changing text that log greps key on.
    #[test]
    fn decompression_fault_display_keeps_debug_rendering_of_the_method() {
        let fault = DecompressionFault::UnsupportedMethod {
            method: CompressionMethod::UnknownByName("LZMA".to_string()),
        };
        assert_eq!(
            fault.to_string(),
            "unsupported compression method UnknownByName(\"LZMA\")"
        );
    }

    #[test]
    fn decompression_fault_display_decompression_bomb() {
        let fault = DecompressionFault::DecompressionBomb {
            block_index: 3,
            actual: 4097,
            claimed_uncompressed: 4096,
        };
        assert_eq!(
            fault.to_string(),
            "block 3 pushed total to 4097 bytes, exceeding uncompressed_size 4096"
        );
    }

    #[test]
    fn decompression_fault_display_non_final_block_size_mismatch() {
        let fault = DecompressionFault::NonFinalBlockSizeMismatch {
            block_index: 1,
            expected: 65536,
            actual: 32768,
        };
        assert_eq!(
            fault.to_string(),
            "non-final block 1 decompressed to 32768 bytes, expected 65536"
        );
    }

    #[test]
    fn decompression_fault_display_size_underrun() {
        let fault = DecompressionFault::SizeUnderrun {
            actual: 100,
            expected: 200,
        };
        assert_eq!(fault.to_string(), "decompressed 100 bytes, expected 200");
    }

    #[test]
    fn decompression_fault_display_compressed_block_reserve_failed() {
        // Construct a real `TryReserveError` by asking for a
        // pathologically large allocation. The Display string of
        // `TryReserveError` itself is platform-dependent (it bottoms
        // out in `AllocError` / `CapacityOverflow`), so the test
        // pins only the format-string scaffold around it via
        // `starts_with` rather than a full equality check on the
        // tail.
        let source = Vec::<u8>::new()
            .try_reserve_exact(usize::MAX)
            .expect_err("usize::MAX byte reservation must fail");
        let fault = DecompressionFault::CompressedBlockReserveFailed {
            block_index: 0,
            requested: 64,
            source,
        };
        let s = fault.to_string();
        assert!(
            s.starts_with("could not reserve 64 bytes for block 0: "),
            "wire-stable prefix drifted: got {s:?}"
        );
    }

    #[test]
    fn decompression_fault_display_zlib_scratch_reserve_failed() {
        let source = Vec::<u8>::new()
            .try_reserve_exact(usize::MAX)
            .expect_err("usize::MAX byte reservation must fail");
        let fault = DecompressionFault::ZlibScratchReserveFailed {
            block_index: 2,
            requested: 1024,
            already_committed: 4096,
            source,
        };
        let s = fault.to_string();
        assert!(
            s.starts_with(
                "could not reserve 1024 more bytes for zlib block 2 (block_out.len() = 4096): "
            ),
            "wire-stable prefix drifted: got {s:?}"
        );
    }

    #[test]
    fn decompression_fault_display_lz4_output_reserve_failed() {
        let source = Vec::<u8>::new()
            .try_reserve_exact(usize::MAX)
            .expect_err("usize::MAX byte reservation must fail");
        let fault = DecompressionFault::Lz4OutputReserveFailed {
            block_index: 3,
            requested: 65536,
            source,
        };
        let s = fault.to_string();
        assert!(
            s.starts_with("could not reserve 65536 output bytes for lz4 block 3: "),
            "wire-stable prefix drifted: got {s:?}"
        );
    }

    #[test]
    fn decompression_fault_display_lz4_decode_error() {
        let fault = DecompressionFault::Lz4DecodeError {
            block_index: 1,
            message: "expected another byte, found none".into(),
        };
        assert_eq!(
            fault.to_string(),
            "lz4 block 1: expected another byte, found none"
        );
    }

    #[test]
    fn decompression_fault_display_block_output_reserve_failed() {
        for (codec, prefix) in [
            (
                "zstd",
                "could not reserve 65536 output bytes for zstd block 3: ",
            ),
            (
                "gzip",
                "could not reserve 65536 output bytes for gzip block 3: ",
            ),
        ] {
            let source = refused_reservation();
            let expected = format!("{prefix}{source}");
            let fault = DecompressionFault::BlockOutputReserveFailed {
                codec,
                block_index: 3,
                requested: 65536,
                source,
            };
            assert_eq!(fault.to_string(), expected);
        }
    }

    #[test]
    fn decompression_fault_display_block_decode_failed() {
        for (codec, expected) in [
            ("zstd", "zstd block 1: corrupt block"),
            ("gzip", "gzip block 1: corrupt block"),
        ] {
            let fault = DecompressionFault::BlockDecodeFailed {
                codec,
                block_index: 1,
                message: "corrupt block".into(),
            };
            assert_eq!(fault.to_string(), expected);
        }
    }

    #[test]
    fn decompression_fault_display_block_context_unavailable() {
        let fault = DecompressionFault::BlockContextUnavailable {
            codec: "zstd",
            block_index: 2,
        };
        assert_eq!(
            fault.to_string(),
            "zstd could not create a decompression context for block 2"
        );
    }

    #[test]
    fn error_display_invalid_argument() {
        let err = PaksmithError::InvalidArgument {
            arg: "--filter",
            reason: "unmatched bracket".into(),
        };
        assert_eq!(
            err.to_string(),
            "invalid argument `--filter`: unmatched bracket"
        );
    }

    #[test]
    fn error_display_hash_mismatch_index() {
        let err = PaksmithError::HashMismatch {
            target: HashTarget::Index,
            expected: "abcdef1234".into(),
            actual: "0000000000".into(),
        };
        assert_eq!(
            err.to_string(),
            "SHA1 mismatch: index expected=abcdef1234 actual=0000000000"
        );
    }

    #[test]
    fn error_display_hash_mismatch_entry_includes_path() {
        let err = PaksmithError::HashMismatch {
            target: HashTarget::Entry {
                path: "Content/X.uasset".into(),
            },
            expected: "abcdef".into(),
            actual: "000000".into(),
        };
        assert_eq!(
            err.to_string(),
            "SHA1 mismatch: entry `Content/X.uasset` expected=abcdef actual=000000"
        );
    }

    #[test]
    fn error_from_io() {
        let io_err = io::Error::new(io::ErrorKind::NotFound, "file missing");
        let err: PaksmithError = io_err.into();
        assert!(matches!(err, PaksmithError::Io(_)));
    }

    /// The `From<io::Error>` impl must preserve the inner error's
    /// `kind`. A debugging caller that does
    /// `if let PaksmithError::Io(e) = err { e.kind() }` should get
    /// the original ErrorKind, not a default. Without this pin a
    /// future `From` rewrite that swaps to
    /// `io::Error::other(io_err.to_string())` would compile but
    /// silently lose the kind discriminator.
    #[test]
    fn error_from_io_preserves_kind() {
        let io_err = io::Error::new(io::ErrorKind::NotFound, "file missing");
        let err: PaksmithError = io_err.into();
        let PaksmithError::Io(inner) = err else {
            panic!("expected PaksmithError::Io");
        };
        assert_eq!(inner.kind(), io::ErrorKind::NotFound);

        // Also pin a non-NotFound kind so a future regression that
        // hard-coded `NotFound` in the From impl wouldn't slip through.
        let io_err = io::Error::new(io::ErrorKind::PermissionDenied, "denied");
        let err: PaksmithError = io_err.into();
        let PaksmithError::Io(inner) = err else {
            panic!("expected PaksmithError::Io");
        };
        assert_eq!(inner.kind(), io::ErrorKind::PermissionDenied);
    }

    /// Sanity-check the `AssetParse` wrapper format. Variant-level
    /// Display strings are pinned by `asset_parse_display_*` tests.
    #[test]
    fn error_display_asset_parse() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Maps/Demo.uasset".to_string(),
            fault: AssetParseFault::UnsupportedLegacyFileVersion { version: -6 },
        };
        assert!(
            format!("{err}")
                .starts_with("asset deserialization failed for `Game/Maps/Demo.uasset`:")
        );
    }

    /// A long archive path is clamped in every top-level error message, and
    /// the hash target, that renders one.
    #[test]
    fn path_bearing_displays_bound_a_long_path() {
        use crate::untrusted::test_support::{assert_message_clamps_long_path, long_path};

        let shown = [
            PaksmithError::AssetParse {
                asset_path: long_path(),
                fault: AssetParseFault::UnversionedWithoutMappings,
            }
            .to_string(),
            PaksmithError::Decompression {
                path: long_path(),
                offset: 0,
                fault: DecompressionFault::UnsupportedMethod {
                    method: CompressionMethod::Oodle,
                },
            }
            .to_string(),
            PaksmithError::EntryNotFound { path: long_path() }.to_string(),
            PaksmithError::Decryption {
                path: Some(long_path()),
            }
            .to_string(),
            IndexParseFault::FieldMismatch {
                path: long_path(),
                field: WireField::UncompressedSize,
                index_value: "1".into(),
                payload_value: "2".into(),
            }
            .to_string(),
            IndexParseFault::U64ArithmeticOverflow {
                path: Some(long_path()),
                operation: OverflowSite::EncodedBlockEnd,
            }
            .to_string(),
            HashTarget::Entry { path: long_path() }.to_string(),
            mount_point_error(long_path().into(), "m").to_string(),
            PaksmithError::Discovery {
                root: long_path().into(),
                fault: DiscoveryFault::NotADirectory,
            }
            .to_string(),
            mount_point_error("a.pak".into(), &long_path()).to_string(),
            PaksmithError::LooseListing {
                root: long_path().into(),
                fault: DiscoveryFault::NotADirectory,
            }
            .to_string(),
            loose_entry_error(long_path().into(), "a", LooseEntryFault::Replaced).to_string(),
            loose_entry_error("Mods".into(), &long_path(), LooseEntryFault::Replaced).to_string(),
        ];

        for message in shown {
            assert_message_clamps_long_path(&message);
        }
    }

    fn discovery_error(fault: DiscoveryFault) -> PaksmithError {
        PaksmithError::Discovery {
            root: "Game/Paks".into(),
            fault,
        }
    }

    #[test]
    fn discovery_display_names_each_fault() {
        let cases = [
            (DiscoveryFault::NotADirectory, "not a directory"),
            (
                DiscoveryFault::Unreadable {
                    source: io::Error::new(io::ErrorKind::NotFound, "gone"),
                },
                "unreadable: gone",
            ),
            (
                DiscoveryFault::TooManyEntries { cap: 3 },
                "more than 3 directory entries",
            ),
            (
                DiscoveryFault::TooDeep { cap: 32 },
                "directories nested deeper than 32",
            ),
            (
                DiscoveryFault::TooManyPathBytes { cap: 64 },
                "more than 64 bytes of paths",
            ),
        ];
        for (fault, want) in cases {
            assert_eq!(fault.to_string(), want);
        }
        assert_eq!(
            discovery_error(DiscoveryFault::TooDeep { cap: 2 }).to_string(),
            "cannot discover archives under `Game/Paks`: directories nested deeper than 2"
        );
    }

    #[test]
    fn an_unreadable_discovery_fault_chains_its_io_error() {
        use std::error::Error as _;

        let fault = DiscoveryFault::Unreadable {
            source: io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
        };
        assert_eq!(
            fault.source().map(ToString::to_string).as_deref(),
            Some("denied")
        );
        assert!(DiscoveryFault::NotADirectory.source().is_none());
    }

    fn loose_entry_error(root: PathBuf, path: &str, fault: LooseEntryFault) -> PaksmithError {
        PaksmithError::LooseEntry {
            root,
            path: path.to_owned(),
            fault,
        }
    }

    fn io(kind: io::ErrorKind, message: &str) -> io::Error {
        io::Error::new(kind, message)
    }

    #[test]
    fn loose_display_names_each_fault() {
        let cases = [
            (
                LooseEntryFault::Vanished {
                    source: io(io::ErrorKind::NotFound, "gone"),
                },
                "gone since it was listed: gone",
            ),
            (
                LooseEntryFault::Replaced,
                "replaced by another file since it was listed",
            ),
            (
                LooseEntryFault::Resized {
                    listed: 4,
                    found: 5,
                },
                "listed at 4 bytes, found 5",
            ),
            (
                LooseEntryFault::TooLarge { size: 9, cap: 8 },
                "9 bytes, over the 8-byte limit",
            ),
            (
                LooseEntryFault::Unreadable {
                    source: io(io::ErrorKind::PermissionDenied, "denied"),
                },
                "unreadable: denied",
            ),
            (
                LooseEntryFault::ReadBudget {
                    fault: Box::new(IndexParseFault::BoundsExceeded {
                        field: WireField::EntryReads,
                        value: 3,
                        limit: 2,
                        unit: BoundsUnit::Items,
                        path: None,
                    }),
                },
                "refused by the read budget: entry_reads 3 exceeds maximum 2 items",
            ),
        ];
        for (fault, want) in cases {
            assert_eq!(fault.to_string(), want);
        }
        let entry = loose_entry_error("Mods/L".into(), "G/A.uasset", LooseEntryFault::Replaced);
        assert_eq!(
            entry.to_string(),
            "loose file `G/A.uasset` under `Mods/L`: replaced by another file since it was listed"
        );
        let listing = PaksmithError::LooseListing {
            root: "Mods/L".into(),
            fault: DiscoveryFault::TooDeep { cap: 2 },
        };
        assert_eq!(
            listing.to_string(),
            "cannot list loose files under `Mods/L`: directories nested deeper than 2"
        );
    }

    #[test]
    fn replay_keeps_a_loose_fault_and_its_io_error() {
        use std::error::Error as _;

        fn io_detail(err: &PaksmithError) -> Option<(io::ErrorKind, Option<i32>, String)> {
            let source = match err {
                PaksmithError::LooseListing { fault, .. } => fault.source(),
                PaksmithError::LooseEntry { fault, .. } => fault.source(),
                _ => None,
            }?;
            let source = source.downcast_ref::<io::Error>()?;
            Some((source.kind(), source.raw_os_error(), source.to_string()))
        }

        let entry = |fault| loose_entry_error("Mods".into(), "a", fault);
        let errors = [
            PaksmithError::LooseListing {
                root: "Mods".into(),
                fault: DiscoveryFault::Unreadable {
                    source: io::Error::from_raw_os_error(13),
                },
            },
            entry(LooseEntryFault::Vanished {
                source: io::Error::from_raw_os_error(2),
            }),
            entry(LooseEntryFault::Unreadable {
                source: io(io::ErrorKind::OutOfMemory, "no room"),
            }),
            entry(LooseEntryFault::Replaced),
            entry(LooseEntryFault::Resized {
                listed: 4,
                found: 5,
            }),
            entry(LooseEntryFault::TooLarge { size: 9, cap: 8 }),
            entry(LooseEntryFault::ReadBudget {
                fault: Box::new(IndexParseFault::BoundsExceeded {
                    field: WireField::PayloadExtentTotal,
                    value: 4,
                    limit: 3,
                    unit: BoundsUnit::Bytes,
                    path: Some("a".into()),
                }),
            }),
        ];
        for err in &errors {
            let replayed = err.replay();
            let kinds = [&replayed, err].map(std::mem::discriminant);
            assert_eq!(kinds[0], kinds[1]);
            assert_eq!(replayed.to_string(), err.to_string());
            assert_eq!(io_detail(&replayed), io_detail(err), "{err}");
        }
        let with_source = errors.iter().filter_map(io_detail).count();
        assert_eq!(with_source, 3);
    }

    fn mount_point_error(archive: PathBuf, mount_point: &str) -> PaksmithError {
        PaksmithError::MountPoint {
            archive,
            mount_point: mount_point.to_owned(),
            fault: MountPointFault::EscapesRoot,
        }
    }

    #[test]
    fn mount_point_display_names_each_fault() {
        let cases = [
            (
                MountPointFault::TooLong { len: 300, max: 256 },
                "300 bytes, over the 256-byte limit",
            ),
            (
                MountPointFault::NotEngineRelative,
                "does not start with `../../../`",
            ),
            (
                MountPointFault::EscapesRoot,
                "has a `..` segment after the leading `../../../`",
            ),
            (
                MountPointFault::InvalidSegment,
                "has a `.` segment, or one holding `\\`, `:` or a control character",
            ),
            (
                MountPointFault::UnportableSegment,
                "has a segment ending in `.` or a space",
            ),
        ];
        for (fault, want) in cases {
            assert_eq!(fault.to_string(), want);
        }
        assert_eq!(
            mount_point_error("a/b.pak".into(), "../../../G/../").to_string(),
            "invalid mount point `../../../G/../` in `a/b.pak`: has a `..` segment \
             after the leading `../../../`"
        );
    }

    /// A long entry path is clamped in every pak index fault message that
    /// renders one.
    #[test]
    fn index_fault_displays_bound_a_long_path() {
        use crate::untrusted::test_support::{assert_message_clamps_long_path, long_path};

        let shown = [
            IndexParseFault::BoundsExceeded {
                field: WireField::UncompressedSize,
                value: 2,
                limit: 1,
                unit: BoundsUnit::Bytes,
                path: Some(long_path()),
            }
            .to_string(),
            IndexParseFault::AllocationFailed {
                context: AllocationContext::FStringUtf8Bytes,
                requested: 1,
                source: refused_reservation(),
                path: Some(long_path()),
            }
            .to_string(),
            IndexParseFault::U64ExceedsPlatformUsize {
                field: WireField::UncompressedSize,
                value: 1,
                path: Some(long_path()),
            }
            .to_string(),
            IndexParseFault::ShortEntryRead {
                path: long_path(),
                written: 1,
                expected: 2,
            }
            .to_string(),
            IndexParseFault::OffsetPastFileSize {
                path: long_path(),
                kind: OffsetPastFileSizeKind::EntryHeaderOffset {
                    entry_offset: 2,
                    file_size_max: 1,
                },
            }
            .to_string(),
            IndexParseFault::BlockBoundsViolation {
                path: long_path(),
                block_index: 0,
                kind: BlockBoundsKind::StartOverlapsHeader {
                    block_start: 0,
                    payload_start_min: 1,
                },
            }
            .to_string(),
            IndexParseFault::PhiFdiInconsistency {
                path: long_path(),
                kind: PhiFdiInconsistencyKind::MissingPhiEntry,
                expected_hash: 0,
                fdi_offset: 0,
                phi_offset: 0,
            }
            .to_string(),
            EncodedFault::OffsetOob {
                path: long_path(),
                offset: 2,
                blob_size: 1,
            }
            .to_string(),
            EncodedFault::NonEncodedIndexOob {
                path: long_path(),
                index: 2,
                count: 1,
            }
            .to_string(),
            EncodedFault::OffsetUsizeOverflow {
                path: long_path(),
                offset: -1,
            }
            .to_string(),
            EncodedFault::CompressedSizeMismatch {
                claimed: 1,
                computed: 2,
                path: Some(long_path()),
            }
            .to_string(),
        ];

        for message in shown {
            assert_message_clamps_long_path(&message);
        }
    }

    #[test]
    fn asset_parse_display_invalid_magic() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Maps/Demo.uasset".to_string(),
            fault: AssetParseFault::InvalidMagic {
                observed: 0xDEAD_BEEF,
                expected: 0x9E2A_83C1,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Maps/Demo.uasset`: \
             invalid uasset magic: observed 0xdeadbeef, expected 0x9e2a83c1"
        );
    }

    #[test]
    fn asset_parse_display_unsupported_legacy_version() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::UnsupportedLegacyFileVersion { version: -6 },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             unsupported legacy file version -6 (paksmith Phase 2a accepts -7, -8, and -9)"
        );
    }

    #[test]
    fn asset_parse_display_uncooked_asset() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::UncookedAsset {
                package_flags: 0,
                file_version_ue4: 522,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             uncooked asset (package_flags=0x00000000, file_version_ue4=522); \
             paksmith requires PKG_FilterEditorOnly to be set on assets at \
             FileVersionUE4 >= 520"
        );
    }

    #[test]
    fn asset_parse_display_unsupported_file_version_ue4() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::UnsupportedFileVersionUE4 {
                version: 503,
                minimum: 504,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             unsupported FileVersionUE4 503 (minimum 504)"
        );
    }

    #[test]
    fn asset_parse_display_unversioned_package() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::UnversionedPackage {
                legacy_file_version: -7,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: unversioned package (legacy file \
             version -7): its summary records no object version"
        );
    }

    #[test]
    fn asset_parse_display_unsupported_file_version_ue5() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::UnsupportedFileVersionUE5 {
                version: 1014,
                first_unsupported: 1014,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             unsupported FileVersionUE5 1014 (paksmith supports up to 1013)"
        );
    }

    #[test]
    fn asset_parse_display_bounds_exceeded() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::BoundsExceeded {
                field: AssetWireField::NameCount,
                value: 2_000_000,
                limit: 1_048_576,
                unit: BoundsUnit::Items,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             name_count 2000000 exceeds maximum 1048576 items"
        );
    }

    #[test]
    fn asset_parse_display_invalid_offset() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::InvalidOffset {
                field: AssetWireField::ExportSerialOffset,
                offset: 9999,
                asset_size: 1000,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             export_serial_offset offset 9999 out of bounds (asset size 1000)"
        );
    }

    #[test]
    fn asset_parse_display_negative_value() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::NegativeValue {
                field: AssetWireField::NameCount,
                value: -1,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             name_count value -1 is negative"
        );
    }

    #[test]
    fn asset_parse_display_package_index_oob() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::PackageIndexOob {
                field: AssetWireField::ImportOuterIndex,
                index: 99,
                table_size: 4,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             import_outer_index 99 out of bounds (table has 4 entries)"
        );
    }

    #[test]
    fn asset_parse_display_package_index_underflow() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::PackageIndexUnderflow {
                field: AssetWireField::ImportOuterIndex,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             import_outer_index value was i32::MIN (structurally undecodable as PackageIndex)"
        );
    }

    #[test]
    fn asset_parse_display_unsupported_compression_in_summary() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::UnsupportedCompressionInSummary {
                site: CompressionInSummarySite::CompressionFlags,
                observed: 1,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             unsupported in-summary compression: compression_flags = 1 \
             (modern UE writers emit 0)"
        );
    }

    #[test]
    fn asset_parse_display_fstring_malformed() {
        // Use `LengthIsZero` as a representative inner kind. The outer
        // `AssetParseFault::FStringMalformed` Display delegates verbatim
        // to `FStringFault::Display` — matching the precedent in
        // `IndexParseFault::FStringMalformed`. No "FString:" prefix is
        // added by the outer arm; the wrapper provides asset-path
        // context and the inner `FStringFault::LengthIsZero` message
        // already starts with "FString".
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::FStringMalformed {
                kind: FStringFault::LengthIsZero,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             FString length is zero (UE writes empty as len=1+nul)"
        );
    }

    #[test]
    fn asset_parse_display_u64_exceeds_platform_usize() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::U64ExceedsPlatformUsize {
                field: AssetWireField::TotalHeaderSize,
                value: u64::MAX,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             total_header_size value 18446744073709551615 exceeds platform usize"
        );
    }

    #[test]
    fn asset_parse_display_allocation_failed() {
        // Construct a real `TryReserveError` via a pathologically large
        // reservation. `TryReserveError`'s Display is std-controlled
        // and platform-dependent (it bottoms out in `AllocError` /
        // `CapacityOverflow`), so this test pins only the wire-stable
        // prefix produced by our format string. Mirrors the pattern
        // used by the `DecompressionFault` allocation tests above.
        let source = Vec::<u8>::new()
            .try_reserve_exact(usize::MAX)
            .expect_err("usize::MAX byte reservation must fail");
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::AllocationFailed {
                context: AssetAllocationContext::ExportPayloadBytes,
                requested: 1024,
                source,
            },
        };
        let s = format!("{err}");
        assert!(
            s.starts_with(
                "asset deserialization failed for `x.uasset`: \
                 could not reserve 1024 bytes for export payload bytes: "
            ),
            "wire-stable prefix drifted: got {s:?}"
        );
    }

    #[test]
    fn asset_parse_display_u64_arithmetic_overflow() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::U64ArithmeticOverflow {
                operation: AssetOverflowSite::NameTableExtent,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             u64 arithmetic overflow during name-table extent computation"
        );
    }

    #[test]
    fn asset_parse_display_unexpected_eof() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::UnexpectedEof {
                field: AssetWireField::ImportCount,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             unexpected EOF reading import_count"
        );
    }

    #[test]
    fn asset_parse_display_invalid_bool32() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::InvalidBool32 {
                field: AssetWireField::ExportForcedExport,
                observed: 2,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             export_forced_export bool32 value 2 is not 0 or 1 \
             (CUE4Parse's FArchive.ReadBoolean rejects any other value)"
        );
    }

    #[test]
    fn mappings_parse_display_invalid_magic() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::InvalidMagic { found: 0x1234 },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: invalid usmap magic: found 0x1234, expected 0x30c4"
        );
    }

    #[test]
    fn mappings_parse_display_invalid_versioning_flag() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::InvalidVersioningFlag { found: 2 },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: usmap versioning flag 2 is neither 0 nor 1"
        );
    }

    #[test]
    fn mappings_parse_display_unsupported_version() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::UnsupportedVersion { found: 9 },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: unsupported usmap version 9 (paksmith accepts 0–5)"
        );
    }

    #[test]
    fn mappings_parse_display_engine_branch_malformed() {
        for (kind, expected) in [
            (
                FStringFault::LengthExceedsMaximum {
                    length: 65_537,
                    maximum: 65_536,
                },
                "usmap deserialization failed: usmap engine-version branch: \
                 FString length 65537 exceeds maximum 65536",
            ),
            (
                FStringFault::MissingNullTerminator {
                    encoding: FStringEncoding::Utf16,
                },
                "usmap deserialization failed: usmap engine-version branch: \
                 UTF-16 FString missing null terminator",
            ),
            (
                FStringFault::LengthIsI32Min,
                "usmap deserialization failed: usmap engine-version branch: \
                 FString length i32::MIN overflows",
            ),
        ] {
            let err = PaksmithError::MappingsParse {
                fault: MappingsParseFault::EngineBranchMalformed { kind },
            };
            assert_eq!(err.to_string(), expected);
        }
    }

    #[test]
    fn mappings_parse_display_unsupported_compression() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::UsmapCompressionUnsupported { method: 1 },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: unsupported usmap compression method 1 (Oodle requires Phase 8 system-library support)"
        );
    }

    #[test]
    fn mappings_parse_display_type_nodes() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::TypeNodesExceeded {
                requested: 4_194_305,
                limit: 4_194_304,
            },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: usmap type-node total 4194305 exceeds cap 4194304"
        );
    }

    #[test]
    fn mappings_parse_display_heap_budget() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::HeapBudgetExceeded {
                requested: 536_870_913,
                limit: 536_870_912,
            },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: usmap heap estimate 536870913 bytes exceeds cap 536870912"
        );
    }

    #[test]
    fn mappings_parse_display_expanded_properties_total() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::ExpandedPropertiesTotalExceeded {
                requested: 4_194_305,
                limit: 4_194_304,
            },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: usmap expanded property total 4194305 exceeds cap 4194304"
        );
    }

    #[test]
    fn mappings_parse_display_brotli_large_window() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::BrotliLargeWindowUnsupported,
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: brotli large-window streams are not supported \
             (RFC 7932 caps the window at 16 MiB)"
        );
    }

    #[test]
    fn mappings_parse_display_zstd_context_unavailable() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::ZstdContextUnavailable,
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: zstd could not create a decompression context"
        );
    }

    #[test]
    fn mappings_parse_display_brotli_trailing_bytes() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::BrotliTrailingBytes { offset: 61 },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: brotli stream ends at offset 61, \
             before the end of the usmap payload"
        );
    }

    #[test]
    fn locres_parse_display_pins_rendered_strings() {
        use LocresParseFault as F;
        let cases: &[(PaksmithError, &str)] = &[
            (
                PaksmithError::LocresParse {
                    fault: F::UnsupportedVersion { found: 7 },
                },
                "locres deserialization failed: unsupported locres version 7 (paksmith accepts 0-3; 0 only without the magic prefix)",
            ),
            (
                PaksmithError::LocresParse {
                    fault: F::UnexpectedEof {
                        field: LocresWireField::NamespaceCount,
                    },
                },
                "locres deserialization failed: unexpected EOF reading locres namespace_count",
            ),
            (
                PaksmithError::LocresParse {
                    fault: F::NegativeValue {
                        field: LocresWireField::StringsArrayCount,
                        value: -3,
                    },
                },
                "locres deserialization failed: negative locres strings_array_count: -3",
            ),
            (
                PaksmithError::LocresParse {
                    fault: F::CountExceeded {
                        field: LocresWireField::KeyCount,
                        value: 9,
                        limit: 4,
                    },
                },
                "locres deserialization failed: locres key_count 9 exceeds maximum 4",
            ),
            (
                PaksmithError::LocresParse {
                    fault: F::StringsOffsetOutOfBounds {
                        offset: 999,
                        file_len: 100,
                    },
                },
                "locres deserialization failed: locres strings-array offset 999 is not a valid strings-array position in a 100-byte file",
            ),
            (
                PaksmithError::LocresParse {
                    fault: F::StringIndexOutOfRange {
                        index: -1,
                        count: 2,
                    },
                },
                "locres deserialization failed: locres string index -1 out of range for the 2-entry strings array",
            ),
            (
                PaksmithError::LocresParse {
                    fault: F::ResolvedStringsExceeded { limit: 268_435_456 },
                },
                "locres deserialization failed: locres strings resolved from the strings array exceed 268435456 bytes",
            ),
            (
                PaksmithError::LocresParse {
                    fault: F::MalformedString {
                        field: LocresWireField::Key,
                        detail: LocresStringFault::MissingNullTerminator,
                    },
                },
                "locres deserialization failed: malformed locres FString in key: missing null terminator",
            ),
            (
                PaksmithError::LocresParse {
                    fault: F::AllocationFailed {
                        context: LocresAllocationContext::StringsArray,
                    },
                },
                "locres deserialization failed: locres allocation failed for strings array",
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(&format!("{err}"), expected);
        }
    }

    #[test]
    fn mappings_parse_display_decompressed_size_mismatch() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::DecompressedSizeMismatch {
                expected: 100,
                found: 80,
            },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: decompressed size mismatch: expected 100 bytes, got 80"
        );
    }

    #[test]
    fn mappings_parse_display_compressed_size_too_large() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::CompressedSizeTooLarge {
                size: 1_073_741_824,
                limit: 67_108_864,
            },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: compressed size 1073741824 exceeds cap 67108864"
        );
    }

    #[test]
    fn mappings_parse_display_decompressed_size_too_large() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::DecompressedSizeTooLarge {
                size: 1_073_741_824,
                limit: 67_108_864,
            },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: decompressed size 1073741824 exceeds cap 67108864"
        );
    }

    #[test]
    fn mappings_parse_display_enum_count_too_large() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::EnumCountTooLarge {
                count: 1_000_000,
                limit: 4_096,
            },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: usmap enum_count 1000000 exceeds cap 4096"
        );
    }

    #[test]
    fn mappings_parse_display_enum_value_count_too_large() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::EnumValueCountTooLarge {
                count: 65_535,
                limit: 1_024,
            },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: usmap enum value_count 65535 exceeds cap 1024"
        );
    }

    #[test]
    fn mappings_parse_display_expanded_properties_exceeded() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::ExpandedPropertiesExceeded {
                schema: "Hero".to_string(),
                requested: 100_000,
                limit: 65_536,
            },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: usmap schema \"Hero\" expanded property count 100000 exceeds cap 65536"
        );
    }

    #[test]
    fn mappings_parse_display_flattened_cache_too_large() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::FlattenedCacheTooLarge {
                total: 5_000_000,
                limit: 4_194_304,
            },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: usmap flattened-property cache total entries 5000000 exceeds cap 4194304 (sum of every class's inheritance-flattened property list)"
        );
    }

    #[test]
    #[allow(deprecated, reason = "pins the retired variant's wire-stable Display")]
    fn mappings_parse_display_prop_count_below_serial_count() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::PropCountBelowSerialCount {
                schema: "Hero".to_string(),
                prop_count: 0,
                serial_count: 2,
            },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: usmap schema \"Hero\" declares prop_count 0 < serial_count 2"
        );
    }

    #[test]
    fn mappings_parse_display_prop_count_below_max_schema_index() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::PropCountBelowMaxSchemaIndex {
                schema: "Hero".to_string(),
                prop_count: 2,
                max_schema_index: 5,
            },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: usmap schema \"Hero\" declares prop_count 2 <= max emitted schema_index 5"
        );
    }

    #[test]
    fn mappings_parse_display_schema_count_too_large() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::SchemaCountTooLarge {
                count: 5000,
                limit: 4096,
            },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: usmap schema_count 5000 exceeds cap 4096"
        );
    }

    #[test]
    fn mappings_parse_display_array_nesting_too_deep() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::ArrayNestingTooDeep {
                depth: 17,
                limit: 16,
            },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: usmap ArrayProperty nesting depth 17 exceeds cap 16"
        );
    }

    #[test]
    fn mappings_parse_display_name_index_out_of_range() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::NameIndexOutOfRange {
                idx: 99,
                table_len: 2,
            },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: usmap name index 99 out of range for 2-entry name table"
        );
    }

    #[test]
    fn mappings_parse_display_name_index_out_of_range_negative() {
        // Negative wire indices surface through the same path; pin
        // that the i32 carry preserves the sign in Display so
        // triage scripts can distinguish "negative wire value" from
        // "positive index past table_len".
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::NameIndexOutOfRange {
                idx: -1,
                table_len: 5,
            },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: usmap name index -1 out of range for 5-entry name table"
        );
    }

    #[test]
    fn mappings_parse_display_truncated() {
        let err = PaksmithError::MappingsParse {
            fault: MappingsParseFault::Truncated { offset: 128 },
        };
        assert_eq!(
            format!("{err}"),
            "usmap deserialization failed: usmap data truncated at offset 128"
        );
    }

    #[test]
    fn asset_parse_display_unversioned_without_mappings() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Data/Hero.uasset".to_string(),
            fault: AssetParseFault::UnversionedWithoutMappings,
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Data/Hero.uasset`: \
             asset has PKG_UnversionedProperties but no .usmap mappings were provided"
        );
    }

    #[test]
    fn asset_parse_display_property_tag_negative_size_reuses_negative_value() {
        // Phase 2b property-tag negative sizes reuse the existing
        // AssetParseFault::NegativeValue variant with field=PropertyTagSize.
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::NegativeValue {
                field: AssetWireField::PropertyTagSize,
                value: -42,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             property_tag_size value -42 is negative"
        );
    }

    #[test]
    fn asset_parse_display_property_tag_size_exceeds_cap_reuses_bounds_exceeded() {
        // Phase 2b property-tag oversize reuses BoundsExceeded with
        // unit=BoundsUnit::Bytes. Pins variant choice + field tag's
        // Display together so a future rename is forced through here.
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::BoundsExceeded {
                field: AssetWireField::PropertyTagSize,
                value: 20_000_000,
                limit: 16_777_216,
                unit: BoundsUnit::Bytes,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             property_tag_size 20000000 exceeds maximum 16777216 bytes"
        );
    }

    #[test]
    fn asset_parse_display_property_tag_size_mismatch() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::PropertyTagSizeMismatch {
                expected_end: 1024,
                actual_pos: 1020,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             property tag size mismatch: expected cursor at 1024, was at 1020"
        );
    }

    #[test]
    fn asset_parse_display_property_depth_exceeded() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::PropertyDepthExceeded {
                depth: 129,
                limit: 128,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             property depth 129 exceeds limit 128"
        );
    }

    #[test]
    fn asset_parse_display_property_tag_count_exceeded() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::PropertyTagCountExceeded { limit: 65536 },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             property tag count exceeded limit 65536 (missing None terminator?)"
        );
    }

    #[test]
    fn asset_parse_display_derived_string_budget_exceeded() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::DerivedStringBudgetExceeded { limit: 268_435_456 },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             copied names and paths exceeded the per-package budget of 268435456 bytes"
        );
    }

    // ---------------------------------------------------------------
    // IndexParseFault::Display pin tests (issue #50)
    //
    // Pin the operator-visible substrings (path, field name, numeric
    // values, unit labels) for each variant. We assert substrings, not
    // exact message text, so trivial wording polish — punctuation,
    // word reordering, capitalization tweaks — doesn't break the
    // tests. The substrings chosen are the fields downstream
    // dashboards/log greps would key on.
    //
    // Coverage rationale: every IndexParseFault variant Display arm
    // gets at least one test. Variants with optional fields
    // (BoundsExceeded, AllocationFailed, U64ExceedsPlatformUsize,
    // U64ArithmeticOverflow with Option<String> path) get both Some
    // and None branches pinned, since the two branches use distinct
    // format strings.
    // ---------------------------------------------------------------

    /// Helper: stringify an `IndexParseFault` via the wrapping
    /// `PaksmithError::InvalidIndex`. Tests want the wire-stable
    /// operator output, which is what `{err}` emits — the
    /// `#[error("invalid pak index: {fault}")]` `thiserror` template
    /// prefixes a category label, but the `{fault}` interpolation
    /// goes through `IndexParseFault::Display` directly. Using
    /// `fault.to_string()` skips the prefix and gives us the
    /// inner-Display text we're pinning.
    fn fault_display(fault: &IndexParseFault) -> String {
        fault.to_string()
    }

    #[test]
    fn index_parse_fault_display_encoded_compressed_size_mismatch_with_path() {
        let s = fault_display(&IndexParseFault::Encoded {
            kind: EncodedFault::CompressedSizeMismatch {
                claimed: u64::MAX - 1,
                computed: 12_288,
                path: Some("Content/foo.uasset".into()),
            },
        });
        assert!(s.contains("Content/foo.uasset"), "got: {s}");
        assert!(s.contains("encoded compressed_size mismatch"), "got: {s}");
        // Pin both numbers — operators chasing the diagnostic need
        // to see claimed AND computed to spot which one's the lie.
        assert!(s.contains(&(u64::MAX - 1).to_string()), "got: {s}");
        assert!(s.contains("12288"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_encoded_compressed_size_mismatch_no_path() {
        // Pre-FDI-walk path-less branch (read_encoded fires before
        // the FDI walk knows the virtual path; with_index_path
        // fills it in afterward, but the path-less Display branch
        // is the format used in any context that doesn't go through
        // enrichment).
        let s = fault_display(&IndexParseFault::Encoded {
            kind: EncodedFault::CompressedSizeMismatch {
                claimed: 1_000_000,
                computed: 500_000,
                path: None,
            },
        });
        assert!(
            !s.contains("entry `"),
            "path-less must not include `entry`: {s}"
        );
        assert!(s.contains("encoded compressed_size mismatch"), "got: {s}");
        assert!(s.contains("1000000"), "got: {s}");
        assert!(s.contains("500000"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_bounds_exceeded_with_path() {
        let s = fault_display(&IndexParseFault::BoundsExceeded {
            field: WireField::UncompressedSize,
            value: 1_000_000_000,
            limit: 100_000_000,
            unit: BoundsUnit::Bytes,
            path: Some("Content/Big.uasset".into()),
        });
        assert!(s.contains("Content/Big.uasset"), "got: {s}");
        // Anchor with surrounding text so the limit's substring
        // overlap with the value (`100000000` ⊂ `1000000000`) doesn't
        // create a false-positive when the value drops out of the
        // template entirely.
        assert!(s.contains("uncompressed_size 1000000000"), "got: {s}");
        assert!(s.contains("maximum 100000000 bytes"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_bounds_exceeded_archive_level() {
        // Archive-level: no per-entry path. Different format-string
        // branch from the per-entry case above.
        let s = fault_display(&IndexParseFault::BoundsExceeded {
            field: WireField::FdiFileCount,
            value: 999_999,
            limit: 1_000,
            unit: BoundsUnit::Items,
            path: None,
        });
        assert!(
            !s.contains("entry `"),
            "archive-level must not include `entry`: {s}"
        );
        assert!(s.contains("file_count"), "got: {s}");
        assert!(s.contains("999999"), "got: {s}");
        assert!(s.contains("1000"), "got: {s}");
        assert!(s.contains("items"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_allocation_failed_with_path() {
        // TryReserveError can't be constructed directly — get one by
        // attempting an obviously-unreservable allocation.
        let source = Vec::<u8>::new()
            .try_reserve_exact(usize::MAX)
            .expect_err("reserving usize::MAX must fail");
        let s = fault_display(&IndexParseFault::AllocationFailed {
            context: AllocationContext::InlineCompressionBlocks,
            requested: 1_048_576,
            source,
            path: Some("Content/Mid.uasset".into()),
        });
        // Pin adjacency of count + unit + context (the format-string
        // shape, not just substring containment) so a reordering or
        // template change is caught loudly.
        assert!(
            s.contains("1048576 items for compression blocks for entry `Content/Mid.uasset`"),
            "got: {s}"
        );
    }

    #[test]
    fn index_parse_fault_display_allocation_failed_archive_level() {
        let source = Vec::<u8>::new()
            .try_reserve_exact(usize::MAX)
            .expect_err("reserving usize::MAX must fail");
        let s = fault_display(&IndexParseFault::AllocationFailed {
            context: AllocationContext::V10IndexEntries,
            requested: 100_000,
            source,
            path: None,
        });
        assert!(
            !s.contains("entry `"),
            "archive-level must not include `entry`: {s}"
        );
        assert!(
            s.contains("100000 items for entries for v10+ index"),
            "got: {s}"
        );
    }

    /// PR #144 R1 finding (sev 6): the AllocationFailed Display tests
    /// only covered `BoundsUnit::Items`, even though the byte-mode case
    /// is the entire motivation of the new `unit` field. This test
    /// pins the byte-mode rendering of every `*Bytes` AllocationContext
    /// variant — and would have caught the R1 "bytes for bytes" Display
    /// stutter before merge.
    #[test]
    fn index_parse_fault_display_allocation_failed_bytes_unit_no_stutter() {
        let make_source = || {
            Vec::<u8>::new()
                .try_reserve_exact(usize::MAX)
                .expect_err("reserving usize::MAX must fail")
        };

        // The four `*Bytes`-suffixed contexts. Pin the exact rendered
        // shape so the bare-noun-phrase Display convention is enforced
        // — any future rename that adds back the leading "bytes" to a
        // context Display string would re-introduce the R1 stutter and
        // fail this test.
        let cases: &[(AllocationContext, &str)] = &[
            (
                AllocationContext::EntryPayloadBytes,
                "could not reserve 65536 bytes for entry payload",
            ),
            (
                AllocationContext::V10MainIndexBytes,
                "could not reserve 65536 bytes for v10+ index",
            ),
            (
                AllocationContext::V10EncodedEntriesBytes,
                "could not reserve 65536 bytes for v10+ encoded entries",
            ),
            (
                AllocationContext::V10FdiBytes,
                "could not reserve 65536 bytes for v10+ full directory index",
            ),
        ];
        for (context, expected_prefix) in cases {
            let s = fault_display(&IndexParseFault::AllocationFailed {
                context: *context,
                requested: 65_536,
                source: make_source(),
                path: None,
            });
            assert!(
                s.contains(expected_prefix),
                "context={context:?}: expected prefix `{expected_prefix}`, got: {s}"
            );
            // Negative assertion: the stutter "bytes for bytes" must NOT appear.
            assert!(
                !s.contains("bytes for bytes"),
                "context={context:?}: rendered text contains `bytes for bytes` stutter: {s}"
            );
        }
    }

    #[test]
    fn index_parse_fault_display_u64_exceeds_platform_usize_with_path() {
        let s = fault_display(&IndexParseFault::U64ExceedsPlatformUsize {
            field: WireField::UncompressedSize,
            value: u64::MAX,
            path: Some("Content/Huge.uasset".into()),
        });
        assert!(s.contains("Content/Huge.uasset"), "got: {s}");
        assert!(s.contains("uncompressed_size"), "got: {s}");
        assert!(s.contains(&u64::MAX.to_string()), "got: {s}");
        assert!(s.contains("usize"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_u64_exceeds_platform_usize_archive_level() {
        let s = fault_display(&IndexParseFault::U64ExceedsPlatformUsize {
            field: WireField::IndexSize,
            value: u64::MAX,
            path: None,
        });
        assert!(!s.contains("entry `"), "got: {s}");
        assert!(s.contains("index_size"), "got: {s}");
        // Pin the full token so this variant is distinguishable from
        // EncodedOffsetUsizeOverflow ("doesn't fit in usize"). Bare
        // contains("usize") would cross-render without failure.
        assert!(s.contains("exceeds platform usize"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_field_mismatch() {
        let s = fault_display(&IndexParseFault::FieldMismatch {
            path: "Content/X.uasset".into(),
            field: WireField::CompressedSize,
            index_value: "100".into(),
            payload_value: "200".into(),
        });
        assert!(s.contains("Content/X.uasset"), "got: {s}");
        assert!(s.contains("compressed_size"), "got: {s}");
        // Anchor with the diagnostic-category label so a future
        // reword (e.g., to "field disagreement") fails loudly.
        assert!(s.contains("in-data header mismatch"), "got: {s}");
        // Anchor index_value and payload_value with their key prefixes.
        assert!(s.contains("index=100"), "got: {s}");
        assert!(s.contains("data=200"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_fstring_malformed_delegates_to_inner() {
        let s = fault_display(&IndexParseFault::FStringMalformed {
            kind: FStringFault::LengthIsI32Min,
        });
        // Display delegates to FStringFault::Display verbatim — substring
        // pin on the canonical message.
        assert!(s.contains("i32::MIN"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_encoded_offset_oob() {
        let s = fault_display(&IndexParseFault::Encoded {
            kind: EncodedFault::OffsetOob {
                path: "Content/foo.uasset".into(),
                offset: 5_000,
                blob_size: 2_048,
            },
        });
        assert!(s.contains("Content/foo.uasset"), "got: {s}");
        assert!(s.contains("5000"), "got: {s}");
        assert!(s.contains("2048"), "got: {s}");
        assert!(s.contains("encoded"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_non_encoded_index_oob() {
        let s = fault_display(&IndexParseFault::Encoded {
            kind: EncodedFault::NonEncodedIndexOob {
                path: "Content/bar.uasset".into(),
                index: 7,
                count: 3,
            },
        });
        assert!(s.contains("Content/bar.uasset"), "got: {s}");
        assert!(s.contains('7'), "got: {s}");
        assert!(s.contains('3'), "got: {s}");
        assert!(s.contains("non-encoded"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_missing_full_directory_index() {
        let s = fault_display(&IndexParseFault::MissingFullDirectoryIndex);
        assert!(s.contains("v10+"), "got: {s}");
        assert!(s.contains("full directory index"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_u64_arithmetic_overflow_with_path() {
        let s = fault_display(&IndexParseFault::U64ArithmeticOverflow {
            path: Some("Content/Y.uasset".into()),
            operation: OverflowSite::OffsetPlusHeader,
        });
        assert!(s.contains("Content/Y.uasset"), "got: {s}");
        // Operator-stable token from OverflowSite::Display.
        assert!(s.contains("offset+header"), "got: {s}");
        assert!(s.contains("overflows u64"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_u64_arithmetic_overflow_no_path() {
        let s = fault_display(&IndexParseFault::U64ArithmeticOverflow {
            path: None,
            operation: OverflowSite::EncodedSingleBlockEnd,
        });
        assert!(!s.contains("entry `"), "got: {s}");
        assert!(s.contains("encoded_single_block_end"), "got: {s}");
        assert!(s.contains("overflows u64"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_short_entry_read() {
        let s = fault_display(&IndexParseFault::ShortEntryRead {
            path: "Content/Z.uasset".into(),
            written: 50,
            expected: 100,
        });
        assert!(s.contains("Content/Z.uasset"), "got: {s}");
        // Anchor: bare `contains("50")` would be satisfied by "100"
        // elsewhere in the message. Pin the full token instead.
        assert!(s.contains("wrote 50 of 100"), "got: {s}");
        assert!(s.contains("short read"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_compression_block_invalid() {
        let s = fault_display(&IndexParseFault::CompressionBlockInvalid {
            start: 200,
            end: 100,
        });
        // Pin the start-vs-end ordering so a future swap that
        // accidentally rendered `start 100 exceeds end 200` would
        // fail here.
        assert!(s.contains("start 200"), "got: {s}");
        assert!(s.contains("end 100"), "got: {s}");
        assert!(s.contains("compression block"), "got: {s}");
        assert!(s.contains("exceeds"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_fdi_file_count_exceeded() {
        let s = fault_display(&IndexParseFault::Encoded {
            kind: EncodedFault::FdiFileCountExceeded { claimed: 42 },
        });
        assert!(s.contains("42"), "got: {s}");
        assert!(s.contains("FDI"), "got: {s}");
        assert!(s.contains("file_count"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_encoded_offset_usize_overflow() {
        let s = fault_display(&IndexParseFault::Encoded {
            kind: EncodedFault::OffsetUsizeOverflow {
                path: "Content/baz.uasset".into(),
                offset: -123,
            },
        });
        assert!(s.contains("Content/baz.uasset"), "got: {s}");
        assert!(s.contains("-123"), "got: {s}");
        // Pin the full token so this is distinguishable from
        // U64ExceedsPlatformUsize ("exceeds platform usize").
        assert!(s.contains("doesn't fit in usize"), "got: {s}");
    }

    /// Per-region wire-stable Display strings
    /// (`verify_main_index_region returned SkippedEncrypted …`, etc.)
    /// so operator log greps see a deterministic message even when
    /// the typed variant is split by `region`.
    #[test]
    fn index_parse_fault_display_unexpected_skipped_encrypted_per_region() {
        let main = fault_display(&IndexParseFault::UnexpectedSkippedEncrypted {
            region: IndexRegionKind::Main,
        });
        assert_eq!(
            main,
            "verify_main_index_region returned SkippedEncrypted (internal invariant violated)"
        );
        let fdi = fault_display(&IndexParseFault::UnexpectedSkippedEncrypted {
            region: IndexRegionKind::Fdi,
        });
        assert_eq!(
            fdi,
            "verify_fdi_region returned SkippedEncrypted (internal invariant violated)"
        );
        let phi = fault_display(&IndexParseFault::UnexpectedSkippedEncrypted {
            region: IndexRegionKind::Phi,
        });
        assert_eq!(
            phi,
            "verify_phi_region returned SkippedEncrypted (internal invariant violated)"
        );
    }

    /// `StreamEntryToDispatchedUnsupportedCompression` Display
    /// renders the bypassed-early-reject diagnostic, naming
    /// `check_read` as the early-reject, plus the offending
    /// [`CompressionMethod`] variant, so operator log greps see both
    /// where the reject lives and the specific arm that tripped.
    #[test]
    fn index_parse_fault_display_stream_entry_to_dispatched_unsupported_compression() {
        let s = fault_display(
            &IndexParseFault::StreamEntryToDispatchedUnsupportedCompression {
                method: CompressionMethod::Gzip,
            },
        );
        assert!(
            s.starts_with(
                "stream_entry_to dispatch reached an unsupported \
                 CompressionMethod arm — the read's early-reject in \
                 check_read was bypassed"
            ),
            "got: {s}"
        );
        // Method detail must be present so operators can grep for
        // which arm tripped.
        assert!(s.contains("Gzip"), "got: {s}");
    }

    /// Pin the wire-stable Display string for
    /// `EncodedEntryZeroBlocks` (no payload to render — single
    /// canonical message).
    #[test]
    fn index_parse_fault_display_encoded_entry_zero_blocks() {
        let s = fault_display(&IndexParseFault::EncodedEntryZeroBlocks);
        assert_eq!(
            s,
            "encoded entry has compression method but block_count == 0"
        );
    }

    #[test]
    fn index_parse_fault_display_offset_past_file_size_entry_header_offset() {
        let s = fault_display(&IndexParseFault::OffsetPastFileSize {
            path: "Content/A.uasset".into(),
            kind: OffsetPastFileSizeKind::EntryHeaderOffset {
                entry_offset: 5_000,
                file_size_max: 4_000,
            },
        });
        assert!(s.contains("Content/A.uasset"), "got: {s}");
        assert!(s.contains("header offset past file_size"), "got: {s}");
        // Issue #216: per-variant struct payload still renders via the
        // wire-stable `observed=`/`limit=` tokens on the parent
        // OffsetPastFileSize Display arm.
        assert!(s.contains("observed=5000"), "got: {s}");
        assert!(s.contains("limit=4000"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_offset_past_file_size_payload_end_bounds() {
        let s = fault_display(&IndexParseFault::OffsetPastFileSize {
            path: "Content/B.uasset".into(),
            kind: OffsetPastFileSizeKind::PayloadEndBounds {
                payload_end: 10_000,
                file_size_max: 9_000,
            },
        });
        assert!(s.contains("Content/B.uasset"), "got: {s}");
        assert!(s.contains("payload end past file_size"), "got: {s}");
        assert!(s.contains("observed=10000"), "got: {s}");
        assert!(s.contains("limit=9000"), "got: {s}");
    }

    /// FDI region declares an offset past EOF. Distinct prefix
    /// (`fdi`) so log greps don't conflate with the footer's
    /// `IndexRegionPastFileSize` (`index extends past EOF: ...`).
    /// Both numeric fields are surfaced so the operator can verify
    /// which value lied. Issue #127.
    #[test]
    fn index_parse_fault_display_region_past_file_size_fdi_offset() {
        let s = fault_display(&IndexParseFault::RegionPastFileSize {
            region: IndexRegionKind::Fdi,
            kind: RegionPastFileSizeKind::OffsetPastEof,
            offset: 5_000,
            size: 100,
            file_size: 4_000,
        });
        assert!(s.contains("fdi"), "expected `fdi` discriminator, got: {s}");
        assert!(s.contains("offset past EOF"), "got: {s}");
        // Anchored substrings so `5000` ⊂ `50000` overlap can't false-positive.
        assert!(s.contains("offset=5000"), "got: {s}");
        assert!(s.contains("size=100"), "got: {s}");
        assert!(s.contains("file_size=4000"), "got: {s}");
    }

    /// PHI region: offset is in-range but `offset + size` overflows
    /// the file. Pins the `extends past EOF` variant + `phi`
    /// discriminator.
    #[test]
    fn index_parse_fault_display_region_past_file_size_phi_end() {
        let s = fault_display(&IndexParseFault::RegionPastFileSize {
            region: IndexRegionKind::Phi,
            kind: RegionPastFileSizeKind::RegionEndPastEof,
            offset: 3_000,
            size: 2_000,
            file_size: 4_500,
        });
        assert!(s.contains("phi"), "expected `phi` discriminator, got: {s}");
        assert!(s.contains("extends past EOF"), "got: {s}");
        assert!(s.contains("offset=3000"), "got: {s}");
        assert!(s.contains("size=2000"), "got: {s}");
        assert!(s.contains("file_size=4500"), "got: {s}");
    }

    /// Issue #131: PHI/FDI inconsistency Display covers all four
    /// kinds. Pin one per kind so a wording drift on any single arm
    /// fails its own test rather than a shared template test.
    #[test]
    fn index_parse_fault_display_phi_fdi_inconsistency_missing() {
        let s = fault_display(&IndexParseFault::PhiFdiInconsistency {
            path: "Content/A.uasset".into(),
            kind: PhiFdiInconsistencyKind::MissingPhiEntry,
            expected_hash: 0xdead_beef_cafe_babe,
            fdi_offset: 42,
            phi_offset: 0,
        });
        assert!(s.contains("missing PHI entry"), "got: {s}");
        assert!(s.contains("Content/A.uasset"), "got: {s}");
        assert!(s.contains("0xdeadbeefcafebabe"), "got: {s}");
        assert!(s.contains("fdi_offset=42"), "got: {s}");
        assert!(s.contains("phi_offset=0"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_phi_fdi_inconsistency_offset_mismatch() {
        let s = fault_display(&IndexParseFault::PhiFdiInconsistency {
            path: "Content/B.uasset".into(),
            kind: PhiFdiInconsistencyKind::OffsetMismatch,
            expected_hash: 0x1234_5678_9abc_def0,
            fdi_offset: 100,
            phi_offset: 200,
        });
        assert!(s.contains("PHI/FDI offset mismatch"), "got: {s}");
        assert!(s.contains("Content/B.uasset"), "got: {s}");
        assert!(s.contains("fdi_offset=100"), "got: {s}");
        assert!(s.contains("phi_offset=200"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_phi_fdi_inconsistency_extra() {
        let s = fault_display(&IndexParseFault::PhiFdiInconsistency {
            // Extra-PHI entries have no FDI path counterpart;
            // `path` is empty by convention.
            path: String::new(),
            kind: PhiFdiInconsistencyKind::ExtraPhiEntries,
            expected_hash: 0xaaaa_bbbb_cccc_dddd,
            fdi_offset: 0,
            phi_offset: 99,
        });
        assert!(s.contains("extra PHI entries"), "got: {s}");
        assert!(s.contains("phi_offset=99"), "got: {s}");
        assert!(s.contains("0xaaaabbbbccccdddd"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_phi_fdi_inconsistency_duplicate() {
        let s = fault_display(&IndexParseFault::PhiFdiInconsistency {
            path: String::new(),
            kind: PhiFdiInconsistencyKind::DuplicateHash,
            expected_hash: 0xffff_eeee_dddd_cccc,
            fdi_offset: 0,
            phi_offset: 77,
        });
        assert!(s.contains("duplicate PHI hash"), "got: {s}");
        assert!(s.contains("0xffffeeeeddddcccc"), "got: {s}");
        assert!(s.contains("phi_offset=77"), "got: {s}");
    }

    /// Issue #131: pin every variant of `PhiFdiInconsistencyKind`
    /// against its wire-stable Display token. Operators / dashboards
    /// match against these in log streams; a future rename or
    /// reordering of the token would silently break greps without
    /// this test.
    #[test]
    fn phi_fdi_inconsistency_kind_display_tokens_are_wire_stable() {
        let cases: &[(PhiFdiInconsistencyKind, &str)] = &[
            (
                PhiFdiInconsistencyKind::MissingPhiEntry,
                "missing PHI entry",
            ),
            (
                PhiFdiInconsistencyKind::OffsetMismatch,
                "PHI/FDI offset mismatch",
            ),
            (
                PhiFdiInconsistencyKind::ExtraPhiEntries,
                "extra PHI entries",
            ),
            (PhiFdiInconsistencyKind::DuplicateHash, "duplicate PHI hash"),
        ];
        for (kind, expected) in cases {
            assert_eq!(kind.to_string(), *expected);
        }
    }

    #[test]
    fn index_parse_fault_display_block_bounds_violation_start_overlaps_header() {
        let s = fault_display(&IndexParseFault::BlockBoundsViolation {
            path: "Content/C.uasset".into(),
            block_index: 2,
            kind: BlockBoundsKind::StartOverlapsHeader {
                block_start: 30,
                payload_start_min: 50,
            },
        });
        assert!(s.contains("Content/C.uasset"), "got: {s}");
        // BlockBoundsKind::Display token.
        assert!(s.contains("start overlaps in-data header"), "got: {s}");
        assert!(s.contains("block 2"), "got: {s}");
        // Issue #135: per-variant struct payload still renders via
        // the wire-stable `observed=`/`limit=` tokens on the parent
        // BlockBoundsViolation Display arm.
        assert!(s.contains("observed=30"), "got: {s}");
        assert!(s.contains("limit=50"), "got: {s}");
    }

    #[test]
    fn index_parse_fault_display_block_bounds_violation_end_past_file_size() {
        let s = fault_display(&IndexParseFault::BlockBoundsViolation {
            path: "Content/D.uasset".into(),
            block_index: 0,
            kind: BlockBoundsKind::EndPastFileSize {
                block_end: 1_000_000,
                file_size_max: 500_000,
            },
        });
        assert!(s.contains("Content/D.uasset"), "got: {s}");
        assert!(s.contains("end exceeds file_size"), "got: {s}");
        assert!(s.contains("block 0"), "got: {s}");
        // Symmetric with the StartOverlapsHeader test — pin
        // observed/limit so a future format-string divergence on
        // only this branch surfaces.
        assert!(s.contains("observed=1000000"), "got: {s}");
        assert!(s.contains("limit=500000"), "got: {s}");
    }

    /// Issue #129: the OutOfOrder variant fires when `block[i].start <
    /// block[i-1].end`. Pins the new Display token + per-variant shape.
    /// `block_start` is the offending block's start, `prev_block_end_min`
    /// is the preceding block's end (the lower bound it must equal-or-
    /// exceed). Pinned via `observed=`/`limit=` tokens for wire stability.
    #[test]
    fn index_parse_fault_display_block_bounds_violation_out_of_order() {
        let s = fault_display(&IndexParseFault::BlockBoundsViolation {
            path: "Content/E.uasset".into(),
            block_index: 1,
            kind: BlockBoundsKind::OutOfOrder {
                block_start: 100,
                prev_block_end_min: 200,
            },
        });
        assert!(s.contains("Content/E.uasset"), "got: {s}");
        // Pin the FULL wire-stable token, not just `"out of order"`
        // — a rename to "out of order (legacy)" / "out of order [seq]"
        // would otherwise pass while silently breaking operator log
        // greps. Mirrors how the sibling `StartOverlapsHeader` /
        // `EndPastFileSize` tests pin their complete tokens.
        assert!(s.contains("out of order with previous block"), "got: {s}");
        assert!(s.contains("block 1"), "got: {s}");
        assert!(s.contains("observed=100"), "got: {s}");
        assert!(s.contains("limit=200"), "got: {s}");
    }

    /// Pin all `OverflowSite` Display tokens. Only `OffsetPlusHeader`
    /// and `EncodedSingleBlockEnd` are exercised through the
    /// `U64ArithmeticOverflow` parent-variant tests — the rest
    /// (`BlockStart`, `BlockEnd`, `PayloadEnd`, `EncodedBlockEnd`,
    /// `EncodedBlockCursor`, `PayloadExtentTotal`) need a dedicated pin
    /// since their tokens are wire-stable log/dashboard keys per the
    /// variant docs.
    #[test]
    fn overflow_site_display_tokens_are_wire_stable() {
        let cases: &[(OverflowSite, &str)] = &[
            (OverflowSite::OffsetPlusHeader, "offset+header"),
            (OverflowSite::BlockStart, "block_start"),
            (OverflowSite::BlockEnd, "block_end"),
            (OverflowSite::PayloadEnd, "payload_end"),
            (
                OverflowSite::EncodedSingleBlockEnd,
                "encoded_single_block_end",
            ),
            (OverflowSite::EncodedBlockEnd, "encoded_block_end"),
            (OverflowSite::EncodedBlockCursor, "encoded_block_cursor"),
            (OverflowSite::PayloadExtentTotal, "payload_extent_total"),
        ];
        for (site, expected) in cases {
            assert_eq!(site.to_string(), *expected);
        }
    }

    /// Pin all `WireField` Display tokens. Mirror of
    /// `overflow_site_display_tokens_are_wire_stable` for the
    /// closed-set typed-name pattern. Per the type doc-comment, every
    /// variant Displays to the exact `&'static str` the call site
    /// previously passed pre-#134 — operator log greps and downstream
    /// tooling that hard-coded the old strings depend on this.
    /// Without this test, a typo in a Display arm
    /// (`"compression_block_sze"`) would compile, pass clippy, pass
    /// every other test, and silently break dashboard greps.
    #[test]
    fn wire_field_display_tokens_are_wire_stable() {
        let cases: &[(WireField, &str)] = &[
            (WireField::UncompressedSize, "uncompressed_size"),
            (WireField::CompressedSize, "compressed_size"),
            (WireField::BlockLength, "block_length"),
            (WireField::CompressionBlockSize, "compression_block_size"),
            (WireField::BlockCount, "block_count"),
            (WireField::Sha1, "sha1"),
            (WireField::IsEncrypted, "is_encrypted"),
            (WireField::Flags, "flags"),
            (WireField::CompressionMethod, "compression_method"),
            (WireField::CompressionBlocks, "compression_blocks"),
            (WireField::FlatEntryCount, "entry_count"),
            (WireField::V10NonEncodedCount, "non_encoded_count"),
            (WireField::FdiFileCount, "file_count"),
            (WireField::FdiDirCount, "dir_count"),
            (WireField::FdiSize, "fdi_size"),
            (WireField::PhiSize, "phi_size"),
            (WireField::PhiEntryCount, "phi_entry_count"),
            (WireField::V10EncodedEntriesSize, "encoded_entries_size"),
            (WireField::V10EncodedBlockTotal, "encoded_block_total"),
            (WireField::FdiFullPathTotal, "full_path_total"),
            (WireField::PayloadExtentTotal, "payload_extent_total"),
            (WireField::EntryReads, "entry_reads"),
            (WireField::RecordSize, "record_size"),
            (WireField::IndexSize, "index_size"),
        ];
        for (field, expected) in cases {
            assert_eq!(field.to_string(), *expected);
        }
    }

    /// Pin both `BoundsUnit` Display tokens. Wire-stable — consumed
    /// by operator dashboards that group on `WireField` /
    /// `AllocationContext`; a typo (`"bites"`) would silently break
    /// alert grouping.
    #[test]
    fn bounds_unit_display_tokens_are_wire_stable() {
        let cases: &[(BoundsUnit, &str)] =
            &[(BoundsUnit::Bytes, "bytes"), (BoundsUnit::Items, "items")];
        for (unit, expected) in cases {
            assert_eq!(unit.to_string(), *expected);
        }
    }

    /// Pin all `AllocationContext` Display tokens. Same precedent as
    /// `wire_field_display_tokens_are_wire_stable` /
    /// `overflow_site_display_tokens_are_wire_stable`. The
    /// `*Bytes`-suffixed variants Display to bare noun phrases (no
    /// leading "bytes" word) — a future rename that adds back the
    /// leading unit would re-introduce the PR #144 R1 "bytes for
    /// bytes" stutter and fail this test.
    #[test]
    fn allocation_context_display_tokens_are_wire_stable() {
        let cases: &[(AllocationContext, &str)] = &[
            (AllocationContext::EntryPayloadBytes, "entry payload"),
            (
                AllocationContext::InlineCompressionBlocks,
                "compression blocks",
            ),
            (
                AllocationContext::EncodedCompressionBlocks,
                "encoded compression blocks",
            ),
            (AllocationContext::FlatIndexEntries, "entries"),
            (AllocationContext::DedupTracker, "dedup tracker for entries"),
            (AllocationContext::ByPathLookup, "by-path lookup entries"),
            (AllocationContext::V10MainIndexBytes, "v10+ index"),
            (
                AllocationContext::V10EncodedEntriesBytes,
                "v10+ encoded entries",
            ),
            (
                AllocationContext::V10NonEncodedEntries,
                "non-encoded entries for v10+ index",
            ),
            (AllocationContext::V10FdiBytes, "v10+ full directory index"),
            (AllocationContext::V10PhiBytes, "v10+ path hash index"),
            (
                AllocationContext::V10PhiEntries,
                "entries for v10+ path hash index",
            ),
            (AllocationContext::V10IndexEntries, "entries for v10+ index"),
            (AllocationContext::FStringUtf8Bytes, "FString UTF-8 buffer"),
            (
                AllocationContext::FStringUtf16CodeUnits,
                "FString UTF-16 code units",
            ),
            (AllocationContext::FdiFullPathBytes, "FDI full-path buffer"),
            (AllocationContext::EncryptedIndexBytes, "encrypted index"),
            (
                AllocationContext::DedupSurvivorFlags,
                "dedup survivor flags for entries",
            ),
            (AllocationContext::ByPathKeyBytes, "by-path lookup key"),
            (
                AllocationContext::EntryReadCounts,
                "read counts for entries",
            ),
            (
                AllocationContext::MountedSetWinners,
                "mounted-set winner entries",
            ),
            (
                AllocationContext::MountedSetPathBytes,
                "mounted-set virtual path",
            ),
            (AllocationContext::LooseIndex, "loose-file index entries"),
        ];
        for (context, expected) in cases {
            assert_eq!(context.to_string(), *expected);
        }
    }

    /// Issue #146: pin the `AllocationContext::unit()` mapping for
    /// every variant. Without this, a future variant added with the
    /// wrong unit (e.g. an `EntryPayloadItems` variant mistakenly
    /// returning `Bytes`) would render misleading diagnostics. The
    /// exhaustive `match` in `unit()` makes adding a new variant a
    /// compile error rather than a silent default — this test
    /// additionally pins the EXISTING variant mappings so a future
    /// edit that flips one (e.g. `*Bytes` → `Items`) trips here.
    #[test]
    fn allocation_context_unit_mapping_is_pinned() {
        let cases: &[(AllocationContext, BoundsUnit)] = &[
            (AllocationContext::EntryPayloadBytes, BoundsUnit::Bytes),
            (
                AllocationContext::InlineCompressionBlocks,
                BoundsUnit::Items,
            ),
            (
                AllocationContext::EncodedCompressionBlocks,
                BoundsUnit::Items,
            ),
            (AllocationContext::FlatIndexEntries, BoundsUnit::Items),
            (AllocationContext::DedupTracker, BoundsUnit::Items),
            (AllocationContext::ByPathLookup, BoundsUnit::Items),
            (AllocationContext::V10MainIndexBytes, BoundsUnit::Bytes),
            (AllocationContext::V10EncodedEntriesBytes, BoundsUnit::Bytes),
            (AllocationContext::V10NonEncodedEntries, BoundsUnit::Items),
            (AllocationContext::V10FdiBytes, BoundsUnit::Bytes),
            (AllocationContext::V10PhiBytes, BoundsUnit::Bytes),
            (AllocationContext::V10PhiEntries, BoundsUnit::Items),
            (AllocationContext::V10IndexEntries, BoundsUnit::Items),
            (AllocationContext::FStringUtf8Bytes, BoundsUnit::Bytes),
            // FStringUtf16CodeUnits is the only variant whose name
            // doesn't end in `Bytes` but whose reservation is in
            // u16 SLOTS (not bytes) — pinned explicitly so a future
            // "all *Bytes → Bytes, everything else → Items" auto-
            // gen doesn't trip on the exception.
            (AllocationContext::FStringUtf16CodeUnits, BoundsUnit::Items),
            (AllocationContext::FdiFullPathBytes, BoundsUnit::Bytes),
            (AllocationContext::EncryptedIndexBytes, BoundsUnit::Bytes),
            (AllocationContext::DedupSurvivorFlags, BoundsUnit::Items),
            (AllocationContext::ByPathKeyBytes, BoundsUnit::Bytes),
            (AllocationContext::EntryReadCounts, BoundsUnit::Items),
            (AllocationContext::MountedSetWinners, BoundsUnit::Items),
            (AllocationContext::MountedSetPathBytes, BoundsUnit::Bytes),
            (AllocationContext::LooseIndex, BoundsUnit::Items),
        ];
        for (context, expected) in cases {
            assert_eq!(
                context.unit(),
                *expected,
                "AllocationContext::{context:?}.unit() mismatch"
            );
        }
    }

    /// Issue #127: direct table-driven test of [`check_region_bounds`]
    /// covering BOTH region variants AND all three failure modes
    /// (offset-past, end-past, checked-add overflow) plus the
    /// in-range accept and at-boundary accept (strict `>` end
    /// comparator). The FDI integration tests in
    /// `container::pak::index::tests` exercise the parse-time call
    /// site via `PakIndex::read_from`, but the helper is also
    /// invoked from `verify_region` for PHI where the parse-time
    /// path can't reach it — this test pins the PHI arms directly.
    #[test]
    fn check_region_bounds_covers_all_arms() {
        // Happy paths — must return Ok.
        for region in [IndexRegionKind::Fdi, IndexRegionKind::Phi] {
            assert!(
                check_region_bounds(region, 100, 50, 1000).is_ok(),
                "in-range region {region:?} must accept",
            );
            // Strict `>` boundary: offset + size == file_size is fine.
            assert!(
                check_region_bounds(region, 100, 900, 1000).is_ok(),
                "region ending exactly at file_size must accept ({region:?})",
            );
        }

        // OffsetPastEof — offset == file_size (inclusive comparator).
        let err =
            check_region_bounds(IndexRegionKind::Phi, 1000, 50, 1000).expect_err("offset == EOF");
        assert!(matches!(
            err,
            IndexParseFault::RegionPastFileSize {
                region: IndexRegionKind::Phi,
                kind: RegionPastFileSizeKind::OffsetPastEof,
                offset: 1000,
                size: 50,
                file_size: 1000,
            }
        ));

        // RegionEndPastEof — offset in-range, sum exceeds file_size.
        let err = check_region_bounds(IndexRegionKind::Phi, 500, 600, 1000).expect_err("end past");
        assert!(matches!(
            err,
            IndexParseFault::RegionPastFileSize {
                region: IndexRegionKind::Phi,
                kind: RegionPastFileSizeKind::RegionEndPastEof,
                offset: 500,
                size: 600,
                file_size: 1000,
            }
        ));

        // checked_add overflow — `offset + size` exceeds u64::MAX.
        let err =
            check_region_bounds(IndexRegionKind::Phi, 100, u64::MAX, 1000).expect_err("overflow");
        assert!(matches!(
            err,
            IndexParseFault::RegionPastFileSize {
                region: IndexRegionKind::Phi,
                kind: RegionPastFileSizeKind::RegionEndPastEof,
                offset: 100,
                size: u64::MAX,
                file_size: 1000,
            }
        ));
    }

    /// Pin the [`From<IndexRegionKind> for HashTarget`] mapping —
    /// the very purpose of this impl is to remove the manual-sync
    /// footgun where `verify_region` previously took both enums as
    /// separate parameters. A future variant added to one enum but
    /// not the other would silently misroute without this lock.
    /// Issue #127 review-panel R1 finding.
    #[test]
    fn index_region_kind_to_hash_target_mapping_is_load_bearing() {
        assert_eq!(HashTarget::from(IndexRegionKind::Main), HashTarget::Index);
        assert_eq!(HashTarget::from(IndexRegionKind::Fdi), HashTarget::Fdi);
        assert_eq!(HashTarget::from(IndexRegionKind::Phi), HashTarget::Phi);
    }

    /// Pin every variant's [`IndexRegionKind::human_label`] — the prose
    /// region name that fills the diagnostic `path` slot of the encrypted
    /// index-region bounds faults (#635). This is the single home for
    /// those labels; the pin keeps the three read/verify call sites from
    /// drifting and kills the `&str`-return mutations.
    #[test]
    fn index_region_kind_human_labels_are_pinned() {
        assert_eq!(IndexRegionKind::Main.human_label(), "index");
        assert_eq!(IndexRegionKind::Fdi.human_label(), "full-directory index");
        assert_eq!(IndexRegionKind::Phi.human_label(), "path-hash index");
    }

    /// Pin every variant of [`IndexRegionKind`] against its
    /// wire-stable Display token. Operators and log greps filter
    /// by these (`"fdi"` / `"phi"`); a future rename or token drift
    /// would break dashboard regexes silently without this test.
    /// Issue #127.
    #[test]
    fn index_region_kind_display_tokens_are_wire_stable() {
        let cases: &[(IndexRegionKind, &str)] = &[
            (IndexRegionKind::Main, "main"),
            (IndexRegionKind::Fdi, "fdi"),
            (IndexRegionKind::Phi, "phi"),
        ];
        for (kind, expected) in cases {
            assert_eq!(kind.to_string(), *expected);
        }
    }

    /// Pin every variant of [`RegionPastFileSizeKind`] against its
    /// wire-stable Display token. Sibling to
    /// [`Self::index_region_kind_display_tokens_are_wire_stable`].
    #[test]
    fn region_violation_kind_display_tokens_are_wire_stable() {
        let cases: &[(RegionPastFileSizeKind, &str)] = &[
            (RegionPastFileSizeKind::OffsetPastEof, "offset past EOF"),
            (RegionPastFileSizeKind::RegionEndPastEof, "extends past EOF"),
        ];
        for (kind, expected) in cases {
            assert_eq!(kind.to_string(), *expected);
        }
    }

    /// Pin the three `FStringFault` Display arms not exercised by
    /// `index_parse_fault_display_fstring_malformed_delegates_to_inner`
    /// (`LengthExceedsMaximum`, `MissingNullTerminator`,
    /// `InvalidEncoding`). The encoding-aware variants also pin
    /// `FStringEncoding::Display` transitively (UTF-8 and UTF-16
    /// tokens are otherwise unreachable from any test).
    #[test]
    fn fstring_fault_display_covers_all_arms() {
        let s = IndexParseFault::FStringMalformed {
            kind: FStringFault::LengthExceedsMaximum {
                length: 100_000,
                maximum: 65_536,
            },
        }
        .to_string();
        assert!(s.contains("100000"), "got: {s}");
        assert!(s.contains("65536"), "got: {s}");
        assert!(s.contains("exceeds"), "got: {s}");

        let s = IndexParseFault::FStringMalformed {
            kind: FStringFault::MissingNullTerminator {
                encoding: FStringEncoding::Utf8,
            },
        }
        .to_string();
        assert!(s.contains("null terminator"), "got: {s}");
        // Transitive coverage for FStringEncoding::Utf8 Display token.
        assert!(s.contains("UTF-8"), "got: {s}");

        let s = IndexParseFault::FStringMalformed {
            kind: FStringFault::InvalidEncoding {
                encoding: FStringEncoding::Utf16,
            },
        }
        .to_string();
        // Transitive coverage for FStringEncoding::Utf16 Display token.
        assert!(s.contains("UTF-16"), "got: {s}");

        let s = IndexParseFault::FStringMalformed {
            kind: FStringFault::EmbeddedNul {
                encoding: FStringEncoding::Utf8,
                at: 7,
            },
        }
        .to_string();
        assert!(s.contains("embedded NUL"), "got: {s}");
        assert!(s.contains("UTF-8"), "got: {s}");
        assert!(s.contains('7'), "got: {s}");
    }

    /// Pin all `AssetWireField` Display tokens. Mirror of
    /// `wire_field_display_tokens_are_wire_stable` for the asset-side
    /// closed set. Every variant Displays to a wire-stable snake_case
    /// name operators rely on in log greps and dashboards; a typo in
    /// any Display arm would compile, pass clippy, and silently break
    /// downstream tooling without this pin.
    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "exhaustive pin-table for a growing wire-stable enum; splitting hides which variants are pinned together"
    )]
    fn asset_wire_field_display_tokens_are_wire_stable() {
        let cases: &[(AssetWireField, &str)] = &[
            (AssetWireField::NameCount, "name_count"),
            (AssetWireField::NameOffset, "name_offset"),
            (AssetWireField::ImportCount, "import_count"),
            (AssetWireField::ImportOffset, "import_offset"),
            (AssetWireField::ExportCount, "export_count"),
            (AssetWireField::ExportOffset, "export_offset"),
            (AssetWireField::TotalHeaderSize, "total_header_size"),
            (AssetWireField::CustomVersionCount, "custom_version_count"),
            (AssetWireField::ImportOuterIndex, "import_outer_index"),
            (AssetWireField::ExportClassIndex, "export_class_index"),
            (AssetWireField::ExportSuperIndex, "export_super_index"),
            (AssetWireField::ExportOuterIndex, "export_outer_index"),
            (AssetWireField::ExportTemplateIndex, "export_template_index"),
            (AssetWireField::ExportSerialOffset, "export_serial_offset"),
            (AssetWireField::ExportSerialSize, "export_serial_size"),
            (
                AssetWireField::ExportSerialSizeTotal,
                "export_serial_size_total",
            ),
            (AssetWireField::NameIndex, "name_index"),
            (AssetWireField::GenerationCount, "generation_count"),
            (
                AssetWireField::AdditionalPackagesToCookCount,
                "additional_packages_to_cook_count",
            ),
            (
                AssetWireField::AdditionalPackagesToCookEntry,
                "additional_packages_to_cook_entry",
            ),
            (AssetWireField::ChunkIdCount, "chunk_id_count"),
            (AssetWireField::DataResourceTable, "data_resource_table"),
            (AssetWireField::DataResourceCount, "data_resource_count"),
            (AssetWireField::DataResourceIndex, "data_resource_index"),
            (AssetWireField::ExportForcedExport, "export_forced_export"),
            (AssetWireField::ExportNotForClient, "export_not_for_client"),
            (AssetWireField::ExportNotForServer, "export_not_for_server"),
            (
                AssetWireField::ExportIsInheritedInstance,
                "export_is_inherited_instance",
            ),
            (
                AssetWireField::ExportNotAlwaysLoadedForEditorGame,
                "export_not_always_loaded_for_editor_game",
            ),
            (AssetWireField::ExportIsAsset, "export_is_asset"),
            (
                AssetWireField::ExportGeneratePublicHash,
                "export_generate_public_hash",
            ),
            (AssetWireField::ImportOptional, "import_optional"),
            (AssetWireField::PropertyTagName, "property_tag_name"),
            (AssetWireField::PropertyTagType, "property_tag_type"),
            (AssetWireField::PropertyTagSize, "property_tag_size"),
            (
                AssetWireField::PropertyTagArrayIndex,
                "property_tag_array_index",
            ),
            (
                AssetWireField::PropertyTagStructName,
                "property_tag_struct_name",
            ),
            (
                AssetWireField::PropertyTagEnumName,
                "property_tag_enum_name",
            ),
            (
                AssetWireField::PropertyTagInnerType,
                "property_tag_inner_type",
            ),
            (
                AssetWireField::PropertyTagValueType,
                "property_tag_value_type",
            ),
            (AssetWireField::PropertyTagBoolVal, "property_tag_bool_val"),
            (
                AssetWireField::PropertyTagStructGuid,
                "property_tag_struct_guid",
            ),
            (AssetWireField::PropertyTagHasGuid, "property_tag_has_guid"),
            (
                AssetWireField::PropertyTagExtension,
                "property_tag_extension",
            ),
            (
                AssetWireField::ClassSerializationControl,
                "class_serialization_control",
            ),
            (AssetWireField::PropertyTagFlags, "property_tag_flags"),
            (AssetWireField::SoundWaveCuePoints, "sound_wave_cue_points"),
            (AssetWireField::PropertyTagGuid, "property_tag_guid"),
            (AssetWireField::FTextHistoryType, "ftext_history_type"),
            (AssetWireField::FTextField, "ftext_field"),
            (AssetWireField::ArrayElementCount, "array_element_count"),
            (AssetWireField::MapEntryCount, "map_entry_count"),
            (AssetWireField::SetElementCount, "set_element_count"),
            (AssetWireField::MapNumToRemove, "map_num_to_remove"),
            (AssetWireField::SetNumToRemove, "set_num_to_remove"),
            (AssetWireField::ArrayElementBody, "array_element_body"),
            (AssetWireField::MapKey, "map_key"),
            (AssetWireField::MapValue, "map_value"),
            (AssetWireField::SetElement, "set_element"),
            (
                AssetWireField::SoftObjectAssetPath,
                "soft_object_asset_path",
            ),
            (AssetWireField::ObjectPropertyIndex, "object_property_index"),
            (AssetWireField::EnumElementFName, "enum_element_fname"),
            (AssetWireField::UexpSize, "uexp_size"),
            // Pre-existing gap restored: Phase 2f added these
            // unversioned-properties variants but didn't extend the
            // pin-test. Folding them in here as part of 3b Task 3.
            (AssetWireField::UnversionedFragment, "unversioned_fragment"),
            (AssetWireField::UnversionedZeroMask, "unversioned_zero_mask"),
            (AssetWireField::UnversionedValue, "unversioned_value"),
            // Phase 3b Task 3: bulk-data wire fields.
            (AssetWireField::BulkDataFlags, "bulk_data_flags"),
            (
                AssetWireField::BulkDataElementCount,
                "bulk_data_element_count",
            ),
            (AssetWireField::BulkDataSizeOnDisk, "bulk_data_size_on_disk"),
            (
                AssetWireField::BulkDataOffsetInFile,
                "bulk_data_offset_in_file",
            ),
            (
                AssetWireField::BulkDataBadDataVersionTail,
                "bulk_data_bad_data_version_tail",
            ),
            (
                AssetWireField::BulkDataDuplicateBlock,
                "bulk_data_duplicate_block",
            ),
            (
                AssetWireField::BulkDataInlinePayload,
                "bulk_data_inline_payload",
            ),
            (
                AssetWireField::TypedStructComponent {
                    struct_name: "FVector",
                },
                "typed_struct_component(FVector)",
            ),
            (
                AssetWireField::TypedStructComponent {
                    struct_name: "FQuat",
                },
                "typed_struct_component(FQuat)",
            ),
            (AssetWireField::TypedStructPosition, "typed_struct_position"),
            (AssetWireField::DataTableNumRows, "data_table_num_rows"),
            (AssetWireField::DataTableRowName, "data_table_row_name"),
            (
                AssetWireField::TextureStrippedDataPrefix,
                "texture_stripped_data_prefix",
            ),
            (
                AssetWireField::TextureUsingDerivedDataFlag,
                "texture_using_derived_data_flag",
            ),
            (AssetWireField::TextureSizeX, "texture_size_x"),
            (AssetWireField::TextureSizeY, "texture_size_y"),
            (AssetWireField::TexturePackedData, "texture_packed_data"),
            (AssetWireField::TextureOptData, "texture_opt_data"),
            (
                AssetWireField::TextureCpuCopyHeader,
                "texture_cpu_copy_header",
            ),
            (
                AssetWireField::TextureCpuCopyRawDataLen,
                "texture_cpu_copy_raw_data_len",
            ),
            (AssetWireField::TextureCpuCopyData, "texture_cpu_copy_data"),
            (
                AssetWireField::TextureFirstMipToSerialize,
                "texture_first_mip_to_serialize",
            ),
            (AssetWireField::TextureMipCount, "texture_mip_count"),
            (AssetWireField::TextureMipCooked, "texture_mip_cooked"),
            (AssetWireField::TextureMipDimension, "texture_mip_dimension"),
            (AssetWireField::TextureStripFlags, "texture_strip_flags"),
            (AssetWireField::TextureOwnerCooked, "texture_owner_cooked"),
            (
                AssetWireField::TextureSerializeMipData,
                "texture_serialize_mip_data",
            ),
            (
                AssetWireField::TexturePlatformFormatName,
                "texture_platform_format_name",
            ),
            (
                AssetWireField::TexturePlatformSkipOffset,
                "texture_platform_skip_offset",
            ),
            (AssetWireField::TextureIsVirtual, "texture_is_virtual"),
            (
                AssetWireField::VirtualTextureHeader,
                "virtual_texture_header",
            ),
            (
                AssetWireField::VirtualTextureDispatchArray,
                "virtual_texture_dispatch_array",
            ),
            (
                AssetWireField::VirtualTextureTileOffsetData,
                "virtual_texture_tile_offset_data",
            ),
            (
                AssetWireField::VirtualTextureLayerFallbackColor,
                "virtual_texture_layer_fallback_color",
            ),
            (AssetWireField::VirtualTextureChunk, "virtual_texture_chunk"),
            (
                AssetWireField::VirtualTextureChunkCodec,
                "virtual_texture_chunk_codec",
            ),
            (AssetWireField::SoundWaveFlags, "sound_wave_flags"),
            (
                AssetWireField::SoundWaveDummyCompressionName,
                "sound_wave_dummy_compression_name",
            ),
            (
                AssetWireField::SoundWaveFormatCount,
                "sound_wave_format_count",
            ),
            (AssetWireField::SoundWaveFormatKey, "sound_wave_format_key"),
            (
                AssetWireField::SoundWaveCompressedDataGuid,
                "sound_wave_compressed_data_guid",
            ),
            (
                AssetWireField::SoundWaveChunkCount,
                "sound_wave_chunk_count",
            ),
            (
                AssetWireField::SoundWaveAudioFormat,
                "sound_wave_audio_format",
            ),
            (AssetWireField::SoundWaveChunk, "sound_wave_chunk"),
            (
                AssetWireField::StaticMeshStripFlags,
                "static_mesh_strip_flags",
            ),
            (AssetWireField::StaticMeshBCooked, "static_mesh_b_cooked"),
            (
                AssetWireField::StaticMeshBodySetup,
                "static_mesh_body_setup",
            ),
            (AssetWireField::ObjectGuidTail, "object_guid_tail"),
            (
                AssetWireField::StaticMeshNavCollision,
                "static_mesh_nav_collision",
            ),
            (
                AssetWireField::StaticMeshLightingGuid,
                "static_mesh_lighting_guid",
            ),
            (
                AssetWireField::StaticMeshSocketCount,
                "static_mesh_socket_count",
            ),
            (
                AssetWireField::StaticMeshSocketEntry,
                "static_mesh_socket_entry",
            ),
            (AssetWireField::MeshLodCount, "mesh_lod_count"),
            (AssetWireField::MeshNumInlinedLods, "mesh_num_inlined_lods"),
            (
                AssetWireField::MeshLodShareLighting,
                "mesh_lod_share_lighting",
            ),
            (AssetWireField::MeshScreenSize, "mesh_screen_size"),
            (
                AssetWireField::MeshLodResStripFlags,
                "mesh_lod_res_strip_flags",
            ),
            (AssetWireField::MeshLodCookedOut, "mesh_lod_cooked_out"),
            (AssetWireField::MeshLodInlined, "mesh_lod_inlined"),
            (AssetWireField::MeshSectionCount, "mesh_section_count"),
            (AssetWireField::MeshSection, "mesh_section"),
            (
                AssetWireField::MeshLodMaxDeviation,
                "mesh_lod_max_deviation",
            ),
            (AssetWireField::MeshPositionStride, "mesh_position_stride"),
            (AssetWireField::MeshVertexCount, "mesh_vertex_count"),
            (AssetWireField::MeshNumTexCoords, "mesh_num_tex_coords"),
            (AssetWireField::MeshVertexStrides, "mesh_vertex_strides"),
            (
                AssetWireField::MeshVertexStripFlags,
                "mesh_vertex_strip_flags",
            ),
            (
                AssetWireField::MeshVertexPrecisionFlags,
                "mesh_vertex_precision_flags",
            ),
            (AssetWireField::MeshVertexTangents, "mesh_vertex_tangents"),
            (
                AssetWireField::MeshVertexTexCoords,
                "mesh_vertex_tex_coords",
            ),
            (
                AssetWireField::MeshColorStripFlags,
                "mesh_color_strip_flags",
            ),
            (AssetWireField::MeshColorStride, "mesh_color_stride"),
            (AssetWireField::MeshColorData, "mesh_color_data"),
            (AssetWireField::MeshIndexIs32Bit, "mesh_index_is_32_bit"),
            (
                AssetWireField::MeshIndexElementSize,
                "mesh_index_element_size",
            ),
            (AssetWireField::MeshIndexByteCount, "mesh_index_byte_count"),
            (AssetWireField::MeshIndexData, "mesh_index_data"),
            (
                AssetWireField::MeshIndexShouldExpand,
                "mesh_index_should_expand",
            ),
            (AssetWireField::MeshLodSampler, "mesh_lod_sampler"),
            (
                AssetWireField::MeshRayTracingGeometry,
                "mesh_ray_tracing_geometry",
            ),
            (AssetWireField::MeshLodBuffersSize, "mesh_lod_buffers_size"),
            (
                AssetWireField::MeshLodAvailabilityInfo,
                "mesh_lod_availability_info",
            ),
            (AssetWireField::MeshDistanceField, "mesh_distance_field"),
            (
                AssetWireField::MeshDistanceFieldVolume,
                "mesh_distance_field_volume",
            ),
        ];
        for (field, expected) in cases {
            assert_eq!(field.to_string(), *expected);
        }
    }

    /// Pin all `AssetOverflowSite` Display tokens. Same precedent as
    /// `overflow_site_display_tokens_are_wire_stable`. The tokens are
    /// the operator-visible substring of the
    /// `AssetParseFault::U64ArithmeticOverflow` Display arm.
    #[test]
    fn asset_overflow_site_display_tokens_are_wire_stable() {
        let cases: &[(AssetOverflowSite, &str)] = &[
            (
                AssetOverflowSite::NameTableExtent,
                "name-table extent computation",
            ),
            (
                AssetOverflowSite::ImportTableExtent,
                "import-table extent computation",
            ),
            (
                AssetOverflowSite::ExportTableExtent,
                "export-table extent computation",
            ),
            (
                AssetOverflowSite::ExportPayloadExtent,
                "export-payload extent computation",
            ),
            (
                AssetOverflowSite::SplitAssetConcatExtent,
                "split-asset concat extent computation",
            ),
        ];
        for (site, expected) in cases {
            assert_eq!(site.to_string(), *expected);
        }
    }

    /// Pin all `AssetAllocationContext` Display tokens. Same precedent
    /// as `allocation_context_display_tokens_are_wire_stable`. Bare
    /// noun phrases (no leading "bytes" word) match the pak-side
    /// convention that avoids the "bytes for bytes" stutter.
    #[test]
    fn asset_allocation_context_display_tokens_are_wire_stable() {
        let cases: &[(AssetAllocationContext, &str)] = &[
            (AssetAllocationContext::NameTable, "name table"),
            (AssetAllocationContext::ImportTable, "import table"),
            (AssetAllocationContext::ExportTable, "export table"),
            (
                AssetAllocationContext::CustomVersionContainer,
                "custom-version container",
            ),
            (
                AssetAllocationContext::ExportPayloadBytes,
                "export payload bytes",
            ),
            (AssetAllocationContext::ExportPayloads, "export payloads"),
            (
                AssetAllocationContext::CollectionElements,
                "collection elements",
            ),
            (
                AssetAllocationContext::SplitAssetCombined,
                "combined .uasset+.uexp buffer",
            ),
            (AssetAllocationContext::DataTableRows, "data table rows"),
            (
                AssetAllocationContext::DataResourceTable,
                "data resource entries",
            ),
            (AssetAllocationContext::BulkDataBytes, "bulk data bytes"),
            (
                AssetAllocationContext::DecompressedBulkDataBytes,
                "decompressed bulk data bytes",
            ),
            (AssetAllocationContext::EnumTableMemo, "enum table memo"),
            (
                AssetAllocationContext::FStringUtf8Bytes,
                "FString UTF-8 buffer",
            ),
            (
                AssetAllocationContext::FStringUtf16CodeUnits,
                "FString UTF-16 code units",
            ),
            (
                AssetAllocationContext::StructLayoutMemo,
                "struct layout memo",
            ),
            (AssetAllocationContext::ClassSchemaMemo, "class schema memo"),
            (
                AssetAllocationContext::AudioContainerBytes,
                "audio container bytes",
            ),
            (
                AssetAllocationContext::SkinWeightDataBytes,
                "skin weight data bytes",
            ),
        ];
        for (context, expected) in cases {
            assert_eq!(context.to_string(), *expected);
        }
    }

    /// Pin all `MappingsAllocationContext` Display tokens. Same
    /// precedent as `asset_allocation_context_display_tokens_are_wire_stable`.
    /// `.usmap` consumers parse error strings for triage scripts;
    /// the tokens are part of the diagnostic surface.
    #[test]
    fn mappings_allocation_context_display_tokens_are_wire_stable() {
        let cases: &[(MappingsAllocationContext, &str)] = &[
            (MappingsAllocationContext::NameTable, "name table"),
            (MappingsAllocationContext::EnumTable, "enum table"),
            (MappingsAllocationContext::EnumValues, "enum values"),
            (MappingsAllocationContext::SchemaTable, "schema table"),
            (
                MappingsAllocationContext::SchemaProperties,
                "schema properties",
            ),
            (
                MappingsAllocationContext::FlattenedCache,
                "flattened-property cache",
            ),
            (
                MappingsAllocationContext::DecompressedDataBytes,
                "decompressed data",
            ),
            (MappingsAllocationContext::SchemaNameBytes, "schema name"),
            (
                MappingsAllocationContext::BrotliDecoderBytes,
                "brotli decoder",
            ),
        ];
        for (context, expected) in cases {
            assert_eq!(context.to_string(), *expected);
        }
    }

    #[test]
    fn mappings_allocation_context_unit_mapping_is_pinned() {
        let cases: &[(MappingsAllocationContext, BoundsUnit)] = &[
            (MappingsAllocationContext::NameTable, BoundsUnit::Items),
            (MappingsAllocationContext::EnumTable, BoundsUnit::Items),
            (MappingsAllocationContext::EnumValues, BoundsUnit::Items),
            (MappingsAllocationContext::SchemaTable, BoundsUnit::Items),
            (
                MappingsAllocationContext::SchemaProperties,
                BoundsUnit::Items,
            ),
            (MappingsAllocationContext::FlattenedCache, BoundsUnit::Items),
            (
                MappingsAllocationContext::DecompressedDataBytes,
                BoundsUnit::Bytes,
            ),
            (
                MappingsAllocationContext::SchemaNameBytes,
                BoundsUnit::Bytes,
            ),
            (
                MappingsAllocationContext::BrotliDecoderBytes,
                BoundsUnit::Bytes,
            ),
        ];
        for (context, expected) in cases {
            assert_eq!(context.unit(), *expected, "{context:?}");
        }
    }

    /// `MappingsParseFault::AllocationFailed` Display includes the
    /// context, the requested count in its unit, and the inner source.
    /// Pin the format so error-parsing triage scripts stay stable.
    #[test]
    fn mappings_allocation_failed_display_format_is_stable() {
        for (context, requested, prefix) in [
            (
                MappingsAllocationContext::SchemaTable,
                1234,
                "usmap allocation failed for schema table (1234 items): ",
            ),
            (
                MappingsAllocationContext::DecompressedDataBytes,
                4096,
                "usmap allocation failed for decompressed data (4096 bytes): ",
            ),
            (
                MappingsAllocationContext::SchemaNameBytes,
                7,
                "usmap allocation failed for schema name (7 bytes): ",
            ),
            (
                MappingsAllocationContext::BrotliDecoderBytes,
                694,
                "usmap allocation failed for brotli decoder (694 bytes): ",
            ),
        ] {
            let fault = MappingsParseFault::AllocationFailed {
                context,
                requested,
                source: refused_reservation(),
            };
            assert!(fault.to_string().starts_with(prefix), "{fault}");
        }
    }

    /// A refusal is the seam's context with the requested size; a granted
    /// reservation passes.
    #[test]
    fn check_mappings_reserve_maps_a_refusal_to_its_seams_context() {
        use crate::seams::MappingsSeam;
        assert!(matches!(
            check_mappings_reserve(Err(refused_reservation()), 7, MappingsSeam::SchemaNameBytes),
            Err(PaksmithError::MappingsParse {
                fault: MappingsParseFault::AllocationFailed {
                    context: MappingsAllocationContext::SchemaNameBytes,
                    requested: 7,
                    ..
                },
            })
        ));
        assert!(check_mappings_reserve(Ok(()), 7, MappingsSeam::SchemaNameBytes).is_ok());
    }

    /// Issue #146: asset-side sibling of
    /// `allocation_context_unit_mapping_is_pinned` — pins every
    /// variant's unit so a regression on the asset-context's
    /// implicit mapping is caught.
    #[test]
    fn asset_allocation_context_unit_mapping_is_pinned() {
        let cases: &[(AssetAllocationContext, BoundsUnit)] = &[
            (AssetAllocationContext::NameTable, BoundsUnit::Items),
            (AssetAllocationContext::ImportTable, BoundsUnit::Items),
            (AssetAllocationContext::ExportTable, BoundsUnit::Items),
            (
                AssetAllocationContext::CustomVersionContainer,
                BoundsUnit::Items,
            ),
            (
                AssetAllocationContext::ExportPayloadBytes,
                BoundsUnit::Bytes,
            ),
            (AssetAllocationContext::ExportPayloads, BoundsUnit::Items),
            (
                AssetAllocationContext::CollectionElements,
                BoundsUnit::Items,
            ),
            (
                AssetAllocationContext::SplitAssetCombined,
                BoundsUnit::Bytes,
            ),
            (AssetAllocationContext::DataTableRows, BoundsUnit::Items),
            (AssetAllocationContext::DataResourceTable, BoundsUnit::Items),
            (AssetAllocationContext::BulkDataBytes, BoundsUnit::Bytes),
            (
                AssetAllocationContext::DecompressedBulkDataBytes,
                BoundsUnit::Bytes,
            ),
            (AssetAllocationContext::EnumTableMemo, BoundsUnit::Items),
            (AssetAllocationContext::FStringUtf8Bytes, BoundsUnit::Bytes),
            (
                AssetAllocationContext::FStringUtf16CodeUnits,
                BoundsUnit::Items,
            ),
            (AssetAllocationContext::StructLayoutMemo, BoundsUnit::Items),
            (AssetAllocationContext::ClassSchemaMemo, BoundsUnit::Items),
            (
                AssetAllocationContext::AudioContainerBytes,
                BoundsUnit::Bytes,
            ),
            (
                AssetAllocationContext::SkinWeightDataBytes,
                BoundsUnit::Bytes,
            ),
        ];
        for (context, expected) in cases {
            assert_eq!(
                context.unit(),
                *expected,
                "AssetAllocationContext::{context:?}.unit() mismatch"
            );
        }
    }

    /// Issue #192: `try_reserve_index` must route allocation failure
    /// through `IndexParseFault::AllocationFailed` with the caller's
    /// `AllocationContext` and `requested` count, `path: None`. Pins
    /// the helper's wire-stable error shape so migrating call sites
    /// from the open-coded pattern doesn't drift.
    #[test]
    fn try_reserve_index_routes_failure_to_index_parse_fault() {
        let mut v: Vec<u8> = Vec::new();
        let result = super::try_reserve_index(
            &mut v,
            usize::MAX,
            AllocationContext::FlatIndexEntries,
            crate::seams::PakSeam::FlatIndexEntries,
        );
        let err = result.expect_err("usize::MAX reservation must fail");
        match err {
            PaksmithError::InvalidIndex {
                fault:
                    IndexParseFault::AllocationFailed {
                        context,
                        requested,
                        source: _,
                        path,
                    },
            } => {
                assert_eq!(context, AllocationContext::FlatIndexEntries);
                assert_eq!(requested, usize::MAX);
                assert!(path.is_none(), "helper must pass through path: None");
            }
            other => panic!("expected InvalidIndex AllocationFailed, got: {other:?}"),
        }
    }

    /// Issue #275: an armed [`crate::seams::PakSeam`] variant routes
    /// through `try_reserve_index`'s cfg-gated dispatch arm to the
    /// same typed `IndexParseFault::AllocationFailed` shape as a real
    /// reservation failure. `count = 0` makes the underlying
    /// `try_reserve_exact` trivially succeed so the typed error
    /// comes from the armed seam alone. Pins the helper's branch
    /// shape at the point of failure; integration tests pin the
    /// end-to-end parser chain.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn try_reserve_index_armed_seam_routes_to_index_parse_fault() {
        use crate::seams::{PakSeam, SeamSite};

        let _guard = crate::testing::oom::arm_at(SeamSite::Pak(PakSeam::FlatIndexEntries), 0);
        let mut v: Vec<u8> = Vec::new();
        let result = super::try_reserve_index(
            &mut v,
            0,
            AllocationContext::FlatIndexEntries,
            PakSeam::FlatIndexEntries,
        );
        let err = result.expect_err("armed seam must produce Err");
        assert!(
            matches!(
                &err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::AllocationFailed {
                        context: AllocationContext::FlatIndexEntries,
                        ..
                    },
                }
            ),
            "expected InvalidIndex AllocationFailed{{FlatIndexEntries}}; got {err:?}"
        );
    }

    /// Issue #192: `try_reserve_asset` must route allocation failure
    /// through `AssetParseFault::AllocationFailed` carrying the
    /// caller's `asset_path` + `AssetAllocationContext` + `requested`
    /// count.
    #[test]
    fn try_reserve_asset_routes_failure_to_asset_parse_fault() {
        let mut v: Vec<u8> = Vec::new();
        let result = super::try_reserve_asset(
            &mut v,
            usize::MAX,
            "/Game/Test.uasset",
            crate::seams::AssetSeam::NameTable,
        );
        let err = result.expect_err("usize::MAX reservation must fail");
        match err {
            PaksmithError::AssetParse {
                asset_path,
                fault:
                    AssetParseFault::AllocationFailed {
                        context,
                        requested,
                        source: _,
                    },
            } => {
                assert_eq!(asset_path, "/Game/Test.uasset");
                assert_eq!(context, AssetAllocationContext::NameTable);
                assert_eq!(requested, usize::MAX);
            }
            other => panic!("expected AssetParse AllocationFailed, got: {other:?}"),
        }
    }

    /// Issue #11 retro (sev 5): the `Opaque` fallback in `read_payloads`
    /// reserves the export's raw bytes via
    /// `try_reserve_asset(.., AssetAllocationContext::ExportPayloadBytes)`
    /// at `asset/package.rs`. The existing routing test above pins
    /// `NameTable`; this widens coverage to the
    /// `ExportPayloadBytes` context-tag so a future regression that
    /// stops tagging the OOM correctly is caught at error.rs's own
    /// boundary, not just through the integration tests.
    #[test]
    fn try_reserve_asset_routes_export_payload_bytes_context() {
        let mut v: Vec<u8> = Vec::new();
        let err = super::try_reserve_asset(
            &mut v,
            usize::MAX,
            "/Game/Hero.uasset",
            crate::seams::AssetSeam::ExportPayloadBytes,
        )
        .expect_err("usize::MAX reservation must fail");
        match err {
            PaksmithError::AssetParse {
                asset_path,
                fault:
                    AssetParseFault::AllocationFailed {
                        context,
                        requested,
                        source: _,
                    },
            } => {
                assert_eq!(asset_path, "/Game/Hero.uasset");
                assert_eq!(context, AssetAllocationContext::ExportPayloadBytes);
                assert_eq!(requested, usize::MAX);
            }
            other => panic!("expected AssetParse AllocationFailed, got: {other:?}"),
        }
    }

    /// Pin both `CompressionInSummarySite` Display tokens. Each token
    /// renders the underlying wire-field name (`compression_flags` /
    /// `compressed_chunks_count`) so log greps land on the same string
    /// whether triage starts from the typed variant or the rendered
    /// message.
    #[test]
    fn compression_in_summary_site_display_tokens_are_wire_stable() {
        let cases: &[(CompressionInSummarySite, &str)] = &[
            (
                CompressionInSummarySite::CompressionFlags,
                "compression_flags",
            ),
            (
                CompressionInSummarySite::CompressedChunksCount,
                "compressed_chunks_count",
            ),
        ];
        for (site, expected) in cases {
            assert_eq!(site.to_string(), *expected);
        }
    }

    #[test]
    fn asset_parse_display_collection_element_count_exceeded() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::CollectionElementCountExceeded {
                collection: CollectionKind::Array,
                count: 70_000,
                limit: 65_536,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `x.uasset`: \
             array element count 70000 exceeds cap 65536"
        );
    }

    /// Pin all `CollectionKind` Display tokens. Same precedent as the
    /// other discriminator pin tables. Tokens are wire-stable —
    /// operators rely on them in log greps when triaging
    /// `CollectionElementCountExceeded` faults.
    #[test]
    fn collection_kind_display_tokens_are_wire_stable() {
        let cases: &[(CollectionKind, &str)] = &[
            (CollectionKind::Array, "array"),
            (CollectionKind::Map, "map"),
            (CollectionKind::Set, "set"),
            (CollectionKind::MapNumToRemove, "map_num_to_remove"),
            (CollectionKind::SetNumToRemove, "set_num_to_remove"),
            (CollectionKind::TextFormatArguments, "text_format_arguments"),
        ];
        for (kind, expected) in cases {
            assert_eq!(kind.to_string(), *expected);
        }
    }

    #[test]
    fn asset_wire_field_display_array_element_count() {
        assert_eq!(
            format!("{}", AssetWireField::ArrayElementCount),
            "array_element_count"
        );
    }

    #[test]
    fn asset_wire_field_display_map_entry_count() {
        assert_eq!(
            format!("{}", AssetWireField::MapEntryCount),
            "map_entry_count"
        );
    }

    #[test]
    fn asset_wire_field_display_set_element_count() {
        assert_eq!(
            format!("{}", AssetWireField::SetElementCount),
            "set_element_count"
        );
    }

    #[test]
    fn asset_wire_field_display_map_num_to_remove() {
        assert_eq!(
            format!("{}", AssetWireField::MapNumToRemove),
            "map_num_to_remove"
        );
    }

    #[test]
    fn asset_wire_field_display_set_num_to_remove() {
        assert_eq!(
            format!("{}", AssetWireField::SetNumToRemove),
            "set_num_to_remove"
        );
    }

    #[test]
    fn asset_wire_field_display_array_element_body() {
        assert_eq!(
            format!("{}", AssetWireField::ArrayElementBody),
            "array_element_body"
        );
    }

    #[test]
    fn asset_wire_field_display_map_key() {
        assert_eq!(format!("{}", AssetWireField::MapKey), "map_key");
    }

    #[test]
    fn asset_wire_field_display_map_value() {
        assert_eq!(format!("{}", AssetWireField::MapValue), "map_value");
    }

    #[test]
    fn asset_wire_field_display_set_element() {
        assert_eq!(format!("{}", AssetWireField::SetElement), "set_element");
    }

    #[test]
    fn asset_alloc_context_display_collection_elements() {
        assert_eq!(
            format!("{}", AssetAllocationContext::CollectionElements),
            "collection elements"
        );
    }

    #[test]
    fn asset_parse_display_text_history_unsupported_in_element() {
        let s = AssetParseFault::TextHistoryUnsupportedInElement { history_type: 3 }.to_string();
        assert_eq!(
            s,
            "text history type 3 is not supported in this context \
             (no tag size available to skip it)"
        );
    }

    #[test]
    fn asset_parse_display_text_format_arg_unsupported() {
        let s = AssetParseFault::TextFormatArgUnsupported { arg_type: 5 }.to_string();
        assert_eq!(
            s,
            "FText format-argument type 5 is not supported \
             (Gender and unknown argument types fail closed)"
        );
    }

    #[test]
    fn asset_parse_display_unversioned_type_not_supported() {
        let s = AssetParseFault::UnversionedTypeNotSupported {
            type_byte: 14,
            property_name: "DamageMap".to_string(),
        }
        .to_string();
        assert_eq!(
            s,
            "unversioned property `DamageMap` has unsupported type byte 14 \
             (this property type is not yet decoded in unversioned mode)"
        );
    }

    #[test]
    fn asset_parse_display_unversioned_schema_missing() {
        let s = AssetParseFault::UnversionedSchemaMissing {
            class_name: "Hero".to_string(),
        }
        .to_string();
        assert_eq!(
            s,
            "no unversioned schema found for class `Hero`, or one with no properties \
             (its values cannot be decoded without them; supply a .usmap that lists them)"
        );
    }

    #[test]
    fn asset_parse_display_unversioned_slot_unmapped() {
        let s = AssetParseFault::UnversionedSlotUnmapped {
            class_name: "Hero".to_string(),
            slot: 70000,
        }
        .to_string();
        assert_eq!(
            s,
            "unversioned slot 70000 of class `Hero` has a value but no .usmap \
             entry (the mappings are likely for another build of the game)"
        );
    }

    #[test]
    fn asset_parse_display_unversioned_value_budget_exceeded() {
        let s = AssetParseFault::UnversionedValueBudgetExceeded { limit: 16_777_216 }.to_string();
        assert_eq!(
            s,
            "unversioned values decoded from one package exceeded limit 16777216"
        );
    }

    #[test]
    fn asset_parse_display_unversioned_native_struct_unsupported() {
        let s = AssetParseFault::UnversionedNativeStructUnsupported {
            struct_name: "Guid".to_string(),
        }
        .to_string();
        assert_eq!(
            s,
            "unversioned struct `Guid` has an engine binary layout \
             that is not yet decoded in unversioned mode"
        );
    }

    #[test]
    fn asset_parse_display_array_of_struct_header_missing() {
        let s = AssetParseFault::ArrayOfStructHeaderMissing {
            array_name: "Inventory".to_string(),
        }
        .to_string();
        assert_eq!(
            s,
            "array `Inventory` declared inner_type=StructProperty but the \
             inner-array-tag-info header is a (0, 0) None-terminator (asset \
             is malformed or the outer tag's inner_type is wrong)"
        );
    }

    #[test]
    fn asset_parse_display_array_of_struct_header_type_mismatch() {
        let s = AssetParseFault::ArrayOfStructHeaderTypeMismatch {
            array_name: "Inventory".to_string(),
            got_type: "ArrayProperty".to_string(),
        }
        .to_string();
        assert_eq!(
            s,
            "array `Inventory` declared inner_type=StructProperty but the \
             inline header's type_name is `ArrayProperty` — header would consume \
             the wrong extras byte count and desynchronize the cursor"
        );
    }

    #[test]
    fn asset_wire_field_display_unversioned_fragment() {
        assert_eq!(
            format!("{}", AssetWireField::UnversionedFragment),
            "unversioned_fragment"
        );
    }

    #[test]
    fn asset_wire_field_display_unversioned_zero_mask() {
        assert_eq!(
            format!("{}", AssetWireField::UnversionedZeroMask),
            "unversioned_zero_mask"
        );
    }

    #[test]
    fn asset_wire_field_display_unversioned_value() {
        assert_eq!(
            format!("{}", AssetWireField::UnversionedValue),
            "unversioned_value"
        );
    }

    #[test]
    fn asset_parse_display_unsupported_soft_object_path_layout() {
        let s = AssetParseFault::UnsupportedSoftObjectPathLayout { ue5_version: 1008 }.to_string();
        assert_eq!(
            s,
            "unsupported index-serialized FSoftObjectPath at UE5 version 1008: \
             the leading slot is an i32 index into the summary's SoftObjectPaths \
             list (paksmith decodes the inline FTopLevelAssetPath form, not the \
             index-list indirection)"
        );
    }

    #[test]
    fn asset_wire_field_display_soft_object_asset_path() {
        assert_eq!(
            AssetWireField::SoftObjectAssetPath.to_string(),
            "soft_object_asset_path"
        );
    }

    #[test]
    fn asset_wire_field_display_object_property_index() {
        assert_eq!(
            AssetWireField::ObjectPropertyIndex.to_string(),
            "object_property_index"
        );
    }

    #[test]
    fn asset_wire_field_display_enum_element_fname() {
        assert_eq!(
            AssetWireField::EnumElementFName.to_string(),
            "enum_element_fname"
        );
    }

    #[test]
    fn asset_parse_display_missing_companion_file_uexp() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Sword.uasset".to_string(),
            fault: AssetParseFault::MissingCompanionFile {
                kind: CompanionFileKind::Uexp,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Sword.uasset`: \
             missing required .uexp companion file"
        );
    }

    #[test]
    fn companion_file_kind_display_uexp() {
        assert_eq!(CompanionFileKind::Uexp.to_string(), "uexp");
    }

    #[test]
    fn companion_file_kind_display_ubulk() {
        assert_eq!(CompanionFileKind::Ubulk.to_string(), "ubulk");
    }

    #[test]
    fn asset_parse_display_missing_companion_file_ubulk() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Sword.uasset".to_string(),
            fault: AssetParseFault::MissingCompanionFile {
                kind: CompanionFileKind::Ubulk,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Sword.uasset`: \
             missing required .ubulk companion file"
        );
    }

    #[test]
    fn asset_parse_display_split_asset_size_mismatch() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Sword.uasset".to_string(),
            fault: AssetParseFault::SplitAssetSizeMismatch {
                uasset_len: 1024,
                total_header_size: 1000,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Sword.uasset`: \
             split-asset size invariant violated: uasset length 1024 \
             != total_header_size 1000"
        );
    }

    /// `PaksmithError::Internal` Display pin. Introduced in Phase 3a
    /// Task 3 for the `GenericHandler` registry-contract violation
    /// guard. The exact format (`"internal error: <context>"`) is
    /// load-bearing because operators may grep for this prefix in
    /// telemetry to identify defensive-branch fires.
    #[test]
    fn internal_display_includes_context() {
        let err = PaksmithError::Internal {
            context: "GenericHandler::export called on non-Generic Asset".to_string(),
        };
        assert_eq!(
            format!("{err}"),
            "internal error: GenericHandler::export called on non-Generic Asset"
        );
    }

    /// `PaksmithError::UnsupportedFeature` Display pin (3e-VT-a). The
    /// `"unsupported feature: <context>"` prefix is the user-facing signal
    /// that an asset hit a known capability gap (not a bug); distinct from the
    /// `"internal error:"` prefix so operators / users can tell them apart.
    #[test]
    fn unsupported_feature_display_includes_context() {
        let err = PaksmithError::UnsupportedFeature {
            context: "virtual texture has a zero tile size".to_string(),
        };
        assert_eq!(
            format!("{err}"),
            "unsupported feature: virtual texture has a zero tile size"
        );
    }

    // Phase 3b: bulk-data fault Display pins. Same envelope shape as
    // the rest of `asset_parse_display_*` — wraps the fault in
    // `PaksmithError::AssetParse { asset_path, fault }` and asserts
    // against the full rendered string. Wire-stable: changing any of
    // these strings is a breaking change for operator-facing
    // telemetry consumers.

    #[test]
    fn asset_parse_display_bulk_data_offset_oob() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::BulkDataOffsetOob {
                tier: crate::asset::bulk_data::BulkDataTier::UexpResident,
                offset: 1024,
                size: 4096,
                file_size: 2048,
            },
        };
        // BulkDataTier's Display impl renders "uexp-resident"
        // (kebab-case), not Debug's "UexpResident" — operator
        // output is the Display target.
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Texture.uasset`: \
             bulk-data record overruns uexp-resident source: offset 1024 + size 4096 \
             > file size 2048"
        );
    }

    #[test]
    fn asset_parse_display_bulk_data_offset_fixup_overflow() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::BulkDataOffsetFixupOverflow {
                offset: i64::MAX - 10,
                fixup: 20,
            },
        };
        let s = format!("{err}");
        assert!(
            s.contains("bulk-data offset fix-up overflowed:"),
            "got: {s}"
        );
        assert!(s.contains("> i64::MAX"), "got: {s}");
    }

    #[test]
    fn asset_parse_display_bulk_data_end_offset_overflow() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::BulkDataEndOffsetOverflow {
                offset: u64::MAX - 5,
                size: 100,
            },
        };
        let s = format!("{err}");
        assert!(
            s.contains("bulk-data end-of-payload computation overflowed:"),
            "got: {s}"
        );
        assert!(s.contains("> u64::MAX"), "got: {s}");
    }

    #[test]
    fn asset_parse_display_bulk_data_size_exceeded() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::BulkDataSizeExceeded {
                size: 9 * 1024 * 1024 * 1024,
                cap: 8 * 1024 * 1024 * 1024,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Texture.uasset`: \
             bulk-data size claim 9663676416 exceeds cap 8589934592"
        );
    }

    #[test]
    fn asset_parse_display_bulk_data_element_count_negative() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::BulkDataElementCountNegative { count: -1 },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Texture.uasset`: \
             bulk-data ElementCount -1 is negative (sign-extension or corrupt asset)"
        );
    }

    #[test]
    fn asset_parse_display_bulk_data_records_exceeded() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::BulkDataRecordsExceeded {
                count: 300,
                cap: 256,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Texture.uasset`: \
             export has 300 FByteBulkData records, exceeds cap 256"
        );
    }

    #[test]
    fn asset_parse_display_bulk_data_package_budget_exceeded() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::BulkDataPackageBudgetExceeded {
                resolved: 20 * 1024 * 1024 * 1024,
                cap: 16 * 1024 * 1024 * 1024,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Texture.uasset`: \
             cumulative bulk-data bytes resolved (21474836480) exceeds per-package cap (17179869184)"
        );
    }

    #[test]
    fn asset_parse_display_bulk_data_no_tier_flag() {
        // 0x0002 = BULKDATA_SerializeCompressedZLIB only; no tier bit.
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::BulkDataNoTierFlag { flags: 0x0000_0002 },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Texture.uasset`: \
             BulkDataFlags 0x00000002 sets no tier-routing bit \
             (need PayloadAtEndOfFile=0x01 or PayloadInSeperateFile=0x100)"
        );
    }

    #[test]
    #[allow(deprecated, reason = "pins the retired variant's wire-stable Display")]
    fn asset_parse_display_bulk_data_conflicting_tier_flags() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::BulkDataConflictingTierFlags { flags: 0x0000_0101 },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Texture.uasset`: \
             BulkDataFlags 0x00000101 sets both PayloadAtEndOfFile=0x01 \
             and PayloadInSeperateFile=0x100; exactly one tier-routing bit is required"
        );
    }

    #[test]
    fn asset_parse_display_bulk_data_compressed_size_exceeded() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::BulkDataCompressedSizeExceeded {
                size: 1024 * 1024 * 1024,
                cap: 512 * 1024 * 1024,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Texture.uasset`: \
             compressed bulk-data SizeOnDisk 1073741824 exceeds compressed cap 536870912"
        );
    }

    #[test]
    fn asset_parse_display_bulk_data_decompress_length_mismatch() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::BulkDataDecompressLengthMismatch {
                expected: 4096,
                actual: 3500,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Texture.uasset`: \
             zlib bulk-data framing summary claims 3500 decompressed bytes; \
             record ElementCount claims 4096"
        );
    }

    #[test]
    fn asset_parse_display_unknown_bulk_data_flags() {
        // Bit 19 — reserved.
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::UnknownBulkDataFlags { bits: 0x0008_0000 },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Texture.uasset`: \
             BulkDataFlags carries unknown bits 0x00080000 \
             (allocated bits: 0-18, 28-30; bits 19-27 and 31 are reserved)"
        );
    }

    #[test]
    fn companion_file_kind_display_uptnl() {
        // Mirrors the existing companion_file_kind_display_uexp /
        // _ubulk tests — standalone Display pin so a regression that
        // routed `kind` through Debug (instead of Display) would
        // fail this test directly, not just the envelope test below.
        assert_eq!(CompanionFileKind::Uptnl.to_string(), "uptnl");
    }

    #[test]
    fn asset_parse_display_unsupported_bulk_compression() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::UnsupportedBulkCompression { method: "Oodle" },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Texture.uasset`: \
             bulk-data compression method Oodle is not yet supported"
        );
    }

    #[test]
    fn asset_parse_display_bulk_data_compression_decode_failed() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::BulkDataCompressionDecodeFailed {
                method: "zlib",
                reason: "invalid stored block lengths".to_string(),
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Texture.uasset`: \
             bulk-data zlib decode failed: invalid stored block lengths"
        );
    }

    #[test]
    fn asset_parse_display_bulk_data_chunk_size_too_small() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::BulkDataChunkSizeTooSmall {
                chunk_size: 4096,
                chunk_count: 3,
                minimum: 32_768,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Texture.uasset`: \
             zlib bulk-data framing claims 3 chunks at chunk size 4096; \
             a record of more than one chunk needs a chunk size of at least 32768"
        );
    }

    #[test]
    fn asset_parse_display_data_resource_index_oob() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::DataResourceIndexOob {
                index: 7,
                entry_count: 3,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Texture.uasset`: \
             bulk-data resource index 7 is out of range for the 3-entry FObjectDataResource table"
        );
    }

    #[test]
    fn asset_parse_display_bulk_data_companion_too_large() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::BulkDataCompanionTooLarge {
                kind: CompanionFileKind::Ubulk,
                size: 20 * 1024 * 1024 * 1024,
                cap: 16 * 1024 * 1024 * 1024,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Texture.uasset`: \
             .ubulk companion file size 21474836480 exceeds cap 17179869184"
        );
    }

    #[test]
    fn asset_parse_display_bulk_data_parse_reads_exceed_source() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Mesh.uasset".to_string(),
            fault: AssetParseFault::BulkDataParseReadsExceedSource {
                tier: crate::asset::bulk_data::BulkDataTier::Streaming,
                charged: 200,
                source_len: 100,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Mesh.uasset`: \
             bulk-data records resolved while parsing charged 200 bytes against a \
             100-byte streaming source; records name overlapping or repeated regions"
        );
    }

    #[test]
    fn asset_parse_display_bulk_data_export_reads_exceed_source() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Tex.uasset".to_string(),
            fault: AssetParseFault::BulkDataExportReadsExceedSource {
                tier: crate::asset::bulk_data::BulkDataTier::Inline,
                charged: 200,
                source_len: 100,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Tex.uasset`: \
             one export's bulk-data records charged 200 bytes against a \
             100-byte inline source; records name overlapping or repeated regions"
        );
    }

    #[test]
    fn asset_parse_display_missing_companion_file_uptnl() {
        // Mirrors the existing `missing_companion_file_ubulk` /
        // `_uexp` tests — pins the `.uptnl` rendering through the
        // `MissingCompanionFile { kind: Uptnl }` envelope.
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Texture.uasset".to_string(),
            fault: AssetParseFault::MissingCompanionFile {
                kind: CompanionFileKind::Uptnl,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Texture.uasset`: \
             missing required .uptnl companion file"
        );
    }

    #[test]
    fn asset_parse_display_typed_struct_trailing_bytes() {
        // Phase 3c Task 2 — pins the operator-visible Display
        // rendering of the soft "decoder finished short of
        // expected_end" path. Wire-stable string the format-docs
        // and downstream telemetry depend on.
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Mesh.uasset".to_string(),
            fault: AssetParseFault::TypedStructTrailingBytes {
                struct_name: "FVector",
                trailing: 4,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Mesh.uasset`: \
             typed-struct decoder FVector finished 4 bytes before expected_end \
             (version mismatch — wire layout has trailing fields the decoder \
             doesn't know about)"
        );
    }

    #[test]
    fn asset_parse_display_typed_struct_overrun() {
        // Phase 3c Task 2 — pins the hard "decoder consumed bytes
        // past expected_end" path. Distinct wording from trailing
        // so operators can disambiguate.
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Mesh.uasset".to_string(),
            fault: AssetParseFault::TypedStructOverrun {
                struct_name: "FVector",
                overrun: 4,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Mesh.uasset`: \
             typed-struct decoder FVector overran expected_end by 4 bytes \
             (consumed bytes belonging to the next property — property tree \
             bounds are corrupted)"
        );
    }

    #[test]
    fn asset_parse_display_data_table_row_count_exceeded() {
        // 3d Task 1 — pins the row-count cap message.
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Items/T.uasset".to_string(),
            fault: AssetParseFault::DataTableRowCountExceeded {
                count: 2_000_000,
                cap: 1_048_576,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Items/T.uasset`: \
             DataTable NumRows 2000000 exceeds cap 1048576"
        );
    }

    #[test]
    fn asset_parse_display_data_table_row_count_negative() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Items/T.uasset".to_string(),
            fault: AssetParseFault::DataTableRowCountNegative { count: -1 },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Items/T.uasset`: \
             DataTable NumRows -1 is negative (sign-extension or corrupt asset)"
        );
    }

    #[test]
    fn asset_parse_display_texture_dimension_exceeded() {
        // 3e-2 — pins the dimension-cap message (and the SizeX wire-field token).
        let err = PaksmithError::AssetParse {
            asset_path: "Game/UI/Icon.uasset".to_string(),
            fault: AssetParseFault::TextureDimensionExceeded {
                field: AssetWireField::TextureSizeX,
                value: 99999,
                cap: 16384,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/UI/Icon.uasset`: \
             Texture texture_size_x 99999 out of range [0, 16384]"
        );
    }

    #[test]
    fn asset_parse_display_texture_derived_data_not_available() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/UI/Icon.uasset".to_string(),
            fault: AssetParseFault::TextureDerivedDataNotAvailable,
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/UI/Icon.uasset`: \
             Texture platform data lives in the editor-only derived-data cache \
             (bUsingDerivedData set); mip chain is not recoverable from the cooked asset"
        );
    }

    #[test]
    fn asset_parse_display_texture_mip_count_exceeded() {
        // 3e-2b — pins the mip-count cap message (and the mip-count token).
        let err = PaksmithError::AssetParse {
            asset_path: "Game/UI/Icon.uasset".to_string(),
            fault: AssetParseFault::TextureMipCountExceeded { count: 99, cap: 32 },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/UI/Icon.uasset`: \
             Texture mip count 99 out of range [0, 32]"
        );
    }

    #[test]
    fn asset_parse_display_texture_mips_in_tail_exceeded() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/UI/Icon.uasset".to_string(),
            fault: AssetParseFault::TextureMipsInTailExceeded { count: 99, cap: 32 },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/UI/Icon.uasset`: \
             Texture NumMipsInTail 99 exceeds cap 32"
        );
    }

    #[test]
    fn asset_parse_display_virtual_texture_layer_count_exceeded() {
        // 3e-VT-b1 — pins the layer-count cap message.
        let err = PaksmithError::AssetParse {
            asset_path: "Game/VT/Terrain.uasset".to_string(),
            fault: AssetParseFault::VirtualTextureLayerCountExceeded { count: 9, cap: 8 },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/VT/Terrain.uasset`: \
             Virtual texture NumLayers 9 exceeds cap 8"
        );
    }

    #[test]
    fn asset_parse_display_virtual_texture_array_count_exceeded() {
        // 3e-VT-b1 — pins the array-count cap message + the embedded field token.
        let err = PaksmithError::AssetParse {
            asset_path: "Game/VT/Terrain.uasset".to_string(),
            fault: AssetParseFault::VirtualTextureArrayCountExceeded {
                field: AssetWireField::VirtualTextureDispatchArray,
                count: -1,
                cap: 1_048_576,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/VT/Terrain.uasset`: \
             Virtual texture virtual_texture_dispatch_array count -1 out of range [0, 1048576]"
        );
    }

    #[test]
    fn asset_parse_display_texture_cpu_copy_data_len_exceeded() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/UI/Icon.uasset".to_string(),
            fault: AssetParseFault::TextureCpuCopyDataLenExceeded {
                len: -1,
                cap: 8_589_934_592,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/UI/Icon.uasset`: \
             Texture CPU-copy RawDataLen -1 out of range [0, 8589934592]"
        );
    }

    #[test]
    fn asset_parse_display_texture_editor_data_not_stripped() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/UI/Icon.uasset".to_string(),
            fault: AssetParseFault::TextureEditorDataNotStripped,
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/UI/Icon.uasset`: \
             Texture editor data is not stripped (uncooked or editor asset); \
             paksmith reads cooked content only"
        );
    }

    #[test]
    fn asset_parse_display_texture_not_cooked() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/UI/Icon.uasset".to_string(),
            fault: AssetParseFault::TextureNotCooked,
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/UI/Icon.uasset`: \
             Texture has no cooked platform data (owner bCooked is false \
             or the cooked platform-data loop is empty)"
        );
    }

    #[test]
    fn asset_parse_display_texture_invalid_cooked_bool() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/UI/Icon.uasset".to_string(),
            fault: AssetParseFault::TextureInvalidCookedBool {
                field: AssetWireField::TextureOwnerCooked,
                value: 7,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/UI/Icon.uasset`: \
             Texture texture_owner_cooked has invalid bool value 7 (expected 0 or 1)"
        );
    }

    #[test]
    fn asset_parse_display_unsupported_pixel_format() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/UI/Icon.uasset".to_string(),
            fault: AssetParseFault::UnsupportedPixelFormat {
                name: "PF_DXT5".to_string(),
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/UI/Icon.uasset`: \
             Texture pixel format `PF_DXT5` is not supported (no decoder)"
        );
    }

    #[test]
    fn asset_parse_display_texture_mip_size_mismatch() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/UI/Icon.uasset".to_string(),
            fault: AssetParseFault::TextureMipSizeMismatch {
                expected: 16,
                actual: 15,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/UI/Icon.uasset`: \
             Texture mip encoded size 15 does not match the 16 bytes implied by its \
             dimensions and pixel format"
        );
    }

    #[test]
    fn asset_parse_display_texture_slice_count_invalid() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/Sky/Cube.uasset".to_string(),
            fault: AssetParseFault::TextureSliceCountInvalid {
                kind: "TextureCube",
                count: 5,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/Sky/Cube.uasset`: \
             Texture slice count 5 is invalid for TextureCube export composition \
             (a cube must have exactly 6 faces; an array/volume mip at least 1 slice)"
        );
    }

    #[test]
    fn asset_parse_display_decoded_texture_bytes_exceeded() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/UI/Icon.uasset".to_string(),
            fault: AssetParseFault::DecodedTextureBytesExceeded {
                bytes: 2_000_000_000,
                cap: 1_073_741_824,
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/UI/Icon.uasset`: \
             Texture decoded RGBA size 2000000000 exceeds cap 1073741824"
        );
    }

    #[test]
    fn asset_parse_display_pixel_format_decode_failed() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/UI/Icon.uasset".to_string(),
            fault: AssetParseFault::PixelFormatDecodeFailed {
                format: "PF_ASTC_6x6".to_string(),
                reason: "Image buffer is too small!".to_string(),
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/UI/Icon.uasset`: \
             Texture pixel format `PF_ASTC_6x6` block decode failed: \
             Image buffer is too small!"
        );
    }

    #[test]
    fn asset_parse_display_vertex_buffer_stride_invalid() {
        let err = PaksmithError::AssetParse {
            asset_path: "Game/SM_Rock.uasset".to_string(),
            fault: AssetParseFault::VertexBufferStrideInvalid {
                field: AssetWireField::MeshPositionStride,
                observed: 8,
                allowed: "12 or 24",
            },
        };
        assert_eq!(
            format!("{err}"),
            "asset deserialization failed for `Game/SM_Rock.uasset`: \
             mesh_position_stride stride 8 is invalid (expected 12 or 24)"
        );
    }

    #[test]
    fn asset_parse_display_mesh_num_tex_coords_oob() {
        let s = AssetParseFault::MeshNumTexCoordsOob { observed: 5 }.to_string();
        assert_eq!(
            s,
            "FStaticMeshVertexBuffer NumTexCoords 5 out of range 1..=4"
        );
    }

    #[test]
    fn asset_parse_display_index_buffer_element_size_invalid() {
        let s = AssetParseFault::IndexBufferElementSizeInvalid { observed: 2 }.to_string();
        assert_eq!(
            s,
            "FRawStaticIndexBuffer elementSize 2 invalid (expected 1)"
        );
    }

    #[test]
    fn asset_parse_display_index_buffer_byte_count_mismatch() {
        let s = AssetParseFault::IndexBufferByteCountMismatch {
            byte_count: 7,
            index_size: 2,
        }
        .to_string();
        assert_eq!(
            s,
            "FRawStaticIndexBuffer byteCount 7 is not a multiple of index size 2"
        );
    }

    #[test]
    fn asset_parse_display_mesh_vertex_buffer_length_mismatch() {
        let s = AssetParseFault::MeshVertexBufferLengthMismatch {
            positions: 3,
            tangents: 4,
        }
        .to_string();
        assert_eq!(
            s,
            "FStaticMeshLODResources position count 3 != tangent-basis count 4"
        );
    }

    #[test]
    fn asset_parse_display_mesh_bulk_array_count_mismatch() {
        let s = AssetParseFault::MeshBulkArrayCountMismatch {
            field: AssetWireField::MeshVertexTangents,
            expected: 3,
            observed: 5,
        }
        .to_string();
        assert_eq!(
            s,
            "mesh bulk array mesh_vertex_tangents element count 5 != expected 3"
        );
    }

    #[test]
    fn asset_parse_display_skeleton_faults() {
        assert_eq!(
            AssetParseFault::SkeletonBoneCountNegative { count: -3 }.to_string(),
            "skeleton bone count -3 is negative"
        );
        assert_eq!(
            AssetParseFault::SkeletonBoneCountExceeded {
                count: 70_000,
                cap: 65_536,
            }
            .to_string(),
            "skeleton bone count 70000 exceeds cap 65536"
        );
        assert_eq!(
            AssetParseFault::SkeletonArrayLengthMismatch {
                which: "FinalRefBonePose",
                got: 2,
                expected: 1,
            }
            .to_string(),
            "skeleton array length 2 does not match bone count 1 (FinalRefBonePose)"
        );
        assert_eq!(
            AssetParseFault::BoneParentIndexInvalid { bone: 2, parent: 5 }.to_string(),
            "bone 2 parent index 5 is invalid (must be -1 or < 2)"
        );
        assert_eq!(
            AssetParseFault::NameToIndexValueOob {
                value: 4,
                bone_count: 2,
            }
            .to_string(),
            "name-to-index map value 4 out of range for 2 bones"
        );
        assert_eq!(
            AssetParseFault::SkeletalLodCursorDesync {
                position: 40,
                expected: 64,
            }
            .to_string(),
            "skeletal LOD cursor desync at 40, expected payload end 64"
        );
    }

    #[test]
    fn asset_wire_field_display_skeleton_fields() {
        assert_eq!(
            AssetWireField::MeshUvChannelInfo.to_string(),
            "mesh_uv_channel_info"
        );
        assert_eq!(
            AssetWireField::SkeletonBoneName.to_string(),
            "skeleton_bone_name"
        );
        assert_eq!(
            AssetWireField::SkeletonBoneCount.to_string(),
            "skeleton_bone_count"
        );
        assert_eq!(
            AssetWireField::SkeletonBoneParent.to_string(),
            "skeleton_bone_parent"
        );
        assert_eq!(
            AssetWireField::SkeletonBonePoseCount.to_string(),
            "skeleton_bone_pose_count"
        );
        assert_eq!(
            AssetWireField::SkeletonNameMapCount.to_string(),
            "skeleton_name_map_count"
        );
        assert_eq!(
            AssetWireField::SkeletonNameMapKey.to_string(),
            "skeleton_name_map_key"
        );
        assert_eq!(
            AssetWireField::SkeletonNameMapValue.to_string(),
            "skeleton_name_map_value"
        );
        assert_eq!(
            AssetWireField::SkeletalMaterialInterface.to_string(),
            "skeletal_material_interface"
        );
        assert_eq!(
            AssetWireField::SkeletalMaterialOverlayInterface.to_string(),
            "skeletal_material_overlay_interface"
        );
        assert_eq!(
            AssetWireField::SkeletalMaterialSlotName.to_string(),
            "skeletal_material_slot_name"
        );
        assert_eq!(
            AssetWireField::SkeletalMaterialImportedSlotName.to_string(),
            "skeletal_material_imported_slot_name"
        );
        assert_eq!(
            AssetWireField::SkeletalMaterialSerializeImportedSlotName.to_string(),
            "skeletal_material_serialize_imported_slot_name"
        );
        assert_eq!(
            AssetWireField::SkeletalMeshStripFlags.to_string(),
            "skeletal_mesh_strip_flags"
        );
        assert_eq!(
            AssetWireField::SkeletalMaterialCount.to_string(),
            "skeletal_material_count"
        );
        assert_eq!(
            AssetWireField::SkeletalMeshCooked.to_string(),
            "skeletal_mesh_cooked"
        );
    }

    #[test]
    fn asset_parse_display_skel_section_faults() {
        assert_eq!(
            AssetParseFault::SectionInfluenceCountInvalid { count: 9, cap: 8 }.to_string(),
            "section max bone influences 9 is invalid (must be 0..=8)"
        );
        assert_eq!(
            AssetParseFault::SectionInfluenceCountInvalid { count: -1, cap: 8 }.to_string(),
            "section max bone influences -1 is invalid (must be 0..=8)"
        );
        assert_eq!(
            AssetParseFault::SectionCountNegative {
                field: "NumTriangles",
                count: -2,
            }
            .to_string(),
            "section count -2 is negative (NumTriangles)"
        );
        assert_eq!(
            AssetParseFault::MultisizeIndexDataSizeInvalid { data_size: 3 }.to_string(),
            "multisize index data size 3 is invalid (must be 2 or 4)"
        );
    }

    #[test]
    fn asset_wire_field_display_skel_section_fields() {
        assert_eq!(
            AssetWireField::SkelSectionMaterialIndex.to_string(),
            "skel_section_material_index"
        );
        assert_eq!(
            AssetWireField::SkelSectionBaseIndex.to_string(),
            "skel_section_base_index"
        );
        assert_eq!(
            AssetWireField::SkelSectionNumTriangles.to_string(),
            "skel_section_num_triangles"
        );
        assert_eq!(
            AssetWireField::SkelSectionBaseVertexIndex.to_string(),
            "skel_section_base_vertex_index"
        );
        assert_eq!(
            AssetWireField::SkelSectionBoneMapCount.to_string(),
            "skel_section_bone_map_count"
        );
        assert_eq!(
            AssetWireField::SkelSectionNumVertices.to_string(),
            "skel_section_num_vertices"
        );
        assert_eq!(
            AssetWireField::SkelSectionMaxBoneInfluences.to_string(),
            "skel_section_max_bone_influences"
        );
        assert_eq!(
            AssetWireField::SkelSectionCorrespondCloth.to_string(),
            "skel_section_correspond_cloth"
        );
        assert_eq!(
            AssetWireField::SkelSectionClothingData.to_string(),
            "skel_section_clothing_data"
        );
        assert_eq!(
            AssetWireField::SkelSectionClothLodCount.to_string(),
            "skel_section_cloth_lod_count"
        );
        assert_eq!(
            AssetWireField::SkelSectionClothVertCount.to_string(),
            "skel_section_cloth_vert_count"
        );
        assert_eq!(
            AssetWireField::SkelSectionDupVertCount.to_string(),
            "skel_section_dup_vert_count"
        );
        assert_eq!(
            AssetWireField::SkelSectionStripFlags.to_string(),
            "skel_section_strip_flags"
        );
        assert_eq!(
            AssetWireField::SkelSectionRecomputeTangent.to_string(),
            "skel_section_recompute_tangent"
        );
        assert_eq!(
            AssetWireField::SkelSectionRecomputeTangentMask.to_string(),
            "skel_section_recompute_tangent_mask"
        );
        assert_eq!(
            AssetWireField::SkelSectionCastShadow.to_string(),
            "skel_section_cast_shadow"
        );
        assert_eq!(
            AssetWireField::SkelSectionVisibleInRayTracing.to_string(),
            "skel_section_visible_in_ray_tracing"
        );
        assert_eq!(
            AssetWireField::SkelSectionDisabled.to_string(),
            "skel_section_disabled"
        );
    }

    #[test]
    fn asset_wire_field_display_skel_lod_fields() {
        assert_eq!(AssetWireField::SkelLodCount.to_string(), "skel_lod_count");
        assert_eq!(
            AssetWireField::SkelLodCookedOut.to_string(),
            "skel_lod_cooked_out"
        );
        assert_eq!(
            AssetWireField::SkelLodInlined.to_string(),
            "skel_lod_inlined"
        );
        assert_eq!(
            AssetWireField::SkelLodRequiredBonesCount.to_string(),
            "skel_lod_required_bones_count"
        );
        assert_eq!(
            AssetWireField::SkelLodSectionCount.to_string(),
            "skel_lod_section_count"
        );
        assert_eq!(
            AssetWireField::SkelLodActiveBonesCount.to_string(),
            "skel_lod_active_bones_count"
        );
        assert_eq!(
            AssetWireField::SkelLodBuffersSize.to_string(),
            "skel_lod_buffers_size"
        );
        assert_eq!(
            AssetWireField::SkelLodNumInlined.to_string(),
            "skel_lod_num_inlined"
        );
        assert_eq!(
            AssetWireField::SkelLodNumNonOptional.to_string(),
            "skel_lod_num_non_optional"
        );
        assert_eq!(
            AssetWireField::SkelDummyObjCount.to_string(),
            "skel_dummy_obj_count"
        );
        assert_eq!(
            AssetWireField::SkelUvChannelSkipCount.to_string(),
            "skel_uv_channel_skip_count"
        );
        assert_eq!(
            AssetWireField::SkelAvailabilityInfo.to_string(),
            "skel_availability_info"
        );
        assert_eq!(
            AssetWireField::SkelLodBulkClothCount.to_string(),
            "skel_lod_bulk_cloth_count"
        );
        assert_eq!(
            AssetWireField::SkelLodSkinProfileCount.to_string(),
            "skel_lod_skin_profile_count"
        );
    }

    #[test]
    fn asset_wire_field_display_skin_weight_fields() {
        for (variant, expected) in [
            (
                AssetWireField::SkelMeshIndexDataSize,
                "skel_mesh_index_data_size",
            ),
            (
                AssetWireField::SkelMeshIndexElement,
                "skel_mesh_index_element",
            ),
            (AssetWireField::SkinWeightFlags, "skin_weight_flags"),
            (
                AssetWireField::SkinWeightVertexCount,
                "skin_weight_vertex_count",
            ),
            (AssetWireField::SkinWeightStride, "skin_weight_stride"),
            (
                AssetWireField::SkinWeightMaxInfluences,
                "skin_weight_max_influences",
            ),
            (AssetWireField::SkinWeightNumBones, "skin_weight_num_bones"),
            (
                AssetWireField::SkinWeightPrecisionFlags,
                "skin_weight_precision_flags",
            ),
            (
                AssetWireField::SkinWeightBoneIndex,
                "skin_weight_bone_index",
            ),
            (
                AssetWireField::SkinWeightBoneWeight,
                "skin_weight_bone_weight",
            ),
            (AssetWireField::SkinWeightNewData, "skin_weight_new_data"),
            (
                AssetWireField::SkinWeightLookupCount,
                "skin_weight_lookup_count",
            ),
            (
                AssetWireField::SkinWeightLookupData,
                "skin_weight_lookup_data",
            ),
        ] {
            assert_eq!(variant.to_string(), expected);
        }
    }
}
