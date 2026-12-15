//! Unreal Engine `.pak` archive reader.
//!
//! # Supported scope
//!
//! This reader implements:
//! - Footer parsing for v1–v11 paks.
//! - Flat-entry index layout for v3–v9.
//! - **Path-hash + encoded-directory index** for v10/v11 (the bit-packed
//!   FPakEntry format, full-directory-index walk, and FNV-1a path
//!   hashing for cross-archive lookup; see
//!   [`crate::container::pak::index::PakIndex::read_from`] for dispatch).
//! - V8+ FName-based compression-method indirection (the per-entry
//!   compression byte is a 1-based index into a 4- or 5-slot FName table
//!   stored in the footer; resolution happens in
//!   [`crate::container::pak::index::PakEntryHeader::read_from`]).
//! - V8A's narrower u8 compression byte (V8B and later use u32).
//! - V9's optional `frozen_index` flag (parsed for round-trip; v9
//!   archives with frozen=true are rejected at open since the index
//!   region would be in UE's compiled-frozen layout).
//! - The duplicate FPakEntry record header that real archives write before
//!   each payload at [`crate::container::pak::index::PakEntryHeader::offset`],
//!   with cross-validation against the index entry.
//! - Zlib and Gzip decompression for v5+ archives (block offsets are
//!   relative to the entry record start), and LZ4 and Zstd decompression
//!   for v8+ archives (the only versions where the `"LZ4"` and `"Zstd"`
//!   FName slots are resolvable).
//! - SHA1 verification of the index and per-entry stored bytes via opt-in
//!   [`PakReader::verify_index`], [`PakReader::verify_entry`], and
//!   [`PakReader::verify`]. **v10+ encoded entries omit SHA1**, so
//!   `verify_entry` surfaces them as `SkippedNoHash`. Verification is
//!   opt-in to keep list-only workloads from paying the cost.
//! - AES-256 decryption (with a key via [`PakReader::open_with_key`]) of
//!   the index and of encrypted ENTRIES. The v3-v9 flat index and the
//!   v10/v11 path-hash index (all three regions — primary, path-hash, and
//!   full-directory) are each read as a 16-aligned on-disk region and
//!   decrypted, with the AES padding excluded from the logical size (the
//!   v10+ regions truncate to it; the flat index applies it downstream as
//!   the parse/hash budget). Encrypted entries come
//!   both uncompressed and compressed; encrypted compressed entries decrypt
//!   the 16-aligned payload region as one contiguous block before per-block
//!   inflation. **The hash conventions are opposite:** encrypted entries
//!   verify keylessly (the stored SHA1 covers the on-disk ciphertext),
//!   whereas encrypted index regions store the SHA1 of their PLAINTEXT — so
//!   index verification requires the key (#635).
//!
//! It does NOT yet handle:
//! - Oodle decompression — resolvable (also via the v3-v7 numeric ID)
//!   and verified over its compressed blocks, but a read refuses it.
//! - Three legacy shapes are deliberately fail-closed and left unsupported —
//!   see issue #637 for the recorded decision. Two of the three are an
//!   effort/value deferral, NOT a capability gap: repak (our writer oracle)
//!   CAN produce them, but paksmith doesn't parse them yet and they are
//!   museum-grade rarities:
//!   - **v1/v2 archives** — the pre-v3 entry record has a different shape
//!     (pre-v2 per-entry timestamp, no trailing flags + block_size) that the
//!     parser doesn't implement. repak writes v2 (its README marks v2 write
//!     supported; v1 write is untested). paksmith rejects at open rather
//!     than silently misparse.
//!   - **Pre-v5 absolute-offset compression blocks** — pre-v5 stores
//!     compression-block offsets as absolute file offsets (v5+ made them
//!     entry-relative), and the read path doesn't implement that. repak CAN
//!     emit a compressed v4 archive (verified by probe; v3 shares the same
//!     pre-v8 compression path), so an oracle exists; paksmith rejects at
//!     read time (pinned by `read_zlib_rejects_pre_v5_compressed_entry`).
//!   - **V9 frozen-index format** — the index is UE's compiled-frozen
//!     in-memory layout (a different serialization). This one genuinely has
//!     no oracle: repak never emits `frozen = true`. Rejected at open.
//!
//!   (The reader DOES cover v3-v9 flat and v10/v11 path-hash indexes; v4
//!   and v5 are fixture-anchored per #637.)
//!
//! # File-immutability assumption
//!
//! [`PakReader`] holds a single [`std::fs::File`] handle inside a
//! [`std::sync::Mutex`], opened at [`PakReader::open`] time and reused for
//! every entry read. The reader caches `file_size` at open time and assumes
//! the file is immutable for its lifetime — a file that shrinks between
//! `open` and a later read will surface as a typed `InvalidIndex` (the
//! per-entry payload-end-vs-file-size check fires before the read), and a
//! file that grows or is replaced will silently read different bytes than
//! the cached index describes. Truncation racing the read mid-stream
//! still surfaces as [`PaksmithError::Io`] (`UnexpectedEof`).

pub(crate) mod crypto;
pub mod footer;
pub mod index;
pub mod version;
pub use crypto::{AesKey, AesKeyHexError};

use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Mutex;

use flate2::read::ZlibDecoder;
use sha1::{Digest, Sha1};
use tracing::{debug, error, warn};
use zeroize::Zeroizing;

use crate::codec::{self, Codec, CodecError};
use crate::container::{
    ContainerFormat, ContainerReader, EntryFlags, EntryIntegrity, EntryMetadata, IntegritySurvey,
    PayloadLedger, extent_in_file,
};
use crate::digest::Sha1Digest;
use crate::error::{
    AllocationContext, BlockBoundsKind, BoundsUnit, DecompressionFault, HashTarget,
    IndexParseFault, IndexRegionKind, OffsetPastFileSizeKind, OverflowSite, PaksmithError,
    WireField, check_region_bounds,
};
use crate::regular_file::open_regular_file;
use crate::seams::PakSeam;
use crate::untrusted::clamp_path;

use self::footer::PakFooter;
use self::index::{
    CompressionBlock, CompressionMethod, MAX_INDEX_BYTES, PakEntryHeader, PakIndex, PakIndexEntry,
    RegionDescriptor,
};
use self::version::PakVersion;

/// Hard ceiling on the uncompressed size of a single entry, applied before
/// any allocation. Sized to comfortably exceed any realistic UE asset (the
/// largest cooked textures peak in the low hundreds of MiB) while preventing
/// a malicious index that claims a multi-terabyte entry from triggering an
/// allocator abort. Tunable upwards if a legitimate archive ever trips it.
///
/// Exposed to integration tests via [`max_uncompressed_entry_bytes`] so that
/// boundary tests don't hard-code the literal and stay correct if the cap
/// ever changes.
pub(in crate::container::pak) const MAX_UNCOMPRESSED_ENTRY_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Test-only accessor for `MAX_UNCOMPRESSED_ENTRY_BYTES`. The cap is
/// an implementation detail of the parser — tests that care about the
/// boundary read it from here rather than duplicating the literal,
/// which would silently drift if the cap ever changes.
///
/// Gated behind the `__test_utils` feature so it's not part of the
/// stable public API. The `paksmith-core-tests` integration tests
/// enable it through their dev-dependency; downstream consumers should
/// not pin against this value.
#[cfg(feature = "__test_utils")]
pub fn max_uncompressed_entry_bytes() -> u64 {
    MAX_UNCOMPRESSED_ENTRY_BYTES
}

#[cfg(feature = "__test_utils")]
pub use crate::codec::max_zstd_block_expansion_ratio;

/// The reads of one entry a [`PakReader::with_read_budget`] reader
/// admits. Tests in `container` read it directly; tests outside the
/// crate use [`max_reads_per_entry`], behind `__test_utils`.
pub(super) const MAX_READS_PER_ENTRY: u8 = 2;

/// Test-only accessor for `MAX_READS_PER_ENTRY`, gated behind the
/// `__test_utils` feature like [`max_uncompressed_entry_bytes`].
#[cfg(feature = "__test_utils")]
pub fn max_reads_per_entry() -> u8 {
    MAX_READS_PER_ENTRY
}

/// Trait alias for the bounds [`PakReader`] needs on its underlying
/// byte source: `Read + Seek` for the actual entry-read mechanics,
/// `Send` so the wrapping `Mutex` upholds the
/// [`crate::container::ContainerReader`] trait's `: Send + Sync`
/// contract.
///
/// Blanket impl over every concrete type satisfying the three bounds —
/// `std::fs::File`, `std::io::Cursor<Vec<u8>>`, and any future custom
/// reader (`memmap2::Mmap`, a network-backed reader, etc.) all match
/// automatically.
pub trait PakReadSeek: Read + Seek + Send {}
impl<T: Read + Seek + Send + ?Sized> PakReadSeek for T {}

/// Reader for `.pak` archive files.
///
/// **Thread safety:** `PakReader: Send + Sync`. Multiple threads can
/// call [`Self::read_entry`] concurrently; reads are serialized via
/// the internal `Mutex` on the file handle. Pinned by the
/// `send_sync_assertions` test in `lib.rs`.
///
/// Holds a single `Mutex<Box<dyn PakReadSeek>>` constructed at open
/// time and reused for every entry read, replacing the previous
/// "reopen the file on every `read_entry`" pattern. The mutex
/// serializes concurrent reads (which is required anyway because each
/// read seeks the shared cursor); for paksmith's single-threaded
/// CLI/GUI usage there's no contention.
///
/// The boxed-trait-object indirection (issue #161) lets the same
/// `PakReader` value back a file, an in-memory `Cursor<Vec<u8>>`, or
/// any future custom reader — without a generic `<R>` parameter
/// rippling through every consumer. Per-read dynamic dispatch cost
/// is negligible against the I/O it gates.
///
/// `EntryMetadata` is constructed on demand by the
/// [`ContainerReader::entries`] iterator — there is no
/// `Vec<EntryMetadata>` cache alongside the parsed index. The
/// underlying index DOES materialize a `Vec<PakIndexEntry>` at
/// open time; the laziness is only in projecting each
/// `PakIndexEntry` to an owned `EntryMetadata` per `next()` call.
pub struct PakReader {
    file_size: u64,
    footer: PakFooter,
    index: PakIndex,
    reader: Mutex<Box<dyn PakReadSeek>>,
    /// AES-256 key supplied via [`Self::open_with_key`] /
    /// [`Self::from_reader_with_key`], used to decrypt the index at open
    /// time and (Phase 5a task 4+) per-entry payloads at read time.
    /// `None` for the `open` / `from_reader` entry points, which preserve
    /// the pre-key behavior (encrypted archives are rejected with
    /// [`PaksmithError::Decryption`]).
    key: Option<AesKey>,
    /// Set by [`Self::with_read_budget`]. Its lock is released before a
    /// read takes the file's.
    read_budget: Option<Mutex<ReadBudget>>,
}

/// A budgeted reader's budget: its ledger and how many reads of each
/// index slot it has admitted.
#[derive(Debug)]
pub(in crate::container) struct ReadBudget {
    ledger: PayloadLedger,
    reads: Vec<u8>,
}

impl ReadBudget {
    /// A budget of `capacity` bytes over `entries` index slots, none read.
    ///
    /// # Errors
    ///
    /// [`IndexParseFault::AllocationFailed`] on
    /// [`AllocationContext::EntryReadCounts`] when the counts can't be
    /// reserved.
    pub(in crate::container) fn new(capacity: u64, entries: usize) -> crate::Result<Self> {
        let mut reads = Vec::new();
        crate::error::try_reserve_index(
            &mut reads,
            entries,
            AllocationContext::EntryReadCounts,
            PakSeam::EntryReadCounts,
        )?;
        reads.resize(entries, 0);
        Ok(Self {
            ledger: PayloadLedger::new(capacity),
            reads,
        })
    }

    /// Admit a read of the entry at `path`, the index's at `slot`, whose
    /// read can touch `extent`: charge the extent on its first read, admit
    /// its second free, and refuse any read after that. A refused read
    /// isn't counted.
    pub(in crate::container) fn admit(
        &mut self,
        slot: usize,
        path: &str,
        extent: std::ops::Range<u64>,
    ) -> crate::Result<()> {
        let Some(reads) = self.reads.get_mut(slot) else {
            return Err(PaksmithError::Internal {
                context: format!("read budget has no count for index slot {slot}"),
            });
        };
        if *reads >= MAX_READS_PER_ENTRY {
            return Err(PaksmithError::InvalidIndex {
                fault: IndexParseFault::BoundsExceeded {
                    field: WireField::EntryReads,
                    value: u64::from(MAX_READS_PER_ENTRY) + 1,
                    limit: u64::from(MAX_READS_PER_ENTRY),
                    unit: BoundsUnit::Items,
                    path: Some(path.to_string()),
                },
            });
        }
        if *reads == 0 {
            self.ledger.charge(path, extent)?;
        }
        *reads += 1;
        Ok(())
    }
}

impl std::fmt::Debug for PakReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `Box<dyn PakReadSeek>` is not `Debug`. Hand-roll a useful
        // shape that doesn't try to format the reader.
        f.debug_struct("PakReader")
            .field("file_size", &self.file_size)
            .field("footer", &self.footer)
            .field("index", &self.index)
            .field("reader", &"<boxed reader>")
            // `AesKey`'s own Debug is redacted, so this never leaks key
            // bytes; it only reveals presence/absence of a key.
            .field("key", &self.key)
            .field("read_budget", &self.has_read_budget())
            .finish()
    }
}

impl PakReader {
    /// Open and parse a `.pak` file at the given path. Filesystem
    /// entry point; the symlink-warn defense-in-depth gate runs here.
    /// A path that isn't a regular file (a directory, FIFO, socket or
    /// device) is refused, without blocking on a FIFO, as
    /// [`PaksmithError::Io`] of kind `InvalidInput`.
    ///
    /// For in-memory bytes (tests, fuzz harnesses, network sources),
    /// prefer [`Self::from_bytes`] or [`Self::from_reader`] — both
    /// skip the disk roundtrip without sacrificing any parser
    /// guarantees.
    ///
    /// Rejects pre-v3 archives, v9 frozen-index archives, and archives
    /// with an AES-encrypted index. Per-entry AES and pre-v5
    /// absolute-offset compression blocks are deferred to read time.
    /// See the module-level docs for the full supported/unsupported
    /// matrix.
    pub fn open<P: AsRef<Path>>(path: P) -> crate::Result<Self> {
        Self::open_inner(path.as_ref(), None)
    }

    /// Open and parse a `.pak` whose index (and/or per-entry data) is
    /// AES-256 encrypted, supplying the decryption `key`.
    ///
    /// Behaves exactly like [`Self::open`] for unencrypted archives (the
    /// key is simply retained for any later encrypted entry reads). For
    /// an archive with an AES-encrypted index, the index region is
    /// decrypted and parsed at open time. A wrong key surfaces as
    /// [`PaksmithError::Decryption`] (the garbage plaintext fails the
    /// index parser's magic/bounds checks, which is mapped to a
    /// fail-closed decryption error rather than an opaque parse fault).
    pub fn open_with_key<P: AsRef<Path>>(path: P, key: AesKey) -> crate::Result<Self> {
        Self::open_inner(path.as_ref(), Some(key))
    }

    /// Read ONLY the pak footer and return its encryption-key GUID, if any.
    ///
    /// The footer (including the GUID field) is **not** encrypted, so this
    /// works on an encrypted pak without a key — it is how `--game`
    /// resolution learns which key a pak needs before opening it.
    ///
    /// Returns `None` for pre-v7 paks that have no GUID field. Refuses a
    /// path that isn't a regular file as [`Self::open`] does.
    ///
    /// # Implementation note
    ///
    /// The footer is located and parsed by [`PakFooter::read_from`], which
    /// performs its own seek internally — the same call used by
    /// [`Self::open`] and [`Self::from_reader`]. No index parsing or
    /// decryption is performed — the returned GUID comes from the
    /// unencrypted footer only.
    pub fn read_footer_guid<P: AsRef<Path>>(path: P) -> crate::Result<Option<[u8; 16]>> {
        // Open the file and delegate entirely to PakFooter::read_from —
        // the same call used by from_reader_inner, so footer-seek logic
        // cannot drift between this helper and the open path.
        let mut file = open_regular_file(path.as_ref())?;
        let footer = PakFooter::read_from(&mut file)?;
        Ok(footer.encryption_key_guid().copied())
    }

    /// Shared filesystem entry point for [`Self::open`] /
    /// [`Self::open_with_key`]: the symlink-warn defense-in-depth gate,
    /// the regular-file open, and the `Decryption { path: None }` →
    /// `Some(path)` diagnostic upgrade. The only difference between the
    /// two public callers is whether a key is threaded through.
    #[tracing::instrument(
        level = "debug",
        name = "pak_open",
        skip_all,
        fields(path = path.display().to_string(), keyed = key.is_some())
    )]
    fn open_inner(path: &Path, key: Option<AesKey>) -> crate::Result<Self> {
        // F4 (security hardening, defense-in-depth): warn when the path
        // resolves through a symbolic link. The current threat model is
        // a user-local CLI — paksmith only reads what the invoking user
        // could already read directly, so a hard rejection would break
        // legitimate workflows (game-asset symlink trees are common).
        // The warn establishes operator visibility without breaking
        // anything; when Phase 4+ batch/daemon extraction lands, this
        // should escalate to opt-in (e.g. `--allow-symlinks`) rejection.
        //
        // `symlink_metadata` returns the link's own metadata (does not
        // traverse), so a broken symlink still gets the warn before
        // `open_regular_file` surfaces the eventual NotFound via
        // `#[from] io::Error`. There is a TOCTOU race window from the
        // `symlink_metadata` check to that open (its fstat narrows it),
        // but it is only exploitable by an attacker with write access to
        // the parent directory — which is outside the threat model for
        // this gate.
        if let Ok(metadata) = std::fs::symlink_metadata(path)
            && metadata.file_type().is_symlink()
        {
            tracing::warn!(
                path = path.display().to_string(),
                "opening pak via symbolic link; defense-in-depth: future daemon mode will require explicit opt-in"
            );
        }
        let file = open_regular_file(path)?;
        // `from_reader_inner` emits `Decryption { path: None }` since it
        // has no filesystem path to attach. Upgrade `None` → the real
        // path so operators get a useful diagnostic on this code path.
        Self::from_reader_inner(file, key).map_err(|e| match e {
            PaksmithError::Decryption { path: None } => PaksmithError::Decryption {
                path: Some(path.display().to_string()),
            },
            other => other,
        })
    }

    /// Parse a `.pak` archive from an owned byte buffer. Convenience
    /// wrapper around [`Self::from_reader`] that boxes the bytes in a
    /// `Cursor`.
    ///
    /// Right entry point for tests that assemble hand-crafted pak bytes
    /// in a `Vec<u8>` and fuzz harnesses that route mutator output
    /// without a disk roundtrip. For filesystem files, prefer
    /// [`Self::open`]; for custom readers (mmap, network streams),
    /// prefer [`Self::from_reader`].
    pub fn from_bytes(bytes: Vec<u8>) -> crate::Result<Self> {
        Self::from_reader(std::io::Cursor::new(bytes))
    }

    /// Parse a `.pak` archive from any `Read + Seek + Send + 'static`
    /// source. [`Self::from_bytes`] delegates to it; [`Self::open`] routes
    /// through the same shared parse body (`from_reader_inner`) without
    /// passing through here — which is what keeps every open door emitting
    /// exactly one `pak_open` span (#665).
    ///
    /// Use this directly when the byte source is neither a filesystem
    /// path nor an in-memory `Vec<u8>` — e.g. `memmap2::Mmap`, a
    /// streamed network response materialized into a `Cursor`, or a
    /// custom adapter over a non-`File` OS handle.
    ///
    /// The reader is boxed into the `PakReader` and held for the
    /// lifetime of the value; subsequent entry reads route through it.
    /// `'static` lets the box live as long as `PakReader` does, which
    /// matches how every plausible reader source works (owned `File`,
    /// owned `Cursor<Vec<u8>>`, owned `Mmap`).
    #[tracing::instrument(
        level = "debug",
        name = "pak_open",
        skip_all,
        fields(path = "<reader>", keyed = false)
    )]
    pub fn from_reader<R: PakReadSeek + 'static>(reader: R) -> crate::Result<Self> {
        Self::from_reader_inner(reader, None)
    }

    /// Parse a `.pak` archive from any `Read + Seek + Send + 'static`
    /// source, supplying an AES-256 decryption `key`. The key-aware
    /// counterpart to [`Self::from_reader`]. [`Self::open_with_key`] does
    /// NOT pass through here — it routes through the same shared parse body
    /// (`from_reader_inner`) via `open_inner`, which is what keeps every
    /// keyed open emitting exactly one `pak_open` span (#665).
    ///
    /// Use this for an encrypted-index archive whose byte source is
    /// neither a filesystem path nor an in-memory `Vec<u8>`. For an
    /// archive with an AES-encrypted index, the index region is
    /// decrypted and parsed at open time; a wrong key surfaces as
    /// [`PaksmithError::Decryption`].
    #[tracing::instrument(
        level = "debug",
        name = "pak_open",
        skip_all,
        fields(path = "<reader>", keyed = true)
    )]
    pub fn from_reader_with_key<R: PakReadSeek + 'static>(
        reader: R,
        key: AesKey,
    ) -> crate::Result<Self> {
        Self::from_reader_inner(reader, Some(key))
    }

    /// Shared body of [`Self::from_reader`] / [`Self::from_reader_with_key`].
    ///
    /// The two public entry points differ only in whether a key is
    /// threaded through; every other step (footer parse, frozen/version
    /// rejection, the post-index payload-bounds sweep) is identical, so
    /// it lives here once. The single key-dependent branch is index
    /// acquisition:
    /// - encrypted index + key present → decrypt the on-disk index
    ///   region into a plaintext buffer and parse it from a `Cursor`
    ///   (see [`PakIndex::read_positioned`]); a wrong key fails closed as
    ///   [`PaksmithError::Decryption`].
    /// - encrypted index + no key → `Decryption { path: None }` (the
    ///   pre-key behavior; `open` upgrades the path).
    /// - unencrypted → the original `read_from` path, byte-identical to
    ///   pre-key behavior.
    fn from_reader_inner<R: PakReadSeek + 'static>(
        reader: R,
        key: Option<AesKey>,
    ) -> crate::Result<Self> {
        let mut reader: Box<dyn PakReadSeek> = Box::new(reader);
        let mut buffered = BufReader::new(&mut *reader);
        let file_size = buffered.seek(SeekFrom::End(0))?;

        let footer = PakFooter::read_from(&mut buffered)?;

        // Encrypted index with no key — reject HERE (before the frozen /
        // version gates), preserving the exact pre-key ordering: an
        // encrypted archive without a key always surfaced as
        // `Decryption`, never `UnsupportedVersion`. `from_reader` (no
        // key) and `open` (which upgrades `None` → the real path) both
        // rely on this. The with-key decrypt happens later at index
        // acquisition; the `let Some(key) = ... else` there stays as
        // fail-closed defense in depth.
        if footer.is_encrypted() && key.is_none() {
            // No path available from a `Read + Seek` source. The
            // path-based `open()` catches this `None` and upgrades it to
            // `Some(path)` so operators get a useful diagnostic.
            return Err(PaksmithError::Decryption { path: None });
        }

        // V9's `frozen_index = true` writer flag means the index region
        // is in UE's compiled-frozen layout — completely different bytes
        // than the flat-entry parser expects. Silently parsing as if not
        // frozen would produce garbage entries (paths read as gibberish,
        // offsets pointing nowhere). Repak's writer never emits
        // frozen=true, so there is no oracle to build/verify a parser
        // against; reject explicitly at open time. Deliberate wontfix —
        // see #637 for the recorded decision and rationale.
        if footer.frozen_index() {
            return Err(PaksmithError::UnsupportedVersion {
                version: footer.version().wire_version(),
            });
        }

        // v1/v2 entry records have a different shape (timestamp field
        // pre-v2, no trailing flags+block_size) that PakEntryHeader::read_from
        // doesn't implement. repak writes v2 (README-supported), so an oracle
        // exists — this is a low-value deferral for museum-grade versions, not
        // a capability gap. Reject explicitly rather than silently misparse;
        // deliberate wontfix — see #637.
        if footer.version() < PakVersion::CompressionEncryption {
            return Err(PaksmithError::UnsupportedVersion {
                version: footer.version().wire_version(),
            });
        }

        let index = if footer.is_encrypted() {
            // The encrypted+no-key case was already rejected above; this
            // `else` is fail-closed defense in depth (a future refactor
            // that drops the early gate still can't reach a decrypt with
            // no key). NOT an unwrap/expect — that would reintroduce a
            // panic path.
            let Some(key) = key.as_ref() else {
                return Err(PaksmithError::Decryption { path: None });
            };
            read_encrypted_index(&mut buffered, &footer, file_size, key)?
        } else {
            // PakIndex::read_from seeks to index_offset itself (v10+
            // needs to seek elsewhere for the full directory index, so
            // it owns the seek dance). Byte-identical to pre-key behavior.
            PakIndex::read_from(
                &mut buffered,
                footer.version(),
                footer.index_offset(),
                footer.index_size(),
                file_size,
                footer.compression_methods(),
            )?
        };
        // Drop the BufReader's borrow so we can move `reader` into
        // the Mutex. The BufReader is throwaway — entry reads will
        // create fresh BufReaders against the locked reader.
        drop(buffered);

        // Issue #58: the per-entry payload-end-vs-file-size check
        // already exists at verify_entry / stream_*_to time, but
        // never fires for `paksmith list`-style consumers that
        // surface `compressed_size()` without extracting. Walk the
        // index once at open and reject any entry whose claim
        // implies on-disk bytes past EOF, so consumers reading the
        // header can't be lied to. Covers single-block,
        // multi-block, and zero-block entries uniformly through
        // the same single iteration.
        //
        // For encrypted COMPRESSED entries `compressed_size` is the sum
        // of the AES-ALIGNED per-block footprints (#634) — i.e. the
        // actual on-disk extent — so this bound is exact for that class.
        // For encrypted UNCOMPRESSED entries `compressed_size` mirrors
        // the unaligned `uncompressed_size` (`real_v8b_encrypted_entries`
        // `test.txt`: 446, not the 448-aligned footprint), so this
        // open-time bound UNDER-counts the real on-disk extent by up to
        // 15 bytes. That gap is caught fail-closed at read AND verify
        // time — the check of the AES-aligned length a read makes in
        // `PakReader::check_read` before reading (with the same check in
        // `stream_uncompressed_to` / `read_decrypted_compressed_payload`
        // as a safety net), and `checked_encrypted_verify_extents` in
        // `verify_entry`'s encrypted arm (#689), reject a truncated tail with
        // `OffsetPastFileSize` rather than reading past EOF or reporting
        // `Verified` for an unreadable entry; nothing here relies on this
        // bound being exact for the uncompressed class.
        for entry in index.entries() {
            let header = entry.header();
            let offset = header.offset();
            let compressed = header.compressed_size();
            let uncompressed = header.uncompressed_size();
            // The on-disk extent of an entry is
            // `offset + in_data_header_size + compressed`, NOT just
            // `offset + compressed`: every entry has an in-data
            // FPakEntry record sitting between `offset` and the
            // payload bytes. Pre-#85 this check used `offset +
            // compressed`, leaving a window where marginal-lying
            // entries (off by ≤ in_data_header_size, ~50-70 bytes)
            // bypassed the typed `OffsetPastFileSize` and surfaced
            // as bare `Io::UnexpectedEof` at read time. `wire_size`
            // works for both Inline (v3-v9) and Encoded (v10+)
            // variants — Encoded reuses the V8B+ in-data shape.
            //
            // The footer's index-bounds check already pinned
            // `index_offset + index_size <= file_size`, so a
            // malformed footer's `file_size` is sanitized by the
            // time we reach this loop. The remaining attack vector
            // is per-entry header lies, which this loop closes.
            let in_data_size = header.wire_size();
            let payload_end =
                header
                    .record_end(compressed)
                    .ok_or_else(|| PaksmithError::InvalidIndex {
                        fault: IndexParseFault::U64ArithmeticOverflow {
                            path: Some(entry.filename().to_string()),
                            operation: OverflowSite::PayloadEnd,
                        },
                    })?;
            if payload_end > file_size {
                warn!(
                    path = &*clamp_path(entry.filename()),
                    offset,
                    in_data_size,
                    compressed,
                    file_size,
                    "entry payload extends past file_size at open time"
                );
                return Err(PaksmithError::InvalidIndex {
                    fault: IndexParseFault::OffsetPastFileSize {
                        path: entry.filename().to_string(),
                        kind: OffsetPastFileSizeKind::PayloadEndBounds {
                            payload_end,
                            file_size_max: file_size,
                        },
                    },
                });
            }
            // Open-time `uncompressed_size` backstop. The parse-time
            // `block_count * compression_block_size` cap in
            // `read_encoded` is structurally tight for compressed
            // multi-block AND single-block paths (issue #58 sibling),
            // but it doesn't bound the `compression_block_size` field
            // itself — an attacker who sets that to `u32::MAX` lifts
            // the cap to ~256 TiB. The inline v3-v9 path doesn't
            // apply ANY parse-time cap. This open-time check covers
            // both gaps uniformly: any consumer reading
            // `uncompressed_size()` (CLI list, JSON output, alloc
            // estimators) is bounded by `MAX_UNCOMPRESSED_ENTRY_BYTES`
            // (8 GiB), the same backstop `verify_entry`/`read_entry`
            // already rely on at extract time.
            if uncompressed > MAX_UNCOMPRESSED_ENTRY_BYTES {
                warn!(
                    path = &*clamp_path(entry.filename()),
                    uncompressed,
                    limit = MAX_UNCOMPRESSED_ENTRY_BYTES,
                    "entry uncompressed_size exceeds backstop at open time"
                );
                return Err(PaksmithError::InvalidIndex {
                    fault: IndexParseFault::BoundsExceeded {
                        field: WireField::UncompressedSize,
                        value: uncompressed,
                        limit: MAX_UNCOMPRESSED_ENTRY_BYTES,
                        unit: BoundsUnit::Bytes,
                        path: Some(entry.filename().to_string()),
                    },
                });
            }
        }

        Ok(Self {
            file_size,
            footer,
            index,
            reader: Mutex::new(reader),
            key,
            read_budget: None,
        })
    }

    /// This reader with a read budget, for a caller that reads many of its
    /// entries, replacing any budget it had.
    ///
    /// [`ContainerReader::read_entry`] and
    /// [`ContainerReader::read_entry_to`] then charge an entry's
    /// [`EntryMetadata::payload_extent`] to a [`PayloadLedger`] for the
    /// archive on its first read, before reading anything of it, and
    /// refuse the read whose charge the ledger refuses. A second read of
    /// an entry is free, and a third is refused. A read is first checked
    /// against the index record, which refuses a missing key, an
    /// unsupported method, a record past the end of the file, an encrypted
    /// compressed entry whose compressed size passes the 8 GiB per-entry
    /// cap, a payload past the end of the file, a pre-v5 compressed entry, a
    /// block out of bounds, and a compressed entry with no blocks and a
    /// nonzero uncompressed size. A read those checks
    /// refuse is refused with that fault before it's charged or counted,
    /// as an unbudgeted reader refuses it.
    /// [`Self::verify`] and
    /// [`Self::verify_entry`] don't use the budget. A package read over
    /// this reader ([`crate::asset::Package::read_from_reader`]) ends when
    /// the budget refuses one of its reads, a companion's included.
    ///
    /// Giving the budget walks the index, checking once each v10+
    /// non-encoded record whose header several FDI paths share, and logs
    /// one warning, naming no path, when the in-file parts of the extents
    /// of the entries a read can admit sum past the archive's size, so
    /// reading each of them once would have at least one read refused.
    ///
    /// # Errors
    ///
    /// [`PaksmithError::InvalidIndex`] with
    /// [`IndexParseFault::AllocationFailed`] on
    /// [`AllocationContext::EntryReadCounts`] when the count of reads per
    /// entry can't be reserved.
    pub fn with_read_budget(mut self) -> crate::Result<Self> {
        let budget = ReadBudget::new(self.file_size, self.index.entries().len())?;
        self.read_budget = Some(Mutex::new(budget));
        self.warn_if_extents_pass_file_size();
        Ok(self)
    }

    /// Log the warning [`Self::with_read_budget`] describes.
    fn warn_if_extents_pass_file_size(&self) {
        let version = self.version();
        let mut extents: u128 = 0;
        let mut entries: u64 = 0;
        for entry in self.index.entries() {
            if !entry.record_verdict(|| self.check_read(entry).is_ok()) {
                continue;
            }
            let extent = entry.payload_extent(version);
            extents += u128::from(extent_in_file(&extent, self.file_size));
            entries += 1;
        }
        if extents_pass_file_size(extents, self.file_size) {
            warn!(
                extents,
                file_size = self.file_size,
                entries,
                "payload extents of the entries a read can admit sum past the archive's size"
            );
        }
    }

    /// Whether [`Self::with_read_budget`] gave this reader a budget.
    pub(in crate::container) fn has_read_budget(&self) -> bool {
        self.read_budget.is_some()
    }

    /// The pak format version of this archive.
    pub fn version(&self) -> PakVersion {
        self.footer.version()
    }

    /// Look up the parsed index entry for `path`, exposing the wire-level
    /// fields the lighter [`EntryMetadata`] still hides — compression
    /// block layout, block size, the raw header for derived-offset
    /// arithmetic. (Since #662 `EntryMetadata` carries the entry offset
    /// and method name itself, and offers the stored SHA-1 as a
    /// CLASSIFICATION via `ContainerReader::entry_integrity`. This
    /// function still hands out the raw `PakEntryHeader`, stored SHA-1
    /// included — prefer the classified form unless you specifically
    /// need the wire field.)
    ///
    /// Use this when a caller needs to compute a derived offset (e.g., to
    /// poke at a specific payload byte for a corruption test) and would
    /// otherwise have to hardcode arithmetic that drifts when the on-disk
    /// header layout changes. Returns `None` if no entry has that path.
    #[must_use]
    pub fn index_entry(&self, path: &str) -> Option<&PakIndexEntry> {
        self.index.find(path)
    }

    /// Whether the archive's index hash slot is non-zero — i.e., the
    /// writer recorded an integrity claim. When `true`, a zero entry
    /// hash slot classifies as
    /// [`EntryIntegrity::Stripped`](crate::container::EntryIntegrity)
    /// rather than "no claim recorded". That is the shape a stripped
    /// integrity tag would leave, but the state is an observation about
    /// two fields, not a finding of tampering — see the variant's own
    /// doc, and [`PakReader::verify_entry`] for how the verify path acts
    /// on it.
    fn archive_claims_integrity(&self) -> bool {
        !self.footer.index_hash().is_zero()
    }

    /// Acquire the shared reader handle, recovering from poison.
    ///
    /// **Safety contract.** A previous panic-while-locked left the
    /// reader cursor at an unknown position, so the recovered guard
    /// cannot be trusted to be at any particular offset. **Every caller
    /// MUST seek before its first read** (typically via `BufReader::seek`
    /// or by going through [`Self::open_entry_into`], which seeks
    /// unconditionally). Reading from the guard's initial position after
    /// a poisoned lock would silently return bytes from wherever the
    /// panicked thread left off. This invariant is upheld today by every
    /// lock site in this file; future additions must preserve it.
    fn locked(&self) -> std::sync::MutexGuard<'_, Box<dyn PakReadSeek>> {
        self.reader
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Verify the SHA1 hash recorded in the footer against the actual bytes
    /// of the index.
    ///
    /// Returns:
    /// - `Ok(VerifyOutcome::Verified)` when the stored hash matches.
    /// - `Ok(VerifyOutcome::SkippedNoHash)` when the footer's stored hash
    ///   is all zeros. paksmith reads that as "no integrity claim to
    ///   verify against," not "tampered" — an interpretation of an
    ///   ambiguous slot (the format assigns the value no distinguished
    ///   meaning), and the same reading that defines
    ///   `archive_claims_integrity`. `Stripped` is unreachable for THIS
    ///   slot by construction: it is the bit the classification is
    ///   derived from.
    /// - `Err(HashMismatch { target: Index, .. })` when a non-zero stored
    ///   hash disagrees with the recomputed digest — the only signal of
    ///   actual tampering or transit corruption.
    ///
    /// # Security note
    ///
    /// An attacker who can rewrite the archive can zero the index hash
    /// slot to force `Ok(SkippedNoHash)` — a downgrade attack. Callers in
    /// security-sensitive contexts should treat any `SkippedNoHash`
    /// outcome as suspicious unless they have out-of-band evidence the
    /// archive was never hashed (e.g., known-pre-hashing UE version).
    /// [`VerifyStats::is_fully_verified`] provides a one-call check for
    /// "every byte that could have been hashed was hashed."
    ///
    /// Opt-in: not called by [`PakReader::open`] because hashing the index
    /// is an extra full-index read that list-only callers don't need to
    /// pay for.
    ///
    /// # Encrypted paks
    ///
    /// For paks where the index is AES-encrypted (`footer.is_encrypted()`),
    /// UE computes `index_hash` over the **plaintext** before encryption, so
    /// verification must decrypt the index and then hash the decrypted bytes.
    /// Opening an encrypted pak without a key (`open` rather than
    /// `open_with_key`) fails at construction (`Decryption` error), so calling
    /// `verify_index()` on an encrypted pak always has a key available.
    pub fn verify_index(&self) -> crate::Result<VerifyOutcome> {
        let main = self.verify_main_index_region()?;
        // V10+ also has FDI/PHI regions at arbitrary file offsets that
        // the main-index byte range doesn't cover. Verify them here so
        // a caller using `verify_index()` directly (rather than the
        // higher-level `verify()`) gets full tamper coverage. Issue #86.
        let fdi = self.verify_fdi_region()?;
        let phi = self.verify_phi_region()?;
        Ok(combine_index_outcomes(main, fdi, phi))
    }

    /// Hash and verify the main-index byte range (the `index_offset` ..
    /// `index_offset + index_size` window referenced by the footer).
    /// Always present regardless of pak version.
    ///
    /// For encrypted paks, UE hashes the **plaintext** before encrypting, so
    /// verification must decrypt first and then hash the decrypted bytes.
    /// Encrypted paks opened without a key fail at construction (`Decryption`
    /// error), so `self.key` is always `Some` when `is_encrypted()` is true
    /// in practice. A defensive `Err(Decryption)` branch covers future constructors.
    fn verify_main_index_region(&self) -> crate::Result<VerifyOutcome> {
        if self.footer.index_hash().is_zero() {
            debug!("index has no recorded SHA1; skipping verification");
            return Ok(VerifyOutcome::SkippedNoHash);
        }
        // For encrypted paks, UE stores SHA1 of plaintext (hash-before-encrypt).
        // Decrypt into a temporary buffer, then hash the plaintext (up to
        // `index_size` bytes; the AES alignment padding is excluded).
        if self.footer.is_encrypted() {
            // `self.key.is_none()` is structurally unreachable today —
            // `from_reader_inner` rejects encrypted paks opened without a key
            // before constructing `PakReader`. The `Err(Decryption)` branch is a
            // defensive invariant for future constructors; it must NOT return
            // `Ok(SkippedNoHash)` since the hash slot is non-zero at this point
            // (the `index_hash().is_zero()` guard above already handled zero slots).
            let Some(ref key) = self.key else {
                return Err(PaksmithError::Decryption { path: None });
            };
            // `index_size` is bounded by the open-time MAX_INDEX_BYTES cap —
            // every `PakReader` with an encrypted footer was built through
            // `read_encrypted_index → decrypt_index_region`, which enforces the
            // cap before the 16-alignment multiply. The overflow-safety comment
            // in `decrypt_index_region` applies.
            let buf = {
                let mut guard = self.locked();
                decrypt_index_region(&mut *guard, &self.footer, self.file_size, key)?
            };
            let index_size = self.footer.index_size();
            let index_size_usize =
                usize::try_from(index_size).map_err(|_| PaksmithError::InvalidIndex {
                    fault: IndexParseFault::U64ExceedsPlatformUsize {
                        field: WireField::IndexSize,
                        value: index_size,
                        path: None,
                    },
                })?;
            let actual = sha1_of_bytes(&buf[..index_size_usize]);
            if actual != self.footer.index_hash() {
                let expected = self.footer.index_hash().to_string();
                let actual_hex = actual.to_string();
                error!(
                    expected = expected.as_str(),
                    actual = actual_hex.as_str(),
                    "encrypted index hash mismatch — archive may be tampered"
                );
                return Err(PaksmithError::HashMismatch {
                    target: HashTarget::Index,
                    expected,
                    actual: actual_hex,
                });
            }
            return Ok(VerifyOutcome::Verified);
        }
        let mut guard = self.locked();
        let mut file = BufReader::new(&mut *guard);
        let _ = file.seek(SeekFrom::Start(self.footer.index_offset()))?;
        let mut buf = [0u8; HASH_BUFFER_BYTES];
        let actual = sha1_of_reader(&mut file, self.footer.index_size(), &mut buf)?;
        if actual != self.footer.index_hash() {
            let expected = self.footer.index_hash().to_string();
            let actual_hex = actual.to_string();
            error!(
                expected = expected.as_str(),
                actual = actual_hex.as_str(),
                "index hash mismatch — archive may be tampered or corrupted"
            );
            return Err(PaksmithError::HashMismatch {
                target: HashTarget::Index,
                expected,
                actual: actual_hex,
            });
        }
        Ok(VerifyOutcome::Verified)
    }

    /// Hash and verify the v10+ full-directory-index region.
    /// `Ok(None)` for pre-v10 (flat) archives where no FDI exists.
    /// `Ok(Some(SkippedNoHash))` when the FDI hash slot is zero AND the
    /// archive records no integrity claim of its own; a zeroed slot
    /// under a claiming archive is `Err(IntegrityStripped)` instead.
    /// See [`Self::verify_region`], which applies the shared policy.
    fn verify_fdi_region(&self) -> crate::Result<Option<VerifyOutcome>> {
        let Some(regions) = self.index.encoded_regions() else {
            return Ok(None);
        };
        Ok(Some(
            self.verify_region(regions.fdi(), IndexRegionKind::Fdi)?,
        ))
    }

    /// Hash and verify the v10+ path-hash-index region.
    /// `Ok(None)` for pre-v10 archives or v10+ archives that recorded
    /// `has_path_hash_index = false` (the PHI is optional even in v10+).
    fn verify_phi_region(&self) -> crate::Result<Option<VerifyOutcome>> {
        let Some(regions) = self.index.encoded_regions() else {
            return Ok(None);
        };
        let Some(phi) = regions.phi() else {
            return Ok(None);
        };
        Ok(Some(self.verify_region(phi, IndexRegionKind::Phi)?))
    }

    /// Shared region-hashing helper used by `verify_fdi_region` and
    /// `verify_phi_region`. Both regions have identical wire shape:
    /// an `(offset, size, SHA1)` triple in the main-index header
    /// pointing into the parent file.
    ///
    /// When the stored hash slot is zero, applies the same
    /// strip-detection policy as `verify_entry` — literally the same
    /// code, `container::classify_sha1_claim`, so the two paths cannot
    /// drift: if the archive claims integrity (footer index_hash
    /// non-zero), surface as
    /// [`PaksmithError::IntegrityStripped`] — an attacker who can
    /// recompute the footer hash can zero a region hash slot to
    /// downgrade the region to `SkippedNoHash`, evading callers that
    /// match on `verify_index() == Verified` rather than going
    /// through `is_fully_verified()`. The PHI case is the more
    /// dangerous of the two because paksmith never inspects PHI
    /// bytes during parse, so the slot is the ONLY tamper signal.
    fn verify_region(
        &self,
        region: RegionDescriptor,
        region_kind: IndexRegionKind,
    ) -> crate::Result<VerifyOutcome> {
        let target = HashTarget::from(region_kind);
        // Issue #127: pre-validate the region's wire-declared
        // `(offset, size)` against `file_size` BEFORE the zero-hash
        // short-circuit. Order matters: a zero-hash PHI with
        // `phi_offset = u64::MAX` would otherwise return
        // `SkippedNoHash` and leave the malformed header
        // unflagged — moving the bounds check first surfaces the
        // typed fault even when the archive declined to record an
        // integrity hash. For FDI this also runs at open time
        // (parse-time check in `read_v10_plus_from`); for PHI this
        // is the primary defense since the parser doesn't seek to
        // PHI at open. Shared comparator via `check_region_bounds`.
        check_region_bounds(region_kind, region.offset(), region.size(), self.file_size)
            .map_err(|fault| PaksmithError::InvalidIndex { fault })?;
        // Same shared classifier `verify_entry` uses (#662), so a region
        // slot and an entry slot in the same archive can never be judged
        // by two different rules. The slot is always PRESENT on the wire
        // here — the `(offset, size, SHA1)` triple is fixed-width, so
        // there is no v10+-style omission — hence `Some`; `NotInIndex` is
        // unreachable and folds into the same skip as `NoClaim` rather
        // than inventing a fourth region outcome.
        let expected_hash = match crate::container::classify_sha1_claim(
            Some(region.hash()),
            self.archive_claims_integrity(),
        ) {
            crate::container::EntryIntegrity::Stripped => {
                error!(
                    region = target.to_string(),
                    expected = "non-zero (archive-wide integrity claimed)",
                    actual = "0000000000000000000000000000000000000000",
                    "region has zero SHA1 but archive index does — \
                     possible integrity-strip attack"
                );
                return Err(PaksmithError::IntegrityStripped { target });
            }
            crate::container::EntryIntegrity::NoClaim
            | crate::container::EntryIntegrity::NotInIndex => {
                debug!(
                    region = target.to_string(),
                    "region has no recorded SHA1; skipping verification"
                );
                return Ok(VerifyOutcome::SkippedNoHash);
            }
            crate::container::EntryIntegrity::Claim(d) => d,
        };
        // Encrypted v10+ indexes (#635): each region (FDI/PHI) is
        // AES-encrypted in place, and UE records the SHA-1 over the
        // PLAINTEXT — so decrypt before hashing, exactly as
        // `verify_main_index_region` does. Hashing the on-disk ciphertext
        // would false-`HashMismatch` a pristine encrypted archive.
        let actual = if self.footer.is_encrypted() {
            // Structurally `Some` — an encrypted pak can't be opened
            // without a key (see `verify_main_index_region`); the branch
            // stays defensive rather than returning a wrong outcome.
            let Some(ref key) = self.key else {
                return Err(PaksmithError::Decryption { path: None });
            };
            let plain = self.decrypt_region_plaintext(region, region_kind, key)?;
            sha1_of_bytes(&plain)
        } else {
            let mut guard = self.locked();
            let mut file = BufReader::new(&mut *guard);
            let _ = file.seek(SeekFrom::Start(region.offset()))?;
            let mut buf = [0u8; HASH_BUFFER_BYTES];
            sha1_of_reader(&mut file, region.size(), &mut buf)?
        };
        if actual != expected_hash {
            let expected = expected_hash.to_string();
            let actual_hex = actual.to_string();
            error!(
                region = target.to_string(),
                expected = expected.as_str(),
                actual = actual_hex.as_str(),
                "region hash mismatch — archive may be tampered or corrupted"
            );
            return Err(PaksmithError::HashMismatch {
                target,
                expected,
                actual: actual_hex,
            });
        }
        Ok(VerifyOutcome::Verified)
    }

    /// Read and AES-256-ECB-decrypt an encrypted v10+ index region
    /// (FDI/PHI) into a `Zeroizing` plaintext buffer of `region.size()`
    /// bytes, for verify-time plaintext hashing (#635).
    ///
    /// `region.size()` is already bounded: `verify_region` ran
    /// `check_region_bounds` (`offset + size <= file_size`) before calling
    /// this, and the region was parsed under the `MAX_FDI_BYTES` cap at
    /// open. The 16-aligned on-disk extent is computed overflow-safely by
    /// [`checked_aligned_payload_len`] (`checked_mul`), which also bounds it
    /// against `file_size`. Mirrors `decrypt_index_region`'s hygiene.
    fn decrypt_region_plaintext(
        &self,
        region: RegionDescriptor,
        region_kind: IndexRegionKind,
        key: &AesKey,
    ) -> crate::Result<Zeroizing<Vec<u8>>> {
        // `verify_region` only ever passes `Fdi`/`Phi` here — the main
        // index is verified via `verify_main_index_region` +
        // `decrypt_index_region`, so `Main` never reaches this function; it
        // shares the `Fdi` arm as a harmless exhaustiveness default (the
        // grouped value is never rendered). Map the region to its byte-size
        // wire field for typed faults; the human-readable `path` label comes
        // from the shared `IndexRegionKind::human_label` (one home, #635).
        let field = match region_kind {
            IndexRegionKind::Phi => WireField::PhiSize,
            IndexRegionKind::Fdi | IndexRegionKind::Main => WireField::FdiSize,
        };
        let size = region.size();
        // Bounds-check the 16-aligned on-disk extent against EOF and get
        // the aligned length through the shared align-then-check helper
        // (one home with the open-path region reads, #635) — so verify
        // reads exactly the same extent open does.
        let aligned = checked_aligned_payload_len(
            region.offset(),
            size,
            self.file_size,
            region_kind.human_label(),
        )?;
        let aligned_usize = usize::try_from(aligned).map_err(|_| PaksmithError::InvalidIndex {
            fault: IndexParseFault::U64ExceedsPlatformUsize {
                field,
                value: aligned,
                path: None,
            },
        })?;
        // `size <= aligned <= usize::MAX` is proven above (the `aligned`
        // conversion succeeded), so this cannot fail — but keep it fallible
        // to match `read_region_maybe_decrypt` and the no-panics-in-core
        // policy rather than `.expect()`.
        let size_usize = usize::try_from(size).map_err(|_| PaksmithError::InvalidIndex {
            fault: IndexParseFault::U64ExceedsPlatformUsize {
                field,
                value: size,
                path: None,
            },
        })?;
        let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        buf.try_reserve_exact(aligned_usize)
            .map_err(|source| PaksmithError::InvalidIndex {
                fault: IndexParseFault::AllocationFailed {
                    context: AllocationContext::EncryptedIndexBytes,
                    requested: aligned_usize,
                    source,
                    path: None,
                },
            })?;
        buf.resize(aligned_usize, 0);
        {
            let mut guard = self.locked();
            let _ = guard.seek(SeekFrom::Start(region.offset()))?;
            guard.read_exact(&mut buf)?;
        }
        crypto::aes256_ecb_decrypt(key, &mut buf)?;
        buf.truncate(size_usize);
        Ok(buf)
    }

    /// Verify the SHA1 hash of a single entry's on-disk stored bytes. For
    /// uncompressed entries this is the payload itself; for compressed
    /// entries it is the concatenation of the per-block compressed bytes
    /// (UE hashes the on-disk representation, not the decompressed content).
    ///
    /// **Scope:** the entry's stored SHA1 covers payload bytes only, NOT
    /// the in-data FPakEntry record header. Tampering inside the in-data
    /// header is caught earlier, by `PakEntryHeader::matches_payload` or,
    /// for a copy claiming more than its index record, within that record's
    /// size, and surfaces as `InvalidIndex`, not `HashMismatch`.
    ///
    /// # Archive-wide integrity policy
    ///
    /// UE's stock writer is all-or-nothing for entries that CARRY a
    /// SHA1 field on the wire: it either records integrity hashes for
    /// the entire archive or for none of it. The reader treats "mixed
    /// state" (index hash non-zero, one entry hash zero) as the
    /// attacker signature of a stripped integrity tag, surfacing as
    /// [`PaksmithError::IntegrityStripped`]. When the index hash is
    /// also zero (the archive claims no integrity), a zero entry hash
    /// is accepted as `Ok(SkippedNoHash)`. This closes the bypass path
    /// where an attacker would zero a single entry's hash slot to
    /// force a silent skip.
    ///
    /// **V10+ encoded entries are exempt** from the strip-detection
    /// gate because their wire format omits the SHA1 field entirely
    /// (only the in-data record carries it). Such entries are the
    /// [`crate::container::pak::index::PakEntryHeader::Encoded`]
    /// variant — `sha1()` returns `None` rather than a placeholder
    /// zero — and always surface as `Ok(SkippedNoHash)` regardless of
    /// the archive's index hash. There's no "stripped" state to
    /// detect when no slot exists in the first place.
    ///
    /// **Compatibility caveat:** third-party packers that don't follow
    /// UE's stock all-or-nothing pattern (custom packers, partial
    /// regeneration, mod tools) may legitimately produce mixed-state
    /// archives. Such files will surface as `IntegrityStripped` here even
    /// though they aren't tampered. If you need to accept third-party
    /// packers, treat `IntegrityStripped` as a distinguishable warning
    /// rather than a hard rejection at the call site.
    ///
    /// AES-encrypted entries verify KEYLESSLY and METHOD-AGNOSTICALLY
    /// (#634): UE stores the entry SHA1 over the on-disk CIPHERTEXT, and
    /// verification never decompresses, so an encrypted entry is hashed
    /// over its contiguous ciphertext regardless of compression method —
    /// an encrypted Oodle/Zstd entry verifies exactly like an encrypted
    /// Zlib one. (Encrypted INDEX regions differ — their SHA1 covers the
    /// PLAINTEXT, so `verify_index` decrypts before hashing; #635.
    /// Whole-archive-encrypted paks are rejected at open.)
    ///
    /// Returns:
    /// - `Ok(VerifyOutcome::Verified)` on a hash match.
    /// - `Ok(VerifyOutcome::SkippedNoHash)` when the entry's stored SHA1
    ///   is all zeros AND the archive itself records no integrity claim
    ///   (zero footer `index_hash`), or the entry is a v10+ encoded
    ///   record (which omits SHA1 from the wire). A zeroed slot in an
    ///   archive that DOES claim integrity is `Err(IntegrityStripped)`,
    ///   not this — see the archive-wide integrity policy above.
    /// - `Err(EntryNotFound)` for unknown paths.
    /// - `Err(Decompression)` for a PLAINTEXT entry in a compression
    ///   method paksmith doesn't recognise (Unknown, UnknownByName). From
    ///   v5, a plaintext entry in any recognised method verifies normally,
    ///   an Oodle one included though a read refuses it: the
    ///   entry SHA1 covers the on-disk compressed bytes, so no
    ///   decompression happens on the verify path. This method gate applies
    ///   ONLY to plaintext entries — encrypted entries hash opaque
    ///   ciphertext (see above), so the method never matters for them.
    /// - `Err(UnsupportedVersion)` for a plaintext compressed entry in a
    ///   recognised method in a v3-v4 archive, whose block offsets are
    ///   file-relative (#637), as a read refuses a zlib or gzip one.
    /// - `Err(InvalidIndex)` for offset/bounds problems uncovered while
    ///   reading.
    /// - `Err(HashMismatch { target: Entry { path }, .. })` when the
    ///   stored hash disagrees with the recomputed digest.
    pub fn verify_entry(&self, path: &str) -> crate::Result<VerifyOutcome> {
        let entry = self
            .index
            .find(path)
            .ok_or_else(|| PaksmithError::EntryNotFound {
                path: path.to_string(),
            })?;
        self.verify_index_entry(entry, self.classify_entry(entry), None)
    }

    /// What `entry`'s index record claims, by the shared classifier (#662),
    /// so the Info pane's label and a verify's verdict can't disagree.
    fn classify_entry(&self, entry: &PakIndexEntry) -> EntryIntegrity {
        crate::container::classify_sha1_claim(
            entry.header().sha1(),
            self.archive_claims_integrity(),
        )
    }

    /// [`Self::verify_entry`] for a resolved `entry`, whose state
    /// [`Self::classify_entry`] gave as `integrity`. When there is a
    /// `ledger`, an entry with a SHA-1 to check has its payload extent
    /// charged to it before anything of the entry is read.
    #[allow(clippy::too_many_lines)] // bounded by the per-block error branches
    fn verify_index_entry(
        &self,
        entry: &PakIndexEntry,
        integrity: EntryIntegrity,
        ledger: Option<&mut PayloadLedger>,
    ) -> crate::Result<VerifyOutcome> {
        let path = entry.filename();

        // Task-4 RESOLVED (#634): UE stores the entry SHA1 over the on-disk
        // CIPHERTEXT truncated to `compressed_size` — verified empirically
        // against the UnrealPak-produced vendored fixtures for BOTH entry
        // classes (uncompressed `test.txt`: the 446-byte `compressed_size`
        // range matches the stored hash, the 448-byte aligned region does
        // not; every compressed entry matches its ciphertext range too).
        // Encrypted entries therefore verify KEYLESSLY through the same
        // hash arms as plaintext entries: the bytes on disk are exactly
        // what the hash covers. No `is_encrypted` branch is needed here.

        // An absent field means the INDEX record omits it (v10+
        // bit-packed); the entry's in-data record still stores a hash, but
        // verification reads the index header.
        let expected_sha1 = match integrity {
            EntryIntegrity::NotInIndex => {
                debug!(
                    path = &*clamp_path(path),
                    "entry has no recorded SHA1 in the index (encoded entry); \
                     skipping verification"
                );
                return Ok(VerifyOutcome::SkippedNoHash);
            }
            EntryIntegrity::NoClaim => {
                debug!(
                    path = &*clamp_path(path),
                    "entry has no recorded SHA1; skipping verification"
                );
                return Ok(VerifyOutcome::SkippedNoHash);
            }
            EntryIntegrity::Stripped => {
                error!(
                    path = &*clamp_path(path),
                    expected = "non-zero (archive-wide integrity claimed)",
                    actual = "0000000000000000000000000000000000000000",
                    "entry has zero SHA1 but archive index does — \
                     possible integrity-strip attack"
                );
                return Err(PaksmithError::IntegrityStripped {
                    target: HashTarget::Entry {
                        path: path.to_string(),
                    },
                });
            }
            EntryIntegrity::Claim(d) => d,
        };

        if let Some(ledger) = ledger {
            ledger.charge(path, entry.payload_extent(self.version()))?;
        }
        let mut guard = self.locked();
        let mut file = BufReader::new(&mut *guard);
        let in_data = self.open_entry_into(&mut file, entry)?;

        // Single buffer reused across all per-block reads so multi-block
        // entries don't pay N heap allocations.
        let mut buf = [0u8; HASH_BUFFER_BYTES];

        let actual = if entry.header().is_encrypted() {
            // Encrypted entries verify KEYLESSLY and METHOD-AGNOSTICALLY
            // (#634): UE stores the entry SHA1 over the on-disk CIPHERTEXT
            // `[payload_start, payload_start + compressed_size)` — including
            // any intra-block AES padding (v8b `test.png` hashes 7760, not
            // the 7746 unaligned block sum). `verify` never decompresses, so
            // the compression method is IRRELEVANT here: an encrypted
            // Oodle/Zstd entry hashes its ciphertext exactly like an encrypted
            // Zlib one. Handling every encrypted entry with one contiguous
            // hash — ahead of the plaintext method match — keeps `verify()`
            // gracefully degrading over modern encrypted archives instead of
            // fail-fasting on the first unsupported-method entry.
            let payload_start =
                checked_payload_start(entry.header().offset(), in_data.wire_size(), path)?;
            let compressed = entry.header().compressed_size();
            // Bounds-check the hashed range AND the method-dependent
            // 16-ALIGNED extent the read path must consume, so `Verified`
            // implies the read path's payload bounds hold — a crafted pak
            // missing only its trailing AES padding (or splitting the
            // inline compressed/uncompressed fields for a `None`-method
            // entry) must fail verify, not report Verified and then fail
            // to read (#689 review). The hash below still covers only
            // `compressed` bytes, per the wire SHA-1 convention.
            checked_encrypted_verify_extents(
                payload_start,
                compressed,
                entry.header().uncompressed_size(),
                matches!(entry.header().compression_method(), CompressionMethod::None),
                self.file_size,
                path,
            )?;
            let _ = file.seek(SeekFrom::Start(payload_start))?;
            sha1_of_reader(&mut file, compressed, &mut buf)?
        } else {
            let method = entry.header().compression_method();
            match pak_decode_route(method) {
                PakDecodeRoute::Stored => {
                    // Plaintext uncompressed entry. Bounds-check the payload
                    // end so a truncated archive surfaces as the structured
                    // `OffsetPastFileSize` rather than a bare
                    // `Io::UnexpectedEof` partway through hashing (issue #48).
                    let _ = checked_payload_end(
                        file.stream_position()?,
                        entry.header().uncompressed_size(),
                        self.file_size,
                        path,
                    )?;
                    sha1_of_reader(&mut file, entry.header().uncompressed_size(), &mut buf)?
                }
                PakDecodeRoute::Compressed(_) | PakDecodeRoute::Undecodable => {
                    require_relative_chunk_offsets(self.version())?;
                    // Plaintext compressed entry: hash the on-disk compressed
                    // bytes block-by-block (encrypted entries are hashed
                    // contiguously above). Nothing is decoded, so a method
                    // with no decoder is hashed as a decodable one is.
                    // Blocks are contiguous so this equals the
                    // `compressed_size` range, but the walk routes
                    // every block through `validate_block_bounds`
                    // (start-overlap, end-past-file, out-of-order) — shared
                    // with the stream_*_to readers so verify and read can't
                    // diverge on the same archive.
                    let payload_start =
                        checked_payload_start(entry.header().offset(), in_data.wire_size(), path)?;
                    let mut hasher = Sha1::new();
                    let mut prev_abs_end: Option<u64> = None;
                    for (i, block) in entry.header().compression_blocks().iter().enumerate() {
                        let (abs_start, _abs_end) = validate_block_bounds(
                            block,
                            i,
                            entry.header().offset(),
                            payload_start,
                            self.file_size,
                            &mut prev_abs_end,
                            path,
                        )?;
                        let _ = file.seek(SeekFrom::Start(abs_start))?;
                        feed_hasher(&mut hasher, &mut file, block.len(), &mut buf)?;
                    }
                    Sha1Digest::from(<[u8; 20]>::from(hasher.finalize()))
                }
                // Plaintext entry in a method we don't recognise. Unlike the
                // encrypted branch above (which hashes opaque ciphertext),
                // we refuse to hash raw bytes of a method we can't name
                // rather than risk a misleading result.
                PakDecodeRoute::Unknown => {
                    return Err(PaksmithError::Decompression {
                        path: path.to_string(),
                        offset: entry.header().offset(),
                        fault: DecompressionFault::UnsupportedMethod {
                            method: method.clone(),
                        },
                    });
                }
            }
        };

        if actual != expected_sha1 {
            let expected = expected_sha1.to_string();
            let actual_hex = actual.to_string();
            error!(
                path = &*clamp_path(path),
                expected = expected.as_str(),
                actual = actual_hex.as_str(),
                "entry hash mismatch — payload may be tampered or corrupted"
            );
            return Err(PaksmithError::HashMismatch {
                target: HashTarget::Entry {
                    path: path.to_string(),
                },
                expected,
                actual: actual_hex,
            });
        }

        Ok(VerifyOutcome::Verified)
    }

    /// Verify the index hash AND every entry's hash, returning structured
    /// counts of what was actually checked vs skipped. Stops on the first
    /// `HashMismatch` and returns the error.
    ///
    /// **Skips are reported, not silenced.** Entries with no claim to
    /// check (a zeroed slot in an archive that records no claim of its
    /// own, or a v10+ encoded record with no SHA1 on the wire) are
    /// counted in the returned
    /// [`VerifyStats`]. (Encrypted entries are NOT skipped as of #634 —
    /// they verify keylessly against the on-disk ciphertext hash.) Callers
    /// can inspect the report to decide whether `Ok` means "all bytes
    /// intact" or "some bytes weren't verifiable" — avoiding the silent
    /// partial-success failure mode that returning bare
    /// `Result<()>` would create.
    ///
    /// Each entry's [`EntryIntegrity`], from the classification that
    /// decides whether to hash it, is counted in [`VerifyStats::integrity`],
    /// and the warning that some bytes went unhashed carries its
    /// `not_in_index`, `no_claim` and `mixes_hash_presence`. Neither fails
    /// the verify.
    ///
    /// Before hashing each entry this charges its
    /// [`EntryMetadata::payload_extent`] to a [`PayloadLedger`] for the
    /// archive, failing with `BoundsExceeded` on
    /// [`WireField::PayloadExtentTotal`] at the entry that crosses it (or
    /// with `U64ArithmeticOverflow` should the total pass `u64::MAX`);
    /// skipped entries and [`Self::verify_entry`] charge nothing.
    pub fn verify(&self) -> crate::Result<VerifyStats> {
        let mut stats = VerifyStats::default();
        // Drive each region with its own helper rather than calling
        // `verify_index` once and mapping a single outcome — the per-
        // region calls let us populate `VerifyStats.fdi`/`phi` with
        // fine-grained state instead of bucketing the worst-case
        // outcome across all three regions.
        match self.verify_main_index_region()? {
            VerifyOutcome::Verified => stats.index_verified = true,
            VerifyOutcome::SkippedNoHash => stats.index_skipped_no_hash = true,
            // `verify_main_index_region` returns Verified, SkippedNoHash,
            // or Err — never SkippedEncrypted (the encrypted branch returns
            // either Verified or HashMismatch). Surface as a typed error per
            // the no-panics-in-core rule rather than `unreachable!`.
            VerifyOutcome::SkippedEncrypted => {
                return Err(PaksmithError::InvalidIndex {
                    fault: IndexParseFault::UnexpectedSkippedEncrypted {
                        region: IndexRegionKind::Main,
                    },
                });
            }
        }
        stats.fdi = match self.verify_fdi_region()? {
            None => RegionVerifyState::NotPresent,
            Some(VerifyOutcome::Verified) => RegionVerifyState::Verified,
            Some(VerifyOutcome::SkippedNoHash) => RegionVerifyState::SkippedNoHash,
            Some(VerifyOutcome::SkippedEncrypted) => {
                return Err(PaksmithError::InvalidIndex {
                    fault: IndexParseFault::UnexpectedSkippedEncrypted {
                        region: IndexRegionKind::Fdi,
                    },
                });
            }
        };
        stats.phi = match self.verify_phi_region()? {
            None => RegionVerifyState::NotPresent,
            Some(VerifyOutcome::Verified) => RegionVerifyState::Verified,
            Some(VerifyOutcome::SkippedNoHash) => RegionVerifyState::SkippedNoHash,
            Some(VerifyOutcome::SkippedEncrypted) => {
                return Err(PaksmithError::InvalidIndex {
                    fault: IndexParseFault::UnexpectedSkippedEncrypted {
                        region: IndexRegionKind::Phi,
                    },
                });
            }
        };
        let mut ledger = PayloadLedger::new(self.file_size);
        for entry in self.index.entries() {
            let integrity = self.classify_entry(entry);
            stats.integrity.record(integrity);
            match self.verify_index_entry(entry, integrity, Some(&mut ledger))? {
                VerifyOutcome::Verified => stats.entries_verified += 1,
                VerifyOutcome::SkippedNoHash => stats.entries_skipped_no_hash += 1,
                VerifyOutcome::SkippedEncrypted => stats.entries_skipped_encrypted += 1,
            }
        }
        let fdi_skipped = matches!(stats.fdi, RegionVerifyState::SkippedNoHash);
        let phi_skipped = matches!(stats.phi, RegionVerifyState::SkippedNoHash);
        if stats.index_skipped_no_hash
            || fdi_skipped
            || phi_skipped
            || stats.entries_skipped_encrypted > 0
            || stats.entries_skipped_no_hash > 0
        {
            warn!(
                index_skipped = stats.index_skipped_no_hash,
                fdi_skipped,
                phi_skipped,
                encrypted = stats.entries_skipped_encrypted,
                no_hash = stats.entries_skipped_no_hash,
                not_in_index = stats.integrity.not_in_index(),
                no_claim = stats.integrity.no_claim(),
                mixes_hash_presence = stats.integrity.mixes_hash_presence(),
                verified = stats.entries_verified,
                "verify(): some bytes were not hashed; inspect VerifyStats"
            );
        }
        Ok(stats)
    }

    /// Position `reader` at `entry.header().offset()`, parse the in-data FPakEntry
    /// header, and validate it against the index entry. Returns the parsed
    /// in-data header; the caller continues reading the payload from
    /// `reader` (now positioned just past the header).
    ///
    /// Takes a reader by reference rather than opening one internally so
    /// callers can share the `PakReader`'s single `Mutex<File>` handle.
    /// Bounds-checks the entry offset against [`Self::file_size`] before
    /// seeking, so a malformed pak can't read past EOF undetected.
    fn open_entry_into<R: Read + Seek>(
        &self,
        reader: &mut R,
        entry: &PakIndexEntry,
    ) -> crate::Result<PakEntryHeader> {
        let path = entry.filename();

        check_entry_offset(entry, self.file_size)?;
        let _ = reader.seek(SeekFrom::Start(entry.header().offset()))?;
        // A copy that matches the index record has its wire size, so one
        // that claims more (say a block table the index lacks) is refused
        // within that size rather than parsed past the entry's payload
        // extent.
        let wire_size = entry.header().wire_size();
        let mut bounded = reader.by_ref().take(wire_size);
        let parsed = PakEntryHeader::read_from(
            &mut bounded,
            self.footer.version(),
            self.footer.compression_methods(),
        );
        if let Err(PaksmithError::Io(err)) = &parsed
            && err.kind() == std::io::ErrorKind::UnexpectedEof
            && bounded.limit() == 0
        {
            return Err(PaksmithError::InvalidIndex {
                fault: IndexParseFault::FieldMismatch {
                    path: path.to_string(),
                    field: WireField::RecordSize,
                    index_value: wire_size.to_string(),
                    payload_value: format!("over {wire_size}"),
                },
            });
        }
        let in_data = parsed?;

        entry.header().matches_payload(&in_data, path)?;
        Ok(in_data)
    }

    /// The entry at `path`, for `read_entry` and `read_entry_to` to read,
    /// with where its payload starts, once [`Self::check_read`] passes it
    /// and the budget, if there is one, admits its read.
    fn resolve_for_read(&self, path: &str) -> crate::Result<(&PakIndexEntry, u64)> {
        let (slot, entry) =
            self.index
                .find_slot(path)
                .ok_or_else(|| PaksmithError::EntryNotFound {
                    path: path.to_string(),
                })?;
        let payload_start = self
            .check_read(entry)
            .inspect_err(|err| warn_read_refusal(err, path))?;
        if let Some(budget) = &self.read_budget {
            budget
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .admit(slot, entry.filename(), entry.payload_extent(self.version()))?;
        }
        Ok((entry, payload_start))
    }

    /// Make these checks of a read of `entry` from its index record, in
    /// the read's order, before it reads anything of the entry, and return
    /// where its payload starts: a missing key, an unsupported method, the
    /// record's offset, the 8 GiB cap on an encrypted compressed entry's
    /// compressed size, the payload's bounds, a pre-v5 compressed entry, each
    /// block's bounds, and a compressed entry with no blocks and a nonzero
    /// uncompressed size. A read runs
    /// it before the budget charges or counts the read, so an entry it
    /// refuses is neither, and fails with the same fault through a
    /// budgeted reader or an unbudgeted one. It logs nothing;
    /// `resolve_for_read` logs the warnings a read logged for its faults.
    ///
    /// The payload start comes from the index record's size: the read
    /// goes on only once its in-data copy matches that record, and
    /// [`PakEntryHeader::matches_payload`] compares the method and block
    /// table, the parts of the size a record of one version can vary.
    fn check_read(&self, entry: &PakIndexEntry) -> crate::Result<u64> {
        let path = entry.filename();
        let header = entry.header();
        // The in-data record is plaintext (UE encrypts only the payload),
        // so a read needs the key only for the payload.
        if header.is_encrypted() && self.key.is_none() {
            return Err(PaksmithError::Decryption {
                path: Some(path.to_string()),
            });
        }
        let method = header.compression_method();
        let compressed = match pak_decode_route(method) {
            PakDecodeRoute::Stored => false,
            PakDecodeRoute::Compressed(_) => true,
            PakDecodeRoute::Undecodable | PakDecodeRoute::Unknown => {
                return Err(PaksmithError::Decompression {
                    path: path.to_string(),
                    offset: header.offset(),
                    fault: DecompressionFault::UnsupportedMethod {
                        method: method.clone(),
                    },
                });
            }
        };
        check_entry_offset(entry, self.file_size)?;
        let payload_start = checked_payload_start(header.offset(), header.wire_size(), path)?;
        if compressed {
            check_compressed_payload(header, payload_start, self.file_size, self.version(), path)?;
        } else if header.is_encrypted() {
            let size = header.uncompressed_size();
            let _ = checked_aligned_payload_len(payload_start, size, self.file_size, path)?;
        } else {
            let size = header.uncompressed_size();
            let _ = checked_payload_end(payload_start, size, self.file_size, path)?;
        }
        Ok(payload_start)
    }

    /// Inner streaming primitive shared by `read_entry_to` (trait method,
    /// looks up the entry by path) and `read_entry` (override, looks up
    /// the entry by path AND wraps with try_reserve_exact). Takes a
    /// pre-resolved `&PakIndexEntry`, and its `payload_start` from
    /// [`Self::check_read`], which has made the checks it lists. It and
    /// the streamers it calls keep their own checks as safety nets behind
    /// those.
    fn stream_entry_to(
        &self,
        entry: &PakIndexEntry,
        payload_start: u64,
        writer: &mut dyn Write,
    ) -> crate::Result<u64> {
        // No `uncompressed_size > MAX_UNCOMPRESSED_ENTRY_BYTES` re-check
        // here: issue #58's open-time iteration in `PakReader::open`
        // already enforces the cap for every index entry, and the index
        // is immutable post-open. The deleted re-check was dead code
        // post-#58. Open-time enforcement is pinned by the
        // `open_rejects_oversized_uncompressed_size` integration test.
        // Issue #92.
        let path = entry.filename();
        let mut guard = self.locked();
        let mut file = BufReader::new(&mut *guard);
        // Leaves `file` just past the in-data record, at `payload_start`.
        let _ = self.open_entry_into(&mut file, entry)?;

        let method = entry.header().compression_method();
        match pak_decode_route(method) {
            PakDecodeRoute::Stored => {
                // Decrypt key (None for unencrypted entries; Some for encrypted).
                // `check_read` refused an encrypted entry without a key.
                let key = if entry.header().is_encrypted() {
                    let Some(key) = self.key.as_ref() else {
                        return Err(PaksmithError::Decryption {
                            path: Some(path.to_string()),
                        });
                    };
                    Some(key)
                } else {
                    None
                };
                stream_uncompressed_to(&mut file, entry, self.file_size, key, writer)
            }
            PakDecodeRoute::Compressed(codec) => {
                // Encrypted + compressed (#634): UE encrypts the 16-aligned
                // compressed payload as one contiguous AES-256-ECB region, so
                // it must be decrypted BEFORE per-block inflation. Decrypt
                // into memory and run the unchanged codec streamers over a
                // rebased view of the plaintext-compressed bytes;
                // `check_read` refused an encrypted entry without a key, so
                // a read doesn't reach a missing key here.
                if entry.header().is_encrypted() {
                    let Some(key) = self.key.as_ref() else {
                        return Err(PaksmithError::Decryption {
                            path: Some(path.to_string()),
                        });
                    };
                    let decrypted = read_decrypted_compressed_payload(
                        &mut file,
                        entry,
                        self.file_size,
                        payload_start,
                        key,
                    )?;
                    let mut rebased = RebasedReader::new(&decrypted, payload_start);
                    // The block streamers validate `abs_end` against the
                    // ceiling passed here. The backing store is the
                    // decrypted buffer (`decrypted.len()` bytes at
                    // `payload_start`), NOT the whole file — so pass the
                    // buffer's extent as the ceiling. A malformed v3-v9
                    // inline block pointing past the payload (no
                    // block-sum cross-check exists for that index form)
                    // then surfaces as a typed `BlockBoundsViolation`
                    // (`EndPastFileSize`) from `validate_block_bounds`
                    // rather than a bare `Io(UnexpectedEof)` from the
                    // rebased cursor. `payload_start + decrypted.len()` was
                    // already EOF-checked inside
                    // `read_decrypted_compressed_payload`, so it cannot
                    // actually overflow — but use `checked_add` for a typed
                    // fault anyway, matching this file's defense-in-depth
                    // arithmetic convention. `check_read` applies the same
                    // ceiling first, so this is a safety net a read doesn't
                    // reach. The in-source test
                    // `read_encrypted_compressed_block_end_between_buffer_and_file_uses_buffer_ceiling`
                    // pins both: a forged single-block `end` between the
                    // two values must reject as `EndPastFileSize`, through
                    // a read and through a direct call of this function,
                    // which the wider `self.file_size` ceiling would let
                    // through.
                    let buffer_end = payload_start
                        .checked_add(decrypted.len() as u64)
                        .ok_or_else(|| PaksmithError::InvalidIndex {
                            fault: IndexParseFault::U64ArithmeticOverflow {
                                path: Some(path.to_string()),
                                operation: OverflowSite::PayloadEnd,
                            },
                        })?;
                    dispatch_compressed(
                        &mut rebased,
                        codec,
                        entry,
                        buffer_end,
                        payload_start,
                        self.version(),
                        writer,
                    )
                } else {
                    dispatch_compressed(
                        &mut file,
                        codec,
                        entry,
                        self.file_size,
                        payload_start,
                        self.version(),
                        writer,
                    )
                }
            }
            // `check_read` refused these, so a read doesn't reach here.
            PakDecodeRoute::Undecodable | PakDecodeRoute::Unknown => {
                Err(PaksmithError::InvalidIndex {
                    fault: IndexParseFault::StreamEntryToDispatchedUnsupportedCompression {
                        method: method.clone(),
                    },
                })
            }
        }
    }
}

/// How a read and a plaintext verify treat an entry's compression method.
/// A read decodes `Stored` and `Compressed` entries and refuses the rest. A
/// verify hashes the blocks of `Compressed` and `Undecodable` entries alike,
/// since their stored SHA-1 covers the compressed bytes, and refuses
/// `Unknown` ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PakDecodeRoute {
    Stored,
    Compressed(PakCodec),
    /// A method paksmith recognises but has no decoder for.
    Undecodable,
    /// A method paksmith doesn't recognise.
    Unknown,
}

/// A compression method paksmith decodes, block by block: zlib through its
/// own streaming decoder, the rest through [`codec::decode_block`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PakCodec {
    Zlib,
    Block(Codec),
}

/// Classifies `method` for the read path and verify's plaintext arm, with
/// no wildcard, so a new [`CompressionMethod`] variant must pick a route.
fn pak_decode_route(method: &CompressionMethod) -> PakDecodeRoute {
    match method {
        CompressionMethod::None => PakDecodeRoute::Stored,
        CompressionMethod::Zlib => PakDecodeRoute::Compressed(PakCodec::Zlib),
        CompressionMethod::Lz4 => PakDecodeRoute::Compressed(PakCodec::Block(Codec::Lz4)),
        CompressionMethod::Zstd => PakDecodeRoute::Compressed(PakCodec::Block(Codec::Zstd)),
        CompressionMethod::Gzip => PakDecodeRoute::Compressed(PakCodec::Block(Codec::Gzip)),
        CompressionMethod::Oodle => PakDecodeRoute::Undecodable,
        CompressionMethod::Unknown(_) | CompressionMethod::UnknownByName(_) => {
            PakDecodeRoute::Unknown
        }
    }
}

/// Whether `entries()` may intern this method's display name (#662).
///
/// The pool is only safe for methods drawn from a BOUNDED namespace,
/// because it grows one slot per distinct method it sees. Every variant
/// except [`CompressionMethod::Unknown`] qualifies: the known codecs are
/// a fixed set, and `UnknownByName` can only originate from the footer's
/// compression-method table, which holds at most five 31-byte slots.
/// `Unknown(n)` carries the ENTRY's own wire field, so a crafted pak can
/// mint a distinct one per entry — pooling those would grow the pool
/// without bound AND make its linear scan quadratic. They render per
/// entry instead, which costs exactly what no pool at all would.
///
/// A pure seam so both directions are testable: widening this to
/// exclude `UnknownByName` would silently un-bound the ~200-byte
/// rendering of a hostile FName across every entry (the memory control
/// this exists for), and narrowing it to intern everything would
/// re-open the unbounded-pool path. Neither edit is visible in any
/// fixture-driven test, since no shipped pak carries either variant.
///
/// The bypass is keyed on the VARIANT, so it also declines to pool the
/// benign sub-case — every entry naming the SAME out-of-range slot,
/// where one pool row would serve them all. A length-capped pool would
/// capture that and still bound the hostile case; it is not done here
/// because the cap would be a tuning constant with no wire meaning, and
/// the cost it avoids (one `Arc` per entry for an archive whose method
/// paksmith cannot decompress anyway) is one paksmith already pays for
/// the path string. Revisit if such archives turn out to be common.
fn method_name_is_poolable(method: &CompressionMethod) -> bool {
    // Exhaustive on purpose, and no wildcard: `#[non_exhaustive]` binds
    // only outside the defining crate, so in here a new variant makes
    // this a compile error. That is the point — a negative `matches!`
    // would silently default a new variant into the POOLABLE direction,
    // which is the unbounded one. Its namespace must be classified
    // deliberately rather than by omission.
    match method {
        CompressionMethod::None
        | CompressionMethod::Zlib
        | CompressionMethod::Gzip
        | CompressionMethod::Oodle
        | CompressionMethod::Zstd
        | CompressionMethod::Lz4
        | CompressionMethod::UnknownByName(_) => true,
        CompressionMethod::Unknown(_) => false,
    }
}

/// The display name for `method`, shared with earlier entries that used
/// the same method where [`method_name_is_poolable`] allows it (#662).
///
/// WHICH methods may be pooled, and why, is stated once on
/// [`method_name_is_poolable`]; this function does not restate the
/// bound. Sites outside this module describe the policy in their own
/// terms because they cannot link a private item — they are written to
/// name no slot count. They DO name the current variant split, so a
/// change to the predicate has to visit them — `grep -r "Unknown(id)"`
/// reaches all of them (`container/mod.rs` twice, and the GUI's
/// `state/archive.rs`).
///
/// What it buys: a pak can point ten million entries at ONE 31-byte
/// unrecognized FName whose escaped rendering is ~200 bytes. Sharing
/// makes that one allocation instead of ~2 GB. Matching on the METHOD
/// rather than the rendered string also means a hit never runs the
/// `format!` inside `display_name`.
///
/// SCOPE — the pool's lifetime is the CALLER's: `entries()` creates one
/// per call and drops it with the iterator, so two iterations of the
/// same reader mint separate allocations for the same method. Callers
/// may compare these by value; `Arc::ptr_eq` identity holds only within
/// one iteration.
fn interned_method_name(
    pool: &mut Vec<(CompressionMethod, std::sync::Arc<str>)>,
    method: &CompressionMethod,
) -> std::sync::Arc<str> {
    if !method_name_is_poolable(method) {
        return std::sync::Arc::from(&*method.display_name());
    }
    if let Some((_, shared)) = pool.iter().find(|(m, _)| m == method) {
        return std::sync::Arc::clone(shared);
    }
    let shared: std::sync::Arc<str> = std::sync::Arc::from(&*method.display_name());
    pool.push((method.clone(), std::sync::Arc::clone(&shared)));
    shared
}

/// The [`EntryMetadata`] that [`ContainerReader::entries`] lists for `e`.
/// `method_name` renders a compressed entry's method; `entries()` passes
/// one that interns (see [`interned_method_name`]).
fn index_entry_metadata(
    e: &PakIndexEntry,
    version: PakVersion,
    method_name: impl FnOnce(&CompressionMethod) -> std::sync::Arc<str>,
) -> EntryMetadata {
    let method = e.header().compression_method();
    let compressed = *method != CompressionMethod::None;
    let mut meta = EntryMetadata::new(
        e.filename().to_owned(),
        e.header().compressed_size(),
        e.header().uncompressed_size(),
        EntryFlags {
            compressed,
            encrypted: e.header().is_encrypted(),
        },
    )
    .with_offset(e.header().offset())
    .with_payload_extent(e.payload_extent(version));
    if compressed {
        meta = meta.with_compression_method(method_name(method));
    }
    // Propagate the stored field VERBATIM — including an all-zero
    // digest, whose meaning depends on the archive-level
    // `claims_integrity` bit (strip-shaped vs ordinary
    // no-claim; see `verify_entry`), so it is NOT ours to strip.
    // Absent (the v10+ bit-packed INDEX record has no SHA1 field;
    // the in-data record still stores one) stays absent.
    if let Some(sha1) = e.header().sha1() {
        meta = meta.with_sha1(sha1);
    }
    meta
}

/// Route a compressed entry to its codec's per-block streamer over `reader`.
///
/// `reader` is either the pak file (plaintext entries) or a
/// [`RebasedReader`] over the decrypted payload (encrypted entries,
/// #634) — the streamers are generic over `R: Read + Seek`, so the same
/// dispatch serves both.
fn dispatch_compressed<R: Read + Seek>(
    reader: &mut R,
    codec: PakCodec,
    entry: &PakIndexEntry,
    file_size: u64,
    payload_start: u64,
    version: PakVersion,
    writer: &mut dyn Write,
) -> crate::Result<u64> {
    match codec {
        PakCodec::Zlib => stream_zlib_to(reader, entry, file_size, payload_start, version, writer),
        PakCodec::Block(codec) => stream_block_codec_to(
            reader,
            codec,
            entry,
            file_size,
            payload_start,
            version,
            writer,
        ),
    }
}

/// Cap a claimed `compressed_size` at `MAX_UNCOMPRESSED_ENTRY_BYTES`
/// (8 GiB) — the per-entry allocation ceiling (#634).
///
/// The same ceiling the open-time sweep enforces on `uncompressed_size`,
/// the v10+ encoded parser enforces on `compressed_size`
/// (`entry_header.rs`), and the crypto hardening policy
/// (`docs/formats/crypto/aes-pak.md`) requires of any AES reader. The
/// v3-v9 INLINE index applies no parse-time cap on `compressed_size`, so
/// without this an inline encrypted+compressed entry could drive a
/// single-shot decrypt buffer bounded only by the file size, not by the
/// codebase's stated per-entry ceiling.
///
/// Extracted from `read_decrypted_compressed_payload` so the boundary is
/// unit-testable WITHOUT driving the multi-GiB allocation the full read
/// path would attempt at `comp == MAX` — a `checked_payload_end` mutant
/// that bypasses the later EOF guard would otherwise let an at-cap test
/// allocate 8 GiB and time the whole test binary out.
fn ensure_compressed_size_within_cap(comp: u64, path: &str) -> crate::Result<()> {
    if comp > MAX_UNCOMPRESSED_ENTRY_BYTES {
        return Err(PaksmithError::InvalidIndex {
            fault: IndexParseFault::BoundsExceeded {
                field: WireField::CompressedSize,
                value: comp,
                limit: MAX_UNCOMPRESSED_ENTRY_BYTES,
                unit: BoundsUnit::Bytes,
                path: Some(path.to_string()),
            },
        });
    }
    Ok(())
}

/// The checks of an encrypted Zlib, Gzip, LZ4 or Zstd entry's payload its read makes
/// before reading it, shared by `read_decrypted_compressed_payload` and
/// `check_compressed_payload` so the two can't drift. Returns the
/// payload's end, which bounds its blocks, and its AES-aligned length,
/// the bytes the read decrypts.
fn checked_encrypted_compressed_payload(
    payload_start: u64,
    comp: u64,
    file_size: u64,
    path: &str,
) -> crate::Result<(u64, u64)> {
    // Cap the per-entry allocation at `MAX_UNCOMPRESSED_ENTRY_BYTES`
    // (8 GiB) BEFORE reading (see the helper's docs for why the inline
    // index needs this and why it lives in a testable free function).
    ensure_compressed_size_within_cap(comp, path)?;
    // Reject a `compressed_size` claim past EOF before the alignment
    // arithmetic: a fail-fast on the unaligned claim that keeps the
    // allocation file-proportional. (Overflow-freedom of the `div_ceil`/
    // `* 16` below does NOT rest on this check — the 8 GiB cap above
    // already bounds `comp < 2^63`, and the `checked_mul` guards the
    // multiply regardless; this is the stricter aligned check's weaker
    // sibling, kept for the tighter unaligned error attribution.)
    let end = checked_payload_end(payload_start, comp, file_size, path)?;
    // Align-up + aligned-extent EOF check via the shared helper (also used
    // by `verify_entry`'s encrypted arm — one home for this arithmetic so
    // verify and read cannot drift; #689 review). `comp <= min(file_size,
    // 8 GiB) < 2^63`, so the align-up cannot actually overflow; the
    // helper's `checked_mul` guards it with a typed fault regardless.
    let aligned = checked_aligned_payload_len(payload_start, comp, file_size, path)?;
    Ok((end, aligned))
}

/// Read and decrypt an encrypted entry's compressed payload (#634).
///
/// UE encrypts the compressed payload as ONE contiguous AES-256-ECB
/// region padded to 16-byte alignment (per the repak/UnrealPak wire
/// reference), so the whole aligned region is read and decrypted up
/// front, then truncated to `compressed_size` — the per-block
/// decompressors then walk the plaintext-compressed bytes through a
/// [`RebasedReader`]. Mirrors `stream_uncompressed_to`'s encrypted arm:
/// same `Zeroizing` hygiene, same `AllocationFailed` fault, same
/// EOF bounds discipline.
fn read_decrypted_compressed_payload<R: Read + Seek>(
    file: &mut R,
    entry: &PakIndexEntry,
    file_size: u64,
    payload_start: u64,
    key: &AesKey,
) -> crate::Result<Zeroizing<Vec<u8>>> {
    let path = entry.filename();
    let comp = entry.header().compressed_size();

    // INVARIANT: the cap (`ensure_compressed_size_within_cap`) is on `comp`,
    // but the allocation below is on `aligned`; that stays `<= MAX` only
    // because `MAX_UNCOMPRESSED_ENTRY_BYTES` is itself 16-aligned (2^33), so
    // `comp <= MAX` implies `aligned <= MAX`. Keep that constant a multiple
    // of 16 if it ever changes.
    let (_, aligned) = checked_encrypted_compressed_payload(payload_start, comp, file_size, path)?;
    let aligned_usize = usize::try_from(aligned).map_err(|_| PaksmithError::InvalidIndex {
        fault: IndexParseFault::U64ExceedsPlatformUsize {
            field: WireField::CompressedSize,
            value: aligned,
            path: Some(path.to_string()),
        },
    })?;
    let comp_usize = usize::try_from(comp).map_err(|_| PaksmithError::InvalidIndex {
        fault: IndexParseFault::U64ExceedsPlatformUsize {
            field: WireField::CompressedSize,
            value: comp,
            path: Some(path.to_string()),
        },
    })?;

    let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    buf.try_reserve_exact(aligned_usize)
        .map_err(|source| PaksmithError::InvalidIndex {
            fault: IndexParseFault::AllocationFailed {
                context: AllocationContext::EntryPayloadBytes,
                requested: aligned_usize,
                source,
                path: Some(path.to_string()),
            },
        })?;
    buf.resize(aligned_usize, 0);
    let _ = file.seek(SeekFrom::Start(payload_start))?;
    file.read_exact(&mut buf)?;
    crypto::aes256_ecb_decrypt(key, &mut buf)?;
    buf.truncate(comp_usize);
    Ok(buf)
}

/// `Read + Seek` view over a decrypted in-memory payload that answers
/// ABSOLUTE file offsets (#634): `Seek(Start(abs))` maps to
/// `abs - base` within the buffer, so the per-block decompressors —
/// whose block tables carry real file offsets — run unchanged over the
/// plaintext-compressed bytes. Seeks or reads outside the payload
/// region surface as `io::Error` (fail-closed; a block table pointing
/// outside its own entry's payload is malformed for encrypted entries).
struct RebasedReader<'a> {
    inner: io::Cursor<&'a [u8]>,
    base: u64,
}

impl<'a> RebasedReader<'a> {
    fn new(payload: &'a [u8], base: u64) -> Self {
        Self {
            inner: io::Cursor::new(payload),
            base,
        }
    }
}

impl Read for RebasedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Seek for RebasedReader<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        // Only `Start(abs)` is meaningful for a rebasing view: the block
        // streamers seek exclusively by absolute file offset. `Current`
        // and `End` would silently diverge from the pak-file reader this
        // substitutes (`End(0)` = payload end, not file end), so reject
        // them fail-closed rather than answer a subtly wrong position.
        let abs = match pos {
            SeekFrom::Start(abs) => abs,
            SeekFrom::Current(_) | SeekFrom::End(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "RebasedReader supports only SeekFrom::Start",
                ));
            }
        };
        let rel = abs.checked_sub(self.base).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before encrypted payload base",
            )
        })?;
        let rel_pos = self.inner.seek(SeekFrom::Start(rel))?;
        rel_pos
            .checked_add(self.base)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "rebased position overflow"))
    }
}

impl ContainerReader for PakReader {
    fn entries(&self) -> Box<dyn Iterator<Item = EntryMetadata> + Send + '_> {
        // One intern pool per iteration; see `interned_method_name` for
        // the policy and its bound (#662).
        let mut method_pool: Vec<(CompressionMethod, std::sync::Arc<str>)> = Vec::new();
        Box::new(self.index.entries().iter().map(move |e| {
            index_entry_metadata(e, self.version(), |m| {
                interned_method_name(&mut method_pool, m)
            })
        }))
    }

    // Not `resolve_for_read`: a lookup is not a read (see the trait doc).
    fn entry_metadata(&self, path: &str) -> crate::Result<Option<EntryMetadata>> {
        Ok(self.index.find(path).map(|e| {
            index_entry_metadata(e, self.version(), |m| {
                std::sync::Arc::from(&*m.display_name())
            })
        }))
    }

    #[tracing::instrument(
        level = "debug",
        name = "entry_read",
        skip_all,
        fields(path = &*clamp_path(path))
    )]
    fn read_entry_to(&self, path: &str, writer: &mut dyn Write) -> crate::Result<u64> {
        let (entry, payload_start) = self.resolve_for_read(path)?;
        self.stream_entry_to(entry, payload_start, writer)
    }

    fn claims_integrity(&self) -> bool {
        self.archive_claims_integrity()
    }

    /// Implements the trait's required `read_entry` (no default — see
    /// the trait docstring for why). Reserves the full uncompressed
    /// size via `Vec::try_reserve_exact` upfront, surfacing OOM as a
    /// typed `InvalidIndex` before any I/O begins, once a budgeted
    /// reader's budget admits the read ([`PakReader::with_read_budget`]).
    #[tracing::instrument(
        level = "debug",
        name = "entry_read",
        skip_all,
        fields(path = &*clamp_path(path))
    )]
    fn read_entry(&self, path: &str) -> crate::Result<Vec<u8>> {
        let (entry, payload_start) = self.resolve_for_read(path)?;

        let uncompressed_size = entry.header().uncompressed_size();
        // No `uncompressed_size > MAX_UNCOMPRESSED_ENTRY_BYTES` re-check
        // here: issue #58's open-time iteration enforces the cap for
        // every index entry, and the index is immutable post-open.
        // The deleted re-check was dead code post-#58. Open-time
        // enforcement is pinned by `open_rejects_oversized_uncompressed_size`.
        // Issue #92.
        let size_usize =
            usize::try_from(uncompressed_size).map_err(|_| PaksmithError::InvalidIndex {
                fault: IndexParseFault::U64ExceedsPlatformUsize {
                    field: WireField::UncompressedSize,
                    value: uncompressed_size,
                    path: Some(path.to_string()),
                },
            })?;

        // Allocate fallibly upfront so a legitimate-but-large entry on a
        // memory-constrained host surfaces as a typed error rather than an
        // allocator abort during the streaming write.
        let mut buf: Vec<u8> = Vec::new();
        buf.try_reserve_exact(size_usize).map_err(|source| {
            warn!(
                path = &*clamp_path(path),
                size = size_usize,
                error = ?source,
                "output reservation failed"
            );
            PaksmithError::InvalidIndex {
                fault: IndexParseFault::AllocationFailed {
                    context: AllocationContext::EntryPayloadBytes,
                    requested: size_usize,
                    source,
                    path: Some(path.to_string()),
                },
            }
        })?;
        // Call the inner streamer directly with the entry we already
        // resolved, avoiding a second HashMap find through `read_entry_to`.
        let _ = self.stream_entry_to(entry, payload_start, &mut buf)?;
        Ok(buf)
    }

    fn format(&self) -> ContainerFormat {
        ContainerFormat::Pak
    }

    fn mount_point(&self) -> &str {
        self.index.mount_point()
    }

    fn verify_archive(&self) -> crate::Result<Option<VerifyStats>> {
        Ok(Some(self.verify()?))
    }
}

/// Read and AES-256-ECB-decrypt a pak index region into a `Zeroizing` buffer.
///
/// Returns the decrypted bytes of length `align_up(footer.index_size(), 16)`.
/// The real index occupies `footer.index_size()` bytes at the start; the
/// trailing AES-alignment pad bytes are not part of the index content.
///
/// Rejects `index_size > MAX_INDEX_BYTES` (1 GiB) before allocating, so
/// the overflow-safe `div_ceil(16) * 16` multiply and the `usize` conversion
/// are guaranteed to succeed on any supported platform. Returns
/// `BoundsExceeded` to distinguish a gigantic-index footer from a wrong-key
/// situation.
///
/// I/O errors from the seek/read stay as native [`PaksmithError::Io`].
/// Decryption alignment errors surface as [`PaksmithError::Decryption`].
fn decrypt_index_region<R: Read + Seek>(
    reader: &mut R,
    footer: &PakFooter,
    file_size: u64,
    key: &AesKey,
) -> crate::Result<Zeroizing<Vec<u8>>> {
    let index_size = footer.index_size();

    // Cap before the 16-alignment multiply to avoid u64 overflow near
    // u64::MAX. Strict `>` so a size sitting exactly at the cap is accepted
    // (mirrors read_v10_plus_from). The flat reader bounds entry_count against
    // the byte budget but never rejects an oversized index_size outright —
    // this is the only enforcement point for the encrypted path.
    if index_size > MAX_INDEX_BYTES {
        return Err(PaksmithError::InvalidIndex {
            fault: IndexParseFault::BoundsExceeded {
                field: WireField::IndexSize,
                value: index_size,
                limit: MAX_INDEX_BYTES,
                unit: BoundsUnit::Bytes,
                path: None,
            },
        });
    }

    // Encrypted regions are 16-aligned on disk. `checked_aligned_payload_len`
    // computes that extent overflow-safely (`checked_mul`, and `index_size <=
    // MAX_INDEX_BYTES` above keeps it far from the ceiling) AND bounds it
    // against `file_size` — so a crafted `index_size` whose 16-padding
    // overshoots EOF surfaces as a typed `OffsetPastFileSize`, not a bare
    // `Io(UnexpectedEof)` from `read_exact` (matches the v10+ region reads,
    // #635).
    let aligned = checked_aligned_payload_len(
        footer.index_offset(),
        index_size,
        file_size,
        IndexRegionKind::Main.human_label(),
    )?;
    let aligned_usize = usize::try_from(aligned).map_err(|_| PaksmithError::InvalidIndex {
        fault: IndexParseFault::U64ExceedsPlatformUsize {
            field: WireField::IndexSize,
            value: aligned,
            path: None,
        },
    })?;

    // `Zeroizing` scrubs the plaintext index bytes on drop, consistent with
    // the key zeroization policy (`AesKey: ZeroizeOnDrop`).
    let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    buf.try_reserve_exact(aligned_usize)
        .map_err(|source| PaksmithError::InvalidIndex {
            fault: IndexParseFault::AllocationFailed {
                context: AllocationContext::EncryptedIndexBytes,
                requested: aligned_usize,
                source,
                path: None,
            },
        })?;
    buf.resize(aligned_usize, 0);

    // I/O errors stay as native `Io` — only the post-decrypt parse step is
    // mapped to `Decryption` by the callers.
    let _ = reader.seek(SeekFrom::Start(footer.index_offset()))?;
    reader.read_exact(&mut buf)?;
    crypto::aes256_ecb_decrypt(key, &mut buf)?;

    Ok(buf)
}

/// Read, AES-256-ECB-decrypt, and parse an encrypted pak index — both the
/// flat (v3-v9) and path-hash (v10+) layouts (#635).
///
/// UE encrypts each index region in place and pads it to 16-byte
/// alignment. Two shapes:
/// - **Flat (v3-v9):** one contiguous region at `index_offset`. We slurp
///   `align_up(index_size, 16)` bytes, decrypt, and parse the plaintext
///   through a `Cursor` (the parser's seek-to-offset is meaningless
///   against an in-memory buffer).
/// - **Path-hash (v10+):** three regions (primary/PHI/FDI) at separate
///   absolute file offsets. Decryption happens PER region inside
///   [`PakIndex::read_v10_plus_from`] — each is read from the real file
///   reader (so the absolute FDI/PHI seeks work) and decrypted in place —
///   so we seek to the primary index and thread the key through
///   [`PakIndex::read_positioned_maybe_encrypted`].
///
/// **Fail-closed.** A wrong key produces garbage plaintext that the
/// index parser's magic/bounds checks reject; that error is mapped to
/// [`PaksmithError::Decryption`] so the caller can't tell a wrong key
/// from a corrupt index (and neither leaks an opaque parse fault). See
/// the `wrong_key_map` comment for the version-dependent `Io` handling.
///
/// **No unbounded allocation.** Every region caps its size at
/// [`MAX_INDEX_BYTES`] / [`MAX_FDI_BYTES`] before the 16-alignment
/// multiply (which would otherwise overflow near `u64::MAX`), the `usize`
/// conversion, and a fallible `try_reserve_exact`.
fn read_encrypted_index<R: Read + Seek>(
    reader: &mut R,
    footer: &PakFooter,
    file_size: u64,
    key: &AesKey,
) -> crate::Result<PakIndex> {
    let index_size = footer.index_size();

    // A parse failure on a decrypted region means garbage plaintext — a
    // wrong key — so map it to a fail-closed `Decryption` that a caller
    // can't distinguish from a corrupt index. Pass through only
    // resource/platform faults that are independent of key correctness.
    //
    // On `Io`: wrong-key never produces a non-EOF reader `Io`. For the FLAT
    // (v3-v9) path all file I/O happens up front in `decrypt_index_region`
    // (outside this map) and `read_positioned` parses an in-memory `Cursor`,
    // so the only `Io` this map sees is a Cursor `UnexpectedEof` from garbage
    // plaintext (wrong key). For the V10+ path the region reads DO go through
    // the real reader inside this map, but their extents are bounds-pre-checked
    // — a wrong key corrupts only the decrypted CONTENT, surfacing as a typed
    // `InvalidIndex` or an in-memory Cursor `UnexpectedEof` (garbage
    // mount-string length / over-read). So a non-EOF reader `Io` (disk / media
    // / seek failure) is always a genuine, key-independent error and is
    // PRESERVED as `Io` (see `wrong_key_map`), giving the operator the real
    // cause instead of a misleading "wrong key". `UnexpectedEof` stays mapped
    // to `Decryption` (ambiguous: wrong-key Cursor over-read vs. file-shrink
    // race) — fail-closed, and wrong-key detection is unaffected.
    //
    // Accepted trade-off: for the v10+ path this collapse also swallows
    // faults that are NOT wrong-key garbage. Two classes:
    //   (1) checks paksmith adds on a correctly-keyed index — one that
    //       decrypts to structurally valid plaintext but fails the issue
    //       #131 `PhiFdiInconsistency` check, a non-ASCII path hitting
    //       the `fnv64_path` ASCII-only limitation, or FDI paths whose
    //       encoded block counts sum past a quarter of the blob's length
    //       or whose bytes sum past 16 times the FDI's (#848);
    //   (2) pre-decrypt structural bounds faults, such as
    //       `OffsetPastFileSize` (aligned extent past EOF),
    //       `RegionPastFileSize` (unaligned offset+size past EOF), or
    //       `BoundsExceeded` (declared size over its cap).
    // Both collapse into `Decryption`, which drops any path the fault
    // named, so `test_key` reports the key as wrong; the unencrypted path
    // would surface the specific fault, the encrypted path reports "looks
    // like a wrong key." This is deliberate and uniform. The FDI/PHI region offsets and
    // sizes come from the DECRYPTED primary index, so a wrong key's garbage
    // could itself trip class (2) — surfacing the typed fault there would be
    // a wrong-key oracle, and passing class (1) through would leak that the
    // key decrypted to a valid-looking index. The PRIMARY region's bounds
    // fault is key-independent (footer fields), but it is collapsed too so
    // the v10+ open presents one conservative failure mode. (The flat v3-v9
    // path keeps its typed bounds faults because they are checked on
    // plaintext footer fields OUTSIDE this closure — see
    // `decrypt_index_region` and the `flat_encrypted_index_aligned_overshoot`
    // test.) A wrong key reaching a structurally-valid parse is
    // cryptographically negligible, so the collapse loses nothing
    // security-relevant. The cost is diagnostic precision on encrypted v10+
    // opens only.
    let wrong_key_map = |e: PaksmithError| {
        let is_resource_fault = matches!(
            &e,
            PaksmithError::InvalidIndex {
                fault: IndexParseFault::AllocationFailed { .. }
                    | IndexParseFault::U64ExceedsPlatformUsize { .. },
            }
        );
        // Preserve a genuine non-EOF reader `Io` (see the "On `Io`" rationale
        // in this function's doc): it is always a key-independent media/seek
        // failure, never a wrong-key signal. `UnexpectedEof` still collapses to
        // `Decryption` (ambiguous — wrong-key Cursor over-read vs. file-shrink
        // race — so fail-closed wins).
        let is_genuine_io = matches!(
            &e,
            PaksmithError::Io(io) if io.kind() != std::io::ErrorKind::UnexpectedEof
        );
        if is_resource_fault || is_genuine_io {
            e
        } else {
            // Display, not Debug: Display clamps the path a fault names.
            debug!(
                error = e.to_string().as_str(),
                "encrypted index parse failed — likely wrong key"
            );
            PaksmithError::Decryption { path: None }
        }
    };

    if footer.version().has_path_hash_index() {
        // v10+ (path-hash index): the primary/PHI/FDI regions live at
        // separate absolute file offsets, so decryption happens per
        // region inside `read_v10_plus_from` (each region is read via
        // the real file reader and decrypted in place). Position the
        // reader at the primary index and thread the key through (#635).
        let _ = reader.seek(SeekFrom::Start(footer.index_offset()))?;
        return PakIndex::read_positioned_maybe_encrypted(
            reader,
            footer.version(),
            index_size,
            file_size,
            footer.compression_methods(),
            Some(key),
        )
        .map_err(wrong_key_map);
    }

    // Flat (v3-v9): one contiguous encrypted region — decrypt it up front
    // and parse the plaintext through a `Cursor` (the parser's
    // seek-to-`index_offset` is meaningless against an in-memory buffer).
    // `index_size` (not the 16-aligned length) is the real index byte
    // budget; the trailing AES pad bytes are not part of the index.
    let buf = decrypt_index_region(reader, footer, file_size, key)?;
    PakIndex::read_positioned(
        &mut Cursor::new(&buf[..]),
        footer.version(),
        index_size,
        file_size,
        footer.compression_methods(),
    )
    .map_err(wrong_key_map)
}

/// Stream the uncompressed payload of `entry` from `file` to `writer`.
/// Returns the number of bytes written (equals `uncompressed_size`).
///
/// When `key` is `Some`, the entry is AES-256-ECB encrypted: the on-disk
/// payload is 16-byte aligned.
/// The full aligned block is read into a `Zeroizing` buffer, decrypted in
/// place, trimmed to the real `uncompressed_size`, and then written. This
/// sacrifices the streaming property for encrypted entries — peak allocation
/// is `align_up(uncompressed_size, 16)` bytes — but remains bounded by
/// `MAX_UNCOMPRESSED_ENTRY_BYTES` (8 GiB), which is enforced at open time.
///
/// When `key` is `None`, the path is the original zero-copy stream via
/// `io::copy`'s 8 KiB internal buffer.
fn stream_uncompressed_to<R: Read + Seek>(
    file: &mut R,
    entry: &PakIndexEntry,
    file_size: u64,
    key: Option<&AesKey>,
    writer: &mut dyn Write,
) -> crate::Result<u64> {
    let path = entry.filename();
    let size = entry.header().uncompressed_size();

    if let Some(key) = key {
        // Encrypted uncompressed entry: on-disk bytes are 16-aligned.
        // Align-up + aligned-extent EOF check via the shared helper (one
        // home with its other callers, so they cannot drift; #689
        // review). `check_read` makes the same check first, so this is a
        // safety net a read doesn't reach. `size <= MAX_UNCOMPRESSED_ENTRY_BYTES`
        // (8 GiB) is enforced at open time, so the align-up cannot
        // actually overflow; the helper's `checked_mul` guards it with a
        // typed fault regardless.
        let payload_start = file.stream_position()?;
        let aligned = checked_aligned_payload_len(payload_start, size, file_size, path)?;
        let aligned_usize = usize::try_from(aligned).map_err(|_| PaksmithError::InvalidIndex {
            fault: IndexParseFault::U64ExceedsPlatformUsize {
                field: WireField::UncompressedSize,
                value: aligned,
                path: Some(path.to_string()),
            },
        })?;

        // Read the aligned ciphertext into a zeroize-on-drop buffer, decrypt,
        // then write only the `size` real bytes to the caller's writer.
        let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        buf.try_reserve_exact(aligned_usize)
            .map_err(|source| PaksmithError::InvalidIndex {
                fault: IndexParseFault::AllocationFailed {
                    context: AllocationContext::EntryPayloadBytes,
                    requested: aligned_usize,
                    source,
                    path: Some(path.to_string()),
                },
            })?;
        buf.resize(aligned_usize, 0);
        file.read_exact(&mut buf)?;
        crypto::aes256_ecb_decrypt(key, &mut buf)?;

        let size_usize = usize::try_from(size).map_err(|_| PaksmithError::InvalidIndex {
            fault: IndexParseFault::U64ExceedsPlatformUsize {
                field: WireField::UncompressedSize,
                value: size,
                path: Some(path.to_string()),
            },
        })?;
        writer.write_all(&buf[..size_usize])?;
        return Ok(size);
    }

    // For uncompressed entries the payload immediately follows the in-data
    // header, so the reader is already positioned correctly. Bounds-check
    // the payload against EOF before reading.
    let _ = checked_payload_end(file.stream_position()?, size, file_size, path)?;

    let mut limited = file.by_ref().take(size);
    let written = io::copy(&mut limited, writer)?;
    if written != size {
        // Should be unreachable given the bounds check above, but the
        // file-grew-since-open invariant could be violated by an external
        // truncation. Surface it as a typed error instead of silent
        // short-write.
        return Err(PaksmithError::InvalidIndex {
            fault: IndexParseFault::ShortEntryRead {
                path: path.to_string(),
                written,
                expected: size,
            },
        });
    }
    Ok(written)
}

/// Whether `extents`, a sum of payload extents' in-file parts, passes
/// `file_size`, which entries that don't overlap never do.
fn extents_pass_file_size(extents: u128, file_size: u64) -> bool {
    extents > u128::from(file_size)
}

/// Refuse a pre-v5 archive's compressed entry, whose block offsets are
/// file-relative: neither the read path nor `verify` follows them (#637,
/// see the module doc).
fn require_relative_chunk_offsets(version: PakVersion) -> crate::Result<()> {
    if version.has_relative_chunk_offsets() {
        return Ok(());
    }
    Err(PaksmithError::UnsupportedVersion {
        version: version.wire_version(),
    })
}

/// Refuse an entry whose record starts at or past the end of the file,
/// before a read or verify seeks to it.
///
/// Structurally unreachable from a successfully-opened reader: the
/// open-time payload-end check (issues #58 + #85) rejects
/// `offset + wire_size() + compressed > file_size`, and `wire_size()` is
/// at least 50 bytes, so such an entry surfaces there as
/// `OffsetPastFileSizeKind::PayloadEndBounds`. Kept as a typed safety net
/// so a refactor that breaks that invariant surfaces as
/// `EntryHeaderOffset`, not as a later bounds fault from
/// [`PakReader::check_read`], where a read runs it, or, on verify's path
/// through `open_entry_into`, as `Io::UnexpectedEof` from reading the
/// in-data record. Issue #92.
fn check_entry_offset(entry: &PakIndexEntry, file_size: u64) -> crate::Result<()> {
    let offset = entry.header().offset();
    if offset < file_size {
        return Ok(());
    }
    Err(PaksmithError::InvalidIndex {
        fault: IndexParseFault::OffsetPastFileSize {
            path: entry.filename().to_string(),
            kind: OffsetPastFileSizeKind::EntryHeaderOffset {
                entry_offset: offset,
                file_size_max: file_size,
            },
        },
    })
}

/// Compute an entry's payload start (`offset + in-data record size`),
/// mapping an overflow to the typed `OffsetPlusHeader` fault. The
/// `checked_payload_end` sibling for the leading-add half of the same
/// payload-bounds pattern.
fn checked_payload_start(offset: u64, wire_size: u64, path: &str) -> crate::Result<u64> {
    offset
        .checked_add(wire_size)
        .ok_or_else(|| PaksmithError::InvalidIndex {
            fault: IndexParseFault::U64ArithmeticOverflow {
                path: Some(path.to_string()),
                operation: OverflowSite::OffsetPlusHeader,
            },
        })
}

/// Compute a payload's end offset (`start + size`) and reject it if it
/// runs past `file_size`, returning typed faults. Shared by every
/// fixed-length payload read/verify path so a truncated archive surfaces
/// as `OffsetPastFileSize` (or `U64ArithmeticOverflow` on the add)
/// instead of a bare `Io(UnexpectedEof)` partway through the read — the
/// non-block-table sibling of [`validate_block_bounds`], which
/// consolidates the same check for the block-table case.
fn checked_payload_end(start: u64, size: u64, file_size: u64, path: &str) -> crate::Result<u64> {
    let end = start
        .checked_add(size)
        .ok_or_else(|| PaksmithError::InvalidIndex {
            fault: IndexParseFault::U64ArithmeticOverflow {
                path: Some(path.to_string()),
                operation: OverflowSite::PayloadEnd,
            },
        })?;
    if end > file_size {
        return Err(PaksmithError::InvalidIndex {
            fault: IndexParseFault::OffsetPastFileSize {
                path: path.to_string(),
                kind: OffsetPastFileSizeKind::PayloadEndBounds {
                    payload_end: end,
                    file_size_max: file_size,
                },
            },
        });
    }
    Ok(end)
}

/// Align `size` up to the 16-byte AES block size (typed overflow fault)
/// and bounds-check the ALIGNED extent against `file_size` — the region
/// an encrypted-payload reader must actually consume.
///
/// Returns the aligned LENGTH, NOT an end offset — unlike its sibling
/// [`checked_payload_end`], which returns `start + size`. Callers size
/// buffers from the returned value; do not add `start` to it again or
/// compare it against absolute offsets (#689 Copilot review — the
/// `_len` suffix is load-bearing).
///
/// One home for the align-then-check arithmetic so the callers cannot
/// drift (#689 review): `checked_encrypted_compressed_payload` (for
/// `read_decrypted_compressed_payload`, which sizes its decrypt buffer
/// from it, and `check_compressed_payload`), `stream_uncompressed_to`'s
/// encrypted arm (which sizes its decrypt buffer from it),
/// `PakReader::check_read`'s encrypted stored arm,
/// `checked_encrypted_verify_extents` (which picks the
/// read-required size field per compression method — see its docs for
/// why the field differs), and the encrypted v10+ index-region reads
/// (`read_region_maybe_decrypt` / `decrypt_region_plaintext`, #635).
/// Real archives always carry the AES padding (the index/footer follow
/// it), so an aligned-extent rejection only ever fires on crafted input.
pub(in crate::container::pak) fn checked_aligned_payload_len(
    start: u64,
    size: u64,
    file_size: u64,
    path: &str,
) -> crate::Result<u64> {
    let aligned = size
        .div_ceil(16)
        .checked_mul(16)
        .ok_or_else(|| PaksmithError::InvalidIndex {
            fault: IndexParseFault::U64ArithmeticOverflow {
                path: Some(path.to_string()),
                operation: OverflowSite::PayloadEnd,
            },
        })?;
    let _ = checked_payload_end(start, aligned, file_size, path)?;
    Ok(aligned)
}

/// Bounds-check everything `verify_entry`'s encrypted arm relies on: the
/// hashed range plus the READ-REQUIRED on-disk extent, so `Verified`
/// implies the read path's payload bounds hold (#689 review, both
/// findings).
///
/// The read-required extent is METHOD-DEPENDENT, because the two read
/// paths align different fields:
/// - `None` (uncompressed): `stream_uncompressed_to`'s encrypted arm
///   reads `align16(uncompressed_size)` — and on inline v3-v9 entries
///   `compressed_size`/`uncompressed_size` are independent wire fields
///   (only the v10+ encoded parser aliases them), so checking the
///   compressed extent alone leaves a split-fields crafted entry that
///   verifies but cannot be read.
/// - `Zlib`/`Lz4`/anything else: `read_decrypted_compressed_payload`
///   reads `align16(compressed_size)` (unsupported methods decline
///   before reading, so the compressed extent is the conservative
///   claim there).
///
/// The unaligned `compressed_size` check runs first for tighter error
/// attribution, mirroring `read_decrypted_compressed_payload`. The
/// SHA-1 itself still covers only `compressed_size` bytes. A crafted
/// reverse split (`compressed > uncompressed`) can make verify reject
/// an entry the read path would accept — fail-closed over-tightening on
/// forged input; the invariant is one-directional (Verified ⟹ readable
/// bounds), and no real writer emits unequal fields for `None`.
fn checked_encrypted_verify_extents(
    payload_start: u64,
    compressed: u64,
    uncompressed: u64,
    is_uncompressed_method: bool,
    file_size: u64,
    path: &str,
) -> crate::Result<()> {
    let _ = checked_payload_end(payload_start, compressed, file_size, path)?;
    let _ = checked_aligned_payload_len(payload_start, compressed, file_size, path)?;
    if is_uncompressed_method {
        let _ = checked_aligned_payload_len(payload_start, uncompressed, file_size, path)?;
    }
    Ok(())
}

/// Validate one compression block's `(start, end)` pair against
/// the entry's payload region, the file size, and the previously
/// validated block's end (for monotonic file-order). Returns the
/// computed absolute `(abs_start, abs_end)` and updates
/// `prev_abs_end` so the next call sees this block's end.
///
/// Colocated with its call sites (`check_compressed_payload` for a read's
/// checks of the index record, `stream_zlib_to` and `stream_block_codec_to` for
/// the extract paths, `verify_index_entry`'s plaintext block-walk arm,
/// the `Compressed` and `Undecodable` routes, for the hash path)
/// so the three checks (`StartOverlapsHeader`, `EndPastFileSize`,
/// `OutOfOrder`) live in one place. Without the shared helper a
/// regression that hardens one path silently leaves the other
/// vulnerable — verify and read would diverge on the same
/// pathological archive. Issue #129.
fn validate_block_bounds(
    block: &CompressionBlock,
    block_index: usize,
    entry_offset: u64,
    payload_start: u64,
    file_size: u64,
    prev_abs_end: &mut Option<u64>,
    path: &str,
) -> crate::Result<(u64, u64)> {
    let abs_start =
        entry_offset
            .checked_add(block.start())
            .ok_or_else(|| PaksmithError::InvalidIndex {
                fault: IndexParseFault::U64ArithmeticOverflow {
                    path: Some(path.to_string()),
                    operation: OverflowSite::BlockStart,
                },
            })?;
    let abs_end =
        entry_offset
            .checked_add(block.end())
            .ok_or_else(|| PaksmithError::InvalidIndex {
                fault: IndexParseFault::U64ArithmeticOverflow {
                    path: Some(path.to_string()),
                    operation: OverflowSite::BlockEnd,
                },
            })?;
    if abs_start < payload_start {
        return Err(PaksmithError::InvalidIndex {
            fault: IndexParseFault::BlockBoundsViolation {
                path: path.to_string(),
                block_index,
                kind: BlockBoundsKind::StartOverlapsHeader {
                    block_start: abs_start,
                    payload_start_min: payload_start,
                },
            },
        });
    }
    if abs_end > file_size {
        return Err(PaksmithError::InvalidIndex {
            fault: IndexParseFault::BlockBoundsViolation {
                path: path.to_string(),
                block_index,
                kind: BlockBoundsKind::EndPastFileSize {
                    block_end: abs_end,
                    file_size_max: file_size,
                },
            },
        });
    }
    // Strict `<` — touching blocks (`abs_start == prev_abs_end`)
    // are the standard layout, only true overlap or backward-
    // ordering is the wire-attacker pathology.
    if let Some(prev) = *prev_abs_end
        && abs_start < prev
    {
        return Err(PaksmithError::InvalidIndex {
            fault: IndexParseFault::BlockBoundsViolation {
                path: path.to_string(),
                block_index,
                kind: BlockBoundsKind::OutOfOrder {
                    block_start: abs_start,
                    prev_block_end_min: prev,
                },
            },
        });
    }
    *prev_abs_end = Some(abs_end);
    Ok((abs_start, abs_end))
}

#[cfg(test)]
thread_local! {
    /// Blocks [`check_compressed_payload`] has checked on this thread.
    static BLOCKS_CHECKED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// [`PakReader::check_read`]'s checks of a Zlib, Gzip, LZ4 or Zstd entry's payload, in
/// the read's order: an encrypted payload's size and extent
/// (`read_decrypted_compressed_payload`), a pre-v5 compressed entry, every
/// block, against the decrypted payload for an encrypted entry and the
/// file otherwise (`stream_entry_to`), then an entry without blocks that
/// claims bytes (`check_cumulative_size`).
fn check_compressed_payload(
    header: &PakEntryHeader,
    payload_start: u64,
    file_size: u64,
    version: PakVersion,
    path: &str,
) -> crate::Result<()> {
    let ceiling = if header.is_encrypted() {
        let compressed = header.compressed_size();
        checked_encrypted_compressed_payload(payload_start, compressed, file_size, path)?.0
    } else {
        file_size
    };
    require_relative_chunk_offsets(version)?;
    let mut prev_abs_end = None;
    for (i, block) in header.compression_blocks().iter().enumerate() {
        #[cfg(test)]
        BLOCKS_CHECKED.with(|checked| checked.update(|n| n + 1));
        let _ = validate_block_bounds(
            block,
            i,
            header.offset(),
            payload_start,
            ceiling,
            &mut prev_abs_end,
            path,
        )?;
    }
    let uncompressed = header.uncompressed_size();
    if header.compression_blocks().is_empty() && uncompressed != 0 {
        return Err(size_mismatch(0, uncompressed, header.offset(), path));
    }
    Ok(())
}

/// Read one compressed block from `file` into `buf`.
///
/// Shared input-side scaffold of [`stream_zlib_to`] and
/// [`stream_block_codec_to`]: narrow the block length to `usize`, seek to the
/// block's absolute start, fallibly reserve through the
/// [`PakSeam::CompressedReserve`] OOM seam, and read exactly the
/// on-disk compressed bytes. `buf` is `clear()`ed, not dropped, so
/// hoisted capacity survives across blocks (#373). `codec` labels the
/// reservation-failure `warn!` with the codec's label.
fn read_compressed_block<R: Read + Seek>(
    file: &mut R,
    buf: &mut Vec<u8>,
    block_len: u64,
    abs_start: u64,
    block_index: usize,
    codec: &'static str,
    path: &str,
) -> crate::Result<()> {
    let block_len_usize = usize::try_from(block_len).map_err(|_| PaksmithError::InvalidIndex {
        fault: IndexParseFault::U64ExceedsPlatformUsize {
            field: WireField::BlockLength,
            value: block_len,
            path: Some(path.to_string()),
        },
    })?;

    let _ = file.seek(SeekFrom::Start(abs_start))?;
    // Bounded by file_size (via `validate_block_bounds`'s abs_end
    // check). Allocate fallibly so OOM is typed; `clear()` preserves
    // the hoisted capacity from prior blocks and `try_reserve_exact`
    // re-allocates only if this block needs more room than any
    // predecessor.
    buf.clear();
    let reserve_res = buf.try_reserve_exact(block_len_usize);
    crate::seams::seam_check!(
        reserve_res,
        crate::testing::oom::SeamSite::Pak(PakSeam::CompressedReserve)
    );
    reserve_res.map_err(|e| {
        warn!(
            path = &*clamp_path(path),
            block = block_index,
            block_len,
            error = ?e,
            "{codec} block reservation failed"
        );
        PaksmithError::Decompression {
            path: path.to_string(),
            offset: abs_start,
            fault: DecompressionFault::CompressedBlockReserveFailed {
                block_index,
                requested: block_len_usize,
                source: e,
            },
        }
    })?;
    buf.resize(block_len_usize, 0);
    file.read_exact(buf)?;
    Ok(())
}

/// Enforce the end-of-entry size invariant shared by
/// [`stream_zlib_to`] and [`stream_block_codec_to`]: the cumulative
/// decompressed byte count must equal the index-declared
/// `uncompressed_size`, else the entry is truncated or corrupt
/// ([`DecompressionFault::SizeUnderrun`]).
fn check_cumulative_size(
    bytes_written: u64,
    uncompressed_size: u64,
    entry_offset: u64,
    path: &str,
) -> crate::Result<()> {
    if bytes_written == uncompressed_size {
        return Ok(());
    }
    warn_size_mismatch(path, bytes_written, uncompressed_size);
    Err(size_mismatch(
        bytes_written,
        uncompressed_size,
        entry_offset,
        path,
    ))
}

/// [`DecompressionFault::SizeUnderrun`] for an entry at `entry_offset`
/// that decompressed to `actual` bytes of its `expected`.
fn size_mismatch(actual: u64, expected: u64, entry_offset: u64, path: &str) -> PaksmithError {
    PaksmithError::Decompression {
        path: path.to_string(),
        offset: entry_offset,
        fault: DecompressionFault::SizeUnderrun { actual, expected },
    }
}

/// Log the warning that goes with [`size_mismatch`].
fn warn_size_mismatch(path: &str, actual: u64, uncompressed_size: u64) {
    warn!(
        path = &*clamp_path(path),
        actual, uncompressed_size, "cumulative decompressed size mismatch"
    );
}

/// Log the warning a read logs for a fault [`PakReader::check_read`]
/// raised, which `check_read` doesn't log.
fn warn_read_refusal(err: &PaksmithError, path: &str) {
    let PaksmithError::Decompression { fault, .. } = err else {
        return;
    };
    match fault {
        DecompressionFault::UnsupportedMethod { method } => warn!(
            path = &*clamp_path(path),
            ?method,
            "rejected unsupported compression method"
        ),
        DecompressionFault::SizeUnderrun { actual, expected } => {
            warn_size_mismatch(path, *actual, *expected);
        }
        _ => {}
    }
}

#[cfg(test)]
thread_local! {
    /// zlib decoders [`stream_zlib_to`] has built on this thread.
    static ZLIB_DECODERS_BUILT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Stream the zlib-decompressed payload of `entry` from `file` to
/// `writer`. Returns the number of decompressed bytes written.
///
/// Peak heap allocation is one compression block at a time: a
/// compressed-input buffer sized to the largest block seen so far,
/// plus a decompressed-output buffer sized to that block's output.
/// Both buffers are hoisted outside the per-block loop and reuse
/// capacity across blocks (#373). A block's output is buffered whole,
/// up to the entry's remaining `uncompressed_size`, so a single-block
/// entry's whole output can be in memory, within the 8 GiB
/// `MAX_UNCOMPRESSED_ENTRY_BYTES` cap. The entry's one zlib decoder is
/// built on block 0 and reset in place for each later block (#848),
/// so after block 0 a block allocates only when its input or output
/// is larger than any before it.
#[allow(clippy::too_many_lines)] // bounded by per-block error-reporting + zlib-stream branches
fn stream_zlib_to<R: Read + Seek>(
    file: &mut R,
    entry: &PakIndexEntry,
    file_size: u64,
    payload_start: u64,
    version: PakVersion,
    writer: &mut dyn Write,
) -> crate::Result<u64> {
    let path = entry.filename();

    require_relative_chunk_offsets(version)?;

    let uncompressed_size = entry.header().uncompressed_size();
    let mut bytes_written: u64 = 0;

    // Per-call scratch buffer reused across all compression blocks.
    // Hoisted out of the per-block loop so a multi-block entry pays
    // one allocation, not N — at 32 KiB heap-alloc per block, a
    // 100-block entry × 10k entries during bulk extract was tens of
    // thousands of redundant allocs. 32 KiB matches zlib's typical
    // inflate window. Heap-allocated (not `[0u8; 32 * 1024]`) to
    // satisfy clippy's `large_stack_arrays` lint and stay portable
    // to small-stack platforms.
    let mut scratch = vec![0u8; 32 * 1024];

    // Per-block compressed-input and decompressed-output buffers,
    // also hoisted (#373). `Vec::clear()` keeps the heap allocation,
    // so subsequent blocks reuse the same buffer if the prior block
    // was at least as large. The `try_reserve_*` inside the loop is
    // a no-op on capacity hits and re-allocates only on growth.
    // Net for a K-block entry: 2 allocations instead of 2K. The OOM
    // seams (`CompressedReserve`, `ScratchReserve`) still fire via
    // `seam_check!` on every `try_reserve_*` call because the
    // macro runs `Ok.and_then(|()| maybe_fail_at(site))` regardless
    // of whether the allocator was actually consulted.
    let mut compressed: Vec<u8> = Vec::new();
    let mut block_out: Vec<u8> = Vec::new();
    // Built on block 0's input, which it then owns: later blocks are read
    // into that same Vec, inside the decoder's cursor.
    let mut decoder: Option<ZlibDecoder<Cursor<Vec<u8>>>> = None;

    // Track the previous block's end so `validate_block_bounds` can
    // enforce monotonic file-order (issue #129) across loop iters.
    let mut prev_abs_end: Option<u64> = None;

    for (i, block) in entry.header().compression_blocks().iter().enumerate() {
        let (abs_start, _abs_end) = validate_block_bounds(
            block,
            i,
            entry.header().offset(),
            payload_start,
            file_size,
            &mut prev_abs_end,
            path,
        )?;

        let input = match decoder.as_mut() {
            Some(reused) => reused.get_mut().get_mut(),
            None => &mut compressed,
        };
        read_compressed_block(file, input, block.len(), abs_start, i, "zlib", path)?;

        // Bound the decoder to the remaining output budget plus one byte.
        // The +1 lets us detect "decompressed more than we expected" without
        // allowing unbounded growth: a zlib bomb that wants to expand past
        // `uncompressed_size` will be cut off at uncompressed_size + 1, then
        // the post-loop length check rejects.
        let remaining = uncompressed_size.saturating_sub(bytes_written);
        let budget = remaining.saturating_add(1);
        // Resetting the entry's decoder for each later block clears its
        // window and buffered input, so no block sees another's bytes; the
        // new cursor starts at the block's first byte.
        if let Some(reused) = decoder.as_mut() {
            let input = std::mem::take(reused.get_mut()).into_inner();
            let _ = reused.reset(Cursor::new(input));
        }
        let decoder = decoder.get_or_insert_with(|| {
            #[cfg(test)]
            ZLIB_DECODERS_BUILT.with(|built| built.update(|n| n + 1));
            ZlibDecoder::new(Cursor::new(std::mem::take(&mut compressed)))
        });
        let mut limited = decoder.take(budget);
        // Per-block decompressed buffer. We can't `write_all` directly
        // into the output writer because we need the full block's
        // decompressed length for the bomb check and the per-block
        // sanity assertion before committing.
        //
        // The previous implementation used `read_to_end`, which grows
        // the Vec infallibly via `Vec::reserve`. Combined with the
        // 8 GiB `MAX_UNCOMPRESSED_ENTRY_BYTES` ceiling on `budget`,
        // that path could OOM-abort on a malicious entry. Instead, we
        // read in fixed-size scratch chunks and `try_reserve` per
        // chunk so the allocation grows fallibly and surfaces as a
        // typed `Decompression` error rather than an
        // `alloc::handle_alloc_error` abort.
        //
        // `clear()` keeps the heap allocation across blocks (#373);
        // first block grows fresh, subsequent blocks reuse capacity.
        block_out.clear();
        let written = loop {
            let n = limited.read(&mut scratch).map_err(|e| {
                let message = e.to_string();
                warn!(
                    path = &*clamp_path(path),
                    block = i,
                    abs_start,
                    error = message.as_str(),
                    "zlib decompress failed"
                );
                PaksmithError::Decompression {
                    path: path.to_string(),
                    offset: abs_start,
                    fault: DecompressionFault::ZlibStreamError {
                        block_index: i,
                        kind: e.kind(),
                        message,
                    },
                }
            })?;
            if n == 0 {
                break block_out.len();
            }
            let scratch_res = block_out.try_reserve(n);
            crate::seams::seam_check!(
                scratch_res,
                crate::testing::oom::SeamSite::Pak(PakSeam::ScratchReserve)
            );
            scratch_res.map_err(|e| {
                // Mirror the warn! at the sibling CompressedBlockReserveFailed
                // site so operators triaging an OOM via the tracing stream
                // see both reserve-failed paths. `already_committed` is the
                // triage signal that distinguishes small-allocator-pressure
                // (failure on the first chunk) from genuine large-entry OOM
                // (failure after gigabytes accumulated).
                warn!(
                    path = &*clamp_path(path),
                    block = i,
                    requested = n,
                    already_committed = block_out.len(),
                    error = ?e,
                    "zlib scratch reservation failed mid-decode"
                );
                PaksmithError::Decompression {
                    path: path.to_string(),
                    offset: abs_start,
                    fault: DecompressionFault::ZlibScratchReserveFailed {
                        block_index: i,
                        requested: n,
                        already_committed: block_out.len(),
                        source: e,
                    },
                }
            })?;
            block_out.extend_from_slice(&scratch[..n]);
        };

        let new_total = bytes_written.saturating_add(written as u64);
        if new_total > uncompressed_size {
            warn!(
                path = &*clamp_path(path),
                block = i,
                actual = new_total,
                uncompressed_size,
                "decompression bomb: block exceeded uncompressed_size"
            );
            return Err(PaksmithError::Decompression {
                path: path.to_string(),
                offset: abs_start,
                fault: DecompressionFault::DecompressionBomb {
                    block_index: i,
                    actual: new_total,
                    claimed_uncompressed: uncompressed_size,
                },
            });
        }

        // Sanity: every block except possibly the last should produce exactly
        // compression_block_size bytes when decompressed.
        if i + 1 < entry.header().compression_blocks().len()
            && written as u64 != u64::from(entry.header().compression_block_size())
        {
            let expected = entry.header().compression_block_size();
            warn!(
                path = &*clamp_path(path),
                block = i,
                written,
                expected,
                "non-final block decompressed to wrong size"
            );
            return Err(PaksmithError::Decompression {
                path: path.to_string(),
                offset: abs_start,
                fault: DecompressionFault::NonFinalBlockSizeMismatch {
                    block_index: i,
                    expected,
                    actual: written as u64,
                },
            });
        }

        // Block validated — commit to the output writer.
        writer.write_all(&block_out)?;
        bytes_written = new_total;
    }

    check_cumulative_size(
        bytes_written,
        uncompressed_size,
        entry.header().offset(),
        path,
    )?;

    Ok(bytes_written)
}

/// Per-block decode budget for one block-codec block: the most output
/// [`codec::decode_block`] may produce, before LZ4 and zstd cap their
/// reservation input-proportionally.
///
/// Non-final blocks are budgeted at `min(remaining, block_size)` —
/// the post-decode guard requires them to produce EXACTLY
/// `compression_block_size`, so a larger buffer could only be dead
/// weight (an eager `remaining`-sized reservation here was R8's
/// memory-discipline finding: block 0 of a multi-block entry would
/// reserve, and for LZ4 zero-fill, up to the whole entry). The FINAL block is
/// budgeted at `remaining` — NOT `min(remaining, block_size)` — the
/// exact mirror of `stream_zlib_to`'s `take(remaining + 1)`: a
/// single-block entry can legitimately declare a
/// `compression_block_size` smaller than `uncompressed_size` (repak
/// decodes that shape everywhere and CUE4Parse on its encoded/v10+
/// path, both via single-block normalization; CUE4Parse's legacy
/// v3-v9 reader has no normalization and rejects it — issue #685),
/// and the v3-v9 inline index applies no parse-time
/// `block_count × block_size` bound that would reject it first.
fn block_codec_budget(remaining: u64, block_size: u64, is_final: bool) -> u64 {
    if is_final {
        remaining
    } else {
        remaining.min(block_size)
    }
}

/// Stream the payload of `entry`, compressed as `codec` blocks, from
/// `file` to `writer`, decompressed. Returns the number of decompressed
/// bytes written.
///
/// UE pak LZ4 payloads are independent RAW LZ4 blocks (no LZ4-frame
/// header, no size prefix) — the block form repak writes via
/// `lz4_flex::block::compress` and the CUE4Parse reference decodes
/// (`K4os LZ4Codec.Decode` into a caller-sized buffer). The reader
/// derives each block's decompressed size: every block except the
/// last inflates to exactly `compression_block_size`; the last takes
/// the remainder of `uncompressed_size`. See
/// `docs/formats/compression/lz4.md`. Issue #636. A Zstd block is one
/// or more whole zstd frames with nothing after the last, and a Gzip
/// block is one gzip member, with any bytes after it ignored.
///
/// Buffer discipline mirrors [`stream_zlib_to`] (#373): one
/// compressed-input buffer and one decompressed-output buffer,
/// hoisted and capacity-reused across blocks, with each block's output
/// buffered whole. [`codec::decode_block`] decodes each block within
/// its budget (`block_codec_budget`: `min(remaining,
/// compression_block_size)` for non-final blocks, the entry's remaining
/// output, within the 8 GiB `MAX_UNCOMPRESSED_ENTRY_BYTES` cap, for the
/// final block): LZ4 and zstd into one reservation, capped further at
/// `compressed_len × 255` and `compressed_len × 32768`, and gzip into a
/// buffer that grows as the block decodes, to at most a byte past the
/// budget. Output past the budget fails to decode (surfaced as
/// [`DecompressionFault::Lz4DecodeError`] or
/// [`DecompressionFault::BlockDecodeFailed`]), so over-expansion can
/// never grow the buffer past the per-block budget, or a byte past it
/// for gzip.
#[allow(clippy::too_many_lines)] // bounded by per-block error-reporting, mirroring stream_zlib_to
fn stream_block_codec_to<R: Read + Seek>(
    file: &mut R,
    codec: Codec,
    entry: &PakIndexEntry,
    file_size: u64,
    payload_start: u64,
    version: PakVersion,
    writer: &mut dyn Write,
) -> crate::Result<u64> {
    let path = entry.filename();

    require_relative_chunk_offsets(version)?;
    let label = codec.label();

    let uncompressed_size = entry.header().uncompressed_size();
    let block_size = u64::from(entry.header().compression_block_size());
    let mut bytes_written: u64 = 0;

    // Hoisted per-block buffers (#373): `clear()` keeps capacity, so
    // a K-block entry pays 2 allocations, not 2K.
    let mut compressed: Vec<u8> = Vec::new();
    let mut block_out: Vec<u8> = Vec::new();

    let mut prev_abs_end: Option<u64> = None;

    for (i, block) in entry.header().compression_blocks().iter().enumerate() {
        let (abs_start, _abs_end) = validate_block_bounds(
            block,
            i,
            entry.header().offset(),
            payload_start,
            file_size,
            &mut prev_abs_end,
            path,
        )?;

        let block_len = block.len();
        read_compressed_block(file, &mut compressed, block_len, abs_start, i, label, path)?;

        // Decode budget for THIS block — see `block_codec_budget` for
        // the non-final/final split and its rationale. A crafted
        // entry with excess blocks yields budget 0 for the extras
        // (remaining is exhausted): a content-carrying extra fails to
        // decode against its 0-byte bound (`Lz4DecodeError` or
        // `BlockDecodeFailed`), a zero-output non-final extra dies at
        // the block-size check below (0 != block_size), and while a
        // single TRAILING zero-output block (such as a one-byte LZ4
        // block `0x00`-`0x0F` or an empty zstd frame) does decode Ok
        // into an empty buffer, it produces no bytes — output stays exactly
        // the declared `uncompressed_size` via
        // `check_cumulative_size`.
        let remaining = uncompressed_size.saturating_sub(bytes_written);
        let is_final = i + 1 == entry.header().compression_blocks().len();
        let budget = block_codec_budget(remaining, block_size, is_final);

        let reserve = |reserved: Result<(), _>, requested| {
            crate::seams::seam_check!(
                reserved,
                crate::testing::oom::SeamSite::Pak(match codec {
                    Codec::Lz4 => PakSeam::Lz4OutputReserve,
                    Codec::Zstd => PakSeam::BlockOutputReserve,
                    Codec::Gzip => PakSeam::BlockGrowReserve,
                })
            );
            reserved.map_err(|source| {
                warn!(
                    path = &*clamp_path(path),
                    block = i,
                    requested,
                    error = ?source,
                    "{label} output reservation failed"
                );
                PaksmithError::Decompression {
                    path: path.to_string(),
                    offset: abs_start,
                    fault: match codec {
                        Codec::Lz4 => DecompressionFault::Lz4OutputReserveFailed {
                            block_index: i,
                            requested,
                            source,
                        },
                        Codec::Zstd | Codec::Gzip => DecompressionFault::BlockOutputReserveFailed {
                            codec: label,
                            block_index: i,
                            requested,
                            source,
                        },
                    },
                }
            })
        };
        block_out.clear();
        codec::decode_block(codec, &compressed, &mut block_out, budget, reserve).map_err(|e| {
            match e {
                // 32-bit-only: `value` is the DERIVED allocation bound
                // (`min(budget, block_len × the codec's ratio)`), not a raw
                // wire field.
                // The narrow can only fail for the FINAL block: a non-final
                // budget is capped by `compression_block_size`, a u32 that
                // always fits a 32-bit usize, so a failing bound always
                // derives from the `uncompressed_size` claim — `field` names
                // that. Unreachable on 64-bit (budget ≤ the 8 GiB entry cap).
                CodecError::BoundExceedsPlatformUsize(bound) => PaksmithError::InvalidIndex {
                    fault: IndexParseFault::U64ExceedsPlatformUsize {
                        field: WireField::UncompressedSize,
                        value: bound,
                        path: Some(path.to_string()),
                    },
                },
                CodecError::Reserve(e) => e,
                CodecError::Decode(message) => {
                    warn!(
                        path = &*clamp_path(path),
                        block = i,
                        abs_start,
                        error = message.as_str(),
                        "{label} decompress failed"
                    );
                    PaksmithError::Decompression {
                        path: path.to_string(),
                        offset: abs_start,
                        fault: match codec {
                            Codec::Lz4 => DecompressionFault::Lz4DecodeError {
                                block_index: i,
                                message,
                            },
                            Codec::Zstd | Codec::Gzip => DecompressionFault::BlockDecodeFailed {
                                codec: label,
                                block_index: i,
                                message,
                            },
                        },
                    }
                }
                CodecError::ContextUnavailable => {
                    warn!(
                        path = &*clamp_path(path),
                        block = i,
                        "{label} decoder context unavailable"
                    );
                    PaksmithError::Decompression {
                        path: path.to_string(),
                        offset: abs_start,
                        fault: DecompressionFault::BlockContextUnavailable {
                            codec: label,
                            block_index: i,
                        },
                    }
                }
            }
        })?;
        let produced = block_out.len();

        // Sanity: every block except possibly the last must produce
        // exactly compression_block_size bytes — same invariant and
        // fault as the zlib path.
        if !is_final && produced as u64 != block_size {
            let expected = entry.header().compression_block_size();
            warn!(
                path = &*clamp_path(path),
                block = i,
                produced,
                expected,
                "non-final {label} block decompressed to wrong size"
            );
            return Err(PaksmithError::Decompression {
                path: path.to_string(),
                offset: abs_start,
                fault: DecompressionFault::NonFinalBlockSizeMismatch {
                    block_index: i,
                    expected,
                    actual: produced as u64,
                },
            });
        }

        // Block validated — commit exactly the produced bytes.
        writer.write_all(&block_out)?;
        bytes_written = bytes_written.saturating_add(produced as u64);
    }

    check_cumulative_size(
        bytes_written,
        uncompressed_size,
        entry.header().offset(),
        path,
    )?;

    Ok(bytes_written)
}

/// Default scratch-buffer size for streaming SHA1 computation. Sized to
/// match `BufReader`'s default capacity so we don't fragment reads against
/// the underlying buffered reader. Stack-allocated by callers as
/// `[0u8; HASH_BUFFER_BYTES]` (8 KiB is well within any reasonable stack
/// limit; neither `verify_index` nor `verify_entry` recurses).
const HASH_BUFFER_BYTES: usize = 8 * 1024;

/// Outcome of a single SHA1 verification call.
///
/// Marked `#[must_use]` because the variants distinguish "verified" from
/// "skipped because we couldn't check" — silently dropping the value with
/// `let _ = reader.verify_entry(p);` defeats the purpose of opt-in
/// verification. Marked `#[non_exhaustive]` because future variants
/// (e.g., `SkippedUnsupportedCompression`) are plausible follow-up work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "VerifyOutcome distinguishes Verified from Skipped — \
              check the variant or use VerifyStats::is_fully_verified"]
#[non_exhaustive]
pub enum VerifyOutcome {
    /// Hash was computed and matched the stored value.
    Verified,
    /// Nothing was hashed because the INDEX offered no claim to check:
    /// its record carries no hash field (v10+ bit-packed entries — the
    /// in-data record still stores one, but verification reads the index
    /// header), or the field is all zeros in an archive whose own index
    /// hash is likewise zero. (A zeroed field in an archive that DOES
    /// claim integrity is not this outcome — it raises
    /// [`PaksmithError::IntegrityStripped`].)
    SkippedNoHash,
    /// RETIRED (#634): has NO producer as of encrypted-entry keyless
    /// verification — the stored SHA1 covers the on-disk ciphertext, so
    /// encrypted entries verify by hashing that ciphertext directly
    /// (method-agnostically, since verify never decompresses) rather than
    /// skipping. Retained (the enum is `#[non_exhaustive]`, and
    /// [`VerifyStats::entries_skipped_encrypted`] still reports its count,
    /// pinned at 0) for API stability. Never produced by
    /// [`PakReader::verify_index`] either.
    SkippedEncrypted,
}

/// Per-region verification state for the v10+ encoded-index regions
/// (full directory index and optional path hash index).
///
/// Distinct from [`VerifyOutcome`] because regions can be `NotPresent`
/// (pre-v10 archives have no FDI/PHI; PHI is also optional in v10+),
/// whereas `VerifyOutcome` always describes a region that exists.
/// `#[non_exhaustive]` for forward-compat with future region kinds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegionVerifyState {
    /// Region not present in this archive. Pre-v10 archives have no
    /// FDI or PHI; v10+ archives may omit the PHI. The default for
    /// `VerifyStats` so legacy callers see the natural value before
    /// [`PakReader::verify`] populates per-region state.
    #[default]
    NotPresent,
    /// Region's hash slot is all zeros in an archive whose own index
    /// hash is likewise zero — no claim to check, so the region bytes
    /// were not hashed. (A zeroed slot under a non-zero index hash
    /// raises [`PaksmithError::IntegrityStripped`] instead.) Counts
    /// against [`VerifyStats::is_fully_verified`].
    SkippedNoHash,
    /// Region bytes were hashed and matched the stored SHA1.
    Verified,
}

/// Structured report from [`PakReader::verify`], which
/// [`ContainerReader::verify_archive`] returns through the trait: counts
/// of what was actually hashed vs skipped, so callers can distinguish
/// "fully verified" from "verification ran but skipped some entries we
/// couldn't check."
///
/// Marked `#[non_exhaustive]` to allow future fields (e.g., a count of
/// entries with detected I/O errors during partial-archive recovery)
/// without breaking downstream pattern-matchers. Fields are `pub(crate)`
/// — external callers read counts via the named accessors below
/// ([`Self::index_verified`], [`Self::entries_verified`], etc.) and
/// the high-level helper [`Self::is_fully_verified`]. This keeps the
/// struct's internal representation free to change (e.g., split a
/// counter into per-reason buckets) without breaking downstream
/// consumers.
///
/// The entry counts are per path: paths that share one index record count
/// once each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifyStats {
    pub(crate) index_verified: bool,
    pub(crate) index_skipped_no_hash: bool,
    /// V10+ full-directory-index region state. `NotPresent` for v3-v9
    /// archives. Issue #86.
    pub(crate) fdi: RegionVerifyState,
    /// V10+ path-hash-index region state. `NotPresent` for v3-v9 and
    /// for v10+ archives without a PHI. Issue #86.
    pub(crate) phi: RegionVerifyState,
    pub(crate) entries_verified: usize,
    pub(crate) entries_skipped_no_hash: usize,
    pub(crate) entries_skipped_encrypted: usize,
    pub(crate) integrity: IntegritySurvey,
}

impl VerifyStats {
    /// True iff the index hash was computed and matched.
    pub fn index_verified(&self) -> bool {
        self.index_verified
    }

    /// True iff the index had no recorded hash (zeroed slot, accepted
    /// as a no-integrity-claim signal rather than a tampering one).
    pub fn index_skipped_no_hash(&self) -> bool {
        self.index_skipped_no_hash
    }

    /// V10+ full-directory-index region verification state. Returns
    /// [`RegionVerifyState::NotPresent`] for pre-v10 archives. Issue
    /// #86: the FDI region's bytes live at an arbitrary file offset
    /// outside the main-index byte range, with an independent SHA1
    /// slot in the main-index header. Pre-fix, the slot was discarded.
    pub fn fdi(&self) -> RegionVerifyState {
        self.fdi
    }

    /// V10+ path-hash-index region verification state. Returns
    /// [`RegionVerifyState::NotPresent`] for pre-v10 archives and for
    /// v10+ archives whose main-index header recorded
    /// `has_path_hash_index = false`.
    pub fn phi(&self) -> RegionVerifyState {
        self.phi
    }

    /// Number of entries whose hash was computed and matched.
    pub fn entries_verified(&self) -> usize {
        self.entries_verified
    }

    /// Number of entries skipped because there was no claim to check:
    /// the stored SHA1 was all zeros AND the archive records no
    /// integrity claim either, or the entry was a v10+ encoded record
    /// (which omits SHA1 from the wire format). A zeroed hash alone is
    /// NOT sufficient — under a claiming archive it is
    /// [`PaksmithError::IntegrityStripped`], not a skip.
    /// [`Self::integrity`] splits it into its two [`EntryIntegrity`]
    /// states.
    pub fn entries_skipped_no_hash(&self) -> usize {
        self.entries_skipped_no_hash
    }

    /// RETIRED counter (#634): always 0 now that encrypted entries verify
    /// keylessly (the stored SHA1 covers the on-disk ciphertext). Retained
    /// for API stability; see [`VerifyOutcome::SkippedEncrypted`].
    pub fn entries_skipped_encrypted(&self) -> usize {
        self.entries_skipped_encrypted
    }

    /// Number of entries skipped for any reason (no-hash + encrypted).
    /// Sum of [`Self::entries_skipped_no_hash`] and
    /// [`Self::entries_skipped_encrypted`]. Convenience for callers
    /// that only care about the total skip count rather than the
    /// reason — e.g., the post-verify warn log in [`PakReader::verify`]
    /// and downstream "did anything get skipped?" predicates.
    pub fn total_skipped_entries(&self) -> usize {
        self.entries_skipped_no_hash + self.entries_skipped_encrypted
    }

    /// How many entries were in each [`EntryIntegrity`] state. A verify
    /// that fails returns no survey, but folding
    /// [`ContainerReader::entry_integrity`] over
    /// [`ContainerReader::entries`] gives the same one without a verify.
    ///
    /// On a report from an `Ok` verify:
    /// - `claim()` equals [`Self::entries_verified`];
    /// - `skipped_no_hash()`, which is `not_in_index()` plus `no_claim()`,
    ///   equals [`Self::entries_skipped_no_hash`];
    /// - `stripped()` is 0, since a stripped entry fails the verify.
    ///
    /// So what the survey adds to the report is that split of the skips,
    /// and its [`IntegritySurvey::mixes_hash_presence`] holds exactly
    /// when both `entries_verified()` and `entries_skipped_no_hash()` are
    /// non-zero.
    pub fn integrity(&self) -> IntegritySurvey {
        self.integrity
    }

    /// True iff every byte the verifier could see was hashed and matched.
    /// Use this in security-sensitive contexts where any `SkippedNoHash`
    /// outcome should be treated as a potential downgrade attack on the
    /// stored hash slot: for an archive you control end-to-end, you know
    /// whether integrity was recorded, so a skip you did not expect is
    /// worth investigating.
    ///
    /// Since #634, per-entry-encrypted entries verify keylessly (they no
    /// longer count as skips), so a fully-encrypted archive whose stored
    /// hashes all match now reports `true` here — where it previously
    /// reported `false` on the retired `SkippedEncrypted` skip.
    ///
    /// Equivalent to manually checking that the index was verified, no
    /// entries were skipped for either reason, and at least one entry was
    /// actually hashed. The "at least one entry" requirement defends
    /// against the empty-but-hashed-shell substitution attack: an
    /// attacker who replaces a populated archive with a zero-entry
    /// archive whose index correctly hashes still fails this check.
    ///
    /// **PHI ↔ FDI consistency (issue #131):** for v10+ archives
    /// with a PHI region, `is_fully_verified() == true` now also
    /// implies that every PHI `(fnv64(path) → encoded_offset)` entry
    /// is claimed by one FDI file record and holds that record's
    /// `encoded_offset`, and that only a file whose `encoded_offset`
    /// is `i32::MIN` may have no entry. The cross-check fires at
    /// `PakReader::open` time — any disagreement surfaces as
    /// `IndexParseFault::PhiFdiInconsistency` before this accessor
    /// is reachable. Pre-#131 the gap was a documented caveat: an
    /// attacker who rewrote the PHI's stored SHA-1 could redirect
    /// a known hash to a different offset without triggering any
    /// signal. That cross-check is now load-bearing at open time.
    ///
    /// A v10+ pak whose records are all encoded fails this, having no
    /// entry hash in its index. So does one whose every hashed record was
    /// re-encoded, and [`Self::integrity`] can't tell the two apart.
    pub fn is_fully_verified(&self) -> bool {
        // Region state passes if Verified or NotPresent — the latter
        // is the legitimate "no FDI/PHI in this archive" case for
        // pre-v10 archives and for v10+ archives without a PHI.
        // SkippedNoHash counts against full verification, same as
        // the main index's `index_skipped_no_hash`.
        let fdi_ok = matches!(
            self.fdi,
            RegionVerifyState::Verified | RegionVerifyState::NotPresent
        );
        let phi_ok = matches!(
            self.phi,
            RegionVerifyState::Verified | RegionVerifyState::NotPresent
        );
        self.index_verified
            && !self.index_skipped_no_hash
            && fdi_ok
            && phi_ok
            && self.entries_skipped_no_hash == 0
            && self.entries_skipped_encrypted == 0
            && self.entries_verified > 0
    }
}

/// Reduce per-region verify outcomes to a single conservative
/// `VerifyOutcome` for the back-compat return value of
/// [`PakReader::verify_index`]. The pre-#86 method returned only the
/// main-index outcome; post-fix, `verify_index` covers all three
/// regions and the conservative outcome is the "worst" state
/// observed across them — anything less than `Verified` from any
/// region wins, because any non-Verified state means full coverage
/// wasn't achieved.
///
/// `HashMismatch` / `IntegrityStripped` don't appear here: those
/// short-circuit as `Err` before this function is reached, so the
/// inputs are always `Ok` variants.
///
/// The per-region match is exhaustive (no `_` arm) so that any
/// future variant added to `VerifyOutcome` (it's `#[non_exhaustive]`
/// — e.g. the documented `SkippedUnsupportedCompression` candidate)
/// fails the build here rather than silently laundering into
/// `Verified`. That's the exact silent-tamper-gap shape #86 fixed
/// for the regions themselves; the same discipline must apply to
/// the outcome reducer.
fn combine_index_outcomes(
    main: VerifyOutcome,
    fdi: Option<VerifyOutcome>,
    phi: Option<VerifyOutcome>,
) -> VerifyOutcome {
    let reduce = |o: VerifyOutcome| match o {
        VerifyOutcome::Verified => VerifyOutcome::Verified,
        VerifyOutcome::SkippedNoHash => VerifyOutcome::SkippedNoHash,
        VerifyOutcome::SkippedEncrypted => VerifyOutcome::SkippedEncrypted,
    };
    let prefer_worse = |a: VerifyOutcome, b: VerifyOutcome| match (a, b) {
        (VerifyOutcome::Verified, other) | (other, VerifyOutcome::Verified) => other,
        // Any non-Verified beats Verified; among non-Verified states
        // the choice is arbitrary (callers should consult VerifyStats
        // for per-region detail). Pick `a` for determinism.
        (a, _) => a,
    };
    let mut worst = reduce(main);
    if let Some(o) = fdi {
        worst = prefer_worse(worst, reduce(o));
    }
    if let Some(o) = phi {
        worst = prefer_worse(worst, reduce(o));
    }
    worst
}

/// SHA1 digest of a contiguous in-memory byte slice. The single-slice
/// counterpart to [`sha1_of_reader`] (which streams `len` bytes through a
/// scratch buffer) — used where the bytes are already resident, e.g. a
/// decrypted index region in [`PakReader::verify_region`] /
/// [`PakReader::verify_main_index_region`].
fn sha1_of_bytes(bytes: &[u8]) -> Sha1Digest {
    let mut hasher = Sha1::new();
    hasher.update(bytes);
    Sha1Digest::from(<[u8; 20]>::from(hasher.finalize()))
}

/// Read exactly `len` bytes from `reader` and return the SHA1 digest.
/// `buf` is the caller-owned scratch buffer — fixed-size at
/// [`HASH_BUFFER_BYTES`] so an empty buffer is structurally
/// unrepresentable (issue #45). Reusing one buffer across calls
/// avoids reallocating per invocation in the multi-block hashing path.
fn sha1_of_reader<R: Read>(
    reader: &mut R,
    len: u64,
    buf: &mut [u8; HASH_BUFFER_BYTES],
) -> crate::Result<Sha1Digest> {
    let mut hasher = Sha1::new();
    feed_hasher(&mut hasher, reader, len, buf)?;
    Ok(Sha1Digest::from(<[u8; 20]>::from(hasher.finalize())))
}

/// Append exactly `len` bytes from `reader` into the running `hasher`,
/// using `buf` as the per-iteration scratch buffer. Caller owns `buf`
/// so multi-call sequences (e.g., per-block hashing in
/// [`PakReader::verify_entry`]) can amortise its allocation.
///
/// The buffer type is a fixed-size `&mut [u8; HASH_BUFFER_BYTES]`
/// rather than a slice so the empty-buffer case (which would loop
/// forever consuming zero bytes per iteration) is unrepresentable.
/// Pre-PR-#45 this was guarded by a `debug_assert!` that was stripped
/// in release builds — a latent infinite-loop footgun.
fn feed_hasher<R: Read>(
    hasher: &mut Sha1,
    reader: &mut R,
    len: u64,
    buf: &mut [u8; HASH_BUFFER_BYTES],
) -> crate::Result<()> {
    // `buf.len()` rather than the const so the chunk size derives from
    // the buffer's actual capacity. Today they're identical (the type
    // guarantees `buf.len() == HASH_BUFFER_BYTES`), but if the signature
    // is ever generalised to a const-generic `<const N: usize>` the
    // const reference would silently cap at 8 KiB regardless of the
    // passed buffer.
    let mut remaining = len;
    while remaining > 0 {
        // `remaining.min(buf.len() as u64)` is bounded by `buf.len()`
        // (HASH_BUFFER_BYTES = 8192) — safely fits in usize on every
        // supported target. `buf.len() as u64` is a lossless widening
        // (usize ≤ 64 bits) that clippy can't prove without
        // target-cfg analysis.
        #[allow(clippy::cast_possible_truncation)]
        let want = remaining.min(buf.len() as u64) as usize;
        reader.read_exact(&mut buf[..want])?;
        hasher.update(&buf[..want]);
        remaining -= want as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    #[cfg(feature = "__test_utils")]
    use crate::testing::wire::{aliased_v5_pak, append_legacy_index};

    /// The container-generic `entries()` surface must carry the per-entry
    /// details #662 added — record offset, compression-method name, and
    /// the stored SHA-1 field VERBATIM — faithfully from the parsed index.
    ///
    /// Three fixtures, each carrying an arm no other supplies:
    /// `real_v11_compressed` (encoded records, so NO sha1 field — the
    /// absent-hash arm — and Zlib), `real_v9_multi` (inline records with
    /// real hashes, all three uncompressed — the hash and uncompressed
    /// arms), and `real_v11_lz4` (a SECOND compression method, so the
    /// method assertion cannot be satisfied by a constant ACROSS
    /// archives). `real_v8b_lz4` would serve for the last equally.
    ///
    /// It says nothing about a mis-lookup WITHIN one archive's pool —
    /// each fixture holds a single compressed entry and the pool is
    /// per-call — which is pinned separately by
    /// `intern_pool_returns_each_methods_own_name_not_the_first`. The
    /// `saw_*` guards make each arm's coverage an assertion, not an
    /// accident of the corpus.
    #[test]
    fn entries_expose_offset_method_and_sha1_from_the_index() {
        // real_v11_lz4.pak is load-bearing, not padding: the others are
        // Zlib-or-uncompressed, so without a SECOND method among the
        // fixtures THIS TEST iterates, the per-entry method assertion
        // cannot tell "this entry's own method" from any fixed one —
        // handing every entry a hardcoded Zlib kept the whole workspace
        // green.
        let fixtures = [
            "real_v11_compressed.pak",
            "real_v9_multi.pak",
            "real_v11_lz4.pak",
        ];
        let mut saw_compressed = false;
        let mut saw_uncompressed = false;
        let mut saw_inline_hash = false;
        let mut saw_absent_hash = false;
        for name in fixtures {
            let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/fixtures")
                .join(name);
            let reader = PakReader::open(&fixture).unwrap();
            let metas: Vec<_> = reader.entries().collect();
            let idx: Vec<_> = reader.index.entries().iter().collect();
            assert_eq!(metas.len(), idx.len(), "{name}");
            for (m, e) in metas.iter().zip(idx.iter()) {
                assert_eq!(
                    m.offset(),
                    Some(e.header().offset()),
                    "{name}: offset must come from the index entry"
                );
                assert_eq!(
                    m.sha1(),
                    e.header().sha1(),
                    "{name}: the stored SHA-1 field must propagate verbatim"
                );
                match e.header().sha1() {
                    Some(_) => saw_inline_hash = true,
                    None => saw_absent_hash = true,
                }
                // Branch on the INDEX's own method, never on
                // `m.is_compressed()`: that flag is the value under test,
                // and a test that branches on it swaps BOTH arms together
                // when the producing comparison flips, leaving every
                // assertion satisfied and both `saw_*` guards set. That is
                // not hypothetical — it let a `!=` -> `==` mutant survive
                // the whole suite. `matches!` cannot co-move with that
                // comparison, so the flag now has an independent oracle.
                let uncompressed =
                    matches!(e.header().compression_method(), CompressionMethod::None);
                assert_eq!(
                    m.is_compressed(),
                    !uncompressed,
                    "{name}: the compressed flag must follow the index's method"
                );
                if uncompressed {
                    saw_uncompressed = true;
                    assert_eq!(
                        m.compression_method_shared(),
                        None,
                        "{name}: uncompressed entries carry no method name"
                    );
                } else {
                    saw_compressed = true;
                    assert_eq!(
                        m.compression_method_shared().as_deref(),
                        Some(e.header().compression_method().display_name().as_ref()),
                        "{name}: compressed entries carry the method's display name"
                    );
                }
            }
        }
        assert!(saw_compressed, "corpus must exercise the compressed arm");
        assert!(
            saw_uncompressed,
            "corpus must exercise the uncompressed arm"
        );
        assert!(
            saw_inline_hash,
            "corpus must exercise inline (hash-carrying) records"
        );
        assert!(
            saw_absent_hash,
            "corpus must exercise encoded (hash-less) records"
        );
    }

    /// `Debug` prints every field, so equal renderings mean the lookup
    /// and `entries()` agree field for field, and so classify alike under
    /// `entry_integrity`. `real_v9_minimal` is the integrity-claiming one.
    #[test]
    fn entry_metadata_agrees_with_entries() {
        assert!(
            PakReader::open(fixture("real_v9_minimal.pak"))
                .unwrap()
                .claims_integrity()
        );
        for name in [
            "real_v11_compressed.pak",
            "real_v9_multi.pak",
            "real_v11_lz4.pak",
            "real_v9_minimal.pak",
        ] {
            let reader = PakReader::open(fixture(name)).unwrap();
            for listed in reader.entries() {
                let found = reader.entry_metadata(listed.path()).unwrap();
                assert_eq!(
                    format!("{found:?}"),
                    format!("{:?}", Some(listed)),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn entry_metadata_misses_are_ok_none() {
        let reader = PakReader::open(fixture("real_v9_multi.pak")).unwrap();
        let path = reader.entries().next().unwrap().path().to_owned();
        let mounted = format!("{}{path}", reader.mount_point());
        for miss in ["no/such/entry", &path.to_uppercase(), &mounted, ""] {
            assert!(reader.entry_metadata(miss).unwrap().is_none(), "{miss:?}");
        }
    }

    /// A lookup is not a read: it charges no budget and finds an entry
    /// that a read without the key would refuse.
    #[test]
    fn entry_metadata_charges_no_read_budget() {
        let reader = PakReader::open(fixture("real_v9_multi.pak"))
            .unwrap()
            .with_read_budget()
            .unwrap();
        let path = reader.entries().next().unwrap().path().to_owned();
        for _ in 0..=MAX_READS_PER_ENTRY {
            assert!(reader.entry_metadata(&path).unwrap().is_some());
        }
        let _ = reader.read_entry(&path).unwrap();

        let keyless = PakReader::open(encrypted_entries_fixture()).unwrap();
        let found = keyless.entry_metadata("test.txt").unwrap().unwrap();
        assert!(found.is_encrypted());
        assert!(keyless.read_entry("test.txt").is_err());
    }

    /// Entries sharing a compression method must share ONE interned
    /// name allocation (#662), not own a copy each. Pointer
    /// equality is the only observable that distinguishes interning
    /// from per-entry `Arc::from`.
    ///
    /// Scope: this fixture's entries are `Zlib`, so what it pins
    /// is that the pool WORKS for a poolable method. Which methods are
    /// poolable — the memory control that keeps a hostile 31-byte FName
    /// from being rendered per entry — is pinned separately by
    /// [`method_name_is_poolable`]'s own tests, because no shipped
    /// fixture carries an unknown method at all.
    #[test]
    fn same_compression_method_shares_one_interned_name() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/minimal_v6.pak");
        let reader = PakReader::open(&fixture).unwrap();
        let names: Vec<_> = reader
            .entries()
            .filter_map(|e| e.compression_method_shared())
            .collect();
        assert!(
            names.len() >= 2,
            "fixture must have >= 2 compressed entries or this is vacuous"
        );
        let first = &names[0];
        for other in &names[1..] {
            assert_eq!(&**first, &**other, "fixture entries share one method");
            assert!(
                std::sync::Arc::ptr_eq(first, other),
                "equal method names must be ONE shared allocation, not copies"
            );
        }
    }

    /// The Stripped/NoClaim context end-to-end (#662): a zeroed
    /// per-entry hash means tampering ONLY under a nonzero footer
    /// `index_hash`. No shipped fixture carries a zeroed entry hash, so
    /// this byte-patches copies of `real_v9_minimal.pak` — search-based
    /// (the stored hash's 20 bytes are the needle), not offset-based, so
    /// the patch survives fixture regeneration.
    ///
    /// Kills two mutants no fixture can reach: a zero-filter regression
    /// in `entries()` (copy (a) must yield `Some(ZERO)` verbatim), and
    /// the `claims_integrity` override falling back to the trait's
    /// `false` default (the unpatched fixture must report `true`; the
    /// zeroed-`index_hash` twin must report `false`).
    ///
    /// It also drives `ContainerReader::entry_integrity` itself over the
    /// two states that differ ONLY in the archive bit: the same
    /// zeroed entry bytes must classify `Stripped` under a claiming
    /// archive and `NoClaim` under a non-claiming one, so a default body
    /// that hardcoded either bit would fail one of them. Without both,
    /// a hardcoded `true` would render every entry of a legitimately
    /// hash-less archive as a tampering accusation and no test would
    /// notice.
    ///
    /// Deliberately NOT `__test_utils`-gated. Its only helper,
    /// `crate::test_patch::zero_needle`, is a `#[cfg(test)]` module of
    /// this crate rather than part of the feature-gated
    /// `crate::testing` surface, so nothing here needs the feature —
    /// and gating it would drop the only end-to-end Stripped/NoClaim
    /// coverage from the package-scoped `cargo test -p paksmith-core`
    /// run.
    #[test]
    fn zeroed_entry_hash_and_archive_bit_classify_end_to_end() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/real_v9_minimal.pak");
        let original = PakReader::open(&fixture).unwrap();
        assert!(
            original.claims_integrity(),
            "v9 fixture carries a nonzero index_hash — pins the trait \
             override against the trait's false default"
        );
        let needle = original
            .entries()
            .next()
            .expect("fixture has an entry")
            .sha1()
            .expect("v9 inline records carry a hash");
        assert!(!needle.is_zero(), "fixture hash must be real");

        // (a) Zero every copy of the stored hash (index + in-data record).
        // Byte variants go through `from_bytes` rather than a tempfile
        // roundtrip — nothing here exercises filesystem behaviour, and
        // `open` would add a TMPDIR dependency this test does not need.
        let mut zeroed_entry = std::fs::read(&fixture).unwrap();
        let hits = crate::test_patch::zero_needle(&mut zeroed_entry, needle.as_bytes());
        assert!(hits >= 1, "the stored hash must occur in the file");

        let stripped_ctx = PakReader::from_bytes(zeroed_entry.clone())
            .expect("open must succeed — only hash slots are patched");
        let stripped_meta = stripped_ctx.entries().next().unwrap();
        assert_eq!(
            stripped_meta.sha1(),
            Some(crate::digest::Sha1Digest::ZERO),
            "a zeroed stored hash must surface VERBATIM, never filtered"
        );
        assert!(
            stripped_ctx.claims_integrity(),
            "index_hash untouched: the archive still claims integrity — \
             the Stripped classification context"
        );
        assert_eq!(
            stripped_ctx.entry_integrity(&stripped_meta),
            crate::container::EntryIntegrity::Stripped,
            "the trait form must supply THIS archive's bit and reach \
             Stripped"
        );

        // (b) Twin: additionally zero the footer index_hash — no
        // archive-level claim, the NoClaim context. The two
        // `entry_integrity` assertions are what make the archive bit
        // load-bearing: identical entry bytes, opposite verdicts, so a
        // hardcoded bit in the trait default cannot satisfy both.
        let mut no_claim = zeroed_entry;
        let hash_range = crate::test_patch::footer_index_hash_range(&no_claim);
        no_claim[hash_range].fill(0);
        let no_claim_ctx = PakReader::from_bytes(no_claim).unwrap();
        assert!(
            !no_claim_ctx.claims_integrity(),
            "zeroed index_hash: no archive-level integrity claim"
        );
        let no_claim_meta = no_claim_ctx.entries().next().unwrap();
        assert_eq!(
            no_claim_meta.sha1(),
            Some(crate::digest::Sha1Digest::ZERO),
            "the zeroed entry hash still surfaces verbatim"
        );
        assert_eq!(
            no_claim_ctx.entry_integrity(&no_claim_meta),
            crate::container::EntryIntegrity::NoClaim,
            "same entry bytes, non-claiming archive: NoClaim, not a \
             tampering accusation"
        );
    }

    /// The pool LOOKUP, with more than one row in it (#662).
    ///
    /// No fixture has two distinct compression methods and the pool is
    /// per-`entries()`-call, so nothing fixture-driven ever puts a
    /// second row in a pool — `pool.first()` in place of the `find`
    /// kept the entire workspace green, which would hand every Oodle
    /// entry the name "Zlib" in the Info pane. `entries_expose_...`'s
    /// LZ4 fixture only rules out a CROSS-ARCHIVE constant, so this is
    /// the pin.
    #[test]
    fn intern_pool_returns_each_methods_own_name_not_the_first() {
        let mut pool: Vec<(CompressionMethod, std::sync::Arc<str>)> = Vec::new();
        let zlib = interned_method_name(&mut pool, &CompressionMethod::Zlib);
        let oodle = interned_method_name(&mut pool, &CompressionMethod::Oodle);
        assert_eq!(&*zlib, "Zlib");
        assert_eq!(
            &*oodle, "Oodle",
            "a second method must not get the first's name"
        );
        assert_eq!(pool.len(), 2, "both methods must occupy their own row");

        // Re-asking for the FIRST method after a second row exists must
        // still find it — a lookup that only ever checks the newest row
        // would pass the assertions above.
        let zlib_again = interned_method_name(&mut pool, &CompressionMethod::Zlib);
        assert_eq!(&*zlib_again, "Zlib");
        assert!(
            std::sync::Arc::ptr_eq(&zlib, &zlib_again),
            "a repeat lookup must share the existing allocation, not add a row"
        );
        assert_eq!(pool.len(), 2, "a hit must not grow the pool");

        // The bypassed variant never enters the pool, however often it
        // is asked for, and each call gets its own allocation.
        let a = interned_method_name(
            &mut pool,
            &CompressionMethod::Unknown(std::num::NonZeroU32::new(7).unwrap()),
        );
        let b = interned_method_name(
            &mut pool,
            &CompressionMethod::Unknown(std::num::NonZeroU32::new(7).unwrap()),
        );
        assert_eq!(&*a, "unknown (id/slot 7)");
        assert_eq!(pool.len(), 2, "the bypassed variant must not be pooled");
        assert!(
            !std::sync::Arc::ptr_eq(&a, &b),
            "bypass means a fresh allocation per call, by design"
        );
    }

    /// Both directions of the intern/bypass split (#662). No
    /// fixture carries an unknown method, so the split is decided by
    /// unit tests alone; this is the only place the `UnknownByName`
    /// half is pinned (the sibling
    /// `intern_pool_returns_each_methods_own_name_not_the_first` also
    /// covers the `Unknown(n)` bypass, from the pool's side):
    ///
    /// - `UnknownByName` MUST pool (see the predicate's doc for the
    ///   bound). It is the variant whose ~200-byte escaped rendering a
    ///   crafted pak would otherwise duplicate across ten million
    ///   entries. Excluding it (the plausible tidy — both variants read
    ///   as "unknown") is what this arm forbids.
    /// - `Unknown(n)` MUST NOT pool. `n` is the entry's own wire field,
    ///   so pooling grows a `Vec` per distinct id and scans it linearly
    ///   per entry.
    #[test]
    fn only_entry_supplied_unknown_ids_bypass_the_intern_pool() {
        for m in [
            CompressionMethod::None,
            CompressionMethod::Zlib,
            CompressionMethod::Gzip,
            CompressionMethod::Oodle,
            CompressionMethod::Zstd,
            CompressionMethod::Lz4,
            CompressionMethod::UnknownByName("LZMA".to_string()),
        ] {
            assert!(
                method_name_is_poolable(&m),
                "{m:?} comes from a bounded namespace and must pool"
            );
        }
        assert!(
            !method_name_is_poolable(&CompressionMethod::Unknown(
                std::num::NonZeroU32::new(7).unwrap()
            )),
            "an entry-supplied id is unbounded and must bypass the pool"
        );
    }

    #[test]
    fn pak_decode_route_classifies_every_method() {
        let unknown_id = std::num::NonZeroU32::new(7).unwrap();
        for (method, route) in [
            (CompressionMethod::None, PakDecodeRoute::Stored),
            (
                CompressionMethod::Zlib,
                PakDecodeRoute::Compressed(PakCodec::Zlib),
            ),
            (
                CompressionMethod::Lz4,
                PakDecodeRoute::Compressed(PakCodec::Block(Codec::Lz4)),
            ),
            (
                CompressionMethod::Gzip,
                PakDecodeRoute::Compressed(PakCodec::Block(Codec::Gzip)),
            ),
            (CompressionMethod::Oodle, PakDecodeRoute::Undecodable),
            (
                CompressionMethod::Zstd,
                PakDecodeRoute::Compressed(PakCodec::Block(Codec::Zstd)),
            ),
            (
                CompressionMethod::Unknown(unknown_id),
                PakDecodeRoute::Unknown,
            ),
            (
                CompressionMethod::UnknownByName("LZMA".to_string()),
                PakDecodeRoute::Unknown,
            ),
        ] {
            assert_eq!(pak_decode_route(&method), route, "{method:?}");
        }
    }

    /// Non-final blocks are budgeted at `min(remaining, block_size)`
    /// — the memory-discipline half of `block_codec_budget` (#636 R8):
    /// block 0 of a large entry must NOT be budgeted at the whole
    /// remaining output.
    #[test]
    fn block_codec_budget_bounds_non_final_by_block_size() {
        assert_eq!(block_codec_budget(8_000_000, 65_536, false), 65_536);
    }

    /// A non-final block past the declared total (excess-block shape)
    /// is budgeted at the exhausted remainder, not `block_size`.
    #[test]
    fn block_codec_budget_non_final_exhausted_remainder_wins() {
        assert_eq!(block_codec_budget(100, 65_536, false), 100);
    }

    /// The FINAL block is budgeted at `remaining` even when the
    /// declared `compression_block_size` is smaller — the
    /// reference-compatible single-block shape (#685). A
    /// `min(remaining, block_size)` regression here reintroduces the
    /// R7 rejection bug.
    #[test]
    fn block_codec_budget_final_block_takes_full_remaining() {
        assert_eq!(block_codec_budget(300, 128, true), 300);
    }

    /// The `locked()` helper recovers from a poisoned mutex
    /// via `PoisonError::into_inner`. The safety contract is "every
    /// caller MUST seek before its first read" — encoded in production
    /// by every existing call site. Pin that poisoning the mutex (by
    /// panicking while holding the guard) doesn't break subsequent
    /// reads: the high-level `read_entry` path seeks unconditionally
    /// via `open_entry_into`, so it must return correct bytes against
    /// the pre-poison baseline.
    ///
    /// This test lives in `pak/mod.rs` (not `tests/pak_integration.rs`)
    /// because `locked()` is private to the module; integration tests
    /// can't reach it. Poisoning via a real public API would require
    /// triggering a panic inside a `locked()`-guarded read path, which
    /// is brittle to wire up — direct access is the cleaner route.
    #[test]
    fn locked_recovers_from_poisoned_mutex() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/real_v11_minimal.pak");
        let reader = Arc::new(PakReader::open(&fixture).unwrap());
        let path = reader.entries().next().unwrap().path.clone();
        let expected = reader.read_entry(&path).unwrap();

        // Poison the mutex: spawn a thread that acquires the guard
        // then panics. After joining, the mutex is in PoisonError
        // state; `Mutex::lock()` would return `Err(PoisonError)`
        // forever after, but `locked()` recovers via `into_inner`.
        let r2 = Arc::clone(&reader);
        let handle = std::thread::spawn(move || {
            let _guard = r2.locked();
            panic!("deliberately poison the mutex for test");
        });
        let join_result = handle.join();
        assert!(
            join_result.is_err(),
            "poisoning thread must panic to set the mutex's poison flag"
        );

        // Verify the mutex is actually poisoned now — guards against
        // a future change where Mutex stops being poisonable (e.g.,
        // if we ever switched to parking_lot's non-poisoning Mutex).
        assert!(
            reader.reader.is_poisoned(),
            "mutex should be poisoned after the thread panic"
        );

        // The post-poison read must succeed and return bytes-identical
        // output to the pre-poison baseline. If `locked()` propagated
        // the poison via `unwrap()` instead of `unwrap_or_else(into_inner)`,
        // this would panic. If the safety contract were violated (some
        // caller skipped the pre-read seek), the cursor would be at
        // wherever the panicked thread left off and the read would
        // return wrong bytes.
        let actual = reader.read_entry(&path).unwrap();
        assert_eq!(
            actual, expected,
            "read_entry after poison must return bytes-identical output to pre-poison baseline"
        );
    }

    /// Issue #278 (deferred from #235): direct coverage of the
    /// `OffsetPastFileSizeKind::EntryHeaderOffset` safety-net branch in
    /// `check_entry_offset`, both as a read reaches it from `check_read`
    /// and as `open_entry_into` makes it again, through a direct call of
    /// `stream_entry_to` past `check_read`.
    ///
    /// That branch is structurally unreachable from
    /// `PakReader::open` — the open-time `payload_end > file_size`
    /// check fires first for any entry with `wire_size > 0`
    /// (universally true; minimum 50 bytes for V8A). The indirect
    /// proxy test `open_rejects_index_offset_past_eof` in
    /// `pak_integration.rs` confirms the `offset == file_size` case
    /// surfaces as `PayloadEndBounds`, NOT `EntryHeaderOffset`.
    ///
    /// Shrinks `file_size` to the first entry's offset to trip the
    /// check at its boundary. Without the safety-net branch, the read
    /// would surface as a later bounds fault from `check_read`, and the
    /// direct call as one from the streamer, not as `EntryHeaderOffset`.
    #[test]
    fn entry_header_offset_branch_fires_when_file_size_shrunk_post_open() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/real_v11_minimal.pak");
        let mut reader = PakReader::open(&fixture).unwrap();

        // Snapshot the first entry's path + offset BEFORE the
        // mutation, releasing the borrow on `reader.index` so the
        // subsequent `&mut reader.file_size` write is allowed.
        let (path, offset) = {
            let entry = reader
                .index
                .entries()
                .iter()
                .next()
                .expect("real_v11_minimal.pak must have ≥ 1 entry");
            (entry.filename().to_owned(), entry.header().offset())
        };

        // Hit the `>=` inclusive-comparator boundary exactly:
        // setting `file_size = offset` makes `offset >= file_size`
        // true via equality, the boundary the safety-net branch is
        // designed to catch.
        reader.file_size = offset;

        let err = reader
            .read_entry(&path)
            .expect_err("safety-net branch must reject the post-mutation read");
        // Pin both struct fields explicitly (not via `..`) so a
        // future field-swap at the construction site
        // (mod.rs:966-968) is caught here. Both fields should equal
        // the snapshot `offset` because the mutation made them so.
        match &err {
            PaksmithError::InvalidIndex {
                fault:
                    IndexParseFault::OffsetPastFileSize {
                        kind:
                            OffsetPastFileSizeKind::EntryHeaderOffset {
                                entry_offset,
                                file_size_max,
                            },
                        ..
                    },
            } => {
                assert_eq!(
                    *entry_offset, offset,
                    "entry_offset field must echo the snapshot"
                );
                assert_eq!(
                    *file_size_max, offset,
                    "file_size_max field must echo the post-mutation file_size"
                );
            }
            other => panic!(
                "expected typed OffsetPastFileSize::EntryHeaderOffset (NOT Io::UnexpectedEof, \
                 NOT PayloadEndBounds); got: {other:?}"
            ),
        }
        let entry = reader.index_entry(&path).unwrap();
        let start = offset + entry.header().wire_size();
        let direct = reader
            .stream_entry_to(entry, start, &mut Vec::new())
            .unwrap_err();
        assert_eq!(format!("{direct:?}"), format!("{err:?}"));
    }

    /// Issue #45 contract pin: `feed_hasher` and `sha1_of_reader` take
    /// `&mut [u8; HASH_BUFFER_BYTES]` — a fixed-size array reference —
    /// so the empty-buffer case is structurally unrepresentable.
    /// Pre-fix the buffer was `&mut [u8]` and an empty buffer would
    /// loop forever consuming zero bytes per iteration; the only
    /// guard was a `debug_assert!` stripped in release builds.
    ///
    /// This test passes by *compiling*: the buffer must be exactly
    /// `[u8; HASH_BUFFER_BYTES]` to be accepted. The body pins the
    /// canonical SHA1 of the lowercase pangram (no trailing period)
    /// so a future regression in `feed_hasher` — e.g., an off-by-one
    /// in the read loop, or a wrong slice bound — fails here rather
    /// than silently producing the wrong digest.
    ///
    /// The expected digest is hardcoded rather than computed via
    /// `Sha1::digest(payload)` deliberately. If the `sha1` crate
    /// shipped a regression, both `feed_hasher` and `Sha1::digest`
    /// would call the same broken update/finalize path and produce
    /// matching wrong digests — the pin against the well-known
    /// public test vector catches that class of dependency
    /// regression.
    #[test]
    fn feed_hasher_pins_canonical_sha1_for_pangram() {
        let mut buf = [0u8; HASH_BUFFER_BYTES];
        let mut hasher = Sha1::new();
        let payload = b"the quick brown fox jumps over the lazy dog";
        let mut reader: &[u8] = payload;
        feed_hasher(&mut hasher, &mut reader, payload.len() as u64, &mut buf).unwrap();
        let actual: [u8; 20] = hasher.finalize().into();
        assert_eq!(
            Sha1Digest::from(actual).to_string(),
            "16312751ef9307c3fd1afbcb993cdc80464ba0f1",
            "feed_hasher must produce the canonical SHA1 digest"
        );
    }

    /// `feed_hasher` with `len: 0` must not invoke `read` on the
    /// reader at all. Pre-PR-#45 the implementation looped while
    /// `remaining > 0` — correct shape — but the test only verified
    /// the resulting digest matched the empty-input SHA1. That same
    /// digest would also be produced if the loop entered once,
    /// called `read_exact(&mut buf[..0])` (which is a no-op
    /// `Ok(())`), and then exited; the test wouldn't catch a
    /// regression that did exactly that.
    ///
    /// `PoisonReader` panics on any `read` call, so this test fails
    /// loudly on any future code that touches the reader when
    /// `len == 0`.
    #[test]
    fn feed_hasher_zero_length_does_not_call_read() {
        struct PoisonReader;
        impl Read for PoisonReader {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                panic!("feed_hasher must not call read() when len == 0");
            }
        }
        let mut buf = [0u8; HASH_BUFFER_BYTES];
        let mut hasher = Sha1::new();
        feed_hasher(&mut hasher, &mut PoisonReader, 0, &mut buf).unwrap();
        // SHA1 of the empty input — canonical reference value.
        let actual: [u8; 20] = hasher.finalize().into();
        assert_eq!(
            Sha1Digest::from(actual).to_string(),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
    }

    /// `feed_hasher` must correctly handle payloads larger than
    /// `HASH_BUFFER_BYTES` — i.e., the multi-iteration loop branch.
    /// Pre-fix coverage: the existing pangram test (43 bytes) and the
    /// integration tests against real fixtures (variable-size) both
    /// fit in a single iteration, leaving the
    /// `remaining > buf.len()` boundary untested directly. A future
    /// off-by-one in `remaining -= want as u64` (e.g., an accidental
    /// `+=`, or `remaining -= want as u64 - 1`) would slip past the
    /// short-payload tests but corrupt multi-block hashes.
    ///
    /// Uses `Sha1::digest(payload)` as the oracle — independent
    /// computation against the same input is the right shape for
    /// catching feed_hasher-specific bugs (off-by-one, wrong slice
    /// bound). The dependency-regression class is covered by the
    /// hardcoded-digest pin in
    /// `feed_hasher_pins_canonical_sha1_for_pangram`.
    #[test]
    fn feed_hasher_handles_multi_iteration_payloads() {
        // 3 full iterations + 17-byte remainder — exercises both the
        // full-buffer chunk branch and the partial-final-chunk branch.
        let payload_len = HASH_BUFFER_BYTES * 3 + 17;
        // `i % 251` is in `0..251` — fits in u8 by construction.
        #[allow(clippy::cast_possible_truncation)]
        let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
        let mut buf = [0u8; HASH_BUFFER_BYTES];
        let mut hasher = Sha1::new();
        let mut reader: &[u8] = &payload;
        feed_hasher(&mut hasher, &mut reader, payload.len() as u64, &mut buf).unwrap();
        let actual: [u8; 20] = hasher.finalize().into();
        let expected: [u8; 20] = Sha1::digest(&payload).into();
        assert_eq!(
            actual, expected,
            "multi-iteration feed_hasher digest must match independent Sha1::digest oracle"
        );
    }

    /// F4 (security hardening): `PakReader::open` emits a
    /// `tracing::warn!` when the pak path resolves through a symbolic
    /// link, but still opens the file successfully. The warn is the
    /// defense-in-depth surface that lets operators detect symlink-
    /// based redirection; the non-rejection keeps current user-local
    /// CLI workflows working (Phase 4+ daemon mode is expected to
    /// escalate to opt-in rejection).
    ///
    /// Unix-only: Windows symlinks require Developer Mode or admin
    /// privileges to create, so the test would flake in CI.
    #[cfg(unix)]
    #[test]
    #[tracing_test::traced_test]
    fn open_warns_on_symlink_then_succeeds() {
        use crate::untrusted::test_support::lines_free_of_raw_controls;

        let real = fixture("real_v11_minimal.pak");
        let tmp = tempfile::tempdir().expect("create tempdir");
        let link = tmp.path().join("L\u{9b}\u{202e}link.pak");
        std::os::unix::fs::symlink(&real, &link).expect("create symlink");

        let reader = PakReader::open(&link).expect("open via symlink should succeed");
        // Sanity-check the open actually returned a working reader.
        assert!(
            reader.entries().count() > 0,
            "symlink-opened reader should have entries"
        );

        assert!(
            logs_contain("opening pak via symbolic link"),
            "expected symlink warn token in captured logs"
        );
        // No raw control from the link's name reaches the warning.
        assert!(logs_contain("L\\u{9b}\\u{202e}link.pak"));
        logs_assert(lines_free_of_raw_controls("opening pak via symbolic link"));
    }

    /// The `pak_open` span records the archive path as an escaped string:
    /// a file name carrying C1 and bidi controls reaches the log with
    /// neither raw.
    #[test]
    #[tracing_test::traced_test]
    fn pak_open_span_escapes_a_hostile_file_name() {
        use crate::untrusted::test_support::lines_free_of_raw_controls;

        let tmp = tempfile::tempdir().expect("create tempdir");
        let hostile = tmp.path().join("C\u{9b}\u{202e}x.pak");
        let _ = std::fs::copy(fixture("real_v11_minimal.pak"), &hostile).expect("copy fixture");

        let _reader = PakReader::open(&hostile).expect("open should succeed");

        logs_assert(lines_free_of_raw_controls("C\\u{9b}\\u{202e}x.pak"));
    }

    /// F4 (security hardening): the warn must NOT fire on a plain
    /// (non-symlink) path — that would spam operator logs for every
    /// list call.
    #[test]
    #[tracing_test::traced_test]
    fn open_does_not_warn_on_regular_file() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/real_v11_minimal.pak");
        let _reader = PakReader::open(&fixture).expect("open should succeed");
        assert!(
            !logs_contain("opening pak via symbolic link"),
            "regular-file open should not emit the symlink warn"
        );
    }

    fn assert_not_a_regular_file(err: &PaksmithError) {
        let PaksmithError::Io(e) = err else {
            panic!("{err:?}");
        };
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
        assert!(e.to_string().ends_with("is not a regular file"), "{e}");
    }

    #[test]
    fn open_and_the_footer_probe_refuse_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert_not_a_regular_file(&PakReader::open(dir.path()).unwrap_err());
        assert_not_a_regular_file(&PakReader::read_footer_guid(dir.path()).unwrap_err());
    }

    /// `open`'s error for the FIFO `fifo`. A reader blocked in the open is
    /// released by opening the FIFO for writing, so a regression fails
    /// rather than hangs.
    #[cfg(unix)]
    fn open_error_without_blocking<T: Send + 'static>(
        fifo: &Path,
        open: fn(&Path) -> crate::Result<T>,
    ) -> PaksmithError {
        let (tx, rx) = std::sync::mpsc::channel();
        let path = fifo.to_path_buf();
        let _ = std::thread::spawn(move || tx.send(open(&path).err()));
        let Ok(err) = rx.recv_timeout(std::time::Duration::from_secs(10)) else {
            let _ = std::fs::OpenOptions::new().write(true).open(fifo);
            panic!("blocked opening a FIFO");
        };
        err.expect("a FIFO must not open")
    }

    #[cfg(unix)]
    #[test]
    fn open_and_the_footer_probe_refuse_a_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("f.pak");
        crate::regular_file::test_support::make_fifo(&fifo);
        assert_not_a_regular_file(&open_error_without_blocking(&fifo, |p| PakReader::open(p)));
        assert_not_a_regular_file(&open_error_without_blocking(&fifo, |p| {
            PakReader::read_footer_guid(p)
        }));
    }

    /// A failed reservation logs its `TryReserveError` with `?`, rather than
    /// first formatting it into a new `String` on the path that just failed
    /// to allocate.
    #[cfg(feature = "__test_utils")]
    #[test]
    #[tracing_test::traced_test]
    fn reservation_failures_log_the_error_lazily() {
        use crate::testing::oom::{SeamSite, arm_at};
        use crate::untrusted::test_support::lines_carrying;

        for (seam, pak, message) in [
            (
                PakSeam::CompressedReserve,
                "real_v11_compressed.pak",
                "zlib block reservation failed",
            ),
            (
                PakSeam::ScratchReserve,
                "real_v11_compressed.pak",
                "zlib scratch reservation failed mid-decode",
            ),
            (
                PakSeam::Lz4OutputReserve,
                "real_v11_lz4.pak",
                "lz4 output reservation failed",
            ),
        ] {
            let reader = PakReader::open(fixture(pak)).expect("open fixture");
            let _guard = arm_at(SeamSite::Pak(seam), 0);
            assert!(
                reader.read_entry("Content/Compressed.uasset").is_err(),
                "{seam:?}"
            );
            logs_assert(lines_carrying(message, "error=TryReserveError"));
        }
    }

    /// `stream_zlib_to`'s returned `u64` must equal the decompressed
    /// byte count (== `entry.uncompressed_size()`). Pinned at the
    /// `paksmith-core` unit-test boundary (not just via the
    /// `read_entry_to_returns_exact_bytes_written` integration test
    /// in `paksmith-core-tests`) so the invariant is exercised by the
    /// default `cargo test` runner that excludes `paksmith-core-tests`
    /// from `default-members`. Catches mutants that short-circuit
    /// the function body to a constant return value (`Ok(0)`,
    /// `Ok(1)`, etc.) — those produce the wrong count even though
    /// the writer ends up empty, which an integration test in another
    /// crate wouldn't credit, since cargo-mutants runs only the mutated
    /// package's tests.
    #[test]
    fn stream_zlib_to_returns_exact_uncompressed_size() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/real_v8b_compressed.pak");
        let reader = PakReader::open(&fixture).expect("open compressed fixture");
        let path = "Content/Compressed.uasset";
        let entry = reader.index_entry(path).expect("compressed entry present");
        let uncompressed_size = entry.header().uncompressed_size();
        assert!(
            uncompressed_size > 0,
            "fixture invariant: compressed entry is non-empty"
        );
        let mut buf: Vec<u8> = Vec::new();
        let written = reader
            .read_entry_to(path, &mut buf)
            .expect("read_entry_to(compressed) must succeed");
        assert_eq!(
            written, uncompressed_size,
            "returned u64 must equal entry.uncompressed_size()"
        );
        assert_eq!(
            usize::try_from(written).expect("test fixture fits in usize"),
            buf.len(),
            "returned u64 must equal bytes actually written to the writer"
        );
    }

    /// `stream_zlib_to` rejects pre-v5 (absolute-offset) versions at its
    /// version guard, and lets v5+ (entry-relative) through. In-source so
    /// cargo-mutants covers it — the integration-crate
    /// `read_zlib_rejects_pre_v5_compressed_entry` isn't run by
    /// cargo-mutants (it runs only the mutated package's tests), which let
    /// the `<
    /// RelativeChunkOffsets` boundary drift to `==`/`<=` unnoticed (#637
    /// review). `stream_zlib_to` takes `version` as a plain arg, so we drive
    /// the boundary directly against a real (v8b, entry-relative) compressed
    /// entry by overriding the version.
    #[test]
    fn stream_zlib_to_version_boundary_rejects_pre_v5_only() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/real_v8b_compressed.pak");
        let reader = PakReader::open(&fixture).expect("open compressed fixture");
        let path = "Content/Compressed.uasset";
        let entry = reader.index_entry(path).expect("compressed entry present");
        // Derive `payload_start` exactly as the production read path does
        // (PR #691), through `check_read`.
        let payload_start = reader
            .check_read(entry)
            .expect("v8b entry passes check_read");
        let file_size = std::fs::metadata(&fixture).expect("stat fixture").len();

        // Pre-v5 (v3, v4): absolute-offset blocks are unimplemented — reject
        // with `UnsupportedVersion` before touching the blocks. Kills the
        // `<`→`==` mutant (which would let v3/v4 fall through).
        for v in [
            PakVersion::CompressionEncryption,
            PakVersion::IndexEncryption,
        ] {
            let mut file = std::fs::File::open(&fixture).expect("reopen fixture");
            let mut sink: Vec<u8> = Vec::new();
            let err = stream_zlib_to(&mut file, entry, file_size, payload_start, v, &mut sink)
                .expect_err("pre-v5 zlib must be rejected");
            assert!(
                matches!(err, PaksmithError::UnsupportedVersion { version } if version == v.wire_version()),
                "pre-v5 ({v:?}) must reject as UnsupportedVersion, got {err:?}"
            );
        }

        // v5 (RelativeChunkOffsets): the v8b entry's blocks ARE entry-relative,
        // so v5 dispatch passes the guard and decompresses to the full
        // uncompressed size. Asserting success (not merely "not rejected")
        // proves the v5 path actually works, and still kills the `<`→`<=`
        // mutant — which would reject v5 with `UnsupportedVersion` instead.
        let mut file = std::fs::File::open(&fixture).expect("reopen fixture");
        let mut sink: Vec<u8> = Vec::new();
        let written = stream_zlib_to(
            &mut file,
            entry,
            file_size,
            payload_start,
            PakVersion::RelativeChunkOffsets,
            &mut sink,
        )
        .expect("v5 (entry-relative) must pass the guard and decompress");
        assert_eq!(
            written,
            entry.header().uncompressed_size(),
            "v5 must decompress the v8b entry to its full uncompressed size"
        );
        assert_eq!(
            u64::try_from(sink.len()).expect("fits u64"),
            written,
            "bytes written to the sink must equal the returned count"
        );
    }

    /// `stream_block_codec_to` refuses pre-v5 versions itself, behind
    /// `check_read`, as `stream_zlib_to` does, and lets v5 through. Driven
    /// directly on a v8b LZ4 entry, whose blocks are entry-relative, under
    /// each version.
    #[test]
    fn stream_block_codec_to_version_boundary_rejects_pre_v5_only() {
        let path = "Content/Compressed.uasset";
        let reader = PakReader::open(fixture("real_v8b_lz4.pak")).unwrap();
        let entry = reader.index_entry(path).unwrap();
        let payload_start = reader.check_read(entry).unwrap();
        let read = |version| {
            let mut file = std::fs::File::open(fixture("real_v8b_lz4.pak")).unwrap();
            let mut sink = Vec::new();
            let streamed = stream_block_codec_to(
                &mut file,
                Codec::Lz4,
                entry,
                reader.file_size,
                payload_start,
                version,
                &mut sink,
            );
            streamed.map(|written| (written, sink.len()))
        };
        for v in [
            PakVersion::CompressionEncryption,
            PakVersion::IndexEncryption,
        ] {
            let err = read(v).unwrap_err();
            assert!(
                matches!(err, PaksmithError::UnsupportedVersion { version } if version == v.wire_version()),
                "{v:?}: {err:?}"
            );
        }
        let size = entry.header().uncompressed_size();
        let read = read(PakVersion::RelativeChunkOffsets).unwrap();
        assert_eq!(read, (size, usize::try_from(size).unwrap()));
    }

    /// `check_compressed_payload` refuses a pre-v5 entry of either codec,
    /// and passes the same entry at v5.
    #[test]
    fn check_compressed_payload_refuses_pre_v5_for_every_codec() {
        const PATH: &str = "Content/Compressed.uasset";
        for (name, method) in [
            ("real_v8b_compressed.pak", CompressionMethod::Zlib),
            ("real_v8b_lz4.pak", CompressionMethod::Lz4),
        ] {
            let reader = PakReader::open(fixture(name)).unwrap();
            let entry = reader.index_entry(PATH).unwrap();
            assert_eq!(entry.header().compression_method(), &method);
            let start = reader.check_read(entry).unwrap();
            let check = |version| {
                check_compressed_payload(entry.header(), start, reader.file_size, version, PATH)
            };
            assert!(check(PakVersion::RelativeChunkOffsets).is_ok(), "{name}");
            let err = check(PakVersion::IndexEncryption).unwrap_err();
            assert!(
                matches!(err, PaksmithError::UnsupportedVersion { version: 4 }),
                "{name}: {err:?}"
            );
        }
    }

    // ---- LZ4 pak-entry decompression (#636) ----
    //
    // Fixtures are repak-written (`lz4_flex::block::compress` — raw
    // LZ4 blocks, no size prefix), the same block form the CUE4Parse
    // reference decodes (`K4os LZ4Codec.Decode` into a caller-sized
    // buffer). Each block decompresses to exactly
    // `compression_block_size` bytes; the last takes the remainder
    // of `uncompressed_size`.

    /// The compressible payload fixture-gen writes into every
    /// `*_compressed.pak` / `*_lz4.pak` entry: 256 `'A'` bytes.
    /// Content equality against this constant makes the round-trip
    /// byte-exact against the repak oracle, not just size-exact.
    const LZ4_FIXTURE_PAYLOAD_LEN: usize = 256;

    #[test]
    fn open_and_entry_read_emit_operation_spans() {
        // #665: the SPEC-named operation boundaries emit tracing spans. The
        // recorder is thread-local, so nothing leaks into parallel tests.
        let rec = crate::test_spans::SpanRecorder::capture_until(
            || {
                let reader = PakReader::open(fixture("real_v8b_lz4.pak")).expect("open fixture");
                let mut buf: Vec<u8> = Vec::new();
                let _ = reader
                    .read_entry_to("Content/Compressed.uasset", &mut buf)
                    .expect("read_entry_to");
                let _ = reader
                    .read_entry("Content/Compressed.uasset")
                    .expect("read_entry");
            },
            |r| r.count("pak_open") == 1 && r.count("entry_read") == 2,
        );
        assert!(
            rec.names().contains(&"pak_open"),
            "opening a pak must emit the pak_open span; got {:?}",
            rec.names()
        );
        assert!(
            rec.field("pak_open", "path")
                .is_some_and(|p| p.contains("real_v8b_lz4.pak")),
            "pak_open carries the archive path"
        );
        assert_eq!(rec.count("pak_open"), 1, "exactly one span per open");
        assert_eq!(
            rec.field("pak_open", "keyed").as_deref(),
            Some("false"),
            "pak_open records whether a key was supplied — key PRESENCE, not \
             whether the archive is actually encrypted (a supported flow opens \
             an unencrypted pak with a key)"
        );
        assert_eq!(
            rec.count("entry_read"),
            2,
            "both entry-read trait methods emit the entry_read span"
        );
        assert!(
            rec.field("entry_read", "path")
                .is_some_and(|p| p.contains("Compressed.uasset")),
            "entry_read carries the entry path"
        );
    }

    #[test]
    fn reader_based_package_parse_emits_package_read() {
        // #665: the span sits on `read_from_inner`, the one body EVERY parse
        // entry point reaches — an earlier revision put it on `read_from_with`
        // and no production path (CLI inspect/extract, GUI, all of which use
        // the reader forms) ever emitted it. The fixture's entry is not a
        // parseable package; that is fine — the span is entered before the
        // parse can fail, so the Err path pins placement just as well. The
        // entry_read spans asserted below are PRECEDING SIBLINGS of
        // package_read (the reader form does its container reads before
        // calling the inner); the recorder records creation order only and
        // cannot observe nesting.
        let rec = crate::test_spans::SpanRecorder::capture_until(
            || {
                let reader: std::sync::Arc<dyn crate::container::ContainerReader> =
                    crate::container::open(&fixture("real_v8b_lz4.pak"), None).expect("open");
                let _ = crate::asset::Package::read_from_reader(
                    &reader,
                    "Content/Compressed.uasset",
                    None,
                );
            },
            |r| r.count("package_read") == 1 && r.count("entry_read") >= 2,
        );
        assert_eq!(
            rec.count("package_read"),
            1,
            "the reader-based parse path must emit exactly one package_read; got {:?}",
            rec.names()
        );
        assert_eq!(
            rec.field("package_read", "asset_path").as_deref(),
            Some("Content/Compressed.uasset")
        );
        assert!(
            rec.count("entry_read") >= 2,
            "the uasset read and the uexp companion probe each emit entry_read \
             (as siblings preceding package_read)"
        );
    }

    #[test]
    fn keyed_file_open_emits_one_pak_open_with_the_real_path() {
        // #665: the fourth open door. `open_with_key` routes through
        // `open_inner`, NOT `from_reader_with_key`, so its span carries the
        // filesystem path — and exactly one span, like every other door.
        let rec = crate::test_spans::SpanRecorder::capture_until(
            || {
                let _ = PakReader::open_with_key(
                    encrypted_entries_fixture(),
                    AesKey::new(FIXTURE_AES_KEY),
                )
                .expect("open_with_key");
            },
            |r| r.count("pak_open") == 1,
        );
        assert_eq!(rec.count("pak_open"), 1, "exactly one span per open");
        assert!(
            rec.field("pak_open", "path")
                .is_some_and(|p| p.contains(".pak")),
            "the keyed file door carries the real path, not <reader>"
        );
        assert_eq!(rec.field("pak_open", "keyed").as_deref(), Some("true"));
    }

    #[test]
    fn keyed_byte_source_open_emits_pak_open_keyed() {
        // #665: `from_reader_with_key` is the keyed byte-source door — keyed
        // as in "a key was supplied", not "the archive is encrypted"; the
        // fixture here happens to be encrypted, but the field records key
        // PRESENCE. One of only two sites asserting `keyed = true`; without
        // this test, stripping the attribute (or flipping the hardcoded
        // field) leaves the byte-source door unpinned.
        let rec = crate::test_spans::SpanRecorder::capture_until(
            || {
                let bytes = std::fs::read(encrypted_entries_fixture()).expect("read fixture");
                let _ = PakReader::from_reader_with_key(
                    std::io::Cursor::new(bytes),
                    AesKey::new(FIXTURE_AES_KEY),
                )
                .expect("from_reader_with_key");
            },
            |r| r.count("pak_open") == 1,
        );
        assert!(
            rec.names().contains(&"pak_open"),
            "a keyed byte-source open must emit pak_open; got {:?}",
            rec.names()
        );
        assert_eq!(rec.count("pak_open"), 1, "exactly one span per open");
        assert_eq!(rec.field("pak_open", "path").as_deref(), Some("<reader>"));
        assert_eq!(rec.field("pak_open", "keyed").as_deref(), Some("true"));
    }

    #[test]
    fn byte_source_open_emits_pak_open() {
        // #665: `from_bytes`/`from_reader` are the documented public entry
        // points for mmap/network byte sources; they must not be invisible to
        // span-based profiling just because no path exists.
        let rec = crate::test_spans::SpanRecorder::capture_until(
            || {
                let bytes = std::fs::read(fixture("real_v8b_lz4.pak")).expect("read fixture");
                let _ = PakReader::from_bytes(bytes).expect("from_bytes");
            },
            |r| r.count("pak_open") == 1,
        );
        assert!(
            rec.names().contains(&"pak_open"),
            "a byte-source open must emit pak_open; got {:?}",
            rec.names()
        );
        assert_eq!(rec.count("pak_open"), 1, "exactly one span per open");
        assert_eq!(rec.field("pak_open", "path").as_deref(), Some("<reader>"));
        assert_eq!(rec.field("pak_open", "keyed").as_deref(), Some("false"));
    }

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../tests/fixtures/{name}"))
    }

    #[test]
    fn read_lz4_entry_round_trips_v11() {
        let reader = PakReader::open(fixture("real_v11_lz4.pak")).expect("open lz4 fixture");
        let path = "Content/Compressed.uasset";
        let entry = reader.index_entry(path).expect("lz4 entry present");
        assert!(
            matches!(entry.header().compression_method(), CompressionMethod::Lz4),
            "fixture invariant: entry is LZ4-compressed, got {:?}",
            entry.header().compression_method()
        );
        let mut buf: Vec<u8> = Vec::new();
        let written = reader
            .read_entry_to(path, &mut buf)
            .expect("read_entry_to(lz4) must succeed");
        assert_eq!(written, entry.header().uncompressed_size());
        assert_eq!(
            buf,
            vec![b'A'; LZ4_FIXTURE_PAYLOAD_LEN],
            "decompressed content must be byte-exact against the repak-written payload"
        );
    }

    #[test]
    fn read_lz4_entry_round_trips_v8b() {
        // v8b = earliest 5-slot/u32-index FName-table layout (v8a's
        // 4-slot/u8-index variant is exercised by the zlib corpus's
        // real_v8a_compressed.pak; slot resolution is method-agnostic
        // upstream of the decoder).
        let reader = PakReader::open(fixture("real_v8b_lz4.pak")).expect("open lz4 fixture");
        let path = "Content/Compressed.uasset";
        let mut buf: Vec<u8> = Vec::new();
        let written = reader
            .read_entry_to(path, &mut buf)
            .expect("read_entry_to(lz4, v8b) must succeed");
        assert_eq!(written, buf.len() as u64);
        assert_eq!(buf, vec![b'A'; LZ4_FIXTURE_PAYLOAD_LEN]);
    }

    #[test]
    fn verify_lz4_entry_no_longer_errors_unsupported() {
        // The v11 fixture uses the v10+ ENCODED directory index, whose
        // compact per-entry encoding carries NO SHA1 field (repak does
        // write a real hash into the legacy in-data record, but the
        // parsed index entry — the one `verify_entry` sees — has none).
        // So verify short-circuits to SkippedNoHash before the method
        // match and cannot reach the hash arm. What it DOES pin: verify
        // on an LZ4 entry returns Ok (the pre-#636 code errored with
        // UnsupportedMethod for LZ4). The hash-arm ROUTING (Lz4 shares
        // the block-walk arm with Zlib) is pinned against a REAL hash by
        // `verify_lz4_entry_v8b_legacy_index_verifies` below (v8b's
        // legacy index does carry the SHA1) and by the synthetic
        // `verify_entry_lz4_succeeds` in paksmith-core-tests.
        let reader = PakReader::open(fixture("real_v11_lz4.pak")).expect("open lz4 fixture");
        let outcome = reader
            .verify_entry("Content/Compressed.uasset")
            .expect("verify_entry(lz4) must succeed");
        assert!(
            matches!(outcome, VerifyOutcome::SkippedNoHash),
            "v10+ encoded index carries no per-entry hash; expected SkippedNoHash, got {outcome:?}"
        );
    }

    #[test]
    fn verify_lz4_entry_v8b_legacy_index_verifies() {
        // The v8b fixture uses the LEGACY directory index, which stores
        // the full FPakEntry — including its real SHA1 — per entry. So
        // verify reaches the hash arm and recomputes the digest over the
        // on-disk compressed LZ4 block bytes. This is an end-to-end
        // cross-check that paksmith's entry hashing matches repak's over
        // real repak-written blocks: the outcome is Verified, NOT
        // SkippedNoHash, proving the LZ4 method routes through the
        // block-walk hash arm on a REAL (non-zero) stored hash.
        let reader = PakReader::open(fixture("real_v8b_lz4.pak")).expect("open lz4 fixture");
        let outcome = reader
            .verify_entry("Content/Compressed.uasset")
            .expect("verify_entry(lz4, v8b) must succeed");
        assert!(
            matches!(outcome, VerifyOutcome::Verified),
            "v8b legacy index carries a real SHA1; expected Verified, got {outcome:?}"
        );
    }

    #[test]
    fn read_lz4_entry_rejects_corrupt_block() {
        // Overwrite the FIRST byte of the compressed block (the LZ4
        // token) — structural corruption the decoder must reject
        // with a typed Decompression fault, never a panic. NOTE: raw
        // LZ4 blocks carry NO checksum, so a flip in literal DATA can
        // decode "successfully" to wrong bytes — content integrity is
        // the entry SHA1's job (see docs/formats/compression/lz4.md).
        // The block's absolute start is derived from the parsed index
        // rather than hardcoded, so fixture regeneration can't
        // silently move the target into the in-data header (which
        // would trip the index-mismatch guard instead).
        let pristine = PakReader::open(fixture("real_v11_lz4.pak")).expect("open pristine fixture");
        let entry = pristine
            .index_entry("Content/Compressed.uasset")
            .expect("entry present");
        let block0 = &entry.header().compression_blocks()[0];
        let target = usize::try_from(entry.header().offset() + block0.start())
            .expect("fixture offsets fit usize");
        drop(pristine);
        let original = std::fs::read(fixture("real_v11_lz4.pak")).expect("read fixture");
        let mut corrupted = original.clone();
        corrupted[target] = 0xFF; // token demanding more input than the block holds
        let dir = tempfile::tempdir().expect("create tempdir");
        let corrupt_path = dir.path().join("corrupt_v11_lz4.pak");
        std::fs::write(&corrupt_path, &corrupted).expect("write corrupt copy");
        let reader =
            PakReader::open(&corrupt_path).expect("index parses (corruption is in payload)");
        let mut buf: Vec<u8> = Vec::new();
        let result = reader.read_entry_to("Content/Compressed.uasset", &mut buf);
        match result {
            // Must be a DECODE-level fault from inside the LZ4 path —
            // an UnsupportedMethod here would mean the dispatch never
            // reached the decoder at all.
            Err(PaksmithError::Decompression { fault, .. })
                if !matches!(fault, DecompressionFault::UnsupportedMethod { .. }) => {}
            other => panic!(
                "expected a decode-level Decompression fault on a corrupt LZ4 block, got {other:?}"
            ),
        }
        // `dir` (and the corrupt copy inside it) is removed on drop.
    }

    // The following synthetic-pak tests exercise the LZ4 path's
    // budget and non-final-block size guards with SYNTHETIC v8b paks.
    // They live in-package (not only in `paksmith-core-tests`) because
    // cargo-mutants scopes each mutant's test run to the mutated
    // package: the cross-crate integration copies do NOT credit
    // mutants in `mod.rs`, so the `is_final` derivation
    // (`i + 1 == len`) and the guard's `produced != block_size`
    // operator survive without these.
    // EVERY test that touches the shared builder MUST be gated on
    // `__test_utils` because `crate::testing::wire` is — an ungated
    // test breaks the no-feature `cargo test -p paksmith-core` build.
    // Wider invocations mask it: feature unification turns
    // `__test_utils` on whenever a crate that enables it (see core's
    // Cargo.toml) is in the resolved graph, including via
    // paksmith-gui's dev-dep in the bare default-members `cargo test`. CI's guard is
    // therefore `-p paksmith-core`-scoped (#636 R8/R9).

    /// Chunk `plaintext` into `block_size` blocks, compress each with
    /// `compress`, and read the entry at `path` of the pak `build` makes
    /// of them back through the production path, asserting the written
    /// size. Returns the decoded bytes alongside the number of blocks
    /// actually assembled, so callers can pin the shape of the entry they
    /// built.
    #[cfg(feature = "__test_utils")]
    fn multi_block_read_back(
        plaintext: &[u8],
        block_size: u32,
        compress: fn(&[u8]) -> Vec<u8>,
        build: fn(&[Vec<u8>], u64, u32) -> Vec<u8>,
        path: &str,
    ) -> (Vec<u8>, usize) {
        let streams: Vec<Vec<u8>> = plaintext
            .chunks(block_size as usize)
            .map(compress)
            .collect();
        let pak = build(&streams, plaintext.len() as u64, block_size);
        let reader = PakReader::from_bytes(pak).expect("synthetic multi-block v8b pak parses");
        let mut out = Vec::new();
        let written = reader
            .read_entry_to(path, &mut out)
            .expect("multi-block round-trip must succeed");
        assert_eq!(written, plaintext.len() as u64);
        (out, streams.len())
    }

    /// A valid multi-block LZ4 entry (two full non-final blocks that
    /// each inflate to EXACTLY `compression_block_size`, plus a short
    /// final block) must round-trip byte-exact. Pins the non-final
    /// guard's `produced != block_size` comparison: a `== block_size`
    /// inversion would reject each valid non-final block and break this
    /// decode.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_lz4_entry_multi_block_round_trips() {
        use crate::testing::wire::{LZ4_SYNTH_PATH, build_v8b_lz4_pak};

        let block_size = 128u32;
        let payload: Vec<u8> = (0..296u32).map(|i| (i % 251) as u8).collect();
        let (out, block_count) = multi_block_read_back(
            &payload,
            block_size,
            lz4_flex::block::compress,
            build_v8b_lz4_pak,
            LZ4_SYNTH_PATH,
        );
        assert_eq!(block_count, 3, "fixture invariant: 2 full + 1 remainder");
        assert_eq!(out, payload, "multi-block decode must be byte-exact");
    }

    /// A single-block entry whose stored `compression_block_size` is
    /// SMALLER than `uncompressed_size`. The v3-v9 inline index has no
    /// parse-time `block_count × block_size` bound, so the shape
    /// reaches the decoder; repak decodes it (`ranges.len() == 1`
    /// normalization — CUE4Parse normalizes only on its encoded/v10+
    /// path and rejects this shape on v3-v9) and the zlib path
    /// decodes it too (its per-block budget is remaining-based, not
    /// `block_size`-bounded). The final block's budget must therefore
    /// be `remaining`, not `min(remaining, block_size)` — issue #685
    /// context, R7 review finding.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_lz4_entry_single_block_smaller_declared_block_size_round_trips() {
        let payload: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
        let stream = lz4_flex::block::compress(&payload);
        // block_size (128) < uncompressed_size (300), one block.
        let pak = crate::testing::wire::build_v8b_lz4_pak(
            std::slice::from_ref(&stream),
            payload.len() as u64,
            128,
        );
        let reader = PakReader::from_bytes(pak).expect("synthetic v8b pak parses");
        let mut out = Vec::new();
        let written = reader
            .read_entry_to(crate::testing::wire::LZ4_SYNTH_PATH, &mut out)
            .expect("single-block entry with an under-declared block_size must decode");
        assert_eq!(written, payload.len() as u64);
        assert_eq!(out, payload, "decode must be byte-exact");
    }

    /// A multi-block entry whose FINAL block carries the excess
    /// (`uncompressed_size > block_count × compression_block_size`,
    /// non-final blocks exact) decodes successfully: the final block's
    /// budget is `remaining`, so the 172-byte overflow fits. This is a
    /// DOCUMENTED divergence from the references (repak/CUE4Parse
    /// bound the final chunk by `compression_block_size` and would
    /// reject this shape) — paksmith is deliberately consistent with
    /// its own zlib path (`take(remaining + 1)`) instead, which
    /// accepts the identical framing. See lz4.md's derivation
    /// section; adversarial-only shape, no real writer emits it.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_lz4_entry_multi_block_final_overflow_decodes() {
        let block_size = 128u32;
        let payload: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
        // Block 0 inflates to exactly block_size (128); the final
        // block carries the remaining 172 (> block_size).
        let streams: Vec<Vec<u8>> = vec![
            lz4_flex::block::compress(&payload[..128]),
            lz4_flex::block::compress(&payload[128..]),
        ];
        let pak =
            crate::testing::wire::build_v8b_lz4_pak(&streams, payload.len() as u64, block_size);
        let reader = PakReader::from_bytes(pak).expect("synthetic v8b pak parses");
        let mut out = Vec::new();
        let written = reader
            .read_entry_to(crate::testing::wire::LZ4_SYNTH_PATH, &mut out)
            .expect("final-block overflow shape must decode (documented lenient divergence)");
        assert_eq!(written, payload.len() as u64);
        assert_eq!(out, payload, "decode must be byte-exact");
    }

    /// A non-final block that inflates to FEWER than
    /// `compression_block_size` bytes must surface
    /// `NonFinalBlockSizeMismatch` at that exact block. Pins the
    /// guard's `!is_final` predicate (derived from `i + 1 == len`): a
    /// mutant that makes the guard never fire would instead surface
    /// the shortfall as a cumulative `SizeUnderrun` — asserting the
    /// EXACT fault (and block index) distinguishes the two and kills
    /// that mutant.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_lz4_entry_short_non_final_block_surfaces_non_final_mismatch() {
        let block_size = 128u32;
        // block0 inflates to 64 (< 128) yet is non-final; block1
        // supplies the remaining 64 of a 192-byte uncompressed size.
        let short = lz4_flex::block::compress(&[b'A'; 64]);
        let tail = lz4_flex::block::compress(&[b'B'; 64]);
        let pak = crate::testing::wire::build_v8b_lz4_pak(&[short, tail], 192, block_size);
        let reader = PakReader::from_bytes(pak).expect("synthetic pak parses");
        let mut out = Vec::new();
        let err = reader
            .read_entry_to(crate::testing::wire::LZ4_SYNTH_PATH, &mut out)
            .expect_err("short non-final block must be rejected");
        assert!(
            matches!(
                err,
                PaksmithError::Decompression {
                    fault: DecompressionFault::NonFinalBlockSizeMismatch { block_index: 0, .. },
                    ..
                }
            ),
            "expected NonFinalBlockSizeMismatch at block 0, got {err:?}"
        );
    }

    /// A single-block entry whose stream inflates to FEWER bytes than
    /// the declared `uncompressed_size` must surface `SizeUnderrun`
    /// from the shared `check_cumulative_size` — the final block has
    /// no exact-size guard, so the post-loop cumulative check is the
    /// only thing standing. Lives in-package (not just the
    /// integration copy) so cargo-mutants credits the
    /// `check_cumulative_size -> Ok(())` gut mutant, which the CI
    /// shard run proved survives on integration coverage alone.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_lz4_entry_short_final_block_surfaces_size_underrun() {
        // Stream decodes to 200 bytes; the entry claims 300.
        let stream = lz4_flex::block::compress(&[b'A'; 200]);
        let pak = crate::testing::wire::build_v8b_lz4_pak(std::slice::from_ref(&stream), 300, 300);
        let reader = PakReader::from_bytes(pak).expect("synthetic pak parses");
        let mut out = Vec::new();
        let err = reader
            .read_entry_to(crate::testing::wire::LZ4_SYNTH_PATH, &mut out)
            .expect_err("short final block must be rejected");
        match &err {
            PaksmithError::Decompression {
                fault: DecompressionFault::SizeUnderrun { actual, expected },
                ..
            } => {
                assert_eq!(*actual, 200, "actual must be the produced byte count");
                assert_eq!(*expected, 300, "expected must be the declared size");
            }
            other => {
                panic!("expected SizeUnderrun {{ actual: 200, expected: 300 }}; got {other:?}")
            }
        }
    }

    /// The mirror direction: a non-final block that inflates PAST
    /// `compression_block_size` dies INSIDE the decoder
    /// (`OutputTooSmall` against the `min(remaining, block_size)`
    /// buffer → `Lz4DecodeError`) — a different fault than the
    /// under-produce direction's post-decode `NonFinalBlockSizeMismatch`
    /// above. Pins the budget's non-final `min` arm (a
    /// `remaining`-sized mutant buffer would decode this block
    /// successfully) and the doc's fault-taxonomy claim (R10 review).
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_lz4_entry_over_producing_non_final_block_rejected() {
        let block_size = 64u32;
        // block0 inflates to 128 (> 64) and is non-final; block1
        // supplies a valid 64-byte tail of a 192-byte total.
        let over = lz4_flex::block::compress(&[b'A'; 128]);
        let tail = lz4_flex::block::compress(&[b'B'; 64]);
        let pak = crate::testing::wire::build_v8b_lz4_pak(&[over, tail], 192, block_size);
        let reader = PakReader::from_bytes(pak).expect("synthetic pak parses");
        let mut out = Vec::new();
        let err = reader
            .read_entry_to(crate::testing::wire::LZ4_SYNTH_PATH, &mut out)
            .expect_err("over-producing non-final block must be rejected");
        assert!(
            matches!(
                err,
                PaksmithError::Decompression {
                    fault: DecompressionFault::Lz4DecodeError { block_index: 0, .. },
                    ..
                }
            ),
            "expected Lz4DecodeError at block 0 (decoder-level OutputTooSmall), got {err:?}"
        );
    }

    /// An empty LZ4 block holds no token to decode, so it fails.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_lz4_entry_empty_block_rejected() {
        let streams = [vec![], lz4_flex::block::compress(b"abcd")];
        let pak = crate::testing::wire::build_v8b_lz4_pak(&streams, 8, 4);
        let reader = PakReader::from_bytes(pak).expect("synthetic pak parses");
        let err = reader
            .read_entry_to(crate::testing::wire::LZ4_SYNTH_PATH, &mut Vec::new())
            .expect_err("an empty block must be rejected");
        assert!(
            matches!(
                err,
                PaksmithError::Decompression {
                    fault: DecompressionFault::Lz4DecodeError { block_index: 0, .. },
                    ..
                }
            ),
            "{err:?}"
        );
    }

    /// Bytes after a block's last literals fail as `Lz4DecodeError` within
    /// the entry's exact budget.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_lz4_entry_trailing_bytes_after_block_rejected() {
        use crate::testing::wire::{LZ4_SYNTH_PATH, build_v8b_lz4_pak};

        let block = lz4_flex::block::compress(b"0123456789ABCDEFGHIJ");
        for after in [&[0x00][..], &[0x01, 0x00], &[0x01, 0x00, 0x00], &block] {
            let pak = build_v8b_lz4_pak(&[[&block, after].concat()], 20, 20);
            let reader = PakReader::from_bytes(pak).expect("synthetic pak parses");
            let err = reader
                .read_entry_to(LZ4_SYNTH_PATH, &mut Vec::new())
                .expect_err("bytes after the block must be rejected");
            assert!(
                matches!(
                    err,
                    PaksmithError::Decompression {
                        fault: DecompressionFault::Lz4DecodeError { block_index: 0, .. },
                        ..
                    }
                ),
                "{after:02X?}: {err:?}"
            );
        }
    }

    // ---- Zlib pak-entry decompression (#848) ----
    // In-package and gated on `__test_utils` for the same reasons as the
    // LZ4 tests above.

    /// Read back the `build_v8b_zlib_pak` entry made of `streams`.
    #[cfg(feature = "__test_utils")]
    fn read_zlib_entry(
        streams: &[Vec<u8>],
        uncompressed_size: u64,
        block_size: u32,
    ) -> crate::Result<Vec<u8>> {
        let pak = crate::testing::wire::build_v8b_zlib_pak(streams, uncompressed_size, block_size);
        let reader = PakReader::from_bytes(pak).expect("synthetic zlib pak parses");
        let mut out = Vec::new();
        let written = reader.read_entry_to(crate::testing::wire::ZLIB_SYNTH_PATH, &mut out)?;
        assert_eq!(written, out.len() as u64);
        Ok(out)
    }

    /// The fault `read_zlib_entry` fails with, after checking that it
    /// points at block `block_index`'s first byte.
    #[cfg(feature = "__test_utils")]
    fn zlib_entry_fault(
        streams: &[Vec<u8>],
        uncompressed_size: u64,
        block_size: u32,
        block_index: usize,
    ) -> DecompressionFault {
        let start = crate::testing::wire::pak_entry_wire_size(streams.len() as u64)
            + streams[..block_index]
                .iter()
                .map(|s| s.len() as u64)
                .sum::<u64>();
        match read_zlib_entry(streams, uncompressed_size, block_size) {
            Err(PaksmithError::Decompression { offset, fault, .. }) => {
                assert_eq!(offset, start, "{fault:?}");
                fault
            }
            other => panic!("expected a decompression fault, got {other:?}"),
        }
    }

    /// The zlib decoders `f` builds on this thread.
    #[cfg(feature = "__test_utils")]
    fn zlib_decoders_built(f: impl FnOnce()) -> u64 {
        let before = ZLIB_DECODERS_BUILT.with(std::cell::Cell::get);
        f();
        ZLIB_DECODERS_BUILT.with(std::cell::Cell::get) - before
    }

    /// An entry with blocks builds one decoder, however many it has (#848).
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_zlib_entry_builds_one_decoder() {
        use crate::testing::bench::zlib_stream;

        let streams: Vec<Vec<u8>> = b"abcdefghij".chunks(4).map(zlib_stream).collect();
        let built = zlib_decoders_built(|| {
            assert_eq!(read_zlib_entry(&streams, 10, 4).unwrap(), b"abcdefghij");
        });
        assert_eq!(built, 1);
    }

    /// No decoder is built before a block has been read: not for an entry
    /// without blocks, nor when block 0's input can't be reserved.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_zlib_entry_builds_no_decoder_before_a_block_is_read() {
        use crate::seams::{PakSeam, SeamSite};
        use crate::testing::bench::zlib_stream;
        use crate::testing::oom::arm_at;

        let built = zlib_decoders_built(|| assert_eq!(read_zlib_entry(&[], 0, 4).unwrap(), b""));
        assert_eq!(built, 0);
        let built = zlib_decoders_built(|| {
            let _guard = arm_at(SeamSite::Pak(PakSeam::CompressedReserve), 0);
            let fault = zlib_entry_fault(&[zlib_stream(b"abcd")], 4, 4, 0);
            assert!(
                matches!(
                    fault,
                    DecompressionFault::CompressedBlockReserveFailed { block_index: 0, .. }
                ),
                "{fault:?}"
            );
        });
        assert_eq!(built, 0);
    }

    /// A block's stream that is cut short, empty or fails its Adler-32 fails
    /// with the inflater's error for that block, first or after a block that
    /// decoded, and so does a later block's stream that reaches back into
    /// the previous block.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_zlib_entry_stream_errors_name_their_block() {
        use std::io::ErrorKind::{InvalidInput, UnexpectedEof};

        use crate::testing::bench::{shared_history_probe, zlib_stream};

        let (abcd, ef) = (zlib_stream(b"abcd"), zlib_stream(b"ef"));
        let cut = |s: &[u8]| s[..s.len() - 1].to_vec();
        let bad_adler = |s: &[u8]| [&s[..s.len() - 1], &[s[s.len() - 1] ^ 1]].concat();
        let (first, reaches_back) = shared_history_probe();
        let history = vec![zlib_stream(&first), reaches_back.to_vec()];
        let eof = (UnexpectedEof, "incomplete deflate stream");
        let corrupt = (InvalidInput, "corrupt deflate stream");
        for (label, streams, size, block_size, block, (kind, message)) in [
            ("cut short", vec![cut(&abcd), ef.clone()], 6, 4, 0, eof),
            ("cut short", vec![abcd.clone(), cut(&ef)], 6, 4, 1, eof),
            ("empty", vec![vec![], ef.clone()], 6, 4, 0, eof),
            ("empty", vec![abcd.clone(), vec![]], 6, 4, 1, eof),
            (
                "bad Adler-32",
                vec![bad_adler(&abcd), ef.clone()],
                6,
                4,
                0,
                corrupt,
            ),
            (
                "bad Adler-32",
                vec![abcd.clone(), bad_adler(&ef)],
                6,
                4,
                1,
                corrupt,
            ),
            ("reaches back", history, 131_075, 131_072, 1, corrupt),
        ] {
            let expected = DecompressionFault::ZlibStreamError {
                block_index: block,
                kind,
                message: message.to_owned(),
            };
            let fault = zlib_entry_fault(&streams, size, block_size, block);
            assert_eq!(fault, expected, "{label} at block {block}");
        }
    }

    /// The size checks fail the block that breaks them, first or later: a
    /// block decoding past the entry's size, which the bomb check reports
    /// even for a non-final block, and a non-final block decoding to
    /// anything but the block size.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_zlib_entry_size_checks_name_their_block() {
        use crate::testing::bench::zlib_stream;

        let (abcd, ef, zeros) = (
            zlib_stream(b"abcd"),
            zlib_stream(b"ef"),
            zlib_stream(&[0; 100]),
        );
        let fault = |streams: &[Vec<u8>], size, block| {
            zlib_entry_fault(streams, size, 4, block).to_string()
        };
        assert_eq!(
            fault(&[zeros.clone(), abcd.clone()], 6, 0),
            "block 0 pushed total to 7 bytes, exceeding uncompressed_size 6"
        );
        assert_eq!(
            fault(&[abcd.clone(), zeros], 6, 1),
            "block 1 pushed total to 7 bytes, exceeding uncompressed_size 6"
        );
        assert_eq!(
            fault(&[ef.clone(), abcd.clone()], 6, 0),
            "non-final block 0 decompressed to 2 bytes, expected 4"
        );
        assert_eq!(
            fault(&[abcd, zlib_stream(b"abcdef"), ef], 12, 1),
            "non-final block 1 decompressed to 6 bytes, expected 4"
        );
    }

    /// `read::ZlibDecoder` hands the inflater a block 32 KiB at a time. Two
    /// one-block entries whose block yields one byte past the entry's size
    /// pin that within a few bytes: a block corrupt at byte 32,768, just
    /// past the first 32 KiB, returns the extra byte first and fails the
    /// bomb check, and one corrupt at byte 32,763, inside it, fails as a
    /// stream error.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_zlib_entry_reads_a_block_32_kib_at_a_time() {
        use crate::testing::bench::zlib_stream_corrupt_after;

        let fault = |empty_blocks| {
            zlib_entry_fault(&[zlib_stream_corrupt_after(empty_blocks)], 10, 10, 0).to_string()
        };
        assert_eq!(
            fault(6_550),
            "block 0 pushed total to 11 bytes, exceeding uncompressed_size 10"
        );
        assert_eq!(fault(6_549), "zlib block 0: corrupt deflate stream");
    }

    /// Bytes after a block's stream are ignored and don't reach the next
    /// block (#848).
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_zlib_entry_ignores_bytes_after_a_blocks_stream() {
        use crate::testing::bench::zlib_stream;

        let mut first = zlib_stream(b"abcd");
        first.extend_from_slice(&[0xEE; 3]);
        let out = read_zlib_entry(&[first, zlib_stream(b"ef")], 6, 4).unwrap();
        assert_eq!(out, b"abcdef");
    }

    /// Pins flate2's miniz backend for an entry's blocks; see
    /// `PRESET_DICTIONARY_HEADER` (#846).
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_zlib_entry_decodes_with_miniz() {
        use crate::testing::bench::PRESET_DICTIONARY_HEADER;

        let fault = zlib_entry_fault(&[PRESET_DICTIONARY_HEADER.to_vec()], 1, 1, 0);
        let expected = DecompressionFault::ZlibStreamError {
            block_index: 0,
            kind: std::io::ErrorKind::InvalidInput,
            message: "corrupt deflate stream".to_owned(),
        };
        assert_eq!(fault, expected);
    }

    /// The documented AES-256 key for the vendored encrypted fixtures
    /// (`crates/paksmith-fixture-gen/src/encryption.rs::FIXTURE_AES_KEY`).
    /// Hardcoded here because `paksmith-core` must NOT depend on
    /// `paksmith-fixture-gen`; mirrored from the fixture-gen constant +
    /// `tests/fixtures/PROVENANCE-encrypted.md`
    /// (hex `94d25bc3aeb420e0be914edc9d5435a1eaab5f2864e09e94019ac205b727a7de`).
    const FIXTURE_AES_KEY: [u8; 32] = [
        0x94, 0xd2, 0x5b, 0xc3, 0xae, 0xb4, 0x20, 0xe0, 0xbe, 0x91, 0x4e, 0xdc, 0x9d, 0x54, 0x35,
        0xa1, 0xea, 0xab, 0x5f, 0x28, 0x64, 0xe0, 0x9e, 0x94, 0x01, 0x9a, 0xc2, 0x05, 0xb7, 0x27,
        0xa7, 0xde,
    ];

    /// Two structurally different wrong keys: a one-bit near miss of
    /// `FIXTURE_AES_KEY` and its bitwise inverse, which differs in every
    /// byte. Derived, not spelled out, so CodeQL's hard-coded-key alert
    /// stays on `FIXTURE_AES_KEY`.
    fn wrong_fixture_keys() -> [[u8; 32]; 2] {
        let mut near_miss = FIXTURE_AES_KEY;
        near_miss[31] ^= 1;
        [near_miss, FIXTURE_AES_KEY.map(|b| !b)]
    }

    /// Path to the encrypted-INDEX fixture (index encrypted, entry data
    /// plaintext — isolates the index-decrypt path).
    fn encrypted_index_fixture() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/real_v8b_encrypted_index.pak")
    }

    /// Happy path: with the correct key, the encrypted index decrypts and
    /// parses, exposing the four known plaintext entries. This is the
    /// oracle for the index-decrypt being byte-correct — a wrong decrypt
    /// would yield garbage that fails the flat-index parser's
    /// magic/bounds checks.
    #[test]
    fn open_with_key_decrypts_index_and_lists_entries() {
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(encrypted_index_fixture(), key)
            .expect("decrypt + parse index");
        let mut paths: Vec<String> = reader.entries().map(|e| e.path().to_string()).collect();
        paths.sort();
        assert_eq!(
            paths,
            vec![
                "directory/nested.txt".to_string(),
                "test.png".to_string(),
                "test.txt".to_string(),
                "zeros.bin".to_string(),
            ],
            "decrypted index must expose the four known fixture entries"
        );
    }

    /// `from_reader_with_key` (the reader-based key entry point, no
    /// filesystem path) decrypts and parses the same fixture from an
    /// in-memory `Cursor`. Exercises the path `open_with_key` doesn't —
    /// the reader entry point directly — and confirms a key threaded
    /// through `from_reader_inner` (not `open_inner`) reaches the decrypt.
    #[test]
    fn from_reader_with_key_decrypts_index() {
        let bytes = std::fs::read(encrypted_index_fixture()).expect("read fixture bytes");
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::from_reader_with_key(std::io::Cursor::new(bytes), key)
            .expect("decrypt + parse index from reader");
        assert_eq!(
            reader.entries().count(),
            4,
            "from_reader_with_key must expose the four fixture entries"
        );
    }

    /// A flat (v3-v9) encrypted index whose LOGICAL `index_size` passes the
    /// footer bound (`index_offset + index_size <= file_size`) but whose
    /// 16-aligned on-disk extent overshoots EOF must surface a typed
    /// `OffsetPastFileSize` (via the shared `checked_aligned_payload_len`),
    /// not a bare `Io(UnexpectedEof)` from `read_exact`. The v10+ region
    /// reads run the same `checked_aligned_payload_len` internally, but
    /// `read_encrypted_index` collapses their faults into `Decryption` at
    /// the open boundary (see `wrong_key_map`); the flat path surfaces the
    /// typed fault directly because its check runs on the plaintext footer
    /// fields, outside that collapse.
    #[test]
    fn flat_encrypted_index_aligned_overshoot_is_offset_past_file_size() {
        let mut bytes = std::fs::read(encrypted_index_fixture()).expect("read fixture bytes");
        let footer_start = crate::test_patch::footer_magic_pos(&bytes);
        let idx_off_pos = footer_start + 8;
        let idx_size_pos = footer_start + 16;
        let index_offset =
            u64::from_le_bytes(bytes[idx_off_pos..idx_off_pos + 8].try_into().unwrap());
        let file_size = bytes.len() as u64;
        // Claim the entire region-through-EOF as the index: index_offset +
        // index_size == file_size (passes the footer bound), but the encrypted
        // region is 16-aligned on disk and the v8b+ footer is 221 bytes
        // (≡ 13 mod 16), so file_size - index_offset ≡ 13 mod 16 → align16
        // overshoots EOF by 3.
        let patched = file_size - index_offset;
        assert_ne!(patched % 16, 0, "test requires a non-16-aligned overshoot");
        bytes[idx_size_pos..idx_size_pos + 8].copy_from_slice(&patched.to_le_bytes());

        let key = AesKey::new(FIXTURE_AES_KEY);
        let err = PakReader::from_reader_with_key(std::io::Cursor::new(bytes), key)
            .expect_err("aligned index extent overshoots EOF");
        match err {
            PaksmithError::InvalidIndex {
                fault: IndexParseFault::OffsetPastFileSize { path, .. },
            } => assert_eq!(
                path, "index",
                "the aligned-overshoot fault must carry a diagnostic region label"
            ),
            other => {
                panic!("aligned-overshoot must surface as typed OffsetPastFileSize, got {other:?}")
            }
        }
    }

    /// Wrong key → decrypted bytes are garbage → the flat-index parser's
    /// magic/bounds checks fail → that parse error is mapped to
    /// `Decryption` (fail-closed), NOT surfaced as an opaque parse fault.
    #[test]
    fn open_with_wrong_key_is_decryption_error() {
        // The wrong-key detector is the index parser rejecting garbage
        // plaintext (the spec's documented parse-as-oracle), so the
        // fail-closed guarantee is probabilistic; pinning it at a single key
        // (paksmith's recurring pinned-answer hazard) would let a detector
        // tuned to that one key slip through. Each must map to
        // `Decryption`, never an empty `Ok` index or an opaque parse error.
        for wrong in wrong_fixture_keys() {
            let err = PakReader::open_with_key(encrypted_index_fixture(), AesKey::new(wrong))
                .expect_err("wrong key must fail");
            assert!(
                matches!(err, PaksmithError::Decryption { .. }),
                "wrong key must fail closed as Decryption, got: {err:?}"
            );
        }
    }

    /// Encrypted index but no key supplied (`open`, which sets
    /// `key: None`) → `Decryption` (unchanged from today's behavior).
    #[test]
    fn open_without_key_on_encrypted_is_decryption_error() {
        let err = PakReader::open(encrypted_index_fixture())
            .expect_err("encrypted index without key must fail");
        assert!(
            matches!(err, PaksmithError::Decryption { .. }),
            "no key on encrypted index must be Decryption, got: {err:?}"
        );
    }

    /// `open_with_key` on a plain (unencrypted) pak must succeed and expose
    /// entries normally — a supplied key that isn't needed must be ignored.
    #[test]
    fn open_with_key_on_unencrypted_pak_succeeds() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/real_v8b_compressed.pak");
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(fixture, key)
            .expect("key-supplied open on unencrypted pak must succeed");
        assert!(
            reader.entries().count() > 0,
            "unencrypted pak opened with key must expose its entries"
        );
    }

    /// `verify_index()` on an encrypted pak must succeed — UE stores
    /// `index_hash` as SHA1 of the **plaintext** (computed before encryption),
    /// so `verify_main_index_region` must decrypt before hashing. This test
    /// empirically confirms the decryption-before-hash path is correct.
    #[test]
    fn verify_index_on_encrypted_pak_returns_verified() {
        // The fixture was produced by UnrealPak and has a non-zero index_hash
        // computed over the plaintext index (UE hashes before encrypting).
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(encrypted_index_fixture(), key)
            .expect("open encrypted fixture for verify_index test");
        let outcome = reader
            .verify_index()
            .expect("verify_index must not error on a valid encrypted fixture with a key");
        assert!(
            matches!(outcome, VerifyOutcome::Verified),
            "verify_index on the UnrealPak encrypted fixture must be Verified \
             (SHA1 of plaintext matches), got: {outcome:?}"
        );
    }

    /// `verify_index()` on an encrypted pak whose footer `index_hash` has been
    /// tampered must return `HashMismatch`, not `Verified`. Pins the negative
    /// branch of `verify_main_index_region`'s decrypt-then-hash comparison.
    #[test]
    fn verify_index_on_tampered_encrypted_pak_returns_hash_mismatch() {
        // Byte-patch the stored `index_hash` in a copy of the fixture.
        let fixture_bytes =
            std::fs::read(encrypted_index_fixture()).expect("read encrypted fixture");
        let hash_start = crate::test_patch::footer_index_hash_range(&fixture_bytes).start;
        let mut tampered = fixture_bytes;
        tampered[hash_start] ^= 0xFF; // flip the first hash byte

        let tmp = tempfile::NamedTempFile::new().expect("create temp file");
        std::fs::write(tmp.path(), &tampered).expect("write tampered fixture");

        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(tmp.path(), key)
            .expect("open must succeed — only the hash slot, not the ciphertext, is patched");
        let err = reader
            .verify_index()
            .expect_err("verify_index must error on hash mismatch");
        assert!(
            matches!(
                err,
                PaksmithError::HashMismatch {
                    target: HashTarget::Index,
                    ..
                }
            ),
            "tampered index_hash must surface as HashMismatch(Index), got: {err:?}"
        );
    }

    /// Path to the UnrealPak v5 encrypted-index fixture (45-byte footer).
    fn encrypted_index_v5_fixture() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/real_v5_encrypted_index.pak")
    }

    /// The v5 encrypted-index fixture with its footer version rewritten to
    /// `version`. Faithful for v4 and v6: every entry is uncompressed with
    /// flags 0, so v5's relative block offsets and v6's delete-record bit
    /// leave the bytes unchanged.
    fn encrypted_index_pak_at_version(version: u32) -> Vec<u8> {
        let mut bytes = std::fs::read(encrypted_index_v5_fixture()).expect("read fixture bytes");
        assert_eq!(
            crate::test_patch::swap_footer_version(&mut bytes, version),
            5
        );
        bytes
    }

    #[test]
    fn v4_to_v6_encrypted_index_opens_with_key_and_lists_entries() {
        for version in 4..=6 {
            let reader = PakReader::from_reader_with_key(
                std::io::Cursor::new(encrypted_index_pak_at_version(version)),
                AesKey::new(FIXTURE_AES_KEY),
            )
            .unwrap_or_else(|e| panic!("v{version}: decrypt + parse index: {e:?}"));
            assert_eq!(reader.version().wire_version(), version);
            let mut paths: Vec<String> = reader.entries().map(|e| e.path().to_string()).collect();
            paths.sort();
            assert_eq!(
                paths,
                ["directory/nested.txt", "test.png", "test.txt", "zeros.bin"],
                "v{version}"
            );
        }
    }

    #[test]
    fn v4_to_v6_encrypted_index_without_key_is_decryption() {
        for version in 4..=6 {
            let bytes = encrypted_index_pak_at_version(version);
            let err = PakReader::from_reader(std::io::Cursor::new(bytes))
                .expect_err("encrypted index without key must fail");
            assert!(
                matches!(err, PaksmithError::Decryption { path: None }),
                "v{version}: got {err:?}"
            );
        }
        let err = PakReader::open(encrypted_index_v5_fixture())
            .expect_err("encrypted index without key must fail");
        assert!(
            matches!(err, PaksmithError::Decryption { path: Some(_) }),
            "got {err:?}"
        );
    }

    #[test]
    fn v4_to_v6_encrypted_index_with_wrong_key_is_decryption() {
        for version in 4..=6 {
            for wrong in wrong_fixture_keys() {
                let err = PakReader::from_reader_with_key(
                    std::io::Cursor::new(encrypted_index_pak_at_version(version)),
                    AesKey::new(wrong),
                )
                .expect_err("wrong key must fail");
                assert!(
                    matches!(err, PaksmithError::Decryption { .. }),
                    "v{version}: wrong key must fail closed as Decryption, got {err:?}"
                );
            }
        }
    }

    /// Path of the v11 (path-hash index) encrypted-index fixture.
    fn encrypted_v11_index_fixture() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/real_v11_encrypted_index.pak")
    }

    /// #635 RED→GREEN oracle: an encrypted v11 (path-hash + full-directory
    /// index) pak must open with the correct key and expose the four known
    /// corpus entries. All THREE index regions (primary, PHI, FDI) are
    /// AES-256-ECB encrypted on the wire (probed empirically: ciphertext is
    /// garbage, plaintext parses — PHI opens with count 4, FDI with 2
    /// directories), so this exercises decrypt-then-parse for each region.
    /// Replaces the retired `UnsupportedFeature` deferral pin.
    #[test]
    fn open_with_key_decrypts_v11_path_hash_index_and_lists_entries() {
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(encrypted_v11_index_fixture(), key)
            .expect("v11 encrypted path-hash index must decrypt + parse");
        let mut paths: Vec<String> = reader.entries().map(|e| e.path().to_string()).collect();
        paths.sort();
        assert_eq!(
            paths,
            vec![
                "directory/nested.txt".to_string(),
                "test.png".to_string(),
                "test.txt".to_string(),
                "zeros.bin".to_string(),
            ],
            "decrypted v11 index must expose the four known fixture entries"
        );
    }

    /// #635: end-to-end read through the decrypted v11 index — the entry
    /// payloads in this fixture are PLAINTEXT (only the index is
    /// encrypted), so a correct index decrypt yields the known corpus
    /// bytes.
    #[test]
    fn reads_entry_through_encrypted_v11_path_hash_index() {
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(encrypted_v11_index_fixture(), key)
            .expect("v11 encrypted path-hash index must decrypt + parse");
        let bytes = reader
            .read_entry("test.txt")
            .expect("read through the decrypted v11 index");
        assert_eq!(bytes, FIXTURE_PLAINTEXT_TEST_TXT);
    }

    /// #635: `verify_index()` on the encrypted v11 pak must report
    /// `Verified` for ALL THREE regions. UE records each region's SHA-1
    /// over the PLAINTEXT (probed: the footer index hash and the PHI/FDI
    /// hashes all match `sha1(plaintext[..size])`, not the ciphertext) —
    /// so verification must DECRYPT each region before hashing. A verify
    /// path that hashed the on-disk ciphertext for FDI/PHI would false-
    /// mismatch (this is the encrypted-region analogue of the #634 R1
    /// bug). Keyed open is required (a keyless open can't decrypt).
    #[test]
    fn verify_index_on_encrypted_v11_index_is_verified() {
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(encrypted_v11_index_fixture(), key)
            .expect("v11 encrypted path-hash index must decrypt + parse");
        assert_eq!(
            reader
                .verify_index()
                .expect("verify_index must run on the decrypted v11 index"),
            VerifyOutcome::Verified,
            "all three encrypted index regions hash their plaintext; verify must decrypt first"
        );
    }

    /// #635 v10 half of the acceptance criteria. No first-party v10
    /// encrypted-index fixture is vendored, but V10 (`PathHashIndex`) and
    /// V11 (`Fnv64BugFix`) share the SAME footer and index layout — the
    /// only wire difference is the FNV path-hash seed handling, and
    /// paksmith's `fnv64_path` is VERSION-AGNOSTIC (it consumes only the
    /// stored seed, accepting both UE variants — see index/mod.rs). So
    /// patching the real v11 fixture's footer version u32 from 11 to 10
    /// yields a wire-valid v10 encrypted-index pak over otherwise-real
    /// UnrealPak bytes: it exercises the v10 version-DISPATCH end-to-end
    /// (open + decrypt all three regions + FDI path recovery + read),
    /// with the real v11 fixture as the wire-conformance anchor. The
    /// version u32 sits in the footer after guid(16)+enc(1)+magic(4);
    /// changing it invalidates no region hash (hashes cover the index
    /// regions, not the footer).
    #[test]
    fn open_with_key_decrypts_v10_path_hash_index_and_reads() {
        let mut bytes = std::fs::read(encrypted_v11_index_fixture()).expect("read v11 fixture");
        assert_eq!(
            crate::test_patch::swap_footer_version(&mut bytes, 10),
            11,
            "sanity: patch target must be the version field currently reading 11"
        );

        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::from_reader_with_key(std::io::Cursor::new(bytes), key)
            .expect("v10 (path-hash index) encrypted pak must decrypt + parse");
        let mut paths: Vec<String> = reader.entries().map(|e| e.path().to_string()).collect();
        paths.sort();
        assert_eq!(
            paths,
            vec![
                "directory/nested.txt".to_string(),
                "test.png".to_string(),
                "test.txt".to_string(),
                "zeros.bin".to_string(),
            ],
        );
        let plaintext = reader
            .read_entry("test.txt")
            .expect("read through v10 index");
        assert_eq!(plaintext, FIXTURE_PLAINTEXT_TEST_TXT);
        assert_eq!(
            reader.verify_index().expect("verify v10 index"),
            VerifyOutcome::Verified,
        );
    }

    /// A `Read + Seek` over in-memory bytes that injects a chosen
    /// [`std::io::Error`] the moment a read STARTS at absolute offset
    /// `fail_at`. Used to fire a fault during the encrypted index-region
    /// read — which happens AFTER the footer parse, so it routes through
    /// `read_encrypted_index`'s `wrong_key_map`.
    struct FaultAtOffset {
        inner: std::io::Cursor<Vec<u8>>,
        fail_at: u64,
        kind: std::io::ErrorKind,
    }

    impl std::io::Read for FaultAtOffset {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.inner.position() == self.fail_at {
                return Err(std::io::Error::new(self.kind, "injected fault"));
            }
            self.inner.read(buf)
        }
    }

    impl std::io::Seek for FaultAtOffset {
        fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    /// The v11 fixture's primary-index absolute offset, parsed from the
    /// footer (`…magic(4) + version(4) + index_offset(8)…`).
    fn v11_primary_index_offset(bytes: &[u8]) -> u64 {
        let magic_pos = crate::test_patch::footer_magic_pos(bytes);
        u64::from_le_bytes(bytes[magic_pos + 8..magic_pos + 16].try_into().unwrap())
    }

    /// #635 diagnostics: a genuine (non-EOF) reader I/O error during the
    /// encrypted v10+ index-region read must surface as `Io`, NOT collapse
    /// to `Decryption`. Wrong-key never produces a non-EOF reader Io (the
    /// ciphertext reads are bounds-pre-checked; a wrong key corrupts only
    /// the decrypted content), so a media/seek failure is key-independent
    /// and its real cause must reach the operator — matching the flat path.
    #[test]
    fn v10_plus_encrypted_open_preserves_genuine_disk_io() {
        let bytes = std::fs::read(encrypted_v11_index_fixture()).expect("read v11 fixture");
        let fail_at = v11_primary_index_offset(&bytes);
        let reader = FaultAtOffset {
            inner: std::io::Cursor::new(bytes),
            fail_at,
            kind: std::io::ErrorKind::Other,
        };
        let key = AesKey::new(FIXTURE_AES_KEY);
        let err = PakReader::from_reader_with_key(reader, key)
            .expect_err("injected disk Io must fail the open");
        assert!(
            matches!(&err, PaksmithError::Io(io) if io.kind() == std::io::ErrorKind::Other),
            "a genuine non-EOF disk Io during the encrypted index read must surface as Io, not Decryption; got {err:?}"
        );
    }

    /// #635 fail-closed: an `UnexpectedEof` during the same read stays
    /// mapped to `Decryption` — it is ambiguous between a wrong-key Cursor
    /// over-read and a file-shrink race, so fail-closed wins. Pins the
    /// `!= UnexpectedEof` half of `wrong_key_map`'s Io discrimination.
    #[test]
    fn v10_plus_encrypted_open_maps_eof_to_decryption() {
        let bytes = std::fs::read(encrypted_v11_index_fixture()).expect("read v11 fixture");
        let fail_at = v11_primary_index_offset(&bytes);
        let reader = FaultAtOffset {
            inner: std::io::Cursor::new(bytes),
            fail_at,
            kind: std::io::ErrorKind::UnexpectedEof,
        };
        let key = AesKey::new(FIXTURE_AES_KEY);
        let err = PakReader::from_reader_with_key(reader, key)
            .expect_err("EOF during index read must fail the open");
        assert!(
            matches!(err, PaksmithError::Decryption { .. }),
            "UnexpectedEof during the encrypted index read must map to Decryption (fail-closed); got {err:?}"
        );
    }

    /// #635 fail-closed: a WRONG key on the v11 encrypted index must
    /// surface as `Decryption` (garbage plaintext fails the primary-index
    /// parse), never as `UnsupportedFeature`, a panic, or garbage entries.
    #[test]
    fn open_encrypted_v11_index_with_wrong_key_is_decryption() {
        let mut wrong_bytes = FIXTURE_AES_KEY;
        wrong_bytes[0] ^= 0xFF;
        let wrong = AesKey::new(wrong_bytes);
        let err = PakReader::open_with_key(encrypted_v11_index_fixture(), wrong)
            .expect_err("wrong key must fail");
        assert!(
            matches!(err, PaksmithError::Decryption { .. }),
            "wrong key on a v11 encrypted index must fail closed as Decryption, got: {err:?}"
        );
    }

    /// A v11 pak whose index, at offset 0, is encrypted with `key`: one
    /// 76-byte encoded entry of 16 blocks, at offset 0, an FDI whose root
    /// directory names `files` at their offsets, and no PHI. Returns the
    /// pak and its main index size.
    #[cfg(feature = "__test_utils")]
    fn build_v11_encrypted_index_pak(files: &[(&str, i32)], key: &AesKey) -> (Vec<u8>, u64) {
        use crate::testing::v10::{EncodeArgs, V10Fixture, build_v10_buffer, encode_entry_bytes};

        let file_count = u32::try_from(files.len()).unwrap();
        let files = files
            .iter()
            .map(|&(name, offset)| (name.to_string(), offset))
            .collect();
        let (mut pak, main_size) = build_v10_buffer(V10Fixture {
            // Makes the main index 160 bytes, so the FDI after it starts
            // an AES block and one pass encrypts both regions.
            mount: "../../../Mount/".into(),
            file_count,
            encoded_entries: encode_entry_bytes(EncodeArgs {
                offset: 0,
                uncompressed: 16,
                compressed: 16,
                compression_slot_1based: 0,
                encrypted: false,
                block_count: 16,
                block_size: 0,
                per_block_sizes: &[1; 16],
            }),
            fdi: vec![("/".into(), files)],
            has_path_hash_index: false,
            ..V10Fixture::default()
        });
        assert_eq!(main_size % 16, 0, "the FDI must start an AES block");
        pak.resize(pak.len().next_multiple_of(16), 0);
        crypto::aes256_ecb_encrypt(key, &mut pak).unwrap();
        pak.extend_from_slice(&[0; 16]); // encryption key GUID
        pak.push(1); // index encrypted
        pak.extend_from_slice(&version::PAK_MAGIC.to_le_bytes());
        pak.extend_from_slice(&PakVersion::Fnv64BugFix.wire_version().to_le_bytes());
        pak.extend_from_slice(&0u64.to_le_bytes()); // index offset
        pak.extend_from_slice(&main_size.to_le_bytes());
        pak.extend_from_slice(&[0; 20 + 5 * 32]); // index hash, compression slots
        (pak, main_size)
    }

    /// On an encrypted v10+ index, the encoded-block budget's refusal
    /// surfaces as `Decryption`, as the walk's other bounds faults do (#848).
    /// The one-path open checks the hand-built archive, and the keyed index
    /// read shows that the fault the open collapses is the budget's.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn encrypted_v11_index_reports_the_encoded_block_budget_as_decryption() {
        let key = AesKey::new(FIXTURE_AES_KEY);
        let (pak, _) = build_v11_encrypted_index_pak(&[("a", 0)], &key);
        let reader = PakReader::from_reader_with_key(Cursor::new(pak), key.clone()).unwrap();
        assert_eq!(reader.entries().count(), 1);

        let (pak, main_size) = build_v11_encrypted_index_pak(&[("a", 0), ("b", 0)], &key);
        let file_size = pak.len() as u64;
        let err = PakIndex::read_positioned_maybe_encrypted(
            &mut Cursor::new(pak.clone()),
            PakVersion::Fnv64BugFix,
            main_size,
            file_size,
            &[],
            Some(&key),
        )
        .unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::BoundsExceeded {
                        field: WireField::V10EncodedBlockTotal,
                        value: 32,
                        limit: 19,
                        unit: BoundsUnit::Items,
                        path: Some(p),
                    },
                } if p == "b"
            ),
            "{err:?}"
        );
        let err = PakReader::from_reader_with_key(Cursor::new(pak), key).unwrap_err();
        assert!(
            matches!(err, PaksmithError::Decryption { path: None }),
            "{err:?}"
        );
    }

    /// An encrypted v11 index whose FDI skips a file at `i32::MIN` opens
    /// with the right key and lists the rest (#848).
    #[cfg(feature = "__test_utils")]
    #[test]
    fn encrypted_v11_index_skips_a_file_at_i32_min() {
        let key = AesKey::new(FIXTURE_AES_KEY);
        let (pak, _) = build_v11_encrypted_index_pak(&[("a", 0), ("gone", i32::MIN)], &key);
        let reader = PakReader::from_reader_with_key(Cursor::new(pak), key).unwrap();
        let paths: Vec<String> = reader.entries().map(|e| e.path().to_string()).collect();
        assert_eq!(paths, ["a"]);
    }

    /// The debug line for a fault the encrypted open collapses into
    /// `Decryption` clamps the entry path the fault names.
    #[cfg(feature = "__test_utils")]
    #[test]
    #[tracing_test::traced_test]
    fn collapsed_encrypted_index_fault_log_clamps_the_entry_path() {
        use crate::untrusted::test_support::{hostile_path, lines_clamped};

        let key = AesKey::new(FIXTURE_AES_KEY);
        let (pak, _) = build_v11_encrypted_index_pak(&[("a", 0), (&hostile_path("KEY"), 0)], &key);
        assert!(PakReader::from_reader_with_key(Cursor::new(pak), key).is_err());
        logs_assert(lines_clamped("likely wrong key", "KEY"));
    }

    /// `index_size > MAX_INDEX_BYTES` on the encrypted path must be rejected
    /// before any allocation attempt. Verified via a crafted fake reader that
    /// reports a >2 GiB file_size and a flat (v8b) footer with an oversized
    /// `index_size` field — both well above the 1 GiB cap. The guard fires
    /// before `try_reserve_exact`, so the fake reader never serves index bytes.
    #[test]
    fn encrypted_index_oversized_index_size_is_rejected_before_alloc() {
        use std::io::{self, Cursor, Read, Seek, SeekFrom};

        use byteorder::{LittleEndian, WriteBytesExt};

        // A `Read + Seek` that reports a large file_size via `seek(End(0))`
        // but backs the footer with real bytes. Index bytes are never served
        // (the cap check fires first).
        struct FakeReader {
            inner: Cursor<Vec<u8>>,
            reported_file_size: u64,
        }

        impl Read for FakeReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.inner.read(buf)
            }
        }

        impl Seek for FakeReader {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                match pos {
                    // Only `SeekFrom::End(0)` (→ file_size) and
                    // `SeekFrom::End(-footer_len)` (→ footer start) are
                    // exercised by this test — the cap check fires before
                    // any index bytes are read, so no `SeekFrom::Start`
                    // or positive-offset `End` seeks ever arrive. The
                    // implementation handles the general case defensively.
                    SeekFrom::End(offset) => {
                        // Compute virtual absolute position: file_size + offset.
                        // offset is negative for backward seeks; unsigned_abs()
                        // avoids a sign-loss cast regardless of sign.
                        let mag = offset.unsigned_abs();
                        let abs_virtual = if offset >= 0 {
                            self.reported_file_size.checked_add(mag)
                        } else {
                            self.reported_file_size.checked_sub(mag)
                        }
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "seek overflow or underflow in FakeReader",
                            )
                        })?;
                        // Map virtual position to cursor position. The cursor holds
                        // the last `cursor_len` bytes of the virtual file.
                        let cursor_len =
                            u64::try_from(self.inner.get_ref().len()).unwrap_or(u64::MAX);
                        let cursor_start = self.reported_file_size.saturating_sub(cursor_len);
                        let cursor_pos = abs_virtual.saturating_sub(cursor_start);
                        let _ = self.inner.seek(SeekFrom::Start(cursor_pos))?;
                        // Return the virtual absolute position.
                        Ok(abs_virtual)
                    }
                    other => self.inner.seek(other),
                }
            }
        }

        // Build a v8b footer: encrypted=1, index_size=MAX+1.
        // The footer itself must be self-consistent (index_offset + index_size
        // ≤ file_size) so footer validation passes and the decrypt guard runs.
        const OVERSIZED: u64 = index::MAX_INDEX_BYTES + 1;
        // Use a reported file_size large enough to pass the footer boundary check.
        const REPORTED_FILE_SIZE: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB

        // V8B+ footer size (61 base + 5×32 compression slots = 221 bytes).
        let footer_size = version::FOOTER_SIZE_V8B_PLUS;
        let index_offset = REPORTED_FILE_SIZE - footer_size - OVERSIZED;

        let mut footer_bytes: Vec<u8> = Vec::new();
        footer_bytes.extend_from_slice(&[0u8; 16]); // encryption_key_guid
        footer_bytes.push(1u8); // encrypted = true
        footer_bytes
            .write_u32::<LittleEndian>(crate::container::pak::version::PAK_MAGIC)
            .unwrap();
        footer_bytes.write_u32::<LittleEndian>(8).unwrap(); // version = v8b
        footer_bytes
            .write_u64::<LittleEndian>(index_offset)
            .unwrap();
        footer_bytes.write_u64::<LittleEndian>(OVERSIZED).unwrap();
        footer_bytes.extend_from_slice(&[0u8; 20]); // index_hash
        footer_bytes.extend_from_slice(&[0u8; 5 * 32]); // 5 compression slots
        assert_eq!(footer_bytes.len() as u64, version::FOOTER_SIZE_V8B_PLUS);

        // The FakeReader's cursor holds only the footer; its Start offset
        // must line up so `seek(End(0)) - footer_len` finds the footer start.
        // from_reader_inner does: `seek(End(0))` → file_size, then
        // `seek(End(-footer_len))` → footer start position.
        // We set the cursor to hold exactly the footer bytes at position 0.
        // For seek(End(-221)): real cursor is len=221, so End(-221) → 0. ✓
        let cursor = Cursor::new(footer_bytes);
        let fake = FakeReader {
            inner: cursor,
            reported_file_size: REPORTED_FILE_SIZE,
        };

        let key = AesKey::new(FIXTURE_AES_KEY);
        let err = PakReader::from_reader_with_key(fake, key)
            .expect_err("oversized index_size must be rejected");
        assert!(
            matches!(
                err,
                PaksmithError::InvalidIndex {
                    fault: crate::error::IndexParseFault::BoundsExceeded { .. }
                }
            ),
            "oversized encrypted index_size must be BoundsExceeded, got: {err:?}"
        );
    }

    // ---- Task 4: per-entry decryption tests --------------------------------

    /// Path to the per-entry-encrypted fixture (index plaintext, entry data
    /// AES-256-ECB encrypted). Opens without a key; `read_entry` on an
    /// encrypted entry requires the key.
    fn encrypted_entries_fixture() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/real_v8b_encrypted_entries.pak")
    }

    /// Plaintext of `test.txt` inside the encrypted-entries fixture.
    /// Copied from `paksmith-fixture-gen/src/encryption.rs::FIXTURE_PLAINTEXT_TEST_TXT`.
    /// Core must NOT depend on fixture-gen, so the constant is hardcoded here.
    const FIXTURE_PLAINTEXT_TEST_TXT: &[u8] = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat. Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla pariatur. Excepteur sint occaecat cupidatat non proident, sunt in culpa qui officia deserunt mollit anim id est laborum.\n";

    /// Plaintext of `directory/nested.txt` inside the encrypted-entries fixture.
    const FIXTURE_PLAINTEXT_NESTED_TXT: &[u8] = b"Proin urna leo, placerat non tristique sed, commodo sit amet enim. Nam aliquet metus et turpis semper tempus. Aliquam vitae dolor aliquam, elementum augue non, molestie nisi. Maecenas aliquet sagittis elit, id elementum magna dictum sed. Vivamus nulla nulla, aliquet et magna ut, tempus ultrices diam. Donec posuere fringilla feugiat. Etiam imperdiet neque nec mollis ornare. Fusce mollis neque risus, ac molestie ligula sagittis vel. Nam tempus et ante eget egestas. Curabitur porta placerat nisi ut vehicula. Nunc suscipit lacinia leo nec tincidunt. Phasellus blandit arcu non pulvinar mollis.\n";

    /// Length (bytes) of `zeros.bin` inside the encrypted-entries fixture: 2048 zero bytes.
    const FIXTURE_ZEROS_BIN_LEN: usize = 2048;

    /// Byte length of `test.png` inside the encrypted-entries fixture.
    const FIXTURE_TEST_PNG_LEN: usize = 10257;

    /// Happy-path: open the per-entry-encrypted fixture with the correct key and
    /// read `test.txt` — result must equal the known plaintext. This is the
    /// RED→GREEN oracle for entry decryption.
    #[test]
    fn reads_encrypted_entry_as_plaintext_test_txt() {
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(encrypted_entries_fixture(), key)
            .expect("open per-entry-encrypted fixture");
        let bytes = reader
            .read_entry("test.txt")
            .expect("read_entry must succeed on encrypted fixture with key");
        assert_eq!(
            bytes.as_slice(),
            FIXTURE_PLAINTEXT_TEST_TXT,
            "decrypted test.txt must equal the known Lorem-ipsum plaintext"
        );
    }

    /// `directory/nested.txt` — exercises a different plaintext length, confirms
    /// decrypt is not just the first entry.
    #[test]
    fn reads_encrypted_entry_as_plaintext_nested_txt() {
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(encrypted_entries_fixture(), key)
            .expect("open per-entry-encrypted fixture");
        let bytes = reader
            .read_entry("directory/nested.txt")
            .expect("read_entry must succeed on nested.txt");
        assert_eq!(
            bytes.as_slice(),
            FIXTURE_PLAINTEXT_NESTED_TXT,
            "decrypted directory/nested.txt must equal the known plaintext"
        );
    }

    /// `zeros.bin` — all-zero plaintext exercises the case where the decrypted
    /// output happens to be all zeros (not confused with a zeroed/failed decrypt).
    #[test]
    fn reads_encrypted_entry_zeros_bin() {
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(encrypted_entries_fixture(), key)
            .expect("open per-entry-encrypted fixture");
        let bytes = reader
            .read_entry("zeros.bin")
            .expect("read_entry must succeed on zeros.bin");
        assert_eq!(
            bytes.len(),
            FIXTURE_ZEROS_BIN_LEN,
            "decrypted zeros.bin must be exactly {FIXTURE_ZEROS_BIN_LEN} bytes"
        );
        assert!(
            bytes.iter().all(|&b| b == 0),
            "decrypted zeros.bin must be all-zero bytes"
        );
    }

    /// `test.png` — larger binary entry, exercises multi-AES-block reads.
    /// Asserts both byte length and the PNG magic signature to prove that
    /// real decryption occurred (ciphertext would not start with the PNG header).
    #[test]
    fn reads_encrypted_entry_test_png() {
        const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(encrypted_entries_fixture(), key)
            .expect("open per-entry-encrypted fixture");
        let bytes = reader
            .read_entry("test.png")
            .expect("read_entry must succeed on test.png");
        assert_eq!(
            bytes.len(),
            FIXTURE_TEST_PNG_LEN,
            "decrypted test.png must be exactly {FIXTURE_TEST_PNG_LEN} bytes"
        );
        assert_eq!(
            &bytes[..8],
            &PNG_MAGIC,
            "decrypted test.png must start with PNG magic signature"
        );
    }

    /// Fail-closed: the encrypted-entries fixture has a PLAINTEXT index, so
    /// `PakReader::open()` (no key) succeeds. Reading an encrypted entry without
    /// a key must return `Decryption`, not silently return ciphertext.
    #[test]
    fn encrypted_entry_without_key_returns_decryption_error() {
        // index is plaintext → open succeeds even without a key
        let reader = PakReader::open(encrypted_entries_fixture())
            .expect("open with plaintext index and no key must succeed");
        let err = reader
            .read_entry("test.txt")
            .expect_err("reading an encrypted entry without a key must fail");
        assert!(
            matches!(err, PaksmithError::Decryption { .. }),
            "encrypted entry without key must fail closed as Decryption, got: {err:?}"
        );
    }

    // ── encrypted + COMPRESSED entries (issue #634) ────────────────────────

    /// UnrealPak-produced fixture whose entries are both zlib-compressed
    /// AND AES-256-ECB encrypted (plaintext index; same four-entry corpus
    /// and key as the encrypted-entries fixture). Vendored from repak's
    /// test suite — see tests/fixtures/PROVENANCE-encrypted.md.
    fn encrypted_compressed_fixture() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/real_v8b_encrypted_compressed.pak")
    }

    /// v11 (encoded-index) sibling of [`encrypted_compressed_fixture`].
    fn encrypted_compressed_v11_fixture() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/real_v11_encrypted_compressed.pak")
    }

    /// RED→GREEN oracle for decrypt-then-decompress (#634): `test.txt` in
    /// the encrypted+compressed fixture must round-trip to the same known
    /// plaintext as the uncompressed encrypted fixture (same source corpus,
    /// now behind AES over the zlib-compressed payload).
    #[test]
    fn reads_encrypted_compressed_entry_as_plaintext_test_txt() {
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(encrypted_compressed_fixture(), key)
            .expect("open encrypted+compressed fixture");
        let bytes = reader
            .read_entry("test.txt")
            .expect("read_entry must decrypt-then-decompress test.txt");
        assert_eq!(
            bytes, FIXTURE_PLAINTEXT_TEST_TXT,
            "decrypt-then-decompress must recover the known plaintext"
        );
    }

    /// Second text entry, distinct plaintext — guards against a decode that
    /// happens to work for only one block shape.
    #[test]
    fn reads_encrypted_compressed_entry_nested_txt() {
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(encrypted_compressed_fixture(), key)
            .expect("open encrypted+compressed fixture");
        let bytes = reader
            .read_entry("directory/nested.txt")
            .expect("read_entry must decrypt-then-decompress nested.txt");
        assert_eq!(bytes, FIXTURE_PLAINTEXT_NESTED_TXT);
    }

    /// Binary entries: zeros.bin must be exactly 2048 zero bytes; test.png
    /// must have its full length and the PNG magic.
    #[test]
    fn reads_encrypted_compressed_entry_binaries() {
        const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(encrypted_compressed_fixture(), key)
            .expect("open encrypted+compressed fixture");

        let zeros = reader.read_entry("zeros.bin").expect("read zeros.bin");
        assert_eq!(zeros.len(), FIXTURE_ZEROS_BIN_LEN);
        assert!(zeros.iter().all(|&b| b == 0), "zeros.bin must be all zero");

        let png = reader.read_entry("test.png").expect("read test.png");
        assert_eq!(png.len(), FIXTURE_TEST_PNG_LEN);
        assert_eq!(&png[..8], &PNG_MAGIC);
    }

    /// The v11 sibling exercises the encoded-index generation end-to-end
    /// (bit-packed entries, no per-entry SHA1 in the index). `test.png`
    /// (not `test.txt`) is the target: in the v11 fixture only `test.png`
    /// and `zeros.bin` are genuinely encrypted+COMPRESSED — `test.txt`
    /// and `nested.txt` are stored encrypted-uncompressed, so they'd
    /// exercise the pre-existing uncompressed arm, not the new path.
    #[test]
    fn reads_encrypted_compressed_entry_v11() {
        const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(encrypted_compressed_v11_fixture(), key)
            .expect("open v11 encrypted+compressed fixture");
        let bytes = reader
            .read_entry("test.png")
            .expect("read_entry must decrypt-then-decompress on the encoded index");
        assert_eq!(bytes.len(), FIXTURE_TEST_PNG_LEN);
        assert_eq!(&bytes[..8], &PNG_MAGIC);
    }

    /// Pin the encrypted v10+ ENCODED verify outcome (R3 architect
    /// finding): removing the entry-level `SkippedEncrypted` short-circuit
    /// means the "no SHA1 on the wire" gate now runs first for encrypted
    /// encoded entries too, so a v11 encrypted entry reports
    /// `SkippedNoHash` (its true reason — encoded records omit the SHA1
    /// field regardless of encryption) rather than the retired
    /// `SkippedEncrypted`. Keyless open (plaintext index) suffices.
    #[test]
    fn verify_encrypted_v11_encoded_entry_is_skipped_no_hash() {
        let reader = PakReader::open(encrypted_compressed_v11_fixture())
            .expect("keyless open (plaintext index)");
        assert_eq!(
            reader.verify_entry("test.png").expect("verify must run"),
            VerifyOutcome::SkippedNoHash,
        );
    }

    /// Fail-closed: plaintext index → keyless open succeeds; reading an
    /// encrypted+compressed entry without a key must be `Decryption`, not
    /// `UnsupportedFeature` (the layout is supported now) and not garbage.
    #[test]
    fn encrypted_compressed_entry_without_key_returns_decryption_error() {
        let reader = PakReader::open(encrypted_compressed_fixture())
            .expect("open with plaintext index and no key must succeed");
        let err = reader
            .read_entry("test.txt")
            .expect_err("reading an encrypted+compressed entry without a key must fail");
        assert!(
            matches!(err, PaksmithError::Decryption { .. }),
            "must fail closed as Decryption, got: {err:?}"
        );
    }

    /// v8b flat-index pak with a SINGLE encrypted entry (#634), for
    /// in-source coverage of the decrypt-then-decompress read path.
    ///
    /// Duplicated (minimally) from `paksmith-core-tests`'s
    /// `build_single_entry_pak_with_flags` / `build_v8b_lz4_pak` ON PURPOSE:
    /// in-source tests can't reach the integration crate, and cargo-mutants
    /// runs only the mutated package's tests, so a mutant on
    /// the encrypted read path (e.g. the block-bounds ceiling of the
    /// decrypted payload) is killable only by a paksmith-core test. The footer
    /// carries one compression-name slot (`method_name`, resolved via the
    /// per-entry 1-based `method_index`; pass 0 for `None`-method entries,
    /// whose records omit the block table) and a PLAINTEXT index (footer
    /// encrypted byte = 0); bit 0 of the per-entry `flags` byte is set, so
    /// `from_reader_with_key` reads the index keylessly and `read_entry`
    /// decrypts the payload with the key. `payload` is the exact on-disk
    /// (already AES-encrypted, 16-aligned) entry bytes; `compressed_size` /
    /// `uncompressed_size` / `blocks` / `block_size` are written verbatim so
    /// a test can forge them (real encrypted `None` entries store the
    /// UNALIGNED size in both fields while the on-disk payload is padded).
    /// The per-entry SHA-1 is computed over `payload[..compressed_size]` —
    /// the wire convention — so keyless `verify_entry` works on the result.
    #[cfg(feature = "__test_utils")]
    #[allow(clippy::too_many_arguments)]
    fn build_v8b_encrypted_single_entry(
        method_index: u32,
        method_name: &str,
        payload: &[u8],
        compressed_size: u64,
        uncompressed_size: u64,
        blocks: &[(u64, u64)],
        block_size: u32,
    ) -> Vec<u8> {
        use byteorder::{LittleEndian, WriteBytesExt};
        use sha1::{Digest, Sha1};

        use crate::testing::wire::{write_fstring, write_pak_entry};

        let hashed = usize::try_from(compressed_size)
            .ok()
            .filter(|&n| n <= payload.len())
            .expect("test builder: compressed_size must be <= payload.len()");
        let sha1: [u8; 20] = Sha1::digest(&payload[..hashed]).into();
        let write_entry = |buf: &mut Vec<u8>| {
            write_pak_entry(
                buf,
                0,
                compressed_size,
                uncompressed_size,
                method_index, // 1-based index → footer slot 0 = method_name; 0 = None
                &sha1,
                blocks,
                block_size,
                1, // per-entry encrypted
            );
        };

        let mut data = Vec::new();
        write_entry(&mut data);
        data.extend_from_slice(payload);

        let mut index = Vec::new();
        write_fstring(&mut index, "../../../");
        index.write_u32::<LittleEndian>(1).unwrap();
        write_fstring(&mut index, "Content/x.uasset");
        write_entry(&mut index);

        let index_offset = data.len() as u64;
        let index_size = index.len() as u64;
        let mut pak = data;
        pak.extend_from_slice(&index);

        pak.extend_from_slice(&[0u8; 16]); // encryption GUID
        pak.push(0); // index NOT encrypted (per-entry flag drives entry decryption)
        pak.write_u32::<LittleEndian>(crate::container::pak::version::PAK_MAGIC)
            .unwrap();
        pak.write_u32::<LittleEndian>(8).unwrap(); // v8b
        pak.write_u64::<LittleEndian>(index_offset).unwrap();
        pak.write_u64::<LittleEndian>(index_size).unwrap();
        pak.extend_from_slice(&[0u8; 20]); // index hash (zero = skip)
        let mut slot0 = [0u8; 32];
        let nb = method_name.as_bytes();
        slot0[..nb.len()].copy_from_slice(nb);
        pak.extend_from_slice(&slot0);
        pak.extend_from_slice(&[0u8; 32 * 4]); // slots 1..=4
        pak
    }

    /// #634 (R6/R7 architect): the encrypted+compressed read path passes
    /// `buffer_end = payload_start + decrypted.len()` (the decrypted-buffer
    /// extent) — NOT `self.file_size` — as the block-bounds ceiling into
    /// `validate_block_bounds`. A forged single-block `end` landing strictly
    /// BETWEEN `buffer_end` and the real `file_size` must reject as
    /// `BlockBoundsViolation { EndPastFileSize }`.
    ///
    /// IN-SOURCE (not `paksmith-core-tests`) on purpose: cargo-mutants runs
    /// only the mutated package's tests. `check_read` applies the same
    /// ceiling first, which the budgeted reads pin: under the wider
    /// `file_size` ceiling the forged block passes it, and a read past the
    /// per-entry limit is refused as `EntryReads` instead. A direct call of
    /// `stream_entry_to`, past `check_read`, pins its own ceiling. A
    /// single-block entry suffices: the bounds check fires
    /// before any decrypt output is inflated, so no valid ciphertext is needed
    /// (16 arbitrary bytes decrypt to unused garbage).
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_encrypted_compressed_block_end_between_buffer_and_file_uses_buffer_ceiling() {
        // 16-byte (AES-aligned) payload; content irrelevant (never inflated).
        let payload = [0u8; 16];
        let payload_start = crate::testing::wire::pak_entry_wire_size(1); // one block
        let buffer_end = payload_start + payload.len() as u64;
        // Forge the block end 4 bytes past buffer_end — into the index region
        // that follows the payload, so it stays strictly < file_size.
        let forged_end = buffer_end + 4;
        let blocks = [(payload_start, forged_end)];

        let pak = build_v8b_encrypted_single_entry(1, "Zlib", &payload, 16, 16, &blocks, 16);
        let file_size = pak.len() as u64;
        assert!(
            buffer_end < forged_end && forged_end < file_size,
            "forged end {forged_end} must sit strictly in (buffer_end {buffer_end}, \
             file_size {file_size}) to discriminate the ceiling mutant"
        );

        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::from_reader_with_key(std::io::Cursor::new(pak), key)
            .expect("open v8b (plaintext index) with key");
        let err = reader
            .read_entry("Content/x.uasset")
            .expect_err("forged block end past the decrypted buffer must be rejected");
        assert!(
            matches!(
                &err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::BlockBoundsViolation {
                        kind: BlockBoundsKind::EndPastFileSize {
                            block_end,
                            file_size_max,
                        },
                        ..
                    }
                } if *block_end == forged_end && *file_size_max == buffer_end
            ),
            "must be EndPastFileSize against the decrypted payload's end, not \
             file_size; got: {err:?}"
        );
        let entry = reader.index_entry("Content/x.uasset").unwrap();
        let direct = reader
            .stream_entry_to(entry, payload_start, &mut Vec::new())
            .unwrap_err();
        assert_eq!(format!("{direct:?}"), format!("{err:?}"));
        // A budgeted reader refuses it before counting the read, so a
        // read past the per-entry limit still fails on the block.
        let reader = reader.with_read_budget().unwrap();
        for _ in 0..=max_reads_per_entry() {
            let again = reader.read_entry("Content/x.uasset").unwrap_err();
            assert_eq!(format!("{again:?}"), format!("{err:?}"));
        }
    }

    /// Encrypt `compressed` (zero-padded to the AES footprint), wrap it in
    /// a single-block v8b entry, and read it back through the full
    /// decrypt-then-decompress path, asserting the written size. For an
    /// encrypted entry `compressed_size` is the 16-aligned footprint while
    /// the block spans the UNALIGNED compressed bytes (repak/CUE4Parse:
    /// block end = start + unaligned length; the cursor advances by the
    /// aligned length). No multi-block / #688 wire-convention dependency: a
    /// single block's `(start, end)` are read verbatim off the wire.
    #[cfg(feature = "__test_utils")]
    fn encrypted_single_block_read_back(
        method: &str,
        compressed: &[u8],
        plaintext_len: usize,
    ) -> Vec<u8> {
        let footprint = compressed.len().next_multiple_of(16) as u64;
        encrypted_single_block_read_back_claiming(method, compressed, plaintext_len, footprint)
    }

    /// A reader over a synthetic v8b pak holding one encrypted entry:
    /// `compressed` zero-padded to the AES footprint and encrypted, one
    /// block of `block_len` bytes, and the given `compressed_size` claim.
    #[cfg(feature = "__test_utils")]
    fn encrypted_single_block_reader(
        method: &str,
        compressed: &[u8],
        plaintext_len: usize,
        compressed_size: u64,
        block_len: u64,
    ) -> PakReader {
        let mut payload = compressed.to_vec();
        payload.resize(payload.len().next_multiple_of(16), 0);
        let key = AesKey::new(FIXTURE_AES_KEY);
        crypto::aes256_ecb_encrypt(&key, &mut payload).expect("encrypt aligned payload");
        let payload_start = crate::testing::wire::pak_entry_wire_size(1);
        let pak = build_v8b_encrypted_single_entry(
            1,
            method,
            &payload,
            compressed_size,
            plaintext_len as u64,
            &[(payload_start, payload_start + block_len)],
            u32::try_from(plaintext_len).expect("plaintext len fits u32"),
        );
        PakReader::from_reader_with_key(std::io::Cursor::new(pak), key)
            .expect("open synthetic encrypted v8b pak")
    }

    /// [`encrypted_single_block_read_back`] with the entry's
    /// `compressed_size` claim chosen by the caller.
    #[cfg(feature = "__test_utils")]
    fn encrypted_single_block_read_back_claiming(
        method: &str,
        compressed: &[u8],
        plaintext_len: usize,
        compressed_size: u64,
    ) -> Vec<u8> {
        let uncompressed_size = plaintext_len as u64;
        let reader = encrypted_single_block_reader(
            method,
            compressed,
            plaintext_len,
            compressed_size,
            compressed.len() as u64,
        );
        let mut out = Vec::new();
        let written = reader
            .read_entry_to("Content/x.uasset", &mut out)
            .expect("encrypted entry must decrypt-then-decompress");
        assert_eq!(written, uncompressed_size);
        out
    }

    /// #634: deterministic single-block encrypted+LZ4 anchor (no
    /// vendored fixture is encrypted+LZ4; the `codec_round_trip_props`
    /// property generalizes this over arbitrary payloads). IN-SOURCE
    /// because `paksmith-core-tests` has no `aes` dev-dep to synthesize
    /// the ciphertext.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn reads_encrypted_lz4_entry_round_trips() {
        let (plaintext, lz4) = unaligned_lz4_fixture();
        let out = encrypted_single_block_read_back("LZ4", &lz4, plaintext.len());
        assert_eq!(out, plaintext, "encrypted+LZ4 decode must be byte-exact");
    }

    #[cfg(feature = "__test_utils")]
    fn unaligned_lz4_fixture() -> (Vec<u8>, Vec<u8>) {
        let plaintext: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
        let lz4 = lz4_flex::block::compress(&plaintext);
        assert_ne!(
            lz4.len() % 16,
            0,
            "the claim must be unaligned to exercise the align-up"
        );
        (plaintext, lz4)
    }

    /// #767: an encrypted compressed entry whose `compressed_size` claims
    /// the UNALIGNED compressed length still round-trips. UnrealPak's
    /// encrypted compressed entries claim the aligned footprint (its
    /// uncompressed ones claim the unaligned length). The read is aligned
    /// up to the AES footprint so the ciphertext decrypts, then truncated
    /// back to the claim.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn reads_encrypted_entry_claiming_its_unaligned_compressed_size() {
        let (plaintext, lz4) = unaligned_lz4_fixture();
        let out = encrypted_single_block_read_back_claiming(
            "LZ4",
            &lz4,
            plaintext.len(),
            lz4.len() as u64,
        );
        assert_eq!(out, plaintext);
    }

    /// #767: with an unaligned `compressed_size` claim, the AES padding past
    /// the claim is not part of the payload. A block ending inside that
    /// padding is refused against the claimed extent, not the footprint.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_encrypted_entry_rejects_block_ending_in_aes_padding() {
        let (plaintext, lz4) = unaligned_lz4_fixture();
        let claim = lz4.len() as u64;
        let reader = encrypted_single_block_reader("LZ4", &lz4, plaintext.len(), claim, claim + 1);
        let err = reader
            .read_entry("Content/x.uasset")
            .expect_err("a block ending in the AES padding must be refused");
        assert!(
            matches!(
                &err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::BlockBoundsViolation {
                        kind: BlockBoundsKind::EndPastFileSize { .. },
                        ..
                    }
                }
            ),
            "got {err:?}"
        );
    }

    /// #634 (R8 architect): a MULTI-BLOCK encrypted+compressed entry
    /// round-trips through decrypt → `RebasedReader` → per-block inflate. The
    /// single-block LZ4/zlib tests + fixtures never exercise the block loop
    /// walking 2+ blocks across the AES-aligned inter-block gaps inside the
    /// decrypted buffer — this pins that self-consistency (SEPARATE from the
    /// #688 question of whether the aligned-footprint convention matches a
    /// real UnrealPak multi-block archive, which stays deferred).
    ///
    /// Each non-final block decompresses to exactly `compression_block_size`;
    /// on disk each block's lz4 bytes occupy an AES-aligned footprint, so the
    /// block table's `(start, end)` spans the UNALIGNED lz4 length while the
    /// next block starts at the previous block's 16-aligned end.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn reads_encrypted_lz4_multi_block_round_trips() {
        let block_size = 128u32;
        // 2 full blocks + a 40-byte remainder → 3 blocks.
        let plaintext: Vec<u8> = (0..296u32).map(|i| (i % 251) as u8).collect();
        let chunks: Vec<Vec<u8>> = plaintext
            .chunks(block_size as usize)
            .map(lz4_flex::block::compress)
            .collect();
        assert_eq!(chunks.len(), 3, "fixture invariant: 2 full + 1 remainder");
        // Self-assert the discriminating property: at least one block's lz4
        // length is NOT 16-aligned, so its AES footprint carries real padding
        // that the next block's aligned start must skip over. Without this, an
        // all-16-aligned coincidence would make the block table's aligned
        // advances degenerate to the unaligned ones — masking the inter-block
        // gap walk (the R1 "16-aligned coincidence" mask class).
        assert!(
            chunks.iter().any(|c| c.len() % 16 != 0),
            "at least one block must be non-16-aligned to exercise the AES padding gap; got {:?}",
            chunks.iter().map(Vec::len).collect::<Vec<_>>()
        );

        // Lay each block's lz4 bytes at its AES-aligned footprint offset and
        // ECB-encrypt the whole contiguous region.
        let payload_start = crate::testing::wire::pak_entry_wire_size(chunks.len() as u64);
        let mut payload = Vec::new();
        let mut blocks: Vec<(u64, u64)> = Vec::new();
        let mut cursor = payload_start;
        for c in &chunks {
            blocks.push((cursor, cursor + c.len() as u64)); // end = UNALIGNED lz4 length
            payload.extend_from_slice(c);
            let footprint = c.len().next_multiple_of(16);
            payload.resize(payload.len() + (footprint - c.len()), 0); // pad to 16
            cursor += footprint as u64;
        }
        let key = AesKey::new(FIXTURE_AES_KEY);
        crypto::aes256_ecb_encrypt(&key, &mut payload)
            .expect("encrypt aligned multi-block payload");

        let pak = build_v8b_encrypted_single_entry(
            1,
            "LZ4",
            &payload,
            payload.len() as u64,
            plaintext.len() as u64,
            &blocks,
            block_size,
        );
        let reader = PakReader::from_reader_with_key(std::io::Cursor::new(pak), key)
            .expect("open v8b (plaintext index) with key");
        let mut out = Vec::new();
        let written = reader
            .read_entry_to("Content/x.uasset", &mut out)
            .expect("multi-block encrypted+LZ4 must decrypt-then-decompress every block");
        assert_eq!(written, plaintext.len() as u64);
        assert_eq!(
            out, plaintext,
            "multi-block encrypted decode must be byte-exact across all 3 blocks"
        );
    }

    /// #689 R11 (found independently by three reviewers): END-TO-END pin of
    /// the split-size-fields gap for `None`-method encrypted entries. The
    /// READ path (`stream_uncompressed_to`) aligns `uncompressed_size`,
    /// while verify hashes/bounds `compressed_size` — and on inline v3-v9
    /// entries the two fields are independent wire values. A crafted entry
    /// whose compressed extents fit but whose `align16(uncompressed_size)`
    /// overshoots `file_size` (while passing the open-time 8 GiB cap, which
    /// is decoupled from `file_size`) must FAIL verify — not report
    /// `Verified` for an entry `read_entry` then rejects. Also the only
    /// end-to-end coverage of `verify_entry`'s aligned-extent wiring:
    /// deleting the `checked_encrypted_verify_extents` call makes the split
    /// pak verify as `Verified` and this test fail.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn verify_encrypted_none_entry_rejects_split_size_fields() {
        // On-disk payload: 448 bytes (16-aligned); the true unaligned size
        // is 446 — the shape of every real encrypted uncompressed entry
        // (`real_v8b_encrypted_entries` test.txt: 446 stored, 448 on disk).
        let payload: Vec<u8> = (0..448u32).map(|i| (i % 251) as u8).collect();

        // Positive control: equal fields (what every real writer emits)
        // must verify keylessly — so the rejection below is attributable
        // to the field split alone, not some other defect in the pak.
        let pak = build_v8b_encrypted_single_entry(0, "", &payload, 446, 446, &[], 0);
        let reader = PakReader::from_bytes(pak).expect("keyless open (plaintext index)");
        assert_eq!(
            reader
                .verify_entry("Content/x.uasset")
                .expect("well-formed encrypted None entry verifies keylessly"),
            VerifyOutcome::Verified,
        );

        // Split fields: compressed extents fit (446 hashed / 448 on disk)
        // but align16(1_000_000) is far past file_size while still under
        // the open-time 8 GiB uncompressed cap.
        let pak = build_v8b_encrypted_single_entry(0, "", &payload, 446, 1_000_000, &[], 0);
        let reader = PakReader::from_bytes(pak).expect("keyless open (plaintext index)");
        let err = reader
            .verify_entry("Content/x.uasset")
            .expect_err("split size fields must fail verify, not report Verified");
        assert!(
            matches!(
                &err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::OffsetPastFileSize {
                        kind: OffsetPastFileSizeKind::PayloadEndBounds { .. },
                        ..
                    }
                }
            ),
            "must reject on the aligned UNCOMPRESSED extent; got: {err:?}"
        );

        // The read path rejects the same pak the same way — the invariant
        // verify now guarantees (Verified ⟹ readable payload bounds),
        // shown from the other side.
        let pak = build_v8b_encrypted_single_entry(0, "", &payload, 446, 1_000_000, &[], 0);
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::from_reader_with_key(std::io::Cursor::new(pak), key)
            .expect("open v8b (plaintext index) with key");
        let read_err = reader
            .read_entry("Content/x.uasset")
            .expect_err("read must reject the oversized uncompressed extent");
        assert!(
            matches!(
                &read_err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::OffsetPastFileSize { .. }
                }
            ),
            "read rejects the same bounds; got: {read_err:?}"
        );
    }

    /// TODO(Task-4) resolution pin (#634): the stored entry SHA-1 covers the
    /// on-disk CIPHERTEXT `[payload_start, payload_start + compressed_size)`,
    /// including the intra-block AES padding. Every entry in the compressed
    /// fixture must verify keylessly — CRUCIALLY including `test.png`
    /// (compressed_size 7760 = aligned footprint), `nested.txt` (352), and
    /// `zeros.bin` (32), whose block sums are SHORTER than `compressed_size`.
    /// The per-block-walk hash (unaligned block ranges) would mis-hash these
    /// and only pass `test.txt`, whose 272-byte size is coincidentally
    /// 16-aligned — the R1 false-`HashMismatch` regression. Iterating all
    /// four entries makes that degenerate mask impossible.
    #[test]
    fn verify_encrypted_compressed_entries_hash_ciphertext_keylessly() {
        let reader = PakReader::open(encrypted_compressed_fixture())
            .expect("keyless open (plaintext index)");
        for path in ["test.txt", "directory/nested.txt", "zeros.bin", "test.png"] {
            let outcome = reader
                .verify_entry(path)
                .unwrap_or_else(|e| panic!("verify_entry({path}) must run keylessly: {e:?}"));
            assert_eq!(
                outcome,
                VerifyOutcome::Verified,
                "stored SHA1 covers the contiguous ciphertext, so keyless verify of \
                 {path} must pass (a block-walk hash would false-mismatch the \
                 non-16-aligned entries)"
            );
        }
    }

    /// #634 (R8 architect): end-to-end pin of the documented semantic change —
    /// `verify()` reports a fully-per-entry-encrypted archive as FULLY
    /// verified. Pre-#634 the entry-level encrypted skip forced
    /// `is_fully_verified()` to `false`; now the stored per-entry SHA-1 covers
    /// the on-disk ciphertext, so keyless verification of every (encrypted)
    /// entry plus the matching plaintext index hash suffices. The fixture's
    /// footer carries a real (non-zero) index hash, so this exercises the
    /// full `verify()` → `is_fully_verified()` composition, not just the
    /// per-entry arm.
    #[test]
    fn verify_encrypted_compressed_archive_is_fully_verified() {
        let reader = PakReader::open(encrypted_compressed_fixture())
            .expect("keyless open (plaintext index)");
        let stats = reader.verify().expect("verify must run keylessly");
        assert!(
            stats.is_fully_verified(),
            "a pristine fully-encrypted archive with a matching index hash and \
             all entries hashing keylessly must be fully verified: {stats:?}"
        );
    }

    /// Same pin for the UNCOMPRESSED encrypted class, where
    /// `compressed_size` (446) is not 16-aligned — passing requires hashing
    /// the TRUNCATED ciphertext, not the aligned read region.
    #[test]
    fn verify_encrypted_uncompressed_entry_hashes_truncated_ciphertext() {
        let reader =
            PakReader::open(encrypted_entries_fixture()).expect("keyless open (plaintext index)");
        let outcome = reader
            .verify_entry("test.txt")
            .expect("verify_entry must run keylessly on an encrypted entry");
        assert_eq!(outcome, VerifyOutcome::Verified);
    }

    /// `RebasedReader` (#634) maps absolute file offsets into the decrypted
    /// buffer and is the sole seek surface the block streamers drive over an
    /// encrypted entry. Directly pins its Start-only contract (R2 finding):
    /// `Start(abs)` rebases to `abs - base`, offsets below base and the
    /// `Current`/`End` variants fail closed, and an over-read EOFs — so a
    /// malformed block table never reads outside the payload.
    #[test]
    fn rebased_reader_maps_offsets_and_fails_closed() {
        use std::io::{Read, Seek, SeekFrom};
        let payload = b"0123456789ABCDEF"; // 16 bytes
        let base = 1000u64;
        let mut r = RebasedReader::new(payload, base);

        // Start(base) → buffer offset 0; the returned position is absolute.
        assert_eq!(r.seek(SeekFrom::Start(base)).unwrap(), base);
        let mut four = [0u8; 4];
        r.read_exact(&mut four).unwrap();
        assert_eq!(&four, b"0123");

        // Start(base + k) → buffer offset k.
        assert_eq!(r.seek(SeekFrom::Start(base + 10)).unwrap(), base + 10);
        let mut two = [0u8; 2];
        r.read_exact(&mut two).unwrap();
        assert_eq!(&two, b"AB");

        // Below base, and the non-Start variants, all fail closed.
        for pos in [
            SeekFrom::Start(base - 1),
            SeekFrom::Current(0),
            SeekFrom::End(0),
        ] {
            assert_eq!(
                r.seek(pos).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput,
                "{pos:?} must be rejected"
            );
        }

        // A read past the payload end EOFs rather than reading OOB.
        let _ = r.seek(SeekFrom::Start(base + 14)).unwrap();
        let mut over = [0u8; 4];
        assert_eq!(
            r.read_exact(&mut over).unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }

    // ---- Surviving-mutant kill tests (Phase 5a decrypt paths) --------------

    /// Pin the literal value of `MAX_INDEX_BYTES` (1 GiB). The const's
    /// initializer is `1024 * 1024 * 1024`; asserting the resolved literal
    /// kills the `*`→`+` (=3072) and `*`→`/` (=0) initializer mutants. The
    /// RHS is the spelled-out literal, NOT `1024 * 1024 * 1024`, so the
    /// assertion can't be satisfied by a mutated initializer.
    #[test]
    fn max_index_bytes_is_one_gib() {
        assert_eq!(
            MAX_INDEX_BYTES, 1_073_741_824,
            "MAX_INDEX_BYTES must be exactly 1 GiB (1024^3 bytes)"
        );
    }

    /// Pin every field emitted by the `PakEntryHeader::inline_for_test`
    /// builder so a mutant that rewrites any field assignment is caught.
    /// `stream_uncompressed_to` only reads `uncompressed_size`, so without
    /// this the other field assignments are unobserved and survive.
    #[test]
    fn inline_for_test_emits_expected_fields() {
        let h = PakEntryHeader::inline_for_test(4096, true);
        assert_eq!(
            h.uncompressed_size(),
            4096,
            "uncompressed_size must round-trip"
        );
        assert_eq!(
            h.compressed_size(),
            4096,
            "compressed_size mirrors uncompressed_size in the builder"
        );
        assert_eq!(h.offset(), 0, "offset must be 0");
        assert!(
            h.is_encrypted(),
            "is_encrypted must round-trip the `true` arg"
        );
        assert_eq!(
            h.compression_method(),
            &CompressionMethod::None,
            "builder emits no compression"
        );
        assert!(
            h.compression_blocks().is_empty(),
            "builder emits no compression blocks"
        );
        assert_eq!(
            h.compression_block_size(),
            0,
            "builder emits a zero compression_block_size"
        );
        assert_eq!(
            h.sha1(),
            Some(Sha1Digest::ZERO),
            "builder emits a ZERO sha1"
        );

        // The `is_encrypted` arg must actually flow through, not be hardcoded.
        let plain = PakEntryHeader::inline_for_test(16, false);
        assert!(
            !plain.is_encrypted(),
            "is_encrypted must round-trip the `false` arg"
        );
    }

    /// Pin that `PakIndexEntry::for_test` pairs the filename and header it is
    /// handed (guards the trivial constructor against an accidental swap).
    #[test]
    fn pak_index_entry_for_test_pairs_filename_and_header() {
        let header = PakEntryHeader::inline_for_test(32, true);
        let entry = PakIndexEntry::for_test("dir/file.bin".to_string(), header);
        assert_eq!(entry.filename(), "dir/file.bin");
        assert_eq!(entry.header().uncompressed_size(), 32);
        assert!(entry.header().is_encrypted());
    }

    /// Boundary: an encrypted-index footer declaring `index_size` EXACTLY at
    /// `MAX_INDEX_BYTES` must be ACCEPTED by the cap check (strict `>`). The
    /// read then fails later for a different reason (the fake reader can't
    /// serve a 1 GiB index → EOF/Io), so the discriminator is that the error
    /// is NOT `BoundsExceeded`.
    ///
    /// Kills the `>`→`>=` mutant on the `index_size > MAX_INDEX_BYTES` cap:
    /// under `>=`, a size == cap IS rejected as `BoundsExceeded`, which this
    /// assertion forbids.
    #[test]
    fn encrypted_index_size_exactly_at_cap_is_not_bounds_exceeded() {
        use std::io::{self, Cursor, Read, Seek, SeekFrom};

        use byteorder::{LittleEndian, WriteBytesExt};

        // Same FakeReader shape as the oversized test: reports a large
        // file_size so the footer self-consistency check passes and the cap
        // check is the real discriminator, but only backs the footer bytes.
        struct FakeReader {
            inner: Cursor<Vec<u8>>,
            reported_file_size: u64,
        }

        impl Read for FakeReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.inner.read(buf)
            }
        }

        impl Seek for FakeReader {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                match pos {
                    SeekFrom::End(offset) => {
                        let mag = offset.unsigned_abs();
                        let abs_virtual = if offset >= 0 {
                            self.reported_file_size.checked_add(mag)
                        } else {
                            self.reported_file_size.checked_sub(mag)
                        }
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "seek overflow or underflow in FakeReader",
                            )
                        })?;
                        let cursor_len =
                            u64::try_from(self.inner.get_ref().len()).unwrap_or(u64::MAX);
                        let cursor_start = self.reported_file_size.saturating_sub(cursor_len);
                        let cursor_pos = abs_virtual.saturating_sub(cursor_start);
                        let _ = self.inner.seek(SeekFrom::Start(cursor_pos))?;
                        Ok(abs_virtual)
                    }
                    other => self.inner.seek(other),
                }
            }
        }

        // index_size sits EXACTLY at the cap.
        const AT_CAP: u64 = index::MAX_INDEX_BYTES;
        const REPORTED_FILE_SIZE: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB

        let footer_size = version::FOOTER_SIZE_V8B_PLUS;
        let index_offset = REPORTED_FILE_SIZE - footer_size - AT_CAP;

        let mut footer_bytes: Vec<u8> = Vec::new();
        footer_bytes.extend_from_slice(&[0u8; 16]); // encryption_key_guid
        footer_bytes.push(1u8); // encrypted = true
        footer_bytes
            .write_u32::<LittleEndian>(crate::container::pak::version::PAK_MAGIC)
            .unwrap();
        footer_bytes.write_u32::<LittleEndian>(8).unwrap(); // version = v8b
        footer_bytes
            .write_u64::<LittleEndian>(index_offset)
            .unwrap();
        footer_bytes.write_u64::<LittleEndian>(AT_CAP).unwrap();
        footer_bytes.extend_from_slice(&[0u8; 20]); // index_hash
        footer_bytes.extend_from_slice(&[0u8; 5 * 32]); // 5 compression slots
        assert_eq!(footer_bytes.len() as u64, version::FOOTER_SIZE_V8B_PLUS);

        let cursor = Cursor::new(footer_bytes);
        let fake = FakeReader {
            inner: cursor,
            reported_file_size: REPORTED_FILE_SIZE,
        };

        let key = AesKey::new(FIXTURE_AES_KEY);
        let err = PakReader::from_reader_with_key(fake, key).expect_err(
            "a 1 GiB index that can't be served must still fail (just not as BoundsExceeded)",
        );
        assert!(
            !matches!(
                err,
                PaksmithError::InvalidIndex {
                    fault: crate::error::IndexParseFault::BoundsExceeded { .. }
                }
            ),
            "index_size == MAX_INDEX_BYTES must NOT be rejected as BoundsExceeded (strict `>`); got: {err:?}"
        );
    }

    /// `stream_uncompressed_to`, encrypted branch: a payload ending EXACTLY at
    /// `file_size` is valid (strict `>`), so the call returns `Ok` and writes
    /// the decrypted plaintext.
    ///
    /// Kills the `payload_end > file_size` `>`→`>=` mutant: under `>=`, a
    /// payload ending at EOF would be rejected (Err), so the `expect("Ok")`
    /// would fail.
    #[test]
    fn stream_uncompressed_encrypted_payload_ending_at_eof_is_ok() {
        use std::io::Cursor;

        // 16 bytes of ciphertext at offset 0; file_size == payload_end == 16.
        let ciphertext = vec![0u8; 16];
        let mut cursor = Cursor::new(ciphertext);

        let header = PakEntryHeader::inline_for_test(16, true);
        let entry = PakIndexEntry::for_test("at_eof.bin".to_string(), header);
        let key = AesKey::new(FIXTURE_AES_KEY);

        let mut out: Vec<u8> = Vec::new();
        let written = stream_uncompressed_to(&mut cursor, &entry, 16, Some(&key), &mut out)
            .expect("payload ending exactly at file_size must be accepted");
        assert_eq!(written, 16, "must report the full uncompressed size");
        assert_eq!(out.len(), 16, "must write the full uncompressed size");
    }

    /// `stream_uncompressed_to`, encrypted branch: a payload extending PAST
    /// `file_size` must be rejected as `PayloadEndBounds` before reading.
    ///
    /// Kills the `payload_end > file_size` `>`→`==` mutant: under `==`,
    /// `16 == 15` is false, so the guard wouldn't fire and the call would
    /// proceed to read+decrypt and return `Ok`, failing this `expect_err`.
    #[test]
    fn stream_uncompressed_encrypted_payload_past_eof_is_rejected() {
        use std::io::Cursor;

        // 16 bytes available, but file_size claims only 15 → payload_end (16)
        // > file_size (15).
        let ciphertext = vec![0u8; 16];
        let mut cursor = Cursor::new(ciphertext);

        let header = PakEntryHeader::inline_for_test(16, true);
        let entry = PakIndexEntry::for_test("past_eof.bin".to_string(), header);
        let key = AesKey::new(FIXTURE_AES_KEY);

        let mut out: Vec<u8> = Vec::new();
        let err = stream_uncompressed_to(&mut cursor, &entry, 15, Some(&key), &mut out)
            .expect_err("payload extending past file_size must be rejected");
        assert!(
            matches!(
                err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::OffsetPastFileSize {
                        kind: OffsetPastFileSizeKind::PayloadEndBounds { .. },
                        ..
                    }
                }
            ),
            "must reject as PayloadEndBounds; got: {err:?}"
        );
    }

    /// `read_decrypted_compressed_payload`'s compressed-size cap (#634): an
    /// inline encrypted+compressed entry whose `compressed_size` exceeds
    /// `MAX_UNCOMPRESSED_ENTRY_BYTES` (8 GiB) must be rejected as
    /// `BoundsExceeded` on `CompressedSize` BEFORE any I/O. The v3-v9 inline
    /// index applies no parse-time cap on `compressed_size` (unlike the v10+
    /// encoded parser at `entry_header.rs`), so this free-function check is
    /// the only enforcement point for inline entries. The cap runs first in
    /// the body, ahead of every seek/read/decrypt, so an empty in-memory
    /// `Cursor` suffices — no multi-GiB file is required.
    ///
    /// Kills the delete-cap-body mutant: with the check gone, `comp = MAX+1`
    /// would flow to `checked_payload_end` and surface as `OffsetPastFileSize`
    /// (the tiny `file_size`), not `BoundsExceeded`, failing this assertion.
    #[test]
    fn read_decrypted_compressed_payload_over_cap_is_bounds_exceeded() {
        use std::io::Cursor;

        // `inline_for_test` sets `compressed_size == uncompressed_size`, so
        // `MAX + 1` yields a `compressed_size` exactly one byte over the cap.
        let header = PakEntryHeader::inline_for_test(MAX_UNCOMPRESSED_ENTRY_BYTES + 1, true);
        let entry = PakIndexEntry::for_test("over_cap.bin".to_string(), header);
        let key = AesKey::new(FIXTURE_AES_KEY);

        let mut file = Cursor::new(Vec::<u8>::new());
        let err = read_decrypted_compressed_payload(&mut file, &entry, 100, 0, &key)
            .expect_err("compressed_size past the 8 GiB cap must be rejected before any read");
        assert!(
            matches!(
                err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::BoundsExceeded {
                        field: WireField::CompressedSize,
                        ..
                    }
                }
            ),
            "must reject as BoundsExceeded on CompressedSize; got: {err:?}"
        );
    }

    /// Boundary sibling of the over-cap test: a `compressed_size` EXACTLY at
    /// `MAX_UNCOMPRESSED_ENTRY_BYTES` must PASS the cap (strict `>`).
    ///
    /// Tests `ensure_compressed_size_within_cap` DIRECTLY — not through
    /// `read_decrypted_compressed_payload` — precisely so a
    /// `checked_payload_end` mutant that bypasses the downstream EOF guard
    /// can't make this at-cap case allocate the full 8 GiB and time the whole
    /// mutation run out. The over-cap sibling still exercises the in-path call
    /// (comp = MAX+1 is rejected before any allocation), so the call site stays
    /// covered.
    ///
    /// Kills the `>`→`>=` mutant on `comp > MAX_UNCOMPRESSED_ENTRY_BYTES`:
    /// under `>=`, `comp == cap` returns `BoundsExceeded`, which `Ok(())`
    /// forbids.
    #[test]
    fn ensure_compressed_size_at_cap_is_accepted() {
        ensure_compressed_size_within_cap(MAX_UNCOMPRESSED_ENTRY_BYTES, "at_cap.bin")
            .expect("comp == MAX_UNCOMPRESSED_ENTRY_BYTES must pass the cap (strict `>`)");
    }

    /// `checked_aligned_payload_len` (#689 Copilot finding): an encrypted
    /// payload whose UNALIGNED `size` fits within `file_size` but whose
    /// 16-aligned extent overshoots must be rejected — this is the exact
    /// gap where `verify_entry` used to report `Verified` for a crafted
    /// pak that `read_entry` then fails to read. Numbers mirror the real
    /// v8b `test.txt` (446 stored / 448 aligned): with `file_size == 446`
    /// the truncated hash range fits but the padding is missing.
    #[test]
    fn aligned_payload_len_rejects_missing_padding() {
        let err = checked_aligned_payload_len(0, 446, 446, "test.txt")
            .expect_err("aligned extent (448) past file_size (446) must be rejected");
        assert!(
            matches!(
                err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::OffsetPastFileSize {
                        kind: OffsetPastFileSizeKind::PayloadEndBounds {
                            payload_end: 448,
                            file_size_max: 446,
                        },
                        ..
                    }
                }
            ),
            "must reject as PayloadEndBounds on the ALIGNED end; got: {err:?}"
        );
    }

    /// Boundary sibling: with the padding present (`file_size == 448`) the
    /// same payload passes, and the returned length is the aligned 448 —
    /// pinning the `div_ceil(16) * 16` math. A mutant degenerating
    /// `aligned` to `size` would wrongly ACCEPT the truncated input,
    /// failing the rejection test above (which catches it); one inflating
    /// `aligned` would wrongly reject the padded input, failing this test.
    #[test]
    fn aligned_payload_len_with_padding_present_is_ok() {
        let aligned = checked_aligned_payload_len(0, 446, 448, "test.txt")
            .expect("exact aligned fit must be accepted");
        assert_eq!(aligned, 448, "must return the 16-aligned extent");
        // Already-aligned size: aligned == size, no padding required.
        let exact = checked_aligned_payload_len(0, 32, 32, "zeros.bin")
            .expect("16-aligned size needs no padding slack");
        assert_eq!(exact, 32);
    }

    /// #689 R11 security finding: for a `None`-method (uncompressed)
    /// encrypted entry the READ path aligns `uncompressed_size`, and on
    /// inline v3-v9 entries the two size fields are independent wire
    /// values — so verify must bounds-check `align16(uncompressed_size)`
    /// too, or a split-fields crafted entry (compressed extent fits,
    /// uncompressed extent overshoots) verifies but cannot be read.
    /// Numbers mirror the reviewer's exploit: comp = 432 (16-aligned,
    /// fits in the 448-byte budget), uncomp = 460 (aligns to 464 > 448).
    #[test]
    fn encrypted_verify_extents_reject_split_fields_for_uncompressed_method() {
        let err = checked_encrypted_verify_extents(0, 432, 460, true, 448, "split.bin")
            .expect_err("uncompressed read extent (464) past file_size (448) must be rejected");
        assert!(
            matches!(
                err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::OffsetPastFileSize {
                        kind: OffsetPastFileSizeKind::PayloadEndBounds {
                            payload_end: 464,
                            file_size_max: 448,
                        },
                        ..
                    }
                }
            ),
            "must reject on the aligned UNCOMPRESSED extent; got: {err:?}"
        );
    }

    /// Guard-inversion sibling: for COMPRESSED methods the read path
    /// consumes `align16(compressed_size)` and never touches
    /// `uncompressed_size` as an on-disk extent — the same split fields
    /// must PASS when the method is not `None`. Kills the
    /// `is_uncompressed_method` guard->true mutant (which would wrongly
    /// apply the uncompressed check to compressed entries), while the
    /// rejection test above kills guard->false.
    #[test]
    fn encrypted_verify_extents_ignore_uncompressed_field_for_compressed_methods() {
        checked_encrypted_verify_extents(0, 432, 460, false, 448, "split.bin")
            .expect("compressed-method extents must ignore the uncompressed field");
    }

    /// Real-archive shape: equal fields (every genuine `None`-method
    /// encrypted entry) pass under both method classes with the padding
    /// present.
    #[test]
    fn encrypted_verify_extents_equal_fields_are_ok() {
        checked_encrypted_verify_extents(0, 446, 446, true, 448, "test.txt")
            .expect("equal fields with padding present must verify (uncompressed)");
        checked_encrypted_verify_extents(0, 446, 446, false, 448, "test.txt")
            .expect("equal fields with padding present must verify (compressed)");
    }

    /// Overflow guard: a `size` near `u64::MAX` overflows the align-up
    /// multiply and must surface as the typed `U64ArithmeticOverflow`,
    /// not a panic or wraparound.
    #[test]
    fn aligned_payload_len_overflow_is_typed() {
        let err = checked_aligned_payload_len(0, u64::MAX, u64::MAX, "huge.bin")
            .expect_err("align-up of u64::MAX must overflow");
        assert!(
            matches!(
                err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::U64ArithmeticOverflow {
                        operation: OverflowSite::PayloadEnd,
                        ..
                    }
                }
            ),
            "must be a typed overflow fault; got: {err:?}"
        );
    }

    /// `PakReader`'s `Debug` impl must render the struct name and the `key`
    /// field, and the key must appear redacted (never as raw bytes).
    ///
    /// Kills the `<impl Debug>::fmt -> Ok(())` mutant: under that mutant
    /// `format!` yields an empty string, so every `contains` assertion fails.
    #[test]
    fn pak_reader_debug_renders_redacted_key() {
        use std::fmt::Write as _;

        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(encrypted_index_fixture(), key)
            .expect("open encrypted-index fixture for Debug test");
        let s = format!("{reader:?}");
        assert!(s.contains("PakReader"), "Debug must name the struct: {s}");
        assert!(s.contains("key"), "Debug must render the `key` field: {s}");
        assert!(
            s.contains("<redacted>"),
            "the key must render via AesKey's redacted Debug: {s}"
        );
        // Defense-in-depth: the real key bytes must never leak. Build the
        // lowercase hex of the full key and assert it's absent from the
        // Debug output.
        let mut key_hex = String::with_capacity(FIXTURE_AES_KEY.len() * 2);
        for b in FIXTURE_AES_KEY {
            write!(key_hex, "{b:02x}").unwrap();
        }
        assert!(
            !s.contains(&key_hex),
            "Debug output must not contain the raw key hex"
        );
    }

    /// `PakReader::verify()` must return non-default `VerifyStats` for a valid
    /// encrypted-index fixture opened with its key: the main index is hashed
    /// and verified, so `index_verified` is `true`.
    ///
    /// Kills the `verify -> Ok(Default::default())` mutant: a default
    /// `VerifyStats` has `index_verified == false`, so this assertion fails
    /// under the mutant. Distinct from the `verify_index()` tests — this
    /// exercises the stats-returning entry point.
    #[test]
    fn verify_returns_index_verified_for_encrypted_fixture() {
        let key = AesKey::new(FIXTURE_AES_KEY);
        let reader = PakReader::open_with_key(encrypted_index_fixture(), key)
            .expect("open encrypted-index fixture for verify() test");
        let stats = reader
            .verify()
            .expect("verify() must not error on a valid encrypted fixture with a key");
        assert!(
            stats.index_verified(),
            "verify() must report the main index as verified (non-default stats)"
        );
    }

    /// The extent of a v5 inline header at offset 1000 with sizes
    /// `(compressed, uncompressed)`, zlib over `blocks` if there are any.
    #[cfg(feature = "__test_utils")]
    fn extent_of(sizes: (u64, u64), blocks: &[(u64, u64)], flags: u8) -> std::ops::Range<u64> {
        extent_at(PakVersion::RelativeChunkOffsets, sizes, blocks, flags)
    }

    /// [`extent_of`] for an archive of `version`.
    #[cfg(feature = "__test_utils")]
    fn extent_at(
        version: PakVersion,
        (c, u): (u64, u64),
        blocks: &[(u64, u64)],
        flags: u8,
    ) -> std::ops::Range<u64> {
        let method = u32::from(!blocks.is_empty());
        let mut record = Vec::new();
        crate::testing::wire::write_pak_entry(
            &mut record,
            1000,
            c,
            u,
            method,
            &[0; 20],
            blocks,
            0,
            flags,
        );
        PakEntryHeader::read_from(&mut Cursor::new(record), version, &[])
            .unwrap()
            .payload_extent(version)
    }

    /// The extent runs from the record through the payload a read takes:
    /// a stored entry's `uncompressed_size` even past `compressed_size`,
    /// and a compressed entry's `compressed_size` after its 57 +
    /// 16-per-block header copy, even past its last block's end, each
    /// AES-aligned when encrypted. Sizes that overflow saturate the end.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn payload_extent_spans_the_header_copy_and_the_payload_read() {
        assert_eq!(extent_of((10, 10), &[], 0), 1000..1063);
        assert_eq!(extent_of((10, 30), &[], 0), 1000..1083);
        assert_eq!(extent_of((30, 10), &[], 0), 1000..1083);
        assert_eq!(extent_of((446, 446), &[], 1), 1000..1501);
        assert_eq!(extent_of((446, 450), &[], 1), 1000..1517);
        let blocks = [(89, 100), (100, 120)];
        assert_eq!(extent_of((40, 200), &blocks, 0), 1000..1129);
        assert_eq!(extent_of((40, 200), &blocks, 1), 1000..1137);
        assert_eq!(extent_of((u64::MAX - 8, 0), &[], 1).end, u64::MAX);
        assert_eq!(extent_of((u64::MAX - 8, 0), &[], 0).end, u64::MAX);
    }

    /// A block naming bytes past `compressed_size`, as a forward alias
    /// into another entry's region does, widens the extent to its end,
    /// whichever block it is; an end past `u64::MAX` saturates.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn payload_extent_widens_to_the_furthest_block_end() {
        assert_eq!(
            extent_of((31, 200), &[(89, 100), (5000, 5040)], 0),
            1000..6040
        );
        assert_eq!(
            extent_of((31, 200), &[(5000, 5040), (89, 100)], 0),
            1000..6040
        );
        assert_eq!(extent_of((31, 200), &[(89, u64::MAX)], 0).end, u64::MAX);
    }

    /// Before v5 block offsets are file-relative, and a read refuses the
    /// entry before following them, so the extent leaves them out.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn payload_extent_leaves_out_pre_v5_blocks() {
        let blocks = [(89, 100), (5000, 5040)];
        assert_eq!(
            extent_at(PakVersion::IndexEncryption, (31, 200), &blocks, 0),
            1000..1120
        );
        for version in [PakVersion::RelativeChunkOffsets, PakVersion::PathHashIndex] {
            assert_eq!(extent_at(version, (31, 200), &blocks, 0), 1000..6040);
        }
    }

    /// One hashed zlib entry whose only block runs to 1 MiB, past the
    /// end of the few-hundred-byte archive.
    #[cfg(feature = "__test_utils")]
    fn block_past_the_file_pak() -> Vec<u8> {
        aliased_v5_pak(&["Content/a.bin"], &[7; 16], &[(73, 1 << 20)], true)
    }

    /// Open checks only `offset + header + compressed_size` against the
    /// file, so an entry whose block runs past it still opens, and its
    /// extent reaches that block's end.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn open_accepts_a_block_past_the_file_and_its_extent_reaches_it() {
        let pak = block_past_the_file_pak();
        assert!(pak.len() < 1 << 20);
        let reader = PakReader::from_bytes(pak).unwrap();
        let meta = reader.entries().next().unwrap();
        assert_eq!(meta.payload_extent(), Some(0..1 << 20));
    }

    /// The sum of the extents `reader.entries()` reports.
    #[cfg(feature = "__test_utils")]
    fn extent_total(reader: &PakReader) -> u64 {
        reader
            .entries()
            .map(|m| m.payload_extent().unwrap())
            .map(|e| e.end - e.start)
            .sum()
    }

    /// The sum of the parts inside a file of `file_size` bytes of the
    /// extents `reader.entries()` reports, worked out apart from
    /// `extent_in_file`, which the code under test uses.
    fn in_file_total(reader: &PakReader, file_size: u64) -> u64 {
        reader
            .entries()
            .map(|m| m.payload_extent().unwrap())
            .map(|e| e.end.min(file_size).saturating_sub(e.start))
            .sum()
    }

    /// v5 flat pak whose `Content/a.bin` and `Content/b.bin` both name the
    /// hashed 256-byte stored record at offset 0. `b`'s index record claims
    /// 400 bytes, so its in-data copy disagrees with it.
    #[cfg(feature = "__test_utils")]
    fn mismatched_alias_pak() -> Vec<u8> {
        use sha1::{Digest, Sha1};

        use crate::testing::wire::write_pak_entry;

        let payload = [7; 256];
        let sha1: [u8; 20] = Sha1::digest(payload).into();
        let record = |size| {
            let mut record = Vec::new();
            write_pak_entry(&mut record, 0, size, size, 0, &sha1, &[], 0, 0);
            record
        };
        let mut pak = record(256);
        pak.extend_from_slice(&payload);
        append_legacy_index(
            &mut pak,
            5,
            &[
                ("Content/a.bin", record(256)),
                ("Content/b.bin", record(400)),
            ],
        );
        pak
    }

    /// `verify()` charges an entry before reading it: the second entry's
    /// extent takes the total past the archive's size, so its in-data copy,
    /// which disagrees with its index record, is never read.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn verify_charges_an_entry_before_reading_it() {
        let reader = PakReader::from_bytes(mismatched_alias_pak()).unwrap();
        let alone = reader.verify_entry("Content/b.bin").unwrap_err();
        assert!(
            matches!(
                alone,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::FieldMismatch {
                        field: WireField::CompressedSize,
                        ..
                    },
                }
            ),
            "got: {alone:?}"
        );
        let err = reader.verify().unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::BoundsExceeded {
                        field: WireField::PayloadExtentTotal,
                        path: Some(p),
                        ..
                    },
                } if p == "Content/b.bin"
            ),
            "got: {err:?}"
        );
    }

    /// `verify()` charges each entry it hashes against the archive's size,
    /// so two names of one record are refused at the second, whose extent
    /// takes the total past it. That name still verifies alone, and one
    /// name of the same record verifies in a whole-archive pass.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn verify_refuses_aliases_whose_extents_exceed_the_archive() {
        let names = ["Content/a.bin", "Content/b.bin"];
        let pak = aliased_v5_pak(&names, &[7; 256], &[], true);
        let file_size = pak.len() as u64;
        let reader = PakReader::from_bytes(pak).unwrap();
        let charged = extent_total(&reader);
        assert!(charged > file_size, "{charged} must exceed {file_size}");
        let err = reader.verify().unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::BoundsExceeded {
                        field: WireField::PayloadExtentTotal,
                        value,
                        limit,
                        unit: BoundsUnit::Bytes,
                        path: Some(p),
                    },
                } if *value == charged && *limit == file_size && p == names[1]
            ),
            "got: {err:?}"
        );
        let alone = reader.verify_entry(names[1]).unwrap();
        assert_eq!(alone, VerifyOutcome::Verified);
        let single = aliased_v5_pak(&names[..1], &[7; 256], &[], true);
        let stats = PakReader::from_bytes(single).unwrap().verify().unwrap();
        assert_eq!(stats.entries_verified(), 1);
    }

    /// Entries `verify()` skips read nothing, so they aren't charged.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn verify_does_not_charge_skipped_entries() {
        let names = ["Content/a.bin", "Content/b.bin"];
        let pak = aliased_v5_pak(&names, &[7; 256], &[], false);
        let file_size = pak.len() as u64;
        let reader = PakReader::from_bytes(pak).unwrap();
        let extents = extent_total(&reader);
        assert!(extents > file_size, "{extents} must exceed {file_size}");
        assert_eq!(reader.verify().unwrap().entries_skipped_no_hash(), 2);
    }

    /// `verify()` admits ordinary archives under its ledger.
    #[test]
    fn verify_admits_archives_whose_entries_do_not_alias() {
        for name in ["minimal_v6.pak", "real_v8b_encrypted_entries.pak"] {
            let reader = PakReader::open(fixture(name)).unwrap();
            let stats = reader.verify().unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert!(stats.entries_verified() > 0, "{name}");
        }
    }

    /// v4 flat pak of `count` zlib records, each a 32-byte payload under
    /// one block at its file-relative position, AES-flagged when
    /// `encrypted`, each SHA-1 its payload's.
    #[cfg(feature = "__test_utils")]
    fn v4_compressed_pak(count: u8, encrypted: bool) -> Vec<u8> {
        use sha1::{Digest, Sha1};

        use crate::testing::wire::write_pak_entry;

        let flags = u8::from(encrypted);
        let mut pak = Vec::new();
        let mut entries = Vec::new();
        for i in 0..count {
            let offset = pak.len() as u64;
            let payload = [i; 32];
            let len = payload.len() as u64;
            let sha1: [u8; 20] = Sha1::digest(payload).into();
            let start = offset + crate::testing::wire::pak_entry_wire_size(1);
            let blocks = [(start, start + len)];
            write_pak_entry(&mut pak, 0, len, 64, 1, &sha1, &blocks, 64, flags);
            pak.extend_from_slice(&payload);
            let mut record = Vec::new();
            write_pak_entry(&mut record, offset, len, 64, 1, &sha1, &blocks, 64, flags);
            entries.push((format!("Content/{i}.bin"), record));
        }
        append_legacy_index(&mut pak, 4, &entries);
        pak
    }

    /// `verify()` hashes a v4 encrypted compressed entry as contiguous
    /// ciphertext and never follows its file-relative blocks, so it charges
    /// its record and payload alone. Taken as entry-relative, these six
    /// entries' extents would sum past the archive's size.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn verify_charges_pre_v5_entries_without_their_blocks() {
        let pak = v4_compressed_pak(6, true);
        let file_size = pak.len() as u64;
        let reader = PakReader::from_bytes(pak).unwrap();
        let as_relative: u64 = reader
            .index
            .entries()
            .iter()
            .map(|e| e.payload_extent(PakVersion::RelativeChunkOffsets))
            .map(|e| e.end - e.start)
            .sum();
        assert!(as_relative > file_size, "{as_relative} vs {file_size}");
        assert_eq!(reader.verify().unwrap().entries_verified(), 6);
    }

    /// Like a read (#637), `verify()` refuses a plaintext compressed entry
    /// whose v4 blocks are file-relative.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn verify_refuses_pre_v5_plaintext_compressed_entries() {
        let reader = PakReader::from_bytes(v4_compressed_pak(2, false)).unwrap();
        let errs = [
            reader.verify().unwrap_err(),
            reader.verify_entry("Content/1.bin").unwrap_err(),
        ];
        for err in errs {
            assert!(
                matches!(err, PaksmithError::UnsupportedVersion { version: 4 }),
                "got: {err:?}"
            );
        }
    }

    /// The ledger charges only the part of an extent inside the file, so a
    /// lone entry whose block runs past it is refused for that block, as
    /// `verify_entry` refuses it.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn verify_names_a_block_past_the_file() {
        let pak = block_past_the_file_pak();
        let reader = PakReader::from_bytes(pak).unwrap();
        let errs = [
            reader.verify().unwrap_err(),
            reader.verify_entry("Content/a.bin").unwrap_err(),
        ];
        for err in errs {
            assert!(
                matches!(
                    err,
                    PaksmithError::InvalidIndex {
                        fault: IndexParseFault::BlockBoundsViolation { .. },
                    }
                ),
                "got: {err:?}"
            );
        }
    }

    /// An in-data copy that claims more than its index record, here a block
    /// table on a stored entry, is parsed only to the index record's size,
    /// so reading and verifying it stop there with a record-size mismatch.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn in_data_copy_is_parsed_only_to_its_index_records_size() {
        use sha1::{Digest, Sha1};

        use crate::testing::wire::write_pak_entry;

        let payload = [7; 16];
        let sha1: [u8; 20] = Sha1::digest(payload).into();
        let mut pak = Vec::new();
        write_pak_entry(&mut pak, 0, 16, 16, 1, &sha1, &[(0, 0); 64], 0, 0);
        pak.extend_from_slice(&payload);
        let mut record = Vec::new();
        write_pak_entry(&mut record, 0, 16, 16, 0, &sha1, &[], 0, 0);
        append_legacy_index(&mut pak, 5, &[("Content/a.bin", record)]);

        let reader = PakReader::from_bytes(pak).unwrap();
        let errs = [
            reader.read_entry("Content/a.bin").unwrap_err(),
            reader.verify_entry("Content/a.bin").unwrap_err(),
        ];
        for err in errs {
            assert!(
                matches!(
                    &err,
                    PaksmithError::InvalidIndex {
                        fault: IndexParseFault::FieldMismatch {
                            path,
                            field: WireField::RecordSize,
                            index_value,
                            payload_value,
                        },
                    } if path == "Content/a.bin" && index_value == "53" && payload_value == "over 53"
                ),
                "got: {err:?}"
            );
        }
    }

    type ReadFn = fn(&dyn ContainerReader, &str) -> crate::Result<Vec<u8>>;

    /// The two ways to read an entry: `read_entry`, and `read_entry_to`
    /// into a `Vec`.
    const READS: [ReadFn; 2] = [
        |reader, path| reader.read_entry(path),
        |reader, path| {
            let mut out = Vec::new();
            reader.read_entry_to(path, &mut out).map(|_| out)
        },
    ];

    #[cfg(feature = "__test_utils")]
    fn budgeted(pak: &[u8]) -> PakReader {
        PakReader::from_bytes(pak.to_vec())
            .unwrap()
            .with_read_budget()
            .unwrap()
    }

    /// Whether `err` is the budget's refusal of `path` for taking the
    /// total of payload extents past the archive's size.
    #[cfg(feature = "__test_utils")]
    fn is_extent_refusal(err: &PaksmithError, path: &str) -> bool {
        matches!(
            err,
            PaksmithError::InvalidIndex {
                fault: IndexParseFault::BoundsExceeded {
                    field: WireField::PayloadExtentTotal,
                    path: Some(p),
                    ..
                },
            } if p == path
        )
    }

    /// A budgeted reader refuses, by either read, the second name of one
    /// record, whose extent takes the total past the archive's size, and
    /// refuses it again on a retry. An unbudgeted reader reads both.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_budget_refuses_the_alias_past_the_archives_size() {
        let names = ["Content/a.bin", "Content/b.bin"];
        let payload = [7; 256];
        let pak = aliased_v5_pak(&names, &payload, &[], false);
        let file_size = pak.len() as u64;
        for read in READS {
            let unbudgeted = PakReader::from_bytes(pak.clone()).unwrap();
            for name in names {
                assert_eq!(read(&unbudgeted, name).unwrap(), payload, "{name}");
            }
            let charged = extent_total(&unbudgeted);
            assert!(charged > file_size, "{charged} must exceed {file_size}");
            let reader = budgeted(&pak);
            assert_eq!(read(&reader, names[0]).unwrap(), payload);
            let err = read(&reader, names[1]).unwrap_err();
            assert!(
                matches!(
                    &err,
                    PaksmithError::InvalidIndex {
                        fault: IndexParseFault::BoundsExceeded {
                            field: WireField::PayloadExtentTotal,
                            value,
                            limit,
                            unit: BoundsUnit::Bytes,
                            path: Some(p),
                        },
                    } if *value == charged && *limit == file_size && p == names[1]
                ),
                "got: {err:?}"
            );
            let again = read(&reader, names[1]).unwrap_err();
            assert!(is_extent_refusal(&again, names[1]), "got: {again:?}");
        }
    }

    /// A budgeted reader charges an entry once: its later reads are
    /// admitted up to the limit though a second charge of its extent would
    /// pass the archive's size, and the read past the limit is refused.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_budget_admits_a_second_read_free_and_refuses_a_third() {
        let name = "Content/a.bin";
        let payload = [7; 256];
        let pak = aliased_v5_pak(&[name], &payload, &[], false);
        let file_size = pak.len() as u64;
        let extent = extent_total(&PakReader::from_bytes(pak.clone()).unwrap());
        assert!(2 * extent > file_size, "{extent} vs {file_size}");
        let limit = u64::from(max_reads_per_entry());
        for read in READS {
            let reader = budgeted(&pak);
            for _ in 0..limit {
                assert_eq!(read(&reader, name).unwrap(), payload);
            }
            let err = read(&reader, name).unwrap_err();
            assert!(
                matches!(
                    &err,
                    PaksmithError::InvalidIndex {
                        fault: IndexParseFault::BoundsExceeded {
                            field: WireField::EntryReads,
                            value,
                            limit: l,
                            unit: BoundsUnit::Items,
                            path: Some(p),
                        },
                    } if *value == limit + 1 && *l == limit && p == name
                ),
                "got: {err:?}"
            );
        }
    }

    /// A budgeted reader reports a path it lacks as `EntryNotFound`, and
    /// still reads the entries it has.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_budget_keeps_entry_not_found() {
        let payload = [7; 256];
        let pak = aliased_v5_pak(&["Content/a.bin"], &payload, &[], false);
        for read in READS {
            let reader = budgeted(&pak);
            let err = read(&reader, "Content/b.bin").unwrap_err();
            assert!(
                matches!(&err, PaksmithError::EntryNotFound { path } if path == "Content/b.bin"),
                "got: {err:?}"
            );
            assert_eq!(read(&reader, "Content/a.bin").unwrap(), payload);
        }
    }

    /// A budgeted reader charges an entry before reading it: the second
    /// entry's extent takes the total past the archive's size, so its
    /// in-data copy, which disagrees with its index record, is never read.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_budget_charges_an_entry_before_reading_it() {
        let pak = mismatched_alias_pak();
        for read in READS {
            let unbudgeted = PakReader::from_bytes(pak.clone()).unwrap();
            let alone = read(&unbudgeted, "Content/b.bin").unwrap_err();
            assert!(
                matches!(
                    alone,
                    PaksmithError::InvalidIndex {
                        fault: IndexParseFault::FieldMismatch {
                            field: WireField::CompressedSize,
                            ..
                        },
                    }
                ),
                "got: {alone:?}"
            );
            let reader = budgeted(&pak);
            let _ = read(&reader, "Content/a.bin").unwrap();
            let err = read(&reader, "Content/b.bin").unwrap_err();
            assert!(is_extent_refusal(&err, "Content/b.bin"), "got: {err:?}");
        }
    }

    /// A failed reservation of the budget's read counts surfaces as a
    /// typed fault asking for one count per entry.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_budget_surfaces_entry_read_counts_allocation_failed() {
        use crate::seams::SeamSite;
        use crate::testing::oom::arm_at;

        let names = ["Content/a.bin", "Content/b.bin"];
        let reader = PakReader::from_bytes(aliased_v5_pak(&names, &[7; 16], &[], false)).unwrap();
        let _guard = arm_at(SeamSite::Pak(PakSeam::EntryReadCounts), 0);
        let err = reader.with_read_budget().unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::AllocationFailed {
                        context: AllocationContext::EntryReadCounts,
                        requested: 2,
                        path: None,
                        ..
                    },
                }
            ),
            "got: {err:?}"
        );
    }

    /// `open` and `open_with` under the default options give an unbudgeted
    /// reader, and `open_with` asked for a read budget a budgeted one.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn open_with_budgets_the_reader_only_when_asked() {
        use crate::container::{OpenOptions, open, open_with};

        let names = ["Content/a.bin", "Content/b.bin"];
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), aliased_v5_pak(&names, &[7; 256], &[], false)).unwrap();
        let unbudgeted = [
            open(file.path(), None).unwrap(),
            open_with(file.path(), None, &OpenOptions::default()).unwrap(),
            open_with(file.path(), None, &OpenOptions::new()).unwrap(),
        ];
        for reader in unbudgeted {
            for name in names {
                let _ = reader.read_entry(name).unwrap();
            }
        }
        let options = OpenOptions::new().with_read_budget();
        let reader = open_with(file.path(), None, &options).unwrap();
        let _ = reader.read_entry(names[0]).unwrap();
        let err = reader.read_entry(names[1]).unwrap_err();
        assert!(is_extent_refusal(&err, names[1]), "got: {err:?}");
    }

    /// Flat pak of `version` whose `Content/bad.bin` is `bad`, a record at
    /// offset 0 over 16 payload bytes, followed by `Content/good.bin`, a
    /// stored record of 256 bytes of 7.
    #[cfg(feature = "__test_utils")]
    fn bad_then_good_pak(version: u32, bad: &[u8]) -> Vec<u8> {
        bad_then_aliased_pak(version, bad, &["Content/good.bin"])
    }

    /// [`bad_then_good_pak`] with the good record named once per entry of
    /// `good_names`.
    #[cfg(feature = "__test_utils")]
    fn bad_then_aliased_pak(version: u32, bad: &[u8], good_names: &[&str]) -> Vec<u8> {
        use crate::testing::wire::write_pak_entry;

        let mut pak = bad.to_vec();
        pak.extend_from_slice(&[7; 16]);
        let mut good = Vec::new();
        write_pak_entry(
            &mut good,
            pak.len() as u64,
            256,
            256,
            0,
            &[0; 20],
            &[],
            0,
            0,
        );
        pak.extend_from_slice(&good);
        pak.extend_from_slice(&[7; 256]);
        let mut entries = vec![("Content/bad.bin", bad.to_vec())];
        entries.extend(good_names.iter().map(|name| (*name, good.clone())));
        append_legacy_index(&mut pak, version, &entries);
        pak
    }

    /// Whether a damaged record's read failed with the fault expected of it,
    /// given the archive's size.
    #[cfg(feature = "__test_utils")]
    type IsFault = fn(&PaksmithError, u64) -> bool;

    /// Whether `err` refuses a payload ending at `end` in a file of
    /// `file_size` bytes.
    #[cfg(feature = "__test_utils")]
    fn payload_ends_at(err: &PaksmithError, end: u64, file_size: u64) -> bool {
        matches!(
            err,
            PaksmithError::InvalidIndex {
                fault: IndexParseFault::OffsetPastFileSize {
                    kind: OffsetPastFileSizeKind::PayloadEndBounds {
                        payload_end,
                        file_size_max,
                    },
                    ..
                },
            } if *payload_end == end && *file_size_max == file_size
        )
    }

    /// Records for `bad_then_good_pak`, each damaged so that a read's
    /// checks of the index record refuse it, as `(version, keyed, record,
    /// its fault)`.
    #[cfg(feature = "__test_utils")]
    fn damaged_records() -> [(u32, bool, Vec<u8>, IsFault); 8] {
        use crate::testing::wire::write_pak_entry;

        let record = |compressed, uncompressed, method, blocks: &[(u64, u64)], flags| {
            let mut record = Vec::new();
            write_pak_entry(
                &mut record,
                0,
                compressed,
                uncompressed,
                method,
                &[0; 20],
                blocks,
                0,
                flags,
            );
            record
        };
        let past = [(73, 1 << 20)];
        // A record's sizes don't change its length, so the archive's size.
        let size_with = |bad: &[u8]| bad_then_good_pak(5, bad).len() as u64;
        // Stored and one-block records whose payload ends at the file's
        // end, and past it once aligned to 16 bytes.
        let stored_to_end = size_with(&record(16, 0, 0, &[], 1)) - 53;
        let zlib_to_end = size_with(&record(0, 16, 1, &[(73, 89)], 1)) - 73;
        assert!(stored_to_end % 16 != 0 && zlib_to_end % 16 != 0);
        let empty_to_end = size_with(&record(0, 16, 1, &[], 0)) - 57;
        let block_past: IsFault = |err, file_size| {
            matches!(
                err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::BlockBoundsViolation {
                        block_index: 0,
                        kind: BlockBoundsKind::EndPastFileSize {
                            block_end: 0x10_0000,
                            file_size_max,
                        },
                        ..
                    },
                } if *file_size_max == file_size
            )
        };
        let payload_past: IsFault = |err, file_size| payload_ends_at(err, 0x10_0035, file_size);
        let stored_aligned_past: IsFault =
            |err, size| payload_ends_at(err, 53 + (size - 53).next_multiple_of(16), size);
        let zlib_aligned_past: IsFault =
            |err, size| payload_ends_at(err, 73 + (size - 73).next_multiple_of(16), size);
        let keyless: IsFault = |err, _| matches!(err, PaksmithError::Decryption { path: Some(p) } if p == "Content/bad.bin");
        let pre_v5: IsFault =
            |err, _| matches!(err, PaksmithError::UnsupportedVersion { version: 4 });
        let no_blocks: IsFault = |err, _| {
            matches!(
                err,
                PaksmithError::Decompression {
                    path,
                    offset: 0,
                    fault: DecompressionFault::SizeUnderrun {
                        actual: 0,
                        expected: 16,
                    },
                } if path == "Content/bad.bin"
            )
        };
        let stored_aligned = record(16, stored_to_end, 0, &[], 1);
        let zlib_aligned = record(zlib_to_end, 16, 1, &[(73, 89)], 1);
        [
            (5, false, record(16, 16, 1, &past, 0), block_past),
            (5, false, record(16, 1 << 20, 0, &[], 0), payload_past),
            (5, true, stored_aligned, stored_aligned_past),
            (5, true, zlib_aligned, zlib_aligned_past),
            (5, false, record(16, 16, 1, &past, 1), keyless),
            (5, false, record(16, 16, 0, &[], 1), keyless),
            (4, false, record(16, 16, 1, &past, 0), pre_v5),
            (5, false, record(empty_to_end, 16, 1, &[], 0), no_blocks),
        ]
    }

    /// A budgeted reader refuses an entry its read's checks of the index
    /// record refuse before charging or counting it, with the fault an
    /// unbudgeted reader gives. Each damaged entry either has an extent
    /// reaching the file's end or past it, which would otherwise take the
    /// whole budget and refuse its neighbour, or is refused before it's
    /// read.
    /// `stream_entry_to`, called past those checks, refuses each with the
    /// same fault, which pins its own checks as safety nets.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_budget_refuses_a_damaged_entry_without_charging_or_counting_it() {
        let open = |pak: &[u8], keyed: bool| {
            let bytes = std::io::Cursor::new(pak.to_vec());
            let reader = if keyed {
                PakReader::from_reader_with_key(bytes, AesKey::new(FIXTURE_AES_KEY))
            } else {
                PakReader::from_reader(bytes)
            };
            reader.unwrap()
        };
        for (version, keyed, bad, is_fault) in damaged_records() {
            let pak = bad_then_good_pak(version, &bad);
            let file_size = pak.len() as u64;
            let unbudgeted = open(&pak, keyed);
            let want = unbudgeted.read_entry("Content/bad.bin").unwrap_err();
            assert!(is_fault(&want, file_size), "v{version}: {want:?}");
            let entry = unbudgeted.index_entry("Content/bad.bin").unwrap();
            let start = entry.header().offset() + entry.header().wire_size();
            let direct = unbudgeted
                .stream_entry_to(entry, start, &mut Vec::new())
                .unwrap_err();
            assert_eq!(format!("{direct:?}"), format!("{want:?}"));
            for read in READS {
                let got = read(&unbudgeted, "Content/bad.bin").unwrap_err();
                assert_eq!(format!("{got:?}"), format!("{want:?}"));
                assert_eq!(read(&unbudgeted, "Content/good.bin").unwrap(), [7; 256]);
                for bad_first in [true, false] {
                    let reader = open(&pak, keyed).with_read_budget().unwrap();
                    if !bad_first {
                        assert_eq!(read(&reader, "Content/good.bin").unwrap(), [7; 256]);
                    }
                    for attempt in 0..=max_reads_per_entry() {
                        let got = read(&reader, "Content/bad.bin").unwrap_err();
                        assert_eq!(format!("{got:?}"), format!("{want:?}"), "attempt {attempt}");
                    }
                    if bad_first {
                        assert_eq!(read(&reader, "Content/good.bin").unwrap(), [7; 256]);
                    }
                }
            }
        }
    }

    /// A read refused on a later block's bounds writes nothing to its
    /// writer, for zlib and LZ4. `stream_entry_to`, called past
    /// `check_read`, refuses the same block with the same fault after
    /// writing the block before it, which pins each codec's own
    /// per-block check as a safety net.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn a_read_refused_on_a_later_block_writes_nothing() {
        use crate::testing::bench::zlib_stream;
        use crate::testing::wire::{
            LZ4_SYNTH_PATH, ZLIB_SYNTH_PATH, build_v8b_lz4_pak, build_v8b_zlib_pak,
        };

        let halves: Vec<&[u8]> = b"abcdefgh".chunks(4).collect();
        let zlib: Vec<Vec<u8>> = halves.iter().map(|h| zlib_stream(h)).collect();
        let lz4: Vec<Vec<u8>> = halves
            .iter()
            .map(|h| lz4_flex::block::compress(h))
            .collect();
        let codecs = [
            (build_v8b_zlib_pak(&zlib, 8, 4), ZLIB_SYNTH_PATH),
            (build_v8b_lz4_pak(&lz4, 8, 4), LZ4_SYNTH_PATH),
        ];
        for (pak, path) in codecs {
            let mut reader = PakReader::from_bytes(pak).unwrap();
            let entry = reader.index_entry(path).unwrap();
            let end = entry.header().offset() + entry.header().compression_blocks()[1].end();
            let start = reader.check_read(entry).unwrap();
            reader.file_size = end - 1;
            let mut out = Vec::new();
            let err = reader.read_entry_to(path, &mut out).unwrap_err();
            assert!(out.is_empty(), "{path}: {out:?}");
            assert!(
                matches!(
                    &err,
                    PaksmithError::InvalidIndex {
                        fault: IndexParseFault::BlockBoundsViolation {
                            block_index: 1,
                            kind: BlockBoundsKind::EndPastFileSize {
                                block_end,
                                file_size_max,
                            },
                            ..
                        },
                    } if *block_end == end && *file_size_max == end - 1
                ),
                "{path}: {err:?}"
            );
            let entry = reader.index_entry(path).unwrap();
            let direct = reader.stream_entry_to(entry, start, &mut out).unwrap_err();
            assert_eq!(out, b"abcd", "{path}");
            assert_eq!(format!("{direct:?}"), format!("{err:?}"));
        }
    }

    /// A read logs the warnings it logged before `check_read` raised their
    /// faults, for an unsupported method and for a compressed entry with no
    /// blocks and a nonzero uncompressed size.
    /// `stream_entry_to`, called past `check_read`, refuses the method at
    /// its dispatch.
    #[cfg(feature = "__test_utils")]
    #[test]
    #[tracing_test::traced_test]
    fn reads_log_the_warnings_of_faults_check_read_raises() {
        use crate::testing::wire::{UNKNOWN_METHOD_ID, write_pak_entry};
        use crate::untrusted::test_support::{lines_carrying, lines_counted};

        let record = |method, blocks: &[(u64, u64)]| {
            let mut record = Vec::new();
            write_pak_entry(&mut record, 0, 16, 16, method, &[0; 20], blocks, 0, 0);
            record
        };
        const UNSUPPORTED: &str = "rejected unsupported compression method";
        const MISMATCH: &str = "cumulative decompressed size mismatch";
        let bad = record(UNKNOWN_METHOD_ID, &[(73, 89)]);
        let unknown = PakReader::from_bytes(bad_then_good_pak(5, &bad)).unwrap();
        let err = unknown.read_entry("Content/bad.bin").unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::Decompression {
                    fault: DecompressionFault::UnsupportedMethod {
                        method: CompressionMethod::Unknown(id),
                    },
                    ..
                } if id.get() == UNKNOWN_METHOD_ID
            ),
            "got: {err:?}"
        );
        let entry = unknown.index_entry("Content/bad.bin").unwrap();
        let start = entry.header().offset() + entry.header().wire_size();
        let direct = unknown
            .stream_entry_to(entry, start, &mut Vec::new())
            .unwrap_err();
        assert!(
            matches!(
                direct,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::StreamEntryToDispatchedUnsupportedCompression {
                        method: CompressionMethod::Unknown(id),
                    },
                } if id.get() == UNKNOWN_METHOD_ID
            ),
            "got: {direct:?}"
        );
        logs_assert(lines_counted(UNSUPPORTED, 1));
        logs_assert(lines_carrying(UNSUPPORTED, "WARN"));
        logs_assert(lines_counted(MISMATCH, 0));
        let empty = PakReader::from_bytes(bad_then_good_pak(5, &record(1, &[]))).unwrap();
        let _ = empty.read_entry("Content/bad.bin").unwrap_err();
        logs_assert(lines_counted(MISMATCH, 1));
        logs_assert(lines_carrying(MISMATCH, "WARN"));
    }

    /// Oodle is a method paksmith names but doesn't decode: a read and
    /// `stream_entry_to`'s dispatch refuse a plaintext entry in it, while a
    /// verify hashes its blocks, so the stored SHA-1 verifies and a flipped
    /// payload byte doesn't.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn undecodable_plaintext_entries_verify_but_reads_refuse() {
        use crate::testing::wire::build_v8b_pak;

        const PATH: &str = "Content/a.bin";
        let method = CompressionMethod::Oodle;
        let pak = build_v8b_pak("Oodle", PATH, &[vec![7; 16]], 16, 16);
        let reader = PakReader::from_bytes(pak.clone()).unwrap();
        let entry = reader.index_entry(PATH).unwrap();
        assert_eq!(entry.header().compression_method(), &method);
        assert_eq!(reader.verify_entry(PATH).unwrap(), VerifyOutcome::Verified);
        assert_eq!(reader.verify().unwrap().entries_verified(), 1);
        let err = reader.read_entry(PATH).unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::Decompression {
                    fault: DecompressionFault::UnsupportedMethod { method: m },
                    ..
                } if *m == method
            ),
            "{err:?}"
        );
        let start = entry.header().offset() + entry.header().wire_size();
        let direct = reader
            .stream_entry_to(entry, start, &mut Vec::new())
            .unwrap_err();
        assert!(
            matches!(
                &direct,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::StreamEntryToDispatchedUnsupportedCompression {
                        method: m,
                    },
                } if *m == method
            ),
            "{direct:?}"
        );
        assert_flipped_payload_fails_verify(pak, PATH);
    }

    /// `Content/bad.bin` of [`bad_then_good_pak`]: a plaintext record at
    /// offset 0 in the v3-v7 method `method` over `blocks`, carrying `sha1`,
    /// followed by sixteen 7s.
    #[cfg(feature = "__test_utils")]
    fn bad_record_reader(
        version: u32,
        method: u32,
        sha1: &[u8; 20],
        blocks: &[(u64, u64)],
    ) -> PakReader {
        use crate::testing::wire::write_pak_entry;

        let mut record = Vec::new();
        write_pak_entry(&mut record, 0, 16, 16, method, sha1, blocks, 0, 0);
        PakReader::from_bytes(bad_then_good_pak(version, &record)).unwrap()
    }

    /// The SHA-1 of the sixteen 7s after [`bad_record_reader`]'s record.
    #[cfg(feature = "__test_utils")]
    fn sevens_sha1() -> [u8; 20] {
        use sha1::{Digest, Sha1};

        Sha1::digest([7; 16]).into()
    }

    /// The v3-v7 ids of Gzip (2) and Oodle (4) take the zlib walk: from v5
    /// a plaintext entry verifies, or mismatches a wrong SHA-1, and at v4,
    /// whose block offsets are file-relative, it's refused.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn verify_hashes_legacy_gzip_and_oodle_entries_from_v5() {
        const BAD: &str = "Content/bad.bin";
        const BLOCK: [(u64, u64); 1] = [(73, 89)];
        let sha1 = sevens_sha1();
        for method in [2, 4] {
            for version in [5, 6] {
                let reader = bad_record_reader(version, method, &sha1, &BLOCK);
                assert_eq!(reader.verify_entry(BAD).unwrap(), VerifyOutcome::Verified);
                let reader = bad_record_reader(version, method, &[0xAB; 20], &BLOCK);
                let err = reader.verify_entry(BAD).unwrap_err();
                assert!(
                    matches!(err, PaksmithError::HashMismatch { .. }),
                    "{method} v{version}: {err:?}"
                );
            }
            let err = bad_record_reader(4, method, &sha1, &BLOCK)
                .verify_entry(BAD)
                .unwrap_err();
            assert!(
                matches!(err, PaksmithError::UnsupportedVersion { version: 4 }),
                "{method}: {err:?}"
            );
        }
    }

    /// The walk checks the blocks of a method it hashes without decoding as
    /// it checks zlib's, so a block past the file is refused.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn verify_checks_the_blocks_of_undecodable_methods() {
        const OODLE: u32 = 4;
        let reader = bad_record_reader(5, OODLE, &sevens_sha1(), &[(73, 1 << 20)]);
        let err = reader.verify_entry("Content/bad.bin").unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::BlockBoundsViolation { .. },
                }
            ),
            "{err:?}"
        );
    }

    /// A plaintext entry in a method paksmith doesn't recognise, by v3-v7
    /// id or by v8+ name, is still refused, though its SHA-1 is right.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn verify_refuses_plaintext_entries_of_unknown_methods() {
        use crate::testing::wire::{UNKNOWN_METHOD_ID, build_v8b_pak};

        const BAD: &str = "Content/bad.bin";
        let by_id = bad_record_reader(5, UNKNOWN_METHOD_ID, &sevens_sha1(), &[(73, 89)]);
        let by_name = build_v8b_pak("LZMA", BAD, &[vec![7; 16]], 16, 16);
        let by_name = PakReader::from_bytes(by_name).unwrap();
        let unknown_id = std::num::NonZeroU32::new(UNKNOWN_METHOD_ID).unwrap();
        for (reader, method) in [
            (by_id, CompressionMethod::Unknown(unknown_id)),
            (by_name, CompressionMethod::UnknownByName("LZMA".to_owned())),
        ] {
            let err = reader.verify_entry(BAD).unwrap_err();
            assert!(
                matches!(
                    &err,
                    PaksmithError::Decompression {
                        fault: DecompressionFault::UnsupportedMethod { method: m },
                        ..
                    } if *m == method
                ),
                "{method:?}: {err:?}"
            );
        }
    }

    /// A budgeted reader refuses an unsupported method before charging or
    /// counting the read. The record's block reaches past the file,
    /// so a charge would take the whole budget and refuse its neighbour,
    /// and a count would refuse the read past the per-entry limit as
    /// `EntryReads`.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_budget_refuses_an_unsupported_method_without_charging_or_counting_it() {
        use crate::testing::wire::{UNKNOWN_METHOD_ID, write_pak_entry};

        let mut unknown = Vec::new();
        write_pak_entry(
            &mut unknown,
            0,
            16,
            16,
            UNKNOWN_METHOD_ID,
            &[0; 20],
            &[(73, 1 << 20)],
            0,
            0,
        );
        let pak = bad_then_good_pak(5, &unknown);
        for read in READS {
            let reader = budgeted(&pak);
            for attempt in 0..=max_reads_per_entry() {
                let err = read(&reader, "Content/bad.bin").unwrap_err();
                assert!(
                    matches!(
                        err,
                        PaksmithError::Decompression {
                            fault: DecompressionFault::UnsupportedMethod {
                                method: CompressionMethod::Unknown(id),
                            },
                            ..
                        } if id.get() == UNKNOWN_METHOD_ID
                    ),
                    "attempt {attempt}: {err:?}"
                );
            }
            assert_eq!(read(&reader, "Content/good.bin").unwrap(), [7; 256]);
        }
    }

    /// The checks of an encrypted compressed payload run in the read's
    /// order: the unaligned end before the aligned one, whose fault names
    /// the aligned end. A payload whose aligned end fits passes both.
    #[test]
    fn checked_encrypted_compressed_payload_checks_the_unaligned_end_first() {
        let end_of = |err| match err {
            PaksmithError::InvalidIndex {
                fault:
                    IndexParseFault::OffsetPastFileSize {
                        kind: OffsetPastFileSizeKind::PayloadEndBounds { payload_end, .. },
                        ..
                    },
            } => payload_end,
            other => panic!("got: {other:?}"),
        };
        let check = |file_size| checked_encrypted_compressed_payload(0, 17, file_size, "a");
        assert_eq!(end_of(check(16).unwrap_err()), 17);
        assert_eq!(end_of(check(17).unwrap_err()), 32);
        assert_eq!(check(32).unwrap(), (17, 32));
    }

    /// What `with_read_budget` logs when the extents it sums pass the file.
    #[cfg(feature = "__test_utils")]
    const EXTENT_SUM_WARNING: &str = "payload extents of the entries a read can admit sum past";

    /// `with_read_budget` warns once, at WARN and naming no path, with the
    /// sum, the file's size and the entries summed, when three index
    /// entries naming one stored record take the sum of their extents past
    /// the archive's size. An entry a read's checks refuse is neither
    /// summed nor counted, and a reader without a budget doesn't warn.
    #[cfg(feature = "__test_utils")]
    #[test]
    #[tracing_test::traced_test]
    fn read_budget_warns_once_when_extents_pass_the_file() {
        use crate::testing::wire::write_pak_entry;
        use crate::untrusted::test_support::{lines_carrying, lines_counted};

        let mut bad = Vec::new();
        write_pak_entry(&mut bad, 0, 16, 16, 1, &[0; 20], &[(73, 1 << 20)], 0, 0);
        let names = ["Content/a.bin", "Content/b.bin", "Content/c.bin"];
        let pak = bad_then_aliased_pak(5, &bad, &names);
        let file_size = pak.len() as u64;
        let extents = 3 * (53 + 256);
        assert!(extents > file_size, "{extents} vs {file_size}");
        let _unbudgeted = PakReader::from_bytes(pak.clone()).unwrap();
        let _reader = budgeted(&pak);
        logs_assert(lines_counted(EXTENT_SUM_WARNING, 1));
        logs_assert(lines_carrying(EXTENT_SUM_WARNING, "WARN"));
        assert!(logs_contain(&format!(
            "extents={extents} file_size={file_size} entries=3"
        )));
        logs_assert(|lines| {
            match lines
                .iter()
                .find(|l| l.contains(EXTENT_SUM_WARNING) && l.contains("Content/"))
            {
                Some(line) => Err(format!("the warning names a path: {line}")),
                None => Ok(()),
            }
        });
    }

    /// No warning for an archive whose entries don't overlap, or for one
    /// whose only overlap is with an entry a read refuses from the index.
    #[cfg(feature = "__test_utils")]
    #[test]
    #[tracing_test::traced_test]
    fn read_budget_warns_only_of_extents_a_read_can_admit() {
        use crate::testing::wire::write_pak_entry;
        use crate::untrusted::test_support::lines_counted;

        let ordinary = aliased_v5_pak(&["Content/a.bin"], &[7; 256], &[], false);
        let _reader = budgeted(&ordinary);
        let mut bad = Vec::new();
        write_pak_entry(&mut bad, 0, 16, 16, 1, &[0; 20], &[(73, 1 << 20)], 0, 0);
        let damaged = bad_then_good_pak(5, &bad);
        let file_size = damaged.len() as u64;
        let in_file = in_file_total(&PakReader::from_bytes(damaged.clone()).unwrap(), file_size);
        assert!(in_file > file_size, "{in_file} vs {file_size}");
        let _reader = budgeted(&damaged);
        logs_assert(lines_counted(EXTENT_SUM_WARNING, 0));
    }

    /// v11 pak whose FDI names one non-encoded zlib record of `blocks`
    /// empty blocks, at offset 0, from each of `paths` root paths, so the
    /// paths share its header.
    #[cfg(feature = "__test_utils")]
    fn shared_record_v11_pak(blocks: u64, paths: u32) -> Vec<u8> {
        use crate::testing::v10::{V10Fixture, build_v10_buffer};
        use crate::testing::wire::{pak_entry_wire_size, write_pak_entry};

        let start = pak_entry_wire_size(blocks);
        let table: Vec<(u64, u64)> = (0..blocks).map(|_| (start, start)).collect();
        let mut record = Vec::new();
        write_pak_entry(&mut record, 0, 0, 0, 1, &[0; 20], &table, 0, 0);
        let files = (0..paths).map(|i| (format!("p{i}"), -1)).collect();
        let (mut pak, main_size) = build_v10_buffer(V10Fixture {
            file_count: paths,
            non_encoded_records: record,
            non_encoded_count: 1,
            fdi: vec![("/".into(), files)],
            has_path_hash_index: false,
            ..V10Fixture::default()
        });
        pak.extend_from_slice(&[0; 16]); // encryption key GUID
        pak.push(0); // index not encrypted
        pak.extend_from_slice(&version::PAK_MAGIC.to_le_bytes());
        pak.extend_from_slice(&PakVersion::Fnv64BugFix.wire_version().to_le_bytes());
        pak.extend_from_slice(&0u64.to_le_bytes()); // index offset
        pak.extend_from_slice(&main_size.to_le_bytes());
        pak.extend_from_slice(&[0; 20]); // index hash
        let mut slots = [0; 5 * 32];
        slots[..4].copy_from_slice(b"Zlib");
        pak.extend_from_slice(&slots);
        pak
    }

    /// `with_read_budget` checks a record several FDI paths share once,
    /// not once per path, and still sums and counts each path's extent.
    #[cfg(feature = "__test_utils")]
    #[test]
    #[tracing_test::traced_test]
    fn read_budget_checks_a_shared_record_once() {
        let pak = shared_record_v11_pak(64, 32);
        let file_size = pak.len() as u64;
        let reader = PakReader::from_bytes(pak).unwrap();
        assert_eq!(reader.entries().count(), 32);
        let extents = in_file_total(&reader, file_size);
        assert!(extents > file_size, "{extents} vs {file_size}");
        BLOCKS_CHECKED.with(|checked| checked.set(0));
        let _reader = reader.with_read_budget().unwrap();
        assert_eq!(BLOCKS_CHECKED.with(std::cell::Cell::get), 64);
        assert!(logs_contain(&format!(
            "extents={extents} file_size={file_size} entries=32"
        )));
    }

    /// The sum of extents warns only once it passes the file's size.
    #[test]
    fn extents_pass_file_size_only_above_it() {
        assert!(!extents_pass_file_size(100, 100));
        assert!(extents_pass_file_size(101, 100));
        assert!(!extents_pass_file_size(99, 100));
    }

    /// Every `real_*.pak` fixture fits the read budget: the parts of its
    /// entries' extents inside the file sum to at most its size, and a
    /// budgeted reader reads each entry by both reads exactly as an
    /// unbudgeted one does, failures included. The fixture key opens the
    /// encrypted-index fixtures and decrypts the encrypted entries; the
    /// rest don't use it.
    #[test]
    fn real_fixtures_fit_the_read_budget() {
        use crate::container::{OpenOptions, open_with};

        let key = AesKey::new(FIXTURE_AES_KEY);
        let options = OpenOptions::new().with_read_budget();
        let mut reads_ok = 0;
        for name in &real_fixture_names() {
            let path = fixture(name);
            let file_size = std::fs::metadata(&path).unwrap().len();
            let baseline = PakReader::open_with_key(&path, key.clone())
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            let in_file = in_file_total(&baseline, file_size);
            assert!(in_file <= file_size, "{name}: {in_file} > {file_size}");
            let reader = open_with(&path, Some(&key), &options).unwrap();
            for meta in baseline.entries() {
                let entry = meta.path();
                let want = baseline.read_entry(entry).map_err(|e| e.to_string());
                reads_ok += usize::from(want.is_ok());
                for read in READS {
                    let got = read(&*reader, entry).map_err(|e| e.to_string());
                    assert_eq!(got, want, "{name}: {entry}");
                }
            }
        }
        assert!(reads_ok > 0);
    }

    /// The file names of the `real_*.pak` fixtures, sorted.
    fn real_fixture_names() -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(fixture(""))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "pak"))
            .map(|path| path.file_name().unwrap().to_str().unwrap().to_owned())
            .filter(|name| name.starts_with("real_"))
            .collect();
        names.sort();
        names
    }

    /// The survey in `stats` agrees with its counters, as an `Ok` one does.
    fn assert_survey_matches_counters(stats: &VerifyStats) {
        let survey = stats.integrity();
        assert_eq!(survey.claim(), stats.entries_verified());
        assert_eq!(survey.skipped_no_hash(), stats.entries_skipped_no_hash());
        assert_eq!(survey.stripped(), 0);
    }

    /// Over the real fixtures and `minimal_v6.pak`, `verify()`'s survey is
    /// the fold of `entry_integrity` over `entries()`. Their v10+ entries
    /// are all encoded and the rest all hashed, so none mixes hash presence.
    #[test]
    fn real_fixtures_survey_hash_presence_as_verify_counts_it() {
        use crate::container::IntegritySurvey;

        let key = AesKey::new(FIXTURE_AES_KEY);
        let mut names = real_fixture_names();
        names.push("minimal_v6.pak".to_owned());
        let mut by_layout = [0; 2];
        for name in &names {
            let reader = PakReader::open_with_key(fixture(name), key.clone())
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            let stats = reader.verify().unwrap_or_else(|e| panic!("{name}: {e:?}"));
            let survey = stats.integrity();
            let folded: IntegritySurvey = reader
                .entries()
                .map(|meta| reader.entry_integrity(&meta))
                .collect();
            assert_eq!(survey, folded, "{name}");
            assert_survey_matches_counters(&stats);
            let v10_plus = reader.version().has_path_hash_index();
            by_layout[usize::from(v10_plus)] += 1;
            let uniform = if v10_plus {
                survey.not_in_index()
            } else {
                survey.claim()
            };
            assert_eq!(uniform, reader.entries().count(), "{name}");
            assert!(!survey.mixes_hash_presence(), "{name}");
        }
        assert!(by_layout.iter().all(|&n| n > 0), "{by_layout:?}");
    }

    /// Re-encoding "b"'s hashed record turns its verify from `Verified`
    /// into `SkippedNoHash`, and the archive, whose "a" keeps its hash,
    /// then mixes hash presence. Both layouts read back their payloads.
    #[cfg(feature = "__test_utils")]
    #[test]
    #[tracing_test::traced_test]
    fn re_encoding_a_hashed_entry_mixes_hash_presence() {
        use crate::testing::v10::{HASH_PRESENCE_V11_ENTRIES, hash_presence_v11_pak};

        for (b_encoded, b_outcome, claim, not_in_index, mixes) in [
            (false, VerifyOutcome::Verified, 2, 0, false),
            (true, VerifyOutcome::SkippedNoHash, 1, 1, true),
        ] {
            let reader = PakReader::from_bytes(hash_presence_v11_pak(b_encoded)).unwrap();
            for (path, payload) in HASH_PRESENCE_V11_ENTRIES {
                assert_eq!(reader.read_entry(path).unwrap(), payload, "{path}");
            }
            assert_eq!(reader.verify_entry("a").unwrap(), VerifyOutcome::Verified);
            assert_eq!(reader.verify_entry("b").unwrap(), b_outcome);
            let stats = reader.verify().unwrap();
            let survey = stats.integrity();
            assert_eq!(
                (survey.claim(), survey.not_in_index(), survey.no_claim()),
                (claim, not_in_index, 0)
            );
            assert_eq!(survey.mixes_hash_presence(), mixes);
            assert_survey_matches_counters(&stats);
            assert!(logs_contain(&format!(
                "not_in_index={not_in_index} no_claim=0 mixes_hash_presence={mixes}"
            )));
        }
    }

    /// Under a claiming footer hash an encoded entry is `NotInIndex`, not
    /// `Stripped`: its record has no hash field to have been zeroed.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn a_claiming_footer_leaves_an_encoded_entry_not_in_index() {
        use crate::container::IntegritySurvey;
        use crate::testing::v10::hash_presence_v11_pak;

        let mut pak = hash_presence_v11_pak(true);
        let hash = crate::test_patch::footer_index_hash_range(&pak);
        pak[hash].fill(0xAB);
        let reader = PakReader::from_bytes(pak).unwrap();
        assert!(reader.claims_integrity());
        let survey: IntegritySurvey = reader
            .entries()
            .map(|meta| reader.entry_integrity(&meta))
            .collect();
        assert_eq!(
            (survey.claim(), survey.not_in_index(), survey.stripped()),
            (1, 1, 0)
        );
        assert!(survey.mixes_hash_presence());
    }

    /// The survey counts each path, so the paths sharing one record count
    /// once each, as the skip counter does.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn verify_surveys_each_path_of_a_shared_record() {
        let reader = PakReader::from_bytes(shared_record_v11_pak(64, 32)).unwrap();
        let stats = reader.verify().unwrap();
        assert_eq!(stats.integrity().no_claim(), 32);
        assert_eq!(stats.entries_skipped_no_hash(), 32);
    }

    /// Through the trait object, a pak reader returns `verify()`'s report.
    #[test]
    fn verify_archive_returns_the_verify_report() {
        let path = fixture("real_v8b_multi.pak");
        let stats = PakReader::open(&path).unwrap().verify().unwrap();
        assert!(stats.entries_verified() > 0, "{stats:?}");
        let reader = crate::container::open(&path, None).unwrap();
        assert_eq!(reader.verify_archive().unwrap(), Some(stats));
    }

    /// A verify that fails is the trait method's error.
    #[test]
    fn verify_archive_returns_the_verify_error() {
        let mut pak = std::fs::read(fixture("real_v8b_multi.pak")).unwrap();
        let hash_start = crate::test_patch::footer_index_hash_range(&pak).start;
        pak[hash_start] ^= 0xFF;
        let reader: Arc<dyn ContainerReader> = Arc::new(PakReader::from_bytes(pak).unwrap());
        let err = reader.verify_archive().unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::HashMismatch {
                    target: HashTarget::Index,
                    ..
                }
            ),
            "got: {err:?}"
        );
    }

    /// The open-time log lines clamp the entry path.
    #[cfg(feature = "__test_utils")]
    #[test]
    #[tracing_test::traced_test]
    fn open_logs_clamp_the_entry_path() {
        use crate::testing::wire::write_pak_entry;
        use crate::untrusted::test_support::{hostile_path, lines_clamped};

        let path = hostile_path("OPEN");
        let stored = |c, u| {
            let mut record = Vec::new();
            write_pak_entry(&mut record, 0, c, u, 0, &[0; 20], &[], 0, 0);
            let mut pak = record.clone();
            pak.push(0);
            append_legacy_index(&mut pak, 5, &[(path.as_str(), record)]);
            pak
        };
        let over_cap = MAX_UNCOMPRESSED_ENTRY_BYTES + 1;
        for (pak, message) in [
            (stored(1 << 20, 1 << 20), "payload extends past file_size"),
            (stored(1, over_cap), "uncompressed_size exceeds backstop"),
        ] {
            assert!(PakReader::from_bytes(pak).is_err(), "{message}");
            logs_assert(lines_clamped(message, "OPEN"));
        }
    }

    /// v10 pak whose one entry, at `path`, is encoded, so its index record
    /// has no SHA-1. Its stored payload is empty.
    #[cfg(feature = "__test_utils")]
    fn encoded_v10_pak(path: &str) -> Vec<u8> {
        use crate::testing::v10::{EncodeArgs, V10Fixture, build_v10_buffer, encode_entry_bytes};
        use crate::testing::wire::write_v8b_plus_footer;

        let (dir, file) = path.split_at(path.find('/').unwrap() + 1);
        let encoded_entries = encode_entry_bytes(EncodeArgs {
            offset: 0,
            uncompressed: 0,
            compressed: 0,
            compression_slot_1based: 0,
            encrypted: false,
            block_count: 0,
            block_size: 0,
            per_block_sizes: &[],
        });
        let (mut pak, index_size) = build_v10_buffer(V10Fixture {
            file_count: 1,
            encoded_entries,
            fdi: vec![(dir.into(), vec![(file.into(), 0)])],
            ..V10Fixture::default()
        });
        write_v8b_plus_footer(&mut pak, 10, 0, index_size, "");
        pak
    }

    /// The verify log lines clamp the entry path.
    #[cfg(feature = "__test_utils")]
    #[test]
    #[tracing_test::traced_test]
    fn verify_logs_clamp_the_entry_path() {
        use crate::untrusted::test_support::{hostile_path, lines_clamped};

        let path = hostile_path("VERIFY");
        let unhashed = aliased_v5_pak(&[&path], &[7; 16], &[], false);
        // A legacy footer ends with the index hash; a nonzero one claims
        // integrity for the whole archive.
        let mut stripped = unhashed.clone();
        let footer_hash = stripped.len() - 20;
        stripped[footer_hash] = 1;
        // The payload starts after the 53-byte stored record.
        let mut tampered = aliased_v5_pak(&[&path], &[7; 16], &[], true);
        tampered[53] ^= 1;
        for (pak, message) in [
            (encoded_v10_pak(&path), "no recorded SHA1 in the index"),
            (unhashed, "no recorded SHA1; skipping"),
            (stripped, "zero SHA1 but archive index does"),
            (tampered, "entry hash mismatch"),
        ] {
            let _ = PakReader::from_bytes(pak).unwrap().verify_entry(&path);
            logs_assert(lines_clamped(message, "VERIFY"));
        }
    }

    /// The read and decode log lines that a crafted entry or an OOM seam
    /// reaches clamp the entry path, in their own field and in the
    /// `entry_read` span of both read entry points. `read_entry`'s
    /// output-reservation warn has no seam and is not driven, nor is the
    /// decoder-context warn, which needs libzstd's allocation to fail.
    #[cfg(feature = "__test_utils")]
    #[test]
    #[tracing_test::traced_test]
    fn read_logs_clamp_the_entry_path() {
        use crate::testing::bench::{gzip_stream, zlib_stream, zstd_stream};
        use crate::testing::oom::{SeamSite, arm_at};
        use crate::testing::wire::build_v8b_pak;
        use crate::untrusted::test_support::{hostile_path, lines_clamped};

        let path = hostile_path("READ");
        let pak = |method, streams: Vec<_>, size, block| {
            build_v8b_pak(method, &path, &streams, size, block)
        };
        let zlib = |sizes: &[usize], size, block| {
            let streams = sizes.iter().map(|&n| zlib_stream(&vec![0; n]));
            pak("Zlib", streams.collect(), size, block)
        };
        let lz4 = |sizes: &[usize], size, block| {
            let streams = sizes
                .iter()
                .map(|&n| lz4_flex::block::compress(&vec![0; n]));
            pak("LZ4", streams.collect(), size, block)
        };
        let zstd = |sizes: &[usize], size, block| {
            let streams = sizes.iter().map(|&n| zstd_stream(&vec![0; n]));
            pak("Zstd", streams.collect(), size, block)
        };
        let gzip = |sizes: &[usize], size, block| {
            let streams = sizes.iter().map(|&n| gzip_stream(&vec![0; n]));
            pak("Gzip", streams.collect(), size, block)
        };
        let lzma = pak("LZMA", vec![vec![0; 4]], 4, 4);
        let corrupt = pak("Zlib", vec![vec![0xff; 16]], 8, 8);
        let cases = [
            (lzma, None, "unsupported compression method"),
            (
                zlib(&[8], 8, 8),
                Some(PakSeam::CompressedReserve),
                "zlib block reservation failed",
            ),
            (corrupt, None, "zlib decompress failed"),
            (
                zlib(&[8], 8, 8),
                Some(PakSeam::ScratchReserve),
                "zlib scratch reservation failed",
            ),
            (zlib(&[300], 100, 100), None, "decompression bomb"),
            (zlib(&[50, 150], 200, 100), None, "non-final block"),
            (zlib(&[50], 100, 100), None, "cumulative decompressed size"),
            (
                lz4(&[8], 8, 8),
                Some(PakSeam::Lz4OutputReserve),
                "lz4 output reservation failed",
            ),
            (lz4(&[300], 100, 100), None, "lz4 decompress failed"),
            (lz4(&[64, 128], 192, 128), None, "non-final lz4 block"),
            (
                zstd(&[8], 8, 8),
                Some(PakSeam::BlockOutputReserve),
                "zstd output reservation failed",
            ),
            (zstd(&[300], 100, 100), None, "zstd decompress failed"),
            (zstd(&[64, 128], 192, 128), None, "non-final zstd block"),
            (
                gzip(&[8], 8, 8),
                Some(PakSeam::BlockGrowReserve),
                "gzip output reservation failed",
            ),
            (gzip(&[300], 100, 100), None, "gzip decompress failed"),
            (gzip(&[64, 128], 192, 128), None, "non-final gzip block"),
        ];
        for (pak, seam, message) in cases {
            let reader = PakReader::from_bytes(pak).unwrap();
            for to_writer in [false, true] {
                let _guard = seam.map(|seam| arm_at(SeamSite::Pak(seam), 0));
                let read = if to_writer {
                    reader.read_entry_to(&path, &mut Vec::new()).map(drop)
                } else {
                    reader.read_entry(&path).map(drop)
                };
                assert!(read.is_err(), "{message}");
            }
            logs_assert(lines_clamped(message, "READ"));
        }
    }

    /// Varied bytes with no short period.
    #[cfg(feature = "__test_utils")]
    fn payload(len: u32) -> Vec<u8> {
        (0..len).map(|i| ((i * 7 + i / 61) % 251) as u8).collect()
    }

    /// The block and message of `err`, a `BlockDecodeFailed` from `codec`.
    #[cfg(feature = "__test_utils")]
    fn block_decode_failure<'e>(err: &'e PaksmithError, codec: &str) -> Option<(usize, &'e str)> {
        match err {
            PaksmithError::Decompression {
                fault:
                    DecompressionFault::BlockDecodeFailed {
                        codec: failed,
                        block_index,
                        message,
                    },
                ..
            } if *failed == codec => Some((*block_index, message)),
            _ => None,
        }
    }

    /// `pak`'s entry at `path` reads as `plaintext` through both read entry
    /// points and verifies, and a flipped payload byte fails the verify.
    #[cfg(feature = "__test_utils")]
    fn assert_reads_and_verifies(pak: Vec<u8>, path: &str, plaintext: &[u8]) {
        let reader = PakReader::from_bytes(pak.clone()).unwrap();
        assert_eq!(reader.read_entry(path).unwrap(), plaintext);
        let mut out = Vec::new();
        let written = reader.read_entry_to(path, &mut out).unwrap();
        assert_eq!(
            (written, out.as_slice()),
            (plaintext.len() as u64, plaintext)
        );
        assert_eq!(reader.verify_entry(path).unwrap(), VerifyOutcome::Verified);
        assert_flipped_payload_fails_verify(pak, path);
    }

    /// Flipping the first payload byte of `pak`'s entry at `path` fails its
    /// verify.
    #[cfg(feature = "__test_utils")]
    fn assert_flipped_payload_fails_verify(mut pak: Vec<u8>, path: &str) {
        let reader = PakReader::from_bytes(pak.clone()).unwrap();
        let header = reader.index_entry(path).unwrap().header();
        let payload_start = header.offset() + header.wire_size();
        pak[usize::try_from(payload_start).unwrap()] ^= 0xFF;
        let err = PakReader::from_bytes(pak)
            .unwrap()
            .verify_entry(path)
            .unwrap_err();
        assert!(matches!(err, PaksmithError::HashMismatch { .. }), "{err:?}");
    }

    /// Gzip entries: one member per block, the shape repak writes.
    #[cfg(feature = "__test_utils")]
    mod gzip_entries {
        use super::*;
        use crate::codec::PAST_OUTPUT_CAP;
        use crate::testing::bench::gzip_stream;
        use crate::testing::oom::{SeamSite, arm_at};
        use crate::testing::wire::{GZIP_SYNTH_PATH, build_v8b_gzip_pak};

        /// A reader over one Gzip entry of `blocks` members.
        fn gzip_reader(blocks: &[Vec<u8>], size: u64, block_size: u32) -> PakReader {
            PakReader::from_bytes(build_v8b_gzip_pak(blocks, size, block_size)).unwrap()
        }

        #[test]
        fn read_v8b_gzip_entry_round_trips() {
            let block_size = 4096u32;
            let plaintext = payload(2 * block_size + 1000);
            let blocks: Vec<_> = plaintext
                .chunks(block_size as usize)
                .map(gzip_stream)
                .collect();
            let pak = build_v8b_gzip_pak(&blocks, plaintext.len() as u64, block_size);
            assert_reads_and_verifies(pak, GZIP_SYNTH_PATH, &plaintext);
        }

        #[test]
        fn read_v6_numeric_gzip_entry_round_trips() {
            use crate::testing::wire::build_legacy_pak;

            const GZIP_ID: u32 = 2;
            let plaintext = payload(300);
            let blocks: Vec<_> = plaintext.chunks(128).map(gzip_stream).collect();
            let pak = build_legacy_pak(6, GZIP_ID, GZIP_SYNTH_PATH, &blocks, 300, 128);
            let reader = PakReader::from_bytes(pak.clone()).unwrap();
            let entry = reader.index_entry(GZIP_SYNTH_PATH).unwrap();
            let method = entry.header().compression_method();
            assert_eq!(method, &CompressionMethod::Gzip);
            assert_reads_and_verifies(pak, GZIP_SYNTH_PATH, &plaintext);
        }

        #[test]
        fn reads_encrypted_gzip_entry_round_trips() {
            let plaintext = payload(300);
            let member = gzip_stream(&plaintext);
            assert_ne!(member.len() % 16, 0, "the block must leave AES padding");
            let out = encrypted_single_block_read_back("Gzip", &member, plaintext.len());
            assert_eq!(out, plaintext);
        }

        /// The CRC-32 of the second block's member is wrong: the first
        /// block is written, and the second fails with flate2's error.
        #[test]
        fn gzip_crc_mismatch_is_block_decode_failed() {
            let plaintext = payload(256);
            let mut blocks: Vec<_> = plaintext.chunks(128).map(gzip_stream).collect();
            let crc = blocks[1].len() - 8;
            blocks[1][crc] ^= 1;
            let mut out = Vec::new();
            let err = gzip_reader(&blocks, 256, 128)
                .read_entry_to(GZIP_SYNTH_PATH, &mut out)
                .unwrap_err();
            let mismatch = "corrupt gzip stream does not have a matching checksum";
            assert_eq!(
                block_decode_failure(&err, "gzip"),
                Some((1, mismatch)),
                "{err:?}"
            );
            assert_eq!(out, plaintext[..128]);
        }

        #[test]
        fn gzip_truncated_trailer_is_block_decode_failed() {
            let plaintext = payload(128);
            let mut member = gzip_stream(&plaintext);
            let _ = member.pop();
            let err = gzip_reader(&[member], 128, 128)
                .read_entry(GZIP_SYNTH_PATH)
                .unwrap_err();
            let short = "unexpected end of file";
            assert_eq!(
                block_decode_failure(&err, "gzip"),
                Some((0, short)),
                "{err:?}"
            );
        }

        /// Bytes after a block's member, a second member's included, are
        /// ignored as repak's single-member decoder ignores them, and
        /// hashed with the block.
        #[test]
        fn gzip_bytes_after_the_member_are_ignored() {
            let plaintext = payload(256);
            let blocks = [
                [gzip_stream(&plaintext[..128]), b"pak".to_vec()].concat(),
                [
                    gzip_stream(&plaintext[128..]),
                    gzip_stream(b"a second member"),
                ]
                .concat(),
            ];
            let pak = build_v8b_gzip_pak(&blocks, 256, 128);
            assert_reads_and_verifies(pak, GZIP_SYNTH_PATH, &plaintext);
        }

        /// One decoder per block: each block's member is decoded alone.
        #[test]
        fn read_gzip_entry_builds_a_decoder_per_block() {
            let plaintext = payload(300);
            let blocks: Vec<_> = plaintext.chunks(128).map(gzip_stream).collect();
            let reader = gzip_reader(&blocks, 300, 128);
            let built = || crate::codec::GZIP_DECODERS_BUILT.with(std::cell::Cell::get);
            let before = built();
            assert_eq!(reader.read_entry(GZIP_SYNTH_PATH).unwrap(), plaintext);
            assert_eq!(built() - before, 3);
        }

        /// The final block decodes to one byte past the entry's size: the
        /// block before it is written, and the final block fails.
        #[test]
        fn gzip_final_block_past_entry_size_is_block_decode_failed() {
            let plaintext = payload(228);
            let blocks = [
                gzip_stream(&plaintext[..128]),
                gzip_stream(&plaintext[128..]),
            ];
            let mut out = Vec::new();
            let err = gzip_reader(&blocks, 227, 128)
                .read_entry_to(GZIP_SYNTH_PATH, &mut out)
                .unwrap_err();
            assert_eq!(
                block_decode_failure(&err, "gzip"),
                Some((1, PAST_OUTPUT_CAP)),
                "{err:?}"
            );
            assert_eq!(out, plaintext[..128]);
        }

        #[test]
        fn gzip_non_final_block_past_block_size_is_block_decode_failed() {
            let plaintext = payload(300);
            let blocks = [
                gzip_stream(&plaintext[..129]),
                gzip_stream(&plaintext[129..]),
            ];
            let err = gzip_reader(&blocks, 300, 128)
                .read_entry(GZIP_SYNTH_PATH)
                .unwrap_err();
            assert_eq!(
                block_decode_failure(&err, "gzip"),
                Some((0, PAST_OUTPUT_CAP)),
                "{err:?}"
            );
        }

        #[test]
        fn read_entry_surfaces_block_grow_reserve_failed_under_oom() {
            let plaintext = payload(300);
            let reader = gzip_reader(&[gzip_stream(&plaintext)], 300, 300);
            let _guard = arm_at(SeamSite::Pak(PakSeam::BlockGrowReserve), 0);
            let err = reader.read_entry(GZIP_SYNTH_PATH).unwrap_err();
            assert!(
                matches!(
                    err,
                    PaksmithError::Decompression {
                        fault: DecompressionFault::BlockOutputReserveFailed {
                            codec: "gzip",
                            block_index: 0,
                            ..
                        },
                        ..
                    }
                ),
                "{err:?}"
            );
        }

        /// A v3-v7 Gzip entry, id 2, at v4, whose block offsets are
        /// file-relative, is refused before it is decoded, by a read and
        /// by `stream_entry_to`'s own check. At v5 the same record reaches
        /// the gzip decoder, which refuses its sixteen 7s.
        #[test]
        fn read_v4_gzip_entry_is_unsupported_version() {
            const BAD: &str = "Content/bad.bin";
            let reader = bad_record_reader(4, 2, &sevens_sha1(), &[(73, 89)]);
            let entry = reader.index_entry(BAD).unwrap();
            let start = entry.header().offset() + entry.header().wire_size();
            let errs = [
                reader.read_entry(BAD).unwrap_err(),
                reader
                    .stream_entry_to(entry, start, &mut Vec::new())
                    .unwrap_err(),
            ];
            for err in errs {
                assert!(
                    matches!(err, PaksmithError::UnsupportedVersion { version: 4 }),
                    "{err:?}"
                );
            }
            let err = bad_record_reader(5, 2, &sevens_sha1(), &[(73, 89)])
                .read_entry(BAD)
                .unwrap_err();
            assert_eq!(
                block_decode_failure(&err, "gzip"),
                Some((0, "invalid gzip header")),
                "{err:?}"
            );
        }
    }

    /// Zstd entries: one frame per block, the shape repak writes.
    #[cfg(feature = "__test_utils")]
    mod zstd_entries {
        use super::*;
        use crate::testing::bench::{zstd_legacy_frame, zstd_stream};
        use crate::testing::oom::{SeamSite, arm_at};
        use crate::testing::wire::{ZSTD_SYNTH_PATH, build_v8b_zstd_pak};

        /// A reader over one Zstd entry of `blocks` frames.
        fn zstd_reader(blocks: &[Vec<u8>], size: u64, block_size: u32) -> PakReader {
            PakReader::from_bytes(build_v8b_zstd_pak(blocks, size, block_size)).unwrap()
        }

        fn decode_failed_at(err: &PaksmithError) -> Option<usize> {
            block_decode_failure(err, "zstd").map(|(block, _)| block)
        }

        #[test]
        fn read_v8b_zstd_entry_round_trips_without_content_size() {
            let block_size = 4096u32;
            let plaintext = payload(2 * block_size + 1000);
            let blocks: Vec<_> = plaintext
                .chunks(block_size as usize)
                .map(zstd_stream)
                .collect();
            assert_eq!(blocks.len(), 3);
            for block in &blocks {
                let content_size = zstd::zstd_safe::get_frame_content_size(block);
                assert!(matches!(content_size, Ok(None)), "{content_size:?}");
            }
            let pak = build_v8b_zstd_pak(&blocks, plaintext.len() as u64, block_size);
            assert_reads_and_verifies(pak, ZSTD_SYNTH_PATH, &plaintext);
        }

        #[test]
        fn reads_encrypted_zstd_entry_round_trips() {
            let plaintext = payload(300);
            let frame = zstd_stream(&plaintext);
            assert_ne!(frame.len() % 16, 0, "the block must leave AES padding");
            let out = encrypted_single_block_read_back("Zstd", &frame, plaintext.len());
            assert_eq!(out, plaintext);
        }

        /// libzstd decodes both legacy frames, so the refusal is the gate's.
        #[test]
        fn read_zstd_entry_rejects_a_legacy_frame() {
            let plaintext = payload(200);
            for (magic, header) in [(0xFD2F_B522, &[][..]), (0xFD2F_B524, &[0][..])] {
                let frame = zstd_legacy_frame(magic, header, &plaintext);
                assert_eq!(
                    zstd::bulk::decompress(&frame, plaintext.len()).unwrap(),
                    plaintext
                );
                let reader = zstd_reader(&[frame], plaintext.len() as u64, 4096);
                let err = reader.read_entry(ZSTD_SYNTH_PATH).unwrap_err();
                assert_eq!(decode_failed_at(&err), Some(0), "{magic:#x}: {err:?}");
            }
        }

        /// Unlike zlib, whose trailing bytes a read ignores, a zstd block is
        /// whole frames: a skippable frame after the last one reads, other
        /// bytes don't.
        #[test]
        fn read_zstd_entry_rejects_trailing_non_frame_bytes() {
            let plaintext = payload(300);
            let frame = zstd_stream(&plaintext);
            let skippable = [&0x184D_2A50_u32.to_le_bytes()[..], &[0; 4]].concat();
            let size = plaintext.len() as u64;
            let padded = zstd_reader(&[[frame.as_slice(), &skippable].concat()], size, 4096);
            assert_eq!(padded.read_entry(ZSTD_SYNTH_PATH).unwrap(), plaintext);
            for tail in [&b"pak"[..], &[0; 4]] {
                let reader = zstd_reader(&[[frame.as_slice(), tail].concat()], size, 4096);
                let err = reader.read_entry(ZSTD_SYNTH_PATH).unwrap_err();
                assert_eq!(decode_failed_at(&err), Some(0), "{tail:?}: {err:?}");
            }
        }

        /// A 10-byte frame whose one RLE block claims `2^21 - 1` bytes,
        /// within the entry's claim but past `10 × 32768`. Given room for the
        /// claim, libzstd 1.6.0+ refuses the frame as corrupt because the block
        /// decodes past `Block_Maximum_Size`. The read's ratio-capped capacity
        /// runs out first, so its refusal is libzstd's too-small one.
        #[test]
        fn zstd_rle_block_claiming_past_capacity_is_block_decode_failed() {
            const CLAIM: u32 = (1 << 21) - 1;
            let block_header = (CLAIM << 3) | 0b011;
            let mut frame = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00];
            frame.extend_from_slice(&block_header.to_le_bytes()[..3]);
            frame.push(0xAB);
            assert_eq!(frame.len(), 10);
            assert!(u64::from(CLAIM) > 10 * max_zstd_block_expansion_ratio());
            let refusal = |mut out: Vec<u8>| {
                zstd::zstd_safe::get_error_name(
                    zstd::zstd_safe::decompress(&mut out, &frame).unwrap_err(),
                )
            };
            let too_small = refusal(Vec::new());
            assert_eq!(too_small, "Destination buffer is too small");
            assert_eq!(
                refusal(Vec::with_capacity(usize::try_from(CLAIM).unwrap())),
                "Data corruption detected"
            );
            let reader = zstd_reader(&[frame], u64::from(CLAIM), CLAIM);
            let err = reader.read_entry(ZSTD_SYNTH_PATH).unwrap_err();
            assert_eq!(decode_failed_at(&err), Some(0), "{err:?}");
            assert!(
                matches!(
                    &err,
                    PaksmithError::Decompression {
                        fault: DecompressionFault::BlockDecodeFailed { message, .. },
                        ..
                    } if message == too_small
                ),
                "{err:?}"
            );
        }

        /// The capacity block 0 left behind holds the final block's whole
        /// output, so libzstd alone would not stop it.
        #[test]
        fn final_zstd_block_past_the_entry_claim_is_block_decode_failed() {
            let plaintext = payload(228);
            let blocks = [
                zstd_stream(&plaintext[..128]),
                zstd_stream(&plaintext[128..]),
            ];
            let mut out = Vec::new();
            let err = zstd_reader(&blocks, 168, 128)
                .read_entry_to(ZSTD_SYNTH_PATH, &mut out)
                .unwrap_err();
            assert_eq!(decode_failed_at(&err), Some(1), "{err:?}");
            assert_eq!(out, plaintext[..128]);
        }

        #[test]
        fn short_non_final_zstd_block_is_size_mismatch() {
            let plaintext = payload(192);
            let blocks = [zstd_stream(&plaintext[..64]), zstd_stream(&plaintext[64..])];
            let err = zstd_reader(&blocks, 192, 128)
                .read_entry(ZSTD_SYNTH_PATH)
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    PaksmithError::Decompression {
                        fault: DecompressionFault::NonFinalBlockSizeMismatch {
                            block_index: 0,
                            expected: 128,
                            actual: 64,
                        },
                        ..
                    }
                ),
                "{err:?}"
            );
        }

        /// A non-final block reserves its block size, not the entry's
        /// remainder or `len × 32768`.
        #[test]
        fn read_entry_surfaces_block_output_reserve_failed_under_oom() {
            let plaintext = payload(300);
            let blocks: Vec<_> = plaintext.chunks(128).map(zstd_stream).collect();
            let reader = zstd_reader(&blocks, 300, 128);
            let _guard = arm_at(SeamSite::Pak(PakSeam::BlockOutputReserve), 0);
            let err = reader.read_entry(ZSTD_SYNTH_PATH).unwrap_err();
            assert!(
                matches!(
                    err,
                    PaksmithError::Decompression {
                        fault: DecompressionFault::BlockOutputReserveFailed {
                            codec: "zstd",
                            block_index: 0,
                            requested: 128,
                            ..
                        },
                        ..
                    }
                ),
                "{err:?}"
            );
        }
    }

    /// SPEC.md round-trip properties: compress→decompress and
    /// encrypt→decrypt against arbitrary payloads, driven through the
    /// production read path (`from_reader_with_key`/`from_bytes` →
    /// `read_entry_to`). IN-SOURCE so they share the assembly drivers
    /// with their deterministic anchors; the encrypted pair could not
    /// live elsewhere regardless, since `aes256_ecb_encrypt` is
    /// `pub(crate)` under `cfg(test)`.
    #[cfg(feature = "__test_utils")]
    mod codec_round_trip_props {
        use proptest::prelude::*;

        use super::*;
        use crate::testing::bench::{gzip_stream, zlib_stream, zstd_stream};
        use crate::testing::wire::{
            GZIP_SYNTH_PATH, LZ4_SYNTH_PATH, ZSTD_SYNTH_PATH, build_v8b_gzip_pak,
            build_v8b_lz4_pak, build_v8b_zstd_pak,
        };

        /// Payloads spanning both compressibility regimes. Uniform bytes
        /// alone never compress — every codec call would emit a stream at
        /// least as large as its input, leaving match emission
        /// unexercised.
        fn payload(max: usize) -> impl Strategy<Value = Vec<u8>> {
            prop_oneof![
                prop::collection::vec(any::<u8>(), 1..max),
                prop::collection::vec(0u8..4, 1..max),
            ]
        }

        proptest! {
            #[test]
            fn encrypted_zlib_entry_round_trips(plaintext in payload(2048)) {
                let compressed = zlib_stream(&plaintext);
                let out = encrypted_single_block_read_back("Zlib", &compressed, plaintext.len());
                prop_assert_eq!(out, plaintext);
            }

            #[test]
            fn encrypted_lz4_entry_round_trips(plaintext in payload(2048)) {
                let compressed = lz4_flex::block::compress(&plaintext);
                let out = encrypted_single_block_read_back("LZ4", &compressed, plaintext.len());
                prop_assert_eq!(out, plaintext);
            }

            #[test]
            fn lz4_multi_block_round_trips(
                plaintext in payload(4096),
                block_size in 32u32..512,
            ) {
                let (out, _) = multi_block_read_back(
                    &plaintext,
                    block_size,
                    lz4_flex::block::compress,
                    build_v8b_lz4_pak,
                    LZ4_SYNTH_PATH,
                );
                prop_assert_eq!(out, plaintext);
            }

            #[test]
            fn encrypted_zstd_entry_round_trips(plaintext in payload(2048)) {
                let compressed = zstd_stream(&plaintext);
                let out = encrypted_single_block_read_back("Zstd", &compressed, plaintext.len());
                prop_assert_eq!(out, plaintext);
            }

            #[test]
            fn zstd_multi_block_round_trips(
                plaintext in payload(4096),
                block_size in 32u32..512,
            ) {
                let (out, _) = multi_block_read_back(
                    &plaintext, block_size, zstd_stream, build_v8b_zstd_pak, ZSTD_SYNTH_PATH,
                );
                prop_assert_eq!(out, plaintext);
            }

            #[test]
            fn encrypted_gzip_entry_round_trips(plaintext in payload(2048)) {
                let compressed = gzip_stream(&plaintext);
                let out = encrypted_single_block_read_back("Gzip", &compressed, plaintext.len());
                prop_assert_eq!(out, plaintext);
            }

            #[test]
            fn gzip_multi_block_round_trips(
                plaintext in payload(4096),
                block_size in 32u32..512,
            ) {
                let (out, _) = multi_block_read_back(
                    &plaintext, block_size, gzip_stream, build_v8b_gzip_pak, GZIP_SYNTH_PATH,
                );
                prop_assert_eq!(out, plaintext);
            }
        }
    }
}
