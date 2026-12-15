//! Archive container readers.
//!
//! The `.pak` reader (see [`pak`]) implements [`ContainerReader`]. The
//! [`ContainerFormat::IoStore`] variant reserves the API surface for the
//! Phase 8 IoStore reader; no [`ContainerReader`] implementor exists for
//! it yet. [`open`] is the container-agnostic entry point — it returns
//! `Arc<dyn ContainerReader>` so callers never name a concrete reader
//! type. [`open_loose`] opens a directory of loose cooked files as a
//! container. [`MountedSet`] holds several opened archives and picks
//! which one serves each path. [`discover_archives`] finds the archives
//! under a directory.

mod discover;
mod loose;
mod mounted;
mod open_set;
pub mod pak;
mod read_order;

pub use discover::{
    DiscoverNotice, DiscoverReason, DiscoveredArchives, discover_archives, is_dos_device_name,
};
#[cfg(feature = "__test_utils")]
pub use discover::{
    max_discovery_depth, max_discovery_entries, max_discovery_path_bytes, max_loose_depth,
    max_loose_entries, max_loose_path_bytes,
};
#[cfg(feature = "__test_utils")]
pub use loose::max_loose_entry_bytes;
#[cfg(all(test, feature = "__test_utils"))]
pub(crate) use loose::test_support as loose_test_support;
pub use loose::{LooseOptions, OpenedLoose, open_loose};
#[cfg(feature = "__test_utils")]
pub use mounted::max_mount_point_bytes;
#[cfg(all(test, feature = "__test_utils"))]
pub(crate) use mounted::test_support;
pub use mounted::{Mount, MountedSet, Resolved, Served};
pub use open_set::{OpenedArchives, SkipNotice, SkipReason, open_archives};
pub use pak::{RegionVerifyState, VerifyStats};
pub use read_order::mount_order;

use std::io::Write;
use std::ops::Range;

use serde::Serialize;

use crate::error::{BoundsUnit, IndexParseFault, OverflowSite, PaksmithError, WireField};

/// Supported archive container formats.
///
/// Marked `#[non_exhaustive]` for forward-compat — the Phase 8 IoStore
/// implementation will turn `IoStore` from a name-only variant into a
/// fully-supported reader, and future container kinds can be added
/// without breaking external `match` arms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub enum ContainerFormat {
    /// Unreal Engine `.pak` archive.
    Pak,
    /// Unreal Engine I/O Store (`.utoc`/`.ucas`).
    IoStore,
    /// A directory of loose cooked files, each file an entry.
    Loose,
}

/// Boolean flags for an [`EntryMetadata`]. Grouped into a struct so
/// `EntryMetadata::new`'s call sites can't accidentally swap the
/// `compressed`/`encrypted` arguments — both are bool, both adjacent,
/// the swap would compile silently. Named-field construction at the
/// call site spells out which flag is which.
///
/// Marked `#[non_exhaustive]` so future flags (e.g., a `delete_record`
/// boolean for v6+ archives, or `aes256` once UE adopts it) can be
/// added without breaking external `ContainerReader` implementors.
///
/// **No `new(compressed, encrypted)` constructor on purpose**: a
/// positional two-bool constructor would re-introduce the very
/// swap risk this type exists to prevent. In-crate callers
/// construct via named-field struct literals (allowed because
/// `#[non_exhaustive]` only blocks struct literals from *outside*
/// the crate). External `ContainerReader` implementors should use
/// [`Self::NONE`] + the [`Self::compressed`] / [`Self::encrypted`]
/// builder methods so each flag is labeled at the call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EntryFlags {
    /// True iff the entry's payload is compressed on disk.
    /// Implementors derive this from their format's compression method
    /// (e.g. pak: `method != CompressionMethod::None`) — it's a
    /// computed property of the wire shape, not a header flag.
    pub compressed: bool,
    /// True iff the entry is AES-encrypted on disk.
    pub encrypted: bool,
}

impl EntryFlags {
    /// All flags false — the builder-pattern base for external
    /// `ContainerReader` implementors who can't use struct literals
    /// (`#[non_exhaustive]` blocks them from outside the crate).
    /// Chain [`Self::compressed`] / [`Self::encrypted`] to label each
    /// flag at the call site.
    pub const NONE: Self = Self {
        compressed: false,
        encrypted: false,
    };

    /// Mark `compressed = true`, returning `self` for chaining. The
    /// zero-arg form defeats the positional-bool swap (`with(true,
    /// false)` vs `with(false, true)`) that motivated `EntryFlags`
    /// itself. For conditional setting, use `if cond {
    /// flags.compressed() } else { flags }`.
    #[must_use]
    pub fn compressed(mut self) -> Self {
        self.compressed = true;
        self
    }

    /// Mark `encrypted = true`. See [`Self::compressed`] for the
    /// rationale.
    #[must_use]
    pub fn encrypted(mut self) -> Self {
        self.encrypted = true;
        self
    }
}

/// What an entry's stored SHA-1 field claims (#662) — the classification
/// of `EntryMetadata`'s stored SHA-1 field once the archive-level
/// [`ContainerReader::claims_integrity`] bit disambiguates a zeroed
/// field. Produced by [`ContainerReader::entry_integrity`]; mirrors the states
/// `PakReader::verify_entry` distinguishes before it hashes anything.
///
/// Carries the digest itself, not formatted text: consumers that display
/// it format on demand (`Display for Sha1Digest` is lowercase hex), so
/// holding one of these per entry costs no heap.
///
/// Deliberately NOT `#[non_exhaustive]`, unlike its module siblings: the
/// four states enumerate what the wire can say about ONE entry (no
/// field / zeroed / real) once the archive-level bit is applied. The
/// bit splits only the zeroed case — NOT because absence is harmless in
/// a claiming archive, but because absence is not per-entry decidable:
/// in a pak v10+ index the hash-less encoded record is the ORDINARY
/// shape, so `claims_integrity() && sha1.is_none()` describes most
/// normal v11 entries rather than a suspicious few. That is a closed
/// set, not an open one.
///
/// LIMITS — this classifies one entry, so it cannot see a cross-entry
/// anomaly. In a v10+ index the shape is chosen per record (the sign of
/// an FDI record's `encoded_offset` selects a hash-less encoded header
/// or an Inline one carrying a digest), so one archive can hold both,
/// and re-encoding a hash-carrying record into the hash-less form turns
/// what would have been a `HashMismatch` into `NotInIndex` here and
/// `SkippedNoHash` in `verify_entry`. No per-entry state can say "this
/// entry's siblings carry hashes and it does not";
/// [`IntegritySurvey::mixes_hash_presence`] over every entry can. That is
/// information, an anomaly signal rather than tamper-proofing:
/// re-encoding every hashed record leaves no sibling to set an entry
/// against, and an entry the encoded form can't represent has only a
/// record shape with a hash field, so a v10+ archive that holds one
/// beside encoded entries can set the predicate with no tampering at all
/// (see [`IntegritySurvey`]). Exhaustive matching is the safety property
/// — a fifth state must break every consumer at compile time rather than
/// fall into a catch-all that shows the wrong prose about an integrity
/// claim. Consumers MAY fold states deliberately (`verify_region` gives
/// `NoClaim` and `NotInIndex` one arm, since a fixed-width region slot
/// cannot be absent); what the missing attribute buys is that folding
/// must be written down, not inherited from a wildcard.
///
/// SCOPE: `Claim` carries a [`Sha1Digest`](crate::digest::Sha1Digest)
/// because that is the digest the metadata surface exposes
/// (`EntryMetadata`'s stored SHA-1 field) and the one pak records.
/// Whether a second container fits depends on the container: per
/// `docs/formats/container/iostore-utoc.md`, IoStore's
/// `FIoStoreTocEntryMeta.ChunkHash` is an `FSHAHash` (20 bytes, SHA-1)
/// from TOC v8 — which WOULD fit — but an `FIoChunkHash` (32 bytes)
/// below it, which would not. A reader needing the wider form forces a
/// breaking change to this enum; that is accepted deliberately while
/// the crate is pre-1.0, unpublished, and pak is the only implemented
/// reader. Generalizing to an algorithm-agnostic digest before a second
/// reader exists would be designing against a guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryIntegrity {
    /// The reader reported no stored hash for this entry —
    /// [`EntryMetadata`]'s SHA-1 field is unset. (In pak that is the
    /// v10+ bit-packed index record, which carries no hash field at
    /// all; the entry's in-data record still stores one. Other
    /// containers may have their own hash-less record forms.)
    ///
    /// This states what the READER declared, not what the wire holds:
    /// an unset field is indistinguishable from a hash-less encoding,
    /// so a reader whose format DOES record a per-entry hash must call
    /// [`EntryMetadata::with_sha1`]. Omitting it makes every one of
    /// that reader's entries read as hash-less, here and in any UI
    /// downstream.
    NotInIndex,
    /// The field is all zeros AND the archive-level bit says no claim
    /// either — nothing to check (verify: `SkippedNoHash`). Scoped to
    /// those two facts: it does not certify that the archive was written
    /// without integrity, only that neither field carries a claim now.
    NoClaim,
    /// The field is all zeros in an archive that DOES claim integrity
    /// (verify: `IntegrityStripped`). This is what an integrity STRIP
    /// looks like — someone zeroed a hash and recomputed the archive's
    /// own — but the state is the OBSERVATION, not the verdict, and
    /// nothing here establishes that a strip is the only way to reach
    /// it. Display surfaces must report the two fields and let the
    /// reader judge; only a consumer that knows the archive's
    /// provenance can call it tampering.
    Stripped,
    /// A real stored claim. UNVERIFIED: this is what the archive says,
    /// not a checked result — verifying means reading and hashing the
    /// entry (`PakReader::verify_entry`).
    ///
    /// The digest covers the entry's ON-DISK bytes (ciphertext when
    /// encrypted, compressed blocks when compressed), so it equals the
    /// EXTRACTED file's digest only for plain stored entries — display
    /// surfaces must say so rather than invite a `sha1sum` comparison.
    ///
    /// Those bytes are the PAYLOAD, which for pak begins after the
    /// duplicated header the entry's offset points at — the hashed
    /// range and [`EntryMetadata::offset`] do not share a start. A
    /// surface showing both should not imply the digest covers bytes
    /// from that offset onward.
    Claim(crate::digest::Sha1Digest),
}

/// Classify a stored SHA-1 field against the archive-level integrity
/// bit — the ONE implementation of the policy (#662).
///
/// Consumed by the display path ([`ContainerReader::entry_integrity`],
/// whose default body is a direct call) and by BOTH per-slot verify
/// paths in the pak reader — `verify_entry` and `verify_region`
/// (FDI/PHI) — each mapping the states onto `SkippedNoHash` /
/// `IntegrityStripped` / hash-and-compare. Keeping one function means
/// the Info pane can never label an entry benign while `verify` calls
/// the same bytes a strip, or vice versa.
///
/// The footer's own `index_hash` is the one zero-check that does NOT
/// route through here (`verify_main_index_region`): it is the INPUT
/// that defines `archive_claims_integrity`, so classifying it against
/// itself would be circular — a zero footer hash means the archive
/// makes no claim, which is the `SkippedNoHash` that site already
/// returns, and `Stripped` is unreachable for it by construction.
pub(crate) fn classify_sha1_claim(
    sha1: Option<crate::digest::Sha1Digest>,
    archive_claims_integrity: bool,
) -> EntryIntegrity {
    match sha1 {
        None => EntryIntegrity::NotInIndex,
        Some(d) if d == crate::digest::Sha1Digest::ZERO => {
            if archive_claims_integrity {
                EntryIntegrity::Stripped
            } else {
                EntryIntegrity::NoClaim
            }
        }
        Some(d) => EntryIntegrity::Claim(d),
    }
}

/// How many of an archive's entries are in each [`EntryIntegrity`]
/// state. Fold it from [`ContainerReader::entry_integrity`] over
/// [`ContainerReader::entries`], by [`Self::record`], [`Extend`] or
/// [`FromIterator`]. An entry is a path, so paths that share one index
/// record count once each.
///
/// The survey is information only: no read or verify fails on it. Where
/// [`Self::mixes_hash_presence`] holds, some entries carry a claim and
/// others count in [`Self::skipped_no_hash`], which is an anomaly
/// signal, not tamper-proofing:
/// - Re-encoding every hashed record of a v10+ pak leaves no claim to
///   set the rest against, and the result looks like a pak written with
///   every record encoded.
/// - The encoded form can't represent every entry (in pak, one with more
///   blocks than its 16-bit count holds), and the only other v10+ record
///   shape has a hash field, so a v10+ archive that holds such an entry
///   beside encoded ones holds both record forms.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct IntegritySurvey {
    claim: usize,
    not_in_index: usize,
    no_claim: usize,
    stripped: usize,
}

impl IntegritySurvey {
    /// Count one entry's state.
    pub fn record(&mut self, integrity: EntryIntegrity) {
        let count = match integrity {
            EntryIntegrity::Claim(_) => &mut self.claim,
            EntryIntegrity::NotInIndex => &mut self.not_in_index,
            EntryIntegrity::NoClaim => &mut self.no_claim,
            EntryIntegrity::Stripped => &mut self.stripped,
        };
        *count = count.saturating_add(1);
    }

    /// Entries in [`EntryIntegrity::Claim`].
    pub fn claim(&self) -> usize {
        self.claim
    }

    /// Entries in [`EntryIntegrity::NotInIndex`].
    pub fn not_in_index(&self) -> usize {
        self.not_in_index
    }

    /// Entries in [`EntryIntegrity::NoClaim`].
    pub fn no_claim(&self) -> usize {
        self.no_claim
    }

    /// Entries in [`EntryIntegrity::Stripped`].
    pub fn stripped(&self) -> usize {
        self.stripped
    }

    /// [`Self::not_in_index`] plus [`Self::no_claim`]: the entries a
    /// verify skips as `SkippedNoHash`. An [`EntryIntegrity::Stripped`]
    /// entry's verify is `IntegrityStripped` instead.
    pub fn skipped_no_hash(&self) -> usize {
        self.not_in_index.saturating_add(self.no_claim)
    }

    /// Every entry counted.
    pub fn total(&self) -> usize {
        self.claim
            .saturating_add(self.skipped_no_hash())
            .saturating_add(self.stripped)
    }

    /// True when some entry carries a claim and some other counts in
    /// [`Self::skipped_no_hash`]. [`EntryIntegrity::Stripped`] entries
    /// count on neither side.
    pub fn mixes_hash_presence(&self) -> bool {
        self.claim > 0 && self.skipped_no_hash() > 0
    }
}

impl Extend<EntryIntegrity> for IntegritySurvey {
    fn extend<I: IntoIterator<Item = EntryIntegrity>>(&mut self, iter: I) {
        for integrity in iter {
            self.record(integrity);
        }
    }
}

impl FromIterator<EntryIntegrity> for IntegritySurvey {
    fn from_iter<I: IntoIterator<Item = EntryIntegrity>>(iter: I) -> Self {
        let mut survey = Self::default();
        survey.extend(iter);
        survey
    }
}

/// Metadata for a single entry within a container archive.
///
/// Constructed by [`ContainerReader`] implementors (typically inside
/// `entries()`) via [`Self::new`]. External readers access fields via
/// the named accessors below, not by struct-literal destructuring —
/// the struct is `#[non_exhaustive]` so future container formats
/// (iostore, future pak versions) can add fields (e.g.
/// `format_hint: Option<AssetKind>`, `mount_relative_path: String`)
/// without breaking downstream consumers.
///
/// Fields are `pub(crate)` to reserve the right to change internal
/// representation (e.g., interning paths, packing booleans into a
/// bitset) without an API break. The accessors are the stable surface,
/// with one deliberate exception: the stored SHA-1 has a `pub` builder
/// but a `pub(crate)` reader, because the classified form
/// ([`ContainerReader::entry_integrity`]) is the one external consumers
/// should see. An implementor sets it; only this crate reads it raw.
///
/// **Implementor-facing trade-off**: the `#[non_exhaustive]` marker
/// pushes the breaking-change surface from struct-literal construction
/// into [`Self::new`]'s arity. Adding a parameter to `new` is itself
/// a breaking change for every external `ContainerReader` impl — if
/// this seam grows past ~6 args, prefer migrating to a builder
/// (preserves arg-name stability across additions).
///
/// **Implementors must do two things**: call [`Self::new`] with the
/// four values every container has, then chain a `with_*` builder for
/// each OPTIONAL detail the format can supply — [`Self::with_offset`],
/// [`Self::with_compression_method`], [`Self::with_sha1`],
/// [`Self::with_payload_extent`]. Details the format genuinely lacks are
/// correctly left unset.
///
/// Omission is not uniformly harmless, and the stakes differ by field.
/// Skipping `with_offset` or `with_compression_method` costs a display
/// surface some information — a dash where a value would be. Skipping
/// `with_sha1` makes a CLAIM: absent means
/// [`EntryIntegrity::NotInIndex`], which consumers state as fact ("the
/// index record carries no hash field"). Leave that one out only when
/// it is TRUE of the format, not because the value was inconvenient to
/// plumb. Skipping `with_payload_extent` hides the span a read of the entry
/// touches from a consumer that budgets reads by it.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct EntryMetadata {
    pub(crate) path: String,
    pub(crate) compressed_size: u64,
    pub(crate) uncompressed_size: u64,
    pub(crate) is_compressed: bool,
    pub(crate) is_encrypted: bool,
    pub(crate) offset: Option<u64>,
    pub(crate) compression_method: Option<std::sync::Arc<str>>,
    pub(crate) sha1: Option<crate::digest::Sha1Digest>,
    pub(crate) payload_extent: Option<Range<u64>>,
}

impl EntryMetadata {
    /// Construct an `EntryMetadata`. Used by [`ContainerReader`]
    /// implementors yielding entries from their `entries()` iterator.
    ///
    /// `#[non_exhaustive]` blocks struct-literal construction from
    /// outside this crate, so external trait implementors MUST go
    /// through this constructor.
    ///
    /// Flags are grouped into [`EntryFlags`] (named-field struct)
    /// rather than two adjacent positional bools — the call site
    /// then reads `EntryFlags { compressed: ..., encrypted: ... }`,
    /// making argument-order swaps a compile error rather than a
    /// silent semantic bug.
    ///
    /// Takes only the values EVERY container has. The optional details
    /// — offset, compression-method name, stored SHA-1, payload extent —
    /// default to `None` here and are supplied by chaining
    /// [`Self::with_offset`], [`Self::with_compression_method`],
    /// [`Self::with_sha1`] and [`Self::with_payload_extent`]. An
    /// implementor that stops at `new` leaves them all unset — which
    /// for the SHA-1 in particular publishes "this format's index has no
    /// such field", a claim display surfaces state as fact; see the
    /// struct doc.
    pub fn new(
        path: String,
        compressed_size: u64,
        uncompressed_size: u64,
        flags: EntryFlags,
    ) -> Self {
        Self {
            path,
            compressed_size,
            uncompressed_size,
            is_compressed: flags.compressed,
            is_encrypted: flags.encrypted,
            offset: None,
            compression_method: None,
            sha1: None,
            payload_extent: None,
        }
    }

    /// Record the file offset of the entry's on-disk RECORD within the
    /// container (#662).
    ///
    /// The rule for an implementor: this is the offset the container's
    /// own index publishes for the entry — the address a reader seeks to
    /// in order to reach it — NOT a derived payload start. Where a
    /// format prefixes an entry's payload with a per-entry header (pak
    /// duplicates the entry header there), this points at that header
    /// and the first payload byte is further in. (Whether a format's
    /// deletion records — pak has them from v6 — carry a payload or a
    /// header copy is format-specific and, for pak, unestablished; see
    /// issue #742.) If a format's index
    /// addresses payload bytes directly, the two coincide; report what
    /// the index says either way, so a consumer comparing this against a
    /// hex dump of the archive finds the record where it was told. Builder-style so [`Self::new`]'s arity stays
    /// put — each detail is optional and self-naming. The struct doc's
    /// note prescribed migrating `new` ITSELF to a builder once its
    /// arity grew; keeping the four universal values positional and
    /// taking only the optional details this way holds `new` below that
    /// threshold instead of crossing it, which is the same arg-name
    /// stability the note was protecting.
    #[must_use]
    pub fn with_offset(mut self, offset: u64) -> Self {
        self.offset = Some(offset);
        self
    }

    /// Record the compression method's display name (#662). Call only for
    /// compressed entries — the name is container-specific prose, not an
    /// enum, so the generic surface stays free of pak-only types.
    ///
    /// "Display name" does NOT promise a short identifier. It is usually
    /// one (`"Zlib"`, `"Oodle"`), but a container that cannot name the
    /// method may render a whole phrase — pak yields
    /// `unknown (id/slot 7)` for an unrecognized id and the
    /// Debug-escaped `unknown ("LZMA")` for an unrecognized FName, the
    /// escaping being a security control (see `CompressionMethod::
    /// display_name`). Consumers that compose it into a larger string
    /// must expect embedded parentheses and quotes.
    ///
    /// Takes a shared `Arc<str>` so a reader can INTERN the names it can
    /// bound and hand every entry a pointer to the same bytes, and a
    /// consumer retaining the value per entry inherits that sharing
    /// instead of duplicating a hostile name a million times.
    ///
    /// The bound is the READER's to establish and it is not automatic:
    /// pak interns the names its footer table can enumerate, but NOT
    /// its `Unknown(id)` rendering, whose number comes from each
    /// entry's own field — interning an unbounded namespace would grow
    /// a pool with the archive rather than shrink it.
    ///
    /// SCOPE: this records ONE method for the whole entry, which is
    /// pak's granularity — a pak entry names a single method and every
    /// block uses it. A format that selects the method BELOW entry
    /// granularity does not fit: per
    /// `docs/formats/container/iostore-utoc.md`, IoStore carries a
    /// `CompressionMethodIndex` on each `FIoStoreTocCompressedBlockEntry`,
    /// so one chunk's blocks may mix methods (and index `0` means a
    /// block is stored raw). Such a reader must LEAVE THIS UNSET rather
    /// than pick a representative block's method: an unset field costs
    /// a display surface some information, while a representative one
    /// makes the Info pane state "Yes (Oodle, …)" about a chunk that is
    /// partly uncompressed, and nothing in this type lets a consumer
    /// detect the flattening. Widening it to a per-block form is a
    /// breaking change deliberately deferred until a reader needs it,
    /// on the same reasoning as [`EntryIntegrity`]'s digest-width note.
    #[must_use]
    pub fn with_compression_method(mut self, method: impl Into<std::sync::Arc<str>>) -> Self {
        self.compression_method = Some(method.into());
        self
    }

    /// Record the entry's stored SHA-1 field VERBATIM (#662) — exactly
    /// what the reader's index carries, all-zero values included. On pak,
    /// what a zeroed slot MEANS depends on the archive-level bit
    /// ([`ContainerReader::claims_integrity`]): the strip-shaped state
    /// (see [`EntryIntegrity::Stripped`] for what else wears it) in an
    /// integrity-claiming archive, an ordinary "no claim" otherwise — so
    /// readers must NOT filter it away here. Skip the call only when the
    /// reader's index record carries no hash field at all (pak v10+
    /// bit-packed index records; the entry's in-data record still stores
    /// one, but this surface reports what the index declares).
    #[must_use]
    pub fn with_sha1(mut self, sha1: crate::digest::Sha1Digest) -> Self {
        self.sha1 = Some(sha1);
        self
    }

    /// Record the entry's payload extent: see [`Self::payload_extent`].
    #[must_use]
    pub fn with_payload_extent(mut self, extent: Range<u64>) -> Self {
        self.payload_extent = Some(extent);
        self
    }

    /// Take the entry's path, consuming the metadata.
    ///
    /// For consumers that RETAIN the path and discard the rest — the
    /// CLI narrows each entry to the fields it prints (#662), and
    /// [`crate::container::MountedSet::winning_paths`] keeps each winning
    /// path — this
    /// moves the `String` the reader already allocated instead of
    /// paying a second allocation and copy per entry. Use [`Self::path`]
    /// when the value is still needed afterwards.
    #[must_use]
    pub fn into_path(self) -> String {
        self.path
    }

    /// The entry's path as the archive's index stores it, relative to
    /// [`ContainerReader::mount_point`].
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Compressed size in bytes (equals [`Self::uncompressed_size`] when
    /// the entry is stored uncompressed).
    pub fn compressed_size(&self) -> u64 {
        self.compressed_size
    }

    /// Uncompressed size in bytes — the size the entry occupies when
    /// extracted.
    pub fn uncompressed_size(&self) -> u64 {
        self.uncompressed_size
    }

    /// True iff the entry is stored compressed (any non-None
    /// compression method).
    pub fn is_compressed(&self) -> bool {
        self.is_compressed
    }

    /// File offset of the entry's on-disk RECORD within the container,
    /// when the reader recorded one (#662). For a pak entry with a
    /// payload this is where the duplicated entry header starts — the
    /// payload follows that header copy, so this is NOT the first
    /// payload byte. (Whether a v6+ delete record has either is
    /// unestablished, and `entries()` does not filter such records out;
    /// see issue #742 and [`Self::with_offset`].)
    pub fn offset(&self) -> Option<u64> {
        self.offset
    }

    /// Display name of the compression method, when the entry is
    /// compressed and the reader recorded one (#662).
    ///
    /// The `_shared` suffix names what the caller gets: a handle to the
    /// bytes the reader already holds, not a copy. Retaining one per
    /// entry (the GUI's entry map) costs a refcount bump where
    /// `map(String::from)` would copy.
    ///
    /// To READ the name, `.as_deref()` gives an `Option<&str>` borrowed
    /// from the returned `Arc` — which is a temporary, so it lives to
    /// the end of the enclosing statement and no further. That covers
    /// expression position (`assert_eq!`, a `match` scrutinee, an
    /// argument); to hold the `&str` across statements, bind the `Arc`
    /// first (`let m = meta.compression_method_shared();` then
    /// `m.as_deref()`). Binding the `&str` directly is E0716.
    ///
    /// Sharing is NOT guaranteed: it is exactly as good as the
    /// implementor's interning, and pak deliberately excludes its
    /// `Unknown(id)` rendering (the id is the entry's own wire field,
    /// so pooling it would be unbounded). A consumer sizing a memory
    /// budget from this method must budget one allocation per entry for
    /// that class — an archive whose entries all name one unrecognized
    /// method id pays per entry, not once. See
    /// [`Self::with_compression_method`].
    #[must_use]
    pub fn compression_method_shared(&self) -> Option<std::sync::Arc<str>> {
        self.compression_method.clone()
    }

    /// The entry's stored SHA-1 field VERBATIM, when the reader's index
    /// carries one (#662).
    ///
    /// `pub(crate)`: on THIS generic surface the public route is
    /// [`ContainerReader::entry_integrity`], which returns the same
    /// digest inside [`EntryIntegrity::Claim`] once the archive-level
    /// bit has ruled out the zeroed states. A public raw accessor here
    /// would invite the flattening this design exists to discourage — a
    /// caller emitting forty zeros as a fact for an entry whose hash was
    /// stripped.
    ///
    /// It does NOT seal that off: `PakReader::index_entry` ->
    /// `PakIndexEntry::header` -> `PakEntryHeader::sha1` is an unchanged
    /// public pak-specific route to the same raw `Option<Sha1Digest>`.
    /// What `pub(crate)` buys is that the CONTAINER-GENERIC
    /// surface — the one a second reader and its consumers are built
    /// against — offers the classified form first. Widening this later
    /// is not a breaking change; narrowing it after publish would be. `None` means the INDEX record has no hash
    /// field (pak v10+ bit-packed index; the entry's in-data record still
    /// stores one — this surface reports what the index declares). An
    /// all-zero value is passed through, not filtered: what it means
    /// depends on [`ContainerReader::claims_integrity`], so prefer
    /// [`ContainerReader::entry_integrity`] over reading this raw field
    /// when the question is "what does this entry claim?".
    pub(crate) fn sha1(&self) -> Option<crate::digest::Sha1Digest> {
        self.sha1
    }

    /// True iff the entry is AES-encrypted on disk.
    pub fn is_encrypted(&self) -> bool {
        self.is_encrypted
    }

    /// The span of the container file that reading or verifying the entry
    /// may read, from its record's [`Self::offset`] through the furthest
    /// payload byte its record names. Index entries may name overlapping
    /// spans, so a walk over every entry should charge these against a
    /// [`PayloadLedger`], and the end can lie past the file, up to
    /// `u64::MAX` when the record's sizes overflow. `None` when the reader
    /// recorded none, as for containers whose entries don't sit in one file
    /// span.
    #[must_use]
    pub fn payload_extent(&self) -> Option<Range<u64>> {
        self.payload_extent.clone()
    }
}

/// Running total of the payload extents a walk over an archive's entries
/// has charged, refused once it passes the archive's size.
///
/// Index entries can name the same on-disk bytes, so a walk that reads
/// every entry can read one region once per name. Charging each entry's
/// extent before reading it bounds the bytes the walk parses and hashes
/// by the archive's size, and extents that lie in the archive without
/// overlapping sum to no more than that, so the ledger never refuses them.
#[derive(Debug)]
pub struct PayloadLedger {
    file_size: u64,
    charged: u64,
}

impl PayloadLedger {
    /// A ledger for a walk over an archive of `file_size` bytes.
    #[must_use]
    pub fn new(file_size: u64) -> Self {
        Self {
            file_size,
            charged: 0,
        }
    }

    /// Charge the part of `extent`, the span of the file reading the entry
    /// at `path` can touch, that lies inside the file: bytes past its end
    /// can't be read.
    ///
    /// # Errors
    ///
    /// [`PaksmithError::InvalidIndex`] with
    /// [`IndexParseFault::BoundsExceeded`] on
    /// [`WireField::PayloadExtentTotal`], naming `path`, when the charge
    /// takes the total past the archive's size, or with
    /// [`IndexParseFault::U64ArithmeticOverflow`] on
    /// [`OverflowSite::PayloadExtentTotal`] when it would take the total
    /// past `u64::MAX`. A refused charge is not kept.
    pub fn charge(&mut self, path: &str, extent: Range<u64>) -> crate::Result<()> {
        let total = self
            .charged
            .checked_add(extent_in_file(&extent, self.file_size))
            .ok_or_else(|| PaksmithError::InvalidIndex {
                fault: IndexParseFault::U64ArithmeticOverflow {
                    path: Some(path.to_string()),
                    operation: OverflowSite::PayloadExtentTotal,
                },
            })?;
        if total > self.file_size {
            return Err(PaksmithError::InvalidIndex {
                fault: IndexParseFault::BoundsExceeded {
                    field: WireField::PayloadExtentTotal,
                    value: total,
                    limit: self.file_size,
                    unit: BoundsUnit::Bytes,
                    path: Some(path.to_string()),
                },
            });
        }
        self.charged = total;
        Ok(())
    }
}

/// The bytes of `extent` inside a file of `file_size` bytes, what a
/// [`PayloadLedger`] charges for it: bytes past the end can't be read.
pub(crate) fn extent_in_file(extent: &Range<u64>, file_size: u64) -> u64 {
    extent.end.min(file_size).saturating_sub(extent.start)
}

/// Trait for reading archive containers regardless of format.
///
/// Designed for object safety (`dyn ContainerReader` works) so that
/// future format dispatch (Pak vs IoStore) can be done dynamically.
/// That's why [`Self::entries`] returns a boxed iterator rather than
/// `impl Iterator` — `impl Trait` in trait return position would
/// disqualify the trait from being `dyn`-compatible.
pub trait ContainerReader: Send + Sync {
    /// Iterator over the archive's entries.
    ///
    /// **NOT lazy in the wire-parsing sense.** The full entries vector
    /// has already been parsed into the in-memory index by the time
    /// the implementor returns — what's lazy here is the construction
    /// of the per-call [`EntryMetadata`] (each `next()` allocates a
    /// fresh `String` for the `path` field). For an N-entry archive,
    /// iterating yields N owned [`EntryMetadata`] values and pays N
    /// heap allocations for the paths. The `compression_method` name
    /// adds allocations only as the implementor's interning allows: an
    /// implementor that interns (pak does) pays one per DISTINCT name it
    /// can bound — a handful — and one per entry only for names it
    /// cannot bound, such as pak's per-entry unrecognized method ids.
    /// Any such pool is scoped to ONE CALL of this method: two
    /// iterations of the same reader may hand out equal-but-distinct
    /// `Arc`s, so callers must compare names by value, never by pointer
    /// identity. See [`EntryMetadata::with_compression_method`].
    ///
    /// Each value is ~120 bytes plus its path. Callers that RETAIN one
    /// per entry for a multi-million-entry archive should consume this
    /// iterator streaming-fashion (build the derived structure as
    /// entries arrive) rather than collecting it first.
    ///
    /// For one entry by path, call [`Self::entry_metadata`] rather than
    /// filtering this iterator.
    ///
    /// The boxed iterator is the cost of keeping the trait
    /// object-safe; callers that need a borrowed-`&str` iterator must
    /// reach through the concrete reader type.
    ///
    /// The `+ Send` bound matches the trait-level `: Send + Sync`
    /// promise. Without it, the iterator escape hatch would silently
    /// break the trait's thread-safety guarantee: callers couldn't
    /// move it across thread boundaries even though the parent
    /// reader they got it from is `Send`.
    fn entries(&self) -> Box<dyn Iterator<Item = EntryMetadata> + Send + '_>;

    /// Stream a single entry's decompressed bytes to `writer`. Returns the
    /// number of bytes written.
    ///
    /// This is the streaming primitive — it never materializes the full
    /// payload in memory, so multi-GiB cooked content is handled in
    /// bounded scratch buffers. See [`Self::read_entry`] for the
    /// convenience wrapper that collects to a `Vec<u8>`.
    ///
    /// The `EntryNotFound` error-identity contract documented on
    /// [`Self::read_entry`] applies here identically.
    fn read_entry_to(&self, path: &str, writer: &mut dyn Write) -> crate::Result<u64>;

    /// Read raw bytes for a specific entry by path into an owned `Vec<u8>`.
    ///
    /// **Required, not defaulted, for safety.** A naïve default that just
    /// did `let mut v = Vec::new(); self.read_entry_to(path, &mut v)?;
    /// Ok(v)` would let `Vec` grow unboundedly during the streaming write
    /// — a malformed archive claiming a multi-GiB `uncompressed_size` on
    /// a memory-constrained host could trip the allocator's abort path
    /// before any typed error surfaces. Each implementor must provide
    /// its own collector that fallibly reserves the entry size upfront
    /// (typically via `Vec::try_reserve_exact`) so OOM becomes a
    /// recoverable typed error rather than a process kill.
    ///
    /// See `paksmith_core::container::pak::PakReader::read_entry` for
    /// the canonical implementation.
    ///
    /// # Error identity contract
    ///
    /// A `path` not present in the archive MUST surface as
    /// [`crate::PaksmithError::EntryNotFound`] — never a generic `Io`
    /// error. Generic consumers distinguish "no such entry" from "read
    /// failed" solely on this identity: `Package::read_from_reader`
    /// treats `EntryNotFound` on the `.uexp` companion as "monolithic
    /// asset, keep going" and maps it on `.ubulk`/`.uptnl` to the typed
    /// `MissingCompanionFile` fault. Any other `.uexp` error aborts the
    /// parse outright; any other `.ubulk`/`.uptnl` error is reported by
    /// the resolve that needs the companion. An implementor that leaks
    /// `Io(NotFound)` instead would turn every monolithic asset into a
    /// hard parse failure. `Package::read_from_mounted_with` asks the
    /// rest of a mounted set for a companion only after the owning
    /// archive reports `EntryNotFound` for it, and for a `.uexp` only when
    /// the parse needs one.
    ///
    /// A failed reservation should surface as
    /// [`crate::error::IndexParseFault::AllocationFailed`], a
    /// `DecompressionFault::*ReserveFailed`, or an `Io` error of kind
    /// `OutOfMemory`, and a decoder that cannot allocate its state as
    /// `DecompressionFault::BlockContextUnavailable`, so a package read
    /// ends instead of degrading the export that needed the entry.
    /// `PakReader` uses all but the `Io` form.
    fn read_entry(&self, path: &str) -> crate::Result<Vec<u8>>;

    /// The container format this reader handles.
    fn format(&self) -> ContainerFormat;

    /// The archive's mount point, raw; [`Mount::at_mount_point`] applies it.
    fn mount_point(&self) -> &str;

    /// Whether the archive records an ARCHIVE-LEVEL integrity claim
    /// (#662) — one bit, not a survey: pak answers it from the footer's
    /// `index_hash` alone and does not consult the v10+ FDI/PHI region
    /// hashes, which `verify_region` checks separately. It is the bit
    /// that disambiguates a zeroed per-entry hash from
    /// `EntryMetadata`'s stored SHA-1 field: in an integrity-claiming archive a zero
    /// slot is the strip-shaped state (the verify path's
    /// `IntegrityStripped`; [`EntryIntegrity::Stripped`] scopes it),
    /// while in an archive that records none it is the ordinary "no claim"
    /// case (`SkippedNoHash`). Defaulted to `false` so a container that
    /// doesn't override it can never trigger a false tampering
    /// accusation — but note the trade: consumers render that default as
    /// a positive "no integrity claims recorded", so an implementor whose
    /// format DOES carry an archive-level claim must override this or its
    /// entries' zeroed hashes will read as benign.
    fn claims_integrity(&self) -> bool {
        false
    }

    /// Classify one of THIS reader's entries (#662) — the route CALLERS
    /// should take. The policy itself takes the archive-level bit as a
    /// parameter, which a caller could get wrong, and whose zero-effort
    /// wrong answer (`false`) is the one that hides a tampering signal;
    /// so the bit-taking form stays crate-internal and this method
    /// supplies `self`'s bit. Implementors get that for free by
    /// overriding [`Self::claims_integrity`] and leaving this alone.
    ///
    /// That is a default worth inheriting, NOT a guarantee: this is an
    /// overridable trait method and [`EntryIntegrity`] is a plain
    /// enum, so an implementor that overrides this can return any
    /// variant — including one that reports a stripped hash as
    /// [`EntryIntegrity::NoClaim`]. Keeping the classifier crate-internal
    /// makes the safe path the easy one; it does not seal the unsafe one.
    ///
    /// SCOPE: the zero-digest policy itself is pak's, and is not
    /// pluggable — `classify_sha1_claim` and the raw field are both
    /// crate-internal, so an external implementor whose format assigns
    /// a zeroed digest some OTHER meaning cannot express that here. It
    /// would have to override this method and carry its own state.
    /// Accepted while pak is the only reader; generalising before a
    /// second one exists would be designing against a guess.
    ///
    /// `meta` must come from this reader's own [`Self::entries`] or
    /// [`Self::entry_metadata`];
    /// classifying another archive's metadata against this archive's bit
    /// is a caller error the type system cannot catch. A caller holding
    /// two open archives and crossing them gets a WRONG answer, not an
    /// error — and the crossing that hides a strip (a zeroed hash from a
    /// claiming archive read against a non-claiming one) yields the
    /// benign [`EntryIntegrity::NoClaim`].
    ///
    /// The obvious alternative is to classify once in [`Self::entries`]
    /// and store the result on [`EntryMetadata`], making it
    /// self-describing and the crossing impossible. That is NOT
    /// strictly better: it moves the hazard from the caller to the
    /// IMPLEMENTOR, who must then remember both to classify and to
    /// supply the bit, where forgetting yields
    /// [`EntryIntegrity::NotInIndex`] for every entry — silently, since
    /// an unset field is indistinguishable from a hash-less encoding
    /// (see that variant's docs). The current split keeps the
    /// implementor's obligation to one overridden bool and puts the
    /// residual risk on a caller who has two readers in hand, which is
    /// the rarer and more visible mistake. Revisit if a consumer
    /// genuinely holds several archives at once.
    fn entry_integrity(&self, meta: &EntryMetadata) -> EntryIntegrity {
        classify_sha1_claim(meta.sha1(), self.claims_integrity())
    }

    /// Hash-check the archive: [`pak::PakReader::verify`]'s report for a
    /// pak, and `None` from a reader that can't verify its archive, which
    /// is what this default returns.
    ///
    /// SCOPE: the report is pak-shaped. [`VerifyStats`] names pak's main
    /// index, FDI and PHI regions, and its entry counts follow pak's
    /// per-entry SHA-1 policy. That is accepted while pak is the only
    /// reader. A reader whose format hashes other regions, or uses another
    /// digest, needs a container-neutral report here, which is a breaking
    /// change to this method. Outside this crate a reader can't build a
    /// populated [`VerifyStats`], since its fields are crate-private and
    /// its `Default` reads as a verify that hashed nothing, so such a
    /// reader should keep this default and return `None`.
    ///
    /// # Errors
    ///
    /// The reader's verify errors; for a pak, those of
    /// [`pak::PakReader::verify`].
    fn verify_archive(&self) -> crate::Result<Option<VerifyStats>> {
        Ok(None)
    }

    /// The entry at `path`, as [`Self::entries`] describes it, or `Ok(None)`
    /// when this reader lists no entry there.
    ///
    /// `path` is matched against the exact strings `entries()` yields as
    /// [`EntryMetadata::path`]: case-sensitive, no [`Self::mount_point`]
    /// applied, no normalization. When `entries()` lists `path` more than
    /// once, the result is the LAST listing, which pak's parse-time
    /// dedup keeps.
    ///
    /// The value equals, field for field, the item `entries()` yields for
    /// that entry. Its compression-method `Arc` may be a different
    /// allocation, so compare names by value. Classify it only with THIS
    /// reader's [`Self::entry_integrity`]: classifying it against another
    /// archive gives a wrong answer, not an error.
    ///
    /// A lookup reads no payload, charges no read budget, and is not a
    /// read: an entry this reader would refuse to read (e.g. encrypted
    /// with no key) is still found.
    ///
    /// COST OF THE DEFAULT: it walks `entries()` to the end on every call,
    /// O(N), allocating one path per entry. A reader whose format keeps a
    /// path index MUST override it; pak answers from its index in O(1).
    ///
    /// # Errors
    ///
    /// Only from an implementor whose lookup itself can fail (e.g. a stat).
    /// Absence is `Ok(None)`, never [`crate::PaksmithError::EntryNotFound`].
    /// An implementor MUST NOT report a failed lookup as `Ok(None)`: a
    /// caller probing several archives would read it as "not here" and
    /// fall through to the wrong one. The default and pak never fail.
    fn entry_metadata(&self, path: &str) -> crate::Result<Option<EntryMetadata>> {
        Ok(self.entries().filter(|m| m.path() == path).last())
    }
}

/// Compile-time assertion that [`ContainerReader`] is dyn-compatible.
/// The trait's docstring promises object-safety; this `const _` makes
/// that promise a build-failure if a future trait method takes `Self` by
/// value, returns `impl Trait`, or otherwise breaks dyn-compatibility.
#[allow(dead_code)]
const _: fn() = || {
    fn assert_dyn_compatible(_: &dyn ContainerReader) {}
};

/// Open a container archive as a type-erased [`ContainerReader`].
///
/// This is the container-agnostic seam every frontend uses instead of
/// naming a concrete reader type (issue #654; ROADMAP: "command
/// implementations never reference a specific container type").
///
/// Today this always constructs a [`pak::PakReader`]; Phase 8 adds
/// format dispatch (sniff `.pak` vs `.utoc`/IoStore) as a branch
/// inside [`open_with`], which this calls with the default
/// [`OpenOptions`], leaving every consumer untouched.
///
/// Delegates to [`pak::PakReader::open`] / [`pak::PakReader::open_with_key`],
/// so their documented behaviors — the symlink defense-in-depth warning
/// and the `Decryption { path }` diagnostic upgrade — are preserved by
/// construction, and every [`crate::PaksmithError`] passes through
/// unchanged (the GUI's Decryption→Locked key-prompt policy depends on
/// the error identity surviving this seam).
///
/// Known residual pak-specific surfaces (Phase 8 must dispatch these
/// too, not just this factory): the pre-open key-GUID probe
/// [`pak::PakReader::read_footer_guid`] — consumed by both
/// `profile::resolve::resolve_pak_context` and the CLI `profile test`
/// command — and the key-verification path `profile::key_test::test_key`
/// (`PakReader::open_with_key` + `verify_index`). [`open_archives`] already
/// reads its GUIDs through the crate-private `probe_key_guid` beside this
/// factory. IoStore stores the same key GUID in the `.utoc` header,
/// so Phase 8 wants format-dispatching siblings for both probe shapes next
/// to this factory.
///
/// # Errors
///
/// Exactly the constructor errors of the underlying reader — see
/// [`pak::PakReader::open`].
pub fn open(
    path: &std::path::Path,
    key: Option<&crate::AesKey>,
) -> crate::Result<std::sync::Arc<dyn ContainerReader>> {
    open_with(path, key, &OpenOptions::default())
}

/// How [`open_with`] sets up the reader it opens. The default is what
/// [`open`] gives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenOptions {
    read_budget: bool,
}

impl OpenOptions {
    /// The default options.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Give the reader a read budget: see [`pak::PakReader::with_read_budget`].
    #[must_use]
    pub fn with_read_budget(mut self) -> Self {
        self.read_budget = true;
        self
    }
}

/// Whether an I/O error of `kind` is about the path being opened or read
/// rather than about the process. [`open_archives`] and
/// [`discover_archives`] leave such a path out. A `read_dir`, a directory
/// entry's read or a stat raises these kinds for the path it was given,
/// as an open does, so they describe that path there too.
fn io_error_describes_the_path(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind;

    matches!(
        kind,
        ErrorKind::NotFound
            | ErrorKind::PermissionDenied
            | ErrorKind::UnexpectedEof
            | ErrorKind::InvalidData
            | ErrorKind::IsADirectory
            | ErrorKind::NotADirectory
            | ErrorKind::InvalidFilename
            | ErrorKind::InvalidInput
    )
}

/// The key GUID `path` records, read without a key: a pak's v7+ footer
/// GUID, `None` before v7. The pre-open probe [`open_archives`] uses, and
/// where Phase 8 dispatches IoStore's `.utoc` header GUID.
pub(crate) fn probe_key_guid(path: &std::path::Path) -> crate::Result<Option<[u8; 16]>> {
    pak::PakReader::read_footer_guid(path)
}

/// [`open`] with `options`.
///
/// # Errors
///
/// The errors of [`open`] and of applying `options`, such as
/// [`pak::PakReader::with_read_budget`]'s, and
/// [`PaksmithError::InvalidArgument`] when the reader reports it didn't
/// apply one of them. Pak's reader applies every option.
pub fn open_with(
    path: &std::path::Path,
    key: Option<&crate::AesKey>,
    options: &OpenOptions,
) -> crate::Result<std::sync::Arc<dyn ContainerReader>> {
    // Each format's branch returns its reader with the options the reader
    // reports it has, so one the branch didn't apply is refused here
    // rather than the archive opened without it.
    let (reader, applied) = open_pak(path, key, options)?;
    check_applied(options, &applied)?;
    Ok(reader)
}

/// [`open_with`]'s pak branch.
fn open_pak(
    path: &std::path::Path,
    key: Option<&crate::AesKey>,
    options: &OpenOptions,
) -> crate::Result<(std::sync::Arc<dyn ContainerReader>, OpenOptions)> {
    let reader = match key {
        Some(k) => pak::PakReader::open_with_key(path, k.clone())?,
        None => pak::PakReader::open(path)?,
    };
    let OpenOptions { read_budget } = *options;
    let reader = if read_budget {
        reader.with_read_budget()?
    } else {
        reader
    };
    let applied = OpenOptions {
        read_budget: reader.has_read_budget(),
    };
    Ok((std::sync::Arc::new(reader), applied))
}

/// Refuse a reader whose options differ from those asked for.
fn check_applied(requested: &OpenOptions, applied: &OpenOptions) -> crate::Result<()> {
    if requested == applied {
        return Ok(());
    }
    Err(PaksmithError::InvalidArgument {
        arg: "options",
        reason: format!("the archive's reader can't apply {requested:?}, only {applied:?}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_formats_serialize_by_name() {
        let names = [
            ContainerFormat::Pak,
            ContainerFormat::IoStore,
            ContainerFormat::Loose,
        ]
        .map(|format| serde_json::to_string(&format).unwrap());
        assert_eq!(names, ["\"Pak\"", "\"IoStore\"", "\"Loose\""]);
    }

    /// A reader that overrides none of the trait's defaulted methods.
    struct NoOverride;

    impl ContainerReader for NoOverride {
        fn entries(&self) -> Box<dyn Iterator<Item = EntryMetadata> + Send + '_> {
            Box::new(std::iter::empty())
        }
        fn read_entry_to(&self, _: &str, _: &mut dyn Write) -> crate::Result<u64> {
            unreachable!("not exercised by these tests")
        }
        fn read_entry(&self, _: &str) -> crate::Result<Vec<u8>> {
            unreachable!("not exercised by these tests")
        }
        fn format(&self) -> ContainerFormat {
            ContainerFormat::Pak
        }
        // The trait fixes the `&self`-bound lifetime; `&'static str`
        // would not match the required signature.
        #[allow(clippy::unnecessary_literal_bound)]
        fn mount_point(&self) -> &str {
            ""
        }
    }

    #[test]
    fn claims_integrity_defaults_to_no_claim() {
        // Pins the trait default's `false` body: a reader that does
        // not override the method must report "no integrity claim known" —
        // a `true` default would let zeroed hashes classify as tampering
        // signals on containers that never made a claim.
        assert!(
            !NoOverride.claims_integrity(),
            "the un-overridden default must be false (no claim known)"
        );
    }

    /// A reader that doesn't override `verify_archive` returns no report,
    /// not an empty one a caller could read as a verify that ran.
    #[test]
    fn verify_archive_defaults_to_no_report() {
        assert_eq!(NoOverride.verify_archive().unwrap(), None);
    }

    /// A reader that lists `a` twice around `b` and overrides none of the
    /// defaulted methods, so it runs `entry_metadata`'s default body.
    struct Listed;

    impl ContainerReader for Listed {
        fn entries(&self) -> Box<dyn Iterator<Item = EntryMetadata> + Send + '_> {
            let flags = EntryFlags {
                compressed: false,
                encrypted: false,
            };
            Box::new(
                [("a", 1), ("b", 2), ("a", 3)]
                    .into_iter()
                    .map(move |(path, size)| EntryMetadata::new(path.into(), size, size, flags)),
            )
        }
        fn read_entry_to(&self, _: &str, _: &mut dyn Write) -> crate::Result<u64> {
            unreachable!("not exercised by these tests")
        }
        fn read_entry(&self, _: &str) -> crate::Result<Vec<u8>> {
            unreachable!("not exercised by these tests")
        }
        fn format(&self) -> ContainerFormat {
            ContainerFormat::Pak
        }
        #[allow(clippy::unnecessary_literal_bound)]
        fn mount_point(&self) -> &str {
            ""
        }
    }

    /// The default returns the LAST exact match, and `Ok(None)` for none.
    #[test]
    fn default_entry_metadata_finds_the_last_exact_match() {
        let cases = [
            ("a", Some(3)),
            ("b", Some(2)),
            ("c", None),
            ("A", None),
            ("", None),
        ];
        for (path, size) in cases {
            let found = Listed.entry_metadata(path).unwrap();
            assert_eq!(found.map(|m| m.uncompressed_size()), size, "{path:?}");
        }
    }

    /// `open_with` refuses a reader whose options differ from those asked
    /// for. Its only branch, pak's, applies every option, so this drives
    /// the check directly.
    #[test]
    fn open_with_refuses_options_its_reader_did_not_apply() {
        let budget = OpenOptions::new().with_read_budget();
        let err = check_applied(&budget, &OpenOptions::new()).unwrap_err();
        assert!(
            matches!(err, PaksmithError::InvalidArgument { arg: "options", .. }),
            "got: {err:?}"
        );
        check_applied(&budget, &budget.clone()).unwrap();
        check_applied(&OpenOptions::new(), &OpenOptions::default()).unwrap();
    }

    #[test]
    fn classify_sha1_claim_covers_all_four_states() {
        use crate::digest::Sha1Digest;
        // Inputs supplied directly: the function takes an Option and a
        // bool, so routing them through an EntryMetadata would couple
        // this test to a constructor it has no stake in. That the
        // builder stores the field verbatim is pinned separately by
        // `entry_metadata_builders_set_each_detail`.
        //
        // No index field: the archive bit is irrelevant.
        assert_eq!(classify_sha1_claim(None, false), EntryIntegrity::NotInIndex);
        assert_eq!(classify_sha1_claim(None, true), EntryIntegrity::NotInIndex);
        // A zeroed field is AMBIGUOUS alone — the archive bit decides,
        // mirroring verify_entry's SkippedNoHash / IntegrityStripped
        // split. Neither may become a Claim of twenty zero bytes.
        assert_eq!(
            classify_sha1_claim(Some(Sha1Digest::ZERO), false),
            EntryIntegrity::NoClaim
        );
        assert_eq!(
            classify_sha1_claim(Some(Sha1Digest::ZERO), true),
            EntryIntegrity::Stripped
        );
        // A real claim propagates regardless of the archive bit.
        let real = Sha1Digest::from([0xABu8; 20]);
        assert_eq!(
            classify_sha1_claim(Some(real), false),
            EntryIntegrity::Claim(real)
        );
        assert_eq!(
            classify_sha1_claim(Some(real), true),
            EntryIntegrity::Claim(real)
        );
    }

    /// An [`EntryIntegrity::Claim`] for the survey tests.
    fn a_claim() -> EntryIntegrity {
        EntryIntegrity::Claim(crate::digest::Sha1Digest::from([0xAB; 20]))
    }

    /// Each state lands in its own count, so swapping two of `record`'s
    /// arms fails; `extend` folds the same way `collect` does.
    #[test]
    fn integrity_survey_counts_each_state() {
        use EntryIntegrity::{NoClaim, NotInIndex, Stripped};
        let states = [vec![NotInIndex], vec![NoClaim; 2], vec![Stripped; 3]].concat();
        let mut survey: IntegritySurvey = states.into_iter().collect();
        survey.extend([a_claim(); 4]);
        assert_eq!(survey.not_in_index(), 1);
        assert_eq!(survey.no_claim(), 2);
        assert_eq!(survey.stripped(), 3);
        assert_eq!(survey.claim(), 4);
        assert_eq!(survey.skipped_no_hash(), 3);
        assert_eq!(survey.total(), 10);
    }

    /// An archive mixes hash presence only when some entry carries a
    /// claim and some other has no hash to check; a zeroed hash under a
    /// claiming archive is neither.
    #[test]
    fn integrity_survey_mixes_hash_presence_only_beside_a_claim() {
        use EntryIntegrity::{NoClaim, NotInIndex, Stripped};
        let claim = a_claim();
        let cases: [(&[EntryIntegrity], bool); 8] = [
            (&[], false),
            (&[claim], false),
            (&[NotInIndex], false),
            (&[NoClaim], false),
            (&[claim, Stripped], false),
            (&[Stripped, NotInIndex], false),
            (&[claim, NotInIndex], true),
            (&[claim, NoClaim], true),
        ];
        for (states, mixes) in cases {
            let survey: IntegritySurvey = states.iter().copied().collect();
            assert_eq!(survey.mixes_hash_presence(), mixes, "{states:?}");
        }
    }

    /// The counts saturate rather than overflow.
    #[test]
    fn integrity_survey_saturates() {
        let mut survey = IntegritySurvey {
            claim: usize::MAX,
            not_in_index: usize::MAX,
            ..IntegritySurvey::default()
        };
        survey.record(EntryIntegrity::NotInIndex);
        survey.record(EntryIntegrity::NoClaim);
        survey.record(EntryIntegrity::Stripped);
        assert_eq!(survey.not_in_index(), usize::MAX);
        assert_eq!(survey.stripped(), 1);
        assert_eq!(survey.skipped_no_hash(), usize::MAX);
        assert_eq!(survey.total(), usize::MAX);
    }

    /// Pins `into_path` directly rather than through its callers
    /// (`MountedSet::winning_paths` in core, the CLI's entry output).
    #[test]
    fn into_path_yields_the_constructed_path() {
        let m = EntryMetadata::new("Game/Maps/Demo.uasset".into(), 1, 2, EntryFlags::NONE);
        assert_eq!(m.path(), "Game/Maps/Demo.uasset");
        assert_eq!(m.into_path(), "Game/Maps/Demo.uasset");
    }

    #[test]
    fn entry_metadata_details_default_to_none() {
        let m = EntryMetadata::new(
            "a/b.uasset".into(),
            10,
            20,
            EntryFlags {
                compressed: false,
                encrypted: false,
            },
        );
        assert_eq!(m.offset(), None);
        assert_eq!(m.compression_method_shared(), None);
        assert_eq!(m.sha1(), None);
        assert_eq!(m.payload_extent(), None);
    }

    #[test]
    fn entry_metadata_builders_set_each_detail() {
        let digest = crate::digest::Sha1Digest::from([0xAB; 20]);
        let m = EntryMetadata::new(
            "a/b.uasset".into(),
            10,
            20,
            EntryFlags {
                compressed: true,
                encrypted: false,
            },
        )
        .with_offset(0x1234)
        .with_compression_method("Zlib".to_string())
        .with_sha1(digest)
        .with_payload_extent(0x1234..0x1300);
        assert_eq!(m.offset(), Some(0x1234));
        assert_eq!(m.compression_method_shared().as_deref(), Some("Zlib"));
        assert_eq!(m.sha1(), Some(digest));
        assert_eq!(m.payload_extent(), Some(0x1234..0x1300));
    }

    /// The ledger admits charges totalling the archive's size and refuses
    /// the one that takes the total a byte past, naming that entry. The
    /// refused charge is not kept, so an empty one after it still fits.
    #[test]
    fn payload_ledger_admits_its_budget_and_refuses_one_byte_past() {
        let mut ledger = PayloadLedger::new(100);
        ledger.charge("a", 10..60).unwrap();
        ledger.charge("b", 50..100).unwrap();
        let err = ledger.charge("c", 7..8).unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::BoundsExceeded {
                        field: WireField::PayloadExtentTotal,
                        value: 101,
                        limit: 100,
                        unit: BoundsUnit::Bytes,
                        path: Some(p),
                    },
                } if p == "c"
            ),
            "got: {err:?}"
        );
        ledger.charge("d", 5..5).unwrap();
    }

    /// Only the part of an extent inside the file is charged, nothing for
    /// one that lies wholly past it.
    #[test]
    fn payload_ledger_charges_only_the_part_inside_the_file() {
        let mut ledger = PayloadLedger::new(100);
        ledger.charge("a", 90..1000).unwrap();
        ledger.charge("b", 200..300).unwrap();
        ledger.charge("c", 0..90).unwrap();
        let err = ledger.charge("d", 0..1).unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::BoundsExceeded { value: 101, .. },
                }
            ),
            "got: {err:?}"
        );
    }

    /// A charge that would carry the total past `u64::MAX` is refused as an
    /// overflow, even by a ledger whose budget is `u64::MAX`; one that
    /// lands on `u64::MAX` past a smaller budget is refused as past it.
    #[test]
    fn payload_ledger_refuses_a_total_past_u64_max() {
        let mut ledger = PayloadLedger::new(u64::MAX);
        ledger.charge("a", 0..u64::MAX).unwrap();
        let err = ledger.charge("b", 0..1).unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::U64ArithmeticOverflow {
                        path: Some(p),
                        operation: OverflowSite::PayloadExtentTotal,
                    },
                } if p == "b"
            ),
            "got: {err:?}"
        );
        let mut ledger = PayloadLedger::new(u64::MAX - 1);
        ledger.charge("a", 0..u64::MAX - 1).unwrap();
        let err = ledger.charge("b", 0..1).unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::BoundsExceeded {
                        value: u64::MAX,
                        ..
                    },
                }
            ),
            "got: {err:?}"
        );
    }
}
