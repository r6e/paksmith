//! Top-level UAsset aggregate.
//!
//! [`Package::read_from`] orchestrates the per-component parsers:
//! 1. [`PackageSummary::read_from`] from byte 0.
//! 2. [`NameTable::read_from`] seeked to `summary.name_offset`.
//! 3. [`ImportTable::read_from`] seeked to `summary.import_offset`.
//! 4. [`ExportTable::read_from`] seeked to `summary.export_offset`.
//! 5. Per-export payload bytes carved out of the buffer.
//!
//! Each export's bytes are decoded by a typed reader (Phase 3d+) when a
//! reader is registered for the export's class and, in a package with
//! unversioned (schema-serialized) properties, opened to unversioned
//! bodies; otherwise by the generic parser.
//!
//! Failure handling differs by path:
//! - **Versioned typed**: a malformed-body error falls through to the
//!   generic tagged-property parse (a typed reader must never leave an
//!   export worse off than the generic parse it replaces). An
//!   allocation failure at any layer instead **propagates** — that is an
//!   out-of-memory condition the caller must see, not a corrupt export
//!   (libraries fail fast). So does a
//!   `DerivedStringBudgetExceeded`, which is package-wide, and a
//!   companion read the archive's read budget refuses.
//! - **Versioned generic**: tagged-property iteration falls back to
//!   [`PropertyBag::Opaque`](crate::asset::property::PropertyBag) on any
//!   parse error other than an allocation failure or
//!   `DerivedStringBudgetExceeded`, so one corrupt versioned
//!   export does not abort the package.
//! - **Unversioned typed**: a fault that ends a versioned typed read
//!   ends this one too; any other failure falls through to the
//!   unversioned generic walk.
//! - **Unversioned generic** (`PKG_UnversionedProperties` + `.usmap`): deserialize
//!   against the schema and **propagate** on error — an unversioned parse
//!   failure usually signals a wrong/mismatched `.usmap`, which should
//!   fail loudly rather than silently produce `Opaque` exports that hide
//!   the bad mapping.

use std::collections::HashMap;
use std::io::Cursor;
use std::sync::{Arc, OnceLock};

use serde::Serialize;
use serde::ser::SerializeStruct;

use crate::asset::bulk_data::{
    BulkData, BulkDataResolver, FByteBulkData, MAX_BULK_DATA_RECORDS_PER_EXPORT,
};
use crate::asset::export_table::{ExportTable, ObjectExport};
use crate::asset::exports::dispatch::{TypedReader, TypedReaderFn, class_dispatch};
use crate::asset::import_table::{ImportTable, ObjectImport};
use crate::asset::mappings::Usmap;
use crate::asset::name_registry::NameRegistry;
use crate::asset::name_table::NameTable;
use crate::asset::property::PropertyBag;
use crate::asset::property::source::PropertySource;
use crate::asset::property::unversioned::UsmapView;
use crate::asset::summary::{PKG_UNVERSIONED_PROPERTIES, PackageSummary};
use crate::asset::{AssetContext, decode_warn, ends_package_read};
use crate::container::{Mount, MountedSet};
use crate::error::{
    AssetOverflowSite, AssetParseFault, AssetWireField, BoundsUnit, CompanionFileKind,
    PaksmithError, try_copy_asset, try_reserve_asset,
};
use crate::seams::AssetSeam;
use crate::untrusted::{clamp, clamp_fs_path, clamp_path};

/// Maximum permitted per-export payload size. A single export can
/// encode an arbitrary `i64` `serial_size` on the wire; overlapping
/// ranges are bounded separately by `check_export_payload_total`.
/// 256 MiB is far above any cooked-game export observed in
/// practice (typical asset payloads are kilobytes; the largest cooked
/// textures are tens of megabytes) and well below the `usize::MAX`
/// allocator-domain ceiling on 32-bit targets.
pub(crate) const MAX_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// Hard cap on the `.uexp` companion file size. `total_header_size`
/// already caps the `.uasset` at 256 MiB; the export-body section in
/// `.uexp` is typically smaller. 1 GiB is generous headroom; bigger
/// would already be suspicious for an UE-cooked asset.
///
/// Enforced at the stitch boundary inside [`Package::read_from`] before
/// any allocation runs, so a malicious pak entry cannot force a
/// multi-GiB combined-buffer reservation by claiming a huge `.uexp`.
pub const MAX_UEXP_SIZE: usize = 1024 * 1024 * 1024;

/// One parsed `.uasset` package: structural header + per-export
/// typed [`Asset`](super::Asset) payloads.
///
/// **Thread safety:** `Package: Send + Sync`. The result of
/// [`Self::read_from`] is an immutable parsed representation; safe
/// to share across threads (clone the `Package` or wrap in `Arc`).
/// Pinned by the `send_sync_assertions` test in `lib.rs`.
///
/// `Serialize` is hand-rolled to emit the Phase 3 deliverable JSON
/// shape — each export carries an `"asset"` field rendering the
/// typed [`Asset`](super::Asset) under its externally-tagged form
/// (`{"Generic": {"kind": "...", ...}}` for Phase 2 closure;
/// `{"DataTable": {...}}` / `{"Texture2D": {...}}` / etc. for the
/// typed variants Phase 3 sub-phases 3d-3h add). See
/// `ObjectExportView::serialize` below for the per-export rendering.
///
/// **Round-trip note:** `Deserialize` is intentionally NOT implemented.
/// The view-based `Serialize` resolves FName indices to display
/// strings (via `ObjectImportView` / `ObjectExportView`) and
/// `PropertyBag::Opaque` (inside `Asset::Generic`) emits a byte count
/// rather than payload bytes — both are one-way mappings. Consumers
/// needing wire-faithful round-trip should serialize the constituent
/// types ([`PackageSummary`], [`NameTable`], [`ImportTable`],
/// [`ExportTable`]) and each [`PropertyBag`] directly, all of which
/// DO implement `Deserialize`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Package {
    /// Virtual path of the asset within its archive (e.g.
    /// `Game/Maps/Demo.uasset`).
    pub asset_path: String,
    /// Parsed package summary.
    pub summary: PackageSummary,
    /// Parsed FName pool.
    ///
    /// `Arc`-wrapped so [`Self::context`] is a refcount bump rather
    /// than a deep clone of the (potentially 1M-entry) name pool
    /// (issue #369). Consumers reading the table via `&pkg.names`
    /// continue to work — `Arc<NameTable>` derefs to `&NameTable`.
    pub names: Arc<NameTable>,
    /// Parsed import table. `Arc`-wrapped for the same reason as
    /// [`Self::names`] (issue #369).
    pub imports: Arc<ImportTable>,
    /// Parsed export table. `Arc`-wrapped for the same reason as
    /// [`Self::names`] (issue #369).
    pub exports: Arc<ExportTable>,
    /// Per-export typed payloads — same order as `self.exports.exports`.
    /// Each entry is an [`super::Asset`] variant. Phase 2 produced
    /// `Asset::Generic(PropertyBag::Tree { .. })` or
    /// `Asset::Generic(PropertyBag::Opaque { .. })` for every export;
    /// Phase 3 sub-phases (3d-3h) add typed variants (DataTable,
    /// Texture2D, SoundWave, StaticMesh, SkeletalMesh) on this same
    /// `#[non_exhaustive]` enum. Serialized per-export via
    /// `ObjectExportView` — see the Phase 3 deliverable JSON shape
    /// (externally-tagged `Asset`).
    pub payloads: Vec<super::Asset>,
    /// Mappings supplied to [`Package::read_from`], retained so
    /// [`Package::context()`] can resurface them to Phase 3+ format
    /// handlers that drive secondary decode passes. Private because
    /// the storage shape (`Arc<Usmap>`) is an implementation detail;
    /// callers access mappings via [`Package::context()`].
    mappings: Option<Arc<Usmap>>,
    /// Engine-version hint supplied to the `read_from*_with` entry
    /// points, retained so [`Package::context()`] resurfaces it to
    /// Phase 3+ handlers that drive secondary decode passes — the same
    /// role `mappings` plays. `None` for every bare-entry-point read
    /// (#656).
    engine_version_hint: Option<crate::asset::UeVersion>,
    /// `FByteBulkData` records + lazy-resolved bytes per export
    /// (Phase 3b). Sparse: keys are export indices that carry bulk
    /// records. **Single map with tuple values** (NOT two parallel
    /// maps) so the records and the cache slot are always in
    /// lockstep — no "records present but cache slot missing" failure
    /// mode. Populated by typed readers (3e `Texture2D` now; 3g/3h
    /// later): `read_payloads` or `read_unversioned_payloads` surfaces
    /// each export's records and `read_from_inner` drives
    /// `Package::insert_bulk_records` (pub(crate)) after construction
    /// (3e-3b).
    ///
    /// **Clone behavior** (Phase 7 GUI hand-off): cloning a `Package`
    /// after `resolve_bulk_for_export` has populated a slot
    /// deep-copies the cached `Vec<BulkData>` payload — total memory
    /// can approach `2× resolved_bytes` for heavily-cloned packages.
    /// Bounded by the per-package budget (already charged on first
    /// resolve; clone does NOT re-charge). Phase 7 may want
    /// `OnceLock<Arc<Vec<BulkData>>>` to share resolved bytes across
    /// clones — not a Phase 3b change because Phase 3 has no
    /// concurrent-clone callers yet.
    pub(crate) bulk_data: HashMap<usize, (Vec<FByteBulkData>, OnceLock<Vec<BulkData>>)>,
    /// The bulk-data resolver. `Arc` (not owned) is load-bearing:
    /// `BulkDataResolver` does not implement `Clone` (the `Fn`-trait
    /// loader fields are not `Clone`), so an owned field would break
    /// `Package::Clone` outright. Equally important — sharing via
    /// `Arc` preserves the [`MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE`]
    /// cap under clone: every clone observes the same
    /// `AtomicU64::bytes_resolved` counter, so a Phase 7 GUI cloning
    /// a `Package` across event-loop ticks cannot multiply the
    /// 16 GiB budget by the clone count.
    pub(crate) resolver: Arc<BulkDataResolver>,
    /// The parsed UE 5.2+ `FObjectDataResource` table; empty for
    /// pre-5.2 / absent / empty tables. Shared into every
    /// [`AssetContext`] this package hands out (`context()`), switching
    /// bulk reads to the indexed form when non-empty (#642).
    pub(crate) data_resources: Arc<Vec<crate::asset::data_resource::FObjectDataResource>>,
}

impl Serialize for Package {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Phase 3 deliverable JSON shape: each export carries an
        // `"asset"` field rendering the typed `Asset` under its
        // externally-tagged form. ObjectExportView carries `&Asset`
        // (not `&PropertyBag` — that was the Phase 2b shape) and
        // delegates to Asset's derived `Serialize` impl.
        //
        // Imports/exports are wrapped in `ObjectImportView` /
        // `ObjectExportView` so FName references are resolved to
        // their UE display strings (e.g. `"class_package":
        // "/Script/CoreUObject"` instead of the raw u32 index pair).
        // The raw wire indices are still recoverable from the
        // top-level `names` array, which preserves wire order and
        // remains the source of truth for index-based lookups.

        // Build per-entry views. The intermediate `Vec` allocation is
        // fine here — `inspect` is a one-shot diagnostic, not a hot
        // path, and the view borrows are zero-copy aside from the
        // resolved string fields which `serde_json` would have to
        // materialize regardless. The export view zip relies on the
        // invariant `exports.exports.len() == payloads.len()`
        // established by `read_payloads`.
        let import_views: Vec<ObjectImportView<'_>> = self
            .imports
            .imports
            .iter()
            .map(|inner| ObjectImportView {
                inner,
                names: &self.names,
            })
            .collect();
        let export_views: Vec<ObjectExportView<'_>> = self
            .exports
            .exports
            .iter()
            .zip(self.payloads.iter())
            .map(|(inner, asset)| ObjectExportView {
                inner,
                names: &self.names,
                asset,
            })
            .collect();

        let mut s = serializer.serialize_struct("Package", 5)?;
        s.serialize_field("asset_path", &self.asset_path)?;
        s.serialize_field("summary", &self.summary)?;
        // Deref the Arc to avoid serde's `rc`-gated `Arc<T>: Serialize`
        // impl — serializing through the inner `&NameTable` is the
        // wire-identical path and doesn't pull in the extra feature.
        s.serialize_field("names", &*self.names)?;
        s.serialize_field("imports", &import_views)?;
        s.serialize_field("exports", &export_views)?;
        s.end()
    }
}

/// Serialization-only borrowed view of an [`ObjectImport`] that
/// resolves FName references to their canonical UE display strings.
///
/// The owning type [`ObjectImport`] keeps its derived `Serialize`
/// impl emitting raw `u32` indices (pinned by
/// `object_import_serializes_with_raw_indices` in `import_table.rs`)
/// — this view layers resolution on top for the
/// [`Package`]-level JSON output. The two shapes are deliberately
/// distinct: type-level Serialize is wire-format-faithful for
/// debugging an isolated record; the package-level Serialize
/// produces the human-readable Deliverable JSON.
struct ObjectImportView<'a> {
    inner: &'a ObjectImport,
    names: &'a NameTable,
}

impl Serialize for ObjectImportView<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let class_package = self.names.resolve(
            self.inner.class_package_name,
            self.inner.class_package_number,
        );
        let class_name = self
            .names
            .resolve(self.inner.class_name, self.inner.class_name_number);
        let object_name = self
            .names
            .resolve(self.inner.object_name, self.inner.object_name_number);

        let mut s = serializer.serialize_struct("ObjectImportView", 5)?;
        s.serialize_field("class_package", &class_package)?;
        s.serialize_field("class_name", &class_name)?;
        s.serialize_field("outer_index", &self.inner.outer_index)?;
        s.serialize_field("object_name", &object_name)?;
        // `import_optional` stays as the parsed `Option<bool>` —
        // `null` for UE4 (gate inactive) and `false`/`true` for UE5
        // ≥ 1003. Kept in the view so consumers don't need to track
        // version gating just to count fields.
        s.serialize_field("import_optional", &self.inner.import_optional)?;
        s.end()
    }
}

/// Serialization-only borrowed view of an [`ObjectExport`] mirroring
/// [`ObjectImportView`]'s contract — FName references resolved
/// against the package's [`NameTable`], all other fields passed
/// through. The disambiguator-suffix folding means `object_name`
/// emits the canonical UE display string with no separate
/// `object_name_number` field.
struct ObjectExportView<'a> {
    inner: &'a ObjectExport,
    names: &'a NameTable,
    asset: &'a super::Asset,
}

impl Serialize for ObjectExportView<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let object_name = self
            .names
            .resolve(self.inner.object_name, self.inner.object_name_number);

        // 25 fields — 24 wire fields from `ObjectExport` (minus
        // `object_name_number`, which folds into `object_name`) plus
        // a single `"asset"` field at the tail rendering the typed
        // `Asset` under its externally-tagged JSON shape (Phase 3
        // delegation to `Asset`'s derived `Serialize` impl — the
        // Phase 2b mutually-exclusive `properties`/`payload_bytes`
        // tail is gone). serde's `serialize_struct` length is
        // advisory for serde_json and the per-export shape is pinned
        // by tests.
        let mut s = serializer.serialize_struct("ObjectExportView", 25)?;
        s.serialize_field("class_index", &self.inner.class_index)?;
        s.serialize_field("super_index", &self.inner.super_index)?;
        s.serialize_field("template_index", &self.inner.template_index)?;
        s.serialize_field("outer_index", &self.inner.outer_index)?;
        s.serialize_field("object_name", &object_name)?;
        s.serialize_field("object_flags", &self.inner.object_flags)?;
        s.serialize_field("serial_size", &self.inner.serial_size)?;
        s.serialize_field("serial_offset", &self.inner.serial_offset)?;
        s.serialize_field("forced_export", &self.inner.forced_export)?;
        s.serialize_field("not_for_client", &self.inner.not_for_client)?;
        s.serialize_field("not_for_server", &self.inner.not_for_server)?;
        s.serialize_field("package_guid", &self.inner.package_guid)?;
        s.serialize_field("is_inherited_instance", &self.inner.is_inherited_instance)?;
        s.serialize_field("package_flags", &self.inner.package_flags)?;
        s.serialize_field(
            "not_always_loaded_for_editor_game",
            &self.inner.not_always_loaded_for_editor_game,
        )?;
        s.serialize_field("is_asset", &self.inner.is_asset)?;
        s.serialize_field("generate_public_hash", &self.inner.generate_public_hash)?;
        s.serialize_field(
            "script_serialization_start_offset",
            &self.inner.script_serialization_start_offset,
        )?;
        s.serialize_field(
            "script_serialization_end_offset",
            &self.inner.script_serialization_end_offset,
        )?;
        s.serialize_field(
            "first_export_dependency",
            &self.inner.first_export_dependency,
        )?;
        s.serialize_field(
            "serialization_before_serialization_count",
            &self.inner.serialization_before_serialization_count,
        )?;
        s.serialize_field(
            "create_before_serialization_count",
            &self.inner.create_before_serialization_count,
        )?;
        s.serialize_field(
            "serialization_before_create_count",
            &self.inner.serialization_before_create_count,
        )?;
        s.serialize_field(
            "create_before_create_count",
            &self.inner.create_before_create_count,
        )?;
        // Phase 3 per-export JSON shape: the typed `Asset` is rendered
        // under an `"asset"` field using Asset's own derived
        // (externally-tagged) `Serialize` impl. Phase 2 closure
        // exports surface as `"asset": {"Generic": <PropertyBag JSON>}`;
        // Phase 3 sub-phases (3d-3h) add sibling tags ("DataTable",
        // "Texture2D", etc.) on the same externally-tagged enum.
        s.serialize_field("asset", self.asset)?;
        s.end()
    }
}

/// Derive a companion file path from an asset path by swapping the extension.
///
/// `"Game/Weapon/Sword.uasset"` + `".uexp"` → `"Game/Weapon/Sword.uexp"`,
/// and a map's `"Game/Maps/Arena.umap"` → `"Game/Maps/Arena.uexp"`.
/// Suffix match is case-insensitive (CLI users may type `.UASSET`)
/// but the stem's casing is preserved — pak entry lookup is
/// exact-match, so lowercasing the whole path would break entries
/// that aren't all-lowercase. If `base` ends in neither `.uasset` nor
/// `.umap` (any casing), appends `new_ext` directly.
pub(super) fn derive_companion_path(base: &str, new_ext: &str) -> String {
    const PACKAGE_EXTS: [&str; 2] = [".uasset", ".umap"];
    // `str::get(split_at..)` returns `None` if `split_at` falls
    // inside a multibyte UTF-8 sequence (a real possibility for
    // attacker-crafted pak entry paths); the byte-index slice
    // `base[split_at..]` would panic on the same input and violate
    // CLAUDE.md's "No panics in core" invariant.
    for ext in PACKAGE_EXTS {
        if let Some(split_at) = base.len().checked_sub(ext.len())
            && let Some(tail) = base.get(split_at..)
            && tail.eq_ignore_ascii_case(ext)
        {
            return format!("{}{}", &base[..split_at], new_ext);
        }
    }
    format!("{base}{new_ext}")
}

/// Validate that `uexp_len` does not exceed [`MAX_UEXP_SIZE`].
/// Extracted from [`Package::read_from_inner`]'s boundary check so
/// the `> cap` predicate can be unit-tested directly at the
/// boundary value (which would otherwise require allocating
/// `MAX_UEXP_SIZE = 1 GiB` bytes — impractical for a unit test).
/// Kills the `> with ==` and `> with >=` mutants the cargo-mutants
/// CI flagged on the inline boundary check.
fn check_uexp_size(uexp_len: usize, asset_path: &str) -> crate::Result<()> {
    if uexp_len > MAX_UEXP_SIZE {
        return Err(PaksmithError::AssetParse {
            asset_path: asset_path.to_string(),
            fault: AssetParseFault::BoundsExceeded {
                field: AssetWireField::UexpSize,
                value: uexp_len as u64,
                limit: MAX_UEXP_SIZE as u64,
                unit: BoundsUnit::Bytes,
            },
        });
    }
    Ok(())
}

/// `read`'s bytes, or `Ok(None)` when it failed with `EntryNotFound`.
/// Every other read error passes through.
fn missing_as_none(read: crate::Result<Vec<u8>>) -> crate::Result<Option<Vec<u8>>> {
    match read {
        Ok(bytes) => Ok(Some(bytes)),
        Err(PaksmithError::EntryNotFound { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

/// A `BulkDataResolver` companion loader: `fetch` of `companion_path`,
/// with a miss reported as the typed `MissingCompanionFile { kind }` so
/// callers see the bulk-data tier (Ubulk / Uptnl) rather than an opaque
/// "entry missing". `fetch`'s errors pass through.
///
/// The loader is `Clone` when `fetch` is, so one package read can hand
/// a second parse the same loaders.
fn companion_loader<F>(
    fetch: F,
    companion_path: String,
    asset_path: String,
    kind: CompanionFileKind,
) -> impl Fn() -> crate::Result<Vec<u8>> + Clone + Send + Sync + 'static
where
    F: Fn(&str) -> crate::Result<Option<Vec<u8>>> + Clone + Send + Sync + 'static,
{
    move || {
        fetch(&companion_path)?.ok_or_else(|| PaksmithError::AssetParse {
            asset_path: asset_path.clone(),
            fault: AssetParseFault::MissingCompanionFile { kind },
        })
    }
}

/// A loader that always fails with `MissingCompanionFile { kind }` for
/// `asset_path`, for tests and test constructors that must not reach a
/// companion.
#[cfg(feature = "__test_utils")]
pub(crate) fn missing_companion_loader(
    kind: CompanionFileKind,
    asset_path: String,
) -> impl Fn() -> crate::Result<Vec<u8>> + Send + Sync + 'static {
    companion_loader(|_: &str| Ok(None), String::new(), asset_path, kind)
}

/// `path`'s bytes from `owner` when it holds them, else from the mount
/// `set` resolves `path` to. `path` is a virtual path.
fn mounted_fetch(set: &MountedSet, owner: &Mount, path: &str) -> crate::Result<Option<Vec<u8>>> {
    if let Some(bytes) = missing_as_none(owner.read_entry(path))? {
        return Ok(Some(bytes));
    }
    let Some(served) = set.read(path)? else {
        return Ok(None);
    };
    tracing::debug!(
        companion = &*clamp_path(path),
        archive = clamp_fs_path(served.mount().source()),
        "companion served by another archive"
    );
    Ok(Some(served.into_bytes()))
}

/// The `.ubulk` and `.uptnl` [`companion_loader`]s of the package at
/// `asset_path`, both over `fetch`.
fn bulk_loaders<F>(
    fetch: F,
    asset_path: &str,
) -> (
    impl Fn() -> crate::Result<Vec<u8>> + Clone + Send + Sync + 'static,
    impl Fn() -> crate::Result<Vec<u8>> + Clone + Send + Sync + 'static,
)
where
    F: Fn(&str) -> crate::Result<Option<Vec<u8>>> + Clone + Send + Sync + 'static,
{
    let loader = |ext, kind| {
        let path = derive_companion_path(asset_path, ext);
        companion_loader(fetch.clone(), path, asset_path.to_owned(), kind)
    };
    (
        loader(".ubulk", CompanionFileKind::Ubulk),
        loader(".uptnl", CompanionFileKind::Uptnl),
    )
}

/// Optional inputs to a package read: the `.usmap` schema registry
/// and the out-of-band engine-version hint (#656).
///
/// Exists so hints accumulate WITHOUT reshaping the read entry points:
/// `mappings` arrived in #651 as a new parameter on the three public
/// entry points plus the private `read_from_inner`, and further
/// engine-version residuals are catalogued on
/// `AssetVersion`'s `is_*_or_later` gates. Each future one that a hint
/// can resolve adds a field here — additive for every caller —
/// instead of another parameter on every signature. (Most of those
/// gates OVER-fire rather than under-fire, so they need a different
/// resolver — see `engine_hint::resolve_engine_gate`'s scope note.)
///
/// Convention for the NEXT profile-borne parse input: add a field
/// here and to [`ParseInputs`], whose [`ParseInputs::read_options`]
/// builds a struct literal, so it fails to compile there until the
/// field's source is decided. Both frontends build their reads through it.
/// Adding it at the call sites instead is what left the #656 wiring
/// untested — the bare entry points cannot force that audit the way a
/// signature change would.
///
/// `#[non_exhaustive]`: construct with [`ReadOptions::new`] and the
/// builder setters (a struct literal is blocked outside this crate).
/// The fields are `pub` and readable — and settable directly on an
/// owned value — so the builders are a convenience, not a gate. The
/// bare `read_from*` entry points remain and pass mappings only, so
/// all pre-#656 call sites are untouched.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct ReadOptions<'a> {
    /// `.usmap` schema registry for unversioned-property packages
    /// (#651). Borrowed: batch callers share ONE parsed registry
    /// across rayon workers.
    pub mappings: Option<&'a Arc<Usmap>>,
    /// Engine version declared by the caller's game profile (#656).
    /// Refines gates the package's own object versions cannot
    /// disambiguate; `None` keeps every established proxy, so an
    /// unhinted read is byte-identical to pre-#656.
    pub engine_version_hint: Option<crate::asset::UeVersion>,
}

impl<'a> ReadOptions<'a> {
    /// No mappings, no hint — identical to the bare `read_from*` path.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Supply the `.usmap` schema registry.
    #[must_use]
    pub fn with_mappings(mut self, mappings: Option<&'a Arc<Usmap>>) -> Self {
        self.mappings = mappings;
        self
    }

    /// Supply the profile's engine version.
    #[must_use]
    pub fn with_engine_version_hint(mut self, hint: Option<crate::asset::UeVersion>) -> Self {
        self.engine_version_hint = hint;
        self
    }
}

impl Package {
    /// Parse a `.uasset` from `uasset`, optionally stitched with a
    /// companion `.uexp` slice.
    ///
    /// For monolithic assets (all export payloads inside `uasset`), pass
    /// `uexp = None`. For split assets (UE writes `.uasset` truncated at
    /// `total_header_size` with payloads in a separate `.uexp`), pass
    /// `Some(&uexp_bytes)`; a `.uexp` is capped by [`MAX_UEXP_SIZE`].
    /// Either way the bytes are copied into one contiguous buffer,
    /// which the package keeps for bulk-data resolution, and the
    /// combined byte stream is parsed so the wire-encoded
    /// `serial_offset` values resolve naturally.
    ///
    /// The companion need-detection runs after the export table parse:
    /// if any export's payload extends past `uasset.len()` and `uexp`
    /// is `None`, returns
    /// [`AssetParseFault::MissingCompanionFile`]; if `uexp` is provided
    /// but no payload needs it, logs `tracing::warn!` and proceeds.
    ///
    /// # Errors
    /// Propagates any [`AssetParseFault`] from the component readers:
    /// - [`AssetParseFault::InvalidMagic`],
    ///   [`AssetParseFault::UnsupportedLegacyFileVersion`],
    ///   etc. from [`PackageSummary::read_from`]
    /// - [`AssetParseFault::NegativeValue`], [`AssetParseFault::BoundsExceeded`],
    ///   [`AssetParseFault::AllocationFailed`] from the table readers
    /// - [`AssetParseFault::InvalidOffset`] if any export's
    ///   `serial_offset + serial_size` extends past the stitched buffer
    /// - [`AssetParseFault::U64ArithmeticOverflow`] if `serial_offset + serial_size`
    ///   overflows, or if `uasset.len() + uexp.len()` overflows `usize`
    /// - [`AssetParseFault::U64ExceedsPlatformUsize`] on 32-bit targets if any
    ///   `serial_size` exceeds `usize::MAX`
    /// - [`AssetParseFault::BoundsExceeded`] with
    ///   `field = AssetWireField::UexpSize` if `uexp.len() > MAX_UEXP_SIZE`
    /// - [`AssetParseFault::AllocationFailed`] with
    ///   `context = AssetAllocationContext::SplitAssetCombined` if the
    ///   combined buffer cannot be reserved
    /// - [`AssetParseFault::MissingCompanionFile`] when a payload
    ///   extends past `uasset.len()` and no `.uexp` was provided
    /// - [`AssetParseFault::SplitAssetSizeMismatch`] when a `.uexp` is
    ///   needed but `uasset.len() != total_header_size`
    /// - [`AssetParseFault::BoundsExceeded`] with
    ///   `field = AssetWireField::ExportSerialSizeTotal` when the exports'
    ///   sizes sum past the bytes they address (the `.uasset`, plus the
    ///   `.uexp` when they reach into it), which implies overlapping ranges
    /// - [`AssetParseFault::DerivedStringBudgetExceeded`] when the names
    ///   and paths copied while decoding the exports pass the package's
    ///   budget
    /// - [`AssetParseFault::AllocationFailed`] for an allocation failure
    ///   while decoding an export
    ///
    /// See [`Self::read_from_with`] to also supply a profile's
    /// engine-version hint (#656).
    pub fn read_from(
        uasset: &[u8],
        uexp: Option<&[u8]>,
        mappings: Option<&Arc<Usmap>>,
        asset_path: &str,
    ) -> crate::Result<Self> {
        Self::read_from_with(
            uasset,
            uexp,
            &ReadOptions::new().with_mappings(mappings),
            asset_path,
        )
    }

    /// [`Self::read_from`] with the full [`ReadOptions`] set (#656).
    ///
    /// # Errors
    /// Same as [`Self::read_from`].
    pub fn read_from_with(
        uasset: &[u8],
        uexp: Option<&[u8]>,
        opts: &ReadOptions<'_>,
        asset_path: &str,
    ) -> crate::Result<Self> {
        // Non-pak callers (unit tests, raw-byte ingest) have no
        // companion source for streaming / optional-streaming tiers.
        // If any 3e/3g/3h typed reader pushes a streaming-tier
        // record into `Package::bulk_data` and a downstream consumer
        // calls `resolve_bulk_for_export`, the stub loaders fire
        // `MissingCompanionFile`. The container entry points pass
        // loaders over their own archives.
        let (ubulk_loader, uptnl_loader) = bulk_loaders(|_: &str| Ok(None), asset_path);
        Self::read_from_inner(uasset, uexp, opts, asset_path, ubulk_loader, uptnl_loader)
    }

    /// Internal entry point shared by [`Self::read_from`] (stub
    /// loaders) and the container entry points, each passing loaders
    /// over its own archives. The loaders are baked into the
    /// [`BulkDataResolver`] this constructs.
    #[allow(
        clippy::too_many_lines,
        reason = "Phase 2e stitching + 4-state companion detection + the existing summary/name/import/export/payload pipeline naturally cross the 100-line cap; splitting would obscure the linear top-to-bottom byte-stream flow that's the function's whole point"
    )]
    #[tracing::instrument(
        level = "debug",
        name = "package_read",
        skip_all,
        fields(
            asset_path = &*clamp_path(asset_path),
            has_uexp = uexp.is_some()
        )
    )]
    fn read_from_inner<U, T>(
        uasset: &[u8],
        uexp: Option<&[u8]>,
        opts: &ReadOptions<'_>,
        asset_path: &str,
        ubulk_loader: U,
        uptnl_loader: T,
    ) -> crate::Result<Self>
    where
        U: Fn() -> crate::Result<Vec<u8>> + Send + Sync + 'static,
        T: Fn() -> crate::Result<Vec<u8>> + Send + Sync + 'static,
    {
        // Cap the .uexp size before allocating a combined buffer
        // sized to `uasset.len() + uexp.len()`. Without this guard
        // a malicious pak entry could force a multi-GiB allocation
        // by claiming a huge .uexp payload. Extracted to
        // `check_uexp_size` so boundary tests can hit the cap
        // without allocating MAX_UEXP_SIZE (1 GiB) bytes.
        if let Some(uexp_data) = uexp {
            check_uexp_size(uexp_data.len(), asset_path)?;
        }

        // Phase 3b: ALWAYS materialize the stitched buffer into an
        // owned `Arc<Vec<u8>>` (the resolver's `stitched` field says
        // why not `Arc<[u8]>`). The resolver field holds the same
        // `Arc` for inline / uexp-resident tier resolution, and the
        // parser uses the same backing allocation through `&[u8]`
        // deref — one allocation, two roles. For monolithic
        // assets this costs one `uasset.to_vec()`-equivalent copy
        // (no more zero-copy on the parse path); typical UE
        // monolithic assets are KB-scale, so the per-asset overhead
        // is negligible.
        let total = uasset
            .len()
            .checked_add(uexp.map_or(0, <[u8]>::len))
            .ok_or_else(|| PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: AssetParseFault::U64ArithmeticOverflow {
                    operation: AssetOverflowSite::SplitAssetConcatExtent,
                },
            })?;
        let mut buf: Vec<u8> = Vec::new();
        try_reserve_asset(&mut buf, total, asset_path, AssetSeam::SplitAssetCombined)?;
        buf.extend_from_slice(uasset);
        if let Some(uexp_data) = uexp {
            buf.extend_from_slice(uexp_data);
        }
        let stitched = Arc::new(buf);
        let bytes: &[u8] = &stitched;
        let mut cursor = Cursor::new(bytes);
        let summary = PackageSummary::read_from(&mut cursor, asset_path)?;

        // UE 5.2+ object data-resource table (#642). When populated, it
        // governs bulk resolution package-wide: every `FByteBulkData`
        // field in export data serializes as a single `i32` index into
        // this table instead of the classic inline header (see
        // `FByteBulkData::read_from_ctx`). Parse it up front and thread
        // it through `AssetContext` so the typed readers switch modes.
        // Empty/absent/unknown-version tables yield an empty vec —
        // classic parsing, matching CUE4Parse. Reads `bytes` directly so
        // `cursor`'s position (re-seeked per table below) is untouched.
        // `Arc::new` moves the fallibly reserved table, as with `stitched`.
        let data_resources = Arc::new(match summary.data_resource_offset {
            Some(offset) => {
                crate::asset::data_resource::parse_data_resource_table(bytes, offset, asset_path)?
            }
            None => Vec::new(),
        });

        // `Arc`-wrap the tables immediately at parse time (#369).
        // The same Arc is then shared between `Package` and the
        // `AssetContext` below (and any future `context()` callers)
        // — refcount bumps replace the previous per-clone deep
        // copies of the (potentially 1M-entry) tables.
        let names = Arc::new(NameTable::read_from(
            &mut cursor,
            i64::from(summary.name_offset),
            summary.name_count,
            asset_path,
        )?);
        let imports = Arc::new(ImportTable::read_from(
            &mut cursor,
            i64::from(summary.import_offset),
            summary.import_count,
            summary.version,
            asset_path,
        )?);
        let exports = Arc::new(ExportTable::read_from(
            &mut cursor,
            i64::from(summary.export_offset),
            summary.export_count,
            summary.version,
            summary.package_flags,
            asset_path,
        )?);

        // Four-state companion detection.
        //
        // `needs_uexp` is determined by whether any export's payload
        // region extends past the `.uasset` slice's length — that's the
        // structural discriminator between monolithic and split. A
        // naive `serial_offset >= total_header_size` check would
        // misfire on every asset (in both layouts, payloads sit at
        // offsets ≥ total_header_size; the difference is whether those
        // bytes physically live in the `.uasset` file or in `.uexp`).
        // Asking the file-length question directly avoids that trap.
        //
        // `serial_offset` and `serial_size` are validated `>= 0` by
        // `ObjectExport::read_from` (export_table.rs); the i64 -> u64
        // casts here are sign-safe (mirrors the pattern in
        // `read_payloads` below).
        let uasset_len_u64 = uasset.len() as u64;
        let needs_uexp = exports.exports.iter().any(|e| {
            #[allow(
                clippy::cast_sign_loss,
                reason = "serial_offset/serial_size validated >= 0 by ObjectExport::read_from"
            )]
            let end = (e.serial_offset as u64).saturating_add(e.serial_size as u64);
            end > uasset_len_u64
        });

        if needs_uexp && uexp.is_none() {
            return Err(PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: AssetParseFault::MissingCompanionFile {
                    kind: crate::error::CompanionFileKind::Uexp,
                },
            });
        }

        if !needs_uexp && uexp.is_some() {
            tracing::warn!(
                asset = &*clamp_path(asset_path),
                total_header_size = summary.total_header_size,
                "'.uexp' companion bytes provided but no export payload extends \
                 past .uasset.len(); ignoring companion"
            );
        }

        // Verify the load-bearing invariant: when split, the `.uasset`
        // file contains exactly the header bytes (everything before the
        // export payload region). UE writes split assets with this
        // layout by convention, but a pathological writer could break
        // it (e.g. by appending AssetRegistryData past
        // `total_header_size` in `.uasset`). If
        // `uasset.len() != total_header_size`, then `serial_offset` —
        // which points into the logical full-asset byte stream — does
        // NOT index naturally into `[uasset || uexp]`. Fire a clear
        // error instead of silently misparsing.
        if needs_uexp {
            #[allow(
                clippy::cast_possible_wrap,
                reason = "usize fits in i64 on all paksmith targets (64-bit usize ≤ i64::MAX = 2^63 - 1; 32-bit usize ≤ u32::MAX); the wrap arm is structurally unreachable"
            )]
            let uasset_signed = uasset.len() as i64;
            if uasset_signed != i64::from(summary.total_header_size) {
                return Err(PaksmithError::AssetParse {
                    asset_path: asset_path.to_string(),
                    fault: AssetParseFault::SplitAssetSizeMismatch {
                        uasset_len: uasset.len(),
                        total_header_size: summary.total_header_size,
                    },
                });
            }
        }

        let export_region = if needs_uexp {
            bytes
        } else {
            &bytes[..uasset.len()]
        };
        check_export_payload_total(export_region, &exports, asset_path)?;

        // Phase 3b: construct the bulk-data resolver from the stitched
        // buffer + the caller-provided companion loaders. Built before the
        // `AssetContext` so the context can carry it — typed readers resolve
        // a non-inlined (streamed) `FByteBulkData` payload through
        // `ctx.bulk_resolver` (e.g. a static mesh's out-of-line LOD geometry).
        #[allow(
            clippy::cast_sign_loss,
            reason = "total_header_size validated >= 0 by PackageSummary::read_from"
        )]
        let total_header_size = summary.total_header_size as u64;
        let resolver = Arc::new(BulkDataResolver::new(
            Arc::clone(&stitched),
            total_header_size,
            summary.bulk_data_start_offset,
            ubulk_loader,
            uptnl_loader,
        ));

        // Build the AssetContext now so read_payloads can drive the
        // tagged-property iterator per export. Tables share the
        // Arcs owned by `Package` (#369) — refcount bumps replace
        // the previous deep-clone-twice pattern. The optional
        // `Usmap` arrives as `Option<&Arc<Usmap>>` (issue #651: batch
        // extract shares ONE parsed usmap across all rayon workers —
        // a by-ref `&Usmap` here forced a full deep clone per package
        // read), so sharing is a refcount bump.
        let ctx = AssetContext {
            names: Arc::clone(&names),
            imports: Arc::clone(&imports),
            exports: Arc::clone(&exports),
            version: summary.version,
            custom_versions: Arc::new(summary.custom_versions.clone()),
            mappings: opts.mappings.map(Arc::clone),
            bulk_resolver: Some(Arc::clone(&resolver)),
            soft_object_paths_indexed: summary.soft_object_paths_indexed(),
            data_resources: Arc::clone(&data_resources),
            engine_version_hint: opts.engine_version_hint,
            derived_strings: Arc::default(),
            bulk_reads: Arc::default(),
            decode_warnings: Arc::default(),
            payload_base: None,
            class_default_object: false,
        };

        // Phase 2f: dispatch the unversioned (schema-driven) property
        // path when `PKG_UnversionedProperties` is set.
        //
        // Without mappings: fire `UnversionedWithoutMappings`. With
        // mappings: read the exports through `read_unversioned_payloads`,
        // not `read_payloads`; the tagged-property decoder would fall back
        // to `PropertyBag::Opaque` for every unversioned export.
        //
        // The flag lives on `summary.package_flags`, so the gate is
        // summary-scoped: a single flagged package cannot mix
        // versioned and unversioned exports.
        let (payloads, bulk_records) = if summary.package_flags & PKG_UNVERSIONED_PROPERTIES != 0 {
            let usmap = ctx
                .mappings
                .as_deref()
                .ok_or_else(|| PaksmithError::AssetParse {
                    asset_path: asset_path.to_string(),
                    fault: AssetParseFault::UnversionedWithoutMappings,
                })?;
            let mut view = UsmapView::new(usmap);
            read_unversioned_payloads(
                bytes,
                &exports,
                &ctx,
                &mut view,
                class_dispatch(),
                asset_path,
            )?
        } else {
            read_payloads(bytes, &exports, &ctx, asset_path)?
        };

        let mut package = Self {
            asset_path: asset_path.to_string(),
            summary,
            names,
            imports,
            exports,
            payloads,
            mappings: ctx.mappings.clone(),
            engine_version_hint: ctx.engine_version_hint,
            bulk_data: HashMap::new(),
            resolver,
            data_resources,
        };

        // 3e-3b: store the per-export bulk records surfaced by the typed
        // readers so `resolve_bulk_for_export(idx)` can lazily resolve the
        // mip / payload bytes. The key is the export index (= `payloads`
        // index), set in lockstep in `read_payloads` and
        // `read_unversioned_payloads`.
        for (export_idx, records) in bulk_records {
            if let Err(err) = package.insert_bulk_records(export_idx, records) {
                // Unreachable from the current typed readers: Texture2D caps
                // mips at `MAX_MIP_COUNT = 32`; the virtual-texture chunk reader
                // bounds its chunk records by the REMAINING per-export budget
                // (`MAX_BULK_DATA_RECORDS_PER_EXPORT - mip records`, failing loud
                // first); and the USoundWave streaming reader caps its chunk
                // count at `MAX_BULK_DATA_RECORDS_PER_EXPORT` itself (its bulk
                // vec starts empty, so the full budget applies) — so no current
                // reader's record count reaches this insert's
                // `> MAX_BULK_DATA_RECORDS_PER_EXPORT` rejection.
                // This is a defensive backstop for a future reader; degrade
                // like the typed-reader fallback (drop this export's
                // records, keeping its already-parsed `Asset`) rather than
                // aborting the whole package.
                decode_warn!(
                    ctx,
                    asset_path,
                    export.index = export_idx,
                    error = err.to_string(),
                    "bulk-record cap exceeded; dropping this export's bulk records"
                );
            }
        }

        Ok(package)
    }

    /// Open a `.pak` archive at `pak_path`, find the entry at
    /// `virtual_path`, decompress its bytes, and parse as a UAsset.
    ///
    /// Companion files are looked up automatically: a sibling `.uexp`
    /// entry (if present) is stitched in for split assets. Sibling
    /// `.ubulk` / `.uptnl` entries are wired into the bulk-data
    /// resolver via lazy loaders, each run at most once, by the first
    /// resolve that needs it: a mesh reader's streamed LOD during this
    /// read, or [`Self::resolve_bulk_for_export`].
    ///
    /// `mappings` is a parsed `.usmap` schema registry — supply
    /// `Some(&usmap)` to decode assets whose `PKG_UnversionedProperties`
    /// flag is set, and `None` for versioned (tagged-property) assets.
    /// A flagged asset paired with `None` fires
    /// [`AssetParseFault::UnversionedWithoutMappings`].
    ///
    /// # Errors
    /// Any [`PaksmithError`] from the pak layer (open, find entry,
    /// decompress) or the asset layer (parse). A missing `.uexp`
    /// companion is silently treated as a monolithic asset; any other
    /// error from the companion lookup propagates. Missing
    /// `.ubulk` / `.uptnl` at pak-open time is fine — the lazy
    /// loaders only fire when bulk-data resolution actually needs
    /// them. A failed reservation while loading or inflating one of them
    /// during the read ends it with the pak layer's fault.
    ///
    /// See [`Self::read_from_pak_with`] to also supply a profile's
    /// engine-version hint (#656).
    pub fn read_from_pak<P: AsRef<std::path::Path>>(
        pak_path: P,
        virtual_path: &str,
        mappings: Option<&Arc<Usmap>>,
    ) -> crate::Result<Self> {
        Self::read_from_pak_with(
            pak_path,
            virtual_path,
            &ReadOptions::new().with_mappings(mappings),
        )
    }

    /// [`Self::read_from_pak`] with the full [`ReadOptions`] set (#656).
    ///
    /// # Errors
    /// Same as [`Self::read_from_pak`].
    pub fn read_from_pak_with<P: AsRef<std::path::Path>>(
        pak_path: P,
        virtual_path: &str,
        opts: &ReadOptions<'_>,
    ) -> crate::Result<Self> {
        // Phase 3b: wrap `PakReader` in `Arc` so the companion-loader
        // closures can capture cloned refcounted handles. `PakReader`
        // is `Send + Sync` (Phase 1 design).
        let reader = Arc::new(crate::container::pak::PakReader::open(pak_path)?);
        Self::read_from_reader_with(&reader, virtual_path, opts)
    }

    /// Parse the UAsset at `virtual_path` from an already-open
    /// container reader.
    ///
    /// Generic over [`crate::container::ContainerReader`] (issue #654),
    /// so ONE entry point serves `Arc<PakReader>`, the type-erased
    /// `Arc<dyn ContainerReader>` the [`crate::container::open`]
    /// factory returns (`?Sized` makes the unsized `dyn` type a legal
    /// `R`), and any Phase 8 container. Everything this fn needs — the
    /// `.uasset`/`.uexp` reads and the lazy `.ubulk`/`.uptnl` companion
    /// loaders — is expressed through the trait's `read_entry`; nothing
    /// here is pak-specific.
    ///
    /// Identical to [`Self::read_from_pak`] but reuses the caller's
    /// `Arc` instead of opening (and re-parsing the index of) the
    /// container on every call. Batch callers (the GUI) open once and
    /// share the `Arc` across worker threads (`ContainerReader` is
    /// `Send + Sync` by supertrait).
    ///
    /// # Errors
    /// Any [`PaksmithError`] from the container layer (find entry,
    /// decompress) or the asset layer (parse). Companion semantics as in
    /// [`Self::read_from_pak`]: a missing `.uexp` is silently treated as
    /// a monolithic asset; missing `.ubulk` / `.uptnl` surface only if
    /// bulk-data resolution actually needs them. A read that a
    /// [`PakReader::with_read_budget`](crate::container::pak::PakReader::with_read_budget)
    /// reader's budget refuses, a companion's during the parse included,
    /// ends the package read with that fault, as does a
    /// [`LooseOptions::with_read_budget`](crate::container::LooseOptions::with_read_budget)
    /// container's refusal, a [`PaksmithError::LooseEntry`] with
    /// [`LooseEntryFault::ReadBudget`](crate::error::LooseEntryFault::ReadBudget).
    ///
    /// See [`Self::read_from_reader_with`] to also supply a profile's
    /// engine-version hint (#656).
    pub fn read_from_reader<R: crate::container::ContainerReader + ?Sized + 'static>(
        reader: &Arc<R>,
        virtual_path: &str,
        mappings: Option<&Arc<Usmap>>,
    ) -> crate::Result<Self> {
        Self::read_from_reader_with(
            reader,
            virtual_path,
            &ReadOptions::new().with_mappings(mappings),
        )
    }

    /// [`Self::read_from_reader`] with the full [`ReadOptions`] set —
    /// the entry point that carries a profile's engine-version hint
    /// into the parse (#656).
    ///
    /// # Errors
    /// Same as [`Self::read_from_reader`].
    pub fn read_from_reader_with<R: crate::container::ContainerReader + ?Sized + 'static>(
        reader: &Arc<R>,
        virtual_path: &str,
        opts: &ReadOptions<'_>,
    ) -> crate::Result<Self> {
        let uasset_bytes = reader.read_entry(virtual_path)?;

        // A missing `.uexp` means a monolithic asset; any other error
        // from the container layer propagates.
        let uexp_path = derive_companion_path(virtual_path, ".uexp");
        let uexp_bytes = missing_as_none(reader.read_entry(&uexp_path))?;

        // The loaders capture an `Arc<R>` clone (NOT `&reader`) to satisfy
        // the `'static + Send + Sync` bounds the resolver imposes.
        let reader = Arc::clone(reader);
        let fetch = move |path: &str| missing_as_none(reader.read_entry(path));
        let (ubulk_loader, uptnl_loader) = bulk_loaders(fetch, virtual_path);

        Self::read_from_inner(
            &uasset_bytes,
            uexp_bytes.as_deref(),
            opts,
            virtual_path,
            ubulk_loader,
            uptnl_loader,
        )
    }

    /// Parse the package at `virtual_path`, which `owner` serves, taking
    /// each `.uexp`, `.ubulk` and `.uptnl` from `owner` when it holds one
    /// and otherwise from `set` through [`MountedSet::read`].
    ///
    /// `virtual_path` is the set's path, the one [`MountedSet::resolve`]
    /// takes, not [`Resolved::meta`](crate::container::Resolved::meta)'s
    /// member path; fault `asset_path`s name it. The `.uasset` comes from
    /// `owner` alone. The set is asked for a `.uexp` only after `owner`
    /// reports `EntryNotFound` for it and the parse needs one, so a
    /// package whose exports fit its `.uasset` never reads another
    /// archive's. A bulk companion is asked of the set only after `owner`
    /// reports `EntryNotFound` for it. Any other owner error is final: a
    /// `.uexp` error ends the read, and a `.ubulk` or `.uptnl` error is
    /// reported by the bulk resolve that needs it, as in
    /// [`Self::read_from_reader_with`]. Paths compare exactly and
    /// case-sensitively.
    ///
    /// # Errors
    /// - [`PaksmithError::EntryNotFound`] naming `virtual_path` when it is
    ///   not under `owner`'s virtual root.
    /// - `owner`'s `.uasset` read error, or its `.uexp` read error other
    ///   than `EntryNotFound`.
    /// - [`AssetParseFault::MissingCompanionFile`] of kind `Uexp` when no
    ///   mount lists a `.uexp` the parse needs.
    /// - [`MountedSet::read`]'s errors.
    /// - Otherwise as [`Self::read_from_reader_with`].
    pub fn read_from_mounted_with(
        set: &Arc<MountedSet>,
        owner: &Mount,
        virtual_path: &str,
        opts: &ReadOptions<'_>,
    ) -> crate::Result<Self> {
        let uasset = owner.read_entry(virtual_path)?;
        let uexp_path = derive_companion_path(virtual_path, ".uexp");
        let uexp = missing_as_none(owner.read_entry(&uexp_path))?;
        let fetch = {
            let (set, owner) = (Arc::clone(set), owner.clone());
            move |path: &str| mounted_fetch(&set, &owner, path)
        };
        let (ubulk, uptnl) = bulk_loaders(fetch, virtual_path);
        let parse = |uexp: Option<&[u8]>| {
            let (ubulk, uptnl) = (ubulk.clone(), uptnl.clone());
            Self::read_from_inner(&uasset, uexp, opts, virtual_path, ubulk, uptnl)
        };
        let missing = match parse(uexp.as_deref()) {
            Err(
                e @ PaksmithError::AssetParse {
                    fault:
                        AssetParseFault::MissingCompanionFile {
                            kind: CompanionFileKind::Uexp,
                        },
                    ..
                },
            ) => e,
            read => return read,
        };
        let Some(served) = set.read(&uexp_path)? else {
            return Err(missing);
        };
        tracing::warn!(
            asset = &*clamp_path(virtual_path),
            archive = clamp_fs_path(served.mount().source()),
            "taking the '.uexp' companion from another archive"
        );
        parse(Some(served.bytes()))
    }

    /// Phase 3b: typed-reader hook used by 3e/3g/3h to register the
    /// `FByteBulkData` records collected during an export's parse.
    /// The companion `OnceLock<Vec<BulkData>>` cache slot is inserted
    /// alongside in the same call so subsequent
    /// [`Self::resolve_bulk_for_export`] lookups can never miss the
    /// cache half of the pair.
    ///
    /// Driven from production by `read_from_inner` (3e-3b), which feeds the
    /// per-export records `read_payloads` or `read_unversioned_payloads`
    /// collected from the typed readers.
    ///
    /// **Defensive cap enforcement:** `records.len()` is checked
    /// against [`MAX_BULK_DATA_RECORDS_PER_EXPORT`] here so the cap
    /// fires even for export classes outside 3e/3g/3h's planned
    /// coverage (e.g. a future class added without security review,
    /// or a generic-class path that constructs records).
    ///
    /// **Empty insert** removes any prior records under
    /// `export_idx`. The contract is "no records present == no
    /// entry"; preserving stale records on an empty re-insert would
    /// break the equivalence and silently re-surface payload bytes
    /// from a prior parse.
    ///
    /// # Errors
    /// [`AssetParseFault::BulkDataRecordsExceeded`] when
    /// `records.len()` exceeds [`MAX_BULK_DATA_RECORDS_PER_EXPORT`].
    pub(crate) fn insert_bulk_records(
        &mut self,
        export_idx: usize,
        records: Vec<FByteBulkData>,
    ) -> crate::Result<()> {
        if records.is_empty() {
            // Drop any prior records under this index to maintain
            // the "no records present == no entry" invariant.
            let _removed = self.bulk_data.remove(&export_idx);
            return Ok(());
        }
        if records.len() > MAX_BULK_DATA_RECORDS_PER_EXPORT {
            return Err(PaksmithError::AssetParse {
                asset_path: self.asset_path.clone(),
                fault: AssetParseFault::BulkDataRecordsExceeded {
                    count: records.len(),
                    cap: MAX_BULK_DATA_RECORDS_PER_EXPORT,
                },
            });
        }
        let _replaced = self
            .bulk_data
            .insert(export_idx, (records, OnceLock::new()));
        Ok(())
    }

    /// `__test_utils`-gated public accessor for the crate-private
    /// `Package::insert_bulk_records` method (delegates verbatim).
    /// Lives at the public surface (gated by the feature flag) so
    /// out-of-crate integration tests in `paksmith-core-tests` can
    /// drive the bulk-data storage shape directly without waiting
    /// for the 3e/3g/3h typed readers to populate records via the
    /// production `pub(crate)` path.
    ///
    /// **Semantics:** empty input removes any prior entry under
    /// `export_idx`; the per-export records cap (256) is enforced;
    /// non-empty input replaces both records and cache slot atomically.
    ///
    /// # Errors
    /// [`AssetParseFault::BulkDataRecordsExceeded`] when
    /// `records.len()` exceeds the per-export cap (256).
    #[cfg(feature = "__test_utils")]
    pub fn insert_bulk_records_for_test(
        &mut self,
        export_idx: usize,
        records: Vec<FByteBulkData>,
    ) -> crate::Result<()> {
        self.insert_bulk_records(export_idx, records)
    }

    /// Whether `export_idx` has any serialized bulk-data records.
    ///
    /// Cheap O(1) map lookup that performs **no resolution and no I/O** —
    /// it only reports whether records were registered, not whether they
    /// resolve. Used by `classify_texture` to reject textures whose mip
    /// dimensions are populated but whose mip bytes were never serialized
    /// (`bSerializeMipData = false`); such textures would otherwise
    /// classify as decodable yet have no bytes to decode.
    ///
    /// Relies on the `insert_bulk_records` invariant that an empty record
    /// list removes the entry ("no records present == no entry"), so a
    /// present key always carries at least one record.
    pub(crate) fn has_bulk_records(&self, export_idx: usize) -> bool {
        self.bulk_data.contains_key(&export_idx)
    }

    /// Phase 3b: resolve all bulk-data records for `export_idx`. On
    /// first call, walks the export's records through the resolver
    /// and caches the result in a `OnceLock`. Subsequent calls return
    /// the cached slice in O(1).
    ///
    /// Returns an empty slice for exports with no bulk records (the
    /// common case — only 3e/3g/3h typed readers populate records via
    /// `Package::insert_bulk_records` — `pub(crate)`, intentionally
    /// not part of the public rustdoc surface).
    ///
    /// # Errors
    /// Any [`PaksmithError`] from the resolver (offset overflow, cap
    /// exceeded, companion missing, decompression failure, etc.), and
    /// [`AssetParseFault::BulkDataExportReadsExceedSource`] when the
    /// export's records charge more bytes against one source than it
    /// holds, so their regions repeat or overlap. A failing call caches
    /// nothing for the export and gives back the per-package budget its
    /// earlier records charged, so the next call resolves its records
    /// again. A `.ubulk` or `.uptnl` companion
    /// that failed to load is not loaded again for the life of this
    /// `Package` and its clones: a later call that reaches that
    /// companion reports the same failure (same variant and message)
    /// instead of retrying. Re-read the package to retry a transient
    /// failure.
    pub fn resolve_bulk_for_export(&self, export_idx: usize) -> crate::Result<&[BulkData]> {
        let Some((records, cache)) = self.bulk_data.get(&export_idx) else {
            return Ok(&[]);
        };
        if let Some(cached) = cache.get() {
            return Ok(cached.as_slice());
        }
        // Resolve all records up-front (fallible). On any per-record
        // error, the cache slot stays empty so the next call resolves
        // again.
        let resolved = self.resolver.resolve_all(records, &self.asset_path)?;
        // Race-safely place the freshly-resolved value into the
        // OnceLock. `get_or_init`'s closure is infallible
        // (`get_or_try_init` is gated on the unstable `once_cell_try`
        // feature). If another thread populated `cache`
        // between the `cache.get()` check above and this point, our
        // `resolved` is dropped here and the racing thread's value
        // is returned. **Payload bytes are equivalent** (both threads
        // ran the same `BulkDataResolver::resolve_all` over the
        // same `records`), but **the per-package budget counter
        // double-charges**: each thread's record resolves already
        // incremented `bytes_resolved` for every record before the
        // racing dropped our `resolved`. Fails closed (less apparent
        // headroom than reality), not open.
        Ok(cache.get_or_init(|| resolved).as_slice())
    }

    /// Build an [`AssetContext`] from this package. Used by Phase 2b+
    /// property parsers; Phase 2a only constructs it for the API
    /// shape sanity check in tests.
    ///
    /// Two independent calls produce semantically-equal contexts.
    /// `names` / `imports` / `exports` / `mappings` are all
    /// refcount-shared via `Arc` (#369) and pointer-equal via
    /// [`Arc::ptr_eq`] across calls; use that as a cache key on the
    /// individual fields, not the full context struct. Each call starts
    /// a fresh budget for copied names, a fresh decode-time warning count
    /// and a fresh bulk-read ledger.
    #[must_use]
    pub fn context(&self) -> AssetContext {
        AssetContext {
            names: Arc::clone(&self.names),
            imports: Arc::clone(&self.imports),
            exports: Arc::clone(&self.exports),
            version: self.summary.version,
            custom_versions: Arc::new(self.summary.custom_versions.clone()),
            mappings: self.mappings.clone(),
            bulk_resolver: Some(Arc::clone(&self.resolver)),
            soft_object_paths_indexed: self.summary.soft_object_paths_indexed(),
            data_resources: Arc::clone(&self.data_resources),
            engine_version_hint: self.engine_version_hint,
            derived_strings: Arc::default(),
            bulk_reads: Arc::default(),
            decode_warnings: Arc::default(),
            payload_base: None,
            class_default_object: false,
        }
    }
}

/// Validate and carve out an `&[u8]` view of `export`'s payload from
/// the stitched asset buffer.
///
/// `bytes` is the region the exports address: the stitched buffer, or
/// the `.uasset` prefix when the `.uexp` is ignored. Range faults report
/// `bytes.len()` as the asset size. Checks `serial_size`, computes
/// `offset + size`, validates against `bytes.len()`, and returns the
/// borrowed slice. [`check_export_payload_total`] runs it on every
/// export before either decode path; `read_payloads` and the
/// unversioned branch reuse it to take each slice.
///
/// # Errors
/// - [`AssetParseFault::BoundsExceeded`] for `serial_size >
///   MAX_PAYLOAD_BYTES`.
/// - [`AssetParseFault::U64ArithmeticOverflow`] for the addition.
/// - [`AssetParseFault::InvalidOffset`] when the computed end exceeds
///   the stitched buffer.
fn carve_export_slice<'a>(
    bytes: &'a [u8],
    export: &ObjectExport,
    asset_path: &str,
) -> crate::Result<&'a [u8]> {
    // `serial_offset` / `serial_size` are validated `>= 0` by
    // `ObjectExport::read_from`, so the i64→u64 casts are sign-safe.
    #[allow(
        clippy::cast_sign_loss,
        reason = "serial_offset/serial_size validated >= 0 by ObjectExport::read_from"
    )]
    let offset = export.serial_offset as u64;
    #[allow(
        clippy::cast_sign_loss,
        reason = "serial_offset/serial_size validated >= 0 by ObjectExport::read_from"
    )]
    let size = export.serial_size as u64;
    if size > MAX_PAYLOAD_BYTES {
        return Err(PaksmithError::AssetParse {
            asset_path: asset_path.to_string(),
            fault: AssetParseFault::BoundsExceeded {
                field: AssetWireField::ExportSerialSize,
                value: size,
                limit: MAX_PAYLOAD_BYTES,
                unit: BoundsUnit::Bytes,
            },
        });
    }
    let end = offset
        .checked_add(size)
        .ok_or_else(|| PaksmithError::AssetParse {
            asset_path: asset_path.to_string(),
            fault: AssetParseFault::U64ArithmeticOverflow {
                operation: AssetOverflowSite::ExportPayloadExtent,
            },
        })?;
    let asset_size = bytes.len() as u64;
    if end > asset_size {
        return Err(PaksmithError::AssetParse {
            asset_path: asset_path.to_string(),
            fault: AssetParseFault::InvalidOffset {
                field: AssetWireField::ExportSerialOffset,
                offset: export.serial_offset,
                asset_size,
            },
        });
    }
    // Post bounds-check: both `offset` and `end` are `<= asset_size`
    // = `bytes.len() as u64`. `bytes.len()` is bounded by `isize::MAX`
    // on every platform Rust supports, so both casts to `usize` are
    // infallible.
    #[allow(
        clippy::cast_possible_truncation,
        reason = "bounded by asset_size = bytes.len() above"
    )]
    let start = offset as usize;
    #[allow(
        clippy::cast_possible_truncation,
        reason = "bounded by asset_size = bytes.len() above"
    )]
    let end_usize = end as usize;
    Ok(&bytes[start..end_usize])
}

/// Validate every export's range, then refuse a table whose sizes sum
/// past `bytes.len()`, which disjoint ranges never do. `bytes` is what
/// the exports address: the `.uasset`, plus the `.uexp` when they reach
/// into it. This bounds the export bytes decoded to that length.
///
/// # Errors
///
/// - Any [`carve_export_slice`] fault for a single export's range.
/// - [`AssetParseFault::BoundsExceeded`] with
///   `field: AssetWireField::ExportSerialSizeTotal` when the sizes sum
///   past `bytes.len()`.
fn check_export_payload_total(
    bytes: &[u8],
    exports: &ExportTable,
    asset_path: &str,
) -> crate::Result<()> {
    let mut total: u64 = 0;
    for export in &exports.exports {
        total += carve_export_slice(bytes, export, asset_path)?.len() as u64;
    }
    let asset_size = bytes.len() as u64;
    if total > asset_size {
        return Err(PaksmithError::AssetParse {
            asset_path: asset_path.to_string(),
            fault: AssetParseFault::BoundsExceeded {
                field: AssetWireField::ExportSerialSizeTotal,
                value: total,
                limit: asset_size,
                unit: BoundsUnit::Bytes,
            },
        });
    }
    Ok(())
}

/// Per-export `FByteBulkData` records surfaced by typed readers, paired
/// with the export index they belong to (`payloads[idx]`). Fed to
/// `Package::insert_bulk_records` so `resolve_bulk_for_export` lines up.
type ExportBulkRecords = Vec<(usize, Vec<FByteBulkData>)>;

/// `ctx` with the fields a typed reader takes from export `e`: where its
/// payload starts in the package and whether it is a class default object.
fn typed_export_ctx(ctx: &AssetContext, e: &ObjectExport) -> AssetContext {
    AssetContext {
        payload_base: u64::try_from(e.serial_offset).ok(),
        class_default_object: e.is_class_default_object(),
        ..ctx.clone()
    }
}

/// How a typed read of one export ended, short of a fault that ends the
/// package read.
#[expect(
    clippy::large_enum_variant,
    reason = "returned once per export and matched at once; boxing would allocate"
)]
enum TypedAttempt {
    /// The typed asset and the bulk records its reader collected.
    Read(super::Asset, Vec<FByteBulkData>),
    /// A failure to fall back from, logged, with its derived strings
    /// rewound: `derived_end` is their total for the caller to `retain`
    /// once the generic re-parse is done (#846).
    FellBack { derived_end: u64 },
}

/// Export `e`'s typed read by `read` from `source`, under the context
/// [`typed_export_ctx`] builds. Any other budget the generic re-parse
/// charges again is the caller's to rewind before it and, after it, to
/// keep the costlier of the two charges, as the unversioned loop does
/// with its value budget; one the re-parse does not touch, such as
/// `bulk_reads`, stays charged.
///
/// # Errors
///
/// A fault [`ends_package_read`] matches (libraries fail fast). Caps such
/// as `DataTableRowCountExceeded` fire before allocating, so a malicious
/// oversized-count export still degrades.
fn read_typed_export(
    read: TypedReaderFn,
    slice: &[u8],
    source: &mut PropertySource<'_, '_>,
    ctx: &AssetContext,
    e: &ObjectExport,
    class_name: &str,
    asset_path: &str,
) -> crate::Result<TypedAttempt> {
    let mark = ctx.derived_strings.mark();
    match read(slice, source, &typed_export_ctx(ctx, e), asset_path) {
        Ok((asset, records)) => Ok(TypedAttempt::Read(asset, records)),
        Err(err) if ends_package_read(&err) => Err(err),
        Err(err) => {
            decode_warn!(
                ctx,
                asset_path,
                export.class = class_name,
                error = err.to_string(),
                "typed reader failed; falling back to generic property-bag parse"
            );
            let derived_end = ctx.derived_strings.rewind(mark);
            Ok(TypedAttempt::FellBack { derived_end })
        }
    }
}

/// Reads each export of an unversioned package against `view`'s schemas.
/// One view spans the read, so an enum, struct or class that many slots,
/// elements or exports name resolves once per name allocation, and its
/// value budget spans the package.
///
/// An export whose class's reader in `dispatch` is open to unversioned
/// bodies reads typed first. A failure that does not end the read is
/// logged, then the generic walk re-reads the export, warning again if it
/// stops. The walk gets back the values and derived strings the attempt
/// charged, then the costlier of the two charges of each stays counted.
fn read_unversioned_payloads(
    bytes: &[u8],
    exports: &ExportTable,
    ctx: &AssetContext,
    view: &mut UsmapView<'_>,
    dispatch: &NameRegistry<TypedReader>,
    asset_path: &str,
) -> crate::Result<(Vec<super::Asset>, ExportBulkRecords)> {
    let mut payloads: Vec<super::Asset> = Vec::new();
    try_reserve_asset(
        &mut payloads,
        exports.exports.len(),
        asset_path,
        AssetSeam::ExportPayloads,
    )?;
    let mut bulk_records: ExportBulkRecords = Vec::new();
    for (export_idx, export) in exports.exports.iter().enumerate() {
        // Propagate OOB errors here rather than swallowing them
        // with `unwrap_or_default()`. `PackageIndex::Null`
        // resolves to an empty name, so null class refs flow
        // through cleanly and `class_properties` returns an
        // empty schema (handled inside the decoder).
        let class_name = crate::asset::property::primitives::resolve_package_index(
            export.class_index,
            ctx,
            asset_path,
        )?;
        let export_slice = carve_export_slice(bytes, export, asset_path)?;
        // A failed attempt's derived-string total and values left, for the
        // re-walk to keep the costlier charge of each.
        let mut attempt_charges = None;
        if let Some(read) = dispatch
            .get(&class_name)
            .and_then(TypedReader::unversioned_read)
        {
            let values = view.values_mark();
            let mut source = PropertySource::Unversioned {
                view: &mut *view,
                class_name: &class_name,
            };
            match read_typed_export(
                read,
                export_slice,
                &mut source,
                ctx,
                export,
                &class_name,
                asset_path,
            )? {
                TypedAttempt::Read(asset, records) => {
                    payloads.push(asset);
                    bulk_records.push((export_idx, records));
                    continue;
                }
                TypedAttempt::FellBack { derived_end } => {
                    attempt_charges = Some((derived_end, view.rewind_values(values)));
                }
            }
        } else {
            tracing::trace!(
                asset = &*clamp_path(asset_path),
                export.class = &*clamp(&class_name),
                "no typed reader opened to unversioned bodies; using the generic walk"
            );
        }
        let mut export_cur = Cursor::new(export_slice);
        // A walk that stops, at a type it cannot decode or at a
        // slot a mismatched `.usmap` does not list, keeps the
        // properties before the stop with one warning, as
        // CUE4Parse keeps them. Any other parse failure propagates
        // (no Opaque fallback).
        let props = PropertySource::Unversioned {
            view: &mut *view,
            class_name: &class_name,
        }
        .read_root_properties(&mut export_cur, ctx, asset_path)?;
        if let Some((derived_end, values_left)) = attempt_charges {
            ctx.derived_strings.retain(derived_end);
            view.retain_values(values_left);
        }
        payloads.push(super::Asset::Generic(PropertyBag::tree(props)));
    }
    Ok((payloads, bulk_records))
}

fn read_payloads(
    bytes: &[u8],
    exports: &ExportTable,
    ctx: &AssetContext,
    asset_path: &str,
) -> crate::Result<(Vec<super::Asset>, ExportBulkRecords)> {
    let mut payloads: Vec<super::Asset> = Vec::new();
    try_reserve_asset(
        &mut payloads,
        exports.exports.len(),
        asset_path,
        AssetSeam::ExportPayloads,
    )?;
    // Per-export `FByteBulkData` records surfaced by typed readers (3e-3a),
    // keyed by export index so `Package::resolve_bulk_for_export(idx)` lines
    // up with `payloads[idx]`. An empty set stands for no entry, as
    // `insert_bulk_records` treats it.
    let mut bulk_records: ExportBulkRecords = Vec::new();

    for (export_idx, e) in exports.exports.iter().enumerate() {
        let export_slice = carve_export_slice(bytes, e, asset_path)?;

        // Phase 3a Task 4: resolve the export's class name and
        // consult the typed-reader dispatch table. A hit means a
        // typed reader exists for this class — call it and use its
        // returned Asset directly. A miss means no typed reader is
        // registered, so we fall through to the existing Phase 2
        // generic property-bag path below.
        let class_name = crate::asset::property::primitives::resolve_package_index(
            e.class_index,
            ctx,
            asset_path,
        )?;
        let mut typed_end = None;
        if let Some(typed) = class_dispatch().get(&class_name) {
            // On success, push the typed Asset and its bulk records, which
            // `read_from_inner` hands to `Package::insert_bulk_records`, and
            // move on; a failure that does not propagate falls through to
            // the generic parse.
            match read_typed_export(
                typed.tagged_read(),
                export_slice,
                &mut PropertySource::Tagged,
                ctx,
                e,
                &class_name,
                asset_path,
            )? {
                TypedAttempt::Read(asset, records) => {
                    payloads.push(asset);
                    bulk_records.push((export_idx, records));
                    continue;
                }
                TypedAttempt::FellBack { derived_end } => typed_end = Some(derived_end),
            }
        } else {
            // No typed reader registered. Trace-level so production
            // runs don't spam — UE shipping content carries thousands
            // of distinct classes, Phase 3 covers only a handful.
            tracing::trace!(
                asset = &*clamp_path(asset_path),
                export.class = &*clamp(&class_name),
                "no typed reader registered; using Generic property-bag iteration"
            );
        }

        // Phase 2b: attempt tagged-property iteration over the
        // export's bytes. On success, store as `PropertyBag::Tree`;
        // on a parse error that `ends_package_read` does not match,
        // fall back to `PropertyBag::Opaque` with the original bytes (one
        // corrupt export shouldn't lose every other export's data).
        //
        // `Opaque` needs `Vec<u8>` ownership for storage in the
        // `Package` struct. The cold error path uses
        // `try_copy_asset` (NOT
        // `to_vec()`, which routes through the infallible global
        // allocator path and would abort on OOM — violating
        // CLAUDE.md's "no panics in core" invariant). The hot
        // success path stays allocation-free.
        // A fault in the UE5 >= 1011 control byte the tagged source reads
        // first (#643) degrades to Opaque like a tag-level one.
        let bag = match PropertySource::Tagged.read_root_properties(
            &mut Cursor::new(export_slice),
            ctx,
            asset_path,
        ) {
            Ok(props) => {
                tracing::debug!(
                    asset = &*clamp_path(asset_path),
                    export = ?e.object_name,
                    count = props.len(),
                    "decoded property tree"
                );
                PropertyBag::tree(props)
            }
            Err(err) if ends_package_read(&err) => return Err(err),
            Err(err) => {
                decode_warn!(
                    ctx,
                    asset_path,
                    export = ?e.object_name,
                    error = err.to_string(),
                    "property iteration failed, falling back to Opaque"
                );
                PropertyBag::opaque(try_copy_asset(
                    export_slice,
                    asset_path,
                    AssetSeam::ExportPayloadBytes,
                )?)
            }
        };
        if let Some(end) = typed_end {
            ctx.derived_strings.retain(end);
        }
        payloads.push(super::Asset::Generic(bag));
    }
    Ok((payloads, bulk_records))
}

/// The owned form of a read's optional inputs, held for an archive's
/// lifetime: the shared `.usmap` registry and the profile's engine-version
/// hint. Built by [`crate::profile::resolve::PakOpenContext::parse_inputs`]
/// or [`crate::profile::resolve::PakOpenContext::load_parse_inputs`], or
/// `Default` for the bare read; each read borrows it through
/// [`Self::read_options`]. A struct literal is blocked outside this crate;
/// a caller without a context sets the `pub` fields on a
/// `ParseInputs::default()`.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct ParseInputs {
    /// `.usmap` schema registry for unversioned-property packages.
    pub mappings: Option<Arc<Usmap>>,
    /// Engine version declared by the game profile.
    pub engine_version_hint: Option<crate::asset::UeVersion>,
}

impl ParseInputs {
    /// Borrow these inputs for one package read.
    #[must_use]
    pub fn read_options(&self) -> ReadOptions<'_> {
        ReadOptions {
            mappings: self.mappings.as_ref(),
            engine_version_hint: self.engine_version_hint,
        }
    }
}

/// Summarises the registry: `Usmap`'s derived `Debug` prints every schema.
impl std::fmt::Debug for ParseInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            mappings,
            engine_version_hint,
        } = self;
        let mappings = mappings.as_ref().map(|usmap| {
            format!(
                "<Usmap: {} schemas, {} enums>",
                usmap.schemas.len(),
                usmap.enums.len()
            )
        });
        f.debug_struct("ParseInputs")
            .field("mappings", &mappings)
            .field("engine_version_hint", engine_version_hint)
            .finish()
    }
}

#[cfg(test)]
mod read_options_tests {
    use super::{ParseInputs, ReadOptions};
    use crate::asset::UeVersion;

    fn hint(s: &str) -> Option<UeVersion> {
        let parsed = UeVersion::parse_lenient(s);
        assert!(parsed.is_some(), "fixture version {s:?} must parse");
        parsed
    }

    /// `Usmap`'s derived Debug dumps every schema, too much for a GUI
    /// message's debug output.
    #[test]
    fn parse_inputs_debug_summarises_the_usmap_without_dumping_it() {
        let usmap = std::sync::Arc::new(
            crate::asset::Usmap::from_path(crate::asset::mappings::hero_usmap_fixture()).unwrap(),
        );
        assert!(format!("{usmap:?}").contains("Health"), "fixture changed");
        let inputs = ParseInputs {
            mappings: Some(usmap),
            engine_version_hint: hint("5.3"),
        };
        let shown = format!("{inputs:?}");
        assert!(shown.contains("ParseInputs"), "{shown}");
        assert!(shown.contains("<Usmap: 1 schemas, 0 enums>"), "{shown}");
        assert!(!shown.contains("Health"), "{shown}");
        assert!(shown.contains("engine_version_hint"), "{shown}");
    }

    #[test]
    fn parse_inputs_read_options_composes_mappings_and_hint() {
        let usmap = std::sync::Arc::new(crate::asset::Usmap::default());
        let inputs = ParseInputs {
            mappings: Some(usmap.clone()),
            engine_version_hint: hint("5.3"),
        };
        let opts = inputs.read_options();
        assert!(
            opts.mappings
                .is_some_and(|m| std::sync::Arc::ptr_eq(m, &usmap))
        );
        assert_eq!(opts.engine_version_hint, hint("5.3"));
    }

    /// The builders are the documented construction path but live
    /// outside the `__test_utils`-gated module below, which the
    /// no-feature `cargo test -p paksmith-core` build compiles out —
    /// without this their bodies are unpinned there.
    ///
    /// TWIN: `engine_hint_seam.rs::read_options_fields_are_independent`
    /// asserts the same composition from OUTSIDE the crate, proving the
    /// symbols are public. This copy is the one cargo-mutants credits
    /// (it runs only the mutated package's tests), so
    /// any rigor added there must be mirrored here — the reverse drift
    /// is how a vacuous assertion survived on this side once already.
    #[test]
    fn builders_set_each_field_and_compose() {
        let hint = hint("5.3");
        assert!(ReadOptions::new().engine_version_hint.is_none());
        assert!(ReadOptions::new().mappings.is_none());

        let opts = ReadOptions::new().with_engine_version_hint(hint);
        assert_eq!(opts.engine_version_hint, hint);
        // Setting mappings afterwards must preserve the hint. Uses a
        // REAL registry: passing `None` leaves the field at its
        // default, so the follow-up would hold even against a
        // `with_mappings` that dropped its argument.
        let usmap = std::sync::Arc::new(crate::asset::Usmap::default());
        let opts = opts.with_mappings(Some(&usmap));
        assert!(opts.mappings.is_some(), "with_mappings must set mappings");
        assert_eq!(opts.engine_version_hint, hint);
    }
}

#[cfg(all(test, feature = "__test_utils"))]
mod tests {
    use super::*;
    use crate::asset::Asset;
    use crate::asset::property::test_utils::{
        assert_derived_budget_exceeded, usmap_of, with_derived_budget, write_fname, write_none_tag,
        write_object_end, write_suffixed_int_property,
    };
    use crate::container::ContainerReader as _;
    use crate::container::loose_test_support::game_loose_tree;
    use crate::container::test_support::{BytesReader, files, game_mount};
    use crate::error::{AssetAllocationContext, CompanionFileKind};
    use crate::testing::uasset::{
        MinimalPackage, MinimalPackageSpec, build_minimal, build_minimal_ue4_27,
        build_minimal_ue4_27_split, build_minimal_ue4_27_with_data_table,
        build_minimal_ue4_27_with_data_table_rows,
        build_minimal_ue4_27_with_valid_and_corrupt_data_tables, build_minimal_ue5_1010,
        build_minimal_ue5_1010_with_data_resources, build_minimal_ue5_1012, build_minimal_ue5_1013,
        build_minimal_with_texture2d, static_mesh_package, streamed_static_mesh,
        streamed_static_mesh_with,
    };

    /// One package draws on one derived-string budget, and a trip in a
    /// later export's generic decode fails the read instead of
    /// degrading that export to `Opaque`.
    #[test]
    fn derived_string_budget_spans_the_exports_of_one_decode() {
        let mut spec = MinimalPackageSpec::default();
        spec.names.names.extend([
            crate::asset::FName::new("Score"),
            crate::asset::FName::new("IntProperty"),
        ]);
        let mut payload = Vec::new();
        write_suffixed_int_property(&mut payload, 3, 4, 7); // "Score_0" = 7
        write_none_tag(&mut payload);
        let mut export = spec.exports.exports[0];
        export.serial_size = i64::try_from(payload.len()).unwrap();
        spec.exports.exports = vec![export, export];
        spec.payloads = vec![payload.clone(), payload];
        let MinimalPackage { bytes, .. } = build_minimal(spec);

        let pkg = Package::read_from(&bytes, None, None, "x.uasset").unwrap();
        assert!(pkg.payloads.iter().all(|asset| matches!(
            asset,
            crate::asset::Asset::Generic(PropertyBag::Tree { .. })
        )));
        let limit = "Score_0".len() as u64;
        let ctx = with_derived_budget(pkg.context(), limit);
        assert_derived_budget_exceeded(
            read_payloads(&bytes, &pkg.exports, &ctx, "x.uasset"),
            limit,
        );
    }

    /// A typed export whose object-GUID flag is set with under 16 bytes left
    /// fails its typed read and parses generic; a class default object has
    /// no tail, so its DataTable stays typed.
    #[test]
    fn object_guid_tail_short_falls_back_and_a_cdo_reads_none() {
        let mut spec = MinimalPackageSpec::default();
        spec.names.names[2] = crate::asset::FName::new("DataTable");
        let mut short = vec![0; 8]; // None
        short.extend_from_slice(&1i32.to_le_bytes()); // bSerializeGuid, no FGuid
        short.extend_from_slice(&0i32.to_le_bytes()); // NumRows
        let cdo = vec![0; 12]; // None, NumRows
        let mut export = spec.exports.exports[0];
        export.serial_size = 16;
        let mut cdo_export = export;
        cdo_export.serial_size = 12;
        // The flag's wire value, per CUE4Parse `EObjectFlags.cs`.
        assert_eq!(crate::asset::export_table::RF_CLASS_DEFAULT_OBJECT, 0x10);
        cdo_export.object_flags = crate::asset::export_table::RF_CLASS_DEFAULT_OBJECT;
        spec.exports.exports = vec![export, cdo_export];
        spec.payloads = vec![short, cdo];
        let MinimalPackage { bytes, .. } = build_minimal(spec);

        let pkg = Package::read_from(&bytes, None, None, "x.uasset").unwrap();
        assert!(
            matches!(
                pkg.payloads[0],
                crate::asset::Asset::Generic(PropertyBag::Tree { .. })
            ),
            "{:?}",
            pkg.payloads[0]
        );
        assert!(matches!(pkg.payloads[1], crate::asset::Asset::DataTable(_)));
    }

    /// One package read resolves an enum's value table and a class's schema
    /// once per name allocation, however many of its exports share that
    /// allocation (#817).
    #[test]
    fn exports_of_one_read_share_their_class_and_enum_lookups() {
        let usmap = Arc::new(
            Usmap::from_bytes(&crate::testing::usmap::build_hero_usmap_with_enum_speed(
                "Difficulty",
                &["Easy", "Normal"],
            ))
            .unwrap(),
        );
        let mut spec = MinimalPackageSpec::default();
        spec.package_flags |= PKG_UNVERSIONED_PROPERTIES;
        let hero = u32::try_from(spec.names.names.len()).unwrap();
        spec.names.names.push(crate::asset::FName::new("Hero"));
        spec.imports.imports[0].object_name = hero;
        // One fragment, last, two values: Health 100 and Speed 1 (Normal).
        let mut payload = 0x0500u16.to_le_bytes().to_vec();
        payload.extend_from_slice(&100i32.to_le_bytes());
        payload.push(1);
        let mut export = spec.exports.exports[0];
        export.serial_size = i64::try_from(payload.len()).unwrap();
        spec.exports.exports = vec![export, export];
        spec.payloads = vec![payload.clone(), payload];
        let MinimalPackage { bytes, .. } = build_minimal(spec);

        let before = crate::asset::property::unversioned::enum_table_lookups();
        let classes_before = crate::asset::property::unversioned::class_schema_lookups();
        let pkg = Package::read_from(&bytes, None, Some(&usmap), "x.uasset").unwrap();

        assert_eq!(
            crate::asset::property::unversioned::enum_table_lookups() - before,
            1
        );
        assert_eq!(
            crate::asset::property::unversioned::class_schema_lookups() - classes_before,
            1
        );
        for asset in &pkg.payloads {
            let crate::asset::Asset::Generic(PropertyBag::Tree { properties }) = asset else {
                panic!("expected a property tree, got {asset:?}");
            };
            let speed = properties.iter().find(|p| &*p.name == "Speed").unwrap();
            assert!(
                matches!(&speed.value, crate::asset::property::primitives::PropertyValue::Enum { value, .. } if value.name() == Some("Normal")),
                "{:?}",
                speed.value
            );
        }
    }

    /// A `.usmap` whose `Hero` has an `Int32` `Score` at slot 0 and a
    /// `SoftObject` `Path` at slot 1.
    fn hero_usmap() -> Usmap {
        use crate::asset::mappings::MappedPropertyType as MT;
        let slots = [("Score", 0, MT::Int32), ("Path", 1, MT::SoftObject)];
        usmap_of(&[("Hero", &slots)])
    }

    /// The name-table index `class_package` gives the export class.
    const CLASS_NAME: i32 = 3;

    /// An unversioned head setting `Score`.
    fn score_head() -> Vec<u8> {
        [&0x0300u16.to_le_bytes()[..], &7i32.to_le_bytes()].concat()
    }

    /// An unversioned head whose `Path` names the export class, in a
    /// `hero_package` a charge of `"Hero".len()` derived bytes.
    fn path_head() -> Vec<u8> {
        [
            &0x0301u16.to_le_bytes()[..],
            &CLASS_NAME.to_le_bytes(),
            &[0; 8],
        ]
        .concat()
    }

    /// `head`, a zero GUID flag, then `tail`.
    fn hero_payload(head: &[u8], tail: &[u32]) -> Vec<u8> {
        let tail = tail.iter().flat_map(|word| word.to_le_bytes());
        [head, &[0; 4]].concat().into_iter().chain(tail).collect()
    }

    /// An unversioned package of `class` exports, each a payload and its
    /// object flags, read against `usmap` with the production dispatch.
    fn class_package(
        class: &str,
        usmap: Usmap,
        exports: Vec<(Vec<u8>, u32)>,
    ) -> (Vec<u8>, Package) {
        class_package_in(MinimalPackageSpec::default(), class, usmap, exports)
    }

    /// [`class_package`] at `spec`'s versions.
    fn class_package_in(
        mut spec: MinimalPackageSpec,
        class: &str,
        usmap: Usmap,
        exports: Vec<(Vec<u8>, u32)>,
    ) -> (Vec<u8>, Package) {
        spec.package_flags |= PKG_UNVERSIONED_PROPERTIES;
        spec.names.names.push(crate::asset::FName::new(class));
        spec.imports.imports[0].object_name = CLASS_NAME.unsigned_abs();
        let template = spec.exports.exports[0];
        (spec.payloads, spec.exports.exports) = exports
            .into_iter()
            .map(|(payload, object_flags)| {
                let serial_size = i64::try_from(payload.len()).unwrap();
                let export = ObjectExport {
                    object_flags,
                    serial_size,
                    ..template
                };
                (payload, export)
            })
            .unzip();
        let bytes = build_minimal(spec).bytes;
        let pkg = Package::read_from(&bytes, None, Some(&Arc::new(usmap)), "x.uasset").unwrap();
        (bytes, pkg)
    }

    /// A [`class_package`] of `Hero` exports against [`hero_usmap`].
    fn hero_package(exports: Vec<(Vec<u8>, u32)>) -> (Vec<u8>, Package) {
        class_package("Hero", hero_usmap(), exports)
    }

    /// `pkg`'s exports read again under `ctx` and `view` with `reader` as
    /// `Hero`'s.
    fn read_hero_in(
        (bytes, pkg): &(Vec<u8>, Package),
        ctx: &AssetContext,
        view: &mut UsmapView<'_>,
        reader: TypedReader,
    ) -> crate::Result<(Vec<Asset>, ExportBulkRecords)> {
        let dispatch = NameRegistry::new(HashMap::from([("Hero", reader)]));
        read_unversioned_payloads(bytes, &pkg.exports, ctx, view, &dispatch, "x.uasset")
    }

    /// [`read_hero_in`] with a fresh view.
    fn read_hero(
        pkg: &(Vec<u8>, Package),
        ctx: &AssetContext,
        reader: TypedReader,
    ) -> crate::Result<(Vec<Asset>, ExportBulkRecords)> {
        let usmap = hero_usmap();
        read_hero_in(pkg, ctx, &mut UsmapView::new(&usmap), reader)
    }

    /// Reads the head, charges as many derived-string bytes as the next
    /// `u32` says, then returns the `u32` after it as an opaque asset.
    fn head_charge_marker(
        payload: &[u8],
        source: &mut PropertySource<'_, '_>,
        ctx: &AssetContext,
        asset_path: &str,
    ) -> crate::Result<(Asset, Vec<FByteBulkData>)> {
        use byteorder::{LittleEndian, ReadBytesExt as _};
        let mut cur = Cursor::new(payload);
        let _ = source.read_export_head(&mut cur, ctx, asset_path)?;
        let charge = cur.read_u32::<LittleEndian>()?;
        let _ = ctx.charge_derived("x".repeat(charge as usize), asset_path)?;
        let marker = cur.read_u32::<LittleEndian>()?.to_le_bytes().to_vec();
        Ok((Asset::Generic(PropertyBag::opaque(marker)), Vec::new()))
    }

    /// Reads the head twice, charging its values twice, then fails at the
    /// missing tail.
    fn read_head_twice(
        payload: &[u8],
        source: &mut PropertySource<'_, '_>,
        ctx: &AssetContext,
        asset_path: &str,
    ) -> crate::Result<(Asset, Vec<FByteBulkData>)> {
        use byteorder::{LittleEndian, ReadBytesExt as _};
        let mut cur = Cursor::new(payload);
        for _ in 0..2 {
            cur.set_position(0);
            let _ = source.read_export_head(&mut cur, ctx, asset_path)?;
        }
        let _ = cur.read_u32::<LittleEndian>()?;
        unreachable!("the hero payload has no tail");
    }

    fn fail_to_allocate(
        _: &[u8],
        _: &mut PropertySource<'_, '_>,
        _: &AssetContext,
        asset_path: &str,
    ) -> crate::Result<(Asset, Vec<FByteBulkData>)> {
        try_reserve_asset(
            &mut Vec::<u8>::new(),
            usize::MAX,
            asset_path,
            AssetSeam::ExportPayloads,
        )?;
        unreachable!("a usize::MAX reservation succeeded");
    }

    /// Returns the context's payload base as an opaque asset.
    #[allow(clippy::unnecessary_wraps)]
    fn echo_payload_base(
        _: &[u8],
        _: &mut PropertySource<'_, '_>,
        ctx: &AssetContext,
        _: &str,
    ) -> crate::Result<(Asset, Vec<FByteBulkData>)> {
        let base = ctx.payload_base.unwrap_or(u64::MAX).to_le_bytes().to_vec();
        Ok((Asset::Generic(PropertyBag::opaque(base)), Vec::new()))
    }

    /// Returns an empty opaque asset and one end-of-file bulk record that
    /// names the export's own payload by its offset.
    #[allow(clippy::unnecessary_wraps)]
    fn payload_as_bulk(
        payload: &[u8],
        _: &mut PropertySource<'_, '_>,
        ctx: &AssetContext,
        _: &str,
    ) -> crate::Result<(Asset, Vec<FByteBulkData>)> {
        use crate::asset::bulk_data::{BulkDataFlags, FLAG_PAYLOAD_AT_END_OF_FILE};
        let at_end_of_file = BulkDataFlags::from(FLAG_PAYLOAD_AT_END_OF_FILE);
        let len = i64::try_from(payload.len()).unwrap();
        let offset = i64::try_from(ctx.payload_base.unwrap()).unwrap();
        let record = FByteBulkData::for_test(at_end_of_file, len, len.unsigned_abs(), offset);
        Ok((
            Asset::Generic(PropertyBag::opaque(Vec::new())),
            vec![record],
        ))
    }

    fn warnings(ctx: &AssetContext) -> u64 {
        use std::sync::atomic::Ordering;
        ctx.decode_warnings.load(Ordering::Relaxed)
    }

    fn opaque_bytes(asset: &Asset) -> &[u8] {
        match asset {
            Asset::Generic(PropertyBag::Opaque { bytes }) => bytes,
            other => panic!("expected an opaque marker, got {other:?}"),
        }
    }

    #[test]
    fn an_open_reader_reads_an_unversioned_export_typed() {
        let pkg = hero_package(vec![(hero_payload(&score_head(), &[0, 9]), 0)]);
        let ctx = pkg.1.context();
        let read = read_hero(&pkg, &ctx, TypedReader::opened(head_charge_marker));
        assert_eq!(opaque_bytes(&read.unwrap().0[0]), 9u32.to_le_bytes());
        assert_eq!(warnings(&ctx), 0);
    }

    /// A failed typed read falls back to the generic walk's tree with one
    /// warning; a closed reader gives that tree with none.
    #[test]
    fn a_failed_or_closed_reader_gives_the_generic_tree() {
        let pkg = hero_package(vec![(hero_payload(&score_head(), &[]), 0)]);
        let generic = &pkg.1.payloads;
        assert_eq!(generic_score(&generic[0]), 7);
        let readers = [
            (TypedReader::opened(head_charge_marker), 1),
            (TypedReader::tagged(head_charge_marker), 0),
        ];
        for (reader, warned) in readers {
            let ctx = pkg.1.context();
            let read = read_hero(&pkg, &ctx, reader);
            assert_eq!(&read.unwrap().0, generic);
            assert_eq!(warnings(&ctx), warned);
        }
    }

    #[test]
    fn an_open_readers_allocation_failure_propagates() {
        let pkg = hero_package(vec![(hero_payload(&score_head(), &[]), 0)]);
        let err = read_hero(
            &pkg,
            &pkg.1.context(),
            TypedReader::opened(fail_to_allocate),
        )
        .unwrap_err();
        assert!(ends_package_read(&err), "{err:?}");
    }

    /// A class default object's typed read skips the GUID tail; another
    /// export reads the zero as its GUID flag, misreads and falls back.
    #[test]
    fn an_unversioned_cdo_reads_typed_without_a_guid_tail() {
        let payload = [&0x0100u16.to_le_bytes()[..], &[0; 4], &7u32.to_le_bytes()].concat();
        let cdo = crate::asset::export_table::RF_CLASS_DEFAULT_OBJECT;
        let pkg = hero_package(vec![(payload.clone(), cdo), (payload, 0)]);
        let ctx = pkg.1.context();
        let read = read_hero(&pkg, &ctx, TypedReader::opened(head_charge_marker));
        let assets = read.unwrap().0;
        assert_eq!(opaque_bytes(&assets[0]), 7u32.to_le_bytes());
        assert!(
            matches!(&assets[1], Asset::Generic(PropertyBag::Tree { .. })),
            "{assets:?}"
        );
        assert_eq!(warnings(&ctx), 1);
    }

    #[test]
    fn an_open_reader_sees_its_payload_base() {
        let pkg = hero_package(vec![(hero_payload(&score_head(), &[]), 0); 2]);
        let read = read_hero(
            &pkg,
            &pkg.1.context(),
            TypedReader::opened(echo_payload_base),
        );
        for (asset, export) in read.unwrap().0.iter().zip(&pkg.1.exports.exports) {
            let offset = u64::try_from(export.serial_offset).unwrap();
            assert_eq!(opaque_bytes(asset), offset.to_le_bytes());
        }
    }

    /// The generic re-walk's `Path` charge fits a budget the failed typed
    /// attempt filled.
    #[test]
    fn a_failed_unversioned_typed_read_charges_its_head_once() {
        let pkg = hero_package(vec![(hero_payload(&path_head(), &[]), 0)]);
        let limit = "Hero".len() as u64;
        let ctx = with_derived_budget(pkg.1.context(), limit);
        let read = read_hero(&pkg, &ctx, TypedReader::opened(head_charge_marker));
        assert_eq!(read.unwrap().0, pkg.1.payloads);
        assert_eq!(ctx.derived_strings.mark(), limit);
    }

    /// A failed typed attempt that charged more than the re-walk keeps its
    /// charge, so a later export's charge passes the budget.
    #[test]
    fn a_failed_unversioned_typed_read_keeps_its_costlier_derived_string_charge() {
        let extra = 3;
        let failing = hero_payload(&path_head(), &[extra]);
        let pkg = hero_package(vec![(failing, 0), (hero_payload(&path_head(), &[]), 0)]);
        let limit = 2 * "Hero".len() as u64 + u64::from(extra) - 1;
        for (limit, ends) in [(limit, true), (limit + 1, false)] {
            let ctx = with_derived_budget(pkg.1.context(), limit);
            let read = read_hero(&pkg, &ctx, TypedReader::opened(head_charge_marker));
            assert_eq!(
                read.is_err_and(|err| ends_package_read(&err)),
                ends,
                "limit {limit}"
            );
        }
    }

    /// The unversioned dispatch-miss trace names a long class clamped.
    #[tracing_test::traced_test]
    #[test]
    fn unversioned_miss_trace_bounds_a_long_class_name() {
        use crate::untrusted::test_support::{hostile_name, lines_clamped};

        let payload = hero_payload(&score_head(), &[]);
        let _ = class_package(&hostile_name("CLS"), hero_usmap(), vec![(payload, 0)]);

        logs_assert(lines_clamped(
            "no typed reader opened to unversioned bodies",
            "CLS",
        ));
    }

    /// A typed head that stops warns for the failure, and the generic
    /// re-walk warns again where it stops.
    #[test]
    fn a_stopped_unversioned_typed_head_warns_twice() {
        let past_the_schema = 0x0303u16.to_le_bytes().to_vec();
        let pkg = hero_package(vec![(past_the_schema, 0)]);
        let ctx = pkg.1.context();
        let read = read_hero(&pkg, &ctx, TypedReader::opened(head_charge_marker));
        assert_eq!(read.unwrap().0, pkg.1.payloads);
        assert_eq!(warnings(&ctx), 2);
    }

    /// A failed typed attempt's values are charged once, the costlier of
    /// the attempt's charge and its generic re-walk's staying counted, so
    /// the third export's re-walk keeps no `Score`. With a budget of two,
    /// an attempt that charges what its re-walk does leaves the third
    /// refused in both. With four, an attempt that charges two values to
    /// its re-walk's one spends the rest by the second export.
    #[test]
    fn a_failed_unversioned_typed_read_charges_its_values_once() {
        let pkg = hero_package(vec![(hero_payload(&score_head(), &[]), 0); 3]);
        let usmap = hero_usmap();
        let readers: [(usize, TypedReaderFn); 2] = [(2, head_charge_marker), (4, read_head_twice)];
        for (limit, reader) in readers {
            let mut view = UsmapView::with_value_limit(&usmap, limit);
            let opened = TypedReader::opened(reader);
            let assets = read_hero_in(&pkg, &pkg.1.context(), &mut view, opened)
                .unwrap()
                .0;
            assert_eq!(assets[..2], pkg.1.payloads[..2], "limit {limit}");
            let empty = Asset::Generic(PropertyBag::tree(Vec::new()));
            assert_eq!(assets[2], empty, "limit {limit}");
        }
    }

    /// An open reader's bulk records resolve under its export's index.
    #[test]
    fn an_open_readers_bulk_records_resolve_for_its_export() {
        let payloads = [&[][..], &[1]].map(|tail| hero_payload(&score_head(), tail));
        let mut pkg = hero_package(payloads.iter().map(|p| (p.clone(), 0)).collect());
        let (_, records) =
            read_hero(&pkg, &pkg.1.context(), TypedReader::opened(payload_as_bulk)).unwrap();
        for (idx, records) in records {
            pkg.1.insert_bulk_records(idx, records).unwrap();
        }
        for (idx, payload) in payloads.iter().enumerate() {
            assert_eq!(
                &pkg.1.resolve_bulk_for_export(idx).unwrap()[0].bytes,
                payload
            );
        }
    }

    /// `pkg`'s exports read again against `usmap` with the production
    /// dispatch, and the warnings the read logged.
    fn read_production((bytes, pkg): &(Vec<u8>, Package), usmap: &Usmap) -> (Vec<Asset>, u64) {
        let ctx = pkg.context();
        let mut view = UsmapView::new(usmap);
        let dispatch = class_dispatch();
        let read = read_unversioned_payloads(bytes, &pkg.exports, &ctx, &mut view, dispatch, "x");
        (read.unwrap().0, warnings(&ctx))
    }

    /// A schema whose `class` has the `Score` [`score_head`] sets in slot 0.
    fn scored_usmap(class: &str) -> Usmap {
        use crate::asset::mappings::MappedPropertyType as MT;
        usmap_of(&[(class, &[("Score", 0, MT::Int32)])])
    }

    /// Object version 517, the UE4.23 layout the cooked-mesh test bodies
    /// are written for.
    fn ue4_23_spec() -> MinimalPackageSpec {
        MinimalPackageSpec {
            file_version_ue4: 517,
            ..MinimalPackageSpec::default()
        }
    }

    /// An unversioned `class` package at `spec`'s versions, read against
    /// [`scored_usmap`], and its exports read again with the production
    /// dispatch.
    fn read_class(
        spec: MinimalPackageSpec,
        class: &str,
        exports: Vec<(Vec<u8>, u32)>,
    ) -> (Vec<Asset>, u64, (Vec<u8>, Package)) {
        let usmap = scored_usmap(class);
        let pkg = class_package_in(spec, class, usmap.clone(), exports);
        let (assets, warned) = read_production(&pkg, &usmap);
        (assets, warned, pkg)
    }

    /// The value of `properties`' one property, the `Score` [`score_head`]
    /// sets.
    fn score(properties: &PropertyBag) -> i32 {
        let properties = properties.as_tree().expect("tree");
        assert_eq!(properties.len(), 1);
        assert_eq!(properties[0].name(), "Score");
        let crate::asset::property::PropertyValue::Int(score) = properties[0].value else {
            panic!("expected an int, got {:?}", properties[0].value);
        };
        score
    }

    /// `asset`'s mesh, with its head's `Score` checked.
    fn scored_mesh(asset: &Asset) -> &crate::asset::StaticMeshData {
        let Asset::StaticMesh(mesh) = asset else {
            panic!("expected a static mesh, got {asset:?}");
        };
        assert_eq!(score(&mesh.properties), 7);
        mesh
    }

    /// `asset`'s texture.
    fn texture(asset: &Asset) -> &crate::asset::Texture2DData {
        let Asset::Texture2D(texture) = asset else {
            panic!("expected a texture, got {asset:?}");
        };
        texture
    }

    /// The `Score` of `asset`'s generic tree, the fallback a failed typed
    /// read leaves.
    fn generic_score(asset: &Asset) -> i32 {
        let Asset::Generic(properties) = asset else {
            panic!("expected a property tree, got {asset:?}");
        };
        score(properties)
    }

    /// An unversioned `StaticMesh` reads typed: its head through the
    /// schema, then its native tail, with no warning.
    #[test]
    fn an_unversioned_static_mesh_reads_typed() {
        use crate::asset::exports::mesh::lod::test_support::static_mesh_deserialize_tail;
        let mut payload = hero_payload(&score_head(), &[]);
        static_mesh_deserialize_tail(&mut payload, false);
        let (assets, warned, pkg) = read_class(ue4_23_spec(), "StaticMesh", vec![(payload, 0)]);
        assert!(!scored_mesh(&assets[0]).cooked);
        assert_eq!(assets, pkg.1.payloads);
        assert_eq!(warned, 0);
    }

    /// A cooked unversioned `StaticMesh` decodes its LOD geometry after an
    /// unversioned head.
    #[test]
    fn a_cooked_unversioned_static_mesh_decodes_its_geometry() {
        use crate::asset::exports::mesh::lod::test_support::{
            cooked_static_mesh_ue4_23_after, inlined_lod_ue4_23,
        };
        let head = hero_payload(&score_head(), &[]);
        let payload = cooked_static_mesh_ue4_23_after(head, &[inlined_lod_ue4_23()]);
        let (assets, warned, _) = read_class(ue4_23_spec(), "StaticMesh", vec![(payload, 0)]);
        let lods = &scored_mesh(&assets[0]).render_data.as_ref().unwrap().lods;
        assert_eq!(lods[0].positions.len(), 3);
        assert_eq!(lods[0].indices, [0, 1, 2]);
        assert_eq!(warned, 0);
    }

    /// A UE5.4 unversioned `StaticMesh`, whose head has no
    /// class-serialization control byte, reads its native tail typed.
    #[test]
    fn a_ue5_unversioned_static_mesh_reads_typed() {
        use crate::asset::exports::mesh::lod::test_support::static_mesh_deserialize_tail;
        let mut payload = hero_payload(&score_head(), &[]);
        static_mesh_deserialize_tail(&mut payload, false);
        let spec = MinimalPackageSpec {
            legacy_file_version: -8,
            file_version_ue5: Some(1012),
            ..MinimalPackageSpec::default()
        };
        let (assets, warned, _) = read_class(spec, "StaticMesh", vec![(payload, 0)]);
        assert!(!scored_mesh(&assets[0]).cooked);
        assert_eq!(warned, 0);
    }

    /// A class-default `StaticMesh` has no object-GUID flag between its
    /// head and its native tail.
    #[test]
    fn an_unversioned_static_mesh_cdo_reads_typed() {
        use crate::asset::exports::mesh::lod::test_support::static_mesh_deserialize_tail;
        let mut payload = score_head();
        static_mesh_deserialize_tail(&mut payload, false);
        let cdo = crate::asset::export_table::RF_CLASS_DEFAULT_OBJECT;
        let (assets, warned, _) = read_class(ue4_23_spec(), "StaticMesh", vec![(payload, cdo)]);
        let _ = scored_mesh(&assets[0]);
        assert_eq!(warned, 0);
    }

    /// Every texture class reads typed from an unversioned body, as its own
    /// kind, and its one inline mip's bulk record resolves.
    #[test]
    fn unversioned_textures_read_typed_with_their_mips() {
        use crate::testing::uasset::cooked_decodable_texture_tails;
        for (class, kind, tail) in cooked_decodable_texture_tails() {
            let payload = [hero_payload(&score_head(), &[]), tail].concat();
            let spec = MinimalPackageSpec::default();
            let (assets, warned, pkg) = read_class(spec, class, vec![(payload, 0)]);
            let texture = texture(&assets[0]);
            assert_eq!(texture.kind, kind, "{class}");
            assert_eq!(score(&texture.properties), 7, "{class}");
            assert_eq!(assets, pkg.1.payloads, "{class}");
            assert_eq!(warned, 0, "{class}");
            let mips = pkg.1.resolve_bulk_for_export(0).unwrap();
            assert_eq!(mips.len(), 1, "{class}");
            let slab = usize::try_from(mips[0].record.size_on_disk).unwrap();
            assert_eq!(mips[0].bytes, pkg.0[..slab], "{class}");
        }
    }

    /// An unversioned texture's `SRGB` reads as the schema gives it: an
    /// explicit `true`, or a zero-masked `false` with no value bytes.
    #[test]
    fn an_unversioned_texture_s_srgb_follows_its_zero_mask() {
        use crate::asset::exports::texture::property_bool;
        use crate::asset::mappings::MappedPropertyType as MT;
        use crate::testing::uasset::cooked_decodable_texture_tails;
        let [(class, _, tail), ..] = cooked_decodable_texture_tails();
        let usmap = usmap_of(&[(class, &[("SRGB", 0, MT::Bool)])]);
        // One value slot, last fragment: `0x0300` with the value `1`;
        // `0x0380` adds a one-byte zero mask marking slot 0 zero.
        for (head, srgb) in [(&[0x00, 0x03, 1][..], true), (&[0x80, 0x03, 1], false)] {
            let payload = [hero_payload(head, &[]), tail.clone()].concat();
            let pkg = class_package(class, usmap.clone(), vec![(payload, 0)]);
            let (assets, warned) = read_production(&pkg, &usmap);
            assert_eq!(property_bool(texture(&assets[0]), "SRGB"), Some(srgb));
            assert_eq!(warned, 0);
        }
    }

    /// [`MinimalPackageSpec::default`] with the skeletal-mesh custom
    /// version at `SplitModelAndRenderData`, the first layout the reader
    /// takes.
    fn skeletal_spec() -> MinimalPackageSpec {
        use crate::asset::custom_version::{
            CustomVersion, CustomVersionContainer, SKELETAL_MESH_CUSTOM_VERSION_GUID,
            SPLIT_MODEL_AND_RENDER_DATA,
        };
        let version = CustomVersion {
            guid: SKELETAL_MESH_CUSTOM_VERSION_GUID,
            version: SPLIT_MODEL_AND_RENDER_DATA,
        };
        MinimalPackageSpec {
            custom_versions: CustomVersionContainer {
                versions: vec![version],
            },
            ..MinimalPackageSpec::default()
        }
    }

    /// An unversioned `SkeletalMesh` reads typed: its head through the
    /// schema, then a native tail with editor data stripped, zeroed bounds,
    /// no materials, an empty skeleton and `bCooked` false.
    #[test]
    fn an_unversioned_skeletal_mesh_reads_typed() {
        let strip = [crate::asset::wire::STRIP_FLAG_EDITOR_DATA, 0];
        // Bounds (28), then the material count, the skeleton's three counts
        // and bCooked, all zero (20).
        let tail = [&strip[..], &[0; 28], &[0; 20]].concat();
        let payload = [hero_payload(&score_head(), &[]), tail].concat();
        let (assets, warned, pkg) = read_class(skeletal_spec(), "SkeletalMesh", vec![(payload, 0)]);
        let Asset::SkeletalMesh(mesh) = &assets[0] else {
            panic!("expected a skeletal mesh, got {:?}", assets[0]);
        };
        assert_eq!(score(&mesh.properties), 7);
        assert!(!mesh.cooked);
        assert_eq!(assets, pkg.1.payloads);
        assert_eq!(warned, 0);
    }

    /// An unversioned `SoundWave` reads typed: its head through the schema,
    /// where a zero-masked `bStreaming` reads `false`, then inline platform
    /// data whose one buffer's bulk record resolves.
    #[test]
    fn an_unversioned_sound_wave_reads_typed_with_its_buffer() {
        use crate::asset::mappings::MappedPropertyType as MT;
        use crate::asset::property::PropertyValue;
        let slots = [("Score", 0, MT::Int32), ("bStreaming", 1, MT::Bool)];
        let usmap = usmap_of(&[("SoundWave", &slots)]);
        // Two values, `bStreaming` zero-masked (`0x0580`, mask `0b10`).
        let head = [&[0x80, 0x05, 0x02][..], &7i32.to_le_bytes()].concat();
        let buffer = 16u32;
        let tail = [
            &1u32.to_le_bytes()[..],   // Flags: cooked
            &1i32.to_le_bytes(),       // one format
            &CLASS_NAME.to_le_bytes(), // the format key: any name will do
            &0i32.to_le_bytes(),
            &0x0001_0001u32.to_le_bytes(), // bulk flags
            &buffer.to_le_bytes(),         // ElementCount
            &buffer.to_le_bytes(),         // SizeOnDisk
            &0i64.to_le_bytes(),           // OffsetInFile
            &[0; 16],                      // CompressedDataGuid
        ]
        .concat();
        let payload = [hero_payload(&head, &[]), tail].concat();
        let pkg = class_package("SoundWave", usmap.clone(), vec![(payload, 0)]);
        let (assets, warned) = read_production(&pkg, &usmap);
        let Asset::SoundWave(sound) = &assets[0] else {
            panic!("expected a sound wave, got {:?}", assets[0]);
        };
        let properties = sound.properties.as_tree().expect("tree");
        let values: Vec<_> = properties.iter().map(|p| (p.name(), &p.value)).collect();
        let expected = [
            ("Score", &PropertyValue::Int(7)),
            ("bStreaming", &PropertyValue::Bool(false)),
        ];
        assert_eq!(values, expected);
        assert!(sound.cooked && !sound.streaming);
        assert_eq!(assets, pkg.1.payloads);
        assert_eq!(warned, 0);
        let buffers = pkg.1.resolve_bulk_for_export(0).unwrap();
        assert_eq!(buffers.len(), 1);
        assert_eq!(buffers[0].bytes, pkg.0[..buffer as usize]);
    }

    /// Both DataTable classes read typed from an unversioned body: the head
    /// through the schema, then an empty row map. The head has no
    /// `RowStruct`, which warns once, as a tagged one does.
    #[test]
    fn unversioned_data_tables_read_typed() {
        for class in ["DataTable", "CompositeDataTable"] {
            let payload = hero_payload(&score_head(), &[0]);
            let (assets, warned, pkg) =
                read_class(MinimalPackageSpec::default(), class, vec![(payload, 0)]);
            let Asset::DataTable(table) = &assets[0] else {
                panic!("{class}: expected a data table, got {:?}", assets[0]);
            };
            assert_eq!(score(&table.class_properties), 7, "{class}");
            assert!(table.rows.is_empty(), "{class}");
            assert_eq!(assets, pkg.1.payloads, "{class}");
            assert_eq!(warned, 1, "{class}");
        }
    }

    /// Every opened class whose native tail is cut short falls back to its
    /// unversioned head's generic tree, with one warning (a data table's
    /// missing `RowStruct` adds one), and no bulk records.
    #[test]
    fn a_truncated_unversioned_export_reads_generic() {
        let classes = [
            (ue4_23_spec(), "StaticMesh", 1),
            (MinimalPackageSpec::default(), "Texture2D", 1),
            (skeletal_spec(), "SkeletalMesh", 1),
            (MinimalPackageSpec::default(), "SoundWave", 1),
            (MinimalPackageSpec::default(), "DataTable", 2),
            (MinimalPackageSpec::default(), "CompositeDataTable", 2),
        ];
        for (spec, class, warnings) in classes {
            let payload = hero_payload(&score_head(), &[]);
            let (assets, warned, pkg) = read_class(spec, class, vec![(payload, 0)]);
            assert_eq!(generic_score(&assets[0]), 7, "{class}");
            assert_eq!(warned, warnings, "{class}");
            let records = pkg.1.resolve_bulk_for_export(0).unwrap();
            assert!(records.is_empty(), "{class}");
        }
    }

    /// A package whose one export is an `Array<Struct>` named
    /// `array_name` with its inner-array header missing, so the tagged
    /// parse fails and the export falls back to `Opaque`.
    fn opaque_fallback_package(array_name: &str) -> Vec<u8> {
        let mut spec = MinimalPackageSpec::default();
        spec.names.names.extend([
            crate::asset::FName::new(array_name),
            crate::asset::FName::new("ArrayProperty"),
            crate::asset::FName::new("StructProperty"),
        ]);
        let mut payload = Vec::new();
        write_fname(&mut payload, 3, 0); // Name: array_name
        write_fname(&mut payload, 4, 0); // Type: ArrayProperty
        payload.extend_from_slice(&12i32.to_le_bytes()); // Size
        payload.extend_from_slice(&0i32.to_le_bytes()); // ArrayIndex
        write_fname(&mut payload, 5, 0); // InnerType: StructProperty
        payload.push(0); // HasPropertyGuid
        payload.extend_from_slice(&1i32.to_le_bytes()); // element count
        write_none_tag(&mut payload); // where the inner-array header belongs
        spec.exports.exports[0].serial_size = i64::try_from(payload.len()).unwrap();
        spec.payloads = vec![payload];
        build_minimal(spec).bytes
    }

    /// The `package_read` span and the per-export trace and debug events in it
    /// carry a long asset path clamped.
    #[tracing_test::traced_test]
    #[test]
    fn package_read_span_bounds_a_long_asset_path() {
        use crate::untrusted::test_support::{lines_carrying, long_path, long_path_cut};

        let MinimalPackage { bytes, .. } = build_minimal_ue5_1012();

        let _ = Package::read_from(&bytes, None, None, &long_path()).unwrap();

        let cut = long_path_cut();
        assert!(logs_contain(&format!("package_read{{asset_path=\"{cut}\"")));
        let field = format!("asset=\"{cut}\"");
        for event in ["no typed reader registered", "decoded property tree"] {
            logs_assert(lines_carrying(event, &field));
        }
        assert!(!logs_contain("TAIL"));
    }

    /// The per-export trace event names a long class clamped.
    #[tracing_test::traced_test]
    #[test]
    fn per_export_trace_bounds_a_long_class_name() {
        use crate::untrusted::test_support::{hostile_name, lines_clamped};

        let mut spec = MinimalPackageSpec::default();
        spec.names.names[2] = crate::asset::FName::new(&hostile_name("CLS"));
        let bytes = build_minimal(spec).bytes;

        let _ = Package::read_from(&bytes, None, None, "x.uasset").unwrap();

        logs_assert(lines_clamped("no typed reader registered", "CLS"));
    }

    /// The unneeded-companion warning carries a long asset path clamped.
    #[tracing_test::traced_test]
    #[test]
    fn unneeded_uexp_warning_bounds_a_long_asset_path() {
        use crate::untrusted::test_support::{lines_carrying, long_path, long_path_cut};

        let pkg = build_minimal_ue4_27();

        let _ = Package::read_from(&pkg.bytes, Some(&[0xDE, 0xAD]), None, &long_path()).unwrap();

        let field = format!("asset=\"{}\"", long_path_cut());
        logs_assert(lines_carrying("ignoring companion", &field));
        assert!(!logs_contain("TAIL"));
    }

    /// A fault message that names the asset path, here an undefined
    /// serialization-control flag, reaches the Opaque fallback's warning
    /// clamped.
    #[tracing_test::traced_test]
    #[test]
    fn unsupported_feature_fallback_warning_bounds_a_long_asset_path() {
        use crate::untrusted::test_support::{long_path, long_path_cut};

        let MinimalPackage {
            mut bytes, exports, ..
        } = build_minimal_ue5_1012();
        // The export's payload opens with its serialization-control byte.
        let control = usize::try_from(exports.exports[0].serial_offset).unwrap();
        assert_eq!(bytes[control], 0x00);
        bytes[control] = 0x01;

        let pkg = Package::read_from(&bytes, None, None, &long_path()).unwrap();

        assert!(matches!(
            pkg.payloads[0],
            crate::asset::Asset::Generic(PropertyBag::Opaque { .. })
        ));
        let cut = long_path_cut();
        assert!(logs_contain("property iteration failed"));
        assert!(logs_contain(&format!("flags 0x01 in {cut}:")));
        assert!(!logs_contain("TAIL"));
    }

    /// The generic fallback's warning carries the fault's message, which
    /// bounds the archive name it names.
    #[tracing_test::traced_test]
    #[test]
    fn opaque_fallback_warning_bounds_a_long_array_name() {
        use crate::untrusted::test_support::{
            hostile_name, lines_clamped, lines_free_of_raw_controls,
        };

        let bytes = opaque_fallback_package(&hostile_name("ARR"));
        let pkg = Package::read_from(&bytes, None, None, "x.uasset").unwrap();

        assert!(
            matches!(
                pkg.payloads[0],
                crate::asset::Asset::Generic(PropertyBag::Opaque { .. })
            ),
            "{:?}",
            pkg.payloads[0]
        );
        logs_assert(lines_clamped("falling back to Opaque", "ARR"));
        logs_assert(lines_free_of_raw_controls("falling back to Opaque"));
    }

    /// Both fallback warnings draw on the package's decode-time warning
    /// budget: with it spent, the exports fall back exactly as before but
    /// log nothing.
    #[tracing_test::traced_test]
    #[test]
    fn fallback_warnings_respect_a_spent_budget() {
        use crate::asset::property::test_utils::with_decode_warnings_spent;
        use crate::untrusted::test_support::lines_counted;

        let typed = build_minimal_ue4_27_with_valid_and_corrupt_data_tables().bytes;
        let opaque = opaque_fallback_package("Arr");
        for (bytes, warning) in [
            (&typed, "typed reader failed"),
            (&opaque, "falling back to Opaque"),
        ] {
            let pkg = Package::read_from(bytes, None, None, "x.uasset").unwrap();
            logs_assert(lines_counted(warning, 1));

            let ctx = with_decode_warnings_spent(pkg.context());
            let (payloads, _) = read_payloads(bytes, &pkg.exports, &ctx, "x.uasset").unwrap();
            assert_eq!(payloads, pkg.payloads);
            logs_assert(lines_counted(warning, 1));
        }
    }

    /// A trip inside a typed reader fails the read rather than falling
    /// through to the generic parse, which here charges nothing.
    #[test]
    fn derived_string_budget_trip_in_a_typed_reader_fails_the_read() {
        let MinimalPackage { bytes, .. } = build_minimal_ue4_27_with_data_table_rows();
        let pkg = Package::read_from(&bytes, None, None, "x.uasset").unwrap();
        assert!(matches!(pkg.payloads[0], crate::asset::Asset::DataTable(_)));
        let ctx = with_derived_budget(pkg.context(), 0);
        assert_derived_budget_exceeded(read_payloads(&bytes, &pkg.exports, &ctx, "x.uasset"), 0);
    }

    #[test]
    fn each_context_call_starts_fresh_budgets() {
        let MinimalPackage { bytes, .. } = build_minimal_ue4_27();
        let pkg = Package::read_from(&bytes, None, None, "x.uasset").unwrap();
        let (a, b) = (pkg.context(), pkg.context());
        assert!(!Arc::ptr_eq(&a.derived_strings, &b.derived_strings));
        assert!(!Arc::ptr_eq(&a.decode_warnings, &b.decode_warnings));
        assert_eq!(
            a.decode_warnings.load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        assert_eq!(
            a.derived_strings.limit,
            crate::asset::MAX_DERIVED_STRING_BYTES
        );
    }

    /// End-to-end acceptance (#643): UE 5.4 (1012) and 5.5 (1013)
    /// packages with a REAL complete-type-name tagged payload parse
    /// into a `PropertyBag::Tree` — the serialization-control byte,
    /// the tree-shaped tag, and the flag-gated tail all decode through
    /// the generic bag path (previously rejected at the summary
    /// version gate).
    #[test]
    fn read_from_parses_ue5_1012_and_1013_tagged_payloads() {
        for (label, pkg) in [
            ("1012", build_minimal_ue5_1012()),
            ("1013", build_minimal_ue5_1013()),
        ] {
            let parsed = Package::read_from(&pkg.bytes, None, None, "t.uasset")
                .unwrap_or_else(|e| panic!("ue5 {label} must parse: {e}"));
            // Helper-field pin: the builder's engine-version fields
            // must survive into the parsed summary (a dropped spec
            // field silently falls back to the default fixture
            // version).
            assert_eq!(
                parsed.summary.saved_by_engine_version.branch,
                format!("++UE5+Release-5.{}", if label == "1012" { 4 } else { 5 }),
                "{label}"
            );
            assert_eq!(
                parsed.summary.compatible_with_engine_version.branch,
                parsed.summary.saved_by_engine_version.branch,
                "{label}"
            );
            assert_eq!(parsed.summary.version.legacy_file_version, -8, "{label}");
            let crate::asset::Asset::Generic(bag) = &parsed.payloads[0] else {
                panic!("{label}: expected Generic payload");
            };
            match bag {
                PropertyBag::Tree { properties } => {
                    assert_eq!(properties.len(), 1, "{label}");
                    assert_eq!(properties[0].name(), "Score", "{label}");
                    assert!(
                        matches!(
                            properties[0].value,
                            crate::asset::property::PropertyValue::Int(7)
                        ),
                        "{label}: expected Int(7), got {:?}",
                        properties[0].value
                    );
                }
                other => panic!("{label}: expected Tree, got {other:?}"),
            }
        }
    }

    /// End-to-end (#642): `Package::read_from` on a UE5.2+ package whose
    /// `DataResourceOffset` points at a POPULATED table now PARSES the
    /// table (previously fail-loud `DataResourceMapUnsupported`) and
    /// threads it into the context. This is the acceptance fixture: a
    /// non-empty data-resource map on a real package parse.
    #[test]
    fn read_from_parses_populated_data_resource_map() {
        let pkg = build_minimal_ue5_1010_with_data_resources();
        let parsed = Package::read_from(&pkg.bytes, None, None, "dr.uasset")
            .expect("populated data-resource map must parse (#642)");
        // Full-struct equality pins every field the fixture builder
        // emits (helper-field pin-test discipline) — a drifted builder
        // constant fails here even if the parser ignores the field.
        let expected_entry =
            |serial_offset: i64, legacy: u32| crate::asset::data_resource::FObjectDataResource {
                flags: 0,
                cooked_index: 0,
                serial_offset,
                duplicate_serial_offset: -1,
                serial_size: 64,
                raw_size: 64,
                outer_index: 1,
                legacy_bulk_data_flags: legacy,
            };
        assert_eq!(
            parsed.data_resources.as_ref(),
            &[expected_entry(0x100, 0x0100), expected_entry(0x200, 0x0001)]
        );
        // The context hands the same table to typed readers.
        assert_eq!(parsed.context().data_resources.len(), 2);
    }

    /// End-to-end: a UE5.2+ package with an EMPTY data-resource map
    /// (`DataResourceOffset = 0`, the default cook) parses with an
    /// empty table — classic inline bulk headers.
    #[test]
    fn read_from_accepts_empty_data_resource_map() {
        let pkg = build_minimal_ue5_1010();
        let parsed = Package::read_from(&pkg.bytes, None, None, "dr.uasset")
            .expect("empty data-resource map parses");
        assert!(parsed.data_resources.is_empty());
    }

    /// Pins the typed-dispatch fall-through: a typed-reader failure that
    /// `ends_package_read` does not match must NOT abort the package — it
    /// falls through to the generic property-bag parse (degrading that
    /// export to `Generic`, not propagating), so sibling exports survive.
    ///
    /// The fixture has two `DataTable` exports: a valid empty one and a
    /// corrupt one (segment-2 `RowName` index out of bounds). Asserting
    /// `payloads.len() == 2` also pins the `Ok` arm's `continue` — drop
    /// it and the valid export would push BOTH a typed `DataTable` and a
    /// generic fall-through, yielding 3 payloads.
    #[tracing_test::traced_test]
    #[test]
    fn typed_reader_failure_falls_back_to_generic_without_aborting_package() {
        use crate::untrusted::test_support::{hostile_name, lines_free_of_raw_controls};

        let pkg = build_minimal_ue4_27_with_valid_and_corrupt_data_tables();
        let parsed = Package::read_from(&pkg.bytes, None, None, &hostile_name("PATH"))
            .expect("package must parse despite one corrupt typed export");

        assert_eq!(
            parsed.payloads.len(),
            2,
            "both exports present; the valid sibling is not lost and the \
             valid export is not double-pushed"
        );
        // Export 0: valid empty DataTable decodes typed.
        assert!(
            matches!(parsed.payloads[0], crate::asset::Asset::DataTable(_)),
            "export 0 should be a typed DataTable, got {:?}",
            parsed.payloads[0]
        );
        // Export 1: corrupt DataTable -> typed reader errored -> fell
        // back to the generic tagged parse of segment 1 (a Tree carrying
        // the `Foo` class property), NOT an abort and NOT bare Opaque.
        match &parsed.payloads[1] {
            crate::asset::Asset::Generic(PropertyBag::Tree { properties }) => {
                assert_eq!(properties.len(), 1, "segment-1 Foo recovered");
                assert_eq!(properties[0].name(), "Foo");
                assert_eq!(
                    properties[0].value,
                    crate::asset::property::primitives::PropertyValue::Int(1)
                );
            }
            other => panic!("expected Generic(Tree) fall-through, got {other:?}"),
        }
        assert!(
            logs_contain("typed reader failed; falling back to generic property-bag parse"),
            "the fall-through must emit a warn so operators see the typed-parse failure"
        );
        assert!(logs_contain(
            "error=\"asset deserialization failed for `PATHKEPT\\u{1b}[2J"
        ));
        logs_assert(lines_free_of_raw_controls("typed reader failed"));
    }

    /// A DataTable whose segment-1 name `Foo_0` (5 bytes) and first row name
    /// `Foo` (3) fill a budget of 8, and whose second row is corrupt, falls
    /// through to a generic parse that charges `Foo_0` again. That re-parse
    /// fits, and the export keeps the costlier charge: 8, not 5 or 13.
    #[test]
    fn a_failed_typed_attempt_charges_its_segment_one_names_once() {
        let mut spec = MinimalPackageSpec::default();
        spec.names.names[2] = crate::asset::FName::new("DataTable");
        spec.names.names.extend([
            crate::asset::FName::new("Foo"),
            crate::asset::FName::new("IntProperty"),
        ]);
        let mut payload = Vec::new();
        write_suffixed_int_property(&mut payload, 3, 4, 1); // "Foo_0" = 1
        write_object_end(&mut payload);
        payload.extend_from_slice(&2i32.to_le_bytes()); // NumRows
        write_fname(&mut payload, 3, 0); // row 0 "Foo"
        write_none_tag(&mut payload);
        write_fname(&mut payload, 99, 0); // row 1: name index out of range
        let mut export = spec.exports.exports[0];
        export.serial_size = i64::try_from(payload.len()).unwrap();
        spec.exports.exports = vec![export];
        spec.payloads = vec![payload];
        let MinimalPackage { bytes, .. } = build_minimal(spec);

        let pkg = Package::read_from(&bytes, None, None, "x.uasset").unwrap();
        let ctx = with_derived_budget(pkg.context(), 8);
        let (payloads, _) = read_payloads(&bytes, &pkg.exports, &ctx, "x.uasset")
            .expect("the generic re-parse fits the budget");
        match &payloads[0] {
            crate::asset::Asset::Generic(PropertyBag::Tree { properties }) => {
                assert_eq!(properties[0].name(), "Foo_0");
                assert_eq!(
                    properties[0].value,
                    crate::asset::property::primitives::PropertyValue::Int(1)
                );
            }
            other => panic!("expected Generic(Tree) fall-through, got {other:?}"),
        }
        assert_eq!(ctx.derived_strings.mark(), 8);
    }

    /// 3e-3b: parsing a package whose typed export surfaces `FByteBulkData`
    /// records populates `Package::bulk_data` **keyed by the export index**,
    /// so `resolve_bulk_for_export(idx)` lines up with `payloads[idx]`. The
    /// texture sits at export index **1** (non-zero) on purpose: a wiring
    /// bug that hardcoded `0` or used a stale counter would key the records
    /// under the wrong index and this test would fail.
    #[test]
    fn texture_export_bulk_records_keyed_at_their_export_index() {
        let pkg = build_minimal_with_texture2d();
        // Fixture integrity: `fixture_export` emits `first_export_dependency
        // = -1` (the "no preload deps" cooked value). Pin it so a `delete -`
        // mutant on the helper (→ `1`) can't survive — no other assertion
        // reads this field.
        assert_eq!(pkg.exports.exports[1].first_export_dependency, -1);
        let parsed = Package::read_from(&pkg.bytes, None, None, "tex.uasset")
            .expect("a package with a Texture2D export must parse");

        // Meta-assertion: export[1]'s body parsed AS a typed Texture2D
        // (it did not degrade to Generic). Without this, a stale fixture
        // body would yield empty records and the keying checks below would
        // pass vacuously.
        assert!(
            matches!(parsed.payloads[1], crate::asset::Asset::Texture2D(_)),
            "export 1 must be a typed Texture2D, got {:?}",
            parsed.payloads[1]
        );
        assert!(
            matches!(parsed.payloads[0], crate::asset::Asset::Generic(_)),
            "export 0 is the generic sibling"
        );

        // The records are stored under export index 1, NOT 0.
        assert!(
            parsed.bulk_data.contains_key(&1),
            "the texture's mip records must be keyed at export index 1"
        );
        assert!(
            !parsed.bulk_data.contains_key(&0),
            "the generic export 0 has no bulk records"
        );

        // End-to-end: the inline-tier mip record resolves to its 8 bytes.
        let resolved = parsed
            .resolve_bulk_for_export(1)
            .expect("the texture export's mip FByteBulkData resolves");
        assert_eq!(resolved.len(), 1, "exactly one mip's bulk record");
        assert_eq!(
            resolved[0].bytes.len(),
            8,
            "inline tier resolves `size_on_disk` (8) bytes from the package buffer"
        );

        // The generic export resolves to no records (the empty-slice path).
        assert!(
            parsed.resolve_bulk_for_export(0).expect("ok").is_empty(),
            "export 0 surfaced no records"
        );
    }

    /// Pins the OTHER half of the typed-dispatch error split: an
    /// environmental `AllocationFailed` from a typed reader must
    /// PROPAGATE through `Package::read_from` (libraries fail fast), NOT
    /// fall through to the generic parse like a malformed body does.
    ///
    /// In-source (mirrors `oom_asset.rs`'s integration test) because
    /// cargo-mutants runs only the mutated package's tests, so
    /// `paksmith-core-tests` never credits a kill — without this, flipping
    /// the dispatch's `ends_package_read` guard to `false` (which would
    /// wrongly degrade OOM to a generic parse) survives mutation.
    #[test]
    fn typed_reader_allocation_failure_propagates_not_falls_back() {
        let pkg = build_minimal_ue4_27_with_data_table();
        let _guard = crate::testing::oom::arm_at(
            crate::seams::SeamSite::Asset(crate::seams::AssetSeam::DataTableRows),
            0,
        );
        let err = Package::read_from(&pkg.bytes, None, None, "x.uasset").unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::AllocationFailed {
                        context: AssetAllocationContext::DataTableRows,
                        ..
                    },
                    ..
                }
            ),
            "typed-reader AllocationFailed must propagate (fail fast), not \
             fall through to a generic parse; got {err:?}"
        );
    }

    #[test]
    fn generic_parse_allocation_failure_fails_the_package_read() {
        let pkg = crate::testing::uasset::build_minimal_ue4_27_with_array_of_struct();
        let _guard = crate::testing::oom::arm_at(
            crate::seams::SeamSite::Asset(crate::seams::AssetSeam::CollectionElements),
            0,
        );

        let err = Package::read_from(&pkg.bytes, None, None, "x.uasset").unwrap_err();

        assert!(
            matches!(
                &err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::AllocationFailed {
                        context: AssetAllocationContext::CollectionElements,
                        ..
                    },
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn an_armed_pak_fstring_seam_leaves_the_package_read_alone() {
        let pkg = crate::testing::uasset::build_minimal_ue4_27_with_properties();
        let _guard = crate::testing::oom::arm_at(
            crate::seams::SeamSite::Pak(crate::seams::PakSeam::FstringUtf8),
            0,
        );

        assert!(Package::read_from(&pkg.bytes, None, None, "x.uasset").is_ok());
    }

    #[test]
    fn generic_parse_fstring_allocation_failure_fails_the_package_read() {
        let pkg = crate::testing::uasset::build_minimal_ue4_27_with_properties();
        let parsed = Package::read_from(&pkg.bytes, None, None, "x.uasset").unwrap();
        let _guard = crate::testing::oom::arm_at(
            crate::seams::SeamSite::Asset(crate::seams::AssetSeam::FStringUtf8Bytes),
            0,
        );

        let err =
            read_payloads(&pkg.bytes, &parsed.exports, &parsed.context(), "x.uasset").unwrap_err();

        assert!(
            matches!(
                &err,
                PaksmithError::AssetParse {
                    asset_path,
                    fault: AssetParseFault::AllocationFailed {
                        context: AssetAllocationContext::FStringUtf8Bytes,
                        ..
                    },
                } if asset_path == "x.uasset"
            ),
            "{err:?}"
        );
    }

    /// A `.ubulk` loader failing with a fault `ends_package_read` matches,
    /// an allocation failure or a refusal by the archive's read budget,
    /// fails the package read with that fault.
    #[test]
    fn a_companion_fault_that_ends_the_package_read_fails_it() {
        use crate::error::refused_reservation as refused;
        use crate::error::{
            AllocationContext, BoundsUnit, DecompressionFault, IndexParseFault, OverflowSite,
            WireField,
        };

        let inflate = |fault| PaksmithError::Decompression {
            path: "m.ubulk".into(),
            offset: 0,
            fault,
        };
        let exceeded = |field, value, limit, unit| PaksmithError::InvalidIndex {
            fault: IndexParseFault::BoundsExceeded {
                field,
                value,
                limit,
                unit,
                path: Some("m.ubulk".into()),
            },
        };
        let failures = [
            PaksmithError::InvalidIndex {
                fault: IndexParseFault::AllocationFailed {
                    context: AllocationContext::EntryPayloadBytes,
                    requested: 1,
                    source: refused(),
                    path: Some("m.ubulk".into()),
                },
            },
            inflate(DecompressionFault::CompressedBlockReserveFailed {
                block_index: 0,
                requested: 1,
                source: refused(),
            }),
            inflate(DecompressionFault::ZlibScratchReserveFailed {
                block_index: 0,
                requested: 1,
                already_committed: 0,
                source: refused(),
            }),
            inflate(DecompressionFault::Lz4OutputReserveFailed {
                block_index: 0,
                requested: 1,
                source: refused(),
            }),
            inflate(DecompressionFault::BlockOutputReserveFailed {
                codec: "zstd",
                block_index: 0,
                requested: 1,
                source: refused(),
            }),
            inflate(DecompressionFault::BlockContextUnavailable {
                codec: "zstd",
                block_index: 0,
            }),
            PaksmithError::Io(std::io::Error::from(std::io::ErrorKind::OutOfMemory)),
            exceeded(WireField::PayloadExtentTotal, 2, 1, BoundsUnit::Bytes),
            PaksmithError::InvalidIndex {
                fault: IndexParseFault::U64ArithmeticOverflow {
                    path: Some("m.ubulk".into()),
                    operation: OverflowSite::PayloadExtentTotal,
                },
            },
            exceeded(WireField::EntryReads, 3, 2, BoundsUnit::Items),
        ];
        let bytes = streamed_meshes(64, [0, 0]);
        for failure in failures {
            let expected = failure.to_string();
            let err = Package::read_from_inner(
                &bytes,
                None,
                &ReadOptions::new(),
                "m.uasset",
                move || Err(failure.replay()),
                missing_companion_loader(CompanionFileKind::Uptnl, "m.uasset".into()),
            )
            .unwrap_err();
            assert_eq!(err.to_string(), expected);
        }
    }

    /// A package read over a budgeted pak reader ends with the reader's
    /// refusal of a mesh's parse-time `.ubulk` read. The `.ubulk` names
    /// the `.uasset`'s record, so its charge takes the total past the
    /// archive's size; an unbudgeted reader reads the package.
    #[test]
    fn a_budgeted_readers_companion_refusal_fails_the_package_read() {
        use crate::container::pak::PakReader;
        use crate::error::{IndexParseFault, WireField};
        use crate::testing::wire::aliased_v5_pak;

        let meshes = streamed_meshes(64, [0, 0]);
        let pak = aliased_v5_pak(&["m.uasset", "m.ubulk"], &meshes, &[], false);
        let unbudgeted = Arc::new(PakReader::from_bytes(pak.clone()).unwrap());
        let _read = Package::read_from_reader(&unbudgeted, "m.uasset", None).unwrap();
        let budgeted = Arc::new(
            PakReader::from_bytes(pak)
                .unwrap()
                .with_read_budget()
                .unwrap(),
        );
        let err = Package::read_from_reader(&budgeted, "m.uasset", None).unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::InvalidIndex {
                    fault: IndexParseFault::BoundsExceeded {
                        field: WireField::PayloadExtentTotal,
                        path: Some(p),
                        ..
                    },
                } if p == "m.ubulk"
            ),
            "got: {err:?}"
        );
    }

    /// Unix only: a package read over a budgeted loose container ends
    /// with the budget's refusal of a mesh's parse-time `.ubulk` read.
    /// The `.ubulk` is a hard link to the `.uasset`, one file the budget
    /// holds once, so its charge takes the total past the tree's bytes;
    /// an unbudgeted container reads the package.
    #[cfg(unix)]
    #[test]
    fn a_budgeted_loose_companion_refusal_fails_the_package_read() {
        use crate::container::{LooseOptions, open_loose};
        use crate::error::{IndexParseFault, LooseEntryFault, WireField};

        let root = tempfile::tempdir().unwrap();
        let uasset = root.path().join("m.uasset");
        std::fs::write(&uasset, streamed_meshes(64, [0, 0])).unwrap();
        std::fs::hard_link(&uasset, root.path().join("m.ubulk")).unwrap();
        let read = |options: LooseOptions| {
            let opened = open_loose(root.path(), &options).unwrap();
            Package::read_from_reader(opened.mount.reader(), "m.uasset", None)
        };
        let _read = read(LooseOptions::new()).unwrap();
        let err = read(LooseOptions::new().with_read_budget()).unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::LooseEntry {
                    path,
                    fault: LooseEntryFault::ReadBudget { fault },
                    ..
                } if path == "m.ubulk" && matches!(
                    **fault,
                    IndexParseFault::BoundsExceeded {
                        field: WireField::PayloadExtentTotal,
                        ..
                    }
                )
            ),
            "got: {err:?}"
        );
    }

    /// A reader holding `p` and `bad`, whose read fails with `Io`.
    fn fetch_reader() -> crate::container::test_support::BytesReader {
        crate::container::test_support::BytesReader {
            files: vec![("p", b"p".to_vec()), ("bad", Vec::new())],
            read_fails: Some("bad"),
            ..Default::default()
        }
    }

    fn io_message(got: crate::Result<impl std::fmt::Debug>) -> String {
        match got {
            Err(PaksmithError::Io(e)) => e.to_string(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn missing_as_none_maps_only_entry_not_found_to_none() {
        let reader = fetch_reader();
        let fetch = |path| missing_as_none(reader.read_entry(path));
        assert_eq!(fetch("p").unwrap(), Some(b"p".to_vec()));
        assert_eq!(fetch("q").unwrap(), None);
        assert_eq!(io_message(fetch("bad")), "bad");
    }

    #[test]
    fn companion_loader_maps_a_miss_to_its_kind() {
        let (ubulk, uptnl) = bulk_loaders(|_: &str| Ok(None), "m.uasset");
        let stub = missing_companion_loader(CompanionFileKind::Uptnl, "m.uasset".into());
        for (got, want) in [
            (ubulk(), CompanionFileKind::Ubulk),
            (uptnl(), CompanionFileKind::Uptnl),
            (stub(), CompanionFileKind::Uptnl),
        ] {
            match got {
                Err(PaksmithError::AssetParse {
                    asset_path,
                    fault: AssetParseFault::MissingCompanionFile { kind },
                }) => assert_eq!((asset_path.as_str(), kind), ("m.uasset", want)),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn bulk_loaders_fetch_their_companion_paths() {
        let fetch = |path: &str| Ok(Some(path.as_bytes().to_vec()));
        let (ubulk, uptnl) = bulk_loaders(fetch, "m.uasset");
        assert_eq!(ubulk().unwrap(), b"m.ubulk");
        assert_eq!(uptnl().unwrap(), b"m.uptnl");
    }

    #[test]
    fn companion_loader_passes_errors_through() {
        let reader = Arc::new(fetch_reader());
        let fetch = move |path: &str| missing_as_none(reader.read_entry(path));
        let load = companion_loader(
            fetch,
            "bad".into(),
            "m.uasset".into(),
            CompanionFileKind::Ubulk,
        );
        assert_eq!(io_message(load()), "bad");
    }

    const VP: &str = "Game/m.uasset";

    /// `Package::read_from_mounted_with` of [`VP`] over `mounts`, owned
    /// by `mounts[owner]`.
    fn read_mounted(mounts: Vec<Mount>, owner: usize) -> crate::Result<Package> {
        let set = Arc::new(MountedSet::new(mounts));
        Package::read_from_mounted_with(&set, &set.mounts()[owner], VP, &ReadOptions::new())
    }

    #[tracing_test::traced_test]
    #[test]
    fn a_split_asset_takes_its_missing_uexp_from_the_set() {
        use crate::untrusted::test_support::lines_carrying;
        let (uasset, uexp) = build_minimal_ue4_27_split();
        let pair = [("m.uasset", &uasset[..]), ("m.uexp", &uexp[..])];
        let (base, base_reader) = game_mount("base.pak", files(&pair));
        let (patch, _) = game_mount("patch.pak", files(&pair[..1]));
        let pkg = read_mounted(vec![base, patch], 1).unwrap();
        assert_eq!(pkg.payloads.len(), 1);
        assert_eq!(base_reader.read_paths(), ["m.uexp"]);
        logs_assert(lines_carrying("from another archive", "Game/m.uasset"));
        logs_assert(lines_carrying("from another archive", "base.pak"));
    }

    #[test]
    fn the_owners_uexp_beats_a_later_mounts() {
        let (uasset, uexp) = build_minimal_ue4_27_split();
        let pair = [("m.uasset", &uasset[..]), ("m.uexp", &uexp[..])];
        let (base, _) = game_mount("base.pak", files(&pair));
        let (top, top_reader) = game_mount("top.pak", files(&[("m.uexp", &uexp[..4])]));
        assert!(read_mounted(vec![base, top], 0).is_ok());
        top_reader.assert_untouched();
    }

    /// A loose package reads its own `.uexp`, not a pak's mounted above.
    #[test]
    fn a_loose_owner_reads_its_own_uexp() {
        let (uasset, uexp) = build_minimal_ue4_27_split();
        let (_dir, loose) = game_loose_tree(&[("m.uasset", &uasset), ("m.uexp", &uexp)]);
        let (top, top_reader) = game_mount("top.pak", files(&[("m.uexp", &uexp[..4])]));
        assert!(read_mounted(vec![loose, top], 0).is_ok());
        top_reader.assert_untouched();
    }

    /// A loose `.uexp` gone since the listing fails the read rather than
    /// falling through to another mount's copy.
    #[test]
    fn a_loose_uexp_gone_fails_rather_than_falling_through() {
        let (uasset, uexp) = build_minimal_ue4_27_split();
        let (dir, loose) = game_loose_tree(&[("m.uasset", &uasset), ("m.uexp", &uexp)]);
        let (base, base_reader) = game_mount("base.pak", files(&[("m.uexp", &uexp[..])]));
        std::fs::remove_file(dir.path().join("m.uexp")).unwrap();
        match read_mounted(vec![base, loose], 1) {
            Err(PaksmithError::LooseEntry { path, fault, .. }) => {
                assert_eq!(path, "m.uexp");
                assert!(matches!(
                    fault,
                    crate::error::LooseEntryFault::Vanished { .. }
                ));
            }
            other => panic!("{other:?}"),
        }
        base_reader.assert_untouched();
    }

    /// A mount listing the package and every companion.
    fn foreign() -> (Mount, Arc<BytesReader>) {
        let listed = ["m.uasset", "m.uexp", "m.ubulk", "m.uptnl"].map(|p| (p, &b"x"[..]));
        game_mount("foreign.pak", files(&listed))
    }

    #[test]
    fn a_monolithic_or_unparsable_asset_never_asks_the_set() {
        let mono = build_minimal_ue4_27().bytes;
        for (uasset, parses) in [(&mono[..], true), (&b"not a package"[..], false)] {
            let (owner, _) = game_mount("own.pak", files(&[("m.uasset", uasset)]));
            let (top, top_reader) = foreign();
            let got = read_mounted(vec![owner, top], 0);
            assert_eq!(got.is_ok(), parses);
            top_reader.assert_untouched();
        }
    }

    #[test]
    fn a_set_wide_uexp_miss_is_missing_uexp() {
        let (uasset, _) = build_minimal_ue4_27_split();
        let (owner, _) = game_mount("own.pak", files(&[("m.uasset", &uasset)]));
        let (other, _) = game_mount("other.pak", files(&[("n.uexp", b"n")]));
        match read_mounted(vec![other, owner], 1) {
            Err(PaksmithError::AssetParse {
                asset_path,
                fault: AssetParseFault::MissingCompanionFile { kind },
            }) => assert_eq!((asset_path.as_str(), kind), (VP, CompanionFileKind::Uexp)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_owner_uexp_error_does_not_fall_through() {
        let (uasset, uexp) = build_minimal_ue4_27_split();
        let pair = [("m.uasset", &uasset[..]), ("m.uexp", &uexp[..])];
        let reader = BytesReader {
            read_fails: Some("m.uexp"),
            ..files(&pair)
        };
        let (owner, _) = game_mount("own.pak", reader);
        let (top, top_reader) = foreign();
        assert_eq!(io_message(read_mounted(vec![owner, top], 0)), "m.uexp");
        top_reader.assert_untouched();
    }

    fn decoded_a_mesh(pkg: &Package) -> bool {
        matches!(&pkg.payloads[..], [crate::asset::Asset::StaticMesh(_)])
    }

    const BULK: [(&str, u32); 2] = {
        use crate::asset::exports::mesh::lod::test_support::{
            OPTIONAL_SEPARATE_FILE_NO_FIXUP, SEPARATE_FILE_NO_FIXUP,
        };
        [
            ("m.ubulk", SEPARATE_FILE_NO_FIXUP),
            ("m.uptnl", OPTIONAL_SEPARATE_FILE_NO_FIXUP),
        ]
    };

    #[tracing_test::traced_test]
    #[test]
    fn an_owner_bulk_miss_reads_the_set() {
        use crate::untrusted::test_support::lines_carrying;
        for (name, flags) in BULK {
            let (uasset, blob) = streamed_static_mesh_with(flags);
            let (owner, _) = game_mount("own.pak", files(&[("m.uasset", &uasset)]));
            let (base, _) = game_mount("base.pak", files(&[(name, &blob)]));
            assert!(decoded_a_mesh(
                &read_mounted(vec![base, owner.clone()], 1).unwrap()
            ));
            assert!(!decoded_a_mesh(&read_mounted(vec![owner], 0).unwrap()));
        }
        logs_assert(lines_carrying("companion served by", "base.pak"));
    }

    #[tracing_test::traced_test]
    #[test]
    fn a_set_bulk_read_error_degrades_the_export() {
        for (name, flags) in BULK {
            let (uasset, blob) = streamed_static_mesh_with(flags);
            let (owner, _) = game_mount("own.pak", files(&[("m.uasset", &uasset)]));
            let reader = BytesReader {
                read_fails: Some(name),
                ..files(&[(name, &blob)])
            };
            let (base, _) = game_mount("base.pak", reader);
            let pkg = read_mounted(vec![base, owner], 1).unwrap();
            assert!(!decoded_a_mesh(&pkg));
        }
        assert!(logs_contain("typed reader failed"));
        assert!(!logs_contain("missing required"));
    }

    #[tracing_test::traced_test]
    #[test]
    fn the_owners_bulk_companion_or_its_error_is_used_first() {
        for (name, flags) in BULK {
            let (uasset, blob) = streamed_static_mesh_with(flags);
            let held = [("m.uasset", &uasset[..]), (name, &blob[..])];
            for owner_fails in [None, Some(name)] {
                let reader = BytesReader {
                    read_fails: owner_fails,
                    ..files(&held)
                };
                let (owner, _) = game_mount("own.pak", reader);
                let (top, top_reader) = foreign();
                let pkg = read_mounted(vec![owner, top], 0).unwrap();
                assert_eq!(decoded_a_mesh(&pkg), owner_fails.is_none());
                top_reader.assert_untouched();
            }
        }
        assert!(logs_contain("typed reader failed"));
        assert!(!logs_contain("missing required"));
    }

    #[test]
    fn the_uasset_comes_from_the_owner_only() {
        let mono = build_minimal_ue4_27().bytes;
        let (base, _) = game_mount("base.pak", files(&[("m.uasset", &mono)]));
        let (top, top_reader) = foreign();
        let (empty, _) = game_mount("empty.pak", files(&[]));
        assert!(read_mounted(vec![base.clone(), top], 0).is_ok());
        top_reader.assert_untouched();
        match read_mounted(vec![base, empty], 1) {
            Err(PaksmithError::EntryNotFound { path }) => assert_eq!(path, "m.uasset"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_path_outside_the_owners_root_is_entry_not_found() {
        let mono = build_minimal_ue4_27().bytes;
        let (owner, reader) = game_mount("own.pak", files(&[("m.uasset", &mono)]));
        let set = Arc::new(MountedSet::new(vec![owner]));
        let outside = "Other/m.uasset";
        let got =
            Package::read_from_mounted_with(&set, &set.mounts()[0], outside, &ReadOptions::new());
        match got {
            Err(PaksmithError::EntryNotFound { path }) => assert_eq!(path, outside),
            other => panic!("{other:?}"),
        }
        assert_eq!(reader.read_paths(), Vec::<String>::new());
    }

    #[test]
    fn derive_companion_path_strips_uasset() {
        assert_eq!(
            derive_companion_path("Game/Weapon/Sword.uasset", ".uexp"),
            "Game/Weapon/Sword.uexp"
        );
    }

    #[test]
    fn derive_companion_path_non_package_appends() {
        assert_eq!(derive_companion_path("Game/raw", ".uexp"), "Game/raw.uexp");
    }

    #[test]
    fn derive_companion_path_strips_uasset_case_insensitive() {
        // See `derive_companion_path` docs for the case-insensitive
        // + stem-case-preserving rationale (issue #374).
        assert_eq!(
            derive_companion_path("Game/Weapon/Sword.UASSET", ".uexp"),
            "Game/Weapon/Sword.uexp"
        );
        assert_eq!(
            derive_companion_path("Game/Weapon/Sword.UAsset", ".ubulk"),
            "Game/Weapon/Sword.ubulk"
        );
    }

    #[test]
    fn derive_companion_path_strips_umap_in_any_case() {
        assert_eq!(
            derive_companion_path("Game/Maps/Arena.umap", ".uexp"),
            "Game/Maps/Arena.uexp"
        );
        assert_eq!(
            derive_companion_path("Game/Maps/Arena.UMap", ".ubulk"),
            "Game/Maps/Arena.ubulk"
        );
    }

    #[test]
    fn derive_companion_path_strips_only_the_last_extension() {
        assert_eq!(
            derive_companion_path("Game/a.umap.uasset", ".uexp"),
            "Game/a.umap.uexp"
        );
        assert_eq!(
            derive_companion_path("Game/a.uasset.umap", ".uexp"),
            "Game/a.uasset.uexp"
        );
    }

    #[test]
    fn a_split_map_reads_the_uexp_named_after_it() {
        let (uasset, uexp) = build_minimal_ue4_27_split();
        let pair = [("m.umap", &uasset[..]), ("m.uexp", &uexp[..])];
        let (mount, reader) = game_mount("base.pak", files(&pair));
        let set = Arc::new(MountedSet::new(vec![mount]));
        let pkg = Package::read_from_mounted_with(
            &set,
            &set.mounts()[0],
            "Game/m.umap",
            &ReadOptions::new(),
        )
        .unwrap();
        assert_eq!(pkg.payloads.len(), 1);
        assert_eq!(reader.read_paths(), ["m.umap", "m.uexp"]);
    }

    #[test]
    fn derive_companion_path_handles_multibyte_at_suffix_boundary() {
        // An attacker-crafted pak entry path can be any valid UTF-8
        // (`FString` decode does not enforce ASCII). The byte index
        // `base.len() - ".uasset".len()` may land inside a multibyte
        // character; the slice `&base[split_at..]` would panic.
        // Verifies the fix uses `str::get(split_at..)` which returns
        // `None` instead, falling through to the no-suffix branch.
        //
        // `"ab😀abcd"` is 10 bytes (`a`, `b`, 4-byte emoji, `a`, `b`,
        // `c`, `d`); `split_at` is 3 for `.uasset` and 5 for `.umap`,
        // both inside the emoji.
        let result = derive_companion_path("ab😀abcd", ".uexp");
        // Either treats as no-match (append) or strip; the function
        // contract is "append" because no package suffix is present
        // at the byte level.
        assert_eq!(result, "ab😀abcd.uexp");
    }

    #[test]
    fn read_from_emits_a_package_read_span() {
        // #665: the parse boundary emits one span, from `read_from_inner` —
        // the shared body every entry point reaches — so the raw-bytes and
        // reader forms are covered alike.
        let pkg = build_minimal_ue4_27();
        let rec = crate::test_spans::SpanRecorder::capture_until(
            || {
                let _ = Package::read_from(&pkg.bytes, None, None, "spans.uasset").expect("parse");
            },
            |r| r.count("package_read") == 1,
        );
        assert_eq!(
            rec.count("package_read"),
            1,
            "parsing a package must emit exactly one package_read span; got {:?}",
            rec.names()
        );
        assert_eq!(
            rec.field("package_read", "asset_path").as_deref(),
            Some("spans.uasset")
        );
        assert_eq!(
            rec.field("package_read", "has_uexp").as_deref(),
            Some("false"),
            "a monolithic parse reports no companion"
        );

        // The OTHER direction, on a real split fixture: without it, hardcoding
        // `has_uexp = false` survives the whole suite and every split-asset
        // parse would silently report no companion stitching — the exact
        // profiling signal #665 exists to provide. Pinned in both directions
        // like `keyed`.
        let (uasset, uexp) = build_minimal_ue4_27_split();
        let rec = crate::test_spans::SpanRecorder::capture_until(
            || {
                let _ = Package::read_from(&uasset, Some(&uexp), None, "split.uasset")
                    .expect("split parse");
            },
            |r| r.count("package_read") == 1,
        );
        assert_eq!(
            rec.field("package_read", "has_uexp").as_deref(),
            Some("true"),
            "a split parse reports its companion — this is what makes the \
             field a stitching signal rather than a constant"
        );
    }

    #[test]
    fn read_from_monolithic_no_uexp_succeeds() {
        // Standard monolithic fixture: payloads live within `bytes`.
        let pkg = build_minimal_ue4_27();
        let result = Package::read_from(&pkg.bytes, None, None, "test.uasset");
        assert!(result.is_ok(), "monolithic parse failed: {result:?}");
    }

    #[test]
    fn read_from_split_with_uexp_succeeds() {
        // Split fixture: header bytes + uexp bytes. Stitch and parse.
        let (uasset, uexp) = build_minimal_ue4_27_split();
        let result = Package::read_from(&uasset, Some(&uexp), None, "test.uasset");
        assert!(result.is_ok(), "split parse failed: {result:?}");
    }

    #[test]
    fn read_from_split_missing_uexp_errors() {
        // Split fixture header with no uexp provided → MissingCompanionFile.
        let (uasset, _uexp) = build_minimal_ue4_27_split();
        let err = Package::read_from(&uasset, None, None, "test.uasset").unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::MissingCompanionFile {
                        kind: CompanionFileKind::Uexp,
                    },
                    ..
                }
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn read_from_monolithic_with_extra_uexp_warns_and_succeeds() {
        // Monolithic fixture (no export needs .uexp) but we pass Some(uexp)
        // anyway. Should warn and succeed (no error).
        let pkg = build_minimal_ue4_27();
        let dummy_uexp: Vec<u8> = vec![0xDE, 0xAD];
        let result = Package::read_from(&pkg.bytes, Some(&dummy_uexp), None, "test.uasset");
        assert!(result.is_ok(), "extra-uexp warn path failed: {result:?}");
    }

    #[test]
    fn round_trip_minimal_ue4_27() {
        let MinimalPackage {
            bytes,
            summary,
            names,
            imports,
            exports,
            payload,
            ..
        } = build_minimal_ue4_27();
        let parsed = Package::read_from(&bytes, None, None, "test.uasset").unwrap();
        assert_eq!(parsed.summary, summary);
        assert_eq!(*parsed.names, names);
        assert_eq!(*parsed.imports, imports);
        assert_eq!(*parsed.exports, exports);
        assert_eq!(parsed.payloads.len(), 1);
        assert_eq!(
            parsed.payloads[0],
            crate::asset::Asset::Generic(PropertyBag::opaque(payload))
        );
    }

    /// Build a minimal `ObjectExport` for the `carve_export_slice`
    /// helper tests below. All fields except `serial_offset` and
    /// `serial_size` are stubbed to neutral / `Null` values — the
    /// helper only inspects offset/size.
    fn make_carve_export(serial_offset: i64, serial_size: i64) -> ObjectExport {
        use crate::asset::package_index::PackageIndex;
        ObjectExport {
            class_index: PackageIndex::Null,
            super_index: PackageIndex::Null,
            template_index: PackageIndex::Null,
            outer_index: PackageIndex::Null,
            object_name: 0,
            object_name_number: 0,
            object_flags: 0,
            serial_offset,
            serial_size,
            forced_export: false,
            not_for_client: false,
            not_for_server: false,
            package_guid: None,
            is_inherited_instance: None,
            package_flags: 0,
            not_always_loaded_for_editor_game: false,
            is_asset: false,
            generate_public_hash: None,
            script_serialization_start_offset: None,
            script_serialization_end_offset: None,
            first_export_dependency: -1,
            serialization_before_serialization_count: 0,
            create_before_serialization_count: 0,
            serialization_before_create_count: 0,
            create_before_create_count: 0,
        }
    }

    /// Direct unit test on `carve_export_slice`'s `end > asset_size`
    /// branch.
    #[test]
    fn carve_export_slice_rejects_offset_plus_size_past_buffer() {
        let bytes = vec![0u8; 100];
        let export = make_carve_export(80, 40); // 80 + 40 = 120 > 100
        let err = carve_export_slice(&bytes, &export, "x.uasset").unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::InvalidOffset {
                        field: AssetWireField::ExportSerialOffset,
                        offset: 80,
                        asset_size: 100,
                    },
                    ..
                }
            ),
            "unexpected error: {err:?}"
        );
    }

    /// Companion to the bounds-past-buffer test: confirms the
    /// `serial_size > MAX_PAYLOAD_BYTES` cap fires on the helper.
    #[test]
    fn carve_export_slice_rejects_serial_size_over_cap() {
        let bytes = vec![0u8; 16];
        #[allow(clippy::cast_possible_wrap)]
        let oversized = (MAX_PAYLOAD_BYTES as i64) + 1;
        let export = make_carve_export(0, oversized);
        let err = carve_export_slice(&bytes, &export, "x.uasset").unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::BoundsExceeded {
                        field: AssetWireField::ExportSerialSize,
                        unit: BoundsUnit::Bytes,
                        ..
                    },
                    ..
                }
            ),
            "unexpected error: {err:?}"
        );
    }

    fn carve_exports(ranges: &[(i64, i64)]) -> ExportTable {
        ExportTable {
            exports: ranges
                .iter()
                .map(|&(offset, size)| make_carve_export(offset, size))
                .collect(),
        }
    }

    fn assert_export_total_exceeded(err: &PaksmithError, total: u64, asset_size: u64) {
        assert!(
            matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::BoundsExceeded {
                        field: AssetWireField::ExportSerialSizeTotal,
                        value,
                        limit,
                        unit: BoundsUnit::Bytes,
                    },
                    ..
                } if *value == total && *limit == asset_size
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    #[should_panic(expected = "unexpected error")]
    fn assert_export_total_exceeded_rejects_another_fault() {
        let err = PaksmithError::AssetParse {
            asset_path: "x.uasset".to_string(),
            fault: AssetParseFault::UnversionedWithoutMappings,
        };
        assert_export_total_exceeded(&err, 1, 1);
    }

    #[test]
    fn export_sizes_may_sum_to_the_asset_length() {
        let bytes = vec![0u8; 100];
        check_export_payload_total(&bytes, &carve_exports(&[(0, 60), (60, 40)]), "x.uasset")
            .unwrap();
    }

    #[test]
    fn export_sizes_summing_past_the_asset_are_refused() {
        let bytes = vec![0u8; 100];
        let err =
            check_export_payload_total(&bytes, &carve_exports(&[(0, 60), (59, 41)]), "x.uasset")
                .unwrap_err();
        assert_export_total_exceeded(&err, 101, 100);
    }

    #[test]
    fn a_range_past_the_asset_keeps_its_own_fault_in_the_total_check() {
        let bytes = vec![0u8; 100];
        let err =
            check_export_payload_total(&bytes, &carve_exports(&[(0, 100), (80, 40)]), "x.uasset")
                .unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::InvalidOffset {
                        field: AssetWireField::ExportSerialOffset,
                        offset: 80,
                        asset_size: 100,
                    },
                    ..
                }
            ),
            "unexpected error: {err:?}"
        );
    }

    const ALIAS_EXPORTS: usize = 8;
    const ALIAS_PAYLOAD: usize = 1024;
    const ALIAS_TOTAL: usize = ALIAS_EXPORTS * ALIAS_PAYLOAD;

    /// Serialize `exports` over the export table already in `bytes`,
    /// returning the table's length.
    fn splice_export_table(
        bytes: &mut [u8],
        summary: &PackageSummary,
        exports: &ExportTable,
    ) -> usize {
        let mut table = Vec::new();
        exports
            .write_to(&mut table, summary.version, summary.package_flags)
            .unwrap();
        let at = usize::try_from(summary.export_offset).unwrap();
        bytes[at..at + table.len()].copy_from_slice(&table);
        table.len()
    }

    /// `ALIAS_EXPORTS` exports of `ALIAS_PAYLOAD` bytes laid out one after
    /// another, or, when `aliased`, every row pointed at the first payload
    /// with the rest cut off.
    fn alias_test_package(package_flags: u32, aliased: bool) -> Vec<u8> {
        let mut spec = MinimalPackageSpec {
            package_flags,
            ..MinimalPackageSpec::default()
        };
        let mut export = spec.exports.exports[0];
        export.serial_size = i64::try_from(ALIAS_PAYLOAD).unwrap();
        spec.exports.exports = vec![export; ALIAS_EXPORTS];
        spec.payloads = vec![vec![0u8; ALIAS_PAYLOAD]; ALIAS_EXPORTS];
        let MinimalPackage {
            mut bytes,
            summary,
            mut exports,
            ..
        } = build_minimal(spec);
        if aliased {
            let first = exports.exports[0].serial_offset;
            for export in &mut exports.exports {
                export.serial_offset = first;
            }
            let _ = splice_export_table(&mut bytes, &summary, &exports);
            bytes.truncate(usize::try_from(first).unwrap() + ALIAS_PAYLOAD);
        }
        bytes
    }

    /// Two `StaticMesh` exports, each streaming one `len`-byte LOD from
    /// its offset in the `.ubulk`.
    fn streamed_meshes(len: usize, offsets: [usize; 2]) -> Vec<u8> {
        use crate::asset::exports::mesh::lod::test_support::{
            SEPARATE_FILE_NO_FIXUP, cooked_static_mesh_ue4_23, non_inlined_lod_ue4_23,
        };
        static_mesh_package(
            offsets
                .iter()
                .map(|&offset| {
                    let lod = non_inlined_lod_ue4_23(SEPARATE_FILE_NO_FIXUP, len, offset);
                    cooked_static_mesh_ue4_23(&[lod])
                })
                .collect(),
        )
    }

    /// Two `StaticMesh` exports, each streaming one LOD from its own region
    /// of the returned `.ubulk`, and the triangle each region holds.
    fn disjoint_streamed_meshes() -> (Vec<u8>, Vec<u8>, [[u16; 3]; 2]) {
        use crate::asset::exports::mesh::lod::test_support::serialize_buffers_blob_ue4_23;
        let triangles = [[0, 1, 2], [2, 1, 0]];
        let blobs = triangles.map(serialize_buffers_blob_ue4_23);
        let len = blobs[0].len();
        (streamed_meshes(len, [0, len]), blobs.concat(), triangles)
    }

    /// Read `bytes` with `ubulk` as its `.ubulk` and no `.uptnl`.
    fn read_with_ubulk(bytes: &[u8], ubulk: Vec<u8>) -> Package {
        Package::read_from_inner(
            bytes,
            None,
            &ReadOptions::new(),
            "m.uasset",
            move || Ok(ubulk.clone()),
            missing_companion_loader(CompanionFileKind::Uptnl, "m.uasset".into()),
        )
        .unwrap()
    }

    /// The shared streamed-mesh fixture decodes with its `.ubulk` and only
    /// with it.
    #[test]
    fn a_streamed_static_mesh_needs_its_ubulk() {
        let (bytes, ubulk) = streamed_static_mesh();
        assert!(decoded_a_mesh(&read_with_ubulk(&bytes, ubulk)));
        assert!(!decoded_a_mesh(&read_with_ubulk(&bytes, Vec::new())));
    }

    /// Streamed static-mesh LODs decode through a full package read: the
    /// eager mesh path resolves each LOD's geometry from its own region of
    /// the `.ubulk`.
    #[test]
    fn streamed_static_mesh_lods_decode_through_a_package_read() {
        let (bytes, ubulk, triangles) = disjoint_streamed_meshes();

        let pkg = read_with_ubulk(&bytes, ubulk);

        assert_eq!(pkg.payloads.len(), 2);
        for (payload, triangle) in pkg.payloads.iter().zip(triangles) {
            let crate::asset::Asset::StaticMesh(mesh) = payload else {
                panic!("expected a static mesh, got {payload:?}");
            };
            let lods = &mesh.render_data.as_ref().unwrap().lods;
            assert_eq!(lods[0].positions.len(), 3);
            assert_eq!(lods[0].indices, triangle.map(u32::from));
        }
    }

    /// In-stream static-mesh LODs decode through a package read: each one
    /// resolves mid-parse from its own export's bytes, at the position the
    /// parser recorded with that export's base, so each mesh keeps its triangle.
    #[test]
    fn in_stream_static_mesh_lods_decode_through_a_package_read() {
        use crate::asset::exports::mesh::lod::test_support::{
            cooked_static_mesh_ue4_23, in_stream_lod_ue4_23, serialize_buffers_blob_ue4_23,
        };
        let triangles = [[0, 1, 2], [2, 1, 0]];
        let lod = |t| in_stream_lod_ue4_23(&serialize_buffers_blob_ue4_23(t));
        let bytes = static_mesh_package(
            triangles
                .map(|t| cooked_static_mesh_ue4_23(&[lod(t)]))
                .to_vec(),
        );

        let pkg = Package::read_from(&bytes, None, None, "m.uasset").unwrap();

        assert_eq!(pkg.payloads.len(), 2);
        for (payload, triangle) in pkg.payloads.iter().zip(triangles) {
            let crate::asset::Asset::StaticMesh(mesh) = payload else {
                panic!("expected a static mesh, got {payload:?}");
            };
            let lods = &mesh.render_data.as_ref().unwrap().lods;
            assert_eq!(lods[0].indices, triangle.map(u32::from));
        }
    }

    /// Every `Package::context` starts a fresh bulk-read ledger, so a
    /// second decode through one reads the regions the first decode read.
    #[test]
    fn a_second_decode_through_a_fresh_context_reads_the_regions_again() {
        let (bytes, ubulk, _) = disjoint_streamed_meshes();
        let pkg = read_with_ubulk(&bytes, ubulk);

        let (again, _) = read_payloads(&bytes, &pkg.exports, &pkg.context(), "m.uasset").unwrap();

        assert_eq!(again.len(), 2);
        for payload in &again {
            assert!(
                matches!(payload, crate::asset::Asset::StaticMesh(_)),
                "got {payload:?}"
            );
        }
    }

    /// Two mesh exports streaming a LOD from one `.ubulk` region decode it
    /// once: the second trips the bulk-read ledger and degrades to its
    /// generic property bag.
    #[test]
    fn mesh_exports_naming_one_ubulk_region_decode_it_once() {
        use crate::asset::exports::mesh::lod::test_support::serialize_buffers_blob_ue4_23;
        let blob = serialize_buffers_blob_ue4_23([0, 1, 2]);
        let bytes = streamed_meshes(blob.len(), [0, 0]);

        let pkg = read_with_ubulk(&bytes, blob);

        let [
            crate::asset::Asset::StaticMesh(mesh),
            crate::asset::Asset::Generic(_),
        ] = pkg.payloads.as_slice()
        else {
            panic!(
                "expected one decoded mesh and one generic fallback, got {:?}",
                pkg.payloads
            );
        };
        assert_eq!(
            mesh.render_data.as_ref().unwrap().lods[0].positions.len(),
            3
        );
    }

    /// A companion that fails to load is loaded once per package, however
    /// many mesh exports stream LODs from it; each export degrades to its
    /// generic property bag unless the fault ends the package read.
    #[test]
    fn a_failed_companion_load_runs_once_across_mesh_exports() {
        use crate::asset::bulk_data::counting_loader;
        use crate::asset::exports::mesh::lod::test_support::{
            OPTIONAL_SEPARATE_FILE_NO_FIXUP, SEPARATE_FILE_NO_FIXUP, cooked_static_mesh_ue4_23,
            non_inlined_lod_ue4_23,
        };
        fn underrun() -> crate::Result<Vec<u8>> {
            Err(PaksmithError::Decompression {
                path: "m.ubulk".into(),
                offset: 0,
                fault: crate::error::DecompressionFault::SizeUnderrun {
                    actual: 1,
                    expected: 2,
                },
            })
        }
        for flags in [SEPARATE_FILE_NO_FIXUP, OPTIONAL_SEPARATE_FILE_NO_FIXUP] {
            let body = cooked_static_mesh_ue4_23(&[non_inlined_lod_ue4_23(flags, 64, 0)]);
            let bytes = static_mesh_package(vec![body.clone(), body]);
            let (ubulk_loads, ubulk) = counting_loader(underrun);
            let (uptnl_loads, uptnl) = counting_loader(underrun);

            let pkg = Package::read_from_inner(
                &bytes,
                None,
                &ReadOptions::new(),
                "m.uasset",
                ubulk,
                uptnl,
            )
            .unwrap();

            assert_eq!(pkg.payloads.len(), 2);
            for payload in &pkg.payloads {
                assert!(
                    matches!(payload, crate::asset::Asset::Generic(_)),
                    "expected a generic fallback, got {payload:?}"
                );
            }
            let loads = |count: &std::sync::atomic::AtomicUsize| {
                count.load(std::sync::atomic::Ordering::SeqCst)
            };
            let optional = flags == OPTIONAL_SEPARATE_FILE_NO_FIXUP;
            assert_eq!(loads(&ubulk_loads), usize::from(!optional));
            assert_eq!(loads(&uptnl_loads), usize::from(optional));
        }
    }

    #[test]
    fn read_from_refuses_export_rows_that_alias_one_payload() {
        let cooked = MinimalPackageSpec::default().package_flags;
        let disjoint = alias_test_package(cooked, false);
        assert_eq!(
            Package::read_from(&disjoint, None, None, "x.uasset")
                .unwrap()
                .payloads
                .len(),
            ALIAS_EXPORTS
        );
        let aliased = alias_test_package(cooked, true);
        let err = Package::read_from(&aliased, None, None, "x.uasset").unwrap_err();
        assert_export_total_exceeded(&err, ALIAS_TOTAL as u64, aliased.len() as u64);
    }

    #[test]
    fn an_ignored_uexp_does_not_raise_the_export_total_limit() {
        let aliased = alias_test_package(MinimalPackageSpec::default().package_flags, true);
        let ignored_uexp = vec![0u8; ALIAS_TOTAL];
        let err = Package::read_from(&aliased, Some(&ignored_uexp), None, "x.uasset").unwrap_err();
        assert_export_total_exceeded(&err, ALIAS_TOTAL as u64, aliased.len() as u64);
    }

    #[test]
    fn the_export_total_is_checked_before_the_unversioned_branch() {
        let flags = MinimalPackageSpec::default().package_flags | PKG_UNVERSIONED_PROPERTIES;
        let disjoint = alias_test_package(flags, false);
        assert!(matches!(
            Package::read_from(&disjoint, None, None, "x.uasset"),
            Err(PaksmithError::AssetParse {
                fault: AssetParseFault::UnversionedWithoutMappings,
                ..
            })
        ));
        let aliased = alias_test_package(flags, true);
        let err = Package::read_from(&aliased, None, None, "x.uasset").unwrap_err();
        assert_export_total_exceeded(&err, ALIAS_TOTAL as u64, aliased.len() as u64);
    }

    /// A `.uasset` longer than its header plus a short `.uexp`: the
    /// split mismatch is reported, not the range the short `.uexp`
    /// leaves out of bounds.
    #[test]
    fn split_size_mismatch_is_reported_before_the_export_ranges() {
        let pkg = build_minimal_ue4_27();
        let split_at = usize::try_from(pkg.summary.total_header_size).unwrap();
        let mut uasset = pkg.bytes[..split_at].to_vec();
        uasset.extend_from_slice(&[0u8; 8]);
        let uexp = &pkg.bytes[split_at..split_at + 4];
        let err = Package::read_from(&uasset, Some(uexp), None, "test.uasset").unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::SplitAssetSizeMismatch { .. },
                    ..
                }
            ),
            "expected SplitAssetSizeMismatch; got {err:?}"
        );
    }

    #[test]
    fn rejects_export_payload_past_eof() {
        // Phase 2e: with the companion-file detection in place, a
        // monolithic-shape truncated asset trips `MissingCompanionFile`
        // first (any payload extending past `uasset.len()` is now
        // treated as a split-asset hint). Split the fixture into header
        // + truncated uexp so companion detection sees the uexp and the
        // per-export range check fires on the stitched length.
        let pkg = build_minimal_ue4_27();
        #[allow(
            clippy::cast_sign_loss,
            reason = "total_header_size is non-negative by construction"
        )]
        let split_at = pkg.summary.total_header_size as usize;
        let uasset = pkg.bytes[..split_at].to_vec();
        let mut uexp = pkg.bytes[split_at..].to_vec();
        // Truncate 8 bytes off the end of the payload region so the
        // stitched buffer is short of what the export table claims.
        uexp.truncate(uexp.len() - 8);
        let err = Package::read_from(&uasset, Some(&uexp), None, "test.uasset").unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::InvalidOffset {
                        field: AssetWireField::ExportSerialOffset,
                        ..
                    },
                    ..
                }
            ),
            "expected InvalidOffset(ExportSerialOffset); got {err:?}"
        );
    }

    #[test]
    // MAX_PAYLOAD_BYTES (256 MiB) + 1 fits comfortably in i64.
    #[allow(clippy::cast_possible_wrap)]
    fn rejects_export_payload_exceeding_max_payload_bytes() {
        // Defense-in-depth: a single export claiming a payload larger
        // than MAX_PAYLOAD_BYTES is rejected at the cap check before
        // any byte read or allocation. The synthesized bytes are tiny
        // (no 256 MiB allocation needed) because the check fires on
        // the wire-claimed `serial_size`, not on the asset's actual
        // length.
        //
        // Phase 2e: with companion detection, a 256-MiB `serial_size`
        // also pushes `end > uasset.len()` and trips
        // `MissingCompanionFile` first when fed as a monolithic blob.
        // Split into header + tiny-uexp so detection is satisfied and
        // the per-export `MAX_PAYLOAD_BYTES` check applies.
        use crate::asset::export_table::EXPORT_RECORD_SIZE_UE4_27;

        let MinimalPackage {
            mut bytes,
            mut exports,
            summary,
            ..
        } = build_minimal_ue4_27();
        // Push the wire-claimed size one byte past the cap. The
        // serial_offset stays valid (still points at end-of-header);
        // the cap check fires before the offset+size bounds check.
        exports.exports[0].serial_size = MAX_PAYLOAD_BYTES as i64 + 1;
        assert_eq!(
            splice_export_table(&mut bytes, &summary, &exports),
            EXPORT_RECORD_SIZE_UE4_27
        );

        #[allow(
            clippy::cast_sign_loss,
            reason = "total_header_size is non-negative by construction"
        )]
        let split_at = summary.total_header_size as usize;
        let uasset = bytes[..split_at].to_vec();
        let uexp = bytes[split_at..].to_vec();

        let err = Package::read_from(&uasset, Some(&uexp), None, "test.uasset").unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::BoundsExceeded {
                        field: AssetWireField::ExportSerialSize,
                        unit: BoundsUnit::Bytes,
                        ..
                    },
                    ..
                }
            ),
            "expected BoundsExceeded(ExportSerialSize); got {err:?}"
        );
    }

    #[test]
    fn context_clones_cheaply() {
        let MinimalPackage { bytes, .. } = build_minimal_ue4_27();
        let pkg = Package::read_from(&bytes, None, None, "test.uasset").unwrap();
        let ctx_a = pkg.context();
        let ctx_b = ctx_a.clone();
        assert!(Arc::ptr_eq(&ctx_a.names, &ctx_b.names));
    }

    /// Pins issue #369's `context()` contract: two separate
    /// `pkg.context()` calls (not `.clone()` of a single context)
    /// return `Arc::ptr_eq`-equal tables — refcount-shared with the
    /// `Arc<NameTable>`/`Arc<ImportTable>`/`Arc<ExportTable>` stored
    /// on `Package`, NOT deep-cloned per call. A regression that
    /// re-introduces `Arc::new((*self.names).clone())` would type-
    /// check and pass `context_clones_cheaply` (which only exercises
    /// the `Arc::clone` of a single ctx); this test fails on it.
    #[test]
    fn two_context_calls_share_arc_tables() {
        let MinimalPackage { bytes, .. } = build_minimal_ue4_27();
        let pkg = Package::read_from(&bytes, None, None, "test.uasset").unwrap();
        let ctx_a = pkg.context();
        let ctx_b = pkg.context();
        assert!(
            Arc::ptr_eq(&ctx_a.names, &ctx_b.names),
            "names: two context() calls must share the Arc, not deep-clone"
        );
        assert!(
            Arc::ptr_eq(&ctx_a.imports, &ctx_b.imports),
            "imports: two context() calls must share the Arc, not deep-clone"
        );
        assert!(
            Arc::ptr_eq(&ctx_a.exports, &ctx_b.exports),
            "exports: two context() calls must share the Arc, not deep-clone"
        );
    }

    #[test]
    fn context_preserves_mappings_passed_to_read_from() {
        // Phase 3+ format handlers reconstruct an `AssetContext` from
        // a parsed `Package` to drive secondary decode passes. The
        // mappings supplied to `Package::read_from` must persist —
        // dropping them would silently misparse unversioned assets
        // downstream.
        use crate::testing::usmap::build_minimal_usmap_bytes;
        let usmap = Arc::new(Usmap::from_bytes(&build_minimal_usmap_bytes()).expect("Usmap parse"));
        let MinimalPackage { bytes, .. } = build_minimal_ue4_27();
        let pkg = Package::read_from(&bytes, None, Some(&usmap), "test.uasset").unwrap();
        let ctx = pkg.context();
        assert!(
            ctx.mappings.is_some(),
            "mappings supplied to read_from must survive into context()"
        );
        // Pointer-equality on the second clone: the stored Arc<Usmap>
        // is reused, not deep-cloned per context() call.
        let ctx_b = pkg.context();
        let (a, b) = (
            ctx.mappings.as_ref().unwrap(),
            ctx_b.mappings.as_ref().unwrap(),
        );
        assert!(
            Arc::ptr_eq(a, b),
            "two context() calls must share the same Arc<Usmap>"
        );
    }

    #[test]
    fn serialize_emits_per_export_asset_wrapper_with_externally_tagged_generic() {
        // Phase 3 deliverable JSON shape: each export carries its own
        // `asset` field rendering the typed Asset variant under an
        // externally-tagged shape. For the minimal fixture's 0xAA
        // bytes (which trigger negative-FName rejection in
        // read_properties → Opaque fallback), the per-export field
        // is `"asset": {"Generic": {"kind": "opaque", "bytes": 16}}`.
        // Pinned so a future Serialize refactor can't silently
        // regress the Phase-3 contract.
        let MinimalPackage { bytes, .. } = build_minimal_ue4_27();
        let pkg = Package::read_from(&bytes, None, None, "test.uasset").unwrap();
        let json = serde_json::to_string(&pkg).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        // Top-level scalar removed (Phase 2b guarantee, still holds).
        assert!(
            parsed.get("payload_bytes").is_none(),
            "top-level payload_bytes must not be emitted; got: {json}"
        );
        // Top-level payloads array still absent (Phase 2a guarantee).
        assert!(
            parsed.get("payloads").is_none(),
            "top-level payloads array must not be emitted; got: {json}"
        );
        // Per-export `asset` field present (Phase 3 shape).
        assert!(
            parsed["exports"][0].get("asset").is_some(),
            "per-export asset must be present; got: {json}"
        );
        // Externally-tagged Generic with inner PropertyBag::Opaque.
        assert_eq!(
            parsed["exports"][0]["asset"]["Generic"]["kind"], "opaque",
            "expected per-export asset.Generic.kind = 'opaque'; got: {json}"
        );
        assert_eq!(
            parsed["exports"][0]["asset"]["Generic"]["bytes"], 16,
            "expected per-export asset.Generic.bytes = 16; got: {json}"
        );
    }

    #[test]
    fn serialize_resolves_fname_references_in_imports_and_exports() {
        // Phase 2a follow-up: the package-level Serialize emits
        // resolved FName strings for imports/exports (matching the
        // plan's Deliverable example), distinct from the type-level
        // Serialize impls which emit raw u32 indices for debugging
        // an isolated record.
        //
        // The minimal UE4.27 fixture has names = ["/Script/CoreUObject",
        // "Package", "Default__Object"]; its single import points
        // class_package=0, class_name=1, object_name=2 → resolved
        // strings below.
        let MinimalPackage { bytes, .. } = build_minimal_ue4_27();
        let pkg = Package::read_from(&bytes, None, None, "test.uasset").unwrap();
        let json = serde_json::to_string(&pkg).unwrap();

        // Resolved import — bare strings, no raw `class_package_name:0`
        // / `class_package_number:0` field pair.
        assert!(
            json.contains(r#""class_package":"/Script/CoreUObject""#),
            "got: {json}"
        );
        assert!(json.contains(r#""class_name":"Package""#), "got: {json}");
        assert!(
            json.contains(r#""object_name":"Default__Object""#),
            "got: {json}"
        );
        assert!(
            !json.contains(r#""class_package_name":"#),
            "raw index field must not leak into package-level JSON; got: {json}"
        );
        assert!(
            !json.contains(r#""class_package_number":"#),
            "raw number field must not leak into package-level JSON; got: {json}"
        );
        assert!(
            !json.contains(r#""object_name_number":"#),
            "raw number field must not leak into package-level JSON; got: {json}"
        );
    }

    // Phase 3b Task 6: storage-shape + accessor coverage for the
    // `bulk_data` map and `resolver` field on `Package`. The 3e/3g/3h
    // typed-reader sites that actually populate the map land later;
    // these tests pin the shape so the resolver + cap-enforcement +
    // OnceLock caching all behave as the plan describes BEFORE the
    // downstream sub-phases consume the surface.

    #[test]
    fn read_from_initializes_empty_bulk_data_and_resolver() {
        // Phase 3b ships the storage shape empty; 3e/3g/3h drive the
        // typed-reader dispatch sites to populate per-export records.
        let pkg = build_minimal_ue4_27();
        let parsed = Package::read_from(&pkg.bytes, None, None, "test.uasset").unwrap();
        assert!(
            parsed.bulk_data.is_empty(),
            "bulk_data must be empty on read_from"
        );
        // Resolver is constructed — `Arc::strong_count >= 1` and the
        // stitched-buffer accessor (via Debug) confirms it holds the
        // input bytes.
        let dbg = format!("{:?}", parsed.resolver);
        assert!(
            dbg.contains("BulkDataResolver"),
            "resolver Debug rendering missing; got: {dbg}"
        );
    }

    #[test]
    fn resolve_bulk_for_export_returns_empty_for_unregistered_index() {
        // Missing key → empty slice, not an error. 3e/3g/3h's
        // typed readers only call `insert_bulk_records` for the
        // export indices that actually carry FByteBulkData records;
        // any other export must resolve to the empty slice.
        let pkg = build_minimal_ue4_27();
        let parsed = Package::read_from(&pkg.bytes, None, None, "test.uasset").unwrap();
        let bulk = parsed.resolve_bulk_for_export(0).unwrap();
        assert!(bulk.is_empty());
        // Out-of-range indices are also empty (not an error — the
        // accessor is forgiving since `HashMap::get(&k)` returns
        // `None` for any unregistered key).
        let bulk_oob = parsed.resolve_bulk_for_export(9_999).unwrap();
        assert!(bulk_oob.is_empty());
    }

    #[test]
    fn insert_bulk_records_empty_is_noop() {
        // Empty Vec into a fresh slot: no HashMap entry. Matches the
        // contract that "no records" and "no entry" are observably
        // equivalent.
        let pkg = build_minimal_ue4_27();
        let mut parsed = Package::read_from(&pkg.bytes, None, None, "test.uasset").unwrap();
        parsed.insert_bulk_records(0, Vec::new()).unwrap();
        assert!(
            parsed.bulk_data.is_empty(),
            "empty insert must not create a HashMap entry"
        );
        assert!(parsed.resolve_bulk_for_export(0).unwrap().is_empty());
    }

    #[test]
    fn insert_bulk_records_empty_removes_prior_records() {
        // Contract: "no records present == no entry". An empty
        // re-insert after a non-empty one must REMOVE the prior
        // records, not silently preserve them — otherwise the
        // documented invariant breaks and `resolve_bulk_for_export`
        // would re-surface stale payload bytes from the prior parse.
        let pkg = build_minimal_ue4_27();
        let mut parsed = Package::read_from(&pkg.bytes, None, None, "test.uasset").unwrap();
        let records = vec![FByteBulkData {
            flags: crate::asset::bulk_data::BulkDataFlags::from(0u32),
            element_count: 0,
            size_on_disk: 0,
            offset_in_file: 0,
            in_stream_offset: None,
        }];
        parsed.insert_bulk_records(3, records).unwrap();
        assert!(parsed.bulk_data.contains_key(&3));
        parsed.insert_bulk_records(3, Vec::new()).unwrap();
        assert!(
            !parsed.bulk_data.contains_key(&3),
            "empty re-insert must remove the prior entry to preserve the no-records==no-entry invariant"
        );
        assert!(parsed.resolve_bulk_for_export(3).unwrap().is_empty());
    }

    #[test]
    fn insert_bulk_records_over_cap_rejected() {
        // Defensive cap at the insertion boundary — the plan's
        // Design Decision #15. Even though the per-record cap also
        // exists in the typed-reader sites, any future class that
        // routes through `insert_bulk_records` is gated here too.
        let pkg = build_minimal_ue4_27();
        let mut parsed = Package::read_from(&pkg.bytes, None, None, "test.uasset").unwrap();

        // Construct (MAX + 1) trivially-zero records. The cap-check
        // fires on `len()` — record content is irrelevant.
        let oversized = vec![
            FByteBulkData {
                flags: crate::asset::bulk_data::BulkDataFlags::from(0u32),
                element_count: 0,
                size_on_disk: 0,
                offset_in_file: 0,
                in_stream_offset: None,
            };
            MAX_BULK_DATA_RECORDS_PER_EXPORT + 1
        ];
        let err = parsed.insert_bulk_records(7, oversized).unwrap_err();
        match err {
            PaksmithError::AssetParse {
                fault: AssetParseFault::BulkDataRecordsExceeded { count, cap },
                ..
            } => {
                assert_eq!(count, MAX_BULK_DATA_RECORDS_PER_EXPORT + 1);
                assert_eq!(cap, MAX_BULK_DATA_RECORDS_PER_EXPORT);
            }
            other => panic!("expected BulkDataRecordsExceeded, got {other:?}"),
        }
        // Rejected insert must not partially populate the map.
        assert!(!parsed.bulk_data.contains_key(&7));
    }

    #[test]
    fn insert_bulk_records_at_cap_accepted() {
        // Boundary test: exactly MAX records is OK; only MAX + 1
        // is rejected. Pinpoints the `<=` vs `<` boundary against
        // off-by-one mutations.
        let pkg = build_minimal_ue4_27();
        let mut parsed = Package::read_from(&pkg.bytes, None, None, "test.uasset").unwrap();
        let at_cap = vec![
            FByteBulkData {
                flags: crate::asset::bulk_data::BulkDataFlags::from(0u32),
                element_count: 0,
                size_on_disk: 0,
                offset_in_file: 0,
                in_stream_offset: None,
            };
            MAX_BULK_DATA_RECORDS_PER_EXPORT
        ];
        parsed.insert_bulk_records(2, at_cap).unwrap();
        assert!(parsed.bulk_data.contains_key(&2));
        assert_eq!(
            parsed.bulk_data.get(&2).unwrap().0.len(),
            MAX_BULK_DATA_RECORDS_PER_EXPORT
        );
    }

    #[test]
    fn insert_bulk_records_for_test_mirrors_pub_crate_path() {
        // Phase 3b Task 7: pin the `__test_utils`-gated public
        // accessor against a `Ok(())` whole-function mutant. The
        // wrapper delegates verbatim to `insert_bulk_records`, so
        // any mutation that no-ops the delegate would lose the
        // HashMap mutation that this assertion observes. The
        // out-of-crate integration tests in `paksmith-core-tests`
        // also call this accessor but cargo-mutants only runs the
        // own-crate test binary, so this inline pin is required.
        let pkg = build_minimal_ue4_27();
        let mut parsed = Package::read_from(&pkg.bytes, None, None, "test.uasset").unwrap();
        let records = vec![FByteBulkData {
            flags: crate::asset::bulk_data::BulkDataFlags::from(0u32),
            element_count: 0,
            size_on_disk: 0,
            offset_in_file: 0,
            in_stream_offset: None,
        }];
        parsed.insert_bulk_records_for_test(5, records).unwrap();
        assert!(
            parsed.bulk_data.contains_key(&5),
            "insert_bulk_records_for_test must populate bulk_data identically to the pub(crate) path"
        );
        assert_eq!(parsed.bulk_data.get(&5).unwrap().0.len(), 1);
        // Mirror the empty-removes-prior invariant too.
        parsed.insert_bulk_records_for_test(5, Vec::new()).unwrap();
        assert!(
            !parsed.bulk_data.contains_key(&5),
            "empty insert via test accessor must remove the prior entry (delegated semantics)"
        );
    }

    #[test]
    fn check_uexp_size_at_cap_accepted() {
        // Boundary: exactly MAX_UEXP_SIZE is OK. Pins the `<=`
        // semantics — kills the `> with ==` cargo-mutants mutant
        // (which would make EQUAL trigger the rejection).
        check_uexp_size(MAX_UEXP_SIZE, "test.uasset").unwrap();
    }

    #[test]
    fn check_uexp_size_at_zero_accepted() {
        // Trivial accept boundary — pins that the bare 0 case
        // doesn't trip any sign-related mutation.
        check_uexp_size(0, "test.uasset").unwrap();
    }

    #[test]
    fn check_uexp_size_above_cap_rejected() {
        // Boundary: MAX_UEXP_SIZE + 1 is rejected. Kills the
        // `> with >=` mutant — the mutated check would still fire
        // for `>=`, but combined with `at_cap_accepted` it pins the
        // exact `>` semantics.
        let err = check_uexp_size(MAX_UEXP_SIZE + 1, "test.uasset").unwrap_err();
        match err {
            PaksmithError::AssetParse {
                fault:
                    AssetParseFault::BoundsExceeded {
                        field: AssetWireField::UexpSize,
                        value,
                        limit,
                        unit: BoundsUnit::Bytes,
                    },
                ..
            } => {
                assert_eq!(value, MAX_UEXP_SIZE as u64 + 1);
                assert_eq!(limit, MAX_UEXP_SIZE as u64);
            }
            other => panic!("expected BoundsExceeded(UexpSize), got {other:?}"),
        }
    }

    #[test]
    fn resolve_bulk_for_export_propagates_per_record_error() {
        // Pins that `resolve_bulk_for_export` actually walks records
        // and propagates per-record resolver errors — closes the
        // cargo-mutants gap where the whole function body could be
        // replaced with `Ok(&[])` and tests still passed.
        //
        // A streaming-tier record whose `.ubulk` loader fires
        // MissingCompanionFile, so the resolver's per-record
        // resolve() surfaces the typed fault.
        let pkg = build_minimal_ue4_27();
        let (loads, ubulk) = crate::asset::bulk_data::counting_loader(missing_companion_loader(
            CompanionFileKind::Ubulk,
            "test.uasset".into(),
        ));
        let mut parsed = Package::read_from_inner(
            &pkg.bytes,
            None,
            &ReadOptions::new(),
            "test.uasset",
            ubulk,
            missing_companion_loader(CompanionFileKind::Uptnl, "test.uasset".into()),
        )
        .unwrap();
        let streaming_record = FByteBulkData {
            flags: crate::asset::bulk_data::BulkDataFlags::from(
                crate::asset::bulk_data::FLAG_PAYLOAD_IN_SEPARATE_FILE,
            ),
            element_count: 8,
            size_on_disk: 8,
            offset_in_file: 0,
            in_stream_offset: None,
        };
        parsed
            .insert_bulk_records(0, vec![streaming_record])
            .unwrap();
        let err = parsed.resolve_bulk_for_export(0).unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::MissingCompanionFile {
                        kind: CompanionFileKind::Ubulk,
                    },
                    ..
                }
            ),
            "expected MissingCompanionFile(Ubulk), got {err:?}"
        );
        // The export caches no failure, and the resolver reports the
        // companion failure again without loading it again.
        let err2 = parsed.resolve_bulk_for_export(0).unwrap_err();
        assert!(
            matches!(
                err2,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::MissingCompanionFile { .. },
                    ..
                }
            ),
            "second call must also error; got {err2:?}"
        );
        assert_eq!(err2.to_string(), err.to_string());
        assert_eq!(loads.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// The seed leaves exactly the two resolving records' 24 bytes, so a
    /// charge the failing call kept would trip the budget on the next call.
    #[test]
    fn resolve_bulk_for_export_refunds_the_records_before_a_failure() {
        use crate::asset::bulk_data::{
            BulkDataFlags, FLAG_NO_OFFSET_FIXUP, FLAG_PAYLOAD_AT_END_OF_FILE,
            FLAG_PAYLOAD_IN_SEPARATE_FILE, MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE,
        };
        let mut parsed =
            Package::read_from(&build_minimal_ue4_27().bytes, None, None, "test.uasset").unwrap();
        let inline = BulkDataFlags::from(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_NO_OFFSET_FIXUP);
        let streaming = BulkDataFlags::from(FLAG_PAYLOAD_IN_SEPARATE_FILE);
        parsed
            .insert_bulk_records(
                0,
                vec![
                    FByteBulkData::for_test(inline, 8, 8, 0),
                    FByteBulkData::for_test(inline, 16, 16, 8),
                    FByteBulkData::for_test(streaming, 8, 8, 0),
                ],
            )
            .unwrap();
        let seed = MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE - 24;
        parsed.resolver.set_bytes_resolved_for_test(seed);
        for call in 0..2 {
            let err = parsed.resolve_bulk_for_export(0).unwrap_err();
            assert!(
                matches!(
                    err,
                    PaksmithError::AssetParse {
                        fault: AssetParseFault::MissingCompanionFile {
                            kind: CompanionFileKind::Ubulk,
                        },
                        ..
                    }
                ),
                "call {call}: expected MissingCompanionFile(Ubulk), got {err:?}"
            );
            let charged = parsed.resolver.bytes_resolved_for_test();
            assert_eq!(charged, seed, "call {call}");
        }
    }

    /// An in-stream mip resolves where the parser read it, not at its stored or slice offset.
    #[test]
    fn an_in_stream_mip_resolves_from_where_the_parser_drained_it() {
        use crate::testing::uasset::{
            build_minimal_with_texture_class, cooked_in_stream_mip_texture2d_body,
        };
        let payload: Vec<u8> = (0xA0..0xB0).collect();
        let body = cooked_in_stream_mip_texture2d_body(&payload);
        let pkg = build_minimal_with_texture_class("Texture2D", body);
        let parsed = Package::read_from(&pkg.bytes, None, None, "t.uasset").unwrap();
        let at = pkg.bytes.windows(16).position(|w| w == payload).unwrap() as u64;
        let bulk = parsed.resolve_bulk_for_export(1).unwrap();
        assert_eq!(bulk[0].record.in_stream_offset, Some(at));
        assert_eq!(bulk[0].bytes, payload);
    }

    /// Two records naming the whole buffer trip at the second and give back
    /// the first's claim. Each call charges its own ledger: call 2 trips at
    /// the same total, and two more slots' single copies both resolve.
    #[test]
    fn records_naming_one_region_trip_the_export_ledger() {
        use crate::asset::bulk_data::{
            BulkDataFlags, BulkDataTier, FLAG_NO_OFFSET_FIXUP, FLAG_PAYLOAD_AT_END_OF_FILE,
        };
        let bytes = build_minimal_ue4_27().bytes;
        let len = bytes.len() as u64;
        let mut parsed = Package::read_from(&bytes, None, None, "test.uasset").unwrap();
        let inline = BulkDataFlags::from(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_NO_OFFSET_FIXUP);
        let whole = FByteBulkData::for_test(inline, i64::try_from(len).unwrap(), len, 0);
        parsed
            .insert_bulk_records(0, vec![whole.clone(), whole.clone()])
            .unwrap();
        parsed.insert_bulk_records(1, vec![whole.clone()]).unwrap();
        parsed.insert_bulk_records(2, vec![whole]).unwrap();
        let expected = AssetParseFault::BulkDataExportReadsExceedSource {
            tier: BulkDataTier::Inline,
            charged: 2 * len,
            source_len: len,
        };
        for call in 0..2 {
            match parsed.resolve_bulk_for_export(0) {
                Err(PaksmithError::AssetParse { fault, .. }) => assert_eq!(fault, expected),
                other => panic!("call {call}: expected {expected:?}, got {other:?}"),
            }
            let charged = parsed.resolver.bytes_resolved_for_test();
            assert_eq!(charged, 0, "call {call}");
        }
        assert_eq!(parsed.resolve_bulk_for_export(1).unwrap()[0].bytes, bytes);
        assert_eq!(parsed.resolve_bulk_for_export(2).unwrap()[0].bytes, bytes);
    }

    #[test]
    fn package_is_clone_and_resolver_shared_via_arc() {
        // `Package: Clone` is load-bearing for the GUI (Phase 7
        // event-loop ticks clone Packages across thread boundaries).
        // The resolver must be `Arc`-shared, NOT deep-copied, or
        // each clone's fresh `bytes_resolved` counter would
        // effectively multiply the 16 GiB cap.
        let pkg = build_minimal_ue4_27();
        let parsed = Package::read_from(&pkg.bytes, None, None, "test.uasset").unwrap();
        let cloned = parsed.clone();
        assert!(
            Arc::ptr_eq(&parsed.resolver, &cloned.resolver),
            "Package::clone must share the resolver via Arc, not deep-copy"
        );
    }
}
