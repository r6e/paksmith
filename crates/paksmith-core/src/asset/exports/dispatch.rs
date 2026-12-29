//! Class-name → [`TypedReader`] dispatch: each entry is a reader fn and
//! whether it is opened to unversioned bodies.
//!
//! An export whose class has no entry falls through to the generic
//! property-bag parse. Phase 3d-3h add the known typed classes by
//! extending [`class_dispatch_init`].
//!
//! Why a function-pointer table (not an enum)? Direct
//! `&'static str → TypedReader` dispatch means each sub-phase adds one
//! entry whose fn constructs its typed `Asset::*` variant directly: no
//! intermediate discriminator enum, no per-sub-phase match-arm widening
//! in `read_payloads`. See master plan §"Naming convention" for the
//! broader `asset/exports/` vs `export/` distinction.

use std::collections::HashMap;
use std::sync::OnceLock;

use crate::asset::bulk_data::FByteBulkData;
use crate::asset::name_registry::NameRegistry;
use crate::asset::property::source::PropertySource;
use crate::asset::{Asset, AssetContext};

/// Signature for a typed-export reader. Each sub-phase's reader-fn
/// takes the export's serialized payload bytes (the slice carved
/// from `bytes` by `Package::read_from`'s `carve_export_slice`
/// helper), the [`PropertySource`] its property blocks are read
/// through (tagged from `read_payloads`, unversioned from
/// `read_unversioned_payloads`), the parsing context, and the asset
/// path (for error reporting).
///
/// Returns a tuple of the typed [`Asset`] variant for the class
/// PLUS the [`FByteBulkData`] records the reader collected during
/// parse. Most readers collect zero records (DataTable, generic
/// property bag) and return `Vec::new()`; texture / mesh / audio
/// readers populate the vec during parse so the dispatcher can
/// drive `Package::insert_bulk_records` at the boundary (Phase 3b).
///
/// **Why the tuple return?** Typed readers parse `FByteBulkData`
/// metadata records mid-parse (e.g. per-mip records in
/// `Texture2D`). Those records need to land in `Package::bulk_data`
/// so 3b's lazy resolver can materialize bytes on demand. Both
/// dispatch sites (`read_payloads` and `read_unversioned_payloads`)
/// hand them to `Package::read_from`, the natural owner of
/// `&mut Package`, which drives the `insert_bulk_records` insertion.
/// Routing records through the reader's return value keeps the reader a
/// pure function (bytes in, structured data out) — it doesn't need
/// `&mut Package` access at all.
pub(crate) type TypedReaderFn = fn(
    payload: &[u8],
    source: &mut PropertySource<'_, '_>,
    ctx: &AssetContext,
    asset_path: &str,
) -> crate::Result<(Asset, Vec<FByteBulkData>)>;

/// A class's typed reader, and whether it reads unversioned bodies too.
/// A reader not yet opened to them leaves an unversioned export of its
/// class to the generic walk. Open a reader only once every property
/// block it reads, past the head too, goes through its `source`: the
/// fallback catches an `Err`, never a misparse that returns `Ok`.
#[derive(Clone, Copy)]
pub(crate) struct TypedReader {
    read: TypedReaderFn,
    unversioned: bool,
}

impl TypedReader {
    /// `read`, for tagged bodies only: the start for a new reader, until
    /// every property block past its head goes through `PropertySource`.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "every registered reader is opened")
    )]
    pub(crate) const fn tagged(read: TypedReaderFn) -> Self {
        Self {
            read,
            unversioned: false,
        }
    }

    /// `read`, for unversioned bodies too.
    pub(crate) const fn opened(read: TypedReaderFn) -> Self {
        Self {
            read,
            unversioned: true,
        }
    }

    /// The reader, for a tagged body.
    pub(crate) fn tagged_read(&self) -> TypedReaderFn {
        self.read
    }

    /// The reader, when it reads unversioned bodies.
    pub(crate) fn unversioned_read(&self) -> Option<TypedReaderFn> {
        self.unversioned.then_some(self.read)
    }
}

/// Returns the lazily-initialized class-name dispatch table.
///
/// Keys are interned engine class names (e.g. `"Texture2D"`,
/// `"StaticMesh"`, `"DataTable"`). A class name absent from the map
/// = no typed reader registered = `read_payloads` and
/// `read_unversioned_payloads` fall through to the generic
/// property-bag path.
pub(crate) fn class_dispatch() -> &'static NameRegistry<TypedReader> {
    static TABLE: OnceLock<NameRegistry<TypedReader>> = OnceLock::new();
    TABLE.get_or_init(|| NameRegistry::new(class_dispatch_init()))
}

fn class_dispatch_init() -> HashMap<&'static str, TypedReader> {
    let mut table: HashMap<&'static str, TypedReader> = HashMap::new();

    // Phase 3d: UDataTable. `CompositeDataTable` shares the identical
    // on-disk wire shape for standard (non-game-specific) builds — its
    // `Deserialize` calls `base.Deserialize` with no extra pre-reads
    // (see docs/formats/data/data-table.md §UCompositeDataTable) — so
    // both class names route through the same row-parser. Its rows are
    // struct-fallback bodies, read through the property source.
    let _ = table.insert(
        "DataTable",
        TypedReader::opened(crate::asset::exports::data_table::read_typed),
    );
    let _ = table.insert(
        "CompositeDataTable",
        TypedReader::opened(crate::asset::exports::data_table::read_typed),
    );

    // Phase 3e: UTexture2D. Its properties (tagged or unversioned), its
    // FTexturePlatformData and its per-mip and virtual-texture bulk
    // records.
    let _ = table.insert(
        "Texture2D",
        TypedReader::opened(crate::asset::exports::texture::texture2d::read_typed),
    );

    // #648: the three multidim texture classes. They share UTexture2D's
    // wire shape (same segment-2 entry minus the UE 5.3+ bSerializeMipData
    // flag, same FTexturePlatformData) and produce the same
    // `Asset::Texture2D` variant, tagged via `Texture2DData::kind` so the
    // export layer can slice faces/layers/depth. `TextureCubeArray` is out
    // of scope (pinned as a dispatch miss in the tests below).
    let _ = table.insert(
        "TextureCube",
        TypedReader::opened(crate::asset::exports::texture::texture2d::read_typed_cube),
    );
    let _ = table.insert(
        "Texture2DArray",
        TypedReader::opened(crate::asset::exports::texture::texture2d::read_typed_array),
    );
    let _ = table.insert(
        "VolumeTexture",
        TypedReader::opened(crate::asset::exports::texture::texture2d::read_typed_volume),
    );

    // Phase 3f: USoundWave. Parses its properties (tagged or unversioned),
    // the object-GUID tail, the binary header, the UE 5.4+ cooked cue points
    // (through the property source) and the platform data, whose per-codec
    // buffers or streamed chunks are its bulk records.
    let _ = table.insert(
        "SoundWave",
        TypedReader::opened(crate::asset::exports::audio::sound_wave::read_typed),
    );

    // Phase 3g: UStaticMesh. Parses segment 1 (tagged or unversioned
    // properties + the object-GUID tail), the full `UStaticMesh.Deserialize`
    // chain (strip flags, `bCooked`, `BodySetup`, `NavCollision`,
    // `LightingGuid`, `Sockets`), and the `bCooked`-gated
    // `FStaticMeshRenderData` geometry (per-LOD vertex / index buffers) into
    // `StaticMeshData`. The inlined geometry carries its buffers
    // in-stream, so the typed reader collects no separate bulk-data records.
    let _ = table.insert(
        "StaticMesh",
        TypedReader::opened(crate::asset::exports::mesh::static_mesh::read_typed),
    );

    // Phase 3h: USkeletalMesh. Its properties (tagged or unversioned) and the
    // object-GUID tail, the `USkeletalMesh.Deserialize` prefix and the cooked
    // LODs' skin geometry. The typed reader collects no bulk-data records.
    let _ = table.insert(
        "SkeletalMesh",
        TypedReader::opened(crate::asset::exports::mesh::skeletal_mesh::read_typed),
    );

    // Each `read_typed` constructs the typed Asset variant
    // (`Ok((Asset::DataTable(data), records))`) directly.

    table
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_registers_data_table_texture2d_sound_wave_and_mesh_classes() {
        // Phase 3d registered the two DataTable class names; 3e-1 added
        // Texture2D; 3f-1 added SoundWave; 3g1 added StaticMesh; 3h-PR2 added
        // SkeletalMesh; #648 adds the three multidim texture classes. This
        // count grows with each table-population PR.
        assert_eq!(class_dispatch().len(), 9);
        assert!(class_dispatch().contains_key("DataTable"));
        assert!(class_dispatch().contains_key("CompositeDataTable"));
        assert!(class_dispatch().contains_key("Texture2D"));
        assert!(class_dispatch().contains_key("SoundWave"));
        assert!(class_dispatch().contains_key("StaticMesh"));
        assert!(class_dispatch().contains_key("SkeletalMesh"));
        assert!(class_dispatch().contains_key("TextureCube"));
        assert!(class_dispatch().contains_key("Texture2DArray"));
        assert!(class_dispatch().contains_key("VolumeTexture"));
    }

    #[test]
    fn dispatch_table_lookup_routes_registered_classes_and_misses_others() {
        // The registered DataTable + Texture2D + SoundWave + StaticMesh +
        // SkeletalMesh classes route to a typed reader; an unknown class
        // misses (falling through to the generic property-bag path). Pinned so
        // 3h-PR2's commit visibly flips SkeletalMesh from miss to hit.
        assert!(class_dispatch().get("DataTable").is_some());
        assert!(class_dispatch().get("CompositeDataTable").is_some());
        assert!(class_dispatch().get("Texture2D").is_some());
        assert!(class_dispatch().get("SoundWave").is_some());
        assert!(class_dispatch().get("StaticMesh").is_some());
        assert!(class_dispatch().get("SkeletalMesh").is_some());
        assert!(class_dispatch().get("TextureCube").is_some());
        assert!(class_dispatch().get("Texture2DArray").is_some());
        assert!(class_dispatch().get("VolumeTexture").is_some());
        // TextureCubeArray exists in the engine but is out of #648's scope —
        // pinned as a MISS so adding it later is a visible dispatch change.
        assert!(class_dispatch().get("TextureCubeArray").is_none());
        assert!(class_dispatch().get("AnyUnknownClass").is_none());
    }

    #[test]
    fn the_opened_readers_are_exactly_these() {
        let mut open: Vec<_> = class_dispatch_init()
            .into_iter()
            .filter(|(_, reader)| reader.unversioned)
            .map(|(name, _)| name)
            .collect();
        open.sort_unstable();
        assert_eq!(
            open,
            [
                "CompositeDataTable",
                "DataTable",
                "SkeletalMesh",
                "SoundWave",
                "StaticMesh",
                "Texture2D",
                "Texture2DArray",
                "TextureCube",
                "VolumeTexture",
            ]
        );
    }

    #[test]
    fn a_reader_reads_unversioned_bodies_only_when_opened() {
        let tagged = TypedReader::tagged(crate::asset::exports::data_table::read_typed);
        assert!(tagged.unversioned_read().is_none());
        assert!(
            TypedReader::opened(tagged.read)
                .unversioned_read()
                .is_some()
        );
    }

    #[test]
    fn class_dispatch_returns_cached_singleton() {
        // OnceLock guarantees the same &'static across calls. Pins
        // against refactors that allocate a fresh table per call
        // (e.g. `Box::leak(Box::new(HashMap::new()))`).
        let p1: *const _ = class_dispatch();
        let p2: *const _ = class_dispatch();
        assert_eq!(p1, p2);
    }

    /// Synthetic destructure-pin: `read_typed_export`, which both dispatch
    /// sites call, destructures a `TypedReaderFn`'s return as
    /// `(Asset, Vec<FByteBulkData>)`. This
    /// test pins that signature contract apart from any registered
    /// reader — a regression that breaks the tuple shape (e.g. someone
    /// "simplifies" `TypedReaderFn` to return `Result<Asset>`) fails
    /// here.
    #[test]
    fn typed_reader_fn_signature_destructures_as_tuple() {
        use crate::asset::property::bag::PropertyBag;

        // Dummy reader matching the TypedReaderFn signature exactly.
        // The Result wrap is intentional — pinning the signature
        // contract is the whole point of this test, so we suppress
        // `clippy::unnecessary_wraps` (which would otherwise demand
        // we strip Result and silently break the contract being
        // asserted).
        #[allow(clippy::unnecessary_wraps)]
        fn dummy(
            payload: &[u8],
            _source: &mut PropertySource<'_, '_>,
            _ctx: &AssetContext,
            _asset_path: &str,
        ) -> crate::Result<(Asset, Vec<FByteBulkData>)> {
            Ok((
                Asset::Generic(PropertyBag::opaque(payload.to_vec())),
                Vec::new(),
            ))
        }
        // Assignment to TypedReaderFn pins the fn-pointer coercion.
        let f: TypedReaderFn = dummy;

        // Construct a minimal AssetContext for the call. The
        // dummy reader ignores all fields, so empty Arc-wrapped
        // tables suffice.
        let ctx = AssetContext::new(
            std::sync::Arc::new(crate::asset::NameTable::default()),
            std::sync::Arc::new(crate::asset::ImportTable::default()),
            std::sync::Arc::new(crate::asset::ExportTable::default()),
            crate::asset::AssetVersion::default(),
            std::sync::Arc::new(crate::asset::CustomVersionContainer::default()),
            None,
        );

        let (asset, records) =
            f(&[1, 2, 3], &mut PropertySource::Tagged, &ctx, "test.uasset").unwrap();
        assert!(records.is_empty(), "dummy reader returns no bulk records");
        match asset {
            Asset::Generic(PropertyBag::Opaque { bytes }) => {
                assert_eq!(bytes, vec![1, 2, 3], "dummy reader passes payload through");
            }
            other => panic!("expected Asset::Generic(Opaque), got {other:?}"),
        }
    }
}
