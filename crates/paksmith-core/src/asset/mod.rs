//! UAsset deserialization.
//!
//! # Scope (Phase 2a)
//!
//! Parses the structural header of versioned UE 4.14–UE 5.5 `.uasset` files.
//! Property bodies (`FPropertyTag`-iterated payloads inside export
//! serialized regions) decode through [`property`].
//!
//! # Module layout
//!
//! [`Package::read_from`] / [`Package::read_from_pak`] are entry
//! points — both return a fully parsed [`Package`] (summary + name /
//! import / export tables + one [`Asset`] payload per export).
//! [`AssetContext`] bundles the `Arc`-shared tables for downstream
//! property parsers.
//!
//! See `docs/plans/phase-2a-uasset-header.md` for the implementation
//! plan and `docs/design/SPEC.md` § "Asset Data Model" for the
//! architectural intent.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

pub mod bulk_data;
pub mod custom_version;
pub mod data_resource;
pub mod engine_hint;
pub mod engine_version;
pub mod export_table;
pub(crate) mod exports;
pub(crate) mod fstring;
pub mod guid;
pub mod import_table;
pub mod mappings;
pub(crate) mod name_registry;
pub mod name_table;
pub mod package;
pub mod package_index;
pub mod property;
pub mod structs;
pub mod summary;
pub mod version;
pub mod wire;

pub use custom_version::{CustomVersion, CustomVersionContainer};
pub use engine_hint::UeVersion;
pub use engine_version::EngineVersion;
pub use export_table::{ExportTable, ObjectExport};
pub use exports::mesh::section::MeshSection;
// Phase 7b: public texture-decode API (GUI texture viewer).
pub use exports::texture::{DecodedTextureRgba, TextureInfo, classify_texture, decode_texture_mip};
// Phase 7d: public audio-decode API (GUI audio player).
pub use exports::audio::{AudioInfo, AudioPcm, classify_audio, decode_audio_to_pcm};
pub use guid::FGuid;
pub use import_table::{ImportTable, ObjectImport};
pub use mappings::Usmap;
pub use name_table::{FName, NameTable};
pub use package::Package;
pub use package::{ParseInputs, ReadOptions};
pub use package_index::{PackageIndex, PackageIndexError};
pub use property::PropertyBag;
pub use summary::PackageSummary;
pub use version::AssetVersion;

#[cfg(any(test, feature = "__test_utils"))]
pub(crate) use fstring::write_asset_fstring;
pub(crate) use fstring::{read_asset_fstring, skip_asset_bytes, skip_asset_fstring};
pub(crate) use package_index::read_package_index;
pub(crate) use wire::read_bool32;
#[cfg(any(test, feature = "__test_utils"))]
pub(crate) use wire::write_bool32;

/// Per-export typed payload for a deserialized UE asset.
///
/// [`Self::Generic`] carries a [`property::bag::PropertyBag`] (Tree or
/// Opaque fallback); the typed variants carry the parsed data of the
/// export classes that have a typed reader.
///
/// `#[non_exhaustive]` so downstream consumers can pattern-match with
/// `_` and survive future variant additions.
///
/// The default `#[derive(Serialize)]` form produces an externally-
/// tagged JSON object (`{"Generic": {"kind": "...", ...}}`).
/// Externally-tagged was chosen over `#[serde(untagged)]` precisely
/// because the variants need a discriminator.
///
/// `Package::payloads: Vec<Asset>` carries one entry per export; this
/// enum is the per-export payload (NOT a per-package wrapper —
/// Phase 2 briefly used a `Generic(Package)` shape as a forward-compat
/// placeholder; Phase 3 inverted to per-export semantics).
///
/// **`PartialEq` derive — forward-compat constraint:** every variant's
/// inner type MUST implement `PartialEq`. If a future variant carries
/// decoder-state or other non-`PartialEq` interiors, this derive will
/// need to be removed and the relevant test assertions
/// (`assert_eq!(asset, ...)`) rewritten as `matches!` checks.
// `Deserialize` is intentionally NOT derived on `Asset` because the
// inner property-bag content has a hand-rolled, view-based
// serialization that loses information (Opaque renders as a byte
// count only; FName references resolve to display strings). That
// JSON shape is designed for human consumption (`paksmith inspect`),
// not round-trip.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub enum Asset {
    /// The universal fallback: a single export's parsed property bag.
    Generic(property::bag::PropertyBag),
    /// A `UDataTable` export, from a package with tagged or unversioned
    /// properties: a row-keyed table whose rows share a `RowStruct`
    /// schema. Phase 3d. The `data_table::read_from` parser
    /// fills this in; `DataTableCsvHandler` / `DataTableJsonHandler`
    /// export it.
    DataTable(DataTableData),
    /// A `UTexture2D`-family export ([`Texture2DData::kind`]). Phase 3e.
    /// Carries the segment-1 properties, tagged or unversioned (`SRGB`,
    /// `CompressionSettings`, …) plus the `FTexturePlatformData` fields
    /// (dimensions, pixel format, slice/cubemap bits, `num_mips_in_tail`,
    /// `first_mip_to_serialize`, mip count), the per-mip dimension chain
    /// ([`Texture2DData::mips`]) and, for a virtual texture,
    /// [`Texture2DData::virtual_texture`]; `PngHandler` exports it.
    Texture2D(Texture2DData),
    /// A `USoundWave` export, from a package with tagged or unversioned
    /// properties. Phase 3f. It carries the `USoundBase` properties (audio
    /// settings) plus the resolved `cooked` / `streaming` bits from the
    /// binary header; the header parse also consumes the version-conditional
    /// `DummyCompressionName`. As of 3f-4 both cooked platform-data branches
    /// parse into [`SoundWaveData`] — the non-streaming `FFormatContainer`
    /// (per-codec buffers) and the streaming `FStreamedAudioPlatformData`
    /// chunks — each with the `CompressedDataGuid`. (UE 5.4+ cooked cue
    /// points are consumed and discarded as of #643.) The audio
    /// `FormatHandler`s (OGG/Opus passthrough, WAV) export it.
    SoundWave(SoundWaveData),
    /// A `UStaticMesh` export. Phase 3g. See [`StaticMeshData`];
    /// `GltfStaticMeshHandler` exports one that carries render data.
    StaticMesh(StaticMeshData),
    /// A `USkeletalMesh` export. Phase 3h. Carries the segment-1
    /// properties, tagged or unversioned, the `USkeletalMesh.Deserialize`
    /// prefix (`ImportedBounds`, material slot names, `bCooked`), and the
    /// reference skeleton (bone hierarchy + bind pose), plus EVERY LOD's
    /// sections + bone arrays and per-vertex skin geometry
    /// (vertex/index/skin-weight buffers) — inlined
    /// LODs decode in-stream, non-inlined (external `FByteBulkData`) LODs
    /// resolve their streamed blob through the bulk resolver (#650). A
    /// resolver-less parse of a non-inlined LOD with a non-empty
    /// (`element_count > 0`) external payload errors (→ generic property
    /// bag) rather than yielding empty geometry; an EMPTY bulk record
    /// parses without a resolver. See [`SkeletalMeshData`].
    SkeletalMesh(SkeletalMeshData),
}

/// Parsed contents of a `UStaticMesh` export — Phase 3g. Carries the segment-1
/// properties (tagged, or unversioned through a `.usmap` schema), the leading `UStaticMesh.Deserialize` fields
/// (`cooked`, `body_setup`, `nav_collision`, `lighting_guid`, `sockets`), and —
/// for cooked content — the [`StaticMeshRenderData`] geometry (per-LOD vertex /
/// index buffers + bounds).
///
/// # Scope / known limitations
///
/// The render-data parser targets the **UE 4.23–4.27 / UE 5.0–5.5 new-cooked**
/// `FStaticMeshRenderData` layout, plus the pre-4.23 legacy
/// `SerializeBuffersLegacy` LOD layout as a **deliberately UNVERIFIED** path (no
/// real fixture; synthetic-only — see the `read_lod_legacy` reader docs). UE5.0–5.5
/// decodes the classic LOD geometry only: the reader stops after `numInlinedLODs`
/// and leaves the rest of the render data, the `FNaniteResources` blob included,
/// unread rather than mis-decoded. A
/// non-inlined (`bInlined == false`) LOD's geometry is resolved via the bulk
/// resolver (from a companion file, the package, or in-stream), when one is available; an
/// unresolvable record (no resolver, a missing companion, a non-zero data-resource
/// cooked index, or LZO / BitWindow compression) degrades the export to a generic
/// property bag; an allocation
/// failure, or a companion read the archive's read budget refuses, ends the
/// package read instead. A present per-LOD
/// `FDistanceFieldVolumeData` (`bValid == true`, UE4 path) is validated-skipped,
/// so a distance-field-bearing mesh still returns its geometry. The
/// `UStaticMesh.Deserialize` tail *after* the render
/// data (occluder data, SpeedTree-wind flag, `StaticMaterials`) is left
/// unconsumed, mirroring the export framework's offset-based dispatch.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct StaticMeshData {
    /// Segment-1 properties, tagged or unversioned (`StaticMaterials`, `LODGroup`,
    /// `LightMapResolution`, `NaniteSettings`, …).
    pub properties: property::bag::PropertyBag,
    /// `bCooked` (`UStaticMesh.Deserialize`): `true` for cooked content, where
    /// the [`StaticMeshRenderData`] payload follows the collision reference.
    pub cooked: bool,
    /// `BodySetup` — the collision `UBodySetup` reference (unresolved
    /// [`PackageIndex`]). Carried for completeness; not used by glTF export.
    pub body_setup: PackageIndex,
    /// `NavCollision` — the navigation-collision reference (unresolved
    /// [`PackageIndex`]). Always present for paksmith's supported version range
    /// (`STATIC_MESH_STORE_NAV_COLLISION` sits below the 504 floor).
    pub nav_collision: PackageIndex,
    /// `LocalLightingGuid` — the lightmap identity GUID.
    pub lighting_guid: FGuid,
    /// `Sockets` — the `UStaticMeshSocket` references (unresolved
    /// [`PackageIndex`]es).
    pub sockets: Vec<PackageIndex>,
    /// The cooked render geometry, or `None` for a non-cooked mesh (no render
    /// data follows). A cooked mesh whose render data is an unsupported variant
    /// does **not** surface here as `Some`/`None` — the typed read returns an
    /// `UnsupportedFeature` error and the package walker degrades that export to
    /// [`Asset::Generic`] instead (see the type-level "known limitations").
    pub render_data: Option<StaticMeshRenderData>,
}

impl StaticMeshData {
    /// A cheap, zero-allocation empty mesh — the discriminant sentinel the
    /// export `HandlerRegistry` registers against (matching
    /// [`SoundWaveData::empty`] etc.).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            properties: property::bag::PropertyBag::tree(Vec::new()),
            cooked: false,
            body_setup: PackageIndex::Null,
            nav_collision: PackageIndex::Null,
            lighting_guid: FGuid::default(),
            sockets: Vec::new(),
            render_data: None,
        }
    }
}

/// Cooked `FStaticMeshRenderData` — the per-LOD render geometry plus the
/// mesh-level bounds and LOD screen sizes. Phase 3g (UE 4.23–4.27 new-cooked
/// and UNVERIFIED pre-4.23 legacy layouts, full record; UE 5.0–5.5 is read
/// geometry-only, with all-zero `bounds`,
/// `lods_share_static_lighting` false and empty `screen_sizes` — see
/// [`StaticMeshData`] and the `render_data` module docs for the scope boundary).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct StaticMeshRenderData {
    /// Per-LOD render resources, highest-detail first.
    pub lods: Vec<StaticMeshLod>,
    /// Mesh-space bounding box + sphere.
    pub bounds: structs::bounds::FBoxSphereBounds,
    /// `bLODsShareStaticLighting`.
    pub lods_share_static_lighting: bool,
    /// Per-LOD screen-size thresholds: the cooked `FPerPlatformFloat` `Default`
    /// from UE 4.20, a plain `f32` before. `MAX_STATIC_LODS_UE4` (8) entries on
    /// the wire.
    pub screen_sizes: Vec<f32>,
}

/// One LOD of an `FStaticMeshLODResources`, as a Structure-of-Arrays: index `i`
/// is vertex `i` across `positions` / `normals` / `tangents` / per-channel
/// `uvs` / `colors`. Phase 3g.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct StaticMeshLod {
    /// Per-draw-call sections (material + index range + render flags).
    pub sections: Vec<exports::mesh::section::MeshSection>,
    /// Vertex positions (`FPositionVertexBuffer`).
    pub positions: Vec<structs::vector::FVector>,
    /// Per-vertex normals (`TangentZ`).
    pub normals: Vec<structs::vector::FVector>,
    /// Per-vertex tangents (`TangentX`, XYZW; `W` is the handedness sign).
    pub tangents: Vec<structs::vector::FVector4>,
    /// UV channels `0..num_tex_coords`; `None` for absent channels.
    pub uvs: [Option<Vec<structs::vector::FVector2D>>; 4],
    /// On-wire UV channel count (1–4).
    pub num_tex_coords: u32,
    /// Per-vertex colors (`FColorVertexBuffer`); `None` when stripped / empty.
    pub colors: Option<Vec<structs::color::FColor>>,
    /// Triangle-list vertex indices (16- or 32-bit on the wire, widened).
    pub indices: Vec<u32>,
}

impl StaticMeshLod {
    /// An LOD carrying only its `sections`, with empty geometry buffers — the
    /// initial state both the inlined/new-cooked and the legacy LOD readers fill
    /// in via `serialize_buffers` / `serialize_buffers_legacy`.
    #[must_use]
    pub(crate) fn with_sections(sections: Vec<exports::mesh::section::MeshSection>) -> Self {
        Self {
            sections,
            positions: Vec::new(),
            normals: Vec::new(),
            tangents: Vec::new(),
            uvs: [None, None, None, None],
            num_tex_coords: 0,
            colors: None,
            indices: Vec::new(),
        }
    }
}

/// Parsed `USkeletalMesh` export — Phase 3h (complete). Carries the
/// reference skeleton (bone hierarchy + bind pose), the segment-2 prefix
/// (`materials`, `bounds`, `cooked`), and every LOD's sections, bone
/// arrays, and per-vertex skin geometry (inlined or bulk-resolved, #650).
/// The `empty()` sentinel makes the type constructible for the export
/// `HandlerRegistry` discriminant.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct SkeletalMeshData {
    /// Segment-1 properties, tagged or unversioned.
    pub properties: property::bag::PropertyBag,
    /// `bCooked` (`USkeletalMesh.Deserialize`).
    pub cooked: bool,
    /// The reference skeleton: bone hierarchy + bind pose.
    pub skeleton: ReferenceSkeleton,
    /// Material slot names (`FSkeletalMaterial`).
    pub materials: Vec<String>,
    /// `ImportedBounds` — mesh-space bounding box + sphere.
    pub bounds: structs::bounds::FBoxSphereBounds,
    /// Per-LOD records — one entry per `LODModels[i]`, each with its
    /// sections + bone arrays and per-vertex skin geometry. Non-inlined
    /// LODs resolve their streamed blob through the bulk resolver (#650),
    /// unless the parser captured it in-stream.
    /// A LOD legitimately carries no geometry in three cases:
    /// audiovisual-stripped and `bIsLODCookedOut` (both lack the whole
    /// section block), or an EMPTY bulk record (`element_count == 0` —
    /// sections present, geometry empty, no resolver needed).
    pub lods: Vec<SkeletalMeshLod>,
}

impl SkeletalMeshData {
    /// A cheap, zero-allocation empty skeletal mesh — the discriminant sentinel
    /// the export `HandlerRegistry` registers against (matching
    /// [`StaticMeshData::empty`] etc.). `FBoxSphereBounds`/`FVector` don't
    /// implement `Default`, so the zero bounds are constructed explicitly.
    #[must_use]
    pub fn empty() -> Self {
        let zero_vector = structs::vector::FVector {
            x: 0.0,
            y: 0.0,
            z: 0.0,
        };
        Self {
            properties: property::bag::PropertyBag::tree(Vec::new()),
            cooked: false,
            skeleton: ReferenceSkeleton::default(),
            materials: Vec::new(),
            bounds: structs::bounds::FBoxSphereBounds {
                origin: zero_vector,
                box_extent: zero_vector,
                sphere_radius: 0.0,
            },
            lods: Vec::new(),
        }
    }
}

/// Reference skeleton: bone hierarchy + bind pose (`FReferenceSkeleton`).
/// `bones` and `bind_pose` are parallel — index `i` is bone `i`. Phase 3h.
#[derive(Debug, Clone, PartialEq, Serialize, Default)]
#[non_exhaustive]
pub struct ReferenceSkeleton {
    /// Per-bone metadata (`FMeshBoneInfo`, cooked subset), highest-level first.
    pub bones: Vec<BoneInfo>,
    /// Per-bone bind-pose transforms (`FinalRefBonePose`), parallel to `bones`.
    pub bind_pose: Vec<structs::transform::FTransform>,
}

/// One bone's metadata (`FMeshBoneInfo`, cooked subset — only `Name` + `ParentIndex`;
/// `BoneColor` predates UE 4.0 (object < 310) and `ExportName` is editor-only).
/// Phase 3h.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct BoneInfo {
    /// The bone name (resolved `FName`).
    pub name: String,
    /// Parent index into the bone array; `-1` for root.
    pub parent_index: i32,
}

/// Per-LOD skeletal geometry (Structure-of-Arrays). Fields declared here; PR3
/// populates `sections`; PR4 populates the bone arrays (`active_bone_indices`,
/// `required_bones`, `bone_map`) plus the vertex / index / skin-weight
/// buffers. Phase 3h.
#[derive(Debug, Clone, PartialEq, Serialize, Default)]
#[non_exhaustive]
pub struct SkeletalMeshLod {
    /// Per-draw-call sections (`FSkelMeshSection`).
    pub sections: Vec<SkelMeshSection>,
    /// Vertex positions.
    pub positions: Vec<structs::vector::FVector>,
    /// Per-vertex normals.
    pub normals: Vec<structs::vector::FVector>,
    /// Per-vertex tangents (XYZW; `W` is the handedness sign).
    pub tangents: Vec<structs::vector::FVector4>,
    /// UV channels `0..num_tex_coords`; `None` for absent channels.
    pub uvs: [Option<Vec<structs::vector::FVector2D>>; 4],
    /// Per-vertex colors; `None` when stripped / empty.
    pub colors: Option<Vec<structs::color::FColor>>,
    /// Triangle-list vertex indices (16- or 32-bit on the wire, widened).
    pub indices: Vec<u32>,
    /// Per-vertex bone indices (up to 8 influences into `bone_map`).
    pub bone_indices: Vec<[u16; 8]>,
    /// Per-vertex bone weights (parallel to `bone_indices`). Carries its on-wire
    /// precision: `U8` (the common cooked layout) or `U16` (UE5
    /// `IncreasedSkinWeightPrecision`).
    pub bone_weights: BoneWeights,
    /// Union of the per-section `bone_map`s, populated in PR4 (the per-section
    /// [`SkelMeshSection::bone_map`] is authoritative).
    pub bone_map: Vec<u16>,
    /// Active bone indices for this LOD (`FStaticLODModel::ActiveBoneIndices`).
    pub active_bone_indices: Vec<u16>,
    /// Required bone indices for this LOD (`FStaticLODModel::RequiredBones`).
    pub required_bones: Vec<u16>,
}

/// Per-vertex bone weights with their on-wire precision (mirrors the oracle's
/// `bUse16BitBoneWeight` fork). Each inner array holds up to 8 influence weights,
/// zero-padded, parallel to [`SkeletalMeshLod::bone_indices`].
///
/// - [`Self::U8`]: 8-bit weights — the common cooked layout; a vertex's weights
///   are normalized so the influences sum to `255`.
/// - [`Self::U16`]: 16-bit weights — UE5 `FUE5MainStreamObjectVersion::
///   IncreasedSkinWeightPrecision`; influences sum to `65535`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub enum BoneWeights {
    /// 8-bit per-influence weights.
    U8(Vec<[u8; 8]>),
    /// 16-bit per-influence weights (UE5 increased precision).
    U16(Vec<[u16; 8]>),
}

impl Default for BoneWeights {
    /// An empty 8-bit weight list (the no-skin / not-yet-populated state).
    fn default() -> Self {
        BoneWeights::U8(Vec::new())
    }
}

impl BoneWeights {
    /// Number of vertices (per-vertex influence arrays) in this buffer.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            BoneWeights::U8(v) => v.len(),
            BoneWeights::U16(v) => v.len(),
        }
    }

    /// `true` when no vertices carry weights (no skin data).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// One `FSkelMeshSection` draw-call record. Fields populated in PR3. Phase 3h.
#[derive(Debug, Clone, PartialEq, Serialize, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each bool is a distinct FSkelMeshSection wire field, mirrored 1:1 from the oracle"
)]
#[non_exhaustive]
pub struct SkelMeshSection {
    /// Material slot index.
    pub material_index: i32,
    /// First index into the LOD index buffer.
    pub base_index: i32,
    /// Triangle count for this section.
    pub num_triangles: i32,
    /// First vertex index into the LOD vertex buffers.
    pub base_vertex_index: u32,
    /// Vertex count for this section.
    pub num_vertices: i32,
    /// Maximum bone influences per vertex in this section.
    pub max_bone_influences: i32,
    /// Per-section bone-index remap (LOD-local → skeleton). Authoritative
    /// per-section map; the LOD-level union is derivable.
    pub bone_map: Vec<u16>,
    /// Recompute-tangent-at-runtime flag.
    pub recompute_tangent: bool,
    /// Vertex-color channel driving runtime tangent recompute. UE serializes the
    /// sentinel `3` (`ESkinVertexColorChannel::None`) when no channel drives the
    /// recompute; the struct `Default` (`0`) is overwritten by the reader.
    pub recompute_tangents_vertex_mask_channel: u8,
    /// Whether this section casts dynamic shadows.
    pub cast_shadow: bool,
    /// Whether this section is visible to ray-tracing passes.
    pub visible_in_ray_tracing: bool,
    /// Whether this section is disabled (skipped at render time).
    pub disabled: bool,
    /// Cloth-asset slot. UE serializes `-1` when the section has no cloth; the
    /// struct `Default` (`0`) is overwritten by the reader.
    pub correspond_cloth_asset_index: i16,
    /// Whether this section carries cloth-mapping data at this LOD (any
    /// `ClothMappingDataLODs` inner array was non-empty). Drives the streamed-blob
    /// `ClothVertexBuffer` gate (`HasClothData()`), mirroring the oracle's
    /// per-section predicate (NOT `correspond_cloth_asset_index >= 0`, which can
    /// disagree). Set by `exports::mesh::skeletal_mesh::read_skel_mesh_section_render`.
    pub has_cloth_data: bool,
}

/// Parsed contents of a `UDataTable` export — the row-keyed table plus
/// the class-level metadata needed to round-trip it.
///
/// Phase 3d. Produced by `data_table::read_from`; consumed by the
/// DataTable `FormatHandler` impls.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct DataTableData {
    /// Name of the `RowStruct` (`UScriptStruct`) every row conforms to.
    /// Empty when the table's `RowStruct` couldn't be resolved; see the
    /// format doc's §RowStruct resolution failure.
    pub row_struct: String,
    /// One entry per table row, in wire order.
    pub rows: Vec<DataTableRow>,
    /// Class-level properties, tagged or unversioned (the `RowStruct`
    /// `ObjectProperty`, the strip flags `bStripFromClientBuilds` /
    /// `bStripFromDedicatedServerBuilds`, `bIgnoreExtraFields`,
    /// `bIgnoreMissingFields`, …). `DataTableJsonHandler` round-trips
    /// these into its output so JSON consumers keep the strip-flag state
    /// that determined whether the cooker emitted zero rows;
    /// `DataTableCsvHandler` ignores them (CSV has no schema for
    /// class-level metadata).
    pub class_properties: property::bag::PropertyBag,
}

impl DataTableData {
    /// Cheap, zero-allocation empty table — used as the discriminant
    /// sentinel when registering DataTable handlers in
    /// [`crate::export::HandlerRegistry::all_default_handlers`]
    /// (`std::mem::discriminant` ignores the payload). All fields are
    /// `Vec::new()` / `String::new()`; `class_properties` is an empty
    /// `Tree`.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            row_struct: String::new(),
            rows: Vec::new(),
            class_properties: property::bag::PropertyBag::tree(Vec::new()),
        }
    }
}

/// A single `UDataTable` row: a `RowName` plus the row's property body,
/// tagged or unversioned (an unversioned one decoded against the `.usmap`
/// schema of the struct `RowStruct` names).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct DataTableRow {
    /// The row's `RowName` (resolved from the package name table).
    pub name: String,
    /// The row body's decoded properties, in wire order.
    pub properties: Vec<property::primitives::Property>,
}

/// Parsed contents of a `USoundWave` export.
///
/// Phase 3f. Produced by `audio::sound_wave::read_from`; consumed by the
/// audio `FormatHandler`s. This carries the `USoundBase` properties, tagged
/// or unversioned (audio settings: sample rate, channel count, duration,
/// loop/attenuation metadata), plus the resolved `cooked` /
/// `streaming` bits from the USoundWave binary header. The header parse also
/// consumes the version-conditional `DummyCompressionName` (a discarded
/// `FName`). As of 3f-3 the non-streaming cooked branch (`!streaming`) parses
/// the `FFormatContainer` — its per-codec keys land in `compressed_format_keys`
/// and the encoded buffers in the `read_typed` bulk-record list — plus the
/// `CompressedDataGuid`. The UE 5.4+ cue points the oracle reads between the
/// header and platform data are consumed and discarded for versioned ≥ 1012
/// packages as of #643 (packages with no recorded version are refused at
/// the summary, #985); below 1012, platform data follows `DummyCompressionName`
/// directly. As of 3f-4 the streaming branch (`streaming && cooked`) parses the
/// `FStreamedAudioPlatformData` — the `CompressedDataGuid`, the `AudioFormat`
/// codec, and the per-chunk metadata (into [`Self::streamed`]) with the chunk
/// buffers in the `read_typed` bulk-record list. As of 3f-5 a streaming-flip
/// retry can recover a mis-resolved `streaming` guess (see [`Self::streaming`]).
/// The non-streaming non-cooked `RawData` path (a single uncompressed
/// `FByteBulkData` + the `CompressedDataGuid`) is now parsed too, so every
/// `(streaming, cooked)` combo is a real read and the retry covers every combo
/// (matching the oracle).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct SoundWaveData {
    /// The `USoundBase` properties, tagged or unversioned (audio settings),
    /// in wire order.
    pub properties: property::bag::PropertyBag,
    /// `bCooked` — extracted from `Flags & CookedFlag` (bit 0) of the
    /// USoundWave binary header (3f-2). Cooked assets carry compressed
    /// per-codec buffers; paksmith only targets cooked content.
    pub cooked: bool,
    /// Resolved `bStreaming` (3f-2): whether the audio data is chunked for
    /// on-demand streaming vs. loaded inline. Resolved from the version-table
    /// default + the tagged `bStreaming` / `LoadingBehavior` properties (see
    /// `audio::sound_wave`). This **branches** the platform-data parse: `false`
    /// reads the non-streaming branch — `FFormatContainer` (cooked, 3f-3) or the
    /// `RawData` `FByteBulkData` (non-cooked); `true` reads the streaming
    /// `CompressedDataGuid` + (when cooked) `FStreamedAudioPlatformData` into
    /// [`Self::streamed`] (3f-4). `streaming = true` is the modern-cooked default
    /// (`is_ue4_25_or_later`). The resolved value is a heuristic that can be
    /// wrong, so 3f-5 added the oracle's streaming-flip retry: on a parse failure
    /// other than an allocation failure or the package-wide name budget (which
    /// end the package read), the reader rewinds, flips this value, and
    /// re-parses the opposite branch — so a mis-resolved asset recovers and this
    /// field reflects the branch that actually parsed.
    pub streaming: bool,
    /// Per-codec keys of the non-streaming cooked `FFormatContainer` (e.g.
    /// `"OGG"`, `"OPUS"`, `"BINKA"`), in wire order. Each
    /// `compressed_format_keys[i]` identifies the codec of the `i`-th
    /// `FByteBulkData` record this export returns from `read_typed` (positional
    /// correspondence, as with `Texture2DData::mips`). Empty on the streaming
    /// branch, the non-cooked `RawData` path, or a cooked asset with no formats.
    /// The `read_typed` bulk records are the format buffers here, the
    /// [`Self::streamed`] chunk buffers (streaming), or the single `RawData`
    /// record (non-cooked) — never a mix. Phase 3f-3.
    pub compressed_format_keys: Vec<std::sync::Arc<str>>,
    /// The `CompressedDataGuid` (`FGuid`) identifying this cook of the compressed
    /// audio. Read on every platform-data branch (after `FFormatContainer` /
    /// `RawData` on the non-streaming branch, or first on the streaming branch),
    /// so a successfully-parsed `SoundWaveData` always carries it (a parse that
    /// fails before the GUID yields `Err`, not a `SoundWaveData`). Phase 3f-3.
    pub compressed_data_guid: guid::FGuid,
    /// The streaming platform data (`FStreamedAudioPlatformData`) — `Some` only
    /// on the `streaming && cooked` branch (3f-4); `None` otherwise. Its
    /// per-chunk buffers are the `read_typed` bulk records (positional; see the
    /// XOR note on [`Self::compressed_format_keys`]). Phase 3f-4.
    pub streamed: Option<StreamedAudioData>,
}

/// The streaming platform data of a `USoundWave` (`FStreamedAudioPlatformData`):
/// the codec and the per-chunk metadata. The chunks' compressed bytes are the
/// `FByteBulkData` records [`SoundWaveData`]'s export returns from `read_typed`,
/// positionally aligned (`chunks[i]` ↔ bulk record `i`). Phase 3f-4.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct StreamedAudioData {
    /// `AudioFormat` — the codec `FName` shared by every chunk (e.g. `"OGG"`),
    /// resolved against the name table.
    pub audio_format: std::sync::Arc<str>,
    /// Per-chunk metadata, in wire order.
    pub chunks: Vec<StreamedAudioChunk>,
}

/// One streamed audio chunk's metadata (`FStreamedAudioChunk`). The chunk's
/// compressed bytes live in the corresponding `FByteBulkData` record (not here).
/// Phase 3f-4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct StreamedAudioChunk {
    /// `DataSize` — the chunk's **declared** on-disk payload size in bytes,
    /// nominally including the trailing zero padding (a UE-cooker contract that
    /// `DataSize` equals the materialized `FByteBulkData` buffer length). Wire
    /// `i32`, stored as-read and **not validated** against the resolved payload
    /// length — neither the oracle nor paksmith checks the equality, and
    /// `OggHandler` ignores this field entirely, using the payload length as the
    /// authoritative bound. The real audio occupies only the first
    /// [`audio_data_size`](Self::audio_data_size) bytes.
    pub data_size: i32,
    /// `AudioDataSize` — the count of real audio bytes at the **front** of the
    /// `DataSize`-padded chunk buffer (`AudioDataSize <= DataSize`; the
    /// remainder is zero padding). Reassembling the codec stream concatenates
    /// the first `AudioDataSize` bytes of each chunk's payload — mirroring
    /// CUE4Parse `SoundDecoder` (`Sum(AudioDataSize)`-sized output,
    /// `BlockCopy(payload, 0, .., AudioDataSize)`). Wire `i32`, stored as-read;
    /// the `OggHandler` validates it against the materialized payload length
    /// before slicing.
    pub audio_data_size: i32,
    /// `SeekOffsetInAudioFrames`, present only when the chunk's
    /// `EStreamedAudioChunk::HasSeekOffset` (bit 1) flag is set.
    pub seek_offset_in_audio_frames: Option<u32>,
}

impl SoundWaveData {
    /// Cheap, zero-allocation empty sound wave — the discriminant sentinel for
    /// registering audio handlers (e.g. [`OggHandler`]) in
    /// [`crate::export::HandlerRegistry::all_default_handlers`]
    /// (`std::mem::discriminant` ignores the payload). All fields are
    /// zero / empty; `properties` is an empty `Opaque` bag and
    /// `compressed_data_guid` is the all-zero GUID. Mirrors the
    /// [`DataTableData::empty`] / [`Texture2DData::empty`] precedent.
    ///
    /// [`OggHandler`]: crate::export::OggHandler
    #[must_use]
    pub fn empty() -> Self {
        Self {
            properties: property::bag::PropertyBag::opaque(Vec::new()),
            cooked: false,
            streaming: false,
            compressed_format_keys: Vec::new(),
            compressed_data_guid: guid::FGuid::default(),
            streamed: None,
        }
    }
}

/// Which engine texture class a [`Texture2DData`] was parsed from. The
/// four classes share the `FTexturePlatformData` wire shape (so they share
/// the struct), but differ in how the mip bulk data is sliced: a cube's
/// mip holds 6 consecutive faces, an array's holds `SizeZ` independent
/// layers, a volume's holds `SizeZ` depth slices. `#[non_exhaustive]`
/// so `TextureCubeArray` (out of #648's scope) can land later without a
/// breaking change.
/// Serializes as the engine class name (`"Texture2D"`, `"TextureCube"`,
/// `"Texture2DArray"`, `"VolumeTexture"`) — matching the `Asset` enum's
/// engine-class-cased tag convention and the dispatch-table keys. These
/// tokens are frozen into the CLI `inspect` JSON (schema_version 1), so
/// the renames are load-bearing, not cosmetic (`"TwoD"` must never leak
/// to the wire). Pinned by `texture_kind_serializes_as_engine_class_names`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub enum TextureKind {
    /// `UTexture2D` — a plain one-slice 2D texture (the Phase 3e baseline).
    #[serde(rename = "Texture2D")]
    TwoD,
    /// `UTextureCube` — six faces stored as consecutive slices in each mip
    /// (`PackedData` slice count 6, bit 31 set).
    #[serde(rename = "TextureCube")]
    Cube,
    /// `UTexture2DArray` — `SizeZ` independent 2D layers per mip.
    #[serde(rename = "Texture2DArray")]
    Array,
    /// `UVolumeTexture` — `SizeZ` depth slices per mip.
    #[serde(rename = "VolumeTexture")]
    Volume,
}

/// Parsed contents of a `UTexture2D`-family export (2D, cube, array, or
/// volume — the class is recorded in [`kind`](Self::kind)).
///
/// Phase 3e. Produced by `texture::texture2d::read_from_kind`; consumed
/// by the `PngHandler` (3e-8, extended for slice composition in #648).
///
/// It carries the segment-1 properties (tagged, or unversioned through a
/// `.usmap` schema), the `FTexturePlatformData` header (`size_x`,
/// `size_y`, `pixel_format`, `num_slices`, `is_cubemap`,
/// `num_mips_in_tail`, `first_mip_to_serialize`, `mip_count`), the
/// per-mip dimension chain
/// ([`mips`](Self::mips)), and, for a virtual texture, the
/// [`virtual_texture`](Self::virtual_texture) blob. The struct is
/// `#[non_exhaustive]` and constructed only inside this crate, so adding
/// fields is non-breaking — matching the [`DataTableData`] precedent.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Texture2DData {
    /// Segment-1 properties (`SRGB`, `CompressionSettings`,
    /// `Filter`, `AddressX`/`AddressY`, `LODBias`, …), decoded by the
    /// standard `FPropertyTag` iterator or, unversioned, the `.usmap`
    /// schema. See
    /// `docs/formats/texture/texture2d.md` §"Segment 1".
    pub properties: property::bag::PropertyBag,
    /// Which texture class this was parsed from (set by the dispatch
    /// entry's reader, not read from the wire). Drives the export layer's
    /// slice composition; the platform-data fields above/below are
    /// class-agnostic. #648.
    pub kind: TextureKind,
    /// Top-mip width in pixels (`FTexturePlatformData::SizeX`). Phase 3e-2.
    pub size_x: u32,
    /// Top-mip height in pixels (`FTexturePlatformData::SizeY`). Phase 3e-2.
    pub size_y: u32,
    /// `EPixelFormat` variant name (e.g. `"PF_DXT5"`) — drives mip-byte
    /// interpretation. Phase 3e-2.
    pub pixel_format: String,
    /// Slice count from `PackedData` (`& 0x3FFF_FFFF`; `1` for a plain
    /// 2D texture). Follows CUE4Parse's `GetNumSlices()` convention of
    /// NOT stripping the overlapping `HasCpuCopy` bit. Phase 3e-2.
    pub num_slices: u32,
    /// Cubemap flag (`PackedData` bit 31). Phase 3e-2.
    pub is_cubemap: bool,
    /// `FOptTexturePlatformData::NumMipsInTail` — the count of trailing
    /// packed mips — when the optional-data record is present
    /// (`PackedData` bit 30), else `None`. The sibling `ExtData` is
    /// read-and-discarded (opaque platform extension data). Phase 3e-2b.
    pub num_mips_in_tail: Option<u32>,
    /// `FirstMipToSerialize` — the top-mip skip-count the cooker applied
    /// for downscaled platforms. Phase 3e-2b.
    pub first_mip_to_serialize: i32,
    /// Number of `FTexture2DMipMap` records that follow in segment 2
    /// (the mip-count prefix). Equals `mips.len()`. Phase 3e-2b.
    pub mip_count: u32,
    /// Per-mip dimensions, in wire order (mip 0 = top mip). When mip data
    /// is serialized (the common case — owner `bSerializeMipData`, true for
    /// UE4/5.0/5.1/5.2 and the default), each entry's encoded bytes are the
    /// `i`-th `FByteBulkData` record this export returns from `read_typed`,
    /// i.e. `mips[i]` ↔ the export's bulk record `i` (positional), resolved
    /// lazily through `Package::resolve_bulk_for_export`. When
    /// `bSerializeMipData` is false (a UE 5.3+ texture) the mips carry no
    /// inline bulk data and contribute no bulk records. This
    /// struct holds only the dimensions either way. Phase 3e-3.
    pub mips: Vec<Texture2DMipMap>,
    /// The parsed `FVirtualTextureBuiltData` blob when the texture's trailing
    /// `bIsVirtual` flag (UE 4.23+, gated by
    /// [`AssetVersion::is_virtual_textures_or_later`](crate::asset::version::AssetVersion::is_virtual_textures_or_later))
    /// is set — marking a sparse/paged **virtual texture** whose pixel data
    /// lives in this blob rather than the (typically empty) standard mip chain
    /// above. `None` for the standard mip-chain textures that are the common
    /// case. A malformed blob fails the whole read (→ `Generic`), so this is
    /// `Some` iff the texture is virtual — query via [`Self::is_virtual`].
    ///
    /// It holds the **structural** fields (header, dispatch tables, layer
    /// formats, fallback colors) and the `FVirtualTextureDataChunk[]` records.
    ///
    /// `Box`ed because virtual textures are rare and the blob is large
    /// (many dispatch `Vec`s): boxing keeps the common non-virtual
    /// `Texture2DData` — and the `Asset::Texture2D` enum variant — small.
    pub virtual_texture:
        Option<Box<crate::asset::exports::texture::virtual_textures::VirtualTextureData>>,
}

impl Texture2DData {
    /// Cheap, zero-allocation empty texture — the discriminant sentinel for
    /// registering the PNG handler in
    /// [`crate::export::HandlerRegistry::all_default_handlers`]
    /// (`std::mem::discriminant` ignores the payload). All fields are zero /
    /// `String::new()` / `Vec::new()`; `properties` is an empty `Tree`.
    /// Mirrors the [`DataTableData::empty`] precedent.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            properties: property::bag::PropertyBag::tree(Vec::new()),
            kind: TextureKind::TwoD,
            size_x: 0,
            size_y: 0,
            pixel_format: String::new(),
            num_slices: 0,
            is_cubemap: false,
            num_mips_in_tail: None,
            first_mip_to_serialize: 0,
            mip_count: 0,
            mips: Vec::new(),
            virtual_texture: None,
        }
    }

    /// Whether this is a virtual (sparse/paged) texture — i.e. its trailing
    /// `bIsVirtual` flag was set and the `FVirtualTextureBuiltData` blob
    /// parsed into [`Self::virtual_texture`]. Single source of truth (no
    /// separate flag field to drift out of sync).
    #[must_use]
    pub fn is_virtual(&self) -> bool {
        self.virtual_texture.is_some()
    }
}

/// Per-mip dimensions of a `UTexture2D` mip chain
/// (`FTexture2DMipMap`'s `SizeX`/`SizeY`/`SizeZ`). The mip's encoded
/// bytes live in the export's positionally-corresponding `FByteBulkData`
/// record (resolved via `Package::resolve_bulk_for_export`), not here.
/// Phase 3e-3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Texture2DMipMap {
    /// Mip width in pixels (block units for block-compressed formats).
    pub size_x: u32,
    /// Mip height.
    pub size_y: u32,
    /// Mip depth (`1` for a plain `Texture2D`; `>1` for volume/array
    /// textures and cubemaps).
    pub size_z: u32,
}

/// Budget, in bytes, for the names and paths one package decode may
/// copy out of its name table.
///
/// Most name-derived values share the table's `Arc<str>`, but a
/// suffixed FName, a soft-object path and a few `String` fields
/// (DataTable row names and row structs, bone and material slot names,
/// unknown type names, string-table ids) build a fresh copy per decoded
/// value. The copied entry can be 64 Ki characters while the reference
/// to it costs a few wire bytes. A suffixed name copied into a `String`
/// is charged twice, once when resolved and once when copied. Bytes parsed
/// again after a failed attempt (a typed reader's fall-through, the
/// SoundWave streaming retry) are charged once, at the costlier attempt's
/// total. 256 MiB matches the per-export `MAX_PAYLOAD_BYTES`; passing it
/// fails the whole package read.
pub(crate) const MAX_DERIVED_STRING_BYTES: u64 = 256 * 1024 * 1024;

/// Test-only accessor for `MAX_DERIVED_STRING_BYTES` (256 MiB).
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_derived_string_bytes() -> u64 {
    MAX_DERIVED_STRING_BYTES
}

/// Decode-time warnings one package decode logs before it suppresses the
/// rest. A crafted package can trip one per Map or Set tag, so without a
/// cap their count is bounded only by the payload bytes.
pub(crate) const MAX_DECODE_WARNINGS: u64 = 32;

/// What [`AssetContext::admit_decode_warning`] lets one decode-time warning
/// do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecodeWarning {
    /// Within the budget: log it.
    Log,
    /// The first past the budget: log the suppression notice instead.
    Notice,
    /// Past the notice: log nothing.
    Silent,
}

/// `tracing::warn!` with `asset = $asset_path` (clamped to
/// [`MAX_UNTRUSTED_PATH_CHARS`](crate::untrusted::MAX_UNTRUSTED_PATH_CHARS))
/// and the given arguments,
/// drawn on `$ctx`'s budget of [`MAX_DECODE_WARNINGS`]: the first warning
/// past it logs one notice that the rest are suppressed instead, and later
/// ones log nothing. Both events
/// take the caller's target, so a per-module filter that shows the warning
/// shows the notice. A warning the subscriber filters out still spends the
/// budget.
macro_rules! decode_warn {
    ($ctx:expr, $asset_path:expr, $($warning:tt)+) => {
        match $ctx.admit_decode_warning() {
            $crate::asset::DecodeWarning::Log => {
                ::tracing::warn!(
                    asset = &*$crate::untrusted::clamp_path($asset_path),
                    $($warning)+
                )
            }
            $crate::asset::DecodeWarning::Notice => ::tracing::warn!(
                asset = &*$crate::untrusted::clamp_path($asset_path),
                limit = $crate::asset::MAX_DECODE_WARNINGS,
                "further decode-time warnings for this package suppressed"
            ),
            $crate::asset::DecodeWarning::Silent => {}
        }
    };
}
pub(crate) use decode_warn;

/// Test-only accessor for `MAX_DECODE_WARNINGS` (32).
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_decode_warnings() -> u64 {
    MAX_DECODE_WARNINGS
}

/// Whether `err` ends a package read instead of degrading one export: a
/// reported allocation failure at any layer a package read reaches (the
/// asset parser's own reservations and buffer growth, FString reads among
/// them; a `.ubulk`/`.uptnl` load or inflate, which reports the pak
/// reader's fault; a [`crate::container::ContainerReader`] that reports
/// one as `io::ErrorKind::OutOfMemory`, a loose file's read among them),
/// a refused
/// [`AssetContext::charge_derived`], or a read the archive's read budget
/// refuses ([`crate::container::pak::PakReader::with_read_budget`]), or a
/// loose container's. Other caps that refuse before allocating, and the
/// bulk-read budgets, degrade.
pub(crate) fn ends_package_read(err: &crate::PaksmithError) -> bool {
    use crate::PaksmithError as E;
    use crate::error::{
        AssetParseFault as A, DecompressionFault as D, IndexParseFault as I, LooseEntryFault,
    };
    match err {
        E::AssetParse {
            fault: A::AllocationFailed { .. } | A::DerivedStringBudgetExceeded { .. },
            ..
        }
        | E::InvalidIndex {
            fault: I::AllocationFailed { .. },
        }
        | E::Decompression {
            fault:
                D::CompressedBlockReserveFailed { .. }
                | D::ZlibScratchReserveFailed { .. }
                | D::Lz4OutputReserveFailed { .. }
                | D::BlockOutputReserveFailed { .. }
                | D::BlockContextUnavailable { .. },
            ..
        } => true,
        E::InvalidIndex { fault } => refused_by_a_read_budget(fault),
        E::LooseEntry {
            fault: LooseEntryFault::ReadBudget { fault },
            ..
        } => refused_by_a_read_budget(fault),
        E::Io(source)
        | E::LooseEntry {
            fault: LooseEntryFault::Unreadable { source },
            ..
        } => source.kind() == std::io::ErrorKind::OutOfMemory,
        _ => false,
    }
}

/// Whether `fault` is a read budget's refusal: a read past the entry's
/// count, or a charge past the budget's bytes.
fn refused_by_a_read_budget(fault: &crate::error::IndexParseFault) -> bool {
    use crate::error::{IndexParseFault as I, OverflowSite, WireField};

    matches!(
        fault,
        I::BoundsExceeded {
            field: WireField::PayloadExtentTotal | WireField::EntryReads,
            ..
        } | I::U64ArithmeticOverflow {
            operation: OverflowSite::PayloadExtentTotal,
            ..
        }
    )
}

/// Running total of the bytes charged by
/// [`AssetContext::charge_derived`], less what a re-parse rewinds (see
/// [`MAX_DERIVED_STRING_BYTES`]), shared by every clone of one context.
#[derive(Debug)]
pub(crate) struct DerivedStringBudget {
    used: AtomicU64,
    limit: u64,
}

impl DerivedStringBudget {
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            used: AtomicU64::new(0),
            limit,
        }
    }

    /// The bytes charged so far, to pass to [`Self::rewind`].
    pub(crate) fn mark(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    /// Set the charge back to `mark` before bytes that a failed attempt
    /// already charged are parsed again, and return that attempt's total for
    /// [`Self::retain`]. Only a read that owns its context may rewind it:
    /// `read_payloads` and `read_unversioned_payloads` decode one export at
    /// a time, so no other charge lands between the mark and the matching
    /// retain.
    pub(crate) fn rewind(&self, mark: u64) -> u64 {
        self.used.swap(mark, Ordering::Relaxed)
    }

    /// Keep at least `total`, a failed attempt's charge, once the re-parse is
    /// done, so the costlier of the two stays counted (#846). An attempt that
    /// falls through without ending the read never passed the limit, since a
    /// refused charge ends the read, so neither does this.
    pub(crate) fn retain(&self, total: u64) {
        let _ = self.used.fetch_max(total, Ordering::Relaxed);
    }
}

impl Default for DerivedStringBudget {
    fn default() -> Self {
        Self::new(MAX_DERIVED_STRING_BYTES)
    }
}

/// Bundle threading the parsed name/import/export tables, version,
/// optional `.usmap` schema registry, and the caller's optional
/// engine-version hint (#656) through downstream property parsers
/// (Phase 2b+).
///
/// **Thread safety:** `AssetContext: Send + Sync`. All components are
/// `Arc`-shared; the bulk resolver's caches, the derived-string budget,
/// the decode-time warning count and the bulk-read ledger use atomics /
/// `OnceLock`, so the context is safe to clone and share across worker
/// threads. Pinned by the `send_sync_assertions` test in `lib.rs`.
///
/// `Arc`-wrapped components so `clone()` is a handful of atomic refcount
/// bumps. (`version` is `Copy`; `mappings` is `Option<Arc<_>>`.) Clones
/// share one budget for copied names, one decode-time warning count and
/// one bulk-read ledger, none of which resets; each [`AssetContext::new`]
/// or [`Package::context`] call starts fresh ones.
///
/// Marked `#[non_exhaustive]` because additional version-gate fields
/// land here without a major bump (`custom_versions` shipped with #355;
/// future ones may follow). Construct via [`AssetContext::new`] or
/// [`Package::context`] — struct-literal construction is blocked at
/// the public-API boundary.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AssetContext {
    /// The parsed FName pool (shared by all import/export references).
    pub names: Arc<NameTable>,
    /// The parsed import table.
    pub imports: Arc<ImportTable>,
    /// The parsed export table.
    pub exports: Arc<ExportTable>,
    /// Version constants the parsers branch on.
    pub version: AssetVersion,
    /// Per-plugin custom-version stamps from the package summary.
    /// Required by readers that gate wire-format fields on a specific
    /// plugin's local version (e.g., `FText::None` gates the
    /// `bHasCultureInvariantString` u32 on `FEditorObjectVersion`).
    /// `Arc`-wrapped to keep `clone()` refcount-cheap.
    pub custom_versions: Arc<custom_version::CustomVersionContainer>,
    /// Optional `.usmap` schema registry. Required when
    /// `summary.package_flags & PKG_UnversionedProperties != 0`; `None`
    /// for tagged-property packages (Phase 2b/2c). `Arc`-wrapped so
    /// multiple Phase 2f call paths can share one parsed `Usmap`
    /// without cloning the registry on every context clone.
    pub mappings: Option<Arc<mappings::Usmap>>,
    /// The package's bulk-data resolver, when reading from a real
    /// container (`Package::read_from*`). Threaded onto the context so
    /// typed readers can resolve a non-inlined (streamed) `FByteBulkData`
    /// payload — e.g. a static mesh's out-of-line LOD geometry — without a
    /// `TypedReaderFn` signature change. `None` for the in-memory test/
    /// header-only construction paths (a reader that needs it then degrades
    /// to [`crate::error::PaksmithError::UnsupportedFeature`]). `Arc`-shared
    /// with `Package::resolver`, so cloning a context stays refcount-cheap.
    pub(crate) bulk_resolver: Option<Arc<bulk_data::BulkDataResolver>>,
    /// Fail-closed guard for the UE5 >= 1008 index-serialized
    /// `FSoftObjectPath` form, where the leading slot is an `i32` index
    /// into the summary's `SoftObjectPaths` list instead of an inline
    /// path. CUE4Parse reads the index only when
    /// `!PKG_FilterEditorOnly && SoftObjectPaths.Length > 0`; paksmith
    /// precomputes an equivalent guard (`PackageSummary::
    /// soft_object_paths_indexed`), comparing the wire count `!= 0` so a
    /// crafted negative count also fails closed. For any well-formed
    /// asset this is `false`: a non-zero `count` requires UE5 >= 1008 (so
    /// `file_version_ue4 == 522`), and an asset lacking
    /// `PKG_FilterEditorOnly` at `file_version_ue4 >= 520` is already
    /// rejected as `UncookedAsset` at the summary boundary. So `true`
    /// only arises for a version-inconsistent crafted asset (UE5 >= 1008
    /// with `file_version_ue4 < 520`); paksmith does not parse the
    /// summary list, so it fails the read closed rather than mis-decode
    /// the `i32` index as an FName. Defaults `false` from
    /// [`AssetContext::new`]; set from the summary only on the
    /// `Package::read_from*` path. #638.
    pub(crate) soft_object_paths_indexed: bool,
    /// The package's parsed UE 5.2+ `FObjectDataResource` table (#642).
    /// Empty for pre-5.2 packages, absent/empty tables, and every
    /// non-package construction path. NON-empty switches every
    /// `FByteBulkData` read in this package to the indexed form (a
    /// single `i32` into this table) — see
    /// [`bulk_data::FByteBulkData::read_from_ctx`]. `Arc` so context
    /// clones are refcount-cheap.
    pub(crate) data_resources: Arc<Vec<data_resource::FObjectDataResource>>,
    /// Out-of-band engine version supplied by a game profile (#656).
    ///
    /// Some wire gates are ENGINE-version gates that the package's own
    /// object versions only approximate — most concretely UE 5.2 and
    /// 5.3 both serialize object version 1009, yet only 5.3 writes
    /// `bSerializeMipData` in a `UTexture2D`'s cooked entry. When a
    /// profile declares the version, the affected gates consult this;
    /// with `None` they keep their established object-version proxy
    /// (paksmith's shipped default), so an unhinted parse is
    /// byte-for-byte what it was before this field existed.
    ///
    /// REFINES, never restricts: a hint can only disambiguate a gate
    /// the wire leaves ambiguous, never raise paksmith's UE 4.14+ asset
    /// floor or reject a package the unhinted path accepts. Defaults
    /// `None` from [`AssetContext::new`]; set on the
    /// `Package::read_from*` path from the caller's profile.
    pub engine_version_hint: Option<engine_hint::UeVersion>,
    /// Bytes of name-derived strings this decode has copied; see
    /// [`MAX_DERIVED_STRING_BYTES`]. Clones share it, so every export
    /// of one `Package::read_from*` call draws on one budget.
    pub(crate) derived_strings: Arc<DerivedStringBudget>,
    /// Bytes this decode's typed readers have charged against each
    /// bulk-data source (#841). Clones share it, like `derived_strings`.
    pub(crate) bulk_reads: Arc<bulk_data::BulkReadLedger>,
    /// Decode-time warnings this decode has asked to log; see
    /// [`MAX_DECODE_WARNINGS`]. Clones share it, like `derived_strings`.
    pub(crate) decode_warnings: Arc<AtomicU64>,
    /// Where the slice a typed reader's cursor spans starts in the
    /// stitched buffer, so in-stream bulk payloads record their position;
    /// set per typed export by the package read. `None` records none.
    pub(crate) payload_base: Option<u64>,
    /// Whether the export a typed reader decodes is a class default object,
    /// which has no object-GUID tail; set per typed export like
    /// `payload_base`. Any site handing a typed reader a context must set it
    /// per export: the default, `false`, reads the tail.
    pub(crate) class_default_object: bool,
}

impl AssetContext {
    /// Construct an `AssetContext`. The public constructor; the struct
    /// is `#[non_exhaustive]` so external callers cannot use a struct
    /// literal.
    #[must_use]
    pub fn new(
        names: Arc<NameTable>,
        imports: Arc<ImportTable>,
        exports: Arc<ExportTable>,
        version: AssetVersion,
        custom_versions: Arc<custom_version::CustomVersionContainer>,
        mappings: Option<Arc<mappings::Usmap>>,
    ) -> Self {
        Self {
            names,
            imports,
            exports,
            version,
            custom_versions,
            mappings,
            bulk_resolver: None,
            // Default: inline soft-path reads. Only the real
            // `Package::read_from*` path (which has the summary in scope)
            // sets this from the editor-index guard. #638.
            soft_object_paths_indexed: false,
            // Default: classic inline bulk headers. Only the real
            // `Package::read_from*` path parses a data-resource table. #642.
            data_resources: Arc::default(),
            // Set from the caller's profile on the
            // `Package::read_from*` path; see the field's own doc.
            engine_version_hint: None,
            derived_strings: Arc::default(),
            bulk_reads: Arc::default(),
            decode_warnings: Arc::default(),
            payload_base: None,
            class_default_object: false,
        }
    }

    /// Spend one of this decode's decode-time warnings; `decode_warn!`
    /// logs what the result allows.
    pub(crate) fn admit_decode_warning(&self) -> DecodeWarning {
        match self.decode_warnings.fetch_add(1, Ordering::Relaxed) {
            seen if seen < MAX_DECODE_WARNINGS => DecodeWarning::Log,
            MAX_DECODE_WARNINGS => DecodeWarning::Notice,
            _ => DecodeWarning::Silent,
        }
    }

    /// Charge `s`, a string built from name-table entries, to this
    /// decode's derived-string budget and hand it back.
    ///
    /// # Errors
    ///
    /// [`AssetParseFault::DerivedStringBudgetExceeded`] once the
    /// strings charged through this context and its clones pass the
    /// budget. The counter keeps the refused bytes, so every later
    /// charge fails too.
    ///
    /// [`AssetParseFault::DerivedStringBudgetExceeded`]: crate::error::AssetParseFault::DerivedStringBudgetExceeded
    pub(crate) fn charge_derived(&self, s: String, asset_path: &str) -> crate::Result<String> {
        let len = s.len() as u64;
        let budget = &self.derived_strings;
        let used = budget.used.fetch_add(len, Ordering::Relaxed);
        if used.saturating_add(len) > budget.limit {
            return Err(crate::PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: crate::error::AssetParseFault::DerivedStringBudgetExceeded {
                    limit: budget.limit,
                },
            });
        }
        Ok(s)
    }

    /// Attach an out-of-band engine-version hint (issue #656).
    ///
    /// A convenience, not a gate: the field is `pub` and settable
    /// directly on an owned value. The builder exists so callers need
    /// neither a struct literal (which `#[non_exhaustive]` blocks from
    /// outside this crate) nor a seventh parameter on `new`. The
    /// in-crate `Package::read_from*` path uses a struct literal and
    /// does not go through this.
    #[must_use]
    pub fn with_engine_version_hint(mut self, hint: Option<engine_hint::UeVersion>) -> Self {
        self.engine_version_hint = hint;
        self
    }
}

#[cfg(test)]
mod ends_package_read_tests {
    use super::ends_package_read;
    use crate::PaksmithError;
    use crate::error::refused_reservation as refused;
    use crate::error::{
        AllocationContext, AssetAllocationContext, AssetParseFault, AssetWireField, BoundsUnit,
        CollectionKind, CompanionFileKind, DecompressionFault, FStringFault, IndexParseFault,
        MappingsAllocationContext, MappingsParseFault, OverflowSite, WireField,
    };

    fn asset_parse(fault: AssetParseFault) -> PaksmithError {
        PaksmithError::AssetParse {
            asset_path: "a.uasset".into(),
            fault,
        }
    }

    fn index(fault: IndexParseFault) -> PaksmithError {
        PaksmithError::InvalidIndex { fault }
    }

    fn decompression(fault: DecompressionFault) -> PaksmithError {
        PaksmithError::Decompression {
            path: "a.ubulk".into(),
            offset: 0,
            fault,
        }
    }

    fn bounds_exceeded(field: WireField) -> PaksmithError {
        index(IndexParseFault::BoundsExceeded {
            field,
            value: 2,
            limit: 1,
            unit: BoundsUnit::Bytes,
            path: Some("a.ubulk".into()),
        })
    }

    fn overflow(operation: OverflowSite) -> PaksmithError {
        index(IndexParseFault::U64ArithmeticOverflow {
            path: Some("a.ubulk".into()),
            operation,
        })
    }

    /// A loose file's read failing with an I/O error of `kind`.
    fn loose_unreadable(kind: std::io::ErrorKind) -> PaksmithError {
        PaksmithError::LooseEntry {
            root: "Mods".into(),
            path: "a.ubulk".into(),
            fault: crate::error::LooseEntryFault::Unreadable {
                source: kind.into(),
            },
        }
    }

    /// A loose container's read budget refusing a read at `field`.
    fn loose_budget(field: WireField) -> PaksmithError {
        let PaksmithError::InvalidIndex { fault } = bounds_exceeded(field) else {
            unreachable!("bounds_exceeded gives an index fault");
        };
        PaksmithError::LooseEntry {
            root: "Mods".into(),
            path: "a.ubulk".into(),
            fault: crate::error::LooseEntryFault::ReadBudget {
                fault: Box::new(fault),
            },
        }
    }

    #[test]
    fn ends_package_read_matches_out_of_memory_and_the_budgets() {
        let ends = [
            bounds_exceeded(WireField::PayloadExtentTotal),
            overflow(OverflowSite::PayloadExtentTotal),
            bounds_exceeded(WireField::EntryReads),
            asset_parse(AssetParseFault::AllocationFailed {
                context: AssetAllocationContext::CollectionElements,
                requested: 1,
                source: refused(),
            }),
            asset_parse(AssetParseFault::DerivedStringBudgetExceeded { limit: 0 }),
            index(IndexParseFault::AllocationFailed {
                context: AllocationContext::InlineCompressionBlocks,
                requested: 1,
                source: refused(),
                path: None,
            }),
            index(IndexParseFault::AllocationFailed {
                context: AllocationContext::EntryPayloadBytes,
                requested: 1,
                source: refused(),
                path: Some("a.ubulk".into()),
            }),
            decompression(DecompressionFault::CompressedBlockReserveFailed {
                block_index: 0,
                requested: 1,
                source: refused(),
            }),
            decompression(DecompressionFault::ZlibScratchReserveFailed {
                block_index: 0,
                requested: 1,
                already_committed: 0,
                source: refused(),
            }),
            decompression(DecompressionFault::Lz4OutputReserveFailed {
                block_index: 0,
                requested: 1,
                source: refused(),
            }),
            decompression(DecompressionFault::BlockOutputReserveFailed {
                codec: "zstd",
                block_index: 0,
                requested: 1,
                source: refused(),
            }),
            decompression(DecompressionFault::BlockContextUnavailable {
                codec: "zstd",
                block_index: 0,
            }),
            PaksmithError::Io(std::io::Error::from(std::io::ErrorKind::OutOfMemory)),
            loose_unreadable(std::io::ErrorKind::OutOfMemory),
            loose_budget(WireField::EntryReads),
            loose_budget(WireField::PayloadExtentTotal),
        ];
        for err in &ends {
            assert!(ends_package_read(err), "{err:?}");
        }
    }

    #[test]
    fn ends_package_read_leaves_recoverable_faults_to_the_caller() {
        let degrades = [
            asset_parse(AssetParseFault::BulkDataParseReadsExceedSource {
                tier: crate::asset::bulk_data::BulkDataTier::Streaming,
                charged: 2,
                source_len: 1,
            }),
            asset_parse(AssetParseFault::CollectionElementCountExceeded {
                collection: CollectionKind::Array,
                count: 2,
                limit: 1,
            }),
            asset_parse(AssetParseFault::MissingCompanionFile {
                kind: CompanionFileKind::Ubulk,
            }),
            asset_parse(AssetParseFault::BulkDataPackageBudgetExceeded {
                resolved: 2,
                cap: 1,
            }),
            asset_parse(AssetParseFault::BulkDataChunkSizeTooSmall {
                chunk_size: 1,
                chunk_count: 2,
                minimum: 32_768,
            }),
            PaksmithError::MappingsParse {
                fault: MappingsParseFault::AllocationFailed {
                    context: MappingsAllocationContext::NameTable,
                    requested: 1,
                    source: refused(),
                },
            },
            asset_parse(AssetParseFault::UnexpectedEof {
                field: AssetWireField::PropertyTagName,
            }),
            index(IndexParseFault::FStringMalformed {
                kind: FStringFault::LengthIsZero,
            }),
            bounds_exceeded(WireField::UncompressedSize),
            overflow(OverflowSite::PayloadEnd),
            decompression(DecompressionFault::SizeUnderrun {
                actual: 1,
                expected: 2,
            }),
            decompression(DecompressionFault::ZlibStreamError {
                block_index: 0,
                kind: std::io::ErrorKind::InvalidData,
                message: "bad".into(),
            }),
            decompression(DecompressionFault::BlockDecodeFailed {
                codec: "zstd",
                block_index: 0,
                message: "bad".into(),
            }),
            PaksmithError::Io(std::io::Error::other("disk")),
            loose_unreadable(std::io::ErrorKind::PermissionDenied),
            loose_budget(WireField::UncompressedSize),
            PaksmithError::EntryNotFound {
                path: "a.ubulk".into(),
            },
            PaksmithError::UnsupportedFeature {
                context: "tiles".into(),
            },
        ];
        for err in &degrades {
            assert!(!ends_package_read(err), "{err:?}");
        }
    }
}

#[cfg(test)]
mod derived_string_budget_tests {
    use super::*;
    use crate::asset::property::test_utils::{
        assert_derived_budget_exceeded, make_ctx, with_derived_budget,
    };

    #[test]
    fn charges_up_to_the_limit_then_refuses() {
        let ctx = with_derived_budget(make_ctx(&[]), 5);
        assert_eq!(ctx.charge_derived("abc".into(), "x").unwrap(), "abc");
        assert_eq!(ctx.charge_derived("de".into(), "x").unwrap(), "de");
        assert_derived_budget_exceeded(ctx.charge_derived("f".into(), "x"), 5);
    }

    #[test]
    fn a_refused_charge_keeps_the_budget_spent() {
        let ctx = with_derived_budget(make_ctx(&[]), 4);
        assert_derived_budget_exceeded(ctx.charge_derived("abcde".into(), "x"), 4);
        assert_derived_budget_exceeded(ctx.charge_derived(String::new(), "x"), 4);
    }

    #[test]
    fn clones_share_one_budget() {
        let ctx = with_derived_budget(make_ctx(&[]), 4);
        let clone = ctx.clone();
        assert_eq!(ctx.charge_derived("ab".into(), "x").unwrap(), "ab");
        assert_eq!(clone.charge_derived("cd".into(), "x").unwrap(), "cd");
        assert_derived_budget_exceeded(ctx.charge_derived("e".into(), "x"), 4);
    }

    #[test]
    fn a_rewound_attempt_keeps_the_costlier_total() {
        let ctx = with_derived_budget(make_ctx(&[]), 10);
        let budget = &ctx.derived_strings;
        let _ = ctx.charge_derived("abc".into(), "x").unwrap();
        assert_eq!(budget.mark(), 3);
        let _ = ctx.charge_derived("defgh".into(), "x").unwrap();
        assert_eq!(budget.rewind(3), 8);
        let _ = ctx
            .charge_derived("ijklmno".into(), "x")
            .expect("fits only after the rewind");
        budget.retain(8);
        assert_eq!(budget.mark(), 10, "retain never lowers the charge");
        let _ = budget.rewind(3);
        budget.retain(8);
        assert_eq!(budget.mark(), 8, "retain raises the charge to the total");
    }

    #[test]
    fn asset_context_new_starts_a_full_budget() {
        let ctx = make_ctx(&[]);
        assert_eq!(ctx.derived_strings.limit, MAX_DERIVED_STRING_BYTES);
        assert_eq!(ctx.derived_strings.used.load(Ordering::Relaxed), 0);
        assert_eq!(MAX_DERIVED_STRING_BYTES, 256 * 1024 * 1024);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn accessor_reads_the_live_cap() {
        assert_eq!(max_derived_string_bytes(), MAX_DERIVED_STRING_BYTES);
    }
}

#[cfg(test)]
mod decode_warning_budget_tests {
    use super::*;
    use crate::asset::property::test_utils::{make_ctx, with_decode_warnings_spent};
    use crate::untrusted::test_support::lines_counted;

    #[test]
    fn admits_the_cap_then_one_notice_then_nothing() {
        let ctx = make_ctx(&[]);
        for _ in 0..MAX_DECODE_WARNINGS {
            assert_eq!(ctx.admit_decode_warning(), DecodeWarning::Log);
        }
        assert_eq!(ctx.admit_decode_warning(), DecodeWarning::Notice);
        assert_eq!(ctx.admit_decode_warning(), DecodeWarning::Silent);
        assert_eq!(MAX_DECODE_WARNINGS, 32);
    }

    /// The cap's worth of warnings, then one notice in their place, both
    /// under the caller's target.
    #[tracing_test::traced_test]
    #[test]
    fn decode_warn_logs_the_cap_then_one_notice_under_the_callers_target() {
        let ctx = make_ctx(&[]);
        for _ in 0..MAX_DECODE_WARNINGS + 2 {
            decode_warn!(ctx, "p.uasset", "probe warning");
        }

        let cap = usize::try_from(MAX_DECODE_WARNINGS).unwrap();
        logs_assert(lines_counted("probe warning", cap));
        logs_assert(lines_counted("for this package suppressed", 1));
        let limit = format!("limit={MAX_DECODE_WARNINGS}");
        logs_assert(|lines: &[&str]| {
            let mut both = lines
                .iter()
                .filter(|l| l.contains("probe warning") || l.contains("suppressed"));
            match both.find(|l| !(l.contains(module_path!()) && l.contains("asset=\"p.uasset\""))) {
                Some(line) => Err(format!(
                    "not under {} with its asset: {line}",
                    module_path!()
                )),
                None => Ok(()),
            }
        });
        logs_assert(|lines: &[&str]| {
            lines
                .iter()
                .any(|l| l.contains("suppressed") && l.contains(&limit))
                .then_some(())
                .ok_or_else(|| format!("no notice with {limit}"))
        });
    }

    /// The warning arm and the notice arm both carry a long asset path
    /// clamped.
    #[tracing_test::traced_test]
    #[test]
    fn decode_warn_clamps_a_long_asset_path_in_both_arms() {
        use crate::untrusted::test_support::{long_path, long_path_cut};

        let ctx = make_ctx(&[]);
        let path = long_path();
        for _ in 0..=MAX_DECODE_WARNINGS {
            decode_warn!(ctx, &path, "probe warning");
        }

        let field = format!("asset=\"{}\"", long_path_cut());
        let both = usize::try_from(MAX_DECODE_WARNINGS).unwrap() + 1;
        logs_assert(lines_counted(&field, both));
        logs_assert(lines_counted("for this package suppressed", 1));
        assert!(!logs_contain("TAIL"));
    }

    #[test]
    fn the_spent_test_budget_is_past_its_notice() {
        let spent = with_decode_warnings_spent(make_ctx(&[]));
        assert_eq!(spent.admit_decode_warning(), DecodeWarning::Silent);
    }

    #[test]
    fn clones_share_one_budget_and_each_context_starts_fresh() {
        let ctx = make_ctx(&[]);
        let _ = ctx.clone().admit_decode_warning();
        assert_eq!(ctx.decode_warnings.load(Ordering::Relaxed), 1);
        assert_eq!(make_ctx(&[]).decode_warnings.load(Ordering::Relaxed), 0);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn accessor_reads_the_live_cap() {
        assert_eq!(max_decode_warnings(), MAX_DECODE_WARNINGS);
    }
}

#[cfg(all(test, feature = "__test_utils"))]
mod tests {
    use super::*;

    #[test]
    fn texture_kind_serializes_as_engine_class_names() {
        // These tokens flow verbatim into the CLI `inspect` JSON under
        // schema_version 1 — once shipped they are frozen. The engine
        // class names match the `Asset` tag convention and the dispatch
        // keys; the Rust variant names (`TwoD` etc.) must never leak.
        for (kind, token) in [
            (TextureKind::TwoD, "\"Texture2D\""),
            (TextureKind::Cube, "\"TextureCube\""),
            (TextureKind::Array, "\"Texture2DArray\""),
            (TextureKind::Volume, "\"VolumeTexture\""),
        ] {
            assert_eq!(serde_json::to_string(&kind).expect("serialize"), token);
        }
    }

    #[test]
    fn asset_generic_clone_and_debug() {
        // Phase 3 per-export shape: Asset::Generic wraps a single
        // export's PropertyBag (not the whole Package).
        let bag = crate::asset::property::bag::PropertyBag::opaque(vec![0u8; 32]);
        let asset = Asset::Generic(bag);
        let cloned = asset.clone();
        let dbg = format!("{cloned:?}");
        assert!(dbg.starts_with("Generic("), "got: {dbg}");
    }

    #[test]
    fn asset_generic_serializes_with_externally_tagged_shape() {
        // Pin the externally-tagged JSON shape: {"Generic": <PropertyBag JSON>}.
        // The inner PropertyBag has `#[serde(tag = "kind", rename_all = "snake_case")]`
        // so an Opaque bag renders as {"kind": "opaque", "bytes": <count>}.
        // Phase 3 sub-phases (3d-3h) add typed Asset variants (DataTable,
        // Texture2D, etc.) under sibling tags ("DataTable", "Texture2D", ...).
        let bag = crate::asset::property::bag::PropertyBag::opaque(vec![0u8; 32]);
        let asset = Asset::Generic(bag);
        let json = serde_json::to_string(&asset).unwrap();
        assert!(
            json.starts_with(r#"{"Generic":{"kind":"opaque""#),
            "expected externally-tagged Generic shape; got: {json}"
        );
        assert!(
            json.contains(r#""bytes":32"#),
            "expected PropertyBag::Opaque byte count; got: {json}"
        );
    }

    #[test]
    fn skeletal_mesh_empty_is_constructible_and_matches_variant() {
        let asset = Asset::SkeletalMesh(SkeletalMeshData::empty());
        assert!(matches!(asset, Asset::SkeletalMesh(_)));
        let Asset::SkeletalMesh(d) = asset else {
            unreachable!()
        };
        assert_eq!(d.skeleton.bones, [] as [BoneInfo; 0]);
        assert_eq!(d.lods, [] as [SkeletalMeshLod; 0]);
        assert!(!d.cooked);
    }

    #[test]
    fn skel_mesh_section_carries_render_fields() {
        // Construct with the PR3 render fields and read every one back. The
        // signed `-1` / `>0` literals pin against `delete -` / wrong-value
        // mutants (the struct `Default` would give `0`/`false`).
        let section = SkelMeshSection {
            material_index: 2,
            base_index: 36,
            num_triangles: 12,
            base_vertex_index: 7,
            num_vertices: 24,
            max_bone_influences: 4,
            bone_map: vec![5u16, 9, 13],
            recompute_tangent: true,
            recompute_tangents_vertex_mask_channel: 3,
            cast_shadow: true,
            visible_in_ray_tracing: true,
            disabled: false,
            correspond_cloth_asset_index: -1,
            has_cloth_data: true,
        };
        assert_eq!(section.bone_map, vec![5u16, 9, 13]);
        assert!(section.recompute_tangent);
        assert_eq!(section.recompute_tangents_vertex_mask_channel, 3);
        assert!(section.cast_shadow);
        assert!(section.visible_in_ray_tracing);
        assert!(!section.disabled);
        assert_eq!(section.correspond_cloth_asset_index, -1);
        assert!(section.has_cloth_data);
    }

    #[test]
    fn skeletal_mesh_lod_carries_bone_arrays() {
        // Construct with the PR4 bone arrays and read each back. Pins against
        // `delete` / field-swap mutants (the struct `Default` gives empty Vecs).
        let lod = SkeletalMeshLod {
            active_bone_indices: vec![1u16, 2, 3],
            required_bones: vec![0u16, 4, 7, 9],
            ..SkeletalMeshLod::default()
        };
        assert_eq!(lod.active_bone_indices, vec![1u16, 2, 3]);
        assert_eq!(lod.required_bones, vec![0u16, 4, 7, 9]);
    }

    #[test]
    fn skeletal_mesh_lod_default_bone_arrays_are_empty() {
        let lod = SkeletalMeshLod::default();
        assert_eq!(lod.active_bone_indices, [] as [u16; 0]);
        assert_eq!(lod.required_bones, [] as [u16; 0]);
    }

    #[test]
    fn bone_weights_len_and_is_empty_track_population() {
        // Default / no-skin is empty in both reads.
        let empty = BoneWeights::default();
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());

        // A populated U8 buffer reports its vertex count and is NOT empty —
        // pins `is_empty -> true` and `len -> 0` mutants on both variants.
        let u8_buf = BoneWeights::U8(vec![[0u8; 8], [1u8; 8]]);
        assert_eq!(u8_buf.len(), 2);
        assert!(!u8_buf.is_empty());

        let u16_buf = BoneWeights::U16(vec![[0u16; 8]]);
        assert_eq!(u16_buf.len(), 1);
        assert!(!u16_buf.is_empty());
    }

    #[test]
    fn skel_mesh_section_default_is_zeroed() {
        let section = SkelMeshSection::default();
        assert_eq!(section.bone_map, [] as [u16; 0]);
        assert!(!section.recompute_tangent);
        assert_eq!(section.recompute_tangents_vertex_mask_channel, 0);
        assert!(!section.cast_shadow);
        assert!(!section.visible_in_ray_tracing);
        assert!(!section.disabled);
        assert_eq!(section.correspond_cloth_asset_index, 0);
        assert!(!section.has_cloth_data);
    }
}
