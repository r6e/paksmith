//! `FCustomVersion` + container.
//!
//! Per-plugin version stamp serialized into the package summary. The
//! container is `i32 count` followed by `count` records, each `FGuid`
//! (16 bytes) + `i32 version`.
//!
//! Phase 2a reads only the "Optimized" layout that `LegacyFileVersion -6`
//! introduced — older (-3 to -5) archives used an extra FString name per
//! record (the `Guids` enum variant), but they predate our
//! `LegacyFileVersion ≤ -7` floor.

use std::io::Read;
#[cfg(any(test, feature = "__test_utils"))]
use std::io::Write;

#[cfg(any(test, feature = "__test_utils"))]
use byteorder::WriteBytesExt;
use byteorder::{LittleEndian, ReadBytesExt};
use serde::{Deserialize, Serialize};

use crate::asset::FGuid;
use crate::error::{AssetParseFault, AssetWireField, BoundsUnit, PaksmithError, try_reserve_asset};
use crate::seams::AssetSeam;

/// Structural cap on the wire-claimed custom-version count. Bombed-
/// out archives won't get past this to allocate the Vec.
const MAX_CUSTOM_VERSIONS: u32 = 1024;

/// `FEditorObjectVersion` GUID. Cited via the community-derived
/// `unreal_asset@f4df5d8` custom-version registry
/// (`Guid::from_ints(0xE4B068ED, 0xF49442E9, 0xA231DA0B, 0x2E46BB41)`)
/// — paksmith's `FGuid` stores raw wire bytes (4 LE u32s).
pub const EDITOR_OBJECT_VERSION_GUID: FGuid = FGuid::from_bytes([
    0xED, 0x68, 0xB0, 0xE4, // A = 0xE4B068ED (LE)
    0xE9, 0x42, 0x94, 0xF4, // B = 0xF49442E9 (LE)
    0x0B, 0xDA, 0x31, 0xA2, // C = 0xA231DA0B (LE)
    0x41, 0xBB, 0x46, 0x2E, // D = 0x2E46BB41 (LE)
]);

/// `FEditorObjectVersion::CultureInvariantTextSerializationKeyStability`
/// — the first editor-object-version that emits the
/// `bHasCultureInvariantString` u32 onto the wire for `FText` whose
/// `HistoryType` is `None`. Position 32 (verified against BOTH
/// CUE4Parse@cf74fc32 and the unreal_asset (AstroTechies/unrealmodding)
/// `FEditorObjectVersion` enum — both list it at 32; UE 4.23). The
/// earlier `33` was an off-by-one miscount.
pub const EDITOR_OBJECT_VERSION_CULTURE_INVARIANT_KEY_STABILITY: i32 = 32;

/// `FFrameworkObjectVersion` GUID. Cited via CUE4Parse
/// `FFrameworkObjectVersion.cs` (`new(0xCFFC743F, 0x43B04480, 0x939114DF,
/// 0x171D2073)`) — paksmith's `FGuid` stores raw wire bytes (4 LE u32s).
pub const FRAMEWORK_OBJECT_VERSION_GUID: FGuid = FGuid::from_bytes([
    0x3F, 0x74, 0xFC, 0xCF, // A = 0xCFFC743F (LE)
    0x80, 0x44, 0xB0, 0x43, // B = 0x43B04480 (LE)
    0xDF, 0x14, 0x91, 0x93, // C = 0x939114DF (LE)
    0x73, 0x20, 0x1D, 0x17, // D = 0x171D2073 (LE)
]);

/// `FFrameworkObjectVersion::RemoveSoundWaveCompressionName` — the framework
/// object-version at/after which `USoundWave` stops serializing the dummy
/// `FName` compression-name field. Per CUE4Parse `FFrameworkObjectVersion.cs`,
/// position 12 (counting from `BeforeCustomVersionWasAdded = 0`; the immediate
/// predecessor is `PhysAssetUseSkeletalBodySetup`).
pub const FRAMEWORK_OBJECT_VERSION_REMOVE_SOUND_WAVE_COMPRESSION_NAME: i32 = 12;

/// `FCoreObjectVersion` GUID. Cited via CUE4Parse `FCoreObjectVersion.cs`
/// (`new(0x375EC13C, 0x06E448FB, 0xB50084F0, 0x262A717E)`) — paksmith's `FGuid`
/// stores raw wire bytes (4 LE u32s, same convention as
/// [`EDITOR_OBJECT_VERSION_GUID`]).
pub const CORE_OBJECT_VERSION_GUID: FGuid = FGuid::from_bytes([
    0x3C, 0xC1, 0x5E, 0x37, // A = 0x375EC13C (LE)
    0xFB, 0x48, 0xE4, 0x06, // B = 0x06E448FB (LE)
    0xF0, 0x84, 0x00, 0xB5, // C = 0xB50084F0 (LE)
    0x7E, 0x71, 0x2A, 0x26, // D = 0x262A717E (LE)
]);

/// `FRenderingObjectVersion` GUID. Cited via CUE4Parse `FRenderingObjectVersion.cs`
/// (`new(0x12F88B9F, 0x88754AFC, 0xA67CD90C, 0x383ABD29)`) — paksmith's `FGuid`
/// stores raw wire bytes (4 LE u32s).
pub const RENDERING_OBJECT_VERSION_GUID: FGuid = FGuid::from_bytes([
    0x9F, 0x8B, 0xF8, 0x12, // A = 0x12F88B9F (LE)
    0xFC, 0x4A, 0x75, 0x88, // B = 0x88754AFC (LE)
    0x0C, 0xD9, 0x7C, 0xA6, // C = 0xA67CD90C (LE)
    0x29, 0xBD, 0x3A, 0x38, // D = 0x383ABD29 (LE)
]);

/// `FRenderingObjectVersion::IncreaseNormalPrecision` (position 26; UEViewer's
/// `UE4Version.h` spells it out). Stock UE 4.19 records 25 and 4.20 records 26.
pub(crate) const INCREASE_NORMAL_PRECISION: i32 = 26;

/// `FRenderingObjectVersion::MaterialShaderMapIdSerialization` — the first
/// rendering-object version at/after which a cooked skeletal mesh uses the
/// new `FStaticLODModel::SerializeRenderItem` format (UE 4.24; `Game >= UE4.24`
/// per CUE4Parse `VersionContainer`). `VirtualTexturedLightmapsV2` (UE 4.23)
/// precedes it. Verified against CUE4Parse FRenderingObjectVersion.cs @ cf74fc32.
///
/// Position 36 (counting from `BeforeCustomVersionWasAdded = 0`; the immediate
/// predecessor is `RemovedSM4 = 35`). Cross-anchored against paksmith's existing
/// [`TEXTURE_STREAMING_MESH_UV_CHANNEL_DATA`] (`= 10`, the same enum's
/// `TextureStreamingMeshUVChannelData`) — the same count method reproduces that
/// known-good value; the engine-version switch lists `< GAME_UE4_25 =>
/// MaterialShaderMapIdSerialization`, confirming the UE4.24 mapping.
pub const MATERIAL_SHADER_MAP_ID_SERIALIZATION: i32 = 36;

/// `FRenderingObjectVersion::StaticMeshSectionForceOpaqueField`, the successor
/// of [`MATERIAL_SHADER_MAP_ID_SERIALIZATION`] (position 37; UEViewer's
/// `UE4Version.h` spells it out). Stock UE 4.24 records 36 and 4.25 records 43.
pub(crate) const STATIC_MESH_SECTION_FORCE_OPAQUE_FIELD: i32 = 37;

/// `FFortniteMainBranchObjectVersion` GUID. Cited via CUE4Parse
/// `FFortniteMainBranchObjectVersion.cs`
/// (`new(0x601D1886, 0xAC644F84, 0xAA16D3DE, 0x0DEAC7D6)`) — paksmith's `FGuid`
/// stores raw wire bytes (4 LE u32s).
pub const FORTNITE_MAIN_BRANCH_OBJECT_VERSION_GUID: FGuid = FGuid::from_bytes([
    0x86, 0x18, 0x1D, 0x60, // A = 0x601D1886 (LE)
    0x84, 0x4F, 0x64, 0xAC, // B = 0xAC644F84 (LE)
    0xDE, 0xD3, 0x16, 0xAA, // C = 0xAA16D3DE (LE)
    0xD6, 0xC7, 0xEA, 0x0D, // D = 0x0DEAC7D6 (LE)
]);

/// `FEditorObjectVersion::RefactorMeshEditorMaterials` — the editor-object
/// version at/after which `FSkeletalMaterial`/`FStaticMaterial` serialize a
/// `MaterialSlotName` `FName`. Per CUE4Parse `FEditorObjectVersion.cs`,
/// position 8 (anchor `CultureInvariantTextSerializationKeyStability = 32`,
/// counting back; uses [`EDITOR_OBJECT_VERSION_GUID`]). Both CUE4Parse@cf74fc32
/// and unreal_asset@f4df5d8 list the anchor at 32 (see
/// [`EDITOR_OBJECT_VERSION_CULTURE_INVARIANT_KEY_STABILITY`]).
pub const REFACTOR_MESH_EDITOR_MATERIALS: i32 = 8;

/// `FCoreObjectVersion::SkeletalMaterialEditorDataStripping` — the core-object
/// version at/after which `FSkeletalMaterial` serializes the
/// `bSerializeImportedMaterialSlotName` bool. Per CUE4Parse
/// `FCoreObjectVersion.cs`, position 3 (anchor `EnumProperties = 2`; uses
/// [`CORE_OBJECT_VERSION_GUID`]).
pub const SKELETAL_MATERIAL_EDITOR_DATA_STRIPPING: i32 = 3;

/// `FRenderingObjectVersion::TextureStreamingMeshUVChannelData` — the
/// rendering-object version at/after which `FSkeletalMaterial`/`FStaticMaterial`
/// serialize the `FMeshUVChannelInfo UVChannelData` struct. Per CUE4Parse
/// `FRenderingObjectVersion.cs`, position 10 (anchor
/// `MapBuildDataSeparatePackage = 9`; uses [`RENDERING_OBJECT_VERSION_GUID`]).
pub const TEXTURE_STREAMING_MESH_UV_CHANNEL_DATA: i32 = 10;

/// `FFortniteMainBranchObjectVersion::MeshMaterialSlotOverlayMaterialAdded` —
/// the Fortnite-main-branch version at/after which `FSkeletalMaterial`/
/// `FStaticMaterial` serialize the `OverlayMaterialInterface` `FPackageIndex`
/// (UE5). Per CUE4Parse `FFortniteMainBranchObjectVersion.cs`, position 196
/// (anchor `PCGAttributeSetToPointAlwaysConverts = 195`; uses
/// [`FORTNITE_MAIN_BRANCH_OBJECT_VERSION_GUID`]).
pub const MESH_MATERIAL_SLOT_OVERLAY_MATERIAL_ADDED: i32 = 196;

/// `FSkeletalMeshCustomVersion` GUID. Cited via CUE4Parse
/// `FSkeletalMeshCustomVersion.cs` @ `cf74fc32`
/// (`new(0xD78A4A00, 0xE8584697, 0xBAA819B5, 0x487D46B4)`) — paksmith's `FGuid`
/// stores raw wire bytes (4 LE u32s, same convention as
/// [`EDITOR_OBJECT_VERSION_GUID`]).
pub const SKELETAL_MESH_CUSTOM_VERSION_GUID: FGuid = FGuid::from_bytes([
    0x00, 0x4A, 0x8A, 0xD7, // A = 0xD78A4A00 (LE)
    0x97, 0x46, 0x58, 0xE8, // B = 0xE8584697 (LE)
    0xB5, 0x19, 0xA8, 0xBA, // C = 0xBAA819B5 (LE)
    0xB4, 0x46, 0x7D, 0x48, // D = 0x487D46B4 (LE)
]);

/// `FSkeletalMeshCustomVersion::SplitModelAndRenderData` — the skeletal-mesh
/// custom version at/after which `USkeletalMesh.Deserialize` splits editor
/// `LODModels` from cooked render data, gating the editor-LODModels read on
/// `!IsEditorDataStripped()` and emitting the `bCooked` bool. Below this, the
/// legacy `FStaticLODModel` array is read inline with no `bCooked` field. Per
/// CUE4Parse `FSkeletalMeshCustomVersion.cs`, position 12 (anchor
/// `RemoveSourceData = 11`; uses [`SKELETAL_MESH_CUSTOM_VERSION_GUID`]).
pub const SPLIT_MODEL_AND_RENDER_DATA: i32 = 12;

/// `FSkeletalMeshCustomVersion::CompactClothVertexBuffer` — the skeletal-mesh
/// custom version at/after which `FSkeletalMeshVertexClothBuffer` serializes its
/// `ClothIndexMapping` (`TArray<uint64>`) after the bulk cloth data. Below this
/// the mapping is absent. Per CUE4Parse `FSkeletalMeshCustomVersion.cs` @
/// `cf74fc32`, position 10 (pair-anchored against this enum's
/// [`SPLIT_MODEL_AND_RENDER_DATA`] (`= 12`) and `RemoveSourceData = 11`, both of
/// which immediately follow it; uses [`SKELETAL_MESH_CUSTOM_VERSION_GUID`]).
/// Always on for the cooked UE 4.24+ skeletal meshes paksmith reads.
pub const COMPACT_CLOTH_VERTEX_BUFFER: i32 = 10;

/// `FRecomputeTangentCustomVersion` GUID. Cited via CUE4Parse
/// `FRecomputeTangentCustomVersion.cs`
/// (`new(0x5579F886, 0x933A4C1F, 0x83BA087B, 0x6361B92F)`) — paksmith's `FGuid`
/// stores raw wire bytes (4 LE u32s, same convention as
/// [`EDITOR_OBJECT_VERSION_GUID`]).
pub const RECOMPUTE_TANGENT_CUSTOM_VERSION_GUID: FGuid = FGuid::from_bytes([
    0x86, 0xF8, 0x79, 0x55, // A = 0x5579F886 (LE)
    0x1F, 0x4C, 0x3A, 0x93, // B = 0x933A4C1F (LE)
    0x7B, 0x08, 0xBA, 0x83, // C = 0x83BA087B (LE)
    0x2F, 0xB9, 0x61, 0x63, // D = 0x6361B92F (LE)
]);

/// `FRecomputeTangentCustomVersion::RecomputeTangentVertexColorMask` — the
/// recompute-tangent custom version at/after which `FSkelMeshSection` serializes
/// the `RecomputeTangentsVertexMaskChannel` `u8`. Per CUE4Parse
/// `FRecomputeTangentCustomVersion.cs`, position 2 (oracle-verified value; uses
/// [`RECOMPUTE_TANGENT_CUSTOM_VERSION_GUID`]).
pub const RECOMPUTE_TANGENT_VERTEX_COLOR_MASK: i32 = 2;

/// `FAnimObjectVersion` GUID. Cited via CUE4Parse `FAnimObjectVersion.cs`
/// @ `cf74fc32` (`new(0xAF43A65D, 0x7FD34947, 0x98733E8E, 0xD9C1BB05)`) —
/// paksmith's `FGuid` stores raw wire bytes (4 LE u32s, same convention as
/// [`EDITOR_OBJECT_VERSION_GUID`]).
pub const ANIM_OBJECT_VERSION_GUID: FGuid = FGuid::from_bytes([
    0x5D, 0xA6, 0x43, 0xAF, // A = 0xAF43A65D (LE)
    0x47, 0x49, 0xD3, 0x7F, // B = 0x7FD34947 (LE)
    0x8E, 0x3E, 0x73, 0x98, // C = 0x98733E8E (LE)
    0x05, 0xBB, 0xC1, 0xD9, // D = 0xD9C1BB05 (LE)
]);

/// `FAnimObjectVersion::IncreaseBoneIndexLimitPerChunk` — the anim version
/// at/after which `FSkinWeightVertexBuffer`'s new cooked format serializes the
/// `bUse16BitBoneIndex` bool (bone indices widen from `uint8` to `uint16`). Per
/// CUE4Parse `FAnimObjectVersion.cs` @ `cf74fc32`, position 4 (base
/// `BeforeCustomVersionWasAdded = 0`; the immediate predecessor is
/// `SerializeRigVMRegisterArrayState = 3`; uses [`ANIM_OBJECT_VERSION_GUID`]).
pub const INCREASE_BONE_INDEX_LIMIT_PER_CHUNK: i32 = 4;

/// `FAnimObjectVersion::UnlimitedBoneInfluences` — the anim version at/after
/// which `FSkinWeightVertexBuffer` switches from the legacy fixed-influence
/// layout to the new variable-influence cooked format (`bNewWeightFormat =
/// FAnimObjectVersion >= UnlimitedBoneInfluences`). Per CUE4Parse
/// `FAnimObjectVersion.cs` @ `cf74fc32`, position 5 (immediately follows
/// `IncreaseBoneIndexLimitPerChunk = 4`; uses [`ANIM_OBJECT_VERSION_GUID`]).
pub const UNLIMITED_BONE_INFLUENCES: i32 = 5;

/// `FUE5MainStreamObjectVersion` GUID. Cited via CUE4Parse
/// `FUE5MainStreamObjectVersion.cs`
/// (`new(0x697DD581, 0xE64F41AB, 0xAA4A51EC, 0xBEB7B628)`) — paksmith's `FGuid`
/// stores raw wire bytes (4 LE u32s).
pub const UE5_MAIN_STREAM_OBJECT_VERSION_GUID: FGuid = FGuid::from_bytes([
    0x81, 0xD5, 0x7D, 0x69, // A = 0x697DD581 (LE)
    0xAB, 0x41, 0x4F, 0xE6, // B = 0xE64F41AB (LE)
    0xEC, 0x51, 0x4A, 0xAA, // C = 0xAA4A51EC (LE)
    0x28, 0xB6, 0xB7, 0xBE, // D = 0xBEB7B628 (LE)
]);

/// `FUE5MainStreamObjectVersion::SkelMeshSectionVisibleInRayTracingFlagAdded` —
/// the UE5-main-stream version at/after which `FSkelMeshSection` serializes the
/// `bVisibleInRayTracing` flag. Per CUE4Parse `FUE5MainStreamObjectVersion.cs`,
/// position 54 (`RayTracedShadowsType=53` precedes it); `FUE5MainStreamObjectVersion`
/// (oracle-verified value; uses [`UE5_MAIN_STREAM_OBJECT_VERSION_GUID`]).
pub const SKEL_MESH_SECTION_VISIBLE_IN_RAY_TRACING_FLAG_ADDED: i32 = 54;

/// `FUE5MainStreamObjectVersion::IncreasedSkinWeightPrecision` — the
/// UE5-main-stream version at/after which `FSkinWeightVertexBuffer`'s new cooked
/// format serializes the `bUse16BitBoneWeight` bool (skin weights widen from
/// `uint8` to `uint16`). UE5-only — never fires for a UE4 skeletal mesh.
/// Per CUE4Parse `FUE5MainStreamObjectVersion.cs` @
/// `cf74fc32`, position 90. Cross-anchored against this enum's
/// [`SKEL_MESH_SECTION_VISIBLE_IN_RAY_TRACING_FLAG_ADDED`] (`= 54`, +36 forward;
/// the same count method reproduces that known-good value); uses
/// [`UE5_MAIN_STREAM_OBJECT_VERSION_GUID`].
pub const INCREASED_SKIN_WEIGHT_PRECISION: i32 = 90;

/// `FUE5ReleaseStreamObjectVersion` GUID. Cited via CUE4Parse
/// `FUE5ReleaseStreamObjectVersion.cs`
/// (`new(0xD89B5E42, 0x24BD4D46, 0x8412ACA8, 0xDF641779)`) — paksmith's `FGuid`
/// stores raw wire bytes (4 LE u32s).
pub const UE5_RELEASE_STREAM_OBJECT_VERSION_GUID: FGuid = FGuid::from_bytes([
    0x42, 0x5E, 0x9B, 0xD8, // A = 0xD89B5E42 (LE)
    0x46, 0x4D, 0xBD, 0x24, // B = 0x24BD4D46 (LE)
    0xA8, 0xAC, 0x12, 0x84, // C = 0x8412ACA8 (LE)
    0x79, 0x17, 0x64, 0xDF, // D = 0xDF641779 (LE)
]);

/// `FUE5ReleaseStreamObjectVersion::AddClothMappingLODBias` — the
/// UE5-release-stream version that gates the `FSkelMeshSection` cloth-mapping
/// LOD-bias serialization change. Per CUE4Parse
/// `FUE5ReleaseStreamObjectVersion.cs`, position 15 (oracle-verified value; uses
/// [`UE5_RELEASE_STREAM_OBJECT_VERSION_GUID`]). The exact wire shape on each
/// side of the gate is decoded against fixtures in Task 6.
pub const ADD_CLOTH_MAPPING_LOD_BIAS: i32 = 15;

/// `FUE5ReleaseStreamObjectVersion::RemovingTessellation` — the
/// UE5-release-stream version at/after which cooked meshes no longer serialize
/// the tessellation `AdjacencyIndexBuffer` inside
/// `FStaticLODModel::SerializeStreamedData`. The adjacency buffer is present iff
/// the asset's `FUE5ReleaseStreamObjectVersion` is absent (UE4) or below this.
/// Per CUE4Parse `FUE5ReleaseStreamObjectVersion.cs` @ `cf74fc32`, position 3
/// (base `BeforeCustomVersionWasAdded = 0`; `ReflectionMethodEnum = 1`,
/// `WorldPartitionActorDescSerializeHLODInfo = 2` precede it; uses
/// [`UE5_RELEASE_STREAM_OBJECT_VERSION_GUID`]).
pub const REMOVING_TESSELLATION: i32 = 3;

/// `FReleaseObjectVersion` GUID. Cited via CUE4Parse `FReleaseObjectVersion.cs`
/// (`new(0x9C54D522, 0xA8264FBE, 0x94210746, 0x61B482D0)`) — paksmith's `FGuid`
/// stores raw wire bytes (4 LE u32s).
pub const RELEASE_OBJECT_VERSION_GUID: FGuid = FGuid::from_bytes([
    0x22, 0xD5, 0x54, 0x9C, // A = 0x9C54D522 (LE)
    0xBE, 0x4F, 0x26, 0xA8, // B = 0xA8264FBE (LE)
    0x46, 0x07, 0x21, 0x94, // C = 0x94210746 (LE)
    0xD0, 0x82, 0xB4, 0x61, // D = 0x61B482D0 (LE)
]);

/// `FReleaseObjectVersion::AddSkeletalMeshSectionDisable` — the release
/// object-version at/after which `FSkelMeshSection` serializes the `bDisabled`
/// flag. Per CUE4Parse `FReleaseObjectVersion.cs`, position 12 (oracle-verified
/// value; uses [`RELEASE_OBJECT_VERSION_GUID`]).
pub const ADD_SKELETAL_MESH_SECTION_DISABLE: i32 = 12;

/// `FNiagaraCustomVersion` GUID. Cited via CUE4Parse `FNiagaraCustomVersion.cs` @ `18d2b8bc`
/// (`new(0xFCF57AFA, 0x50764283, 0xB9A9E658, 0xFFA02D32)`).
pub(crate) const NIAGARA_CUSTOM_VERSION_GUID: FGuid = FGuid::from_bytes([
    0xFA, 0x7A, 0xF5, 0xFC, // A = 0xFCF57AFA (LE)
    0x83, 0x42, 0x76, 0x50, // B = 0x50764283 (LE)
    0x58, 0xE6, 0xA9, 0xB9, // C = 0xB9A9E658 (LE)
    0x32, 0x2D, 0xA0, 0xFF, // D = 0xFFA02D32 (LE)
]);

/// `FNiagaraCustomVersion::VariablesUseTypeDefRegistry` (position 64), from
/// which the `FNiagaraVariable` family serializes natively. Stock UE 4.25
/// records 61 and 4.26 records 66.
pub(crate) const VARIABLES_USE_TYPE_DEF_REGISTRY: i32 = 64;

/// `FFortniteReleaseBranchCustomObjectVersion` GUID. Cited via CUE4Parse `FFortniteReleaseBranchCustomObjectVersion.cs` @ `18d2b8bc`
/// (`new(0xE7086368, 0x6B234C58, 0x84391B70, 0x16265E91)`).
pub(crate) const FORTNITE_RELEASE_BRANCH_CUSTOM_OBJECT_VERSION_GUID: FGuid = FGuid::from_bytes([
    0x68, 0x63, 0x08, 0xE7, // A = 0xE7086368 (LE)
    0x58, 0x4C, 0x23, 0x6B, // B = 0x6B234C58 (LE)
    0x70, 0x1B, 0x39, 0x84, // C = 0x84391B70 (LE)
    0x91, 0x5E, 0x26, 0x16, // D = 0x16265E91 (LE)
]);

/// `FFortniteReleaseBranchCustomObjectVersion::PCGPointStructuredSerializer`
/// (position 13), from which `FPCGPoint` serializes natively. Stock UE 5.3
/// records 11 and 5.4 records 13.
pub(crate) const PCG_POINT_STRUCTURED_SERIALIZER: i32 = 13;

/// `FStateTreeInstanceStorageCustomVersion` GUID. Cited via CUE4Parse `FStateTreeInstanceStorageCustomVersion.cs` @ `18d2b8bc`
/// (`new(0x60C4F0DE, 0x8B264C34, 0xAA937201, 0x5DFF09CC)`).
pub(crate) const STATE_TREE_INSTANCE_STORAGE_CUSTOM_VERSION_GUID: FGuid = FGuid::from_bytes([
    0xDE, 0xF0, 0xC4, 0x60, // A = 0x60C4F0DE (LE)
    0x34, 0x4C, 0x26, 0x8B, // B = 0x8B264C34 (LE)
    0x01, 0x72, 0x93, 0xAA, // C = 0xAA937201 (LE)
    0xCC, 0x09, 0xFF, 0x5D, // D = 0x5DFF09CC (LE)
]);

/// `FStateTreeInstanceStorageCustomVersion::AddedCustomSerialization`
/// (position 1, the enum's first), which stock UE 5.4 records.
pub(crate) const STATE_TREE_ADDED_CUSTOM_SERIALIZATION: i32 = 1;

/// `FWorldConditionCustomVersion` GUID. Cited via CUE4Parse `FWorldConditionCustomVersion.cs` @ `18d2b8bc`
/// (`new(0x2C28AC22, 0x15CF46FE, 0xBD19F011, 0x652A3C05)`).
pub(crate) const WORLD_CONDITION_CUSTOM_VERSION_GUID: FGuid = FGuid::from_bytes([
    0x22, 0xAC, 0x28, 0x2C, // A = 0x2C28AC22 (LE)
    0xFE, 0x46, 0xCF, 0x15, // B = 0x15CF46FE (LE)
    0x11, 0xF0, 0x19, 0xBD, // C = 0xBD19F011 (LE)
    0x05, 0x3C, 0x2A, 0x65, // D = 0x652A3C05 (LE)
]);

/// `FWorldConditionCustomVersion::StructSharedDefinition` (position 1, the
/// enum's first), which stock UE 5.1 records.
pub(crate) const STRUCT_SHARED_DEFINITION: i32 = 1;

/// `FFortniteMainBranchObjectVersion::AddManagedArrayCollectionPropertySerialization`
/// (position 175), from which an `FManagedArrayCollection` property
/// serializes natively. Stock UE 5.5 records 170 and 5.6 records 207.
pub(crate) const ADD_MANAGED_ARRAY_COLLECTION_PROPERTY_SERIALIZATION: i32 = 175;

/// One row in the custom-version table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomVersion {
    /// Plugin GUID (16 bytes, written as 4 LE u32s by UE).
    pub guid: FGuid,
    /// Plugin's local version counter.
    pub version: i32,
}

impl CustomVersion {
    /// Read one record (20 bytes).
    ///
    /// # Errors
    /// Returns [`PaksmithError::Io`] on EOF or other I/O failures.
    pub fn read_from<R: Read>(reader: &mut R) -> crate::Result<Self> {
        let guid = FGuid::read_from(reader)?;
        let version = reader.read_i32::<LittleEndian>()?;
        Ok(Self { guid, version })
    }

    /// Write one record (20 bytes). Test- and fixture-gen-only via
    /// the `__test_utils` feature; release builds drop this method.
    ///
    /// # Errors
    /// Returns [`std::io::Error`] if writes fail.
    #[cfg(any(test, feature = "__test_utils"))]
    pub fn write_to<W: Write>(&self, writer: &mut W) -> std::io::Result<()> {
        self.guid.write_to(writer)?;
        writer.write_i32::<LittleEndian>(self.version)?;
        Ok(())
    }
}

/// `TArray<FCustomVersion>` from the package summary.
///
/// Wraps a `Vec<CustomVersion>` rather than being a transparent alias
/// so the cap-enforced reader has a typed home. `#[serde(transparent)]`
/// makes it serialize as a bare JSON array so the parent summary's
/// `custom_versions` field shows `[ {...}, ... ]` rather than
/// `{ "versions": [ ... ] }` (matches Task 14 deliverable).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CustomVersionContainer {
    /// Parsed rows.
    pub versions: Vec<CustomVersion>,
}

impl CustomVersionContainer {
    /// Read the container (`i32 count` + `count` records).
    ///
    /// # Errors
    /// - [`AssetParseFault::NegativeValue`] if `count < 0`.
    /// - [`AssetParseFault::BoundsExceeded`] if `count > MAX_CUSTOM_VERSIONS`.
    /// - [`AssetParseFault::AllocationFailed`] if reservation fails.
    /// - [`AssetParseFault::UnexpectedEof`] (or `Io`) on EOF.
    pub fn read_from<R: Read>(reader: &mut R, asset_path: &str) -> crate::Result<Self> {
        let count = reader.read_i32::<LittleEndian>()?;
        if count < 0 {
            return Err(PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: AssetParseFault::NegativeValue {
                    field: AssetWireField::CustomVersionCount,
                    value: i64::from(count),
                },
            });
        }
        // count: i32, validated `>= 0` above; the cast is bit-preserving.
        #[allow(clippy::cast_sign_loss)]
        let count_u32 = count as u32;
        if u64::from(count_u32) > u64::from(MAX_CUSTOM_VERSIONS) {
            return Err(PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: AssetParseFault::BoundsExceeded {
                    field: AssetWireField::CustomVersionCount,
                    value: u64::from(count_u32),
                    limit: u64::from(MAX_CUSTOM_VERSIONS),
                    unit: BoundsUnit::Items,
                },
            });
        }
        let mut versions: Vec<CustomVersion> = Vec::new();
        try_reserve_asset(
            &mut versions,
            count_u32 as usize,
            asset_path,
            AssetSeam::CustomVersionContainer,
        )?;
        for _ in 0..count_u32 {
            versions.push(CustomVersion::read_from(reader)?);
        }
        Ok(Self { versions })
    }

    /// Look up the version number for the plugin identified by `guid`.
    ///
    /// Returns `None` if the container has no entry for that GUID —
    /// the asset summary did not declare a stamp for that plugin, so
    /// the default-version behavior applies (typically: assume the
    /// floor implied by the asset's `AssetVersion`).
    #[must_use]
    pub fn version_for(&self, guid: FGuid) -> Option<i32> {
        self.versions
            .iter()
            .find(|cv| cv.guid == guid)
            .map(|cv| cv.version)
    }

    /// Whether the recorded version for `guid` is at least `threshold`, or
    /// `unrecorded` when the container has no entry for it or a negative
    /// one, which CUE4Parse's custom-version `Get`s also pass over.
    pub(crate) fn at_least(&self, guid: FGuid, threshold: i32, unrecorded: bool) -> bool {
        self.version_for(guid)
            .filter(|&version| version >= 0)
            .map_or(unrecorded, |version| version >= threshold)
    }

    /// Write the container. Test- and fixture-gen-only via the
    /// `__test_utils` feature; release builds drop this method.
    ///
    /// # Errors
    /// Returns [`std::io::Error`] if writes fail or the count exceeds `i32::MAX`.
    #[cfg(any(test, feature = "__test_utils"))]
    pub fn write_to<W: Write>(&self, writer: &mut W) -> std::io::Result<()> {
        let count = i32::try_from(self.versions.len())
            .map_err(|_| std::io::Error::other("custom version count exceeds i32::MAX"))?;
        writer.write_i32::<LittleEndian>(count)?;
        for v in &self.versions {
            v.write_to(writer)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn empty_round_trip() {
        let c = CustomVersionContainer::default();
        let mut buf = Vec::new();
        c.write_to(&mut buf).unwrap();
        let parsed = CustomVersionContainer::read_from(&mut Cursor::new(&buf), "x").unwrap();
        assert_eq!(parsed, c);
    }

    #[test]
    fn one_record_round_trip() {
        let c = CustomVersionContainer {
            versions: vec![CustomVersion {
                guid: FGuid::from_bytes([
                    0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                    0x09, 0x0A, 0x0B,
                ]),
                version: 42,
            }],
        };
        let mut buf = Vec::new();
        c.write_to(&mut buf).unwrap();
        let parsed = CustomVersionContainer::read_from(&mut Cursor::new(&buf), "x").unwrap();
        assert_eq!(parsed, c);
    }

    #[test]
    fn multi_record_round_trip() {
        // Cover the for-loop body past N=1. Tier 3a mutation testing
        // (commit 8f25689) targets loop bounds; this test prevents
        // `0..count_u32` → `0..count_u32 - 1` mutations from passing.
        let c = CustomVersionContainer {
            versions: vec![
                CustomVersion {
                    guid: FGuid::from_bytes([0x01; 16]),
                    version: 1,
                },
                CustomVersion {
                    guid: FGuid::from_bytes([0x02; 16]),
                    version: 2,
                },
                CustomVersion {
                    guid: FGuid::from_bytes([0x03; 16]),
                    version: 3,
                },
            ],
        };
        let mut buf = Vec::new();
        c.write_to(&mut buf).unwrap();
        let parsed = CustomVersionContainer::read_from(&mut Cursor::new(&buf), "x").unwrap();
        assert_eq!(parsed, c);
        assert_eq!(parsed.versions.len(), 3);
    }

    #[test]
    fn rejects_count_over_cap() {
        let mut buf = Vec::new();
        // MAX_CUSTOM_VERSIONS is a small const; +1 fits in i32.
        #[allow(clippy::cast_possible_wrap)]
        let over_cap = (MAX_CUSTOM_VERSIONS + 1) as i32;
        buf.extend_from_slice(&over_cap.to_le_bytes());
        let err =
            CustomVersionContainer::read_from(&mut Cursor::new(&buf), "x.uasset").unwrap_err();
        assert!(matches!(
            err,
            PaksmithError::AssetParse {
                fault: AssetParseFault::BoundsExceeded {
                    field: AssetWireField::CustomVersionCount,
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn count_equal_to_cap_is_not_rejected_as_over_cap() {
        // Pins the `count > MAX_CUSTOM_VERSIONS` boundary against `>=`: a count
        // of exactly the cap must PASS the bounds check (then fail later on EOF
        // for the absent records), not be rejected as `BoundsExceeded`.
        let mut buf = Vec::new();
        #[allow(clippy::cast_possible_wrap)]
        let at_cap = MAX_CUSTOM_VERSIONS as i32;
        buf.extend_from_slice(&at_cap.to_le_bytes());
        // No record bytes follow → the read loop hits EOF, not the cap.
        let err =
            CustomVersionContainer::read_from(&mut Cursor::new(&buf), "x.uasset").unwrap_err();
        assert!(
            !matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::BoundsExceeded { .. },
                    ..
                }
            ),
            "count == cap must not be BoundsExceeded, got {err:?}"
        );
    }

    #[test]
    fn rejects_negative_count() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(-1i32).to_le_bytes());
        let err =
            CustomVersionContainer::read_from(&mut Cursor::new(&buf), "x.uasset").unwrap_err();
        assert!(matches!(
            err,
            PaksmithError::AssetParse {
                fault: AssetParseFault::NegativeValue {
                    field: AssetWireField::CustomVersionCount,
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn serialize_to_expected_shape() {
        let cv = CustomVersion {
            guid: FGuid::from_bytes([
                0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
                0x0A, 0x0B,
            ]),
            version: 42,
        };
        assert_eq!(
            serde_json::to_string(&cv).unwrap(),
            r#"{"guid":"efbeadde-0302-0100-0706-05040b0a0908","version":42}"#
        );
    }

    #[test]
    fn skeletal_material_gate_guids_and_positions() {
        // GUIDs (CUE4Parse `new FGuid(A,B,C,D)`, each u32 word little-endian).
        assert_eq!(
            CORE_OBJECT_VERSION_GUID,
            FGuid::from_bytes([
                0x3C, 0xC1, 0x5E, 0x37, 0xFB, 0x48, 0xE4, 0x06, 0xF0, 0x84, 0x00, 0xB5, 0x7E, 0x71,
                0x2A, 0x26,
            ])
        );
        assert_eq!(
            RENDERING_OBJECT_VERSION_GUID,
            FGuid::from_bytes([
                0x9F, 0x8B, 0xF8, 0x12, 0xFC, 0x4A, 0x75, 0x88, 0x0C, 0xD9, 0x7C, 0xA6, 0x29, 0xBD,
                0x3A, 0x38,
            ])
        );
        assert_eq!(
            FORTNITE_MAIN_BRANCH_OBJECT_VERSION_GUID,
            FGuid::from_bytes([
                0x86, 0x18, 0x1D, 0x60, 0x84, 0x4F, 0x64, 0xAC, 0xDE, 0xD3, 0x16, 0xAA, 0xD6, 0xC7,
                0xEA, 0x0D,
            ])
        );
        // Enum-member positions.
        assert_eq!(EDITOR_OBJECT_VERSION_CULTURE_INVARIANT_KEY_STABILITY, 32);
        assert_eq!(REFACTOR_MESH_EDITOR_MATERIALS, 8);
        assert_eq!(SKELETAL_MATERIAL_EDITOR_DATA_STRIPPING, 3);
        assert_eq!(TEXTURE_STREAMING_MESH_UV_CHANNEL_DATA, 10);
        assert_eq!(MESH_MATERIAL_SLOT_OVERLAY_MATERIAL_ADDED, 196);
        // FRenderingObjectVersion::MaterialShaderMapIdSerialization = 36 (UE4.24).
        // Same enum + same count method as TEXTURE_STREAMING_MESH_UV_CHANNEL_DATA
        // (= 10) above — that known-good value cross-anchors this one.
        assert_eq!(MATERIAL_SHADER_MAP_ID_SERIALIZATION, 36);
    }

    /// `StaticMeshSectionForceOpaqueField` directly follows the
    /// `MaterialShaderMapIdSerialization` (36) anchored above.
    #[test]
    fn static_mesh_ue4_25_layout_gate_position() {
        assert_eq!(STATIC_MESH_SECTION_FORCE_OPAQUE_FIELD, 37);
    }

    #[test]
    fn static_mesh_ue4_20_encoding_gate_position() {
        assert_eq!(INCREASE_NORMAL_PRECISION, 26);
    }

    #[test]
    fn skel_mesh_section_render_gate_guids_and_positions() {
        // GUIDs (CUE4Parse `new FGuid(A,B,C,D)`, each u32 word little-endian).
        assert_eq!(
            RECOMPUTE_TANGENT_CUSTOM_VERSION_GUID,
            FGuid::from_bytes([
                0x86, 0xF8, 0x79, 0x55, 0x1F, 0x4C, 0x3A, 0x93, 0x7B, 0x08, 0xBA, 0x83, 0x2F, 0xB9,
                0x61, 0x63,
            ])
        );
        assert_eq!(
            UE5_MAIN_STREAM_OBJECT_VERSION_GUID,
            FGuid::from_bytes([
                0x81, 0xD5, 0x7D, 0x69, 0xAB, 0x41, 0x4F, 0xE6, 0xEC, 0x51, 0x4A, 0xAA, 0x28, 0xB6,
                0xB7, 0xBE,
            ])
        );
        assert_eq!(
            UE5_RELEASE_STREAM_OBJECT_VERSION_GUID,
            FGuid::from_bytes([
                0x42, 0x5E, 0x9B, 0xD8, 0x46, 0x4D, 0xBD, 0x24, 0xA8, 0xAC, 0x12, 0x84, 0x79, 0x17,
                0x64, 0xDF,
            ])
        );
        assert_eq!(
            RELEASE_OBJECT_VERSION_GUID,
            FGuid::from_bytes([
                0x22, 0xD5, 0x54, 0x9C, 0xBE, 0x4F, 0x26, 0xA8, 0x46, 0x07, 0x21, 0x94, 0xD0, 0x82,
                0xB4, 0x61,
            ])
        );
        // Enum-member positions (oracle-verified; see the const docs).
        assert_eq!(RECOMPUTE_TANGENT_VERTEX_COLOR_MASK, 2);
        assert_eq!(SKEL_MESH_SECTION_VISIBLE_IN_RAY_TRACING_FLAG_ADDED, 54);
        assert_eq!(ADD_CLOTH_MAPPING_LOD_BIAS, 15);
        assert_eq!(ADD_SKELETAL_MESH_SECTION_DISABLE, 12);
    }

    #[test]
    fn skeletal_mesh_custom_version_guid_and_split_position() {
        // GUID (CUE4Parse `new FGuid(0xD78A4A00, 0xE8584697, 0xBAA819B5,
        // 0x487D46B4)` @ cf74fc32, each u32 word little-endian).
        assert_eq!(
            SKELETAL_MESH_CUSTOM_VERSION_GUID,
            FGuid::from_bytes([
                0x00, 0x4A, 0x8A, 0xD7, 0x97, 0x46, 0x58, 0xE8, 0xB5, 0x19, 0xA8, 0xBA, 0xB4, 0x46,
                0x7D, 0x48,
            ])
        );
        // Enum-member positions: CompactClothVertexBuffer = 10 (pair-anchored
        // one below RemoveSourceData = 11, two below SplitModelAndRenderData),
        // SplitModelAndRenderData = 12.
        assert_eq!(COMPACT_CLOTH_VERTEX_BUFFER, 10);
        assert_eq!(SPLIT_MODEL_AND_RENDER_DATA, 12);
        assert_eq!(COMPACT_CLOTH_VERTEX_BUFFER, SPLIT_MODEL_AND_RENDER_DATA - 2);
    }

    #[test]
    fn anim_object_version_and_skin_weight_gate_guids_and_positions() {
        // FAnimObjectVersion GUID (CUE4Parse `new FGuid(0xAF43A65D, 0x7FD34947,
        // 0x98733E8E, 0xD9C1BB05)` @ cf74fc32, each u32 word little-endian).
        assert_eq!(
            ANIM_OBJECT_VERSION_GUID,
            FGuid::from_bytes([
                0x5D, 0xA6, 0x43, 0xAF, 0x47, 0x49, 0xD3, 0x7F, 0x8E, 0x3E, 0x73, 0x98, 0x05, 0xBB,
                0xC1, 0xD9,
            ])
        );
        // Enum-member positions (FAnimObjectVersion, base
        // BeforeCustomVersionWasAdded = 0): IncreaseBoneIndexLimitPerChunk = 4,
        // UnlimitedBoneInfluences = 5.
        assert_eq!(INCREASE_BONE_INDEX_LIMIT_PER_CHUNK, 4);
        assert_eq!(UNLIMITED_BONE_INFLUENCES, 5);
        // FUE5MainStreamObjectVersion::IncreasedSkinWeightPrecision = 90, anchored
        // +36 forward of the same enum's SkelMeshSectionVisibleInRayTracingFlagAdded.
        assert_eq!(
            INCREASED_SKIN_WEIGHT_PRECISION,
            SKEL_MESH_SECTION_VISIBLE_IN_RAY_TRACING_FLAG_ADDED + 36
        );
        assert_eq!(INCREASED_SKIN_WEIGHT_PRECISION, 90);
        // FUE5ReleaseStreamObjectVersion::RemovingTessellation = 3.
        assert_eq!(REMOVING_TESSELLATION, 3);
    }

    /// The GUIDs against CUE4Parse's `new FGuid(A, B, C, D)` words, and the
    /// enum positions, which counting each CUE4Parse enum by script gives.
    #[test]
    fn gated_struct_layout_guids_and_positions() {
        let guids = [
            (
                NIAGARA_CUSTOM_VERSION_GUID,
                [0xFCF5_7AFA, 0x5076_4283, 0xB9A9_E658, 0xFFA0_2D32],
            ),
            (
                FORTNITE_RELEASE_BRANCH_CUSTOM_OBJECT_VERSION_GUID,
                [0xE708_6368, 0x6B23_4C58, 0x8439_1B70, 0x1626_5E91],
            ),
            (
                STATE_TREE_INSTANCE_STORAGE_CUSTOM_VERSION_GUID,
                [0x60C4_F0DE, 0x8B26_4C34, 0xAA93_7201, 0x5DFF_09CC],
            ),
            (
                WORLD_CONDITION_CUSTOM_VERSION_GUID,
                [0x2C28_AC22, 0x15CF_46FE, 0xBD19_F011, 0x652A_3C05u32],
            ),
        ];
        for (guid, words) in guids {
            let bytes = words.map(u32::to_le_bytes).concat();
            assert_eq!(guid, FGuid::from_bytes(bytes.try_into().unwrap()));
        }
        assert_eq!(VARIABLES_USE_TYPE_DEF_REGISTRY, 64);
        assert_eq!(PCG_POINT_STRUCTURED_SERIALIZER, 13);
        assert_eq!(STATE_TREE_ADDED_CUSTOM_SERIALIZATION, 1);
        assert_eq!(STRUCT_SHARED_DEFINITION, 1);
        // The same count gives the enum's MeshMaterialSlotOverlayMaterialAdded
        // its anchored 196.
        assert_eq!(
            ADD_MANAGED_ARRAY_COLLECTION_PROPERTY_SERIALIZATION,
            MESH_MATERIAL_SLOT_OVERLAY_MATERIAL_ADDED - 21
        );
    }

    #[test]
    fn container_serializes_as_bare_array() {
        let c = CustomVersionContainer {
            versions: vec![CustomVersion {
                guid: FGuid::from_bytes([0; 16]),
                version: 3,
            }],
        };
        assert_eq!(
            serde_json::to_string(&c).unwrap(),
            r#"[{"guid":"00000000-0000-0000-0000-000000000000","version":3}]"#
        );
    }
}
