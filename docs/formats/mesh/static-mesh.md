# StaticMesh (`UStaticMesh`)

> Rigid-geometry asset — environment props, architectural pieces,
> anything that doesn't deform at runtime. Serialized as a property
> body (tagged, or unversioned) followed by a cooked render-data payload with
> per-LOD vertex and index buffer sets.

## Overview

`UStaticMesh` is the most common geometry asset type in UE content.
Each `StaticMesh` carries one or more **Levels Of Detail** (LODs),
each LOD a complete mesh at a specific simplification level (LOD 0 =
full quality; higher LODs = lower polygon count). At runtime the
engine picks the LOD based on screen-space size.

On disk a `UStaticMesh` is a `UObject` export with two segments:

1. **Property segment** (tagged, or unversioned) — settings, body setup, asset
   metadata.
2. **Cooked render-data segment** — `FStripDataFlags` + `bCooked`
   flag + `BodySetup` + the `FStaticMeshRenderData` payload containing
   per-LOD `FStaticMeshLODResources` records with vertex / index
   buffers plus per-section ranges.

The per-LOD vertex layout is governed by the shared
[`vertex-formats.md`](vertex-formats.md) catalog.

**Document status: complete.** Wire format documented in full for
the two segments of the `UStaticMesh` export body: the
tagged-property stream (common property names + types) and the
`FStaticMeshRenderData` cooked payload (header fields,
per-LOD `FStaticMeshLODResources`, per-section `FStaticMeshSection`).
Per-buffer wire layouts for the LOD's vertex / index buffers are
deferred to [`vertex-formats.md`](vertex-formats.md). The
`FNaniteResources` sub-format (UE 5.0+ virtualized mesh page
tables) is documented in [`nanite-resources.md`](nanite-resources.md);
this doc explicitly scopes itself to the classic LOD payload.

**Paksmith parser status: `partial`.** Phase 3g routes the `StaticMesh`
class to a typed reader (`Asset::StaticMesh`) that parses the
property segment, the `UStaticMesh.Deserialize` fields
(`FStripDataFlags`, `bCooked`, `BodySetup`, `NavCollision`,
`LightingGuid`, `Sockets`), and the `bCooked`-gated
`FStaticMeshRenderData` geometry — per-LOD vertex / index buffers,
bounds, and screen sizes — for the UE 4.23–4.27 new-cooked, inlined
layout. The `UStaticMesh.Deserialize` fields after the render data are
left unread. A non-inlined (`bInlined == false`) LOD's geometry is resolved
via the bulk resolver, from a companion file, the package, or in-stream, and decoded
with the same `SerializeBuffers` path as an inlined LOD. A present per-LOD
`FDistanceFieldVolumeData` (UE4 path) is validated-skipped so the
already-parsed geometry is still returned. The pre-4.23 legacy
(`SerializeBuffersLegacy`) LOD layout is decoded as a **deliberately
UNVERIFIED** path (no real pre-4.23 fixture; synthetic-only — reachable
for object ≤516, ~UE4.20; 4.21/4.22 collapse to object 517 and route to
the new reader). Below object 516 (UE4 ≤4.18) a LOD's vertex buffer is
refused as `UnsupportedFeature`. For UE 5.0–5.5 the render-data read
decodes the classic LOD geometry, then stops after `numInlinedLODs`,
leaving the rest of the record unread, including `FNaniteResources`,
`Bounds` and `ScreenSize`. An unresolvable non-inlined record (no
resolver, a UE5 data-resource entry with a non-zero cooked index, or any
bulk-resolver error
such as a missing companion or a source the decode has charged past its
length) degrades the export to a generic property bag, except an
allocation failure or a companion read the archive's read budget
refuses, which ends the package read. In an unversioned-properties
(`PKG_UnversionedProperties` + `.usmap`) package the reader takes the
property segment through the `.usmap` schema, then reads the same
fields; a failure there falls back to the generic walk. The glTF
`FormatHandler` that exports the geometry ships in
`export/static_mesh.rs` (`GltfStaticMeshHandler`).

## Versions

| UE version range | Wire-format change | Source |
|------------------|---------------------|--------|
| UE 4.0+ | `UStaticMesh` + `FStaticMeshRenderData` introduced. | `CUE4Parse/UE4/Assets/Exports/StaticMesh/UStaticMesh.cs@cf74fc32fe1b40e9fd3440032508c5e1d50cf58d`[^1] |
| UE 4.19 (object version 516) | `FStaticMeshVertexBuffer` drops `Strides`, and its one interleaved `FStaticMeshUVItem` array becomes separate tangent and UV bulk arrays (see [`vertex-formats.md`](vertex-formats.md)). Keyed on the engine version, with no object-version check. | CUE4Parse[^2]; UEViewer[^3] |
| UE 4.20 (object version 516) | `ScreenSize[]` entries become `FPerPlatformFloat` (`u32` bool + `f32`); before, each is a plain `f32`. Both references key it on the engine version; 4.19 also writes object 516, and it records `FRenderingObjectVersion` 25 where 4.20 records 26. | CUE4Parse[^6]; UEViewer[^7] |
| UE 4.23+ | `numInlinedLODs: u8` appended after the LOD array inside `FStaticMeshRenderData`. | Same[^1] |
| UE 4.25 (object version 518, shared with 4.24) | `FStaticMeshSection` gains `bForceOpaque`, `FRawStaticIndexBuffer` a trailing `bShouldExpandTo32Bit`, and each LOD a ray-tracing geometry bulk array (absent when `CDSF_RayTracingResources` is set). Both references gate `bForceOpaque` on `FRenderingObjectVersion` ≥ 37 (`StaticMeshSectionForceOpaqueField`) and the other two on the engine version; 4.24 records 36 and 4.25 records 43. | CUE4Parse[^4]; UEViewer[^5] |
| UE 5.0+ | `NaniteResources: FNaniteResources` added inside `FStaticMeshRenderData` after `numInlinedLODs`. Classic LOD payload still present. UE 5.5+ also appends a render-data-level `bHasRayTracingProxy: u32` bool gating an `FStaticMeshRayTracingProxy` struct. | Same[^1] |
| UE 5.5+ / 5.6+ (per-LOD) | 5.5+ inserts a `bHasRayTracingGeometry` (`u32`) into the LOD record before `SerializeBuffers`; 5.6+ also prepends a `RawDataHeader` (6 × `u32`) before the ray-tracing geometry bulk array. That bulk array itself is the existing `StaticMesh.HasRayTracingGeometry` (UE 4.25+) version-keyed read; the 5.0–5.3 LOD adds no new per-LOD ray-tracing field. | Same[^1] |

Per-version field-by-field enumeration is Phase 3+ work; the
table above sketches the change shape.

## Wire layout

### Segment 1: property stream

Common properties paksmith will encounter (each per
[`../property/tagged.md`](../property/tagged.md)):

| Property name | Type | Semantics |
|---------------|------|-----------|
| `StaticMaterials` | `ArrayProperty<StructProperty(FStaticMaterial)>` | Material slots by index. |
| `BodySetup` | `ObjectProperty` (`UBodySetup`) | Collision body. |
| `LODGroup` | `NameProperty` | LOD-group preset (e.g. `"LargeProp"`, `"SmallProp"`). |
| `LightMapCoordinateIndex` | `IntProperty` | UV channel used for light maps. |
| `LightMapResolution` | `IntProperty` | Light-map resolution in pixels. |
| `bAllowCPUAccess` | `BoolProperty` | Whether mesh data is CPU-accessible at runtime. |
| `NavCollision` | `ObjectProperty` | Navigation-mesh collision proxy. |
| `MinLOD` / `MaxLOD` | `IntProperty` / `StructProperty` | Per-platform LOD ranges. |
| `NaniteSettings` | `StructProperty` (`FMeshNaniteSettings`) | UE5+; opt-in Nanite parameters. |

Properties terminate with the standard `"None"` tag. In an
unversioned-properties package (`PKG_UnversionedProperties`) the segment
is instead the schema-driven stream of
[`../property/unversioned.md`](../property/unversioned.md), which has no
`None` terminator: the object-GUID tail follows its last value.

### Segment 2: `UStaticMesh.Deserialize` level (after properties)

`base.Deserialize` (`UObject::Serialize`) first writes the **object-GUID tail**
immediately after the property segment (its `None` terminator, in a tagged body): a `bSerializeGuid`
bool32 and, when set, a 16-byte object `FGuid`. An export flagged
`RF_ClassDefaultObject` (0x10) has no tail, and a set flag with fewer than 16
bytes before the export end is a fault.[^10] `UStaticMesh.Deserialize` then
reads the fields below. `FStaticMeshRenderData` is **not** the next field after
`BodySetup` — several more `UStaticMesh`-level fields precede it.[^1]

| field | size | endian | type | semantics |
|-------|------|--------|------|-----------|
| object-GUID tail | 4 (+16) | LE | `u32` (bool) + optional `FGuid` | `UObject::Serialize`'s `bSerializeGuid` + conditional 16-byte object GUID, before any class-specific field. Absent on an `RF_ClassDefaultObject` export; a set flag with fewer than 16 bytes left is a fault.[^10] |
| `FStripDataFlags` | variable | — | strip-flags struct | Governs which subsections are omitted from cooked output. |
| `bCooked` | 4 | LE | `u32` (bool) | Expected `1` for cooked content. Guards whether `FStaticMeshRenderData` follows. |
| `BodySetup` | 4 | LE | `FPackageIndex` | Reference to collision `UBodySetup`. |
| *(intervening UStaticMesh-level fields)* | — | — | — | `NavCollision` (version-gated `FPackageIndex`), an editor-data block (gated on `!IsEditorDataStripped`), `LightingGuid` (`FGuid`), and `Sockets` (counted `FPackageIndex[]`) — all between `BodySetup` and `FStaticMeshRenderData`. Version-gated occluder data, `SpeedTreeWind` and material re-reads follow the render data. |

### `FStaticMeshRenderData` (present when `bCooked == true`)

`FStaticMeshRenderData` starts directly with the LOD array — no
`bCooked` or preamble field inside it. The `bCooked` read above
is at `UStaticMesh.Deserialize` level.[^1]

| field | size | endian | type | semantics |
|-------|------|--------|------|-----------|
| `LODs` | variable | — | `FStaticMeshLODResources[]` | Counted-array prefix + per-LOD records. |
| `numInlinedLODs` (UE 4.23+) | 1 | — | `u8` | Count of LODs whose data is inlined (vs. streamed). |
| `NaniteResources` (UE 5.0+) | variable | — | `FNaniteResources` | Keyed on the engine version, with no `NaniteSettings` check[^9]. |
| `inlineDataRepresentations` (UE 5.0+) | variable | — | — | `SerializeInlineDataRepresentations()` payload — per-LOD inline representations data (Phase 3 enumeration deferred). |
| `distance-field block` (UE 4.x+) | variable | — | `FStripDataFlags` + per-LOD `bValid: u32(bool)` + conditional `FDistanceFieldVolumeData` (or `FDistanceFieldVolumeData5` UE 5.0+) | Per-LOD distance field volume data, gated on `Ver >= RENAME_CROUCHMOVESCHARACTERDOWN` + `RENAME_WIDGET_VISIBILITY` strip flags. Skipped when audio-visual data stripped. |
| `Bounds` | 28 (UE4) / 56 (UE5 LWC) | LE | `FBoxSphereBounds` | Origin (3 × f32/f64) + BoxExtent (3 × f32/f64) + SphereRadius (f32/f64). Under UE5 LWC (`Ver ≥ LARGE_WORLD_COORDINATES`), each component widens to f64 (8 bytes), giving 24+24+8 = 56 bytes. |
| `bLODsShareStaticLighting` | 4 | LE | `u32` (bool) | |
| `ScreenSize` | variable | LE | `f32[]` | Per-LOD screen-size thresholds. UE 4.9+: 8 entries; older: 4 entries. UE 4.20+: each is `FPerPlatformFloat`. |

Note: `bReducedBySimplygon` and `MinLODs` are not present in the
`FStaticMeshRenderData` constructor at this oracle SHA. The UE5
`FDistanceFieldVolumeData5` shape (mip-streamed, `FByteBulkData`-backed) and
the `inlineDataRepresentations` payload (per-LOD representation types) are
Phase 3 deferred work — both sit only on the UE5 path, which returns
geometry-only before the distance-field block is reached.

#### `FDistanceFieldVolumeData` (UE4.16+)

The payload that follows a `true` per-LOD `bValid` on the UE4 path. Irrelevant
to glTF geometry, so paksmith validated-skips it (consumes it to realign the
cursor on `Bounds`). Wire order (oracle `DistanceFieldAtlas.cs`, `Ar.Game >=
GAME_UE4_16` branch):

| field | size | endian | type | semantics |
|-------|------|--------|------|-----------|
| `CompressedDistanceFieldVolume` | 4 + N | LE | `TArray<u8>` (`i32` count + bytes) | Compressed mip-0 distance-field volume. |
| `Size` | 12 | LE | `FIntVector` (3 × `i32`) | Volume dimensions. |
| `LocalBoundingBox` | 25 | LE | `FBox` (2 × `FVector` + `u8` `IsValid`) | Local-space bounds. Serialized sequentially (no struct padding). |
| `DistanceMinMax` | 8 | LE | `FVector2D` (2 × `f32`) | Encoded distance range. |
| `bMeshWasClosed` | 4 | LE | `u32` (bool) | |
| `bBuiltAsIfTwoSided` | 4 | LE | `u32` (bool) | |
| `bMeshWasPlane` | 4 | LE | `u32` (bool) | |

### `FStaticMeshLODResources` (per-LOD record)

| field | size | endian | type | semantics |
|-------|------|--------|------|-----------|
| `Sections` | variable | — | `FStaticMeshSection[]` | Counted-array prefix + per-section ranges. |
| `MaxDeviation` | 4 | LE | `f32` | Simplification error tolerance. |
| `VertexBuffers` | variable | — | `FStaticMeshVertexBuffers` | Position + normal-tangent + UV-channels + colors buffers. |
| `IndexBuffer` | variable | — | `FRawStaticIndexBuffer` | Per-triangle vertex indices. |
| `AdjacencyIndexBuffer` | variable | — | `FRawStaticIndexBuffer` | Tessellation adjacency (typically absent in cooked content). |
| `WireframeIndexBuffer` | variable | — | `FRawStaticIndexBuffer` | Editor wireframe (typically absent in cooked). |

Per-buffer wire layouts live in [`vertex-formats.md`](vertex-formats.md).

### `FStaticMeshSection` (per-draw-call record)

| field | size | endian | type | semantics |
|-------|------|--------|------|-----------|
| `MaterialIndex` | 4 | LE | `i32` | Index into `UStaticMesh::StaticMaterials`. |
| `FirstIndex` | 4 | LE | `i32` | First triangle index this section draws. |
| `NumTriangles` | 4 | LE | `i32` | Triangle count for this section. |
| `MinVertexIndex` | 4 | LE | `i32` | Inclusive lower vertex range. |
| `MaxVertexIndex` | 4 | LE | `i32` | Inclusive upper vertex range. |
| `bEnableCollision` | 4 | LE | `u32` (bool) | |
| `bCastShadow` | 4 | LE | `u32` (bool) | |
| `bForceOpaque` (UE 4.25+) | 4 | LE | `u32` (bool) | Per `FRenderingObjectVersion ≥ StaticMeshSectionForceOpaqueField`. |
| `bVisibleInRayTracing` (UE 4.26+) | 4 | LE | `u32` (bool) | Per `Ar.Versions["StaticMesh.HasVisibleInRayTracing"]`, which CUE4Parse sets from `GAME_UE4_26`[^8]. |
| `bAffectDistanceFieldLighting` (UE 5.1+) | 4 | LE | `u32` (bool) | Per `Ar.Game >= EGame.GAME_UE5_1`. |

### Worked example — `FStaticMeshSection` at UE 5.1+ (40 bytes)

A typical static-mesh section at UE 5.1+ covering all conditional
flags: material slot 0, drawing triangles `[0, 12)` from vertex
range `[0, 7]` (the 8 corners of a cube, indexed inclusively),
collision + shadow + opaque + ray-tracing-visible +
distance-field-lighting all enabled:

```
Offset (within section)  Bytes (LE)        Field
-----------------------  ---------------   --------------------
+0                       00 00 00 00       MaterialIndex = 0 (i32)
+4                       00 00 00 00       FirstIndex = 0 (i32)
+8                       0C 00 00 00       NumTriangles = 12 (i32; a cube has 12 triangles)
+12                      00 00 00 00       MinVertexIndex = 0 (i32)
+16                      07 00 00 00       MaxVertexIndex = 7 (i32; inclusive upper bound of 8-corner cube indexed [0, 7])
+20                      01 00 00 00       bEnableCollision = 1 (u32 bool)
+24                      01 00 00 00       bCastShadow = 1 (u32 bool)
+28                      01 00 00 00       bForceOpaque = 1 (u32 bool; UE 4.25+)
+32                      01 00 00 00       bVisibleInRayTracing = 1 (u32 bool; UE 4.26+)
+36                      01 00 00 00       bAffectDistanceFieldLighting = 1 (u32 bool; UE 5.1+)
+40                                         (end of section record)
```

Each UE-version step removes the last conditional bool field: at
UE 4.26-5.0 (no `bAffectDistanceFieldLighting`) the section is
36 bytes; at UE 4.25 (no `bVisibleInRayTracing`) it's 32 bytes;
at UE 4.0-4.24 (no `bForceOpaque`) it's 28 bytes. The header
fields (`MaterialIndex` through `bCastShadow`) are always present.

## Variants

### Nanite resources (UE 5.0+)

In UE 5.0+ an `FNaniteResources` blob follows `numInlinedLODs` inside
`FStaticMeshRenderData`, keyed on the engine version with no
`NaniteSettings` check[^9]. The blob holds the virtualized-mesh page
tables; the classic LOD array is still present.

Paksmith's Phase 3 implementation should make Nanite an opt-in
follow-up rather than a base requirement — the classic LOD payload
is sufficient for most extraction use cases.

### Vertex / index buffer compression

Some platforms enable vertex / index buffer compression (e.g.
`bCompressBuffers` cooker option). Cooked PC content typically
disables this; mobile cooked content may enable. The compressed-
buffer wire shape is significantly different and is Phase 3+
work to specialize.

## Caps & limits

### Format-defined limits (wire-imposed)

- **`FStaticMeshSection` fields**: `MaterialIndex` /
  `FirstIndex` / `NumTriangles` / `MinVertexIndex` /
  `MaxVertexIndex` are all `i32`; max representable `i32::MAX`.
  Booleans (`bEnableCollision`, `bCastShadow`, `bForceOpaque`,
  `bVisibleInRayTracing`, `bAffectDistanceFieldLighting`) are
  `u32` per the UE archive convention; only `0` and `1` are
  semantically meaningful.
- **`FStaticMeshLODResources.MaxDeviation`**: 4-byte `f32`; any
  IEEE-754 value is wire-valid.
- **`FStaticMeshRenderData.ScreenSize`**: `f32[]` — 8 entries at
  UE 4.9+, 4 entries earlier.
- **`FStaticMeshRenderData.numInlinedLODs`** (UE 4.23+): `u8`;
  max value `255`.
- **`Bounds`** (`FBoxSphereBounds`): 28 bytes UE4 (single-
  precision) or 56 bytes UE5 LWC (double-precision; gated on
  `Ver ≥ LARGE_WORLD_COORDINATES`).

### Implementation hardening (recommended for any parser)

A static-mesh reader MUST:

- **Cap LOD count** at `MAX_LODS_PER_MESH` (typically `8` — UE
  never cooks more LODs than this in practice). The `LODs`
  counted-array prefix is attacker-influenced.
- **Cap sections per LOD** at `MAX_SECTIONS_PER_LOD` (typically
  `64`).
- **Validate `FStaticMeshSection` index ranges**: `MinVertexIndex
  <= MaxVertexIndex`, `FirstIndex + NumTriangles*3 <= total index
  count`, `MaxVertexIndex < NumVertices`. All three are
  attacker-influenced `i32` fields; an out-of-range section
  would drive a GPU draw call into garbage.
- **Validate `FStaticMeshSection.MaterialIndex`** is in
  `[0, StaticMaterials.Length)` before using it as an array index
  into `UStaticMesh::StaticMaterials`. The field is `i32` on wire;
  an unchecked negative or out-of-range value drives an
  out-of-bounds read on the material slot lookup.
- **Verify `i32` count prefixes are non-negative** before any
  allocation arithmetic (sign-extension attack vector).
- **Inherit per-LOD buffer caps** from
  `MAX_UNCOMPRESSED_ENTRY_BYTES` / `MAX_UEXP_SIZE` via the parent
  pak / uexp layers.

See `docs/security/allocation-caps.md` for the broader policy.

## Verification

- **Fixture:** The 40-byte `FStaticMeshSection` Worked example
  above is byte-exact and self-contained for the UE 5.1+
  per-section record.
- **Hex anchor commands:**
  ```
  # Synthesize the 40-byte UE 5.1+ FStaticMeshSection record from
  # the Worked example (cube section, material 0, 12 triangles,
  # all flags enabled):
  printf '\x00\x00\x00\x00\x00\x00\x00\x00\x0C\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00' | xxd
  ```
  A conformant static-mesh parser fed these 40 bytes MUST decode
  them as a single section drawing 12 triangles from vertices
  `[0, 7]` of material slot 0 with all conditional flags set.
- **Cross-validation oracle:** CUE4Parse[^1] (sole oracle —
  `AstroTechies/unrealmodding` doesn't ship mesh exports; verified
  HTTP 404 on `unreal_asset/src/exports/{static_mesh,skeletal_mesh,skeleton,mesh_vertex_buffers}_export.rs`).
- **Known divergences:** the pre-4.23 legacy (`SerializeBuffersLegacy`)
  LOD layout is decoded as a deliberately UNVERIFIED path (no real
  pre-4.23 fixture; synthetic-only — see the Verification notes above).
  For UE5 the reader reads nothing after `numInlinedLODs`. UE 4.21 and
  4.22 share object version 517 with 4.23, so the reader routes their
  LODs to the new-cooked layout and reads `numInlinedLODs`, where
  CUE4Parse gates both on `GAME_UE4_23`. The reader applies the
  distance-field block's class-strip bit (`0x01`) without a version gate;
  CUE4Parse applies it only from `GAME_UE4_21`. A 4.19 mesh that records
  no `FRenderingObjectVersion`, or a negative one, has its `ScreenSize`
  entries read as `FPerPlatformFloat`, where CUE4Parse keys them on
  `GAME_UE4_20`[^6].

## Paksmith implementation

**Parser module:**
`crates/paksmith-core/src/asset/exports/mesh/{static_mesh,render_data,lod,vertex_buffers,index_buffer,section,read}.rs`.

**Status:** `partial` (Phase 3g). `StaticMesh` exports parse the
property segment, the `UStaticMesh.Deserialize` fields
`FStripDataFlags`, `bCooked`, `BodySetup`, `NavCollision`,
`LightingGuid` and `Sockets`, and the `bCooked`-gated
`FStaticMeshRenderData` geometry into
`StaticMeshData` / `StaticMeshRenderData` / `StaticMeshLod` for the UE
4.23–4.27 new-cooked, inlined layout, with `MAX_LODS_PER_MESH` /
`MAX_SECTIONS_PER_LOD` / `MAX_VERTICES_PER_LOD` / `MAX_INDICES_PER_LOD`
caps enforced before allocation; the `UStaticMesh.Deserialize` fields after
the render data are left unread. A non-inlined (`bInlined == false`) LOD's
geometry is resolved from a companion file, the package, or in-stream (via
`AssetContext::bulk_resolver`) and decoded with the same `SerializeBuffers`
path as an inlined LOD. A present per-LOD `FDistanceFieldVolumeData` (UE4
path) is validated-skipped, so a distance-field-bearing mesh still exports
its geometry. The pre-4.23 legacy (`SerializeBuffersLegacy`) LOD layout is
decoded as a **deliberately UNVERIFIED** path (no real pre-4.23 fixture;
synthetic-only, targets object 516 (~UE4.20); below 516 a LOD's vertex
buffer is refused as `UnsupportedFeature`). For UE 5.0–5.5 the render-data
read decodes the classic LOD geometry, then stops after `numInlinedLODs`,
leaving the rest of the record unread, including `FNaniteResources`,
`Bounds` and `ScreenSize`. An unresolvable non-inlined record (no
resolver, a UE5 data-resource entry with a non-zero cooked index, or any
bulk-resolver error such as a missing
companion or a source the decode has charged past its length) degrades the
export to a generic property bag, except an allocation failure or a
companion read the archive's read budget refuses, which ends the
package read. In an unversioned-properties package
(`PKG_UnversionedProperties` + `.usmap`) the property segment is read
through the `.usmap` schema and the rest as above; a read that fails there falls back to the
generic walk, as a tagged one does.
Cross-validated against CUE4Parse[^1]
(except the UNVERIFIED legacy path); in-memory fixtures exercise the
readers (no `.pak` fixture, to avoid the CI fixture-count gate).

**Remaining:** a 3D viewport (Phase 9). Decoding the UE5
`FNaniteResources` blob and the render-data fields after it is
deferred; the pre-4.23 legacy path needs a real fixture for verification.

## References

[^1]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Exports/StaticMesh/UStaticMesh.cs@cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` plus `FStaticMeshRenderData.cs`, `FStaticMeshLODResources.cs`, `FStaticMeshSection.cs` in the same directory. Primary oracle; covers every version conditional paksmith will need.
[^2]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Exports/StaticMesh/FStaticMeshVertexBuffer.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7` L26 (`Strides` read iff `Ar.Game < GAME_UE4_19`) and L38-L41 (the interleaved `FStaticMeshUVItem` bulk array); `CUE4Parse/UE4/Versions/EGame.cs` L353-L355 (`GAME_UE4_18 → 514`, `GAME_UE4_19` and `GAME_UE4_20 → 516`).
[^3]: `gildor2/UEViewer/Unreal/UnrealMesh/UnMesh4.cpp@a0bfb468d42be831b126632fd8a0ae6b3614f981` L216-L219 (`Strides`, "this field disappeared in 4.19, with no version checks") and L234-L237 (the interleaved `UV` array); `Unreal/UE4Version.h` L85-L87 (`VER_UE4_18 = 514`, `VER_UE4_19 = 516`).
[^4]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Exports/StaticMesh/FStaticMeshSection.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7` L66 (`bForceOpaque` iff `FRenderingObjectVersion >= StaticMeshSectionForceOpaqueField`); `FRawStaticIndexBuffer.cs` L20-L23 and `FStaticMeshLODResources.cs` L382 in the same directory, gated by `CUE4Parse/UE4/Versions/VersionContainer.cs` L78 (`Game >= GAME_UE4_25`, less two per-game exceptions) and L83 (`Game >= GAME_UE4_25`); `CUE4Parse/UE4/Versions/FRenderingObjectVersion.cs` L172-L173 (4.24 → `MaterialShaderMapIdSerialization`, 36; 4.25 → `AutoExposureDefaultFix`, 43).
[^5]: `gildor2/UEViewer/Unreal/UnrealMesh/UnMesh4.cpp@a0bfb468d42be831b126632fd8a0ae6b3614f981` L2222-L2225 (`bForceOpaque`), L2266-L2270 (`bShouldExpandTo32Bit`, `Game >= GAME_UE4(25)`) and L2583-L2587 (the ray-tracing array); `Unreal/UE4Version.h` L401-L403 (`UE4.24 = 36`, `StaticMeshSectionForceOpaqueField = 37`, `UE4.25 = 43`).
[^6]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Exports/StaticMesh/FStaticMeshRenderData.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7` L219-L226 (`ScreenSize` as `FPerPlatformFloat` iff `Ar.Game >= GAME_UE4_20`); `CUE4Parse/UE4/Versions/EGame.cs` L354-L355 (4.19 and 4.20 → 516); `CUE4Parse/UE4/Versions/FRenderingObjectVersion.cs` L167-L168 (4.19 → `ShaderPermutationId`, 25; 4.20 → `IncreaseNormalPrecision`, 26).
[^7]: `gildor2/UEViewer/Unreal/UnrealMesh/UnMesh4.cpp@a0bfb468d42be831b126632fd8a0ae6b3614f981` L2834-L2840 (`bFloatCooked` iff `Ar.Game >= GAME_UE4(20)`); `Unreal/UE4Version.h` L87-L88 (`VER_UE4_19` and `VER_UE4_20` = 516) and L395-L397 (`UE4.19 = 25`, `UE4.20 = 26`, `IncreaseNormalPrecision = 26`).
[^8]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Versions/VersionContainer.cs@cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` L86 (`StaticMesh.HasVisibleInRayTracing = Game >= GAME_UE4_26`).
[^9]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Exports/StaticMesh/FStaticMeshRenderData.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7` L75-L77 (`FNaniteResources` read iff `Ar.Game >= GAME_UE5_0`).
[^10]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Exports/UObject.cs@18d2b8bce789143dbd30fe67c35e28c394ff05f4` L215 (no tail for an `RF_ClassDefaultObject` export) and L221-L222 (`Unexpected EOF in ObjectGuid` when the set flag leaves fewer than 16 bytes); `CUE4Parse/UE4/Assets/Exports/EObjectFlags.cs` L20 (`RF_ClassDefaultObject = 0x10`).
