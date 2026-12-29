//! Unversioned (schema-driven) property decoder.
//!
//! When a package's `PKG_UnversionedProperties` flag is set, the
//! `FPropertyTag` sequence Phase 2b decodes is replaced with a
//! schema-driven layout:
//!
//! 1. An [`UnversionedHeader`] of `u16` fragments + an optional
//!    zero-mask byte run, describing which schema slots have
//!    serialised values vs. zero/default.
//! 2. For each serialised slot, a raw value of the schema-declared
//!    type — no per-property tag, no name, no size hint.
//!
//! The schema comes from a `.usmap` mappings file ([`Usmap`]), loaded
//! by the caller and threaded through [`AssetContext`].
//!
//! Wire format constants come from the oracle
//! `unreal_asset_base::unversioned::header::UnversionedHeaderFragment`.

use std::collections::HashMap;
use std::io::{BufRead, Cursor};
use std::sync::{Arc, LazyLock};

use byteorder::{LE, ReadBytesExt};

use crate::asset::custom_version::{
    ADD_MANAGED_ARRAY_COLLECTION_PROPERTY_SERIALIZATION, FORTNITE_MAIN_BRANCH_OBJECT_VERSION_GUID,
    FORTNITE_RELEASE_BRANCH_CUSTOM_OBJECT_VERSION_GUID, NIAGARA_CUSTOM_VERSION_GUID,
    PCG_POINT_STRUCTURED_SERIALIZER, STATE_TREE_ADDED_CUSTOM_SERIALIZATION,
    STATE_TREE_INSTANCE_STORAGE_CUSTOM_VERSION_GUID, STRUCT_SHARED_DEFINITION,
    VARIABLES_USE_TYPE_DEF_REGISTRY, WORLD_CONDITION_CUSTOM_VERSION_GUID,
};
use crate::asset::name_table::allocation_address;
use crate::asset::package_index::PackageIndex;
use crate::asset::property::bag::MAX_PROPERTY_DEPTH;
use crate::asset::property::primitives::{
    EnumValue, MapEntry, PropertyValue, read_soft_path_payload, resolve_package_index,
};
use crate::asset::property::tag::EMPTY_ARC_STR;
use crate::asset::property::text::{FText, FTextHistory, read_ftext_charged};
use crate::asset::property::{MAX_COLLECTION_ELEMENTS, Property, read_fname_pair};
use crate::asset::read_asset_fstring;
use crate::asset::structs::RegisteredStruct;
use crate::asset::version::{
    VER_UE5_ADD_SOFTOBJECTPATH_LIST, VER_UE5_OS_SUB_OBJECT_SHADOW_SERIALIZATION,
    VER_UE5_PROPERTY_TAG_COMPLETE_TYPE_NAME,
};
use crate::asset::{AssetContext, decode_warn, ends_package_read};
use crate::error::{
    AssetParseFault, AssetWireField, BoundsUnit, CollectionKind, PaksmithError,
    check_asset_reserve, try_reserve_asset,
};
use crate::seams::AssetSeam;
use crate::untrusted::clamp;

use super::super::mappings::{
    EnumStorage, MappedProperty, MappedPropertyType, ResolvedProperty, Usmap,
};

// Bit masks from oracle unreal_asset_base::unversioned::header::UnversionedHeaderFragment.
const SKIP_NUM_MASK: u16 = 0x007f;
const HAS_ZEROS_MASK: u16 = 0x0080;
const IS_LAST_MASK: u16 = 0x0100;
const VALUE_NUM_SHIFT: u16 = 9;

/// Maximum fragment count per `FUnversionedHeader`. A `.usmap` slot
/// index is a `u16`, so no legitimate header addresses more than
/// `u16::MAX` schema slots and therefore can't legitimately need more
/// than `u16::MAX` fragments. The cap also keeps the header's `u32`
/// slot and zero-mask sums from overflowing. Without
/// this cap, an export payload filled with `is_last=0` `u16`s grows
/// the fragments vector unbounded — at `MAX_PAYLOAD_BYTES = 256 MiB`
/// that's ~128M fragments × 12 bytes each ≈ 1.5 GiB heap, a clean OOM
/// vector. Caught by Task 5 R1 security review.
///
/// Exposed to integration tests via [`max_fragments_per_header`] so
/// boundary tests can read the live value rather than hard-coding the
/// literal — matches the cap-constant convention CLAUDE.md mandates
/// (see `max_uncompressed_entry_bytes` and siblings).
const MAX_FRAGMENTS_PER_HEADER: usize = u16::MAX as usize;

/// Test-only accessor for `MAX_FRAGMENTS_PER_HEADER`, for
/// cross-crate boundary tests in `paksmith-core-tests`. Re-exported
/// at `asset::property` (see `property/mod.rs`) so the path
/// `paksmith_core::asset::property::max_fragments_per_header` is
/// reachable from outside the crate. In-source tests reference the
/// constant directly (same module).
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_fragments_per_header() -> usize {
    MAX_FRAGMENTS_PER_HEADER
}

/// Maximum values one package's unversioned reads decode: properties at
/// any depth plus collection elements, a map entry counting as two, text
/// format arguments, and struct-fallback bodies. A zero-masked value costs as little as one
/// header bit, and a package holds many exports, so without this budget
/// a package could build hundreds of millions of them.
const MAX_UNVERSIONED_VALUES_PER_PACKAGE: usize = 1 << 24;

/// Test-only accessor for `MAX_UNVERSIONED_VALUES_PER_PACKAGE`,
/// re-exported at `asset::property` like [`max_fragments_per_header`].
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_unversioned_values_per_package() -> usize {
    MAX_UNVERSIONED_VALUES_PER_PACKAGE
}

/// One `u16` fragment from an unversioned-property header.
///
/// `first_num` is the schema index of the fragment's first VALUE
/// slot (post-skip); `value_num` value slots follow contiguously.
/// `skip_num` and `is_last` are recorded for round-trip-debug
/// transparency even though [`UnversionedHeader::read`] is the only
/// consumer of `is_last` (loop exit) and nothing reads `skip_num`
/// outside tests — keeping them documents the wire layout.
///
/// `zero_mask_base` is the **bit index into [`UnversionedHeader::
/// zero_mask`] of this fragment's first value slot**, populated only
/// when `has_zeros == true` (`0` otherwise; the field is unused for
/// fragments without a zero mask). Issue #392 surfaced that a cursor
/// advanced once per looked-up slot drifted under sparse-schema
/// iteration; the per-fragment base gives each slot its bit whichever
/// slots the schema declares.
#[derive(Debug, Clone)]
#[allow(
    dead_code,
    reason = "skip_num/is_last document the fragment wire layout; tests assert them"
)]
pub(super) struct Fragment {
    pub skip_num: u8,
    pub value_num: u8,
    pub first_num: u32,
    pub has_zeros: bool,
    pub is_last: bool,
    pub zero_mask_base: u32,
}

/// Parsed `FUnversionedHeader`: a list of fragments + the raw
/// zero-mask byte run (Lsb0 bit ordering, indexed across `has_zeros`
/// fragments in encounter order).
#[derive(Debug, Clone)]
pub(super) struct UnversionedHeader<'a> {
    pub fragments: Vec<Fragment>,
    /// Raw zero-mask bytes, borrowed from the export. Bit ordering is Lsb0: bit 0 of byte 0 is
    /// the first `has_zeros`-fragment value slot.
    pub zero_mask: &'a [u8],
}

impl<'a> UnversionedHeader<'a> {
    /// Read fragments until `is_last`, then the zero-mask bytes (if any).
    pub fn read(cur: &mut Cursor<&'a [u8]>, asset_path: &str) -> crate::Result<Self> {
        let mut fragments: Vec<Fragment> = Vec::new();
        let mut cumulative_first: u32 = 0;
        let mut total_zero_count: u32 = 0;

        loop {
            let packed = cur
                .read_u16::<LE>()
                .map_err(|_| truncated_at(asset_path, AssetWireField::UnversionedFragment))?;
            let skip_num = (packed & SKIP_NUM_MASK) as u8;
            let has_zeros = (packed & HAS_ZEROS_MASK) != 0;
            let is_last = (packed & IS_LAST_MASK) != 0;
            let value_num = (packed >> VALUE_NUM_SHIFT) as u8;
            let first_num = cumulative_first + u32::from(skip_num);
            cumulative_first = first_num + u32::from(value_num);

            // `zero_mask_base` is the running tally of has_zeros-fragment
            // value slots BEFORE this fragment — i.e., the bit index of
            // this fragment's first slot in the global zero_mask. Capture
            // the base before bumping `total_zero_count` so the current
            // fragment's first slot lands at bit `total_zero_count`, not
            // `total_zero_count + value_num`.
            let zero_mask_base = if has_zeros {
                let base = total_zero_count;
                total_zero_count += u32::from(value_num);
                base
            } else {
                0
            };

            fragments.push(Fragment {
                skip_num,
                value_num,
                first_num,
                has_zeros,
                is_last,
                zero_mask_base,
            });

            if is_last {
                break;
            }
            if fragments.len() >= MAX_FRAGMENTS_PER_HEADER {
                return Err(PaksmithError::AssetParse {
                    asset_path: asset_path.to_string(),
                    fault: AssetParseFault::BoundsExceeded {
                        field: AssetWireField::UnversionedFragment,
                        value: fragments.len() as u64,
                        limit: MAX_FRAGMENTS_PER_HEADER as u64,
                        unit: BoundsUnit::Items,
                    },
                });
            }
        }

        let zero_mask = if total_zero_count > 0 {
            let byte_count = if total_zero_count <= 8 {
                1
            } else if total_zero_count <= 16 {
                2
            } else {
                (total_zero_count as usize).div_ceil(32) * 4
            };
            let body: &'a [u8] = cur.get_ref();
            let mask = usize::try_from(cur.position())
                .ok()
                .and_then(|start| body.get(start..)?.get(..byte_count))
                .ok_or_else(|| truncated_at(asset_path, AssetWireField::UnversionedZeroMask))?;
            cur.consume(byte_count);
            mask
        } else {
            &[]
        };

        Ok(UnversionedHeader {
            fragments,
            zero_mask,
        })
    }

    /// Whether any slot has a value, zero-masked or not: CUE4Parse's
    /// `HasValues` (`FUnversionedHeader.cs:14, 38, 43`).
    pub fn has_values(&self) -> bool {
        self.fragments.iter().any(|frag| frag.value_num > 0)
    }

    /// The slots the fragments mark, in order, as CUE4Parse's `FIterator`
    /// walks them (`FIterator.cs:24-64`).
    pub fn slots(&self) -> impl Iterator<Item = HeaderSlot> + '_ {
        self.fragments.iter().flat_map(move |frag| {
            (0..u32::from(frag.value_num)).map(move |offset| HeaderSlot {
                index: frag.first_num + offset,
                non_zero: !(frag.has_zeros && self.is_zero(frag.zero_mask_base + offset)),
            })
        })
    }

    /// Whether zero-mask bit `bit` is set, marking a zero slot. The mask
    /// covers every zero-masked slot, so no bit is missing; CUE4Parse
    /// reads a missing one as clear (`GetOrFalse`).
    fn is_zero(&self, bit: u32) -> bool {
        let bit = bit as usize;
        self.zero_mask
            .get(bit / 8)
            .is_some_and(|byte| (byte >> (bit % 8)) & 1 == 1)
    }
}

/// A schema slot a header marks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct HeaderSlot {
    /// The slot's absolute index across the class's inheritance chain.
    pub index: u32,
    /// Whether a value follows; a zero-masked slot has none.
    pub non_zero: bool,
}

/// How an unversioned walk ended: what it decoded, and why it stopped
/// before the header's last slot, if it did. Past a stop, every value's
/// offset depends on bytes the walk could not size.
#[must_use]
pub(crate) struct UnversionedBlock {
    /// The properties decoded before any stop, in slot order.
    properties: Vec<Property>,
    /// Why the walk ended early.
    stop: Option<WalkStop>,
}

/// Where and why an unversioned walk stopped.
enum WalkStop {
    /// The export's class has no schema.
    SchemaMissing { class_name: Arc<str> },
    /// A value could not be decoded.
    Fault {
        /// The export-level slot whose read stopped the walk, the enclosing
        /// slot for a stop inside a nested struct; `None` when no entry
        /// names the slot.
        property: Option<Arc<str>>,
        /// The fault, one [`is_partial_tree_stop`] accepts.
        error: PaksmithError,
    },
}

impl UnversionedBlock {
    /// A walk that decoded `properties`, then ended at `stop`.
    fn stopped(properties: Vec<Property>, stop: WalkStop) -> Self {
        let stop = Some(stop);
        Self { properties, stop }
    }

    /// The properties of a walk that read every slot its header marks.
    ///
    /// # Errors
    ///
    /// The fault that stopped the walk, if it stopped.
    pub(crate) fn into_complete(self, asset_path: &str) -> crate::Result<Vec<Property>> {
        match self.stop {
            None => Ok(self.properties),
            Some(WalkStop::SchemaMissing { class_name }) => {
                Err(schema_missing(&class_name, asset_path))
            }
            Some(WalkStop::Fault { error, .. }) => Err(error),
        }
    }

    /// The properties decoded before any stop, with one decode warning
    /// for the stop, for an export of `class_name` read as a generic tree.
    pub(crate) fn into_prefix(
        self,
        ctx: &AssetContext,
        asset_path: &str,
        class_name: &str,
    ) -> Vec<Property> {
        match self.stop {
            None => {}
            Some(WalkStop::SchemaMissing { .. }) => decode_warn!(
                ctx,
                asset_path,
                class_name = &*clamp(class_name),
                "no schema found for class; skipping unversioned properties"
            ),
            Some(WalkStop::Fault { property, error }) => decode_warn!(
                ctx,
                asset_path,
                class_name = &*clamp(class_name),
                property = property.as_deref().map(clamp).as_deref(),
                error = error.to_string(),
                "unversioned property cannot be decoded; stopping read"
            ),
        }
        self.properties
    }
}

/// Read the unversioned property block of an export whose class is
/// `class_name`, against `view`, which every export of a package read
/// shares.
///
/// The header comes first, as in CUE4Parse (`UObject.cs:349-363`): an
/// empty export or a header with no values completes with no schema. A
/// class with no schema, `PackageIndex::Null`'s `""` among them, stops
/// the walk at a header with values or one that cannot be read.
///
/// # Errors
///
/// Any fault [`is_partial_tree_stop`] does not accept.
pub(crate) fn read_unversioned_root(
    cur: &mut Cursor<&[u8]>,
    class_name: &Arc<str>,
    view: &mut UsmapView<'_>,
    ctx: &AssetContext,
    asset_path: &str,
) -> crate::Result<UnversionedBlock> {
    let empty = UnversionedBlock {
        properties: Vec::new(),
        stop: None,
    };
    if cur.get_ref().is_empty() {
        return Ok(empty);
    }
    let header = UnversionedHeader::read(cur, asset_path);
    if header.as_ref().is_ok_and(|header| !header.has_values()) {
        return Ok(empty);
    }
    let schema = view.class_properties(class_name, asset_path)?;
    if schema.is_empty() {
        let class_name = Arc::clone(class_name);
        let stop = WalkStop::SchemaMissing { class_name };
        return Ok(UnversionedBlock::stopped(Vec::new(), stop));
    }
    walk(cur, &header?, class_name, schema, view, ctx, asset_path, 0)
}

/// Read an `FStructFallback` body of the struct `struct_name` at `depth`.
/// As CUE4Parse reads one unversioned (`UObject`'s
/// `DeserializePropertiesUnversioned`), and as an export root reads, the
/// header comes first: one with no values is an empty struct, schema or
/// not; one with values is laid out by the struct's `.usmap` schema. The
/// body counts one value against the package's budget, as a collection
/// element does, so an empty one is not free.
///
/// # Errors
///
/// [`AssetParseFault::UnversionedValueBudgetExceeded`] when the budget has
/// no value left for the body, [`AssetParseFault::UnversionedSchemaMissing`]
/// when a header with values meets a `.usmap` with no schema for
/// `struct_name`, and any fault, a stop included, of the header read or the
/// walk.
pub(crate) fn read_unversioned_fallback(
    cur: &mut Cursor<&[u8]>,
    struct_name: &Arc<str>,
    view: &mut UsmapView<'_>,
    ctx: &AssetContext,
    asset_path: &str,
    depth: usize,
) -> crate::Result<Vec<Property>> {
    view.charge_values(1, asset_path)?;
    let start = cur.position();
    if !UnversionedHeader::read(cur, asset_path)?.has_values() {
        check_depth(depth, asset_path)?;
        return Ok(Vec::new());
    }
    cur.set_position(start);
    let schema = view.class_properties(struct_name, asset_path)?;
    read_unversioned_struct(cur, struct_name, schema, view, ctx, asset_path, depth)
}

/// Read a nested struct `struct_name` laid out by `schema`, at `depth`.
/// A missing schema is an error before the header is read: the struct may
/// have its own binary layout, whose bytes are no header.
///
/// # Errors
///
/// Any fault, a stop included, which stops the enclosing walk.
fn read_unversioned_struct(
    cur: &mut Cursor<&[u8]>,
    struct_name: &str,
    schema: &[ResolvedProperty],
    view: &mut UsmapView<'_>,
    ctx: &AssetContext,
    asset_path: &str,
    depth: usize,
) -> crate::Result<Vec<Property>> {
    check_depth(depth, asset_path)?;
    if schema.is_empty() {
        return Err(schema_missing(struct_name, asset_path));
    }
    let header = UnversionedHeader::read(cur, asset_path)?;
    walk(
        cur,
        &header,
        struct_name,
        schema,
        view,
        ctx,
        asset_path,
        depth,
    )?
    .into_complete(asset_path)
}

/// [`AssetParseFault::UnversionedSchemaMissing`] for `class_name`.
fn schema_missing(class_name: &str, asset_path: &str) -> PaksmithError {
    PaksmithError::AssetParse {
        asset_path: asset_path.to_string(),
        fault: AssetParseFault::UnversionedSchemaMissing {
            class_name: class_name.to_string(),
        },
    }
}

/// Decode the slots `header` marks, laid out by `all_props`:
/// [`Usmap::get_all_properties`]'s slice, sorted by `absolute_index` as
/// the header walk requires.
///
/// # Errors
///
/// Any fault [`is_partial_tree_stop`] does not accept; one it accepts
/// ends the walk, at any depth, as its [`UnversionedBlock::stop`].
#[allow(
    clippy::too_many_arguments,
    reason = "the read's shared state, plus the header and the class it indexes"
)]
fn walk(
    cur: &mut Cursor<&[u8]>,
    header: &UnversionedHeader,
    class_name: &str,
    all_props: &[ResolvedProperty],
    view: &mut UsmapView<'_>,
    ctx: &AssetContext,
    asset_path: &str,
    depth: usize,
) -> crate::Result<UnversionedBlock> {
    // A merge of the header's slots with the entries, both in slot order:
    // callers pass `get_all_properties`'s cached slice, pre-sorted by
    // `absolute_index` (#370), so no per-export defensive sort is needed.
    let mut result: Vec<Property> = Vec::new();
    let mut slots = header.slots().peekable();
    let unmapped = |slot: HeaderSlot| WalkStop::Fault {
        property: None,
        error: PaksmithError::AssetParse {
            asset_path: asset_path.to_string(),
            fault: AssetParseFault::UnversionedSlotUnmapped {
                class_name: class_name.to_string(),
                slot: slot.index,
            },
        },
    };

    for resolved in all_props {
        // No later entry has a slot to read.
        if slots.peek().is_none() {
            break;
        }
        // The `.usmap` loader clamps a slot past `u16::MAX` to it, so
        // entries there name no one slot.
        if resolved.absolute_index == u16::MAX {
            break;
        }
        // `absolute_index` is the wire absolute slot index after the
        // child-first-concat inheritance offset (see
        // [`Usmap::get_all_properties`]). The unversioned wire
        // stream's `FUnversionedHeader` fragments address these same
        // absolute indices — using `resolved.property.schema_index`
        // directly would mis-decode every inherited class where
        // child + parent overlap at the same per-class index.
        let index = u32::from(resolved.absolute_index);
        while let Some(slot) = slots.next_if(|slot| slot.index < index) {
            if slot.non_zero {
                return Ok(UnversionedBlock::stopped(result, unmapped(slot)));
            }
        }
        // Consumed by the first entry at the slot, so a duplicate reads
        // nothing.
        let Some(slot) = slots.next_if(|slot| slot.index == index) else {
            continue;
        };
        let mapped_prop = &resolved.property;

        let value = if slot.non_zero {
            view.charge_values(1, asset_path).and_then(|()| {
                read_unversioned_value(cur, mapped_prop, view, ctx, asset_path, depth)
            })
        } else {
            let Some(value) = zero_value(mapped_prop, view, ctx, asset_path).transpose() else {
                continue;
            };
            value
        };
        match value {
            Ok(value) => {
                result.push(Property {
                    // Refcount-bump clone (#365): MappedProperty.name
                    // is `Arc<str>` and Property.name is now also
                    // `Arc<str>`, so this bridge is a refcount bump
                    // — no heap re-allocation per decoded property.
                    name: Arc::clone(&mapped_prop.name),
                    array_index: mapped_prop.array_index,
                    guid: None,
                    value,
                });
            }
            // A nested frame's stop reaches here as the struct read's
            // `Err`, so the export's walk stops at the enclosing slot
            // rather than reading on from mid-payload.
            Err(error) if is_partial_tree_stop(&error) => {
                let property = Some(Arc::clone(&mapped_prop.name));
                let stop = WalkStop::Fault { property, error };
                return Ok(UnversionedBlock::stopped(result, stop));
            }
            Err(e) => return Err(e),
        }
    }

    if let Some(slot) = slots.find(|slot| slot.non_zero) {
        return Ok(UnversionedBlock::stopped(result, unmapped(slot)));
    }
    Ok(UnversionedBlock {
        properties: result,
        stop: None,
    })
}

fn is_partial_tree_stop(e: &PaksmithError) -> bool {
    matches!(
        e,
        PaksmithError::AssetParse {
            fault: AssetParseFault::UnversionedTypeNotSupported { .. }
                | AssetParseFault::UnversionedSchemaMissing { .. }
                | AssetParseFault::UnversionedSlotUnmapped { .. }
                | AssetParseFault::UnversionedNativeStructUnsupported { .. }
                // The budget bounds the package, so the walk keeps what it
                // read.
                | AssetParseFault::UnversionedValueBudgetExceeded { .. }
                | AssetParseFault::TextHistoryUnsupportedInElement { .. }
                // An unsupported FText format-argument type (Gender /
                // unknown) has an unknowable payload width — same
                // cannot-advance-cursor class. #641.
                | AssetParseFault::TextFormatArgUnsupported { .. }
                // The index-serialized FSoftObjectPath form (a crafted,
                // version-inconsistent asset — see
                // `read_soft_path_payload`) cannot advance the cursor
                // safely, so it stops the export's tree rather than
                // failing the whole package. Mirrors the containers-side
                // `is_recoverable_struct_element_error` allowlist. #638.
                | AssetParseFault::UnsupportedSoftObjectPathLayout { .. },
            ..
        }
    )
}

/// Engine structs a walk of their own `.usmap` schema can misread at any
/// version (CUE4Parse `FScriptStruct.cs:78-222`), less the ones the
/// typed registry decodes; [`is_native`] adds the ones only some versions
/// misread. Most have a binary layout; a few, such as `CacheEventTrack`,
/// follow their property list with more bytes. Space-separated and sorted,
/// ignoring case.
const NATIVE_STRUCTS: &str = "\
    AnimationAttributeIdentifier AttributeCurve Box2f Box3f CacheEventTrack CapsuleShape \
    ChaosClothSimulationLodModel ClothLODData ClothLODDataCommon ClothTetherData \
    ColorMaterialInput CompressedRichCurve ControlRigOverrideContainer \
    DataCacheDuplicatedObjectData DateTime DeprecateSlateVector2D EdGraphPinType \
    ExpressionInput FontCharacter FontData FrameNumber GameplayTagContainer \
    GroomDataflowSettings Guid InstancedOverridablePropertyBag InstancedPropertyBag \
    InstancedStruct InstancedStructArray InstancedStructContainer Int32Point Int32Vector2 \
    Int64Point Int64Vector Int64Vector2 Int64Vector4 IntPoint IntVector IntVector2 IntVector4 \
    KeyHandleMap LevelSequenceObjectReferenceMap MaterialAttributesInput \
    MaterialLayersFunctionsTree MaterialOverrideNanite Matrix Matrix44f MidiEvent \
    MovieSceneDoubleChannel MovieSceneDoubleValue MovieSceneEvalTemplatePtr \
    MovieSceneEvaluationFieldEntityTree MovieSceneEvaluationKey MovieSceneEventParameters \
    MovieSceneFloatChannel MovieSceneFloatValue MovieSceneFrameRange MovieSceneSegment \
    MovieSceneSegmentIdentifier MovieSceneSequenceID MovieSceneSequenceInstanceDataPtr \
    MovieSceneSubSectionFieldData MovieSceneSubSequenceTree MovieSceneTimeWarpVariant \
    MovieSceneTrackFieldData MovieSceneTrackIdentifier MovieSceneTrackImplementationPtr \
    NameCurveKey NavAgentSelector NiagaraDataInterfaceGPUParamInfo PannerDetails \
    PCGDataPtrWrapper PCGPointArray PerPlatformBool PerPlatformERigLogicCalculationType \
    PerPlatformERigLogicFloatingPointType PerPlatformFloat PerPlatformFrameRate \
    PerPlatformFString PerPlatformInt PerQualityLevelFloat PerQualityLevelInt Plane Plane4d \
    Plane4f Quat4d Quat4f RawAnimSequenceTrack RichCurveKey RigVMPropertyBag Rotator3d \
    Rotator3f ScalarMaterialInput SectionEvaluationDataTree ShaderValueTypeHandle \
    SimpleCurveKey SkeletalMeshSamplingLODBuiltData SkeletalMeshSamplingRegionBuiltData \
    SmartName SoftClassPath SoftObjectPath Sphere Sphere3d Sphere3f Spline \
    StringAssetReference StringClassReference StringCurveKey Timespan Transform3f TwoVectors \
    TypedParameter Uint32Point Uint32Vector4 UInt64Point UInt64Vector UInt64Vector2 \
    UInt64Vector4 UintVector UintVector2 UintVector4 UniqueNetIdRepl \
    UniversalObjectLocatorFragment Vector2f Vector2MaterialInput Vector3d Vector3f Vector4d \
    Vector4f VectorMaterialInput";

/// Native below UE5 (CUE4Parse `VersionContainer.cs:75`). UE5 Early Access
/// writes no UE5 version, so its packages pass for UE 4.27's and stop: that
/// loses the values after one, where UE5's side would misread UE 4.26 and
/// 4.27.
const VECTOR_NET_QUANTIZE: &str = "\
    Vector_NetQuantize Vector_NetQuantize10 Vector_NetQuantize100 Vector_NetQuantizeNormal";

/// Native from UE 4.26 (CUE4Parse `FNiagaraVariableBase.cs:16-22`).
const NIAGARA_VARIABLES: &str = "\
    NiagaraDataChannelVariable NiagaraVariable NiagaraVariableBase NiagaraVariableWithOffset";

/// How a struct named `struct_name` is read: by its typed decoder, as an
/// engine struct paksmith has no decoder for, or by its `.usmap` schema.
fn layout_by_text<'u>(usmap: &'u Usmap, struct_name: &str, ctx: &AssetContext) -> StructLayout<'u> {
    if let Some(entry) = crate::asset::structs::lookup_ignoring_case(struct_name) {
        StructLayout::Typed(entry)
    } else if is_native(struct_name, ctx) {
        StructLayout::Native
    } else {
        StructLayout::Schema(usmap.get_all_properties(struct_name))
    }
}

/// Whether `struct_name` serializes its own binary layout, or more bytes
/// after its property list, in this package. A struct some version reads
/// as a property list alone is native on one side of its gate: the
/// recorded custom version when the package has one that is not negative,
/// the file version otherwise, as CUE4Parse's `Get` picks.
///
/// Names compare without case, as engine names do: real `.usmap` files have
/// `Uint64Vector` where CUE4Parse has `UInt64Vector`.
fn is_native(struct_name: &str, ctx: &AssetContext) -> bool {
    let among = |names: &str| {
        names
            .split(' ')
            .any(|name| name.eq_ignore_ascii_case(struct_name))
    };
    let versions = &ctx.custom_versions;
    let file = ctx.version;
    if among(VECTOR_NET_QUANTIZE) {
        !file.is_ue5()
    } else if among(NIAGARA_VARIABLES) {
        versions.at_least(
            NIAGARA_CUSTOM_VERSION_GUID,
            VARIABLES_USE_TYPE_DEF_REGISTRY,
            // Object version 522, which UE 4.26 also writes.
            file.is_ue4_27_or_later(),
        )
    } else if among("PCGPoint") {
        versions.at_least(
            FORTNITE_RELEASE_BRANCH_CUSTOM_OBJECT_VERSION_GUID,
            PCG_POINT_STRUCTURED_SERIALIZER,
            file.ue5_at_least(VER_UE5_PROPERTY_TAG_COMPLETE_TYPE_NAME),
        )
    } else if among("StateTreeInstanceData") {
        // From here a property list of `StateTreeInstanceStorage`. Walking
        // that schema under this struct's name would yield properties it
        // does not have, so the walk stops.
        versions.at_least(
            STATE_TREE_INSTANCE_STORAGE_CUSTOM_VERSION_GUID,
            STATE_TREE_ADDED_CUSTOM_SERIALIZATION,
            file.ue5_at_least(VER_UE5_PROPERTY_TAG_COMPLETE_TYPE_NAME),
        )
    } else if among("WorldConditionQueryDefinition") {
        versions.at_least(
            WORLD_CONDITION_CUSTOM_VERSION_GUID,
            STRUCT_SHARED_DEFINITION,
            file.ue5_at_least(VER_UE5_ADD_SOFTOBJECTPATH_LIST),
        )
    } else if among("ManagedArrayCollection") {
        versions.at_least(
            FORTNITE_MAIN_BRANCH_OBJECT_VERSION_GUID,
            ADD_MANAGED_ARRAY_COLLECTION_PROPERTY_SERIALIZATION,
            file.ue5_at_least(VER_UE5_OS_SUB_OBJECT_SHADOW_SERIALIZATION),
        )
    } else {
        among(NATIVE_STRUCTS)
    }
}

/// The `.usmap` one package read decodes against, resolving each enum's
/// value table, each struct's layout and each class's schema once per name
/// allocation (#817; see [`memoize`]), except a zero-masked struct's
/// layout once the budget is spent (see [`zero_struct`]). Scoped to one
/// read and mutated
/// during it: not on [`AssetContext`], which is shared and `Sync`, nor on
/// [`Usmap`], which outlives the read. It also holds the read's value
/// budget, so one view serves every export of a package.
pub(crate) struct UsmapView<'u> {
    usmap: &'u Usmap,
    enum_tables: NameMemo<Option<&'u EnumTable>>,
    struct_layouts: NameMemo<StructLayout<'u>>,
    class_schemas: NameMemo<&'u [ResolvedProperty]>,
    /// The values this package's reads may decode.
    value_limit: usize,
    /// The values they may still decode.
    values_left: usize,
}

/// An enum's `.usmap` value names, by ordinal.
type EnumTable = HashMap<u64, Arc<str>>;

/// Values resolved from names, held by [`memoize`].
type NameMemo<V> = HashMap<usize, (Arc<str>, V)>;

/// How a struct's value is laid out on the wire.
#[derive(Clone, Copy)]
enum StructLayout<'u> {
    /// A typed engine struct's custom-binary decoder.
    Typed(RegisteredStruct),
    /// An engine struct [`is_native`] accepts, which has no decoder yet.
    Native,
    /// Any other struct's `.usmap` properties, empty when the `.usmap`
    /// lacks the struct or lists it with no properties.
    Schema(&'u [ResolvedProperty]),
}

/// `name`'s value in `memo`, keyed on the name's allocation, which
/// everything naming it through one name-table entry shares. A hit costs
/// one probe of an address-sized key, whatever the name's length. A miss
/// reserves the entry on `seam`, resolves the name by its text with
/// `by_text`, since equal names can sit in separate allocations (a
/// `.usmap`'s duplicates, or a package's suffixed names), and inserts the
/// result with a clone of the name, so the address cannot be reused while
/// the memo lives.
fn memoize<V: Copy>(
    memo: &mut NameMemo<V>,
    name: &Arc<str>,
    asset_path: &str,
    seam: AssetSeam,
    by_text: impl FnOnce(&str) -> V,
) -> crate::Result<V> {
    let key = allocation_address(name);
    if let Some(&(_, value)) = memo.get(&key) {
        return Ok(value);
    }
    check_asset_reserve(memo.try_reserve(1), 1, asset_path, seam)?;
    let value = by_text(name);
    let _ = memo.insert(key, (Arc::clone(name), value));
    Ok(value)
}

impl<'u> UsmapView<'u> {
    pub(crate) fn new(usmap: &'u Usmap) -> Self {
        Self {
            usmap,
            enum_tables: HashMap::new(),
            struct_layouts: HashMap::new(),
            class_schemas: HashMap::new(),
            value_limit: MAX_UNVERSIONED_VALUES_PER_PACKAGE,
            values_left: MAX_UNVERSIONED_VALUES_PER_PACKAGE,
        }
    }

    /// A view of `usmap` whose package budget is `limit` values.
    #[cfg(test)]
    pub(crate) fn with_value_limit(usmap: &'u Usmap, limit: usize) -> Self {
        Self {
            value_limit: limit,
            values_left: limit,
            ..Self::new(usmap)
        }
    }

    /// The values left, to pass to [`Self::rewind_values`].
    pub(crate) fn values_mark(&self) -> usize {
        self.values_left
    }

    /// Give back what was charged since `mark`, before bytes a failed
    /// attempt read are read again; a refused charge's latch included.
    /// Returns the values the attempt left, for [`Self::retain_values`].
    pub(crate) fn rewind_values(&mut self, mark: usize) -> usize {
        std::mem::replace(&mut self.values_left, mark)
    }

    /// Keep at least a failed attempt's charge, `left` being what it left,
    /// once the re-read is done, so the costlier of the two stays counted
    /// as derived strings do. An attempt that spent the budget, or had a
    /// charge refused, leaves later reads none.
    pub(crate) fn retain_values(&mut self, left: usize) {
        self.values_left = self.values_left.min(left);
    }

    /// Count `n` more values against the package's budget, before they
    /// are read.
    ///
    /// # Errors
    ///
    /// [`AssetParseFault::UnversionedValueBudgetExceeded`] once the
    /// package's reads would pass `value_limit` values; the budget is
    /// then spent.
    fn charge_values(&mut self, n: usize, asset_path: &str) -> crate::Result<()> {
        let Some(left) = self.values_left.checked_sub(n) else {
            // Spent, so every later charge of one or more values fails.
            self.values_left = 0;
            return Err(PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: AssetParseFault::UnversionedValueBudgetExceeded {
                    limit: self.value_limit,
                },
            });
        };
        self.values_left = left;
        Ok(())
    }

    /// Whether no value is left, so a charge of one fails.
    fn budget_spent(&self) -> bool {
        self.values_left == 0
    }

    /// The value table of the enum `enum_name` names, or `None` when the
    /// `.usmap` has no such enum.
    ///
    /// # Errors
    ///
    /// [`AssetParseFault::AllocationFailed`] when the memo cannot grow.
    fn enum_values(
        &mut self,
        enum_name: &Arc<str>,
        asset_path: &str,
    ) -> crate::Result<Option<&'u EnumTable>> {
        let usmap = self.usmap;
        memoize(
            &mut self.enum_tables,
            enum_name,
            asset_path,
            AssetSeam::EnumTableMemo,
            |name| {
                #[cfg(feature = "__test_utils")]
                ENUM_TABLE_LOOKUPS.with(|lookups| lookups.update(|n| n + 1));
                usmap.enums.get(name)
            },
        )
    }

    /// The `.usmap` properties of the class `class_name` names, empty when
    /// the `.usmap` has none.
    ///
    /// # Errors
    ///
    /// [`AssetParseFault::AllocationFailed`] when the memo cannot grow.
    pub(crate) fn class_properties(
        &mut self,
        class_name: &Arc<str>,
        asset_path: &str,
    ) -> crate::Result<&'u [ResolvedProperty]> {
        let usmap = self.usmap;
        memoize(
            &mut self.class_schemas,
            class_name,
            asset_path,
            AssetSeam::ClassSchemaMemo,
            |name| {
                #[cfg(feature = "__test_utils")]
                CLASS_SCHEMA_LOOKUPS.with(|lookups| lookups.update(|n| n + 1));
                usmap.get_all_properties(name)
            },
        )
    }

    /// The layout of the struct `struct_name` names: the typed registry's
    /// decoder when it has one, then [`StructLayout::Native`] for one
    /// [`is_native`] in `ctx`'s package, the only package this view reads,
    /// otherwise the `.usmap` schema. The first two match names ignoring
    /// case. Registered engine structs ("Vector", "Box", …) serialize as
    /// the same custom binary in unversioned mode as in the tagged path,
    /// since CUE4Parse's `FScriptStruct` reads them the same way in both
    /// modes (#640).
    ///
    /// # Errors
    ///
    /// [`AssetParseFault::AllocationFailed`] when the memo cannot grow.
    fn struct_layout(
        &mut self,
        struct_name: &Arc<str>,
        ctx: &AssetContext,
        asset_path: &str,
    ) -> crate::Result<StructLayout<'u>> {
        let usmap = self.usmap;
        memoize(
            &mut self.struct_layouts,
            struct_name,
            asset_path,
            AssetSeam::StructLayoutMemo,
            |name| {
                #[cfg(feature = "__test_utils")]
                STRUCT_LAYOUT_LOOKUPS.with(|lookups| lookups.update(|n| n + 1));
                layout_by_text(usmap, name, ctx)
            },
        )
    }

    /// [`Self::struct_layout`]'s answer without memoizing it, for a slot
    /// whose read must reserve nothing.
    fn unmemoized_struct_layout(
        &self,
        struct_name: &Arc<str>,
        ctx: &AssetContext,
    ) -> StructLayout<'u> {
        self.struct_layouts
            .get(&allocation_address(struct_name))
            .map_or_else(
                || layout_by_text(self.usmap, struct_name, ctx),
                |&(_, layout)| layout,
            )
    }
}

#[cfg(feature = "__test_utils")]
thread_local! {
    /// Enum value tables [`UsmapView::enum_values`] has resolved by name on
    /// this thread, which tests read to pin how often a read makes one.
    static ENUM_TABLE_LOOKUPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Struct layouts [`UsmapView::struct_layout`] has resolved by name and
    /// memoized on this thread.
    static STRUCT_LAYOUT_LOOKUPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Class schemas [`UsmapView::class_properties`] has resolved by name on
    /// this thread.
    static CLASS_SCHEMA_LOOKUPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Enum value-table lookups made on this thread so far.
#[cfg(all(test, feature = "__test_utils"))]
pub(crate) fn enum_table_lookups() -> u64 {
    ENUM_TABLE_LOOKUPS.with(std::cell::Cell::get)
}

/// Struct-layout lookups made on this thread so far.
#[cfg(all(test, feature = "__test_utils"))]
pub(crate) fn struct_layout_lookups() -> u64 {
    STRUCT_LAYOUT_LOOKUPS.with(std::cell::Cell::get)
}

/// Class-schema lookups made on this thread so far.
#[cfg(all(test, feature = "__test_utils"))]
pub(crate) fn class_schema_lookups() -> u64 {
    CLASS_SCHEMA_LOOKUPS.with(std::cell::Cell::get)
}

#[allow(
    clippy::too_many_lines,
    reason = "single match arm per MappedPropertyType variant; splitting per arm would scatter the per-type wire-format mapping across multiple files"
)]
fn read_unversioned_value(
    cur: &mut Cursor<&[u8]>,
    prop: &MappedProperty,
    view: &mut UsmapView<'_>,
    ctx: &AssetContext,
    asset_path: &str,
    depth: usize,
) -> crate::Result<PropertyValue> {
    use MappedPropertyType as MT;
    // Depth gate for the array recursion path (struct nesting hits the
    // mirror gate at the top of `read_unversioned_struct`). Without
    // this, an adversarial `Array<Array<Array<...>>>` chain could blow
    // the Rust stack — each level here is a regular function call that
    // never hits the schema-walk gate.
    check_depth(depth, asset_path)?;
    let value_eof = || truncated_at(asset_path, AssetWireField::UnversionedValue);
    Ok(match &prop.prop_type {
        MT::Bool => PropertyValue::Bool(cur.read_u8().map_err(|_| value_eof())? != 0),
        MT::Int8 => PropertyValue::Int8(cur.read_i8().map_err(|_| value_eof())?),
        MT::Int16 => PropertyValue::Int16(cur.read_i16::<LE>().map_err(|_| value_eof())?),
        MT::Int32 => PropertyValue::Int(cur.read_i32::<LE>().map_err(|_| value_eof())?),
        MT::Int64 => PropertyValue::Int64(cur.read_i64::<LE>().map_err(|_| value_eof())?),
        MT::UInt8 => PropertyValue::Byte(cur.read_u8().map_err(|_| value_eof())?),
        MT::UInt16 => PropertyValue::UInt16(cur.read_u16::<LE>().map_err(|_| value_eof())?),
        MT::UInt32 => PropertyValue::UInt32(cur.read_u32::<LE>().map_err(|_| value_eof())?),
        MT::UInt64 => PropertyValue::UInt64(cur.read_u64::<LE>().map_err(|_| value_eof())?),
        MT::Float => PropertyValue::Float(cur.read_f32::<LE>().map_err(|_| value_eof())?),
        MT::Double => PropertyValue::Double(cur.read_f64::<LE>().map_err(|_| value_eof())?),
        MT::Str => PropertyValue::Str(read_asset_fstring(cur, asset_path)?),
        MT::Name => PropertyValue::Name(read_fname_pair(
            cur,
            ctx,
            asset_path,
            AssetWireField::PropertyTagName,
        )?),
        MT::Text => {
            // An `Unknown` history has no size here to skip its body
            // with, so it stops the walk.
            let charge = &mut |n| view.charge_values(n, asset_path);
            let text = read_ftext_charged(cur, ctx, asset_path, 0, depth, charge)?;
            if let FTextHistory::Unknown { history_type, .. } = text.history {
                return Err(PaksmithError::AssetParse {
                    asset_path: asset_path.to_string(),
                    fault: AssetParseFault::TextHistoryUnsupportedInElement { history_type },
                });
            }
            PropertyValue::Text(text)
        }
        MT::Enum {
            enum_name,
            underlying,
        } => {
            let ordinal = read_enum_ordinal(cur, *underlying).map_err(|_| value_eof())?;
            enum_value(enum_name, ordinal, view, asset_path)?
        }
        MT::Object => {
            // ObjectProperty wire format is identical in versioned and
            // unversioned modes: a raw i32 package index. The typed `kind`
            // preserves Null / Import(N) / Export(N) discrimination.
            let raw = cur.read_i32::<LE>().map_err(|_| value_eof())?;
            let kind = PackageIndex::try_from_raw(raw).map_err(|_| PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: AssetParseFault::PackageIndexUnderflow {
                    field: AssetWireField::ObjectPropertyIndex,
                },
            })?;
            let name = match resolve_package_index(kind, ctx, asset_path) {
                Err(err) if ends_package_read(&err) => return Err(err),
                resolved => resolved.unwrap_or_default(),
            };
            PropertyValue::Object { kind, name }
        }
        MT::SoftObject => {
            // FSoftObjectPath: single FName + FString (UE4 / UE5 < 1007) or
            // FTopLevelAssetPath (2 FNames) + FString (UE5 >= 1007). The
            // version branch lives in `read_soft_path_payload`. #638.
            let (asset_path_str, sub_path) = read_soft_path_payload(cur, ctx, asset_path)?;
            PropertyValue::SoftObjectPath {
                asset_path: asset_path_str,
                sub_path,
            }
        }
        MT::Struct { struct_name } => match view.struct_layout(struct_name, ctx, asset_path)? {
            // The unversioned reader has no per-property `tag.size`; the
            // decoder's `expected_end` is computed from the registry's
            // version-deterministic `wire_size` (the natural width),
            // matching the 3g/3h mesh-parser pattern. This single arm
            // also serves Array/Set/Map elements, so container elements
            // typed-decode with a PER-ELEMENT boundary — sidestepping
            // the tagged path's whole-array `expected_end` hazard
            // (`containers::read_struct_property` doc).
            StructLayout::Typed(entry) => decode_typed(entry, cur, ctx, asset_path)?,
            StructLayout::Native => {
                return Err(PaksmithError::AssetParse {
                    asset_path: asset_path.to_string(),
                    fault: AssetParseFault::UnversionedNativeStructUnsupported {
                        struct_name: struct_name.to_string(),
                    },
                });
            }
            // Neither registered nor native: recurse the usmap
            // property-list schema (CUE4Parse's `FStructFallback`
            // equivalent). An empty one fires `UnversionedSchemaMissing`
            // → partial-tree stop.
            StructLayout::Schema(schema) => PropertyValue::Struct {
                properties: read_unversioned_struct(
                    cur,
                    struct_name,
                    schema,
                    view,
                    ctx,
                    asset_path,
                    depth + 1,
                )?,
                // Refcount-bump (#365).
                struct_name: Arc::clone(struct_name),
            },
        },
        MT::Array { inner } => {
            let count = read_collection_count(
                cur,
                asset_path,
                AssetWireField::ArrayElementCount,
                CollectionKind::Array,
            )?;
            view.charge_values(count, asset_path)?;
            let mut elements: Vec<PropertyValue> = Vec::new();
            try_reserve_asset(
                &mut elements,
                count,
                asset_path,
                AssetSeam::CollectionElements,
            )?;
            let synthetic = synthetic_element(inner);
            // depth + 1 so MAX_PROPERTY_DEPTH is enforced for nested
            // `Array<Array<...>>` chains; without the increment the
            // recursion can grow unbounded along the array axis.
            for _ in 0..count {
                elements.push(read_element(
                    cur,
                    &synthetic,
                    view,
                    ctx,
                    asset_path,
                    depth + 1,
                )?);
            }
            PropertyValue::Array {
                // Interned wire-name Arc — refcount bump per call
                // instead of a fresh allocation. The cache covers
                // all `mapped_type_wire_name` literals (#365 R1
                // perf panel finding).
                inner_type: intern_wire_name(mapped_type_wire_name(inner)),
                elements,
            }
        }
        MT::Set { inner } => {
            // Wire (identical tagged/unversioned): i32 num_to_remove +
            // that many removed element bodies + i32 count + count element
            // bodies. Element bodies carry no per-element tag — decode each
            // via a synthetic `MappedProperty` + `read_element`, like
            // `Array`. #639.
            let synthetic = synthetic_element(inner);
            let removed = read_collection_count(
                cur,
                asset_path,
                AssetWireField::SetNumToRemove,
                CollectionKind::SetNumToRemove,
            )?;
            view.charge_values(removed, asset_path)?;
            for _ in 0..removed {
                let _ = read_element(cur, &synthetic, view, ctx, asset_path, depth + 1)?;
            }
            let count = read_collection_count(
                cur,
                asset_path,
                AssetWireField::SetElementCount,
                CollectionKind::Set,
            )?;
            view.charge_values(count, asset_path)?;
            let mut elements: Vec<PropertyValue> = Vec::new();
            try_reserve_asset(
                &mut elements,
                count,
                asset_path,
                AssetSeam::CollectionElements,
            )?;
            for _ in 0..count {
                elements.push(read_element(
                    cur,
                    &synthetic,
                    view,
                    ctx,
                    asset_path,
                    depth + 1,
                )?);
            }
            PropertyValue::Set {
                inner_type: intern_wire_name(mapped_type_wire_name(inner)),
                elements,
            }
        }
        MT::Map { key, value } => {
            // Wire (identical tagged/unversioned): i32 num_keys_to_remove
            // + that many removed KEY bodies + i32 count + count ×
            // (key body, value body). No per-element tags. #639.
            let key_synth = synthetic_element(key);
            let value_synth = synthetic_element(value);
            let removed = read_collection_count(
                cur,
                asset_path,
                AssetWireField::MapNumToRemove,
                CollectionKind::MapNumToRemove,
            )?;
            view.charge_values(removed, asset_path)?;
            for _ in 0..removed {
                let _ = read_element(cur, &key_synth, view, ctx, asset_path, depth + 1)?;
            }
            let count = read_collection_count(
                cur,
                asset_path,
                AssetWireField::MapEntryCount,
                CollectionKind::Map,
            )?;
            view.charge_values(count.saturating_mul(2), asset_path)?;
            let mut entries: Vec<MapEntry> = Vec::new();
            try_reserve_asset(
                &mut entries,
                count,
                asset_path,
                AssetSeam::CollectionElements,
            )?;
            for _ in 0..count {
                let key_val = read_element(cur, &key_synth, view, ctx, asset_path, depth + 1)?;
                let value_val = read_element(cur, &value_synth, view, ctx, asset_path, depth + 1)?;
                entries.push(MapEntry {
                    key: key_val,
                    value: value_val,
                });
            }
            PropertyValue::Map {
                key_type: intern_wire_name(mapped_type_wire_name(key)),
                value_type: intern_wire_name(mapped_type_wire_name(value)),
                entries,
            }
        }
        MT::Unknown(byte) => {
            return Err(PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: AssetParseFault::UnversionedTypeNotSupported {
                    type_byte: *byte,
                    property_name: prop.name.to_string(),
                },
            });
        }
    })
}

/// `entry`'s typed struct, decoded from `cur`.
///
/// # Errors
///
/// The decoder's.
fn decode_typed(
    entry: RegisteredStruct,
    cur: &mut Cursor<&[u8]>,
    ctx: &AssetContext,
    asset_path: &str,
) -> crate::Result<PropertyValue> {
    // Plain add, matching the 3g/3h callers (`FBox::read_from`,
    // `render_data.rs`): `position()` is bounded by the in-memory slice
    // length and `wire_size` is <= 49, so the u64 add cannot overflow.
    let expected_end = cur.position() + (entry.wire_size)(ctx);
    let typed = (entry.decoder)(cur, ctx, expected_end, asset_path)?;
    Ok(PropertyValue::TypedStruct(Box::new(typed)))
}

/// The bytes a zero-masked typed struct decodes from: wider than any
/// registered struct, the widest being a UE5 `Box` at 49 bytes.
static ZERO_STRUCT_BYTES: [u8; 64] = [0; 64];

/// A shared `"None"`, the name a default `FName` holds, cloned by
/// refcount like [`EMPTY_ARC_STR`].
static NONE_ARC_STR: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from("None"));

/// The value of enum `enum_name` at `ordinal`: the `.usmap`'s name for
/// it, or the ordinal when the `.usmap` has none.
///
/// # Errors
///
/// [`UsmapView::enum_values`]'s.
fn enum_value(
    enum_name: &Arc<str>,
    ordinal: i64,
    view: &mut UsmapView<'_>,
    asset_path: &str,
) -> crate::Result<PropertyValue> {
    // A name the `.usmap` has is shared; an ordinal it has no name for
    // keeps the enum's name by refcount rather than formatting a copy of
    // it per decoded value.
    let value = view
        .enum_values(enum_name, asset_path)?
        .and_then(|values| values.get(&ordinal.cast_unsigned()))
        .map_or_else(
            || EnumValue::Ordinal {
                enum_name: Arc::clone(enum_name),
                ordinal,
            },
            |name| EnumValue::Named(Arc::clone(name)),
        );
    Ok(PropertyValue::Enum {
        type_name: Arc::clone(enum_name),
        value,
    })
}

/// The value a zero-masked slot of `prop` holds, which no wire bytes
/// carry, as CUE4Parse's `ReadType.ZERO` tags build it
/// (`UObject.cs:390-392`): a type's zero, an empty collection, an enum's
/// ordinal 0, a decoded struct's all-zero value (`new X()`), any other
/// struct empty. `None` for a type paksmith leaves out: an engine struct
/// it has no decoder for, or a type it cannot decode. A default is one
/// value, charged before it is built, and a slot left out costs nothing.
///
/// # Errors
///
/// [`UsmapView::charge_values`]'s, [`UsmapView::enum_values`]'s, and
/// [`zero_struct`]'s.
fn zero_value(
    prop: &MappedProperty,
    view: &mut UsmapView<'_>,
    ctx: &AssetContext,
    asset_path: &str,
) -> crate::Result<Option<PropertyValue>> {
    use MappedPropertyType as MT;
    match &prop.prop_type {
        MT::Struct { struct_name } => return zero_struct(struct_name, view, ctx, asset_path),
        MT::Unknown(_) => return Ok(None),
        _ => view.charge_values(1, asset_path)?,
    }
    Ok(Some(match &prop.prop_type {
        MT::Bool => PropertyValue::Bool(false),
        MT::Int8 => PropertyValue::Int8(0),
        MT::Int16 => PropertyValue::Int16(0),
        MT::Int32 => PropertyValue::Int(0),
        MT::Int64 => PropertyValue::Int64(0),
        MT::UInt8 => PropertyValue::Byte(0),
        MT::UInt16 => PropertyValue::UInt16(0),
        MT::UInt32 => PropertyValue::UInt32(0),
        MT::UInt64 => PropertyValue::UInt64(0),
        MT::Float => PropertyValue::Float(0.0),
        MT::Double => PropertyValue::Double(0.0),
        MT::Str => PropertyValue::Str(String::new()),
        MT::Name => PropertyValue::Name(Arc::clone(&NONE_ARC_STR)),
        MT::Text => PropertyValue::Text(FText {
            flags: 0,
            history: FTextHistory::None {
                culture_invariant: None,
            },
        }),
        MT::Enum { enum_name, .. } => enum_value(enum_name, 0, view, asset_path)?,
        MT::Object => PropertyValue::Object {
            kind: PackageIndex::Null,
            name: Arc::clone(&EMPTY_ARC_STR),
        },
        MT::SoftObject => PropertyValue::SoftObjectPath {
            asset_path: String::new(),
            sub_path: String::new(),
        },
        MT::Array { inner } => PropertyValue::Array {
            inner_type: intern_wire_name(mapped_type_wire_name(inner)),
            elements: Vec::new(),
        },
        MT::Set { inner } => PropertyValue::Set {
            inner_type: intern_wire_name(mapped_type_wire_name(inner)),
            elements: Vec::new(),
        },
        MT::Map { key, value } => PropertyValue::Map {
            key_type: intern_wire_name(mapped_type_wire_name(key)),
            value_type: intern_wire_name(mapped_type_wire_name(value)),
            entries: Vec::new(),
        },
        // Returned above.
        MT::Struct { .. } | MT::Unknown(_) => return Ok(None),
    }))
}

/// [`zero_value`] for a struct: a decoded struct's all-zero value
/// (`new X()`), any other struct empty, and `None` for an engine struct
/// paksmith has no decoder for, which costs nothing. With the budget
/// spent, the layout is found without memoizing it, so the slot reserves
/// nothing: an engine struct paksmith has no decoder for is still left
/// out, and any other stops at the charge.
///
/// # Errors
///
/// [`UsmapView::struct_layout`]'s, [`UsmapView::charge_values`]'s, and
/// a typed struct decoder's on zero bytes.
fn zero_struct(
    struct_name: &Arc<str>,
    view: &mut UsmapView<'_>,
    ctx: &AssetContext,
    asset_path: &str,
) -> crate::Result<Option<PropertyValue>> {
    let layout = if view.budget_spent() {
        view.unmemoized_struct_layout(struct_name, ctx)
    } else {
        view.struct_layout(struct_name, ctx, asset_path)?
    };
    Ok(Some(match layout {
        StructLayout::Native => return Ok(None),
        StructLayout::Typed(entry) => {
            view.charge_values(1, asset_path)?;
            let zeros = &mut Cursor::new(&ZERO_STRUCT_BYTES[..]);
            decode_typed(entry, zeros, ctx, asset_path)?
        }
        StructLayout::Schema(_) => {
            view.charge_values(1, asset_path)?;
            PropertyValue::Struct {
                struct_name: Arc::clone(struct_name),
                properties: Vec::new(),
            }
        }
    }))
}

/// Build the synthetic, tag-less [`MappedProperty`] used to decode one
/// collection element / map key / map value body. Collection element
/// bodies carry no per-element `FPropertyTag`, so the type comes from the
/// `.usmap` schema inner type; the name/index are irrelevant. Shared by
/// the `Array` / `Set` / `Map` arms (#639).
fn synthetic_element(inner: &MappedPropertyType) -> MappedProperty {
    MappedProperty {
        // Shared empty Arc — refcount bump, not a fresh allocation.
        name: Arc::clone(&EMPTY_ARC_STR),
        schema_index: 0,
        array_index: 0,
        prop_type: inner.clone(),
    }
}

/// Read one element, removed element, key or value of an `Array`, `Set` or
/// `Map`. An enum element is an `FName` naming its value, whatever the
/// enum's underlying type; every other element reads as a slot of its type
/// does, an enum field of a struct element included.
fn read_element(
    cur: &mut Cursor<&[u8]>,
    element: &MappedProperty,
    view: &mut UsmapView<'_>,
    ctx: &AssetContext,
    asset_path: &str,
    depth: usize,
) -> crate::Result<PropertyValue> {
    let MappedPropertyType::Enum { enum_name, .. } = &element.prop_type else {
        return read_unversioned_value(cur, element, view, ctx, asset_path, depth);
    };
    check_depth(depth, asset_path)?;
    let name = read_fname_pair(cur, ctx, asset_path, AssetWireField::EnumElementFName)?;
    Ok(PropertyValue::Enum {
        type_name: Arc::clone(enum_name),
        value: name.into(),
    })
}

/// Refuse a read nested deeper than [`MAX_PROPERTY_DEPTH`].
fn check_depth(depth: usize, asset_path: &str) -> crate::Result<()> {
    if depth > MAX_PROPERTY_DEPTH {
        return Err(PaksmithError::AssetParse {
            asset_path: asset_path.to_string(),
            fault: AssetParseFault::PropertyDepthExceeded {
                depth,
                limit: MAX_PROPERTY_DEPTH,
            },
        });
    }
    Ok(())
}

/// Read an `i32` collection count (element count or removal count) and
/// validate it against [`MAX_COLLECTION_ELEMENTS`], returning the
/// validated `usize`. A negative or over-cap count fires
/// [`AssetParseFault::CollectionElementCountExceeded`]. Shared by the
/// `Array` / `Set` / `Map` unversioned decode arms (#639).
fn read_collection_count(
    cur: &mut Cursor<&[u8]>,
    asset_path: &str,
    count_field: AssetWireField,
    kind: CollectionKind,
) -> crate::Result<usize> {
    let count_i32 = cur
        .read_i32::<LE>()
        .map_err(|_| truncated_at(asset_path, count_field))?;
    usize::try_from(count_i32)
        .ok()
        .filter(|&n| n <= MAX_COLLECTION_ELEMENTS)
        .ok_or_else(|| PaksmithError::AssetParse {
            asset_path: asset_path.to_string(),
            fault: AssetParseFault::CollectionElementCountExceeded {
                collection: kind,
                count: count_i32,
                limit: MAX_COLLECTION_ELEMENTS,
            },
        })
}

/// An enum value stored as `storage`, widened to `i64` as CUE4Parse's
/// `Convert.ToInt64` widens it (signed widths sign-extend, unsigned widths
/// zero-extend); a `UInt64` above `i64::MAX` keeps its bits, where CUE4Parse
/// throws. Its bits as a `u64` key the `.usmap` enum table.
fn read_enum_ordinal(cur: &mut Cursor<&[u8]>, storage: EnumStorage) -> std::io::Result<i64> {
    Ok(match storage {
        EnumStorage::Int8 => i64::from(cur.read_i8()?),
        EnumStorage::Int16 => i64::from(cur.read_i16::<LE>()?),
        EnumStorage::Int32 => i64::from(cur.read_i32::<LE>()?),
        EnumStorage::Int64 => cur.read_i64::<LE>()?,
        EnumStorage::UInt8 => i64::from(cur.read_u8()?),
        EnumStorage::UInt16 => i64::from(cur.read_u16::<LE>()?),
        EnumStorage::UInt32 => i64::from(cur.read_u32::<LE>()?),
        EnumStorage::UInt64 => cur.read_u64::<LE>()?.cast_signed(),
    })
}

/// Map a [`MappedPropertyType`] back to its UE wire-format type name
/// (e.g. `"IntProperty"`, `"FloatProperty"`) for storage in
/// [`PropertyValue::Array::inner_type`]. Inverse of the byte → type
/// mapping in `mappings.rs::read_mapped_type`.
///
/// Pair-helper [`intern_wire_name`] caches an `Arc<str>` for each of
/// these literals so per-property `Array { inner_type: ... }`
/// construction is a refcount bump instead of a fresh allocation
/// (#365 perf-review finding).
fn mapped_type_wire_name(t: &MappedPropertyType) -> &'static str {
    match t {
        MappedPropertyType::Bool => "BoolProperty",
        MappedPropertyType::Int8 => "Int8Property",
        MappedPropertyType::Int16 => "Int16Property",
        MappedPropertyType::Int32 => "IntProperty",
        MappedPropertyType::Int64 => "Int64Property",
        MappedPropertyType::UInt8 => "ByteProperty",
        MappedPropertyType::UInt16 => "UInt16Property",
        MappedPropertyType::UInt32 => "UInt32Property",
        MappedPropertyType::UInt64 => "UInt64Property",
        MappedPropertyType::Float => "FloatProperty",
        MappedPropertyType::Double => "DoubleProperty",
        MappedPropertyType::Str => "StrProperty",
        MappedPropertyType::Name => "NameProperty",
        MappedPropertyType::Text => "TextProperty",
        MappedPropertyType::Enum { .. } => "EnumProperty",
        MappedPropertyType::Struct { .. } => "StructProperty",
        MappedPropertyType::Object => "ObjectProperty",
        MappedPropertyType::SoftObject => "SoftObjectProperty",
        MappedPropertyType::Array { .. } => "ArrayProperty",
        MappedPropertyType::Set { .. } => "SetProperty",
        MappedPropertyType::Map { .. } => "MapProperty",
        MappedPropertyType::Unknown(_) => "Unknown",
    }
}

/// Refcount-bump-cheap `Arc<str>` for any wire name produced by
/// [`mapped_type_wire_name`]. Without this cache, each per-property
/// `PropertyValue::Array { inner_type: Arc::from(static_str), ... }`
/// allocates a fresh refcount header for the same handful of literal
/// strings — defeating part of #365's perf win on the unversioned
/// Array decode path. Found by the #365 R1 panel (perf 82,
/// simplifier 85).
///
/// Unknown names (defensive fallback) allocate one fresh `Arc<str>`
/// per call — no insert back into the cache. The only caller is
/// [`mapped_type_wire_name`], whose fixed set of wire-name literals are
/// all present in the cache below; the fallback path is therefore
/// unreachable in practice.
fn intern_wire_name(name: &'static str) -> Arc<str> {
    static CACHE: LazyLock<HashMap<&'static str, Arc<str>>> = LazyLock::new(|| {
        [
            "BoolProperty",
            "Int8Property",
            "Int16Property",
            "IntProperty",
            "Int64Property",
            "ByteProperty",
            "UInt16Property",
            "UInt32Property",
            "UInt64Property",
            "FloatProperty",
            "DoubleProperty",
            "StrProperty",
            "NameProperty",
            "TextProperty",
            "EnumProperty",
            "StructProperty",
            "ObjectProperty",
            "SoftObjectProperty",
            "ArrayProperty",
            "SetProperty",
            "MapProperty",
            "Unknown",
        ]
        .into_iter()
        .map(|n| (n, Arc::<str>::from(n)))
        .collect()
    });
    CACHE.get(name).map_or_else(|| Arc::from(name), Arc::clone)
}

fn truncated_at(asset_path: &str, field: AssetWireField) -> PaksmithError {
    PaksmithError::AssetParse {
        asset_path: asset_path.to_string(),
        fault: AssetParseFault::UnexpectedEof { field },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Cursor;

    use crate::asset::FGuid;
    use crate::asset::custom_version::{CustomVersion, CustomVersionContainer};
    use crate::asset::mappings::ClassSchema;
    use crate::asset::property::primitives::{MapEntry, PropertyValue};
    use crate::asset::property::test_utils::{
        SlotOf, assert_derived_budget_exceeded, make_ctx, make_ctx_with_import,
        make_ctx_with_version_and_names, usmap_of, with_derived_budget,
    };

    /// An export root read as a generic tree, with a fresh [`UsmapView`]
    /// per call.
    fn read_unversioned_properties(
        cur: &mut Cursor<&[u8]>,
        class_name: &str,
        usmap: &Usmap,
        ctx: &AssetContext,
        asset_path: &str,
    ) -> crate::Result<Vec<Property>> {
        let view = &mut UsmapView::new(usmap);
        read_unversioned_root(cur, &Arc::from(class_name), view, ctx, asset_path)
            .map(|block| block.into_prefix(ctx, asset_path, class_name))
    }

    fn two_prop_header_bytes() -> Vec<u8> {
        // Fragment: skip=0, has_zeros=false, is_last=true, value_num=2
        // packed = 0x0100 | (2u16 << 9) = 0x0100 | 0x0400 = 0x0500
        vec![0x00u8, 0x05]
    }

    #[test]
    fn header_no_zeros_two_props() {
        let bytes = two_prop_header_bytes();
        let mut cur = Cursor::new(bytes.as_slice());
        let hdr = UnversionedHeader::read(&mut cur, "test.uasset").unwrap();
        assert_eq!(hdr.fragments.len(), 1);
        assert_eq!(hdr.fragments[0].first_num, 0);
        assert_eq!(hdr.fragments[0].value_num, 2);
        assert!(!hdr.fragments[0].has_zeros);
        assert!(hdr.fragments[0].is_last);
        assert_eq!(hdr.zero_mask, [] as [u8; 0]);
    }

    #[test]
    fn header_slots_all_present() {
        let bytes = two_prop_header_bytes();
        let mut cur = Cursor::new(bytes.as_slice());
        let hdr = UnversionedHeader::read(&mut cur, "test.uasset").unwrap();
        assert_eq!(slots_of(&hdr), [(0, true), (1, true)]);
    }

    #[test]
    fn header_with_skip() {
        // Fragment: skip=1, has_zeros=false, is_last=true, value_num=1
        // packed = 1 | 0x0100 | (1u16 << 9) = 1 | 0x0100 | 0x0200 = 0x0301
        let bytes = vec![0x01u8, 0x03];
        let mut cur = Cursor::new(bytes.as_slice());
        let hdr = UnversionedHeader::read(&mut cur, "test.uasset").unwrap();
        assert_eq!(hdr.fragments[0].first_num, 1);
        assert_eq!(hdr.fragments[0].value_num, 1);
        assert_eq!(slots_of(&hdr), [(1, true)]);
    }

    #[test]
    fn header_with_zero_mask() {
        // Fragment: skip=0, has_zeros=true, is_last=true, value_num=2
        // packed = 0x0080 | 0x0100 | (2u16 << 9) = 0x0580
        // zero_mask: 2 bits in 1 byte; bit0=0 (non-zero), bit1=1 (zero) → 0x02
        let bytes = vec![0x80u8, 0x05, 0x02u8];
        let mut cur = Cursor::new(bytes.as_slice());
        let hdr = UnversionedHeader::read(&mut cur, "test.uasset").unwrap();
        assert_eq!(hdr.zero_mask.len(), 1);
        assert_eq!(hdr.fragments[0].zero_mask_base, 0);
        assert_eq!(slots_of(&hdr), [(0, true), (1, false)]);
    }

    /// `hdr`'s slots as `(index, non_zero)` pairs.
    fn slots_of(hdr: &UnversionedHeader) -> Vec<(u32, bool)> {
        hdr.slots()
            .map(|slot| (slot.index, slot.non_zero))
            .collect()
    }

    /// Slots follow CUE4Parse's `FIterator` (`FIterator.cs:24-64`): each
    /// fragment's skip, then its values, the zero mask indexed across the
    /// zero-masked fragments only. Mask `0b111` zeroes the first
    /// fragment's two slots and the third fragment's first.
    #[test]
    fn slots_follow_fiterator_order() {
        let wire = [0x81, 0x04, 0x00, 0x02, 0x82, 0x05, 0x07];
        let hdr = UnversionedHeader::read(&mut Cursor::new(&wire[..]), "t").unwrap();
        let expected = [(1, false), (2, false), (3, true), (6, false), (7, true)];
        assert_eq!(slots_of(&hdr), expected);
    }

    #[test]
    fn read_unversioned_properties_uses_wire_schema_index_for_sparse_schema() {
        // Build a Usmap with one class `Hero` whose two serializable
        // properties are declared at WIRE schema_indices 0 and 2
        // (sparse: no entry covers slot 1, a gap).
        //
        // Witness that the wire `schema_index`, not the entry's
        // position, keys the slot (per class; for a root class like
        // Hero, the index the header addresses):
        //   CUE4Parse `UsmapProperties.ParseStruct` writes
        //   `properties[propInfo.Index + j] = clone` keyed by the
        //   wire-declared index; `UObject.DeserializePropertiesUnversioned`
        //   walks `FIterator(header)` and calls
        //   `propMappings.TryGetValue(slot_idx, ...)` with the
        //   header's emitted slot indices.
        let usmap = usmap_of(&[(
            "Hero",
            &[
                ("Health", 0, MappedPropertyType::Int32),
                ("Color", 2, MappedPropertyType::Int32),
            ],
        )]);

        // Wire bytes:
        //   Fragment 0: skip=0, value_num=1, has_zeros=false, is_last=false
        //     packed = 0 | 0 | 0 | (1 << 9) = 0x0200
        //   Fragment 1: skip=1, value_num=1, has_zeros=false, is_last=true
        //     packed = 1 | 0x0100 | (1 << 9) = 0x0301
        //   Followed by two i32 LE values: Health=42, Color=99.
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0200u16.to_le_bytes()); // fragment 0
        bytes.extend_from_slice(&0x0301u16.to_le_bytes()); // fragment 1
        bytes.extend_from_slice(&42i32.to_le_bytes()); // Health value
        bytes.extend_from_slice(&99i32.to_le_bytes()); // Color value

        let ctx = make_ctx(&[]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "Hero", &usmap, &ctx, "test")
            .expect("read_unversioned_properties");

        assert_eq!(
            props.len(),
            2,
            "sparse schema should decode both slots — bug substitutes Color with nothing"
        );
        let health = props
            .iter()
            .find(|p| p.name.as_ref() == "Health")
            .expect("Health");
        assert!(
            matches!(health.value, PropertyValue::Int(42)),
            "Health should be Int(42), got {:?}",
            health.value
        );
        let color = props
            .iter()
            .find(|p| p.name.as_ref() == "Color")
            .expect("Color");
        assert!(
            matches!(color.value, PropertyValue::Int(99)),
            "Color should be Int(99) — under the bug it gets the wrong fragment or never decodes"
        );
    }

    #[test]
    fn read_unversioned_properties_sorts_out_of_order_schema_indices() {
        // Adversarial `.usmap`: the schema declares two properties
        // whose wire-declared `schema_index` values appear in
        // descending order (Color at 2 first, then Health at 0). The
        // wire stream still encodes values in ascending slot order
        // (Health at slot 0, Color at slot 2) — that's the asset's
        // FUnversionedHeader convention. Without the sorted entries
        // `get_all_properties` returns, the walk's slot cursor would
        // advance past slot 0 on the first entry and skip the second.
        let hero = ClassSchema {
            name: "Hero".to_string(),
            super_type: None,
            // 3 wire-declared slots (Health@0, a gap at 1, Color@2);
            // `properties` holds 2.
            prop_count: 3,
            properties: vec![
                MappedProperty {
                    name: Arc::from("Color"),
                    schema_index: 2,
                    array_index: 0,
                    prop_type: MappedPropertyType::Int32,
                },
                MappedProperty {
                    name: Arc::from("Health"),
                    schema_index: 0,
                    array_index: 0,
                    prop_type: MappedPropertyType::Int32,
                },
            ],
        };
        let mut schemas = HashMap::new();
        let _ = schemas.insert("Hero".to_string(), hero);
        let usmap = Usmap::from_parts(schemas, HashMap::new()).expect("from_parts");

        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0200u16.to_le_bytes()); // skip=0, val=1, is_last=0
        bytes.extend_from_slice(&0x0301u16.to_le_bytes()); // skip=1, val=1, is_last=1
        bytes.extend_from_slice(&42i32.to_le_bytes()); // Health (slot 0)
        bytes.extend_from_slice(&99i32.to_le_bytes()); // Color (slot 2)

        let ctx = make_ctx(&[]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "Hero", &usmap, &ctx, "test")
            .expect("read_unversioned_properties");

        assert_eq!(props.len(), 2);
        let health = props
            .iter()
            .find(|p| p.name.as_ref() == "Health")
            .expect("Health");
        assert!(matches!(health.value, PropertyValue::Int(42)));
        let color = props
            .iter()
            .find(|p| p.name.as_ref() == "Color")
            .expect("Color");
        assert!(matches!(color.value, PropertyValue::Int(99)));
    }

    /// The unversioned (schema-driven) `MT::SoftObject` arm delegates to
    /// `read_soft_path_payload`, so a UE5 >= 1007 package decodes the
    /// `FTopLevelAssetPath` layout (2 FNames) through the unversioned path
    /// too — not just the tagged path. #638.
    #[test]
    fn unversioned_soft_object_ue5_1007_toplevel_asset_path() {
        let usmap = named_single_prop_usmap("Ref", "Path", MappedPropertyType::SoftObject);

        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes()); // skip=0, val=1, is_last=1
        bytes.extend_from_slice(&1i32.to_le_bytes()); // PackageName index 1
        bytes.extend_from_slice(&0i32.to_le_bytes());
        bytes.extend_from_slice(&2i32.to_le_bytes()); // AssetName index 2
        bytes.extend_from_slice(&0i32.to_le_bytes());
        bytes.extend_from_slice(&1i32.to_le_bytes()); // empty sub_path
        bytes.push(0u8);

        let mut ctx = make_ctx(&["None", "/Game/Hero", "Hero"]);
        ctx.version.file_version_ue4 = 522; // UE5 packages carry ue4 == 522
        ctx.version.file_version_ue5 = Some(1007);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "Ref", &usmap, &ctx, "test")
            .expect("read_unversioned_properties");
        assert_eq!(props.len(), 1);
        assert_eq!(
            props[0].value,
            PropertyValue::SoftObjectPath {
                asset_path: "/Game/Hero.Hero".to_string(),
                sub_path: String::new(),
            }
        );
    }

    /// A version-inconsistent index-serialized soft path
    /// (`soft_object_paths_indexed == true`) among unversioned properties
    /// must degrade to a partial-tree stop (drop the rest of the export
    /// and return `Ok`) rather than fail the whole package — i.e.
    /// `UnsupportedSoftObjectPathLayout` is in `is_partial_tree_stop`,
    /// matching the containers-side recoverable-error allowlist. #638.
    #[test]
    fn unversioned_index_form_soft_object_degrades_to_partial_tree_stop() {
        let usmap = named_single_prop_usmap("Ref", "Path", MappedPropertyType::SoftObject);

        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes()); // one serialized property
        bytes.extend_from_slice(&0i32.to_le_bytes()); // never reached (fails first)

        let mut ctx = make_ctx(&["None"]);
        ctx.version.file_version_ue5 = Some(1008);
        ctx.soft_object_paths_indexed = true;
        let mut cur = Cursor::new(bytes.as_slice());
        // Ok, not Err: the fault is recoverable, so the reader stops
        // cleanly at depth 0 and returns the (empty) prefix.
        let props = read_unversioned_properties(&mut cur, "Ref", &usmap, &ctx, "test")
            .expect("partial-tree stop returns Ok, not Err");
        assert_eq!(props, [] as [Property; 0]);
    }

    /// A fault NOT on the `is_partial_tree_stop` allowlist (here a
    /// truncated `Int` value → a read error) must PROPAGATE as `Err`, not
    /// be swallowed as a partial-tree stop. Pins `is_partial_tree_stop`
    /// against collapsing to always-`true`. #638.
    #[test]
    fn unversioned_non_recoverable_error_propagates() {
        let usmap = named_single_prop_usmap("N", "V", MappedPropertyType::Int32);

        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes()); // one serialized property
        bytes.extend_from_slice(&[0u8, 0u8]); // only 2 of the Int32's 4 bytes → EOF

        let ctx = make_ctx(&["None"]);
        let mut cur = Cursor::new(bytes.as_slice());
        let result = read_unversioned_properties(&mut cur, "N", &usmap, &ctx, "test");
        assert!(
            result.is_err(),
            "a non-allowlisted fault must propagate, not partial-tree-stop"
        );
    }

    /// Builds a single-property `.usmap` [`Usmap`] whose one property has
    /// the given type, for a `read_unversioned_properties` call.
    fn single_prop_usmap(prop_type: MappedPropertyType) -> Usmap {
        named_single_prop_usmap("C", "P", prop_type)
    }

    /// [`single_prop_usmap`] with the class and property names given.
    fn named_single_prop_usmap(class: &str, prop: &str, prop_type: MappedPropertyType) -> Usmap {
        usmap_of(&[(class, &[(prop, 0, prop_type)])])
    }

    /// `class` read at depth 0 against a `.usmap` with no schema for it:
    /// the missing-schema skip.
    fn read_without_schema(class: &str, ctx: &AssetContext) -> crate::Result<Vec<Property>> {
        let usmap = usmap_of(&[]);
        let wire = [0x00, 0x03, 0xEE, 0xEE, 0xEE, 0xEE]; // 1 serialized property
        read_unversioned_properties(&mut Cursor::new(&wire[..]), class, &usmap, ctx, "t")
    }

    /// A header with no values needs no schema, as in CUE4Parse
    /// (`UObject.cs:349-351`): the read completes past the header.
    #[tracing_test::traced_test]
    #[test]
    fn an_unmapped_class_with_an_empty_header_completes() {
        let (block, end) = read_root("Cls", &usmap_of(&[]), &[0x00, 0x01, 0xEE, 0xEE]);
        assert_eq!(block.properties, [] as [Property; 0]);
        assert!(block.stop.is_none());
        assert_eq!(end, 2);
        assert!(!logs_contain("no schema found"));
    }

    /// The class schema is looked up only for a header with values.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn a_root_with_no_values_looks_up_no_class_schema() {
        let usmap = single_prop_usmap(MappedPropertyType::Int32);
        let lookups = |wire: &[u8]| {
            let before = class_schema_lookups();
            let (block, _) = read_root("C", &usmap, wire);
            assert!(block.stop.is_none());
            class_schema_lookups() - before
        };
        assert_eq!(lookups(&[]), 0);
        assert_eq!(lookups(&[0x00, 0x01]), 0);
        assert_eq!(lookups(&[0x00, 0x03, 7, 0, 0, 0]), 1);
    }

    /// Without a schema, a header with values, one whose only values are
    /// zero-masked, and one cut short all stop the walk as a missing
    /// schema, which the generic path logs and reads as an empty tree.
    #[test]
    fn an_unmapped_class_with_values_stops() {
        let headers: [&[u8]; 3] = [&[0x00, 0x03, 0xEE, 0xEE], &[0x80, 0x03, 0x01], &[0x00]];
        for wire in headers {
            let (block, _) = read_root("Cls", &usmap_of(&[]), wire);
            assert_eq!(block.properties, [] as [Property; 0]);
            assert!(
                matches!(
                    &block.stop,
                    Some(WalkStop::SchemaMissing { class_name }) if &**class_name == "Cls"
                ),
                "{wire:02x?}"
            );
        }
    }

    /// `class` read at depth 0 with its one property, `prop`, of a type the
    /// decoder lacks: the partial-tree stop.
    fn read_unknown_type(
        class: &str,
        prop: &str,
        ctx: &AssetContext,
    ) -> crate::Result<Vec<Property>> {
        let usmap = named_single_prop_usmap(class, prop, MappedPropertyType::Unknown(0xEE));
        let bytes = 0x0300u16.to_le_bytes(); // 1 serialized property
        read_unversioned_properties(&mut Cursor::new(&bytes[..]), class, &usmap, ctx, "t")
    }

    /// `class` read as an export root against `usmap`, with the walk's end
    /// and the cursor's final position.
    fn read_root(class: &str, usmap: &Usmap, wire: &[u8]) -> (UnversionedBlock, u64) {
        let mut cur = Cursor::new(wire);
        let view = &mut UsmapView::new(usmap);
        let block = read_unversioned_root(&mut cur, &Arc::from(class), view, &make_ctx(&[]), "t")
            .expect("read_unversioned_root");
        (block, cur.position())
    }

    /// The export-level slot, when an entry names it, and the fault that
    /// stopped a walk.
    fn fault_of(stop: Option<WalkStop>) -> (Option<Arc<str>>, PaksmithError) {
        match stop {
            Some(WalkStop::Fault { property, error }) => (property, error),
            _ => panic!("no fault stopped the walk"),
        }
    }

    /// `class Outer { A: Int32, S: Inner, B: Int32 }`, where
    /// `struct Inner { G: g }`.
    fn nested_usmap(g: MappedPropertyType) -> Usmap {
        use MappedPropertyType::Int32;
        let s = MappedPropertyType::Struct {
            struct_name: Arc::from("Inner"),
        };
        usmap_of(&[
            ("Inner", &[("G", 0, g)]),
            ("Outer", &[("A", 0, Int32), ("S", 1, s), ("B", 2, Int32)]),
        ])
    }

    #[test]
    fn a_complete_walk_has_no_stop() {
        let usmap = single_prop_usmap(MappedPropertyType::Int32);
        let wire = [&0x0300u16.to_le_bytes()[..], &42i32.to_le_bytes()].concat();
        let (block, end) = read_root("C", &usmap, &wire);
        assert!(block.stop.is_none());
        assert_eq!(end, 6);
        assert_eq!(block.properties[0].value, PropertyValue::Int(42));
    }

    /// A nested struct whose walk stops ends the export's walk at the
    /// struct's slot: the sibling after it does not decode from the bytes
    /// the struct left unread.
    #[test]
    fn a_nested_stop_ends_the_outer_walk() {
        let usmap = nested_usmap(MappedPropertyType::Unknown(6));
        let wire = [
            &0x0700u16.to_le_bytes()[..],
            &5i32.to_le_bytes(),
            &0x0300u16.to_le_bytes(),
            &9i32.to_le_bytes(),
        ]
        .concat();

        let (block, end) = read_root("Outer", &usmap, &wire);
        let names: Vec<_> = block.properties.iter().map(Property::name).collect();
        assert_eq!(names, ["A"]);
        let (property, error) = fault_of(block.stop);
        assert_eq!(property.as_deref(), Some("S"));
        assert!(
            matches!(
                error,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::UnversionedTypeNotSupported { type_byte: 6, .. },
                    ..
                }
            ),
            "{error:?}"
        );
        assert_eq!(end, 8);
    }

    /// A root with no schema keeps only a reference to its class name: the
    /// fault, which copies it, is built for a caller that asks for one.
    #[test]
    fn a_missing_class_schema_copies_no_name_until_asked() {
        let usmap = single_prop_usmap(MappedPropertyType::Int32);
        let class = Arc::from("Gone");
        let wire = 0x0300u16.to_le_bytes();
        let mut cur = Cursor::new(&wire[..]);
        let view = &mut UsmapView::new(&usmap);
        let block = read_unversioned_root(&mut cur, &class, view, &make_ctx(&[]), "t").unwrap();

        let Some(WalkStop::SchemaMissing { class_name }) = &block.stop else {
            panic!("the schema is not missing");
        };
        assert!(Arc::ptr_eq(class_name, &class));
        let error = block.into_complete("t").unwrap_err();
        assert!(
            matches!(
                &error,
                PaksmithError::AssetParse {
                    asset_path,
                    fault: AssetParseFault::UnversionedSchemaMissing { class_name },
                } if asset_path == "t" && class_name == "Gone"
            ),
            "{error:?}"
        );
    }

    /// `stop` is [`AssetParseFault::UnversionedSlotUnmapped`] at `slot` of
    /// `class`, with no property: no entry names the slot.
    fn assert_unmapped(stop: Option<WalkStop>, class: &str, slot: u32) {
        let (property, error) = fault_of(stop);
        assert!(
            matches!(
                &error,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::UnversionedSlotUnmapped { class_name, slot: at },
                    ..
                } if class_name == class && *at == slot
            ),
            "{error:?}"
        );
        assert!(property.is_none());
    }

    /// A slot with a value and no `.usmap` entry, a gap or past the last
    /// entry, stops the walk there: its width is unknown. CUE4Parse throws
    /// (`UObject.cs:382-385`).
    #[test]
    fn a_non_zero_unmapped_slot_stops() {
        use MappedPropertyType::Int32;
        let values = [1i32, 2, 3].map(i32::to_le_bytes).concat();
        let wire = [&0x0700u16.to_le_bytes()[..], &values].concat();
        let gap = usmap_of(&[("C", &[("A", 0, Int32), ("C", 2, Int32)])]);
        let past = usmap_of(&[("C", &[("A", 0, Int32)])]);
        for usmap in [gap, past] {
            let (block, end) = read_root("C", &usmap, &wire);
            let names: Vec<_> = block.properties.iter().map(Property::name).collect();
            assert_eq!((names, end), (vec!["A"], 6));
            assert_unmapped(block.stop, "C", 1);
        }
    }

    /// Entries sharing a slot, which only a malformed `.usmap` has, read
    /// one value: the first entry's, the child class's before an
    /// ancestor's.
    #[test]
    fn a_duplicate_index_reads_one_value() {
        use MappedPropertyType::Int32;
        let usmap = usmap_of(&[("C", &[("A", 0, Int32), ("Dup", 0, Int32), ("B", 1, Int32)])]);
        let wire = [
            &0x0500u16.to_le_bytes()[..],
            &[1i32, 2].map(i32::to_le_bytes).concat(),
        ]
        .concat();
        let (block, end) = read_root("C", &usmap, &wire);
        let read = named_values(&block.properties);
        assert_eq!(
            read,
            [("A", &PropertyValue::Int(1)), ("B", &PropertyValue::Int(2))]
        );
        assert!(block.stop.is_none());
        assert_eq!(end, 10);
    }

    /// `class`'s export root read from `wire` under a package budget of
    /// `limit` values.
    fn read_root_capped(class: &str, usmap: &Usmap, wire: &[u8], limit: usize) -> UnversionedBlock {
        let view = &mut UsmapView::with_value_limit(usmap, limit);
        read_unversioned_root(
            &mut Cursor::new(wire),
            &Arc::from(class),
            view,
            &make_ctx(&[]),
            "t",
        )
        .expect("read_unversioned_root")
    }

    /// Whether `error` is the value budget's fault for `limit`.
    fn is_budget_fault(error: &PaksmithError, limit: usize) -> bool {
        matches!(
            error,
            PaksmithError::AssetParse {
                fault: AssetParseFault::UnversionedValueBudgetExceeded { limit: l },
                ..
            } if *l == limit
        )
    }

    /// The names of `block`'s properties and the slot and fault its walk
    /// stopped at.
    fn budget_stop(block: UnversionedBlock) -> (Vec<String>, Option<Arc<str>>, PaksmithError) {
        let names = block
            .properties
            .iter()
            .map(|p| p.name().to_string())
            .collect();
        let (property, error) = fault_of(block.stop);
        (names, property, error)
    }

    #[test]
    fn the_value_budget_stops_the_walk_at_the_property_past_it() {
        use MappedPropertyType::Int32;
        let usmap = usmap_of(&[("C", &[("A", 0, Int32), ("B", 1, Int32), ("D", 2, Int32)])]);
        let wire = [
            &0x0700u16.to_le_bytes()[..],
            &[1i32, 2, 3].map(i32::to_le_bytes).concat(),
        ]
        .concat();
        let (names, property, error) = budget_stop(read_root_capped("C", &usmap, &wire, 2));
        assert_eq!(names, ["A", "B"]);
        assert_eq!(property.as_deref(), Some("D"));
        assert!(is_budget_fault(&error, 2), "{error:?}");
        assert!(read_root_capped("C", &usmap, &wire, 3).stop.is_none());
    }

    /// A nested struct's properties count against the budget, and the
    /// struct property itself counts before them.
    #[test]
    fn the_value_budget_counts_nested_struct_properties() {
        let usmap = nested_usmap(MappedPropertyType::Int32);
        let inner = [&0x0300u16.to_le_bytes()[..], &7i32.to_le_bytes()].concat();
        let wire = [
            &0x0700u16.to_le_bytes()[..],
            &5i32.to_le_bytes(),
            &inner,
            &9i32.to_le_bytes(),
        ]
        .concat();
        for (limit, read, stopped_at) in [(2, &["A"][..], "S"), (3, &["A", "S"][..], "B")] {
            let (names, property, error) =
                budget_stop(read_root_capped("Outer", &usmap, &wire, limit));
            assert_eq!(names, read, "limit {limit}");
            assert_eq!(property.as_deref(), Some(stopped_at), "limit {limit}");
            assert!(is_budget_fault(&error, limit), "limit {limit}: {error:?}");
        }
        assert!(read_root_capped("Outer", &usmap, &wire, 4).stop.is_none());
    }

    /// Collection elements count against the budget before they are
    /// read: an Array's elements, a Set's removed and kept elements, and
    /// a Map's removed keys and its entries' keys and values.
    #[test]
    fn the_value_budget_counts_collection_elements() {
        let int = || Arc::new(MappedPropertyType::Int32);
        let cases = [
            (
                MappedPropertyType::Array { inner: int() },
                [&count(2)[..], &1i32.to_le_bytes(), &2i32.to_le_bytes()].concat(),
                3,
            ),
            (
                MappedPropertyType::Set { inner: int() },
                [
                    &count(1)[..],
                    &1i32.to_le_bytes(),
                    &count(1),
                    &2i32.to_le_bytes(),
                ]
                .concat(),
                3,
            ),
            (
                MappedPropertyType::Map {
                    key: int(),
                    value: int(),
                },
                [
                    &count(1)[..],
                    &1i32.to_le_bytes(),
                    &count(3),
                    &[2i32, 3, 4, 5, 6, 7].map(i32::to_le_bytes).concat(),
                ]
                .concat(),
                8,
            ),
        ];
        for (prop_type, body, values) in cases {
            let label = format!("{prop_type:?}");
            assert_single_prop_budget(&label, &single_prop_usmap(prop_type), &body, values, 4);
        }
    }

    /// Checks that class `C`'s one property `P`, read from `body`,
    /// decodes `values` values: one fewer stops the walk at `P` with the
    /// budget's fault, as does a budget of 1 over the first `counted`
    /// bytes of `body`, which end with the first count it charges.
    fn assert_single_prop_budget(
        label: &str,
        usmap: &Usmap,
        body: &[u8],
        values: usize,
        counted: usize,
    ) {
        let wire = [&0x0300u16.to_le_bytes()[..], body].concat();
        let (names, property, error) = budget_stop(read_root_capped("C", usmap, &wire, values - 1));
        assert!(names.is_empty(), "{label}: {names:?}");
        assert_eq!(property.as_deref(), Some("P"), "{label}");
        assert!(is_budget_fault(&error, values - 1), "{label}: {error:?}");
        // The count is charged before anything behind it is read.
        let (_, _, error) = budget_stop(read_root_capped("C", usmap, &wire[..2 + counted], 1));
        assert!(is_budget_fault(&error, 1), "{label}: {error:?}");
        assert!(
            read_root_capped("C", usmap, &wire, values).stop.is_none(),
            "{label}"
        );
    }

    /// A text's format arguments count against the budget before they
    /// are read, a nested text's included, as a pattern or an argument.
    #[test]
    fn the_value_budget_counts_text_format_arguments() {
        let none_text = [&0u32.to_le_bytes()[..], &[0xff], &0u32.to_le_bytes()].concat();
        let int_arg = [&[0u8][..], &5i64.to_le_bytes()].concat();
        let ordered = |pattern: &[u8], args: &[&[u8]]| {
            [
                &0u32.to_le_bytes()[..],
                &[2],
                pattern,
                &count(i32::try_from(args.len()).unwrap()),
                &args.concat(),
            ]
            .concat()
        };
        let through_count = ordered(&none_text, &[]).len();
        let text_arg = [&[4u8][..], &ordered(&none_text, &[&int_arg])].concat();
        let named_text = [
            &0u32.to_le_bytes()[..],
            &[1],
            &none_text,
            &count(1),
            &count(2),
            b"a\0",
            &int_arg,
        ]
        .concat();
        let nested_pattern = ordered(&ordered(&none_text, &[&int_arg]), &[]);
        let usmap = single_prop_usmap(MappedPropertyType::Text);
        for (label, body, values, counted) in [
            (
                "ordered",
                ordered(&none_text, &[&int_arg, &text_arg]),
                4,
                through_count,
            ),
            ("named", named_text, 2, through_count),
            ("pattern", nested_pattern, 2, 4 + 1 + through_count),
        ] {
            assert_single_prop_budget(label, &usmap, &body, values, counted);
        }
    }

    /// The budget spans a package's exports: a view's later export roots
    /// draw on what the earlier ones left.
    #[test]
    fn the_value_budget_spans_a_package_s_exports() {
        let usmap = single_prop_usmap(MappedPropertyType::Int32);
        let wire = [&0x0300u16.to_le_bytes()[..], &42i32.to_le_bytes()].concat();
        let view = &mut UsmapView::with_value_limit(&usmap, 1);
        let mut read = || {
            read_unversioned_root(
                &mut Cursor::new(&wire[..]),
                &Arc::from("C"),
                view,
                &make_ctx(&[]),
                "t",
            )
            .expect("read_unversioned_root")
        };
        assert!(read().stop.is_none());
        let (names, property, error) = budget_stop(read());
        assert!(names.is_empty(), "{names:?}");
        assert_eq!(property.as_deref(), Some("P"));
        assert!(is_budget_fault(&error, 1), "{error:?}");
    }

    /// A charge past the budget spends what is left, so a later export
    /// whose values would fit in that remainder stops all the same.
    #[test]
    fn a_failed_charge_spends_the_budget() {
        use MappedPropertyType::{Array, Int32};
        let array = Array {
            inner: Arc::new(Int32),
        };
        let usmap = usmap_of(&[("Arr", &[("P", 0, array)]), ("Int", &[("P", 0, Int32)])]);
        let array_wire = [
            &0x0300u16.to_le_bytes()[..],
            &count(3),
            &[1i32, 2, 3].map(i32::to_le_bytes).concat(),
        ]
        .concat();
        let int_wire = [&0x0300u16.to_le_bytes()[..], &42i32.to_le_bytes()].concat();
        let view = &mut UsmapView::with_value_limit(&usmap, 3);
        let mut read = |class: &str, wire: &[u8]| {
            let block = read_unversioned_root(
                &mut Cursor::new(wire),
                &Arc::from(class),
                view,
                &make_ctx(&[]),
                "t",
            )
            .expect("read_unversioned_root");
            budget_stop(block)
        };
        // The array's one property and three elements need four.
        let (_, _, error) = read("Arr", &array_wire);
        assert!(is_budget_fault(&error, 3), "{error:?}");
        let (names, property, error) = read("Int", &int_wire);
        assert!(names.is_empty(), "{names:?}");
        assert_eq!(property.as_deref(), Some("P"));
        assert!(is_budget_fault(&error, 3), "{error:?}");
    }

    /// A mark is the values left; rewinding to it undoes later charges,
    /// a refused one's latch included.
    #[test]
    fn a_view_rewinds_its_values_to_a_mark() {
        let usmap = usmap_of(&[]);
        let mut view = UsmapView::with_value_limit(&usmap, 5);
        assert_eq!(view.values_mark(), 5);
        view.charge_values(2, "t").unwrap();
        let mark = view.values_mark();
        assert_eq!(mark, 3);
        let error = view.charge_values(4, "t").unwrap_err();
        assert!(is_budget_fault(&error, 5), "{error:?}");
        assert!(view.budget_spent());
        assert_eq!(view.rewind_values(mark), 0);
        assert_eq!(view.values_mark(), 3);
        view.charge_values(3, "t").unwrap();
        assert!(view.budget_spent());
    }

    /// Retaining keeps the costlier of a re-read's charge and an
    /// attempt's, whichever that is.
    #[test]
    fn a_view_retains_the_costlier_values_charge() {
        let usmap = usmap_of(&[]);
        let mut view = UsmapView::with_value_limit(&usmap, 5);
        view.charge_values(3, "t").unwrap();
        view.retain_values(4);
        assert_eq!(view.values_mark(), 2);
        view.retain_values(1);
        assert_eq!(view.values_mark(), 1);
    }

    #[test]
    fn a_view_allows_two_to_the_24_values() {
        assert_eq!(MAX_UNVERSIONED_VALUES_PER_PACKAGE, 1 << 24);
        #[cfg(feature = "__test_utils")]
        assert_eq!(
            max_unversioned_values_per_package(),
            MAX_UNVERSIONED_VALUES_PER_PACKAGE
        );
        let usmap = usmap_of(&[]);
        let view = UsmapView::new(&usmap);
        assert_eq!(view.value_limit, MAX_UNVERSIONED_VALUES_PER_PACKAGE);
        assert_eq!(view.values_left, MAX_UNVERSIONED_VALUES_PER_PACKAGE);
    }

    /// Each of `properties`' names with its value.
    fn named_values(properties: &[Property]) -> Vec<(&str, &PropertyValue)> {
        properties.iter().map(|p| (p.name(), &p.value)).collect()
    }

    /// A header of one fragment holding `n` zero-masked slots from slot 0,
    /// with every mask bit set.
    fn all_zero_header(n: u16) -> Vec<u8> {
        assert!(n <= 0x7f, "one fragment holds at most 127 values");
        let packed = IS_LAST_MASK | HAS_ZEROS_MASK | (n << VALUE_NUM_SHIFT);
        let bits = usize::from(n);
        let mask_len = match bits {
            0..=8 => 1,
            9..=16 => 2,
            _ => bits.div_ceil(32) * 4,
        };
        let mut mask = vec![0u8; mask_len];
        for bit in 0..bits {
            mask[bit / 8] |= 1 << (bit % 8);
        }
        [&packed.to_le_bytes()[..], &mask].concat()
    }

    /// A zero-masked slot decodes to its type's default without reading a
    /// value, as CUE4Parse's `ReadType.ZERO` tags do (`UObject.cs:390-392`).
    #[test]
    fn a_zero_masked_slot_decodes_to_its_type_s_default() {
        use MappedPropertyType as MT;
        use PropertyValue as PV;
        let int = || Arc::new(MT::Int32);
        let name = |n: &str| Arc::<str>::from(n);
        let cases = [
            (MT::Bool, PV::Bool(false)),
            (MT::Int8, PV::Int8(0)),
            (MT::Int16, PV::Int16(0)),
            (MT::Int32, PV::Int(0)),
            (MT::Int64, PV::Int64(0)),
            (MT::UInt8, PV::Byte(0)),
            (MT::UInt16, PV::UInt16(0)),
            (MT::UInt32, PV::UInt32(0)),
            (MT::UInt64, PV::UInt64(0)),
            (MT::Float, PV::Float(0.0)),
            (MT::Double, PV::Double(0.0)),
            (MT::Str, PV::Str(String::new())),
            (MT::Name, PV::Name(name("None"))),
            (
                MT::Text,
                PV::Text(FText {
                    flags: 0,
                    history: FTextHistory::None {
                        culture_invariant: None,
                    },
                }),
            ),
            (
                difficulty_as(EnumStorage::UInt8),
                PV::Enum {
                    type_name: name("Difficulty"),
                    value: EnumValue::from("Easy"),
                },
            ),
            (
                MT::Object,
                PV::Object {
                    kind: PackageIndex::Null,
                    name: name(""),
                },
            ),
            (
                MT::SoftObject,
                PV::SoftObjectPath {
                    asset_path: String::new(),
                    sub_path: String::new(),
                },
            ),
            (
                MT::Array { inner: int() },
                PV::Array {
                    inner_type: name("IntProperty"),
                    elements: Vec::new(),
                },
            ),
            (
                MT::Set { inner: int() },
                PV::Set {
                    inner_type: name("IntProperty"),
                    elements: Vec::new(),
                },
            ),
            (
                MT::Map {
                    key: int(),
                    value: Arc::new(MT::Str),
                },
                PV::Map {
                    key_type: name("IntProperty"),
                    value_type: name("StrProperty"),
                    entries: Vec::new(),
                },
            ),
        ];
        let names: Vec<String> = (0..cases.len()).map(|i| format!("P{i}")).collect();
        let slots: Vec<SlotOf<'_>> = cases
            .iter()
            .zip(&names)
            .zip(0u16..)
            .map(|(((prop_type, _), name), slot)| (name.as_str(), slot, prop_type.clone()))
            .collect();
        let mut usmap = usmap_of(&[("C", &slots)]);
        usmap.enums.extend(difficulty_usmap().enums);
        let n = u16::try_from(cases.len()).unwrap();
        let wire = all_zero_header(n);
        let (block, end) = read_root("C", &usmap, &wire);
        assert!(block.stop.is_none());
        assert_eq!(end, wire.len() as u64);
        let read = named_values(&block.properties);
        let expected: Vec<_> = names
            .iter()
            .map(String::as_str)
            .zip(cases.iter().map(|(_, value)| value))
            .collect();
        assert_eq!(read, expected);
    }

    /// A zero-masked enum slot whose `.usmap` names no ordinal 0, or lacks
    /// the enum, keeps ordinal 0, as CUE4Parse's `IndexToEnum` does
    /// (`EnumProperty.cs:47-70`).
    #[test]
    fn a_zero_masked_enum_without_an_ordinal_0_name_keeps_the_ordinal() {
        let usmap_with = |values: Option<HashMap<u64, Arc<str>>>| {
            let mut usmap = single_prop_usmap(difficulty_as(EnumStorage::UInt8));
            if let Some(values) = values {
                let _ = usmap.enums.insert(Arc::from("Difficulty"), values);
            }
            usmap
        };
        let ordinal_0 = PropertyValue::Enum {
            type_name: Arc::from("Difficulty"),
            value: EnumValue::Ordinal {
                enum_name: Arc::from("Difficulty"),
                ordinal: 0,
            },
        };
        for usmap in [
            usmap_with(Some(HashMap::from([(1, Arc::from("Hard"))]))),
            usmap_with(None),
        ] {
            let (block, _) = read_root("C", &usmap, &all_zero_header(1));
            assert_eq!(block.properties.len(), 1);
            assert_eq!(block.properties[0].value, ordinal_0);
        }
    }

    /// A zero-masked slot of a type paksmith has no default for, here an
    /// undecodable type and an engine struct with no decoder, is left out
    /// at no cost to the value budget, and the slot behind it decodes.
    #[test]
    fn a_zero_masked_slot_without_a_default_is_left_out() {
        use MappedPropertyType::{Int32, Unknown};
        // One fragment, has_zeros, last, two values; mask bit 0 (U) set.
        let wire = [&[0x80, 0x05, 0x01][..], &42i32.to_le_bytes()].concat();
        let guid = MappedPropertyType::Struct {
            struct_name: Arc::from("Guid"),
        };
        for left_out in [Unknown(6), Unknown(0x30), guid] {
            let label = format!("{left_out:?}");
            let usmap = usmap_of(&[("C", &[("U", 0, left_out), ("N", 1, Int32)])]);
            // N's value is the only one the budget has room for.
            let block = read_root_capped("C", &usmap, &wire, 1);
            let read = named_values(&block.properties);
            assert_eq!(read, [("N", &PropertyValue::Int(42))], "{label}");
            assert!(block.stop.is_none(), "{label}");
        }
    }

    /// Each registered typed struct's name with its all-zero value.
    fn zero_typed_structs() -> [(&'static str, crate::asset::structs::TypedStructValue); 9] {
        use crate::asset::structs::TypedStructValue as T;
        use crate::asset::structs::box_::{FBox, FBox2D};
        use crate::asset::structs::color::{FColor, FLinearColor};
        use crate::asset::structs::quat::FQuat;
        use crate::asset::structs::rotator::FRotator;
        use crate::asset::structs::vector::{FVector, FVector2D, FVector4};
        let v3 = FVector {
            x: 0.0,
            y: 0.0,
            z: 0.0,
        };
        let v2 = FVector2D { x: 0.0, y: 0.0 };
        [
            ("Vector", T::Vector(v3)),
            ("Vector2D", T::Vector2D(v2)),
            (
                "Vector4",
                T::Vector4(FVector4 {
                    x: 0.0,
                    y: 0.0,
                    z: 0.0,
                    w: 0.0,
                }),
            ),
            (
                "Rotator",
                T::Rotator(FRotator {
                    pitch: 0.0,
                    yaw: 0.0,
                    roll: 0.0,
                }),
            ),
            (
                "Quat",
                T::Quat(FQuat {
                    x: 0.0,
                    y: 0.0,
                    z: 0.0,
                    w: 0.0,
                }),
            ),
            (
                "Color",
                T::Color(FColor {
                    r: 0,
                    g: 0,
                    b: 0,
                    a: 0,
                }),
            ),
            (
                "LinearColor",
                T::LinearColor(FLinearColor {
                    r: 0.0,
                    g: 0.0,
                    b: 0.0,
                    a: 0.0,
                }),
            ),
            (
                "Box",
                T::Box(FBox {
                    min: v3,
                    max: v3,
                    is_valid: false,
                }),
            ),
            (
                "Box2D",
                T::Box2D(FBox2D {
                    min: v2,
                    max: v2,
                    is_valid: false,
                }),
            ),
        ]
    }

    /// A zero-masked struct with a decoder decodes to its all-zero value,
    /// as CUE4Parse's `new X()` does: a Quat of all zeros rather than the
    /// identity, and a Box that is not valid. Every registered struct takes
    /// zero bytes, at UE4 widths and UE5's large-world ones.
    #[test]
    fn a_zero_masked_typed_struct_decodes_to_its_zero_value() {
        use crate::asset::property::test_utils::make_ctx_with_version;
        use crate::asset::structs::registered_structs;
        let expected = zero_typed_structs();
        assert_eq!(registered_structs().count(), expected.len());
        let lwc = make_ctx_with_version(
            522,
            Some(crate::asset::version::VER_UE5_LARGE_WORLD_COORDINATES),
        );
        for ctx in [make_ctx(&[]), lwc] {
            for entry in registered_structs() {
                assert!((entry.wire_size)(&ctx) <= ZERO_STRUCT_BYTES.len() as u64);
            }
            for (name, value) in &expected {
                let usmap = single_prop_usmap(MappedPropertyType::Struct {
                    struct_name: Arc::from(*name),
                });
                let wire = all_zero_header(1);
                let mut cur = Cursor::new(&wire[..]);
                let view = &mut UsmapView::new(&usmap);
                let block = read_unversioned_root(&mut cur, &Arc::from("C"), view, &ctx, "t")
                    .expect("read_unversioned_root");
                assert!(block.stop.is_none(), "{name}");
                assert_eq!(cur.position(), wire.len() as u64, "{name}");
                let read = named_values(&block.properties);
                let typed = PropertyValue::TypedStruct(Box::new(value.clone()));
                assert_eq!(read, [("P", &typed)], "{name}");
            }
        }
    }

    /// A zero-masked struct without a decoder decodes to an empty struct,
    /// whether or not the `.usmap` describes it, as CUE4Parse's empty
    /// `FStructFallback` does (`FScriptStruct.cs` L469).
    #[test]
    fn a_zero_masked_schema_struct_decodes_to_an_empty_struct() {
        use MappedPropertyType::Int32;
        let s = MappedPropertyType::Struct {
            struct_name: Arc::from("Inner"),
        };
        let outer: &[SlotOf<'_>] = &[("A", 0, Int32), ("S", 1, s), ("B", 2, Int32)];
        // One fragment, has_zeros, last, three values; mask bit 1 (S) set.
        let wire = [
            &[0x80, 0x07, 0x02][..],
            &5i32.to_le_bytes(),
            &9i32.to_le_bytes(),
        ]
        .concat();
        let empty = PropertyValue::Struct {
            struct_name: Arc::from("Inner"),
            properties: Vec::new(),
        };
        let described = nested_usmap(Int32);
        let undescribed = usmap_of(&[("Outer", outer)]);
        for usmap in [described, undescribed] {
            let (block, end) = read_root("Outer", &usmap, &wire);
            let read = named_values(&block.properties);
            assert_eq!(
                read,
                [
                    ("A", &PropertyValue::Int(5)),
                    ("S", &empty),
                    ("B", &PropertyValue::Int(9)),
                ]
            );
            assert!(block.stop.is_none());
            assert_eq!(end, wire.len() as u64);
        }
    }

    /// A zero-masked default counts against the value budget like a read
    /// value.
    #[test]
    fn the_value_budget_counts_zero_masked_defaults() {
        use MappedPropertyType::Int32;
        let usmap = usmap_of(&[("C", &[("A", 0, Int32), ("B", 1, Int32)])]);
        let wire = all_zero_header(2);
        let (names, property, error) = budget_stop(read_root_capped("C", &usmap, &wire, 1));
        assert_eq!(names, ["A"]);
        assert_eq!(property.as_deref(), Some("B"));
        assert!(is_budget_fault(&error, 1), "{error:?}");
        assert!(read_root_capped("C", &usmap, &wire, 2).stop.is_none());
    }

    /// A zero-masked default is charged before it is built, so a spent
    /// budget stops the walk before the default's enum is looked up.
    #[test]
    fn a_spent_budget_stops_a_zero_masked_slot_before_its_default_is_built() {
        let usmap = single_prop_usmap(difficulty_as(EnumStorage::UInt8));
        let view = &mut UsmapView::with_value_limit(&usmap, 0);
        let (_, property, error) = budget_stop(read_zero_slot(view));
        assert_eq!(property.as_deref(), Some("P"));
        assert!(is_budget_fault(&error, 0), "{error:?}");
        assert!(view.enum_tables.is_empty());
    }

    /// With the budget spent, a zero-masked struct slot's layout is found
    /// without memoizing it: a typed or schema struct stops the walk, and
    /// an engine struct paksmith has no decoder for is left out at no
    /// cost. With budget left, the layout is memoized.
    #[test]
    fn a_spent_budget_finds_a_zero_masked_struct_layout_without_memoizing_it() {
        for (name, stops) in [("Vector", true), ("Inner", true), ("Guid", false)] {
            let usmap = single_prop_usmap(MappedPropertyType::Struct {
                struct_name: Arc::from(name),
            });
            let view = &mut UsmapView::with_value_limit(&usmap, 0);
            let block = read_zero_slot(view);
            assert_eq!(block.stop.is_some(), stops, "{name}");
            if stops {
                let (_, property, error) = budget_stop(block);
                assert_eq!(property.as_deref(), Some("P"), "{name}");
                assert!(is_budget_fault(&error, 0), "{name}: {error:?}");
            }
            assert!(view.struct_layouts.is_empty(), "{name}");
            let view = &mut UsmapView::with_value_limit(&usmap, 1);
            assert!(read_zero_slot(view).stop.is_none(), "{name}");
            assert_eq!(view.struct_layouts.len(), 1, "{name}");
        }
    }

    /// Class `C`'s export root with its one slot zero-masked, read
    /// through `view`.
    fn read_zero_slot(view: &mut UsmapView<'_>) -> UnversionedBlock {
        read_unversioned_root(
            &mut Cursor::new(&all_zero_header(1)[..]),
            &Arc::from("C"),
            view,
            &make_ctx(&[]),
            "t",
        )
        .expect("read_unversioned_root")
    }

    /// Entries sharing a zero-masked slot give one default: the first
    /// entry's.
    #[test]
    fn a_duplicate_index_at_a_zero_masked_slot_gives_one_default() {
        use MappedPropertyType::Int32;
        let usmap = usmap_of(&[("C", &[("A", 0, Int32), ("Dup", 0, Int32), ("B", 1, Int32)])]);
        let wire = [&[0x80, 0x05, 0x01][..], &2i32.to_le_bytes()].concat();
        let (block, _) = read_root("C", &usmap, &wire);
        let read = named_values(&block.properties);
        assert_eq!(
            read,
            [("A", &PropertyValue::Int(0)), ("B", &PropertyValue::Int(2))]
        );
    }

    /// An unmapped slot inside a nested struct stops the export's walk at
    /// the struct's slot, as any nested stop does.
    #[test]
    fn a_nested_unmapped_slot_stops_the_outer_walk() {
        let usmap = nested_usmap(MappedPropertyType::Int32);
        let inner = [&0x0500u16.to_le_bytes()[..], &[0u8; 8]].concat();
        let wire = [&0x0700u16.to_le_bytes()[..], &5i32.to_le_bytes(), &inner].concat();
        let (block, _) = read_root("Outer", &usmap, &wire);
        let names: Vec<_> = block.properties.iter().map(Property::name).collect();
        assert_eq!(names, ["A"]);
        let (property, error) = fault_of(block.stop);
        assert_eq!(property.as_deref(), Some("S"));
        assert!(matches!(
            error,
            PaksmithError::AssetParse {
                fault: AssetParseFault::UnversionedSlotUnmapped { slot: 1, .. },
                ..
            }
        ));
    }

    /// An export-level unmapped stop logs the stopping-read warning, not the
    /// missing-schema one, though it names no property.
    #[tracing_test::traced_test]
    #[test]
    fn an_unmapped_slot_logs_a_stopping_read() {
        use crate::untrusted::test_support::lines_counted;

        let usmap = named_single_prop_usmap("C", "P", MappedPropertyType::Int32);
        let wire = [&0x0500u16.to_le_bytes()[..], &[0u8; 8]].concat();
        let ctx = make_ctx(&["None"]);
        let props =
            read_unversioned_properties(&mut Cursor::new(&wire[..]), "C", &usmap, &ctx, "t");
        assert_eq!(props.map(|p| p.len()).ok(), Some(1));
        logs_assert(lines_counted("stopping read", 1));
        logs_assert(lines_counted("no schema found", 0));
    }

    /// `class C { G: struct_name, N: Int32 }`, with a four-`Int32` schema
    /// for the struct.
    fn struct_usmap(struct_name: &str) -> Usmap {
        holder_usmap(struct_name, true)
    }

    /// Class `C` holding `struct_name` at slot 0 and an `Int32` at slot 1,
    /// plus, when `with_schema`, a four-`Int32` schema for the struct.
    fn holder_usmap(struct_name: &str, with_schema: bool) -> Usmap {
        use MappedPropertyType::Int32;
        let value = MappedPropertyType::Struct {
            struct_name: Arc::from(struct_name),
        };
        let fields = [
            ("X", 0, Int32),
            ("Y", 1, Int32),
            ("Z", 2, Int32),
            ("W", 3, Int32),
        ];
        let holder = [("G", 0, value), ("N", 1, Int32)];
        if with_schema {
            usmap_of(&[(struct_name, &fields), ("C", &holder)])
        } else {
            usmap_of(&[("C", &holder)])
        }
    }

    /// An engine struct with its own binary layout stops the walk at its
    /// slot even when the `.usmap` describes it: its bytes are not a
    /// property list. `Uint64Vector2` is how real `.usmap` files spell it.
    #[test]
    fn a_native_struct_with_a_schema_stops() {
        let wire = [&0x0500u16.to_le_bytes()[..], &[0x07; 16], &[0; 4]].concat();
        for native in ["Guid", "Uint64Vector2"] {
            let (block, end) = read_root("C", &struct_usmap(native), &wire);
            assert_eq!((block.properties, end), (vec![], 2), "{native}");
            let (property, error) = fault_of(block.stop);
            assert_eq!(property.as_deref(), Some("G"));
            assert!(
                matches!(
                    &error,
                    PaksmithError::AssetParse {
                        fault: AssetParseFault::UnversionedNativeStructUnsupported { struct_name },
                        ..
                    } if struct_name == native
                ),
                "{error:?}"
            );
        }
    }

    /// A struct the typed registry decodes is decoded under any spelling,
    /// with a `.usmap` schema for it or not: its bytes are the same.
    #[test]
    fn a_registered_struct_decodes_in_any_case() {
        let body = [
            0x00, 0x03, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0,
        ];
        let wire = [&0x0500u16.to_le_bytes()[..], &body].concat();
        let read = |usmap| {
            let (block, end) = read_root("C", &usmap, &wire);
            assert!(block.stop.is_none());
            (block.properties, end)
        };
        let (props, end) = read(struct_usmap("Vector"));
        assert!(matches!(props[0].value, PropertyValue::TypedStruct(_)));
        assert_eq!((&props[1].value, end), (&PropertyValue::Int(7), 18));
        for usmap in [
            struct_usmap("vector"),
            holder_usmap("Vector", false),
            holder_usmap("vector", false),
        ] {
            assert_eq!(read(usmap), (props.clone(), end));
        }
    }

    /// The layout CUE4Parse picks on each side of every version gate: the
    /// recorded custom version decides when the package has one, whatever
    /// its file version, and the file version does otherwise, or when the
    /// recorded one is negative.
    #[test]
    fn gated_structs_pick_their_layout_by_version() {
        type FileVersion = (i32, Option<i32>);
        const NIAGARA: (&str, FileVersion, FileVersion) = (
            "NiagaraVariable NiagaraVariableBase NiagaraDataChannelVariable \
             NiagaraVariableWithOffset",
            (518, None),
            (522, None),
        );
        let native = |name: &str, (ue4, ue5): FileVersion, recorded: Option<(FGuid, i32)>| {
            let mut ctx = make_ctx_with_version_and_names(ue4, ue5, &["None"]);
            let versions = recorded.map(|(guid, version)| CustomVersion { guid, version });
            ctx.custom_versions = Arc::new(CustomVersionContainer {
                versions: versions.into_iter().collect(),
            });
            let usmap = struct_usmap(name);
            let mut view = UsmapView::new(&usmap);
            match view.struct_layout(&Arc::from(name), &ctx, "t").unwrap() {
                StructLayout::Native => true,
                StructLayout::Schema(schema) => {
                    assert_eq!(schema.len(), 4);
                    false
                }
                StructLayout::Typed(_) => panic!("{name} is typed"),
            }
        };

        for name in ["", "10", "100", "Normal"].map(|suffix| format!("Vector_NetQuantize{suffix}"))
        {
            assert!(native(&name, (522, None), None), "{name}");
            assert!(!native(&name, (522, Some(1000)), None), "{name}");
        }
        let ue5 = |names, before, from| (names, (522, Some(before)), (522, Some(from)));
        let gates = [
            (NIAGARA, NIAGARA_CUSTOM_VERSION_GUID, 64),
            (
                ue5("PCGPoint", 1009, 1012),
                FORTNITE_RELEASE_BRANCH_CUSTOM_OBJECT_VERSION_GUID,
                13,
            ),
            (
                ue5("StateTreeInstanceData", 1009, 1012),
                STATE_TREE_INSTANCE_STORAGE_CUSTOM_VERSION_GUID,
                1,
            ),
            (
                ue5("WorldConditionQueryDefinition", 1004, 1008),
                WORLD_CONDITION_CUSTOM_VERSION_GUID,
                1,
            ),
            (
                ue5("ManagedArrayCollection", 1013, 1017),
                FORTNITE_MAIN_BRANCH_OBJECT_VERSION_GUID,
                175,
            ),
        ];
        for ((names, before, from), guid, threshold) in gates {
            for name in names.split(' ') {
                assert!(!native(name, before, None), "{name} {before:?}");
                assert!(native(name, from, None), "{name} {from:?}");
                assert!(!native(name, from, Some((guid, threshold - 1))), "{name}");
                assert!(native(name, before, Some((guid, threshold))), "{name}");
                assert!(native(name, from, Some((guid, -1))), "{name}");
                assert!(!native(name, before, Some((guid, -1))), "{name}");
                let lower = name.to_ascii_lowercase();
                assert!(native(&lower, from, None), "{lower}");
            }
        }
    }

    /// Either side of a gate on one export: the schema side decodes the
    /// struct and what follows it, the native side stops before both.
    #[test]
    fn a_gated_struct_reads_by_schema_before_its_gate() {
        let usmap = struct_usmap("NiagaraVariable");
        // The export's header, the struct's (one value, X), X, then N.
        let wire = [
            &0x0500u16.to_le_bytes()[..],
            &0x0300u16.to_le_bytes(),
            &7i32.to_le_bytes(),
            &42i32.to_le_bytes(),
        ]
        .concat();
        let read = |ue4| {
            let ctx = make_ctx_with_version_and_names(ue4, None, &["None"]);
            let mut cur = Cursor::new(&wire[..]);
            let props = read_unversioned_properties(&mut cur, "C", &usmap, &ctx, "t").unwrap();
            (props, cur.position())
        };
        let (props, end) = read(518);
        assert_eq!((props.len(), end), (2, 12));
        assert_eq!(props[1].value, PropertyValue::Int(42));
        assert_eq!(read(522), (vec![], 2));
    }

    /// The native list is sorted ignoring case, without blanks or
    /// duplicates, and names no struct the typed registry decodes.
    #[test]
    fn native_structs_are_sorted_and_disjoint_from_the_registry() {
        let names: Vec<_> = NATIVE_STRUCTS.split(' ').collect();
        assert_eq!(names.len(), 129);
        let folded: Vec<_> = names.iter().map(|name| name.to_ascii_lowercase()).collect();
        assert!(folded.windows(2).all(|w| w[0] < w[1]), "{names:?}");
        assert!(
            names
                .iter()
                .all(|name| !name.is_empty() && name.trim() == *name)
        );
        let typed: Vec<_> = names
            .iter()
            .filter(|name| crate::asset::structs::lookup_ignoring_case(name).is_some())
            .collect();
        assert_eq!(typed, [] as [&&str; 0]);
    }

    /// The missing-schema warning names the class; a long name reaches
    /// it clamped and escaped.
    #[tracing_test::traced_test]
    #[test]
    fn missing_schema_warning_bounds_a_long_class_name() {
        use crate::untrusted::test_support::{hostile_name, lines_clamped, lines_escaped};

        let props = read_without_schema(&hostile_name("CLS"), &make_ctx(&["None"]));

        assert!(matches!(props.as_deref(), Ok([])), "{props:?}");
        logs_assert(lines_clamped("no schema found for class", "CLS"));
        logs_assert(lines_escaped("no schema found for class", "CLS"));
    }

    /// The partial-tree-stop warning names the class and the property;
    /// long names reach every field of it clamped and escaped.
    #[tracing_test::traced_test]
    #[test]
    fn partial_tree_stop_warning_bounds_long_class_and_property_names() {
        use crate::untrusted::test_support::{
            hostile_name, lines_clamped, lines_escaped, lines_free_of_raw_controls,
        };

        let props = read_unknown_type(
            &hostile_name("CLS"),
            &hostile_name("PROP"),
            &make_ctx(&["None"]),
        );

        assert!(matches!(props.as_deref(), Ok([])), "{props:?}");
        for tag in ["CLS", "PROP"] {
            logs_assert(lines_clamped("stopping read", tag));
            logs_assert(lines_escaped("stopping read", tag));
        }
        logs_assert(lines_free_of_raw_controls("stopping read"));
    }

    /// Both warnings draw on the package's decode-time warning budget:
    /// with it spent, the reads still skip or stop but log nothing.
    #[tracing_test::traced_test]
    #[test]
    fn missing_schema_and_partial_tree_warnings_respect_a_spent_budget() {
        use crate::asset::property::test_utils::with_decode_warnings_spent;
        use crate::untrusted::test_support::lines_counted;

        let fresh = make_ctx(&["None"]);
        let spent = with_decode_warnings_spent(make_ctx(&["None"]));
        for ctx in [&fresh, &spent] {
            let skipped = read_without_schema("Cls", ctx);
            let stopped = read_unknown_type("Cls", "Prop", ctx);
            assert!(matches!(skipped.as_deref(), Ok([])), "{skipped:?}");
            assert!(matches!(stopped.as_deref(), Ok([])), "{stopped:?}");
            // The fresh pass logs one of each; the spent pass adds none.
            logs_assert(lines_counted("no schema found for class", 1));
            logs_assert(lines_counted("stopping read", 1));
        }
        assert!(logs_contain(r#"class_name="Cls" property="Prop""#));
    }

    #[test]
    fn unversioned_unresolvable_object_ref_decodes_with_an_empty_name() {
        let usmap = single_prop_usmap(MappedPropertyType::Object);
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes()); // 1 serialized property
        bytes.extend_from_slice(&(-6i32).to_le_bytes()); // Import(5), past the table
        let ctx = make_ctx(&["None"]);
        let props =
            read_unversioned_properties(&mut Cursor::new(bytes.as_slice()), "C", &usmap, &ctx, "t")
                .unwrap();
        assert!(matches!(
            &props[0].value,
            PropertyValue::Object { name, .. } if name.is_empty()
        ));
    }

    /// A copied object name that passes the budget fails the decode
    /// rather than falling back to the empty name an unresolvable
    /// reference gets.
    #[test]
    fn unversioned_object_name_budget_trip_propagates() {
        let usmap = single_prop_usmap(MappedPropertyType::Object);
        let mut ctx = make_ctx_with_import("Mesh");
        let mut imports = (*ctx.imports).clone();
        imports.imports[0].object_name_number = 1;
        ctx.imports = Arc::new(imports);
        let limit = "Mesh_0".len() as u64;
        let ctx = with_derived_budget(ctx, limit);
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes()); // 1 serialized property
        bytes.extend_from_slice(&(-1i32).to_le_bytes()); // Import(0)
        let read = || {
            read_unversioned_properties(&mut Cursor::new(bytes.as_slice()), "C", &usmap, &ctx, "t")
        };
        assert!(matches!(
            &read().unwrap()[0].value,
            PropertyValue::Object { name, .. } if name.as_ref() == "Mesh_0"
        ));
        assert_derived_budget_exceeded(read(), limit);
    }

    /// Unversioned `Set<Int32>` decode: `i32 num_to_remove` (0) + `i32
    /// count` (2) + 2 `i32` elements → `PropertyValue::Set`. #639.
    #[test]
    fn unversioned_set_of_int_decodes() {
        let usmap = single_prop_usmap(MappedPropertyType::Set {
            inner: Arc::new(MappedPropertyType::Int32),
        });
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes()); // 1 serialized property
        bytes.extend_from_slice(&0i32.to_le_bytes()); // num_to_remove = 0
        bytes.extend_from_slice(&2i32.to_le_bytes()); // count = 2
        bytes.extend_from_slice(&10i32.to_le_bytes());
        bytes.extend_from_slice(&20i32.to_le_bytes());
        let ctx = make_ctx(&["None"]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "C", &usmap, &ctx, "t").unwrap();
        assert_eq!(props.len(), 1);
        assert_eq!(
            props[0].value,
            PropertyValue::Set {
                inner_type: Arc::from("IntProperty"),
                elements: vec![PropertyValue::Int(10), PropertyValue::Int(20)],
            }
        );
    }

    /// Unversioned `Map<Int32,Int32>` decode: `i32 num_keys_to_remove`
    /// (0), then `i32 count` (1), then (key `i32`, value `i32`) →
    /// `PropertyValue::Map`. #639.
    #[test]
    fn unversioned_map_int_to_int_decodes() {
        let usmap = single_prop_usmap(MappedPropertyType::Map {
            key: Arc::new(MappedPropertyType::Int32),
            value: Arc::new(MappedPropertyType::Int32),
        });
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes());
        bytes.extend_from_slice(&0i32.to_le_bytes()); // num_keys_to_remove = 0
        bytes.extend_from_slice(&1i32.to_le_bytes()); // count = 1
        bytes.extend_from_slice(&5i32.to_le_bytes()); // key
        bytes.extend_from_slice(&50i32.to_le_bytes()); // value
        let ctx = make_ctx(&["None"]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "C", &usmap, &ctx, "t").unwrap();
        assert_eq!(props.len(), 1);
        assert_eq!(
            props[0].value,
            PropertyValue::Map {
                key_type: Arc::from("IntProperty"),
                value_type: Arc::from("IntProperty"),
                entries: vec![MapEntry {
                    key: PropertyValue::Int(5),
                    value: PropertyValue::Int(50),
                }],
            }
        );
    }

    /// A non-zero `num_keys_to_remove` reads & discards that many KEY
    /// bodies before the added entries — the removed key must NOT appear
    /// in the decoded entries. #639.
    #[test]
    fn unversioned_map_num_keys_to_remove_consumes_keys() {
        let usmap = single_prop_usmap(MappedPropertyType::Map {
            key: Arc::new(MappedPropertyType::Int32),
            value: Arc::new(MappedPropertyType::Int32),
        });
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes());
        bytes.extend_from_slice(&1i32.to_le_bytes()); // num_keys_to_remove = 1
        bytes.extend_from_slice(&99i32.to_le_bytes()); // removed key (discarded)
        bytes.extend_from_slice(&1i32.to_le_bytes()); // count = 1
        bytes.extend_from_slice(&5i32.to_le_bytes()); // key
        bytes.extend_from_slice(&50i32.to_le_bytes()); // value
        let ctx = make_ctx(&["None"]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "C", &usmap, &ctx, "t").unwrap();
        assert_eq!(
            props[0].value,
            PropertyValue::Map {
                key_type: Arc::from("IntProperty"),
                value_type: Arc::from("IntProperty"),
                entries: vec![MapEntry {
                    key: PropertyValue::Int(5),
                    value: PropertyValue::Int(50),
                }],
            }
        );
    }

    /// A negative/over-cap collection count fails closed with
    /// `CollectionElementCountExceeded`. Pins `read_collection_count`. #639.
    #[test]
    fn unversioned_set_negative_count_rejected() {
        let usmap = single_prop_usmap(MappedPropertyType::Set {
            inner: Arc::new(MappedPropertyType::Int32),
        });
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes());
        bytes.extend_from_slice(&0i32.to_le_bytes()); // num_to_remove = 0
        bytes.extend_from_slice(&(-1i32).to_le_bytes()); // count = -1
        let ctx = make_ctx(&["None"]);
        let mut cur = Cursor::new(bytes.as_slice());
        let err = read_unversioned_properties(&mut cur, "C", &usmap, &ctx, "t").unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::CollectionElementCountExceeded {
                        collection: CollectionKind::Set,
                        ..
                    },
                    ..
                }
            ),
            "expected CollectionElementCountExceeded(Set), got {err:?}"
        );
    }

    /// A registered engine struct ("Vector") in the unversioned path
    /// decodes as the custom-binary blob via the typed-struct registry —
    /// NOT as a usmap property-list recursion (which would fire
    /// `UnversionedSchemaMissing` and truncate the export). Pre-LWC:
    /// 3 × f32. #640.
    #[test]
    fn unversioned_typed_struct_vector_decodes() {
        let usmap = single_prop_usmap(MappedPropertyType::Struct {
            struct_name: Arc::from("Vector"),
        });
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes()); // 1 serialized property
        for c in [1.0f32, 2.0, 3.0] {
            bytes.extend_from_slice(&c.to_le_bytes());
        }
        let ctx = make_ctx(&["None"]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "C", &usmap, &ctx, "t").unwrap();
        assert_eq!(
            props.len(),
            1,
            "typed struct must decode, not partial-tree-stop"
        );
        match &props[0].value {
            PropertyValue::TypedStruct(inner) => match inner.as_ref() {
                crate::asset::structs::TypedStructValue::Vector(v) => {
                    assert_eq!((v.x, v.y, v.z), (1.0, 2.0, 3.0));
                }
                other => panic!("expected Vector, got {other:?}"),
            },
            other => panic!("expected TypedStruct, got {other:?}"),
        }
    }

    /// Same struct at UE5 LWC (>= 1004): 3 × f64 on the wire. Pins the
    /// width gate is ctx-driven. #640.
    #[test]
    fn unversioned_typed_struct_vector_lwc_decodes() {
        let usmap = single_prop_usmap(MappedPropertyType::Struct {
            struct_name: Arc::from("Vector"),
        });
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes());
        for c in [4.5f64, -1.25, 0.5] {
            bytes.extend_from_slice(&c.to_le_bytes());
        }
        let mut ctx = make_ctx(&["None"]);
        ctx.version.file_version_ue4 = 522;
        ctx.version.file_version_ue5 = Some(1004); // LARGE_WORLD_COORDINATES
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "C", &usmap, &ctx, "t").unwrap();
        assert_eq!(props.len(), 1);
        match &props[0].value {
            PropertyValue::TypedStruct(inner) => match inner.as_ref() {
                crate::asset::structs::TypedStructValue::Vector(v) => {
                    assert_eq!((v.x, v.y, v.z), (4.5, -1.25, 0.5));
                }
                other => panic!("expected Vector, got {other:?}"),
            },
            other => panic!("expected TypedStruct, got {other:?}"),
        }
    }

    /// Unversioned `Struct{"Color"}`: fixed 4-byte BGRA wire, swizzled
    /// to RGBA — same custom-binary decode as the tagged path. #640.
    #[test]
    fn unversioned_typed_struct_color_decodes() {
        let usmap = single_prop_usmap(MappedPropertyType::Struct {
            struct_name: Arc::from("Color"),
        });
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes());
        bytes.extend_from_slice(&[0x10, 0x20, 0x30, 0xFF]); // wire BGRA
        let ctx = make_ctx(&["None"]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "C", &usmap, &ctx, "t").unwrap();
        assert_eq!(props.len(), 1);
        match &props[0].value {
            PropertyValue::TypedStruct(inner) => match inner.as_ref() {
                crate::asset::structs::TypedStructValue::Color(c) => {
                    assert_eq!((c.r, c.g, c.b, c.a), (0x30, 0x20, 0x10, 0xFF));
                }
                other => panic!("expected Color, got {other:?}"),
            },
            other => panic!("expected TypedStruct, got {other:?}"),
        }
    }

    /// Unversioned `Struct{"Quat"}` (pre-LWC): 4 × f32, x/y/z/w wire
    /// order. #640.
    #[test]
    fn unversioned_typed_struct_quat_decodes() {
        let usmap = single_prop_usmap(MappedPropertyType::Struct {
            struct_name: Arc::from("Quat"),
        });
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes());
        for c in [0.0f32, 0.0, 0.0, 1.0] {
            bytes.extend_from_slice(&c.to_le_bytes());
        }
        let ctx = make_ctx(&["None"]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "C", &usmap, &ctx, "t").unwrap();
        assert_eq!(props.len(), 1);
        match &props[0].value {
            PropertyValue::TypedStruct(inner) => match inner.as_ref() {
                crate::asset::structs::TypedStructValue::Quat(q) => {
                    assert_eq!((q.x, q.y, q.z, q.w), (0.0, 0.0, 0.0, 1.0));
                }
                other => panic!("expected Quat, got {other:?}"),
            },
            other => panic!("expected TypedStruct, got {other:?}"),
        }
    }

    /// `Array<Struct{Vector}>`: elements route through the same
    /// `MT::Struct` choke point, so each element typed-decodes with a
    /// per-element boundary (no whole-array `expected_end` hazard). #640.
    #[test]
    fn unversioned_array_of_typed_struct_decodes() {
        let usmap = single_prop_usmap(MappedPropertyType::Array {
            inner: Arc::new(MappedPropertyType::Struct {
                struct_name: Arc::from("Vector"),
            }),
        });
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes());
        bytes.extend_from_slice(&2i32.to_le_bytes()); // count = 2
        for c in [1.0f32, 2.0, 3.0, 4.0, 5.0, 6.0] {
            bytes.extend_from_slice(&c.to_le_bytes());
        }
        let ctx = make_ctx(&["None"]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "C", &usmap, &ctx, "t").unwrap();
        assert_eq!(props.len(), 1);
        match &props[0].value {
            PropertyValue::Array { elements, .. } => {
                assert_eq!(elements.len(), 2);
                for (elem, expect) in elements.iter().zip([(1.0, 2.0, 3.0), (4.0, 5.0, 6.0)]) {
                    match elem {
                        PropertyValue::TypedStruct(inner) => match inner.as_ref() {
                            crate::asset::structs::TypedStructValue::Vector(v) => {
                                assert_eq!((v.x, v.y, v.z), expect);
                            }
                            other => panic!("expected Vector, got {other:?}"),
                        },
                        other => panic!("expected TypedStruct element, got {other:?}"),
                    }
                }
            }
            other => panic!("expected Array, got {other:?}"),
        }
    }

    /// An UNREGISTERED struct name with no usmap schema still takes the
    /// existing recursion → `UnversionedSchemaMissing` → partial-tree
    /// stop. The typed dispatch must not change that contract. #640.
    #[test]
    fn unversioned_unknown_struct_still_partial_tree_stops() {
        let usmap = single_prop_usmap(MappedPropertyType::Struct {
            struct_name: Arc::from("Mystery"),
        });
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 8]); // never decoded
        let ctx = make_ctx(&["None"]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "C", &usmap, &ctx, "t")
            .expect("partial-tree stop returns Ok");
        assert!(props.is_empty(), "unknown struct must partial-tree-stop");
    }

    /// A `Gear` slot the `.usmap` types as `gear_type`, which the decoder
    /// refuses, ahead of `Health` and `Speed`: left out of the export, the
    /// slots behind it decode; serialized, the walk stops at it on its own
    /// type byte before reading its body. `logs_contain` is the calling
    /// `traced_test`'s.
    #[cfg(feature = "__test_utils")]
    fn assert_a_refused_leading_gear_skips_or_stops(
        gear_type: &[u8],
        logs_contain: fn(&str) -> bool,
    ) {
        let type_byte = gear_type[0];
        let usmap = Usmap::from_bytes(&crate::testing::usmap::build_hero_usmap_with_leading_gear(
            gear_type,
        ))
        .expect("usmap parse");
        let ctx = make_ctx(&["None"]);
        let read = |wire: &[u8]| {
            read_unversioned_properties(&mut Cursor::new(wire), "Hero", &usmap, &ctx, "t").unwrap()
        };
        let tail = [100i32.to_le_bytes(), 600f32.to_le_bytes()].concat();

        // Gear left out (skip 1, value_num 2, last = 0x0501).
        let skipped = read(&[&[0x01, 0x05][..], &tail].concat());
        let decoded: Vec<_> = skipped
            .iter()
            .map(|p| (p.name.as_ref(), &p.value))
            .collect();
        assert_eq!(
            decoded,
            [
                ("Health", &PropertyValue::Int(100)),
                ("Speed", &PropertyValue::Float(600.0))
            ]
        );
        assert!(!logs_contain("unsupported type byte"));

        // Gear serialized (value_num 3, last = 0x0700).
        let stopped = read(&[&[0x00, 0x07][..], &tail].concat());
        assert!(stopped.is_empty(), "{stopped:?}");
        assert!(logs_contain(&format!("unsupported type byte {type_byte}")));

        let gear = usmap.schemas["Hero"].properties[0].prop_type.clone();
        let refused = read_value(gear, &[], &usmap, 0);
        assert!(
            matches!(
                &refused,
                Err(PaksmithError::AssetParse {
                    fault: AssetParseFault::UnversionedTypeNotSupported { type_byte: t, .. },
                    ..
                }) if *t == type_byte
            ),
            "{refused:?}"
        );
    }

    /// An Optional slot from a parsed `.usmap` (`Gear: Optional<Int>`).
    #[cfg(feature = "__test_utils")]
    #[tracing_test::traced_test]
    #[test]
    fn unversioned_optional_slot_skips_or_stops_without_desync() {
        assert_a_refused_leading_gear_skips_or_stops(&[28, 2], logs_contain);
    }

    /// An enum whose `.usmap` underlying type is not an integer (`Gear:
    /// Enum<Float>`).
    #[cfg(feature = "__test_utils")]
    #[tracing_test::traced_test]
    #[test]
    fn an_enum_with_a_non_integer_underlying_type_stops_the_walk() {
        assert_a_refused_leading_gear_skips_or_stops(&[26, 3, 5, 0, 0, 0], logs_contain);
    }

    /// Unversioned `MT::Text` with a `StringTableEntry (11)` history
    /// decodes — previously any non-None/Base history in the unversioned
    /// path hard-stopped via `TextHistoryUnsupportedInElement`. Also the
    /// first test coverage of the `MT::Text` arm at all. #641.
    #[test]
    fn unversioned_text_string_table_entry_decodes() {
        use crate::asset::property::text::FTextHistory;
        let usmap = single_prop_usmap(MappedPropertyType::Text);
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes()); // 1 serialized property
        bytes.extend_from_slice(&0u32.to_le_bytes()); // FText flags
        bytes.push(11u8); // StringTableEntry
        bytes.extend_from_slice(&1i32.to_le_bytes()); // FName index 1
        bytes.extend_from_slice(&0i32.to_le_bytes()); // FName number
        bytes.extend_from_slice(&4i32.to_le_bytes()); // key "KEY\0"
        bytes.extend_from_slice(b"KEY\0");
        let ctx = make_ctx(&["None", "/Game/Text/ST_UI"]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "C", &usmap, &ctx, "t").unwrap();
        assert_eq!(props.len(), 1);
        match &props[0].value {
            PropertyValue::Text(t) => assert!(matches!(
                t.history,
                FTextHistory::StringTableEntry { ref table_id, ref key }
                    if table_id == "/Game/Text/ST_UI" && key == "KEY"
            )),
            other => panic!("expected Text, got {other:?}"),
        }
    }

    /// An unversioned `MT::Text` with a still-undecoded history type
    /// (e.g. AsDate = 7) keeps the partial-tree-stop contract. #641.
    #[test]
    fn unversioned_text_unknown_history_partial_tree_stops() {
        let usmap = single_prop_usmap(MappedPropertyType::Text);
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0300u16.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes()); // FText flags
        bytes.push(7u8); // AsDate — undecoded
        bytes.extend_from_slice(&[0u8; 16]);
        let ctx = make_ctx(&["None"]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "C", &usmap, &ctx, "t")
            .expect("partial-tree stop returns Ok");
        assert_eq!(props, [] as [Property; 0]);
    }

    /// A `.usmap` naming the values of one enum, `Difficulty`: 0 is `Easy`,
    /// 1 is `Hard`.
    fn difficulty_usmap() -> Usmap {
        let mut usmap = Usmap::default();
        let _ = usmap.enums.insert(
            Arc::from("Difficulty"),
            HashMap::from([(0, Arc::from("Easy")), (1, Arc::from("Hard"))]),
        );
        usmap
    }

    /// `Difficulty`, stored as a `ByteProperty`, as a container's element
    /// type.
    fn difficulty() -> Arc<MappedPropertyType> {
        Arc::new(difficulty_as(EnumStorage::UInt8))
    }

    /// The name table [`read_value`] and [`read_e_then_n`] resolve FNames
    /// against: an enum element's FName names `Difficulty::Easy` as 1 and
    /// `Difficulty::Hard` as 2.
    const NAMES: [&str; 3] = ["None", "Difficulty::Easy", "Difficulty::Hard"];

    /// The FName (index, number 0) naming `NAMES[index]`.
    fn fname(index: u8) -> [u8; 8] {
        [index, 0, 0, 0, 0, 0, 0, 0]
    }

    /// A collection count's wire bytes.
    fn count(n: i32) -> [u8; 4] {
        n.to_le_bytes()
    }

    /// `wire` read against `usmap` as a property of type `prop_type`, at
    /// `depth`.
    fn read_value(
        prop_type: MappedPropertyType,
        wire: &[u8],
        usmap: &Usmap,
        depth: usize,
    ) -> crate::Result<PropertyValue> {
        let prop = MappedProperty {
            name: Arc::from("P"),
            schema_index: 0,
            array_index: 0,
            prop_type,
        };
        let ctx = make_ctx(&NAMES);
        let view = &mut UsmapView::new(usmap);
        read_unversioned_value(&mut Cursor::new(wire), &prop, view, &ctx, "t", depth)
    }

    /// `wire` decoded against `usmap` as a top-level property of type
    /// `prop_type`.
    fn decode_value(prop_type: MappedPropertyType, wire: &[u8], usmap: &Usmap) -> PropertyValue {
        read_value(prop_type, wire, usmap, 0).unwrap()
    }

    /// `Difficulty` stored as `underlying`.
    fn difficulty_as(underlying: EnumStorage) -> MappedPropertyType {
        MappedPropertyType::Enum {
            enum_name: Arc::from("Difficulty"),
            underlying,
        }
    }

    /// `wire` read as class `C`: `E: e_type` at slot 0, then `N: Int32` at
    /// slot 1. The `Difficulty` table is [`difficulty_usmap`]'s plus
    /// `u64::MAX` = `Neg` and `0xFFFF_FFFF` = `U32Max`; FNames resolve
    /// against [`NAMES`]. Returns the properties and the cursor's end
    /// position.
    fn read_e_then_n(e_type: MappedPropertyType, wire: &[u8]) -> (Vec<Property>, u64) {
        let row = |name: &str, schema_index, prop_type| MappedProperty {
            name: Arc::from(name),
            schema_index,
            array_index: 0,
            prop_type,
        };
        let schema = ClassSchema {
            name: "C".to_string(),
            super_type: None,
            prop_count: 2,
            properties: vec![row("E", 0, e_type), row("N", 1, MappedPropertyType::Int32)],
        };
        let mut enums = difficulty_usmap().enums;
        enums.get_mut("Difficulty").unwrap().extend([
            (u64::MAX, Arc::from("Neg")),
            (0xFFFF_FFFF, Arc::from("U32Max")),
        ]);
        let usmap = Usmap::from_parts(HashMap::from([("C".to_string(), schema)]), enums).unwrap();
        let mut cur = Cursor::new(wire);
        let props =
            read_unversioned_properties(&mut cur, "C", &usmap, &make_ctx(&NAMES), "t").unwrap();
        (props, cur.position())
    }

    /// [`read_e_then_n`] with both slots serialized: `E` = `body`, `N` = 42.
    fn decode_e_then_n(e_type: MappedPropertyType, body: &[u8]) -> (Vec<Property>, u64) {
        let wire = [&[0x00, 0x05][..], body, &42i32.to_le_bytes()].concat();
        read_e_then_n(e_type, &wire)
    }

    /// The end position [`decode_e_then_n`] reaches for `body`: the
    /// header, `body` and `N`.
    fn end_after(body: &[u8]) -> u64 {
        u64::try_from(2 + body.len() + 4).unwrap()
    }

    /// An `Int32`-backed enum reads four bytes, so the slot behind it reads
    /// from the right offset.
    #[test]
    fn an_int_backed_enum_reads_four_bytes_and_keeps_the_next_slot_aligned() {
        let (props, pos) = decode_e_then_n(difficulty_as(EnumStorage::Int32), &1i32.to_le_bytes());
        assert_eq!(
            props[0].value,
            PropertyValue::Enum {
                type_name: Arc::from("Difficulty"),
                value: EnumValue::from("Hard"),
            }
        );
        assert_eq!(
            (props[1].name(), &props[1].value),
            ("N", &PropertyValue::Int(42))
        );
        assert_eq!(pos, 10);
    }

    /// An enum value reads as its underlying integer type, widened to `i64`
    /// (sign-extended from a signed type, zero-extended from an unsigned
    /// one), and its bits as a `u64` key the `.usmap` table; a `UInt64`
    /// above `i64::MAX` keeps its bits as a negative ordinal.
    #[test]
    fn enum_values_read_at_their_underlying_width() {
        use EnumStorage as S;
        let named = EnumValue::from;
        let ord = |ordinal| EnumValue::Ordinal {
            enum_name: Arc::from("Difficulty"),
            ordinal,
        };
        let rows: [(S, Vec<u8>, EnumValue); 19] = [
            (S::Int8, vec![1], named("Hard")),
            (S::Int8, vec![0xFF], named("Neg")),
            (S::Int16, 1i16.to_le_bytes().to_vec(), named("Hard")),
            (S::Int16, (-1i16).to_le_bytes().to_vec(), named("Neg")),
            (S::Int32, (-1i32).to_le_bytes().to_vec(), named("Neg")),
            (S::Int32, 300i32.to_le_bytes().to_vec(), ord(300)),
            (S::Int32, (-5i32).to_le_bytes().to_vec(), ord(-5)),
            (S::Int64, 1i64.to_le_bytes().to_vec(), named("Hard")),
            (S::Int64, (-1i64).to_le_bytes().to_vec(), named("Neg")),
            (S::Int64, i64::MIN.to_le_bytes().to_vec(), ord(i64::MIN)),
            (S::UInt8, vec![1], named("Hard")),
            (S::UInt8, vec![0xFF], ord(255)),
            (S::UInt16, 1u16.to_le_bytes().to_vec(), named("Hard")),
            (S::UInt16, 0xFFFFu16.to_le_bytes().to_vec(), ord(65535)),
            (S::UInt32, 1u32.to_le_bytes().to_vec(), named("Hard")),
            (
                S::UInt32,
                0xFFFF_FFFFu32.to_le_bytes().to_vec(),
                named("U32Max"),
            ),
            (S::UInt64, 1u64.to_le_bytes().to_vec(), named("Hard")),
            (S::UInt64, u64::MAX.to_le_bytes().to_vec(), named("Neg")),
            (S::UInt64, (u64::MAX - 1).to_le_bytes().to_vec(), ord(-2)),
        ];
        for (underlying, body, expected) in rows {
            let label = format!("{underlying:?} {body:02x?}");
            let (props, pos) = decode_e_then_n(difficulty_as(underlying), &body);
            assert_eq!(props.len(), 2, "{label}");
            let PropertyValue::Enum { value, .. } = &props[0].value else {
                panic!("{label}: expected an enum, got {:?}", props[0].value);
            };
            assert_eq!(*value, expected, "{label}");
            assert_eq!(value.name(), expected.name(), "{label}");
            assert_eq!(value.to_string(), expected.to_string(), "{label}");
            assert_eq!(props[1].value, PropertyValue::Int(42), "{label}");
            assert_eq!(pos, end_after(&body), "{label}");
        }
    }

    /// A zero-masked enum slot, here an `Int64`-backed one, decodes to the
    /// name of ordinal 0 without reading a value: it consumes nothing and
    /// the slot behind it decodes.
    #[test]
    fn a_zero_masked_wide_enum_reads_nothing() {
        // One fragment, has_zeros, last, two values; mask bit 0 (E) set.
        let wire = [&[0x80, 0x05, 0x01][..], &42i32.to_le_bytes()].concat();
        let (props, pos) = read_e_then_n(difficulty_as(EnumStorage::Int64), &wire);
        let pairs = named_values(&props);
        let easy = PropertyValue::Enum {
            type_name: Arc::from("Difficulty"),
            value: EnumValue::from("Easy"),
        };
        assert_eq!(pairs, [("E", &easy), ("N", &PropertyValue::Int(42))]);
        assert_eq!(pos, 7);
    }

    /// Every enum element site (an Array's elements, a Set's removed and
    /// kept elements, a Map's removed keys, keys and values, and a nested
    /// Array's elements) reads an 8-byte FName whatever the enum's
    /// underlying type: each element decodes to the name its FName carries,
    /// and the slot behind the container stays aligned.
    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one table of element sites, each with its wire and decoded value; splitting it scatters the shared constructors"
    )]
    fn enum_elements_read_an_fname_at_every_site_and_width() {
        use EnumStorage as S;
        let named = |name| PropertyValue::Enum {
            type_name: Arc::from("Difficulty"),
            value: EnumValue::from(name),
        };
        let easy = || named("Difficulty::Easy");
        let hard = || named("Difficulty::Hard");
        let wire_name = |name: &str| Arc::<str>::from(name);
        let enum_array = |elements| PropertyValue::Array {
            inner_type: wire_name("EnumProperty"),
            elements,
        };
        let enum_set = |elements| PropertyValue::Set {
            inner_type: wire_name("EnumProperty"),
            elements,
        };
        let map = |key_type, value_type, entries| PropertyValue::Map {
            key_type: wire_name(key_type),
            value_type: wire_name(value_type),
            entries,
        };
        for underlying in [
            S::Int8,
            S::Int16,
            S::Int32,
            S::Int64,
            S::UInt8,
            S::UInt16,
            S::UInt32,
            S::UInt64,
        ] {
            let e = || Arc::new(difficulty_as(underlying));
            let int = || Arc::new(MappedPropertyType::Int32);
            let sites: [(&str, MappedPropertyType, Vec<u8>, PropertyValue); 7] = [
                (
                    "array element",
                    MappedPropertyType::Array { inner: e() },
                    [&count(2)[..], &fname(1), &fname(2)].concat(),
                    enum_array(vec![easy(), hard()]),
                ),
                (
                    "set removed element",
                    MappedPropertyType::Set { inner: e() },
                    [&count(1)[..], &fname(2), &count(0)].concat(),
                    enum_set(vec![]),
                ),
                (
                    "set element",
                    MappedPropertyType::Set { inner: e() },
                    [&count(0)[..], &count(1), &fname(1)].concat(),
                    enum_set(vec![easy()]),
                ),
                (
                    "map removed key",
                    MappedPropertyType::Map {
                        key: e(),
                        value: int(),
                    },
                    [&count(1)[..], &fname(1), &count(0)].concat(),
                    map("EnumProperty", "IntProperty", vec![]),
                ),
                (
                    "map key",
                    MappedPropertyType::Map {
                        key: e(),
                        value: int(),
                    },
                    [&count(0)[..], &count(1), &fname(2), &count(7)].concat(),
                    map(
                        "EnumProperty",
                        "IntProperty",
                        vec![MapEntry {
                            key: hard(),
                            value: PropertyValue::Int(7),
                        }],
                    ),
                ),
                (
                    "map value",
                    MappedPropertyType::Map {
                        key: int(),
                        value: e(),
                    },
                    [&count(0)[..], &count(1), &count(7), &fname(1)].concat(),
                    map(
                        "IntProperty",
                        "EnumProperty",
                        vec![MapEntry {
                            key: PropertyValue::Int(7),
                            value: easy(),
                        }],
                    ),
                ),
                (
                    "nested array element",
                    MappedPropertyType::Array {
                        inner: Arc::new(MappedPropertyType::Array { inner: e() }),
                    },
                    [&count(1)[..], &count(1), &fname(2)].concat(),
                    PropertyValue::Array {
                        inner_type: wire_name("ArrayProperty"),
                        elements: vec![enum_array(vec![hard()])],
                    },
                ),
            ];
            for (site, container, body, expected) in sites {
                let label = format!("{underlying:?} {site}");
                let (props, pos) = decode_e_then_n(container, &body);
                assert_eq!(props.len(), 2, "{label}");
                assert_eq!(props[0].value, expected, "{label}");
                assert_eq!(props[1].value, PropertyValue::Int(42), "{label}");
                assert_eq!(pos, end_after(&body), "{label}");
            }
        }
    }

    /// An enum element's FName faults on [`AssetWireField::EnumElementFName`]:
    /// a short pair is truncated, and an index past the name table is out
    /// of bounds.
    #[test]
    fn a_bad_enum_element_fname_faults_on_its_field() {
        let array = || MappedPropertyType::Array {
            inner: difficulty(),
        };
        let one = count(1);
        let short = read_value(
            array(),
            &[&one[..], &[1, 0, 0, 0, 0, 0, 0]].concat(),
            &difficulty_usmap(),
            0,
        );
        assert!(
            matches!(
                short,
                Err(PaksmithError::AssetParse {
                    fault: AssetParseFault::UnexpectedEof {
                        field: AssetWireField::EnumElementFName
                    },
                    ..
                })
            ),
            "{short:?}"
        );
        let past = read_value(
            array(),
            &[&one[..], &fname(3)].concat(),
            &difficulty_usmap(),
            0,
        );
        assert!(
            matches!(
                past,
                Err(PaksmithError::AssetParse {
                    fault: AssetParseFault::PackageIndexOob {
                        field: AssetWireField::EnumElementFName,
                        index: 3,
                        table_size: 3,
                    },
                    ..
                })
            ),
            "{past:?}"
        );
    }

    /// An enum body shorter than its underlying type is a truncated value.
    #[test]
    fn a_short_wide_enum_body_is_an_unexpected_eof() {
        for (underlying, body) in [
            (EnumStorage::Int32, &[1, 0, 0][..]),
            (EnumStorage::UInt64, &[0; 7][..]),
        ] {
            let read = read_value(difficulty_as(underlying), body, &difficulty_usmap(), 0);
            assert!(
                matches!(
                    read,
                    Err(PaksmithError::AssetParse {
                        fault: AssetParseFault::UnexpectedEof {
                            field: AssetWireField::UnversionedValue
                        },
                        ..
                    })
                ),
                "{underlying:?}: {read:?}"
            );
        }
    }

    /// A container's enum elements look up no enum table: each carries its
    /// value's name.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn container_enum_elements_look_up_no_enum_table() {
        let map = MappedPropertyType::Map {
            key: difficulty(),
            value: difficulty(),
        };
        let one = &count(1)[..];
        let wire = [one, &fname(1), one, &fname(2), &fname(1)].concat();
        let before = enum_table_lookups();
        let _ = decode_value(map, &wire, &difficulty_usmap());
        assert_eq!(enum_table_lookups(), before);
    }

    /// Struct `S` as an element type, and a `.usmap` holding `S`, whose one
    /// field is `E: Difficulty` stored as a `ByteProperty`, and
    /// [`difficulty_usmap`]'s table.
    fn struct_elements() -> (Arc<MappedPropertyType>, Usmap) {
        let s = ClassSchema {
            name: "S".to_string(),
            super_type: None,
            prop_count: 1,
            properties: vec![MappedProperty {
                name: Arc::from("E"),
                schema_index: 0,
                array_index: 0,
                prop_type: difficulty_as(EnumStorage::UInt8),
            }],
        };
        let usmap = Usmap::from_parts(
            HashMap::from([("S".to_string(), s)]),
            difficulty_usmap().enums,
        )
        .unwrap();
        let s = Arc::new(MappedPropertyType::Struct {
            struct_name: Arc::from("S"),
        });
        (s, usmap)
    }

    /// One [`struct_elements`] element: one fragment with one enum value, `e`.
    fn struct_element(e: u8) -> [u8; 3] {
        [0x00, 0x03, e]
    }

    /// An Array of three [`struct_elements`] elements: `Easy`, `Hard`, `Easy`.
    fn struct_array_wire() -> Vec<u8> {
        [
            &count(3)[..],
            &struct_element(0),
            &struct_element(1),
            &struct_element(0),
        ]
        .concat()
    }

    /// The value names `props`' enum values decode to, `None` for an ordinal.
    fn enum_names(props: &[Property]) -> Vec<Option<&str>> {
        props
            .iter()
            .map(|p| match &p.value {
                PropertyValue::Enum { value, .. } => value.name(),
                other => panic!("expected an enum, got {other:?}"),
            })
            .collect()
    }

    /// The memo reserves an entry on a miss and nothing on a hit: with its
    /// seam armed to fail the first reservation, an array of three struct
    /// elements with one enum field each fails the read; armed to fail the
    /// second, the three elements decode.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn the_memo_reserves_on_a_miss_and_not_on_a_hit() {
        let site = crate::seams::SeamSite::Asset(AssetSeam::EnumTableMemo);
        let (s, usmap) = struct_elements();
        let array = MappedPropertyType::Array { inner: s };

        let first = crate::testing::oom::arm_at(site, 0);
        let err = read_value(array.clone(), &struct_array_wire(), &usmap, 0).unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::AllocationFailed {
                        context: crate::error::AssetAllocationContext::EnumTableMemo,
                        requested: 1,
                        ..
                    },
                    ..
                }
            ),
            "{err:?}"
        );
        drop(first);

        let _second = crate::testing::oom::arm_at(site, 1);
        assert!(read_value(array, &struct_array_wire(), &usmap, 0).is_ok());
    }

    /// The miss reserves the memo entry for real before the seam is
    /// consulted: the failed miss leaves capacity behind.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn a_miss_reserves_the_memo_entry() {
        let usmap = difficulty_usmap();
        let mut view = UsmapView::new(&usmap);
        let _armed =
            crate::testing::oom::arm_at(crate::seams::SeamSite::Asset(AssetSeam::EnumTableMemo), 0);
        assert!(view.enum_values(&Arc::from("Difficulty"), "t").is_err());
        assert!(view.enum_tables.capacity() > view.enum_tables.len());
    }

    /// Scalar enum slots resolve a value table by name once per name
    /// allocation: the slots of one row share it, a separate allocation of
    /// the same name still resolves by its text, and a name the `.usmap`
    /// lacks is looked up once and decodes to ordinals (#817).
    #[cfg(feature = "__test_utils")]
    #[test]
    fn enum_slots_resolve_by_name_once_per_name_allocation() {
        let difficulty = Arc::<str>::from("Difficulty");
        let alias = Arc::<str>::from("Difficulty");
        let mode = Arc::<str>::from("Mode");
        let missing = Arc::<str>::from("Missing");
        let names = [&difficulty, &difficulty, &alias, &mode, &missing, &missing];
        let properties = (0u16..)
            .zip(names)
            .map(|(index, name)| MappedProperty {
                name: Arc::from(format!("P{index}")),
                schema_index: index,
                array_index: 0,
                prop_type: MappedPropertyType::Enum {
                    enum_name: Arc::clone(name),
                    underlying: EnumStorage::UInt8,
                },
            })
            .collect();
        let schema = ClassSchema {
            name: "C".to_string(),
            super_type: None,
            prop_count: 6,
            properties,
        };
        let mut enums = difficulty_usmap().enums;
        let _ = enums.insert(Arc::from("Mode"), HashMap::from([(0, Arc::from("Solo"))]));
        let usmap = Usmap::from_parts(HashMap::from([("C".to_string(), schema)]), enums).unwrap();

        let before = enum_table_lookups();
        // One fragment, last, six values.
        let wire = [0x00, 0x0D, 1, 0, 1, 0, 2, 2];
        let props = read_unversioned_properties(
            &mut Cursor::new(&wire[..]),
            "C",
            &usmap,
            &make_ctx(&["None"]),
            "t",
        )
        .unwrap();

        assert_eq!(enum_table_lookups() - before, 4);
        assert_eq!(
            enum_names(&props),
            [
                Some("Hard"),
                Some("Easy"),
                Some("Hard"),
                Some("Solo"),
                None,
                None
            ]
        );
    }

    /// The enum field of a struct element of an Array, a Set or a Map reads
    /// its underlying type, as a slot does, here one byte. The struct
    /// elements of each container, a Set's removed element and a Map's
    /// removed key included, share one enum-table lookup through the
    /// caller's view.
    #[test]
    fn struct_element_enum_fields_read_their_underlying_type() {
        fn field(value: &PropertyValue) -> Option<&str> {
            match value {
                PropertyValue::Struct { properties, .. } => enum_names(properties)[0],
                other => panic!("expected a struct, got {other:?}"),
            }
        }
        fn fields(decoded: &PropertyValue) -> Vec<Option<&str>> {
            match decoded {
                PropertyValue::Array { elements, .. } | PropertyValue::Set { elements, .. } => {
                    elements.iter().map(field).collect()
                }
                PropertyValue::Map { entries, .. } => entries
                    .iter()
                    .flat_map(|e| [field(&e.key), field(&e.value)])
                    .collect(),
                other => panic!("expected a container, got {other:?}"),
            }
        }
        let (s, usmap) = struct_elements();
        let rows = [
            (
                MappedPropertyType::Array {
                    inner: Arc::clone(&s),
                },
                struct_array_wire(),
                vec![Some("Easy"), Some("Hard"), Some("Easy")],
            ),
            (
                MappedPropertyType::Set {
                    inner: Arc::clone(&s),
                },
                [
                    &count(1)[..],
                    &struct_element(1),
                    &count(2),
                    &struct_element(0),
                    &struct_element(1),
                ]
                .concat(),
                vec![Some("Easy"), Some("Hard")],
            ),
            (
                MappedPropertyType::Map {
                    key: Arc::clone(&s),
                    value: s,
                },
                [
                    &count(1)[..],
                    &struct_element(0),
                    &count(1),
                    &struct_element(1),
                    &struct_element(0),
                ]
                .concat(),
                vec![Some("Hard"), Some("Easy")],
            ),
        ];
        for (container, wire, expected) in rows {
            #[cfg(feature = "__test_utils")]
            let before = enum_table_lookups();
            let decoded = decode_value(container, &wire, &usmap);
            #[cfg(feature = "__test_utils")]
            assert_eq!(enum_table_lookups() - before, 1, "{wire:?}");
            assert_eq!(fields(&decoded), expected, "{wire:?}");
        }
    }

    /// Struct slots resolve a layout once per name allocation: an array
    /// of three `S` and a scalar `S` sharing one allocation, a separate
    /// allocation of "S", an array of two `Vector` and a scalar `Vector`
    /// sharing one, and a `Missing` make 4 lookups (9 per value, 3 per
    /// name text). The `.usmap`'s own `Vector` schema loses to the typed
    /// registry, and the cached missing schema still stops the tree.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn struct_slots_resolve_a_layout_once_per_name_allocation() {
        let s: Arc<str> = Arc::from("S");
        let alias: Arc<str> = Arc::from("S");
        let vector: Arc<str> = Arc::from("Vector");
        let strukt = |name: &Arc<str>| MappedPropertyType::Struct {
            struct_name: Arc::clone(name),
        };
        let array = |inner| MappedPropertyType::Array {
            inner: Arc::new(inner),
        };
        let row = |index: u16, prop_type| MappedProperty {
            name: Arc::from(format!("P{index}")),
            schema_index: index,
            array_index: 0,
            prop_type,
        };
        let byte_schema = |name: &str| ClassSchema {
            name: name.to_string(),
            super_type: None,
            prop_count: 1,
            properties: vec![MappedProperty {
                name: Arc::from("X"),
                schema_index: 0,
                array_index: 0,
                prop_type: MappedPropertyType::UInt8,
            }],
        };
        let class = ClassSchema {
            name: "C".to_string(),
            super_type: None,
            prop_count: 6,
            properties: vec![
                row(0, array(strukt(&s))),
                row(1, strukt(&s)),
                row(2, strukt(&alias)),
                row(3, array(strukt(&vector))),
                row(4, strukt(&vector)),
                row(5, strukt(&Arc::from("Missing"))),
            ],
        };
        let schemas = HashMap::from([
            ("C".to_string(), class),
            ("S".to_string(), byte_schema("S")),
            ("Vector".to_string(), byte_schema("Vector")),
        ]);
        let usmap = Usmap::from_parts(schemas, HashMap::new()).unwrap();
        let mut wire = vec![0x00, 0x0D, 3, 0, 0, 0];
        for byte in [10, 20, 30, 40, 50] {
            wire.extend_from_slice(&[0x00, 0x03, byte]);
        }
        wire.extend_from_slice(&2i32.to_le_bytes());
        for c in 1..=9u8 {
            wire.extend_from_slice(&f32::from(c).to_le_bytes());
        }

        let before = struct_layout_lookups();
        let props = read_unversioned_properties(
            &mut Cursor::new(&wire[..]),
            "C",
            &usmap,
            &make_ctx(&["None"]),
            "t",
        )
        .unwrap();

        assert_eq!(struct_layout_lookups() - before, 4);
        let byte = |value: &PropertyValue| match value {
            PropertyValue::Struct { properties, .. } => match properties[0].value {
                PropertyValue::Byte(b) => b,
                ref other => panic!("expected a byte, got {other:?}"),
            },
            other => panic!("expected a struct, got {other:?}"),
        };
        let vector_of = |value: &PropertyValue| match value {
            PropertyValue::TypedStruct(inner) => match inner.as_ref() {
                crate::asset::structs::TypedStructValue::Vector(v) => (v.x, v.y, v.z),
                other => panic!("expected a Vector, got {other:?}"),
            },
            other => panic!("expected a typed struct, got {other:?}"),
        };
        let elements = |value: &PropertyValue| match value {
            PropertyValue::Array { elements, .. } => elements.clone(),
            other => panic!("expected an array, got {other:?}"),
        };
        assert_eq!(props.len(), 5);
        assert_eq!(
            elements(&props[0].value)
                .iter()
                .map(byte)
                .collect::<Vec<_>>(),
            [10, 20, 30]
        );
        assert_eq!((byte(&props[1].value), byte(&props[2].value)), (40, 50));
        assert_eq!(
            elements(&props[3].value)
                .iter()
                .map(vector_of)
                .collect::<Vec<_>>(),
            [(1.0, 2.0, 3.0), (4.0, 5.0, 6.0)]
        );
        assert_eq!(vector_of(&props[4].value), (7.0, 8.0, 9.0));
    }

    /// Each recursion in the Array/Set/Map arms
    /// (`read_element(.., depth + 1)`) and the Struct arm
    /// (`read_unversioned_struct(.., depth + 1)`) MUST increment
    /// depth, or a nested value escapes `MAX_PROPERTY_DEPTH`
    /// (stack-overflow risk). Called near the
    /// cap so one further level trips it, isolating each `+ 1` (kills the
    /// `+ 1 -> * 1` mutants on the recursion increments). #639. A read at
    /// the cap itself still succeeds.
    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one table of per-arm depth-increment cases with explicit wire bytes; splitting scatters the shared `read_at`/`too_deep` closures across duplicated fixtures"
    )]
    fn unversioned_recursive_arms_increment_depth() {
        use crate::asset::property::bag::MAX_PROPERTY_DEPTH;
        let read_at = |prop_type: MappedPropertyType, wire: &[u8], depth: usize| {
            read_value(prop_type, wire, &Usmap::default(), depth)
        };
        let too_deep = |r: crate::Result<PropertyValue>| {
            matches!(
                r,
                Err(PaksmithError::AssetParse {
                    fault: AssetParseFault::PropertyDepthExceeded { .. },
                    ..
                })
            )
        };
        let cap = MAX_PROPERTY_DEPTH;
        let int = || MappedPropertyType::Int32;
        // Array element read at depth + 1 (at `cap`, the element trips it).
        assert!(
            too_deep(read_at(
                MappedPropertyType::Array {
                    inner: Arc::new(int())
                },
                &[1, 0, 0, 0, 0, 0, 0, 0], // count=1, element i32
                cap,
            )),
            "Array element must increment depth"
        );
        // Set element read at depth + 1.
        assert!(
            too_deep(read_at(
                MappedPropertyType::Set {
                    inner: Arc::new(int())
                },
                &[0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0], // num_remove=0, count=1, element
                cap,
            )),
            "Set element must increment depth"
        );
        // Set removed-element read at depth + 1.
        assert!(
            too_deep(read_at(
                MappedPropertyType::Set {
                    inner: Arc::new(int())
                },
                &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], // num_remove=1, removed i32, count=0
                cap,
            )),
            "Set removed element must increment depth"
        );
        // Map removed-key read at depth + 1.
        assert!(
            too_deep(read_at(
                MappedPropertyType::Map {
                    key: Arc::new(int()),
                    value: Arc::new(int())
                },
                &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], // num_remove=1, removed key i32, count=0
                cap,
            )),
            "Map removed key must increment depth"
        );
        // Map entry-key read at depth + 1: Map<Array<Int>, Int> at cap-1, so
        // the key's `+1` is what pushes the key's Array element over the cap.
        assert!(
            too_deep(read_at(
                MappedPropertyType::Map {
                    key: Arc::new(MappedPropertyType::Array {
                        inner: Arc::new(int())
                    }),
                    value: Arc::new(int()),
                },
                &[
                    0, 0, 0, 0, // num_remove=0
                    1, 0, 0, 0, // count=1
                    1, 0, 0, 0, // key Array count=1
                    0, 0, 0, 0, // key Array element i32
                    0, 0, 0, 0, // value i32
                ],
                cap - 1,
            )),
            "Map entry key must increment depth"
        );
        // Map entry-value read at depth + 1: Map<Int, Array<Int>> at cap-1,
        // so the value's `+1` is what pushes the value's Array element over.
        assert!(
            too_deep(read_at(
                MappedPropertyType::Map {
                    key: Arc::new(int()),
                    value: Arc::new(MappedPropertyType::Array {
                        inner: Arc::new(int())
                    }),
                },
                &[
                    0, 0, 0, 0, // num_remove=0
                    1, 0, 0, 0, // count=1
                    0, 0, 0, 0, // key i32
                    1, 0, 0, 0, // value Array count=1
                    0, 0, 0, 0, // value Array element i32
                ],
                cap - 1,
            )),
            "Map entry value must increment depth"
        );
        // An enum element, which reads no nested value, still checks depth.
        assert!(
            too_deep(read_at(
                MappedPropertyType::Array {
                    inner: difficulty()
                },
                &[&count(1)[..], &fname(1)].concat(), // count=1, element FName
                cap,
            )),
            "Enum element must check depth"
        );
        // At the cap itself a read succeeds: an Array at cap - 1 reads its
        // element, an integer or an enum's FName, at the cap.
        for (inner, element) in [
            (int(), &[0u8; 4][..]),
            (difficulty_as(EnumStorage::UInt8), &fname(1)[..]),
        ] {
            let array = MappedPropertyType::Array {
                inner: Arc::new(inner),
            };
            let wire = [&count(1)[..], element].concat();
            assert!(read_at(array, &wire, cap - 1).is_ok(), "{wire:?}");
        }
        // A struct's properties read at depth + 1.
        assert!(
            too_deep(read_at(
                MappedPropertyType::Struct {
                    struct_name: Arc::from("S")
                },
                &[],
                cap,
            )),
            "Struct recursion must increment depth"
        );
    }

    #[test]
    fn read_unversioned_properties_decodes_inherited_class_with_overlapping_indices() {
        // Bug pinned: a `.usmap` with `Child : Parent` where both
        // classes declare a per-class slot 0 must produce a flattened
        // wire absolute slot mapping of `Child.y@0`, `Parent.x@1`
        // (child-first concat per CUE4Parse `MappingsSchema.Struct.
        // TryGetValue`). The previous parent-first walk surfaced each
        // per-class `schema_index` as if it were absolute and silently
        // mis-decoded inherited classes whose child and parent slots
        // collided at the same per-class index.
        //
        // Witness: CUE4Parse `MappingsProvider/MappingsSchema.cs`:
        //   if (!Properties.TryGetValue(i, out info)) {
        //     return i >= PropertyCount && Super.Value != null &&
        //       Super.Value.TryGetValue(i - PropertyCount, out info);
        //   }
        let parent = ClassSchema {
            name: "Parent".to_string(),
            super_type: None,
            prop_count: 1,
            properties: vec![MappedProperty {
                name: Arc::from("x"),
                schema_index: 0, // per-class
                array_index: 0,
                prop_type: MappedPropertyType::Int32,
            }],
        };
        let child = ClassSchema {
            name: "Child".to_string(),
            super_type: Some("Parent".to_string()),
            prop_count: 1, // child's own count, NOT parent + child
            properties: vec![MappedProperty {
                name: Arc::from("y"),
                schema_index: 0, // per-class
                array_index: 0,
                prop_type: MappedPropertyType::Int32,
            }],
        };
        let mut schemas = HashMap::new();
        let _ = schemas.insert("Parent".to_string(), parent);
        let _ = schemas.insert("Child".to_string(), child);
        let usmap = Usmap::from_parts(schemas, HashMap::new()).expect("from_parts");

        // Wire bytes: single fragment skip=0, value_num=2, has_zeros=false, is_last=true
        // packed = 0 | 0x0100 | (2 << 9) = 0x0500
        // Followed by two i32: y=7 (slot 0, child's), x=42 (slot 1, parent's).
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0500u16.to_le_bytes());
        bytes.extend_from_slice(&7i32.to_le_bytes());
        bytes.extend_from_slice(&42i32.to_le_bytes());

        let ctx = make_ctx(&[]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "Child", &usmap, &ctx, "test")
            .expect("read_unversioned_properties");

        assert_eq!(props.len(), 2, "must decode both inherited and own slots");
        let y = props.iter().find(|p| p.name.as_ref() == "y").expect("y");
        assert!(
            matches!(y.value, PropertyValue::Int(7)),
            "child's `y` must decode the first wire i32 (slot 0); got {:?}",
            y.value
        );
        let x = props.iter().find(|p| p.name.as_ref() == "x").expect("x");
        assert!(
            matches!(x.value, PropertyValue::Int(42)),
            "parent's `x` must decode the second wire i32 (slot 1, offset by Child.PropertyCount); got {:?}",
            x.value
        );
    }

    #[test]
    fn read_unversioned_properties_decodes_three_level_inheritance_chain() {
        // Multi-level inheritance: Grandchild : Child : Parent.
        // Every class declares its own slot 0 — adversarial overlap on
        // the per-class index across THREE levels. Wire absolute slot
        // map (child-first concat):
        //   Grandchild's `z` @ per-class 0 → absolute 0
        //   Child's      `y` @ per-class 0 → absolute 1 (offset += Grandchild.prop_count)
        //   Parent's     `x` @ per-class 0 → absolute 2 (offset += Child.prop_count)
        // A regression that resets `offset` per class (e.g.
        // `offset = u32::from(prop_count)` instead of `+=`) would
        // produce Parent.x @ absolute 1, colliding with Child.y; this
        // test catches it.
        let parent = ClassSchema {
            name: "Parent".to_string(),
            super_type: None,
            prop_count: 1,
            properties: vec![MappedProperty {
                name: Arc::from("x"),
                schema_index: 0,
                array_index: 0,
                prop_type: MappedPropertyType::Int32,
            }],
        };
        let child = ClassSchema {
            name: "Child".to_string(),
            super_type: Some("Parent".to_string()),
            prop_count: 1,
            properties: vec![MappedProperty {
                name: Arc::from("y"),
                schema_index: 0,
                array_index: 0,
                prop_type: MappedPropertyType::Int32,
            }],
        };
        let grandchild = ClassSchema {
            name: "Grandchild".to_string(),
            super_type: Some("Child".to_string()),
            prop_count: 1,
            properties: vec![MappedProperty {
                name: Arc::from("z"),
                schema_index: 0,
                array_index: 0,
                prop_type: MappedPropertyType::Int32,
            }],
        };
        let mut schemas = HashMap::new();
        let _ = schemas.insert("Parent".to_string(), parent);
        let _ = schemas.insert("Child".to_string(), child);
        let _ = schemas.insert("Grandchild".to_string(), grandchild);
        let usmap = Usmap::from_parts(schemas, HashMap::new()).expect("from_parts");

        // Wire bytes: skip=0, value_num=3, has_zeros=false, is_last=true
        // packed = 0 | 0x0100 | (3 << 9) = 0x0700
        // Followed by three i32: z=1 (slot 0), y=2 (slot 1), x=3 (slot 2).
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0700u16.to_le_bytes());
        bytes.extend_from_slice(&1i32.to_le_bytes());
        bytes.extend_from_slice(&2i32.to_le_bytes());
        bytes.extend_from_slice(&3i32.to_le_bytes());

        let ctx = make_ctx(&[]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "Grandchild", &usmap, &ctx, "test")
            .expect("read_unversioned_properties");

        assert_eq!(props.len(), 3, "all three inherited slots must decode");
        let z = props.iter().find(|p| p.name.as_ref() == "z").expect("z");
        assert!(matches!(z.value, PropertyValue::Int(1)));
        let y = props.iter().find(|p| p.name.as_ref() == "y").expect("y");
        assert!(matches!(y.value, PropertyValue::Int(2)));
        let x = props.iter().find(|p| p.name.as_ref() == "x").expect("x");
        assert!(matches!(x.value, PropertyValue::Int(3)));
    }

    #[test]
    fn header_two_consecutive_has_zeros_fragments_accumulate_zero_mask_base() {
        // Pin the multi-fragment invariant: `zero_mask_base` of the
        // second `has_zeros=true` fragment starts at the FIRST
        // fragment's `value_num`, not at 0. A regression that
        // recomputed the base from current `total_zero_count` AFTER
        // bumping would shift the second fragment's base wrong.
        //
        // Fragment 0: skip=0, value_num=3, has_zeros=true, is_last=false
        //   packed = 0 | 0x0080 | 0x0000 | (3 << 9) = 0x0680
        // Fragment 1: skip=1, value_num=2, has_zeros=true, is_last=true
        //   packed = 1 | 0x0080 | 0x0100 | (2 << 9) = 0x0581
        // zero_mask: 5 bits total → 1 byte; all zero for this assertion
        let bytes = vec![
            0x80u8, 0x06, // fragment 0
            0x81u8, 0x05,   // fragment 1
            0x00u8, // zero_mask
        ];
        let mut cur = Cursor::new(bytes.as_slice());
        let hdr = UnversionedHeader::read(&mut cur, "test.uasset").unwrap();
        assert_eq!(hdr.fragments.len(), 2);
        assert_eq!(hdr.fragments[0].zero_mask_base, 0);
        assert_eq!(
            hdr.fragments[1].zero_mask_base, 3,
            "second has_zeros fragment must start at first fragment's value_num (3), not 0"
        );
    }

    #[test]
    fn read_unversioned_properties_handles_two_has_zeros_fragments() {
        // End-to-end pin: two `has_zeros=true` fragments across a
        // sparse schema. Verifies that `zero_mask_base` accumulates
        // correctly between fragments AND that `slots` reads
        // from the right bit position for the second fragment's
        // slots.
        //
        // Schema declares slots [0, 1, 3, 4] (slot 2 is the gap).
        // prop_count = 5.
        //
        // Wire layout:
        //   Fragment 0: skip=0, value_num=2, has_zeros=true, is_last=false
        //     packed = 0 | 0x0080 | 0 | (2 << 9) = 0x0480
        //   Fragment 1: skip=1, value_num=2, has_zeros=true, is_last=true
        //     packed = 1 | 0x0080 | 0x0100 | (2 << 9) = 0x0581
        //   zero_mask: 4 bits → byte 0b0010 = 0x02 (slot in frag0 bit1 zero,
        //     all others non-zero). Slot map within zero_mask:
        //       bit 0 → fragment 0 slot 0 = schema slot 0 (Health, non-zero)
        //       bit 1 → fragment 0 slot 1 = schema slot 1 (Mana, ZERO/default)
        //       bit 2 → fragment 1 slot 0 = schema slot 3 (Speed, non-zero)
        //       bit 3 → fragment 1 slot 1 = schema slot 4 (Power, non-zero)
        //   Payload: Health=10, Speed=30, Power=40 (Mana is default → no bytes)
        let usmap = usmap_of(&[(
            "Hero",
            &[
                ("Health", 0, MappedPropertyType::Int32),
                ("Mana", 1, MappedPropertyType::Int32),
                ("Speed", 3, MappedPropertyType::Int32),
                ("Power", 4, MappedPropertyType::Int32),
            ],
        )]);

        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0480u16.to_le_bytes()); // fragment 0
        bytes.extend_from_slice(&0x0581u16.to_le_bytes()); // fragment 1
        bytes.push(0x02u8); // zero_mask byte
        bytes.extend_from_slice(&10i32.to_le_bytes());
        bytes.extend_from_slice(&30i32.to_le_bytes());
        bytes.extend_from_slice(&40i32.to_le_bytes());

        let ctx = make_ctx(&[]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "Hero", &usmap, &ctx, "test")
            .expect("read_unversioned_properties");

        // Mana is zero-masked, so it decodes to the default 0 between
        // Health and Speed.
        let names: Vec<_> = props.iter().map(Property::name).collect();
        assert_eq!(names, ["Health", "Mana", "Speed", "Power"]);
        let health = props
            .iter()
            .find(|p| p.name.as_ref() == "Health")
            .expect("Health");
        assert!(matches!(health.value, PropertyValue::Int(10)));
        assert_eq!(props[1].value, PropertyValue::Int(0));
        let speed = props
            .iter()
            .find(|p| p.name.as_ref() == "Speed")
            .expect("Speed");
        assert!(
            matches!(speed.value, PropertyValue::Int(30)),
            "Speed@slot 3 reads mask bit 2 (fragment 1, slot 0) — non-zero; got {:?}",
            speed.value
        );
        let power = props
            .iter()
            .find(|p| p.name.as_ref() == "Power")
            .expect("Power");
        assert!(
            matches!(power.value, PropertyValue::Int(40)),
            "Power@slot 4 reads mask bit 3 (fragment 1, slot 1) — non-zero; got {:?}",
            power.value
        );
    }

    #[test]
    fn read_unversioned_properties_handles_sparse_schema_under_single_has_zeros_fragment() {
        // Bug pinned: a schema with declared slots [0, 2] (slot 1 a
        // gap) decoded against a single
        // fragment `value_num=3, has_zeros=true` covering all three
        // slots was reading the wrong zero-mask bit when the schema
        // walk skipped slot 1.
        //
        // Old behavior: a mask cursor advanced once per looked-up slot
        // read bits [0, 1] for slots 0 and 2 — but slot 2's actual mask
        // bit is [2], not [1]. With `zero_mask = 0b010` (slot 1 zero,
        // slots 0 and 2 non-zero), the old code returned
        // `false` for slot 2, dropping its decoded value AND leaving
        // its wire bytes orphaned in the stream — every subsequent
        // property would mis-decode.
        //
        // Witness for the slot-indexed convention: CUE4Parse
        // `FUnversionedHeader::FIterator` advances the bit index by
        // EVERY slot in a has_zeros fragment (slot 1's `Skip()` still
        // bumps the iterator's `zero_mask` cursor).
        let usmap = usmap_of(&[(
            "Hero",
            &[
                ("Health", 0, MappedPropertyType::Int32),
                ("Speed", 2, MappedPropertyType::Int32),
            ],
        )]);

        // Single fragment: skip=0, value_num=3, has_zeros=true, is_last=true
        //   packed = 0 | 0x0080 | 0x0100 | (3u16 << 9) = 0x0780
        // zero_mask: 3 bits → 1 byte, bits [0]=0 (Health non-zero),
        //   [1]=1 (gap slot zero/skipped), [2]=0 (Speed non-zero)
        //   → 0b00000010 = 0x02
        // Followed by Health (slot 0) i32=100, Speed (slot 2) i32=300.
        // Slot 1 is "zero/default" per the zero-mask → no bytes in stream.
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0x0780u16.to_le_bytes());
        bytes.push(0x02u8); // zero_mask byte
        bytes.extend_from_slice(&100i32.to_le_bytes());
        bytes.extend_from_slice(&300i32.to_le_bytes());

        let ctx = make_ctx(&[]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = read_unversioned_properties(&mut cur, "Hero", &usmap, &ctx, "test")
            .expect("read_unversioned_properties");

        assert_eq!(
            props.len(),
            2,
            "both declared slots must decode (Health@0, Speed@2)"
        );
        let health = props
            .iter()
            .find(|p| p.name.as_ref() == "Health")
            .expect("Health");
        assert!(
            matches!(health.value, PropertyValue::Int(100)),
            "Health@slot 0 must read mask bit 0 (= non-zero) and decode i32=100; got {:?}",
            health.value
        );
        let speed = props
            .iter()
            .find(|p| p.name.as_ref() == "Speed")
            .expect("Speed");
        assert!(
            matches!(speed.value, PropertyValue::Int(300)),
            "Speed@slot 2 must read mask bit 2 (= non-zero) and decode i32=300; \
             under the bug it reads bit 1 (= zero/default) and silently drops the value; got {:?}",
            speed.value
        );
        // Cursor at EOF: under the bug, Speed's i32 bytes would be
        // left unread, leaving the cursor 4 bytes short.
        assert_eq!(
            usize::try_from(cur.position()).unwrap(),
            bytes.len(),
            "all wire bytes must be consumed; orphaned bytes would mis-decode any subsequent property"
        );
    }

    /// `n` copies of the fragment `packed`, for a caller to end with one
    /// marked last.
    fn fragments(packed: u16, n: usize) -> Vec<u8> {
        packed.to_le_bytes().repeat(n)
    }

    /// Zero-masked slots past `u16::MAX` size the mask exactly: 517
    /// fragments of 127 zero-masked slots need 65,659 bits, 8,208 bytes.
    #[test]
    fn a_zero_count_past_u16_reads_the_exact_mask() {
        let mut wire = fragments(0xFE80, 516);
        wire.extend(0xFF80u16.to_le_bytes());
        wire.extend([0xFF; 8208 + 4]);
        let mut cur = Cursor::new(wire.as_slice());
        let header = UnversionedHeader::read(&mut cur, "t").unwrap();
        assert_eq!(
            (cur.position(), header.zero_mask.len()),
            (1034 + 8208, 8208)
        );
    }

    /// Slot 65,535 is one no entry covers: the `.usmap` loader clamps
    /// every slot past it there. Skips of 65,530 slots, then ten values;
    /// the walk stops at the sixth.
    #[test]
    fn a_slot_at_u16_max_is_unmapped() {
        let names = ["A", "B", "C", "D", "E", "Last"];
        let slots: Vec<SlotOf<'_>> = (65530..=u16::MAX)
            .zip(names)
            .map(|(slot, name)| (name, slot, MappedPropertyType::Int32))
            .collect();
        let mut wire = fragments(0x007F, 515);
        wire.extend([0x7D, 0x00, 0x00, 0x15]);
        wire.extend((0..10i32).flat_map(i32::to_le_bytes));
        let (block, _) = read_root("C", &usmap_of(&[("C", &slots)]), &wire);
        let last = block.properties.last().map(|p| (p.name(), &p.value));
        assert_eq!(block.properties.len(), 5);
        assert_eq!(last, Some(("E", &PropertyValue::Int(4))));
        assert_unmapped(block.stop, "C", 65535);
    }

    /// Slots past `u16::MAX` keep their own index: a value after skips of
    /// 65,536 slots is slot 65,536's, not slot 65,535's.
    #[test]
    fn a_skip_past_u16_does_not_alias_slot_65535() {
        let mut wire = fragments(0x007F, 516);
        wire.extend([0x04, 0x00, 0x00, 0x03]);
        let header = UnversionedHeader::read(&mut Cursor::new(&wire[..]), "t").unwrap();
        assert_eq!(
            header.fragments.last().map(|frag| frag.first_num),
            Some(65536)
        );
    }

    /// The zero mask must fit in the export: 20 zero-masked slots need 4
    /// bytes.
    #[test]
    fn a_mask_one_byte_short_is_truncated() {
        let wire = [0x80, 0x29, 0xFF, 0xFF, 0xFF, 0xFF];
        let mut cur = Cursor::new(&wire[..]);
        assert!(UnversionedHeader::read(&mut cur, "t").is_ok());
        assert_eq!(cur.position(), 6);
        let err = UnversionedHeader::read(&mut Cursor::new(&wire[..5]), "t").unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::UnexpectedEof {
                        field: AssetWireField::UnversionedZeroMask
                    },
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn header_rejects_unbounded_fragment_stream() {
        // Pack `cap + N` fragments with `is_last=0` to verify the
        // MAX_FRAGMENTS_PER_HEADER cap fires before `fragments` grows
        // past the cap. Each 2-byte u16 with no bits set encodes a
        // `skip=0, value_num=0, is_last=0, has_zeros=0` fragment — the
        // worst-case attacker shape (every iteration pushes one
        // fragment, never exits via `is_last`). The read loop must
        // surface `BoundsExceeded { field: UnversionedFragment }`
        // rather than letting the Vec grow unbounded.
        //
        // Uses `MAX_FRAGMENTS_PER_HEADER` directly (same module). The
        // `max_fragments_per_header()` accessor is for cross-crate
        // boundary tests in `paksmith-core-tests`; using the constant
        // here keeps this OOM-security test on plain `cargo test`
        // (no `__test_utils` required).
        let bytes = vec![0u8; (MAX_FRAGMENTS_PER_HEADER + 1000) * 2];
        let mut cur = Cursor::new(bytes.as_slice());
        let err = UnversionedHeader::read(&mut cur, "test.uasset").unwrap_err();
        match err {
            PaksmithError::AssetParse {
                fault:
                    AssetParseFault::BoundsExceeded {
                        field: AssetWireField::UnversionedFragment,
                        limit,
                        ..
                    },
                ..
            } => {
                assert_eq!(limit, MAX_FRAGMENTS_PER_HEADER as u64);
            }
            other => panic!("expected BoundsExceeded UnversionedFragment, got {other:?}"),
        }
    }
}
