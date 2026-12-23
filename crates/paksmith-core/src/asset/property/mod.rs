//! Tagged property system for UAsset export bodies.
//!
//! Phase 2a shipped [`PropertyBag`]'s `Opaque` variant; Phase 2b adds
//! a `Tree` variant (lands in Task 7) populated by the tagged-property
//! iterator [`read_properties`].
//!
//! Sub-modules:
//! - [`bag`] — `PropertyBag` enum (migrated from `property_bag`)
//! - [`tag`] — `PropertyTag` wire reader
//! - [`primitives`] — `Property`, `PropertyValue`, primitive readers
//! - [`text`] — `FText` + `FTextHistory`

use std::io::{Read, Seek};

use byteorder::{LittleEndian, ReadBytesExt};

use crate::asset::AssetContext;
use crate::error::{AssetParseFault, AssetWireField, PaksmithError};

pub mod bag;
pub mod containers;
pub mod primitives;
pub(crate) mod source;
pub mod tag;
pub mod text;
pub(crate) mod unversioned;

#[cfg(any(test, feature = "__test_utils"))]
pub mod test_utils;

pub use bag::PropertyBag;
pub use containers::read_container_value;
pub use primitives::{EnumValue, MapEntry, Property, PropertyValue};
pub use tag::{MAX_PROPERTY_TAG_SIZE, PropertyTag, read_tag, resolve_fname};

// Test-only cap-accessor re-exports — wire `paksmith_core::asset::property::
// max_fragments_per_header` and `max_unversioned_values_per_package` for
// cross-crate boundary tests in
// `paksmith-core-tests`. Matches the convention used for `max_fdi_bytes`,
// `max_index_bytes`, `max_flat_index_entries`, and `max_uncompressed_entry_bytes`
// (all re-exported through a `pub use` at a publicly-visible module level
// to escape their `pub(crate)`-gated owning module).
#[cfg(feature = "__test_utils")]
pub use unversioned::{max_fragments_per_header, max_unversioned_values_per_package};

/// Construct an `AssetParseFault::UnexpectedEof` `PaksmithError` for
/// short reads — used everywhere a `read_*` returns an EOF
/// `io::Error` that the property code wants tagged with the wire
/// field that ran short. Centralized so the four-line closure that
/// each reader function used to define inline no longer repeats.
pub(super) fn unexpected_eof(asset_path: &str, field: AssetWireField) -> PaksmithError {
    PaksmithError::AssetParse {
        asset_path: asset_path.to_string(),
        fault: AssetParseFault::UnexpectedEof { field },
    }
}

/// Read a wire-format FName `(index, number)` pair from `reader`
/// and resolve it via `ctx.names`. Used by most sites that decode an
/// FName-shaped slot in the property tree — FPropertyTag type +
/// type-specific extras + NameProperty / EnumProperty value bytes.
/// The one exception is the FPropertyTag *name* field itself, which
/// is read manually in [`read_tag`] so the `(0, 0)` None-terminator
/// probe can run before any `resolve_fname` call (an empty name
/// table must not produce a spurious `PackageIndexOob` on the
/// canonical terminator).
///
/// `field` tags any error (EOF, negative index, OOB index) with the
/// wire field name for operator-readable diagnostics.
///
/// # Errors
///
/// - [`AssetParseFault::UnexpectedEof`] on a short read of either i32.
/// - [`AssetParseFault::PackageIndexUnderflow`] for `index < 0`.
/// - [`AssetParseFault::PackageIndexOob`] for index past the name table.
/// - [`AssetParseFault::DerivedStringBudgetExceeded`] from [`resolve_fname`].
pub(super) fn read_fname_pair<R: Read + ?Sized>(
    reader: &mut R,
    ctx: &AssetContext,
    asset_path: &str,
    field: AssetWireField,
) -> crate::Result<std::sync::Arc<str>> {
    let index = reader
        .read_i32::<LittleEndian>()
        .map_err(|_| unexpected_eof(asset_path, field))?;
    let number = reader
        .read_i32::<LittleEndian>()
        .map_err(|_| unexpected_eof(asset_path, field))?;
    resolve_fname(index, number, ctx, asset_path, field)
}
// `MAX_PROPERTY_DEPTH` stays `pub(crate)` in `bag` (matching every other
// in-crate parser cap — see bag.rs). The iterator below references
// `bag::MAX_PROPERTY_DEPTH` directly; Phase 2c's recursive container
// readers in sibling sub-modules reach it via
// `super::bag::MAX_PROPERTY_DEPTH`. Re-exporting a `pub(crate)` item as
// `pub` from here would be a privacy error (E0364).

/// Maximum number of `FPropertyTag` entries per export stream.
/// Guards against a missing "None" terminator causing the iterator to
/// loop forever on attacker-controlled or version-skewed bytes.
pub const MAX_TAGS_PER_EXPORT: usize = 65_536;

/// Maximum number of elements in a single Array/Map/Set property.
///
/// Prevents adversarial cooked assets from forcing unbounded
/// `Vec<PropertyValue>` or `Vec<MapEntry>` allocation. On-wire
/// `i32` counts that are negative or exceed this cap fire
/// [`AssetParseFault::CollectionElementCountExceeded`].
pub const MAX_COLLECTION_ELEMENTS: usize = 65_536;

/// Test-only accessor for [`MAX_COLLECTION_ELEMENTS`]. Boundary
/// tests can read the live cap value instead of hardcoding it, so
/// a future cap change updates every test site automatically. See
/// `CLAUDE.md` for the project-wide convention.
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_collection_elements() -> usize {
    MAX_COLLECTION_ELEMENTS
}

/// Maximum number of rows in a single `UDataTable` (Phase 3d).
///
/// Per `docs/formats/data/data-table.md` §Caps & limits — production
/// DataTables hold ~1k rows; `2^20` is generous against legitimate
/// content while bounding the segment-2 `NumRows` prefix against an
/// adversarial cooked asset forcing unbounded `Vec<DataTableRow>`
/// allocation. An on-wire `i32` count that is negative or exceeds
/// this cap fires [`AssetParseFault::DataTableRowCountNegative`] /
/// [`AssetParseFault::DataTableRowCountExceeded`].
///
/// [`AssetParseFault::DataTableRowCountNegative`]: crate::error::AssetParseFault::DataTableRowCountNegative
/// [`AssetParseFault::DataTableRowCountExceeded`]: crate::error::AssetParseFault::DataTableRowCountExceeded
pub const MAX_ROWS_PER_DATATABLE: usize = 1_048_576;

// NOTE: the `#[cfg(feature = "__test_utils")] max_rows_per_datatable()`
// accessor (mirroring `max_collection_elements`) lands in 3d Task 2
// alongside its first consumer — the parser's row-count boundary test.
// Adding it here, with no caller, would be an uncovered passthrough
// (`fn -> usize { CONST }` survives `-> 0` / `-> 1` mutants until a
// test reads it).

/// Read all `FPropertyTag` entries from `reader` until the "None"
/// terminator, `export_end`, or [`MAX_TAGS_PER_EXPORT`], whichever
/// comes first.
///
/// `depth` is the current recursion depth (0 for top-level export
/// bodies; Phase 2c's struct reader will increment it for nested
/// payloads). Errors immediately if `depth > MAX_PROPERTY_DEPTH`.
///
/// Unknown/container property types skip exactly `tag.size` bytes and
/// are stored as [`PropertyValue::Unknown`]. After every value read
/// (including the skip path), the cursor MUST be at
/// `value_start + tag.size`; a mismatch returns
/// [`AssetParseFault::PropertyTagSizeMismatch`] — see Decision #5 in
/// `docs/plans/phase-2b-tagged-properties.md`.
///
/// **Aggregate memory bound:** there is no separate per-export
/// aggregate cap on the sum of `tag.size` across all values in one
/// export. The `expected_end > export_end` guard inside the loop
/// already bounds the sum by `export_end - first_value_start`, which
/// in turn is bounded by `export.serial_size` (capped at
/// `MAX_PAYLOAD_BYTES = 256 MiB` at the call site in
/// `Package::read_payloads`). The product
/// `MAX_TAGS_PER_EXPORT × MAX_PROPERTY_TAG_SIZE = 1 TiB` quoted in
/// reviewer reports is the *theoretical* per-tag worst case ignoring
/// the per-export bound; the structural bound makes the aggregate
/// impossible without violating either `export.serial_size` or the
/// cursor invariant.
///
/// # Errors
///
/// - [`AssetParseFault::PropertyDepthExceeded`] if `depth > MAX_PROPERTY_DEPTH`.
/// - [`AssetParseFault::PropertyTagCountExceeded`] if the tag count
///   hits [`MAX_TAGS_PER_EXPORT`] without a terminator.
/// - [`AssetParseFault::PropertyTagSizeMismatch`] on cursor mismatch.
/// - [`AssetParseFault::DerivedStringBudgetExceeded`] when an unknown
///   tag's copied type name passes the package's derived-string budget.
/// - Any error from [`read_tag`] or the primitive/text readers.
pub fn read_properties<R: Read + Seek>(
    reader: &mut R,
    ctx: &AssetContext,
    depth: usize,
    export_end: u64,
    asset_path: &str,
) -> crate::Result<Vec<Property>> {
    if depth > bag::MAX_PROPERTY_DEPTH {
        return Err(PaksmithError::AssetParse {
            asset_path: asset_path.to_string(),
            fault: AssetParseFault::PropertyDepthExceeded {
                depth,
                limit: bag::MAX_PROPERTY_DEPTH,
            },
        });
    }

    let mut props: Vec<Property> = Vec::new();

    loop {
        let pos = reader.stream_position().map_err(PaksmithError::Io)?;
        if pos >= export_end {
            break;
        }

        let Some(tag) = read_tag(reader, ctx, asset_path)? else {
            break;
        };

        // Cap check before allocating slot #MAX+1. A legitimate stream
        // with exactly MAX_TAGS_PER_EXPORT properties + None terminator
        // exits via the `read_tag` -> None branch above without hitting
        // this check. A pathological stream with MAX+1 valid tags (no
        // terminator) hits this on iteration MAX+1.
        if props.len() == MAX_TAGS_PER_EXPORT {
            return Err(PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: AssetParseFault::PropertyTagCountExceeded {
                    limit: MAX_TAGS_PER_EXPORT,
                },
            });
        }

        let value_start = reader.stream_position().map_err(PaksmithError::Io)?;
        #[allow(
            clippy::cast_sign_loss,
            reason = "tag.size has been rejected if < 0 by read_tag"
        )]
        let expected_end = value_start + tag.size as u64;

        // Hard upper bound on the value payload: the tag must not
        // claim bytes beyond `export_end`. Without this guard, a
        // corrupt tag near the end of one export could `read_exact`
        // straight into the adjacent export's bytes, leaving the
        // post-value cursor-mismatch check satisfied (cursor lands at
        // `expected_end`, just way past where the export ended). This
        // is the structural sibling of Decision #5's cursor invariant.
        if expected_end > export_end {
            return Err(PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: AssetParseFault::PropertyTagSizeMismatch {
                    expected_end,
                    actual_pos: export_end,
                },
            });
        }

        let value = if let Some(v) =
            primitives::read_primitive_value(&tag, reader, ctx, asset_path, depth)?
        {
            v
        } else if let Some(v) =
            containers::read_container_value(&tag, reader, ctx, depth, expected_end, asset_path)?
        {
            v
        } else {
            // Truly unknown type: skip exactly tag.size bytes via
            // `skip_asset_bytes`. Per-call bounded by
            // `tag.size <= MAX_PROPERTY_TAG_SIZE` (16 MiB).
            #[allow(
                clippy::cast_sign_loss,
                reason = "tag.size has been rejected if < 0 by read_tag"
            )]
            let n = tag.size as usize;
            crate::asset::skip_asset_bytes(
                reader,
                n as u64,
                asset_path,
                AssetWireField::PropertyTagSize,
            )?;
            PropertyValue::Unknown {
                type_name: ctx.charge_derived(tag.type_name.to_string(), asset_path)?,
                skipped_bytes: n,
            }
        };

        let actual_pos = reader.stream_position().map_err(PaksmithError::Io)?;
        if actual_pos != expected_end {
            return Err(PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: AssetParseFault::PropertyTagSizeMismatch {
                    expected_end,
                    actual_pos,
                },
            });
        }

        props.push(Property {
            name: tag.name,
            array_index: tag.array_index,
            guid: tag.guid,
            value,
        });
    }

    Ok(props)
}

/// Consume the per-object `u8 EClassSerializationControlExtension` byte that
/// UE5 ≥ 1011 writes BEFORE an export root's tagged-property stream (#643).
/// Mirrors CUE4Parse `UObject.DeserializePropertiesTagged`'s `!isStruct`
/// pre-read: export-root streams only — struct-fallback bodies (nested
/// `StructProperty` payloads, DataTable rows) never carry it, and neither do
/// unversioned bodies. Its one caller is the `Tagged` arm of
/// [`source::PropertySource::read_root_properties`], rather than logic inside
/// [`read_properties`] (whose `depth == 0` is also true for row bodies).
///
/// Known bit: `OverridableSerializationInformation` (0x02) — its `u8`
/// operation payload is consumed and discarded, mirroring CUE4Parse's skip.
/// Any other bit (incl. `ReserveForFutureUse` 0x01, marking a further
/// extension group of unknown wire shape) fails closed: unknown bytes here
/// would desync the entire tagged stream. Below UE5 1011 this is a no-op.
///
/// # Errors
/// [`AssetParseFault::UnexpectedEof`] on truncation;
/// [`PaksmithError::UnsupportedFeature`] on unknown extension bits.
pub(crate) fn read_class_serialization_control<R: Read>(
    reader: &mut R,
    ctx: &AssetContext,
    asset_path: &str,
) -> crate::Result<()> {
    const OVERRIDABLE_SERIALIZATION_INFORMATION: u8 = 0x02;
    if !ctx
        .version
        .ue5_at_least(crate::asset::version::VER_UE5_PROPERTY_TAG_EXTENSION)
    {
        return Ok(());
    }
    let mut byte = [0u8; 1];
    reader
        .read_exact(&mut byte)
        .map_err(|_| unexpected_eof(asset_path, AssetWireField::ClassSerializationControl))?;
    let control = byte[0];
    if control & !OVERRIDABLE_SERIALIZATION_INFORMATION != 0 {
        return Err(PaksmithError::UnsupportedFeature {
            context: format!(
                "EClassSerializationControlExtension flags {control:#04x} in {asset_path}: \
                 only OverridableSerializationInformation (0x02) has a known wire shape",
                asset_path = crate::untrusted::clamp_path(asset_path)
            ),
        });
    }
    if control & OVERRIDABLE_SERIALIZATION_INFORMATION != 0 {
        reader
            .read_exact(&mut byte)
            .map_err(|_| unexpected_eof(asset_path, AssetWireField::ClassSerializationControl))?;
    }
    Ok(())
}

/// Consume the object-GUID tail `UObject::Serialize` writes immediately after a
/// top-level export's root property block (the tagged `None` terminator, or the
/// unversioned values), before any class-specific binary fields. Per CUE4Parse
/// `UObject.Deserialize`, a UE4.0+ non-CDO export reads a `bSerializeGuid`
/// bool32 and, when it is set, the 16-byte object `FGuid`.
///
/// paksmith's input floor (UE4.14+) is always in that gated range, so the
/// bool32 is present on every non-CDO export; the caller skips this call for a
/// class default object. Every typed top-level export reader reads it through
/// [`source::PropertySource::read_export_head`], right after the property
/// block, so the cursor lands on the class-specific binary segment rather than
/// 4 (+16) bytes short.
/// Returns the FGuid when one was serialized (callers that don't need it
/// discard it).
///
/// # Errors
/// [`PaksmithError::AssetParse`] with [`AssetParseFault::InvalidBool32`] on a
/// non-0/1 flag, or with [`AssetParseFault::UnexpectedEof`] when a set flag
/// leaves fewer than 16 bytes before `export_end`; [`PaksmithError::Io`] on
/// EOF.
pub(crate) fn read_object_guid_tail<R: Read + Seek>(
    reader: &mut R,
    export_end: u64,
    asset_path: &str,
) -> crate::Result<Option<crate::asset::guid::FGuid>> {
    let serialize_guid =
        crate::asset::wire::read_bool32(reader, asset_path, AssetWireField::ObjectGuidTail)?;
    if !serialize_guid {
        return Ok(None);
    }
    // CUE4Parse: `Ar.Position + 16 > validPos` throws "Unexpected EOF in
    // ObjectGuid" (`UObject.cs:221-222`).
    let pos = reader.stream_position()?;
    if pos.saturating_add(16) > export_end {
        return Err(unexpected_eof(asset_path, AssetWireField::ObjectGuidTail));
    }
    Ok(Some(crate::asset::guid::FGuid::read_from(reader)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asset::AssetContext;
    use crate::asset::property::test_utils::{
        assert_derived_budget_exceeded, make_ctx, with_derived_budget,
    };
    use std::io::Cursor;

    /// UE5 ≥ 1011: the pre-byte is consumed (0x00), and 0x02 also
    /// consumes its 1-byte operation payload — cursor lands on the
    /// sentinel either way. #643.
    #[test]
    fn class_serialization_control_consumed_at_1011() {
        use crate::asset::property::test_utils::make_ctx_with_version;
        let ctx = make_ctx_with_version(522, Some(1011));
        for (bytes, label) in [
            (&[0x00u8][..], "NoExtension"),
            (&[0x02, 0x07][..], "0x02+op"),
        ] {
            let mut wire = bytes.to_vec();
            wire.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
            let mut cur = Cursor::new(&wire[..]);
            read_class_serialization_control(&mut cur, &ctx, "x.uasset").unwrap();
            let mut sentinel = [0u8; 4];
            std::io::Read::read_exact(&mut cur, &mut sentinel).unwrap();
            assert_eq!(sentinel, 0xDEAD_BEEFu32.to_le_bytes(), "{label}");
        }
    }

    /// Unknown control bits fail closed; truncation is a structured
    /// EOF; below 1011 nothing is read. #643.
    #[test]
    fn class_serialization_control_guards() {
        use crate::asset::property::test_utils::make_ctx_with_version;
        let ctx = make_ctx_with_version(522, Some(1011));
        let long = crate::untrusted::test_support::long_path();
        let err = read_class_serialization_control(&mut Cursor::new(&[0x01u8][..]), &ctx, &long)
            .unwrap_err();
        crate::untrusted::test_support::assert_message_clamps_long_path(&err);
        for bad in [0x01u8, 0x04, 0x80, 0x03] {
            let err =
                read_class_serialization_control(&mut Cursor::new(&[bad][..]), &ctx, "x.uasset")
                    .unwrap_err();
            assert!(
                matches!(err, PaksmithError::UnsupportedFeature { .. }),
                "{bad:#04x} must fail closed, got {err:?}"
            );
        }
        for truncated in [&[][..], &[0x02][..]] {
            let err =
                read_class_serialization_control(&mut Cursor::new(truncated), &ctx, "x.uasset")
                    .unwrap_err();
            assert!(matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::UnexpectedEof {
                        field: AssetWireField::ClassSerializationControl,
                    },
                    ..
                }
            ));
        }
        // 1010: no byte consumed even when one is present.
        let ctx_1010 = make_ctx_with_version(522, Some(1010));
        let mut cur = Cursor::new(&[0xFFu8][..]);
        read_class_serialization_control(&mut cur, &ctx_1010, "x.uasset").unwrap();
        assert_eq!(cur.position(), 0, "below 1011 nothing is read");
    }

    fn bool_property_then_none() -> (Vec<u8>, AssetContext) {
        let ctx = make_ctx(&["None", "bEnabled", "BoolProperty"]);
        let mut buf = Vec::new();
        // Name: bEnabled (index=1)
        buf.extend_from_slice(&1i32.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        // Type: BoolProperty (index=2)
        buf.extend_from_slice(&2i32.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        // Size: 0, ArrayIndex: 0
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        // boolVal: 1, HasPropertyGuid: 0
        buf.push(1u8);
        buf.push(0u8);
        // None terminator
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        (buf, ctx)
    }

    #[test]
    fn reads_bool_property() {
        let (buf, ctx) = bool_property_then_none();
        let export_end = buf.len() as u64;
        let props =
            read_properties(&mut Cursor::new(&buf[..]), &ctx, 0, export_end, "x.uasset").unwrap();
        assert_eq!(props.len(), 1);
        assert_eq!(props[0].name.as_ref(), "bEnabled");
        assert_eq!(props[0].value, PropertyValue::Bool(true));
    }

    #[test]
    fn stops_at_export_end() {
        let ctx = make_ctx(&["None"]);
        let buf: Vec<u8> = Vec::new();
        let props = read_properties(&mut Cursor::new(&buf[..]), &ctx, 0, 0, "x.uasset").unwrap();
        assert_eq!(props, [] as [Property; 0]);
    }

    /// One `Target: LazyObjectProperty` tag with an 8-byte body, then the
    /// None terminator. `LazyObjectProperty` has no reader, so it decodes
    /// as `PropertyValue::Unknown`.
    fn lazy_object_property_stream() -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&1i32.to_le_bytes()); // Name: Target
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&2i32.to_le_bytes()); // Type: LazyObjectProperty
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&8i32.to_le_bytes()); // Size: 8
        buf.extend_from_slice(&0i32.to_le_bytes()); // ArrayIndex
        buf.push(0u8); // HasPropertyGuid
        buf.extend_from_slice(&[0u8; 8]); // value payload
        // None terminator
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf
    }

    #[test]
    fn unknown_type_name_is_charged_to_the_derived_budget() {
        let limit = "LazyObjectProperty".len() as u64;
        let ctx = with_derived_budget(make_ctx(&["None", "Target", "LazyObjectProperty"]), limit);
        let buf = lazy_object_property_stream();
        let end = buf.len() as u64;
        let read = || read_properties(&mut Cursor::new(&buf[..]), &ctx, 0, end, "x.uasset");
        assert!(matches!(
            read().unwrap()[0].value,
            PropertyValue::Unknown { .. }
        ));
        assert_derived_budget_exceeded(read(), limit);
    }

    #[test]
    fn unknown_type_stored_as_unknown_variant() {
        let ctx = make_ctx(&["None", "Target", "LazyObjectProperty"]);
        let buf = lazy_object_property_stream();
        let export_end = buf.len() as u64;
        let props =
            read_properties(&mut Cursor::new(&buf[..]), &ctx, 0, export_end, "x.uasset").unwrap();
        assert_eq!(props.len(), 1);
        assert_eq!(props[0].name.as_ref(), "Target");
        assert!(matches!(
            props[0].value,
            PropertyValue::Unknown {
                ref type_name,
                skipped_bytes: 8
            } if type_name == "LazyObjectProperty"
        ));
    }

    /// Below `PROPERTY_TAG_SET_MAP_SUPPORT` (509) a Set/Map tag names no
    /// element types, so its value is skipped by Size and the next tag
    /// still decodes.
    #[test]
    fn set_and_map_values_below_509_skip_by_tag_size() {
        use crate::asset::property::test_utils::{
            make_ctx_with_version_and_names, write_int_property, write_none_tag, write_tag_head,
        };
        let names: Vec<_> = "None F SetProperty L MapProperty S IntProperty"
            .split(' ')
            .collect();
        let ctx = make_ctx_with_version_and_names(508, None, &names);
        let mut buf = Vec::new();
        for (name_idx, type_idx, size, body) in [
            (1, 2, 12i32, &[0i32, 1, 0x7F][..]),
            (3, 4, 16, &[0, 1, 1, 2][..]),
        ] {
            write_tag_head(&mut buf, name_idx, type_idx, size);
            buf.push(0); // HasPropertyGuid
            for word in body {
                buf.extend_from_slice(&word.to_le_bytes());
            }
        }
        write_int_property(&mut buf, 5, 6, 0x5EED);
        write_none_tag(&mut buf);
        let end = buf.len() as u64;
        let mut cur = Cursor::new(&buf[..]);
        let props = read_properties(&mut cur, &ctx, 0, end, "x.uasset").unwrap();
        let unknown = |type_name: &str, skipped_bytes| PropertyValue::Unknown {
            type_name: type_name.into(),
            skipped_bytes,
        };
        let values: Vec<_> = props.into_iter().map(|p| p.value).collect();
        let want = [
            unknown("SetProperty", 12),
            unknown("MapProperty", 16),
            PropertyValue::Int(0x5EED),
        ];
        assert_eq!(values, want);
        assert_eq!(cur.position(), end);
    }

    #[test]
    fn depth_guard_rejects_depth_over_limit() {
        let (buf, ctx) = bool_property_then_none();
        let export_end = buf.len() as u64;
        let err = read_properties(
            &mut Cursor::new(&buf[..]),
            &ctx,
            bag::MAX_PROPERTY_DEPTH + 1,
            export_end,
            "x.uasset",
        )
        .unwrap_err();
        assert!(matches!(
            err,
            PaksmithError::AssetParse {
                fault: AssetParseFault::PropertyDepthExceeded { .. },
                ..
            }
        ));
    }

    /// Cursor-mismatch invariant (Decision #5). IntProperty claims
    /// Size=8 but only 4 bytes of payload follow before the next tag.
    /// read_primitive_value consumes 4 bytes (correct for Int); the
    /// cursor check fires because actual_pos (=value_start+4) !=
    /// expected_end (=value_start+8).
    #[test]
    fn size_mismatch_after_value_read_is_rejected() {
        let ctx = make_ctx(&["None", "Foo", "IntProperty"]);
        let mut buf = Vec::new();
        buf.extend_from_slice(&1i32.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&2i32.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&8i32.to_le_bytes()); // Size: 8 (lying)
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.push(0u8);
        buf.extend_from_slice(&42i32.to_le_bytes()); // 4-byte int payload
        buf.extend_from_slice(&[0u8; 4]); // filler the reader won't consume
        buf.extend_from_slice(&0i32.to_le_bytes()); // None terminator (unreachable)
        buf.extend_from_slice(&0i32.to_le_bytes());

        let export_end = buf.len() as u64;
        let err = read_properties(&mut Cursor::new(&buf[..]), &ctx, 0, export_end, "x.uasset")
            .unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::PropertyTagSizeMismatch { .. },
                    ..
                }
            ),
            "expected PropertyTagSizeMismatch; got: {err:?}"
        );
    }

    /// Tag claims a value larger than the remaining export bytes —
    /// must be rejected before the value reader consumes bytes from
    /// the next export region. The Unknown skip path would otherwise
    /// happily `read_exact(200)` over adjacent data, leaving no
    /// detectable cursor mismatch since the cursor *would* land at
    /// the expected position (just way past where this export ended).
    #[test]
    fn tag_value_exceeding_export_end_is_rejected() {
        // names: 0=None, 1=Tags, 2=ArrayProperty, 3=IntProperty
        let ctx = make_ctx(&["None", "Tags", "ArrayProperty", "IntProperty"]);
        let mut buf = Vec::new();
        buf.extend_from_slice(&1i32.to_le_bytes()); // Name: Tags
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&2i32.to_le_bytes()); // Type: ArrayProperty
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&200i32.to_le_bytes()); // Size: 200 (lying — overruns export)
        buf.extend_from_slice(&0i32.to_le_bytes()); // ArrayIndex
        // ArrayProperty extras: InnerType
        buf.extend_from_slice(&3i32.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.push(0u8); // HasPropertyGuid
        // value_start is here; export_end set so expected_end = value_start + 200 > export_end.
        let value_start = buf.len() as u64;
        let export_end = value_start + 50;
        // Pad the buffer well past export_end so read_exact(200) would
        // happily succeed over adjacent bytes if not gated. This is
        // exactly the attack: a corrupt tag inside one export reading
        // into the next.
        buf.extend(std::iter::repeat_n(0u8, 1024));

        let err = read_properties(&mut Cursor::new(&buf[..]), &ctx, 0, export_end, "x.uasset")
            .unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::PropertyTagSizeMismatch { .. },
                    ..
                }
            ),
            "expected PropertyTagSizeMismatch (value claims past export_end); got: {err:?}"
        );
    }

    /// Regression: legitimate exports with exactly MAX_TAGS_PER_EXPORT
    /// properties followed by a None terminator + trailing padding
    /// must NOT trip the cap error. Pre-fix, the post-loop check
    /// `props.len() == MAX && pos < export_end` fired even when the
    /// loop broke on a legitimate None terminator, because trailing
    /// padding bytes left the cursor < export_end. The fix tracks an
    /// explicit `terminated` flag.
    ///
    /// ~1.18 MiB buffer like the cap-trip test.
    #[test]
    fn exactly_max_tags_with_terminator_is_accepted() {
        let ctx = make_ctx(&["None", "p", "BoolProperty"]);
        let mut buf = Vec::with_capacity(20 * (MAX_TAGS_PER_EXPORT + 1));
        for _ in 0..MAX_TAGS_PER_EXPORT {
            buf.extend_from_slice(&1i32.to_le_bytes()); // Name "p"
            buf.extend_from_slice(&0i32.to_le_bytes());
            buf.extend_from_slice(&2i32.to_le_bytes()); // Type BoolProperty
            buf.extend_from_slice(&0i32.to_le_bytes());
            buf.extend_from_slice(&0i32.to_le_bytes()); // Size 0
            buf.extend_from_slice(&0i32.to_le_bytes()); // ArrayIndex
            buf.push(0u8); // boolVal
            buf.push(0u8); // HasPropertyGuid
        }
        // None terminator + trailing padding (these padding bytes
        // are the trigger for the old false positive).
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend(std::iter::repeat_n(0u8, 32));
        let export_end = buf.len() as u64;

        let props =
            read_properties(&mut Cursor::new(&buf[..]), &ctx, 0, export_end, "x.uasset").unwrap();
        assert_eq!(props.len(), MAX_TAGS_PER_EXPORT);
    }

    /// MAX_TAGS_PER_EXPORT cap. Write MAX+1 valid-shaped 0-byte
    /// BoolProperty tags (header is 18 bytes each; no payload, no
    /// terminator). The iterator hits the count cap before encountering
    /// a None terminator → PropertyTagCountExceeded.
    ///
    /// ~1.18 MiB buffer — small enough for a unit test.
    #[test]
    fn tag_count_cap_is_rejected() {
        let ctx = make_ctx(&["None", "p", "BoolProperty"]);
        let mut buf = Vec::with_capacity(20 * (MAX_TAGS_PER_EXPORT + 1));
        for _ in 0..=MAX_TAGS_PER_EXPORT {
            buf.extend_from_slice(&1i32.to_le_bytes());
            buf.extend_from_slice(&0i32.to_le_bytes());
            buf.extend_from_slice(&2i32.to_le_bytes());
            buf.extend_from_slice(&0i32.to_le_bytes());
            buf.extend_from_slice(&0i32.to_le_bytes());
            buf.extend_from_slice(&0i32.to_le_bytes());
            buf.push(0u8);
            buf.push(0u8);
        }
        let export_end = buf.len() as u64;
        let err = read_properties(&mut Cursor::new(&buf[..]), &ctx, 0, export_end, "x.uasset")
            .unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::AssetParse {
                    fault: AssetParseFault::PropertyTagCountExceeded { .. },
                    ..
                }
            ),
            "expected PropertyTagCountExceeded; got: {err:?}"
        );
    }

    // ===== read_object_guid_tail (the UObject post-property GUID tail) =====

    #[test]
    fn object_guid_tail_absent_consumes_only_the_bool() {
        // bSerializeGuid = 0 → None, exactly 4 bytes consumed (trailing bytes
        // belong to the next segment and must NOT be read).
        let mut buf = Vec::new();
        crate::asset::wire::write_bool32(&mut buf, false).unwrap();
        buf.extend_from_slice(&[0xFF; 8]);
        let len = buf.len() as u64;
        let mut cur = Cursor::new(buf.as_slice());
        assert!(
            read_object_guid_tail(&mut cur, len, "x.uasset")
                .unwrap()
                .is_none()
        );
        assert_eq!(cur.position(), 4);
    }

    #[test]
    fn object_guid_tail_present_consumes_bool_plus_fguid() {
        // bSerializeGuid = 1 + 16-byte FGuid → Some, 20 bytes consumed.
        let mut buf = Vec::new();
        crate::asset::wire::write_bool32(&mut buf, true).unwrap();
        buf.extend_from_slice(&[0x11; 16]);
        let len = buf.len() as u64;
        let mut cur = Cursor::new(buf.as_slice());
        assert!(
            read_object_guid_tail(&mut cur, len, "x.uasset")
                .unwrap()
                .is_some()
        );
        assert_eq!(cur.position(), 20);
    }

    /// A set flag needs 16 bytes before `export_end`, wherever the buffer
    /// itself ends: CUE4Parse fails "Unexpected EOF in ObjectGuid" short of
    /// them (`UObject.cs:221-222`).
    #[test]
    fn object_guid_tail_needs_sixteen_bytes_before_export_end() {
        let mut buf = Vec::new();
        crate::asset::wire::write_bool32(&mut buf, true).unwrap();
        buf.extend_from_slice(&[0x22; 32]);
        let read = |export_end| {
            let mut cur = Cursor::new(buf.as_slice());
            (
                read_object_guid_tail(&mut cur, export_end, "x.uasset"),
                cur.position(),
            )
        };
        let (fits, pos) = read(20);
        assert_eq!(
            (fits.unwrap(), pos),
            (Some(crate::asset::guid::FGuid::from_bytes([0x22; 16])), 20)
        );
        for export_end in [19, 12] {
            let (err, _) = read(export_end);
            assert!(
                matches!(
                    err,
                    Err(PaksmithError::AssetParse {
                        fault: AssetParseFault::UnexpectedEof {
                            field: AssetWireField::ObjectGuidTail,
                        },
                        ..
                    })
                ),
                "export_end {export_end}: {err:?}"
            );
        }
    }

    #[test]
    fn object_guid_tail_non_bool_flag_errors() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&7i32.to_le_bytes()); // bSerializeGuid = 7 (non-bool)
        let mut cur = Cursor::new(buf.as_slice());
        let err = read_object_guid_tail(&mut cur, 4, "x.uasset").unwrap_err();
        assert!(matches!(
            err,
            PaksmithError::AssetParse {
                fault: AssetParseFault::InvalidBool32 {
                    field: AssetWireField::ObjectGuidTail,
                    ..
                },
                ..
            }
        ));
    }
}
