//! Where an export's root property block comes from (#1081): the tagged
//! `FPropertyTag` stream, or an unversioned body that a `.usmap` class
//! schema drives.

use std::io::Cursor;
use std::sync::Arc;

use crate::asset::AssetContext;
use crate::asset::property::Property;
use crate::asset::property::unversioned::{UsmapView, read_unversioned_properties};

/// How an export's property block is serialized, with what decoding it
/// needs.
pub(crate) enum PropertySource<'s, 'u> {
    /// A `None`-terminated `FPropertyTag` stream.
    Tagged,
    /// A `PKG_UnversionedProperties` body: an `FUnversionedHeader`, then the
    /// values of the class-schema slots it marks.
    Unversioned {
        /// The package read's usmap view.
        view: &'s mut UsmapView<'u>,
        /// The export's class, whose schema the header indexes.
        class_name: &'s Arc<str>,
    },
}

impl PropertySource<'_, '_> {
    /// Read the property block that opens an export root, from `cur` over
    /// the export's bytes.
    ///
    /// Tagged: the UE5 >= 1011 class-serialization control byte, then tags
    /// up to `None`. Unversioned: the header and its values, with no control
    /// byte; CUE4Parse reads that byte only for tagged bodies
    /// (`UObject.cs:117-125` against `:404-414`).
    ///
    /// # Errors
    /// Whatever the tagged or unversioned property reader returns.
    pub(crate) fn read_root_properties(
        &mut self,
        cur: &mut Cursor<&[u8]>,
        ctx: &AssetContext,
        asset_path: &str,
    ) -> crate::Result<Vec<Property>> {
        match self {
            Self::Tagged => {
                let export_end = cur.get_ref().len() as u64;
                super::read_class_serialization_control(cur, ctx, asset_path)?;
                super::read_properties(cur, ctx, 0, export_end, asset_path)
            }
            Self::Unversioned { view, class_name } => {
                let schema = view.class_properties(class_name, asset_path)?;
                read_unversioned_properties(cur, class_name, schema, view, ctx, asset_path, 0)
            }
        }
    }

    /// Read the head every typed export reader starts with: the root
    /// property block ([`Self::read_root_properties`]), then the object-GUID
    /// tail ([`super::read_object_guid_tail`]), whose GUID no reader keeps.
    /// CUE4Parse reads that tail after either kind of block, except for a
    /// class default object (`UObject.cs:215-226`).
    ///
    /// # Errors
    /// Whatever [`Self::read_root_properties`] or the GUID-tail read returns.
    pub(crate) fn read_export_head(
        &mut self,
        cur: &mut Cursor<&[u8]>,
        ctx: &AssetContext,
        asset_path: &str,
    ) -> crate::Result<Vec<Property>> {
        let props = self.read_root_properties(cur, ctx, asset_path)?;
        if !ctx.class_default_object {
            let export_end = cur.get_ref().len() as u64;
            let _object_guid = super::read_object_guid_tail(cur, export_end, asset_path)?;
        }
        Ok(props)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::asset::mappings::{ClassSchema, MappedProperty, MappedPropertyType, Usmap};
    use crate::asset::property::test_utils::{
        make_ctx_with_version_and_names, write_fname, write_none_tag, write_tag_head,
    };
    use crate::asset::property::{
        PropertyValue, read_class_serialization_control, read_properties,
    };

    /// An `IntProperty` `Score = 7` tag, then `None`: legacy, legacy with
    /// the 1011 extension byte, and the 1012 type-tree shape.
    fn int_bodies() -> [Vec<u8>; 3] {
        let tag = |legacy: bool, extension: bool| {
            let mut buf = Vec::new();
            if legacy {
                write_tag_head(&mut buf, 1, 2, 4);
                buf.extend_from_slice(if extension { &[0, 0] } else { &[0] });
            } else {
                write_fname(&mut buf, 1, 0);
                write_fname(&mut buf, 2, 0); // type tree node: IntProperty
                buf.extend_from_slice(&[0, 0, 0, 0, 4, 0, 0, 0, 0]); // inner 0, Size 4, flags
            }
            buf.extend_from_slice(&7i32.to_le_bytes());
            write_none_tag(&mut buf);
            buf
        };
        [tag(true, false), tag(true, true), tag(false, false)]
    }

    type Reader<'a> = &'a dyn Fn(&mut Cursor<&[u8]>) -> crate::Result<Vec<Property>>;

    /// The tagged arm reads exactly what export roots read before the seam:
    /// the control byte, then `read_properties` at depth 0 over the export.
    #[test]
    fn tagged_root_matches_the_legacy_inline_sequence() {
        let mut bodies = vec![vec![0u8; 8]];
        bodies.extend(int_bodies());
        let controls: [&[u8]; 4] = [&[], &[0x00], &[0x02, 0x07], &[0x01]];
        for ue5 in [None, Some(1010), Some(1011), Some(1012)] {
            let ctx = make_ctx_with_version_and_names(522, ue5, &["None", "Score", "IntProperty"]);
            let legacy = |cur: &mut Cursor<&[u8]>| {
                let end = cur.get_ref().len() as u64;
                read_class_serialization_control(cur, &ctx, "x")?;
                read_properties(cur, &ctx, 0, end, "x")
            };
            let mut decoded = 0;
            for control in controls {
                for body in &bodies {
                    let bytes = [control, body, &[0xEE; 4]].concat();
                    let run = |read: Reader<'_>| {
                        let mut cur = Cursor::new(bytes.as_slice());
                        (read(&mut cur).map_err(|e| e.to_string()), cur.position())
                    };
                    let got =
                        run(&|cur| PropertySource::Tagged.read_root_properties(cur, &ctx, "x"));
                    assert_eq!(got, run(&legacy), "ue5 {ue5:?}, bytes {bytes:02x?}");
                    decoded += usize::from(matches!(&got.0, Ok(props) if !props.is_empty()));
                }
            }
            assert!(decoded > 0, "ue5 {ue5:?}: no cell decoded a property");
        }
    }

    /// A usmap whose class `C` has one `IntProperty` slot `P`.
    fn one_int_usmap() -> Usmap {
        let class = ClassSchema {
            name: "C".to_string(),
            super_type: None,
            prop_count: 1,
            properties: vec![MappedProperty {
                name: Arc::from("P"),
                schema_index: 0,
                array_index: 0,
                prop_type: MappedPropertyType::Int32,
            }],
        };
        Usmap::from_parts(HashMap::from([("C".to_string(), class)]), HashMap::new())
            .expect("from_parts")
    }

    /// An unversioned body for [`one_int_usmap`]'s `C`: one fragment (skip 0,
    /// last, one value), then `P = 42`, then `suffix`.
    fn one_int_body(suffix: &[u8]) -> Vec<u8> {
        [&0x0300u16.to_le_bytes()[..], &42i32.to_le_bytes(), suffix].concat()
    }

    /// The unversioned arm reads the header at byte 0 even where tagged
    /// roots carry a control byte, then the values the schema names.
    #[test]
    fn unversioned_root_reads_header_at_byte_zero_at_1012() {
        let usmap = one_int_usmap();
        let ctx = make_ctx_with_version_and_names(522, Some(1012), &["None"]);
        let bytes = one_int_body(&[0xEE; 4]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = PropertySource::Unversioned {
            view: &mut UsmapView::new(&usmap),
            class_name: &Arc::from("C"),
        }
        .read_root_properties(&mut cur, &ctx, "x")
        .unwrap();
        assert_eq!(cur.position(), 6);
        assert_eq!(props.len(), 1);
        assert_eq!(
            (props[0].name(), &props[0].value),
            ("P", &PropertyValue::Int(42))
        );
    }

    /// Both arms leave the cursor past the object-GUID tail, a set flag and
    /// its 16-byte GUID, after their property block.
    #[test]
    fn export_head_reads_guid_tail_after_each_arm() {
        let usmap = one_int_usmap();
        let ctx = make_ctx_with_version_and_names(522, Some(1011), &["None"]);
        let tail = [&1i32.to_le_bytes()[..], &[0x11; 16], &[0xEE; 4]].concat();
        let tagged = [&[0x02u8, 0x07][..], &[0; 8], &tail].concat();
        let mut cur = Cursor::new(tagged.as_slice());
        let props = PropertySource::Tagged
            .read_export_head(&mut cur, &ctx, "x")
            .unwrap();
        assert_eq!((props.len(), cur.position()), (0, 30));

        let unversioned = one_int_body(&tail);
        let mut cur = Cursor::new(unversioned.as_slice());
        let props = PropertySource::Unversioned {
            view: &mut UsmapView::new(&usmap),
            class_name: &Arc::from("C"),
        }
        .read_export_head(&mut cur, &ctx, "x")
        .unwrap();
        assert_eq!((props.len(), cur.position()), (1, 26));
    }
}
