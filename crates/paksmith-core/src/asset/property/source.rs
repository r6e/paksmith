//! Where an export's root property block comes from (#1081): the tagged
//! `FPropertyTag` stream, or an unversioned body that a `.usmap` class
//! schema drives.

use std::io::Cursor;
use std::sync::Arc;

use crate::asset::AssetContext;
use crate::asset::property::Property;
use crate::asset::property::unversioned::{
    UsmapView, read_unversioned_fallback, read_unversioned_root,
};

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
                super::read_class_serialization_control(cur, ctx, asset_path)?;
                super::read_properties(cur, ctx, 0, export_end(cur), asset_path)
            }
            Self::Unversioned { view, class_name } => {
                let block = read_unversioned_root(cur, class_name, view, ctx, asset_path)?;
                Ok(block.into_prefix(ctx, asset_path, class_name))
            }
        }
    }

    /// Read the head every typed export reader starts with: the root
    /// property block ([`Self::read_root_properties`]), then the object-GUID
    /// tail ([`super::read_object_guid_tail`]), whose GUID no reader keeps.
    /// CUE4Parse reads that tail after either kind of block, except for a
    /// class default object (`UObject.cs:215-226`). An unversioned block
    /// must be whole: a typed reader has no use for a prefix.
    ///
    /// # Errors
    /// Whatever [`Self::read_root_properties`] or the GUID-tail read returns,
    /// and the fault that stopped an unversioned walk.
    pub(crate) fn read_export_head(
        &mut self,
        cur: &mut Cursor<&[u8]>,
        ctx: &AssetContext,
        asset_path: &str,
    ) -> crate::Result<Vec<Property>> {
        let props = match self {
            Self::Tagged => self.read_root_properties(cur, ctx, asset_path)?,
            Self::Unversioned { view, class_name } => {
                read_unversioned_root(cur, class_name, view, ctx, asset_path)?
                    .into_complete(asset_path)?
            }
        };
        if !ctx.class_default_object {
            let _object_guid = super::read_object_guid_tail(cur, export_end(cur), asset_path)?;
        }
        Ok(props)
    }

    /// Read an `FStructFallback` body of the struct `struct_name` that the
    /// export's own fields hold past its head, in the export's encoding, at
    /// `depth`.
    ///
    /// Tagged: tags up to `None`. Unversioned: a header, then the values of
    /// `struct_name`'s `.usmap` schema it marks; CUE4Parse reads such a body
    /// unversioned whenever the package's properties are.
    ///
    /// # Errors
    /// Whatever the tagged property reader returns, or
    /// [`read_unversioned_fallback`]'s faults.
    pub(crate) fn read_struct_fallback(
        &mut self,
        cur: &mut Cursor<&[u8]>,
        struct_name: &Arc<str>,
        ctx: &AssetContext,
        asset_path: &str,
        depth: usize,
    ) -> crate::Result<Vec<Property>> {
        match self {
            Self::Tagged => super::read_properties(cur, ctx, depth, export_end(cur), asset_path),
            Self::Unversioned { view, .. } => {
                read_unversioned_fallback(cur, struct_name, view, ctx, asset_path, depth)
            }
        }
    }
}

/// The end of the export `cur` reads, which bounds its tagged reads.
fn export_end(cur: &Cursor<&[u8]>) -> u64 {
    cur.get_ref().len() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asset::mappings::{MappedPropertyType, Usmap};
    use crate::asset::property::test_utils::{
        make_ctx_with_version_and_names, usmap_of, write_fname, write_none_tag, write_tag_head,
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
        usmap_of(&[("C", &[("P", 0, MappedPropertyType::Int32)])])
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

    /// A struct-fallback body nested in an export reads as tags up to
    /// `None`, or as an unversioned header and values the
    /// struct's own `.usmap` schema lays out; with no schema, a header
    /// with values fails the read.
    #[test]
    fn struct_fallback_reads_each_arm() {
        let ctx = make_ctx_with_version_and_names(522, None, &["None", "Score", "IntProperty"]);
        let tagged = [&int_bodies()[0][..], &[0xEE; 4]].concat();
        let mut cur = Cursor::new(tagged.as_slice());
        let props = PropertySource::Tagged
            .read_struct_fallback(&mut cur, &Arc::from("C"), &ctx, "x", 1)
            .unwrap();
        assert_eq!(
            (props[0].name(), &props[0].value, cur.position()),
            ("Score", &PropertyValue::Int(7), tagged.len() as u64 - 4)
        );
        assert_eq!(props.len(), 1);

        let usmap = one_int_usmap();
        let mut view = UsmapView::new(&usmap);
        let class_name = Arc::from("Other");
        let mut source = PropertySource::Unversioned {
            view: &mut view,
            class_name: &class_name,
        };
        let bytes = one_int_body(&[0xEE; 4]);
        let mut cur = Cursor::new(bytes.as_slice());
        let props = source
            .read_struct_fallback(&mut cur, &Arc::from("C"), &ctx, "x", 1)
            .unwrap();
        assert_eq!(cur.position(), 6);
        assert_eq!(props.len(), 1);
        assert_eq!(
            (props[0].name(), &props[0].value),
            ("P", &PropertyValue::Int(42))
        );

        let mut cur = Cursor::new(bytes.as_slice());
        let err = source
            .read_struct_fallback(&mut cur, &Arc::from("Missing"), &ctx, "x", 1)
            .unwrap_err();
        assert!(
            matches!(
                &err,
                crate::PaksmithError::AssetParse {
                    fault: crate::error::AssetParseFault::UnversionedSchemaMissing { class_name },
                    ..
                } if class_name == "Missing"
            ),
            "{err:?}"
        );
    }

    /// Each arm reads a struct-fallback body at the depth it is given: one
    /// at [`MAX_PROPERTY_DEPTH`] reads, one past it fails.
    #[test]
    fn struct_fallback_reads_at_the_given_depth() {
        use crate::asset::property::bag::MAX_PROPERTY_DEPTH;

        let ctx = make_ctx_with_version_and_names(522, None, &["None", "Score", "IntProperty"]);
        let usmap = one_int_usmap();
        let mut view = UsmapView::new(&usmap);
        let class_name = Arc::from("C");
        let tagged = int_bodies()[0].clone();
        let unversioned = one_int_body(&[]);
        let mut sources = [
            (PropertySource::Tagged, tagged),
            (
                PropertySource::Unversioned {
                    view: &mut view,
                    class_name: &class_name,
                },
                unversioned,
            ),
        ];
        for (source, bytes) in &mut sources {
            let mut read = |depth| {
                let mut cur = Cursor::new(bytes.as_slice());
                source.read_struct_fallback(&mut cur, &class_name, &ctx, "x", depth)
            };
            assert_eq!(read(MAX_PROPERTY_DEPTH).unwrap().len(), 1);
            let err = read(MAX_PROPERTY_DEPTH + 1).unwrap_err();
            assert!(
                matches!(
                    &err,
                    crate::PaksmithError::AssetParse {
                        fault: crate::error::AssetParseFault::PropertyDepthExceeded { .. },
                        ..
                    }
                ),
                "{err:?}"
            );
        }
    }

    /// Typed readers get no partial tree: a walk stopped at a type the
    /// decoder lacks fails the export head, where the generic root read
    /// keeps the prefix.
    #[test]
    fn export_head_refuses_a_stopped_unversioned_walk() {
        use MappedPropertyType::{Int32, Unknown};
        let slots = [
            ("Health", 0, Int32),
            ("Gear", 1, Unknown(6)),
            ("After", 2, Int32),
        ];
        let usmap = usmap_of(&[("C", &slots)]);
        let ctx = make_ctx_with_version_and_names(522, None, &["None"]);
        let tail = [&1i32.to_le_bytes()[..], &[0x11; 16]].concat();
        let bytes = [&0x0700u16.to_le_bytes()[..], &7i32.to_le_bytes(), &tail].concat();
        let class_name = Arc::from("C");
        let mut source = PropertySource::Unversioned {
            view: &mut UsmapView::new(&usmap),
            class_name: &class_name,
        };

        let props = source
            .read_root_properties(&mut Cursor::new(bytes.as_slice()), &ctx, "x")
            .unwrap();
        assert_eq!(
            (props.len(), props[0].name(), &props[0].value),
            (1, "Health", &PropertyValue::Int(7))
        );
        let err = source
            .read_export_head(&mut Cursor::new(bytes.as_slice()), &ctx, "x")
            .unwrap_err();
        assert!(
            matches!(
                err,
                crate::PaksmithError::AssetParse {
                    fault: crate::error::AssetParseFault::UnversionedTypeNotSupported {
                        type_byte: 6,
                        ..
                    },
                    ..
                }
            ),
            "{err:?}"
        );
    }
}
