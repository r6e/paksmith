//! `__test_utils`-gated accessors and builders for the `paksmith-bench`
//! Phase 3 benchmark suite.
//!
//! The bench crate is external, so it cannot reach the crate-internal hot
//! functions (`decode_mip`, `decompress_zlib`) or struct-literal the
//! `#[non_exhaustive]` asset types. These thin wrappers expose the hot paths
//! through public types (strings + byte vecs) and synthesize realistic large
//! inputs. Same pattern/precedent as [`crate::export::max_audio_decoded_bytes`]
//! and [`super::gltf_fixtures`].
//!
//! The builders use deliberately MINIMAL per-vertex/per-cell arithmetic
//! (`f64::from(i)` + constants, not formulas): the benches measure throughput,
//! not values, so the emitted attribute values are arbitrary filler — keeping
//! the arithmetic minimal keeps the builders simple and their contract
//! (structural: counts, in-range indices, non-degenerate) pinnable by the tests
//! below. The few structural expressions that do matter (`n - n % 3`, `n / 3`,
//! `n - 1`) are asserted there.
//!
//! **Stability:** `__test_utils` only — not a downstream API.

use crate::asset::bulk_data::decompress_zlib;
use crate::asset::exports::mesh::section::MeshSection;
use crate::asset::exports::texture::pixel_format::{PixelFormat, decode_mip, encoded_len};
use crate::asset::property::primitives::{Property, PropertyValue};
use crate::asset::structs::bounds::FBoxSphereBounds;
use crate::asset::structs::color::FColor;
use crate::asset::structs::quat::FQuat;
use crate::asset::structs::transform::FTransform;
use crate::asset::structs::vector::{FVector, FVector2D, FVector4};
use crate::asset::{
    Asset, BoneInfo, BoneWeights, DataTableData, DataTableRow, ReferenceSkeleton, SkelMeshSection,
    SkeletalMeshData, SkeletalMeshLod, StaticMeshData, StaticMeshLod, StaticMeshRenderData,
};

/// A unit normal + a unit +X tangent, constant across every vertex (the
/// per-vertex conversion work is value-independent).
const UNIT_NORMAL: FVector = FVector {
    x: 1.0,
    y: 0.0,
    z: 0.0,
};
const UNIT_TANGENT: FVector4 = FVector4 {
    x: 1.0,
    y: 0.0,
    z: 0.0,
    w: 1.0,
};

/// Decode one texture mip to RGBA8 and return the pixel bytes. Resolves
/// `format_name` (`"PF_BC7"`, `"PF_DXT1"`, …) via `PixelFormat::from_name`,
/// then runs the crate-internal `decode_mip`. `encoded` must be the correctly
/// sized block buffer for `width`×`height` in that format (the caller sizes it).
/// Isolates the per-block decode hot path from the surrounding parse + PNG encode.
///
/// `is_normal_map` is pinned to `false`: the BC + linear decoders ignore it, and
/// the ASTC path it gates (blue/Z reconstruction) is excluded from the fuzz
/// target on the libfuzzer-abort grounds documented there.
///
/// # Errors
/// Propagates `decode_mip` errors (unsupported format, short encoded buffer).
pub fn decode_texture_mip(
    format_name: &str,
    encoded: &[u8],
    width: u32,
    height: u32,
) -> crate::Result<Vec<u8>> {
    let format = PixelFormat::from_name(format_name);
    Ok(decode_mip(&format, encoded, width, height, false, "bench")?.rgba)
}

/// Decompress a chunked-framed zlib bulk payload (engine
/// `FCompressedChunkInfo` framing, see #644) to `expected_size`
/// bytes. Isolates the decompression hot path (the highest-volume
/// byte path in the resolver). Build valid inputs with
/// [`zlib_compress_framed`].
///
/// # Errors
/// Propagates `decompress_zlib` errors (framing violations, size
/// mismatch, corrupt stream).
pub fn zlib_decompress(compressed: &[u8], expected_size: i64) -> crate::Result<Vec<u8>> {
    decompress_zlib(compressed, expected_size, "bench")
}

/// Compress `payload` into the engine's chunked `FCompressedChunkInfo`
/// framing (v1 header, 128 KiB chunks) — the writer-side counterpart
/// of [`zlib_decompress`], so benches and tests can synthesize valid
/// compressed bulk payloads.
///
/// # Panics
/// Panics if `payload` exceeds `i64::MAX` bytes (impossible for a
/// bench/test input).
#[must_use]
pub fn zlib_compress_framed(payload: &[u8]) -> Vec<u8> {
    const CHUNK: usize = 131_072; // LOADING_COMPRESSION_CHUNK_SIZE

    let chunk_size = i64::try_from(CHUNK).expect("128 KiB fits i64");
    let tag = (
        i64::from(crate::asset::version::PACKAGE_FILE_TAG),
        chunk_size,
    );
    zlib_compress_framed_with(payload, CHUNK, tag, None)
}

/// Compress `payload` into the chunked framing at `split` bytes per chunk,
/// writing the tag record `tag` and the v2 compression-format byte
/// `format_byte` verbatim and deriving the summary and chunk table from
/// the real sizes. A `tag` chunk size other than `split` lets a test
/// claim a chunking other than the one used.
///
/// # Panics
/// Panics if `payload` exceeds `i64::MAX` bytes (impossible for a
/// bench/test input).
#[must_use]
pub fn zlib_compress_framed_with(
    payload: &[u8],
    split: usize,
    tag: (i64, i64),
    format_byte: Option<u8>,
) -> Vec<u8> {
    compress_framed_with(payload, split, tag, format_byte, zlib_stream)
}

/// [`zlib_compress_framed_with`], with each chunk encoded by `encode`
/// instead of as a zlib stream.
///
/// # Panics
/// Panics if `payload` exceeds `i64::MAX` bytes (impossible for a
/// bench/test input).
#[must_use]
pub fn compress_framed_with(
    payload: &[u8],
    split: usize,
    tag: (i64, i64),
    format_byte: Option<u8>,
    encode: impl Fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let as_i64 = |n: usize| i64::try_from(n).expect("bench payload fits i64");
    let mut table = Vec::new();
    let mut streams = Vec::new();
    for chunk in payload.chunks(split.max(1)) {
        let stream = encode(chunk);
        table.push((as_i64(stream.len()), as_i64(chunk.len())));
        streams.extend_from_slice(&stream);
    }
    let summary = (as_i64(streams.len()), as_i64(payload.len()));
    zlib_framing(tag, format_byte, summary, &table, &streams)
}

/// The engine's chunked `FCompressedChunkInfo` framing from its parts,
/// each written verbatim: the tag record (tag, chunk size), the v2
/// compression-format byte, the summary record (compressed,
/// uncompressed), the chunk table and the chunk streams. Nothing is
/// checked, so tests can pass inconsistent values.
#[must_use]
pub fn zlib_framing(
    tag: (i64, i64),
    format_byte: Option<u8>,
    summary: (i64, i64),
    table: &[(i64, i64)],
    streams: &[u8],
) -> Vec<u8> {
    fn push_info(out: &mut Vec<u8>, (compressed, uncompressed): (i64, i64)) {
        out.extend_from_slice(&compressed.to_le_bytes());
        out.extend_from_slice(&uncompressed.to_le_bytes());
    }

    let mut out = Vec::new();
    push_info(&mut out, tag);
    out.extend(format_byte);
    push_info(&mut out, summary);
    for &entry in table {
        push_info(&mut out, entry);
    }
    out.extend_from_slice(streams);
    out
}

/// One zlib stream over `payload` at the default level: a pak compression
/// block, or one chunk of [`zlib_compress_framed`].
///
/// # Panics
/// Never: writing to an in-memory `Vec` cannot fail.
#[must_use]
pub fn zlib_stream(payload: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload).expect("in-memory zlib write");
    enc.finish().expect("in-memory zlib finish")
}

/// One zstd frame over `payload` at the default level whose header records
/// no content size, even for an empty payload: a pak compression block in
/// the shape repak writes.
///
/// # Panics
/// Never: writing to an in-memory `Vec` cannot fail.
#[must_use]
pub fn zstd_stream(payload: &[u8]) -> Vec<u8> {
    use std::io::Write;

    let mut enc = zstd::stream::Encoder::new(Vec::new(), zstd::DEFAULT_COMPRESSION_LEVEL)
        .expect("in-memory zstd encoder");
    enc.include_contentsize(false)
        .expect("in-memory zstd parameter");
    enc.write_all(payload).expect("in-memory zstd write");
    enc.finish().expect("in-memory zstd finish")
}

/// A pre-v1 zstd frame under `magic` holding `payload` in one raw block:
/// v0.2 has no frame header byte, v0.4 has one.
///
/// # Panics
/// If `payload` is longer than 255 bytes.
#[must_use]
pub fn zstd_legacy_frame(magic: u32, header: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut frame = magic.to_le_bytes().to_vec();
    frame.extend_from_slice(header);
    frame.extend_from_slice(&[0x40, 0, u8::try_from(payload.len()).unwrap()]);
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&[0xC0, 0, 0]);
    frame
}

/// One gzip member over `payload` at the default level: a pak compression
/// block.
///
/// # Panics
/// Never: writing to an in-memory `Vec` cannot fail.
#[must_use]
pub fn gzip_stream(payload: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload).expect("in-memory gzip write");
    enc.finish().expect("in-memory gzip finish")
}

/// One raw LZ4 block over `payload`, with no size prefix: a pak
/// compression block, or one LZ4 chunk of a v2 bulk record.
#[must_use]
pub fn lz4_block(payload: &[u8]) -> Vec<u8> {
    lz4_flex::block::compress(payload)
}

/// One empty non-final stored block (BFINAL 0, BTYPE 00, LEN 0, NLEN !0),
/// a padding group for [`zlib_padded_stream`].
pub const EMPTY_STORED_BLOCK: [u8; 5] = [0x00, 0x00, 0x00, 0xFF, 0xFF];

/// Four empty non-final fixed-Huffman blocks (each BFINAL 0, BTYPE 01, then
/// the 7-bit end-of-block code), 40 bits ending byte-aligned: a padding
/// group for [`zlib_padded_stream`].
pub const FOUR_EMPTY_FIXED_BLOCKS: [u8; 5] = [0x02, 0x08, 0x20, 0x80, 0x00];

/// Four empty non-final dynamic-Huffman blocks, 90 bits each, ending
/// byte-aligned: a padding group for [`zlib_padded_stream`]. Each block's
/// literal/length code holds only end-of-block and its distance code only
/// distance code 0, each 1 bit long. RFC 1951 §3.2.7 describes that
/// one-code form only for distances; zlib, miniz and zlib-rs accept it for
/// both.
pub const FOUR_EMPTY_DYNAMIC_BLOCKS: [u8; 45] = [
    0x04, 0xC0, 0x81, 0x00, 0x00, 0x00, 0x00, 0x00, 0x90, 0xFF, 0x6B, 0x10, 0x00, 0x07, 0x02, 0x00,
    0x00, 0x00, 0x00, 0x40, 0xFE, 0xAF, 0x41, 0x00, 0x1C, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF9,
    0xBF, 0x06, 0x01, 0x70, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE4, 0xFF, 0x1A,
];

/// A zlib stream that decodes to b"B" after `groups` copies of `padding`,
/// a byte-aligned run of empty non-final blocks: a zlib header, the
/// padding, then a final stored block holding b"B" and its Adler-32.
#[must_use]
pub fn zlib_padded_stream(padding: &[u8], groups: usize) -> Vec<u8> {
    let (header, stored_b) = STORED_STREAM_B.split_at(2);
    [header, &padding.repeat(groups), stored_b].concat()
}

/// A zlib stream holding b"B" in one final stored block: the stream
/// [`zlib_padded_stream`] builds with no padding.
pub const STORED_STREAM_B: [u8; 12] = [
    0x78, 0x01, 0x01, 0x01, 0x00, 0xFE, 0xFF, 0x42, 0x00, 0x43, 0x00, 0x43,
];

/// A zlib header that asks for a preset dictionary (FDICT) and ends there.
/// flate2 fails it as a corrupt stream on its miniz backend, which rejects
/// the header, and as an incomplete one on zlib-rs, which waits for the
/// dictionary's id; with the id, zlib-rs would ask for the dictionary,
/// which flate2 also fails as corrupt. A crate in the build that enables
/// another flate2 backend switches paksmith's decoders with it.
pub const PRESET_DICTIONARY_HEADER: [u8; 2] = [0x78, 0xBB];

/// A shared-history probe: 131,072 bytes cycling through 1..=251, then an
/// 11-byte zlib stream whose one match copies the 3 bytes 32 KiB before
/// its start, with the Adler-32 of the probe's bytes there. A decoder
/// that kept the first stream's window accepts the second stream; a
/// fresh one does not.
#[must_use]
pub fn shared_history_probe() -> (Vec<u8>, [u8; 11]) {
    let first = (1..=251u8).cycle().take(131_072).collect();
    // Zlib header, a final fixed-Huffman block holding one match of
    // length 3 at distance 32,768, then the Adler-32 trailer.
    let second = [
        0x78, 0x01, 0x03, 0xDE, 0xFF, 0x0F, 0x00, 0x03, 0xDF, 0x01, 0xF0,
    ];
    (first, second)
}

/// A zlib stream that yields b"0123456789A" from a non-final stored block,
/// then holds `empty_blocks` empty non-final stored blocks, then a block of
/// the reserved type 3 at byte `18 + 5 * empty_blocks`. A decoder that
/// buffers 32 KiB of input at a time (flate2's `read::ZlibDecoder`) returns
/// the 11 bytes before it reaches a bad block past its first 32 KiB.
#[must_use]
pub fn zlib_stream_corrupt_after(empty_blocks: usize) -> Vec<u8> {
    let mut stream = vec![0x78, 0x01, 0x00, 0x0B, 0x00, 0xF4, 0xFF];
    stream.extend_from_slice(b"0123456789A");
    stream.extend_from_slice(&EMPTY_STORED_BLOCK.repeat(empty_blocks));
    stream.push(0x06);
    stream
}

/// The exact encoded byte length `decode_mip` requires for `format_name` at
/// `width`×`height` — the value a fuzz/bench harness must size its `encoded`
/// buffer to so `decode_mip` reaches the decoder instead of bouncing off its
/// `TextureMipSizeMismatch` length check. `None` for an unknown format or on
/// `u64`/`usize` overflow.
#[must_use]
pub fn texture_encoded_len(format_name: &str, width: u32, height: u32) -> Option<usize> {
    let format = PixelFormat::from_name(format_name);
    encoded_len(&format, width, height).and_then(|n| usize::try_from(n).ok())
}

/// Transcode a cooked audio payload to PCM-WAV bytes through the untrusted
/// header parsers. `vorbis = true` routes the Vorbis decoder (symphonia);
/// `false` routes the ADPCM/WAV decoder. Returns `Ok(None)` when the codec
/// declines the buffer (e.g. unrecognized container), `Ok(Some(_))` on a
/// successful decode. Isolates the audio-decode hot path for the fuzz harness.
///
/// # Errors
/// Propagates the transcoder's errors (malformed container, decode failure).
pub fn transcode_audio(buf: &[u8], vorbis: bool) -> crate::Result<Option<Vec<u8>>> {
    if vorbis {
        crate::export::transcode_vorbis_to_pcm(buf)
    } else {
        crate::export::transcode_adpcm_to_pcm(buf)
    }
}

/// Build a cooked `UStaticMesh` with one LOD of `num_vertices` vertices carrying
/// the full attribute set (positions + normals + tangents + UV0 + colors) and a
/// triangle-soup index buffer (`num_vertices / 3` triangles). Drives
/// `GltfStaticMeshHandler::export`'s per-vertex lowering hot path.
///
/// `num_vertices` is rounded down to a multiple of 3 so every index references a
/// valid vertex.
///
/// # Panics
/// Panics if `num_vertices < 3` (a mesh needs at least one triangle; the bench
/// callers pass hundreds of thousands).
#[must_use]
pub fn large_static_mesh(num_vertices: u32) -> Asset {
    assert!(num_vertices >= 3, "large_static_mesh needs >= 3 vertices");
    let n = num_vertices - (num_vertices % 3);
    let mut positions = Vec::with_capacity(n as usize);
    let mut normals = Vec::with_capacity(n as usize);
    let mut tangents = Vec::with_capacity(n as usize);
    let mut uv0 = Vec::with_capacity(n as usize);
    let mut colors = Vec::with_capacity(n as usize);
    for i in 0..n {
        // Distinct, non-degenerate positions along +X; the per-vertex conversion
        // cost is identical regardless of the coordinate values.
        positions.push(FVector {
            x: f64::from(i),
            y: 1.0,
            z: 2.0,
        });
        normals.push(UNIT_NORMAL);
        tangents.push(UNIT_TANGENT);
        uv0.push(FVector2D { x: 0.0, y: 0.0 });
        #[allow(clippy::cast_possible_truncation)] // arbitrary filler color
        colors.push(FColor {
            r: i as u8,
            g: 128,
            b: 0,
            a: 255,
        });
    }
    let indices: Vec<u32> = (0..n).collect(); // triangle soup, every index < n
    let section = MeshSection {
        material_index: 0,
        first_index: 0,
        #[allow(clippy::cast_possible_wrap)]
        num_triangles: (n / 3) as i32,
        min_vertex_index: 0,
        #[allow(clippy::cast_possible_wrap)]
        max_vertex_index: (n - 1) as i32,
        enable_collision: false,
        cast_shadow: false,
        force_opaque: false,
        visible_in_ray_tracing: false,
        affect_distance_field_lighting: false,
    };
    let mut lod = StaticMeshLod::with_sections(vec![section]);
    lod.positions = positions;
    lod.normals = normals;
    lod.tangents = tangents;
    lod.uvs = [Some(uv0), None, None, None];
    lod.num_tex_coords = 1;
    lod.colors = Some(colors);
    lod.indices = indices;
    let render = StaticMeshRenderData {
        lods: vec![lod],
        bounds: FBoxSphereBounds {
            origin: FVector {
                x: 0.0,
                y: 0.0,
                z: 0.0,
            },
            box_extent: FVector {
                x: f64::from(n),
                y: 1.0,
                z: 2.0,
            },
            sphere_radius: f64::from(n),
        },
        lods_share_static_lighting: false,
        screen_sizes: Vec::new(),
    };
    let mut data = StaticMeshData::empty();
    data.cooked = true;
    data.render_data = Some(render);
    Asset::StaticMesh(data)
}

/// Build a cooked `USkeletalMesh` with one LOD of `num_vertices` vertices, each
/// with 4 bone influences, skinned to a `num_bones`-bone skeleton (a root plus
/// `num_bones - 1` direct children; one section whose bone map covers every
/// bone). Drives `GltfSkeletalMeshHandler::export`'s per-vertex skin-attribute
/// build: the owning-section lookup + bone-map remap + weight renormalization +
/// JOINTS_0/WEIGHTS_0 packing.
///
/// # Panics
/// Panics if `num_vertices < 3` or `num_bones < 4` (each vertex carries 4
/// influences, so the skeleton needs at least 4 bones).
#[must_use]
pub fn large_skeletal_mesh(num_vertices: u32, num_bones: u16) -> Asset {
    assert!(num_vertices >= 3, "large_skeletal_mesh needs >= 3 vertices");
    assert!(num_bones >= 4, "large_skeletal_mesh needs >= 4 bones");
    let n = num_vertices - (num_vertices % 3);
    // Bone 0 is the root; every other bone is a direct child of the root.
    let bones = (0..num_bones)
        .map(|i| BoneInfo {
            name: format!("bone{i}"),
            parent_index: if i == 0 { -1 } else { 0 },
        })
        .collect();
    let bind_pose = (0..num_bones)
        .map(|i| FTransform {
            rotation: FQuat {
                x: 0.0,
                y: 0.0,
                z: 0.0,
                w: 1.0,
            },
            translation: FVector {
                x: f64::from(i),
                y: 0.0,
                z: 0.0,
            },
            scale_3d: FVector {
                x: 1.0,
                y: 1.0,
                z: 1.0,
            },
        })
        .collect();
    let skeleton = ReferenceSkeleton { bones, bind_pose };
    // Section-local bone map = identity over every bone.
    let bone_map: Vec<u16> = (0..num_bones).collect();
    let mut positions = Vec::with_capacity(n as usize);
    for i in 0..n {
        positions.push(FVector {
            x: f64::from(i),
            y: 1.0,
            z: 2.0,
        });
    }
    // Constant 4 influences (section-local bones 0..=3, valid since num_bones>=4)
    // with weights summing to 255. The per-vertex remap + renormalization runs
    // identically for every vertex.
    let bone_indices = vec![[0u16, 1, 2, 3, 0, 0, 0, 0]; n as usize];
    let weights = vec![[64u8, 64, 64, 63, 0, 0, 0, 0]; n as usize];
    let indices: Vec<u32> = (0..n).collect();
    #[allow(clippy::cast_possible_wrap)]
    let section = SkelMeshSection {
        num_triangles: (n / 3) as i32,
        num_vertices: n as i32,
        bone_map,
        ..SkelMeshSection::default()
    };
    let lod = SkeletalMeshLod {
        sections: vec![section],
        positions,
        indices,
        bone_indices,
        bone_weights: BoneWeights::U8(weights),
        ..SkeletalMeshLod::default()
    };
    let mut data = SkeletalMeshData::empty();
    data.cooked = true;
    data.skeleton = skeleton;
    data.lods = vec![lod];
    Asset::SkeletalMesh(data)
}

/// Build a `UDataTable` with `rows` rows each carrying `cols` `Float` columns
/// sharing one schema (`"Col0".."Col{cols-1}"`). Each column name is one
/// allocation shared by every row, as a package's name table shares it.
#[must_use]
pub fn large_data_table(rows: usize, cols: usize) -> Asset {
    let col_names: Vec<std::sync::Arc<str>> = (0..cols)
        .map(|c| std::sync::Arc::from(format!("Col{c}")))
        .collect();
    let mut table_rows = Vec::with_capacity(rows);
    for r in 0..rows {
        let properties = col_names
            .iter()
            .enumerate()
            .map(|(c, name)| Property {
                name: std::sync::Arc::clone(name),
                array_index: 0,
                guid: None,
                #[allow(clippy::cast_precision_loss)] // arbitrary filler value
                value: PropertyValue::Float(c as f32),
            })
            .collect();
        table_rows.push(DataTableRow {
            name: format!("Row{r}"),
            properties,
        });
    }
    let mut data = DataTableData::empty();
    data.row_struct = "BenchRow".to_string();
    data.rows = table_rows;
    Asset::DataTable(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The probe's second stream ends with the Adler-32 of the 3 bytes it
    /// copies from 32 KiB back, so it decodes only against the first
    /// stream's window.
    #[test]
    fn shared_history_probe_checksums_the_bytes_it_reaches_back_to() {
        let (first, second) = shared_history_probe();
        let leaked = zlib_stream(&first[first.len() - 32_768..][..3]);
        assert_eq!(second[7..], leaked[leaked.len() - 4..]);
    }

    /// Each of the group's four 90-bit blocks opens with BFINAL 0, BTYPE 10.
    #[test]
    fn four_empty_dynamic_blocks_open_four_dynamic_blocks() {
        let bit = |i: usize| (FOUR_EMPTY_DYNAMIC_BLOCKS[i / 8] >> (i % 8)) & 1;
        for start in [0, 90, 180, 270] {
            let header = bit(start) | (bit(start + 1) << 1) | (bit(start + 2) << 2);
            assert_eq!(header, 0b100, "block at bit {start}");
        }
    }

    /// A valid RFC 1950 §2.2 header apart from FDICT (CM 8, CINFO 7, FCHECK
    /// valid), so only FDICT separates the backends: miniz rejects it, while
    /// zlib-rs reads on for the dictionary's id.
    #[test]
    fn preset_dictionary_header_is_valid_apart_from_fdict() {
        let [cmf, flg] = PRESET_DICTIONARY_HEADER;
        assert_eq!((cmf & 0x0F, cmf >> 4, flg & 0x20), (8, 7, 0x20));
        assert_eq!(((u16::from(cmf) << 8) | u16::from(flg)) % 31, 0);
    }

    /// The reserved-type block is the stream's last byte, at `18 + 5 * n`.
    #[test]
    fn zlib_stream_corrupt_after_ends_with_its_bad_block() {
        let stream = zlib_stream_corrupt_after(2);
        assert_eq!((stream.len(), stream[28]), (29, 0x06));
    }

    #[test]
    fn decode_texture_mip_returns_rgba_for_a_bc1_block() {
        // 4×4 = one BC1 block (8 bytes) → 4·4·4 = 64 RGBA bytes. Kills the
        // body-replacement mutants (Ok(vec![]) / Ok(vec![0]) / Ok(vec![1])).
        let out = decode_texture_mip("PF_DXT1", &[0u8; 8], 4, 4).expect("bc1 decode");
        assert_eq!(out.len(), 64, "4x4 RGBA8 = 64 bytes");
    }

    #[test]
    fn zlib_decompress_round_trips() {
        // 300 KiB → three 128 KiB-boundary chunks through the framed
        // writer; the parser recovering the exact bytes pins the
        // writer's field layout (tag, summary, table, streams) and
        // the multi-chunk decode path together.
        let original: Vec<u8> = (0..300 * 1024u32).map(|i| (i % 251) as u8).collect();
        let framed = zlib_compress_framed(&original);
        let expected = i64::try_from(original.len()).expect("len fits i64");
        let out = zlib_decompress(&framed, expected).expect("decompress");
        assert_eq!(out, original, "decompress recovers the original bytes");
    }

    #[test]
    fn zlib_stream_decodes_to_its_payload() {
        use std::io::Read;
        let payload = b"paksmith zlib stream ".repeat(8);
        let stream = zlib_stream(&payload);
        let mut out = Vec::new();
        let _ = flate2::read::ZlibDecoder::new(stream.as_slice())
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, payload);
        assert_eq!(
            stream[..2],
            [0x78, 0x9C],
            "zlib header for the default level"
        );
    }

    #[test]
    fn zstd_stream_decodes_to_its_payload_and_records_no_content_size() {
        for payload in [Vec::new(), b"paksmith zstd stream ".repeat(8)] {
            let stream = zstd_stream(&payload);
            let len = payload.len();
            assert_eq!(
                zstd::stream::decode_all(stream.as_slice()).unwrap(),
                payload
            );
            let content_size = zstd::zstd_safe::get_frame_content_size(&stream);
            assert!(
                matches!(content_size, Ok(None)),
                "{len} bytes: {content_size:?}"
            );
        }
    }

    #[test]
    fn gzip_stream_decodes_to_its_payload() {
        use std::io::Read;
        let payload = b"paksmith gzip stream ".repeat(8);
        let stream = gzip_stream(&payload);
        let mut out = Vec::new();
        let _ = flate2::read::GzDecoder::new(stream.as_slice())
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, payload);
    }

    #[test]
    fn lz4_block_decodes_to_its_payload() {
        let payload = b"paksmith lz4 block ".repeat(8);
        let block = lz4_block(&payload);
        assert_eq!(
            lz4_flex::block::decompress(&block, payload.len()).unwrap(),
            payload
        );
    }

    #[test]
    fn zlib_compress_framed_layout_anchor() {
        // Field pin for the framed writer's hardcoded header: tag
        // record = PACKAGE_FILE_TAG + 128 KiB chunk size, summary =
        // (total compressed, payload length), little-endian i64s.
        let framed = zlib_compress_framed(&[0x42; 4]);
        assert_eq!(
            &framed[..16],
            &[
                0xC1, 0x83, 0x2A, 0x9E, 0x00, 0x00, 0x00, 0x00, // PACKAGE_FILE_TAG
                0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, // 131072
            ],
            "tag record hex anchor"
        );
        let stream_len = framed.len() - 48; // tag + summary + 1 table entry
        let mut expected_info = Vec::new();
        expected_info.extend_from_slice(&i64::try_from(stream_len).unwrap().to_le_bytes());
        expected_info.extend_from_slice(&4i64.to_le_bytes());
        assert_eq!(&framed[16..32], &expected_info[..], "summary record");
        assert_eq!(&framed[32..48], &expected_info[..], "chunk table entry");
    }

    #[test]
    fn texture_encoded_len_matches_block_sizes() {
        // BC1 (PF_DXT1): one 4×4 block = 8 bytes; BC3 (PF_DXT5): 16 bytes.
        // These are exactly the lengths `decode_mip` validates against, so the
        // seam must agree (a wrong value would make the fuzz target never reach
        // the decoder).
        assert_eq!(texture_encoded_len("PF_DXT1", 4, 4), Some(8));
        assert_eq!(texture_encoded_len("PF_DXT5", 4, 4), Some(16));
        // The seam's length is the exact size `decode_mip` accepts: a buffer of
        // `texture_encoded_len` bytes decodes (no `TextureMipSizeMismatch`).
        let len = texture_encoded_len("PF_DXT1", 8, 8).expect("bc1 8x8 len");
        let rgba = decode_texture_mip("PF_DXT1", &vec![0u8; len], 8, 8).expect("exact-len decodes");
        assert_eq!(rgba.len(), 8 * 8 * 4, "8x8 RGBA8");
        // Unknown format → None (no decoder, no size).
        assert_eq!(texture_encoded_len("PF_NoSuchFormat", 4, 4), None);
    }

    #[test]
    fn transcode_audio_declines_garbage_without_panic() {
        // Neither branch may panic on attacker bytes; an unrecognized container
        // declines with Ok(None) (ADPCM/WAV) or surfaces an Err — never a crash.
        assert!(matches!(transcode_audio(&[], false), Ok(None)));
        assert!(matches!(
            transcode_audio(b"not a riff wav", false),
            Ok(None)
        ));
        // Vorbis branch on garbage: Ok(None)/Err, must not panic.
        let _ = transcode_audio(b"not an ogg stream", true);
    }

    #[test]
    fn transcode_audio_routes_on_the_vorbis_flag() {
        // Real fixtures decode only through their matching branch: the ADPCM
        // WAV via `vorbis = false`, the Vorbis OGG via `vorbis = true`. The
        // cross-fed cases do NOT yield `Some` (a WAV isn't Ogg-Vorbis; an OGG
        // isn't a RIFF/WAV), so a `vorbis`-selector branch swap flips a `Some`
        // into a non-`Some` and fails an assertion — pinning the routing.
        const ADPCM_WAV: &[u8] = include_bytes!("../export/testdata/adpcm_ima_mono.wav");
        const VORBIS_OGG: &[u8] = include_bytes!("../export/testdata/vorbis_stereo.ogg");
        assert!(matches!(transcode_audio(ADPCM_WAV, false), Ok(Some(_))));
        assert!(!matches!(transcode_audio(ADPCM_WAV, true), Ok(Some(_))));
        assert!(matches!(transcode_audio(VORBIS_OGG, true), Ok(Some(_))));
        assert!(!matches!(transcode_audio(VORBIS_OGG, false), Ok(Some(_))));
    }

    /// Pin the static builder's structural contract. The `n = num_vertices -
    /// num_vertices % 3`, `n / 3`, and `n - 1` expressions are the only ones that
    /// matter; `301` exercises the `% 3` round-down (→ 300) so the count
    /// assertions kill the `-`/`%`/`/` mutants.
    #[test]
    fn large_static_mesh_structural_contract() {
        let Asset::StaticMesh(d) = large_static_mesh(301) else {
            panic!("expected StaticMesh");
        };
        let lod = &d.render_data.expect("render data").lods[0];
        assert_eq!(lod.positions.len(), 300, "301 rounds down to 300 vertices");
        assert_eq!(lod.indices.len(), 300, "one index per vertex");
        assert_eq!(lod.normals.len(), 300);
        assert_eq!(lod.tangents.len(), 300);
        assert_eq!(lod.colors.as_ref().map(Vec::len), Some(300));
        assert_eq!(lod.uvs[0].as_ref().map(Vec::len), Some(300));
        assert_eq!(lod.num_tex_coords, 1);
        // Every index references a valid vertex (the OOB guard must not drop it).
        assert!(
            lod.indices
                .iter()
                .all(|&i| (i as usize) < lod.positions.len())
        );
        // colors[5].r = 5 (i as u8) pins the color cast.
        assert_eq!(lod.colors.as_ref().expect("colors")[5].r, 5);
        let sec = &lod.sections[0];
        assert_eq!(sec.num_triangles, 100, "300 / 3 = 100 triangles");
        assert_eq!(sec.max_vertex_index, 299, "n - 1");
        assert_eq!(sec.first_index, 0);
    }

    #[test]
    fn large_skeletal_mesh_structural_contract() {
        let Asset::SkeletalMesh(d) = large_skeletal_mesh(301, 8) else {
            panic!("expected SkeletalMesh");
        };
        assert_eq!(d.skeleton.bones.len(), 8, "8 bones");
        assert_eq!(d.skeleton.bind_pose.len(), 8, "one bind transform per bone");
        // Root parents to -1, every other bone to 0.
        assert_eq!(d.skeleton.bones[0].parent_index, -1);
        assert_eq!(d.skeleton.bones[7].parent_index, 0);
        let lod = &d.lods[0];
        assert_eq!(lod.positions.len(), 300, "301 rounds down to 300");
        assert_eq!(lod.indices.len(), 300);
        assert_eq!(lod.bone_indices.len(), 300);
        // Influences reference valid section-local bones.
        assert_eq!(lod.bone_indices[0], [0u16, 1, 2, 3, 0, 0, 0, 0]);
        // Weights are set (not left to the LOD default) and sum to 255 so
        // renormalization runs. Pins the `bone_weights` field assignment.
        match &lod.bone_weights {
            BoneWeights::U8(w) => {
                assert_eq!(w.len(), 300, "one weight set per vertex");
                assert_eq!(w[0], [64u8, 64, 64, 63, 0, 0, 0, 0]);
            }
            other => panic!("expected U8 weights, got {other:?}"),
        }
        let sec = &lod.sections[0];
        assert_eq!(sec.num_triangles, 100, "300 / 3");
        assert_eq!(sec.num_vertices, 300);
        assert_eq!(sec.bone_map, (0..8u16).collect::<Vec<_>>());
    }

    #[test]
    fn large_data_table_structural_contract() {
        let Asset::DataTable(d) = large_data_table(4, 3) else {
            panic!("expected DataTable");
        };
        assert_eq!(d.rows.len(), 4, "4 rows");
        assert_eq!(d.row_struct, "BenchRow");
        for row in &d.rows {
            assert_eq!(row.properties.len(), 3, "3 columns per row");
        }
        assert_eq!(d.rows[0].properties[0].name(), "Col0");
        assert_eq!(d.rows[0].properties[2].name(), "Col2");
        assert!(
            std::sync::Arc::ptr_eq(&d.rows[0].properties[1].name, &d.rows[3].properties[1].name),
            "rows share a column's name allocation"
        );
        // Cell value is the column index as f32.
        assert!(matches!(
            d.rows[0].properties[2].value,
            PropertyValue::Float(v) if (v - 2.0).abs() < f32::EPSILON
        ));
    }
}
