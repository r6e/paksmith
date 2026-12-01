//! Phase 3b bulk-data decompression benchmark.
//!
//! Zlib decompression is the highest-*volume* byte path in the bulk resolver
//! (every compressed mip/buffer flows through it). Decompresses an 8 MiB
//! semi-compressible payload (engine chunked `FCompressedChunkInfo` framing,
//! 64 × 128 KiB chunks) via the `__test_utils` `zlib_decompress` accessor,
//! reporting throughput over the decompressed bytes.
//!
//! Crafted shapes from #846 time the decoder's cost on untrusted records,
//! reporting throughput per chunk or per block: a flood of empty chunks
//! whose streams each hold one fixed-Huffman block, ending in a corrupt
//! chunk; the same flood with stored blocks; and one chunk of empty
//! fixed-Huffman blocks, or of empty dynamic-Huffman blocks.
//!
//! Two 8 MiB v2 records of 128 KiB LZ4 chunks time the LZ4 chunk decode:
//! one of about a million short sequences, most of them two literals and a
//! six-byte match, and one of noise in which lz4_flex finds no match, each
//! chunk one literal run.

#![allow(unused_results, missing_docs)]

use std::hint::black_box;

use criterion::{Criterion, SamplingMode, Throughput, criterion_group, criterion_main};
use paksmith_bench::{PADDED_BLOCKS, PADDING_GROUPS};
use paksmith_core::testing::bench::{
    FOUR_EMPTY_DYNAMIC_BLOCKS, FOUR_EMPTY_FIXED_BLOCKS, compress_framed_with, lz4_block,
    zlib_compress_framed, zlib_decompress, zlib_framing, zlib_padded_stream, zlib_stream,
};

const UNCOMPRESSED: usize = 8 * 1024 * 1024;

/// The next state of a deterministic xorshift32 noise source.
fn xorshift(s: &mut u32) -> u32 {
    *s ^= *s << 13;
    *s ^= *s >> 17;
    *s ^= *s << 5;
    *s
}

/// `len` noise bytes, each masked to `mask`.
fn noise(len: usize, mask: u8) -> Vec<u8> {
    let mut s: u32 = 0x1234_5678;
    (0..len)
        .map(|_| xorshift(&mut s).to_le_bytes()[0] & mask)
        .collect()
}

fn make_payload() -> (Vec<u8>, i64) {
    // Semi-compressible: deterministic xorshift noise masked to 6 bits, so the
    // stream is neither trivially compressible nor incompressible — representative
    // of a cooked-texture mip.
    let compressed = zlib_compress_framed(&noise(UNCOMPRESSED, 0x3F));
    (compressed, i64::try_from(UNCOMPRESSED).expect("fits i64"))
}

fn bulk_decompress_zlib_8mib(c: &mut Criterion) {
    let (compressed, expected) = make_payload();
    let mut group = c.benchmark_group("bulk_decompress_zlib_8mib");
    group.throughput(Throughput::Bytes(
        u64::try_from(UNCOMPRESSED).expect("fits u64"),
    ));
    group.bench_function("decompress", |b| {
        b.iter(|| {
            let out = zlib_decompress(black_box(&compressed), expected).expect("zlib_decompress");
            black_box(out);
        });
    });
    group.finish();
}

const CHUNK_128K: i64 = 131_072;
const FLOOD_CHUNKS: usize = 16_384;

/// `ARCHIVE_V2_HEADER_TAG`, whose record carries a compression-format byte.
const V2_TAG: i64 = 0x2222_2222_9E2A_83C1;
/// The v2 compression-format byte for LZ4.
const FORMAT_LZ4: u8 = 5;
/// A v2 record's tag record, format byte and summary record.
const V2_HEADER_BYTES: usize = 16 + 1 + 16;
/// One chunk-table row.
const TABLE_ROW_BYTES: usize = 16;

/// `payload` in a v2 record of 128 KiB LZ4 chunks.
fn lz4_framed(payload: &[u8]) -> Vec<u8> {
    let chunk = usize::try_from(CHUNK_128K).expect("fits usize");
    compress_framed_with(
        payload,
        chunk,
        (V2_TAG, CHUNK_128K),
        Some(FORMAT_LZ4),
        lz4_block,
    )
}

/// The size of [`lz4_framed`]'s record over `payload` when each chunk is
/// one literal run: a token, the 255-continued bytes extending its literal
/// count past 15, and the literals.
fn literal_run_framed_len(payload: &[u8]) -> usize {
    let chunk = usize::try_from(CHUNK_128K).expect("fits usize");
    let chunks: usize = payload
        .chunks(chunk)
        .map(|c| TABLE_ROW_BYTES + 1 + (c.len() - 15) / 255 + 1 + c.len())
        .sum();
    V2_HEADER_BYTES + chunks
}

/// Times decoding `payload`'s v2 LZ4 record, whose size `framed_size`
/// checks, reporting throughput over the decompressed bytes.
fn lz4_group(c: &mut Criterion, name: &str, payload: &[u8], framed_size: impl Fn(usize) -> bool) {
    let framed = lz4_framed(payload);
    assert!(framed_size(framed.len()), "{name}: {} bytes", framed.len());
    let expected = i64::try_from(payload.len()).expect("fits i64");
    let out = zlib_decompress(&framed, expected).expect("lz4 record");
    assert_eq!(out, payload, "{name}");
    let mut group = c.benchmark_group(name);
    group.throughput(Throughput::Bytes(
        u64::try_from(payload.len()).expect("fits u64"),
    ));
    group.bench_function("decompress", |b| {
        b.iter(|| black_box(zlib_decompress(black_box(&framed), expected)));
    });
    group.finish();
}

/// Each 8 bytes are two noise bytes and then one of 16 six-byte words, so
/// lz4_flex encodes most of them as one sequence of two literals and a
/// match, about 5 bytes each.
fn bulk_decompress_lz4_sequence_dense_8mib(c: &mut Criterion) {
    let pool = noise(96, 0xFF);
    let words: Vec<&[u8]> = pool.chunks(6).collect();
    let mut s: u32 = 0x9E37_79B9;
    let payload: Vec<u8> = (0..UNCOMPRESSED / 8)
        .flat_map(|_| {
            let [a, b, pick, _] = xorshift(&mut s).to_le_bytes();
            [&[a, b][..], words[usize::from(pick % 16)]].concat()
        })
        .collect();
    lz4_group(
        c,
        "bulk_decompress_lz4_sequence_dense_8mib",
        &payload,
        |len| (UNCOMPRESSED / 2..UNCOMPRESSED * 3 / 4).contains(&len),
    );
}

/// Noise in which lz4_flex finds no match, so each chunk is one literal run.
fn bulk_decompress_lz4_literal_heavy_8mib(c: &mut Criterion) {
    let payload = noise(UNCOMPRESSED, 0xFF);
    let one_run_each = literal_run_framed_len(&payload);
    lz4_group(
        c,
        "bulk_decompress_lz4_literal_heavy_8mib",
        &payload,
        |len| len == one_run_each,
    );
}

/// A framing at 128 KiB chunks over `table` and its `streams`, whose summary
/// claims `claim` uncompressed bytes.
fn framing(table: &[(i64, i64)], streams: &[u8], claim: i64) -> Vec<u8> {
    let tag = i64::from(paksmith_core::asset::version::PACKAGE_FILE_TAG);
    let total_comp = table.iter().map(|&(c, _)| c).sum();
    zlib_framing((tag, CHUNK_128K), None, (total_comp, claim), table, streams)
}

/// Times one decode of `framed` against `claim`, reporting `elements` per run.
fn time_decode(c: &mut Criterion, name: &str, elements: usize, framed: &[u8], claim: i64) {
    let mut group = c.benchmark_group(name);
    // Flat: every sample runs the same number of these slow iterations.
    group.sampling_mode(SamplingMode::Flat);
    group.sample_size(20);
    group.throughput(Throughput::Elements(elements as u64));
    group.bench_function("decompress", |b| {
        b.iter(|| black_box(zlib_decompress(black_box(framed), claim)));
    });
    group.finish();
}

/// `FLOOD_CHUNKS` chunks: the first `FLOOD_CHUNKS - 1` are `empty`, claiming
/// 0 bytes, and the last is 8 bytes of 0xFF claiming the rest, so every run
/// decodes the empty chunks and then fails at the last.
fn flood_group(c: &mut Criterion, name: &str, empty: &[u8]) {
    let empty_chunks = FLOOD_CHUNKS - 1;
    let len = i64::try_from(empty.len()).expect("fits i64");
    let claim = i64::try_from(empty_chunks).expect("fits i64") * CHUNK_128K + 1;
    let mut table = vec![(len, 0); empty_chunks];
    table.push((8, claim));
    let mut streams = empty.repeat(empty_chunks);
    streams.extend_from_slice(&[0xFF; 8]);
    let framed = framing(&table, &streams, claim);
    let last = format!("chunk {empty_chunks}:");
    let err = zlib_decompress(&framed, claim).expect_err("last chunk is corrupt");
    assert!(err.to_string().contains(&last), "{err}");
    time_decode(c, name, FLOOD_CHUNKS, &framed, claim);
}

/// Each empty chunk is an 8-byte stream holding one fixed-Huffman block.
fn bulk_decompress_zlib_chunk_flood(c: &mut Criterion) {
    let empty = zlib_stream(&[]);
    assert_eq!(empty.len(), 8);
    flood_group(c, "bulk_decompress_zlib_chunk_flood", &empty);
}

/// Each empty chunk is an 11-byte stream holding one stored block, which
/// builds no Huffman table.
fn bulk_decompress_zlib_stored_chunk_flood(c: &mut Criterion) {
    let empty = [
        0x78, 0x01, 0x01, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01,
    ];
    flood_group(c, "bulk_decompress_zlib_stored_chunk_flood", &empty);
}

/// One chunk claiming 1 byte, whose stream decodes to b"B" after
/// `PADDING_GROUPS` copies of `padding`, four empty blocks each.
fn padded_chunk_group(c: &mut Criterion, name: &str, padding: &[u8]) {
    let stream = zlib_padded_stream(padding, PADDING_GROUPS);
    let len = i64::try_from(stream.len()).expect("fits i64");
    let framed = framing(&[(len, 1)], &stream, 1);
    assert_eq!(zlib_decompress(&framed, 1).expect("padded stream"), b"B");
    time_decode(c, name, PADDED_BLOCKS, &framed, 1);
}

fn bulk_decompress_zlib_empty_fixed_blocks(c: &mut Criterion) {
    padded_chunk_group(
        c,
        "bulk_decompress_zlib_empty_fixed_blocks",
        &FOUR_EMPTY_FIXED_BLOCKS,
    );
}

fn bulk_decompress_zlib_empty_dynamic_blocks(c: &mut Criterion) {
    padded_chunk_group(
        c,
        "bulk_decompress_zlib_empty_dynamic_blocks",
        &FOUR_EMPTY_DYNAMIC_BLOCKS,
    );
}

criterion_group!(
    benches,
    bulk_decompress_zlib_8mib,
    bulk_decompress_zlib_chunk_flood,
    bulk_decompress_zlib_stored_chunk_flood,
    bulk_decompress_zlib_empty_fixed_blocks,
    bulk_decompress_zlib_empty_dynamic_blocks,
    bulk_decompress_lz4_sequence_dense_8mib,
    bulk_decompress_lz4_literal_heavy_8mib
);
criterion_main!(benches);
