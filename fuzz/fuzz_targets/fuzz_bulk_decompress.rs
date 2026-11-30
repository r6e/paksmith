// Coverage-guided fuzzing of the bulk-data decompression path (chunked
// `FCompressedChunkInfo` framing, #644): zlib chunks, and the None, LZ4 and
// Gzip chunks a v2 header's format byte can name.
//
// What this catches:
//   - Panics / aborts from the framing parser: arbitrary bytes exercise the
//     tag/summary/chunk-table validation (truncation, negative sizes, sum
//     mismatches, overflow-checked chunk-count math) and the F1 pre-size
//     discipline (chunk table bounded by real input and consumed in place,
//     never materialized; output reserved for the smaller of
//     `compressed.len()` and `claim + 1`).
//   - Decompression bombs: a tiny compressed input claiming a huge size must
//     surface an `Err` (the `MAX_BULK_DATA_SIZE` claim cap, framing-sum
//     checks, per-chunk `take(chunk_unc + 1)` bounds for zlib and Gzip and
//     the 255-times-input bound for LZ4), never inflate unbounded.
//   - Malformed deflate streams, gzip members and LZ4 blocks in chunk
//     payloads: the decoder must return an error, not panic.
//
// This reaches `decompress_zlib` directly via the `__test_utils`
// `testing::bench::zlib_decompress` seam — far more iterations/coverage than
// driving it through a full `.pak` parse (whose `verify()` never inflates).
//
// No committed seed corpus: the harness input is a synthetic
// `[8-byte LE i64 size][compressed stream]` layout, so a raw `.zlib` file
// wouldn't be a valid input. The fuzzer starts from scratch — the reject + cap
// paths (the DoS-relevant surface) are reached on random input by construction.
//
// The nightly passes `fuzz/dicts/gzip.dict`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use paksmith_core::testing::bench::zlib_decompress;

fuzz_target!(|data: &[u8]| {
    // First 8 bytes = the wire-claimed decompressed size (`ElementCount`, an
    // attacker-controlled `i64`); the remainder is the compressed stream. This
    // is the exact split `decompress_zlib` sees: a claimed length plus bytes
    // that may or may not inflate to it.
    if data.len() < 8 {
        return;
    }
    let expected = i64::from_le_bytes(data[..8].try_into().expect("8 bytes"));
    let _ = zlib_decompress(&data[8..], expected);
});
