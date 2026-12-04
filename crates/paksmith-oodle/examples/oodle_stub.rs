//! The test stub ADR 0001's Verification table names: marker.rs's protocol,
//! exported as `OodleLZ_Decompress` from a real dynamic library, so that the
//! crate's tests load it through the OS loader. It is not Oodle, and it
//! decodes no Oodle data.

#![allow(
    unsafe_code,
    reason = "ADR 0001, Decision 2: the [[example]] test stub"
)]

use std::ffi::c_void;

#[path = "../src/ffi/marker.rs"]
mod marker;

/// `OodleLZ_Decompress` for the stub: forwards every argument to
/// `marker::decompress`.
///
/// # Safety
///
/// The caller declares this fn with exactly this signature and the
/// `"system"` ABI, and its arguments meet `marker::decompress`'s
/// `# Safety`.
// SAFETY: nothing else in this library defines `OodleLZ_Decompress`. The
// name is the real Oodle export's, and a test process loads several copies
// of this stub, but `Decoder::load` opens each with RTLD_LOCAL (on Windows
// every module keeps its own exports) and resolves the name only through
// that handle, so no copy interposes on another or on a real Oodle.
#[unsafe(export_name = "OodleLZ_Decompress")]
pub unsafe extern "system" fn decompress(
    comp_buf: *const u8,
    comp_buf_size: usize,
    raw_buf: *mut u8,
    raw_len: usize,
    fuzz_safe: u32,
    check_crc: u32,
    verbosity: u32,
    dec_buf_base: *mut c_void,
    dec_buf_size: usize,
    fp_callback: *mut c_void,
    callback_user_data: *mut c_void,
    decoder_memory: *mut c_void,
    decoder_memory_size: usize,
    thread_phase: u32,
) -> isize {
    // SAFETY: this fn's caller meets its `# Safety`, which is
    // `marker::decompress`'s.
    unsafe {
        marker::decompress(
            comp_buf,
            comp_buf_size,
            raw_buf,
            raw_len,
            fuzz_safe,
            check_crc,
            verbosity,
            dec_buf_base,
            dec_buf_size,
            fp_callback,
            callback_user_data,
            decoder_memory,
            decoder_memory_size,
            thread_phase,
        )
    }
}
