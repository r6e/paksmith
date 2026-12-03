//! A fake `OodleLZ_Decompress` that answers according to the first byte of
//! its source. It names nothing outside this file but `std`, so that a test
//! stub library can include this file as its export.

use std::ffi::c_void;
use std::slice;

const WRONG_FIXED_ARGUMENT: isize = -2;
const UNREPRESENTABLE: isize = -3;
const XOR_KEY: u8 = 0x5A;

/// The slack length. It must equal the crate's `SLACK_LEN`, which this file cannot name.
pub(crate) const SLACK_LEN: usize = 64;

/// Returns -2 if any fixed argument is not Decision 7's. Otherwise answers
/// by the source's first byte, and only `X`, `W` and `V` write:
/// - `X`: if exactly `raw_len` bytes follow, writes each XOR 0x5A and
///   returns `raw_len`; otherwise writes nothing and returns 0;
/// - `W`: flips (bitwise NOT) each byte from `raw_len` through `k` bytes
///   past it, where `k` is the source's second byte, and returns `raw_len`;
/// - `V`: makes the same flips and returns 0;
/// - `S`: returns `raw_len - 1`;
/// - `L`: returns `raw_len + 1`;
/// - `N`: returns `-raw_len`;
/// - `Z`, any other byte or an empty source: returns 0.
///
/// `W` and `V` write nothing and return 0 when there is no second byte or
/// `k` is not below [`SLACK_LEN`]. A result that does not fit in an `isize`,
/// or a flip offset that does not fit in a `usize`, is returned as -3.
///
/// # Safety
///
/// `comp_buf` is null, or valid for reads of `comp_buf_size` initialised
/// bytes that nothing writes during the call. `raw_buf` is valid for reads
/// and writes of `raw_len + SLACK_LEN` initialised bytes that nothing else
/// accesses during the call. The two ranges do not overlap.
pub(crate) unsafe extern "system" fn decompress(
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
    let fixed = fuzz_safe == 1
        && check_crc == 0
        && verbosity == 0
        && dec_buf_base.is_null()
        && dec_buf_size == 0
        && fp_callback.is_null()
        && callback_user_data.is_null()
        && decoder_memory.is_null()
        && decoder_memory_size == 0
        && thread_phase == 3;
    if !fixed {
        return WRONG_FIXED_ARGUMENT;
    }
    let src = if comp_buf.is_null() {
        &[]
    } else {
        // SAFETY: `comp_buf` is not null, so the caller guarantees it is valid
        // for reads of `comp_buf_size` initialised bytes that nothing writes
        // during the call; this fn writes only `raw_buf`, whose range does not
        // overlap it.
        unsafe { slice::from_raw_parts(comp_buf, comp_buf_size) }
    };
    match src.split_first() {
        Some((b'X', payload)) => {
            if payload.len() != raw_len {
                return 0;
            }
            for (offset, byte) in payload.iter().enumerate() {
                // SAFETY: `offset < payload.len() == raw_len`, and by this
                // fn's `# Safety` `raw_buf` is valid for reads and writes of
                // `raw_len + SLACK_LEN` initialised bytes that nothing else
                // accesses during the call.
                unsafe { raw_buf.add(offset).write(byte ^ XOR_KEY) };
            }
            raw_len_plus(raw_len, 0)
        }
        Some((first @ (b'W' | b'V'), rest)) => {
            let Some(&k) = rest.first() else {
                return 0;
            };
            let k = usize::from(k);
            if k >= SLACK_LEN {
                return 0;
            }
            let Some(last) = raw_len.checked_add(k) else {
                return UNREPRESENTABLE;
            };
            // SAFETY: `k < SLACK_LEN`, so every offset in `raw_len..=last` is
            // below `raw_len + SLACK_LEN`, and by this fn's `# Safety`
            // `raw_buf` is valid for reads and writes of that many initialised
            // bytes, which nothing else accesses during the call.
            unsafe {
                for offset in raw_len..=last {
                    let byte = raw_buf.add(offset);
                    byte.write(!byte.read());
                }
            }
            if *first == b'W' {
                raw_len_plus(raw_len, 0)
            } else {
                0
            }
        }
        Some((b'S', _)) => raw_len_plus(raw_len, -1),
        Some((b'L', _)) => raw_len_plus(raw_len, 1),
        Some((b'N', _)) => isize::try_from(raw_len)
            .ok()
            .and_then(isize::checked_neg)
            .unwrap_or(UNREPRESENTABLE),
        _ => 0,
    }
}

fn raw_len_plus(raw_len: usize, delta: isize) -> isize {
    isize::try_from(raw_len)
        .ok()
        .and_then(|n| n.checked_add(delta))
        .unwrap_or(UNREPRESENTABLE)
}
