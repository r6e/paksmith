//! A fake `OodleLZ_Decompress` that records its arguments and touches
//! neither buffer.

use std::cell::Cell;
use std::ffi::c_void;

use super::Entry;

/// The 14 arguments of one call to [`decompress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Call {
    pub(crate) comp_buf: *const u8,
    pub(crate) comp_buf_size: usize,
    pub(crate) raw_buf: *mut u8,
    pub(crate) raw_len: usize,
    pub(crate) fuzz_safe: u32,
    pub(crate) check_crc: u32,
    pub(crate) verbosity: u32,
    pub(crate) dec_buf_base: *mut c_void,
    pub(crate) dec_buf_size: usize,
    pub(crate) fp_callback: *mut c_void,
    pub(crate) callback_user_data: *mut c_void,
    pub(crate) decoder_memory: *mut c_void,
    pub(crate) decoder_memory_size: usize,
    pub(crate) thread_phase: u32,
}

/// What [`decompress`] returns.
pub(crate) const RECORDED_RESULT: isize = 0x5EED;

thread_local! {
    static LAST_CALL: Cell<Option<Call>> = const { Cell::new(None) };
}

/// Records its arguments for [`take_last_call`] and returns
/// [`RECORDED_RESULT`]. Its body has no panicking path (it records through
/// `try_with`), as it must: a panic out of an `extern "system"` fn aborts.
pub(crate) extern "system" fn decompress(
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
    let call = Call {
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
    };
    let _ = LAST_CALL.try_with(|last| last.set(Some(call)));
    RECORDED_RESULT
}

/// The arguments of this thread's last call to [`decompress`], clearing
/// them.
pub(crate) fn take_last_call() -> Option<Call> {
    LAST_CALL.take()
}

/// An [`Entry`] that calls [`decompress`].
pub(crate) fn entry() -> Entry {
    Entry(decompress)
}
