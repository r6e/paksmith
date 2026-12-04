//! The boundary to a user-supplied Oodle library (ADR 0001, Decisions 2 and 7).

#[cfg(unix)]
use std::ffi::c_int;
use std::ffi::c_void;
use std::mem::ManuallyDrop;
use std::ptr;

#[cfg(unix)]
use libloading::os::unix::{RTLD_LOCAL, RTLD_NOW};

use crate::error::load_failed;
use crate::{LoadError, VerifiedCopy};

/// `OodleLZ_Decompress` with the 14 parameters repak and Oodle.NET both
/// declare, `extern "system"` as repak declares it (ADR 0001, Decision 7).
/// The three slots repak types as `u64` are pointers, as in Oodle.NET.
type DecompressFn = unsafe extern "system" fn(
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
) -> isize;

const FUZZ_SAFE_YES: u32 = 1;
const CHECK_CRC_NO: u32 = 0;
const VERBOSITY_NONE: u32 = 0;
const THREAD_PHASE_UNTHREADED: u32 = 3;

/// The export paksmith resolves, NUL-terminated so that libloading need not
/// allocate a C string.
const SYMBOL: &[u8] = b"OodleLZ_Decompress\0";

/// ADR 0001 Decision 4's flags.
#[cfg(unix)]
const LOAD_FLAGS: c_int = RTLD_NOW | RTLD_LOCAL;

/// ADR 0001 Decision 4's flags,
/// `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`.
// A literal: cargo-mutants runs on Linux, where an operator here would be
// compiled out and its mutants would pass untested.
#[cfg(windows)]
const LOAD_FLAGS: u32 = 0x0000_0900;

/// Bytes of slack that [`Decoder::decompress`](crate::Decoder::decompress)
/// needs after a block's decoded length: ADR 0001 Decision 7's canary slack.
/// How much slack a real Oodle library needs is an open question in the ADR.
pub const SLACK_LEN: usize = 64;

/// An `OodleLZ_Decompress` that stays callable for the rest of the process.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Entry(DecompressFn);

impl Entry {
    /// Loads `copy` with ADR 0001 Decision 4's flags and resolves
    /// `OodleLZ_Decompress` from it. A library that loads is never unloaded,
    /// even when this returns an error (Decision 6).
    pub(crate) fn open(copy: &VerifiedCopy) -> Result<Self, LoadError> {
        let path = copy.path();
        // SAFETY: loading runs the library's initialisers, and its termination
        // routines may run at process exit and, on Windows, inside the load
        // when its DllMain refuses the attach; libloading leaves the soundness
        // of both to the caller. `copy`'s bytes hashed, through the handle it
        // still holds, to the digest the copy is named for (ADR 0001,
        // Decision 5). `copy.path()` is absolute and, on Unix, contains no `$`
        // (`CopyDir::new` refuses both), so glibc's dlopen expands no token in
        // it. Running that code is the trust Threat model (a) describes for a
        // library's initialisers, and nothing here can vet it. paksmith never
        // unloads the library (Decision 6). Not covered: that the digest is
        // one Decision 3 admits, which nothing checks yet; the library's
        // dependencies, which no hash covers and whose initialisers also run
        // here (on Windows Decision 4's flags look for them first in the
        // copy's directory); what the OS loader maps: on Unix dlopen opens the
        // copy again by its path, which the held handle does not bind
        // (Decision 5), and on any OS the user's environment can redirect the
        // load (Threat model (a)); and a termination routine that runs at exit
        // while another thread is inside the library.
        #[cfg(unix)]
        let opened = unsafe { libloading::os::unix::Library::open(Some(path), LOAD_FLAGS) };
        // SAFETY: as for the Unix arm above.
        #[cfg(windows)]
        let opened = unsafe { libloading::os::windows::Library::load_with_flags(path, LOAD_FLAGS) };
        let library = ManuallyDrop::new(opened.map_err(|e| load_failed(&e, path))?);
        // SAFETY: `DecompressFn` is Decision 7's declaration. It is read as an
        // `Option` because on Linux and macOS libloading returns `Ok` with a
        // null pointer when dlsym gives null without an error, and a null fn
        // pointer is undefined behaviour. Not covered: an export with another
        // signature is undefined behaviour that nothing here can detect.
        let symbol = unsafe { library.get::<Option<DecompressFn>>(SYMBOL) };
        symbol
            .ok()
            .and_then(|s| *s)
            .map(Self)
            .ok_or(LoadError::SymbolMissing)
    }

    /// Calls the library with ADR 0001 Decision 7's fixed arguments, asking
    /// it to decode `src` into the first `raw_len` bytes of `region`, and
    /// returns what it returns. Returns `None`, without calling, when
    /// `region` is shorter than `raw_len` plus [`SLACK_LEN`].
    pub(crate) fn call(self, src: &[u8], region: &mut [u8], raw_len: usize) -> Option<isize> {
        if raw_len
            .checked_add(SLACK_LEN)
            .is_none_or(|need| need > region.len())
        {
            return None;
        }
        // SAFETY: `self.0` is a `DecompressFn` that only `Entry`'s
        // constructors produce: `Entry::open`, which resolved it from a
        // library it never unloads, and the test fakes, `'static` fn items.
        // `src` is a live shared slice, readable for `src.len()` bytes.
        // `raw_buf` is the start of `region`, a live, exclusive, initialised
        // slice of at least `raw_len` plus `SLACK_LEN` bytes (checked above),
        // and every `u8` value is valid, so whatever the callee writes within
        // `region` is sound. Every other pointer is null and every other size
        // 0, and threadPhase is 3, Oodle.NET's `Unthreaded`, as both Oodle.NET
        // and repak pass it. Slice lengths are at most `isize::MAX`, so they
        // read the same in Oodle.NET's signed `nint` size parameters. Not
        // covered: an export of `Entry::open`'s whose signature is not
        // `DecompressFn`'s; a write past `region` or a read past `src`
        // (ADR 0001, Threat model (b) and (c)); what fuzzSafe guarantees and
        // whether concurrent calls are safe, both open questions (Decision 7
        // takes no lock); and an unwind out of the callee, which
        // `extern "system"` makes undefined behaviour.
        Some(unsafe {
            (self.0)(
                src.as_ptr(),
                src.len(),
                region.as_mut_ptr(),
                raw_len,
                FUZZ_SAFE_YES,
                CHECK_CRC_NO,
                VERBOSITY_NONE,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                THREAD_PHASE_UNTHREADED,
            )
        })
    }
}

#[cfg(test)]
mod marker;
#[cfg(test)]
pub(crate) mod recording;

#[cfg(test)]
const _: () = assert!(marker::SLACK_LEN == crate::SLACK_LEN);

/// An [`Entry`] that calls [`marker::decompress`], kept here because
/// marker.rs names nothing in this crate.
#[cfg(test)]
pub(crate) fn marker_entry() -> Entry {
    Entry(marker::decompress)
}

#[cfg(test)]
mod tests {
    use std::array;
    use std::iter;

    use super::recording::{self, Call, RECORDED_RESULT};
    use super::*;

    /// The call `Entry::call` should make: Decision 7's fixed arguments,
    /// written out rather than read from the constants under test.
    fn expected_call(src: &[u8], raw_buf: *mut u8, raw_len: usize) -> Call {
        Call {
            comp_buf: src.as_ptr(),
            comp_buf_size: src.len(),
            raw_buf,
            raw_len,
            fuzz_safe: 1,
            check_crc: 0,
            verbosity: 0,
            dec_buf_base: ptr::null_mut(),
            dec_buf_size: 0,
            fp_callback: ptr::null_mut(),
            callback_user_data: ptr::null_mut(),
            decoder_memory: ptr::null_mut(),
            decoder_memory_size: 0,
            thread_phase: 3,
        }
    }

    #[test]
    fn load_flags_match_decision_4() {
        #[cfg(unix)]
        {
            assert_eq!(LOAD_FLAGS, RTLD_NOW | RTLD_LOCAL);
            #[cfg(target_os = "linux")]
            assert_eq!(LOAD_FLAGS, 2);
            #[cfg(target_os = "macos")]
            assert_eq!(LOAD_FLAGS, 6);
        }
        #[cfg(windows)]
        {
            use libloading::os::windows::{
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
            };
            assert_eq!(
                LOAD_FLAGS,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32
            );
        }
    }

    #[test]
    fn call_passes_fuzz_safe_and_unthreaded_phase() {
        let src: &[u8] = b"compressed bytes!";
        let mut region = [0_u8; 32 + SLACK_LEN];
        let raw_buf = region.as_mut_ptr();
        let _ = recording::take_last_call();

        assert_eq!(
            recording::entry().call(src, &mut region, 16),
            Some(RECORDED_RESULT)
        );

        assert_eq!(
            recording::take_last_call(),
            Some(expected_call(src, raw_buf, 16))
        );
    }

    #[test]
    fn call_refuses_a_region_without_the_slack() {
        let src: &[u8] = b"compressed bytes!";
        let mut region = [0_u8; 32 + SLACK_LEN];
        let raw_buf = region.as_mut_ptr();

        let _ = recording::take_last_call();
        for raw_len in [33, usize::MAX] {
            let returned = recording::entry().call(src, &mut region, raw_len);
            assert_eq!(returned, None, "raw_len {raw_len}");
            assert_eq!(recording::take_last_call(), None, "raw_len {raw_len}");
        }

        assert_eq!(
            recording::entry().call(src, &mut region, 32),
            Some(RECORDED_RESULT)
        );
        assert_eq!(
            recording::take_last_call(),
            Some(expected_call(src, raw_buf, 32))
        );
    }

    #[test]
    fn marker_refuses_any_other_fixed_argument() {
        let src: &[u8] = b"Xabcd";
        let mut region = [0_u8; 4 + SLACK_LEN];
        let good = expected_call(src, region.as_mut_ptr(), 4);
        let changes: [fn(&mut Call); 10] = [
            |c| c.fuzz_safe = 0,
            |c| c.check_crc = 1,
            |c| c.verbosity = 1,
            |c| c.dec_buf_base = ptr::dangling_mut(),
            |c| c.dec_buf_size = 1,
            |c| c.fp_callback = ptr::dangling_mut(),
            |c| c.callback_user_data = ptr::dangling_mut(),
            |c| c.decoder_memory = ptr::dangling_mut(),
            |c| c.decoder_memory_size = 1,
            |c| c.thread_phase = 0,
        ];
        let refused = changes.map(|change| {
            let mut call = good;
            change(&mut call);
            (call, -2)
        });

        for (c, expected) in iter::once((good, 4)).chain(refused) {
            // SAFETY: every call has `comp_buf` and `comp_buf_size` from the
            // live `src`, and `raw_buf` from the live `region`, which is
            // disjoint from `src` and holds `raw_len` plus `SLACK_LEN`
            // initialised bytes, as the marker's `# Safety` requires. The
            // marker dereferences no other pointer argument.
            let returned = unsafe {
                marker::decompress(
                    c.comp_buf,
                    c.comp_buf_size,
                    c.raw_buf,
                    c.raw_len,
                    c.fuzz_safe,
                    c.check_crc,
                    c.verbosity,
                    c.dec_buf_base,
                    c.dec_buf_size,
                    c.fp_callback,
                    c.callback_user_data,
                    c.decoder_memory,
                    c.decoder_memory_size,
                    c.thread_phase,
                )
            };
            assert_eq!(returned, expected, "{c:?}");
        }
    }

    #[test]
    fn marker_flips_only_within_the_slack() {
        let cases: [(&[u8], isize, &[usize]); 4] = [
            (&[b'W', 0, 63], 4, &[4, 67]),
            (&[b'W', 0, 64], 0, &[]),
            (&[b'V', 0], 0, &[4]),
            (b"W", 0, &[]),
        ];
        for (src, expected, flipped) in cases {
            let mut region: [u8; 4 + SLACK_LEN + 1] = array::from_fn(|i| u8::try_from(i).unwrap());
            let mut want = region;
            for &i in flipped {
                want[i] = !want[i];
            }

            assert_eq!(
                marker_entry().call(src, &mut region, 4),
                Some(expected),
                "{src:?}"
            );
            assert_eq!(region, want, "{src:?}");
        }
    }
}
