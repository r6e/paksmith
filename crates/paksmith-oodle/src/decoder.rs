use std::num::NonZeroUsize;

use crate::ffi::{Entry, SLACK_LEN};
use crate::{DecodeError, LoadError, VerifiedCopy};

/// The byte [`Decoder::decompress`] fills the slack with before each call.
const CANARY: u8 = 0xA5;

/// Decodes Oodle blocks through `OodleLZ_Decompress`. paksmith takes no lock
/// around the call (ADR 0001, Decision 7).
#[derive(Debug, Clone, Copy)]
pub struct Decoder {
    entry: Entry,
}

impl Decoder {
    /// Loads `copy` with ADR 0001 Decision 4's flags while the handle it was
    /// verified through is still open, resolves `OodleLZ_Decompress`, then
    /// releases the handle. A library that loads is never unloaded, even
    /// when this returns an error (Decision 6).
    pub fn load(copy: VerifiedCopy) -> Result<Self, LoadError> {
        let entry = Entry::open(&copy)?;
        drop(copy);
        Ok(Self { entry })
    }

    /// Decodes `compressed` into `out[..raw_len]`. `out` must be exactly
    /// `raw_len` plus [`SLACK_LEN`] bytes, or it returns
    /// [`DecodeError::OutputLen`] without calling the library. A result other
    /// than `raw_len` is an error: [`DecodeError::DecodeFailed`] for 0, and
    /// [`DecodeError::SizeMismatch`] for anything else. Before the call it
    /// fills the slack with a canary, and a slack byte that differs afterwards
    /// is [`DecodeError::CanaryOverwritten`], whatever the library returned.
    /// On error the contents of `out` are unspecified.
    pub fn decompress(
        &self,
        compressed: &[u8],
        raw_len: NonZeroUsize,
        out: &mut [u8],
    ) -> Result<(), DecodeError> {
        let raw_len = raw_len.get();
        let output_len = DecodeError::OutputLen {
            raw_len,
            len: out.len(),
        };
        if raw_len.checked_add(SLACK_LEN) != Some(out.len()) {
            return Err(output_len);
        }
        out[raw_len..].fill(CANARY);
        let returned = self
            .entry
            .call(compressed, out, raw_len)
            .ok_or(output_len)?;
        if let Some(i) = out[raw_len..].iter().rposition(|&b| b != CANARY) {
            return Err(DecodeError::CanaryOverwritten { reach: i + 1 });
        }
        match returned {
            0 => Err(DecodeError::DecodeFailed),
            n if usize::try_from(n) == Ok(raw_len) => Ok(()),
            n => Err(DecodeError::SizeMismatch {
                expected: raw_len,
                returned: n,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::copy::verified_copy_of;
    use crate::ffi::marker_entry;
    use crate::ffi::recording::{self, RECORDED_RESULT};

    fn len(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).unwrap()
    }

    fn decoder(entry: Entry) -> Decoder {
        Decoder { entry }
    }

    fn marker_decode(src: &[u8], raw_len: usize) -> (Result<(), DecodeError>, Vec<u8>) {
        let mut out = vec![0_u8; raw_len + SLACK_LEN];
        let result = decoder(marker_entry()).decompress(src, len(raw_len), &mut out);
        (result, out)
    }

    /// Bytes that no OS loader accepts as a library.
    const NOT_A_LIBRARY: &[u8] = &[b'Z'; 256];

    /// The message of the `LoadFailed` that loading `copy` must return.
    fn load_failed_message(copy: VerifiedCopy) -> String {
        let result = Decoder::load(copy);
        let Err(LoadError::LoadFailed { message }) = result else {
            panic!("expected LoadFailed, got {result:?}");
        };
        message
    }

    #[test]
    fn decompress_passes_src_and_raw_len_at_the_start_of_out() {
        let compressed = [0x11_u8; 17];
        let mut out = [0_u8; 16 + SLACK_LEN];
        let raw_buf = out.as_mut_ptr();
        let _ = recording::take_last_call();

        assert_eq!(
            decoder(recording::entry()).decompress(&compressed, len(16), &mut out),
            Err(DecodeError::SizeMismatch {
                expected: 16,
                returned: RECORDED_RESULT
            })
        );

        let call = recording::take_last_call().unwrap();
        assert_eq!(call.comp_buf, compressed.as_ptr());
        assert_eq!(call.comp_buf_size, 17);
        assert_eq!(call.raw_buf, raw_buf);
        assert_eq!(call.raw_len, 16);
    }

    #[test]
    fn zero_short_and_long_returns_are_distinct_errors() {
        assert_eq!(marker_decode(b"Z", 8).0, Err(DecodeError::DecodeFailed));
        assert_eq!(
            marker_decode(b"S", 8).0,
            Err(DecodeError::SizeMismatch {
                expected: 8,
                returned: 7
            })
        );
        assert_eq!(
            marker_decode(b"L", 8).0,
            Err(DecodeError::SizeMismatch {
                expected: 8,
                returned: 9
            })
        );
    }

    #[test]
    fn negated_length_return_is_size_mismatch() {
        assert_eq!(
            marker_decode(b"N", 8).0,
            Err(DecodeError::SizeMismatch {
                expected: 8,
                returned: -8
            })
        );
    }

    #[test]
    fn xor_block_decodes_byte_exact() {
        let payload: Vec<u8> = (0..=u8::MAX).rev().collect();
        let compressed = [b"X".as_slice(), &payload].concat();

        let (result, out) = marker_decode(&compressed, 256);

        assert_eq!(result, Ok(()));
        let expected: Vec<u8> = payload.iter().map(|b| b ^ 0x5A).collect();
        assert_eq!(out[..256], expected[..]);
    }

    #[test]
    fn xor_block_of_another_length_is_decode_failed_and_unwritten() {
        let compressed = [b"X".as_slice(), &[0xA5; 257]].concat();
        for raw_len in [256, 258] {
            let (result, out) = marker_decode(&compressed, raw_len);

            assert_eq!(result, Err(DecodeError::DecodeFailed));
            assert!(out[..raw_len].iter().all(|&b| b == 0), "raw_len {raw_len}");
        }
    }

    #[test]
    fn canary_overwrite_is_detected() {
        let cases: [(&[u8], usize); 3] = [(&[b'W', 0], 1), (&[b'W', 40], 41), (&[b'W', 0, 63], 64)];
        for (src, reach) in cases {
            assert_eq!(
                marker_decode(src, 8).0,
                Err(DecodeError::CanaryOverwritten { reach }),
                "{src:?}"
            );
        }
    }

    #[test]
    fn canary_overwrite_outranks_the_result() {
        assert_eq!(
            marker_decode(&[b'V', 0], 8).0,
            Err(DecodeError::CanaryOverwritten { reach: 1 })
        );
    }

    #[test]
    fn output_buffer_without_exact_slack_is_refused_before_the_call() {
        for (raw_len, out_len) in [
            (16, 16 + SLACK_LEN - 1),
            (16, 16 + SLACK_LEN + 1),
            (16, 16),
            (usize::MAX, 4),
        ] {
            let mut out = vec![0_u8; out_len];
            let _ = recording::take_last_call();
            assert_eq!(
                decoder(recording::entry()).decompress(b"compressed", len(raw_len), &mut out),
                Err(DecodeError::OutputLen {
                    raw_len,
                    len: out_len
                })
            );
            assert_eq!(recording::take_last_call(), None);
        }
    }

    /// libloading's loaders are called only in `Entry::open`, which takes a
    /// `VerifiedCopy`, and `VerifiedCopy` has no public constructor. These
    /// pins hold both signatures; copy.rs's `tampered_copy_is_refused` pins
    /// the runtime half.
    #[test]
    fn unverified_file_is_never_loaded() {
        let _: fn(VerifiedCopy) -> Result<Decoder, LoadError> = Decoder::load;
        let _: fn(&VerifiedCopy) -> Result<Entry, LoadError> = Entry::open;
    }

    #[test]
    fn non_library_file_is_load_failed_without_panic() {
        let dir = tempfile::tempdir().unwrap();
        let copy = verified_copy_of(dir.path(), NOT_A_LIBRARY);

        let message = load_failed_message(copy);

        assert!(
            !message.contains(dir.path().to_string_lossy().as_ref()),
            "{message}"
        );
        #[cfg(unix)]
        assert!(message.contains("<private copy"), "{message}");
        #[cfg(windows)]
        assert!(message.ends_with("(os error 193)"), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn load_failure_names_no_spelling_of_the_copy_path() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        let link = dir.path().join("link");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let copy = verified_copy_of(&link, NOT_A_LIBRARY);

        let message = load_failed_message(copy);

        for spelling in [&link, &real] {
            assert!(
                !message.contains(spelling.to_string_lossy().as_ref()),
                "{message}"
            );
        }
        assert!(message.contains("<private copy"), "{message}");
    }

    #[test]
    fn decoder_is_copy_send_and_sync() {
        fn assert_copy_send_sync<T: Copy + Send + Sync>() {}
        assert_copy_send_sync::<Decoder>();
    }
}
