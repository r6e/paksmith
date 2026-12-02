use std::fmt;
use std::io::{self, Read, Write};
use std::str::FromStr;

use sha2::{Digest as _, Sha256};

const HEX_LEN: usize = 64;

/// The SHA-256 of an Oodle library's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Hashes everything `reader` yields from its current position to its end.
    pub fn of_reader<R: Read + ?Sized>(reader: &mut R) -> io::Result<Self> {
        let mut sink = HashSink(Sha256::new());
        let _ = io::copy(reader, &mut sink)?;
        Ok(Self(sink.0.finalize().into()))
    }

    pub(crate) const fn from_hex(hex: &str) -> Result<Self, DigestParseError> {
        if hex.len() != HEX_LEN {
            return Err(DigestParseError::WrongLength { got: hex.len() });
        }
        let mut bytes = [0; 32];
        let mut rest = hex.as_bytes();
        let mut i = 0;
        while let [hi, lo, tail @ ..] = rest {
            let (Some(hi), Some(lo)) = (nibble(*hi), nibble(*lo)) else {
                return Err(DigestParseError::NonHex);
            };
            bytes[i] = hi * 16 + lo;
            i += 1;
            rest = tail;
        }
        Ok(Self(bytes))
    }
}

const fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Feeds what [`io::copy`] writes to a SHA-256 hasher.
struct HashSink(Sha256);

impl Write for HashSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Exactly 64 hex digits of either case, with no prefix and no trimming.
impl FromStr for Sha256Digest {
    type Err = DigestParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

/// 64 lowercase hex digits.
impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// Why text is not a SHA-256 digest.
///
/// It is exhaustive, as [`LoadError`](crate::LoadError) is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DigestParseError {
    /// The text is not 64 bytes long.
    #[error("expected 64 hex chars (a SHA-256 digest), got {got}")]
    WrongLength {
        /// Its length in bytes.
        got: usize,
    },
    /// A byte outside 0-9, a-f and A-F.
    #[error("digest contains non-hex characters")]
    NonHex,
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOWER: &str = concat!(
        "0123456789abcdef",
        "0123456789abcdef",
        "fedcba9876543210",
        "fedcba9876543210",
    );
    const BYTES: [u8; 32] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, //
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, //
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, //
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, //
    ];

    struct DeniedReader;

    impl Read for DeniedReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }

    /// Yields at most 1000 bytes per read, and `Interrupted` once before
    /// its second chunk.
    struct Trickle<'a> {
        rest: &'a [u8],
        reads: usize,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            if self.reads == 2 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = buf.len().min(self.rest.len()).min(1000);
            let (chunk, rest) = self.rest.split_at(n);
            buf[..n].copy_from_slice(chunk);
            self.rest = rest;
            Ok(n)
        }
    }

    #[test]
    fn nibble_matches_to_digit_for_every_byte() {
        for b in 0..=u8::MAX {
            assert_eq!(
                nibble(b).map(u32::from),
                char::from(b).to_digit(16),
                "{b:#04x}"
            );
        }
    }

    #[test]
    fn parse_round_trips_either_case() {
        const PARSED: Result<Sha256Digest, DigestParseError> = Sha256Digest::from_hex(LOWER);
        let digest = Sha256Digest(BYTES);
        assert_eq!(PARSED, Ok(digest));
        assert_eq!(LOWER.parse(), Ok(digest));
        assert_eq!(LOWER.to_ascii_uppercase().parse(), Ok(digest));
        assert_eq!(digest.to_string(), LOWER);
    }

    #[test]
    fn wrong_length_is_refused_with_its_byte_length() {
        let cases = [
            (String::new(), 0),
            (LOWER[..63].to_owned(), 63),
            (format!("{LOWER}0"), 65),
            (format!("{}é", &LOWER[..63]), 65),
        ];
        for (text, got) in cases {
            assert_eq!(
                text.parse::<Sha256Digest>(),
                Err(DigestParseError::WrongLength { got }),
                "{text:?}"
            );
        }
    }

    #[test]
    fn non_hex_is_refused() {
        let cases = [
            format!("g{}", &LOWER[1..]),
            format!("{}g", &LOWER[..63]),
            format!("{} {}", &LOWER[..32], &LOWER[33..]),
            format!("0x{}", &LOWER[2..]),
            format!("é{}", &LOWER[2..]),
            format!("{}\n", &LOWER[..63]),
        ];
        for text in cases {
            assert_eq!(text.len(), HEX_LEN, "{text:?}");
            assert_eq!(
                text.parse::<Sha256Digest>(),
                Err(DigestParseError::NonHex),
                "{text:?}"
            );
        }
    }

    #[test]
    fn digest_parse_error_display_is_wire_stable() {
        let cases = [
            (
                DigestParseError::WrongLength { got: 63 },
                "expected 64 hex chars (a SHA-256 digest), got 63",
            ),
            (
                DigestParseError::NonHex,
                "digest contains non-hex characters",
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(err.to_string(), expected);
        }
    }

    #[test]
    fn of_reader_matches_fips_vectors() {
        let cases: [(&[u8], &str); 2] = [
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
        ];
        for (mut input, expected) in cases {
            let digest = Sha256Digest::of_reader(&mut input).unwrap();
            assert_eq!(digest.to_string(), expected);
        }
    }

    #[test]
    fn of_reader_hashes_short_and_interrupted_reads() {
        let bytes: Vec<u8> = (0..=250).cycle().take(10_000).collect();
        let mut reader = Trickle {
            rest: &bytes,
            reads: 0,
        };
        // SHA-256 of these 10,000 bytes, computed outside sha2.
        assert_eq!(
            Sha256Digest::of_reader(&mut reader).unwrap().to_string(),
            "0cd0bf930677960951dda8588edcb6b293c0c3b26ef3ba72cddff4ddfc6822c7"
        );
        assert!(reader.reads > 10, "{}", reader.reads);
    }

    #[test]
    fn of_reader_propagates_read_errors() {
        let err = Sha256Digest::of_reader(&mut DeniedReader).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}
