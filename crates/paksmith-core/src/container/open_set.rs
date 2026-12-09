//! Opening a set of archives, leaving out the ones that won't open.

use std::io;
use std::path::{Path, PathBuf};

use crate::PaksmithError;
use crate::error::IndexParseFault;

/// Why an archive was left out of a set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SkipReason {
    /// The archive's index is encrypted and no key was found for it.
    NoKey,
    /// The archive's encrypted index didn't parse under the key found for
    /// it: the key is wrong, or the index is damaged.
    WrongKey,
    /// paksmith can't read the archive's version or a feature it uses.
    Unsupported,
    /// The archive couldn't be read, or isn't a well-formed archive.
    Unreadable,
}

impl SkipReason {
    /// The reason's token: `no_key`, `wrong_key`, `unsupported` or
    /// `unreadable`. Wire vocabulary: renaming one is a breaking change.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoKey => "no_key",
            Self::WrongKey => "wrong_key",
            Self::Unsupported => "unsupported",
            Self::Unreadable => "unreadable",
        }
    }
}

/// An archive left out of a set, why, and the error that left it out.
/// Holds no key material.
#[derive(Debug)]
#[non_exhaustive]
pub struct SkipNotice {
    source: PathBuf,
    guid: Option<[u8; 16]>,
    reason: SkipReason,
    error: PaksmithError,
}

impl SkipNotice {
    /// The archive's path.
    #[must_use]
    pub fn source(&self) -> &Path {
        &self.source
    }

    /// The key GUID the archive's footer records, when its footer was read
    /// and the archive is pak v7 or later.
    #[must_use]
    pub fn guid(&self) -> Option<[u8; 16]> {
        self.guid
    }

    /// Why the archive was left out.
    #[must_use]
    pub fn reason(&self) -> SkipReason {
        self.reason
    }

    /// The error that left the archive out.
    #[must_use]
    pub fn error(&self) -> &PaksmithError {
        &self.error
    }

    /// The error that left the archive out, which opening that archive on
    /// its own would have returned.
    #[must_use]
    pub fn into_error(self) -> PaksmithError {
        self.error
    }
}

/// What opening a set does with an archive that failed to open.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the set opener in the next change calls it")
)]
#[derive(Debug, PartialEq, Eq)]
enum Disposition {
    /// Leave the archive out, for this reason.
    Skip(SkipReason),
    /// End the open with the error: it says nothing about the archive (a
    /// resource fault, a bug, a bad argument), or this version doesn't
    /// classify it.
    Abort,
}

/// Classify the error opening one archive failed with, `key_supplied`
/// saying whether a key was given.
///
/// An I/O error skips the archive only when its kind describes the archive
/// ([`io_error_describes_the_archive`]); any other kind, such as running
/// out of memory or file handles, aborts.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the set opener in the next change calls it")
)]
fn classify(error: &PaksmithError, key_supplied: bool) -> Disposition {
    let reason = match error {
        PaksmithError::Decryption { .. } if key_supplied => SkipReason::WrongKey,
        PaksmithError::Decryption { .. } => SkipReason::NoKey,
        PaksmithError::UnsupportedVersion { .. } | PaksmithError::UnsupportedFeature { .. } => {
            SkipReason::Unsupported
        }
        PaksmithError::InvalidIndex {
            fault:
                IndexParseFault::AllocationFailed { .. }
                | IndexParseFault::U64ExceedsPlatformUsize { .. },
        } => return Disposition::Abort,
        PaksmithError::Io(e) if io_error_describes_the_archive(e.kind()) => SkipReason::Unreadable,
        PaksmithError::InvalidFooter { .. }
        | PaksmithError::InvalidIndex { .. }
        | PaksmithError::MountPoint { .. }
        | PaksmithError::HashMismatch { .. } => SkipReason::Unreadable,
        _ => return Disposition::Abort,
    };
    Disposition::Skip(reason)
}

/// Whether an I/O error of `kind` is about the archive (missing,
/// unreadable to this user, truncated, malformed, a directory) rather than
/// about the process.
fn io_error_describes_the_archive(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::NotFound
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::InvalidData
            | io::ErrorKind::IsADirectory
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{
        AllocationContext, BoundsUnit, HashTarget, InvalidFooterFault, MountPointFault,
        ProfileFault, WireField,
    };

    fn index_fault(fault: IndexParseFault) -> PaksmithError {
        PaksmithError::InvalidIndex { fault }
    }

    fn profile_fault(fault: ProfileFault) -> PaksmithError {
        PaksmithError::Profile { fault }
    }

    #[test]
    fn a_decryption_failure_is_no_key_without_a_key_and_wrong_key_with_one() {
        let error = PaksmithError::Decryption { path: None };
        assert_eq!(
            classify(&error, false),
            Disposition::Skip(SkipReason::NoKey)
        );
        assert_eq!(
            classify(&error, true),
            Disposition::Skip(SkipReason::WrongKey)
        );
    }

    #[test]
    fn an_unsupported_version_or_feature_is_unsupported() {
        for error in [
            PaksmithError::UnsupportedVersion { version: 99 },
            PaksmithError::UnsupportedFeature {
                context: "frozen index".into(),
            },
        ] {
            assert_eq!(
                classify(&error, false),
                Disposition::Skip(SkipReason::Unsupported),
                "{error}"
            );
        }
    }

    #[test]
    fn a_damaged_or_unreadable_archive_is_unreadable() {
        for error in [
            PaksmithError::InvalidFooter {
                fault: InvalidFooterFault::OtherUnpromoted {
                    reason: "bad magic".into(),
                },
            },
            index_fault(IndexParseFault::BoundsExceeded {
                field: WireField::IndexSize,
                value: 2,
                limit: 1,
                unit: BoundsUnit::Bytes,
                path: None,
            }),
            PaksmithError::Io(io::Error::from(io::ErrorKind::UnexpectedEof)),
            PaksmithError::Io(io::Error::from(io::ErrorKind::NotFound)),
            PaksmithError::Io(io::Error::from(io::ErrorKind::InvalidData)),
            PaksmithError::Io(io::Error::from(io::ErrorKind::PermissionDenied)),
            PaksmithError::Io(io::Error::from(io::ErrorKind::IsADirectory)),
            PaksmithError::MountPoint {
                archive: "a.pak".into(),
                mount_point: "x".into(),
                fault: MountPointFault::NotEngineRelative,
            },
            PaksmithError::HashMismatch {
                target: HashTarget::Index,
                expected: "0".repeat(40),
                actual: "1".repeat(40),
            },
        ] {
            for key_supplied in [false, true] {
                assert_eq!(
                    classify(&error, key_supplied),
                    Disposition::Skip(SkipReason::Unreadable),
                    "{error}"
                );
            }
        }
    }

    /// Faults of the process, bugs, bad arguments, profile faults and any
    /// variant not listed end the open instead of skipping the archive.
    #[test]
    fn resource_faults_bugs_and_unlisted_errors_abort() {
        let reserve = Vec::<u8>::new().try_reserve(usize::MAX).unwrap_err();
        for error in [
            index_fault(IndexParseFault::AllocationFailed {
                context: AllocationContext::EntryReadCounts,
                requested: usize::MAX,
                source: reserve,
                path: None,
            }),
            index_fault(IndexParseFault::U64ExceedsPlatformUsize {
                field: WireField::IndexSize,
                value: u64::MAX,
                path: None,
            }),
            PaksmithError::Internal {
                context: "bug".into(),
            },
            PaksmithError::InvalidArgument {
                arg: "options",
                reason: "unapplied".into(),
            },
            profile_fault(ProfileFault::ProfileNotFound { id: "hero".into() }),
            profile_fault(ProfileFault::NoKeyForGuid {
                id: "hero".into(),
                guid: "11".repeat(16),
            }),
            PaksmithError::EntryNotFound { path: "x".into() },
            PaksmithError::Io(io::Error::from(io::ErrorKind::OutOfMemory)),
            // EMFILE on unix; an unmapped raw code elsewhere.
            PaksmithError::Io(io::Error::from_raw_os_error(24)),
        ] {
            for key_supplied in [false, true] {
                assert_eq!(
                    classify(&error, key_supplied),
                    Disposition::Abort,
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn reason_tokens_are_distinct_and_stable() {
        let tokens = [
            SkipReason::NoKey,
            SkipReason::WrongKey,
            SkipReason::Unsupported,
            SkipReason::Unreadable,
        ]
        .map(SkipReason::as_str);
        assert_eq!(tokens, ["no_key", "wrong_key", "unsupported", "unreadable"]);
    }

    fn notice(guid: Option<[u8; 16]>, reason: SkipReason) -> SkipNotice {
        SkipNotice {
            source: "Paks/a.pak".into(),
            guid,
            reason,
            error: PaksmithError::Decryption { path: None },
        }
    }

    #[test]
    fn a_notice_reports_its_archive_guid_reason_and_error() {
        let n = notice(Some([0x22; 16]), SkipReason::NoKey);
        assert_eq!(n.source(), Path::new("Paks/a.pak"));
        assert_eq!(n.guid(), Some([0x22; 16]));
        assert_eq!(n.reason(), SkipReason::NoKey);
        assert!(matches!(n.error(), PaksmithError::Decryption { .. }));
        assert!(matches!(n.into_error(), PaksmithError::Decryption { .. }));
    }

    /// The negative cases: no GUID, and a reason other than the first.
    #[test]
    fn a_notice_without_a_guid_reports_none() {
        let n = notice(None, SkipReason::Unreadable);
        assert_eq!(n.guid(), None);
        assert_eq!(n.reason(), SkipReason::Unreadable);
        assert_ne!(n.source(), Path::new(""));
    }
}
