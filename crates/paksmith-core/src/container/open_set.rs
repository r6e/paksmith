//! Opening a set of archives, leaving out the ones that won't open.

use std::io;
use std::path::{Path, PathBuf};

use super::{Mount, OpenOptions};
use crate::error::{IndexParseFault, ProfileFault};
use crate::untrusted::{clamp_fs_path, clamp_path};
use crate::{AesKey, KeyGuid, PaksmithError};

/// The archives [`open_archives`] opened, and those it left out.
#[derive(Debug)]
#[non_exhaustive]
pub struct OpenedArchives {
    /// A mount for each archive that opened, in `sources` order, at an
    /// empty virtual root ([`Mount::new`]).
    pub mounts: Vec<Mount>,
    /// A notice for each archive left out, in `sources` order.
    pub skipped: Vec<SkipNotice>,
}

/// Open each of `sources` with `options`, leaving out each archive that
/// won't open with a notice saying why, also logged as a warning. An
/// archive's own failure (a missing or wrong key, an unsupported version or
/// feature, damage) never stops the others; a failure that says nothing
/// about the archive ends the open (see `# Errors`).
///
/// For each archive: read its key GUID without a key (a pak's v7+ footer
/// GUID), ask `key_for(source, guid)` for its key, and open it with that.
/// When `key_for` answers `Profile { NoKeyForGuid }`, the archive is opened
/// with no key: one whose index is not encrypted mounts, and its encrypted
/// entries, if any, fail when read; one whose index is encrypted is left
/// out as [`SkipReason::NoKey`] with the `NoKeyForGuid` error.
///
/// Wrong-key detection is best-effort. An encrypted index that won't parse
/// under the key is [`SkipReason::WrongKey`], which a damaged encrypted
/// index also produces; a wrong key for a plaintext index isn't detected.
///
/// # Errors
///
/// Returned unchanged, ending the open: an error from `key_for` other than
/// `Profile { NoKeyForGuid }`; and an open error that says nothing about
/// the archive, which is `InvalidArgument`, `Internal`, an index
/// allocation fault (`InvalidIndex` with `AllocationFailed` or
/// `U64ExceedsPlatformUsize`), an `Io` error of a kind other than
/// `NotFound`, `PermissionDenied`, `UnexpectedEof`, `InvalidData`,
/// `IsADirectory`, `NotADirectory` or `InvalidInput` (running out of
/// memory or file handles, say), or a variant this version doesn't
/// classify.
/// No archive opening is not an error; the caller decides what it means.
pub fn open_archives<F>(
    sources: &[PathBuf],
    options: &OpenOptions,
    mut key_for: F,
) -> crate::Result<OpenedArchives>
where
    F: FnMut(&Path, Option<[u8; 16]>) -> crate::Result<Option<AesKey>>,
{
    let mut opened = OpenedArchives {
        mounts: Vec::new(),
        skipped: Vec::new(),
    };
    for source in sources {
        opened.open(source, options, &mut key_for)?;
    }
    Ok(opened)
}

impl OpenedArchives {
    /// Open `source` into [`Self::mounts`], or leave it out in
    /// [`Self::skipped`], as [`open_archives`] describes.
    fn open<F>(
        &mut self,
        source: &Path,
        options: &OpenOptions,
        key_for: &mut F,
    ) -> crate::Result<()>
    where
        F: FnMut(&Path, Option<[u8; 16]>) -> crate::Result<Option<AesKey>>,
    {
        let guid = match super::probe_key_guid(source) {
            Ok(guid) => guid,
            Err(error) => return self.skip(source, None, error, false),
        };
        let key = match key_for(source, guid) {
            Ok(key) => key,
            Err(
                no_key @ PaksmithError::Profile {
                    fault: ProfileFault::NoKeyForGuid { .. },
                },
            ) => return self.open_keyless(source, guid, options, no_key),
            Err(error) => return Err(error),
        };
        match super::open_with(source, key.as_ref(), options) {
            Ok(reader) => self.mounts.push(Mount::new(source, reader)),
            Err(error) => return self.skip(source, guid, error, key.is_some()),
        }
        Ok(())
    }

    /// Open `source`, which has no key for its GUID, without one. An
    /// encrypted index is left out as `NoKey` with `no_key`, the lookup's
    /// error.
    fn open_keyless(
        &mut self,
        source: &Path,
        guid: Option<[u8; 16]>,
        options: &OpenOptions,
        no_key: PaksmithError,
    ) -> crate::Result<()> {
        match super::open_with(source, None, options) {
            Ok(reader) => self.mounts.push(Mount::new(source, reader)),
            Err(PaksmithError::Decryption { .. }) => {
                self.leave_out(source, guid, SkipReason::NoKey, no_key);
            }
            Err(error) => return self.skip(source, guid, error, false),
        }
        Ok(())
    }

    /// Leave `source` out for `error`, or return it when [`classify`] says
    /// it ends the open.
    fn skip(
        &mut self,
        source: &Path,
        guid: Option<[u8; 16]>,
        error: PaksmithError,
        key_supplied: bool,
    ) -> crate::Result<()> {
        match classify(&error, key_supplied) {
            Disposition::Skip(reason) => {
                self.leave_out(source, guid, reason, error);
                Ok(())
            }
            Disposition::Abort => Err(error),
        }
    }

    /// Log a warning that `source` is left out, then record its notice.
    fn leave_out(
        &mut self,
        source: &Path,
        guid: Option<[u8; 16]>,
        reason: SkipReason,
        error: PaksmithError,
    ) {
        tracing::warn!(
            archive = clamp_fs_path(source),
            reason = reason.as_str(),
            guid = guid.map(|g| KeyGuid::from_bytes(g).to_hex()),
            error = clamp_path(&error.to_string()).into_owned(),
            "archive skipped"
        );
        self.skipped.push(SkipNotice {
            source: source.to_path_buf(),
            guid,
            reason,
            error,
        });
    }
}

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
/// unreadable to this user, truncated, malformed, a directory, under a
/// path component that is a file, not a regular file) rather than about
/// the process.
fn io_error_describes_the_archive(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::NotFound
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::InvalidData
            | io::ErrorKind::IsADirectory
            | io::ErrorKind::NotADirectory
            | io::ErrorKind::InvalidInput
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::pak::version::FOOTER_SIZE_V8B_PLUS;
    use crate::error::{
        AllocationContext, BoundsUnit, HashTarget, InvalidFooterFault, MountPointFault,
        ProfileFault, WireField,
    };
    use crate::untrusted::test_support::{hostile_path, lines_clamped};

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
            PaksmithError::Io(io::Error::from(io::ErrorKind::NotADirectory)),
            PaksmithError::Io(io::Error::from(io::ErrorKind::InvalidInput)),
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

    const KEY: &str = "94d25bc3aeb420e0be914edc9d5435a1eaab5f2864e09e94019ac205b727a7de";

    fn fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    /// `name`'s bytes with `edit` applied, written to a file in `dir`.
    fn patched(dir: &Path, name: &str, edit: impl FnOnce(&mut Vec<u8>)) -> PathBuf {
        let mut bytes = std::fs::read(fixture(name)).unwrap();
        edit(&mut bytes);
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    /// Where a v8b footer's key GUID, its first field, starts.
    fn v8b_footer_start(pak: &[u8]) -> usize {
        pak.len() - usize::try_from(FOOTER_SIZE_V8B_PLUS).unwrap()
    }

    /// The index offset's place in a v8b footer, after the key GUID (16),
    /// the encrypted flag (1), the magic (4) and the version (4).
    const V8B_INDEX_OFFSET_AT: usize = 16 + 1 + 4 + 4;

    /// Set a v8b footer's key GUID.
    fn set_guid(byte: u8) -> impl FnOnce(&mut Vec<u8>) {
        move |pak| {
            let footer = v8b_footer_start(pak);
            pak[footer..footer + 16].fill(byte);
        }
    }

    fn no_key_for_guid(id: &str) -> PaksmithError {
        PaksmithError::Profile {
            fault: ProfileFault::NoKeyForGuid {
                id: id.into(),
                guid: "00".repeat(16),
            },
        }
    }

    /// Open `sources` with a key lookup that always answers `key`.
    fn open_all(
        sources: &[PathBuf],
        key: impl Fn() -> crate::Result<Option<AesKey>>,
    ) -> crate::Result<OpenedArchives> {
        open_archives(sources, &OpenOptions::new(), |_, _| key())
    }

    fn mounted(opened: &OpenedArchives) -> Vec<&Path> {
        opened.mounts.iter().map(Mount::source).collect()
    }

    fn one_skip(skipped: Vec<SkipNotice>) -> SkipNotice {
        let [notice]: [SkipNotice; 1] = skipped.try_into().unwrap();
        notice
    }

    fn only_skip(opened: OpenedArchives) -> SkipNotice {
        assert!(opened.mounts.is_empty(), "{:?}", opened.mounts);
        one_skip(opened.skipped)
    }

    #[test]
    fn archives_that_open_mount_in_order_and_the_rest_are_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let junk = dir.path().join("junk.pak");
        std::fs::write(&junk, b"not a pak").unwrap();
        let sources = [
            fixture("real_v8b_multi.pak"),
            junk.clone(),
            fixture("real_v3_minimal.pak"),
        ];
        let opened = open_all(&sources, || Ok(None)).unwrap();
        assert_eq!(mounted(&opened), [&*sources[0], &*sources[2]]);
        let notice = one_skip(opened.skipped);
        assert_eq!(notice.source(), junk);
        assert_eq!(notice.reason(), SkipReason::Unreadable);
        assert_eq!(notice.guid(), None);
        assert!(
            notice
                .into_error()
                .to_string()
                .starts_with("invalid pak footer"),
            "the error opening it alone gives"
        );
    }

    /// A source that isn't a regular file is refused before it is opened,
    /// and left out rather than ending the open.
    #[test]
    fn a_source_that_is_not_a_regular_file_is_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let sources = [dir.path().to_path_buf(), fixture("real_v3_minimal.pak")];
        let opened = open_all(&sources, || Ok(None)).unwrap();
        assert_eq!(mounted(&opened), [&*sources[1]]);
        let notice = one_skip(opened.skipped);
        assert_eq!(notice.source(), dir.path());
        assert_eq!(notice.reason(), SkipReason::Unreadable);
        let PaksmithError::Io(e) = notice.error() else {
            panic!("{}", notice.error());
        };
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
    }

    #[test]
    fn an_encrypted_index_is_no_key_without_a_key_and_wrong_key_with_the_wrong_one() {
        let sources = [fixture("real_v8b_encrypted_index.pak")];
        let notice = only_skip(open_all(&sources, || Ok(None)).unwrap());
        assert_eq!(
            (notice.reason(), notice.guid()),
            (SkipReason::NoKey, Some([0; 16]))
        );
        let wrong = || Ok(Some(AesKey::new([0; 32])));
        let notice = only_skip(open_all(&sources, wrong).unwrap());
        assert_eq!(notice.reason(), SkipReason::WrongKey);
        let right = || Ok(Some(AesKey::from_hex(KEY).unwrap()));
        assert_eq!(open_all(&sources, right).unwrap().mounts.len(), 1);
    }

    /// A skipped archive is logged with its path, reason and GUID, and never
    /// with the key it was tried with.
    #[test]
    #[tracing_test::traced_test]
    fn a_skip_is_logged_without_the_key() {
        let sources = [fixture("real_v8b_encrypted_index.pak")];
        let wrong = || Ok(Some(AesKey::new([0xab; 32])));
        let _ = only_skip(open_all(&sources, wrong).unwrap());
        assert!(logs_contain("archive skipped"));
        assert!(logs_contain("real_v8b_encrypted_index.pak"));
        assert!(logs_contain("wrong_key"));
        assert!(logs_contain(&format!("guid=\"{}\"", "00".repeat(16))));
        assert!(!logs_contain(&"ab".repeat(32)));
        assert!(!logs_contain("171, 171"));
    }

    /// The skip's logged error is bounded: a `NoKeyForGuid` naming an
    /// overlong profile id is cut, its tail never logged.
    #[test]
    #[tracing_test::traced_test]
    fn a_skips_logged_error_is_clamped() {
        let sources = [fixture("real_v8b_encrypted_index.pak")];
        let id = hostile_path("I");
        let notice = only_skip(open_all(&sources, || Err(no_key_for_guid(&id))).unwrap());
        assert_eq!(notice.reason(), SkipReason::NoKey);
        logs_assert(lines_clamped("archive skipped", "I"));
    }

    /// No key for the GUID still mounts an archive whose index isn't
    /// encrypted, pre-v7 included, and one whose entries alone are.
    #[test]
    fn no_key_for_the_guid_still_mounts_a_plaintext_index() {
        let sources = [
            fixture("real_v8b_multi.pak"),
            fixture("real_v3_minimal.pak"),
            fixture("real_v8b_encrypted_entries.pak"),
        ];
        let opened = open_all(&sources, || Err(no_key_for_guid("hero"))).unwrap();
        assert_eq!(
            mounted(&opened),
            sources.iter().map(PathBuf::as_path).collect::<Vec<_>>()
        );
        assert!(opened.skipped.is_empty());
    }

    #[test]
    fn no_key_for_the_guid_leaves_out_an_encrypted_index_with_that_error() {
        let sources = [fixture("real_v8b_encrypted_index.pak")];
        let notice = only_skip(open_all(&sources, || Err(no_key_for_guid("hero"))).unwrap());
        assert_eq!(
            (notice.reason(), notice.guid()),
            (SkipReason::NoKey, Some([0; 16]))
        );
        assert!(
            matches!(
                notice.error(),
                PaksmithError::Profile {
                    fault: ProfileFault::NoKeyForGuid { .. }
                }
            ),
            "{}",
            notice.error()
        );
    }

    /// A keyless open that fails other than to decrypt is classified on its
    /// own error.
    #[test]
    fn a_keyless_open_that_fails_otherwise_is_classified_on_that_failure() {
        let dir = tempfile::tempdir().unwrap();
        let pak = patched(dir.path(), "real_v8b_multi.pak", |pak| {
            let at = v8b_footer_start(pak) + V8B_INDEX_OFFSET_AT;
            let index = u64::from_le_bytes(pak[at..at + 8].try_into().unwrap());
            let index = usize::try_from(index).unwrap();
            pak[index..index + 4].copy_from_slice(&i32::MAX.to_le_bytes());
        });
        let notice = only_skip(open_all(&[pak], || Err(no_key_for_guid("hero"))).unwrap());
        assert_eq!(notice.reason(), SkipReason::Unreadable);
        assert!(
            matches!(notice.error(), PaksmithError::InvalidIndex { .. }),
            "{}",
            notice.error()
        );
    }

    #[test]
    fn a_key_lookup_failure_other_than_no_key_ends_the_open() {
        let sources = [fixture("real_v8b_multi.pak")];
        let err = open_all(&sources, || {
            Err(PaksmithError::Profile {
                fault: ProfileFault::ProfileNotFound { id: "hero".into() },
            })
        })
        .unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::Profile {
                    fault: ProfileFault::ProfileNotFound { .. }
                }
            ),
            "{err}"
        );
    }

    /// `key_for` gets each archive's path and footer GUID, and a notice
    /// keeps the GUID.
    #[test]
    fn the_key_lookup_and_the_notice_see_the_archives_guid() {
        let dir = tempfile::tempdir().unwrap();
        let plain = patched(dir.path(), "real_v8b_multi.pak", set_guid(0x22));
        let locked = patched(dir.path(), "real_v8b_encrypted_index.pak", set_guid(0x33));
        let v3 = fixture("real_v3_minimal.pak");
        let sources = [plain.clone(), locked.clone(), v3.clone()];
        let mut asked = Vec::new();
        let opened = open_archives(&sources, &OpenOptions::new(), |path, guid| {
            asked.push((path.to_path_buf(), guid));
            Ok(None)
        })
        .unwrap();
        assert_eq!(
            asked,
            [
                (plain, Some([0x22; 16])),
                (locked, Some([0x33; 16])),
                (v3, None)
            ]
        );
        let notice = one_skip(opened.skipped);
        assert_eq!(notice.guid(), Some([0x33; 16]));
    }
}
