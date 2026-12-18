//! Opening the archives a command runs over as one [`MountedSet`].

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Serialize;

use paksmith_core::asset::{ParseInputs, Usmap};
use paksmith_core::container::{
    DiscoverNotice, DiscoverReason, LooseOptions, Mount, MountedSet, OpenOptions, SkipNotice,
    open_archives, open_loose,
};
use paksmith_core::profile::resolve::resolve_set_context;
use paksmith_core::{AesKey, KeyGuid, MappingsSource, PaksmithError};

use crate::key_resolve::resolve_pak_context;
use crate::profile_paks::{Sources, resolve_sources};

/// How the archive arguments name the archives a run reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// One archive path that isn't a directory: the output keeps its
    /// single-archive shape.
    Single,
    /// Anything else, a profile's archives, several paths, a directory or
    /// any `--loose` root: the output names each row's archive.
    Set,
}

impl Mode {
    /// The mode `positionals`, the archive arguments, and `loose`, the
    /// `--loose` roots, select.
    pub(crate) fn of(positionals: &[PathBuf], loose: &[PathBuf]) -> Self {
        match (positionals, loose) {
            ([path], []) if !path.is_dir() => Self::Single,
            _ => Self::Set,
        }
    }
}

/// What opening does with an archive that won't open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Policy {
    /// Fail the run, before anything is written.
    FailFast,
    /// Leave the archive out and record why.
    Skip,
}

impl Policy {
    /// One archive path always fails fast; a set does under `--fail-fast`.
    pub(crate) fn of(mode: Mode, fail_fast: bool) -> Self {
        if mode == Mode::Single || fail_fast {
            Self::FailFast
        } else {
            Self::Skip
        }
    }
}

/// The run's usmap, or why it couldn't be loaded, as the closure that
/// opens a run's archives returns it.
pub(crate) type UsmapResult = paksmith_core::Result<Option<Arc<Usmap>>>;

/// The global flags that pick the keys and parse inputs.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Selectors<'a> {
    pub(crate) aes_key: Option<&'a AesKey>,
    pub(crate) game: Option<&'a str>,
    pub(crate) detect: Option<&'a Path>,
}

/// The flags `list`, `search`, `inspect` and `extract` share that shape a
/// run's set of archives.
#[derive(Debug, Default, clap::Args)]
pub(crate) struct SetArgs {
    /// Mount the loose files below DIR (repeatable) beneath every archive,
    /// at the virtual root, so an archive's copy of a path wins, and of
    /// two DIRs holding a path the later one's copy wins. DIR stands
    /// for the engine root: DIR/Game/Content/A.uasset lines up with an
    /// archive mounting at ../../../Game/. Paks and IoStore files there are
    /// passed over. Entries the listing leaves out are listed under
    /// `discovery_skipped`, and one it couldn't read makes the run exit 1;
    /// a DIR holding no file still runs. It needs an archive input or a
    /// profile, and a run whose archives all fail to open fails whatever
    /// it holds. A loose listing stops past 1,048,576 entries.
    #[arg(long, value_name = "DIR")]
    pub(crate) loose: Vec<PathBuf>,

    /// With a set of archives (a profile's, several paths, a directory or
    /// a path with `--loose`), fail the run on the first one that won't
    /// open instead of leaving it out, and on one the profile has no key
    /// for even when its index isn't encrypted. One archive path given
    /// alone, without `--loose`, always fails this way.
    #[arg(long)]
    pub(crate) fail_fast: bool,
}

/// A `list`, `search`, `inspect` or `extract` run's archive arguments and
/// the flags that open them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Inputs<'a> {
    pub(crate) positionals: &'a [PathBuf],
    pub(crate) set: &'a SetArgs,
    pub(crate) selectors: Selectors<'a>,
}

impl Inputs<'_> {
    /// Resolve the arguments to archives, each directory searched (with a
    /// note `quiet` drops for IoStore containers found), open them with
    /// `options` as [`open_set`] does, in the mode the arguments select,
    /// and mount the `--loose` roots below them with `loose_options`.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` for `--loose` with no archive input and no
    /// selector, and [`resolve_sources`]', [`open_set`]'s and
    /// [`open_loose`]'s, so a run whose archives all fail to open fails
    /// whatever `--loose` adds.
    pub(crate) fn open(
        &self,
        options: &OpenOptions,
        loose_options: &LooseOptions,
        quiet: bool,
        usmap: impl FnOnce(Option<&MappingsSource>) -> UsmapResult,
    ) -> paksmith_core::Result<OpenedSet> {
        let Selectors { game, detect, .. } = self.selectors;
        if self.positionals.is_empty()
            && !self.set.loose.is_empty()
            && game.is_none()
            && detect.is_none()
        {
            return Err(PaksmithError::InvalidArgument {
                arg: "--loose",
                reason: "mounts below archives, so it needs an archive path, a directory or \
                         --game/--detect"
                    .to_owned(),
            });
        }
        let sources = resolve_sources(self.positionals, game, detect, quiet)?;
        let mode = Mode::of(self.positionals, &self.set.loose);
        let policy = Policy::of(mode, self.set.fail_fast);
        let mut opened = open_set(&sources, mode, policy, self.selectors, options, usmap)?;
        opened.add_loose(&self.set.loose, loose_options)?;
        Ok(opened)
    }
}

/// Each of `set`'s mounts' source, in mount order.
pub(crate) fn mount_sources(set: &MountedSet) -> Vec<PathBuf> {
    set.mounts()
        .iter()
        .map(|m| m.source().to_path_buf())
        .collect()
}

/// The archives that opened, in mount order (a later one overrides) with
/// any `--loose` mounts below them, what the run reports about them, and
/// the once-resolved parse inputs.
pub(crate) struct OpenedSet {
    /// The mode the arguments selected, found once per run.
    pub(crate) mode: Mode,
    pub(crate) inputs: ParseInputs,
    pub(crate) set: Arc<MountedSet>,
    pub(crate) notices: RunNotices,
}

impl OpenedSet {
    /// Mount the loose files below each of `roots` beneath every archive,
    /// the first root lowest, with `options`. Each listing's notices join
    /// [`RunNotices::discovery_skipped`].
    ///
    /// # Errors
    ///
    /// [`open_loose`]'s, for the first root that won't list.
    fn add_loose(
        &mut self,
        roots: &[PathBuf],
        options: &LooseOptions,
    ) -> paksmith_core::Result<()> {
        let mut mounts = Vec::new();
        for root in roots {
            let opened = open_loose(root, options)?;
            mounts.push(opened.mount);
            self.notices.record_discovery(&opened.skipped);
        }
        mounts.extend(self.set.mounts().iter().cloned());
        self.set = Arc::new(MountedSet::new(mounts));
        Ok(())
    }
}

/// What a run over archives reports beside its own output. Each list is
/// additive, absent from the JSON when empty, and kept by `--quiet`.
#[derive(Debug, Default, Serialize)]
pub(crate) struct RunNotices {
    /// The archives left out because they wouldn't open, in mount order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) skipped: Vec<SkippedRecord>,
    /// The archives mounted at the root because their mount point was
    /// refused, in mount order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) mount_fallbacks: Vec<MountFallback>,
    /// The entries a directory argument's search or a `--loose` listing
    /// left out, by path.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) discovery_skipped: Vec<DiscoverySkip>,
}

impl RunNotices {
    /// Record `notices`, the entries a search or a listing left out.
    pub(crate) fn record_discovery(&mut self, notices: &[DiscoverNotice]) {
        let records = notices.iter().map(DiscoverySkip::from);
        self.discovery_skipped.extend(records);
    }

    /// Whether an archive may be missing from the run: one was left out,
    /// or an entry below an argument or a `--loose` root couldn't be read
    /// (a `discovery_skipped` record with reason `unreadable`, such as a
    /// subdirectory or a link named like an archive that can't be
    /// followed). Such a run exits 1.
    pub(crate) fn incomplete(&self) -> bool {
        let unreadable = |d: &DiscoverySkip| d.reason == DiscoverReason::Unreadable;
        !self.skipped.is_empty() || self.discovery_skipped.iter().any(unreadable)
    }
}

/// An entry a directory argument's search or a `--loose` listing left
/// out, and why.
#[derive(Debug, Serialize)]
pub(crate) struct DiscoverySkip {
    pub(crate) path: String,
    /// Written as [`DiscoverReason::as_str`]'s token.
    #[serde(serialize_with = "reason_token")]
    pub(crate) reason: DiscoverReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

/// Serializes `reason` as its wire token.
#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's serialize_with passes a reference"
)]
fn reason_token<S: serde::Serializer>(reason: &DiscoverReason, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(reason.as_str())
}

impl From<&DiscoverNotice> for DiscoverySkip {
    fn from(notice: &DiscoverNotice) -> Self {
        Self {
            path: notice.path().display().to_string(),
            reason: notice.reason(),
            error: notice.error().map(ToString::to_string),
        }
    }
}

/// An archive whose mount point was refused, so its entries sit at the
/// virtual root under their raw paths.
#[derive(Debug, Serialize)]
pub(crate) struct MountFallback {
    pub(crate) archive: String,
    /// The mount point as read, clamped by core.
    pub(crate) mount_point: String,
    /// The rule the mount point breaks.
    pub(crate) error: String,
}

/// Each of `mounts` under the virtual root its mount point names, or at the
/// root with a [`MountFallback`] (also logged as a warning) when core
/// refuses the mount point.
fn at_mount_points(mounts: Vec<Mount>) -> paksmith_core::Result<(Vec<Mount>, Vec<MountFallback>)> {
    let mut placed = Vec::with_capacity(mounts.len());
    let mut fallbacks = Vec::new();
    for mount in mounts {
        match Mount::at_mount_point(mount.source(), Arc::clone(mount.reader())) {
            Ok(rooted) => placed.push(rooted),
            Err(PaksmithError::MountPoint {
                mount_point, fault, ..
            }) => {
                let fallback = MountFallback {
                    archive: mount.source().display().to_string(),
                    mount_point,
                    error: fault.to_string(),
                };
                tracing::warn!(
                    archive = fallback.archive.as_str(),
                    mount_point = fallback.mount_point.as_str(),
                    error = fallback.error.as_str(),
                    "mount point refused; archive mounted at the root"
                );
                fallbacks.push(fallback);
                placed.push(mount);
            }
            Err(error) => return Err(error),
        }
    }
    Ok((placed, fallbacks))
}

/// Open every one of `sources`' archives with `options` before anything
/// is written, carrying its directory searches' notices and `mode`.
///
/// [`Policy::FailFast`] resolves each archive's key on its own, as an
/// explicit path always has, and the first that won't open fails the run.
/// [`Policy::Skip`] resolves the keys once and leaves out the archives
/// that won't open (`open_archives` logs each); when none opens, the run
/// fails with the first one's error. `usmap` turns the selected profile's
/// mappings source into the run's usmap, once.
fn open_set(
    sources: &Sources,
    mode: Mode,
    policy: Policy,
    selectors: Selectors<'_>,
    options: &OpenOptions,
    usmap: impl FnOnce(Option<&MappingsSource>) -> UsmapResult,
) -> paksmith_core::Result<OpenedSet> {
    let (inputs, mounts, skipped) = match policy {
        Policy::FailFast => open_each(&sources.archives, selectors, options, usmap)?,
        Policy::Skip => open_skipping(&sources.archives, selectors, options, usmap)?,
    };
    let (mounts, mount_fallbacks) = at_mount_points(mounts)?;
    let mut notices = RunNotices {
        skipped: skipped.iter().map(SkippedRecord::from).collect(),
        mount_fallbacks,
        discovery_skipped: Vec::new(),
    };
    notices.record_discovery(&sources.discovery_skipped);
    Ok(OpenedSet {
        mode,
        inputs,
        set: Arc::new(MountedSet::new(mounts)),
        notices,
    })
}

/// What an open policy yields: the parse inputs, the mounts at the root,
/// and the archives left out.
type Opened = (ParseInputs, Vec<Mount>, Vec<SkipNotice>);

/// [`Policy::FailFast`]: every reader (open file handle + parsed index) is
/// held at once, the memory price of the all-open-before-write guarantee.
/// The usmap and the engine-version hint are profile-derived and
/// pak-independent, so both are resolved from the first archive's context.
fn open_each(
    sources: &[PathBuf],
    selectors: Selectors<'_>,
    options: &OpenOptions,
    usmap: impl FnOnce(Option<&MappingsSource>) -> UsmapResult,
) -> paksmith_core::Result<Opened> {
    let Selectors {
        aes_key,
        game,
        detect,
    } = selectors;
    let mut usmap = Some(usmap);
    let mut inputs = ParseInputs::default();
    let mut mounts = Vec::with_capacity(sources.len());
    for pak in sources {
        let ctx = resolve_pak_context(pak, aes_key, game, detect)?;
        if let Some(usmap) = usmap.take() {
            inputs = ctx.parse_inputs(usmap(ctx.mappings.as_ref())?);
        }
        let reader = paksmith_core::container::open_with(pak, ctx.key.as_ref(), options)?;
        mounts.push(Mount::new(pak.clone(), reader));
    }
    Ok((inputs, mounts, Vec::new()))
}

/// [`Policy::Skip`].
fn open_skipping(
    sources: &[PathBuf],
    selectors: Selectors<'_>,
    options: &OpenOptions,
    usmap: impl FnOnce(Option<&MappingsSource>) -> UsmapResult,
) -> paksmith_core::Result<Opened> {
    let Selectors {
        aes_key,
        game,
        detect,
    } = selectors;
    let ctx = crate::block_on(resolve_set_context(aes_key, game, detect))?;
    let inputs = ctx.parse_inputs(usmap(ctx.mappings.as_ref())?);
    let opened = open_archives(sources, options, |_, guid| ctx.key_for(guid))?;
    let mut skipped = opened.skipped;
    if opened.mounts.is_empty() && !skipped.is_empty() {
        return Err(skipped.swap_remove(0).into_error());
    }
    Ok((inputs, opened.mounts, skipped))
}

/// An archive a run left out, and why.
#[derive(Debug, Serialize)]
pub(crate) struct SkippedRecord {
    /// The archive's path, for matching; [`Self::archive`] displays it.
    #[serde(skip)]
    pub(crate) source: PathBuf,
    pub(crate) archive: String,
    /// [`paksmith_core::container::SkipReason::as_str`]'s token.
    pub(crate) reason: &'static str,
    /// The key GUID its footer records, as 32 hex digits; absent when the
    /// footer couldn't be read or the archive predates pak v7.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) guid: Option<String>,
    pub(crate) error: String,
}

impl From<&SkipNotice> for SkippedRecord {
    fn from(notice: &SkipNotice) -> Self {
        Self {
            source: notice.source().to_path_buf(),
            archive: notice.source().display().to_string(),
            reason: notice.reason().as_str(),
            guid: notice.guid().map(|g| KeyGuid::from_bytes(g).to_hex()),
            error: notice.error().to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_archive_path_is_single_and_anything_else_a_set() {
        let pak = [PathBuf::from("a.pak")];
        assert_eq!(Mode::of(&pak, &[]), Mode::Single);
        assert_eq!(Mode::of(&[], &[]), Mode::Set);
        let dir = tempfile::tempdir().unwrap();
        let dir = [dir.path().to_path_buf()];
        assert_eq!(Mode::of(&dir, &[]), Mode::Set);
        assert_eq!(Mode::of(&pak, &dir), Mode::Set);
    }

    fn discovery_skip(reason: DiscoverReason) -> DiscoverySkip {
        DiscoverySkip {
            path: "Paks/x".into(),
            reason,
            error: None,
        }
    }

    /// Only an archive left out or an unreadable entry makes a run
    /// incomplete.
    #[test]
    fn only_a_skip_or_an_unreadable_entry_is_incomplete() {
        let mut notices = RunNotices::default();
        assert!(!notices.incomplete());
        notices.discovery_skipped = vec![discovery_skip(DiscoverReason::SymlinkedDirectory)];
        assert!(!notices.incomplete());
        notices.discovery_skipped = vec![discovery_skip(DiscoverReason::Unreadable)];
        assert!(notices.incomplete());
        let notices = RunNotices {
            skipped: vec![SkippedRecord {
                source: "a.pak".into(),
                archive: "a.pak".into(),
                reason: "unreadable",
                guid: None,
                error: "e".into(),
            }],
            ..RunNotices::default()
        };
        assert!(notices.incomplete());
    }

    #[test]
    fn only_a_set_without_fail_fast_skips() {
        assert_eq!(Policy::of(Mode::Single, false), Policy::FailFast);
        assert_eq!(Policy::of(Mode::Single, true), Policy::FailFast);
        assert_eq!(Policy::of(Mode::Set, true), Policy::FailFast);
        assert_eq!(Policy::of(Mode::Set, false), Policy::Skip);
    }

    /// A record keeps a non-UTF-8 archive path whole beside its display.
    #[cfg(unix)]
    #[test]
    fn a_skip_record_keeps_its_source_path() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let dir = tempfile::tempdir().unwrap();
        let pak = dir.path().join(OsStr::from_bytes(b"x\xff.pak"));
        let options = OpenOptions::new();
        let opened = open_archives(std::slice::from_ref(&pak), &options, |_, _| Ok(None)).unwrap();
        let record = SkippedRecord::from(&opened.skipped[0]);
        assert_eq!(record.source, pak);
        assert_eq!(record.archive, pak.display().to_string());
    }

    /// An encrypted index opened with no key is left out as `no_key` with
    /// its zero GUID.
    #[test]
    fn a_skip_notice_becomes_its_record() {
        let pak = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/real_v8b_encrypted_index.pak");
        let options = OpenOptions::new();
        let opened = open_archives(std::slice::from_ref(&pak), &options, |_, _| Ok(None)).unwrap();
        let record = SkippedRecord::from(&opened.skipped[0]);
        assert_eq!(record.archive, pak.display().to_string());
        assert_eq!(record.reason, "no_key");
        assert_eq!(record.guid, Some("00".repeat(16)));
        let json = serde_json::to_value(&record).unwrap();
        let keys: Vec<_> = json.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["archive", "error", "guid", "reason"]);
        assert!(
            record.error.starts_with("decryption failed"),
            "{}",
            record.error
        );
    }
}
