//! Finding the archives under a directory, and listing a tree of loose
//! files.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::PaksmithError;
use crate::error::{AllocationContext, DiscoveryFault, check_index_reserve};
use crate::seams::PakSeam;
use crate::untrusted::{clamp_fs_path, clamp_path};

/// Directory entries [`discover_archives`] reads before it fails.
const MAX_DISCOVERY_ENTRIES: usize = 262_144;

/// Directory levels below the root [`discover_archives`] descends.
const MAX_DISCOVERY_DEPTH: usize = 32;

/// Bytes of paths [`discover_archives`] queues or keeps over the whole
/// walk, in total, before it fails: every subdirectory it queues, even
/// once read, every path it keeps and every notice's path.
const MAX_DISCOVERY_PATH_BYTES: usize = 64 * 1024 * 1024;

/// Directory entries a loose listing reads before it fails, directories
/// included.
const MAX_LOOSE_ENTRIES: usize = 1_048_576;

/// Directory levels below the root a loose listing descends.
const MAX_LOOSE_DEPTH: usize = 32;

/// Bytes of paths a loose listing charges over the whole walk, in total,
/// before it fails: each kept file's path below the root, which its
/// index stores, and each queued subdirectory's and notice's full path.
const MAX_LOOSE_PATH_BYTES: usize = 268_435_456;

/// The last extension of an archive paksmith reads, ASCII case ignored.
const ARCHIVE_EXTENSION: &[u8] = b"pak";

/// The last extension of an IoStore table of contents, ASCII case ignored.
const IOSTORE_TOC_EXTENSION: &[u8] = b"utoc";

/// The last extensions of the containers a loose listing passes over,
/// ASCII case ignored: the engine mounts a `.pak`, or a `.utoc` with its
/// `.ucas` partitions, as a container in its own right.
const CONTAINER_EXTENSIONS: [&[u8]; 3] = [ARCHIVE_EXTENSION, IOSTORE_TOC_EXTENSION, b"ucas"];

/// The OS error code for a symbolic-link loop, which `std` reports as
/// `ErrorKind::FilesystemLoop`, a kind not yet stable to match on.
const LINK_LOOP_CODE: Option<i32> = if cfg!(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "mips",
            target_arch = "mips32r6",
            target_arch = "mips64",
            target_arch = "mips64r6"
        )
    ),
    target_os = "illumos",
    target_os = "solaris"
)) {
    Some(90)
} else if cfg!(all(
    target_os = "linux",
    any(target_arch = "sparc", target_arch = "sparc64")
)) {
    Some(62)
} else if cfg!(any(target_os = "linux", target_os = "android")) {
    Some(40)
} else if cfg!(any(
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)) {
    Some(62)
} else if cfg!(windows) {
    // ERROR_CANT_RESOLVE_FILENAME
    Some(1921)
} else {
    None
};

/// Test-only accessor for `MAX_DISCOVERY_ENTRIES`.
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_discovery_entries() -> usize {
    MAX_DISCOVERY_ENTRIES
}

/// Test-only accessor for `MAX_DISCOVERY_DEPTH`.
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_discovery_depth() -> usize {
    MAX_DISCOVERY_DEPTH
}

/// Test-only accessor for `MAX_DISCOVERY_PATH_BYTES`.
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_discovery_path_bytes() -> usize {
    MAX_DISCOVERY_PATH_BYTES
}

/// Test-only accessor for `MAX_LOOSE_ENTRIES`.
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_loose_entries() -> usize {
    MAX_LOOSE_ENTRIES
}

/// Test-only accessor for `MAX_LOOSE_DEPTH`.
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_loose_depth() -> usize {
    MAX_LOOSE_DEPTH
}

/// Test-only accessor for `MAX_LOOSE_PATH_BYTES`.
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_loose_path_bytes() -> usize {
    MAX_LOOSE_PATH_BYTES
}

/// What [`discover_archives`] found under a directory.
#[derive(Debug)]
#[non_exhaustive]
pub struct DiscoveredArchives {
    /// Each regular file under the root whose last extension is `pak`,
    /// ASCII case ignored, as the root joined with the names on disk. Off
    /// Windows a symbolic link to a regular file is listed at its own
    /// path, so a link and its target may both be listed: `dedup` doesn't
    /// collapse them. On Windows no link is listed, nor any entry whose
    /// name Win32 reads otherwise (see
    /// [`DiscoverReason::UnportableName`]). In no particular order: sort
    /// them with [`mount_order`](super::mount_order), then `dedup`,
    /// before opening them.
    pub archives: Vec<PathBuf>,
    /// Each IoStore table of contents under the root (last extension
    /// `utoc`, ASCII case ignored, so `.o.utoc` too), which this version
    /// finds but can't read yet. Off Windows a symbolic link to a regular
    /// file is listed at its own path, so a link and its target may both
    /// be listed. On Windows no link is listed, nor any entry whose name
    /// Win32 reads otherwise (see [`DiscoverReason::UnportableName`]).
    /// Sorted by path. Not left out for a fault.
    pub unsupported: Vec<PathBuf>,
    /// A notice for each entry left out, sorted by path.
    pub skipped: Vec<DiscoverNotice>,
}

/// Why a directory walk, such as [`discover_archives`]'s, left an entry
/// out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiscoverReason {
    /// The entry, or the directory, couldn't be read.
    Unreadable,
    /// The entry is a link that names a directory, which a walk doesn't
    /// descend: by its target off Windows, and on Windows by the link's
    /// own type, a directory symbolic link or a junction whatever its
    /// target is, dangling included, classified without touching its
    /// target.
    SymlinkedDirectory,
    /// The entry is neither a regular file nor a directory (a FIFO,
    /// socket or device), or, off Windows, a link to one.
    ///
    /// [`discover_archives`] gives it only for an entry named like an
    /// archive, except on Windows for one listed as a link that is now a
    /// directory, whatever its name. A loose-file listing also gives it
    /// for an entry that changed type after it was listed: on Windows for
    /// one listed as a link that is no longer one, and for one listed as
    /// a regular file that is no longer one when it is stat'd.
    NotARegularFile,
    /// The entry is a symbolic link that names a file: by its target off
    /// Windows, and on Windows by the link's own type, a file symbolic
    /// link whatever its target is, a file, a directory or nothing. A
    /// loose-file listing leaves it out, never listing or reading through
    /// it, and on Windows classifies it without touching its target.
    /// [`discover_archives`] gives it only on Windows, where it keeps no
    /// link, for one named like an archive.
    SymlinkedFile,
    /// The entry's name holds a `:`, ends in `.` or a space, or is a
    /// Win32 device name (see
    /// [`is_dos_device_name`](super::is_dos_device_name)), which Win32
    /// reads as another file or a device: a trailing `.` or space is
    /// dropped, so `d.` names `d`; a `:` makes `C:a` drive-relative and
    /// `a:b` an alternate data stream; and `NUL` or `con.uasset` can open
    /// a device. A loose-file listing gives it for these on every
    /// platform, so a tree lists the same everywhere, and also for a name
    /// that isn't valid UTF-8 or, on unix, holds a `\`.
    /// [`discover_archives`] gives it only on Windows, where these names
    /// alias.
    UnportableName,
}

impl DiscoverReason {
    /// The reason's token: `unreadable`, `symlinked_directory`,
    /// `not_a_regular_file`, `symlinked_file` or `unportable_name`. Wire
    /// vocabulary: renaming one is a breaking change.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable",
            Self::SymlinkedDirectory => "symlinked_directory",
            Self::NotARegularFile => "not_a_regular_file",
            Self::SymlinkedFile => "symlinked_file",
            Self::UnportableName => "unportable_name",
        }
    }
}

/// An entry a directory walk, such as [`discover_archives`]'s, left out,
/// and why.
#[derive(Debug)]
#[non_exhaustive]
pub struct DiscoverNotice {
    path: PathBuf,
    reason: DiscoverReason,
    error: Option<io::Error>,
}

impl DiscoverNotice {
    /// The entry's path, the root joined with the names on disk.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Why the entry was left out.
    #[must_use]
    pub fn reason(&self) -> DiscoverReason {
        self.reason
    }

    /// The I/O error that left the entry out, if one did.
    #[must_use]
    pub fn error(&self) -> Option<&io::Error> {
        self.error.as_ref()
    }
}

/// Find the archives under `root`, a directory, descending its
/// subdirectories.
///
/// Below the root, off Windows, a symbolic link to a regular file is
/// listed at the link's path, its target stat'd to learn what it names;
/// that stat can reach outside the root, a network mount included. On
/// Windows no link found while listing is followed or kept: each is
/// classified by its own type without its target being touched, a link
/// being a name-surrogate reparse point, such as a symbolic link or a
/// junction (any other reparse point, such as a cloud-files placeholder,
/// is taken as the file or directory it presents), and a
/// file symbolic link named like an archive is left out with a
/// [`DiscoverReason::SymlinkedFile`] notice. A link to a directory, or a
/// junction, found while listing is not descended but left out with a
/// [`DiscoverReason::SymlinkedDirectory`] notice. An entry named like an
/// archive that is neither a regular file nor a directory (a FIFO,
/// socket or device), or off Windows a link to one, is left out with a
/// [`DiscoverReason::NotARegularFile`] notice. A link named like an
/// archive that can't be followed off Windows (dangling, or a loop), or
/// whose own type can't be read on Windows, is left out with a
/// [`DiscoverReason::Unreadable`] notice; one with any other name, a
/// `.utoc` one included, is passed over without a notice. On Windows an
/// entry whose name Win32 would read as another file or a device (see
/// [`DiscoverReason::UnportableName`]) is left out with that notice
/// before its type is read. `root` itself is the caller's: its name
/// isn't checked and a link there is followed. Nothing found is opened
/// for reading, and a file swapped for a link after it is listed is
/// opened through the link by whatever opens it.
///
/// These checks are made when an entry is listed. A subdirectory swapped
/// for a link to a directory after that is still read through the link,
/// since `std` can't open a directory without following one; one swapped
/// for a looping link is left out. On Windows, following a link swapped
/// in like this, here or by whatever opens what was found, can contact
/// its target, a UNC share included. A loop is recognized by its OS error
/// code on Linux, Android, Apple platforms, the BSDs, illumos, Solaris and
/// Windows; elsewhere a looping link ends the walk.
///
/// A subdirectory below the root that can't be read, an entry whose type
/// can't be read, or a link named like an archive that can't be followed,
/// or on Windows typed, is left out with a [`DiscoverReason::Unreadable`]
/// notice, also logged
/// as a warning, when the I/O error's kind is one
/// [`open_archives`](super::open_archives) leaves an archive out for, or
/// the error is a symbolic-link loop.
/// Archives already found in a subdirectory whose listing then fails are
/// kept.
///
/// `docs/formats/container/pak.md`, "Finding archives in a directory",
/// compares these rules with CUE4Parse's, FModel's, retoc's and repak's.
///
/// # Errors
///
/// [`PaksmithError::Discovery`], at the first problem met, with
/// [`DiscoveryFault::Unreadable`] when `root` can't be read or a read
/// below it fails with an error of another kind (running out of memory
/// or file handles, say), [`DiscoveryFault::NotADirectory`] when `root`
/// isn't a directory, [`DiscoveryFault::TooManyEntries`] past 262,144
/// directory entries, [`DiscoveryFault::TooDeep`] for a directory more
/// than 32 levels below `root`, and [`DiscoveryFault::TooManyPathBytes`]
/// when every subdirectory it queues, every path it keeps and every
/// notice's path, over the whole walk, pass 64 MiB in total. No cap
/// truncates the result.
pub fn discover_archives(root: &Path) -> crate::Result<DiscoveredArchives> {
    discover_within(
        root,
        Limits {
            entries: MAX_DISCOVERY_ENTRIES,
            depth: MAX_DISCOVERY_DEPTH,
            path_bytes: MAX_DISCOVERY_PATH_BYTES,
        },
    )
}

/// Which list a regular file belongs in, by its name.
#[derive(Debug, Clone, Copy)]
enum Listing {
    Archive,
    Unsupported,
}

/// The list `path`'s last extension, ASCII case ignored, says it
/// belongs in, if any.
fn listing(path: &Path) -> Option<Listing> {
    let extension = path.extension()?.as_encoded_bytes();
    if extension.eq_ignore_ascii_case(ARCHIVE_EXTENSION) {
        Some(Listing::Archive)
    } else if extension.eq_ignore_ascii_case(IOSTORE_TOC_EXTENSION) {
        Some(Listing::Unsupported)
    } else {
        None
    }
}

/// Whether `error` is a symbolic-link loop.
fn is_link_loop(error: &io::Error) -> bool {
    LINK_LOOP_CODE.is_some_and(|code| error.raw_os_error() == Some(code))
}

/// Whether `error` describes the path it was raised for, so the walk
/// leaves that path out rather than ending: a kind
/// [`open_archives`](super::open_archives) leaves an archive out for, or a
/// link loop.
fn describes_the_path(error: &io::Error) -> bool {
    super::io_error_describes_the_path(error.kind()) || is_link_loop(error)
}

/// Log that `path`, a link, is passed over without a notice.
fn pass_over(path: &Path) {
    tracing::debug!(
        path = clamp_fs_path(path),
        "link passed over during discovery"
    );
}

/// The caps a walk applies.
#[derive(Debug, Clone, Copy)]
struct Limits {
    entries: usize,
    depth: usize,
    path_bytes: usize,
}

/// [`discover_archives`] with `limits` for its caps.
fn discover_within(root: &Path, limits: Limits) -> crate::Result<DiscoveredArchives> {
    walk_tree(Walk::new(root, limits)).map(Walk::finish)
}

/// Read `walk`'s root, which must be a directory, then every
/// subdirectory it queues, each by `R`'s [`Rules::read_dir`].
fn walk_tree<R: Rules>(mut walk: Walk<'_, R>) -> crate::Result<Walk<'_, R>> {
    let root = walk.root;
    let metadata = fs::metadata(root).map_err(|source| root_unreadable::<R>(root, source))?;
    if !metadata.is_dir() {
        return Err(R::error(root, DiscoveryFault::NotADirectory));
    }
    let entries = fs::read_dir(root).map_err(|source| root_unreadable::<R>(root, source))?;
    R::read_dir(&mut walk, root, entries, 0)?;
    while let Some((dir, depth)) = walk.pending.pop() {
        match fs::read_dir(&dir) {
            Ok(entries) => R::read_dir(&mut walk, &dir, entries, depth)?,
            Err(e) => walk.leave_out(dir, e)?,
        }
    }
    Ok(walk)
}

/// `root` itself couldn't be read.
fn root_unreadable<R: Rules>(root: &Path, source: io::Error) -> PaksmithError {
    R::error(root, DiscoveryFault::Unreadable { source })
}

/// What a [`Walk`] does with each entry it reads, by the entry's type,
/// and how it words what it reports. The walk counts the entries,
/// applies the caps and records the notices.
trait Rules: Sized {
    /// The message each notice is logged with.
    const SKIPPED: &'static str;

    /// Whether an entry whose name Win32 reads otherwise is left out by
    /// its name alone, before its type is read. A constant, not a
    /// `cfg`-gated method, so Linux builds and mutates the same code.
    const LEAVES_OUT_WIN32_ALIASES: bool = false;

    /// The error ending a walk under `root`.
    fn error(root: &Path, fault: DiscoveryFault) -> PaksmithError;

    /// Take `path`, a directory `depth` levels below the root.
    fn directory(walk: &mut Walk<'_, Self>, path: PathBuf, depth: usize) -> crate::Result<()>;

    /// Take `path`, a regular file.
    fn file(walk: &mut Walk<'_, Self>, path: PathBuf) -> crate::Result<()>;

    /// Take `path`, a symbolic link or a Windows junction.
    fn link(walk: &mut Walk<'_, Self>, path: PathBuf) -> crate::Result<()>;

    /// Take `path`, a FIFO, socket or device.
    fn special(walk: &mut Walk<'_, Self>, path: PathBuf) -> crate::Result<()>;

    /// Leave out `path`, refused by its name before its path is read,
    /// with a [`DiscoverReason::UnportableName`] notice. `subtree` says
    /// whether it is a directory; a link, never classified, is a leaf.
    fn unportable(walk: &mut Walk<'_, Self>, path: PathBuf, _subtree: bool) -> crate::Result<()> {
        walk.skip(path, DiscoverReason::UnportableName, None)
    }

    /// Reading `path` failed with `error`: the type of an entry being
    /// listed, or, `path` naming the directory, its listing partway. By
    /// default `path` is left out with a notice.
    fn unreadable_entry(
        walk: &mut Walk<'_, Self>,
        path: PathBuf,
        error: io::Error,
    ) -> crate::Result<()> {
        walk.leave_out(path, error)
    }

    /// Read `entries`, those of `dir`, `depth` levels below the root.
    fn read_dir(
        walk: &mut Walk<'_, Self>,
        dir: &Path,
        entries: impl IntoIterator<Item = io::Result<fs::DirEntry>>,
        depth: usize,
    ) -> crate::Result<()> {
        walk.read(dir, entries, depth)
    }
}

/// [`discover_archives`]' rules, holding the lists kept so far.
#[derive(Debug, Default)]
struct Discover {
    archives: Vec<PathBuf>,
    unsupported: Vec<PathBuf>,
}

impl Rules for Discover {
    const SKIPPED: &'static str = "entry skipped during discovery";
    const LEAVES_OUT_WIN32_ALIASES: bool = cfg!(windows);

    fn error(root: &Path, fault: DiscoveryFault) -> PaksmithError {
        PaksmithError::Discovery {
            root: root.to_path_buf(),
            fault,
        }
    }

    fn directory(walk: &mut Walk<'_, Self>, path: PathBuf, depth: usize) -> crate::Result<()> {
        walk.descend(path, depth)
    }

    fn file(walk: &mut Walk<'_, Self>, path: PathBuf) -> crate::Result<()> {
        match listing(&path) {
            Some(listing) => walk.keep(path, listing),
            None => Ok(()),
        }
    }

    fn link(walk: &mut Walk<'_, Self>, path: PathBuf) -> crate::Result<()> {
        walk.follow(path)
    }

    fn special(walk: &mut Walk<'_, Self>, path: PathBuf) -> crate::Result<()> {
        match listing(&path) {
            Some(Listing::Archive) => walk.skip(path, DiscoverReason::NotARegularFile, None),
            _ => Ok(()),
        }
    }
}

/// `name` below `dir`, joined by a separator rather than by
/// [`Path::join`], which on Windows reads a name such as `a:b` as a path
/// relative to drive `a` and drops `dir`.
fn join_below(dir: &Path, name: &OsStr) -> PathBuf {
    let mut path = dir.join("");
    path.as_mut_os_string().push(name);
    path
}

/// Whether `path`'s last extension, ASCII case ignored, names a
/// container file: the engine mounts a `.pak`, or a `.utoc` with its
/// `.ucas` partitions, as a container in its own right.
fn is_container(path: &Path) -> bool {
    path.extension().is_some_and(|extension| {
        let extension = extension.as_encoded_bytes();
        CONTAINER_EXTENSIONS
            .iter()
            .any(|container| extension.eq_ignore_ascii_case(container))
    })
}

/// Why `path`'s own name can't name a loose entry, if it can't. A
/// directory or link is checked by it before it is read or stat'd: on
/// Windows `d.` would reach a sibling `d`.
fn unportable(path: &Path) -> Option<DiscoverReason> {
    path.file_name().and_then(|name| member_name(name).err())
}

/// What the link at `path` names, as a notice gives it. Off Windows the
/// target is stat'd, which can reach outside the root; an entry that
/// has stopped being a link by then is named by its own type, a file
/// `SymlinkedFile` and a directory `SymlinkedDirectory`. On Windows the
/// link is classified by its own type without touching its target, a
/// junction being a directory link, so a dangling link is classified
/// too; an entry that has stopped being a link by then is
/// `NotARegularFile`. The flag is whether the notice covers a subtree:
/// the entry names a directory, as a directory link or, on Windows, as
/// a directory that is no longer a link.
fn link_reason(path: &Path) -> io::Result<(DiscoverReason, bool)> {
    #[cfg(windows)]
    let (dir, file, now_dir) = {
        use std::os::windows::fs::FileTypeExt;

        let own = fs::symlink_metadata(path)?.file_type();
        (own.is_symlink_dir(), own.is_symlink_file(), own.is_dir())
    };
    #[cfg(not(windows))]
    let (dir, file, now_dir) = {
        let target = fs::metadata(path)?;
        (target.is_dir(), target.is_file(), false)
    };
    let reason = if dir {
        DiscoverReason::SymlinkedDirectory
    } else if file {
        DiscoverReason::SymlinkedFile
    } else {
        DiscoverReason::NotARegularFile
    };
    Ok((reason, dir || now_dir))
}

/// `name` as a segment of a loose entry's path, or why it can't be one:
/// it isn't UTF-8, holds a `\`, or Win32 would read it otherwise (see
/// [`name_aliases_on_windows`]), so it wouldn't name the same entry on
/// every platform.
fn member_name(name: &OsStr) -> Result<&str, DiscoverReason> {
    name.to_str()
        .filter(|name| !name.contains('\\') && !name_aliases_on_windows(name))
        .ok_or(DiscoverReason::UnportableName)
}

/// Whether Win32 would read `name`, one path segment, as something other
/// than the entry it names: it holds a `:`, ends in `.` or a space, or is
/// a device name (see [`DiscoverReason::UnportableName`] for why).
fn name_aliases_on_windows(name: &str) -> bool {
    name.contains(':') || name.ends_with(['.', ' ']) || is_dos_device_name(name)
}

/// Whether Win32 would route `name`, one path segment, to a DOS device
/// rather than a file: its stem, up to the first `.` or `:` with trailing
/// spaces dropped, is `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, or
/// `COM` or `LPT` followed by one of `1`-`9`, `¹`, `²` or `³`, in any
/// ASCII case. So `NUL`, `con.txt`, `aux:stream` and `COM1 .bin` qualify,
/// and `COM0`, `COM10`, `console.txt` and `data:COM1` don't. This is the
/// widest mapping; Windows 11 routes fewer shapes.
pub fn is_dos_device_name(name: &str) -> bool {
    let stem = name
        .split_once(['.', ':'])
        .map_or(name, |(stem, _)| stem)
        .trim_end_matches(' ');
    is_reserved_device(&stem.to_ascii_uppercase())
}

fn is_reserved_device(upper: &str) -> bool {
    if matches!(upper, "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return true;
    }
    let Some(port) = upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"))
    else {
        return false;
    };
    // Microsoft's naming doc also reserves the ISO 8859-1 superscripts as ports.
    let mut chars = port.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some('1'..='9' | '¹' | '²' | '³'), None)
    )
}

/// `path`'s segments below `root`, joined with `/`, or why one of them
/// can't name a loose entry. A path not below `root`, which the walk
/// never builds, is `Unreadable`.
fn relative_path(root: &Path, path: &Path) -> Result<String, DiscoverReason> {
    let below = path
        .strip_prefix(root)
        .map_err(|_| DiscoverReason::Unreadable)?;
    let mut joined = String::new();
    for segment in below {
        if !joined.is_empty() {
            joined.push('/');
        }
        joined.push_str(member_name(segment)?);
    }
    Ok(joined)
}

/// A regular file a loose listing keeps.
#[derive(Debug)]
pub(super) struct LooseFile {
    /// The file's path below the root, its segments joined with `/`.
    pub(super) path: String,
    /// The file's size when it was listed.
    pub(super) size: u64,
    /// The file's device and inode when it was listed, on unix.
    pub(super) identity: Option<(u64, u64)>,
}

/// The device and inode `metadata` names on unix, which tell one file
/// from another of the same name; `None` elsewhere.
#[cfg_attr(
    unix,
    expect(clippy::unnecessary_wraps, reason = "it is None off unix")
)]
pub(super) fn identity(metadata: &fs::Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        Some((metadata.dev(), metadata.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        None
    }
}

/// What a loose listing found under a directory.
#[derive(Debug)]
pub(super) struct LooseTree {
    /// The files kept, sorted by path bytes, each path once.
    pub(super) files: Vec<LooseFile>,
    /// A notice for each entry left out, sorted by path.
    pub(super) skipped: Vec<DiscoverNotice>,
}

/// A loose listing's rules, holding the files kept so far. Every regular
/// file is kept but a container; a link is never listed or read
/// through, and [`link_reason`] says when its target is stat'd. A
/// directory is kept whole or not at all, since a package's companions
/// sit beside it: one that can't be listed whole keeps none of its files.
#[derive(Debug, Default)]
struct Loose {
    files: Vec<LooseFile>,
    /// Why the directory being read can't be listed whole, if it can't:
    /// the entry or directory that failed, and its error.
    failed: Option<(PathBuf, io::Error)>,
    /// Where, among the walk's notices, those for the subdirectories of
    /// the directory being read that are left out whole sit, in order.
    subtrees: Vec<usize>,
}

impl Rules for Loose {
    const SKIPPED: &'static str = "entry skipped while listing loose files";

    fn error(root: &Path, fault: DiscoveryFault) -> PaksmithError {
        PaksmithError::LooseListing {
            root: root.to_path_buf(),
            fault,
        }
    }

    fn directory(walk: &mut Walk<'_, Self>, path: PathBuf, depth: usize) -> crate::Result<()> {
        if unportable(&path).is_some() {
            return Self::unportable(walk, path, true);
        }
        walk.descend(path, depth)
    }

    fn file(walk: &mut Walk<'_, Self>, path: PathBuf) -> crate::Result<()> {
        if is_container(&path) {
            tracing::debug!(
                path = clamp_fs_path(&path),
                "container passed over while listing loose files"
            );
            return Ok(());
        }
        let relative = match relative_path(walk.root, &path) {
            Ok(relative) => relative,
            Err(reason) => return walk.skip(path, reason, None),
        };
        let found = match fs::symlink_metadata(&path) {
            Ok(found) => found,
            Err(error) => return Self::unreadable_entry(walk, path, error),
        };
        if !found.is_file() {
            return Self::turned(walk, path, &found);
        }
        let (size, identity) = (found.len(), identity(&found));
        walk.charge_bytes(relative.len())?;
        let files = &mut walk.rules.files;
        let (context, seam) = (AllocationContext::LooseIndex, PakSeam::LooseIndex);
        check_index_reserve(files.try_reserve(1), 1, context, seam)?;
        files.push(LooseFile {
            path: relative,
            size,
            identity,
        });
        Ok(())
    }

    fn link(walk: &mut Walk<'_, Self>, path: PathBuf) -> crate::Result<()> {
        if unportable(&path).is_some() {
            return Self::unportable(walk, path, false);
        }
        Self::skip_link(walk, path, None)
    }

    fn special(walk: &mut Walk<'_, Self>, path: PathBuf) -> crate::Result<()> {
        walk.skip(path, DiscoverReason::NotARegularFile, None)
    }

    fn unportable(walk: &mut Walk<'_, Self>, path: PathBuf, subtree: bool) -> crate::Result<()> {
        let reason = DiscoverReason::UnportableName;
        if subtree {
            return Self::skip_subtree(walk, path, reason);
        }
        walk.skip(path, reason, None)
    }

    fn unreadable_entry(
        walk: &mut Walk<'_, Self>,
        path: PathBuf,
        error: io::Error,
    ) -> crate::Result<()> {
        if !describes_the_path(&error) {
            return Err(walk.unreadable(&path, &error));
        }
        walk.rules.fail(path, error);
        Ok(())
    }

    /// Keep the files read from `dir`, and the notices for its other
    /// entries, only when it is listed whole. Otherwise `dir` is left out
    /// with one notice, the subdirectories queued from it still walked:
    /// its subdirectories left out whole keep their notices. The root
    /// must be listed whole, and the error ending the listing names the
    /// entry that failed.
    fn read_dir(
        walk: &mut Walk<'_, Self>,
        dir: &Path,
        entries: impl IntoIterator<Item = io::Result<fs::DirEntry>>,
        depth: usize,
    ) -> crate::Result<()> {
        let (kept, noticed) = (walk.rules.files.len(), walk.skipped.len());
        walk.rules.subtrees.clear();
        walk.read(dir, entries, depth)?;
        let Some((path, error)) = walk.rules.failed.take() else {
            return Ok(());
        };
        walk.rules.files.truncate(kept);
        let subtrees = &walk.rules.subtrees;
        for (w, &r) in subtrees.iter().enumerate() {
            walk.skipped.swap(noticed + w, r);
        }
        walk.skipped.truncate(noticed + subtrees.len());
        if depth == 0 {
            return Err(walk.unreadable(&path, &error));
        }
        walk.leave_out(dir.to_path_buf(), error)
    }
}

impl Loose {
    /// Leave out `path`, listed as a regular file but `found` as another
    /// kind when stat'd: a directory as a subtree, a link as
    /// [`Self::skip_link`] leaves it out, any other kind as a leaf, each
    /// with a `NotARegularFile` notice once classified.
    fn turned(walk: &mut Walk<'_, Self>, path: PathBuf, found: &fs::Metadata) -> crate::Result<()> {
        let reason = DiscoverReason::NotARegularFile;
        if found.is_dir() {
            return Self::skip_subtree(walk, path, reason);
        }
        if !found.is_symlink() {
            return walk.skip(path, reason, None);
        }
        Self::skip_link(walk, path, Some(reason))
    }

    /// Leave out `path`, a link, as [`link_reason`] classifies it: one
    /// that names a directory as a subtree, any other as a leaf. Its
    /// notice gives `reported`, or the classified reason without one. A
    /// link that can't be classified is left out as unreadable, or ends
    /// the walk when the error says nothing about it.
    fn skip_link(
        walk: &mut Walk<'_, Self>,
        path: PathBuf,
        reported: Option<DiscoverReason>,
    ) -> crate::Result<()> {
        let (found, subtree) = match link_reason(&path) {
            Ok(found) => found,
            Err(error) => return walk.leave_out(path, error),
        };
        let reason = reported.unwrap_or(found);
        if subtree {
            return Self::skip_subtree(walk, path, reason);
        }
        walk.skip(path, reason, None)
    }

    /// Leave out `path`, a subdirectory of the directory being read, with
    /// its subtree; its notice stays even if that directory is dropped,
    /// since nothing else says the subtree is missing.
    fn skip_subtree(
        walk: &mut Walk<'_, Self>,
        path: PathBuf,
        reason: DiscoverReason,
    ) -> crate::Result<()> {
        let at = walk.skipped.len();
        walk.skip(path, reason, None)?;
        walk.rules.subtrees.push(at);
        Ok(())
    }

    /// Mark the directory being read as not listed whole, for `error`
    /// reading `path`, unless an earlier one already did.
    fn fail(&mut self, path: PathBuf, error: io::Error) {
        if self.failed.is_none() {
            self.failed = Some((path, error));
        }
    }
}

/// List the loose files under `root`, a directory, indexed.
pub(super) fn list_loose(root: &Path) -> crate::Result<LooseTree> {
    let limits = Limits {
        entries: MAX_LOOSE_ENTRIES,
        depth: MAX_LOOSE_DEPTH,
        path_bytes: MAX_LOOSE_PATH_BYTES,
    };
    list_loose_within(root, limits)
}

/// Sort `files` by their paths' bytes and keep each path once, so a
/// lookup can binary-search them.
fn build_index(files: &mut Vec<LooseFile>) {
    files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    files.dedup_by(|a, b| a.path == b.path);
}

/// [`list_loose`] with `limits` for the walk's caps.
fn list_loose_within(root: &Path, limits: Limits) -> crate::Result<LooseTree> {
    let walk = Walk::with_rules(root, limits, Loose::default());
    let walk = walk_tree(walk)?;
    let (mut rules, skipped) = walk.into_parts();
    build_index(&mut rules.files);
    Ok(LooseTree {
        files: rules.files,
        skipped,
    })
}

/// A depth-first walk, its directories still to read on a stack rather
/// than the call stack, taking each entry by `R`'s rules.
struct Walk<'a, R = Discover> {
    root: &'a Path,
    limits: Limits,
    entries: usize,
    /// Bytes of every path queued or kept so far, the root's own aside.
    path_bytes: usize,
    pending: Vec<(PathBuf, usize)>,
    skipped: Vec<DiscoverNotice>,
    rules: R,
}

impl<'a> Walk<'a> {
    fn new(root: &'a Path, limits: Limits) -> Self {
        Self::with_rules(root, limits, Discover::default())
    }
}

impl<'a, R: Rules> Walk<'a, R> {
    fn with_rules(root: &'a Path, limits: Limits, rules: R) -> Self {
        Self {
            root,
            limits,
            entries: 0,
            path_bytes: 0,
            pending: Vec::new(),
            skipped: Vec::new(),
            rules,
        }
    }

    /// Read `entries`, those of `dir`, `depth` levels below the root,
    /// charging each against the cap before anything is kept.
    fn read(
        &mut self,
        dir: &Path,
        entries: impl IntoIterator<Item = io::Result<fs::DirEntry>>,
        depth: usize,
    ) -> crate::Result<()> {
        for entry in entries {
            self.entries += 1;
            if self.entries > self.limits.entries {
                let cap = self.limits.entries;
                return Err(R::error(self.root, DiscoveryFault::TooManyEntries { cap }));
            }
            // A failed read ends the directory's stream. The root must be
            // read whole.
            let entry = match entry {
                Ok(entry) => entry,
                Err(source) if depth == 0 => return Err(root_unreadable::<R>(self.root, source)),
                Err(e) => return R::unreadable_entry(self, dir.to_path_buf(), e),
            };
            let name = entry.file_name();
            let path = entry.path();
            let subtree = || entry.file_type().is_ok_and(|t| t.is_dir());
            // On Windows `a:b` joins as a path on drive `a`, not below `dir`.
            if path.file_name() != Some(name.as_os_str()) {
                R::unportable(self, join_below(dir, &name), subtree())?;
                continue;
            }
            if R::LEAVES_OUT_WIN32_ALIASES && name_aliases_on_windows(&name.to_string_lossy()) {
                R::unportable(self, path, subtree())?;
                continue;
            }
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(e) => {
                    R::unreadable_entry(self, path, e)?;
                    continue;
                }
            };
            if file_type.is_dir() {
                R::directory(self, path, depth + 1)?;
            } else if file_type.is_file() {
                R::file(self, path)?;
            } else if file_type.is_symlink() {
                R::link(self, path)?;
            } else {
                R::special(self, path)?;
            }
        }
        Ok(())
    }

    fn descend(&mut self, dir: PathBuf, depth: usize) -> crate::Result<()> {
        if depth > self.limits.depth {
            let cap = self.limits.depth;
            return Err(R::error(self.root, DiscoveryFault::TooDeep { cap }));
        }
        self.charge(&dir)?;
        self.pending.push((dir, depth));
        Ok(())
    }
}

impl Walk<'_> {
    /// Keep `path`, a regular file, in the list its name says.
    fn keep(&mut self, path: PathBuf, listing: Listing) -> crate::Result<()> {
        self.charge(&path)?;
        match listing {
            Listing::Archive => self.rules.archives.push(path),
            Listing::Unsupported => self.rules.unsupported.push(path),
        }
        Ok(())
    }

    /// Keep or leave out `path`, a symbolic link, by what [`link_reason`]
    /// says it names, never descending a directory. Only off Windows is a
    /// link kept, one to a regular file: on Windows its target is never
    /// touched, so nothing found is opened through a link to a share.
    fn follow(&mut self, path: PathBuf) -> crate::Result<()> {
        let listing = listing(&path);
        let (reason, subtree) = match link_reason(&path) {
            Ok(found) => found,
            Err(e) => return self.unfollowable(path, listing, e),
        };
        if subtree {
            return self.skip(path, reason, None);
        }
        match (listing, reason) {
            #[cfg(not(windows))]
            (Some(listing), DiscoverReason::SymlinkedFile) => self.keep(path, listing),
            (Some(Listing::Archive), _) => self.skip(path, reason, None),
            _ => {
                pass_over(&path);
                Ok(())
            }
        }
    }

    /// Leave out `path`, a link `error` kept from being followed: with a
    /// notice when it is named like an archive, else without one. The
    /// error ends the walk instead, whatever the name, unless its kind
    /// describes the link or it is a loop.
    fn unfollowable(
        &mut self,
        path: PathBuf,
        listing: Option<Listing>,
        error: io::Error,
    ) -> crate::Result<()> {
        if !describes_the_path(&error) {
            return Err(self.unreadable(&path, &error));
        }
        if matches!(listing, Some(Listing::Archive)) {
            return self.skip(path, DiscoverReason::Unreadable, Some(error));
        }
        pass_over(&path);
        Ok(())
    }
}

impl<R: Rules> Walk<'_, R> {
    /// Charge `path`, about to be queued or kept, against the path-byte
    /// cap. Nothing is refunded once a path is read.
    fn charge(&mut self, path: &Path) -> crate::Result<()> {
        self.charge_bytes(path.as_os_str().len())
    }

    /// Charge `bytes` of a path against the path-byte cap.
    fn charge_bytes(&mut self, bytes: usize) -> crate::Result<()> {
        self.path_bytes = self.path_bytes.saturating_add(bytes);
        if self.path_bytes > self.limits.path_bytes {
            let cap = self.limits.path_bytes;
            return Err(R::error(
                self.root,
                DiscoveryFault::TooManyPathBytes { cap },
            ));
        }
        Ok(())
    }

    /// Leave `path` out as unreadable for `error`, or end the walk, naming
    /// the path, when the error says nothing about it. A directory swapped
    /// for a looping link after it was listed is left out; one swapped for
    /// a link to a directory is read through it, the link checks being
    /// made only when an entry is listed.
    fn leave_out(&mut self, path: PathBuf, error: io::Error) -> crate::Result<()> {
        if !describes_the_path(&error) {
            return Err(self.unreadable(&path, &error));
        }
        self.skip(path, DiscoverReason::Unreadable, Some(error))
    }

    /// A failure reading `path` that ends the walk, naming the path.
    fn unreadable(&self, path: &Path, e: &io::Error) -> PaksmithError {
        let source = io::Error::new(e.kind(), format!("reading `{}`: {e}", clamp_fs_path(path)));
        R::error(self.root, DiscoveryFault::Unreadable { source })
    }

    /// Log a warning that `path` is left out, then record its notice.
    fn skip(
        &mut self,
        path: PathBuf,
        reason: DiscoverReason,
        error: Option<io::Error>,
    ) -> crate::Result<()> {
        self.charge(&path)?;
        tracing::warn!(
            path = clamp_fs_path(&path),
            reason = reason.as_str(),
            error = error
                .as_ref()
                .map(|e| clamp_path(&e.to_string()).into_owned()),
            "{}",
            R::SKIPPED
        );
        self.skipped.push(DiscoverNotice {
            path,
            reason,
            error,
        });
        Ok(())
    }

    /// The rules, holding what was kept, and the notices sorted by path.
    fn into_parts(mut self) -> (R, Vec<DiscoverNotice>) {
        self.skipped.sort_by(|a, b| a.path.cmp(&b.path));
        (self.rules, self.skipped)
    }
}

impl Walk<'_> {
    /// What the walk found, its lists sorted as [`DiscoveredArchives`]
    /// says.
    fn finish(self) -> DiscoveredArchives {
        let (rules, skipped) = self.into_parts();
        let Discover {
            archives,
            mut unsupported,
        } = rules;
        unsupported.sort();
        DiscoveredArchives {
            archives,
            unsupported,
            skipped,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::regular_file::test_support::make_fifo;

    /// A tempdir holding `paths`: a file each, or a directory for a path
    /// ending `/`.
    fn tree(paths: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for path in paths {
            let at = dir.path().join(path);
            if path.ends_with('/') {
                fs::create_dir_all(at).unwrap();
            } else {
                fs::create_dir_all(at.parent().unwrap()).unwrap();
                fs::write(at, b"").unwrap();
            }
        }
        dir
    }

    fn joined(root: &Path, names: &[&str]) -> Vec<PathBuf> {
        names.iter().map(|name| root.join(name)).collect()
    }

    fn limits(entries: usize, depth: usize) -> Limits {
        Limits {
            entries,
            depth,
            path_bytes: MAX_DISCOVERY_PATH_BYTES,
        }
    }

    fn path_budget(path_bytes: usize) -> Limits {
        Limits {
            path_bytes,
            ..limits(8, 8)
        }
    }

    fn fault(err: PaksmithError) -> DiscoveryFault {
        let PaksmithError::Discovery { fault, .. } = err else {
            panic!("{err}");
        };
        fault
    }

    /// The root and source of a [`DiscoveryFault::Unreadable`] error.
    fn unreadable(err: PaksmithError) -> (PathBuf, io::Error) {
        let PaksmithError::Discovery {
            root,
            fault: DiscoveryFault::Unreadable { source },
        } = err
        else {
            panic!("{err}");
        };
        (root, source)
    }

    #[test]
    fn finds_paks_at_every_depth_by_their_last_extension_ignoring_case() {
        let root = tree(&[
            "a.pak",
            "X.PAK",
            "sub/y.Pak",
            "sub/deeper/z.pak",
            "d.pak/w.pak",
            "x.ucas",
            "x.sig",
            "x.pak.bak",
            ".pak",
            "pak",
            "empty/",
        ]);
        let mut found = discover_archives(root.path()).unwrap();
        found.archives.sort();
        let want = [
            "X.PAK",
            "a.pak",
            "d.pak/w.pak",
            "sub/deeper/z.pak",
            "sub/y.Pak",
        ];
        assert_eq!(found.archives, joined(root.path(), &want));
        assert_eq!(found.unsupported, Vec::<PathBuf>::new());
        assert!(found.skipped.is_empty());
    }

    /// `z.utoc` is met before `a/` is read, so the walk finds them out of
    /// order.
    #[test]
    fn lists_iostore_tables_of_contents_as_unsupported_sorted() {
        let root = tree(&["z.utoc", "a/b.UTOC", "a/c.o.utoc", "a/c.ucas"]);
        let found = discover_archives(root.path()).unwrap();
        let want = ["a/b.UTOC", "a/c.o.utoc", "z.utoc"];
        assert_eq!(found.unsupported, joined(root.path(), &want));
        assert_eq!(found.archives, Vec::<PathBuf>::new());
    }

    #[test]
    fn an_empty_directory_finds_nothing() {
        let root = tree(&[]);
        let found = discover_archives(root.path()).unwrap();
        assert_eq!(found.archives, Vec::<PathBuf>::new());
        assert_eq!(found.unsupported, Vec::<PathBuf>::new());
        assert!(found.skipped.is_empty());
    }

    /// Linux only: APFS refuses a name that isn't UTF-8.
    #[cfg(target_os = "linux")]
    #[test]
    fn finds_a_pak_whose_name_is_not_utf8() {
        use std::os::unix::ffi::OsStrExt;

        let root = tree(&[]);
        let name = std::ffi::OsStr::from_bytes(b"\xff.pak");
        fs::write(root.path().join(name), b"").unwrap();
        let found = discover_archives(root.path()).unwrap();
        assert_eq!(found.archives, [root.path().join(name)]);
    }

    #[test]
    fn a_missing_root_is_unreadable() {
        let root = tree(&[]);
        let missing = root.path().join("missing");
        let (named, source) = unreadable(discover_archives(&missing).unwrap_err());
        assert_eq!(named, missing);
        assert_eq!(source.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_long_root_is_clamped_in_the_message() {
        use crate::untrusted::test_support::{assert_message_clamps_long_path, long_path};

        let err = discover_archives(Path::new(&long_path())).unwrap_err();
        assert_message_clamps_long_path(&err);
    }

    #[test]
    fn a_file_root_is_not_a_directory() {
        let root = tree(&["a.pak"]);
        let fault = fault(discover_archives(&root.path().join("a.pak")).unwrap_err());
        assert!(matches!(fault, DiscoveryFault::NotADirectory), "{fault}");
    }

    /// Every entry counts toward the cap, a directory and a file that
    /// isn't an archive included.
    #[test]
    fn the_entry_cap_is_inclusive_and_counts_every_entry() {
        let at_cap = tree(&["a.pak", "b.txt", "c/"]);
        let found = discover_within(at_cap.path(), limits(3, 1)).unwrap();
        assert_eq!(found.archives, joined(at_cap.path(), &["a.pak"]));

        let past_cap = tree(&["a.pak", "b.txt", "c/d.txt"]);
        let fault = fault(discover_within(past_cap.path(), limits(3, 1)).unwrap_err());
        assert!(
            matches!(fault, DiscoveryFault::TooManyEntries { cap: 3 }),
            "{fault}"
        );
    }

    #[test]
    fn the_depth_cap_counts_levels_below_the_root() {
        let at_cap = tree(&["a/x.pak"]);
        let found = discover_within(at_cap.path(), limits(8, 1)).unwrap();
        assert_eq!(found.archives, joined(at_cap.path(), &["a/x.pak"]));

        let past_cap = tree(&["a/b/x.pak"]);
        let fault = fault(discover_within(past_cap.path(), limits(8, 1)).unwrap_err());
        assert!(
            matches!(fault, DiscoveryFault::TooDeep { cap: 1 }),
            "{fault}"
        );
    }

    /// Every path queued or kept over the walk counts toward the cap, in
    /// total: each subdirectory, still counted once read, each archive and
    /// each table of contents, but not the root.
    #[test]
    fn the_path_byte_cap_is_inclusive_and_cumulative() {
        let root = tree(&["d/a.pak", "b.utoc", "c.txt"]);
        let charged = joined(root.path(), &["d", "d/a.pak", "b.utoc"]);
        let total: usize = charged.iter().map(|path| path.as_os_str().len()).sum();

        let found = discover_within(root.path(), path_budget(total)).unwrap();
        assert_eq!(found.archives, [charged[1].clone()]);

        let fault = fault(discover_within(root.path(), path_budget(total - 1)).unwrap_err());
        assert!(
            matches!(fault, DiscoveryFault::TooManyPathBytes { cap } if cap == total - 1),
            "{fault}"
        );
    }

    /// The contract's hand-off: discovery, then `mount_order` and
    /// `dedup`, gives the order a set mounts in, which isn't the paths'
    /// byte order.
    #[test]
    fn found_archives_sort_into_mount_order() {
        let root = tree(&[
            "pakchunk0.pak",
            "pakchunk0_10_P.pak",
            "pakchunk0_2_P.pak",
            "~mods/Mod_P.pak",
        ]);
        let mut archives = discover_archives(root.path()).unwrap().archives;
        super::super::mount_order(&mut archives);
        archives.dedup();
        let want = [
            "pakchunk0.pak",
            "~mods/Mod_P.pak",
            "pakchunk0_2_P.pak",
            "pakchunk0_10_P.pak",
        ];
        assert_eq!(archives, joined(root.path(), &want));
        let mut by_bytes = archives.clone();
        by_bytes.sort();
        assert_ne!(by_bytes, archives);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn max_discovery_entries_is_262144() {
        assert_eq!(max_discovery_entries(), 262_144);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn max_discovery_depth_is_32() {
        assert_eq!(max_discovery_depth(), 32);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn max_discovery_path_bytes_is_64_mib() {
        assert_eq!(max_discovery_path_bytes(), 64 * 1024 * 1024);
    }

    #[test]
    fn reason_tokens_are_distinct_and_stable() {
        let tokens = [
            DiscoverReason::Unreadable,
            DiscoverReason::SymlinkedDirectory,
            DiscoverReason::NotARegularFile,
            DiscoverReason::SymlinkedFile,
            DiscoverReason::UnportableName,
        ]
        .map(DiscoverReason::as_str);
        assert_eq!(
            tokens,
            [
                "unreadable",
                "symlinked_directory",
                "not_a_regular_file",
                "symlinked_file",
                "unportable_name",
            ]
        );
    }

    /// The negative cases: no error, and a reason other than the first.
    #[test]
    fn a_notice_without_an_error_reports_none() {
        let notice = DiscoverNotice {
            path: "Paks/up".into(),
            reason: DiscoverReason::SymlinkedDirectory,
            error: None,
        };
        assert!(notice.error().is_none());
        assert_eq!(notice.reason(), DiscoverReason::SymlinkedDirectory);
    }

    fn walk(root: &Path) -> Walk<'_> {
        Walk::new(root, limits(8, 8))
    }

    /// An error of a kind that describes the path leaves it out with a
    /// notice, and the walk goes on.
    #[test]
    fn an_error_describing_the_path_leaves_it_out() {
        let mut walk = walk(Path::new("Paks"));
        let error = io::Error::from(io::ErrorKind::PermissionDenied);
        walk.leave_out("Paks/locked".into(), error).unwrap();
        let [notice]: [DiscoverNotice; 1] = walk.finish().skipped.try_into().unwrap();
        assert_eq!(notice.path(), Path::new("Paks/locked"));
        assert_eq!(notice.reason(), DiscoverReason::Unreadable);
        let kind = notice.error().map(io::Error::kind);
        assert_eq!(kind, Some(io::ErrorKind::PermissionDenied));
    }

    /// `err` ended `walk`, under the root `Paks`, as an error of the
    /// process: its kind kept, the path in its message clamped, nothing
    /// left out.
    fn assert_ended_the_walk(walk: Walk<'_>, err: PaksmithError, kind: io::ErrorKind) {
        use crate::untrusted::test_support::assert_message_clamps_long_path;

        assert_message_clamps_long_path(&err);
        let (root, source) = unreadable(err);
        assert_eq!(root, Path::new("Paks"));
        assert_eq!(source.kind(), kind);
        assert!(walk.finish().skipped.is_empty());
    }

    /// An error that says nothing about the path ends the walk, keeping
    /// its kind and naming the path, clamped.
    #[test]
    fn an_error_of_the_process_ends_the_walk() {
        use crate::untrusted::test_support::long_path;

        // EMFILE on unix; an unmapped raw code elsewhere.
        for error in [
            io::Error::from(io::ErrorKind::OutOfMemory),
            io::Error::from_raw_os_error(24),
        ] {
            let kind = error.kind();
            let mut walk = walk(Path::new("Paks"));
            let err = walk.leave_out(long_path().into(), error).unwrap_err();
            assert_ended_the_walk(walk, err, kind);
        }
    }

    /// A failure partway through the root's own listing ends the walk,
    /// unchanged; one partway through a subdirectory's leaves it out.
    #[test]
    fn a_failed_listing_ends_the_walk_only_at_the_root() {
        let failed = || [Err(io::Error::from(io::ErrorKind::PermissionDenied))];
        let mut walk = walk(Path::new("Paks"));
        let err = walk.read(Path::new("Paks"), failed(), 0).unwrap_err();
        let (root, source) = unreadable(err);
        assert_eq!(root, Path::new("Paks"));
        assert_eq!(source.kind(), io::ErrorKind::PermissionDenied);
        assert!(source.get_ref().is_none(), "{source}");

        walk.read(Path::new("Paks/sub"), failed(), 1).unwrap();
        let [notice]: [DiscoverNotice; 1] = walk.finish().skipped.try_into().unwrap();
        assert_eq!(notice.path(), Path::new("Paks/sub"));
        assert_eq!(notice.reason(), DiscoverReason::Unreadable);
    }

    /// A notice's path counts toward the path-byte cap.
    #[test]
    fn a_notice_is_charged_against_the_path_bytes() {
        let mut walk = Walk::new(Path::new("Paks"), path_budget("Paks/locked".len()));
        let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
        walk.leave_out("Paks/locked".into(), denied()).unwrap();
        let fault = fault(walk.leave_out("Paks/x".into(), denied()).unwrap_err());
        assert!(
            matches!(fault, DiscoveryFault::TooManyPathBytes { cap: 11 }),
            "{fault}"
        );
        assert_eq!(walk.finish().skipped.len(), 1);
    }

    #[test]
    fn notices_are_sorted_by_path() {
        let mut walk = walk(Path::new("Paks"));
        for path in ["Paks/z", "Paks/a/b"] {
            let error = io::Error::from(io::ErrorKind::NotFound);
            walk.leave_out(path.into(), error).unwrap();
        }
        let skipped = walk.finish().skipped;
        let paths: Vec<&Path> = skipped.iter().map(DiscoverNotice::path).collect();
        assert_eq!(paths, [Path::new("Paks/a/b"), Path::new("Paks/z")]);
    }

    #[test]
    #[tracing_test::traced_test]
    fn a_notice_is_logged_with_its_path_clamped() {
        use crate::untrusted::test_support::{hostile_path, lines_clamped};

        let mut walk = walk(Path::new("Paks"));
        let error = io::Error::from(io::ErrorKind::PermissionDenied);
        walk.leave_out(hostile_path("D").into(), error).unwrap();
        assert!(logs_contain("reason=\"unreadable\""));
        logs_assert(lines_clamped("entry skipped during discovery", "D"));
    }

    /// Restores a directory's permissions when dropped.
    #[cfg(unix)]
    struct Unlock(PathBuf);

    #[cfg(unix)]
    impl Drop for Unlock {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;

            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }

    /// A subdirectory that can't be read is left out with a notice, and
    /// the walk finds the archives elsewhere.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_subdirectory_is_left_out_with_a_notice() {
        use std::os::unix::fs::PermissionsExt;

        let root = tree(&["locked/x.pak", "open/y.pak"]);
        let locked = root.path().join("locked");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let _unlock = Unlock(locked.clone());
        if fs::read_dir(&locked).is_ok() {
            eprintln!("skipped: permissions don't stop this user (root?)");
            return;
        }
        let found = discover_archives(root.path()).unwrap();
        assert_eq!(found.archives, joined(root.path(), &["open/y.pak"]));
        let [notice]: [DiscoverNotice; 1] = found.skipped.try_into().unwrap();
        assert_eq!(notice.path(), locked);
        assert_eq!(notice.reason(), DiscoverReason::Unreadable);
        let kind = notice.error().map(io::Error::kind);
        assert_eq!(kind, Some(io::ErrorKind::PermissionDenied));
    }

    /// A subdirectory whose path is longer than the platform's `PATH_MAX`
    /// (1024 bytes on macOS, 4096 on Linux) can't be listed. It is left
    /// out with a notice, and the walk finds the archives elsewhere.
    #[cfg(unix)]
    #[test]
    fn an_over_long_subdirectory_is_left_out_with_a_notice() {
        use std::process::Command;

        const NAME_BYTES: usize = 200;
        const LEVELS: usize = 24;

        let root = tree(&["x.pak"]);
        let name = "d".repeat(NAME_BYTES);
        let shallow = root.path().join(&name);
        fs::create_dir(&shallow).unwrap();
        // A create on a path past PATH_MAX fails, so a shell makes each
        // deep level by name and steps into it.
        let status = Command::new("sh")
            .arg("-c")
            .arg(r#"for _ in $(seq "$1"); do mkdir "$2" && cd -P "$2" || exit 1; done"#)
            .arg("sh")
            .arg((LEVELS - 1).to_string())
            .arg(&name)
            .current_dir(&shallow)
            .status()
            .unwrap();
        assert!(status.success(), "mkdir: {status}");
        let deep = shallow.join(vec![name.as_str(); LEVELS - 1].join("/"));

        let found = discover_archives(root.path()).unwrap();
        assert_eq!(found.archives, joined(root.path(), &["x.pak"]));
        let [notice]: [DiscoverNotice; 1] = found.skipped.try_into().unwrap();
        assert!(
            deep.starts_with(notice.path()),
            "{}",
            notice.path().display()
        );
        assert_eq!(notice.reason(), DiscoverReason::Unreadable);
        let kind = notice.error().map(io::Error::kind);
        assert_eq!(kind, Some(io::ErrorKind::InvalidFilename));
        root.close().unwrap();
    }

    const PASSED_OVER: &str = "link passed over during discovery";

    fn notices(found: &DiscoveredArchives) -> Vec<(&Path, DiscoverReason)> {
        found
            .skipped
            .iter()
            .map(|n| (n.path(), n.reason()))
            .collect()
    }

    #[cfg(unix)]
    fn link(target: impl AsRef<Path>, at: &Path) {
        std::os::unix::fs::symlink(target, at).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_a_file_is_listed_at_the_link_path() {
        let outside = tree(&["real.dat"]);
        let root = tree(&[]);
        link(outside.path().join("real.dat"), &root.path().join("l.pak"));
        link(outside.path().join("real.dat"), &root.path().join("l.utoc"));
        link(outside.path().join("real.dat"), &root.path().join("l.txt"));
        let found = discover_archives(root.path()).unwrap();
        assert_eq!(found.archives, joined(root.path(), &["l.pak"]));
        assert_eq!(found.unsupported, joined(root.path(), &["l.utoc"]));
        assert!(found.skipped.is_empty());
    }

    /// A link to a directory found while listing is not descended,
    /// whatever its name, so a link back to the root ends rather than
    /// loops, and one to the root's parent doesn't leave the tree.
    #[cfg(unix)]
    #[test]
    fn a_link_to_a_directory_is_left_out_not_descended() {
        let root = tree(&["a.pak", "sub/"]);
        link("..", &root.path().join("sub/up"));
        link("../..", &root.path().join("sub/out"));
        link("sub", &root.path().join("d.pak"));
        let found = discover_archives(root.path()).unwrap();
        assert_eq!(found.archives, joined(root.path(), &["a.pak"]));
        let [d, out, up] = ["d.pak", "sub/out", "sub/up"].map(|name| root.path().join(name));
        assert_eq!(
            notices(&found),
            [
                (&*d, DiscoverReason::SymlinkedDirectory),
                (&*out, DiscoverReason::SymlinkedDirectory),
                (&*up, DiscoverReason::SymlinkedDirectory),
            ]
        );
        assert!(found.skipped.iter().all(|n| n.error().is_none()));
    }

    /// A dangling or looping link named like an archive is left out with
    /// a notice. One named otherwise, a table of contents included, gets
    /// none.
    #[cfg(unix)]
    #[test]
    fn a_dangling_or_looping_archive_link_is_unreadable() {
        let root = tree(&[]);
        link("missing", &root.path().join("ghost.pak"));
        link("loop.pak", &root.path().join("loop.pak"));
        link("missing", &root.path().join("ghost.txt"));
        link("missing", &root.path().join("ghost.utoc"));
        link("loop.utoc", &root.path().join("loop.utoc"));
        let Some(loop_code) = LINK_LOOP_CODE else {
            // An unlisted target can't tell a loop apart, so the walk ends.
            let (seen, source) = unreadable(discover_archives(root.path()).unwrap_err());
            assert_eq!(seen, root.path());
            assert!(source.to_string().contains("loop."), "{source}");
            return;
        };
        let found = discover_archives(root.path()).unwrap();
        assert_eq!(found.archives, Vec::<PathBuf>::new());
        let (ghost, looping) = (root.path().join("ghost.pak"), root.path().join("loop.pak"));
        assert_eq!(
            notices(&found),
            [
                (&*ghost, DiscoverReason::Unreadable),
                (&*looping, DiscoverReason::Unreadable),
            ]
        );
        let kind = found.skipped[0].error().map(io::Error::kind);
        assert_eq!(kind, Some(io::ErrorKind::NotFound));
        let code = found.skipped[1].error().and_then(io::Error::raw_os_error);
        assert_eq!(code, Some(loop_code));
    }

    /// A link to a regular file not named like an archive, and a dangling
    /// one, are passed over with a debug line and no notice.
    #[cfg(unix)]
    #[test]
    #[tracing_test::traced_test]
    fn a_link_passed_over_is_logged() {
        let root = tree(&["target.dat"]);
        link("target.dat", &root.path().join("to_file.txt"));
        link("missing", &root.path().join("dangling.txt"));
        let found = discover_archives(root.path()).unwrap();
        assert!(found.skipped.is_empty());
        for name in ["to_file.txt", "dangling.txt"] {
            logs_assert(|lines: &[&str]| {
                let logged = lines
                    .iter()
                    .any(|l| l.contains(PASSED_OVER) && l.contains(name));
                logged.then_some(()).ok_or(format!("`{name}` not logged"))
            });
        }
    }

    #[test]
    #[tracing_test::traced_test]
    fn a_link_passed_over_is_logged_with_its_path_clamped() {
        use crate::untrusted::test_support::{hostile_path, lines_clamped};

        let mut walk = walk(Path::new("Paks"));
        let error = io::Error::from(io::ErrorKind::NotFound);
        walk.unfollowable(hostile_path("D").into(), None, error)
            .unwrap();
        assert!(walk.finish().skipped.is_empty());
        logs_assert(lines_clamped(PASSED_OVER, "D"));
    }

    /// The targets CI runs on recognize a link loop, so the loop tests take
    /// their full path there.
    #[cfg(any(target_os = "linux", target_vendor = "apple", windows))]
    #[test]
    fn ci_targets_recognize_a_link_loop() {
        assert!(LINK_LOOP_CODE.is_some());
    }

    /// A directory swapped for a looping link between its listing and its
    /// read is left out with a notice, as a looping link is.
    #[test]
    fn a_loop_reading_a_directory_leaves_it_out() {
        let Some(code) = LINK_LOOP_CODE else {
            eprintln!("skipped: no link-loop code on this platform");
            return;
        };
        let mut walk = walk(Path::new("Paks"));
        let error = io::Error::from_raw_os_error(code);
        walk.leave_out("Paks/sub".into(), error).unwrap();
        let [notice]: [DiscoverNotice; 1] = walk.finish().skipped.try_into().unwrap();
        assert_eq!(notice.path(), Path::new("Paks/sub"));
        assert_eq!(notice.reason(), DiscoverReason::Unreadable);
        let code_kept = notice.error().and_then(io::Error::raw_os_error);
        assert_eq!(code_kept, Some(code));
    }

    /// A link whose target can't be checked for a reason that says
    /// nothing about the link ends the walk, whatever its name.
    #[test]
    fn an_error_of_the_process_following_a_link_ends_the_walk() {
        use crate::untrusted::test_support::long_path;

        for listing in [Some(Listing::Archive), Some(Listing::Unsupported), None] {
            let mut walk = walk(Path::new("Paks"));
            let error = io::Error::from(io::ErrorKind::OutOfMemory);
            let err = walk
                .unfollowable(long_path().into(), listing, error)
                .unwrap_err();
            assert_ended_the_walk(walk, err, io::ErrorKind::OutOfMemory);
        }
    }

    /// A FIFO named like an archive, or a link to one, is left out
    /// without being opened, which would block. One named like a table
    /// of contents is passed over without a notice.
    #[cfg(unix)]
    #[test]
    fn a_special_file_named_like_an_archive_is_left_out() {
        let root = tree(&[]);
        make_fifo(&root.path().join("pipe.pak"));
        make_fifo(&root.path().join("pipe.utoc"));
        make_fifo(&root.path().join("pipe"));
        link("pipe", &root.path().join("to_pipe.pak"));
        link("pipe", &root.path().join("to_pipe"));
        link("pipe", &root.path().join("to_pipe.utoc"));
        let found = discover_archives(root.path()).unwrap();
        assert_eq!(found.archives, Vec::<PathBuf>::new());
        assert_eq!(found.unsupported, Vec::<PathBuf>::new());
        let pipe = root.path().join("pipe.pak");
        let to_pipe = root.path().join("to_pipe.pak");
        assert_eq!(
            notices(&found),
            [
                (&*pipe, DiscoverReason::NotARegularFile),
                (&*to_pipe, DiscoverReason::NotARegularFile),
            ]
        );
        assert!(found.skipped.iter().all(|n| n.error().is_none()));
    }

    /// A characterization of the whole walk on a tree holding every kind
    /// of entry it treats differently: the lists and notices, exactly.
    #[cfg(unix)]
    #[test]
    fn a_mixed_tree_is_found_and_left_out_exactly() {
        use std::os::unix::fs::PermissionsExt;

        let root = tree(&[
            "a.pak",
            "sub/B.PAK",
            "sub/deep/c.pak",
            "sub/y.o.utoc",
            "x.utoc",
            "x.ucas",
            "readme.txt",
            "empty/",
            "locked/z.pak",
        ]);
        let at = |name: &str| root.path().join(name);
        link("a.pak", &at("l.pak"));
        link("x.utoc", &at("l.utoc"));
        link("readme.txt", &at("l.txt"));
        link("sub", &at("ldir"));
        link("missing", &at("ghost.pak"));
        link("missing", &at("ghost.txt"));
        make_fifo(&at("pipe.pak"));
        make_fifo(&at("pipe.utoc"));
        link("pipe.pak", &at("to_pipe.pak"));
        let locked = at("locked");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let _unlock = Unlock(locked.clone());
        // Root reads through the permissions, so it finds z.pak instead.
        let locked_bites = fs::read_dir(&locked).is_err();

        let mut found = discover_archives(root.path()).unwrap();
        found.archives.sort();
        let mut archives = joined(
            root.path(),
            &["a.pak", "l.pak", "sub/B.PAK", "sub/deep/c.pak"],
        );
        if !locked_bites {
            archives.push(at("locked/z.pak"));
            archives.sort();
        }
        assert_eq!(found.archives, archives);
        let unsupported = ["l.utoc", "sub/y.o.utoc", "x.utoc"];
        assert_eq!(found.unsupported, joined(root.path(), &unsupported));
        let shown: Vec<_> = found
            .skipped
            .iter()
            .map(|n| (n.path(), n.reason(), n.error().map(io::Error::kind)))
            .collect();
        let mut want = vec![
            (
                at("ghost.pak"),
                DiscoverReason::Unreadable,
                Some(io::ErrorKind::NotFound),
            ),
            (at("ldir"), DiscoverReason::SymlinkedDirectory, None),
            (at("pipe.pak"), DiscoverReason::NotARegularFile, None),
            (at("to_pipe.pak"), DiscoverReason::NotARegularFile, None),
        ];
        if locked_bites {
            let denied = Some(io::ErrorKind::PermissionDenied);
            want.insert(2, (locked, DiscoverReason::Unreadable, denied));
        }
        let want: Vec<_> = want.iter().map(|(p, r, k)| (p.as_path(), *r, *k)).collect();
        assert_eq!(shown, want);
    }

    /// Windows only: discovery follows no link. A junction or directory
    /// link is left out as a directory link, dangling included, and a
    /// file symbolic link named like an archive as a file link whatever
    /// its target, without the target being touched; one named
    /// otherwise, a table of contents included, is passed over. A
    /// symbolic link needs a privilege some hosts lack, so without it
    /// only the junctions are checked.
    #[cfg(windows)]
    #[test]
    fn on_windows_discovery_follows_no_link() {
        use std::os::windows::fs::{symlink_dir, symlink_file};

        use crate::regular_file::test_support::{make_junction, symlink_made};

        let root = tree(&["real/x.pak", "a.pak", "gone/"]);
        let at = |n: &str| root.path().join(n);
        make_junction(root.path(), "j", "real");
        make_junction(root.path(), "dangling", "gone");
        fs::remove_dir(at("gone")).unwrap();
        let mut want = vec![
            (at("dangling"), DiscoverReason::SymlinkedDirectory),
            (at("j"), DiscoverReason::SymlinkedDirectory),
        ];
        if symlink_made(symlink_file("a.pak", at("f.pak"))) {
            symlink_file("missing", at("g.pak")).unwrap();
            symlink_file("a.pak", at("t.utoc")).unwrap();
            symlink_dir("real", at("dl.pak")).unwrap();
            want.extend([
                (at("dl.pak"), DiscoverReason::SymlinkedDirectory),
                (at("f.pak"), DiscoverReason::SymlinkedFile),
                (at("g.pak"), DiscoverReason::SymlinkedFile),
            ]);
        }
        let mut found = discover_archives(root.path()).unwrap();
        found.archives.sort();
        assert_eq!(
            found.archives,
            joined(root.path(), &["a.pak", "real/x.pak"])
        );
        assert_eq!(found.unsupported, Vec::<PathBuf>::new());
        want.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(notices(&found), borrowed(&want));
        assert!(found.skipped.iter().all(|n| n.error().is_none()));
    }

    /// Windows only: Win32 drops a trailing `.` or space and routes a
    /// device stem to the device, so reading `d.` would list its sibling
    /// `d`, here a junction out of the root, and opening `con.pak` could
    /// open the console. Each is left out by its name before it is typed
    /// or read, and nothing outside the root is found. A space before the
    /// extension is kept: only the name's end is trimmed.
    #[cfg(windows)]
    #[test]
    fn on_windows_a_name_win32_reads_otherwise_is_left_out_unportable() {
        use crate::regular_file::test_support::make_junction;

        let base = tree(&["outside/x.pak", "root/ok.pak"]);
        let root = base.path().join("root");
        make_junction(&root, "d", r"..\outside");
        let verbatim = |n: &str| PathBuf::from(format!(r"\\?\{}", root.join(n).display()));
        fs::create_dir(verbatim("d.")).unwrap();
        fs::write(verbatim("d.").join("y.pak"), b"").unwrap();
        for name in ["con.pak", "e .pak", "f.pak.", "g.pak "] {
            fs::write(verbatim(name), b"").unwrap();
        }
        let mut found = discover_archives(&root).unwrap();
        found.archives.sort();
        assert_eq!(found.archives, joined(&root, &["e .pak", "ok.pak"]));
        let want = [
            ("con.pak", DiscoverReason::UnportableName),
            ("d", DiscoverReason::SymlinkedDirectory),
            ("d.", DiscoverReason::UnportableName),
            ("f.pak.", DiscoverReason::UnportableName),
            ("g.pak ", DiscoverReason::UnportableName),
        ]
        .map(|(name, reason)| (root.join(name), reason));
        assert_eq!(notices(&found), borrowed(&want));
    }

    /// Off Windows a name Win32 reads otherwise aliases nothing, so an
    /// archive or directory so named is found like any other.
    #[cfg(unix)]
    #[test]
    fn off_windows_a_name_win32_reads_otherwise_is_found() {
        let names = ["a:b.pak", "con.pak", "d./y.pak"];
        let root = tree(&names);
        let mut found = discover_archives(root.path()).unwrap();
        found.archives.sort();
        assert_eq!(found.archives, joined(root.path(), &names));
        assert!(found.skipped.is_empty());
    }

    #[test]
    fn member_name_refuses_a_backslash() {
        assert_eq!(member_name("a.uasset".as_ref()), Ok("a.uasset"));
        assert_eq!(member_name(".hidden".as_ref()), Ok(".hidden"));
        let refused = member_name(r"a\b".as_ref());
        assert_eq!(refused, Err(DiscoverReason::UnportableName));
    }

    /// A name joins below its directory, even one Windows would read as
    /// a path on a drive.
    #[test]
    fn join_below_keeps_a_name_below_its_directory() {
        let dir = Path::new("dir");
        assert_eq!(join_below(dir, OsStr::new("x.pak")), dir.join("x.pak"));
        let sep = dir.join("");
        assert_eq!(join_below(&sep, OsStr::new("x.pak")), dir.join("x.pak"));
        #[cfg(windows)]
        assert_eq!(join_below(dir, OsStr::new("a:b")).as_os_str(), r"dir\a:b");
    }

    /// A name Win32 reads otherwise is refused on every platform: one
    /// ending in `.` or a space, holding a `:`, or naming a device. A `.`
    /// or space elsewhere, or a device name inside a longer stem, is kept.
    #[test]
    fn member_name_refuses_a_name_win32_reads_otherwise() {
        let refused = [
            "d.",
            "x ",
            "a.uasset.",
            "...",
            "C:a.uasset",
            "a:b",
            ":",
            "con.uasset",
            "NUL",
            "com1.txt",
            "Lpt9.x",
            "aux:s",
        ];
        for name in refused {
            let refused = member_name(name.as_ref());
            assert_eq!(refused, Err(DiscoverReason::UnportableName), "{name:?}");
        }
        let kept = [
            "a.b",
            "a b.uasset",
            ".hidden",
            "com0.uasset",
            "console.uasset",
            "nul_.uasset",
        ];
        for name in kept {
            assert_eq!(member_name(name.as_ref()), Ok(name), "{name:?}");
        }
    }

    #[test]
    fn a_dos_device_name_is_its_stem_to_the_first_dot_or_colon() {
        let devices = [
            "NUL",
            "con",
            "CON.uasset",
            "nul.tar.gz",
            "Aux.",
            "PRN ",
            "NUL .txt",
            "COM1",
            "LPT9.txt",
            "COM¹",
            "lpt²",
            "lpt³.dat",
            "NUL:",
            "aux:stream",
            "NUL:.txt",
            "CONIN$",
            "conout$.txt",
        ];
        for name in devices {
            assert!(is_dos_device_name(name), "{name:?}");
        }
        let lookalikes = [
            "CONSOLE.uasset",
            "NULL",
            "COM10",
            "LPT",
            "con_data.bin",
            "xCON",
            " NUL",
            "COM1x.bin",
            "CONIN",
            "CONERR$",
            "data:stream",
            "data:COM1",
            "com0.bin",
            "LPT0",
            "",
            "COM",
            "LPT¹0",
        ];
        for name in lookalikes {
            assert!(!is_dos_device_name(name), "{name:?}");
        }
    }

    #[test]
    fn a_relative_path_joins_its_segments_with_a_slash() {
        let root = Path::new("Mods");
        let path = root.join("Game").join("Content").join("A.uasset");
        assert_eq!(
            relative_path(root, &path).as_deref(),
            Ok("Game/Content/A.uasset")
        );
        assert_eq!(relative_path(root, &root.join("a")).as_deref(), Ok("a"));
    }

    /// A path outside the root has no entry path, rather than its own
    /// full path standing in for one.
    #[test]
    fn a_path_outside_the_root_has_no_relative_path() {
        let outside = Path::new("Other").join("A.uasset");
        let refused = relative_path(Path::new("Mods"), &outside);
        assert_eq!(refused, Err(DiscoverReason::Unreadable));
    }

    #[cfg(unix)]
    #[test]
    fn member_name_refuses_a_name_that_is_not_utf8() {
        use std::os::unix::ffi::OsStrExt;

        let name = std::ffi::OsStr::from_bytes(b"\xff");
        assert_eq!(member_name(name), Err(DiscoverReason::UnportableName));
    }

    #[cfg(windows)]
    #[test]
    fn member_name_refuses_an_unpaired_surrogate() {
        use std::os::windows::ffi::OsStringExt;

        let name = std::ffi::OsString::from_wide(&[0x61, 0xD800]);
        assert_eq!(member_name(&name), Err(DiscoverReason::UnportableName));
    }

    #[test]
    fn is_container_reads_the_last_extension_ignoring_case() {
        for name in ["a.pak", "a.PAK", "b.utoc", "c.Ucas", "d.o.utoc"] {
            assert!(is_container(Path::new(name)), "{name}");
        }
        for name in ["pak", ".pak", "a.pak.bak", "a.uasset", "a.ucas2"] {
            assert!(!is_container(Path::new(name)), "{name}");
        }
    }

    fn listed(root: &Path) -> LooseTree {
        list_loose_within(root, limits(64, 8)).unwrap()
    }

    /// The paths of `files`, in their order.
    fn paths(files: &[LooseFile]) -> Vec<&str> {
        files.iter().map(|f| &*f.path).collect()
    }

    /// `want`'s paths borrowed, to compare with a walk's notices.
    #[cfg(any(unix, windows))]
    fn borrowed(want: &[(PathBuf, DiscoverReason)]) -> Vec<(&Path, DiscoverReason)> {
        want.iter().map(|(p, r)| (p.as_path(), *r)).collect()
    }

    #[cfg(any(unix, windows))]
    fn loose_notices(tree: &LooseTree) -> Vec<(&Path, DiscoverReason)> {
        let notices = tree.skipped.iter();
        notices.map(|n| (n.path(), n.reason())).collect()
    }

    fn listing_fault(err: PaksmithError) -> DiscoveryFault {
        let PaksmithError::LooseListing { fault, .. } = err else {
            panic!("{err}");
        };
        fault
    }

    /// Every regular file is an entry at its relative path, joined with
    /// `/`, dotfiles included, except a `.pak`, `.utoc` or `.ucas`: the
    /// engine mounts a `.pak`, or a `.utoc` with its `.ucas` partitions,
    /// as a container in its own right, so the listing passes over all
    /// three with a debug line and no notice.
    #[test]
    #[tracing_test::traced_test]
    fn a_loose_tree_lists_every_file_but_containers() {
        let root = tree(&[
            "Game/Content/A.uasset",
            "Game/Content/Sub/B.ubulk",
            ".hidden",
            "noext",
            "x.pak.bak",
            "x.PAK",
            "Game/y.utoc",
            "Game/y.UCAS",
            "empty/",
        ]);
        let tree = listed(root.path());
        let want = [
            ".hidden",
            "Game/Content/A.uasset",
            "Game/Content/Sub/B.ubulk",
            "noext",
            "x.pak.bak",
        ];
        assert_eq!(paths(&tree.files), want);
        assert!(tree.skipped.is_empty());
        logs_assert(|lines: &[&str]| {
            let passed = "container passed over while listing loose files";
            let logged = lines.iter().filter(|l| l.contains(passed)).count();
            (logged == 3)
                .then_some(())
                .ok_or(format!("{logged} logged"))
        });
    }

    #[test]
    fn a_missing_loose_root_is_unreadable() {
        let missing = tree(&[]).path().join("missing");
        let err = list_loose_within(&missing, limits(8, 8)).unwrap_err();
        let shown = err.to_string();
        assert!(
            shown.starts_with("cannot list loose files under"),
            "{shown}"
        );
        let DiscoveryFault::Unreadable { source } = listing_fault(err) else {
            panic!("{shown}");
        };
        assert_eq!(source.kind(), io::ErrorKind::NotFound);
    }

    /// A name with a backslash, a directory's included, is left out with
    /// a notice; such a directory is not descended.
    #[cfg(unix)]
    #[test]
    fn a_backslash_name_is_left_out_unportable() {
        let root = tree(&[r"a\b.uasset", r"d\e/inner.uasset", "ok/c.uasset"]);
        let tree = listed(root.path());
        assert_eq!(paths(&tree.files), ["ok/c.uasset"]);
        let (file, dir) = (root.path().join(r"a\b.uasset"), root.path().join(r"d\e"));
        let want = [
            (&*file, DiscoverReason::UnportableName),
            (&*dir, DiscoverReason::UnportableName),
        ];
        assert_eq!(loose_notices(&tree), want);
    }

    /// A name Win32 reads otherwise, ending in `.` or a space, holding a
    /// `:` or naming a device, a directory's or a link's included, is left
    /// out with a notice; such a directory is not descended, and such a
    /// link is not classified. A device name inside a longer stem is kept.
    #[cfg(unix)]
    #[test]
    fn a_name_win32_reads_otherwise_is_left_out_unportable() {
        let root = tree(&[
            "a.uasset.",
            "d./inner.uasset",
            "x ",
            "C:a.uasset",
            "a:b/inner.uasset",
            "con.uasset",
            "NUL/inner.uasset",
            "com0.uasset",
            "ok/c.uasset",
        ]);
        let at = |n: &str| root.path().join(n);
        link("ok", &at("l."));
        let tree = listed(root.path());
        assert_eq!(paths(&tree.files), ["com0.uasset", "ok/c.uasset"]);
        let want = [
            (at("C:a.uasset"), DiscoverReason::UnportableName),
            (at("NUL"), DiscoverReason::UnportableName),
            (at("a.uasset."), DiscoverReason::UnportableName),
            (at("a:b"), DiscoverReason::UnportableName),
            (at("con.uasset"), DiscoverReason::UnportableName),
            (at("d."), DiscoverReason::UnportableName),
            (at("l."), DiscoverReason::UnportableName),
            (at("x "), DiscoverReason::UnportableName),
        ];
        assert_eq!(loose_notices(&tree), borrowed(&want));
    }

    /// Windows only: Win32 drops a trailing `.`, so reading a directory
    /// `d.` as `root\d.` would list its sibling `d`, here a junction
    /// out of the root. `d.` is refused before it is read, a link `l.`
    /// beside a junction `l` before it is classified, and nothing outside
    /// the root is listed. A symbolic link needs a privilege some hosts
    /// lack, so without it `l.` is not made.
    #[cfg(windows)]
    #[test]
    fn a_trailing_dot_directory_on_windows_does_not_alias_its_sibling() {
        use crate::regular_file::test_support::{make_junction, symlink_made};

        let base = tree(&["outside/x.uasset", "root/ok.uasset"]);
        let root = base.path().join("root");
        make_junction(&root, "d", r"..\outside");
        make_junction(&root, "l", r"..\outside");
        let verbatim = |n: &str| PathBuf::from(format!(r"\\?\{}", root.join(n).display()));
        fs::create_dir(verbatim("d.")).unwrap();
        fs::write(verbatim("d.").join("y.uasset"), b"").unwrap();
        fs::write(verbatim("a.uasset."), b"").unwrap();
        let mut want = vec![
            (root.join("a.uasset."), DiscoverReason::UnportableName),
            (root.join("d"), DiscoverReason::SymlinkedDirectory),
            (root.join("d."), DiscoverReason::UnportableName),
            (root.join("l"), DiscoverReason::SymlinkedDirectory),
        ];
        let made = std::os::windows::fs::symlink_dir(r"..\outside", verbatim("l."));
        if symlink_made(made) {
            want.push((root.join("l."), DiscoverReason::UnportableName));
        }
        let tree = listed(&root);
        assert_eq!(paths(&tree.files), ["ok.uasset"]);
        assert_eq!(loose_notices(&tree), borrowed(&want));
    }

    /// Linux only: APFS refuses a name that isn't UTF-8.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_name_that_is_not_utf8_is_left_out_unportable() {
        use std::os::unix::ffi::OsStrExt;

        let root = tree(&["ok.uasset"]);
        let file = root.path().join(OsStr::from_bytes(b"\xff.uasset"));
        let dir = root.path().join(OsStr::from_bytes(b"\xfe"));
        fs::write(&file, b"").unwrap();
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("inner.uasset"), b"").unwrap();
        let tree = listed(root.path());
        let want = [
            (&*dir, DiscoverReason::UnportableName),
            (&*file, DiscoverReason::UnportableName),
        ];
        assert_eq!(loose_notices(&tree), want);
        assert_eq!(paths(&tree.files), ["ok.uasset"]);
    }

    /// No link is listed through: one to a file, to a directory, to a
    /// FIFO or to nothing is left out, each with its own reason. A FIFO is left
    /// out whatever its name, without being opened, by its type even when
    /// Win32 would read its name otherwise.
    #[cfg(unix)]
    #[test]
    fn a_loose_link_or_special_file_is_left_out() {
        let outside = tree(&["secret.uasset", "dir/x.uasset"]);
        let root = tree(&["real.uasset", "sub/"]);
        let (out, at) = (
            |n: &str| outside.path().join(n),
            |n: &str| root.path().join(n),
        );
        make_fifo(&out("pipe"));
        make_fifo(&at("pipe.pak"));
        make_fifo(&at("a:b"));
        link(out("secret.uasset"), &at("f.uasset"));
        link(out("dir"), &at("d"));
        link(out("pipe"), &at("p.uasset"));
        link("missing", &at("sub/ghost.uasset"));
        let tree = listed(root.path());
        assert_eq!(paths(&tree.files), ["real.uasset"]);
        let want = [
            (at("a:b"), DiscoverReason::NotARegularFile),
            (at("d"), DiscoverReason::SymlinkedDirectory),
            (at("f.uasset"), DiscoverReason::SymlinkedFile),
            (at("p.uasset"), DiscoverReason::NotARegularFile),
            (at("pipe.pak"), DiscoverReason::NotARegularFile),
            (at("sub/ghost.uasset"), DiscoverReason::Unreadable),
        ];
        assert_eq!(loose_notices(&tree), borrowed(&want));
        let kind = tree.skipped[5].error().map(io::Error::kind);
        assert_eq!(kind, Some(io::ErrorKind::NotFound));
    }

    /// Windows only: a link is classified by its own type without
    /// touching its target. A junction is a directory link even once its
    /// target is gone, and a file symbolic link is a file link even
    /// dangling, or naming a directory; none is listed through. A
    /// symbolic link needs a privilege some hosts lack, so without it
    /// only the junctions are checked.
    #[cfg(windows)]
    #[test]
    fn a_loose_link_on_windows_is_classified_by_its_own_type() {
        use std::os::windows::fs::{symlink_dir, symlink_file};

        use crate::regular_file::test_support::{make_junction, symlink_made};

        let root = tree(&["real/x.uasset", "a.uasset", "gone/"]);
        let at = |n: &str| root.path().join(n);
        make_junction(root.path(), "j", "real");
        make_junction(root.path(), "dangling", "gone");
        fs::remove_dir(at("gone")).unwrap();
        let mut want = vec![
            (at("dangling"), DiscoverReason::SymlinkedDirectory),
            (at("j"), DiscoverReason::SymlinkedDirectory),
        ];
        if symlink_made(symlink_file("a.uasset", at("f.uasset"))) {
            symlink_file("missing", at("g.uasset")).unwrap();
            symlink_file("real", at("fd")).unwrap();
            symlink_dir("real", at("dl")).unwrap();
            want.extend([
                (at("dl"), DiscoverReason::SymlinkedDirectory),
                (at("f.uasset"), DiscoverReason::SymlinkedFile),
                (at("fd"), DiscoverReason::SymlinkedFile),
                (at("g.uasset"), DiscoverReason::SymlinkedFile),
            ]);
        }
        let tree = listed(root.path());
        assert_eq!(paths(&tree.files), ["a.uasset", "real/x.uasset"]);
        want.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(loose_notices(&tree), borrowed(&want));
        assert!(tree.skipped.iter().all(|n| n.error().is_none()));
    }

    /// Windows only: an entry that is no longer a link when classified,
    /// a file or a directory, is neither link reason; a directory's
    /// notice still covers its subtree.
    #[cfg(windows)]
    #[test]
    fn link_reason_on_windows_gives_a_non_link_not_a_regular_file() {
        let root = tree(&["a.uasset", "d/"]);
        for (name, subtree) in [("a.uasset", false), ("d", true)] {
            let found = link_reason(&root.path().join(name)).unwrap();
            assert_eq!(found, (DiscoverReason::NotARegularFile, subtree), "{name}");
        }
    }

    fn loose_walk(root: &Path) -> Walk<'_, Loose> {
        Walk::with_rules(root, limits(64, 8), Loose::default())
    }

    #[test]
    #[tracing_test::traced_test]
    fn a_loose_notice_is_logged_with_its_path_clamped() {
        use crate::untrusted::test_support::{hostile_path, lines_clamped};

        let mut walk = loose_walk(Path::new("Mods"));
        let error = io::Error::from(io::ErrorKind::PermissionDenied);
        walk.leave_out(hostile_path("D").into(), error).unwrap();
        logs_assert(lines_clamped(
            "entry skipped while listing loose files",
            "D",
        ));
    }

    /// The relative paths of the files `walk` has kept, sorted: a walk
    /// keeps them in the order the directory lists them.
    fn loose_paths<'w>(walk: &'w Walk<'_, Loose>) -> Vec<&'w str> {
        let mut kept = paths(&walk.rules.files);
        kept.sort_unstable();
        kept
    }

    /// A directory whose listing fails partway keeps none of its files,
    /// but a subdirectory already queued from it is still walked, and an
    /// earlier directory's files stay.
    #[test]
    fn a_directory_failing_mid_stream_drops_its_files_only() {
        let root = tree(&["a/one.uasset", "b/two.uasset", "b/sub/"]);
        let at = |name: &str| root.path().join(name);
        let mut walk = loose_walk(root.path());
        Loose::read_dir(&mut walk, &at("a"), fs::read_dir(at("a")).unwrap(), 1).unwrap();
        let denied = [Err(io::Error::from(io::ErrorKind::PermissionDenied))];
        let b = fs::read_dir(at("b")).unwrap().chain(denied);
        Loose::read_dir(&mut walk, &at("b"), b, 1).unwrap();
        assert_eq!(loose_paths(&walk), ["a/one.uasset"]);
        assert!(walk.rules.failed.is_none());
        let queued: Vec<&Path> = walk.pending.iter().map(|(p, _)| p.as_path()).collect();
        assert_eq!(queued, [at("b/sub")]);
        let (_, skipped) = walk.into_parts();
        let [notice]: [DiscoverNotice; 1] = skipped.try_into().unwrap();
        assert_eq!(notice.path(), at("b"));
        assert_eq!(notice.reason(), DiscoverReason::Unreadable);
        let kind = notice.error().map(io::Error::kind);
        assert_eq!(kind, Some(io::ErrorKind::PermissionDenied));
    }

    /// Unix only: a directory dropped for a failed entry keeps none of
    /// its file, file-link or special-file notices either, only its one
    /// `Unreadable` notice; an earlier directory's notices stay.
    #[cfg(unix)]
    #[test]
    fn a_dropped_directory_leaves_one_notice() {
        let root = tree(&["a/one.uasset", "b/two.uasset"]);
        let at = |name: &str| root.path().join(name);
        std::os::unix::fs::symlink(at("a/one.uasset"), at("a/link.uasset")).unwrap();
        std::os::unix::fs::symlink(at("b/two.uasset"), at("b/link.uasset")).unwrap();
        let mut walk = loose_walk(root.path());
        Loose::read_dir(&mut walk, &at("a"), fs::read_dir(at("a")).unwrap(), 1).unwrap();
        let denied = [Err(io::Error::from(io::ErrorKind::PermissionDenied))];
        let b = fs::read_dir(at("b")).unwrap().chain(denied);
        Loose::read_dir(&mut walk, &at("b"), b, 1).unwrap();
        let (_, skipped) = walk.into_parts();
        let notices: Vec<_> = skipped
            .iter()
            .map(|n| (n.path().to_path_buf(), n.reason()))
            .collect();
        let want = [
            (at("a/link.uasset"), DiscoverReason::SymlinkedFile),
            (at("b"), DiscoverReason::Unreadable),
        ];
        assert_eq!(notices, want);
    }

    /// Unix only: a dropped directory's subdirectories left out whole
    /// keep their notices, here one left out by name and one as a link,
    /// since the walk queued neither and nothing else says their subtrees
    /// are missing; the notice for a file link in it goes with its files,
    /// as does that for a directory link refused by its name, a leaf. A
    /// directory read whole before it keeps its own such notice.
    #[cfg(unix)]
    #[test]
    fn a_dropped_directory_keeps_its_left_out_subtrees_notices() {
        let root = tree(&["a/bad\\name/", "b/two.uasset", "b/d./", "other/"]);
        let at = |name: &str| root.path().join(name);
        std::os::unix::fs::symlink(at("other"), at("b/dir_link")).unwrap();
        std::os::unix::fs::symlink(at("b/two.uasset"), at("b/file_link.uasset")).unwrap();
        std::os::unix::fs::symlink(at("other"), at("b/l.")).unwrap();
        let mut walk = loose_walk(root.path());
        Loose::read_dir(&mut walk, &at("a"), fs::read_dir(at("a")).unwrap(), 1).unwrap();
        let denied = [Err(io::Error::from(io::ErrorKind::PermissionDenied))];
        let b = fs::read_dir(at("b")).unwrap().chain(denied);
        Loose::read_dir(&mut walk, &at("b"), b, 1).unwrap();
        let (_, skipped) = walk.into_parts();
        let notices: Vec<_> = skipped
            .iter()
            .map(|n| (n.path().to_path_buf(), n.reason()))
            .collect();
        let want = [
            (at("a/bad\\name"), DiscoverReason::UnportableName),
            (at("b"), DiscoverReason::Unreadable),
            (at("b/d."), DiscoverReason::UnportableName),
            (at("b/dir_link"), DiscoverReason::SymlinkedDirectory),
        ];
        assert_eq!(notices, want);
    }

    /// `dir`'s entries sorted by name, so a test reads them in a known
    /// order.
    #[cfg(unix)]
    fn sorted_entries(dir: &Path) -> Vec<io::Result<fs::DirEntry>> {
        let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(Result::unwrap).collect();
        entries.sort_by_key(fs::DirEntry::file_name);
        entries.into_iter().map(Ok).collect()
    }

    /// Unix only: a dropped directory whose subtree notices sit between
    /// notices for links to files keeps the notices before it, then its
    /// subtree notices in the order read, then its own `Unreadable` one.
    #[cfg(unix)]
    #[test]
    fn a_dropped_directory_keeps_its_subtree_notices_in_order() {
        let root = tree(&[
            "a/one.uasset",
            "b/p_two.uasset",
            "b/b_bad\\name/",
            "b/e_bad\\dir/",
            "other/",
        ]);
        let at = |name: &str| root.path().join(name);
        let link = |target: &str, name: &str| {
            std::os::unix::fs::symlink(at(target), at(name)).unwrap();
        };
        link("a/one.uasset", "a/l1.uasset");
        link("a/one.uasset", "a/l2.uasset");
        link("b/p_two.uasset", "b/a_link.uasset");
        link("other", "b/c_dir_link");
        link("b/p_two.uasset", "b/d_link.uasset");
        let mut walk = loose_walk(root.path());
        Loose::read_dir(&mut walk, &at("a"), sorted_entries(&at("a")), 1).unwrap();
        let mut b = sorted_entries(&at("b"));
        b.push(Err(io::Error::from(io::ErrorKind::PermissionDenied)));
        Loose::read_dir(&mut walk, &at("b"), b, 1).unwrap();
        let notices: Vec<_> = walk
            .skipped
            .iter()
            .map(|n| (n.path().to_path_buf(), n.reason()))
            .collect();
        let want = [
            (at("a/l1.uasset"), DiscoverReason::SymlinkedFile),
            (at("a/l2.uasset"), DiscoverReason::SymlinkedFile),
            (at("b/b_bad\\name"), DiscoverReason::UnportableName),
            (at("b/c_dir_link"), DiscoverReason::SymlinkedDirectory),
            (at("b/e_bad\\dir"), DiscoverReason::UnportableName),
            (at("b"), DiscoverReason::Unreadable),
        ];
        assert_eq!(notices, want);
    }

    /// A directory listed whole keeps its files and gets no notice.
    #[test]
    fn a_directory_listed_whole_keeps_its_files() {
        let root = tree(&["a/one.uasset", "a/two.uasset"]);
        let a = root.path().join("a");
        let mut walk = loose_walk(root.path());
        Loose::read_dir(&mut walk, &a, fs::read_dir(&a).unwrap(), 1).unwrap();
        assert_eq!(loose_paths(&walk), ["a/one.uasset", "a/two.uasset"]);
        assert!(walk.into_parts().1.is_empty());
    }

    /// An entry whose type can't be read marks its directory for dropping
    /// when the error describes it, and ends the listing otherwise.
    #[test]
    fn an_untyped_loose_entry_marks_its_directory() {
        let mut walk = loose_walk(Path::new("Mods"));
        let denied = io::Error::from(io::ErrorKind::PermissionDenied);
        Loose::unreadable_entry(&mut walk, "Mods/a".into(), denied).unwrap();
        let kind = walk.rules.failed.as_ref().map(|(_, e)| e.kind());
        assert_eq!(kind, Some(io::ErrorKind::PermissionDenied));
        assert!(walk.skipped.is_empty());

        let mut walk = loose_walk(Path::new("Mods"));
        let error = io::Error::from(io::ErrorKind::OutOfMemory);
        let err = Loose::unreadable_entry(&mut walk, "Mods/a".into(), error).unwrap_err();
        assert!(matches!(
            listing_fault(err),
            DiscoveryFault::Unreadable { .. }
        ));
        assert!(walk.rules.failed.is_none());
    }

    /// An entry under the root that fails ends the listing with an error
    /// naming the entry, not just the root.
    #[test]
    fn a_failed_root_entry_is_named_in_the_error() {
        let root = tree(&[]);
        let mut walk = loose_walk(root.path());
        let gone = io::Error::from(io::ErrorKind::NotFound);
        Loose::unreadable_entry(&mut walk, root.path().join("a.uasset"), gone).unwrap();
        let err = Loose::read_dir(&mut walk, root.path(), [], 0).unwrap_err();
        let DiscoveryFault::Unreadable { source } = listing_fault(err) else {
            panic!("not unreadable");
        };
        assert_eq!(source.kind(), io::ErrorKind::NotFound);
        assert!(source.to_string().contains("a.uasset"), "{source}");
    }

    /// Discovery leaves out an entry refused by its name as a leaf, since
    /// it drops no directory's notices.
    #[test]
    fn a_name_left_out_unportable_by_discovery_is_noticed() {
        let mut walk = walk(Path::new("Paks"));
        Discover::unportable(&mut walk, "Paks/d".into(), true).unwrap();
        Discover::unportable(&mut walk, "Paks/f".into(), false).unwrap();
        let found = walk.finish();
        assert_eq!(found.archives, Vec::<PathBuf>::new());
        let notices: Vec<_> = found
            .skipped
            .iter()
            .map(|n| (n.path(), n.reason()))
            .collect();
        let unportable = DiscoverReason::UnportableName;
        assert_eq!(
            notices,
            [
                (Path::new("Paks/d"), unportable),
                (Path::new("Paks/f"), unportable)
            ]
        );
    }

    /// Discovery leaves out an entry whose type can't be read on its own.
    #[test]
    fn an_untyped_entry_is_left_out_by_discovery() {
        let mut walk = walk(Path::new("Paks"));
        let denied = io::Error::from(io::ErrorKind::PermissionDenied);
        Discover::unreadable_entry(&mut walk, "Paks/a".into(), denied).unwrap();
        let [notice]: [DiscoverNotice; 1] = walk.finish().skipped.try_into().unwrap();
        assert_eq!(notice.path(), Path::new("Paks/a"));
        assert_eq!(notice.reason(), DiscoverReason::Unreadable);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn max_loose_entries_is_1048576() {
        assert_eq!(max_loose_entries(), 1_048_576);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn max_loose_depth_is_32() {
        assert_eq!(max_loose_depth(), 32);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn max_loose_path_bytes_is_256_mib() {
        assert_eq!(max_loose_path_bytes(), 256 * 1024 * 1024);
    }

    /// A kept file is charged its path below the root, which is what the
    /// index stores; a queued directory its full path. The cap is
    /// inclusive.
    #[test]
    fn the_loose_path_byte_cap_charges_relative_file_paths() {
        let root = tree(&["d/a.uasset", "b.uasset"]);
        let full_dir = root.path().join("d").as_os_str().len();
        let total = full_dir + "d/a.uasset".len() + "b.uasset".len();

        let tree = list_loose_within(root.path(), path_budget(total)).unwrap();
        assert_eq!(paths(&tree.files), ["b.uasset", "d/a.uasset"]);

        let err = list_loose_within(root.path(), path_budget(total - 1)).unwrap_err();
        let fault = listing_fault(err);
        assert!(
            matches!(fault, DiscoveryFault::TooManyPathBytes { cap } if cap == total - 1),
            "{fault}"
        );
    }

    fn loose_files(paths: &[&str]) -> Vec<LooseFile> {
        let file = |path: &&str| LooseFile {
            path: (*path).to_owned(),
            size: 0,
            identity: None,
        };
        paths.iter().map(file).collect()
    }

    /// The index is sorted by path bytes, so `Z` sorts before `a`, and
    /// holds each path once.
    #[test]
    fn the_loose_index_is_sorted_by_bytes_and_deduplicated() {
        let mut files = loose_files(&["b", "a/x", "Z", "b", "a"]);
        build_index(&mut files);
        assert_eq!(paths(&files), ["Z", "a", "a/x", "b"]);
    }

    #[test]
    fn a_loose_listing_comes_out_indexed() {
        let root = tree(&["b.uasset", "a/z.uasset", "a.uasset"]);
        let tree = list_loose(root.path()).unwrap();
        assert_eq!(paths(&tree.files), ["a.uasset", "a/z.uasset", "b.uasset"]);
    }

    /// Each kept file's room in the index is reserved fallibly, after
    /// its path is charged.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn loose_index_reservation_failure_is_allocation_fault() {
        use crate::error::{AllocationContext, IndexParseFault};
        use crate::seams::{PakSeam, SeamSite};

        let root = tree(&["a.uasset", "b.uasset"]);
        let armed = |skip| {
            let _guard = crate::testing::oom::arm_at(SeamSite::Pak(PakSeam::LooseIndex), skip);
            match list_loose_within(root.path(), limits(8, 8)) {
                Ok(_) => None,
                Err(PaksmithError::InvalidIndex {
                    fault:
                        IndexParseFault::AllocationFailed {
                            context, requested, ..
                        },
                }) => Some((context, requested)),
                Err(err) => panic!("skip {skip}: {err:?}"),
            }
        };
        let fault = Some((AllocationContext::LooseIndex, 1));
        assert_eq!([0, 1, 2].map(armed), [fault, fault, None]);
    }

    /// `dir`'s entries, read before `change` alters the tree, so a walk
    /// over them sees each entry's type from the listing and its stat
    /// from after the change.
    fn entries_then(dir: &Path, change: impl FnOnce()) -> Vec<io::Result<fs::DirEntry>> {
        let entries = fs::read_dir(dir).unwrap().collect();
        change();
        entries
    }

    /// The single notice `walk` gave, by path, reason and error kind.
    fn only_notice(walk: Walk<'_, Loose>) -> (PathBuf, DiscoverReason, Option<io::ErrorKind>) {
        let (_, skipped) = walk.into_parts();
        let [notice]: [DiscoverNotice; 1] = skipped.try_into().unwrap();
        let kind = notice.error().map(io::Error::kind);
        (notice.path().to_path_buf(), notice.reason(), kind)
    }

    #[test]
    fn a_loose_file_is_listed_with_its_size() {
        let root = tree(&["a.uasset"]);
        fs::write(root.path().join("b.uasset"), b"12345").unwrap();
        let tree = list_loose(root.path()).unwrap();
        let sizes: Vec<(&str, u64)> = tree.files.iter().map(|f| (&*f.path, f.size)).collect();
        assert_eq!(sizes, [("a.uasset", 0), ("b.uasset", 5)]);
    }

    /// A file gone between its directory's listing and its stat leaves
    /// that directory out; at the root it ends the listing.
    #[test]
    fn a_file_gone_before_its_stat_fails_its_directory() {
        let root = tree(&["top.uasset", "d/a.uasset", "d/gone.uasset"]);
        let at = |name: &str| root.path().join(name);
        let gone = |name: &str| {
            let file = at(name);
            move || fs::remove_file(file).unwrap()
        };

        let mut walk = loose_walk(root.path());
        let entries = entries_then(&at("d"), gone("d/gone.uasset"));
        Loose::read_dir(&mut walk, &at("d"), entries, 1).unwrap();
        assert!(walk.rules.files.is_empty());
        let want = (
            at("d"),
            DiscoverReason::Unreadable,
            Some(io::ErrorKind::NotFound),
        );
        assert_eq!(only_notice(walk), want);

        let mut walk = loose_walk(root.path());
        let entries = entries_then(root.path(), gone("top.uasset"));
        let err = Loose::read_dir(&mut walk, root.path(), entries, 0).unwrap_err();
        let DiscoveryFault::Unreadable { source } = listing_fault(err) else {
            panic!("not unreadable");
        };
        assert_eq!(source.kind(), io::ErrorKind::NotFound);
    }

    /// A file that stopped being a regular file after its entry was typed
    /// is left out, not indexed with the new entry's size. The entry is
    /// handed to the rules as a file directly, as the walk does once it
    /// has typed one, so no filesystem's cached entry type is relied on.
    #[test]
    fn a_file_turned_directory_since_listing_is_left_out() {
        let root = tree(&["b.uasset/"]);
        let b = root.path().join("b.uasset");
        let mut walk = loose_walk(root.path());
        Loose::file(&mut walk, b.clone()).unwrap();
        assert!(walk.rules.files.is_empty());
        assert_eq!(
            only_notice(walk),
            (b, DiscoverReason::NotARegularFile, None)
        );
    }

    /// A file turned directory since its entry was typed, or on unix a
    /// link to one, is left out as a subtree, so its notice outlives a
    /// drop of the directory holding it; one turned link to a file is a
    /// leaf, its notice going with that directory's files.
    #[test]
    fn a_file_turned_directory_is_left_out_as_a_subtree() {
        let root = tree(&["a.uasset", "b.uasset/"]);
        let at = |name: &str| root.path().join(name);
        let mut walk = loose_walk(root.path());
        Loose::file(&mut walk, at("b.uasset")).unwrap();
        assert_eq!(walk.rules.subtrees, [0]);
        #[cfg(unix)]
        {
            link(at("b.uasset"), &at("c.uasset"));
            link(at("a.uasset"), &at("d.uasset"));
            Loose::file(&mut walk, at("d.uasset")).unwrap();
            Loose::file(&mut walk, at("c.uasset")).unwrap();
            assert_eq!(walk.rules.subtrees, [0, 2]);
        }
        let mut notices = walk.skipped.iter().map(DiscoverNotice::reason);
        assert!(notices.all(|r| r == DiscoverReason::NotARegularFile));
    }

    /// An entry left out by its name alone is a subtree when it is a
    /// directory, so its notice outlives a drop of the directory holding
    /// it, and a leaf otherwise.
    #[test]
    fn a_name_left_out_unportable_keeps_its_subtree_notice() {
        let root = tree(&[]);
        let at = |name: &str| root.path().join(name);
        let mut walk = loose_walk(root.path());
        Loose::unportable(&mut walk, at("d"), true).unwrap();
        Loose::unportable(&mut walk, at("f"), false).unwrap();
        assert_eq!(walk.rules.subtrees, [0]);
        let mut notices = walk.skipped.iter().map(DiscoverNotice::reason);
        assert!(notices.all(|r| r == DiscoverReason::UnportableName));
    }

    /// Unix only: a file turned special file since its entry was typed,
    /// or turned link that can't be followed, is a leaf; the dangling
    /// link is left out as unreadable, with the error that stopped it.
    #[cfg(unix)]
    #[test]
    fn a_file_turned_special_or_dangling_link_is_a_leaf() {
        let root = tree(&[]);
        let at = |name: &str| root.path().join(name);
        make_fifo(&at("pipe.uasset"));
        link(at("gone"), &at("dangling.uasset"));
        let mut walk = loose_walk(root.path());
        Loose::file(&mut walk, at("pipe.uasset")).unwrap();
        Loose::file(&mut walk, at("dangling.uasset")).unwrap();
        assert_eq!(walk.rules.subtrees, [0; 0]);
        let (_, skipped) = walk.into_parts();
        let notices: Vec<_> = skipped
            .iter()
            .map(|n| {
                (
                    n.path().to_path_buf(),
                    n.reason(),
                    n.error().map(io::Error::kind),
                )
            })
            .collect();
        let want = [
            (
                at("dangling.uasset"),
                DiscoverReason::Unreadable,
                Some(io::ErrorKind::NotFound),
            ),
            (at("pipe.uasset"), DiscoverReason::NotARegularFile, None),
        ];
        assert_eq!(notices, want);
    }

    /// Windows only: a file turned link since its entry was typed is
    /// classified by the link's own type without touching its target. A
    /// junction, live or dangling, is a subtree, and a file symbolic link
    /// a leaf, each with one `NotARegularFile` notice and no error. A
    /// file link needs a privilege some hosts lack, so without it only
    /// the junctions are checked.
    #[cfg(windows)]
    #[test]
    fn a_file_turned_link_on_windows_is_classified_by_its_own_type() {
        use crate::regular_file::test_support::{make_junction, symlink_made};

        let root = tree(&["real/", "gone/", "a.uasset"]);
        let at = |name: &str| root.path().join(name);
        make_junction(root.path(), "live.uasset", "real");
        make_junction(root.path(), "dangling.uasset", "gone");
        fs::remove_dir(at("gone")).unwrap();
        let mut walk = loose_walk(root.path());
        Loose::file(&mut walk, at("live.uasset")).unwrap();
        Loose::file(&mut walk, at("dangling.uasset")).unwrap();
        assert_eq!(walk.rules.subtrees, [0, 1]);
        let mut left_out = 2;
        let made = std::os::windows::fs::symlink_file("a.uasset", at("f.uasset"));
        if symlink_made(made) {
            Loose::file(&mut walk, at("f.uasset")).unwrap();
            assert_eq!(walk.rules.subtrees, [0, 1]);
            left_out += 1;
        }
        assert_eq!(walk.skipped.len(), left_out);
        for notice in &walk.skipped {
            assert_eq!(notice.reason(), DiscoverReason::NotARegularFile);
            assert!(notice.error().is_none(), "{notice:?}");
        }
    }

    /// A file swapped for a link to a file after its entry was typed is
    /// left out, its stat taken without following the link.
    #[cfg(unix)]
    #[test]
    fn a_file_turned_link_since_listing_is_left_out() {
        let root = tree(&["a.uasset"]);
        let (a, b) = (root.path().join("a.uasset"), root.path().join("b.uasset"));
        link(&a, &b);
        let mut walk = loose_walk(root.path());
        Loose::file(&mut walk, b.clone()).unwrap();
        assert!(walk.rules.files.is_empty());
        assert_eq!(
            only_notice(walk),
            (b, DiscoverReason::NotARegularFile, None)
        );
    }

    /// Unix only: each kept file carries its device and inode.
    #[cfg(unix)]
    #[test]
    fn a_loose_file_is_listed_with_its_identity() {
        use std::os::unix::fs::MetadataExt;

        let root = tree(&["a.uasset"]);
        let found = fs::metadata(root.path().join("a.uasset")).unwrap();
        let tree = list_loose(root.path()).unwrap();
        assert_eq!(tree.files[0].identity, Some((found.dev(), found.ino())));
    }

    #[cfg(not(unix))]
    #[test]
    fn a_loose_file_has_no_identity_off_unix() {
        let root = tree(&["a.uasset"]);
        let tree = list_loose(root.path()).unwrap();
        assert_eq!(tree.files[0].identity, None);
    }
}
