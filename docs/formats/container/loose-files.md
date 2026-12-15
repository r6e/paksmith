# Loose cooked files (a directory as a container)

> A directory of cooked files on disk, as a mod or an editor build ships
> them, read as one container whose entries are its files.

## Overview

A cook writes each package as files: `X.uasset` or `X.umap`, its
`X.uexp` when the package is split, and `X.ubulk` or `X.uptnl` for bulk
data (see [`../asset/companion-resolution.md`](../asset/companion-resolution.md)).
A pak packs those files; a loose tree is the same files left in a
directory, at the paths the pak would give them below its mount point.
An IoStore container holds the same packages converted to its own
package format, in chunks (see [`iostore-utoc.md`](iostore-utoc.md)).
There is no index and no header: the directory listing is the
container's table of contents.

Read [`pak.md`](pak.md) first for mount points and for how archives
override one another, which a loose tree takes part in.

## Versions

| UE version range | Wire-format change | Source |
|------------------|---------------------|--------|
| all | none: a loose tree has no container format, and each file inside keeps its own | — |

## Wire layout

None. An entry is a regular file, its bytes the entry's bytes. The
directory gives each entry only its path relative to the root, the
segments below it joined with `/`; a mount point is applied by whatever
mounts the tree, as for a pak. Under the mount point `../../../Game/`,
the file at `Content/A.uasset` below the root is read at the virtual
path `Game/Content/A.uasset`.

## Variants

### CUE4Parse's loose provider

CUE4Parse registers the loose files of every directory it is given. A
`.uproject` file at the directory's top makes the search recurse
whatever the caller asked, registers no container (no `.pak` or
`.utoc`, nor an APK or an on-demand TOC), and makes the mount point the
`.uproject`'s stem followed by `/` rather than the directory's own
name[^1]. An entry's path is the
mount point followed by the file's path relative
to the provider's working directory, with `\` turned to `/`[^2]. Only a
file whose extension is one CUE4Parse knows (`uasset`, `umap`, `uexp`,
`ubulk`, `uptnl`, `ini`, `locres`, audio banks and a few more) is kept,
case ignored[^3]; a later file at the same path, under the provider's
path comparer, replaces an earlier one[^1]. The comparer is the
caller's, `StringComparer.Ordinal`, case-sensitive, by default[^5].
FModel builds it case-insensitive, but for one game case-sensitive[^4].

CUE4Parse adds the loose files at read order 0[^1][^6]. An archive's
read order is 3, plus 100 or more for a `_P` archive[^7], and a path is
looked up from the highest read order down[^6]. A loose file therefore
ranks below every archive, base or patch.

## Caps & limits

| Cap | Value | Refusal |
|-----|-------|---------|
| Directory entries listed, directories included | 1,048,576 | `LooseListing` with `TooManyEntries` |
| Levels below the root | 32 | `LooseListing` with `TooDeep` |
| Path bytes charged: each kept file's path below the root, each queued directory's and notice's full path | 256 MiB | `LooseListing` with `TooManyPathBytes` |
| Bytes a file may hold for a read to take it | 8 GiB, as a pak entry | `LooseEntry` with `TooLarge`, as is a whole read past `usize::MAX` off 64-bit |

Each is a constant with a `__test_utils` accessor.

## Verification

No fixture: tests build each tree in a temporary directory. Cross-checked
against CUE4Parse's loose provider ([`Variants`](#variants)); paksmith
differs from it on purpose in keeping every regular file with a
portable path but a container and taking the mount point from the
caller. It compares paths
byte for byte, like CUE4Parse's default comparer and unlike FModel's.
It ranks a loose tree as CUE4Parse does, below every archive, only when
the caller mounts it first in a set.

## Paksmith implementation

**Status:** `complete`.

`container::open_loose` lists `root` once and returns a `Mount` at the
virtual root `LooseOptions::with_mount_point` names, `../../../` by
default, with a notice for each entry it leaves out other than a
container. Paths compare byte for byte, as in a `MountedSet`, so
`A.uasset` and `a.uasset` are two entries. The listing lives in
`container/discover.rs`, sharing discovery's walk; the reader lives in
`container/loose.rs`.

- Every regular file with a portable path is an entry but a `.pak`,
  `.utoc` or `.ucas` (last extension, ASCII case ignored). A portable
  path's names are UTF-8, hold no `\` or `:`, don't end in `.` or a
  space, and aren't Win32 device names, so none names a different file
  on Windows: a drive path, a stream, a sibling or a device. There, a
  trailing `.` or space is dropped, so `d.` names a sibling `d`,
  perhaps a link. `C:a` is relative to drive `C`'s working directory,
  and `a:b` names an alternate data stream of `a`. A name whose stem,
  up to the first `.` or `:` with trailing spaces dropped, is `CON`,
  `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, or `COM` or `LPT` followed
  by `1`-`9`, `¹`, `²` or `³`, in any case, can open a device: `NUL`,
  `con.uasset` and `com1.txt` can, while `com0` and `console.uasset`
  can't. Every platform refuses the same names, and a directory with
  an unportable name is left out unread. A name Win32 can't open at
  all, such as `a?b`, is still listed, and a read of it fails there.
  The engine mounts a `.pak`, or a `.utoc` with its `.ucas` partitions,
  as a container in its own right, so the listing passes over all
  three without a notice. CUE4Parse keeps none of the three as a loose
  file: without a `.uproject` it registers a `.pak` or `.utoc` as a
  container[^1], and none is a known extension[^1][^3]. Dotfiles are
  entries.
- No link the listing finds below the root is listed, opened or read
  through. Off Windows the listing stats a link's target to name its
  notice: that stat can reach outside the root, a network mount
  included, trigger an automount, block, or end the open as
  `LooseListing` when it fails in a way that says nothing about the
  link. On Windows the listing classifies a link by its own type, a
  junction as a directory link, without touching its target. There a
  link is a name-surrogate reparse point, a symbolic link or a
  junction; any other reparse point, such as a cloud-files placeholder
  or a deduplicated file, is listed and read as the file or directory
  it presents, through its filter, which can fetch its contents from a
  provider. A link to a file or a directory, a special file, and an
  unportable name are left out with a notice. A read refuses a file
  whose path below the root is a link when it is read. The root itself is
  the caller's: a link there is followed, it isn't checked again, and
  a relative root resolves against the working directory at each read.
  Some windows remain. A directory swapped for a link while the listing
  runs is listed through it. A link swapped in between a read's stats
  and its open is followed. On Windows, following either link can
  contact its target, a UNC share included. A FIFO swapped in between
  the stats and the open blocks the read; the check on the opened file
  then decides what is read. A hard link is an ordinary file, so a file
  elsewhere on the volume can be read through one made before the
  listing. A process that can write to the tree is the caller's own
  trust domain.
- A directory is listed whole or not at all: one whose listing fails
  partway, or holds an entry that can't be typed or stat'd, keeps none
  of its files and gets one `Unreadable` notice. Its subdirectories
  left out whole keep their notices; its other entries' notices go with
  its files, a link refused for its name among them, as a leaf even when
  it names a directory. At the root, that ends the open. An error that
  says nothing about the entry itself ends the open at any depth, as
  `LooseListing`.
- A read fails closed on a file gone, replaced or resized since the
  listing, as `PaksmithError::LooseEntry`: `Vanished` when it is gone,
  `Replaced` when its path no longer names a regular file or, on Unix,
  the same device and inode, and `Resized` when its length differs. It
  never reads as `EntryNotFound`, so a set never falls through to
  another mount's copy. A file deleted and recreated at its listed
  length can reuse its device and inode and pass. Off Unix the opened
  file's type and length are checked, but not its device and inode, so
  a same-length replacement is read, and anywhere a file rewritten in
  place at its listed length is read as it now is.
- To rank a loose tree below the paks it is mounted with, mount it first
  in a `MountedSet`.
- `LooseOptions::with_read_budget` gives the container a read budget,
  as a pak reader can take; its rustdoc gives the accounting.

## References

[^1]: `FabianFG/CUE4Parse/CUE4Parse/FileProvider/DefaultFileProvider.cs@1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` —
    L65 adds the loose files with no read order; L73 keys them by
    `PathComparer`; L78-L87 take the mount point from the `.uproject`
    stem or the directory's name; L91 makes
    the search recursive with a `.uproject`; L97-L101 load APKs, L104
    registers containers and L111-L116 on-demand TOCs, each only
    without one; L124-L125 keep only known extensions; L130-L131
    store each file at its path, a later one replacing an earlier.
[^2]: `FabianFG/CUE4Parse/CUE4Parse/FileProvider/Objects/OsGameFile.cs@1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` —
    L25-L32 (`GetPath`): the path relative to the working directory, `\`
    replaced by `/`, after the mount point.
[^3]: `FabianFG/CUE4Parse/CUE4Parse/FileProvider/Objects/GameFile.cs@1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` —
    L15-L23 list the package, payload and other known extensions; L28
    compares them ignoring case.
[^4]: `4sval/FModel/FModel/ViewModels/CUE4ParseViewModel.cs@83e39a4268daca51502b01490644e2bcf78fe0b7` —
    L140 sets the path comparer to `StringComparer.OrdinalIgnoreCase`,
    which L177 hands the default provider; L172 gives `GAME_BlackStigma`'s
    `StringComparer.Ordinal`.
[^5]: `FabianFG/CUE4Parse/CUE4Parse/FileProvider/AbstractFileProvider.cs@1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` —
    L66 makes the path comparer `StringComparer.Ordinal` when the caller
    passes none.
[^6]: `FabianFG/CUE4Parse/CUE4Parse/FileProvider/Vfs/FileProviderDictionary.cs@1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` —
    L129 defaults `AddFiles`' `readOrder` to 0; L191 looks a path up in
    each added set from the highest read order down.
[^7]: `FabianFG/CUE4Parse/CUE4Parse/UE4/VirtualFileSystem/AbstractVfsReader.cs@1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` —
    L77 starts an archive's `ReadOrder` at `GetPakOrderFromPakFilePath`,
    which L122 returns as 3; L78-L97 add 100 times a chunk version, at
    least 1, for a `_P` archive. `AesVfsReaderForProvider.cs` L14,
    at the same commit, adds the archive's files at that order.
