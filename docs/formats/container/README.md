# Container formats

Archive formats that hold cooked UE content on disk. A paksmith run starts
here — the container reader yields entries, which the asset layer then
deserializes.

Two top-level formats are in scope:

- **`.pak`** — the legacy archive format. One file. On-disk versions V1
  through V11 cover UE 4.0 through UE 5.6 (UE 5.7 moved to V12).
  Paksmith's primary container today.
- **IoStore** (`.utoc` + `.ucas`) — UE4.25+ replacement for `.pak`.

A directory of loose cooked files can stand in for a container too:
[`loose-files.md`](loose-files.md).

Encryption, compression, and on-disk integrity are documented separately:
see `../crypto/README.md` and `../compression/README.md`.
