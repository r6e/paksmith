# ADR 0001: Load a user-supplied Oodle library at runtime

- **Status:** Accepted
- **Date:** 2026-11-30
- **Tracking issue:** #1082
- **Decided by:** the maintainer

## Context

paksmith recognises Oodle at every layer and refuses to decode it:

- **pak:** a v3-v7 method ID `4` or a v8+ footer slot named `"Oodle"`
  resolves to `CompressionMethod::Oodle`, which `pak_decode_route` in
  `container/pak/mod.rs` sends to `PakDecodeRoute::Undecodable`. A read
  returns `DecompressionFault::UnsupportedMethod`; verify needs no decoder
  and, from v5, hashes a plaintext Oodle entry's compressed blocks.
- **bulk data:** v2 chunk format byte `2` returns
  `AssetParseFault::UnsupportedBulkCompression` (`asset/bulk_data.rs`).
- **.usmap:** compression byte `1` returns
  `MappingsParseFault::UsmapCompressionUnsupported` (`asset/mappings.rs`).

Oodle is proprietary, and its decoder is not redistributable
([`oodle.md`](../formats/compression/oodle.md)). The references get a
library as follows:

- **FModel** initialises Oodle at startup, from the main window's `Loaded`
  handler, and skips native Oodle on a CPU without AVX2. Otherwise it
  hands CUE4Parse a path under `<OutputDirectory>/.data/`, and CUE4Parse
  downloads the library there when no file exists, with no prompt.[^1][^2]
- **CUE4Parse** decodes Oodle with the managed OodleSharp until
  `OodleHelper` initialises a native library. When it does not use an
  Oodle embedded in CUE4Parse-Natives, `OodleHelper` downloads the library
  if no file exists at its path, from a pinned WorkingRobot/OodleUE
  release (`2026-06-04-1357`, which its comment labels Oodle 2.9.16). It
  fetches x64 zips only and checks no hash, checksum or signature; a file
  already at the path loads as is.[^2] The release API lists a SHA-256
  for each asset, which CUE4Parse does not consult.[^5]
- **repak** downloads from a raw URL on WorkingRobot/OodleUE's mutable
  `main` branch and checks the SHA-256 of a fresh download before writing
  it next to the executable. A file already there loads unchecked, on
  purpose: the check is commented out so that users can substitute other
  versions. Its CLI enables the `oodle` feature by default.[^4]

The OodleUE README says the distributable Oodle Data binaries go only up
to 2.9.10, that using its assets means agreeing to the Unreal Engine EULA,
and that the repository may be taken down if Epic Games or RAD object.
Its build matrix and the release CUE4Parse pins have no macOS build.[^5]

The workspace has no `unsafe` code today. `unsafe_code = "deny"` (not
`forbid`) is set in `[workspace.lints.rust]` in the root `Cargo.toml`, and
every crate opts in with `[lints] workspace = true`.

## Decision

1. **Load-only.** paksmith does not download an Oodle library. Download is
   deferred, not rejected, until all of these hold:
   - a source per platform that cannot change once pinned and that its
     maintainer keeps available;
   - a per-file digest;
   - a library confirmed to load on `aarch64-apple-darwin`;
   - an explicit user action per download, with the EULA shown.
2. **The crate.** A new leaf crate, `paksmith-oodle`, holds the FFI.
   `paksmith-core` depends on it, and the CLI and GUI still depend only on
   core. Only its `ffi` module and its `[[example]]` test stub allow
   `unsafe_code`. It uses libloading 0.8.9, the one version `Cargo.lock`
   resolves today, which only the GUI's dependencies pull in now. It is a
   default member and shares the workspace version.
3. **Trust.** A library loads only if its SHA-256 is on the built-in
   allowlist or the user pinned it; either suffices, and a pin never
   narrows the allowlist. The allowlist is
   exactly the five 2.9.10 digests in repak's `oodle_loader`.[^4] The crate
   carries them as constants, with a test that pins them to that source,
   so the digests have one home. The user pins a digest by flag,
   environment variable, `oodle.toml` or GUI confirmation. An unknown
   digest is refused, and the error names the digest and the pin line to
   add. A file that is not on the allowlist and does not match the digest
   pinned for it is refused as a mismatch, a separate error.
4. **Path.** Only an absolute path the user configured is accepted.
   Relative paths and bare names are refused, not absolutized. paksmith
   loads its private copy (Decision 5) by the copy's absolute path, with no
   search path. If that path is not absolute, as a relative
   `PAKSMITH_CONFIG_DIR` makes it, paksmith refuses to load. Loading
   flags:
   - Windows: `load_with_flags` with
     `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`,
     both of which libloading 0.8.9 exports.[^6] Microsoft documents that
     the first needs a fully qualified path, and that together they search
     the DLL's own directory and then System32 for its dependencies,
     skipping the standard search path.[^8]
   - Unix: `os::unix::Library::open` with `RTLD_NOW | RTLD_LOCAL`, where
     libloading's `Library::new` would pass `RTLD_LAZY | RTLD_LOCAL`.[^6]
5. **Private copy.** The library is copied into a content-addressed
   directory, `<config_dir>/paksmith/oodle/`, which is 0700 on Unix. Before
   every load paksmith opens the copy, hashes it through that handle, and
   loads it while the handle is still open. On Windows the handle is
   opened without write or delete sharing (see Open questions). Whether a
   copy whose name already holds the wrong bytes is replaced or refused,
   and how the quarantine attribute below is read, are decided with the
   private-copy PR.

   **Settled 2026-12-02:** a copy whose name already holds other bytes is
   refused, not replaced.

   On Unix, dlopen opens the copy again by its path,[^6] so the held
   handle does not bind what is mapped. A 0700 directory that paksmith
   creates keeps other accounts out; a process of the same user is
   outside this gate, as in Threat model (a).

   **Note 2026-12-02:** it keeps them out by mode bits only; the Open
   questions row on who can write `oodle/` says what that leaves open.

   On macOS a copy made with std's `fs::copy` keeps any quarantine
   attribute the source had. On Apple targets `fs::copy` calls
   `fclonefileat`, falling back to `fcopyfile` with `COPYFILE_ALL` for a
   regular file;[^7] a local probe (macOS 26.1, APFS) of both calls found
   `com.apple.quarantine` on the copy. No Apple document found states
   this. paksmith reports the attribute with a typed hint and never strips
   it.
6. **Lifetime.** The library loads lazily, the first time paksmith needs
   to decode Oodle. libloading unloads a `Library` on drop, and its Safety
   text says termination routines may run on unload,[^6] so paksmith holds
   the library for the process's lifetime.
7. **Call.** paksmith calls `OodleLZ_Decompress` with the 14 parameters
   that repak and Oodle.NET (which CUE4Parse calls through) both declare,
   `extern "system"` as repak declares it.[^3][^4] The two declarations
   differ in width on 32-bit targets: repak types the decode-buffer base,
   the callback and the callback's user data as `u64`, where Oodle.NET
   uses pointers. The allowlist (Decision 3) includes repak's 32-bit ARM
   Linux library, so paksmith declares those three as pointers, as
   Oodle.NET does. Arguments:
   - fuzzSafe = 1, as both pass;
   - checkCRC = 0, as Oodle.NET and so CUE4Parse pass (repak passes 1);
   - verbosity = 0;
   - null or 0 for the decode-buffer, callback and decoder-memory
     arguments;
   - threadPhase = 3, which is Oodle.NET's `Unthreaded`.

   A result that does not equal the requested length is an error, matching
   CUE4Parse's exact-length check (repak rejects only 0).[^2][^4] The
   output buffer has canary slack past rawLen, and a write into it is an
   error. paksmith takes no global lock around the call; that is a
   decision, not a claim that the library is reentrant (see Open
   questions). paksmith resolves only the symbols it calls. Whether to
   call `OodleCore_Plugins_SetPrintf`, which repak calls once with null to
   silence logging, is decided with the FFI module.

   **Settled 2026-12-03:** paksmith resolves only `OodleLZ_Decompress`
   and does not call `OodleCore_Plugins_SetPrintf`; every call passes
   verbosity = 0. Before the CLI decodes Oodle, a run against an
   allowlisted library, on blocks it decodes and on blocks it fails to
   decode, checks that it writes nothing to stdout or stderr at
   verbosity 0.
8. **Availability.** A public `Codecs` value carried by `PakOpenContext`
   takes the library to pak, bulk data and .usmap, with no process global.
   A missing library is a typed decoder-unavailable fault:
   `DecompressionFault::DecoderUnavailable` for pak,
   `AssetParseFault::BulkDecoderUnavailable` for bulk data and
   `MappingsParseFault::UsmapDecoderUnavailable` for .usmap. A library
   that fails its checks or its load surfaces as a typed fault on the read
   that first needs it.
9. **Settings.** Settings live in `<config_dir>/paksmith/oodle.toml`,
   written through `StagedReplace` with mode 0600. For the library path, a
   flag overrides the environment, which overrides the file; how pins from
   several layers combine, and which pin applies to which library path,
   are decided with the settings PR.
10. **Output cap.** `MAX_OODLE_BLOCK_OUTPUT_BYTES` bounds each block's
    output and is checked before any reservation. Its value is derived
    from evidence (the largest `compression_block_size` across community
    fixtures and references, with headroom) when Oodle decoding lands, with
    a `__test_utils` accessor and an `allocation-caps.md` row.

## Threat model

**(a) A hostile library.** Its initialisers run inside the load call,
before paksmith can resolve any symbol.[^6][^9] They run as the user, in a
process that can hold every configured AES key (a loaded `ProfileStore`
holds them all, and a `PakReader` keeps its key) and core's network
client. The hash check of the private copy is the only rule that judges
the file's bytes before that code runs.

An absolute path does not alone settle which file the OS maps:

- macOS: for a path containing a slash that is not a framework path,
  dlopen(3) first looks in `$DYLD_LIBRARY_PATH` under the path's leaf
  name, and environment variables are ignored when the main executable
  is `set[ug]id` or codesigned with entitlements.[^9] paksmith's release
  packaging (`.github/actions/package/action.yml`) ad-hoc signs its macOS
  binaries and passes neither `--options` nor entitlements.
- Windows: when a redirection file is associated with the application and
  the module exists in the application directory, LoadLibraryEx loads it
  from there and ignores the path it was given.[^8]

Both come from the user's own environment or paksmith's install
directory. SECURITY.md's threat model is a user-local CLI and excludes an
untrusted operator on the same machine, so these are outside this gate.

**(b) Hostile archive content.** Pak blocks, bulk chunks and .usmap
bodies are attacker-controlled input to the library, native code that
paksmith neither builds nor fuzzes. A memory-safety bug in an allowlisted
build is reachable from a crafted archive, in the process (a) describes.
What fuzzSafe = 1 guarantees on crafted input is unverified (see Open
questions).

**(c) A buggy or mismatched library.** A crash inside it cannot be
caught, and ends a GUI session or an extract partway through a write. The
exact-length check and the canary slack (Decision 7) detect a short or
long result and a write into the slack; a write beyond the slack corrupts
the heap unseen. paksmith passes no decoder memory, so whatever working
memory the library uses is outside every paksmith budget and OOM seam. A
helper process would contain a crash from (b) or (c). That is deferred
hardening, at the cost of IPC per block.

## Consequences

Users must obtain a library themselves and pin any that is not one of the
five allowlisted builds. macOS support depends on an open question, and a
crash inside the library ends the process (Threat model (c)).

`paksmith-oodle` brings the first `unsafe` code into the workspace. These
statements need checking, by the change that can make them false:

- **When `paksmith-oodle` is added:** ARCHITECTURE.md's crate count,
  graph and default-members paragraph; the crate lists in README.md, in
  ROADMAP.md's Architecture line and in the project CLAUDE.md, which is
  the maintainer's to edit; the root
  `Cargo.toml` comments on default members and on the released crates'
  version; SECURITY.md's release-PR check; the `parser` path filter in
  `.github/workflows/mutants.yml`, and either default-members membership
  or `-p paksmith-oodle` on its `cargo mutants` calls, since cargo-mutants
  mutates only a virtual workspace's default members (without both, a PR
  touching only the new crate gets no mutation testing); the `msrv` job
  in `.github/workflows/ci.yml`, which names the non-default crates it
  checks; and the release-please configuration, which is the
  maintainer's.
- **When its `unsafe` code lands:** CONTRIBUTING.md's "No `unsafe` code in
  the workspace"; SECURITY.md's scope and its practice "`unsafe` code is
  denied workspace-wide"; the no-`unsafe` rationale in the headers of
  `fuzz_pak_open.rs`, `fuzz_asset_parse.rs`, `fuzz_locres_parse.rs` and
  `fuzz_usmap_parse.rs`; the PR template's "No `unsafe` introduced" line;
  and `deny.toml`'s comment on how libloading arrives.
- **When Oodle decodes:** every statement that paksmith refuses, rejects
  or does not decode Oodle. `git grep -n -i oodle` finds them: Display
  texts and doc comments in core (the Display of
  `MappingsParseFault::UsmapCompressionUnsupported` is a wire-stable
  string), test doc comments, the format docs and their inventory rows,
  and UE_TOOLING.md. Three kinds do not name Oodle: codec lists that name
  every decoded method, such as ARCHITECTURE.md's and
  `pak-block-framing.md`'s; ARCHITECTURE.md's claim that decompression is
  bounded by fallible reservation and structural caps, which paksmith
  cannot enforce inside the library; and SECURITY.md's statements on fuzz
  coverage and adversarial content. The `UsmapCompressionUnsupported`
  Display and the `UnsupportedBulkCompression` doc comment already name a
  Phase 8 loader, so they are stale now.
- **If the macOS release adopts the hardened runtime:** library
  validation, which the hardened runtime enables by default, blocks
  libraries not signed by Apple or with the main executable's Team
  ID,[^12] so loading a user-supplied dylib would need the
  `com.apple.security.cs.disable-library-validation` entitlement. The
  threat model's macOS note, whose reasoning hinges on entitlements,
  would change too.

## Alternatives considered

| Alternative | Why not |
|-------------|---------|
| Auto-download, as FModel and CUE4Parse do | They check no hash. Every source found is either a repository that says it may be taken down or a mutable branch, OodleUE's CI builds nothing for macOS, and paksmith would become the party that fetches EULA-governed binaries.[^2][^4][^5] |
| Any file at the configured path, as repak loads a file already in place[^4] | The pin is the user's explicit consent to run that file's code; repak's hash check guards only a fresh download. |
| Allowlist only | The maintainer judged it too narrow: it admits only repak's five 2.9.10 files. |
| Bundling | The decoder is not redistributable. |
| A pure-Rust or managed decoder (oozextract, ooz/oozle, OodleSharp) | Provenance. ROADMAP calls a reimplementation legally risky, and `oodle.md` ships no reverse-engineered Oodle content. OodleSharp's package calls itself "A C# port of the Oodle compression library";[^10] this ADR's sources establish nothing about how oozextract or ooz/oozle were derived. |
| A module inside core | Core keeps no `unsafe`, and the audit surface stays one small crate. |
| A general native-loader crate, shared with audio SDKs | No audio SDK loads at runtime yet. Generalize or rename `paksmith-oodle` when one does. |
| A process-global `OnceLock`, repak's shape[^4] | Tests can inject a fake with no global state. |
| libloading 0.9 | It adds a second libloading version to GUI builds. Revisit when the GUI's dependencies move to 0.9. |
| checkCRC = 1 | CUE4Parse and Oodle.NET pass 0, and what 1 does on a stream without a CRC is unverified. |
| A helper process | Deferred, not rejected (see the threat model). |

## Open questions (unverified)

| Question | How it is settled |
|----------|-------------------|
| The macOS 2.9.10 dylib's architectures. repak pins one digest for every Mac; paksmith releases only `aarch64-apple-darwin`, and all code in a process shares an architecture,[^11] so it loads the dylib only if the dylib has an arm64 slice. | Inspect the file before macOS support is documented. |
| Whether dlopen of a quarantined dylib is blocked for an ad-hoc-signed app without the hardened runtime. No Apple document found says. | A manual load on macOS before the quarantine hint ships. |
| Windows on ARM64 with the x64 DLL. repak's Windows entry has no architecture condition, and CUE4Parse fetches x64 zips only. | Test on ARM64 hardware before any claim of support. |
| The DLL's own dependencies under the search flags: whether the flags govern loads the DLL makes from its initialisation or after the load returns, and whether API sets, SxS manifests and Known DLLs still apply. | Load an allowlisted DLL on Windows; the test stub is not that DLL. |
| Whether the Windows handle held without write or delete sharing blocks the load itself. | The test stub's run on Windows CI. **Settled 2026-12-04:** it does not. On windows-latest CI, `Decoder::load` loaded the test stub from a verified copy while the copy's handle was still held (#1210). |
| Who can write `<config_dir>/paksmith/oodle/`: on Windows, where Decision 4's flags make it the first directory searched for the DLL's dependencies,[^8] and on any OS when the directory already exists or `PAKSMITH_CONFIG_DIR` puts it under a parent another account controls. | Decided with the private-copy PR. **Settled 2026-12-02:** paksmith creates `oodle/`, asking for mode 0700 on Unix, and any missing parent with the default mode. It refuses an `oodle/` that is a symlink, a junction or not a directory, or on Unix one whose permission bits are not exactly 0700, such as one the umask narrowed, and never changes that mode. It checks no ACL, owner or ancestor on any OS, because SECURITY.md's threat model excludes an untrusted operator on the same machine. So an account that can write a parent of `oodle/` can replace it, and on macOS an access entry `oodle/` inherits from its parent can let another account write it. On Windows std passes no security attributes, so `oodle\` inherits its parent's ACLs where the file system supports ACLs,[^13][^14] and any account they let write `oodle\` can place the DLL's dependencies there. |
| Who can write `<config_dir>/paksmith/oodle.toml`, which holds the library path and the pins, when it already exists or `PAKSMITH_CONFIG_DIR` puts it under a parent another account controls. | Decided with the settings PR. |
| rawLen semantics: short returns, writes past rawLen, and how much slack is needed. | paksmith's handling is pinned against the test stub; the library's own behaviour needs a local run against a real one. |
| What fuzzSafe = 1 guarantees on a crafted stream. | No source available here settles it; the threat model assumes nothing from it. |
| Whether concurrent calls with null decoder memory are safe. paksmith's CLI extract decodes entries on rayon workers. | Settle before Oodle decoding ships; the no-lock decision depends on it. |
| AVX2 and the minimum glibc. FModel gates native Oodle on AVX2 and gives no reason. | Inspect the allowlisted libraries before requirements are documented. |
| Whether shipped DLLs are Authenticode-signed. | Inspect an allowlisted DLL. |
| Whether the pinned digests still match the files served today; they are verified only as repak's source text. | Hash a copy obtained outside paksmith before the allowlist constants land. |

## Verification

The PRs that implement the pak path start from these failing tests; the
bulk-data, .usmap, settings and GUI PRs define their own.

| Deliverable | Red tests |
|-------------|-----------|
| Path policy | `relative_path_is_refused`, `bare_name_is_refused`, `interior_nul_is_refused`, `directory_is_refused`, `missing_file_is_typed_io`, `absolute_regular_file_is_accepted`, `relative_config_base_is_refused_for_the_copy` |
| Trust | `unlisted_file_without_pin_is_unrecognized_and_names_its_digest`, `wrong_pin_is_mismatch`, `user_pinned_file_is_accepted`, `allowlisted_digest_is_accepted`, `allowlist_contains_exactly_the_cited_digests`, `allowlisted_file_with_a_different_pin_is_accepted` |
| Private copy | `copy_bytes_hash_to_the_pin`, `copy_dir_is_0700` (Unix), `tampered_copy_is_refused`, `existing_copy_with_wrong_bytes_is_replaced_or_refused`; the `cfg(unix)` and `cfg(windows)` arms flip-checked on CI |
| FFI | `call_passes_fuzz_safe_and_unthreaded_phase` (asserts every argument), `zero_short_and_long_returns_are_distinct_errors`, `canary_overwrite_is_detected`, `unverified_file_is_never_loaded`, `load_flags_match_decision_4`, `non_library_file_is_load_failed_without_panic` |
| Test stub, on three OSes | `stub_round_trips_an_xor_block_byte_exact`, `short_marker_is_size_mismatch`, `zero_marker_is_decode_failed`, `slack_write_is_canary_overwritten`, `no_symbol_variant_is_symbol_missing`, `tampered_stub_copy_is_refused_before_load`; removing the stub's export must turn the round trip red |
| Availability | `oodle_entry_without_codecs_is_decoder_unavailable_and_uncharged`, `relative_oodle_source_surfaces_invalid_path_on_read`, `open_with_codecs_reports_them_applied`, a Display pin |
| Pak decode | `read_v8b_oodle_entry_decodes_through_the_fake`, `read_v5_numeric_oodle_entry_decodes`, `read_v4_oodle_entry_is_unsupported_version`, `oodle_budget_over_cap_is_refused_before_reserving`, `fake_short_return_is_block_decode_failed_naming_its_block`, a stub-backed read in `paksmith-core-tests` |

## References

[^1]: `4sval/FModel@0b91b3ee7f8cb266fa022533170cc62e6a43900c`: `FModel/MainWindow.xaml.cs` L89 and L107-L112 (the `Loaded` handler awaits `InitOodle`); `FModel/ViewModels/ApplicationViewModel.cs` L286-L298 (`InitOodle`: the AVX2 gate, the `.data` path, the call to `OodleHelper.InitializeAsync`); `FModel/Settings/UserSettings.cs` L100 (`CacheDirectory`). Its CUE4Parse submodule, `FabianFG/CUE4Parse@c95dd9b587a6fb8cbf030d6b84d37cd0c7512b7d`, has an `OodleHelper.cs` that differs from the `c7e78422` copy only by a removed `using` line and an added whitespace-only line.
[^2]: `FabianFG/CUE4Parse@c7e78422ec4858036c9bba5d9d3c55eb197f93c9`: `CUE4Parse/Compression/OodleHelper.cs` L27-L29 (the pinned release and its x64 zips), L41-L55 (the CUE4Parse-Natives branch, then download and load), L103-L136 (download only when no file exists, with no hash check); `CUE4Parse/Compression/Compression.cs` L24-L25 and L47-L54 (OodleSharp by default, replaced through `UseNativeOodle`), L109-L112 (the exact-length check); `Directory.Packages.props` L17-L18 (OodleSharp 0.0.1, Oodle.NET 2.2.0).
[^3]: `NotOfficer/Oodle.NET@6a6b78bc3c145eddd6a3ae139fd95d6678049e12`: `src/Oodle.NET/Oodle.Decompress.cs` L14 (the 14-parameter function pointer, with `void*` for the decode-buffer base, the callback and its user data) and L17-L26 (the arguments the span overload passes); `src/Oodle.NET/Enums.cs` L24 (fuzzSafe `Yes` = 1), L7 (verbosity `None` = 0), L28-L36 (checkCRC `No` = 0) and L46-L48 (threadPhase `Unthreaded` = 3).
[^4]: `trumank/repak@355b5f62f51959c7cc6dd5a51708646ef483065d`: `oodle_loader/src/lib.rs` L75-L91 (`OodleLZ_Decompress` as an `unsafe extern "system" fn` of 14 parameters, with `u64` for the decode-buffer base, the callback and its user data), L97, L215 and L218 (`OodleCore_Plugins_SetPrintf`: its type, its lookup and the call with null), L100 (version 2.9.10), L101 and L144-L149 (the download URL), L109-L142 (the five per-platform file names and SHA-256 digests), L188-L197 (download, hash check, unchecked existing file), L253-L272 (the arguments passed), L282-L309 (a process-global `OnceLock`, never unloaded); `repak/src/entry.rs` L427-L440 (only a result of 0 is rejected); `repak_cli/Cargo.toml` L20-L22 (`oodle` on by default).
[^5]: `WorkingRobot/OodleUE@5e38cb6c99c588b51cde0cae4a6420d6bc865605`: `README.md` L21 (distributable binaries only up to 2.9.10), L35-L38 (EULA notice), L40 (may be taken down); `.github/workflows/build.yml` L83-L114 (the build matrix, with no macOS runner). Release `2026-06-04-1357` (GitHub release API, queried 2026-12-01): 14 zips, none for macOS, each listed with a SHA-256 digest.
[^6]: libloading 0.8.9 as published on crates.io (its archive's SHA-256 matches paksmith's `Cargo.lock`; tag 0.8.9 is `nagisa/rust_libloading@f4ec9e702de2d0778bccff8525dc44e4cacac2d1`), line numbers from the published crate: `src/safe.rs` L27-L36 (Safety: initialisers run on load, termination routines may run on unload); `src/os/unix/mod.rs` L113-L136 (`Library::new`, `RTLD_LAZY | RTLD_LOCAL`), L163-L208 (`Library::open`), L342-L378 (drop calls `dlclose`); `src/os/windows/mod.rs` L144-L187 (`load_with_flags`), L301-L333 (drop calls `FreeLibrary`), L537-L554 (`LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`, `LOAD_LIBRARY_SEARCH_SYSTEM32`).
[^7]: `rust-lang/rust@ded5c06cf21d2b93bffd5d884aa6e96934ee4234` (1.92.0, the MSRV): `library/std/src/sys/fs/unix.rs` L2305-L2364 (Apple `copy`: `fclonefileat`, falling back to `fcopyfile` with `COPYFILE_ALL` when the destination is a regular file).
[^8]: Microsoft Learn, LoadLibraryExW: <https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw> (the `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR` and `LOAD_LIBRARY_SEARCH_SYSTEM32` rows, the Remarks on combined flags, and the Remarks on a redirection file).
[^9]: Apple dlopen(3), `.Dd` February 8, 2024, as shipped in the Xcode 26.3 MacOSX26.2 SDK: DESCRIPTION (initialisers run before dlopen returns) and SEARCHING (the `$DYLD_LIBRARY_PATH` leaf-name lookup for a path with a slash that is not a framework path, and when environment variables are ignored).
[^10]: The OodleSharp 0.0.1 package manifest, <https://api.nuget.org/v3-flatcontainer/oodlesharp/0.0.1/oodlesharp.nuspec>, L12.
[^11]: Apple, Porting your macOS apps to Apple silicon: <https://developer.apple.com/documentation/apple-silicon/porting-your-macos-apps-to-apple-silicon>.
[^12]: Apple developer documentation, `com.apple.security.cs.disable-library-validation`: <https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.disable-library-validation>.
[^13]: `rust-lang/rust@ded5c06cf21d2b93bffd5d884aa6e96934ee4234` (1.92.0, the MSRV): `library/std/src/sys/fs/windows.rs` L1180 (`DirBuilder::mkdir` calls `CreateDirectoryW` with a null security-attributes pointer).
[^14]: Microsoft Learn, CreateDirectoryW: <https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createdirectoryw> (the lpSecurityAttributes parameter: with NULL "the directory gets a default security descriptor", whose ACLs "are inherited from its parent directory", and the parameter has an effect only where the file system supports security on files and directories).
