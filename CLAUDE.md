# Paksmith

Cross-platform Rust rewrite of FModel for exploring and extracting Unreal Engine game assets.

## Build

- `cargo build` — build default-members (core, cli, gui, oodle)
- `cargo test` — run default-members tests (paksmith-core unit + cli + gui + oodle). Skips the `paksmith-core-tests` integration suite. Note: paksmith-core's `__test_utils`-gated in-source tests DO run here (paksmith-gui's dev-dependency enables the feature; core's `Cargo.toml` lists every crate that does). `cargo test -p paksmith-core`, which CI's compile-guard step checks, compiles core's tests without it.
- `cargo test --workspace --all-features` — run the full suite (matches CI). Adds the members excluded from default-members, including the heavyweight `paksmith-core-tests` integration suite.
- `cargo run -p paksmith-cli -- <args>` — run the CLI
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` — lint (mirrors CI; without `--all-targets` the workspace invocation misses test, example and bench targets, including the integration tests, see MEMORY)
- `cargo fmt --all` — format
- `cargo run -p paksmith-fixture-gen` — regenerate test fixtures (excluded from `default-members` because it depends on a git-sourced parser oracle)

## Architecture

Cargo workspace with eight crates:

- `paksmith-core` — library: container I/O, asset parsing, format handlers (export pipeline), game profiles (planned)
- `paksmith-cli` — binary: command-line interface (`paksmith`)
- `paksmith-gui` — binary: Iced-based GUI (Phase 6 stub)
- `paksmith-oodle` — library: runtime loading of a user-supplied Oodle library, as `docs/adr/0001-oodle-runtime-loading.md` decides. Depends on no other workspace crate.
- `paksmith-fixture-gen` — internal dev tool: generates synthetic pak fixtures, cross-validates against `trumank/repak`. Excluded from `default-members`.
- `paksmith-core-tests` — heavyweight integration tests for paksmith-core that require the `__test_utils` feature. Excluded from `default-members` so routine `cargo build` skips the test compile; CI uses `cargo test --workspace`.
- `paksmith-bench` — criterion-based benchmark harness for paksmith-core hot paths. Excluded from `default-members`.
- `paksmith-doc-lint` — internal lint tool that validates `docs/formats/` structure. Excluded from `default-members`.

Core is the load-bearing crate. CLI and GUI are thin presentation-layer frontends that depend exclusively on core and never share code directly.

## Conventions

- TDD: write failing test first, then implement
- `thiserror` for error types, `tracing` for structured logging
- No `%` sigil in core tracing fields: tracing-subscriber's text format writes its value raw. Log untrusted text as a `String` or `&str` field other than `message`; `crates/paksmith-core/tests/no_display_sigil.rs` enforces the `%` rule
- No panics in core — all fallible operations return `Result<T, PaksmithError>`
- `byteorder` for binary parsing (little-endian unless explicitly noted)
- Conventional commits: `feat:`, `fix:`, `chore:`, `test:`, `docs:`
- One logical change per commit
- Each cap constant exposes a `#[cfg(feature = "__test_utils")]` accessor so boundary tests read the live value. See `max_uncompressed_entry_bytes`, `max_index_bytes`, `max_fdi_bytes`, `max_flat_index_entries`.

## Module Layout (core)

- `container/` — archive format readers. Each implements `ContainerReader` trait.
  - `container/pak/` — UE pak v3-v11 reader (current, Phase 1)
  - `container/loose.rs` — `open_loose`: a directory of loose cooked files as a container, listed by `discover.rs`'s walk
  - `container/iostore/` — IoStore container reader (planned, Phase 8)
- `asset/` — UAsset deserialization. Structural header parser (`PackageSummary`, `NameTable`, `ImportTable`, `ExportTable`, `Package`, `AssetContext`) + the full property system (`asset/property/`: tagged-property iteration, primitives, containers, object refs, unversioned/`.usmap` schema-driven props), typed engine structs (`asset/structs/`, Phase 3c), `.uexp` companion stitching, `FByteBulkData` resolution (`bulk_data.rs`), and typed export readers (`asset/exports/`: texture, mesh, audio, data-table).
- `export/` — format handlers implementing `FormatHandler` trait (Phase 3, shipped): PNG (texture), glTF (static + skeletal mesh), WAV/OGG (audio), CSV/JSON (data table), registered in a `HandlerRegistry`.
- `profile/` — game profile management, key store, remote registry, detection, mappings sources (Phase 5, shipped)
- `build_info.rs` — `version_text`, for the CLI and the GUI: a frontend's version followed by the nightly build label, when the build has one
- `error.rs` — `PaksmithError` + typed fault sub-enums with wire-stable `Display` impls
- `digest.rs` — `Sha1Digest` (byte-equality, NOT constant-time)
- `fallible_read.rs` — `read_to_end_within`: `read_to_end` whose every growth is a fallible exact reservation, doubling up to a caller's ceiling
- `hex.rs` — crate-private hex parsing and printing for keys, GUIDs, the registry key and byte signatures
- `staged_replace.rs` — `StagedReplace`: sibling-temp + rename file replacement
- `untrusted.rs` — `clamp` and `clamp_path` for untrusted text in log fields and fault messages
- `testing/` — `__test_utils`-feature-gated test infrastructure (`v10` fixtures, `oom` injection seams)
