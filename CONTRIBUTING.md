# Contributing

Contributions are welcome. This document covers the workflow and expectations.

## Getting Started

```sh
git clone https://github.com/<owner>/paksmith.git
cd paksmith
git config core.hooksPath .githooks
cargo build --workspace
cargo test --workspace
```

The `core.hooksPath` config enables the pre-commit hook that runs `cargo fmt` and `cargo clippy` before each commit.

## Development Workflow

1. Create a feature branch from `main`.
2. Write a failing test.
3. Implement the minimal code to pass it.
4. Run `cargo test --workspace` and `cargo clippy --workspace --all-targets --all-features -- -D warnings`.
5. Commit with a conventional commit message.
6. Open a PR against `main`.

## Commit Messages

Use [Conventional Commits](https://www.conventionalcommits.org/):

```plaintext
feat(core): add IoStore container reader
fix(cli): handle empty pak files without panic
chore: update dependencies
test(core): add property-based tests for AES decryption
docs: update ARCHITECTURE.md with export pipeline
```

## Code Style

- Run `cargo fmt --all` before committing. The pre-commit hook enforces this.
- Clippy pedantic lints are enabled workspace-wide. Fix warnings, don't suppress them without justification.
- Every public symbol needs a doc comment.
- No `unsafe` code outside `paksmith-oodle`'s `ffi` module and its `[[example]]` test stubs (ADR 0001, Decision 2).
- **In comments that reference other functions or logic, cite the symbol name (e.g. `` in `read_fstring` ``) rather than a literal line number.** Line numbers rot silently; symbol names survive refactors. Issue/PR numbers are appropriate only when they convey load-bearing context the surrounding prose doesn't.

## Testing

- TDD: write the test first, watch it fail, then implement.
- Unit tests live alongside the code in `#[cfg(test)]` modules.
- Integration tests live in each crate's `tests/` directory.
- Test fixtures go in `tests/fixtures/`. Never commit real game assets.
- Target 80%+ coverage on `paksmith-core`. The CI floor measures core
  `src/` including its in-source `#[cfg(test)]` blocks, so it gates a
  regression tripwire, not a production-line figure.

### Always use `--workspace` for tests

The cross-parser validation tests (which check `paksmith-core`'s pak parser against an independent implementation, [trumank/repak](https://github.com/trumank/repak)) live in the dev-only `paksmith-fixture-gen` crate. That crate is **excluded from the workspace's `default-members`** so plain `cargo build` and `cargo test` from the repo root never have to resolve the `repak` git dependency — which keeps routine local development fast and not coupled to github.com reachability.

The trade-off: bare `cargo test` skips the cross-parser test suite in `paksmith-fixture-gen/tests/cross_validation.rs` (the `cross_parser_agreement_*` byte-for-byte agreement tests + `paksmith_reads_repak_*` smoke tests + targeted regression pins). **Always run `cargo test --workspace`** before pushing. CI uses `--workspace` for every job, so a missed local run would surface the failure on PR — but it'll cost you a round-trip you didn't need.

The SHA1 byte anchors (one `_minimal` fixture per version family, in `crates/paksmith-core/tests/fixture_anchor.rs`) DO run on default `cargo test`, so accidental fixture corruption is caught even without `--workspace`. But cross-parser disagreements (paksmith vs. repak) only surface with `--workspace`.

## Pull Requests

- Keep PRs focused — one logical change, under 200 lines when possible.
- PRs must pass CI (check, test, lint on all three platforms).
- Squash merge to `main`.

## Documentation

Format documentation lives in `docs/formats/` (see
`docs/design/2026-05-19-ue-format-docs.md` for the framework design).
Two rules apply to every contribution that touches that tree:

1. **Cite community implementations only** — CUE4Parse, repak, FModel,
   UE4SS, and unreal_asset. Plain-prose engine facts are fine; URLs to
   engine-source repositories are not.
2. **Keep parser docs in sync with parser code** — when modifying a
   parser, update the matching `docs/formats/` entry (or bump its
   `Last verified` row in the inventory) in the same PR. The PR
   template has a checkbox for this.

The `paksmith-doc-lint` CI check enforces the per-doc template and the
inventory's status-enum values. Other rules (citation policy, parser
sync) are enforced by PR review.

## Architecture

See [ARCHITECTURE.md](ARCHITECTURE.md) for module boundaries and design decisions. Follow existing patterns when adding new code. If you need to deviate, explain why in the PR description.

### `asset/exports/` vs `export/` — two different concepts

The export pipeline uses two similarly-named, domain-loaded modules. They are distinct:

- **`asset/exports/`** — *parse-time* typed readers, one submodule per UE class. The name mirrors UE wire-format terminology: a `UObject` instance serialized to disk is an "export" (per `FObjectExport` / `ExportTable`). `asset/exports/data_table.rs` reads `UDataTable` from bytes; `asset/exports/texture/texture2d.rs` reads `UTexture2D`. These return typed `Asset::*` variants.
- **`export/`** — *export-time* output handlers, one submodule per output format. `export/data_table.rs` writes an `Asset::DataTable` to CSV/JSON bytes; `export/texture.rs` writes to PNG. These implement `FormatHandler`.

The use-path disambiguates cleanly: `paksmith_core::asset::exports::data_table` (parse) vs `paksmith_core::export::data_table` (write). The collision is kept deliberately — renaming either side away from UE terminology would surprise contributors who expect "exports" to mean serialized `UObject` records.

## Reporting Issues

Open a GitHub issue with:

- What you expected to happen.
- What actually happened.
- Steps to reproduce.
- Pak/archive format details if relevant (game, engine version).
