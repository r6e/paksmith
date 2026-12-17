//! Integration tests for profile-paks mode (#655): commands run WITHOUT
//! an explicit pak path, sourcing archives from the selected profile's
//! `pak_paths` glob patterns.
#![allow(missing_docs)]

use assert_cmd::Command;
use tempfile::tempdir;

mod common;
use common::{add_pak_path_profile, fixture_path, v8b_with_guid};

fn paksmith(config_dir: &std::path::Path) -> Command {
    let mut c = Command::cargo_bin("paksmith").unwrap();
    let _ = c.env("PAKSMITH_CONFIG_DIR", config_dir);
    c
}

/// An "install dir" holding copies of both plain fixtures under `Paks/`,
/// plus a profile whose absolute glob matches them.
fn seeded_install(cfg: &std::path::Path) -> tempfile::TempDir {
    let install = tempdir().unwrap();
    let paks = install.path().join("Paks");
    std::fs::create_dir_all(&paks).unwrap();
    let _ = std::fs::copy(
        fixture_path("real_v8b_uasset.pak"),
        paks.join("a_uasset.pak"),
    )
    .unwrap();
    let _ = std::fs::copy(fixture_path("real_v8b_multi.pak"), paks.join("b_multi.pak")).unwrap();
    add_pak_path_profile(cfg, "hero", &paks.join("*.pak").to_string_lossy());
    install
}

/// `paksmith --game hero <args>` over a profile whose `pak_paths` are
/// `patterns` under an install dir holding each `(relative path, pak bytes)`
/// of `paks`.
fn run_profile(
    paks: &[(&str, Vec<u8>)],
    patterns: &[&str],
    args: &[&std::ffi::OsStr],
) -> assert_cmd::assert::Assert {
    let cfg = tempdir().unwrap();
    let install = tempdir().unwrap();
    for (name, bytes) in paks {
        let path = install.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    let mut add = common::paksmith_table(cfg.path());
    let _ = add.args(["profile", "add", "hero", "--name", "hero"]);
    for pattern in patterns {
        let _ = add.arg("--pak-path").arg(install.path().join(pattern));
    }
    let _ = add.assert().success();
    paksmith(cfg.path())
        .args(["--game", "hero"])
        .args(args)
        .assert()
}

/// [`run_profile`] with `--format json` after `args`, which must exit 0.
/// Returns its JSON output.
fn run_profile_json(
    paks: &[(&str, Vec<u8>)],
    patterns: &[&str],
    args: &[&std::ffi::OsStr],
) -> serde_json::Value {
    let args = [args, &["--format".as_ref(), "json".as_ref()]].concat();
    let out = run_profile(paks, patterns, &args).success();
    serde_json::from_slice(&out.get_output().stdout).unwrap()
}

/// A profile-paks extract of `paks` that must have one output and no failure:
/// its JSON summary and the bytes it wrote for `Content/x.bin`.
fn extract_overlap(paks: &[(&str, Vec<u8>)], patterns: &[&str]) -> (serde_json::Value, Vec<u8>) {
    let outdir = tempdir().unwrap();
    let args = ["extract".as_ref(), "-o".as_ref(), outdir.path().as_os_str()];
    let doc = run_profile_json(paks, patterns, &args);
    assert_eq!(doc["counts"]["failed"], 0, "{doc}");
    assert_eq!(doc["counts"]["raw_copied"], 1, "{doc}");
    assert_eq!(doc["outputs"].as_array().unwrap().len(), 1, "{doc}");
    let bytes = std::fs::read(outdir.path().join("Content/x.bin")).unwrap();
    (doc, bytes)
}

/// A v5 pak naming `Content/x.bin` once, holding `payload`.
fn shared(payload: &[u8]) -> Vec<u8> {
    common::aliased_v5_pak(&["Content/x.bin"], payload)
}

/// The bytes [`extract_overlap`] writes over a [`shared`] pak per
/// `(file name, payload)`, all in the install dir.
fn winner(paks: &[(&str, &[u8])]) -> Vec<u8> {
    let paks: Vec<_> = paks.iter().map(|(name, p)| (*name, shared(p))).collect();
    extract_overlap(&paks, &["*.pak"]).1
}

/// A profile-paks extract over a base pak holding `base` and a patch pak
/// holding `patch`, which must skip one companion and fail none: its
/// output directory and JSON summary.
fn extract_base_patch(
    base: &[(&str, &[u8])],
    patch: &[(&str, &[u8])],
) -> (tempfile::TempDir, serde_json::Value) {
    let outdir = tempdir().unwrap();
    let paks = [
        ("b.pak", common::distinct_v5_pak(base)),
        ("a_P.pak", common::distinct_v5_pak(patch)),
    ];
    let args = ["extract".as_ref(), "-o".as_ref(), outdir.path().as_os_str()];
    let doc = run_profile_json(&paks, &["*.pak"], &args);
    assert_eq!(doc["counts"]["failed"], 0, "{doc}");
    assert_eq!(doc["counts"]["skipped_companion"], 1, "{doc}");
    (outdir, doc)
}

/// [`extract_base_patch`], which must also copy one entry raw.
fn extract_patched(base: &[(&str, &[u8])], patch: &[(&str, &[u8])]) {
    let (_outdir, doc) = extract_base_patch(base, patch);
    assert_eq!(doc["counts"]["raw_copied"], 1, "{doc}");
}

#[test]
fn extract_takes_a_patch_assets_uexp_from_the_base() {
    let (uasset, uexp) = paksmith_core::testing::uasset::build_minimal_ue4_27_split();
    let base = [
        ("Content/A.uasset", &uasset[..]),
        ("Content/A.uexp", &uexp[..]),
    ];
    extract_patched(&base, &base[..1]);
}

#[test]
fn extract_keeps_the_base_pair_over_a_patch_only_uexp() {
    let (uasset, uexp) = paksmith_core::testing::uasset::build_minimal_ue4_27_split();
    let base = [
        ("Content/A.uasset", &uasset[..]),
        ("Content/A.uexp", &uexp[..]),
    ];
    extract_patched(&base, &[("Content/A.uexp", &uexp[..4])]);
}

/// A patch's streamed mesh converts with the `.ubulk` only the base pak
/// holds; a single-archive read would degrade it to a raw copy.
#[test]
fn extract_converts_a_patch_mesh_whose_ubulk_the_base_holds() {
    let (uasset, ubulk) = paksmith_core::testing::uasset::streamed_static_mesh();
    let base = [("Content/M.ubulk", &ubulk[..])];
    let (outdir, doc) = extract_base_patch(&base, &[("Content/M.uasset", &uasset)]);
    assert_eq!(doc["outputs"].as_array().unwrap().len(), 1, "{doc}");
    let converted = &doc["outputs"][0];
    assert_eq!(converted["entry"], "Content/M.uasset", "{doc}");
    assert_eq!(converted["kind"], "converted", "{doc}");
    assert_eq!(converted["handler"], "glb", "{doc}");
    let glb = outdir.path().join("Content").join("M.glb");
    let output = converted["output"].as_str().unwrap();
    assert_eq!(std::path::Path::new(output), glb, "{doc}");
    assert!(std::fs::read(&glb).unwrap().starts_with(b"glTF"));
}

#[test]
fn list_over_profile_paks_merges_archives_with_source() {
    let cfg = tempdir().unwrap();
    let _install = seeded_install(cfg.path());
    let out = paksmith(cfg.path())
        .args(["--game", "hero", "list", "--format", "json"])
        .assert()
        .success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        doc["schema_version"], 2,
        "the additive source key leaves the version at the mount-rooted 2"
    );
    let entries = doc["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 4, "1 + 3 entries across both archives");
    assert!(
        entries.iter().all(|e| e["source"].is_string()),
        "every row carries its source archive: {stdout}"
    );
    let demo = entries
        .iter()
        .find(|e| e["path"] == "Game/Maps/Demo.uasset")
        .unwrap();
    assert!(
        demo["source"].as_str().unwrap().ends_with("a_uasset.pak"),
        "source names the archive the entry came from: {stdout}"
    );
    // A second, DISTINCT source proves per-row attribution — a
    // regression collapsing every row onto one source passes the
    // assertion above but not this one.
    let click = entries
        .iter()
        .find(|e| e["path"] == "Content/Sounds/click.uasset")
        .unwrap();
    assert!(
        click["source"].as_str().unwrap().ends_with("b_multi.pak"),
        "each row carries ITS archive: {stdout}"
    );
}

/// Profile-paks `list` JSON escapes an entry path's DEL, C1 and bidi
/// characters, and the path still decodes exactly.
#[test]
fn list_over_profile_paks_json_escapes_a_hostile_entry_path() {
    let cfg = tempdir().unwrap();
    let install = tempdir().unwrap();
    common::v3_pak_with_entry(&install.path().join("hostile.pak"), common::HOSTILE_ENTRY);
    add_pak_path_profile(
        cfg.path(),
        "hero",
        &install.path().join("*.pak").to_string_lossy(),
    );

    let out = paksmith(cfg.path())
        .args(["--game", "hero", "list", "--format", "json"])
        .assert()
        .success();

    let row = common::hostile_entry_row(&out.get_output().stdout);
    assert!(row["source"].is_string(), "the grouped writer: {row}");
}

#[test]
fn list_explicit_path_has_no_source_key() {
    // Explicit-path invocations must stay byte-identical to pre-#655:
    // no `source` key anywhere.
    let cfg = tempdir().unwrap();
    let out = paksmith(cfg.path())
        .args(["list"])
        .arg(fixture_path("real_v8b_multi.pak"))
        .args(["--format", "json"])
        .assert()
        .success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        doc["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e.get("source").is_none()),
        "explicit-path rows must not carry source: {stdout}"
    );
}

#[test]
fn search_over_profile_paks_spans_archives() {
    let cfg = tempdir().unwrap();
    let _install = seeded_install(cfg.path());
    let out = paksmith(cfg.path())
        .args([
            "--game", "hero", "search", "--type", "uasset", "--format", "json",
        ])
        .assert()
        .success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let paths: Vec<&str> = doc["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    assert!(
        paths.contains(&"Game/Maps/Demo.uasset") && paths.contains(&"Content/Sounds/click.uasset"),
        "matches span both archives: {paths:?}"
    );
}

#[test]
fn inspect_single_positional_locates_asset_across_profile_paks() {
    // The git-diff pattern: one positional = the asset, sourced via the
    // profile. Demo.uasset exists only in a_uasset.pak — unique hit.
    let cfg = tempdir().unwrap();
    let _install = seeded_install(cfg.path());
    let out = paksmith(cfg.path())
        .args([
            "--game",
            "hero",
            "inspect",
            "Game/Maps/Demo.uasset",
            "--format",
            "json",
        ])
        .assert()
        .success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        doc.get("summary").is_some(),
        "full inspect output: {stdout}"
    );
}

#[test]
fn inspect_locates_an_asset_only_the_second_profile_pak_holds() {
    let cfg = tempdir().unwrap();
    let install = tempdir().unwrap();
    let paks = install.path().join("Paks");
    std::fs::create_dir_all(&paks).unwrap();
    let _ = std::fs::copy(fixture_path("real_v8b_multi.pak"), paks.join("a.pak")).unwrap();
    let _ = std::fs::copy(fixture_path("real_v8b_uasset.pak"), paks.join("b.pak")).unwrap();
    add_pak_path_profile(cfg.path(), "hero", &paks.join("*.pak").to_string_lossy());
    let out = paksmith(cfg.path())
        .args(["--game", "hero", "inspect", "Game/Maps/Demo.uasset"])
        .args(["--format", "json"])
        .assert()
        .success();
    let doc: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert!(doc.get("summary").is_some(), "{doc}");
}

#[test]
fn inspect_ambiguous_asset_across_profile_paks_is_an_error() {
    // The same archive under two names -> the asset exists in both ->
    // fail-closed with both archives named.
    let cfg = tempdir().unwrap();
    let install = tempdir().unwrap();
    let paks = install.path().join("Paks");
    std::fs::create_dir_all(&paks).unwrap();
    let _ = std::fs::copy(fixture_path("real_v8b_uasset.pak"), paks.join("a.pak")).unwrap();
    let _ = std::fs::copy(fixture_path("real_v8b_uasset.pak"), paks.join("b.pak")).unwrap();
    add_pak_path_profile(cfg.path(), "hero", &paks.join("*.pak").to_string_lossy());
    let out = paksmith(cfg.path())
        .args(["--game", "hero", "inspect", "Game/Maps/Demo.uasset"])
        .assert()
        .failure()
        .code(2);
    let stderr = String::from_utf8(out.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.contains("multiple archives") && stderr.contains("a.pak"),
        "ambiguity error names the archives: {stderr}"
    );
}

#[test]
fn extract_over_profile_paks_merges_summary() {
    let cfg = tempdir().unwrap();
    let _install = seeded_install(cfg.path());
    let outdir = tempdir().unwrap();
    // real_v8b_multi's entries are dummy payloads (not parseable
    // uassets), so its 3 entries are per-entry failures — exit 1
    // (partial) proves the exit code aggregates across archives.
    let out = paksmith(cfg.path())
        .args(["--game", "hero", "extract", "--format", "json", "-o"])
        .arg(outdir.path())
        .assert()
        .failure()
        .code(1);
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let pak_label = doc["pak"].as_str().unwrap();
    assert!(
        pak_label.contains("a_uasset.pak") && pak_label.contains("b_multi.pak"),
        "summary labels every source archive: {pak_label}"
    );
    assert_eq!(doc["counts"]["failed"], 3, "failures merged: {stdout}");
    assert!(
        outdir.path().join("Game/Maps/Demo.uasset").exists(),
        "the parseable archive's output is on disk"
    );
}

#[test]
fn inspect_asset_absent_from_every_profile_archive_is_not_found() {
    // Kills `delete match arm 0` in select_containing_pak: zero
    // containing archives must surface EntryNotFound, not fall through
    // to the multiple-archives ambiguity error.
    let cfg = tempdir().unwrap();
    let _install = seeded_install(cfg.path());
    let out = paksmith(cfg.path())
        .args(["--game", "hero", "inspect", "Game/Maps/Absent.uasset"])
        .assert()
        .failure()
        .code(2);
    let stderr = String::from_utf8(out.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.contains("Game/Maps/Absent.uasset") && !stderr.contains("multiple archives"),
        "absent asset is not-found, never ambiguity: {stderr}"
    );
}

#[test]
fn single_archive_profile_mode_still_carries_source() {
    // Source presence is decided by the run's Mode, not by archive
    // count: a profile whose patterns match exactly one archive still
    // emits per-row provenance.
    let cfg = tempdir().unwrap();
    let install = tempdir().unwrap();
    let paks = install.path().join("Paks");
    std::fs::create_dir_all(&paks).unwrap();
    let _ = std::fs::copy(fixture_path("real_v8b_multi.pak"), paks.join("only.pak")).unwrap();
    add_pak_path_profile(cfg.path(), "hero", &paks.join("*.pak").to_string_lossy());
    let out = paksmith(cfg.path())
        .args(["--game", "hero", "list", "--format", "json"])
        .assert()
        .success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let entries = doc["entries"].as_array().unwrap();
    assert!(
        !entries.is_empty() && entries.iter().all(|e| e["source"].is_string()),
        "single-archive profile mode still attributes rows: {stdout}"
    );
}

#[test]
fn explicit_path_extract_summary_has_no_sources_key() {
    // Explicit-path summaries stay byte-compatible: no `sources` key.
    let cfg = tempdir().unwrap();
    let outdir = tempdir().unwrap();
    let out = paksmith(cfg.path())
        .args(["extract", "--format", "json", "-o"])
        .arg(outdir.path())
        .arg(fixture_path("real_v8b_uasset.pak"))
        .assert()
        .success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(doc.get("sources").is_none(), "no sources key: {stdout}");
}

#[test]
fn no_path_and_no_selector_is_a_loud_error() {
    let cfg = tempdir().unwrap();
    let out = paksmith(cfg.path())
        .args(["list"])
        .assert()
        .failure()
        .code(2);
    let stderr = String::from_utf8(out.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.contains("profile selector"),
        "missing path + missing selector must explain itself: {stderr}"
    );
}

#[test]
fn profile_without_pak_paths_is_a_loud_error() {
    let cfg = tempdir().unwrap();
    let _ = paksmith(cfg.path())
        .args([
            "--format", "table", "profile", "add", "plain", "--name", "Plain",
        ])
        .assert()
        .success();
    let out = paksmith(cfg.path())
        .args(["--game", "plain", "list"])
        .assert()
        .failure()
        .code(2);
    let stderr = String::from_utf8(out.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.contains("no pak_paths"),
        "the NoPakPaths fault must surface: {stderr}"
    );
}

#[test]
fn relative_pattern_resolves_against_detect_dir() {
    // Acceptance (b): detection populates concrete pak locations at run
    // time — a relative pattern joins the --detect install dir.
    let cfg = tempdir().unwrap();
    let install = tempdir().unwrap();
    let paks = install.path().join("Paks");
    std::fs::create_dir_all(&paks).unwrap();
    let _ = std::fs::copy(fixture_path("real_v8b_multi.pak"), paks.join("game.pak")).unwrap();
    add_pak_path_profile(cfg.path(), "hero", "Paks/*.pak");
    // Detect rules have no `profile add` flag; seed them by appending a
    // TOML table (the detect_cli.rs pattern — the store round-trips it
    // or the run below fails on CorruptStore).
    let store_path = cfg.path().join("paksmith/profiles.toml");
    let mut text = std::fs::read_to_string(&store_path).unwrap();
    text.push_str("\n[profiles.hero.detect]\nrequire_paths = [\"Paks\"]\n");
    std::fs::write(&store_path, text).unwrap();
    let out = paksmith(cfg.path())
        .args(["--detect"])
        .arg(install.path())
        .args(["list", "--format", "json"])
        .assert()
        .success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        doc["entries"].as_array().unwrap().len(),
        3,
        "relative pattern expanded against the detect dir: {stdout}"
    );
}

/// The UE base+patch layout: a path in two archives extracts once, from the
/// later one, with no `create_new` collision failure for the shadowed copy.
#[test]
fn later_sorted_archive_bytes_land_on_disk() {
    let (doc, bytes) = extract_overlap(
        &[
            ("base.pak", shared(b"BASE")),
            ("zpatch.pak", shared(b"PATCH")),
        ],
        &["*.pak"],
    );
    assert_eq!(bytes, b"PATCH");
    let sources = doc["sources"].as_array().unwrap();
    assert_eq!(sources.len(), 2, "{doc}");
    assert!(sources[0].as_str().unwrap().ends_with("base.pak"), "{doc}");
    assert!(
        sources[1].as_str().unwrap().ends_with("zpatch.pak"),
        "{doc}"
    );
}

/// Archive order compares path components, whatever order the patterns come
/// in: `Paks/` sorts before `Paks.old/`, though `.` sorts before `/` as a
/// byte, so `Paks.old/a.pak` mounts last and wins.
#[test]
fn archive_order_compares_path_components() {
    let (_, bytes) = extract_overlap(
        &[
            ("Paks.old/a.pak", shared(b"OLD")),
            ("Paks/a.pak", shared(b"NEW")),
        ],
        &["Paks.old/*.pak", "Paks/*.pak"],
    );
    assert_eq!(bytes, b"OLD");
}

/// Pakchunk numbers are not compared as numbers: within one patch level,
/// `pakchunk2` sorts after `pakchunk10` and wins, the order retoc's own
/// container-order test expects.
#[test]
fn pakchunk_order_is_lexical_not_numeric() {
    let paks: [(_, &[u8]); 2] = [("pakchunk2.pak", b"TWO"), ("pakchunk10.pak", b"TEN")];
    assert_eq!(winner(&paks), b"TWO");
}

/// A `_P` patch mounts after a base archive that sorts after it by path, so
/// it wins and its source is listed last.
#[test]
fn patch_suffix_outranks_a_later_sorted_base() {
    let (doc, bytes) = extract_overlap(
        &[
            ("pakchunk1_P.pak", shared(b"PATCH")),
            ("pakchunk2.pak", shared(b"BASE")),
        ],
        &["*.pak"],
    );
    assert_eq!(bytes, b"PATCH");
    let sources = doc["sources"].as_array().unwrap();
    assert!(
        sources[0].as_str().unwrap().ends_with("pakchunk2.pak"),
        "{doc}"
    );
    assert!(
        sources[1].as_str().unwrap().ends_with("pakchunk1_P.pak"),
        "{doc}"
    );
}

/// `_1_P` outranks `_P` though it sorts first by path.
#[test]
fn numbered_patch_outranks_plain_patch_with_platform_suffix() {
    let paks: [(_, &[u8]); 2] = [
        ("pakchunk0-WindowsNoEditor_P.pak", b"P"),
        ("pakchunk0-WindowsNoEditor_1_P.pak", b"ONE"),
    ];
    assert_eq!(winner(&paks), b"ONE");
}

/// A game's `_0_P` patch ranks with a `~mods` `_P` mod, and the mod's path
/// sorts last, so the mod wins.
#[test]
fn mods_patch_ties_game_zero_patch_and_wins_by_path() {
    let (_, bytes) = extract_overlap(
        &[
            ("Paks/pakchunk0-WindowsNoEditor_0_P.pak", shared(b"GAME")),
            ("Paks/~mods/Mod_P.pak", shared(b"MOD")),
        ],
        &["Paks/*.pak", "Paks/~mods/*.pak"],
    );
    assert_eq!(bytes, b"MOD");
}

/// Each archive's entries sit under its mount point: two archives naming the
/// same raw entry under different mount points don't collide, and each copy
/// is listed and extracted at its own virtual path.
#[test]
fn entries_land_under_their_mount_points() {
    let base = common::aliased_v5_pak_at("../../../A/", &["Content/x.bin"], b"BASE");
    let patch = common::aliased_v5_pak_at("../../../B/", &["Content/x.bin"], b"PATCH");
    assert_eq!(common::mount_of(&base), "../../../A/");
    assert_eq!(common::mount_of(&patch), "../../../B/");
    let paks = [("base.pak", base), ("zpatch.pak", patch)];
    let doc = run_profile_json(&paks, &["*.pak"], &["list".as_ref()]);
    let paths: Vec<_> = doc["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["path"])
        .collect();
    assert_eq!(paths, ["A/Content/x.bin", "B/Content/x.bin"], "{doc}");
    assert!(doc.get("mount_fallbacks").is_none(), "{doc}");

    let outdir = tempdir().unwrap();
    let args = ["extract".as_ref(), "-o".as_ref(), outdir.path().as_os_str()];
    let doc = run_profile_json(&paks, &["*.pak"], &args);
    assert_eq!(doc["counts"]["raw_copied"], 2, "{doc}");
    let read = |p: &str| std::fs::read(outdir.path().join(p)).unwrap();
    assert_eq!(read("A/Content/x.bin"), b"BASE");
    assert_eq!(read("B/Content/x.bin"), b"PATCH");
}

/// `list` applies no override: a path in two archives is a row per archive.
#[test]
fn list_shows_every_shadowed_copy() {
    let paks = [
        ("base.pak", shared(b"BASE")),
        ("zpatch.pak", shared(b"PATCH")),
    ];
    let doc = run_profile_json(&paks, &["*.pak"], &["list".as_ref()]);
    let rows = doc["entries"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{doc}");
    for (row, pak) in rows.iter().zip(["base.pak", "zpatch.pak"]) {
        assert_eq!(row["path"], "Content/x.bin", "{doc}");
        assert!(row["source"].as_str().unwrap().ends_with(pak), "{doc}");
    }
}

/// A profile `hero` keyed only for GUID `11…` whose `pak_paths` match, in
/// mount order: `a.pak`, plaintext under that GUID; `b.pak`, plaintext under
/// the zero GUID; `c.pak`, not a pak; and `d.pak`, an encrypted index under
/// GUID `22…`.
fn mixed_profile_set(cfg: &std::path::Path) -> tempfile::TempDir {
    let paks = tempdir().unwrap();
    for (name, bytes) in [
        ("a.pak", v8b_with_guid("real_v8b_multi.pak", 0x11)),
        (
            "b.pak",
            std::fs::read(fixture_path("real_v8b_multi.pak")).unwrap(),
        ),
        ("c.pak", b"not a pak".to_vec()),
        ("d.pak", v8b_with_guid("real_v8b_encrypted_index.pak", 0x22)),
    ] {
        std::fs::write(paks.path().join(name), bytes).unwrap();
    }
    add_pak_path_profile(cfg, "hero", &paks.path().join("*.pak").to_string_lossy());
    let _ = common::paksmith_table(cfg)
        .args(["profile", "key", "add", "hero", "--key", &"ab".repeat(32)])
        .args(["--guid", &"11".repeat(16)])
        .assert()
        .success();
    paks
}

/// `paksmith --game hero <args>` over [`mixed_profile_set`] must exit 2 with
/// no document and `b.pak`'s error, the first archive that won't open.
fn assert_mixed_set_fails_fast(args: &[&std::ffi::OsStr]) {
    let cfg = tempdir().unwrap();
    let _paks = mixed_profile_set(cfg.path());
    let out = paksmith(cfg.path())
        .args(["--game", "hero", "--format", "json"])
        .args(args)
        .assert()
        .code(2);
    let out = out.get_output();
    assert!(out.stdout.is_empty(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.starts_with("paksmith: error: profile error: profile `hero` has no key for GUID"),
        "{stderr}"
    );
}

/// With `--fail-fast` a profile-paks extract opens every archive before it
/// writes, and the first one that won't open ends the run before the output
/// directory is created.
#[test]
fn profile_set_extract_with_fail_fast_stops_at_the_first_archive_that_wont_open() {
    let root = tempdir().unwrap();
    let output = root.path().join("out");
    let args = ["extract", "--fail-fast", "-o"].map(std::ffi::OsStr::new);
    assert_mixed_set_fails_fast(&[&args[..], &[output.as_os_str()]].concat());
    assert!(!output.exists());
}

/// The file names in a summary's `key` array, or in each element's `field`.
fn file_names<'a>(doc: &'a serde_json::Value, key: &str, field: Option<&str>) -> Vec<&'a str> {
    doc[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| field.map_or(v, |f| &v[f]).as_str().unwrap())
        .map(|p| p.rsplit(['/', '\\']).next().unwrap())
        .collect()
}

/// By default a profile-paks extract leaves out the archives that won't
/// open, names each with its reason, GUID and error, and exits 1. `b.pak`,
/// which the profile has no key for, opens without one: its index isn't
/// encrypted.
#[test]
fn profile_set_extract_skips_archives_that_wont_open() {
    let cfg = tempdir().unwrap();
    let _paks = mixed_profile_set(cfg.path());
    let root = tempdir().unwrap();
    let out = paksmith(cfg.path())
        .args(["--game", "hero", "--format", "json", "extract", "-o"])
        .arg(root.path().join("out"))
        .assert()
        .code(1);
    let doc: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(file_names(&doc, "sources", None), ["a.pak", "b.pak"]);
    let label = doc["pak"].as_str().unwrap();
    assert!(
        !label.contains("c.pak") && !label.contains("d.pak"),
        "{label}"
    );
    assert_eq!(
        file_names(&doc, "skipped", Some("archive")),
        ["c.pak", "d.pak"]
    );
    let skipped = doc["skipped"].as_array().unwrap();
    for (record, reason, guid, error) in [
        (&skipped[0], "unreadable", None, "invalid pak footer"),
        (
            &skipped[1],
            "no_key",
            Some("22".repeat(16)),
            "profile error: profile `hero` has no key for GUID",
        ),
    ] {
        assert_eq!(record["reason"], reason, "{doc}");
        assert_eq!(record.get("guid").and_then(|g| g.as_str()), guid.as_deref());
        assert!(
            record["error"].as_str().unwrap().starts_with(error),
            "{doc}"
        );
    }
}

/// Stdout of a `--quiet` extract in `format` over a profile set where
/// `a.pak` mounts and `b.pak` is skipped, after checking the run exits 1
/// with nothing on stderr: `--quiet` hides the skip's warning.
fn quiet_extract_with_one_skip(format: &str) -> String {
    let paks = [("a.pak", shared(b"A")), ("b.pak", b"not a pak".to_vec())];
    let root = tempdir().unwrap();
    let out = root.path().join("out");
    let args = ["--quiet", "--format", format, "extract", "-o"].map(std::ffi::OsStr::new);
    let run = run_profile(&paks, &["*.pak"], &[&args[..], &[out.as_os_str()]].concat()).code(1);
    assert!(run.get_output().stderr.is_empty(), "{run:?}");
    String::from_utf8(run.get_output().stdout.clone()).unwrap()
}

/// A skipped archive alone makes the run exit 1, and `--quiet` keeps it in
/// the table summary.
#[test]
fn a_skipped_archive_alone_exits_1_and_stays_in_the_quiet_table() {
    let stdout = quiet_extract_with_one_skip("table");
    assert!(stdout.contains("  SKIPPED "), "{stdout}");
    assert!(
        stdout.contains("b.pak: unreadable: invalid pak footer"),
        "{stdout}"
    );
}

/// A skipped archive alone makes the run exit 1, and `--quiet` keeps it in
/// the JSON summary, beside the mounted archive's clean extract.
#[test]
fn a_skipped_archive_alone_exits_1_and_stays_in_the_quiet_json() {
    let doc: serde_json::Value =
        serde_json::from_str(&quiet_extract_with_one_skip("json")).unwrap();
    assert_eq!(doc["counts"]["failed"], 0, "{doc}");
    assert_eq!(doc["counts"]["raw_copied"], 1, "{doc}");
    assert_eq!(file_names(&doc, "skipped", Some("archive")), ["b.pak"]);
}

/// When no archive opens, the run fails with the first one's error before
/// the output directory is created.
#[test]
fn a_profile_set_whose_archives_all_fail_to_open_fails_the_run() {
    let root = tempdir().unwrap();
    let out = root.path().join("out");
    let paks = [
        ("a.pak", b"not a pak".to_vec()),
        ("b.pak", b"nor this".to_vec()),
    ];
    let args = ["extract".as_ref(), "-o".as_ref(), out.as_os_str()];
    let run = run_profile(&paks, &["*.pak"], &args).code(2);
    assert!(run.get_output().stdout.is_empty(), "{run:?}");
    let stderr = String::from_utf8_lossy(&run.get_output().stderr);
    let last = stderr.lines().last().unwrap();
    assert!(
        last.starts_with("paksmith: error: invalid pak footer: file too small (9 bytes)"),
        "{stderr}"
    );
    assert!(!out.exists());
}

/// An explicit path keeps today's error: no archive is skipped, and none is
/// opened without the key its GUID asks for.
#[test]
fn an_explicit_path_the_profile_has_no_key_for_still_fails() {
    let cfg = tempdir().unwrap();
    let paks = mixed_profile_set(cfg.path());
    let root = tempdir().unwrap();
    let run = paksmith(cfg.path())
        .args(["--game", "hero", "extract", "-o"])
        .arg(root.path().join("out"))
        .arg(paks.path().join("b.pak"))
        .assert()
        .code(2);
    let stderr = String::from_utf8_lossy(&run.get_output().stderr);
    assert!(
        stderr.starts_with("paksmith: error: profile error: profile `hero` has no key for GUID"),
        "{stderr}"
    );
}

/// The profile's mappings reach every archive even when the first one in
/// mount order is skipped.
#[test]
fn profile_mappings_apply_when_the_first_archive_is_skipped() {
    let cfg = tempdir().unwrap();
    let paks = tempdir().unwrap();
    std::fs::write(paks.path().join("a.pak"), b"not a pak").unwrap();
    let _ = std::fs::copy(
        fixture_path("real_v8b_unversioned.pak"),
        paks.path().join("b.pak"),
    )
    .unwrap();
    let _ = common::paksmith_table(cfg.path())
        .args(["profile", "add", "hero", "--name", "hero", "--pak-path"])
        .arg(paks.path().join("*.pak"))
        .arg("--mappings")
        .arg(fixture_path("external_minimal_v0.usmap"))
        .assert()
        .success();
    let root = tempdir().unwrap();
    let out = paksmith(cfg.path())
        .args(["--game", "hero", "--format", "json", "extract", "-o"])
        .arg(root.path().join("out"))
        .assert()
        .code(1);
    let doc: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(doc["counts"]["failed"], 0, "{doc}");
    assert_eq!(file_names(&doc, "skipped", Some("archive")), ["a.pak"]);
}

/// A key that doesn't open an archive never reaches stdout or stderr, which
/// still report the skip.
#[test]
fn a_wrong_key_skip_shows_no_key_material() {
    let key = "ab".repeat(32);
    let paks = [
        (
            "a.pak",
            std::fs::read(fixture_path("real_v8b_multi.pak")).unwrap(),
        ),
        (
            "b.pak",
            std::fs::read(fixture_path("real_v8b_encrypted_index.pak")).unwrap(),
        ),
    ];
    let root = tempdir().unwrap();
    let out = root.path().join("out");
    let args = ["--aes-key", &key, "--format", "json", "extract", "-o"].map(std::ffi::OsStr::new);
    let run = run_profile(&paks, &["*.pak"], &[&args[..], &[out.as_os_str()]].concat()).code(1);
    let stdout = String::from_utf8_lossy(&run.get_output().stdout);
    let stderr = String::from_utf8_lossy(&run.get_output().stderr);
    assert!(stdout.contains("\"wrong_key\""), "{stdout}");
    assert!(stderr.contains("archive skipped"), "{stderr}");
    assert!(!stdout.contains(&key) && !stderr.contains(&key));
}

/// With `--fail-fast`, `list` and `search` over a profile's archives stop at
/// the first archive that won't open.
#[test]
fn profile_set_list_and_search_with_fail_fast_stop_at_the_first_archive_that_wont_open() {
    assert_mixed_set_fails_fast(&["list".as_ref(), "--fail-fast".as_ref()]);
    let search = ["search", "--fail-fast", "--type", "uasset"].map(std::ffi::OsStr::new);
    assert_mixed_set_fails_fast(&search);
}

/// By default `list` and `search` over a profile's archives leave out the
/// archives that won't open, list the rest, name each one left out, and
/// exit 1.
#[test]
fn profile_set_list_and_search_skip_archives_that_wont_open() {
    for args in [&["list"][..], &["search", "--type", "uasset"]] {
        let cfg = tempdir().unwrap();
        let _paks = mixed_profile_set(cfg.path());
        let out = paksmith(cfg.path())
            .args(["--game", "hero", "--format", "json"])
            .args(args)
            .assert()
            .code(1);
        let doc: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
        let mut sources = file_names(&doc, "entries", Some("source"));
        sources.dedup();
        assert_eq!(sources, ["a.pak", "b.pak"], "{doc}");
        assert_eq!(
            file_names(&doc, "skipped", Some("archive")),
            ["c.pak", "d.pak"]
        );
        assert_eq!(doc["skipped"][1]["reason"], "no_key", "{doc}");
    }
}

/// Stdout of a `--quiet` `list` in `format` over a profile set where `a.pak`
/// mounts and `b.pak` is skipped, after checking the run exits 1 with
/// nothing on stderr.
fn quiet_list_with_one_skip(format: &str) -> String {
    let paks = [("a.pak", shared(b"A")), ("b.pak", b"not a pak".to_vec())];
    let args = ["--quiet", "--format", format, "list"].map(std::ffi::OsStr::new);
    let run = run_profile(&paks, &["*.pak"], &args).code(1);
    assert!(run.get_output().stderr.is_empty(), "{run:?}");
    String::from_utf8(run.get_output().stdout.clone()).unwrap()
}

#[test]
fn a_skipped_archive_stays_in_the_quiet_list_table() {
    let stdout = quiet_list_with_one_skip("table");
    assert!(stdout.contains("Content/x.bin"), "{stdout}");
    assert!(stdout.contains("SKIPPED "), "{stdout}");
    assert!(
        stdout.contains("b.pak: unreadable: invalid pak footer"),
        "{stdout}"
    );
}

#[test]
fn a_skipped_archive_stays_in_the_quiet_list_json() {
    let doc: serde_json::Value = serde_json::from_str(&quiet_list_with_one_skip("json")).unwrap();
    assert_eq!(doc["schema_version"], 2, "{doc}");
    assert_eq!(doc["entries"].as_array().unwrap().len(), 1, "{doc}");
    assert_eq!(file_names(&doc, "skipped", Some("archive")), ["b.pak"]);
}

/// When no archive opens, `list` and `search` fail with the first one's
/// error and write no document.
#[test]
fn a_list_over_archives_that_all_fail_to_open_fails_the_run() {
    let paks = [
        ("a.pak", b"not a pak".to_vec()),
        ("b.pak", b"nor this".to_vec()),
    ];
    for command in ["list", "search"] {
        let run = run_profile(&paks, &["*.pak"], &[command.as_ref()]).code(2);
        assert!(run.get_output().stdout.is_empty(), "{run:?}");
        let stderr = String::from_utf8_lossy(&run.get_output().stderr);
        let last = stderr.lines().last().unwrap();
        assert!(
            last.starts_with("paksmith: error: invalid pak footer"),
            "{stderr}"
        );
    }
}
