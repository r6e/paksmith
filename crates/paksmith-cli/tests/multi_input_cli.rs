//! `list`, `search` and `extract` over several archive paths, a missing
//! path, and an archive whose mount point isn't `../../../`, and every
//! command, `verify` too, over one archive path.
#![allow(missing_docs)]

use std::path::{Path, PathBuf};

use serde_json::Value;
use tempfile::tempdir;

mod common;
use common::{
    FIXTURE_AES_KEY_HEX, column, doc, file_names, fixture_path, json_run, paksmith_unpinned,
    v5_pak_file, write_file,
};

/// The run exited 2 with an error line and nothing on stdout.
fn assert_run_error(assert: assert_cmd::assert::Assert) -> String {
    let out = assert.code(2);
    let out = out.get_output();
    assert!(out.stdout.is_empty(), "{out:?}");
    let stderr = String::from_utf8(out.stderr.clone()).unwrap();
    assert!(stderr.starts_with("paksmith: error: "), "{stderr}");
    stderr
}

/// Several archive paths run as a set: rows grouped by archive, in mount
/// order rather than argument order, a path given twice listed once.
#[test]
fn several_archive_paths_list_as_a_set_in_mount_order() {
    let dir = tempdir().unwrap();
    let patch = v5_pak_file(dir.path(), "a_P.pak", b"PATCH");
    let base = v5_pak_file(dir.path(), "b.pak", b"BASE");
    for command in ["list", "search"] {
        let args = [command.as_ref(), patch.as_os_str(), base.as_os_str()];
        let doc = doc(json_run(&args), 0);
        assert_eq!(
            file_names(&doc, "entries", Some("source")),
            ["b.pak", "a_P.pak"]
        );
    }
    let twice = ["list".as_ref(), base.as_os_str(), base.as_os_str()];
    let listed = doc(json_run(&twice), 0);
    assert_eq!(file_names(&listed, "entries", Some("source")), ["b.pak"]);
}

/// A row a later archive's copy of its path overrides carries
/// `shadowed: true` in the JSON, even when a filter leaves the winning
/// row out; the winning row has no `shadowed` key, and the table is
/// unchanged.
#[test]
fn a_shadowed_row_says_so_in_the_json_only() {
    let dir = tempdir().unwrap();
    let base = v5_pak_file(dir.path(), "b.pak", b"BASE");
    let patch = v5_pak_file(dir.path(), "a_P.pak", b"PATCH");
    let args = ["list".as_ref(), base.as_os_str(), patch.as_os_str()];
    let listed = doc(json_run(&args), 0);
    let rows = listed["entries"].as_array().unwrap();
    assert_eq!(rows[0]["shadowed"], true, "{listed}");
    assert!(rows[1].get("shadowed").is_none(), "{listed}");

    let small = [
        "search".as_ref(),
        base.as_os_str(),
        patch.as_os_str(),
        "--max-size".as_ref(),
        "4".as_ref(),
    ];
    let found = doc(json_run(&small), 0);
    assert_eq!(file_names(&found, "entries", Some("source")), ["b.pak"]);
    assert_eq!(found["entries"][0]["shadowed"], true, "{found}");

    let cfg = tempdir().unwrap();
    let table = paksmith_unpinned(cfg.path())
        .args(["--format", "table", "list"])
        .args([&base, &patch])
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&table.get_output().stdout);
    assert!(!stdout.contains("shadowed"), "{stdout}");
}

/// Several archive paths extract as a set: the patch's copy wins, and the
/// summary names every archive.
#[test]
fn several_archive_paths_extract_with_the_patch_winning() {
    let dir = tempdir().unwrap();
    let base = v5_pak_file(dir.path(), "b.pak", b"BASE");
    let patch = v5_pak_file(dir.path(), "a_P.pak", b"PATCH");
    let out = dir.path().join("out");
    let args = ["extract", "-o"].map(std::ffi::OsStr::new);
    let paths = [out.as_os_str(), base.as_os_str(), patch.as_os_str()];
    let summary = doc(json_run(&[&args[..], &paths[..]].concat()), 0);
    let sources: Vec<_> = summary["sources"].as_array().unwrap().iter().collect();
    assert_eq!(sources.len(), 2, "{summary}");
    assert_eq!(std::fs::read(out.join("Content/x.bin")).unwrap(), b"PATCH");
}

/// One of several archive paths that won't open is left out with exit 1,
/// or fails the run under `--fail-fast`.
#[test]
fn one_of_several_archive_paths_that_wont_open_is_skipped() {
    let dir = tempdir().unwrap();
    let good = v5_pak_file(dir.path(), "a.pak", b"A");
    let bad = write_file(dir.path(), "b.pak", b"not a pak");
    let args = ["list".as_ref(), good.as_os_str(), bad.as_os_str()];
    let listed = doc(json_run(&args), 1);
    assert_eq!(file_names(&listed, "skipped", Some("archive")), ["b.pak"]);
    let fail_fast = [&args[..], &["--fail-fast".as_ref()]].concat();
    let _ = assert_run_error(json_run(&fail_fast));
}

/// Several archive paths under `--game` take each archive's key from the
/// profile by its GUID, as one archive path does.
#[test]
fn several_archive_paths_take_profile_keys_as_one_does() {
    let cfg = tempdir().unwrap();
    let dir = tempdir().unwrap();
    let encrypted = common::v8b_with_guid("real_v8b_encrypted_index.pak", 0x11);
    let locked = write_file(dir.path(), "a.pak", &encrypted);
    let plain = v5_pak_file(dir.path(), "b.pak", b"B");
    common::add_pak_path_profile(cfg.path(), "hero", "unused/*.pak");
    let _ = common::paksmith_table(cfg.path())
        .args([
            "profile",
            "key",
            "add",
            "hero",
            "--key",
            FIXTURE_AES_KEY_HEX,
        ])
        .args(["--guid", &"11".repeat(16)])
        .assert()
        .success();
    for paths in [&[&locked][..], &[&locked, &plain]] {
        let _ = paksmith_unpinned(cfg.path())
            .args(["--game", "hero", "--format", "json", "list"])
            .args(paths)
            .assert()
            .success();
    }
}

/// A missing path fails with one error line, and no archive is reported
/// skipped.
#[test]
fn a_missing_archive_path_fails_the_run_without_a_skipped_record() {
    let dir = tempdir().unwrap();
    let missing = dir.path().join("missing.pak");
    for command in ["list", "search"] {
        let stderr = assert_run_error(json_run(&[command.as_ref(), missing.as_os_str()]));
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
        assert!(!stderr.contains("archive skipped"), "{stderr}");
    }
}

/// `real_v8b_encrypted_entries.pak` mounts at `../mount/point/root/`, which
/// isn't engine-relative, so its entries fall back to their raw paths.
fn encrypted_entries_pak() -> PathBuf {
    fixture_path("real_v8b_encrypted_entries.pak")
}

const ENCRYPTED_ENTRIES: [&str; 4] = ["directory/nested.txt", "test.png", "test.txt", "zeros.bin"];

/// The run's one `mount_fallbacks` record names the archive and its mount
/// point, and says why it was refused.
fn assert_one_fallback(doc: &Value) {
    let records = doc["mount_fallbacks"].as_array().unwrap();
    assert_eq!(records.len(), 1, "{doc}");
    let record = &records[0];
    let pak = encrypted_entries_pak().display().to_string();
    assert_eq!(record["archive"], pak.as_str(), "{doc}");
    assert_eq!(record["mount_point"], "../mount/point/root/", "{doc}");
    assert_eq!(record["error"], "does not start with `../../../`", "{doc}");
}

#[test]
fn an_archive_off_the_engine_root_lists_raw_paths_and_says_so() {
    let out = json_run(&["list".as_ref(), encrypted_entries_pak().as_os_str()]).success();
    let stderr = String::from_utf8_lossy(&out.get_output().stderr).into_owned();
    assert!(stderr.contains("mounted at the root"), "{stderr}");
    let listed = doc(out, 0);
    let mut paths = column(&listed, "entries", "path");
    paths.sort_unstable();
    assert_eq!(paths, ENCRYPTED_ENTRIES);
    assert_one_fallback(&listed);
}

#[test]
fn a_quiet_run_keeps_the_mount_fallback() {
    let pak = encrypted_entries_pak();
    let quiet = ["--quiet".as_ref(), "list".as_ref(), pak.as_os_str()];
    let out = json_run(&quiet).success();
    assert!(out.get_output().stderr.is_empty(), "{out:?}");
    assert_one_fallback(&doc(out, 0));
    let cfg = tempdir().unwrap();
    let table = paksmith_unpinned(cfg.path())
        .args(["--quiet", "--format", "table", "list"])
        .arg(&pak)
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&table.get_output().stdout);
    let line = format!(
        "MOUNT FALLBACK {}: invalid mount point `../mount/point/root/`: does not \
         start with `../../../`",
        pak.display()
    );
    assert!(stdout.contains(&line), "{stdout}");
}

#[test]
fn an_archive_off_the_engine_root_extracts_raw_paths_and_says_so() {
    let root = tempdir().unwrap();
    let out = root.path().join("out");
    let pak = encrypted_entries_pak();
    let args = [
        "--quiet".as_ref(),
        "--aes-key".as_ref(),
        FIXTURE_AES_KEY_HEX.as_ref(),
        "extract".as_ref(),
        pak.as_os_str(),
        "-o".as_ref(),
        out.as_os_str(),
    ];
    let summary = doc(json_run(&args), 0);
    let mut entries: Vec<_> = summary["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["entry"].as_str().unwrap())
        .collect();
    entries.sort_unstable();
    assert_eq!(entries, ENCRYPTED_ENTRIES);
    for entry in ENCRYPTED_ENTRIES {
        assert!(out.join(entry).is_file(), "{entry}");
    }
    assert_one_fallback(&summary);
}

/// The positive control: the same commands on one archive file succeed.
#[test]
fn one_archive_path_succeeds() {
    let pak = fixture_path("real_v8b_uasset.pak");
    let root = tempdir().unwrap();
    let out: &Path = &root.path().join("out");
    let _ = json_run(&["list".as_ref(), pak.as_os_str()]).success();
    let _ = json_run(&["search".as_ref(), pak.as_os_str()]).success();
    let _ = json_run(&["verify".as_ref(), pak.as_os_str()]).success();
    let args = ["extract".as_ref(), pak.as_os_str(), "-o".as_ref()];
    let _ = json_run(&[&args[..], &[out.as_os_str()]].concat()).success();
    assert!(out.is_dir());
}
