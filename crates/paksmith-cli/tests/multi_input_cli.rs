//! What `list`, `search`, `extract` and `verify` do today with a directory,
//! several archive paths, a missing path, and an archive whose mount point
//! isn't `../../../`.
#![allow(missing_docs)]

use std::path::{Path, PathBuf};

use serde_json::Value;
use tempfile::tempdir;

mod common;
use common::{FIXTURE_AES_KEY_HEX, column, doc, fixture_path, json_run, paksmith_unpinned};

/// A directory holding a copy of `real_v8b_multi.pak`.
fn dir_with_a_pak() -> tempfile::TempDir {
    let dir = tempdir().unwrap();
    let _ = std::fs::copy(fixture_path("real_v8b_multi.pak"), dir.path().join("a.pak")).unwrap();
    dir
}

/// The run exited 2 with an error line and nothing on stdout.
fn assert_run_error(assert: assert_cmd::assert::Assert) -> String {
    let out = assert.code(2);
    let out = out.get_output();
    assert!(out.stdout.is_empty(), "{out:?}");
    let stderr = String::from_utf8(out.stderr.clone()).unwrap();
    assert!(stderr.starts_with("paksmith: error: "), "{stderr}");
    stderr
}

#[test]
fn list_and_search_on_a_directory_fail_today() {
    let dir = dir_with_a_pak();
    let _ = assert_run_error(json_run(&["list".as_ref(), dir.path().as_os_str()]));
    let _ = assert_run_error(json_run(&["search".as_ref(), dir.path().as_os_str()]));
}

#[test]
fn extract_on_a_directory_fails_before_the_output_root_today() {
    let dir = dir_with_a_pak();
    let root = tempdir().unwrap();
    let out = root.path().join("out");
    let args = ["extract".as_ref(), dir.path().as_os_str(), "-o".as_ref()];
    let _ = assert_run_error(json_run(&[&args[..], &[out.as_os_str()]].concat()));
    assert!(!out.exists());
}

#[test]
fn two_archive_paths_are_a_usage_error_today() {
    let a = fixture_path("real_v8b_multi.pak");
    let b = fixture_path("real_v8b_uasset.pak");
    let root = tempdir().unwrap();
    let out = root.path().join("out");
    for args in [
        vec!["list".as_ref(), a.as_os_str(), b.as_os_str()],
        vec!["search".as_ref(), a.as_os_str(), b.as_os_str()],
        vec![
            "extract".as_ref(),
            a.as_os_str(),
            b.as_os_str(),
            "-o".as_ref(),
            out.as_os_str(),
        ],
    ] {
        let assert = json_run(&args).code(2);
        let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
        assert!(stderr.contains("unexpected argument"), "{stderr}");
    }
    assert!(!out.exists());
}

#[test]
fn verify_cannot_verify_a_directory_today() {
    let dir = dir_with_a_pak();
    let doc = doc(json_run(&["verify".as_ref(), dir.path().as_os_str()]), 2);
    let archives = doc["archives"].as_array().unwrap();
    assert_eq!(archives.len(), 1, "{doc}");
    assert_eq!(archives[0]["code"], 2, "{doc}");
    assert_eq!(archives[0]["archive"], dir.path().display().to_string());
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
