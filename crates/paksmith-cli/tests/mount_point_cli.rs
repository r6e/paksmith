//! An archive's entries sit under the virtual root its mount point names,
//! one explicit archive included.
#![allow(missing_docs)]

use std::path::{Path, PathBuf};

use tempfile::tempdir;

mod common;
use common::{column, doc, json_run};

/// `dir/a.pak`, mounting at `mount` and naming each of `names` over one
/// payload, `X`.
fn pak_at(dir: &Path, mount: &str, names: &[&str]) -> PathBuf {
    common::write_file(dir, "a.pak", &common::aliased_v5_pak_at(mount, names, b"X"))
}

/// The names [`pak_at`]'s archive holds unless a test needs others.
const NAMES: [&str; 2] = ["Content/x.bin", "Other/y.bin"];

/// The summary of extracting `pak` into `out`, with `extra` arguments; the
/// run must exit `code`.
fn extract(pak: &Path, out: &Path, extra: &[&str], code: i32) -> serde_json::Value {
    let mut args = vec![
        "extract".as_ref(),
        pak.as_os_str(),
        "-o".as_ref(),
        out.as_os_str(),
    ];
    args.extend(extra.iter().map(std::ffi::OsStr::new));
    doc(json_run(&args), code)
}

#[test]
fn one_archive_lists_and_filters_under_its_mount_point() {
    let dir = tempdir().unwrap();
    let pak = pak_at(dir.path(), "../../../Game/", &NAMES);
    let list = doc(json_run(&["list".as_ref(), pak.as_os_str()]), 0);
    let paths = column(&list, "entries", "path");
    assert_eq!(paths, ["Game/Content/x.bin", "Game/Other/y.bin"], "{list}");
    let filter = ["list", "--filter", "Game/Content/**"].map(std::ffi::OsStr::new);
    let filtered = doc(json_run(&[&filter[..], &[pak.as_os_str()]].concat()), 0);
    assert_eq!(column(&filtered, "entries", "path"), ["Game/Content/x.bin"]);
    let search = ["search", "--regex", "^Game/Other/"].map(std::ffi::OsStr::new);
    let found = doc(json_run(&[&search[..], &[pak.as_os_str()]].concat()), 0);
    assert_eq!(column(&found, "entries", "path"), ["Game/Other/y.bin"]);
}

#[test]
fn one_archive_extracts_under_its_mount_point() {
    let dir = tempdir().unwrap();
    let pak = pak_at(dir.path(), "../../../Game/", &NAMES);
    let out = dir.path().join("out");
    let doc = extract(&pak, &out, &["--filter", "Game/Content/**"], 0);
    assert_eq!(column(&doc, "outputs", "entry"), ["Game/Content/x.bin"]);
    assert_eq!(std::fs::read(out.join("Game/Content/x.bin")).unwrap(), b"X");
    assert!(!out.join("Content").exists());
}

/// A mount point core accepts can still name a path the output tree refuses,
/// here a DOS device: each entry under it fails, and nothing is written.
#[test]
fn a_hazard_in_the_mount_point_is_refused_by_the_output_tree() {
    let dir = tempdir().unwrap();
    let pak = pak_at(dir.path(), "../../../NUL/", &NAMES);
    let out = dir.path().join("out");
    let doc = extract(&pak, &out, &[], 1);
    assert_eq!(doc["counts"]["failed"], 2, "{doc}");
    assert!(doc.get("mount_fallbacks").is_none(), "{doc}");
    let error = doc["failures"][0]["error"].as_str().unwrap();
    assert!(
        error.starts_with("entry path names a reserved device"),
        "{error}"
    );
    let created = std::fs::read_dir(&out).map_or(0, Iterator::count);
    assert_eq!(created, 0);
}

/// A mount segment ending in `.` or a space is refused, since Windows
/// trims it into another directory's name: the archive falls back to the
/// root with a `mount_fallbacks` record.
#[test]
fn a_mount_segment_windows_would_trim_falls_back_to_the_root() {
    for mount in ["../../../Game./", "../../../Game /"] {
        let dir = tempdir().unwrap();
        let pak = pak_at(dir.path(), mount, &NAMES);
        let list = doc(json_run(&["list".as_ref(), pak.as_os_str()]), 0);
        let paths = column(&list, "entries", "path");
        assert_eq!(paths, ["Content/x.bin", "Other/y.bin"], "{list}");
        assert_eq!(list["mount_fallbacks"][0]["mount_point"], mount, "{list}");
    }
}

/// An entry whose own path names no file, `""`, `.` or `./`, is refused
/// under a mount root as at the engine root, rather than written as a file
/// named after the root that every other entry below it then fails on.
#[test]
fn an_entry_naming_no_file_is_refused_under_any_root() {
    for (mount, under) in [("../../../", ""), ("../../../Game/", "Game/")] {
        for (entry, error) in [
            ("", "empty entry path"),
            (".", "escapes"),
            ("./", "escapes"),
        ] {
            let dir = tempdir().unwrap();
            let entries = [entry, "Content/x.bin"];
            let pak = pak_at(dir.path(), mount, &entries);
            let out = dir.path().join("out");
            let doc = extract(&pak, &out, &[], 1);
            assert_eq!(doc["counts"]["failed"], 1, "{mount} {entry:?}: {doc}");
            let failure = doc["failures"][0]["error"].as_str().unwrap();
            assert!(failure.contains(error), "{mount} {entry:?}: {failure}");
            let written = out.join(under).join("Content/x.bin");
            assert_eq!(std::fs::read(&written).unwrap(), b"X", "{mount} {entry:?}");
        }
    }
}

/// An entry whose own path starts with a separator or a drive prefix is
/// refused, under a mount root as at the engine root, rather than written
/// below the root.
#[test]
fn an_entry_with_a_leading_separator_or_drive_is_refused_under_any_root() {
    for (mount, entry) in [
        ("../../../", "/x.bin"),
        ("../../../Game/", "/x.bin"),
        ("../../../Game/", "\\x.bin"),
        ("../../../", "C:/x.bin"),
        ("../../../Game/", "C:/x.bin"),
    ] {
        let dir = tempdir().unwrap();
        let pak = pak_at(dir.path(), mount, &[entry]);
        let out = dir.path().join("out");
        let doc = extract(&pak, &out, &[], 1);
        assert_eq!(doc["counts"]["failed"], 1, "{doc}");
        let error = doc["failures"][0]["error"].as_str().unwrap();
        assert!(error.contains("escapes"), "{error}");
        let created = std::fs::read_dir(&out).map_or(0, Iterator::count);
        assert_eq!(created, 0, "{mount} {entry}");
    }
}

/// A companion is skipped before its path is checked, so one with a
/// leading separator is skipped, not failed, at the engine root and below
/// a mount root alike.
#[test]
fn a_companion_with_a_leading_separator_is_skipped_under_any_root() {
    for mount in ["../../../", "../../../Game/"] {
        let dir = tempdir().unwrap();
        let pak = pak_at(dir.path(), mount, &["/x.uexp"]);
        let out = dir.path().join("out");
        let doc = extract(&pak, &out, &[], 0);
        assert_eq!(doc["counts"]["skipped_companion"], 1, "{mount} {doc}");
        assert_eq!(doc["counts"]["failed"], 0, "{mount} {doc}");
    }
}

/// A refused mount point holding terminal and bidi controls is shown
/// neutralised on its MOUNT FALLBACK line and escaped in the JSON.
#[test]
fn a_hostile_refused_mount_point_is_neutralised() {
    let mount = "../../../a\u{1b}[2J\u{202E}/";
    let dir = tempdir().unwrap();
    let pak = pak_at(dir.path(), mount, &NAMES);
    let cfg = tempdir().unwrap();
    let out = common::paksmith_table(cfg.path())
        .args(["--quiet".as_ref(), "list".as_ref(), pak.as_os_str()])
        .assert()
        .code(0);
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    let line = stdout
        .lines()
        .find(|l| l.contains("MOUNT FALLBACK"))
        .unwrap_or_else(|| panic!("no MOUNT FALLBACK line in {stdout:?}"));
    common::assert_neutralized(line, &["a.pak", "invalid mount point"]);
    let json = json_run(&["list".as_ref(), pak.as_os_str()]).code(0);
    let bytes = &json.get_output().stdout;
    common::assert_no_raw_json_hazards(bytes);
    let list: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(list["mount_fallbacks"][0]["mount_point"], mount, "{list}");
}
