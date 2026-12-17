//! `--loose DIR` mounts a directory's loose files below every archive.
#![allow(missing_docs)]

use tempfile::tempdir;

mod common;
#[cfg(unix)]
use common::RestoreMode;
use common::{
    column, doc, help_text, json_run, paksmith_unpinned, thousands, v5_pak_file_at, write_file,
};

/// Loose files rank below every archive: a path both hold is listed once
/// per copy, loose first, and extracted from the archive. A path only the
/// loose tree holds extracts from it.
#[test]
fn an_archive_copy_wins_over_a_loose_one() {
    let dir = tempdir().unwrap();
    let pak = v5_pak_file_at(dir.path(), "a.pak", "../../../", b"PAK");
    let loose = dir.path().join("loose");
    let _ = write_file(&loose, "Content/x.bin", b"LOOSE");
    let _ = write_file(&loose, "Content/only.txt", b"ONLY");
    let list = [
        "list".as_ref(),
        pak.as_os_str(),
        "--loose".as_ref(),
        loose.as_os_str(),
    ];
    let rows = doc(json_run(&list), 0);
    let paths = column(&rows, "entries", "path");
    assert_eq!(
        paths,
        ["Content/only.txt", "Content/x.bin", "Content/x.bin"]
    );
    assert_eq!(rows["entries"][0]["source"], loose.display().to_string());

    let out = dir.path().join("out");
    let extract = ["extract".as_ref(), "-o".as_ref(), out.as_os_str()];
    let _ = doc(json_run(&[&extract[..], &list[1..]].concat()), 0);
    assert_eq!(std::fs::read(out.join("Content/x.bin")).unwrap(), b"PAK");
    assert_eq!(
        std::fs::read(out.join("Content/only.txt")).unwrap(),
        b"ONLY"
    );
}

/// A loose root stands for the engine root: `DIR/Game/Content/x.bin` is the
/// path an archive mounting at `../../../Game/` serves as `Content/x.bin`.
#[test]
fn a_loose_root_lines_up_with_the_engine_root() {
    let dir = tempdir().unwrap();
    let pak = v5_pak_file_at(dir.path(), "a.pak", "../../../Game/", b"PAK");
    let loose = dir.path().join("loose");
    let _ = write_file(&loose, "Game/Content/x.bin", b"LOOSE");
    let list = [
        "list".as_ref(),
        pak.as_os_str(),
        "--loose".as_ref(),
        loose.as_os_str(),
    ];
    let rows = doc(json_run(&list), 0);
    let paths = column(&rows, "entries", "path");
    assert_eq!(paths, ["Game/Content/x.bin", "Game/Content/x.bin"]);
    let out = dir.path().join("out");
    let extract = ["extract".as_ref(), "-o".as_ref(), out.as_os_str()];
    let _ = doc(json_run(&[&extract[..], &list[1..]].concat()), 0);
    assert_eq!(
        std::fs::read(out.join("Game/Content/x.bin")).unwrap(),
        b"PAK"
    );
}

/// Of two `--loose` roots holding the same path, the earlier root's copy
/// lists first and the later root's is extracted.
#[test]
fn a_later_loose_root_wins_over_an_earlier_one() {
    let dir = tempdir().unwrap();
    let pak = v5_pak_file_at(dir.path(), "a.pak", "../../../Game/", b"PAK");
    let first = dir.path().join("first");
    let second = dir.path().join("second");
    let _ = write_file(&first, "Content/x.bin", b"FIRST");
    let _ = write_file(&second, "Content/x.bin", b"SECOND");
    let roots = [
        pak.as_os_str(),
        "--loose".as_ref(),
        first.as_os_str(),
        "--loose".as_ref(),
        second.as_os_str(),
    ];
    let rows = doc(json_run(&[&["list".as_ref()][..], &roots].concat()), 0);
    let copies: Vec<_> = rows["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["path"] == "Content/x.bin")
        .map(|r| r["source"].as_str().unwrap())
        .collect();
    let want = [first.display().to_string(), second.display().to_string()];
    assert_eq!(copies, want, "{rows}");

    let out = dir.path().join("out");
    let extract = ["extract".as_ref(), "-o".as_ref(), out.as_os_str()];
    let _ = doc(json_run(&[&extract[..], &roots].concat()), 0);
    let bytes = std::fs::read(out.join("Content/x.bin")).unwrap();
    assert_eq!(bytes, b"SECOND");
}

/// A loose copy and an archive's align only at the same virtual path: the
/// tree must hold the archive's mount directory.
#[test]
fn loose_and_archive_copies_align_on_the_virtual_path() {
    let dir = tempdir().unwrap();
    let pak = v5_pak_file_at(dir.path(), "a.pak", "../../../Game/", b"PAK");
    let loose = dir.path().join("loose");
    let _ = write_file(&loose, "Game/Content/x.bin", b"LOOSE");
    let _ = write_file(&loose, "Content/x.bin", b"ELSEWHERE");
    let out = dir.path().join("out");
    let args = [
        "extract".as_ref(),
        "-o".as_ref(),
        out.as_os_str(),
        pak.as_os_str(),
        "--loose".as_ref(),
        loose.as_os_str(),
    ];
    let summary = doc(json_run(&args), 0);
    assert_eq!(summary["counts"]["raw_copied"], 2, "{summary}");
    assert_eq!(
        std::fs::read(out.join("Game/Content/x.bin")).unwrap(),
        b"PAK"
    );
    assert_eq!(
        std::fs::read(out.join("Content/x.bin")).unwrap(),
        b"ELSEWHERE"
    );
}

/// A directory given both as an argument and to `--loose` reads its paks
/// once, as archives; the loose listing passes over them.
#[test]
fn a_directory_given_twice_reads_its_paks_once() {
    let dir = tempdir().unwrap();
    let _ = v5_pak_file_at(dir.path(), "a.pak", "../../../", b"PAK");
    let _ = write_file(dir.path(), "notes.txt", b"N");
    let args = [
        "list".as_ref(),
        dir.path().as_os_str(),
        "--loose".as_ref(),
        dir.path().as_os_str(),
    ];
    let rows = doc(json_run(&args), 0);
    assert_eq!(
        column(&rows, "entries", "path"),
        ["notes.txt", "Content/x.bin"]
    );
}

/// `--loose` adds to the archives a run reads, so with no archive input
/// and no profile it fails, naming what it needs.
#[test]
fn loose_files_alone_are_not_an_input() {
    let dir = tempdir().unwrap();
    let _ = write_file(dir.path(), "x.txt", b"X");
    let assert = json_run(&["list".as_ref(), "--loose".as_ref(), dir.path().as_os_str()]).code(2);
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    let missing = "invalid argument `--loose`: mounts below archives, so it needs an archive \
                   path, a directory or --game/--detect";
    assert!(stderr.contains(missing), "{stderr}");

    let not_a_dir = dir.path().join("x.txt");
    let args = [
        "--detect".as_ref(),
        not_a_dir.as_os_str(),
        "list".as_ref(),
        "--loose".as_ref(),
        dir.path().as_os_str(),
    ];
    let assert = json_run(&args).code(2);
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(stderr.contains("invalid argument `--detect`"), "{stderr}");
}

/// With a profile selector and no path, `--loose` mounts below the
/// profile's archives.
#[test]
fn loose_files_mount_below_a_profiles_archives() {
    let dir = tempdir().unwrap();
    let cfg = tempdir().unwrap();
    let _ = v5_pak_file_at(dir.path(), "a.pak", "../../../", b"PAK");
    let loose = dir.path().join("loose");
    let _ = write_file(&loose, "y.bin", b"Y");
    let pattern = dir.path().join("*.pak").display().to_string();
    common::add_pak_path_profile(cfg.path(), "hero", &pattern);
    let out = paksmith_unpinned(cfg.path())
        .args(["--format", "json", "--game", "hero", "list", "--loose"])
        .arg(&loose)
        .assert();
    let rows = doc(out, 0);
    assert_eq!(column(&rows, "entries", "path"), ["y.bin", "Content/x.bin"]);
}

/// `list --help` states the live cap of a loose listing.
#[test]
fn the_help_states_the_live_loose_cap() {
    let help = help_text(&["list", "--help"]);
    let cap = paksmith_core::container::max_loose_entries();
    assert!(help.contains(&thousands(cap)), "{cap}: {help}");
}

/// Extract reads loose files under a read budget: one file under two hard
/// links is charged once per path, so its second path's read is refused,
/// where `list`, which reads nothing, shows both.
#[cfg(unix)]
#[test]
fn extract_reads_loose_files_under_a_read_budget() {
    let dir = tempdir().unwrap();
    let pak = v5_pak_file_at(dir.path(), "a.pak", "../../../", b"PAK");
    let loose = dir.path().join("loose");
    let first = write_file(&loose, "a.bin", b"LINKED");
    std::fs::hard_link(&first, loose.join("b.bin")).unwrap();
    let list = [
        "list".as_ref(),
        pak.as_os_str(),
        "--loose".as_ref(),
        loose.as_os_str(),
    ];
    let rows = doc(json_run(&list), 0);
    assert_eq!(
        column(&rows, "entries", "path"),
        ["a.bin", "b.bin", "Content/x.bin"]
    );

    let out = dir.path().join("out");
    let extract = ["extract".as_ref(), "-o".as_ref(), out.as_os_str()];
    let summary = doc(json_run(&[&extract[..], &list[1..]].concat()), 1);
    assert_eq!(summary["counts"]["failed"], 1, "{summary}");
    let error = summary["failures"][0]["error"].as_str().unwrap();
    assert!(error.contains("read budget"), "{error}");
}

/// A loose subdirectory that can't be read is reported under
/// `discovery_skipped`, and the run exits 1.
#[cfg(unix)]
#[test]
fn an_unreadable_loose_subdirectory_exits_1() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let pak = v5_pak_file_at(dir.path(), "a.pak", "../../../", b"PAK");
    let loose = dir.path().join("loose");
    let locked = loose.join("locked");
    let _ = write_file(&locked, "y.bin", b"Y");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let _restore = RestoreMode(&locked);
    if std::fs::read_dir(&locked).is_ok() {
        eprintln!("skipped: this user (root?) reads a mode-000 directory");
        return;
    }
    let args = [
        "list".as_ref(),
        pak.as_os_str(),
        "--loose".as_ref(),
        loose.as_os_str(),
    ];
    let rows = doc(json_run(&args), 1);
    assert_eq!(
        rows["discovery_skipped"][0]["reason"], "unreadable",
        "{rows}"
    );
}
