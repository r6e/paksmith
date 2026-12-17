//! A directory argument to `list`, `search` and `extract` stands for the
//! archives found below it.
#![allow(missing_docs)]

use std::path::Path;

use assert_cmd::assert::Assert;
use tempfile::tempdir;

mod common;
use common::{doc, file_names, help_text, json_run, paksmith_unpinned, thousands, v5_pak_file};

#[test]
fn list_and_search_read_the_archives_under_a_directory() {
    let dir = tempdir().unwrap();
    let _ = v5_pak_file(dir.path(), "Paks/b.pak", b"B");
    let _ = v5_pak_file(dir.path(), "Paks/sub/a_P.pak", b"A");
    for command in ["list", "search"] {
        let assert = json_run(&[command.as_ref(), dir.path().as_os_str()]).success();
        let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
        assert!(!stderr.contains("IoStore"), "{stderr}");
        let doc = doc(assert, 0);
        assert_eq!(
            file_names(&doc, "entries", Some("source")),
            ["b.pak", "a_P.pak"]
        );
    }
}

#[test]
fn extract_reads_the_archives_under_a_directory() {
    let dir = tempdir().unwrap();
    let _ = v5_pak_file(dir.path(), "Paks/b.pak", b"BASE");
    let _ = v5_pak_file(dir.path(), "Paks/a_P.pak", b"PATCH");
    let out = dir.path().join("out");
    let args = [
        "extract".as_ref(),
        dir.path().as_os_str(),
        "-o".as_ref(),
        out.as_os_str(),
    ];
    let doc = doc(json_run(&args), 0);
    assert_eq!(doc["sources"].as_array().unwrap().len(), 2, "{doc}");
    assert_eq!(std::fs::read(out.join("Content/x.bin")).unwrap(), b"PATCH");
}

/// Directory and file arguments merge into one set in patch order.
#[test]
fn directory_and_file_arguments_merge_in_patch_order() {
    let dir = tempdir().unwrap();
    let _ = v5_pak_file(dir.path(), "Paks/b.pak", b"B");
    let patch = v5_pak_file(dir.path(), "loose/a_P.pak", b"A");
    let paks = dir.path().join("Paks");
    let args = ["list".as_ref(), patch.as_os_str(), paks.as_os_str()];
    let doc = doc(json_run(&args), 0);
    assert_eq!(
        file_names(&doc, "entries", Some("source")),
        ["b.pak", "a_P.pak"]
    );
}

/// A directory with no archive below it counts the IoStore containers it
/// found instead.
#[test]
fn a_directory_without_archives_counts_its_iostore_containers() {
    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join("global.utoc"), b"x").unwrap();
    let assert = json_run(&["list".as_ref(), dir.path().as_os_str()]).code(2);
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(stderr.contains("only 1 IoStore container"), "{stderr}");
}

/// An IoStore container beside an archive is noted, without changing the
/// exit code; `--quiet` drops the note.
#[test]
fn an_iostore_container_beside_an_archive_is_noted() {
    let dir = tempdir().unwrap();
    let _ = v5_pak_file(dir.path(), "a.pak", b"A");
    std::fs::write(dir.path().join("global.utoc"), b"x").unwrap();
    let loud = json_run(&["list".as_ref(), dir.path().as_os_str()]).success();
    let stderr = String::from_utf8_lossy(&loud.get_output().stderr);
    assert!(stderr.contains("note: 1 IoStore container"), "{stderr}");
    let quiet = ["--quiet".as_ref(), "list".as_ref(), dir.path().as_os_str()];
    let quiet = json_run(&quiet).success();
    assert!(quiet.get_output().stderr.is_empty(), "{quiet:?}");
}

/// An IoStore container that overlapping directory arguments both find,
/// one directory named twice or beside its parent, is counted once.
#[test]
fn an_iostore_container_overlapping_directories_find_is_counted_once() {
    let plant = |sub: &Path| std::fs::write(sub.join("global.utoc"), b"x").unwrap();
    list_overlapping_directories(plant, |run| {
        let out = run.success();
        let stderr = String::from_utf8_lossy(&out.get_output().stderr);
        assert!(stderr.contains("note: 1 IoStore container"), "{stderr}");
    });
}

/// `list` run twice over a pak in `sub`, beside what `plant` puts there:
/// once with `sub` named twice and once with it beside its parent. Each
/// run goes to `check`.
fn list_overlapping_directories(plant: impl FnOnce(&Path), check: impl Fn(Assert)) {
    let dir = tempdir().unwrap();
    let sub = dir.path().join("sub");
    let _ = v5_pak_file(&sub, "a.pak", b"A");
    plant(&sub);
    for args in [[&sub, &sub], [&dir.path().to_path_buf(), &sub]] {
        let run = ["list".as_ref(), args[0].as_os_str(), args[1].as_os_str()];
        check(json_run(&run));
    }
}

/// A tree nested past discovery's depth cap fails the run, saying where to
/// point the argument instead.
#[test]
fn a_directory_past_the_depth_cap_says_where_to_point() {
    let dir = tempdir().unwrap();
    let deep = (0..40).fold(dir.path().to_path_buf(), |p, i| p.join(i.to_string()));
    std::fs::create_dir_all(&deep).unwrap();
    let assert = json_run(&["list".as_ref(), dir.path().as_os_str()]).code(2);
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(stderr.contains("nested deeper than"), "{stderr}");
    assert!(stderr.contains("Content/Paks"), "{stderr}");
}

/// A subdirectory symbolically linked in isn't descended: it is reported
/// under `discovery_skipped`, and the run still exits 0.
#[cfg(unix)]
#[test]
fn a_symlinked_subdirectory_is_reported_without_failing_the_run() {
    let dir = tempdir().unwrap();
    let _ = v5_pak_file(dir.path(), "real/a.pak", b"A");
    let elsewhere = tempdir().unwrap();
    let _ = v5_pak_file(elsewhere.path(), "b.pak", b"B");
    std::os::unix::fs::symlink(elsewhere.path(), dir.path().join("linked")).unwrap();
    let doc = doc(json_run(&["list".as_ref(), dir.path().as_os_str()]), 0);
    assert_eq!(file_names(&doc, "entries", Some("source")), ["a.pak"]);
    assert_eq!(
        file_names(&doc, "discovery_skipped", Some("path")),
        ["linked"]
    );
    assert_eq!(doc["discovery_skipped"][0]["reason"], "symlinked_directory");
}

/// Restores a directory's mode when dropped, so a failed assertion can't
/// leave a tempdir its cleanup can't remove.
#[cfg(unix)]
struct RestoreMode<'a>(&'a std::path::Path);

#[cfg(unix)]
impl Drop for RestoreMode<'_> {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o755));
    }
}

/// A subdirectory that can't be read may hide an archive: it is reported
/// under `discovery_skipped`, kept by `--quiet`, and the run exits 1.
#[cfg(unix)]
#[test]
fn an_unreadable_subdirectory_exits_1() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let _ = v5_pak_file(dir.path(), "a.pak", b"A");
    let locked = dir.path().join("locked");
    let _ = v5_pak_file(&locked, "b.pak", b"B");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let _restore = RestoreMode(&locked);
    if std::fs::read_dir(&locked).is_ok() {
        eprintln!("skipped: this user (root?) reads a mode-000 directory");
        return;
    }
    let quiet = ["--quiet".as_ref(), "list".as_ref(), dir.path().as_os_str()];
    let doc = doc(json_run(&quiet), 1);
    assert_eq!(file_names(&doc, "entries", Some("source")), ["a.pak"]);
    assert_eq!(
        file_names(&doc, "discovery_skipped", Some("path")),
        ["locked"]
    );
    assert_eq!(doc["discovery_skipped"][0]["reason"], "unreadable");
    assert!(doc["discovery_skipped"][0]["error"].is_string(), "{doc}");
    let cfg = tempdir().unwrap();
    let table = paksmith_unpinned(cfg.path())
        .args(["--quiet", "--format", "table", "list"])
        .arg(dir.path())
        .assert()
        .code(1);
    let stdout = String::from_utf8_lossy(&table.get_output().stdout);
    let line = format!("DISCOVERY SKIPPED {}: unreadable: ", locked.display());
    assert!(stdout.contains(&line), "{stdout}");
}

/// A directory searched twice, named twice or through its parent, reports
/// each entry it left out once, as it reads each archive once.
#[cfg(unix)]
#[test]
fn an_entry_left_out_by_overlapping_directories_is_reported_once() {
    let plant = |sub: &Path| {
        std::os::unix::fs::symlink(sub.join("nowhere"), sub.join("x.pak")).unwrap();
    };
    list_overlapping_directories(plant, |run| {
        let doc = doc(run, 1);
        assert_eq!(file_names(&doc, "entries", Some("source")), ["a.pak"]);
        assert_eq!(
            file_names(&doc, "discovery_skipped", Some("path")),
            ["x.pak"],
            "{doc}"
        );
    });
}

/// A link named like an archive that can't be followed may hide one too:
/// it is reported as `unreadable`, and the run exits 1.
#[cfg(unix)]
#[test]
fn a_dangling_archive_link_beside_an_archive_exits_1() {
    let dir = tempdir().unwrap();
    let _ = v5_pak_file(dir.path(), "a.pak", b"A");
    std::os::unix::fs::symlink(dir.path().join("nowhere"), dir.path().join("x.pak")).unwrap();
    for command in ["list", "search"] {
        let doc = doc(json_run(&[command.as_ref(), dir.path().as_os_str()]), 1);
        assert_eq!(file_names(&doc, "entries", Some("source")), ["a.pak"]);
        assert_eq!(
            file_names(&doc, "discovery_skipped", Some("path")),
            ["x.pak"]
        );
        assert_eq!(doc["discovery_skipped"][0]["reason"], "unreadable");
    }
    let out = tempdir().unwrap();
    let args = [
        "extract".as_ref(),
        dir.path().as_os_str(),
        "-o".as_ref(),
        out.path().as_os_str(),
    ];
    let doc = doc(json_run(&args), 1);
    assert_eq!(doc["counts"]["failed"], 0, "{doc}");
    assert_eq!(doc["discovery_skipped"][0]["reason"], "unreadable");
}

/// A dangling link whose name holds terminal and bidi controls is shown
/// neutralised on its DISCOVERY SKIPPED line and escaped in the JSON.
#[cfg(unix)]
#[test]
fn a_hostile_dangling_link_name_is_neutralised() {
    let dir = tempdir().unwrap();
    let _ = v5_pak_file(dir.path(), "a.pak", b"A");
    let hostile = dir.path().join("x\u{1b}[2J\u{202E}.pak");
    std::os::unix::fs::symlink(dir.path().join("nowhere"), &hostile).unwrap();
    let cfg = tempdir().unwrap();
    let table = common::paksmith_table(cfg.path())
        .args(["--quiet".as_ref(), "list".as_ref(), dir.path().as_os_str()])
        .assert()
        .code(1);
    let stdout = String::from_utf8(table.get_output().stdout.clone()).unwrap();
    let line = stdout
        .lines()
        .find(|l| l.contains("DISCOVERY SKIPPED"))
        .unwrap_or_else(|| panic!("no DISCOVERY SKIPPED line in {stdout:?}"));
    common::assert_neutralized(line, &["unreadable"]);
    let json = json_run(&["list".as_ref(), dir.path().as_os_str()]).code(1);
    let bytes = &json.get_output().stdout;
    common::assert_no_raw_json_hazards(bytes);
    let doc: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(
        doc["discovery_skipped"][0]["path"],
        hostile.display().to_string()
    );
}

/// `list --help` states the live cap of a directory argument's search.
#[test]
fn the_help_states_the_live_discovery_cap() {
    let help = help_text(&["list", "--help"]);
    let cap = paksmith_core::container::max_discovery_entries();
    assert!(help.contains(&thousands(cap)), "{cap}: {help}");
}

/// A directory with no archive below it fails the run before extract
/// creates its output root, even beside an archive and even when a
/// profile is selected, rather than standing for nothing or for the
/// profile's archives.
#[test]
fn a_directory_without_archives_fails_the_run() {
    let dir = tempdir().unwrap();
    let empty = dir.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    let game = dir.path().join("game");
    let _ = v5_pak_file(&game, "base.pak", b"BASE");
    let cfg = tempdir().unwrap();
    common::add_pak_path_profile(
        cfg.path(),
        "hero",
        &game.join("*.pak").display().to_string(),
    );
    let beside = v5_pak_file(dir.path(), "a.pak", b"A");
    let out = dir.path().join("out");
    let runs: [Vec<&std::ffi::OsStr>; 4] = [
        vec!["list".as_ref(), empty.as_os_str()],
        vec!["list".as_ref(), beside.as_os_str(), empty.as_os_str()],
        vec![
            "--game".as_ref(),
            "hero".as_ref(),
            "list".as_ref(),
            empty.as_os_str(),
        ],
        vec![
            "--game".as_ref(),
            "hero".as_ref(),
            "extract".as_ref(),
            "-o".as_ref(),
            out.as_os_str(),
            empty.as_os_str(),
        ],
    ];
    for args in runs {
        let assert = paksmith_unpinned(cfg.path())
            .args(["--format", "json"])
            .args(&args)
            .assert()
            .code(2);
        let output = assert.get_output();
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("invalid argument `PATH`: no .pak archives found below"),
            "{stderr}"
        );
        assert!(!stderr.contains("left out"), "{stderr}");
        assert!(!stderr.contains("IoStore"), "{stderr}");
    }
    assert!(!out.exists());
}

/// A directory whose only content is subdirectories it couldn't read
/// names them, since one may hold the archives.
#[cfg(unix)]
#[test]
fn a_directory_of_only_unreadable_subdirectories_names_them() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let [a, b] = ["a", "b"].map(|name| dir.path().join(name));
    for locked in [&a, &b] {
        std::fs::create_dir(locked).unwrap();
        std::fs::set_permissions(locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    let _restore = (RestoreMode(&a), RestoreMode(&b));
    if std::fs::read_dir(&a).is_ok() {
        eprintln!("skipped: this user (root?) reads a mode-000 directory");
        return;
    }
    let assert = json_run(&["list".as_ref(), dir.path().as_os_str()]).code(2);
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    let named = format!(
        "its search left out 2 unreadable ({}, {})",
        a.display(),
        b.display()
    );
    assert!(stderr.contains(&named), "{stderr}");
}

/// A directory with no archive counts what its search left out by
/// reason, naming the first three of each.
#[cfg(unix)]
#[test]
fn a_directory_without_archives_counts_what_it_left_out_by_reason() {
    let dir = tempdir().unwrap();
    let elsewhere = tempdir().unwrap();
    let links = ["l1", "l2", "l3", "l4"].map(|name| dir.path().join(name));
    for link in &links {
        std::os::unix::fs::symlink(elsewhere.path(), link).unwrap();
    }
    let gone = ["g1.pak", "g2.pak", "g3.pak"].map(|name| dir.path().join(name));
    for link in &gone {
        std::os::unix::fs::symlink(dir.path().join("nowhere"), link).unwrap();
    }
    let assert = json_run(&["list".as_ref(), dir.path().as_os_str()]).code(2);
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    let [l1, l2, l3, _] = links.map(|l| l.display().to_string());
    let [g1, g2, g3] = gone.map(|g| g.display().to_string());
    let counted = format!(
        "its search left out 4 symlinked_directory ({l1}, {l2}, {l3}, …), \
         3 unreadable ({g1}, {g2}, {g3})"
    );
    assert!(stderr.contains(&counted), "{stderr}");
}
