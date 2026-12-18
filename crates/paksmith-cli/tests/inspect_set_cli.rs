//! `inspect` over a set of archives and the asset's virtual path.
#![allow(missing_docs)]

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use paksmith_core::testing::uasset::{build_minimal_ue4_27, build_minimal_ue4_27_split};
use tempfile::{TempDir, tempdir};

mod common;
use common::{
    aliased_v5_pak, aliased_v5_pak_at, distinct_v5_pak, doc, file_names, json_run,
    log_json_records, paksmith_json, paksmith_table, write_file,
};

const ASSET: &str = "Content/A.uasset";

/// An archive holding a package at `entry`.
fn holder(entry: &str) -> Vec<u8> {
    aliased_v5_pak(&[entry], &build_minimal_ue4_27().bytes)
}

/// An archive holding a split package's `.uasset` at [`ASSET`] and its
/// `.uexp`.
fn with_uexp() -> Vec<u8> {
    let (uasset, uexp) = build_minimal_ue4_27_split();
    distinct_v5_pak(&[(ASSET, &uasset), ("Content/A.uexp", &uexp)])
}

/// An archive holding only [`with_uexp`]'s `.uasset`.
fn uasset_only() -> Vec<u8> {
    let (uasset, _) = build_minimal_ue4_27_split();
    distinct_v5_pak(&[(ASSET, &uasset)])
}

/// `a.pak`, a [`holder`], and `b.pak`, which won't open.
fn good_and_unopenable() -> (TempDir, PathBuf, PathBuf) {
    let dir = tempdir().unwrap();
    let good = write_file(dir.path(), "a.pak", &holder(ASSET));
    let bad = write_file(dir.path(), "b.pak", b"not a pak");
    (dir, good, bad)
}

/// A [`holder`] in `dir` named with ESC, a bidi override and a newline.
#[cfg(unix)]
fn hostile_holder(dir: &Path) -> PathBuf {
    write_file(dir, "a\u{1b}[2J\u{202E}\nx.pak", &holder(ASSET))
}

fn stderr_of(run: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&run.get_output().stderr).into_owned()
}

/// The start of the `SKIPPED` line for `bad`.
fn skipped_line(bad: &Path) -> String {
    format!("SKIPPED {}: ", bad.display())
}

/// A patch holding only a package's `.uasset` serves it, with the base's
/// `.uexp`, and the document names the patch.
#[test]
fn a_patch_uasset_inspects_with_the_base_uexp() {
    let dir = tempdir().unwrap();
    let base = write_file(dir.path(), "b.pak", &with_uexp());
    let patch = write_file(dir.path(), "a_P.pak", &uasset_only());
    let args = [
        "inspect".as_ref(),
        patch.as_os_str(),
        base.as_os_str(),
        ASSET.as_ref(),
    ];
    let doc = doc(json_run(&args), 0);
    assert_eq!(doc["archive"].as_str(), patch.to_str(), "{doc}");
    assert_eq!(doc["asset_path"], ASSET, "{doc}");
}

/// One archive path's asset is named under the root its mount point names,
/// and its document names no archive.
#[test]
fn one_archive_takes_the_virtual_path() {
    let dir = tempdir().unwrap();
    let pkg = build_minimal_ue4_27().bytes;
    let bytes = aliased_v5_pak_at("../../../Game/", &[ASSET], &pkg);
    let pak = write_file(dir.path(), "g.pak", &bytes);
    let run = |asset: &str| json_run(&["inspect".as_ref(), pak.as_os_str(), asset.as_ref()]);
    let doc = doc(run("Game/Content/A.uasset"), 0);
    assert!(doc.get("archive").is_none(), "{doc}");
    assert_eq!(doc["asset_path"], "Game/Content/A.uasset", "{doc}");
    let stderr = stderr_of(&run(ASSET).code(2));
    assert!(
        stderr.starts_with("paksmith: error: entry not found"),
        "{stderr}"
    );
}

/// An archive that won't open is left out with exit 1, under `skipped` and
/// on a `SKIPPED` table line, and with `--path`, whose records show only
/// when it names them, on a `SKIPPED` stderr line, all kept by `--quiet`;
/// `--fail-fast` fails the run instead.
#[test]
fn an_archive_that_wont_open_is_skipped() {
    let (_dir, good, bad) = good_and_unopenable();
    let args: [&OsStr; 5] = [
        "-q".as_ref(),
        "inspect".as_ref(),
        good.as_os_str(),
        bad.as_os_str(),
        ASSET.as_ref(),
    ];
    let set_doc = doc(json_run(&args), 1);
    assert_eq!(file_names(&set_doc, "skipped", Some("archive")), ["b.pak"]);
    assert_eq!(set_doc["archive"].as_str(), good.to_str(), "{set_doc}");
    let cfg = tempdir().unwrap();
    let table = paksmith_table(cfg.path()).args(args).assert().code(1);
    let stdout = String::from_utf8_lossy(&table.get_output().stdout);
    let pak_line = format!("pak: {}\n", good.display());
    assert!(stdout.starts_with(&pak_line), "{stdout}");
    assert!(stdout.contains("\nSKIPPED "), "{stdout}");
    let with = |extra: &[&OsStr]| json_run(&[&args[..], extra].concat());
    let drilled = with(&["--path".as_ref(), "asset_path".as_ref()]).code(1);
    assert_eq!(drilled.get_output().stdout, b"\"Content/A.uasset\"\n");
    assert!(
        stderr_of(&drilled).starts_with(&skipped_line(&bad)),
        "{drilled:?}"
    );
    let records = doc(with(&["--path".as_ref(), "skipped".as_ref()]), 1);
    assert_eq!(records[0]["archive"].as_str(), bad.to_str(), "{records}");
    let _ = with(&["--fail-fast".as_ref()]).code(2);
}

/// An asset no archive holds, in a run that left one out, fails naming the
/// archive left out, under `--quiet` too.
#[test]
fn not_found_names_the_archive_left_out() {
    let (_dir, good, bad) = good_and_unopenable();
    let paths = [good.as_os_str(), bad.as_os_str()];
    let args = [
        &["-q".as_ref(), "inspect".as_ref()],
        &paths[..],
        &["Content/B.uasset".as_ref()],
    ];
    let stderr = stderr_of(&json_run(&args.concat()).code(2));
    assert!(stderr.starts_with(&skipped_line(&bad)), "{stderr}");
    assert!(
        stderr.contains("\npaksmith: error: entry not found"),
        "{stderr}"
    );
}

/// A patch `.uasset` whose `.uexp` no archive that opened holds fails
/// naming the archive left out, under `--quiet` too.
#[test]
fn a_missing_companion_names_the_archive_left_out() {
    let (dir, _, bad) = good_and_unopenable();
    let patch = write_file(dir.path(), "a_P.pak", &uasset_only());
    let args = [
        "-q".as_ref(),
        "inspect".as_ref(),
        patch.as_os_str(),
        bad.as_os_str(),
        ASSET.as_ref(),
    ];
    let stderr = stderr_of(&json_run(&args).code(2));
    assert!(stderr.starts_with(&skipped_line(&bad)), "{stderr}");
}

/// The table's `pak:` line neutralises a hostile archive name.
#[cfg(unix)]
#[test]
fn a_hostile_archive_name_is_neutralised() {
    let (dir, _, bad) = good_and_unopenable();
    let hostile = hostile_holder(dir.path());
    let cfg = tempdir().unwrap();
    let paths = [hostile.as_os_str(), bad.as_os_str()];
    let args = [&["inspect".as_ref()], &paths[..], &[ASSET.as_ref()]].concat();
    let table = paksmith_table(cfg.path()).args(args).assert().code(1);
    let stdout = String::from_utf8_lossy(&table.get_output().stdout);
    let line = stdout.lines().next().unwrap_or_default();
    common::assert_neutralized(line, &["pak: ", "x.pak"]);
}

/// Under `--log-json` stderr holds only JSON records, the opener's
/// `archive skipped` warning among them, with `--path` and before a
/// failure's `paksmith: error:` line.
#[test]
fn log_json_keeps_stderr_json() {
    let (_dir, good, bad) = good_and_unopenable();
    let paths = [good.as_os_str(), bad.as_os_str()];
    let run = |tail: &[&OsStr]| {
        let args = [
            &["--log-json".as_ref(), "inspect".as_ref()],
            &paths[..],
            tail,
        ];
        json_run(&args.concat())
    };
    let drilled = run(&[ASSET.as_ref(), "--path".as_ref(), "asset_path".as_ref()]);
    let records = log_json_records(&drilled.code(1).get_output().stderr);
    let skips = records
        .iter()
        .filter(|r| r["fields"]["message"] == "archive skipped");
    assert_eq!(skips.count(), 1, "{records:?}");
    let failed = stderr_of(&run(&["Content/B.uasset".as_ref()]).code(2));
    let (records, last) = failed.trim_end().rsplit_once('\n').unwrap();
    assert!(
        last.starts_with("paksmith: error: entry not found"),
        "{failed}"
    );
    assert!(!log_json_records(records.as_bytes()).is_empty(), "{failed}");
}

/// An asset only a `--loose` `DIR` holds is served from it, the document's
/// `archive` naming the `DIR`; one the archive holds too is the archive's.
#[test]
fn a_loose_file_is_named_by_its_dir() {
    let (dir, good, _) = good_and_unopenable();
    let loose = dir.path().join("loose");
    let pkg = build_minimal_ue4_27().bytes;
    let _ = write_file(&loose, ASSET, &pkg);
    let _ = write_file(&loose, "Content/B.uasset", &pkg);
    for (asset, served) in [("Content/B.uasset", &loose), (ASSET, &good)] {
        let args = [
            "inspect".as_ref(),
            good.as_os_str(),
            "--loose".as_ref(),
            loose.as_os_str(),
            asset.as_ref(),
        ];
        let doc = doc(json_run(&args), 0);
        assert_eq!(doc["archive"].as_str(), served.to_str(), "{doc}");
    }
}

/// The `inspect <paths>... ASSET --archive <pick>` arguments.
fn pick_args<'a>(paths: &[&'a OsStr], pick: &'a OsStr) -> Vec<&'a OsStr> {
    let tail: [&OsStr; 3] = [ASSET.as_ref(), "--archive".as_ref(), pick];
    [&["inspect".as_ref()], paths, &tail].concat()
}

/// `--archive` reads the asset from the archive it names, by file name or
/// by path, taking the `.uexp` that archive lacks from another.
#[test]
fn archive_picks_the_copy_and_companions_fall_back() {
    let dir = tempdir().unwrap();
    let base = write_file(dir.path(), "b.pak", &uasset_only());
    let patch = write_file(dir.path(), "a_P.pak", &with_uexp());
    for pick in ["b.pak".as_ref(), base.as_os_str()] {
        let args = pick_args(&[patch.as_os_str(), base.as_os_str()], pick);
        let doc = doc(json_run(&args), 0);
        assert_eq!(doc["archive"].as_str(), base.to_str(), "{doc}");
    }
}

/// A name no archive has, or two share, is an error listing the archives;
/// an archive without the asset is `entry not found`.
#[test]
fn archive_must_name_one_archive_holding_the_asset() {
    let dir = tempdir().unwrap();
    let one = write_file(dir.path(), "x/c.pak", &holder(ASSET));
    let two = write_file(dir.path(), "y/c.pak", &holder(ASSET));
    let other = write_file(dir.path(), "d.pak", &holder("Content/B.uasset"));
    let paths = [one.as_os_str(), two.as_os_str(), other.as_os_str()];
    let run = |pick: &str| stderr_of(&json_run(&pick_args(&paths, pick.as_ref())).code(2));
    for (pick, how_many) in [("c.pak", "several"), ("e.pak", "none")] {
        let stderr = run(pick);
        let names = format!("invalid argument `--archive`: `{pick}` names {how_many} of");
        assert!(stderr.contains(&names), "{stderr}");
        assert!(stderr.contains(&format!("{}, ", one.display())), "{stderr}");
        assert!(stderr.contains(&other.display().to_string()), "{stderr}");
    }
    let stderr = run("d.pak");
    assert!(
        stderr.starts_with("paksmith: error: entry not found"),
        "{stderr}"
    );
}

/// A pick that is one archive's path as given selects it over another
/// archive with that file name.
#[test]
fn archive_prefers_the_path_as_given() {
    let dir = tempdir().unwrap();
    let _ = write_file(dir.path(), "c.pak", &holder(ASSET));
    let _ = write_file(dir.path(), "x/c.pak", &holder(ASSET));
    let cfg = tempdir().unwrap();
    let args = pick_args(&["x/c.pak".as_ref(), "c.pak".as_ref()], "c.pak".as_ref());
    let run = paksmith_json(cfg.path())
        .current_dir(dir.path())
        .args(args)
        .assert();
    assert_eq!(doc(run, 0)["archive"], "c.pak");
}

/// `--archive` naming an archive the run left out fails with why.
#[test]
fn archive_naming_a_skipped_archive_says_why() {
    let (_dir, good, bad) = good_and_unopenable();
    let args = pick_args(&[good.as_os_str(), bad.as_os_str()], "b.pak".as_ref());
    let stderr = stderr_of(&json_run(&args).code(2));
    let why = format!(
        "`--archive`: `{}` was left out: unreadable: ",
        bad.display()
    );
    assert!(stderr.contains(&why), "{stderr}");
}

/// A file name a mounted and a skipped archive share names several of the
/// archives, listing both; the skipped one's path says why it was left out.
#[test]
fn archive_name_shared_with_a_skipped_archive_names_several() {
    let dir = tempdir().unwrap();
    let mounted = write_file(dir.path(), "c.pak", &holder(ASSET));
    let skipped = write_file(&dir.path().join("sub"), "c.pak", b"not a pak");
    let run =
        |pick: &OsStr| stderr_of(&json_run(&pick_args(&[dir.path().as_os_str()], pick)).code(2));
    let stderr = run("c.pak".as_ref());
    assert!(
        stderr.contains("`c.pak` names several of the archives: "),
        "{stderr}"
    );
    let both = format!("{}, {}", mounted.display(), skipped.display());
    assert!(stderr.contains(&both), "{stderr}");
    let stderr = run(skipped.as_os_str());
    let why = format!("`{}` was left out: unreadable: ", skipped.display());
    assert!(stderr.contains(&why), "{stderr}");
}

/// `--archive`'s error neutralises a hostile archive name it lists, and a
/// line break in the name only continues the error, indented.
#[cfg(unix)]
#[test]
fn archive_error_neutralises_a_hostile_name() {
    let (dir, good, _) = good_and_unopenable();
    let hostile = hostile_holder(dir.path());
    let args = pick_args(&[hostile.as_os_str(), good.as_os_str()], "e.pak".as_ref());
    let stderr = stderr_of(&json_run(&args).code(2));
    common::assert_neutralized(&stderr, &["names none of the archives: ", "\n  x.pak"]);
}
