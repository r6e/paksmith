//! `inspect` over a set of archives and the asset's virtual path.
#![allow(missing_docs)]

use std::ffi::OsStr;

use paksmith_core::testing::uasset::{build_minimal_ue4_27, build_minimal_ue4_27_split};
use tempfile::tempdir;

mod common;
use common::{
    aliased_v5_pak, aliased_v5_pak_at, distinct_v5_pak, doc, file_names, json_run, write_file,
};

const ASSET: &str = "Content/A.uasset";

/// A patch holding only a package's `.uasset` serves it, with the base's
/// `.uexp`, and the document names the patch.
#[test]
fn a_patch_uasset_inspects_with_the_base_uexp() {
    let dir = tempdir().unwrap();
    let (uasset, uexp) = build_minimal_ue4_27_split();
    let pair = distinct_v5_pak(&[(ASSET, &uasset), ("Content/A.uexp", &uexp)]);
    let base = write_file(dir.path(), "b.pak", &pair);
    let patch = write_file(dir.path(), "a_P.pak", &distinct_v5_pak(&[(ASSET, &uasset)]));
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
    let raw = run(ASSET).code(2);
    let stderr = String::from_utf8_lossy(&raw.get_output().stderr);
    assert!(
        stderr.starts_with("paksmith: error: entry not found"),
        "{stderr}"
    );
}

/// An archive that won't open is left out with exit 1, under `skipped`,
/// kept by `--quiet`, and with `--path`, whose records show only when it
/// names them; `--fail-fast` fails the run instead.
#[test]
fn an_archive_that_wont_open_is_skipped() {
    let dir = tempdir().unwrap();
    let pkg = build_minimal_ue4_27().bytes;
    let good = write_file(dir.path(), "a.pak", &aliased_v5_pak(&[ASSET], &pkg));
    let bad = write_file(dir.path(), "b.pak", b"not a pak");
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
    let with = |extra: &[&OsStr]| json_run(&[&args[..], extra].concat());
    let drilled = with(&["--path".as_ref(), "asset_path".as_ref()]);
    assert_eq!(
        drilled.code(1).get_output().stdout,
        b"\"Content/A.uasset\"\n"
    );
    let records = doc(with(&["--path".as_ref(), "skipped".as_ref()]), 1);
    assert_eq!(records[0]["archive"].as_str(), bad.to_str(), "{records}");
    let _ = with(&["--fail-fast".as_ref()]).code(2);
}
