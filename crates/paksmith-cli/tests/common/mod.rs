//! Shared constants + helpers for the CLI integration test binaries.
//!
//! Rust compiles each `tests/*.rs` file into its own binary, so values
//! needed by more than one live here and are pulled in via `mod common;`.
//! The `common/mod.rs` form keeps it from being treated as a standalone
//! test binary.
#![allow(
    dead_code,
    reason = "each test binary compiles this module independently and none \
              uses every item"
)]

use paksmith_core::testing::wire::{write_fstring, write_legacy_footer, write_pak_entry};

/// AES-256 key (64 hex chars) for the vendored `real_v8b_encrypted_*.pak`
/// fixtures. Must match `FIXTURE_AES_KEY` in
/// `paksmith-fixture-gen/src/encryption.rs`; if the vendored fixtures are
/// ever replaced, update both.
pub const FIXTURE_AES_KEY_HEX: &str =
    "94d25bc3aeb420e0be914edc9d5435a1eaab5f2864e09e94019ac205b727a7de";

/// Length of a v8b pak footer, which starts with the 16-byte key GUID.
#[allow(
    clippy::cast_possible_truncation,
    reason = "a footer of a few hundred bytes fits any usize"
)]
pub const V8B_FOOTER_LEN: usize =
    paksmith_core::container::pak::version::FOOTER_SIZE_V8B_PLUS as usize;

/// The v8b fixture `name`'s bytes with its footer's key GUID filled with
/// `guid`.
pub fn v8b_with_guid(name: &str, guid: u8) -> Vec<u8> {
    let mut pak = std::fs::read(fixture_path(name)).unwrap();
    let footer = pak.len() - V8B_FOOTER_LEN;
    pak[footer..footer + 16].fill(guid);
    pak
}

/// Repo-root `tests/fixtures/<name>` (two parents up from the crate
/// manifest).
pub fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests/fixtures")
        .join(name)
}

/// The hostile registry id, decoded: ESC and an erase-display sequence.
pub const HOSTILE_ID: &str = "reg\u{1b}[2JID";
/// How a neutralized line shows [`HOSTILE_ID`] and the hostile name.
pub const HOSTILE_ID_SHOWN: &str = "reg\u{FFFD}[2JID";
pub const HOSTILE_NAME_SHOWN: &str = "N\u{FFFD}]0;NAME\u{FFFD}\u{FFFD}";

/// A registry-cache profile object with [`HOSTILE_ID`] and a name carrying
/// ESC, an OSC title sequence, BEL and a right-to-left override, followed by
/// `extra`: more members, each with a leading comma, or `""`.
pub fn hostile_registry_profile(extra: &str) -> String {
    format!(r#"{{"id":"reg\u001b[2JID","name":"N\u001b]0;NAME\u0007\u202e","keys":{{}}{extra}}}"#)
}

/// Assert `text` holds no raw control character other than the `\n` and
/// `\t` that tables use as separators, and no Unicode Bidi_Control character,
/// and that it contains each of `shown`.
pub fn assert_neutralized(text: &str, shown: &[&str]) {
    let raw = text.chars().find(|&c| {
        (c.is_control() && c != '\n' && c != '\t')
            || matches!(
                c,
                '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    });
    assert_eq!(raw, None, "raw hazard in {text:?}");
    for s in shown {
        assert!(text.contains(s), "{s:?} missing from {text:?}");
    }
}

/// A [`v3_pak_with_entry`] name holding DEL, C1 CSI (U+009B) and a
/// right-to-left override (U+202E).
pub const HOSTILE_ENTRY: &[u8; 22] = b"C/\x7f\xc2\x9b\xe2\x80\xaexxxxxxxxxx.bin";

/// Assert `bytes` holds none of DEL, C1 CSI (U+009B) and a right-to-left
/// override (U+202E) raw: characters serde_json alone leaves unescaped.
pub fn assert_no_raw_json_hazards(bytes: &[u8]) {
    const RAW_HAZARDS: [&[u8]; 3] = [b"\x7f", b"\xc2\x9b", b"\xe2\x80\xae"];
    for raw in RAW_HAZARDS {
        assert!(
            !bytes.windows(raw.len()).any(|w| w == raw),
            "raw {raw:02x?} in {:?}",
            String::from_utf8_lossy(bytes)
        );
    }
}

/// The first `entries` row of the `list` JSON document in `stdout`, after
/// checking that no raw hazard reached `stdout` and that the row's path
/// decodes to exactly [`HOSTILE_ENTRY`].
pub fn hostile_entry_row(stdout: &[u8]) -> serde_json::Value {
    assert_no_raw_json_hazards(stdout);
    let doc: serde_json::Value = serde_json::from_slice(stdout).unwrap();
    let row = doc["entries"][0].clone();
    assert_eq!(
        row["path"],
        std::str::from_utf8(HOSTILE_ENTRY).unwrap(),
        "{doc}"
    );
    row
}

/// `real_v3_minimal.pak` written to `pak` with its one entry,
/// `Content/Example.uasset`, renamed in place to `name`, which has the same
/// length.
pub fn v3_pak_with_entry(pak: &std::path::Path, name: &[u8; 22]) {
    const FROM: &[u8; 22] = b"Content/Example.uasset";
    let mut bytes = std::fs::read(fixture_path("real_v3_minimal.pak")).unwrap();
    let at: Vec<usize> = bytes
        .windows(FROM.len())
        .enumerate()
        .filter_map(|(i, w)| (w == FROM).then_some(i))
        .collect();
    assert_eq!(at.len(), 1, "the fixture must name the entry exactly once");
    bytes[at[0]..at[0] + FROM.len()].copy_from_slice(name);
    std::fs::write(pak, bytes).unwrap();
}

/// Wire size of the stored record [`aliased_v5_pak`] writes: offset, both
/// sizes, a 4-byte compression method, SHA-1, flags and block size.
pub const STORED_RECORD_BYTES: u64 = 8 + 8 + 8 + 4 + 20 + 1 + 4;

/// A v5 pak holding `payload` once, stored after its record at offset 0, and
/// an index naming that record once per entry of `names`. It claims no SHA-1
/// and no index hash. Core's own `aliased_v5_pak` is private to core's tests.
pub fn aliased_v5_pak(names: &[&str], payload: &[u8]) -> Vec<u8> {
    aliased_v5_pak_at(ENGINE_ROOT_MOUNT, names, payload)
}

/// `dir/name`, holding an [`aliased_v5_pak`] that names `Content/x.bin`
/// over `payload`.
pub fn v5_pak_file(dir: &std::path::Path, name: &str, payload: &[u8]) -> std::path::PathBuf {
    v5_pak_file_at(dir, name, ENGINE_ROOT_MOUNT, payload)
}

/// [`v5_pak_file`] with its index's mount point set to `mount`.
pub fn v5_pak_file_at(
    dir: &std::path::Path,
    name: &str,
    mount: &str,
    payload: &[u8],
) -> std::path::PathBuf {
    write_file(
        dir,
        name,
        &aliased_v5_pak_at(mount, &["Content/x.bin"], payload),
    )
}

/// `dir/name` holding `bytes`, its parent directories created.
pub fn write_file(dir: &std::path::Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, bytes).unwrap();
    path
}

/// [`aliased_v5_pak`] with its index's mount point set to `mount`.
pub fn aliased_v5_pak_at(mount: &str, names: &[&str], payload: &[u8]) -> Vec<u8> {
    let record = v5_record(0, u64::try_from(payload.len()).unwrap(), &[]);
    assert_eq!(u64::try_from(record.len()).unwrap(), STORED_RECORD_BYTES);
    let mut pak = record.clone();
    pak.extend_from_slice(payload);
    let entries: Vec<_> = names
        .iter()
        .map(|name| (*name, record.as_slice()))
        .collect();
    finish_v5_pak_at(pak, mount, &entries)
}

/// The mount point core reads from `pak`.
pub fn mount_of(pak: &[u8]) -> String {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.pak");
    std::fs::write(&path, pak).unwrap();
    let reader = paksmith_core::container::open(&path, None).unwrap();
    reader.mount_point().to_owned()
}

#[test]
fn aliased_v5_pak_mounts_at_the_engine_root() {
    assert_eq!(mount_of(&aliased_v5_pak(&["a"], b"x")), "../../../");
}

/// A v5 pak whose `Content/a.bin` is a zlib record at offset 0 over 16
/// bytes, with one block that runs to 1 MiB, past the end of the file, and
/// whose `Content/b.bin` holds `healthy`, stored after it. Like
/// [`aliased_v5_pak`], it claims no SHA-1 and no index hash.
pub fn block_past_the_file_pak(healthy: &[u8]) -> Vec<u8> {
    const BLOCK_START: u64 = STORED_RECORD_BYTES + 4 + 16;
    let damaged = v5_record(0, 16, &[(BLOCK_START, 1 << 20)]);
    assert_eq!(u64::try_from(damaged.len()).unwrap(), BLOCK_START);
    let mut pak = damaged.clone();
    pak.resize(pak.len() + 16, 7);
    let offset = u64::try_from(pak.len()).unwrap();
    let size = u64::try_from(healthy.len()).unwrap();
    pak.extend_from_slice(&v5_record(0, size, &[]));
    pak.extend_from_slice(healthy);
    let healthy_record = v5_record(offset, size, &[]);
    let entries = [
        ("Content/a.bin", damaged.as_slice()),
        ("Content/b.bin", healthy_record.as_slice()),
    ];
    finish_v5_pak(pak, &entries)
}

/// A v5 pak holding each `(name, payload)` of `entries` stored once, in
/// order. Like [`aliased_v5_pak`], it claims no SHA-1 and no index hash.
pub fn distinct_v5_pak(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut pak = Vec::new();
    let mut records = Vec::new();
    for (_, payload) in entries {
        let size = u64::try_from(payload.len()).unwrap();
        records.push(v5_record(u64::try_from(pak.len()).unwrap(), size, &[]));
        pak.extend_from_slice(&v5_record(0, size, &[]));
        pak.extend_from_slice(payload);
    }
    let named = entries.iter().zip(&records);
    let index: Vec<_> = named.map(|((name, _), r)| (*name, r.as_slice())).collect();
    finish_v5_pak(pak, &index)
}

/// A v5 entry record at `offset` for a `size`-byte payload: stored when
/// `blocks` is empty, else zlib over `blocks`, each a `(start, end)` from
/// `offset`. It claims no SHA-1.
fn v5_record(offset: u64, size: u64, blocks: &[(u64, u64)]) -> Vec<u8> {
    let method = u32::from(!blocks.is_empty());
    v5_record_with(offset, size, method, &[0; 20], blocks)
}

/// A v5 entry record at `offset` for a `size`-byte payload in compression
/// method `method` (`0=None`, `1=Zlib`, `4=Oodle`) over `blocks`, carrying
/// `sha1`.
pub fn v5_record_with(
    offset: u64,
    size: u64,
    method: u32,
    sha1: &[u8; 20],
    blocks: &[(u64, u64)],
) -> Vec<u8> {
    let mut record = Vec::new();
    write_pak_entry(&mut record, offset, size, size, method, sha1, blocks, 0, 0);
    record
}

/// The mount point [`aliased_v5_pak`] and [`finish_v5_pak`] write.
const ENGINE_ROOT_MOUNT: &str = "../../../";

/// `pak` followed by a flat index naming each `(name, record)` and a v5
/// footer over it with no index hash.
pub fn finish_v5_pak(pak: Vec<u8>, entries: &[(&str, &[u8])]) -> Vec<u8> {
    finish_v5_pak_at(pak, ENGINE_ROOT_MOUNT, entries)
}

/// [`finish_v5_pak`] with the index's mount point set to `mount`.
fn finish_v5_pak_at(mut pak: Vec<u8>, mount: &str, entries: &[(&str, &[u8])]) -> Vec<u8> {
    let index_offset = u64::try_from(pak.len()).unwrap();
    write_fstring(&mut pak, mount);
    pak.extend_from_slice(&u32::try_from(entries.len()).unwrap().to_le_bytes());
    for (name, record) in entries {
        write_fstring(&mut pak, name);
        pak.extend_from_slice(record);
    }
    let index_size = u64::try_from(pak.len()).unwrap() - index_offset;
    write_legacy_footer(&mut pak, 5, index_offset, index_size, &[0; 20]);
    pak
}

/// Shared writer for the `hero` profile seeders: `extra` is appended
/// verbatim after the `[profiles.hero]` table (pass `""` for none).
#[allow(
    clippy::unnecessary_debug_formatting,
    reason = "Debug formatting of the path IS the TOML string encoding: it \
              quotes and backslash-escapes (Windows paths) exactly as a TOML \
              basic string requires; .display() would emit invalid TOML"
)]
fn write_hero_profile(config_dir: &std::path::Path, usmap_path: &std::path::Path, extra: &str) {
    let dir = config_dir.join("paksmith");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("profiles.toml"),
        format!(
            "[profiles.hero]\nname = \"Hero\"\nmappings = {{ path = {usmap_path:?} }}\n{extra}"
        ),
    )
    .unwrap();
}

/// Seed `$PAKSMITH_CONFIG_DIR/paksmith/profiles.toml` with a `hero`
/// profile whose mappings source is `usmap_path` (#651 tests).
pub fn seed_hero_profile(config_dir: &std::path::Path, usmap_path: &std::path::Path) {
    write_hero_profile(config_dir, usmap_path, "");
}

/// Like [`seed_hero_profile`] but the profile also carries detect rules
/// requiring `Game/Paks` under the scanned directory — for `--detect`
/// selector-attribution tests.
pub fn seed_hero_profile_with_detect(config_dir: &std::path::Path, usmap_path: &std::path::Path) {
    write_hero_profile(
        config_dir,
        usmap_path,
        "\n[profiles.hero.detect]\nrequire_paths = [\"Game/Paks\"]\ncontains = []\n",
    );
}

/// Assert `stdout` is a JSON object whose FIRST key in the raw bytes is
/// `schema_version`, and that `body_key` is present.
///
/// The raw-byte position is the point. `parsed["schema_version"] == 1` passes
/// on any envelope, including one that emits the version LAST — the exact
/// shape the check exists to catch. There is deliberately no separate
/// "schema_version is present" assertion: it is subsumed by the `starts_with`
/// below and so could not fail on its own. The `body_key` lookup is NOT
/// subsumed — it names a different key.
pub fn assert_envelope_first(stdout: &str, body_key: &str, ctx: &str) {
    // The trailing colon makes this match the KEY TOKEN, not a value that
    // happens to equal the key name: `{"schema_version":1,"note":"id"}` must
    // not satisfy `body_key = "id"`. A string VALUE cannot contain the
    // unescaped sequence `"id":` — any literal quote inside a serde-emitted
    // string is escaped to `\"`, so the raw bytes there are `\"id\":`.
    let _ = stdout
        .find(&format!("\"{body_key}\":"))
        .unwrap_or_else(|| panic!("{ctx}: no `{body_key}` key in {stdout}"));
    let after_brace = stdout
        .trim_start()
        .strip_prefix('{')
        .unwrap_or_else(|| panic!("{ctx}: not a JSON object: {stdout}"))
        .trim_start();
    assert!(
        after_brace.starts_with("\"schema_version\""),
        "{ctx}: schema_version must be the FIRST key, got: {stdout}"
    );
}

/// A `paksmith` invocation pinned to TABLE output.
///
/// `profile` honours `--format` since #658, and `--format auto` resolves to
/// JSON whenever stdout is not a TTY — always true under `assert_cmd`. Any
/// test asserting on human output must ask for the table explicitly, as
/// `cli_integration`'s `list ... --format table` already does.
pub fn paksmith_table(config_dir: &std::path::Path) -> assert_cmd::Command {
    let mut c = assert_cmd::Command::cargo_bin("paksmith").unwrap();
    let _ = c.env("PAKSMITH_CONFIG_DIR", config_dir);
    let _ = c.args(["--format", "table"]);
    c
}

/// `profile add <id> --name <id> --pak-path <pattern>` under `config_dir`,
/// through [`paksmith_table`].
pub fn add_pak_path_profile(config_dir: &std::path::Path, id: &str, pattern: &str) {
    let _ = paksmith_table(config_dir)
        .args(["profile", "add", id, "--name", id, "--pak-path", pattern])
        .assert()
        .success();
}

/// `paksmith --format json <args>` under a fresh config dir.
pub fn json_run(args: &[&std::ffi::OsStr]) -> assert_cmd::assert::Assert {
    let cfg = tempfile::tempdir().unwrap();
    paksmith_json(cfg.path()).args(args).assert()
}

/// Each non-empty line of `stderr`, which under `--log-json` must all be
/// JSON records.
pub fn log_json_records(stderr: &[u8]) -> Vec<serde_json::Value> {
    std::str::from_utf8(stderr)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            serde_json::from_str(l)
                .unwrap_or_else(|e| panic!("non-JSON stderr line under --log-json: {e}; {l:?}"))
        })
        .collect()
}

/// The JSON document of a run, which must have exited `code`.
pub fn doc(assert: assert_cmd::assert::Assert, code: i32) -> serde_json::Value {
    serde_json::from_slice(&assert.code(code).get_output().stdout).unwrap()
}

/// The `field` of each element of `doc[key]`.
pub fn column<'a>(doc: &'a serde_json::Value, key: &str, field: &str) -> Vec<&'a str> {
    let rows = doc[key].as_array().unwrap().iter();
    rows.map(|r| r[field].as_str().unwrap()).collect()
}

/// The file names in `doc[key]`, an array of paths, or in each element's
/// `field`.
pub fn file_names<'a>(doc: &'a serde_json::Value, key: &str, field: Option<&str>) -> Vec<&'a str> {
    let values = doc[key].as_array().unwrap().iter();
    let paths = values.map(|v| field.map_or(v, |f| &v[f]).as_str().unwrap());
    paths
        .map(|p| p.rsplit(['/', '\\']).next().unwrap())
        .collect()
}

/// Restores a directory's mode to 0o755 when dropped, so a failed
/// assertion can't leave a tempdir its cleanup can't remove.
#[cfg(unix)]
pub struct RestoreMode<'a>(pub &'a std::path::Path);

#[cfg(unix)]
impl Drop for RestoreMode<'_> {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o755));
    }
}

/// A `paksmith` invocation pinned to JSON output (#658).
pub fn paksmith_json(config_dir: &std::path::Path) -> assert_cmd::Command {
    let mut c = assert_cmd::Command::cargo_bin("paksmith").unwrap();
    let _ = c.env("PAKSMITH_CONFIG_DIR", config_dir);
    let _ = c.args(["--format", "json"]);
    c
}

/// A `paksmith` invocation with NO `--format`, exercising the default
/// resolution.
///
/// For tests whose subject is a CONTAINER command (`--game … list`,
/// `--detect … list`) rather than the `profile` family. Those already honoured
/// `--format` before #658, so off-TTY they have always asserted against the
/// JSON writer; pinning them to the table through a shared helper would be an
/// undeclared coverage shift dressed as consistency.
pub fn paksmith_unpinned(config_dir: &std::path::Path) -> assert_cmd::Command {
    let mut c = assert_cmd::Command::cargo_bin("paksmith").unwrap();
    let _ = c.env("PAKSMITH_CONFIG_DIR", config_dir);
    c
}

/// What `paksmith <args>` prints, which must succeed, with every run of
/// whitespace, line breaks included, made one space.
pub fn help_text(args: &[&str]) -> String {
    let cfg = tempfile::tempdir().unwrap();
    let run = paksmith_unpinned(cfg.path()).args(args).assert().success();
    let text = String::from_utf8_lossy(&run.get_output().stdout).into_owned();
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `n` with a comma between each group of three digits.
pub fn thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// Write a raw registry-cache document under `config_dir`, with `profiles`
/// spliced in verbatim as the JSON array body.
///
/// Raw on purpose: the duplicate-id and shadowing tests need documents the
/// typed seeders cannot express (repeated ids, per-entry detect rules), and
/// eight call sites — seven tests plus the typed seeder — were hand-rolling
/// this identical create-dir + write.
pub fn seed_registry_cache_json(config_dir: &std::path::Path, profiles: &str) {
    let base = config_dir.join("paksmith");
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(
        base.join("registry-cache.json"),
        format!(r#"{{"fetched_at_unix":9999999999,"profiles":[{profiles}]}}"#),
    )
    .unwrap();
}

/// Spawn `paksmith` with `args` on a stdout pipe whose read end is already
/// closed, and assert it exits 0 without panicking.
///
/// The reader is closed before `spawn`, so the child's first stdout write
/// fails whichever process runs first and whatever the payload size: a small
/// fixture still reaches the BrokenPipe path that a `println!` would turn
/// into exit 101.
pub fn assert_closed_stdout_exits_clean(config_dir: &std::path::Path, args: &[&str]) {
    let out = paksmith_std(config_dir, args)
        .stdout(closed_pipe_writer())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked"),
        "{args:?} panicked on a closed stdout: {stderr}"
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{args:?} must exit 0 on BrokenPipe, got {:?} (stderr: {stderr})",
        out.status
    );
}

/// A pipe writer with no reader left anywhere. Without `pipe2` (macOS), std
/// marks the pipe close-on-exec in a second step, so a process another test
/// thread spawns in between can inherit the reader; a one-byte write that
/// fails with BrokenPipe proves no copy survived.
pub fn closed_pipe_writer() -> std::io::PipeWriter {
    use std::io::Write;
    loop {
        let (reader, mut writer) = std::io::pipe().unwrap();
        drop(reader);
        match writer.write(b"x") {
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => return writer,
            Ok(_) => {}
            Err(e) => panic!("probing a closed pipe: {e}"),
        }
    }
}

/// A `std::process::Command` for the `paksmith` binary with `args`, the
/// sandboxed config dir and no inherited `RUST_LOG`.
fn paksmith_std(config_dir: &std::path::Path, args: &[&str]) -> std::process::Command {
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_paksmith"));
    let _ = c
        .env("PAKSMITH_CONFIG_DIR", config_dir)
        .env_remove("RUST_LOG")
        .args(args);
    c
}

/// Run `paksmith` with `args` twice and assert both runs exit with `code`:
/// first with stderr piped, where it must also write `stderr_marker` (so the
/// write under test really happens), then on a stderr pipe whose reader is
/// already closed. A panicking write on that path shows up as exit 101.
/// Returns the closed-stderr run's output.
pub fn assert_closed_stderr_exits(
    config_dir: &std::path::Path,
    args: &[&str],
    code: i32,
    stderr_marker: &str,
) -> std::process::Output {
    let piped = paksmith_std(config_dir, args).output().unwrap();
    let stderr = String::from_utf8_lossy(&piped.stderr);
    assert_eq!(
        piped.status.code(),
        Some(code),
        "{args:?} with stderr piped must exit {code}: {stderr}"
    );
    assert!(
        stderr.contains(stderr_marker),
        "{args:?} must write {stderr_marker:?} to stderr: {stderr}"
    );

    let closed = paksmith_std(config_dir, args)
        .stderr(closed_pipe_writer())
        .output()
        .unwrap();
    assert_eq!(
        closed.status.code(),
        Some(code),
        "{args:?} on a closed stderr must exit {code}, got {:?}",
        closed.status
    );
    closed
}

/// [`assert_closed_stderr_exits`]'s own failure polarity: a wrong exit code
/// [`assert_neutralized`] must reject a raw control, a bidi control and
/// missing text, and accept the table separators, or an emptied helper would
/// pass every caller.
#[test]
#[should_panic(expected = "raw hazard")]
fn neutralized_helper_rejects_a_raw_control() {
    assert_neutralized("a\u{1b}b", &[]);
}

#[test]
#[should_panic(expected = "raw hazard")]
fn neutralized_helper_rejects_a_bidi_control() {
    assert_neutralized("a\u{202e}b", &[]);
}

#[test]
#[should_panic(expected = "missing from")]
fn neutralized_helper_rejects_missing_text() {
    assert_neutralized("ab", &["c"]);
}

#[test]
fn neutralized_helper_accepts_the_table_separators() {
    assert_neutralized("a\tb\nc", &["b"]);
}

/// must panic, or an emptied helper would pass every caller.
#[test]
#[should_panic(expected = "must exit 0")]
fn closed_stderr_helper_rejects_a_wrong_exit() {
    let cfg = tempfile::tempdir().unwrap();
    let _ = assert_closed_stderr_exits(
        cfg.path(),
        &["list", "no-such-archive.pak"],
        0,
        "paksmith: error:",
    );
}

/// The marker is the helper's positive control: a missing marker must
/// panic even when the exit code is right.
#[test]
#[should_panic(expected = "must write")]
fn closed_stderr_helper_rejects_a_missing_marker() {
    let cfg = tempfile::tempdir().unwrap();
    let _ = assert_closed_stderr_exits(
        cfg.path(),
        &["list", "no-such-archive.pak"],
        2,
        "a marker that never appears",
    );
}

/// The helper's own failure polarity: a non-zero exit that is not a
/// BrokenPipe must panic, or an emptied helper would pass every caller.
#[test]
#[should_panic(expected = "must exit 0 on BrokenPipe")]
fn closed_stdout_helper_rejects_a_failing_exit() {
    let cfg = tempfile::tempdir().unwrap();
    assert_closed_stdout_exits_clean(cfg.path(), &["list", "no-such-archive.pak"]);
}

/// The value-collision polarity of [`assert_envelope_first`]'s three pins: a
/// document whose VALUE equals the key name, while that key is itself
/// ABSENT, must panic at the key lookup. (With the real key also present,
/// the token search rightly finds it and the document passes.)
/// Committed because only an out-of-tree review probe distinguished the
/// token search from the old quoted-string search — every real CLI envelope
/// carries its real keys, so the whole suite stayed green with the colon
/// reverted.
///
/// All three pins run once per test binary that declares `mod common`; that
/// redundancy is cheaper than the false passes they pin against.
#[test]
#[should_panic(expected = "no `id` key")]
fn envelope_helper_rejects_a_value_colliding_with_the_key_name() {
    // The value IS the key name; the key is absent. The pre-fix search
    // (`"id"` anywhere) accepted this document.
    assert_envelope_first(r#"{ "schema_version": 1, "note": "id" }"#, "id", "pin");
}

/// The position polarity — the property the helper's own doc calls the
/// point. Without this, weakening `starts_with` to `contains` survived the
/// whole suite: the collision pin panics at the key lookup before the
/// position assert runs, and every real envelope already puts
/// `schema_version` first.
#[test]
#[should_panic(expected = "must be the FIRST key")]
fn envelope_helper_rejects_schema_version_that_is_not_first() {
    assert_envelope_first(r#"{"id":"x","schema_version":1}"#, "id", "pin");
}

#[test]
fn envelope_helper_accepts_the_key_in_both_serde_forms() {
    // Compact and pretty: serde's formatter puts the colon directly after
    // the key quote in both, which is what the token search relies on.
    assert_envelope_first(r#"{"schema_version":1,"id":"x"}"#, "id", "compact");
    assert_envelope_first(
        "{\n  \"schema_version\": 1,\n  \"id\": \"x\"\n}",
        "id",
        "pretty",
    );
}

/// [`assert_no_raw_json_hazards`] must reject each raw character and accept
/// its JSON escape, or an emptied helper would pass every caller.
#[test]
#[should_panic(expected = "raw [7f]")]
fn raw_json_hazards_helper_rejects_a_raw_del() {
    assert_no_raw_json_hazards("a\u{7f}b".as_bytes());
}

#[test]
#[should_panic(expected = "raw [c2, 9b]")]
fn raw_json_hazards_helper_rejects_a_raw_c1_csi() {
    assert_no_raw_json_hazards("a\u{9b}b".as_bytes());
}

#[test]
#[should_panic(expected = "raw [e2, 80, ae]")]
fn raw_json_hazards_helper_rejects_a_raw_bidi_override() {
    assert_no_raw_json_hazards("a\u{202e}b".as_bytes());
}

#[test]
fn raw_json_hazards_helper_accepts_their_json_escapes() {
    assert_no_raw_json_hazards(br#""\u007f\u009b\u202e""#);
}
