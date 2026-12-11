//! The order UE reads several archives in, from their file names.

use std::path::{Path, PathBuf};

/// File-name endings that mark a patch archive, compared ignoring ASCII
/// case.
const PATCH_SUFFIXES: [&[u8]; 3] = [b"_P.pak", b"_P.utoc", b"_P.o.utoc"];

/// The largest patch number that counts, `i32::MAX`.
const MAX_PATCH_NUMBER: u32 = i32::MAX.unsigned_abs();

/// Sort archive paths into mount order for [`super::MountedSet::new`]:
/// lowest priority first, so the last path wins an overlap.
///
/// Priority is a patch level read from the file name alone: 0 for a
/// plain archive; 1 for a name ending `_P.pak`, `_P.utoc` or
/// `_P.o.utoc`, ASCII case ignored; N + 1 when the text between that
/// `_P` and the previous `_` is a number N from 1 to `i32::MAX` (ASCII
/// digits after an optional `+`). Equal levels keep `Path` order,
/// component by component, and the later path wins.
///
/// The order agrees with `Path` equality, so a following `dedup` removes
/// every duplicate. Never panics or allocates. The archives
/// [`super::discover_archives`] finds come in no order; this gives them
/// one.
///
/// `docs/formats/container/pak.md`, "Read order across archives",
/// compares this rule with CUE4Parse's, retoc's and FModel's.
pub fn mount_order(paths: &mut [PathBuf]) {
    paths.sort_unstable_by(|a, b| sort_key(a).cmp(&sort_key(b)));
}

fn sort_key(path: &Path) -> (u32, &Path) {
    (patch_level(path), path)
}

fn patch_level(path: &Path) -> u32 {
    let Some(name) = path.file_name() else {
        return 0;
    };
    let name = name.as_encoded_bytes();
    let Some(stem) = PATCH_SUFFIXES.iter().find_map(|suffix| {
        let (stem, tail) = name.split_at_checked(name.len().checked_sub(suffix.len())?)?;
        tail.eq_ignore_ascii_case(suffix).then_some(stem)
    }) else {
        return 0;
    };
    let mut parts = stem.rsplitn(2, |&b| b == b'_');
    let (Some(segment), Some(_)) = (parts.next(), parts.next()) else {
        return 1;
    };
    patch_number(segment).map_or(1, |n| n + 1)
}

/// `segment` as a patch number: ASCII digits after an optional `+`, at
/// most [`MAX_PATCH_NUMBER`].
fn patch_number(segment: &[u8]) -> Option<u32> {
    std::str::from_utf8(segment)
        .ok()?
        .parse::<u32>()
        .ok()
        .filter(|&n| n <= MAX_PATCH_NUMBER)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sorted(input: &[&str]) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = input.iter().map(PathBuf::from).collect();
        mount_order(&mut paths);
        paths
    }

    fn paths(names: &[&str]) -> Vec<PathBuf> {
        names.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn patch_outranks_a_later_sorted_base() {
        assert_eq!(sorted(&["a_P.pak", "b.pak"]), paths(&["b.pak", "a_P.pak"]));
    }

    #[test]
    fn numbered_patch_outranks_plain_patch() {
        assert_eq!(
            sorted(&["x_1_P.pak", "x_P.pak"]),
            paths(&["x_P.pak", "x_1_P.pak"])
        );
    }

    #[test]
    fn higher_patch_number_wins_numerically() {
        assert_eq!(
            sorted(&["x_10_P.pak", "x_9_P.pak"]),
            paths(&["x_9_P.pak", "x_10_P.pak"])
        );
    }

    /// CUE4Parse ranks `_0_P` with `_P`, so the path decides; retoc ranks
    /// `_0_P` higher.
    #[test]
    fn zero_patch_ties_with_plain_patch_and_path_decides() {
        assert_eq!(
            sorted(&["X_P.pak", "X_0_P.pak"]),
            paths(&["X_0_P.pak", "X_P.pak"])
        );
    }

    #[test]
    fn patch_level_table() {
        let table: &[(&str, u32)] = &[
            ("pakchunk0.pak", 0),
            ("Mod_P_1.pak", 0),
            ("x_P.ucas", 0),
            ("x_P", 0),
            ("a_3_P/x.pak", 0),
            ("..", 0),
            ("/", 0),
            ("", 0),
            ("x_p.pak", 1),
            ("X_P.PAK", 1),
            ("x_P.utoc", 1),
            ("x_P.o.utoc", 1),
            ("x_P.O.UTOC", 1),
            ("_P.pak", 1),
            ("7_P.pak", 1),
            ("x__P.pak", 1),
            ("x_+_P.pak", 1),
            ("x_-1_P.pak", 1),
            ("x_++1_P.pak", 1),
            ("pakchunk1_s1_P.pak", 1),
            ("x_ 1_P.pak", 1),
            ("x_1 _P.pak", 1),
            ("x_2147483648_P.pak", 1),
            ("x_4294967296_P.pak", 1),
            ("x_0_P.pak", 1),
            ("x_1_P.pak", 2),
            ("x_+1_P.pak", 2),
            ("x_01_P.pak", 2),
            ("a_b_2_P.pak", 3),
            ("x_2_P.utoc", 3),
            ("x_2_P.o.utoc", 3),
            ("x_19_p.PaK", 20),
            ("x_2147483647_P.pak", 1 << 31),
        ];
        for &(name, level) in table {
            assert_eq!(patch_level(Path::new(name)), level, "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_name_gets_its_patch_level() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let name = OsStr::from_bytes(b"\xff_2_P.pak");
        assert_eq!(patch_level(Path::new(name)), 3);
    }

    #[cfg(windows)]
    #[test]
    fn non_utf8_name_gets_its_patch_level() {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;

        let wide: Vec<u16> = [0xD800]
            .into_iter()
            .chain("_2_P.pak".encode_utf16())
            .collect();
        let name = PathBuf::from(OsString::from_wide(&wide));
        assert_eq!(patch_level(&name), 3);
    }

    /// `Paks/` sorts before `Paks.old/` by component, though `.` sorts
    /// before `/` as a byte.
    #[test]
    fn equal_level_keeps_path_component_order() {
        assert_eq!(
            sorted(&["Paks.old/a.pak", "Paks/a.pak"]),
            paths(&["Paks/a.pak", "Paks.old/a.pak"])
        );
    }

    #[test]
    fn output_is_independent_of_input_order() {
        let names = [
            "Paks.old/a.pak",
            "Paks/a.pak",
            "pakchunk2.pak",
            "pakchunk10.pak",
            "pakchunk0_P.pak",
        ];
        let want = paths(&[
            "Paks/a.pak",
            "Paks.old/a.pak",
            "pakchunk10.pak",
            "pakchunk2.pak",
            "pakchunk0_P.pak",
        ]);
        let count: usize = (1..=names.len()).product();
        for k in 0..count {
            let (mut pool, mut input, mut rest) = (names.to_vec(), Vec::new(), k);
            for left in (1..=names.len()).rev() {
                input.push(pool.remove(rest % left));
                rest /= left;
            }
            assert_eq!(sorted(&input), want, "{input:?}");
        }
    }

    #[test]
    fn path_equal_inputs_end_adjacent() {
        let mut got = sorted(&["a/x_P.pak", "b.pak", "a//x_P.pak"]);
        got.dedup();
        assert_eq!(got, paths(&["b.pak", "a/x_P.pak"]));
    }
}
