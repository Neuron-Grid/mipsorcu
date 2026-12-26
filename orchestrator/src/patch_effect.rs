//! Independent, bounded prediction of the supported unified Git patch subset.
//! No Git executable, workspace, model, or worker receipt participates. Reject
//! syntax whose interpretation is ambiguous (fuzzy offsets, quoted paths,
//! rename/copy, mode changes, binary diffs and missing-newline annotations).

use crate::{
    artifact_receiver::hash_hex,
    source_snapshot::{MAX_FILE_BYTES, MAX_PATH_BYTES, validate_tree_path},
};
use std::collections::BTreeMap;

const MAX_PATCH_BYTES: usize = 64 * 1024;
const MAX_PATCH_FILES: usize = 128;
const INVALID: &str = "unsupported or inexact patch effect";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EffectKind {
    Added,
    Modified,
    Deleted,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FileEffect {
    pub(crate) kind: EffectKind,
    pub(crate) digest: String,
    pub(crate) size: u64,
    pub(crate) executable: bool,
}

pub(crate) fn predict<'a>(
    patch: &[u8],
    mut baseline: impl FnMut(&str) -> Option<(&'a [u8], bool)>,
) -> Result<BTreeMap<String, FileEffect>, &'static str> {
    if patch.is_empty()
        || patch.len() > MAX_PATCH_BYTES
        || !patch.ends_with(b"\n")
        || patch.contains(&0)
        || std::str::from_utf8(patch).is_err()
    {
        return Err(INVALID);
    }
    let lines = patch.split_inclusive(|b| *b == b'\n').collect::<Vec<_>>();
    let header = |i: usize| -> Result<&str, &'static str> {
        std::str::from_utf8(
            lines
                .get(i)
                .ok_or(INVALID)?
                .strip_suffix(b"\n")
                .ok_or(INVALID)?,
        )
        .map_err(|_| INVALID)
    };
    let mut effects = BTreeMap::new();
    let mut i = 0;
    while i < lines.len() {
        let line = header(i)?;
        let paths = line.strip_prefix("diff --git ").ok_or(INVALID)?;
        let (old, new) = paths.split_once(' ').ok_or(INVALID)?;
        let path = old.strip_prefix("a/").ok_or(INVALID)?;
        if new.strip_prefix("b/") != Some(path)
            || path.len() > MAX_PATH_BYTES
            || path.bytes().any(|b| !b.is_ascii_graphic() || b == b'"')
            || validate_tree_path(path.as_bytes()).is_err()
            || effects.contains_key(path)
            || effects.len() >= MAX_PATCH_FILES
        {
            return Err(INVALID);
        }
        let prior = baseline(path);
        i += 1;
        let mut kind = EffectKind::Modified;
        let mut explicit_mode = None;
        let mut index_mode = None;
        let mut index_seen = false;
        while i < lines.len() {
            let line = header(i)?;
            if let Some(mode) = line.strip_prefix("new file mode ") {
                if explicit_mode.is_some() {
                    return Err(INVALID);
                }
                kind = EffectKind::Added;
                explicit_mode = Some(parse_mode(mode)?);
            } else if let Some(mode) = line.strip_prefix("deleted file mode ") {
                if explicit_mode.is_some() {
                    return Err(INVALID);
                }
                kind = EffectKind::Deleted;
                explicit_mode = Some(parse_mode(mode)?);
            } else if let Some(value) = line.strip_prefix("index ") {
                if index_seen {
                    return Err(INVALID);
                }
                index_seen = true;
                let mut words = value.split_ascii_whitespace();
                let (old, new) = words
                    .next()
                    .ok_or(INVALID)?
                    .split_once("..")
                    .ok_or(INVALID)?;
                if [old, new].iter().any(|v| {
                    !(4..=64).contains(&v.len()) || !v.bytes().all(|b| b.is_ascii_hexdigit())
                }) {
                    return Err(INVALID);
                }
                index_mode = words.next().map(parse_mode).transpose()?;
                if words.next().is_some() {
                    return Err(INVALID);
                }
            } else {
                break;
            }
            i += 1;
        }
        let (original, executable) = match (kind, prior, explicit_mode) {
            (EffectKind::Added, None, Some(mode)) => (&[][..], mode),
            (EffectKind::Modified, Some((bytes, mode)), None) => (bytes, mode),
            (EffectKind::Deleted, Some((bytes, mode)), Some(expected)) if mode == expected => {
                (bytes, mode)
            }
            _ => return Err(INVALID),
        };
        if index_mode.is_some_and(|mode| mode != executable)
            || original.len() > MAX_FILE_BYTES
            || original.contains(&0)
            || std::str::from_utf8(original).is_err()
        {
            return Err(INVALID);
        }

        let changed = if i < lines.len() && header(i)?.starts_with("--- ") {
            let old_header = if kind == EffectKind::Added {
                "--- /dev/null".to_string()
            } else {
                format!("--- a/{path}")
            };
            let new_header = if kind == EffectKind::Deleted {
                "+++ /dev/null".to_string()
            } else {
                format!("+++ b/{path}")
            };
            if header(i)? != old_header || header(i + 1)? != new_header {
                return Err(INVALID);
            }
            i += 2;
            let mut input = original.split_inclusive(|b| *b == b'\n');
            let mut old_pos = 0usize;
            let mut new_pos = 0usize;
            let mut output = Vec::new();
            let mut hunk_seen = false;
            while i < lines.len() && header(i)?.starts_with("@@ ") {
                hunk_seen = true;
                let (old_offset, mut old_n, new_offset, mut new_n) = parse_hunk(header(i)?)?;
                if old_offset < old_pos {
                    return Err(INVALID);
                }
                while old_pos < old_offset {
                    append(&mut output, input.next().ok_or(INVALID)?)?;
                    old_pos += 1;
                    new_pos += 1;
                }
                if new_offset != new_pos {
                    return Err(INVALID);
                }
                i += 1;
                while old_n != 0 || new_n != 0 {
                    let line = lines.get(i).ok_or(INVALID)?;
                    let (&prefix, bytes) = line.split_first().ok_or(INVALID)?;
                    match prefix {
                        b' ' | b'-' => {
                            if old_n == 0 || input.next() != Some(bytes) {
                                return Err(INVALID);
                            }
                            old_n -= 1;
                            old_pos += 1;
                            if prefix == b' ' {
                                if new_n == 0 {
                                    return Err(INVALID);
                                }
                                append(&mut output, bytes)?;
                                new_n -= 1;
                                new_pos += 1;
                            }
                        }
                        b'+' => {
                            if new_n == 0 {
                                return Err(INVALID);
                            }
                            append(&mut output, bytes)?;
                            new_n -= 1;
                            new_pos += 1;
                        }
                        _ => return Err(INVALID),
                    }
                    i += 1;
                }
            }
            if !hunk_seen {
                return Err(INVALID);
            }
            for line in input {
                append(&mut output, line)?;
            }
            output
        } else {
            // Git's empty create/delete form has an explicit mode but no
            // hunk. No other headerless or metadata-only change is admitted.
            if kind == EffectKind::Modified || !original.is_empty() {
                return Err(INVALID);
            }
            Vec::new()
        };
        if (kind == EffectKind::Deleted && !changed.is_empty())
            || (kind == EffectKind::Modified && changed == original)
        {
            return Err(INVALID);
        }
        // The manifest records the old bytes for deleted entries.
        let measured = if kind == EffectKind::Deleted {
            original
        } else {
            changed.as_slice()
        };
        effects.insert(
            path.to_owned(),
            FileEffect {
                kind,
                digest: hash_hex(measured),
                size: measured.len() as u64,
                executable,
            },
        );
        if i < lines.len() && !header(i)?.starts_with("diff --git ") {
            return Err(INVALID);
        }
    }
    if effects.is_empty() {
        return Err(INVALID);
    }
    Ok(effects)
}

fn parse_mode(value: &str) -> Result<bool, &'static str> {
    match value {
        "100644" => Ok(false),
        "100755" => Ok(true),
        _ => Err(INVALID),
    }
}

fn parse_hunk(header: &str) -> Result<(usize, usize, usize, usize), &'static str> {
    let rest = header.strip_prefix("@@ ").ok_or(INVALID)?;
    let (ranges, _) = rest.split_once(" @@").ok_or(INVALID)?;
    let (old, new) = ranges.split_once(' ').ok_or(INVALID)?;
    let (old_offset, old_n) = range(old.strip_prefix('-').ok_or(INVALID)?)?;
    let (new_offset, new_n) = range(new.strip_prefix('+').ok_or(INVALID)?)?;
    if old_n == 0 && new_n == 0 {
        return Err(INVALID);
    }
    Ok((old_offset, old_n, new_offset, new_n))
}

fn range(value: &str) -> Result<(usize, usize), &'static str> {
    let (start, count) = value.split_once(',').unwrap_or((value, "1"));
    let number = |s: &str| -> Result<usize, &'static str> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(INVALID);
        }
        s.parse::<usize>()
            .ok()
            .filter(|v| *v <= MAX_FILE_BYTES)
            .ok_or(INVALID)
    };
    let start = number(start)?;
    let count = number(count)?;
    let offset = if count == 0 {
        start
    } else {
        start.checked_sub(1).ok_or(INVALID)?
    };
    Ok((offset, count))
}

fn append(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.len() > MAX_FILE_BYTES.saturating_sub(output.len()) {
        return Err(INVALID);
    }
    output.extend_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODIFY: &[u8] = b"diff --git a/a.txt b/a.txt\nindex 1234..5678 100644\n--- a/a.txt\n+++ b/a.txt\n@@ -1,3 +1,4 @@\n one\n-two\n+changed\n+added\n three\n";
    const ADD: &[u8] = b"diff --git a/new.sh b/new.sh\nnew file mode 100755\n--- /dev/null\n+++ b/new.sh\n@@ -0,0 +1 @@\n+echo hi\n";
    const DELETE: &[u8] = b"diff --git a/old.txt b/old.txt\ndeleted file mode 100644\n--- a/old.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n";

    fn base(path: &str) -> Option<(&'static [u8], bool)> {
        match path {
            "a.txt" => Some((b"one\ntwo\nthree\n", false)),
            "old.txt" => Some((b"old\n", false)),
            _ => None,
        }
    }

    #[test]
    fn independent_prediction_binds_each_change_and_mode() {
        let patch = [MODIFY, ADD, DELETE].concat();
        let result = predict(&patch, base).unwrap();
        assert_eq!(result.len(), 3);
        assert_eq!(result["a.txt"].kind, EffectKind::Modified);
        assert_eq!(
            result["a.txt"].digest,
            hash_hex(b"one\nchanged\nadded\nthree\n")
        );
        assert_eq!(result["new.sh"].kind, EffectKind::Added);
        assert!(result["new.sh"].executable);
        assert_eq!(result["new.sh"].digest, hash_hex(b"echo hi\n"));
        assert_eq!(result["old.txt"].kind, EffectKind::Deleted);
        assert_eq!(result["old.txt"].digest, hash_hex(b"old\n"));
        let empty = b"diff --git a/empty b/empty\nnew file mode 100644\nindex 0000..1234\n";
        assert_eq!(predict(empty, base).unwrap()["empty"].size, 0);
        let multi=b"diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-one\n+first\n@@ -3 +3 @@\n-three\n+last\n";
        assert_eq!(
            predict(multi, base).unwrap()["a.txt"].digest,
            hash_hex(b"first\ntwo\nlast\n")
        );
    }

    #[test]
    fn rejects_unsupported_offsets_paths_preimages_and_truncated_hunks() {
        let valid = std::str::from_utf8(MODIFY).unwrap();
        for changed in [
            valid.replace("-two", "-wrong"),
            valid.replace("@@ -1,3 +1,4 @@", "@@ -2,3 +1,4 @@"),
            valid.replace("@@ -1,3 +1,4 @@", "@@ -1,3 +2,4 @@"),
            valid.replace("+++ b/a.txt", "+++ b/other"),
            valid.replace("diff --git a/a.txt b/a.txt", "diff --git a/a.txt b/other"),
            valid.replace(
                "diff --git a/a.txt b/a.txt",
                "diff --git a/../a.txt b/../a.txt",
            ),
            valid.replace("100644", "100755"),
            valid.replace("+added\n", ""),
            valid.replace("+added\n", "+added\n\\ No newline at end of file\n"),
            format!("{valid}{valid}"),
        ] {
            assert!(predict(changed.as_bytes(), base).is_err(), "{changed}");
        }
        assert!(predict(MODIFY, |_| None).is_err());
    }
}
