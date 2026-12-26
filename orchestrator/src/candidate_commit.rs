//! Write the stopped implementation staging into a trusted local Git object
//! store as one unreferenced candidate commit, then observe it independently.
//!
//! The commit is built only from the verified staging manifest and the
//! selected base tree with Git plumbing. No worktree, index, ref, hook, remote,
//! push or signature is used. The resulting SHA conveys no publish authority:
//! it is accepted only after [`verify_staged_candidate_commit`] rematerializes
//! both commits and matches them against the same staging.

use std::{collections::BTreeMap, path::Path};

use uuid::Uuid;

use crate::{
    artifact_receiver::{
        ArtifactChange, ArtifactError, CommitSnapshotParents, StagedArtifacts,
        StagedCandidateCommit, verify_staged_candidate_commit,
    },
    source_snapshot::{SnapshotError, trusted_git},
};

/// Upper bound on files written as new blobs for one candidate.
pub const MAX_CANDIDATE_CHANGES: usize = 2_000;
const MAX_TREE_LISTING_BYTES: usize = 64 * 1024 * 1024;
const MAX_OID_OUTPUT_BYTES: usize = 128;
const FILE_MODE: &str = "100644";
const EXECUTABLE_MODE: &str = "100755";
const TREE_MODE: &str = "040000";
const COMMIT_IDENTITY: [&str; 4] = [
    "-c",
    "user.name=mipsorcu",
    "-c",
    "user.email=mipsorcu@localhost.invalid",
];

/// Non-sensitive categories; paths, contents and Git output are never rendered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CandidateCommitError {
    InvalidIdentity,
    InvalidManifest,
    LimitExceeded,
    Git,
    Artifact(ArtifactError),
}

impl From<ArtifactError> for CandidateCommitError {
    fn from(error: ArtifactError) -> Self {
        Self::Artifact(error)
    }
}

impl From<SnapshotError> for CandidateCommitError {
    fn from(error: SnapshotError) -> Self {
        match error {
            SnapshotError::LimitExceeded => Self::LimitExceeded,
            _ => Self::Git,
        }
    }
}

/// Create the candidate commit for a stopped staging and verify it with the
/// existing staged-candidate observation. The repository and both snapshot
/// parents must be private to the operator and exclusive for the call. Only
/// unreferenced objects are added; nothing is published.
pub fn commit_staged_candidate(
    repository: &Path,
    snapshot_parents: CommitSnapshotParents<'_>,
    staged: &StagedArtifacts,
    expected_task_id: Uuid,
    expected_operation_id: Uuid,
) -> Result<StagedCandidateCommit, CandidateCommitError> {
    let candidate =
        create_candidate_commit(repository, staged, expected_task_id, expected_operation_id)?;
    let base = staged.manifest().base_commit.clone();
    verify_staged_candidate_commit(
        repository,
        &base,
        &candidate,
        snapshot_parents,
        staged,
        expected_task_id,
        expected_operation_id,
    )
    .map_err(CandidateCommitError::from)
}

/// Write blobs, trees and one commit whose only parent is the staging base.
/// The returned SHA is a claim until independently observed.
pub fn create_candidate_commit(
    repository: &Path,
    staged: &StagedArtifacts,
    expected_task_id: Uuid,
    expected_operation_id: Uuid,
) -> Result<String, CandidateCommitError> {
    let manifest = staged.manifest();
    if expected_task_id.is_nil()
        || expected_operation_id.is_nil()
        || manifest.task_id != expected_task_id.to_string()
        || manifest.operation_id != expected_operation_id.to_string()
        || !valid_oid(&manifest.base_commit)
    {
        return Err(CandidateCommitError::InvalidIdentity);
    }
    let base = manifest.base_commit.as_str();
    let resolved = trusted_git(
        repository,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{base}^{{commit}}"),
        ],
        None,
        MAX_OID_OUTPUT_BYTES,
    )?;
    if parse_oid_line(&resolved)? != base {
        return Err(CandidateCommitError::InvalidIdentity);
    }
    let listing = trusted_git(
        repository,
        &["ls-tree", "-r", "-z", "--full-tree", base],
        None,
        MAX_TREE_LISTING_BYTES,
    )?;
    let mut entries = parse_tree_listing(&listing)?;
    let changes = manifest
        .entries
        .iter()
        .filter(|entry| !entry.directory && entry.change != ArtifactChange::Unchanged)
        .count();
    if changes == 0 {
        return Err(CandidateCommitError::InvalidManifest);
    }
    if changes > MAX_CANDIDATE_CHANGES {
        return Err(CandidateCommitError::LimitExceeded);
    }
    for entry in manifest.entries.iter().filter(|entry| !entry.directory) {
        let existing = entries.get(&entry.path).map(|tree| tree.kind.as_str());
        match entry.change {
            ArtifactChange::Unchanged if existing == Some("blob") => {}
            ArtifactChange::Deleted if existing == Some("blob") => {
                entries.remove(&entry.path);
            }
            ArtifactChange::Added | ArtifactChange::Modified
                if (entry.change == ArtifactChange::Added) == existing.is_none()
                    && existing.is_none_or(|kind| kind == "blob") =>
            {
                let bytes = staged.read_file(&entry.path)?;
                let oid = parse_oid_line(&trusted_git(
                    repository,
                    &["hash-object", "-w", "--no-filters", "--stdin"],
                    Some(bytes),
                    MAX_OID_OUTPUT_BYTES,
                )?)?;
                let mode = if entry.executable {
                    EXECUTABLE_MODE
                } else {
                    FILE_MODE
                };
                entries.insert(
                    entry.path.clone(),
                    TreeEntry {
                        mode: mode.to_owned(),
                        kind: "blob".to_owned(),
                        oid,
                    },
                );
            }
            _ => return Err(CandidateCommitError::InvalidManifest),
        }
    }
    let mut root = Directory::default();
    for (path, entry) in entries {
        root.insert(&path, entry)?;
    }
    let tree = root.write(repository)?;
    let message = format!("mipsorcu candidate {expected_task_id} {expected_operation_id}");
    let mut args = COMMIT_IDENTITY.to_vec();
    args.extend([
        "commit-tree",
        "--no-gpg-sign",
        "-p",
        base,
        "-m",
        &message,
        &tree,
    ]);
    let candidate = parse_oid_line(&trusted_git(repository, &args, None, MAX_OID_OUTPUT_BYTES)?)?;
    if candidate == base {
        return Err(CandidateCommitError::Git);
    }
    Ok(candidate)
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct TreeEntry {
    mode: String,
    kind: String,
    oid: String,
}

#[derive(Default)]
struct Directory {
    files: BTreeMap<String, TreeEntry>,
    directories: BTreeMap<String, Directory>,
}

impl Directory {
    fn insert(&mut self, path: &str, entry: TreeEntry) -> Result<(), CandidateCommitError> {
        match path.split_once('/') {
            Some((name, rest)) => {
                if !valid_component(name) || self.files.contains_key(name) {
                    return Err(CandidateCommitError::InvalidManifest);
                }
                self.directories
                    .entry(name.to_owned())
                    .or_default()
                    .insert(rest, entry)
            }
            None => {
                if !valid_component(path)
                    || self.directories.contains_key(path)
                    || self.files.insert(path.to_owned(), entry).is_some()
                {
                    return Err(CandidateCommitError::InvalidManifest);
                }
                Ok(())
            }
        }
    }

    /// Git cannot record empty directories, so they are omitted here and any
    /// staging that depends on one fails the independent tree observation.
    fn write(&self, repository: &Path) -> Result<String, CandidateCommitError> {
        let mut input = Vec::new();
        for (name, entry) in &self.files {
            input.extend_from_slice(
                format!("{} {} {}\t{name}\0", entry.mode, entry.kind, entry.oid).as_bytes(),
            );
        }
        for (name, directory) in &self.directories {
            if directory.is_empty() {
                continue;
            }
            let oid = directory.write(repository)?;
            input.extend_from_slice(format!("{TREE_MODE} tree {oid}\t{name}\0").as_bytes());
        }
        parse_oid_line(&trusted_git(
            repository,
            &["mktree", "-z"],
            Some(input),
            MAX_OID_OUTPUT_BYTES,
        )?)
    }

    fn is_empty(&self) -> bool {
        self.files.is_empty() && self.directories.values().all(Directory::is_empty)
    }
}

fn parse_tree_listing(bytes: &[u8]) -> Result<BTreeMap<String, TreeEntry>, CandidateCommitError> {
    let mut entries = BTreeMap::new();
    for record in bytes.split(|byte| *byte == 0) {
        if record.is_empty() {
            continue;
        }
        let record = std::str::from_utf8(record).map_err(|_| CandidateCommitError::Git)?;
        let (header, path) = record.split_once('\t').ok_or(CandidateCommitError::Git)?;
        let mut fields = header.split(' ');
        let (Some(mode), Some(kind), Some(oid), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(CandidateCommitError::Git);
        };
        if !matches!(mode, "100644" | "100755" | "120000" | "160000")
            || !matches!(kind, "blob" | "commit")
            || !valid_oid(oid)
            || path.is_empty()
        {
            return Err(CandidateCommitError::Git);
        }
        let entry = TreeEntry {
            mode: mode.to_owned(),
            kind: kind.to_owned(),
            oid: oid.to_owned(),
        };
        if entries.insert(path.to_owned(), entry).is_some() {
            return Err(CandidateCommitError::Git);
        }
    }
    Ok(entries)
}

fn parse_oid_line(bytes: &[u8]) -> Result<String, CandidateCommitError> {
    let value = bytes
        .strip_suffix(b"\n")
        .and_then(|value| std::str::from_utf8(value).ok())
        .filter(|value| valid_oid(value))
        .ok_or(CandidateCommitError::Git)?;
    Ok(value.to_owned())
}

fn valid_oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_component(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && name != ".git" && !name.contains('\0')
}

#[cfg(test)]
mod tests {
    use super::{CandidateCommitError, Directory, TreeEntry, parse_oid_line, parse_tree_listing};

    fn blob(oid: char) -> TreeEntry {
        TreeEntry {
            mode: "100644".to_owned(),
            kind: "blob".to_owned(),
            oid: oid.to_string().repeat(40),
        }
    }

    #[test]
    fn tree_listing_accepts_only_regular_records() {
        let listing = format!(
            "100644 blob {}\ta.txt\0100755 blob {}\tdir/run.sh\0",
            "1".repeat(40),
            "2".repeat(40)
        );
        let entries = parse_tree_listing(listing.as_bytes()).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries["dir/run.sh"].mode, "100755");
        for invalid in [
            format!("040000 tree {}\tdir\0", "1".repeat(40)),
            format!("100644 blob {}\ta.txt", "G".repeat(40)),
            format!("100644 blob {} extra\ta.txt\0", "1".repeat(40)),
            format!("100644 blob {}\t\0", "1".repeat(40)),
            format!(
                "100644 blob {}\ta\0100644 blob {}\ta\0",
                "1".repeat(40),
                "2".repeat(40)
            ),
        ] {
            assert_eq!(
                parse_tree_listing(invalid.as_bytes()),
                Err(CandidateCommitError::Git),
                "{invalid}"
            );
        }
    }

    #[test]
    fn nested_paths_cannot_shadow_files_or_escape() {
        let mut root = Directory::default();
        root.insert("dir/file", blob('1')).unwrap();
        assert_eq!(
            root.insert("dir", blob('2')),
            Err(CandidateCommitError::InvalidManifest)
        );
        assert_eq!(
            root.insert("dir/file/child", blob('3')),
            Err(CandidateCommitError::InvalidManifest)
        );
        for path in ["../x", "a/./b", ".git/config", "a//b", ""] {
            assert_eq!(
                Directory::default().insert(path, blob('4')),
                Err(CandidateCommitError::InvalidManifest),
                "{path}"
            );
        }
    }

    #[test]
    fn oid_lines_must_be_exact_lowercase_hex() {
        let sha1 = "a".repeat(40);
        assert_eq!(parse_oid_line(format!("{sha1}\n").as_bytes()), Ok(sha1));
        let sha256 = "b".repeat(64);
        assert_eq!(parse_oid_line(format!("{sha256}\n").as_bytes()), Ok(sha256));
        for invalid in [
            "a".repeat(40),
            format!("{}\n", "A".repeat(40)),
            format!("{}\n\n", "a".repeat(40)),
            format!("{}\n", "a".repeat(41)),
        ] {
            assert_eq!(
                parse_oid_line(invalid.as_bytes()),
                Err(CandidateCommitError::Git)
            );
        }
    }
}
