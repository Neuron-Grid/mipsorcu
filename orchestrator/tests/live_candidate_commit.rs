#![cfg(target_os = "linux")]

use std::{fs, io, os::unix::fs::DirBuilderExt, path::Path, process::Command};

use mipsorcu_orchestrator::{
    artifact_receiver::{CommitSnapshotParents, receive_artifacts, write_artifact_stream},
    candidate_commit::{CandidateCommitError, commit_staged_candidate, create_candidate_commit},
    source_snapshot::create_snapshot,
};
use uuid::Uuid;

#[path = "support/git.rs"]
mod git_support;

fn tree_of(repository: &Path, commit: &str) -> String {
    let output = Command::new("git")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .arg("-C")
        .arg(repository)
        .args(["rev-parse", &format!("{commit}^{{tree}}")])
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

#[test]
fn stopped_staging_becomes_a_verified_unreferenced_candidate_commit() {
    let root = std::env::temp_dir().join(format!("mipsorcu-live-candidate-{}", Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let repository = root.join("fixture-repository");
    let (base, child, _) = git_support::create_synthetic_repository(&repository);
    let source_parent = root.join("source");
    let staging = root.join("staging");
    let worktree = root.join("producer");
    let base_parent = root.join("base-check");
    let candidate_parent = root.join("candidate-check");
    for parent in [
        &source_parent,
        &staging,
        &worktree,
        &base_parent,
        &candidate_parent,
    ] {
        fs::DirBuilder::new().mode(0o700).create(parent).unwrap();
    }
    // Same tree as the fixture's child commit: only proof.txt changes.
    fs::create_dir_all(worktree.join("orchestrator/src")).unwrap();
    fs::write(
        worktree.join("orchestrator/src/lib.rs"),
        b"synthetic source snapshot\n",
    )
    .unwrap();
    fs::write(worktree.join("proof.txt"), b"candidate\n").unwrap();
    let task_id = Uuid::new_v4();
    let operation_id = Uuid::new_v4();
    let source = create_snapshot(&repository, &source_parent, task_id, base).unwrap();
    let mut stream = Vec::new();
    write_artifact_stream(task_id, operation_id, base, &worktree, &mut stream).unwrap();
    let staged = receive_artifacts(
        &source,
        task_id,
        operation_id,
        &staging,
        &mut io::Cursor::new(stream),
    )
    .unwrap();
    let refs_before = fs::read_dir(repository.join(".git/refs")).unwrap().count();
    let head_before = fs::read(repository.join(".git/HEAD")).unwrap();

    assert_eq!(
        create_candidate_commit(&repository, &staged, Uuid::new_v4(), operation_id),
        Err(CandidateCommitError::InvalidIdentity)
    );
    assert_eq!(
        create_candidate_commit(&repository, &staged, task_id, Uuid::new_v4()),
        Err(CandidateCommitError::InvalidIdentity)
    );

    let parents = CommitSnapshotParents {
        base: &base_parent,
        candidate: &candidate_parent,
    };
    let verified =
        commit_staged_candidate(&repository, parents, &staged, task_id, operation_id).unwrap();
    let candidate = verified.tree_match().candidate_commit().to_owned();
    assert_ne!(candidate, base);
    assert_ne!(candidate, child);
    assert_eq!(
        tree_of(&repository, &candidate),
        tree_of(&repository, child)
    );
    assert_eq!(verified.tree_match().base_commit(), base);
    assert_eq!(verified.tree_match().task_id(), task_id);
    assert_eq!(verified.tree_match().operation_id(), operation_id);
    // Objects only: no ref, HEAD or index change, and both checks cleaned up.
    assert_eq!(
        fs::read_dir(repository.join(".git/refs")).unwrap().count(),
        refs_before
    );
    assert_eq!(fs::read(repository.join(".git/HEAD")).unwrap(), head_before);
    assert!(!repository.join(".git/index").exists());
    assert_eq!(fs::read_dir(&base_parent).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&candidate_parent).unwrap().count(), 0);

    staged.cleanup().unwrap();
    source.cleanup().unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn unchanged_staging_is_not_a_candidate() {
    let root = std::env::temp_dir().join(format!("mipsorcu-live-unchanged-{}", Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let repository = root.join("fixture-repository");
    let (base, _, _) = git_support::create_synthetic_repository(&repository);
    let source_parent = root.join("source");
    let staging = root.join("staging");
    let worktree = root.join("producer");
    for parent in [&source_parent, &staging, &worktree] {
        fs::DirBuilder::new().mode(0o700).create(parent).unwrap();
    }
    let task_id = Uuid::new_v4();
    let operation_id = Uuid::new_v4();
    let source = create_snapshot(&repository, &source_parent, task_id, base).unwrap();
    // Reproduce the base tree exactly.
    let mut stack = vec![source.path().to_path_buf()];
    while let Some(directory) = stack.pop() {
        for entry in fs::read_dir(&directory).unwrap() {
            let entry = entry.unwrap();
            let relative = entry.path().strip_prefix(source.path()).unwrap().to_owned();
            let target = worktree.join(&relative);
            if entry.file_type().unwrap().is_dir() {
                fs::create_dir_all(&target).unwrap();
                stack.push(entry.path());
            } else {
                fs::copy(entry.path(), &target).unwrap();
            }
        }
    }
    let mut stream = Vec::new();
    write_artifact_stream(task_id, operation_id, base, &worktree, &mut stream).unwrap();
    let staged = receive_artifacts(
        &source,
        task_id,
        operation_id,
        &staging,
        &mut io::Cursor::new(stream),
    )
    .unwrap();
    assert_eq!(
        create_candidate_commit(&repository, &staged, task_id, operation_id),
        Err(CandidateCommitError::InvalidManifest)
    );
    staged.cleanup().unwrap();
    source.cleanup().unwrap();
    fs::remove_dir_all(root).unwrap();
}
