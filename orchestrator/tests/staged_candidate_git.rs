#![cfg(target_os = "linux")]

use std::{fs, io, os::unix::fs::DirBuilderExt};

use mipsorcu_orchestrator::{
    artifact_receiver::{
        ArtifactError, CommitSnapshotParents, receive_artifacts, verify_staged_candidate_commit,
        verify_staged_commit_from_git, write_artifact_stream,
    },
    source_snapshot::create_snapshot,
};
use uuid::Uuid;

#[path = "support/git.rs"]
mod git_support;

#[test]
fn staged_candidate_requires_both_tree_match_and_direct_parent() {
    let root = std::env::temp_dir().join(format!("mipsorcu-staged-candidate-{}", Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let repository = root.join("fixture-repository");
    let (base, child, unrelated) = git_support::create_synthetic_repository(&repository);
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
    let parents = CommitSnapshotParents {
        base: &base_parent,
        candidate: &candidate_parent,
    };
    let observe = |sha| {
        verify_staged_candidate_commit(
            &repository,
            base,
            sha,
            parents,
            &staged,
            task_id,
            operation_id,
        )
    };
    let verified = observe(child).unwrap();
    assert_eq!(verified.tree_match().candidate_commit(), child);
    assert_eq!(verified.tree_match().base_commit(), base);
    assert_eq!(verified.tree_match().task_id(), task_id);
    assert_eq!(verified.tree_match().operation_id(), operation_id);
    assert!(
        verify_staged_commit_from_git(
            &repository,
            base,
            unrelated,
            parents,
            &staged,
            task_id,
            operation_id
        )
        .is_ok()
    );
    assert_eq!(
        observe(unrelated).err(),
        Some(ArtifactError::UnsafeSnapshot)
    );
    assert_eq!(observe(base).err(), Some(ArtifactError::Changed));
    assert_eq!(fs::read_dir(&base_parent).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&candidate_parent).unwrap().count(), 0);

    staged.cleanup().unwrap();
    source.cleanup().unwrap();
    fs::remove_dir_all(root).unwrap();
}
