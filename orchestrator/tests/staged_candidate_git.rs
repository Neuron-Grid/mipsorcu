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

#[test]
fn staged_candidate_requires_both_tree_match_and_direct_parent() {
    const BASE: &str = "faa8d35a32971d0358dfa1ff94bfa61c234b5a56";
    const CHILD: &str = "401259115cc46bfd8e94f7311ed728a91bc666e5";
    const UNRELATED: &str = "4a816e7d0d66d40f5d805dec401fe2f4ed81e059";
    // SHA-1 loose-object fixtures: two blobs and trees, a root base, its
    // child, and an unrelated root with the same tree as the child.
    let objects = [
        (
            "180b47c18ba7e484fc0d7350bc6cad8ec3423ea0",
            "789c4bcac94f52b064484a2c4ecdc9cc4be502002d5e0546",
        ),
        (
            "655250d91b825ea38e726d4f1cefa78a288bba25",
            "789c2b294a4d55303667303430303331512828cacf4fd32ba9286190e0763fd8bdfc49cb1fdee2803d396bfb0e3bd92d00004ea41115",
        ),
        (
            "02e8acdcc44da4d68465994d590e44bcab3296b2",
            "789c4bcac94f52303460484ecc4bc94c492c49e5020036de05c8",
        ),
        (
            "fe8166a3d63a955cb4dc2662946c1569462f3fcc",
            "789c2b294a4d55303667303430303331512828cacf4fd32ba92861607ab1e6ce11df25d75a5267fa46f2b9ec596d346d13005dad1196",
        ),
        (
            BASE,
            "789c9d8d4b0ec2300c4459e714d923a1c6e0c6480875c53d9cc411911a8a825bf5f87c4fc02c466f336fe2546b51ebbcdb6813b13d2260978e2e10a0f09ec4439f0ed945c9ec8981280406343ceb756af652569d9bd853fec2202bd7fb28bb725b782ce9fc5277bfd8edbb4dfc5caafc3536811f629e49933836",
        ),
        (
            CHILD,
            "789c9d8e490ac330100473d62b740f046b1b4b10424ef9c778344304de1072f0f3b3be207de8ea4b41d3324da5696bcda155662d1c0d00ba0c0e530834f84c16c0260f6402bc60c509915ab1f2dcb420c6ec023a9b7a933b1762163422c90f8260c83a3f040ca0706bf7a5ea5bd9db56599fe53baebce3b48e7c2af303c7922fdaf4dd2ffaf86e459f8b8dff92552e95a9a9270b5c46eb",
        ),
        (
            UNRELATED,
            "789c9d8d4b0a023110445de714bd17c42493d6011157dea3ed743090cc48e8c81cdff173026b51f53655c573ad59c11e70a34d04921c2d22f9889ec610f8364476886e1c906dc0355cf289d950d7fbdce09a17ed4de094be709185eaa3c82e4f4f2a399ed7e9fd4fb07dbbe1cfa5ca5f65d3a7268554a2790163983a3e",
        ),
    ];
    let root = std::env::temp_dir().join(format!("mipsorcu-staged-candidate-{}", Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let repository = root.join("fixture-repository");
    let git = repository.join(".git");
    fs::create_dir_all(git.join("refs")).unwrap();
    fs::write(git.join("HEAD"), format!("{CHILD}\n")).unwrap();
    for (oid, compressed) in objects {
        let location = git.join("objects").join(&oid[..2]);
        fs::create_dir_all(&location).unwrap();
        let bytes: Vec<_> = (0..compressed.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&compressed[index..index + 2], 16).unwrap())
            .collect();
        fs::write(location.join(&oid[2..]), bytes).unwrap();
    }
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
    fs::write(worktree.join("proof.txt"), b"candidate\n").unwrap();
    let task_id = Uuid::new_v4();
    let operation_id = Uuid::new_v4();
    let source = create_snapshot(&repository, &source_parent, task_id, BASE).unwrap();
    let mut stream = Vec::new();
    write_artifact_stream(task_id, operation_id, BASE, &worktree, &mut stream).unwrap();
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
            BASE,
            sha,
            parents,
            &staged,
            task_id,
            operation_id,
        )
    };
    let verified = observe(CHILD).unwrap();
    assert_eq!(verified.tree_match().candidate_commit(), CHILD);
    assert_eq!(verified.tree_match().base_commit(), BASE);
    assert_eq!(verified.tree_match().task_id(), task_id);
    assert_eq!(verified.tree_match().operation_id(), operation_id);
    assert!(
        verify_staged_commit_from_git(
            &repository,
            BASE,
            UNRELATED,
            parents,
            &staged,
            task_id,
            operation_id
        )
        .is_ok()
    );
    assert_eq!(
        observe(UNRELATED).err(),
        Some(ArtifactError::UnsafeSnapshot)
    );
    assert_eq!(observe(BASE).err(), Some(ArtifactError::Changed));
    assert_eq!(fs::read_dir(&base_parent).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&candidate_parent).unwrap().count(), 0);

    staged.cleanup().unwrap();
    source.cleanup().unwrap();
    fs::remove_dir_all(root).unwrap();
}
