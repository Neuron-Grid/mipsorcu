//! Data-only application of an independently correlated Codex patch.
//! The authenticated inference process never runs here. This launcher must
//! run in the operator's credential-free, network-none, bounded worker with
//! a fixed source-seeded workspace. Its receipt is not a stop proof or a
//! candidate SHA; the supervisor must independently stage the stopped tree.
use std::{
    collections::BTreeSet,
    fs,
    io::{ErrorKind, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Duration,
};

use tokio::process::Command;
use uuid::Uuid;

use crate::{
    agent::Cancellation,
    artifact_receiver::hash_hex,
    offline_worker::verify_offline_environment,
    provider_process::{read_worker_input, run_bounded},
    source_snapshot::{MAX_PATH_BYTES, validate_tree_path},
};

const WORKSPACE: &str = "/workspace";
const RUNTIME: &str = "/run/mipsorcu/codex";
pub(crate) const MAX_PATCH_BYTES: usize = 64 * 1024;
pub(crate) const NATIVE_PATCH_INPUT: &str = "/run/mipsorcu/patch-input";
const NATIVE_GATE_DEADLINE: Duration = Duration::from_secs(120);
const MAX_PATCH_FILES: usize = 128;
const MAX_GIT_OUTPUT_BYTES: usize = 512 * 1024;
const GIT_TIMEOUT: Duration = Duration::from_secs(15);

/// Data-only handoff tied to the exact provider invocation and disclosure
/// context already registered by the supervisor. This is not authority to
/// launch a worker, alter an authenticated tree, or publish a candidate.
pub struct PatchApplyJob {
    result: crate::codex_adapter::CodexPatchResult,
    digest: String,
}

impl PatchApplyJob {
    pub fn new(
        result: crate::codex_adapter::CodexPatchResult,
        expected_request: crate::agent::AgentRequest,
        expected_context: [u8; 32],
    ) -> Result<Self, &'static str> {
        if result.request() != expected_request
            || result.source_context_digest() != expected_context
            || expected_request.stage != crate::agent::AgentStage::Implement
        {
            return Err("patch invocation mismatch");
        }
        let digest = hash_hex(result.patch().as_bytes());
        validate_patch_bytes(result.patch().as_bytes(), &digest)?;
        Ok(Self { result, digest })
    }

    pub fn stdin(&self) -> &[u8] {
        self.result.patch().as_bytes()
    }

    pub fn request(&self) -> crate::agent::AgentRequest {
        self.result.request()
    }

    pub fn invocation_id(&self) -> Uuid {
        self.result.invocation_id()
    }

    pub fn source_context_digest(&self) -> [u8; 32] {
        self.result.source_context_digest()
    }

    pub fn reported_model_tokens(&self) -> Option<u64> {
        self.result
            .input_tokens
            .checked_add(self.result.output_tokens)
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn args(&self) -> Vec<String> {
        vec![
            "offline-apply-patch-worker".to_owned(),
            self.request().task_id.to_string(),
            self.request().operation_id.to_string(),
            self.digest.clone(),
        ]
    }

    /// An exact receipt is necessary but not sufficient. The caller must
    /// independently prove that this exact worker stopped, then bind its
    /// staged tree and resulting candidate SHA to the current lease.
    pub fn verify_receipt(&self, bytes: &[u8]) -> Result<usize, &'static str> {
        verify_receipt(
            bytes,
            self.request().task_id,
            self.request().operation_id,
            &self.digest,
        )
    }

    pub fn into_provider_result(self) -> crate::codex_adapter::CodexPatchResult {
        self.result
    }
}

fn verify_receipt(
    bytes: &[u8],
    task_id: Uuid,
    operation_id: Uuid,
    expected_digest: &str,
) -> Result<usize, &'static str> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Receipt {
        task_id: Uuid,
        operation_id: Uuid,
        patch_sha3_256: String,
        changed_files: usize,
    }
    if bytes.is_empty() || bytes.len() > 1024 {
        return Err("patch receipt invalid");
    }
    let receipt: Receipt = serde_json::from_slice(bytes).map_err(|_| "patch receipt invalid")?;
    if receipt.task_id != task_id
        || receipt.operation_id != operation_id
        || receipt.patch_sha3_256 != expected_digest
        || !(1..=MAX_PATCH_FILES).contains(&receipt.changed_files)
    {
        return Err("patch receipt mismatch");
    }
    Ok(receipt.changed_files)
}

/// Expected identities and digest come from the trusted supervisor, not the
/// model. No caller-provided path, program, Git flags, or environment.
pub async fn run(
    task_id: &str,
    operation_id: &str,
    expected_digest: &str,
) -> Result<(), &'static str> {
    let task_id = canonical_id(task_id)?;
    let operation_id = canonical_id(operation_id)?;
    verify_offline_environment(Path::new(RUNTIME))?;
    let input = tokio::task::spawn_blocking(read_worker_input)
        .await
        .map_err(|_| "patch input unavailable")?
        .map_err(|_| "patch input unavailable")?;
    apply_and_receipt(task_id, operation_id, expected_digest, &input).await
}

/// Native credential-free apply entrypoint. Patch bytes are a fixed, bounded,
/// read-only mount, never argv/env or an attached CLI's unreliable stdin.
/// Nothing is read or executed before the supervisor's closed gate opens.
pub async fn run_native_file(
    task_id: &str,
    operation_id: &str,
    expected_digest: &str,
) -> Result<(), &'static str> {
    let task_id = canonical_id(task_id)?;
    let operation_id = canonical_id(operation_id)?;
    if expected_digest.len() != 64
        || !expected_digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("patch data invalid");
    }
    crate::offline_worker::verify_network_interfaces()?;
    tokio::time::timeout(NATIVE_GATE_DEADLINE, async {
        loop {
            match crate::offline_worker::verify_released_gate() {
                Ok(()) => return Ok(()),
                Err("start gate not released") => {
                    tokio::time::sleep(Duration::from_millis(20)).await
                }
                Err(_) => return Err("invalid native start gate"),
            }
        }
    })
    .await
    .map_err(|_| "native gate deadline")??;
    verify_offline_environment(Path::new(RUNTIME))?;
    let mut mounts = String::new();
    fs::File::open("/proc/self/mountinfo")
        .map_err(|_| "native mount layout unavailable")?
        .take(128 * 1024 + 1)
        .read_to_string(&mut mounts)
        .map_err(|_| "native mount layout unavailable")?;
    verify_native_patch_mountinfo(&mounts)?;
    let input = read_native_patch_file(Path::new(NATIVE_PATCH_INPUT))?;
    // Digest is independently bound to the stopped, authorized inference job.
    validate_patch_bytes(&input, expected_digest)?;
    apply_and_receipt(task_id, operation_id, expected_digest, &input).await
}

pub(crate) fn read_native_patch_file(path: &Path) -> Result<Vec<u8>, &'static str> {
    let invalid = "native patch file invalid";
    let uid = rustix::process::getuid().as_raw();
    let check = |metadata: &fs::Metadata| {
        metadata.is_file()
            && metadata.uid() == uid
            && metadata.nlink() == 1
            && metadata.mode() & 0o7777 == 0o600
            && metadata.len() > 0
            && metadata.len() <= MAX_PATCH_BYTES as u64
    };
    let identity = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mode(),
            m.nlink(),
            m.uid(),
            m.gid(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    let before = fs::symlink_metadata(path).map_err(|_| invalid)?;
    if !check(&before) {
        return Err(invalid);
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::offline_worker::O_NOFOLLOW | crate::offline_worker::O_NONBLOCK)
        .open(path)
        .map_err(|_| invalid)?;
    let opened = file.metadata().map_err(|_| invalid)?;
    if !check(&opened) || identity(&before) != identity(&opened) {
        return Err(invalid);
    }
    let mut data = Vec::new();
    (&mut file)
        .take((MAX_PATCH_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| invalid)?;
    if data.len() != before.len() as usize
        || identity(&file.metadata().map_err(|_| invalid)?) != identity(&before)
        || identity(&fs::symlink_metadata(path).map_err(|_| invalid)?) != identity(&before)
    {
        return Err(invalid);
    }
    Ok(data)
}

/// Guest-side defense in depth. Independent host OCI and kernel checks are
/// still required; the guest cannot issue a launch or stop receipt.
pub(crate) fn verify_native_patch_mountinfo(raw: &str) -> Result<(), &'static str> {
    let invalid = "native patch mount layout invalid";
    if raw.is_empty() || raw.len() > 128 * 1024 {
        return Err(invalid);
    }
    let required_ro = ["/", "/run/mipsorcu/start-gate", NATIVE_PATCH_INPUT];
    let required_rw = [WORKSPACE, RUNTIME];
    let mut seen = BTreeSet::new();
    for line in raw.lines() {
        let (left, right) = line.split_once(" - ").ok_or(invalid)?;
        let mut fields = left.split_ascii_whitespace();
        let target = fields.nth(4).ok_or(invalid)?;
        let options = fields.next().ok_or(invalid)?.split(',').collect::<Vec<_>>();
        let allowed_rw = [
            "/proc",
            "/dev",
            "/dev/pts",
            "/dev/shm",
            "/dev/mqueue",
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/hostname",
            WORKSPACE,
            RUNTIME,
        ];
        if options.contains(&"rw") == options.contains(&"ro")
            || (options.contains(&"rw") && !allowed_rw.contains(&target))
            || target.starts_with("/workspace/")
            || target == "/source"
            || target.starts_with("/source/")
            || target == crate::codex_plan_worker::INFERENCE_PROFILE_DIRECTORY
            || target.starts_with(&format!(
                "{}/",
                crate::codex_plan_worker::INFERENCE_PROFILE_DIRECTORY
            ))
            || target == crate::inference_egress::WORKER_GATEWAY_SOCKET
            || target == crate::native_claude_channel_worker::WORKER_CHANNEL_SOCKET
        {
            return Err(invalid);
        }
        if required_ro.contains(&target) {
            if !seen.insert(target) || !options.contains(&"ro") || options.contains(&"rw") {
                return Err(invalid);
            }
        } else if required_rw.contains(&target) {
            if !seen.insert(target) || !options.contains(&"rw") || options.contains(&"ro") {
                return Err(invalid);
            }
            if target == RUNTIME
                && (right.split_ascii_whitespace().next() != Some("tmpfs")
                    || !["nodev", "nosuid", "noexec"]
                        .iter()
                        .all(|v| options.contains(v)))
            {
                return Err(invalid);
            }
        }
    }
    if seen.len() != required_ro.len() + required_rw.len() {
        return Err(invalid);
    }
    Ok(())
}

async fn apply_and_receipt(
    task_id: Uuid,
    operation_id: Uuid,
    expected_digest: &str,
    input: &[u8],
) -> Result<(), &'static str> {
    let changed_files = apply_data_patch(Path::new(WORKSPACE), input, expected_digest).await?;
    let receipt = serde_json::json!({
        "task_id": task_id,
        "operation_id": operation_id,
        "patch_sha3_256": expected_digest,
        "changed_files": changed_files,
    });
    println!("{receipt}");
    Ok(())
}

fn canonical_id(value: &str) -> Result<Uuid, &'static str> {
    let id = Uuid::parse_str(value).map_err(|_| "invalid operation identity")?;
    if id.is_nil() || id.to_string() != value {
        return Err("invalid operation identity");
    }
    Ok(id)
}

fn validate_patch_bytes(patch: &[u8], expected_digest: &str) -> Result<(), &'static str> {
    if patch.is_empty()
        || patch.len() > MAX_PATCH_BYTES
        || patch.contains(&0)
        || std::str::from_utf8(patch).is_err()
        || hash_hex(patch) != expected_digest
    {
        return Err("patch data invalid");
    }
    Ok(())
}

/// Deliberately scoped to text changes to regular files; binary, rename/copy
/// and special-file/mode changes are not supported in this initial path.
fn parse_numstat(bytes: &[u8]) -> Result<BTreeSet<String>, &'static str> {
    let records = bytes.strip_suffix(&[0]).ok_or("patch paths invalid")?;
    let mut paths = BTreeSet::new();
    for record in records.split(|byte| *byte == 0) {
        let mut fields = record.splitn(3, |byte| *byte == b'\t');
        let count_valid = |field: Option<&[u8]>| {
            field.is_some_and(|value| !value.is_empty() && value.iter().all(u8::is_ascii_digit))
        };
        if !count_valid(fields.next()) || !count_valid(fields.next()) {
            return Err("unsupported patch change");
        }
        let path = fields.next().ok_or("patch paths invalid")?;
        if path.is_empty() || path.len() > MAX_PATH_BYTES || validate_tree_path(path).is_err() {
            return Err("patch paths invalid");
        }
        let path = std::str::from_utf8(path).map_err(|_| "patch paths invalid")?;
        if !paths.insert(path.to_owned()) || paths.len() > MAX_PATCH_FILES {
            return Err("patch paths invalid");
        }
    }
    if paths.is_empty() {
        return Err("patch has no change");
    }
    Ok(paths)
}

fn check_summary(bytes: &[u8], paths: &BTreeSet<String>) -> Result<(), &'static str> {
    let summary = std::str::from_utf8(bytes).map_err(|_| "patch summary invalid")?;
    for line in summary.lines() {
        let line = line.trim_start();
        let path = [
            "create mode 100644 ",
            "create mode 100755 ",
            "delete mode 100644 ",
            "delete mode 100755 ",
        ]
        .iter()
        .find_map(|prefix| line.strip_prefix(prefix))
        .ok_or("unsupported patch change")?;
        if !paths.contains(path) {
            return Err("patch summary invalid");
        }
    }
    Ok(())
}

fn check_workspace(workspace: &Path, paths: &BTreeSet<String>) -> Result<(), &'static str> {
    let metadata = fs::symlink_metadata(workspace).map_err(|_| "patch workspace unavailable")?;
    if !metadata.is_dir()
        || fs::canonicalize(workspace).map_err(|_| "patch workspace unavailable")? != workspace
    {
        return Err("patch workspace invalid");
    }
    if !matches!(fs::symlink_metadata(workspace.join(".git")), Err(error) if error.kind() == ErrorKind::NotFound)
    {
        return Err("patch workspace contains Git metadata");
    }
    for path in paths {
        let mut current = workspace.to_path_buf();
        let mut components = Path::new(path).components().peekable();
        while let Some(component) = components.next() {
            current.push(component);
            match fs::symlink_metadata(&current) {
                Ok(metadata)
                    if (components.peek().is_some() && metadata.is_dir())
                        || (components.peek().is_none() && metadata.is_file()) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => break,
                _ => return Err("patch path has unsupported file type"),
            }
        }
    }
    Ok(())
}

async fn git_apply(
    workspace: &Path,
    patch: &[u8],
    arguments: &[&str],
) -> Result<Vec<u8>, &'static str> {
    let ceiling = workspace.parent().ok_or("patch workspace invalid")?;
    let mut command = Command::new("/usr/bin/git");
    command
        .current_dir(workspace)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CEILING_DIRECTORIES", ceiling)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "--no-pager",
            "--no-lazy-fetch",
            "--no-replace-objects",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "apply",
        ])
        .args(arguments);
    let result = run_bounded(
        command,
        patch.to_vec(),
        MAX_GIT_OUTPUT_BYTES,
        GIT_TIMEOUT,
        Cancellation::default(),
    )
    .await
    .map_err(|_| "patch application unavailable")?;
    if !result.exit_success {
        return Err("patch application rejected");
    }
    Ok(result.stdout)
}

async fn apply_data_patch(
    workspace: &Path,
    patch: &[u8],
    expected_digest: &str,
) -> Result<usize, &'static str> {
    validate_patch_bytes(patch, expected_digest)?;
    // Check metadata absence before starting Git, even for stat-only commands.
    check_workspace(workspace, &BTreeSet::new())?;
    let stats = git_apply(workspace, patch, &["--numstat", "-z", "-"]).await?;
    let paths = parse_numstat(&stats)?;
    let summary = git_apply(workspace, patch, &["--summary", "-"]).await?;
    check_summary(&summary, &paths)?;
    check_workspace(workspace, &paths)?;
    git_apply(workspace, patch, &["--check", "-"]).await?;
    // The supervisor requires exclusive ownership of the credential-free
    // workspace for the entire operation and must stage it only after stop.
    check_workspace(workspace, &paths)?;
    git_apply(workspace, patch, &["-"]).await?;
    check_workspace(workspace, &paths)?;
    Ok(paths.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("mipsorcu-patch-worker-{}", Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            let path = fs::canonicalize(path).unwrap();
            fs::write(path.join("fixture.txt"), "before\n").unwrap();
            Self(path)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const PATCH: &[u8] = b"diff --git a/fixture.txt b/fixture.txt\n--- a/fixture.txt\n+++ b/fixture.txt\n@@ -1 +1 @@\n-before\n+after\n";

    #[test]
    fn native_patch_input_file_rejects_aliases_permissions_and_oversize() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let fixture = Fixture::new();
        let file = fixture.0.join("patch");
        fs::write(&file, PATCH).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_native_patch_file(&file).unwrap(), PATCH);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_native_patch_file(&file).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let alias = fixture.0.join("alias");
        symlink(&file, &alias).unwrap();
        assert!(read_native_patch_file(&alias).is_err());
        fs::remove_file(&alias).unwrap();
        fs::hard_link(&file, &alias).unwrap();
        assert!(read_native_patch_file(&file).is_err());
        fs::remove_file(&alias).unwrap();
        fs::write(&file, vec![b'a'; MAX_PATCH_BYTES + 1]).unwrap();
        assert!(read_native_patch_file(&file).is_err());
    }

    #[test]
    fn native_patch_mount_layout_refuses_credentials_and_extra_writable_mounts() {
        let good = format!(
            "1 0 0:1 / / ro - overlay overlay ro
2 1 0:2 / /run/mipsorcu/start-gate ro - ext4 /dev/fixture rw
3 1 0:2 / {NATIVE_PATCH_INPUT} ro - ext4 /dev/fixture rw
4 1 0:2 / /workspace rw - ext4 /dev/fixture rw
5 1 0:3 / {RUNTIME} rw,noexec,nosuid,nodev - tmpfs tmpfs rw
"
        );
        assert!(verify_native_patch_mountinfo(&good).is_ok());
        for extra in [
            "/workspace/nested",
            "/source",
            crate::codex_plan_worker::INFERENCE_PROFILE_DIRECTORY,
            crate::inference_egress::WORKER_GATEWAY_SOCKET,
            crate::native_claude_channel_worker::WORKER_CHANNEL_SOCKET,
            "/arbitrary",
        ] {
            assert!(
                verify_native_patch_mountinfo(&format!(
                    "{good}6 1 0:2 / {extra} rw - ext4 /dev/fixture rw
"
                ))
                .is_err()
            );
        }
        assert!(
            verify_native_patch_mountinfo(
                &good.replace("rw,noexec,nosuid,nodev", "rw,nosuid,nodev")
            )
            .is_err()
        );
        assert!(
            verify_native_patch_mountinfo(&good.replace(
                &format!("{NATIVE_PATCH_INPUT} ro"),
                &format!("{NATIVE_PATCH_INPUT} rw")
            ))
            .is_err()
        );
    }

    #[tokio::test]
    async fn exact_digest_applies_text_patch_without_repository_metadata() {
        let fixture = Fixture::new();
        assert!(
            apply_data_patch(&fixture.0, PATCH, &"0".repeat(64))
                .await
                .is_err()
        );
        assert_eq!(
            fs::read_to_string(fixture.0.join("fixture.txt")).unwrap(),
            "before\n"
        );
        assert_eq!(
            apply_data_patch(&fixture.0, PATCH, &hash_hex(PATCH)).await,
            Ok(1)
        );
        assert_eq!(
            fs::read_to_string(fixture.0.join("fixture.txt")).unwrap(),
            "after\n"
        );
        assert!(!fixture.0.join(".git").exists());
        assert!(
            apply_data_patch(&fixture.0, PATCH, &hash_hex(PATCH))
                .await
                .is_err()
        );
    }

    // Exact synthetic patch generated by tool-free Codex on 2026-12-26,
    // independently checked before executing its candidate in a disposable fixture.
    #[tokio::test]
    async fn real_synthetic_model_patch_crosses_the_data_only_apply_boundary() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join("src")).unwrap();
        fs::write(fixture.0.join("src/lib.rs"),
            "pub fn total_with_limit(current: u64, increment: u64, cap: u64) -> u64 {\n    (current + increment).min(cap)\n}\n"
        ).unwrap();
        let patch = b"diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n pub fn total_with_limit(current: u64, increment: u64, cap: u64) -> u64 {\n-    (current + increment).min(cap)\n+    current.saturating_add(increment).min(cap)\n }\n";
        let expected_digest = "040be5a06b718f8517060550c8277f08efe46a725ded253f540c277beedaee40";
        assert_eq!(hash_hex(patch), expected_digest);
        assert_eq!(
            apply_data_patch(&fixture.0, patch, expected_digest).await,
            Ok(1)
        );
        assert_eq!(
            fs::read_to_string(fixture.0.join("src/lib.rs")).unwrap(),
            "pub fn total_with_limit(current: u64, increment: u64, cap: u64) -> u64 {\n    current.saturating_add(increment).min(cap)\n}\n"
        );
    }

    #[tokio::test]
    async fn regular_creation_deletion_and_mode_changes_are_distinguished() {
        let fixture = Fixture::new();
        let patch = b"diff --git a/new.txt b/new.txt\nnew file mode 100644\n--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1 @@\n+new\ndiff --git a/fixture.txt b/fixture.txt\ndeleted file mode 100644\n--- a/fixture.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-before\n";
        assert_eq!(
            apply_data_patch(&fixture.0, patch, &hash_hex(patch)).await,
            Ok(2)
        );
        assert_eq!(
            fs::read_to_string(fixture.0.join("new.txt")).unwrap(),
            "new\n"
        );
        assert!(!fixture.0.join("fixture.txt").exists());
        let mode_patch = b"diff --git a/new.txt b/new.txt\nold mode 100644\nnew mode 100755\n";
        assert!(
            apply_data_patch(&fixture.0, mode_patch, &hash_hex(mode_patch))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn traversal_special_modes_symlinks_and_metadata_fail_closed() {
        let fixture = Fixture::new();
        let traversal = b"diff --git a/../escape b/../escape\nnew file mode 100644\n--- /dev/null\n+++ b/../escape\n@@ -0,0 +1 @@\n+x\n";
        let symlink = b"diff --git a/link b/link\nnew file mode 120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+fixture.txt\n";
        for patch in [traversal.as_slice(), symlink.as_slice()] {
            assert!(
                apply_data_patch(&fixture.0, patch, &hash_hex(patch))
                    .await
                    .is_err()
            );
        }
        let other = fixture.0.join("other.txt");
        fs::rename(fixture.0.join("fixture.txt"), &other).unwrap();
        std::os::unix::fs::symlink(&other, fixture.0.join("fixture.txt")).unwrap();
        assert!(
            apply_data_patch(&fixture.0, PATCH, &hash_hex(PATCH))
                .await
                .is_err()
        );
        assert_eq!(fs::read_to_string(other).unwrap(), "before\n");
        fs::create_dir(fixture.0.join(".git")).unwrap();
        assert!(
            apply_data_patch(&fixture.0, PATCH, &hash_hex(PATCH))
                .await
                .is_err()
        );
    }

    #[test]
    fn receipt_is_bounded_and_requires_all_exact_fields() {
        let task = Uuid::from_u128(1);
        let operation = Uuid::from_u128(2);
        let digest = hash_hex(PATCH);
        let correct = serde_json::json!({"task_id":task,"operation_id":operation,"patch_sha3_256":digest,"changed_files":1});
        assert_eq!(
            verify_receipt(correct.to_string().as_bytes(), task, operation, &digest),
            Ok(1)
        );
        for (field, value) in [
            ("task_id", serde_json::json!(Uuid::from_u128(3))),
            ("operation_id", serde_json::json!(Uuid::from_u128(4))),
            ("patch_sha3_256", serde_json::json!("incorrect")),
            ("changed_files", serde_json::json!(0)),
            ("changed_files", serde_json::json!(129)),
            ("unexpected", serde_json::json!(true)),
        ] {
            let mut bad = correct.clone();
            bad[field] = value;
            assert!(verify_receipt(bad.to_string().as_bytes(), task, operation, &digest).is_err());
        }
    }

    #[test]
    fn numstat_rejects_binary_ambiguous_duplicates_and_metadata_paths() {
        for invalid in [
            b"-\t-\tfile\0".as_slice(),
            b"1\t1\t\0old\0new\0",
            b"1\t1\t.git/config\0",
            b"1\t1\tfile\x001\t1\tfile\0",
            b"1\t1\t../file\0",
            b"1\t1\tfile",
        ] {
            assert!(parse_numstat(invalid).is_err());
        }
        assert!(parse_numstat(b"1\t1\tfile\0").is_ok());
        assert!(
            check_summary(
                b" create mode 120000 file\n",
                &BTreeSet::from(["file".to_owned()])
            )
            .is_err()
        );
    }
}
