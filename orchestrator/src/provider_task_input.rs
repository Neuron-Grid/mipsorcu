//! Read and bind approved Issue text before preparing a provider request.
//!
//! Approval must originate in an independently controlled disclosure policy.
//! Neither a task row nor an Issue can authorize forwarding its own contents.
//! This module grants no live lease, billing, execution or model-token permit.

use crate::{
    agent::{AgentRequest, AgentRole, AgentStage, Failure, Provider},
    domain::{State, TaskRecord},
    engine::{Stage, operation_key},
    github::{GitHubAdapter, IssueExpectation, IssueInput},
    policy::PolicyBundle,
    postgres::Lease,
};
use sha3::{Digest, Sha3_256};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Fixed scope from an operator-controlled approval record, never synthesized
/// from untrusted task/Issue data. Fields are deliberately non-secret metadata.
/// The caller is responsible for authenticating the record and its freshness.
#[derive(Clone, Eq, PartialEq)]
pub struct ApprovedIssueDisclosure {
    pub configuration_fingerprint: [u8; 32],
    pub task_id: Uuid,
    pub issue_number: u64,
    pub provider: Provider,
    pub stage: AgentStage,
    pub source_sha: String,
    pub issue_digest: [u8; 32],
    pub expires_unix_seconds: u64,
}

/// A bounded, immutable disclosure registry. Its expected SHA3-256 must come
/// from independently authenticated operator configuration, not from the task,
/// the database, the candidate, or the disclosure file itself.
/// Loading this registry never authorizes a model route or token budget.
pub struct PinnedIssueDisclosures {
    entries: Vec<ApprovedIssueDisclosure>,
}

const MAX_DISCLOSURE_BYTES: usize = 64 * 1024;
const MAX_DISCLOSURE_ENTRIES: usize = 128;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DisclosureFile {
    version: u8,
    entries: Vec<DisclosureEntry>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DisclosureEntry {
    configuration_fingerprint: String,
    task_id: String,
    issue_number: u64,
    provider: Provider,
    stage: AgentStage,
    source_sha: String,
    issue_digest: String,
    expires_unix_seconds: u64,
}

impl PinnedIssueDisclosures {
    /// Load registry bytes from an explicit operator-owned, private file. The
    /// expected digest and policy bundle must be independently selected by the
    /// trusted operator, never from a task, candidate, or database row.
    /// This intentionally rejects shared, relative, linked or permissive paths.
    #[cfg(target_os = "linux")]
    pub fn load_operator_file(
        path: &std::path::Path,
        expected_sha3: [u8; 32],
        bundle: &PolicyBundle,
    ) -> Result<Self, Failure> {
        let bytes = read_private_operator_file(path)?;
        let registry = Self::parse(&bytes, expected_sha3)?;
        // A registry is specific to one operator configuration. This also
        // refuses an empty/ineffective legacy-policy association.
        let fingerprint = bundle.operator_configuration_fingerprint();
        if bundle.allowed_assignee_id().is_none()
            || registry
                .entries
                .iter()
                .any(|entry| entry.configuration_fingerprint != fingerprint)
        {
            return Err(Failure::InvalidInput);
        }
        Ok(registry)
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Parse only exact bytes pinned by the caller's independently trusted
    /// policy. The entire file is hashed before decoding; unknown schema,
    /// malformed identities and ambiguous duplicate scopes fail closed.
    pub fn parse(bytes: &[u8], expected_sha3: [u8; 32]) -> Result<Self, Failure> {
        if bytes.is_empty()
            || bytes.len() > MAX_DISCLOSURE_BYTES
            || <[u8; 32]>::from(Sha3_256::digest(bytes)) != expected_sha3
        {
            return Err(Failure::InvalidInput);
        }
        let file: DisclosureFile =
            serde_json::from_slice(bytes).map_err(|_| Failure::InvalidInput)?;
        if file.version != 1
            || file.entries.is_empty()
            || file.entries.len() > MAX_DISCLOSURE_ENTRIES
        {
            return Err(Failure::InvalidInput);
        }
        let mut entries: Vec<ApprovedIssueDisclosure> = Vec::with_capacity(file.entries.len());
        for entry in file.entries {
            let task_id = Uuid::parse_str(&entry.task_id).map_err(|_| Failure::InvalidInput)?;
            if task_id.is_nil()
                || task_id.to_string() != entry.task_id
                || entry.issue_number == 0
                || entry.expires_unix_seconds == 0
                || entry.source_sha.len() != 40
                || !entry
                    .source_sha
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || !matches!(
                    (entry.provider, entry.stage),
                    (Provider::Codex, AgentStage::Plan | AgentStage::Implement)
                        | (Provider::DeepSeekHarness, AgentStage::Plan)
                        | (Provider::Claude, AgentStage::Review)
                )
            {
                return Err(Failure::InvalidInput);
            }
            let approval = ApprovedIssueDisclosure {
                configuration_fingerprint: decode_disclosure_hash(
                    &entry.configuration_fingerprint,
                )?,
                task_id,
                issue_number: entry.issue_number,
                provider: entry.provider,
                stage: entry.stage,
                source_sha: entry.source_sha,
                issue_digest: decode_disclosure_hash(&entry.issue_digest)?,
                expires_unix_seconds: entry.expires_unix_seconds,
            };
            if entries
                .iter()
                .any(|other| same_disclosure_scope(other, &approval))
            {
                return Err(Failure::InvalidInput);
            }
            entries.push(approval);
        }
        Ok(Self { entries })
    }

    /// Before constructing a connected runner, check that an independently
    /// pinned source scope has exactly one matching issue approval. This
    /// checks static consistency only; it cannot authorize a dispatch or
    /// replace the fenced live selection in select_for_dispatch.
    #[cfg(target_os = "linux")]
    pub(crate) fn check_source_scope(
        &self,
        bundle: &PolicyBundle,
        task_id: Uuid,
        provider: Provider,
        stage: AgentStage,
        scope: &crate::source_context::PinnedSourceContext,
    ) -> Result<&ApprovedIssueDisclosure, Failure> {
        if !scope.matches_task(task_id) || !scope.matches_role(provider, stage, bundle) {
            return Err(Failure::InvalidInput);
        }
        let now = unix_seconds()?;
        let fingerprint = bundle.operator_configuration_fingerprint();
        let mut approvals = self.entries.iter().filter(|approval| {
            approval.configuration_fingerprint == fingerprint
                && approval.task_id == task_id
                && approval.provider == provider
                && approval.stage == stage
                && approval.source_sha == scope.source_sha()
                && verify_expiry(approval, now).is_ok()
        });
        let approval = approvals.next().ok_or(Failure::InvalidInput)?;
        if approvals.next().is_some() {
            return Err(Failure::InvalidInput);
        }
        Ok(approval)
    }

    /// Look up the one exact, currently valid approval. The caller still must
    /// verify the operation reservation and the independently authorized route.
    pub fn select(
        &self,
        bundle: &PolicyBundle,
        lease: &Lease,
        request: AgentRequest,
        task: &TaskRecord,
    ) -> Result<&ApprovedIssueDisclosure, Failure> {
        let now = unix_seconds()?;
        let mut matching = self.entries.iter().filter(|approval| {
            verify_scope(bundle, lease, request, task, approval).is_ok()
                && verify_expiry(approval, now).is_ok()
        });
        let result = matching.next().ok_or(Failure::InvalidInput)?;
        if matching.next().is_some() {
            return Err(Failure::InvalidInput);
        }
        Ok(result)
    }

    /// Bind the registry decision to the exact Engine dispatch policy,
    /// provider and source, rather than only the task-derived request.
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn select_for_dispatch(
        &self,
        bundle: &PolicyBundle,
        lease: &Lease,
        request: AgentRequest,
        task: &TaskRecord,
        policy: &crate::domain::TrustedPolicy,
        provider: Provider,
        source_sha: &str,
    ) -> Result<&ApprovedIssueDisclosure, Failure> {
        if bundle.task_policy() != policy {
            return Err(Failure::InvalidInput);
        }
        let approval = self.select(bundle, lease, request, task)?;
        if approval.provider != provider || approval.source_sha != source_sha {
            return Err(Failure::InvalidInput);
        }
        Ok(approval)
    }
}

/// Lexically exact absolute UTF-8 operator paths. `Path` comparisons and
/// `components()` silently normalize repeated separators and interior `.`;
/// the independent pin must instead have a single canonical spelling.
#[cfg(target_os = "linux")]
pub(crate) fn operator_absolute_path_spelling(path: &std::path::Path) -> bool {
    path.to_str().is_some_and(|value| {
        value.strip_prefix('/').is_some_and(|rest| {
            !rest.is_empty()
                && !rest.contains(['\0', '\n', '\r'])
                && rest
                    .split('/')
                    .all(|part| !part.is_empty() && part != "." && part != "..")
        })
    })
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn operator_path_spelling_does_not_normalize_aliases() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt, path::Path};
    assert!(operator_absolute_path_spelling(Path::new(
        "/private/bin/runc"
    )));
    for alias in [
        "/private//bin/runc",
        "/private/./bin/runc",
        "/private/bin/runc/",
        "//private/bin/runc",
        "/private/../bin/runc",
        "/",
        "relative/runc",
        "/private/\n/runc",
        "/private/\0/runc",
        "/private/\r/runc",
    ] {
        assert!(
            !operator_absolute_path_spelling(Path::new(alias)),
            "{alias:?}"
        );
    }
    assert!(!operator_absolute_path_spelling(Path::new(
        OsStr::from_bytes(b"/private/\xff")
    )));
    assert_eq!(
        Path::new("/private//bin/runc"),
        Path::new("/private/bin/runc")
    );
}

/// The host operator owns this directory; candidate code must not have access
/// to it. The expected digest is a separate trust anchor and is checked over
/// the exact bytes even if the file changes while being read.
#[cfg(target_os = "linux")]
pub(crate) fn read_private_operator_file(path: &std::path::Path) -> Result<Vec<u8>, Failure> {
    use std::{
        fs,
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };

    if !operator_absolute_path_spelling(path)
        || fs::canonicalize(path)
            .map_err(|_| Failure::Unavailable)?
            .as_os_str()
            != path.as_os_str()
    {
        return Err(Failure::InvalidInput);
    }
    let parent = path.parent().ok_or(Failure::InvalidInput)?;
    let uid = crate::supervisor_lock::current_uid().map_err(|_| Failure::Unavailable)?;
    let ancestors = operator_ancestor_identities(path, uid)?;
    verify_operator_filesystem(path)?;
    let private_directory = |metadata: &fs::Metadata| {
        metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o7777 == 0o700
    };
    let private_file = |metadata: &fs::Metadata| {
        metadata.is_file()
            && metadata.uid() == uid
            && metadata.nlink() == 1
            && matches!(metadata.mode() & 0o7777, 0o400 | 0o600)
            && metadata.len() > 0
            && metadata.len() <= MAX_DISCLOSURE_BYTES as u64
    };
    let same_identity = |left: &fs::Metadata, right: &fs::Metadata| {
        left.dev() == right.dev() && left.ino() == right.ino()
    };
    let same_version = |left: &fs::Metadata, right: &fs::Metadata| {
        same_identity(left, right)
            && left.len() == right.len()
            && left.mtime() == right.mtime()
            && left.mtime_nsec() == right.mtime_nsec()
            && left.ctime() == right.ctime()
            && left.ctime_nsec() == right.ctime_nsec()
    };
    let directory = fs::symlink_metadata(parent).map_err(|_| Failure::Unavailable)?;
    let before = fs::symlink_metadata(path).map_err(|_| Failure::Unavailable)?;
    if !private_directory(&directory) || !private_file(&before) {
        return Err(Failure::InvalidInput);
    }
    // Do not follow a swapped symlink or wait on a substituted FIFO. The
    // independently pinned digest and metadata checks remain mandatory.
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::offline_worker::O_NOFOLLOW | crate::offline_worker::O_NONBLOCK)
        .open(path)
        .map_err(|_| Failure::Unavailable)?;
    let opened = file.metadata().map_err(|_| Failure::Unavailable)?;
    let filesystem = rustix::fs::fstatfs(&file)
        .map_err(|_| Failure::Unavailable)?
        .f_type;
    if u64::try_from(filesystem)
        .ok()
        .is_none_or(|kind| !approved_operator_filesystem(kind))
        || !private_file(&opened)
        || !same_version(&before, &opened)
    {
        return Err(Failure::InvalidInput);
    }
    let mut bytes = Vec::with_capacity(before.len() as usize);
    (&mut file)
        .take(MAX_DISCLOSURE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::Unavailable)?;
    let after = fs::symlink_metadata(path).map_err(|_| Failure::Unavailable)?;
    let current_directory = fs::symlink_metadata(parent).map_err(|_| Failure::Unavailable)?;
    verify_operator_filesystem(path)?;
    if !private_file(&after)
        || !same_version(&opened, &after)
        || !private_directory(&current_directory)
        || !same_identity(&directory, &current_directory)
        || operator_ancestor_identities(path, uid)? != ancestors
        || bytes.len() as u64 != before.len()
        || fs::canonicalize(path)
            .map_err(|_| Failure::Unavailable)?
            .as_os_str()
            != path.as_os_str()
    {
        return Err(Failure::InvalidInput);
    }
    Ok(bytes)
}

/// Operator pins rely on local Linux inode/ownership/ACL semantics. Remote
/// and userspace-managed filesystems cannot silently extend that contract.
#[cfg(target_os = "linux")]
fn approved_operator_filesystem(kind: u64) -> bool {
    matches!(
        kind,
        0xEF53 |         // ext2/3/4
        0x58465342 |     // XFS
        0x9123683E |     // Btrfs
        0x01021994 |     // tmpfs
        0x794C7630 // overlayfs (e.g. isolated CI host)
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn verify_operator_filesystem(path: &std::path::Path) -> Result<(), Failure> {
    let kind = rustix::fs::statfs(path)
        .map_err(|_| Failure::Unavailable)?
        .f_type;
    if u64::try_from(kind)
        .ok()
        .is_none_or(|kind| !approved_operator_filesystem(kind))
    {
        return Err(Failure::InvalidInput);
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn operator_filesystem_allowlist_rejects_remote_and_fuse() {
    for kind in [0xEF53, 0x58465342, 0x9123683E, 0x01021994, 0x794C7630] {
        assert!(approved_operator_filesystem(kind));
    }
    for kind in [0x6969, 0xFF534D42, 0x65735546, 0] {
        assert!(!approved_operator_filesystem(kind));
    }
}

/// Snapshot every ancestor that could replace a directory entry. Require
/// root/operator ownership and no group/other write permission. A root-owned
/// sticky shared directory (such as /tmp) cannot rename/remove the already
/// checked root/operator-owned child; no other writable ancestor is allowed.
/// Compare the identities and modes before and after reading the pinned file.
#[cfg(target_os = "linux")]
pub(crate) fn operator_ancestor_identities(
    file: &std::path::Path,
    uid: u32,
) -> Result<Vec<(u64, u64, u32, u32)>, Failure> {
    use std::{fs, os::unix::fs::MetadataExt};
    file.ancestors()
        .skip(1)
        .map(|path| {
            let metadata = fs::symlink_metadata(path).map_err(|_| Failure::Unavailable)?;
            verify_operator_filesystem(path)?;
            let mode = metadata.mode() & 0o7777;
            let trusted = metadata.uid() == 0 || metadata.uid() == uid;
            let write_protected = mode & 0o022 == 0 || (metadata.uid() == 0 && mode & 0o1000 != 0);
            if !metadata.is_dir() || !trusted || !write_protected {
                return Err(Failure::InvalidInput);
            }
            Ok((metadata.dev(), metadata.ino(), metadata.uid(), mode))
        })
        .collect()
}

fn same_disclosure_scope(left: &ApprovedIssueDisclosure, right: &ApprovedIssueDisclosure) -> bool {
    left.configuration_fingerprint == right.configuration_fingerprint
        && left.task_id == right.task_id
        && left.issue_number == right.issue_number
        && left.provider == right.provider
        && left.stage == right.stage
        && left.source_sha == right.source_sha
}

pub fn decode_disclosure_hash(value: &str) -> Result<[u8; 32], Failure> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Failure::InvalidInput);
    }
    let mut decoded = [0u8; 32];
    for (i, byte) in decoded.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&value[i * 2..i * 2 + 2], 16).map_err(|_| Failure::InvalidInput)?;
    }
    Ok(decoded)
}

/// Fingerprints the exact title/body read from a stable, policy-pinned Issue.
/// An absent body and empty body are distinct. Do not log the digest or use
/// this observation alone as evidence of disclosure approval.
pub fn issue_content_digest(
    repository: &str,
    issue_number: u64,
    issue_id: u64,
    base_sha: &str,
    title: &str,
    body: Option<&str>,
) -> [u8; 32] {
    let mut digest = Sha3_256::new();
    digest.update(b"mipsorcu/provider-issue-input/v1\0");
    fn field(digest: &mut Sha3_256, input: &[u8]) {
        digest.update((input.len() as u64).to_be_bytes());
        digest.update(input);
    }
    field(&mut digest, repository.as_bytes());
    digest.update(issue_number.to_be_bytes());
    digest.update(issue_id.to_be_bytes());
    field(&mut digest, base_sha.as_bytes());
    field(&mut digest, title.as_bytes());
    match body {
        None => digest.update([0]),
        Some(body) => {
            digest.update([1]);
            field(&mut digest, body.as_bytes());
        }
    }
    digest.finalize().into()
}

/// Explicit operator configuration for preparing an isolated worker per
/// Engine operation. The repository must be an independently trusted object
/// store; source materialization is not itself permission to disclose it.
/// The private operation root is never mounted into a candidate.
#[cfg(target_os = "linux")]
#[derive(Clone)]
pub struct ProviderWorkerConfig {
    pub repository: std::path::PathBuf,
    pub operation_root: std::path::PathBuf,
    /// Separate private parent with the durable one-workspace-per-task registry.
    pub workspace_root: std::path::PathBuf,
    pub state_directory: std::path::PathBuf,
    pub daemon_socket: std::path::PathBuf,
    pub image: String,
    pub memory_bytes: u64,
    pub nano_cpus: u64,
    pub pids_limit: u64,
    pub cpu_period_micros: u64,
    pub operation_timeout: std::time::Duration,
}

#[cfg(target_os = "linux")]
impl ProviderWorkerConfig {
    // No reuse or replacement of an earlier operation's directories. A failed
    // or interrupted preparation is retained for operator reconciliation.
    fn materialize(
        &self,
        lease: &Lease,
        request: AgentRequest,
        source_sha: &str,
    ) -> Result<crate::supervisor::MockContainerConfig, Failure> {
        use std::{
            fs,
            os::unix::fs::{DirBuilderExt, MetadataExt},
            sync::Arc,
        };
        if request.task_id != lease.task_id
            || lease.task_id.is_nil()
            || request.operation_id.is_nil()
            || lease.fencing_token <= 0
            || (source_sha.len() != 40 || !source_sha.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(Failure::InvalidInput);
        }
        let canonical = |path: &std::path::Path| -> Result<std::path::PathBuf, Failure> {
            let resolved = fs::canonicalize(path).map_err(|_| Failure::Unavailable)?;
            if !path.is_absolute() || resolved != path || !resolved.is_dir() {
                return Err(Failure::InvalidInput);
            }
            Ok(resolved)
        };
        let root = canonical(&self.operation_root)?;
        let repo = canonical(&self.repository)?;
        let state = canonical(&self.state_directory)?;
        let workspace_root = canonical(&self.workspace_root)?;
        let overlap =
            |a: &std::path::Path, b: &std::path::Path| a.starts_with(b) || b.starts_with(a);
        if overlap(&root, &repo)
            || overlap(&root, &state)
            || overlap(&repo, &state)
            || [&root, &repo, &state]
                .iter()
                .any(|p| overlap(&workspace_root, p))
        {
            return Err(Failure::InvalidInput);
        }
        let uid = crate::supervisor_lock::current_uid().map_err(|_| Failure::Unavailable)?;
        let metadata = fs::symlink_metadata(&root).map_err(|_| Failure::Unavailable)?;
        let workspace_metadata =
            fs::symlink_metadata(&workspace_root).map_err(|_| Failure::Unavailable)?;
        if metadata.uid() != uid
            || metadata.mode() & 0o7777 != 0o700
            || workspace_metadata.uid() != uid
            || workspace_metadata.mode() & 0o7777 != 0o700
        {
            return Err(Failure::InvalidInput);
        }
        let operation = root.join(format!("{}-{}", lease.fencing_token, request.operation_id));
        // create, not create_dir_all: a stale or concurrently claimed path fails.
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
            .create(&operation)
            .map_err(|_| Failure::Unavailable)?;
        let snapshot_parent = operation.join("source");
        let workspace = workspace_root.join(lease.task_id.to_string());
        builder
            .create(&snapshot_parent)
            .map_err(|_| Failure::Unavailable)?;
        match builder.create(&workspace) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(Failure::Unavailable),
        }
        let (registry, path) = crate::supervisor_lock::acquire_workspace_registry(&workspace)
            .map_err(|_| Failure::Unavailable)?;
        registry
            .bind_task_workspace(lease.task_id, &path)
            .map_err(|_| Failure::Unavailable)?;
        drop(registry);
        let source = crate::source_snapshot::create_snapshot(
            &repo,
            &snapshot_parent,
            lease.task_id,
            source_sha,
        )
        .map_err(|_| Failure::Unavailable)?;
        Ok(crate::supervisor::MockContainerConfig {
            daemon_socket: self.daemon_socket.clone(),
            image: self.image.clone(),
            source: Arc::new(source),
            workspace,
            state_directory: state,
            memory_bytes: self.memory_bytes,
            nano_cpus: self.nano_cpus,
            pids_limit: self.pids_limit,
            cpu_period_micros: self.cpu_period_micros,
            operation_timeout: self.operation_timeout,
        })
    }
}

/// Operator-owned input gate for the actual Engine runner. The lock is the
/// live supervisor's existing private scope, not a path or fingerprint
/// supplied by a task. This gate cannot grant billing or execution permission.
#[cfg(target_os = "linux")]
pub struct RegisteredProviderInput {
    store: crate::engine::PostgresEngineStore,
    lock: std::sync::Arc<crate::supervisor_lock::SupervisorLock>,
    adapter: GitHubAdapter,
    bundle: PolicyBundle,
    registry: PinnedIssueDisclosures,
    worker_config: ProviderWorkerConfig,
    native_review: Option<std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>>,
    native_plan: Option<std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>>,
    native_implement: Option<(
        std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>,
        std::sync::Arc<crate::containerd_cli_transport::NativePatchApplyRuntime>,
    )>,
}

#[cfg(target_os = "linux")]
fn coherent_native_composition(
    roles: [Option<crate::containerd_local_target::ContainerdTargetFingerprint>; 4],
    candidate: Option<(
        crate::containerd_local_target::ContainerdTargetFingerprint,
        [u8; 32],
    )>,
    published: Option<(
        crate::containerd_local_target::ContainerdTargetFingerprint,
        [u8; 32],
    )>,
) -> bool {
    let Some((target, digest)) = candidate else {
        return false;
    };
    digest != [0; 32]
        && published == Some((target, digest))
        && roles.iter().all(|role| *role == Some(target))
}

/// Explicit selection is made before source materialization. A native
/// Review configuration may not silently fall through on provider mismatch.
#[cfg(target_os = "linux")]
fn select_native_read(
    review_configured: bool,
    plan_configured: bool,
    stage: crate::agent::AgentStage,
    provider: Provider,
) -> Result<Option<crate::native_claude_channel_worker::NativeReadRole>, Failure> {
    use crate::{agent::AgentStage, native_claude_channel_worker::NativeReadRole};
    let role = match stage {
        AgentStage::Review if review_configured => Some(NativeReadRole::ClaudeReview),
        AgentStage::Plan if plan_configured => Some(NativeReadRole::CodexPlan),
        _ => None,
    };
    if role.is_some_and(|role| role.provider() != provider) {
        return Err(Failure::InvalidInput);
    }
    Ok(role)
}

#[cfg(target_os = "linux")]
impl RegisteredProviderInput {
    pub fn new(
        store: crate::engine::PostgresEngineStore,
        lock: std::sync::Arc<crate::supervisor_lock::SupervisorLock>,
        adapter: GitHubAdapter,
        bundle: PolicyBundle,
        registry: PinnedIssueDisclosures,
        worker_config: ProviderWorkerConfig,
    ) -> Result<Self, Failure> {
        if adapter.policy() != bundle.github_policy()
            || bundle.allowed_assignee_id().is_none()
            || registry.entries.iter().any(|entry| {
                entry.configuration_fingerprint != bundle.operator_configuration_fingerprint()
            })
        {
            return Err(Failure::InvalidInput);
        }
        Ok(Self {
            store,
            lock,
            adapter,
            bundle,
            registry,
            worker_config,
            native_review: None,
            native_plan: None,
            native_implement: None,
        })
    }

    pub(crate) fn operator_configuration_fingerprint(&self) -> [u8; 32] {
        self.bundle.operator_configuration_fingerprint()
    }

    pub(crate) fn matches_settings(
        &self,
        settings: &crate::agent::AutonomyConfig,
        token_budget_mode: crate::policy::TokenBudgetMode,
    ) -> bool {
        self.bundle.autonomy_config() == *settings
            && self.bundle.token_budget_mode() == token_budget_mode
    }

    pub fn with_native_review_runtime(
        mut self,
        runtime: std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>,
    ) -> Result<Self, Failure> {
        if self.native_review.is_some()
            || self
                .native_implement
                .as_ref()
                .is_some_and(|(inference, _)| {
                    inference.target().fingerprint() != runtime.target().fingerprint()
                })
            || self
                .native_plan
                .as_ref()
                .is_some_and(|plan| plan.target().fingerprint() != runtime.target().fingerprint())
            || runtime.role() != crate::native_claude_channel_worker::NativeReadRole::ClaudeReview
            || self.bundle.autonomy_config().reviewer != Provider::Claude
            || self.bundle.token_budget_mode()
                != crate::policy::TokenBudgetMode::DevelopmentPostUsage
        {
            return Err(Failure::InvalidInput);
        }
        self.native_review = Some(runtime);
        Ok(self)
    }

    pub fn with_native_plan_runtime(
        mut self,
        runtime: std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>,
    ) -> Result<Self, Failure> {
        if self.native_plan.is_some()
            || self
                .native_implement
                .as_ref()
                .is_some_and(|(inference, _)| {
                    inference.target().fingerprint() != runtime.target().fingerprint()
                })
            || self.native_review.as_ref().is_some_and(|review| {
                review.target().fingerprint() != runtime.target().fingerprint()
            })
            || runtime.role() != crate::native_claude_channel_worker::NativeReadRole::CodexPlan
            || self.bundle.autonomy_config().planner != Provider::Codex
            || self.bundle.token_budget_mode()
                != crate::policy::TokenBudgetMode::DevelopmentPostUsage
        {
            return Err(Failure::InvalidInput);
        }
        self.native_plan = Some(runtime);
        Ok(self)
    }

    /// Both credentialed inference and credential-free apply must be
    /// operator-pinned for the same native target, with no Docker fallback.
    pub fn with_native_implement_runtime(
        mut self,
        inference: std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>,
        apply: std::sync::Arc<crate::containerd_cli_transport::NativePatchApplyRuntime>,
    ) -> Result<Self, Failure> {
        let target = inference.target().fingerprint();
        if self.native_implement.is_some()
            || inference.role()
                != crate::native_claude_channel_worker::NativeReadRole::CodexPatchInference
            || apply.target().fingerprint() != target
            || self
                .native_review
                .as_ref()
                .is_some_and(|v| v.target().fingerprint() != target)
            || self
                .native_plan
                .as_ref()
                .is_some_and(|v| v.target().fingerprint() != target)
            || self.bundle.autonomy_config().implementer != Provider::Codex
            || self.bundle.token_budget_mode()
                != crate::policy::TokenBudgetMode::DevelopmentPostUsage
        {
            return Err(Failure::InvalidInput);
        }
        self.native_implement = Some((inference, apply));
        Ok(self)
    }

    /// Full-run composition is still gated until both validation paths
    /// have been matched against this same pinned native target.
    pub(crate) fn has_native_read_runtime(&self) -> bool {
        self.native_plan.is_some()
            || self.native_review.is_some()
            || self.native_implement.is_some()
    }

    /// A full worker lease never mixes Docker with containerd. Both Rust
    /// validators must use the exact same lock, store, target and profile pin.
    pub(crate) fn matches_native_composition(
        &self,
        candidate: Option<&crate::supervisor::RegisteredCandidateValidator>,
        published: Option<&crate::supervisor::PublishedRevisionValidator>,
    ) -> bool {
        let any_native = self.has_native_read_runtime()
            || candidate.is_some_and(|v| v.has_native_runtime())
            || published.is_some_and(|v| v.has_native_runtime());
        if !any_native {
            return true;
        }
        let targets = [
            self.native_plan.as_ref().map(|v| v.target().fingerprint()),
            self.native_review
                .as_ref()
                .map(|v| v.target().fingerprint()),
            self.native_implement
                .as_ref()
                .map(|(v, _)| v.target().fingerprint()),
            self.native_implement
                .as_ref()
                .map(|(_, v)| v.target().fingerprint()),
        ];
        coherent_native_composition(
            targets,
            candidate.and_then(|v| v.native_composition(&self.store, &self.lock)),
            published.and_then(|v| v.native_composition(&self.store, &self.lock)),
        )
    }

    async fn current_fingerprint(&self, lease: &Lease) -> Result<[u8; 32], Failure> {
        let lock = std::sync::Arc::clone(&self.lock);
        let lease = lease.clone();
        tokio::task::spawn_blocking(move || active_scope_fingerprint(&lock, &lease))
            .await
            .map_err(|_| Failure::Unavailable)?
    }

    /// Register the Engine-acquired lease and prepare an exact source and
    /// independent workspace before reading Issue text. The route check is
    /// performed by the runner first. No model process or network request is
    /// launched here; DB reservation only binds the local scope.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn prepare_worker(
        &self,
        lease: &Lease,
        request: AgentRequest,
        task: &TaskRecord,
        policy: &crate::domain::TrustedPolicy,
        provider: Provider,
        source_sha: &str,
        cancellation: &crate::agent::Cancellation,
    ) -> Result<crate::supervisor::PreparedProviderBackend, Failure> {
        let native = select_native_read(
            self.native_review.is_some(),
            self.native_plan.is_some(),
            request.stage,
            provider,
        )?;
        let native_implement = if request.stage == AgentStage::Implement {
            if self.native_implement.is_some() && provider != Provider::Codex {
                return Err(Failure::InvalidInput);
            }
            self.native_implement.as_ref()
        } else {
            None
        };
        let config = self
            .prepare_worker_source(
                lease,
                request,
                task,
                policy,
                provider,
                source_sha,
                cancellation,
            )
            .await?;
        use crate::supervisor::PreparedProviderBackend;
        let worker = if let Some((inference, apply)) = native_implement {
            let inference = crate::supervisor::NativePreparedRead::new(
                config,
                std::sync::Arc::clone(&self.lock),
                self.store.clone(),
                lease.clone(),
                std::sync::Arc::clone(inference),
                crate::native_claude_channel_worker::NativeReadRole::CodexPatchInference,
            )
            .await
            .map_err(|_| Failure::Unavailable)?;
            PreparedProviderBackend::NativeImplement(
                crate::supervisor::NativePreparedImplement::new(
                    inference,
                    std::sync::Arc::clone(apply),
                )
                .map_err(|_| Failure::Unavailable)?,
            )
        } else if let Some(role) = native {
            let runtime = match role {
                crate::native_claude_channel_worker::NativeReadRole::ClaudeReview => {
                    self.native_review.as_ref()
                }
                crate::native_claude_channel_worker::NativeReadRole::CodexPlan => {
                    self.native_plan.as_ref()
                }
                crate::native_claude_channel_worker::NativeReadRole::CodexPatchInference => None,
            }
            .ok_or(Failure::Unavailable)?;
            PreparedProviderBackend::NativeRead(
                crate::supervisor::NativePreparedRead::new(
                    config,
                    std::sync::Arc::clone(&self.lock),
                    self.store.clone(),
                    lease.clone(),
                    std::sync::Arc::clone(runtime),
                    role,
                )
                .await
                .map_err(|_| Failure::Unavailable)?,
            )
        } else {
            PreparedProviderBackend::Docker(
                crate::supervisor::RootlessMockWorker::new(
                    config,
                    std::sync::Arc::clone(&self.lock),
                    self.store.clone(),
                    lease.clone(),
                )
                .await
                .map_err(|_| Failure::Unavailable)?,
            )
        };
        self.recheck(lease, request, task, policy, provider, source_sha)
            .await?;
        if cancellation.cancelled() {
            return Err(Failure::Unavailable);
        }
        Ok(worker)
    }

    /// Register and materialize the immutable approved source independently
    /// of acquiring any container daemon. No worker launch or credential use.
    #[allow(clippy::too_many_arguments)]
    async fn prepare_worker_source(
        &self,
        lease: &Lease,
        request: AgentRequest,
        task: &TaskRecord,
        policy: &crate::domain::TrustedPolicy,
        provider: Provider,
        source_sha: &str,
        cancellation: &crate::agent::Cancellation,
    ) -> Result<crate::supervisor::MockContainerConfig, Failure> {
        let approval = self.registry.select_for_dispatch(
            &self.bundle,
            lease,
            request,
            task,
            policy,
            provider,
            source_sha,
        )?;
        let stage = verify_scope(&self.bundle, lease, request, task, approval)?;
        verify_expiry(approval, unix_seconds()?)?;
        if cancellation.cancelled() {
            return Err(Failure::Unavailable);
        }
        let scope = std::sync::Arc::clone(&self.lock);
        let state_directory = self.worker_config.state_directory.clone();
        tokio::task::spawn_blocking(move || scope.validate_state_directory(&state_directory))
            .await
            .map_err(|_| Failure::Unavailable)?
            .map_err(|_| Failure::Unavailable)?;
        let fingerprint = self
            .store
            .register_worker_supervisor_scope(lease, &self.lock)
            .await
            .map_err(|_| Failure::Unavailable)?;
        verify_prompt_reservation(&self.store, &fingerprint, lease, request, task, stage).await?;
        if cancellation.cancelled() {
            return Err(Failure::Unavailable);
        }
        let config = self.worker_config.clone();
        let worker_lease = lease.clone();
        let source = source_sha.to_owned();
        let config = tokio::task::spawn_blocking(move || {
            config.materialize(&worker_lease, request, &source)
        })
        .await
        .map_err(|_| Failure::Unavailable)??;
        // A timed-out preparation leaves only a private snapshot. Recheck
        // authorization before acquiring the daemon connection; never start it.
        if cancellation.cancelled() {
            return Err(Failure::Unavailable);
        }
        verify_prompt_reservation(&self.store, &fingerprint, lease, request, task, stage).await?;
        verify_expiry(approval, unix_seconds()?)?;
        Ok(config)
    }

    /// The runner checks the provider route before invoking this method.
    /// Read only the pinned Issue content under a live reserved operation.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn read(
        &self,
        lease: &Lease,
        request: AgentRequest,
        task: &TaskRecord,
        policy: &crate::domain::TrustedPolicy,
        provider: Provider,
        source_sha: &str,
    ) -> Result<String, Failure> {
        let approval = self.registry.select_for_dispatch(
            &self.bundle,
            lease,
            request,
            task,
            policy,
            provider,
            source_sha,
        )?;
        let fingerprint = self.current_fingerprint(lease).await?;
        let reader = RegisteredIssueReader {
            store: &self.store,
            supervisor_fingerprint: &fingerprint,
            adapter: &self.adapter,
            bundle: &self.bundle,
        };
        let prompt = reader.task_prompt(lease, request, task, approval).await?;
        if self.current_fingerprint(lease).await? != fingerprint {
            return Err(Failure::Unavailable);
        }
        Ok(prompt)
    }

    /// Recheck the exact local scope, disclosure expiry and database operation
    /// before dispatch. This does not replace launch-time worker checks.
    pub(crate) async fn recheck(
        &self,
        lease: &Lease,
        request: AgentRequest,
        task: &TaskRecord,
        policy: &crate::domain::TrustedPolicy,
        provider: Provider,
        source_sha: &str,
    ) -> Result<(), Failure> {
        let approval = self.registry.select_for_dispatch(
            &self.bundle,
            lease,
            request,
            task,
            policy,
            provider,
            source_sha,
        )?;
        let stage = verify_scope(&self.bundle, lease, request, task, approval)?;
        let fingerprint = self.current_fingerprint(lease).await?;
        verify_prompt_reservation(&self.store, &fingerprint, lease, request, task, stage).await?;
        if self.current_fingerprint(lease).await? != fingerprint {
            return Err(Failure::Unavailable);
        }
        verify_expiry(approval, unix_seconds()?)
    }
    /// Independent post-dispatch proof. Successful process output is not enough:
    /// the exact registered worker must have durably stopped a dispatched
    /// container. Never-dispatched evidence is only sufficient for cancellation.
    pub(crate) async fn verify_completed_dispatch(
        &self,
        lease: &Lease,
        request: AgentRequest,
    ) -> Result<(), Failure> {
        let lock = std::sync::Arc::clone(&self.lock);
        let lease = lease.clone();
        tokio::task::spawn_blocking(move || verify_completed_worker(&lock, &lease, request))
            .await
            .map_err(|_| Failure::Unavailable)?
    }

    /// Verify both exact operations for a measured overrun: inference really
    /// stopped; the parent apply was retired without being dispatched.
    pub(crate) async fn verify_budget_stopped_dispatch(
        &self,
        lease: &Lease,
        request: AgentRequest,
        result: crate::codex_adapter::CodexPatchResult,
        source_sha: &str,
        request_hash: [u8; 32],
    ) -> Result<crate::codex_adapter::CodexPatchResult, Failure> {
        let lock = std::sync::Arc::clone(&self.lock);
        let lease = lease.clone();
        let source_sha = source_sha.to_owned();
        tokio::task::spawn_blocking(move || {
            active_scope_fingerprint(&lock, &lease)?;
            crate::supervisor::verify_inference_budget_stop(
                &lock,
                &lease,
                request,
                &result,
                &source_sha,
                request_hash,
            )
            .map_err(|_| Failure::Unavailable)?;
            Ok(result)
        })
        .await
        .map_err(|_| Failure::Unavailable)?
    }

    /// Cancellation may occur after the database lease expires. Stop proof
    /// deliberately uses the durable local lease identity rather than requiring
    /// a renewed database lease. It does not authorize retry or result use.
    pub(crate) async fn verify_cancelled_dispatch(
        &self,
        lease: &Lease,
        operation_id: Uuid,
    ) -> Result<(), Failure> {
        let lock = std::sync::Arc::clone(&self.lock);
        let lease = lease.clone();
        tokio::task::spawn_blocking(move || {
            active_scope_fingerprint(&lock, &lease)?;
            lock.verify_resolved_worker_operation(&lease, operation_id)
                .map_err(|_| Failure::Unavailable)
        })
        .await
        .map_err(|_| Failure::Unavailable)?
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn verify_completed_worker(
    lock: &crate::supervisor_lock::SupervisorLock,
    lease: &Lease,
    request: AgentRequest,
) -> Result<(), Failure> {
    if request.task_id != lease.task_id
        || request.operation_id.is_nil()
        || !matches!(
            (request.stage, request.role),
            (
                AgentStage::Plan | AgentStage::Implement,
                AgentRole::Implementer
            ) | (AgentStage::Review, AgentRole::Reviewer)
        )
        || request.attempt > 3
        || lease.fencing_token <= 0
    {
        return Err(Failure::InvalidInput);
    }
    active_scope_fingerprint(lock, lease)?;
    let intent = crate::supervisor_lock::SupervisorIntent {
        task_id: request.task_id,
        operation_id: request.operation_id,
        attempt: request.attempt,
        fencing_token: u64::try_from(lease.fencing_token).map_err(|_| Failure::InvalidInput)?,
    };
    lock.verify_stopped_worker_operation(lease, intent)
        .map_err(|_| Failure::Unavailable)
}

#[cfg(target_os = "linux")]
fn active_scope_fingerprint(
    lock: &crate::supervisor_lock::SupervisorLock,
    expected: &Lease,
) -> Result<[u8; 32], Failure> {
    let (observed, fingerprint) = lock
        .bound_worker_lease()
        .map_err(|_| Failure::Unavailable)?;
    if &observed != expected
        || lock
            .bound_worker_scope_fingerprint(expected)
            .map_err(|_| Failure::Unavailable)?
            != fingerprint
    {
        return Err(Failure::Unavailable);
    }
    Ok(fingerprint)
}

/// Read-only input boundary for an already registered Linux supervisor.
/// The fingerprint must come from worker scope registration. The caller must
/// authenticate the disclosure and authorize the provider route before use.
/// No lease is acquired or extended here. Dispatch requires a fresh check.
#[cfg(target_os = "linux")]
pub struct RegisteredIssueReader<'a> {
    pub store: &'a crate::engine::PostgresEngineStore,
    pub supervisor_fingerprint: &'a [u8; 32],
    pub adapter: &'a GitHubAdapter,
    pub bundle: &'a PolicyBundle,
}

#[cfg(target_os = "linux")]
impl RegisteredIssueReader<'_> {
    /// Select from a pinned disclosure registry, then use the fenced read.
    pub async fn task_prompt_from_registry(
        &self,
        lease: &Lease,
        request: AgentRequest,
        task: &TaskRecord,
        registry: &PinnedIssueDisclosures,
    ) -> Result<String, Failure> {
        let approval = registry.select(self.bundle, lease, request, task)?;
        self.task_prompt(lease, request, task, approval).await
    }

    pub async fn task_prompt(
        &self,
        lease: &Lease,
        request: AgentRequest,
        task: &TaskRecord,
        approval: &ApprovedIssueDisclosure,
    ) -> Result<String, Failure> {
        let stage = verify_scope(self.bundle, lease, request, task, approval)?;
        let check = || async {
            verify_prompt_reservation(
                self.store,
                self.supervisor_fingerprint,
                lease,
                request,
                task,
                stage,
            )
            .await?;
            verify_expiry(approval, unix_seconds()?)
        };
        fenced_read(
            check,
            read_approved_issue_prompt(self.adapter, self.bundle, lease, request, task, approval),
        )
        .await
    }
}

#[cfg(target_os = "linux")]
pub(crate) async fn verify_prompt_reservation(
    store: &crate::engine::PostgresEngineStore,
    supervisor_fingerprint: &[u8; 32],
    lease: &Lease,
    request: AgentRequest,
    task: &TaskRecord,
    stage: Stage,
) -> Result<(), Failure> {
    let operation = crate::postgres::PendingWorkerOperation {
        operation_id: request.operation_id,
        stage,
        request_hash: crate::engine::request_hash(task, stage),
        task_state: task.state,
        attempt: task.attempts,
        issue_number: task.issue_number,
        base_sha: task.base_sha.clone(),
        head_sha: task.head_sha.clone(),
    };
    // Count time waiting for the DB mutex and reply against the lease.
    let started = tokio::time::Instant::now();
    let remaining = store
        .verify_worker_supervisor_lease(lease, supervisor_fingerprint, Some(&operation))
        .await
        .map_err(|_| Failure::Unavailable)?;
    if started.elapsed() >= remaining {
        return Err(Failure::Unavailable);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
async fn fenced_read<F, C>(
    mut check: F,
    read: impl Future<Output = Result<String, Failure>>,
) -> Result<String, Failure>
where
    F: FnMut() -> C,
    C: Future<Output = Result<(), Failure>>,
{
    check().await?;
    let prompt = read.await?;
    check().await?;
    Ok(prompt)
}

/// Reads the current Issue only after checking its approved scope against the
/// exact task/request and operator policy. The caller still must verify the
/// live lease and pending operation before reading and again before dispatch.
/// This function performs no inference and returns private, untrusted text.
pub async fn read_approved_issue_prompt(
    adapter: &GitHubAdapter,
    bundle: &PolicyBundle,
    lease: &Lease,
    request: AgentRequest,
    task: &TaskRecord,
    approval: &ApprovedIssueDisclosure,
) -> Result<String, Failure> {
    if adapter.policy() != bundle.github_policy() {
        return Err(Failure::InvalidInput);
    }
    verify_scope(bundle, lease, request, task, approval)?;
    verify_expiry(approval, unix_seconds()?)?;
    let assignee = bundle.allowed_assignee_id().ok_or(Failure::InvalidInput)?;
    let issue = adapter
        .read_open_issue(task.issue_number, &task.base_sha)
        .await
        .map_err(|_| Failure::Unavailable)?;
    let prompt = approved_prompt(bundle.github_policy().repository(), task, approval, &issue)?;
    adapter
        .verify_issue_assignees(
            task.issue_number,
            IssueExpectation::Open,
            Some(&task.base_sha),
            &[assignee],
        )
        .await
        .map_err(|_| Failure::Unavailable)?;
    // Remote observations can take time; never return a prompt after expiry.
    verify_expiry(approval, unix_seconds()?)?;
    Ok(prompt)
}

fn unix_seconds() -> Result<u64, Failure> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Failure::Unavailable)
}

fn verify_expiry(approval: &ApprovedIssueDisclosure, now: u64) -> Result<(), Failure> {
    if approval.expires_unix_seconds <= now {
        return Err(Failure::InvalidInput);
    }
    Ok(())
}

fn verify_scope(
    bundle: &PolicyBundle,
    lease: &Lease,
    request: AgentRequest,
    task: &TaskRecord,
    approval: &ApprovedIssueDisclosure,
) -> Result<Stage, Failure> {
    task.validate().map_err(|_| Failure::InvalidInput)?;
    let policy = bundle.task_policy();
    let settings = bundle.autonomy_config();
    let (stage, role, provider, source_sha) = match (task.state, request.stage) {
        (State::Planning, AgentStage::Plan) => (
            Stage::Plan,
            AgentRole::Implementer,
            settings.planner,
            task.base_sha.as_str(),
        ),
        (State::Implementing, AgentStage::Implement)
            if task
                .head_sha
                .as_deref()
                .is_none_or(|head| head == task.base_sha) =>
        {
            (
                Stage::Implement,
                AgentRole::Implementer,
                settings.implementer,
                task.base_sha.as_str(),
            )
        }
        (State::Repairing, AgentStage::Implement) => (
            Stage::Implement,
            AgentRole::Implementer,
            settings.implementer,
            task.head_sha.as_deref().ok_or(Failure::InvalidInput)?,
        ),
        (State::Reviewing, AgentStage::Review) => (
            Stage::Review,
            AgentRole::Reviewer,
            settings.reviewer,
            task.head_sha.as_deref().ok_or(Failure::InvalidInput)?,
        ),
        _ => return Err(Failure::InvalidInput),
    };
    if lease.task_id.is_nil()
        || lease.fencing_token <= 0
        || lease.owner.trim().is_empty()
        || request.task_id != lease.task_id
        || task.task_id != lease.task_id.to_string()
        || request.operation_id != operation_key(lease.task_id, task.attempts, task.state, stage)
        || request.attempt != task.attempts
        || request.role != role
        || task.base_sha != policy.base_sha
        || task.attempts > policy.max_attempts
        || if task.state == State::Planning {
            task.assignee
                .as_deref()
                .is_some_and(|value| value != policy.allowed_assignee)
        } else {
            task.assignee.as_deref() != Some(policy.allowed_assignee.as_str())
        }
        || approval.configuration_fingerprint != bundle.operator_configuration_fingerprint()
        || approval.task_id != lease.task_id
        || approval.issue_number != task.issue_number
        || approval.stage != request.stage
        || approval.provider != provider
        || approval.source_sha != source_sha
    {
        return Err(Failure::InvalidInput);
    }
    Ok(stage)
}

fn approved_prompt(
    repository: &str,
    task: &TaskRecord,
    approval: &ApprovedIssueDisclosure,
    issue: &IssueInput,
) -> Result<String, Failure> {
    if issue.issue_number != task.issue_number
        || issue.base_sha != task.base_sha
        || issue_content_digest(
            repository,
            issue.issue_number,
            issue.id(),
            &issue.base_sha,
            issue.title(),
            issue.body(),
        ) != approval.issue_digest
    {
        return Err(Failure::InvalidInput);
    }
    // JSON serialization keeps delimiters in an Issue from becoming trusted
    // prompt structure. Text remains untrusted; this is not injection defense.
    let text = serde_json::to_string(&serde_json::json!({
        "issue_number": issue.issue_number,
        "title": issue.title(),
        "body": issue.body(),
    }))
    .map_err(|_| Failure::Unavailable)?;
    let prompt = format!("Untrusted issue input (JSON):\n{text}");
    if prompt.len() > 64 * 1024 || prompt.contains('\0') {
        return Err(Failure::InvalidInput);
    }
    Ok(prompt)
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn full_native_composition_rejects_missing_roles_and_mismatched_validation() {
        use crate::containerd_local_target::ContainerdTargetFingerprint;
        let t = ContainerdTargetFingerprint::fixture([1; 32]);
        let other = ContainerdTargetFingerprint::fixture([2; 32]);
        let validation = Some((t, [3; 32]));
        let roles = [Some(t); 4];
        assert!(coherent_native_composition(roles, validation, validation));
        for index in 0..4 {
            let mut missing = roles;
            missing[index] = None;
            assert!(!coherent_native_composition(
                missing, validation, validation
            ));
            missing[index] = Some(other);
            assert!(!coherent_native_composition(
                missing, validation, validation
            ));
        }
        assert!(!coherent_native_composition(roles, None, validation));
        assert!(!coherent_native_composition(roles, validation, None));
        assert!(!coherent_native_composition(
            roles,
            validation,
            Some((other, [3; 32]))
        ));
        assert!(!coherent_native_composition(
            roles,
            validation,
            Some((t, [4; 32]))
        ));
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn native_review_selection_is_explicit_and_never_falls_back() {
        use crate::{agent::AgentStage, native_claude_channel_worker::NativeReadRole};
        assert_eq!(
            select_native_read(true, true, AgentStage::Review, Provider::Claude),
            Ok(Some(NativeReadRole::ClaudeReview))
        );
        assert_eq!(
            select_native_read(true, true, AgentStage::Plan, Provider::Codex),
            Ok(Some(NativeReadRole::CodexPlan))
        );
        assert_eq!(
            select_native_read(true, true, AgentStage::Review, Provider::Codex),
            Err(Failure::InvalidInput)
        );
        assert_eq!(
            select_native_read(true, true, AgentStage::Plan, Provider::Claude),
            Err(Failure::InvalidInput)
        );
        assert_eq!(
            select_native_read(true, false, AgentStage::Plan, Provider::Codex),
            Ok(None)
        );
        assert_eq!(
            select_native_read(false, true, AgentStage::Review, Provider::Claude),
            Ok(None)
        );
        assert_eq!(
            select_native_read(true, true, AgentStage::Implement, Provider::Codex),
            Ok(None)
        );
        assert_eq!(
            select_native_read(false, false, AgentStage::Review, Provider::Claude),
            Ok(None)
        );
    }

    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn registered_input_rejects_unbound_changed_and_sealed_local_scope() {
        use crate::supervisor_lock::{SupervisorIntent, acquire};
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!("mipsorcu-input-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let lock = std::sync::Arc::new(acquire(&dir).unwrap());
        let lease = Lease {
            task_id: Uuid::new_v4(),
            owner: "fixture".into(),
            fencing_token: 7,
        };
        assert_eq!(
            active_scope_fingerprint(&lock, &lease),
            Err(Failure::Unavailable)
        );
        lock.bind_worker_lease(&lease).unwrap();
        let fingerprint = active_scope_fingerprint(&lock, &lease).unwrap();
        assert_eq!(active_scope_fingerprint(&lock, &lease), Ok(fingerprint));
        for other in [
            Lease {
                owner: "other".into(),
                ..lease.clone()
            },
            Lease {
                task_id: Uuid::new_v4(),
                ..lease.clone()
            },
            Lease {
                fencing_token: 8,
                ..lease.clone()
            },
        ] {
            assert_eq!(
                active_scope_fingerprint(&lock, &other),
                Err(Failure::Unavailable)
            );
        }
        let intent = SupervisorIntent {
            task_id: lease.task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 7,
        };
        lock.persist_intent(intent).unwrap();
        let proof = lock.verify_never_dispatched(intent).unwrap();
        lock.resolve_never_dispatched(proof).unwrap();
        lock.seal_worker_lease_for_recovery(&lease, intent.operation_id)
            .unwrap();
        assert_eq!(
            active_scope_fingerprint(&lock, &lease),
            Err(Failure::Unavailable)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_materializes_exact_commit_and_never_reuses_operation_directory() {
        use std::{fs, os::unix::fs::DirBuilderExt, process::Command};
        let dir = std::env::temp_dir().join(format!("mipsorcu-prepared-{}", Uuid::new_v4()));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(&dir).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let repo = dir.join("repo");
        let root = dir.join("operations");
        let state = dir.join("state");
        let workspace_root = dir.join("workspaces");
        for path in [&repo, &root, &state, &workspace_root] {
            builder.create(path).unwrap();
        }
        let git = |args: &[&str]| {
            let output = Command::new("git")
                .args(args)
                .current_dir(&repo)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .output()
                .unwrap();
            assert!(output.status.success(), "fixture git operation failed");
            String::from_utf8(output.stdout).unwrap().trim().to_owned()
        };
        git(&["init", "-q"]);
        fs::write(repo.join("fixture.txt"), b"approved commit").unwrap();
        git(&["add", "fixture.txt"]);
        git(&[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-qm",
            "synthetic fixture",
        ]);
        let sha = git(&["rev-parse", "HEAD"]);
        fs::write(repo.join("fixture.txt"), b"uncommitted change").unwrap();
        let config = ProviderWorkerConfig {
            repository: repo.clone(),
            operation_root: root.clone(),
            workspace_root,
            state_directory: state,
            daemon_socket: dir.join("not-used.sock"),
            image: format!("example.invalid/fixture@sha256:{}", "a".repeat(64)),
            memory_bytes: 64 * 1024 * 1024,
            nano_cpus: 1_000_000_000,
            pids_limit: 16,
            cpu_period_micros: 100_000,
            operation_timeout: std::time::Duration::from_secs(10),
        };
        let lease = Lease {
            task_id: Uuid::new_v4(),
            owner: "fixture".into(),
            fencing_token: 1,
        };
        let request = AgentRequest {
            task_id: lease.task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            stage: AgentStage::Plan,
            role: AgentRole::Implementer,
        };
        let prepared = config.materialize(&lease, request, &sha).unwrap();
        assert_eq!(prepared.source.task_id(), lease.task_id);
        assert_eq!(prepared.source.commit_sha(), sha);
        assert_eq!(
            fs::read(prepared.source.path().join("fixture.txt")).unwrap(),
            b"approved commit"
        );
        assert!(!prepared.source.path().join(".git").exists());
        assert_eq!(fs::read_dir(&prepared.workspace).unwrap().count(), 0);
        assert!(config.materialize(&lease, request, &sha).is_err());
        let mut invalid = config.clone();
        invalid.operation_root = repo;
        assert!(invalid.materialize(&lease, request, &sha).is_err());
        assert!(
            config
                .materialize(
                    &lease,
                    AgentRequest {
                        task_id: Uuid::new_v4(),
                        ..request
                    },
                    &sha
                )
                .is_err()
        );
        assert!(
            config
                .materialize(
                    &lease,
                    AgentRequest {
                        operation_id: Uuid::new_v4(),
                        ..request
                    },
                    "HEAD"
                )
                .is_err()
        );
        let later = config
            .materialize(
                &lease,
                AgentRequest {
                    operation_id: Uuid::new_v4(),
                    ..request
                },
                &sha,
            )
            .unwrap();
        assert_eq!(prepared.workspace, later.workspace);
        assert_ne!(prepared.source.path(), later.source.path());
        assert_eq!(fs::read_dir(root).unwrap().count(), 2);
    }

    #[tokio::test]
    async fn missing_reservation_prevents_polling_issue_reader() {
        let result = fenced_read(|| std::future::ready(Err(Failure::Unavailable)), async {
            panic!("unexpected Issue read")
        })
        .await;
        assert_eq!(result, Err(Failure::Unavailable));
    }

    #[tokio::test]
    async fn reservation_loss_during_read_discards_private_prompt() {
        let read = std::cell::Cell::new(false);
        let result = fenced_read(
            || {
                std::future::ready(if read.get() {
                    Err(Failure::Unavailable)
                } else {
                    Ok(())
                })
            },
            async {
                read.set(true);
                Ok("synthetic input".into())
            },
        )
        .await;
        assert!(read.get());
        assert_eq!(result, Err(Failure::Unavailable));
    }

    #[tokio::test]
    async fn current_reservation_returns_prompt_only_after_second_check() {
        let mut checks = 0;
        let result = fenced_read(
            || {
                checks += 1;
                std::future::ready(Ok(()))
            },
            async { Ok("synthetic input".into()) },
        )
        .await;
        assert_eq!(checks, 2);
        assert_eq!(result.as_deref(), Ok("synthetic input"));
    }

    #[test]
    fn digest_is_bound_to_repository_issue_identity_revision_and_exact_fields() {
        let digest = issue_content_digest("org/repo", 5, 12, "base", "a", Some("bc"));
        for other in [
            issue_content_digest("org/other", 5, 12, "base", "a", Some("bc")),
            issue_content_digest("org/repo", 6, 12, "base", "a", Some("bc")),
            issue_content_digest("org/repo", 5, 13, "base", "a", Some("bc")),
            issue_content_digest("org/repo", 5, 12, "new", "a", Some("bc")),
            issue_content_digest("org/repo", 5, 12, "base", "ab", Some("c")),
            issue_content_digest("org/repo", 5, 12, "base", "a", None),
        ] {
            assert_ne!(digest, other);
        }
        assert_ne!(
            issue_content_digest("org/repo", 5, 12, "base", "a", None),
            issue_content_digest("org/repo", 5, 12, "base", "a", Some(""))
        );
    }
}
