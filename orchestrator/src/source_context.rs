//! Bounded source text for a tool-free provider. Authority originates only
//! from an independently pinned operator scope, never model output or task
//! metadata. Candidate workspaces and non-approved files are not read.
use std::{
    collections::BTreeSet,
    fmt, fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use uuid::Uuid;

use crate::{
    agent::{AgentRequest, AgentStage, Failure, Provider},
    policy::PolicyBundle,
    postgres::Lease,
    provider_task_input::{decode_disclosure_hash, read_private_operator_file},
    source_snapshot::{MAX_PATH_BYTES, SourceSnapshot, validate_tree_path},
};

const MAX_REGISTRY_BYTES: usize = 64 * 1024;
const MAX_SCOPE_FILES: usize = 24;
const MAX_CONTEXT_BYTES: usize = 24 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeFile {
    version: u8,
    configuration_fingerprint: String,
    task_id: Uuid,
    provider: Provider,
    stage: AgentStage,
    source_sha: String,
    expires_unix_seconds: u64,
    files: Vec<ContextFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextFile {
    path: String,
    sha3_256: String,
}

/// One operator-approved source disclosure scope. Its expected digest must be
/// independently pinned. It is not a route, lease, or general disclosure permit.
#[derive(Clone)]
pub struct PinnedSourceContext {
    configuration_fingerprint: [u8; 32],
    task_id: Uuid,
    provider: Provider,
    stage: AgentStage,
    source_sha: String,
    expires_unix_seconds: u64,
    files: Vec<(String, [u8; 32])>,
}

impl PinnedSourceContext {
    pub fn load_operator_file(
        path: &Path,
        expected_sha3: [u8; 32],
        bundle: &PolicyBundle,
    ) -> Result<Self, Failure> {
        let scope = Self::parse(&read_private_operator_file(path)?, expected_sha3)?;
        if scope.configuration_fingerprint != bundle.operator_configuration_fingerprint() {
            return Err(Failure::InvalidInput);
        }
        Ok(scope)
    }

    pub fn parse(bytes: &[u8], expected_sha3: [u8; 32]) -> Result<Self, Failure> {
        if bytes.is_empty()
            || bytes.len() > MAX_REGISTRY_BYTES
            || <[u8; 32]>::from(Sha3_256::digest(bytes)) != expected_sha3
        {
            return Err(Failure::InvalidInput);
        }
        let scope: ScopeFile = serde_json::from_slice(bytes).map_err(|_| Failure::InvalidInput)?;
        if scope.version != 1
            || scope.task_id.is_nil()
            || !matches!(
                scope.stage,
                AgentStage::Plan | AgentStage::Implement | AgentStage::Review
            )
            || !matches!(scope.source_sha.len(), 40 | 64)
            || !scope
                .source_sha
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            || scope.files.is_empty()
            || scope.files.len() > MAX_SCOPE_FILES
            || scope.expires_unix_seconds == 0
        {
            return Err(Failure::InvalidInput);
        }
        let mut paths = BTreeSet::new();
        let mut files = Vec::with_capacity(scope.files.len());
        for file in scope.files {
            if file.path.len() > MAX_PATH_BYTES
                || validate_tree_path(file.path.as_bytes()).is_err()
                || !paths.insert(file.path.to_ascii_lowercase())
            {
                return Err(Failure::InvalidInput);
            }
            let digest = decode_disclosure_hash(&file.sha3_256)?;
            files.push((file.path, digest));
        }
        files.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Ok(Self {
            configuration_fingerprint: decode_disclosure_hash(&scope.configuration_fingerprint)?,
            task_id: scope.task_id,
            provider: scope.provider,
            stage: scope.stage,
            source_sha: scope.source_sha,
            expires_unix_seconds: scope.expires_unix_seconds,
            files,
        })
    }

    /// Reject a scope prepared for a different task before a connected run
    /// claims a lease. The exact lease, operation, revision and file digests
    /// are still checked independently at each disclosure.
    pub(crate) fn matches_task(&self, task_id: Uuid) -> bool {
        !task_id.is_nil() && self.task_id == task_id
    }

    /// Exact revision in a preapproved source context. This is an input to
    /// static pin consistency checks, never proof of the current task state.
    pub(crate) fn source_sha(&self) -> &str {
        &self.source_sha
    }

    /// Configuration-time check before any role is authorized. Exact task,
    /// source, lease and every file digest remain mandatory at dispatch.
    pub(crate) fn matches_role(
        &self,
        provider: Provider,
        stage: AgentStage,
        bundle: &PolicyBundle,
    ) -> bool {
        self.provider == provider
            && self.stage == stage
            && self.configuration_fingerprint == bundle.operator_configuration_fingerprint()
            && self.check_expiry().is_ok()
    }

    /// The registered supervisor must first verify current lease, pending
    /// operation, provider route and issue disclosure. This method independently
    /// restricts source text and validates scope and freshness before and
    /// after reading the exact operator-pinned snapshot files.
    pub fn read(
        &self,
        snapshot: &SourceSnapshot,
        lease: &Lease,
        request: AgentRequest,
        provider: Provider,
        bundle: &PolicyBundle,
    ) -> Result<ApprovedSourceText, Failure> {
        let autonomy = bundle.autonomy_config();
        let expected = match request.stage {
            AgentStage::Plan => autonomy.planner,
            AgentStage::Implement => autonomy.implementer,
            AgentStage::Review => autonomy.reviewer,
            AgentStage::Validate => return Err(Failure::InvalidInput),
        };
        if provider != expected {
            return Err(Failure::InvalidInput);
        }
        self.read_bound(
            snapshot,
            lease,
            request,
            provider,
            bundle.operator_configuration_fingerprint(),
        )
    }

    fn read_bound(
        &self,
        snapshot: &SourceSnapshot,
        lease: &Lease,
        request: AgentRequest,
        provider: Provider,
        fingerprint: [u8; 32],
    ) -> Result<ApprovedSourceText, Failure> {
        let expected_role = match request.stage {
            AgentStage::Plan | AgentStage::Implement => crate::agent::AgentRole::Implementer,
            AgentStage::Review => crate::agent::AgentRole::Reviewer,
            AgentStage::Validate => return Err(Failure::InvalidInput),
        };
        if self.configuration_fingerprint != fingerprint
            || request.role != expected_role
            || request.attempt > 3
            || !self.matches_task(lease.task_id)
            || self.task_id != request.task_id
            || self.task_id != snapshot.task_id()
            || lease.fencing_token <= 0
            || request.operation_id.is_nil()
            || self.provider != provider
            || self.stage != request.stage
            || self.source_sha != snapshot.commit_sha()
        {
            return Err(Failure::InvalidInput);
        }
        self.check_expiry()?;
        snapshot
            .verify_identity()
            .map_err(|_| Failure::Unavailable)?;
        let mut total = 0usize;
        let mut files = Vec::with_capacity(self.files.len());
        for (relative, digest) in &self.files {
            let bytes = read_approved_file(snapshot.path(), relative, digest)?;
            total = total
                .checked_add(bytes.len())
                .filter(|n| *n <= MAX_CONTEXT_BYTES)
                .ok_or(Failure::InvalidInput)?;
            let content = String::from_utf8(bytes).map_err(|_| Failure::InvalidInput)?;
            if content.contains('\0') {
                return Err(Failure::InvalidInput);
            }
            files.push(SourceTextFile {
                path: relative,
                content,
            });
        }
        snapshot
            .verify_identity()
            .map_err(|_| Failure::Unavailable)?;
        self.check_expiry()?;
        let text = serde_json::to_string(&files).map_err(|_| Failure::InvalidInput)?;
        if text.len() > MAX_CONTEXT_BYTES {
            return Err(Failure::InvalidInput);
        }
        let digest = Sha3_256::digest(text.as_bytes()).into();
        Ok(ApprovedSourceText { text, digest })
    }

    fn check_expiry(&self) -> Result<(), Failure> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Failure::Unavailable)?
            .as_secs();
        if now >= self.expires_unix_seconds {
            Err(Failure::Unavailable)
        } else {
            Ok(())
        }
    }
}

#[derive(Serialize)]
struct SourceTextFile<'a> {
    path: &'a str,
    content: String,
}

/// Approved source text is retained in memory only and is not rendered in logs.
pub struct ApprovedSourceText {
    text: String,
    digest: [u8; 32],
}

impl ApprovedSourceText {
    pub fn text(&self) -> &str {
        &self.text
    }
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

impl fmt::Debug for ApprovedSourceText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovedSourceText")
            .field("text", &"[REDACTED]")
            .finish()
    }
}

fn read_approved_file(
    root: &Path,
    relative: &str,
    expected: &[u8; 32],
) -> Result<Vec<u8>, Failure> {
    let mut full = root.to_path_buf();
    let mut components = Path::new(relative).components().peekable();
    while let Some(component) = components.next() {
        full.push(component);
        let metadata = fs::symlink_metadata(&full).map_err(|_| Failure::Unavailable)?;
        if metadata.file_type().is_symlink()
            || (components.peek().is_some() && !metadata.is_dir())
            || (components.peek().is_none() && !metadata.is_file())
        {
            return Err(Failure::InvalidInput);
        }
    }
    if fs::canonicalize(&full).map_err(|_| Failure::Unavailable)? != full {
        return Err(Failure::InvalidInput);
    }
    let before = fs::symlink_metadata(&full).map_err(|_| Failure::Unavailable)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::offline_worker::O_NOFOLLOW | crate::offline_worker::O_NONBLOCK)
        .open(&full)
        .map_err(|_| Failure::Unavailable)?;
    let opened = file.metadata().map_err(|_| Failure::Unavailable)?;
    let same_version = |a: &fs::Metadata, b: &fs::Metadata| {
        a.dev() == b.dev()
            && a.ino() == b.ino()
            && a.len() == b.len()
            && a.mtime() == b.mtime()
            && a.mtime_nsec() == b.mtime_nsec()
            && a.ctime() == b.ctime()
            && a.ctime_nsec() == b.ctime_nsec()
    };
    if !opened.is_file()
        || opened.nlink() != 1
        || opened.len() > MAX_CONTEXT_BYTES as u64
        || !same_version(&before, &opened)
    {
        return Err(Failure::InvalidInput);
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONTEXT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::Unavailable)?;
    let after = fs::symlink_metadata(&full).map_err(|_| Failure::Unavailable)?;
    if !after.is_file()
        || after.nlink() != 1
        || !same_version(&opened, &after)
        || bytes.len() as u64 != opened.len()
        || <[u8; 32]>::from(Sha3_256::digest(&bytes)) != *expected
        || fs::canonicalize(&full).map_err(|_| Failure::Unavailable)? != full
    {
        return Err(Failure::InvalidInput);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let root =
                std::env::temp_dir().join(format!("mipsorcu-source-context-{}", Uuid::new_v4()));
            fs::create_dir(&root).unwrap();
            fs::create_dir(root.join("source")).unwrap();
            fs::write(root.join("source/lib.rs"), b"fn fixture() {}\n").unwrap();
            fs::write(root.join("source/private.txt"), b"not approved").unwrap();
            Self(fs::canonicalize(root).unwrap())
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn approval(task: Uuid, source: &str) -> serde_json::Value {
        serde_json::json!({
            "version":1,"configuration_fingerprint":"04".repeat(32),"task_id":task,
            "provider":"Codex","stage":"Implement","source_sha":source,
            "expires_unix_seconds":u64::MAX,"files":[
                {"path":"lib.rs","sha3_256":crate::artifact_receiver::hash_hex(b"fn fixture() {}\n")}
            ]
        })
    }
    fn parse(value: &serde_json::Value) -> Result<PinnedSourceContext, Failure> {
        let bytes = value.to_string().into_bytes();
        PinnedSourceContext::parse(&bytes, Sha3_256::digest(&bytes).into())
    }
    #[test]
    fn source_scope_preflight_is_bound_to_the_exact_task() {
        let task = Uuid::new_v4();
        let mut value = approval(task, &"a".repeat(40));
        value["provider"] = serde_json::to_value(Provider::Codex).unwrap();
        value["stage"] = serde_json::to_value(AgentStage::Implement).unwrap();
        let scope = parse(&value).unwrap();
        assert!(scope.matches_task(task));
        assert!(!scope.matches_task(Uuid::nil()));
        assert!(!scope.matches_task(Uuid::new_v4()));
    }

    #[test]
    fn exact_scope_returns_only_pinned_source_and_rejects_changed_bytes() {
        let fixture = Fixture::new();
        let task = Uuid::new_v4();
        let source = "a".repeat(40);
        let snapshot =
            crate::source_snapshot::synthetic_snapshot(fixture.0.join("source"), task, &source)
                .unwrap();
        let mut value = approval(task, &source);
        // Provider and stage use the exact existing enum wire vocabulary.
        value["provider"] = serde_json::to_value(Provider::Codex).unwrap();
        value["stage"] = serde_json::to_value(AgentStage::Implement).unwrap();
        let scope = parse(&value).unwrap();
        let lease = Lease {
            task_id: task,
            owner: "fixture".to_owned(),
            fencing_token: 1,
        };
        let request = AgentRequest {
            task_id: task,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            role: crate::agent::AgentRole::Implementer,
            stage: AgentStage::Implement,
        };
        let text = scope
            .read_bound(&snapshot, &lease, request, Provider::Codex, [4; 32])
            .unwrap();
        assert!(text.text().contains("fn fixture()"));
        assert!(!text.text().contains("private.txt"));
        assert!(!format!("{text:?}").contains("fixture"));
        assert_eq!(
            text.digest(),
            <[u8; 32]>::from(Sha3_256::digest(text.text()))
        );
        assert!(
            scope
                .read_bound(&snapshot, &lease, request, Provider::Claude, [4; 32])
                .is_err()
        );
        assert!(
            scope
                .read_bound(&snapshot, &lease, request, Provider::Codex, [5; 32])
                .is_err()
        );
        fs::write(snapshot.path().join("lib.rs"), b"changed").unwrap();
        assert!(
            scope
                .read_bound(&snapshot, &lease, request, Provider::Codex, [4; 32])
                .is_err()
        );
    }

    #[test]
    fn duplicate_paths_traversal_expiry_and_unpinned_policy_are_rejected() {
        let task = Uuid::new_v4();
        let source = "a".repeat(40);
        let mut value = approval(task, &source);
        value["provider"] = serde_json::to_value(Provider::Codex).unwrap();
        value["stage"] = serde_json::to_value(AgentStage::Implement).unwrap();
        let bytes = value.to_string().into_bytes();
        assert!(PinnedSourceContext::parse(&bytes, [0; 32]).is_err());
        let mut duplicate = value.clone();
        duplicate["files"]
            .as_array_mut()
            .unwrap()
            .push(value["files"][0].clone());
        assert!(parse(&duplicate).is_err());
        let mut path = value.clone();
        path["files"][0]["path"] = serde_json::json!("../outside");
        assert!(parse(&path).is_err());
        value["expires_unix_seconds"] = serde_json::json!(1);
        assert!(parse(&value).unwrap().check_expiry().is_err());
    }
}
