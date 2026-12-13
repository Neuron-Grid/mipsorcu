use sha3::{Digest, Sha3_256};
use uuid::Uuid;

/// Exact pull request revision correlated with a one-shot merge operation.
#[derive(Clone, Eq, PartialEq, serde::Serialize)]
pub(crate) struct MergeIntent {
    pub(crate) task_id: Uuid,
    pub(crate) repository: String,
    pub(crate) issue_number: u64,
    pub(crate) pull_number: u64,
    pub(crate) base_sha: String,
    pub(crate) head_sha: String,
    pub(crate) attempt: u32,
    pub(crate) creation_request_hash: [u8; 32],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) creation_link_mode: Option<PullRequestLinkMode>,
}

impl MergeIntent {
    pub(crate) fn key(task_id: Uuid) -> Uuid {
        task_operation_key(b"mipsorcu:github-pull-request-merge:v1:", task_id)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PullRequestLinkMode {
    DefaultBranchKeyword,
    ExplicitIssueLink,
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct PullRequestIntent {
    pub(crate) task_id: Uuid,
    pub(crate) attempt: u32,
    pub(crate) dispatch_fence: i64,
    pub(crate) repository: String,
    pub(crate) issue_number: u64,
    pub(crate) issue_assignee: String,
    pub(crate) base_head: String,
    pub(crate) head_ref: String,
    pub(crate) head: String,
    pub(crate) link_mode: PullRequestLinkMode,
}

impl PullRequestIntent {
    pub(crate) fn key(task_id: Uuid) -> Uuid {
        task_operation_key(b"mipsorcu:github-pull-request-create:v1:", task_id)
    }

    pub(crate) fn operation_key(&self) -> Uuid {
        Self::key(self.task_id)
    }

    pub(crate) fn body(&self) -> String {
        match self.link_mode {
            PullRequestLinkMode::DefaultBranchKeyword => {
                default_develop_pr_body(self.issue_number, self.operation_key())
            }
            PullRequestLinkMode::ExplicitIssueLink => {
                explicit_develop_pr_body(self.operation_key())
            }
        }
    }

    pub(crate) fn request_hash(
        &self,
        policy_identity: [&str; 5],
    ) -> Result<[u8; 32], serde_json::Error> {
        // Preserve the keyword-linked request hash for existing reservations.
        let version = match self.link_mode {
            PullRequestLinkMode::DefaultBranchKeyword => "github_pull_request_create_v1",
            PullRequestLinkMode::ExplicitIssueLink => "github_pull_request_create_explicit_link_v2",
        };
        let request = serde_json::to_vec(&(
            version,
            self.operation_key(),
            self.task_id,
            self.attempt,
            self.dispatch_fence,
            &self.repository,
            self.issue_number,
            &self.issue_assignee,
            &self.base_head,
            &self.head_ref,
            &self.head,
            self.body(),
            policy_identity,
        ))?;
        Ok(Sha3_256::digest(request).into())
    }
}

fn task_operation_key(domain: &[u8], task_id: Uuid) -> Uuid {
    let mut digest = Sha3_256::new();
    digest.update(domain);
    digest.update(task_id.as_bytes());
    let hash = digest.finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

pub(crate) fn default_develop_pr_body(issue_number: u64, operation_key: Uuid) -> String {
    format!("Closes #{issue_number}\n\n<!-- mipsorcu-operation:{operation_key} -->")
}

pub(crate) fn explicit_develop_pr_body(operation_key: Uuid) -> String {
    format!("<!-- mipsorcu-operation:{operation_key} -->")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyword_link_intent_preserves_the_existing_reservation_hash() {
        let task_id = Uuid::from_u128(0x1bd2e0dd_a319_4a9f_8ad7_416af717fe02);
        let mut intent = PullRequestIntent {
            task_id,
            attempt: 1,
            dispatch_fence: 5,
            repository: "org/repo".to_owned(),
            issue_number: 17,
            issue_assignee: "worker".to_owned(),
            base_head: "a".repeat(40),
            head_ref: format!("orchestrator/{task_id}"),
            head: "b".repeat(40),
            link_mode: PullRequestLinkMode::DefaultBranchKeyword,
        };
        let policy = ["org/repo", "develop", "org/repo", "orchestrator", "bot"];
        let original_key = intent.operation_key();
        let original_hash = [
            0x44, 0x71, 0xb8, 0x94, 0x64, 0xef, 0x49, 0x13, 0x15, 0xae, 0x25, 0x90, 0x73, 0xc6,
            0x04, 0x05, 0x64, 0x66, 0x04, 0x0e, 0x48, 0x12, 0xa0, 0xfd, 0xa9, 0x1c, 0xcf, 0xeb,
            0x9a, 0x09, 0xe8, 0xe9,
        ];
        assert_eq!(intent.request_hash(policy).unwrap(), original_hash);
        intent.link_mode = PullRequestLinkMode::ExplicitIssueLink;
        assert_eq!(intent.operation_key(), original_key);
        assert_ne!(intent.request_hash(policy).unwrap(), original_hash);
        assert_eq!(
            intent.body(),
            "<!-- mipsorcu-operation:591a2f11-9d31-8d82-9ed2-952baad55d97 -->"
        );
    }
}
