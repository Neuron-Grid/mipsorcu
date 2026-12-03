use sha3::{Digest, Sha3_256};
use uuid::Uuid;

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
}

impl PullRequestIntent {
    pub(crate) fn key(task_id: Uuid) -> Uuid {
        let mut digest = Sha3_256::new();
        digest.update(b"mipsorcu:github-pull-request-create:v1:");
        digest.update(task_id.as_bytes());
        let hash = digest.finalize();
        let mut bytes = [0_u8; 16];
        bytes.copy_from_slice(&hash[..16]);
        bytes[6] = (bytes[6] & 0x0f) | 0x80;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Uuid::from_bytes(bytes)
    }

    pub(crate) fn operation_key(&self) -> Uuid {
        Self::key(self.task_id)
    }

    pub(crate) fn body(&self) -> String {
        default_develop_pr_body(self.issue_number, self.operation_key())
    }

    pub(crate) fn request_hash(
        &self,
        policy_identity: [&str; 5],
    ) -> Result<[u8; 32], serde_json::Error> {
        // The version identifies the default-develop, keyword-linked PR request.
        let request = serde_json::to_vec(&(
            "github_pull_request_create_v1",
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

pub(crate) fn default_develop_pr_body(issue_number: u64, operation_key: Uuid) -> String {
    format!("Closes #{issue_number}\n\n<!-- mipsorcu-operation:{operation_key} -->")
}
