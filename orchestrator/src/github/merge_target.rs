use std::num::NonZeroU64;

use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    BranchRulesetResponse, BypassActorObject, EffectiveBranchRuleResponse, GitHubAdapter,
    GitHubError, JsonField,
};

impl GitHubAdapter {
    /// Read evidence that a dedicated ruleset restricts updates to every branch
    /// except `develop` and grants no bypass to the nominated GitHub App.
    /// This does not identify the caller's credential or test a server rejection.
    /// The two detail reads are independent observations, not an atomic snapshot.
    pub async fn observe_merge_target_restriction(
        &self,
        ruleset_id: NonZeroU64,
        merge_app_id: NonZeroU64,
    ) -> Result<(), GitHubError> {
        let root = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let detail_url = format!("{root}/rulesets/{ruleset_id}?includes_parents=false");
        let detail: BranchRulesetResponse = self.get_json(&detail_url).await?;
        let expected_conditions = JsonField::Value(json!({
            "ref_name": {"include": ["~ALL"], "exclude": ["refs/heads/develop"]}
        }));
        let expected_update_parameters =
            JsonField::Value(json!({"update_allows_fetch_and_merge": false}));

        let Some(Some(actors)) = detail.bypass_actors.as_ref() else {
            return Err(GitHubError::MergeTargetRestrictionUnverified);
        };
        if detail.id != ruleset_id.get()
            || detail.source_type != "Repository"
            || detail.source != self.policy.repository
            || detail.target != "branch"
            || detail.enforcement != "active"
            || detail.conditions != expected_conditions
            || actors.len() >= 100
            || !matches!(detail.rules.as_slice(), [rule]
                if rule.rule_type == "update" && rule.parameters == expected_update_parameters)
        {
            return Err(GitHubError::MergeTargetRestrictionUnverified);
        }
        if !actors.is_empty() {
            let repository: RepositoryOwnerResponse = self.get_json(&root).await?;
            if repository.full_name != self.policy.repository
                || !repository.owner.allows_bypass(actors, merge_app_id)
            {
                return Err(GitHubError::MergeTargetRestrictionUnverified);
            }
        }

        let effective: Vec<EffectiveBranchRuleResponse> = self
            .get_json(&format!("{root}/rules/branches/main?per_page=100"))
            .await?;
        let mut updates = effective
            .iter()
            .filter(|rule| rule.ruleset_id == ruleset_id.get() && rule.rule_type == "update");
        if effective.len() >= 100
            || !updates.next().is_some_and(|rule| {
                rule.ruleset_source_type == detail.source_type
                    && rule.ruleset_source == detail.source
                    && rule.parameters == expected_update_parameters
            })
            || updates.next().is_some()
        {
            return Err(GitHubError::MergeTargetRestrictionUnverified);
        }

        let detail_after: BranchRulesetResponse = self.get_json(&detail_url).await?;
        if detail_after != detail {
            return Err(GitHubError::MergeTargetRestrictionUnverified);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct RepositoryOwnerResponse {
    full_name: String,
    owner: RepositoryOwner,
}

#[derive(Deserialize)]
struct RepositoryOwner {
    id: NonZeroU64,
    #[serde(rename = "type")]
    account_type: String,
}

impl RepositoryOwner {
    fn allows_bypass(&self, actors: &[BypassActorObject], merge_app_id: NonZeroU64) -> bool {
        match self.account_type.as_str() {
            "User" => matches!(actors, [actor] if actor.len() == 3
                && actor.get("actor_id").and_then(Value::as_u64) == Some(self.id.get())
                && actor.get("actor_type").and_then(Value::as_str) == Some("User")
                && actor.get("bypass_mode").and_then(Value::as_str) == Some("pull_request")),
            "Organization" => actors
                .iter()
                .all(|actor| is_distinct_bypass_actor(actor, merge_app_id)),
            _ => false,
        }
    }
}

fn is_distinct_bypass_actor(actor: &BypassActorObject, merge_app_id: NonZeroU64) -> bool {
    let Some(id) = actor
        .get("actor_id")
        .and_then(Value::as_u64)
        .and_then(NonZeroU64::new)
    else {
        return false;
    };
    if actor.len() != 3
        || !matches!(
            actor.get("bypass_mode").and_then(Value::as_str),
            Some("always" | "pull_request" | "exempt")
        )
    {
        return false;
    }
    // Broader actor classes may cover the App or may not identify one actor.
    match actor.get("actor_type").and_then(Value::as_str) {
        Some("Integration") => id != merge_app_id,
        Some("Team") => true,
        _ => false,
    }
}
