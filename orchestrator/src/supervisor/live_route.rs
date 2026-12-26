//! Live provider routes for the rootless worker.
//!
//! A live route reuses the offline worker contract unchanged: the registered
//! fenced lease and pending operation, the same-SHA source snapshot, the
//! closed start gate, the read-only root filesystem with all capabilities
//! dropped, the bounded stdio exchange, the durable stop intent and the
//! independent stop proof before any output is used. It changes two things:
//! the worker joins one operator-named Docker network instead of `none`, and
//! the stopped output (and, for Implement, the staged tree) is returned
//! instead of discarded.
//!
//! The worker runs the provider CLI next to untrusted candidate code and the
//! agent's own shell, so it never receives a credential, profile, token or
//! credential mount. Provider access must come from a [`CredentialBoundary`]:
//! a trusted fixed process outside the worker that alone holds the
//! credential and forwards only to the provider. No such boundary exists in
//! this revision, so every live route is refused before launch.
//!
//! No billing or subscription check is added. Usage is accounted after the
//! stop by the Engine against the policy token ceiling, and a run whose usage
//! is missing fails instead of completing a stage.

use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use crate::{
    agent::Provider,
    artifact_receiver::{ArtifactChange, ArtifactError, StagedArtifacts, stage_stopped_worktree},
    codex_plan_worker,
    provider_protocol::ProviderProtocol,
    source_snapshot::SourceSnapshot,
};

use super::{
    AgentStage, CLAUDE_REVIEW_PROBE, CODEX_IMPLEMENT_ARTIFACT_PROBE, CODEX_PLAN_PROBE,
    OfflineProbe, OfflineProbeSpec, SupervisorError,
};

/// Private runtime for a live CLI. Larger than the offline probe because the
/// provider CLI keeps its own state there; still non-executable and private.
pub(super) const LIVE_PROVIDER_TMPFS: &str = "rw,noexec,nosuid,nodev,size=64m,mode=0700";
pub(super) const LIVE_PROVIDER_ENTRYPOINT: [&str; 4] = [
    "/bin/sh",
    "-ec",
    r#"while [ ! -s /run/mipsorcu/start-gate ]; do sleep 0.02; done
exec /usr/local/bin/mipsorcu-orchestrator "$@""#,
    "live-provider-worker",
];
const MAX_NETWORK_NAME: usize = 64;
/// Docker networks that would give the worker the host's or the default
/// bridge's unrestricted egress. A live route must name a dedicated network
/// whose only reachable peer is its credential boundary.
const RESERVED_NETWORKS: [&str; 4] = ["none", "host", "bridge", "default"];

/// Trusted, fixed process outside every worker that holds one provider's
/// credential, accepts requests only from the route's worker network,
/// forwards only to that provider's endpoints and never returns the
/// credential. It must be separately verifiable by the supervisor.
///
/// This revision has no implementation, so the type has no values: a
/// [`LiveProviderRoute`] can never carry one and every live launch is
/// refused with [`SupervisorError::CredentialBoundaryUnavailable`]. Adding a
/// variant is the integration point for that boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialBoundary {}

/// A trusted egress qualification for an isolated inference network.
/// It must be issued only after independent network reachability and
/// destination restriction checks, not merely from a network name. No issuer
/// is provided until an actual operator-controlled isolated environment is
/// available.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedInferenceEgress {
    network: String,
    provider: Provider,
}

/// Dedicated gateway configuration. A private path and an allowlist are
/// only a configuration; the per-operation gateway must actually be started,
/// bound, and stopped, and the container must independently establish none.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ConfiguredGateway {
    pub(crate) policy: crate::inference_egress::ProviderEgressPolicy,
    pub(crate) parent: PathBuf,
    device: u64,
    inode: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum InferenceRouteKind {
    Gateway(ConfiguredGateway),
    // The old named-network certificate still has no production issuer.
    Named(VerifiedInferenceEgress),
}

/// The dedicated credentialed process boundary, separate from every
/// candidate workspace. The profile is provisioned by the operator. No
/// authentication bytes are inspected here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToolFreeInferenceRoute {
    network: String,
    provider: Provider,
    profile: PathBuf,
    profile_device: u64,
    profile_inode: u64,
    kind: InferenceRouteKind,
}

impl ToolFreeInferenceRoute {
    pub fn new(
        network: &str,
        profile: &Path,
        egress: VerifiedInferenceEgress,
    ) -> Result<Self, SupervisorError> {
        if !valid_network_name(network)
            || egress.network != network
            || !matches!(egress.provider, Provider::Codex | Provider::Claude)
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        Self::from_kind(
            network,
            egress.provider,
            profile,
            InferenceRouteKind::Named(egress),
        )
    }

    /// Operator-approved endpoint set, with no direct container network.
    /// This does not start a listener, access a credential, or issue evidence.
    pub fn new_gateway(
        profile: &Path,
        gateway_parent: &Path,
        policy: crate::inference_egress::ProviderEgressPolicy,
    ) -> Result<Self, SupervisorError> {
        let parent = crate::inference_egress::private_parent(gateway_parent)
            .map_err(|_| SupervisorError::UnsafeWorkspace)?;
        if profile.starts_with(gateway_parent) || gateway_parent.starts_with(profile) {
            return Err(SupervisorError::UnsafeWorkspace);
        }
        let provider = policy.provider();
        Self::from_kind(
            "none",
            provider,
            profile,
            InferenceRouteKind::Gateway(ConfiguredGateway {
                policy,
                parent: gateway_parent.to_path_buf(),
                device: parent.dev(),
                inode: parent.ino(),
            }),
        )
    }

    fn from_kind(
        network: &str,
        provider: Provider,
        profile: &Path,
        kind: InferenceRouteKind,
    ) -> Result<Self, SupervisorError> {
        let metadata = crate::inference_egress::private_parent(profile)
            .map_err(|_| SupervisorError::UnsafeWorkspace)?;
        if let InferenceRouteKind::Gateway(config) = &kind
            && (metadata.dev(), metadata.ino()) == (config.device, config.inode)
        {
            return Err(SupervisorError::UnsafeWorkspace);
        }
        Ok(Self {
            network: network.to_owned(),
            provider,
            profile: profile.to_path_buf(),
            profile_device: metadata.dev(),
            profile_inode: metadata.ino(),
            kind,
        })
    }

    pub fn provider(&self) -> Provider {
        self.provider
    }
    pub(crate) fn network(&self) -> &str {
        &self.network
    }
    pub(crate) fn profile(&self) -> &Path {
        &self.profile
    }
    pub(crate) fn profile_identity(&self) -> (u64, u64) {
        (self.profile_device, self.profile_inode)
    }

    pub(crate) fn gateway_identity(&self) -> Option<(u64, u64)> {
        self.gateway()
            .map(|gateway| (gateway.device, gateway.inode))
    }

    pub(crate) fn gateway(&self) -> Option<&ConfiguredGateway> {
        match &self.kind {
            InferenceRouteKind::Gateway(config) => Some(config),
            _ => None,
        }
    }

    pub(crate) fn verify_profile(&self, forbidden: &[&Path]) -> Result<(), SupervisorError> {
        let overlap = |candidate: &Path| {
            forbidden
                .iter()
                .any(|path| candidate.starts_with(path) || path.starts_with(candidate))
        };
        if overlap(&self.profile) {
            return Err(SupervisorError::UnsafeWorkspace);
        }
        let metadata = crate::inference_egress::private_parent(&self.profile)
            .map_err(|_| SupervisorError::UnsafeWorkspace)?;
        if (metadata.dev(), metadata.ino()) != (self.profile_device, self.profile_inode) {
            return Err(SupervisorError::UnsafeWorkspace);
        }
        match &self.kind {
            InferenceRouteKind::Named(egress)
                if egress.network == self.network && egress.provider == self.provider =>
            {
                Ok(())
            }
            InferenceRouteKind::Gateway(config)
                if self.network == "none" && config.policy.provider() == self.provider =>
            {
                if overlap(&config.parent)
                    || self.profile.starts_with(&config.parent)
                    || config.parent.starts_with(&self.profile)
                    || self.profile_identity() == (config.device, config.inode)
                {
                    return Err(SupervisorError::UnsafeWorkspace);
                }
                let parent = crate::inference_egress::private_parent(&config.parent)
                    .map_err(|_| SupervisorError::UnsafeWorkspace)?;
                if (parent.dev(), parent.ino()) != (config.device, config.inode) {
                    return Err(SupervisorError::UnsafeWorkspace);
                }
                Ok(())
            }
            _ => Err(SupervisorError::InvalidConfiguration),
        }
    }

    #[cfg(test)]
    pub(crate) fn synthetic_fixture(
        provider: Provider,
        network: &str,
        profile: &Path,
    ) -> Result<Self, SupervisorError> {
        Self::new(
            network,
            profile,
            VerifiedInferenceEgress {
                network: network.to_owned(),
                provider,
            },
        )
    }
}

/// One operator-named provider route. Constructing it performs only
/// syntactic checks and grants no stage, prompt access or publish authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveProviderRoute {
    provider: Provider,
    network: String,
    boundary: Option<CredentialBoundary>,
}

impl LiveProviderRoute {
    /// `network` must be an existing operator-created Docker network that
    /// reaches only the route's credential boundary.
    pub fn new(provider: Provider, network: &str) -> Result<Self, SupervisorError> {
        if !has_live_launcher(provider) || !valid_network_name(network) {
            return Err(SupervisorError::InvalidConfiguration);
        }
        Ok(Self {
            provider,
            network: network.to_owned(),
            boundary: None,
        })
    }

    pub fn provider(&self) -> Provider {
        self.provider
    }

    pub(super) fn network(&self) -> &str {
        &self.network
    }

    /// Local, non-network check that the route has an independent credential
    /// boundary. With no boundary implementation this always refuses.
    pub fn require_boundary(&self) -> Result<(), SupervisorError> {
        match self.boundary {
            Some(boundary) => match boundary {},
            None => Err(SupervisorError::CredentialBoundaryUnavailable),
        }
    }
}

fn has_live_launcher(provider: Provider) -> bool {
    // No live DeepSeek launcher exists; its route stays unavailable.
    matches!(provider, Provider::Codex | Provider::Claude)
}

fn valid_network_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_NETWORK_NAME
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
        && !RESERVED_NETWORKS
            .iter()
            .any(|reserved| name.eq_ignore_ascii_case(reserved))
}

/// The live launcher mode for a stage contract selected by
/// `offline_dispatch_spec`. Only Codex Plan, Codex Implement/repair and
/// Claude Review have live launchers.
pub(super) fn live_mode(spec: &OfflineProbeSpec) -> Result<&'static str, SupervisorError> {
    if spec.mode == CODEX_PLAN_PROBE.mode {
        Ok("live-codex-plan-worker")
    } else if spec.mode == CODEX_IMPLEMENT_ARTIFACT_PROBE.mode {
        Ok("live-codex-implement-worker")
    } else if spec.mode == CLAUDE_REVIEW_PROBE.mode {
        Ok("live-claude-review-worker")
    } else {
        Err(SupervisorError::InvalidConfiguration)
    }
}

/// Stopped provider output from a live route. The bytes are untrusted and
/// private; the Engine parses them with the prepared protocol and records
/// usage. `staged` is tree evidence only, retained in the private supervisor
/// directory until the caller commits, verifies or removes it.
pub struct LiveProviderOutput {
    pub stdout: Vec<u8>,
    pub final_message: Option<Vec<u8>>,
    pub staged: Option<StagedArtifacts>,
}

/// Runs only after the worker container is stopped and removed and its exit
/// code was zero. It never inspects provider usage, so an overrun reaches the
/// Engine, which records it and pauses the task.
pub(super) fn collect_live_output(
    probe: &OfflineProbe,
    bytes: Vec<u8>,
    source: &SourceSnapshot,
    operation_id: uuid::Uuid,
    staging: &Path,
    workspace: &Path,
) -> Result<LiveProviderOutput, SupervisorError> {
    if probe.live.is_none() {
        return Err(SupervisorError::InvalidConfiguration);
    }
    let (stdout, final_message) = match probe.spec.protocol {
        ProviderProtocol::Codex => {
            let output = codex_plan_worker::decode_output(&bytes)
                .map_err(|_| SupervisorError::OutputInvalid)?;
            (
                output.stdout.to_vec(),
                output.final_message.map(<[u8]>::to_vec),
            )
        }
        ProviderProtocol::Claude => (bytes, None),
        ProviderProtocol::DeepSeekHarness => return Err(SupervisorError::InvalidConfiguration),
    };
    let staged = if probe.spec.stage == AgentStage::Implement {
        Some(
            stage_stopped_worktree(source, operation_id, staging, workspace, |manifest| {
                if manifest
                    .entries
                    .iter()
                    .any(|entry| entry.change != ArtifactChange::Unchanged)
                {
                    Ok(())
                } else {
                    Err(ArtifactError::InvalidTree)
                }
            })
            .map_err(|_| SupervisorError::OutputInvalid)?,
        )
    } else {
        None
    };
    Ok(LiveProviderOutput {
        stdout,
        final_message,
        staged,
    })
}

#[cfg(test)]
mod tests {
    use super::{LiveProviderRoute, live_mode, valid_network_name};
    use crate::{
        agent::Provider,
        supervisor::{
            CLAUDE_REVIEW_PROBE, CODEX_IMPLEMENT_ARTIFACT_PROBE, CODEX_IMPLEMENT_PROBE,
            CODEX_PLAN_PROBE, DEEPSEEK_PLAN_PROBE, SupervisorError,
        },
    };

    #[test]
    fn route_requires_a_dedicated_network() {
        for network in [
            "none", "host", "bridge", "default", "HOST", "", "-net", "a/b", "a:b",
        ] {
            assert!(!valid_network_name(network), "{network}");
            assert_eq!(
                LiveProviderRoute::new(Provider::Claude, network),
                Err(SupervisorError::InvalidConfiguration)
            );
        }
        assert!(valid_network_name("mipsorcu-provider-egress"));
        assert!(!valid_network_name(&"a".repeat(65)));
        assert_eq!(
            LiveProviderRoute::new(Provider::DeepSeekHarness, "egress"),
            Err(SupervisorError::InvalidConfiguration)
        );
        let route = LiveProviderRoute::new(Provider::Codex, "egress").unwrap();
        assert_eq!(route.provider(), Provider::Codex);
        assert_eq!(route.network(), "egress");
    }

    #[test]
    fn every_route_is_closed_without_a_credential_boundary() {
        for provider in [Provider::Codex, Provider::Claude] {
            assert_eq!(
                LiveProviderRoute::new(provider, "egress")
                    .unwrap()
                    .require_boundary(),
                Err(SupervisorError::CredentialBoundaryUnavailable)
            );
        }
    }

    #[test]
    fn only_the_three_stage_contracts_have_live_launchers() {
        assert_eq!(live_mode(&CODEX_PLAN_PROBE), Ok("live-codex-plan-worker"));
        assert_eq!(
            live_mode(&CODEX_IMPLEMENT_ARTIFACT_PROBE),
            Ok("live-codex-implement-worker")
        );
        assert_eq!(
            live_mode(&CLAUDE_REVIEW_PROBE),
            Ok("live-claude-review-worker")
        );
        for spec in [CODEX_IMPLEMENT_PROBE, DEEPSEEK_PLAN_PROBE] {
            assert_eq!(live_mode(&spec), Err(SupervisorError::InvalidConfiguration));
        }
    }
}
