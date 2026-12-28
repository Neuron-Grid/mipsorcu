use std::{env, ffi::OsString, num::NonZeroU64, path::PathBuf, process::ExitCode, time::Duration};

use mipsorcu_orchestrator::{
    github::{GitHubAdapter, GitHubError},
    github_evidence::prepare_task_registration,
    mock,
    policy::PolicyBundle,
    postgres::TaskStore,
};
use uuid::Uuid;

#[tokio::main]
async fn main() -> ExitCode {
    let result = match utf8_args(env::args_os().skip(1)) {
        Ok(args) => run(args).await,
        Err(message) => Err(message.to_owned()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn utf8_args(args: impl IntoIterator<Item = OsString>) -> Result<Vec<String>, &'static str> {
    args.into_iter()
        .map(|arg| {
            arg.into_string()
                .map_err(|_| "arguments must be valid UTF-8")
        })
        .collect()
}

async fn run(args: Vec<String>) -> Result<(), String> {
    match args.as_slice() {
        [] => {
            print_help();
            Ok(())
        }
        [arg] if arg == "--help" || arg == "help" => {
            print_help();
            Ok(())
        }
        [arg] if arg == "demo" => mock::run_demo().await,
        #[cfg(target_os = "linux")]
        [mode, identifier] if mode == "native-tool-free-claude-review-channel" => {
            mipsorcu_orchestrator::native_claude_channel_worker::run(identifier)
                .await
                .map_err(str::to_owned)
        }
        #[cfg(target_os = "linux")]
        [mode, identifier] if mode == "native-tool-free-codex-plan-channel" => {
            mipsorcu_orchestrator::native_claude_channel_worker::run_plan(identifier)
                .await
                .map_err(str::to_owned)
        }
        #[cfg(target_os = "linux")]
        [mode, identifier] if mode == "native-tool-free-codex-inference-channel" => {
            mipsorcu_orchestrator::native_claude_channel_worker::run_patch_inference(identifier)
                .await
                .map_err(str::to_owned)
        }
        #[cfg(target_os = "linux")]
        [mode, identifier]
            if matches!(mode.as_str(), "offline-codex-plan-worker" | "offline-codex-implement-worker" | "offline-codex-implement-artifact-worker" | "offline-claude-review-worker" | "live-codex-plan-worker" | "live-codex-implement-worker" | "live-claude-review-worker" | "live-tool-free-codex-inference-worker" | "live-tool-free-codex-plan-worker" | "live-tool-free-claude-review-worker") =>
        {
            let run = match mode.as_str() {
                "offline-codex-plan-worker" => mipsorcu_orchestrator::codex_plan_worker::run,
                "offline-codex-implement-worker" => mipsorcu_orchestrator::codex_plan_worker::run_implement,
                "offline-codex-implement-artifact-worker" => mipsorcu_orchestrator::codex_plan_worker::run_implement_artifact,
                "live-tool-free-codex-inference-worker" => mipsorcu_orchestrator::codex_plan_worker::run_tool_free_inference,
                "live-tool-free-codex-plan-worker" => mipsorcu_orchestrator::codex_plan_worker::run_tool_free_plan,
                "live-tool-free-claude-review-worker" => mipsorcu_orchestrator::claude_review_worker::run_tool_free_review,
                "live-codex-plan-worker" => mipsorcu_orchestrator::codex_plan_worker::run_live,
                "live-codex-implement-worker" => mipsorcu_orchestrator::codex_plan_worker::run_live_implement,
                "live-claude-review-worker" => mipsorcu_orchestrator::claude_review_worker::run_live,
                _ => mipsorcu_orchestrator::claude_review_worker::run,
            };
            let identifier = identifier.clone();
            tokio::task::spawn_blocking(move || run(&identifier))
                .await
                .map_err(|_| "offline provider worker stopped unexpectedly".to_owned())?
                .map_err(str::to_owned)
        }
        #[cfg(target_os = "linux")]
        [mode, task_id, operation_id, expected_digest] if mode == "native-offline-apply-patch-file-worker" => {
            mipsorcu_orchestrator::patch_apply_worker::run_native_file(task_id, operation_id, expected_digest)
                .await
                .map_err(str::to_owned)
        }
        #[cfg(target_os = "linux")]
        [mode, task_id, operation_id, expected_digest] if mode == "offline-apply-patch-worker" => {
            mipsorcu_orchestrator::patch_apply_worker::run(task_id, operation_id, expected_digest)
                .await
                .map_err(str::to_owned)
        }
        #[cfg(target_os = "linux")]
        [mode] if mode == "offline-deepseek-plan-worker" => {
            tokio::task::spawn_blocking(mipsorcu_orchestrator::deepseek_plan_worker::run)
                .await
                .map_err(|_| "offline provider worker stopped unexpectedly".to_owned())?
                .map_err(str::to_owned)
        }
        #[cfg(target_os = "linux")]
        [mode, port] if mode == "offline-experiential-plan-transport" => {
            let port = port
                .parse::<std::num::NonZeroU16>()
                .map_err(|_| "invalid loopback fixture port".to_owned())?;
            mipsorcu_orchestrator::experiential_plan_transport::run_offline_plan_probe(port)
                .await
                .map_err(str::to_owned)
        }
        [command, task_id] if command == "status" => status(task_id).await,
        [command, policy_path, issue_number, task_id] if command == "enqueue" => {
            enqueue(policy_path, issue_number, task_id).await
        }
        [command, ..] if command == "enqueue" => {
            Err("usage: enqueue <policy-file> <issue-number> <task-uuid>".into())
        }
        [command, policy_path, issue_number, operation_id, expected_branch, expected_head_sha]
            if command == "observe-candidate" =>
        {
            let args = CandidateArgs::parse(
                policy_path,
                issue_number,
                operation_id,
                expected_branch,
                expected_head_sha,
            )?;
            observe_candidate(args).await
        }
        [command, policy_path, ruleset_id, merge_app_id]
            if command == "observe-merge-boundary" =>
        {
            let args = MergeBoundaryArgs::parse(policy_path, ruleset_id, merge_app_id)?;
            observe_merge_boundary(args).await
        }
        #[cfg(unix)]
        [command, executable, profile]
            if matches!(command.as_str(), "observe-codex-account" | "assess-codex-quota" | "observe-claude-account") =>
        {
            observe_cli_account(command, executable.as_ref(), profile.as_ref()).await
        }
        #[cfg(target_os = "macos")]
        [command, executable, profile] if command == "observe-claude-default-account" => {
            observe_cli_account(command, executable.as_ref(), profile.as_ref()).await
        }
        [command, expected_model] if command == "observe-experiential-account" => {
            observe_experiential(expected_model, None).await
        }
        [command, expected_model, route_id] if command == "observe-experiential-route" => {
            observe_experiential(expected_model, Some(route_id)).await
        }
        [command, args @ ..] if matches!(command.as_str(), "compile-candidate" | "check-candidate-rust") => {
            check_candidate(command, args).await
        }
        [command] if command == "observe-candidate" => Err(
            "usage: observe-candidate <policy-file> <issue-number> <operation-uuid> <expected-branch> <expected-head-sha>".into(),
        ),
        [command, ..] if command == "observe-merge-boundary" => Err(
            "usage: observe-merge-boundary <policy-file> <ruleset-id> <merge-app-id>".into(),
        ),
        #[cfg(unix)]
        [command, ..] if matches!(command.as_str(), "observe-codex-account" | "assess-codex-quota" | "observe-claude-account") => Err(
            format!("usage: {command} <absolute-native-cli> <absolute-private-profile>"),
        ),
        #[cfg(target_os = "macos")]
        [command, ..] if command == "observe-claude-default-account" => Err(
            "usage: observe-claude-default-account <absolute-native-cli> <absolute-private-profile>".into(),
        ),
        [command, ..] if command == "observe-experiential-account" => Err(
            "usage: observe-experiential-account <expected-model-slug>".into(),
        ),
        [command, ..] if command == "observe-experiential-route" => Err(
            "usage: observe-experiential-route <expected-model-slug> <route-id>".into(),
        ),
        #[cfg(target_os = "linux")]
        [command, policy_path, registry_path, digest] if command == "check-disclosure-registry" => {
            check_disclosure_registry(policy_path, registry_path, digest).await
        }
        #[cfg(target_os = "linux")]
        [command, ..] if command == "check-disclosure-registry" => Err(
            "usage: check-disclosure-registry <policy-file> <absolute-private-registry-file> <sha3-256>".into(),
        ),
        #[cfg(target_os = "linux")]
        [command, request_path, digest] if matches!(command.as_str(), "check-native-target-observation-request" | "observe-native-target") => {
            check_native_target_observation(request_path,digest,command=="observe-native-target").await
        }
        #[cfg(target_os = "linux")]
        [command, ..] if matches!(command.as_str(), "check-native-target-observation-request" | "observe-native-target") => Err(format!("usage: {command} <private-target-observation-request> <request-sha3>")),
        #[cfg(target_os = "linux")]
        [command, enrollment_path, digest] if command == "render-native-nts-spki-table" => {
            render_native_nts_spki_table(enrollment_path, digest).await
        }
        #[cfg(target_os = "linux")]
        [command, ..] if command == "render-native-nts-spki-table" => Err(
            "usage: render-native-nts-spki-table <private-enrollment-file> <enrollment-sha3>".into(),
        ),
        #[cfg(target_os = "linux")]
        [command, policy_path, pins_path, digest, task_id] if command == "check-native-runtime-pins" => {
            check_native_runtime_pins(policy_path, pins_path, digest, task_id).await
        }
        #[cfg(target_os = "linux")]
        [command, ..] if command == "check-native-runtime-pins" => Err(
            "usage: check-native-runtime-pins <private-policy-file> <private-pin-file> <sha3-256> <task-uuid>".into(),
        ),
        #[cfg(target_os = "linux")]
        [command, policy_path, runtime_path, runtime_digest, task_path, task_digest, task_id]
            if command == "check-native-task-pins" =>
        {
            check_native_task_pins(policy_path, runtime_path, runtime_digest, task_path, task_digest, task_id).await
        }
        #[cfg(target_os = "linux")]
        [command, ..] if command == "check-native-task-pins" => Err(
            "usage: check-native-task-pins <private-policy-file> <private-runtime-pin-file> <runtime-sha3> <private-task-pin-file> <task-sha3> <task-uuid>".into(),
        ),
        #[cfg(target_os = "linux")]
        [command, policy_path, runtime_path, runtime_digest, task_path, task_digest, layout_path, layout_digest, task_id]
            if matches!(command.as_str(), "check-native-layout-pins" | "check-native-live-pins") =>
        {
            check_native_layout_pins([policy_path, runtime_path, runtime_digest, task_path, task_digest, layout_path, layout_digest, task_id],command == "check-native-live-pins").await
        }
        #[cfg(target_os = "linux")]
        [command, ..] if matches!(command.as_str(), "check-native-layout-pins" | "check-native-live-pins") => Err(
            format!("usage: {command} <private-policy-file> <private-runtime-pin-file> <runtime-sha3> <private-task-pin-file> <task-sha3> <private-layout-pin-file> <layout-sha3> <task-uuid>"),
        ),
        #[cfg(target_os = "linux")]
        [command, policy_path, runtime_path, runtime_digest, task_path, task_digest, layout_path, layout_digest, task_id, intent_path, intent_digest, qualification_digest, mode]
            if command == "check-native-run-intent" =>
        {
            check_native_run_intent(
                [policy_path, runtime_path, runtime_digest, task_path, task_digest, layout_path, layout_digest, task_id],
                intent_path, intent_digest, qualification_digest, mode,
            ).await
        }
        #[cfg(target_os = "linux")]
        [command, ..] if command == "check-native-run-intent" => Err(
            "usage: check-native-run-intent <private-policy-file> <private-runtime-pin-file> <runtime-sha3> <private-task-pin-file> <task-sha3> <private-layout-pin-file> <layout-sha3> <task-uuid> <private-intent-file> <intent-sha3> <expected-qualification-sha3> <run|resume>".into(),
        ),
        #[cfg(target_os = "linux")]
        [command, policy_path, runtime_path, runtime_digest, task_path, task_digest, layout_path, layout_digest, task_id, record_path, record_digest, evidence_pins_path, evidence_pins_digest]
            if command == "check-native-qualification-record" =>
        {
            check_native_qualification_record(
                [policy_path, runtime_path, runtime_digest, task_path, task_digest, layout_path, layout_digest, task_id],
                record_path, record_digest, evidence_pins_path, evidence_pins_digest,
            ).await
        }
        #[cfg(target_os = "linux")]
        [command, ..] if command == "check-native-qualification-record" => Err(
            "usage: check-native-qualification-record <private-policy-file> <private-runtime-pin-file> <runtime-sha3> <private-task-pin-file> <task-sha3> <private-layout-pin-file> <layout-sha3> <task-uuid> <private-record-file> <record-sha3> <private-expected-evidence-pins-file> <pins-sha3>".into(),
        ),

        #[cfg(target_os = "linux")]
        [command, policy_path, runtime_path, runtime_digest, task_path, task_digest, layout_path, layout_digest, task_id, intent_path, intent_digest, qualification_digest, mode, anchor_path, anchor_digest, clock_authority_digest]
            if matches!(command.as_str(), "check-native-clock-statement" | "check-native-clock-window") =>
        {
            check_native_clock_statement(
                [policy_path, runtime_path, runtime_digest, task_path, task_digest, layout_path, layout_digest, task_id],
                [intent_path, intent_digest, qualification_digest, mode, anchor_path, anchor_digest, clock_authority_digest],
                command == "check-native-clock-window", None, None,
            ).await
        }
        #[cfg(target_os = "linux")]
        [command, policy_path, runtime_path, runtime_digest, task_path, task_digest, layout_path, layout_digest, task_id, intent_path, intent_digest, qualification_digest, mode, anchor_path, anchor_digest, clock_authority_digest, quorum_path, quorum_digest]
            if command == "check-native-clock-quorum-claims" =>
        {
            check_native_clock_statement(
                [policy_path, runtime_path, runtime_digest, task_path, task_digest, layout_path, layout_digest, task_id],
                [intent_path, intent_digest, qualification_digest, mode, anchor_path, anchor_digest, clock_authority_digest],
                false, Some((quorum_path,quorum_digest)), None,
            ).await
        }
        #[cfg(target_os = "linux")]
        [command, policy_path, runtime_path, runtime_digest, task_path, task_digest, layout_path, layout_digest, task_id, intent_path, intent_digest, qualification_digest, mode, anchor_path, anchor_digest, clock_authority_digest, quorum_path, quorum_digest, evidence_path, evidence_digest]
            if command == "check-native-clock-quorum-packet-evidence" =>
        {
            check_native_clock_statement(
                [policy_path, runtime_path, runtime_digest, task_path, task_digest, layout_path, layout_digest, task_id],
                [intent_path, intent_digest, qualification_digest, mode, anchor_path, anchor_digest, clock_authority_digest],
                false, Some((quorum_path,quorum_digest)), Some((evidence_path,evidence_digest)),
            ).await
        }
        #[cfg(target_os = "linux")]
        [command, ..] if command == "check-native-clock-quorum-packet-evidence" => Err(
            "usage: check-native-clock-quorum-packet-evidence <same arguments as check-native-clock-quorum-claims> <private-packet-evidence-file> <evidence-sha3>".into(),
        ),
        #[cfg(target_os = "linux")]
        [command, ..] if command == "check-native-clock-quorum-claims" => Err(
            "usage: check-native-clock-quorum-claims <same arguments as check-native-clock-statement> <private-quorum-file> <quorum-sha3>".into(),
        ),
        #[cfg(target_os = "linux")]
        [command, ..] if matches!(command.as_str(), "check-native-clock-statement" | "check-native-clock-window") => Err(
            format!("usage: {command} <private-policy-file> <private-runtime-pin-file> <runtime-sha3> <private-task-pin-file> <task-sha3> <private-layout-pin-file> <layout-sha3> <task-uuid> <private-intent-file> <intent-sha3> <expected-qualification-sha3> <run|resume> <private-clock-anchor-file> <anchor-sha3> <expected-clock-authority-sha3>"),
        ),

        #[cfg(target_os = "linux")]
        [command, policy_path, runtime_path, runtime_digest, task_path, task_digest, layout_path, layout_digest, task_id, manifest_path, manifest_digest, mode]
            if matches!(command.as_str(), "check-native-static-preflight" | "check-native-static-preflight-window" | "check-native-static-preflight-live") =>
        {
            check_native_static_preflight(
                [policy_path, runtime_path, runtime_digest, task_path, task_digest, layout_path, layout_digest, task_id],
                manifest_path, manifest_digest, mode, match command.as_str() {
                    "check-native-static-preflight-window" => StaticPreflightObservation::ClockWindow,
                    "check-native-static-preflight-live" => StaticPreflightObservation::LiveTarget,
                    _ => StaticPreflightObservation::StaticOnly,
                },
            ).await
        }
        #[cfg(target_os = "linux")]
        [command, ..] if matches!(command.as_str(), "check-native-static-preflight" | "check-native-static-preflight-window" | "check-native-static-preflight-live") => Err(
            format!("usage: {command} <private-policy-file> <private-runtime-pin-file> <runtime-sha3> <private-task-pin-file> <task-sha3> <private-layout-pin-file> <layout-sha3> <task-uuid> <private-static-preflight-file> <manifest-sha3> <run|resume>"),
        ),
        [command, policy_path, task_id] if matches!(command.as_str(), "run" | "resume") => {
            run_or_resume(command, policy_path, task_id).await
        }
        [command, ..] if matches!(command.as_str(), "run" | "resume") => {
            Err(format!("usage: {command} <policy-file> <task-uuid>"))
        }
        _ => Err("unsupported command; run `mipsorcu-orchestrator --help`".into()),
    }
}

const CANDIDATE_CHECK_ARGS: &str = "<policy-file> <supervisor-state-dir> <docker-socket> <image@sha256> <repository> <staging-parent> <parent-snapshot-parent> <candidate-snapshot-parent> <workspace>";

fn print_help() {
    println!(
        "mipsorcu-orchestrator\n\nUsage:\n  mipsorcu-orchestrator --help\n  mipsorcu-orchestrator demo\n  mipsorcu-orchestrator status <task-uuid>\n  mipsorcu-orchestrator enqueue <policy-file> <issue-number> <task-uuid>\n  mipsorcu-orchestrator observe-candidate <policy-file> <issue-number> <operation-uuid> <expected-branch> <expected-head-sha>\n  mipsorcu-orchestrator observe-merge-boundary <policy-file> <ruleset-id> <merge-app-id>\n  mipsorcu-orchestrator compile-candidate {CANDIDATE_CHECK_ARGS}\n  mipsorcu-orchestrator check-candidate-rust {CANDIDATE_CHECK_ARGS}\n\nCommands:\n  demo          Run the mock-only crash/replay/resume flow through simulated merge to COMPLETED.\n  status <id>   Show an explicitly unverified PostgreSQL task snapshot.\n  enqueue       Register an open Issue after comparing develop to the operator policy. Use the same task UUID on retries. Requires ORCHESTRATOR_GITHUB_TOKEN and ORCHESTRATOR_DATABASE_URL.\n  observe-candidate  Read-only candidate lookup using an operator-controlled policy file and ORCHESTRATOR_GITHUB_TOKEN. Protect the policy file and choose its path as the operator; the loader does not verify ownership or access permissions. This reports an observation only, not verified CI or approvals and not authorization for operation completion, retry, or merge.\n  observe-merge-boundary  Read ruleset configuration from GitHub using ORCHESTRATOR_GITHUB_TOKEN. Requires visibility to the ruleset bypass actors. Reports configuration only.\n  compile-candidate  Run the fixed offline Cargo compile check for a registered candidate on Linux. Requires operator policy and ORCHESTRATOR_DATABASE_URL.\n  check-candidate-rust  Run the fixed offline format, Clippy, and tests for the root and orchestrator packages for a registered candidate on Linux. Requires the same policy and database settings and a pinned image with Rust 1.95.0, rustfmt, Clippy, and Git with --no-lazy-fetch.\n  run/resume <policy-file> <task-uuid>  Fail-closed preflight only: checks the task UUID, the operator policy and every provider route before any credential, database, GitHub or provider access. No route is authorized in this build, so both commands stop before setup.\n\nCandidate checks report local evidence only. The demo uses in-memory state and does not call PostgreSQL, GitHub, Git, the filesystem, or a model. Its merge is simulated and does not change a repository. status reads ORCHESTRATOR_DATABASE_URL from the environment."
    );
    #[cfg(target_os = "linux")]
    println!(
        "\n  check-disclosure-registry <policy-file> <absolute-private-registry-file> <sha3-256>  Validate a locally pinned operator disclosure registry without accessing the database, GitHub, credentials or a provider. This is not an execution permit.\n  check-native-runtime-pins <private-policy-file> <private-pin-file> <sha3-256> <task-uuid>  Check the independent five-role OCI and seccomp pins. No daemon, credentials, provider or execution authorization.\n  check-native-task-pins <private-policy-file> <private-runtime-pin-file> <runtime-sha3> <private-task-pin-file> <task-sha3> <task-uuid>  Check matching task-specific source and issue disclosure pins and private gateway/profile boundaries. No gateway start, credentials, daemon, or execution authorization.\n  check-native-layout-pins <private-policy-file> <private-runtime-pin-file> <runtime-sha3> <private-task-pin-file> <task-sha3> <private-layout-pin-file> <layout-sha3> <task-uuid>  Check the three independent manifests and existing private Engine roots. No runtime qualification, DB, credentials, gateway, or execution authorization.\n  check-native-live-pins <private-policy-file> <private-runtime-pin-file> <runtime-sha3> <private-task-pin-file> <task-sha3> <private-layout-pin-file> <layout-sha3> <task-uuid>  Explicit bounded read-only local target/image observations and native composition inputs. No pulls, creates, starts, runtime qualification, DB, credentials, gateway, or execution authorization."
    );
    #[cfg(target_os = "linux")]
    println!(
        "  render-native-nts-spki-table <private-enrollment-file> <enrollment-sha3>  Render a deterministic C build table from independently pinned peer enrollment. No build execution, network, credentials or execution authorization."
    );
    #[cfg(target_os = "linux")]
    println!(
        "  check-native-target-observation-request <private-target-observation-request> <request-sha3>  Match an independent target request only; no daemon observation.\n  observe-native-target <same arguments>  Explicit read-only daemon metadata observation in a separately provisioned fresh private work root (CLI-local files may be created). Reports the target and rootless observation digests only; no namespace existence, runtime qualification, credentials, or execution authorization."
    );
    #[cfg(target_os = "linux")]
    println!(
        "  check-native-run-intent <private-policy-file> <private-runtime-pin-file> <runtime-sha3> <private-task-pin-file> <task-sha3> <private-layout-pin-file> <layout-sha3> <task-uuid> <private-intent-file> <intent-sha3> <expected-qualification-sha3> <run|resume>  Check the separately pinned local intent, disclosure/layout boundaries and observed clock window. Does not verify runtime qualification or trusted UTC, contact a daemon, use credentials, or authorize execution."
    );
    #[cfg(target_os = "linux")]
    println!(
        "  check-native-qualification-record <private-policy-file> <private-runtime-pin-file> <runtime-sha3> <private-task-pin-file> <task-sha3> <private-layout-pin-file> <layout-sha3> <task-uuid> <private-record-file> <record-sha3> <private-expected-evidence-pins-file> <pins-sha3>  Check independently pinned qualification claims and the operator file boundaries only. Does not authenticate evidence, qualify the runtime or authorize execution."
    );
    #[cfg(target_os = "linux")]
    println!(
        "  check-native-clock-statement <...layout pins...> <private-intent-file> <intent-sha3> <expected-qualification-sha3> <run|resume> <private-clock-anchor-file> <anchor-sha3> <expected-clock-authority-sha3>  Match the separate private clock statement to the exact intent with no wall clock, network or daemon.\n  check-native-clock-window <same arguments>  Additionally check the local boot/time namespace and conservative monotonic window for the full policy runtime. Neither command authenticates the clock authority, establishes trusted UTC or authorizes execution.\n  check-native-clock-quorum-claims <same arguments as check-native-clock-statement> <private-quorum-file> <quorum-sha3>  Match independently pinned three-source time claims to the exact original clock anchor's conservative arithmetic. No packet authentication, trusted UTC, local clock, network, or execution authorization.\n  check-native-clock-quorum-packet-evidence <same arguments as check-native-clock-quorum-claims> <private-packet-evidence-file> <evidence-sha3>  Additionally bind exact independently pinned opaque packet bytes and raw key/nonce hashes. No Roughtime tag/signature/nonce authentication, local clock or execution authorization."
    );
    #[cfg(target_os = "linux")]
    println!(
        "  check-native-static-preflight <private-policy-file> <private-runtime-pin-file> <runtime-sha3> <private-task-pin-file> <task-sha3> <private-layout-pin-file> <layout-sha3> <task-uuid> <private-static-preflight-file> <manifest-sha3> <run|resume>  Match qualification claims, separately pinned intent and clock statement in one immutable local context.\n  check-native-static-preflight-window <same arguments>  Additionally check the local monotonic clock window.\n  check-native-static-preflight-live <same arguments>  Additionally observe the pinned local target/images and operator path views, read-only, without opening credentials or a gateway. None authenticates evidence or authority, qualifies the runtime, or authorizes execution."
    );
    #[cfg(unix)]
    println!(
        "\nAccount observations (no inference)\n  mipsorcu-orchestrator observe-codex-account <absolute-native-cli> <absolute-private-profile>\n  mipsorcu-orchestrator assess-codex-quota <absolute-native-cli> <absolute-private-profile>\n  mipsorcu-orchestrator observe-claude-account <absolute-native-cli> <absolute-private-profile>"
    );
    #[cfg(target_os = "macos")]
    println!(
        "  mipsorcu-orchestrator observe-claude-default-account <absolute-native-cli> <absolute-private-profile> (read-only existing macOS default profile)"
    );
    println!(
        "  mipsorcu-orchestrator observe-experiential-account <expected-model-slug>\n  mipsorcu-orchestrator observe-experiential-route <expected-model-slug> <route-id>\n  Experiential Labs observations use ORCHESTRATOR_EXPERIENTIAL_TOKEN. The account command reads balance and allowance. The route command also reads the key's spend cap and the specified deployment."
    );
}

#[cfg(unix)]
async fn observe_cli_account(
    command: &str,
    executable: &std::path::Path,
    profile: &std::path::Path,
) -> Result<(), String> {
    use mipsorcu_orchestrator::provider_account;

    match command {
        "observe-codex-account" | "assess-codex-quota" => {
            let observation = provider_account::observe_codex_account(executable, profile)
                .await
                .map_err(|error| format!("Codex account observation failed ({error:?})"))?;
            if command == "assess-codex-quota" {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| "system clock unavailable".to_owned())?
                    .as_secs();
                print_account_observation(&serde_json::json!({
                    "observation": observation,
                    "assessment": observation.assess_subscription_quota(now),
                    "execution_authorized": false,
                }))
            } else {
                print_account_observation(&observation)
            }
        }
        "observe-claude-account" => {
            provider_account::observe_claude_account(executable, profile)
                .await
                .map_err(|error| format!("Claude account observation failed ({error:?})"))?;
            print_account_observation(&serde_json::json!({
                "auth_method": "claude.ai",
                "remaining_quota": null,
            }))
        }
        #[cfg(target_os = "macos")]
        "observe-claude-default-account" => {
            provider_account::observe_claude_default_account(executable, profile)
                .await
                .map_err(|error| {
                    format!("Claude default account observation failed ({error:?})")
                })?;
            print_account_observation(&serde_json::json!({
                "auth_method": "claude.ai",
                "remaining_quota": null,
            }))
        }
        _ => Err("unsupported CLI account observation".into()),
    }
}

async fn observe_experiential(expected_model: &str, route_id: Option<&str>) -> Result<(), String> {
    use mipsorcu_orchestrator::experiential_account;

    let token = env::var("ORCHESTRATOR_EXPERIENTIAL_TOKEN")
        .map_err(|_| "ORCHESTRATOR_EXPERIENTIAL_TOKEN is required".to_owned())?;
    match route_id {
        Some(route_id) => {
            let observation =
                experiential_account::observe_experiential_route(&token, expected_model, route_id)
                    .await
                    .map_err(|error| error.to_string())?;
            print_account_observation(&observation)
        }
        None => {
            let observation =
                experiential_account::observe_experiential_account(&token, expected_model)
                    .await
                    .map_err(|error| error.to_string())?;
            print_account_observation(&observation)
        }
    }
}

fn print_account_observation(observation: &impl serde::Serialize) -> Result<(), String> {
    let json = serde_json::to_string(observation)
        .map_err(|_| "account observation could not be formatted".to_owned())?;
    println!("{json}");
    Ok(())
}

#[cfg(target_os = "linux")]
async fn check_candidate(command: &str, args: &[String]) -> Result<(), String> {
    use mipsorcu_orchestrator::{
        agent::Cancellation,
        engine::PostgresEngineStore,
        supervisor::{
            CandidateCheckProfile, RegisteredCandidateCompileConfig, run_registered_candidate_check,
        },
    };

    let [
        policy_file,
        state_directory,
        daemon_socket,
        image,
        repository,
        staging_directory,
        parent_snapshot_directory,
        candidate_snapshot_directory,
        workspace,
    ] = args
    else {
        return Err(format!("usage: {command} {CANDIDATE_CHECK_ARGS}"));
    };

    let policy_path = PathBuf::from(policy_file);
    let policy = tokio::task::spawn_blocking(move || PolicyBundle::load(&policy_path))
        .await
        .map_err(|_| "policy loader task failed".to_owned())?
        .map_err(|_| "could not load the operator policy file".to_owned())?;
    let database_url = env::var("ORCHESTRATOR_DATABASE_URL")
        .map_err(|_| "ORCHESTRATOR_DATABASE_URL is required".to_owned())?;
    let task_store =
        tokio::time::timeout(Duration::from_secs(30), TaskStore::connect(&database_url))
            .await
            .map_err(|_| "orchestrator database connection timed out".to_owned())?
            .map_err(|_| "could not connect to orchestrator database".to_owned())?;
    let store = PostgresEngineStore::new(task_store);
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| "could not register SIGTERM handler".to_owned())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|_| "could not register SIGINT handler".to_owned())?;
    let config = RegisteredCandidateCompileConfig {
        state_directory: PathBuf::from(state_directory),
        daemon_socket: PathBuf::from(daemon_socket),
        image: image.clone(),
        repository: PathBuf::from(repository),
        staging_directory: PathBuf::from(staging_directory),
        parent_snapshot_directory: PathBuf::from(parent_snapshot_directory),
        candidate_snapshot_directory: PathBuf::from(candidate_snapshot_directory),
        workspace: PathBuf::from(workspace),
    };
    let cancellation = Cancellation::default();
    let profile = match command {
        "compile-candidate" => CandidateCheckProfile::Compile,
        "check-candidate-rust" => CandidateCheckProfile::RustChecks,
        _ => return Err("invalid candidate check command".into()),
    };
    let operation = run_registered_candidate_check(
        config,
        store,
        policy.task_policy(),
        profile,
        cancellation.clone(),
    );
    tokio::pin!(operation);

    tokio::select! {
        result = &mut operation => return report_candidate_check(result),
        _ = sigint.recv() => {},
        _ = sigterm.recv() => {},
    }
    cancellation.cancel();
    report_candidate_check(operation.await)
}

#[cfg(target_os = "linux")]
fn report_candidate_check(
    result: Result<
        mipsorcu_orchestrator::supervisor::CandidateCheckObservation,
        mipsorcu_orchestrator::supervisor::SupervisorError,
    >,
) -> Result<(), String> {
    use mipsorcu_orchestrator::supervisor::{CandidateCheckProfile, CandidateCompileStatus};

    let outcome = result.map_err(|error| error.to_string())?;
    let status = outcome.status();
    let (label, failure) = match outcome.profile() {
        CandidateCheckProfile::Compile => ("compile_status", "candidate compile check failed"),
        CandidateCheckProfile::RustChecks => (
            "root_rust_checks_status",
            "candidate Rust package checks failed",
        ),
    };
    println!("{label}: {status:?}");
    println!("candidate_sha: {}", outcome.candidate_sha());
    println!("operation_id: {}", outcome.intent().operation_id);
    if status == CandidateCompileStatus::CargoFailed {
        return Err(failure.into());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
async fn check_candidate(command: &str, _args: &[String]) -> Result<(), String> {
    Err(format!("{command} requires Linux"))
}

struct CandidateArgs<'a> {
    policy_path: &'a str,
    issue_number: u64,
    operation_id: Uuid,
    expected_branch: &'a str,
    expected_head_sha: &'a str,
}

impl<'a> CandidateArgs<'a> {
    fn parse(
        policy_path: &'a str,
        issue_number: &str,
        operation_id: &str,
        expected_branch: &'a str,
        expected_head_sha: &'a str,
    ) -> Result<Self, String> {
        let issue_number = issue_number
            .parse::<u64>()
            .ok()
            .filter(|number| *number != 0)
            .ok_or_else(|| "issue number must be a positive integer".to_owned())?;
        let operation_id = Uuid::parse_str(operation_id)
            .ok()
            .filter(|id| !id.is_nil())
            .ok_or_else(|| "operation id must be a non-nil UUID".to_owned())?;

        Ok(Self {
            policy_path,
            issue_number,
            operation_id,
            expected_branch,
            expected_head_sha,
        })
    }
}

struct MergeBoundaryArgs<'a> {
    policy_path: &'a str,
    ruleset_id: NonZeroU64,
    merge_app_id: NonZeroU64,
}

impl<'a> MergeBoundaryArgs<'a> {
    fn parse(policy_path: &'a str, ruleset_id: &str, merge_app_id: &str) -> Result<Self, String> {
        let ruleset_id = ruleset_id
            .parse::<u64>()
            .ok()
            .and_then(NonZeroU64::new)
            .ok_or_else(|| "ruleset id must be a positive integer".to_owned())?;
        let merge_app_id = merge_app_id
            .parse::<u64>()
            .ok()
            .and_then(NonZeroU64::new)
            .ok_or_else(|| "merge app id must be a positive integer".to_owned())?;

        Ok(Self {
            policy_path,
            ruleset_id,
            merge_app_id,
        })
    }
}

async fn observe_merge_boundary(args: MergeBoundaryArgs<'_>) -> Result<(), String> {
    let (token, policy) = load_github_observation_context(args.policy_path).await?;
    let adapter = GitHubAdapter::new(policy.github_policy().clone(), &token)
        .map_err(|_| "merge boundary observation failed".to_owned())?;
    let observation = adapter.observe_merge_target_restriction(args.ruleset_id, args.merge_app_id);
    tokio::time::timeout(Duration::from_secs(30), observation)
        .await
        .map_err(|_| "merge boundary observation timed out".to_owned())?
        .map_err(|_| "merge boundary observation failed".to_owned())?;

    println!(
        "ruleset {} configuration matched for GitHub App ID {}. Credential ownership and server enforcement require separate verification",
        args.ruleset_id, args.merge_app_id
    );
    Ok(())
}

async fn observe_candidate(args: CandidateArgs<'_>) -> Result<(), String> {
    let (token, policy) = load_github_observation_context(args.policy_path).await?;
    let adapter =
        GitHubAdapter::new(policy.github_policy().clone(), &token).map_err(map_candidate_error)?;
    let request = adapter.observe_pull_request_candidate(
        args.issue_number,
        args.operation_id,
        &policy.task_policy().base_sha,
        args.expected_branch,
        args.expected_head_sha,
    );
    let candidate = tokio::time::timeout(Duration::from_secs(30), request)
        .await
        .map_err(|_| {
            "candidate observation timed out; operation completion, retry, and merge are not authorized"
                .to_owned()
        })?
        .map_err(map_candidate_error)?;

    println!("candidate_pull_request: #{candidate}");
    println!(
        "observation only: CI and approvals were not verified; this does not authorize operation completion, retry, or merge"
    );
    Ok(())
}

async fn load_github_observation_context(
    policy_path: &str,
) -> Result<(String, PolicyBundle), String> {
    let token = env::var("ORCHESTRATOR_GITHUB_TOKEN")
        .map_err(|_| "ORCHESTRATOR_GITHUB_TOKEN is required".to_owned())?;
    if token.trim().is_empty() {
        return Err("ORCHESTRATOR_GITHUB_TOKEN must not be empty".into());
    }
    let policy_path = PathBuf::from(policy_path);
    let policy = tokio::task::spawn_blocking(move || PolicyBundle::load(&policy_path))
        .await
        .map_err(|_| "policy loader task failed".to_owned())?
        .map_err(|_| "could not load the operator policy file".to_owned())?;
    Ok((token, policy))
}

/// Read-only diagnostic of the operator-supplied disclosure scope. This uses
/// a fixed policy/registry pair and an independently supplied expected hash.
#[cfg(target_os = "linux")]
async fn check_disclosure_registry(
    policy_path: &str,
    registry_path: &str,
    digest: &str,
) -> Result<(), String> {
    use mipsorcu_orchestrator::provider_task_input::{
        PinnedIssueDisclosures, decode_disclosure_hash,
    };

    let expected = decode_disclosure_hash(digest)
        .map_err(|_| "registry digest must be canonical lowercase SHA3-256 hex".to_owned())?;
    let policy_path = PathBuf::from(policy_path);
    let registry_path = PathBuf::from(registry_path);
    let result = tokio::task::spawn_blocking(move || {
        let bundle = PolicyBundle::load(&policy_path)
            .map_err(|_| "could not load the operator policy file".to_owned())?;
        PinnedIssueDisclosures::load_operator_file(&registry_path, expected, &bundle)
            .map_err(|_| "operator disclosure registry was refused".to_owned())
    })
    .await
    .map_err(|_| "registry loader task failed".to_owned())??;
    print_account_observation(
        &serde_json::json!({"entries": result.entry_count(), "execution_authorized": false}),
    )
}

#[cfg(target_os = "linux")]
async fn render_native_nts_spki_table(enrollment_path: &str, digest: &str) -> Result<(), String> {
    use mipsorcu_orchestrator::{
        native_nts_collector::PinnedNtsPeerEnrollment, provider_task_input::decode_disclosure_hash,
    };
    use std::io::Write as _;
    let expected = decode_disclosure_hash(digest)
        .map_err(|_| "NTS enrollment digest must be canonical lowercase SHA3-256 hex")?;
    if expected == [0; 32] {
        return Err("NTS enrollment digest must not be zero".into());
    }
    let path = PathBuf::from(enrollment_path);
    let table = tokio::task::spawn_blocking(move || {
        PinnedNtsPeerEnrollment::load_operator_file(&path, expected)
            .map(|enrollment| enrollment.render_spki_table())
            .map_err(|_| "NTS peer enrollment was refused".to_owned())
    })
    .await
    .map_err(|_| "NTS enrollment loader task failed".to_owned())??;
    std::io::stdout()
        .lock()
        .write_all(table.as_bytes())
        .map_err(|_| "could not write complete NTS SPKI table".to_owned())
}

#[cfg(target_os = "linux")]
async fn check_native_runtime_pins(
    policy_path: &str,
    pins_path: &str,
    digest: &str,
    task_id: &str,
) -> Result<(), String> {
    use mipsorcu_orchestrator::{
        native_runtime_pins::NativeRuntimePins, provider_task_input::decode_disclosure_hash,
    };
    let task_id = Uuid::parse_str(task_id)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == task_id)
        .ok_or("task id must be a canonical non-nil UUID")?;
    let expected = decode_disclosure_hash(digest)
        .map_err(|_| "native runtime pin digest must be canonical lowercase SHA3-256 hex")?;
    let policy_path = PathBuf::from(policy_path);
    let pins_path = PathBuf::from(pins_path);
    tokio::task::spawn_blocking(move || {
        let bundle = PolicyBundle::load_private_for_execution(&policy_path)
            .map_err(|_| "could not load the operator policy file".to_owned())?;
        let pins = NativeRuntimePins::load_operator_file(&pins_path, expected, &bundle, task_id)
            .map_err(|err| err.to_string())?;
        pins.verify_static_files().map_err(|err| err.to_string())
    })
    .await
    .map_err(|_| "native runtime pin loader task failed".to_owned())??;
    print_account_observation(&serde_json::json!({
        "static_oci_and_seccomp_pins_verified": true,
        "runtime_qualified": false,
        "execution_authorized": false
    }))
}

#[cfg(target_os = "linux")]
async fn check_native_task_pins(
    policy_path: &str,
    runtime_path: &str,
    runtime_digest: &str,
    task_path: &str,
    task_digest: &str,
    task_id: &str,
) -> Result<(), String> {
    use mipsorcu_orchestrator::{
        native_runtime_pins::NativeRuntimePins, native_task_pins::NativeTaskPins,
        provider_task_input::decode_disclosure_hash,
    };
    let task_id = Uuid::parse_str(task_id)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == task_id)
        .ok_or("task id must be a canonical non-nil UUID")?;
    let runtime_digest = decode_disclosure_hash(runtime_digest)
        .map_err(|_| "runtime pin digest must be canonical lowercase SHA3-256 hex")?;
    let task_digest = decode_disclosure_hash(task_digest)
        .map_err(|_| "task pin digest must be canonical lowercase SHA3-256 hex")?;
    let policy_path = PathBuf::from(policy_path);
    let runtime_path = PathBuf::from(runtime_path);
    let task_path = PathBuf::from(task_path);
    tokio::task::spawn_blocking(move || {
        let bundle = PolicyBundle::load_private_for_execution(&policy_path)
            .map_err(|_| "could not load the operator policy file".to_owned())?;
        let runtime =
            NativeRuntimePins::load_operator_file(&runtime_path, runtime_digest, &bundle, task_id)
                .map_err(|err| err.to_string())?;
        runtime
            .verify_static_files()
            .map_err(|err| err.to_string())?;
        NativeTaskPins::load_operator_file(
            &task_path,
            task_digest,
            &bundle,
            &runtime,
            task_id,
            &[&policy_path],
        )
        .map_err(|err| err.to_string())
    })
    .await
    .map_err(|_| "native task pin loader task failed".to_owned())??;
    print_account_observation(&serde_json::json!({
        "static_oci_and_seccomp_pins_verified": true,
        "static_task_disclosure_and_route_internal_boundaries_verified": true,
        "live_runtime_route_boundaries_verified": false,
        "live_issue_verified": false,
        "gateway_started": false,
        "runtime_qualified": false,
        "execution_authorized": false
    }))
}

#[cfg(target_os = "linux")]
struct CheckedNativeLayoutPins {
    bundle: PolicyBundle,
    runtime: mipsorcu_orchestrator::native_runtime_pins::NativeRuntimePins,
    task_pins: mipsorcu_orchestrator::native_task_pins::NativeTaskPins,
    layout: mipsorcu_orchestrator::native_execution_layout::NativeExecutionLayout,
    task_id: Uuid,
}

/// Shared local-only manifest loader. It does not construct an execution
/// permit, observe the daemon, or open a credential or task store.
#[cfg(target_os = "linux")]
async fn load_native_layout_pins(args: [&str; 8]) -> Result<CheckedNativeLayoutPins, String> {
    use mipsorcu_orchestrator::{
        native_execution_layout::NativeExecutionLayout, native_runtime_pins::NativeRuntimePins,
        native_task_pins::NativeTaskPins, provider_task_input::decode_disclosure_hash,
    };
    let [
        policy_path,
        runtime_path,
        runtime_digest,
        task_path,
        task_digest,
        layout_path,
        layout_digest,
        task_id,
    ] = args;
    let task_id = Uuid::parse_str(task_id)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == task_id)
        .ok_or("task id must be a canonical non-nil UUID")?;
    let runtime_digest = decode_disclosure_hash(runtime_digest)
        .map_err(|_| "runtime pin digest must be canonical lowercase SHA3-256 hex")?;
    let task_digest = decode_disclosure_hash(task_digest)
        .map_err(|_| "task pin digest must be canonical lowercase SHA3-256 hex")?;
    let layout_digest = decode_disclosure_hash(layout_digest)
        .map_err(|_| "layout pin digest must be canonical lowercase SHA3-256 hex")?;
    let [policy_path, runtime_path, task_path, layout_path] =
        [policy_path, runtime_path, task_path, layout_path].map(PathBuf::from);
    tokio::task::spawn_blocking(move || {
        let bundle = PolicyBundle::load_private_for_execution(&policy_path)
            .map_err(|_| "could not load the operator policy file".to_owned())?;
        let runtime =
            NativeRuntimePins::load_operator_file(&runtime_path, runtime_digest, &bundle, task_id)
                .map_err(|err| err.to_string())?;
        runtime
            .verify_static_files()
            .map_err(|err| err.to_string())?;
        let task_pins = NativeTaskPins::load_operator_file(
            &task_path,
            task_digest,
            &bundle,
            &runtime,
            task_id,
            &[&policy_path],
        )
        .map_err(|err| err.to_string())?;
        let layout = NativeExecutionLayout::load_operator_file(
            &layout_path,
            layout_digest,
            &bundle,
            &runtime,
            &task_pins,
            task_id,
        )
        .map_err(|err| err.to_string())?;
        Ok(CheckedNativeLayoutPins {
            bundle,
            runtime,
            task_pins,
            layout,
            task_id,
        })
    })
    .await
    .map_err(|_| "native execution layout loader task failed".to_owned())?
}

#[cfg(target_os = "linux")]
async fn check_native_layout_pins(args: [&str; 8], observe_live: bool) -> Result<(), String> {
    let CheckedNativeLayoutPins {
        bundle,
        runtime,
        task_pins,
        layout,
        task_id,
    } = load_native_layout_pins(args).await?;
    if observe_live {
        // This explicitly selected command still cannot prepare credentials,
        // a task store, gateway or execution. Static success alone must not
        // fall through to these read-only daemon observations.
        layout
            .prepare_full_native(&bundle, &runtime, task_pins, task_id)
            .await
            .map_err(|err| err.to_string())?;
    }
    print_account_observation(&serde_json::json!({
        "static_oci_and_seccomp_pins_verified": true,
        "static_task_disclosure_and_route_internal_boundaries_verified": true,
        "live_runtime_route_boundaries_verified": observe_live,
        "local_engine_layout_verified": true,
        "live_runtime_boundaries_verified": observe_live,
        "local_target_and_images_observed": observe_live,
        "child_and_daemon_path_views_verified": observe_live,
        "native_composition_inputs_prepared": observe_live,
        "live_issue_verified": false,
        "gateway_started": false,
        "runtime_qualified": false,
        "execution_authorized": false
    }))
}

#[cfg(target_os = "linux")]
async fn check_native_target_observation(
    path: &str,
    digest: &str,
    observe: bool,
) -> Result<(), String> {
    use mipsorcu_orchestrator::{
        native_runtime_pins::NativeTargetObservationRequest,
        provider_task_input::decode_disclosure_hash,
    };
    let expected = decode_disclosure_hash(digest).map_err(
        |_| "target observation request digest must be canonical lowercase SHA3-256 hex",
    )?;
    let path = PathBuf::from(path);
    let request = tokio::task::spawn_blocking(move || {
        NativeTargetObservationRequest::load_operator_file(&path, expected)
    })
    .await
    .map_err(|_| "target observation request loader failed")?
    .map_err(|err| err.to_string())?;
    if observe {
        let result = request
            .observe_read_only()
            .await
            .map_err(|err| err.to_string())?;
        return print_account_observation(&result);
    }
    print_account_observation(
        &serde_json::json!({"target_observation_request_pin_matched":true,"target_metadata_observed":false,"namespace_existence_verified":false,"runtime_qualified":false,"execution_authorized":false}),
    )
}

#[cfg(target_os = "linux")]
async fn check_native_run_intent(
    args: [&str; 8],
    intent_path: &str,
    intent_digest: &str,
    qualification_digest: &str,
    mode: &str,
) -> Result<(), String> {
    use mipsorcu_orchestrator::{
        native_run_intent::{NativeRunIntent, NativeRunIntentContext},
        provider_task_input::decode_disclosure_hash,
        run_preflight::RunMode,
    };
    // Reject malformed independent bindings and mode before reading any files.
    let mode = match mode {
        "run" => RunMode::Run,
        "resume" => RunMode::Resume,
        _ => return Err("intent mode must be run or resume".to_owned()),
    };
    let digest = |value: &str, error: &str| match decode_disclosure_hash(value) {
        Ok(decoded) if decoded != [0; 32] => Ok(decoded),
        _ => Err(error.to_owned()),
    };
    let intent_digest = digest(
        intent_digest,
        "intent digest must be canonical nonzero lowercase SHA3-256 hex",
    )?;
    let qualification_digest = digest(
        qualification_digest,
        "qualification digest must be canonical nonzero lowercase SHA3-256 hex",
    )?;
    let intent_path = PathBuf::from(intent_path);
    if !intent_path.is_absolute() {
        return Err("intent path must be absolute".to_owned());
    }
    let checked = load_native_layout_pins(args).await?;
    tokio::task::spawn_blocking(move || {
        let context = NativeRunIntentContext {
            bundle: &checked.bundle,
            runtime: &checked.runtime,
            task_pins: &checked.task_pins,
            layout: &checked.layout,
            task_id: checked.task_id,
            mode,
            expected_qualification_sha3: qualification_digest,
        };
        NativeRunIntent::load_operator_file(&intent_path, intent_digest, &context)
            .map_err(|error| error.to_string())?;
        Ok::<_, String>(())
    })
    .await
    .map_err(|_| "native run intent loader task failed".to_owned())??;
    // Qualification is only a separately supplied expected digest binding.
    // Observed local clock and matching pins do not prove a trusted UTC
    // source, a live target, runtime qualification or execution authority.
    print_account_observation(&serde_json::json!({
        "static_oci_and_seccomp_pins_verified": true,
        "static_task_disclosure_and_route_internal_boundaries_verified": true,
        "local_engine_layout_verified": true,
        "operator_intent_pin_verified": true,
        "operator_intent_file_boundaries_verified": true,
        "operator_intent_local_clock_window_verified": true,
        "expected_qualification_digest_bound": true,
        "trusted_initial_utc_verified": false,
        "local_target_and_images_observed": false,
        "runtime_qualified": false,
        "execution_authorized": false
    }))
}

#[cfg(target_os = "linux")]
async fn check_native_qualification_record(
    args: [&str; 8],
    record_path: &str,
    record_digest: &str,
    evidence_pins_path: &str,
    evidence_pins_digest: &str,
) -> Result<(), String> {
    use mipsorcu_orchestrator::{
        native_qualification_record::{NativeQualificationFileContext, StaticQualificationRecord},
        provider_task_input::decode_disclosure_hash,
    };
    let digest = |value: &str, error: &str| match decode_disclosure_hash(value) {
        Ok(decoded) if decoded != [0; 32] => Ok(decoded),
        _ => Err(error.to_owned()),
    };
    let expected_record_sha3 = digest(
        record_digest,
        "qualification record digest must be canonical nonzero lowercase SHA3-256 hex",
    )?;
    let expected_pins_sha3 = digest(
        evidence_pins_digest,
        "qualification evidence pins digest must be canonical nonzero lowercase SHA3-256 hex",
    )?;
    let record_path = PathBuf::from(record_path);
    let pins_path = PathBuf::from(evidence_pins_path);
    if !record_path.is_absolute()
        || !pins_path.is_absolute()
        || record_path == pins_path
        || expected_record_sha3 == expected_pins_sha3
    {
        return Err("qualification record and independent pins must have distinct absolute paths and digests".to_owned());
    }
    let checked = load_native_layout_pins(args).await?;
    tokio::task::spawn_blocking(move || {
        let context = NativeQualificationFileContext {
            bundle: &checked.bundle,
            runtime: &checked.runtime,
            task_pins: &checked.task_pins,
            layout: &checked.layout,
            task_id: checked.task_id,
            expected_record_sha3,
            expected_pins_sha3,
        };
        StaticQualificationRecord::load_operator_files(&record_path, &pins_path, &context)
            .map_err(|error| error.to_string())?;
        Ok::<_, String>(())
    })
    .await
    .map_err(|_| "native qualification record loader task failed".to_owned())??;
    print_account_observation(&serde_json::json!({
        "static_oci_and_seccomp_pins_verified": true,
        "static_task_disclosure_and_route_internal_boundaries_verified": true,
        "local_engine_layout_verified": true,
        "qualification_record_and_independent_pins_matched": true,
        "qualification_operator_file_boundaries_verified": true,
        "five_test_only_role_claims_matched": true,
        "evidence_provenance_verified": false,
        "authority_authenticated": false,
        "trusted_initial_utc_verified": false,
        "local_target_and_images_observed": false,
        "runtime_qualified": false,
        "execution_authorized": false
    }))
}

#[cfg(target_os = "linux")]
async fn check_native_clock_statement(
    args: [&str; 8],
    clock_args: [&str; 7],
    observe_window: bool,
    quorum_args: Option<(&str, &str)>,
    evidence_args: Option<(&str, &str)>,
) -> Result<(), String> {
    use mipsorcu_orchestrator::{
        native_run_intent::{
            NativeClockStatementFilePins, NativeRunIntent, NativeRunIntentContext,
        },
        provider_task_input::decode_disclosure_hash,
        run_preflight::RunMode,
    };
    let [
        intent_path,
        intent_digest,
        qualification_digest,
        mode,
        anchor_path,
        anchor_digest,
        clock_authority_digest,
    ] = clock_args;
    let mode = match mode {
        "run" => RunMode::Run,
        "resume" => RunMode::Resume,
        _ => return Err("intent mode must be run or resume".to_owned()),
    };
    let digest = |value: &str, error: &str| match decode_disclosure_hash(value) {
        Ok(decoded) if decoded != [0; 32] => Ok(decoded),
        _ => Err(error.to_owned()),
    };
    let pins = NativeClockStatementFilePins {
        intent_sha3: digest(
            intent_digest,
            "intent digest must be canonical nonzero lowercase SHA3-256 hex",
        )?,
        anchor_sha3: digest(
            anchor_digest,
            "clock anchor digest must be canonical nonzero lowercase SHA3-256 hex",
        )?,
        clock_authority_sha3: digest(
            clock_authority_digest,
            "clock authority digest must be canonical nonzero lowercase SHA3-256 hex",
        )?,
    };
    let qualification_sha3 = digest(
        qualification_digest,
        "qualification digest must be canonical nonzero lowercase SHA3-256 hex",
    )?;
    let intent_path = PathBuf::from(intent_path);
    let anchor_path = PathBuf::from(anchor_path);
    let selected = [
        pins.intent_sha3,
        pins.anchor_sha3,
        pins.clock_authority_sha3,
        qualification_sha3,
    ];
    if !intent_path.is_absolute()
        || !anchor_path.is_absolute()
        || intent_path == anchor_path
        || selected
            .iter()
            .enumerate()
            .any(|(i, pin)| selected[..i].contains(pin))
    {
        return Err("intent, clock anchor, qualification and clock authority pins must be distinct; file paths must be distinct and absolute".to_owned());
    }
    let quorum = quorum_args.map(|(path,pin)| {
        let path=PathBuf::from(path);
        let pin=digest(pin,"quorum digest must be canonical nonzero lowercase SHA3-256 hex")?;
        if !path.is_absolute()||path==intent_path||path==anchor_path||selected.contains(&pin)||observe_window {return Err("quorum claims require a distinct absolute path and independent digest; no live observation".to_owned());}
        Ok((path,pin))
    }).transpose()?;
    let evidence = evidence_args.map(|(path,pin)| {
        let path=PathBuf::from(path);
        let pin=digest(pin,"packet evidence digest must be canonical nonzero lowercase SHA3-256 hex")?;
        if !path.is_absolute() || path==intent_path || path==anchor_path || selected.contains(&pin) || observe_window || quorum.as_ref().is_none_or(|(q,p)| path==*q || pin==*p) {
            return Err("packet evidence requires a distinct absolute path and independent digest; no live observation".to_owned());
        }
        Ok((path,pin))
    }).transpose()?;
    let evidence_requested = evidence.is_some();
    let quorum_requested = quorum.is_some();
    let checked = load_native_layout_pins(args).await?;
    tokio::task::spawn_blocking(move || {
        let context = NativeRunIntentContext {
            bundle: &checked.bundle,
            runtime: &checked.runtime,
            task_pins: &checked.task_pins,
            layout: &checked.layout,
            task_id: checked.task_id,
            mode,
            expected_qualification_sha3: qualification_sha3,
        };
        if let Some((path, pin)) = quorum {
            if let Some((evidence_path, evidence_pin)) = evidence {
                NativeRunIntent::load_operator_clock_quorum_packet_evidence(
                    &intent_path,
                    &anchor_path,
                    (&path, pin),
                    (&evidence_path, evidence_pin),
                    &pins,
                    &context,
                )
                .map_err(|error| error.to_string())?;
                return Ok::<_, String>(());
            }
            NativeRunIntent::load_operator_clock_quorum_claims(
                &intent_path,
                &anchor_path,
                &path,
                &pins,
                pin,
                &context,
            )
            .map_err(|error| error.to_string())?;
            return Ok::<_, String>(());
        }
        let statement = NativeRunIntent::load_operator_clock_statement(
            &intent_path,
            &anchor_path,
            &pins,
            &context,
        )
        .map_err(|error| error.to_string())?;
        if observe_window {
            statement
                .check_window()
                .map_err(|error| error.to_string())?
                .recheck()
                .map_err(|error| error.to_string())?;
        }
        Ok::<_, String>(())
    })
    .await
    .map_err(|_| "native clock statement loader task failed".to_owned())??;
    print_account_observation(&serde_json::json!({
        "static_oci_and_seccomp_pins_verified": true,
        "static_task_disclosure_and_route_internal_boundaries_verified": true,
        "local_engine_layout_verified": true,
        "operator_intent_and_clock_statement_pins_matched": true,
        "intent_and_clock_statement_file_boundaries_verified": true,
        "full_policy_runtime_bound": true,
        "local_monotonic_window_checked": observe_window,
        "three_source_quorum_arithmetic_claims_matched":quorum_requested,
        "clock_packet_evidence_bytes_matched":evidence_requested,
        "clock_packet_nonce_authenticated":false,
        "clock_packets_authenticated":false,
        "clock_authority_authenticated": false,
        "clock_rate_bound_verified": false,
        "trusted_initial_utc_verified": false,
        "local_target_and_images_observed": false,
        "runtime_qualified": false,
        "execution_authorized": false
    }))
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Eq, PartialEq)]
enum StaticPreflightObservation {
    StaticOnly,
    ClockWindow,
    LiveTarget,
}

#[cfg(target_os = "linux")]
async fn check_native_static_preflight(
    args: [&str; 8],
    path: &str,
    digest: &str,
    mode: &str,
    observation: StaticPreflightObservation,
) -> Result<(), String> {
    use mipsorcu_orchestrator::{
        native_static_preflight::{
            CheckedStaticNativePreflight, StaticNativeLiveContext, StaticNativePreflightContext,
        },
        provider_task_input::decode_disclosure_hash,
        run_preflight::RunMode,
    };
    let mode = match mode {
        "run" => RunMode::Run,
        "resume" => RunMode::Resume,
        _ => return Err("static preflight mode must be run or resume".to_owned()),
    };
    let expected = decode_disclosure_hash(digest)
        .ok()
        .filter(|d| *d != [0; 32])
        .ok_or("static preflight digest must be canonical nonzero lowercase SHA3-256 hex")?;
    let path = PathBuf::from(path);
    if !path.is_absolute() {
        return Err("static preflight path must be absolute".to_owned());
    }
    let checked = load_native_layout_pins(args).await?;
    let (preflight, checked) = tokio::task::spawn_blocking(move || {
        let context = StaticNativePreflightContext {
            bundle: &checked.bundle,
            runtime: &checked.runtime,
            task_pins: &checked.task_pins,
            layout: &checked.layout,
            task_id: checked.task_id,
            mode,
        };
        let preflight = CheckedStaticNativePreflight::load_operator_file(&path, expected, &context)
            .map_err(|error| error.to_string())?;
        Ok::<_, String>((preflight, checked))
    })
    .await
    .map_err(|_| "native static preflight loader task failed".to_owned())??;
    match observation {
        StaticPreflightObservation::StaticOnly => {}
        StaticPreflightObservation::ClockWindow => {
            tokio::task::spawn_blocking(move || {
                preflight
                    .check_local_clock_window()
                    .map_err(|error| error.to_string())?
                    .recheck()
                    .map_err(|error| error.to_string())?;
                Ok::<_, String>(())
            })
            .await
            .map_err(|_| "native clock window task failed".to_owned())??;
        }
        StaticPreflightObservation::LiveTarget => {
            preflight
                .check_live_read_only(StaticNativeLiveContext {
                    bundle: &checked.bundle,
                    runtime: &checked.runtime,
                    task_pins: checked.task_pins,
                    layout: &checked.layout,
                    task_id: checked.task_id,
                    mode,
                })
                .await
                .map_err(|error| error.to_string())?;
        }
    }
    print_account_observation(&serde_json::json!({
        "static_oci_and_seccomp_pins_verified": true,
        "static_task_disclosure_and_route_internal_boundaries_verified": true,
        "local_engine_layout_verified": true,
        "static_preflight_manifest_pin_matched": true,
        "qualification_record_and_independent_pins_matched": true,
        "five_test_only_role_claims_matched": true,
        "operator_intent_and_clock_statement_pins_matched": true,
        "all_preflight_file_boundaries_verified": true,
        "full_policy_runtime_bound": true,
        "local_monotonic_window_checked": observation == StaticPreflightObservation::ClockWindow,
        "evidence_provenance_verified": false,
        "qualification_authority_authenticated": false,
        "clock_authority_authenticated": false,
        "clock_rate_bound_verified": false,
        "trusted_initial_utc_verified": false,
        "local_target_and_images_observed": observation == StaticPreflightObservation::LiveTarget,
        "live_operator_path_views_checked": observation == StaticPreflightObservation::LiveTarget,
        "qualification_image_chain_claims_live_matched": observation == StaticPreflightObservation::LiveTarget,
        "qualification_rootless_observation_live_matched": observation == StaticPreflightObservation::LiveTarget,
        "local_host_runtime_binary_files_matched": observation == StaticPreflightObservation::LiveTarget,
        "local_containerd_rootlesskit_executable_identities_matched": observation == StaticPreflightObservation::LiveTarget,
        "live_runc_shim_selection_verified": false,
        "qualification_platform_live_verified": false,
        "runtime_qualified": false,
        "execution_authorized": false
    }))
}

/// `run` and `resume` stop at the preflight until a production provider
/// supervisor exists. Arguments and the operator policy are checked first; no
/// environment variable, database, GitHub, or provider is touched.
async fn run_or_resume(command: &str, policy_path: &str, task_id: &str) -> Result<(), String> {
    use mipsorcu_orchestrator::run_preflight::production_run_preflight;

    Uuid::parse_str(task_id)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == task_id)
        .ok_or("task id must be a canonical non-nil UUID")?;
    let policy_path = PathBuf::from(policy_path);
    let policy = tokio::task::spawn_blocking(move || {
        #[cfg(target_os = "linux")]
        {
            PolicyBundle::load_private_for_execution(&policy_path)
        }
        #[cfg(not(target_os = "linux"))]
        {
            PolicyBundle::load(&policy_path)
        }
    })
    .await
    .map_err(|_| "policy loader task failed".to_owned())?
    .map_err(|_| "could not load the operator policy file".to_owned())?;
    production_run_preflight(&policy).map_err(|error| {
        format!("{command} refused before credential, database, GitHub or provider access: {error}")
    })
}

async fn enqueue(policy_path: &str, issue_number: &str, task_id: &str) -> Result<(), String> {
    let issue_number = issue_number
        .parse::<u64>()
        .ok()
        .filter(|number| *number > 0 && i64::try_from(*number).is_ok())
        .ok_or("issue number must be a positive integer that fits in PostgreSQL")?;
    let task_id = Uuid::parse_str(task_id)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == task_id)
        .ok_or("task id must be a canonical non-nil UUID")?;
    let database_url = env::var("ORCHESTRATOR_DATABASE_URL")
        .map_err(|_| "ORCHESTRATOR_DATABASE_URL is required".to_owned())?;
    if database_url.trim().is_empty() {
        return Err("ORCHESTRATOR_DATABASE_URL must not be empty".into());
    }
    let (token, policy) = load_github_observation_context(policy_path).await?;
    let github = GitHubAdapter::new(policy.github_policy().clone(), &token)
        .map_err(|_| "could not configure GitHub issue verification".to_owned())?;
    let task = prepare_task_registration(&github, &policy, issue_number, task_id)
        .await
        .map_err(|error| match error {
            GitHubError::StaleRevision => {
                "the trusted develop SHA does not match GitHub".to_owned()
            }
            GitHubError::IssueStateMismatch => "GitHub did not confirm the open issue".to_owned(),
            _ => "could not verify the issue and develop SHA on GitHub".to_owned(),
        })?;
    let store = TaskStore::connect(&database_url)
        .await
        .map_err(|_| "could not connect to orchestrator database".to_owned())?;
    let registered = store.create(&task).await.map_err(|_| {
        "could not confirm task registration; reuse the same task id if retrying".to_owned()
    })?;
    println!("task_id: {registered}");
    Ok(())
}

fn map_candidate_error(error: GitHubError) -> String {
    match error {
        GitHubError::PullCandidateNotFound => "no matching candidate was observed; this does not prove create failure or authorize operation completion, retry, or merge".into(),
        GitHubError::AmbiguousPullCandidate => "multiple matching candidates were observed; operation completion, retry, and merge are not authorized".into(),
        GitHubError::InvalidTaskReference => "candidate inputs are invalid".into(),
        GitHubError::InvalidPolicy => "operator policy is invalid".into(),
        _ => "candidate observation failed; operation completion, retry, and merge are not authorized".into(),
    }
}

async fn status(task_id: &str) -> Result<(), String> {
    let task_id = Uuid::parse_str(task_id).map_err(|_| "task id must be a UUID".to_owned())?;
    let database_url = env::var("ORCHESTRATOR_DATABASE_URL")
        .map_err(|_| "ORCHESTRATOR_DATABASE_URL is required".to_owned())?;
    let store = TaskStore::connect(&database_url)
        .await
        .map_err(|_| "could not connect to orchestrator database".to_owned())?;
    let task = store
        .get(task_id)
        .await
        .map_err(|_| "could not read a valid task record".to_owned())?;
    println!("verification: database snapshot only; GitHub and trusted policy not rechecked");
    println!("task_id: {}", task.task_id);
    println!("issue: #{}", task.issue_number);
    println!("state: {:?}", task.state);
    println!("base_sha: {}", task.base_sha);
    println!("head_sha: {}", task.head_sha.as_deref().unwrap_or("unset"));
    println!("attempts: {}", task.attempts);
    println!(
        "assignee: {}",
        task.assignee.as_deref().unwrap_or("unset").escape_debug()
    );
    println!("validation_passed_db_claim: {}", task.validation_passed);
    println!(
        "pull_request: {}",
        task.pull_request
            .map_or_else(|| "unset".to_owned(), |n| format!("#{n}"))
    );
    println!(
        "checkpoint: {}",
        task.checkpoint
            .map_or_else(|| "unset".to_owned(), |s| format!("{s:?}"))
    );
    println!("elapsed_seconds: {}", task.elapsed.as_secs());
    println!("model_tokens: {}", task.model_tokens);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{CandidateArgs, MergeBoundaryArgs, map_candidate_error, utf8_args};
    use mipsorcu_orchestrator::github::GitHubError;
    use std::ffi::OsString;
    use uuid::Uuid;

    #[tokio::test]
    async fn enqueue_rejects_bad_arguments_before_policy_and_credentials() {
        for (issue, task, expected) in [
            (
                "9223372036854775808",
                "00000000-0000-0000-0000-000000000001",
                "issue number must be a positive integer that fits in PostgreSQL",
            ),
            (
                "7",
                "00000000-0000-0000-0000-000000000000",
                "task id must be a canonical non-nil UUID",
            ),
        ] {
            let result = super::run(vec![
                "enqueue".into(),
                "/unused/policy".into(),
                issue.into(),
                task.into(),
            ])
            .await;
            assert_eq!(result.unwrap_err(), expected);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn disclosure_registry_cli_rejects_invalid_digest_before_file_access() {
        let bad = super::run(vec![
            "check-disclosure-registry".into(),
            "/missing/policy".into(),
            "/missing/registry".into(),
            "invalid".into(),
        ])
        .await;
        assert_eq!(
            bad.unwrap_err(),
            "registry digest must be canonical lowercase SHA3-256 hex"
        );
        let missing = super::run(vec![
            "check-disclosure-registry".into(),
            "/missing/policy".into(),
            "/missing/registry".into(),
            "a".repeat(64),
        ])
        .await;
        assert_eq!(
            missing.unwrap_err(),
            "could not load the operator policy file"
        );
        let usage = super::run(vec!["check-disclosure-registry".into()]).await;
        assert!(
            usage
                .unwrap_err()
                .starts_with("usage: check-disclosure-registry")
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn native_nts_table_cli_rejects_missing_or_invalid_independent_pin() {
        for (digest, expected) in [
            (
                "bad".to_owned(),
                "NTS enrollment digest must be canonical lowercase SHA3-256 hex",
            ),
            ("00".repeat(32), "NTS enrollment digest must not be zero"),
            ("01".repeat(32), "NTS peer enrollment was refused"),
        ] {
            let result = super::run(vec![
                "render-native-nts-spki-table".into(),
                "/missing/private/enrollment".into(),
                digest,
            ])
            .await;
            assert_eq!(result.unwrap_err(), expected);
        }
        assert!(
            super::run(vec!["render-native-nts-spki-table".into()])
                .await
                .unwrap_err()
                .starts_with("usage: render-native-nts-spki-table")
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn native_runtime_pin_cli_rejects_invalid_identity_before_file_access() {
        let task = "00000000-0000-0000-0000-000000000001";
        for (digest, task_id, expected) in [
            (
                "bad",
                task,
                "native runtime pin digest must be canonical lowercase SHA3-256 hex",
            ),
            ("bad", "nil", "task id must be a canonical non-nil UUID"),
        ] {
            let result = super::run(vec![
                "check-native-runtime-pins".into(),
                "/not/read/policy".into(),
                "/not/read/pins".into(),
                digest.into(),
                task_id.into(),
            ])
            .await;
            assert_eq!(result.unwrap_err(), expected);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn native_task_pin_cli_checks_identity_before_file_access() {
        let task = "00000000-0000-0000-0000-000000000001";
        let valid = "01".repeat(32);
        for (runtime_hash, task_hash, id, expected) in [
            (
                "bad",
                valid.as_str(),
                task,
                "runtime pin digest must be canonical lowercase SHA3-256 hex",
            ),
            (
                valid.as_str(),
                "bad",
                task,
                "task pin digest must be canonical lowercase SHA3-256 hex",
            ),
            (
                "bad",
                "bad",
                "nil",
                "task id must be a canonical non-nil UUID",
            ),
        ] {
            let result = super::run(vec![
                "check-native-task-pins".into(),
                "/unread/policy".into(),
                "/unread/runtime".into(),
                runtime_hash.into(),
                "/unread/task".into(),
                task_hash.into(),
                id.into(),
            ])
            .await;
            assert_eq!(result.unwrap_err(), expected);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn native_layout_pin_cli_rejects_bad_hash_before_file_access() {
        let id = "00000000-0000-0000-0000-000000000001";
        let valid = "01".repeat(32);
        for command in ["check-native-layout-pins", "check-native-live-pins"] {
            for (hash, error) in [
                (
                    "bad",
                    "layout pin digest must be canonical lowercase SHA3-256 hex",
                ),
                (valid.as_str(), "could not load the operator policy file"),
            ] {
                let result = super::run(vec![
                    command.into(),
                    "/not/read/policy".into(),
                    "/not/read/runtime".into(),
                    valid.clone(),
                    "/not/read/task".into(),
                    valid.clone(),
                    "/not/read/layout".into(),
                    hash.into(),
                    id.into(),
                ])
                .await;
                assert_eq!(result.unwrap_err(), error);
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn native_run_intent_cli_rejects_bad_independent_bindings_before_setup() {
        let valid = "01".repeat(32);
        let other = "02".repeat(32);
        let zero = "00".repeat(32);
        let id = "00000000-0000-0000-0000-000000000001";
        for (intent, qualification, mode, path, task, error) in [
            (
                "bad",
                other.as_str(),
                "run",
                "/not/read/intent",
                id,
                "intent digest must be canonical nonzero lowercase SHA3-256 hex",
            ),
            (
                zero.as_str(),
                other.as_str(),
                "resume",
                "/not/read/intent",
                id,
                "intent digest must be canonical nonzero lowercase SHA3-256 hex",
            ),
            (
                valid.as_str(),
                "bad",
                "run",
                "/not/read/intent",
                id,
                "qualification digest must be canonical nonzero lowercase SHA3-256 hex",
            ),
            (
                valid.as_str(),
                zero.as_str(),
                "run",
                "/not/read/intent",
                id,
                "qualification digest must be canonical nonzero lowercase SHA3-256 hex",
            ),
            (
                valid.as_str(),
                other.as_str(),
                "execute",
                "/not/read/intent",
                id,
                "intent mode must be run or resume",
            ),
            (
                valid.as_str(),
                other.as_str(),
                "run",
                "relative/intent",
                id,
                "intent path must be absolute",
            ),
            (
                valid.as_str(),
                other.as_str(),
                "run",
                "/not/read/intent",
                "bad",
                "task id must be a canonical non-nil UUID",
            ),
            (
                valid.as_str(),
                other.as_str(),
                "run",
                "/not/read/intent",
                id,
                "could not load the operator policy file",
            ),
            (
                valid.as_str(),
                other.as_str(),
                "resume",
                "/not/read/intent",
                id,
                "could not load the operator policy file",
            ),
        ] {
            let result = super::run(vec![
                "check-native-run-intent".into(),
                "/not/read/policy".into(),
                "/not/read/runtime".into(),
                valid.clone(),
                "/not/read/task".into(),
                valid.clone(),
                "/not/read/layout".into(),
                valid.clone(),
                task.into(),
                path.into(),
                intent.into(),
                qualification.into(),
                mode.into(),
            ])
            .await;
            assert_eq!(result.unwrap_err(), error);
        }
        assert!(
            super::run(vec!["check-native-run-intent".into()])
                .await
                .unwrap_err()
                .starts_with("usage: check-native-run-intent ")
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn native_qualification_record_cli_rejects_bad_independent_inputs_before_setup() {
        let valid = "01".repeat(32);
        let other = "02".repeat(32);
        let zero = "00".repeat(32);
        for (record, pins, record_path, pins_path, error) in [
            (
                "bad",
                other.as_str(),
                "/unread/record",
                "/unread/pins",
                "qualification record digest must be canonical nonzero lowercase SHA3-256 hex",
            ),
            (
                zero.as_str(),
                other.as_str(),
                "/unread/record",
                "/unread/pins",
                "qualification record digest must be canonical nonzero lowercase SHA3-256 hex",
            ),
            (
                valid.as_str(),
                "bad",
                "/unread/record",
                "/unread/pins",
                "qualification evidence pins digest must be canonical nonzero lowercase SHA3-256 hex",
            ),
            (
                valid.as_str(),
                zero.as_str(),
                "/unread/record",
                "/unread/pins",
                "qualification evidence pins digest must be canonical nonzero lowercase SHA3-256 hex",
            ),
            (
                valid.as_str(),
                valid.as_str(),
                "/unread/record",
                "/unread/pins",
                "qualification record and independent pins must have distinct absolute paths and digests",
            ),
            (
                valid.as_str(),
                other.as_str(),
                "/unread/record",
                "/unread/record",
                "qualification record and independent pins must have distinct absolute paths and digests",
            ),
            (
                valid.as_str(),
                other.as_str(),
                "relative/record",
                "/unread/pins",
                "qualification record and independent pins must have distinct absolute paths and digests",
            ),
            (
                valid.as_str(),
                other.as_str(),
                "/unread/record",
                "relative/pins",
                "qualification record and independent pins must have distinct absolute paths and digests",
            ),
            (
                valid.as_str(),
                other.as_str(),
                "/unread/record",
                "/unread/pins",
                "could not load the operator policy file",
            ),
        ] {
            let result = super::run(vec![
                "check-native-qualification-record".into(),
                "/unread/policy".into(),
                "/unread/runtime".into(),
                valid.clone(),
                "/unread/task".into(),
                valid.clone(),
                "/unread/layout".into(),
                valid.clone(),
                "00000000-0000-0000-0000-000000000001".into(),
                record_path.into(),
                record.into(),
                pins_path.into(),
                pins.into(),
            ])
            .await;
            assert_eq!(result.unwrap_err(), error);
        }
        assert!(
            super::run(vec!["check-native-qualification-record".into()])
                .await
                .unwrap_err()
                .starts_with("usage: check-native-qualification-record ")
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn native_clock_statement_cli_rejects_bad_pins_before_any_setup_or_observation() {
        let intent = "01".repeat(32);
        let qualification = "02".repeat(32);
        let anchor = "03".repeat(32);
        let authority = "04".repeat(32);
        let zero = "00".repeat(32);
        for command in ["check-native-clock-statement", "check-native-clock-window"] {
            for (a, q, m, b, c, path, error) in [
                (
                    "bad",
                    qualification.as_str(),
                    "run",
                    anchor.as_str(),
                    authority.as_str(),
                    "/unread/anchor",
                    "intent digest must be canonical nonzero lowercase SHA3-256 hex",
                ),
                (
                    intent.as_str(),
                    "bad",
                    "run",
                    anchor.as_str(),
                    authority.as_str(),
                    "/unread/anchor",
                    "qualification digest must be canonical nonzero lowercase SHA3-256 hex",
                ),
                (
                    intent.as_str(),
                    qualification.as_str(),
                    "execute",
                    anchor.as_str(),
                    authority.as_str(),
                    "/unread/anchor",
                    "intent mode must be run or resume",
                ),
                (
                    intent.as_str(),
                    qualification.as_str(),
                    "run",
                    zero.as_str(),
                    authority.as_str(),
                    "/unread/anchor",
                    "clock anchor digest must be canonical nonzero lowercase SHA3-256 hex",
                ),
                (
                    intent.as_str(),
                    qualification.as_str(),
                    "run",
                    anchor.as_str(),
                    zero.as_str(),
                    "/unread/anchor",
                    "clock authority digest must be canonical nonzero lowercase SHA3-256 hex",
                ),
                (
                    intent.as_str(),
                    qualification.as_str(),
                    "run",
                    intent.as_str(),
                    authority.as_str(),
                    "/unread/anchor",
                    "intent, clock anchor, qualification and clock authority pins must be distinct; file paths must be distinct and absolute",
                ),
                (
                    intent.as_str(),
                    qualification.as_str(),
                    "run",
                    anchor.as_str(),
                    qualification.as_str(),
                    "/unread/anchor",
                    "intent, clock anchor, qualification and clock authority pins must be distinct; file paths must be distinct and absolute",
                ),
                (
                    intent.as_str(),
                    qualification.as_str(),
                    "run",
                    anchor.as_str(),
                    authority.as_str(),
                    "/unread/intent",
                    "intent, clock anchor, qualification and clock authority pins must be distinct; file paths must be distinct and absolute",
                ),
                (
                    intent.as_str(),
                    qualification.as_str(),
                    "run",
                    anchor.as_str(),
                    authority.as_str(),
                    "relative/anchor",
                    "intent, clock anchor, qualification and clock authority pins must be distinct; file paths must be distinct and absolute",
                ),
                (
                    intent.as_str(),
                    qualification.as_str(),
                    "resume",
                    anchor.as_str(),
                    authority.as_str(),
                    "/unread/anchor",
                    "could not load the operator policy file",
                ),
            ] {
                let result = super::run(vec![
                    command.into(),
                    "/unread/policy".into(),
                    "/unread/runtime".into(),
                    intent.clone(),
                    "/unread/task".into(),
                    intent.clone(),
                    "/unread/layout".into(),
                    intent.clone(),
                    "00000000-0000-0000-0000-000000000001".into(),
                    "/unread/intent".into(),
                    a.into(),
                    q.into(),
                    m.into(),
                    path.into(),
                    b.into(),
                    c.into(),
                ])
                .await;
                assert_eq!(result.unwrap_err(), error);
            }
            assert!(
                super::run(vec![command.into()])
                    .await
                    .unwrap_err()
                    .starts_with(&format!("usage: {command} "))
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn packet_evidence_cli_rejects_aliases_and_bad_pins_before_setup() {
        let hash = |v: u8| format!("{v:02x}").repeat(32);
        let command = "check-native-clock-quorum-packet-evidence";
        let args = vec![
            command.into(),
            "/unread/policy".into(),
            "/unread/runtime".into(),
            hash(1),
            "/unread/task".into(),
            hash(2),
            "/unread/layout".into(),
            hash(3),
            "00000000-0000-0000-0000-000000000001".into(),
            "/unread/intent".into(),
            hash(4),
            hash(5),
            "run".into(),
            "/unread/anchor".into(),
            hash(6),
            hash(7),
            "/unread/quorum".into(),
            hash(8),
            "/unread/evidence".into(),
            hash(9),
        ];
        for (path, pin, error) in [
            (
                "/unread/evidence",
                "bad".to_owned(),
                "packet evidence digest must be canonical nonzero lowercase SHA3-256 hex",
            ),
            (
                "/unread/quorum",
                hash(9),
                "packet evidence requires a distinct absolute path and independent digest; no live observation",
            ),
            (
                "/unread/evidence",
                hash(8),
                "packet evidence requires a distinct absolute path and independent digest; no live observation",
            ),
            (
                "relative/evidence",
                hash(9),
                "packet evidence requires a distinct absolute path and independent digest; no live observation",
            ),
        ] {
            let mut changed = args.clone();
            changed[18] = path.into();
            changed[19] = pin;
            assert_eq!(super::run(changed).await.unwrap_err(), error);
        }
        assert!(
            super::run(vec![command.into()])
                .await
                .unwrap_err()
                .starts_with("usage: check-native-clock-quorum-packet-evidence ")
        );
        assert_eq!(
            super::run(args).await.unwrap_err(),
            "could not load the operator policy file"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn native_static_preflight_cli_rejects_bad_inputs_before_any_setup_or_observation() {
        let valid = "01".repeat(32);
        let zero = "00".repeat(32);
        for command in [
            "check-native-static-preflight",
            "check-native-static-preflight-window",
            "check-native-static-preflight-live",
        ] {
            for (path, pin, mode, error) in [
                (
                    "/unread/preflight",
                    valid.as_str(),
                    "execute",
                    "static preflight mode must be run or resume",
                ),
                (
                    "/unread/preflight",
                    "bad",
                    "run",
                    "static preflight digest must be canonical nonzero lowercase SHA3-256 hex",
                ),
                (
                    "/unread/preflight",
                    zero.as_str(),
                    "resume",
                    "static preflight digest must be canonical nonzero lowercase SHA3-256 hex",
                ),
                (
                    "relative/preflight",
                    valid.as_str(),
                    "run",
                    "static preflight path must be absolute",
                ),
                (
                    "/unread/preflight",
                    valid.as_str(),
                    "resume",
                    "could not load the operator policy file",
                ),
            ] {
                let result = super::run(vec![
                    command.into(),
                    "/unread/policy".into(),
                    "/unread/runtime".into(),
                    valid.clone(),
                    "/unread/task".into(),
                    valid.clone(),
                    "/unread/layout".into(),
                    valid.clone(),
                    "00000000-0000-0000-0000-000000000001".into(),
                    path.into(),
                    pin.into(),
                    mode.into(),
                ])
                .await;
                assert_eq!(result.unwrap_err(), error);
            }
            assert!(
                super::run(vec![command.into()])
                    .await
                    .unwrap_err()
                    .starts_with(&format!("usage: {command} "))
            );
        }
    }

    #[tokio::test]
    async fn run_and_resume_reject_bad_arguments_before_policy_and_environment() {
        for command in ["run", "resume"] {
            for args in [
                vec![command.to_owned()],
                vec![command.to_owned(), "/unread/policy".to_owned()],
                vec![
                    command.to_owned(),
                    "/unread/policy".to_owned(),
                    "00000000-0000-0000-0000-000000000001".to_owned(),
                    "extra".to_owned(),
                ],
            ] {
                assert_eq!(
                    super::run(args).await.unwrap_err(),
                    format!("usage: {command} <policy-file> <task-uuid>")
                );
            }
            for task in [
                "00000000-0000-0000-0000-000000000000",
                "00000000000000000000000000000001",
                "not-a-uuid",
            ] {
                let result =
                    super::run(vec![command.into(), "/unread/policy".into(), task.into()]).await;
                assert_eq!(
                    result.unwrap_err(),
                    "task id must be a canonical non-nil UUID"
                );
            }
        }
    }

    #[tokio::test]
    async fn run_and_resume_stop_at_policy_or_route_preflight() {
        const POLICY: &str = r#"{
            "version": 1,
            "repository": "org/repo",
            "base_branch": "develop",
            "base_sha": "0123456789012345678901234567890123456789",
            "head_repository": "org/repo",
            "head_ref_prefix": "orchestrator",
            "pull_author": "orchestrator-bot",
            "allowed_assignee": "codex-worker",
            "required_checks": [{"name":"ci", "app_id": 42}],
            "minimum_approvals": 1,
            "validation_check": "ci",
            "limits": {"max_attempts": 3, "max_runtime_seconds": 600, "max_model_tokens": 10000}
        }"#;
        let directory = std::env::temp_dir().join(format!("mipsorcu-run-{}", Uuid::new_v4()));
        std::fs::create_dir(&directory).expect("create private test directory");
        let policy = directory.join("policy.json");
        std::fs::write(&policy, POLICY).expect("write test policy");
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let policy = policy.to_str().expect("UTF-8 test path").to_owned();
        let task = "00000000-0000-0000-0000-000000000001".to_owned();
        for command in ["run", "resume"] {
            let missing = super::run(vec![
                command.into(),
                directory.join("missing.json").to_str().unwrap().into(),
                task.clone(),
            ])
            .await;
            assert_eq!(
                missing.unwrap_err(),
                "could not load the operator policy file"
            );
            let refused = super::run(vec![command.into(), policy.clone(), task.clone()]).await;
            assert_eq!(
                refused.unwrap_err(),
                format!(
                    "{command} refused before credential, database, GitHub or provider access: no authorized provider route is available; the production provider supervisor is not connected"
                )
            );
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            for command in ["run", "resume"] {
                // A valid policy with permissive mode is not an execution input.
                std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o644)).unwrap();
                let result = super::run(vec![command.into(), policy.clone(), task.clone()]).await;
                assert_eq!(
                    result.unwrap_err(),
                    "could not load the operator policy file"
                );
                std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o400)).unwrap();
                let result = super::run(vec![command.into(), policy.clone(), task.clone()]).await;
                assert!(result.unwrap_err().contains("no authorized provider route"));
                std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
                let result = super::run(vec![command.into(), policy.clone(), task.clone()]).await;
                assert_eq!(
                    result.unwrap_err(),
                    "could not load the operator policy file"
                );
                std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
        }
        std::fs::remove_dir_all(&directory).expect("remove test directory");
    }

    #[tokio::test]
    async fn account_observations_require_explicit_arguments_before_setup() {
        let result = super::run(vec!["observe-experiential-account".into()]).await;
        assert_eq!(
            result.unwrap_err(),
            "usage: observe-experiential-account <expected-model-slug>"
        );
        let result = super::run(vec!["observe-experiential-route".into(), "deepseek".into()]).await;
        assert_eq!(
            result.unwrap_err(),
            "usage: observe-experiential-route <expected-model-slug> <route-id>"
        );
        #[cfg(unix)]
        for command in [
            "observe-codex-account",
            "assess-codex-quota",
            "observe-claude-account",
        ] {
            let result = super::run(vec![command.into(), "/unopened/executable".into()]).await;
            assert_eq!(
                result.unwrap_err(),
                format!("usage: {command} <absolute-native-cli> <absolute-private-profile>")
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn claude_default_account_requires_explicit_arguments_before_setup() {
        let result = super::run(vec![
            "observe-claude-default-account".into(),
            "/unopened/executable".into(),
        ])
        .await;
        assert_eq!(
            result.unwrap_err(),
            "usage: observe-claude-default-account <absolute-native-cli> <absolute-private-profile>"
        );
    }

    #[tokio::test]
    async fn compile_candidate_rejects_incomplete_invocation_before_setup() {
        for command in ["compile-candidate", "check-candidate-rust"] {
            let result = super::run(vec![command.into(), "/missing/policy".into()]).await;
            if cfg!(target_os = "linux") {
                assert!(
                    result
                        .unwrap_err()
                        .starts_with(&format!("usage: {command}"))
                );
            } else {
                assert_eq!(result.unwrap_err(), format!("{command} requires Linux"));
            }
        }
    }

    #[test]
    fn candidate_arguments_reject_zero_issue_before_setup() {
        assert_eq!(
            CandidateArgs::parse(
                "policy.json",
                "0",
                "00000000-0000-0000-0000-000000000001",
                "codex/issue-7-op-00000000-0000-0000-0000-000000000001",
                &"a".repeat(40),
            )
            .err()
            .as_deref(),
            Some("issue number must be a positive integer")
        );
    }

    #[test]
    fn candidate_arguments_reject_nil_operation_before_setup() {
        assert_eq!(
            CandidateArgs::parse(
                "policy.json",
                "7",
                "00000000-0000-0000-0000-000000000000",
                "codex/issue-7-op-00000000-0000-0000-0000-000000000001",
                &"a".repeat(40),
            )
            .err()
            .as_deref(),
            Some("operation id must be a non-nil UUID")
        );
    }

    #[test]
    fn candidate_arguments_parse_issue_and_non_nil_operation_uuid() {
        let operation_id =
            Uuid::parse_str("00000000-0000-0000-0000-000000000001").expect("fixture UUID is valid");
        let expected_head_sha = "a".repeat(40);
        let parsed = CandidateArgs::parse(
            "policy.json",
            "7",
            "00000000-0000-0000-0000-000000000001",
            "codex/issue-7-op-00000000-0000-0000-0000-000000000001",
            &expected_head_sha,
        )
        .expect("valid CLI values parse");
        assert_eq!(parsed.issue_number, 7);
        assert_eq!(parsed.operation_id, operation_id);
    }

    #[test]
    fn merge_boundary_arguments_reject_zero_ruleset_id() {
        assert_eq!(
            MergeBoundaryArgs::parse("policy.toml", "0", "123")
                .err()
                .as_deref(),
            Some("ruleset id must be a positive integer")
        );
    }

    #[test]
    fn merge_boundary_arguments_reject_zero_merge_app_id() {
        assert_eq!(
            MergeBoundaryArgs::parse("policy.toml", "12", "0")
                .err()
                .as_deref(),
            Some("merge app id must be a positive integer")
        );
    }

    #[test]
    fn merge_boundary_arguments_parse_positive_ids() {
        let parsed =
            MergeBoundaryArgs::parse("policy.toml", "12", "123").expect("positive IDs parse");
        assert_eq!(parsed.policy_path, "policy.toml");
        assert_eq!(parsed.ruleset_id.get(), 12);
        assert_eq!(parsed.merge_app_id.get(), 123);
    }

    #[tokio::test]
    async fn merge_boundary_rejects_incomplete_invocation_before_setup() {
        let usage = "usage: observe-merge-boundary <policy-file> <ruleset-id> <merge-app-id>";
        for args in [
            vec!["observe-merge-boundary".into()],
            vec![
                "observe-merge-boundary".into(),
                "policy.toml".into(),
                "12".into(),
                "123".into(),
                "extra".into(),
            ],
        ] {
            assert_eq!(super::run(args).await.unwrap_err(), usage);
        }
    }

    #[tokio::test]
    async fn merge_boundary_parses_ids_before_environment_or_policy_setup() {
        assert_eq!(
            super::run(vec![
                "observe-merge-boundary".into(),
                "unread-policy.toml".into(),
                "0".into(),
                "123".into(),
            ])
            .await
            .unwrap_err(),
            "ruleset id must be a positive integer"
        );
        assert_eq!(
            super::run(vec![
                "observe-merge-boundary".into(),
                "unread-policy.toml".into(),
                "12".into(),
                "0".into(),
            ])
            .await
            .unwrap_err(),
            "merge app id must be a positive integer"
        );
    }

    #[test]
    fn candidate_error_mapping_is_static_and_distinguishes_no_candidate() {
        assert_eq!(
            map_candidate_error(GitHubError::PullCandidateNotFound),
            "no matching candidate was observed; this does not prove create failure or authorize operation completion, retry, or merge"
        );
        assert_eq!(
            map_candidate_error(GitHubError::Unavailable),
            "candidate observation failed; operation completion, retry, and merge are not authorized"
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_argument_returns_static_error_without_exposing_input() {
        use std::os::unix::ffi::OsStringExt;

        let invalid_argument = OsString::from_vec(vec![0xff, b's', b'e', b'c', b'r', b'e', b't']);
        assert_eq!(
            utf8_args([invalid_argument]),
            Err("arguments must be valid UTF-8")
        );
    }
}
