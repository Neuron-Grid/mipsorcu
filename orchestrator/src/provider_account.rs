//! Operator-only CLI observations using a dedicated, protected profile.

use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, BufReader},
    process::{Child, ChildStdout, Command},
    time::timeout,
};

use crate::{claude_account, codex_account};

const OBSERVATION_TIMEOUT: Duration = Duration::from_secs(15);
const STOP_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderAccountError {
    InvalidPaths,
    SpawnFailed,
    Transport,
    TimedOut,
    ProcessFailed,
    TerminationUnconfirmed,
    Codex(codex_account::CodexAccountError),
    Claude(claude_account::ClaudeAccountError),
}

/// Observe the subscription route and quota data reported by the native Codex CLI.
/// The operator supplies the trusted native binary and its dedicated profile.
pub async fn observe_codex_account(
    executable: &Path,
    profile: &Path,
) -> Result<codex_account::CodexAccountObservation, ProviderAccountError> {
    let (mut command, profile) = observation_command(executable, profile).await?;
    let mut child = command
        .env("CODEX_HOME", profile)
        .args([
            "app-server",
            "--listen",
            "stdio://",
            "--strict-config",
            "--config",
            "analytics.enabled=false",
        ])
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|_| ProviderAccountError::SpawnFailed)?;
    let observation = timeout(OBSERVATION_TIMEOUT, async {
        let mut writer = child.stdin.take().ok_or(ProviderAccountError::Transport)?;
        let stdout = child.stdout.take().ok_or(ProviderAccountError::Transport)?;
        let mut reader = BufReader::new(stdout);
        codex_account::observe_codex_account(&mut reader, &mut writer)
            .await
            .map_err(ProviderAccountError::Codex)
    })
    .await;

    match observation {
        Ok(Ok(observation)) => {
            let status = finish(&mut child).await?;
            if status.success() {
                Ok(observation)
            } else {
                Err(ProviderAccountError::ProcessFailed)
            }
        }
        Ok(Err(error)) => {
            stop(&mut child).await?;
            Err(error)
        }
        Err(_) => {
            stop(&mut child).await?;
            Err(ProviderAccountError::TimedOut)
        }
    }
}

/// Observe the active Claude Code auth method from `auth status`.
/// The CLI status output does not report any subscription quota.
pub async fn observe_claude_account(
    executable: &Path,
    profile: &Path,
) -> Result<(), ProviderAccountError> {
    let (mut command, profile) = observation_command(executable, profile).await?;
    command.env("CLAUDE_CONFIG_DIR", &profile);
    run_claude_observation(command, profile).await
}

/// Observe an existing macOS default subscription profile without selecting a
/// different keychain namespace. This is read-only account evidence, not a
/// production-worker authorization or a quota/billing guarantee.
///
/// The explicit profile must be the owner's private `.claude` directory.
/// Preserve no ambient environment variables: the minimal HOME/USER pair is
/// derived from the checked profile and the current OS identity.
#[cfg(target_os = "macos")]
pub async fn observe_claude_default_account(
    executable: &Path,
    profile: &Path,
) -> Result<(), ProviderAccountError> {
    if fs::symlink_metadata(profile)
        .map_err(|_| ProviderAccountError::InvalidPaths)?
        .file_type()
        .is_symlink()
    {
        return Err(ProviderAccountError::InvalidPaths);
    }
    let (mut command, canonical_profile) = observation_command(executable, profile).await?;
    if canonical_profile.file_name().and_then(|name| name.to_str()) != Some(".claude") {
        return Err(ProviderAccountError::InvalidPaths);
    }
    let home = canonical_profile
        .parent()
        .ok_or(ProviderAccountError::InvalidPaths)?;
    let metadata = fs::metadata(home).map_err(|_| ProviderAccountError::InvalidPaths)?;
    let uid =
        crate::supervisor_lock::current_uid().map_err(|_| ProviderAccountError::InvalidPaths)?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.permissions().mode() & 0o022 != 0 {
        return Err(ProviderAccountError::InvalidPaths);
    }
    let user = timeout(
        OBSERVATION_TIMEOUT,
        Command::new("/usr/bin/id")
            .arg("-un")
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| ProviderAccountError::TimedOut)?
    .map_err(|_| ProviderAccountError::ProcessFailed)?;
    if !user.status.success() || user.stdout.len() > 257 {
        return Err(ProviderAccountError::ProcessFailed);
    }
    let user = std::str::from_utf8(&user.stdout)
        .ok()
        .and_then(|name| name.strip_suffix('\n'))
        .filter(|name| {
            !name.is_empty()
                && name.len() <= 256
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        })
        .ok_or(ProviderAccountError::InvalidPaths)?;
    command.env("HOME", home).env("USER", user);
    run_claude_observation(command, canonical_profile).await
}

async fn run_claude_observation(
    mut command: Command,
    profile: PathBuf,
) -> Result<(), ProviderAccountError> {
    let mut child = command
        .args(["auth", "status", "--json"])
        .spawn()
        .map_err(|_| ProviderAccountError::SpawnFailed)?;
    let result = timeout(OBSERVATION_TIMEOUT, async {
        let stdout = child.stdout.take().ok_or(ProviderAccountError::Transport)?;
        tokio::try_join!(
            async {
                child
                    .wait()
                    .await
                    .map_err(|_| ProviderAccountError::Transport)
            },
            read_claude_stdout(stdout)
        )
    })
    .await;

    match result {
        Ok(Ok((status, output))) => {
            claude_account::parse_claude_auth_status(status.code(), &output, &profile)
                .map_err(ProviderAccountError::Claude)
        }
        Ok(Err(error)) => {
            stop(&mut child).await?;
            Err(error)
        }
        Err(_) => {
            stop(&mut child).await?;
            Err(ProviderAccountError::TimedOut)
        }
    }
}

async fn observation_command(
    executable: &Path,
    profile: &Path,
) -> Result<(Command, PathBuf), ProviderAccountError> {
    if !executable.is_absolute() || !profile.is_absolute() {
        return Err(ProviderAccountError::InvalidPaths);
    }
    let executable = executable.to_owned();
    let profile = profile.to_owned();
    let (executable, profile) = tokio::task::spawn_blocking(move || {
        let executable = fs::canonicalize(executable)?;
        let profile = fs::canonicalize(profile)?;
        let program_metadata = fs::metadata(&executable)?;
        let profile_metadata = fs::metadata(&profile)?;
        let uid = crate::supervisor_lock::current_uid()?;
        if !program_metadata.is_file()
            || (program_metadata.uid() != uid && program_metadata.uid() != 0)
            || program_metadata.permissions().mode() & 0o111 == 0
            || program_metadata.permissions().mode() & 0o6022 != 0
            || !profile_metadata.is_dir()
            || profile_metadata.uid() != uid
            || profile_metadata.permissions().mode() & 0o077 != 0
        {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
        Ok((executable, profile))
    })
    .await
    .map_err(|_| ProviderAccountError::InvalidPaths)?
    .map_err(|_| ProviderAccountError::InvalidPaths)?;
    let mut command = Command::new(executable);
    command
        .current_dir(&profile)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    Ok((command, profile))
}

async fn read_claude_stdout(stdout: ChildStdout) -> Result<Vec<u8>, ProviderAccountError> {
    let mut output = Vec::new();
    stdout
        .take(claude_account::MAX_AUTH_STATUS_BYTES as u64 + 1)
        .read_to_end(&mut output)
        .await
        .map_err(|_| ProviderAccountError::Transport)?;
    if output.len() > claude_account::MAX_AUTH_STATUS_BYTES {
        return Err(ProviderAccountError::Claude(
            claude_account::ClaudeAccountError::OutputTooLarge,
        ));
    }
    Ok(output)
}

async fn finish(child: &mut Child) -> Result<ExitStatus, ProviderAccountError> {
    if let Ok(Ok(status)) = timeout(STOP_TIMEOUT, child.wait()).await {
        return Ok(status);
    }
    stop(child).await?;
    Err(ProviderAccountError::ProcessFailed)
}

async fn stop(child: &mut Child) -> Result<(), ProviderAccountError> {
    timeout(STOP_TIMEOUT, child.kill())
        .await
        .map_err(|_| ProviderAccountError::TerminationUnconfirmed)?
        .map_err(|_| ProviderAccountError::TerminationUnconfirmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Profile(PathBuf);

    impl Profile {
        fn new() -> Self {
            use std::os::unix::fs::DirBuilderExt;

            let path = fs::canonicalize(std::env::temp_dir())
                .unwrap()
                .join(format!("mipsorcu-account-{}", uuid::Uuid::new_v4()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }

        fn fake_cli(&self, program: &str) -> PathBuf {
            let path = self.0.join("fake-cli");
            fs::write(&path, program).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            path
        }
    }

    impl Drop for Profile {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn codex_process_uses_the_operator_profile_and_closes_stdio() {
        let profile = Profile::new();
        let executable = profile.fake_cli(r##"#!/bin/sh
set -eu
test "$PWD" = "$CODEX_HOME"
test "$#" -eq 6
test "$1 $2 $3 $4 $5 $6" = 'app-server --listen stdio:// --strict-config --config analytics.enabled=false'
IFS= read -r frame
case "$frame" in *'"method":"initialize"'*) ;; *) exit 31 ;; esac
printf '%s\n' '{"id":1,"result":{}}'
IFS= read -r frame
test "$frame" = '{"method":"initialized"}'
IFS= read -r frame
case "$frame" in *'"method":"account/read"'*'"refreshToken":false'*) ;; *) exit 32 ;; esac
printf '%s\n' '{"id":2,"result":{"account":{"type":"chatgpt","planType":"pro"},"requiresOpenaiAuth":true}}'
IFS= read -r frame
case "$frame" in *'"method":"account/rateLimits/read"'*) ;; *) exit 33 ;; esac
printf '%s\n' '{"id":3,"result":{"rateLimits":{},"ordinaryUsageAllowed":true}}'
if IFS= read -r frame; then exit 34; fi
"##);
        let observation = observe_codex_account(&executable, &profile.0)
            .await
            .unwrap();
        assert_eq!(observation.plan, codex_account::CodexPlan::Pro);
        assert_eq!(observation.ordinary_usage_allowed, Some(true));
    }

    #[tokio::test]
    async fn claude_process_runs_auth_status_only() {
        let profile = Profile::new();
        let executable = profile.fake_cli(
            r##"#!/bin/sh
set -eu
test "$PWD" = "$CLAUDE_CONFIG_DIR"
test "$*" = 'auth status --json'
if IFS= read -r frame; then exit 35; fi
printf '{"authMethod":"claude.ai","configDirectory":"%s"}\n' "$CLAUDE_CONFIG_DIR"
"##,
        );
        assert_eq!(
            observe_claude_account(&executable, &profile.0).await,
            Ok(())
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn claude_default_profile_uses_only_os_identity_and_no_profile_override() {
        use std::os::unix::fs::DirBuilderExt;
        let home = Profile::new();
        let profile = home.0.join(".claude");
        fs::DirBuilder::new().mode(0o700).create(&profile).unwrap();
        let executable = home.fake_cli(
            r##"#!/bin/sh
set -eu
test "$PWD" = "$HOME/.claude"
test "$USER" = "$(/usr/bin/id -un)"
test "${CLAUDE_CONFIG_DIR+x}" != x
test "${ANTHROPIC_API_KEY+x}" != x
test "${ANTHROPIC_AUTH_TOKEN+x}" != x
test "$*" = 'auth status --json'
if IFS= read -r frame; then exit 35; fi
printf '{"authMethod":"claude.ai","configDirectory":"%s"}\n' "$HOME/.claude"
"##,
        );
        assert_eq!(
            observe_claude_default_account(&executable, &profile).await,
            Ok(())
        );
        assert_eq!(
            observe_claude_default_account(&executable, &home.0).await,
            Err(ProviderAccountError::InvalidPaths)
        );
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            observe_claude_default_account(&executable, &profile).await,
            Err(ProviderAccountError::InvalidPaths)
        );
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
        let alias = home.0.join("profile-link");
        std::os::unix::fs::symlink(&profile, &alias).unwrap();
        assert_eq!(
            observe_claude_default_account(&executable, &alias).await,
            Err(ProviderAccountError::InvalidPaths)
        );
    }

    #[tokio::test]
    async fn relative_executables_and_permissive_profiles_are_rejected_before_spawn() {
        let profile = Profile::new();
        let executable = profile.fake_cli("#!/bin/sh\nexit 100\n");
        assert_eq!(
            observe_claude_account(Path::new("fake-cli"), &profile.0).await,
            Err(ProviderAccountError::InvalidPaths),
        );
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o722)).unwrap();
        assert_eq!(
            observe_codex_account(&executable, &profile.0).await,
            Err(ProviderAccountError::InvalidPaths),
        );
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&profile.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            observe_codex_account(&executable, &profile.0).await,
            Err(ProviderAccountError::InvalidPaths),
        );
    }
}
