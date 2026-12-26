//! Fixed read-only nerdctl command recipes. They deliberately expose no
//! arbitrary subcommand, shell, environment, image pull, or mutation action.
//! The caller must independently pin/recheck the trusted binary, config,
//! private state and local daemon transport before issuing the command.
//! These recipes also keep inspect's local data writes out of the existing
//! nerdctl data root; they are not proof that a CLI call has no side effects.

use std::{
    ffi::OsString,
    path::{Component, Path, PathBuf},
};

use crate::containerd_preflight::ContainerdScope;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NerdctlRecipeError {
    UnsafePath,
    InvalidIdentity,
}

pub struct NerdctlReadRecipe {
    executable: PathBuf,
    work_root: PathBuf,
    host_uid: u32,
    scope: ContainerdScope,
}

impl NerdctlReadRecipe {
    /// Only a trusted operator can choose these paths. The home, data and
    /// config paths must be provisioned as private, isolated, empty state
    /// before a future transport uses this recipe. No files are created here.
    pub fn new(
        executable: PathBuf,
        work_root: PathBuf,
        host_uid: u32,
        scope: ContainerdScope,
    ) -> Result<Self, NerdctlRecipeError> {
        if host_uid == 0 {
            return Err(NerdctlRecipeError::InvalidIdentity);
        }
        if !safe_absolute(&executable)
            || !safe_absolute(&work_root)
            || executable.starts_with(&work_root)
        {
            return Err(NerdctlRecipeError::UnsafePath);
        }
        Ok(Self {
            executable,
            work_root,
            host_uid,
            scope,
        })
    }

    /// Exact arguments for native info within the selected rootless mount
    /// namespace. This uses the path inside that namespace; the independently
    /// checked host-side socket is /proc/<child_pid>/root/run/containerd/...
    pub fn info_args(&self) -> Vec<OsString> {
        let mut args = self.common_args();
        args.extend(["info", "--mode=native", "--format", "{{json .}}"].map(OsString::from));
        args
    }

    /// Inspect one locally available, directly pinned platform manifest.
    /// No image pull command is exposed.
    pub fn image_inspect_args(
        &self,
        image: &str,
        architecture: &str,
    ) -> Result<Vec<OsString>, NerdctlRecipeError> {
        if !crate::containerd_preflight::is_digest_image(image)
            || image.starts_with('-')
            || !matches!(architecture, "amd64" | "arm64")
        {
            return Err(NerdctlRecipeError::InvalidIdentity);
        }
        let mut args = self.common_args();
        args.extend([
            "image".into(),
            "inspect".into(),
            "--mode=native".into(),
            format!("--platform=linux/{architecture}").into(),
            "--".into(),
            image.into(),
        ]);
        Ok(args)
    }

    /// Prefix and name lookup are forbidden. Native inspect itself may create
    /// its own local datastore directories; the data root is isolated.
    pub fn inspect_args(&self, id: &str) -> Result<Vec<OsString>, NerdctlRecipeError> {
        if id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(NerdctlRecipeError::InvalidIdentity);
        }
        let mut args = self.common_args();
        args.extend(["container", "inspect", "--mode=native", "--", id].map(OsString::from));
        Ok(args)
    }

    pub(crate) fn scope(&self) -> &ContainerdScope {
        &self.scope
    }

    pub(crate) fn host_uid(&self) -> u32 {
        self.host_uid
    }

    pub fn executable(&self) -> &Path {
        &self.executable
    }

    pub fn directory(&self) -> &Path {
        &self.work_root
    }

    /// The future caller must env_clear() and install only this map.
    /// In particular no DOCKER_*, ambient NERDCTL_*, containerd endpoint,
    /// credentials, or user-provided config env can affect it.
    pub fn environment(&self) -> [(OsString, OsString); 7] {
        let runtime = format!("/run/user/{}", self.host_uid);
        [
            ("HOME".into(), self.work_root.join("home").into_os_string()),
            (
                "XDG_CONFIG_HOME".into(),
                self.work_root.join("config").into_os_string(),
            ),
            (
                "XDG_DATA_HOME".into(),
                self.work_root.join("data").into_os_string(),
            ),
            ("XDG_RUNTIME_DIR".into(), runtime.clone().into()),
            (
                "ROOTLESSKIT_STATE_DIR".into(),
                format!("{runtime}/containerd-rootless").into(),
            ),
            (
                "NERDCTL_TOML".into(),
                self.work_root.join("nerdctl.toml").into_os_string(),
            ),
            ("PATH".into(), "/usr/sbin:/usr/bin:/sbin:/bin".into()),
        ]
    }

    pub(crate) fn common_args(&self) -> Vec<OsString> {
        vec![
            "--address=/run/containerd/containerd.sock".into(),
            "--namespace".into(),
            self.scope.namespace().into(),
            "--snapshotter".into(),
            self.scope.snapshotter().into(),
            "--cgroup-manager=systemd".into(),
            "--data-root".into(),
            self.work_root.join("nerdctl-data").into_os_string(),
        ]
    }
}

fn safe_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path != Path::new("/")
        && path
            .components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
        && path
            .to_str()
            .is_some_and(|text| !text.contains(['\0', '\n', '\r']))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::containerd_preflight::ContainerdDaemonIdentity;
    use uuid::Uuid;

    fn scope() -> ContainerdScope {
        ContainerdScope::new(
            Uuid::new_v4(),
            ContainerdDaemonIdentity {
                uuid: Uuid::new_v4(),
                pid: 42,
                pid_namespace_inode: 123,
            },
            "overlayfs",
        )
        .unwrap()
    }

    #[test]
    fn recipe_has_fixed_scope_and_no_ambient_settings() {
        let scope = scope();
        let namespace = scope.namespace().to_owned();
        let recipe = NerdctlReadRecipe::new(
            "/usr/local/bin/nerdctl".into(),
            "/home/test/private-work".into(),
            1000,
            scope,
        )
        .unwrap();
        let args = recipe.info_args();
        assert_eq!(
            args,
            [
                "--address=/run/containerd/containerd.sock",
                "--namespace",
                &namespace,
                "--snapshotter",
                "overlayfs",
                "--cgroup-manager=systemd",
                "--data-root",
                "/home/test/private-work/nerdctl-data",
                "info",
                "--mode=native",
                "--format",
                "{{json .}}",
            ]
            .map(OsString::from)
        );
        let env = recipe.environment();
        assert_eq!(env.len(), 7);
        assert!(env.contains(&(
            "NERDCTL_TOML".into(),
            "/home/test/private-work/nerdctl.toml".into()
        )));
        assert!(env.contains(&(
            "ROOTLESSKIT_STATE_DIR".into(),
            "/run/user/1000/containerd-rootless".into()
        )));
        assert!(recipe.inspect_args("--help").is_err());
        assert!(recipe.inspect_args("short").is_err());
        let id = "a".repeat(64);
        assert!(
            recipe.inspect_args(&id).unwrap().ends_with(
                &["container", "inspect", "--mode=native", "--", &id].map(OsString::from)
            )
        );
    }

    #[test]
    fn unsafe_paths_and_root_user_rejected() {
        for (exe, root, uid) in [
            ("nerdctl", "/home/test/private-work", 1000),
            ("/usr/local/bin/nerdctl", "/", 1000),
            ("/usr/local/bin/nerdctl", "/home/test/../other", 1000),
            (
                "/home/test/private-work/nerdctl",
                "/home/test/private-work",
                1000,
            ),
            ("/usr/local/bin/nerdctl", "/home/test/private-work", 0),
        ] {
            assert!(NerdctlReadRecipe::new(exe.into(), root.into(), uid, scope()).is_err());
        }
    }
}
