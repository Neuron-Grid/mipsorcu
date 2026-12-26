//! Shared checks for providers launched by the isolated offline supervisor.

use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::Path,
    process::Child,
};

const START_GATE: &str = "/run/mipsorcu/start-gate";
pub(crate) const O_NOFOLLOW: i32 = 0x20000;
pub(crate) const O_NONBLOCK: i32 = 0x800;

pub(crate) fn verify_offline_environment(runtime: &Path) -> Result<fs::Metadata, &'static str> {
    verify_network_interfaces()?;
    verify_private_runtime(runtime)
}

/// Same start gate and private runtime checks for a live route. The worker
/// holds no credential; its only network is the operator's named Docker
/// network, bound and re-inspected by the supervisor before release.
pub(crate) fn verify_live_environment(_runtime: &Path) -> Result<fs::Metadata, &'static str> {
    // Do not permit a direct CLI invocation to bypass the uninhabited outer
    // credential boundary. A released start-gate file alone cannot prove it.
    Err("independent provider boundary unavailable")
}

/// The dedicated authenticated inference container has no candidate paths.
/// Outer trusted inspection and egress qualification are still mandatory.
#[cfg(target_os = "linux")]
pub(crate) fn verify_tool_free_inference_environment(
    runtime: &Path,
    profile: &Path,
) -> Result<fs::Metadata, &'static str> {
    verify_network_interfaces()?;
    let metadata = verify_private_runtime(runtime)?;
    let socket = fs::symlink_metadata(crate::inference_egress::WORKER_GATEWAY_SOCKET)
        .map_err(|_| "inference gateway socket unavailable")?;
    if !socket.file_type().is_socket() || socket.mode() & 0o7777 != 0o600 {
        return Err("inference gateway socket invalid");
    }
    let profile_meta =
        fs::symlink_metadata(profile).map_err(|_| "inference profile unavailable")?;
    if !profile_meta.is_dir()
        || profile_meta.mode() & 0o7777 != 0o700
        || profile_meta.file_type().is_symlink()
        || fs::canonicalize(profile).map_err(|_| "inference profile unavailable")? != profile
    {
        return Err("inference profile invalid");
    }
    let mut raw = String::new();
    fs::File::open("/proc/self/mountinfo")
        .map_err(|_| "inference mounts unavailable")?
        .take(128 * 1024 + 1)
        .read_to_string(&mut raw)
        .map_err(|_| "inference mounts unavailable")?;
    verify_inference_mount_layout(&raw, runtime, profile)?;
    Ok(metadata)
}

#[cfg(target_os = "linux")]
fn verify_inference_mount_layout(
    raw: &str,
    runtime: &Path,
    profile: &Path,
) -> Result<(), &'static str> {
    if raw.is_empty() || raw.len() > 128 * 1024 {
        return Err("inference mounts unavailable");
    }
    let mut runtime_seen = false;
    let mut profile_seen = false;
    let mut gateway_seen = false;
    for line in raw.lines() {
        let (left, right) = line.split_once(" - ").ok_or("inference mount invalid")?;
        let target = left
            .split_ascii_whitespace()
            .nth(4)
            .ok_or("inference mount invalid")?;
        if target == "/source"
            || target.starts_with("/source/")
            || target == "/workspace"
            || target.starts_with("/workspace/")
        {
            return Err("candidate mount in inference worker");
        }
        if Path::new(target) == runtime {
            if runtime_seen || right.split_ascii_whitespace().next() != Some("tmpfs") {
                return Err("inference runtime mount invalid");
            }
            runtime_seen = true;
        }
        if Path::new(target) == profile {
            if profile_seen {
                return Err("inference profile mount invalid");
            }
            profile_seen = true;
        }
        if target == crate::inference_egress::WORKER_GATEWAY_SOCKET {
            let options = left
                .split_ascii_whitespace()
                .nth(5)
                .ok_or("inference mount invalid")?;
            if gateway_seen || !options.split(',').any(|option| option == "ro") {
                return Err("inference gateway mount invalid");
            }
            gateway_seen = true;
        }
    }
    if runtime_seen && profile_seen && gateway_seen {
        Ok(())
    } else {
        Err("inference mount missing")
    }
}

fn verify_private_runtime(runtime: &Path) -> Result<fs::Metadata, &'static str> {
    verify_released_gate()?;
    let metadata = fs::symlink_metadata(runtime).map_err(|_| "private runtime unavailable")?;
    if !metadata.is_dir() || metadata.nlink() < 2 || metadata.mode() & 0o777 != 0o700 {
        return Err("private runtime invalid");
    }
    let mut entries = fs::read_dir(runtime).map_err(|_| "private runtime unavailable")?;
    if entries.next().is_some() {
        return Err("private runtime not empty");
    }
    Ok(metadata)
}

pub(crate) fn verify_network_interfaces() -> Result<(), &'static str> {
    let entries = fs::read_dir("/sys/class/net").map_err(|_| "network state unavailable")?;
    let mut saw_loopback = false;
    for entry in entries {
        if entry.map_err(|_| "network state unavailable")?.file_name() != "lo" {
            return Err("unexpected network interface");
        }
        saw_loopback = true;
    }
    if !saw_loopback {
        return Err("loopback interface missing");
    }
    let flags =
        fs::read_to_string("/sys/class/net/lo/flags").map_err(|_| "network state unavailable")?;
    let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)
        .map_err(|_| "network state unavailable")?;
    if flags & 0x8 == 0 {
        return Err("loopback interface invalid");
    }
    Ok(())
}

pub(crate) fn verify_released_gate() -> Result<(), &'static str> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(START_GATE)
        .map_err(|_| "start gate unavailable")?;
    let metadata = file.metadata().map_err(|_| "start gate unavailable")?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() != 1 {
        return Err("start gate not released");
    }
    let mut byte = [0u8; 2];
    let count = file.read(&mut byte).map_err(|_| "start gate unavailable")?;
    if count != 1 || byte[0] != b'1' {
        return Err("start gate not released");
    }
    Ok(())
}

/// The supervisor bounds the container lifetime even if a descendant holds
/// the inherited pipe. Oversized output is discarded and the child reaped.
pub(crate) fn capture_stdout(mut child: Child, limit: usize) -> Result<Vec<u8>, &'static str> {
    let read_limit = u64::try_from(limit)
        .ok()
        .and_then(|limit| limit.checked_add(1));
    let mut stdout = Vec::with_capacity(limit.min(16 * 1024));
    let captured = child
        .stdout
        .take()
        .zip(read_limit)
        .is_some_and(|(pipe, read_limit)| {
            pipe.take(read_limit).read_to_end(&mut stdout).is_ok() && stdout.len() <= limit
        });
    if !captured {
        let _ = child.kill();
        let _ = child.wait();
        return Err("provider output failed");
    }
    if !child.wait().map_err(|_| "provider wait failed")?.success() {
        return Err("provider exited unsuccessfully");
    }
    if stdout.is_empty() {
        return Err("provider output empty");
    }
    Ok(stdout)
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn tool_free_inference_mounts_reject_candidate_mounts_and_missing_profile() {
        let runtime = std::path::Path::new("/run/mipsorcu/codex");
        let profile = std::path::Path::new("/run/mipsorcu/inference-profile");
        let fixture = "1 0 0:1 / /run/mipsorcu/codex rw - tmpfs tmpfs rw\n2 0 0:2 /x /run/mipsorcu/inference-profile rw - ext4 /dev/fixture rw\n3 0 0:3 /socket /run/mipsorcu/provider-egress.sock ro - ext4 /dev/fixture rw\n";
        assert!(super::verify_inference_mount_layout(fixture, runtime, profile).is_ok());
        for path in ["/source", "/workspace", "/source/a", "/workspace/a"] {
            let input = format!("{fixture}3 0 0:3 / {path} rw - ext4 /dev/fixture rw\n");
            assert!(super::verify_inference_mount_layout(&input, runtime, profile).is_err());
        }
        let no_gateway = fixture.lines().take(2).collect::<Vec<_>>().join("\n");
        assert!(super::verify_inference_mount_layout(&no_gateway, runtime, profile).is_err());
        let writable_gateway =
            fixture.replace("provider-egress.sock ro", "provider-egress.sock rw");
        assert!(super::verify_inference_mount_layout(&writable_gateway, runtime, profile).is_err());
        assert!(super::verify_inference_mount_layout("", runtime, profile).is_err());
        assert!(
            super::verify_inference_mount_layout(fixture.lines().next().unwrap(), runtime, profile)
                .is_err()
        );
    }

    #[test]
    fn live_entrypoint_cannot_treat_a_gate_file_as_a_credential_boundary() {
        assert_eq!(
            super::verify_live_environment(std::path::Path::new("/not-a-runtime")).unwrap_err(),
            "independent provider boundary unavailable"
        );
    }
}
