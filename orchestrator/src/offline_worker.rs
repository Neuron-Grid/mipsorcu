//! Shared checks for providers launched by the isolated offline supervisor.

use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::Child,
};

const START_GATE: &str = "/run/mipsorcu/start-gate";
pub(crate) const O_NOFOLLOW: i32 = 0x20000;
pub(crate) const O_NONBLOCK: i32 = 0x800;

pub(crate) fn verify_offline_environment(runtime: &Path) -> Result<fs::Metadata, &'static str> {
    verify_network_interfaces()?;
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

fn verify_network_interfaces() -> Result<(), &'static str> {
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

fn verify_released_gate() -> Result<(), &'static str> {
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
