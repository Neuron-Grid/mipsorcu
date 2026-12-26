//! Test-only fixed guest for a future explicitly authorized native socket
//! trial. Never selected by normal cargo test, the production CLI, a model
//! or a task configuration. It uses no credentials, network or candidate.

use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    process::Stdio,
    time::Duration,
};

use tokio::net::UnixStream;

use crate::{
    agent::Cancellation,
    containerd_channel::{
        NativeWorkerResponse, read_native_worker_request, write_native_worker_response,
    },
    containerd_stream::observe_native_cli_pipes,
};

const SOCKET: &str = "/run/mipsorcu/worker-channel.sock";
use crate::containerd_synthetic_recipe::{
    CHANNEL_FIXED_INPUT as FIXED_INPUT, CHANNEL_FIXED_STDERR as FIXED_STDERR,
};
const DEADLINE: Duration = Duration::from_secs(10);

fn verify_socket_mount() -> Result<(), &'static str> {
    let path = Path::new(SOCKET);
    let meta = fs::symlink_metadata(path).map_err(|_| "socket unavailable")?;
    if !meta.file_type().is_socket() || meta.mode() & 0o7777 != 0o600 {
        return Err("socket identity invalid");
    }
    let mut raw = String::new();
    File::open("/proc/self/mountinfo")
        .map_err(|_| "mountinfo unavailable")?
        .take(128 * 1024 + 1)
        .read_to_string(&mut raw)
        .map_err(|_| "mountinfo unavailable")?;
    if raw.len() > 128 * 1024 {
        return Err("mountinfo too large");
    }
    verify_mountinfo(&raw)
}

fn verify_mountinfo(raw: &str) -> Result<(), &'static str> {
    let mut matched = false;
    for line in raw.lines() {
        let (left, _) = line.split_once(" - ").ok_or("mountinfo malformed")?;
        let mut fields = left.split_ascii_whitespace();
        let target = fields.nth(4).ok_or("mountinfo malformed")?;
        let opts = fields.next().ok_or("mountinfo malformed")?;
        if target == SOCKET {
            if matched
                || !opts.split(',').any(|option| option == "ro")
                || opts.split(',').any(|option| option == "rw")
            {
                return Err("socket mount not uniquely read-only");
            }
            matched = true;
        }
    }
    if !matched {
        return Err("socket mount missing");
    }
    Ok(())
}

#[tokio::test]
#[ignore = "guest-only exact fixed binary fixture; requires separate operator-authorized native trial"]
async fn native_worker_channel_guest_fixed_frame() {
    assert_eq!(
        std::env::var("MIPSORCU_NATIVE_CHANNEL_FIXTURE").as_deref(),
        Ok("fixed-synthetic-v1")
    );
    crate::offline_worker::verify_network_interfaces().expect("network-none only");
    // Keep the fixed direct child of tini alive before the supervisor captures
    // its pre-connect pidfd and releases the independent guest start gate.
    tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            match crate::offline_worker::verify_released_gate() {
                Ok(()) => break,
                Err("start gate not released") => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(_) => panic!("invalid start gate"),
            }
        }
    })
    .await
    .expect("gate deadline");
    verify_socket_mount().expect("separate readonly worker socket");
    let mut stream = tokio::time::timeout(DEADLINE, UnixStream::connect(SOCKET))
        .await
        .expect("connect deadline")
        .expect("fixed socket");
    let request = read_native_worker_request(&mut stream, 4096, DEADLINE)
        .await
        .expect("single complete request");
    assert_eq!(request.input, FIXED_INPUT);
    // The supervisor needs to inspect /proc before disclosure. After the
    // authenticated request but before ANY worker child exists, protect
    // this wrapper against same-UID child ptrace/FD theft.
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .expect("wrapper not dumpable");
    let (send, receive) = tokio::sync::oneshot::channel();
    send.send(request.input).expect("fixed input");
    let child = tokio::process::Command::new("/bin/sh")
        .args(["-ec", "/bin/cat; printf 'mipsorcu-channel-stderr-v1' >&2"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("fixed local test child");
    let output = observe_native_cli_pipes(
        child,
        receive,
        4096,
        4096,
        DEADLINE,
        Cancellation::default(),
    )
    .await
    .expect("bounded direct child");
    assert_eq!(output.exit_code, 0);
    assert_eq!(output.stdout, FIXED_INPUT);
    assert_eq!(output.stderr, FIXED_STDERR);
    write_native_worker_response(
        &mut stream,
        request.binding,
        &NativeWorkerResponse {
            exit_code: 0,
            stdout: output.stdout,
            stderr: output.stderr,
        },
        4096,
        DEADLINE,
    )
    .await
    .expect("complete response");
    // This test alone cannot issue a native stop receipt. A separate host
    // observer must attest the independently held task/cgroup stop.
}

#[test]
fn native_guest_socket_mount_contract_rejects_missing_rw_and_duplicate() {
    let valid = format!("21 20 0:21 /socket {SOCKET} ro,nosuid - tmpfs tmpfs rw\n");
    assert_eq!(verify_mountinfo(&valid), Ok(()));
    assert!(verify_mountinfo(&valid.replace(" ro,nosuid", " rw,nosuid")).is_err());
    assert!(verify_mountinfo(&(valid.clone() + &valid)).is_err());
    assert!(verify_mountinfo(&valid.replace(SOCKET, "/other")).is_err());
}
