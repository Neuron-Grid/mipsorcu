//! Historical metadata of two already-held anonymous pipe endpoints.
//! No new descriptor, byte transfer, pipe creation or gate operation.
//! A trusted creator must separately pin the object and exclude aliases,
//! unexpected users, prior activity and any subsequent change.

use super::{BAD, Checked};
use rustix::{
    fd::{AsRawFd, OwnedFd},
    fs::{OFlags, fcntl_getfl, fstat, fstatfs},
    io::{FdFlags, fcntl_getfd},
};

const PIPEFS_MAGIC: u64 = 0x50495045;

/// Independently supplied object identity, not an observed pipe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NtsPipeIdentity {
    pub device: u64,
    pub inode: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Endpoint {
    identity: NtsPipeIdentity,
    descriptor: i32,
    filesystem: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    fd_flags: FdFlags,
    status: OFlags,
}

fn observe(fd: &OwnedFd) -> Checked<Endpoint> {
    let st = fstat(fd).map_err(|_| BAD)?;
    Ok(Endpoint {
        identity: NtsPipeIdentity {
            device: st.st_dev,
            inode: st.st_ino,
        },
        descriptor: fd.as_raw_fd(),
        filesystem: u64::try_from(fstatfs(fd).map_err(|_| BAD)?.f_type).map_err(|_| BAD)?,
        mode: st.st_mode,
        uid: st.st_uid,
        gid: st.st_gid,
        fd_flags: fcntl_getfd(fd).map_err(|_| BAD)?,
        status: fcntl_getfl(fd).map_err(|_| BAD)?,
    })
}

fn check_pair(expected: NtsPipeIdentity, pair: [Endpoint; 2]) -> Checked<()> {
    let [reader, writer] = pair;
    let access = OFlags::WRONLY | OFlags::RDWR;
    if expected.device == 0
        || expected.inode == 0
        || reader.descriptor == writer.descriptor
        || reader.status & access != OFlags::RDONLY
        || writer.status & access != OFlags::WRONLY
        || reader.mode != writer.mode
        || reader.uid != writer.uid
        || reader.gid != writer.gid
        || pair.iter().any(|e| {
            e.identity != expected
                || e.descriptor < 0
                || e.filesystem != PIPEFS_MAGIC
                || e.mode & 0o170000 != 0o010000
                || e.fd_flags != FdFlags::CLOEXEC
                || e.status.contains(OFlags::PATH)
        })
    {
        return Err(BAD);
    }
    Ok(())
}

fn check_samples(
    expected: NtsPipeIdentity,
    first: [Endpoint; 2],
    second: [Endpoint; 2],
) -> Checked<()> {
    check_pair(expected, first)?;
    check_pair(expected, second)?;
    if first != second {
        return Err(BAD);
    }
    Ok(())
}

/// Historical matching metadata backed by borrowed original endpoints.
/// No queue contents, EOF, peer ownership, exclusivity, reader state,
/// actual gate association or authorization are established.
///
/// ```compile_fail,E0616
/// use mipsorcu_orchestrator::native_nts_collector::runtime::pipe_metadata::{
///     NtsHeldPipeMetadata, NtsPipeIdentity,
/// };
/// fn forge(report: &mut NtsHeldPipeMetadata<'_>) {
///     report.identity = NtsPipeIdentity { device: 1, inode: 2 };
/// }
/// ```
pub struct NtsHeldPipeMetadata<'a> {
    identity: NtsPipeIdentity,
    endpoints: [Endpoint; 2],
    _reader: &'a OwnedFd,
    _writer: &'a OwnedFd,
}

impl NtsHeldPipeMetadata<'_> {
    pub fn identity(&self) -> NtsPipeIdentity {
        self.identity
    }

    /// Historical owner, group and mode from the matching metadata.
    pub fn owner_mode(&self) -> (u32, u32, u32) {
        let r = self.endpoints[0];
        (r.uid, r.gid, r.mode)
    }

    /// Historical file-status flags in reader/writer order. No operational
    /// pipe policy or blocking-state assertion follows from these bits.
    pub fn status_flags(&self) -> (u32, u32) {
        (
            self.endpoints[0].status.bits(),
            self.endpoints[1].status.bits(),
        )
    }
}

/// Only read-only metadata calls on already-owned pipe descriptors.
/// Requires the independently pinned identity on two matching samples.
/// No live caller is wired and tests do not invoke this function.
pub fn inspect_pipe_metadata<'a>(
    expected: NtsPipeIdentity,
    reader: &'a OwnedFd,
    writer: &'a OwnedFd,
) -> Checked<NtsHeldPipeMetadata<'a>> {
    let first = [observe(reader)?, observe(writer)?];
    let second = [observe(reader)?, observe(writer)?];
    check_samples(expected, first, second)?;
    Ok(NtsHeldPipeMetadata {
        identity: first[0].identity,
        endpoints: first,
        _reader: reader,
        _writer: writer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_nts_held_pipe_metadata_rejects_identity_role_and_sample_changes() {
        let identity = NtsPipeIdentity {
            device: 1,
            inode: 2,
        };
        let reader = Endpoint {
            identity,
            descriptor: 3,
            filesystem: PIPEFS_MAGIC,
            mode: 0o010600,
            uid: 10001,
            gid: 10001,
            fd_flags: FdFlags::CLOEXEC,
            status: OFlags::RDONLY,
        };
        let writer = Endpoint {
            descriptor: 4,
            status: OFlags::WRONLY,
            ..reader
        };
        let good = [reader, writer];
        check_samples(identity, good, good).unwrap();
        assert!(
            check_samples(
                NtsPipeIdentity {
                    inode: 0,
                    ..identity
                },
                good,
                good
            )
            .is_err()
        );
        assert!(
            check_samples(
                NtsPipeIdentity {
                    device: 0,
                    ..identity
                },
                good,
                good
            )
            .is_err()
        );
        assert!(
            check_samples(
                NtsPipeIdentity {
                    inode: 3,
                    ..identity
                },
                good,
                good
            )
            .is_err()
        );
        assert!(check_samples(identity, [writer, reader], [writer, reader]).is_err());
        for bad in [
            Endpoint {
                identity: NtsPipeIdentity {
                    device: 3,
                    ..identity
                },
                ..reader
            },
            Endpoint {
                identity: NtsPipeIdentity {
                    inode: 3,
                    ..identity
                },
                ..reader
            },
            Endpoint {
                filesystem: 1,
                ..reader
            },
            Endpoint {
                mode: 0o100600,
                ..reader
            },
            Endpoint { uid: 2, ..reader },
            Endpoint { gid: 2, ..reader },
            Endpoint {
                fd_flags: FdFlags::empty(),
                ..reader
            },
            Endpoint {
                status: OFlags::PATH,
                ..reader
            },
            Endpoint {
                status: OFlags::RDWR,
                ..reader
            },
            Endpoint {
                status: OFlags::WRONLY,
                ..reader
            },
            Endpoint {
                descriptor: 4,
                ..reader
            },
            Endpoint {
                descriptor: -1,
                ..reader
            },
        ] {
            let wrong = [bad, writer];
            assert!(check_samples(identity, good, wrong).is_err());
            assert!(check_samples(identity, wrong, good).is_err());
            assert!(check_samples(identity, wrong, wrong).is_err());
        }
        let changed = [
            Endpoint {
                status: OFlags::RDONLY | OFlags::NONBLOCK,
                ..reader
            },
            writer,
        ];
        check_samples(identity, changed, changed).unwrap();
        assert!(check_samples(identity, good, changed).is_err());
        for bad in [
            Endpoint {
                status: OFlags::RDONLY,
                ..writer
            },
            Endpoint {
                status: OFlags::RDWR,
                ..writer
            },
            Endpoint {
                fd_flags: FdFlags::empty(),
                ..writer
            },
        ] {
            assert!(check_samples(identity, [reader, bad], [reader, bad]).is_err());
        }
    }
}
