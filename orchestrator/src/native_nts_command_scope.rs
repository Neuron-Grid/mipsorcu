//! Pure contract for observations of the private chrony command directory.
//!
//! This is only a shape/identity contract for a future trusted observer.
//! The pure contract opens no path; the separate observer holds read-only
//! pathname handles. Neither contacts a socket, and no launch or stop
//! proof is minted. A live supervisor must separately prove the namespace,
//! held dirfd, complete entries, owning process/socket, mount and FD state,
//! the absence (or independently proven stop) of every other process, and
//! the exact pinned chronyc binary and request before accepting any report.

pub mod observer;

use std::fmt;

use crate::native_nts_collector::{NTS_COMMAND_DIR_MODE, NTS_RUN_GID, NTS_RUN_UID};

const DIRECTORY: u32 = 0o040000;
const UNIX_SOCKET: u32 = 0o140000;
const COMMAND_NAME: &str = "chronyd.sock";

/// Metadata from an independently held, no-follow observation, expressed
/// in the guest user/mount namespace. Host UID or pathname alone is not
/// interchangeable with this observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtsCommandNode {
    pub device: u64,
    pub inode: u64,
    /// The live observer requires STATX_MNT_ID_UNIQUE, never a legacy ID.
    pub mount_id: u64,
    pub uid: u32,
    pub gid: u32,
    /// Full Unix st_mode including the file type.
    pub mode: u32,
    pub links: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtsCommandEntry<'a> {
    pub name: &'a str,
    pub node: NtsCommandNode,
}

/// Complete listing of the command directory, without "." or "..".
/// Any listing/provenance error must be fatal before calling this API.
#[derive(Debug, Clone, Copy)]
pub struct NtsCommandObservation<'a> {
    pub directory: NtsCommandNode,
    pub entries: &'a [NtsCommandEntry<'a>],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtsCommandScopeError {
    InvalidDirectory,
    UnexpectedEntries,
    InvalidSocket,
    IdentityChanged,
}

impl fmt::Display for NtsCommandScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidDirectory => "invalid NTS command directory observation",
            Self::UnexpectedEntries => "unexpected NTS command directory entries",
            Self::InvalidSocket => "invalid NTS command socket observation",
            Self::IdentityChanged => "NTS command directory or socket identity changed",
        })
    }
}
impl std::error::Error for NtsCommandScopeError {}

/// Configuration evidence only. It cannot establish an exclusive scope by
/// itself and must never be used as an execution authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmptyCommandDirectory {
    directory: NtsCommandNode,
}

/// Identity of the directory and the idle server socket. The private
/// chronyc reply directories must be absent at both idle observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdleCommandDirectory {
    directory: NtsCommandNode,
    socket: NtsCommandNode,
}

fn fixed_owner(node: NtsCommandNode) -> bool {
    node.uid == NTS_RUN_UID && node.gid == NTS_RUN_GID
}
fn identified(node: NtsCommandNode) -> bool {
    // st_dev may legitimately be 0 in a virtual filesystem.
    node.inode > 0 && node.mount_id > 0
}

fn check_directory(node: NtsCommandNode) -> Result<(), NtsCommandScopeError> {
    if !fixed_owner(node)
        || !identified(node)
        || node.mode != (DIRECTORY | NTS_COMMAND_DIR_MODE)
        || node.links == 0
    {
        return Err(NtsCommandScopeError::InvalidDirectory);
    }
    Ok(())
}

fn check_socket(
    directory: NtsCommandNode,
    node: NtsCommandNode,
) -> Result<(), NtsCommandScopeError> {
    // Linux bind() with umask 077 produces mode 0700. Do not accept
    // alternate writable ownership, symbolic links, or nested mounts.
    if !fixed_owner(node)
        || !identified(node)
        || node.mode != (UNIX_SOCKET | 0o700)
        || node.links != 1
        || node.device != directory.device
        || node.mount_id != directory.mount_id
        || node.inode == directory.inode
    {
        return Err(NtsCommandScopeError::InvalidSocket);
    }
    Ok(())
}

impl EmptyCommandDirectory {
    /// Initial held gate: directory must be genuinely empty. In particular,
    /// chronyd's unlink-before-bind must never operate on a leftover path.
    pub fn check(observation: NtsCommandObservation<'_>) -> Result<Self, NtsCommandScopeError> {
        check_directory(observation.directory)?;
        if !observation.entries.is_empty() {
            return Err(NtsCommandScopeError::UnexpectedEntries);
        }
        Ok(Self {
            directory: observation.directory,
        })
    }

    /// After start, before a trusted sequential chronyc request: only the
    /// expected daemon pathname may exist. Prove its actual AF_UNIX datagram
    /// listener and process identity separately, not just inode metadata.
    pub fn check_idle(
        &self,
        observation: NtsCommandObservation<'_>,
    ) -> Result<IdleCommandDirectory, NtsCommandScopeError> {
        if observation.directory != self.directory {
            return Err(NtsCommandScopeError::IdentityChanged);
        }
        let [entry] = observation.entries else {
            return Err(NtsCommandScopeError::UnexpectedEntries);
        };
        if entry.name != COMMAND_NAME {
            return Err(NtsCommandScopeError::UnexpectedEntries);
        }
        check_socket(self.directory, entry.node)?;
        Ok(IdleCommandDirectory {
            directory: self.directory,
            socket: entry.node,
        })
    }

    /// After separately proven stop of the whole scope. Empty alone
    /// never means stopped; a killed daemon may leave its socket behind.
    /// Residue is refusal, not permission to recursively clean/restart.
    pub fn check_empty_after_stop(
        &self,
        observation: NtsCommandObservation<'_>,
    ) -> Result<(), NtsCommandScopeError> {
        let current = Self::check(observation)?;
        if current != *self {
            return Err(NtsCommandScopeError::IdentityChanged);
        }
        Ok(())
    }
}

impl IdleCommandDirectory {
    /// Only the observed pathname node, not the AF_UNIX socket inode.
    pub(crate) fn pathname_node(&self) -> NtsCommandNode {
        self.socket
    }

    /// Recheck after each independently stopped chronyc invocation and before
    /// the next. Reject replacements and any surviving chronyc subtree.
    pub fn recheck(
        &self,
        observation: NtsCommandObservation<'_>,
    ) -> Result<(), NtsCommandScopeError> {
        let initial = EmptyCommandDirectory {
            directory: self.directory,
        };
        if initial.check_idle(observation)? != *self {
            return Err(NtsCommandScopeError::IdentityChanged);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory() -> NtsCommandNode {
        NtsCommandNode {
            device: 31,
            inode: 1,
            mount_id: 11,
            uid: NTS_RUN_UID,
            gid: NTS_RUN_GID,
            mode: DIRECTORY | 0o700,
            links: 2,
        }
    }
    fn socket() -> NtsCommandNode {
        NtsCommandNode {
            inode: 2,
            mode: UNIX_SOCKET | 0o700,
            links: 1,
            ..directory()
        }
    }
    fn observation<'a>(entries: &'a [NtsCommandEntry<'a>]) -> NtsCommandObservation<'a> {
        NtsCommandObservation {
            directory: directory(),
            entries,
        }
    }
    fn daemon() -> NtsCommandEntry<'static> {
        NtsCommandEntry {
            name: COMMAND_NAME,
            node: socket(),
        }
    }

    #[test]
    fn exact_empty_idle_recheck_empty_lifecycle_is_only_metadata() {
        let initial = EmptyCommandDirectory::check(observation(&[])).unwrap();
        assert!(initial.check_idle(observation(&[])).is_err());
        let idle = initial.check_idle(observation(&[daemon()])).unwrap();
        idle.recheck(observation(&[daemon()])).unwrap();
        initial.check_empty_after_stop(observation(&[])).unwrap();
        assert!(
            initial
                .check_empty_after_stop(observation(&[daemon()]))
                .is_err()
        );
    }

    #[test]
    fn refuses_any_preexisting_or_surviving_socket_and_client_subtree() {
        let initial = EmptyCommandDirectory::check(observation(&[])).unwrap();
        let idle = initial.check_idle(observation(&[daemon()])).unwrap();
        for name in [COMMAND_NAME, "chronyc.42", "unexpected", ".", ".."] {
            let entry = NtsCommandEntry {
                name,
                node: socket(),
            };
            assert!(EmptyCommandDirectory::check(observation(&[entry])).is_err());
            assert!(idle.recheck(observation(&[daemon(), entry])).is_err());
            assert!(
                initial
                    .check_empty_after_stop(observation(&[entry]))
                    .is_err()
            );
        }
    }

    #[test]
    fn rejects_owner_mode_type_link_and_nested_mount_mismatches() {
        let initial = EmptyCommandDirectory::check(observation(&[])).unwrap();
        for node in [
            NtsCommandNode {
                uid: 0,
                ..directory()
            },
            NtsCommandNode {
                uid: 65534,
                gid: 65534,
                ..directory()
            },
            NtsCommandNode {
                gid: 0,
                ..directory()
            },
            NtsCommandNode {
                mode: DIRECTORY | 0o770,
                ..directory()
            },
            NtsCommandNode {
                mode: 0o120700,
                ..directory()
            },
            NtsCommandNode {
                mode: DIRECTORY | 0o4700,
                ..directory()
            },
            NtsCommandNode {
                inode: 0,
                ..directory()
            },
            NtsCommandNode {
                mount_id: 0,
                ..directory()
            },
        ] {
            assert!(
                EmptyCommandDirectory::check(NtsCommandObservation {
                    directory: node,
                    entries: &[]
                })
                .is_err()
            );
        }
        for node in [
            NtsCommandNode { uid: 0, ..socket() },
            NtsCommandNode {
                uid: 65534,
                gid: 65534,
                ..socket()
            },
            NtsCommandNode { gid: 0, ..socket() },
            NtsCommandNode {
                mode: UNIX_SOCKET | 0o777,
                ..socket()
            },
            NtsCommandNode {
                mode: 0o100700,
                ..socket()
            },
            NtsCommandNode {
                mode: 0o120777,
                ..socket()
            },
            NtsCommandNode {
                links: 2,
                ..socket()
            },
            NtsCommandNode {
                inode: directory().inode,
                ..socket()
            },
            NtsCommandNode {
                inode: 0,
                ..socket()
            },
            NtsCommandNode {
                device: 32,
                ..socket()
            },
            NtsCommandNode {
                mount_id: 12,
                ..socket()
            },
        ] {
            assert!(
                initial
                    .check_idle(observation(&[NtsCommandEntry {
                        name: COMMAND_NAME,
                        node
                    }]))
                    .is_err()
            );
        }
    }

    #[test]
    fn refuses_directory_replacement_and_socket_rebind_after_idle() {
        let initial = EmptyCommandDirectory::check(observation(&[])).unwrap();
        let idle = initial.check_idle(observation(&[daemon()])).unwrap();
        for directory in [
            NtsCommandNode {
                inode: 3,
                ..directory()
            },
            NtsCommandNode {
                mount_id: 12,
                ..directory()
            },
            NtsCommandNode {
                device: 32,
                ..directory()
            },
        ] {
            assert!(
                initial
                    .check_idle(NtsCommandObservation {
                        directory,
                        entries: &[daemon()]
                    })
                    .is_err()
            );
            assert!(
                initial
                    .check_empty_after_stop(NtsCommandObservation {
                        directory,
                        entries: &[]
                    })
                    .is_err()
            );
        }
        let replacement = NtsCommandEntry {
            name: COMMAND_NAME,
            node: NtsCommandNode {
                inode: 7,
                ..socket()
            },
        };
        assert!(idle.recheck(observation(&[replacement])).is_err());
        assert!(idle.recheck(observation(&[])).is_err());
    }
}
