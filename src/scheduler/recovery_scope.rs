//! Optional single-host scheduler recovery scope. The trusted host administrator
//! provisions one persistent file and uses the same path for server and recovery.
//! The kernel lock is retained until server process exit, not merely task exit.
#[cfg(unix)]
mod unix {
    use std::fs::{File, Metadata, OpenOptions};
    use std::io::{Read, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;

    use sha3::{Digest, Sha3_256};
    use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
    use uuid::Uuid;

    const SCOPE_ENV: &str = "MIPSORCU_SCHEDULER_RECOVERY_SCOPE";
    static SERVER_SCOPE: OnceLock<RecoveryScope> = OnceLock::new();

    pub(crate) struct RecoveryScope {
        file: File,
        path: PathBuf,
        seed: [u8; 32],
        device: u64,
        inode: u64,
    }

    fn validated_parent(path: &Path) -> Result<Metadata, &'static str> {
        if !path.is_absolute() {
            return Err("scheduler_recovery_scope_path_invalid");
        }
        let parent = path
            .parent()
            .ok_or("scheduler_recovery_scope_path_invalid")?;
        if parent
            .canonicalize()
            .map_err(|_| "scheduler_recovery_scope_path_invalid")?
            != parent
        {
            return Err("scheduler_recovery_scope_path_invalid");
        }
        let metadata = parent
            .metadata()
            .map_err(|_| "scheduler_recovery_scope_path_invalid")?;
        if !metadata.is_dir() || metadata.mode() & 0o7777 != 0o700 {
            return Err("scheduler_recovery_scope_parent_invalid");
        }
        Ok(metadata)
    }

    fn valid_metadata(metadata: &Metadata, parent: &Metadata) -> bool {
        metadata.is_file()
            && metadata.uid() == parent.uid()
            && metadata.gid() == parent.gid()
            && metadata.mode() & 0o7777 == 0o600
            && metadata.nlink() == 1
            && metadata.len() == 32
            && metadata.ino() != 0
    }

    impl RecoveryScope {
        pub(crate) fn open(path: &Path, create: bool) -> Result<Self, &'static str> {
            let parent = validated_parent(path)?;
            let options = || {
                let mut options = OpenOptions::new();
                options
                    .read(true)
                    .write(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                options
            };
            if create {
                match options().create_new(true).open(path) {
                    Ok(mut file) => {
                        // Never replace, truncate, or repair an existing scope.
                        file.try_lock()
                            .map_err(|_| "scheduler_recovery_scope_busy")?;
                        let mut seed = [0u8; 32];
                        getrandom::fill(&mut seed)
                            .map_err(|_| "scheduler_recovery_scope_random_failed")?;
                        file.write_all(&seed)
                            .map_err(|_| "scheduler_recovery_scope_write_failed")?;
                        file.sync_all()
                            .map_err(|_| "scheduler_recovery_scope_sync_failed")?;
                        File::open(
                            path.parent()
                                .ok_or("scheduler_recovery_scope_path_invalid")?,
                        )
                        .and_then(|dir| dir.sync_all())
                        .map_err(|_| "scheduler_recovery_scope_sync_failed")?;
                        return Self::from_locked(path, file, parent);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(_) => return Err("scheduler_recovery_scope_create_failed"),
                }
            }
            let file = options()
                .open(path)
                .map_err(|_| "scheduler_recovery_scope_open_failed")?;
            file.try_lock()
                .map_err(|_| "scheduler_recovery_scope_busy")?;
            Self::from_locked(path, file, parent)
        }

        fn from_locked(
            path: &Path,
            mut file: File,
            parent: Metadata,
        ) -> Result<Self, &'static str> {
            use std::io::Seek;
            let metadata = file
                .metadata()
                .map_err(|_| "scheduler_recovery_scope_metadata_failed")?;
            if !valid_metadata(&metadata, &parent) {
                return Err("scheduler_recovery_scope_invalid");
            }
            file.rewind()
                .map_err(|_| "scheduler_recovery_scope_read_failed")?;
            let mut seed = [0u8; 32];
            file.read_exact(&mut seed)
                .map_err(|_| "scheduler_recovery_scope_read_failed")?;
            if seed == [0u8; 32] {
                return Err("scheduler_recovery_scope_invalid");
            }
            let scope = Self {
                file,
                path: path.to_path_buf(),
                seed,
                device: metadata.dev(),
                inode: metadata.ino(),
            };
            scope.recheck()?;
            Ok(scope)
        }

        pub(crate) fn recheck(&self) -> Result<(), &'static str> {
            use std::os::unix::fs::FileExt;
            let parent = validated_parent(&self.path)?;
            let held = self
                .file
                .metadata()
                .map_err(|_| "scheduler_recovery_scope_metadata_failed")?;
            let named = self
                .path
                .symlink_metadata()
                .map_err(|_| "scheduler_recovery_scope_metadata_failed")?;
            let mut seed = [0u8; 32];
            self.file
                .read_exact_at(&mut seed, 0)
                .map_err(|_| "scheduler_recovery_scope_read_failed")?;
            if !valid_metadata(&held, &parent)
                || !valid_metadata(&named, &parent)
                || held.dev() != self.device
                || held.ino() != self.inode
                || named.dev() != self.device
                || named.ino() != self.inode
                || seed != self.seed
            {
                return Err("scheduler_recovery_scope_changed");
            }
            Ok(())
        }

        pub(crate) fn owner(&self, job: &str, slot: OffsetDateTime) -> Result<Uuid, &'static str> {
            self.recheck()?;
            if !super::eligible(job) {
                return Err("scheduler_recovery_job_unsupported");
            }
            let slot = slot
                .to_offset(UtcOffset::UTC)
                .format(&Rfc3339)
                .map_err(|_| "scheduler_recovery_scope_slot_invalid")?;
            let mut hasher = Sha3_256::new();
            hasher.update(b"mipsorcu.scheduler.owner.scope.v1\0");
            hasher.update(self.device.to_be_bytes());
            hasher.update(self.inode.to_be_bytes());
            hasher.update(self.seed);
            hasher.update((job.len() as u64).to_be_bytes());
            hasher.update(job.as_bytes());
            hasher.update((slot.len() as u64).to_be_bytes());
            hasher.update(slot.as_bytes());
            let mut bytes = [0; 16];
            bytes.copy_from_slice(&hasher.finalize()[..16]);
            Ok(uuid::Builder::from_random_bytes(bytes).into_uuid())
        }
    }

    pub(crate) fn init_server_scope() -> Result<(), &'static str> {
        if let Some(path) = std::env::var_os(SCOPE_ENV) {
            let scope = RecoveryScope::open(Path::new(&path), true)?;
            SERVER_SCOPE
                .set(scope)
                .map_err(|_| "scheduler_recovery_scope_already_initialized")?;
        }
        Ok(())
    }

    pub(crate) fn server_owner(
        job: &str,
        slot: OffsetDateTime,
    ) -> Result<Option<Uuid>, &'static str> {
        if !super::eligible(job) {
            return Ok(None);
        }
        SERVER_SCOPE
            .get()
            .map(|scope| scope.owner(job, slot))
            .transpose()
    }

    pub(crate) fn recovery_scope() -> Result<RecoveryScope, &'static str> {
        let path = std::env::var_os(SCOPE_ENV).ok_or("scheduler_recovery_scope_not_configured")?;
        RecoveryScope::open(Path::new(&path), false)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        #[test]
        fn scope_lock_prevents_recovery_while_server_holds_and_binds_owner() {
            let mut seed = [0u8; 16];
            getrandom::fill(&mut seed).unwrap();
            let root = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("mipsorcu-scheduler-test-{}", hex::encode(seed)));
            std::fs::create_dir(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            let path = root.join("scope");
            let scope = RecoveryScope::open(&path, true).unwrap();
            let slot = OffsetDateTime::parse("2027-01-01T03:00:00Z", &Rfc3339).unwrap();
            let owner = scope.owner("monthly_hash_chain_verify", slot).unwrap();
            assert!(RecoveryScope::open(&path, false).is_err());
            assert_ne!(
                owner,
                scope.owner("monthly_signature_verify", slot).unwrap()
            );
            assert_ne!(
                owner,
                scope
                    .owner("monthly_hash_chain_verify", slot + time::Duration::days(1))
                    .unwrap()
            );
            drop(scope);
            let recovered = RecoveryScope::open(&path, false).unwrap();
            assert_eq!(
                recovered.owner("monthly_hash_chain_verify", slot).unwrap(),
                owner
            );
            assert!(recovered.owner("monthly_archive_upload", slot).is_err());
            let renamed = root.join("old");
            std::fs::rename(&path, &renamed).unwrap();
            assert!(recovered.recheck().is_err());
            drop(recovered);
            let replacement = RecoveryScope::open(&path, true).unwrap();
            assert_ne!(
                replacement
                    .owner("monthly_hash_chain_verify", slot)
                    .unwrap(),
                owner
            );
            drop(replacement);
            std::fs::remove_dir_all(root).unwrap();
        }
    }
}

#[cfg(unix)]
pub(crate) fn eligible(job: &str) -> bool {
    matches!(
        job,
        "monthly_hash_chain_verify" | "monthly_signature_verify"
    )
}

#[cfg(unix)]
pub(crate) use unix::{RecoveryScope, init_server_scope, recovery_scope, server_owner};

#[cfg(not(unix))]
pub(crate) fn init_server_scope() -> Result<(), &'static str> {
    if std::env::var_os("MIPSORCU_SCHEDULER_RECOVERY_SCOPE").is_some() {
        Err("scheduler_recovery_scope_unsupported")
    } else {
        Ok(())
    }
}
#[cfg(not(unix))]
pub(crate) fn server_owner(
    _: &str,
    _: time::OffsetDateTime,
) -> Result<Option<uuid::Uuid>, &'static str> {
    Ok(None)
}
