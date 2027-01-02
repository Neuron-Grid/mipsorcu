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
        parent_device: u64,
        parent_inode: u64,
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
                parent_device: parent.dev(),
                parent_inode: parent.ino(),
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
            if parent.dev() != self.parent_device
                || parent.ino() != self.parent_inode
                || !valid_metadata(&held, &parent)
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

    use crate::ledger::{LedgerEntryType, LedgerResult, SignedLedgerEntry};
    use crate::server::supabase::SchedulerLease;
    use crate::types::supabase::AppendLedgerEntryOutcome;
    use serde::{Deserialize, Serialize};

    const MAX_ACK_BYTES: u64 = 8192;

    // Both files are allocated before signing, and their exact identities are
    // in the signed binding. No valid commit bytes exist until the validated
    // fresh ledger response was received and the receipt file was synced.
    pub(crate) struct AckIntent<'a> {
        scope: &'a RecoveryScope,
        data_path: PathBuf,
        commit_path: PathBuf,
        data: File,
        commit: File,
        binding: String,
        job: String,
        slot: String,
        lease: SchedulerLease,
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct CompletionAckReceipt {
        pub(crate) binding: String,
        pub(crate) job_name: String,
        pub(crate) scheduled_at: String,
        pub(crate) scheduler_owner_id: String,
        pub(crate) scheduler_generation: i64,
        pub(crate) sequence_no: u64,
        pub(crate) ledger_entry_id: String,
        pub(crate) entry_hash: String,
        pub(crate) audit_event_id: String,
        pub(crate) request_id: String,
    }

    impl RecoveryScope {
        fn ack_paths(&self, lease: SchedulerLease) -> Result<(PathBuf, PathBuf), &'static str> {
            self.recheck()?;
            if lease.fencing_token <= 0 {
                return Err("scheduler_ack_generation_invalid");
            }
            let parent = self.path.parent().ok_or("scheduler_ack_parent_invalid")?;
            let base = format!(
                ".mipsorcu-ack-{}-{}",
                lease.owner_id.hyphenated(),
                lease.fencing_token
            );
            Ok((
                parent.join(format!("{base}.receipt")),
                parent.join(format!("{base}.commit")),
            ))
        }

        fn marker_metadata(&self, path: &Path, file: &File) -> Result<Metadata, &'static str> {
            self.recheck()?;
            let parent = validated_parent(path)?;
            let held = file
                .metadata()
                .map_err(|_| "scheduler_ack_metadata_failed")?;
            let named = path
                .symlink_metadata()
                .map_err(|_| "scheduler_ack_metadata_failed")?;
            let valid = |m: &Metadata| {
                m.is_file()
                    && m.uid() == parent.uid()
                    && m.gid() == parent.gid()
                    && m.mode() & 0o7777 == 0o600
                    && m.nlink() == 1
                    && m.ino() != 0
            };
            if parent.dev() != self.parent_device
                || parent.ino() != self.parent_inode
                || !valid(&held)
                || !valid(&named)
                || held.dev() != named.dev()
                || held.ino() != named.ino()
                || held.len() != named.len()
            {
                return Err("scheduler_ack_identity_changed");
            }
            Ok(held)
        }

        fn sync_parent(&self) -> Result<(), &'static str> {
            self.recheck()?;
            let parent = self.path.parent().ok_or("scheduler_ack_parent_invalid")?;
            let directory = File::open(parent).map_err(|_| "scheduler_ack_parent_open_failed")?;
            let metadata = directory
                .metadata()
                .map_err(|_| "scheduler_ack_metadata_failed")?;
            if metadata.dev() != self.parent_device || metadata.ino() != self.parent_inode {
                return Err("scheduler_ack_parent_changed");
            }
            directory
                .sync_all()
                .map_err(|_| "scheduler_ack_parent_sync_failed")?;
            self.recheck()
        }

        fn ack_binding(
            &self,
            job: &str,
            lease: SchedulerLease,
            data: &Metadata,
            commit: &Metadata,
        ) -> Result<String, &'static str> {
            use std::os::unix::ffi::OsStrExt;
            if lease.fencing_token <= 0
                || self.owner(job, lease.scheduled_at)? != lease.owner_id
                || (data.dev(), data.ino()) == (commit.dev(), commit.ino())
                || (data.dev(), data.ino()) == (self.device, self.inode)
                || (commit.dev(), commit.ino()) == (self.device, self.inode)
            {
                return Err("scheduler_ack_scope_mismatch");
            }
            let slot = lease
                .scheduled_at
                .to_offset(UtcOffset::UTC)
                .format(&Rfc3339)
                .map_err(|_| "scheduler_ack_slot_invalid")?;
            let mut h = Sha3_256::new();
            h.update(b"mipsorcu.scheduler.completion-ack-binding.v1\0");
            h.update(self.seed);
            for id in [
                self.device,
                self.inode,
                self.parent_device,
                self.parent_inode,
                data.dev(),
                data.ino(),
                commit.dev(),
                commit.ino(),
            ] {
                h.update(id.to_be_bytes());
            }
            h.update(lease.owner_id.as_bytes());
            h.update(lease.fencing_token.to_be_bytes());
            for bytes in [
                self.path.as_os_str().as_bytes(),
                job.as_bytes(),
                slot.as_bytes(),
            ] {
                h.update((bytes.len() as u64).to_be_bytes());
                h.update(bytes);
            }
            Ok(hex::encode(h.finalize()))
        }

        pub(crate) fn prepare_ack(
            &self,
            job: &str,
            lease: SchedulerLease,
        ) -> Result<AckIntent<'_>, &'static str> {
            if self.owner(job, lease.scheduled_at)? != lease.owner_id {
                return Err("scheduler_ack_scope_mismatch");
            }
            let (data_path, commit_path) = self.ack_paths(lease)?;
            let create = |path: &Path| {
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(path)
                    .map_err(|_| "scheduler_ack_create_failed")
            };
            let data = create(&data_path)?;
            let commit = create(&commit_path)?;
            let dm = self.marker_metadata(&data_path, &data)?;
            let cm = self.marker_metadata(&commit_path, &commit)?;
            if dm.len() != 0 || cm.len() != 0 {
                return Err("scheduler_ack_not_empty");
            }
            data.sync_all()
                .and_then(|()| commit.sync_all())
                .map_err(|_| "scheduler_ack_intent_sync_failed")?;
            self.sync_parent()?;
            let binding = self.ack_binding(job, lease, &dm, &cm)?;
            let slot = lease
                .scheduled_at
                .to_offset(UtcOffset::UTC)
                .format(&Rfc3339)
                .map_err(|_| "scheduler_ack_slot_invalid")?;
            Ok(AckIntent {
                scope: self,
                data_path,
                commit_path,
                data,
                commit,
                binding,
                job: job.to_owned(),
                slot,
                lease,
            })
        }

        pub(crate) fn verify_completion_ack(
            &self,
            job: &str,
            lease: SchedulerLease,
            expected: &CompletionAckReceipt,
        ) -> Result<(), &'static str> {
            use std::os::unix::fs::FileExt;
            let (data_path, commit_path) = self.ack_paths(lease)?;
            let open = |path: &Path| {
                let metadata = path
                    .symlink_metadata()
                    .map_err(|_| "scheduler_ack_missing")?;
                if !metadata.is_file() {
                    return Err("scheduler_ack_identity_changed");
                }
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(path)
                    .map_err(|_| "scheduler_ack_open_failed")
            };
            let data = open(&data_path)?;
            let commit = open(&commit_path)?;
            let dm = self.marker_metadata(&data_path, &data)?;
            let cm = self.marker_metadata(&commit_path, &commit)?;
            if dm.len() == 0
                || dm.len() > MAX_ACK_BYTES
                || cm.len() != 32
                || self.ack_binding(job, lease, &dm, &cm)? != expected.binding
            {
                return Err("scheduler_ack_missing_or_mismatched");
            }
            let mut bytes =
                vec![0; usize::try_from(dm.len()).map_err(|_| "scheduler_ack_size_invalid")?];
            let mut digest = [0u8; 32];
            data.read_exact_at(&mut bytes, 0)
                .map_err(|_| "scheduler_ack_read_failed")?;
            commit
                .read_exact_at(&mut digest, 0)
                .map_err(|_| "scheduler_ack_read_failed")?;
            let actual: CompletionAckReceipt =
                serde_json::from_slice(&bytes).map_err(|_| "scheduler_ack_invalid")?;
            let calculated: [u8; 32] = Sha3_256::digest(&bytes).into();
            if &actual != expected
                || serde_json::to_vec(&actual).map_err(|_| "scheduler_ack_invalid")? != bytes
                || calculated != digest
            {
                return Err("scheduler_ack_invalid");
            }
            let dm_after = self.marker_metadata(&data_path, &data)?;
            let cm_after = self.marker_metadata(&commit_path, &commit)?;
            if (dm_after.dev(), dm_after.ino(), dm_after.len()) != (dm.dev(), dm.ino(), dm.len())
                || (cm_after.dev(), cm_after.ino(), cm_after.len())
                    != (cm.dev(), cm.ino(), cm.len())
                || self.ack_binding(job, lease, &dm_after, &cm_after)? != expected.binding
            {
                return Err("scheduler_ack_identity_changed");
            }
            Ok(())
        }
    }

    impl AckIntent<'_> {
        pub(crate) fn binding(&self) -> &str {
            &self.binding
        }

        /// Consume the empty intent. Without a fresh exact server receipt this
        /// method cannot publish a commit marker.
        pub(crate) fn publish_after_validated_receipt(
            mut self,
            entry: &SignedLedgerEntry,
            outcome: &AppendLedgerEntryOutcome,
        ) -> Result<(), &'static str> {
            let payload = entry.payload().as_value();
            if outcome.replayed()
                || outcome.ledger_entry_id() != entry.ledger_entry_id()
                || outcome.sequence_no() != entry.sequence_no()
                || outcome.entry_hash() != entry.entry_hash()
                || outcome.chain_head().last_sequence_no() != entry.sequence_no().get()
                || outcome.chain_head().last_entry_hash() != entry.entry_hash()
                || entry.entry_type() != LedgerEntryType::SchedulerJobCompleted
                || entry.result() != LedgerResult::Success
                || payload["completion_ack_binding"].as_str() != Some(self.binding.as_str())
                || payload["job_name"].as_str() != Some(self.job.as_str())
                || payload["scheduled_at"].as_str() != Some(self.slot.as_str())
                || payload["scheduler_owner_id"].as_str()
                    != Some(self.lease.owner_id.hyphenated().to_string().as_str())
                || payload["scheduler_generation"].as_i64() != Some(self.lease.fencing_token)
            {
                return Err("scheduler_ack_receipt_mismatch");
            }
            let receipt = CompletionAckReceipt {
                binding: self.binding.clone(),
                job_name: self.job.clone(),
                scheduled_at: self.slot.clone(),
                scheduler_owner_id: self.lease.owner_id.hyphenated().to_string(),
                scheduler_generation: self.lease.fencing_token,
                sequence_no: entry.sequence_no().get(),
                ledger_entry_id: entry.ledger_entry_id().as_canonical_string(),
                entry_hash: entry.entry_hash().to_hex(),
                audit_event_id: entry
                    .source_event_id()
                    .ok_or("scheduler_ack_audit_absent")?
                    .as_canonical_string(),
                request_id: entry.request_id().as_canonical_string(),
            };
            let bytes =
                serde_json::to_vec(&receipt).map_err(|_| "scheduler_ack_receipt_invalid")?;
            if bytes.is_empty() || bytes.len() as u64 > MAX_ACK_BYTES {
                return Err("scheduler_ack_size_invalid");
            }
            let dm = self.scope.marker_metadata(&self.data_path, &self.data)?;
            let cm = self
                .scope
                .marker_metadata(&self.commit_path, &self.commit)?;
            if dm.len() != 0
                || cm.len() != 0
                || self.scope.ack_binding(&self.job, self.lease, &dm, &cm)? != self.binding
            {
                return Err("scheduler_ack_not_empty");
            }
            self.data
                .write_all(&bytes)
                .and_then(|()| self.data.sync_all())
                .map_err(|_| "scheduler_ack_data_write_failed")?;
            self.scope.sync_parent()?;
            let dm = self.scope.marker_metadata(&self.data_path, &self.data)?;
            let cm = self
                .scope
                .marker_metadata(&self.commit_path, &self.commit)?;
            if dm.len() != bytes.len() as u64
                || cm.len() != 0
                || self.scope.ack_binding(&self.job, self.lease, &dm, &cm)? != self.binding
            {
                return Err("scheduler_ack_identity_changed");
            }
            // Publish the proof only after the receipt data and directory are durable.
            if self
                .commit
                .write_all(&Sha3_256::digest(&bytes))
                .and_then(|()| self.commit.sync_all())
                .is_err()
            {
                let _ = self.commit.set_len(0).and_then(|()| self.commit.sync_all());
                return Err("scheduler_ack_commit_write_failed");
            }
            self.scope
                .verify_completion_ack(&self.job, self.lease, &receipt)
        }
    }

    pub(crate) fn prepare_completion_ack(
        job: &str,
        lease: SchedulerLease,
    ) -> Result<Option<AckIntent<'static>>, &'static str> {
        if !super::eligible(job) {
            return Ok(None);
        }
        SERVER_SCOPE
            .get()
            .map(|scope| scope.prepare_ack(job, lease))
            .transpose()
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

    /// The existing locked 0700 scope is the only permitted journal root.
    pub(crate) fn server_archive_scope(
        lease: SchedulerLease,
    ) -> Result<&'static RecoveryScope, &'static str> {
        let scope = SERVER_SCOPE
            .get()
            .ok_or("archive_export_queue_scope_required")?;
        scope.check_archive_lease(lease)?;
        Ok(scope)
    }

    impl RecoveryScope {
        pub(crate) fn check_archive_lease(
            &self,
            lease: SchedulerLease,
        ) -> Result<(), &'static str> {
            if lease.fencing_token <= 0
                || self.owner("monthly_archive_upload", lease.scheduled_at)? != lease.owner_id
            {
                return Err("archive_export_queue_scope_mismatch");
            }
            Ok(())
        }

        pub(crate) fn prepare_archive_journal(
            &self,
            lease: SchedulerLease,
            identity: &crate::archive::s3::durable_queue::ArchiveQueueIdentity,
            digest: &crate::ledger::SignedMonthlyDigest,
        ) -> Result<crate::archive::s3::durable_queue::ArchivePreparedJournal, &'static str>
        {
            self.check_archive_lease(lease)?;
            if identity.scheduled_at != lease.scheduled_at
                || identity.owner_id != lease.owner_id
                || identity.fencing_token != lease.fencing_token
            {
                return Err("archive_export_queue_scope_mismatch");
            }
            let parent = self
                .path
                .parent()
                .ok_or("archive_export_queue_scope_required")?;
            let journal = crate::archive::s3::durable_queue::ArchivePreparedJournal::prepare(
                parent, identity, digest,
            )
            .map_err(|_| "archive_export_queue_journal_held")?;
            self.recheck()?;
            Ok(journal)
        }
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
            assert!(recovered.owner("monthly_archive_upload", slot).is_ok());
            assert!(recovered.owner("siem_buffer_flush", slot).is_err());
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
    crate::types::scheduler_success_recovery_job_allowed(job)
}

#[cfg(unix)]
pub(crate) use unix::{
    CompletionAckReceipt, RecoveryScope, init_server_scope, prepare_completion_ack, recovery_scope,
    server_archive_scope, server_owner,
};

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
