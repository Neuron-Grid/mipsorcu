//! Independent, fail-closed journal for a single new monthly archive attempt.
//!
//! No transport, scheduler authorization, or completion acknowledgement is
//! issued here. A worker must independently establish the live fenced lease,
//! verified digest and destination. Existing files (including Prepared-only
//! files) never authorize another attempt. Legacy Pending files are not read.
#![cfg(unix)]

use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Seek, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha3::{Digest, Sha3_256};
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::archive::{ArchiveExportPackage, ArchiveObjectKey};
use crate::audit::RequestId;
use crate::ledger::SignedMonthlyDigest;

const MAX_PACKAGE: usize = 64 * 1024;
const MAX_PREPARED: usize = MAX_PACKAGE * 2 + 4096;
const JOB: &str = "monthly_archive_upload";

/// Public metadata only; the destination digest must be independently derived
/// from the actual qualified backend, not from any journal or task input.
pub struct ArchiveQueueIdentity {
    pub scheduled_at: OffsetDateTime,
    pub owner_id: Uuid,
    pub fencing_token: i64,
    pub request_id: RequestId,
    pub destination_binding: [u8; 32],
}

#[derive(Serialize)]
struct PreparedRecord {
    schema: &'static str,
    state: &'static str,
    job_name: &'static str,
    scheduled_at: String,
    owner_id: String,
    fencing_token: i64,
    request_id: String,
    period: String,
    object_key: String,
    destination_binding: String,
    digest_hash: String,
    package_sha3: String,
    package_hex: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveJournalError {
    InvalidInput,
    InvalidDirectory,
    AlreadyHeld,
    Io,
    IdentityChanged,
    AlreadyAttempted,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Identity {
    dev: u64,
    ino: u64,
    uid: u32,
    gid: u32,
}

impl Identity {
    fn from_metadata(meta: &Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            uid: meta.uid(),
            gid: meta.gid(),
        }
    }
}

/// A new journal held open for the lifetime of one live scheduler invocation.
/// There is deliberately no open/resume constructor.
pub struct ArchivePreparedJournal {
    directory: PathBuf,
    directory_identity: Identity,
    path: PathBuf,
    file: File,
    file_identity: Identity,
    prepared_bytes: Vec<u8>,
    intent_attempted: bool,
    intent_bytes: Option<Vec<u8>>,
}

fn parent_identity(path: &Path) -> Result<Identity, ArchiveJournalError> {
    if !path.is_absolute()
        || path
            .canonicalize()
            .map_err(|_| ArchiveJournalError::InvalidDirectory)?
            != path
    {
        return Err(ArchiveJournalError::InvalidDirectory);
    }
    let meta = path
        .symlink_metadata()
        .map_err(|_| ArchiveJournalError::InvalidDirectory)?;
    if !meta.is_dir() || meta.mode() & 0o7777 != 0o700 {
        return Err(ArchiveJournalError::InvalidDirectory);
    }
    Ok(Identity::from_metadata(&meta))
}

fn valid_file(meta: &Metadata, directory: Identity) -> bool {
    meta.is_file()
        && meta.mode() & 0o7777 == 0o600
        && meta.nlink() == 1
        && meta.uid() == directory.uid
        && meta.gid() == directory.gid
}

impl ArchivePreparedJournal {
    /// Write and sync the exact non-secret package before any potential PUT.
    /// A journal existing for this month blocks all automatic reuse, even with
    /// a different owner, destination, request, or fencing token.
    pub fn prepare(
        directory: &Path,
        identity: &ArchiveQueueIdentity,
        digest: &SignedMonthlyDigest,
    ) -> Result<Self, ArchiveJournalError> {
        let utc = identity.scheduled_at.to_offset(UtcOffset::UTC);
        let (mut year, month, _) = utc.date().to_calendar_date();
        let mut previous_month = u8::from(month) - 1;
        if previous_month == 0 {
            year -= 1;
            previous_month = 12;
        }
        let expected_period = format!("{year:04}-{previous_month:02}");
        if identity.owner_id.is_nil()
            || identity.fencing_token <= 0
            || identity.destination_binding == [0; 32]
            || digest.period.as_str() != expected_period
        {
            return Err(ArchiveJournalError::InvalidInput);
        }
        let package = ArchiveExportPackage::from_digest(digest)
            .and_then(|p| p.to_json_bytes())
            .map_err(|_| ArchiveJournalError::InvalidInput)?;
        if package.is_empty() || package.len() > MAX_PACKAGE {
            return Err(ArchiveJournalError::InvalidInput);
        }
        let key = ArchiveObjectKey::for_monthly_digest(&digest.period)
            .map_err(|_| ArchiveJournalError::InvalidInput)?;
        let record = PreparedRecord {
            schema: "mipsorcu.archive.scheduler-journal.v2",
            state: "prepared",
            job_name: JOB,
            scheduled_at: utc
                .format(&Rfc3339)
                .map_err(|_| ArchiveJournalError::InvalidInput)?,
            owner_id: identity.owner_id.to_string(),
            fencing_token: identity.fencing_token,
            request_id: identity.request_id.as_canonical_string(),
            period: expected_period.clone(),
            object_key: key.as_str().to_owned(),
            destination_binding: hex::encode(identity.destination_binding),
            digest_hash: digest.digest_hash.to_hex(),
            package_sha3: hex::encode(Sha3_256::digest(&package)),
            package_hex: hex::encode(package),
        };
        let mut prepared_bytes =
            serde_json::to_vec(&record).map_err(|_| ArchiveJournalError::InvalidInput)?;
        prepared_bytes.push(b'\n');
        if prepared_bytes.len() > MAX_PREPARED {
            return Err(ArchiveJournalError::InvalidInput);
        }
        let directory_identity = parent_identity(directory)?;
        // Period is independently derived from a calendar value, not path input.
        let path = directory.join(format!("archive-queue-v2-{expected_period}.jsonl"));
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    ArchiveJournalError::AlreadyHeld
                } else {
                    ArchiveJournalError::Io
                }
            })?;
        file.try_lock()
            .map_err(|_| ArchiveJournalError::AlreadyHeld)?;
        let meta = file.metadata().map_err(|_| ArchiveJournalError::Io)?;
        if !valid_file(&meta, directory_identity) || meta.len() != 0 {
            return Err(ArchiveJournalError::IdentityChanged);
        }
        let file_identity = Identity::from_metadata(&meta);
        file.write_all(&prepared_bytes)
            .and_then(|()| file.sync_all())
            .map_err(|_| ArchiveJournalError::Io)?;
        File::open(directory)
            .and_then(|d| d.sync_all())
            .map_err(|_| ArchiveJournalError::Io)?;
        let journal = Self {
            directory: directory.to_owned(),
            directory_identity,
            path,
            file,
            file_identity,
            prepared_bytes,
            intent_attempted: false,
            intent_bytes: None,
        };
        journal.check_identity()?;
        Ok(journal)
    }

    fn check_identity(&self) -> Result<(), ArchiveJournalError> {
        let descriptor = self.file.metadata().map_err(|_| ArchiveJournalError::Io)?;
        let named = self
            .path
            .symlink_metadata()
            .map_err(|_| ArchiveJournalError::IdentityChanged)?;
        if parent_identity(&self.directory)? != self.directory_identity
            || !valid_file(&descriptor, self.directory_identity)
            || !valid_file(&named, self.directory_identity)
            || Identity::from_metadata(&descriptor) != self.file_identity
            || Identity::from_metadata(&named) != self.file_identity
        {
            return Err(ArchiveJournalError::IdentityChanged);
        }
        Ok(())
    }

    /// Match the exact independent transport target and bytes before persisting intent.
    pub(super) fn record_bound_attempt_intent(
        &mut self,
        key: &ArchiveObjectKey,
        package: &[u8],
        identity: &ArchiveQueueIdentity,
    ) -> Result<(), ArchiveJournalError> {
        let record: serde_json::Value = serde_json::from_slice(&self.prepared_bytes)
            .map_err(|_| ArchiveJournalError::IdentityChanged)?;
        let slot = identity
            .scheduled_at
            .to_offset(UtcOffset::UTC)
            .format(&Rfc3339)
            .map_err(|_| ArchiveJournalError::InvalidInput)?;
        if record["object_key"].as_str() != Some(key.as_str())
            || record["destination_binding"].as_str()
                != Some(hex::encode(identity.destination_binding).as_str())
            || record["scheduled_at"].as_str() != Some(slot.as_str())
            || record["owner_id"].as_str() != Some(identity.owner_id.to_string().as_str())
            || record["fencing_token"].as_i64() != Some(identity.fencing_token)
            || record["request_id"].as_str()
                != Some(identity.request_id.as_canonical_string().as_str())
            || record["package_hex"].as_str() != Some(hex::encode(package).as_str())
        {
            self.intent_attempted = true;
            return Err(ArchiveJournalError::IdentityChanged);
        }
        self.record_attempt_intent()
    }

    /// Persist the single possible external mutation intent. Call only after
    /// the independent live lease check. An error (even before write) poisons
    /// this instance: no automatic second attempt is available.
    pub fn record_attempt_intent(&mut self) -> Result<(), ArchiveJournalError> {
        if self.intent_attempted {
            return Err(ArchiveJournalError::AlreadyAttempted);
        }
        self.intent_attempted = true;
        self.check_identity()?;
        self.file.rewind().map_err(|_| ArchiveJournalError::Io)?;
        if self
            .file
            .metadata()
            .map_err(|_| ArchiveJournalError::Io)?
            .len()
            != self.prepared_bytes.len() as u64
        {
            return Err(ArchiveJournalError::IdentityChanged);
        }
        let mut observed = vec![0; self.prepared_bytes.len()];
        self.file
            .read_exact(&mut observed)
            .map_err(|_| ArchiveJournalError::Io)?;
        if observed != self.prepared_bytes {
            return Err(ArchiveJournalError::IdentityChanged);
        }
        let mut hash = Sha3_256::new();
        hash.update(b"mipsorcu.archive.scheduler-journal-prepared.v2\0");
        hash.update(&self.prepared_bytes);
        let marker = serde_json::json!({"schema":"mipsorcu.archive.scheduler-journal.v2",
            "state":"attempt_intent","prepared_sha3":hex::encode(hash.finalize())});
        let mut bytes = serde_json::to_vec(&marker).map_err(|_| ArchiveJournalError::Io)?;
        bytes.push(b'\n');
        self.file
            .write_all(&bytes)
            .and_then(|()| self.file.sync_all())
            .map_err(|_| ArchiveJournalError::Io)?;
        self.check_identity()?;
        self.intent_bytes = Some(bytes);
        Ok(())
    }

    /// Re-read exact durable intent after the live lease check and before HTTP.
    pub(super) fn verify_attempt_intent(&self) -> Result<(), ArchiveJournalError> {
        use std::os::unix::fs::FileExt;
        self.check_identity()?;
        let marker = self
            .intent_bytes
            .as_ref()
            .ok_or(ArchiveJournalError::IdentityChanged)?;
        let expected_len = self.prepared_bytes.len() + marker.len();
        if self
            .file
            .metadata()
            .map_err(|_| ArchiveJournalError::Io)?
            .len()
            != expected_len as u64
        {
            return Err(ArchiveJournalError::IdentityChanged);
        }
        let mut observed = vec![0; expected_len];
        self.file
            .read_exact_at(&mut observed, 0)
            .map_err(|_| ArchiveJournalError::Io)?;
        if !observed.starts_with(&self.prepared_bytes)
            || &observed[self.prepared_bytes.len()..] != marker
        {
            return Err(ArchiveJournalError::IdentityChanged);
        }
        self.check_identity()
    }
}
