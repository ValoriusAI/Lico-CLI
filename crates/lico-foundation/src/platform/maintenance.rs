use std::{fs::File, io::ErrorKind, path::Path};

use anyhow::{Result, bail};
use fs2::FileExt;
use serde::{Deserialize, Serialize};

use super::file_security::open_private_lock_file;

pub const RECORD: &str = "client-state/maintenance-admission.json";

pub const BARRIER_SCHEMA: &str = "v0.0.1:maintenance-admission-1";
pub const MAX_BARRIER_BYTES: usize = 16 * 1024;
pub const CLIENT_REPLACEMENT: &str = "client-replacement";

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BarrierRecord {
    pub schema_version: String,
    pub state: String,
    pub operation: String,
    pub claimed_at_unix_ms: i64,
}

/// The swap replaces only client bytes. A preserved conversation host must
/// still admit room continuations under the same lock as any other arrival.
pub fn admit_conversation_arrival(root: &Path) -> Result<File> {
    let lock = lock_file(root)?;
    FileExt::lock_shared(&lock)?;
    if let Some(text) = super::file_security::read_existing_private_text_bounded(
        &root.join(RECORD),
        MAX_BARRIER_BYTES,
    )? {
        let record: BarrierRecord = serde_json::from_str(&text)?;
        if record.schema_version != BARRIER_SCHEMA
            || record.claimed_at_unix_ms < 0
            || record.state != "claimed"
            || record.operation != CLIENT_REPLACEMENT
        {
            bail!("maintenance_in_progress");
        }
    }
    Ok(lock)
}

fn lock_file(root: &Path) -> Result<File> {
    open_private_lock_file(&root.join("client-state/work-arrival.lock"))
}

pub fn maintenance_lock(root: &Path) -> Result<File> {
    let lock = lock_file(root)?;
    FileExt::lock_exclusive(&lock)?;
    Ok(lock)
}

/// Hold through the durable arrival commit: checking the marker alone would
/// race a maintenance owner between its idle snapshot and publication.
pub fn admit_arrival(root: &Path) -> Result<File> {
    let lock = lock_file(root)?;
    FileExt::lock_shared(&lock)?;
    match std::fs::symlink_metadata(root.join(RECORD)) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(lock),
        Ok(_) => bail!("maintenance_in_progress"),
        Err(_) => bail!("maintenance_admission_unavailable"),
    }
}
