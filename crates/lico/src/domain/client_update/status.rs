use std::fs;

use anyhow::{Result, ensure};
use serde_json::{Value, json};

use super::{
    constants::CLIENT_UPDATE_MODE,
    params::{RootAccess, product_version, staging_root, target_release_track},
};
use crate::domain::work_admission::{MaintenanceOperation, WorkAdmission};

pub fn status(params: &Value) -> Result<Value> {
    let staging = staging_root(params, RootAccess::ReadOnly)?;
    lico_foundation::platform::file_security::validate_private_path_ancestors(&staging)?;
    let mut staged_artifact_count = 0_u64;
    let mut staged_bytes = 0_u64;
    if staging.is_dir() {
        for entry in fs::read_dir(&staging)? {
            let entry = entry?;
            let metadata = fs::symlink_metadata(entry.path())?;
            ensure!(
                !metadata.file_type().is_symlink(),
                "client update staging state contains a symbolic link"
            );
            if metadata.is_file() {
                staged_artifact_count = staged_artifact_count.saturating_add(1);
                staged_bytes = staged_bytes.saturating_add(metadata.len());
            }
        }
    }
    let (phase, production_ready, admission) =
        maintenance_admission(super::params::optional_data_root(params)?);
    Ok(json!({
        "ok": true,
        "mode": CLIENT_UPDATE_MODE,
        "phase": phase,
        "runningReleaseTrack": crate::domain::product_identity::ReleaseTrack::running()?.as_str(),
        "targetReleaseTrack": target_release_track(params)?.as_str(),
        "runningVersion": product_version(params)?,
        "productionReady": production_ready,
        "allowsMaintenance": production_ready,
        "admission": admission,
        "publicMetadataOnly": true,
        "storeCredentialsRequired": false,
        "stagingRootRedacted": true,
        "stagedArtifactCount": staged_artifact_count,
        "stagedBytes": staged_bytes,
        "policy": {
            "manualCheck": true,
            "automaticDownload": false,
            "automaticInstall": false
        }
    }))
}

/// Project the same operation-specific gate as live apply. Idle here means
/// the client can be swapped, even while its host is streaming.
pub(super) fn maintenance_admission(
    root: Option<std::path::PathBuf>,
) -> (&'static str, bool, Value) {
    let admission = root
        .map_or_else(
            lico_foundation::platform::paths::portable_data_dir_read_only,
            Ok,
        )
        .and_then(|data_root| {
            super::reconcile_startup_handoff(&data_root)?;
            WorkAdmission::open(data_root).admission_for(MaintenanceOperation::ClientReplacement)
        });
    match admission {
        Ok(admission) if admission.decision.allows_maintenance() => {
            ("idle", true, json!(admission))
        }
        Ok(admission) => ("blocked", false, json!(admission)),
        Err(_) => ("blocked", false, Value::Null),
    }
}
