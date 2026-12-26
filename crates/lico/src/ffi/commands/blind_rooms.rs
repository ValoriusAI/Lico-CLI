//! The `room` command group (`lico network room ...`): Cordinary multi-party
//! blind rooms, per-event DEK encryption, selective disclosure, HITL quorum,
//! and Pactium light-client verification.

use super::{AdmittedCommand, CliExecution};
use anyhow::{Result, anyhow};
use serde_json::Value;

fn stdin_json(command: &AdmittedCommand) -> Result<Value> {
    command
        .option_json("stdin-json")
        .cloned()
        .ok_or_else(|| anyhow!("blind_room_input_invalid"))
}

pub(super) fn handle_identity(_command: AdmittedCommand) -> Result<CliExecution> {
    Ok(CliExecution::Json(crate::domain::blind_rooms::identity()?))
}

pub(super) fn handle_status(command: AdmittedCommand) -> Result<CliExecution> {
    Ok(CliExecution::Json(crate::domain::blind_rooms::status(
        command.option_text("room-id"),
    )?))
}

pub(super) fn handle_create(command: AdmittedCommand) -> Result<CliExecution> {
    Ok(CliExecution::Json(crate::domain::blind_rooms::create_room(
        &stdin_json(&command)?,
    )?))
}

pub(super) fn handle_join(command: AdmittedCommand) -> Result<CliExecution> {
    Ok(CliExecution::Json(crate::domain::blind_rooms::join_room(
        &stdin_json(&command)?,
    )?))
}

pub(super) fn handle_append(command: AdmittedCommand) -> Result<CliExecution> {
    Ok(CliExecution::Json(
        crate::domain::blind_rooms::append_event(&stdin_json(&command)?)?,
    ))
}

pub(super) fn handle_sync(command: AdmittedCommand) -> Result<CliExecution> {
    Ok(CliExecution::Json(crate::domain::blind_rooms::sync_room(
        &stdin_json(&command)?,
    )?))
}

pub(super) fn handle_compact(command: AdmittedCommand) -> Result<CliExecution> {
    Ok(CliExecution::Json(
        crate::domain::blind_rooms::compact_snapshot(&stdin_json(&command)?)?,
    ))
}

pub(super) fn handle_disclose(command: AdmittedCommand) -> Result<CliExecution> {
    Ok(CliExecution::Json(
        crate::domain::blind_rooms::disclose_event(&stdin_json(&command)?)?,
    ))
}

pub(super) fn handle_quorum_sign(command: AdmittedCommand) -> Result<CliExecution> {
    Ok(CliExecution::Json(crate::domain::blind_rooms::quorum_sign(
        &stdin_json(&command)?,
    )?))
}

pub(super) fn handle_quorum_verify(command: AdmittedCommand) -> Result<CliExecution> {
    Ok(CliExecution::Json(
        crate::domain::blind_rooms::quorum_verify(&stdin_json(&command)?)?,
    ))
}

pub(super) fn handle_verify_event(command: AdmittedCommand) -> Result<CliExecution> {
    Ok(CliExecution::Json(
        crate::domain::blind_rooms::verify_remote_event(&stdin_json(&command)?)?,
    ))
}

pub(super) fn handle_verify_snapshot(command: AdmittedCommand) -> Result<CliExecution> {
    Ok(CliExecution::Json(
        crate::domain::blind_rooms::verify_remote_snapshot(&stdin_json(&command)?)?,
    ))
}
