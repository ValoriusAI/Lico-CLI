//! The `orditela` command group (`lico conversation orditela ...`): seamless
//! local Orditela supervision, persistent `orditela-shim` IPC attach, yield/resume,
//! and bounded policy evaluation.

use super::{AdmittedCommand, CliExecution};
use anyhow::{Result, anyhow};
use lico_conversation_host::domain::client_conversation::orditela_blind_room::execute_orditela_rpc;
use serde_json::{Value, json};

fn stdin_json(command: &AdmittedCommand) -> Result<Value> {
    command
        .option_json("stdin-json")
        .cloned()
        .ok_or_else(|| anyhow!("orditela_input_invalid"))
}

fn with_optional_home(command: &AdmittedCommand, mut params: Value) -> Value {
    if let Some(home) = command.option_text("home")
        && let Some(obj) = params.as_object_mut()
    {
        obj.entry("orditelaHome".to_owned())
            .or_insert_with(|| json!(home));
    }
    params
}

pub(super) fn handle_status(command: AdmittedCommand) -> Result<CliExecution> {
    let params = with_optional_home(&command, json!({}));
    Ok(CliExecution::Json(execute_orditela_rpc(
        "status",
        &params,
        |_| {},
    )?))
}

pub(super) fn handle_dispatch(command: AdmittedCommand) -> Result<CliExecution> {
    let params = with_optional_home(&command, stdin_json(&command)?);
    Ok(CliExecution::Json(execute_orditela_rpc(
        "task.dispatch",
        &params,
        |_| {},
    )?))
}

pub(super) fn handle_task_status(command: AdmittedCommand) -> Result<CliExecution> {
    let task_id = command
        .option_text("task-id")
        .ok_or_else(|| anyhow!("orditela_task_id_required"))?;
    let params = with_optional_home(&command, json!({ "taskId": task_id }));
    Ok(CliExecution::Json(execute_orditela_rpc(
        "task.status",
        &params,
        |_| {},
    )?))
}

pub(super) fn handle_task_list(command: AdmittedCommand) -> Result<CliExecution> {
    let params = with_optional_home(&command, json!({}));
    Ok(CliExecution::Json(execute_orditela_rpc(
        "task.list",
        &params,
        |_| {},
    )?))
}

pub(super) fn handle_task_events(command: AdmittedCommand) -> Result<CliExecution> {
    let mut params = json!({});
    if let Some(task_id) = command.option_text("task-id") {
        params["taskId"] = json!(task_id);
    }
    if let Some(after) = command
        .option_text("after-seq")
        .and_then(|s| s.parse::<u64>().ok())
    {
        params["afterSeq"] = json!(after);
    }
    if let Some(limit) = command
        .option_text("limit")
        .and_then(|s| s.parse::<u64>().ok())
    {
        params["limit"] = json!(limit);
    }
    let params = with_optional_home(&command, params);
    Ok(CliExecution::Json(execute_orditela_rpc(
        "task.events",
        &params,
        |_| {},
    )?))
}

pub(super) fn handle_task_wait(command: AdmittedCommand) -> Result<CliExecution> {
    let task_id = command
        .option_text("task-id")
        .ok_or_else(|| anyhow!("orditela_task_id_required"))?;
    let mut params = json!({ "taskId": task_id });
    if let Some(after) = command
        .option_text("after-seq")
        .and_then(|s| s.parse::<u64>().ok())
    {
        params["afterSeq"] = json!(after);
    }
    let params = with_optional_home(&command, params);
    Ok(CliExecution::Json(execute_orditela_rpc(
        "task.wait",
        &params,
        |_| {},
    )?))
}

pub(super) fn handle_task_yield(command: AdmittedCommand) -> Result<CliExecution> {
    let params = with_optional_home(&command, stdin_json(&command)?);
    Ok(CliExecution::Json(execute_orditela_rpc(
        "task.yield",
        &params,
        |_| {},
    )?))
}

pub(super) fn handle_task_resume(command: AdmittedCommand) -> Result<CliExecution> {
    let params = with_optional_home(&command, stdin_json(&command)?);
    Ok(CliExecution::Json(execute_orditela_rpc(
        "task.resume",
        &params,
        |_| {},
    )?))
}

pub(super) fn handle_task_cancel(command: AdmittedCommand) -> Result<CliExecution> {
    let task_id = command
        .option_text("task-id")
        .ok_or_else(|| anyhow!("orditela_task_id_required"))?;
    let params = with_optional_home(&command, json!({ "taskId": task_id }));
    Ok(CliExecution::Json(execute_orditela_rpc(
        "task.cancel",
        &params,
        |_| {},
    )?))
}

pub(super) fn handle_policy_evaluate(command: AdmittedCommand) -> Result<CliExecution> {
    let params = with_optional_home(&command, stdin_json(&command)?);
    Ok(CliExecution::Json(execute_orditela_rpc(
        "policy.evaluate",
        &params,
        |_| {},
    )?))
}

pub(super) fn handle_drain(command: AdmittedCommand) -> Result<CliExecution> {
    let params = with_optional_home(&command, json!({ "force": command.option_flag("force") }));
    Ok(CliExecution::Json(execute_orditela_rpc(
        "shim.drain",
        &params,
        |_| {},
    )?))
}
