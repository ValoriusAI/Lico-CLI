//! CLI handlers for:
//! - `lico conversation room {promote-blind,blind-binding,sync-blind,invite-peer,join-peer}` (`A1`/`A2`)
//! - `lico plugin meshrix {bind,status,unbind,plans,plan-get,room-attach,room-detach,room-links,room-sync}` (`A4`)

use super::{AdmittedCommand, CliExecution};
use crate::domain::client_conversation::ConversationService;
use anyhow::{Result, anyhow};
use lico_conversation_host::domain::client_conversation::orditela_blind_room::execute_meshrix_plugin_rpc;
use lico_foundation::platform::paths::portable_data_dir;
use serde_json::{Map, Value, json};

fn open_service() -> Result<ConversationService> {
    let root = portable_data_dir()?;
    ConversationService::open(&root)
}

fn base_object(command: &AdmittedCommand) -> Map<String, Value> {
    match command.option_json("stdin-json") {
        Some(Value::Object(map)) => map.clone(),
        _ => Map::new(),
    }
}

fn insert_opt_str(map: &mut Map<String, Value>, command: &AdmittedCommand, flag: &str, key: &str) {
    if let Some(value) = command.option_text(flag) {
        map.insert(key.to_owned(), json!(value));
    }
}

pub(super) fn handle_room_promote_blind(command: AdmittedCommand) -> Result<CliExecution> {
    let mut map = base_object(&command);
    map.insert(
        "action".to_owned(),
        json!("conversation.room.promote_blind"),
    );
    insert_opt_str(&mut map, &command, "conversation-id", "conversationId");
    insert_opt_str(&mut map, &command, "station", "stationUrl");
    insert_opt_str(&mut map, &command, "station-url", "stationUrl");
    insert_opt_str(&mut map, &command, "bearer-token", "bearerToken");
    insert_opt_str(&mut map, &command, "ca-cert-path", "caCertPath");
    if command.option_flag("offline") {
        map.insert("offline".to_owned(), json!(true));
    }
    if command.option_flag("allow-insecure-loopback") {
        map.insert("allowInsecureLoopback".to_owned(), json!(true));
    }
    let result = open_service()?.execute(Value::Object(map))?;
    Ok(CliExecution::Json(result))
}

pub(super) fn handle_room_blind_binding(command: AdmittedCommand) -> Result<CliExecution> {
    let mut map = base_object(&command);
    map.insert(
        "action".to_owned(),
        json!("conversation.room.blind_binding"),
    );
    insert_opt_str(&mut map, &command, "conversation-id", "conversationId");
    let result = open_service()?.execute(Value::Object(map))?;
    Ok(CliExecution::Json(result))
}

pub(super) fn handle_room_sync_blind(command: AdmittedCommand) -> Result<CliExecution> {
    let mut map = base_object(&command);
    map.insert("action".to_owned(), json!("conversation.room.sync_blind"));
    insert_opt_str(&mut map, &command, "conversation-id", "conversationId");
    insert_opt_str(&mut map, &command, "station", "stationUrl");
    insert_opt_str(&mut map, &command, "bearer-token", "bearerToken");
    insert_opt_str(&mut map, &command, "ca-cert-path", "caCertPath");
    if let Some(limit) = command
        .option_text("limit")
        .and_then(|s| s.parse::<u64>().ok())
    {
        map.insert("limit".to_owned(), json!(limit));
    }
    if command.option_flag("allow-insecure-loopback") {
        map.insert("allowInsecureLoopback".to_owned(), json!(true));
    }
    let result = open_service()?.execute(Value::Object(map))?;
    Ok(CliExecution::Json(result))
}

pub(super) fn handle_room_invite_peer(command: AdmittedCommand) -> Result<CliExecution> {
    let mut map = base_object(&command);
    map.insert("action".to_owned(), json!("conversation.room.invite_peer"));
    insert_opt_str(&mut map, &command, "conversation-id", "conversationId");
    insert_opt_str(&mut map, &command, "station", "stationUrl");
    insert_opt_str(
        &mut map,
        &command,
        "station-invitation",
        "stationInvitation",
    );
    insert_opt_str(&mut map, &command, "principal", "principal");
    insert_opt_str(&mut map, &command, "mode", "mode");
    insert_opt_str(&mut map, &command, "ca-cert-path", "caCertPath");
    if command.option_flag("include-history") {
        map.insert("includeHistory".to_owned(), json!(true));
    }
    if command.option_flag("offline") {
        map.insert("offline".to_owned(), json!(true));
    }
    if command.option_flag("allow-insecure-loopback") {
        map.insert("allowInsecureLoopback".to_owned(), json!(true));
    }
    if let Some(recipient_raw) = command.option_text("recipient-json") {
        let parsed: Value = serde_json::from_str(recipient_raw)
            .map_err(|_| anyhow!("blind_room_invite_recipient_invalid"))?;
        map.insert("recipient".to_owned(), parsed);
    }
    let result = open_service()?.execute(Value::Object(map))?;
    Ok(CliExecution::Json(result))
}

pub(super) fn handle_room_join_peer(command: AdmittedCommand) -> Result<CliExecution> {
    let mut map = base_object(&command);
    map.insert("action".to_owned(), json!("conversation.room.join_peer"));
    insert_opt_str(&mut map, &command, "invite", "invite");
    insert_opt_str(&mut map, &command, "principal", "principal");
    insert_opt_str(&mut map, &command, "display-name", "displayName");
    insert_opt_str(&mut map, &command, "title", "title");
    if command.option_flag("offline") {
        map.insert("offline".to_owned(), json!(true));
    }
    if command.option_flag("online") {
        map.insert("offline".to_owned(), json!(false));
    }
    if command.option_flag("allow-insecure-loopback") {
        map.insert("allowInsecureLoopback".to_owned(), json!(true));
    }
    let result = open_service()?.execute(Value::Object(map))?;
    Ok(CliExecution::Json(result))
}

// ============================================================================
// `lico plugin meshrix ...`
// ============================================================================

pub(super) fn handle_meshrix_bind(command: AdmittedCommand) -> Result<CliExecution> {
    let mut map = base_object(&command);
    insert_opt_str(&mut map, &command, "origin", "origin");
    insert_opt_str(&mut map, &command, "token", "bearerToken");
    insert_opt_str(&mut map, &command, "bearer-token", "bearerToken");
    insert_opt_str(&mut map, &command, "label", "accountLabel");
    insert_opt_str(&mut map, &command, "account-label", "accountLabel");
    if let Some(signers_raw) = command.option_text("trusted-signers-json") {
        let parsed: Value = serde_json::from_str(signers_raw)
            .map_err(|_| anyhow!("meshrix_trusted_signer_invalid"))?;
        map.insert("trustedSigners".to_owned(), parsed);
    }
    if command.option_flag("discover-signers") {
        map.insert("discoverSigners".to_owned(), json!(true));
    }
    Ok(CliExecution::Json(execute_meshrix_plugin_rpc(
        None,
        "bind",
        &Value::Object(map),
    )?))
}

pub(super) fn handle_meshrix_status(command: AdmittedCommand) -> Result<CliExecution> {
    let mut map = base_object(&command);
    insert_opt_str(&mut map, &command, "conversation-id", "conversationId");
    Ok(CliExecution::Json(execute_meshrix_plugin_rpc(
        None,
        "status",
        &Value::Object(map),
    )?))
}

pub(super) fn handle_meshrix_unbind(_command: AdmittedCommand) -> Result<CliExecution> {
    Ok(CliExecution::Json(execute_meshrix_plugin_rpc(
        None,
        "unbind",
        &json!({}),
    )?))
}

pub(super) fn handle_meshrix_plans(command: AdmittedCommand) -> Result<CliExecution> {
    let map = base_object(&command);
    Ok(CliExecution::Json(execute_meshrix_plugin_rpc(
        None,
        "plans",
        &Value::Object(map),
    )?))
}

pub(super) fn handle_meshrix_plan_get(command: AdmittedCommand) -> Result<CliExecution> {
    let mut map = base_object(&command);
    insert_opt_str(&mut map, &command, "plan-id", "planId");
    Ok(CliExecution::Json(execute_meshrix_plugin_rpc(
        None,
        "plan-get",
        &Value::Object(map),
    )?))
}

pub(super) fn handle_meshrix_plan_upsert(command: AdmittedCommand) -> Result<CliExecution> {
    let mut map = base_object(&command);
    insert_opt_str(&mut map, &command, "plan-id", "planId");
    insert_opt_str(&mut map, &command, "title", "title");
    insert_opt_str(&mut map, &command, "description", "description");
    insert_opt_str(&mut map, &command, "status", "status");
    let mut tasks = match map.get("tasks").and_then(Value::as_array) {
        Some(existing) => existing.clone(),
        None => Vec::new(),
    };
    if let Some(tasks_raw) = command.option_text("tasks-json") {
        let parsed: Value =
            serde_json::from_str(tasks_raw).map_err(|_| anyhow!("meshrix_tasks_invalid"))?;
        match parsed {
            Value::Array(arr) => tasks.extend(arr),
            other => tasks.push(other),
        }
    }
    for task in command.option_texts("task") {
        tasks.push(json!(task));
    }
    if !tasks.is_empty() {
        map.insert("tasks".to_owned(), Value::Array(tasks));
    }
    Ok(CliExecution::Json(execute_meshrix_plugin_rpc(
        None,
        "plan-upsert",
        &Value::Object(map),
    )?))
}

pub(super) fn handle_meshrix_plan_patch(command: AdmittedCommand) -> Result<CliExecution> {
    let mut map = base_object(&command);
    insert_opt_str(&mut map, &command, "plan-id", "planId");
    insert_opt_str(&mut map, &command, "title", "title");
    insert_opt_str(&mut map, &command, "description", "description");
    insert_opt_str(&mut map, &command, "status", "status");
    let add_tasks = command.option_texts("add-task");
    if !add_tasks.is_empty() {
        map.insert("addTasks".to_owned(), json!(add_tasks));
    }
    let complete_tasks = command.option_texts("complete-task");
    if !complete_tasks.is_empty() {
        map.insert("completeTasks".to_owned(), json!(complete_tasks));
    }
    Ok(CliExecution::Json(execute_meshrix_plugin_rpc(
        None,
        "plan-patch",
        &Value::Object(map),
    )?))
}

pub(super) fn handle_meshrix_task_set(command: AdmittedCommand) -> Result<CliExecution> {
    let mut map = base_object(&command);
    insert_opt_str(&mut map, &command, "plan-id", "planId");
    insert_opt_str(&mut map, &command, "task-id", "taskId");
    insert_opt_str(&mut map, &command, "status", "status");
    if command.option_flag("done") {
        map.insert("status".to_owned(), json!("completed"));
    } else if command.option_flag("open") {
        map.insert("status".to_owned(), json!("open"));
    }
    Ok(CliExecution::Json(execute_meshrix_plugin_rpc(
        None,
        "task-set",
        &Value::Object(map),
    )?))
}

pub(super) fn handle_meshrix_room_attach(command: AdmittedCommand) -> Result<CliExecution> {
    let mut map = base_object(&command);
    insert_opt_str(&mut map, &command, "conversation-id", "conversationId");
    insert_opt_str(&mut map, &command, "plan-id", "planId");
    insert_opt_str(&mut map, &command, "title", "title");
    Ok(CliExecution::Json(execute_meshrix_plugin_rpc(
        None,
        "room-attach",
        &Value::Object(map),
    )?))
}

pub(super) fn handle_meshrix_room_detach(command: AdmittedCommand) -> Result<CliExecution> {
    let mut map = base_object(&command);
    insert_opt_str(&mut map, &command, "conversation-id", "conversationId");
    insert_opt_str(&mut map, &command, "plan-id", "planId");
    Ok(CliExecution::Json(execute_meshrix_plugin_rpc(
        None,
        "room-detach",
        &Value::Object(map),
    )?))
}

pub(super) fn handle_meshrix_room_links(command: AdmittedCommand) -> Result<CliExecution> {
    let mut map = base_object(&command);
    insert_opt_str(&mut map, &command, "conversation-id", "conversationId");
    Ok(CliExecution::Json(execute_meshrix_plugin_rpc(
        None,
        "room-links",
        &Value::Object(map),
    )?))
}

pub(super) fn handle_meshrix_room_sync(command: AdmittedCommand) -> Result<CliExecution> {
    let mut map = base_object(&command);
    insert_opt_str(&mut map, &command, "conversation-id", "conversationId");
    insert_opt_str(&mut map, &command, "plan-id", "planId");
    if command.option_flag("no-blackboard") {
        map.insert("projectBlackboard".to_owned(), json!(false));
    }
    Ok(CliExecution::Json(execute_meshrix_plugin_rpc(
        None,
        "room-sync",
        &Value::Object(map),
    )?))
}
