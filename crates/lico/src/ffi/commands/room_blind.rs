//! CLI handlers for `lico conversation room {promote-blind,blind-binding,sync-blind,invite-peer,join-peer}` (`A1`/`A2`).

use super::{AdmittedCommand, CliExecution};
use crate::domain::client_conversation::ConversationService;
use anyhow::{Result, anyhow};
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
