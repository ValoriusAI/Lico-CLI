//! Conversation / Prism room and stdio JSON-RPC 2.0 adapters for:
//! 1. Local `Orditela` execution (`orditela-sdk` + persistent `orditela-shim` IPC);
//! 2. Layer 2 `Cordinary` multi-party blind rooms (`cordinary.room.v1`) and
//!    end-side encrypted visual-card snapshot compaction.

use anyhow::{Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use lico_agent_runtime::orditela::{
    OrditelaBridge, OrditelaDispatchRequest, OrditelaPolicyRequest,
};
use lico_conversation::{ConversationStore, EventKind, EventPartKind, NewEventPart};
use orditela_sdk::host::{EffectIdWire, SupervisionEvent, WakeConditionWire, YieldReasonWire};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};

fn lico_data_home_for_store(store: Option<&ConversationStore>) -> Option<PathBuf> {
    if let Some(store) = store
        && let Some(root) = lico_conversation::resolve_portable_root_from_db_path(store.db_path())
    {
        return Some(root);
    }
    lico_foundation::platform::paths::portable_data_dir().ok()
}

fn orditela_bridge_from_params(
    params: &Value,
    store: Option<&ConversationStore>,
) -> OrditelaBridge {
    let explicit_home = params
        .get("orditelaHome")
        .or_else(|| params.get("ordHome"))
        .or_else(|| params.get("home"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let data_home = lico_data_home_for_store(store);
    OrditelaBridge::for_lico_data_home(explicit_home, data_home.as_deref())
}

fn blind_room_data_home(store: Option<&ConversationStore>) -> Result<PathBuf> {
    lico_data_home_for_store(store).ok_or_else(|| anyhow!("lico_data_home_unavailable"))
}

// ============================================================================
// Orditela JSON-RPC 2.0 + Room Action Execution
// ============================================================================

/// Execute a top-level `orditela.*` JSON-RPC 2.0 operation.
pub fn execute_orditela_rpc(
    operation: &str,
    params: &Value,
    mut on_stream_event: impl FnMut(&SupervisionEvent),
) -> Result<Value> {
    let bridge = orditela_bridge_from_params(params, None);
    dispatch_orditela_operation(&bridge, operation, params, &mut on_stream_event)
}

/// Execute a `conversation.room.orditela.*` action inside `ConversationService`.
pub(super) fn execute_room_orditela(
    store: &ConversationStore,
    action: &str,
    object: &Map<String, Value>,
) -> Result<Value> {
    let params = Value::Object(object.clone());
    let bridge = orditela_bridge_from_params(&params, Some(store));
    let sub = action
        .strip_prefix("conversation.room.orditela.")
        .ok_or_else(|| anyhow!("unsupported_action"))?;
    let mut noop = |_: &SupervisionEvent| {};
    let mut result = dispatch_orditela_operation(&bridge, sub, &params, &mut noop)?;

    // When dispatching a task inside a conversation/Prism room, record its
    // supervised outcome back into the Canonical Conversation so room members
    // and UI workcards observe it durably.
    if sub == "dispatch"
        && let Some(conversation_id) = object
            .get("conversationId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        let author = object
            .get("membershipId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let task_id = result["task"]["taskId"]
            .as_str()
            .unwrap_or("unknown")
            .to_owned();
        let state = result["task"]["state"]
            .as_str()
            .unwrap_or("unknown")
            .to_owned();
        let exit_code = result["task"]["exitCode"].as_i64();
        let stdout = result["stdout"].as_str().unwrap_or("");
        let stderr = result["stderr"].as_str().unwrap_or("");
        let summary_text = if !stdout.trim().is_empty() {
            format!("[Orditela task {task_id} ({state})] {}", stdout.trim())
        } else if !stderr.trim().is_empty() {
            format!(
                "[Orditela task {task_id} ({state})] stderr: {}",
                stderr.trim()
            )
        } else {
            format!("[Orditela task {task_id} ({state})]")
        };
        let meta = json!({
            "kind": "dynamic-room.orditela-task",
            "taskId": task_id,
            "state": state,
            "exitCode": exit_code,
            "transport": result["transport"],
            "home": result["home"],
            "stdout": stdout,
            "stderr": stderr,
            "nextCursor": result["nextCursor"],
        });
        let parts = [
            NewEventPart {
                id: String::new(),
                kind: EventPartKind::Text,
                content: summary_text,
            },
            NewEventPart {
                id: String::new(),
                kind: EventPartKind::Metadata,
                content: serde_json::to_string(&meta)?,
            },
        ];
        let recorded = store.append_event(
            conversation_id,
            author,
            EventKind::Message,
            &parts,
            None,
            Some(&task_id),
            true,
        )?;
        if let Some(obj) = result.as_object_mut() {
            obj.insert("recordedEventId".to_owned(), json!(recorded.id));
            obj.insert("conversationId".to_owned(), json!(conversation_id));
        }
    }
    Ok(result)
}

fn dispatch_orditela_operation(
    bridge: &OrditelaBridge,
    operation: &str,
    params: &Value,
    on_stream_event: &mut impl FnMut(&SupervisionEvent),
) -> Result<Value> {
    match operation {
        "status" => Ok(serde_json::to_value(bridge.status()?)?),
        "dispatch" | "task.dispatch" => {
            let req: OrditelaDispatchRequest = serde_json::from_value(params.clone())
                .map_err(|e| anyhow!("orditela_dispatch_params_invalid: {e}"))?;
            let outcome = bridge.dispatch_task(req)?;
            Ok(serde_json::to_value(outcome)?)
        }
        "task.status" => {
            let task_id = required_str(params, "taskId", "orditela_task_id_required")?;
            let (transport, task) = bridge.task_status(task_id)?;
            Ok(json!({ "ok": true, "transport": transport, "task": task }))
        }
        "task.list" => {
            let (transport, tasks) = bridge.list_tasks()?;
            Ok(json!({ "ok": true, "transport": transport, "tasks": tasks }))
        }
        "task.events" => {
            let task_id = params
                .get("taskId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let after_seq = params.get("afterSeq").and_then(Value::as_u64).unwrap_or(0);
            let limit = params.get("limit").and_then(Value::as_u64).unwrap_or(256) as usize;
            let page = bridge.poll_events(task_id, after_seq, limit)?;
            Ok(serde_json::to_value(page)?)
        }
        "task.wait" => {
            let task_id = required_str(params, "taskId", "orditela_task_id_required")?;
            let after_seq = params.get("afterSeq").and_then(Value::as_u64).unwrap_or(0);
            let outcome = bridge.wait_task(task_id, after_seq, |ev| on_stream_event(ev))?;
            Ok(serde_json::to_value(outcome)?)
        }
        "task.yield" => {
            let task_id = required_str(params, "taskId", "orditela_task_id_required")?;
            let reason: YieldReasonWire = serde_json::from_value(
                params
                    .get("reason")
                    .cloned()
                    .unwrap_or_else(|| json!("approval")),
            )
            .map_err(|e| anyhow!("orditela_yield_reason_invalid: {e}"))?;
            let wake: WakeConditionWire = serde_json::from_value(
                params
                    .get("wake")
                    .cloned()
                    .unwrap_or_else(|| json!({"kind": "approval_granted"})),
            )
            .map_err(|e| anyhow!("orditela_yield_wake_invalid: {e}"))?;
            let continuation =
                if let Some(b64) = params.get("continuationB64").and_then(Value::as_str) {
                    BASE64
                        .decode(b64)
                        .map_err(|e| anyhow!("orditela_continuation_b64_invalid: {e}"))?
                } else if let Some(text) = params.get("continuation").and_then(Value::as_str) {
                    text.as_bytes().to_vec()
                } else {
                    Vec::new()
                };
            let (transport, task) = bridge.yield_task(task_id, reason, wake, continuation)?;
            Ok(json!({ "ok": true, "transport": transport, "task": task }))
        }
        "task.resume" => {
            let task_id = required_str(params, "taskId", "orditela_task_id_required")?;
            let wake: WakeConditionWire = serde_json::from_value(
                params
                    .get("wake")
                    .cloned()
                    .unwrap_or_else(|| json!({"kind": "approval_granted"})),
            )
            .map_err(|e| anyhow!("orditela_resume_wake_invalid: {e}"))?;
            let (transport, task) = bridge.resume_task(task_id, wake)?;
            Ok(json!({ "ok": true, "transport": transport, "task": task }))
        }
        "task.cancel" => {
            let task_id = required_str(params, "taskId", "orditela_task_id_required")?;
            let (transport, task) = bridge.cancel_task(task_id)?;
            Ok(json!({ "ok": true, "transport": transport, "task": task }))
        }
        "effect.reconcile" => {
            let task_id = required_str(params, "taskId", "orditela_task_id_required")?;
            let effect_id: EffectIdWire = serde_json::from_value(
                params
                    .get("effectId")
                    .cloned()
                    .ok_or_else(|| anyhow!("orditela_effect_id_required"))?,
            )
            .map_err(|e| anyhow!("orditela_effect_id_invalid: {e}"))?;
            let settled_outcome = params
                .get("settledOutcomeB64")
                .and_then(Value::as_str)
                .map(|b64| BASE64.decode(b64))
                .transpose()
                .map_err(|e| anyhow!("orditela_settled_outcome_b64_invalid: {e}"))?;
            let (transport, effect) =
                bridge.reconcile_effect(task_id, effect_id, settled_outcome)?;
            Ok(json!({ "ok": true, "transport": transport, "effect": effect }))
        }
        "policy.evaluate" => {
            let req: OrditelaPolicyRequest = serde_json::from_value(params.clone())
                .map_err(|e| anyhow!("orditela_policy_params_invalid: {e}"))?;
            let outcome = bridge.evaluate_policy(req)?;
            Ok(serde_json::to_value(outcome)?)
        }
        "shim.drain" | "drain" => {
            let force = params
                .get("force")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            bridge.drain(force)
        }
        _ => Err(anyhow!("unsupported_orditela_operation: {operation}")),
    }
}

// ============================================================================
// Blind Room JSON-RPC 2.0 + Room Action Execution
// ============================================================================

/// Execute a top-level `blind_room.*` JSON-RPC 2.0 operation.
pub fn execute_blind_room_rpc(operation: &str, params: &Value) -> Result<Value> {
    let data_home = blind_room_data_home(None)?;
    dispatch_blind_room_operation(&data_home, operation, params)
}

/// Execute a `conversation.room.blind.*` action inside `ConversationService`.
pub(super) fn execute_room_blind(
    store: &ConversationStore,
    action: &str,
    object: &Map<String, Value>,
) -> Result<Value> {
    let data_home = blind_room_data_home(Some(store))?;
    let sub = action
        .strip_prefix("conversation.room.blind.")
        .ok_or_else(|| anyhow!("unsupported_action"))?;
    let mut params = Value::Object(object.clone());

    // For snapshot compaction tied to a Canonical Conversation, fold the
    // conversation's blackboard & visual workcards automatically when no
    // explicit `visualState` or `foldedPlaintext` was provided.
    if sub == "compact"
        && params.get("visualState").is_none()
        && params.get("foldedPlaintext").is_none()
        && let Some(conversation_id) = params
            .get("conversationId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
        && let Ok(board) = store.room_blackboard(&conversation_id)
        && let Some(obj) = params.as_object_mut()
    {
        obj.insert(
            "visualState".to_owned(),
            json!({
                "conversationId": conversation_id,
                "blackboardRevision": board.revision,
                "blackboardContent": board.content,
                "sections": board.sections.iter().map(|s| json!({
                    "key": s.key,
                    "content": s.content,
                    "revision": s.revision,
                })).collect::<Vec<_>>(),
            }),
        );
    }

    dispatch_blind_room_operation(&data_home, sub, &params)
}

fn dispatch_blind_room_operation(
    data_home: &Path,
    operation: &str,
    params: &Value,
) -> Result<Value> {
    match operation {
        "identity" => lico_network::blind_rooms::identity_in(data_home),
        "status" => {
            let room_id = params.get("roomId").and_then(Value::as_str);
            lico_network::blind_rooms::status_in(data_home, room_id)
        }
        "create" => lico_network::blind_rooms::create_room_in(data_home, params),
        "join" => lico_network::blind_rooms::join_room_in(data_home, params),
        "append" => lico_network::blind_rooms::append_event_in(data_home, params),
        "sync" => lico_network::blind_rooms::sync_room_in(data_home, params),
        "compact" => lico_network::blind_rooms::compact_snapshot_in(data_home, params),
        "disclose" => lico_network::blind_rooms::disclose_event_in(data_home, params),
        "quorum.sign" => lico_network::blind_rooms::quorum_sign_in(data_home, params),
        "quorum.verify" => lico_network::blind_rooms::quorum_verify(params),
        "verify_event" | "verify-event" => {
            lico_network::blind_rooms::verify_remote_event_in(data_home, params)
        }
        "verify_snapshot" | "verify-snapshot" => {
            lico_network::blind_rooms::verify_remote_snapshot_in(data_home, params)
        }
        _ => Err(anyhow!("unsupported_blind_room_operation: {operation}")),
    }
}

fn required_str<'a>(params: &'a Value, key: &str, code: &str) -> Result<&'a str> {
    params
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("{code}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::client_conversation::ConversationService;
    use lico_agent_runtime::orditela::EmbeddedOrditelaShim;
    use std::time::Duration;

    #[test]
    fn conversation_room_orditela_dispatch_writes_result_back_into_room() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let lico_home = tmp.path().join("lico-home");
        let ord_home = tmp.path().join("orditela-home");
        let workspace = tmp.path().join("work");
        std::fs::create_dir_all(&workspace).expect("workspace");

        let _shim =
            EmbeddedOrditelaShim::start(&ord_home, Duration::from_secs(30)).expect("start shim");
        let service = ConversationService::open(&lico_home).expect("open service");

        let expected_path = std::env::var("PATH").unwrap_or_default();
        let dispatched = service
            .execute(json!({
                "action": "conversation.room.orditela.dispatch",
                "conversationId": "lico-group-default",
                "orditelaHome": ord_home.to_string_lossy(),
                "domain": "prism-local",
                "program": "/bin/sh",
                "args": ["-c", "printf 'ORDITELA_OK:%s' \"$PATH\""],
                "cwd": workspace.to_string_lossy(),
                "writeBoundary": {
                    "mode": "confined_root",
                    "writable_root": workspace.to_string_lossy(),
                    "allow_network": false,
                    "allow_children": true
                },
                "awaitCompletion": true
            }))
            .expect("dispatch orditela in room");

        assert_eq!(dispatched["ok"], true);
        assert_eq!(dispatched["transport"], "shim_ipc");
        assert_eq!(dispatched["task"]["state"], "completed");
        assert_eq!(
            dispatched["stdout"].as_str().unwrap(),
            format!("ORDITELA_OK:{expected_path}")
        );
        let event_id = dispatched["recordedEventId"]
            .as_str()
            .expect("result MUST be recorded back into the room");
        assert!(!event_id.is_empty());

        let events = service
            .execute(json!({
                "action": "conversation.events.page",
                "conversationId": "lico-group-default"
            }))
            .expect("list room events");
        let items = events["events"]
            .as_array()
            .or_else(|| events["items"].as_array())
            .expect("events array");
        assert!(
            items.iter().any(|ev| ev["id"].as_str() == Some(event_id)),
            "recorded Orditela task event MUST appear in Canonical Conversation events"
        );
    }
}
