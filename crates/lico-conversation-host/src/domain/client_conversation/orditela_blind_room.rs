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
use lico_conversation::{
    ConversationStore, EventKind, EventPartKind, MembershipAccess, NewEventPart, Principal,
    PrincipalKind, SectionPatch,
};
use orditela_sdk::host::{EffectIdWire, SupervisionEvent, WakeConditionWire, YieldReasonWire};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::cell::RefCell;
use std::path::{Path, PathBuf};

type OrditelaStreamSink = Box<dyn FnMut(&SupervisionEvent)>;

thread_local! {
    static ORDITELA_STREAM_SINK: RefCell<Option<OrditelaStreamSink>> = RefCell::new(None);
}

/// Install a thread-local `SupervisionEvent` stream sink for the duration of `f`
/// so `conversation.room.orditela.*` operations forward live events over
/// `licoup.stream.event` (`topic: "orditela"`).
pub fn with_orditela_stream_sink<R>(
    sink: impl FnMut(&SupervisionEvent) + 'static,
    f: impl FnOnce() -> R,
) -> R {
    struct ResetGuard(Option<OrditelaStreamSink>);
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            ORDITELA_STREAM_SINK.with(|cell| {
                *cell.borrow_mut() = self.0.take();
            });
        }
    }
    let previous = ORDITELA_STREAM_SINK.with(|cell| cell.borrow_mut().replace(Box::new(sink)));
    let _guard = ResetGuard(previous);
    f()
}

fn emit_orditela_stream_event(ev: &SupervisionEvent) {
    ORDITELA_STREAM_SINK.with(|cell| {
        if let Some(sink) = cell.borrow_mut().as_mut() {
            sink(ev);
        }
    });
}

/// Typed projection of `Orditela` `TaskSnapshot` supporting both canonical
/// `snake_case` (`task_id`, `exit_code`) and `camelCase` aliases.
#[derive(Debug, Default, Deserialize)]
struct TaskSnapshotMeta {
    #[serde(default, alias = "taskId")]
    task_id: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default, alias = "exitCode")]
    exit_code: Option<i64>,
}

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
    event_hub: Option<&std::sync::Arc<super::PrismEventHub>>,
) -> Result<Value> {
    let params = Value::Object(object.clone());
    let bridge = orditela_bridge_from_params(&params, Some(store));
    let sub = action
        .strip_prefix("conversation.room.orditela.")
        .ok_or_else(|| anyhow!("unsupported_action"))?;
    let conversation_id_owned = object
        .get("conversationId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut forward = |ev: &SupervisionEvent| {
        emit_orditela_stream_event(ev);
        if let (Some(hub), Some(conv_id)) = (event_hub, conversation_id_owned.as_deref()) {
            let summary = format!("orditela seq={} task={}", ev.seq, ev.task_id);
            hub.record_room_event(
                conv_id,
                &ev.task_id,
                "orditela",
                None,
                "orditela.supervision",
                "running",
                &summary,
            );
        }
    };
    let mut result = dispatch_orditela_operation(&bridge, sub, &params, &mut forward)?;

    // When dispatching a task inside a conversation/Prism room, record its
    // supervised outcome back into the Canonical Conversation so room members
    // and UI workcards observe it durably.
    if sub == "dispatch"
        && let Some(conversation_id) = conversation_id_owned.as_deref()
    {
        if conversation_id == lico_conversation::DEFAULT_LOCAL_AGENT_GROUP_ID {
            let _ = store.ensure_default_local_group();
        }
        let author = object
            .get("membershipId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let snap_meta: TaskSnapshotMeta =
            serde_json::from_value(result["task"].clone()).unwrap_or_default();
        let task_id = snap_meta
            .task_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "unknown".to_owned());
        let state = snap_meta
            .state
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "unknown".to_owned());
        let exit_code = snap_meta.exit_code;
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
            let outcome = bridge.dispatch_task_streaming(req, |ev| on_stream_event(ev))?;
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
        "invite_peer" | "invite-peer" => {
            lico_network::blind_rooms::export_peer_invite_in(data_home, params)
        }
        "join_peer" | "join-peer" => {
            lico_network::blind_rooms::join_peer_invite_in(data_home, params)
        }
        _ => Err(anyhow!("unsupported_blind_room_operation: {operation}")),
    }
}

// ============================================================================
// A1 + A2: Local-First In-Place Blind-Room Promotion & Peer Lico-CLI Onboarding
// ============================================================================

/// Upgrade an existing local `conversation_id` 1-to-1 in place to a bound
/// `BadTower.js` `Cordinary` blind room (`A1`). Unpromoted rooms perform zero
/// network calls.
pub(super) fn promote_room_to_blind(
    store: &ConversationStore,
    object: &Map<String, Value>,
) -> Result<Value> {
    let data_home = blind_room_data_home(Some(store))?;
    let conversation_id = object
        .get("conversationId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("conversation_id_required"))?;
    if conversation_id == lico_conversation::DEFAULT_LOCAL_AGENT_GROUP_ID {
        let _ = store.ensure_default_local_group();
    }
    let _conversation = store.get(conversation_id)?;
    let station_url = object
        .get("stationUrl")
        .or_else(|| object.get("station"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("blind_room_station_url_required"))?;
    let offline = object
        .get("offline")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    // If already bound in place, return or refresh binding without splitting the room.
    let (room_id_hex, epoch, mut state_root_hex, created_new) =
        if let Some(existing) = store.get_blind_room_binding(conversation_id)? {
            (
                existing.room_id_hex,
                existing.epoch,
                existing.last_state_root,
                false,
            )
        } else {
            let mut create_params = Value::Object(object.clone());
            if let Some(obj) = create_params.as_object_mut() {
                obj.insert("conversationId".to_owned(), json!(conversation_id));
                obj.insert("stationUrl".to_owned(), json!(station_url));
            }
            let created = lico_network::blind_rooms::create_room_in(&data_home, &create_params)?;
            let room_id = created["roomId"]
                .as_str()
                .ok_or_else(|| anyhow!("blind_room_create_missing_room_id"))?
                .to_owned();
            let epoch = created["epoch"].as_u64().unwrap_or(0);
            let root = created["stateRootHex"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            (room_id, epoch, root, true)
        };

    // Seal local conversation events (and blackboard snapshot) into the bound blind room.
    let mut pushed_events = 0_usize;
    let mut max_seq = 0_u64;
    let page = store.page_events(conversation_id, None, 100)?;
    for ev in &page.events {
        let ev_seq = u64::try_from(ev.sequence.max(0)).unwrap_or(0);
        max_seq = max_seq.max(ev_seq);
        let text = ev
            .parts
            .iter()
            .find(|p| p.kind == EventPartKind::Text)
            .map(|p| p.content.clone())
            .unwrap_or_default();
        let payload = json!({
            "kind": "lico.conversation.event.v1",
            "conversationId": conversation_id,
            "eventId": ev.id,
            "sequence": ev.sequence,
            "authorMembershipId": ev.author_membership_id,
            "text": text,
        });
        let appended = lico_network::blind_rooms::append_event_in(
            &data_home,
            &json!({
                "roomId": room_id_hex,
                "payload": payload,
                "offline": offline,
                "stationUrl": station_url,
                "bearerToken": object.get("bearerToken"),
                "allowInsecureLoopback": object.get("allowInsecureLoopback").and_then(Value::as_bool).unwrap_or(false),
                "caCertPath": object.get("caCertPath"),
                "extraRoots": object.get("extraRoots"),
            }),
        )?;
        if let Some(root) = appended["stateRootHex"].as_str() {
            state_root_hex = root.to_owned();
        }
        pushed_events += 1;
    }

    if let Ok(board) = store.room_blackboard(conversation_id)
        && (board.revision > 0 || !board.content.trim().is_empty())
    {
        let compacted = lico_network::blind_rooms::compact_snapshot_in(
            &data_home,
            &json!({
                "roomId": room_id_hex,
                "offline": offline,
                "stationUrl": station_url,
                "bearerToken": object.get("bearerToken"),
                "allowInsecureLoopback": object.get("allowInsecureLoopback").and_then(Value::as_bool).unwrap_or(false),
                "visualState": {
                    "kind": "lico.blackboard.snapshot.v1",
                    "conversationId": conversation_id,
                    "revision": board.revision,
                    "content": board.content,
                    "sections": board.sections,
                },
            }),
        )?;
        if let Some(root) = compacted["nextStateRootHex"].as_str() {
            state_root_hex = root.to_owned();
        }
    }

    let binding = store.upsert_blind_room_binding(
        conversation_id,
        station_url,
        &room_id_hex,
        epoch,
        &state_root_hex,
        max_seq,
    )?;

    Ok(json!({
        "ok": true,
        "promoted": true,
        "createdNew": created_new,
        "offline": offline,
        "pushedEvents": pushed_events,
        "binding": binding,
    }))
}

/// Inspect the local blind-room binding for a conversation (zero network calls!).
pub(super) fn get_room_blind_binding(
    store: &ConversationStore,
    object: &Map<String, Value>,
) -> Result<Value> {
    let conversation_id = object
        .get("conversationId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("conversation_id_required"))?;
    let binding = store.get_blind_room_binding(conversation_id)?;
    Ok(json!({
        "ok": true,
        "conversationId": conversation_id,
        "bound": binding.is_some(),
        "binding": binding,
    }))
}

/// Bidirectionally sync a bound conversation with its `BadTower.js` blind room.
/// Unpromoted rooms return immediately with zero network calls (`A1`).
pub(super) fn sync_room_blind(
    store: &ConversationStore,
    object: &Map<String, Value>,
) -> Result<Value> {
    let data_home = blind_room_data_home(Some(store))?;
    let conversation_id = object
        .get("conversationId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("conversation_id_required"))?;
    let Some(binding) = store.get_blind_room_binding(conversation_id)? else {
        return Ok(json!({
            "ok": true,
            "conversationId": conversation_id,
            "bound": false,
            "importedEvents": 0,
        }));
    };

    let mut sync_params = Value::Object(object.clone());
    if let Some(obj) = sync_params.as_object_mut() {
        obj.insert("roomId".to_owned(), json!(binding.room_id_hex));
        obj.entry("stationUrl".to_owned())
            .or_insert_with(|| json!(binding.station_url));
    }
    let synced = lico_network::blind_rooms::sync_room_in(&data_home, &sync_params)?;

    let mut imported_events = 0_usize;
    let mut undisclosed_events = 0_usize;
    let mut highest_seq = binding.last_synced_seq;
    if let Some(events) = synced["syncedEvents"].as_array() {
        for ev in events {
            let hash = ev["eventHashHex"].as_str().unwrap_or_default();
            let delivery_seq = ev["deliverySequence"].as_u64().unwrap_or(0);
            highest_seq = highest_seq.max(delivery_seq);
            if hash.is_empty() {
                continue;
            }
            if ev["undisclosed"].as_bool() == Some(true) || ev["plaintext"].is_null() {
                undisclosed_events += 1;
                continue;
            }
            let corr = format!("blind:{hash}");
            if store.has_event_with_correlation(conversation_id, &corr)? {
                continue;
            }
            let raw_plaintext = ev["plaintext"].as_str().unwrap_or_default();
            let display_text = serde_json::from_str::<Value>(raw_plaintext)
                .ok()
                .and_then(|v| v.get("text").and_then(Value::as_str).map(str::to_owned))
                .unwrap_or_else(|| raw_plaintext.to_owned());
            let parts = [
                NewEventPart {
                    id: String::new(),
                    kind: EventPartKind::Text,
                    content: display_text,
                },
                NewEventPart {
                    id: String::new(),
                    kind: EventPartKind::Metadata,
                    content: json!({
                        "kind": "blind-room.synced-event",
                        "roomId": binding.room_id_hex,
                        "eventHashHex": hash,
                        "deliverySequence": delivery_seq,
                    })
                    .to_string(),
                },
            ];
            let _ = store.append_event(
                conversation_id,
                None,
                EventKind::Message,
                &parts,
                Some("blind-room.sync"),
                Some(&corr),
                true,
            )?;
            imported_events += 1;
        }
    }

    let updated = store.update_blind_room_binding_sync(
        conversation_id,
        synced["epoch"].as_u64().unwrap_or(binding.epoch),
        synced["stateRootHex"]
            .as_str()
            .unwrap_or(&binding.last_state_root),
        highest_seq,
    )?;

    Ok(json!({
        "ok": true,
        "conversationId": conversation_id,
        "bound": true,
        "importedEvents": imported_events,
        "undisclosedEvents": undisclosed_events,
        "binding": updated,
        "sync": synced,
    }))
}

/// Export a self-contained peer `Lico-CLI` invite token (`A2`) for an already
/// blind-room-promoted conversation (`ChatGPT Bot` / `Grok Bot` cloud computers).
pub(super) fn invite_room_peer(
    store: &ConversationStore,
    object: &Map<String, Value>,
) -> Result<Value> {
    let data_home = blind_room_data_home(Some(store))?;
    let conversation_id = object
        .get("conversationId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("conversation_id_required"))?;
    let binding = store
        .get_blind_room_binding(conversation_id)?
        .ok_or_else(|| anyhow!("conversation_blind_room_not_promoted"))?;

    let mut params = Value::Object(object.clone());
    if let Some(obj) = params.as_object_mut() {
        obj.insert("conversationId".to_owned(), json!(conversation_id));
        obj.insert("roomId".to_owned(), json!(binding.room_id_hex));
        obj.entry("stationUrl".to_owned())
            .or_insert_with(|| json!(binding.station_url));
    }
    let exported = lico_network::blind_rooms::export_peer_invite_in(&data_home, &params)?;
    let new_epoch = exported["epoch"].as_u64().unwrap_or(binding.epoch);
    let _ = store.update_blind_room_binding_sync(
        conversation_id,
        new_epoch,
        &binding.last_state_root,
        binding.last_synced_seq,
    )?;
    Ok(exported)
}

/// Join a `Prism` room on a peer `Lico-CLI` computer (`A2`) directly via a
/// self-contained `licoroom1.<base64url>` invite token — ZERO Bot-Bridge!
pub(super) fn join_room_peer(
    store: &ConversationStore,
    object: &Map<String, Value>,
) -> Result<Value> {
    let data_home = blind_room_data_home(Some(store))?;
    let principal_id = object
        .get("principal")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("peer_principal_required"))?;
    let params = Value::Object(object.clone());
    let joined = lico_network::blind_rooms::join_peer_invite_in(&data_home, &params)?;
    let conversation_id = joined["conversationId"]
        .as_str()
        .ok_or_else(|| anyhow!("blind_room_invite_missing_conversation_id"))?;
    let room_id_hex = joined["roomId"]
        .as_str()
        .ok_or_else(|| anyhow!("blind_room_invite_missing_room_id"))?;
    let epoch = joined["epoch"].as_u64().unwrap_or(0);
    let state_root_hex = joined["stateRootHex"].as_str().unwrap_or_default();
    let station_url = joined["stationUrl"].as_str().unwrap_or_default();

    let agent_id = principal_id.strip_prefix("agent:").map(str::to_owned);
    let kind = if agent_id.is_some() {
        PrincipalKind::Agent
    } else {
        PrincipalKind::Human
    };
    let display_name = object
        .get("displayName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| agent_id.clone().unwrap_or_else(|| principal_id.to_owned()));
    let principal = Principal {
        id: principal_id.to_owned(),
        kind,
        display_name,
        agent_id,
        created_at_unix_ms: 0,
    };

    // Ensure local canonical conversation exists with the exact conversation_id
    // and admit this peer principal as a standard Membership.
    let membership = if store.get(conversation_id).is_ok() {
        store.add_member(conversation_id, principal, MembershipAccess::Member)?
    } else {
        let title = object
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(conversation_id);
        let conv = store.create_group_with_id(conversation_id, title, principal)?;
        conv.memberships
            .into_iter()
            .find(|m| m.principal.id == principal_id)
            .ok_or_else(|| anyhow!("peer_membership_create_failed"))?
    };

    let binding = store.upsert_blind_room_binding(
        conversation_id,
        station_url,
        room_id_hex,
        epoch,
        state_root_hex,
        0,
    )?;

    let offline = object
        .get("offline")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let initial_sync = if !offline && !station_url.is_empty() {
        let mut sync_obj = Map::new();
        sync_obj.insert("conversationId".to_owned(), json!(conversation_id));
        if let Some(v) = object.get("allowInsecureLoopback") {
            sync_obj.insert("allowInsecureLoopback".to_owned(), v.clone());
        }
        sync_room_blind(store, &sync_obj).ok()
    } else {
        None
    };

    Ok(json!({
        "ok": true,
        "conversationId": conversation_id,
        "roomId": room_id_hex,
        "epoch": epoch,
        "stationUrl": station_url,
        "principal": principal_id,
        "membershipId": membership.id,
        "binding": binding,
        "initialSync": initial_sync,
    }))
}

// ============================================================================
// A4: Lico <-> Meshrix Account-Bound Plugin (Single Authoritative Pactium Ledger)
// ============================================================================

/// Execute a top-level `plugin.meshrix.*` JSON-RPC 2.0 or CLI operation.
pub fn execute_meshrix_plugin_rpc(
    store: Option<&ConversationStore>,
    operation: &str,
    params: &Value,
) -> Result<Value> {
    let data_home = blind_room_data_home(store)?;
    match operation {
        "bind" => lico_network::meshrix_plugin::bind_in(&data_home, params),
        "status" => {
            let mut st = lico_network::meshrix_plugin::status_in(&data_home)?;
            if let Some(conv_id) = params
                .get("conversationId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let owned_store;
                let s = match store {
                    Some(s) => s,
                    None => {
                        owned_store = ConversationStore::open(&data_home)?;
                        &owned_store
                    }
                };
                if let Ok(links) = s.list_meshrix_plan_links(conv_id)
                    && let Some(obj) = st.as_object_mut()
                {
                    obj.insert("attachedPlans".to_owned(), json!(links));
                }
            }
            Ok(st)
        }
        "unbind" => lico_network::meshrix_plugin::unbind_in(&data_home),
        "plans" => lico_network::meshrix_plugin::list_plans_in(&data_home, params),
        "plan_get" | "plan-get" => lico_network::meshrix_plugin::get_plan_in(&data_home, params),
        "room_attach" | "room-attach" => {
            let owned_store;
            let s = match store {
                Some(s) => s,
                None => {
                    owned_store = ConversationStore::open(&data_home)?;
                    &owned_store
                }
            };
            let conversation_id =
                required_str(params, "conversationId", "conversation_id_required")?;
            if conversation_id == lico_conversation::DEFAULT_LOCAL_AGENT_GROUP_ID {
                let _ = s.ensure_default_local_group();
            }
            let st = lico_network::meshrix_plugin::status_in(&data_home)?;
            let origin = st["origin"]
                .as_str()
                .filter(|o| !o.is_empty())
                .ok_or_else(|| anyhow!("meshrix_plugin_not_bound"))?;
            let plan_ids: Vec<String> =
                if let Some(arr) = params.get("planIds").and_then(Value::as_array) {
                    arr.iter()
                        .filter_map(|v| {
                            v.as_str()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                        })
                        .collect()
                } else {
                    vec![required_str(params, "planId", "meshrix_plan_id_required")?.to_owned()]
                };
            let title = params.get("title").and_then(Value::as_str);
            let mut attached = Vec::new();
            for pid in plan_ids {
                attached.push(s.attach_meshrix_plan(conversation_id, &pid, origin, title)?);
            }
            Ok(json!({
                "ok": true,
                "conversationId": conversation_id,
                "singleAuthoritativeLedger": "meshrix",
                "attached": attached,
            }))
        }
        "room_detach" | "room-detach" => {
            let owned_store;
            let s = match store {
                Some(s) => s,
                None => {
                    owned_store = ConversationStore::open(&data_home)?;
                    &owned_store
                }
            };
            let conversation_id =
                required_str(params, "conversationId", "conversation_id_required")?;
            let plan_id = required_str(params, "planId", "meshrix_plan_id_required")?;
            let removed = s.detach_meshrix_plan(conversation_id, plan_id)?;
            Ok(json!({
                "ok": true,
                "conversationId": conversation_id,
                "planId": plan_id,
                "removed": removed,
            }))
        }
        "room_links" | "room-links" => {
            let owned_store;
            let s = match store {
                Some(s) => s,
                None => {
                    owned_store = ConversationStore::open(&data_home)?;
                    &owned_store
                }
            };
            let conversation_id =
                required_str(params, "conversationId", "conversation_id_required")?;
            let links = s.list_meshrix_plan_links(conversation_id)?;
            Ok(json!({
                "ok": true,
                "conversationId": conversation_id,
                "singleAuthoritativeLedger": "meshrix",
                "links": links,
            }))
        }
        "room_sync" | "room-sync" => {
            let owned_store;
            let s = match store {
                Some(s) => s,
                None => {
                    owned_store = ConversationStore::open(&data_home)?;
                    &owned_store
                }
            };
            let conversation_id =
                required_str(params, "conversationId", "conversation_id_required")?;
            let links = s.list_meshrix_plan_links(conversation_id)?;
            let filter_plan = params
                .get("planId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let project_blackboard = params
                .get("projectBlackboard")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let mut synced = Vec::new();
            for link in links {
                if let Some(target) = filter_plan
                    && link.plan_id != target
                {
                    continue;
                }
                let mut req = json!({ "planId": link.plan_id });
                if let Some(snap) = params
                    .get("offlinePlanSnapshots")
                    .and_then(|m| m.get(&link.plan_id))
                    .or_else(|| params.get("offlinePlanSnapshot"))
                {
                    req["offlinePlanSnapshot"] = snap.clone();
                }
                let plan_res = lico_network::meshrix_plugin::get_plan_in(&data_home, &req)?;
                let head_root = plan_res["pactiumVerification"]["headRoot"].as_str();
                let head_seq = plan_res["pactiumVerification"]["headSeq"]
                    .as_u64()
                    .unwrap_or(0);
                let title = plan_res["title"].as_str();
                let updated_link = s.update_meshrix_plan_verification(
                    conversation_id,
                    &link.plan_id,
                    title,
                    head_root,
                    head_seq,
                )?;
                if project_blackboard {
                    let task_count = plan_res["tasks"].as_array().map(Vec::len).unwrap_or(0);
                    let section_key = format!("meshrix-plan:{}", link.plan_id);
                    let summary = format!(
                        "Meshrix Plan `{}` ({}) — {} tasks | Pactium head seq={} root={} verified={}",
                        link.plan_id,
                        title.unwrap_or("untitled"),
                        task_count,
                        head_seq,
                        head_root.unwrap_or("none"),
                        plan_res["pactiumVerification"]["verified"]
                            .as_bool()
                            .unwrap_or(false),
                    );
                    let _ = s.patch_room_blackboard(&SectionPatch {
                        conversation_id: conversation_id.to_owned(),
                        key: section_key,
                        content: Some(summary),
                        ..Default::default()
                    });
                }
                synced.push(json!({
                    "planId": link.plan_id,
                    "link": updated_link,
                    "title": title,
                    "tasks": plan_res["tasks"],
                    "pactiumVerification": plan_res["pactiumVerification"],
                }));
            }
            Ok(json!({
                "ok": true,
                "conversationId": conversation_id,
                "singleAuthoritativeLedger": "meshrix",
                "syncedCount": synced.len(),
                "synced": synced,
            }))
        }
        _ => Err(anyhow!("unsupported_meshrix_plugin_operation: {operation}")),
    }
}

pub(super) fn execute_room_meshrix(
    store: &ConversationStore,
    action: &str,
    object: &Map<String, Value>,
) -> Result<Value> {
    let sub = action
        .strip_prefix("conversation.room.meshrix.")
        .ok_or_else(|| anyhow!("unsupported_action"))?;
    execute_meshrix_plugin_rpc(Some(store), sub, &Value::Object(object.clone()))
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
