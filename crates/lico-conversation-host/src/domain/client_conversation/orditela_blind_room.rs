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
    Conversation, ConversationEvent, ConversationStore, EventKind, EventPartKind, MembershipAccess,
    NewEventPart, Principal, PrincipalKind, SectionPatch,
    store::{WorkspaceCoordinate, derive_workspace_coordinate, normalize_scope_for_workspace},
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
    // conversation's blackboard, plan links, and epoch-isolated events through
    // `build_room_snapshot_state` (`R4-P0-04`) when no explicit `visualState`
    // or `foldedPlaintext` was provided.
    if sub == "compact"
        && params.get("visualState").is_none()
        && params.get("foldedPlaintext").is_none()
        && let Some(conversation_id) = params
            .get("conversationId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    {
        let room_id_opt = params
            .get("roomId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let blind_ctx = room_id_opt.as_deref().map(|rid| (data_home.as_path(), rid));
        if let Some(snapshot_state) = build_room_snapshot_state(store, &conversation_id, blind_ctx)?
            && let Some(obj) = params.as_object_mut()
        {
            obj.insert("visualState".to_owned(), snapshot_state);
        }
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
        "configure" => lico_network::blind_rooms::configure_room_in(data_home, params),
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
        "revoke_peer" | "revoke-peer" => {
            lico_network::blind_rooms::revoke_peer_in(data_home, params)
        }
        "join_peer" | "join-peer" => {
            lico_network::blind_rooms::join_peer_invite_in(data_home, params)
        }
        _ => Err(anyhow!("unsupported_blind_room_operation: {operation}")),
    }
}

const BLIND_EVENT_KIND: &str = "lico.conversation.event.v1";
const BLIND_SNAPSHOT_KIND: &str = "lico.blackboard.snapshot.v1";
const BLIND_PLAN_LINKS_KIND: &str = "lico.room.plan_links.v1";
const BLIND_EPOCH_TRANSITION_KIND: &str = "lico.blind_room.epoch_transition.v1";

fn event_part_kind_str(kind: EventPartKind) -> &'static str {
    match kind {
        EventPartKind::Text => "text",
        EventPartKind::Reasoning => "reasoning",
        EventPartKind::ToolCall => "tool_call",
        EventPartKind::ToolResult => "tool_result",
        EventPartKind::Artifact => "artifact",
        EventPartKind::Diagnostic => "diagnostic",
        EventPartKind::Metadata => "metadata",
        EventPartKind::Image => "image",
    }
}

fn parse_event_part_kind(raw: &str) -> EventPartKind {
    match raw {
        "reasoning" => EventPartKind::Reasoning,
        "tool_call" | "toolCall" => EventPartKind::ToolCall,
        "tool_result" | "toolResult" => EventPartKind::ToolResult,
        "artifact" => EventPartKind::Artifact,
        "diagnostic" => EventPartKind::Diagnostic,
        "metadata" => EventPartKind::Metadata,
        "image" => EventPartKind::Image,
        _ => EventPartKind::Text,
    }
}

fn normalize_handoff_metadata_content(raw: &str, room_cwd: Option<&str>) -> String {
    let Ok(mut parsed) = serde_json::from_str::<Value>(raw) else {
        return raw.to_owned();
    };
    if parsed.get("kind").and_then(Value::as_str) == Some("handoff")
        && let Some(scope_arr) = parsed
            .get_mut("handoff")
            .and_then(|h| h.get_mut("scope"))
            .and_then(Value::as_array_mut)
    {
        for item in scope_arr.iter_mut() {
            if let Some(s) = item.as_str() {
                *item = json!(normalize_scope_for_workspace(s, room_cwd));
            }
        }
        if let Ok(serialized) = serde_json::to_string(&parsed) {
            return serialized;
        }
    }
    raw.to_owned()
}

#[derive(Default)]
struct CanonicalEventIdentity {
    source_event_id: Option<String>,
    event_hash_hex: Option<String>,
    source_epoch: Option<u64>,
}

fn extract_canonical_event_identity(ev: &ConversationEvent) -> CanonicalEventIdentity {
    let mut out = CanonicalEventIdentity::default();
    if let Some(corr) = ev.correlation_id.as_deref() {
        if let Some(hash) = corr.strip_prefix("blind:") {
            let trimmed = hash.trim();
            if !trimmed.is_empty() {
                out.event_hash_hex = Some(trimmed.to_owned());
            }
        } else if let Some(eid) = corr.strip_prefix("blind-snap:") {
            let trimmed = eid.trim();
            if !trimmed.is_empty() {
                out.source_event_id = Some(trimmed.to_owned());
            }
        } else if let Some(eid) = corr.strip_prefix("blind-event:") {
            let trimmed = eid.trim();
            if !trimmed.is_empty() {
                out.source_event_id = Some(trimmed.to_owned());
            }
        }
    }
    for part in &ev.parts {
        if part.kind != EventPartKind::Metadata {
            continue;
        }
        let Ok(parsed) = serde_json::from_str::<Value>(&part.content) else {
            continue;
        };
        let is_sync_meta = matches!(
            parsed.get("kind").and_then(Value::as_str),
            Some("blind-room.synced-event" | "blind-room.snapshot-event")
        );
        if !is_sync_meta {
            continue;
        }
        if out.source_event_id.is_none()
            && let Some(eid) = parsed
                .get("sourceEventId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            out.source_event_id = Some(eid.to_owned());
        }
        if out.event_hash_hex.is_none()
            && let Some(hash) = parsed
                .get("eventHashHex")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            out.event_hash_hex = Some(hash.to_owned());
        }
        if out.source_epoch.is_none() {
            out.source_epoch = parsed.get("sourceEpoch").and_then(Value::as_u64);
        }
    }
    out
}

fn is_internal_blind_room_sync_meta(content: &str) -> bool {
    serde_json::from_str::<Value>(content).is_ok_and(|parsed| {
        matches!(
            parsed.get("kind").and_then(Value::as_str),
            Some("blind-room.synced-event" | "blind-room.snapshot-event")
        )
    })
}

fn serialize_event_for_blind_room(
    conversation: &Conversation,
    room_cwd: Option<&str>,
    workspace_coord: Option<&WorkspaceCoordinate>,
    ev: &ConversationEvent,
) -> Value {
    let canonical = extract_canonical_event_identity(ev);
    let text = ev
        .parts
        .iter()
        .find(|p| p.kind == EventPartKind::Text)
        .map(|p| p.content.clone())
        .unwrap_or_default();
    let author_principal = ev.author_membership_id.as_deref().and_then(|mid| {
        conversation
            .memberships
            .iter()
            .find(|m| m.id == mid)
            .map(|m| {
                json!({
                    "id": m.principal.id,
                    "kind": match m.principal.kind {
                        PrincipalKind::Human => "human",
                        PrincipalKind::Agent => "agent",
                    },
                    "displayName": m.principal.display_name,
                    "agentId": m.principal.agent_id,
                })
            })
    });
    let parts_json: Vec<Value> = ev
        .parts
        .iter()
        .filter(|p| {
            p.kind != EventPartKind::Metadata || !is_internal_blind_room_sync_meta(&p.content)
        })
        .map(|p| {
            let content = if p.kind == EventPartKind::Metadata {
                normalize_handoff_metadata_content(&p.content, room_cwd)
            } else {
                p.content.clone()
            };
            json!({
                "kind": event_part_kind_str(p.kind),
                "content": content,
            })
        })
        .collect();
    let mut payload = json!({
        "kind": BLIND_EVENT_KIND,
        "conversationId": conversation.id,
        "eventId": canonical.source_event_id.as_deref().unwrap_or(&ev.id),
        "sequence": ev.sequence,
        "authorMembershipId": ev.author_membership_id,
        "authorPrincipal": author_principal,
        "text": text,
        "parts": parts_json,
        "workspaceCoordinate": workspace_coord,
    });
    if let Some(obj) = payload.as_object_mut() {
        if let Some(hash) = canonical.event_hash_hex {
            obj.insert("eventHashHex".to_owned(), json!(hash));
        }
        if let Some(ep) = canonical.source_epoch {
            obj.insert("sourceEpoch".to_owned(), json!(ep));
        }
    }
    payload
}

fn collect_existing_conversation_event_ids(
    store: &ConversationStore,
    conversation_id: &str,
) -> std::collections::BTreeSet<String> {
    let mut ids = std::collections::BTreeSet::new();
    let mut cursor: i64 = 0;
    loop {
        let Ok(page) = store.page_events(conversation_id, Some(cursor), 100) else {
            break;
        };
        if page.events.is_empty() {
            break;
        }
        let mut advanced = false;
        for ev in &page.events {
            if ev.sequence <= cursor {
                continue;
            }
            cursor = ev.sequence;
            advanced = true;
            ids.insert(ev.id.clone());
            let canonical = extract_canonical_event_identity(ev);
            if let Some(eid) = canonical.source_event_id {
                ids.insert(eid);
            }
            if let Some(hash) = canonical.event_hash_hex {
                ids.insert(format!("blind:{hash}"));
            }
            if let Some(corr) = ev.correlation_id.as_deref()
                && corr.starts_with("blind-snap-digest:")
            {
                ids.insert(corr.to_owned());
            }
        }
        if !advanced || page.events.len() < 100 {
            break;
        }
    }
    ids
}

fn build_room_snapshot_state(
    store: &ConversationStore,
    conversation_id: &str,
    blind_room_ctx: Option<(&Path, &str)>,
) -> Result<Option<Value>> {
    let board = store.room_blackboard(conversation_id).ok();
    let plan_links = store
        .list_meshrix_plan_links(conversation_id)
        .unwrap_or_default();
    let room_cwd = store.conversation_primary_working_directory(conversation_id);
    let workspace_coord = room_cwd.as_deref().and_then(derive_workspace_coordinate);

    let epoch_info = match blind_room_ctx {
        Some((data_home, room_id_hex)) => Some(
            lico_network::blind_rooms::conversation_event_epochs_in(data_home, room_id_hex)
                .map_err(|e| anyhow!("blind_room_event_epoch_index_failed: {e}"))?,
        ),
        None => None,
    };

    // Partition recoverable conversation history strictly by authoritative epoch
    // (`R4-P0-04`):
    // - Current-epoch events go into `foldedEvents` (sealed under the snapshot's
    //   current-epoch key).
    // - Prior-epoch events (`epoch < current_epoch`) are NEVER emitted in plaintext
    //   inside `foldedEvents`; each prior epoch is split into <=384 KiB chunks and
    //   AEAD-sealed under its own `epoch_key` into `foldedEpochChunks`.
    // - When `current_epoch > 0`, missing or conflicting epoch provenance fails
    //   closed instead of defaulting to `current_epoch`!
    let mut folded_events = Vec::new();
    let mut prior_epoch_groups: std::collections::BTreeMap<u64, Vec<Value>> =
        std::collections::BTreeMap::new();
    if let Ok(conversation) = store.get(conversation_id) {
        let mut cursor: i64 = 0;
        loop {
            let Ok(page) = store.page_events(conversation_id, Some(cursor), 100) else {
                break;
            };
            if page.events.is_empty() {
                break;
            }
            let mut advanced = false;
            for ev in &page.events {
                if ev.sequence <= cursor {
                    continue;
                }
                cursor = ev.sequence;
                advanced = true;
                let canonical = extract_canonical_event_identity(ev);
                let mut serialized = serialize_event_for_blind_room(
                    &conversation,
                    room_cwd.as_deref(),
                    workspace_coord.as_ref(),
                    ev,
                );
                if let Some((current_epoch, ref event_epochs)) = epoch_info {
                    let canonical_eid = canonical.source_event_id.as_deref().unwrap_or(&ev.id);
                    let room_ev_epoch = event_epochs
                        .get(canonical_eid)
                        .copied()
                        .or_else(|| event_epochs.get(&ev.id).copied());
                    if let (Some(src_ep), Some(room_ep)) = (canonical.source_epoch, room_ev_epoch)
                        && src_ep != room_ep
                    {
                        return Err(anyhow!(
                            "blind_room_event_epoch_conflict: event={} sourceEpoch={src_ep} roomEpoch={room_ep}",
                            ev.id
                        ));
                    }
                    let event_epoch = match room_ev_epoch.or(canonical.source_epoch) {
                        Some(ep) => ep,
                        None if current_epoch == 0 => 0,
                        None => {
                            return Err(anyhow!(
                                "blind_room_event_epoch_provenance_missing: event={} currentEpoch={current_epoch}",
                                ev.id
                            ));
                        }
                    };
                    if event_epoch > current_epoch {
                        return Err(anyhow!(
                            "blind_room_event_future_epoch: event={} eventEpoch={event_epoch} currentEpoch={current_epoch}",
                            ev.id
                        ));
                    }
                    if let Some(obj) = serialized.as_object_mut() {
                        obj.insert("sourceEpoch".to_owned(), json!(event_epoch));
                    }
                    if event_epoch < current_epoch {
                        prior_epoch_groups
                            .entry(event_epoch)
                            .or_default()
                            .push(serialized);
                    } else {
                        folded_events.push(serialized);
                    }
                } else {
                    folded_events.push(serialized);
                }
            }
            if !advanced || page.events.len() < 100 {
                break;
            }
        }
    }

    let mut folded_epoch_chunks = Vec::new();
    if let Some((data_home, room_id_hex)) = blind_room_ctx {
        for (epoch, events) in prior_epoch_groups {
            let packed_chunks = lico_network::blind_rooms::pack_folded_epoch_chunks_json(
                epoch,
                &events,
                lico_network::blind_rooms::MAX_FOLDED_EPOCH_CHUNK_PLAINTEXT_BYTES,
            )?;
            for (part_index, chunk_bytes) in packed_chunks.into_iter().enumerate() {
                let sealed_b64 = lico_network::blind_rooms::seal_folded_epoch_chunk_in(
                    data_home,
                    room_id_hex,
                    epoch,
                    &chunk_bytes,
                )?
                .ok_or_else(|| anyhow!("blind_room_missing_historical_epoch_key: epoch={epoch}"))?;
                folded_epoch_chunks.push(json!({
                    "epoch": epoch,
                    "partIndex": part_index,
                    "sealedB64": sealed_b64,
                }));
            }
        }
    }

    let has_board = board
        .as_ref()
        .is_some_and(|b| b.revision > 0 || !b.content.trim().is_empty() || !b.sections.is_empty());
    if !has_board
        && plan_links.is_empty()
        && workspace_coord.is_none()
        && folded_events.is_empty()
        && folded_epoch_chunks.is_empty()
    {
        return Ok(None);
    }

    let (revision, content, sections) = match board {
        Some(b) => (
            b.revision,
            b.content,
            serde_json::to_value(&b.sections).unwrap_or(json!([])),
        ),
        None => (0, String::new(), json!([])),
    };
    let mut snapshot = json!({
        "kind": BLIND_SNAPSHOT_KIND,
        "conversationId": conversation_id,
        "revision": revision,
        "content": content,
        "sections": sections,
        "meshrixPlanLinks": plan_links,
        "workspaceCoordinate": workspace_coord,
        "foldedEvents": folded_events,
    });
    if !folded_epoch_chunks.is_empty()
        && let Some(obj) = snapshot.as_object_mut()
    {
        obj.insert("foldedEpochChunks".to_owned(), json!(folded_epoch_chunks));
    }
    Ok(Some(snapshot))
}

fn resolve_synced_author_membership(
    store: &ConversationStore,
    conversation_id: &str,
    payload: &Value,
) -> Option<String> {
    let conv = store.get(conversation_id).ok()?;
    if let Some(mid) = payload.get("authorMembershipId").and_then(Value::as_str)
        && conv.memberships.iter().any(|m| m.id == mid)
    {
        return Some(mid.to_owned());
    }
    let principal_obj = payload.get("authorPrincipal")?.as_object()?;
    let pid = principal_obj
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    if let Some(existing) = conv.memberships.iter().find(|m| m.principal.id == pid) {
        return Some(existing.id.clone());
    }
    let kind = match principal_obj.get("kind").and_then(Value::as_str) {
        Some("agent") => PrincipalKind::Agent,
        _ => PrincipalKind::Human,
    };
    let agent_id = principal_obj
        .get("agentId")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| pid.strip_prefix("agent:").map(str::to_owned));
    let display_name = principal_obj
        .get("displayName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| agent_id.clone().unwrap_or_else(|| pid.to_owned()));
    let principal = Principal {
        id: pid.to_owned(),
        kind,
        display_name,
        agent_id,
        created_at_unix_ms: 0,
    };
    store
        .add_member(conversation_id, principal, MembershipAccess::Member)
        .ok()
        .map(|m| m.id)
}

fn ingest_synced_meshrix_plan_links(
    store: &ConversationStore,
    conversation_id: &str,
    links_val: &Value,
    detached_val: Option<&Value>,
) -> usize {
    let mut imported = 0_usize;
    if let Some(detached) = detached_val.and_then(Value::as_array) {
        for item in detached {
            if let Some(pid) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                let _ = store.detach_meshrix_plan(conversation_id, pid);
            }
        }
    }
    if let Some(links) = links_val.as_array() {
        for link in links {
            let Some(plan_id) = link
                .get("planId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(origin) = link
                .get("meshrixOrigin")
                .or_else(|| link.get("origin"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let title = link
                .get("planTitle")
                .or_else(|| link.get("title"))
                .and_then(Value::as_str);
            if store
                .attach_meshrix_plan(conversation_id, plan_id, origin, title)
                .is_ok()
            {
                let head_root = link.get("lastVerifiedHeadRoot").and_then(Value::as_str);
                let head_seq = link
                    .get("lastVerifiedSeq")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if head_root.is_some() || head_seq > 0 {
                    let _ = store.update_meshrix_plan_verification(
                        conversation_id,
                        plan_id,
                        title,
                        head_root,
                        head_seq,
                    );
                }
                imported += 1;
            }
        }
    }
    imported
}

fn deterministic_folded_event_digest(
    conversation_id: &str,
    source_epoch: Option<u64>,
    ev_payload: &Value,
    parts: &[NewEventPart],
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"lico.blind_room.folded_event_dedup.v1\0");
    hasher.update(conversation_id.as_bytes());
    hasher.update(b"\0");
    if let Some(ep) = source_epoch {
        hasher.update(ep.to_le_bytes());
    }
    hasher.update(b"\0");
    if let Some(mid) = ev_payload.get("authorMembershipId").and_then(Value::as_str) {
        hasher.update(mid.as_bytes());
    } else if let Some(pid) = ev_payload
        .get("authorPrincipal")
        .and_then(|p| p.get("id"))
        .and_then(Value::as_str)
    {
        hasher.update(pid.as_bytes());
    }
    hasher.update(b"\0");
    if let Some(seq) = ev_payload.get("sequence").and_then(Value::as_u64) {
        hasher.update(seq.to_le_bytes());
    }
    hasher.update(b"\0");
    for part in parts {
        hasher.update(event_part_kind_str(part.kind).as_bytes());
        hasher.update(b":");
        hasher.update((part.content.len() as u64).to_le_bytes());
        hasher.update(part.content.as_bytes());
        hasher.update(b"\0");
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn unpack_direct_compacted_event(
    ev_payload: &Value,
) -> Option<(Option<Value>, Option<String>, Option<u64>)> {
    if matches!(
        ev_payload.get("kind").and_then(Value::as_str),
        Some(BLIND_EPOCH_TRANSITION_KIND | BLIND_PLAN_LINKS_KIND)
    ) {
        return None;
    }
    let has_hoisted = ev_payload
        .get("parts")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
        || ev_payload.get("text").and_then(Value::as_str).is_some();

    // Always validate any embedded `plaintext` JSON (control kind + inner
    // `sourceEpoch`) BEFORE trusting hoisted `text`/`parts` (`R4-P0-04`).
    if let Some(pt) = ev_payload.get("plaintext").and_then(Value::as_str) {
        if let Ok(inner) = serde_json::from_str::<Value>(pt)
            && inner.is_object()
        {
            if matches!(
                inner.get("kind").and_then(Value::as_str),
                Some(BLIND_EPOCH_TRANSITION_KIND | BLIND_PLAN_LINKS_KIND)
            ) {
                return None;
            }
            if let Some(raw_ep) = inner.get("sourceEpoch")
                && !raw_ep.is_null()
                && raw_ep.as_u64().is_none()
            {
                return None;
            }
            let inner_epoch = inner.get("sourceEpoch").and_then(Value::as_u64);
            return Some((Some(inner), None, inner_epoch));
        }
        return if has_hoisted {
            Some((None, None, None))
        } else {
            Some((None, Some(pt.to_owned()), None))
        };
    }

    if has_hoisted {
        return Some((None, None, None));
    }
    None
}

fn hydrate_single_folded_event(
    store: &ConversationStore,
    conversation_id: &str,
    ev_payload: &Value,
    enforced_epoch: Option<u64>,
    existing_event_ids: &mut std::collections::BTreeSet<String>,
) -> bool {
    let Some((inner_json_opt, raw_pt_text_opt, inner_pt_epoch)) =
        unpack_direct_compacted_event(ev_payload)
    else {
        return false;
    };
    let effective_payload = inner_json_opt.as_ref().unwrap_or(ev_payload);

    let event_id = effective_payload
        .get("eventId")
        .or_else(|| ev_payload.get("eventId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let event_hash = effective_payload
        .get("eventHashHex")
        .or_else(|| ev_payload.get("eventHashHex"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    // Never trust inner `sourceEpoch` over the enclosing authenticated chunk or
    // snapshot epoch (`R4-P0-04`): reject conflicting `sourceEpoch` and always
    // stamp `enforced_epoch`.
    if let Some(raw_outer_ep) = ev_payload.get("sourceEpoch")
        && !raw_outer_ep.is_null()
        && raw_outer_ep.as_u64().is_none()
    {
        return false;
    }
    let outer_inner_epoch = ev_payload.get("sourceEpoch").and_then(Value::as_u64);
    if let (Some(outer), Some(inner)) = (outer_inner_epoch, inner_pt_epoch)
        && outer != inner
    {
        return false;
    }
    let claimed_inner_epoch = inner_pt_epoch.or(outer_inner_epoch);
    let source_epoch = match (enforced_epoch, claimed_inner_epoch) {
        (Some(enc), Some(inner)) if enc != inner => return false,
        (Some(enc), _) => Some(enc),
        (None, inner) => inner,
    };

    if let Some(eid) = event_id
        && existing_event_ids.contains(eid)
    {
        return false;
    }
    let blind_corr = event_hash.map(|h| format!("blind:{h}"));
    if let Some(ref c) = blind_corr
        && (existing_event_ids.contains(c)
            || store
                .has_event_with_correlation(conversation_id, c)
                .unwrap_or(false))
    {
        if let Some(eid) = event_id {
            existing_event_ids.insert(eid.to_owned());
        }
        existing_event_ids.insert(c.clone());
        return false;
    }
    let snap_corr = event_id.map(|eid| format!("blind-snap:{eid}"));
    if let Some(ref c) = snap_corr
        && store
            .has_event_with_correlation(conversation_id, c)
            .unwrap_or(false)
    {
        if let Some(eid) = event_id {
            existing_event_ids.insert(eid.to_owned());
        }
        return false;
    }

    let author_membership_id =
        resolve_synced_author_membership(store, conversation_id, effective_payload);
    let mut parts: Vec<NewEventPart> = Vec::new();
    if let Some(raw_parts) = effective_payload.get("parts").and_then(Value::as_array)
        && !raw_parts.is_empty()
    {
        for part in raw_parts {
            let content = part
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let kind =
                parse_event_part_kind(part.get("kind").and_then(Value::as_str).unwrap_or("text"));
            if kind == EventPartKind::Metadata && is_internal_blind_room_sync_meta(&content) {
                if let Ok(meta_val) = serde_json::from_str::<Value>(&content)
                    && let (Some(enc), Some(meta_ep)) = (
                        source_epoch,
                        meta_val.get("sourceEpoch").and_then(Value::as_u64),
                    )
                    && enc != meta_ep
                {
                    return false;
                }
                continue;
            }
            parts.push(NewEventPart {
                id: String::new(),
                kind,
                content,
            });
        }
    } else if let Some(text) = effective_payload
        .get("text")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or(raw_pt_text_opt)
    {
        parts.push(NewEventPart {
            id: String::new(),
            kind: EventPartKind::Text,
            content: text,
        });
    } else {
        return false;
    }
    if parts.is_empty() {
        return false;
    }

    // Deterministic fallback dedup digest when both `eventId` and `eventHashHex`
    // are absent so repeat hydration never creates duplicates (`R4-P0-04`).
    let dedup_digest_opt = if blind_corr.is_none() && snap_corr.is_none() {
        Some(deterministic_folded_event_digest(
            conversation_id,
            source_epoch,
            ev_payload,
            &parts,
        ))
    } else {
        None
    };
    let digest_corr = dedup_digest_opt
        .as_deref()
        .map(|d| format!("blind-snap-digest:{d}"));
    if let Some(ref c) = digest_corr
        && (existing_event_ids.contains(c)
            || store
                .has_event_with_correlation(conversation_id, c)
                .unwrap_or(false))
    {
        existing_event_ids.insert(c.clone());
        return false;
    }

    let corr = blind_corr.clone().or(snap_corr).or(digest_corr.clone());
    let mut meta = json!({
        "kind": "blind-room.snapshot-event",
    });
    if let Some(obj) = meta.as_object_mut() {
        if let Some(eid) = event_id {
            obj.insert("sourceEventId".to_owned(), json!(eid));
        }
        if let Some(hash) = event_hash {
            obj.insert("eventHashHex".to_owned(), json!(hash));
        }
        if let Some(ep) = source_epoch {
            obj.insert("sourceEpoch".to_owned(), json!(ep));
        }
        if let Some(ref d) = dedup_digest_opt {
            obj.insert("dedupDigest".to_owned(), json!(d));
        }
    }
    parts.push(NewEventPart {
        id: String::new(),
        kind: EventPartKind::Metadata,
        content: meta.to_string(),
    });
    if store
        .append_event(
            conversation_id,
            author_membership_id.as_deref(),
            EventKind::Message,
            &parts,
            Some("blind-room.snapshot"),
            corr.as_deref(),
            true,
        )
        .is_ok()
    {
        if let Some(eid) = event_id {
            existing_event_ids.insert(eid.to_owned());
        }
        if let Some(c) = blind_corr {
            existing_event_ids.insert(c);
        }
        if let Some(c) = digest_corr {
            existing_event_ids.insert(c);
        }
        true
    } else {
        false
    }
}

fn ingest_synced_snapshot_payload(
    store: &ConversationStore,
    conversation_id: &str,
    raw_plaintext: &str,
    existing_event_ids: &mut std::collections::BTreeSet<String>,
    blind_room_ctx: Option<(&Path, &str)>,
    snapshot_epoch: Option<u64>,
) -> Result<(bool, usize, usize)> {
    let Ok(parsed) = serde_json::from_str::<Value>(raw_plaintext) else {
        return Ok((false, 0, 0));
    };
    let mut hydrated_any = false;

    if let Some(sections) = parsed.get("sections").and_then(Value::as_array) {
        for sec in sections {
            let Some(key) = sec
                .get("key")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let content = sec
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if store
                .patch_room_blackboard(&SectionPatch {
                    conversation_id: conversation_id.to_owned(),
                    key: key.to_owned(),
                    content: Some(content),
                    ..Default::default()
                })
                .is_ok()
            {
                hydrated_any = true;
            }
        }
    } else if let Some(content) = parsed
        .get("content")
        .or_else(|| parsed.get("blackboardContent"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        && store
            .patch_room_blackboard(&SectionPatch {
                conversation_id: conversation_id.to_owned(),
                key: "synced-blackboard".to_owned(),
                content: Some(content.to_owned()),
                ..Default::default()
            })
            .is_ok()
    {
        hydrated_any = true;
    }

    let imported_links = parsed
        .get("meshrixPlanLinks")
        .map(|links| ingest_synced_meshrix_plan_links(store, conversation_id, links, None))
        .unwrap_or(0);
    if imported_links > 0 {
        hydrated_any = true;
    }

    // Hydrate folded conversation events from the snapshot so devices syncing
    // after `BadTower.js` compaction pruning recover complete conversation
    // history without duplicates (`R2B-P0-05`, `P0-04`). Prior-epoch chunks in
    // `foldedEpochChunks` are opened strictly when this seat holds that epoch's
    // key (`includeHistory: true`), skipping undisclosed epochs cleanly.
    let mut imported_events = 0_usize;
    if let Some((data_home, room_id_hex)) = blind_room_ctx
        && let Some(chunks) = parsed.get("foldedEpochChunks").and_then(Value::as_array)
    {
        for chunk in chunks {
            let Some(chunk_epoch) = chunk.get("epoch").and_then(Value::as_u64) else {
                continue;
            };
            if let Some(snap_ep) = snapshot_epoch
                && chunk_epoch > snap_ep
            {
                return Err(anyhow!(
                    "blind_room_folded_chunk_future_epoch: chunkEpoch={chunk_epoch} snapshotEpoch={snap_ep}"
                ));
            }
            let Some(sealed_b64) = chunk.get("sealedB64").and_then(Value::as_str) else {
                continue;
            };
            let Some(plaintext_bytes) = lico_network::blind_rooms::open_folded_epoch_chunk_in(
                data_home,
                room_id_hex,
                chunk_epoch,
                sealed_b64,
            )?
            else {
                continue;
            };
            let chunk_val = serde_json::from_slice::<Value>(&plaintext_bytes)
                .map_err(|e| anyhow!("blind_room_folded_chunk_json_invalid: {e}"))?;
            if chunk_val.get("epoch").and_then(Value::as_u64) != Some(chunk_epoch) {
                return Err(anyhow!(
                    "blind_room_folded_chunk_epoch_mismatch: expected={chunk_epoch}"
                ));
            }
            if let Some(chunk_events) = chunk_val.get("events").and_then(Value::as_array) {
                for ev_payload in chunk_events {
                    if hydrate_single_folded_event(
                        store,
                        conversation_id,
                        ev_payload,
                        Some(chunk_epoch),
                        existing_event_ids,
                    ) {
                        imported_events += 1;
                        hydrated_any = true;
                    }
                }
            }
        }
    }
    if let Some(folded) = parsed.get("foldedEvents").and_then(Value::as_array) {
        for ev_payload in folded {
            if hydrate_single_folded_event(
                store,
                conversation_id,
                ev_payload,
                snapshot_epoch,
                existing_event_ids,
            ) {
                imported_events += 1;
                hydrated_any = true;
            }
        }
    }

    Ok((hydrated_any, imported_links, imported_events))
}

/// Best-effort push of a lightweight `lico.room.plan_links.v1` delta whenever
/// Meshrix cloud plans are attached/detached/synced on a blind-room-bound room.
fn push_bound_room_plan_links_best_effort(
    store: &ConversationStore,
    data_home: &Path,
    conversation_id: &str,
    detached_plan_ids: &[&str],
) {
    let Ok(Some(binding)) = store.get_blind_room_binding(conversation_id) else {
        return;
    };
    let links = store
        .list_meshrix_plan_links(conversation_id)
        .unwrap_or_default();
    let payload = json!({
        "kind": BLIND_PLAN_LINKS_KIND,
        "conversationId": conversation_id,
        "meshrixPlanLinks": links,
        "detachedPlanIds": detached_plan_ids,
    });
    let _ = lico_network::blind_rooms::append_event_in(
        data_home,
        &json!({
            "roomId": binding.room_id_hex,
            "payload": payload,
            "stationUrl": binding.station_url,
            "offline": binding.station_url.trim().is_empty(),
        }),
    );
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
    let conversation = store.get(conversation_id)?;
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

    // If already bound in place, refresh incrementally past `last_synced_seq`.
    let (room_id_hex, epoch, mut state_root_hex, created_new, prior_synced_seq) =
        if let Some(existing) = store.get_blind_room_binding(conversation_id)? {
            (
                existing.room_id_hex,
                existing.epoch,
                existing.last_state_root,
                false,
                existing.last_synced_seq,
            )
        } else {
            let mut create_params = Value::Object(object.clone());
            if let Some(obj) = create_params.as_object_mut() {
                obj.insert("conversationId".to_owned(), json!(conversation_id));
                obj.insert("stationUrl".to_owned(), json!(station_url));
                obj.insert("configureStation".to_owned(), json!(!offline));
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
            (room_id, epoch, root, true, 0)
        };

    // Paginate ALL local events incrementally past `prior_synced_seq` (no 100-event cap!)
    // preserving author principals, HandoffCard, DecisionRequest, and workspaceCoordinate.
    let room_cwd = store.conversation_primary_working_directory(conversation_id);
    let workspace_coord = room_cwd.as_deref().and_then(derive_workspace_coordinate);
    let mut pushed_events = 0_usize;
    let mut max_seq = prior_synced_seq;
    let mut cursor_seq: i64 = i64::try_from(prior_synced_seq).unwrap_or(0);
    loop {
        let page = store.page_events(conversation_id, Some(cursor_seq), 100)?;
        if page.events.is_empty() {
            break;
        }
        let mut advanced = false;
        for ev in &page.events {
            if ev.sequence <= cursor_seq {
                continue;
            }
            cursor_seq = ev.sequence;
            advanced = true;
            let ev_seq = u64::try_from(ev.sequence.max(0)).unwrap_or(0);
            max_seq = max_seq.max(ev_seq);
            let payload = serialize_event_for_blind_room(
                &conversation,
                room_cwd.as_deref(),
                workspace_coord.as_ref(),
                ev,
            );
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
        if !advanced || page.events.len() < 100 {
            break;
        }
    }

    // Compact Blackboard + attached Meshrix cloud plan links + workspaceCoordinate!
    if let Some(snapshot_state) =
        build_room_snapshot_state(store, conversation_id, Some((&data_home, &room_id_hex)))?
    {
        let compacted = lico_network::blind_rooms::compact_snapshot_in(
            &data_home,
            &json!({
                "roomId": room_id_hex,
                "offline": offline,
                "stationUrl": station_url,
                "bearerToken": object.get("bearerToken"),
                "allowInsecureLoopback": object.get("allowInsecureLoopback").and_then(Value::as_bool).unwrap_or(false),
                "caCertPath": object.get("caCertPath"),
                "extraRoots": object.get("extraRoots"),
                "visualState": snapshot_state,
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
    let mut imported_snapshots = 0_usize;
    let mut imported_plan_links = 0_usize;
    let mut highest_seq = binding.last_synced_seq;
    let mut existing_event_ids = collect_existing_conversation_event_ids(store, conversation_id);

    // 1. Hydrate synced snapshots FIRST (Blackboard + Meshrix cloud `planId` links +
    //    epoch-isolated folded conversation events!) BEFORE building any outbound
    //    snapshot (`R4-P0-04`, `R2B-P0-05`).
    if let Some(snapshots) = synced["syncedSnapshots"].as_array() {
        for snap in snapshots {
            if snap["undisclosed"].as_bool() == Some(true) || snap["plaintext"].is_null() {
                continue;
            }
            let raw_plaintext = snap["plaintext"].as_str().unwrap_or_default();
            let snap_epoch = snap["epoch"].as_u64();
            let (hydrated, links_count, snap_events_count) = ingest_synced_snapshot_payload(
                store,
                conversation_id,
                raw_plaintext,
                &mut existing_event_ids,
                Some((&data_home, &binding.room_id_hex)),
                snap_epoch,
            )?;
            if hydrated {
                imported_snapshots += 1;
            }
            imported_plan_links += links_count;
            imported_events += snap_events_count;
        }
    }

    // 2. Hydrate synced events (preserving authorMembershipId, HandoffCard, DecisionRequest,
    //    and incremental `lico.room.plan_links.v1` deltas!) BEFORE pushing local snapshots!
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
            let raw_plaintext = ev["plaintext"].as_str().unwrap_or_default();
            let parsed_payload = serde_json::from_str::<Value>(raw_plaintext).ok();
            if let Some(ref payload) = parsed_payload {
                match payload.get("kind").and_then(Value::as_str) {
                    Some(BLIND_EPOCH_TRANSITION_KIND) => continue,
                    Some(BLIND_PLAN_LINKS_KIND) => {
                        if let Some(links) = payload.get("meshrixPlanLinks") {
                            imported_plan_links += ingest_synced_meshrix_plan_links(
                                store,
                                conversation_id,
                                links,
                                payload.get("detachedPlanIds"),
                            );
                        }
                        continue;
                    }
                    _ => {}
                }
            }

            let corr = format!("blind:{hash}");
            if existing_event_ids.contains(&corr)
                || store.has_event_with_correlation(conversation_id, &corr)?
            {
                continue;
            }
            let source_event_id = parsed_payload
                .as_ref()
                .and_then(|p| p.get("eventId").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(eid) = source_event_id
                && (existing_event_ids.contains(eid)
                    || store
                        .has_event_with_correlation(conversation_id, &format!("blind-snap:{eid}"))
                        .unwrap_or(false))
            {
                existing_event_ids.insert(corr);
                continue;
            }
            // Enforce authenticated enclosing `ev["epoch"]`; reject future
            // epochs and conflicting inner `sourceEpoch` claims (`R4-P0-04`).
            let source_epoch = ev["epoch"].as_u64();
            if let (Some(ep), Some(room_ep)) = (source_epoch, synced["epoch"].as_u64())
                && ep > room_ep
            {
                return Err(anyhow!(
                    "blind_room_inbound_event_future_epoch: eventEpoch={ep} roomEpoch={room_ep}"
                ));
            }
            if let Some(claimed_ep) = parsed_payload
                .as_ref()
                .and_then(|p| p.get("sourceEpoch").and_then(Value::as_u64))
                && let Some(ep) = source_epoch
                && claimed_ep != ep
            {
                return Err(anyhow!(
                    "blind_room_inbound_event_epoch_conflict: eventEpoch={ep} sourceEpoch={claimed_ep}"
                ));
            }

            let author_membership_id = parsed_payload
                .as_ref()
                .and_then(|p| resolve_synced_author_membership(store, conversation_id, p));

            let mut parts: Vec<NewEventPart> = Vec::new();
            if let Some(raw_parts) = parsed_payload
                .as_ref()
                .and_then(|p| p.get("parts"))
                .and_then(Value::as_array)
                && !raw_parts.is_empty()
            {
                for part in raw_parts {
                    let kind = parse_event_part_kind(
                        part.get("kind").and_then(Value::as_str).unwrap_or("text"),
                    );
                    let content = part
                        .get("content")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    if kind == EventPartKind::Metadata && is_internal_blind_room_sync_meta(&content)
                    {
                        if let Ok(meta_val) = serde_json::from_str::<Value>(&content) {
                            if let (Some(ep), Some(meta_ep)) = (
                                source_epoch,
                                meta_val.get("sourceEpoch").and_then(Value::as_u64),
                            ) && meta_ep != ep
                            {
                                return Err(anyhow!(
                                    "blind_room_inbound_event_meta_epoch_conflict: eventEpoch={ep} metaEpoch={meta_ep}"
                                ));
                            }
                            if let (Some(eid), Some(meta_eid)) = (
                                source_event_id,
                                meta_val
                                    .get("sourceEventId")
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty()),
                            ) && meta_eid != eid
                            {
                                return Err(anyhow!(
                                    "blind_room_inbound_event_meta_id_conflict: eventId={eid} metaEventId={meta_eid}"
                                ));
                            }
                            if let Some(meta_hash) = meta_val
                                .get("eventHashHex")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                && meta_hash != hash
                            {
                                return Err(anyhow!(
                                    "blind_room_inbound_event_meta_hash_conflict: eventHash={hash} metaHash={meta_hash}"
                                ));
                            }
                        }
                        continue;
                    }
                    parts.push(NewEventPart {
                        id: String::new(),
                        kind,
                        content,
                    });
                }
                if parts.is_empty() {
                    continue;
                }
            } else {
                let display_text = parsed_payload
                    .as_ref()
                    .and_then(|v| v.get("text").and_then(Value::as_str).map(str::to_owned))
                    .unwrap_or_else(|| raw_plaintext.to_owned());
                parts.push(NewEventPart {
                    id: String::new(),
                    kind: EventPartKind::Text,
                    content: display_text,
                });
            }
            let mut sync_meta = json!({
                "kind": "blind-room.synced-event",
                "roomId": binding.room_id_hex,
                "eventHashHex": hash,
                "deliverySequence": delivery_seq,
            });
            if let Some(obj) = sync_meta.as_object_mut() {
                if let Some(eid) = source_event_id {
                    obj.insert("sourceEventId".to_owned(), json!(eid));
                }
                if let Some(ep) = source_epoch {
                    obj.insert("sourceEpoch".to_owned(), json!(ep));
                }
            }
            parts.push(NewEventPart {
                id: String::new(),
                kind: EventPartKind::Metadata,
                content: sync_meta.to_string(),
            });

            let _ = store.append_event(
                conversation_id,
                author_membership_id.as_deref(),
                EventKind::Message,
                &parts,
                Some("blind-room.sync"),
                Some(&corr),
                true,
            )?;
            existing_event_ids.insert(corr);
            if let Some(eid) = source_event_id {
                existing_event_ids.insert(eid.to_owned());
            }
            imported_events += 1;
        }
    }

    // 3. Push any locally created events since the last sync AFTER hydrating
    //    inbound events/snapshots so any newly compacted outbound snapshot
    //    includes the full freshly hydrated room state (`R4-P0-04`).
    let pull_only = object
        .get("pullOnly")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut pushed_events = 0_usize;
    let mut pushed_snapshot = false;
    if !pull_only && let Ok(conv) = store.get(conversation_id) {
        let room_cwd = store.conversation_primary_working_directory(conversation_id);
        let workspace_coord = room_cwd.as_deref().and_then(derive_workspace_coordinate);
        // Track exported local events by `eventId` rather than conflating local
        // SQLite `ev.sequence` with station `deliverySequence` (`R2B-P1-09`).
        // Exclude offline-only local records (`synced_only = true`).
        let mut already_exported_ids = lico_network::blind_rooms::known_conversation_event_ids_in(
            &data_home,
            &binding.room_id_hex,
            true,
        )
        .unwrap_or_default();
        let mut cursor_seq: i64 = 0;
        loop {
            let Ok(page) = store.page_events(conversation_id, Some(cursor_seq), 100) else {
                break;
            };
            if page.events.is_empty() {
                break;
            }
            let mut advanced = false;
            for ev in &page.events {
                if ev.sequence <= cursor_seq {
                    continue;
                }
                cursor_seq = ev.sequence;
                advanced = true;
                // Skip events originally imported from blind-room sync or snapshot,
                // or already exported into this blind room.
                if ev.correlation_id.as_deref().is_some_and(|c| {
                    c.starts_with("blind:")
                        || c.starts_with("blind-snap:")
                        || c.starts_with("blind-snap-digest:")
                        || c.starts_with("blind-event:")
                }) || already_exported_ids.contains(&ev.id)
                {
                    continue;
                }
                let payload = serialize_event_for_blind_room(
                    &conv,
                    room_cwd.as_deref(),
                    workspace_coord.as_ref(),
                    ev,
                );
                if lico_network::blind_rooms::append_event_in(
                    &data_home,
                    &json!({
                        "roomId": binding.room_id_hex,
                        "payload": payload,
                        "offline": false,
                        "stationUrl": object.get("stationUrl").and_then(Value::as_str).unwrap_or(&binding.station_url),
                        "bearerToken": object.get("bearerToken"),
                        "allowInsecureLoopback": object.get("allowInsecureLoopback").and_then(Value::as_bool).unwrap_or(false),
                        "caCertPath": object.get("caCertPath"),
                        "extraRoots": object.get("extraRoots"),
                    }),
                )
                .is_ok()
                {
                    already_exported_ids.insert(ev.id.clone());
                    pushed_events += 1;
                }
            }
            if !advanced || page.events.len() < 100 {
                break;
            }
        }
        if pushed_events > 0
            && let Some(snapshot_state) = build_room_snapshot_state(
                store,
                conversation_id,
                Some((&data_home, &binding.room_id_hex)),
            )?
            && lico_network::blind_rooms::compact_snapshot_in(
                &data_home,
                &json!({
                    "roomId": binding.room_id_hex,
                    "offline": false,
                    "stationUrl": object.get("stationUrl").and_then(Value::as_str).unwrap_or(&binding.station_url),
                    "bearerToken": object.get("bearerToken"),
                    "allowInsecureLoopback": object.get("allowInsecureLoopback").and_then(Value::as_bool).unwrap_or(false),
                    "caCertPath": object.get("caCertPath"),
                    "extraRoots": object.get("extraRoots"),
                    "visualState": snapshot_state,
                }),
            )
            .is_ok()
        {
            pushed_snapshot = true;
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
        "pushedEvents": pushed_events,
        "pushedSnapshot": pushed_snapshot,
        "importedEvents": imported_events,
        "importedSnapshots": imported_snapshots,
        "importedPlanLinks": imported_plan_links,
        "undisclosedEvents": undisclosed_events,
        "binding": updated,
        "sync": synced,
    }))
}

/// Revoke a peer from a bound blind room and rotate the room epoch (`Carbon P0-2`).
pub(super) fn revoke_room_peer(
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
        obj.insert("roomId".to_owned(), json!(binding.room_id_hex));
        obj.entry("stationUrl".to_owned())
            .or_insert_with(|| json!(binding.station_url));
    }
    let revoked = lico_network::blind_rooms::revoke_peer_in(&data_home, &params)?;
    let new_epoch = revoked["epoch"].as_u64().unwrap_or(binding.epoch);
    let _ = store.update_blind_room_binding_sync(
        conversation_id,
        new_epoch,
        &binding.last_state_root,
        binding.last_synced_seq,
    )?;
    Ok(revoked)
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
        .unwrap_or(station_url.is_empty());
    let mut initial_sync = None;
    let mut initial_sync_error: Option<String> = None;
    if !offline && !station_url.is_empty() {
        let mut sync_obj = Map::new();
        sync_obj.insert("conversationId".to_owned(), json!(conversation_id));
        if let Some(v) = object.get("allowInsecureLoopback") {
            sync_obj.insert("allowInsecureLoopback".to_owned(), v.clone());
        }
        if let Some(v) = object.get("caCertPath") {
            sync_obj.insert("caCertPath".to_owned(), v.clone());
        }
        if let Some(v) = object.get("extraRoots") {
            sync_obj.insert("extraRoots".to_owned(), v.clone());
        }
        match sync_room_blind(store, &sync_obj) {
            Ok(synced) => initial_sync = Some(synced),
            Err(err) => initial_sync_error = Some(err.to_string()),
        }
    }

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
        "initialSyncError": initial_sync_error,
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
        "plan_upsert" | "plan-upsert" => {
            lico_network::meshrix_plugin::upsert_plan_in(&data_home, params)
        }
        "plan_patch" | "plan-patch" => {
            lico_network::meshrix_plugin::patch_plan_in(&data_home, params)
        }
        "task_set" | "task-set" => {
            lico_network::meshrix_plugin::set_task_status_in(&data_home, params)
        }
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
            push_bound_room_plan_links_best_effort(s, &data_home, conversation_id, &[]);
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
            if removed {
                push_bound_room_plan_links_best_effort(s, &data_home, conversation_id, &[plan_id]);
            }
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
                let mut req = json!({
                    "planId": link.plan_id,
                    "expectedPrevSeq": link.last_verified_seq,
                    "expectedPrevRoot": link.last_verified_head_root,
                });
                if let Some(snap) = params
                    .get("offlinePlanSnapshots")
                    .and_then(|m| m.get(&link.plan_id))
                    .or_else(|| params.get("offlinePlanSnapshot"))
                {
                    req["offlinePlanSnapshot"] = snap.clone();
                }
                let plan_res = lico_network::meshrix_plugin::get_plan_in(&data_home, &req)?;
                anyhow::ensure!(
                    plan_res["pactiumVerification"]["verified"].as_bool() == Some(true),
                    "meshrix_plan_verification_failed: {}",
                    link.plan_id
                );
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
                        "Meshrix Plan `{}` ({}) — {} tasks | Pactium head seq={} root={} verified=true",
                        link.plan_id,
                        title.unwrap_or("untitled"),
                        task_count,
                        head_seq,
                        head_root.unwrap_or("none"),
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
            if !synced.is_empty() {
                push_bound_room_plan_links_best_effort(s, &data_home, conversation_id, &[]);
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

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn conversation_room_orditela_dispatch_writes_result_back_into_room() {
        use crate::domain::client_conversation::ConversationService;
        use lico_agent_runtime::orditela::EmbeddedOrditelaShim;
        use std::time::Duration;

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

    #[test]
    fn blind_room_snapshot_and_event_continuity_preserves_blackboard_plans_authors_and_handoff() {
        let mac_tmp = tempfile::tempdir().expect("mac tmp");
        let win_tmp = tempfile::tempdir().expect("win tmp");
        let mac_store = ConversationStore::open(mac_tmp.path()).expect("open mac store");
        let win_store = ConversationStore::open(win_tmp.path()).expect("open win store");

        let owner = Principal {
            id: "human:mac-owner".to_owned(),
            kind: PrincipalKind::Human,
            display_name: "Mac Owner".to_owned(),
            agent_id: None,
            created_at_unix_ms: 0,
        };
        let conv = mac_store
            .create_group_with_id("conv-continuity-1", "Continuity Room", owner)
            .expect("create mac room");
        let owner_mid = conv.memberships[0].id.clone();

        // Append event carrying both text AND a HandoffCard with a Mac absolute path.
        let mac_cwd = "/Users/__nonexistent_host__/DevSpace/LicoLand/LicoUp-CLI";
        let handoff_meta = json!({
            "kind": "handoff",
            "handoff": {
                "owner": "agent:codex",
                "scope": [format!("{mac_cwd}/crates/lico-network/src/blind_rooms.rs")],
                "deliverable": "Harden blind-room sync",
            }
        });
        let parts = [
            NewEventPart {
                id: String::new(),
                kind: EventPartKind::Text,
                content: "Handing off to Windows desktop".to_owned(),
            },
            NewEventPart {
                id: String::new(),
                kind: EventPartKind::Metadata,
                content: handoff_meta.to_string(),
            },
        ];
        let appended = mac_store
            .append_event(
                "conv-continuity-1",
                Some(&owner_mid),
                EventKind::Message,
                &parts,
                None,
                None,
                true,
            )
            .expect("append mac event");

        // Patch Blackboard AND attach a Meshrix cloud plan with verified head!
        mac_store
            .patch_room_blackboard(&SectionPatch {
                conversation_id: "conv-continuity-1".to_owned(),
                key: "architecture".to_owned(),
                content: Some("Mac <-> hel1 <-> Windows unified".to_owned()),
                ..Default::default()
            })
            .expect("patch blackboard");
        mac_store
            .attach_meshrix_plan(
                "conv-continuity-1",
                "plan-cloud-42",
                "https://gateway.meshrix.io",
                Some("Overnight Windows Continuity"),
            )
            .expect("attach plan");
        mac_store
            .update_meshrix_plan_verification(
                "conv-continuity-1",
                "plan-cloud-42",
                Some("Overnight Windows Continuity"),
                Some("sha256:abcd"),
                9,
            )
            .expect("update plan verification");

        // Serialize event & snapshot for blind-room transport.
        let coord = derive_workspace_coordinate(mac_cwd);
        let serialized_ev =
            serialize_event_for_blind_room(&conv, Some(mac_cwd), coord.as_ref(), &appended);
        assert_eq!(
            serialized_ev["authorPrincipal"]["id"],
            json!("human:mac-owner")
        );
        let meta_part_str = serialized_ev["parts"][1]["content"].as_str().unwrap();
        let parsed_meta: Value = serde_json::from_str(meta_part_str).unwrap();
        assert_eq!(
            parsed_meta["handoff"]["scope"][0],
            json!("crates/lico-network/src/blind_rooms.rs")
        );

        let snapshot_val = build_room_snapshot_state(&mac_store, "conv-continuity-1", None)
            .expect("build snapshot")
            .expect("snapshot state present");
        let snapshot_text = snapshot_val.to_string();

        // Hydrate on Windows store!
        let win_peer = Principal {
            id: "human:win-device".to_owned(),
            kind: PrincipalKind::Human,
            display_name: "Windows Desktop".to_owned(),
            agent_id: None,
            created_at_unix_ms: 0,
        };
        win_store
            .create_group_with_id("conv-continuity-1", "Continuity Room", win_peer)
            .expect("create win room");

        let mut win_existing_ids =
            collect_existing_conversation_event_ids(&win_store, "conv-continuity-1");
        let (hydrated, imported_links, imported_snap_events) = ingest_synced_snapshot_payload(
            &win_store,
            "conv-continuity-1",
            &snapshot_text,
            &mut win_existing_ids,
            None,
            None,
        )
        .expect("hydrate snapshot");
        assert!(hydrated);
        assert_eq!(imported_links, 1);
        assert_eq!(
            imported_snap_events, 1,
            "compacted snapshot must recover folded conversation messages (R2B-P0-05)"
        );
        // Re-ingesting the same snapshot is strictly idempotent (zero duplicate events!).
        let (_, _, replay_events) = ingest_synced_snapshot_payload(
            &win_store,
            "conv-continuity-1",
            &snapshot_text,
            &mut win_existing_ids,
            None,
            None,
        )
        .expect("replay snapshot");
        assert_eq!(replay_events, 0);

        let win_board = win_store
            .room_blackboard("conv-continuity-1")
            .expect("win blackboard");
        assert!(win_board.sections.iter().any(|s| {
            s.key == "architecture"
                && s.content
                    .as_deref()
                    .is_some_and(|c| c.contains("Windows unified"))
        }));

        let win_links = win_store
            .list_meshrix_plan_links("conv-continuity-1")
            .expect("win plan links");
        assert_eq!(win_links.len(), 1);
        assert_eq!(win_links[0].plan_id, "plan-cloud-42");
        assert_eq!(win_links[0].meshrix_origin, "https://gateway.meshrix.io");
        assert_eq!(win_links[0].last_verified_seq, 9);
        assert_eq!(
            win_links[0].last_verified_head_root.as_deref(),
            Some("sha256:abcd")
        );

        let resolved_author =
            resolve_synced_author_membership(&win_store, "conv-continuity-1", &serialized_ev);
        assert!(resolved_author.is_some());
    }

    #[test]
    fn blind_room_folded_snapshot_isolates_prior_epoch_and_dedups_across_live_and_snapshot() {
        let owner_tmp = tempfile::tempdir().expect("owner tmp");
        let no_hist_tmp = tempfile::tempdir().expect("no_hist tmp");
        let with_hist_tmp = tempfile::tempdir().expect("with_hist tmp");

        let owner_home = owner_tmp.path().to_path_buf();
        let no_hist_home = no_hist_tmp.path().to_path_buf();
        let with_hist_home = with_hist_tmp.path().to_path_buf();

        let owner_store = ConversationStore::open(&owner_home).expect("open owner store");
        let no_hist_store = ConversationStore::open(&no_hist_home).expect("open no_hist store");
        let with_hist_store =
            ConversationStore::open(&with_hist_home).expect("open with_hist store");

        let conv_id = "conv-p004-isolation";
        let owner = Principal {
            id: "human:owner".to_owned(),
            kind: PrincipalKind::Human,
            display_name: "Owner".to_owned(),
            agent_id: None,
            created_at_unix_ms: 0,
        };
        let conv = owner_store
            .create_group_with_id(conv_id, "P0-04 Room", owner)
            .expect("create owner conv");
        let owner_mid = conv.memberships[0].id.clone();

        // Append Epoch 0 secret message and promote offline to a blind room.
        let ev0 = owner_store
            .append_event(
                conv_id,
                Some(&owner_mid),
                EventKind::Message,
                &[NewEventPart {
                    id: String::new(),
                    kind: EventPartKind::Text,
                    content: "SECRET_EPOCH_0_MSG".to_owned(),
                }],
                None,
                None,
                true,
            )
            .expect("append ev0");

        let mut promote_obj = Map::new();
        promote_obj.insert("conversationId".to_owned(), json!(conv_id));
        promote_obj.insert(
            "stationUrl".to_owned(),
            json!("https://station.example.test"),
        );
        promote_obj.insert("offline".to_owned(), json!(true));
        let promoted = promote_room_to_blind(&owner_store, &promote_obj).expect("promote room");
        let room_id = promoted["binding"]["roomIdHex"]
            .as_str()
            .expect("roomIdHex")
            .to_owned();

        // Invite peer A with includeHistory: false (rotates to Epoch 1).
        let mut inv_no_hist = Map::new();
        inv_no_hist.insert("conversationId".to_owned(), json!(conv_id));
        inv_no_hist.insert("includeHistory".to_owned(), json!(false));
        inv_no_hist.insert("offline".to_owned(), json!(true));
        let inv_no_hist_res = invite_room_peer(&owner_store, &inv_no_hist).expect("invite no_hist");
        let token_no_hist = inv_no_hist_res["inviteToken"]
            .as_str()
            .expect("token")
            .to_owned();

        // Settle the 0->1 pending transition against a loopback mock station
        // (satisfying P1-02's strict settlement-before-rotation invariant) before
        // performing the second offline 1->2 invite.
        {
            use std::io::{Read, Write};
            use std::net::TcpListener;
            use std::sync::Arc;
            use std::sync::atomic::{AtomicBool, Ordering};

            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock station");
            let addr = listener.local_addr().expect("mock addr");
            listener.set_nonblocking(true).expect("nonblocking");
            let stop = Arc::new(AtomicBool::new(false));
            let stop_srv = Arc::clone(&stop);
            let srv = std::thread::spawn(move || {
                while !stop_srv.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream
                                .set_read_timeout(Some(std::time::Duration::from_millis(500)));
                            let mut buf = [0_u8; 4096];
                            let n = stream.read(&mut buf).unwrap_or(0);
                            let req = String::from_utf8_lossy(&buf[..n]);
                            let first_line = req.lines().next().unwrap_or("");
                            let (status, body) = if first_line.starts_with("POST ")
                                && first_line.contains("/epochs")
                            {
                                ("200 OK", json!({ "ok": true }).to_string())
                            } else {
                                ("404 Not Found", "{}".to_owned())
                            };
                            let resp = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            let bound_origin = format!("http://127.0.0.1:{}", addr.port());
            let bound_ws = format!("ws://127.0.0.1:{}", addr.port());
            let room_path = lico_network::blind_rooms::blind_rooms_dir(&owner_home)
                .join("rooms")
                .join(format!("{}.json", room_id.trim().to_ascii_lowercase()));
            let mut room_json: Value =
                serde_json::from_slice(&std::fs::read(&room_path).expect("read persisted room"))
                    .expect("parse persisted room");
            let pending = room_json["pendingEpochTransition"]
                .as_object_mut()
                .expect("pending 0->1 must exist after offline invite");
            pending.insert("stationUrl".to_owned(), json!(bound_origin));
            pending.insert("bundleAppended".to_owned(), json!(true));
            std::fs::write(
                &room_path,
                serde_json::to_vec_pretty(&room_json).expect("serialize room"),
            )
            .expect("write persisted room");

            let settle_err = lico_network::blind_rooms::revoke_peer_in(
                &owner_home,
                &json!({
                    "roomId": room_id,
                    "principal": "peer-settle-noop",
                    "stationUrl": bound_ws,
                    "allowInsecureLoopback": true,
                }),
            )
            .expect_err("noop revoke settles 0->1 then rejects missing target");
            stop.store(true, Ordering::SeqCst);
            let _ = srv.join();
            assert!(
                settle_err
                    .to_string()
                    .contains("blind_room_revoke_member_not_found"),
                "unexpected settle err: {settle_err}"
            );
        }

        // Invite peer B with includeHistory: true (rotates to Epoch 2).
        let mut inv_with_hist = Map::new();
        inv_with_hist.insert("conversationId".to_owned(), json!(conv_id));
        inv_with_hist.insert("includeHistory".to_owned(), json!(true));
        inv_with_hist.insert("offline".to_owned(), json!(true));
        let inv_with_hist_res =
            invite_room_peer(&owner_store, &inv_with_hist).expect("invite with_hist");
        let token_with_hist = inv_with_hist_res["inviteToken"]
            .as_str()
            .expect("token")
            .to_owned();

        // Join both peers locally (offline).
        let mut join_a = Map::new();
        join_a.insert("inviteToken".to_owned(), json!(token_no_hist));
        join_a.insert("principal".to_owned(), json!("human:peer-no-hist"));
        join_a.insert("offline".to_owned(), json!(true));
        join_room_peer(&no_hist_store, &join_a).expect("join no_hist peer");

        let mut join_b = Map::new();
        join_b.insert("inviteToken".to_owned(), json!(token_with_hist));
        join_b.insert("principal".to_owned(), json!("human:peer-with-hist"));
        join_b.insert("offline".to_owned(), json!(true));
        join_room_peer(&with_hist_store, &join_b).expect("join with_hist peer");

        // Append Epoch 2 message and record it in owner's blind room (offline).
        let ev2 = owner_store
            .append_event(
                conv_id,
                Some(&owner_mid),
                EventKind::Message,
                &[NewEventPart {
                    id: String::new(),
                    kind: EventPartKind::Text,
                    content: "PUBLIC_EPOCH_2_MSG".to_owned(),
                }],
                None,
                None,
                true,
            )
            .expect("append ev2");
        let ev2_payload = serialize_event_for_blind_room(&conv, None, None, &ev2);
        let ev2_appended = lico_network::blind_rooms::append_event_in(
            &owner_home,
            &json!({
                "roomId": room_id,
                "payload": ev2_payload,
                "offline": true,
            }),
        )
        .expect("append ev2 to blind room");
        let ev2_hash = ev2_appended["eventHashHex"]
            .as_str()
            .expect("eventHashHex")
            .to_owned();

        // Build snapshot state at Epoch 2 with blind-room epoch partitioning.
        let snapshot_val =
            build_room_snapshot_state(&owner_store, conv_id, Some((&owner_home, &room_id)))
                .expect("build snapshot")
                .expect("snapshot state");
        let snapshot_text = snapshot_val.to_string();

        // Raw Epoch-2 snapshot JSON MUST NOT leak pre-join Epoch-0 plaintext!
        assert!(
            !snapshot_text.contains("SECRET_EPOCH_0_MSG"),
            "Epoch-2 snapshot plaintext must not contain Epoch-0 messages"
        );
        assert!(snapshot_text.contains("PUBLIC_EPOCH_2_MSG"));
        assert!(
            snapshot_val["foldedEpochChunks"]
                .as_array()
                .is_some_and(|chunks| chunks.iter().any(|c| c["epoch"].as_u64() == Some(0))),
            "Epoch-0 messages must be sealed in foldedEpochChunks"
        );

        // 1. Peer A (`includeHistory: false`) hydrates snapshot: sees ONLY Epoch-2.
        let mut peer_a_ids = collect_existing_conversation_event_ids(&no_hist_store, conv_id);
        let (_, _, a_imported) = ingest_synced_snapshot_payload(
            &no_hist_store,
            conv_id,
            &snapshot_text,
            &mut peer_a_ids,
            Some((&no_hist_home, &room_id)),
            Some(2),
        )
        .expect("peer a hydrate");
        assert_eq!(a_imported, 1);
        let a_events = no_hist_store
            .page_events(conv_id, Some(0), 100)
            .expect("peer a events")
            .events;
        let a_texts: Vec<&str> = a_events
            .iter()
            .filter_map(|e| e.parts.first().map(|p| p.content.as_str()))
            .collect();
        assert!(
            a_texts.contains(&"PUBLIC_EPOCH_2_MSG"),
            "peer A must receive Epoch-2 message, got {a_texts:?}"
        );
        assert!(
            !a_texts.contains(&"SECRET_EPOCH_0_MSG"),
            "includeHistory: false peer A must NEVER receive Epoch-0 message, got {a_texts:?}"
        );

        // 2. Peer B (`includeHistory: true`): live-import ev2 first using `blind:{hash}`
        //    (storing canonical `sourceEventId` + `eventHashHex`), then hydrate snapshot!
        let corr_live = format!("blind:{ev2_hash}");
        with_hist_store
            .append_event(
                conv_id,
                None,
                EventKind::Message,
                &[
                    NewEventPart {
                        id: String::new(),
                        kind: EventPartKind::Text,
                        content: "PUBLIC_EPOCH_2_MSG".to_owned(),
                    },
                    NewEventPart {
                        id: String::new(),
                        kind: EventPartKind::Metadata,
                        content: json!({
                            "kind": "blind-room.synced-event",
                            "roomId": room_id,
                            "eventHashHex": ev2_hash,
                            "sourceEventId": ev2.id,
                            "sourceEpoch": 2,
                        })
                        .to_string(),
                    },
                ],
                Some("blind-room.sync"),
                Some(&corr_live),
                true,
            )
            .expect("live import ev2");

        let mut peer_b_ids = collect_existing_conversation_event_ids(&with_hist_store, conv_id);
        let (_, _, b_imported) = ingest_synced_snapshot_payload(
            &with_hist_store,
            conv_id,
            &snapshot_text,
            &mut peer_b_ids,
            Some((&with_hist_home, &room_id)),
            Some(2),
        )
        .expect("peer b hydrate");
        assert_eq!(
            b_imported, 1,
            "must recover Epoch-0 from foldedEpochChunks while deduplicating live-imported ev2"
        );
        let b_events = with_hist_store
            .page_events(conv_id, Some(0), 100)
            .expect("peer b events")
            .events;
        let b_texts: Vec<&str> = b_events
            .iter()
            .filter_map(|e| e.parts.first().map(|p| p.content.as_str()))
            .collect();
        assert_eq!(
            b_texts
                .iter()
                .filter(|&&t| t == "PUBLIC_EPOCH_2_MSG")
                .count(),
            1,
            "zero duplicate Epoch-2 messages across live + snapshot, got {b_texts:?}"
        );
        assert_eq!(
            b_texts
                .iter()
                .filter(|&&t| t == "SECRET_EPOCH_0_MSG")
                .count(),
            1,
            "includeHistory: true peer B must recover Epoch-0 exactly once, got {b_texts:?}"
        );

        // Cold-start replay must import 0 events.
        let mut peer_b_cold_ids =
            collect_existing_conversation_event_ids(&with_hist_store, conv_id);
        let (_, _, b_replay) = ingest_synced_snapshot_payload(
            &with_hist_store,
            conv_id,
            &snapshot_text,
            &mut peer_b_cold_ids,
            Some((&with_hist_home, &room_id)),
            Some(2),
        )
        .expect("peer b replay");
        assert_eq!(b_replay, 0);

        // Re-serializing Peer B's hydrated Epoch-0 event preserves canonical `eventId` & `sourceEpoch: 0`.
        let b_ev0 = b_events
            .iter()
            .find(|e| e.parts[0].content == "SECRET_EPOCH_0_MSG")
            .expect("peer b ev0");
        let reserialized = serialize_event_for_blind_room(&conv, None, None, b_ev0);
        assert_eq!(reserialized["eventId"], json!(ev0.id));
        assert_eq!(reserialized["sourceEpoch"], json!(0));
    }

    #[test]
    fn round4_provenance_fail_closed_chunk_epoch_enforcement_multipart_and_digest_dedup() {
        let owner_tmp = tempfile::tempdir().expect("owner tmp");
        let peer_tmp = tempfile::tempdir().expect("peer tmp");
        let owner_home = owner_tmp.path().to_path_buf();
        let peer_home = peer_tmp.path().to_path_buf();

        let owner_store = ConversationStore::open(&owner_home).expect("open owner");
        let peer_store = ConversationStore::open(&peer_home).expect("open peer");
        let conv_id = "conv-r4-p004";
        let owner = Principal {
            id: "human:owner".to_owned(),
            kind: PrincipalKind::Human,
            display_name: "Owner".to_owned(),
            agent_id: None,
            created_at_unix_ms: 0,
        };
        let conv = owner_store
            .create_group_with_id(conv_id, "R4 P0-04", owner)
            .expect("create owner conv");
        let owner_mid = conv.memberships[0].id.clone();

        owner_store
            .append_event(
                conv_id,
                Some(&owner_mid),
                EventKind::Message,
                &[NewEventPart {
                    id: String::new(),
                    kind: EventPartKind::Text,
                    content: "EPOCH_0_OK".to_owned(),
                }],
                None,
                None,
                true,
            )
            .expect("append ep0");

        let mut promote = Map::new();
        promote.insert("conversationId".to_owned(), json!(conv_id));
        promote.insert("stationUrl".to_owned(), json!("https://station.test"));
        promote.insert("offline".to_owned(), json!(true));
        let promoted = promote_room_to_blind(&owner_store, &promote).expect("promote");
        let room_id = promoted["binding"]["roomIdHex"]
            .as_str()
            .expect("roomIdHex")
            .to_owned();

        // Rotate to Epoch 1 via peer invite (with history).
        let mut inv = Map::new();
        inv.insert("conversationId".to_owned(), json!(conv_id));
        inv.insert("includeHistory".to_owned(), json!(true));
        inv.insert("offline".to_owned(), json!(true));
        let inv_res = invite_room_peer(&owner_store, &inv).expect("invite");

        let mut join = Map::new();
        join.insert("inviteToken".to_owned(), inv_res["inviteToken"].clone());
        join.insert("principal".to_owned(), json!("human:peer"));
        join.insert("offline".to_owned(), json!(true));
        join_room_peer(&peer_store, &join).expect("join peer");

        // 1. Append an event in Epoch 1 with NO blind-room provenance -> MUST fail closed!
        owner_store
            .append_event(
                conv_id,
                Some(&owner_mid),
                EventKind::Message,
                &[NewEventPart {
                    id: String::new(),
                    kind: EventPartKind::Text,
                    content: "UNPROVENANCED_LOCAL_MSG".to_owned(),
                }],
                None,
                None,
                true,
            )
            .expect("append unprovenanced");
        let err = build_room_snapshot_state(&owner_store, conv_id, Some((&owner_home, &room_id)))
            .expect_err("missing epoch provenance when current_epoch > 0 must fail closed");
        assert!(
            err.to_string()
                .contains("blind_room_event_epoch_provenance_missing"),
            "unexpected err: {err}"
        );

        // 2. Conflicting inner `sourceEpoch` inside folded event MUST be rejected!
        let mut existing = collect_existing_conversation_event_ids(&peer_store, conv_id);
        let spoofed = json!({
            "eventId": "ev-spoof-epoch",
            "sourceEpoch": 1,
            "text": "SPOOFED_EPOCH",
        });
        assert!(
            !hydrate_single_folded_event(&peer_store, conv_id, &spoofed, Some(0), &mut existing),
            "inner sourceEpoch != enclosing chunk_epoch must be rejected"
        );

        // 3. Entries missing both `eventId` and `eventHashHex` dedup deterministically!
        let no_id = json!({
            "text": "NO_ID_OR_HASH_MESSAGE",
            "sourceEpoch": 0,
        });
        assert!(hydrate_single_folded_event(
            &peer_store,
            conv_id,
            &no_id,
            Some(0),
            &mut existing
        ));
        assert!(
            !hydrate_single_folded_event(&peer_store, conv_id, &no_id, Some(0), &mut existing),
            "repeat hydration of entry without ID or hash must not duplicate"
        );
        // Cold-start replay with fresh BTreeSet still deduplicates via SQLite correlation!
        let mut fresh_existing = collect_existing_conversation_event_ids(&peer_store, conv_id);
        assert!(
            !hydrate_single_folded_event(
                &peer_store,
                conv_id,
                &no_id,
                Some(0),
                &mut fresh_existing
            ),
            "cold-start replay without ID or hash must not duplicate"
        );

        // 4. Multi-part >512 KiB Epoch-0 events pack across multiple chunks and seal cleanly!
        let big_body = "X".repeat(250 * 1024);
        let big_events = vec![
            json!({"eventId": "big-1", "sourceEpoch": 0, "text": big_body}),
            json!({"eventId": "big-2", "sourceEpoch": 0, "text": big_body}),
            json!({"eventId": "big-3", "sourceEpoch": 0, "text": big_body}),
        ];
        let chunks = lico_network::blind_rooms::pack_folded_epoch_chunks_json(
            0,
            &big_events,
            lico_network::blind_rooms::MAX_FOLDED_EPOCH_CHUNK_PLAINTEXT_BYTES,
        )
        .expect("pack >512 KiB events into multiple chunks");
        assert!(chunks.len() >= 3);
        for chunk in &chunks {
            assert!(
                chunk.len() <= lico_network::blind_rooms::MAX_FOLDED_EPOCH_CHUNK_PLAINTEXT_BYTES
            );
            let sealed = lico_network::blind_rooms::seal_folded_epoch_chunk_in(
                &owner_home,
                &room_id,
                0,
                chunk,
            )
            .expect("seal chunk")
            .expect("key present");
            let opened = lico_network::blind_rooms::open_folded_epoch_chunk_in(
                &peer_home, &room_id, 0, &sealed,
            )
            .expect("open chunk")
            .expect("peer holds epoch 0");
            assert_eq!(opened, *chunk);
        }
    }

    #[test]
    fn round5_direct_compaction_plaintext_hydration_and_sync_meta_stripping() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = ConversationStore::open(tmp.path()).expect("open store");
        let conv_id = "conv-r5-direct-compact";
        let owner = Principal {
            id: "human:owner".to_owned(),
            kind: PrincipalKind::Human,
            display_name: "Owner".to_owned(),
            agent_id: None,
            created_at_unix_ms: 0,
        };
        let _ = store
            .create_group_with_id(conv_id, "R5 Direct Compact", owner)
            .expect("create conv");

        // Direct `blind_room.compact` schema with serialized JSON `plaintext` + spoofed internal meta part
        let inner_json = json!({
            "kind": BLIND_EVENT_KIND,
            "eventId": "dc-json-1",
            "sourceEpoch": 0,
            "text": "DIRECT_COMPACT_JSON_MSG",
            "parts": [
                { "kind": "text", "content": "DIRECT_COMPACT_JSON_MSG" },
                {
                    "kind": "metadata",
                    "content": json!({
                        "kind": "blind-room.synced-event",
                        "sourceEpoch": 0,
                        "sourceEventId": "dc-json-1",
                    }).to_string()
                }
            ],
        })
        .to_string();
        let conflicting_inner_json = json!({
            "kind": BLIND_EVENT_KIND,
            "eventId": "dc-conflict-1",
            "sourceEpoch": 9,
            "text": "SHOULD_REJECT_CONFLICT",
            "parts": [{ "kind": "text", "content": "SHOULD_REJECT_CONFLICT" }],
        })
        .to_string();
        let transition_json = json!({
            "kind": BLIND_EPOCH_TRANSITION_KIND,
            "prevEpoch": 0,
            "nextEpoch": 1,
        })
        .to_string();

        let snap_payload = json!({
            "roomId": "00".repeat(32),
            "epoch": 0,
            "foldedEvents": [
                {
                    "eventIdHex": "aa".repeat(16),
                    "eventHashHex": "bb".repeat(32),
                    "sequence": 1,
                    "sourceEpoch": 0,
                    "plaintext": inner_json,
                },
                {
                    "eventIdHex": "cc".repeat(16),
                    "eventHashHex": "dd".repeat(32),
                    "sequence": 2,
                    "sourceEpoch": 0,
                    "plaintext": "RAW_DIRECT_COMPACT_MSG",
                },
                {
                    "eventIdHex": "ee".repeat(16),
                    "eventHashHex": "ff".repeat(32),
                    "sequence": 3,
                    "sourceEpoch": 0,
                    "plaintext": conflicting_inner_json,
                },
                {
                    "eventIdHex": "11".repeat(16),
                    "eventHashHex": "22".repeat(32),
                    "sequence": 4,
                    "sourceEpoch": 0,
                    "plaintext": transition_json,
                }
            ]
        })
        .to_string();

        let mut existing = collect_existing_conversation_event_ids(&store, conv_id);
        let (_, _, imported) = ingest_synced_snapshot_payload(
            &store,
            conv_id,
            &snap_payload,
            &mut existing,
            None,
            Some(0),
        )
        .expect("hydrate direct-compacted snapshot");
        assert_eq!(
            imported, 2,
            "must hydrate JSON + raw plaintext and reject conflict/control"
        );

        let events = store
            .page_events(conv_id, None, 20)
            .expect("list events")
            .events;
        let texts: Vec<&str> = events
            .iter()
            .filter_map(|e| e.parts.first().map(|p| p.content.as_str()))
            .collect();
        assert!(texts.contains(&"DIRECT_COMPACT_JSON_MSG"));
        assert!(texts.contains(&"RAW_DIRECT_COMPACT_MSG"));
        assert!(!texts.contains(&"SHOULD_REJECT_CONFLICT"));
        // Verify spoofed `blind-room.synced-event` metadata was stripped and only our single trusted `blind-room.snapshot-event` meta remains.
        let dc_ev = events
            .iter()
            .find(|e| {
                e.parts
                    .first()
                    .is_some_and(|p| p.content == "DIRECT_COMPACT_JSON_MSG")
            })
            .expect("dc event");
        let sync_meta_count = dc_ev
            .parts
            .iter()
            .filter(|p| {
                p.kind == EventPartKind::Metadata && is_internal_blind_room_sync_meta(&p.content)
            })
            .count();
        assert_eq!(sync_meta_count, 1);

        // R6 Item #6: Even if a direct-compacted entry mixes hoisted `text`/`parts`
        // WITH embedded `plaintext` JSON carrying conflicting `sourceEpoch` or a
        // control event `kind`, hydration MUST validate `plaintext` FIRST and reject!
        let mixed_conflict = json!({
            "eventId": "r6-mixed-conflict",
            "sourceEpoch": 0,
            "text": "HOISTED_SPOOF",
            "parts": [{ "kind": "text", "content": "HOISTED_SPOOF" }],
            "plaintext": json!({
                "eventId": "r6-mixed-conflict",
                "sourceEpoch": 7,
                "text": "INNER_REAL",
            }).to_string(),
        });
        assert!(
            !hydrate_single_folded_event(&store, conv_id, &mixed_conflict, Some(0), &mut existing),
            "hoisted text/parts must NEVER bypass inner plaintext sourceEpoch check"
        );
        let mixed_control = json!({
            "eventId": "r6-mixed-ctrl",
            "sourceEpoch": 0,
            "text": "HOISTED_CTRL_SPOOF",
            "plaintext": json!({
                "kind": BLIND_EPOCH_TRANSITION_KIND,
                "prevEpoch": 0,
                "nextEpoch": 1,
            }).to_string(),
        });
        assert!(
            !hydrate_single_folded_event(&store, conv_id, &mixed_control, Some(0), &mut existing),
            "hoisted text/parts must NEVER bypass inner control-event kind filter"
        );
    }
}
