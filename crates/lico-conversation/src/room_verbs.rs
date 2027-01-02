//! Isomorphic 3-Verb Minimal Interface (`tail`, `say`, `board`) shared 1:1
//! between the top-level `lico` CLI (`lico tail`, `lico say`, `lico board`) and
//! the MCP tool surface (`lico_tail`, `lico_say`, `lico_board`).
//!
//! All three verbs operate directly on the unified `ConversationStore` +
//! `Telostate` authority (`<portable_root>/stores/telostate/`).

use crate::store::{
    ConciseTimelineEntry, ConversationStore, DecisionOption, DecisionRequest, EventThreadLink,
    HandoffCard, NewEventPart, RoomBlackboard, ScopeCollision, SectionPatch, StoreResult,
    WriteScopeClaim, strip_blob_handle,
};
use crate::{DEFAULT_LOCAL_AGENT_GROUP_ID, EventPartKind};
use anyhow::anyhow;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use telostate::dialogue::{Task, TaskPhase};
use telostate::model::AnchorProjection;

// ============================================================================
// Verb 1 — `tail` / `lico_tail`
// ============================================================================

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TailParams {
    #[serde(default)]
    pub room: Option<String>,
    #[serde(default)]
    pub after: Option<u64>,
    #[serde(default)]
    pub limit: Option<usize>,
    /// Lazy fetch of a heavy artifact stored in `Telostate` CAS `blobs/`
    /// (accepts either `<64hex>` or `blob:<64hex>`).
    #[serde(default)]
    pub blob: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TailResult {
    pub ok: bool,
    pub room_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<u64>,
    pub entries: Vec<ConciseTimelineEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob: Option<BlobPayload>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BlobPayload {
    pub digest: String,
    pub handle: String,
    pub size_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
}

impl TailResult {
    pub fn to_plain_text(&self) -> String {
        if let Some(blob) = &self.blob {
            if let Some(text) = &blob.text {
                return text.clone();
            }
            return format!(
                "{} ({} bytes, binary base64: {})",
                blob.handle,
                blob.size_bytes,
                blob.base64.as_deref().unwrap_or("")
            );
        }
        if self.entries.is_empty() {
            return format!("[{}] (no new entries)", self.room_id);
        }
        let mut lines = Vec::with_capacity(self.entries.len());
        for e in &self.entries {
            let actor = e.actor_id.as_deref().unwrap_or("system");
            let mut line = format!("#{} [{}] {}: {}", e.seq, e.kind, actor, e.summary);
            if !e.blob_handles.is_empty() {
                line.push_str(&format!(" ({})", e.blob_handles.join(", ")));
            }
            if let Some(h) = &e.handoff {
                line.push_str(&format!(
                    " [handoff owner={} scope={} deliverable={}]",
                    h.owner,
                    h.scope.join(","),
                    h.deliverable
                ));
            }
            lines.push(line);
        }
        lines.join("\n")
    }
}

pub fn room_tail(store: &ConversationStore, params: &TailParams) -> StoreResult<TailResult> {
    let room_id = resolve_room_id(store, params.room.as_deref())?;
    if let Some(raw_blob) = params
        .blob
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let digest = strip_blob_handle(raw_blob).to_owned();
        let bytes = store.get_artifact_blob(&digest)?;
        let size_bytes = bytes.len();
        let (text, base64) = match String::from_utf8(bytes) {
            Ok(s) => (Some(s), None),
            Err(err) => {
                use std::fmt::Write as _;
                let mut hex = String::with_capacity(err.as_bytes().len() * 2);
                for b in err.as_bytes() {
                    let _ = write!(&mut hex, "{b:02x}");
                }
                (None, Some(hex))
            }
        };
        return Ok(TailResult {
            ok: true,
            room_id,
            next_cursor: None,
            entries: Vec::new(),
            blob: Some(BlobPayload {
                handle: format!("blob:{digest}"),
                digest,
                size_bytes,
                text,
                base64,
            }),
        });
    }

    let limit = params.limit.unwrap_or(20).clamp(1, 200);
    let raw_entries = store.telostate_entries(&room_id, params.after, limit)?;
    let next_cursor = raw_entries.last().map(|e| e.seq).or(params.after);
    let entries = raw_entries
        .into_iter()
        .map(|entry| {
            let blob_handles: Vec<String> = entry
                .blobs
                .iter()
                .map(|b| format!("blob:{}", b.digest))
                .collect();
            let handoff = entry
                .payload
                .get("parts")
                .and_then(Value::as_array)
                .and_then(|parts| {
                    parts.iter().find_map(|p| {
                        if p.get("kind").and_then(Value::as_str) != Some("metadata") {
                            return None;
                        }
                        let raw = p.get("content").and_then(Value::as_str)?;
                        let parsed: Value = serde_json::from_str(raw).ok()?;
                        if parsed.get("kind").and_then(Value::as_str) == Some("handoff") {
                            serde_json::from_value::<HandoffCard>(parsed.get("handoff")?.clone())
                                .ok()
                        } else {
                            None
                        }
                    })
                });
            let summary = if !entry.search_text.trim().is_empty() {
                entry.search_text.chars().take(280).collect()
            } else if !blob_handles.is_empty() {
                format!("[artifact: {}]", blob_handles.join(", "))
            } else {
                format!("[{}]", entry.kind)
            };
            ConciseTimelineEntry {
                entry_id: entry.entry_id,
                seq: entry.seq,
                kind: entry.kind,
                actor_id: entry.actor_id,
                summary,
                blob_handles,
                handoff,
            }
        })
        .collect();

    Ok(TailResult {
        ok: true,
        room_id,
        next_cursor,
        entries,
        blob: None,
    })
}

// ============================================================================
// Verb 2 — `say` / `lico_say`
// ============================================================================

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SayParams {
    #[serde(default)]
    pub room: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    pub agent: Option<String>,
    pub cwd: Option<String>,
    pub model: Option<String>,
    pub reasoning_effort: Option<String>,
    pub posture: Option<String>,
    pub mode: Option<String>,
    pub summon: Option<bool>,
    #[serde(default)]
    pub scope: Vec<String>,
    #[serde(default)]
    pub author_membership_id: Option<String>,
    /// Optional 4-field structured handoff (Law 3).
    #[serde(default)]
    pub handoff: Option<HandoffCard>,
    #[serde(default)]
    pub block_on_collision: bool,
    /// Optional heavy work-artifact payload stored in BLAKE3 CAS `blobs/` (Law 2).
    #[serde(default)]
    pub artifact_text: Option<String>,
    #[serde(default)]
    pub artifact_media_type: Option<String>,
    /// Optional native one-click HITL decision request (Law 5).
    #[serde(default)]
    pub decision_request: Option<DecisionRequest>,
    /// Optional resolution of an existing HITL decision card (Law 5).
    #[serde(default)]
    pub resolve_task_id: Option<String>,
    #[serde(default)]
    pub resolve_choice: Option<String>,
    #[serde(default)]
    pub resolve_note: Option<String>,
    /// Optional Thread root event ID (flat 2-level group Thread).
    #[serde(default)]
    pub thread_root_event_id: Option<String>,
    /// Optional direct quote-reply target event ID.
    #[serde(default)]
    pub reply_to_event_id: Option<String>,
    /// When true on a Thread reply, also posts a lightweight main-chat jump
    /// reminder pointing to the newly created Thread reply.
    #[serde(default)]
    pub notify_main_chat: bool,
    /// Optional target event ID inside a Thread for posting a standalone
    /// main-chat jump reminder (`dynamic-room.thread-notice`).
    #[serde(default)]
    pub thread_notice_target_event_id: Option<String>,
    /// Optional explicit summary override for a main-chat Thread jump reminder.
    #[serde(default)]
    pub thread_notice_summary: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SayResult {
    pub ok: bool,
    pub room_id: String,
    pub event_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_root_event_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_to_event_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_notice_event_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seat_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub sequence: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blob_handles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collisions: Vec<ScopeCollision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_phase: Option<TaskPhase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_suspended_decisions: Option<usize>,
}

impl SayResult {
    pub fn to_plain_text(&self) -> String {
        let mut out = format!("[{}] #{} ({})", self.room_id, self.sequence, self.event_id);
        if !self.blob_handles.is_empty() {
            out.push_str(&format!(" artifacts={}", self.blob_handles.join(",")));
        }
        if !self.collisions.is_empty() {
            out.push_str(&format!(" scope_warnings={}", self.collisions.len()));
        }
        if let (Some(tid), Some(phase)) = (&self.task_id, self.task_phase) {
            out.push_str(&format!(" task={} phase={}", tid, phase.as_str()));
        }
        if let (Some(run), Some(seat)) = (&self.run_id, &self.seat_id) {
            out.push_str(&format!(" run={run} seat={seat}"));
        }
        out
    }
}

pub fn room_say(store: &ConversationStore, params: &SayParams) -> StoreResult<SayResult> {
    let room_id = resolve_room_id(store, params.room.as_deref())?;

    // Law 5: Resolve an existing HITL decision card -> wake_task (Suspended -> Pending)
    if let Some(task_id) = params
        .resolve_task_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let choice = params
            .resolve_choice
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("decision_choice_required"))?;
        let inferred_owner = if params.author_membership_id.is_none() {
            store.get(&room_id).ok().and_then(|conv| {
                conv.memberships
                    .into_iter()
                    .find(|m| {
                        m.status == crate::client_conversation::MembershipStatus::Active
                            && m.principal.kind == crate::client_conversation::PrincipalKind::Human
                    })
                    .map(|m| m.id)
            })
        } else {
            None
        };
        let actor = params
            .author_membership_id
            .as_deref()
            .or(inferred_owner.as_deref());
        let (event, task) = store.resolve_decision(
            &room_id,
            actor,
            task_id,
            choice,
            params.resolve_note.as_deref(),
        )?;
        let remaining = store.suspended_decision_count(&room_id)?;
        return Ok(SayResult {
            ok: true,
            room_id,
            event_id: event.id,
            thread_root_event_id: event.thread_root_event_id,
            reply_to_event_id: event.reply_to_event_id,
            thread_notice_event_id: None,
            run_id: None,
            seat_id: None,
            session_id: None,
            sequence: event.sequence,
            blob_handles: Vec::new(),
            collisions: Vec::new(),
            task_id: Some(task.task_id),
            task_phase: Some(task.phase),
            remaining_suspended_decisions: Some(remaining),
        });
    }

    // Law 5: Emit a native one-click HITL decision card -> suspend_task (0 CPU)
    if let Some(req) = &params.decision_request {
        let (event, task) =
            store.request_decision(&room_id, params.author_membership_id.as_deref(), req)?;
        let remaining = store.suspended_decision_count(&room_id)?;
        return Ok(SayResult {
            ok: true,
            room_id,
            event_id: event.id,
            thread_root_event_id: event.thread_root_event_id,
            reply_to_event_id: event.reply_to_event_id,
            thread_notice_event_id: None,
            run_id: None,
            seat_id: None,
            session_id: None,
            sequence: event.sequence,
            blob_handles: Vec::new(),
            collisions: Vec::new(),
            task_id: Some(task.task_id),
            task_phase: Some(task.phase),
            remaining_suspended_decisions: Some(remaining),
        });
    }

    let notice_target = params
        .thread_notice_target_event_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let notice_summary = params
        .thread_notice_summary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let thread_root = params
        .thread_root_event_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let reply_to = params
        .reply_to_event_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Standalone main-chat Thread jump reminder (`dynamic-room.thread-notice`)
    if let Some(target_id) = notice_target
        && params.handoff.is_none()
        && params.scope.is_empty()
        && params.artifact_text.as_deref().unwrap_or("").is_empty()
    {
        let summary = notice_summary.or_else(|| {
            params
                .message
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
        let notice = store.post_thread_notice(
            &room_id,
            params.author_membership_id.as_deref(),
            target_id,
            thread_root,
            summary,
        )?;
        let resolved_root = notice
            .parts
            .iter()
            .find(|p| p.kind == EventPartKind::Metadata)
            .and_then(|p| serde_json::from_str::<Value>(&p.content).ok())
            .and_then(|v| {
                v.get("threadRootEventId")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
        return Ok(SayResult {
            ok: true,
            room_id,
            event_id: notice.id.clone(),
            thread_root_event_id: resolved_root,
            reply_to_event_id: None,
            thread_notice_event_id: Some(notice.id),
            run_id: None,
            seat_id: None,
            session_id: None,
            sequence: notice.sequence,
            blob_handles: Vec::new(),
            collisions: Vec::new(),
            task_id: None,
            task_phase: None,
            remaining_suspended_decisions: None,
        });
    }

    let mut parts = Vec::new();
    let mut blob_handles = Vec::new();
    let mut collisions = Vec::new();
    let mut task_id = None;

    if let Some(artifact) = params.artifact_text.as_deref().filter(|s| !s.is_empty()) {
        let media = params
            .artifact_media_type
            .as_deref()
            .unwrap_or("text/plain; charset=utf-8");
        let blob_ref = store.put_artifact_blob(artifact.as_bytes(), media)?;
        let handle = format!("blob:{}", blob_ref.digest);
        blob_handles.push(handle.clone());
        parts.push(NewEventPart {
            id: String::new(),
            kind: EventPartKind::Metadata,
            content: json!({
                "kind": "work_artifact",
                "blobHandle": handle,
                "digest": blob_ref.digest,
                "sizeBytes": blob_ref.size_bytes,
                "mediaType": blob_ref.media_type,
            })
            .to_string(),
        });
    }

    anyhow::ensure!(
        params
            .scope
            .iter()
            .all(|path| !path.trim().is_empty() && !path.contains('\0')),
        "invalid_request"
    );
    let implicit;
    let handoff = if params.handoff.is_none() && !params.scope.is_empty() {
        implicit = HandoffCard {
            owner: params.agent.clone().unwrap_or_else(|| "unassigned".into()),
            scope: params.scope.clone(),
            deliverable: params.message.clone().unwrap_or_default(),
            parent_id: None,
        };
        Some(&implicit)
    } else {
        params.handoff.as_ref()
    };
    if let Some(handoff) = handoff {
        let claim_task_id = format!("handoff-{}", uuid::Uuid::new_v4());
        if !handoff.scope.is_empty() {
            let claim = WriteScopeClaim {
                task_id: claim_task_id.clone(),
                owner: handoff.owner.clone(),
                scope: handoff.scope.clone(),
                deliverable: handoff.deliverable.clone(),
                parent_id: handoff.parent_id.clone(),
                claimed_at_ms: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0),
            };
            collisions = store.claim_write_scope(&room_id, claim, params.block_on_collision)?;
        }
        parts.push(NewEventPart {
            id: String::new(),
            kind: EventPartKind::Metadata,
            content: json!({
                "kind": "handoff",
                "taskId": claim_task_id,
                "handoff": handoff,
                "collisions": collisions,
            })
            .to_string(),
        });
        task_id = Some(claim_task_id);
    }

    let text = params
        .message
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            handoff.map(|h| {
                format!(
                    "@{} [{}] {}",
                    h.owner,
                    if h.scope.is_empty() {
                        "*".to_owned()
                    } else {
                        h.scope.join(", ")
                    },
                    h.deliverable
                )
            })
        })
        .or_else(|| {
            (!blob_handles.is_empty()).then(|| format!("Attached {}", blob_handles.join(", ")))
        })
        .ok_or_else(|| anyhow!("message_or_handoff_required"))?;

    parts.insert(
        0,
        NewEventPart {
            id: String::new(),
            kind: EventPartKind::Text,
            content: text,
        },
    );

    let event = store.append_room_message_in_thread(
        &room_id,
        params.author_membership_id.as_deref(),
        &parts,
        handoff.and_then(|h| h.parent_id.as_deref()),
        task_id.as_deref(),
        EventThreadLink {
            thread_root_event_id: thread_root,
            reply_to_event_id: reply_to,
        },
    );
    if event.is_err()
        && let Some(task) = &task_id
        && handoff.is_some_and(|card| !card.scope.is_empty())
    {
        store.release_write_scope(&room_id, task)?;
    }
    let event = event?;

    let thread_notice_event_id = if let Some(target_id) = notice_target {
        let notice = store.post_thread_notice(
            &room_id,
            params.author_membership_id.as_deref(),
            target_id,
            thread_root.or(event.thread_root_event_id.as_deref()),
            notice_summary,
        )?;
        Some(notice.id)
    } else if params.notify_main_chat && event.thread_root_event_id.is_some() {
        let notice = store.post_thread_notice(
            &room_id,
            params.author_membership_id.as_deref(),
            &event.id,
            event.thread_root_event_id.as_deref(),
            notice_summary,
        )?;
        Some(notice.id)
    } else {
        None
    };

    Ok(SayResult {
        ok: true,
        room_id,
        event_id: event.id,
        thread_root_event_id: event.thread_root_event_id,
        reply_to_event_id: event.reply_to_event_id,
        thread_notice_event_id,
        run_id: None,
        seat_id: None,
        session_id: None,
        sequence: event.sequence,
        blob_handles,
        collisions,
        task_id,
        task_phase: None,
        remaining_suspended_decisions: None,
    })
}

// ============================================================================
// Verb 3 — `board` / `lico_board`
// ============================================================================

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BoardParams {
    #[serde(default)]
    pub room: Option<String>,
    /// Replace the root blackboard consensus text.
    #[serde(default)]
    pub set: Option<String>,
    /// Patch a named blackboard section (`section` + `content` or `remove: true`).
    #[serde(default)]
    pub section: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub remove: bool,
    #[serde(default)]
    pub expected_revision: Option<u64>,
    #[serde(default)]
    pub author_membership_id: Option<String>,
    /// Optional `<S0, St, S*>` Telos triad id to bind onto the room dialogue.
    #[serde(default)]
    pub telos_id: Option<String>,
    /// Optional write-scope task id to release.
    #[serde(default)]
    pub release_scope_task_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BoardResult {
    pub ok: bool,
    pub room_id: String,
    pub blackboard: RoomBlackboard,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telos_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telos_anchor: Option<AnchorProjection>,
    pub active_write_scopes: Vec<WriteScopeClaim>,
    pub active_tasks: Vec<Task>,
}

impl BoardResult {
    pub fn to_plain_text(&self) -> String {
        let mut out = format!(
            "=== Room Board [{}] (rev {}) ===\n",
            self.room_id, self.blackboard.revision
        );
        let rendered = self
            .blackboard
            .rendered_content()
            .unwrap_or_else(|_| self.blackboard.content.clone());
        if rendered.trim().is_empty() {
            out.push_str("(blackboard empty)\n");
        } else {
            out.push_str(&rendered);
            out.push('\n');
        }
        if let Some(anchor) = &self.telos_anchor {
            out.push_str(&format!(
                "\n--- Telos Anchor [{}] (epoch {}, {:?}) ---\nOrigin: {}\nGoal: {}\nWorking: {}\n",
                anchor.anchor_id,
                anchor.epoch,
                anchor.status,
                anchor.origin_hint,
                anchor.goal_hint,
                anchor.working_summary
            ));
        } else if let Some(tid) = &self.telos_id {
            out.push_str(&format!("\n--- Telos Linked: {tid} ---\n"));
        }
        if !self.active_write_scopes.is_empty() {
            out.push_str("\n--- Active Write Scopes ---\n");
            for claim in &self.active_write_scopes {
                out.push_str(&format!(
                    "- {} ({}): [{}] -> {}\n",
                    claim.owner,
                    claim.task_id,
                    claim.scope.join(", "),
                    claim.deliverable
                ));
            }
        }
        if !self.active_tasks.is_empty() {
            out.push_str("\n--- Active Tasks ---\n");
            for task in &self.active_tasks {
                out.push_str(&format!(
                    "- {} [{}] phase={}\n",
                    task.task_id,
                    task.kind,
                    task.phase.as_str()
                ));
            }
        }
        out.trim_end().to_owned()
    }
}

pub fn room_board(store: &ConversationStore, params: &BoardParams) -> StoreResult<BoardResult> {
    let room_id = resolve_room_id(store, params.room.as_deref())?;

    if let Some(task_id) = params
        .release_scope_task_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = store.release_write_scope(&room_id, task_id)?;
    }

    if let Some(telos_id) = params.telos_id.as_deref() {
        let trimmed = telos_id.trim();
        store.bind_conversation_telos(&room_id, (!trimmed.is_empty()).then_some(trimmed))?;
    }

    let blackboard = if let Some(section_key) = params
        .section
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        store.patch_room_blackboard(&SectionPatch {
            conversation_id: room_id.clone(),
            key: section_key.to_owned(),
            content: if params.remove {
                None
            } else {
                Some(params.content.clone().unwrap_or_default())
            },
            remove: params.remove,
            expected_section_revision: None,
            expected_revision: params.expected_revision,
            author_membership_id: params.author_membership_id.clone(),
            delegated_run_id: None,
        })?
    } else if let Some(content) = params.set.as_deref() {
        store.write_room_blackboard(
            &room_id,
            content,
            params.expected_revision,
            params.author_membership_id.as_deref(),
        )?
    } else {
        store.room_blackboard(&room_id)?
    };

    let wake = store.compose_agent_wake_context(&room_id, None, 1)?;
    Ok(BoardResult {
        ok: true,
        room_id,
        blackboard,
        telos_id: wake.telos_id,
        telos_anchor: wake.telos_anchor,
        active_write_scopes: wake.active_write_scopes,
        active_tasks: wake.active_tasks,
    })
}

pub fn resolve_room_id(store: &ConversationStore, requested: Option<&str>) -> StoreResult<String> {
    let id = requested
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .unwrap_or(DEFAULT_LOCAL_AGENT_GROUP_ID);
    if id == DEFAULT_LOCAL_AGENT_GROUP_ID {
        store.ensure_default_room()?;
    }
    Ok(id.to_owned())
}

/// Helper for building a `DecisionOption` cleanly from CLI / MCP input.
pub fn parse_decision_options(raw_labels: &[String]) -> Vec<DecisionOption> {
    raw_labels
        .iter()
        .enumerate()
        .map(|(idx, raw)| {
            let (label, rationale) = match raw.split_once("::") {
                Some((l, r)) => (l.trim().to_owned(), Some(r.trim().to_owned())),
                None => (raw.trim().to_owned(), None),
            };
            DecisionOption {
                id: format!("opt-{}", idx + 1),
                label,
                rationale,
                impact: None,
                recommended: idx == 0,
            }
        })
        .collect()
}
