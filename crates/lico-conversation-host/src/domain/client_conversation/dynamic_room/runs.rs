use super::*;
use crate::domain::conversation::history::prism;
use lico_conversation::governance::{BoundaryKind, BoundaryStepReport};
use lico_conversation::store::PrismHandoff;
use lico_conversation::{PrismAdmission, PrismSessionPolicy, PrismStart, PrismTerminal};
use sha2::{Digest, Sha256};

pub type PrismJob = Box<dyn FnOnce() + Send>;
pub trait PrismRuntime: Send + Sync {
    fn submit(&self, job: PrismJob) -> Result<()>;
    fn kick(&self, room: &str, assistant: &str);
    fn event_hub(&self) -> Option<&Arc<super::events::PrismEventHub>> {
        None
    }
    fn send(
        &self,
        params: &Value,
    ) -> Result<Value, crate::platform::runtime_adapters::RuntimeAdapterError> {
        crate::agent_port::send(params)
    }
}

pub(super) fn normalize_model_alias(agent_id: &str, model: &str) -> String {
    if agent_id.eq_ignore_ascii_case("devin") {
        let key = model.trim().to_ascii_lowercase().replace([' ', '_'], "-");
        return match key.as_str() {
            "swe-2.1-flash-high" | "swe-2-1-flash-high" | "swe-2-flash-high" => {
                "swe-2-flash-high".to_owned()
            }
            "swe-2.1-flash-medium" | "swe-2-1-flash-medium" | "swe-2-flash-medium" => {
                "swe-2-flash-medium".to_owned()
            }
            "swe-2.1-flash-max" | "swe-2-1-flash-max" | "swe-2-flash-max" => {
                "swe-2-flash-max".to_owned()
            }
            "swe-2.1-high" | "swe-2-1-high" => "swe-2-1-high".to_owned(),
            "swe-2.1-medium" | "swe-2-1-medium" => "swe-2-1-medium".to_owned(),
            _ => model.to_owned(),
        };
    }
    model.to_owned()
}

fn is_terminal_state(state: &str) -> bool {
    matches!(
        state,
        "completed" | "failed" | "escalated" | "cancelled" | "interrupted"
    )
}

pub(super) fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// A delegated run sees no approvals, its own included.
fn approvals_reader(actor: &PrismActor) -> Option<&PrismActor> {
    match actor {
        PrismActor::Member {
            lineage_digest: Some(_),
            ..
        } => None,
        _ => Some(actor),
    }
}

/// What a reader who has already been admitted to a run's approvals sees of
/// the ones still open. Only the Owner can answer them directly.
fn approvals_for(actor: &PrismActor, room: &str, seat: &str, run: &str) -> Vec<Value> {
    use crate::platform::runtime_adapters::{pending_prism_approvals, reviewable_prism_approvals};
    match actor {
        PrismActor::Owner => pending_prism_approvals(room, seat, run),
        PrismActor::Member { .. } => reviewable_prism_approvals(room, seat, run),
    }
}

fn enrich_run_entry(
    entry: &mut Value,
    room: &str,
    live: Option<&super::events::LiveRunSnapshot>,
    stall_threshold_ms: Option<u64>,
    approvals_reader: Option<&PrismActor>,
    now_ms: i64,
) -> (bool, bool, bool) {
    let run_id = entry["runId"].as_str().unwrap_or_default().to_owned();
    let seat_id = entry["seatId"].as_str().unwrap_or_default().to_owned();
    let mut state = entry["state"].as_str().unwrap_or_default().to_owned();
    let mut has_pending_approval = false;
    if let Some(actor) = approvals_reader
        && !is_terminal_state(&state)
    {
        let pending = approvals_for(actor, room, &seat_id, &run_id);
        if !pending.is_empty() {
            state = "waiting-approval".to_owned();
            entry["state"] = json!(state);
            entry["pendingApprovals"] = json!(pending);
            has_pending_approval = true;
        }
    }
    let is_active = !is_terminal_state(&state);
    let last_activity = live
        .map(|snap| snap.last_activity_at_ms)
        .or_else(|| entry["updatedAtUnixMs"].as_i64())
        .or_else(|| entry["createdAtUnixMs"].as_i64())
        .unwrap_or(now_ms);
    let idle_ms = if is_active {
        now_ms.saturating_sub(last_activity).max(0) as u64
    } else {
        0
    };
    entry["lastActivityAtUnixMs"] = json!(last_activity);
    entry["idleMs"] = json!(idle_ms);
    if let Some(snap) = live {
        entry["progressEventsCount"] = json!(snap.event_count);
        entry["lastProgressKind"] = json!(snap.last_kind);
        entry["lastProgressSummary"] = json!(snap.last_summary);
        if !snap.latest_commentary.is_empty() {
            entry["latestCommentary"] = json!(snap.latest_commentary);
        }
        if !snap.commentary_log.is_empty() {
            entry["commentaryLog"] = json!(snap.commentary_log);
        }
        if approvals_reader.is_some() && !snap.decisions.is_empty() {
            entry["approvalDecisions"] = json!(snap.decisions);
        }
        if entry.get("model").is_none()
            && let Some(model) = &snap.model
        {
            entry["model"] = json!(model);
        }
        if entry.get("reasoningEffort").is_none()
            && let Some(effort) = &snap.reasoning_effort
        {
            entry["reasoningEffort"] = json!(effort);
        }
    } else {
        entry["progressEventsCount"] = json!(0);
    }
    let stalled = is_active && stall_threshold_ms.is_some_and(|threshold| idle_ms >= threshold);
    entry["stalled"] = json!(stalled);
    (is_active, stalled, has_pending_approval)
}

fn summarize_unfinalized_event_parts(ev: &lico_conversation::ConversationEvent) -> String {
    for part in ev.parts.iter().rev() {
        match part.kind {
            EventPartKind::ToolCall => return "正在调用工具...".to_owned(),
            EventPartKind::Reasoning => return "正在思考与分析...".to_owned(),
            EventPartKind::Text if !part.content.trim().is_empty() => {
                return "正在输出回复...".to_owned();
            }
            EventPartKind::Metadata => {
                if let Ok(meta) = serde_json::from_str::<Value>(&part.content)
                    && let Some(stage) = meta.get("lifecycle").and_then(Value::as_str)
                {
                    return match stage {
                        "responding" => "正在生成回复...".to_owned(),
                        "processing" => "正在思考与处理...".to_owned(),
                        "accepted" | "submitted" => "已接收消息，正在启动...".to_owned(),
                        _ => continue,
                    };
                }
            }
            _ => {}
        }
    }
    "正在工作中...".to_owned()
}

fn collect_live_seat_runs(
    store: &ConversationStore,
    room: &str,
    latest_event_seq: u64,
    existing_runs: &[Value],
    now_ms: i64,
) -> Vec<Value> {
    let Ok(conversation) = store.get(room) else {
        return Vec::new();
    };
    if !conversation.is_group {
        return Vec::new();
    }
    let active_memberships: std::collections::HashMap<String, String> = conversation
        .memberships
        .iter()
        .filter(|m| {
            m.status == MembershipStatus::Active && m.principal.kind == PrincipalKind::Agent
        })
        .filter_map(|m| {
            let agent = m.principal.agent_id.as_deref()?.trim();
            (!agent.is_empty()).then(|| (m.id.clone(), agent.to_owned()))
        })
        .collect();
    if active_memberships.is_empty() {
        return Vec::new();
    }

    let mut covered_seats = std::collections::HashSet::new();
    let mut covered_agents = std::collections::HashSet::new();
    for entry in existing_runs {
        let state = entry["state"].as_str().unwrap_or_default();
        if is_terminal_state(state) {
            continue;
        }
        if let Some(seat_id) = entry["seatId"].as_str().filter(|s| !s.is_empty()) {
            covered_seats.insert(seat_id.to_owned());
        }
        if let Some(agent_id) = entry["agentId"].as_str().filter(|s| !s.is_empty()) {
            covered_agents.insert(agent_id.to_owned());
        }
    }

    let mut seat_runs = Vec::new();

    // 1. Bound native session live activity (e.g. Antigravity Desktop Hub + transcript tail).
    if let Ok(references) = store.native_session_references(room) {
        for reference in references {
            if covered_seats.contains(&reference.membership_id)
                || covered_agents.contains(&reference.agent_id)
                || !active_memberships.contains_key(&reference.membership_id)
            {
                continue;
            }
            if let Some(mut activity) = crate::ports::probe_native_session_activity(
                &reference.agent_id,
                &reference.native_session_id,
            ) && let Some(obj) = activity.as_object_mut()
            {
                obj.insert(
                    "runId".to_owned(),
                    json!(format!("seat-live:{}", reference.membership_id)),
                );
                obj.insert("seatId".to_owned(), json!(reference.membership_id));
                obj.insert("agentId".to_owned(), json!(reference.agent_id));
                obj.insert("posture".to_owned(), json!("seat"));
                obj.insert("mode".to_owned(), json!("live"));
                obj.insert("stalled".to_owned(), json!(false));
                obj.insert("pendingApprovals".to_owned(), json!([]));
                obj.insert("approvalDecisions".to_owned(), json!([]));
                covered_seats.insert(reference.membership_id);
                covered_agents.insert(reference.agent_id);
                seat_runs.push(activity);
            }
        }
    }

    // 2. Unfinalized in-flight room message events authored by any active agent seat.
    let after_seq = (latest_event_seq as i64 - 16).max(0);
    if let Ok(page) = store.page_events(room, Some(after_seq), 20) {
        for ev in page.events.into_iter().rev() {
            if ev.finalized || ev.kind != EventKind::Message {
                continue;
            }
            let Some(author_id) = ev.author_membership_id.as_deref() else {
                continue;
            };
            let Some(agent_id) = active_memberships.get(author_id) else {
                continue;
            };
            if covered_seats.contains(author_id) || covered_agents.contains(agent_id) {
                continue;
            }
            let last_part_ms = ev
                .parts
                .last()
                .map(|p| p.created_at_unix_ms)
                .filter(|&ts| ts > 0)
                .unwrap_or(ev.created_at_unix_ms);
            let summary = summarize_unfinalized_event_parts(&ev);
            let handle = ev
                .correlation_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&ev.id);
            seat_runs.push(json!({
                "runId": format!("seat-turn:{handle}"),
                "seatId": author_id,
                "agentId": agent_id,
                "state": "running",
                "posture": "seat",
                "mode": "live",
                "model": ev.runtime_model.unwrap_or_default(),
                "reasoningEffort": ev.runtime_reasoning_effort.unwrap_or_default(),
                "createdAtUnixMs": ev.created_at_unix_ms,
                "updatedAtUnixMs": last_part_ms,
                "lastActivityAtUnixMs": last_part_ms,
                "idleMs": (now_ms - last_part_ms).max(0),
                "progressEventsCount": ev.parts.len() as u64,
                "lastProgressKind": "lifecycle",
                "lastProgressSummary": summary,
                "latestCommentary": summary,
                "commentaryLog": [],
                "stalled": false,
                "pendingApprovals": [],
                "approvalDecisions": [],
                "cancelRequested": false,
            }));
            covered_seats.insert(author_id.to_owned());
            covered_agents.insert(agent_id.clone());
        }
    }

    seat_runs
}

fn seat_runs_fingerprint(seat_runs: &[Value]) -> Vec<(String, String, u64, String)> {
    seat_runs
        .iter()
        .map(|r| {
            (
                r["runId"].as_str().unwrap_or_default().to_owned(),
                r["state"].as_str().unwrap_or_default().to_owned(),
                r["progressEventsCount"].as_u64().unwrap_or(0),
                r["lastProgressSummary"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            )
        })
        .collect()
}

pub(super) fn list_runs(
    store: &ConversationStore,
    object: &Map<String, Value>,
    actor: &PrismActor,
    runtime: Option<&Arc<dyn PrismRuntime>>,
) -> Result<Value> {
    let room = required_str(object, "conversationId")?;
    let state_filter = optional_str(object, "state");
    let stall_threshold_ms = object.get("stallThresholdMs").and_then(Value::as_u64);
    let hub = runtime.and_then(|rt| rt.event_hub());
    let live_map = hub.map(|h| h.live_runs_for_room(room)).unwrap_or_default();
    let latest_progress_seq = hub.map(|h| h.latest_progress_seq(room)).unwrap_or(0);
    let latest_event_seq = store.latest_event_sequence(room)?.max(0) as u64;
    let approvals_reader = approvals_reader(actor);
    let now_ms = now_unix_ms();
    let mut runs = store.list_prism_runs(room, state_filter, actor)?;
    let mut active_count = 0usize;
    for entry in &mut runs {
        let live = entry["runId"].as_str().and_then(|id| live_map.get(id));
        let (is_active, _, _) = enrich_run_entry(
            entry,
            room,
            live,
            stall_threshold_ms,
            approvals_reader,
            now_ms,
        );
        if is_active {
            active_count += 1;
        }
    }
    if state_filter.is_none() || state_filter == Some("running") {
        let seat_runs = collect_live_seat_runs(store, room, latest_event_seq, &runs, now_ms);
        active_count += seat_runs.len();
        runs.extend(seat_runs);
    }
    Ok(json!({
        "ok": true,
        "conversationId": room,
        "latestEventSeq": latest_event_seq,
        "latestProgressSeq": latest_progress_seq,
        "activeCount": active_count,
        "runs": runs,
    }))
}

pub(super) fn wait_runs(
    store: &ConversationStore,
    object: &Map<String, Value>,
    actor: &PrismActor,
    runtime: Option<&Arc<dyn PrismRuntime>>,
) -> Result<Value> {
    use std::time::{Duration, Instant};

    let room = required_str(object, "conversationId")?;
    let run_ids: Vec<String> = object
        .get("runIds")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let since_event_seq = object.get("sinceEventSeq").and_then(Value::as_u64);
    let since_progress_seq = object.get("sinceProgressSeq").and_then(Value::as_u64);
    let timeout_ms = object
        .get("timeoutMs")
        .and_then(Value::as_u64)
        .unwrap_or(30_000)
        .min(300_000);
    let stall_timeout_ms = object.get("stallTimeoutMs").and_then(Value::as_u64);
    let wait_all_settled = object
        .get("waitAllSettled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let hub = runtime.and_then(|rt| rt.event_hub());
    let entry_progress_seq = hub.map(|h| h.latest_progress_seq(room)).unwrap_or(0);
    let effective_since_progress = since_progress_seq.unwrap_or(entry_progress_seq);
    let wait_for_progress =
        since_progress_seq.is_some() || (since_event_seq.is_none() && !wait_all_settled);
    let approvals_reader = approvals_reader(actor);
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut entry_seat_fp: Option<Vec<(String, String, u64, String)>> = None;

    loop {
        let durable_gen = hub.map(|h| h.latest_durable_gen(room)).unwrap_or(0);
        let now_ms = now_unix_ms();
        let live_map = hub.map(|h| h.live_runs_for_room(room)).unwrap_or_default();
        let latest_event_seq = store.latest_event_sequence(room)?.max(0) as u64;
        let (latest_progress_seq, mut progress_events) = hub
            .map(|h| h.progress_events_since(room, effective_since_progress))
            .unwrap_or((0, Vec::new()));
        if approvals_reader.is_none() {
            for event in &mut progress_events {
                event.decision = None;
            }
        }
        let mut all_runs = store.list_prism_runs(room, None, actor)?;
        let mut active_count = 0usize;
        let mut watched_count = 0usize;
        let mut watched_active = 0usize;
        let mut stalled_run_ids = Vec::new();
        let mut has_pending_approval = false;
        let filter_watched = !run_ids.is_empty();
        for entry in &mut all_runs {
            let id = entry["runId"].as_str().unwrap_or_default().to_owned();
            let watched = !filter_watched || run_ids.iter().any(|target| target == &id);
            let live = live_map.get(&id);
            let (is_active, stalled, pending_approval) = enrich_run_entry(
                entry,
                room,
                live,
                stall_timeout_ms,
                approvals_reader,
                now_ms,
            );
            if is_active {
                active_count += 1;
            }
            if watched {
                watched_count += 1;
                if is_active {
                    watched_active += 1;
                }
                if stalled {
                    stalled_run_ids.push(id);
                }
                if pending_approval {
                    has_pending_approval = true;
                }
            }
        }
        let seat_runs = collect_live_seat_runs(store, room, latest_event_seq, &all_runs, now_ms);
        let current_seat_fp = seat_runs_fingerprint(&seat_runs);
        let has_active_seats = !seat_runs.is_empty();
        for seat_run in seat_runs {
            let id = seat_run["runId"].as_str().unwrap_or_default().to_owned();
            let watched = !filter_watched || run_ids.iter().any(|target| target == &id);
            active_count += 1;
            if watched {
                watched_count += 1;
                watched_active += 1;
            }
            all_runs.push(seat_run);
        }
        let (seat_progressed, seat_settled) = match &entry_seat_fp {
            None => {
                entry_seat_fp = Some(current_seat_fp);
                (false, false)
            }
            Some(initial) => {
                let changed = initial != &current_seat_fp;
                let settled =
                    !initial.is_empty() && current_seat_fp.is_empty() && active_count == 0;
                (changed && !settled, settled)
            }
        };
        let settled_ready = seat_settled
            || ((wait_all_settled || filter_watched)
                && watched_active == 0
                && (wait_all_settled || watched_count > 0));
        let approval_wake = has_pending_approval
            && (since_progress_seq.is_none()
                || latest_progress_seq > effective_since_progress
                || hub.is_none());
        let wake_reason = if approval_wake {
            Some("approval_pending")
        } else if settled_ready {
            Some("settled")
        } else if !stalled_run_ids.is_empty() {
            Some("stalled")
        } else if wait_for_progress
            && (latest_progress_seq > effective_since_progress || seat_progressed)
        {
            Some("progress")
        } else if since_event_seq.is_some_and(|s| latest_event_seq > s) {
            Some("event")
        } else if Instant::now() >= deadline {
            Some("timeout")
        } else {
            None
        };
        if let Some(reason) = wake_reason {
            let watched_runs: Vec<Value> = if filter_watched {
                all_runs
                    .into_iter()
                    .filter(|r| {
                        r["runId"]
                            .as_str()
                            .is_some_and(|id| run_ids.iter().any(|target| target == id))
                    })
                    .collect()
            } else {
                all_runs
            };
            let room_events: Vec<Value> = if let Some(since_ev) = since_event_seq {
                store
                    .page_events(room, Some(since_ev as i64), 50)?
                    .events
                    .into_iter()
                    .map(|ev| {
                        let summary = ev
                            .parts
                            .iter()
                            .find(|p| p.kind == EventPartKind::Text)
                            .map(|p| p.content.clone())
                            .unwrap_or_default();
                        json!({
                            "eventId": ev.id,
                            "sequence": ev.sequence,
                            "kind": ev.kind,
                            "cause": ev.causation_id,
                            "createdAtUnixMs": ev.created_at_unix_ms,
                            "summary": summary.chars().take(160).collect::<String>(),
                        })
                    })
                    .collect()
            } else {
                Vec::new()
            };
            let max_progress = object
                .get("maxProgressEvents")
                .and_then(Value::as_u64)
                .map(|v| (v as usize).clamp(1, 256))
                .unwrap_or(64);
            let total_progress_events = progress_events.len();
            let truncated_progress_events = total_progress_events > max_progress;
            let bounded_progress_events: Vec<_> = if truncated_progress_events {
                progress_events
                    .into_iter()
                    .skip(total_progress_events - max_progress)
                    .collect()
            } else {
                progress_events
            };
            return Ok(json!({
                "ok": true,
                "wakeReason": reason,
                "latestEventSeq": latest_event_seq,
                "latestProgressSeq": latest_progress_seq,
                "activeCount": active_count,
                "stalledRunIds": stalled_run_ids,
                "runs": watched_runs,
                "progressEvents": bounded_progress_events,
                "totalProgressEvents": total_progress_events,
                "truncatedProgressEvents": truncated_progress_events,
                "roomEvents": room_events,
            }));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if let Some(h) = hub {
            let slice = if let Some(t) = stall_timeout_ms {
                remaining.min(Duration::from_millis(t.clamp(25, 250)))
            } else if has_active_seats {
                remaining.min(Duration::from_millis(500))
            } else if since_event_seq.is_none() {
                // Pure progress/run wait: park on the Condvar for the entire
                // remaining window with zero periodic SQLite wakeups.
                remaining
            } else if active_count == 0 {
                // Idle room watching durable events: park on the Condvar and
                // only cross-check external CLI writes every 5s.
                remaining.min(Duration::from_secs(5))
            } else {
                remaining.min(Duration::from_millis(500))
            };
            h.wait_for_room_change(room, latest_progress_seq, durable_gen, slice);
        } else {
            let max_slice_ms = stall_timeout_ms.map(|t| t.clamp(25, 250)).unwrap_or(500);
            std::thread::sleep(remaining.min(Duration::from_millis(max_slice_ms)));
        }
    }
}

pub(super) fn cancel_run(
    store: &ConversationStore,
    object: &Map<String, Value>,
    actor: &PrismActor,
    delegated: bool,
    runtime: Option<&Arc<dyn PrismRuntime>>,
) -> Result<Value> {
    ensure!(!delegated, "prism_scope_denied");
    let room = required_str(object, "conversationId")?;
    let run_id = required_str(object, "runId")?;
    let reason = optional_str(object, "reason");
    let hub = runtime.and_then(|rt| rt.event_hub());
    let (_, hub_session, hub_turn, hub_agent) = hub
        .map(|h| h.mark_cancel_requested(run_id))
        .unwrap_or((false, None, None, None));
    let stored = store
        .prism_run(room, run_id, actor)?
        .ok_or_else(|| anyhow!("prism_run_not_found"))?;
    let agent_id = hub_agent.unwrap_or_else(|| stored.agent_id.clone());
    let native_session = hub_session.or(stored.native_session);
    let native_turn = hub_turn.or(stored.native_turn);
    if let Some(ref sid) = native_session
        && !sid.trim().is_empty()
    {
        let mut cancel_params = json!({
            "agent": agent_id,
            "agentId": agent_id,
            "sessionId": sid,
        });
        if let Some(ref tid) = native_turn
            && !tid.trim().is_empty()
        {
            cancel_params["turnId"] = json!(tid);
        }
        if crate::agent_port::cancel(&cancel_params).is_err() {
            log::warn!("Native Prism cancellation was not acknowledged");
        }
    }
    let partial_from_hub = hub
        .and_then(|h| h.live_run(run_id))
        .map(|snap| snap.partial_output)
        .filter(|s| !s.trim().is_empty());
    if native_session.is_some() || native_turn.is_some() {
        store.update_prism_run_native_identity(
            run_id,
            native_session.as_deref(),
            native_turn.as_deref(),
        )?;
    }
    let effective_reason = match (
        reason.map(str::trim).filter(|s| !s.is_empty()),
        partial_from_hub.as_deref(),
    ) {
        (Some(r), Some(partial)) => Some(format!(
            "{r}\n\n[Partial output preserved before cancel]\n{partial}"
        )),
        (None, Some(partial)) => Some(format!(
            "[Partial output preserved before cancel]\n{partial}"
        )),
        (Some(r), None) => Some(r.to_owned()),
        (None, None) => None,
    };
    let mut result = store.cancel_prism_run(room, run_id, actor, effective_reason.as_deref())?;
    if let Some(partial) = partial_from_hub {
        result["partialOutput"] = json!(partial);
    }
    if let Some(h) = hub {
        h.transition_run(
            room,
            run_id,
            &agent_id,
            None,
            "cancelled",
            "cancelled",
            reason.unwrap_or("run cancelled"),
        );
    }
    Ok(result)
}

/// The designated Assistant's answer to one parked request. The Owner answers
/// through `agent.conversation.steer`, so an answer given here is always the
/// Assistant's.
pub(super) fn approve_run(
    store: &ConversationStore,
    object: &Map<String, Value>,
    actor: &PrismActor,
) -> Result<Value> {
    ensure!(
        matches!(
            actor,
            PrismActor::Member {
                lineage_digest: None,
                ..
            }
        ),
        "prism_scope_denied"
    );
    let room = required_str(object, "conversationId")?;
    let run_id = required_str(object, "runId")?;
    let approval_id = required_str(object, "approvalId")?;
    let decision = required_str(object, "decision")?;
    let run = store
        .prism_run(room, run_id, actor)?
        .ok_or_else(|| anyhow!("prism_run_not_found"))?;
    ensure!(run.can_read_private, "prism_scope_denied");
    approval::settle_for_assistant(
        room,
        &run.receipt.seat_id,
        run_id,
        approval_id,
        decision == "allow",
        required_str(object, "reason")?,
        optional_str(object, "feasibility"),
    )?;
    Ok(json!({
        "ok": true,
        "conversationId": room,
        "runId": run_id,
        "approvalId": approval_id,
        "decision": decision,
    }))
}

pub(super) fn digest(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

fn request_hash(object: &Map<String, Value>) -> String {
    let mut normalized = object.clone();
    for (k, v) in [
        ("mode", json!("await")),
        ("posture", json!("workcard")),
        ("timeoutMs", json!(SUMMON_TIMEOUT_MS)),
        ("readOnly", json!(false)),
        ("dryRun", json!(false)),
        ("contextRefs", json!([])),
    ] {
        normalized.entry(k).or_insert(v);
    }
    // With a scope, omitted sources create a handoff while an explicit empty
    // list suppresses it. These requests cannot share an idempotency key.
    if !object.contains_key("scope") {
        normalized.entry("sourceEventIds").or_insert(json!([]));
    }
    digest(&Value::Object(normalized).to_string())
}

fn run_capabilities(agent_id: &str, has_verify_profile: bool) -> Value {
    use lico_a4aa_bridge::prism_hooks::{Evidence, hooks_for};

    let hook_host = hooks_for(agent_id);
    let hooks = if let Some(h) = hook_host {
        let descriptor = h.ops.descriptor();
        if descriptor.private_overlay == Evidence::Supported {
            "mounted"
        } else if matches!(
            (
                descriptor.tool_approval,
                descriptor.stop_veto,
                descriptor.observation,
            ),
            (Evidence::Supported, _, _) | (_, Evidence::Supported, _) | (_, _, Evidence::Supported)
        ) {
            "available"
        } else {
            "unavailable"
        }
    } else {
        "unavailable"
    };
    let descendants = match hook_host.map(|h| h.ops.descriptor().descendant_events) {
        Some(Evidence::Supported) => "observed",
        Some(Evidence::Unsupported) => "unsupported",
        _ => "unverified",
    };
    let context = if lico_a4aa_bridge::prism_artifacts::artifacts_for(agent_id).is_some() {
        "bounded"
    } else {
        "unavailable"
    };
    let stop = if hook_host.is_some_and(|h| {
        let descriptor = h.ops.descriptor();
        descriptor.private_overlay == Evidence::Supported
            && descriptor.stop_veto == Evidence::Supported
    }) {
        "native-veto"
    } else if has_verify_profile {
        "outer-only"
    } else {
        "unavailable"
    };
    json!({
        "hooks": hooks,
        "descendants": descendants,
        "context": context,
        "stop": stop,
    })
}

pub(super) fn read(
    store: &ConversationStore,
    operation: RoomOperation,
    object: &Map<String, Value>,
    actor: &PrismActor,
    runtime: Option<&Arc<dyn PrismRuntime>>,
) -> Result<Value> {
    let room = required_str(object, "conversationId")?;
    let id = required_str(object, "runId")?;
    let mut run = store
        .prism_run(room, id, actor)?
        .ok_or_else(|| anyhow!("prism_run_not_found"))?;
    let live_snapshot = runtime
        .and_then(|rt| rt.event_hub())
        .and_then(|hub| hub.live_run(id))
        .filter(|snap| snap.conversation_id == room);
    let effective_session = run
        .native_session
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| {
            live_snapshot
                .as_ref()
                .and_then(|s| s.native_session_id.clone())
                .filter(|s| !s.trim().is_empty())
        });
    let effective_turn = run
        .native_turn
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| {
            live_snapshot
                .as_ref()
                .and_then(|s| s.native_turn_id.clone())
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| run.receipt.run_id.clone());
    let resolved_window = effective_session.as_deref().and_then(|session_id| {
        if let Some(raw) = run.context_window.as_deref()
            && let Ok(parsed) = serde_json::from_str::<Value>(raw)
            && let (Some(start), Some(end), Some(revision)) = (
                parsed.get("start").and_then(Value::as_u64),
                parsed.get("end").and_then(Value::as_u64),
                parsed
                    .get("revision")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty()),
            )
        {
            return Some(lico_a4aa_bridge::prism_artifacts::ArtifactScope {
                session: session_id.to_owned(),
                turn: effective_turn.clone(),
                revision: revision.to_owned(),
                start,
                end,
            });
        }
        let live_start = live_snapshot
            .as_ref()
            .filter(|s| s.pre_watermark_session.as_deref() == Some(session_id))
            .map(|s| s.pre_run_watermark)
            .unwrap_or(0);
        lico_a4aa_bridge::prism_artifacts::capture_window(
            &run.agent_id,
            session_id,
            &effective_turn,
            live_start,
        )
    });
    let mut scope = prism::RunReadScope::new(&run.actor_id, room, id, &run.agent_id);
    scope.window = resolved_window.as_ref();
    scope.unredacted = matches!(actor, PrismActor::Owner);
    if operation == RoomOperation::RunStatus {
        if object.get("includeTree") == Some(&Value::Bool(true)) {
            match prism::native_tree(&scope, optional_str(object, "cursor")) {
                Ok(tree) => {
                    run.status["nativeTree"] = tree;
                }
                Err(err) if err.to_string() == "prism_context_budget" => {
                    run.status["nativeTree"] = json!({
                        "coverage": "truncated",
                        "truncated": true,
                        "budgetExceeded": true,
                        "nodes": [],
                    });
                }
                Err(err) => return Err(err),
            }
        }
        if let Some(hub) = runtime.and_then(|rt| rt.event_hub()) {
            let max_progress = object
                .get("maxProgressEvents")
                .and_then(Value::as_u64)
                .map(|v| (v as usize).clamp(1, 256))
                .unwrap_or(64);
            let (total_progress, truncated_progress, progress_window) =
                hub.progress_events_for_run(room, id, max_progress);
            run.status["progressEvents"] = json!(progress_window);
            run.status["totalProgressEvents"] = json!(total_progress);
            run.status["truncatedProgressEvents"] = json!(truncated_progress);
        }
        if let Some(live) = &live_snapshot
            && !live.partial_output.is_empty()
        {
            run.status["partialOutputBytes"] = json!(live.partial_output.len());
        }
        if run.can_read_private {
            let pending = approvals_for(actor, room, &run.receipt.seat_id, id);
            if !pending.is_empty() {
                run.status["state"] = json!("waiting-approval");
                run.status["pendingApprovals"] = json!(pending);
            }
            if let Some(live) = &live_snapshot
                && !live.decisions.is_empty()
            {
                run.status["approvalDecisions"] = json!(live.decisions);
            }
        }
        return Ok(run.status);
    }
    ensure!(
        !matches!(
            actor,
            PrismActor::Member {
                lineage_digest: Some(_),
                ..
            }
        ),
        "prism_scope_denied"
    );
    ensure!(
        scope.window.is_some() || !object.contains_key("nodeId"),
        "prism_scope_denied"
    );
    match operation {
        RoomOperation::ContextSearch => prism::search(&scope, object),
        RoomOperation::ContextSlice => prism::slice(&scope, object),
        _ => Err(anyhow!("invalid_request")),
    }
}

struct Prepared {
    writer: Option<layers::Writer>,
    store: ConversationStore,
    start: PrismStart,
    args: Map<String, Value>,
    sandbox: Option<sandbox::Sandbox>,
    assembled_prompt: String,
    read_only_mode: Option<&'static str>,
    display_label: String,
    lineage: String,
    actor_is_owner: bool,
    hub: Option<Arc<super::events::PrismEventHub>>,
}

const DEFAULT_CALL_BUDGET: u32 = 32;

fn root_call_budget(store: &ConversationStore) -> Result<u32> {
    use lico_foundation::platform::file_security::read_existing_private_text_bounded;

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Config {
        prism: PrismConfig,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct PrismConfig {
        call_budget: std::num::NonZeroU32,
    }

    let Some(root) = store.portable_root() else {
        return Ok(DEFAULT_CALL_BUDGET);
    };
    let path = root.join("client-state/prism.json");
    let Some(text) = read_existing_private_text_bounded(&path, 4096)
        .map_err(|_| anyhow!("prism_budget_exhausted"))?
    else {
        return Ok(DEFAULT_CALL_BUDGET);
    };
    let config: Config =
        serde_json::from_str(&text).map_err(|_| anyhow!("prism_budget_exhausted"))?;
    Ok(config.prism.call_budget.get())
}

fn attach_handoff(mut result: Value, start: &PrismStart) -> Value {
    if let Some(handoff) = &start.handoff {
        if let Some(terminal) = result.get("eventId") {
            result["resultEventId"] = terminal.clone();
        }
        result["eventId"] = json!(handoff.event_id);
        result["taskId"] = json!(handoff.task_id);
        if !handoff.collisions.is_empty() {
            result["collisions"] = json!(handoff.collisions);
        }
    }
    result
}

pub(super) fn summon(
    store: &ConversationStore,
    object: &Map<String, Value>,
    actor: &PrismActor,
    runtime: Option<&Arc<dyn PrismRuntime>>,
    linked: Option<PrismHandoff>,
    send: impl FnOnce(&Value) -> Result<Value, crate::platform::runtime_adapters::RuntimeAdapterError>,
) -> Result<Value> {
    let delegated = matches!(
        actor,
        PrismActor::Member {
            lineage_digest: Some(_),
            ..
        }
    );
    let mode = optional_str(object, "mode").unwrap_or(if delegated { "async" } else { "await" });
    let asynchronous = mode == "async";
    let profile = optional_str(object, "verifyProfile");
    ensure!(
        runtime.is_some() || (!asynchronous && profile.is_none()),
        "persistent_conversation_transport_required"
    );
    if delegated {
        ensure!(
            asynchronous,
            "prism_scope_denied: delegated summon requires mode \"async\" (omit mode to default to async)"
        );
        if let Some(explicit_ro) = object.get("readOnly").and_then(Value::as_bool) {
            ensure!(
                explicit_ro,
                "prism_scope_denied: delegated summon requires readOnly true (omit readOnly to default to true)"
            );
        }
        let forbidden: Vec<&str> = [
            "sourceEventIds",
            "scope",
            "verifyProfile",
            "permissionMode",
            "workingDirectory",
            "sandboxId",
            "notifyAssistant",
        ]
        .into_iter()
        .filter(|k| object.contains_key(*k))
        .collect();
        ensure!(
            forbidden.is_empty(),
            "prism_scope_denied: delegated summon forbids field(s): {}",
            forbidden.join(", ")
        );
    }
    ensure!(
        profile.is_none() || object.contains_key("sandboxId"),
        "prism_contract_unavailable"
    );
    if let Some(refs) = object.get("contextRefs").and_then(Value::as_array)
        && !refs.is_empty()
    {
        prism::validate_unmapped_refs(object).map_err(|_| {
            anyhow!(
                "prism_scope_denied: non-empty contextRefs cannot be verified in summon without an authorized read scope; omit contextRefs or use sourceEventIds for room events"
            )
        })?;
    } else {
        prism::validate_unmapped_refs(object)?;
    }
    let conversation_id = required_str(object, "conversationId")?;
    let scope = object
        .get("scope")
        .and_then(Value::as_array)
        .filter(|paths| !paths.is_empty() && !object.contains_key("sourceEventIds"));
    // Serialize scoped request replay through admission, never through execution.
    let guard =
        if object.contains_key("requestId") || object.get("readOnly") != Some(&Value::Bool(true)) {
            let file = lico_foundation::platform::file_security::open_private_lock_file(
                &store.db_path().with_extension("handoff.lock"),
            )?;
            file.lock()?;
            Some(file)
        } else {
            None
        };
    let hash = request_hash(object);
    let request_id = optional_str(object, "requestId");
    if let Some(key) = request_id
        && let Some(previous) = store.prism_request(conversation_id, actor, key, &hash)?
    {
        return Ok(attach_handoff(
            serde_json::to_value(&previous.receipt)?,
            &previous,
        ));
    }

    let agent_id = required_str(object, "agentId")?;
    let prompt = required_str(object, "prompt")?;
    let raw_model = optional_str(object, "model");
    let model_owned = raw_model.map(|m| normalize_model_alias(agent_id, m));
    let model = model_owned.as_deref();
    let reasoning_effort = optional_str(object, "reasoningEffort");

    let posture = SummonPosture::parse(optional_str(object, "posture"))?;
    let sandbox_id = optional_str(object, "sandboxId");
    let read_only = object
        .get("readOnly")
        .and_then(Value::as_bool)
        .unwrap_or(delegated);
    let dry_run = object
        .get("dryRun")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if posture == SummonPosture::Workcard && !dry_run {
        let task_fp = digest(prompt);
        let admit = store.governance()?.check_boundary_admission(
            BoundaryKind::Workcard,
            conversation_id,
            agent_id,
            &task_fp,
            Some(conversation_id),
        )?;
        if admit.refused() {
            let code = match admit.primary_rejection_code() {
                Some(lico_conversation::governance::codes::IDLE_SPIN_EXCEEDED) => {
                    "prism_aor_idle_spin_exceeded"
                }
                _ => "prism_aor_retry_circuit_open",
            };
            return Err(anyhow!(code));
        }
    }

    let read_only_mode = read_only.then_some(if agent_id.eq_ignore_ascii_case("codex") {
        "native"
    } else {
        "advisory"
    });
    let sandbox = sandbox_id
        .map(|_| sandbox::for_summon(object))
        .transpose()?;
    let bound = store.conversation_primary_working_directory(conversation_id);
    let effective_cwd = sandbox
        .as_ref()
        .map(|manifest| manifest.working_directory.as_str())
        .or_else(|| optional_str(object, "workingDirectory"))
        .or(bound.as_deref());
    if effective_cwd.is_some_and(|cwd| !std::path::Path::new(cwd).is_absolute()) {
        return Err(anyhow!("invalid_working_directory"));
    }
    let display_label = optional_str(object, "displayName")
        .map(str::to_owned)
        .unwrap_or_else(|| default_display_name(agent_id));

    let permission_mode = optional_str(object, "permissionMode");
    let has_external_caller = object.contains_key("callerAgentId")
        || object.contains_key("callerSessionId")
        || object.contains_key("callerConversationId");
    let notify_assistant = match actor {
        PrismActor::Owner => object
            .get("notifyAssistant")
            .and_then(Value::as_bool)
            .unwrap_or(!has_external_caller),
        PrismActor::Member { .. } => true,
    };
    // Delegation charges the stored root allowance transactionally, even if
    // the local policy has since changed or become unreadable.
    let budget = if delegated {
        0
    } else {
        root_call_budget(store)?
    };
    let mut source_event_ids: Vec<String> = object
        .get("sourceEventIds")
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()
        .map_err(|_| anyhow!("invalid_request"))?
        .unwrap_or_default();
    let mut paths: Vec<String> = object
        .get("scope")
        .map(|s| serde_json::from_value(s.clone()))
        .transpose()?
        .unwrap_or_default();
    let writable =
        !read_only && !dry_run && (posture == SummonPosture::Workcard || !paths.is_empty());
    if paths.is_empty() {
        paths.push(".".into());
    }
    let writer = if writable && sandbox.is_none() {
        effective_cwd
            .map(|cwd| layers::Writer::plan(store, cwd, &paths))
            .transpose()?
            .flatten()
    } else {
        None
    };
    let isolated = writer.as_ref().is_some_and(|w| w.isolated);
    let handoff = if linked.is_some() {
        linked
    } else if let Some(paths) = scope.filter(|_| writable) {
        use lico_conversation::room_verbs::{SayParams, room_say};
        let result = room_say(
            store,
            &SayParams {
                room: Some(conversation_id.into()),
                agent: Some(agent_id.into()),
                message: Some(prompt.into()),
                scope: paths
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect(),
                author_membership_id: match actor {
                    PrismActor::Owner => None,
                    PrismActor::Member { membership, .. } => Some(membership.clone()),
                },
                ..Default::default()
            },
        )?;
        if let Some(hub) = runtime.and_then(|rt| rt.event_hub()) {
            hub.notify_durable_event(conversation_id);
        }
        source_event_ids.push(result.event_id.clone());
        Some(PrismHandoff {
            event_id: result.event_id,
            task_id: result.task_id.ok_or_else(|| anyhow!("invalid_request"))?,
            collisions: result.collisions,
        })
    } else {
        None
    };
    let assembled_prompt =
        assemble_context_packet(store, conversation_id, &source_event_ids, prompt);
    if assembled_prompt.is_err()
        && let Some(link) = &handoff
    {
        store.release_write_scope(conversation_id, &link.task_id)?;
    }
    let assembled_prompt = assembled_prompt?;
    let assembled_prompt = if read_only_mode == Some("advisory") {
        format!("{READ_ONLY_BOUNDARY}\n\n{assembled_prompt}")
    } else {
        assembled_prompt
    };
    let mut notice = json!({
        "kind":"dynamic-room.summon",
        "agentId":agent_id,
        "displayName":display_label,
        "model":model,
        "posture":posture.as_str(),
        "sandboxId":sandbox_id,
        "sourceEventIds":source_event_ids
    });
    if let Some(effort) = reasoning_effort.filter(|s| !s.trim().is_empty()) {
        notice["reasoningEffort"] = json!(effort);
    }
    if let Some(perm) = permission_mode.filter(|s| !s.trim().is_empty()) {
        notice["permissionMode"] = json!(perm);
    }
    let invitation = (posture != SummonPosture::Backstage).then(|| {
        let action = if posture == SummonPosture::Speech {
            "speak"
        } else {
            "work on a task"
        };
        format!("The assistant invited {display_label} to {action}.")
    });
    let lineage = uuid::Uuid::new_v4().simple().to_string();
    let admission = store.admit_prism_run(&PrismAdmission {
        room: conversation_id,
        actor,
        principal: principal(agent_id, &display_label),
        request_id,
        request_hash: &hash,
        mode,
        dry_run,
        posture: posture.as_str(),
        sandbox: sandbox_id,
        source_ids: &source_event_ids,
        handoff: handoff.as_ref(),
        budget,
        session_policy: if dry_run || read_only || isolated || sandbox_id.is_some() {
            PrismSessionPolicy::Isolated
        } else {
            match object.get("freshSession").and_then(Value::as_bool) {
                Some(true) => PrismSessionPolicy::Fresh,
                Some(false) => PrismSessionPolicy::RequireBinding,
                None => PrismSessionPolicy::Automatic { cwd: effective_cwd },
            }
        },
        lineage_digest: &digest(&lineage),
        notice,
        invitation,
        contract: json!({
            "repoRoot":writer.as_ref().map(|w|&w.root),
            "writeScope":writable.then(||writer.as_ref().map_or(&paths,|w|&w.paths)),
            "verifyProfile": profile,
            "allowBlocker": object.get("allowBlocker"),
            "model": model,
            "reasoningEffort": reasoning_effort,
            "permissionMode": permission_mode,
            "notifyAssistant": notify_assistant,
        }),
        capabilities: run_capabilities(agent_id, profile.is_some()),
    });
    if admission.is_err()
        && let Some(link) = &handoff
    {
        store.release_write_scope(conversation_id, &link.task_id)?;
    }
    let start = admission?;
    let receipt = attach_handoff(serde_json::to_value(&start.receipt)?, &start);
    if start.reused {
        return Ok(receipt);
    }
    if writable && (handoff.is_none() || !object.contains_key("scope")) {
        let claim = lico_conversation::store::WriteScopeClaim {
            task_id: handoff
                .as_ref()
                .map_or_else(|| start.receipt.run_id.clone(), |link| link.task_id.clone()),
            owner: agent_id.into(),
            scope: paths,
            deliverable: prompt.into(),
            parent_id: None,
            claimed_at_ms: now_unix_ms(),
        };
        if let Err(error) = store.claim_write_scope(conversation_id, claim, false) {
            store.fail_prism_run(&start.receipt.run_id, "write_scope_unavailable")?;
            return Err(error);
        }
    }
    drop(guard);
    let hub = runtime.and_then(|rt| rt.event_hub().cloned());
    if let Some(ref h) = hub {
        h.notify_durable_event(conversation_id);
        h.register_run(
            conversation_id,
            &start.receipt.run_id,
            agent_id,
            model,
            reasoning_effort,
            "queued",
            "run admitted",
        );
    }
    let mut args = object.clone();
    if let Some(cwd) = effective_cwd {
        args.insert("workingDirectory".into(), json!(cwd));
    }
    args.insert("readOnly".into(), json!(read_only));
    let prepared = Prepared {
        writer,
        store: store.clone(),
        start: start.clone(),
        args,
        sandbox,
        assembled_prompt,
        lineage,
        read_only_mode,
        display_label,
        actor_is_owner: matches!(actor, PrismActor::Owner),
        hub: hub.clone(),
    };
    if !asynchronous {
        let result = drive(prepared, send);
        if result.is_err() {
            store.fail_prism_run(&start.receipt.run_id, "summon_dispatch_rejected")?;
            if let Some(ref h) = hub {
                h.transition_run(
                    conversation_id,
                    &start.receipt.run_id,
                    agent_id,
                    model,
                    "failed",
                    "failed",
                    "summon_dispatch_rejected",
                );
            }
        }
        let mut result = result?;
        result["seatId"] = json!(start.receipt.seat_id);
        result["sessionHandle"] = json!(start.receipt.session_id);
        return Ok(attach_handoff(result, &start));
    }
    let runtime = runtime.ok_or_else(|| anyhow!("persistent_conversation_transport_required"))?;
    let host = runtime.clone();
    let room = conversation_id.to_owned();
    let worker_store = store.clone();
    let worker = start.clone();
    let worker_hub = hub.clone();
    let worker_agent = agent_id.to_owned();
    let worker_model = model.map(str::to_owned);
    let submitted = runtime.submit(Box::new(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drive(prepared, |params| host.send(params))
        }));
        if !matches!(result, Ok(Ok(_))) {
            if let Err(error) =
                worker_store.fail_prism_run(&worker.receipt.run_id, "summon_dispatch_rejected")
            {
                log::error!("Prism settlement failed: {error}");
            }
            if let Some(ref h) = worker_hub {
                h.transition_run(
                    &room,
                    &worker.receipt.run_id,
                    &worker_agent,
                    worker_model.as_deref(),
                    "failed",
                    "failed",
                    "summon_dispatch_rejected",
                );
            }
        }
        if !dry_run && notify_assistant && !worker.assistant_id.is_empty() {
            host.kick(&room, &worker.assistant_id);
        }
    }));
    if submitted.is_err() {
        store.fail_prism_run(&start.receipt.run_id, "summon_dispatch_rejected")?;
        if let Some(ref h) = hub {
            h.transition_run(
                conversation_id,
                &start.receipt.run_id,
                agent_id,
                model,
                "failed",
                "failed",
                "summon_dispatch_rejected",
            );
        }
        if !dry_run && notify_assistant && !start.assistant_id.is_empty() {
            runtime.kick(conversation_id, &start.assistant_id);
        }
        return Err(anyhow!("persistent_conversation_transport_required"));
    }
    Ok(receipt)
}

fn wake_context(store: &ConversationStore, room: &str, agent: &str) -> Result<String> {
    fn clip(s: &str, n: usize) -> &str {
        s.get(..s.floor_char_boundary(n)).unwrap_or_default()
    }
    let ctx = store.compose_agent_wake_context(room, Some(&format!("agent:{agent}")), 8)?;
    let mut out = String::from("<lico-wake>\n");
    if let Some(board) = ctx.blackboard {
        out.push_str(&format!(
            "Board: {}\n",
            clip(&board.rendered_content()?, 360)
        ));
    }
    if let Some(telos) = ctx.telos_anchor {
        out.push_str(&format!(
            "Objective: {}\nOpen: {}\n",
            clip(&telos.goal_hint, 190),
            clip(&telos.unsatisfied_conditions.join(", "), 120)
        ));
    }
    let scopes = ctx
        .active_write_scopes
        .iter()
        .map(|c| format!("{} {}", c.owner, c.scope.join(",")))
        .collect::<Vec<_>>()
        .join(" | ");
    out.push_str(&format!("Scopes: {}\n", clip(&scopes, 240)));
    for entry in ctx.recent_entries.iter().rev() {
        let line = format!(
            "{} {}\n",
            clip(&entry.summary, 100),
            entry.blob_handles.first().map_or("", String::as_str)
        );
        if out.len() + line.len() > 1480 {
            break;
        }
        out.push_str(&line);
    }
    out.push_str("</lico-wake>\n\n");
    Ok(out)
}

fn drive(
    prepared: Prepared,
    send: impl FnOnce(&Value) -> Result<Value, crate::platform::runtime_adapters::RuntimeAdapterError>,
) -> Result<Value> {
    let Prepared {
        writer,
        store,
        start,
        args,
        mut sandbox,
        assembled_prompt,
        lineage,
        read_only_mode,
        display_label,
        actor_is_owner,
        hub,
    } = prepared;
    let object = &args;
    let summon_id = &start.receipt.run_id;
    let membership_id = &start.receipt.seat_id;
    ensure!(
        store.transition_prism(summon_id, "queued", "running")?,
        "prism_scope_denied"
    );
    let conversation_id = required_str(object, "conversationId")?;
    let agent_id = required_str(object, "agentId")?;

    let model_owned = optional_str(object, "model").map(|m| normalize_model_alias(agent_id, m));
    let model = model_owned.as_deref();
    if let Some(ref h) = hub {
        h.transition_run(
            conversation_id,
            summon_id,
            agent_id,
            model,
            "running",
            "running",
            "run started",
        );
    }
    let reasoning_effort = optional_str(object, "reasoningEffort");
    let posture = SummonPosture::parse(optional_str(object, "posture"))?;
    let sandbox_id = optional_str(object, "sandboxId");
    let read_only = object
        .get("readOnly")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let dry_run = object
        .get("dryRun")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let effective_cwd = sandbox
        .as_ref()
        .map(|manifest| manifest.working_directory.as_str())
        .or_else(|| optional_str(object, "workingDirectory"));

    let layer = writer.map(|w| w.begin(&store, summon_id)).transpose()?;
    let mut prior_session_id = start
        .prior
        .as_ref()
        .filter(|prior| {
            object.get("freshSession") != Some(&Value::Bool(true))
                && prior.cwd.as_deref() == effective_cwd
        })
        .and_then(|prior| prior.session.clone())
        .filter(|id| !id.is_empty());
    if let (Some(native), Some(model)) = (prior_session_id.as_deref(), model)
        && store.prism_model_changed(conversation_id, membership_id, native, model)?
    {
        prior_session_id = None;
    }
    let pre_run_watermark = prior_session_id
        .as_deref()
        .and_then(|sid| lico_a4aa_bridge::prism_artifacts::probe_watermark(agent_id, sid))
        .unwrap_or(0);
    if let (Some(h), Some(sid)) = (&hub, prior_session_id.as_deref()) {
        h.bind_run_session_watermark(conversation_id, summon_id, agent_id, sid, pre_run_watermark);
    }
    let board_rev_before = store
        .room_blackboard(conversation_id)
        .map(|b| b.revision)
        .unwrap_or(0);
    let triad_before = store
        .governance()
        .ok()
        .and_then(|g| g.get_triad(conversation_id).ok().flatten());
    use crate::domain::assistant_continuity::rotation;
    let mut delivery = None;
    let mut usage = lico_conversation::store::rotation::Usage::default();
    let mut native_turn = None;
    let mut escalation = None;
    let (ok, output_text, returned_session_id, failure) = if dry_run {
        (
            true,
            format!(
                "[dry-run:{}:{posture_str}] received {} bytes",
                agent_id,
                assembled_prompt.len(),
                posture_str = posture.as_str()
            ),
            None,
            None,
        )
    } else {
        let mut params = json!({
            "agent": agent_id,
            "agentId": agent_id,
            "text": assembled_prompt,
        });
        if let Some(m) = model {
            params["model"] = json!(m);
        }
        if let Some(effort) = reasoning_effort {
            params["reasoningEffort"] = json!(effort);
        }
        if let Some(source_id) = optional_str(object, "sourceId") {
            params["sourceId"] = json!(source_id);
        }
        if let Some(cwd) = effective_cwd {
            params["workingDirectory"] = json!(cwd);
            params["cwd"] = json!(cwd);
        }
        if let Some(sid) = prior_session_id.as_deref().filter(|s| !s.is_empty()) {
            params["sessionId"] = json!(sid);
        }
        let governed = object.get("mode").is_some_and(|v| v == "async")
            || object.contains_key("verifyProfile");
        if governed {
            let mut policy = object.clone();
            if read_only {
                policy.insert("permissionMode".into(), json!("plan"));
            } else if !actor_is_owner || !policy.contains_key("permissionMode") {
                policy.insert("permissionMode".into(), json!("ask"));
            }
            apply_turn_policy(&mut params, agent_id, &policy, read_only);
            params["prismGoverned"] = json!(true);
        } else {
            apply_turn_policy(&mut params, agent_id, object, read_only);
        }
        params["prismRunId"] = json!(summon_id);
        params["conversationId"] = json!(conversation_id);
        params["membershipId"] = json!(membership_id);
        params["prismRunLineage"] = json!(lineage);
        let owner_turn_grant = optional_str(object, "permissionMode").filter(|mode| {
            actor_is_owner
                && !read_only
                && matches!(
                    *mode,
                    "auto"
                        | "autonomous"
                        | "workspace-write"
                        | "accept-edits"
                        | "smart"
                        | "bypass"
                        | "bypassPermissions"
                        | "full-auto"
                        | "danger-full-access"
                        | "dangerous"
                )
        });
        delivery = rotation::prepare(
            &store,
            conversation_id,
            membership_id,
            agent_id,
            &mut params,
        );
        if params["sessionId"].as_str().is_none() {
            let wake = wake_context(&store, conversation_id, agent_id)?;
            let text = params["text"].as_str().unwrap_or_default();
            let split = text
                .find("</lico-state-card>\n\n")
                .map_or(0, |n| n + "</lico-state-card>\n\n".len());
            let (head, body) = text.split_at(split);
            params["text"] = json!(format!("{head}{wake}{body}"));
        }
        params["readOnly"] = json!(read_only);
        if let Some(turn) = &layer {
            turn.configure(&mut params);
        }
        let response = if governed {
            approval::with_run(
                summon_id,
                conversation_id,
                membership_id,
                agent_id,
                owner_turn_grant,
                hub.clone(),
                || send(&params),
            )
        } else {
            send(&params)
        };
        match response {
            Ok(response) => {
                rotation::observe(&mut usage, &response);
                rotation::observe(&mut usage, &response["continuityUsage"]);
                native_turn = response["turnId"].as_str().map(str::to_owned);
                escalation = specialist_escalation(agent_id, &response);
                let turn_ok = response.get("ok").and_then(Value::as_bool).unwrap_or(false);
                let text = response
                    .get("output")
                    .or_else(|| response.get("reply"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let next_sid = response
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .or_else(|| response.pointer("/error/sessionId").and_then(Value::as_str))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let text = if escalation.is_some()
                    && serde_json::from_str::<Value>(&text)
                        .ok()
                        .is_some_and(|value| value.get("escalation").is_some())
                {
                    escalation
                        .as_ref()
                        .and_then(|value| value["reason"].as_str())
                        .unwrap_or_default()
                        .to_owned()
                } else {
                    text
                };
                let failure = (!turn_ok).then(|| summon_failure_from_response(&response));
                (turn_ok, text, next_sid, failure)
            }
            Err(_) => (
                false,
                String::new(),
                None,
                Some(json!({
                    "code": "summon_dispatch_rejected",
                    "stage": "room/summon/dispatch",
                    "message": "The specialist could not be started.",
                })),
            ),
        }
    };

    let profile = object.contains_key("verifyProfile");
    let blocked = profile
        && object.get("allowBlocker") == Some(&Value::Bool(true))
        && store
            .room_blackboard(conversation_id)?
            .sections
            .iter()
            .any(|s| {
                s.key == format!("run:{summon_id}")
                    && s.content
                        .as_deref()
                        .is_some_and(|s| s.trim().starts_with("BLOCKER:"))
            });
    if blocked && escalation.is_none() {
        escalation = Some(
            json!({"kind":"blocked","specialist":agent_id,"reason":"The specialist reported a residual blocker.","requestedScope":null}),
        );
    }
    let verify = profile && ok && !dry_run && escalation.is_none();
    if verify {
        if !store.transition_prism(summon_id, "running", "verifying")? {
            return Ok(json!({
                "ok": false,
                "cancelled": true,
                "conversationId": conversation_id,
                "runId": summon_id,
                "state": "cancelled",
                "failureCode": "prism_run_cancelled",
            }));
        }
        if let Some(ref h) = hub {
            h.transition_run(
                conversation_id,
                summon_id,
                agent_id,
                model,
                "verifying",
                "verifying",
                "verifying sandbox",
            );
        }
    }
    let inspection = sandbox
        .as_mut()
        .map(|s| {
            if verify {
                sandbox::verify_stop(s)
            } else {
                sandbox::inspect_lease(s)
            }
        })
        .transpose();
    let (sandbox_inspection, failure) = match inspection {
        Ok(value) => (value, failure),
        Err(_) => (
            None,
            failure.or_else(|| Some(json!({"code":if verify{"sandbox_verify_required"}else{"sandbox_inspection_failed"}}))),
        ),
    };
    let escalation = escalation.or_else(|| scope_escalation(agent_id, sandbox_inspection.as_ref()));
    let ok = ok && failure.is_none() && escalation.is_none();
    let isolation = if let Some(turn) = layer {
        let active = store
            .prism_run(conversation_id, summon_id, &PrismActor::Owner)?
            .is_some_and(|run| {
                matches!(run.status["state"].as_str(), Some("running" | "verifying"))
            });
        Some(turn.finish(&store, ok && active)?)
    } else {
        read_only.then(|| json!({"tier":0}))
    };
    let changed = sandbox_inspection.as_ref().map(|v| &v["changedFiles"]);
    let stat = sandbox_inspection.as_ref().map(|v| &v["diffStat"]);
    if verify
        && let Some(profile_id) = optional_str(object, "verifyProfile")
        && let Ok(gov) = store.governance()
    {
        let head_sha = sandbox
            .as_ref()
            .and_then(|s| s.verified_tree.as_deref().filter(|t| !t.is_empty()))
            .or_else(|| sandbox.as_ref().map(|s| s.baseline_commit.as_str()))
            .unwrap_or("0000000");
        let _ = gov.record_verification(
            conversation_id,
            &format!("prism-verify-profile:{profile_id}"),
            head_sha,
            if ok { "pass" } else { "fail" },
            Some(conversation_id),
        );
    }
    let aor_eval = if posture == SummonPosture::Workcard && !dry_run {
        let board_rev_after = store
            .room_blackboard(conversation_id)
            .map(|b| b.revision)
            .unwrap_or(0);
        let triad_after = store
            .governance()
            .ok()
            .and_then(|g| g.get_triad(conversation_id).ok().flatten());
        let has_diff = changed
            .and_then(Value::as_array)
            .is_some_and(|files| !files.is_empty());
        let made_progress = ok
            && (!output_text.trim().is_empty()
                || has_diff
                || board_rev_after != board_rev_before
                || triad_after != triad_before
                || escalation.is_some());
        let prompt_fp = digest(optional_str(object, "prompt").unwrap_or_default());
        store.governance().ok().and_then(|gov| {
            gov.observe_boundary_step(&BoundaryStepReport {
                boundary: BoundaryKind::Workcard,
                scope_id: conversation_id.to_owned(),
                target_id: agent_id.to_owned(),
                task_fingerprint: prompt_fp,
                succeeded: ok,
                made_progress,
                failure_code: failure
                    .as_ref()
                    .and_then(|f| f["code"].as_str())
                    .map(str::to_owned),
                trace_id: Some(conversation_id.to_owned()),
                ts_ms: lico_conversation::governance::aor_now_ms(),
            })
            .ok()
        })
    } else {
        None
    };
    let hub_live = hub.as_ref().and_then(|h| h.live_run(summon_id));
    let preserved_partial = hub_live
        .as_ref()
        .map(|s| s.partial_output.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let output_text = if output_text.trim().is_empty()
        && !ok
        && let Some(ref partial) = preserved_partial
    {
        partial.clone()
    } else {
        output_text
    };
    let native_turn = native_turn.or_else(|| {
        hub_live
            .as_ref()
            .and_then(|s| s.native_turn_id.clone())
            .filter(|s| !s.trim().is_empty())
    });
    let returned_session_id = returned_session_id.or_else(|| {
        hub_live
            .as_ref()
            .and_then(|s| s.native_session_id.clone())
            .filter(|s| !s.trim().is_empty())
    });
    let prior_session_id =
        prior_session_id.filter(|_| !delivery.as_ref().is_some_and(|d| d.rotates()));
    let settled_session = returned_session_id
        .as_deref()
        .or(prior_session_id.as_deref());
    let observed_facts = settled_session.and_then(|sid| {
        lico_a4aa_bridge::prism_artifacts::inspect_native_session_facts(
            agent_id,
            sid,
            native_turn.as_deref(),
        )
    });
    let effective_model =
        model.or_else(|| observed_facts.as_ref().and_then(|f| f.model.as_deref()));
    let effective_effort = reasoning_effort.or_else(|| {
        observed_facts
            .as_ref()
            .and_then(|f| f.reasoning_effort.as_deref())
    });
    let permission_mode = optional_str(object, "permissionMode");
    let mut turn_meta = json!({
        "kind": "dynamic-room.specialist-turn",
        "summonId": summon_id,
        "runId":summon_id,
        "agentId": agent_id,
        "displayName": display_label,
        "membershipId": membership_id,
        "model": effective_model,
        "posture": posture.as_str(),
        "sandboxId": sandbox_id,
        "ok": ok,
        "failure": failure,
        "escalation": escalation,
        "changedFiles":changed.cloned().unwrap_or_else(||json!([])),
        "diffStat":stat.and_then(Value::as_str).unwrap_or_default(),
    });
    if let Some(receipt) = &isolation {
        turn_meta["isolation"] = receipt.clone();
    }
    if let Some(effort) = effective_effort.filter(|s| !s.trim().is_empty()) {
        turn_meta["reasoningEffort"] = json!(effort);
    }
    if let Some(perm) = permission_mode.filter(|s| !s.trim().is_empty()) {
        turn_meta["permissionMode"] = json!(perm);
    }
    if let Some(eval) = aor_eval.as_ref() {
        turn_meta["aorVerdict"] = json!(eval.verdict);
        if let Some(code) = eval.primary_rejection_code() {
            turn_meta["aorRejectionCode"] = json!(code);
        }
    }

    if let Some(mode) = read_only_mode {
        turn_meta["readOnlyMode"] = json!(mode);
    }
    if !ok && let Some(ref partial) = preserved_partial {
        turn_meta["partialOutput"] = json!(partial);
        turn_meta["partialOutputPreserved"] = json!(true);
    }
    let mut parts = vec![part(EventPartKind::Metadata, turn_meta.to_string())];
    if posture != SummonPosture::Backstage {
        let visible_text = if output_text.trim().is_empty() {
            if ok {
                format!("{display_label} completed the task.")
            } else {
                format!("{display_label} could not complete the task.")
            }
        } else if !ok && preserved_partial.is_some() {
            format!(
                "{output_text}\n\n[Run stopped before completion; partial streamed output preserved.]"
            )
        } else {
            output_text.clone()
        };
        parts.push(part(EventPartKind::Text, visible_text));
        if let Some(failure) = failure.as_ref() {
            let mut diag = failure.clone();
            if let Some(ref partial) = preserved_partial
                && let Some(obj) = diag.as_object_mut()
            {
                obj.insert("partialOutputBytes".to_owned(), json!(partial.len()));
            }
            parts.push(part(EventPartKind::Diagnostic, diag.to_string()));
        }
    }

    let state = if ok {
        "completed"
    } else if escalation.is_some() {
        "escalated"
    } else {
        "failed"
    };
    let private = (posture == SummonPosture::Backstage).then(|| {
        let mut scrubbed = prism::scrub_output(
            &output_text,
            returned_session_id
                .as_deref()
                .or(prior_session_id.as_deref()),
            native_turn.as_deref(),
        );
        scrubbed.truncate(scrubbed.floor_char_boundary(32768));
        scrubbed
    });
    let settled_context_window = settled_session
        .and_then(|sid| {
            let start_pos = if prior_session_id.as_deref() == Some(sid) {
                pre_run_watermark
            } else {
                0
            };
            let turn_ref = native_turn.as_deref().unwrap_or(summon_id);
            lico_a4aa_bridge::prism_artifacts::capture_window(agent_id, sid, turn_ref, start_pos)
        })
        .map(|w| {
            json!({
                "start": w.start,
                "end": w.end,
                "revision": w.revision,
            })
            .to_string()
        });
    let Some(event_id) = store.settle_prism_run(&PrismTerminal {
        run_id: summon_id,
        state,
        failure_code: failure.as_ref().and_then(|v| v["code"].as_str()),
        parts: &parts,
        private_result: private.as_deref(),
        session: settled_session,
        turn: native_turn.as_deref(),
        context_window: settled_context_window.as_deref(),
        rotate: start
            .prior
            .as_ref()
            .map(|prior| (prior, optional_str(object, "workingDirectory"))),
    })?
    else {
        return Ok(json!({
            "ok": false,
            "cancelled": true,
            "conversationId": conversation_id,
            "runId": summon_id,
            "state": "cancelled",
            "failureCode": "prism_run_cancelled",
        }));
    };
    if let Some(ref h) = hub {
        let summary = failure
            .as_ref()
            .and_then(|v| v["code"].as_str())
            .unwrap_or(state);
        h.transition_run(
            conversation_id,
            summon_id,
            agent_id,
            model,
            state,
            state,
            summary,
        );
    }
    if ok && let (Some(plan), Some(native)) = (delivery, settled_session) {
        rotation::settle(&store, &plan, native, &event_id, &usage);
    }
    Ok(json!({
        "ok": ok,
        "conversationId": conversation_id,
        "membershipId": membership_id,
        "agentId": agent_id,
        "model": model,
        "posture": posture.as_str(),
        "eventId": event_id,
        "readOnlyMode":read_only_mode,
        "summonId": summon_id,"runId":summon_id,
        "output": output_text,
        "failure": failure,
        "escalation": escalation,
        "sessionId": returned_session_id.or(prior_session_id),
        "sandbox": sandbox_inspection,
        "isolation":isolation,
    }))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::client_conversation::{ConversationService, MembershipAccess};
    use std::sync::{Condvar, Mutex, mpsc};
    use std::time::Duration;

    fn fixture() -> (ConversationService, String, String) {
        fixture_with_store(ConversationStore::open_in_memory().unwrap())
    }

    fn fixture_with_store(store: ConversationStore) -> (ConversationService, String, String) {
        let room = store
            .create_conversation_with_members(
                "Room",
                Principal {
                    id: "human:local".into(),
                    kind: PrincipalKind::Human,
                    display_name: "Owner".into(),
                    agent_id: None,
                    created_at_unix_ms: 0,
                },
                &[(
                    principal("assistant", "Assistant"),
                    MembershipAccess::Member,
                )],
            )
            .unwrap();
        let member = |kind| {
            room.memberships
                .iter()
                .find(|m| m.principal.kind == kind)
                .unwrap()
                .id
                .clone()
        };
        let assistant = member(PrincipalKind::Agent);
        store
            .set_conversation_assistant(
                &room.id,
                &member(PrincipalKind::Human),
                room.revision,
                Some(&assistant),
            )
            .unwrap();
        (ConversationService::from_store(store), room.id, assistant)
    }

    #[test]
    fn automatic_layers_publish_only_clean_scoped_changes_and_release_every_claim() {
        use std::{fs, path::Path};
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().canonicalize().unwrap();
        fs::create_dir_all(repo.join(".git/objects")).unwrap();
        for dir in [
            "src",
            "src/old",
            "target",
            "node_modules",
            "build",
            ".dart_tool",
        ] {
            fs::create_dir(repo.join(dir)).unwrap();
            fs::write(repo.join(dir).join("seed"), "seed").unwrap();
        }
        let (service, room, _) = fixture();
        let store = service.store();
        let home = store
            .db_path()
            .parent()
            .unwrap()
            .join("client-state/orditela");
        let request = json!({"conversationId":room,"agentId":"codex","prompt":"review","workingDirectory":repo,"readOnly":true});
        let result = summon_with(store, request.as_object().unwrap(), |params| {
            assert_eq!(params["cwd"], json!(repo));
            assert_eq!(params["readOnly"], true);
            assert!(store.list_write_scopes(&room).unwrap().is_empty());
            Ok(json!({"ok":true,"output":"read"}))
        })
        .unwrap();
        assert_eq!(result["isolation"]["tier"], 0);
        assert!(!home.exists());
        let mut primary = request.clone();
        primary["readOnly"] = json!(false);
        primary["scope"] = json!(["src"]);
        let result = summon_with(store, primary.as_object().unwrap(), |params| {
            assert_eq!(params["cwd"], json!(repo));
            assert_eq!(store.list_write_scopes(&room).unwrap().len(), 1);
            assert!(home.join("layers/index.sqlite").is_file());
            let mut second = primary.clone();
            second["scope"] = json!(["docs"]);
            second["agentId"] = json!("pi");
            let disjoint = summon_with(store, second.as_object().unwrap(), |p| {
                assert_eq!(p["cwd"], json!(repo));
                assert_eq!(store.list_write_scopes(&room).unwrap().len(), 2);
                Ok(json!({"ok":true,"output":"ok","sessionId":"live"}))
            })
            .unwrap();
            assert_eq!(disjoint["isolation"]["tier"], 1);
            second["workingDirectory"] = json!(repo.join("src"));
            second.as_object_mut().unwrap().remove("scope");
            let overlay = summon_with(store, second.as_object().unwrap(), |p| {
                assert!(p.get("sessionId").is_none());
                assert!(p["text"].as_str().unwrap().contains("<lico-wake>"));
                let work = Path::new(p["cwd"].as_str().unwrap());
                assert!(
                    work.starts_with(home.join("cow").canonicalize().unwrap())
                        && work.ends_with("src"),
                    "{work:?} {home:?}"
                );
                assert!(Path::new(p["cargoTargetDir"].as_str().unwrap()).is_dir());
                for dir in ["target", "node_modules", "build", ".dart_tool"] {
                    assert!(!work.parent().unwrap().join(dir).exists());
                }
                assert!(
                    store
                        .list_write_scopes(&room)
                        .unwrap()
                        .iter()
                        .any(|c| c.scope == ["."])
                );
                fs::write(work.join("seed"), "overlay").unwrap();
                fs::write(repo.join("src/seed"), "live").unwrap();
                fs::write(work.join("added"), "added").unwrap();
                fs::remove_file(work.join("old/seed")).unwrap();
                fs::write(work.parent().unwrap().join("forbidden"), "outside").unwrap();
                Ok(json!({"ok":true,"output":"done","sessionId":"isolated"}))
            })
            .unwrap();
            let receipt = &overlay["isolation"];
            assert_eq!(receipt["tier"], 2);
            assert_eq!(
                receipt["conflicts"].as_array().unwrap().len(),
                2,
                "{receipt}"
            );
            let conflict = &receipt["conflicts"][1];
            assert_eq!(conflict["relPath"], "src/seed");
            for key in ["base", "live", "overlay"] {
                assert_eq!(conflict[key].as_str().unwrap().len(), 64);
            }
            let blob = store
                .get_artifact_blob(receipt["blob"].as_str().unwrap())
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&blob).unwrap()["commitId"],
                receipt["commitId"]
            );
            assert_eq!(fs::read_to_string(repo.join("src/seed")).unwrap(), "live");
            assert_eq!(fs::read_to_string(repo.join("src/added")).unwrap(), "added");
            assert!(!repo.join("forbidden").exists() && !repo.join("src/old").exists());
            assert_eq!(fs::read_dir(home.join("cow")).unwrap().count(), 0);
            Ok(json!({"ok":true,"output":"done","sessionId":"primary"}))
        })
        .unwrap();
        let id = result["isolation"]["baseCommitId"].as_str().unwrap();
        assert!(
            orditela_sdk::layerfs::LayerStore::open(&home)
                .unwrap()
                .get_commit(id)
                .unwrap()
                .is_some()
        );
        assert!(store.list_write_scopes(&room).unwrap().is_empty());
        let failed = summon_with(store, primary.as_object().unwrap(), |p| {
            assert_eq!(p["sessionId"], "primary");
            assert!(!p["text"].as_str().unwrap().contains("<lico-wake>"));
            Err(crate::platform::runtime_adapters::RuntimeAdapterError::ConversationDispatchFailed)
        })
        .unwrap();
        assert_eq!(failed["ok"], false);
        assert!(store.list_write_scopes(&room).unwrap().is_empty());
    }

    #[test]
    fn cancel_and_recovery_release_handoff_and_default_workcard_scopes() {
        let (service, room, _) = fixture();
        let service = service.with_prism_runtime(Arc::new(Park(Mutex::new(Vec::new()))));
        let mut request = json!({"action":"conversation.room.summon","room":room,"agent":"pi","prompt":"edit","mode":"async","scope":["src"]});
        let first = service.execute(request.clone()).unwrap();
        request.as_object_mut().unwrap().remove("scope");
        let second = service.execute(request).unwrap();
        let store = service.store();
        assert_eq!(store.list_write_scopes(&room).unwrap().len(), 2);
        service
            .execute(
                json!({"action":"conversation.room.run.cancel","room":room,"runId":first["runId"]}),
            )
            .unwrap();
        let remaining = store.list_write_scopes(&room).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].task_id, second["runId"]);
        assert_eq!(store.recover_prism_runs().unwrap(), 1);
        assert!(store.list_write_scopes(&room).unwrap().is_empty());
    }

    struct TestHost {
        launched: mpsc::Sender<Value>,
        kick: mpsc::Sender<(String, String)>,
        release: (Mutex<bool>, Condvar),
    }

    impl PrismRuntime for TestHost {
        fn submit(&self, job: PrismJob) -> Result<()> {
            std::thread::Builder::new().spawn(job)?;
            Ok(())
        }
        fn send(
            &self,
            params: &Value,
        ) -> Result<Value, crate::platform::runtime_adapters::RuntimeAdapterError> {
            self.launched.send(params.clone()).unwrap();
            let (lock, cv) = &self.release;
            let (go, _) = cv
                .wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(15), |v| !*v)
                .unwrap();
            assert!(*go);
            Ok(
                json!({"ok":true,"output":"done\npassword=hidden","sessionId":"opaque-native","turnId":"native-turn"}),
            )
        }
        fn kick(&self, room: &str, assistant: &str) {
            self.kick
                .send((room.to_owned(), assistant.to_owned()))
                .unwrap();
        }
    }

    #[test]
    fn prism_budget_defaults_only_for_missing_policy_and_rejects_invalid_values() {
        use lico_foundation::platform::file_security::{
            atomic_write_private_text, ensure_private_dir,
        };

        let home = tempfile::tempdir().unwrap();
        ensure_private_dir(home.path()).unwrap();
        let store = ConversationStore::open(home.path()).unwrap();
        assert_eq!(root_call_budget(&store).unwrap(), 32);
        let path = home.path().join("client-state/prism.json");
        ensure_private_dir(path.parent().unwrap()).unwrap();
        for value in [
            json!(0),
            json!(-1),
            json!(1.5),
            json!("2"),
            json!(null),
            json!(4294967296_u64),
        ] {
            atomic_write_private_text(&path, &json!({"prism":{"callBudget":value}}).to_string())
                .unwrap();
            assert_eq!(
                root_call_budget(&store).unwrap_err().to_string(),
                "prism_budget_exhausted"
            );
        }
        atomic_write_private_text(&path, r#"{"prism":{"callBudget":2}}"#).unwrap();
        assert_eq!(root_call_budget(&store).unwrap(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(root_call_budget(&store).is_err());
        }
    }

    #[test]
    fn prism_async_receipts_overlap_and_live_delegation_is_bound_to_the_exact_run() {
        use lico_foundation::platform::file_security::{
            atomic_write_private_text, ensure_private_dir,
        };

        let home = tempfile::tempdir().unwrap();
        ensure_private_dir(home.path()).unwrap();
        let policy = home.path().join("client-state/prism.json");
        ensure_private_dir(policy.parent().unwrap()).unwrap();
        atomic_write_private_text(&policy, r#"{"prism":{"callBudget":1}}"#).unwrap();
        let (service, room, assistant) =
            fixture_with_store(ConversationStore::open(home.path()).unwrap());
        let request = |i| json!({"action":"conversation.room.summon","mode":"async","requestId":format!("k{i}"),"conversationId":room,"agentId":"specialist","prompt":"review","posture":"backstage","freshSession":true});
        let store = service.store().clone();
        let before = store.get(&room).unwrap().revision;
        assert_eq!(
            service.execute(request(0)).unwrap_err().to_string(),
            "persistent_conversation_transport_required"
        );
        assert_eq!(store.get(&room).unwrap().revision, before);
        let (launched, rx) = mpsc::channel();
        let (kick, finished) = mpsc::channel();
        let host = Arc::new(TestHost {
            launched,
            kick,
            release: (Mutex::new(false), Condvar::new()),
        });
        let service = service.with_prism_runtime(host.clone());
        let mut untrusted = request(0);
        untrusted["callBudget"] = json!(99);
        assert_eq!(
            service.execute(untrusted).unwrap_err().to_string(),
            "invalid_request"
        );
        let receipts = (0..4)
            .map(|i| service.execute(request(i)).unwrap())
            .collect::<Vec<_>>();
        atomic_write_private_text(&policy, "invalid").unwrap();
        assert_eq!(
            service.execute(request(5)).unwrap_err().to_string(),
            "prism_budget_exhausted"
        );
        assert_eq!(service.execute(request(0)).unwrap(), receipts[0]);
        let mut conflict = request(0);
        conflict["prompt"] = json!("different");
        assert_eq!(
            service.execute(conflict).unwrap_err().to_string(),
            "prism_request_conflict"
        );
        let mut calls = Vec::new();
        for _ in 0..4 {
            let params = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(params.get("allowAll").is_none());
            assert_eq!(params["prismGoverned"], true);
            assert!(params.get("sessionId").is_none());
            calls.push(params);
        }
        for receipt in &receipts {
            assert_eq!(receipt.as_object().unwrap().len(), 3);
            assert!(receipt["sessionId"].as_str().unwrap().starts_with("prism:"));
            assert_eq!(
                store
                    .prism_run(
                        &room,
                        receipt["runId"].as_str().unwrap(),
                        &PrismActor::Owner
                    )
                    .unwrap()
                    .unwrap()
                    .status["state"],
                "running"
            );
        }
        let caller = json!({"providerId":"specialist","membershipId":calls[0]["membershipId"],"conversationId":room,"prismRunLineage":calls[0]["prismRunLineage"]});
        let scoped =
            |request| json!({"action":"conversation.room.mcp","caller":caller,"request":request});
        let mut patch = json!({"action":"conversation.room.blackboard.patch","conversationId":room,"key":"run:someone-else","content":"note"});
        assert_eq!(
            service
                .execute(scoped(patch.clone()))
                .unwrap_err()
                .to_string(),
            "prism_scope_denied"
        );
        patch["key"] = json!(format!("run:{}", calls[0]["prismRunId"].as_str().unwrap()));
        let written = service.execute(scoped(patch.clone())).unwrap();
        assert_eq!(written["updatedByMembershipId"], calls[0]["membershipId"]);
        let mut forged = scoped(patch.clone());
        forged["caller"]["prismRunLineage"] = json!("forged");
        assert_eq!(
            service.execute(forged).unwrap_err().to_string(),
            "prism_scope_denied"
        );
        let mut child = request(9);
        child["readOnly"] = json!(true);
        atomic_write_private_text(&policy, r#"{"prism":{"callBudget":8}}"#).unwrap();
        child["agentId"] = json!("reviewer");
        assert_eq!(
            service
                .execute(scoped(child.clone()))
                .unwrap_err()
                .to_string(),
            "prism_budget_exhausted"
        );
        child["agentId"] = json!("assistant");
        assert_eq!(
            service.execute(scoped(child)).unwrap_err().to_string(),
            "prism_lineage_cycle"
        );
        assert!(store.archive_conversation_tree(&room, true, false).is_err());
        *host.release.0.lock().unwrap() = true;
        host.release.1.notify_all();
        for _ in 0..4 {
            assert_eq!(
                finished.recv_timeout(Duration::from_secs(5)).unwrap(),
                (room.clone(), assistant.clone())
            );
        }
        assert!(finished.try_recv().is_err());
        assert_eq!(
            service.execute(scoped(patch)).unwrap_err().to_string(),
            "prism_scope_denied"
        );
        let events = store.page_events(&room, None, 100).unwrap().events;
        assert!(!serde_json::to_string(&events).unwrap().contains("hidden"));
        for receipt in receipts {
            let status=service.execute(json!({"action":"conversation.room.run.status","conversationId":room,"runId":receipt["runId"],"includeTree":true})).unwrap();
            assert_eq!(status["state"], "completed");
            assert_eq!(status["nativeTree"]["coverage"], "unavailable");
            assert!(status["output"].as_str().unwrap().contains("[REDACTED]"));
            assert!(!status.to_string().contains("hidden"));
            assert!(!status.to_string().contains("opaque-native"));
        }
        assert_eq!(
            store.reconcile_prism_wakes().unwrap(),
            vec![(room, assistant)]
        );
    }

    struct Park(Mutex<Vec<PrismJob>>);
    impl PrismRuntime for Park {
        fn submit(&self, job: PrismJob) -> Result<()> {
            self.0.lock().unwrap().push(job);
            Ok(())
        }
        fn kick(&self, _: &str, _: &str) {
            panic!("dry runs never wake an Assistant")
        }
    }

    #[test]
    fn prism_colliding_resume_and_interrupted_admission_are_not_replayed() {
        let (service, room, _) = fixture();
        let park = Arc::new(Park(Mutex::new(Vec::new())));
        let service = service.with_prism_runtime(park.clone());
        let request = json!({"action":"conversation.room.summon","mode":"async","conversationId":room,"agentId":"worker","prompt":"review"});
        let receipt = service.execute(request.clone()).unwrap();
        let parallel = service.execute(request.clone()).unwrap();
        assert_eq!(parallel["seatId"], receipt["seatId"]);
        assert_ne!(parallel["sessionId"], receipt["sessionId"]);
        let mut strict = request.clone();
        strict["freshSession"] = json!(false);
        assert_eq!(
            service.execute(strict).unwrap_err().to_string(),
            "prism_session_busy"
        );
        let store = service.store().clone();
        assert_eq!(store.recover_prism_runs().unwrap(), 2);
        assert_eq!(store.recover_prism_runs().unwrap(), 0);
        let status = store
            .prism_run(
                &room,
                receipt["runId"].as_str().unwrap(),
                &PrismActor::Owner,
            )
            .unwrap()
            .unwrap()
            .status;
        assert_eq!(status["state"], "interrupted");
        assert_eq!(status["failureCode"], "host_lifecycle_interrupted");
        let mut dry = request;
        dry["dryRun"] = json!(true);
        let dry = service.execute(dry).unwrap();
        let jobs = std::mem::take(&mut *park.0.lock().unwrap());
        assert_eq!(jobs.len(), 3);
        jobs.into_iter().last().unwrap()();
        assert_eq!(
            store
                .prism_run(&room, dry["runId"].as_str().unwrap(), &PrismActor::Owner)
                .unwrap()
                .unwrap()
                .status["state"],
            "completed"
        );
    }

    #[test]
    fn run_status_projects_pending_approvals_only_to_the_private_run_reader() {
        crate::test_ports::ensure_installed();
        use lico_agent_drivers::acp_session_transport::governance::ApprovalKey;

        let (service, room, assistant) = fixture();
        let park = Arc::new(Park(Mutex::new(Vec::new())));
        let service = service.with_prism_runtime(park);
        let receipt = service
            .execute(json!({
                "action":"conversation.room.summon","mode":"async","conversationId":room,
                "agentId":"worker","prompt":"review","dryRun":true
            }))
            .unwrap();
        let run_id = receipt["runId"].as_str().unwrap();
        let key = ApprovalKey {
            run_id: run_id.to_owned(),
            session_id: "native-session".into(),
            turn_id: "native-turn".into(),
            request_id: json!(7),
            action_digest: [3; 32],
        };
        assert!(crate::platform::runtime_adapters::publish_prism_approval(
            &key,
            json!({
                "conversationId":room,
                "membershipId":receipt["seatId"],
                "adapterCallbackTokenRef":"scoped-callback",
                "pendingOperationId":"worker-park-scoped-callback",
                "approvalId":"0123456789abcdef",
                "risk":"elevated",
                "displaySummary":"Read one bounded fixture"
            })
        ));
        let request = json!({
            "action":"conversation.room.run.status","conversationId":room,"runId":run_id
        });
        let status = service.execute(request.clone()).unwrap();
        assert_eq!(status["state"], "waiting-approval");
        assert_eq!(
            status["pendingApprovals"][0]["payload"]["adapterCallbackTokenRef"],
            "scoped-callback"
        );

        let store = service.store();
        let assistant_actor = PrismActor::Member {
            membership: assistant.clone(),
            provider: "assistant".into(),
            lineage_digest: None,
        };
        let projected = read(
            store,
            RoomOperation::RunStatus,
            request.as_object().unwrap(),
            &assistant_actor,
            None,
        )
        .unwrap();
        assert_eq!(projected["state"], "waiting-approval");
        assert_eq!(
            projected["pendingApprovals"][0]["payload"]["approvalId"],
            "0123456789abcdef"
        );
        let listed =
            list_runs(store, request.as_object().unwrap(), &assistant_actor, None).unwrap();
        assert_eq!(listed["runs"][0]["state"], "waiting-approval");
        for shown in [&projected, &listed] {
            let shown = shown.to_string();
            assert!(!shown.contains("scoped-callback") && !shown.contains("native-"));
        }

        let allow = json!({
            "action":"conversation.room.run.approve","conversationId":room,"runId":run_id,
            "approvalId":"0123456789abcdef","decision":"allow",
            "reason":"The task needs it","feasibility":"One read"
        });
        let as_member = |provider: &str, membership: &str| {
            json!({"action":"conversation.room.mcp","request":allow,"caller":{
                "providerId":provider,"conversationId":room,"membershipId":membership}})
        };
        for (request, code) in [
            (allow.clone(), "prism_scope_denied"),
            (
                as_member("worker", receipt["seatId"].as_str().unwrap()),
                "prism_scope_denied",
            ),
            (
                as_member("assistant", &assistant),
                "prism_approval_owner_required",
            ),
        ] {
            assert_eq!(service.execute(request).unwrap_err().to_string(), code);
        }

        let specialist_actor = PrismActor::Member {
            membership: receipt["seatId"].as_str().unwrap().to_owned(),
            provider: "worker".into(),
            lineage_digest: None,
        };
        assert_eq!(
            read(
                store,
                RoomOperation::RunStatus,
                request.as_object().unwrap(),
                &specialist_actor,
                None,
            )
            .unwrap_err()
            .to_string(),
            "prism_scope_denied"
        );
        crate::platform::runtime_adapters::remove_prism_approval(&key, None);
    }
    #[test]
    fn run_capabilities_reflect_bridge_evidence_and_unmapped_harnesses() {
        use lico_a4aa_bridge::prism_hooks::{Evidence, hooks_for};

        for agent_id in ["claude-code", "devin"] {
            let plain = run_capabilities(agent_id, false);
            assert_eq!(plain["hooks"], "available", "{agent_id}");
            assert_eq!(plain["descendants"], "unverified", "{agent_id}");
            assert_eq!(plain["context"], "bounded", "{agent_id}");
            assert_eq!(plain["stop"], "unavailable", "{agent_id}");

            let verified = run_capabilities(agent_id, true);
            assert_eq!(verified["stop"], "outer-only", "{agent_id}");
        }
        for agent_id in ["codex", "opencode"] {
            assert_eq!(
                run_capabilities(agent_id, false)["context"],
                "bounded",
                "{agent_id}"
            );
        }

        let factory = hooks_for("factory").expect("factory card and harness");
        let facts = factory.ops.descriptor();
        let cap = run_capabilities("factory", false);
        assert_eq!(
            cap["hooks"],
            if facts.private_overlay == Evidence::Supported {
                "mounted"
            } else if matches!(
                (facts.tool_approval, facts.stop_veto, facts.observation),
                (Evidence::Supported, _, _)
                    | (_, Evidence::Supported, _)
                    | (_, _, Evidence::Supported)
            ) {
                "available"
            } else {
                "unavailable"
            }
        );
        assert_eq!(
            cap["descendants"],
            match facts.descendant_events {
                Evidence::Supported => "observed",
                Evidence::Unsupported => "unsupported",
                Evidence::Unknown => "unverified",
            }
        );
        assert_eq!(cap["context"], "bounded");
        assert_eq!(cap["stop"], "unavailable");
        assert_eq!(run_capabilities("factory", true)["stop"], "outer-only");

        for unmapped in ["worker", "unseen"] {
            let plain = run_capabilities(unmapped, false);
            assert_eq!(plain["hooks"], "unavailable", "{unmapped}");
            assert_eq!(plain["descendants"], "unverified", "{unmapped}");
            assert_eq!(plain["context"], "unavailable", "{unmapped}");
            assert_eq!(plain["stop"], "unavailable", "{unmapped}");
            assert_eq!(run_capabilities(unmapped, true)["stop"], "outer-only");
        }
    }

    #[test]
    fn devin_model_aliases_normalize_and_pass_through_unknowns() {
        assert_eq!(
            normalize_model_alias("devin", "SWE-2.1 Flash High"),
            "swe-2-flash-high"
        );
        assert_eq!(
            normalize_model_alias("devin", "swe-2.1-flash-high"),
            "swe-2-flash-high"
        );
        assert_eq!(
            normalize_model_alias("devin", "swe-2-1-flash-high"),
            "swe-2-flash-high"
        );
        assert_eq!(
            normalize_model_alias("devin", "SWE-2.1 Flash Medium"),
            "swe-2-flash-medium"
        );
        assert_eq!(
            normalize_model_alias("devin", "SWE-2.1 Flash Max"),
            "swe-2-flash-max"
        );
        assert_eq!(
            normalize_model_alias("devin", "SWE-2.1 High"),
            "swe-2-1-high"
        );
        assert_eq!(
            normalize_model_alias("devin", "SWE-2.1 Medium"),
            "swe-2-1-medium"
        );
        assert_eq!(
            normalize_model_alias("devin", "claude-sonnet-4-6"),
            "claude-sonnet-4-6"
        );
        assert_eq!(
            normalize_model_alias("codex", "SWE-2.1 Flash High"),
            "SWE-2.1 Flash High"
        );
    }

    struct HubHost {
        hub: Arc<super::super::events::PrismEventHub>,
        launched: mpsc::Sender<Value>,
        release: (Mutex<bool>, Condvar),
    }

    impl PrismRuntime for HubHost {
        fn submit(&self, job: PrismJob) -> Result<()> {
            std::thread::Builder::new().spawn(job)?;
            Ok(())
        }
        fn kick(&self, _: &str, _: &str) {}
        fn event_hub(&self) -> Option<&Arc<super::super::events::PrismEventHub>> {
            Some(&self.hub)
        }
        fn send(
            &self,
            params: &Value,
        ) -> Result<Value, crate::platform::runtime_adapters::RuntimeAdapterError> {
            self.launched.send(params.clone()).unwrap();
            let (lock, cv) = &self.release;
            let (go, _) = cv
                .wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(10), |v| !*v)
                .unwrap();
            if !*go {
                return Err(crate::platform::runtime_adapters::RuntimeAdapterError::ConversationDispatchFailed);
            }
            Ok(json!({"ok": true, "output": "finished", "sessionId": "s1", "turnId": "t1"}))
        }
    }

    #[test]
    fn scoped_summon_links_one_handoff_and_returns_it_on_retry() {
        let park = Arc::new(Park(Mutex::new(Vec::new())));
        let service = ConversationService::from_store(ConversationStore::open_in_memory().unwrap())
            .with_prism_runtime(park.clone());
        let room = lico_conversation::DEFAULT_LOCAL_AGENT_GROUP_ID;
        let request = json!({"action":"conversation.room.summon","agent":"codex","message":"edit",
            "scope":["src"], "mode":"async","requestId":"scoped"});
        let receipt = service.execute(request.clone()).unwrap();
        assert_eq!(service.execute(request).unwrap(), receipt);
        assert_eq!(park.0.lock().unwrap().len(), 1);
        let store = service.store();
        let claims = store.list_write_scopes(room).unwrap();
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].owner, "codex");
        assert_eq!(claims[0].task_id, receipt["taskId"]);
        let page = store.page_events(room, None, 100).unwrap();
        let mut messages = page
            .events
            .iter()
            .filter(|event| event.kind == EventKind::Message);
        assert_eq!(messages.next().unwrap().id, receipt["eventId"]);
        assert!(messages.next().is_none());
        let mut notices = page
            .events
            .iter()
            .filter(|event| event.causation_id.as_deref() == Some("dynamic-room.summon"));
        let notice: Value =
            serde_json::from_str(&notices.next().unwrap().parts[0].content).unwrap();
        assert!(notices.next().is_none());
        assert_eq!(notice["posture"], "workcard");
        assert_eq!(notice["sourceEventIds"], json!([receipt["eventId"]]));
        assert_eq!(notice["runId"], receipt["runId"]);
        let second = service
            .execute(json!({"action":"conversation.room.summon","room":room,
            "owner":"pi","task":"edit next","scope":["src/main.rs"],"mode":"async"}))
            .unwrap();
        assert_eq!(
            second["collisions"][0]["conflictingTaskId"],
            receipt["taskId"]
        );
        service
            .execute(
                json!({"action":"conversation.room.summon","agent":"pi","message":"check",
            "scope":["lib"],"sourceEventIds":[receipt["eventId"]],"mode":"async"}),
            )
            .unwrap();
        assert_eq!(store.list_write_scopes(room).unwrap().len(), 3);
        let status = service
            .execute(json!({"action":"conversation.room.run.status","runId":receipt["runId"]}))
            .unwrap();
        assert_eq!(status["state"], "queued");
    }

    #[test]
    fn say_uses_agent_then_owner_then_mention_and_defaults_to_async() {
        let park = Arc::new(Park(Mutex::new(Vec::new())));
        let service = ConversationService::from_store(ConversationStore::open_in_memory().unwrap())
            .with_prism_runtime(park.clone());
        let room = lico_conversation::DEFAULT_LOCAL_AGENT_GROUP_ID;
        for (args, expected) in [
            (
                json!({"agent":"factory","handoff":{"owner":"pi","deliverable":"review"},"message":"@codex edit"}),
                "factory",
            ),
            (
                json!({"handoff":{"owner":"pi","deliverable":"review"},"message":"@codex edit"}),
                "pi",
            ),
            (
                json!({"handoff":{"owner":"unassigned","deliverable":"review"},"message":"@Codex: edit"}),
                "codex",
            ),
        ] {
            let mut args = args;
            args["action"] = json!("room.say");
            let receipt = service.execute(args).unwrap();
            let run = service
                .store()
                .prism_run(room, receipt["runId"].as_str().unwrap(), &PrismActor::Owner)
                .unwrap()
                .unwrap();
            assert_eq!(run.agent_id, expected);
            assert_eq!(run.status["state"], "queued");
            assert_eq!(run.status["posture"], "workcard");
            assert_eq!(run.receipt.seat_id, receipt["seatId"]);
            assert_eq!(run.receipt.session_id, receipt["sessionId"]);
        }
        assert_eq!(park.0.lock().unwrap().len(), 3);
    }

    #[test]
    fn say_links_one_event_and_dispatches_only_a_recognized_target() {
        crate::test_ports::ensure_installed();
        let (service, room, assistant) = fixture();
        let hub = Arc::new(super::super::events::PrismEventHub::new());
        let (tx, rx) = mpsc::channel();
        let service = service.with_prism_runtime(Arc::new(HubHost {
            hub: hub.clone(),
            launched: tx,
            release: (Mutex::new(true), Condvar::new()),
        }));
        for message in ["ask @codex", "@unknown hi"] {
            let note = service
                .execute(json!({"action":"room.say","room":room,"message":message}))
                .unwrap();
            assert!(note.get("runId").is_none());
        }
        let before = hub.latest_durable_gen(&room);
        let result = service
            .execute(
                json!({"action":"room.say","room":room,"message":"@Codex: edit",
            "model":"example","reasoningEffort":"high","cwd":"/tmp","scope":["src"],"mode":"await",
            "caller":{"conversationId":room,"membershipId":assistant,"providerId":"assistant"},
            "authorMembershipId":assistant}),
            )
            .unwrap();
        assert!(hub.latest_durable_gen(&room) > before);
        let launched = rx.try_recv().unwrap();
        assert_eq!(launched["agentId"], "codex");
        assert_eq!(launched["model"], "example");
        assert_eq!(launched["reasoningEffort"], "high");
        assert_eq!(launched["cwd"], "/tmp");
        assert_eq!(result["runId"], launched["prismRunId"]);
        assert_eq!(result["seatId"], launched["membershipId"]);
        assert!(result["sessionId"].as_str().unwrap().starts_with("prism:"));
        assert!(
            launched["text"]
                .as_str()
                .unwrap()
                .contains(result["eventId"].as_str().unwrap())
        );
        let claims = service.store().list_write_scopes(&room).unwrap();
        assert!(claims.is_empty());
        let receipt: lico_conversation::room_verbs::SayResult =
            serde_json::from_value(result).unwrap();
        assert!(receipt.to_plain_text().contains(&format!(
            " run={} seat={}",
            receipt.run_id.as_ref().unwrap(),
            receipt.seat_id.as_ref().unwrap()
        )));
        let note = service
            .execute(json!({"action":"room.say","room":room,"message":"@pi test","summon":false}))
            .unwrap();
        assert!(note.get("runId").is_none());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn automatic_isolation_neither_resumes_nor_replaces_the_busy_or_other_workspace_session() {
        crate::test_ports::ensure_installed();
        let (service, room, _) = fixture();
        let store = service.store().clone();
        let seat = store
            .admit_specialist(
                &room,
                None,
                principal("devin", "Devin"),
                &ProfileIntentUpdate::default(),
                None,
            )
            .unwrap();
        store
            .set_subagent_binding(&room, &seat, Some("original"), Some("/tmp"))
            .unwrap();
        let (tx, rx) = mpsc::channel();
        let service = service.with_prism_runtime(Arc::new(HubHost {
            hub: Arc::new(super::super::events::PrismEventHub::new()),
            launched: tx,
            release: (Mutex::new(true), Condvar::new()),
        }));
        let mut request = json!({"action":"conversation.room.summon","room":room,"agent":"devin","message":"review","cwd":"/"});
        service.execute(request.clone()).unwrap();
        assert!(rx.try_recv().unwrap().get("sessionId").is_none());
        assert_eq!(
            store
                .subagent_binding(&room, &seat)
                .unwrap()
                .unwrap()
                .runtime_session_id,
            "original"
        );
        request["cwd"] = json!("/tmp");
        let parked = ConversationService::from_store(store.clone())
            .with_prism_runtime(Arc::new(Park(Mutex::new(Vec::new()))));
        let mut pending = request.clone();
        pending["mode"] = json!("async");
        let held = parked.execute(pending).unwrap();
        service.execute(request.clone()).unwrap();
        assert!(rx.try_recv().unwrap().get("sessionId").is_none());
        store
            .fail_prism_run(held["runId"].as_str().unwrap(), "interrupted")
            .unwrap();
        service.execute(request).unwrap();
        assert_eq!(rx.try_recv().unwrap()["sessionId"], "original");
    }

    #[test]
    fn wait_wakes_on_live_progress_stall_and_cancel_and_owner_permission_mode_is_preserved() {
        crate::test_ports::ensure_installed();
        let (service, room, _) = fixture();
        let hub = Arc::new(super::super::events::PrismEventHub::new());
        let (tx, rx) = mpsc::channel();
        let host = Arc::new(HubHost {
            hub: Arc::clone(&hub),
            launched: tx,
            release: (Mutex::new(false), Condvar::new()),
        });
        let service = service.with_prism_runtime(host.clone());

        let receipt = service
            .execute(json!({
                "action": "conversation.room.summon",
                "mode": "async",
                "conversationId": room,
                "agentId": "devin",
                "model": "SWE-2.1 Flash High",
                "reasoningEffort": "high",
                "permissionMode": "workspace-write",
                "prompt": "inspect workspace",
                "posture": "backstage",
                "freshSession": true
            }))
            .unwrap();
        let run_id = receipt["runId"].as_str().unwrap().to_owned();
        let launched_params = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(launched_params["model"], "swe-2-flash-high");
        assert_eq!(launched_params["permissionMode"], "accept-edits");
        assert_eq!(launched_params["allowAll"], true);

        let listed = service
            .execute(json!({
                "action": "conversation.room.runs.list",
                "conversationId": room,
                "state": "running",
                "stallThresholdMs": 60000
            }))
            .unwrap();
        assert_eq!(listed["activeCount"], 1);
        assert_eq!(listed["runs"][0]["model"], "swe-2-flash-high");
        assert_eq!(listed["runs"][0]["reasoningEffort"], "high");
        assert_eq!(listed["runs"][0]["stalled"], false);

        // Reactive wait wakes immediately (<250ms) when a stream frame arrives.
        let since_seq = hub.latest_progress_seq(&room);
        let waiter_service = service.clone();
        let waiter_room = room.clone();
        let waiter_run = run_id.clone();
        let start_wait = std::time::Instant::now();
        let waiter = std::thread::spawn(move || {
            waiter_service
                .execute(json!({
                    "action": "conversation.room.wait",
                    "conversationId": waiter_room,
                    "runIds": [waiter_run],
                    "sinceProgressSeq": since_seq,
                    "timeoutMs": 5000
                }))
                .unwrap()
        });
        std::thread::sleep(Duration::from_millis(20));
        hub.record_stream_frame(
            &room,
            &run_id,
            "devin",
            Some("swe-2-flash-high"),
            &json!({"event": "agent.tool.call", "sessionId": "devin-sess", "payload": {"toolName": "read"}}),
        );
        let woke = waiter.join().unwrap();
        assert_eq!(woke["wakeReason"], "progress");
        assert!(start_wait.elapsed() < Duration::from_millis(500));
        assert!(!woke["progressEvents"].as_array().unwrap().is_empty());

        // Stall wakeup fires promptly when idle >= stallTimeoutMs.
        std::thread::sleep(Duration::from_millis(45));
        let stalled = service
            .execute(json!({
                "action": "conversation.room.wait",
                "conversationId": room,
                "runIds": [run_id],
                "stallTimeoutMs": 30,
                "timeoutMs": 5000
            }))
            .unwrap();
        assert_eq!(stalled["wakeReason"], "stalled");
        assert_eq!(stalled["stalledRunIds"], json!([run_id]));

        // Pending approval wakes `sinceProgressSeq` subscriber once on arrival, then blocks
        // cleanly until timeout instead of spinning in a 0ms tight loop.
        let seat_id = listed["runs"][0]["seatId"].as_str().unwrap().to_owned();
        let approval_key = lico_agent_drivers::acp_session_transport::governance::ApprovalKey {
            run_id: run_id.clone(),
            session_id: "devin-sess".into(),
            turn_id: "t1".into(),
            request_id: json!(99),
            action_digest: [9; 32],
        };
        let seq_before_approval = hub.latest_progress_seq(&room);
        assert!(crate::platform::runtime_adapters::publish_prism_approval(
            &approval_key,
            json!({
                "conversationId": room,
                "membershipId": seat_id,
                "adapterCallbackTokenRef": "tok-99",
                "displaySummary": "Run command"
            })
        ));
        hub.record_room_event(
            &room,
            &run_id,
            "devin",
            Some("swe-2-flash-high"),
            "approval_pending",
            "waiting-approval",
            "Run command",
        );
        let first_approval_wake = service
            .execute(json!({
                "action": "conversation.room.wait",
                "conversationId": room,
                "runIds": [run_id],
                "sinceProgressSeq": seq_before_approval,
                "timeoutMs": 500
            }))
            .unwrap();
        assert_eq!(first_approval_wake["wakeReason"], "approval_pending");
        let after_approval_seq = first_approval_wake["latestProgressSeq"].as_u64().unwrap();
        let second_wait_started = std::time::Instant::now();
        let second_approval_wait = service
            .execute(json!({
                "action": "conversation.room.wait",
                "conversationId": room,
                "runIds": [run_id],
                "sinceProgressSeq": after_approval_seq,
                "timeoutMs": 80
            }))
            .unwrap();
        assert_eq!(second_approval_wait["wakeReason"], "timeout");
        assert!(second_wait_started.elapsed() >= Duration::from_millis(65));
        crate::platform::runtime_adapters::remove_prism_approval(&approval_key, None);

        // Cancel stops the run and releases the seat; late completion no-ops.
        let cancelled = service
            .execute(json!({
                "action": "conversation.room.run.cancel",
                "conversationId": room,
                "runId": run_id,
                "reason": "test stop"
            }))
            .unwrap();
        assert_eq!(cancelled["state"], "cancelled");
        assert_eq!(cancelled["failureCode"], "prism_run_cancelled");

        let settled = service
            .execute(json!({
                "action": "conversation.room.wait",
                "conversationId": room,
                "runIds": [run_id],
                "waitAllSettled": true,
                "timeoutMs": 1000
            }))
            .unwrap();
        assert_eq!(settled["wakeReason"], "settled");
        assert_eq!(settled["runs"][0]["state"], "cancelled");

        *host.release.0.lock().unwrap() = true;
        host.release.1.notify_all();
        std::thread::sleep(Duration::from_millis(50));
        let status = service
            .execute(json!({
                "action": "conversation.room.run.status",
                "conversationId": room,
                "runId": run_id
            }))
            .unwrap();
        assert_eq!(status["state"], "cancelled");
    }

    #[test]
    fn prism_unique_hash_id_caller_session_continuation_anonymous_context_and_silent_wakes() {
        let (service, room, _) = fixture();
        let store = service.store().clone();

        // 1. Default Prism room has a real unique `prism-<hash>` dialogue ID, accepted as conversationId alias.
        let fetched = service
            .execute(json!({"action": "conversation.get", "conversationId": room}))
            .unwrap();
        let prism_id = fetched["prismSessionId"].as_str().unwrap().to_owned();
        assert!(prism_id.starts_with("prism-") && prism_id.len() > 20);
        let via_alias = service
            .execute(json!({"action": "conversation.get", "conversationId": prism_id}))
            .unwrap();
        assert_eq!(via_alias["id"], room);

        // 2. External async summon with notifyAssistant:false never enqueues cold prism_wakes.
        let (launched, _launched_rx) = mpsc::channel();
        let (kick, rx) = mpsc::channel();
        let host = Arc::new(TestHost {
            launched,
            kick,
            release: (Mutex::new(false), Condvar::new()),
        });
        let service = service.with_prism_runtime(host.clone());
        let receipt = service
            .execute(json!({
                "action": "conversation.room.summon",
                "conversationId": prism_id,
                "agentId": "codex",
                "model": "gpt-6.3-astra",
                "reasoningEffort": "xhigh",
                "posture": "workcard",
                "mode": "async",
                "notifyAssistant": false,
                "prompt": "Check Prism architecture."
            }))
            .unwrap();
        *host.release.0.lock().unwrap() = true;
        host.release.1.notify_all();
        let waited = service
            .execute(json!({
                "action": "conversation.room.wait",
                "conversationId": prism_id,
                "runIds": [receipt["runId"]],
                "waitAllSettled": true,
                "timeoutMs": 3000
            }))
            .unwrap();
        assert_eq!(waited["wakeReason"], "settled");
        assert!(
            rx.try_recv().is_err(),
            "notifyAssistant:false must not kick"
        );
        assert!(
            store.reconcile_prism_wakes().unwrap().is_empty(),
            "notifyAssistant:false must not insert pending prism_wakes"
        );

        // Verify settled specialist-turn event persisted both model and reasoningEffort.
        let events = store.page_events(&room, None, 50).unwrap().events;
        let settled_meta: Value = events
            .iter()
            .rev()
            .find_map(|ev| {
                ev.parts
                    .iter()
                    .find(|p| p.kind == EventPartKind::Metadata)
                    .and_then(|p| serde_json::from_str::<Value>(&p.content).ok())
                    .filter(|v| v["kind"] == "dynamic-room.specialist-turn")
            })
            .expect("settled specialist-turn event");
        assert_eq!(settled_meta["model"], "gpt-6.3-astra");
        assert_eq!(settled_meta["reasoningEffort"], "xhigh");

        // 3. Identified external caller with a known native session binds Assistant continuation;
        //    anonymous external caller clears binding and carries prior context forward.
        let codex_seat = store
            .get(&room)
            .unwrap()
            .memberships
            .into_iter()
            .find(|m| m.principal.agent_id.as_deref() == Some("codex"))
            .unwrap()
            .id;
        let handoff_bound = store
            .record_prism_external_caller(
                &room,
                Some(("codex", "Codex")),
                Some("ext-codex-session-42"),
                None,
                Some("/tmp"),
                Some("gpt-6.3-astra"),
                Some("medium"),
                None,
                true,
            )
            .unwrap();
        assert_eq!(handoff_bound["mode"], "bound");
        assert_eq!(
            store
                .private_runtime_binding(&room, &codex_seat)
                .unwrap()
                .unwrap()
                .runtime_session_id,
            "ext-codex-session-42"
        );
        let inherited_profile = store.membership_profile(&codex_seat).unwrap().unwrap();
        assert_eq!(
            inherited_profile.preferred_model.as_deref(),
            Some("gpt-6.3-astra")
        );
        assert_eq!(
            inherited_profile.preferred_reasoning_effort.as_deref(),
            Some("medium")
        );

        // Anonymous caller clears stale native binding and prepares prior room context carry-forward.
        let handoff_anon = store
            .record_prism_external_caller(&room, None, None, None, None, None, None, None, false)
            .unwrap();
        assert_eq!(handoff_anon["mode"], "anonymous");
        assert!(
            store
                .private_runtime_binding(&room, &codex_seat)
                .unwrap()
                .is_none()
        );
        let carried =
            super::super::reconcile_prism_assistant_turn(&store, &room, &codex_seat, "codex")
                .unwrap()
                .expect("prior room context carried forward");
        assert!(carried.contains("done\npassword=hidden"));

        // 4. Reopening a group and resetting the default Prism room both mint brand-new `prism-*` hashes.
        let archived = service
            .execute(json!({
                "action": "conversation.archive",
                "conversationId": room,
                "archived": true,
                "reopen": true
            }))
            .unwrap();
        let successor_prism = archived["successor"]["prismSessionId"].as_str().unwrap();
        assert!(successor_prism.starts_with("prism-") && successor_prism != prism_id);

        let default_room = store.ensure_default_local_group().unwrap();
        let def_prism_1 = default_room.prism_session_id.as_deref().unwrap();
        assert!(def_prism_1.starts_with("prism-"));
        let def_reset = service
            .execute(json!({
                "action": "conversation.archive",
                "conversationId": default_room.id,
                "archived": true,
                "reopen": true
            }))
            .unwrap();
        assert_eq!(def_reset["resetInPlace"], true);
        let after_reset = service
            .execute(json!({"action": "conversation.get", "conversationId": default_room.id}))
            .unwrap();
        let def_prism_2 = after_reset["prismSessionId"].as_str().unwrap();
        assert!(def_prism_2.starts_with("prism-") && def_prism_2 != def_prism_1);
    }

    struct HubOnlyRuntime(Arc<super::super::events::PrismEventHub>);
    impl PrismRuntime for HubOnlyRuntime {
        fn submit(&self, _job: PrismJob) -> Result<()> {
            Ok(())
        }
        fn kick(&self, _room: &str, _assistant: &str) {}
        fn event_hub(&self) -> Option<&Arc<super::super::events::PrismEventHub>> {
            Some(&self.0)
        }
    }

    #[test]
    fn default_summon_is_activity_bounded_persists_session_early_and_preserves_partial_output() {
        let (service, room, _) = fixture();
        let store = service.store().clone();
        let hub = Arc::new(super::super::events::PrismEventHub::new());
        let rt: Arc<dyn PrismRuntime> = Arc::new(HubOnlyRuntime(Arc::clone(&hub)));
        let seen_timeout = Arc::new(Mutex::new(None::<(u64, bool)>));
        let seen_timeout_cb = Arc::clone(&seen_timeout);
        let hub_cb = Arc::clone(&hub);
        let store_cb = store.clone();

        let args = json!({
            "conversationId": room,
            "agentId": "codex",
            "posture": "workcard",
            "prompt": "Long streaming task"
        })
        .as_object()
        .unwrap()
        .clone();

        let outcome = summon(&store, &args, &PrismActor::Owner, Some(&rt), None, move |params| {
            *seen_timeout_cb.lock().unwrap() = Some((
                params["timeoutMs"].as_u64().unwrap_or(999),
                params["timeoutUnbounded"].as_bool().unwrap_or(false),
            ));
            let run_id = params["prismRunId"].as_str().unwrap().to_owned();
            let conv_id = params["conversationId"].as_str().unwrap().to_owned();
            // Simulate early session start + streamed chunks, then a mid-stream failure.
            if let Some((sid, tid)) = hub_cb.record_stream_frame(
                &conv_id,
                &run_id,
                "codex",
                None,
                &json!({"event": "session.started", "sessionId": "codex-live-sess-99", "turnId": "turn-77"}),
            ) {
                store_cb
                    .update_prism_run_native_identity(&run_id, sid.as_deref(), tid.as_deref())
                    .unwrap();
            }
            hub_cb.record_stream_frame(
                &conv_id,
                &run_id,
                "codex",
                None,
                &json!({"event": "agent.message.chunk", "payload": {"text": "First half of paid audit output."}}),
            );
            Ok(json!({
                "ok": false,
                "error": {"code": "upstream_interrupted", "message": "Stream dropped mid-turn"}
            }))
        })
        .unwrap();

        assert_eq!(*seen_timeout.lock().unwrap(), Some((900_000, false)));
        assert_eq!(outcome["ok"], false);
        assert_eq!(outcome["sessionId"], "codex-live-sess-99");
        assert!(
            outcome["output"]
                .as_str()
                .unwrap()
                .contains("First half of paid audit output.")
        );

        let run_id = outcome["runId"].as_str().unwrap();
        let stored_run = store
            .prism_run(&room, run_id, &PrismActor::Owner)
            .unwrap()
            .unwrap();
        assert_eq!(
            stored_run.native_session.as_deref(),
            Some("codex-live-sess-99")
        );
        assert_eq!(stored_run.native_turn.as_deref(), Some("turn-77"));
    }

    #[test]
    fn p1_run_status_and_wait_bound_progress_events_over_300_without_budget_error() {
        let (service, room, _) = fixture();
        let store = service.store().clone();
        let hub = Arc::new(super::super::events::PrismEventHub::new());
        let rt: Arc<dyn PrismRuntime> = Arc::new(HubOnlyRuntime(Arc::clone(&hub)));
        let args = json!({
            "conversationId": room,
            "agentId": "codex",
            "posture": "workcard",
            "prompt": "Emit many progress events",
            "dryRun": true
        })
        .as_object()
        .unwrap()
        .clone();
        let res = summon(&store, &args, &PrismActor::Owner, Some(&rt), None, |_| {
            unreachable!("dry run does not invoke send")
        })
        .unwrap();
        let run_id = res["runId"].as_str().unwrap();
        for i in 0..350 {
            hub.record_room_event(
                &room,
                run_id,
                "codex",
                None,
                "status",
                "running",
                &format!("step {i}"),
            );
        }

        let status_args = json!({
            "conversationId": room,
            "runId": run_id,
            "includeTree": true,
            "maxProgressEvents": 32
        })
        .as_object()
        .unwrap()
        .clone();
        let status = read(
            &store,
            RoomOperation::RunStatus,
            &status_args,
            &PrismActor::Owner,
            Some(&rt),
        )
        .unwrap();
        assert_eq!(status["progressEvents"].as_array().unwrap().len(), 32);
        assert!(status["totalProgressEvents"].as_u64().unwrap() >= 350);
        assert_eq!(status["truncatedProgressEvents"], true);
        assert!(status["nativeTree"].is_object());
    }
}
