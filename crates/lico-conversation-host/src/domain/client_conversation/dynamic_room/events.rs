use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_ROOM_EVENTS: usize = 256;
const MAX_SETTLED_RUNS_PER_ROOM: usize = 256;
const CHUNK_THROTTLE_MS: i64 = 250;
const MAX_SUMMARY_BYTES: usize = 160;
const MAX_COMMENTARY_BYTES: usize = 360;
const MAX_COMMENTARY_LOG: usize = 12;
const MAX_RUN_DECISIONS: usize = 16;
const MAX_PARTIAL_OUTPUT_BYTES: usize = 64 * 1024;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn is_terminal_state(state: &str) -> bool {
    matches!(
        state,
        "completed" | "failed" | "escalated" | "cancelled" | "interrupted"
    )
}

fn sanitize_summary(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= MAX_SUMMARY_BYTES {
        trimmed.to_owned()
    } else {
        trimmed[..trimmed.floor_char_boundary(MAX_SUMMARY_BYTES)].to_owned()
    }
}

fn extract_str<'a>(frame: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(value) = frame
            .get(*key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(value);
        }
        if let Some(value) = frame
            .get("payload")
            .and_then(|p| p.get(*key))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(value);
        }
    }
    None
}

fn sanitize_bounded(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.len() <= max_bytes {
        collapsed
    } else {
        collapsed[..collapsed.floor_char_boundary(max_bytes)].to_owned()
    }
}

fn humanize_tool_label(raw_tool: &str) -> String {
    let trimmed = raw_tool.trim();
    match trimmed {
        "exec_command" | "run_command" | "bash" | "shell" => "执行终端命令".to_owned(),
        "read_file" | "view_file" => "读取文件".to_owned(),
        "edit_file" | "write_file" | "apply_patch" => "修改文件".to_owned(),
        "search_web" | "web_search" => "检索网络资料".to_owned(),
        "lico_prism_summon" | "lico_prism_dispatch" => "派发 Prism 并行专员".to_owned(),
        "lico_prism_wait" => "等待 Prism 专员汇总进展".to_owned(),
        "lico_prism_status" | "lico_prism_run_status" => "检查 Prism 任务状态".to_owned(),
        other => format!("调用工具 · {other}"),
    }
}

fn stream_frame_summary(kind: &str, frame: &Value) -> String {
    let payload = frame.get("payload");
    let lower = kind.trim().to_ascii_lowercase();
    if lower == "agent.message.completed"
        && let Some(text) = payload
            .and_then(|p| p.get("text"))
            .or_else(|| frame.get("text"))
            .and_then(Value::as_str)
            .map(|s| sanitize_bounded(s, MAX_COMMENTARY_BYTES))
            .filter(|s| !s.is_empty())
    {
        return text;
    }
    if let Some(tool) = payload
        .and_then(|p| p.get("toolName").or_else(|| p.get("tool")))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        return sanitize_summary(&humanize_tool_label(tool));
    }
    if lower == "agent.turn.processing" {
        let evidence = payload
            .and_then(|p| p.get("evidenceKind"))
            .and_then(Value::as_str)
            .unwrap_or("activity")
            .trim()
            .to_ascii_lowercase();
        return match evidence.as_str() {
            "plan" => "正在规划执行步骤...".to_owned(),
            "reasoning" => "正在思考与分析...".to_owned(),
            "tool" => "正在调用工具...".to_owned(),
            _ => "正在思考与处理...".to_owned(),
        };
    }
    if lower.contains("chunk") || lower.contains("delta") {
        if lower.contains("reasoning") || lower.contains("thinking") {
            return "正在思考与分析...".to_owned();
        }
        return "正在生成回复...".to_owned();
    }
    if lower == "agent.turn.accepted"
        || lower == "dispatch.turn.bound"
        || lower == "conversation.state.delta"
    {
        return "正在准备执行环境...".to_owned();
    }
    if lower.contains("tool") && lower.contains("result") {
        return "工具执行完成，继续分析...".to_owned();
    }
    if lower.contains("tool") {
        return "正在调用工具...".to_owned();
    }
    if let Some(status) = payload
        .and_then(|p| p.get("status").or_else(|| p.get("phase")))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        let clean = status.trim();
        return match clean {
            "accepted" | "submitted" => "正在准备执行环境...".to_owned(),
            "processing" => "正在思考与处理...".to_owned(),
            "responding" => "正在生成回复...".to_owned(),
            _ => sanitize_summary(clean),
        };
    }
    sanitize_summary(kind)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrismProgressEvent {
    pub progress_seq: u64,
    pub conversation_id: String,
    pub run_id: String,
    pub agent_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub kind: String,
    pub state: String,
    pub summary: String,
    pub timestamp_unix_ms: i64,
    /// How a permission request was settled, on the event that settled it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<Value>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ActiveSubprocess {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f64,
    pub elapsed_secs: u64,
}

#[derive(Clone, Debug)]
pub struct LivePrismRun {
    pub run_id: String,
    pub conversation_id: String,
    pub agent_id: String,
    pub model: Option<String>,
    pub reasoning_effort: Option<String>,
    pub state: String,
    pub started_at_ms: i64,
    pub last_activity_at_ms: i64,
    pub event_count: u64,
    pub last_kind: String,
    pub last_summary: String,
    pub native_session_id: Option<String>,
    pub native_turn_id: Option<String>,
    pub pre_watermark_session: Option<String>,
    pub pre_run_watermark: u64,
    pub active_subprocess: Option<ActiveSubprocess>,
    pub partial_output: String,
    pub latest_commentary: String,
    pub commentary_log: VecDeque<String>,
    in_flight_commentary: String,
    pub cancel_requested: Arc<AtomicBool>,
    /// The newest settled permission requests, oldest first.
    pub decisions: VecDeque<Value>,
    last_chunk_emit_ms: i64,
}

#[derive(Clone, Debug)]
pub struct LiveRunSnapshot {
    pub run_id: String,
    pub conversation_id: String,
    pub agent_id: String,
    pub model: Option<String>,
    pub reasoning_effort: Option<String>,
    pub state: String,
    pub started_at_ms: i64,
    pub last_activity_at_ms: i64,
    pub event_count: u64,
    pub last_kind: String,
    pub last_summary: String,
    pub native_session_id: Option<String>,
    pub native_turn_id: Option<String>,
    pub pre_watermark_session: Option<String>,
    pub pre_run_watermark: u64,
    pub active_subprocess: Option<ActiveSubprocess>,
    pub partial_output: String,
    pub latest_commentary: String,
    pub commentary_log: Vec<String>,
    pub cancel_requested: bool,
    pub decisions: Vec<Value>,
}

impl From<&LivePrismRun> for LiveRunSnapshot {
    fn from(run: &LivePrismRun) -> Self {
        Self {
            run_id: run.run_id.clone(),
            conversation_id: run.conversation_id.clone(),
            agent_id: run.agent_id.clone(),
            model: run.model.clone(),
            reasoning_effort: run.reasoning_effort.clone(),
            state: run.state.clone(),
            started_at_ms: run.started_at_ms,
            last_activity_at_ms: run.last_activity_at_ms,
            event_count: run.event_count,
            last_kind: run.last_kind.clone(),
            last_summary: run.last_summary.clone(),
            native_session_id: run.native_session_id.clone(),
            native_turn_id: run.native_turn_id.clone(),
            pre_watermark_session: run.pre_watermark_session.clone(),
            pre_run_watermark: run.pre_run_watermark,
            active_subprocess: run.active_subprocess.clone(),
            partial_output: run.partial_output.clone(),
            latest_commentary: run.latest_commentary.clone(),
            commentary_log: run.commentary_log.iter().cloned().collect(),
            cancel_requested: run.cancel_requested.load(Ordering::Acquire),
            decisions: run.decisions.iter().cloned().collect(),
        }
    }
}

#[derive(Default)]
struct HubState {
    room_seq: HashMap<String, u64>,
    room_durable_gen: HashMap<String, u64>,
    room_events: HashMap<String, VecDeque<PrismProgressEvent>>,
    runs: HashMap<String, LivePrismRun>,
    settled_order: HashMap<String, VecDeque<String>>,
}

impl HubState {
    #[allow(clippy::too_many_arguments)]
    fn push_event(
        &mut self,
        conversation_id: &str,
        run_id: &str,
        agent_id: &str,
        model: Option<String>,
        kind: &str,
        state: &str,
        summary: &str,
        timestamp_unix_ms: i64,
    ) -> u64 {
        let seq = {
            let entry = self.room_seq.entry(conversation_id.to_owned()).or_insert(0);
            *entry += 1;
            *entry
        };
        let summary_limit = if kind.eq_ignore_ascii_case("agent.message.completed") {
            MAX_COMMENTARY_BYTES
        } else {
            MAX_SUMMARY_BYTES
        };
        let queue = self
            .room_events
            .entry(conversation_id.to_owned())
            .or_default();
        if queue.len() >= MAX_ROOM_EVENTS {
            queue.pop_front();
        }
        queue.push_back(PrismProgressEvent {
            progress_seq: seq,
            conversation_id: conversation_id.to_owned(),
            run_id: run_id.to_owned(),
            agent_id: agent_id.to_owned(),
            model,
            kind: sanitize_summary(kind),
            state: sanitize_summary(state),
            summary: sanitize_bounded(summary, summary_limit),
            timestamp_unix_ms,
            decision: None,
        });
        seq
    }

    #[allow(clippy::too_many_arguments)]
    fn ensure_run<'a>(
        &'a mut self,
        conversation_id: &str,
        run_id: &str,
        agent_id: &str,
        model: Option<&str>,
        reasoning_effort: Option<&str>,
        state: &str,
        now: i64,
    ) -> &'a mut LivePrismRun {
        let entry = self
            .runs
            .entry(run_id.to_owned())
            .or_insert_with(|| LivePrismRun {
                run_id: run_id.to_owned(),
                conversation_id: conversation_id.to_owned(),
                agent_id: agent_id.to_owned(),
                model: model.map(str::to_owned),
                reasoning_effort: reasoning_effort.map(str::to_owned),
                state: state.to_owned(),
                started_at_ms: now,
                last_activity_at_ms: now,
                event_count: 0,
                last_kind: state.to_owned(),
                last_summary: String::new(),
                native_session_id: None,
                native_turn_id: None,
                pre_watermark_session: None,
                pre_run_watermark: 0,
                active_subprocess: None,
                partial_output: String::new(),
                latest_commentary: String::new(),
                commentary_log: VecDeque::new(),
                in_flight_commentary: String::new(),
                cancel_requested: Arc::new(AtomicBool::new(false)),
                decisions: VecDeque::new(),
                last_chunk_emit_ms: 0,
            });
        if entry.model.is_none() && model.is_some() {
            entry.model = model.map(str::to_owned);
        }
        if entry.reasoning_effort.is_none() && reasoning_effort.is_some() {
            entry.reasoning_effort = reasoning_effort.map(str::to_owned);
        }
        entry
    }

    fn record_settled_eviction(&mut self, conversation_id: &str, run_id: &str) {
        let order = self
            .settled_order
            .entry(conversation_id.to_owned())
            .or_default();
        if !order.iter().any(|existing| existing == run_id) {
            order.push_back(run_id.to_owned());
        }
        while order.len() > MAX_SETTLED_RUNS_PER_ROOM {
            if let Some(evict_id) = order.pop_front()
                && self
                    .runs
                    .get(&evict_id)
                    .is_some_and(|r| is_terminal_state(&r.state))
            {
                self.runs.remove(&evict_id);
            }
        }
    }
}

/// Real-time in-process progress hub shared by `PrismHost`, `runs.rs`,
/// `approval.rs`, and reactive `conversation.room.wait` callers.
#[derive(Default)]
pub struct PrismEventHub {
    state: Mutex<HubState>,
    changed: Condvar,
}

impl PrismEventHub {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_run(
        &self,
        conversation_id: &str,
        run_id: &str,
        agent_id: &str,
        model: Option<&str>,
        reasoning_effort: Option<&str>,
        state: &str,
        summary: &str,
    ) {
        let now = now_ms();
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let model_owned = {
            let run = guard.ensure_run(
                conversation_id,
                run_id,
                agent_id,
                model,
                reasoning_effort,
                state,
                now,
            );
            run.state = state.to_owned();
            run.last_activity_at_ms = now;
            run.event_count += 1;
            run.last_kind = state.to_owned();
            run.last_summary = sanitize_summary(summary);
            run.model.clone()
        };
        guard.push_event(
            conversation_id,
            run_id,
            agent_id,
            model_owned,
            state,
            state,
            summary,
            now,
        );
        drop(guard);
        self.changed.notify_all();
    }

    pub fn bind_run_session_watermark(
        &self,
        conversation_id: &str,
        run_id: &str,
        agent_id: &str,
        session_id: &str,
        watermark: u64,
    ) {
        let trimmed = session_id.trim();
        if trimmed.is_empty() {
            return;
        }
        let now = now_ms();
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let run = guard.ensure_run(
            conversation_id,
            run_id,
            agent_id,
            None,
            None,
            "running",
            now,
        );
        if run.native_session_id.is_none() {
            run.native_session_id = Some(trimmed.to_owned());
        }
        run.pre_watermark_session = Some(trimmed.to_owned());
        run.pre_run_watermark = watermark;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn transition_run(
        &self,
        conversation_id: &str,
        run_id: &str,
        agent_id: &str,
        model: Option<&str>,
        state: &str,
        kind: &str,
        summary: &str,
    ) {
        let now = now_ms();
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let (should_push, model_owned) = {
            let run = guard.ensure_run(conversation_id, run_id, agent_id, model, None, state, now);
            if is_terminal_state(&run.state) && is_terminal_state(state) {
                (false, run.model.clone())
            } else {
                run.state = state.to_owned();
                run.last_activity_at_ms = now;
                run.event_count += 1;
                run.last_kind = sanitize_summary(kind);
                run.last_summary = sanitize_summary(summary);
                (true, run.model.clone())
            }
        };
        if should_push {
            guard.push_event(
                conversation_id,
                run_id,
                agent_id,
                model_owned,
                kind,
                state,
                summary,
                now,
            );
            if is_terminal_state(state) {
                guard.record_settled_eviction(conversation_id, run_id);
            }
            drop(guard);
            self.changed.notify_all();
        }
    }

    pub fn record_stream_frame(
        &self,
        conversation_id: &str,
        run_id: &str,
        agent_id: &str,
        model: Option<&str>,
        frame: &Value,
    ) -> Option<(Option<String>, Option<String>)> {
        let now = now_ms();
        let kind = frame
            .get("event")
            .or_else(|| frame.get("type"))
            .or_else(|| frame.get("kind"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("stream");
        let lower_kind = kind.to_ascii_lowercase();
        let is_chunk = lower_kind.contains("chunk") || lower_kind.contains("delta");
        let is_heartbeat = lower_kind.contains("processing")
            || lower_kind.contains("thinking")
            || lower_kind.contains("reasoning");
        let session_id = extract_str(frame, &["sessionId", "nativeSessionId"]);
        let turn_id = extract_str(frame, &["turnId"]);
        let chunk_text =
            if is_chunk && !lower_kind.contains("reasoning") && !lower_kind.contains("thinking") {
                frame
                    .get("payload")
                    .and_then(|p| p.get("text").or_else(|| p.get("delta")))
                    .or_else(|| frame.get("text").or_else(|| frame.get("delta")))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            } else {
                None
            };
        let is_message_completed = lower_kind == "agent.message.completed";
        let completed_message_text = if is_message_completed {
            frame
                .get("payload")
                .and_then(|p| p.get("text"))
                .or_else(|| frame.get("text"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
        } else {
            None
        };
        let summary = stream_frame_summary(kind, frame);
        let sanitized_kind = sanitize_summary(kind);

        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let (should_emit, state_owned, model_owned, captured) = {
            let run = guard.ensure_run(
                conversation_id,
                run_id,
                agent_id,
                model,
                None,
                "running",
                now,
            );
            run.last_activity_at_ms = now;
            run.event_count += 1;
            let mut commentary_completed = false;
            if let Some(delta) = chunk_text {
                let remaining = MAX_PARTIAL_OUTPUT_BYTES.saturating_sub(run.partial_output.len());
                if remaining > 0 {
                    let take = delta.floor_char_boundary(delta.len().min(remaining));
                    run.partial_output.push_str(&delta[..take]);
                }
                if run.in_flight_commentary.len() < MAX_COMMENTARY_BYTES * 2 {
                    run.in_flight_commentary.push_str(delta);
                    let preview = sanitize_bounded(&run.in_flight_commentary, MAX_COMMENTARY_BYTES);
                    if !preview.is_empty() {
                        run.latest_commentary = preview;
                    }
                }
            } else if let Some(full_msg) = completed_message_text {
                run.in_flight_commentary.clear();
                let clean = sanitize_bounded(full_msg, MAX_COMMENTARY_BYTES);
                if !clean.is_empty() {
                    run.latest_commentary = clean.clone();
                    if run.commentary_log.back() != Some(&clean) {
                        if run.commentary_log.len() >= MAX_COMMENTARY_LOG {
                            run.commentary_log.pop_front();
                        }
                        run.commentary_log.push_back(clean);
                        commentary_completed = true;
                    }
                }
                if !run.partial_output.is_empty() && !run.partial_output.ends_with("\n\n") {
                    run.partial_output.push_str("\n\n");
                }
            }
            let mut captured_identity = false;
            if let Some(sid) = session_id
                && run.native_session_id.as_deref() != Some(sid)
            {
                run.native_session_id = Some(sid.to_owned());
                captured_identity = true;
            }
            if let Some(tid) = turn_id
                && run.native_turn_id.as_deref() != Some(tid)
            {
                run.native_turn_id = Some(tid.to_owned());
                captured_identity = true;
            }
            let same_kind = sanitized_kind == run.last_kind;
            let same_as_last = same_kind && summary == run.last_summary;
            let should_throttle = !captured_identity
                && !commentary_completed
                && (is_chunk || same_as_last || (same_kind && is_heartbeat));
            let emit = if should_throttle {
                if now.saturating_sub(run.last_chunk_emit_ms) >= CHUNK_THROTTLE_MS {
                    run.last_chunk_emit_ms = now;
                    true
                } else {
                    false
                }
            } else {
                if is_chunk || is_heartbeat {
                    run.last_chunk_emit_ms = now;
                }
                true
            };
            if emit {
                run.last_kind = sanitized_kind;
                run.last_summary = summary.clone();
            }
            let captured = captured_identity
                .then(|| (run.native_session_id.clone(), run.native_turn_id.clone()));
            (emit, run.state.clone(), run.model.clone(), captured)
        };
        if should_emit {
            guard.push_event(
                conversation_id,
                run_id,
                agent_id,
                model_owned,
                kind,
                &state_owned,
                &summary,
                now,
            );
            drop(guard);
            self.changed.notify_all();
        }
        captured
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_room_event(
        &self,
        conversation_id: &str,
        run_id: &str,
        agent_id: &str,
        model: Option<&str>,
        kind: &str,
        state: &str,
        summary: &str,
    ) {
        let now = now_ms();
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let model_owned = if let Some(run) = guard.runs.get_mut(run_id) {
            run.last_activity_at_ms = now;
            run.event_count += 1;
            run.last_kind = sanitize_summary(kind);
            run.last_summary = sanitize_summary(summary);
            if state == "waiting-approval" || state == "running" {
                run.state = state.to_owned();
            }
            run.model.clone()
        } else {
            model.map(str::to_owned)
        };
        guard.push_event(
            conversation_id,
            run_id,
            agent_id,
            model_owned,
            kind,
            state,
            summary,
            now,
        );
        drop(guard);
        self.changed.notify_all();
    }

    /// Records how a permission request of a run was settled, both as an event
    /// and with the run, so that a reader who arrives later still sees it.
    pub fn record_decision(
        &self,
        conversation_id: &str,
        run_id: &str,
        agent_id: &str,
        kind: &str,
        summary: &str,
        decision: Value,
    ) {
        let now = now_ms();
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let model = guard.runs.get_mut(run_id).and_then(|run| {
            run.last_activity_at_ms = now;
            run.event_count += 1;
            run.last_kind = sanitize_summary(kind);
            run.last_summary = sanitize_summary(summary);
            if !is_terminal_state(&run.state) {
                run.state = "running".to_owned();
            }
            if run.decisions.len() >= MAX_RUN_DECISIONS {
                run.decisions.pop_front();
            }
            run.decisions.push_back(decision.clone());
            run.model.clone()
        });
        guard.push_event(
            conversation_id,
            run_id,
            agent_id,
            model,
            kind,
            "running",
            summary,
            now,
        );
        if let Some(event) = guard
            .room_events
            .get_mut(conversation_id)
            .and_then(VecDeque::back_mut)
        {
            event.decision = Some(decision);
        }
        drop(guard);
        self.changed.notify_all();
    }

    pub fn mark_cancel_requested(
        &self,
        run_id: &str,
    ) -> (bool, Option<String>, Option<String>, Option<String>) {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(run) = guard.runs.get(run_id) {
            run.cancel_requested.store(true, Ordering::Release);
            (
                true,
                run.native_session_id.clone(),
                run.native_turn_id.clone(),
                Some(run.agent_id.clone()),
            )
        } else {
            (false, None, None, None)
        }
    }

    pub fn subprocess(&self, id: &str, process: Option<ActiveSubprocess>) {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(run) = guard.runs.get_mut(id) {
            if process.is_some() {
                run.last_activity_at_ms = now_ms();
            }
            run.active_subprocess = process;
        }
    }

    pub fn reroute(&self, id: &str, agent: &str, model: Option<&str>) {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(run) = guard.runs.get_mut(id) {
            run.agent_id = agent.to_owned();
            run.model = model.map(str::to_owned);
            run.native_session_id = None;
            run.native_turn_id = None;
            run.partial_output.clear();
        }
    }

    pub fn live_run(&self, run_id: &str) -> Option<LiveRunSnapshot> {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.runs.get(run_id).map(LiveRunSnapshot::from)
    }

    pub fn live_runs_for_room(&self, conversation_id: &str) -> HashMap<String, LiveRunSnapshot> {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .runs
            .values()
            .filter(|run| run.conversation_id == conversation_id)
            .map(|run| (run.run_id.clone(), LiveRunSnapshot::from(run)))
            .collect()
    }

    pub fn latest_progress_seq(&self, conversation_id: &str) -> u64 {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.room_seq.get(conversation_id).copied().unwrap_or(0)
    }

    pub fn latest_durable_gen(&self, conversation_id: &str) -> u64 {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .room_durable_gen
            .get(conversation_id)
            .copied()
            .unwrap_or(0)
    }

    pub fn notify_durable_event(&self, conversation_id: &str) {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let entry = guard
            .room_durable_gen
            .entry(conversation_id.to_owned())
            .or_insert(0);
        *entry = entry.wrapping_add(1);
        drop(guard);
        self.changed.notify_all();
    }

    pub fn progress_events_for_run(
        &self,
        conversation_id: &str,
        run_id: &str,
        max_events: usize,
    ) -> (usize, bool, Vec<PrismProgressEvent>) {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let all: Vec<PrismProgressEvent> = guard
            .room_events
            .get(conversation_id)
            .into_iter()
            .flatten()
            .filter(|ev| ev.run_id == run_id)
            .cloned()
            .collect();
        let total = guard
            .runs
            .get(run_id)
            .map(|r| (r.event_count as usize).max(all.len()))
            .unwrap_or(all.len());
        let cap = max_events.clamp(1, MAX_ROOM_EVENTS);
        let skip = all.len().saturating_sub(cap);
        let window: Vec<PrismProgressEvent> = all.into_iter().skip(skip).collect();
        let truncated = total > window.len();
        (total, truncated, window)
    }

    pub fn progress_events_since(
        &self,
        conversation_id: &str,
        since_seq: u64,
    ) -> (u64, Vec<PrismProgressEvent>) {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let latest = guard.room_seq.get(conversation_id).copied().unwrap_or(0);
        let events = guard
            .room_events
            .get(conversation_id)
            .into_iter()
            .flatten()
            .filter(|ev| ev.progress_seq > since_seq)
            .cloned()
            .collect();
        (latest, events)
    }

    /// Block on `Condvar::wait_timeout` until `latest_progress_seq(room) > since_progress_seq`
    /// or `timeout` elapses. Returns `(latest_progress_seq, advanced)`.
    pub fn wait_for_change(
        &self,
        conversation_id: &str,
        since_progress_seq: u64,
        timeout: Duration,
    ) -> (u64, bool) {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let current = guard.room_seq.get(conversation_id).copied().unwrap_or(0);
        if current > since_progress_seq || timeout.is_zero() {
            return (current, current > since_progress_seq);
        }
        let (guard, _) = self
            .changed
            .wait_timeout_while(guard, timeout, |state| {
                state.room_seq.get(conversation_id).copied().unwrap_or(0) <= since_progress_seq
            })
            .unwrap_or_else(|p| p.into_inner());
        let latest = guard.room_seq.get(conversation_id).copied().unwrap_or(0);
        (latest, latest > since_progress_seq)
    }

    /// Block on `Condvar::wait_timeout` until either `latest_progress_seq(room) > since_progress_seq`
    /// or `latest_durable_gen(room) != since_durable_gen`, or `timeout` elapses.
    pub fn wait_for_room_change(
        &self,
        conversation_id: &str,
        since_progress_seq: u64,
        since_durable_gen: u64,
        timeout: Duration,
    ) -> (u64, bool) {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let current_seq = guard.room_seq.get(conversation_id).copied().unwrap_or(0);
        let current_durable = guard
            .room_durable_gen
            .get(conversation_id)
            .copied()
            .unwrap_or(0);
        if current_seq > since_progress_seq
            || current_durable != since_durable_gen
            || timeout.is_zero()
        {
            return (
                current_seq,
                current_seq > since_progress_seq || current_durable != since_durable_gen,
            );
        }
        let (guard, _) = self
            .changed
            .wait_timeout_while(guard, timeout, |state| {
                state.room_seq.get(conversation_id).copied().unwrap_or(0) <= since_progress_seq
                    && state
                        .room_durable_gen
                        .get(conversation_id)
                        .copied()
                        .unwrap_or(0)
                        == since_durable_gen
            })
            .unwrap_or_else(|p| p.into_inner());
        let latest = guard.room_seq.get(conversation_id).copied().unwrap_or(0);
        let latest_durable = guard
            .room_durable_gen
            .get(conversation_id)
            .copied()
            .unwrap_or(0);
        (
            latest,
            latest > since_progress_seq || latest_durable != since_durable_gen,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Instant;

    #[test]
    fn event_hub_captures_identity_throttles_chunks_and_wakes_immediately() {
        let hub = Arc::new(PrismEventHub::new());
        hub.register_run(
            "room:1",
            "run:1",
            "devin",
            Some("swe-2-flash-high"),
            Some("high"),
            "running",
            "started",
        );
        let start_seq = hub.latest_progress_seq("room:1");
        assert_eq!(start_seq, 1);

        let waiter_hub = Arc::clone(&hub);
        let started = Instant::now();
        let handle = std::thread::spawn(move || {
            waiter_hub.wait_for_change("room:1", start_seq, Duration::from_secs(5))
        });

        std::thread::sleep(Duration::from_millis(15));
        hub.record_stream_frame(
            "room:1",
            "run:1",
            "devin",
            Some("swe-2-flash-high"),
            &json!({"event":"agent.tool.call","sessionId":"nat-1","turnId":"turn-9","payload":{"toolName":"read_file"}}),
        );
        let (latest, advanced) = handle.join().unwrap();
        assert!(advanced);
        assert!(latest > start_seq);
        assert!(started.elapsed() < Duration::from_millis(500));

        let snap = hub.live_run("run:1").unwrap();
        assert_eq!(snap.native_session_id.as_deref(), Some("nat-1"));
        assert_eq!(snap.native_turn_id.as_deref(), Some("turn-9"));

        // Rapid chunk frames update event_count but throttle emitted events.
        let before = hub.latest_progress_seq("room:1");
        for i in 0..5 {
            hub.record_stream_frame(
                "room:1",
                "run:1",
                "devin",
                Some("swe-2-flash-high"),
                &json!({"event":"agent.message.chunk","payload":{"text":format!("tok{i}")}}),
            );
        }
        let after = hub.latest_progress_seq("room:1");
        assert_eq!(after, before + 1);
        assert_eq!(hub.live_run("run:1").unwrap().event_count, 7);

        // Rapid `agent.turn.processing` bursts emit on transition and throttle duplicates,
        // while subsequent distinct tool transitions emit immediately.
        let before_proc = hub.latest_progress_seq("room:1");
        for _ in 0..20 {
            hub.record_stream_frame(
                "room:1",
                "run:1",
                "devin",
                Some("swe-2-flash-high"),
                &json!({"event":"agent.turn.processing"}),
            );
        }
        assert_eq!(hub.latest_progress_seq("room:1"), before_proc + 1);
        hub.record_stream_frame(
            "room:1",
            "run:1",
            "devin",
            Some("swe-2-flash-high"),
            &json!({"event":"agent.tool.call","payload":{"toolName":"edit_file"}}),
        );
        assert_eq!(hub.latest_progress_seq("room:1"), before_proc + 2);
    }

    #[test]
    fn event_hub_bounds_room_ring_buffer_to_256() {
        let hub = PrismEventHub::new();
        hub.register_run(
            "room:ring",
            "run:r",
            "codex",
            None,
            None,
            "running",
            "start",
        );
        for i in 0..300 {
            hub.record_room_event(
                "room:ring",
                "run:r",
                "codex",
                None,
                "status",
                "running",
                &format!("step {i}"),
            );
        }
        let (latest, events) = hub.progress_events_since("room:ring", 0);
        assert_eq!(latest, 301);
        assert_eq!(events.len(), MAX_ROOM_EVENTS);
        assert_eq!(
            events.first().unwrap().progress_seq,
            301 - MAX_ROOM_EVENTS as u64 + 1
        );
    }

    #[test]
    fn stream_frame_summary_humanizes_raw_wire_events() {
        assert_eq!(
            stream_frame_summary(
                "agent.turn.processing",
                &json!({"event": "agent.turn.processing", "payload": {"evidenceKind": "reasoning"}})
            ),
            "正在思考与分析..."
        );
        assert_eq!(
            stream_frame_summary(
                "agent.turn.processing",
                &json!({"event": "agent.turn.processing", "payload": {"evidenceKind": "tool", "toolName": "exec_command"}})
            ),
            "执行终端命令"
        );
        assert_eq!(
            stream_frame_summary(
                "agent.message.chunk",
                &json!({"event": "agent.message.chunk", "payload": {"text": "hello"}})
            ),
            "正在生成回复..."
        );
    }
}
