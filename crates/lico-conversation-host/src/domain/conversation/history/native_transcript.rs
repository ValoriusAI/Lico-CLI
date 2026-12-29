//! Bounded dialogue projection for brain transcripts and oversized Copilot
//! logs. The generic codecs read the entire file, including raw tool output.

use super::*;
use std::collections::VecDeque;
use std::io::{Read, Seek, SeekFrom};

const HEAD: u64 = 128 * 1024;
const BROWSE_BYTES: u64 = 512 * 1024;
const EXACT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 512 * 1024;

/// Return None for formats that should keep using the regular codec.
pub(super) fn read(
    adapter: HistoryAdapter,
    path: &Path,
    source_kind: &str,
    metadata: &fs::Metadata,
    scan: &HistoryScanConfig,
) -> Option<Vec<Value>> {
    let dir = match adapter {
        HistoryAdapter::Antigravity
            if path.ends_with(".system_generated/logs/transcript.jsonl") =>
        {
            let dir = path.ancestors().nth(3)?;
            if !dir.parent()?.ends_with("brain") {
                return None;
            }
            dir
        }
        HistoryAdapter::Copilot
            if source_kind == "copilot-cli-session-store"
                && path.ends_with("events.jsonl")
                && metadata.len() > BROWSE_BYTES =>
        {
            path.parent()?
        }
        _ => return None,
    };
    let id = dir.file_name()?.to_str()?;
    let budget = if scan.has_single_session_filter() {
        EXACT_BYTES
    } else {
        BROWSE_BYTES
    };
    let mut messages = VecDeque::new();
    let mut created = None;
    let mut updated = None;
    let mut title = None;
    let mut identity = id.to_owned();
    let result = visit_lines(path, metadata.len(), budget, |offset, line| {
        let Ok(event) = serde_json::from_slice::<Value>(line) else {
            return;
        };
        let kind = event["type"].as_str().or_else(|| event["role"].as_str());
        let (role, content) = match (adapter, kind) {
            (HistoryAdapter::Antigravity, Some("USER_INPUT" | "user" | "human")) => {
                ("user", &event["content"])
            }
            (HistoryAdapter::Antigravity, Some("PLANNER_RESPONSE" | "assistant" | "agent")) => {
                ("agent", &event["content"])
            }
            (HistoryAdapter::Copilot, Some("session.start")) => {
                if let Some(native) = event["data"]["sessionId"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                {
                    identity = native.to_owned();
                }
                return;
            }
            (HistoryAdapter::Copilot, Some("user.message")) => ("user", &event["data"]["content"]),
            (HistoryAdapter::Copilot, Some("assistant.message")) => {
                ("agent", &event["data"]["content"])
            }
            _ => return,
        };
        let Some(text) = content.as_str() else { return };
        let time = extract_timestamp(&event).filter(|s| OffsetDateTime::parse(s, &Rfc3339).is_ok());
        let Some(mut message) =
            plain_history_message(adapter, path, offset, 0, role, text, time.clone())
        else {
            return;
        };
        if let Some(model) = event["model"].as_str() {
            message["model"] = json!(model);
        }
        if let Some(time) = time {
            created.get_or_insert_with(|| time.clone());
            updated = Some(time);
        }
        if role == "user" && title.is_none() {
            title = title_from_messages(std::slice::from_ref(&message));
        }
        messages.push_back(message);
        if messages.len() > super::acop_bridge::MAX_MATERIALIZED_MESSAGES {
            messages.pop_front();
        }
    });
    if result.is_err() || messages.is_empty() {
        return Some(Vec::new());
    }
    let mut session = session_from_messages_with_title(
        adapter,
        path,
        metadata,
        source_kind,
        identity,
        messages.into(),
        title,
    );
    if let Some(time) = created {
        session["createdAt"] = json!(time);
    }
    if let Some(time) = updated {
        session["updatedAt"] = json!(time);
    }
    if adapter == HistoryAdapter::Antigravity && scan.hydrate_session_ids.is_empty() {
        catalog::antigravity_metadata(path, id, &mut session);
    }
    Some(vec![session])
}

/// Keep the opening prompt and latest replies. A byte offset is stable across
/// different window sizes and appends. Never decode a cut line at either edge.
fn visit_lines(
    path: &Path,
    len: u64,
    budget: u64,
    mut visit: impl FnMut(usize, &[u8]),
) -> std::io::Result<()> {
    let mut file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    let head_end = if len <= budget { len } else { HEAD };
    let tail_start = if len <= budget {
        len
    } else {
        len - (budget - HEAD)
    };
    for (start, end) in [(0, head_end), (tail_start, len)] {
        if start == end {
            continue;
        }
        bytes.clear();
        file.seek(SeekFrom::Start(start))?;
        file.by_ref().take(end - start).read_to_end(&mut bytes)?;
        let mut position = 0;
        for line in bytes.split(|&b| b == b'\n') {
            if (start == 0 || position != 0)
                && (end == len || position + line.len() < bytes.len())
                && !line.is_empty()
                && line.len() <= MAX_LINE_BYTES
            {
                visit(start as usize + position, line);
            }
            position += line.len() + 1;
        }
    }
    Ok(())
}
