use super::*;

pub(super) fn kimi_code_catalog(
    roots: &[HistoryRoot],
    cutoff: SystemTime,
    catalog: &mut SessionCatalog,
) {
    for root in roots {
        if root.source_kind != "kimi-code-session-store" {
            continue;
        }
        let mut state_files = Vec::<PathBuf>::new();
        collect_named_files(&root.path, "state.json", 0, catalog, &mut state_files);
        for path in state_files {
            catalog.files_seen += 1;
            match read_kimi_state(&path) {
                Some(entry) => {
                    if entry.recency() >= cutoff {
                        catalog.sessions.push(entry);
                    }
                }
                None => catalog.skipped.push(json!({
                    "path": path.to_string_lossy(),
                    "reason": "kimi_state_unreadable"
                })),
            }
        }
    }
}

pub(super) fn read_kimi_state(path: &Path) -> Option<CatalogSession> {
    let raw = fs::read_to_string(path).ok()?;
    let value = serde_json::from_str::<Value>(&raw).ok()?;
    let session_dir = path.parent()?.to_path_buf();
    let native_session_id = session_dir.file_name()?.to_str()?.to_string();
    let wire = kimi_wire_files(&session_dir).into_iter().next();
    Some(CatalogSession {
        native_session_id,
        source_path: wire.unwrap_or_else(|| path.to_path_buf()),
        source_kind: "kimi-code-session-store".to_string(),
        title: value
            .get("title")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .map(str::to_string),
        created_at: value
            .get("createdAt")
            .and_then(Value::as_str)
            .and_then(rfc3339_to_system_time),
        updated_at: value
            .get("updatedAt")
            .and_then(Value::as_str)
            .and_then(rfc3339_to_system_time),
        working_directory: value
            .get("workDir")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .map(str::to_string),
        message_count: None,
        model: None,
        running: false,
        hydrate: CatalogHydration::KimiWireDirectory(session_dir),
    })
}

/// Group discovered transcripts by the conversation they belong to, so each
/// conversation carries its delegated task transcripts instead of letting them
/// occupy their own browse rows.
pub(super) fn group_delegated_transcripts(
    candidates: Vec<super::super::super::history_discovery::HistoryFileCandidate>,
) -> BTreeMap<String, DelegatedTranscriptUnit> {
    let mut transcripts = BTreeMap::<String, DelegatedTranscriptUnit>::new();
    for candidate in candidates {
        let Some(session_id) = transcript_conversation_id(&candidate.path) else {
            continue;
        };
        if transcript_is_delegated(&candidate.path)
            && !delegated_file_is_transcript(&candidate.path)
        {
            // Workflow bookkeeping beside a delegated task is not a conversation.
            continue;
        }
        let unit = transcripts.entry(session_id).or_default();
        if transcript_is_delegated(&candidate.path) {
            unit.delegated
                .push((candidate.modified_at, candidate.path.clone()));
        } else {
            unit.transcript = Some(candidate.path.clone());
        }
        unit.modified_at = unit.modified_at.max(candidate.modified_at);
        unit.source_kind = candidate.source_kind;
    }
    for unit in transcripts.values_mut() {
        // Newest delegated work first; every explicitly related child remains
        // part of the hydration unit.
        unit.delegated
            .sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
    }
    transcripts
}

pub(super) fn push_delegated_transcript_units(
    units: BTreeMap<String, DelegatedTranscriptUnit>,
    working_directory: Option<&str>,
    cutoff: SystemTime,
    catalog: &mut SessionCatalog,
) {
    for (native_session_id, unit) in units {
        if unit.modified_at < cutoff {
            continue;
        }
        let Some(transcript) = unit.transcript else {
            // Every orphan keeps its task identity. The missing parent's id
            // cannot name any of these separate hydration units.
            for (updated_at, orphan) in unit.delegated {
                let Some((task_id, _)) = delegated_transcript_lineage(&orphan) else {
                    continue;
                };
                catalog.sessions.push(CatalogSession {
                    native_session_id: task_id,
                    source_path: orphan.clone(),
                    source_kind: unit.source_kind.clone(),
                    title: None,
                    created_at: None,
                    updated_at: Some(updated_at),
                    working_directory: working_directory.map(str::to_string),
                    message_count: None,
                    model: None,
                    running: false,
                    hydrate: CatalogHydration::File(orphan),
                });
            }
            continue;
        };
        catalog.sessions.push(CatalogSession {
            native_session_id,
            source_path: transcript.clone(),
            source_kind: unit.source_kind,
            title: None,
            created_at: None,
            updated_at: Some(unit.modified_at),
            working_directory: working_directory.map(str::to_string),
            message_count: None,
            model: None,
            running: false,
            hydrate: CatalogHydration::TranscriptWithDelegatedTasks {
                transcript,
                delegated: unit.delegated.into_iter().map(|(_, path)| path).collect(),
            },
        });
    }
}

// A brain directory can also belong to a delegated task. These have no
// user prompt and must not displace parent conversations on the first page.
const SUMMARY_SQL: &str = "SELECT substr(coalesce(nullif(trim(title), ''), preview), 1, 512),
    last_modified_time, coalesce(parent_conversation_id, '') != ''
    FROM conversation_summaries WHERE conversation_id = ?1";

#[derive(Default)]
struct BrainSummary {
    title: Option<String>,
    modified: Option<SystemTime>,
    child: bool,
}

fn brain_summary(query: &mut rusqlite::Statement<'_>, id: &str) -> BrainSummary {
    query
        .query_row([id], |row| {
            let title: Option<String> = row.get(0)?;
            let modified: Option<String> = row.get(1)?;
            Ok(BrainSummary {
                title: title.as_deref().and_then(|s| {
                    super::super::normalized_explicit_title(HistoryAdapter::Antigravity, s)
                }),
                modified: modified.and_then(|s| rfc3339_to_system_time(&s.replacen(' ', "T", 1))),
                child: row.get(2)?,
            })
        })
        .unwrap_or_default()
}

fn summary_db(root: &Path) -> Option<Connection> {
    let path = root.join("conversation_summaries.db");
    if !fs::symlink_metadata(&path).ok()?.is_file() {
        return None;
    }
    let db = open_read_only_connection(&path)?;
    db.busy_timeout(std::time::Duration::ZERO).ok()?;
    Some(db)
}

pub(super) fn antigravity_catalog(
    roots: &[HistoryRoot],
    cutoff: SystemTime,
    catalog: &mut SessionCatalog,
) {
    for root in roots {
        if !matches!(
            root.source_kind.as_str(),
            "antigravity-bridge" | "antigravity-cli"
        ) {
            continue;
        }
        let brain = root.path.join(ANTIGRAVITY_BRAIN_DIRECTORY);
        let Ok(entries) = fs::read_dir(&brain) else {
            continue;
        };
        let db = summary_db(&root.path);
        let mut summaries = db.as_ref().and_then(|db| db.prepare(SUMMARY_SQL).ok());
        for entry in entries.flatten() {
            catalog.directory_entries_seen += 1;
            let Ok(id) = entry.file_name().into_string() else {
                continue;
            };
            let Some(transcript) = native_transcript_file(root, &id) else {
                continue;
            };
            catalog.files_seen += 1;
            let summary = summaries
                .as_mut()
                .map(|q| brain_summary(q, &id))
                .unwrap_or_default();
            if summary.child {
                continue;
            }
            let updated = summary
                .modified
                .or_else(|| fs::metadata(&transcript).ok()?.modified().ok());
            if updated.is_some_and(|time| time < cutoff) {
                continue;
            }
            catalog.sessions.push(CatalogSession {
                native_session_id: id,
                source_path: transcript.clone(),
                source_kind: root.source_kind.clone(),
                title: summary.title,
                created_at: None,
                updated_at: updated,
                working_directory: None,
                message_count: None,
                model: None,
                running: false,
                hydrate: CatalogHydration::File(transcript),
            });
        }
    }
}

/// Only a selected transcript needs its trajectory database. The summary
/// index is optional, so an unindexed log retains its own title and times.
pub(in crate::domain::conversation::history) fn antigravity_metadata(
    transcript: &Path,
    id: &str,
    session: &mut Value,
) {
    let Some(root) = transcript.ancestors().nth(5) else {
        return;
    };
    if let Some(db) = summary_db(root)
        && let Ok(mut query) = db.prepare(SUMMARY_SQL)
    {
        let summary = brain_summary(&mut query, id);
        if let Some(title) = summary.title {
            session["title"] = json!(title);
        }
        if let Some(time) = summary.modified {
            session["updatedAt"] = json!(system_time(time));
        }
    }
    if let Some(workspace) =
        antigravity_trajectory_workspace(&root.join(ANTIGRAVITY_TRAJECTORY_DIRECTORY), id)
    {
        session["workingDirectory"] = json!(workspace);
    }
}

/// Project directory of one Antigravity conversation.
///
/// Antigravity records the workspace as a `file://` URI inside the trajectory
/// metadata record of `conversations/<conversationId>.db`. The record is a
/// protobuf with no published schema, so the URI is recovered by scanning the
/// bytes rather than by decoding fields, and only a bounded absolute project
/// directory is accepted.
pub(super) fn antigravity_trajectory_workspace(
    trajectories: &Path,
    conversation_id: &str,
) -> Option<String> {
    let database = trajectories.join(format!("{conversation_id}.db"));
    if !fs::symlink_metadata(&database).ok()?.is_file() {
        return None;
    }
    let connection = open_read_only_connection(&database)?;
    connection.busy_timeout(std::time::Duration::ZERO).ok()?;
    if !sqlite_table_exists(&connection, "trajectory_metadata_blob") {
        return None;
    }
    let mut statement = connection
        .prepare("SELECT substr(data, 1, ?1) FROM trajectory_metadata_blob LIMIT 4")
        .ok()?;
    let rows = statement
        .query_map([MAX_ANTIGRAVITY_TRAJECTORY_METADATA_BYTES], |row| {
            row.get::<_, Vec<u8>>(0)
        })
        .ok()?;
    for record in rows.flatten() {
        if let Some(workspace) = first_file_uri_workspace(&record) {
            return Some(workspace);
        }
    }
    None
}

/// First `file:///…` path embedded in an opaque record, as a bounded project
/// directory. Scanning stops at the first byte that cannot belong to a path so a
/// neighbouring protobuf field is never absorbed into it.
pub(super) fn first_file_uri_workspace(record: &[u8]) -> Option<String> {
    const PREFIX: &[u8] = b"file:///";
    let uri_start = record
        .windows(PREFIX.len())
        .position(|window| window == PREFIX)?;
    let path_start = uri_start + PREFIX.len() - 1;
    let end = record[path_start..]
        .iter()
        .position(|byte| {
            !matches!(byte, 0x20..=0x7e) || matches!(byte, b'"' | b'<' | b'>' | b'|' | b'?' | b'*')
        })
        .map(|offset| path_start + offset)
        .unwrap_or(record.len());
    let raw_uri = std::str::from_utf8(&record[uri_start..end]).ok()?;
    let decoded = decode_file_uri_workspace_path(raw_uri)?;
    bounded_project_workspace(&decoded)
}

fn decode_file_uri_workspace_path(raw_uri: &str) -> Option<String> {
    if let Ok(parsed) = url::Url::parse(raw_uri) {
        if let Ok(path) = parsed.to_file_path() {
            return Some(path.to_string_lossy().into_owned());
        }
        // Handle Windows-style `file:///D:/...` or `file:///d%3A/...` even when
        // parsing cross-OS transcripts on Unix or non-Windows hosts.
        let path_part = parsed.path();
        let unescaped = percent_decode_ascii_drive(path_part);
        if is_leading_slash_windows_drive(&unescaped) {
            return Some(unescaped[1..].to_owned());
        }
        return Some(unescaped);
    }
    let fallback = raw_uri.strip_prefix("file://")?;
    let unescaped = percent_decode_ascii_drive(fallback);
    if is_leading_slash_windows_drive(&unescaped) {
        Some(unescaped[1..].to_owned())
    } else {
        Some(unescaped)
    }
}

fn percent_decode_ascii_drive(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(byte) = u8::from_str_radix(hex, 16)
            && byte.is_ascii()
            && !byte.is_ascii_control()
        {
            out.push(byte as char);
            i += 3;
            continue;
        }
        if let Some(ch) = raw[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn is_leading_slash_windows_drive(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0] == b'/'
        && bytes[1].is_ascii_alphabetic()
        && bytes[2] == b':'
        && (bytes.len() == 3 || bytes[3] == b'/' || bytes[3] == b'\\')
}

pub(super) fn claude_catalog(
    roots: &[HistoryRoot],
    cutoff: SystemTime,
    catalog: &mut SessionCatalog,
) {
    for root in roots {
        if root.source_kind != "claude-project-transcripts" {
            // `~/.claude.json` is client configuration and prompt history, not a
            // conversation store.
            continue;
        }
        let discovery = discover_history_files(
            HistoryAdapter::ClaudeCode,
            std::slice::from_ref(root),
            HistoryDiscoveryOptions::default(),
        );
        catalog.files_seen += discovery.files_seen;
        catalog.directory_entries_seen += discovery.directory_entries_seen;
        catalog.skipped.extend(discovery.skipped);
        // Claude Code stores each delegated task under
        // `<sessionId>/subagents/agent-<taskId>.jsonl`, so grouping is what keeps
        // sidechain work inside its conversation. Tool results, workflow records,
        // and other per-session artifacts share the tree and are not
        // conversations.
        let candidates = discovery
            .candidates
            .into_iter()
            .filter(|candidate| claude_transcript_candidate(&candidate.path))
            .collect::<Vec<_>>();
        let units = group_delegated_transcripts(candidates);
        let mut grouped = SessionCatalog::default();
        push_delegated_transcript_units(units, None, cutoff, &mut grouped);
        for mut entry in grouped.sessions {
            entry.title = claude_head_title(&entry.source_path);
            catalog.sessions.push(entry);
        }
    }
}

/// Whether one file in the Claude Code project tree is a conversation transcript.
///
/// The tree also holds `tool-results/<id>.txt`, `workflows/<id>.json`, and other
/// per-session artifacts. None of them is a conversation, and listing them fills
/// the browse list with empty rows.
pub(super) fn claude_transcript_candidate(path: &Path) -> bool {
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !matches!(extension.as_str(), "jsonl" | "ndjson") {
        return false;
    }
    if transcript_is_delegated(path) {
        return delegated_file_is_transcript(path);
    }
    !path
        .components()
        .filter_map(|component| component.as_os_str().to_str())
        .any(|component| matches!(component, "tool-results" | "workflows"))
}

/// Cheap title probe: scan only a bounded head prefix of the transcript for the
/// first summary or user line instead of parsing the session content.
pub(super) fn claude_head_title(path: &Path) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut reader = BufReader::new(file);
    let mut head = Vec::new();
    reader
        .by_ref()
        .take(MAX_TITLE_PROBE_BYTES)
        .read_to_end(&mut head)
        .ok()?;
    let head = String::from_utf8_lossy(&head);
    for line in head.lines().take(MAX_TITLE_PROBE_LINES) {
        if line.len() > MAX_TITLE_PROBE_LINE_BYTES {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        match value.get("type").and_then(Value::as_str) {
            Some("summary") => {
                if let Some(summary) = value
                    .get("summary")
                    .and_then(Value::as_str)
                    .filter(|value| !value.trim().is_empty())
                {
                    return Some(title_from_text(summary));
                }
            }
            Some("user") => {
                let message = value.get("message")?;
                let text = match message.get("content") {
                    Some(Value::String(text)) => Some(text.clone()),
                    Some(Value::Array(blocks)) => blocks.iter().find_map(|block| {
                        (block.get("type").and_then(Value::as_str) == Some("text"))
                            .then(|| block.get("text").and_then(Value::as_str))
                            .flatten()
                            .map(str::to_string)
                    }),
                    _ => None,
                };
                if let Some(text) = text.filter(|value| !value.trim().is_empty()) {
                    return Some(title_from_text(&text));
                }
            }
            _ => {}
        }
    }
    None
}
