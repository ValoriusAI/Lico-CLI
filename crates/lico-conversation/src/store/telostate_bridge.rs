//! Convergence bridge wiring `ConversationStore` onto `telostate`'s 5 Dialogue
//! Runtime Primitives (`Dialogue`, `Entry` + CAS `blobs/`, `Submission`, `Task`,
//! `Document`) alongside `<Origin S0, Working St, Telos S*>` Triad custody.
//!
//! Also owns:
//! - Law 2: Main-timeline conciseness & `blob:<blake3>` lazy artifact handles +
//!   bounded Agent wake context composition.
//! - Law 3: Lightweight 4-field structured handoff `{ owner, scope, deliverable,
//!   parent_id }` and active write-scope collision guard.
//! - Law 5: Native one-click HITL decision cards backed by `TaskPhase::Suspended`
//!   (`0` CPU, `0` polling) and `wake_task`.

use super::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use telostate::dialogue::{
    AppendEntryRequest, BeginTaskRequest, BindTaskExternalSessionRequest, BlobRef,
    BootRecoveryReport, CancelTaskRequest, CreateDialogueRequest, Dialogue, DialogueStatus,
    Document, EnqueueSubmissionRequest, Entry, FailTaskRequest, INLINE_PAYLOAD_LIMIT,
    ListEntriesRequest, ListTasksRequest, MarkTaskInFlightRequest, PatchDialogueRequest,
    PutDocumentRequest, ReplayPolicy, SettleTaskRequest, SubmissionStatus, SuspendTaskRequest,
    Task, TaskPhase, UpdateEntryRequest, UpdateSubmissionStatusRequest, WakeTaskRequest,
};

pub const DOC_ROSTER: &str = "roster";
pub const DOC_BLACKBOARD: &str = "blackboard";
pub const DOC_RUNTIME_BINDINGS: &str = "runtime_bindings";
pub const DOC_BLIND_ROOM_BINDING: &str = "blind_room_binding";
pub const DOC_WRITE_SCOPES: &str = "write_scopes";

/// Lightweight 4-field structured handoff metadata (Law 3).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandoffCard {
    pub owner: String,
    #[serde(default)]
    pub scope: Vec<String>,
    pub deliverable: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
}

/// Active write-scope reservation persisted inside `Telostate` `Document("write_scopes")`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteScopeClaim {
    pub task_id: String,
    pub owner: String,
    pub scope: Vec<String>,
    pub deliverable: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    pub claimed_at_ms: i64,
}

/// Detected overlap between two active write-scope claims in the same room.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeCollision {
    pub conflicting_task_id: String,
    pub conflicting_owner: String,
    pub claimed_path: String,
    pub existing_path: String,
}

/// One selectable option in a native one-click HITL decision card (Law 5).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionOption {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact: Option<String>,
    #[serde(default)]
    pub recommended: bool,
}

/// Native one-click HITL decision request that suspends a `Telostate` `Task` at 0 CPU.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionRequest {
    pub task_id: String,
    pub question: String,
    pub options: Vec<DecisionOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact_scope: Option<String>,
}

/// Concise main-timeline entry summary injected into an Agent wake context (Law 2).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConciseTimelineEntry {
    pub entry_id: String,
    pub seq: u64,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blob_handles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff: Option<HandoffCard>,
}

/// Bounded context injected when waking an Agent in a room (Law 2):
/// `[Blackboard consensus + Telos anchor + last N concise entries + own active tasks]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentWakeContext {
    pub conversation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blackboard: Option<RoomBlackboard>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telos_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telos_anchor: Option<telostate::model::AnchorProjection>,
    pub recent_entries: Vec<ConciseTimelineEntry>,
    pub active_tasks: Vec<Task>,
    pub active_write_scopes: Vec<WriteScopeClaim>,
}

/// Portable cross-OS repository coordinate derived from a host-local workspace
/// directory (`/Users/.../DevSpace/<Org>/<Repo>` <-> `D:\DevSpace\<Org>\<Repo>`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceCoordinate {
    pub repo_slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_relative_subpath: Option<String>,
}

/// Returns `true` when `raw` looks like a Windows drive path (`C:\...`, `D:/...`, `\\?\D:\...`).
pub fn is_windows_drive_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let bytes = rest.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Returns `true` when `raw` is a POSIX absolute path (`/Users/...`).
pub fn is_posix_absolute_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.starts_with('/') && !trimmed.starts_with("//")
}

/// Returns `true` when `raw` is an absolute path on either POSIX or Windows.
pub fn is_cross_os_absolute_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    Path::new(trimmed).is_absolute()
        || is_windows_drive_path(trimmed)
        || is_posix_absolute_path(trimmed)
}

/// Strip Win32 verbatim prefix and normalize path separators to forward slashes.
fn canonical_slashes(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!("//{rest}"))
        .unwrap_or_else(|| trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed).to_owned());
    stripped.replace('\\', "/")
}

/// Derive a portable `<Org>/<Repo>` + optional subpath coordinate from a host
/// working directory so Mac (`/Users/.../DevSpace/LicoLand/LicoUp`) and Windows
/// (`D:\DevSpace\LicoLand\LicoUp`) rooms resolve to the same logical repository.
pub fn derive_workspace_coordinate(raw_dir: &str) -> Option<WorkspaceCoordinate> {
    let normalized = canonical_slashes(raw_dir);
    let segments: Vec<&str> = normalized
        .split('/')
        .filter(|s| {
            let is_drive_prefix = s.len() == 2 && s.ends_with(':');
            !s.is_empty() && !is_drive_prefix
        })
        .collect();
    if segments.is_empty() {
        return None;
    }
    const MARKERS: &[&str] = &[
        "devspace",
        "workspaces",
        "workspace",
        "projects",
        "repos",
        "src",
    ];
    for marker in MARKERS {
        if let Some(pos) = segments
            .iter()
            .position(|seg| seg.eq_ignore_ascii_case(marker))
        {
            let tail = &segments[pos + 1..];
            if tail.len() >= 2 {
                let repo_slug = format!("{}/{}", tail[0], tail[1]);
                let sub = if tail.len() > 2 {
                    Some(tail[2..].join("/"))
                } else {
                    None
                };
                return Some(WorkspaceCoordinate {
                    repo_slug,
                    repo_relative_subpath: sub,
                });
            }
            if tail.len() == 1 {
                return Some(WorkspaceCoordinate {
                    repo_slug: tail[0].to_owned(),
                    repo_relative_subpath: None,
                });
            }
        }
    }
    if segments.len() >= 2 {
        let n = segments.len();
        return Some(WorkspaceCoordinate {
            repo_slug: format!("{}/{}", segments[n - 2], segments[n - 1]),
            repo_relative_subpath: None,
        });
    }
    Some(WorkspaceCoordinate {
        repo_slug: segments[0].to_owned(),
        repo_relative_subpath: None,
    })
}

/// Default local workspace search roots used when rebinding a cross-OS synced
/// `working_directory` onto the current host.
pub fn default_local_workspace_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for var in ["LICO_WORKSPACE_ROOT", "DEVSPACE_ROOT"] {
        if let Some(val) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            let pb = PathBuf::from(val);
            if !roots.contains(&pb) {
                roots.push(pb);
            }
        }
    }
    if let Some(home) = lico_foundation::platform::paths::user_home_from_env() {
        for sub in ["DevSpace", "devspace", "workspace", "projects"] {
            let pb = home.join(sub);
            if !roots.contains(&pb) {
                roots.push(pb);
            }
        }
    }
    #[cfg(windows)]
    {
        for candidate in [r"D:\DevSpace", r"C:\DevSpace", r"D:\lico-win-stage\src"] {
            let pb = PathBuf::from(candidate);
            if !roots.contains(&pb) {
                roots.push(pb);
            }
        }
    }
    roots
}

/// Resolve a potentially foreign-OS `working_directory` against `local_roots`
/// using `coordinate` (or a derived coordinate from `raw_dir`). Returns the
/// original path immediately if it already exists locally.
pub fn resolve_portable_working_directory(
    raw_dir: &str,
    coordinate: Option<&WorkspaceCoordinate>,
    local_roots: &[PathBuf],
) -> Option<PathBuf> {
    let trimmed = raw_dir.trim();
    if trimmed.is_empty() {
        return None;
    }
    let direct = PathBuf::from(trimmed);
    if direct.is_dir() {
        return Some(direct);
    }
    let derived;
    let coord = match coordinate {
        Some(c) if !c.repo_slug.trim().is_empty() => c,
        _ => {
            derived = derive_workspace_coordinate(trimmed)?;
            &derived
        }
    };
    let repo_tail = coord
        .repo_slug
        .rsplit('/')
        .next()
        .unwrap_or(&coord.repo_slug);
    for root in local_roots {
        if !root.is_dir() {
            continue;
        }
        let mut candidates = vec![root.join(&coord.repo_slug)];
        if repo_tail != coord.repo_slug {
            candidates.push(root.join(repo_tail));
        }
        for mut candidate in candidates {
            if let Some(sub) = coord
                .repo_relative_subpath
                .as_deref()
                .filter(|s| !s.is_empty())
            {
                candidate = candidate.join(sub);
            }
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn normalize_scope_path(raw: &str) -> String {
    let trimmed = canonical_slashes(raw);
    let stripped = trimmed
        .trim_start_matches("./")
        .trim_end_matches('/')
        .to_owned();
    if stripped.is_empty() {
        ".".to_owned()
    } else {
        stripped
    }
}

/// Normalize a `HandoffCard` or `WriteScopeClaim` path relative to `workspace_root`
/// (producing portable forward-slash repo-relative coordinates across Mac & Windows).
pub fn normalize_scope_for_workspace(raw: &str, workspace_root: Option<&str>) -> String {
    let norm_raw = normalize_scope_path(raw);
    if let Some(root) = workspace_root.map(str::trim).filter(|s| !s.is_empty()) {
        let norm_root = normalize_scope_path(root);
        let case_insensitive =
            cfg!(windows) || is_windows_drive_path(&norm_raw) || is_windows_drive_path(&norm_root);
        if norm_raw == norm_root || (case_insensitive && norm_raw.eq_ignore_ascii_case(&norm_root))
        {
            return ".".to_owned();
        }
        let prefix = format!("{norm_root}/");
        if let Some(rest) = norm_raw.strip_prefix(&prefix) {
            return normalize_scope_path(rest);
        }
        if case_insensitive
            && norm_raw.len() > prefix.len()
            && norm_raw[..prefix.len()].eq_ignore_ascii_case(&prefix)
        {
            return normalize_scope_path(&norm_raw[prefix.len()..]);
        }
    }
    norm_raw
}

fn scope_key_for_compare(raw: &str, case_insensitive: bool) -> String {
    let norm = normalize_scope_path(raw);
    if case_insensitive {
        norm.to_ascii_lowercase()
    } else {
        norm
    }
}

fn path_segments_overlap(a: &str, b: &str) -> bool {
    if a == "." || b == "." || a == "*" || b == "*" || a == b {
        return true;
    }
    let pa = Path::new(a);
    let pb = Path::new(b);
    pa.starts_with(pb) || pb.starts_with(pa)
}

pub fn scopes_overlap(a: &str, b: &str) -> bool {
    let case_insensitive = cfg!(windows) || is_windows_drive_path(a) || is_windows_drive_path(b);
    let na = scope_key_for_compare(a, case_insensitive);
    let nb = scope_key_for_compare(b, case_insensitive);
    if path_segments_overlap(&na, &nb) {
        return true;
    }
    // Cross-OS absolute path check: if one claim came from Mac (`/Users/.../DevSpace/Org/Repo/sub`)
    // and the other from Windows (`D:\DevSpace\Org\Repo\sub`), compare their portable coordinates.
    if is_cross_os_absolute_path(a)
        && is_cross_os_absolute_path(b)
        && let (Some(ca), Some(cb)) = (
            derive_workspace_coordinate(a),
            derive_workspace_coordinate(b),
        )
        && ca.repo_slug.eq_ignore_ascii_case(&cb.repo_slug)
    {
        let sub_a = scope_key_for_compare(ca.repo_relative_subpath.as_deref().unwrap_or("."), true);
        let sub_b = scope_key_for_compare(cb.repo_relative_subpath.as_deref().unwrap_or("."), true);
        return path_segments_overlap(&sub_a, &sub_b);
    }
    false
}

fn format_blob_handle(digest: &str) -> String {
    if digest.starts_with("blob:") {
        digest.to_owned()
    } else {
        format!("blob:{digest}")
    }
}

pub fn strip_blob_handle(handle: &str) -> &str {
    handle.trim().strip_prefix("blob:").unwrap_or(handle.trim())
}

fn make_concise_preview(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in text.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

// Agreements reference source events in continuity_agreements. Handoffs and
// run receipts share the message envelope, including compacted CAS parts.
pub(super) fn register_schemas(custodian: &mut telostate::Store) -> StoreResult<()> {
    use telostate::{
        IndexFieldSpec,
        IndexValueKind::{Int, Text},
        SchemaSpec,
        SchemaTarget::{DocumentNamespace, EntryKind},
    };
    let index = |name: &str, path: &str, value_kind| IndexFieldSpec {
        field_name: name.into(),
        path: path.into(),
        value_kind,
    };
    let string = json!({"type":"string"});
    let integer = json!({"type":"integer"});
    let lico_schemas = [
        SchemaSpec {
            schema_id: "lico.blackboard".into(),
            target: DocumentNamespace(DOC_BLACKBOARD.into()),
            validation: serde_json::from_value(json!({
                "type":"object","required":["conversationId","revision","content"],
                "properties":{"conversationId":string,"revision":integer,"content":string,
                    "updatedAtUnixMs":{"type":"integer","nullable":true},
                    "updatedByMembershipId":{"type":"string","nullable":true},
                    "sections":{"type":"array","items":{"type":"object","required":["key","revision","content"],
                        "properties":{"key":string,"revision":integer,"content":{"type":"string","nullable":true}}}}}
            }))?,
            indexes: vec![
                index("conversationId", "conversationId", Text),
                index("revision", "revision", Int),
                index("section", "sections[].key", Text),
            ],
        },
        SchemaSpec {
            schema_id: "lico.write_scopes".into(),
            target: DocumentNamespace(DOC_WRITE_SCOPES.into()),
            validation: serde_json::from_value(json!({"type":"array","items":{
                "type":"object","required":["taskId","owner","scope","deliverable","claimedAtMs"],
                "properties":{"taskId":string,"owner":string,"scope":{"type":"array","items":string},
                    "deliverable":string,"parentId":{"type":"string","nullable":true},"claimedAtMs":integer}
            }}))?,
            indexes: vec![
                index("taskId", "[].taskId", Text),
                index("owner", "[].owner", Text),
                index("scope", "[].scope", Text),
            ],
        },
        SchemaSpec {
            schema_id: "lico.runtime_bindings".into(),
            target: DocumentNamespace(DOC_RUNTIME_BINDINGS.into()),
            validation: serde_json::from_value(json!({"type":"array","items":{
                "type":"object","required":["id","membershipId","lane","availability"],
                "properties":{"id":string,"membershipId":string,"lane":string,"availability":string,
                    "runtimeSessionId":{"type":"string","nullable":true},"workingDirectory":{"type":"string","nullable":true}}
            }}))?,
            indexes: vec![
                index("membershipId", "[].membershipId", Text),
                index("lane", "[].lane", Text),
            ],
        },
        SchemaSpec {
            schema_id: "lico.message".into(),
            target: EntryKind(enum_wire(EventKind::Message)?),
            validation: serde_json::from_value(
                json!({"type":"object","required":["sequence","parts"],
                    "properties":{"sequence":integer,
                        "runId":string,"opId":string,"taskId":string,
                        "handoff":{"type":"object","required":["owner","deliverable"],
                            "properties":{"owner":string,"deliverable":string,"scope":{"type":"array","items":string},
                                "parentId":{"type":"string","nullable":true}}},
                        "parts":{"type":"array","items":{
                        "type":"object","required":["id","ordinal","kind"],
                        "properties":{"id":string,"ordinal":integer,"kind":string,"content":string,
                            "preview":string,"blobHandle":string,"sizeBytes":integer}
                    }}}
                }),
            )?,
            indexes: vec![
                index("sequence", "sequence", Int),
                index("partKind", "parts[].kind", Text),
                index("partId", "parts[].id", Text),
                index("owner", "handoff.owner", Text),
                index("taskId", "taskId", Text),
                index("runId", "runId", Text),
                index("opId", "opId", Text),
                index("blobHandle", "parts[].blobHandle", Text),
            ],
        },
    ];
    custodian.register_schemas(&lico_schemas)?;
    Ok(())
}

impl ConversationStore {
    pub fn telostate_blobs_dir(&self) -> Option<PathBuf> {
        self.telostate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .blobs_dir()
            .map(Path::to_path_buf)
    }

    /// Run a closure with exclusive access to the unified `Telostate` store
    /// (`<portable_root>/stores/telostate/telostate.sqlite3` + `entries/` + `blobs/`).
    ///
    /// Never invoke this from inside an active SQLite write transaction on the
    /// connection pool; call it after the pool transaction commits.
    pub fn with_telostate<T>(
        &self,
        f: impl FnOnce(&mut telostate::store::Store) -> StoreResult<T>,
    ) -> StoreResult<T> {
        let mut guard = self
            .telostate
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        f(&mut guard)
    }

    /// Store a heavy work artifact (diff, terminal log, raw tool output) in
    /// `Telostate`'s BLAKE3 content-addressed `blobs/` store and return its `BlobRef`.
    pub fn put_artifact_blob(&self, bytes: &[u8], media_type: &str) -> StoreResult<BlobRef> {
        self.with_telostate(|ts| {
            let mut blob_ref = ts
                .put_blob(bytes, media_type)
                .map_err(|e| anyhow!("telostate_put_blob_failed: {e}"))?;
            blob_ref.role = Some("artifact".to_owned());
            Ok(blob_ref)
        })
    }

    /// Lazily fetch an artifact payload by digest or `blob:<digest>` handle.
    pub fn get_artifact_blob(&self, handle_or_digest: &str) -> StoreResult<Vec<u8>> {
        let digest = strip_blob_handle(handle_or_digest);
        self.with_telostate(|ts| {
            ts.get_blob(digest)
                .map_err(|e| anyhow!("telostate_get_blob_failed: {e}"))
        })
    }

    /// Bind or clear a `<Origin S0, Working St, Telos S*>` triad on a conversation.
    pub fn bind_conversation_telos(
        &self,
        conversation_id: &str,
        telos_id: Option<&str>,
    ) -> StoreResult<Dialogue> {
        self.ensure_telostate_dialogue(conversation_id)?;
        self.with_telostate(|ts| {
            ts.patch_dialogue(PatchDialogueRequest {
                dialogue_id: conversation_id.to_owned(),
                telos_id: Some(telos_id.map(str::to_owned)),
                updated_at_ms: Some(now_ms()),
                ..Default::default()
            })
            .map_err(|e| anyhow!("telostate_bind_telos_failed: {e}"))
        })
    }

    /// Ensure the `Telostate` `Dialogue` row exists for `conversation_id` and
    /// sync its title, archived status, metadata, and `roster` `Document`.
    pub(super) fn sync_telostate_conversation(&self, conversation: &Conversation) {
        let status = if conversation.archived {
            DialogueStatus::Archived
        } else {
            DialogueStatus::Active
        };
        let meta = json!({
            "isGroup": conversation.is_group,
            "pinned": conversation.pinned,
            "strategyRevision": conversation.strategy_revision,
            "assistantMembershipId": conversation.assistant_membership_id,
        });
        let roster_snapshot =
            serde_json::to_value(&conversation.memberships).unwrap_or(Value::Null);
        let _ = self.with_telostate(|ts| {
            let _ = ts.upsert_dialogue(CreateDialogueRequest {
                dialogue_id: conversation.id.clone(),
                title: conversation.title.clone(),
                status: Some(status),
                telos_id: None,
                meta: Some(meta),
                created_at_ms: Some(conversation.created_at_unix_ms),
            });
            let _ = ts.put_document(PutDocumentRequest {
                dialogue_id: conversation.id.clone(),
                doc_id: DOC_ROSTER.to_owned(),
                doc_kind: DOC_ROSTER.to_owned(),
                snapshot: roster_snapshot,
                delta: None,
                expected_revision: None,
                updated_at_ms: Some(conversation.updated_at_unix_ms),
            });
            Ok(())
        });
    }

    pub(super) fn ensure_telostate_dialogue(&self, conversation_id: &str) -> StoreResult<()> {
        let already = self.with_telostate(|ts| Ok(ts.get_dialogue(conversation_id).is_ok()))?;
        if already {
            return Ok(());
        }
        if let Ok(conversation) = self.get(conversation_id) {
            self.sync_telostate_conversation(&conversation);
            return Ok(());
        }
        self.with_telostate(|ts| {
            ts.upsert_dialogue(CreateDialogueRequest {
                dialogue_id: conversation_id.to_owned(),
                title: conversation_id.to_owned(),
                status: Some(DialogueStatus::Active),
                telos_id: None,
                meta: Some(json!({})),
                created_at_ms: Some(now_ms()),
            })
            .map_err(|e| anyhow!("telostate_upsert_dialogue_failed: {e}"))?;
            Ok(())
        })
    }

    /// Mirror a committed `ConversationEvent` into `Telostate`'s append-only
    /// `entries/*.jsonl` + `telostate_entries` + FTS5 + CAS `blobs/` (Law 2).
    /// Oversized parts (> `16 KiB`) are automatically offloaded to CAS `blobs/`
    /// with concise preview + `blob:<blake3>` handles kept on the main timeline.
    pub(super) fn sync_telostate_event(
        &self,
        event: &ConversationEvent,
        idempotency_key: Option<&str>,
    ) {
        if self
            .ensure_telostate_dialogue(&event.conversation_id)
            .is_err()
        {
            return;
        }
        if let Err(error) = self.with_telostate(|ts| {
            let kind_str = enum_wire(event.kind)?;
            let mut blobs = Vec::new();
            let mut compact_parts = Vec::with_capacity(event.parts.len());
            let mut search_chunks = Vec::new();
            for part in &event.parts {
                let part_kind = enum_wire(part.kind).unwrap_or_else(|_| "text".to_owned());
                if matches!(part.kind, EventPartKind::Text | EventPartKind::Reasoning) {
                    search_chunks.push(part.content.as_str());
                }
                if part.content.len() > INLINE_PAYLOAD_LIMIT {
                    let media_type = match part.kind {
                        EventPartKind::Metadata | EventPartKind::Diagnostic => "application/json",
                        _ => "text/plain; charset=utf-8",
                    };
                    if let Ok(mut blob_ref) = ts.put_blob(part.content.as_bytes(), media_type) {
                        blob_ref.role = Some("artifact".to_owned());
                        let handle = format_blob_handle(&blob_ref.digest);
                        compact_parts.push(json!({
                            "id": part.id,
                            "ordinal": part.ordinal,
                            "kind": part_kind,
                            "preview": make_concise_preview(&part.content, 400),
                            "blobHandle": handle,
                            "sizeBytes": blob_ref.size_bytes,
                        }));
                        blobs.push(blob_ref);
                        continue;
                    }
                }
                compact_parts.push(json!({
                    "id": part.id,
                    "ordinal": part.ordinal,
                    "kind": part_kind,
                    "content": part.content,
                }));
            }
            let search_text = search_chunks.join("\n");
            let mut payload = json!({
                "sequence": event.sequence,
                "parts": compact_parts,
            });

            // Only project host metadata. Immutable source parts remain the
            // authority for continuity agreement references and blob previews.
            for part in event
                .parts
                .iter()
                .filter(|part| part.kind == EventPartKind::Metadata)
            {
                let Ok(meta) = serde_json::from_str::<Value>(&part.content) else {
                    continue;
                };
                match meta["kind"].as_str() {
                    Some("handoff") => {
                        if let Some(id) = meta["taskId"].as_str() {
                            payload["taskId"] = json!(id);
                        }
                        if let Some(card) = meta.get("handoff") {
                            payload["handoff"] = card.clone();
                        }
                    }
                    Some("dynamic-room.specialist-turn") => {
                        for key in ["runId", "opId"] {
                            if let Some(value) = meta[key].as_str() {
                                payload[key] = json!(value);
                            }
                        }
                    }
                    _ => {}
                }
            }

            let submission_id = if let Some(key) = idempotency_key {
                ts.enqueue_submission(EnqueueSubmissionRequest {
                    submission_id: None,
                    dialogue_id: event.conversation_id.clone(),
                    idempotency_key: key.to_owned(),
                    actor_id: event.author_membership_id.clone(),
                    kind: kind_str.clone(),
                    payload: payload.clone(),
                    created_at_ms: Some(event.created_at_unix_ms),
                })
                .ok()
                .map(|sub| sub.submission_id)
            } else {
                None
            };

            match ts.get_entry(&event.id) {
                Ok(_) => {
                    ts.update_entry(UpdateEntryRequest {
                        dialogue_id: event.conversation_id.clone(),
                        entry_id: event.id.clone(),
                        finalized: Some(event.finalized),
                        search_text: Some(search_text),
                        payload: Some(payload),
                        blobs: Some(blobs),
                        workspace_commit: None,
                        updated_at_ms: Some(now_ms()),
                    })?;
                }
                Err(telostate::TelostateError::NotFound(_)) => {
                    ts.append_entry(AppendEntryRequest {
                        dialogue_id: event.conversation_id.clone(),
                        entry_id: Some(event.id.clone()),
                        parent_id: None,
                        use_active_leaf_as_parent: Some(true),
                        advance_active_leaf: Some(true),
                        kind: kind_str,
                        actor_id: event.author_membership_id.clone(),
                        causation_id: event.causation_id.clone(),
                        correlation_id: event.correlation_id.clone(),
                        workspace_commit: None,
                        finalized: event.finalized,
                        created_at_ms: Some(event.created_at_unix_ms),
                        search_text,
                        payload,
                        blobs,
                    })?;
                }
                Err(e) => return Err(e.into()),
            }

            if let Some(sub_id) = submission_id {
                let _ = ts.update_submission_status(UpdateSubmissionStatusRequest {
                    submission_id: sub_id.clone(),
                    status: SubmissionStatus::Placed,
                    placed_entry_id: Some(Some(event.id.clone())),
                    updated_at_ms: Some(now_ms()),
                });
                if event.finalized {
                    let _ = ts.update_submission_status(UpdateSubmissionStatusRequest {
                        submission_id: sub_id,
                        status: SubmissionStatus::Done,
                        placed_entry_id: None,
                        updated_at_ms: Some(now_ms()),
                    });
                }
            }
            Ok(())
        }) {
            log::warn!("Telostate event projection failed: {error}");
        }
    }

    pub(super) fn sync_telostate_finalize_event(&self, event_id: &str) {
        if let Ok(Some(conversation_id)) = self.with_connection(|conn| {
            conn.query_row(
                "SELECT conversation_id FROM events WHERE id=?1",
                params![event_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(Into::into)
        }) {
            let _ = self.with_telostate(|ts| {
                if ts.get_entry(event_id).is_ok() {
                    let _ = ts.update_entry(UpdateEntryRequest {
                        dialogue_id: conversation_id,
                        entry_id: event_id.to_owned(),
                        finalized: Some(true),
                        updated_at_ms: Some(now_ms()),
                        ..Default::default()
                    });
                }
                Ok(())
            });
        }
    }

    pub(super) fn sync_telostate_blackboard(&self, board: &RoomBlackboard) {
        let _ = self.ensure_telostate_dialogue(&board.conversation_id);
        let snapshot = serde_json::to_value(board).unwrap_or(Value::Null);
        let _ = self.with_telostate(|ts| {
            let _ = ts.put_document(PutDocumentRequest {
                dialogue_id: board.conversation_id.clone(),
                doc_id: DOC_BLACKBOARD.to_owned(),
                doc_kind: DOC_BLACKBOARD.to_owned(),
                snapshot,
                delta: None,
                expected_revision: None,
                updated_at_ms: board.updated_at_unix_ms.or_else(|| Some(now_ms())),
            });
            Ok(())
        });
    }

    pub(super) fn sync_telostate_blind_room(&self, binding: &ConversationBlindRoomBinding) {
        let _ = self.ensure_telostate_dialogue(&binding.conversation_id);
        let snapshot = serde_json::to_value(binding).unwrap_or(Value::Null);
        let _ = self.with_telostate(|ts| {
            let _ = ts.put_document(PutDocumentRequest {
                dialogue_id: binding.conversation_id.clone(),
                doc_id: DOC_BLIND_ROOM_BINDING.to_owned(),
                doc_kind: DOC_BLIND_ROOM_BINDING.to_owned(),
                snapshot,
                delta: None,
                expected_revision: None,
                updated_at_ms: Some(binding.updated_at_unix_ms),
            });
            Ok(())
        });
    }

    pub(super) fn sync_telostate_runtime_binding(&self, conversation_id: &str) {
        let Ok(bindings) = self.with_connection(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, membership_id, lane, availability, safe_reason,
                        runtime_session_id, runtime_conversation_path, working_directory
                 FROM runtime_bindings
                 WHERE conversation_id=?1
                 ORDER BY membership_id, lane",
            )?;
            let rows = stmt
                .query_map(params![conversation_id], |row| {
                    Ok(json!({
                        "id": row.get::<_, String>(0)?,
                        "membershipId": row.get::<_, String>(1)?,
                        "lane": row.get::<_, String>(2)?,
                        "availability": row.get::<_, String>(3)?,
                        "safeReason": row.get::<_, Option<String>>(4)?,
                        "runtimeSessionId": row.get::<_, Option<String>>(5)?,
                        "runtimeConversationPath": row.get::<_, Option<String>>(6)?,
                        "workingDirectory": row.get::<_, Option<String>>(7)?,
                    }))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        }) else {
            return;
        };
        let _ = self.ensure_telostate_dialogue(conversation_id);
        let snapshot = Value::Array(bindings);
        let _ = self.with_telostate(|ts| {
            let _ = ts.put_document(PutDocumentRequest {
                dialogue_id: conversation_id.to_owned(),
                doc_id: DOC_RUNTIME_BINDINGS.to_owned(),
                doc_kind: DOC_RUNTIME_BINDINGS.to_owned(),
                snapshot,
                delta: None,
                expected_revision: None,
                updated_at_ms: Some(now_ms()),
            });
            Ok(())
        });
    }

    pub(super) fn sync_telostate_begin_task(
        &self,
        scope: &ConversationRuntimeScope,
        agent_id: &str,
        kind: &str,
        replay_policy: ReplayPolicy,
        intent: Value,
    ) {
        let _ = self.ensure_telostate_dialogue(&scope.conversation_id);
        let _ = self.with_telostate(|ts| {
            if ts.get_task(&scope.dispatch_id).is_err() {
                let _ = ts.begin_task(BeginTaskRequest {
                    task_id: Some(scope.dispatch_id.clone()),
                    dialogue_id: scope.conversation_id.clone(),
                    parent_task_id: None,
                    submission_id: None,
                    kind: kind.to_owned(),
                    actor_id: Some(format!("agent:{agent_id}")),
                    initial_phase: Some(TaskPhase::InFlight),
                    replay_policy,
                    max_attempts: Some(3),
                    external_session_id: None,
                    workspace_commit: None,
                    watchdog_deadline_ms: None,
                    intent,
                    created_at_ms: Some(now_ms()),
                });
            } else {
                let _ = ts.mark_task_in_flight(MarkTaskInFlightRequest {
                    task_id: scope.dispatch_id.clone(),
                    watchdog_deadline_ms: None,
                    updated_at_ms: Some(now_ms()),
                });
            }
            Ok(())
        });
    }

    pub(super) fn sync_telostate_bind_task_session(
        &self,
        task_id: &str,
        external_session_id: &str,
    ) {
        if external_session_id.trim().is_empty() {
            return;
        }
        let _ = self.with_telostate(|ts| {
            if ts.get_task(task_id).is_ok() {
                let _ = ts.bind_task_external_session(BindTaskExternalSessionRequest {
                    task_id: task_id.to_owned(),
                    external_session_id: external_session_id.to_owned(),
                    workspace_commit: None,
                    updated_at_ms: Some(now_ms()),
                });
            }
            Ok(())
        });
    }

    pub(super) fn sync_telostate_finish_task(
        &self,
        task_id: &str,
        state: DispatchState,
        terminal: &Value,
        error_code: Option<&str>,
    ) {
        let _ = self.with_telostate(|ts| {
            let Ok(task) = ts.get_task(task_id) else {
                return Ok(());
            };
            if task.phase.is_terminal() {
                return Ok(());
            }
            match state {
                DispatchState::Completed => {
                    let _ = ts.settle_task(SettleTaskRequest {
                        task_id: task_id.to_owned(),
                        outcome: Some(terminal.clone()),
                        workspace_commit: None,
                        updated_at_ms: Some(now_ms()),
                    });
                }
                DispatchState::Cancelled => {
                    let _ = ts.cancel_task(CancelTaskRequest {
                        task_id: task_id.to_owned(),
                        reason: error_code.map(str::to_owned),
                        updated_at_ms: Some(now_ms()),
                    });
                }
                DispatchState::Failed => {
                    let _ = ts.fail_task(FailTaskRequest {
                        task_id: task_id.to_owned(),
                        error_code: error_code.unwrap_or("runtime_dispatch_failed").to_owned(),
                        outcome: Some(terminal.clone()),
                        updated_at_ms: Some(now_ms()),
                    });
                }
                _ => {}
            }
            Ok(())
        });
    }

    pub(super) fn recover_telostate_tasks_on_boot(&self) -> StoreResult<BootRecoveryReport> {
        self.with_telostate(|ts| {
            ts.recover_tasks_on_boot(now_ms())
                .map_err(|e| anyhow!("telostate_boot_recovery_failed: {e}"))
        })
    }

    /// Law 3: List all active write-scope claims in `conversation_id`.
    pub fn list_write_scopes(&self, conversation_id: &str) -> StoreResult<Vec<WriteScopeClaim>> {
        self.with_telostate(|ts| {
            let doc = match ts.get_document(conversation_id, DOC_WRITE_SCOPES) {
                Ok(doc) => doc,
                Err(telostate::TelostateError::NotFound(_)) => return Ok(Vec::new()),
                Err(e) => return Err(anyhow!("telostate_get_write_scopes_failed: {e}")),
            };
            Ok(serde_json::from_value(doc.snapshot)?)
        })
    }

    // Claims and releases both replace the scope document. Serialize the whole
    // read/modify/write across resident and one-shot callers to avoid lost paths.
    fn lock_write_scopes(&self) -> StoreResult<std::fs::File> {
        let lock = lico_foundation::platform::file_security::open_private_lock_file(
            &self.db_path().with_extension("scopes.lock"),
        )?;
        lock.lock()?;
        Ok(lock)
    }

    /// Law 3: Detect path overlaps against active write-scope claims in the same room.
    pub fn check_write_scope_collisions(
        &self,
        conversation_id: &str,
        task_id: &str,
        scope: &[String],
    ) -> StoreResult<Vec<ScopeCollision>> {
        let existing = self.list_write_scopes(conversation_id)?;
        let mut collisions = Vec::new();
        for claim in existing {
            if claim.task_id == task_id {
                continue;
            }
            for proposed in scope {
                for active in &claim.scope {
                    if scopes_overlap(proposed, active) {
                        collisions.push(ScopeCollision {
                            conflicting_task_id: claim.task_id.clone(),
                            conflicting_owner: claim.owner.clone(),
                            claimed_path: normalize_scope_path(proposed),
                            existing_path: normalize_scope_path(active),
                        });
                    }
                }
            }
        }
        Ok(collisions)
    }

    /// Law 3: Claim write scopes for an active task/handoff. If `block_on_collision`
    /// is true and an overlap is detected, returns an error without mutating state.
    /// Otherwise records the claim and returns any collision warnings.
    pub fn claim_write_scope(
        &self,
        conversation_id: &str,
        mut claim: WriteScopeClaim,
        block_on_collision: bool,
    ) -> StoreResult<Vec<ScopeCollision>> {
        self.ensure_telostate_dialogue(conversation_id)?;
        let room_cwd = self.conversation_primary_working_directory(conversation_id);
        claim.scope = claim
            .scope
            .iter()
            .map(|s| normalize_scope_for_workspace(s, room_cwd.as_deref()))
            .collect();
        let _lock = self.lock_write_scopes()?;
        let collisions =
            self.check_write_scope_collisions(conversation_id, &claim.task_id, &claim.scope)?;
        if block_on_collision && !collisions.is_empty() {
            return Err(anyhow!(
                "write_scope_collision: {} overlaps active claim by {}",
                collisions[0].claimed_path,
                collisions[0].conflicting_owner
            ));
        }
        let mut claims = self.list_write_scopes(conversation_id)?;
        claims.retain(|existing| existing.task_id != claim.task_id);
        let delta = serde_json::to_value(&claim)?;
        claims.push(claim);
        let snapshot = serde_json::to_value(&claims)?;
        self.with_telostate(|ts| {
            ts.put_document(PutDocumentRequest {
                dialogue_id: conversation_id.to_owned(),
                doc_id: DOC_WRITE_SCOPES.to_owned(),
                doc_kind: DOC_WRITE_SCOPES.to_owned(),
                snapshot,
                delta: Some(json!({"op": "claim", "claim": delta})),
                expected_revision: None,
                updated_at_ms: Some(now_ms()),
            })
            .map_err(|e| anyhow!("telostate_put_write_scopes_failed: {e}"))?;
            Ok(())
        })?;
        Ok(collisions)
    }

    /// Law 3: Release a completed or cancelled task's write-scope claim.
    pub fn release_write_scope(&self, conversation_id: &str, task_id: &str) -> StoreResult<bool> {
        let _lock = self.lock_write_scopes()?;
        let mut claims = self.list_write_scopes(conversation_id)?;
        let before = claims.len();
        claims.retain(|existing| existing.task_id != task_id);
        if claims.len() == before {
            return Ok(false);
        }
        let snapshot = serde_json::to_value(&claims)?;
        self.with_telostate(|ts| {
            ts.put_document(PutDocumentRequest {
                dialogue_id: conversation_id.to_owned(),
                doc_id: DOC_WRITE_SCOPES.to_owned(),
                doc_kind: DOC_WRITE_SCOPES.to_owned(),
                snapshot,
                delta: Some(json!({"op": "release", "taskId": task_id})),
                expected_revision: None,
                updated_at_ms: Some(now_ms()),
            })
            .map_err(|e| anyhow!("telostate_release_write_scopes_failed: {e}"))?;
            Ok(())
        })?;
        Ok(true)
    }

    /// Law 5: Emit a native one-click HITL decision card and park the `Telostate`
    /// `Task` in `TaskPhase::Suspended` (`0` CPU, `0` polling).
    pub fn request_decision(
        &self,
        conversation_id: &str,
        author_membership_id: Option<&str>,
        request: &DecisionRequest,
    ) -> StoreResult<(ConversationEvent, Task)> {
        validate_identifier(conversation_id, "conversation_id")?;
        validate_required_text(&request.task_id, "task_id")?;
        validate_required_text(&request.question, "question")?;
        anyhow::ensure!(!request.options.is_empty(), "decision_options_required");
        self.ensure_telostate_dialogue(conversation_id)?;

        let card_json = json!({
            "kind": "decision_request",
            "taskId": request.task_id,
            "question": request.question,
            "options": request.options,
            "impactScope": request.impact_scope,
            "status": "pending",
        });
        let summary_lines: Vec<String> = request
            .options
            .iter()
            .enumerate()
            .map(|(i, opt)| {
                let rec = if opt.recommended {
                    " [Recommended]"
                } else {
                    ""
                };
                format!("{}. {}{}", i + 1, opt.label, rec)
            })
            .collect();
        let readable = format!(
            "[Decision Required] {}\n{}",
            request.question,
            summary_lines.join("\n")
        );
        let event = self.append_event(
            conversation_id,
            author_membership_id,
            EventKind::Message,
            &[
                NewEventPart {
                    id: String::new(),
                    kind: EventPartKind::Text,
                    content: readable,
                },
                NewEventPart {
                    id: String::new(),
                    kind: EventPartKind::Metadata,
                    content: card_json.to_string(),
                },
            ],
            None,
            Some(&request.task_id),
            true,
        )?;

        let task = self.with_telostate(|ts| {
            if ts.get_task(&request.task_id).is_err() {
                ts.begin_task(BeginTaskRequest {
                    task_id: Some(request.task_id.clone()),
                    dialogue_id: conversation_id.to_owned(),
                    parent_task_id: None,
                    submission_id: None,
                    kind: "decision".to_owned(),
                    actor_id: author_membership_id.map(str::to_owned),
                    initial_phase: Some(TaskPhase::InFlight),
                    replay_policy: ReplayPolicy::ReplaySafe,
                    max_attempts: Some(3),
                    external_session_id: None,
                    workspace_commit: None,
                    watchdog_deadline_ms: None,
                    intent: card_json.clone(),
                    created_at_ms: Some(now_ms()),
                })
                .map_err(|e| anyhow!("telostate_begin_decision_task_failed: {e}"))?;
            }
            ts.suspend_task(SuspendTaskRequest {
                task_id: request.task_id.clone(),
                reason: Some(card_json),
                updated_at_ms: Some(now_ms()),
            })
            .map_err(|e| anyhow!("telostate_suspend_task_failed: {e}"))
        })?;
        Ok((event, task))
    }

    /// Count unresolved (`Suspended`) HITL decision cards in `conversation_id`.
    pub fn suspended_decision_count(&self, conversation_id: &str) -> StoreResult<usize> {
        validate_identifier(conversation_id, "conversation_id")?;
        self.with_connection(|db| {
            let exists: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='telostate_tasks')",
                [],
                |r| r.get(0),
            )?;
            if !exists {
                return Ok(0);
            }
            let count: i64 = db.query_row(
                "SELECT COUNT(*) FROM telostate_tasks WHERE dialogue_id = ?1 AND kind = 'decision' AND phase = 'suspended'",
                [conversation_id],
                |r| r.get(0),
            )?;
            Ok(count.max(0) as usize)
        })
    }

    fn recent_decision_batch_lines(&self, conversation_id: &str) -> StoreResult<Vec<String>> {
        let page = self.page_events(conversation_id, None, 32)?;
        let mut lines = Vec::new();
        for event in page.events.iter().rev() {
            let meta = event
                .parts
                .iter()
                .find(|part| part.kind == EventPartKind::Metadata)
                .and_then(|part| serde_json::from_str::<Value>(&part.content).ok());
            let kind = meta
                .as_ref()
                .and_then(|value| value.get("kind"))
                .and_then(Value::as_str);
            match kind {
                Some("decision_response") => {
                    if let Some(m) = meta.as_ref() {
                        let tid = m.get("taskId").and_then(Value::as_str).unwrap_or_default();
                        let cid = m
                            .get("chosenOptionId")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        let note = m
                            .get("note")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        if !tid.is_empty() && !cid.is_empty() {
                            let line = match note {
                                Some(n) => format!("[Decision Selected] ({tid}) {cid} — {n}"),
                                None => format!("[Decision Selected] ({tid}) {cid}"),
                            };
                            lines.push(line);
                        }
                    }
                }
                Some("decision_request") => continue,
                _ => break,
            }
        }
        lines.reverse();
        Ok(lines)
    }

    /// Law 5: Record the human's chosen option for a decision card and wake the
    /// `Suspended` `Telostate` `Task` (`Suspended -> Pending`).
    pub fn resolve_decision(
        &self,
        conversation_id: &str,
        actor_membership_id: Option<&str>,
        task_id: &str,
        chosen_option_id: &str,
        note: Option<&str>,
    ) -> StoreResult<(ConversationEvent, Task)> {
        validate_identifier(conversation_id, "conversation_id")?;
        validate_required_text(task_id, "task_id")?;
        validate_required_text(chosen_option_id, "chosen_option_id")?;
        let task = self.with_telostate(|ts| {
            ts.wake_task(WakeTaskRequest {
                task_id: task_id.to_owned(),
                updated_at_ms: Some(now_ms()),
            })
            .map_err(|e| anyhow!("telostate_wake_task_failed: {e}"))
        })?;
        let remaining = self.suspended_decision_count(conversation_id).unwrap_or(0);
        let response_json = json!({
            "kind": "decision_response",
            "taskId": task_id,
            "chosenOptionId": chosen_option_id,
            "note": note,
        });
        let single_line = match note.map(str::trim).filter(|n| !n.is_empty()) {
            Some(note) => format!("[Decision Selected] ({task_id}) {chosen_option_id} — {note}"),
            None => format!("[Decision Selected] ({task_id}) {chosen_option_id}"),
        };
        let readable = if remaining == 0 {
            let mut batch = self
                .recent_decision_batch_lines(conversation_id)
                .unwrap_or_default();
            batch.push(single_line);
            batch.join("\n")
        } else {
            single_line
        };
        let event = self.append_event(
            conversation_id,
            actor_membership_id,
            EventKind::Message,
            &[
                NewEventPart {
                    id: String::new(),
                    kind: EventPartKind::Text,
                    content: readable,
                },
                NewEventPart {
                    id: String::new(),
                    kind: EventPartKind::Metadata,
                    content: response_json.to_string(),
                },
            ],
            None,
            Some(task_id),
            true,
        )?;
        Ok((event, task))
    }

    /// Law 2: Compose a concise, bounded wake context for an Agent joining or
    /// waking in a room: Blackboard consensus + Telos anchor + last N concise
    /// main entries (with `blob:<digest>` handles) + active tasks & write scopes.
    pub fn compose_agent_wake_context(
        &self,
        conversation_id: &str,
        actor_id: Option<&str>,
        recent_limit: usize,
    ) -> StoreResult<AgentWakeContext> {
        let blackboard = self.room_blackboard(conversation_id).ok();
        let active_write_scopes = self.list_write_scopes(conversation_id).unwrap_or_default();
        let limit = recent_limit.clamp(1, 100);
        let (telos_id, telos_anchor, entries, tasks) = self.with_telostate(|ts| {
            let dialogue = ts.get_dialogue(conversation_id).ok();
            let telos_id = dialogue.and_then(|d| d.telos_id);
            let telos_anchor = telos_id
                .as_deref()
                .and_then(|tid| ts.get_triad(tid).ok())
                .map(|triad| telostate::model::AnchorProjection {
                    anchor_id: triad.telos_id,
                    epoch: triad.origin.epoch,
                    status: triad.status,
                    origin_hint: triad.origin.summary,
                    baseline_ref: triad.origin.baseline_ref,
                    goal_hint: triad.telos.objective,
                    working_summary: triad.working.compact_summary(),
                    unsatisfied_conditions: triad
                        .telos
                        .conditions
                        .into_iter()
                        .filter(|c| !c.satisfied)
                        .map(|c| c.condition_id)
                        .collect(),
                });
            let mut entries = ts
                .list_entries(ListEntriesRequest {
                    dialogue_id: conversation_id.to_owned(),
                    limit: Some(limit),
                    ..Default::default()
                })
                .unwrap_or_default();
            if entries.len() > limit {
                entries = entries.split_off(entries.len() - limit);
            }
            let tasks = ts
                .list_tasks(ListTasksRequest {
                    dialogue_id: Some(conversation_id.to_owned()),
                    phases: vec![
                        TaskPhase::Pending,
                        TaskPhase::InFlight,
                        TaskPhase::Suspended,
                        TaskPhase::InDoubt,
                    ],
                    ..Default::default()
                })
                .unwrap_or_default();
            Ok((telos_id, telos_anchor, entries, tasks))
        })?;

        let active_tasks = if let Some(actor) = actor_id {
            tasks
                .into_iter()
                .filter(|t| t.actor_id.as_deref() == Some(actor) || t.actor_id.is_none())
                .collect()
        } else {
            tasks
        };

        let recent_entries = entries.into_iter().map(entry_to_concise_timeline).collect();

        Ok(AgentWakeContext {
            conversation_id: conversation_id.to_owned(),
            blackboard,
            telos_id,
            telos_anchor,
            recent_entries,
            active_tasks,
            active_write_scopes,
        })
    }

    /// Read a `Telostate` `Document` directly for inspection or tests.
    pub fn telostate_document(
        &self,
        dialogue_id: &str,
        doc_id: &str,
    ) -> StoreResult<Option<Document>> {
        self.with_telostate(|ts| match ts.get_document(dialogue_id, doc_id) {
            Ok(doc) => Ok(Some(doc)),
            Err(telostate::TelostateError::NotFound(_)) => Ok(None),
            Err(e) => Err(anyhow!("telostate_get_document_failed: {e}")),
        })
    }

    /// Return the primary configured working directory for `conversation_id`,
    /// preferring the room's active assistant binding and falling back to any
    /// runtime binding or `prism_room_sessions.handoff_cwd`.
    pub fn conversation_primary_working_directory(&self, conversation_id: &str) -> Option<String> {
        self.with_connection(|db| {
            let from_binding: Option<String> = db
                .query_row(
                    "SELECT rb.working_directory
                     FROM runtime_bindings rb
                     LEFT JOIN conversations c ON c.id = rb.conversation_id
                     WHERE rb.conversation_id = ?1
                       AND rb.working_directory IS NOT NULL
                       AND TRIM(rb.working_directory) != ''
                     ORDER BY (rb.membership_id = c.assistant_membership_id) DESC, rb.rowid DESC
                     LIMIT 1",
                    [conversation_id],
                    |r| r.get(0),
                )
                .optional()?;
            if from_binding.is_some() {
                return Ok(from_binding);
            }
            if table_exists(db, "prism_room_sessions")? {
                let from_prism: Option<String> = db
                    .query_row(
                        "SELECT handoff_cwd FROM prism_room_sessions
                         WHERE conversation_id = ?1
                           AND handoff_cwd IS NOT NULL
                           AND TRIM(handoff_cwd) != ''",
                        [conversation_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                return Ok(from_prism);
            }
            Ok(None)
        })
        .ok()
        .flatten()
    }

    /// List `Telostate` entries directly for a dialogue (used by `lico tail` & `lico_tail`).
    pub fn telostate_entries(
        &self,
        conversation_id: &str,
        after_seq: Option<u64>,
        limit: usize,
    ) -> StoreResult<Vec<Entry>> {
        self.with_telostate(|ts| {
            ts.list_entries(ListEntriesRequest {
                dialogue_id: conversation_id.to_owned(),
                after_seq,
                limit: Some(limit.clamp(1, 500)),
                ..Default::default()
            })
            .map_err(|e| anyhow!("telostate_list_entries_failed: {e}"))
        })
    }
}

fn entry_to_concise_timeline(entry: Entry) -> ConciseTimelineEntry {
    let blob_handles: Vec<String> = entry
        .blobs
        .iter()
        .map(|b| format_blob_handle(&b.digest))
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
                    serde_json::from_value::<HandoffCard>(parsed.get("handoff")?.clone()).ok()
                } else {
                    None
                }
            })
        });
    let summary = if !entry.search_text.trim().is_empty() {
        make_concise_preview(entry.search_text.trim(), 280)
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
}

#[cfg(test)]
mod cross_os_scope_tests {
    use super::*;

    #[test]
    fn derives_identical_workspace_coordinate_for_mac_and_windows_paths() {
        let mac =
            derive_workspace_coordinate("/Users/__nonexistent_host__/DevSpace/LicoLand/LicoUp-CLI")
                .unwrap();
        let win = derive_workspace_coordinate(r"D:\DevSpace\LicoLand\LicoUp-CLI").unwrap();
        let win_verbatim =
            derive_workspace_coordinate(r"\\?\D:\DevSpace\LicoLand\LicoUp-CLI").unwrap();
        assert_eq!(mac.repo_slug, "LicoLand/LicoUp-CLI");
        assert_eq!(mac, win);
        assert_eq!(mac, win_verbatim);

        let sub_win =
            derive_workspace_coordinate(r"D:\DevSpace\LicoLand\LicoUp-CLI\crates\lico-network")
                .unwrap();
        assert_eq!(sub_win.repo_slug, "LicoLand/LicoUp-CLI");
        assert_eq!(
            sub_win.repo_relative_subpath.as_deref(),
            Some("crates/lico-network")
        );
    }

    #[test]
    fn normalizes_and_matches_scopes_across_macos_and_windows() {
        assert_eq!(
            normalize_scope_for_workspace(
                r"D:\DevSpace\LicoLand\LicoUp-CLI\crates\lico-network\src\blind_rooms.rs",
                Some(r"d:\devspace\licoland\licoup-cli"),
            ),
            "crates/lico-network/src/blind_rooms.rs"
        );
        assert_eq!(
            normalize_scope_for_workspace(
                "/Users/__nonexistent_host__/DevSpace/LicoLand/LicoUp-CLI/crates/lico-network/src/blind_rooms.rs",
                Some("/Users/__nonexistent_host__/DevSpace/LicoLand/LicoUp-CLI"),
            ),
            "crates/lico-network/src/blind_rooms.rs"
        );
        // Direct cross-OS collision detection even if raw absolute paths were persisted.
        assert!(scopes_overlap(
            "/Users/__nonexistent_host__/DevSpace/LicoLand/LicoUp-CLI/crates/lico-network/src/blind_rooms.rs",
            r"D:\DevSpace\LicoLand\LicoUp-CLI\Crates\Lico-Network",
        ));
        assert!(!scopes_overlap(
            "/Users/__nonexistent_host__/DevSpace/LicoLand/LicoUp-CLI/crates/lico-network",
            r"D:\DevSpace\LicoLand\LicoUp-CLI\crates\lico-foundation",
        ));
    }

    #[test]
    fn resolves_foreign_os_working_directory_against_local_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let local_repo = tmp.path().join("LicoLand").join("LicoUp-CLI");
        std::fs::create_dir_all(&local_repo).unwrap();

        // Use guaranteed non-existent foreign paths for both Windows and POSIX
        // so an ambient checkout on the test host never short-circuits `local_roots`.
        let resolved_win = resolve_portable_working_directory(
            r"Z:\__nonexistent_host__\DevSpace\LicoLand\LicoUp-CLI",
            None,
            &[tmp.path().to_path_buf()],
        )
        .unwrap();
        assert_eq!(resolved_win, local_repo);

        let resolved_posix = resolve_portable_working_directory(
            "/Users/__nonexistent_host__/DevSpace/LicoLand/LicoUp-CLI",
            None,
            &[tmp.path().to_path_buf()],
        )
        .unwrap();
        assert_eq!(resolved_posix, local_repo);
    }
}

#[cfg(test)]
mod schema_tests {
    use super::*;

    #[test]
    fn projections_survive_reopen_and_reject_malformed_registered_documents() -> StoreResult<()> {
        let root = tempfile::tempdir()?;
        let store = ConversationStore::open(root.path())?;
        store.claim_write_scope(
            "room",
            WriteScopeClaim {
                task_id: "task".into(),
                owner: "agent".into(),
                scope: vec!["src".into()],
                deliverable: String::new(),
                parent_id: None,
                claimed_at_ms: 12,
            },
            false,
        )?;
        drop(store);
        let store = ConversationStore::open(root.path())?;
        store.with_telostate(|ts| {
            let document = |kind: &str, snapshot: Value| PutDocumentRequest {
                dialogue_id: "room".into(),
                doc_id: kind.into(),
                doc_kind: kind.into(),
                snapshot,
                delta: None,
                expected_revision: None,
                updated_at_ms: None,
            };
            for (kind, value) in [
                (DOC_WRITE_SCOPES, json!([{"owner":5}])),
                (
                    DOC_BLACKBOARD,
                    json!({"conversationId":"room","content":"bad","revision":"text"}),
                ),
            ] {
                assert!(matches!(
                    ts.put_document(document(kind, value)),
                    Err(telostate::TelostateError::SchemaValidation { .. })
                ));
            }
            ts.put_document(document("opaque", json!({"any":true})))?;
            let claims = ts.query_by_schema_field(telostate::QueryBySchemaFieldRequest {
                schema_id: "lico.write_scopes".into(),
                field_name: "owner".into(),
                value: "agent".into(),
                dialogue_id: Some("room".into()),
                limit: None,
                offset: None,
                include_payload: true,
            })?;
            assert_eq!(claims.len(), 1);
            assert_eq!(claims[0].target_id, DOC_WRITE_SCOPES);
            Ok(())
        })
    }
}
