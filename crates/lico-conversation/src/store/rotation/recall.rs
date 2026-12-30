//! Read only canonical public text. Neither raw execution nor request payloads
//! are recall sources. ACL, binding, revocation and content share one snapshot.
use super::*;
use crate::continuity::{
    ContinuitySourceOwnerKind, ContinuitySourceRef, ContinuitySourceValidity,
    ContinuityVisibilityScope,
};
use anyhow::ensure;

#[derive(Serialize)]
#[serde(tag = "status")]
pub enum Recall {
    ScopeDenied,
    SourceRevoked,
    Current {
        agreements: Vec<Statement>,
        blackboard: Vec<Statement>,
    },
    Search {
        hits: Vec<Statement>,
    },
    #[serde(skip)]
    Run(RunWindow),
    Archived {
        text: String,
    },
}

// Never serialize provider identifiers or raw window metadata to the caller.
pub struct RunWindow {
    pub agent: String,
    pub session: String,
    pub turn: String,
    pub window: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Statement {
    pub event_id: String,
    pub revision: i64,
    pub text: String,
}

pub(super) fn owner(db: &Connection, room: &str) -> StoreResult<Option<(String, String)>> {
    Ok(db.query_row("SELECT p.id,p.display_name FROM principals p JOIN memberships m ON p.id=m.principal_id
        WHERE m.conversation_id=? AND m.status='active' AND m.access='owner' AND p.kind='human'
        AND NOT EXISTS(SELECT 1 FROM conversation_blind_room_bindings b WHERE b.conversation_id=m.conversation_id)
        GROUP BY m.conversation_id HAVING count(*)=1",[room],|r|Ok((r.get(0)?,r.get(1)?))).optional()?)
}

pub(super) fn revoked(db: &Connection, room: &str, id: &str) -> StoreResult<bool> {
    if !table_exists(db, "continuity_source_revocations")? {
        return Ok(false);
    }
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM continuity_source_revocations
        WHERE conversation_id=?1 AND (opaque_id=?2 OR opaque_id IN (SELECT id FROM event_parts WHERE event_id=?2)))",
        params![room,id],|r|r.get(0))?)
}

pub(super) fn event_text(
    db: &Connection,
    room: &str,
    id: &str,
    part: Option<&str>,
) -> StoreResult<Option<String>> {
    Ok(db.query_row(
        "SELECT group_concat(p.content,'' ORDER BY p.ordinal)
        FROM events e JOIN event_parts p ON p.event_id=e.id
        WHERE e.conversation_id=?1 AND e.id=?2 AND e.finalized=1 AND p.kind='text'
        AND (?3 IS NULL OR p.id=?3)",
        params![room, id, part],
        |r| r.get(0),
    )?)
}

pub(super) fn agreements(db: &Connection, room: &str, strict: bool) -> StoreResult<Recall> {
    let mut agreements = Vec::new();
    if table_exists(db, "continuity_agreements")? {
        let mut q = db.prepare(
            "SELECT statement_ref,effective_revision,id FROM continuity_agreements
            WHERE conversation_id=?1 AND superseded_by IS NULL AND deleted_at IS NULL
            AND valid_from<=?2 AND (valid_until IS NULL OR valid_until>?2)
            ORDER BY effective_revision DESC,id DESC LIMIT 32",
        )?;
        let mut rows = q.query(params![room, now_ms()])?;
        while let Some(row) = rows.next()? {
            let source: ContinuitySourceRef = serde_json::from_str(&row.get::<_, String>(0)?)?;
            let id = source.opaque_id;
            if source.validity == ContinuitySourceValidity::Revoked
                || revoked(db, room, &id)?
                || revoked(db, room, &row.get::<_, String>(2)?)?
            {
                if strict {
                    return Ok(Recall::SourceRevoked);
                }
                continue;
            }
            if source.validity != ContinuitySourceValidity::Current
                || source.visibility_scope != ContinuityVisibilityScope::Conversation
                || !matches!(
                    source.owner_kind,
                    ContinuitySourceOwnerKind::Event
                        | ContinuitySourceOwnerKind::Part
                        | ContinuitySourceOwnerKind::Span
                )
            {
                continue;
            }
            let Some(body) = event_text(db, room, &id, source.part_id.as_deref())? else {
                continue;
            };
            let text = if let Some(span) = source.span {
                let Some(s) =
                    body.get(usize::try_from(span.start_byte)?..usize::try_from(span.end_byte)?)
                else {
                    continue;
                };
                s
            } else {
                &body
            };
            agreements.push(Statement {
                event_id: id,
                revision: row.get(1)?,
                text: bounded(text, 2048).to_owned(),
            });
        }
    }
    let mut blackboard = Vec::new();
    if table_exists(db, "room_blackboards")? {
        let mut q = db.prepare(
            "SELECT 'board',revision,content FROM room_blackboards
            WHERE conversation_id=?1 AND revision>0 AND trim(content)<>''
            UNION ALL SELECT 'section:'||section_key,revision,content FROM room_blackboard_sections
            WHERE conversation_id=?1 AND revision>0 AND trim(content)<>'' ORDER BY 1",
        )?;
        let mut rows = q.query([room])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let text: String = row.get(2)?;
            if text.trim().is_empty() {
                continue;
            }
            if revoked(db, room, &id)? {
                if strict {
                    return Ok(Recall::SourceRevoked);
                }
                continue;
            }
            blackboard.push(Statement {
                event_id: id,
                revision: row.get(1)?,
                text: bounded(&text, 2048).into(),
            });
        }
    }
    Ok(Recall::Current {
        agreements,
        blackboard,
    })
}

pub fn peer_recall(
    root: &Path,
    caller: &str,
    member: &str,
    agent: &str,
    source: &str,
    event: Option<&str>,
) -> StoreResult<Recall> {
    recall_request(
        root,
        caller,
        member,
        agent,
        source,
        event.map_or(RecallRequest::Current, RecallRequest::Event),
    )
}

pub enum RecallRequest<'a> {
    Current,
    Event(&'a str),
    Run(&'a str),
    Search { query: &'a str, limit: usize },
}

pub fn recall_request(
    root: &Path,
    caller: &str,
    member: &str,
    agent: &str,
    source: &str,
    request: RecallRequest<'_>,
) -> StoreResult<Recall> {
    let mut db = Connection::open_with_flags(
        canonical_database_path(root),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let tx = db.transaction()?;
    let active:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM memberships m JOIN principals p ON p.id=m.principal_id
        WHERE m.conversation_id=? AND m.id=? AND m.status='active' AND p.kind='agent' AND p.agent_id=?)",
        params![caller,member,agent],|r|r.get(0))?;
    let (Some((a, _)), Some((b, _))) = (owner(&tx, caller)?, owner(&tx, source)?) else {
        return Ok(Recall::ScopeDenied);
    };
    if !active || a != b {
        return Ok(Recall::ScopeDenied);
    }
    if revoked(&tx, source, source)? {
        return Ok(Recall::SourceRevoked);
    }
    match request {
        RecallRequest::Current => agreements(&tx, source, true),
        RecallRequest::Event(id) => {
            if revoked(&tx, source, id)? {
                return Ok(Recall::SourceRevoked);
            }
            if let Some(text) = event_text(&tx, source, id, None)? {
                return Ok(Recall::Archived {
                    text: bounded(&text, 8192).into(),
                });
            }
            Ok(Recall::ScopeDenied)
        }
        RecallRequest::Search { query, limit } => {
            ensure!(
                !query.trim().is_empty() && query.len() <= 256 && (1..=50).contains(&limit),
                "invalid_request"
            );
            let mut q=tx.prepare("SELECT e.id,e.sequence,p.content FROM
                (SELECT id,sequence FROM events WHERE conversation_id=?1 AND finalized=1 ORDER BY sequence DESC LIMIT 512) e
                JOIN event_parts p ON p.event_id=e.id WHERE p.kind='text' AND instr(p.content,?2)>0
                ORDER BY e.sequence DESC,p.ordinal LIMIT 512")?;
            let mut rows = q.query(params![source, query])?;
            let mut hits = Vec::new();
            let mut removed = false;
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                if revoked(&tx, source, &id)? {
                    removed = true;
                    continue;
                }
                let text: String = row.get(2)?;
                let start = text
                    .floor_char_boundary(text.find(query).unwrap_or_default().saturating_sub(96));
                hits.push(Statement {
                    event_id: id,
                    revision: row.get(1)?,
                    text: bounded(text.get(start..).unwrap_or_default(), 512).into(),
                });
                if hits.len() >= limit {
                    break;
                }
            }
            if removed && hits.is_empty() {
                return Ok(Recall::SourceRevoked);
            }
            Ok(Recall::Search { hits })
        }
        RecallRequest::Run(id) => {
            if revoked(&tx, source, id)? {
                return Ok(Recall::SourceRevoked);
            }
            let row=tx.query_row("SELECT result_event_id,notice_event_id,agent_id,coalesce(native_session_id,''),coalesce(native_turn_id,id),coalesce(context_window,'')
                FROM prism_runs WHERE conversation_id=? AND id=? AND settled_at IS NOT NULL AND posture<>'backstage'",
                params![source,id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,RunWindow{agent:r.get(2)?,session:r.get(3)?,turn:r.get(4)?,window:r.get(5)?}))).optional()?;
            let Some((event, notice, window)) = row else {
                return Ok(Recall::ScopeDenied);
            };
            if revoked(&tx, source, &event)? || revoked(&tx, source, &notice)? {
                return Ok(Recall::SourceRevoked);
            }
            Ok(Recall::Run(window))
        }
    }
}
