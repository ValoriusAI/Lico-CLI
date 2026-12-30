//! Read only canonical public text. Neither raw execution nor request payloads
//! are recall sources. ACL, binding, revocation and content share one snapshot.
use super::*;
use crate::continuity::{
    ContinuitySourceOwnerKind, ContinuitySourceRef, ContinuitySourceValidity,
    ContinuityVisibilityScope,
};

#[derive(Serialize)]
#[serde(tag = "status")]
pub enum Recall {
    ScopeDenied,
    SourceRevoked,
    Current { agreements: Vec<Statement> },
    Archived { text: String },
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
    Ok(Recall::Current { agreements })
}

pub fn peer_recall(
    root: &Path,
    caller: &str,
    member: &str,
    agent: &str,
    source: &str,
    event: Option<&str>,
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
    let Some(id) = event else {
        return agreements(&tx, source, true);
    };
    if revoked(&tx, source, id)? {
        return Ok(Recall::SourceRevoked);
    }
    let archived:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM rotation_turns t
        JOIN rotation_sessions s ON s.id=t.session JOIN archived_native_sessions a
        ON a.native_session_id=s.native AND a.agent_id=s.agent AND a.conversation_id=s.conversation_id
        WHERE s.conversation_id=? AND t.event_id=?)",params![source,id],|r|r.get(0))?;
    if archived && let Some(text) = event_text(&tx, source, id, None)? {
        return Ok(Recall::Archived {
            text: bounded(&text, 8192).to_owned(),
        });
    }
    Ok(Recall::ScopeDenied)
}
