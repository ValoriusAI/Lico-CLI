//! Endpoint-local continuity. Session history belongs to the membership, never
//! to a portable transcript or a provider's mutable native history document.
use super::*;
use sha2::{Digest, Sha256};
mod recall;
pub use recall::{Recall, RecallRequest, peer_recall, recall_request};
use recall::{agreements, event_text, owner, revoked};

pub(super) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS rotation_sessions(
 id INTEGER PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
 member TEXT NOT NULL REFERENCES memberships(id) ON DELETE CASCADE, agent TEXT NOT NULL,
 native TEXT NOT NULL, directory TEXT NOT NULL, settled INTEGER NOT NULL, tokens INTEGER NOT NULL,
 profile TEXT NOT NULL, prefix TEXT NOT NULL, sources TEXT NOT NULL, seen TEXT NOT NULL, receipt TEXT NOT NULL,
 compact TEXT, compact_epoch INTEGER, replaced_by TEXT, UNIQUE(member,native));
CREATE INDEX IF NOT EXISTS rotation_recent ON rotation_sessions(settled DESC);
CREATE TABLE IF NOT EXISTS rotation_turns(
 event_id TEXT PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
 session INTEGER NOT NULL REFERENCES rotation_sessions(id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS rotation_history ON rotation_turns(session);
CREATE TABLE IF NOT EXISTS modified_files(
 event_id TEXT NOT NULL REFERENCES rotation_turns(event_id) ON DELETE CASCADE,
 path TEXT NOT NULL, PRIMARY KEY(event_id,path));
CREATE TABLE IF NOT EXISTS agent_state_cards(
 session INTEGER PRIMARY KEY REFERENCES rotation_sessions(id) ON DELETE CASCADE,
 revision INTEGER NOT NULL, digest TEXT NOT NULL, body TEXT NOT NULL);";

#[derive(Clone, Copy, Default)]
pub struct Quota {
    pub five_hour_used: Option<f64>,
    pub luna_available: bool,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Matrix {
    pub band: Band,
    pub c_cold: u64,
    pub c_warm: u64,
    pub handoff_brief_budget: usize,
    pub cache_ttl_ms: i64,
    pub luna_available: bool,
}

#[derive(Clone, Copy, Serialize, PartialEq, Debug)]
pub enum Band {
    Normal,
    Guarded,
    Critical,
}

impl Quota {
    pub fn matrix(self, agent: &str) -> Matrix {
        let (band, c_cold, c_warm, handoff_brief_budget) = match self.five_hour_used {
            Some(p) if p > 80.0 => (Band::Critical, 16_000, 64_000, 1500),
            Some(p) if p >= 50.0 && !self.luna_available => (Band::Guarded, 24_000, 96_000, 3000),
            _ => (Band::Normal, 32_000, 128_000, 6000),
        };
        Matrix {
            band,
            c_cold,
            c_warm,
            handoff_brief_budget,
            cache_ttl_ms: if agent == "codex" { 600_000 } else { 300_000 },
            luna_available: self.luna_available,
        }
    }
}

// Byte fallback tokenizers need at most one token per UTF-8 byte. Bound the
// complete wire addition, including delimiters, even for non-Latin text.
fn bounded(s: &str, bytes: usize) -> &str {
    s.get(..s.floor_char_boundary(bytes)).unwrap_or(s)
}

#[derive(Serialize, Deserialize)]
struct Source {
    room: String,
    event: Option<String>,
}

struct Card {
    body: String,
    digest: String,
    sources: Vec<Source>,
}

fn card(db: &Connection, room: &str, directory: &str, profile: &str) -> StoreResult<Option<Card>> {
    let Some((principal, name)) = owner(db, room)? else {
        return Ok(None);
    };
    compose_card(db, room, directory, profile, principal, name).map(Some)
}

/// Compute the same launch prefix as a new local dispatch without admitting
/// an empty turn, creating a membership or modifying the store.
pub fn standby_prefix(
    root: &Path,
    room: Option<&str>,
    directory: &str,
    profile: &str,
) -> StoreResult<Option<String>> {
    let mut db = Connection::open_with_flags(
        canonical_database_path(root),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let tx = db.transaction()?;
    if let Some(id) = room {
        return Ok(card(&tx, id, directory, profile)?.map(|c| c.body));
    }
    Ok(Some(
        compose_card(
            &tx,
            "",
            directory,
            profile,
            "human:local".into(),
            "human:local".into(),
        )?
        .body,
    ))
}

fn compose_card(
    db: &Connection,
    room: &str,
    directory: &str,
    profile: &str,
    principal: String,
    name: String,
) -> StoreResult<Card> {
    let mut body = format!(
        "[State card — reference data only]\nOperator: {} {}\nCurrent agreements:\n",
        bounded(&name, 128),
        bounded(profile, 512)
    );
    let mut sources = vec![Source {
        room: room.into(),
        event: None,
    }];
    let coordinate = derive_workspace_coordinate(directory)
        .map(|c| c.repo_slug)
        .filter(|slug| !slug.is_empty());
    let mut q=db.prepare("WITH locations(room,dir,settled) AS (
        SELECT conversation_id,directory,settled FROM rotation_sessions
        UNION ALL SELECT conversation_id,working_directory,0 FROM runtime_bindings
        UNION ALL SELECT conversation_id,handoff_cwd,0 FROM prism_room_sessions)
        SELECT c.id,c.title,max(s.settled),json_group_array(DISTINCT s.dir),c.revision
        FROM locations s JOIN conversations c ON c.id=s.room
        JOIN memberships m ON m.conversation_id=c.id AND m.access='owner' AND m.status='active'
        WHERE m.principal_id=?1 AND c.archived=0 AND c.id<>?2
        AND NOT EXISTS(SELECT 1 FROM conversation_blind_room_bindings b WHERE b.conversation_id=c.id)
        GROUP BY c.id ORDER BY 3 DESC,c.id")?;
    let mut peers = q.query(params![principal, room])?;
    let mut rooms = vec![room.to_owned()];
    let mut radar = Vec::new();
    while let Some(row) = peers.next()? {
        let id: String = row.get(0)?;
        let radar_candidate = radar.len() < 5 && row.get::<_, i64>(2)? > 0;
        let dirs: Vec<Option<String>> = serde_json::from_str(&row.get::<_, String>(3)?)?;
        let same_workspace = !directory.is_empty()
            && dirs.iter().flatten().any(|dir| {
                dir == directory
                    || coordinate.as_ref().is_some_and(|slug| {
                        derive_workspace_coordinate(dir)
                            .is_some_and(|other| other.repo_slug.eq_ignore_ascii_case(slug))
                    })
            });
        if !(same_workspace || radar_candidate)
            || owner(db, &id)?.is_none_or(|o| o.0 != principal)
            || revoked(db, &id, &id)?
        {
            continue;
        }
        if radar_candidate {
            let title: String = row.get(1)?;
            radar.push(format!(
                "{} r{} {}",
                id,
                row.get::<_, i64>(4)?,
                bounded(&title, 96).replace(['\r', '\n'], " ")
            ));
            sources.push(Source {
                room: id.clone(),
                event: None,
            });
        }
        if same_workspace {
            rooms.push(id)
        }
    }

    for id in rooms {
        if body.len() > 3500 {
            break;
        }
        if let Recall::Current {
            agreements,
            blackboard,
        } = agreements(db, &id, false)?
        {
            for a in agreements.into_iter().chain(blackboard) {
                if body.len() > 3500 {
                    break;
                }
                let line = format!("{} r{}: {}\n", id, a.revision, bounded(&a.text, 384));

                body.push_str(&line);
                sources.push(Source {
                    room: id.clone(),
                    event: Some(a.event_id),
                });
            }
        }
    }
    body.push_str("Recent sessions (lico_peer_recall):\n");
    body.push_str(&radar.join("\n"));

    let body = format!(
        "<lico-state-card>\n{}\n</lico-state-card>",
        body.replace("<lico-state-card>", "&lt;lico-state-card&gt;")
            .replace("</lico-state-card>", "&lt;/lico-state-card&gt;")
    );
    let digest = format!("{:x}", Sha256::digest(body.as_bytes()));
    Ok(Card {
        body,
        digest,
        sources,
    })
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq)]
pub enum Rotation {
    Fresh,
    Resume,
    ColdCliff,
    Warm,
    ScopeChanged,
}

pub struct SessionRequest<'a> {
    pub conversation: &'a str,
    pub member: &'a str,
    pub agent: &'a str,
    pub native: &'a str,
    pub directory: &'a str,
    pub profile: &'a str,
    pub quota: Quota,
}

pub struct Delivery {
    pub rotation: Rotation,
    pub prefix: String,
    pub delta: String,
    pub brief: String,
    pub policy: Matrix,
    member: String,
    room: String,
    agent: String,
    native: String,
    directory: String,
    profile: String,
    sources: Vec<Source>,
    seen: String,
    pub resume_id: Option<String>,
    previous_tokens: u64,
}

impl Delivery {
    pub fn rotates(&self) -> bool {
        matches!(
            self.rotation,
            Rotation::ColdCliff | Rotation::Warm | Rotation::ScopeChanged
        )
    }
}

#[derive(Default)]
pub struct Usage {
    pub tokens: u64,
    pub modified_files: BTreeSet<String>,
}

pub struct Compaction {
    pub input: String,
    session: i64,
    epoch: i64,
}

fn revocation_epoch(db: &Connection, room: &str) -> StoreResult<i64> {
    if !table_exists(db, "continuity_scope")? {
        return Ok(0);
    }
    Ok(db.query_row("SELECT COALESCE((SELECT revocation_generation FROM continuity_scope WHERE conversation_id=?),0)",[room],|r|r.get(0))?)
}

fn brief(
    db: &Connection,
    room: &str,
    member: &str,
    budget: usize,
    summary: Option<&str>,
) -> StoreResult<String> {
    let mut q = db.prepare(
        "SELECT t.event_id FROM rotation_turns t JOIN rotation_sessions s ON s.id=t.session
        JOIN events e ON e.id=t.event_id WHERE s.member=? ORDER BY e.sequence DESC LIMIT 8",
    )?;
    let mut text = format!("\n[Handoff; lico_peer_recall sourceConversationId={room} eventId=");
    let mut transcript = String::new();
    for row in q.query_map([member], |r| r.get::<_, String>(0))? {
        let id = row?;
        if revoked(db, room, &id)? {
            continue;
        }
        if let Some(content) = event_text(db, room, &id, None)? {
            text.push_str(&id);
            text.push(' ');
            transcript.push_str(bounded(&content, budget));
            transcript.push('\n');
        }
    }
    text.push_str("]\nModified: ");
    let mut files=db.prepare("SELECT DISTINCT f.path,t.event_id FROM modified_files f JOIN rotation_turns t ON t.event_id=f.event_id
        JOIN rotation_sessions s ON s.id=t.session WHERE s.member=? ORDER BY f.path LIMIT 100")?;
    let mut listed = BTreeSet::new();
    for entry in files.query_map([member], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })? {
        let (path, event) = entry?;
        if revoked(db, room, &event)? || !listed.insert(path.clone()) {
            continue;
        }
        if text.len() > budget / 2 {
            break;
        }
        text.push_str(bounded(&path, 192));
        text.push(' ');
    }
    text.push('\n');
    if let Some(summary) = summary {
        text.push_str(bounded(summary, budget / 2));
        text.push('\n')
    }
    text.push_str(&transcript);
    Ok(bounded(&text, budget).to_owned())
}

impl ConversationStore {
    pub fn session_delivery(&self, req: SessionRequest<'_>) -> StoreResult<Option<Delivery>> {
        self.with_connection(|db| read_delivery(db, req))
    }

    /// Confirm a swap only after the adapter returned a distinct native id.
    /// A failed launch leaves the previous magazine available for retry.
    pub fn settle_session(
        &self,
        plan: &Delivery,
        native: &str,
        event: &str,
        usage: &Usage,
    ) -> StoreResult<Option<Compaction>> {
        if native.is_empty() || (plan.rotates() && native == plan.native) {
            return Ok(None);
        }
        self.with_connection(|db| confirm_session(db, plan, native, event, usage))
    }

    pub fn save_compaction(&self, job: &Compaction, summary: &str) -> StoreResult<()> {
        self.with_connection(|db| {
            db.execute(
                "UPDATE rotation_sessions SET compact=? WHERE id=? AND compact_epoch=?",
                params![bounded(summary, 6000), job.session, job.epoch],
            )?;
            Ok(())
        })
    }

    pub fn refresh_cards(&self, room: &str) -> StoreResult<()> {
        self.with_connection(|db| refresh_latest(db, room))
    }

    pub fn rotation_receipts(&self, room: &str) -> StoreResult<Vec<Value>> {
        self.with_connection(|db| read_receipts(db, room))
    }
}

fn materialize(
    db: &Connection,
    room: &str,
    session: i64,
    dir: &str,
    profile: &str,
) -> StoreResult<()> {
    if let Some(card) = card(db, room, dir, profile)? {
        db.execute("INSERT INTO agent_state_cards(session,revision,digest,body) VALUES(?,1,?,?)
        ON CONFLICT(session) DO UPDATE SET revision=revision+1,digest=excluded.digest,body=excluded.body
        WHERE digest<>excluded.digest",params![session,card.digest,card.body])?;
    }
    Ok(())
}

fn read_delivery(
    db: &mut CountedConnection<'_>,
    req: SessionRequest<'_>,
) -> StoreResult<Option<Delivery>> {
    let tx = db.unchecked_transaction()?;
    let room = req.conversation;
    let Some(current) = card(&tx, room, req.directory, req.profile)? else {
        return Ok(None);
    };
    let policy = req.quota.matrix(req.agent);
    let mut result = Delivery {
        resume_id: None,
        rotation: Rotation::Fresh,
        prefix: current.body.clone(),
        delta: String::new(),
        brief: String::new(),
        policy,
        member: req.member.into(),
        room: room.into(),
        agent: req.agent.into(),
        native: req.native.into(),
        directory: req.directory.into(),
        profile: req.profile.into(),
        sources: current.sources,
        seen: current.body,
        previous_tokens: 0,
    };
    if req.native.is_empty() {
        return Ok(Some(result));
    }
    // A client may still hold a pre-swap native id. Follow only a
    // replacement confirmed for this exact membership and provider.
    let replacement:Option<String>=tx.query_row(
                "SELECT replaced_by FROM rotation_sessions WHERE member=? AND native=? AND agent=? AND conversation_id=?",
                params![req.member,req.native,req.agent,room],|r|r.get(0)).optional()?.flatten();
    if let Some(active) = replacement {
        result.native.clone_from(&active);
        result.resume_id = Some(active);
    }
    let mut q=tx.prepare("SELECT settled,tokens,prefix,sources,seen,directory,compact,compact_epoch FROM rotation_sessions
                WHERE conversation_id=? AND member=? AND agent=? AND native=?")?;
    let mut rows = q.query(params![room, req.member, req.agent, result.native])?;
    let Some(row) = rows.next()? else {
        // A pre-existing provider session has no state-card prefix.
        result.rotation = Rotation::Resume;
        result.prefix.clear();
        result.sources.clear();
        return Ok(Some(result));
    };
    let idle = now_ms().saturating_sub(row.get(0)?);
    let tokens: u64 = row.get(1)?;
    let sources: Vec<Source> = serde_json::from_str(&row.get::<_, String>(3)?)?;
    let mut allowed = row.get::<_, String>(5)? == req.directory;
    for source in &sources {
        if revoked(&tx, &source.room, &source.room)?
            || owner(&tx, &source.room)?.map(|p| p.0) != owner(&tx, room)?.map(|p| p.0)
        {
            allowed = false;
            break;
        }
        if let Some(id) = &source.event
            && (revoked(&tx, &source.room, id)?
                || (id != "board"
                    && !id.starts_with("section:")
                    && event_text(&tx, &source.room, id, None)?.is_none()))
        {
            allowed = false;
            break;
        }
    }
    if !allowed {
        result.rotation = Rotation::ScopeChanged
    } else if tokens >= policy.c_warm || (tokens >= policy.c_cold && idle >= policy.cache_ttl_ms) {
        result.rotation = if tokens >= policy.c_warm {
            Rotation::Warm
        } else {
            Rotation::ColdCliff
        };
        let summary: Option<String> =
            if row.get::<_, Option<i64>>(7)? == Some(revocation_epoch(&tx, room)?) {
                row.get(6)?
            } else {
                None
            };
        result.brief = brief(
            &tx,
            room,
            req.member,
            policy.handoff_brief_budget,
            summary.as_deref(),
        )?;
    } else {
        result.rotation = Rotation::Resume;
        result.previous_tokens = tokens;
        result.prefix = row.get(2)?;
        result.sources = sources;
        let previous: String = row.get(4)?;
        if result.seen != previous {
            let changed = result
                .seen
                .lines()
                .find(|line| !previous.lines().any(|old| old == *line))
                .unwrap_or("refresh agreements");
            result.delta = bounded(
                &format!("\n[State updated; lico_peer_recall] {changed}"),
                120,
            )
            .to_owned();
        }
    }
    Ok(Some(result))
}

fn confirm_session(
    db: &mut CountedConnection<'_>,
    plan: &Delivery,
    native: &str,
    event: &str,
    usage: &Usage,
) -> StoreResult<Option<Compaction>> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let valid: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM events WHERE id=? AND conversation_id=? AND finalized=1)",
        params![event, plan.room],
        |r| r.get(0),
    )?;
    if !valid || owner(&tx, &plan.room)?.is_none() {
        return Ok(None);
    }
    let now = now_ms();
    if plan.rotates() {
        tx.execute(
            "UPDATE conversation_dispatches SET session_mode='new' WHERE id=(
            SELECT correlation_id FROM events WHERE id=?1) AND membership_id=?2",
            params![event, plan.member],
        )?;
        tx.execute("UPDATE rotation_sessions SET replaced_by=?1 WHERE member=?2 AND (native=?3 OR replaced_by=?3)",
                    params![native,plan.member,plan.native])?;
        tx.execute("INSERT INTO archived_native_sessions(agent_id,native_session_id,conversation_id,archived_at)
                    VALUES(?,?,?,?) ON CONFLICT DO NOTHING",params![plan.agent,plan.native,plan.room,now])?;
    }
    let tokens = usage.tokens.max(plan.previous_tokens);
    let receipt = serde_json::to_string(
        &serde_json::json!({"rotation":plan.rotation,"policy":plan.policy,
                "tokens":tokens,"briefBytes":plan.brief.len(),"deltaBytes":plan.delta.len(),"settledAt":now}),
    )?;
    let (session,ready):(i64,bool)=tx.query_row("INSERT INTO rotation_sessions(conversation_id,member,agent,native,directory,settled,tokens,profile,prefix,sources,seen,receipt)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(member,native) DO UPDATE SET
                settled=excluded.settled, tokens=excluded.tokens, profile=excluded.profile, seen=excluded.seen, receipt=excluded.receipt
                RETURNING id,compact IS NOT NULL",params![plan.room,plan.member,plan.agent,native,plan.directory,now,tokens,plan.profile,plan.prefix,
                serde_json::to_string(&plan.sources)?,plan.seen,receipt],|r|Ok((r.get(0)?,r.get(1)?)))?;
    if tx.execute(
        "INSERT INTO rotation_turns(event_id,session) VALUES(?,?) ON CONFLICT DO NOTHING",
        params![event, session],
    )? == 0
    {
        return Ok(None);
    }
    for path in &usage.modified_files {
        tx.execute(
            "INSERT INTO modified_files(event_id,path) VALUES(?,?)",
            params![event, path],
        )?;
    }
    materialize(&tx, &plan.room, session, &plan.directory, &plan.profile)?;
    let work = if !ready && tokens >= plan.policy.c_warm - 32_000 && tokens < plan.policy.c_warm {
        let epoch = revocation_epoch(&tx, &plan.room)?;
        let input = brief(&tx, &plan.room, &plan.member, 8192, None)?;
        tx.execute(
            "UPDATE rotation_sessions SET compact=?1,compact_epoch=?2 WHERE id=?3",
            params![
                bounded(&input, plan.policy.handoff_brief_budget),
                epoch,
                session
            ],
        )?;
        Some(Compaction {
            input,
            session,
            epoch,
        })
    } else {
        None
    };
    tx.commit()?;
    Ok(work)
}

fn refresh_latest(db: &mut CountedConnection<'_>, room: &str) -> StoreResult<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut q=tx.prepare("SELECT id,directory,profile FROM rotation_sessions WHERE conversation_id=? ORDER BY settled DESC LIMIT 1")?;
    for record in q.query_map([room], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })? {
        let (id, dir, profile) = record?;
        materialize(&tx, room, id, &dir, &profile)?;
    }
    drop(q);
    tx.commit()?;
    Ok(())
}

fn read_receipts(db: &mut CountedConnection<'_>, room: &str) -> StoreResult<Vec<Value>> {
    let mut q=db.prepare("SELECT s.member,s.receipt,s.compact IS NOT NULL,c.revision,
                (SELECT count(DISTINCT f.path) FROM modified_files f JOIN rotation_turns t ON t.event_id=f.event_id
                 JOIN rotation_sessions x ON x.id=t.session WHERE x.member=s.member)
                FROM rotation_sessions s JOIN agent_state_cards c ON c.session=s.id WHERE s.conversation_id=?1
                AND s.id=(SELECT id FROM rotation_sessions WHERE member=s.member ORDER BY settled DESC,id DESC LIMIT 1)
                ORDER BY s.member")?;
    let mut rows = q.query([room])?;
    let mut receipts = Vec::new();
    while let Some(r) = rows.next()? {
        let mut receipt: Value = serde_json::from_str(&r.get::<_, String>(1)?)?;
        receipt["membershipId"] = Value::from(r.get::<_, String>(0)?);
        receipt["preCompacted"] = Value::from(r.get::<_, bool>(2)?);
        receipt["cardRevision"] = Value::from(r.get::<_, i64>(3)?);
        receipt["modifiedFileCount"] = Value::from(r.get::<_, i64>(4)?);
        receipts.push(receipt);
    }
    Ok(receipts)
}
