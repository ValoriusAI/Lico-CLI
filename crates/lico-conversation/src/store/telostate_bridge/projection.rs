//! SQLite owns facts and a coalescing outbox. Only the projector writes the
//! derived snapshots. A crash before acknowledgement leaves the job durable.
use super::*;

pub(in crate::store) fn install(db: &Connection) -> StoreResult<()> {
    let fresh = !table_exists(db, "conversation_projections")?;
    if !fresh && !outbox_is_usable(db)? {
        // Keep incompatible jobs for diagnostics. The enclosing schema
        // transaction also recreates the queue and seeds it from source facts.
        let quarantine = format!("projection_quarantine_{}", uuid::Uuid::new_v4().simple());
        db.execute_batch(&format!(
            "CREATE TABLE {quarantine} AS SELECT * FROM conversation_projections;
            DROP TABLE conversation_projections;"
        ))?;
        log::warn!("Incompatible conversation projection queue isolated in {quarantine}");
    }
    let rebuild = !table_exists(db, "conversation_projections")?;
    db.execute_batch("
        CREATE TABLE IF NOT EXISTS conversation_projections(
            kind TEXT NOT NULL, subject TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY(kind,subject));
        CREATE TABLE IF NOT EXISTS room_scope_claims(
            conversation_id TEXT NOT NULL, task_id TEXT NOT NULL, claim TEXT NOT NULL,
            PRIMARY KEY(conversation_id,task_id));
        CREATE TABLE IF NOT EXISTS room_decisions(
            task_id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
            request_event TEXT NOT NULL UNIQUE REFERENCES events(id) ON DELETE CASCADE,
            response_event TEXT UNIQUE REFERENCES events(id) ON DELETE SET NULL);
        CREATE INDEX IF NOT EXISTS room_decisions_pending ON room_decisions(conversation_id,response_event);
        CREATE INDEX IF NOT EXISTS event_admission_event ON event_admission_keys(event_id);
        CREATE INDEX IF NOT EXISTS events_correlation ON events(conversation_id,correlation_id,sequence);
        CREATE INDEX IF NOT EXISTS rotation_member_latest ON rotation_sessions(member,settled DESC,id DESC);")?;
    // Triggers run in the originating transaction, including import, recovery
    // and writes made through a different ConversationStore connection.
    for (table, kind, key, updates) in [
        (
            "conversations",
            "roster",
            "id",
            "UPDATE OF title,archived,pinned,is_group,strategy_revision,assistant_membership_id",
        ),
        ("memberships", "roster", "conversation_id", "UPDATE"),
        ("runtime_bindings", "bindings", "conversation_id", "UPDATE"),
        ("room_blackboards", "board", "conversation_id", "UPDATE"),
        (
            "conversation_blind_room_bindings",
            "blind",
            "conversation_id",
            "UPDATE",
        ),
        ("room_scope_claims", "scopes", "conversation_id", "UPDATE"),
        (
            "events",
            "event",
            "id",
            "UPDATE OF finalized,sequence,conversation_id",
        ),
        ("room_decisions", "decision", "task_id", "UPDATE"),
        (
            "conversation_dispatches",
            "dispatch",
            "id",
            "UPDATE OF state,external_session_id,conversation_id",
        ),
    ] {
        for (suffix, op, row) in [
            ("add", "INSERT", "NEW"),
            ("change", updates, "NEW"),
            ("remove", "DELETE", "OLD"),
        ] {
            if row == "OLD"
                && !matches!(
                    table,
                    "room_scope_claims" | "memberships" | "runtime_bindings"
                )
            {
                continue;
            }
            db.execute_batch(&format!("CREATE TRIGGER IF NOT EXISTS project_{table}_{suffix} AFTER {op} ON {table}
                BEGIN INSERT INTO conversation_projections(kind,subject) VALUES('{kind}',{row}.{key})
                ON CONFLICT(kind,subject) DO UPDATE SET revision=revision+1; END;"))?;
        }
    }
    for (table, subject, kind) in [
        (
            "membership_profiles",
            "(SELECT conversation_id FROM memberships WHERE id=NEW.membership_id)",
            "roster",
        ),
        ("room_blackboard_sections", "NEW.conversation_id", "board"),
        (
            "event_parts",
            "(SELECT id FROM events WHERE id=NEW.event_id AND finalized=1)",
            "event",
        ),
    ] {
        for op in ["INSERT", "UPDATE", "DELETE"] {
            let subject = if op == "DELETE" {
                subject.replace("NEW.", "OLD.")
            } else {
                subject.into()
            };
            db.execute_batch(&format!(
                "CREATE TRIGGER IF NOT EXISTS project_{table}_{op}
                AFTER {op} ON {table} WHEN {subject} IS NOT NULL
                BEGIN INSERT INTO conversation_projections(kind,subject) VALUES('{kind}',{subject})
                ON CONFLICT(kind,subject) DO UPDATE SET revision=revision+1; END;"
            ))?;
        }
    }
    if rebuild {
        db.execute_batch("
            INSERT INTO conversation_projections(kind,subject) SELECT 'roster',id FROM conversations;
            INSERT INTO conversation_projections(kind,subject) SELECT 'board',conversation_id FROM room_blackboards;
            INSERT INTO conversation_projections(kind,subject) SELECT 'blind',conversation_id FROM conversation_blind_room_bindings;
            INSERT INTO conversation_projections(kind,subject) SELECT DISTINCT 'bindings',conversation_id FROM runtime_bindings;
            INSERT INTO conversation_projections(kind,subject) SELECT 'dispatch',id FROM conversation_dispatches WHERE operation='send';
            INSERT INTO conversation_projections(kind,subject) SELECT 'event',id FROM events ORDER BY conversation_id,sequence;
            INSERT OR IGNORE INTO room_decisions(task_id,conversation_id,request_event)
              SELECT e.correlation_id,e.conversation_id,e.id FROM events e JOIN event_parts p ON p.event_id=e.id
              WHERE p.kind='metadata' AND e.correlation_id IS NOT NULL AND CASE WHEN json_valid(p.content)
                THEN json_extract(p.content,'$.kind')='decision_request' AND json_extract(p.content,'$.taskId')=e.correlation_id END
              ORDER BY e.sequence DESC;
            UPDATE room_decisions AS d SET response_event=(
              SELECT e.id FROM events e JOIN event_parts p ON p.event_id=e.id
              WHERE e.conversation_id=d.conversation_id AND e.correlation_id=d.task_id AND p.kind='metadata'
                AND e.sequence>(SELECT sequence FROM events WHERE id=d.request_event)
                AND CASE WHEN json_valid(p.content) THEN json_extract(p.content,'$.kind')='decision_response' END
              ORDER BY e.sequence LIMIT 1);")?;
        if fresh && table_exists(db, "telostate_documents")? {
            import_legacy_scopes(db)?;
        }
    }
    Ok(())
}

fn outbox_is_usable(db: &Connection) -> StoreResult<bool> {
    let layout: bool = db.query_row(
        "SELECT count(*)=3 FROM pragma_table_info('conversation_projections')
          WHERE (name='kind' AND pk=1) OR (name='subject' AND pk=2)
             OR (name='revision' AND dflt_value IS NOT NULL)",
        [],
        |row| row.get(0),
    )?;
    if !layout {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM conversation_projections
        WHERE typeof(kind)!='text' OR typeof(subject)!='text' OR typeof(revision)!='integer')",
        [],
        |row| row.get(0),
    )?)
}

fn import_legacy_scopes(db: &Connection) -> StoreResult<()> {
    let mut query = db.prepare(
        "SELECT dialogue_id,snapshot_json FROM telostate_documents WHERE doc_id='write_scopes'",
    )?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let room: String = row.get(0)?;
        let snapshot = row.get_ref(1)?;
        let Ok(claims) = snapshot
            .as_str()
            .map_err(anyhow::Error::from)
            .and_then(|text| serde_json::from_str::<Vec<Value>>(text).map_err(Into::into))
        else {
            log::warn!("Invalid legacy write scope projection retained, skipping import");
            continue;
        };
        for claim in claims {
            let Some(task) = claim["taskId"].as_str() else {
                log::warn!("Missing task in legacy write scope projection, skipping claim");
                continue;
            };
            db.execute(
                "INSERT INTO room_scope_claims(conversation_id,task_id,claim) VALUES(?1,?2,?3)
                ON CONFLICT(conversation_id,task_id) DO NOTHING",
                params![room, task, claim.to_string()],
            )?;
        }
    }
    Ok(())
}

impl ConversationStore {
    pub(in crate::store) fn flush_projections(&self) {
        if self.telostate.is_some()
            && let Err(error) = self.repair_projections()
        {
            log::warn!("Conversation projection pending: {error}");
        }
    }

    fn repair_projections(&self) -> StoreResult<()> {
        // Serialize snapshot reads through acknowledgement across processes.
        // Do not hold a pool checkout or SQLite transaction while taking the lock.
        let lock = lico_foundation::platform::file_security::open_private_lock_file(
            &self.db_path().with_extension("projection.lock"),
        )?;
        lock.lock()?;
        let mut after = 0;
        let mut failure = None;
        loop {
            let jobs = {
                let db = self.pool.acquire()?;
                let mut q=db.prepare("SELECT rowid,kind,subject,revision FROM conversation_projections WHERE rowid>?1 ORDER BY rowid LIMIT 128")?;
                q.query_map([after], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            };
            if jobs.is_empty() {
                break;
            }
            let mut acknowledged = Vec::new();
            for (row, kind, id, revision) in jobs {
                after = row;
                match self.project(&kind, &id) {
                    Ok(()) => acknowledged.push((kind, id, revision)),
                    Err(error) => {
                        failure = Some(error);
                    }
                }
            }
            if !acknowledged.is_empty() {
                let mut db = self.pool.acquire()?;
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                for (kind, id, revision) in acknowledged {
                    tx.execute("DELETE FROM conversation_projections WHERE kind=?1 AND subject=?2 AND revision=?3",params![kind,id,revision])?;
                }
                tx.commit()?;
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        Ok(())
    }

    fn project(&self, kind: &str, id: &str) -> StoreResult<()> {
        match kind {
            "event" => {
                let snapshot = self.with_connection(|db| {
                    let tx = db.unchecked_transaction()?;
                    let key = tx.query_row(
                        "SELECT (SELECT admission_key FROM event_admission_keys WHERE event_id=?1)
                         FROM events WHERE id=?1",
                        [id],
                        |row| row.get::<_,Option<String>>(0),
                    ).optional()?;
                    let Some(key) = key else { return Ok(None) };
                    let event = event_by_id(&tx, id)?;
                    tx.commit()?;
                    Ok(Some((event, key)))
                })?;
                let Some((event, key)) = snapshot else {
                    return Ok(());
                };
                // Automatic membership notices are represented by the roster.
                // Keep them out of the bounded wake timeline.
                if event.kind == EventKind::MembershipChanged && key.is_none() {
                    return Ok(());
                }
                self.project_event(&event, key.as_deref())
            }
            "dispatch" => self.project_dispatch(id),
            "decision" => self.project_decision(id),
            "scopes" => self.project_document(
                id,
                DOC_WRITE_SCOPES,
                serde_json::to_value(self.list_write_scopes(id)?)?,
            ),
            _ => {
                if !self.pool.acquire()?.query_row(
                    "SELECT EXISTS(SELECT 1 FROM conversations WHERE id=?1)",
                    [id],
                    |r| r.get::<_, bool>(0),
                )? {
                    return Ok(());
                }
                match kind {
                    "roster" => self.project_conversation(&get_inner(&*self.pool.acquire()?, id)?),
                    "bindings" => self.project_bindings(id),
                    "blind" => {
                        if let Some(binding) = self.get_blind_room_binding(id)? {
                            self.project_document(
                                id,
                                DOC_BLIND_ROOM_BINDING,
                                serde_json::to_value(binding)?,
                            )?;
                        }
                        Ok(())
                    }
                    "board" => self.project_document(
                        id,
                        DOC_BLACKBOARD,
                        serde_json::to_value(self.room_blackboard(id)?)?,
                    ),
                    _ => Err(anyhow!("unknown projection kind")),
                }
            }
        }
    }

    pub(super) fn project_document(
        &self,
        room: &str,
        kind: &str,
        snapshot: Value,
    ) -> StoreResult<()> {
        self.with_telostate(|ts| {
            let revision = match ts.get_document(room, kind) {
                Ok(doc) if doc.snapshot == snapshot => return Ok(()),
                Ok(doc) => doc.revision,
                Err(telostate::TelostateError::NotFound(_)) => 0,
                Err(err) => return Err(err.into()),
            };
            ts.put_document(PutDocumentRequest {
                dialogue_id: room.into(),
                doc_id: kind.into(),
                doc_kind: kind.into(),
                snapshot,
                delta: None,
                expected_revision: Some(revision),
                updated_at_ms: Some(now_ms()),
            })?;
            Ok(())
        })
    }

    fn project_dispatch(&self, id: &str) -> StoreResult<()> {
        let row=self.pool.acquire()?.query_row(
            "SELECT d.conversation_id,d.membership_id,p.agent_id,d.state,d.error_code,d.terminal_payload,d.external_session_id,
            (SELECT id FROM events WHERE conversation_id=d.conversation_id AND correlation_id=d.id AND author_membership_id=d.membership_id ORDER BY sequence LIMIT 1)
            FROM conversation_dispatches d JOIN memberships m ON m.id=d.membership_id JOIN principals p ON p.id=m.principal_id
            WHERE d.id=?1 AND d.operation='send'",[id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,String>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,Option<String>>(5)?,r.get::<_,Option<String>>(6)?,r.get::<_,Option<String>>(7)?))).optional()?;
        let Some((room, member, agent, state, error, terminal, session, event)) = row else {
            return Ok(());
        };
        let state =
            DispatchState::from_name(&state).ok_or_else(|| anyhow!("invalid dispatch state"))?;
        self.ensure_telostate_dialogue(&room)?;
        self.with_telostate(|ts| {
            let task = match ts.get_task(id) {
                Ok(task) => task,
                Err(telostate::TelostateError::NotFound(_)) => ts.begin_task(BeginTaskRequest {
                    task_id: Some(id.into()),
                    dialogue_id: room.clone(),
                    parent_task_id: None,
                    submission_id: None,
                    kind: "runtime_dispatch".into(),
                    actor_id: agent.as_ref().map(|a| format!("agent:{a}")),
                    initial_phase: Some(TaskPhase::InFlight),
                    replay_policy: ReplayPolicy::NonReplayable,
                    max_attempts: Some(3),
                    external_session_id: session.clone(),
                    workspace_commit: None,
                    watchdog_deadline_ms: None,
                    intent: json!({"agentId":agent,"membershipId":member,"eventId":event}),
                    created_at_ms: Some(now_ms()),
                })?,
                Err(err) => return Err(err.into()),
            };
            anyhow::ensure!(
                task.dialogue_id == room && task.kind == "runtime_dispatch",
                "dispatch identity conflict"
            );
            if let Some(session) = session
                && task.external_session_id.as_ref() != Some(&session)
            {
                ts.bind_task_external_session(BindTaskExternalSessionRequest {
                    task_id: id.into(),
                    external_session_id: session,
                    workspace_commit: None,
                    updated_at_ms: Some(now_ms()),
                })?;
            }
            let outcome = terminal.as_deref().map(serde_json::from_str).transpose()?;
            if task.phase.is_terminal() {
                anyhow::ensure!(
                    matches!(
                        (state, task.phase),
                        (DispatchState::Completed, TaskPhase::Settled)
                            | (DispatchState::Cancelled, TaskPhase::Cancelled)
                            | (DispatchState::Failed, TaskPhase::Failed)
                    ),
                    "dispatch projection terminal conflict"
                );
                return Ok(());
            }
            match state {
                DispatchState::Completed => {
                    ts.settle_task(SettleTaskRequest {
                        task_id: id.into(),
                        outcome,
                        workspace_commit: None,
                        updated_at_ms: Some(now_ms()),
                    })?;
                }
                DispatchState::Failed => {
                    ts.fail_task(FailTaskRequest {
                        task_id: id.into(),
                        outcome,
                        error_code: error.unwrap_or_else(|| "runtime_dispatch_failed".into()),
                        updated_at_ms: Some(now_ms()),
                    })?;
                }
                DispatchState::Cancelled => {
                    ts.cancel_task(CancelTaskRequest {
                        task_id: id.into(),
                        reason: error,
                        updated_at_ms: Some(now_ms()),
                    })?;
                }
                _ => {}
            }
            Ok(())
        })
    }
}

impl ConversationStore {
    pub(super) fn commit_decision(
        &self,
        room: &str,
        author: Option<&str>,
        id: &str,
        text: String,
        metadata: Value,
        response: bool,
    ) -> StoreResult<(ConversationEvent, Task)> {
        let (event,retry)=self.with_connection(|db|{
            let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let previous=tx.query_row("SELECT conversation_id,request_event,response_event FROM room_decisions WHERE task_id=?1",
                [id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<String>>(2)?))).optional()?;
            if let Some((owner,request,answer))=previous {
                anyhow::ensure!(owner==room,"decision_room_mismatch");
                let prior=if response {answer} else {Some(request)};
                if let Some(prior)=prior {
                    let event=event_by_id(&tx,&prior)?;
                    anyhow::ensure!(event.author_membership_id.as_deref()==author &&
                        event.parts.iter().any(|p|p.kind==EventPartKind::Metadata && serde_json::from_str::<Value>(&p.content).ok().as_ref()==Some(&metadata)),
                        "decision_conflict");
                    return Ok((event,true));
                }
            } else {
                anyhow::ensure!(!response,"decision_not_found");
                anyhow::ensure!(!tx.query_row("SELECT EXISTS(SELECT 1 FROM telostate_tasks WHERE task_id=?1)",[id],|r|r.get::<_,bool>(0))?,"decision_task_conflict");
            }
            let event=insert_event(&tx,&new_id("event"),room,author,EventKind::Message,&[
                NewEventPart{id:String::new(),kind:EventPartKind::Text,content:text},
                NewEventPart{id:String::new(),kind:EventPartKind::Metadata,content:metadata.to_string()},
            ],None,Some(id),true,true,now_ms())?;
            if response {
                tx.execute("UPDATE room_decisions SET response_event=?2 WHERE task_id=?1",params![id,event.id])?;
            } else {
                tx.execute("INSERT INTO room_decisions(task_id,conversation_id,request_event) VALUES(?1,?2,?3)",params![id,room,event.id])?;
            }
            tx.commit()?;
            Ok((event,false))
        })?;
        if retry {
            self.flush_projections();
        }
        let pending: bool = self.pool.acquire()?.query_row(
            "SELECT EXISTS(SELECT 1 FROM conversation_projections WHERE
            (kind='decision' AND subject=?1) OR (kind='event' AND subject=?2))",
            params![id, event.id],
            |r| r.get(0),
        )?;
        anyhow::ensure!(!pending, "decision_projection_pending");
        let task = self.with_telostate(|ts| Ok(ts.get_task(id)?))?;
        Ok((event, task))
    }

    fn project_decision(&self, id: &str) -> StoreResult<()> {
        let Some((room,author,card,answered))=self.pool.acquire()?.query_row(
            "SELECT d.conversation_id,e.author_membership_id,p.content,d.response_event IS NOT NULL
            FROM room_decisions d JOIN events e ON e.id=d.request_event JOIN event_parts p ON p.event_id=e.id
            WHERE d.task_id=?1 AND p.kind='metadata' AND CASE WHEN json_valid(p.content) THEN json_extract(p.content,'$.kind')='decision_request' END",
            [id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,String>(2)?,r.get::<_,bool>(3)?))).optional()? else{return Ok(())};
        self.ensure_telostate_dialogue(&room)?;
        let card: Value = serde_json::from_str(&card)?;
        self.with_telostate(|ts| {
            let mut task = match ts.get_task(id) {
                Ok(task) => task,
                Err(telostate::TelostateError::NotFound(_)) => ts.begin_task(BeginTaskRequest {
                    task_id: Some(id.into()),
                    dialogue_id: room.clone(),
                    parent_task_id: None,
                    submission_id: None,
                    kind: "decision".into(),
                    actor_id: author,
                    initial_phase: Some(TaskPhase::InFlight),
                    replay_policy: ReplayPolicy::ReplaySafe,
                    max_attempts: Some(3),
                    external_session_id: None,
                    workspace_commit: None,
                    watchdog_deadline_ms: None,
                    intent: card.clone(),
                    created_at_ms: Some(now_ms()),
                })?,
                Err(err) => return Err(err.into()),
            };
            anyhow::ensure!(
                task.dialogue_id == room && task.kind == "decision",
                "decision_task_conflict"
            );
            if answered && task.phase == TaskPhase::Pending {
                return Ok(());
            }
            if task.phase != TaskPhase::Suspended {
                task = ts.suspend_task(SuspendTaskRequest {
                    task_id: id.into(),
                    reason: Some(card),
                    updated_at_ms: Some(now_ms()),
                })?;
            }
            if answered {
                ts.wake_task(WakeTaskRequest {
                    task_id: task.task_id,
                    updated_at_ms: Some(now_ms()),
                })?;
            }
            Ok(())
        })
    }
}
