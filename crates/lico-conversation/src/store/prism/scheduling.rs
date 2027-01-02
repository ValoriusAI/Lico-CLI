use super::*;

fn needs_upgrade(db: &Connection) -> StoreResult<bool> {
    let ddl: Option<String> = db
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='prism_runs'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(ddl.is_some_and(|sql| {
        [
            "'deferred'",
            "'reviewing'",
            "'suspended'",
            "group_id",
            "depends_on_json",
        ]
        .iter()
        .any(|key| !sql.contains(key))
    }))
}

pub(in crate::store) fn upgrade_runs(db: &mut Connection) -> StoreResult<()> {
    if !needs_upgrade(db)? {
        return Ok(());
    }
    // Disabling FK actions must precede BEGIN or DROP would cascade to wakes.
    db.execute_batch("PRAGMA foreign_keys=OFF")?;
    let rebuild = (|| -> StoreResult<()> {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !needs_upgrade(&tx)? {
            return Ok(());
        }
        let columns = tx
            .prepare("SELECT name FROM pragma_table_info('prism_runs') ORDER BY cid")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .iter()
            .map(|name| format!("\"{}\"", name.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(",");
        tx.execute_batch(&RUN_TABLE.replace("IF NOT EXISTS prism_runs", "prism_runs_new"))?;
        tx.execute_batch(&format!(
            "INSERT INTO prism_runs_new(rowid,{columns}) SELECT rowid,{columns} FROM prism_runs;
            DROP TABLE prism_runs; ALTER TABLE prism_runs_new RENAME TO prism_runs;"
        ))?;
        tx.execute_batch(TABLES)?;
        tx.commit()?;
        Ok(())
    })();
    db.execute_batch("PRAGMA foreign_keys=ON")?;
    rebuild
}

pub(super) fn project(
    r: &Row<'_>,
    group: usize,
    deps: usize,
    contract: usize,
    item: &mut Value,
) -> rusqlite::Result<()> {
    if let Some(id) = r.get::<_, Option<String>>(group)? {
        item["groupId"] = json!(id);
    }
    for (i, key) in [(deps, "dependsOn"), (contract, "contract")] {
        if let Some(raw) = r.get::<_, Option<String>>(i)? {
            let value: Value = serde_json::from_str(&raw).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    i,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?;
            if key == "dependsOn" {
                item[key] = value;
                continue;
            }
            for k in [
                "displayName",
                "delegatedPrompt",
                "model",
                "reasoningEffort",
                "routeReceipt",
                "decisionTaskId",
                "sourceEventIds",
                "threadRootEventId",
                "isolation",
                "opId",
            ] {
                if let Some(v) = value
                    .get(k)
                    .filter(|v| !v.is_null() && v.as_str() != Some(""))
                {
                    item[k] = v.clone();
                }
            }
            if item.get("delegatedPrompt").is_none()
                && let Some(deliverable) = value
                    .pointer("/handoff/deliverable")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
            {
                item["delegatedPrompt"] = json!(deliverable);
            }
        }
    }
    Ok(())
}

// Iterative DFS distinguishes a shared ancestor from an edge into the current path.
pub(super) fn dependencies(
    tx: &Connection,
    room: &str,
    id: &str,
    ids: &[String],
    sources: &mut Vec<String>,
    parent: Option<&str>,
) -> StoreResult<bool> {
    if ids.is_empty() {
        return Ok(false);
    }
    let mut q=tx.prepare_cached("SELECT state,result_event_id,depends_on_json,parent_id FROM prism_runs WHERE conversation_id=? AND id=?")?;
    let mut visiting = BTreeSet::from([id.to_owned()]);
    let mut done = BTreeSet::new();
    let mut pending = false;
    for direct in ids {
        let mut stack = vec![(direct.clone(), false)];
        while let Some((current, leaving)) = stack.pop() {
            if leaving {
                visiting.remove(&current);
                done.insert(current);
                continue;
            }
            ensure!(visiting.insert(current.clone()), "prism_dependency_cycle");
            let (state, event, edges, owner): (
                String,
                Option<String>,
                Option<String>,
                Option<String>,
            ) = q
                .query_row(params![room, current], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .optional()?
                .ok_or_else(|| anyhow!("prism_run_not_found"))?;
            if current == *direct {
                if let Some(parent) = parent {
                    ensure!(owner.as_deref() == Some(parent), "prism_scope_denied");
                }
                match state.as_str() {
                    "completed" => {
                        if let Some(event) = event
                            && !sources.contains(&event)
                        {
                            sources.push(event);
                        }
                    }
                    "failed" | "interrupted" | "escalated" | "cancelled" => {
                        return Err(anyhow!("prism_dependency_failed"));
                    }
                    _ => pending = true,
                }
            }
            stack.push((current, true));
            if let Some(raw) = edges {
                for next in serde_json::from_str::<Vec<String>>(&raw)? {
                    if !done.contains(&next) {
                        stack.push((next, false));
                    }
                }
            }
        }
    }
    Ok(pending)
}

pub(super) fn advance(tx: &Connection, root: &str, success: bool) -> StoreResult<()> {
    let mut queue = std::collections::VecDeque::from([root.to_owned()]);
    while let Some(upstream) = queue.pop_front() {
        let children = tx
            .prepare_cached(
                "SELECT id,conversation_id,depends_on_json,contract_json FROM prism_runs
            WHERE conversation_id=(SELECT conversation_id FROM prism_runs WHERE id=?1)
            AND state='deferred' AND EXISTS(SELECT 1 FROM json_each(depends_on_json) WHERE value=?1)
            ORDER BY created_at,rowid",
            )?
            .query_map([&upstream], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (id, room, edges, raw) in children {
            if !success {
                terminate(tx, &id, "cancelled", "prism_dependency_failed", Some(root))?;
                queue.push_back(id);
                continue;
            }
            let ids: Vec<String> = serde_json::from_str(&edges)?;
            let mut contract: Value = serde_json::from_str(&raw)?;
            let mut sources = serde_json::from_value(contract["sourceEventIds"].take())?;
            if !dependencies(tx, &room, &id, &ids, &mut sources, None)? {
                contract["sourceEventIds"] = json!(sources);
                tx.execute("UPDATE prism_runs SET state='queued',contract_json=?2,updated_at=?3 WHERE id=?1 AND state='deferred'",params![id,contract.to_string(),now_ms()])?;
            }
        }
    }
    Ok(())
}

impl ConversationStore {
    /// Take one committed promotion exactly once. The lineage bearer token never lives on disk.
    pub fn take_prism_launch(
        &self,
        room: &str,
        lineage_digest: &str,
    ) -> StoreResult<Option<(PrismStart, Value)>> {
        self.with_connection(|db|{
            let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let Some((receipt,assistant_id,designation_epoch,raw))=tx.query_row(
                "SELECT id,seat_id,session_handle,assistant_id,designation_epoch,contract_json FROM prism_runs
                 WHERE conversation_id=? AND state='queued' AND json_type(contract_json,'$.launch')='object'
                 ORDER BY created_at,rowid LIMIT 1",[room],|r|Ok((PrismReceipt{run_id:r.get(0)?,seat_id:r.get(1)?,session_id:r.get(2)?},r.get(3)?,r.get(4)?,r.get::<_,String>(5)?))).optional()? else{return Ok(None)};
            let mut contract:Value=serde_json::from_str(&raw)?;
            let thread_root_event_id = contract
                .get("threadRootEventId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let start=PrismStart{deferred:false,source_ids:serde_json::from_value(contract["sourceEventIds"].take())?,thread_root_event_id,prior:serde_json::from_value(contract["prior"].take())?,handoff:serde_json::from_value(contract["handoff"].take())?,reused:false,assistant_id,designation_epoch,receipt};
            tx.execute("UPDATE prism_runs SET lineage_digest=?2,contract_json=json_remove(contract_json,'$.launch','$.prior') WHERE id=?1",params![start.receipt.run_id,lineage_digest])?;
            tx.commit()?;
            Ok(Some((start,contract["launch"].take())))
        })
    }

    pub fn reroute_prism(
        &self,
        id: &str,
        principal: Principal,
        receipt: &Value,
        effort: Option<&str>,
    ) -> StoreResult<String> {
        let agent = principal
            .agent_id
            .as_deref()
            .ok_or_else(|| anyhow!("subagent_target_invalid"))?;
        self.with_connection(|db|{
            let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let room:String=tx.query_row("SELECT conversation_id FROM prism_runs WHERE id=? AND state='running'",[id],|r|r.get(0))?;
            let seat=Self::admit_specialist_in(&tx,&room,None,&principal,&ProfileIntentUpdate::default(),None)?;
            let cycle:bool=tx.query_row("WITH RECURSIVE ancestors(id) AS (
                SELECT parent_id FROM prism_runs WHERE id=?1 UNION SELECT parent_id FROM prism_runs JOIN ancestors a ON prism_runs.id=a.id)
                SELECT EXISTS(SELECT 1 FROM prism_runs WHERE id IN ancestors AND agent_id=?2 COLLATE NOCASE)
                OR EXISTS(SELECT 1 FROM prism_runs WHERE id=?1 AND assistant_id=?3 AND mode='async')",params![id,agent,seat],|r|r.get(0))?;
            ensure!(!cycle,"prism_lineage_cycle");
            tx.execute("UPDATE prism_runs SET agent_id=?2,seat_id=?3,native_session_id=NULL,native_turn_id=NULL,resume_key=NULL,
                contract_json=json_set(contract_json,'$.routeReceipt',json(?4),'$.model',json_extract(?4,'$.resolvedModel'),'$.reasoningEffort',?5) WHERE id=?1",params![id,agent,seat,receipt.to_string(),effort])?;
            tx.commit()?;
            Ok(seat)
        })
    }

    pub fn pending_prism_review(
        &self,
        room: &str,
        task: &str,
    ) -> StoreResult<Option<(String, Option<String>)>> {
        self.with_connection(|db|Ok(db.query_row(
            "SELECT id,json_extract(contract_json,'$.reviewCheckpoint') FROM prism_runs WHERE conversation_id=? AND state='suspended' AND json_extract(contract_json,'$.decisionTaskId')=?",
            params![room,task],|r|Ok((r.get(0)?,r.get(1)?))).optional()?))
    }

    pub fn suspend_prism_review(
        &self,
        id: &str,
        task: &str,
        event: &str,
        checkpoint: Option<&str>,
    ) -> StoreResult<()> {
        self.with_connection(|db|{
            let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure!(tx.execute("UPDATE prism_runs SET state='suspended',updated_at=?2,contract_json=json_set(contract_json,'$.decisionTaskId',?3,'$.reviewCheckpoint',json(?4)),lineage_digest=NULL WHERE id=?1 AND state='reviewing'",params![id,now_ms(),task,checkpoint])?==1,"prism_run_already_settled");
            prism_wakes::enqueue(&tx,id,event,true,id)?;
            tx.commit()?;
            Ok(())
        })
    }
}
