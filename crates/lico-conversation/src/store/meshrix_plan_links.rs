use super::*;

pub(super) const TABLE: &str = "CREATE TABLE IF NOT EXISTS conversation_meshrix_plan_links (
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    plan_id TEXT NOT NULL,
    meshrix_origin TEXT NOT NULL,
    plan_title TEXT,
    last_verified_head_root TEXT,
    last_verified_seq INTEGER NOT NULL DEFAULT 0,
    last_verified_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(conversation_id, plan_id)
);
CREATE INDEX IF NOT EXISTS conversation_meshrix_plan_links_conv_idx
    ON conversation_meshrix_plan_links(conversation_id, updated_at DESC);";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationMeshrixPlanLink {
    pub conversation_id: String,
    pub plan_id: String,
    pub meshrix_origin: String,
    pub plan_title: Option<String>,
    pub last_verified_head_root: Option<String>,
    pub last_verified_seq: u64,
    pub last_verified_at_unix_ms: Option<i64>,
    pub created_at_unix_ms: i64,
    pub updated_at_unix_ms: i64,
}

impl ConversationStore {
    pub fn attach_meshrix_plan(
        &self,
        conversation_id: &str,
        plan_id: &str,
        meshrix_origin: &str,
        plan_title: Option<&str>,
    ) -> StoreResult<ConversationMeshrixPlanLink> {
        let now = now_ms();
        let pid = plan_id.trim();
        let origin = meshrix_origin.trim();
        anyhow::ensure!(!pid.is_empty(), "meshrix_plan_id_required");
        anyhow::ensure!(!origin.is_empty(), "meshrix_origin_required");
        self.with_connection(|db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure_conversation(&tx, conversation_id)?;
            tx.execute(
                "INSERT INTO conversation_meshrix_plan_links(
                    conversation_id, plan_id, meshrix_origin, plan_title,
                    last_verified_head_root, last_verified_seq, last_verified_at,
                    created_at, updated_at
                 ) VALUES(?1, ?2, ?3, ?4, NULL, 0, NULL, ?5, ?5)
                 ON CONFLICT(conversation_id, plan_id) DO UPDATE SET
                    meshrix_origin = excluded.meshrix_origin,
                    plan_title = COALESCE(excluded.plan_title, conversation_meshrix_plan_links.plan_title),
                    updated_at = excluded.updated_at",
                params![conversation_id, pid, origin, plan_title, now],
            )?;
            let row = read_plan_link_in(&tx, conversation_id, pid)?
                .ok_or_else(|| anyhow!("meshrix_plan_link_missing"))?;
            tx.commit()?;
            Ok(row)
        })
        .inspect(|_| {
            self.sync_telostate_meshrix_links(conversation_id);
        })
    }

    pub fn detach_meshrix_plan(&self, conversation_id: &str, plan_id: &str) -> StoreResult<bool> {
        let removed = self.with_connection(|db| {
            let changed = db.execute(
                "DELETE FROM conversation_meshrix_plan_links WHERE conversation_id = ?1 AND plan_id = ?2",
                params![conversation_id, plan_id.trim()],
            )?;
            Ok(changed > 0)
        })?;
        if removed {
            self.sync_telostate_meshrix_links(conversation_id);
        }
        Ok(removed)
    }

    pub fn list_meshrix_plan_links(
        &self,
        conversation_id: &str,
    ) -> StoreResult<Vec<ConversationMeshrixPlanLink>> {
        self.with_connection(|db| {
            let mut stmt = db.prepare(
                "SELECT conversation_id, plan_id, meshrix_origin, plan_title,
                        last_verified_head_root, last_verified_seq, last_verified_at,
                        created_at, updated_at
                 FROM conversation_meshrix_plan_links
                 WHERE conversation_id = ?1
                 ORDER BY created_at ASC, plan_id ASC",
            )?;
            let rows = stmt
                .query_map([conversation_id], map_plan_link_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    pub fn update_meshrix_plan_verification(
        &self,
        conversation_id: &str,
        plan_id: &str,
        plan_title: Option<&str>,
        head_root: Option<&str>,
        head_seq: u64,
    ) -> StoreResult<Option<ConversationMeshrixPlanLink>> {
        let now = now_ms();
        let pid = plan_id.trim();
        self.with_connection(|db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let changed = tx.execute(
                "UPDATE conversation_meshrix_plan_links
                 SET plan_title = COALESCE(?3, plan_title),
                     last_verified_head_root = CASE
                         WHEN ?5 >= last_verified_seq THEN COALESCE(?4, last_verified_head_root)
                         ELSE last_verified_head_root
                     END,
                     last_verified_seq = MAX(last_verified_seq, ?5),
                     last_verified_at = CASE
                         WHEN ?5 >= last_verified_seq THEN ?6
                         ELSE last_verified_at
                     END,
                     updated_at = ?6
                 WHERE conversation_id = ?1 AND plan_id = ?2",
                params![
                    conversation_id,
                    pid,
                    plan_title,
                    head_root,
                    i64::try_from(head_seq).unwrap_or(i64::MAX),
                    now,
                ],
            )?;
            let row = if changed > 0 {
                read_plan_link_in(&tx, conversation_id, pid)?
            } else {
                None
            };
            tx.commit()?;
            Ok(row)
        })
    }
}

fn read_plan_link_in(
    db: &Connection,
    conversation_id: &str,
    plan_id: &str,
) -> StoreResult<Option<ConversationMeshrixPlanLink>> {
    db.query_row(
        "SELECT conversation_id, plan_id, meshrix_origin, plan_title,
                last_verified_head_root, last_verified_seq, last_verified_at,
                created_at, updated_at
         FROM conversation_meshrix_plan_links
         WHERE conversation_id = ?1 AND plan_id = ?2",
        params![conversation_id, plan_id],
        map_plan_link_row,
    )
    .optional()
    .map_err(Into::into)
}

fn map_plan_link_row(row: &Row<'_>) -> rusqlite::Result<ConversationMeshrixPlanLink> {
    Ok(ConversationMeshrixPlanLink {
        conversation_id: row.get(0)?,
        plan_id: row.get(1)?,
        meshrix_origin: row.get(2)?,
        plan_title: row.get(3)?,
        last_verified_head_root: row.get(4)?,
        last_verified_seq: u64::try_from(row.get::<_, i64>(5)?.max(0)).unwrap_or(0),
        last_verified_at_unix_ms: row.get(6)?,
        created_at_unix_ms: row.get(7)?,
        updated_at_unix_ms: row.get(8)?,
    })
}
