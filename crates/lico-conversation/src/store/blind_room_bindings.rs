use super::*;

pub(super) const TABLE: &str = "CREATE TABLE IF NOT EXISTS conversation_blind_room_bindings (
    conversation_id TEXT PRIMARY KEY REFERENCES conversations(id) ON DELETE CASCADE,
    station_url TEXT NOT NULL,
    room_id_hex TEXT NOT NULL UNIQUE,
    epoch INTEGER NOT NULL DEFAULT 0,
    last_state_root TEXT NOT NULL,
    last_synced_seq INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS conversation_blind_room_bindings_room_idx
    ON conversation_blind_room_bindings(room_id_hex);";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationBlindRoomBinding {
    pub conversation_id: String,
    pub station_url: String,
    pub room_id_hex: String,
    pub epoch: u64,
    pub last_state_root: String,
    /// Station delivery sequence only.
    pub last_synced_seq: u64,
    #[serde(default)]
    pub last_exported_seq: u64,
    pub created_at_unix_ms: i64,
    pub updated_at_unix_ms: i64,
}

impl ConversationStore {
    pub fn upsert_blind_room_binding(
        &self,
        conversation_id: &str,
        station_url: &str,
        room_id_hex: &str,
        epoch: u64,
        last_state_root: &str,
        last_exported_seq: u64,
    ) -> StoreResult<ConversationBlindRoomBinding> {
        let now = now_ms();
        let room_hex = room_id_hex.trim().to_ascii_lowercase();
        let state_root = last_state_root.trim().to_ascii_lowercase();
        self.with_connection(|db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure_conversation(&tx, conversation_id)?;
            tx.execute(
                "INSERT INTO conversation_blind_room_bindings(
                    conversation_id, station_url, room_id_hex, epoch,
                    last_state_root, last_exported_seq, created_at, updated_at
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
                 ON CONFLICT(conversation_id) DO UPDATE SET
                    station_url = excluded.station_url,
                    room_id_hex = excluded.room_id_hex,
                    epoch = excluded.epoch,
                    last_state_root = excluded.last_state_root,
                    last_exported_seq = CASE WHEN room_id_hex=excluded.room_id_hex THEN MAX(last_exported_seq, excluded.last_exported_seq) ELSE excluded.last_exported_seq END,
                    last_synced_seq = CASE WHEN room_id_hex=excluded.room_id_hex THEN last_synced_seq ELSE 0 END,
                    updated_at = excluded.updated_at",
                params![
                    conversation_id,
                    station_url.trim(),
                    room_hex,
                    i64::try_from(epoch).unwrap_or(i64::MAX),
                    state_root,
                    i64::try_from(last_exported_seq).unwrap_or(i64::MAX),
                    now,
                ],
            )?;
            let row = read_binding_in(&tx, conversation_id)?
                .ok_or_else(|| anyhow!("blind_room_binding_missing"))?;
            tx.commit()?;
            Ok(row)
        })
    }

    pub fn get_blind_room_binding(
        &self,
        conversation_id: &str,
    ) -> StoreResult<Option<ConversationBlindRoomBinding>> {
        self.with_connection(|db| read_binding_in(db, conversation_id))
    }

    pub fn list_blind_room_bindings(&self) -> StoreResult<Vec<ConversationBlindRoomBinding>> {
        self.with_connection(|db| {
            let mut stmt = db.prepare(
                "SELECT conversation_id, station_url, room_id_hex, epoch,
                        last_state_root, last_synced_seq, created_at, updated_at, last_exported_seq
                 FROM conversation_blind_room_bindings
                 ORDER BY updated_at DESC, conversation_id ASC",
            )?;
            let rows = stmt
                .query_map([], map_binding_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    pub fn update_blind_room_binding_sync(
        &self,
        conversation_id: &str,
        epoch: u64,
        last_state_root: &str,
        last_synced_seq: u64,
    ) -> StoreResult<Option<ConversationBlindRoomBinding>> {
        let now = now_ms();
        let state_root = last_state_root.trim().to_ascii_lowercase();
        self.with_connection(|db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let changed = tx.execute(
                "UPDATE conversation_blind_room_bindings
                 SET epoch = ?2,
                     last_state_root = ?3,
                     last_synced_seq = MAX(last_synced_seq, ?4),
                     updated_at = ?5
                 WHERE conversation_id = ?1",
                params![
                    conversation_id,
                    i64::try_from(epoch).unwrap_or(i64::MAX),
                    state_root,
                    i64::try_from(last_synced_seq).unwrap_or(i64::MAX),
                    now,
                ],
            )?;
            let row = if changed > 0 {
                read_binding_in(&tx, conversation_id)?
            } else {
                None
            };
            tx.commit()?;
            Ok(row)
        })
    }

    pub fn has_event_with_correlation(
        &self,
        conversation_id: &str,
        correlation_id: &str,
    ) -> StoreResult<bool> {
        self.with_connection(|db| {
            let exists: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM events WHERE conversation_id = ?1 AND correlation_id = ?2)",
                params![conversation_id, correlation_id],
                |r| r.get(0),
            )?;
            Ok(exists)
        })
    }
}

fn read_binding_in(
    db: &Connection,
    conversation_id: &str,
) -> StoreResult<Option<ConversationBlindRoomBinding>> {
    db.query_row(
        "SELECT conversation_id, station_url, room_id_hex, epoch,
                last_state_root, last_synced_seq, created_at, updated_at, last_exported_seq
         FROM conversation_blind_room_bindings
         WHERE conversation_id = ?1",
        [conversation_id],
        map_binding_row,
    )
    .optional()
    .map_err(Into::into)
}

fn map_binding_row(row: &Row<'_>) -> rusqlite::Result<ConversationBlindRoomBinding> {
    Ok(ConversationBlindRoomBinding {
        conversation_id: row.get(0)?,
        station_url: row.get(1)?,
        room_id_hex: row.get(2)?,
        epoch: u64::try_from(row.get::<_, i64>(3)?.max(0)).unwrap_or(0),
        last_state_root: row.get(4)?,
        last_synced_seq: u64::try_from(row.get::<_, i64>(5)?.max(0)).unwrap_or(0),
        created_at_unix_ms: row.get(6)?,
        updated_at_unix_ms: row.get(7)?,
        last_exported_seq: row.get(8)?,
    })
}
