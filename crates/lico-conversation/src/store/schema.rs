//! Idempotent schema creation for the conversation store.

use super::*;

#[cfg(test)]
mod tests;

/// Canonical Conversation table and index layout. Every statement uses
/// `CREATE ... IF NOT EXISTS` with zero schema-version migration tiers.
pub(super) const CONVERSATION_SCHEMA_TABLES: &str = "
         CREATE TABLE IF NOT EXISTS principals (
           id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('human','agent')),
           display_name TEXT NOT NULL, agent_id TEXT, created_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS conversations (
           id TEXT PRIMARY KEY, title TEXT NOT NULL, archived INTEGER NOT NULL DEFAULT 0 CHECK(archived IN (0,1)),
           pinned INTEGER NOT NULL DEFAULT 0 CHECK(pinned IN (0,1)),
           is_group INTEGER NOT NULL DEFAULT 0 CHECK(is_group IN (0,1)), strategy_revision TEXT,
           assistant_membership_id TEXT REFERENCES memberships(id),
           revision INTEGER NOT NULL DEFAULT 0,
           created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS conversations_updated_idx ON conversations(updated_at DESC, id DESC);
         CREATE TABLE IF NOT EXISTS memberships (
           id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
           principal_id TEXT NOT NULL REFERENCES principals(id), access TEXT NOT NULL CHECK(access IN ('owner','member')),
           status TEXT NOT NULL CHECK(status IN ('active','left')), joined_at INTEGER NOT NULL, left_at INTEGER
         );
         CREATE UNIQUE INDEX IF NOT EXISTS memberships_principal_unique ON memberships(conversation_id, principal_id);
         CREATE INDEX IF NOT EXISTS memberships_conversation_idx ON memberships(conversation_id, status, joined_at);
         CREATE TABLE IF NOT EXISTS membership_profiles (
           membership_id TEXT PRIMARY KEY REFERENCES memberships(id) ON DELETE CASCADE,
           revision INTEGER NOT NULL,
           responsibility TEXT NOT NULL DEFAULT 'member' CHECK(responsibility IN ('assistant','member')),
           required_capabilities TEXT NOT NULL DEFAULT '[]',
           preferred_capabilities TEXT NOT NULL DEFAULT '[]',
           skill_references TEXT NOT NULL DEFAULT '[]',
           preferred_model TEXT, preferred_reasoning_effort TEXT,
           preferred_environment TEXT, preferred_permission_mode TEXT,
           preferred_instructions TEXT, preferred_context_window INTEGER,
           preferred_source_id TEXT,
           updated_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS membership_profiles_membership_idx
           ON membership_profiles(membership_id, revision);
         CREATE TABLE IF NOT EXISTS events (
           id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
           sequence INTEGER NOT NULL, author_membership_id TEXT REFERENCES memberships(id), kind TEXT NOT NULL,
           causation_id TEXT, correlation_id TEXT,
           thread_root_event_id TEXT, reply_to_event_id TEXT,
           created_at INTEGER NOT NULL, finalized INTEGER NOT NULL DEFAULT 0 CHECK(finalized IN (0,1)),
           UNIQUE(conversation_id, sequence)
         );
         CREATE INDEX IF NOT EXISTS events_conversation_idx ON events(conversation_id, sequence);
         CREATE TABLE IF NOT EXISTS event_parts (
           id TEXT PRIMARY KEY, event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
           ordinal INTEGER NOT NULL, kind TEXT NOT NULL, content TEXT NOT NULL,
           runtime_cursor INTEGER, execution_kind TEXT, created_at INTEGER NOT NULL,
           UNIQUE(event_id, ordinal)
         );
         CREATE INDEX IF NOT EXISTS event_parts_event_idx ON event_parts(event_id, ordinal);
         CREATE TABLE IF NOT EXISTS direct_turns (
           id TEXT PRIMARY KEY,
           conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
           source_event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
           membership_id TEXT NOT NULL REFERENCES memberships(id),
           state TEXT NOT NULL, ordinal INTEGER NOT NULL,
           UNIQUE(source_event_id, membership_id)
         );
         CREATE INDEX IF NOT EXISTS direct_turns_pending_idx
           ON direct_turns(state, conversation_id, ordinal);
         CREATE VIRTUAL TABLE IF NOT EXISTS event_search USING fts5(event_id UNINDEXED, conversation_id UNINDEXED, content);
         CREATE TABLE IF NOT EXISTS source_links (
           id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
           source_kind TEXT NOT NULL, native_identity TEXT NOT NULL,
           UNIQUE(source_kind, native_identity)
         );
         CREATE TABLE IF NOT EXISTS runtime_bindings (
           id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
           membership_id TEXT NOT NULL REFERENCES memberships(id) ON DELETE CASCADE, lane TEXT NOT NULL,
           availability TEXT NOT NULL, safe_reason TEXT,
           runtime_session_id TEXT, runtime_conversation_path TEXT, working_directory TEXT,
           UNIQUE(conversation_id, membership_id, lane)
         );
         CREATE TABLE IF NOT EXISTS conversation_dispatches (
           id TEXT PRIMARY KEY,
           conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
           membership_id TEXT NOT NULL REFERENCES memberships(id),
           operation TEXT NOT NULL,
           state TEXT NOT NULL CHECK(state IN ('accepted','running','completed','failed','cancel-requested','cancelled')),
           session_mode TEXT NOT NULL CHECK(session_mode IN ('new','resume')),
           runtime_conversation_path TEXT, error_code TEXT,
           request_payload TEXT, terminal_payload TEXT, native_provenance TEXT,
           created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS conversation_dispatches_resume_idx
           ON conversation_dispatches(conversation_id, membership_id, state, updated_at DESC);
         CREATE TABLE IF NOT EXISTS subagent_dispatch_claims (
           id TEXT PRIMARY KEY,
           conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
           caller_membership_id TEXT NOT NULL REFERENCES memberships(id),
           target_membership_id TEXT NOT NULL REFERENCES memberships(id),
           parent_dispatch_id TEXT REFERENCES subagent_dispatch_claims(id),
           depth INTEGER NOT NULL CHECK(depth BETWEEN 1 AND 8),
           state TEXT NOT NULL CHECK(state IN (
             'claimed','running','cancel-requested','reconciliation-required',
             'completed','failed','cancelled'
           )),
           created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL,
           watchdog_deadline_unix_ms INTEGER
         );
         CREATE UNIQUE INDEX IF NOT EXISTS subagent_dispatch_claims_active_edge
           ON subagent_dispatch_claims(conversation_id, caller_membership_id, target_membership_id)
           WHERE state IN ('claimed','running','cancel-requested','reconciliation-required');
         CREATE INDEX IF NOT EXISTS subagent_dispatch_claims_parent_idx
           ON subagent_dispatch_claims(parent_dispatch_id);
         CREATE INDEX IF NOT EXISTS subagent_dispatch_claims_target_idx
           ON subagent_dispatch_claims(conversation_id, target_membership_id, updated_at DESC);
         CREATE TABLE IF NOT EXISTS subagent_mcp_inbound (
           id TEXT PRIMARY KEY,
           conversation_id TEXT NOT NULL,
           caller_membership_id TEXT,
           target_membership_id TEXT,
           tool TEXT NOT NULL CHECK(tool IN (
             'lico_subagent_delegate','lico_subagent_continue','lico_subagent_cancel'
           )),
           outcome TEXT NOT NULL,
           created_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS subagent_mcp_inbound_edge_idx
           ON subagent_mcp_inbound(
             conversation_id, caller_membership_id, target_membership_id, created_at, id
           );
         CREATE TABLE IF NOT EXISTS subagent_dispatch_deliveries (
           claim_id TEXT NOT NULL REFERENCES subagent_dispatch_claims(id) ON DELETE CASCADE,
           kind TEXT NOT NULL CHECK(kind IN ('observation','terminal')),
           conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
           recipient_membership_id TEXT NOT NULL REFERENCES memberships(id),
           state TEXT NOT NULL CHECK(state IN ('pending','delivering','delivered','failed')),
           terminal_state TEXT,
           payload TEXT,
           attempt_count INTEGER NOT NULL DEFAULT 0,
           created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL,
           delivered_at INTEGER,
           admitted_turn_id TEXT,
           PRIMARY KEY (claim_id, kind)
         );
         CREATE INDEX IF NOT EXISTS subagent_dispatch_deliveries_pending_idx
           ON subagent_dispatch_deliveries(state, conversation_id, recipient_membership_id, updated_at ASC);
         CREATE TABLE IF NOT EXISTS archived_native_sessions (
           agent_id TEXT NOT NULL, native_session_id TEXT NOT NULL,
           conversation_id TEXT NOT NULL, archived_at INTEGER NOT NULL,
           PRIMARY KEY(agent_id, native_session_id)
         );";

pub(super) fn configure_connection(connection: &Connection) -> StoreResult<()> {
    // WAL + NORMAL skips fsync of the main file during checkpoint. A SIGKILL
    // in that window can leave a torn database and an empty WAL, which SQLite
    // reports as malformed. FULL fsyncs the main file before the WAL is reset.
    // On macOS, fullfsync is required because ordinary fsync does not flush
    // the drive cache.
    connection.execute_batch(
        "PRAGMA foreign_keys=ON;
         PRAGMA journal_mode=WAL;
         PRAGMA synchronous=FULL;
         PRAGMA fullfsync=ON;
         PRAGMA checkpoint_fullfsync=ON;
         PRAGMA busy_timeout=8000;
         PRAGMA trusted_schema=OFF;",
    )?;
    Ok(())
}

pub(super) fn initialize_schema(connection: &mut Connection) -> StoreResult<()> {
    configure_connection(connection)?;
    prism::upgrade_runs(connection)?;
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    ensure_current_layout(&transaction)?;
    normalize_existing_groups(&transaction)?;
    ensure_search_index(&transaction)?;
    transaction.commit()?;
    Ok(())
}

fn ensure_current_layout(connection: &Connection) -> StoreResult<()> {
    connection.execute_batch(CONVERSATION_SCHEMA_TABLES)?;
    connection.execute_batch(blackboards::TABLE)?;
    connection.execute_batch(blind_room_bindings::TABLE)?;
    connection.execute_batch(prism::TABLES)?;
    connection.execute_batch(native_sessions::TABLE)?;
    connection.execute_batch(rotation::TABLES)?;
    connection.execute_batch(admission_keys::TABLE)?;
    if !connection.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('conversation_blind_room_bindings') WHERE name='last_exported_seq')", [], |r|r.get::<_,bool>(0))? {
        // Historical cursors mixed station and local sequences. Rebuild from event IDs.
        connection.execute_batch("ALTER TABLE conversation_blind_room_bindings ADD COLUMN last_exported_seq INTEGER NOT NULL DEFAULT 0;
            UPDATE conversation_blind_room_bindings SET last_synced_seq=0;")?;
    }
    if !connection.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('archived_native_sessions') WHERE name='reason')", [], |r|r.get::<_,bool>(0))? {
        connection.execute_batch("ALTER TABLE archived_native_sessions ADD COLUMN reason TEXT NOT NULL DEFAULT 'user' CHECK(reason IN ('user','rotation'));
            UPDATE archived_native_sessions AS a SET reason='rotation' WHERE EXISTS(
                SELECT 1 FROM rotation_sessions s WHERE s.agent=a.agent_id AND s.native=a.native_session_id AND s.replaced_by IS NOT NULL);")?;
    }
    ensure_column(
        connection,
        "conversation_dispatches",
        "external_session_id",
        "TEXT",
    )?;
    telostate_bridge::projection::install(connection)?;
    ensure_column(connection, "event_parts", "execution_kind", "TEXT")?;
    ensure_column(
        connection,
        "conversation_dispatches",
        "request_payload",
        "TEXT",
    )?;
    ensure_column(
        connection,
        "conversation_dispatches",
        "terminal_payload",
        "TEXT",
    )?;
    ensure_column(
        connection,
        "conversation_dispatches",
        "native_provenance",
        "TEXT",
    )?;
    ensure_column(
        connection,
        "membership_profiles",
        "preferred_permission_mode",
        "TEXT",
    )?;
    ensure_column(
        connection,
        "membership_profiles",
        "preferred_instructions",
        "TEXT",
    )?;
    ensure_column(
        connection,
        "membership_profiles",
        "preferred_context_window",
        "INTEGER",
    )?;
    ensure_column(connection, "events", "thread_root_event_id", "TEXT")?;
    ensure_column(connection, "events", "reply_to_event_id", "TEXT")?;
    ensure_column(
        connection,
        "membership_profiles",
        "preferred_source_id",
        "TEXT",
    )?;
    connection.execute_batch(
        "CREATE INDEX IF NOT EXISTS conversation_dispatches_native_provenance_idx
           ON conversation_dispatches(json_extract(native_provenance,'$.agentId'),json_extract(native_provenance,'$.nativeSessionId'))
           WHERE native_provenance IS NOT NULL;
         CREATE INDEX IF NOT EXISTS conversations_pinned_updated_idx
           ON conversations(pinned DESC, updated_at DESC, id DESC);
         CREATE INDEX IF NOT EXISTS event_parts_runtime_replay_idx
           ON event_parts(event_id, runtime_cursor, ordinal)
           WHERE runtime_cursor IS NOT NULL;
         CREATE INDEX IF NOT EXISTS events_thread_root_idx
           ON events(conversation_id, thread_root_event_id, sequence)
           WHERE thread_root_event_id IS NOT NULL;",
    )?;
    Ok(())
}

fn normalize_existing_groups(connection: &Connection) -> StoreResult<()> {
    connection.execute(
        "UPDATE conversations SET is_group=1
         WHERE is_group=0 AND (
           pinned=1 OR id=?1 OR
           EXISTS (
             SELECT 1 FROM source_links s
             WHERE s.conversation_id=conversations.id AND s.source_kind='group'
           ) OR
           (SELECT COUNT(*) FROM memberships m
            WHERE m.conversation_id=conversations.id AND m.status='active') > 2
         )",
        params![DEFAULT_LOCAL_AGENT_GROUP_ID],
    )?;
    connection.execute_batch(prism::TABLES)?;
    prism::backfill_room_sessions(connection)?;
    Ok(())
}

/// `event_search` is a derived FTS index. Rebuild it from `event_parts` only
/// when the index is corrupt or empty while searchable parts still exist.
fn ensure_search_index(connection: &Connection) -> StoreResult<()> {
    if search_index_is_corrupt(connection) || search_index_is_empty_with_source(connection)? {
        rebuild_search_index(connection)?;
    }
    Ok(())
}

fn search_index_is_corrupt(connection: &Connection) -> bool {
    connection
        .execute(
            "INSERT INTO event_search(event_search) VALUES('integrity-check')",
            [],
        )
        .is_err()
}

fn search_index_is_empty_with_source(connection: &Connection) -> StoreResult<bool> {
    let indexed: i64 =
        connection.query_row("SELECT COUNT(*) FROM event_search", [], |row| row.get(0))?;
    if indexed > 0 {
        return Ok(false);
    }
    let source: i64 = connection.query_row(
        "SELECT COUNT(*) FROM event_parts WHERE kind IN ('text', 'reasoning')",
        [],
        |row| row.get(0),
    )?;
    Ok(source > 0)
}

fn rebuild_search_index(connection: &Connection) -> StoreResult<()> {
    connection.execute_batch(
        "DROP TABLE IF EXISTS event_search;
         CREATE VIRTUAL TABLE event_search USING fts5(
           event_id UNINDEXED, conversation_id UNINDEXED, content
         );
         INSERT INTO event_search(event_id, conversation_id, content)
         SELECT p.event_id, e.conversation_id, p.content
           FROM event_parts p
           JOIN events e ON e.id = p.event_id
          WHERE p.kind IN ('text', 'reasoning');",
    )?;
    Ok(())
}
