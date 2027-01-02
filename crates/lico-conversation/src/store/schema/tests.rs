use super::*;

fn layout(connection: &Connection) -> Vec<(String, String)> {
    connection
        .prepare("SELECT name, sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[test]
fn fresh_and_existing_schemas_initialize_idempotently() {
    let mut connection = Connection::open_in_memory().unwrap();
    initialize_schema(&mut connection).unwrap();
    let current_layout = layout(&connection);
    initialize_schema(&mut connection).unwrap();
    assert_eq!(layout(&connection), current_layout);
}

#[test]
fn unrelated_tables_survive_idempotent_initialization_and_writes() {
    let mut connection = Connection::open_in_memory().unwrap();
    connection
        .execute_batch(
            "CREATE TABLE retained_fixture(value TEXT NOT NULL);
             INSERT INTO retained_fixture VALUES ('synthetic retained data');",
        )
        .unwrap();
    initialize_schema(&mut connection).unwrap();
    let retained: String = connection
        .query_row("SELECT value FROM retained_fixture", [], |row| row.get(0))
        .unwrap();
    assert_eq!(retained, "synthetic retained data");
}

#[test]
fn legacy_events_table_upgrades_idempotently_with_thread_columns_and_partial_index() {
    let mut connection = Connection::open_in_memory().unwrap();
    // Create a legacy `events` table without `thread_root_event_id` / `reply_to_event_id`
    // before `initialize_schema` runs for the first time.
    connection
        .execute_batch(
            "CREATE TABLE conversations (
               id TEXT PRIMARY KEY, title TEXT NOT NULL,
               archived INTEGER NOT NULL DEFAULT 0 CHECK(archived IN (0,1)),
               pinned INTEGER NOT NULL DEFAULT 0 CHECK(pinned IN (0,1)),
               is_group INTEGER NOT NULL DEFAULT 0 CHECK(is_group IN (0,1)),
               strategy_revision TEXT, assistant_membership_id TEXT,
               revision INTEGER NOT NULL DEFAULT 0,
               created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
             );
             CREATE TABLE events (
               id TEXT PRIMARY KEY,
               conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
               sequence INTEGER NOT NULL,
               author_membership_id TEXT,
               kind TEXT NOT NULL,
               causation_id TEXT,
               correlation_id TEXT,
               created_at INTEGER NOT NULL,
               finalized INTEGER NOT NULL DEFAULT 0 CHECK(finalized IN (0,1)),
               UNIQUE(conversation_id, sequence)
             );
             INSERT INTO conversations(id, title, archived, pinned, is_group, revision, created_at, updated_at)
               VALUES ('conv:legacy', 'Legacy', 0, 0, 1, 1, 1, 1);
             INSERT INTO events(id, conversation_id, sequence, author_membership_id, kind, causation_id, correlation_id, created_at, finalized)
               VALUES ('event:legacy-1', 'conv:legacy', 1, NULL, 'message', NULL, NULL, 1, 1);",
        )
        .unwrap();

    initialize_schema(&mut connection).unwrap();
    let after_first = layout(&connection);
    initialize_schema(&mut connection).unwrap();
    assert_eq!(layout(&connection), after_first);

    let columns: Vec<String> = connection
        .prepare("SELECT name FROM pragma_table_info('events')")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(columns.iter().any(|c| c == "thread_root_event_id"));
    assert!(columns.iter().any(|c| c == "reply_to_event_id"));

    let index_sql: String = connection
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type='index' AND name='events_thread_root_idx'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(index_sql.contains("thread_root_event_id IS NOT NULL"));

    let preserved: (String, Option<String>, Option<String>) = connection
        .query_row(
            "SELECT id, thread_root_event_id, reply_to_event_id FROM events WHERE id='event:legacy-1'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(preserved, ("event:legacy-1".to_owned(), None, None));
}
