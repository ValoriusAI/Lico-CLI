use super::*;
use std::time::Instant;

#[test]
fn open_initializes_telostate_store_idempotently_with_private_permissions() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();

    let start = Instant::now();
    let store = ConversationStore::open(root).unwrap();
    let elapsed = start.elapsed();

    let expected_path = canonical_database_path(root);
    assert_eq!(store.db_path(), expected_path);
    assert_eq!(
        expected_path,
        root.join("stores")
            .join("telostate")
            .join("telostate.sqlite3")
    );
    assert_eq!(
        resolve_portable_root_from_db_path(store.db_path()).as_deref(),
        Some(root)
    );
    assert!(store.list(false).unwrap().is_empty());
    assert!(
        elapsed.as_millis() < 2_000,
        "fresh open should be fast, took {elapsed:?}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(store.db_path().parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = std::fs::metadata(store.db_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    let room = store.create_conversation("Retained room", owner()).unwrap();
    drop(store);

    let reopened = ConversationStore::open(root).unwrap();
    assert_eq!(reopened.get(&room.id).unwrap().title, "Retained room");
}

#[test]
fn open_initializes_existing_empty_or_unrelated_store_without_losing_rows() {
    for seed in [
        "",
        "CREATE TABLE retained_fixture(value TEXT NOT NULL); INSERT INTO retained_fixture VALUES ('synthetic retained data');",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let database = canonical_database_path(root);
        std::fs::create_dir_all(database.parent().unwrap()).unwrap();
        let connection = Connection::open(&database).unwrap();
        connection.execute_batch(seed).unwrap();
        drop(connection);

        let store = ConversationStore::open(root).unwrap();
        store.checkpoint().unwrap();
        let connection = Connection::open(&database).unwrap();
        if !seed.is_empty() {
            assert_eq!(
                connection
                    .query_row("SELECT value FROM retained_fixture", [], |row| row
                        .get::<_, String>(0))
                    .unwrap(),
                "synthetic retained data"
            );
        }
    }
}

#[test]
fn open_at_exact_path_opens_directly() {
    let temp = tempfile::tempdir().unwrap();
    let exact = temp.path().join("custom").join("exact.sqlite3");
    let store = ConversationStore::open_at_exact_path(&exact).unwrap();
    assert_eq!(store.db_path(), exact);
    let room = store
        .create_conversation("Exact path room", owner())
        .unwrap();
    assert_eq!(store.get(&room.id).unwrap().title, "Exact path room");
}
