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
