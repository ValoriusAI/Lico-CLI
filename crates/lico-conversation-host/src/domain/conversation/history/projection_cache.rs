//! Private bounded SQLite projection cache for browse-mode conversation rows.
//!
//! A browse row is derived state: the same source files produce the same
//! visible row until the source changes. Storing projections in an indexed
//! SQLite WAL database beneath the client-state root eliminates whole-file
//! 8 MiB JSON reads/rewrites and repeated serialization churn while keeping
//! point lookups O(1) and concurrent publications naturally row-merged.
//! The cache is strictly bounded (256 entries, 8 MiB), keyed by adapter,
//! canonical identity, source size, and modification metadata, schema-versioned,
//! and discarded as a whole on schema mismatch, corruption, or ambiguity
//! (fail-closed).

use crate::domain::conversation::parameters::text_param;
use crate::domain::conversation::paths::expand_home;
use fs2::FileExt;
use lico_foundation::platform::file_security::{
    ensure_private_dir, harden_private_path, open_private_lock_file,
};
use lico_foundation::platform::paths::portable_data_dir;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const HISTORY_PROJECTION_CACHE_SCHEMA: &str = "licoup.history-projection-cache/v8";
pub(crate) const MAX_PROJECTION_CACHE_ENTRIES: usize = 256;
pub(crate) const MAX_PROJECTION_CACHE_BYTES: usize = 8 * 1024 * 1024;
const MAX_PROJECTION_CACHE_FILE_BYTES: usize = MAX_PROJECTION_CACHE_BYTES * 2;
const HISTORY_PROJECTION_CACHE_FILE: &str = "history-projections.sqlite3";
const HISTORY_PROJECTION_INIT_LOCK: &str = ".history-projections.init.lock";
const LEGACY_JSON_CACHE_FILE: &str = "history-projections.json";
const LEGACY_JSON_LOCK_FILE: &str = "history-projections.lock";

/// Stat snapshot of one source file that shaped a cached projection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct SourceFingerprint {
    pub(crate) path: String,
    pub(crate) len: u64,
    pub(crate) modified_ns: u64,
}

impl SourceFingerprint {
    pub(crate) fn from_path(path: &Path) -> Option<Self> {
        let metadata = fs::metadata(path).ok()?;
        Some(Self {
            path: path.to_string_lossy().into_owned(),
            len: metadata.len(),
            modified_ns: modified_ns(&metadata),
        })
    }
}

pub(super) fn modified_ns(metadata: &fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0)
}

/// Identity of one hydration unit: the adapter, the layout kind, every source
/// file that shaped the projection, the session identities the unit was asked
/// to materialize (a shared store only parses the page's scope), and any store
/// the parser consulted beyond the unit files themselves (Codex delegated
/// labels come from its thread database, so that database is part of the key).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct ProjectionCacheKey {
    pub(crate) adapter_id: String,
    pub(crate) source_kind: String,
    pub(crate) kind: String,
    pub(crate) sources: Vec<SourceFingerprint>,
    pub(crate) authority: Option<SourceFingerprint>,
    pub(crate) scope: Vec<String>,
}

struct StagedEntry {
    key_json: String,
    sessions_json: String,
    byte_len: usize,
    last_used_ns: u64,
}

pub(crate) struct HistoryProjectionCache {
    db_path: Option<PathBuf>,
    conn: Option<Connection>,
    pending_inserts: BTreeMap<String, StagedEntry>,
    pending_deletes: HashSet<String>,
    pending_touches: BTreeMap<String, u64>,
    dirty: bool,
    /// Fail-closed discards (schema mismatch, corruption, ambiguous keys).
    pub(crate) discard_count: usize,
}

impl HistoryProjectionCache {
    pub(crate) fn open(params: &Value) -> Self {
        let db_path = projection_cache_file_path(params);
        let mut cache = Self {
            db_path: db_path.clone(),
            conn: None,
            pending_inserts: BTreeMap::new(),
            pending_deletes: HashSet::new(),
            pending_touches: BTreeMap::new(),
            dirty: false,
            discard_count: 0,
        };
        match db_path {
            Some(path) => {
                cleanup_legacy_json_files(&path);
                cache.open_disk(&path);
            }
            None => {
                if let Ok(conn) = Connection::open_in_memory()
                    && init_schema(&conn).is_ok()
                {
                    cache.conn = Some(conn);
                }
            }
        }
        cache
    }

    fn open_disk(&mut self, path: &Path) {
        if let Some(parent) = path.parent()
            && ensure_private_dir(parent).is_err()
        {
            return;
        }
        let init_lock = path.parent().and_then(|parent| {
            open_private_lock_file(&parent.join(HISTORY_PROJECTION_INIT_LOCK)).ok()
        });
        if let Some(lock) = init_lock.as_ref() {
            let _ = lock.lock_exclusive();
        }
        if let Ok(metadata) = fs::metadata(path)
            && metadata.len() as usize > MAX_PROJECTION_CACHE_FILE_BYTES
        {
            self.discard_disk(path);
            if let Some(lock) = init_lock.as_ref() {
                let _ = lock.unlock();
            }
            return;
        }
        let existed = path.exists();
        match open_and_validate_disk(path, existed) {
            Ok(conn) => {
                self.conn = Some(conn);
            }
            Err(ValidateFailure::Discard) => {
                self.discard_disk(path);
            }
            Err(ValidateFailure::Unavailable) => {}
        }
        if let Some(lock) = init_lock.as_ref() {
            let _ = lock.unlock();
        }
    }

    fn discard_disk(&mut self, path: &Path) {
        self.discard_count += 1;
        self.conn = None;
        remove_sqlite_files(path);
        if let Ok(conn) = open_fresh_disk(path) {
            self.conn = Some(conn);
        }
    }

    pub(crate) fn get(&mut self, key: &ProjectionCacheKey) -> Option<Vec<Value>> {
        if !key_is_valid(key) {
            return None;
        }
        let hash = key_hash(key);
        if self.pending_deletes.contains(&hash) {
            return None;
        }
        if !key_is_current(key) {
            self.evict(&hash);
            return None;
        }
        if let Some(staged) = self.pending_inserts.get_mut(&hash) {
            staged.last_used_ns = now_ns();
            return serde_json::from_str::<Vec<Value>>(&staged.sessions_json).ok();
        }
        let conn = self.conn.as_ref()?;
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT key_json, sessions_json FROM entries WHERE key_hash = ?1",
                params![&hash],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .ok()
            .flatten();
        let (stored_key_json, sessions_json) = row?;
        let Ok(stored_key) = serde_json::from_str::<ProjectionCacheKey>(&stored_key_json) else {
            self.evict(&hash);
            return None;
        };
        if !key_is_valid(&stored_key) || stored_key != *key {
            self.evict(&hash);
            return None;
        }
        let Ok(sessions) = serde_json::from_str::<Vec<Value>>(&sessions_json) else {
            self.evict(&hash);
            return None;
        };
        self.pending_touches.insert(hash, now_ns());
        Some(sessions)
    }

    pub(crate) fn insert(&mut self, key: ProjectionCacheKey, sessions: Vec<Value>) {
        if !key_is_valid(&key) {
            return;
        }
        let Ok(key_json) = serde_json::to_string(&key) else {
            return;
        };
        let Ok(sessions_json) = serde_json::to_string(&sessions) else {
            return;
        };
        let hash = hash_key_json(&key_json);
        let byte_len = key_json.len().saturating_add(sessions_json.len());
        self.pending_deletes.remove(&hash);
        self.pending_touches.remove(&hash);
        self.pending_inserts.insert(
            hash,
            StagedEntry {
                key_json,
                sessions_json,
                byte_len,
                last_used_ns: now_ns(),
            },
        );
        self.dirty = true;
        self.enforce_staged_bounds();
    }

    pub(crate) fn save(&mut self) {
        if !self.dirty && self.pending_touches.is_empty() {
            return;
        }
        if self.conn.is_none()
            && let Some(path) = self.db_path.clone()
        {
            self.open_disk(&path);
        }
        let Some(conn) = self.conn.as_mut() else {
            return;
        };
        let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) else {
            return;
        };
        if !self.pending_deletes.is_empty()
            && let Ok(mut delete_stmt) = tx.prepare("DELETE FROM entries WHERE key_hash = ?1")
        {
            for hash in &self.pending_deletes {
                let _ = delete_stmt.execute(params![hash]);
            }
        }
        if !self.pending_inserts.is_empty()
            && let Ok(mut upsert_stmt) = tx.prepare(
                "INSERT INTO entries (key_hash, key_json, sessions_json, byte_len, last_used_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(key_hash) DO UPDATE SET
                     key_json = excluded.key_json,
                     sessions_json = excluded.sessions_json,
                     byte_len = excluded.byte_len,
                     last_used_ns = MAX(entries.last_used_ns, excluded.last_used_ns)",
            )
        {
            for (hash, entry) in &self.pending_inserts {
                let _ = upsert_stmt.execute(params![
                    hash,
                    entry.key_json,
                    entry.sessions_json,
                    entry.byte_len as i64,
                    entry.last_used_ns as i64,
                ]);
            }
        }
        if !self.pending_touches.is_empty()
            && let Ok(mut touch_stmt) = tx.prepare(
                "UPDATE entries SET last_used_ns = MAX(last_used_ns, ?2) WHERE key_hash = ?1",
            )
        {
            for (hash, ts) in &self.pending_touches {
                let _ = touch_stmt.execute(params![hash, *ts as i64]);
            }
        }
        let _ = enforce_sqlite_bounds(&tx);
        if tx.commit().is_ok() {
            self.pending_inserts.clear();
            self.pending_deletes.clear();
            self.pending_touches.clear();
            self.dirty = false;
        }
    }

    pub(crate) fn entry_count(&self) -> usize {
        self.live_summary().0
    }

    pub(crate) fn byte_count(&self) -> usize {
        self.live_summary().1
    }

    fn live_summary(&self) -> (usize, usize) {
        let mut entries = BTreeMap::<String, usize>::new();
        if let Some(conn) = self.conn.as_ref()
            && let Ok(mut stmt) = conn.prepare("SELECT key_hash, byte_len FROM entries")
            && let Ok(rows) = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
        {
            for row in rows.flatten() {
                if !self.pending_deletes.contains(&row.0) {
                    entries.insert(row.0, row.1.max(0) as usize);
                }
            }
        }
        for (hash, staged) in &self.pending_inserts {
            entries.insert(hash.clone(), staged.byte_len);
        }
        let count = entries.len();
        let bytes = entries.values().copied().sum();
        (count, bytes)
    }

    fn evict(&mut self, hash: &str) {
        let mut removed = self.pending_inserts.remove(hash).is_some();
        self.pending_touches.remove(hash);
        if self.conn.as_ref().is_some_and(|conn| {
            conn.query_row(
                "SELECT 1 FROM entries WHERE key_hash = ?1",
                params![hash],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_some()
        }) {
            self.pending_deletes.insert(hash.to_string());
            removed = true;
        }
        if removed {
            self.dirty = true;
        }
    }

    fn enforce_staged_bounds(&mut self) {
        // Compute effective live items (persisted minus deleted + staged) and
        // evict oldest entries until both count and byte budgets hold.
        let mut items = Vec::<(String, usize, u64)>::new();
        if let Some(conn) = self.conn.as_ref()
            && let Ok(mut stmt) =
                conn.prepare("SELECT key_hash, byte_len, last_used_ns FROM entries")
            && let Ok(rows) = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?.max(0) as usize,
                    row.get::<_, i64>(2)?.max(0) as u64,
                ))
            })
        {
            for (hash, byte_len, ts) in rows.flatten() {
                if !self.pending_deletes.contains(&hash)
                    && !self.pending_inserts.contains_key(&hash)
                {
                    items.push((hash, byte_len, ts));
                }
            }
        }
        for (hash, entry) in &self.pending_inserts {
            items.push((hash.clone(), entry.byte_len, entry.last_used_ns));
        }
        let mut total_count = items.len();
        let mut total_bytes: usize = items.iter().map(|item| item.1).sum();
        if total_count <= MAX_PROJECTION_CACHE_ENTRIES && total_bytes <= MAX_PROJECTION_CACHE_BYTES
        {
            return;
        }
        items.sort_by_key(|item| item.2);
        for (hash, byte_len, _) in items {
            if total_count <= MAX_PROJECTION_CACHE_ENTRIES
                && total_bytes <= MAX_PROJECTION_CACHE_BYTES
            {
                break;
            }
            self.evict(&hash);
            total_count = total_count.saturating_sub(1);
            total_bytes = total_bytes.saturating_sub(byte_len);
        }
    }
}

enum ValidateFailure {
    Discard,
    Unavailable,
}

fn open_and_validate_disk(path: &Path, existed: bool) -> Result<Connection, ValidateFailure> {
    if !existed {
        return open_fresh_disk(path).map_err(|_| ValidateFailure::Unavailable);
    }
    let conn = Connection::open(path).map_err(|_| ValidateFailure::Discard)?;
    let _ = conn.busy_timeout(Duration::from_secs(15));
    let schema: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = 'schema'", [], |row| {
            row.get(0)
        })
        .optional()
        .map_err(|_| ValidateFailure::Discard)?;
    if schema.as_deref() != Some(HISTORY_PROJECTION_CACHE_SCHEMA) {
        return Err(ValidateFailure::Discard);
    }
    // Verify integrity of stored keys (fail-closed on any ambiguous/corrupt key).
    {
        let mut stmt = conn
            .prepare("SELECT key_json FROM entries")
            .map_err(|_| ValidateFailure::Discard)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|_| ValidateFailure::Discard)?;
        for row in rows {
            let key_json = row.map_err(|_| ValidateFailure::Discard)?;
            let key = serde_json::from_str::<ProjectionCacheKey>(&key_json)
                .map_err(|_| ValidateFailure::Discard)?;
            if !key_is_valid(&key) {
                return Err(ValidateFailure::Discard);
            }
        }
    }
    let _ = conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;");
    Ok(conn)
}

fn open_fresh_disk(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(15))?;
    let _ = harden_private_path(path);
    init_schema(&conn)?;
    Ok(conn)
}

fn init_schema(conn: &Connection) -> rusqlite::Result<()> {
    conn.busy_timeout(Duration::from_secs(15))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE IF NOT EXISTS meta (
             key TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS entries (
             key_hash TEXT PRIMARY KEY,
             key_json TEXT NOT NULL,
             sessions_json TEXT NOT NULL,
             byte_len INTEGER NOT NULL,
             last_used_ns INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_entries_lru ON entries (last_used_ns ASC);",
    )?;
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema', ?1)",
        params![HISTORY_PROJECTION_CACHE_SCHEMA],
    )?;
    Ok(())
}

fn enforce_sqlite_bounds(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
    let mut rows = Vec::<(String, usize)>::new();
    {
        let mut stmt =
            tx.prepare("SELECT key_hash, byte_len FROM entries ORDER BY last_used_ns ASC")?;
        let mapped = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?.max(0) as usize,
            ))
        })?;
        for row in mapped {
            rows.push(row?);
        }
    }
    let mut count = rows.len();
    let mut bytes: usize = rows.iter().map(|r| r.1).sum();
    if count <= MAX_PROJECTION_CACHE_ENTRIES && bytes <= MAX_PROJECTION_CACHE_BYTES {
        return Ok(());
    }
    let mut delete = tx.prepare("DELETE FROM entries WHERE key_hash = ?1")?;
    for (hash, byte_len) in rows {
        if count <= MAX_PROJECTION_CACHE_ENTRIES && bytes <= MAX_PROJECTION_CACHE_BYTES {
            break;
        }
        delete.execute(params![hash])?;
        count = count.saturating_sub(1);
        bytes = bytes.saturating_sub(byte_len);
    }
    Ok(())
}

fn remove_sqlite_files(path: &Path) {
    let _ = fs::remove_file(path);
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let _ = fs::remove_file(PathBuf::from(sidecar));
    }
}

fn cleanup_legacy_json_files(db_path: &Path) {
    let Some(parent) = db_path.parent() else {
        return;
    };
    for legacy in [LEGACY_JSON_CACHE_FILE, LEGACY_JSON_LOCK_FILE] {
        let path = parent.join(legacy);
        if path.is_file() {
            let _ = fs::remove_file(path);
        }
    }
}

fn key_is_valid(key: &ProjectionCacheKey) -> bool {
    !key.adapter_id.is_empty() && !key.kind.is_empty() && !key.sources.is_empty()
}

fn key_hash(key: &ProjectionCacheKey) -> String {
    let key_json = serde_json::to_string(key).unwrap_or_default();
    hash_key_json(&key_json)
}

fn hash_key_json(key_json: &str) -> String {
    format!("{:x}", Sha256::digest(key_json.as_bytes()))
}

fn key_is_current(key: &ProjectionCacheKey) -> bool {
    let current = |source: &SourceFingerprint| {
        fs::metadata(&source.path).ok().is_some_and(|metadata| {
            metadata.len() == source.len && modified_ns(&metadata) == source.modified_ns
        })
    };
    key.sources.iter().all(current) && key.authority.as_ref().map(current).unwrap_or(true)
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0)
}

/// Cache file beneath the client-state root. `historyProjectionCacheRoot` is a
/// test-only override that keeps unit tests off the process-global portable
/// data directory; production uses the standard client-state root. Under the
/// test harness the cache stays in memory unless the override names a root, so
/// tests never create or mutate the real portable data directory.
fn projection_cache_file_path(params: &Value) -> Option<PathBuf> {
    let root = text_param(params, &["historyProjectionCacheRoot"])
        .filter(|value| !value.trim().is_empty())
        .map(|value| expand_home(&value));
    match root {
        Some(root) => Some(root.join(HISTORY_PROJECTION_CACHE_FILE)),
        None if cfg!(test) => None,
        None => portable_data_dir().ok().map(|data_dir| {
            data_dir
                .join("client-state")
                .join(HISTORY_PROJECTION_CACHE_FILE)
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[cfg(unix)]
    use std::time::Duration;

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("lico-projection-cache-{label}-{nonce}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn key_for(paths: &[&Path]) -> ProjectionCacheKey {
        ProjectionCacheKey {
            adapter_id: "codex".to_string(),
            source_kind: "codex-session-store".to_string(),
            kind: "file".to_string(),
            sources: paths
                .iter()
                .map(|path| SourceFingerprint::from_path(path).unwrap())
                .collect(),
            authority: None,
            scope: Vec::new(),
        }
    }

    fn open_in(root: &Path) -> HistoryProjectionCache {
        HistoryProjectionCache::open(&json!({
            "historyProjectionCacheRoot": root.to_string_lossy()
        }))
    }

    #[test]
    fn cached_projection_round_trips_through_the_cache_file() {
        let root = temp_dir("roundtrip");
        let source = root.join("rollout.jsonl");
        fs::write(&source, "{}\n").unwrap();
        let key = key_for(&[&source]);
        let mut cache = open_in(&root);
        assert_eq!(cache.get(&key), None);
        cache.insert(
            key.clone(),
            vec![json!({"nativeSessionId": "s1", "messages": []})],
        );
        cache.save();
        drop(cache);

        let mut reopened = open_in(&root);
        assert_eq!(reopened.discard_count, 0);
        let cached = reopened.get(&key).expect("warm read hits the cache");
        assert_eq!(cached[0]["nativeSessionId"], "s1");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn concurrent_readers_merge_independent_projections_at_publication() {
        let root = temp_dir("concurrent-publish");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let mut workers = Vec::new();
        let mut keys = Vec::new();
        for index in 0..4 {
            let source = root.join(format!("source-{index}.jsonl"));
            fs::write(&source, "{}\n").unwrap();
            let key = key_for(&[&source]);
            keys.push(key.clone());
            let root = root.clone();
            let barrier = barrier.clone();
            workers.push(std::thread::spawn(move || {
                let mut cache = open_in(&root);
                cache.insert(
                    key,
                    vec![json!({"nativeSessionId": format!("session-{index}"), "messages": []})],
                );
                // All readers opened before any publisher commits.
                barrier.wait();
                cache.save();
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
        let mut cache = open_in(&root);
        assert_eq!(cache.entry_count(), 4);
        for key in keys {
            assert!(cache.get(&key).is_some());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(root.join(HISTORY_PROJECTION_CACHE_FILE))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn changed_source_stat_invalidates_the_entry() {
        let root = temp_dir("invalidate");
        let source = root.join("rollout.jsonl");
        fs::write(&source, "one\n").unwrap();
        let mut cache = open_in(&root);
        let key = key_for(&[&source]);
        cache.insert(key.clone(), vec![json!({"v": 1})]);
        cache.save();
        drop(cache);

        let mut reopened = open_in(&root);
        assert_eq!(
            reopened.get(&key).map(|s| s[0]["v"].as_i64()),
            Some(Some(1))
        );
        fs::write(&source, "one\ntwo\n").unwrap();
        let modified = SystemTime::now() + Duration::from_secs(5);
        let file = fs::File::open(&source).unwrap();
        file.set_modified(modified).unwrap();
        drop(file);
        assert_eq!(
            reopened.get(&key),
            None,
            "a size or modification change must miss and evict"
        );
        assert_eq!(reopened.entry_count(), 0);
        reopened.save();
        assert_eq!(open_in(&root).entry_count(), 0);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn deleted_source_invalidates_the_entry() {
        let root = temp_dir("deleted-source");
        let source = root.join("rollout.jsonl");
        fs::write(&source, "one\n").unwrap();
        let mut cache = open_in(&root);
        let key = key_for(&[&source]);
        cache.insert(key.clone(), vec![json!({"v": 1})]);
        cache.save();
        drop(cache);

        let mut reopened = open_in(&root);
        fs::remove_file(&source).unwrap();
        assert_eq!(reopened.get(&key), None);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn schema_mismatch_discards_the_whole_cache() {
        let root = temp_dir("schema-mismatch");
        let db = root.join(HISTORY_PROJECTION_CACHE_FILE);
        let conn = open_fresh_disk(&db).unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema', 'licoup.history-projection-cache/v0')",
            [],
        )
        .unwrap();
        drop(conn);

        let cache = open_in(&root);
        assert_eq!(cache.entry_count(), 0);
        assert_eq!(cache.discard_count, 1);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn corrupt_cache_file_discards_the_whole_cache() {
        let root = temp_dir("corrupt");
        fs::write(
            root.join(HISTORY_PROJECTION_CACHE_FILE),
            b"not sqlite at all",
        )
        .unwrap();
        let cache = open_in(&root);
        assert_eq!(cache.entry_count(), 0);
        assert_eq!(cache.discard_count, 1);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn oversized_cache_file_is_read_with_a_hard_limit_and_discarded() {
        let root = temp_dir("oversized");
        fs::write(
            root.join(HISTORY_PROJECTION_CACHE_FILE),
            vec![b'x'; MAX_PROJECTION_CACHE_FILE_BYTES + 1],
        )
        .unwrap();
        let cache = open_in(&root);
        assert_eq!(cache.entry_count(), 0);
        assert_eq!(cache.discard_count, 1);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn ambiguous_cache_key_discards_the_whole_cache() {
        let root = temp_dir("ambiguous");
        let db = root.join(HISTORY_PROJECTION_CACHE_FILE);
        let conn = open_fresh_disk(&db).unwrap();
        let bad_key = json!({
            "adapter_id": "codex",
            "source_kind": "codex-session-store",
            "kind": "file",
            "sources": [],
            "authority": null,
            "scope": []
        })
        .to_string();
        conn.execute(
            "INSERT INTO entries (key_hash, key_json, sessions_json, byte_len, last_used_ns)
             VALUES ('bad', ?1, '[{\"nativeSessionId\":\"s1\"}]', 32, 1)",
            params![bad_key],
        )
        .unwrap();
        drop(conn);

        let cache = open_in(&root);
        assert_eq!(cache.entry_count(), 0);
        assert_eq!(cache.discard_count, 1);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn entry_and_byte_bounds_evict_least_recently_used() {
        let root = temp_dir("bounds");
        let mut cache = open_in(&root);
        let mut paths = Vec::new();
        for index in 0..(MAX_PROJECTION_CACHE_ENTRIES + 16) {
            let source = root.join(format!("rollout-{index}.jsonl"));
            fs::write(&source, format!("record {index}\n")).unwrap();
            paths.push(source);
        }
        for (index, path) in paths.iter().enumerate() {
            let key = key_for(&[path]);
            cache.insert(key, vec![json!({"nativeSessionId": format!("s{index}")})]);
        }
        assert!(
            cache.entry_count() <= MAX_PROJECTION_CACHE_ENTRIES,
            "entry bound holds"
        );
        assert!(
            cache.byte_count() <= MAX_PROJECTION_CACHE_BYTES,
            "byte bound holds"
        );
        // The oldest entries are gone; the newest survive.
        assert_eq!(cache.get(&key_for(&[&paths[0]])), None);
        assert!(cache.get(&key_for(&[&paths[paths.len() - 1]])).is_some());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn byte_bound_evicts_when_single_payloads_exceed_the_budget() {
        let root = temp_dir("byte-budget");
        let mut cache = open_in(&root);
        let mut paths = Vec::new();
        for index in 0..64 {
            let source = root.join(format!("blob-{index}.jsonl"));
            fs::write(&source, format!("record {index}\n")).unwrap();
            paths.push(source);
        }
        let blob = "x".repeat(256 * 1024);
        for (index, path) in paths.iter().enumerate() {
            cache.insert(
                key_for(&[path]),
                vec![json!({"nativeSessionId": format!("s{index}"), "blob": blob})],
            );
        }
        assert!(
            cache.byte_count() <= MAX_PROJECTION_CACHE_BYTES,
            "byte bound holds under heavy payloads"
        );
        fs::remove_dir_all(&root).unwrap();
    }
}
