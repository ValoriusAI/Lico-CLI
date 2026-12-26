//! SQLite-backed storage for local skill-usage metering (day buckets,
//! incremental scan-source watermarks, and invocation dedup digests).
//!
//! Replaces the monolithic `skill-usage.json` collection where 12,000+
//! scan-source watermarks accounted for >99% of a multi-megabyte JSON file
//! that had to be fully decoded and rewritten on every scan/report.

use crate::domain::skill_hub::{ClientStateStore, Result, Value};
use anyhow::{Context, anyhow};
use fs2::FileExt;
use lico_foundation::platform::file_security::{
    ensure_private_dir, harden_private_path, open_private_lock_file,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const DB_FILE: &str = "skill-usage.sqlite3";
const INIT_LOCK_FILE: &str = ".skill-usage.init.lock";
const LEGACY_JSON_COLLECTION: &str = "skill-usage";
const LEGACY_JSON_FILE: &str = "skill-usage.json";
const MAX_DAY_COUNT: u64 = 1_000_000_000;
const MAX_STORED_DIGESTS: usize = 8_192;

#[derive(Clone, Debug, Default)]
pub(super) struct ScanSourceRecord {
    pub(super) file_id: Option<String>,
    pub(super) size: u64,
    pub(super) modified_ns: u64,
    pub(super) parsed_bytes: u64,
    pub(super) append_guard: String,
    pub(super) revision: String,
}

pub(super) struct FileScanUpdate {
    pub(super) source_key: String,
    pub(super) file_id: Option<String>,
    pub(super) size: u64,
    pub(super) modified_ns: u64,
    pub(super) parsed_bytes: u64,
    pub(super) append_guard: String,
    pub(super) revision: String,
    pub(super) append: bool,
    pub(super) invocations: Vec<InvocationUpdate>,
}

pub(super) struct InvocationUpdate {
    pub(super) day: String,
    pub(super) occurred_at: OffsetDateTime,
    pub(super) skill_id: String,
    pub(super) digest: String,
}

pub(super) struct DayBucketRow {
    pub(super) agent_id: String,
    pub(super) skill_id: String,
    pub(super) date: String,
    pub(super) count: u64,
}

pub(super) struct SkillUsageSqliteStore {
    conn: Connection,
}

impl SkillUsageSqliteStore {
    pub(super) fn open(store: &ClientStateStore) -> Result<Self> {
        let root = store.root();
        ensure_private_dir(root)?;
        let init_lock = open_private_lock_file(&root.join(INIT_LOCK_FILE))?;
        init_lock.lock_exclusive()?;
        let db_path = root.join(DB_FILE);
        let existed = db_path.exists();
        let conn = Connection::open(&db_path)
            .with_context(|| format!("failed to open {}", db_path.display()))?;
        conn.busy_timeout(Duration::from_secs(15))?;
        if !existed {
            let _ = harden_private_path(&db_path);
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS skill_usage_meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS skill_usage_days (
                 day TEXT NOT NULL,
                 agent_id TEXT NOT NULL,
                 skill_id TEXT NOT NULL,
                 count INTEGER NOT NULL,
                 last_used_at TEXT NOT NULL,
                 PRIMARY KEY (day, agent_id, skill_id)
             );
             CREATE INDEX IF NOT EXISTS idx_skill_usage_days_agent_skill
                 ON skill_usage_days (agent_id, skill_id, day);
             CREATE TABLE IF NOT EXISTS skill_usage_scan_sources (
                 source_key TEXT PRIMARY KEY,
                 agent_id TEXT NOT NULL,
                 file_id TEXT,
                 size INTEGER NOT NULL,
                 modified_ns INTEGER NOT NULL,
                 parsed_bytes INTEGER NOT NULL,
                 append_guard TEXT NOT NULL,
                 scanner_revision TEXT NOT NULL,
                 scanned_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_skill_usage_scan_sources_agent
                 ON skill_usage_scan_sources (agent_id);
             CREATE TABLE IF NOT EXISTS skill_usage_digests (
                 source_key TEXT NOT NULL,
                 digest TEXT NOT NULL,
                 PRIMARY KEY (source_key, digest)
             );",
        )?;
        let mut instance = Self { conn };
        instance.migrate_legacy_json_if_needed(store)?;
        let _ = init_lock.unlock();
        Ok(instance)
    }

    fn migrate_legacy_json_if_needed(&mut self, store: &ClientStateStore) -> Result<()> {
        let migrated: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM skill_usage_meta WHERE key = 'migrated_legacy_json'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if migrated.as_deref() == Some("1") {
            return Ok(());
        }
        let legacy_path: PathBuf = store.root().join(LEGACY_JSON_FILE);
        if legacy_path.is_file()
            && let Ok(document) = store.read_collection(LEGACY_JSON_COLLECTION)
        {
            let items = document
                .get("items")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let tx = self.conn.transaction()?;
            {
                let mut day_stmt = tx.prepare(
                    "INSERT INTO skill_usage_days (day, agent_id, skill_id, count, last_used_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(day, agent_id, skill_id) DO UPDATE SET
                         count = MIN(?6, skill_usage_days.count + excluded.count),
                         last_used_at = MAX(skill_usage_days.last_used_at, excluded.last_used_at)",
                )?;
                let mut source_stmt = tx.prepare(
                    "INSERT OR REPLACE INTO skill_usage_scan_sources
                     (source_key, agent_id, file_id, size, modified_ns, parsed_bytes,
                      append_guard, scanner_revision, scanned_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                )?;
                let mut digest_stmt = tx.prepare(
                    "INSERT OR IGNORE INTO skill_usage_digests (source_key, digest)
                     VALUES (?1, ?2)",
                )?;
                for item in items {
                    match item.get("kind").and_then(Value::as_str) {
                        Some("skill-usage-day") => {
                            if let (Some(day), Some(agent_id), Some(skill_id), Some(count)) = (
                                item.get("date").and_then(Value::as_str),
                                item.get("agentId").and_then(Value::as_str),
                                item.get("skillId").and_then(Value::as_str),
                                item.get("count").and_then(Value::as_u64),
                            ) {
                                let last_used_at = item
                                    .get("lastUsedAt")
                                    .and_then(Value::as_str)
                                    .unwrap_or("1970-01-01T00:00:00Z");
                                day_stmt.execute(params![
                                    day,
                                    agent_id,
                                    skill_id,
                                    count.min(MAX_DAY_COUNT) as i64,
                                    last_used_at,
                                    MAX_DAY_COUNT as i64
                                ])?;
                            }
                        }
                        Some("skill-usage-scan-source") => {
                            if let (
                                Some(source_key),
                                Some(agent_id),
                                Some(size),
                                Some(modified_ns),
                                Some(parsed_bytes),
                            ) = (
                                item.get("sourceKey").and_then(Value::as_str),
                                item.get("agentId").and_then(Value::as_str),
                                item.get("size").and_then(Value::as_u64),
                                item.get("modifiedNs").and_then(Value::as_u64),
                                item.get("parsedBytes").and_then(Value::as_u64),
                            ) {
                                let file_id = item.get("fileId").and_then(Value::as_str);
                                let append_guard = item
                                    .get("appendGuard")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default();
                                let revision = item
                                    .get("scannerRevision")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default();
                                let scanned_at = item
                                    .get("scannedAt")
                                    .and_then(Value::as_str)
                                    .unwrap_or("1970-01-01T00:00:00Z");
                                source_stmt.execute(params![
                                    source_key,
                                    agent_id,
                                    file_id,
                                    size as i64,
                                    modified_ns as i64,
                                    parsed_bytes as i64,
                                    append_guard,
                                    revision,
                                    scanned_at
                                ])?;
                                if let Some(digests) = item.get("digests").and_then(Value::as_array)
                                {
                                    for digest in digests.iter().filter_map(Value::as_str) {
                                        digest_stmt.execute(params![source_key, digest])?;
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            tx.execute(
                "INSERT OR REPLACE INTO skill_usage_meta (key, value) VALUES ('migrated_legacy_json', '1')",
                [],
            )?;
            tx.commit()?;
            let _ = fs::remove_file(&legacy_path);
            return Ok(());
        }
        self.conn.execute(
            "INSERT OR REPLACE INTO skill_usage_meta (key, value) VALUES ('migrated_legacy_json', '1')",
            [],
        )?;
        Ok(())
    }

    pub(super) fn upsert_day_counts(
        &mut self,
        agent_id: &str,
        day: &str,
        counts: &BTreeMap<String, u64>,
        occurred_at: OffsetDateTime,
    ) -> Result<u64> {
        let occurred_at_str = occurred_at.format(&Rfc3339)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let recorded = upsert_day_counts_tx(&tx, agent_id, day, counts, &occurred_at_str)?;
        tx.commit()?;
        Ok(recorded)
    }

    pub(super) fn load_scan_states_for_agent(
        &self,
        agent_id: &str,
    ) -> Result<BTreeMap<String, ScanSourceRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT source_key, file_id, size, modified_ns, parsed_bytes, append_guard, scanner_revision
             FROM skill_usage_scan_sources
             WHERE agent_id = ?1",
        )?;
        let rows = stmt.query_map(params![agent_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                ScanSourceRecord {
                    file_id: row.get(1)?,
                    size: row.get::<_, i64>(2)?.max(0) as u64,
                    modified_ns: row.get::<_, i64>(3)?.max(0) as u64,
                    parsed_bytes: row.get::<_, i64>(4)?.max(0) as u64,
                    append_guard: row.get(5)?,
                    revision: row.get(6)?,
                },
            ))
        })?;
        let mut result = BTreeMap::new();
        for row in rows {
            let (key, state) = row?;
            result.insert(key, state);
        }
        Ok(result)
    }

    pub(super) fn count_scan_sources(&self) -> Result<u64> {
        let count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM skill_usage_scan_sources", [], |row| {
                    row.get(0)
                })?;
        Ok(count.max(0) as u64)
    }

    pub(super) fn apply_file_scans_batch(
        &mut self,
        agent_id: &str,
        batch: &[FileScanUpdate],
    ) -> Result<Vec<(u64, u64)>> {
        if batch.is_empty() {
            return Ok(Vec::new());
        }
        let scanned_at = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut results = Vec::with_capacity(batch.len());
        {
            let mut insert_digest = tx.prepare(
                "INSERT OR IGNORE INTO skill_usage_digests (source_key, digest)
                 VALUES (?1, ?2)",
            )?;
            let mut count_digests =
                tx.prepare("SELECT COUNT(*) FROM skill_usage_digests WHERE source_key = ?1")?;
            let mut trim_digests = tx.prepare(
                "DELETE FROM skill_usage_digests
                 WHERE source_key = ?1
                   AND digest NOT IN (
                       SELECT digest FROM skill_usage_digests
                       WHERE source_key = ?1
                       ORDER BY digest ASC
                       LIMIT ?2
                   )",
            )?;
            let mut select_parsed = tx.prepare(
                "SELECT parsed_bytes FROM skill_usage_scan_sources WHERE source_key = ?1",
            )?;
            let mut upsert_source = tx.prepare(
                "INSERT INTO skill_usage_scan_sources
                 (source_key, agent_id, file_id, size, modified_ns, parsed_bytes,
                  append_guard, scanner_revision, scanned_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(source_key) DO UPDATE SET
                     agent_id = excluded.agent_id,
                     file_id = excluded.file_id,
                     size = excluded.size,
                     modified_ns = excluded.modified_ns,
                     parsed_bytes = excluded.parsed_bytes,
                     append_guard = excluded.append_guard,
                     scanner_revision = excluded.scanner_revision,
                     scanned_at = excluded.scanned_at",
            )?;
            let mut touch_revision = tx.prepare(
                "UPDATE skill_usage_scan_sources
                 SET scanner_revision = ?2, scanned_at = ?3
                 WHERE source_key = ?1",
            )?;

            for scan in batch {
                let mut added = 0_u64;
                let mut duplicates = 0_u64;
                let mut by_day = BTreeMap::<String, (BTreeMap<String, u64>, OffsetDateTime)>::new();
                for invocation in &scan.invocations {
                    let inserted =
                        insert_digest.execute(params![scan.source_key, invocation.digest])?;
                    if inserted == 0 {
                        duplicates = duplicates.saturating_add(1);
                        continue;
                    }
                    let entry = by_day
                        .entry(invocation.day.clone())
                        .or_insert_with(|| (BTreeMap::new(), invocation.occurred_at));
                    *entry.0.entry(invocation.skill_id.clone()).or_default() += 1;
                    if invocation.occurred_at > entry.1 {
                        entry.1 = invocation.occurred_at;
                    }
                    added = added.saturating_add(1);
                }
                for (day, (counts, occurred_at)) in &by_day {
                    let occurred_at_str = occurred_at.format(&Rfc3339)?;
                    upsert_day_counts_tx(&tx, agent_id, day, counts, &occurred_at_str)?;
                }
                if added > 0 {
                    let digest_count: i64 =
                        count_digests.query_row(params![scan.source_key], |row| row.get(0))?;
                    if digest_count as usize > MAX_STORED_DIGESTS {
                        trim_digests
                            .execute(params![scan.source_key, MAX_STORED_DIGESTS as i64])?;
                    }
                }
                let existing_parsed: Option<u64> = select_parsed
                    .query_row(params![scan.source_key], |row| row.get::<_, i64>(0))
                    .optional()?
                    .map(|value| value.max(0) as u64);
                let should_advance =
                    !scan.append || existing_parsed.is_none_or(|prev| scan.parsed_bytes > prev);
                if should_advance {
                    upsert_source.execute(params![
                        scan.source_key,
                        agent_id,
                        scan.file_id,
                        scan.size as i64,
                        scan.modified_ns as i64,
                        scan.parsed_bytes as i64,
                        scan.append_guard,
                        scan.revision,
                        scanned_at
                    ])?;
                } else {
                    touch_revision.execute(params![scan.source_key, scan.revision, scanned_at])?;
                }
                results.push((added, duplicates));
            }
        }
        tx.commit()?;
        Ok(results)
    }

    pub(super) fn query_day_buckets(
        &self,
        agent_filter: Option<&str>,
        skill_filter: Option<&str>,
    ) -> Result<Vec<DayBucketRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT agent_id, skill_id, day, count
             FROM skill_usage_days
             WHERE (?1 IS NULL OR agent_id = ?1)
               AND (?2 IS NULL OR skill_id = ?2)",
        )?;
        let rows = stmt.query_map(params![agent_filter, skill_filter], |row| {
            Ok(DayBucketRow {
                agent_id: row.get(0)?,
                skill_id: row.get(1)?,
                date: row.get(2)?,
                count: row.get::<_, i64>(3)?.max(0) as u64,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    #[cfg(test)]
    pub(super) fn count_day_buckets(&self) -> Result<u64> {
        let count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM skill_usage_days", [], |row| {
                    row.get(0)
                })?;
        Ok(count.max(0) as u64)
    }
}

fn upsert_day_counts_tx(
    tx: &rusqlite::Transaction<'_>,
    agent_id: &str,
    day: &str,
    counts: &BTreeMap<String, u64>,
    occurred_at_str: &str,
) -> Result<u64> {
    let mut select_prev = tx.prepare_cached(
        "SELECT count FROM skill_usage_days WHERE day = ?1 AND agent_id = ?2 AND skill_id = ?3",
    )?;
    let mut upsert = tx.prepare_cached(
        "INSERT INTO skill_usage_days (day, agent_id, skill_id, count, last_used_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(day, agent_id, skill_id) DO UPDATE SET
             count = excluded.count,
             last_used_at = excluded.last_used_at",
    )?;
    let mut recorded = 0_u64;
    for (skill_id, count) in counts {
        let previous: u64 = select_prev
            .query_row(params![day, agent_id, skill_id], |row| row.get::<_, i64>(0))
            .optional()?
            .map(|value| value.max(0) as u64)
            .unwrap_or(0);
        let next = previous
            .checked_add(*count)
            .filter(|next| *next <= MAX_DAY_COUNT)
            .ok_or_else(|| anyhow!("skill usage counter overflow"))?;
        recorded = recorded
            .checked_add(*count)
            .ok_or_else(|| anyhow!("skill usage counter overflow"))?;
        upsert.execute(params![
            day,
            agent_id,
            skill_id,
            next as i64,
            occurred_at_str
        ])?;
    }
    Ok(recorded)
}
