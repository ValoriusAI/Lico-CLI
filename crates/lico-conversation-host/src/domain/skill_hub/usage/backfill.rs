//! Incremental backfill of skill invocation counts from local transcripts.
//!
//! The scanner reuses the conversation domain's adapter catalog and bounded
//! history discovery to locate the same native history files the conversation
//! views already read; it adds no new file globbing. Only line-oriented
//! append formats (`.jsonl`/`.ndjson`/`.log`) are scanned: each complete line
//! is parsed as JSON and skill calls are projected with the same matching
//! semantics as the live runtime drivers (the shared history profile).
//! Records without a parseable timestamp are skipped because the ledger
//! aggregates per UTC day.
//!
//! Idempotency: per-source watermarks (file identity, size, mtime, parsed
//! byte offset, O(1) boundary-anchor append guard, scanner revision) live in
//! `skill-usage.sqlite3` so unchanged files are free to skip and append-only
//! growth resumes without O(N^2) byte-0 re-hashing. Every counted invocation is
//! digested in `skill_usage_digests`, so a re-scan after a rewrite, truncation,
//! or forced refresh never double counts.
//!
//! Privacy posture matches the agent-usage token scanner: only aggregate
//! counts, sanitized skill ids, hashed source identities, and invocation
//! digests are stored. Paths, prompts, arguments, and tool output never
//! leave the transcript.

use super::ledger::{self, RecordSource};
use super::sqlite_store::{
    FileScanUpdate, InvocationUpdate, ScanSourceRecord, SkillUsageSqliteStore,
};
use crate::domain::conversation::history_discovery::{
    HistoryDiscoveryOptions, discover_history_files,
};
use crate::domain::conversation::source_catalog::{
    HistoryAdapter, adapter_for_agent, history_roots,
};
use crate::domain::skill_hub::{ClientStateStore, Result, Value, bool_param, json, string_param};
use anyhow::anyhow;
use lico_agent_adapter_sdk::skill_invocation_projection::project_history_skill_invocations;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::time::UNIX_EPOCH;
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

pub(super) const SCANNER_REVISION: &str = "skill-usage-backfill-v1";
const SCAN_SOURCE_KIND: &str = "skill-usage-scan-source";
const ANCHOR_PREFIX: &str = "anchor-v2:";
const ANCHOR_WINDOW_BYTES: u64 = 64 * 1024;
/// Changed files flushed to SQLite per transaction.
const SCAN_BATCH_FILES: usize = 128;
/// One transcript line never grows the read buffer past this bound; a longer
/// line is skipped as a record while byte accounting keeps the watermark exact.
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Agents whose local history the conversation domain can discover. Kept in
/// sync with `agent_usage::contract::SUPPORTED_AGENTS`.
const BACKFILL_AGENT_IDS: &[&str] = &[
    "antigravity",
    "claude-code",
    "codex",
    "copilot",
    "hermes",
    "kilo-code",
    "kimi-code",
    "openclaw",
    "opencode",
    "pi",
];

#[derive(Default)]
struct AgentScanStats {
    files_discovered: u64,
    files_scanned: u64,
    files_unchanged: u64,
    files_appended: u64,
    files_replaced: u64,
    files_failed: u64,
    invocations_found: u64,
    invocations_added: u64,
    invocations_duplicate: u64,
    records_without_timestamp: u64,
}

impl AgentScanStats {
    fn merge(&mut self, other: &Self) {
        self.files_discovered = self.files_discovered.saturating_add(other.files_discovered);
        self.files_scanned = self.files_scanned.saturating_add(other.files_scanned);
        self.files_unchanged = self.files_unchanged.saturating_add(other.files_unchanged);
        self.files_appended = self.files_appended.saturating_add(other.files_appended);
        self.files_replaced = self.files_replaced.saturating_add(other.files_replaced);
        self.files_failed = self.files_failed.saturating_add(other.files_failed);
        self.invocations_found = self
            .invocations_found
            .saturating_add(other.invocations_found);
        self.invocations_added = self
            .invocations_added
            .saturating_add(other.invocations_added);
        self.invocations_duplicate = self
            .invocations_duplicate
            .saturating_add(other.invocations_duplicate);
        self.records_without_timestamp = self
            .records_without_timestamp
            .saturating_add(other.records_without_timestamp);
    }

    fn to_json(&self, agent_id: &str) -> Value {
        json!({
            "agentId": agent_id,
            "filesDiscovered": self.files_discovered,
            "filesScanned": self.files_scanned,
            "filesUnchanged": self.files_unchanged,
            "filesAppended": self.files_appended,
            "filesReplaced": self.files_replaced,
            "filesFailed": self.files_failed,
            "invocationsFound": self.invocations_found,
            "invocationsAdded": self.invocations_added,
            "invocationsDuplicate": self.invocations_duplicate,
            "recordsWithoutTimestamp": self.records_without_timestamp
        })
    }
}

struct SourceMetadata {
    modified_ns: u64,
    size: u64,
    file_id: Option<String>,
}

struct Invocation {
    day: String,
    occurred_at: OffsetDateTime,
    skill_id: String,
    dedup_key: String,
}

struct ParsedFile {
    invocations: Vec<Invocation>,
    end_bytes: u64,
    records_without_timestamp: u64,
}

pub(super) fn scan(store: &ClientStateStore, params: &Value) -> Result<Value> {
    let agent_filter = string_param(params, &["agent", "agentId"], usize::MAX);
    let filter_adapter = agent_filter
        .as_deref()
        .map(|value| {
            adapter_for_agent(value).ok_or_else(|| {
                anyhow!("skill usage scan has no history adapter for agent '{value}'")
            })
        })
        .transpose()?;
    let force_refresh = bool_param(params, "forceRefresh") == Some(true);
    let mut db = SkillUsageSqliteStore::open(store)?;
    let mut agents = Vec::new();
    let mut totals = AgentScanStats::default();
    for agent_id in BACKFILL_AGENT_IDS {
        let Some(adapter) = adapter_for_agent(agent_id) else {
            continue;
        };
        if filter_adapter.is_some_and(|filter| filter != adapter) {
            continue;
        }
        let stats = scan_agent(&mut db, adapter, params, force_refresh)?;
        totals.merge(&stats);
        agents.push(stats.to_json(adapter.id()));
    }
    Ok(json!({
        "ok": true,
        "mode": "local-skill-usage",
        "operation": "history-backfill-scan",
        "scannerRevision": SCANNER_REVISION,
        "generatedAt": OffsetDateTime::now_utc().format(&Rfc3339)?,
        "agents": agents,
        "filesScanned": totals.files_scanned,
        "filesUnchanged": totals.files_unchanged,
        "invocationsFound": totals.invocations_found,
        "invocationsAdded": totals.invocations_added,
        "invocationsDuplicate": totals.invocations_duplicate,
        "watermark": {
            "collection": ledger::COLLECTION,
            "sourceKind": SCAN_SOURCE_KIND,
            "sourcesTracked": db.count_scan_sources()?
        },
        "collectionSource": RecordSource::Backfill.label(),
        "privacy": "aggregate-only"
    }))
}

fn scan_agent(
    db: &mut SkillUsageSqliteStore,
    adapter: HistoryAdapter,
    params: &Value,
    force_refresh: bool,
) -> Result<AgentScanStats> {
    let roots = history_roots(adapter, params);
    let discovery = discover_history_files(adapter, &roots, HistoryDiscoveryOptions::default());
    let mut stats = AgentScanStats {
        files_discovered: discovery.candidates.len() as u64,
        ..AgentScanStats::default()
    };
    let paths = discovery
        .candidates
        .into_iter()
        .map(|candidate| candidate.path)
        .collect::<BTreeSet<_>>();
    let states = db.load_scan_states_for_agent(adapter.id())?;
    let mut batch: Vec<FileScanUpdate> = Vec::new();
    for path in paths {
        if !is_append_format(&path) {
            continue;
        }
        let Some(metadata) = source_metadata(&path) else {
            continue;
        };
        let prior = states.get(&source_key(adapter.id(), &path));
        match scan_file_parse(adapter, &path, &metadata, prior, force_refresh, &mut stats) {
            Ok(Some(scan)) => {
                batch.push(scan);
                if batch.len() >= SCAN_BATCH_FILES
                    && flush_batch(db, adapter.id(), &mut batch, &mut stats).is_err()
                {
                    stats.files_failed = stats.files_failed.saturating_add(batch.len() as u64);
                    batch.clear();
                }
            }
            Ok(None) => {}
            Err(_) => {
                stats.files_failed = stats.files_failed.saturating_add(1);
            }
        }
    }
    if flush_batch(db, adapter.id(), &mut batch, &mut stats).is_err() {
        stats.files_failed = stats.files_failed.saturating_add(batch.len() as u64);
    }
    Ok(stats)
}

fn flush_batch(
    db: &mut SkillUsageSqliteStore,
    agent_id: &str,
    batch: &mut Vec<FileScanUpdate>,
    stats: &mut AgentScanStats,
) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let counts = db.apply_file_scans_batch(agent_id, batch)?;
    for (added, duplicates) in counts {
        stats.invocations_added = stats.invocations_added.saturating_add(added);
        stats.invocations_duplicate = stats.invocations_duplicate.saturating_add(duplicates);
    }
    batch.clear();
    Ok(())
}

/// Classify and parse one file without touching SQLite. Returns `None` for
/// unchanged files; the batch flush commits every returned update in one
/// SQLite transaction and deduplicates against `skill_usage_digests`.
fn scan_file_parse(
    adapter: HistoryAdapter,
    path: &Path,
    metadata: &SourceMetadata,
    prior: Option<&ScanSourceRecord>,
    force_refresh: bool,
    stats: &mut AgentScanStats,
) -> Result<Option<FileScanUpdate>> {
    let agent_id = adapter.id();
    let key = source_key(agent_id, path);
    let current_revision = prior.is_some_and(|state| state.revision == SCANNER_REVISION);
    let same_file =
        prior.is_some_and(|state| state.file_id.is_some() && state.file_id == metadata.file_id);
    if !force_refresh
        && current_revision
        && same_file
        && prior.is_some_and(|state| {
            state.size == metadata.size && state.modified_ns == metadata.modified_ns
        })
    {
        stats.files_unchanged = stats.files_unchanged.saturating_add(1);
        return Ok(None);
    }
    let append = !force_refresh
        && current_revision
        && same_file
        && prior.is_some_and(|state| {
            metadata.size > state.size
                && state.parsed_bytes <= state.size
                && append_guard_matches(path, state.parsed_bytes, &state.append_guard)
        });
    let start_offset = if append {
        prior.map(|state| state.parsed_bytes).unwrap_or(0)
    } else {
        0
    };
    let parsed = parse_file_range(path, start_offset)?;
    let guard = append_guard(path, parsed.end_bytes)?;
    stats.files_scanned = stats.files_scanned.saturating_add(1);
    stats.invocations_found = stats
        .invocations_found
        .saturating_add(parsed.invocations.len() as u64);
    stats.records_without_timestamp = stats
        .records_without_timestamp
        .saturating_add(parsed.records_without_timestamp);
    if append {
        stats.files_appended = stats.files_appended.saturating_add(1);
    } else {
        stats.files_replaced = stats.files_replaced.saturating_add(1);
    }
    let invocations = parsed
        .invocations
        .into_iter()
        .map(|invocation| {
            let digest =
                invocation_digest(agent_id, &key, &invocation.dedup_key, &invocation.skill_id);
            InvocationUpdate {
                day: invocation.day,
                occurred_at: invocation.occurred_at,
                skill_id: invocation.skill_id,
                digest,
            }
        })
        .collect();
    Ok(Some(FileScanUpdate {
        source_key: key,
        file_id: metadata.file_id.clone(),
        size: metadata.size,
        modified_ns: metadata.modified_ns,
        parsed_bytes: parsed.end_bytes,
        append_guard: guard,
        revision: SCANNER_REVISION.to_owned(),
        append,
        invocations,
    }))
}

fn parse_file_range(path: &Path, start_offset: u64) -> Result<ParsedFile> {
    let mut reader = BufReader::new(fs::File::open(path)?);
    reader.seek(SeekFrom::Start(start_offset))?;
    let mut parsed_bytes = start_offset;
    let mut invocations = Vec::new();
    let mut records_without_timestamp = 0_u64;
    loop {
        let line_start = parsed_bytes;
        let mut bytes = Vec::new();
        let read = reader.read_until(b'\n', &mut bytes)?;
        if read == 0 {
            break;
        }
        if bytes.last() != Some(&b'\n') && serde_json::from_slice::<Value>(&bytes).is_err() {
            // A valid final JSON record does not require a trailing newline.
            // Only an actually incomplete tail is left for the next append.
            parsed_bytes = line_start;
            break;
        }
        parsed_bytes = parsed_bytes.saturating_add(read as u64);
        while matches!(bytes.last(), Some(b'\n' | b'\r')) {
            bytes.pop();
        }
        if bytes.is_empty() || bytes.len() > MAX_LINE_BYTES {
            continue;
        }
        let Ok(record) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let events = project_history_skill_invocations(&record);
        if events.is_empty() {
            continue;
        }
        let Some(occurred_at) = record_timestamp(&record) else {
            records_without_timestamp = records_without_timestamp.saturating_add(1);
            continue;
        };
        let day = utc_day(&occurred_at)?;
        for (index, event) in events.iter().enumerate() {
            let Some(skill_id) = event.get("skillId").and_then(Value::as_str) else {
                continue;
            };
            if !ledger::is_sanitized_skill_id(skill_id) {
                continue;
            }
            let dedup_key = event
                .get("invocationIdDigest")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("offset:{line_start}:{index}"));
            invocations.push(Invocation {
                day: day.clone(),
                occurred_at,
                skill_id: skill_id.to_owned(),
                dedup_key,
            });
        }
    }
    Ok(ParsedFile {
        invocations,
        end_bytes: parsed_bytes,
        records_without_timestamp,
    })
}

fn record_timestamp(value: &Value) -> Option<OffsetDateTime> {
    for candidate in [
        value.get("timestamp"),
        value.get("time"),
        value.get("createdAt"),
        value.get("created_at"),
        value.get("date"),
        value.pointer("/data/timestamp"),
        value.pointer("/data/time"),
        value.pointer("/message/timestamp"),
        value.pointer("/message/time"),
        value.pointer("/payload/timestamp"),
        value.pointer("/payload/time"),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(text) = candidate
            .as_str()
            .map(str::trim)
            .filter(|text| !text.is_empty())
        {
            if let Ok(timestamp) = OffsetDateTime::parse(text, &Rfc3339) {
                return Some(timestamp.to_offset(UtcOffset::UTC));
            }
            if let Ok(epoch) = text.parse::<i64>() {
                return epoch_timestamp(epoch);
            }
        }
        if let Some(number) = candidate.as_i64() {
            return epoch_timestamp(number);
        }
        if let Some(number) = candidate
            .as_u64()
            .and_then(|value| i64::try_from(value).ok())
        {
            return epoch_timestamp(number);
        }
    }
    None
}

fn epoch_timestamp(value: i64) -> Option<OffsetDateTime> {
    if value <= 0 {
        return None;
    }
    let absolute = (value as i128).abs();
    let seconds = if absolute >= 100_000_000_000_000_000 {
        value / 1_000_000_000
    } else if absolute >= 100_000_000_000_000 {
        value / 1_000_000
    } else if absolute >= 100_000_000_000 {
        value / 1_000
    } else {
        value
    };
    OffsetDateTime::from_unix_timestamp(seconds).ok()
}

fn utc_day(value: &OffsetDateTime) -> Result<String> {
    let format = time::format_description::parse_borrowed::<2>("[year]-[month]-[day]")?;
    Ok(value.date().format(&format)?)
}

fn source_metadata(path: &Path) -> Option<SourceMetadata> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return None;
    }
    let modified_ns = metadata
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_nanos()
        .min(u64::MAX as u128) as u64;
    #[cfg(unix)]
    let file_id = Some(format!("{}:{}", metadata.dev(), metadata.ino()));
    #[cfg(windows)]
    let file_id =
        (metadata.creation_time() > 0).then(|| format!("windows:{}", metadata.creation_time()));
    #[cfg(not(any(unix, windows)))]
    let file_id = None;
    Some(SourceMetadata {
        modified_ns,
        size: metadata.len(),
        file_id,
    })
}

/// O(1) boundary-anchor hash: hashes the first 64 KiB and the last 64 KiB
/// before `guarded_bytes` (plus `guarded_bytes`), eliminating O(N^2) byte-0
/// full-file SHA-256 re-hashing on every append to large transcripts.
pub(super) fn append_guard(path: &Path, guarded_bytes: u64) -> Result<String> {
    let mut file = fs::File::open(path)?;
    if file.metadata()?.len() < guarded_bytes {
        return Err(anyhow!(
            "skill usage scan append guard exceeds source length"
        ));
    }
    let mut hasher = Sha256::new();
    hasher.update(b"lico.skill-usage-append-anchor-v2\0");
    hasher.update(guarded_bytes.to_le_bytes());

    let head_len = guarded_bytes.min(ANCHOR_WINDOW_BYTES) as usize;
    if head_len > 0 {
        let mut head = vec![0_u8; head_len];
        file.read_exact(&mut head)?;
        hasher.update(&head);
    }

    if guarded_bytes > ANCHOR_WINDOW_BYTES {
        let tail_start = guarded_bytes - ANCHOR_WINDOW_BYTES;
        file.seek(SeekFrom::Start(tail_start))?;
        let mut tail = vec![0_u8; ANCHOR_WINDOW_BYTES as usize];
        file.read_exact(&mut tail)?;
        hasher.update(b"\0tail\0");
        hasher.update(&tail);
    }

    Ok(format!("{ANCHOR_PREFIX}{:x}", hasher.finalize()))
}

fn append_guard_matches(path: &Path, guarded_bytes: u64, expected: &str) -> bool {
    expected.starts_with(ANCHOR_PREFIX)
        && append_guard(path, guarded_bytes)
            .map(|observed| observed == expected)
            .unwrap_or(false)
}

fn source_key(agent_id: &str, path: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"lico.skill-usage-scan-source-v1\0");
    hasher.update(agent_id.as_bytes());
    hasher.update(b"\n");
    hasher.update(path.to_string_lossy().as_bytes());
    format!("{:x}", hasher.finalize())
}

fn invocation_digest(agent_id: &str, source_key: &str, dedup_key: &str, skill_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"lico.skill-usage-backfill.v1\0");
    for part in [agent_id, source_key, dedup_key, skill_id] {
        hasher.update(part.as_bytes());
        hasher.update([0x1f_u8]);
    }
    format!("sha256:{:x}", hasher.finalize())
}

fn is_append_format(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str(),
        "jsonl" | "ndjson" | "log"
    )
}
