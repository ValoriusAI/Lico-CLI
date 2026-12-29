//! Daily skill-usage ledger shared by two record sources.
//!
//! - Runtime live events ([`RecordSource::Runtime`]) require an approved agent
//!   pairing and accept only sanitized identifiers reported by that local
//!   agent.
//! - History backfill ([`RecordSource::Backfill`]) accepts any locally
//!   discovered agent and any well-formed sanitized skill id: the backfill
//!   scanner projects only aggregate counts from local transcripts, the same
//!   privacy posture as the agent-usage token scanner.

use super::sqlite_store::SkillUsageSqliteStore;
use crate::domain::skill_hub::{ClientStateStore, Result, Value, is_agent_approved, json};
use anyhow::ensure;
use std::collections::BTreeMap;
use time::OffsetDateTime;

pub(super) const COLLECTION: &str = "skill-usage";
const MAX_SKILL_ID_BYTES: usize = 128;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum RecordSource {
    Runtime,
    Backfill,
}

impl RecordSource {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Runtime => "runtime-skill-invocation-events",
            Self::Backfill => "history-backfill-scan",
        }
    }
}

pub(super) fn record_counts(
    store: &ClientStateStore,
    agent_id: &str,
    counts: BTreeMap<String, u64>,
    occurred_at: OffsetDateTime,
    source: RecordSource,
) -> Result<Value> {
    if counts.is_empty() {
        return Ok(receipt(agent_id, 0, source));
    }
    let selected = match source {
        RecordSource::Runtime => {
            ensure!(
                is_agent_approved(store, agent_id)?,
                "runtime skill usage requires an approved agent pairing"
            );
            counts
                .into_iter()
                .filter(|(skill_id, _)| is_sanitized_skill_id(skill_id))
                .collect::<BTreeMap<_, _>>()
        }
        RecordSource::Backfill => counts
            .into_iter()
            .filter(|(skill_id, _)| is_sanitized_skill_id(skill_id))
            .collect::<BTreeMap<_, _>>(),
    };
    if selected.is_empty() {
        return Ok(receipt(agent_id, 0, source));
    }

    let day = format_date(occurred_at)?;
    let mut db = SkillUsageSqliteStore::open(store)?;
    let recorded = db.upsert_day_counts(agent_id, &day, &selected, occurred_at)?;
    Ok(receipt(agent_id, recorded, source))
}

pub(super) fn is_sanitized_skill_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SKILL_ID_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn receipt(agent_id: &str, recorded: u64, source: RecordSource) -> Value {
    json!({
        "ok": true,
        "status": if recorded == 0 { "no_local_invocations" } else { "recorded" },
        "agentId": agent_id,
        "recordedCount": recorded,
        "source": source.label(),
        "privacy": "aggregate-only"
    })
}

fn format_date(value: OffsetDateTime) -> Result<String> {
    let format = time::format_description::parse_borrowed::<2>("[year]-[month]-[day]")?;
    Ok(value.date().format(&format)?)
}
