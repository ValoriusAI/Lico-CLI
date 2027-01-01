use super::{GovernanceHub, SqliteAorStore};
use aor::{
    Result, RuleGovernor, RuleStorage, RuntimeDirective, RuntimeRuleRecord, RuntimeRuleSet,
    SessionStrikeState, TrajectorySignal, WorkspacePrior,
};
use rusqlite::{Connection, TransactionBehavior, params};
use serde::de::DeserializeOwned;
use std::{fs, io};

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS pending_advice (
    workspace_scope TEXT NOT NULL, recipient TEXT NOT NULL, rule_id TEXT NOT NULL,
    note TEXT NOT NULL, PRIMARY KEY(workspace_scope,recipient,rule_id));
CREATE TABLE IF NOT EXISTS runtime_rules (
    workspace_scope TEXT NOT NULL, rule_id TEXT NOT NULL, record TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(workspace_scope,rule_id));
CREATE TABLE IF NOT EXISTS workspace_priors (
    workspace_scope TEXT NOT NULL, key TEXT NOT NULL, record TEXT NOT NULL,
    PRIMARY KEY(workspace_scope,key));
CREATE TABLE IF NOT EXISTS evolution_strikes (
    workspace_scope TEXT NOT NULL, session_key TEXT NOT NULL, rule_scope TEXT NOT NULL,
    rule_id TEXT NOT NULL, record TEXT NOT NULL,
    PRIMARY KEY(workspace_scope,session_key,rule_scope,rule_id));
CREATE INDEX IF NOT EXISTS strikes_by_rule ON evolution_strikes(rule_scope,rule_id);
CREATE TABLE IF NOT EXISTS trajectory_signals (
    id INTEGER PRIMARY KEY, workspace_scope TEXT NOT NULL, session_key TEXT NOT NULL,
    ts_ms INTEGER NOT NULL, record TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS signals_by_session ON trajectory_signals(workspace_scope,session_key,id);
";

fn error(e: impl std::fmt::Display) -> aor::Error {
    aor::Error::msg(format!("aor_rule_storage: {e}"))
}

struct Rows<'a>(&'a Connection);
impl Rows<'_> {
    fn read<T: DeserializeOwned>(
        &self,
        query: &str,
        args: impl rusqlite::Params,
    ) -> Result<Vec<T>> {
        self.0
            .prepare_cached(query)
            .map_err(error)?
            .query_map(args, |row| row.get::<_, String>(0))
            .map_err(error)?
            .map(|raw| serde_json::from_str(&raw.map_err(error)?).map_err(error))
            .collect()
    }

    fn write(&self, query: &str, args: impl rusqlite::Params) -> Result<()> {
        self.0.execute(query, args).map_err(error)?;
        Ok(())
    }
}

impl RuleStorage for Rows<'_> {
    fn rules(&self, scope: Option<&str>) -> Result<Vec<RuntimeRuleRecord>> {
        // Reload must see retired rules even after removal and re-addition.
        self.read(
            "SELECT record FROM runtime_rules WHERE ?1 IS NULL OR
            (enabled AND workspace_scope IN ('',?1)) ORDER BY workspace_scope,rule_id",
            [scope],
        )
    }
    fn put_rule(&mut self, r: &RuntimeRuleRecord) -> Result<()> {
        self.write(
            "INSERT INTO runtime_rules(workspace_scope,rule_id,record) VALUES(?,?,?)
          ON CONFLICT(workspace_scope,rule_id) DO UPDATE SET record=excluded.record",
            params![
                r.spec.scope(),
                r.spec.id,
                serde_json::to_string(r).map_err(error)?
            ],
        )
    }
    fn strikes(&self, scope: &str, session: &str) -> Result<Vec<SessionStrikeState>> {
        self.read(
            "SELECT record FROM evolution_strikes WHERE workspace_scope=? AND session_key=?
            ORDER BY rule_scope,rule_id",
            [scope, session],
        )
    }
    fn put_strikes(&mut self, s: &SessionStrikeState) -> Result<()> {
        self.write(
            "INSERT INTO evolution_strikes(workspace_scope,session_key,rule_scope,rule_id,record)
            VALUES(?,?,?,?,?) ON CONFLICT(workspace_scope,session_key,rule_scope,rule_id)
            DO UPDATE SET record=excluded.record",
            params![
                s.workspace_scope,
                s.session_key,
                s.rule_scope,
                s.rule_id,
                serde_json::to_string(s).map_err(error)?
            ],
        )
    }
    fn clear_strikes(&mut self, scope: &str, id: &str) -> Result<()> {
        self.write(
            "DELETE FROM evolution_strikes WHERE rule_scope=? AND rule_id=?",
            [scope, id],
        )
    }
    fn append_signal(&mut self, s: &TrajectorySignal) -> Result<()> {
        self.write("INSERT INTO trajectory_signals(workspace_scope,session_key,ts_ms,record) VALUES(?,?,?,?)",
            params![s.workspace_scope,s.session_key,s.ts_ms,serde_json::to_string(s).map_err(error)?])
    }
    fn trajectory_tail(
        &self,
        scope: &str,
        session: &str,
        limit: usize,
    ) -> Result<Vec<TrajectorySignal>> {
        let mut signals = self.read(
            "SELECT record FROM trajectory_signals WHERE workspace_scope=? AND session_key=?
            ORDER BY id DESC LIMIT ?",
            params![scope, session, i64::try_from(limit).map_err(error)?],
        )?;
        signals.reverse();
        Ok(signals)
    }
    fn priors(&self, scope: Option<&str>) -> Result<Vec<WorkspacePrior>> {
        self.read("SELECT record FROM workspace_priors WHERE ?1 IS NULL OR workspace_scope=?1 ORDER BY workspace_scope,key",[scope])
    }
    fn put_prior(&mut self, p: &WorkspacePrior) -> Result<()> {
        self.write(
            "INSERT INTO workspace_priors(workspace_scope,key,record) VALUES(?,?,?)
            ON CONFLICT(workspace_scope,key) DO UPDATE SET record=excluded.record",
            params![
                p.workspace_scope,
                p.key,
                serde_json::to_string(p).map_err(error)?
            ],
        )
    }
}

impl SqliteAorStore {
    pub(super) fn transact(&self, op: aor::RuleOperation<'_>) -> Result<()> {
        let mut db = self.conn.lock().map_err(error)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(error)?;
        op(&mut Rows(&tx))?;
        tx.commit().map_err(error)
    }
}

const DEFAULT_RULES: &str = r#"[{"id":"verification","title":"Verification failure",
    "signal":"verification_failed","action":{"kind":"emit_advisory",
    "template":"Check the failed invariant and change the repair approach before retrying."},
    "threshold":{"cooldown_turns":3}}]"#;

impl GovernanceHub {
    fn rule_source(&self) -> Result<String> {
        if let Some(root) = &self.root_dir {
            for name in ["runtime-rules.json", "runtime-rules.toml"] {
                match fs::read_to_string(root.join(name)) {
                    Ok(input) => return Ok(input),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(error(e)),
                }
            }
        }
        Ok(DEFAULT_RULES.into())
    }

    fn reload_rules(&self, governor: &RuleGovernor<'_>) -> Result<()> {
        let source = self.rule_source()?;
        let mut previous = self.rule_source.lock().map_err(error)?;
        if previous.as_ref() == Some(&source) {
            return Ok(());
        }
        let set = RuntimeRuleSet::parse_str(&source)?;
        governor.load_rules_str(&source, false)?;
        let mut db = self.aor_store.conn.lock().map_err(error)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(error)?;
        tx.execute("UPDATE runtime_rules SET enabled=0", [])
            .map_err(error)?;
        for rule in set.rules {
            tx.execute(
                "UPDATE runtime_rules SET enabled=1 WHERE workspace_scope=? AND rule_id=?",
                [rule.scope(), &rule.id],
            )
            .map_err(error)?;
        }
        tx.commit().map_err(error)?;
        *previous = Some(source);
        Ok(())
    }

    pub fn observe_trajectory(&self, signal: &TrajectorySignal) -> Result<Vec<RuntimeDirective>> {
        let governor = RuleGovernor::new(self.aor_store.as_ref());
        if let Err(e) = self.reload_rules(&governor) {
            log::warn!("Keeping last valid AOR rules: {e}");
        }
        governor.observe_signal(signal)
    }

    pub fn record_human_override(&self, scope: &str, id: &str) -> Result<()> {
        let governor = RuleGovernor::new(self.aor_store.as_ref());
        self.reload_rules(&governor)?;
        governor.record_human_override(scope, id)
    }
}

// Advice arrives at settlement, or asynchronously after review. Deliver it
// once to the next repair or workcard for this room, workspace and agent.
impl GovernanceHub {
    pub fn queue_advice(&self, scope: &str, recipient: &str, rule: &str, text: &str) -> Result<()> {
        let db = self.aor_store.conn.lock().map_err(error)?;
        db.execute(
            "INSERT INTO pending_advice VALUES(?,?,?,?)
            ON CONFLICT(workspace_scope,recipient,rule_id) DO UPDATE SET note=excluded.note",
            params![
                scope,
                recipient,
                rule,
                text.chars().take(400).collect::<String>()
            ],
        )
        .map_err(error)?;
        Ok(())
    }

    pub fn take_advice(&self, scope: &str, recipient: &str) -> Result<String> {
        self.reload_rules(&RuleGovernor::new(self.aor_store.as_ref()))?;
        let mut db = self.aor_store.conn.lock().map_err(error)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(error)?;
        let rules = Rows(&tx).rules(Some(scope))?;
        let mut notes = String::new();
        let mut stmt=tx.prepare("DELETE FROM pending_advice WHERE workspace_scope=? AND recipient=? RETURNING rule_id,note").map_err(error)?;
        let mut rows = stmt.query([scope, recipient]).map_err(error)?;
        while let Some(row) = rows.next().map_err(error)? {
            let id: String = row.get(0).map_err(error)?;
            if rules
                .iter()
                .any(|r| r.spec.id == id && r.lifecycle.is_active_for_eval())
            {
                let note: String = row.get(1).map_err(error)?;
                notes.push_str(&format!("[AOR Advisory] {id}: {note}\n"));
            }
        }
        drop(rows);
        drop(stmt);
        tx.commit().map_err(error)?;
        Ok(notes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aor::{RuleLifecycle, RuntimeAction, TrajectorySignalKind};
    #[test]
    fn reload_and_single_override_persist_outside_git() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join(".git"))?;
        assert!(GovernanceHub::open_for_portable_root(&repo).is_err());
        let root = tmp.path().join("state");
        let gov = GovernanceHub::open_for_portable_root(&root)?;
        let rules = root.join("client-state/governance/runtime-rules.json");
        let mut signal = TrajectorySignal {
            workspace_scope: repo.display().to_string(),
            session_key: "s".into(),
            turn_seq: 0,
            kind: TrajectorySignalKind::ToolExecuted,
            subject: Some("cargo".into()),
            fingerprint: None,
            idle_ms: None,
            detail: serde_json::json!({}),
            ts_ms: aor::now_ms(),
        };
        assert!(gov.observe_trajectory(&signal)?.is_empty());
        fs::write(
            &rules,
            r#"[{"id":"test","title":"Review","signal":"tool_executed","action":{"kind":"emit_advisory","template":"check {{subject}}"}}]"#,
        )?;
        assert!(
            matches!(&gov.observe_trajectory(&signal)?[0].action,RuntimeAction::EmitAdvisory{template} if template=="check cargo")
        );
        gov.record_human_override("", "test")?;
        drop(gov);
        let gov = GovernanceHub::open_for_portable_root(&root)?;
        assert!(gov.observe_trajectory(&signal)?.is_empty());
        assert_eq!(
            RuleGovernor::new(gov.aor_store.as_ref()).list_rules(Some(""))?[0].lifecycle,
            RuleLifecycle::Retired
        );
        fs::remove_file(&rules)?;
        fs::write(
            rules.with_extension("toml"),
            r#"
            [[rules]]
            id="idle"
            title="Idle"
            signal="idle_silence"
            [rules.action]
            kind="escalate_human_decision"
            summary="Review?"
        "#,
        )?;
        signal.kind = TrajectorySignalKind::IdleSilence;
        signal.idle_ms = Some(100);
        assert!(matches!(
            gov.observe_trajectory(&signal)?[0].action,
            RuntimeAction::EmitAdvisory { .. }
        ));
        signal.turn_seq += 1;
        assert!(matches!(
            gov.observe_trajectory(&signal)?[0].action,
            RuntimeAction::RequestAuxiliaryReview { .. }
        ));
        signal.turn_seq += 1;
        assert!(matches!(
            gov.observe_trajectory(&signal)?[0].action,
            RuntimeAction::EscalateHumanDecision { .. }
        ));
        assert_eq!(fs::read_dir(repo)?.count(), 1);
        Ok(())
    }
}
