use super::*;
use lico_conversation::governance::{
    AuxiliaryReviewOutcome, RuleGovernor, RuntimeAction, RuntimeDirective, TrajectorySignal,
    TrajectorySignalKind as Kind, aor_now_ms,
};
use lico_project::{
    ObjectiveWorkspaceIndexer, StructuralIndexConfig, StructuralIndexQuery,
    WorkspaceStructureProvider,
};
use std::path::Path;

pub(super) fn scope(root: Option<&Path>, room: &str) -> String {
    root.map(orditela_sdk::layerfs::workspace_key_for)
        .unwrap_or_else(|| room.to_owned())
}

pub(super) fn advice(store: &ConversationStore, scope: &str, room: &str, agent: &str) -> String {
    match store
        .governance()
        .and_then(|gov| Ok(gov.take_advice(scope, &format!("{room}/{agent}"))?))
    {
        Ok(notes) => notes,
        Err(e) => {
            log::warn!("AOR advisory unavailable: {e}");
            String::new()
        }
    }
}

pub(super) enum Observation<'a> {
    Tool(&'a str),
    Created(&'a str),
    Idle(u64),
    Verification(&'a str),
    Fingerprint(&'a str),
}

impl checks::Check<'_> {
    pub(super) fn observe(
        &mut self,
        observation: Observation<'_>,
        seq: u64,
        state: &str,
    ) -> Result<Option<checks::Outcome>> {
        let (kind, subject, detail) = match observation {
            Observation::Tool(tool) => (Kind::ToolExecuted, Some(tool), json!({"tool":tool})),
            Observation::Created(artifact) => (
                Kind::ModuleOrSchemaCreated,
                Some(artifact),
                json!({"artifact_kind":artifact}),
            ),
            Observation::Idle(_) => (Kind::IdleSilence, None, json!({})),
            Observation::Verification(_) => (Kind::VerificationFailed, None, json!({})),
            Observation::Fingerprint(_) => (Kind::RepeatedFailureFingerprint, None, json!({})),
        };
        let scope = scope(self.repo, self.room);
        let signal = TrajectorySignal {
            workspace_scope: scope.clone(),
            session_key: self.run.into(),
            turn_seq: seq,
            kind,
            subject: subject.map(str::to_owned),
            fingerprint: match observation {
                Observation::Verification(fp) | Observation::Fingerprint(fp) => Some(fp.into()),
                _ => None,
            },
            idle_ms: if let Observation::Idle(ms) = observation {
                Some(ms)
            } else {
                None
            },
            detail,
            ts_ms: aor_now_ms(),
        };
        let gov = self.store.governance()?;
        let directives = match gov.observe_trajectory(&signal) {
            Ok(actions) => actions,
            Err(e) => {
                log::warn!("AOR observation failed: {e}");
                return Ok(None);
            }
        };
        for directive in directives {
            match &directive.action {
                RuntimeAction::EmitAdvisory { template } => {
                    if let Err(e) = gov.queue_advice(
                        &scope,
                        &format!("{}/{}", self.room, self.agent),
                        &directive.rule_id,
                        template,
                    ) {
                        log::warn!("AOR advisory failed: {e}");
                    }
                }
                RuntimeAction::RequestAuxiliaryReview { .. } => {
                    if let Err(e) = self.review(&scope, directive) {
                        log::warn!("AOR review unavailable: {e}");
                    }
                }
                RuntimeAction::EscalateHumanDecision { summary } => {
                    self.transition(state, "reviewing")?;
                    let reason = format!(
                        "[AOR] {}: {}",
                        directive.rule_id,
                        summary.chars().take(500).collect::<String>()
                    );
                    return self.suspend(&reason).map(Some);
                }
            }
        }
        Ok(None)
    }

    fn review(&self, scope: &str, directive: RuntimeDirective) -> Result<()> {
        let RuntimeAction::RequestAuxiliaryReview {
            focus,
            include_trajectory_tail,
            include_structural_index,
        } = directive.action
        else {
            return Ok(());
        };
        let reviewer = routing::Route::reviewer(self.agent)?;
        let id = reviewer.receipt.resolved_agent;
        let store = self.store.clone();
        let room = self.room.to_owned();
        let recipient = format!("{room}/{}", self.agent);
        let scope = scope.to_owned();
        let run = self.run.to_owned();
        let root = self.repo.map(Path::to_owned);
        let paths = self.paths.to_owned();
        let runtime = self.runtime.cloned();
        let job = move || -> Result<()> {
            let mut prompt = format!(
                "{READ_ONLY_BOUNDARY}\nReview for duplicate implementation or route drift. Focus: {focus}\nReturn VERDICT: PASS or VERDICT: ISSUE followed by concise guidance."
            );
            if include_trajectory_tail {
                for signal in directive.trajectory_tail {
                    prompt.push_str(&format!(
                        "\nTurn {} {:?} {}",
                        signal.turn_seq,
                        signal.kind,
                        signal
                            .subject
                            .as_deref()
                            .or(signal.fingerprint.as_deref())
                            .unwrap_or_default()
                    ));
                }
            }
            if include_structural_index && let Some(dir) = root.as_deref() {
                let index = ObjectiveWorkspaceIndexer::new(
                    StructuralIndexConfig::load_from_data_root(store.portable_root()),
                );
                if let Some(block) = index.render_state_card_block(&StructuralIndexQuery {
                    workspace_root: dir,
                    scope: &paths,
                }) {
                    prompt.push('\n');
                    prompt.push_str(&block);
                }
            }
            let mut params = json!({"agent":id,"agentId":id,"model":reviewer.receipt.resolved_model,
                "conversationId":room,"prismRunId":format!("{run}:aux:{}",directive.rule_id),
                "text":prompt,"readOnly":true,"permissionMode":"plan","approvalPolicy":"never","sandbox":"read-only"});
            if let Some(root) = root {
                params["cwd"] = json!(root);
                params["workingDirectory"] = json!(root);
            }
            let reply = match runtime {
                Some(rt) => rt.send(&params)?,
                None => crate::agent_port::send(&params)?,
            };
            ensure!(reply["ok"] == true, "prism_review_failed");
            let text = reply["output"]
                .as_str()
                .or_else(|| reply["reply"].as_str())
                .unwrap_or_default()
                .trim();
            let outcome = if text == "VERDICT: PASS" {
                AuxiliaryReviewOutcome::DismissedFalsePositive
            } else if let Some(note) = text.strip_prefix("VERDICT: ISSUE") {
                AuxiliaryReviewOutcome::ConfirmedIssue {
                    guidance: Some(note.trim().chars().take(400).collect()),
                }
            } else {
                return Err(anyhow!("prism_review_failed"));
            };
            let gov = store.governance()?;
            if let Some(action) = RuleGovernor::new(gov.aor_store().as_ref())
                .record_auxiliary_review(&scope, &run, &directive.rule_id, outcome)?
                && let RuntimeAction::EmitAdvisory { template } = action.action
            {
                gov.queue_advice(&scope, &recipient, &directive.rule_id, &template)?;
            }
            Ok(())
        };
        let work: PrismJob = Box::new(move || {
            if let Err(e) = job() {
                log::warn!("AOR auxiliary review failed: {e}")
            }
        });
        if let Some(rt) = self.runtime {
            rt.submit(work)
        } else {
            std::thread::Builder::new()
                .name("prism-review".into())
                .spawn(work)?;
            Ok(())
        }
    }
}
