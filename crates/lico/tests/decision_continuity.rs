use anyhow::Result;
use lico_conversation::store::{DecisionOption, DecisionRequest};
use lico_conversation_host::domain::client_conversation::{
    ConversationService, ConversationStore, Principal, PrincipalKind, PrismActor, PrismAdmission,
    PrismJob, PrismRuntime, PrismSessionPolicy,
};
use serde_json::json;
use std::sync::{Arc, mpsc};

struct WakeObserver(mpsc::Sender<(String, String)>);

impl PrismRuntime for WakeObserver {
    fn submit(&self, _job: PrismJob) -> Result<()> {
        anyhow::bail!("unexpected specialist launch")
    }

    fn kick(&self, room: &str, assistant: &str) {
        self.0
            .send((room.to_owned(), assistant.to_owned()))
            .unwrap();
    }
}

#[test]
fn offline_review_resumes_one_turn_on_the_imported_native_thread() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = ConversationStore::open(temp.path())?;
    store.ensure_continuity_migrated()?;
    let room = store.ensure_default_local_group()?.id;
    let import = |store: &ConversationStore, model, permission| {
        store.record_prism_external_caller(
            &room,
            Some(("codex", "Codex")),
            Some("external-thread"),
            None,
            None,
            model,
            None,
            permission,
            true,
        )
    };
    let first = import(&store, Some("fixture-model"), Some("autonomous"))?;
    let assistant = first["membershipId"].as_str().unwrap();
    drop(store);
    let store = ConversationStore::open(temp.path())?;
    assert_eq!(import(&store, None, None)?, first);
    assert_eq!(store.native_session_references(&room)?.len(), 1);
    assert!(
        store
            .claim_next_pending_direct_turn(&room, assistant)?
            .is_none()
    );

    let run = store
        .admit_prism_run(&PrismAdmission {
            room: &room,
            actor: &PrismActor::Owner,
            principal: Principal {
                id: "agent:worker".into(),
                kind: PrincipalKind::Agent,
                display_name: "Worker".into(),
                agent_id: Some("worker".into()),
                created_at_unix_ms: 1,
            },
            request_id: None,
            request_hash: "review",
            mode: "async",
            dry_run: false,
            posture: "speech",
            group_id: None,
            depends_on: &[],
            source_ids: &[],
            thread_root_event_id: None,
            handoff: None,
            budget: 1,
            session_policy: PrismSessionPolicy::Isolated,
            lineage_digest: "review",
            notice: json!({}),
            invitation: None,
            contract: json!({}),
            capabilities: json!({}),
        })?
        .receipt;
    assert!(store.transition_prism(&run.run_id, "queued", "running")?);
    assert!(store.transition_prism(&run.run_id, "running", "reviewing")?);
    let (event, task) = store.request_decision(
        &room,
        Some(&run.seat_id),
        &DecisionRequest {
            task_id: "review-card".into(),
            question: "Accept?".into(),
            impact_scope: None,
            options: vec![DecisionOption {
                id: "accept".into(),
                label: "Accept".into(),
                recommended: false,
                impact: None,
                rationale: None,
            }],
        },
    )?;
    assert_eq!(json!(task.phase), "suspended");
    store.suspend_prism_review(&run.run_id, "review-card", &event.id, None)?;
    drop(store);

    // No listener or client remains attached to the original request.
    let (tx, rx) = mpsc::channel();
    let service =
        ConversationService::open(temp.path())?.with_prism_runtime(Arc::new(WakeObserver(tx)));
    let response = json!({"action":"decision.resolve","conversationId":room,
        "taskId":"review-card","choice":"accept"});
    let answered = service.execute(response.clone())?;
    assert_eq!(answered["task"]["phase"], "pending");
    assert_eq!(
        service.execute(response)?["event"]["id"],
        answered["event"]["id"]
    );
    assert_eq!(rx.try_recv()?, (room.clone(), assistant.to_owned()));
    assert!(rx.try_recv().is_err());
    drop(service);

    let store = ConversationStore::open(temp.path())?;
    assert_eq!(
        store.reconcile_prism_wakes()?,
        vec![(room.clone(), assistant.to_owned())]
    );
    let context = store
        .claim_next_pending_direct_turn(&room, assistant)?
        .unwrap();
    assert_eq!(context.agent_id, "codex");
    assert_eq!(
        context.runtime_session_id.as_deref(),
        Some("external-thread")
    );
    assert_eq!(context.preferred_model.as_deref(), Some("fixture-model"));
    assert_eq!(
        context.preferred_permission_mode.as_deref(),
        Some("autonomous")
    );
    let turn = context.turn;
    let notice = store.prism_wake_notice(&turn.id)?.unwrap();
    assert_eq!(notice["runId"], run.run_id);
    assert_eq!(notice["state"], "completed");
    assert_ne!(notice["eventId"], event.id);
    store.prepare_runtime_dispatch(
        "codex",
        "external-thread",
        "resume",
        Some(&room),
        Some(assistant),
        Some(&turn.source_event_id),
        Some(&turn.id),
    )?;
    assert!(store.accept_prism_wake(&turn.id)?);
    drop(store);
    let reopened = ConversationStore::open(temp.path())?;
    assert!(reopened.reconcile_prism_wakes()?.is_empty());
    assert!(
        reopened
            .claim_next_pending_direct_turn(&room, assistant)?
            .is_none()
    );
    Ok(())
}

#[test]
fn incompatible_projection_queue_is_preserved_and_rebuilt_from_facts() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = ConversationStore::open(temp.path())?;
    let room = store.ensure_default_local_group()?.id;
    store.write_room_blackboard(&room, "original", None, None)?;
    let path = store.db_path().to_owned();
    drop(store);
    let db = rusqlite::Connection::open(&path)?;
    db.execute_batch(
        "DROP TABLE conversation_projections;
        CREATE TABLE conversation_projections(old_format TEXT);
        INSERT INTO conversation_projections VALUES('original job');",
    )?;
    drop(db);
    let service = ConversationService::open(temp.path())?;
    let store = service.store();
    assert_eq!(store.room_blackboard(&room)?.content, "original");
    store.write_room_blackboard(&room, "updated", None, None)?;
    store.prepare_runtime_dispatch("codex", "new-thread", "hello", None, None, None, None)?;
    let db = rusqlite::Connection::open(path)?;
    let quarantine: String = db.query_row(
        "SELECT name FROM sqlite_master WHERE type='table'
        AND name GLOB 'projection_quarantine_*'",
        [],
        |row| row.get(0),
    )?;
    let saved: String =
        db.query_row(&format!("SELECT old_format FROM {quarantine}"), [], |row| {
            row.get(0)
        })?;
    assert_eq!(saved, "original job");
    Ok(())
}

#[test]
fn broken_schema_mirror_is_quarantined_and_unavailable_projections_are_retried() -> Result<()> {
    use std::fs;
    let temp = tempfile::tempdir()?;
    let dir = lico_conversation::store::conversation_store_root(temp.path());
    fs::create_dir_all(&dir)?;
    let mirror = dir.join("schemas.json");
    fs::write(&mirror, b"{invalid")?;
    let store = ConversationStore::open(temp.path())?;
    let room = store.ensure_default_local_group()?.id;
    drop(store);
    let saved = fs::read_dir(&dir)?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .find(|entry| {
            entry
                .path()
                .extension()
                .is_some_and(|ext| ext == "quarantine")
        })
        .unwrap();
    assert_eq!(fs::read(saved.path())?, b"{invalid");
    fs::rename(&mirror, dir.join("valid-mirror"))?;
    fs::create_dir(&mirror)?;
    let service = ConversationService::open(temp.path())?;
    service
        .store()
        .write_room_blackboard(&room, "queued", None, None)?;
    drop(service);
    fs::remove_dir(&mirror)?;
    let recovered = ConversationStore::open(temp.path())?;
    let snapshot = recovered.telostate_document(&room, "blackboard")?.unwrap();
    assert_eq!(snapshot.snapshot["content"], "queued");
    Ok(())
}
