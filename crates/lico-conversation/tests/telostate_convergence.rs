//! Integration tests proving `lico-conversation` converges onto `Telostate`'s
//! 5 Dialogue Runtime Primitives + `<Origin S0, Working St, Telos S*>` triad
//! custody under `<portable_root>/stores/telostate/` with zero `v21` dirs.

use lico_conversation::store::{
    ConversationStore, DOC_BLACKBOARD, DOC_ROSTER, DecisionOption, DecisionRequest, HandoffCard,
    NewEventPart, WriteScopeClaim, canonical_database_path, conversation_store_root,
};
use lico_conversation::{EventKind, EventPartKind, MembershipAccess, Principal, PrincipalKind};
use serde_json::json;
use telostate::dialogue::{ListEntriesRequest, TaskPhase};

fn human_owner() -> Principal {
    Principal {
        id: "human:local".to_owned(),
        kind: PrincipalKind::Human,
        display_name: "Local User".to_owned(),
        agent_id: None,
        created_at_unix_ms: 1,
    }
}

fn agent_member(agent_id: &str) -> Principal {
    Principal {
        id: format!("agent:{agent_id}"),
        kind: PrincipalKind::Agent,
        display_name: agent_id.to_owned(),
        agent_id: Some(agent_id.to_owned()),
        created_at_unix_ms: 1,
    }
}

#[test]
fn telostate_root_converges_dialogue_entries_blobs_submissions_tasks_and_documents() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();

    let store = ConversationStore::open(root).unwrap();
    let store_root = conversation_store_root(root);
    assert_eq!(store_root, root.join("stores/telostate"));
    assert_eq!(
        canonical_database_path(root),
        root.join("stores/telostate/telostate.sqlite3")
    );
    assert!(store_root.join("telostate.sqlite3").is_file());
    assert!(store_root.join("entries").is_dir());
    assert!(store_root.join("blobs").is_dir());
    assert!(
        !root.join("stores/conversation").exists(),
        "legacy versioned conversation store directory must never be created"
    );

    // 1. Primitive 1 (Dialogue) + Primitive 5 (Document: roster)
    let room = store
        .create_conversation_with_members(
            "Telostate Room",
            human_owner(),
            &[(agent_member("codex"), MembershipAccess::Member)],
        )
        .unwrap();
    let owner_mem = room
        .memberships
        .iter()
        .find(|m| m.principal.kind == PrincipalKind::Human)
        .unwrap()
        .id
        .clone();

    let dialogue = store
        .with_telostate(|ts| Ok(ts.get_dialogue(&room.id)?))
        .unwrap();
    assert_eq!(dialogue.title, "Telostate Room");
    let roster_doc = store.telostate_document(&room.id, DOC_ROSTER).unwrap();
    assert!(roster_doc.is_some());

    // 2. Primitive 2 (Entry + BLAKE3 CAS blobs > 16 KiB) + Primitive 3 (Submission)
    let oversized_output = "LOG-LINE-0123456789\n".repeat(1200); // > 24 KiB
    assert!(oversized_output.len() > telostate::dialogue::INLINE_PAYLOAD_LIMIT);
    let outcome = store
        .append_event_once(
            &room.id,
            Some(&owner_mem),
            EventKind::Message,
            &[NewEventPart {
                id: String::new(),
                kind: EventPartKind::Text,
                content: oversized_output.clone(),
            }],
            None,
            None,
            true,
            "idem-key-1",
        )
        .unwrap();
    assert!(matches!(
        outcome,
        lico_conversation::store::EventAppendOutcome::Appended(_)
    ));

    let entries = store
        .with_telostate(|ts| {
            Ok(ts.list_entries(ListEntriesRequest {
                dialogue_id: room.id.clone(),
                ..Default::default()
            })?)
        })
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].blobs.len(),
        1,
        "oversized payload must offload into BLAKE3 CAS blobs/"
    );
    let digest = &entries[0].blobs[0].digest;
    let fetched = store.get_artifact_blob(&format!("blob:{digest}")).unwrap();
    assert_eq!(fetched, oversized_output.as_bytes());

    // 3. Primitive 5 (Document: blackboard) + Law 2 (Concise Wake Context)
    store
        .write_room_blackboard(&room.id, "Consensus: use Telostate primitives", None, None)
        .unwrap();
    let bb_doc = store.telostate_document(&room.id, DOC_BLACKBOARD).unwrap();
    assert!(bb_doc.is_some());
    let wake_ctx = store
        .compose_agent_wake_context(&room.id, None, 10)
        .unwrap();
    assert_eq!(
        wake_ctx.blackboard.as_ref().unwrap().content,
        "Consensus: use Telostate primitives"
    );
    assert_eq!(wake_ctx.recent_entries.len(), 1);
    assert_eq!(
        wake_ctx.recent_entries[0].blob_handles,
        vec![format!("blob:{digest}")]
    );

    // 4. Law 3 (4-field structured handoff + write-scope collision guard)
    let claim_a = WriteScopeClaim {
        task_id: "task-a".to_owned(),
        owner: "agent:codex".to_owned(),
        scope: vec!["crates/lico-mcp".to_owned()],
        deliverable: "Add 3 minimal MCP tools".to_owned(),
        parent_id: None,
        claimed_at_ms: 100,
    };
    let collisions_a = store.claim_write_scope(&room.id, claim_a, true).unwrap();
    assert!(collisions_a.is_empty());

    let claim_b = WriteScopeClaim {
        task_id: "task-b".to_owned(),
        owner: "agent:claude".to_owned(),
        scope: vec!["crates/lico-mcp/src/lib.rs".to_owned()],
        deliverable: "Edit same crate".to_owned(),
        parent_id: Some("task-a".to_owned()),
        claimed_at_ms: 101,
    };
    assert!(
        store
            .claim_write_scope(&room.id, claim_b.clone(), true)
            .is_err(),
        "overlapping write scope must be blocked when block_on_collision=true"
    );
    let warn_collisions = store.claim_write_scope(&room.id, claim_b, false).unwrap();
    assert_eq!(warn_collisions.len(), 1);
    assert_eq!(warn_collisions[0].conflicting_task_id, "task-a");
    assert!(store.release_write_scope(&room.id, "task-a").unwrap());

    let handoff = HandoffCard {
        owner: "agent:codex".to_owned(),
        scope: vec!["crates/lico-mcp".to_owned()],
        deliverable: "Ship MCP tools".to_owned(),
        parent_id: None,
    };
    assert_eq!(handoff.owner, "agent:codex");

    // 5. Law 5 (Native One-Click HITL Decision Card + TaskPhase::Suspended -> wake_task)
    let (req_event, suspended_task) = store
        .request_decision(
            &room.id,
            Some(&owner_mem),
            &DecisionRequest {
                task_id: "decision-task-1".to_owned(),
                question: "Which storage layout should we adopt?".to_owned(),
                options: vec![
                    DecisionOption {
                        id: "telostate".to_owned(),
                        label: "Unified Telostate Primitives".to_owned(),
                        rationale: Some(
                            "Zero v1..v21 bloat, CAS blobs + crash auto-resume".to_owned(),
                        ),
                        impact: Some("stores/telostate/".to_owned()),
                        recommended: true,
                    },
                    DecisionOption {
                        id: "legacy".to_owned(),
                        label: "Keep legacy migrations".to_owned(),
                        rationale: None,
                        impact: None,
                        recommended: false,
                    },
                ],
                impact_scope: Some("crates/lico-conversation".to_owned()),
            },
        )
        .unwrap();
    assert!(req_event.finalized);
    assert_eq!(suspended_task.phase, TaskPhase::Suspended);

    // Reopen simulates host reboot: Suspended HITL task stays Suspended (0 CPU)
    drop(store);
    let reopened = ConversationStore::open(root).unwrap();
    let still_suspended = reopened
        .with_telostate(|ts| Ok(ts.get_task("decision-task-1")?))
        .unwrap();
    assert_eq!(still_suspended.phase, TaskPhase::Suspended);

    // Human clicks option -> wakes task Suspended -> Pending
    let (_resp_event, woken_task) = reopened
        .resolve_decision(
            &room.id,
            Some(&owner_mem),
            "decision-task-1",
            "telostate",
            Some("Approved"),
        )
        .unwrap();
    assert_eq!(woken_task.phase, TaskPhase::Pending);

    // Confirm JSONL durability file was written under stores/telostate/entries/
    let entries_files: Vec<_> = std::fs::read_dir(store_root.join("entries"))
        .unwrap()
        .collect::<std::io::Result<Vec<_>>>()
        .unwrap();
    assert!(
        !entries_files.is_empty(),
        "expected append-only JSONL transcript files under stores/telostate/entries/"
    );
    let _ = json!({"verified": true});
}
