use super::*;
use lico_conversation::{
    ConversationRuntimeScope, DispatchState,
    continuity::*,
    store::{
        canonical_database_path,
        rotation::{Band, Recall, peer_recall},
    },
};
use rusqlite::Connection;

fn home() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn begin(store: &ConversationStore, agent: &str, native: &str) -> ConversationRuntimeScope {
    store
        .prepare_runtime_dispatch(agent, native, "question", None, None, None, None)
        .unwrap()
}

fn finish(
    store: &ConversationStore,
    scope: &ConversationRuntimeScope,
    agent: &str,
    native: &str,
    text: &str,
) {
    store
        .bind_runtime_session(scope, agent, native, None, Some("/project"))
        .unwrap();
    store
        .finish_runtime_dispatch(
            scope,
            &json!({"ok":true,"output":text}),
            DispatchState::Completed,
            None,
        )
        .unwrap();
}

fn agreement(store: &ConversationStore, source: &ConversationRuntimeScope) {
    commit::put_agreement(
        store,
        &source.conversation_id,
        &ContinuityAgreement {
            id: format!("agreement-{}", source.event_id),
            scope: ContinuityAgreementScope::Conversation,
            statement_ref: crate::domain::assistant_continuity::execution::event_source_ref(
                &source.event_id,
                None,
                2,
            ),
            origin: ContinuityAgreementOrigin::UserExplicit,
            effective_revision: 2,
            supersedes: None,
            valid_from: 1,
            valid_until: None,
            revocation_generation: 0,
        },
    )
    .unwrap()
}

fn inject(
    store: &ConversationStore,
    scope: &ConversationRuntimeScope,
    agent: &str,
    p: &mut Value,
) -> Delivery {
    prepare(
        store,
        &scope.conversation_id,
        &scope.membership_id,
        agent,
        &write_scope(p.get("scope")),
        p,
    )
    .unwrap()
}

#[test]
fn scoped_recall_rechecks_owner_revocation_and_blind_binding() {
    let root = home();
    let store = ConversationStore::open(root.path()).unwrap();
    let a = begin(&store, "claude-code", "");
    let b = begin(&store, "codex", "");
    finish(&store, &b, "codex", "first", "only current consensus");
    agreement(&store, &b);
    let read = |from: &ConversationRuntimeScope, id: Option<&str>| {
        peer_recall(
            root.path(),
            &from.conversation_id,
            &from.membership_id,
            "claude-code",
            &b.conversation_id,
            id,
        )
        .unwrap()
    };
    let Recall::Current { agreements, .. } = read(&a, None) else {
        panic!()
    };
    assert_eq!(agreements.first().unwrap().text, "only current consensus");
    assert!(matches!(
        read(&a, Some(&b.event_id)),
        Recall::Archived { .. }
    ));
    let db = Connection::open(canonical_database_path(root.path())).unwrap();
    db.execute(
        "INSERT INTO principals VALUES('human:different','human','other',NULL,0)",
        [],
    )
    .unwrap();
    db.execute("UPDATE memberships SET principal_id='human:different' WHERE conversation_id=? AND access='owner'",[&a.conversation_id]).unwrap();
    assert!(matches!(read(&a, None), Recall::ScopeDenied));
    db.execute("UPDATE memberships SET principal_id='human:local' WHERE conversation_id=? AND access='owner'",[&a.conversation_id]).unwrap();
    commit::revoke_source(&store, &b.conversation_id, &b.event_id, false).unwrap();
    assert!(matches!(read(&a, None), Recall::SourceRevoked));
    assert!(matches!(read(&a, Some(&b.event_id)), Recall::SourceRevoked));
    store
        .upsert_blind_room_binding(
            &b.conversation_id,
            "https://example.invalid",
            "ab",
            0,
            "cd",
            0,
        )
        .unwrap();
    assert!(matches!(read(&a, None), Recall::ScopeDenied));
}

#[test]
fn cold_cliff_preserves_timeline_and_caps_the_complete_brief() {
    let root = home();
    let store = ConversationStore::open(root.path()).unwrap();
    crate::test_ports::ensure_installed();
    let state = ClientStateStore::new(state_root_for_data_home(root.path())).unwrap();
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    state
        .write_collection(
            "provider-quota-snapshots",
            json!({"items":[{
                "schemaVersion":"v0.0.1:provider-quota-snapshots-1",
                "provider":"codex",
                "snapshot":{
                    "agentId":"codex","provider":"codex","capturedAt":now,
                    "staleAfterSeconds":3600,"status":"live",
                    "windows":[
                        {"label":"5h","windowMinutes":300,"usedPercent":81.2},
                        {"label":"Luna Reserve","usedPercent":100}
                    ]
                }
            }]}),
        )
        .unwrap();
    let a = begin(&store, "codex", "");
    let mut first = json!({"text":"one","workingDirectory":"/project","unknown":true});
    let plan = inject(&store, &a, "codex", &mut first);
    assert!(
        first["developerInstructions"]
            .as_str()
            .unwrap()
            .contains("Operator:")
    );
    assert_eq!(first["unknown"], true);
    assert_eq!(plan.policy.band, Band::Critical);
    finish(&store, &a, "codex", "old", &"进展".repeat(1500));
    let mut usage = Usage::default();
    observe(
        &mut usage,
        &json!({"usage":{"input_tokens":16500,"output_tokens":1},"modified_files":["src/a.rs"]}),
    );
    assert_eq!(usage.tokens, 16501);
    settle(&store, &plan, "old", &a.event_id, &usage);
    let params = json!({"text":"next","workingDirectory":"/project","sessionId":"old","sourcePath":"old.jsonl"});
    assert_eq!(
        inject(&store, &a, "codex", &mut params.clone()).rotation,
        Rotation::Resume
    );
    let db = Connection::open(canonical_database_path(root.path())).unwrap();
    db.execute(
        "UPDATE rotation_sessions SET settled=settled-?",
        [plan.policy.cache_ttl_ms],
    )
    .unwrap();
    let b = begin(&store, "codex", "old");
    let mut next = params;
    let plan = inject(&store, &b, "codex", &mut next);
    assert_eq!(a.conversation_id, b.conversation_id);
    assert_eq!(plan.rotation, Rotation::ColdCliff);
    assert!(next.get("sessionId").is_none() && next.get("sourcePath").is_none());
    assert!(
        plan.brief.len() <= 1500
            && plan.brief.contains("src/a.rs")
            && plan.brief.contains(&a.event_id)
    );
    assert!(
        ConversationStore::archived_native_session_ids(root.path(), "codex")
            .unwrap()
            .is_empty()
    );
    finish(&store, &b, "codex", "fresh", "completed");
    settle(&store, &plan, "fresh", &b.event_id, &Usage::default());
    assert!(
        ConversationStore::archived_native_session_ids(root.path(), "codex")
            .unwrap()
            .contains("old")
    );
    assert!(matches!(
        peer_recall(
            root.path(),
            &b.conversation_id,
            &b.membership_id,
            "codex",
            &a.conversation_id,
            Some(&a.event_id)
        )
        .unwrap(),
        Recall::Archived { .. }
    ));
    let reopened = ConversationStore::open(root.path()).unwrap();
    let mut stale = json!({"text":"continue","sessionId":"old","sourcePath":"old.jsonl","workingDirectory":"/project"});
    assert_eq!(
        inject(&reopened, &a, "codex", &mut stale).rotation,
        Rotation::Resume
    );
    assert_eq!(stale["sessionId"], "fresh");
    assert!(stale.get("sourcePath").is_none());
    let receipt = reopened
        .rotation_receipts(&a.conversation_id)
        .unwrap()
        .remove(0);
    assert_eq!(receipt["rotation"], "ColdCliff");
    assert_eq!(receipt["modifiedFileCount"], 1);
    assert_eq!(receipt["tokens"], 0);
}

#[test]
fn precompaction_is_once_per_session_and_acp_preamble_only_on_first_turn() {
    let root = home();
    let store = ConversationStore::open(root.path()).unwrap();
    let a = begin(&store, "kimi-code", "");
    let mut first = json!({"text":"one","workingDirectory":"/project"});
    let plan = inject(&store, &a, "kimi-code", &mut first);
    assert!(first.get("privateInstructions").is_none());
    assert!(
        first["text"]
            .as_str()
            .unwrap()
            .starts_with("<lico-state-card>\n")
    );
    assert!(first["text"].as_str().unwrap().ends_with("\n\none"));
    finish(&store, &a, "kimi-code", "one", "progress");
    let mut usage = Usage {
        tokens: plan.policy.c_warm - 32000,
        ..Default::default()
    };
    let job = store
        .settle_session(&plan, "one", &a.event_id, &usage)
        .unwrap()
        .unwrap();
    assert!(job.input.contains("progress"));
    let mut next = json!({"text":"two","sessionId":"one","workingDirectory":"/project"});
    let plan = inject(&store, &a, "kimi-code", &mut next);
    assert_eq!(next["text"], "two");
    let b = begin(&store, "kimi-code", "one");
    finish(&store, &b, "kimi-code", "one", "ready");
    usage.tokens = plan.policy.c_warm;
    assert!(
        store
            .settle_session(&plan, "one", &b.event_id, &usage)
            .unwrap()
            .is_none()
    );
    let plan = inject(&store, &a, "kimi-code", &mut next);
    assert_eq!(plan.rotation, Rotation::Warm);
    assert!(plan.brief.contains("progress") && plan.brief.contains("ready"));
}

#[cfg(unix)]
#[test]
fn consensus_delta_reuses_live_claude_process() {
    use lico_runtime_adapters::platform::vendor_runtime::claude_code;
    use std::os::unix::fs::PermissionsExt;
    crate::test_ports::ensure_installed();
    let root = home();
    let store = ConversationStore::open(root.path()).unwrap();
    let exe = root.path().join("claude-fixture");
    std::fs::write(&exe,r#"#!/bin/sh
echo $$ >> starts
while IFS= read -r line; do
printf '%s\n' "$line" >> messages
echo '{"type":"system","subtype":"init","session_id":"card-fixture"}'
echo '{"type":"result","subtype":"success","is_error":false,"session_id":"card-fixture","result":"ok"}'
done
"#).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
    let send = |p: &Value, sid: &str| {
        claude_code::execute(
            exe.to_str().unwrap(),
            p,
            p["text"].as_str().unwrap(),
            sid,
            Some(root.path()),
            10000,
            None,
            65536,
        );
    };
    let a = begin(&store, "claude-code", "");
    let mut first =
        json!({"text":"first","workingDirectory":"/project","privateInstructions":"stable"});
    let plan = inject(&store, &a, "claude-code", &mut first);
    send(&first, "");
    assert!(claude_code::history("card-fixture", None, 2).is_some());
    finish(&store, &a, "claude-code", "card-fixture", "one");
    settle(
        &store,
        &plan,
        "card-fixture",
        &a.event_id,
        &Usage::default(),
    );
    let peer = begin(&store, "codex", "");
    let plan = inject(
        &store,
        &peer,
        "codex",
        &mut json!({"text":"two","workingDirectory":"/project"}),
    );
    finish(&store, &peer, "codex", "other", "keep-tests");
    settle(&store, &plan, "other", &peer.event_id, &Usage::default());
    agreement(&store, &peer);
    let mut next = json!({"text":"again","sessionId":"card-fixture","workingDirectory":"/project","privateInstructions":"stable"});
    let plan = inject(&store, &a, "claude-code", &mut next);
    assert_eq!(first["privateInstructions"], next["privateInstructions"]);
    assert!(plan.delta.len() <= 120 && plan.delta.contains("keep-tests"));
    send(&next, "card-fixture");
    let resumed = begin(&store, "claude-code", "card-fixture");
    finish(&store, &resumed, "claude-code", "card-fixture", "ack");
    settle(
        &store,
        &plan,
        "card-fixture",
        &resumed.event_id,
        &Usage::default(),
    );
    let mut unchanged =
        json!({"text":"third","sessionId":"card-fixture","workingDirectory":"/project"});
    assert!(
        inject(&store, &resumed, "claude-code", &mut unchanged)
            .delta
            .is_empty()
    );
    assert_eq!(unchanged["text"], "third");
    let history = claude_code::history("card-fixture", None, 2).unwrap();
    claude_code::cleanup_session("card-fixture");
    assert_eq!(history["turnCount"], 2);
    assert_eq!(
        std::fs::read_to_string(root.path().join("starts"))
            .unwrap()
            .lines()
            .count(),
        1
    );
    assert!(
        std::fs::read_to_string(root.path().join("messages"))
            .unwrap()
            .contains("keep-tests")
    );
}

#[test]
fn matrix_has_three_bands_and_reserve_never_relaxes_the_critical_ceiling() {
    let matrix = |used, luna_available| {
        Quota {
            five_hour_used: Some(used),
            luna_available,
        }
        .matrix("codex")
    };
    let normal = matrix(49.9, false);
    let guarded = matrix(80.0, false);
    let critical = matrix(80.1, true);
    assert_eq!(normal.band, Band::Normal);
    assert_eq!(guarded.band, Band::Guarded);
    assert_eq!(matrix(80.0, true).band, Band::Normal);
    assert_eq!(critical.band, Band::Critical);
    assert!(normal.c_cold > guarded.c_cold && guarded.c_cold > critical.c_cold);
    assert!(normal.c_warm > guarded.c_warm && guarded.c_warm > critical.c_warm);
    assert!(critical.handoff_brief_budget <= 1500);
}

#[test]
fn radar_is_limited_to_five_and_consensus_requires_the_same_directory() {
    let root = home();
    let store = ConversationStore::open(root.path()).unwrap();
    for n in 0..7 {
        let peer = begin(&store, "codex", "");
        let cwd = if n == 0 { "/project" } else { "/unrelated" };
        let mut params = json!({"text":"question","workingDirectory":cwd});
        let plan = inject(&store, &peer, "codex", &mut params);
        finish(
            &store,
            &peer,
            "codex",
            &format!("native-{n}"),
            &format!("statement-{n}"),
        );
        store
            .bind_runtime_session(&peer, "codex", &format!("native-{n}"), None, Some(cwd))
            .unwrap();
        agreement(&store, &peer);
        store
            .settle_session(
                &plan,
                &format!("native-{n}"),
                &peer.event_id,
                &Usage::default(),
            )
            .unwrap();
    }
    let target = begin(&store, "claude-code", "");
    let plan = inject(
        &store,
        &target,
        "claude-code",
        &mut json!({"text":"question","workingDirectory":"/project"}),
    );
    assert!(plan.prefix.contains("statement-0"));
    assert!(!plan.prefix.contains("statement-1"));
    assert_eq!(
        plan.prefix
            .split_once("Recent sessions (lico_peer_recall):\n")
            .unwrap()
            .1
            .trim_end_matches("</lico-state-card>")
            .lines()
            .count(),
        5
    );
}

#[test]
fn peer_board_consensus_uses_binding_and_handoff_and_excludes_blind_rooms() {
    use lico_conversation::store::rotation::{RecallRequest, recall_request};
    let root = home();
    let store = ConversationStore::open(root.path()).unwrap();
    let peer = begin(&store, "codex", "");
    finish(
        &store,
        &peer,
        "codex",
        "decision-session",
        "Public Decision",
    );
    let room = &peer.conversation_id;
    store
        .bind_runtime_session(
            &peer,
            "codex",
            "decision-session",
            None,
            Some("/DevSpace/Org/Repo/src"),
        )
        .unwrap();
    agreement(&store, &peer);
    store
        .write_room_blackboard(room, "Base decision", Some(0), None)
        .unwrap();
    let mut patch = lico_conversation::SectionPatch {
        conversation_id: room.clone(),
        key: "policy".into(),
        content: Some("Section decision".into()),
        ..Default::default()
    };
    store.patch_room_blackboard(&patch).unwrap();
    patch.key = "removed".into();
    patch.content = Some("obsolete".into());
    store.patch_room_blackboard(&patch).unwrap();
    patch.remove = true;
    patch.content = None;
    store.patch_room_blackboard(&patch).unwrap();
    let other = begin(&store, "pi", "");
    store
        .record_prism_external_caller(
            &other.conversation_id,
            Some(("pi", "Pi")),
            Some("handoff"),
            None,
            Some("/DevSpace/Org/Repo/docs"),
            None,
            None,
            None,
            true,
        )
        .unwrap();
    let db = Connection::open(canonical_database_path(root.path())).unwrap();
    db.execute(
        "DELETE FROM runtime_bindings WHERE conversation_id=?",
        [&other.conversation_id],
    )
    .unwrap();
    store
        .write_room_blackboard(&other.conversation_id, "Handoff decision", Some(0), None)
        .unwrap();
    let target = begin(&store, "claude-code", "");
    let build = || {
        inject(
            &store,
            &target,
            "claude-code",
            &mut json!({"text":"next","workingDirectory":"/DevSpace/Org/Repo/lib"}),
        )
    };
    let card = build();
    for text in [
        "Public Decision",
        "Base decision",
        "Section decision",
        "Handoff decision",
    ] {
        assert!(card.prefix.contains(text), "{text} {:?}", card.prefix);
    }
    assert!(!card.prefix.contains("obsolete"));
    let read = |request| {
        recall_request(
            root.path(),
            &target.conversation_id,
            &target.membership_id,
            "claude-code",
            room,
            request,
        )
        .unwrap()
    };
    let Recall::Current { blackboard, .. } = read(RecallRequest::Current) else {
        panic!()
    };
    assert_eq!(blackboard.len(), 2);
    for (query, n) in [("Public", 1), ("public", 0)] {
        let Recall::Search { hits } = read(RecallRequest::Search { query, limit: 1 }) else {
            panic!()
        };
        assert_eq!(hits.len(), n);
    }
    commit::revoke_source(&store, room, &peer.event_id, false).unwrap();
    assert!(matches!(
        read(RecallRequest::Search {
            query: "Public",
            limit: 1
        }),
        Recall::SourceRevoked
    ));
    store
        .upsert_blind_room_binding(room, "https://example.invalid", "ab", 0, "cd", 0)
        .unwrap();
    let next = build();
    assert!(!next.prefix.contains("Base decision"));
    assert!(matches!(
        read(RecallRequest::Run("unknown")),
        Recall::ScopeDenied
    ));
}
