use super::*;

#[test]
fn assistant_designation_and_profile_intent_are_persistent_and_idempotent() {
    let store = ConversationStore::open_in_memory().unwrap();
    let conversation = store
        .create_conversation_with_members(
            "Group",
            owner(),
            &[
                (agent("agent:one", "One"), MembershipAccess::Member),
                (agent("agent:two", "Two"), MembershipAccess::Member),
            ],
        )
        .unwrap();
    let agent_ids = conversation
        .memberships
        .iter()
        .filter(|membership| membership.principal.kind == PrincipalKind::Agent)
        .map(|membership| membership.id.clone())
        .collect::<Vec<_>>();
    let owner_membership_id = conversation
        .memberships
        .iter()
        .find(|membership| {
            membership.principal.kind == PrincipalKind::Human
                && membership.access == MembershipAccess::Owner
        })
        .unwrap()
        .id
        .clone();
    assert_eq!(agent_ids.len(), 2);
    for membership_id in &agent_ids {
        let profile = store.membership_profile(membership_id).unwrap().unwrap();
        assert_eq!(profile.revision, 0);
    }

    store
        .set_conversation_assistant(
            &conversation.id,
            &owner_membership_id,
            conversation.revision,
            Some(&agent_ids[0]),
        )
        .unwrap();
    let conversation = store.get(&conversation.id).unwrap();
    assert_eq!(
        conversation.assistant_membership_id.as_deref(),
        Some(agent_ids[0].as_str())
    );
    let revision_after_designation = conversation.revision;
    store
        .set_conversation_assistant(
            &conversation.id,
            &owner_membership_id,
            conversation.revision - 1,
            Some(&agent_ids[0]),
        )
        .unwrap();
    assert_eq!(
        store.get(&conversation.id).unwrap().revision,
        revision_after_designation
    );
    store
        .set_conversation_assistant(
            &conversation.id,
            &owner_membership_id,
            revision_after_designation,
            None,
        )
        .unwrap();
    assert!(
        store
            .get(&conversation.id)
            .unwrap()
            .assistant_membership_id
            .is_none()
    );

    let update = ProfileIntentUpdate {
        required_capabilities: vec!["workspace".into()],
        preferred_model: Some("model-a".into()),
        preferred_reasoning_effort: Some("high".into()),
        preferred_environment: Some("local".into()),
        ..Default::default()
    };
    let profile_revision = store
        .membership_profile(&agent_ids[0])
        .unwrap()
        .unwrap()
        .revision;
    let intent = store
        .set_membership_profile(
            &conversation.id,
            &agent_ids[0],
            &owner_membership_id,
            profile_revision,
            &update,
        )
        .unwrap();
    let replayed = store
        .set_membership_profile(
            &conversation.id,
            &agent_ids[0],
            &owner_membership_id,
            profile_revision,
            &update,
        )
        .unwrap();
    assert_eq!(intent, replayed);
    assert_eq!(intent.revision, profile_revision + 1);
    assert_eq!(
        store.membership_profile(&agent_ids[0]).unwrap().unwrap(),
        intent
    );
    let stale = ProfileIntentUpdate {
        preferred_model: Some("model-b".into()),
        ..Default::default()
    };
    assert_eq!(
        store
            .set_membership_profile(
                &conversation.id,
                &agent_ids[0],
                &owner_membership_id,
                profile_revision,
                &stale,
            )
            .unwrap_err()
            .to_string(),
        "profile_revision_stale"
    );
    let profiles = store.membership_profiles(&conversation.id).unwrap();
    assert_eq!(profiles.len(), 2);
    assert!(
        profiles
            .iter()
            .any(|(_, profile)| profile.revision == profile_revision + 1)
    );
    assert!(profiles.iter().any(|(_, profile)| profile.revision == 0));
}

#[test]
fn completed_runtime_replay_recovers_missing_final_reply_parts() {
    let store = ConversationStore::open_in_memory().unwrap();
    let group = store
        .create_conversation_with_members(
            "Local",
            owner(),
            &[(agent_principal("codex"), MembershipAccess::Member)],
        )
        .unwrap();
    let agent = group
        .memberships
        .iter()
        .find(|membership| membership.principal.kind == PrincipalKind::Agent)
        .unwrap()
        .clone();

    // A historical finalized turn: the interim commentary is a canonical
    // text part, while the terminal reply only exists inside a
    // runtime-replay metadata frame.
    let event = store
        .append_event(
            &group.id,
            Some(&agent.id),
            EventKind::Message,
            &[NewEventPart {
                id: String::new(),
                kind: EventPartKind::Text,
                content: "我会用工具查看最近的对话".into(),
            }],
            None,
            None,
            true,
        )
        .unwrap();
    let frame = serde_json::json!({
        "event": "agent.message.completed",
        "payload": {"text": "我读了近期的 Agent 主对话，进展如下"},
    });
    store
            .with_connection(|connection| {
                connection.execute(
                    "INSERT INTO event_parts(id, event_id, ordinal, kind, content, created_at, runtime_cursor)
                     VALUES (?1, ?2, ?3, 'metadata', ?4, ?5, 42)",
                    params![
                        new_id("part"),
                        event.id,
                        1_i64,
                        serde_json::to_string(&frame).unwrap(),
                        10_i64,
                    ],
                )?;
                Ok(())
            })
            .unwrap();

    let events = store.all_events(&group.id).unwrap();
    let stored = events.iter().find(|item| item.id == event.id).unwrap();
    let texts: Vec<&str> = stored
        .parts
        .iter()
        .filter(|part| part.kind == EventPartKind::Text)
        .map(|part| part.content.as_str())
        .collect();
    assert!(
        texts.contains(&"我会用工具查看最近的对话"),
        "commentary text part remains"
    );
    assert!(
        texts.contains(&"我读了近期的 Agent 主对话，进展如下"),
        "recovered final reply appended: {texts:?}"
    );
    assert!(
        stored.parts.iter().any(|part| {
            part.kind == EventPartKind::Metadata && part.id.ends_with(":completed-unit")
        }),
        "message-unit separator precedes the recovered reply"
    );

    // When the terminal reply is already stored as a canonical text part,
    // recovery never duplicates it.
    let dedup = store
        .append_event(
            &group.id,
            Some(&agent.id),
            EventKind::Message,
            &[NewEventPart {
                id: String::new(),
                kind: EventPartKind::Text,
                content: "已经是最终答复".into(),
            }],
            None,
            None,
            true,
        )
        .unwrap();
    let dup_frame = serde_json::json!({
        "event": "agent.message.completed",
        "payload": {"text": "已经是最终答复"},
    });
    store
            .with_connection(|connection| {
                connection.execute(
                    "INSERT INTO event_parts(id, event_id, ordinal, kind, content, created_at, runtime_cursor)
                     VALUES (?1, ?2, ?3, 'metadata', ?4, ?5, 43)",
                    params![
                        new_id("part"),
                        dedup.id,
                        1_i64,
                        serde_json::to_string(&dup_frame).unwrap(),
                        10_i64,
                    ],
                )?;
                Ok(())
            })
            .unwrap();
    let events = store.all_events(&group.id).unwrap();
    let stored = events.iter().find(|item| item.id == dedup.id).unwrap();
    let text_count = stored
        .parts
        .iter()
        .filter(|part| part.kind == EventPartKind::Text)
        .count();
    assert_eq!(text_count, 1, "no duplicate reply part: {:?}", stored.parts);
}
