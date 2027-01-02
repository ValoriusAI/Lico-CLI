use super::*;

#[test]
fn checkpoint_flushes_an_open_store() {
    let store = ConversationStore::open_in_memory().unwrap();
    store.ensure_default_local_group().unwrap();
    store.checkpoint().unwrap();
    assert!(
        store
            .list(false)
            .unwrap()
            .iter()
            .any(|conversation| conversation.is_group)
    );
}

#[test]
fn archive_tree_cascades_marks_native_sessions_and_reopens_silently() {
    let root = std::env::temp_dir().join(format!("licoup-archive-tree-{}", Uuid::new_v4()));
    path_security::ensure_private_dir(&root).unwrap();
    let store = ConversationStore::open(&root).unwrap();

    let group = store
        .create_conversation_with_members(
            "Local",
            owner(),
            &[(agent_principal("antigravity"), MembershipAccess::Member)],
        )
        .unwrap();
    let group_agent = membership_of(&group, PrincipalKind::Agent);
    let group_owner = membership_of(&group, PrincipalKind::Human);
    store
        .set_conversation_assistant(
            &group.id,
            &group_owner.id,
            group.revision,
            Some(&group_agent.id),
        )
        .unwrap();
    let group_scope = store
        .prepare_runtime_dispatch(
            "antigravity",
            "native-group",
            "Synthetic request",
            Some(&group.id),
            Some(&group_agent.id),
            None,
            None,
        )
        .unwrap();
    store
        .bind_runtime_session(&group_scope, "antigravity", "native-group", None, None)
        .unwrap();

    let child = store
        .create_conversation_with_members(
            "child",
            owner(),
            &[(agent_principal("antigravity"), MembershipAccess::Member)],
        )
        .unwrap();
    let child_agent = membership_of(&child, PrincipalKind::Agent);
    let child_scope = store
        .prepare_runtime_dispatch(
            "antigravity",
            "native-child",
            "Synthetic request",
            Some(&child.id),
            Some(&child_agent.id),
            None,
            None,
        )
        .unwrap();
    store
        .bind_runtime_session(&child_scope, "antigravity", "native-child", None, None)
        .unwrap();

    let untouched = store
        .create_conversation_with_members(
            "unrelated",
            owner(),
            &[(agent_principal("antigravity"), MembershipAccess::Member)],
        )
        .unwrap();
    let untouched_agent = membership_of(&untouched, PrincipalKind::Agent);
    let untouched_scope = store
        .prepare_runtime_dispatch(
            "antigravity",
            "native-untouched",
            "Synthetic request",
            Some(&untouched.id),
            Some(&untouched_agent.id),
            None,
            None,
        )
        .unwrap();
    store
        .bind_runtime_session(
            &untouched_scope,
            "antigravity",
            "native-untouched",
            None,
            None,
        )
        .unwrap();

    let report = store
        .archive_conversation_tree(&group.id, true, true)
        .unwrap();
    assert_eq!(report.conversation_id, group.id);
    assert!(report.archived_child_ids.is_empty());
    let marked: Vec<&str> = report
        .archived_native_sessions
        .iter()
        .map(|reference| reference.native_session_id.as_str())
        .collect();
    assert_eq!(marked, ["native-group"]);
    assert!(store.get(&group.id).unwrap().archived);
    assert!(!store.get(&child.id).unwrap().archived);
    assert!(!store.get(&untouched.id).unwrap().archived);

    // The successor reopens the group silently: same title and members,
    // assistant preserved, exactly one plain reset notice, and no member
    // joined/left churn.
    let successor_id = report.successor_conversation_id.unwrap();
    let successor = store.get(&successor_id).unwrap();
    assert_eq!(successor.title, "Local");
    assert!(successor.is_group);
    assert!(!successor.archived);
    let successor_agent = membership_of(&successor, PrincipalKind::Agent);
    assert_eq!(
        successor_agent.principal.agent_id.as_deref(),
        Some("antigravity")
    );
    assert_eq!(
        successor.assistant_membership_id.as_deref(),
        Some(successor_agent.id.as_str())
    );
    let events = store.event_page(&successor_id, None, 16).unwrap().events;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, EventKind::ConversationReset);
    assert!(
        !events
            .iter()
            .any(|event| event.kind == EventKind::MembershipChanged)
    );

    // Archived native sessions are readable for catalog filtering; the
    // unrelated session is not marked.
    store.checkpoint().unwrap();
    let marked_ids = ConversationStore::archived_native_session_ids(&root, "antigravity").unwrap();
    assert_eq!(
        marked_ids.iter().map(String::as_str).collect::<Vec<_>>(),
        ["native-group"]
    );

    // Restore is the inverse for browse visibility: the marks owned by the
    // restored conversation come back out.
    store
        .archive_conversation_tree(&group.id, false, false)
        .unwrap();
    assert!(!store.get(&group.id).unwrap().archived);
    store.checkpoint().unwrap();
    assert!(
        ConversationStore::archived_native_session_ids(&root, "antigravity")
            .unwrap()
            .is_empty()
    );

    // Reopen only applies to groups, and never to a restore.
    let direct = store.create_conversation("direct", owner()).unwrap();
    assert!(
        store
            .archive_conversation_tree(&direct.id, true, true)
            .is_err()
    );
    assert!(
        store
            .archive_conversation_tree(&group.id, false, true)
            .is_err()
    );

    drop(store);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn archiving_the_default_local_group_resets_it_in_place() {
    let root = std::env::temp_dir().join(format!("licoup-reset-default-{}", Uuid::new_v4()));
    path_security::ensure_private_dir(&root).unwrap();
    let store = ConversationStore::open(&root).unwrap();
    let local = store.ensure_default_local_group().unwrap();
    assert_eq!(local.id, DEFAULT_LOCAL_AGENT_GROUP_ID);
    assert_eq!(local.title, "Prism");
    store
        .write_room_blackboard(&local.id, "reset me", Some(0), None)
        .unwrap();
    let owner_membership = membership_of(&local, PrincipalKind::Human);
    store
        .post_message_with_mentions(
            &local.id,
            Some(&owner_membership.id),
            "remember this",
            None,
            &[],
        )
        .unwrap();
    let report = store
        .archive_conversation_tree(&local.id, true, true)
        .unwrap();

    assert!(report.reset_in_place);
    assert!(report.successor_conversation_id.is_none());
    let reset = store.get(&local.id).unwrap();
    assert_eq!(reset.title, "Prism");
    assert_eq!(store.room_blackboard(&local.id).unwrap().revision, 0);
    assert!(!reset.archived);
    assert!(reset.pinned);
    assert!(reset.is_group);
    // The visible history is cleared and one plain reset notice reopens
    // the same reserved Conversation.
    let events = store.event_page(&local.id, None, 16).unwrap().events;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, EventKind::ConversationReset);
    // The active list still holds exactly one default group: itself.
    assert_eq!(
        store
            .list(false)
            .unwrap()
            .iter()
            .filter(|conversation| conversation.id == DEFAULT_LOCAL_AGENT_GROUP_ID)
            .count(),
        1
    );

    // A plain archive request resets the reserved group the same way.
    store
        .post_message_with_mentions(&local.id, Some(&owner_membership.id), "again", None, &[])
        .unwrap();
    let second = store
        .archive_conversation_tree(&local.id, true, false)
        .unwrap();
    assert!(second.reset_in_place);
    assert!(second.successor_conversation_id.is_none());
    let events = store.event_page(&local.id, None, 16).unwrap().events;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, EventKind::ConversationReset);
    assert!(!store.get(&local.id).unwrap().archived);

    drop(store);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn conversation_store_commits_with_full_sync() {
    let store = ConversationStore::open_in_memory().unwrap();
    store
        .with_connection(|connection| {
            let synchronous: i64 =
                connection.query_row("PRAGMA synchronous", [], |row| row.get(0))?;
            assert_eq!(synchronous, 2);
            let journal: String =
                connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
            assert_eq!(journal.to_ascii_lowercase(), "wal");
            #[cfg(target_os = "macos")]
            {
                let fullfsync: i64 =
                    connection.query_row("PRAGMA fullfsync", [], |row| row.get(0))?;
                assert_eq!(fullfsync, 1);
                let checkpoint_fullfsync: i64 =
                    connection.query_row("PRAGMA checkpoint_fullfsync", [], |row| row.get(0))?;
                assert_eq!(checkpoint_fullfsync, 1);
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn reopening_rebuilds_a_missing_search_index_from_event_parts() {
    let root = std::env::temp_dir().join(format!("lico-search-rebuild-{}", Uuid::new_v4()));
    path_security::ensure_private_dir(&root).unwrap();
    let store = ConversationStore::open(&root).unwrap();
    let conversation = store.create_conversation("Search", owner()).unwrap();
    let agent = store
        .add_member(
            &conversation.id,
            Principal {
                id: "agent:search".into(),
                kind: PrincipalKind::Agent,
                display_name: "Search Agent".into(),
                agent_id: Some("search".into()),
                created_at_unix_ms: 1,
            },
            MembershipAccess::Member,
        )
        .unwrap();
    store
        .append_event(
            &conversation.id,
            Some(&agent.id),
            EventKind::Message,
            &[NewEventPart {
                id: String::new(),
                kind: EventPartKind::Text,
                content: "durable search token".into(),
            }],
            None,
            None,
            true,
        )
        .unwrap();
    store
        .with_connection(|connection| {
            connection.execute_batch(
                "DROP TABLE event_search;
                     CREATE VIRTUAL TABLE event_search USING fts5(
                       event_id UNINDEXED, conversation_id UNINDEXED, content
                     );",
            )?;
            Ok(())
        })
        .unwrap();
    drop(store);

    let reopened = ConversationStore::open(&root).unwrap();
    assert_eq!(
        reopened.search("durable search token", 10).unwrap().len(),
        1
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn creates_peer_conversation_and_pages_structured_events() {
    let store = ConversationStore::open_in_memory().unwrap();
    let conversation = store.create_conversation("Project", owner()).unwrap();
    assert!(!conversation.is_group);
    let agent = Principal {
        id: "agent:one".into(),
        kind: PrincipalKind::Agent,
        display_name: "One".into(),
        agent_id: Some("one".into()),
        created_at_unix_ms: 1,
    };
    let member = store
        .add_member(&conversation.id, agent, MembershipAccess::Member)
        .unwrap();
    let event = store
        .append_event(
            &conversation.id,
            Some(&member.id),
            EventKind::Message,
            &[NewEventPart {
                id: String::new(),
                kind: EventPartKind::Text,
                content: "hello".into(),
            }],
            None,
            None,
            true,
        )
        .unwrap();
    assert_eq!(event.sequence, 2);
    assert_eq!(
        store
            .page_events(&conversation.id, None, 50)
            .unwrap()
            .events
            .into_iter()
            .find(|event| event.kind == EventKind::Message)
            .unwrap()
            .parts[0]
            .content,
        "hello"
    );
    assert_eq!(store.get(&conversation.id).unwrap().memberships.len(), 2);
}

/// AC-013: one posted image attachment persists as an image Event Part
/// with its attachment metadata, survives cold recovery, and the
/// serialized Event exposes the attachment to the Dart projection.
#[test]
fn image_part_persists_and_projects_attachment_metadata() {
    let root = std::env::temp_dir().join(format!("lico-image-part-{}", Uuid::new_v4()));
    path_security::ensure_private_dir(&root).unwrap();
    let attachment = ImageAttachment {
        path: "fixtures/mockup.png".into(),
        name: "mockup.png".into(),
        media_type: "image/png".into(),
        byte_size: 12,
    };
    let (event_id, conversation_id) = {
        let store = ConversationStore::open(&root).unwrap();
        let conversation = store.create_conversation("Images", owner()).unwrap();
        let (event, turns) = store
            .post_message_with_attachments(
                &conversation.id,
                None,
                "see the mockup",
                None,
                &[],
                std::slice::from_ref(&attachment),
            )
            .unwrap();
        assert!(turns.is_empty());
        assert_eq!(event.parts.len(), 2);
        assert_eq!(event.parts[0].kind, EventPartKind::Text);
        let image = &event.parts[1];
        assert_eq!(image.kind, EventPartKind::Image);
        assert_eq!(image.image_attachment().as_ref(), Some(&attachment));
        store.checkpoint().unwrap();
        (event.id, conversation.id)
    };

    // Cold recovery: a reopened store reads the same image part back.
    let reopened = ConversationStore::open(&root).unwrap();
    let page = reopened.page_events(&conversation_id, None, 10).unwrap();
    let stored = page
        .events
        .iter()
        .find(|event| event.id == event_id)
        .unwrap();
    assert_eq!(stored.parts.len(), 2);
    let stored_image = stored
        .parts
        .iter()
        .find(|part| part.kind == EventPartKind::Image)
        .unwrap();
    assert_eq!(stored_image.image_attachment().as_ref(), Some(&attachment));

    // The projected message exposes the attachment to Dart: the part kind
    // is "image" and its content carries the attachment metadata JSON.
    let projected = serde_json::to_value(stored).unwrap();
    let parts = projected["parts"].as_array().unwrap();
    let image_json = parts
        .iter()
        .find(|part| part["kind"] == serde_json::json!("image"))
        .unwrap();
    let content: serde_json::Value =
        serde_json::from_str(image_json["content"].as_str().unwrap()).unwrap();
    assert_eq!(content["path"], "fixtures/mockup.png");
    assert_eq!(content["name"], "mockup.png");
    assert_eq!(content["mediaType"], "image/png");
    assert_eq!(content["byteSize"], 12);
    let _ = std::fs::remove_dir_all(root);
}

/// Image parts are not searchable text: the FTS index must keep indexing
/// only text and reasoning content so attachment metadata never leaks
/// into search results.
#[test]
fn image_part_content_stays_out_of_search() {
    let store = ConversationStore::open_in_memory().unwrap();
    let conversation = store.create_conversation("Images", owner()).unwrap();
    store
        .post_message_with_attachments(
            &conversation.id,
            None,
            "ordinary words",
            None,
            &[],
            &[ImageAttachment {
                path: "fixtures/lico-unique-token.png".into(),
                name: "lico-unique-token.png".into(),
                media_type: "image/png".into(),
                byte_size: 1,
            }],
        )
        .unwrap();
    assert_eq!(store.search("ordinary words", 10).unwrap().len(), 1);
    assert!(store.search("lico-unique-token", 10).unwrap().is_empty());
}

/// An image-only post omits the text part, and its stored text reads back
/// empty so dispatch addressing still runs for the attachments.
#[test]
fn image_only_post_stores_no_text_part_and_reads_back_empty() {
    let store = ConversationStore::open_in_memory().unwrap();
    let conversation = store.create_conversation("Images", owner()).unwrap();
    let attachment = ImageAttachment {
        path: "fixtures/only.png".into(),
        name: "only.png".into(),
        media_type: "image/png".into(),
        byte_size: 1,
    };
    let (event, _) = store
        .post_message_with_attachments(
            &conversation.id,
            None,
            "",
            None,
            &[],
            std::slice::from_ref(&attachment),
        )
        .unwrap();
    assert_eq!(event.parts.len(), 1);
    assert_eq!(event.parts[0].kind, EventPartKind::Image);
    assert_eq!(
        store
            .posted_event_text(&conversation.id, &event.id)
            .unwrap(),
        ""
    );
    assert_eq!(
        store
            .posted_event_part_text(&conversation.id, &event.id, &event.parts[0].id)
            .unwrap(),
        ""
    );
}

#[test]
fn posted_event_part_text_reads_only_the_named_part() {
    let store = ConversationStore::open_in_memory().unwrap();
    let conversation = store.create_conversation("Parts", owner()).unwrap();
    let owner = conversation
        .memberships
        .iter()
        .find(|membership| membership.access == MembershipAccess::Owner)
        .unwrap()
        .id
        .clone();
    let event = store
        .append_event(
            &conversation.id,
            Some(&owner),
            EventKind::Message,
            &[
                NewEventPart {
                    id: String::new(),
                    kind: EventPartKind::Text,
                    content: "FIRST-PART-ONLY".into(),
                },
                NewEventPart {
                    id: String::new(),
                    kind: EventPartKind::Text,
                    content: "SIBLING-PART-SECRET".into(),
                },
            ],
            None,
            None,
            true,
        )
        .unwrap();
    assert_eq!(
        store
            .posted_event_text(&conversation.id, &event.id)
            .unwrap(),
        "FIRST-PART-ONLY"
    );
    assert_eq!(
        store
            .posted_event_part_text(&conversation.id, &event.id, &event.parts[0].id)
            .unwrap(),
        "FIRST-PART-ONLY"
    );
    assert_eq!(
        store
            .posted_event_part_text(&conversation.id, &event.id, &event.parts[1].id)
            .unwrap(),
        "SIBLING-PART-SECRET"
    );
    assert!(
        store
            .posted_event_part_text(&conversation.id, &event.id, "part:missing")
            .is_err()
    );
}

/// Without attachments the message text stays required.
#[test]
fn post_without_attachments_still_requires_text() {
    let store = ConversationStore::open_in_memory().unwrap();
    let conversation = store.create_conversation("Images", owner()).unwrap();
    for content in ["", "   "] {
        let error = store
            .post_message_with_attachments(&conversation.id, None, content, None, &[], &[])
            .expect_err("text-only posts must keep the required-text rule");
        assert_eq!(error.to_string(), "message_content_invalid");
    }
}

#[test]
fn pooled_connections_are_bounded_and_reused_across_operations() {
    let store = ConversationStore::open_in_memory().unwrap();
    let conversation = store.create_conversation("Pool", owner()).unwrap();
    let agent = Principal {
        id: "agent:one".into(),
        kind: PrincipalKind::Agent,
        display_name: "One".into(),
        agent_id: Some("one".into()),
        created_at_unix_ms: 1,
    };
    let member = store
        .add_member(&conversation.id, agent, MembershipAccess::Member)
        .unwrap();
    for index in 0..3 {
        store
            .append_event(
                &conversation.id,
                Some(&member.id),
                EventKind::Message,
                &[NewEventPart {
                    id: String::new(),
                    kind: EventPartKind::Text,
                    content: format!("seed {index}"),
                }],
                None,
                None,
                true,
            )
            .unwrap();
    }
    let opens_after_warmup = store.counters().opens();
    assert!(
        opens_after_warmup <= DEFAULT_CONVERSATION_POOL_SIZE,
        "pool opened {opens_after_warmup} connections"
    );
    for _ in 0..5 {
        let _ = store.list(false).unwrap();
        let _ = store.get(&conversation.id).unwrap();
        let _ = store.page_events(&conversation.id, None, 50).unwrap();
        let _ = store.search("seed", 50).unwrap();
    }
    assert_eq!(store.counters().opens(), opens_after_warmup);
    assert!(store.counters().opens() <= DEFAULT_CONVERSATION_POOL_SIZE);
}

#[test]
fn page_and_search_query_counts_do_not_grow_with_page_size() {
    let store = ConversationStore::open_in_memory().unwrap();
    let conversation = store.create_conversation("Query", owner()).unwrap();
    let agent = Principal {
        id: "agent:one".into(),
        kind: PrincipalKind::Agent,
        display_name: "One".into(),
        agent_id: Some("one".into()),
        created_at_unix_ms: 1,
    };
    let member = store
        .add_member(&conversation.id, agent, MembershipAccess::Member)
        .unwrap();
    for index in 0..120 {
        store
            .append_event(
                &conversation.id,
                Some(&member.id),
                EventKind::Message,
                &[
                    NewEventPart {
                        id: String::new(),
                        kind: EventPartKind::Text,
                        content: format!("needle {index}"),
                    },
                    NewEventPart {
                        id: String::new(),
                        kind: EventPartKind::Reasoning,
                        content: format!("reasoning {index}"),
                    },
                ],
                None,
                None,
                true,
            )
            .unwrap();
    }
    let mut page_delta: Option<usize> = None;
    for position in [
        EventPagePosition::After(0),
        EventPagePosition::Latest,
        EventPagePosition::Before(121),
    ] {
        for limit in [10usize, 20, 100] {
            let before = store.counters().queries();
            let page = store
                .page_events_window(&conversation.id, position, limit)
                .unwrap();
            let delta = store.counters().queries() - before;
            assert_eq!(page.events.len(), limit.min(120));
            for event in &page.events {
                if event.kind == EventKind::Message {
                    assert_eq!(event.parts.len(), 2);
                }
            }
            assert_eq!(delta, 7, "page of {limit} events must cost 7 statements");
            page_delta = Some(delta);
        }
    }
    let mut search_delta: Option<usize> = None;
    for limit in [10usize, 50, 100] {
        let before = store.counters().queries();
        let events = store.search("needle", limit).unwrap();
        let delta = store.counters().queries() - before;
        assert_eq!(events.len(), limit.min(120));
        assert!(events.iter().all(|event| event.parts.len() == 2));
        assert_eq!(delta, 5, "search of {limit} events must cost 5 statements");
        search_delta = Some(delta);
    }
    assert_eq!(page_delta, Some(7));
    assert_eq!(search_delta, Some(5));
}

#[test]
fn consolidation_preserves_rotation_children_blind_binding_and_session() -> StoreResult<()> {
    let store = ConversationStore::open_in_memory()?;
    let target = store.ensure_default_local_group()?;
    let source = store.create_group_with_id("old-prism", "Prism", owner())?;
    let member = membership_of(&source, PrincipalKind::Human);
    let event = store.append_event(
        &source.id,
        Some(&member.id),
        EventKind::Message,
        &[NewEventPart {
            id: String::new(),
            kind: EventPartKind::Text,
            content: "test".into(),
        }],
        None,
        None,
        true,
    )?;
    store.upsert_blind_room_binding(&source.id, "https://example.invalid", "ab", 1, "cd", 42)?;
    store.update_blind_room_binding_sync(&source.id, 2, "ef", 7)?;
    store.with_connection(|db|{
        db.execute("INSERT INTO rotation_sessions(id,conversation_id,member,agent,native,directory,settled,tokens,profile,prefix,sources,seen,receipt)
            VALUES(1,?1,?2,'codex','native','',1,0,'','','[]','[]','{}')",params![source.id,member.id])?;
        db.execute("INSERT INTO rotation_turns VALUES(?1,1)",[&event.id])?;
        db.execute("INSERT INTO modified_files VALUES(?1,'lib.rs')",[&event.id])?;
        db.execute("INSERT INTO agent_state_cards VALUES(1,2,'digest','body')",[])?;
        Ok(())
    })?;
    let merged = store.ensure_default_local_group()?;
    assert_eq!(merged.id, target.id);
    assert_eq!(merged.prism_session_id, source.prism_session_id);
    assert!(store.get(&source.id).is_err());
    let binding = store.get_blind_room_binding(&merged.id)?.unwrap();
    assert_eq!(
        (binding.last_exported_seq, binding.last_synced_seq),
        (42, 7)
    );
    assert_eq!(
        store
            .telostate_document(&merged.id, DOC_BLIND_ROOM_BINDING)?
            .unwrap()
            .snapshot,
        serde_json::to_value(&binding)?
    );
    store.with_connection(|db|{
        let count:i64=db.query_row("SELECT count(*) FROM rotation_sessions s JOIN rotation_turns t ON t.session=s.id
            JOIN modified_files f ON f.event_id=t.event_id JOIN agent_state_cards c ON c.session=s.id
            WHERE s.conversation_id=?1 AND c.digest='digest' AND t.event_id=?2",params![merged.id,event.id],|r|r.get(0))?;
        assert_eq!(count,1);
        assert_eq!(db.query_row("SELECT count(*) FROM conversation_projections",[],|r|r.get::<_,i64>(0))?,0);
        Ok(())
    })
}

#[test]
fn decision_replays_after_failed_suspend_and_wake_without_duplicate_events() -> StoreResult<()> {
    let root = tempfile::tempdir()?;
    let store = ConversationStore::open(root.path())?;
    let room = store.ensure_default_local_group()?.id;
    let request = DecisionRequest {
        task_id: "task".into(),
        question: "Proceed?".into(),
        options: vec![DecisionOption {
            id: "yes".into(),
            label: "Yes".into(),
            recommended: true,
            impact: None,
            rationale: None,
        }],
        impact_scope: None,
    };
    let db = Connection::open(store.db_path())?;
    db.execute_batch("CREATE TRIGGER block_suspend BEFORE UPDATE ON telostate_tasks WHEN NEW.phase='suspended' BEGIN SELECT RAISE(ABORT,'injected'); END;")?;
    assert!(store.request_decision(&room, None, &request).is_err());
    assert_eq!(store.suspended_decision_count(&room)?, 1);
    assert!(store.has_live_host_work()?);
    db.execute_batch("DROP TRIGGER block_suspend")?;
    drop(store);
    let store = ConversationStore::open(root.path())?;
    let (_, task) = store.request_decision(&room, None, &request)?;
    assert_eq!(task.phase, telostate::dialogue::TaskPhase::Suspended);
    db.execute_batch("CREATE TRIGGER block_wake BEFORE UPDATE ON telostate_tasks WHEN NEW.phase='pending' BEGIN SELECT RAISE(ABORT,'injected'); END;")?;
    assert!(
        store
            .resolve_decision(&room, None, "task", "yes", None)
            .is_err()
    );
    assert_eq!(store.suspended_decision_count(&room)?, 0);
    assert!(!store.has_live_host_work()?);
    db.execute_batch("DROP TRIGGER block_wake")?;
    let (_, task) = store.resolve_decision(&room, None, "task", "yes", None)?;
    assert_eq!(task.phase, telostate::dialogue::TaskPhase::Pending);
    assert!(
        store
            .resolve_decision(&room, None, "task", "no", None)
            .is_err()
    );
    assert_eq!(store.page_events(&room, None, 10)?.events.len(), 2);
    Ok(())
}

#[test]
fn restoring_user_archive_preserves_replaced_sessions() -> StoreResult<()> {
    let store = ConversationStore::open_in_memory()?;
    let room = store.ensure_default_local_group()?.id;
    store.with_connection(|db|{
        db.execute("INSERT INTO archived_native_sessions VALUES ('codex','old',?1,1,'rotation'), ('codex','current',?1,2,'user')",[&room])?;
        clear_native_sessions_archived(db,&room)?;
        let remaining=db.query_row("SELECT group_concat(native_session_id) FROM archived_native_sessions",[],|r|r.get::<_,String>(0))?;
        assert_eq!(remaining,"old");
        Ok(())
    })
}

#[test]
fn duplicate_admission_repairs_submission_and_latest_snapshot() -> StoreResult<()> {
    let store = ConversationStore::open_in_memory()?;
    let room = store.ensure_default_local_group()?.id;
    let db = Connection::open(store.db_path())?;
    db.execute_batch("CREATE TRIGGER block_document BEFORE INSERT ON telostate_documents WHEN NEW.doc_id='blackboard'
        BEGIN SELECT RAISE(ABORT,'injected'); END;
        CREATE TRIGGER block_submission BEFORE UPDATE ON telostate_submissions
        BEGIN SELECT RAISE(ABORT,'injected'); END;")?;
    let append = || {
        store.append_event_once(
            &room,
            None,
            EventKind::Message,
            &[NewEventPart {
                id: String::new(),
                kind: EventPartKind::Text,
                content: "once".into(),
            }],
            None,
            None,
            true,
            "admission",
        )
    };
    let original = append()?.appended().unwrap().id.clone();
    store.write_room_blackboard(&room, "first", None, None)?;
    let latest = store.write_room_blackboard(&room, "second", None, None)?;
    assert!(store.telostate_document(&room, DOC_BLACKBOARD)?.is_none());
    db.execute_batch("DROP TRIGGER block_document; DROP TRIGGER block_submission;")?;
    assert!(!append()?.is_appended());
    assert_eq!(
        db.query_row(
            "SELECT placed_entry_id FROM telostate_submissions WHERE status='done'",
            [],
            |r| r.get::<_, String>(0)
        )?,
        original
    );
    let doc = store.telostate_document(&room, DOC_BLACKBOARD)?.unwrap();
    assert_eq!(doc.snapshot, serde_json::to_value(latest)?);
    assert_eq!(doc.revision, 1);
    assert_eq!(store.page_events(&room, None, 10)?.events.len(), 1);
    Ok(())
}

#[test]
fn direct_writer_and_claim_rollback_together() -> StoreResult<()> {
    let store = ConversationStore::open_in_memory()?;
    let scope =
        store.prepare_runtime_dispatch("codex", "native", "test", None, None, None, None)?;
    let db = Connection::open(store.db_path())?;
    db.execute_batch("CREATE TRIGGER block_claim BEFORE INSERT ON room_scope_claims BEGIN SELECT RAISE(ABORT,'injected'); END;")?;
    let paths = vec!["src".to_owned()];
    let claim = WriteScopeClaim {
        task_id: scope.dispatch_id,
        owner: "codex".into(),
        scope: paths.clone(),
        deliverable: String::new(),
        parent_id: None,
        claimed_at_ms: 1,
    };
    assert!(
        store
            .reserve_scoped_direct_writer(&scope.conversation_id, Path::new("."), &paths, claim)
            .is_err()
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM direct_workspace_writers", [], |r| r
            .get::<_, i64>(
            0
        ))?,
        0
    );
    Ok(())
}

#[test]
fn flat_two_level_thread_resolution_and_validation_preserve_causation_isolation() -> StoreResult<()>
{
    let store = ConversationStore::open_in_memory()?;
    let group = store.ensure_default_local_group()?;
    let other = store.create_conversation("Other", owner())?;
    let human_id = membership_of(&group, PrincipalKind::Human).id;
    let other_human_id = membership_of(&other, PrincipalKind::Human).id;

    // Top-level message A has no thread fields (omitted in serialized JSON).
    let (root_a, _) = store.post_room_message(
        &group.id,
        Some(&human_id),
        "Root A",
        None,
        MessageTargets {
            membership_ids: &[],
            specialists: &[],
        },
        &[],
        EventThreadLink::default(),
    )?;
    assert_eq!(root_a.thread_root_event_id, None);
    assert_eq!(root_a.reply_to_event_id, None);
    assert_eq!(root_a.causation_id, None);
    let root_json = serde_json::to_value(&root_a)?;
    assert!(root_json.get("threadRootEventId").is_none());
    assert!(root_json.get("replyToEventId").is_none());

    // Quote-reply B targeting top-level A sets both replyToEventId and threadRootEventId to A.
    let (reply_b, _) = store.post_room_message(
        &group.id,
        Some(&human_id),
        "Reply B",
        None,
        MessageTargets {
            membership_ids: &[],
            specialists: &[],
        },
        &[],
        EventThreadLink {
            thread_root_event_id: None,
            reply_to_event_id: Some(&root_a.id),
        },
    )?;
    assert_eq!(
        reply_b.thread_root_event_id.as_deref(),
        Some(root_a.id.as_str())
    );
    assert_eq!(
        reply_b.reply_to_event_id.as_deref(),
        Some(root_a.id.as_str())
    );
    assert_eq!(reply_b.causation_id, None);

    // Quote-reply C targeting B flattens threadRootEventId to A while keeping replyToEventId = B.
    let (reply_c, _) = store.post_room_message(
        &group.id,
        Some(&human_id),
        "Reply C",
        None,
        MessageTargets {
            membership_ids: &[],
            specialists: &[],
        },
        &[],
        EventThreadLink {
            thread_root_event_id: None,
            reply_to_event_id: Some(&reply_b.id),
        },
    )?;
    assert_eq!(
        reply_c.thread_root_event_id.as_deref(),
        Some(root_a.id.as_str())
    );
    assert_eq!(
        reply_c.reply_to_event_id.as_deref(),
        Some(reply_b.id.as_str())
    );
    assert_eq!(reply_c.causation_id, None);

    // Passing B as explicit threadRootEventId also flattens to A.
    let (reply_d, _) = store.post_room_message(
        &group.id,
        Some(&human_id),
        "Reply D",
        None,
        MessageTargets {
            membership_ids: &[],
            specialists: &[],
        },
        &[],
        EventThreadLink {
            thread_root_event_id: Some(&reply_b.id),
            reply_to_event_id: None,
        },
    )?;
    assert_eq!(
        reply_d.thread_root_event_id.as_deref(),
        Some(root_a.id.as_str())
    );
    assert_eq!(reply_d.reply_to_event_id, None);

    // Verify read paths (page_events, event(), search()) all populate both thread fields.
    let paged = store.page_events(&group.id, None, 20)?;
    let paged_c = paged.events.iter().find(|e| e.id == reply_c.id).unwrap();
    assert_eq!(
        paged_c.thread_root_event_id.as_deref(),
        Some(root_a.id.as_str())
    );
    assert_eq!(
        paged_c.reply_to_event_id.as_deref(),
        Some(reply_b.id.as_str())
    );
    let fetched_c = store.event(&group.id, &reply_c.id)?.unwrap();
    assert_eq!(fetched_c.thread_root_event_id, reply_c.thread_root_event_id);
    assert_eq!(fetched_c.reply_to_event_id, reply_c.reply_to_event_id);
    let searched = store.search("Reply C", 10)?;
    assert_eq!(searched[0].id, reply_c.id);
    assert_eq!(
        searched[0].thread_root_event_id.as_deref(),
        Some(root_a.id.as_str())
    );
    assert_eq!(
        searched[0].reply_to_event_id.as_deref(),
        Some(reply_b.id.as_str())
    );

    // Validation failures: missing event, cross-conversation event, and mismatched root/reply.
    let missing_err = store
        .post_room_message(
            &group.id,
            Some(&human_id),
            "bad",
            None,
            MessageTargets {
                membership_ids: &[],
                specialists: &[],
            },
            &[],
            EventThreadLink {
                thread_root_event_id: None,
                reply_to_event_id: Some("event:does-not-exist"),
            },
        )
        .unwrap_err();
    assert_eq!(missing_err.to_string(), "thread_event_not_found");

    let (other_event, _) = store.post_room_message(
        &other.id,
        Some(&other_human_id),
        "Other room msg",
        None,
        MessageTargets {
            membership_ids: &[],
            specialists: &[],
        },
        &[],
        EventThreadLink::default(),
    )?;
    let cross_err = store
        .post_room_message(
            &group.id,
            Some(&human_id),
            "cross",
            None,
            MessageTargets {
                membership_ids: &[],
                specialists: &[],
            },
            &[],
            EventThreadLink {
                thread_root_event_id: Some(&other_event.id),
                reply_to_event_id: None,
            },
        )
        .unwrap_err();
    assert_eq!(cross_err.to_string(), "thread_conversation_mismatch");

    let (root_z, _) = store.post_room_message(
        &group.id,
        Some(&human_id),
        "Root Z",
        None,
        MessageTargets {
            membership_ids: &[],
            specialists: &[],
        },
        &[],
        EventThreadLink::default(),
    )?;
    let mismatch_err = store
        .post_room_message(
            &group.id,
            Some(&human_id),
            "mismatch",
            None,
            MessageTargets {
                membership_ids: &[],
                specialists: &[],
            },
            &[],
            EventThreadLink {
                thread_root_event_id: Some(&root_z.id),
                reply_to_event_id: Some(&reply_b.id),
            },
        )
        .unwrap_err();
    assert_eq!(mismatch_err.to_string(), "thread_root_mismatch");

    // Critical safety invariant: deleting Root A via delete_posted_message MUST NOT
    // cascade-delete quote-replies B/C/D because they use thread fields, NOT causation_id!
    store.delete_posted_message(&group.id, &root_a.id, &human_id)?;
    assert!(store.event(&group.id, &root_a.id)?.is_none());
    assert!(store.event(&group.id, &reply_b.id)?.is_some());
    assert!(store.event(&group.id, &reply_c.id)?.is_some());
    assert!(store.event(&group.id, &reply_d.id)?.is_some());
    Ok(())
}

#[test]
fn group_speaking_permission_and_thread_notices_enforce_assistant_rooting() -> StoreResult<()> {
    use crate::room_verbs::{SayParams, room_say};

    let store = ConversationStore::open_in_memory()?;
    let group = store.ensure_default_local_group()?;
    let human_id = membership_of(&group, PrincipalKind::Human).id;
    let assistant = store.add_member(
        &group.id,
        Principal {
            id: "agent:antigravity".into(),
            kind: PrincipalKind::Agent,
            display_name: "Antigravity".into(),
            agent_id: Some("antigravity".into()),
            created_at_unix_ms: 1,
        },
        MembershipAccess::Member,
    )?;
    let subagent = store.add_member(
        &group.id,
        Principal {
            id: "agent:codex".into(),
            kind: PrincipalKind::Agent,
            display_name: "Codex".into(),
            agent_id: Some("codex".into()),
            created_at_unix_ms: 2,
        },
        MembershipAccess::Member,
    )?;
    let rev = store.get(&group.id)?.revision;
    store.set_conversation_assistant(&group.id, &human_id, rev, Some(&assistant.id))?;

    // Human and Assistant can post top-level main-chat bubbles.
    let (human_bubble, _) = store.post_room_message(
        &group.id,
        Some(&human_id),
        "Please split the work",
        None,
        MessageTargets {
            membership_ids: &[],
            specialists: &[],
        },
        &[],
        EventThreadLink::default(),
    )?;
    let (assistant_bubble, _) = store.post_room_message(
        &group.id,
        Some(&assistant.id),
        "Starting parallel audit now.",
        None,
        MessageTargets {
            membership_ids: &[],
            specialists: &[],
        },
        &[],
        EventThreadLink::default(),
    )?;

    // Subagent cannot post a top-level main-chat bubble.
    let top_err = store
        .post_room_message(
            &group.id,
            Some(&subagent.id),
            "Unauthorized top-level noise",
            None,
            MessageTargets {
                membership_ids: &[],
                specialists: &[],
            },
            &[],
            EventThreadLink::default(),
        )
        .unwrap_err();
    assert_eq!(top_err.to_string(), "subagent_thread_root_required");

    // Subagent cannot post under a Human-authored Thread root.
    let human_root_err = store
        .post_room_message(
            &group.id,
            Some(&subagent.id),
            "Replying under human bubble",
            None,
            MessageTargets {
                membership_ids: &[],
                specialists: &[],
            },
            &[],
            EventThreadLink {
                thread_root_event_id: None,
                reply_to_event_id: Some(&human_bubble.id),
            },
        )
        .unwrap_err();
    assert_eq!(
        human_root_err.to_string(),
        "subagent_requires_assistant_thread_root"
    );

    // Subagent CAN post inside the Assistant's Thread root.
    let (subagent_reply, _) = store.post_room_message(
        &group.id,
        Some(&subagent.id),
        "Audit complete: schema looks clean.",
        None,
        MessageTargets {
            membership_ids: &[],
            specialists: &[],
        },
        &[],
        EventThreadLink {
            thread_root_event_id: Some(&assistant_bubble.id),
            reply_to_event_id: None,
        },
    )?;
    assert_eq!(
        subagent_reply.thread_root_event_id.as_deref(),
        Some(assistant_bubble.id.as_str())
    );

    // Subagent CAN also quote-reply to another reply inside the Assistant's Thread via room_say
    // and opt into a lightweight main-chat jump reminder (`notify_main_chat = true`).
    let say_out = room_say(
        &store,
        &SayParams {
            room: Some(group.id.clone()),
            message: Some("Follow-up finding ready for review".into()),
            author_membership_id: Some(subagent.id.clone()),
            reply_to_event_id: Some(subagent_reply.id.clone()),
            notify_main_chat: true,
            ..Default::default()
        },
    )?;
    assert_eq!(
        say_out.thread_root_event_id.as_deref(),
        Some(assistant_bubble.id.as_str())
    );
    assert_eq!(
        say_out.reply_to_event_id.as_deref(),
        Some(subagent_reply.id.as_str())
    );
    let notice_id = say_out
        .thread_notice_event_id
        .expect("notify_main_chat must emit a top-level thread notice");
    let notice_event = store.event(&group.id, &notice_id)?.unwrap();
    assert_eq!(notice_event.thread_root_event_id, None);
    assert_eq!(notice_event.reply_to_event_id, None);
    assert_eq!(notice_event.kind, EventKind::Message);
    assert!(notice_event.finalized);
    let notice_meta: Value = serde_json::from_str(&notice_event.parts[0].content)?;
    assert_eq!(notice_meta["kind"], "dynamic-room.thread-notice");
    assert_eq!(notice_meta["threadRootEventId"], assistant_bubble.id);
    assert_eq!(notice_meta["targetEventId"], say_out.event_id);
    assert_eq!(notice_meta["summary"], "Follow-up finding ready for review");

    // Verify 0 direct turns were enqueued for the thread notice.
    let turn_count: i64 = store.with_connection(|db| {
        Ok(db.query_row(
            "SELECT COUNT(*) FROM direct_turns WHERE source_event_id=?1",
            params![notice_id],
            |r| r.get(0),
        )?)
    })?;
    assert_eq!(turn_count, 0);

    // Assistant can also post a standalone thread notice pointing to subagent_reply.
    let asst_notice = store.post_thread_notice(
        &group.id,
        Some(&assistant.id),
        &subagent_reply.id,
        None,
        Some("Codex posted the audit result"),
    )?;
    assert_eq!(asst_notice.thread_root_event_id, None);
    let asst_meta: Value = serde_json::from_str(&asst_notice.parts[0].content)?;
    assert_eq!(asst_meta["kind"], "dynamic-room.thread-notice");
    assert_eq!(asst_meta["threadRootEventId"], assistant_bubble.id);
    assert_eq!(asst_meta["targetEventId"], subagent_reply.id);
    assert_eq!(asst_meta["summary"], "Codex posted the audit result");

    // Omitting `threadRootEventId` and `summary` auto-resolves root from SQLite and
    // auto-extracts a clean 1-line summary (stripped of markdown/JSON/code fences, <= 120 chars).
    let markdown_body = "```json\n{\"internal\": true}\n```\n\n## **Schema** [audit](https://example.invalid) — verified `events_thread_root_idx` cleanly with extra details that exceed one hundred and twenty characters in total length for truncation check\n- Second line ignored";
    let (md_reply, _) = store.post_room_message(
        &group.id,
        Some(&subagent.id),
        markdown_body,
        None,
        MessageTargets {
            membership_ids: &[],
            specialists: &[],
        },
        &[],
        EventThreadLink {
            thread_root_event_id: Some(&assistant_bubble.id),
            reply_to_event_id: None,
        },
    )?;
    let auto_notice =
        store.post_thread_notice(&group.id, Some(&subagent.id), &md_reply.id, None, None)?;
    assert_eq!(auto_notice.thread_root_event_id, None);
    let auto_meta: Value = serde_json::from_str(&auto_notice.parts[0].content)?;
    assert_eq!(auto_meta["threadRootEventId"], assistant_bubble.id);
    assert_eq!(auto_meta["targetEventId"], md_reply.id);
    let auto_summary = auto_meta["summary"].as_str().unwrap();
    assert!(auto_summary.starts_with("Schema audit — verified events_thread_root_idx"));
    assert!(auto_summary.chars().count() <= 120);
    assert!(auto_summary.ends_with('…'));
    assert!(!auto_summary.contains("```"));
    assert!(!auto_summary.contains("**"));
    assert!(!auto_summary.contains("##"));
    assert!(!auto_summary.contains("internal"));

    // 1:1 DM (is_group == false) does not block agent top-level messages.
    let dm = store.create_conversation("Direct", owner())?;
    let dm_agent = store.add_member(
        &dm.id,
        Principal {
            id: "agent:codex".into(),
            kind: PrincipalKind::Agent,
            display_name: "Codex".into(),
            agent_id: Some("codex".into()),
            created_at_unix_ms: 3,
        },
        MembershipAccess::Member,
    )?;
    let (dm_msg, _) = store.post_room_message(
        &dm.id,
        Some(&dm_agent.id),
        "Direct reply",
        None,
        MessageTargets {
            membership_ids: &[],
            specialists: &[],
        },
        &[],
        EventThreadLink::default(),
    )?;
    assert_eq!(dm_msg.thread_root_event_id, None);
    Ok(())
}

#[test]
fn queued_messages_group_multi_mentions_and_cancel_recalls_text_and_thread_coords()
-> StoreResult<()> {
    let store = ConversationStore::open_in_memory()?;
    let group = store.ensure_default_local_group()?;
    let owner_id = membership_of(&group, PrincipalKind::Human).id;
    let assistant = store.add_member(
        &group.id,
        Principal {
            id: "agent:antigravity".into(),
            kind: PrincipalKind::Agent,
            display_name: "Antigravity".into(),
            agent_id: Some("antigravity".into()),
            created_at_unix_ms: 1,
        },
        MembershipAccess::Member,
    )?;
    let codex = store.add_member(
        &group.id,
        Principal {
            id: "agent:codex".into(),
            kind: PrincipalKind::Agent,
            display_name: "Codex".into(),
            agent_id: Some("codex".into()),
            created_at_unix_ms: 2,
        },
        MembershipAccess::Member,
    )?;
    let rev = store.get(&group.id)?.revision;
    store.set_conversation_assistant(&group.id, &owner_id, rev, Some(&assistant.id))?;

    let (asst_root, _) = store.post_room_message(
        &group.id,
        Some(&assistant.id),
        "Root thread",
        None,
        MessageTargets {
            membership_ids: &[],
            specialists: &[],
        },
        &[],
        EventThreadLink::default(),
    )?;

    // Multi-mention queued post inside Thread.
    let (multi_ev, multi_turns) = store.post_room_message(
        &group.id,
        Some(&owner_id),
        "## Follow up\nCheck **schema** carefully",
        None,
        MessageTargets {
            membership_ids: &[assistant.id.clone(), codex.id.clone()],
            specialists: &[],
        },
        &[],
        EventThreadLink {
            thread_root_event_id: None,
            reply_to_event_id: Some(&asst_root.id),
        },
    )?;
    assert_eq!(multi_turns.len(), 2);

    // Image-only queued post.
    let img1 = ImageAttachment {
        path: "fixtures/a.png".into(),
        name: "a.png".into(),
        media_type: "image/png".into(),
        byte_size: 42,
    };
    let img2 = ImageAttachment {
        path: "fixtures/b.png".into(),
        name: "b.png".into(),
        media_type: "image/png".into(),
        byte_size: 84,
    };
    let (img_ev, img_turns) = store.post_room_message(
        &group.id,
        Some(&owner_id),
        "",
        None,
        MessageTargets {
            membership_ids: std::slice::from_ref(&codex.id),
            specialists: &[],
        },
        &[img1, img2],
        EventThreadLink::default(),
    )?;
    assert_eq!(img_turns.len(), 1);

    let queued = store.queued_messages(&group.id)?;
    assert_eq!(queued.len(), 2);
    assert_eq!(queued[0].queue_id, multi_ev.id);
    assert_eq!(queued[0].event_id, multi_ev.id);
    assert_eq!(queued[0].turn_ids.len(), 2);
    assert_eq!(
        queued[0].membership_ids,
        vec![assistant.id.clone(), codex.id.clone()]
    );
    assert_eq!(queued[0].agent_ids, vec!["antigravity", "codex"]);
    assert_eq!(queued[0].preview, "Follow up");
    assert_eq!(queued[0].text, "## Follow up\nCheck **schema** carefully");
    assert!(!queued[0].has_images);
    assert_eq!(
        queued[0].thread_root_event_id.as_deref(),
        Some(asst_root.id.as_str())
    );
    assert_eq!(
        queued[0].reply_to_event_id.as_deref(),
        Some(asst_root.id.as_str())
    );

    assert_eq!(queued[1].event_id, img_ev.id);
    assert!(queued[1].has_images);
    assert_eq!(queued[1].preview, "2 张图片");
    assert_eq!(queued[1].text, "");

    // Non-owner cannot cancel queued messages.
    let err = store
        .cancel_queued_message(&group.id, &codex.id, &multi_ev.id)
        .unwrap_err();
    assert_eq!(err.to_string(), "local_owner_required");

    // Owner cancels multi_ev: deletes pending turns AND unexecuted user event, recalls text + thread coords.
    let cancelled = store.cancel_queued_message(&group.id, &owner_id, &multi_ev.id)?;
    assert_eq!(
        cancelled,
        CancelQueuedOutcome::Cancelled {
            event_id: multi_ev.id.clone(),
            text: "## Follow up\nCheck **schema** carefully".to_owned(),
            thread_root_event_id: Some(asst_root.id.clone()),
            reply_to_event_id: Some(asst_root.id.clone()),
        }
    );
    assert!(store.event(&group.id, &multi_ev.id)?.is_none());
    assert!(store.event(&group.id, &asst_root.id)?.is_some());
    assert_eq!(store.queued_messages(&group.id)?.len(), 1);

    // Once claimed/running, cancel returns AlreadyDispatched and preserves the event.
    let claimed = store
        .claim_next_pending_direct_turn(&group.id, &codex.id)?
        .expect("img turn should claim");
    assert_eq!(claimed.turn.source_event_id, img_ev.id);
    let late = store.cancel_queued_message(&group.id, &owner_id, &img_ev.id)?;
    assert_eq!(late, CancelQueuedOutcome::AlreadyDispatched);
    assert!(store.event(&group.id, &img_ev.id)?.is_some());
    Ok(())
}
