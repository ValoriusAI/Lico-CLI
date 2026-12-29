//! Native stores are synthetic; assertions target the CLI's projected JSON.

use super::test_support::*;

fn parse(adapter: HistoryAdapter, path: &Path, config: HistoryScanConfig) -> Vec<Value> {
    parse_history_file(
        adapter,
        path,
        "fixture",
        &fs::metadata(path).unwrap(),
        config,
    )
}

fn devin_store(dir: &Path) -> (PathBuf, Connection) {
    let path = dir.join("sessions.db");
    let db = Connection::open(&path).unwrap();
    db.execute_batch("
        CREATE TABLE sessions(id TEXT PRIMARY KEY, working_directory TEXT, model TEXT, created_at INTEGER,
                              last_activity_at INTEGER, title TEXT, main_chain_id INTEGER, hidden INTEGER);
        CREATE INDEX activity ON sessions(last_activity_at DESC);
        CREATE TABLE message_nodes(session_id TEXT, node_id INTEGER, parent_node_id INTEGER,
                                   chat_message TEXT, created_at INTEGER);
        CREATE INDEX branch ON message_nodes(session_id,node_id);
    ").unwrap();
    (path, db)
}

fn session(db: &Connection, id: &str, time: i64, head: Option<i64>, hidden: bool) {
    db.execute("INSERT INTO sessions VALUES (?1,'/work/repo','fixture-model',1796726000,?2,'Fix the bug',?3,?4)",
        rusqlite::params![id,time,head,hidden]).unwrap();
}

fn node(db: &Connection, id: &str, n: i64, parent: Option<i64>, chat: Value) {
    db.execute(
        "INSERT INTO message_nodes VALUES (?1,?2,?3,?4,1796726953)",
        rusqlite::params![id, n, parent, chat.to_string()],
    )
    .unwrap();
}

#[test]
fn devin_projects_visible_active_branch_and_native_session_facts() {
    let dir = temp_dir("devin-branch");
    let (path, db) = devin_store(&dir);
    session(&db, "wanted", 1796726953, Some(3), false);
    session(&db, "hidden", 1796727000, None, true);
    node(
        &db,
        "wanted",
        1,
        None,
        json!({"role":"user","content":"hello devin","message_id":"native-user"}),
    );
    node(
        &db,
        "wanted",
        2,
        Some(1),
        json!({"role":"system","content":"noise"}),
    );
    node(
        &db,
        "wanted",
        3,
        Some(2),
        json!({"role":"assistant","content":[{"type":"text","text":"working on it"}]}),
    );
    node(
        &db,
        "wanted",
        4,
        Some(1),
        json!({"role":"assistant","content":"abandoned branch"}),
    );
    node(
        &db,
        "hidden",
        1,
        None,
        json!({"role":"user","content":"hidden message"}),
    );

    let sessions = parse(
        HistoryAdapter::Devin,
        &path,
        HistoryScanConfig::from_params(&json!({})),
    );
    assert_eq!(sessions.len(), 1);
    let s = &sessions[0];
    assert_eq!(s["nativeSessionId"], "wanted");
    assert_eq!(s["title"], "Fix the bug");
    assert!(s.get("subagentTitle").is_none());
    #[cfg(unix)]
    assert_eq!(s["cwd"], "/work/repo");
    assert_eq!(s["model"], "fixture-model");
    assert!(s["createdAt"].as_str().unwrap().starts_with("2026-"));
    assert_eq!(s["messages"][1]["createdAt"], s["updatedAt"]);
    let msgs = s["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0]["id"], "native-user");
    assert_eq!(msgs[0]["text"], "hello devin");
    assert_eq!(msgs[1]["id"], "devin-node-3");
    assert_eq!(msgs[1]["text"], "working on it");
    assert!(
        parse(
            HistoryAdapter::Devin,
            &path,
            HistoryScanConfig::from_params(&json!({"sessionId":"hidden"}))
        )
        .is_empty()
    );
}

#[test]
fn devin_recent_list_is_ten_newest_and_catalog_reads_only_metadata() {
    let dir = temp_dir("devin-recent");
    let (path, db) = devin_store(&dir);
    for n in 0..110 {
        let id = format!("s{n}");
        session(&db, &id, n + 100, None, false);
        node(&db, &id, 1, None, json!({"role":"user","content":id}));
    }
    let sessions = parse(
        HistoryAdapter::Devin,
        &path,
        HistoryScanConfig::from_params(&json!({})),
    );
    assert_eq!(sessions.len(), 10);
    assert_eq!(sessions[0]["nativeSessionId"], "s109");
    assert_eq!(sessions[9]["nativeSessionId"], "s100");

    // No payload columns: only an actual metadata-only catalog can list rows.
    db.execute_batch("DROP TABLE message_nodes; CREATE TABLE message_nodes(unreadable);")
        .unwrap();
    let params = json!({"root":dir.to_string_lossy(),"rootKind":"devin-cli-sessions"});
    let catalog = catalog::load_session_catalog(HistoryAdapter::Devin, &params, SystemTime::now());
    assert_eq!(catalog.sessions.len(), 100);
    assert_eq!(catalog.sessions[0].native_session_id, "s109");
}

#[test]
fn devin_exact_and_scoped_hydration_seek_only_the_requested_ids_and_node_tail() {
    let dir = temp_dir("devin-tail");
    let (path, mut db) = devin_store(&dir);
    let tx = db.transaction().unwrap();
    session(&tx, "wanted", 200, Some(450), false);
    session(&tx, "other", 300, None, false);
    // Enumerating every session ID would fail on this unrelated row.
    tx.execute_batch("UPDATE sessions SET id=x'ff' WHERE id='other';")
        .unwrap();
    for n in 1..=450 {
        node(
            &tx,
            "wanted",
            n,
            (n > 1).then_some(n - 1),
            json!({"role":"user","content":format!("turn {n}")}),
        );
    }
    // An unbounded walk of the selected branch would fail before projection.
    tx.execute_batch("UPDATE message_nodes SET chat_message=x'ff' WHERE node_id <= 50;")
        .unwrap();
    tx.commit().unwrap();
    let open = parse(
        HistoryAdapter::Devin,
        &path,
        HistoryScanConfig::from_params(&json!({"sessionId":"wanted"})),
    );
    assert_eq!(open.len(), 1);
    assert_eq!(open[0]["nativeSessionId"], "wanted");
    let msgs = open[0]["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 400);
    assert_eq!(msgs[0]["text"], "turn 51");
    assert_eq!(msgs[399]["text"], "turn 450");

    db.execute_batch("UPDATE message_nodes SET chat_message=x'ff' WHERE node_id <= 444;")
        .unwrap();
    let mut page = HistoryScanConfig::from_params(&json!({}));
    page.hydrate_session_ids.insert("wanted".into());
    let preview = parse(HistoryAdapter::Devin, &path, page);
    assert_eq!(preview.len(), 1);
    assert_eq!(preview[0]["messages"].as_array().unwrap().len(), 6);
    assert_eq!(preview[0]["messages"][0]["text"], "turn 445");

    // One native node may fan out into several canonical bodies. This
    // must not expand a browse preview beyond six projected messages.
    let blocks = json!({"role":"assistant", "content": ["a","b","c","d","e","f","g"]});
    db.execute(
        "UPDATE message_nodes SET chat_message=?1 WHERE node_id=450",
        [blocks.to_string()],
    )
    .unwrap();
    let mut page = HistoryScanConfig::from_params(&json!({}));
    page.hydrate_session_ids.insert("wanted".into());
    let preview = parse(HistoryAdapter::Devin, &path, page);
    let msgs = preview[0]["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 6);
    assert_eq!(msgs[0]["text"], "b");
}

#[test]
fn factory_projects_session_start_and_only_visible_nonempty_turns() {
    let dir = temp_dir("factory-facts");
    let path = dir.join("locator.jsonl");
    let header =
        json!({"type":"session_start","id":"declared","title":"Factory chat","cwd":"/work/app"});
    let cfg = HistoryScanConfig::from_params(&json!({}));
    fs::write(&path, header.to_string()).unwrap();
    assert!(parse(HistoryAdapter::Factory, &path, cfg.clone()).is_empty());

    let lines = [
        header,
        json!({"type":"message","id":"m1","timestamp":"2025-01-10T12:00:00Z","message":{"role":"user","content":"build it"}}),
        json!({"type":"message","id":"m2","timestamp":"2025-01-10T12:01:00Z","message":{"role":"assistant","content":[{"type":"text","text":"done"}]}}),
        json!({"type":"message","timestamp":"2025-01-10T12:02:00Z","message":{"visibility":"hidden","role":"user","content":"hidden"}}),
        json!({"type":"message","hookEventName":"pre-hook","message":{"role":"user","content":"hook"}}),
        json!({"type":"message","message":{"role":"assistant","content":"  "}}),
    ];
    fs::write(
        &path,
        lines
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    let sessions = parse(HistoryAdapter::Factory, &path, cfg);
    assert_eq!(sessions.len(), 1);
    let s = &sessions[0];
    assert_eq!(s["nativeSessionId"], "declared");
    assert_eq!(s["title"], "Factory chat");
    #[cfg(unix)]
    assert_eq!(s["cwd"], "/work/app");
    assert_eq!(s["createdAt"], "2025-01-10T12:00:00Z");
    assert_eq!(s["updatedAt"], "2025-01-10T12:01:00Z");
    assert_eq!(s["messages"].as_array().unwrap().len(), 2);
    assert_eq!(s["messages"][0]["text"], "build it");
    assert_eq!(s["messages"][0]["id"], "m1");
    assert_eq!(s["messages"][1]["text"], "done");
    let mismatch = conversation_list(&json!({
        "agent":"factory", "root":path, "sessionId":"locator"
    }))
    .unwrap_err();
    assert_eq!(
        mismatch.to_string(),
        "native_history_session_identity_mismatch"
    );
}

#[test]
fn factory_catalog_does_not_decode_the_middle_of_transcripts() {
    let dir = temp_dir("factory-header");
    let path = dir.join("locator.jsonl");
    let mut data =
        b"{\"type\":\"session_start\",\"id\":\"recorded\",\"title\":\"Factory\"}\n".to_vec();
    data.resize(256 * 1024, 0xff); // Would fail any UTF-8 transcript decoder.
    data.extend_from_slice(b"\n{\"type\":\"message\",\"timestamp\":\"2025-01-10T12:01:00Z\",\"message\":{\"role\":\"assistant\",\"content\":\"done\"}}\n");
    fs::write(&path, data).unwrap();
    let catalog = catalog::load_session_catalog(
        HistoryAdapter::Factory,
        &json!({"root":dir.to_string_lossy()}),
        SystemTime::now(),
    );
    assert_eq!(catalog.sessions.len(), 1);
    let s = &catalog.sessions[0];
    assert_eq!(s.native_session_id, "recorded");
    assert_eq!(s.title.as_deref(), Some("Factory"));
    assert_eq!(system_time(s.updated_at.unwrap()), "2025-01-10T12:01:00Z");
}

#[test]
fn factory_retains_bounded_tail_with_distinct_structured_activity() {
    let dir = temp_dir("factory-cards");
    let path = dir.join("fallback-id.jsonl");
    let mut records: Vec<_> = (0..405)
        .map(|i| {
            json!({"type":"message","message":{"role":"user","content":format!("turn {i}")}})
                .to_string()
        })
        .collect();
    records.push(
        json!({"type":"message","id":"assistant","message":{"role":"assistant","content":[
            {"type":"thinking","thinking":"private"},
            {"type":"tool_use","id":"call","name":"fixture","input":{}},
            {"type":"tool_result","tool_use_id":"call","content":"result"}
        ]}})
        .to_string(),
    );
    fs::write(&path, records.join("\n")).unwrap();
    let sessions = parse(
        HistoryAdapter::Factory,
        &path,
        HistoryScanConfig::from_params(&json!({})),
    );
    let s = &sessions[0];
    assert_eq!(s["nativeSessionId"], "fallback-id");
    let msgs = s["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 400);
    assert_eq!(msgs[0]["text"], "turn 8");
    assert_eq!(msgs[0]["id"], "factory-message-8");
    assert_eq!(msgs[397]["cardType"], "reasoning");
    assert_eq!(msgs[398]["cardType"], "tool-call");
    assert_eq!(msgs[399]["cardType"], "tool-result");
    assert_ne!(msgs[397]["id"], msgs[398]["id"]);
    assert_ne!(msgs[398]["id"], msgs[399]["id"]);
}

#[test]
fn devin_browse_keeps_agent_replies_and_recovers_text_behind_tool_activity() {
    let home = temp_dir("devin-browse");
    let cli = home.join(".local/share/devin/cli");
    fs::create_dir_all(&cli).unwrap();
    let (_, db) = devin_store(&cli);
    db.execute_batch(
        "PRAGMA journal_mode=WAL; CREATE INDEX idx_sessions_hidden ON sessions(hidden);",
    )
    .unwrap();
    for (id, head) in [("tool-tail", 10), ("reply-tail", 8)] {
        session(&db, id, 1796726953, Some(head), false);
        node(
            &db,
            id,
            1,
            None,
            json!({"role":"user","content":"Original question"}),
        );
        for n in 2..=head {
            let body = if n == 2 || id == "reply-tail" {
                json!({"role":"assistant","content":"Progress"})
            } else {
                json!({"role":"tool","content":"Tool output"})
            };
            node(&db, id, n, Some(n - 1), body);
        }
    }
    let params = json!({"agent":"devin","homeDir":home.as_ref(),"limit":2});
    let listed = conversation_list(&params).unwrap();
    let sessions = listed["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    for s in sessions {
        assert_eq!(
            OffsetDateTime::parse(s["updatedAt"].as_str().unwrap(), &Rfc3339)
                .unwrap()
                .unix_timestamp(),
            1796726953
        );
        let messages = s["messages"].as_array().unwrap();
        assert!(messages.len() <= 6);
        assert!(messages.iter().any(|m| m["text"] == "Progress"));
    }
    let exact = conversation_list(
        &json!({"agent":"devin","homeDir":home.as_ref(),"sessionId":"tool-tail"}),
    )
    .unwrap();
    assert_eq!(exact["sessions"][0]["messageCount"], 10);
}

#[test]
fn antigravity_browse_uses_both_stores_and_excludes_child_tasks() {
    let home = temp_dir("antigravity-both");
    let bridge = home.join(".gemini/antigravity");
    let cli = home.join(".gemini/antigravity-cli");
    for (root, id) in [
        (&bridge, "parent-ag"),
        (&bridge, "child-ag"),
        (&cli, "session-cli"),
    ] {
        let dir = root.join("brain").join(id).join(".system_generated/logs");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("transcript.jsonl"), [
            json!({"type":"USER_INPUT","step_index":0,"source":"USER_EXPLICIT","content":"Editor context\n<USER_REQUEST>Real prompt</USER_REQUEST>\nSession metadata","created_at":"2026-05-12T08:00:00Z"}),
            json!({"type":"GENERIC","source":"MODEL","content":"unrelated command output"}),
            json!({"type":"SYSTEM_MESSAGE","source":"SYSTEM","content":"system only"}),
            json!({"type":"PLANNER_RESPONSE","thinking":"not visible","tool_calls":[]}),
            json!({"type":"PLANNER_RESPONSE","step_index":4,"source":"MODEL","content":"Visible answer","created_at":"2026-05-12T08:01:00Z"}),
        ].map(|v|v.to_string()).join("\n")).unwrap();
    }
    let db = Connection::open(bridge.join("conversation_summaries.db")).unwrap();
    db.execute_batch("CREATE TABLE conversation_summaries(conversation_id TEXT PRIMARY KEY,title TEXT, preview TEXT, last_modified_time DATETIME, parent_conversation_id TEXT);
        INSERT INTO conversation_summaries VALUES ('parent-ag','Transport audit','Preview','2026-05-12 08:03:00.217+00:00',NULL),
          ('child-ag','','','2026-05-12 08:04:00+00:00','parent-ag');").unwrap();
    let params = json!({"agent":"antigravity","homeDir":home.as_ref(),"limit":10,
        "historyProjectionCacheRoot":home.join("projections")});
    let listed = conversation_list(&params).unwrap();
    let sessions = listed["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    for (id, title) in [
        ("parent-ag", "Transport audit"),
        ("session-cli", "Real prompt"),
    ] {
        let session = sessions
            .iter()
            .find(|s| s["nativeSessionId"] == id)
            .unwrap();
        assert_eq!(session["title"], title);
        assert_eq!(session["createdAt"], "2026-05-12T08:00:00Z");
        assert_eq!(
            session["updatedAt"],
            if id == "parent-ag" {
                "2026-05-12T08:03:00Z"
            } else {
                "2026-05-12T08:01:00Z"
            }
        );
        assert_eq!(session["messageCount"], 2);
        assert_eq!(session["messages"][0]["text"], "Real prompt");
        assert_eq!(session["messages"][1]["text"], "Visible answer");
        let exact = conversation_list(
            &json!({"agent":"antigravity","homeDir":home.as_ref(),"sessionId":id}),
        )
        .unwrap();
        assert_eq!(exact["sources"]["filesSeen"], 1);
        assert_eq!(exact["sessions"][0]["messages"], session["messages"]);
    }
    db.execute_batch(
        "UPDATE conversation_summaries SET title='Second title',
        last_modified_time='2026-05-12 09:00:00+00:00' WHERE conversation_id='parent-ag'",
    )
    .unwrap();
    let (warm, counters) = catalog::conversation_list_from_catalog_inner(
        HistoryAdapter::Antigravity,
        "antigravity",
        &params,
        &HistoryScanConfig::from_params(&params),
    );
    assert_eq!(counters.cache_hits, 2);
    let parent = warm["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["nativeSessionId"] == "parent-ag")
        .unwrap();
    assert_eq!(parent["title"], "Second title");
    assert_eq!(parent["updatedAt"], "2026-05-12T09:00:00Z");
    let roots = history_roots(HistoryAdapter::Antigravity, &params);
    for id in ["gone", "../parent-ag"] {
        let scan = HistoryScanConfig::from_params(&json!({"sessionId":id}));
        let missing = discover_history_files(
            HistoryAdapter::Antigravity,
            &roots,
            scan.discovery_options(),
        );
        assert!(missing.candidates.is_empty());
        assert_eq!(missing.directory_entries_seen, 0);
    }
}

#[test]
fn copilot_opens_the_indexed_event_log_instead_of_an_empty_directory() {
    let home = temp_dir("copilot-events");
    let root = home.join(".copilot");
    let state = root.join("session-state");
    for id in ["missing", "available"] {
        fs::create_dir_all(state.join(id)).unwrap();
    }
    let db = Connection::open(root.join("session-store.db")).unwrap();
    db.execute_batch(
        "CREATE TABLE sessions(id TEXT PRIMARY KEY,summary TEXT,updated_at TEXT);
        INSERT INTO sessions VALUES ('missing',NULL,'2026-06-14T02:00:00Z'),
        ('available','Transport review','2026-06-13T02:00:00Z');",
    )
    .unwrap();
    fs::write(
        state.join("available/events.jsonl"),
        [
            json!({"type":"session.start","data":{"sessionId":"available"}}),
            json!({"type":"user.message","data":{"content":"Hello"}}),
            json!({"type":"assistant.message","data":{"content":"Ready"}}),
        ]
        .map(|v| v.to_string())
        .join("\n"),
    )
    .unwrap();
    let listed =
        conversation_list(&json!({"agent":"copilot","homeDir":home.as_ref(),"limit":1})).unwrap();
    let s = &listed["sessions"][0];
    assert_eq!(s["nativeSessionId"], "available");
    assert_eq!(s["title"], "Transport review");
    assert_eq!(s["messages"][1]["text"], "Ready");
    let exact = conversation_list(
        &json!({"agent":"copilot","homeDir":home.as_ref(),"sessionId":"available"}),
    )
    .unwrap();
    assert_eq!(exact["sessions"][0]["messages"], s["messages"]);
}

#[test]
fn oversized_native_logs_keep_bounded_head_and_tail_with_stable_message_ids() {
    use std::io::{Seek, SeekFrom, Write};

    for (adapter, kind, relative, first, last) in [
        (
            HistoryAdapter::Antigravity,
            "antigravity-cli",
            "brain/large-session/.system_generated/logs/transcript.jsonl",
            json!({"type":"USER_INPUT","content":"Opening question"}),
            json!({"type":"PLANNER_RESPONSE","content":"Final reply"}),
        ),
        (
            HistoryAdapter::Copilot,
            "copilot-cli-session-store",
            "session-state/large-session/events.jsonl",
            json!({"type":"user.message","data":{"content":"Opening question"}}),
            json!({"type":"assistant.message","data":{"content":"Final reply"}}),
        ),
    ] {
        let home = temp_dir("sparse-native-log");
        let path = home.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut log = fs::File::create(&path).unwrap();
        writeln!(log, "{first}").unwrap();
        log.seek(SeekFrom::Start(32 * 1024 * 1024)).unwrap();
        writeln!(log, "\n{first}").unwrap();
        log.seek(SeekFrom::Start(64 * 1024 * 1024)).unwrap();
        write!(log, "\n{last}\n{{").unwrap();
        drop(log);
        let read = |params| {
            parse_history_file(
                adapter,
                &path,
                kind,
                &fs::metadata(&path).unwrap(),
                HistoryScanConfig::from_params(&params),
            )
            .remove(0)
        };
        let browse = read(json!({}));
        let exact = read(json!({"sessionId":"large-session"}));
        assert_eq!(browse["messages"], exact["messages"]);
        assert_eq!(browse["messageCount"], 2);
        assert_eq!(browse["title"], "Opening question");
        assert_eq!(browse["messages"][1]["text"], "Final reply");
        assert_eq!(browse["nativeSessionId"], "large-session");
    }
}
