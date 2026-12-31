//! Desktop contract through the shipped executable, not a dispatcher mock.
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::PathBuf,
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

fn private_dir(path: impl AsRef<std::path::Path>) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder.recursive(true).create(path)
}

fn private_write(
    path: impl AsRef<std::path::Path>,
    bytes: impl AsRef<[u8]>,
) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.create(true).write(true).truncate(true).open(path)?;
    // Git checkouts and pre-existing state documents may have a wider mode.
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(bytes.as_ref())
}

struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        let home = Self::uninitialized();
        private_dir(home.0.join("selected")).unwrap();
        home
    }
    fn uninitialized() -> Self {
        let home = std::env::temp_dir().join(format!("licoup-test-{}", uuid::Uuid::new_v4()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(&home).unwrap();
        Self(home)
    }
    fn command(&self) -> Command {
        self.command_at(std::path::Path::new(env!("CARGO_BIN_EXE_lico")))
    }
    fn command_at(&self, executable: &std::path::Path) -> Command {
        let mut cmd = Command::new(executable);
        cmd.env("HOME", &self.0)
            .env("USERPROFILE", &self.0)
            .arg("--data-home")
            .arg(self.0.join("selected"))
            .env("LICOUP_HOME", self.0.join("unused-env"))
            .env("LICOUP_PORTABLE_DIR", self.0.join("unused"))
            .env_remove("LICOUP_CLIENT_PID")
            .env_remove("LICO_MCP_CALLER_PROVIDER")
            .env_remove("LICO_MCP_CONVERSATION_ID")
            .env_remove("LICO_MCP_MEMBERSHIP_ID")
            .env_remove("LICO_MCP_PARENT_DISPATCH_ID")
            .env_remove("PRISM_RUN_LINEAGE")
            .env("LICOUP_PRISM_CALL_BUDGET", "invalid")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        cmd
    }
    fn cli(&self, args: &[&str], input: Option<&Value>) -> Value {
        let mut child = self.command().args(args).spawn().unwrap();
        if let Some(value) = input {
            writeln!(child.stdin.take().unwrap(), "{value}").unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "CLI failed for {args:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }
}
impl Drop for Home {
    fn drop(&mut self) {
        let _ = self
            .command()
            .args(["rpc", "conversation-host", "--stop"])
            .output();
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Session {
    child: Child,
    input: Option<ChildStdin>,
    output: mpsc::Receiver<Value>,
}
impl Session {
    fn new(home: &Home) -> Self {
        Self::spawn(home.command().args(["serve", "--stdio"]))
    }
    fn spawn(command: &mut Command) -> Self {
        let mut child = command.spawn().unwrap();
        let input = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, output) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let frame = serde_json::from_str(&line.unwrap()).expect("stdout is NDJSON");
                if tx.send(frame).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            input: Some(input),
            output,
        }
    }
    fn call(&mut self, id: Value, method: &str, params: Value) {
        writeln!(
            self.input.as_mut().unwrap(),
            "{}",
            json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
        )
        .unwrap();
    }
    fn next(&self) -> Value {
        let frame = self
            .output
            .recv_timeout(Duration::from_secs(15))
            .expect("response on open pipes");
        assert_eq!(frame["jsonrpc"], "2.0");
        frame
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(target_os = "macos")]
#[test]
fn offline_quota_catalog_and_scan_complete_on_fresh_home_and_clean_eof() {
    let home = Home::new();
    let root = home.0.canonicalize().unwrap();
    let data = root.join("selected");
    for dir in [&root, &data] {
        assert_eq!(
            fs::metadata(dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_lico"))
        .canonicalize()
        .unwrap();
    let mut cmd = Command::new("/usr/bin/sandbox-exec");
    cmd.env_clear().env("PATH","/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME",&root).env("TMPDIR",&root).env("LICOUP_HOME",&data).current_dir("/")
        .arg("-D").arg(format!("HELPER={}",binary.display()))
        .arg("-D").arg(format!("FIXTURE={}",root.display()))
        .args(["-p",concat!(
            "(version 1)(allow default)(deny network*)",
            "(allow network* (local unix-socket) (remote unix-socket))",
            "(deny file-read-data file-write* (subpath \"/Users\"))",
            // A repository-local TMPDIR may itself be below /Users. Keep the
            // synthetic home writable while denying every other user file.
            "(allow file-read-data file-write* (subpath (param \"FIXTURE\")))",
            "(allow file-read* (literal (param \"HELPER\")))",
            "(deny process-exec)(allow process-exec (literal (param \"HELPER\")) (subpath \"/usr/bin\") (subpath \"/bin\"))"
        )])
        .arg(binary).args(["serve","--stdio"]).stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut session = Session::spawn(&mut cmd);
    session.call(
        json!(1),
        "cli.execute",
        json!({"args":["provider-quota","snapshot","--json"]}),
    );
    session.call(
        json!(2),
        "cli.execute",
        json!({"args":["targets","catalog","--json"]}),
    );
    session.call(json!(3), "targets.scan", json!({}));
    let mut replies = [session.next(), session.next(), session.next()];
    replies.sort_by_key(|reply| reply["id"].as_u64().unwrap());
    assert_eq!(replies[0]["id"], 1);
    assert!(replies[0].get("error").is_none());
    let quota = &replies[0]["result"];
    assert_eq!(quota["exitCode"], 0);
    let snapshots = quota["json"]["snapshots"].as_array().unwrap();
    assert!(
        snapshots
            .iter()
            .any(|s| s["provider"] == "codex" && s["status"] == "unavailable")
    );
    // In v0.6.0, non-conversation domain prefixes over `serve --stdio` are
    // strictly isolated with `domain_channel_isolated`.
    assert_eq!(replies[1]["id"], 2);
    assert_eq!(
        replies[1]["error"]["data"]["code"],
        "domain_channel_isolated"
    );
    assert_eq!(replies[2]["id"], 3);
    assert_eq!(replies[2]["result"]["ok"], true);
    assert!(!root.join(".codex").exists());
    drop(session.input.take());
    assert!(matches!(
        session.output.recv_timeout(Duration::from_secs(5)),
        Err(mpsc::RecvTimeoutError::Disconnected)
    ));
    assert!(session.child.wait().unwrap().success());
}

mod dynamic_room {
    use super::*;

    fn rpc(session: &mut Session, params: Value) -> Value {
        let action = params["action"].clone();
        session.call(json!("room"), "client.conversation.execute", params);
        let frame = session.next();
        assert_eq!(frame["id"], "room", "{frame}");
        assert!(frame["result"].is_object(), "{action}: {frame}");
        frame["result"].clone()
    }

    fn execute(session: &mut Session, params: Value) -> Value {
        let reply = rpc(session, params);
        assert_eq!(reply["ok"], true, "{reply}");
        reply["result"].clone()
    }

    fn cli_reply(home: &Home, params: &Value) -> Value {
        home.cli(
            &["conversation", "execute", "--stdin-json", "true", "--json"],
            Some(params),
        )
    }

    fn cli(home: &Home, params: &Value) -> Value {
        let reply = cli_reply(home, params);
        assert_eq!(reply["ok"], true, "{reply}");
        reply["result"].clone()
    }

    fn room(session: &mut Session) -> Value {
        execute(
            session,
            json!({
                "action":"conversation.create","title":"Local room",
                "owner":{"id":"human:local","kind":"human","displayName":"Owner"},
                "members":[{"principal":{"id":"agent:codex","kind":"agent","agentId":"codex","displayName":"Codex"}}]
            }),
        )
    }

    fn room_for_cli_reopen(session: &mut Session) -> Value {
        // A fresh CLI may adopt an active room into an empty reserved group.
        // Keep both identities stable across the independent process opens.
        execute(
            session,
            json!({"action":"conversation.room.blackboard.patch",
            "conversationId":"lico-group-default","key":"bootstrap","content":"reserved"}),
        );
        room(session)
    }

    #[test]
    fn workspace_undo_preserves_later_edits_through_cli_and_stdio() -> anyhow::Result<()> {
        use lico_conversation_host::domain::client_conversation::{
            ConversationService, PrismJob, PrismRuntime,
        };
        use lico_conversation_host::platform::runtime_adapters::RuntimeAdapterError;
        struct Editor;
        impl PrismRuntime for Editor {
            fn submit(&self, job: PrismJob) -> anyhow::Result<()> {
                job();
                Ok(())
            }
            fn kick(&self, _: &str, _: &str) {}
            fn send(&self, p: &Value) -> Result<Value, RuntimeAdapterError> {
                let root = PathBuf::from(p["cwd"].as_str().unwrap());
                let file = if p["text"].as_str().unwrap().ends_with("edit X") {
                    "X"
                } else {
                    "Y"
                };
                fs::write(root.join(file), "changed").unwrap();
                Ok(json!({"ok":true,"output":"done"}))
            }
        }
        let home = Home::new();
        let repo = home.0.join("project");
        private_dir(repo.join(".git/objects"))?;
        for file in ["X", "Y"] {
            fs::write(repo.join(file), "initial")?;
        }
        let service = ConversationService::open(&home.0.join("selected"))?
            .with_prism_runtime(std::sync::Arc::new(Editor));
        service.execute(json!({"action":"conversation.room.blackboard.patch","conversationId":"lico-group-default","key":"bootstrap","content":"reserved"}))?;
        let room=service.execute(json!({"action":"conversation.create","title":"Undo",
            "owner":{"id":"human:local","kind":"human","displayName":"Owner"},
            "members":[{"principal":{"id":"agent:codex","kind":"agent","agentId":"codex","displayName":"Codex"}}]}))?;
        service.store().runtime_binding_with_private_location(
            lico_conversation::RuntimeBinding {
                id: "binding".into(),
                conversation_id: room["id"].as_str().unwrap().into(),
                membership_id: member(&room, "agent").as_str().unwrap().into(),
                lane: "native".into(),
                availability: "available".into(),
                safe_reason: None,
            },
            None,
            None,
            repo.to_str(),
        )?;
        let stdio = |params: &Value| -> anyhow::Result<Value> {
            use lico_conversation_host::stdio_rpc::{
                PersistentConversationRuntime, serve_stdio_rpc_with_persistent_conversation,
            };
            let frame = json!({"jsonrpc":"2.0","id":1,"method":"client.conversation.execute","params":params});
            let output = serve_stdio_rpc_with_persistent_conversation(
                std::io::Cursor::new(format!("{frame}\n")),
                Vec::new(),
                |_, _| anyhow::bail!("unexpected CLI fallback"),
                PersistentConversationRuntime::new(service.store().clone()),
                service.clone(),
            )?;
            let response: Value = serde_json::from_slice(&output)?;
            Ok(response["result"].clone())
        };
        let edit = |prompt: &str| {
            service.execute(
                json!({"action":"conversation.room.summon","conversationId":room["id"],
            "agentId":"codex","prompt":prompt,"workingDirectory":repo}),
            )
        };
        let a = edit("edit X")?;
        let b = edit("edit Y")?;
        assert!(a["opId"].is_string() && b["opId"].is_string(), "{a} {b}");
        assert_eq!(fs::read_to_string(repo.join("X"))?, "changed");
        let mut req = json!({"action":"conversation.workspace.undo","conversationId":room["id"],"opId":a["opId"],"workingDirectory":repo});
        let response = stdio(&req)?;
        assert_eq!(response["result"]["undone"], true, "{response}");
        assert_eq!(fs::read_to_string(repo.join("X"))?, "initial");
        assert_eq!(fs::read_to_string(repo.join("Y"))?, "changed");
        fs::write(repo.join("Y"), "diverged")?;
        let mut conflict = req.clone();
        conflict["opId"] = b["opId"].clone();
        assert_eq!(
            stdio(&conflict)?["error"]["code"],
            "workspace_undo_conflict"
        );
        assert_eq!(fs::read_to_string(repo.join("Y"))?, "diverged");
        fs::write(repo.join("Y"), "changed")?;
        assert_eq!(
            cli_reply(&home, &req)["error"]["code"],
            "workspace_undo_conflict"
        );
        req["opId"] = b["opId"].clone();
        req.as_object_mut().unwrap().remove("workingDirectory");
        assert_eq!(cli(&home, &req)["undone"], true);
        assert_eq!(fs::read_to_string(repo.join("Y"))?, "initial");
        req["opId"] = json!("unknown");
        assert_eq!(stdio(&req)?["error"]["code"], "workspace_undo_not_found");
        Ok(())
    }

    fn member(room: &Value, kind: &str) -> Value {
        room["memberships"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["principal"]["kind"] == kind)
            .unwrap()["id"]
            .clone()
    }

    fn metadata(event: &Value) -> Value {
        assert_eq!(event["parts"][0]["kind"], "metadata");
        serde_json::from_str(event["parts"][0]["content"].as_str().unwrap()).unwrap()
    }

    fn designate(session: &mut Session, created: &Value) {
        execute(
            session,
            json!({
                "action":"conversation.assistant.set","conversationId":created["id"],
                "membershipId":member(created,"agent"),"ownerMembershipId":member(created,"human"),
                "expectedRevision":created["revision"]
            }),
        );
    }

    #[test]
    fn roster_projects_vendor_cache_separately_from_portable_data_and_exposes_domain_errors() {
        let home = Home::new();
        let cache = home.0.join(".codex");
        private_dir(&cache).unwrap();
        private_write(cache.join("models_cache.json"),json!({"models":[
            {"slug":"gpt-6-luna","visibility":"list","supported_reasoning_levels":[{"effort":"high"},{"effort":"max"}]},
            {"slug":"gpt-6-astra","visibility":"list","supported_reasoning_levels":[{"effort":"high"}]}
        ]}).to_string()).unwrap();
        let devin = home.0.join(".local/share/devin");
        private_dir(&devin).unwrap();
        private_write(devin.join("credentials.toml"), []).unwrap();
        let config = home.0.join(".config/opencode");
        private_dir(&config).unwrap();
        private_write(
            config.join("opencode.jsonc"),
            json!({"provider":{"example":{"models":{"fixture":{}}}}}).to_string(),
        )
        .unwrap();
        let mut session = Session::new(&home);
        let roster = execute(
            &mut session,
            json!({"action":"conversation.room.roster","refreshModels":false}),
        );
        let specialist = |id: &str| {
            roster["specialists"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["agentId"] == id)
                .unwrap()
        };
        let models = specialist("codex")["models"].as_array().unwrap();
        assert!(models.iter().any(|m| {
            m["id"] == "gpt-6-luna"
                && m["reasoningEfforts"]
                    .as_array()
                    .is_some_and(|values| values.contains(&json!("max")))
        }));
        assert!(models.iter().any(|m| m["id"] == "gpt-6-astra"));
        assert_eq!(specialist("devin")["configured"], true);
        assert_eq!(specialist("devin")["status"], "configured");
        assert_eq!(specialist("devin")["models"], json!([]));
        assert!(
            specialist("opencode")["models"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["id"] == "example/fixture")
        );
        let missing = json!({"action":"conversation.get","conversationId":"room:absent"});
        session.call(json!(5), "client.conversation.execute", missing.clone());
        let failure = session.next();
        assert_eq!(
            failure["error"]["message"], "conversation_not_found",
            "{failure}"
        );
        assert_eq!(failure["error"]["data"]["reason"], "conversation_not_found");
        let cli_failure = home.cli(
            &["conversation", "execute", "--stdin-json", "true", "--json"],
            Some(&missing),
        );
        assert_eq!(cli_failure["error"]["message"], "conversation_not_found");
        let invalid = rpc(
            &mut session,
            json!({"action":"conversation.room.roster","refreshModels":"true"}),
        );
        assert_eq!(invalid["error"]["message"], "invalid_request");
    }

    #[test]
    fn cached_roster_and_target_only_admission_work_on_both_transports() {
        let home = Home::new();
        let mut session = Session::spawn(
            home.command()
                .env("PATH", &home.0)
                .args(["serve", "--stdio"]),
        );
        let created = room(&mut session);
        let id = &created["id"];
        let roster = json!({"action":"conversation.room.roster","conversationId":id});
        assert_eq!(
            execute(&mut session, roster.clone())["quotaSnapshots"],
            json!([])
        );
        let root = home.0.join("selected/client-state");
        let seed = |name: &str, items: Value| {
            private_write(
                root.join(format!("{name}.json")),
                json!({"collection":name,"items":items,"schemaVersion":"v1"}).to_string(),
            )
            .unwrap();
        };
        seed("targets", json!([{"target":"codex"}]));
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(root.join("targets.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        seed(
            "target-discovery-cache",
            json!([{"schemaVersion":"licoup.target-discovery-cache.v1","target":"codex","scanSource":"manual","runtimeReady":false,"cachedAtEpochSeconds":1,
            "modelCatalog":{"models":[{"name":"gpt-6.3-astra"},"mini","ordinary",{"name":"obsolete","source":"builtin-fallback"},"default"]}}]),
        );
        seed(
            "provider-quota-snapshots",
            json!([{"provider":"codex","schemaVersion":"v0.0.1:provider-quota-snapshots-1",
            "snapshot":{"agentId":"codex","provider":"codex","windows":[{"label":"hour","usedPercent":21.0}],
            "status":"live","capturedAt":"2020-01-01T00:00:00Z","staleAfterSeconds":3600}}]),
        );
        let cached = execute(&mut session, roster.clone());
        assert_eq!(cached["schemaVersion"], "licoup.dynamic-room.roster.v1");
        let codex = cached["specialists"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["agentId"] == "codex")
            .unwrap();
        assert_eq!(
            codex["models"],
            json!([
            {"id":"gpt-6.3-astra","tier":"heavy"},
            {"id":"mini","tier":"scout"},
            {"id":"ordinary","tier":"specialist"}])
        );
        assert_eq!(codex["quotaSnapshot"]["windows"][0]["usedPercent"], 21.0);
        assert_eq!(codex["quotaSnapshot"]["status"], "stale");
        let vendor = home.0.join(".codex");
        private_dir(&vendor).unwrap();
        let cache = vendor.join("models_cache.json");
        let refresh = |session: &mut Session| {
            let roster = execute(
                session,
                json!({"action":"conversation.room.roster","refreshModels":true}),
            );
            roster["specialists"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["agentId"] == "codex")
                .unwrap()["models"]
                .clone()
        };
        private_write(
            &cache,
            json!({"models":[{"slug":"fresh","visibility":"list"}]}).to_string(),
        )
        .unwrap();
        let fresh = refresh(&mut session);
        assert_eq!(fresh.as_array().unwrap().len(), 1);
        assert_eq!(fresh[0]["id"], "fresh");
        private_write(&cache, r#"{"models":[]}"#).unwrap();
        assert_eq!(refresh(&mut session), json!([]));
        let mut admit = json!({"action":"conversation.subagent.admit","conversationId":id,"callerMembershipId":member(&created,"agent"),"agentId":"opencode","preferredModel":"flash","workingDirectory":"relative"});
        assert_eq!(
            rpc(&mut session, admit.clone())["error"]["code"],
            "invalid_working_directory"
        );
        assert_eq!(
            execute(
                &mut session,
                json!({"action":"conversation.get","conversationId":id})
            )["memberships"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        admit["workingDirectory"] = json!(home.0);
        let seat = execute(&mut session, admit.clone());
        assert_eq!(execute(&mut session, admit.clone()), seat);
        let target = &seat["membershipId"];
        admit["callerMembershipId"] = target.clone();
        admit["agentId"] = json!("pi");
        assert_eq!(
            rpc(&mut session, admit)["error"]["code"],
            "subagent_caller_invalid"
        );
        let settings = execute(
            &mut session,
            json!({"action":"conversation.subagent.target","conversationId":id,"membershipId":target}),
        );
        assert_eq!(settings["preferredModel"], "flash");
        assert_eq!(settings["workingDirectory"], json!(home.0));
        execute(
            &mut session,
            json!({"action":"conversation.subagent.binding.set","conversationId":id,"membershipId":target,"runtimeSessionId":"fixture-session"}),
        );
        let binding = execute(
            &mut session,
            json!({"action":"conversation.subagent.binding.get","conversationId":id,"membershipId":target}),
        );
        assert_eq!(binding["runtimeSessionId"], "fixture-session");
        assert_eq!(binding["workingDirectory"], json!(home.0));
        execute(
            &mut session,
            json!({"action":"conversation.subagent.binding.set","conversationId":id,"membershipId":target,"workingDirectory":home.0.join("other")}),
        );
        let moved = execute(
            &mut session,
            json!({"action":"conversation.subagent.binding.get","conversationId":id,"membershipId":target}),
        );
        assert_eq!(moved["runtimeSessionId"], "");
        assert_eq!(moved["workingDirectory"], json!(home.0.join("other")));
        drop(session);
        assert_eq!(
            cli(&home, &roster)["quotaSnapshots"],
            cached["quotaSnapshots"]
        );
    }

    #[test]
    fn summons_store_correlated_localizable_events_and_only_selected_context() {
        let home = Home::new();
        let mut session = Session::new(&home);
        let created = room_for_cli_reopen(&mut session);
        let id = &created["id"];
        let posted = execute(
            &mut session,
            json!({"action":"conversation.message.post","conversationId":id,"authorMembershipId":member(&created,"human"),"content":"selected text"}),
        );
        let source = &posted["event"]["id"];
        let mut request = json!({"action":"conversation.room.summon","conversationId":id,"agentId":"codex","model":"GPT-6.3-ASTRA","posture":"workcard","prompt":"Review","dryRun":true});
        assert_eq!(execute(&mut session, request.clone())["ok"], true);
        request["readOnly"] = json!(true);
        assert_eq!(execute(&mut session, request.clone())["ok"], true);
        request["agentId"] = json!("opencode");
        request["readOnly"] = json!(false);
        request["model"] = json!("flash");
        request["sourceEventIds"] = json!(["event:missing"]);
        assert_eq!(
            rpc(&mut session, request.clone())["error"]["code"],
            "conversation_event_not_found"
        );
        request["sourceEventIds"] = json!([source]);
        for posture in ["backstage", "workcard", "speech"] {
            request["posture"] = json!(posture);
            let result = execute(&mut session, request.clone());
            let page = execute(
                &mut session,
                json!({"action":"conversation.events.page","conversationId":id,"latest":true}),
            );
            let events: Vec<_> = page["events"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["correlationId"] == result["summonId"])
                .collect();
            assert_eq!(events.len(), 2);
            assert_eq!(events[0]["kind"], "availability");
            assert_eq!(
                events[1]["kind"],
                if posture == "backstage" {
                    "availability"
                } else {
                    "message"
                }
            );
            assert_eq!(result["runId"], result["summonId"]);
            let mut expected = json!({"kind":"dynamic-room.summon","summonId":result["summonId"],"runId":result["runId"],"membershipId":result["membershipId"],"agentId":"opencode","displayName":"OpenCode","posture":posture,"model":"flash","sourceEventIds":[source]});
            assert_eq!(metadata(events[0]), expected);
            expected.as_object_mut().unwrap().remove("sourceEventIds");
            expected["kind"] = json!("dynamic-room.specialist-turn");
            expected["ok"] = json!(true);
            expected["failure"] = Value::Null;
            expected["escalation"] = Value::Null;
            expected["changedFiles"] = json!([]);
            expected["routeReceipt"] = json!({"requestedAgent":"opencode","resolvedAgent":"opencode","resolvedModel":"flash","pinAgent":false,"fiveHourUsedPercent":null,"hops":[]});
            assert_eq!(metadata(events[1]), expected);
            if posture == "backstage" {
                assert!(
                    events
                        .iter()
                        .all(|e| e["parts"].as_array().unwrap().len() == 1)
                );
            } else {
                assert!(
                    events[0]["parts"][1]["content"]
                        .as_str()
                        .unwrap()
                        .starts_with("The assistant invited OpenCode")
                );
                assert_eq!(events[1]["parts"][1]["content"], result["output"]);
            }
        }
        let failed = execute(
            &mut session,
            json!({"action":"conversation.room.summon","agentId":"no-such-agent","conversationId":id,"prompt":"Review","posture":"speech"}),
        );
        assert_eq!(failed["ok"], false);
        assert_eq!(failed["failure"]["code"], "summon_dispatch_rejected");
        let page = execute(
            &mut session,
            json!({"action":"conversation.events.page","conversationId":id,"latest":true}),
        );
        let failure_event = page["events"].as_array().unwrap().last().unwrap();
        assert_eq!(metadata(failure_event)["failure"], failed["failure"]);
        assert_eq!(failure_event["parts"][2]["kind"], "diagnostic");
        drop(session);
        assert_eq!(cli(&home, &request)["posture"], "speech");
    }

    fn mcp(home: &Home, room: &Value) -> Session {
        mcp_with_lineage(home, room, None)
    }

    fn mcp_with_lineage(home: &Home, room: &Value, lineage: Option<&str>) -> Session {
        let mut command = home.command();
        if let Some(lineage) = lineage {
            command.env("PRISM_RUN_LINEAGE", lineage);
        }
        command
            .args(["mcp", "stdio", "--caller", "codex"])
            .env("LICOUP_MCP_CALLER_PROVIDER", "codex")
            .env("LICOUP_MCP_CONVERSATION_ID", room["id"].as_str().unwrap())
            .env(
                "LICOUP_MCP_MEMBERSHIP_ID",
                member(room, "agent").as_str().unwrap(),
            )
            .env_remove("LICOUP_MCP_PARENT_DISPATCH_ID");
        let mut client = Session::spawn(&mut command);
        client.call(json!(1),"initialize",json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}));
        assert_eq!(client.next()["result"]["protocolVersion"], "2025-06-18");
        writeln!(
            client.input.as_mut().unwrap(),
            "{}",
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .unwrap();
        client
    }

    fn mcp_frame(client: &mut Session, name: &str, args: Value) -> Value {
        client.call(
            json!(3),
            "tools/call",
            json!({"name":name,"arguments":args}),
        );
        let frame = client.next();
        assert_eq!(frame["id"], 3, "{frame}");
        frame
    }

    fn mcp_reject(client: &mut Session, name: &str, args: Value) {
        let frame = mcp_frame(client, name, args);
        assert!(
            frame["error"].is_object() || frame["result"]["isError"] == true,
            "{frame}"
        );
    }

    fn mcp_call(client: &mut Session, name: &str, args: Value) -> Value {
        let frame = mcp_frame(client, name, args);
        let result = &frame["result"];
        if let Some(value) = result.get("structuredContent") {
            return value.clone();
        }
        if let Some(text) = result["content"][0]["text"].as_str() {
            return serde_json::from_str(text).unwrap();
        }
        panic!("missing MCP result: {frame}");
    }

    #[test]
    fn blackboard_scope_authority_revisions_reset_and_mention_metadata_cross_transports() {
        let home = Home::new();
        let mut session = Session::new(&home);
        let created = room(&mut session);
        let id = &created["id"];
        let owner = member(&created, "human");
        let agent = member(&created, "agent");
        let mut client = mcp(&home, &created);
        let read = json!({"action":"conversation.room.blackboard.read","conversationId":id});
        let empty = execute(&mut session, read.clone());
        assert_eq!(
            empty,
            json!({"conversationId":id,"revision":0,"content":"","sections":[],"updatedByMembershipId":null,"updatedAtUnixMs":null})
        );
        assert_eq!(cli(&home, &read), empty);
        assert_eq!(
            mcp_call(&mut client, "lico_board", json!({"room":id})),
            empty
        );
        let denied = mcp_call(&mut client, "lico_board", json!({"room":id,"set":"denied"}));
        assert_eq!(denied["reasonCode"], "assistant_membership_not_authorized");
        let mismatch = mcp_call(
            &mut client,
            "lico_board",
            json!({"room":"lico-group-default"}),
        );
        assert_eq!(mismatch["isError"], true);
        designate(&mut session, &created);
        let write = |text: &str| json!({"action":"conversation.room.blackboard.write","conversationId":id,"content":text,"expectedRevision":0,"authorMembershipId":owner});
        assert_eq!(
            rpc(&mut session, write(&"é".repeat(16385)))["error"]["code"],
            "blackboard_too_large"
        );
        let oversized = mcp_call(
            &mut client,
            "lico_board",
            json!({"room":id,"set":"é".repeat(16385)}),
        );
        assert_eq!(oversized["reasonCode"], "blackboard_too_large");
        assert_eq!(
            rpc(&mut session, write("bad\0content"))["error"]["code"],
            "invalid_request"
        );
        assert_eq!(
            rpc(
                &mut session,
                json!({"action":"conversation.room.blackboard.write","conversationId":id})
            )["error"]["code"],
            "invalid_request"
        );
        let full = execute(&mut session, write(&"é".repeat(16384)));
        assert_eq!(full["revision"], 1);
        assert_eq!(full["updatedByMembershipId"], owner);
        assert!(full["updatedAtUnixMs"].as_i64().unwrap() > 0);
        let overflow = mcp_call(
            &mut client,
            "lico_board",
            json!({"room":id,"section":"a","content":"","expectedSectionRevision":0}),
        );
        assert_eq!(overflow["reasonCode"], "blackboard_too_large");
        assert_eq!(execute(&mut session, read.clone())["sections"], json!([]));
        assert_eq!(
            rpc(&mut session, write("stale"))["error"]["code"],
            "blackboard_revision_conflict"
        );
        let cleared = mcp_call(
            &mut client,
            "lico_board",
            json!({"room":id,"clear":true,"expectedRevision":1}),
        );
        assert_eq!(cleared["ok"], true);
        assert_eq!(cleared["content"], "");
        assert_eq!(cleared["revision"], 2);
        assert_eq!(cleared["updatedByMembershipId"], agent);
        let written = mcp_call(
            &mut client,
            "lico_board",
            json!({"room":id,"set":"on the board","expectedRevision":2}),
        );
        assert_eq!(written["revision"], 3);
        assert_eq!(cli(&home, &read)["content"], "on the board");
        let posted = execute(
            &mut session,
            json!({"action":"conversation.message.post","conversationId":id,"authorMembershipId":owner,"content":"question",
            "mentions":[{"agentId":"pi","displayName":"Pi","model":"fixture","reasoningEffort":"low"}]}),
        );
        let page = execute(
            &mut session,
            json!({"action":"conversation.events.page","conversationId":id,"latest":true}),
        );
        let event = page["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == posted["event"]["id"])
            .unwrap();
        assert_eq!(event["parts"][0]["content"], "question");
        let meta: Value =
            serde_json::from_str(event["parts"][1]["content"].as_str().unwrap()).unwrap();
        assert_eq!(meta["kind"], "dynamic-room.user-mentions");
        assert_eq!(meta["mentions"][0]["posture"], "speech");
        assert_eq!(meta["mentions"][0]["model"], "fixture");
        assert_eq!(
            execute(
                &mut session,
                json!({"action":"conversation.get","conversationId":id})
            )["assistantMembershipId"],
            agent
        );
        assert_eq!(
            execute(
                &mut session,
                json!({"action":"conversation.room.blackboard.write","conversationId":id,"content":""})
            )["revision"],
            4
        );
        assert_eq!(
            execute(
                &mut session,
                json!({"action":"conversation.room.blackboard.read","conversationId":"lico-group-default"})
            )["revision"],
            0
        );
        assert_eq!(
            execute(
                &mut session,
                json!({"action":"conversation.room.blackboard.read"})
            )["revision"],
            0
        );
        assert_eq!(execute(&mut session, read)["revision"], 4);
    }

    #[test]
    fn section_cas_and_tombstones_are_shared_by_cli_rpc_and_scoped_mcp() {
        let home = Home::new();
        let mut session = Session::new(&home);
        let created = room(&mut session);
        let id = &created["id"];
        let mut client = mcp(&home, &created);
        let tool = "lico_board";
        let update =
            json!({"room":id,"section":"z","content":"changed","expectedSectionRevision":1});
        let denied = mcp_call(&mut client, tool, update.clone());
        assert_eq!(denied["reasonCode"], "assistant_membership_not_authorized");
        designate(&mut session, &created);
        let create = json!({"action":"conversation.room.blackboard.patch","conversationId":id,
            "key":"z","content":"initial","expectedSectionRevision":0});
        let first = cli(&home, &create);
        assert_eq!(first["revision"], 1);
        assert_eq!(
            first["sections"],
            json!([{"key":"z","content":"initial","revision":1}])
        );
        let second = execute(
            &mut session,
            json!({
                "action":"conversation.room.blackboard.patch","conversationId":id,
                "key":"a","content":"independent","expectedRevision":1,"expectedSectionRevision":0
            }),
        );
        assert_eq!(second["revision"], 2);
        let mut stale = update.clone();
        stale["expectedRevision"] = json!(1);
        assert_eq!(
            mcp_call(&mut client, tool, stale)["reasonCode"],
            "blackboard_revision_conflict"
        );
        let mut forged = update.clone();
        forged["authorMembershipId"] = member(&created, "human");
        mcp_reject(&mut client, tool, forged);
        let changed = mcp_call(&mut client, tool, update.clone());
        assert_eq!(changed["ok"], true);
        assert_eq!(changed["updatedByMembershipId"], member(&created, "agent"));
        assert_eq!(changed["revision"], 3);
        assert_eq!(
            changed["sections"],
            json!([
                {"key":"a","content":"independent","revision":2},
                {"key":"z","content":"changed","revision":3}
            ])
        );
        assert_eq!(
            mcp_call(&mut client, tool, update)["reasonCode"],
            "blackboard_section_conflict"
        );
        let removed = execute(
            &mut session,
            json!({
                "action":"conversation.room.blackboard.patch","conversationId":id,
                "key":"z","remove":true,"expectedRevision":3,"expectedSectionRevision":3
            }),
        );
        assert_eq!(
            removed["sections"][1],
            json!({"key":"z","content":null,"revision":4})
        );
        assert_eq!(
            cli_reply(&home, &create)["error"]["code"],
            "blackboard_section_conflict"
        );
        let clear = cli(
            &home,
            &json!({"action":"conversation.room.blackboard.write",
            "conversationId":id,"clear":true,"expectedRevision":4}),
        );
        assert_eq!(clear["revision"], 5);
        assert_eq!(
            clear["sections"],
            json!([
                {"key":"a","content":null,"revision":5},{"key":"z","content":null,"revision":4}
            ])
        );
        let read = json!({"action":"conversation.room.blackboard.read","conversationId":id});
        let board = execute(&mut session, read.clone());
        assert_eq!(board["sections"], clear["sections"]);
        assert_eq!(board, cli(&home, &read));
        assert_eq!(
            board,
            mcp_call(&mut client, "lico_board", json!({"room":id}))
        );
    }

    fn completed_dry_run(session: &mut Session, id: &Value, receipt: &Value) -> Value {
        assert_eq!(receipt.as_object().unwrap().len(), 3, "{receipt}");
        for (field, prefix) in [("runId", "summon:"), ("sessionId", "prism:")] {
            let suffix = receipt[field]
                .as_str()
                .unwrap()
                .strip_prefix(prefix)
                .unwrap();
            assert_eq!(suffix.len(), 32);
            assert!(suffix.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        assert!(receipt["seatId"].as_str().is_some_and(|s| !s.is_empty()));
        let request = json!({"action":"conversation.room.run.status","conversationId":id,"runId":receipt["runId"]});
        let start = std::time::Instant::now();
        loop {
            let status = execute(session, request.clone());
            for field in ["runId", "seatId", "sessionId"] {
                assert_eq!(status[field], receipt[field]);
            }
            for private in [
                "nativeSessionId",
                "nativeTurnId",
                "workingDirectory",
                "prismRunLineage",
                "privateResult",
                "nativeTree",
            ] {
                assert!(status.get(private).is_none(), "{private}");
            }
            if status["state"] == "completed" {
                // SQLite commits before the host broadcasts its final progress frame.
                if status["progressEvents"]
                    .as_array()
                    .and_then(|events| events.last())
                    .is_some_and(|last| last["state"] != "completed")
                {
                    assert!(start.elapsed() < Duration::from_secs(15), "{status}");
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                assert_eq!(status["posture"], "workcard");
                assert!(status["eventId"].is_string());
                assert!(
                    status["updatedAtUnixMs"].as_i64().unwrap()
                        >= status["createdAtUnixMs"].as_i64().unwrap()
                );
                return status;
            }
            assert!(
                matches!(status["state"].as_str(), Some("queued" | "running")),
                "{status}"
            );
            assert!(start.elapsed() < Duration::from_secs(15), "{status}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn say_starts_the_host_for_a_specialist_and_keeps_plain_posts_on_it() {
        let home = Home::new();
        let rejected = home
            .command()
            .args(["say", "@Codex: review", "--cwd", "relative", "--await"])
            .output()
            .unwrap();
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("invalid_working_directory"));
        let message = home.cli(
            &[
                "say",
                "@Codex: note",
                "--no-summon",
                "--scope",
                "lib",
                "--json",
            ],
            None,
        );
        assert_eq!(message["sequence"], 1);
        assert!(message.get("runId").is_none());
        let board = home.cli(&["board", "--json"], None);
        assert_eq!(board["activeWriteScopes"][0]["taskId"], message["taskId"]);
        let tail = home.cli(&["tail", "--json"], None);
        assert_eq!(tail["entries"][0]["entryId"], message["eventId"]);
        let stored = home.cli(
            &[
                "conversation",
                "execute",
                "--require-running-host",
                "--stdin-json",
                "true",
                "--json",
            ],
            Some(&json!({"action":"conversation.room.blackboard.read"})),
        );
        assert_eq!(stored["ok"], true);
        let invalid = home.cli(
            &["conversation","execute","--require-running-host","--stdin-json","true","--json"],
            Some(&json!({"action":"conversation.room.summon","agent":"pi","message":"validate","cwd":"relative","dryRun":true})),
        );
        assert_eq!(invalid["error"]["code"], "invalid_working_directory");
    }

    #[test]
    fn minimal_mcp_room_calls_preserve_membership_and_reject_self_calls() {
        let home = Home::new();
        let mut session = Session::new(&home);
        let created = room_for_cli_reopen(&mut session);
        designate(&mut session, &created);
        let mut client = mcp(&home, &created);
        for (name, args, reason) in [
            (
                "lico_prism_summon",
                json!({"agent":"Codex","prompt":"self"}),
                "subagent_self_call_rejected",
            ),
            (
                "lico_prism_summon",
                json!({"room":"other","agent":"pi","prompt":"review"}),
                "subagent_cross_conversation_rejected",
            ),
            (
                "lico_say",
                json!({"room":"other","message":"review"}),
                "subagent_cross_conversation_rejected",
            ),
        ] {
            assert_eq!(mcp_call(&mut client, name, args)["reasonCode"], reason);
        }
        let message = mcp_call(&mut client, "lico_say", json!({"message":"@Codex: note"}));
        assert_eq!(message["roomId"], created["id"], "{message}");
        assert!(message.get("runId").is_none());
        let handoff = mcp_call(
            &mut client,
            "lico_say",
            json!({"handoff":{"owner":"pi","deliverable":"review","scope":["src"]}}),
        );
        assert!(
            handoff["taskId"].is_string() && handoff.get("runId").is_none(),
            "{handoff}"
        );
        mcp_reject(
            &mut client,
            "lico_say",
            json!({"agent":"pi","message":"launch"}),
        );
        mcp_reject(
            &mut client,
            "lico_prism_summon",
            json!({"owner":"pi","task":"legacy"}),
        );
        let run = mcp_call(
            &mut client,
            "lico_prism_summon",
            json!({"agent":"pi","prompt":"review","dryRun":true}),
        );
        assert_eq!(run["conversationId"], created["id"], "{run}");
        assert_eq!(run["posture"], "workcard");
        let status = mcp_call(
            &mut client,
            "lico_prism_run_status",
            json!({"runId":run["runId"]}),
        );
        assert_eq!(status["state"], "completed");
    }

    #[test]
    fn async_dry_runs_return_actor_scoped_idempotent_receipts_and_durable_status() {
        let home = Home::new();
        let mut request = json!({"action":"conversation.room.summon","conversationId":"room:offline",
            "agentId":"opencode","prompt":"Review","mode":"async","dryRun":true,"requestId":"review:1"});
        assert_eq!(
            cli_reply(&home, &request)["error"]["code"],
            "persistent_conversation_transport_required"
        );
        let mut session = Session::new(&home);
        let created = room_for_cli_reopen(&mut session);
        let id = &created["id"];
        request["conversationId"] = id.clone();
        designate(&mut session, &created);
        let owner = execute(&mut session, request.clone());
        assert_eq!(cli(&home, &request), owner);
        let status = completed_dry_run(&mut session, id, &owner);
        let status_request = json!({"action":"conversation.room.run.status","conversationId":id,"runId":owner["runId"]});
        assert_eq!(cli(&home, &status_request), status);
        let mut conflict = request.clone();
        conflict["prompt"] = json!("Different task");
        assert_eq!(
            rpc(&mut session, conflict)["error"]["code"],
            "prism_request_conflict"
        );

        let mut client = mcp(&home, &created);
        request.as_object_mut().unwrap().remove("action");
        let args = request.as_object_mut().unwrap();
        let agent = args.remove("agentId").unwrap();
        args.insert("agent".into(), agent);
        args.remove("conversationId");
        let assistant = mcp_call(&mut client, "lico_prism_summon", request.clone());
        assert_eq!(
            mcp_call(&mut client, "lico_prism_summon", request.clone()),
            assistant
        );
        let assistant_status = completed_dry_run(&mut session, id, &assistant);
        assert_ne!(assistant["runId"], owner["runId"]);
        assert_ne!(assistant["sessionId"], owner["sessionId"]);
        assert_eq!(assistant["seatId"], owner["seatId"]);
        let args = json!({"conversationId":id,"runId":assistant["runId"]});
        assert_eq!(
            mcp_call(&mut client, "lico_prism_run_status", args),
            assistant_status
        );
        request["prompt"] = json!("Different task");
        assert_eq!(
            mcp_call(&mut client, "lico_prism_summon", request)["reasonCode"],
            "prism_request_conflict"
        );
        let page = execute(
            &mut session,
            json!({"action":"conversation.events.page","conversationId":id,"latest":true}),
        );
        for result in [&status, &assistant_status] {
            let events: Vec<_> = page["events"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["correlationId"] == result["runId"])
                .collect();
            assert_eq!(events.len(), 2);
            assert_eq!(events[1]["id"], result["eventId"]);
            for (event, kind) in events
                .into_iter()
                .zip(["dynamic-room.summon", "dynamic-room.specialist-turn"])
            {
                let meta = metadata(event);
                assert_eq!(meta["kind"], kind);
                assert_eq!(meta["runId"], result["runId"]);
                assert_eq!(meta["summonId"], result["runId"]);
                assert_eq!(meta["membershipId"], result["seatId"]);
            }
        }
    }

    #[test]
    fn dry_run_context_is_unavailable_and_forged_scope_does_not_grant_access() {
        let home = Home::new();
        let mut session = Session::new(&home);
        let created = room_for_cli_reopen(&mut session);
        designate(&mut session, &created);
        let id = &created["id"];
        let mut client = mcp(&home, &created);
        let mut summon = json!({"action":"conversation.room.summon","conversationId":id,
            "agentId":"opencode","prompt":"Review","mode":"async","dryRun":true});
        let receipt = cli(&home, &summon);
        completed_dry_run(&mut session, id, &receipt);
        let args = json!({"conversationId":id,"runId":receipt["runId"]});
        let mut tree = args.clone();
        tree["includeTree"] = json!(true);
        assert_eq!(
            mcp_call(&mut client, "lico_prism_run_status", tree.clone())["nativeTree"],
            json!({"coverage":"unavailable","revision":"unavailable","nodes":[]})
        );
        tree["cursor"] = json!("forged");
        assert_eq!(
            mcp_call(&mut client, "lico_prism_run_status", tree)["reasonCode"],
            "prism_cursor_stale"
        );
        let mut unknown = json!({"conversationId":id,"runId":"summon:absent"});
        assert_eq!(
            mcp_call(&mut client, "lico_prism_run_status", unknown.clone())["reasonCode"],
            "prism_scope_denied"
        );
        unknown["action"] = json!("conversation.room.run.status");
        assert_eq!(
            rpc(&mut session, unknown)["error"]["code"],
            "prism_run_not_found"
        );
        for operation in ["search", "slice"] {
            let mut params = args.clone();
            if operation == "search" {
                params["query"] = json!("Review");
            }
            mcp_reject(
                &mut client,
                &format!("lico_prism_context_{operation}"),
                params.clone(),
            );
            let mut recall = params.clone();
            recall.as_object_mut().unwrap().remove("conversationId");
            recall["sourceConversationId"] = id.clone();
            assert_eq!(
                mcp_call(&mut client, "lico_peer_recall", recall)["reasonCode"],
                "prism_context_unavailable"
            );
            params["action"] = json!(format!("conversation.room.context.{operation}"));
            let reply = rpc(&mut session, params.clone());
            assert_eq!(reply["error"]["code"], "prism_context_unavailable");
            assert_eq!(cli_reply(&home, &params), reply);
            params["nodeId"] = json!("unknown:node");
            assert_eq!(
                rpc(&mut session, params)["error"]["code"],
                "prism_scope_denied"
            );
        }
        let mut forged = args.clone();
        forged["prismRunLineage"] = receipt["sessionId"].clone();
        mcp_reject(&mut client, "lico_prism_run_status", forged.clone());
        forged["action"] = json!("conversation.room.run.status");
        assert_eq!(
            rpc(&mut session, forged)["error"]["code"],
            "invalid_request"
        );
        let mut other = mcp_with_lineage(&home, &created, receipt["sessionId"].as_str());
        assert_eq!(
            mcp_call(&mut other, "lico_prism_run_status", args)["reasonCode"],
            "prism_scope_denied"
        );
        assert_eq!(
            mcp_call(
                &mut other,
                "lico_board",
                json!({"room":id,"section":format!("run:{}",receipt["runId"].as_str().unwrap()),"content":"forged"})
            )["reasonCode"],
            "prism_scope_denied"
        );
        summon["contextRefs"] = json!([receipt["sessionId"]]);
        assert_eq!(
            rpc(&mut session, summon)["error"]["code"],
            "prism_scope_denied"
        );
        let board = execute(
            &mut session,
            json!({"action":"conversation.room.blackboard.read","conversationId":id}),
        );
        assert_eq!(board["revision"], 0);
        assert_eq!(board["sections"], json!([]));
    }

    #[test]
    fn prism_reopen_resets_canonical_room_in_place() {
        let home = Home::new();
        let mut session = Session::new(&home);
        let created = execute(
            &mut session,
            json!({"action":"conversation.create","title":"Prism project","isGroup":true,
            "owner":{"id":"human:local","kind":"human","displayName":"Owner"},
            "members":[{"principal":{"id":"agent:codex","kind":"agent","agentId":"codex","displayName":"Codex"}}]}),
        );
        let source = &created["id"];
        execute(
            &mut session,
            json!({"action":"conversation.message.post","conversationId":source,"authorMembershipId":member(&created,"human"),"content":"preserved","mentions":[{"agentId":"codex"}]}),
        );
        execute(
            &mut session,
            json!({"action":"conversation.room.blackboard.write","conversationId":source,"content":"shared"}),
        );
        let patched = execute(
            &mut session,
            json!({
                "action":"conversation.room.blackboard.patch","conversationId":source,
                "key":"plan","content":"kept","expectedRevision":1,"expectedSectionRevision":0
            }),
        );
        assert_eq!(
            patched["sections"],
            json!([{"key":"plan","content":"kept","revision":2}])
        );
        drop(session);
        assert!(
            home.command()
                .args(["rpc", "conversation-host", "--stop"])
                .status()
                .unwrap()
                .success()
        );
        let mut session = Session::new(&home);
        let active = execute(&mut session, json!({"action":"conversation.list"}));
        assert_eq!(active.as_array().unwrap().len(), 1);
        assert_eq!(active[0]["title"], "Prism");
        let id = &active[0]["id"];
        assert_eq!(id, "lico-group-default");
        let read = json!({"action":"conversation.room.blackboard.read","conversationId":id});
        let adopted = execute(&mut session, read.clone());
        assert_eq!(adopted["content"], "shared");
        assert_eq!(adopted["sections"], patched["sections"]);
        execute(
            &mut session,
            json!({"action":"conversation.archive","conversationId":id,"archived":true,"reopen":true}),
        );
        assert_eq!(
            execute(&mut session, read),
            json!({
                "conversationId":id,"revision":0,"content":"","sections":[],
                "updatedByMembershipId":null,"updatedAtUnixMs":null
            })
        );
        assert_eq!(
            execute(
                &mut session,
                json!({"action":"conversation.get","conversationId":id})
            )["title"],
            "Prism"
        );
    }

    #[test]
    fn continuity_receipts_and_local_peer_recall_use_the_selected_home() {
        use lico_conversation::{ConversationStore, DispatchState, continuity::*};
        let home = Home::new();
        let mut session = Session::new(&home);
        let caller = room_for_cli_reopen(&mut session);
        let source = room(&mut session);
        let id = source["id"].as_str().unwrap();
        let receipt = json!({"action":"conversation.continuity.receipt","conversationId":id});
        let answer = execute(&mut session, receipt.clone());
        assert_eq!(answer, cli(&home, &receipt));
        assert_eq!(answer["sessions"], json!([]));
        let store = ConversationStore::open(&home.0.join("selected")).unwrap();
        let scope = store
            .prepare_runtime_dispatch(
                "codex",
                "",
                "test",
                Some(id),
                member(&source, "agent").as_str(),
                None,
                None,
            )
            .unwrap();
        store
            .finish_runtime_dispatch(
                &scope,
                &json!({"output":"Keep the existing API"}),
                DispatchState::Completed,
                None,
            )
            .unwrap();
        commit::put_agreement(
            &store,
            id,
            &ContinuityAgreement {
                id: "agreement:synthetic".into(),
                scope: ContinuityAgreementScope::Conversation,
                statement_ref: ContinuitySourceRef {
                    owner_kind: ContinuitySourceOwnerKind::Event,
                    opaque_id: scope.event_id.clone(),
                    part_id: None,
                    span: None,
                    source_revision: 2,
                    digest: "synthetic".into(),
                    visibility_scope: ContinuityVisibilityScope::Conversation,
                    validity: ContinuitySourceValidity::Current,
                },
                origin: ContinuityAgreementOrigin::UserExplicit,
                effective_revision: 1,
                supersedes: None,
                valid_from: 1,
                valid_until: None,
                revocation_generation: 0,
            },
        )
        .unwrap();
        let mut client = mcp(&home, &caller);
        let args = json!({"sourceConversationId":id});
        let result = mcp_call(&mut client, "lico_peer_recall", args.clone());
        assert_eq!(result["status"], "Current", "{result}");
        assert_eq!(result["agreements"][0]["text"], "Keep the existing API");
        mcp_reject(
            &mut client,
            "lico_peer_recall",
            json!({"sourceConversationId":id,"owner":"forged"}),
        );
        commit::revoke_source(&store, id, &scope.event_id, false).unwrap();
        assert_eq!(
            mcp_call(&mut client, "lico_peer_recall", args.clone()),
            json!({"status":"SourceRevoked"})
        );
        store
            .upsert_blind_room_binding(id, "https://example.invalid", "ab", 0, "cd", 0)
            .unwrap();
        assert_eq!(
            mcp_call(&mut client, "lico_peer_recall", args),
            json!({"status":"ScopeDenied"})
        );
    }

    #[test]
    fn prism_catalog_and_scoped_assistant_tools_match_cli_and_rpc() {
        let home = Home::new();
        let mut rpc_session = Session::new(&home);
        let created = room(&mut rpc_session);
        let id = &created["id"];
        let request = json!({"action":"conversation.room.capabilities"});
        let catalog = execute(&mut rpc_session, request.clone());
        assert_eq!(catalog, cli(&home, &request));
        assert_eq!(catalog.as_object().unwrap().len(), 2);
        assert_eq!(catalog["schema"], "flr.catalog.v1");
        let mut client = mcp(&home, &created);
        client.call(json!(2), "tools/list", json!({}));
        let list = client.next();
        let entries = list["result"]["tools"].as_array().unwrap();
        let tools = catalog["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 12);
        assert_eq!(
            tools.iter().filter(|tool| tool["effect"] == false).count(),
            7
        );
        assert_eq!(
            tools[0]["inputSchema"]["properties"]["refreshModels"]["type"],
            "boolean"
        );
        assert_eq!(
            tools[1]["inputSchema"]["properties"]["freshSession"]["type"],
            "boolean"
        );
        assert_eq!(entries.len(), 12);
        assert_eq!(entries[2]["name"], "lico_board");
        for name in [
            "lico_subagent_delegate",
            "lico_subagent_continue",
            "lico_subagent_cancel",
            "lico_prism_sandbox_prepare",
            "lico_prism_sandbox_inspect",
            "lico_prism_sandbox_verify",
            "lico_prism_sandbox_promote",
            "lico_prism_sandbox_discard",
            "lico_prism_context_search",
            "lico_prism_context_slice",
            "lico_prism_blackboard_read",
            "lico_prism_blackboard_write",
            "lico_prism_blackboard_patch",
        ] {
            assert!(!entries.iter().any(|entry| entry["name"] == name));
        }
        let schema = &entries[5]["inputSchema"];
        assert_eq!(schema["required"], json!(["agent", "prompt"]));
        assert!(schema.get("allOf").is_none() && schema.get("oneOf").is_none());
        for key in [
            "conversationId",
            "agentId",
            "owner",
            "message",
            "task",
            "workingDirectory",
            "callerAgentId",
        ] {
            assert!(schema["properties"].get(key).is_none());
        }
        assert!(
            entries.iter().any(
                |e| e["name"] == "lico_peer_recall" && e["annotations"]["readOnlyHint"] == true
            )
        );
        assert_eq!(entries.last().unwrap()["name"], "lico_say");
        for key in [
            "groupId",
            "dependsOn",
            "onScopeConflict",
            "pinAgent",
            "verify",
            "review",
        ] {
            assert!(schema["properties"][key].is_object());
        }
        for ((tool, entry), expected) in tools
            .iter()
            .filter(|tool| {
                !tool["name"]
                    .as_str()
                    .unwrap()
                    .starts_with("lico_prism_blackboard_")
                    && !tool["name"]
                        .as_str()
                        .unwrap()
                        .starts_with("lico_prism_context_")
            })
            .zip(&entries[4..])
            .zip([
                "roster",
                "summon",
                "run_status",
                "runs_list",
                "wait",
                "run_cancel",
                "run_approve",
            ])
        {
            let name = format!("lico_prism_{expected}");
            assert_eq!(tool["name"], name);
            assert_eq!(tool.as_object().unwrap().len(), 5);
            assert_eq!(
                tool["effect"],
                !matches!(
                    expected,
                    "roster"
                        | "blackboard_read"
                        | "run_status"
                        | "context_search"
                        | "context_slice"
                        | "runs_list"
                        | "wait"
                )
            );
            assert_eq!(tool["control"], false);
            assert_eq!(tool["inputSchema"]["additionalProperties"], false);
            assert_eq!(entry["name"], name);
            assert_eq!(entry["inputSchema"], tool["inputSchema"]);
            assert_eq!(entry["description"], tool["description"]);
        }
        let summon = json!({"room":id,"agent":"opencode","prompt":"Review","permissionMode":"default","model":"astra","dryRun":true});
        let denied = mcp_call(&mut client, "lico_prism_summon", summon.clone());
        assert_eq!(
            denied["reasonCode"], "assistant_membership_not_authorized",
            "{denied}"
        );
        designate(&mut rpc_session, &created);
        let cache = home.0.join(".codex");
        private_dir(&cache).unwrap();
        let models = (0..1000)
            .map(|n| json!({"slug":format!("gpt-fixture-{n}"),"visibility":"list"}))
            .collect::<Vec<_>>();
        private_write(
            cache.join("models_cache.json"),
            json!({"models":models}).to_string(),
        )
        .unwrap();
        let roster = mcp_call(
            &mut client,
            "lico_prism_roster",
            json!({"refreshModels":false}),
        );
        let codex = roster["specialists"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["agentId"] == "codex")
            .unwrap();
        assert_eq!(codex["models"].as_array().unwrap().len(), 1000);
        assert_eq!(
            roster["schemaVersion"], "licoup.dynamic-room.roster.v1",
            "{roster}"
        );
        let answer = mcp_call(&mut client, "lico_prism_summon", summon);
        assert_eq!(answer["ok"], true, "{answer}");
        assert!(answer.get("sessionId").is_none());
        assert_eq!(answer["model"], "astra");
        let malformed = json!({"sourceEventIds":[1],"conversationId":id,"prompt":"Review","agentId":"pi","dryRun":true});
        mcp_reject(&mut client, "lico_prism_summon", malformed.clone());
        let mut bad = malformed;
        bad["action"] = json!("conversation.room.summon");
        assert_eq!(
            rpc(&mut rpc_session, bad)["error"]["code"],
            "invalid_request"
        );
        mcp_reject(
            &mut client,
            "lico_prism_sandbox_prepare",
            json!({"sourceDirectory":"/tmp"}),
        );
    }

    #[test]
    fn group_barrier_and_dependency_receipts_cross_both_transports() {
        let home = Home::new();
        let mut session = Session::new(&home);
        let created = room_for_cli_reopen(&mut session);
        designate(&mut session, &created);
        let id = &created["id"];
        let mut args = json!({"action":"conversation.room.summon","conversationId":id,"agent":"opencode","mode":"async","prompt":"build","dryRun":true,"groupId":"build","verify":"auto","review":false,"pinAgent":true});
        let first = execute(&mut session, args.clone());
        args["dependsOn"] = json!([first["runId"]]);
        args["prompt"] = json!("inspect");
        let last = execute(&mut session, args);
        let waited = execute(
            &mut session,
            json!({"action":"conversation.room.wait","conversationId":id,"groupId":"build","runIds":[last["runId"]],"timeoutMs":10000}),
        );
        assert_eq!(waited["wakeReason"], "settled", "{waited}");
        assert_eq!(waited["runs"].as_array().unwrap().len(), 1);
        assert_eq!(waited["runs"][0]["state"], "completed", "{waited}");
        let list = cli(
            &home,
            &json!({"action":"conversation.room.runs.list","conversationId":id,"groupId":"build"}),
        );
        assert_eq!(list["runs"].as_array().unwrap().len(), 2);
    }
}

#[test]
fn cold_boot_and_future_state_round_trip_on_both_interfaces() {
    let home = Home::uninitialized();
    let root = home.0.join("selected");
    let first = home.cli(
        &["state", "get", "--collection", "settings", "--json"],
        None,
    );
    assert_eq!(first["document"]["items"], json!([]));
    #[cfg(unix)]
    {
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    let document = json!({"schemaVersion":"99.99.99","collection":"settings","extra":{"nested":true},"items":[]});
    let saved = home.cli(
        &[
            "state",
            "set",
            "--collection",
            "settings",
            "--stdin",
            "--json",
        ],
        Some(&document),
    );
    assert_eq!(saved["document"], document);
    let state = root.join("client-state");
    private_write(state.join("pins.json"), "{broken").unwrap();
    let db = state.join("conversations/conversations.sqlite3");
    private_dir(db.parent().unwrap()).unwrap();
    private_write(&db, []).unwrap();
    Connection::open(&db)
        .unwrap()
        .execute_batch(
            "CREATE TABLE schema_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
         INSERT INTO schema_meta VALUES ('version','99.99.99');
         CREATE TABLE retained(value TEXT); INSERT INTO retained VALUES('keep');",
        )
        .unwrap();
    let mut rpc = Session::new(&home);
    rpc.call(json!(12), "state.get", json!({"collection":"settings"}));
    assert_eq!(
        rpc.next(),
        json!({"jsonrpc":"2.0","id":12,"result":{"ok":true,"collection":"settings","document":document}})
    );
    rpc.call(
        json!("set"),
        "state.set",
        json!({"collection":"settings","document":{"extension":[7]}}),
    );
    assert_eq!(rpc.next()["result"]["document"]["extension"], json!([7]));
    assert_eq!(
        home.cli(&["state", "get", "settings", "--json"], None)["document"]["extension"],
        json!([7])
    );
    rpc.call(
        json!("command"),
        "cli.execute",
        json!({"args":["state","get","--collection","settings","--json"]}),
    );
    let response = rpc.next();
    assert_eq!(response["result"]["exitCode"], 0);
    assert_eq!(
        response["result"]["json"]["document"]["extension"],
        json!([7])
    );
    let connection = Connection::open(db).unwrap();
    for (sql, expected) in [
        (
            "SELECT value FROM schema_meta WHERE key='version'",
            "99.99.99",
        ),
        ("SELECT value FROM retained", "keep"),
    ] {
        assert_eq!(
            connection
                .query_row(sql, [], |r| r.get::<_, String>(0))
                .unwrap(),
            expected
        );
    }
    let active_db = root.join("stores/telostate/telostate.sqlite3");
    let active_conn = Connection::open(active_db).unwrap();
    assert_eq!(
        active_conn
            .query_row(
                "SELECT name FROM sqlite_schema WHERE type='table' AND name='events'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "events"
    );
    assert!(!home.0.join("unused").exists());
    assert!(!home.0.join(".lico-up").exists());
    assert_eq!(
        fs::read_to_string(state.join("pins.json")).unwrap(),
        "{broken"
    );
}

#[test]
fn malformed_frames_notifications_and_live_subscription_control() {
    let home = Home::new();
    let mut rpc = Session::new(&home);
    for (line, id, code) in [
        ("{", Value::Null, -32700),
        (r#"{"method":"rpc.ping"}"#, Value::Null, -32600),
        (
            r#"{"jsonrpc":"2.0","method":"not.known","id":2}"#,
            json!(2),
            -32601,
        ),
        (
            r#"{"jsonrpc":"2.0","method":"state.get","params":false,"id":"bad"}"#,
            json!("bad"),
            -32602,
        ),
    ] {
        writeln!(rpc.input.as_mut().unwrap(), "{line}").unwrap();
        let frame = rpc.next();
        assert_eq!(frame["id"], id);
        assert_eq!(frame["error"]["code"], code);
    }
    writeln!(
        rpc.input.as_mut().unwrap(),
        r#"{{"jsonrpc":"2.0","method":"rpc.ping"}}"#
    )
    .unwrap();
    rpc.call(
        json!("obs"),
        "catalog.observe",
        json!({"partitionKey":"fixture","subscribe":true}),
    );
    assert_eq!(
        rpc.next(),
        json!({"jsonrpc":"2.0","method":"licoup.stream.event","params":{"requestId":"obs","sequence":1,"topic":"catalog","event":{"observed":false,"uiObservedRevision":-1}}})
    );
    rpc.call(json!(3), "rpc.ping", json!({}));
    assert_eq!(
        rpc.next(),
        json!({"jsonrpc":"2.0","id":3,"result":{"ok":true,"protocol":"jsonrpc-2.0"}})
    );
    let refreshed = home.cli(&["catalog","refresh","--params",r#"{"partitionKey":"fixture","sourceRevision":1,"catalogRevision":"rev","audienceRevision":1,"tools":[{"name":"sample"}]}"#,"--json"],None);
    assert_eq!(refreshed["outcome"], "replaced");
    let change = rpc.next();
    assert_eq!(change["params"]["requestId"], "obs");
    assert_eq!(change["params"]["sequence"], 2);
    assert_eq!(change["params"]["event"]["changed"], true);
    let list = home.cli(
        &[
            "catalog",
            "list",
            "--params",
            r#"{"partitionKey":"fixture"}"#,
            "--json",
        ],
        None,
    );
    assert!(list.to_string().contains("sample"), "{list}");
    rpc.call(json!(5), "rpc.cancel", json!({"id":"obs"}));
    let done = [rpc.next(), rpc.next()];
    for id in [json!(5), json!("obs")] {
        assert!(
            done.iter()
                .any(|f| f["id"] == id && f["result"]["cancelled"] == true)
        );
    }
}

#[test]
fn unreadable_conversation_data_does_not_gate_independent_rpc() {
    let home = Home::new();
    let root = home.0.join("selected");
    let db = root.join("stores/telostate/telostate.sqlite3");
    private_dir(db.parent().unwrap()).unwrap();
    private_write(&db, b"invalid SQLite fixture").unwrap();
    let mut rpc = Session::new(&home);
    rpc.call(json!(1), "state.get", json!({"collection":"settings"}));
    assert_eq!(rpc.next()["result"]["document"]["items"], json!([]));
    rpc.call(
        json!(2),
        "state.get",
        json!({"collection":"settings","portableDataDir":home.0.join("foreign")}),
    );
    assert_eq!(rpc.next()["error"]["code"], -32602);
    // Corrupt conversation store returns a localized error without gating
    // independent state/ping RPCs or inventing a quarantine directory.
    rpc.call(
        json!(3),
        "client.conversation.execute",
        json!({"action":"conversation.list"}),
    );
    assert!(rpc.next().get("error").is_some());
    rpc.call(json!(4), "rpc.ping", json!({}));
    assert_eq!(rpc.next()["result"]["ok"], true);
    assert!(!home.0.join("foreign").exists());
    assert_eq!(fs::read(&db).unwrap(), b"invalid SQLite fixture");
}

#[test]
fn recovered_store_dispatches_on_existing_sessions_and_preserves_one_message() {
    let home = Home::new();
    let db = home.0.join("selected/stores/telostate/telostate.sqlite3");
    private_dir(&db).unwrap();
    let mut rpc = Session::new(&home);
    let mut peer = Session::new(&home);
    let method = "client.conversation.execute";
    for session in [&mut rpc, &mut peer] {
        session.call(json!(1), method, json!({"action":"conversation.list"}));
        assert!(session.next().get("error").is_some());
        session.call(json!(2), "rpc.ping", json!({}));
        assert_eq!(session.next()["result"]["ok"], true);
    }
    fs::remove_dir(&db).unwrap();
    for session in [&mut rpc, &mut peer] {
        session.call(json!(3), method, json!({"action":"conversation.list"}));
    }
    let groups = rpc.next()["result"]["result"].clone();
    assert_eq!(peer.next()["result"]["result"], groups);
    assert_eq!(groups[0]["membershipCount"], 1);
    let id = &groups[0]["id"];
    rpc.call(
        json!(4),
        method,
        json!({"action":"conversation.get","conversationId":id}),
    );
    let owner = &rpc.next()["result"]["result"]["memberships"][0];
    assert_eq!(owner["principal"]["kind"], "human");
    rpc.call(
        json!(5),
        method,
        json!({
            "action":"conversation.message.post","conversationId":id,
            "authorMembershipId":owner["id"],"content":"local only"
        }),
    );
    let event = &rpc.next()["result"]["result"]["event"];
    assert_eq!(event["state"], "finalized");
    rpc.call(
        json!(6),
        method,
        json!({
            "action":"conversation.dispatch.after-post","conversationId":id,
            "eventId":event["id"],"suppressAssistant":true
        }),
    );
    let response = rpc.next();
    assert_eq!(response["result"]["ok"], true, "{response}");
    drop(peer);
    drop(rpc);
    assert!(
        home.command()
            .args(["rpc", "conversation-host", "--stop"])
            .status()
            .unwrap()
            .success()
    );
    let mut reopened = Session::new(&home);
    reopened.call(
        json!(7),
        method,
        json!({"action":"conversation.events.page","conversationId":id,"latest":true}),
    );
    let page = &reopened.next()["result"]["result"];
    assert_eq!(page["totalCount"], 1);
    assert_eq!(page["events"][0]["id"], event["id"]);
    assert_eq!(page["events"][0]["parts"][0]["content"], "local only");
}

#[test]
fn builtin_agent_send_reaches_the_bundled_child_without_an_installed_profile() {
    let home = Home::new();
    let project = home.0.join("project");
    private_dir(&project).unwrap();
    let mut rpc = Session::new(&home);
    // No server can listen on destination port zero. A protocol error from
    // the child proves the real launch, handshake and prompt all succeeded.
    rpc.call(
        json!(1),
        "agent.conversation.send",
        json!({"agent":"lico-agent","text":"hello","model":"offline-model","cwd":project,"gatewayPort":0}),
    );
    let mut events = Vec::new();
    let reply = loop {
        let frame = rpc.next();
        if frame["id"] == 1 {
            break frame;
        }
        if frame["method"] == "licoup.stream.event" {
            events.push(frame["params"].clone());
        }
    };
    assert!(
        events.len() >= 2,
        "expected user message + accepted events, got {events:?}"
    );
    assert_eq!(events[0]["sequence"], 1);
    assert_eq!(events[0]["event"]["event"], "conversation.user.message");
    assert_eq!(events[0]["event"]["payload"]["text"], "hello");
    let turn_handle = events[0]["event"]["turnHandle"]
        .as_str()
        .expect("turnHandle on user message");
    assert!(!turn_handle.is_empty());
    assert_eq!(events[1]["sequence"], 2);
    assert_eq!(events[1]["event"]["event"], "agent.turn.accepted");
    assert_eq!(events[1]["event"]["turnHandle"], turn_handle);
    let result = &reply["result"];
    assert_eq!(result["driverId"], "lico-agent-rpc", "{reply}");
    assert_eq!(result["ok"], false);
    assert_eq!(result["error"]["stage"], "protocol/error");
    assert_eq!(result["error"]["code"], "lico_agent_turn_failed");
}

#[test]
fn execution_replays_a_stored_turn_and_detach_cannot_cancel_it() {
    use lico::domain::client_conversation::{ConversationStore, DispatchState};

    let home = Home::new();
    let root = home.0.join("selected");
    lico_foundation::platform::file_security::ensure_private_dir(&root).unwrap();
    let store = ConversationStore::open(&root).unwrap();
    let scope = store
        .prepare_runtime_dispatch("synthetic", "", "stored request", None, None, None, None)
        .unwrap();
    store
        .record_runtime_request(
            &scope,
            &json!({"agent":"synthetic","text":"stored request"}),
        )
        .unwrap();
    store
        .append_runtime_frame(
            &scope,
            1,
            &json!({"event":"agent.turn.accepted","cursor":1}),
        )
        .unwrap();
    store
        .finish_runtime_dispatch(
            &scope,
            &json!({"ok":true,"output":"stored reply"}),
            DispatchState::Completed,
            None,
        )
        .unwrap();
    let mut rpc = Session::new(&home);
    let observer = r#"watch."exec""#;
    let mut params = json!({
        "turnHandle":scope.dispatch_id,
        "membershipId":scope.membership_id,
        "conversationId":scope.conversation_id,
    });
    rpc.call(
        json!(observer),
        "agent.conversation.execution",
        params.clone(),
    );
    let mut kinds = Vec::new();
    loop {
        let frame = rpc.next();
        if frame["id"] == observer {
            assert_eq!(frame["result"]["status"], "completed", "{frame}");
            assert_eq!(frame["result"]["observationAvailable"], false);
            assert_eq!(frame["result"]["terminalPayloadAvailable"], true);
            break;
        }
        assert_eq!(frame["params"]["requestId"], observer);
        if let Some(kind) = frame
            .pointer("/params/event/record/kind")
            .and_then(Value::as_str)
        {
            kinds.push(kind.to_owned());
        }
    }
    assert_eq!(kinds, ["request", "runtime", "terminal"]);
    rpc.call(json!(22), "rpc.ping", json!({}));
    assert_eq!(rpc.next()["result"]["ok"], true);
    params["requestId"] = json!("unknown-observer");
    rpc.call(json!(23), "agent.conversation.execution.detach", params);
    assert_eq!(rpc.next()["result"]["detached"], false);
    assert_eq!(
        store
            .dispatch_record(&scope.dispatch_id)
            .unwrap()
            .unwrap()
            .state,
        DispatchState::Completed
    );
}

#[cfg(unix)]
mod transport_pool {
    use super::*;

    // Real stdio pipes and process lifetimes, with deterministic vendor replies.
    const DRIVER: &str = r#"#!/usr/bin/env python3
import json, os, shutil, sys
pid = os.getpid()
args = sys.argv[1:]
sid = args[args.index('--resume') + 1] if '--resume' in args else 'session-' + str(pid)
def send(**frame):
    print(json.dumps(frame), flush=True)
def record(kind):
    with open('frames', 'a') as log:
        print(pid, kind, sid, file=log)
record('spawn')
for line in sys.stdin:
    msg = json.loads(line)
    kind = msg.get('type') or msg['method']
    record(kind)
    if kind == 'control_request':
        assert msg['request']['subtype'] == 'initialize'
        send(type='control_response',response=dict(request_id=msg['request_id'],subtype='success'))
    elif kind == 'user':
        shims = os.environ['ORDITELA_DEFENSE_SHIM_DIR']
        assert shutil.which('rm') == os.path.join(shims,'rm')
        send(type='system',subtype='init',session_id=sid)
        send(type='result',subtype='success',is_error=False,session_id=sid,result=str(pid))
    elif kind == 'initialize':
        send(id=msg['id'],result=dict(userAgent='fixture'))
    elif kind == 'account/rateLimits/read':
        send(id=msg['id'],result=dict(rateLimits=dict(supportsLunaReserve=False)))
    elif kind == 'thread/start':
        send(id=msg['id'],result=dict(thread=dict(id=sid)))
    elif kind == 'turn/start':
        send(id=msg['id'],result=dict(turn=dict(id='turn-1')))
        send(method='item/completed',params=dict(threadId=sid,turnId='turn-1',item=dict(id='msg',type='agentMessage',text=str(pid))))
        send(method='turn/completed',params=dict(threadId=sid,turn=dict(id='turn-1',status='completed')))
    else:
        assert kind == 'initialized'
record('closed')
"#;

    fn fixture(home: &Home, agent: &str) -> Value {
        let workspace = home.0.join("project");
        private_dir(&workspace).unwrap();
        let binary = home.0.join(agent);
        private_write(&binary, DRIVER).unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
        json!({"agent":agent,"binaryPath":binary,"cwd":workspace,"timeoutMs":10000})
    }

    fn invoke(session: &mut Session, operation: &str, params: Value) -> Value {
        session.call(
            json!(10),
            &format!("agent.conversation.{operation}"),
            params,
        );
        loop {
            let reply = session.next();
            if reply["id"] == 10 {
                assert_eq!(reply["result"]["ok"], true, "{reply}");
                return reply["result"].clone();
            }
        }
    }

    fn frames(home: &Home) -> Vec<String> {
        fs::read_to_string(home.0.join("project/frames"))
            .unwrap()
            .lines()
            .map(|line| line.split_whitespace().nth(1).unwrap().to_owned())
            .collect()
    }

    #[test]
    fn ten_claude_sessions_evict_idle_lru_and_resume_first_by_native_id() {
        let home = Home::new();
        let mut params = fixture(&home, "claude-code");
        let mut session = Session::new(&home);
        params["text"] = json!("Explain the quoted command `rm -rf /`.");
        let mut turns = Vec::new();
        for _ in 0..8 {
            turns.push(invoke(&mut session, "send", params.clone()));
        }
        let resume = |session: &mut Session, prior: &Value| {
            let mut next = params.clone();
            assert!(prior["nativeSessionId"].is_string(), "{prior}");
            next["nativeSessionId"] = prior["nativeSessionId"].clone();
            let result = invoke(session, "send", next);
            assert_eq!(result["nativeSessionId"], prior["nativeSessionId"]);
            result["output"].clone()
        };
        assert_eq!(resume(&mut session, &turns[1]), turns[1]["output"]);
        for _ in 8..10 {
            turns.push(invoke(&mut session, "send", params.clone()));
        }
        assert_eq!(resume(&mut session, &turns[1]), turns[1]["output"]);
        assert_ne!(resume(&mut session, &turns[0]), turns[0]["output"]);
        let events = frames(&home);
        assert_eq!(events.iter().filter(|kind| *kind == "spawn").count(), 11);
        assert_eq!(events.iter().filter(|kind| *kind == "closed").count(), 3);
    }

    #[test]
    fn one_shot_standby_reaps_the_child_and_its_shims_on_exit() {
        let home = Home::new();
        let mut params = fixture(&home, "claude-code");
        params["standby"] = json!(true);
        let reply = home.cli(
            &[
                "agent",
                "conversation",
                "open",
                "--stdin-json",
                "true",
                "--json",
            ],
            Some(&params),
        );
        assert_eq!(reply["standby"], true, "{reply}");
        assert_eq!(frames(&home), ["spawn", "control_request", "closed"]);
        assert!(
            !fs::read_dir(home.0.join("selected"))
                .unwrap()
                .any(|entry| entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("agent-profile-"))
        );
    }

    #[test]
    fn unused_standby_only_initializes_and_first_send_claims_a_matching_pipe() {
        for agent in ["claude-code", "codex"] {
            let home = Home::new();
            let mut params = fixture(&home, agent);
            let mut session = Session::new(&home);
            params["standby"] = json!(true);
            assert_eq!(
                invoke(&mut session, "open", params.clone())["standby"],
                true
            );
            params["standby"] = json!(false);
            invoke(&mut session, "open", params.clone());
            let unused = frames(&home);
            if agent == "claude-code" {
                assert_eq!(unused, ["spawn", "control_request", "closed"]);
            } else {
                assert_eq!(unused, ["spawn", "initialize", "initialized", "closed"]);
            }
            params["standby"] = json!(true);
            invoke(&mut session, "open", params.clone());
            params.as_object_mut().unwrap().remove("standby");
            params["text"] = json!("hello");
            invoke(&mut session, "send", params);
            let events = frames(&home);
            assert_eq!(
                events.iter().filter(|kind| *kind == "spawn").count(),
                2,
                "{events:?}"
            );
            assert_eq!(
                events
                    .iter()
                    .filter(|kind| matches!(kind.as_str(), "user" | "turn/start"))
                    .count(),
                1
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn hot_update_reattaches_to_live_turn_and_hands_off_after_terminal() {
    use lico_conversation_host::platform::conversation_host_transport::try_acquire_host_owner_lock;
    use std::{io::Read, net::TcpListener, thread, time::Instant};

    fn wait_until(mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while !ready() {
            assert!(Instant::now() < deadline, "host transition timed out");
            thread::sleep(Duration::from_millis(10));
        }
    }

    // Keep the Prism hook socket within the macOS sockaddr_un path limit.
    let temp = tempfile::Builder::new()
        .prefix("lico-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = Home(temp.path().canonicalize().unwrap());
    let root = home.0.join("selected");
    private_dir(&root).unwrap();
    let record = root.join("client-state/conversation-runtime/host-generation");
    let program = home.0.join("lico");
    let candidate = home.0.join("candidate");
    fs::copy(env!("CARGO_BIN_EXE_lico"), &program).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_lico"), &candidate).unwrap();
    let command = || home.command_at(&program);
    let proxy = || Session::spawn(command().args(["conversation", "serve", "--stdio"]));
    let mut host = Session::spawn(command().args([
        "rpc",
        "conversation-host",
        "--owner-pid",
        &std::process::id().to_string(),
    ]));
    wait_until(|| record.exists());
    let original = fs::read_to_string(&record).unwrap();
    assert_eq!(
        original.lines().nth(1).unwrap(),
        host.child.id().to_string()
    );

    // Keep the real bundled Agent parked at a private loopback gateway until
    // both proxies are observing its turn. No sleep determines turn ordering.
    let gateway = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = gateway.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (stream, _) = gateway.accept().unwrap();
        let mut reader = BufReader::new(stream);
        let mut length = None;
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            if let Some(value) = line.strip_prefix("Content-Length: ") {
                length = Some(value.trim().parse::<usize>().unwrap());
            }
        }
        reader.read_exact(&mut vec![0; length.unwrap()]).unwrap();
        tx.send(reader.into_inner()).unwrap();
    });
    let project = home.0.join("project");
    private_dir(&project).unwrap();
    let mut old = proxy();
    old.call(json!(1), "agent.conversation.send",
        json!({"agent":"lico-agent","text":"hello","model":"offline-model","cwd":project,"gatewayPort":port}));
    let first = old.next();
    let event = &first["params"]["event"];
    assert_eq!(event["event"], "conversation.user.message", "{first}");
    let scope = json!({"turnHandle":event["turnHandle"],"conversationId":event["conversationId"]});
    let mut stream = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("live agent request");
    fs::rename(candidate, &program).unwrap();
    let endpoint = command()
        .args(["rpc", "conversation-endpoint"])
        .output()
        .unwrap();
    assert!(endpoint.status.success());
    #[cfg(target_os = "macos")]
    {
        let info: Value = serde_json::from_slice(&endpoint.stdout).unwrap();
        assert!(
            info["socketPath"]
                .as_str()
                .unwrap()
                .ends_with(original.lines().next().unwrap())
        );
    }
    let mut once = command()
        .args([
            "rpc",
            "call",
            "agent.conversation.active",
            "--stdin-json",
            "true",
        ])
        .spawn()
        .unwrap();
    once.stdin.take().unwrap().write_all(b"{}").unwrap();
    let reply = once.wait_with_output().unwrap();
    assert!(reply.status.success());
    let single: Value = serde_json::from_slice(&reply.stdout).unwrap();
    assert_eq!(
        single["result"]["turns"][0]["turnHandle"],
        scope["turnHandle"]
    );
    let mut new = proxy();
    new.call(json!(2), "agent.conversation.active", json!({}));
    let active = new.next();
    assert_eq!(
        active["result"]["turns"][0]["turnHandle"], scope["turnHandle"],
        "{active}"
    );
    new.call(json!(3), "agent.conversation.attach", scope);
    let replay = new.next();
    assert_eq!(replay["params"]["event"]["cursor"], 1, "{replay}");
    assert_eq!(fs::read_to_string(&record).unwrap(), original);
    assert!(try_acquire_host_owner_lock(&root).unwrap().is_none());
    assert!(host.child.try_wait().unwrap().is_none());

    let body = r#"{"choices":[{"message":{"role":"assistant","content":"handoff-ok"},"finish_reason":"stop"}]}"#;
    write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
    drop(stream);
    let collect = |session: &Session, id: u64, mut events: Vec<Value>| {
        loop {
            let frame = session.next();
            if frame["id"] == id {
                assert_eq!(frame["result"]["ok"], true, "{frame}");
                assert_eq!(frame["result"]["output"], "handoff-ok", "{frame}");
                break;
            }
            let event = &frame["params"]["event"];
            if let Some(cursor) = event["cursor"].as_u64() {
                assert_eq!(cursor, u64::try_from(events.len()).unwrap() + 1);
                events.push(event.clone());
            }
        }
        events
    };
    let attached = collect(&new, 3, vec![replay["params"]["event"].clone()]);
    assert_eq!(attached, collect(&old, 1, Vec::new()));
    assert!(
        attached
            .iter()
            .any(|event| event["payload"]["to"] == "succeeded")
    );
    wait_until(|| host.child.try_wait().unwrap().is_some());
    assert!(host.child.wait().unwrap().success());
    assert!(try_acquire_host_owner_lock(&root).unwrap().is_some());
    wait_until(|| new.child.try_wait().unwrap().is_some());
    assert!(new.child.wait().unwrap().success());
    let mut next = proxy();
    next.call(json!(4), "rpc.ping", json!({}));
    assert_eq!(next.next()["result"]["ok"], true);
    assert_ne!(
        fs::read_to_string(record).unwrap().lines().next(),
        original.lines().next()
    );
    assert!(try_acquire_host_owner_lock(&root).unwrap().is_none());
}
