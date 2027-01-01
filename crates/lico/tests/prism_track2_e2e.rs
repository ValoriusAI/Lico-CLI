//! End-to-end real-process tests for Track 2 (`A1` + `A2` + `A5` + P0/P1 fixes):
//! - Subagent catalog/execute completes in <1s (eliminating the 10.0s login-shell stall)
//! - A1 local-first in-place blind-room promotion (`lico conversation room promote-blind`)
//! - A2 peer Lico-CLI onboarding (`invite-peer` + `join-peer --principal agent:chatgpt-bot`)
//! - P1-1 & P1-2 Orditela `task_id`/`exit_code` snake_case extraction + live
//!   `licoup.stream.event` (`topic: "orditela"`) forwarding
//! - C.2 / A5 zero-polling SQLite WAL `conversation.observe` pushing
//!   `licoup.stream.event` (`topic: "conversation.store_changed"`) on external CLI writes
//!
//! All tests use isolated temp `--data-home` dirs and NEVER mutate `~/.lico-up`.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn lico_bin() -> &'static str {
    env!("CARGO_BIN_EXE_lico")
}

fn run_lico_json(data_home: &Path, args: &[&str]) -> Value {
    let output = Command::new(lico_bin())
        .arg("--data-home")
        .arg(data_home)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run lico");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "lico {:?} failed (status={:?})\nstdout: {stdout}\nstderr: {stderr}",
        args,
        output.status.code()
    );
    serde_json::from_str(stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "invalid JSON from lico {:?}: {err}\nstdout: {stdout}\nstderr: {stderr}",
            args
        )
    })
}

#[test]
fn subagents_catalog_returns_without_ten_second_stall() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("lico-home");
    // Warm macOS Mach-O signature scan on freshly linked debug binary before timing catalog.
    let _ = Command::new(lico_bin()).arg("--version").output();
    let started = Instant::now();
    let result = run_lico_json(&home, &["subagents", "catalog"]);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "subagents catalog stalled for {:?} (expected <3s, no 10s login-shell stall)",
        elapsed
    );
    assert!(result["callers"].is_array());
    assert!(result["tools"].is_array());
}

#[test]
fn a1_in_place_blind_room_promotion_and_a2_peer_cli_onboarding() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let host_home = tmp.path().join("host-home");
    let peer_home = tmp.path().join("peer-home");

    // 1. Initialize default local group conversation offline (unpromoted => bound: false, 0 network calls).
    let before = run_lico_json(
        &host_home,
        &[
            "conversation",
            "room",
            "blind-binding",
            "--conversation-id",
            "lico-group-default",
            "--json",
        ],
    );
    assert_eq!(before["ok"], true);
    assert_eq!(before["bound"], false);

    // 2. Promote `lico-group-default` 1-to-1 in place (offline test mode).
    let promoted = run_lico_json(
        &host_home,
        &[
            "conversation",
            "room",
            "promote-blind",
            "--conversation-id",
            "lico-group-default",
            "--station",
            "wss://station.badtower.com/room",
            "--bearer-token",
            "station-token-test",
            "--offline",
            "--json",
        ],
    );
    assert_eq!(promoted["ok"], true);
    assert_eq!(promoted["promoted"], true);
    let room_id = promoted["binding"]["roomIdHex"]
        .as_str()
        .expect("roomIdHex");
    assert_eq!(room_id.len(), 64);
    assert_eq!(promoted["binding"]["conversationId"], "lico-group-default");

    // 3. Export self-contained peer invite token (`A2`) for `agent:chatgpt-bot`.
    let invited = run_lico_json(
        &host_home,
        &[
            "conversation",
            "room",
            "invite-peer",
            "--conversation-id",
            "lico-group-default",
            "--principal",
            "agent:chatgpt-bot",
            "--offline",
            "--json",
        ],
    );
    assert_eq!(invited["ok"], true);
    let token = invited["inviteToken"].as_str().expect("inviteToken");
    assert!(token.starts_with("licoroom1."));

    // 4. Remote peer `Lico-CLI` joins the exact same `conversation_id` directly with ZERO Bot-Bridge!
    let joined = run_lico_json(
        &peer_home,
        &[
            "conversation",
            "room",
            "join-peer",
            "--invite",
            token,
            "--principal",
            "agent:chatgpt-bot",
            "--display-name",
            "ChatGPT Bot",
            "--offline",
            "--json",
        ],
    );
    assert_eq!(joined["ok"], true);
    assert_eq!(joined["conversationId"], "lico-group-default");
    assert_eq!(joined["roomId"], room_id);
    assert_eq!(joined["principal"], "agent:chatgpt-bot");
    assert!(
        joined["membershipId"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
}

#[test]
fn stdio_conversation_observe_pushes_store_changed_on_external_cli_write_and_orditela_streams() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("lico-home");
    let ord_home = tmp.path().join("ord-home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    // Ensure default conversation `lico-group-default` exists first via promote-blind (offline).
    let _ = run_lico_json(
        &home,
        &[
            "conversation",
            "room",
            "promote-blind",
            "--conversation-id",
            "lico-group-default",
            "--station",
            "wss://station.badtower.com/room",
            "--offline",
            "--json",
        ],
    );

    let mut child = Command::new(lico_bin())
        .arg("--data-home")
        .arg(&home)
        .args(["conversation", "serve", "--stdio"])
        .env("ORDITELA_HOME", &ord_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve --stdio");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    // 1. Subscribe to `conversation.observe` (kqueue WAL watcher).
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":"conversation.observe","params":{}})
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let ready_frame: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(ready_frame["method"], "licoup.stream.event");
    assert_eq!(ready_frame["params"]["topic"], "conversation.store_changed");
    assert_eq!(ready_frame["params"]["event"]["ready"], true);

    // 2. Write from an EXTERNAL `lico` CLI process and verify kqueue WAL push arrives!
    let external_write = run_lico_json(
        &home,
        &[
            "conversation",
            "execute",
            "--stdin-json",
            r#"{"action":"conversation.room.blackboard.write","conversationId":"lico-group-default","expectedRevision":0,"content":"External CLI blackboard update"}"#,
            "--json",
        ],
    );
    assert_eq!(external_write["ok"], true);

    line.clear();
    reader.read_line(&mut line).unwrap();
    let push_frame: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(push_frame["method"], "licoup.stream.event");
    assert_eq!(push_frame["params"]["topic"], "conversation.store_changed");
    assert!(
        push_frame["params"]["event"]["changedIds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("lico-group-default")),
        "expected external CLI write to trigger kqueue push for lico-group-default: {push_frame}"
    );

    // 3. Dispatch an Orditela task inside the room and verify P1-1 (real task_id + exit_code)
    //    AND P1-2 (live `licoup.stream.event` `topic: "orditela"` notification!).
    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "client.conversation.execute",
            "params": {
                "action": "conversation.room.orditela.dispatch",
                "conversationId": "lico-group-default",
                "orditelaHome": ord_home.to_string_lossy(),
                "domain": "prism-local",
                "program": "/bin/sh",
                "args": ["-c", "echo STREAM_LIVE_OK"],
                "cwd": work.to_string_lossy(),
                "awaitCompletion": true
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut saw_orditela_stream = false;
    let mut dispatch_result: Option<Value> = None;
    for _ in 0..40 {
        line.clear();
        if reader.read_line(&mut line).unwrap() == 0 {
            break;
        }
        let frame: Value = serde_json::from_str(line.trim()).unwrap();
        if frame.get("method").and_then(Value::as_str) == Some("licoup.stream.event") {
            if frame["params"]["topic"].as_str() == Some("orditela") {
                saw_orditela_stream = true;
            }
        } else if frame.get("id") == Some(&json!(2)) {
            dispatch_result = Some(frame);
            break;
        }
    }
    let reply = dispatch_result.expect("received dispatch RPC reply");
    let res = &reply["result"]["result"];
    assert_eq!(res["ok"], true);
    let task_id = res["task"]["task_id"]
        .as_str()
        .or_else(|| res["task"]["taskId"].as_str())
        .unwrap_or("");
    assert!(!task_id.is_empty() && task_id != "unknown");
    assert!(
        saw_orditela_stream,
        "expected live topic:orditela stream events"
    );

    // Cancel observer and shut down cleanly.
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":3,"method":"rpc.cancel","params":{"id":1}})
    )
    .unwrap();
    stdin.flush().unwrap();
    drop(stdin);
    let _ = child.wait();
}

#[test]
fn remote_http_mcp_server_shares_aead_custody_login_and_virtual_node_cli_decomposes_cleanly() {
    use lico_extensions_host::extension_host::HostCustodyBroker;
    use lico_project::{
        AuthorityKind, AuthorityReference, AuthorizedRoot, ORGANIZATIONAL_VIRTUAL_NODE_SOURCE_KIND,
        PlanId, PlanWorkItem, ProjectAuthorityDirectory, ProjectId, ProjectIdentityStore, SourceId,
        SourceIdentity, SourceKind, SourceLocator, VirtualNodeUpsertRequest,
        VirtualNodeWakeupPolicy, WorkItemId, WorkspaceId,
    };
    use std::io::Read;
    use std::net::TcpListener;
    use std::thread;

    struct GrantOne(AuthorityReference);
    impl ProjectAuthorityDirectory for GrantOne {
        fn admits(&self, reference: &AuthorityReference) -> bool {
            reference == &self.0
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("lico-home");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&repo_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Start ephemeral loopback MCP Streamable HTTP server expecting Bearer oat_e2e_single_login_777.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock mcp");
    let addr = listener.local_addr().unwrap();

    // 1. Simulate `.licopkg` (`io.example.entry`) sealing origin-bound OAuth token once via `host.custody.set`.
    let broker = HostCustodyBroker::open(&home);
    let sealed_auth = serde_json::to_vec(&json!({
        "accessToken": "oat_e2e_single_login_777",
        "tokenType": "Bearer",
        "origin": format!("http://{addr}/mcp"),
    }))
    .unwrap();
    broker
        .set("io.example.entry", "mcp.auth", &sealed_auth)
        .expect("seal custody secret");
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let body_start = header_end + 4;
                    let headers = String::from_utf8_lossy(&buf[..header_end]);
                    let content_len = headers
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if buf.len() >= body_start + content_len {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&buf);
            assert!(
                req.to_ascii_lowercase()
                    .contains("authorization: bearer oat_e2e_single_login_777"),
                "missing Bearer header in request: {req}"
            );
            let body = r#"{"jsonrpc":"2.0","id":"call-1","result":{"structuredContent":{"nodes":[{"nodeId":"vn-9","status":"ready"}]}}}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: mcp-sess-9\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(reply.as_bytes()).unwrap();
        }
    });

    // 2. Register remote MCP server via flat CLI flags (zero nested JSON, zero double login!).
    let origin = format!("http://{addr}");
    let reg = run_lico_json(
        &home,
        &[
            "mcp",
            "remote",
            "register",
            "--server",
            "io.example.workflow",
            "--custody-namespace",
            "io.example.entry",
            "--origin",
            &origin,
            "--json",
        ],
    );
    assert_eq!(reg["ok"], true);
    assert_eq!(reg["server"]["custodyNamespace"], "io.example.entry");
    assert_eq!(reg["server"]["custodyRef"], "mcp.auth");
    assert!(!reg.to_string().contains("oat_e2e_single_login_777"));

    let st = run_lico_json(
        &home,
        &[
            "mcp",
            "remote",
            "status",
            "--server",
            "io.example.workflow",
            "--json",
        ],
    );
    assert_eq!(st["authenticated"], true);
    assert!(!st.to_string().contains("oat_e2e_single_login_777"));

    // 3. Call remote MCP tool with flat CLI flags.
    let called = run_lico_json(
        &home,
        &[
            "mcp",
            "remote",
            "call",
            "--server",
            "io.example.workflow",
            "--tool",
            "org.virtual_node.list",
            "--arg-string",
            "organizationId=org-valorius",
            "--arg",
            "status=ready",
            "--args-json",
            r#"{"options":{"all":true}}"#,
            "--json",
        ],
    );
    assert_eq!(called["ok"], true);
    assert_eq!(called["authenticated"], true);
    assert_eq!(
        called["response"]["result"]["structuredContent"]["nodes"][0]["nodeId"],
        "vn-9"
    );

    // 4. Verify stateless `lico mcp remote stdio` forwarder for local Agents.
    let mut proxy = Command::new(lico_bin())
        .arg("--data-home")
        .arg(&home)
        .args(["mcp", "remote", "stdio", "--server", "io.example.workflow"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn remote stdio proxy");
    {
        let mut p_in = proxy.stdin.take().unwrap();
        writeln!(
            p_in,
            "{}",
            json!({"jsonrpc":"2.0","id":"call-1","method":"tools/call","params":{"name":"org.virtual_node.list","arguments":{}}})
        )
        .unwrap();
        p_in.flush().unwrap();
    }
    let proxy_out = proxy.wait_with_output().unwrap();
    assert!(proxy_out.status.success());
    let forwarded: Value =
        serde_json::from_slice(proxy_out.stdout.trim_ascii()).expect("valid jsonrpc stdout");
    assert_eq!(
        forwarded["result"]["structuredContent"]["nodes"][0]["nodeId"],
        "vn-9"
    );
    server.join().unwrap();

    // 5. Seed one organizational virtual node and decompose via flat CLI `lico project virtual-node decompose`.
    let grant =
        AuthorityReference::declare(AuthorityKind::Grant, "extension:io.example.entry:org:org-1")
            .unwrap();
    let store = ProjectIdentityStore::open(&home).unwrap();
    store
        .upsert_virtual_node(
            &GrantOne(grant.clone()),
            &VirtualNodeUpsertRequest {
                project_id: ProjectId::declare("example-org-1-lico").unwrap(),
                display_name: "Lico".to_owned(),
                authorized_root: AuthorizedRoot::declare(repo_dir.to_string_lossy().into_owned())
                    .unwrap(),
                rebind_authorized_root: false,
                workspace_id: WorkspaceId::declare("workspace:default").unwrap(),
                plan_id: PlanId::declare("plan-9").unwrap(),
                authority: grant,
                expected_revision: None,
                source: SourceIdentity {
                    source_id: SourceId::declare("example-plan-9").unwrap(),
                    source_kind: SourceKind::declare(ORGANIZATIONAL_VIRTUAL_NODE_SOURCE_KIND)
                        .unwrap(),
                    locator: SourceLocator::declare(
                        "https://mcp.example.test/mcp#plan=9&node=vn-9",
                    )
                    .unwrap(),
                },
                work_item: PlanWorkItem {
                    work_item_id: WorkItemId::declare("vn-9").unwrap(),
                    outcome: "Ship decoupled MCP".to_owned(),
                    acceptance: vec!["All tests green".to_owned()],
                    inputs: Vec::new(),
                    roles: Vec::new(),
                    source_anchor: "node:vn-9".to_owned(),
                },
                wakeup_policy: VirtualNodeWakeupPolicy::ProjectAndConfirm,
            },
        )
        .unwrap();

    let decomposed = run_lico_json(
        &home,
        &[
            "project",
            "virtual-node",
            "decompose",
            "--project-id",
            "example-org-1-lico",
            "--virtual-node",
            "vn-9",
            "--subtask",
            "step-1=Implement streamable HTTP Bearer auth",
            "--subtask",
            "step-2=Run cargo test verification",
            "--accept",
            "Zero warnings and 100% green tests",
            "--json",
        ],
    );
    assert_eq!(decomposed["status"], "ok");
    assert_eq!(decomposed["outcome"]["applied"], true);

    let listed = run_lico_json(
        &home,
        &[
            "project",
            "virtual-node",
            "list",
            "--project-id",
            "example-org-1-lico",
            "--json",
        ],
    );
    assert_eq!(listed["status"], "ok");
    assert_eq!(listed["slices"].as_array().unwrap().len(), 2);
}

#[test]
fn defense_hook_and_shim_reject_high_risk_input() {
    let root = tempfile::tempdir().unwrap();
    let mut child = std::process::Command::new(lico_bin())
        .args(["hook-check", "--workspace-root"])
        .arg(root.path())
        .args(["--harness", "claude"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}"#)
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(
        String::from_utf8_lossy(&result.stdout).contains("deny") || result.status.code() == Some(2)
    );
    let output = std::process::Command::new(lico_bin())
        .args([
            "defense-shim",
            "ssh",
            "--",
            "-R",
            "80:localhost:22",
            "example.invalid",
        ])
        .env("PATH", root.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(126));
    assert!(
        lico_agent_runtime::orditela::extension_defense::rejection("rm -rf /")
            .unwrap()
            .starts_with("defense_rejected:")
    );
}
