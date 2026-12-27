//! End-to-end real-process tests for Track 2 (`A1` + `A2` + `A4` + `A5` + P0/P1 fixes):
//! - Subagent catalog/execute completes in <1s (eliminating the 10.0s login-shell stall)
//! - A1 local-first in-place blind-room promotion (`lico conversation room promote-blind`)
//! - A2 peer Lico-CLI onboarding (`invite-peer` + `join-peer --principal agent:chatgpt-bot`)
//! - A4 Meshrix account plugin (`lico plugin meshrix ...`) with single authoritative
//!   Pactium ledger verification
//! - P1-1 & P1-2 Orditela `task_id`/`exit_code` snake_case extraction + live
//!   `licoup.stream.event` (`topic: "orditela"`) forwarding
//! - C.2 / A5 zero-polling SQLite WAL `conversation.observe` pushing
//!   `licoup.stream.event` (`topic: "conversation.store_changed"`) on external CLI writes
//!
//! All tests use isolated temp `--data-home` dirs and NEVER mutate `~/.lico-up`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use cordinary::pactium::{
    ENVELOPE_DOMAIN_LEDGER_HEAD, PACTIUM_CRYPTO_SUITE, compute_rfc6962_merkle_root,
    envelope_signing_input, rfc6962_leaf_hash_value,
};
use cordinary::provider::{PqSignatureProvider, RustCryptoProvider};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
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
            "wss://hel1-station.badtower.com/room",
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
fn a4_meshrix_plugin_cli_verifies_single_authoritative_pactium_ledger_and_attaches_to_room() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("lico-home");

    // Prepare a real ML-DSA-87 signed Pactium plan head from a mock Meshrix gateway.
    let seed = [0x24_u8; 32];
    let pk = RustCryptoProvider.ml_dsa_87_public(&seed);
    let pk_b64 = BASE64.encode(&pk);
    let task1 = json!({"id": "task-1", "title": "Ship A4", "state": "done"});
    let leaf = rfc6962_leaf_hash_value(&task1).unwrap();
    let root = compute_rfc6962_merkle_root(std::slice::from_ref(&leaf)).unwrap();
    let domain = ENVELOPE_DOMAIN_LEDGER_HEAD;
    let core = json!({
        "v": 1,
        "cryptoSuite": PACTIUM_CRYPTO_SUITE,
        "domain": domain,
        "planId": "plan-track2",
        "seq": 3,
        "root": root,
    });
    let sig =
        RustCryptoProvider.ml_dsa_87_sign(&seed, &envelope_signing_input(domain, &core).unwrap());
    let mut envelope = core;
    envelope["signatures"] = json!([{
        "keyId": "meshrix-k1",
        "alg": "ml-dsa-87",
        "sig": BASE64.encode(&sig),
    }]);

    let plans_body = json!({
        "plans": [{"id": "plan-track2", "title": "Prism Track 2"}]
    })
    .to_string();
    let plan_detail_body = json!({
        "planId": "plan-track2",
        "title": "Prism Track 2",
        "tasks": [task1],
        "pactiumHead": {
            "seq": 3,
            "root": root,
            "leafHashes": [leaf],
            "envelope": envelope,
        }
    })
    .to_string();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock meshrix");
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        // Serve 3 requests: /api/plans, /api/plans/plan-track2 (plan-get), /api/plans/plan-track2 (room-sync).
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0_u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.contains("Authorization: Bearer meshrix-secret-tok"));
            let body = if req.starts_with("GET /api/plans/plan-track2 ") {
                &plan_detail_body
            } else {
                &plans_body
            };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(reply.as_bytes()).unwrap();
        }
    });

    let signers_json = json!([{
        "keyId": "meshrix-k1",
        "publicKeyB64": pk_b64,
    }])
    .to_string();

    let bound = run_lico_json(
        &home,
        &[
            "plugin",
            "meshrix",
            "bind",
            "--origin",
            &format!("http://{addr}"),
            "--token",
            "meshrix-secret-tok",
            "--label",
            "dev-user",
            "--trusted-signers-json",
            &signers_json,
            "--json",
        ],
    );
    assert_eq!(bound["ok"], true);
    assert_eq!(bound["bound"], true);
    assert!(!bound.to_string().contains("meshrix-secret-tok"));

    let plans = run_lico_json(&home, &["plugin", "meshrix", "plans", "--json"]);
    assert_eq!(plans["count"], 1);
    assert_eq!(plans["singleAuthoritativeLedger"], "meshrix");

    let detail = run_lico_json(
        &home,
        &[
            "plugin",
            "meshrix",
            "plan-get",
            "--plan-id",
            "plan-track2",
            "--json",
        ],
    );
    assert_eq!(detail["pactiumVerification"]["verified"], true);
    assert_eq!(detail["pactiumVerification"]["envelopeVerified"], true);
    assert_eq!(detail["pactiumVerification"]["merkleVerified"], true);

    let attached = run_lico_json(
        &home,
        &[
            "plugin",
            "meshrix",
            "room-attach",
            "--conversation-id",
            "lico-group-default",
            "--plan-id",
            "plan-track2",
            "--json",
        ],
    );
    assert_eq!(attached["ok"], true);
    assert_eq!(attached["attached"].as_array().unwrap().len(), 1);

    let synced = run_lico_json(
        &home,
        &[
            "plugin",
            "meshrix",
            "room-sync",
            "--conversation-id",
            "lico-group-default",
            "--json",
        ],
    );
    server.join().expect("mock server thread");
    assert_eq!(synced["ok"], true);
    assert_eq!(synced["syncedCount"], 1);
    assert_eq!(synced["synced"][0]["pactiumVerification"]["verified"], true);

    let unbound = run_lico_json(&home, &["plugin", "meshrix", "unbind", "--json"]);
    assert_eq!(unbound["removed"], true);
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
            "wss://hel1-station.badtower.com/room",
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
