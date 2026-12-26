//! End-to-end real-process tests of the `lico` CLI binary and `lico serve --stdio`
//! JSON-RPC 2.0 transport for:
//! - Layer 1/2 Cordinary multi-party blind rooms (`lico network room ...` & `blind_room.*`)
//! - Seamless local Orditela supervision (`lico conversation orditela ...` & `orditela.*`)
//!
//! All tests use strictly isolated temporary `--data-home` and `ORDITELA_HOME`
//! directories and NEVER touch `~/.lico-up` or `~/.lico`.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

fn lico_bin() -> &'static str {
    env!("CARGO_BIN_EXE_lico")
}

fn run_lico_json(
    data_home: &Path,
    ord_home: &Path,
    args: &[&str],
    stdin_body: Option<&str>,
) -> Value {
    let mut cmd = Command::new(lico_bin());
    cmd.arg("--data-home")
        .arg(data_home)
        .args(args)
        .env("ORDITELA_HOME", ord_home)
        .stdin(if stdin_body.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn lico");
    if let Some(body) = stdin_body {
        let mut stdin = child.stdin.take().expect("stdin pipe");
        stdin.write_all(body.as_bytes()).expect("write stdin");
    }
    let output = child.wait_with_output().expect("wait lico");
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
            "lico {:?} emitted invalid JSON: {err}\nstdout: {stdout}\nstderr: {stderr}",
            args
        )
    })
}

#[test]
fn cli_blind_room_and_orditela_one_shot_commands_round_trip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let alice_home = tmp.path().join("alice-home");
    let bob_home = tmp.path().join("bob-home");
    let ord_home = tmp.path().join("orditela-home");
    let workspace = tmp.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("workspace dir");

    // 1. Blind room identity + create + join + append + compact + tamper rejection via `lico network room ...`.
    let alice_id = run_lico_json(
        &alice_home,
        &ord_home,
        &["network", "room", "identity", "--json"],
        None,
    );
    let bob_id = run_lico_json(
        &bob_home,
        &ord_home,
        &["network", "room", "identity", "--json"],
        None,
    );
    assert_eq!(alice_id["ok"], true);
    assert_eq!(bob_id["ok"], true);

    let create_req = json!({
        "conversationId": "conv-cli-blind-1",
        "quorumThreshold": 2,
        "members": [
            {
                "endpointIdHex": alice_id["endpointIdHex"],
                "role": "state_authority",
                "memberKind": "human",
                "keyId": "alice",
                "x25519PublicHex": alice_id["x25519PublicHex"],
                "mlKem768PublicB64": alice_id["mlKem768PublicB64"],
                "mlDsa87PublicB64": alice_id["mlDsa87PublicB64"],
            },
            {
                "endpointIdHex": bob_id["endpointIdHex"],
                "role": "member",
                "memberKind": "human",
                "keyId": "bob",
                "x25519PublicHex": bob_id["x25519PublicHex"],
                "mlKem768PublicB64": bob_id["mlKem768PublicB64"],
                "mlDsa87PublicB64": bob_id["mlDsa87PublicB64"],
            }
        ]
    });
    let created = run_lico_json(
        &alice_home,
        &ord_home,
        &[
            "network",
            "room",
            "create",
            "--stdin-json",
            "true",
            "--json",
        ],
        Some(&create_req.to_string()),
    );
    let room_id = created["roomId"].as_str().expect("roomId");

    let join_req = json!({
        "roomId": room_id,
        "epoch": 0,
        "members": created["members"],
        "wrappedKeys": created["wrappedKeys"],
    });
    let joined = run_lico_json(
        &bob_home,
        &ord_home,
        &["network", "room", "join", "--stdin-json", "true", "--json"],
        Some(&join_req.to_string()),
    );
    assert_eq!(joined["ok"], true);

    let append_req = json!({
        "roomId": room_id,
        "plaintext": "CLI-SECRET-PHRASE-9981",
        "offline": true,
    });
    let appended = run_lico_json(
        &alice_home,
        &ord_home,
        &[
            "network",
            "room",
            "append",
            "--stdin-json",
            "true",
            "--json",
        ],
        Some(&append_req.to_string()),
    );
    assert_eq!(appended["ok"], true);
    assert!(
        !appended["sealedEventB64"]
            .as_str()
            .unwrap()
            .contains("CLI-SECRET-PHRASE-9981")
    );

    let verify_ev = run_lico_json(
        &bob_home,
        &ord_home,
        &[
            "network",
            "room",
            "verify-event",
            "--stdin-json",
            "true",
            "--json",
        ],
        Some(
            &json!({
                "roomId": room_id,
                "sealedEventB64": appended["sealedEventB64"],
                "eventHashHex": appended["eventHashHex"],
                "sequence": appended["sequence"],
                "stateRootHex": appended["stateRootHex"],
            })
            .to_string(),
        ),
    );
    assert_eq!(verify_ev["plaintext"], "CLI-SECRET-PHRASE-9981");

    let compacted = run_lico_json(
        &alice_home,
        &ord_home,
        &[
            "network",
            "room",
            "compact",
            "--stdin-json",
            "true",
            "--json",
        ],
        Some(
            &json!({
                "roomId": room_id,
                "visualState": { "cards": [{ "id": "c1", "state": "done" }] },
                "offline": true,
            })
            .to_string(),
        ),
    );
    assert_eq!(compacted["ok"], true);

    let bob_snap = run_lico_json(
        &bob_home,
        &ord_home,
        &[
            "network",
            "room",
            "verify-snapshot",
            "--stdin-json",
            "true",
            "--json",
        ],
        Some(
            &json!({
                "roomId": room_id,
                "sealedSnapshotB64": compacted["sealedSnapshotB64"],
                "proof": compacted["proof"],
            })
            .to_string(),
        ),
    );
    assert_eq!(bob_snap["verified"], true);

    // 2. Local Orditela CLI commands via `lico conversation orditela ...`.
    let ord_status = run_lico_json(
        &alice_home,
        &ord_home,
        &["conversation", "orditela", "status", "--json"],
        None,
    );
    assert_eq!(ord_status["ok"], true);

    let expected_path = std::env::var("PATH").unwrap_or_default();
    let dispatch_req = json!({
        "domain": "cli-local",
        "program": "/bin/sh",
        "args": ["-c", "printf '%s' \"$PATH\""],
        "cwd": workspace.to_string_lossy(),
        "writeBoundary": {
            "mode": "confined_root",
            "writable_root": workspace.to_string_lossy(),
            "allow_network": false,
            "allow_children": true
        },
        "awaitCompletion": true
    });
    let dispatched = run_lico_json(
        &alice_home,
        &ord_home,
        &[
            "conversation",
            "orditela",
            "dispatch",
            "--stdin-json",
            "true",
            "--json",
        ],
        Some(&dispatch_req.to_string()),
    );
    assert_eq!(dispatched["ok"], true);
    assert_eq!(dispatched["task"]["state"], "completed");
    assert_eq!(dispatched["stdout"], expected_path);
}

#[test]
fn stdio_jsonrpc_exposes_orditela_and_blind_room_methods_symmetrically() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_home = tmp.path().join("rpc-home");
    let ord_home = tmp.path().join("rpc-orditela");

    let mut child = Command::new(lico_bin())
        .arg("--data-home")
        .arg(&data_home)
        .args(["serve", "--stdio"])
        .env("ORDITELA_HOME", &ord_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn lico serve --stdio");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    let mut rpc_call = |id: u64, method: &str, params: Value| -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        writeln!(stdin, "{}", req).expect("write rpc");
        stdin.flush().expect("flush rpc");
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).expect("read rpc line");
            assert!(n > 0, "stdio rpc closed unexpectedly");
            let val: Value = serde_json::from_str(line.trim()).expect("valid json rpc line");
            if val.get("id") == Some(&json!(id)) {
                return val;
            }
        }
    };

    let ping = rpc_call(1, "rpc.ping", json!({}));
    assert_eq!(ping["result"]["ok"], true);

    let id_resp = rpc_call(2, "blind_room.identity", json!({}));
    assert_eq!(id_resp["result"]["ok"], true);
    assert!(id_resp["result"]["endpointIdHex"].as_str().unwrap().len() == 64);

    let ord_status = rpc_call(3, "orditela.status", json!({}));
    assert_eq!(ord_status["result"]["ok"], true);

    let room_exec = rpc_call(
        4,
        "client.conversation.execute",
        json!({
            "action": "conversation.room.orditela.dispatch",
            "conversationId": "lico-group-default",
            "domain": "rpc-room",
            "program": "/bin/sh",
            "args": ["-c", "printf 'RPC_ORDITELA_RESULT'"],
            "awaitCompletion": true
        }),
    );
    assert_eq!(room_exec["result"]["ok"], true);
    assert_eq!(
        room_exec["result"]["result"]["stdout"],
        "RPC_ORDITELA_RESULT"
    );
    assert!(
        room_exec["result"]["result"]["recordedEventId"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "Orditela task result MUST be recorded into the room over JSON-RPC 2.0"
    );

    let _ = rpc_call(5, "shutdown", json!({ "host": true }));
    drop(stdin);
    let _ = child.wait();
}
