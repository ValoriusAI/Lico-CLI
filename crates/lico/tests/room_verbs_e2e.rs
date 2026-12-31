//! End-to-end verification of the isomorphic 3-verb CLI (`lico tail`, `lico say`,
//! `lico board`) over unified `<LICO_HOME>/stores/telostate/` storage:
//! - plain-text & `--json` output,
//! - heavy artifact BLAKE3 CAS `blob:<digest>` lazy fetch,
//! - 4-field structured handoff + write-scope collision guard,
//! - native HITL decision card (`TaskPhase::Suspended` -> `Pending` wake).

use serde_json::Value;
use std::path::Path;
use std::process::Command;

fn lico_bin() -> &'static str {
    env!("CARGO_BIN_EXE_lico")
}

fn run_lico(home: &Path, args: &[&str]) -> std::process::Output {
    Command::new(lico_bin())
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("LICOUP_HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("APPDATA", home.join("config"))
        .arg("--data-home")
        .arg(home)
        .args(args)
        .output()
        .expect("spawn lico")
}

#[test]
fn top_level_say_tail_board_work_over_telostate_store() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();

    // 1. `lico say` plain message + heavy artifact -> BLAKE3 CAS blob
    let heavy_diff = "diff --git a/foo.rs b/foo.rs\n+fn bar() {}\n".repeat(600);
    let say_out = run_lico(
        home,
        &[
            "say",
            "Completed Telostate convergence",
            "--artifact",
            &heavy_diff,
            "--json",
        ],
    );
    assert!(
        say_out.status.success(),
        "lico say failed: {}",
        String::from_utf8_lossy(&say_out.stderr)
    );
    let say_json: Value = serde_json::from_slice(&say_out.stdout).unwrap();
    assert_eq!(say_json["ok"], true);
    let blob_handle = say_json["blobHandles"][0]
        .as_str()
        .expect("expected blob:<blake3> handle");
    assert!(blob_handle.starts_with("blob:"));

    // Verify clean `<home>/stores/telostate/` layout with ZERO `v21` folder
    assert!(home.join("stores/telostate/telostate.sqlite3").is_file());
    assert!(home.join("stores/telostate/entries").is_dir());
    assert!(home.join("stores/telostate/blobs").is_dir());
    assert!(!home.join("stores/conversation").exists());

    // 2. `lico tail` incremental read + lazy blob fetch
    let tail_plain = run_lico(home, &["tail"]);
    assert!(tail_plain.status.success());
    let tail_text = String::from_utf8_lossy(&tail_plain.stdout);
    assert!(
        tail_text.contains("Completed Telostate convergence"),
        "unexpected plain tail output: {tail_text}"
    );

    let blob_out = run_lico(home, &["tail", "--blob", blob_handle]);
    assert!(blob_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&blob_out.stdout).trim_end(),
        heavy_diff.trim_end()
    );

    // 3. `lico say` 4-field structured handoff + write-scope collision guard
    let handoff1 = run_lico(
        home,
        &[
            "say",
            "--owner",
            "agent:codex",
            "--scope",
            "crates/lico-mcp",
            "--deliverable",
            "Add MCP verbs",
            "--block-on-collision",
            "--json",
        ],
    );
    assert!(handoff1.status.success());
    let handoff2 = run_lico(
        home,
        &[
            "say",
            "--owner",
            "agent:claude",
            "--scope",
            "crates/lico-mcp/src/lib.rs",
            "--deliverable",
            "Conflicting edit",
            "--block-on-collision",
            "--json",
        ],
    );
    assert!(
        !handoff2.status.success(),
        "overlapping write scope with --block-on-collision must fail"
    );

    // 4. `lico say` HITL decision card -> Suspended (0 CPU) -> resolve -> Pending
    let dec_out = run_lico(
        home,
        &[
            "say",
            "--task-id",
            "hitl-task-42",
            "--decision-question",
            "Ship Telostate release build?",
            "--option",
            "Ship now::All gates green",
            "--option",
            "Hold::Wait for extra review",
            "--impact",
            "Applications/Lico.app",
            "--json",
        ],
    );
    assert!(
        dec_out.status.success(),
        "decision say failed: {}",
        String::from_utf8_lossy(&dec_out.stderr)
    );
    let dec_json: Value = serde_json::from_slice(&dec_out.stdout).unwrap();
    assert_eq!(dec_json["taskPhase"], "suspended");

    let resolve_out = run_lico(
        home,
        &[
            "say",
            "--resolve-task",
            "hitl-task-42",
            "--choice",
            "opt-1",
            "--note",
            "Go ahead",
            "--json",
        ],
    );
    assert!(resolve_out.status.success());
    let resolve_json: Value = serde_json::from_slice(&resolve_out.stdout).unwrap();
    assert_eq!(resolve_json["taskPhase"], "pending");

    // 5. `lico board` write & read consensus + active scopes + active tasks
    let board_set = run_lico(
        home,
        &[
            "board",
            "--set",
            "All rooms converged on Telostate.",
            "--json",
        ],
    );
    assert!(board_set.status.success());
    let board_plain = run_lico(home, &["board"]);
    assert!(board_plain.status.success());
    let board_text = String::from_utf8_lossy(&board_plain.stdout);
    assert!(board_text.contains("All rooms converged on Telostate."));
    assert!(board_text.contains("crates/lico-mcp"));
    assert!(board_text.contains("hitl-task-42"));
    assert!(
        run_lico(home, &["rpc", "conversation-host", "--stop"])
            .status
            .success()
    );
}
