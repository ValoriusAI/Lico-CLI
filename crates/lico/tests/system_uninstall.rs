use anyhow::Result;
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

fn command(temp: &tempfile::TempDir) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_lico"));
    let root = temp.path();
    let data = root.join("data");
    cmd.current_dir(root)
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("APPDATA", root.join("config"))
        .env("LICO_HOME", &data)
        .env("LICOUP_HOME", &data)
        .arg("--data-home")
        .arg(data);
    cmd
}

fn rpc(temp: &tempfile::TempDir, params: Value) -> Result<Value> {
    send_request(temp, params, true)
}

fn send_request(temp: &tempfile::TempDir, params: Value, exclusive: bool) -> Result<Value> {
    let mut server = command(temp);
    server.args(["serve", "--stdio"]);
    if exclusive {
        server.arg("--exclusive-data-home");
    }
    let mut child = server
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    writeln!(
        child.stdin.take().unwrap(),
        "{}",
        json!({"jsonrpc":"2.0","id":1,
        "method":"system.uninstall","params":params})
    )?;
    let result = child.wait_with_output()?;
    assert!(result.status.success());
    Ok(serde_json::from_slice(&result.stdout)?)
}

#[test]
fn default_is_read_only_and_apply_requires_two_flags_and_separate_opt_ins() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let data = temp.path().join("data");
    let preview = || {
        command(&temp)
            .args(["system", "uninstall", "--json"])
            .output()
    };
    let initial = preview()?;
    assert!(
        initial.status.success(),
        "{}",
        String::from_utf8_lossy(&initial.stderr)
    );
    assert!(!data.exists());
    lico_foundation::platform::file_security::ensure_private_dir(&data)?;
    for dir in ["logs", "rooms", "credentials"] {
        fs::create_dir(data.join(dir))?;
        fs::write(data.join(dir).join("fixture"), b"sample")?;
    }
    let plan: Value = serde_json::from_slice(&preview()?.stdout)?;
    assert_eq!(plan["mode"], "preview");
    assert_eq!(plan, rpc(&temp, json!({"preview":true}))?["result"]);
    assert!(rpc(&temp, json!({"apply":true,"confirmUninstall":"true"}))?["error"].is_object());
    for flags in [
        vec!["--apply"],
        vec!["--confirm-uninstall"],
        vec!["--preview", "--apply", "--confirm-uninstall"],
    ] {
        let output = command(&temp)
            .args(["system", "uninstall"])
            .args(flags)
            .arg("--json")
            .output()?;
        assert!(!output.status.success());
        assert!(data.join("logs/fixture").exists());
    }
    let applied = command(&temp)
        .args([
            "system",
            "uninstall",
            "--apply",
            "--confirm-uninstall",
            "--json",
        ])
        .output()?;
    let receipt: Value = serde_json::from_slice(&applied.stdout)?;
    assert_eq!(receipt["ok"], true, "{receipt}");
    assert!(!data.join("logs").exists());
    assert!(data.join("rooms/fixture").exists());
    assert!(data.join("credentials/fixture").exists());
    let answer = rpc(
        &temp,
        json!({"apply":true,"confirmUninstall":true,"includePersonalData":true}),
    )?;
    assert_eq!(answer["result"]["ok"], true, "{answer}");
    assert!(!data.join("rooms").exists());
    assert!(data.join("credentials/fixture").exists());
    fs::create_dir(data.join("rooms"))?;
    assert_eq!(
        rpc(
            &temp,
            json!({"apply":true,"confirmUninstall":true,"includeCredentials":true})
        )?["result"]["ok"],
        true
    );
    assert!(!data.join("credentials").exists());
    assert!(data.join("rooms").exists());
    Ok(())
}

#[test]
fn apply_drains_the_live_host_before_runtime_cleanup() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let out = command(&temp)
        .args(["rpc", "conversation-endpoint"])
        .output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let runtime = temp.path().join("data/client-state/conversation-runtime");
    let owner = fs::File::open(runtime.join("host-owner.lock"))?;
    assert!(matches!(
        owner.try_lock(),
        Err(fs::TryLockError::WouldBlock)
    ));
    let preview = send_request(&temp, json!({}), false)?;
    assert_eq!(preview["result"]["mode"], "preview", "{preview}");
    let refused = send_request(&temp, json!({"apply":true,"confirmUninstall":true}), false)?;
    assert!(refused["error"].is_object());
    assert!(runtime.exists());
    let answer = rpc(&temp, json!({"apply":true,"confirmUninstall":true}))?;
    assert_eq!(answer["result"]["ok"], true, "{answer}");
    owner.try_lock()?;
    assert!(!runtime.exists());
    Ok(())
}
