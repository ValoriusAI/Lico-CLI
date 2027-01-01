use std::process::{Command, Output};

fn run_with_isolated_home(args: &[&str]) -> (Output, tempfile::TempDir) {
    // Reserve a unique parent atomically. The data home itself must remain
    // absent until the command under test chooses to initialize it.
    let root = tempfile::tempdir().expect("reserve private test root");
    let home = root.path().join("data");
    assert!(!home.exists(), "test data home must start absent");

    let output = Command::new(env!("CARGO_BIN_EXE_lico"))
        .args(args)
        .env("LICOUP_HOME", &home)
        .output()
        .expect("packaged CLI binary must launch");
    (output, root)
}

#[test]
fn version_flag_reports_the_package_version_without_opening_data_home() {
    let (output, home) = run_with_isolated_home(&["--version"]);

    assert!(
        output.status.success(),
        "version command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        format!("lico {}", env!("CARGO_PKG_VERSION"))
    );
    assert!(
        !home.path().join("data").exists(),
        "version command must not initialize its data home"
    );
}

#[test]
fn serve_help_is_available_without_opening_data_home() {
    let (output, home) = run_with_isolated_home(&["serve", "--help"]);

    assert!(
        output.status.success(),
        "serve help failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Usage: lico serve --stdio"));
    assert!(stdout.contains("JSON-RPC 2.0"));
    assert!(
        !home.path().join("data").exists(),
        "serve help must not initialize its data home"
    );
}

#[test]
fn resource_scan_alias_returns_json_from_isolated_data_home() {
    let (output, _home) = run_with_isolated_home(&["resource", "scan", "--json"]);

    assert!(
        output.status.success(),
        "resource scan failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice::<serde_json::Value>(&output.stdout)
        .expect("resource scan --json must print valid JSON");
}
