//! Immutable process options shared by CLI dispatch and service worker threads.

use anyhow::{Result, anyhow, ensure};
use std::{path::PathBuf, sync::OnceLock};

#[derive(Default)]
pub struct LaunchOptions {
    pub data_home: Option<PathBuf>,
    pub owner_pid: Option<u32>,
    pub approved_digest: Option<String>,
    pub cli_path: Option<PathBuf>,
}

static LAUNCH: OnceLock<LaunchOptions> = OnceLock::new();

pub const SYSTEM_KEYS: &[&str] = &[
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "SHELL",
    "USER",
    "LOGNAME",
];

/// Win32 creation flag suppressing console window allocation for console children.
pub const WINDOWS_CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Win32 creation flag starting a child in its own process group.
pub const WINDOWS_CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

/// Win32 creation flags for detached background daemons/sidecars without a console window.
///
/// NOTE: Never combine `DETACHED_PROCESS (0x0000_0008)` with `CREATE_NO_WINDOW (0x0800_0000)`:
/// Win32 `CreateProcessW` rejects that combination with `ERROR_INVALID_PARAMETER (87)`.
pub const WINDOWS_DETACHED_NO_WINDOW_FLAGS: u32 =
    WINDOWS_CREATE_NO_WINDOW | WINDOWS_CREATE_NEW_PROCESS_GROUP;

/// Suppress console window flashing when spawning a child process on Windows.
/// No-op on non-Windows targets.
pub fn hide_console_window(command: &mut std::process::Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        command.creation_flags(WINDOWS_CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = command;
    }
}

/// Configure a Windows child process to run detached in its own process group
/// without allocating or flashing a console window. No-op on non-Windows targets.
pub fn configure_detached_no_window(command: &mut std::process::Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        command.creation_flags(WINDOWS_DETACHED_NO_WINDOW_FLAGS);
    }
    #[cfg(not(windows))]
    {
        let _ = command;
    }
}

/// Keep the same locator and lease directory without forwarding launch overrides.
pub fn configure_child(command: &mut std::process::Command) {
    command.env_clear();
    for key in SYSTEM_KEYS {
        if let Some(value) = std::env::var_os(key).filter(|s| !s.is_empty()) {
            command.env(key, value);
        }
    }
}

pub fn options() -> &'static LaunchOptions {
    static DEFAULTS: OnceLock<LaunchOptions> = OnceLock::new();
    LAUNCH
        .get()
        .unwrap_or_else(|| DEFAULTS.get_or_init(Default::default))
}

pub fn initialize(args: Vec<String>) -> Result<Vec<String>> {
    let (options, args) = parse(args)?;
    LAUNCH
        .set(options)
        .map_err(|_| anyhow!("launch options already initialized"))?;
    Ok(args)
}

fn parse(args: Vec<String>) -> Result<(LaunchOptions, Vec<String>)> {
    let mut launch = LaunchOptions::default();
    let mut command = Vec::with_capacity(args.len());
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        if flag == "--" {
            command.push(flag);
            command.extend(args);
            break;
        }
        if !matches!(
            flag.as_str(),
            "--data-home" | "--owner-pid" | "--approved-digest" | "--cli-path"
        ) {
            command.push(flag);
            continue;
        }
        let value = args
            .next()
            .filter(|s| !s.trim().is_empty() && !s.starts_with("--"))
            .ok_or_else(|| anyhow!("missing value for {flag}"))?;
        let duplicate = match flag.as_str() {
            "--data-home" => launch
                .data_home
                .replace(super::paths::launch_data_home(value)?)
                .is_some(),
            "--cli-path" => {
                let path = std::path::absolute(value)?;
                ensure!(path.is_file(), "invalid --cli-path");
                launch.cli_path.replace(path).is_some()
            }
            "--owner-pid" => {
                let pid = value
                    .parse::<u32>()
                    .ok()
                    .filter(|n| {
                        (2..i32::MAX as u32).contains(n)
                            && value.bytes().all(|b| b.is_ascii_digit())
                    })
                    .ok_or_else(|| anyhow!("invalid --owner-pid"))?;
                launch.owner_pid.replace(pid).is_some()
            }
            "--approved-digest" => {
                let hex = value.strip_prefix("sha256:").unwrap_or(&value);
                ensure!(
                    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
                    "invalid --approved-digest"
                );
                launch
                    .approved_digest
                    .replace(format!("sha256:{}", hex.to_ascii_lowercase()))
                    .is_some()
            }
            _ => unreachable!(),
        };
        ensure!(!duplicate, "duplicate {flag}");
    }
    Ok((launch, command))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_options_are_removed_before_domain_dispatch() {
        let digest = "A1".repeat(32);
        let (launch, args) = parse(
            [
                "--data-home",
                "synthetic/../data",
                "conversation",
                "serve",
                "--stdio",
                "--owner-pid",
                "42",
                "--approved-digest",
                &digest,
            ]
            .map(String::from)
            .into(),
        )
        .unwrap();
        assert_eq!(args, ["conversation", "serve", "--stdio"]);
        assert_eq!(launch.owner_pid, Some(42));
        assert_eq!(
            launch.data_home.unwrap(),
            std::env::current_dir().unwrap().join("data")
        );
        assert_eq!(
            launch.approved_digest.unwrap(),
            format!("sha256:{}", digest.to_ascii_lowercase())
        );
    }

    #[test]
    fn malformed_or_ambiguous_launch_fails_before_dispatch() {
        for args in [
            vec!["--owner-pid", "1"],
            vec!["--owner-pid", "+23"],
            vec!["--owner-pid", "4294967295"],
            vec!["--data-home", "a", "--data-home", "b"],
            vec!["--data-home", " "],
            vec!["--data-home", "--json"],
            vec!["--approved-digest", "abc"],
            vec!["--cli-path"],
        ] {
            assert!(parse(args.into_iter().map(String::from).collect()).is_err());
        }
        let (_, args) = parse(
            ["agent", "run", "--", "--owner-pid", "1"]
                .map(String::from)
                .into(),
        )
        .unwrap();
        assert_eq!(args, ["agent", "run", "--", "--owner-pid", "1"]);
    }

    #[test]
    fn windows_detached_flags_never_combine_detached_process_with_create_no_window() {
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        assert_eq!(WINDOWS_DETACHED_NO_WINDOW_FLAGS, 0x0800_0200);
        assert_eq!(WINDOWS_DETACHED_NO_WINDOW_FLAGS & DETACHED_PROCESS, 0);
        assert_ne!(
            WINDOWS_DETACHED_NO_WINDOW_FLAGS & WINDOWS_CREATE_NO_WINDOW,
            0
        );
        assert_ne!(
            WINDOWS_DETACHED_NO_WINDOW_FLAGS & WINDOWS_CREATE_NEW_PROCESS_GROUP,
            0
        );
    }
}
