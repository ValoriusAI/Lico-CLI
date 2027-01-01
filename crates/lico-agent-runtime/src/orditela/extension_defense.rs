//! One launch boundary for local conversations, Prism and inbound host turns.
use lico_foundation::platform::process_supervisor::launch_context::{self, AgentLaunchGuard};
use orditela_sandbox::{Adapter, Domain, Isolation};
use orditela_sdk::{
    defense::{self, CommandDefensePolicy},
    runner::{CoreRunner, RunnerError},
};
use serde_json::Value;
use std::process::Stdio;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Workspace {
    ReadOnly,
    Writable {
        root: PathBuf,
        cache: Option<PathBuf>,
    },
}

struct Confinement {
    adapter: Box<dyn Adapter + Send + Sync>,
    domain: Domain,
    spec: Isolation,
}
impl Workspace {
    fn confinement(&self) -> Result<Confinement, GuardError> {
        let domain = match self {
            Self::ReadOnly => Domain::read_only(),
            Self::Writable { root, cache } => {
                let domain = Domain::writable(root, Default::default())?;
                match cache {
                    Some(dir) => domain.with_extra_writable_root(dir)?,
                    None => domain,
                }
            }
        };
        let spec = Isolation {
            net_deny: false,
            no_children: false,
            scrub_env: false,
            ..Isolation::strict()
        };
        let adapter = orditela_sandbox::platform()?;
        adapter.enforces(spec, &domain)?;
        Ok(Confinement {
            adapter: Box::new(adapter),
            domain,
            spec,
        })
    }
}
use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex, Weak},
};

const POLICY_ENV: &str = "LICO_COMMAND_DEFENSE_POLICY";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    LocalInteractive,
    InboundCloud,
}

#[derive(Debug, thiserror::Error)]
pub enum GuardError {
    #[error("defense configuration unavailable")]
    Io(#[from] io::Error),
    #[error("invalid command defense policy")]
    Config(#[from] serde_json::Error),
    #[error("defense runner unavailable")]
    Runner(#[from] RunnerError),
    #[error("workspace_confinement_unavailable")]
    Confinement(#[from] orditela_sandbox::Refusal),
    #[error("defense registry unavailable")]
    Registry,
    #[error("{0}")]
    Rejected(String),
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Settings {
    #[serde(default, alias = "commandDefense")]
    command_defense_policy: CommandDefensePolicy,
}

fn local_policy(home: &Path) -> Result<CommandDefensePolicy, GuardError> {
    match fs::read(home.join("config.json")) {
        Ok(bytes) => Ok(serde_json::from_slice::<Settings>(&bytes)?.command_defense_policy),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(CommandDefensePolicy {
            require_trash_for_deletes: false,
            ..Default::default()
        }),
        Err(e) => Err(e.into()),
    }
}

struct Guard {
    workspace: Option<Workspace>,
    confinement: Option<Confinement>,
    profile: Profile,
    home: PathBuf,
    runner: CoreRunner,
    encoded: String,
    shims: PathBuf,
    _private: tempfile::TempDir,
}

impl fmt::Debug for Guard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Guard")
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Err(error) = defense::cleanup_protected_path_shims(&self.shims) {
            eprintln!("Orditela shim cleanup failed: {error}");
        }
    }
}

impl AgentLaunchGuard for Guard {
    fn identity(&self) -> &Path {
        &self.shims
    }

    fn configure(&self, command: &mut Command) {
        let inherited = std::env::var_os("PATH");
        let path = command
            .get_envs()
            .find(|(name, _)| *name == "PATH")
            .map(|(_, v)| v)
            .unwrap_or(inherited.as_deref());
        let path = defense::prepend_shim_dir_to_path(&self.shims, path);
        command
            .env("PATH", path)
            .env(defense::ORDITELA_DEFENSE_SHIM_DIR_ENV, &self.shims)
            .env(POLICY_ENV, &self.encoded);
        if let Some(Workspace::Writable {
            cache: Some(dir), ..
        }) = &self.workspace
        {
            command.env("CARGO_TARGET_DIR", dir);
        }
        if let Some(c) = &self.confinement {
            let mut confined = c.adapter.wrap(c.spec, &c.domain, command);
            confined
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            *command = confined;
        }
    }

    fn permission_blocked(&self, frame: &Value) -> bool {
        let tool = &frame["params"]["toolCall"];
        defense::evaluate_permission(
            self.runner.defense_policy(),
            tool["title"].as_str().unwrap_or_default(),
            Some(tool),
        )
        .is_blocked()
    }
}

pub fn permission_blocked(frame: &Value) -> bool {
    launch_context::current_guard().is_some_and(|guard| guard.permission_blocked(frame))
}

pub fn rejection(prompt: &str) -> Option<String> {
    defense::evaluate_inbound_prompt(&CommandDefensePolicy::default(), prompt)
        .quarantine_error_code()
}

/// Weak entries let the last child release its protected directory, while a
/// pooled child keeps the same launch identity across subsequent turns.
static GUARDS: Mutex<Vec<Weak<Guard>>> = Mutex::new(Vec::new());

pub fn with_turn<T>(
    profile: Profile,
    home: &Path,
    workspace: &Path,
    prompt: &str,
    dispatch: impl FnOnce() -> T,
) -> Result<T, GuardError> {
    with_workspace(profile, home, workspace, prompt, None, dispatch)
}
pub fn with_workspace<T>(
    profile: Profile,
    home: &Path,
    workspace: &Path,
    prompt: &str,
    access: Option<Workspace>,
    dispatch: impl FnOnce() -> T,
) -> Result<T, GuardError> {
    let policy = match profile {
        Profile::LocalInteractive => local_policy(home)?,
        Profile::InboundCloud => {
            if let Some(code) = rejection(prompt) {
                return Err(GuardError::Rejected(code));
            }
            CommandDefensePolicy::default()
        }
    };
    let access = match (profile, access) {
        (Profile::InboundCloud, None) => Some(Workspace::Writable {
            root: workspace.to_owned(),
            cache: None,
        }),
        (_, access) => access,
    };
    let exe = std::env::current_exe()?;
    let mut guards = GUARDS.lock().map_err(|_| GuardError::Registry)?;
    guards.retain(|weak| weak.strong_count() != 0);
    let existing = guards.iter().filter_map(Weak::upgrade).find(|g| {
        g.workspace == access
            && g.home == home
            && g.profile == profile
            && g.runner.defense_policy() == &policy
    });
    drop(guards);
    let guard = if let Some(guard) = existing {
        guard
    } else {
        let private = tempfile::Builder::new()
            .prefix("agent-profile-")
            .tempdir_in(home)?;
        let mut runner = CoreRunner::open(private.path(), home.join("virtual-agent"))?;
        runner.set_defense_policy(policy);
        let encoded = serde_json::to_string(runner.defense_policy())?;
        let shims = runner.install_path_shims(&exe, "defense-shim")?;
        let confinement = match profile {
            Profile::LocalInteractive => None,
            Profile::InboundCloud => access.as_ref().map(Workspace::confinement).transpose()?,
        };
        let guard = Arc::new(Guard {
            confinement,
            workspace: access,
            home: home.to_owned(),
            profile,
            runner,
            encoded,
            shims,
            _private: private,
        });
        GUARDS
            .lock()
            .map_err(|_| GuardError::Registry)?
            .push(Arc::downgrade(&guard));
        guard
    };
    Ok(launch_context::with_guard(guard, dispatch))
}

pub fn entry(args: &[String]) -> Option<i32> {
    if !matches!(
        args.first().map(String::as_str),
        Some("defense-shim" | "hook-check")
    ) {
        return None;
    }
    let policy = match std::env::var(POLICY_ENV) {
        Ok(raw) => match serde_json::from_str(&raw) {
            Ok(policy) => policy,
            Err(_) => return Some(126),
        },
        Err(std::env::VarError::NotPresent) => CommandDefensePolicy::default(),
        Err(_) => return Some(126),
    };
    match args {
        [op, tool, sep, rest @ ..] if op == "defense-shim" && sep == "--" => {
            Some(match defense::execute_defense_shim(&policy, tool, rest) {
                Ok(code) => code,
                Err(defense::DefenseError::Blocked { code, .. }) => {
                    eprintln!("{code}");
                    126
                }
                Err(_) => 127,
            })
        }
        [op, opts @ ..] if op == "hook-check" => {
            let flag = |name: &str| {
                opts.windows(2).find_map(|pair| match pair {
                    [key, value] if key == name => Some(value.as_str()),
                    _ => None,
                })
            };
            let outcome = defense::run_hook_check_reader(
                flag("--harness"),
                &policy,
                flag("--workspace-root").map(Path::new),
                std::io::stdin().lock(),
            );
            println!("{}", outcome.stdout_json);
            if let Some(message) = outcome.stderr_text {
                eprintln!("{message}");
            }
            Some(outcome.exit_code)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[cfg(unix)]
    #[test]
    fn local_runs_native_with_inherited_environment_and_protected_path() {
        let home = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        let local_output = with_workspace(
            Profile::LocalInteractive,
            home.path(),
            repo.path(),
            "inspect",
            Some(Workspace::ReadOnly),
            || {
                let mut cmd = Command::new("/bin/sh");
                cmd.current_dir(repo.path())
                    .args(["-c", "printenv HOME > local_probe && cat local_probe"]);
                launch_context::current_guard().unwrap().configure(&mut cmd);
                assert_eq!(cmd.get_program(), "/bin/sh");
                let path = cmd
                    .get_envs()
                    .find(|(k, _)| *k == "PATH")
                    .unwrap()
                    .1
                    .unwrap();
                assert_eq!(
                    std::env::split_paths(path).next().unwrap(),
                    launch_context::current_guard().unwrap().identity()
                );
                cmd.output().unwrap()
            },
        )
        .unwrap();
        assert!(local_output.status.success(), "{:?}", local_output.stderr);
        assert_eq!(
            String::from_utf8(local_output.stdout).unwrap().trim(),
            std::env::var("HOME").unwrap()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_denies_read_only_writes_on_inbound_cloud() {
        let home = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();

        for writable in [false, true] {
            let access = if writable {
                Workspace::Writable {
                    root: repo.path().into(),
                    cache: Some(cache.path().into()),
                }
            } else {
                Workspace::ReadOnly
            };
            let output = with_workspace(
                Profile::InboundCloud,
                home.path(),
                repo.path(),
                "inspect",
                Some(access),
                || {
                    let mut cmd = Command::new("/bin/sh");
                    cmd.current_dir(repo.path()).args([
                        "-c",
                        r#"cat seed && echo ok > result && echo build > "$CARGO_TARGET_DIR/item""#,
                    ]);
                    fs::write(repo.path().join("seed"), "seed").unwrap();
                    launch_context::current_guard().unwrap().configure(&mut cmd);
                    cmd.output().unwrap()
                },
            )
            .unwrap();
            assert_eq!(output.stdout, b"seed", "{:?}", output.stderr);
            assert_eq!(output.status.success(), writable, "{:?}", output.stderr);
            assert_eq!(repo.path().join("result").exists(), writable);
            assert_eq!(cache.path().join("item").exists(), writable);
        }
    }

    #[test]
    fn local_preferences_never_weaken_inbound_admission_or_runtime_protection() {
        let home = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        fs::write(
            home.path().join("config.json"),
            json!({
                "otherSetting":42,
                "commandDefensePolicy":{"requireTrashForDeletes":false}
            })
            .to_string(),
        )
        .unwrap();
        let prompt = "Explain `rm -rf /` in Markdown.";
        let retained = with_turn(
            Profile::LocalInteractive,
            home.path(),
            workspace.path(),
            prompt,
            || {
                let guard = launch_context::current_guard().unwrap();
                let mut command = Command::new("fixture");
                guard.configure(&mut command);
                assert!(command.get_envs().any(|(name, value)| name == POLICY_ENV
                    && value.unwrap().to_str().unwrap().contains("false")));
                assert!(permission_blocked(
                    &json!({"params":{"toolCall":{"title":"rm -rf /"}}})
                ));
                guard
            },
        )
        .unwrap();
        assert!(launch_context::current_guard().is_none());
        assert!(retained.identity().is_dir());
        with_turn(
            Profile::LocalInteractive,
            home.path(),
            workspace.path(),
            "second",
            || {
                assert_eq!(
                    launch_context::current_guard().unwrap().identity(),
                    retained.identity()
                );
            },
        )
        .unwrap();
        assert!(matches!(
            with_turn(
                Profile::InboundCloud,
                home.path(),
                workspace.path(),
                "rm -rf /",
                || ()
            ),
            Err(GuardError::Rejected(_))
        ));
        with_turn(
            Profile::InboundCloud,
            home.path(),
            workspace.path(),
            "describe the project",
            || {
                let guard = launch_context::current_guard().unwrap();
                assert_ne!(guard.identity(), retained.identity());
                let mut command = Command::new("fixture");
                guard.configure(&mut command);
                assert!(
                    command
                        .get_envs()
                        .any(|(name, value)| name == POLICY_ENV && value.unwrap() == "{}")
                );
            },
        )
        .unwrap();
        let dir = retained.identity().to_owned();
        drop(retained);
        assert!(!dir.exists());
    }
}
