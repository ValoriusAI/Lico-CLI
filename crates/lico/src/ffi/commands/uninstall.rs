//! Machine uninstall is a closed inventory. Neither transport accepts paths
//! from a previous preview, and portable runs never enumerate system apps.
use super::{AdmittedCommand, CliExecution, OptionArity, OptionSpec, optional_text_option};
use anyhow::{Result, ensure};
use lico_foundation::platform::{data_home_access, paths};
use serde::Serialize;
use std::{
    fs, io,
    path::{Path, PathBuf},
};

mod manifest;
#[cfg(test)]
mod tests;

const fn flag(name: &'static str) -> OptionSpec {
    OptionSpec {
        arity: OptionArity::Boolean,
        ..optional_text_option(name)
    }
}

pub(super) const OPTIONS: &[OptionSpec] = &[
    flag("preview"),
    flag("apply"),
    flag("confirm-uninstall"),
    flag("include-personal-data"),
    flag("include-credentials"),
];

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Category {
    Application,
    LegacyResidue,
    CachesAndRuntime,
    PersonalConversations,
    CredentialsAndCustody,
}

#[derive(Default)]
struct Selection {
    personal: bool,
    credentials: bool,
}

impl Selection {
    fn selects(&self, category: Category) -> bool {
        match category {
            Category::PersonalConversations => self.personal,
            Category::CredentialsAndCustody => self.credentials,
            _ => true,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    path: PathBuf,
    bytes: u64,
    category: Category,
    default_selected: bool,
    selected: bool,
    status: Status,
    removal: Removal,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Preserved,
    Planned,
    Removed,
    Trashed,
    AlreadyAbsent,
    NotEmpty,
    Failed,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Removal {
    Bundle,
    Tree,
    File,
    EmptyDirectory,
    GatewayKeychainInventory,
}

struct Roots {
    data: Vec<PathBuf>,
    machine: Option<Machine>,
}

struct Machine {
    home: PathBuf,
    applications: PathBuf,
    #[cfg(unix)]
    temporary: PathBuf,
}

impl Roots {
    fn discover() -> Result<Self> {
        let selected = paths::selected_data_home()?;
        let mut data = vec![selected.path];
        let machine = if matches!(
            selected.source,
            paths::DataHomeSource::Default | paths::DataHomeSource::Saved
        ) {
            let home =
                paths::user_home_from_env().ok_or_else(|| anyhow::anyhow!("home unavailable"))?;
            ensure!(home.is_absolute() && home.parent().is_some(), "unsafe home");
            for name in [".lico", ".lico-up"] {
                let root = home.join(name);
                if !data.contains(&root) {
                    data.push(root);
                }
            }
            Some(Machine {
                home,
                applications: PathBuf::from("/Applications"),
                #[cfg(unix)]
                temporary: PathBuf::from("/tmp"),
            })
        } else {
            None
        };
        for root in &data {
            ensure!(
                root.is_absolute()
                    && root.parent().is_some()
                    && !root
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
                    && !paths::user_home_from_env().is_some_and(|home| home.starts_with(root)),
                "unsafe data home"
            );
        }
        Ok(Self { data, machine })
    }
}

pub(super) fn handle_uninstall(command: AdmittedCommand) -> Result<CliExecution> {
    let apply = command.option_flag("apply");
    ensure!(
        apply == command.option_flag("confirm-uninstall")
            && !(apply && command.option_flag("preview")),
        "use --apply with --confirm-uninstall, or --preview"
    );
    let selection = Selection {
        personal: command.option_flag("include-personal-data"),
        credentials: command.option_flag("include-credentials"),
    };
    let roots = Roots::discover()?;
    let entries = if apply {
        let admission = data_home_access::acquire_data_home_relocation_admission()?;
        let mut owners = Vec::new();
        for root in &roots.data {
            manifest::check_host_path(root)?;
            owners.push(crate::platform::conversation_host_client::drain_for_uninstall(root)?);
        }
        ensure!(
            admission.process_access_drained()?,
            "data home still in use"
        );
        let _lease = admission.wait_for_process_access()?;
        // A graceful shutdown can checkpoint SQLite and remove runtime files.
        let mut entries = manifest::scan(&roots, &selection)?;
        remove_selected(&mut entries, roots.machine.is_some());
        entries
    } else {
        manifest::scan(&roots, &selection)?
    };
    let success = !entries
        .iter()
        .any(|item| matches!(item.status, Status::Failed));
    Ok(CliExecution::Json(serde_json::json!({
        "ok": success,
        "mode": if apply {"apply"} else {"preview"},
        "scope": if roots.machine.is_some() {"machine"} else {"data_home"},
        "entries": entries,
    })))
}

fn remove_selected(entries: &mut [Entry], machine: bool) {
    for entry in entries.iter_mut().filter(|entry| entry.selected) {
        entry.status = match remove(entry, machine) {
            Ok(status) => status,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Status::AlreadyAbsent,
            Err(error)
                if error.kind() == io::ErrorKind::DirectoryNotEmpty
                    && matches!(entry.removal, Removal::EmptyDirectory) =>
            {
                Status::NotEmpty
            }
            Err(_) => Status::Failed,
        };
    }
}

fn remove(entry: &Entry, machine: bool) -> io::Result<Status> {
    let path = &entry.path;
    manifest::check_parents(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if matches!(entry.removal, Removal::EmptyDirectory) {
        fs::remove_dir(path)?;
    } else if metadata.is_dir() {
        if !matches!(entry.removal, Removal::Tree | Removal::Bundle) {
            return Err(io::Error::other("uninstall target type changed"));
        }
        if machine && cfg!(target_os = "macos") && matches!(entry.removal, Removal::Bundle) {
            trash::delete(path).map_err(io::Error::other)?;
            return Ok(Status::Trashed);
        }
        fs::remove_dir_all(path)?;
    } else {
        if machine
            && matches!(entry.removal, Removal::GatewayKeychainInventory)
            && metadata.is_file()
        {
            delete_inventoried_keys(path).map_err(io::Error::other)?;
        }
        fs::remove_file(path)?;
    }
    Ok(Status::Removed)
}

fn delete_inventoried_keys(path: &Path) -> Result<()> {
    use lico_custody::platform::llm_api_key_vault::PlatformLlmApiKeyVault;
    let root = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing vault root"))?;
    let vault = PlatformLlmApiKeyVault::at_state_root(root)?;
    for key in vault.list()?.entries {
        vault.delete(&key.credential_id)?;
    }
    Ok(())
}
