use super::{Category, Entry, Machine, Removal, Roots, Selection, Status};
use Category::*;
use std::{fs, io, path::Path};

pub(super) fn scan(roots: &Roots, selection: &Selection) -> io::Result<Vec<Entry>> {
    let mut scan = Scan {
        entries: Vec::new(),
        selection,
    };
    for root in &roots.data {
        let legacy = root.ends_with(".lico-up");
        #[cfg(unix)]
        if let Some(machine) = &roots.machine {
            scan.sockets(root, machine, legacy)?;
        }
        scan.data(root, legacy)?;
    }
    if let Some(machine) = &roots.machine {
        scan.machine(machine)?;
    }
    Ok(scan.entries)
}

struct Scan<'a> {
    entries: Vec<Entry>,
    selection: &'a Selection,
}

impl Scan<'_> {
    fn add(&mut self, path: &Path, category: Category, removal: Removal) -> io::Result<()> {
        check_parents(path)?;
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        let removal = match removal {
            Removal::Tree | Removal::Bundle if !metadata.is_dir() => Removal::File,
            other => other,
        };
        let selected = self.selection.selects(category);
        let bytes = if matches!(removal, Removal::EmptyDirectory) {
            0
        } else {
            size(path, &metadata)?
        };
        self.entries.push(Entry {
            path: path.to_owned(),
            bytes,
            category,
            default_selected: Selection::default().selects(category),
            selected,
            status: if selected {
                Status::Planned
            } else {
                Status::Preserved
            },
            removal,
        });
        Ok(())
    }

    // Match only endpoints derived from this root's private token. Never
    // sweep /tmp by a shared name prefix or follow a socket replacement.
    #[cfg(unix)]
    fn sockets(&mut self, root: &Path, machine: &Machine, legacy: bool) -> io::Result<()> {
        use std::os::unix::fs::FileTypeExt;
        let token_path = root.join("client-state/conversation-runtime/endpoint-token");
        check_parents(&token_path)?;
        if !fs::symlink_metadata(&token_path).is_ok_and(|m| m.is_file() && m.len() <= 64) {
            return Ok(());
        }
        let raw = fs::read(token_path)?;
        let Ok(token) = std::str::from_utf8(raw.trim_ascii()) else {
            return Ok(());
        };
        if token.len() != 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(());
        }
        let prefix = format!("licoup-conversation-{token}");
        let temporary = machine.temporary.canonicalize()?;
        self.children(&temporary, |scan, path, name| {
            let Some(suffix) = name.strip_prefix(&prefix) else {
                return Ok(());
            };
            let generation = suffix
                .strip_prefix('-')
                .is_some_and(|s| s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()));
            if (suffix.is_empty() || generation)
                && fs::symlink_metadata(path)?.file_type().is_socket()
            {
                scan.add(
                    path,
                    if legacy {
                        LegacyResidue
                    } else {
                        CachesAndRuntime
                    },
                    Removal::File,
                )?;
            }
            Ok(())
        })
    }

    fn machine(&mut self, machine: &Machine) -> io::Result<()> {
        let home = &machine.home;
        for apps in [&machine.applications, &home.join("Applications")] {
            self.add(&apps.join("Lico.app"), Application, Removal::Bundle)?;
            self.add(&apps.join("LicoUp.app"), LegacyResidue, Removal::Bundle)?;
        }
        for binary in ["lico", "licoup"] {
            let path = home.join(".local/bin").join(binary);
            check_parents(&path)?;
            if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                self.add(&path, Application, Removal::File)?;
            }
        }
        let library = home.join("Library");
        for area in [
            "Caches",
            "Logs",
            "LaunchAgents",
            "Saved Application State",
            "Preferences",
        ] {
            self.children(&library.join(area), |scan, path, name| {
                let legacy = name.starts_with("com.licoland.")
                    || name.starts_with("land.lico.licoup.")
                    || name.starts_with("dev.licoland.licoup.")
                    || matches!(name, "LicoUp" | "land.lico.licoup" | "dev.licoland.licoup");
                let current = name == "Lico"
                    || name == "land.lico.desktop"
                    || name.starts_with("land.lico.desktop.");
                if (legacy || current)
                    && (!matches!(area, "LaunchAgents" | "Preferences") || name.ends_with(".plist"))
                {
                    let category = if area == "Preferences" {
                        PersonalConversations
                    } else if legacy {
                        LegacyResidue
                    } else {
                        CachesAndRuntime
                    };
                    scan.add(path, category, Removal::Tree)?;
                }
                Ok(())
            })?;
        }
        for name in ["LicoUp", "Lico"] {
            let support = library.join("Application Support").join(name);
            self.data(&support, name == "LicoUp")?;
        }
        Ok(())
    }

    // Split mixed directories at ownership boundaries. Only rmdir the
    // container itself, so unrecognized files and unselected data survive.
    fn data(&mut self, root: &Path, legacy: bool) -> io::Result<()> {
        let runtime = if legacy {
            LegacyResidue
        } else {
            CachesAndRuntime
        };
        self.children(root, |scan, path, name| {
            match name {
                "orditela" if root.ends_with("client-state") => {
                    scan.add(&path.join("build-cache"), runtime, Removal::Tree)?;
                    scan.add(&path.join("layers"), PersonalConversations, Removal::Tree)?;
                    scan.children(&path.join("slots"), |scan, workspace, _| {
                        scan.children(workspace, |scan, slot, name| {
                            if name.starts_with("slot-") {
                                for scratch in ["tmp", "build-cache"] {
                                    scan.add(&slot.join(scratch), runtime, Removal::Tree)?;
                                }
                                scan.add(
                                    &slot.join("workspace"),
                                    PersonalConversations,
                                    Removal::Tree,
                                )?;
                            }
                            Ok(())
                        })
                    })?;
                }
                "client-state" | "stores" | "llm-gateway" | "extension-packages" | "mcp"
                | "subagent-mcp" => scan.data(path, legacy)?,
                "llm-api-key-inventory.json" => scan.add(
                    path,
                    CredentialsAndCustody,
                    Removal::GatewayKeychainInventory,
                )?,
                "credentials"
                | "credentials.json"
                | "vault.json"
                | "custody.json"
                | "keychain.json"
                | "mcp-remote-tokens.json"
                | "remote-mcp-tokens.json"
                | "custody"
                | "extension-custody"
                | "vault"
                | "keychain"
                | "secrets"
                | "remote-mcp"
                | "mcp-tokens"
                | "tokens"
                | "tokens.json"
                | "client-token"
                | "llm-gateway-credential-epoch" => {
                    scan.add(path, CredentialsAndCustody, Removal::Tree)?
                }
                "conversations" | "conversation" | "telostate" | "history" | "rooms"
                | "workspaces" | "room-workspaces" | "snapshots" | "backups"
                | "conversations.json" | "data-home" => {
                    scan.add(path, PersonalConversations, Removal::Tree)?
                }
                "runtime"
                | "conversation-runtime"
                | "logs"
                | "cache"
                | "caches"
                | "catalog-cache"
                | "layerfs"
                | "layerfs-scratch"
                | "build-cache"
                | "build-scratch"
                | "tmp"
                | "temp" => scan.add(path, runtime, Removal::Tree)?,
                "data-home-access.lock" | "data-home-admission.lock" if !legacy => {}
                _ if [
                    "credentials.",
                    "custody.",
                    "keychain.",
                    "vault.",
                    "mcp-tokens.",
                ]
                .iter()
                .any(|prefix| name.starts_with(prefix))
                    && !fs::symlink_metadata(path)?.is_dir() =>
                {
                    scan.add(path, CredentialsAndCustody, Removal::Tree)?
                }
                _ if [
                    ".db",
                    ".sqlite",
                    ".sqlite3",
                    ".sqlite-wal",
                    ".sqlite-shm",
                    ".sqlite3-wal",
                    ".sqlite3-shm",
                    ".db-wal",
                    ".db-shm",
                ]
                .iter()
                .any(|suffix| name.ends_with(suffix))
                    && !fs::symlink_metadata(path)?.is_dir() =>
                {
                    scan.add(path, PersonalConversations, Removal::Tree)?
                }
                _ if [".sock", ".socket", ".pid", ".log", ".lock"]
                    .iter()
                    .any(|suffix| name.ends_with(suffix))
                    && !fs::symlink_metadata(path)?.is_dir() =>
                {
                    scan.add(path, runtime, Removal::Tree)?
                }
                _ => {}
            }
            Ok(())
        })?;
        if legacy && fs::symlink_metadata(root).is_ok_and(|meta| meta.is_dir()) {
            self.add(root, LegacyResidue, Removal::EmptyDirectory)?;
        }
        Ok(())
    }

    fn children(
        &mut self,
        dir: &Path,
        mut visit: impl FnMut(&mut Self, &Path, &str) -> io::Result<()>,
    ) -> io::Result<()> {
        check_parents(dir)?;
        match fs::symlink_metadata(dir) {
            Ok(metadata) if !metadata.is_dir() => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
            Ok(_) => {}
        }
        let mut children = fs::read_dir(dir)?.collect::<io::Result<Vec<_>>>()?;
        children.sort_by_key(fs::DirEntry::file_name);
        for child in children {
            if let Some(name) = child.file_name().to_str() {
                visit(self, &child.path(), name)?;
            }
        }
        Ok(())
    }
}

fn size(path: &Path, metadata: &fs::Metadata) -> io::Result<u64> {
    if !metadata.is_dir() {
        return Ok(metadata.len());
    }
    let mut bytes = 0u64;
    for child in fs::read_dir(path)? {
        let child = child?;
        bytes = bytes
            .checked_add(size(&child.path(), &child.metadata()?)?)
            .ok_or_else(|| io::Error::other("uninstall size overflow"))?;
    }
    Ok(bytes)
}

pub(super) fn check_host_path(root: &Path) -> io::Result<()> {
    check_parents(&root.join("client-state/conversation-runtime/host-owner.lock"))?;
    for name in ["host-owner.lock", "endpoint-token", "host-generation"] {
        let path = root.join("client-state/conversation-runtime").join(name);
        if fs::symlink_metadata(path).is_ok_and(|m| !m.is_file()) {
            return Err(io::Error::other("invalid host control file"));
        }
    }
    Ok(())
}

// Leaf symlinks are measured with lstat and unlinked, never traversed.
pub(super) fn check_parents(path: &Path) -> io::Result<()> {
    for parent in path.ancestors().skip(1) {
        #[cfg(target_os = "macos")]
        if matches!(parent.to_str(), Some("/var" | "/tmp")) {
            continue;
        }
        match fs::symlink_metadata(parent) {
            Ok(meta) if meta.is_symlink() => {
                return Err(io::Error::other("linked uninstall parent"));
            }
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    Ok(())
}
