//! Repository-scoped writer admission and three-way publication of LayerFS checkpoints.
use super::*;
use orditela_sdk::layerfs::{
    GcPolicy, LayerEntry, LayerEntryKind, LayerStore, WorkspaceOverlay, hash_file_streaming,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Component, Path, PathBuf},
};

fn home(store: &ConversationStore) -> Result<PathBuf> {
    Ok(store
        .portable_root()
        .or_else(|| store.db_path().parent())
        .ok_or_else(|| anyhow!("missing_data_home"))?
        .join("client-state/orditela"))
}

pub(crate) fn sweep(store: &ConversationStore) -> Result<()> {
    let root = home(store)?;
    if root.join("cow").try_exists()? {
        LayerStore::open(root)?.sweep_stale_workspaces(&BTreeSet::new())?;
    }
    Ok(())
}

pub(crate) fn prepare_direct(
    store: &ConversationStore,
    scope: &lico_conversation::ConversationRuntimeScope,
    agent: &str,
    params: &Value,
) -> Result<Option<Turn>> {
    if params["readOnly"] == true {
        return Ok(None);
    }
    let Some(cwd) = params["workingDirectory"]
        .as_str()
        .or_else(|| params["cwd"].as_str())
    else {
        return Ok(None);
    };
    // Unbound provider launch folders may be the user's home or scratch directory.
    if !Path::new(cwd)
        .ancestors()
        .any(|path| path.join(".git").exists())
    {
        return Ok(None);
    }
    let paths = match params["scope"].as_array() {
        Some(items) if !items.is_empty() => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| anyhow!("invalid_write_scope"))
            })
            .collect::<Result<Vec<_>>>()?,
        _ => vec![".".to_owned()],
    };
    let lock = lico_foundation::platform::file_security::open_private_lock_file(
        &store.db_path().with_extension("handoff.lock"),
    )?;
    lock.lock()?;
    let Some(writer) = Writer::plan(store, cwd, &paths)? else {
        return Ok(None);
    };
    store.reserve_direct_writer(&scope.dispatch_id, &writer.root, &writer.paths)?;
    store.claim_write_scope(
        &scope.conversation_id,
        lico_conversation::store::WriteScopeClaim {
            task_id: scope.dispatch_id.clone(),
            owner: agent.to_owned(),
            scope: paths,
            deliverable: String::new(),
            parent_id: None,
            claimed_at_ms: super::runs::now_unix_ms(),
        },
        false,
    )?;
    drop(lock);
    writer.begin(store, &scope.dispatch_id).map(Some)
}

pub(super) struct Writer {
    pub root: PathBuf,
    subdir: PathBuf,
    pub paths: Vec<String>,
    pub isolated: bool,
}

impl Writer {
    // The caller holds the cross-process admission lock until the reservation is durable.
    pub fn plan(store: &ConversationStore, cwd: &str, scope: &[String]) -> Result<Option<Self>> {
        let cwd = Path::new(cwd);
        if !cwd.try_exists()? {
            return Ok(None);
        }
        let cwd = cwd.canonicalize()?;
        ensure!(cwd.is_dir(), "invalid_working_directory");
        let root = cwd
            .ancestors()
            .find(|p| p.join(".git").exists())
            .unwrap_or(&cwd);
        if root.parent().is_none() || root == Path::new("/private/tmp") || root == Path::new("/tmp")
        {
            return Ok(None);
        }
        let data_root = store
            .portable_root()
            .or_else(|| store.db_path().parent())
            .ok_or_else(|| anyhow!("missing_data_home"))?
            .canonicalize()?;
        ensure!(!data_root.starts_with(root), "layer_store_inside_workspace");
        let subdir = cwd.strip_prefix(root)?.to_owned();
        let mut paths = Vec::new();
        for item in scope {
            let path = if item == "*" {
                Path::new(".")
            } else {
                Path::new(item)
            };
            ensure!(
                !path.components().any(|c| matches!(c, Component::ParentDir)),
                "invalid_write_scope"
            );
            let abs = cwd.join(path);
            let rel = abs
                .strip_prefix(root)
                .map_err(|_| anyhow!("invalid_write_scope"))?;
            let rel = rel.components().collect::<PathBuf>();
            paths.push(if rel.as_os_str().is_empty() {
                ".".into()
            } else {
                rel.to_string_lossy().replace('\\', "/")
            });
        }
        let isolated = store.prism_writer_overlaps(
            root.to_str()
                .ok_or_else(|| anyhow!("invalid_working_directory"))?,
            &paths,
        )?;
        Ok(Some(Self {
            root: root.into(),
            subdir,
            paths,
            isolated,
        }))
    }

    pub fn begin(self, store: &ConversationStore, run: &str) -> Result<Turn> {
        let mut layers = LayerStore::open(home(store)?)?;
        if !self.isolated {
            let base = layers.ingest_base(&self.root, "Prism turn baseline")?;
            return Ok(Turn::InPlace(base.commit_id));
        }
        let id = run.replace(':', "-");
        let overlay = layers.provision_workspace(&id, &self.root, None)?;
        Ok(Turn::Overlay(Box::new(Overlay {
            layers,
            overlay,
            writer: self,
            finished: false,
        })))
    }
}
pub(crate) enum Turn {
    InPlace(String),
    Overlay(Box<Overlay>),
}
impl Turn {
    pub fn configure(&self, params: &mut Value) {
        params["layerWorkspace"] = json!(true);
        if let Self::Overlay(o) = self {
            let cwd = o.overlay.work_dir.join(&o.writer.subdir);
            params["cwd"] = json!(cwd);
            params["workingDirectory"] = json!(cwd);
            params["cargoTargetDir"] = json!(o.overlay.build_cache_dir);
            params["prismWorkspaceRoot"] = json!(o.overlay.work_dir);
        }
    }
    pub fn finish(self, store: &ConversationStore, success: bool) -> Result<Value> {
        match self {
            Self::InPlace(id) => Ok(json!({"tier":1,"baseCommitId":id})),
            Self::Overlay(mut o) => {
                let result = if success {
                    o.publish(store)
                } else {
                    Ok(json!({"tier":2,"discarded":true}))
                };
                o.cleanup(success && result.is_ok())?;
                result
            }
        }
    }
}

pub(crate) struct Overlay {
    layers: LayerStore,
    overlay: WorkspaceOverlay,
    writer: Writer,
    finished: bool,
}
impl Drop for Overlay {
    fn drop(&mut self) {
        if !self.finished
            && let Err(error) = self.cleanup(false)
        {
            log::error!("Prism workspace cleanup failed: {error}");
        }
    }
}

fn manifest(layers: &LayerStore, id: &str) -> Result<BTreeMap<String, LayerEntry>> {
    Ok(layers
        .commit_entries(id)?
        .into_iter()
        .map(|e| (e.rel_path.clone(), e))
        .collect())
}
fn identity(entry: Option<&LayerEntry>) -> Option<(&str, u32)> {
    entry.map(|e| (e.digest.as_str(), e.mode))
}
fn live_file(path: &Path) -> io::Result<Option<(String, u32)>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    #[cfg(unix)]
    let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777;
    #[cfg(not(unix))]
    let mode = if meta.permissions().readonly() {
        0o444
    } else {
        0o644
    };
    Ok(Some((hash_file_streaming(path)?.0, mode)))
}
fn safe_parent(root: &Path, rel: &Path) -> io::Result<bool> {
    let mut dir = root.to_owned();
    for part in rel.components() {
        let Component::Normal(name) = part else {
            return Ok(false);
        };
        if name.eq_ignore_ascii_case(".git") {
            return Ok(false);
        }
        dir.push(name);
        if dir == root.join(rel) {
            break;
        }
        match fs::symlink_metadata(&dir) {
            Ok(m) if !m.is_dir() => return Ok(false),
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(true)
}

impl Overlay {
    fn cleanup(&mut self, success: bool) -> Result<()> {
        self.layers
            .finish_workspace(&self.overlay.workspace_id, success, GcPolicy::immediate())?;
        ensure!(!self.overlay.overlay_root.try_exists()?, "layer_gc_failed");
        self.finished = true;
        Ok(())
    }

    fn publish(&mut self, store: &ConversationStore) -> Result<Value> {
        let checkpoint = self
            .layers
            .commit_checkpoint(&self.overlay.workspace_id, "Prism publication")?;
        let base = manifest(&self.layers, &self.overlay.base_commit_id)?;
        let next = manifest(&self.layers, &checkpoint.commit_id)?;
        let root = &self.writer.root;
        let lock = lico_foundation::platform::file_security::open_private_lock_file(
            &self.layers.home().join("publish.lock"),
        )?;
        lock.lock()?;
        let mut conflicts = Vec::new();
        let mut applied = Vec::new();
        for key in base.keys().chain(next.keys()).collect::<BTreeSet<_>>() {
            let old = base.get(key);
            let new = next.get(key);
            if identity(old) == identity(new) && old.map(|e| e.kind) == new.map(|e| e.kind) {
                continue;
            }
            let rel = Path::new(key);
            let dest = root.join(rel);
            let allowed = self
                .writer
                .paths
                .iter()
                .any(|p| p == "." || rel.starts_with(p));
            let safe = safe_parent(root, rel)?
                && old
                    .into_iter()
                    .chain(new)
                    .all(|e| e.kind == LayerEntryKind::File);
            let live = if safe {
                match live_file(&dest) {
                    Ok(file) => file,
                    Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                        conflicts.push(json!({"relPath":key,"reason":"fileTypeChanged","base":old.map(|e|&e.digest),"live":null,"overlay":new.map(|e|&e.digest)}));
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                }
            } else {
                None
            };
            let current = live.as_ref().map(|(digest, mode)| (digest.as_str(), *mode));
            if safe && current == identity(new) {
                continue;
            }
            let reason = if !allowed {
                "outsideScope"
            } else if !safe {
                "unsafePath"
            } else {
                "diverged"
            };
            if !allowed || !safe || current != identity(old) || !self.apply(rel, new, &live)? {
                conflicts.push(json!({"relPath":key,"reason":reason,"base":old.map(|e|&e.digest),"live":live.map(|x|x.0),"overlay":new.map(|e|&e.digest)}));
            } else {
                applied.push(key);
            }
        }
        let mut receipt = json!({"tier":2,"baseCommitId":self.overlay.base_commit_id,"commitId":checkpoint.commit_id,"applied":applied,"conflicts":conflicts});
        if !conflicts.is_empty() {
            let blob =
                store.put_artifact_blob(&serde_json::to_vec(&receipt)?, "application/json")?;
            receipt["blob"] = json!(format!("blob:{}", blob.digest));
        }
        Ok(receipt)
    }

    fn apply(
        &self,
        rel: &Path,
        new: Option<&LayerEntry>,
        live: &Option<(String, u32)>,
    ) -> Result<bool> {
        let root = &self.writer.root;
        let dest = root.join(rel);
        let parent = dest.parent().ok_or_else(|| anyhow!("invalid_layer_path"))?;
        if let Some(entry) = new {
            fs::create_dir_all(parent)?;
            let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
            io::copy(
                &mut fs::File::open(self.layers.cas_blob_path(&entry.digest))?,
                tmp.as_file_mut(),
            )?;
            #[cfg(unix)]
            fs::set_permissions(
                tmp.path(),
                std::os::unix::fs::PermissionsExt::from_mode(entry.mode & 0o777),
            )?;
            ensure!(
                hash_file_streaming(tmp.path())?.0 == entry.digest,
                "layer_digest_mismatch"
            );
            if !safe_parent(root, rel)? || &live_file(&dest)? != live {
                return Ok(false);
            }
            if live.is_none() {
                match tmp.persist_noclobber(dest) {
                    Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
                    result => {
                        result?;
                    }
                }
            } else {
                tmp.persist(dest)?;
            }
        } else {
            if !safe_parent(root, rel)? || &live_file(&dest)? != live {
                return Ok(false);
            }
            fs::remove_file(&dest)?;
            for dir in parent.ancestors().take_while(|d| *d != root) {
                match fs::remove_dir(dir) {
                    Ok(()) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::NotFound
                        ) =>
                    {
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(true)
    }
}
