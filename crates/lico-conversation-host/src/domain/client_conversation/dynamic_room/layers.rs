//! Repository writer admission, LayerFS publication and inverse-merge undo.
use super::*;
use orditela_sdk::{
    host::HostError,
    layerfs::{
        ConflictKind, ConflictReceipt, DEFAULT_CAS_KEEP_WINDOW, LayerCommit, LayerStore,
        MergeConflict, OverlaySlotLease, SlotPromotionOutcome, UndoOutcome, workspace_key_for,
    },
};
use std::{
    collections::BTreeSet,
    path::{Component, Path, PathBuf},
};

fn home(store: &ConversationStore) -> Result<PathBuf> {
    Ok(store
        .portable_root()
        .or_else(|| store.db_path().parent())
        .ok_or_else(|| anyhow!("missing_data_home"))?
        .join("client-state/orditela"))
}

fn open(store: &ConversationStore) -> Result<LayerStore> {
    let root = home(store)?;
    let blobs = store
        .telostate_blobs_dir()
        .unwrap_or_else(|| root.join("blobs"));
    Ok(LayerStore::open_with_cas_root(root, blobs)?)
}

pub(crate) fn sweep(store: &ConversationStore) -> Result<()> {
    if home(store)?.join("layers/index.sqlite").try_exists()? {
        let mut layers = open(store)?;
        layers.sweep_build_cache(6 * 1024 * 1024 * 1024)?;
        // The shared pool includes unrelated Telostate bytes. Age LayerFS
        // objects by generation only, never by the combined pool size.
        layers.gc_cas_generational(DEFAULT_CAS_KEEP_WINDOW, u64::MAX)?;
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
    let Some(writer) = Writer::plan(store, cwd, &paths, None)? else {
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
    writer
        .begin(store, &scope.conversation_id, &scope.dispatch_id)
        .map(Some)
}

#[derive(Clone, Copy, Default, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum ConflictPolicy {
    #[default]
    Auto,
    Queue,
    Overlay,
    Reject,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Writer {
    pub root: PathBuf,
    subdir: PathBuf,
    pub paths: Vec<String>,
    pub isolated: bool,
    #[serde(skip)]
    pub blockers: Vec<String>,
}

impl Writer {
    // The caller holds the cross-process admission lock until the reservation is durable.
    pub fn plan(
        store: &ConversationStore,
        cwd: &str,
        scope: &[String],
        schedule: Option<(&str, ConflictPolicy)>,
    ) -> Result<Option<Self>> {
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
        let (mut blockers, external) = store.prism_writer_overlaps_runs(
            schedule.map_or("", |s| s.0),
            root.to_str()
                .ok_or_else(|| anyhow!("invalid_working_directory"))?,
            &paths,
        )?;
        let conflict = external || !blockers.is_empty();
        let isolated = match schedule.map(|s| s.1) {
            None | Some(ConflictPolicy::Overlay) => conflict,
            Some(ConflictPolicy::Reject) => {
                ensure!(!conflict, "write_scope_collision");
                false
            }
            Some(ConflictPolicy::Auto | ConflictPolicy::Queue) => {
                ensure!(!external, "write_scope_collision");
                false
            }
        };
        if isolated {
            blockers.clear();
        }
        Ok(Some(Self {
            blockers,
            root: root.into(),
            subdir,
            paths,
            isolated,
        }))
    }

    pub fn begin(self, store: &ConversationStore, room: &str, run: &str) -> Result<Turn> {
        let mut layers = open(store)?;
        let turn = serde_json::to_string(&(room, run))?;
        if self.isolated {
            // Acquisition synchronizes to the live baseline, including mtimes.
            let lease =
                layers.acquire_overlay_slot(&workspace_key_for(&self.root), &self.root, 2)?;
            Ok(Turn::Overlay(Box::new(Overlay {
                layers,
                lease,
                writer: self,
                turn,
                verify: None,
            })))
        } else {
            let base = layers.ingest_base(&self.root, "Prism turn baseline")?;
            Ok(Turn::InPlace {
                base,
                root: self.root,
                turn,
            })
        }
    }
}

pub(crate) enum Turn {
    InPlace {
        base: LayerCommit,
        root: PathBuf,
        turn: String,
    },
    Overlay(Box<Overlay>),
}

pub(crate) struct Overlay {
    layers: LayerStore,
    lease: OverlaySlotLease,
    writer: Writer,
    turn: String,
    verify: Option<Vec<String>>,
}

impl Turn {
    pub fn configure(&self, params: &mut Value) {
        params["layerWorkspace"] = json!(true);
        if let Self::Overlay(o) = self {
            let cwd = if o.writer.subdir.as_os_str().is_empty() {
                o.lease.work_dir().to_owned()
            } else {
                o.lease.work_dir().join(&o.writer.subdir)
            };
            params["cwd"] = json!(cwd);
            params["workingDirectory"] = json!(cwd);
            params["cargoTargetDir"] = json!(o.lease.build_cache_dir());
            params["prismWorkspaceRoot"] = json!(o.lease.work_dir());
        }
    }

    pub(super) fn new_artifacts(
        &self,
        store: &ConversationStore,
        paths: &BTreeSet<String>,
    ) -> Result<BTreeSet<&'static str>> {
        let (root, base) = match self {
            Self::InPlace { root, base, .. } => (root.as_path(), base.root_tree_hash.as_str()),
            Self::Overlay(o) => (o.lease.work_dir(), o.lease.base_tree_hash()),
        };
        let mut kinds = BTreeSet::new();
        if paths.is_empty() {
            return Ok(kinds);
        }
        let old = open(store)?.flatten_tree_entries(base)?;
        for name in paths {
            let path = Path::new(name);
            let rel = path.strip_prefix(root).unwrap_or(path);
            if rel.components().any(|c| !matches!(c, Component::Normal(_)))
                || old.contains_key(&rel.to_string_lossy().replace('\\', "/"))
                || !root.join(rel).is_file()
            {
                continue;
            }
            match rel.extension().and_then(|x| x.to_str()) {
                Some("sql" | "prisma" | "proto" | "graphql") => {
                    kinds.insert("schema");
                }
                Some("rs" | "ts" | "tsx" | "js" | "py" | "go" | "dart") => {
                    kinds.insert("module");
                }
                _ => {}
            }
        }
        Ok(kinds)
    }

    pub(super) fn build_env(&self) -> Option<std::collections::BTreeMap<String, String>> {
        match self {
            Self::Overlay(o) => Some(o.lease.build_env_overrides(false)),
            Self::InPlace { .. } => None,
        }
    }

    pub(super) fn verified_with(&mut self, argv: Vec<String>) {
        if let Self::Overlay(o) = self {
            o.verify = Some(argv)
        }
    }

    pub(super) fn review_checkpoint(&mut self, store: &ConversationStore) -> Result<Publication> {
        match self {
            Self::InPlace { base, root, turn } => {
                Ok(Publication::Applied(record(store, base, root, turn)?))
            }
            Self::Overlay(o) => {
                let candidate = o.candidate()?;
                Ok(Publication::Pending {
                    root: o.writer.root.clone(),
                    paths: o.writer.paths.clone(),
                    turn: o.turn.clone(),
                    base: o.lease.base_tree_hash().to_owned(),
                    candidate,
                    verify: o.verify.clone(),
                })
            }
        }
    }

    pub fn finish(self, store: &ConversationStore, success: bool) -> Result<Value> {
        match self {
            Self::InPlace { base, root, turn } => record(store, &base, &root, &turn),
            Self::Overlay(mut o) => {
                let outcome = if success {
                    let base = o.lease.base_tree_hash().to_owned();
                    let candidate = o.candidate()?;
                    o.publish(store, &base, &candidate, false)?
                } else {
                    json!({"tier":2,"discarded":true})
                };
                o.layers.release_overlay_slot(o.lease)?;
                Ok(outcome)
            }
        }
    }
}

fn record(store: &ConversationStore, base: &LayerCommit, root: &Path, turn: &str) -> Result<Value> {
    let mut layers = open(store)?;
    let after = layers.ingest_tree_with_base(root, Some(&base.root_tree_hash))?;
    let mut result = json!({"tier":1,"baseCommitId":base.commit_id});
    if after == base.root_tree_hash {
        return Ok(result);
    }
    // Later publications may have landed while the author was running.
    // Replay only their deltas onto the original baseline so inverse merge
    // cannot roll back another settled operation along with this turn.
    let mut before = base.root_tree_hash.clone();
    for op in layers
        .list_operations(&base.workspace_key)?
        .into_iter()
        .filter(|op| op.created_at_ms >= base.created_at_ms && op.undone_at_ms.is_none())
    {
        let merged = layers.merge_trees_three_way(&op.tree_before, &before, &op.tree_after)?;
        ensure!(merged.conflicts.is_empty(), "workspace_publish_conflict");
        before = merged.merged_tree_hash;
    }
    if before != after {
        let op = layers.record_operation(&base.workspace_key, turn, &before, &after)?;
        result["opId"] = json!(op.op_id);
    }
    Ok(result)
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) enum Publication {
    Applied(Value),
    Pending {
        root: PathBuf,
        paths: Vec<String>,
        turn: String,
        base: String,
        candidate: String,
        verify: Option<Vec<String>>,
    },
}

impl Publication {
    pub fn resolve(self, store: &ConversationStore, accept: bool) -> Result<Value> {
        let (root, paths, turn, base, candidate, verify) = match self {
            Self::Applied(value) => return Ok(value),
            Self::Pending {
                root,
                paths,
                turn,
                base,
                candidate,
                verify,
            } => (root, paths, turn, base, candidate, verify),
        };
        if !accept {
            return Ok(json!({"tier":2,"discarded":true}));
        }
        let mut layers = open(store)?;
        let lease = layers.acquire_overlay_slot(&workspace_key_for(&root), &root, 2)?;
        let writer = Writer {
            root,
            paths,
            subdir: PathBuf::new(),
            isolated: true,
            blockers: vec![],
        };
        let mut overlay = Overlay {
            layers,
            lease,
            writer,
            turn,
            verify,
        };
        overlay.publish(store, &base, &candidate, true)
    }
}

fn conflict(store: &ConversationStore, receipt: &ConflictReceipt) -> Result<Value> {
    let blob = store.put_artifact_blob(&serde_json::to_vec(receipt)?, "application/json")?;
    Ok(
        json!({"tier":2,"conflicts":receipt.conflicts,"verifyFailure":receipt.verify_failure,
        "blob":format!("blob:{}",blob.digest),"published":false}),
    )
}

impl Overlay {
    fn candidate(&mut self) -> Result<String> {
        Ok(self
            .layers
            .ingest_tree_with_base(self.lease.work_dir(), self.lease.current_tree_hash())?)
    }

    fn publish(
        &mut self,
        store: &ConversationStore,
        base: &str,
        candidate: &str,
        restored: bool,
    ) -> Result<Value> {
        let live = self.lease.base_tree_hash().to_owned();
        let mut conflicts = Vec::new();
        if !self.writer.paths.iter().any(|p| p == ".") {
            let old = self.layers.flatten_tree_entries(base)?;
            let new = self.layers.flatten_tree_entries(candidate)?;
            for name in old.keys().chain(new.keys()).collect::<BTreeSet<_>>() {
                fn identity(
                    e: &orditela_sdk::layerfs::LayerEntry,
                ) -> (&str, orditela_sdk::layerfs::MerkleEntryKind, u32) {
                    (&e.hash, e.kind, e.mode)
                }
                if !self
                    .writer
                    .paths
                    .iter()
                    .any(|p| Path::new(name).starts_with(p))
                    && old.get(name).map(identity) != new.get(name).map(identity)
                {
                    conflicts.push(MergeConflict {
                        path: name.clone(),
                        kind: ConflictKind::IncompatibleEdits,
                    });
                }
            }
        }
        // On review resumption the fixed slot has a fresh baseline. Rebase the
        // saved candidate before handing publication back to the SDK.
        let mut merged = candidate.to_owned();
        let mut verify_merged = false;
        if restored || !conflicts.is_empty() {
            let current = if restored {
                live.clone()
            } else {
                self.layers
                    .ingest_tree_with_base(&self.writer.root, Some(&live))?
            };
            let outcome = self
                .layers
                .merge_trees_three_way(base, &current, candidate)?;
            conflicts.extend(outcome.conflicts);
            if !conflicts.is_empty() {
                return conflict(
                    store,
                    &ConflictReceipt {
                        turn_id: self.turn.clone(),
                        base_tree: base.into(),
                        live_tree: current,
                        candidate_tree: candidate.into(),
                        conflicts,
                        verify_failure: None,
                    },
                );
            }
            merged = outcome.merged_tree_hash;
            verify_merged = !outcome.dual_edited_merged_paths.is_empty();
        }
        if restored {
            self.layers.sync_slot_to_tree(&mut self.lease, &merged)?;
        }
        let env = self.lease.build_env_overrides(false);
        let verify = self.verify.as_ref().map(|argv| {
            move |path: &Path| match super::runs::checks::execute(path, argv, Some(&env)) {
                Ok((true, _)) => Ok(()),
                Ok((false, _)) => Err("prism_verification_failed".to_owned()),
                Err(e) => {
                    log::warn!("Merge verification failed: {e}");
                    Err("prism_verify_command_failed".to_owned())
                }
            }
        });
        if verify_merged
            && let Some(check) = &verify
            && let Err(reason) = check(self.lease.work_dir())
        {
            return conflict(
                store,
                &ConflictReceipt {
                    turn_id: self.turn.clone(),
                    base_tree: base.into(),
                    live_tree: live,
                    candidate_tree: candidate.into(),
                    conflicts,
                    verify_failure: Some(reason),
                },
            );
        }
        match self.layers.promote_slot_to_live(
            &mut self.lease,
            &self.writer.root,
            &self.turn,
            verify,
        )? {
            SlotPromotionOutcome::Applied {
                op_id,
                merged_tree_hash,
            } => Ok(
                json!({"tier":2,"opId":op_id,"tree":merged_tree_hash,"published":true,"conflicts":[]}),
            ),
            SlotPromotionOutcome::Conflict { receipt, .. } => conflict(store, &receipt),
        }
    }
}

pub(crate) fn undo(
    store: &ConversationStore,
    room: &str,
    id: &str,
    cwd: Option<&str>,
) -> Result<Value> {
    store.get(room)?;
    let bound = store.conversation_primary_working_directory(room);
    let dir = Path::new(
        cwd.or(bound.as_deref())
            .ok_or_else(|| anyhow!("invalid_working_directory"))?,
    );
    ensure!(
        dir.is_absolute() && dir.is_dir(),
        "invalid_working_directory"
    );
    let dir = dir.canonicalize()?;
    let root = dir
        .ancestors()
        .find(|p| p.join(".git").exists())
        .unwrap_or(&dir);
    let mut layers = open(store)?;
    let op = layers
        .get_operation(id)?
        .ok_or_else(|| anyhow!("workspace_undo_not_found"))?;
    ensure!(
        serde_json::from_str::<(String, String)>(&op.turn_id).is_ok_and(|(owner, _)| owner == room),
        "workspace_undo_not_found"
    );
    match layers.undo_operation(root, id) {
        Ok(UndoOutcome::Applied {
            op_id,
            merged_tree_hash,
        }) => Ok(json!({"opId":op_id,"tree":merged_tree_hash,"undone":true})),
        Ok(UndoOutcome::Conflict { .. }) | Err(HostError::Conflict(_)) => {
            Err(anyhow!("workspace_undo_conflict"))
        }
        Err(HostError::NotFound(_)) => Err(anyhow!("workspace_undo_not_found")),
        Err(e) => Err(anyhow::Error::new(e).context("workspace_undo_failed")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn shared_blobs_fixed_slots_and_review_rebase() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let store = ConversationStore::open(tmp.path())?;
        let repo = tempfile::tempdir()?;
        let root = repo.path().canonicalize()?;
        let file = root.join("X");
        fs::write(&file, "before")?;
        let mut layers = open(&store)?;
        assert_eq!(
            layers.cas_root(),
            store.telostate_blobs_dir().unwrap().canonicalize()?
        );
        let blob = store.put_artifact_blob(b"before", "text/plain")?;
        assert_eq!(layers.read_blob(&blob.digest)?, b"before");
        let key = workspace_key_for(&root);
        let first = layers.acquire_overlay_slot(&key, &root, 2)?;
        let second = layers.acquire_overlay_slot(&key, &root, 2)?;
        assert_eq!((first.slot_index(), second.slot_index()), (0, 1));
        let canonical = first.work_dir().canonicalize()?;
        assert_eq!(
            file.metadata()?.modified()?,
            canonical.join("X").metadata()?.modified()?
        );
        assert!(matches!(
            layers.acquire_overlay_slot(&key, &root, 2),
            Err(HostError::Conflict(_))
        ));
        layers.release_overlay_slot(first)?;
        let writer = Writer {
            root: root.clone(),
            paths: vec![".".into()],
            subdir: PathBuf::new(),
            isolated: true,
            blockers: vec![],
        };
        let mut turn = writer.begin(&store, "room", "A")?;
        let mut params = json!({});
        turn.configure(&mut params);
        assert_eq!(params["cwd"], json!(canonical));
        fs::write(canonical.join("X"), "after")?;
        let saved = turn.review_checkpoint(&store)?;
        drop(turn);
        fs::write(root.join("Y"), "later")?;
        let result = saved.resolve(&store, true)?;
        assert!(result["opId"].is_string(), "{result}");
        assert_eq!(fs::read_to_string(&file)?, "after");
        assert_eq!(layers.list_operations(&key)?.len(), 1);
        layers.undo_operation(&root, result["opId"].as_str().unwrap())?;
        assert_eq!(fs::read_to_string(file)?, "before");
        assert_eq!(fs::read_to_string(root.join("Y"))?, "later");
        layers.release_overlay_slot(second)?;
        Ok(())
    }
}
