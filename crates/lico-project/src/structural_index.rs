//! Read-only workspace observations. This index has no role in project
//! registration, admission, or deciding whether two declarations are related.
use serde::Deserialize;
use std::{
    collections::VecDeque,
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    io::{self, Read},
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

mod render;
mod scan;
#[cfg(test)]
mod tests;

/// Validate the wire budget even for a host-provided renderer.
pub fn within_card_budget(block: &str, max_tokens: usize) -> bool {
    block.len() <= 3200 && render::estimated_tokens(block) <= max_tokens.min(900)
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct StructuralIndexConfig {
    pub enabled: bool,
    pub max_tokens: usize,
    pub scan_budget_ms: u64,
}

impl Default for StructuralIndexConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_tokens: 900,
            scan_budget_ms: 150,
        }
    }
}

impl StructuralIndexConfig {
    pub fn load_from_data_root(portable_root: Option<&Path>) -> Self {
        let Some(root) = portable_root else {
            return Self::default();
        };
        let path = root.join("client-state/structural-index.json");
        let Some(text) = optional(read_text(&path, 16 * 1024)) else {
            return Self::default();
        };
        serde_json::from_str(&text).unwrap_or_else(|error| {
            log::debug!(
                "Ignoring invalid structural index config at line {}",
                error.line()
            );
            Self::default()
        })
    }
}

pub struct StructuralIndexQuery<'a> {
    pub workspace_root: &'a Path,
    pub scope: &'a [String],
}

pub trait WorkspaceStructureProvider: Send + Sync {
    fn is_enabled(&self) -> bool;
    fn extract_facts(&self, query: &StructuralIndexQuery<'_>) -> Option<WorkspaceStructuralFacts>;
    /// Return a complete section beginning with `[Workspace structure]\n`,
    /// omitting it if no observations fit the budget.
    fn render_state_card_block(&self, query: &StructuralIndexQuery<'_>) -> Option<String>;
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkspaceStructuralFacts {
    pub packages: Vec<WorkspacePackageFact>,
    pub public_interfaces: Vec<PublicInterfaceFact>,
    pub database_schema: DatabaseSchemaFacts,
    pub registered_tools: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WorkspacePackageFact {
    pub name: String,
    pub rel_path: String,
    pub description: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterfaceKind {
    RustTrait,
    RustStruct,
    TypeScriptInterface,
    TypeScriptType,
    DartAbstractClass,
    DartInterface,
    GoInterface,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicInterfaceFact {
    pub kind: InterfaceKind,
    pub name: String,
    pub rel_path: String,
    pub signature: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DatabaseSchemaFacts {
    pub tables: Vec<String>,
    pub highest_migration_number: Option<u32>,
}

#[derive(PartialEq, Eq)]
struct CacheKey {
    root: PathBuf,
    fingerprint: u64,
    scope: Vec<PathBuf>,
    max_tokens: usize,
}

struct Snapshot {
    key: CacheKey,
    facts: WorkspaceStructuralFacts,
    block: Option<String>,
}

// Shared by short-lived standby and session providers. No filesystem access,
// rendering or copying of facts takes place under this lock.
static CACHE: Mutex<VecDeque<Arc<Snapshot>>> = Mutex::new(VecDeque::new());

#[derive(Default)]
pub struct ObjectiveWorkspaceIndexer {
    config: StructuralIndexConfig,
}

impl ObjectiveWorkspaceIndexer {
    pub fn new(config: StructuralIndexConfig) -> Self {
        Self { config }
    }

    fn snapshot(&self, query: &StructuralIndexQuery<'_>) -> Option<Arc<Snapshot>> {
        if !self.is_enabled()
            || self.config.scan_budget_ms == 0
            || query.workspace_root.as_os_str().is_empty()
        {
            return None;
        }
        // Leave headroom for sorting, rendering and the caller's card framing.
        let budget = Duration::from_millis(self.config.scan_budget_ms.min(150));
        let deadline = Instant::now() + budget.mul_f32(0.8);
        let root = optional(query.workspace_root.canonicalize())?;
        if !root.is_dir() || root.parent().is_none() {
            return None;
        }
        let key = CacheKey {
            fingerprint: fingerprint(&root),
            scope: normalized_scope(query),
            root,
            max_tokens: self.config.max_tokens.min(900),
        };
        if let Some(hit) = CACHE
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .find(|s| s.key == key)
            .cloned()
        {
            return Some(hit);
        }
        let facts = scan::collect(&key.root, &key.scope, deadline)?;
        let block = render::block(&facts, key.max_tokens);
        let snapshot = Arc::new(Snapshot { key, facts, block });
        let mut cache = CACHE.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(hit) = cache.iter().find(|s| s.key == snapshot.key) {
            return Some(Arc::clone(hit));
        }
        cache.push_front(Arc::clone(&snapshot));
        let evicted = if cache.len() > 16 {
            cache.pop_back()
        } else {
            None
        };
        drop(cache);
        drop(evicted);
        Some(snapshot)
    }
}

impl WorkspaceStructureProvider for ObjectiveWorkspaceIndexer {
    fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    fn extract_facts(&self, query: &StructuralIndexQuery<'_>) -> Option<WorkspaceStructuralFacts> {
        Some(self.snapshot(query)?.facts.clone())
    }

    fn render_state_card_block(&self, query: &StructuralIndexQuery<'_>) -> Option<String> {
        self.snapshot(query)?.block.clone()
    }
}

fn normalized_scope(query: &StructuralIndexQuery<'_>) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for item in query.scope.iter().take(128) {
        if item.len() > 4096 {
            continue;
        }
        let item = item.trim().replace('\\', "/");
        if matches!(item.as_str(), "." | "./" | "*") {
            return Vec::new();
        }
        let path = Path::new(&item);
        let rel = path.strip_prefix(query.workspace_root).unwrap_or(path);
        if rel.as_os_str().is_empty() {
            continue;
        }
        if rel
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
        {
            paths.push(
                rel.components()
                    .filter(|c| *c != Component::CurDir)
                    .collect(),
            );
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

// Optional inputs can disappear during a walk. Report failures without logging
// repository paths, source text, or private data-root contents.
fn optional<T>(result: io::Result<T>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            if error.kind() != io::ErrorKind::NotFound {
                log::debug!("Structural index skipped input: {:?}", error.kind());
            }
            None
        }
    }
}

fn read_text(path: &Path, limit: u64) -> io::Result<String> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut text = String::new();
    fs::File::open(path)?
        .take(limit + 1)
        .read_to_string(&mut text)?;
    if u64::try_from(text.len()).map_or(true, |n| n > limit) || text.as_bytes().contains(&0) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(text)
}

const MANIFESTS: [&str; 5] = [
    "Cargo.toml",
    "package.json",
    "pubspec.yaml",
    "pyproject.toml",
    "go.mod",
];

fn stamp(path: &Path, hash: &mut DefaultHasher) {
    if let Some(meta) = optional(fs::symlink_metadata(path)) {
        path.hash(hash);
        meta.len().hash(hash);
        optional(meta.modified()).hash(hash);
    }
}

fn git_fingerprint(root: &Path, hash: &mut DefaultHasher) -> Option<()> {
    let marker = root.join(".git");
    let git = if marker.is_file() {
        let pointer = optional(read_text(&marker, 4096))?;
        root.join(pointer.trim().strip_prefix("gitdir:")?.trim())
    } else {
        marker
    };
    let head = optional(read_text(&git.join("HEAD"), 4096))?;
    head.hash(hash);
    stamp(&git.join("index"), hash);
    if let Some(reference) = head.trim().strip_prefix("ref: ")
        && reference.starts_with("refs/")
        && Path::new(reference)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        let common = optional(read_text(&git.join("commondir"), 4096))
            .map_or_else(|| git.clone(), |s| git.join(s.trim()));
        if let Some(value) = optional(read_text(&common.join(reference), 4096)) {
            value.hash(hash);
        } else {
            let packed = common.join("packed-refs");
            stamp(&packed, hash);
            if let Some(text) = optional(read_text(&packed, 512 * 1024)) {
                text.lines()
                    .find(|line| {
                        line.split_once(' ')
                            .is_some_and(|(_, name)| name == reference)
                    })
                    .hash(hash);
            }
        }
    }
    Some(())
}

fn fingerprint(root: &Path) -> u64 {
    let mut hash = DefaultHasher::new();
    for manifest in MANIFESTS {
        stamp(&root.join(manifest), &mut hash);
    }
    if git_fingerprint(root, &mut hash).is_none() {
        stamp(root, &mut hash);
        if let Some(entries) = optional(fs::read_dir(root)) {
            let mut paths: Vec<_> = entries
                .take(128)
                .filter_map(optional)
                .map(|e| e.path())
                .collect();
            paths.sort();
            for path in paths {
                if !scan::ignored(&path) {
                    stamp(&path, &mut hash);
                }
            }
        }
    }
    hash.finish()
}
