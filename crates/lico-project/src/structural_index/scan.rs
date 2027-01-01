use super::*;
use regex::Regex;
use std::{collections::BTreeSet, sync::LazyLock};
use yaml_rust2::YamlLoader;

pub(super) fn ignored(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_none_or(|name| {
            name.starts_with('.')
                || matches!(
                    name,
                    "target"
                        | "build"
                        | "node_modules"
                        | "dist"
                        | "coverage"
                        | "vendor"
                        | "__pycache__"
                )
        })
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Input {
    Manifest,
    Sql,
    Source,
    Catalog,
}

fn classify(path: &Path) -> Option<Input> {
    if MANIFESTS.contains(&path.file_name()?.to_str()?) {
        return Some(Input::Manifest);
    }
    match path.extension()?.to_str()? {
        "sql" => Some(Input::Sql),
        "rs" | "ts" | "tsx" | "dart" | "go" | "js" | "py" => Some(Input::Source),
        "json" if matches!(path.file_stem()?.to_str()?, "tools" | "mcp" | "rpc") => {
            Some(Input::Catalog)
        }
        _ => None,
    }
}

fn in_scope(path: &Path, scope: &[PathBuf]) -> bool {
    scope.iter().any(|p| path.starts_with(p))
}

const MAX_FILE: u64 = 512 * 1024;
const MAX_FILES: usize = 256;
const MAX_ENTRIES: usize = 4096;

// Prioritize scoped subtrees during discovery as well as extraction. Within
// each tier use breadth first order so a deep crate cannot starve its peers.
fn candidates(root: &Path, scope: &[PathBuf], deadline: Instant) -> Option<Vec<(Input, PathBuf)>> {
    let mut dirs = BTreeSet::from([(false, 0usize, PathBuf::new())]);
    let mut files = Vec::new();
    let mut remaining = MAX_ENTRIES;
    while let Some((_, depth, dir)) = dirs.pop_first() {
        if remaining == 0 {
            break;
        }
        if Instant::now() >= deadline {
            return None;
        }
        let Some(entries) = optional(fs::read_dir(root.join(&dir))) else {
            continue;
        };
        for entry in entries.take(remaining) {
            remaining -= 1;
            if Instant::now() >= deadline {
                return None;
            }
            let Some(entry) = optional(entry) else {
                continue;
            };
            let rel = dir.join(entry.file_name());
            if ignored(&rel) {
                continue;
            }
            let Some(kind) = optional(entry.file_type()) else {
                continue;
            };
            let scoped = in_scope(&rel, scope);
            if kind.is_dir() && depth < 16 {
                let ancestor = scope.iter().any(|p| p.starts_with(&rel));
                dirs.insert((!scoped && !ancestor, depth + 1, rel));
            } else if kind.is_file()
                && let Some(input) = classify(&rel)
            {
                let entry_point = matches!(
                    rel.file_stem().and_then(|s| s.to_str()),
                    Some(
                        "lib"
                            | "schema"
                            | "tool_catalog"
                            | "tools"
                            | "routes"
                            | "request"
                            | "ports"
                            | "interfaces"
                    )
                );
                files.push((!scoped, input, !entry_point, depth, rel));
            }
        }
    }
    files.sort_unstable();
    Some(
        files
            .into_iter()
            .take(MAX_FILES)
            .map(|(_, input, _, _, path)| (input, path))
            .collect(),
    )
}

pub(super) fn collect(
    root: &Path,
    scope: &[PathBuf],
    deadline: Instant,
) -> Option<WorkspaceStructuralFacts> {
    let files = candidates(root, scope, deadline)?;
    extract(root, scope, files, || Instant::now() >= deadline)
}

fn extract(
    root: &Path,
    scope: &[PathBuf],
    files: Vec<(Input, PathBuf)>,
    mut expired: impl FnMut() -> bool,
) -> Option<WorkspaceStructuralFacts> {
    let mut facts = WorkspaceStructuralFacts::default();
    let mut tables = BTreeSet::new();
    let mut tools = BTreeSet::new();
    let mut bytes = 0;
    for (input, path) in files {
        if bytes >= 1024 * 1024 || expired() {
            // Keep completed observations, but don't cache a timeout before
            // the first read as an empty workspace.
            if bytes == 0 {
                return None;
            }
            break;
        }
        let Some(text) = optional(read_text(&root.join(&path), MAX_FILE)) else {
            continue;
        };
        bytes += text.len();
        let rel = path.to_string_lossy().replace('\\', "/");
        if input == Input::Manifest {
            if let Some(package) = package(&path, &text, rel) {
                facts.packages.push(package);
            }
            continue;
        }
        if input == Input::Sql {
            let latest = &mut facts.database_schema.highest_migration_number;
            *latest = (*latest).max(migration(&path));
        }
        if input == Input::Source {
            interfaces(&text, &rel, &mut facts.public_interfaces);
        }
        if input != Input::Catalog
            && let Ok(sql) = &*SQL
        {
            for caps in sql.captures_iter(&text).take(256) {
                if let Some(name) = caps.get(1)
                    && !commented(&text, name.start())
                {
                    tables.insert(name.as_str().to_owned());
                }
            }
        }
        if input != Input::Sql {
            registrations(&text, input, &rel, &mut tools);
        }
    }
    facts.packages.sort_unstable();
    facts.public_interfaces.sort_by_cached_key(|f| {
        (
            !in_scope(Path::new(&f.rel_path), scope),
            f.rel_path.clone(),
            f.name.clone(),
        )
    });
    facts.database_schema.tables = tables.into_iter().collect();
    facts.registered_tools = tools.into_iter().collect();
    Some(facts)
}

#[test]
fn extraction_deadline_preserves_finished_files_and_allows_a_cold_retry() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("first.sql"), "CREATE TABLE first(id int);").unwrap();
    fs::write(root.join("second.sql"), "CREATE TABLE second(id int);").unwrap();
    let files = vec![
        (Input::Sql, PathBuf::from("first.sql")),
        (Input::Sql, PathBuf::from("second.sql")),
    ];
    assert!(extract(root, &[], files.clone(), || true).is_none());
    let mut expired = false;
    let partial = extract(root, &[], files.clone(), || {
        std::mem::replace(&mut expired, true)
    })
    .unwrap();
    assert_eq!(partial.database_schema.tables, ["first"]);
    let full = extract(root, &[], files, || false).unwrap();
    assert_eq!(full.database_schema.tables, ["first", "second"]);
}

fn commented(text: &str, offset: usize) -> bool {
    let Some(before) = text.get(..offset) else {
        return false;
    };
    let line = before.rsplit('\n').next().unwrap_or_default().trim_start();
    line.starts_with("--")
        || line.starts_with("//")
        || line.starts_with("/*")
        || line.starts_with('#')
}

fn migration(path: &Path) -> Option<u32> {
    let stem = path.file_stem()?.to_str()?;
    let digits = stem
        .strip_prefix(['V', 'v'])
        .unwrap_or(stem)
        .split_once('_')?
        .0;
    if !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    match digits.parse() {
        Ok(number) => Some(number),
        Err(_) => {
            log::debug!("Migration number outside u32 range");
            None
        }
    }
}

#[derive(Deserialize)]
struct Metadata {
    name: String,
    #[serde(default)]
    description: Option<Description>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Description {
    Text(String),
    Inherited {
        #[serde(rename = "workspace")]
        _workspace: bool,
    },
}

#[derive(Deserialize)]
struct Manifest {
    package: Option<Metadata>,
    project: Option<Metadata>,
    tool: Option<PythonTool>,
}

#[derive(Deserialize)]
struct PythonTool {
    poetry: Option<Metadata>,
}

fn package(path: &Path, text: &str, rel_path: String) -> Option<WorkspacePackageFact> {
    let metadata = match path.file_name()?.to_str()? {
        "Cargo.toml" | "pyproject.toml" => {
            let Ok(doc) = toml::from_str::<Manifest>(text) else {
                log::debug!("Skipping unsupported TOML manifest");
                return None;
            };
            doc.package.or(doc.project).or_else(|| doc.tool?.poetry)?
        }
        "package.json" => {
            let Ok(doc) = serde_json::from_str::<Metadata>(text) else {
                log::debug!("Skipping unsupported package.json");
                return None;
            };
            doc
        }
        "pubspec.yaml" => {
            let Ok(docs) = YamlLoader::load_from_str(text) else {
                log::debug!("Skipping unsupported pubspec");
                return None;
            };
            let doc = docs.first()?.as_hash()?;
            let scalar = |key: &str| {
                doc.get(&yaml_rust2::Yaml::String(key.into()))?
                    .as_str()
                    .map(str::to_owned)
            };
            Metadata {
                name: scalar("name")?,
                description: scalar("description").map(Description::Text),
            }
        }
        "go.mod" => {
            let mut lines = text.lines().map(str::trim);
            let line = lines.find(|line| line.split_whitespace().next() == Some("module"))?;
            let name = line.split_whitespace().nth(1)?.trim_matches('"').to_owned();
            Metadata {
                name,
                description: line
                    .split_once("//")
                    .map(|(_, s)| Description::Text(s.to_owned())),
            }
        }
        _ => return None,
    };
    let name = metadata.name.trim();
    if name.is_empty() || name.len() > 256 || name.contains(char::is_control) {
        return None;
    }
    let description = match metadata.description {
        Some(Description::Text(text)) => text.split_whitespace().collect::<Vec<_>>().join(" "),
        Some(Description::Inherited { .. }) | None => String::new(),
    };
    Some(WorkspacePackageFact {
        name: name.into(),
        rel_path,
        description,
    })
}

static SQL: LazyLock<Result<Regex, regex::Error>> = LazyLock::new(|| {
    Regex::new(
        r#"(?i-u)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:["`\[]?[a-z_]\w*["`\]]?\.)?["`\[]?([a-z_][\w$-]*)["`\]]?(?:\s|\(|;|$)"#,
    )
});

static INTERFACE: LazyLock<Result<Regex, regex::Error>> = LazyLock::new(|| {
    Regex::new(
        r"((pub trait|pub struct|export interface|export type|abstract interface class|abstract class|type)[ \t]+([A-Za-z_][a-zA-Z0-9_]*)[^\n{;(]*)",
    )
});

fn interfaces(text: &str, rel: &str, out: &mut Vec<PublicInterfaceFact>) {
    use InterfaceKind::*;
    let Ok(pattern) = &*INTERFACE else { return };
    for caps in pattern.captures_iter(text).take(128) {
        let (Some(signature), Some(declaration), Some(name)) =
            (caps.get(1), caps.get(2), caps.get(3))
        else {
            continue;
        };
        let (signature, declaration, name) =
            (signature.as_str(), declaration.as_str(), name.as_str());
        let Some(start) = caps.get(0).map(|m| m.start()) else {
            continue;
        };
        if !text
            .get(..start)
            .and_then(|s| s.rsplit('\n').next())
            .is_some_and(|line| line.trim().is_empty() || line.trim_end().ends_with(['}', ';']))
        {
            continue;
        }
        let kind = match declaration {
            "pub trait" if rel.ends_with(".rs") => RustTrait,
            "pub struct"
                if rel.ends_with(".rs")
                    && ["Port", "Store", "Host", "Service", "Provider"]
                        .iter()
                        .any(|suffix| name.ends_with(suffix)) =>
            {
                RustStruct
            }
            "export interface" if rel.ends_with(".ts") || rel.ends_with(".tsx") => {
                TypeScriptInterface
            }
            "export type"
                if name.ends_with("Port") && (rel.ends_with(".ts") || rel.ends_with(".tsx")) =>
            {
                TypeScriptType
            }
            "abstract interface class" if rel.ends_with(".dart") => DartInterface,
            "abstract class" if rel.ends_with(".dart") => DartAbstractClass,
            "type"
                if rel.ends_with(".go")
                    && signature.split_whitespace().nth(2) == Some("interface") =>
            {
                GoInterface
            }
            _ => continue,
        };
        out.push(PublicInterfaceFact {
            kind,
            name: name.to_owned(),
            rel_path: rel.to_owned(),
            signature: signature.trim_end().to_owned(),
        });
    }
}

static TOOL: LazyLock<Result<Regex, regex::Error>> = LazyLock::new(|| {
    Regex::new(
        r#"(?-u)["'](lico_[A-Za-z0-9_]+)["']|(?:["']?(name|method|route)["']?\s*:\s*|\b(?:register_tool|registerTool|register_method|registerMethod|route|tool)\s*\(\s*)["']([A-Za-z][\w./:-]{0,127})["']"#,
    )
});

static RPC_ARM: LazyLock<Result<Regex, regex::Error>> =
    LazyLock::new(|| Regex::new(r#"(?-u)"([a-zA-Z][\w-]*(?:[./][\w-]+)+)"\s*(?:=>|\|)"#));

fn registrations(text: &str, input: Input, rel: &str, tools: &mut BTreeSet<String>) {
    if (rel.contains("rpc") || rel.ends_with("routes.rs") || text.contains("match method"))
        && let Ok(routes) = &*RPC_ARM
    {
        for caps in routes.captures_iter(text).take(256) {
            if let Some(name) = caps.get(1)
                && !commented(text, name.start())
            {
                tools.insert(name.as_str().to_owned());
            }
        }
    }
    let Ok(pattern) = &*TOOL else { return };
    for caps in pattern.captures_iter(text).take(256) {
        if caps.get(0).is_some_and(|m| commented(text, m.start())) {
            continue;
        }
        if let Some(name) = caps.get(1) {
            tools.insert(name.as_str().to_owned());
        } else if let Some(name) = caps.get(3) {
            if caps.get(2).is_some_and(|key| key.as_str() == "name")
                && !name.as_str().starts_with("lico_")
                && input != Input::Catalog
                && !matches!(
                    rel.rsplit('/').next(),
                    Some("tools.rs" | "tools.ts" | "mcp.rs" | "mcp.ts")
                )
            {
                let context = text
                    .get(
                        text.ceil_char_boundary(name.start().saturating_sub(128))
                            ..text.floor_char_boundary(name.end() + 256),
                    )
                    .unwrap_or_default();
                if !context.contains("inputSchema") && !context.contains("input_schema") {
                    continue;
                }
            }
            tools.insert(name.as_str().to_owned());
        }
    }
}
