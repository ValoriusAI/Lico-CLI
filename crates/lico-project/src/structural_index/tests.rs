use super::*;
use lico_foundation::platform::file_security::ensure_private_dir;
use tempfile::TempDir;

fn workspace() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    ensure_private_dir(dir.path()).unwrap();
    dir
}

fn write(root: &Path, name: &str, text: &str) {
    let path = root.join(name);
    let mut dir = root.to_path_buf();
    for component in Path::new(name).parent().unwrap().components() {
        dir.push(component);
        ensure_private_dir(&dir).unwrap();
    }
    fs::write(path, text).unwrap();
}

fn query(root: &Path) -> StructuralIndexQuery<'_> {
    StructuralIndexQuery {
        workspace_root: root,
        scope: &[],
    }
}

fn timing_budget(release_ms: u64, debug_or_ci_ms: u64) -> Duration {
    if cfg!(debug_assertions) || std::env::var_os("CI").is_some() {
        Duration::from_millis(debug_or_ci_ms)
    } else {
        Duration::from_millis(release_ms)
    }
}

fn measure(root: &Path) -> String {
    let indexer = ObjectiveWorkspaceIndexer::default();
    let query = query(root);
    let start = Instant::now();
    let block = indexer.render_state_card_block(&query);
    let elapsed = start.elapsed();
    eprintln!("cold structural index: {elapsed:?}");
    assert!(elapsed < timing_budget(150, 2500));
    let block = block.expect("fixture should yield a structural index within the scan budget");
    assert!(block.starts_with("[Workspace structure]\n"));
    assert!(block.len() <= 3200 && render::estimated_tokens(&block) <= 900);
    assert_eq!(
        indexer.render_state_card_block(&query).as_ref(),
        Some(&block)
    );
    block
}

#[test]
fn repository_budget() {
    // Exercise Git fingerprinting and both sections without making the
    // 120 ms discovery/extraction window depend on the checkout's size.
    let dir = workspace();
    let root = dir.path();
    write(root, ".git/HEAD", "ref: refs/heads/main\n");
    write(root, ".git/refs/heads/main", "aaaaaaaa\n");
    write(root, "Cargo.toml", "[workspace]\nmembers = ['core']");
    write(root, "core/Cargo.toml", "[package]\nname='core'");
    write(root, "core/src/lib.rs", "pub trait WorkspacePort {}");
    let start = Instant::now();
    fingerprint(root);
    let elapsed = start.elapsed();
    eprintln!("workspace fingerprint: {elapsed:?}");
    assert!(elapsed < timing_budget(5, 250));
    let block = measure(root);
    assert!(block.contains("Packages: core (core/Cargo.toml)"));
    assert!(block.contains("Interfaces: pub trait WorkspacePort (core/src/lib.rs)"));
}

#[test]
fn bounds_multi_crate_block_and_truncates_whole_entries() {
    // Rendering limits must be checked against the same complete input for
    // every token budget, independent of scan deadlines and cache eviction.
    let mut facts = WorkspaceStructuralFacts::default();
    for i in 0..60 {
        facts.packages.push(WorkspacePackageFact {
            name: format!("crate{i}"),
            rel_path: format!("crates/c{i}/Cargo.toml"),
            description: "项目".repeat(32),
        });
        facts.public_interfaces.push(PublicInterfaceFact {
            kind: InterfaceKind::RustTrait,
            name: format!("Port{i}"),
            rel_path: format!("crates/c{i}/src/lib.rs"),
            signature: format!("pub trait Port{i}"),
        });
        facts.database_schema.tables.push(format!("table{i}"));
        facts.registered_tools.push(format!("lico_test_{i}"));
    }
    let block = render::block(&facts, 900).unwrap();
    for label in ["Packages:", "Interfaces:", "Tables:", "Tools:", " more"] {
        assert!(block.contains(label));
    }
    for max_tokens in [0, 1, 50, 128, 2048] {
        let result = render::block(&facts, max_tokens);
        assert_eq!(result.is_some(), max_tokens >= 50);
        if let Some(text) = result {
            assert!(render::estimated_tokens(&text) <= max_tokens.min(900));
            assert!(text.len() <= 3200);
        }
    }
}

#[test]
fn extracts_declarations_without_inferring_identity_or_relationships() {
    let dir = workspace();
    let root = dir.path();
    for (path, contents) in [
        ("Cargo.toml", "[workspace]\nmembers = ['core']"),
        (
            "core/Cargo.toml",
            "[package]\nname='core'\ndescription='Storage APIs'",
        ),
        (
            "web/package.json",
            r#"{"name":"web","description":"line one\nline two"}"#,
        ),
        (
            "mobile/pubspec.yaml",
            "name: mobile\ndescription: 'Phone: UI'",
        ),
        (
            "py/pyproject.toml",
            "[project]\nname='py'\ndescription='Python'",
        ),
        ("go/go.mod", "module example.org/net // Network\n"),
        (
            "core/lib.rs",
            r#"
pub trait Ledger<T>: Send + Sync {}
pub struct LedgerStore;
pub struct LedgerHost {}
pub struct Internal;
trait Private {}
const SQL: &str = "CREATE TABLE IF NOT EXISTS ledger(id int);";
const TOOLS: &[&str] = &["lico_ping", "lico_ping"];
"#,
        ),
        (
            "web/api.ts",
            r#"
export interface Client<T> {}
export type LedgerPort = {};
export type Unrelated = string;
const sql = "create table ledger_v2(id integer)";
server.registerTool("check.status", {});
"#,
        ),
        (
            "mobile/api.dart",
            "abstract interface class Repo {}\nabstract class Base {}\nconst sql = 'CREATE TABLE [clients](id int)';",
        ),
        (
            "go/api.go",
            "type Reader interface { Read() }\ntype data struct{}",
        ),
        (
            "z/ports.rs",
            "pub struct BillingPort;\npub struct BillingService;\npub struct TagProvider;",
        ),
        (
            "db/0001_init.sql",
            "CREATE TABLE ledger (id int);\n-- CREATE TABLE ignored (id int);",
        ),
        (
            "db/V12__upgrade.sql",
            "CREATE TABLE\nIF NOT EXISTS \"events\"(id int);\nCREATE TABLE `clients` (id int);",
        ),
        (
            "tools.rs",
            r#"json!({"name":"open_file","inputSchema":{}}); router.route("user.get", get);"#,
        ),
        (
            "rpc.rs",
            r#"match method { "rpc.ping" | "system.ping" => {} }
// "lico_not_registered"
"#,
        ),
        ("unrelated.json", r#"{"name":"ordinary_data"}"#),
    ] {
        write(root, path, contents);
    }
    let index = ObjectiveWorkspaceIndexer::default();
    let scoped = StructuralIndexQuery {
        workspace_root: root,
        scope: &["./z/".into()],
    };
    let facts = index.extract_facts(&scoped).unwrap();
    assert_eq!(
        facts
            .packages
            .iter()
            .map(|p| (p.name.as_str(), p.description.as_str()))
            .collect::<Vec<_>>(),
        [
            ("core", "Storage APIs"),
            ("example.org/net", "Network"),
            ("mobile", "Phone: UI"),
            ("py", "Python"),
            ("web", "line one line two")
        ]
    );
    assert_eq!(facts.packages[0].rel_path, "core/Cargo.toml");
    assert_eq!(
        facts
            .public_interfaces
            .iter()
            .map(|i| i.name.as_str())
            .collect::<Vec<_>>(),
        [
            "BillingPort",
            "BillingService",
            "TagProvider",
            "Ledger",
            "LedgerHost",
            "LedgerStore",
            "Reader",
            "Base",
            "Repo",
            "Client",
            "LedgerPort"
        ]
    );
    assert_eq!(
        facts.public_interfaces[3].signature,
        "pub trait Ledger<T>: Send + Sync"
    );
    assert_eq!(facts.public_interfaces[3].kind, InterfaceKind::RustTrait);
    assert_eq!(
        facts.database_schema.tables,
        ["clients", "events", "ledger", "ledger_v2"]
    );
    assert_eq!(facts.database_schema.highest_migration_number, Some(12));
    assert_eq!(
        facts.registered_tools,
        [
            "check.status",
            "lico_ping",
            "open_file",
            "rpc.ping",
            "system.ping",
            "user.get"
        ]
    );
    let all = index.extract_facts(&query(root)).unwrap();
    assert_eq!(all.public_interfaces[0].rel_path, "core/lib.rs");
    assert_eq!(
        index.extract_facts(&StructuralIndexQuery {
            workspace_root: root,
            scope: &[".".into()]
        }),
        Some(all)
    );
}

#[test]
fn optional_config_has_safe_defaults_and_disables_both_operations() {
    let dir = workspace();
    let root = dir.path();
    let load = || StructuralIndexConfig::load_from_data_root(Some(root));
    assert_eq!(load(), StructuralIndexConfig::default());
    let path = "client-state/structural-index.json";
    write(root, path, r#"{"enabled":"bad"}"#);
    assert_eq!(load(), StructuralIndexConfig::default());
    write(root, path, r#"{"maxTokens":98,"scanBudgetMs":17}"#);
    assert_eq!(
        load(),
        StructuralIndexConfig {
            enabled: true,
            max_tokens: 98,
            scan_budget_ms: 17
        }
    );
    write(root, "lib.rs", "pub trait Example {}");
    write(root, path, r#"{"enabled":false}"#);
    let disabled = ObjectiveWorkspaceIndexer::new(load());
    assert!(!disabled.is_enabled());
    assert!(disabled.extract_facts(&query(root)).is_none());
    assert!(disabled.render_state_card_block(&query(root)).is_none());
}

#[test]
fn ignores_artifacts_binary_oversize_and_symlinked_files() {
    let dir = workspace();
    let root = dir.path();
    for folder in [
        ".git",
        "target",
        "build",
        "node_modules",
        ".dart_tool",
        ".next",
        "dist",
        "coverage",
        "vendor",
        ".cache",
    ] {
        write(
            root,
            &format!("{folder}/V99__bad.sql"),
            "CREATE TABLE skipped(x int);",
        );
    }
    write(root, "V98__binary.sql", "CREATE TABLE binary(x int);\0");
    write(
        root,
        "V97__large.sql",
        &format!("CREATE TABLE large(x int);{}", " ".repeat(512 * 1024)),
    );
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        root.join("vendor/V99__bad.sql"),
        root.join("V96__linked.sql"),
    )
    .unwrap();
    write(root, "0001_good.sql", "CREATE TABLE good(x int);");
    let facts = ObjectiveWorkspaceIndexer::default()
        .extract_facts(&query(root))
        .unwrap();
    assert_eq!(facts.database_schema.tables, ["good"]);
    assert_eq!(facts.database_schema.highest_migration_number, Some(1));
}

#[test]
fn cache_tracks_loose_packed_and_linked_git_refs_and_index() {
    let dir = workspace();
    let root = dir.path();
    write(root, ".git/HEAD", "ref: refs/heads/main\n");
    write(root, ".git/refs/heads/main", "aaaaaaaa");
    write(root, "lib.rs", "pub trait One {}");
    let index = ObjectiveWorkspaceIndexer::default();
    let q = query(root);
    let first = index.snapshot(&q).unwrap();
    write(root, "lib.rs", "pub trait Two {}");
    assert!(Arc::ptr_eq(&first, &index.snapshot(&q).unwrap()));
    write(root, ".git/refs/heads/main", "bbbbbbbb");
    let second = index.snapshot(&q).unwrap();
    assert!(!Arc::ptr_eq(&first, &second));
    assert!(second.block.as_ref().unwrap().contains("Two"));
    write(root, ".git/index", "index");
    assert!(!Arc::ptr_eq(&second, &index.snapshot(&q).unwrap()));
    write(root, "linked/.git", "gitdir: ../.git/worktrees/linked\n");
    write(
        root,
        ".git/worktrees/linked/HEAD",
        "ref: refs/heads/stable\n",
    );
    write(root, ".git/worktrees/linked/commondir", "../..\n");
    write(root, ".git/packed-refs", "cccccccc refs/heads/stable\n");
    write(root, "linked/lib.rs", "pub trait Alpha {}");
    let linked = root.join("linked");
    let q = query(&linked);
    let alpha = index.snapshot(&q).unwrap();
    write(root, "linked/lib.rs", "pub trait Beta {}");
    assert!(Arc::ptr_eq(&alpha, &index.snapshot(&q).unwrap()));
    write(root, ".git/packed-refs", "dddddddd refs/heads/stable\n");
    assert!(index.render_state_card_block(&q).unwrap().contains("Beta"));
    write(root, "linked/package.json", r#"{"name":"linked"}"#);
    assert!(
        index
            .render_state_card_block(&q)
            .unwrap()
            .contains("linked")
    );
}
