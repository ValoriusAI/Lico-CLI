//! Hard dependency firewall for `lico-custody` (Layer 1 protocol/crypto boundary).
//!
//! `lico-custody` MUST embed ONLY Layer 1 (`cordinary` pure zero-I/O protocol
//! kernel) and MUST NEVER import `cordinary-client` or async/network transport
//! crates (`tokio`, `tokio-tungstenite`, `ureq`, `reqwest`).

use std::path::Path;

const FORBIDDEN_PROTOCOL_LAYER_DEPS: &[&str] = &[
    "cordinary-client",
    "tokio",
    "tokio-tungstenite",
    "ureq",
    "reqwest",
    "hyper",
];

fn declared_deps(manifest: &str) -> Vec<String> {
    let mut section = String::new();
    let mut deps = Vec::new();
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed.trim_matches(['[', ']']).to_owned();
            continue;
        }
        if !section.ends_with("dependencies") {
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((name, _)) = trimmed.split_once('=') {
            let crate_name = name.trim().split('.').next().unwrap_or_default().trim();
            if !crate_name.is_empty() {
                deps.push(crate_name.to_owned());
            }
        }
    }
    deps
}

#[test]
fn lico_custody_depends_on_layer1_cordinary_and_never_imports_cordinary_client() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let manifest = std::fs::read_to_string(&manifest_path).expect("read lico-custody Cargo.toml");
    let deps = declared_deps(&manifest);
    assert!(
        deps.iter().any(|d| d == "cordinary"),
        "lico-custody must depend on Layer 1 `cordinary`"
    );
    for forbidden in FORBIDDEN_PROTOCOL_LAYER_DEPS {
        assert!(
            !deps.iter().any(|d| d == forbidden),
            "lico-custody MUST NOT depend on `{forbidden}` (Layer 1 protocol boundary violation)"
        );
    }
}
