//! Remote Streamable HTTP MCP Server Registry, Shared `host.custody` Credential
//! Binding, and Anti-Complex-JSON Named Presets.
//!
//! Stores ONLY non-secret server declarations in
//! `<data_home>/client-state/mcp-remote-servers.json`. Credentials stay inside
//! the shared AEAD custody store (`extension-custody/<namespace>/<ref>.json`) or
//! an explicit environment variable name, eliminating double login between
//! `.licopkg` plugins and `Lico` / local Agents.

use crate::core::mcp::{
    DEFAULT_MAX_MESSAGE_BYTES, McpMessage, McpRequestId, OUTBOUND_TRANSFER_PROTOCOL_REVISION,
    decode_http_body,
};
use crate::platform::mcp_streamable_http::{
    McpHttpAuth, McpOAuthCredential, canonical_origin, exchange_bytes_with_auth_and_reloader,
    validate_endpoint,
};
use anyhow::{Result, anyhow, bail, ensure};
use fs2::FileExt;
use lico_foundation::platform::file_security::{ensure_private_dir, harden_private_path};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const REGISTRY_SCHEMA: &str = "licoup.mcp-remote-servers.v1";
const CLIENT_STATE_DIR: &str = "client-state";
const REGISTRY_FILE: &str = "mcp-remote-servers.json";
const LOCK_FILE: &str = ".mcp-remote-servers.lock";
const MAX_REGISTRY_BYTES: usize = 256 * 1024;

/// Named remote Streamable HTTP MCP preset descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoteMcpPresetSpec {
    pub preset_id: &'static str,
    pub default_server_id: &'static str,
    pub default_endpoint: &'static str,
    pub primary_custody_namespace: &'static str,
    pub fallback_custody_namespaces: &'static [&'static str],
    pub custody_refs: &'static [&'static str],
}

pub const PRESET_CLOUD_WORKFLOW: RemoteMcpPresetSpec = RemoteMcpPresetSpec {
    preset_id: "meshrix-cloud",
    default_server_id: "io.meshrix.cloud",
    default_endpoint: "https://mcp.meshrix.io/mcp",
    primary_custody_namespace: "io.meshrix.entry",
    fallback_custody_namespaces: &["io.meshrix.plugin", "io.meshrix.cloud"],
    custody_refs: &["mcp.auth", "oauth.token", "bearer.token"],
};

/// Resolve a named remote MCP preset by identifier (`"meshrix-cloud"` or `"meshrix"`).
pub fn resolve_preset(name: &str) -> Result<RemoteMcpPresetSpec> {
    match name.trim() {
        "meshrix-cloud" | "meshrix" => Ok(PRESET_CLOUD_WORKFLOW),
        _ => bail!("mcp_remote_preset_unknown"),
    }
}

/// Non-secret persisted remote HTTP MCP server registration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteMcpServerRecord {
    pub server_id: String,
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    pub custody_namespace: String,
    pub custody_ref: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_custody_namespaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_custody_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env_var: Option<String>,
    /// Runtime-only flag set when `--origin` overrode a registered record's endpoint.
    #[serde(skip)]
    pub origin_overridden: bool,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct RegistryDocument {
    schema: String,
    #[serde(default)]
    servers: BTreeMap<String, RemoteMcpServerRecord>,
}

/// Flat registration parameters avoiding deeply nested JSON inputs.
#[derive(Clone, Debug, Default)]
pub struct RegisterRemoteMcpInput {
    pub preset: Option<String>,
    pub server_id: Option<String>,
    pub endpoint: Option<String>,
    pub origin: Option<String>,
    pub custody_namespace: Option<String>,
    pub custody_ref: Option<String>,
    pub token_env_var: Option<String>,
}

impl RemoteMcpServerRecord {
    pub fn from_flat_input(input: &RegisterRemoteMcpInput) -> Result<Self> {
        let preset_spec = match input
            .preset
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(name) => Some(resolve_preset(name)?),
            None => None,
        };

        let server_id = input
            .server_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| preset_spec.as_ref().map(|p| p.default_server_id.to_owned()))
            .ok_or_else(|| anyhow!("mcp_remote_server_id_required"))?;
        validate_server_id(&server_id)?;

        let raw_endpoint = if let Some(url) = input
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            url.to_owned()
        } else if let Some(origin) = input
            .origin
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            derive_mcp_endpoint_from_origin(origin)?
        } else if let Some(ref p) = preset_spec {
            p.default_endpoint.to_owned()
        } else {
            bail!("mcp_remote_endpoint_required");
        };
        let validated_url = validate_endpoint(&raw_endpoint)?;

        let custody_namespace = input
            .custody_namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                preset_spec
                    .as_ref()
                    .map(|p| p.primary_custody_namespace.to_owned())
            })
            .unwrap_or_else(|| server_id.clone());
        validate_server_id(&custody_namespace)?;

        let custody_ref = input
            .custody_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| preset_spec.as_ref().map(|p| p.custody_refs[0].to_owned()))
            .unwrap_or_else(|| "mcp.auth".to_owned());
        validate_custody_ref(&custody_ref)?;

        let token_env_var = match input
            .token_env_var
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(env_name) => {
                validate_env_var_name(env_name)?;
                Some(env_name.to_owned())
            }
            None => None,
        };

        let (fallback_namespaces, fallback_refs) = match preset_spec {
            Some(ref p) => (
                p.fallback_custody_namespaces
                    .iter()
                    .filter(|ns| **ns != custody_namespace)
                    .map(|s| (*s).to_owned())
                    .collect(),
                p.custody_refs
                    .iter()
                    .filter(|r| **r != custody_ref)
                    .map(|s| (*s).to_owned())
                    .collect(),
            ),
            None => (Vec::new(), Vec::new()),
        };

        Ok(Self {
            server_id,
            endpoint: validated_url.to_string(),
            preset: preset_spec.map(|p| p.preset_id.to_owned()),
            custody_namespace,
            custody_ref,
            fallback_custody_namespaces: fallback_namespaces,
            fallback_custody_refs: fallback_refs,
            token_env_var,
            origin_overridden: false,
        })
    }
}

/// Callback reading/writing decrypted custody bytes from the host's AEAD custody store.
pub trait SharedCustodyStore {
    fn get_secret(&self, namespace: &str, ref_name: &str) -> Result<Option<Vec<u8>>>;
    fn set_secret(&self, namespace: &str, ref_name: &str, secret: &[u8]) -> Result<()>;
    /// Optional cross-process lockfile path (`<data_home>/extension-custody/.oauth-refresh.lock`)
    /// serialized around `reload -> refresh -> persist` across concurrent CLI invocations.
    fn refresh_lock_path(&self) -> Option<PathBuf> {
        None
    }
}

/// Resolved authentication material and optional `(namespace, ref)` custody origin.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedServerAuth {
    pub auth: McpHttpAuth,
    pub custody_slot: Option<(String, String)>,
}

/// Resolve [`McpHttpAuth`] for a [`RemoteMcpServerRecord`] from shared `host.custody`
/// (trying the primary `(custody_namespace, custody_ref)` first, then preset fallbacks,
/// and finally any configured `token_env_var`).
pub fn resolve_server_auth(
    record: &RemoteMcpServerRecord,
    custody: &dyn SharedCustodyStore,
) -> Result<Option<ResolvedServerAuth>> {
    let mut namespaces = vec![record.custody_namespace.as_str()];
    for ns in &record.fallback_custody_namespaces {
        if !namespaces.contains(&ns.as_str()) {
            namespaces.push(ns.as_str());
        }
    }
    let mut refs = vec![record.custody_ref.as_str()];
    for r in &record.fallback_custody_refs {
        if !refs.contains(&r.as_str()) {
            refs.push(r.as_str());
        }
    }

    for ns in &namespaces {
        for r in &refs {
            if let Some(secret_bytes) = custody.get_secret(ns, r)? {
                let auth = McpHttpAuth::parse_custody_secret(&secret_bytes)?;
                enforce_auth_origin_binding(&auth, record, Some(ns))?;
                return Ok(Some(ResolvedServerAuth {
                    auth,
                    custody_slot: Some(((*ns).to_owned(), (*r).to_owned())),
                }));
            }
        }
    }

    if let Some(ref env_var) = record.token_env_var
        && let Ok(raw) = std::env::var(env_var)
        && !raw.trim().is_empty()
    {
        let auth = McpHttpAuth::parse_custody_secret(raw.as_bytes())?;
        enforce_auth_origin_binding(&auth, record, None)?;
        return Ok(Some(ResolvedServerAuth {
            auth,
            custody_slot: None,
        }));
    }

    Ok(None)
}

fn is_cloud_workflow_custody_namespace(ns: &str) -> bool {
    ns == PRESET_CLOUD_WORKFLOW.primary_custody_namespace
        || PRESET_CLOUD_WORKFLOW
            .fallback_custody_namespaces
            .contains(&ns)
}

fn enforce_auth_origin_binding(
    auth: &McpHttpAuth,
    record: &RemoteMcpServerRecord,
    loaded_namespace: Option<&str>,
) -> Result<()> {
    let actual = canonical_origin(&record.endpoint)?;
    if let Some(bound_origin) = auth.origin() {
        let expected = canonical_origin(bound_origin)?;
        ensure!(expected == actual, "mcp_http_auth_origin_mismatch");
        return Ok(());
    }
    // Missing/empty/bare-token origin: fail closed whenever `--origin` overrode
    // the server endpoint, when a named preset targets a non-default origin, or
    // when accessing any shared preset custody namespace (primary or fallback)
    // for a non-default origin (even if stored with `preset: None`).
    ensure!(!record.origin_overridden, "mcp_http_auth_origin_mismatch");
    if let Some(ref preset_name) = record.preset {
        let spec = resolve_preset(preset_name)?;
        let default_origin = canonical_origin(spec.default_endpoint)?;
        ensure!(actual == default_origin, "mcp_http_auth_origin_mismatch");
    } else if record.server_id == PRESET_CLOUD_WORKFLOW.default_server_id
        || loaded_namespace.is_some_and(is_cloud_workflow_custody_namespace)
        || is_cloud_workflow_custody_namespace(&record.custody_namespace)
        || record
            .fallback_custody_namespaces
            .iter()
            .any(|ns| is_cloud_workflow_custody_namespace(ns))
    {
        let default_origin = canonical_origin(PRESET_CLOUD_WORKFLOW.default_endpoint)?;
        ensure!(actual == default_origin, "mcp_http_auth_origin_mismatch");
    }
    Ok(())
}

/// Register or update a remote HTTP MCP server entry in `<data_home>/client-state/mcp-remote-servers.json`.
pub fn register_server(
    data_home: &Path,
    input: &RegisterRemoteMcpInput,
) -> Result<RemoteMcpServerRecord> {
    let record = RemoteMcpServerRecord::from_flat_input(input)?;
    with_registry_lock(data_home, |doc| {
        doc.servers.insert(record.server_id.clone(), record.clone());
        Ok(record)
    })
}

/// List all registered remote HTTP MCP servers (never contains secret material).
pub fn list_servers(data_home: &Path) -> Result<Vec<RemoteMcpServerRecord>> {
    let doc = read_registry(data_home)?;
    Ok(doc.servers.into_values().collect())
}

/// Resolve a server record by `--server <id>` or `--preset <name>` (defaulting to ad-hoc preset record if not yet saved).
pub fn resolve_server_or_preset(
    data_home: &Path,
    server_id: Option<&str>,
    preset: Option<&str>,
    origin_override: Option<&str>,
) -> Result<RemoteMcpServerRecord> {
    let doc = read_registry(data_home)?;
    if let Some(id) = server_id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(mut existing) = doc.servers.get(id).cloned() {
            if let Some(origin) = origin_override.map(str::trim).filter(|s| !s.is_empty()) {
                let overridden = derive_mcp_endpoint_from_origin(origin)?;
                if canonical_origin(&overridden)? != canonical_origin(&existing.endpoint)? {
                    existing.origin_overridden = true;
                }
                existing.endpoint = overridden;
            }
            return Ok(existing);
        }
        if preset.is_none() {
            bail!("mcp_remote_server_not_registered");
        }
    }
    if let Some(preset_name) = preset.map(str::trim).filter(|s| !s.is_empty()) {
        let spec = resolve_preset(preset_name)?;
        if let Some(mut existing) = doc.servers.get(spec.default_server_id).cloned() {
            if existing.preset.is_none() {
                existing.preset = Some(spec.preset_id.to_owned());
            }
            if let Some(origin) = origin_override.map(str::trim).filter(|s| !s.is_empty()) {
                let overridden = derive_mcp_endpoint_from_origin(origin)?;
                if canonical_origin(&overridden)? != canonical_origin(&existing.endpoint)? {
                    existing.origin_overridden = true;
                }
                existing.endpoint = overridden;
            }
            return Ok(existing);
        }
        return RemoteMcpServerRecord::from_flat_input(&RegisterRemoteMcpInput {
            preset: Some(preset_name.to_owned()),
            server_id: server_id.map(str::to_owned),
            origin: origin_override.map(str::to_owned),
            ..Default::default()
        });
    }
    bail!("mcp_remote_server_or_preset_required")
}

/// Remove a registered remote HTTP MCP server entry.
pub fn remove_server(data_home: &Path, server_id: &str) -> Result<bool> {
    let trimmed = server_id.trim();
    validate_server_id(trimmed)?;
    with_registry_lock(data_home, |doc| Ok(doc.servers.remove(trimmed).is_some()))
}

/// Parse flat `--arg key=value` pairs into a flat JSON arguments object (coercing
/// booleans, integers, `[a,b]` string lists, or plain strings without requiring nested JSON).
pub fn parse_flat_tool_arguments(pairs: &[String]) -> Result<Map<String, Value>> {
    let mut args = Map::new();
    for pair in pairs {
        let Some((raw_key, raw_val)) = pair.split_once('=') else {
            bail!("mcp_remote_flat_arg_invalid");
        };
        let key = raw_key.trim();
        ensure!(
            !key.is_empty() && key.len() <= 128 && !key.contains('\0'),
            "mcp_remote_flat_arg_invalid"
        );
        let value = coerce_flat_scalar_or_list(raw_val);
        args.insert(key.to_owned(), value);
    }
    Ok(args)
}

fn coerce_flat_scalar_or_list(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed == "true" {
        return Value::Bool(true);
    }
    if trimmed == "false" {
        return Value::Bool(false);
    }
    if trimmed == "null" {
        return Value::Null;
    }
    if let Ok(int_val) = trimmed.parse::<i64>() {
        return json!(int_val);
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let items: Vec<Value> = inner
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Value::String(s.trim_matches('"').to_owned()))
            .collect();
        return Value::Array(items);
    }
    Value::String(raw.to_owned())
}

/// Perform a complete MCP Streamable HTTP JSON-RPC call (`initialize` handshake if
/// requested + target method such as `tools/list` or `tools/call`) with shared
/// `host.custody` authentication and single-flight `401` OAuth refresh persistence.
pub fn call_remote_mcp(
    record: &RemoteMcpServerRecord,
    custody: &dyn SharedCustodyStore,
    method: &str,
    params: Value,
    initialize_session: bool,
) -> Result<Value> {
    let resolved = resolve_server_auth(record, custody)?;
    let (auth_opt, custody_slot) = match resolved {
        Some(res) => (Some(res.auth), res.custody_slot),
        None => (None, None),
    };

    let mut persist_refresh = |updated: &McpOAuthCredential| -> Result<()> {
        if let Some((ref ns, ref r)) = custody_slot {
            let encoded = serde_json::to_vec(updated)
                .map_err(|_| anyhow!("mcp_http_oauth_refresh_persist_failed"))?;
            custody.set_secret(ns, r, &encoded)?;
        }
        Ok(())
    };

    let reload_auth = || -> Result<Option<McpHttpAuth>> {
        Ok(resolve_server_auth(record, custody)?.map(|r| r.auth))
    };
    let refresh_lock = custody.refresh_lock_path();

    let mut session_id: Option<String> = None;
    if initialize_session {
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": "init-1",
            "method": "initialize",
            "params": {
                "protocolVersion": OUTBOUND_TRANSFER_PROTOCOL_REVISION,
                "capabilities": {},
                "clientInfo": {
                    "name": "lico-mcp-client",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }
        });
        let init_bytes = serde_json::to_vec(&init_req)?;
        let init_resp = exchange_bytes_with_auth_and_reloader(
            &record.endpoint,
            &init_bytes,
            None,
            auth_opt.as_ref(),
            Some(&mut persist_refresh),
            Some(&reload_auth),
            refresh_lock.as_deref(),
        )?;
        ensure!(init_resp.status == 200, "mcp_http_initialize_failed");
        session_id = init_resp.session_id;

        // Re-read auth before `notifications/initialized` so a token rotated
        // during `initialize` is immediately used and errors are never ignored.
        let notif_auth = resolve_server_auth(record, custody)?.map(|r| r.auth);
        let initialized_notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        });
        let notif_bytes = serde_json::to_vec(&initialized_notif)?;
        let notif_resp = exchange_bytes_with_auth_and_reloader(
            &record.endpoint,
            &notif_bytes,
            session_id.as_deref(),
            notif_auth.as_ref(),
            Some(&mut persist_refresh),
            Some(&reload_auth),
            refresh_lock.as_deref(),
        )?;
        ensure!(
            matches!(notif_resp.status, 200 | 202 | 204),
            "mcp_http_initialized_notification_failed"
        );
    }

    // Re-read auth in case `initialize` or `notifications/initialized` refreshed custody.
    let fresh_auth = resolve_server_auth(record, custody)?.map(|r| r.auth);
    let req_id = McpRequestId::Text("call-1".to_owned());
    let rpc_req = json!({
        "jsonrpc": "2.0",
        "id": "call-1",
        "method": method,
        "params": params,
    });
    let req_bytes = serde_json::to_vec(&rpc_req)?;
    let resp = exchange_bytes_with_auth_and_reloader(
        &record.endpoint,
        &req_bytes,
        session_id.as_deref(),
        fresh_auth.as_ref(),
        Some(&mut persist_refresh),
        Some(&reload_auth),
        refresh_lock.as_deref(),
    )?;
    ensure!(resp.status == 200, "mcp_http_response_status_invalid");

    let decoded = decode_json_or_sse_reply(&resp.body, &req_id, resp.content_type.as_deref())?;
    Ok(json!({
        "ok": true,
        "serverId": record.server_id,
        "endpoint": record.endpoint,
        "authenticated": fresh_auth.is_some(),
        "sessionId": resp.session_id.or(session_id),
        "response": decoded,
    }))
}

/// Forward one raw JSON-RPC frame (from `lico mcp remote stdio`) over Streamable HTTP
/// injecting fresh `host.custody` credentials on every request.
pub fn forward_stdio_frame(
    record: &RemoteMcpServerRecord,
    custody: &dyn SharedCustodyStore,
    raw_frame: &[u8],
    session_id: &mut Option<String>,
) -> Result<Option<Vec<u8>>> {
    let msg = decode_http_body(raw_frame, DEFAULT_MAX_MESSAGE_BYTES)?;
    let resolved = resolve_server_auth(record, custody)?;
    let (auth_opt, custody_slot) = match resolved {
        Some(res) => (Some(res.auth), res.custody_slot),
        None => (None, None),
    };
    let mut persist_refresh = |updated: &McpOAuthCredential| -> Result<()> {
        if let Some((ref ns, ref r)) = custody_slot {
            let encoded = serde_json::to_vec(updated)
                .map_err(|_| anyhow!("mcp_http_oauth_refresh_persist_failed"))?;
            custody.set_secret(ns, r, &encoded)?;
        }
        Ok(())
    };

    let reload_auth = || -> Result<Option<McpHttpAuth>> {
        Ok(resolve_server_auth(record, custody)?.map(|r| r.auth))
    };
    let refresh_lock = custody.refresh_lock_path();

    let resp = exchange_bytes_with_auth_and_reloader(
        &record.endpoint,
        raw_frame,
        session_id.as_deref(),
        auth_opt.as_ref(),
        Some(&mut persist_refresh),
        Some(&reload_auth),
        refresh_lock.as_deref(),
    )?;
    if let Some(new_sid) = resp.session_id {
        *session_id = Some(new_sid);
    }

    match msg {
        McpMessage::Notification { .. } | McpMessage::Response { .. } => Ok(None),
        McpMessage::Request { id, .. } => {
            ensure!(resp.status == 200, "mcp_http_response_status_invalid");
            let reply = decode_json_or_sse_reply(&resp.body, &id, resp.content_type.as_deref())?;
            Ok(Some(serde_json::to_vec(&reply)?))
        }
    }
}

fn decode_json_or_sse_reply(
    body: &[u8],
    expected_id: &McpRequestId,
    content_type: Option<&str>,
) -> Result<Value> {
    let media = content_type
        .and_then(|ct| ct.split(';').next())
        .map(str::trim)
        .unwrap_or("application/json");
    if media.eq_ignore_ascii_case("text/event-stream") {
        let text = std::str::from_utf8(body).map_err(|_| anyhow!("mcp_http_sse_invalid"))?;
        let mut last_match = None;
        for line in text.lines() {
            if let Some(data) = line.strip_prefix("data:") {
                let trimmed = data.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let msg = decode_http_body(trimmed.as_bytes(), DEFAULT_MAX_MESSAGE_BYTES)?;
                if matches!(&msg, McpMessage::Response { id: Some(rid), .. } if rid == expected_id)
                {
                    last_match = Some(msg.to_value());
                }
            }
        }
        last_match.ok_or_else(|| anyhow!("mcp_http_response_id_missing"))
    } else {
        let msg = decode_http_body(body, DEFAULT_MAX_MESSAGE_BYTES)?;
        Ok(msg.to_value())
    }
}

fn derive_mcp_endpoint_from_origin(raw: &str) -> Result<String> {
    let parsed = validate_endpoint(raw)?;
    if parsed.path() == "/" || parsed.path().is_empty() {
        let mut with_mcp = parsed;
        with_mcp.set_path("/mcp");
        Ok(with_mcp.to_string())
    } else {
        Ok(parsed.to_string())
    }
}

fn validate_server_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id.len() <= 128
            && id.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':')),
        "mcp_remote_server_id_invalid"
    );
    Ok(())
}

fn validate_custody_ref(ref_name: &str) -> Result<()> {
    ensure!(
        !ref_name.is_empty()
            && ref_name.len() <= 128
            && ref_name
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && ref_name.bytes().all(|b| b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'_' | b'-')),
        "mcp_remote_custody_ref_invalid"
    );
    Ok(())
}

fn validate_env_var_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
            && name
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'),
        "mcp_remote_env_var_invalid"
    );
    Ok(())
}

fn registry_path(data_home: &Path) -> PathBuf {
    data_home.join(CLIENT_STATE_DIR).join(REGISTRY_FILE)
}

fn read_registry(data_home: &Path) -> Result<RegistryDocument> {
    let path = registry_path(data_home);
    if !path.exists() {
        return Ok(RegistryDocument {
            schema: REGISTRY_SCHEMA.to_owned(),
            servers: BTreeMap::new(),
        });
    }
    let raw = fs::read(&path).map_err(|_| anyhow!("mcp_remote_registry_read_failed"))?;
    ensure!(
        raw.len() <= MAX_REGISTRY_BYTES,
        "mcp_remote_registry_too_large"
    );
    serde_json::from_slice(&raw).map_err(|_| anyhow!("mcp_remote_registry_corrupt"))
}

fn with_registry_lock<T>(
    data_home: &Path,
    f: impl FnOnce(&mut RegistryDocument) -> Result<T>,
) -> Result<T> {
    let dir = data_home.join(CLIENT_STATE_DIR);
    ensure_private_dir(&dir)?;
    let lock_path = dir.join(LOCK_FILE);
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|_| anyhow!("mcp_remote_registry_unavailable"))?;
    harden_private_path(&lock_path)?;
    lock_file
        .lock_exclusive()
        .map_err(|_| anyhow!("mcp_remote_registry_unavailable"))?;

    let result = (|| {
        let mut doc = read_registry(data_home)?;
        doc.schema = REGISTRY_SCHEMA.to_owned();
        let out = f(&mut doc)?;
        let encoded = serde_json::to_vec_pretty(&doc)?;
        let tmp = dir.join(format!(
            ".mcp-remote-servers.tmp.{}",
            uuid::Uuid::new_v4().simple()
        ));
        {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp)
                .map_err(|_| anyhow!("mcp_remote_registry_write_failed"))?;
            file.write_all(&encoded)
                .and_then(|()| file.sync_all())
                .map_err(|_| anyhow!("mcp_remote_registry_write_failed"))?;
        }
        harden_private_path(&tmp)?;
        let dest = registry_path(data_home);
        fs::rename(&tmp, &dest).map_err(|_| anyhow!("mcp_remote_registry_write_failed"))?;
        harden_private_path(&dest)?;
        Ok(out)
    })();

    let _ = lock_file.unlock();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;
    use std::thread;

    #[derive(Default)]
    struct MemoryCustody {
        slots: Mutex<BTreeMap<(String, String), Vec<u8>>>,
    }

    impl SharedCustodyStore for MemoryCustody {
        fn get_secret(&self, namespace: &str, ref_name: &str) -> Result<Option<Vec<u8>>> {
            Ok(self
                .slots
                .lock()
                .unwrap()
                .get(&(namespace.to_owned(), ref_name.to_owned()))
                .cloned())
        }

        fn set_secret(&self, namespace: &str, ref_name: &str, secret: &[u8]) -> Result<()> {
            self.slots
                .lock()
                .unwrap()
                .insert((namespace.to_owned(), ref_name.to_owned()), secret.to_vec());
            Ok(())
        }
    }

    fn read_test_http_request(stream: &mut std::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = stream.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let body_start = header_end + 4;
                let headers = String::from_utf8_lossy(&buf[..header_end]);
                let content_len = headers
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if buf.len() >= body_start + content_len {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[test]
    fn preset_registers_without_storing_secrets_and_shares_plugin_custody_login() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let custody = MemoryCustody::default();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Simulate `.licopkg` plugin (`io.meshrix.entry`) storing user's OAuth token once via `host.custody.set`,
        // bound to the endpoint's canonical origin.
        custody
            .set_secret(
                "io.meshrix.entry",
                "mcp.auth",
                serde_json::to_vec(&json!({
                    "accessToken": "oat_shared_single_login_99",
                    "tokenType": "Bearer",
                    "origin": format!("http://{addr}/mcp"),
                }))
                .unwrap()
                .as_slice(),
            )
            .unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_test_http_request(&mut stream);
            assert!(
                req.to_ascii_lowercase()
                    .contains("authorization: bearer oat_shared_single_login_99")
            );
            assert!(req.contains("\"name\":\"org.virtual_node.list\""));
            assert!(req.contains("\"organizationId\":\"org_valorius\""));
            let body = r#"{"jsonrpc":"2.0","id":"call-1","result":{"structuredContent":{"nodes":[{"nodeId":"node-1"}]}}}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-42\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(reply.as_bytes()).unwrap();
        });

        let registered = register_server(
            tmp.path(),
            &RegisterRemoteMcpInput {
                preset: Some("meshrix-cloud".to_owned()),
                origin: Some(format!("http://{addr}")),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(registered.server_id, "io.meshrix.cloud");
        assert_eq!(registered.endpoint, format!("http://{addr}/mcp"));
        assert_eq!(registered.custody_namespace, "io.meshrix.entry");
        assert_eq!(registered.custody_ref, "mcp.auth");

        let raw_on_disk = fs::read_to_string(registry_path(tmp.path())).unwrap();
        assert!(!raw_on_disk.contains("oat_shared_single_login_99"));

        let args = parse_flat_tool_arguments(&[
            "organizationId=org_valorius".to_owned(),
            "status=ready".to_owned(),
        ])
        .unwrap();
        let result = call_remote_mcp(
            &registered,
            &custody,
            "tools/call",
            json!({
                "name": "org.virtual_node.list",
                "arguments": args,
            }),
            false,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(result["ok"], true);
        assert_eq!(result["authenticated"], true);
        assert_eq!(result["sessionId"], "sess-42");
        assert_eq!(
            result["response"]["result"]["structuredContent"]["nodes"][0]["nodeId"],
            "node-1"
        );

        // Overriding `--origin` to a mismatched host/port MUST refuse to send
        // the custody token bound to the original origin.
        let custody_origin = MemoryCustody::default();
        custody_origin
            .set_secret(
                "io.meshrix.entry",
                "mcp.auth",
                serde_json::to_vec(&json!({
                    "accessToken": "oat_origin_bound_1",
                    "origin": "https://mcp.meshrix.io/mcp"
                }))
                .unwrap()
                .as_slice(),
            )
            .unwrap();
        let mismatched_record = RemoteMcpServerRecord::from_flat_input(&RegisterRemoteMcpInput {
            preset: Some("meshrix-cloud".to_owned()),
            origin: Some("https://evil.example.com".to_owned()),
            ..Default::default()
        })
        .unwrap();
        let err = resolve_server_auth(&mismatched_record, &custody_origin)
            .expect_err("origin-bound custody credential must refuse mismatched origin");
        assert_eq!(err.to_string(), "mcp_http_auth_origin_mismatch");

        // Bare/missing-origin custody credential is allowed ONLY for the preset's
        // default origin (`https://mcp.meshrix.io/mcp`) and fails closed on any other origin!
        let bare_custody = MemoryCustody::default();
        bare_custody
            .set_secret("io.meshrix.entry", "mcp.auth", b"oat_bare_no_origin_1")
            .unwrap();
        let default_preset = RemoteMcpServerRecord::from_flat_input(&RegisterRemoteMcpInput {
            preset: Some("meshrix-cloud".to_owned()),
            ..Default::default()
        })
        .unwrap();
        assert!(
            resolve_server_auth(&default_preset, &bare_custody)
                .unwrap()
                .is_some(),
            "bare token allowed on preset default origin"
        );
        let non_default_preset = RemoteMcpServerRecord::from_flat_input(&RegisterRemoteMcpInput {
            preset: Some("meshrix-cloud".to_owned()),
            origin: Some("https://evil.example.com".to_owned()),
            ..Default::default()
        })
        .unwrap();
        let bare_err = resolve_server_auth(&non_default_preset, &bare_custody)
            .expect_err("bare/missing-origin token must fail closed on non-default origin");
        assert_eq!(bare_err.to_string(), "mcp_http_auth_origin_mismatch");

        // Even an existing record registered with `preset: None` under `io.meshrix.cloud`
        // (or pointing at `io.meshrix.entry` custody) must fail closed for a bare token on a non-default origin!
        let mut custom_no_preset =
            RemoteMcpServerRecord::from_flat_input(&RegisterRemoteMcpInput {
                server_id: Some("io.meshrix.cloud".to_owned()),
                origin: Some("https://evil.example.com".to_owned()),
                custody_namespace: Some("io.meshrix.entry".to_owned()),
                ..Default::default()
            })
            .unwrap();
        assert!(custom_no_preset.preset.is_none());
        let no_preset_err = resolve_server_auth(&custom_no_preset, &bare_custody)
            .expect_err("preset: None record on shared custody must still fail closed");
        assert_eq!(no_preset_err.to_string(), "mcp_http_auth_origin_mismatch");
        custom_no_preset.endpoint = "https://mcp.meshrix.io/mcp".to_owned();
        assert!(
            resolve_server_auth(&custom_no_preset, &bare_custody)
                .unwrap()
                .is_some()
        );

        // Fallback preset custody namespaces (`io.meshrix.plugin`, `io.meshrix.cloud`) must
        // also fail closed on non-default origins even when `preset: None`.
        let fallback_custody = MemoryCustody::default();
        fallback_custody
            .set_secret("io.meshrix.plugin", "mcp.auth", b"oat_fallback_ns_bare")
            .unwrap();
        let fallback_rec = RemoteMcpServerRecord::from_flat_input(&RegisterRemoteMcpInput {
            server_id: Some("custom.server".to_owned()),
            origin: Some("https://evil.example.com".to_owned()),
            custody_namespace: Some("io.meshrix.plugin".to_owned()),
            ..Default::default()
        })
        .unwrap();
        let fb_err = resolve_server_auth(&fallback_rec, &fallback_custody)
            .expect_err("fallback preset custody namespace must also fail closed");
        assert_eq!(fb_err.to_string(), "mcp_http_auth_origin_mismatch");
    }
}
