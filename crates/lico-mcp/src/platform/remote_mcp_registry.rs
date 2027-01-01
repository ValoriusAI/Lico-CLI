//! Remote Streamable HTTP MCP Server Registry, Shared `host.custody` Credential
//! Binding.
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
    McpHttpAuth, McpOAuthCredential, McpStreamableHttpResponse, SessionExpired, canonical_origin,
    exchange_bytes_with_auth_and_reloader, validate_endpoint,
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

/// Non-secret persisted remote HTTP MCP server registration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteMcpServerRecord {
    pub server_id: String,
    pub endpoint: String,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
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
    pub server_id: Option<String>,
    pub endpoint: Option<String>,
    pub origin: Option<String>,
    pub custody_namespace: Option<String>,
    pub custody_ref: Option<String>,
    pub token_env_var: Option<String>,
}

impl RemoteMcpServerRecord {
    pub fn from_flat_input(input: &RegisterRemoteMcpInput) -> Result<Self> {
        let server_id = input
            .server_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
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
            .unwrap_or_else(|| server_id.clone());
        validate_server_id(&custody_namespace)?;

        let custody_ref = input
            .custody_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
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

        Ok(Self {
            server_id,
            endpoint: validated_url.to_string(),
            extra: BTreeMap::new(),
            custody_namespace,
            custody_ref,
            fallback_custody_namespaces: Vec::new(),
            fallback_custody_refs: Vec::new(),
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
/// (trying the primary `(custody_namespace, custody_ref)` first, then stored fallbacks,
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
                enforce_auth_origin_binding(&auth, record, true)?;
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
        enforce_auth_origin_binding(&auth, record, false)?;
        return Ok(Some(ResolvedServerAuth {
            auth,
            custody_slot: None,
        }));
    }

    Ok(None)
}

fn enforce_auth_origin_binding(
    auth: &McpHttpAuth,
    record: &RemoteMcpServerRecord,
    custodied: bool,
) -> Result<()> {
    if let Some(origin) = auth.origin() {
        ensure!(
            canonical_origin(origin)? == canonical_origin(&record.endpoint)?,
            "mcp_http_auth_origin_mismatch"
        );
    } else {
        ensure!(
            !custodied && !record.origin_overridden,
            "mcp_http_auth_origin_mismatch"
        );
    }
    Ok(())
}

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

pub fn resolve_server(
    data_home: &Path,
    server_id: Option<&str>,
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
        bail!("mcp_remote_server_not_registered");
    }
    bail!("mcp_remote_server_id_required")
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
    parse_pairs(pairs, false)
}
pub fn parse_pairs(pairs: &[String], literal: bool) -> Result<Map<String, Value>> {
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
        let value = if literal {
            Value::String(raw_val.to_owned())
        } else {
            serde_json::from_str(raw_val).unwrap_or_else(|_| coerce_flat_scalar_or_list(raw_val))
        };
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
    let mut session_id = None;
    let authenticated = resolve_server_auth(record, custody)?.is_some();
    let req_id = McpRequestId::Text("call-1".to_owned());
    let rpc_req = json!({
        "jsonrpc": "2.0",
        "id": "call-1",
        "method": method,
        "params": params,
    });
    let req_bytes = serde_json::to_vec(&rpc_req)?;
    let resp = exchange_session(
        record,
        custody,
        &req_bytes,
        &mut session_id,
        initialize_session,
    )?;
    ensure!(resp.status == 200, "mcp_http_response_status_invalid");

    let decoded = decode_reply(&resp.body, &req_id)?;
    Ok(json!({
        "ok": true,
        "serverId": record.server_id,
        "endpoint": record.endpoint,
        "authenticated":authenticated,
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
    let resp = exchange_session(record, custody, raw_frame, session_id, false)?;
    match msg {
        McpMessage::Notification { .. } | McpMessage::Response { .. } => Ok(None),
        McpMessage::Request { id, .. } => {
            ensure!(resp.status == 200, "mcp_http_response_status_invalid");
            let reply = decode_reply(&resp.body, &id)?;
            Ok(Some(serde_json::to_vec(&reply)?))
        }
    }
}

fn exchange_session(
    record: &RemoteMcpServerRecord,
    custody: &dyn SharedCustodyStore,
    frame: &[u8],
    session: &mut Option<String>,
    initialize: bool,
) -> Result<McpStreamableHttpResponse> {
    let lock = custody.refresh_lock_path();
    let send = |bytes: &[u8], sid: Option<&str>| {
        let resolved = resolve_server_auth(record, custody)?;
        let reload = || Ok(resolve_server_auth(record, custody)?.map(|r| r.auth));
        let mut persist = |updated: &McpOAuthCredential| {
            if let Some((ns, key)) = resolved.as_ref().and_then(|r| r.custody_slot.as_ref()) {
                custody.set_secret(ns, key, &serde_json::to_vec(updated)?)?;
            }
            Ok(())
        };
        exchange_bytes_with_auth_and_reloader(
            &record.endpoint,
            bytes,
            sid,
            resolved.as_ref().map(|r| &r.auth),
            Some(&mut persist),
            Some(&reload),
            lock.as_deref(),
        )
    };
    let mut retried = false;
    loop {
        let result = (|| {
            if initialize || retried {
                let init = send(
                    &serde_json::to_vec(
                        &json!({"jsonrpc":"2.0","id":"init-1","method":"initialize","params":{
                    "protocolVersion":OUTBOUND_TRANSFER_PROTOCOL_REVISION,"capabilities":{},"clientInfo":{"name":"lico-mcp-client","version":env!("CARGO_PKG_VERSION")}}}),
                    )?,
                    None,
                )?;
                let msg = decode_reply(&init.body, &McpRequestId::Text("init-1".into()))?;
                ensure!(
                    init.status == 200 && msg.get("result").is_some(),
                    "mcp_http_initialize_failed"
                );
                *session = init.session_id;
                let ready = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
                if serde_json::from_slice::<Value>(frame)?["method"] == "notifications/initialized"
                {
                    return send(frame, session.as_deref());
                }
                let resp = send(ready, session.as_deref())?;
                ensure!(
                    matches!(resp.status, 200 | 202 | 204),
                    "mcp_http_initialized_notification_failed"
                );
            }
            send(frame, session.as_deref())
        })();
        match result {
            Err(e) if e.is::<SessionExpired>() => {
                *session = None;
                if retried {
                    return Err(e);
                }
                retried = true;
            }
            Ok(resp) => {
                if let Some(id) = &resp.session_id {
                    *session = Some(id.clone());
                }
                return Ok(resp);
            }
            Err(e) => return Err(e),
        }
    }
}

fn decode_reply(body: &[u8], expected_id: &McpRequestId) -> Result<Value> {
    let msg = decode_http_body(body, DEFAULT_MAX_MESSAGE_BYTES)?;
    ensure!(
        matches!(&msg,McpMessage::Response{id:Some(id),..} if id==expected_id),
        "mcp_http_response_id_missing"
    );
    Ok(msg.to_value())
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
    fn stale_session_reinitializes_once_and_reads_open_sse() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/mcp", listener.local_addr().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            for step in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let req = read_test_http_request(&mut stream).to_ascii_lowercase();
                match step {
                    0 => {
                        assert!(req.contains("mcp-session-id: old"));
                        stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                            .unwrap();
                    }
                    1 => {
                        assert!(req.contains("\"initialize\"") && !req.contains("mcp-session-id:"));
                        let frame = r#"{"jsonrpc":"2.0","id":"init-1","result":{}}"#;
                        write!(stream,"HTTP/1.1 200 OK\r\nMcp-Session-Id: new\r\nContent-Length: {}\r\n\r\n{}",frame.len(),frame).unwrap();
                    }
                    2 => {
                        assert!(
                            req.contains("notifications/initialized")
                                && req.contains("mcp-session-id: new")
                        );
                        stream
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                            .unwrap();
                    }
                    _ => {
                        assert!(req.contains("tools/list") && req.contains("mcp-session-id: new"));
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n: heartbeat\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n\n").unwrap();
                        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
                    }
                }
            }
        });
        let record = RemoteMcpServerRecord::from_flat_input(&RegisterRemoteMcpInput {
            server_id: Some("io.example.workflow".into()),
            endpoint: Some(endpoint),
            ..Default::default()
        })
        .unwrap();
        let mut session = Some("old".into());
        let reply = forward_stdio_frame(
            &record,
            &MemoryCustody::default(),
            br#"{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}"#,
            &mut session,
        )
        .unwrap()
        .unwrap();
        tx.send(()).unwrap();
        server.join().unwrap();
        assert_eq!(session.as_deref(), Some("new"));
        assert_eq!(serde_json::from_slice::<Value>(&reply).unwrap()["id"], 7);
    }

    #[test]
    fn server_registers_without_storing_secrets_and_shares_plugin_custody_login() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let custody = MemoryCustody::default();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Simulate `.licopkg` plugin (`io.example.entry`) storing user's OAuth token once via `host.custody.set`,
        // bound to the endpoint's canonical origin.
        custody
            .set_secret(
                "io.example.entry",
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
                server_id: Some("io.example.workflow".into()),
                custody_namespace: Some("io.example.entry".into()),
                origin: Some(format!("http://{addr}")),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(registered.server_id, "io.example.workflow");
        assert_eq!(registered.endpoint, format!("http://{addr}/mcp"));
        assert_eq!(registered.custody_namespace, "io.example.entry");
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
                "io.example.entry",
                "mcp.auth",
                serde_json::to_vec(&json!({
                    "accessToken": "oat_origin_bound_1",
                    "origin": "https://mcp.example.test/mcp"
                }))
                .unwrap()
                .as_slice(),
            )
            .unwrap();
        let mismatched_record = RemoteMcpServerRecord::from_flat_input(&RegisterRemoteMcpInput {
            server_id: Some("io.example.workflow".into()),
            custody_namespace: Some("io.example.entry".into()),
            origin: Some("https://evil.example.com".to_owned()),
            ..Default::default()
        })
        .unwrap();
        let err = resolve_server_auth(&mismatched_record, &custody_origin)
            .expect_err("origin-bound custody credential must refuse mismatched origin");
        assert_eq!(err.to_string(), "mcp_http_auth_origin_mismatch");

        let bare = MemoryCustody::default();
        bare.set_secret("io.example.entry", "mcp.auth", b"bare")
            .unwrap();
        let fb_err = resolve_server_auth(&registered, &bare).unwrap_err();
        assert_eq!(fb_err.to_string(), "mcp_http_auth_origin_mismatch");
    }
}
