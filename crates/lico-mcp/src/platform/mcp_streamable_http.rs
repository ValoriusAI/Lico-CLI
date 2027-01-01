//! Bounded MCP Streamable HTTP POST transport with native Bearer / OAuth / SSO
//! credential injection, strict no-redirect isolation, and single-flight `401`
//! OAuth token refresh.
//!
//! Approval and JSON-RPC semantics stay in `domain::mcp_adapter`; this module
//! owns endpoint validation, protocol & authorization headers, bounded
//! concurrency, single-flight OAuth refresh, and bounded HTTP response collection.

use crate::core::mcp::{
    DEFAULT_MAX_MESSAGE_BYTES, McpTransferPacket, OUTBOUND_TRANSFER_PROTOCOL_REVISION,
};
use anyhow::{Result, anyhow, ensure};
use fs2::FileExt;
use lico_foundation::platform::file_security::{ensure_private_dir, harden_private_path};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::OpenOptions;
use std::io::Read;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::{Host, Url};

const MAX_HTTP_HEADERS: usize = 128;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_AUTH_TOKEN_BYTES: usize = 8 * 1024;
const MAX_OAUTH_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_HTTP_IN_FLIGHT: usize = 8;
const MAX_REFRESH_CACHE_ENTRIES: usize = 64;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

static HTTP_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
static OAUTH_REFRESH_LOCK: Mutex<()> = Mutex::new(());
static OAUTH_REFRESH_CACHE: OnceLock<Mutex<BTreeMap<[u8; 32], McpOAuthCredential>>> =
    OnceLock::new();

fn refresh_cache() -> &'static Mutex<BTreeMap<[u8; 32], McpOAuthCredential>> {
    OAUTH_REFRESH_CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Structured OAuth / SSO token credential stored in shared custody.
///
/// Redacts `access_token` and `refresh_token` across `Debug` and `Display`
/// so credentials never leak into logs, diagnostics, or error chains.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpOAuthCredential {
    #[serde(alias = "access_token", alias = "bearerToken", alias = "token")]
    pub access_token: String,
    #[serde(default = "default_token_type", alias = "token_type")]
    pub token_type: String,
    #[serde(
        default,
        alias = "expires_at_unix_ms",
        alias = "expiresAt",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires_at_unix_ms: Option<i64>,
    #[serde(
        default,
        alias = "refresh_token",
        skip_serializing_if = "Option::is_none"
    )]
    pub refresh_token: Option<String>,
    #[serde(
        default,
        alias = "token_endpoint",
        skip_serializing_if = "Option::is_none"
    )]
    pub token_endpoint: Option<String>,
    #[serde(default, alias = "client_id", skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(
        default,
        alias = "client_secret",
        skip_serializing_if = "Option::is_none"
    )]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

fn default_token_type() -> String {
    "Bearer".to_owned()
}

impl fmt::Debug for McpOAuthCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpOAuthCredential")
            .field("token_type", &self.token_type)
            .field("access_token", &"<redacted>")
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("has_client_secret", &self.client_secret.is_some())
            .finish()
    }
}

impl fmt::Display for McpOAuthCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "McpOAuthCredential(type={}, token=<redacted>)",
            self.token_type
        )
    }
}

impl McpOAuthCredential {
    pub fn is_expired_at(&self, now_ms: i64) -> bool {
        self.expires_at_unix_ms.is_some_and(|exp| exp <= now_ms)
    }

    pub fn can_refresh(&self) -> bool {
        self.refresh_token
            .as_deref()
            .is_some_and(|rt| !rt.trim().is_empty())
            && self
                .token_endpoint
                .as_deref()
                .is_some_and(|ep| !ep.trim().is_empty())
    }

    pub fn validate(&self) -> Result<()> {
        validate_bearer_token(&self.access_token)?;
        ensure!(
            self.token_type.eq_ignore_ascii_case("bearer"),
            "mcp_http_auth_scheme_unsupported"
        );
        if let Some(ref rt) = self.refresh_token {
            validate_bearer_token(rt)?;
        }
        if let Some(ref ep) = self.token_endpoint {
            let _ = validate_endpoint(ep)?;
        }
        if let Some(ref origin) = self.origin
            && !origin.trim().is_empty()
        {
            let _ = canonical_origin(origin)?;
        }
        Ok(())
    }
}

/// Normalize any HTTP/HTTPS URL into its canonical `scheme://host[:port]` origin string.
pub fn canonical_origin(raw_url: &str) -> Result<String> {
    let parsed = validate_endpoint(raw_url)?;
    Ok(parsed.origin().ascii_serialization())
}

/// Outbound HTTP authentication material for a Streamable HTTP MCP server.
#[derive(Clone, Eq, PartialEq)]
pub enum McpHttpAuth {
    Bearer(String),
    OAuth(Box<McpOAuthCredential>),
}

impl fmt::Debug for McpHttpAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bearer(_) => f.write_str("McpHttpAuth::Bearer(<redacted>)"),
            Self::OAuth(cred) => write!(f, "McpHttpAuth::OAuth({cred:?})"),
        }
    }
}

impl fmt::Display for McpHttpAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("McpHttpAuth(<redacted>)")
    }
}

impl McpHttpAuth {
    pub fn bearer(token: impl Into<String>) -> Result<Self> {
        let token = token.into();
        validate_bearer_token(&token)?;
        Ok(Self::Bearer(token))
    }

    pub fn oauth(credential: McpOAuthCredential) -> Result<Self> {
        credential.validate()?;
        Ok(Self::OAuth(Box::new(credential)))
    }

    pub fn origin(&self) -> Option<&str> {
        match self {
            Self::Bearer(_) => None,
            Self::OAuth(cred) => cred
                .origin
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        }
    }

    /// Parse secret bytes stored in shared `host.custody` (either a raw UTF-8
    /// Bearer token or a JSON `McpOAuthCredential`).
    pub fn parse_custody_secret(secret_bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(secret_bytes)
            .map_err(|_| anyhow!("mcp_http_auth_token_invalid"))?
            .trim();
        ensure!(!text.is_empty(), "mcp_http_auth_token_invalid");
        if text.starts_with('{') {
            let cred: McpOAuthCredential = serde_json::from_str(text)
                .map_err(|_| anyhow!("mcp_http_oauth_credential_invalid"))?;
            Self::oauth(cred)
        } else {
            let stripped = text
                .strip_prefix("Bearer ")
                .or_else(|| text.strip_prefix("bearer "))
                .unwrap_or(text);
            Self::bearer(stripped.trim())
        }
    }

    fn authorization_header_value(&self) -> Result<String> {
        match self {
            Self::Bearer(token) => {
                validate_bearer_token(token)?;
                Ok(format!("Bearer {token}"))
            }
            Self::OAuth(cred) => {
                cred.validate()?;
                Ok(format!("Bearer {}", cred.access_token))
            }
        }
    }
}

pub struct McpStreamableHttpResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub session_id: Option<String>,
    pub body: Vec<u8>,
}

pub type OAuthRefreshPersistFn<'a> = &'a mut dyn FnMut(&McpOAuthCredential) -> Result<()>;

/// Callback invoked under the single-flight OAuth refresh mutex to check whether
/// shared custody already holds a rotated credential from another caller.
pub type OAuthReloadCurrentFn<'a> = &'a dyn Fn() -> Result<Option<McpHttpAuth>>;

/// Unauthenticated Streamable HTTP exchange (preserves existing one-shot approval gate API).
pub fn exchange(
    packet: &McpTransferPacket,
    session_id: Option<&str>,
) -> Result<McpStreamableHttpResponse> {
    exchange_with_auth(packet, session_id, None, None)
}

/// Authenticated Streamable HTTP exchange with strict `.redirects(0)` and
/// single-flight `401` OAuth refresh (never refreshing or looping on `403`).
pub fn exchange_with_auth(
    packet: &McpTransferPacket,
    session_id: Option<&str>,
    auth: Option<&McpHttpAuth>,
    on_refreshed: Option<OAuthRefreshPersistFn<'_>>,
) -> Result<McpStreamableHttpResponse> {
    exchange_bytes_with_auth(
        packet.destination(),
        packet.body(),
        session_id,
        auth,
        on_refreshed,
    )
}

/// Direct Streamable HTTP POST exchange for registered remote MCP servers .
pub fn exchange_bytes_with_auth(
    destination: &str,
    body: &[u8],
    session_id: Option<&str>,
    auth: Option<&McpHttpAuth>,
    on_refreshed: Option<OAuthRefreshPersistFn<'_>>,
) -> Result<McpStreamableHttpResponse> {
    exchange_bytes_with_auth_and_reloader(
        destination,
        body,
        session_id,
        auth,
        on_refreshed,
        None,
        None,
    )
}

/// Direct Streamable HTTP POST exchange supporting a custody reloader and
/// optional cross-process advisory lockfile for true single-flight OAuth refresh
/// deduplication across threads and CLI processes.
pub fn exchange_bytes_with_auth_and_reloader(
    destination: &str,
    body: &[u8],
    session_id: Option<&str>,
    auth: Option<&McpHttpAuth>,
    mut on_refreshed: Option<OAuthRefreshPersistFn<'_>>,
    reload_current: Option<OAuthReloadCurrentFn<'_>>,
    refresh_lock_path: Option<&Path>,
) -> Result<McpStreamableHttpResponse> {
    let endpoint = validate_endpoint(destination)?;
    validate_session_id(session_id)?;
    ensure!(
        body.len() <= DEFAULT_MAX_MESSAGE_BYTES,
        "mcp_message_too_large"
    );

    if let Some(McpHttpAuth::OAuth(cred)) = auth {
        cred.validate()?;
        if let Some(origin) = auth.and_then(McpHttpAuth::origin) {
            ensure!(
                canonical_origin(origin)? == endpoint.origin().ascii_serialization(),
                "mcp_http_auth_origin_mismatch"
            );
        }
        if let Some(token) = &cred.token_endpoint {
            validate_token_endpoint(&endpoint, &validate_endpoint(token)?)?;
        }
    }
    let mut active_auth = auth.cloned();
    let mut refreshed_once = false;

    if let Some(McpHttpAuth::OAuth(ref cred)) = active_auth
        && cred.is_expired_at(now_unix_ms())
    {
        ensure!(cred.can_refresh(), "mcp_http_oauth_token_expired");
        let updated = refresh_oauth_single_flight(
            &endpoint,
            cred,
            reload_current,
            on_refreshed.take(),
            refresh_lock_path,
        )?;
        active_auth = Some(McpHttpAuth::OAuth(Box::new(updated)));
        refreshed_once = true;
    }

    let _permit = HttpPermit::acquire()?;
    let agent = build_no_redirect_agent();

    let first_attempt = send_once(&agent, &endpoint, body, session_id, active_auth.as_ref());
    match first_attempt {
        Ok(resp) => Ok(resp),
        Err(HttpAttemptError::Status(401)) => {
            if !refreshed_once
                && let Some(McpHttpAuth::OAuth(ref cred)) = active_auth
                && cred.can_refresh()
            {
                let updated = refresh_oauth_single_flight(
                    &endpoint,
                    cred,
                    reload_current,
                    on_refreshed.take(),
                    refresh_lock_path,
                )?;
                let retry_auth = McpHttpAuth::OAuth(Box::new(updated));
                return match send_once(&agent, &endpoint, body, session_id, Some(&retry_auth)) {
                    Ok(resp) => Ok(resp),
                    Err(HttpAttemptError::Status(401)) => Err(anyhow!("mcp_http_unauthorized")),
                    Err(HttpAttemptError::Status(403)) => Err(anyhow!("mcp_http_forbidden")),
                    Err(HttpAttemptError::Status(_)) => Err(anyhow!("mcp_http_status_error")),
                    Err(HttpAttemptError::Other(err)) => Err(err),
                };
            }
            if active_auth.is_some() {
                Err(anyhow!("mcp_http_unauthorized"))
            } else {
                Err(anyhow!("mcp_http_status_error"))
            }
        }
        Err(HttpAttemptError::Status(403)) => {
            // Never refresh or retry on 403 Forbidden (insufficient scope/permission).
            if active_auth.is_some() {
                Err(anyhow!("mcp_http_forbidden"))
            } else {
                Err(anyhow!("mcp_http_status_error"))
            }
        }
        Err(HttpAttemptError::Status(code)) if (300..400).contains(&code) => {
            Err(anyhow!("mcp_http_redirect_refused"))
        }
        Err(HttpAttemptError::Status(_)) => Err(anyhow!("mcp_http_status_error")),
        Err(HttpAttemptError::Other(err)) => Err(err),
    }
}

enum HttpAttemptError {
    Status(u16),
    Other(anyhow::Error),
}

#[derive(Debug)]
pub(super) struct SessionExpired;
impl fmt::Display for SessionExpired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("mcp_session_expired")
    }
}
impl std::error::Error for SessionExpired {}

fn public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_broadcast()
                || matches!(a.octets(), [0, ..] | [100, 64..=127, ..]))
        }
        IpAddr::V6(a) => {
            !(a.is_loopback()
                || a.is_unique_local()
                || a.is_unicast_link_local()
                || a.is_unspecified()
                || a.is_multicast())
        }
    }
}
fn validate_token_endpoint(mcp: &Url, token: &Url) -> Result<bool> {
    let local = match mcp.host() {
        Some(Host::Domain("localhost")) => true,
        Some(Host::Ipv4(a)) => a.is_loopback(),
        Some(Host::Ipv6(a)) => a.is_loopback(),
        _ => false,
    };
    if local {
        return Ok(false);
    }
    ensure!(
        token.scheme() == "https"
            && match token.host() {
                Some(Host::Domain(d)) => !d.trim_end_matches('.').eq_ignore_ascii_case("localhost"),
                Some(Host::Ipv4(a)) => public_ip(a.into()),
                Some(Host::Ipv6(a)) => public_ip(a.into()),
                None => false,
            },
        "mcp_http_oauth_endpoint_unsafe"
    );
    Ok(true)
}
fn token_agent(mcp: &Url, token: &Url) -> Result<ureq::Agent> {
    if !validate_token_endpoint(mcp, token)? {
        return Ok(build_no_redirect_agent());
    }
    // Check the addresses returned to the connector itself to prevent DNS rebinding.
    Ok(http_builder()
        .resolver(|addr: &str| {
            let ips: Vec<_> = addr.to_socket_addrs()?.collect();
            if ips.is_empty() || ips.iter().any(|a| !public_ip(a.ip())) {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            Ok(ips)
        })
        .build())
}
fn build_no_redirect_agent() -> ureq::Agent {
    http_builder().build()
}
fn http_builder() -> ureq::AgentBuilder {
    ureq::AgentBuilder::new()
        .redirects(0)
        .timeout_connect(Duration::from_secs(3))
        .timeout_read(HTTP_TIMEOUT)
        .timeout_write(HTTP_TIMEOUT)
}

fn send_once(
    agent: &ureq::Agent,
    endpoint: &Url,
    body: &[u8],
    session_id: Option<&str>,
    auth: Option<&McpHttpAuth>,
) -> std::result::Result<McpStreamableHttpResponse, HttpAttemptError> {
    let mut request = agent
        .post(endpoint.as_str())
        .set("accept", "application/json, text/event-stream")
        .set("content-type", "application/json")
        .set("mcp-protocol-version", OUTBOUND_TRANSFER_PROTOCOL_REVISION);
    if let Some(session_id) = session_id {
        request = request.set("mcp-session-id", session_id);
    }
    if let Some(auth) = auth {
        let header_val = auth
            .authorization_header_value()
            .map_err(HttpAttemptError::Other)?;
        request = request.set("authorization", &header_val);
    }
    let response = match request.send_bytes(body) {
        Ok(response) => response,
        Err(ureq::Error::Status(404, _)) if session_id.is_some() => {
            return Err(HttpAttemptError::Other(SessionExpired.into()));
        }
        Err(ureq::Error::Status(code, _)) => return Err(HttpAttemptError::Status(code)),
        Err(ureq::Error::Transport(_)) => {
            return Err(HttpAttemptError::Other(anyhow!(
                "mcp_http_transport_failed"
            )));
        }
    };
    let status = response.status();
    if (300..400).contains(&status) {
        return Err(HttpAttemptError::Status(status));
    }
    validate_response_headers(&response).map_err(HttpAttemptError::Other)?;
    let content_type = response
        .header("content-type")
        .map(|value| value.to_ascii_lowercase());
    let resp_session_id = response.header("mcp-session-id").map(str::to_owned);
    validate_session_id(resp_session_id.as_deref()).map_err(HttpAttemptError::Other)?;
    let mut reader = response.into_reader().take(
        u64::try_from(DEFAULT_MAX_MESSAGE_BYTES)
            .unwrap_or(u64::MAX)
            .saturating_add(1),
    );
    let mut resp_body = Vec::new();
    let mut content_type = content_type;
    if content_type.as_deref().is_some_and(|s| {
        s.split(';')
            .next()
            .is_some_and(|t| t.trim() == "text/event-stream")
    }) {
        resp_body = read_sse(&mut reader, body).map_err(HttpAttemptError::Other)?;
        content_type = Some("application/json".into());
    } else {
        reader
            .read_to_end(&mut resp_body)
            .map_err(|_| HttpAttemptError::Other(anyhow!("mcp_http_response_read_failed")))?;
        if resp_body.len() > DEFAULT_MAX_MESSAGE_BYTES {
            return Err(HttpAttemptError::Other(anyhow!("mcp_message_too_large")));
        }
    }
    Ok(McpStreamableHttpResponse {
        status,
        content_type,
        session_id: resp_session_id,
        body: resp_body,
    })
}

fn read_sse(reader: impl Read, body: &[u8]) -> Result<Vec<u8>> {
    use std::io::{BufRead, BufReader};
    let request: Value = serde_json::from_slice(body)?;
    let Some(id) = request.get("id") else {
        return Ok(Vec::new());
    };
    let mut reader = BufReader::new(reader);
    let mut event = String::new();
    let mut total = 0;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        total += n;
        ensure!(total <= DEFAULT_MAX_MESSAGE_BYTES, "mcp_message_too_large");
        ensure!(n > 0, "mcp_http_response_id_missing");
        let field = line.trim_end_matches(['\r', '\n']);
        if field.is_empty() {
            if !event.trim().is_empty() {
                let msg: Value = serde_json::from_str(&event)?;
                if msg.get("id") == Some(id)
                    && msg["jsonrpc"] == "2.0"
                    && (msg.get("result").is_some() || msg.get("error").is_some())
                {
                    return Ok(event.into_bytes());
                }
            }
            event.clear();
        } else if let Some(data) = field.strip_prefix("data:") {
            event.push_str(data.strip_prefix(' ').unwrap_or(data));
            event.push('\n');
        }
    }
}

struct CrossProcessLockGuard(std::fs::File);

impl Drop for CrossProcessLockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn acquire_cross_process_refresh_lock(lock_path: &Path) -> Result<CrossProcessLockGuard> {
    if let Some(parent) = lock_path.parent() {
        ensure_private_dir(parent).map_err(|_| anyhow!("mcp_http_oauth_refresh_lock_failed"))?;
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|_| anyhow!("mcp_http_oauth_refresh_lock_failed"))?;
    let _ = harden_private_path(lock_path);
    file.lock_exclusive()
        .map_err(|_| anyhow!("mcp_http_oauth_refresh_lock_failed"))?;
    Ok(CrossProcessLockGuard(file))
}

fn refresh_oauth_single_flight(
    mcp: &Url,
    cred: &McpOAuthCredential,
    reload_current: Option<OAuthReloadCurrentFn<'_>>,
    on_refreshed: Option<OAuthRefreshPersistFn<'_>>,
    refresh_lock_path: Option<&Path>,
) -> Result<McpOAuthCredential> {
    let _guard = OAUTH_REFRESH_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let _cross_proc_guard = match refresh_lock_path {
        Some(path) => Some(acquire_cross_process_refresh_lock(path)?),
        None => None,
    };
    let now = now_unix_ms();

    // 1. Re-check shared custody under both in-process and cross-process locks:
    //    propagate reload errors instead of swallowing them, and reuse any rotated
    //    token already written by another thread or CLI process.
    if let Some(reload) = reload_current
        && let Some(McpHttpAuth::OAuth(current)) = reload()?
        && current.access_token != cred.access_token
        && !current.is_expired_at(now)
    {
        return Ok(*current);
    }

    let refresh_token = cred
        .refresh_token
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("mcp_http_oauth_token_expired"))?;
    let raw_endpoint = cred
        .token_endpoint
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("mcp_http_oauth_token_expired"))?;
    let token_url = validate_endpoint(raw_endpoint)?;

    // Isolate clients, resources, origins and credential generations.
    use sha2::{Digest, Sha256};
    let cache_key: [u8; 32] = Sha256::digest(serde_json::to_vec(&(
        mcp.origin().ascii_serialization(),
        cred,
    ))?)
    .into();
    if let Some(cached) = refresh_cache()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .get(&cache_key)
        .cloned()
        && cached.access_token != cred.access_token
        && !cached.is_expired_at(now)
    {
        return Ok(cached);
    }

    let mut form = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    for (key, val) in [
        ("client_id", &cred.client_id),
        ("client_secret", &cred.client_secret),
        ("resource", &cred.resource),
        ("scope", &cred.scope),
    ] {
        if let Some(val) = val {
            form.push((key, val.as_str()));
        }
    }
    let response = token_agent(mcp, &token_url)?
        .post(token_url.as_str())
        .set("accept", "application/json")
        .send_form(&form)
        .map_err(|_| anyhow!("mcp_http_oauth_refresh_failed"))?;

    ensure!(response.status() == 200, "mcp_http_oauth_refresh_failed");
    validate_response_headers(&response)?;
    let mut raw = Vec::new();
    response
        .into_reader()
        .take((MAX_OAUTH_RESPONSE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|_| anyhow!("mcp_http_oauth_refresh_failed"))?;
    ensure!(
        raw.len() <= MAX_OAUTH_RESPONSE_BYTES,
        "mcp_http_oauth_refresh_failed"
    );
    let parsed: Value =
        serde_json::from_slice(&raw).map_err(|_| anyhow!("mcp_http_oauth_refresh_failed"))?;
    let new_access = parsed
        .get("access_token")
        .or_else(|| parsed.get("accessToken"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("mcp_http_oauth_refresh_failed"))?;
    validate_bearer_token(new_access)?;

    let new_refresh = parsed
        .get("refresh_token")
        .or_else(|| parsed.get("refreshToken"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| cred.refresh_token.clone());
    if let Some(ref rt) = new_refresh {
        validate_bearer_token(rt)?;
    }

    let expires_at_unix_ms = parsed
        .get("expires_at_unix_ms")
        .or_else(|| parsed.get("expiresAtUnixMs"))
        .and_then(Value::as_i64)
        .or_else(|| {
            parsed
                .get("expires_in")
                .or_else(|| parsed.get("expiresIn"))
                .and_then(Value::as_i64)
                .filter(|secs| *secs > 0)
                .map(|secs| now_unix_ms().saturating_add(secs.saturating_mul(1_000)))
        });

    let updated = McpOAuthCredential {
        access_token: new_access.to_owned(),
        token_type: "Bearer".to_owned(),
        expires_at_unix_ms,
        refresh_token: new_refresh,
        token_endpoint: cred.token_endpoint.clone(),
        client_id: cred.client_id.clone(),
        client_secret: cred.client_secret.clone(),
        resource: cred.resource.clone(),
        scope: parsed
            .get("scope")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| cred.scope.clone()),
        origin: cred.origin.clone(),
    };
    updated.validate()?;
    if let Some(persist) = on_refreshed {
        persist(&updated)?;
    }
    let mut cache = refresh_cache()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if cache.len() >= MAX_REFRESH_CACHE_ENTRIES
        && let Some(oldest_key) = cache.keys().next().copied()
    {
        cache.remove(&oldest_key);
    }
    cache.insert(cache_key, updated.clone());
    Ok(updated)
}

pub fn validate_endpoint(raw: &str) -> Result<Url> {
    let endpoint = Url::parse(raw).map_err(|_| anyhow!("mcp_http_endpoint_invalid"))?;
    ensure!(
        !endpoint.cannot_be_a_base()
            && endpoint.username().is_empty()
            && endpoint.password().is_none()
            && endpoint.fragment().is_none(),
        "mcp_http_endpoint_invalid"
    );
    let loopback = match endpoint
        .host()
        .ok_or_else(|| anyhow!("mcp_http_endpoint_invalid"))?
    {
        Host::Domain(host) => host.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(address) => address.is_loopback(),
        Host::Ipv6(address) => address.is_loopback(),
    };
    ensure!(
        endpoint.scheme() == "https" || endpoint.scheme() == "http" && loopback,
        "mcp_http_endpoint_requires_https"
    );
    Ok(endpoint)
}

pub fn validate_bearer_token(token: &str) -> Result<()> {
    ensure!(
        !token.is_empty()
            && token.len() <= MAX_AUTH_TOKEN_BYTES
            && token.bytes().all(|b| (0x21..=0x7e).contains(&b)),
        "mcp_http_auth_token_invalid"
    );
    Ok(())
}

fn validate_session_id(session_id: Option<&str>) -> Result<()> {
    let Some(session_id) = session_id else {
        return Ok(());
    };
    ensure!(
        !session_id.is_empty()
            && session_id.len() <= 1024
            && session_id.bytes().all(|byte| (0x21..=0x7e).contains(&byte)),
        "mcp_session_id_invalid"
    );
    Ok(())
}

fn validate_response_headers(response: &ureq::Response) -> Result<()> {
    let names = response.headers_names();
    ensure!(
        names.len() <= MAX_HTTP_HEADERS,
        "mcp_http_headers_too_large"
    );
    let total = names.iter().try_fold(0usize, |total, name| {
        response
            .all(name)
            .iter()
            .try_fold(total.saturating_add(name.len()), |subtotal, value| {
                let next = subtotal.saturating_add(value.len());
                (next <= MAX_HTTP_HEADER_BYTES).then_some(next)
            })
    });
    ensure!(total.is_some(), "mcp_http_headers_too_large");
    Ok(())
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

struct HttpPermit;

impl HttpPermit {
    fn acquire() -> Result<Self> {
        let acquired = HTTP_IN_FLIGHT
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < MAX_HTTP_IN_FLIGHT).then_some(active + 1)
            })
            .is_ok();
        ensure!(acquired, "mcp_http_transport_busy");
        Ok(Self)
    }
}

impl Drop for HttpPermit {
    fn drop(&mut self) {
        HTTP_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU32;
    use std::thread;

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
    fn endpoint_policy_allows_https_and_loopback_http_only() {
        assert!(validate_endpoint("https://example.invalid/mcp").is_ok());
        assert!(validate_endpoint("http://127.0.0.1:3000/mcp").is_ok());
        assert!(validate_endpoint("http://[::1]:3000/mcp").is_ok());
        assert!(validate_endpoint("http://example.invalid/mcp").is_err());
        assert!(validate_endpoint("https://name:secret@example.invalid/mcp").is_err());
    }

    #[test]
    fn credentials_redact_debug_and_display_and_reject_crlf_injection() {
        let bearer = McpHttpAuth::bearer("oat_super_secret_token_123").unwrap();
        assert!(!format!("{bearer:?}").contains("oat_super_secret_token_123"));
        assert!(!format!("{bearer}").contains("oat_super_secret_token_123"));

        let oauth = McpHttpAuth::parse_custody_secret(
            br#"{"accessToken":"oat_secret_abc","refreshToken":"rt_secret_xyz","tokenType":"Bearer"}"#,
        )
        .unwrap();
        assert!(!format!("{oauth:?}").contains("oat_secret_abc"));
        assert!(!format!("{oauth:?}").contains("rt_secret_xyz"));
        assert!(!format!("{oauth}").contains("oat_secret_abc"));

        assert!(McpHttpAuth::bearer("bad\r\nX-Injected: 1").is_err());
        assert!(McpHttpAuth::bearer("bad token with spaces").is_err());
        assert!(McpHttpAuth::bearer("").is_err());
    }

    #[test]
    fn redirect_is_refused_without_following_or_leaking_authorization() {
        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let redirect_hits = Arc::new(AtomicU32::new(0));
        let hits_clone = Arc::clone(&redirect_hits);
        let _target_guard = thread::spawn(move || {
            target_listener.set_nonblocking(true).ok();
            if target_listener.accept().is_ok() {
                hits_clone.fetch_add(1, Ordering::SeqCst);
            }
        });

        let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = origin_listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req.to_ascii_lowercase()
                    .contains("authorization: bearer oat_test_1")
            );
            let reply = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/mcp\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(reply.as_bytes()).unwrap();
        });

        let auth = McpHttpAuth::bearer("oat_test_1").unwrap();
        let err = exchange_bytes_with_auth(
            &format!("http://{origin_addr}/mcp"),
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            None,
            Some(&auth),
            None,
        )
        .err()
        .expect("redirect must be refused");
        server.join().unwrap();
        assert_eq!(err.to_string(), "mcp_http_redirect_refused");
        assert_eq!(redirect_hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn token_destination_and_sse_boundaries() {
        let mcp = Url::parse("https://mcp.example.test").unwrap();
        for url in [
            "http://localhost",
            "https://10.0.0.1",
            "https://[::ffff:127.0.0.1]",
            "https://[fe80::1]",
            "https://169.254.169.254",
        ] {
            assert!(token_agent(&mcp, &Url::parse(url).unwrap()).is_err());
        }
        let data=b": ping\r\n\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":0}\n\ndata: {\"jsonrpc\":\"2.0\",\r\ndata: \"id\":1,\"result\":9}\r\n\r\ndata: invalid\n\n";
        let frame = read_sse(&data[..], br#"{"id":1}"#).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&frame).unwrap()["result"],
            9
        );
    }

    #[test]
    fn single_flight_401_oauth_refresh_succeeds_once_and_403_never_loops() {
        let token_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let token_addr = token_listener.local_addr().unwrap();
        let refresh_calls = Arc::new(AtomicU32::new(0));
        let refresh_calls_srv = Arc::clone(&refresh_calls);
        let token_srv = thread::spawn(move || {
            let (mut stream, _) = token_listener.accept().unwrap();
            refresh_calls_srv.fetch_add(1, Ordering::SeqCst);
            let req = read_test_http_request(&mut stream);
            assert!(req.contains("application/x-www-form-urlencoded"));
            assert!(req.contains("refresh_token=rt_valid_1"));
            assert!(req.contains("client_secret=s%26x"));
            assert!(req.contains("resource=https%3A%2F%2Fexample.test"));
            let body =
                r#"{"access_token":"oat_fresh_2","refresh_token":"rt_valid_2","expires_in":3600}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(reply.as_bytes()).unwrap();
        });

        let mcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mcp_addr = mcp_listener.local_addr().unwrap();
        let mcp_srv = thread::spawn(move || {
            // Request 1: stale token -> 401
            let (mut s1, _) = mcp_listener.accept().unwrap();
            let r1 = read_test_http_request(&mut s1);
            assert!(
                r1.to_ascii_lowercase()
                    .contains("authorization: bearer oat_stale_1")
            );
            s1.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();

            // Request 2: refreshed token -> 200
            let (mut s2, _) = mcp_listener.accept().unwrap();
            let r2 = read_test_http_request(&mut s2);
            assert!(
                r2.to_ascii_lowercase()
                    .contains("authorization: bearer oat_fresh_2")
            );
            let body = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s2.write_all(reply.as_bytes()).unwrap();

            // Request 3: 403 Forbidden -> must NOT refresh!
            let (mut s3, _) = mcp_listener.accept().unwrap();
            let _ = read_test_http_request(&mut s3);
            s3.write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        });

        let auth = McpHttpAuth::oauth(McpOAuthCredential {
            access_token: "oat_stale_1".to_owned(),
            token_type: "Bearer".to_owned(),
            expires_at_unix_ms: None,
            refresh_token: Some("rt_valid_1".to_owned()),
            token_endpoint: Some(format!("http://{token_addr}/oauth/token")),
            client_id: Some("lico-client".to_owned()),
            client_secret: Some("s&x".into()),
            resource: Some("https://example.test".into()),
            scope: None,
            origin: None,
        })
        .unwrap();

        let mut persisted_token = None;
        let mut persist_cb = |updated: &McpOAuthCredential| -> Result<()> {
            persisted_token = Some(updated.access_token.clone());
            Ok(())
        };

        let resp = exchange_bytes_with_auth(
            &format!("http://{mcp_addr}/mcp"),
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            None,
            Some(&auth),
            Some(&mut persist_cb),
        )
        .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(persisted_token.as_deref(), Some("oat_fresh_2"));
        assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);

        // 403 must fail closed immediately with 0 additional refresh calls.
        let forbidden = exchange_bytes_with_auth(
            &format!("http://{mcp_addr}/mcp"),
            br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            None,
            Some(&auth),
            None,
        )
        .err()
        .expect("403 must fail closed");
        assert_eq!(forbidden.to_string(), "mcp_http_forbidden");
        assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);

        token_srv.join().unwrap();
        mcp_srv.join().unwrap();
    }

    #[test]
    fn concurrent_401_requests_deduplicate_oauth_refresh_to_single_flight() {
        let token_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let token_addr = token_listener.local_addr().unwrap();
        let mcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mcp_addr = mcp_listener.local_addr().unwrap();
        let refresh_calls = Arc::new(AtomicUsize::new(0));
        let refresh_calls_srv = Arc::clone(&refresh_calls);

        let token_srv = thread::spawn(move || {
            let (mut stream, _) = token_listener.accept().unwrap();
            let _ = read_test_http_request(&mut stream);
            refresh_calls_srv.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(60));
            let body =
                r#"{"access_token":"oat_sf_fresh","refresh_token":"rt_sf_2","expires_in":3600}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(reply.as_bytes()).unwrap();
        });

        let mcp_srv = thread::spawn(move || {
            // 2 initial 401s + 2 retried 200s = 4 connections total.
            for _ in 0..4 {
                let (mut stream, _) = mcp_listener.accept().unwrap();
                let req = read_test_http_request(&mut stream);
                if req.contains("Authorization: Bearer oat_sf_fresh")
                    || req.contains("authorization: Bearer oat_sf_fresh")
                {
                    let body = r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(reply.as_bytes()).unwrap();
                } else {
                    stream
                        .write_all(
                            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .unwrap();
                }
            }
        });

        let auth = McpHttpAuth::oauth(McpOAuthCredential {
            access_token: "oat_sf_stale_concurrent".to_owned(),
            token_type: "Bearer".to_owned(),
            expires_at_unix_ms: None,
            refresh_token: Some("rt_sf_1".to_owned()),
            token_endpoint: Some(format!("http://{token_addr}/oauth/token")),
            client_id: Some("lico-client".to_owned()),
            client_secret: Some("s&x".into()),
            resource: Some("https://example.test".into()),
            scope: None,
            origin: None,
        })
        .unwrap();

        let url = format!("http://{mcp_addr}/mcp");
        let a1 = auth.clone();
        let u1 = url.clone();
        let t1 = thread::spawn(move || {
            exchange_bytes_with_auth(
                &u1,
                br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                None,
                Some(&a1),
                None,
            )
        });
        let t2 = thread::spawn(move || {
            exchange_bytes_with_auth(
                &url,
                br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
                None,
                Some(&auth),
                None,
            )
        });

        assert_eq!(t1.join().unwrap().unwrap().status, 200);
        assert_eq!(t2.join().unwrap().unwrap().status, 200);
        assert_eq!(
            refresh_calls.load(Ordering::SeqCst),
            1,
            "concurrent 401s must refresh exactly once"
        );
        token_srv.join().unwrap();
        mcp_srv.join().unwrap();

        // Reload errors under the single-flight lock MUST propagate (never swallowed).
        let mcp_err_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mcp_err_addr = mcp_err_listener.local_addr().unwrap();
        let mcp_err_srv = thread::spawn(move || {
            let (mut stream, _) = mcp_err_listener.accept().unwrap();
            let _ = read_test_http_request(&mut stream);
            stream
                .write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
        });
        let reload_fail =
            || -> Result<Option<McpHttpAuth>> { Err(anyhow!("custody_reload_io_failed")) };
        let lock_dir = tempfile::tempdir().unwrap();
        let lock_file = lock_dir
            .path()
            .join("extension-custody")
            .join(".oauth-refresh.lock");
        let auth_err = McpHttpAuth::oauth(McpOAuthCredential {
            access_token: "oat_sf_reload_err".to_owned(),
            token_type: "Bearer".to_owned(),
            expires_at_unix_ms: None,
            refresh_token: Some("rt_sf_err".to_owned()),
            token_endpoint: Some(format!("http://{mcp_err_addr}/oauth/token")),
            client_id: None,
            client_secret: Some("s&x".into()),
            resource: Some("https://example.test".into()),
            scope: None,
            origin: None,
        })
        .unwrap();
        let err = exchange_bytes_with_auth_and_reloader(
            &format!("http://{mcp_err_addr}/mcp"),
            br#"{"jsonrpc":"2.0","id":9,"method":"tools/list"}"#,
            None,
            Some(&auth_err),
            None,
            Some(&reload_fail),
            Some(&lock_file),
        )
        .err()
        .expect("reload error must propagate");
        assert_eq!(err.to_string(), "custody_reload_io_failed");
        assert!(
            lock_file.is_file(),
            "cross-process lockfile must be created"
        );
        mcp_err_srv.join().unwrap();
    }
}
