//! `Lico` ↔ `Meshrix` account-bound plugin (`A4`) with single authoritative
//! `Pactium` plan-tree ledger verification.
//!
//! Architectural invariants:
//! - Stores the user's `Meshrix` gateway origin and scoped account credential
//!   strictly in owner-only `0600` local custody at
//!   `<data_home>/client-state/plugins/meshrix.json` (never emitted back in
//!   status or plan responses).
//! - Queries ONLY the `1..N` plans and tasks exposed by `Meshrix` under that
//!   account's cloud-configured authorization (`Meshrix` is the sole permission
//!   & plan authority).
//! - Verifies plan-tree heads, Merkle roots, and signed receipts directly via
//!   `cordinary::pactium` against `Meshrix`'s SINGLE authoritative `Pactium`
//!   ledger — NEVER creating or forking a second plan-tree `Pactium` ledger
//!   inside `Lico` or `BadTower`.

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use cordinary::pactium::{
    ENVELOPE_DOMAIN_LEDGER_HEAD, PactiumQuorumMode, PactiumTrustedSigner,
    compute_rfc6962_merkle_root, rfc6962_leaf_hash_value, verify_pactium_flat_envelope,
    verify_pactium_flat_receipt,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;

const PLUGINS_SUBDIR: &str = "client-state/plugins";
const MESHRIX_PLUGIN_FILE: &str = "meshrix.json";
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeshrixTrustedSignerConfig {
    pub key_id: String,
    #[serde(default)]
    pub roles: Vec<String>,
    pub public_key_b64: String,
    #[serde(default)]
    pub valid_from: Option<String>,
    #[serde(default)]
    pub valid_to: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifiedPlanHead {
    seq: u64,
    root: String,
    verified_at_unix_ms: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedMeshrixBinding {
    origin: String,
    bearer_token: String,
    #[serde(default)]
    account_label: Option<String>,
    #[serde(default)]
    trusted_signers: Vec<MeshrixTrustedSignerConfig>,
    #[serde(default)]
    verified_plan_heads: BTreeMap<String, VerifiedPlanHead>,
    bound_at_unix_ms: u64,
    updated_at_unix_ms: u64,
}

pub fn meshrix_binding_path(data_home: &Path) -> PathBuf {
    data_home.join(PLUGINS_SUBDIR).join(MESHRIX_PLUGIN_FILE)
}

fn data_home() -> Result<PathBuf> {
    lico_foundation::platform::paths::portable_data_dir()
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    {
        lico_foundation::platform::file_security::harden_private_path(dir)?;
    }
    Ok(())
}

fn write_private_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(value)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("meshrix.json");
    let tmp = path.with_file_name(format!(
        "{name}.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    fs::write(&tmp, &bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        lico_foundation::platform::file_security::harden_private_path(&tmp)?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn normalize_origin(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    ensure!(!trimmed.is_empty(), "meshrix_origin_required");
    let parsed = Url::parse(trimmed).map_err(|_| anyhow!("meshrix_origin_invalid"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("meshrix_origin_invalid"))?;
    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1");
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback => {}
        _ => bail!("meshrix_origin_https_required"),
    }
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "meshrix_origin_credentials_forbidden"
    );
    Ok(trimmed.to_owned())
}

fn load_binding(data_home: &Path) -> Result<Option<PersistedMeshrixBinding>> {
    let path = meshrix_binding_path(data_home);
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read(&path).context("meshrix_binding_read_failed")?;
    let binding: PersistedMeshrixBinding =
        serde_json::from_slice(&raw).context("meshrix_binding_corrupt")?;
    Ok(Some(binding))
}

fn require_binding(data_home: &Path) -> Result<PersistedMeshrixBinding> {
    load_binding(data_home)?.ok_or_else(|| anyhow!("meshrix_plugin_not_bound"))
}

fn http_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(HTTP_TIMEOUT)
        .timeout_read(HTTP_TIMEOUT)
        .timeout_write(HTTP_TIMEOUT)
        .build()
}

fn send_json_with_fallback(
    origin: &str,
    bearer_token: &str,
    method: &str,
    candidate_paths: &[String],
    body: Option<&Value>,
) -> Result<Value> {
    let agent = http_agent();
    let mut last_err = None;
    for path in candidate_paths {
        let url = format!("{origin}{path}");
        let req = agent
            .request(method, &url)
            .set("Authorization", &format!("Bearer {bearer_token}"))
            .set("Accept", "application/json");
        let resp = match body {
            Some(payload) => req
                .set("Content-Type", "application/json")
                .send_json(payload),
            None => req.call(),
        };
        match resp {
            Ok(resp) => {
                let parsed: Value = resp
                    .into_json()
                    .map_err(|_| anyhow!("meshrix_response_invalid_json"))?;
                return Ok(parsed);
            }
            Err(ureq::Error::Status(404, _)) => {
                last_err = Some(anyhow!("meshrix_endpoint_not_found"));
                continue;
            }
            Err(ureq::Error::Status(401 | 403, _)) => {
                bail!("meshrix_authorization_denied");
            }
            Err(ureq::Error::Status(code, _)) => {
                bail!("meshrix_gateway_http_error: {code}");
            }
            Err(_) => {
                bail!("meshrix_gateway_unreachable");
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("meshrix_gateway_unreachable")))
}

fn fetch_json_with_fallback(
    binding: &PersistedMeshrixBinding,
    candidate_paths: &[String],
) -> Result<Value> {
    send_json_with_fallback(
        &binding.origin,
        &binding.bearer_token,
        "GET",
        candidate_paths,
        None,
    )
}

fn parse_trusted_signers_array(arr: &[Value]) -> Result<Vec<MeshrixTrustedSignerConfig>> {
    arr.iter()
        .map(|v| serde_json::from_value(v.clone()).context("meshrix_trusted_signer_invalid"))
        .collect::<Result<Vec<_>>>()
}

fn extract_discovered_trusted_signers(body: &Value) -> Result<Vec<MeshrixTrustedSignerConfig>> {
    let candidate = body
        .get("trustedSigners")
        .or_else(|| body.get("pactiumTrustedSigners"))
        .or_else(|| body.get("signers"))
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty());
    let arr = match candidate {
        Some(arr) => arr,
        None => body
            .get("plans")
            .or_else(|| body.get("items"))
            .and_then(Value::as_array)
            .and_then(|plans| {
                plans.iter().find_map(|p| {
                    p.get("trustedSigners")
                        .or_else(|| p.get("pactiumTrustedSigners"))
                        .and_then(Value::as_array)
                        .filter(|arr| !arr.is_empty())
                })
            })
            .ok_or_else(|| anyhow!("meshrix_trusted_signers_discovery_empty"))?,
    };
    let signers = parse_trusted_signers_array(arr)?;
    ensure!(
        !signers.is_empty(),
        "meshrix_trusted_signers_discovery_empty"
    );
    for signer in &signers {
        ensure!(
            !signer.key_id.trim().is_empty() && !signer.public_key_b64.trim().is_empty(),
            "meshrix_trusted_signer_invalid"
        );
        BASE64
            .decode(&signer.public_key_b64)
            .context("meshrix_trusted_signer_pubkey_invalid")?;
    }
    Ok(signers)
}

fn validate_plan_id(raw: &str) -> Result<String> {
    let plan_id = raw.trim();
    ensure!(!plan_id.is_empty(), "meshrix_plan_id_required");
    ensure!(
        plan_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.')),
        "meshrix_plan_id_invalid"
    );
    Ok(plan_id.to_owned())
}

fn normalize_task_status(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => "open".to_owned(),
        "done" | "complete" | "completed" => "completed".to_owned(),
        "open" | "todo" | "ready" | "pending" => "open".to_owned(),
        other => other.to_owned(),
    }
}

/// Parse a flat shorthand task string into a canonical task object:
/// - `"t1[completed]=任务标题"` -> `{"id":"t1","title":"任务标题","status":"completed"}`
/// - `"t1=任务标题"` -> `{"id":"t1","title":"任务标题","status":"open"}`
/// - `"任务标题"` -> `{"id":"t-<short>","title":"任务标题","status":"open"}`
pub fn parse_task_shorthand(raw: &str) -> Result<Value> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "meshrix_task_empty");
    if let Some((lhs, rhs)) = trimmed.split_once('=') {
        let lhs = lhs.trim();
        let title = rhs.trim();
        ensure!(!title.is_empty(), "meshrix_task_title_required");
        let (id, status) = if let Some((id_part, rest)) = lhs.split_once('[')
            && let Some(status_part) = rest.strip_suffix(']')
        {
            (id_part.trim(), normalize_task_status(status_part))
        } else {
            (lhs, "open".to_owned())
        };
        ensure!(!id.is_empty(), "meshrix_task_id_required");
        ensure!(
            id.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.')),
            "meshrix_task_id_invalid"
        );
        return Ok(json!({
            "id": id,
            "title": title,
            "status": status,
        }));
    }
    let short = &uuid::Uuid::new_v4().simple().to_string()[..8];
    Ok(json!({
        "id": format!("t-{short}"),
        "title": trimmed,
        "status": "open",
    }))
}

fn parse_task_value(val: &Value) -> Result<Value> {
    match val {
        Value::String(s) => parse_task_shorthand(s),
        Value::Object(map) => {
            let id = map
                .get("id")
                .or_else(|| map.get("taskId"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("meshrix_task_id_required"))?;
            ensure!(
                id.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.')),
                "meshrix_task_id_invalid"
            );
            let title = map
                .get("title")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("meshrix_task_title_required"))?;
            let status = map
                .get("status")
                .and_then(Value::as_str)
                .map(normalize_task_status)
                .unwrap_or_else(|| "open".to_owned());
            let mut out = map.clone();
            out.insert("id".to_owned(), json!(id));
            out.insert("title".to_owned(), json!(title));
            out.insert("status".to_owned(), json!(status));
            Ok(Value::Object(out))
        }
        _ => bail!("meshrix_task_invalid"),
    }
}

fn parse_tasks_from_value(val: &Value) -> Result<Vec<Value>> {
    match val {
        Value::Array(arr) => arr.iter().map(parse_task_value).collect(),
        Value::String(s) => Ok(vec![parse_task_shorthand(s)?]),
        Value::Object(_) => Ok(vec![parse_task_value(val)?]),
        _ => bail!("meshrix_tasks_invalid"),
    }
}

/// Verify a `Meshrix` plan-tree `Pactium` proof payload directly against
/// `Meshrix`'s single authoritative `Pactium` ledger using `cordinary::pactium`.
/// Never creates or mutates a local plan ledger.
pub fn verify_meshrix_plan_proof(
    plan_payload: &Value,
    trusted_signers: &[MeshrixTrustedSignerConfig],
) -> Result<Value> {
    let plan_id = plan_payload
        .get("planId")
        .or_else(|| plan_payload.pointer("/plan/planId"))
        .and_then(Value::as_str);
    verify_meshrix_plan_proof_strict(plan_payload, trusted_signers, plan_id, None, false)
}

/// Fail-closed `Meshrix` plan-tree `Pactium` proof verification (`P0-4`):
/// - Pins `ENVELOPE_DOMAIN_LEDGER_HEAD` (`"pactium.v1.ledger-head"`).
/// - Requires non-empty `trusted_signers` and a valid signed `envelope` (or `receipt`)
///   unless `allow_unverified_tofu` is explicitly requested.
/// - Recomputes RFC 6962 leaf hashes directly from `payload["tasks"]` and checks
///   exact equality with `leafHashes` and `pactiumHead.root`.
/// - Binds `envelope.planId`, `envelope.root`, `envelope.seq`, and optional
///   `taskCount`/`treeSize` to the verified head and requested `plan_id`.
/// - Enforces monotonic `seq >= last_verified_seq` and same-`seq` root immutability.
pub fn verify_meshrix_plan_proof_strict(
    plan_payload: &Value,
    trusted_signers: &[MeshrixTrustedSignerConfig],
    expected_plan_id: Option<&str>,
    previous_verified: Option<(u64, Option<&str>)>,
    allow_unverified_tofu: bool,
) -> Result<Value> {
    let signers: Vec<PactiumTrustedSigner> = trusted_signers
        .iter()
        .map(|s| -> Result<PactiumTrustedSigner> {
            let pubkey_raw = BASE64
                .decode(&s.public_key_b64)
                .context("meshrix_trusted_signer_pubkey_invalid")?;
            Ok(PactiumTrustedSigner {
                key_id: s.key_id.clone(),
                roles: s.roles.clone(),
                pubkey_raw,
                valid_from: s.valid_from.clone(),
                valid_to: s.valid_to.clone(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let now_iso = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());

    if let Some(expected_pid) = expected_plan_id
        && let Some(payload_pid) = plan_payload
            .get("planId")
            .or_else(|| plan_payload.pointer("/plan/planId"))
            .and_then(Value::as_str)
    {
        ensure!(
            payload_pid == expected_pid,
            "meshrix_pactium_plan_id_mismatch"
        );
    }

    let head = plan_payload
        .get("pactiumHead")
        .or_else(|| plan_payload.get("head"))
        .or_else(|| plan_payload.pointer("/plan/pactiumHead"))
        .or_else(|| plan_payload.pointer("/plan/head"))
        .ok_or_else(|| anyhow!("meshrix_pactium_head_missing"))?;

    let head_root = head
        .get("root")
        .or_else(|| head.get("treeRoot"))
        .or_else(|| head.get("stateRoot"))
        .and_then(Value::as_str)
        .or_else(|| plan_payload.get("headRoot").and_then(Value::as_str))
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("meshrix_pactium_head_root_missing"))?;

    let head_seq = head
        .get("seq")
        .or_else(|| head.get("sequence"))
        .and_then(Value::as_u64)
        .or_else(|| plan_payload.get("headSeq").and_then(Value::as_u64))
        .ok_or_else(|| anyhow!("meshrix_pactium_head_seq_missing"))?;

    // 1. Recompute RFC 6962 leaf hashes directly over the returned `tasks` array
    //    so a compromised relay cannot pair an authentic root with forged tasks.
    let tasks = plan_payload
        .get("tasks")
        .or_else(|| plan_payload.pointer("/plan/tasks"))
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("meshrix_pactium_tasks_missing"))?;
    let mut computed_leaf_hashes = Vec::with_capacity(tasks.len());
    for task in tasks {
        let leaf = rfc6962_leaf_hash_value(task)
            .map_err(|e| anyhow!("meshrix_pactium_task_hash_failed: {e}"))?;
        computed_leaf_hashes.push(leaf);
    }
    if let Some(leaves) = head
        .get("leafHashes")
        .or_else(|| plan_payload.get("leafHashes"))
        .and_then(Value::as_array)
    {
        let leaf_strings: Vec<String> = leaves
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        ensure!(
            leaf_strings.len() == leaves.len(),
            "meshrix_pactium_leaf_hashes_invalid"
        );
        ensure!(
            leaf_strings == computed_leaf_hashes,
            "meshrix_pactium_task_leaf_mismatch"
        );
    }
    let computed_root = compute_rfc6962_merkle_root(&computed_leaf_hashes)
        .map_err(|e| anyhow!("meshrix_pactium_merkle_failed: {e}"))?;
    ensure!(computed_root == head_root, "meshrix_pactium_root_mismatch");
    let merkle_verified = true;

    // 2. Enforce rollback and equivocation protection against last verified head.
    if let Some((prev_seq, prev_root_opt)) = previous_verified {
        ensure!(head_seq >= prev_seq, "meshrix_pactium_rollback_detected");
        if head_seq == prev_seq
            && let Some(prev_root) = prev_root_opt.filter(|r| !r.is_empty())
        {
            ensure!(
                head_root == prev_root,
                "meshrix_pactium_equivocation_detected"
            );
        }
    }

    // 3. Cryptographic authority verification (fail-closed when signers empty or
    //    envelope stripped).
    let mut receipt_verified = false;
    let mut envelope_verified = false;

    if signers.is_empty() {
        ensure!(allow_unverified_tofu, "meshrix_trusted_signers_required");
    } else {
        let receipt_opt = plan_payload
            .get("pactiumReceipt")
            .or_else(|| head.get("receipt"))
            .filter(|v| v.is_object());
        let envelope_opt = plan_payload
            .get("pactiumEnvelope")
            .or_else(|| head.get("envelope"))
            .filter(|v| v.is_object());

        ensure!(envelope_opt.is_some(), "meshrix_pactium_envelope_required");

        if let Some(receipt) = receipt_opt {
            verify_pactium_flat_receipt(receipt, &signers, &PactiumQuorumMode::Single, &now_iso)
                .map_err(|e| anyhow!("meshrix_pactium_receipt_invalid: {e}"))?;
            receipt_verified = true;
        }

        if let Some(envelope) = envelope_opt {
            ensure!(
                envelope.get("domain").and_then(Value::as_str) == Some(ENVELOPE_DOMAIN_LEDGER_HEAD),
                "meshrix_pactium_envelope_domain_mismatch"
            );
            verify_pactium_flat_envelope(
                envelope,
                ENVELOPE_DOMAIN_LEDGER_HEAD,
                &signers,
                &PactiumQuorumMode::Single,
                Some(&now_iso),
            )
            .map_err(|e| anyhow!("meshrix_pactium_envelope_invalid: {e}"))?;

            if let Some(expected_pid) = expected_plan_id {
                ensure!(
                    envelope.get("planId").and_then(Value::as_str) == Some(expected_pid),
                    "meshrix_pactium_envelope_plan_id_mismatch"
                );
            }
            let env_root = envelope
                .get("root")
                .or_else(|| envelope.get("stateRoot"))
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("meshrix_pactium_envelope_root_missing"))?;
            ensure!(
                env_root == head_root,
                "meshrix_pactium_envelope_root_mismatch"
            );
            let env_seq = envelope
                .get("seq")
                .or_else(|| envelope.get("sequence"))
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("meshrix_pactium_envelope_seq_missing"))?;
            ensure!(env_seq == head_seq, "meshrix_pactium_envelope_seq_mismatch");
            if let Some(env_count) = envelope
                .get("treeSize")
                .or_else(|| envelope.get("taskCount"))
                .and_then(Value::as_u64)
            {
                ensure!(
                    env_count == computed_leaf_hashes.len() as u64,
                    "meshrix_pactium_envelope_count_mismatch"
                );
            }
            envelope_verified = true;
        }
    }

    let verified = merkle_verified && (envelope_verified || receipt_verified);

    Ok(json!({
        "singleAuthoritativeLedger": "meshrix",
        "headRoot": head_root,
        "headSeq": head_seq,
        "verified": verified,
        "receiptVerified": receipt_verified,
        "envelopeVerified": envelope_verified,
        "merkleVerified": merkle_verified,
        "trustedSignerCount": signers.len(),
    }))
}

/// Bind this Lico client to one user-owned `Meshrix` account gateway origin.
pub fn bind(input: &Value) -> Result<Value> {
    bind_in(&data_home()?, input)
}

pub fn bind_in(data_home: &Path, input: &Value) -> Result<Value> {
    let origin = normalize_origin(
        input
            .get("origin")
            .or_else(|| input.get("gatewayOrigin"))
            .and_then(Value::as_str)
            .unwrap_or(""),
    )?;
    let bearer_token = input
        .get("bearerToken")
        .or_else(|| input.get("token"))
        .or_else(|| input.get("apiKey"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("meshrix_credential_required"))?
        .to_owned();
    let account_label = input
        .get("accountLabel")
        .or_else(|| input.get("label"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut trusted_signers: Vec<MeshrixTrustedSignerConfig> = match input.get("trustedSigners") {
        Some(Value::Array(arr)) => parse_trusted_signers_array(arr)?,
        _ => Vec::new(),
    };
    let discover_signers = input
        .get("discoverSigners")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if trusted_signers.is_empty() && discover_signers {
        let body = if let Some(snapshot) = input.get("offlinePlansSnapshot") {
            snapshot.clone()
        } else {
            send_json_with_fallback(
                &origin,
                &bearer_token,
                "GET",
                &["/api/plans".to_owned(), "/api/v1/plans".to_owned()],
                None,
            )?
        };
        trusted_signers = extract_discovered_trusted_signers(&body)?;
    }
    let now = now_unix_ms();
    let existing = load_binding(data_home)?;
    let bound_at_unix_ms = existing
        .as_ref()
        .map(|existing| existing.bound_at_unix_ms)
        .unwrap_or(now);
    let verified_plan_heads = existing
        .filter(|prev| prev.origin == origin)
        .map(|prev| prev.verified_plan_heads)
        .unwrap_or_default();
    let record = PersistedMeshrixBinding {
        origin: origin.clone(),
        bearer_token,
        account_label: account_label.clone(),
        trusted_signers: trusted_signers.clone(),
        verified_plan_heads,
        bound_at_unix_ms,
        updated_at_unix_ms: now,
    };
    write_private_json(&meshrix_binding_path(data_home), &record)?;
    Ok(json!({
        "ok": true,
        "bound": true,
        "origin": origin,
        "accountLabel": account_label,
        "credentialStored": true,
        "trustedSignerCount": trusted_signers.len(),
        "boundAtUnixMs": bound_at_unix_ms,
        "updatedAtUnixMs": now,
    }))
}

/// Inspect current `Meshrix` plugin binding status without exposing credentials.
pub fn status() -> Result<Value> {
    status_in(&data_home()?)
}

pub fn status_in(data_home: &Path) -> Result<Value> {
    let Some(binding) = load_binding(data_home)? else {
        return Ok(json!({
            "ok": true,
            "bound": false,
            "origin": Value::Null,
            "accountLabel": Value::Null,
            "credentialStored": false,
            "trustedSignerCount": 0,
        }));
    };
    Ok(json!({
        "ok": true,
        "bound": true,
        "origin": binding.origin,
        "accountLabel": binding.account_label,
        "credentialStored": !binding.bearer_token.is_empty(),
        "trustedSignerCount": binding.trusted_signers.len(),
        "boundAtUnixMs": binding.bound_at_unix_ms,
        "updatedAtUnixMs": binding.updated_at_unix_ms,
    }))
}

/// Remove local `Meshrix` account credential custody.
pub fn unbind() -> Result<Value> {
    unbind_in(&data_home()?)
}

pub fn unbind_in(data_home: &Path) -> Result<Value> {
    let path = meshrix_binding_path(data_home);
    let removed = if path.is_file() {
        fs::remove_file(&path)?;
        true
    } else {
        false
    };
    Ok(json!({
        "ok": true,
        "bound": false,
        "removed": removed,
    }))
}

/// List ONLY the `1..N` plans authorized for the bound `Meshrix` account.
pub fn list_plans(input: &Value) -> Result<Value> {
    list_plans_in(&data_home()?, input)
}

pub fn list_plans_in(data_home: &Path, input: &Value) -> Result<Value> {
    let binding = require_binding(data_home)?;
    let body = if let Some(snapshot) = input.get("offlinePlansSnapshot") {
        snapshot.clone()
    } else {
        fetch_json_with_fallback(
            &binding,
            &["/api/plans".to_owned(), "/api/v1/plans".to_owned()],
        )?
    };
    let plans = body
        .get("plans")
        .or_else(|| body.get("items"))
        .and_then(Value::as_array)
        .cloned()
        .or_else(|| body.as_array().cloned())
        .unwrap_or_default();
    Ok(json!({
        "ok": true,
        "origin": binding.origin,
        "accountLabel": binding.account_label,
        "singleAuthoritativeLedger": "meshrix",
        "count": plans.len(),
        "plans": plans,
    }))
}

/// Fetch one authorized `Meshrix` plan + tasks and verify its `Pactium` plan
/// head/receipt directly via `cordinary::pactium` against `Meshrix`'s single
/// authoritative ledger.
pub fn get_plan(input: &Value) -> Result<Value> {
    get_plan_in(&data_home()?, input)
}

fn verify_and_persist_plan_response(
    data_home: &Path,
    mut binding: PersistedMeshrixBinding,
    plan_id: &str,
    payload: Value,
    expected_prev_seq: Option<u64>,
    expected_prev_root: Option<&str>,
    allow_unverified_tofu: bool,
) -> Result<Value> {
    let stored_prev = binding
        .verified_plan_heads
        .get(plan_id)
        .map(|h| (h.seq, Some(h.root.as_str())));
    let caller_prev = expected_prev_seq.map(|seq| (seq, expected_prev_root));
    let previous_verified = match (stored_prev, caller_prev) {
        (Some(a), Some(b)) => {
            if b.0 > a.0 {
                Some(b)
            } else {
                Some(a)
            }
        }
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let verification = verify_meshrix_plan_proof_strict(
        &payload,
        &binding.trusted_signers,
        Some(plan_id),
        previous_verified,
        allow_unverified_tofu,
    )?;
    if !allow_unverified_tofu {
        ensure!(
            verification["verified"].as_bool() == Some(true),
            "meshrix_pactium_verification_failed"
        );
    }
    if verification["verified"].as_bool() == Some(true)
        && let (Some(head_root), Some(head_seq)) = (
            verification["headRoot"].as_str(),
            verification["headSeq"].as_u64(),
        )
    {
        let should_update = binding
            .verified_plan_heads
            .get(plan_id)
            .is_none_or(|prev| head_seq > prev.seq || prev.root != head_root);
        if should_update {
            binding.verified_plan_heads.insert(
                plan_id.to_owned(),
                VerifiedPlanHead {
                    seq: head_seq,
                    root: head_root.to_owned(),
                    verified_at_unix_ms: now_unix_ms(),
                },
            );
            binding.updated_at_unix_ms = now_unix_ms();
            write_private_json(&meshrix_binding_path(data_home), &binding)
                .context("meshrix_verified_head_persist_failed")?;
        }
    }

    let plan_title = payload
        .get("title")
        .or_else(|| payload.pointer("/plan/title"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let tasks = payload
        .get("tasks")
        .or_else(|| payload.pointer("/plan/tasks"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    Ok(json!({
        "ok": true,
        "origin": binding.origin,
        "planId": plan_id,
        "title": plan_title,
        "tasks": tasks,
        "plan": payload.get("plan").cloned().unwrap_or(payload),
        "pactiumVerification": verification,
    }))
}

pub fn get_plan_in(data_home: &Path, input: &Value) -> Result<Value> {
    let binding = require_binding(data_home)?;
    let plan_id = validate_plan_id(input.get("planId").and_then(Value::as_str).unwrap_or(""))?;
    let allow_unverified_tofu = input
        .get("allowUnverifiedTofu")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let payload = if let Some(snapshot) = input.get("offlinePlanSnapshot") {
        snapshot.clone()
    } else {
        fetch_json_with_fallback(
            &binding,
            &[
                format!("/api/plans/{plan_id}"),
                format!("/api/v1/plans/{plan_id}"),
            ],
        )?
    };

    verify_and_persist_plan_response(
        data_home,
        binding,
        &plan_id,
        payload,
        input.get("expectedPrevSeq").and_then(Value::as_u64),
        input.get("expectedPrevRoot").and_then(Value::as_str),
        allow_unverified_tofu,
    )
}

/// Create or replace an authorized long-term plan via `POST /api/plans`,
/// verifying the returned `Pactium` ledger head before persisting it.
pub fn upsert_plan(input: &Value) -> Result<Value> {
    upsert_plan_in(&data_home()?, input)
}

pub fn upsert_plan_in(data_home: &Path, input: &Value) -> Result<Value> {
    let binding = require_binding(data_home)?;
    let plan_id = validate_plan_id(input.get("planId").and_then(Value::as_str).unwrap_or(""))?;
    let mut body = serde_json::Map::new();
    body.insert("planId".to_owned(), json!(plan_id));
    if let Some(title) = input
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        body.insert("title".to_owned(), json!(title));
    }
    if let Some(desc) = input
        .get("description")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        body.insert("description".to_owned(), json!(desc));
    }
    if let Some(status) = input
        .get("status")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        body.insert("status".to_owned(), json!(status));
    }
    if let Some(tasks_val) = input.get("tasks") {
        let tasks = parse_tasks_from_value(tasks_val)?;
        body.insert("tasks".to_owned(), Value::Array(tasks));
    }

    let payload = if let Some(snapshot) = input.get("offlinePlanSnapshot") {
        snapshot.clone()
    } else {
        send_json_with_fallback(
            &binding.origin,
            &binding.bearer_token,
            "POST",
            &["/api/plans".to_owned(), "/api/v1/plans".to_owned()],
            Some(&Value::Object(body)),
        )?
    };
    verify_and_persist_plan_response(data_home, binding, &plan_id, payload, None, None, false)
}

/// Patch an authorized long-term plan via `PATCH /api/plans/{plan_id}`,
/// verifying the returned `Pactium` ledger head before persisting it.
pub fn patch_plan(input: &Value) -> Result<Value> {
    patch_plan_in(&data_home()?, input)
}

pub fn patch_plan_in(data_home: &Path, input: &Value) -> Result<Value> {
    let binding = require_binding(data_home)?;
    let plan_id = validate_plan_id(input.get("planId").and_then(Value::as_str).unwrap_or(""))?;
    let mut body = serde_json::Map::new();
    if let Some(title) = input
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        body.insert("title".to_owned(), json!(title));
    }
    if let Some(desc) = input
        .get("description")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        body.insert("description".to_owned(), json!(desc));
    }
    if let Some(status) = input
        .get("status")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        body.insert("status".to_owned(), json!(status));
    }
    if let Some(tasks_val) = input.get("tasks") {
        body.insert(
            "tasks".to_owned(),
            Value::Array(parse_tasks_from_value(tasks_val)?),
        );
    }
    if let Some(add_val) = input.get("addTasks").or_else(|| input.get("addTask")) {
        body.insert(
            "addTasks".to_owned(),
            Value::Array(parse_tasks_from_value(add_val)?),
        );
    }
    if let Some(complete_val) = input
        .get("completeTasks")
        .or_else(|| input.get("completeTask"))
    {
        let ids: Vec<Value> = match complete_val {
            Value::Array(arr) => arr
                .iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(|s| json!(s))
                .collect(),
            Value::String(s) if !s.trim().is_empty() => vec![json!(s.trim())],
            _ => bail!("meshrix_complete_tasks_invalid"),
        };
        body.insert("completeTasks".to_owned(), Value::Array(ids));
    }

    let payload = if let Some(snapshot) = input.get("offlinePlanSnapshot") {
        snapshot.clone()
    } else {
        send_json_with_fallback(
            &binding.origin,
            &binding.bearer_token,
            "PATCH",
            &[
                format!("/api/plans/{plan_id}"),
                format!("/api/v1/plans/{plan_id}"),
            ],
            Some(&Value::Object(body)),
        )?
    };
    verify_and_persist_plan_response(data_home, binding, &plan_id, payload, None, None, false)
}

/// Update one task's status after fetching and verifying the current plan head
/// via `get_plan_in`, then patch via `PATCH /api/plans/{plan_id}` and verify
/// the returned `Pactium` ledger head before persisting it.
pub fn set_task_status(input: &Value) -> Result<Value> {
    set_task_status_in(&data_home()?, input)
}

pub fn set_task_status_in(data_home: &Path, input: &Value) -> Result<Value> {
    let plan_id = validate_plan_id(input.get("planId").and_then(Value::as_str).unwrap_or(""))?;
    let task_id = input
        .get("taskId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("meshrix_task_id_required"))?;
    let new_status = normalize_task_status(
        input
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("meshrix_task_status_required"))?,
    );

    let current = get_plan_in(data_home, &json!({ "planId": plan_id }))?;
    let mut tasks = current["tasks"]
        .as_array()
        .cloned()
        .ok_or_else(|| anyhow!("meshrix_pactium_tasks_missing"))?;
    let mut matched = false;
    for task in &mut tasks {
        let id = task
            .get("id")
            .or_else(|| task.get("taskId"))
            .and_then(Value::as_str);
        if id == Some(task_id)
            && let Some(obj) = task.as_object_mut()
        {
            obj.insert("status".to_owned(), json!(new_status));
            matched = true;
        }
    }
    ensure!(matched, "meshrix_task_not_found");

    let binding = require_binding(data_home)?;
    let patch_body = json!({ "tasks": tasks });
    let payload = if let Some(snapshot) = input.get("offlinePlanSnapshot") {
        snapshot.clone()
    } else {
        send_json_with_fallback(
            &binding.origin,
            &binding.bearer_token,
            "PATCH",
            &[
                format!("/api/plans/{plan_id}"),
                format!("/api/v1/plans/{plan_id}"),
            ],
            Some(&patch_body),
        )?
    };
    verify_and_persist_plan_response(data_home, binding, &plan_id, payload, None, None, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cordinary::pactium::{
        PACTIUM_CRYPTO_SUITE, envelope_signing_input, rfc6962_leaf_hash_value,
    };
    use cordinary::provider::{PqSignatureProvider, RustCryptoProvider};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn bind_status_unbind_enforces_owner_only_custody_and_never_leaks_token() {
        let tmp = tempfile::tempdir().unwrap();
        let bound = bind_in(
            tmp.path(),
            &json!({
                "origin": "https://gateway.meshrix.io/",
                "bearerToken": "secret-meshrix-token-do-not-leak",
                "accountLabel": "work-account",
            }),
        )
        .unwrap();
        assert_eq!(bound["bound"], true);
        assert_eq!(bound["origin"], "https://gateway.meshrix.io");
        assert!(!bound.to_string().contains("secret-meshrix-token"));

        let st = status_in(tmp.path()).unwrap();
        assert_eq!(st["bound"], true);
        assert_eq!(st["credentialStored"], true);
        assert!(!st.to_string().contains("secret-meshrix-token"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(meshrix_binding_path(tmp.path()))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let unbound = unbind_in(tmp.path()).unwrap();
        assert_eq!(unbound["removed"], true);
        assert_eq!(status_in(tmp.path()).unwrap()["bound"], false);
    }

    #[test]
    fn rejects_non_loopback_http_origin() {
        let tmp = tempfile::tempdir().unwrap();
        let err = bind_in(
            tmp.path(),
            &json!({
                "origin": "http://example.com",
                "bearerToken": "tok",
            }),
        )
        .unwrap_err();
        assert!(err.to_string().contains("meshrix_origin_https_required"));
    }

    #[test]
    fn verifies_single_authoritative_meshrix_pactium_plan_head_and_rejects_tamper() {
        let tmp = tempfile::tempdir().unwrap();
        let seed = [0x42_u8; 32];
        let pk = RustCryptoProvider.ml_dsa_87_public(&seed);
        let pk_b64 = BASE64.encode(&pk);

        let task1 = json!({"id": "t1", "title": "Fix P0", "status": "done"});
        let task2 = json!({"id": "t2", "title": "Wire A4", "status": "ready"});
        let leaf1 = rfc6962_leaf_hash_value(&task1).unwrap();
        let leaf2 = rfc6962_leaf_hash_value(&task2).unwrap();
        let root = compute_rfc6962_merkle_root(&[leaf1.clone(), leaf2.clone()]).unwrap();

        let domain = ENVELOPE_DOMAIN_LEDGER_HEAD;
        let core = json!({
            "v": 1,
            "cryptoSuite": PACTIUM_CRYPTO_SUITE,
            "domain": domain,
            "planId": "plan-alpha",
            "seq": 7,
            "root": root,
            "taskCount": 2,
        });
        let signing_input = envelope_signing_input(domain, &core).unwrap();
        let sig = RustCryptoProvider.ml_dsa_87_sign(&seed, &signing_input);
        let mut envelope = core.clone();
        envelope["signatures"] = json!([{
            "keyId": "meshrix-authority-1",
            "alg": "ml-dsa-87",
            "sig": BASE64.encode(&sig),
        }]);

        let response_body = json!({
            "planId": "plan-alpha",
            "title": "Track 2 Plan",
            "tasks": [task1, task2],
            "pactiumHead": {
                "seq": 7,
                "root": root,
                "leafHashes": [leaf1, leaf2],
                "envelope": envelope,
            }
        })
        .to_string();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body_clone = response_body.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_buf = [0_u8; 2048];
            let n = stream.read(&mut req_buf).unwrap();
            let req = String::from_utf8_lossy(&req_buf[..n]);
            assert!(req.contains("Authorization: Bearer scoped-tok-123"));
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_clone.len(),
                body_clone
            );
            stream.write_all(reply.as_bytes()).unwrap();
        });

        bind_in(
            tmp.path(),
            &json!({
                "origin": format!("http://{addr}"),
                "bearerToken": "scoped-tok-123",
                "trustedSigners": [{
                    "keyId": "meshrix-authority-1",
                    "alg": "ml-dsa-87",
                    "publicKeyB64": pk_b64,
                }]
            }),
        )
        .unwrap();

        let plan = get_plan_in(tmp.path(), &json!({ "planId": "plan-alpha" })).unwrap();
        server.join().unwrap();

        assert_eq!(plan["ok"], true);
        assert_eq!(plan["title"], "Track 2 Plan");
        assert_eq!(plan["pactiumVerification"]["verified"], true);
        assert_eq!(plan["pactiumVerification"]["envelopeVerified"], true);
        assert_eq!(plan["pactiumVerification"]["merkleVerified"], true);
        assert_eq!(
            plan["pactiumVerification"]["singleAuthoritativeLedger"],
            "meshrix"
        );

        // Tampered root must fail closed!
        let mut tampered: Value = serde_json::from_str(&response_body).unwrap();
        tampered["pactiumHead"]["root"] =
            json!("sha256:0000000000000000000000000000000000000000000000000000000000000000");
        let err = get_plan_in(
            tmp.path(),
            &json!({
                "planId": "plan-alpha",
                "offlinePlanSnapshot": tampered,
            }),
        )
        .unwrap_err();
        assert!(err.to_string().contains("meshrix_pactium_root_mismatch"));

        // Tampered task body with original leafHashes must fail closed!
        let mut forged_task: Value = serde_json::from_str(&response_body).unwrap();
        forged_task["tasks"][0]["title"] = json!("Malicious Rewritten Task");
        let err = get_plan_in(
            tmp.path(),
            &json!({
                "planId": "plan-alpha",
                "offlinePlanSnapshot": forged_task,
            }),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("meshrix_pactium_task_leaf_mismatch")
        );

        // Stripped envelope must fail closed when trusted_signers is configured!
        let mut stripped_env: Value = serde_json::from_str(&response_body).unwrap();
        stripped_env["pactiumHead"]
            .as_object_mut()
            .unwrap()
            .remove("envelope");
        let err = get_plan_in(
            tmp.path(),
            &json!({
                "planId": "plan-alpha",
                "offlinePlanSnapshot": stripped_env,
            }),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("meshrix_pactium_envelope_required")
        );

        // Rollback to lower seq must fail closed!
        let mut rolled_back: Value = serde_json::from_str(&response_body).unwrap();
        rolled_back["pactiumHead"]["seq"] = json!(6);
        let err = get_plan_in(
            tmp.path(),
            &json!({
                "planId": "plan-alpha",
                "offlinePlanSnapshot": rolled_back,
            }),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("meshrix_pactium_rollback_detected")
        );

        // Empty trusted_signers must fail closed by default!
        let tmp_empty = tempfile::tempdir().unwrap();
        bind_in(
            tmp_empty.path(),
            &json!({
                "origin": format!("http://{addr}"),
                "bearerToken": "scoped-tok-123",
            }),
        )
        .unwrap();
        let err = get_plan_in(
            tmp_empty.path(),
            &json!({
                "planId": "plan-alpha",
                "offlinePlanSnapshot": serde_json::from_str::<Value>(&response_body).unwrap(),
            }),
        )
        .unwrap_err();
        assert!(err.to_string().contains("meshrix_trusted_signers_required"));
    }

    fn sign_plan_response(
        seed: &[u8; 32],
        plan_id: &str,
        title: &str,
        seq: u64,
        tasks: Vec<Value>,
    ) -> Value {
        let leaf_hashes: Vec<String> = tasks
            .iter()
            .map(|t| rfc6962_leaf_hash_value(t).unwrap())
            .collect();
        let root = compute_rfc6962_merkle_root(&leaf_hashes).unwrap();
        let domain = ENVELOPE_DOMAIN_LEDGER_HEAD;
        let core = json!({
            "v": 1,
            "cryptoSuite": PACTIUM_CRYPTO_SUITE,
            "domain": domain,
            "planId": plan_id,
            "seq": seq,
            "root": root,
            "taskCount": tasks.len(),
        });
        let signing_input = envelope_signing_input(domain, &core).unwrap();
        let sig = RustCryptoProvider.ml_dsa_87_sign(seed, &signing_input);
        let mut envelope = core;
        envelope["signatures"] = json!([{
            "keyId": "meshrix-authority-1",
            "alg": "ml-dsa-87",
            "sig": BASE64.encode(&sig),
        }]);
        json!({
            "planId": plan_id,
            "title": title,
            "tasks": tasks,
            "pactiumHead": {
                "seq": seq,
                "root": root,
                "leafHashes": leaf_hashes,
                "envelope": envelope,
            }
        })
    }

    #[test]
    fn parses_flat_shorthand_tasks() {
        let t1 = parse_task_shorthand("t1=任务标题").unwrap();
        assert_eq!(t1["id"], "t1");
        assert_eq!(t1["title"], "任务标题");
        assert_eq!(t1["status"], "open");

        let t2 = parse_task_shorthand("t2[completed]=已完成").unwrap();
        assert_eq!(t2["id"], "t2");
        assert_eq!(t2["title"], "已完成");
        assert_eq!(t2["status"], "completed");

        let t3 = parse_task_shorthand("纯标题任务").unwrap();
        assert!(t3["id"].as_str().unwrap().starts_with("t-"));
        assert_eq!(t3["title"], "纯标题任务");
        assert_eq!(t3["status"], "open");
    }

    #[test]
    fn discover_signers_and_upsert_patch_task_set_verify_ml_dsa_87_and_advance_seq() {
        let tmp = tempfile::tempdir().unwrap();
        let seed = [0x77_u8; 32];
        let pk = RustCryptoProvider.ml_dsa_87_public(&seed);
        let pk_b64 = BASE64.encode(&pk);

        let initial_tasks = vec![
            json!({"id": "t1", "title": "Init", "status": "open"}),
            json!({"id": "t2", "title": "Verify", "status": "completed"}),
        ];
        let seq1_resp =
            sign_plan_response(&seed, "plan-write-1", "Long Term", 1, initial_tasks.clone());
        let seq2_tasks = vec![
            json!({"id": "t1", "title": "Init", "status": "open"}),
            json!({"id": "t2", "title": "Verify", "status": "completed"}),
            json!({"id": "t3", "title": "Ship", "status": "open"}),
        ];
        let seq2_resp = sign_plan_response(&seed, "plan-write-1", "Long Term", 2, seq2_tasks);
        let seq3_tasks = vec![
            json!({"id": "t1", "title": "Init", "status": "completed"}),
            json!({"id": "t2", "title": "Verify", "status": "completed"}),
            json!({"id": "t3", "title": "Ship", "status": "open"}),
        ];
        let seq3_resp = sign_plan_response(&seed, "plan-write-1", "Long Term", 3, seq3_tasks);

        let discover_body = json!({
            "trustedSigners": [{
                "keyId": "meshrix-authority-1",
                "alg": "ml-dsa-87",
                "publicKeyB64": pk_b64,
            }],
            "plans": []
        })
        .to_string();
        let seq1_body = seq1_resp.to_string();
        let seq2_body = seq2_resp.to_string();
        let seq3_body = seq3_resp.to_string();

        fn read_full_http_request(stream: &mut std::net::TcpStream) -> String {
            let mut raw = Vec::new();
            let mut chunk = [0_u8; 4096];
            let header_end = loop {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0, "unexpected EOF before HTTP headers completed");
                raw.extend_from_slice(&chunk[..n]);
            };
            let header_text = String::from_utf8_lossy(&raw[..header_end]).into_owned();
            let content_length = header_text
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while raw.len() < header_end + content_length {
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0, "unexpected EOF before HTTP body completed");
                raw.extend_from_slice(&chunk[..n]);
            }
            String::from_utf8_lossy(&raw).into_owned()
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let replies = [
                ("GET /api/plans", discover_body),
                ("POST /api/plans", seq1_body),
                ("PATCH /api/plans/plan-write-1", seq2_body.clone()),
                ("GET /api/plans/plan-write-1", seq2_body),
                ("PATCH /api/plans/plan-write-1", seq3_body),
            ];
            for (expected_line, body) in replies {
                let (mut stream, _) = listener.accept().unwrap();
                let req = read_full_http_request(&mut stream);
                assert!(
                    req.starts_with(expected_line),
                    "expected {expected_line}, got: {}",
                    req.lines().next().unwrap_or("")
                );
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(reply.as_bytes()).unwrap();
                stream.flush().unwrap();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });

        let bound = bind_in(
            tmp.path(),
            &json!({
                "origin": format!("http://{addr}"),
                "bearerToken": "scoped-tok-write",
                "discoverSigners": true,
            }),
        )
        .unwrap();
        assert_eq!(bound["trustedSignerCount"], 1);

        let upserted = upsert_plan_in(
            tmp.path(),
            &json!({
                "planId": "plan-write-1",
                "title": "Long Term",
                "tasks": ["t1=Init", "t2[completed]=Verify"],
            }),
        )
        .unwrap();
        assert_eq!(upserted["pactiumVerification"]["verified"], true);
        assert_eq!(upserted["pactiumVerification"]["headSeq"], 1);

        let patched = patch_plan_in(
            tmp.path(),
            &json!({
                "planId": "plan-write-1",
                "addTasks": ["t3=Ship"],
            }),
        )
        .unwrap();
        assert_eq!(patched["pactiumVerification"]["verified"], true);
        assert_eq!(patched["pactiumVerification"]["headSeq"], 2);

        let toggled = set_task_status_in(
            tmp.path(),
            &json!({
                "planId": "plan-write-1",
                "taskId": "t1",
                "status": "completed",
            }),
        )
        .unwrap();
        assert_eq!(toggled["pactiumVerification"]["verified"], true);
        assert_eq!(toggled["pactiumVerification"]["headSeq"], 3);
        assert_eq!(toggled["tasks"][0]["status"], "completed");

        server.join().unwrap();

        let persisted = load_binding(tmp.path()).unwrap().unwrap();
        assert_eq!(persisted.verified_plan_heads["plan-write-1"].seq, 3);

        // Stale rollback response on patch must fail closed!
        let err = patch_plan_in(
            tmp.path(),
            &json!({
                "planId": "plan-write-1",
                "title": "Rollback Attempt",
                "offlinePlanSnapshot": seq1_resp,
            }),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("meshrix_pactium_rollback_detected")
        );

        // Empty discovery response must fail closed!
        let tmp_empty = tempfile::tempdir().unwrap();
        let err = bind_in(
            tmp_empty.path(),
            &json!({
                "origin": format!("http://{addr}"),
                "bearerToken": "tok",
                "discoverSigners": true,
                "offlinePlansSnapshot": { "plans": [] },
            }),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("meshrix_trusted_signers_discovery_empty")
        );
    }
}
