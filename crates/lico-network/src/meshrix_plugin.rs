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
    compute_rfc6962_merkle_root, verify_pactium_flat_envelope, verify_pactium_flat_receipt,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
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

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedMeshrixBinding {
    origin: String,
    bearer_token: String,
    #[serde(default)]
    account_label: Option<String>,
    #[serde(default)]
    trusted_signers: Vec<MeshrixTrustedSignerConfig>,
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

fn fetch_json_with_fallback(
    binding: &PersistedMeshrixBinding,
    candidate_paths: &[String],
) -> Result<Value> {
    let agent = http_agent();
    let mut last_err = None;
    for path in candidate_paths {
        let url = format!("{}{}", binding.origin, path);
        match agent
            .get(&url)
            .set("Authorization", &format!("Bearer {}", binding.bearer_token))
            .set("Accept", "application/json")
            .call()
        {
            Ok(resp) => {
                let body: Value = resp
                    .into_json()
                    .map_err(|_| anyhow!("meshrix_response_invalid_json"))?;
                return Ok(body);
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

/// Verify a `Meshrix` plan-tree `Pactium` proof payload directly against
/// `Meshrix`'s single authoritative `Pactium` ledger using `cordinary::pactium`.
/// Never creates or mutates a local plan ledger.
pub fn verify_meshrix_plan_proof(
    plan_payload: &Value,
    trusted_signers: &[MeshrixTrustedSignerConfig],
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

    let head = plan_payload
        .get("pactiumHead")
        .or_else(|| plan_payload.get("head"))
        .or_else(|| plan_payload.pointer("/plan/pactiumHead"))
        .or_else(|| plan_payload.pointer("/plan/head"));

    let head_root = head
        .and_then(|h| {
            h.get("root")
                .or_else(|| h.get("treeRoot"))
                .or_else(|| h.get("stateRoot"))
                .and_then(Value::as_str)
        })
        .or_else(|| plan_payload.get("headRoot").and_then(Value::as_str))
        .map(str::to_owned);

    let head_seq = head
        .and_then(|h| {
            h.get("seq")
                .or_else(|| h.get("sequence"))
                .and_then(Value::as_u64)
        })
        .or_else(|| plan_payload.get("headSeq").and_then(Value::as_u64))
        .unwrap_or(0);

    // 1. If a flat Pactium receipt or signed envelope is present, verify it
    //    fail-closed with `cordinary::pactium`.
    let mut receipt_verified = false;
    let mut envelope_verified = false;
    let mut merkle_verified = false;

    if let Some(receipt) = plan_payload
        .get("pactiumReceipt")
        .or_else(|| head.and_then(|h| h.get("receipt")))
        .filter(|v| v.is_object())
        && !signers.is_empty()
    {
        verify_pactium_flat_receipt(receipt, &signers, &PactiumQuorumMode::Single, &now_iso)
            .map_err(|e| anyhow!("meshrix_pactium_receipt_invalid: {e}"))?;
        receipt_verified = true;
    }

    if let Some(envelope) = plan_payload
        .get("pactiumEnvelope")
        .or_else(|| head.and_then(|h| h.get("envelope")))
        .filter(|v| v.is_object())
        && !signers.is_empty()
    {
        let domain = envelope
            .get("domain")
            .and_then(Value::as_str)
            .unwrap_or(ENVELOPE_DOMAIN_LEDGER_HEAD);
        verify_pactium_flat_envelope(
            envelope,
            domain,
            &signers,
            &PactiumQuorumMode::Single,
            Some(&now_iso),
        )
        .map_err(|e| anyhow!("meshrix_pactium_envelope_invalid: {e}"))?;
        envelope_verified = true;
    }

    // 2. If leaf hashes + expected root are supplied, verify the RFC 6962
    //    Merkle tree root deterministically.
    if let Some(leaves) = head
        .and_then(|h| h.get("leafHashes"))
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
        let computed_root = compute_rfc6962_merkle_root(&leaf_strings)
            .map_err(|e| anyhow!("meshrix_pactium_merkle_failed: {e}"))?;
        if let Some(ref expected) = head_root {
            ensure!(&computed_root == expected, "meshrix_pactium_root_mismatch");
        }
        merkle_verified = true;
    }

    // Fail closed if trusted signers were configured and the response provided
    // an envelope/receipt that didn't verify, or if a claimed head root failed
    // verification.
    let verified = receipt_verified || envelope_verified || merkle_verified;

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
    let trusted_signers: Vec<MeshrixTrustedSignerConfig> = match input.get("trustedSigners") {
        Some(Value::Array(arr)) => arr
            .iter()
            .map(|v| serde_json::from_value(v.clone()).context("meshrix_trusted_signer_invalid"))
            .collect::<Result<Vec<_>>>()?,
        _ => Vec::new(),
    };
    let now = now_unix_ms();
    let bound_at_unix_ms = load_binding(data_home)?
        .map(|existing| existing.bound_at_unix_ms)
        .unwrap_or(now);
    let record = PersistedMeshrixBinding {
        origin: origin.clone(),
        bearer_token,
        account_label: account_label.clone(),
        trusted_signers: trusted_signers.clone(),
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

pub fn get_plan_in(data_home: &Path, input: &Value) -> Result<Value> {
    let binding = require_binding(data_home)?;
    let plan_id = input
        .get("planId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("meshrix_plan_id_required"))?;
    ensure!(
        plan_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.')),
        "meshrix_plan_id_invalid"
    );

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
    let verification = verify_meshrix_plan_proof(&payload, &binding.trusted_signers)?;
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
                "origin": "https://hel1-gateway.meshrix.io/",
                "bearerToken": "secret-meshrix-token-do-not-leak",
                "accountLabel": "work-account",
            }),
        )
        .unwrap();
        assert_eq!(bound["bound"], true);
        assert_eq!(bound["origin"], "https://hel1-gateway.meshrix.io");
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

        let leaf1 = rfc6962_leaf_hash_value(&json!({"taskId": "t1", "status": "done"})).unwrap();
        let leaf2 = rfc6962_leaf_hash_value(&json!({"taskId": "t2", "status": "ready"})).unwrap();
        let root = compute_rfc6962_merkle_root(&[leaf1.clone(), leaf2.clone()]).unwrap();

        let domain = ENVELOPE_DOMAIN_LEDGER_HEAD;
        let core = json!({
            "v": 1,
            "cryptoSuite": PACTIUM_CRYPTO_SUITE,
            "domain": domain,
            "planId": "plan-alpha",
            "seq": 7,
            "root": root,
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
            "tasks": [
                {"id": "t1", "title": "Fix P0"},
                {"id": "t2", "title": "Wire A4"}
            ],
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
    }
}
