use super::{AdmittedCommand, CliExecution};
use crate::domain::mcp_adapter::McpHttpTransportResponse;
use anyhow::{Result, anyhow, ensure};
use lico_extensions_host::extension_host::HostCustodyBroker;
use lico_foundation::platform::paths::portable_data_dir;
use lico_mcp::remote_mcp_registry::{
    RegisterRemoteMcpInput, SharedCustodyStore, call_remote_mcp, forward_stdio_frame, list_servers,
    parse_flat_tool_arguments, register_server, remove_server, resolve_server, resolve_server_auth,
};
use serde_json::{Value, json};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};

pub(super) fn handle_preview(command: AdmittedCommand) -> Result<CliExecution> {
    let result = (|| -> Result<_> {
        let params = command
            .option_json("stdin-json")
            .cloned()
            .ok_or_else(|| anyhow!("mcp_transfer_private_input_invalid"))?;
        let plans =
            crate::platform::mcp_approval_plan_store::PrivateMcpApprovalPlanStore::open_default()?;
        crate::domain::mcp_adapter::preview_http_transfer(&params, &plans)
    })()
    .map_err(|_| anyhow!("mcp_transfer_preview_failed"))?;
    Ok(CliExecution::Json(result))
}

pub(super) fn handle_execute(command: AdmittedCommand) -> Result<CliExecution> {
    let result = (|| -> Result<_> {
        let params = command
            .option_json("stdin-json")
            .cloned()
            .ok_or_else(|| anyhow!("mcp_transfer_private_input_invalid"))?;
        let _presence = authorize_exact_transfer(&params)?;
        let plans =
            crate::platform::mcp_approval_plan_store::PrivateMcpApprovalPlanStore::open_default()?;
        crate::domain::mcp_adapter::execute_http_transfer(&params, &plans, |packet, session_id| {
            let response = crate::platform::mcp_streamable_http::exchange(packet, session_id)?;
            Ok(McpHttpTransportResponse {
                status: response.status,
                content_type: response.content_type,
                session_id: response.session_id,
                body: response.body,
            })
        })
    })()
    .map_err(|_| anyhow!("mcp_transfer_execute_failed"))?;
    Ok(CliExecution::Json(result))
}

fn authorize_exact_transfer(
    params: &Value,
) -> Result<crate::platform::user_presence::UserPresenceSession> {
    let scope = exact_approval_scope(params)?;
    ensure!(
        crate::platform::user_presence::available(),
        "mcp_transfer_user_presence_unavailable"
    );
    crate::platform::user_presence::authorize("Approve this exact MCP transfer in LicoUp", scope)
}

fn exact_approval_scope(params: &Value) -> Result<&str> {
    let digest = params
        .get("approvalDigest")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("mcp_transfer_approval_scope_invalid"))?;
    ensure!(
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
        "mcp_transfer_approval_scope_invalid"
    );
    Ok(digest)
}

struct HostCustodyAdapter {
    broker: HostCustodyBroker,
    data_home: PathBuf,
}

impl HostCustodyAdapter {
    fn open(data_home: &Path) -> Self {
        Self {
            broker: HostCustodyBroker::open(data_home),
            data_home: data_home.to_path_buf(),
        }
    }
}

impl SharedCustodyStore for HostCustodyAdapter {
    fn get_secret(&self, namespace: &str, ref_name: &str) -> Result<Option<Vec<u8>>> {
        let secret = self
            .broker
            .get(namespace, ref_name)
            .map_err(|err| anyhow!("{}", err.code))?;
        Ok(secret.map(|z| z.to_vec()))
    }

    fn set_secret(&self, namespace: &str, ref_name: &str, secret: &[u8]) -> Result<()> {
        self.broker
            .set(namespace, ref_name, secret)
            .map_err(|err| anyhow!("{}", err.code))
    }

    fn refresh_lock_path(&self) -> Option<PathBuf> {
        Some(
            self.data_home
                .join("extension-custody")
                .join(".oauth-refresh.lock"),
        )
    }
}

fn read_bounded_stdin_secret() -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    io::stdin()
        .lock()
        .take(16 * 1024 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| anyhow!("mcp_remote_token_stdin_read_failed"))?;
    ensure!(raw.len() <= 16 * 1024, "mcp_remote_token_too_large");
    let text = std::str::from_utf8(&raw)
        .map_err(|_| anyhow!("mcp_http_auth_token_invalid"))?
        .trim();
    ensure!(!text.is_empty(), "mcp_http_auth_token_invalid");
    let _ = lico_mcp::mcp_streamable_http::McpHttpAuth::parse_custody_secret(text.as_bytes())?;
    Ok(text.as_bytes().to_vec())
}

pub(super) fn handle_remote_register(command: AdmittedCommand) -> Result<CliExecution> {
    let data_home = portable_data_dir()?;
    let input = RegisterRemoteMcpInput {
        server_id: command.option_text("server").map(str::to_owned),
        endpoint: command.option_text("url").map(str::to_owned),
        origin: command.option_text("origin").map(str::to_owned),
        custody_namespace: command.option_text("custody-namespace").map(str::to_owned),
        custody_ref: command.option_text("custody-ref").map(str::to_owned),
        token_env_var: command.option_text("token-env").map(str::to_owned),
    };
    let record = register_server(&data_home, &input)?;
    let mut credential_stored = false;
    if command.option_flag("token-stdin") {
        use lico_mcp::mcp_streamable_http::{McpHttpAuth, canonical_origin};
        let raw = read_bounded_stdin_secret()?;
        let mut value = match McpHttpAuth::parse_custody_secret(&raw)? {
            McpHttpAuth::Bearer(token) => json!({"accessToken":token}),
            McpHttpAuth::OAuth(_) => serde_json::from_slice(&raw)?,
        };
        let origin = canonical_origin(&record.endpoint)?;
        if let Some(bound) = value["origin"].as_str().filter(|s| !s.is_empty()) {
            ensure!(
                canonical_origin(bound)? == origin,
                "mcp_http_auth_origin_mismatch"
            );
        } else {
            value["origin"] = json!(origin);
        }
        let secret = serde_json::to_vec(&value)?;
        let custody = HostCustodyAdapter::open(&data_home);
        custody.set_secret(&record.custody_namespace, &record.custody_ref, &secret)?;
        credential_stored = true;
    }
    Ok(CliExecution::Json(json!({
        "ok": true,
        "server": record,
        "credentialStored": credential_stored,
    })))
}

pub(super) fn handle_remote_list(_command: AdmittedCommand) -> Result<CliExecution> {
    let data_home = portable_data_dir()?;
    let servers = list_servers(&data_home)?;
    Ok(CliExecution::Json(json!({
        "ok": true,
        "count": servers.len(),
        "servers": servers,
    })))
}

pub(super) fn handle_remote_status(command: AdmittedCommand) -> Result<CliExecution> {
    let data_home = portable_data_dir()?;
    let record = resolve_server(
        &data_home,
        command.option_text("server"),
        command.option_text("origin"),
    )?;
    let custody = HostCustodyAdapter::open(&data_home);
    let resolved = resolve_server_auth(&record, &custody)?;
    let (authenticated, resolved_slot) = match resolved {
        Some(res) => (true, res.custody_slot),
        None => (false, None),
    };
    Ok(CliExecution::Json(json!({
        "ok": true,
        "serverId": record.server_id,
        "endpoint": record.endpoint,
        "custodyNamespace": record.custody_namespace,
        "custodyRef": record.custody_ref,
        "authenticated": authenticated,
        "resolvedCustodyNamespace": resolved_slot.as_ref().map(|(ns, _)| ns),
        "resolvedCustodyRef": resolved_slot.as_ref().map(|(_, r)| r),
    })))
}

pub(super) fn handle_remote_remove(command: AdmittedCommand) -> Result<CliExecution> {
    let data_home = portable_data_dir()?;
    let server_id = command
        .option_text("server")
        .ok_or_else(|| anyhow!("mcp_remote_server_id_required"))?;
    let removed = remove_server(&data_home, server_id)?;
    Ok(CliExecution::Json(json!({
        "ok": true,
        "serverId": server_id,
        "removed": removed,
    })))
}

pub(super) fn handle_remote_tools(command: AdmittedCommand) -> Result<CliExecution> {
    let data_home = portable_data_dir()?;
    let record = resolve_server(
        &data_home,
        command.option_text("server"),
        command.option_text("origin"),
    )?;
    let custody = HostCustodyAdapter::open(&data_home);
    let result = call_remote_mcp(
        &record,
        &custody,
        "tools/list",
        json!({}),
        command.option_flag("initialize"),
    )?;
    Ok(CliExecution::Json(result))
}

pub(super) fn handle_remote_call(command: AdmittedCommand) -> Result<CliExecution> {
    let data_home = portable_data_dir()?;
    let record = resolve_server(
        &data_home,
        command.option_text("server"),
        command.option_text("origin"),
    )?;
    let tool = command
        .option_text("tool")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("mcp_remote_tool_required"))?;

    let mut arguments: serde_json::Map<String, Value> = command
        .option_text("args-json")
        .map(serde_json::from_str)
        .transpose()
        .map_err(|_| anyhow!("mcp_remote_args_object_required"))?
        .unwrap_or_default();
    arguments.extend(parse_flat_tool_arguments(command.option_texts("arg"))?);
    arguments.extend(lico_mcp::remote_mcp_registry::parse_pairs(
        command.option_texts("arg-string"),
        true,
    )?);

    let custody = HostCustodyAdapter::open(&data_home);
    let result = call_remote_mcp(
        &record,
        &custody,
        "tools/call",
        json!({
            "name": tool,
            "arguments": arguments,
        }),
        command.option_flag("initialize"),
    )?;
    Ok(CliExecution::Json(result))
}

pub(super) fn handle_remote_stdio(command: AdmittedCommand) -> Result<CliExecution> {
    let data_home = portable_data_dir()?;
    let record = resolve_server(
        &data_home,
        command.option_text("server"),
        command.option_text("origin"),
    )?;
    let custody = HostCustodyAdapter::open(&data_home);
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    let mut session_id: Option<String> = None;

    for line in stdin.lock().lines() {
        let line = line.map_err(|_| anyhow!("mcp_remote_stdio_read_failed"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(reply_bytes) =
            forward_stdio_frame(&record, &custody, trimmed.as_bytes(), &mut session_id)?
        {
            stdout.write_all(&reply_bytes)?;
            stdout.write_all(b"\n")?;
            stdout.flush()?;
        }
    }
    Ok(CliExecution::Streamed)
}

#[cfg(test)]
mod tests {
    #[test]
    fn command_help_exposes_preview_and_direct_execution_only() {
        let help = super::super::build_command_table().help_text().join("\n");
        assert!(help.contains("mcp http preview"));
        assert!(help.contains("mcp http execute"));
        assert!(!help.contains("mcp http authorize"));
        assert!(!help.contains("mcp http automatic"));
    }

    #[test]
    fn exact_user_presence_scope_rejects_missing_or_noncanonical_digests() {
        assert!(super::exact_approval_scope(&serde_json::json!({})).is_err());
        assert!(
            super::exact_approval_scope(&serde_json::json!({
                "approvalDigest": "A".repeat(64)
            }))
            .is_err()
        );
        assert_eq!(
            super::exact_approval_scope(&serde_json::json!({
                "approvalDigest": "a".repeat(64)
            }))
            .unwrap(),
            "a".repeat(64)
        );
    }
}
