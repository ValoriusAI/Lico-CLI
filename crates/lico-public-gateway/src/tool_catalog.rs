use anyhow::{Result, anyhow, ensure};
use lico_application::room::{MCP_ROOM_COUNT, RoomCapability, board_tool};
use serde_json::Value;

pub const SUBAGENT_NAMES: &[&str] = &["lico_subagents_list", "lico_subagent_probe"];

const ROOM_BASE: &[&str] = &[
    "lico_subagents_list",
    "lico_subagent_probe",
    "lico_board",
    "lico_peer_recall",
];
pub const REMOTE_TOOL_NAMES: &[&str] =
    &lico_application::room::with_room_names::<{ ROOM_BASE.len() + MCP_ROOM_COUNT }>(ROOM_BASE);

pub fn admitted_catalog(value: &Value) -> Result<Vec<Value>> {
    let tools = value["tools"]
        .as_array()
        .ok_or_else(|| anyhow!("mcp_cli_catalog_invalid"))?;
    // A separately installed gateway can serve an older CLI. Once the CLI
    // advertises any room tool, require the complete matching capability set.
    let room_count = tools
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .filter(|name| name.starts_with("lico_prism_"))
        .count();
    let expected = if room_count > 0 {
        ensure!(room_count == MCP_ROOM_COUNT, "mcp_cli_catalog_invalid");
        REMOTE_TOOL_NAMES
    } else {
        SUBAGENT_NAMES
    };
    expected
        .iter()
        .copied()
        .map(|name| {
            let mut matches = tools.iter().filter(|tool| tool["name"] == name);
            let tool = matches
                .next()
                .ok_or_else(|| anyhow!("mcp_cli_catalog_invalid"))?;
            let schema = &tool["inputSchema"];
            ensure!(
                matches.next().is_none()
                    && schema["type"] == "object"
                    && schema["additionalProperties"] == false
                    && schema["properties"].is_object(),
                "mcp_cli_catalog_invalid"
            );
            if name == "lico_peer_recall" {
                let expected = lico_application::room::recall_tool();
                ensure!(
                    expected["inputSchema"] == *schema
                        && expected["annotations"] == tool["annotations"],
                    "mcp_cli_catalog_invalid"
                );
            }
            if name == "lico_board" {
                ensure!(
                    board_tool()["inputSchema"] == *schema,
                    "mcp_cli_catalog_invalid"
                );
            }
            if let Some(descriptor) = RoomCapability::by_name(name) {
                ensure!(
                    descriptor.tool()["inputSchema"] == *schema
                        && tool
                            .get("effect")
                            .is_none_or(|flag| flag.as_bool() == Some(descriptor.effect))
                        && tool
                            .get("control")
                            .is_none_or(|flag| flag.as_bool() == Some(false)),
                    "mcp_cli_catalog_invalid"
                );
            }
            Ok(tool.clone())
        })
        .collect()
}
