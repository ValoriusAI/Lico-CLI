//! Canonical 7-domain route tables, descriptors, and legacy mapping.

pub mod conversation;
pub mod extensions;
pub mod gateway;
pub mod network;
pub mod statistics;
pub mod system;
pub mod targets;

pub use conversation::{ISOLATED_NON_CONVERSATION_DOMAINS, is_isolated_non_conversation_cli_args};

use crate::domains::{CommandError, CommandResponse, DomainDescriptor, DomainId, RouteResolution};

/// Return all 7 canonical domain descriptors in catalog order.
pub fn domain_catalog() -> Vec<DomainDescriptor> {
    vec![
        targets::descriptor(),
        statistics::descriptor(),
        gateway::descriptor(),
        network::descriptor(),
        extensions::descriptor(),
        conversation::descriptor(),
        system::descriptor(),
    ]
}

/// Look up one domain descriptor by identifier.
pub fn find_domain_descriptor(id: DomainId) -> DomainDescriptor {
    match id {
        DomainId::Targets => targets::descriptor(),
        DomainId::Statistics => statistics::descriptor(),
        DomainId::Gateway => gateway::descriptor(),
        DomainId::Network => network::descriptor(),
        DomainId::Extensions => extensions::descriptor(),
        DomainId::Conversation => conversation::descriptor(),
        DomainId::System => system::descriptor(),
    }
}

/// Resolve canonical domain sub-arguments (arguments after `argv[1]`).
pub fn resolve_domain(id: DomainId, sub_args: &[String]) -> Result<RouteResolution, CommandError> {
    match id {
        DomainId::Targets => targets::resolve_canonical(sub_args),
        DomainId::Statistics => statistics::resolve_canonical(sub_args),
        DomainId::Gateway => gateway::resolve_canonical(sub_args),
        DomainId::Network => network::resolve_canonical(sub_args),
        DomainId::Extensions => extensions::resolve_canonical(sub_args),
        DomainId::Conversation => conversation::resolve_canonical(sub_args),
        DomainId::System => system::resolve_canonical(sub_args),
    }
}

/// Execute a domain command handler inside its panic bulkhead.
pub fn execute_domain_bulkhead<F>(
    id: DomainId,
    sub_args: &[String],
    runner: F,
) -> Result<CommandResponse, CommandError>
where
    F: FnOnce(RouteResolution) -> Result<CommandResponse, CommandError>,
{
    match id {
        DomainId::Targets => targets::execute_bulkhead(sub_args, runner),
        DomainId::Statistics => statistics::execute_bulkhead(sub_args, runner),
        DomainId::Gateway => gateway::execute_bulkhead(sub_args, runner),
        DomainId::Network => network::execute_bulkhead(sub_args, runner),
        DomainId::Extensions => extensions::execute_bulkhead(sub_args, runner),
        DomainId::Conversation => conversation::execute_bulkhead(sub_args, runner),
        DomainId::System => system::execute_bulkhead(sub_args, runner),
    }
}

/// Map a legacy argv invocation to its canonical 7-domain form if recognized.
pub fn map_legacy_command(args: &[String]) -> Option<Vec<String>> {
    targets::map_legacy(args)
        .or_else(|| statistics::map_legacy(args))
        .or_else(|| gateway::map_legacy(args))
        .or_else(|| network::map_legacy(args))
        .or_else(|| extensions::map_legacy(args))
        .or_else(|| conversation::map_legacy(args))
        .or_else(|| system::map_legacy(args))
}

/// Operation identity shared by native admission, cli.execute and the MCP bridge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandId {
    SubagentCatalog,
    SubagentExecute,
    PersistentDispatch,
    Cli,
}

impl CommandId {
    pub fn for_args(args: &[String]) -> Self {
        match args {
            [root, verb, ..] if root == "subagents" && verb == "catalog" => Self::SubagentCatalog,
            [root, verb, ..] if root == "subagents" && verb == "execute" => Self::SubagentExecute,
            [root, verb, ..]
                if matches!(root.as_str(), "conversation" | "strategy") && verb == "execute" =>
            {
                Self::PersistentDispatch
            }
            [root, group, verb, ..]
                if root == "agent"
                    && group == "conversation"
                    && matches!(verb.as_str(), "send" | "stream" | "steer" | "cancel") =>
            {
                Self::PersistentDispatch
            }
            _ => Self::Cli,
        }
    }
}

#[derive(Debug)]
pub struct Operation {
    pub id: CommandId,
    pub args: Vec<String>,
}

/// Resolve before checking transport-specific argument rules. Dedicated process
/// routes have no admitted handler, even when options follow the route.
pub fn resolve_operation(domain: DomainId, sub_args: &[String]) -> Result<Operation, CommandError> {
    let route = resolve_domain(domain, sub_args)?;
    if route.legacy_args.is_empty() {
        return Err(CommandError::new(
            domain,
            "cli_operation_unsupported",
            format!("{domain} requires a dedicated process mode"),
        ));
    }
    Ok(Operation {
        id: CommandId::for_args(&route.legacy_args),
        args: route.legacy_args,
    })
}

pub fn admit_rpc_operation(args: Vec<String>) -> Result<Operation, CommandError> {
    let Some((prefix, rest)) = args.split_first() else {
        return Err(CommandError::new(
            DomainId::Conversation,
            "cli_command_missing",
            "missing command",
        ));
    };
    if let Some(domain) = DomainId::from_prefix(prefix) {
        if find_domain_descriptor(domain).channel == crate::DomainChannel::OneShot {
            return Err(CommandError::new(
                domain,
                "domain_channel_isolated",
                "operation requires a separate process",
            ));
        }
        return resolve_operation(domain, rest);
    }
    Ok(Operation {
        id: CommandId::for_args(&args),
        args,
    })
}

#[cfg(test)]
mod admission_tests {
    use super::*;

    #[test]
    fn canonical_and_alias_share_dispatch_and_mcp_admission() {
        for (path, id) in [
            ("conversation turn send", CommandId::PersistentDispatch),
            ("conversation subagents execute", CommandId::SubagentExecute),
            ("conversation subagents catalog", CommandId::SubagentCatalog),
        ] {
            let op =
                admit_rpc_operation(path.split_whitespace().map(String::from).collect()).unwrap();
            assert_eq!(op.id, id);
            assert_eq!(admit_rpc_operation(op.args).unwrap().id, id);
        }
        for domain in DomainId::ALL {
            let op =
                admit_rpc_operation(vec![domain.as_str().into(), "invalid".into()]).unwrap_err();
            assert_eq!(
                op.code,
                if domain == DomainId::Conversation {
                    "cli_command_unknown"
                } else {
                    "domain_channel_isolated"
                }
            );
        }
        assert!(
            admit_rpc_operation(vec![
                "conversation".into(),
                "serve".into(),
                "--stdio".into()
            ])
            .is_err()
        );
    }
}
