use super::*;
use crate::client_conversation::{EventPartKind, MembershipStatus, PrincipalKind};

fn owner() -> Principal {
    Principal {
        id: "human:local".into(),
        kind: PrincipalKind::Human,
        display_name: "You".into(),
        agent_id: None,
        created_at_unix_ms: 1,
    }
}

fn agent_principal(agent_id: &str) -> Principal {
    Principal {
        id: format!("agent:{agent_id}"),
        kind: PrincipalKind::Agent,
        display_name: agent_id.into(),
        agent_id: Some(agent_id.into()),
        created_at_unix_ms: 1,
    }
}

fn membership_of(conversation: &Conversation, kind: PrincipalKind) -> Membership {
    conversation
        .memberships
        .iter()
        .find(|membership| membership.principal.kind == kind)
        .unwrap()
        .clone()
}

fn agent(agent_id: &str, display_name: &str) -> Principal {
    Principal {
        id: agent_id.into(),
        kind: PrincipalKind::Agent,
        display_name: display_name.into(),
        agent_id: Some(agent_id.into()),
        created_at_unix_ms: 1,
    }
}

#[path = "tests_events.rs"]
mod events;

#[path = "tests_paging.rs"]
mod paging;

#[path = "tests_schema_open.rs"]
mod schema_open;

#[path = "tests_runtime.rs"]
mod runtime;

#[path = "tests_profiles.rs"]
mod profiles;
