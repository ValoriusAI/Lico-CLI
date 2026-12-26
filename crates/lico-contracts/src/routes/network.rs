//! Canonical route specification for `lico network`.

use crate::domains::{
    CommandError, CommandResponse, DomainChannel, DomainDescriptor, DomainId, LockPolicy,
    RouteResolution, RouteSpec, map_legacy_by_routes, run_with_bulkhead, validate_domain_args,
};

const fn route(
    path: &'static [&'static str],
    legacy_path: &'static [&'static str],
    summary: &'static str,
) -> RouteSpec {
    RouteSpec {
        path,
        legacy_path,
        lock_policy: LockPolicy::None,
        summary,
    }
}

pub const ROUTES: &[RouteSpec] = &[
    route(
        &["network", "status"],
        &["devices", "status"],
        "Inspect device enrollment and pairing status",
    ),
    route(
        &["network", "enroll"],
        &["devices", "enroll"],
        "Enroll this device with a Station",
    ),
    route(
        &["network", "sync"],
        &["devices", "sync"],
        "Synchronize paired device state",
    ),
    route(
        &["network", "unpair"],
        &["devices", "unpair"],
        "Unpair a device",
    ),
    route(
        &["network", "pair", "offer"],
        &["devices", "pair", "offer"],
        "Create a pairing offer",
    ),
    route(
        &["network", "pair", "claim"],
        &["devices", "pair", "claim"],
        "Claim a pairing offer",
    ),
    route(
        &["network", "pair", "cancel"],
        &["devices", "pair", "cancel"],
        "Cancel a pairing attempt",
    ),
    route(
        &["network", "message", "send"],
        &["devices", "message", "send"],
        "Send a paired-device message",
    ),
    route(
        &["network", "message", "results"],
        &["devices", "message", "results"],
        "Read paired-device message results",
    ),
    route(
        &["network", "serve"],
        &[],
        "Run the isolated Cordinary station receive loop (`--stdio`)",
    ),
    route(
        &["network", "room", "identity"],
        &["room", "identity"],
        "Show or initialize local post-quantum blind-room identity",
    ),
    route(
        &["network", "room", "status"],
        &["room", "status"],
        "Inspect local Cordinary blind rooms",
    ),
    route(
        &["network", "room", "create"],
        &["room", "create"],
        "Create a multi-party post-quantum Cordinary blind room",
    ),
    route(
        &["network", "room", "join"],
        &["room", "join"],
        "Join an existing Cordinary blind room with a wrapped epoch key",
    ),
    route(
        &["network", "room", "append"],
        &["room", "append"],
        "Encrypt and append an event to a Cordinary blind room",
    ),
    route(
        &["network", "room", "sync"],
        &["room", "sync"],
        "Sync and verify blind-room events/snapshots from BadTower.js",
    ),
    route(
        &["network", "room", "compact"],
        &["room", "compact"],
        "Compact decrypted room/workcard deltas into an encrypted snapshot + Pactium proof",
    ),
    route(
        &["network", "room", "disclose"],
        &["room", "disclose"],
        "Create or open a selective single-event disclosure grant for a summoned agent",
    ),
    route(
        &["network", "room", "quorum", "sign"],
        &["room", "quorum", "sign"],
        "Sign a t-of-n ML-DSA-87 HITL quorum receipt",
    ),
    route(
        &["network", "room", "quorum", "verify"],
        &["room", "quorum", "verify"],
        "Verify a t-of-n ML-DSA-87 HITL quorum receipt",
    ),
    route(
        &["network", "room", "verify-event"],
        &["room", "verify-event"],
        "Verify a remote blind-room event against the local Pactium Hash-DAG",
    ),
    route(
        &["network", "room", "verify-snapshot"],
        &["room", "verify-snapshot"],
        "Verify a remote blind-room snapshot and Pactium consistency proof",
    ),
];

pub const fn descriptor() -> DomainDescriptor {
    DomainDescriptor {
        id: DomainId::Network,
        prefix: "network",
        channel: DomainChannel::OneShot,
        default_lock_policy: LockPolicy::None,
        summary: "Cordinary device enrollment, pairing, messaging, and isolated station receive loop.",
        routes: ROUTES,
    }
}

pub fn resolve_canonical(sub_args: &[String]) -> Result<RouteResolution, CommandError> {
    validate_domain_args(&descriptor(), sub_args)
}

pub fn map_legacy(args: &[String]) -> Option<Vec<String>> {
    map_legacy_by_routes(ROUTES, args)
}

pub fn execute_bulkhead<F>(sub_args: &[String], runner: F) -> Result<CommandResponse, CommandError>
where
    F: FnOnce(RouteResolution) -> Result<CommandResponse, CommandError>,
{
    run_with_bulkhead(DomainId::Network, || {
        let resolution = resolve_canonical(sub_args)?;
        runner(resolution)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|i| (*i).to_owned()).collect()
    }

    #[test]
    fn maps_devices_to_network_routes() {
        assert_eq!(
            map_legacy(&s(&["devices", "status", "--json"])),
            Some(s(&["network", "status", "--json"]))
        );
        let r = resolve_canonical(&s(&["pair", "offer"])).unwrap();
        assert_eq!(r.legacy_args, s(&["devices", "pair", "offer"]));
    }
}
