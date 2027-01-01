//! C14 (`host-bridge`) bidirectional plugin supervisor, permission ledger,
//! declarative page state store, and collaboration run projection store.
//!
//! Zero domain presets live here: every installed `.licopkg` package declaring
//! `host-bridge` (`C14`) or `licoup.ui.page-resource.v1` contributions is
//! discovered, confined, and supervised uniformly through one generic contract.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStdin, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use fs2::FileExt;
use sha2::{Digest, Sha256};

use lico_application::{ActivationMode, ApplicationFailure, CapabilityRiskTier};
use lico_extension_contracts::deployment::{PackageLifecycle, PackageSource};
use lico_extension_contracts::host_bridge::{
    HostAgentCancelRequest, HostAgentExecuteRequest, HostAgentExecuteResult,
    HostCollaborationUpsertRequest, HostCustodyDeleteIfMatchesRequest, HostCustodyRefRequest,
    HostCustodySetRequest, HostNotifyPostRequest, HostPeerHandoffRequest,
    HostPeerSyncCoordinationRequest, HostProjectUpsertVirtualNodeRequest, HostWakeupPolicy,
    MAX_PAGE_RESOURCE_BYTES, PageResourceDocument, UiActionRequest, is_safe_storage_id,
    validate_collaboration_snapshot,
};
use lico_extension_contracts::manifest::{PackageManifest, Runtime};
use lico_extension_contracts::profile::{self, DeclaredMethods, ExtensionProfile};
use lico_extension_contracts::transport::{
    DEFAULT_MAX_FRAME_BYTES, JSONRPC_VERSION, MAX_LOG_LINE_BYTES,
};
use lico_extension_contracts::ui::{Contribution, ContributionKind, PAGE_RESOURCE_V1};
use lico_foundation::platform::paths;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::platform::extension_packages::{
    InstalledPackage, PackageStore, ensure_private_directory, now_unix_ms, read_bounded_text,
    refusal, replace_file_atomically, running_client_version, switched_on,
};

use super::HOST_CONTRACT_RANGE;
use super::custody_broker::{HostCustodyBroker, decode_secret_b64, encode_secret_b64};
use super::isolation::{
    IsolationMode, NetworkGrant, PackagePrograms, PlatformConfinement, confinement,
};
use super::peer_broker::{HostPeerBroker, PeerCoordinationRecord, PeerHandoffResult};

const STAGE: &str = "extension/host-bridge";
const PERMISSIONS_DIR: &str = "extension-permissions";
const UI_STATE_DIR: &str = "extension-ui";
const COLLAB_RUNS_DIR: &str = "collaboration-runs";
const NOTICES_FILE: &str = "notices.jsonl";
const RESIDENT_STATE_FILE: &str = "resident-state.json";
const RESIDENT_STATE_SCHEMA: &str = "licoup.extension-resident-state.v1";
const PERMISSION_RECORD_SCHEMA: &str = "licoup.extension-permissions.v1";

const MAX_PERMISSION_RECORD_BYTES: usize = 64 * 1024;
const MAX_COLLAB_RECORD_BYTES: usize = 512 * 1024;
const MAX_NOTICE_LINE_BYTES: usize = 8 * 1024;
const DEFAULT_BRIDGE_TIMEOUT_MS: u64 = 30_000;
const SHUTDOWN_GRACE: Duration = Duration::from_millis(1_500);

/// Installed UI plugin entry returned by `ui-catalog`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostBridgeCatalogPlugin {
    pub id: String,
    pub version: String,
    pub name: String,
    pub publisher: String,
    pub icon_path: String,
    pub entry: String,
    pub permissions: HostBridgeCatalogPermissions,
    pub badge_count: u32,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostBridgeCatalogPermissions {
    pub network: Vec<String>,
    pub clipboard: &'static str,
    pub capabilities: Vec<String>,
}

/// User decision persisted for one plugin capability.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PermissionDecisionKind {
    AllowOnce,
    AllowAlways,
    Deny,
}

impl PermissionDecisionKind {
    pub fn parse(raw: &str) -> Result<Self, ApplicationFailure> {
        match raw {
            "allow-once" => Ok(Self::AllowOnce),
            "allow-always" => Ok(Self::AllowAlways),
            "deny" => Ok(Self::Deny),
            _ => {
                Err(refusal("extension_permission_decision_invalid", STAGE).with_field("decision"))
            }
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowOnce => "allow-once",
            Self::AllowAlways => "allow-always",
            Self::Deny => "deny",
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityDecisionEntry {
    pub decision: PermissionDecisionKind,
    #[serde(default)]
    pub package_version: String,
    #[serde(default)]
    pub package_digest: String,
    pub updated_at_unix_ms: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct PermissionLedger {
    schema_version: String,
    package_id: String,
    #[serde(default)]
    decisions: BTreeMap<String, CapabilityDecisionEntry>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionDecisionRecord {
    pub plugin_id: String,
    pub package_version: String,
    pub package_digest: String,
    pub capability: String,
    pub risk_tier: &'static str,
    pub decision: String,
    pub updated_at_unix_ms: i64,
}

/// Persisted status record for one controlled resident `startup` plugin.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResidentPluginEntry {
    pub plugin_id: String,
    pub version: String,
    pub digest: String,
    pub pid: Option<u32>,
    pub state: String,
    pub sandbox_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_unix_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_at_unix_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alive: Option<bool>,
}

/// Snapshot persisted at `<data_home>/extension-ui/resident-state.json`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResidentStateSnapshot {
    pub schema: String,
    pub host_pid: u32,
    pub updated_at_unix_ms: i64,
    #[serde(default)]
    pub plugins: Vec<ResidentPluginEntry>,
}

/// Result of `extension-host ui-open`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostBridgeOpenOutcome {
    pub plugin_id: String,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<PageResourceDocument>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_capability: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_risk_tier: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

impl HostBridgeOpenOutcome {
    fn ready(plugin_id: impl Into<String>, page: PageResourceDocument) -> Self {
        Self {
            plugin_id: plugin_id.into(),
            status: "ready",
            page: Some(page),
            permission_capability: None,
            permission_risk_tier: None,
            permission_detail: None,
            error_code: None,
        }
    }

    fn permission_request(
        plugin_id: impl Into<String>,
        capability: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        let cap = capability.into();
        let tier = profile::capability_risk_tier(&cap).as_str();
        Self {
            plugin_id: plugin_id.into(),
            status: "permission_request",
            page: None,
            permission_capability: Some(cap),
            permission_risk_tier: Some(tier),
            permission_detail: Some(detail.into()),
            error_code: None,
        }
    }

    fn error(plugin_id: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            plugin_id: plugin_id.into(),
            status: "error",
            page: None,
            permission_capability: None,
            permission_risk_tier: None,
            permission_detail: None,
            error_code: Some(code.into()),
        }
    }
}

/// Result of `extension-host ui-action`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostBridgeActionOutcome {
    pub plugin_id: String,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<PageResourceDocument>,
    pub action_result: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_capability: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_risk_tier: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Result of `extension-host collaboration-runs`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CollaborationRunsOutcome {
    pub snapshot: Option<Value>,
    pub graph: Option<Value>,
    pub command_result: Option<Value>,
}

/// Governance-backed Agent execution seam invoked by `host.agent.execute`.
pub trait HostAgentExecutor: Send + Sync {
    fn execute(
        &self,
        data_home: &Path,
        package_id: &str,
        request: &HostAgentExecuteRequest,
    ) -> Result<HostAgentExecuteResult, ApplicationFailure>;

    fn cancel(
        &self,
        data_home: &Path,
        package_id: &str,
        request: &HostAgentCancelRequest,
    ) -> Result<Value, ApplicationFailure>;
}

/// Default executor delegating `host.agent.execute` to the host-installed
/// [`HostAgentExecutor`] hook (registered by `lico` core at startup).
#[derive(Clone, Copy, Debug, Default)]
pub struct UnifiedAgentExecutor;

impl HostAgentExecutor for UnifiedAgentExecutor {
    fn execute(
        &self,
        data_home: &Path,
        package_id: &str,
        request: &HostAgentExecuteRequest,
    ) -> Result<HostAgentExecuteResult, ApplicationFailure> {
        let Some(executor) = crate::default_agent_executor() else {
            return Err(refusal("host_agent_executor_unavailable", STAGE).with_field("agent"));
        };
        executor.execute(data_home, package_id, request)
    }

    fn cancel(
        &self,
        data_home: &Path,
        package_id: &str,
        request: &HostAgentCancelRequest,
    ) -> Result<Value, ApplicationFailure> {
        let Some(executor) = crate::default_agent_executor() else {
            return Err(refusal("host_agent_executor_unavailable", STAGE).with_field("agent"));
        };
        executor.cancel(data_home, package_id, request)
    }
}

/// Active resident `startup` plugin session tracked by a [`HostBridgeSupervisor`].
struct ResidentSessionEntry {
    version: String,
    digest: String,
    started_at_unix_ms: i64,
    session: PluginSession,
}

/// Supervisor for C14 (`host-bridge`) plugins and generic `page-resource.v1` UI state.
///
/// Option-2 strict sandbox is enforced unconditionally for all `.licopkg` plugins:
/// every plugin runs under OS confinement (`IsolationMode::Restricted`, `HOME = write_root`,
/// zero direct OS Keychain or outside directory access). High-risk host callbacks
/// (`host.custody.*`, `host.peer.*`, `host.agent.execute`, `licoup.host/carrier.background`)
/// are default-deny until explicitly granted per `(pluginId, version, digest, capability)`.
pub struct HostBridgeSupervisor {
    data_home: PathBuf,
    executor: Arc<dyn HostAgentExecutor>,
    custody: HostCustodyBroker,
    peer: HostPeerBroker,
    residents: Arc<Mutex<BTreeMap<String, ResidentSessionEntry>>>,
}

impl HostBridgeSupervisor {
    /// Open a supervisor over `data_home` using the default unified Agent executor.
    pub fn open(
        data_home: &Path,
        mode: impl Into<Option<IsolationMode>>,
    ) -> Result<Self, ApplicationFailure> {
        // The conversation host owns the strong reference. A short-lived
        // RPC facade must share its sessions without extending their lifetime.
        type Sessions = Mutex<BTreeMap<String, ResidentSessionEntry>>;
        static HOMES: std::sync::OnceLock<Mutex<BTreeMap<PathBuf, std::sync::Weak<Sessions>>>> =
            std::sync::OnceLock::new();
        let mut host = Self::with_executor(data_home, mode, Arc::new(UnifiedAgentExecutor))?;
        let mut homes = HOMES
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        homes.retain(|_, v| v.strong_count() > 0);
        if let Some(existing) = homes
            .get(&host.data_home)
            .and_then(std::sync::Weak::upgrade)
        {
            host.residents = existing;
        } else {
            homes.insert(host.data_home.clone(), Arc::downgrade(&host.residents));
        }
        Ok(host)
    }

    /// Open a supervisor with a custom [`HostAgentExecutor`] (used in tests).
    pub fn with_executor(
        data_home: &Path,
        _mode: impl Into<Option<IsolationMode>>,
        executor: Arc<dyn HostAgentExecutor>,
    ) -> Result<Self, ApplicationFailure> {
        if !data_home.is_absolute() {
            return Err(
                refusal("extension_data_root_must_be_absolute", STAGE).with_field("dataRoot")
            );
        }
        ensure_private_directory(data_home)?;
        let canonical = lico_foundation::platform::paths::canonicalize_normalized(data_home)
            .map_err(|_| {
                refusal("extension_data_root_unavailable", STAGE).with_field("dataRoot")
            })?;
        Ok(Self {
            custody: HostCustodyBroker::open(&canonical),
            peer: HostPeerBroker::open(&canonical),
            data_home: canonical,
            executor,
            residents: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    /// Option-2 invariant: ALL `.licopkg` plugins run under strict OS confinement.
    fn effective_mode(&self, _installed: &InstalledPackage) -> IsolationMode {
        IsolationMode::Restricted
    }

    pub fn data_home(&self) -> &Path {
        &self.data_home
    }

    /// Read peer coordination state for one plugin namespace.
    pub fn peer_state(
        &self,
        package_id: &str,
    ) -> Result<PeerCoordinationRecord, ApplicationFailure> {
        self.peer.status(package_id)
    }

    /// Update peer coordination flags and/or carrier owner on the host broker.
    pub fn update_peer_state(
        &self,
        package_id: &str,
        expected_revision: Option<u64>,
        auto_takeover_by_licoup: Option<bool>,
        auto_forward_to_licoup: Option<bool>,
        carrier_owner: Option<&str>,
        updated_by: Option<&str>,
    ) -> Result<PeerCoordinationRecord, ApplicationFailure> {
        let mut record = if auto_takeover_by_licoup.is_some() || auto_forward_to_licoup.is_some() {
            self.peer.sync_coordination(
                package_id,
                &HostPeerSyncCoordinationRequest {
                    expected_revision,
                    auto_takeover_by_licoup,
                    auto_forward_to_licoup,
                    updated_by: updated_by.map(str::to_owned),
                },
            )?
        } else {
            self.peer.status(package_id)?
        };
        if let Some(target_owner) = carrier_owner {
            let expected = if auto_takeover_by_licoup.is_some() || auto_forward_to_licoup.is_some()
            {
                Some(record.revision)
            } else {
                expected_revision
            };
            let _ = self.peer.set_carrier_owner(
                package_id,
                target_owner,
                expected,
                true,
                updated_by.unwrap_or("standalone"),
            )?;
            record = self.peer.status(package_id)?;
        }
        if auto_takeover_by_licoup == Some(false) {
            let _ = self.reconcile_resident_plugins();
        }
        Ok(record)
    }

    /// Check whether an installed plugin holds an explicit `allow-always` grant
    /// scoped to its exact `(id, version, digest, capability)`.
    fn has_explicit_allow_always(
        &self,
        installed: &InstalledPackage,
        capability: &str,
    ) -> Result<bool, ApplicationFailure> {
        let ledger = self.load_permission_ledger(&installed.package_id)?;
        Ok(ledger.decisions.get(capability).is_some_and(|entry| {
            entry.decision == PermissionDecisionKind::AllowAlways
                && entry.package_version == installed.version
                && entry.package_digest == installed.digest
        }))
    }

    /// Controlled `startup` activation eligibility gate:
    /// 1. Enabled in `PackageStore` and `activation == ActivationMode::Startup`.
    /// 2. `Runtime::Process` declaring `host-bridge` (`C14`).
    /// 3. Declares `licoup.host/carrier.background` AND holds explicit `allow-always`
    ///    matching `(id, version, digest)` for `carrier.background` and EVERY declared
    ///    high-risk capability.
    /// 4. Host peer coordination record sets `auto_takeover_by_licoup == true`.
    fn is_startup_eligible(
        &self,
        store: &PackageStore,
        installed: &InstalledPackage,
        manifest: &PackageManifest,
    ) -> Result<bool, ApplicationFailure> {
        if manifest.activation != ActivationMode::Startup {
            return Ok(false);
        }
        if !matches!(manifest.runtime, Runtime::Process { .. }) {
            return Ok(false);
        }
        if !manifest
            .published_profiles()
            .any(|p| p == ExtensionProfile::HostBridge)
        {
            return Ok(false);
        }
        if !switched_on(store.root(), &installed.package_id, &installed.version)? {
            return Ok(false);
        }
        if !manifest
            .permissions
            .iter()
            .any(|perm| perm.capability == profile::CAPABILITY_HOST_CARRIER_BACKGROUND)
        {
            return Ok(false);
        }
        for perm in &manifest.permissions {
            if profile::capability_risk_tier(&perm.capability) == CapabilityRiskTier::High
                && !self.has_explicit_allow_always(installed, &perm.capability)?
            {
                return Ok(false);
            }
        }
        let coord = self.peer.status(&installed.package_id)?;
        Ok(coord.auto_takeover_by_licoup)
    }

    /// Reconcile resident `startup` plugin sessions against current install,
    /// grant ledger, and peer coordination state. Starts newly eligible plugins
    /// and cleanly shuts down any plugin whose grant, digest, or takeover flag
    /// is no longer valid.
    pub fn reconcile_resident_plugins(&self) -> Result<ResidentStateSnapshot, ApplicationFailure> {
        let store = PackageStore::open(&paths::package_store_root(&self.data_home))?;
        let (_, installed_all) = store.catalogue()?;
        let mut by_id: BTreeMap<String, Vec<InstalledPackage>> = BTreeMap::new();
        for pkg in installed_all {
            by_id.entry(pkg.package_id.clone()).or_default().push(pkg);
        }

        let mut eligible: BTreeMap<String, (InstalledPackage, PackageManifest)> = BTreeMap::new();
        for (package_id, mut versions) in by_id {
            versions.sort_by_key(|p| std::cmp::Reverse(semver::Version::parse(&p.version).ok()));
            for pkg in versions {
                let Ok(manifest) = store.installed_manifest(&pkg.package_id, &pkg.version) else {
                    continue;
                };
                if manifest.admit_client(&running_client_version()?).is_err() {
                    continue;
                }
                if self.is_startup_eligible(&store, &pkg, &manifest)? {
                    eligible.insert(package_id, (pkg, manifest));
                    break;
                }
            }
        }

        let mut stopped_entries: Vec<ResidentPluginEntry> = Vec::new();
        let mut to_stop: Vec<(String, ResidentSessionEntry)> = Vec::new();
        {
            let mut guard = self
                .residents
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let keys: Vec<String> = guard.keys().cloned().collect();
            for key in keys {
                let keep = eligible.get(&key).is_some_and(|(pkg, _)| {
                    guard.get(&key).is_some_and(|entry| {
                        entry.version == pkg.version && entry.digest == pkg.digest
                    })
                });
                if !keep && let Some(entry) = guard.remove(&key) {
                    to_stop.push((key, entry));
                }
            }
        }
        for (plugin_id, mut entry) in to_stop {
            entry.session.shutdown_and_wait();
            let _ = self
                .peer
                .set_carrier_owner(&plugin_id, "none", None, true, "licoup-plugin");
            stopped_entries.push(ResidentPluginEntry {
                plugin_id,
                version: entry.version,
                digest: entry.digest,
                pid: None,
                state: "stopped".to_owned(),
                sandbox_mode: IsolationMode::Restricted.id().to_owned(),
                started_at_unix_ms: Some(entry.started_at_unix_ms),
                stopped_at_unix_ms: Some(now_unix_ms()),
                alive: Some(false),
            });
        }

        for (plugin_id, (installed, manifest)) in eligible {
            let already_alive = {
                let mut guard = self
                    .residents
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                if let Some(entry) = guard.get_mut(&plugin_id) {
                    if matches!(entry.session.child.try_wait(), Ok(None)) {
                        true
                    } else {
                        guard.remove(&plugin_id);
                        false
                    }
                } else {
                    false
                }
            };
            if already_alive {
                continue;
            }
            let Ok(mut session) = self.spawn_plugin_session(&store, &installed, &manifest) else {
                continue;
            };
            let mut tracker = CallbackTracker::default();
            if self
                .handshake(&mut session, &installed, &manifest, &mut tracker)
                .is_err()
            {
                session.shutdown_and_wait();
                continue;
            }
            let _ = self.consume_once_grants(&plugin_id, &tracker.consumed_once);
            let _ = self.peer.set_carrier_owner(
                &plugin_id,
                "licoup-plugin",
                None,
                false,
                "licoup-plugin",
            );
            let mut guard = self
                .residents
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            guard.insert(
                plugin_id,
                ResidentSessionEntry {
                    version: installed.version,
                    digest: installed.digest,
                    started_at_unix_ms: now_unix_ms(),
                    session,
                },
            );
        }

        let snapshot = self.build_resident_snapshot(stopped_entries);
        self.persist_resident_snapshot(&snapshot)?;
        Ok(snapshot)
    }

    /// Stop ONLY one resident plugin worker process during hot-update/rollback/uninstall,
    /// leaving all other plugins and the host untouched.
    pub fn stop_resident_plugin(&self, package_id: &str) -> Result<bool, ApplicationFailure> {
        let removed = {
            let mut guard = self
                .residents
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            guard.remove(package_id)
        };
        let Some(mut entry) = removed else {
            return Ok(false);
        };
        entry.session.shutdown_and_wait();
        let _ = self
            .peer
            .set_carrier_owner(package_id, "none", None, true, "licoup-plugin");
        let snapshot = self.build_resident_snapshot(vec![ResidentPluginEntry {
            plugin_id: package_id.to_owned(),
            version: entry.version,
            digest: entry.digest,
            pid: None,
            state: "stopped".to_owned(),
            sandbox_mode: IsolationMode::Restricted.id().to_owned(),
            started_at_unix_ms: Some(entry.started_at_unix_ms),
            stopped_at_unix_ms: Some(now_unix_ms()),
            alive: Some(false),
        }]);
        let _ = self.persist_resident_snapshot(&snapshot);
        Ok(true)
    }

    /// Cleanly stop every active resident `startup` plugin and persist stopped state.
    pub fn shutdown_resident_plugins(&self) {
        let entries: Vec<(String, ResidentSessionEntry)> = {
            let mut guard = self
                .residents
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let keys: Vec<String> = guard.keys().cloned().collect();
            keys.into_iter()
                .filter_map(|k| guard.remove(&k).map(|v| (k, v)))
                .collect()
        };
        let mut stopped = Vec::new();
        for (plugin_id, mut entry) in entries {
            entry.session.shutdown_and_wait();
            let _ = self
                .peer
                .set_carrier_owner(&plugin_id, "none", None, true, "licoup-plugin");
            stopped.push(ResidentPluginEntry {
                plugin_id,
                version: entry.version,
                digest: entry.digest,
                pid: None,
                state: "stopped".to_owned(),
                sandbox_mode: IsolationMode::Restricted.id().to_owned(),
                started_at_unix_ms: Some(entry.started_at_unix_ms),
                stopped_at_unix_ms: Some(now_unix_ms()),
                alive: Some(false),
            });
        }
        let snapshot = ResidentStateSnapshot {
            schema: RESIDENT_STATE_SCHEMA.to_owned(),
            host_pid: std::process::id(),
            updated_at_unix_ms: now_unix_ms(),
            plugins: stopped,
        };
        let _ = self.persist_resident_snapshot(&snapshot);
    }

    /// Read persisted resident plugin status and annotate each recorded PID with OS liveness.
    pub fn resident_status(&self) -> Result<ResidentStateSnapshot, ApplicationFailure> {
        let path = self.data_home.join(UI_STATE_DIR).join(RESIDENT_STATE_FILE);
        let Some(text) = read_bounded_text(&path, MAX_PERMISSION_RECORD_BYTES)? else {
            return Ok(ResidentStateSnapshot {
                schema: RESIDENT_STATE_SCHEMA.to_owned(),
                host_pid: 0,
                updated_at_unix_ms: 0,
                plugins: Vec::new(),
            });
        };
        let mut snapshot: ResidentStateSnapshot = serde_json::from_str(&text)
            .map_err(|_| refusal("extension_resident_state_invalid", STAGE))?;
        for plugin in &mut snapshot.plugins {
            plugin.alive = plugin.pid.map(os_pid_alive);
        }
        Ok(snapshot)
    }

    fn build_resident_snapshot(
        &self,
        mut extra_stopped: Vec<ResidentPluginEntry>,
    ) -> ResidentStateSnapshot {
        let guard = self
            .residents
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let mut plugins: Vec<ResidentPluginEntry> = guard
            .iter()
            .map(|(plugin_id, entry)| ResidentPluginEntry {
                plugin_id: plugin_id.clone(),
                version: entry.version.clone(),
                digest: entry.digest.clone(),
                pid: Some(entry.session.child.id()),
                state: "active".to_owned(),
                sandbox_mode: IsolationMode::Restricted.id().to_owned(),
                started_at_unix_ms: Some(entry.started_at_unix_ms),
                stopped_at_unix_ms: None,
                alive: Some(true),
            })
            .collect();
        plugins.append(&mut extra_stopped);
        ResidentStateSnapshot {
            schema: RESIDENT_STATE_SCHEMA.to_owned(),
            host_pid: std::process::id(),
            updated_at_unix_ms: now_unix_ms(),
            plugins,
        }
    }

    fn persist_resident_snapshot(
        &self,
        snapshot: &ResidentStateSnapshot,
    ) -> Result<(), ApplicationFailure> {
        let dir = self.data_home.join(UI_STATE_DIR);
        ensure_private_directory(&dir)?;
        let text = serde_json::to_string_pretty(snapshot)
            .map_err(|_| refusal("extension_resident_state_invalid", STAGE))?;
        replace_file_atomically(&dir.join(RESIDENT_STATE_FILE), &text)
    }

    fn resident_pump(&self, installed: &InstalledPackage) -> Option<Arc<BridgePump>> {
        let mut residents = self.residents.lock().unwrap_or_else(|e| e.into_inner());
        let entry = residents.get_mut(&installed.package_id)?;
        if entry.version != installed.version
            || entry.digest != installed.digest
            || !matches!(entry.session.child.try_wait(), Ok(None))
        {
            return None;
        }
        Some(entry.session.pump.clone())
    }

    /// Discover installed and enabled packages declaring `host-bridge` (`C14`)
    /// or a `licoup.ui.page-resource.v1` contribution.
    pub fn ui_catalog(&self) -> Result<Vec<HostBridgeCatalogPlugin>, ApplicationFailure> {
        let store = PackageStore::open(&paths::package_store_root(&self.data_home))?;
        let (_, installed) = store.catalogue()?;
        let mut by_id: BTreeMap<String, Vec<InstalledPackage>> = BTreeMap::new();
        for package in installed {
            by_id
                .entry(package.package_id.clone())
                .or_default()
                .push(package);
        }

        let mut plugins = Vec::new();
        for (package_id, mut versions) in by_id {
            versions
                .sort_by_key(|pkg| std::cmp::Reverse(semver::Version::parse(&pkg.version).ok()));
            let mut selected: Option<(InstalledPackage, PackageManifest)> = None;
            for pkg in versions {
                if !switched_on(store.root(), &pkg.package_id, &pkg.version)? {
                    continue;
                }
                let Ok(manifest) = store.installed_manifest(&pkg.package_id, &pkg.version) else {
                    continue;
                };
                if !is_ui_plugin(&store, &pkg, &manifest) {
                    continue;
                }
                selected = Some((pkg, manifest));
                break;
            }
            let Some((pkg, manifest)) = selected else {
                continue;
            };
            let badge_count = self
                .read_persisted_page(&package_id)?
                .map(|page| page.badge_count)
                .unwrap_or(0);
            let publisher = if pkg.trust_channel == PackageLifecycle::Verified {
                "official"
            } else {
                "thirdParty"
            };
            let entry = match &manifest.runtime {
                Runtime::Process { entry, .. } => entry.clone(),
                Runtime::Declarative { descriptor } => descriptor.clone(),
                Runtime::Service { endpoint_ref } => endpoint_ref.clone(),
                Runtime::Data => String::new(),
            };
            let icon_path = manifest
                .extensions
                .get("licoup.ui/icon")
                .and_then(Value::as_str)
                .filter(|path| is_safe_relative_bundle_path(path))
                .unwrap_or("")
                .to_owned();
            let capabilities = manifest
                .permissions
                .iter()
                .map(|perm| perm.capability.clone())
                .collect();
            plugins.push(HostBridgeCatalogPlugin {
                id: manifest.id,
                version: manifest.version,
                name: manifest.display_name,
                publisher: publisher.to_owned(),
                icon_path,
                entry,
                permissions: HostBridgeCatalogPermissions {
                    network: Vec::new(),
                    clipboard: "none",
                    capabilities,
                },
                badge_count,
                enabled: true,
            });
        }
        Ok(plugins)
    }

    /// Record a permission decision bound to an exact `(packageId, version, digest, capability)`.
    ///
    /// Used by the Unified Plugin Marketplace on explicitly approved installs and
    /// verified non-escalating hot-updates.
    pub fn record_permission_for_generation(
        &self,
        package_id: &str,
        version: &str,
        digest: &str,
        capability: &str,
        decision: PermissionDecisionKind,
    ) -> Result<PermissionDecisionRecord, ApplicationFailure> {
        let now = now_unix_ms();
        self.with_permission_lock(package_id, || {
            let mut ledger = self.load_permission_ledger(package_id)?;
            ledger.decisions.insert(
                capability.to_owned(),
                CapabilityDecisionEntry {
                    decision,
                    package_version: version.to_owned(),
                    package_digest: digest.to_owned(),
                    updated_at_unix_ms: now,
                },
            );
            self.save_permission_ledger(&ledger)
        })?;
        Ok(PermissionDecisionRecord {
            plugin_id: package_id.to_owned(),
            package_version: version.to_owned(),
            package_digest: digest.to_owned(),
            capability: capability.to_owned(),
            risk_tier: profile::capability_risk_tier(capability).as_str(),
            decision: decision.as_str().to_owned(),
            updated_at_unix_ms: now,
        })
    }

    /// Record a user permission decision (`allow-once`, `allow-always`, `deny`)
    /// for one declared capability of an installed package, scoped to the exact
    /// installed `(packageId, version, digest, capability)`.
    pub fn decide_permission(
        &self,
        package_id: &str,
        capability: &str,
        decision: PermissionDecisionKind,
    ) -> Result<PermissionDecisionRecord, ApplicationFailure> {
        let store = PackageStore::open(&paths::package_store_root(&self.data_home))?;
        let (installed, manifest) = resolve_installed_package(&store, package_id, None)?;
        if !manifest
            .permissions
            .iter()
            .any(|request| request.capability == capability)
        {
            return Err(refusal("plugin_capability_undeclared", STAGE)
                .with_field("capability")
                .with_presentation_arg("packageId", package_id)
                .with_presentation_arg("capability", capability));
        }

        let now = now_unix_ms();
        self.with_permission_lock(package_id, || {
            let mut ledger = self.load_permission_ledger(package_id)?;
            ledger.decisions.insert(
                capability.to_owned(),
                CapabilityDecisionEntry {
                    decision,
                    package_version: installed.version.clone(),
                    package_digest: installed.digest.clone(),
                    updated_at_unix_ms: now,
                },
            );
            self.save_permission_ledger(&ledger)
        })?;
        if decision != PermissionDecisionKind::AllowAlways
            && profile::capability_risk_tier(capability) == CapabilityRiskTier::High
        {
            let _ = self.reconcile_resident_plugins();
        }
        Ok(PermissionDecisionRecord {
            plugin_id: package_id.to_owned(),
            package_version: installed.version,
            package_digest: installed.digest,
            capability: capability.to_owned(),
            risk_tier: profile::capability_risk_tier(capability).as_str(),
            decision: decision.as_str().to_owned(),
            updated_at_unix_ms: now,
        })
    }

    /// Open or refresh a plugin's `licoup.ui.page-resource.v1` page.
    pub fn ui_open(
        &self,
        package_id: &str,
        version: Option<&str>,
    ) -> Result<HostBridgeOpenOutcome, ApplicationFailure> {
        let store = PackageStore::open(&paths::package_store_root(&self.data_home))?;
        let (installed, manifest) = resolve_installed_package(&store, package_id, version)?;
        manifest.admit_client(&running_client_version()?)?;

        if !is_ui_plugin(&store, &installed, &manifest) {
            return Err(refusal("plugin_ui_not_declared", STAGE)
                .with_field("profiles")
                .with_presentation_arg("packageId", package_id));
        }

        // Static / declarative contribution fallback when runtime is not Process.
        if !matches!(manifest.runtime, Runtime::Process { .. }) {
            let page = read_static_page_resource(&store, &installed, &manifest)?;
            self.persist_page(package_id, &page)?;
            return Ok(HostBridgeOpenOutcome::ready(package_id, page));
        }

        if manifest
            .permissions
            .iter()
            .any(|perm| perm.capability == profile::CAPABILITY_HOST_UI_PUBLISH)
        {
            match self.check_capability(
                &installed,
                &manifest,
                profile::CAPABILITY_HOST_UI_PUBLISH,
            )? {
                CapabilityGate::Allowed { .. } => {}
                CapabilityGate::NeedsApproval => {
                    return Ok(HostBridgeOpenOutcome::permission_request(
                        package_id,
                        profile::CAPABILITY_HOST_UI_PUBLISH,
                        "Allow this plugin to publish its interface state and badge updates.",
                    ));
                }
                CapabilityGate::Denied => {
                    return Ok(HostBridgeOpenOutcome::error(
                        package_id,
                        "plugin_capability_denied",
                    ));
                }
                CapabilityGate::Undeclared => {
                    return Ok(HostBridgeOpenOutcome::error(
                        package_id,
                        "plugin_capability_undeclared",
                    ));
                }
            }
        }

        let mut tracker = CallbackTracker::default();
        let outcome = if let Some(pump) = self.resident_pump(&installed) {
            self.run_describe_only(&pump, &installed, &manifest, &mut tracker)
        } else {
            let mut session = self.spawn_plugin_session(&store, &installed, &manifest)?;
            let res = self.run_open_exchange(&mut session, &installed, &manifest, &mut tracker);
            session.shutdown_and_wait();
            res
        };
        self.consume_once_grants(package_id, &tracker.consumed_once)?;

        match outcome {
            Ok(Some(page)) => {
                self.persist_page(package_id, &page)?;
                Ok(HostBridgeOpenOutcome::ready(package_id, page))
            }
            Ok(None) => {
                if let Some((cap, detail)) = tracker.pending_approval {
                    Ok(HostBridgeOpenOutcome::permission_request(
                        package_id, cap, detail,
                    ))
                } else if let Some(page) = self.read_persisted_page(package_id)? {
                    Ok(HostBridgeOpenOutcome::ready(package_id, page))
                } else {
                    Ok(HostBridgeOpenOutcome::error(
                        package_id,
                        "plugin_page_payload_invalid",
                    ))
                }
            }
            Err(failure) => {
                if let Some((cap, detail)) = tracker.pending_approval {
                    Ok(HostBridgeOpenOutcome::permission_request(
                        package_id, cap, detail,
                    ))
                } else {
                    Ok(HostBridgeOpenOutcome::error(package_id, failure.code))
                }
            }
        }
    }

    /// Dispatch a `ui.action` to a `host-bridge` plugin and service any `host.*`
    /// callbacks emitted during that action.
    pub fn ui_action(
        &self,
        package_id: &str,
        version: Option<&str>,
        action: UiActionRequest,
    ) -> Result<HostBridgeActionOutcome, ApplicationFailure> {
        action.validate()?;
        let store = PackageStore::open(&paths::package_store_root(&self.data_home))?;
        let (installed, manifest) = resolve_installed_package(&store, package_id, version)?;
        manifest.admit_client(&running_client_version()?)?;

        if !manifest
            .published_profiles()
            .any(|p| p == ExtensionProfile::HostBridge)
        {
            return Err(refusal("plugin_host_bridge_not_declared", STAGE)
                .with_field("profiles")
                .with_presentation_arg("packageId", package_id));
        }

        let mut tracker = CallbackTracker::default();
        let outcome = if let Some(pump) = self.resident_pump(&installed) {
            self.run_action_only(&pump, &installed, &manifest, &action, &mut tracker)
        } else {
            let mut session = self.spawn_plugin_session(&store, &installed, &manifest)?;
            let res = self.run_action_exchange(
                &mut session,
                &installed,
                &manifest,
                &action,
                &mut tracker,
            );
            session.shutdown_and_wait();
            res
        };
        self.consume_once_grants(package_id, &tracker.consumed_once)?;

        match outcome {
            Ok((maybe_page, action_result)) => {
                if let Some(page) = &maybe_page {
                    self.persist_page(package_id, page)?;
                }
                if let Some((cap, detail)) = tracker.pending_approval {
                    let risk_tier = profile::capability_risk_tier(&cap).as_str();
                    return Ok(HostBridgeActionOutcome {
                        plugin_id: package_id.to_owned(),
                        status: "permission_request",
                        page: maybe_page.or(self.read_persisted_page(package_id)?),
                        action_result,
                        permission_capability: Some(cap),
                        permission_risk_tier: Some(risk_tier),
                        permission_detail: Some(detail),
                        error_code: None,
                    });
                }
                let page = match maybe_page {
                    Some(page) => Some(page),
                    None => self.read_persisted_page(package_id)?,
                };
                Ok(HostBridgeActionOutcome {
                    plugin_id: package_id.to_owned(),
                    status: "ready",
                    page,
                    action_result,
                    permission_capability: None,
                    permission_risk_tier: None,
                    permission_detail: None,
                    error_code: None,
                })
            }
            Err(failure) => {
                if let Some((cap, detail)) = tracker.pending_approval {
                    let risk_tier = profile::capability_risk_tier(&cap).as_str();
                    Ok(HostBridgeActionOutcome {
                        plugin_id: package_id.to_owned(),
                        status: "permission_request",
                        page: self.read_persisted_page(package_id)?,
                        action_result: Value::Null,
                        permission_capability: Some(cap),
                        permission_risk_tier: Some(risk_tier),
                        permission_detail: Some(detail),
                        error_code: None,
                    })
                } else {
                    Ok(HostBridgeActionOutcome {
                        plugin_id: package_id.to_owned(),
                        status: "error",
                        page: self.read_persisted_page(package_id)?,
                        action_result: Value::Null,
                        permission_capability: None,
                        permission_risk_tier: None,
                        permission_detail: None,
                        error_code: Some(failure.code),
                    })
                }
            }
        }
    }

    /// Read or mutate persisted `CollaborationRunSnapshot` projections.
    pub fn collaboration_runs(
        &self,
        conversation_id: Option<&str>,
        run_id: Option<&str>,
        revision: Option<u64>,
        command: Option<Value>,
    ) -> Result<CollaborationRunsOutcome, ApplicationFailure> {
        if let (Some(run_id), Some(revision)) = (run_id, revision) {
            if !is_safe_storage_id(run_id) {
                return Err(refusal("collaboration_run_payload_invalid", STAGE).with_field("runId"));
            }
            let rev_path = self.collab_revision_path(run_id, revision);
            let Some(text) = read_bounded_text(&rev_path, MAX_COLLAB_RECORD_BYTES)? else {
                return Err(refusal("collaboration_revision_not_found", STAGE)
                    .with_field("revision")
                    .with_presentation_arg("runId", run_id));
            };
            let graph: Value = serde_json::from_str(&text)
                .map_err(|_| refusal("collaboration_run_payload_invalid", STAGE))?;
            let snapshot = self.find_snapshot_by_run_id(run_id)?;
            return Ok(CollaborationRunsOutcome {
                snapshot,
                graph: Some(graph),
                command_result: None,
            });
        }

        if let Some(cmd) = command {
            let Some(run_id) = run_id else {
                return Err(refusal("collaboration_command_invalid", STAGE).with_field("runId"));
            };
            if !is_safe_storage_id(run_id) {
                return Err(refusal("collaboration_run_payload_invalid", STAGE).with_field("runId"));
            }
            return self.apply_collaboration_command(run_id, cmd);
        }

        if let Some(conversation_id) = conversation_id {
            if !is_safe_storage_id(conversation_id) {
                return Err(refusal("collaboration_run_payload_invalid", STAGE)
                    .with_field("conversationId"));
            }
            let path = self.collab_conversation_path(conversation_id);
            let Some(text) = read_bounded_text(&path, MAX_COLLAB_RECORD_BYTES)? else {
                return Ok(CollaborationRunsOutcome {
                    snapshot: None,
                    graph: None,
                    command_result: None,
                });
            };
            let snapshot: Value = serde_json::from_str(&text)
                .map_err(|_| refusal("collaboration_run_payload_invalid", STAGE))?;
            let graph = snapshot.get("graph").cloned();
            return Ok(CollaborationRunsOutcome {
                snapshot: Some(snapshot),
                graph,
                command_result: None,
            });
        }

        if let Some(run_id) = run_id {
            if !is_safe_storage_id(run_id) {
                return Err(refusal("collaboration_run_payload_invalid", STAGE).with_field("runId"));
            }
            let snapshot = self.find_snapshot_by_run_id(run_id)?;
            let graph = snapshot
                .as_ref()
                .and_then(|value| value.get("graph").cloned());
            return Ok(CollaborationRunsOutcome {
                snapshot,
                graph,
                command_result: None,
            });
        }

        Err(refusal("collaboration_query_invalid", STAGE).with_field("conversationId"))
    }

    // -----------------------------------------------------------------------
    // Bidirectional JSON-RPC 2.0 exchange
    // -----------------------------------------------------------------------

    fn run_open_exchange(
        &self,
        session: &mut PluginSession,
        installed: &InstalledPackage,
        manifest: &PackageManifest,
        tracker: &mut CallbackTracker,
    ) -> Result<Option<PageResourceDocument>, ApplicationFailure> {
        self.handshake(session, installed, manifest, tracker)?;
        self.run_describe_only(&session.pump, installed, manifest, tracker)
    }

    fn run_describe_only(
        &self,
        session: &BridgePump,
        installed: &InstalledPackage,
        manifest: &PackageManifest,
        tracker: &mut CallbackTracker,
    ) -> Result<Option<PageResourceDocument>, ApplicationFailure> {
        let describe_res = self.call_extension(
            session,
            profile::METHOD_UI_DESCRIBE,
            json!({
                "pluginId": manifest.id,
                "pluginVersion": manifest.version,
            }),
            installed,
            manifest,
            tracker,
        )?;
        if let Some(page_val) = extract_page_from_response(&describe_res) {
            let page = PageResourceDocument::from_value(page_val)?;
            if page.plugin_id != manifest.id {
                return Err(refusal("plugin_page_payload_invalid", STAGE).with_field("pluginId"));
            }
            return Ok(Some(page));
        }
        Ok(tracker.last_published_page.clone())
    }

    fn run_action_exchange(
        &self,
        session: &mut PluginSession,
        installed: &InstalledPackage,
        manifest: &PackageManifest,
        action: &UiActionRequest,
        tracker: &mut CallbackTracker,
    ) -> Result<(Option<PageResourceDocument>, Value), ApplicationFailure> {
        self.handshake(session, installed, manifest, tracker)?;
        self.run_action_only(&session.pump, installed, manifest, action, tracker)
    }

    fn run_action_only(
        &self,
        session: &BridgePump,
        installed: &InstalledPackage,
        manifest: &PackageManifest,
        action: &UiActionRequest,
        tracker: &mut CallbackTracker,
    ) -> Result<(Option<PageResourceDocument>, Value), ApplicationFailure> {
        let params = serde_json::to_value(action)
            .map_err(|_| refusal("ui_action_invalid", STAGE).with_field("action"))?;
        let action_result = self.call_extension(
            session,
            profile::METHOD_UI_ACTION,
            params,
            installed,
            manifest,
            tracker,
        )?;
        let page = if let Some(page_val) = extract_page_from_response(&action_result) {
            let page = PageResourceDocument::from_value(page_val)?;
            if page.plugin_id != manifest.id {
                return Err(refusal("plugin_page_payload_invalid", STAGE).with_field("pluginId"));
            }
            Some(page)
        } else {
            tracker.last_published_page.clone()
        };
        Ok((page, action_result))
    }

    fn handshake(
        &self,
        session: &mut PluginSession,
        installed: &InstalledPackage,
        manifest: &PackageManifest,
        tracker: &mut CallbackTracker,
    ) -> Result<(), ApplicationFailure> {
        let profiles: Vec<Value> = manifest
            .profiles
            .iter()
            .map(|p| {
                json!({
                    "id": p.id,
                    "major": p.major,
                    "capabilities": p.capabilities,
                })
            })
            .collect();
        let init_res = self.call_extension(
            &session.pump,
            profile::METHOD_INITIALIZE,
            json!({
                "protocol": {
                    "major": HOST_CONTRACT_RANGE.major,
                    "minimumMinor": HOST_CONTRACT_RANGE.minimum_minor,
                },
                "maxFrameBytes": DEFAULT_MAX_FRAME_BYTES,
                "profiles": profiles,
                "pluginId": manifest.id,
                "pluginVersion": manifest.version,
                "writeRoot": session.write_root.to_string_lossy(),
            }),
            installed,
            manifest,
            tracker,
        )?;
        if let Some(methods_array) = init_res.get("methods").and_then(Value::as_array) {
            let declared = DeclaredMethods::new(methods_array.iter().filter_map(Value::as_str));
            let availability = ExtensionProfile::HostBridge
                .contract_profile()
                .check(&declared);
            if let Some(failure) = availability.refusal(&manifest.id, ExtensionProfile::HostBridge)
            {
                return Err(failure);
            }
        }
        let _ = self.call_extension(
            &session.pump,
            profile::METHOD_READY,
            json!({}),
            installed,
            manifest,
            tracker,
        )?;
        Ok(())
    }

    fn call_extension(
        &self,
        session: &BridgePump,
        method: &str,
        params: Value,
        _installed: &InstalledPackage,
        _manifest: &PackageManifest,
        tracker: &mut CallbackTracker,
    ) -> Result<Value, ApplicationFailure> {
        let response = session.request(
            method,
            params,
            Duration::from_millis(DEFAULT_BRIDGE_TIMEOUT_MS),
        );
        let mut shared = session.tracker.lock().unwrap_or_else(|e| e.into_inner());
        if shared.pending_approval.is_some() {
            tracker.pending_approval = shared.pending_approval.take();
        }
        if shared.last_published_page.is_some() {
            tracker.last_published_page = shared.last_published_page.take();
        }
        response
    }

    fn dispatch_callback(
        &self,
        frame: Value,
        installed: &InstalledPackage,
        manifest: &PackageManifest,
        pump: &BridgePump,
    ) -> Result<(), ApplicationFailure> {
        let method = frame["method"]
            .as_str()
            .ok_or_else(|| refusal("extension_carrier_protocol", STAGE))?;
        let mut local = CallbackTracker::default();
        let response = self.handle_host_callback(
            method,
            frame["params"].clone(),
            installed,
            manifest,
            &mut local,
        );
        self.consume_once_grants(&manifest.id, &local.consumed_once)?;
        {
            let mut tracker = pump.tracker.lock().unwrap_or_else(|e| e.into_inner());
            if local.pending_approval.is_some() {
                tracker.pending_approval = local.pending_approval;
            }
            if local.last_published_page.is_some() {
                tracker.last_published_page = local.last_published_page;
            }
        }
        if let Some(id) = frame.get("id") {
            let reply = match response {
                Ok(result) => json!({"jsonrpc":JSONRPC_VERSION,"id":id,"result":result}),
                Err(err) => {
                    let mut data = json!({"reasonCode":err.code,"stage":err.stage});
                    if let Some(cap) = callback_capability(method) {
                        data["capability"] = json!(cap);
                        data["riskTier"] = json!(profile::capability_risk_tier(cap).as_str());
                    }
                    json!({"jsonrpc":JSONRPC_VERSION,"id":id,"error":{"code":-32003,"message":err.code,"data":data}})
                }
            };
            pump.send_frame(&reply)?;
        }
        Ok(())
    }

    fn handle_host_callback(
        &self,
        method: &str,
        params: Value,
        installed: &InstalledPackage,
        manifest: &PackageManifest,
        tracker: &mut CallbackTracker,
    ) -> Result<Value, ApplicationFailure> {
        let Some(capability) = callback_capability(method) else {
            return Err(refusal("plugin_host_method_unknown", STAGE).with_field("method"));
        };

        match self.check_capability(installed, manifest, capability)? {
            CapabilityGate::Undeclared => {
                return Err(refusal("plugin_capability_undeclared", STAGE)
                    .with_field("capability")
                    .with_presentation_arg("capability", capability));
            }
            CapabilityGate::Denied => {
                return Err(refusal("plugin_capability_denied", STAGE)
                    .with_field("capability")
                    .with_presentation_arg("capability", capability));
            }
            CapabilityGate::NeedsApproval => {
                if tracker.pending_approval.is_none() {
                    tracker.pending_approval = Some((
                        capability.to_owned(),
                        format!(
                            "Plugin {} requested {} capability {capability}.",
                            manifest.id,
                            profile::capability_risk_tier(capability).as_str()
                        ),
                    ));
                }
                return Err(refusal("plugin_permission_required", STAGE)
                    .with_field("capability")
                    .with_presentation_arg("capability", capability));
            }
            CapabilityGate::Allowed { consume_once } => {
                if consume_once {
                    tracker.consumed_once.insert(capability.to_owned());
                }
            }
        }

        match method {
            profile::METHOD_HOST_UI_PUBLISH => {
                let raw_page = if params.get("page").is_some() {
                    params.get("page").cloned().unwrap_or(Value::Null)
                } else {
                    params
                };
                let page = PageResourceDocument::from_value(raw_page)?;
                if page.plugin_id != manifest.id {
                    return Err(
                        refusal("plugin_page_payload_invalid", STAGE).with_field("pluginId")
                    );
                }
                self.persist_page(&manifest.id, &page)?;
                tracker.last_published_page = Some(page.clone());
                Ok(json!({
                    "ok": true,
                    "generation": page.generation,
                    "badgeCount": page.badge_count,
                }))
            }
            profile::METHOD_HOST_AGENT_EXECUTE => {
                let request: HostAgentExecuteRequest = serde_json::from_value(params)
                    .map_err(|_| refusal("host_agent_execute_invalid", STAGE))?;
                let result = self
                    .executor
                    .execute(&self.data_home, &manifest.id, &request)?;
                serde_json::to_value(result)
                    .map_err(|_| refusal("host_agent_execute_invalid", STAGE))
            }
            profile::METHOD_HOST_AGENT_CANCEL => {
                let request: HostAgentCancelRequest = serde_json::from_value(params)
                    .map_err(|_| refusal("host_agent_cancel_invalid", STAGE))?;
                self.executor
                    .cancel(&self.data_home, &manifest.id, &request)
            }
            profile::METHOD_HOST_COLLABORATION_UPSERT => {
                let request = HostCollaborationUpsertRequest::from_params(params)?;
                self.persist_collaboration_snapshot(&request.snapshot)
            }
            profile::METHOD_HOST_PROJECT_UPSERT_VIRTUAL_NODE
            | profile::METHOD_HOST_PROJECT_UPSERT_VIRTUAL_NODE_SNAKE => {
                let request: HostProjectUpsertVirtualNodeRequest =
                    serde_json::from_value(params)
                        .map_err(|_| refusal("host_project_virtual_node_invalid", STAGE))?;
                self.upsert_project_virtual_node(installed, manifest, &request, tracker)
            }
            profile::METHOD_HOST_NOTIFY_POST => {
                let request: HostNotifyPostRequest = serde_json::from_value(params)
                    .map_err(|_| refusal("host_notify_invalid", STAGE))?;
                request.validate()?;
                self.append_notice(&manifest.id, &request)
            }
            profile::METHOD_HOST_CUSTODY_GET => {
                let request: HostCustodyRefRequest = serde_json::from_value(params)
                    .map_err(|_| refusal("host_custody_ref_invalid", STAGE))?;
                request.validate()?;
                match self.custody.get(&manifest.id, &request.ref_name)? {
                    Some(secret) => {
                        let encoded = encode_secret_b64(&secret);
                        Ok(json!({ "found": true, "secretBase64": &*encoded }))
                    }
                    None => Ok(json!({ "found": false })),
                }
            }
            profile::METHOD_HOST_CUSTODY_SET => {
                let request: HostCustodySetRequest = serde_json::from_value(params)
                    .map_err(|_| refusal("host_custody_payload_invalid", STAGE))?;
                request.validate()?;
                let secret = decode_secret_b64(&request.secret_base64)?;
                self.custody.set(&manifest.id, &request.ref_name, &secret)?;
                Ok(json!({ "ok": true }))
            }
            profile::METHOD_HOST_CUSTODY_SET_IF_ABSENT => {
                let request: HostCustodySetRequest = serde_json::from_value(params)
                    .map_err(|_| refusal("host_custody_payload_invalid", STAGE))?;
                request.validate()?;
                let secret = decode_secret_b64(&request.secret_base64)?;
                let stored =
                    self.custody
                        .set_if_absent(&manifest.id, &request.ref_name, &secret)?;
                Ok(json!({ "stored": stored }))
            }
            profile::METHOD_HOST_CUSTODY_DELETE => {
                let request: HostCustodyRefRequest = serde_json::from_value(params)
                    .map_err(|_| refusal("host_custody_ref_invalid", STAGE))?;
                request.validate()?;
                self.custody.delete(&manifest.id, &request.ref_name)?;
                Ok(json!({ "ok": true }))
            }
            profile::METHOD_HOST_CUSTODY_DELETE_IF_MATCHES => {
                let request: HostCustodyDeleteIfMatchesRequest = serde_json::from_value(params)
                    .map_err(|_| refusal("host_custody_payload_invalid", STAGE))?;
                request.validate()?;
                let expected = decode_secret_b64(&request.expected_base64)?;
                let deleted =
                    self.custody
                        .delete_if_matches(&manifest.id, &request.ref_name, &expected)?;
                Ok(json!({ "deleted": deleted }))
            }
            profile::METHOD_HOST_PEER_STATUS => {
                let status = self.peer.status(&manifest.id)?;
                serde_json::to_value(status).map_err(|_| refusal("host_peer_record_invalid", STAGE))
            }
            profile::METHOD_HOST_PEER_SYNC_COORDINATION => {
                let request: HostPeerSyncCoordinationRequest = serde_json::from_value(params)
                    .map_err(|_| refusal("host_peer_request_invalid", STAGE))?;
                let updated = self.peer.sync_coordination(&manifest.id, &request)?;
                serde_json::to_value(updated)
                    .map_err(|_| refusal("host_peer_record_invalid", STAGE))
            }
            profile::METHOD_HOST_PEER_REQUEST_HANDOFF => {
                let request: HostPeerHandoffRequest = serde_json::from_value(params)
                    .map_err(|_| refusal("host_peer_request_invalid", STAGE))?;
                let result: PeerHandoffResult =
                    self.peer.request_handoff(&manifest.id, &request)?;
                serde_json::to_value(result).map_err(|_| refusal("host_peer_record_invalid", STAGE))
            }
            _ => unreachable!("matched above"),
        }
    }

    // -----------------------------------------------------------------------
    // Process spawning under existing PackagePrograms + confinement seam
    // -----------------------------------------------------------------------

    fn spawn_plugin_session(
        &self,
        store: &PackageStore,
        installed: &InstalledPackage,
        manifest: &PackageManifest,
    ) -> Result<PluginSession, ApplicationFailure> {
        let instance_id = format!("hb-{}", uuid::Uuid::new_v4().simple());
        let market_data_dir = crate::marketplace::installer::resolve_marketplace_data_dir(
            &self.data_home,
            &manifest.id,
        );
        let mut programs = PackagePrograms::new(store.clone())
            .with_env("LICOUP_PLUGIN_ID", &manifest.id)
            .with_env("LICOUP_PLUGIN_VERSION", &manifest.version);
        if let Some(ref data_dir) = market_data_dir {
            programs = programs.with_write_root(data_dir.clone());
        }
        let profiles: Vec<String> = manifest.profiles.iter().map(|p| p.id.clone()).collect();
        let resolved = programs.program_for(
            &installed.package_id,
            &installed.version,
            &instance_id,
            &profiles,
        )?;
        let mode = self.effective_mode(installed);
        let confinement_root = if market_data_dir.is_some() {
            self.data_home.as_path()
        } else {
            store.root()
        };
        let validated = confinement::validate_program(mode, confinement_root, &resolved)?;
        let write_root = validated.write_root.clone();
        let network_grant = self.resolve_network_grant(installed, manifest)?;
        let platform_confinement = PlatformConfinement::detect();
        let (mut command, _support) =
            confinement::build_command(mode, network_grant, &validated, &platform_confinement)?;
        command
            .env("LICOUP_EXTENSION_WRITE_ROOT", &write_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = command
            .spawn()
            .map_err(|_| refusal("extension_carrier_crashed", STAGE).with_field("runtime.entry"))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| refusal("extension_carrier_crashed", STAGE).with_field("stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| refusal("extension_carrier_crashed", STAGE).with_field("stdout"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| refusal("extension_carrier_crashed", STAGE).with_field("stderr"))?;

        let pump = Arc::new(BridgePump {
            next_id: std::sync::atomic::AtomicU64::new(1),
            stdin: Mutex::new(Some(stdin)),
            pending: Mutex::default(),
            tracker: Mutex::default(),
            executing: Default::default(),
        });
        // Workers must not own the resident map: it owns the child and its pipes.
        let callbacks = Arc::new(Self::with_executor(
            &self.data_home,
            None,
            self.executor.clone(),
        )?);
        let worker = |agent: bool| {
            let (tx, rx) = mpsc::sync_channel::<Value>(if agent { 1 } else { 32 });
            let (pump, host, installed, manifest) = (
                pump.clone(),
                callbacks.clone(),
                installed.clone(),
                manifest.clone(),
            );
            thread::spawn(move || {
                for frame in rx {
                    let outcome = host.dispatch_callback(frame, &installed, &manifest, &pump);
                    if agent {
                        pump.executing
                            .fetch_sub(1, std::sync::atomic::Ordering::Release);
                    }
                    if let Err(err) = outcome {
                        pump.close(err);
                        break;
                    }
                }
            });
            tx
        };
        let general = worker(false);
        let agents = worker(true);
        let reader_pump = pump.clone();
        let stdout_thread = thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let outcome = reader_pump.read_frames(&mut reader, general, agents);
            reader_pump.close(outcome);
        });

        let stderr_tail = Arc::new(Mutex::new(String::new()));
        let stderr_tail_writer = Arc::clone(&stderr_tail);
        let stderr_thread = thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut buf = Vec::new();
            while let Ok(read) = read_bounded_line(&mut reader, MAX_LOG_LINE_BYTES, &mut buf) {
                if read == 0 {
                    break;
                }
                if let Ok(mut guard) = stderr_tail_writer.lock() {
                    let chunk = String::from_utf8_lossy(&buf);
                    guard.push_str(&chunk);
                    if guard.len() > 4096 {
                        let cut = guard.len() - 4096;
                        guard.drain(..cut);
                    }
                }
                buf.clear();
            }
        });

        Ok(PluginSession {
            child,
            pump,
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
            write_root,
        })
    }

    fn resolve_network_grant(
        &self,
        installed: &InstalledPackage,
        manifest: &PackageManifest,
    ) -> Result<NetworkGrant, ApplicationFailure> {
        match self.check_capability(
            installed,
            manifest,
            profile::CAPABILITY_HOST_NETWORK_OUTBOUND,
        )? {
            CapabilityGate::Allowed {
                consume_once: false,
            } => Ok(NetworkGrant::Outbound),
            CapabilityGate::Allowed { consume_once: true } => {
                if self
                    .try_consume_once_grant(installed, profile::CAPABILITY_HOST_NETWORK_OUTBOUND)?
                {
                    Ok(NetworkGrant::Outbound)
                } else {
                    Ok(NetworkGrant::Denied)
                }
            }
            CapabilityGate::Undeclared | CapabilityGate::Denied | CapabilityGate::NeedsApproval => {
                Ok(NetworkGrant::Denied)
            }
        }
    }

    // -----------------------------------------------------------------------
    // Permission ledger & atomic persistence helpers
    // -----------------------------------------------------------------------

    fn permission_path(&self, package_id: &str) -> PathBuf {
        self.data_home
            .join(PERMISSIONS_DIR)
            .join(format!("{package_id}.json"))
    }

    fn load_permission_ledger(
        &self,
        package_id: &str,
    ) -> Result<PermissionLedger, ApplicationFailure> {
        let path = self.permission_path(package_id);
        let Some(text) = read_bounded_text(&path, MAX_PERMISSION_RECORD_BYTES)? else {
            return Ok(PermissionLedger {
                schema_version: PERMISSION_RECORD_SCHEMA.to_owned(),
                package_id: package_id.to_owned(),
                decisions: BTreeMap::new(),
            });
        };
        serde_json::from_str(&text)
            .map_err(|_| refusal("extension_permission_record_invalid", STAGE))
    }

    fn save_permission_ledger(&self, ledger: &PermissionLedger) -> Result<(), ApplicationFailure> {
        let text = serde_json::to_string_pretty(ledger)
            .map_err(|_| refusal("extension_permission_record_invalid", STAGE))?;
        replace_file_atomically(&self.permission_path(&ledger.package_id), &text)
    }

    fn check_capability(
        &self,
        installed: &InstalledPackage,
        manifest: &PackageManifest,
        capability: &str,
    ) -> Result<CapabilityGate, ApplicationFailure> {
        let Some(declared) = manifest
            .permissions
            .iter()
            .find(|request| request.capability == capability)
        else {
            return Ok(CapabilityGate::Undeclared);
        };
        let ledger = self.load_permission_ledger(&manifest.id)?;
        if let Some(entry) = ledger.decisions.get(capability)
            && entry.package_version == installed.version
            && entry.package_digest == installed.digest
        {
            return Ok(match entry.decision {
                PermissionDecisionKind::AllowAlways => CapabilityGate::Allowed {
                    consume_once: false,
                },
                PermissionDecisionKind::AllowOnce => CapabilityGate::Allowed { consume_once: true },
                PermissionDecisionKind::Deny => CapabilityGate::Denied,
            });
        }
        // High-risk capabilities are unconditionally default-deny until an explicit
        // user grant is persisted for the exact (pluginId, version, digest, capability).
        if profile::capability_risk_tier(capability) == CapabilityRiskTier::High {
            return Ok(CapabilityGate::NeedsApproval);
        }
        let trusted_local_import = installed.source == PackageSource::LocalImport
            && installed.trust_channel == PackageLifecycle::LocalApproved
            && installed
                .permissions
                .iter()
                .any(|p| p.capability == declared.capability && p.scope == declared.scope);
        if trusted_local_import {
            Ok(CapabilityGate::Allowed {
                consume_once: false,
            })
        } else {
            Ok(CapabilityGate::NeedsApproval)
        }
    }

    fn permission_lock_path(&self, package_id: &str) -> PathBuf {
        self.data_home
            .join(PERMISSIONS_DIR)
            .join(format!(".{package_id}.lock"))
    }

    fn with_permission_lock<T>(
        &self,
        package_id: &str,
        action: impl FnOnce() -> Result<T, ApplicationFailure>,
    ) -> Result<T, ApplicationFailure> {
        static IN_PROCESS_LOCK: Mutex<()> = Mutex::new(());
        let _mem_guard = IN_PROCESS_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let lock_path = self.permission_lock_path(package_id);
        if let Some(parent) = lock_path.parent() {
            ensure_private_directory(parent)?;
        }
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|_| refusal("extension_permission_record_invalid", STAGE))?;
        lock_file
            .lock_exclusive()
            .map_err(|_| refusal("extension_permission_record_invalid", STAGE))?;
        let outcome = action();
        let _ = lock_file.unlock();
        outcome
    }

    fn try_consume_once_grant(
        &self,
        installed: &InstalledPackage,
        capability: &str,
    ) -> Result<bool, ApplicationFailure> {
        self.with_permission_lock(&installed.package_id, || {
            let mut ledger = self.load_permission_ledger(&installed.package_id)?;
            let matches = ledger.decisions.get(capability).is_some_and(|entry| {
                entry.package_version == installed.version
                    && entry.package_digest == installed.digest
                    && entry.decision == PermissionDecisionKind::AllowOnce
            });
            if !matches {
                return Ok(false);
            }
            ledger.decisions.remove(capability);
            self.save_permission_ledger(&ledger)?;
            Ok(true)
        })
    }

    fn consume_once_grants(
        &self,
        package_id: &str,
        used_capabilities: &BTreeSet<String>,
    ) -> Result<(), ApplicationFailure> {
        if used_capabilities.is_empty() {
            return Ok(());
        }
        self.with_permission_lock(package_id, || {
            let mut ledger = self.load_permission_ledger(package_id)?;
            let mut changed = false;
            for cap in used_capabilities {
                if ledger
                    .decisions
                    .get(cap)
                    .is_some_and(|entry| entry.decision == PermissionDecisionKind::AllowOnce)
                {
                    ledger.decisions.remove(cap);
                    changed = true;
                }
            }
            if changed {
                self.save_permission_ledger(&ledger)?;
            }
            Ok(())
        })
    }

    fn page_path(&self, package_id: &str) -> PathBuf {
        self.data_home
            .join(UI_STATE_DIR)
            .join(format!("{package_id}.json"))
    }

    fn read_persisted_page(
        &self,
        package_id: &str,
    ) -> Result<Option<PageResourceDocument>, ApplicationFailure> {
        let Some(text) = read_bounded_text(&self.page_path(package_id), MAX_PAGE_RESOURCE_BYTES)?
        else {
            return Ok(None);
        };
        let value: Value = serde_json::from_str(&text)
            .map_err(|_| refusal("plugin_page_payload_invalid", STAGE))?;
        Ok(Some(PageResourceDocument::from_value(value)?))
    }

    fn persist_page(
        &self,
        package_id: &str,
        page: &PageResourceDocument,
    ) -> Result<(), ApplicationFailure> {
        page.validate()?;
        let text = serde_json::to_string_pretty(page)
            .map_err(|_| refusal("plugin_page_payload_invalid", STAGE))?;
        replace_file_atomically(&self.page_path(package_id), &text)
    }

    fn upsert_project_virtual_node(
        &self,
        installed: &InstalledPackage,
        manifest: &PackageManifest,
        request: &HostProjectUpsertVirtualNodeRequest,
        tracker: &mut CallbackTracker,
    ) -> Result<Value, ApplicationFailure> {
        request.validate()?;

        if request.wakeup_policy == HostWakeupPolicy::AutoDispatch {
            match self.check_capability(
                installed,
                manifest,
                profile::CAPABILITY_HOST_AGENT_EXECUTE,
            )? {
                CapabilityGate::Undeclared => {
                    return Err(refusal("plugin_capability_undeclared", STAGE)
                        .with_field("capability")
                        .with_presentation_arg(
                            "capability",
                            profile::CAPABILITY_HOST_AGENT_EXECUTE,
                        ));
                }
                CapabilityGate::Denied => {
                    return Err(refusal("plugin_capability_denied", STAGE)
                        .with_field("capability")
                        .with_presentation_arg(
                            "capability",
                            profile::CAPABILITY_HOST_AGENT_EXECUTE,
                        ));
                }
                CapabilityGate::NeedsApproval => {
                    if tracker.pending_approval.is_none() {
                        tracker.pending_approval = Some((
                            profile::CAPABILITY_HOST_AGENT_EXECUTE.to_owned(),
                            format!(
                                "Plugin {} requested high capability {} for auto_dispatch wakeup.",
                                manifest.id,
                                profile::CAPABILITY_HOST_AGENT_EXECUTE
                            ),
                        ));
                    }
                    return Err(refusal("plugin_permission_required", STAGE)
                        .with_field("capability")
                        .with_presentation_arg(
                            "capability",
                            profile::CAPABILITY_HOST_AGENT_EXECUTE,
                        ));
                }
                CapabilityGate::Allowed { consume_once } => {
                    if consume_once {
                        tracker
                            .consumed_once
                            .insert(profile::CAPABILITY_HOST_AGENT_EXECUTE.to_owned());
                    }
                }
            }
        }

        let org_scope = resolve_plugin_org_scope(
            &manifest.id,
            request.organization_id.as_deref(),
            request.authority_ref.as_deref(),
        )?;
        let authority = lico_project::AuthorityReference::declare(
            lico_project::AuthorityKind::Grant,
            format!("extension:{}:org:{org_scope}", manifest.id),
        )
        .map_err(map_project_failure)?;
        let authority_dir = PluginScopedProjectAuthority {
            granted: authority.clone(),
        };

        let project_id =
            lico_project::ProjectId::declare(normalize_project_identifier(&request.project_id))
                .map_err(map_project_failure)?;
        let plan_id = lico_project::PlanId::declare(normalize_project_identifier(&request.plan_id))
            .map_err(map_project_failure)?;
        let raw_workspace_id = request
            .workspace_id
            .as_deref()
            .map(normalize_project_identifier)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_owned());
        let workspace_id = lico_project::WorkspaceId::declare(encode_scoped_workspace_id(
            &manifest.id,
            &org_scope,
            &raw_workspace_id,
        ))
        .map_err(map_project_failure)?;

        let (authorized_root, rebind_authorized_root) = match request
            .workspace_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(explicit_root) => {
                let p = Path::new(explicit_root);
                if !p.is_absolute() {
                    return Err(refusal("host_project_virtual_node_invalid", STAGE)
                        .with_field("workspacePath"));
                }
                if request.wakeup_policy == HostWakeupPolicy::AutoDispatch && !p.is_dir() {
                    return Err(refusal("host_agent_workspace_unavailable", STAGE)
                        .with_field("workspacePath"));
                }
                let declared = lico_project::AuthorizedRoot::declare(explicit_root)
                    .map_err(map_project_failure)?;
                (declared, true)
            }
            None => {
                if request.wakeup_policy == HostWakeupPolicy::AutoDispatch {
                    return Err(refusal("host_agent_workspace_unavailable", STAGE)
                        .with_field("workspacePath"));
                }
                let staging = self
                    .data_home
                    .join("client-state")
                    .join("project-plan")
                    .join("unbound-workspaces")
                    .join(&manifest.id)
                    .join(project_id.as_str());
                let declared =
                    lico_project::AuthorizedRoot::declare(staging.to_string_lossy().into_owned())
                        .map_err(map_project_failure)?;
                (declared, false)
            }
        };

        let source = lico_project::SourceIdentity {
            source_id: lico_project::SourceId::declare(normalize_project_identifier(
                &request.source.source_id,
            ))
            .map_err(map_project_failure)?,
            source_kind: lico_project::SourceKind::declare(normalize_project_identifier(
                &request.source.source_kind,
            ))
            .map_err(map_project_failure)?,
            locator: lico_project::SourceLocator::declare(request.source.locator.trim())
                .map_err(map_project_failure)?,
        };

        let work_item_id = lico_project::WorkItemId::declare(normalize_project_identifier(
            &request.virtual_node.work_item_id,
        ))
        .map_err(map_project_failure)?;
        let outcome_text = request
            .virtual_node
            .outcome
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                request
                    .virtual_node
                    .title
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| {
                request
                    .virtual_node
                    .prompt
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| work_item_id.as_str())
            .to_owned();
        let acceptance = if request.virtual_node.acceptance.is_empty() {
            vec![format!(
                "Organizational virtual node {} satisfied.",
                work_item_id
            )]
        } else {
            request.virtual_node.acceptance.clone()
        };
        let mut roles = Vec::with_capacity(request.virtual_node.roles.len());
        for role in &request.virtual_node.roles {
            let scope = lico_project::RoleScope::parse(role.scope.trim()).ok_or_else(|| {
                refusal("host_project_virtual_node_invalid", STAGE)
                    .with_field("virtualNode.roles.scope")
            })?;
            let capability = match &role.capability {
                Some(cap) => Some(
                    lico_project::CapabilityId::declare(normalize_project_identifier(cap))
                        .map_err(map_project_failure)?,
                ),
                None => None,
            };
            roles.push(lico_project::RoleReference {
                role_id: lico_project::RoleId::declare(normalize_project_identifier(&role.role_id))
                    .map_err(map_project_failure)?,
                scope,
                capability,
            });
        }
        let source_anchor = request
            .virtual_node
            .source_anchor
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("node:{}", work_item_id.as_str()));

        let display_name = request
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                request
                    .virtual_node
                    .title
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| project_id.as_str())
            .to_owned();

        let wakeup_policy = match request.wakeup_policy {
            HostWakeupPolicy::NotifyOnly => lico_project::VirtualNodeWakeupPolicy::NotifyOnly,
            HostWakeupPolicy::ProjectAndConfirm => {
                lico_project::VirtualNodeWakeupPolicy::ProjectAndConfirm
            }
            HostWakeupPolicy::AutoDispatch => lico_project::VirtualNodeWakeupPolicy::AutoDispatch,
        };

        let store = lico_project::ProjectIdentityStore::open(&self.data_home)
            .map_err(map_project_failure)?;
        let upsert_outcome = store
            .upsert_virtual_node(
                &authority_dir,
                &lico_project::VirtualNodeUpsertRequest {
                    project_id,
                    display_name,
                    authorized_root,
                    rebind_authorized_root,
                    workspace_id,
                    plan_id,
                    authority,
                    expected_revision: request.expected_revision,
                    source,
                    work_item: lico_project::PlanWorkItem {
                        work_item_id,
                        outcome: outcome_text,
                        acceptance,
                        inputs: Vec::new(),
                        roles,
                        source_anchor,
                    },
                    wakeup_policy,
                },
            )
            .map_err(map_project_failure)?;

        Ok(json!({
            "ok": true,
            "projectId": upsert_outcome.project_id.as_str(),
            "planId": upsert_outcome.plan_id.as_str(),
            "workItemId": upsert_outcome.work_item_id.as_str(),
            "sourceId": upsert_outcome.source_id.as_str(),
            "wakeupPolicy": upsert_outcome.wakeup_policy.as_str(),
            "revision": upsert_outcome.revision,
            "digest": upsert_outcome.digest,
            "applied": upsert_outcome.applied,
            "replayed": upsert_outcome.replayed,
            "projected": upsert_outcome.projected,
        }))
    }

    /// Read only the bounded tail, newest notice first.
    pub fn notices(&self, plugin_id: &str) -> Result<Vec<Value>, ApplicationFailure> {
        use std::io::{Seek, SeekFrom};
        let path = self.data_home.join(UI_STATE_DIR).join(NOTICES_FILE);
        let unavailable = |_| refusal("host_notify_storage_unavailable", STAGE);
        let mut file = match fs::File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(unavailable(e)),
        };
        let end = file.metadata().map_err(unavailable)?.len();
        let start = end.saturating_sub(1024 * 1024);
        file.seek(SeekFrom::Start(start)).map_err(unavailable)?;
        let mut reader = BufReader::new(std::io::Read::take(file, end - start));
        let mut lines = Vec::new();
        let mut buf = Vec::new();
        if start > 0 {
            reader.read_until(b'\n', &mut buf).map_err(unavailable)?;
        }
        loop {
            buf.clear();
            if reader.read_until(b'\n', &mut buf).map_err(unavailable)? == 0
                || buf.last() != Some(&b'\n')
            {
                break;
            }
            if buf.len() > MAX_NOTICE_LINE_BYTES + 1 {
                return Err(refusal("host_notify_invalid", STAGE));
            }
            let value: Value =
                serde_json::from_slice(&buf).map_err(|_| refusal("host_notify_invalid", STAGE))?;
            if value["pluginId"] == plugin_id {
                lines.push(value);
            }
        }
        Ok(lines.into_iter().rev().take(100).collect())
    }

    fn append_notice(
        &self,
        package_id: &str,
        notice: &HostNotifyPostRequest,
    ) -> Result<Value, ApplicationFailure> {
        let ui_dir = self.data_home.join(UI_STATE_DIR);
        ensure_private_directory(&ui_dir)?;
        let notice_id = format!("notice-{}", uuid::Uuid::new_v4().simple());
        let record = json!({
            "noticeId": notice_id,
            "pluginId": package_id,
            "title": notice.title,
            "body": notice.body,
            "tone": notice.tone,
            "targetPluginId": notice.target_plugin_id,
            "targetRunId": notice.target_run_id,
            "postedAtUnixMs": now_unix_ms(),
        });
        let line =
            serde_json::to_string(&record).map_err(|_| refusal("host_notify_invalid", STAGE))?;
        if line.len() > MAX_NOTICE_LINE_BYTES {
            return Err(refusal("plugin_bridge_payload_too_large", STAGE).with_field("notice"));
        }
        let path = ui_dir.join(NOTICES_FILE);
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|_| refusal("host_notify_storage_unavailable", STAGE))?;
        file.write_all(format!("{line}\n").as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|_| refusal("host_notify_storage_unavailable", STAGE))?;
        Ok(json!({ "ok": true, "noticeId": notice_id }))
    }

    fn collab_conversation_path(&self, conversation_id: &str) -> PathBuf {
        self.data_home
            .join(COLLAB_RUNS_DIR)
            .join(format!("{conversation_id}.json"))
    }

    fn collab_revision_path(&self, run_id: &str, revision: u64) -> PathBuf {
        self.data_home
            .join(COLLAB_RUNS_DIR)
            .join(format!("{run_id}-rev-{revision}.json"))
    }

    fn persist_collaboration_snapshot(
        &self,
        snapshot: &Value,
    ) -> Result<Value, ApplicationFailure> {
        validate_collaboration_snapshot(snapshot)?;
        let run_id = snapshot["runId"]
            .as_str()
            .ok_or_else(|| refusal("collaboration_run_payload_invalid", STAGE))?;
        let conversation_id = snapshot["conversationId"]
            .as_str()
            .ok_or_else(|| refusal("collaboration_run_payload_invalid", STAGE))?;
        let head = snapshot["head"]
            .as_u64()
            .ok_or_else(|| refusal("collaboration_run_payload_invalid", STAGE))?;

        let snapshot_text = serde_json::to_string_pretty(snapshot)
            .map_err(|_| refusal("collaboration_run_payload_invalid", STAGE))?;
        replace_file_atomically(
            &self.collab_conversation_path(conversation_id),
            &snapshot_text,
        )?;

        let graph_text = serde_json::to_string_pretty(&snapshot["graph"])
            .map_err(|_| refusal("collaboration_run_payload_invalid", STAGE))?;
        replace_file_atomically(&self.collab_revision_path(run_id, head), &graph_text)?;

        if let Some(proposal) = snapshot.get("proposal").filter(|p| !p.is_null())
            && let Some(prop_num) = proposal
                .get("revision")
                .and_then(|r| r.get("number"))
                .and_then(Value::as_u64)
            && let Some(prop_graph) = proposal.get("graph")
        {
            let prop_text = serde_json::to_string_pretty(prop_graph)
                .map_err(|_| refusal("collaboration_run_payload_invalid", STAGE))?;
            replace_file_atomically(&self.collab_revision_path(run_id, prop_num), &prop_text)?;
        }

        Ok(json!({
            "ok": true,
            "runId": run_id,
            "conversationId": conversation_id,
            "head": head,
        }))
    }

    fn find_snapshot_by_run_id(&self, run_id: &str) -> Result<Option<Value>, ApplicationFailure> {
        let dir = self.data_home.join(COLLAB_RUNS_DIR);
        let Ok(entries) = fs::read_dir(&dir) else {
            return Ok(None);
        };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension().is_some_and(|ext| ext == "json")
                    && !path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.contains("-rev-"))
            })
            .collect();
        paths.sort();
        for path in paths {
            let Some(text) = read_bounded_text(&path, MAX_COLLAB_RECORD_BYTES)? else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            if value.get("runId").and_then(Value::as_str) == Some(run_id) {
                return Ok(Some(value));
            }
        }
        Ok(None)
    }

    fn apply_collaboration_command(
        &self,
        run_id: &str,
        command: Value,
    ) -> Result<CollaborationRunsOutcome, ApplicationFailure> {
        let Some(mut snapshot) = self.find_snapshot_by_run_id(run_id)? else {
            return Ok(CollaborationRunsOutcome {
                snapshot: None,
                graph: None,
                command_result: Some(json!({
                    "result": "rejected",
                    "code": "collaboration_run_unavailable",
                })),
            });
        };
        let current_head = snapshot.get("head").and_then(Value::as_u64).unwrap_or(0);
        let Some(expected_head) = command.get("expectedHead").and_then(Value::as_u64) else {
            return Ok(CollaborationRunsOutcome {
                snapshot: Some(snapshot.clone()),
                graph: snapshot.get("graph").cloned(),
                command_result: Some(json!({
                    "result": "rejected",
                    "code": "collaboration_command_invalid",
                })),
            });
        };
        if expected_head != current_head {
            return Ok(CollaborationRunsOutcome {
                snapshot: Some(snapshot.clone()),
                graph: snapshot.get("graph").cloned(),
                command_result: Some(json!({
                    "result": "conflict",
                    "currentHead": current_head,
                })),
            });
        }

        let cmd_type = command
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let now = now_unix_ms();

        match cmd_type {
            "approveProposal" => {
                let number = command.get("number").and_then(Value::as_u64);
                let proposal_num = snapshot
                    .get("proposal")
                    .and_then(|p| p.get("revision"))
                    .and_then(|r| r.get("number"))
                    .and_then(Value::as_u64);
                if number.is_some() && number == proposal_num {
                    if let Some(proposal) = snapshot
                        .as_object_mut()
                        .and_then(|obj| obj.remove("proposal"))
                    {
                        if let Some(graph) = proposal.get("graph").cloned() {
                            snapshot["graph"] = graph;
                        }
                        if let Some(mut rev) = proposal.get("revision").cloned() {
                            rev["approval"] = json!("approved");
                            if let Some(revs) = snapshot["revisions"].as_array_mut() {
                                revs.push(rev);
                            }
                        }
                        snapshot["head"] = json!(proposal_num.unwrap_or(current_head));
                    }
                } else {
                    return Ok(CollaborationRunsOutcome {
                        snapshot: Some(snapshot.clone()),
                        graph: snapshot.get("graph").cloned(),
                        command_result: Some(json!({
                            "result": "rejected",
                            "code": "collaboration_proposal_not_found",
                        })),
                    });
                }
            }
            "rejectProposal" => {
                if let Some(proposal) = snapshot
                    .as_object_mut()
                    .and_then(|obj| obj.remove("proposal"))
                    && let Some(mut rev) = proposal.get("revision").cloned()
                {
                    rev["approval"] = json!("rejected");
                    if let Some(revs) = snapshot["revisions"].as_array_mut() {
                        revs.push(rev);
                    }
                }
            }
            "requestRevision" => {
                if let Some(note) = command.get("note").and_then(Value::as_str)
                    && let Some(proposal) = snapshot.get_mut("proposal")
                    && let Some(rev) = proposal.get_mut("revision")
                {
                    rev["reason"] = json!(note);
                }
            }
            "revertTo" => {
                let Some(target_rev) = command.get("number").and_then(Value::as_u64) else {
                    return Ok(CollaborationRunsOutcome {
                        snapshot: Some(snapshot.clone()),
                        graph: snapshot.get("graph").cloned(),
                        command_result: Some(json!({
                            "result": "rejected",
                            "code": "collaboration_command_invalid",
                        })),
                    });
                };
                let rev_path = self.collab_revision_path(run_id, target_rev);
                let Some(text) = read_bounded_text(&rev_path, MAX_COLLAB_RECORD_BYTES)? else {
                    return Ok(CollaborationRunsOutcome {
                        snapshot: Some(snapshot.clone()),
                        graph: snapshot.get("graph").cloned(),
                        command_result: Some(json!({
                            "result": "rejected",
                            "code": "collaboration_revision_not_found",
                        })),
                    });
                };
                let target_graph: Value = serde_json::from_str(&text)
                    .map_err(|_| refusal("collaboration_run_payload_invalid", STAGE))?;
                let next_head = current_head + 1;
                snapshot["graph"] = target_graph;
                snapshot["head"] = json!(next_head);
                if let Some(revs) = snapshot["revisions"].as_array_mut() {
                    revs.push(json!({
                        "number": next_head,
                        "digest": format!("rev{next_head:04}"),
                        "parent": current_head,
                        "author": "user",
                        "authoredAt": now,
                        "reason": format!("Revert to revision {target_rev}"),
                        "stats": { "added": 0, "removed": 0, "changed": 1 },
                        "approval": "approved",
                        "revertOf": target_rev,
                    }));
                }
            }
            "decideGate" => {
                let gate_id = command
                    .get("gateId")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let option_id = command
                    .get("optionId")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let mut matched = false;
                if let Some(states) = snapshot["nodeStates"].as_object_mut() {
                    for state in states.values_mut() {
                        if state
                            .get("gate")
                            .and_then(|g| g.get("gateId"))
                            .and_then(Value::as_str)
                            == Some(gate_id)
                        {
                            state["status"] = json!("succeeded");
                            state["gate"]["review"] = json!({
                                "state": "assistant_approved",
                                "reason": format!("user:{option_id}"),
                            });
                            matched = true;
                        }
                    }
                }
                if !matched {
                    return Ok(CollaborationRunsOutcome {
                        snapshot: Some(snapshot.clone()),
                        graph: snapshot.get("graph").cloned(),
                        command_result: Some(json!({
                            "result": "rejected",
                            "code": "collaboration_gate_not_found",
                        })),
                    });
                }
            }
            "setPolicy" => {
                let policy_key = command
                    .get("policy")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let policy_val = command
                    .get("value")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let valid = matches!(
                    (policy_key, policy_val),
                    ("planChange", "auto" | "ask") | ("gateReview", "assistant" | "user")
                );
                if !valid {
                    return Ok(CollaborationRunsOutcome {
                        snapshot: Some(snapshot.clone()),
                        graph: snapshot.get("graph").cloned(),
                        command_result: Some(json!({
                            "result": "rejected",
                            "code": "collaboration_command_invalid",
                        })),
                    });
                }
                snapshot["policy"][policy_key] = json!(policy_val);
            }
            _ => {
                return Ok(CollaborationRunsOutcome {
                    snapshot: Some(snapshot.clone()),
                    graph: snapshot.get("graph").cloned(),
                    command_result: Some(json!({
                        "result": "rejected",
                        "code": "collaboration_command_unsupported",
                    })),
                });
            }
        }

        snapshot["updatedAt"] = json!(now);
        self.persist_collaboration_snapshot(&snapshot)?;
        let graph = snapshot.get("graph").cloned();
        Ok(CollaborationRunsOutcome {
            snapshot: Some(snapshot),
            graph,
            command_result: Some(json!({ "result": "accepted" })),
        })
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

enum CapabilityGate {
    Undeclared,
    Denied,
    NeedsApproval,
    Allowed { consume_once: bool },
}

#[derive(Default)]
struct CallbackTracker {
    consumed_once: BTreeSet<String>,
    pending_approval: Option<(String, String)>,
    last_published_page: Option<PageResourceDocument>,
}

struct BridgePump {
    next_id: std::sync::atomic::AtomicU64,
    stdin: Mutex<Option<ChildStdin>>,
    pending: Mutex<BTreeMap<u64, mpsc::Sender<Result<Value, ApplicationFailure>>>>,
    tracker: Mutex<CallbackTracker>,
    executing: std::sync::atomic::AtomicUsize,
}

impl BridgePump {
    fn close(&self, err: ApplicationFailure) {
        self.stdin.lock().unwrap_or_else(|e| e.into_inner()).take();
        for (_, tx) in std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()))
        {
            if tx.send(Err(err.clone())).is_err() {
                continue;
            }
        }
    }
    fn read_frames(
        &self,
        reader: &mut impl BufRead,
        general: mpsc::SyncSender<Value>,
        agents: mpsc::SyncSender<Value>,
    ) -> ApplicationFailure {
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match read_bounded_line(reader, DEFAULT_MAX_FRAME_BYTES + 1, &mut buf) {
                Ok(0) | Err(_) => {
                    return refusal("extension_carrier_crashed", STAGE).with_field("stdout");
                }
                Ok(_) if buf.len() > DEFAULT_MAX_FRAME_BYTES => {
                    return refusal("extension_carrier_over_budget", STAGE)
                        .with_field("maxFrameBytes");
                }
                Ok(_) => {}
            }
            if buf.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let Ok(frame) = serde_json::from_slice::<Value>(&buf) else {
                return refusal("extension_carrier_protocol", STAGE).with_field("frame");
            };
            if frame["jsonrpc"] != JSONRPC_VERSION {
                return refusal("extension_carrier_protocol", STAGE);
            }
            if let Some(method) = frame["method"].as_str() {
                let tx = if method == profile::METHOD_HOST_AGENT_EXECUTE {
                    self.executing
                        .fetch_add(1, std::sync::atomic::Ordering::Release);
                    &agents
                } else {
                    &general
                };
                if tx.try_send(frame).is_err() {
                    return refusal("extension_carrier_over_budget", STAGE);
                }
            } else if let Some(id) = frame["id"].as_u64() {
                let waiter = self
                    .pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
                if let Some(tx) = waiter
                    && tx.send(Ok(frame)).is_err()
                {
                    continue;
                }
            }
        }
    }
    fn send_frame(&self, value: &Value) -> Result<(), ApplicationFailure> {
        let mut line =
            serde_json::to_vec(value).map_err(|_| refusal("extension_carrier_protocol", STAGE))?;
        if line.len() > DEFAULT_MAX_FRAME_BYTES {
            return Err(refusal("plugin_bridge_payload_too_large", STAGE));
        }
        line.push(b'\n');
        let mut guard = self.stdin.lock().unwrap_or_else(|e| e.into_inner());
        let stdin = guard
            .as_mut()
            .ok_or_else(|| refusal("extension_carrier_crashed", STAGE))?;
        stdin
            .write_all(&line)
            .and_then(|()| stdin.flush())
            .map_err(|_| refusal("extension_carrier_crashed", STAGE).with_field("stdin"))
    }
}
struct PluginSession {
    child: Child,
    pump: Arc<BridgePump>,
    stdout_thread: Option<thread::JoinHandle<()>>,
    stderr_thread: Option<thread::JoinHandle<()>>,
    write_root: PathBuf,
}

impl BridgePump {
    fn request(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ApplicationFailure> {
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, tx);
        let response = self
            .send_frame(&json!({"jsonrpc":JSONRPC_VERSION,"id":id,"method":method,"params":params}))
            .and_then(|()| {
                loop {
                    match rx.recv_timeout(timeout) {
                        Ok(result) => break result,
                        Err(RecvTimeoutError::Timeout)
                            if method != profile::METHOD_SHUTDOWN
                                && self.executing.load(std::sync::atomic::Ordering::Acquire)
                                    > 0 =>
                        {
                            continue;
                        }
                        Err(RecvTimeoutError::Timeout) => {
                            break Err(refusal("extension_carrier_unresponsive", STAGE)
                                .with_field("timeout"));
                        }
                        Err(RecvTimeoutError::Disconnected) => {
                            break Err(refusal("extension_carrier_crashed", STAGE));
                        }
                    }
                }
            });
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        let frame = response?;
        if let Some(err) = frame.get("error") {
            return Err(refusal(sanitize_extension_error_code(err), STAGE).with_field(method));
        }
        Ok(frame["result"].clone())
    }
}
impl PluginSession {
    fn shutdown_and_wait(&mut self) {
        if self
            .pump
            .request(profile::METHOD_SHUTDOWN, json!({}), SHUTDOWN_GRACE)
            .is_err()
        {
            self.pump.close(refusal("extension_carrier_crashed", STAGE));
        }
        self.pump
            .stdin
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let deadline = Instant::now() + SHUTDOWN_GRACE;
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(15)),
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
            }
        }
        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PluginSession {
    fn drop(&mut self) {
        if self.stdout_thread.is_some() {
            self.shutdown_and_wait();
        } else {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    out: &mut Vec<u8>,
) -> std::io::Result<usize> {
    out.clear();
    let mut total = 0_usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = available.iter().position(|byte| *byte == b'\n') {
            let take = pos + 1;
            let append_len = take.min(max_bytes.saturating_sub(out.len()));
            out.extend_from_slice(&available[..append_len]);
            reader.consume(take);
            total += take;
            return Ok(total);
        }
        let len = available.len();
        let append_len = len.min(max_bytes.saturating_sub(out.len()));
        out.extend_from_slice(&available[..append_len]);
        reader.consume(len);
        total += len;
        if out.len() >= max_bytes {
            return Ok(total);
        }
    }
}

fn resolve_installed_package(
    store: &PackageStore,
    package_id: &str,
    version: Option<&str>,
) -> Result<(InstalledPackage, PackageManifest), ApplicationFailure> {
    let (_, installed) = store.catalogue()?;
    let mut matches: Vec<InstalledPackage> = installed
        .into_iter()
        .filter(|pkg| pkg.package_id == package_id)
        .filter(|pkg| version.is_none_or(|ver| pkg.version == ver))
        .collect();
    if matches.is_empty() {
        return Err(refusal("package_not_installed", STAGE)
            .with_field("packageId")
            .with_presentation_arg("package", package_id));
    }
    matches.sort_by_key(|pkg| std::cmp::Reverse(semver::Version::parse(&pkg.version).ok()));
    for pkg in matches {
        if switched_on(store.root(), &pkg.package_id, &pkg.version)? {
            let manifest = store.installed_manifest(&pkg.package_id, &pkg.version)?;
            return Ok((pkg, manifest));
        }
    }
    Err(refusal("package_version_disabled", STAGE)
        .with_field("packageId")
        .with_presentation_arg("package", package_id))
}

fn is_ui_plugin(
    store: &PackageStore,
    installed: &InstalledPackage,
    manifest: &PackageManifest,
) -> bool {
    if manifest
        .published_profiles()
        .any(|p| p == ExtensionProfile::HostBridge)
    {
        return true;
    }
    manifest.contributions.iter().any(|contrib| {
        if contrib.kind != ContributionKind::ResourceView {
            return false;
        }
        read_contribution(store, installed, &contrib.definition)
            .is_ok_and(|parsed| parsed.resource_format.as_deref() == Some(PAGE_RESOURCE_V1))
    })
}

fn read_contribution(
    store: &PackageStore,
    installed: &InstalledPackage,
    relative_path: &str,
) -> Result<Contribution, ApplicationFailure> {
    let resolved = safe_package_file(store, installed, relative_path)?;
    let Some(text) = read_bounded_text(&resolved, MAX_PAGE_RESOURCE_BYTES)? else {
        return Err(refusal("ui_contribution_missing", STAGE).with_field("definition"));
    };
    let contrib: Contribution = serde_json::from_str(&text)
        .map_err(|_| refusal("ui_contribution_invalid", STAGE).with_field("definition"))?;
    contrib.validate()?;
    Ok(contrib)
}

fn read_static_page_resource(
    store: &PackageStore,
    installed: &InstalledPackage,
    manifest: &PackageManifest,
) -> Result<PageResourceDocument, ApplicationFailure> {
    for decl in &manifest.contributions {
        if decl.kind != ContributionKind::ResourceView {
            continue;
        }
        let contrib = read_contribution(store, installed, &decl.definition)?;
        if contrib.resource_format.as_deref() != Some(PAGE_RESOURCE_V1) {
            continue;
        }
        let Some(ref_path) = contrib.resource_ref.as_deref() else {
            continue;
        };
        let page_path = safe_package_file(store, installed, ref_path)?;
        if let Some(text) = read_bounded_text(&page_path, MAX_PAGE_RESOURCE_BYTES)? {
            let value: Value = serde_json::from_str(&text)
                .map_err(|_| refusal("plugin_page_payload_invalid", STAGE))?;
            return PageResourceDocument::from_value(value);
        }
    }
    Err(refusal("plugin_page_payload_invalid", STAGE).with_field("contributions"))
}

fn safe_package_file(
    store: &PackageStore,
    installed: &InstalledPackage,
    relative_path: &str,
) -> Result<PathBuf, ApplicationFailure> {
    if !is_safe_relative_bundle_path(relative_path) || relative_path.is_empty() {
        return Err(refusal("package_entry_unsafe", STAGE).with_field("definition"));
    }
    let root = store.installed_path(&installed.package_id, &installed.version);
    Ok(root.join(relative_path))
}

fn is_safe_relative_bundle_path(path: &str) -> bool {
    if path.is_empty() {
        return true;
    }
    if path.len() > 256 || path.contains('\\') || path.contains('\0') || path.contains(':') {
        return false;
    }
    let p = Path::new(path);
    !p.is_absolute()
        && p.components()
            .all(|component| matches!(component, Component::Normal(_) | Component::CurDir))
}

fn extract_page_from_response(value: &Value) -> Option<Value> {
    if value.get("schema").and_then(Value::as_str) == Some(PAGE_RESOURCE_V1) {
        return Some(value.clone());
    }
    value.get("page").filter(|page| !page.is_null()).cloned()
}

fn is_valid_extension_error_code(candidate: &str) -> bool {
    let bytes = candidate.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

fn sanitize_extension_error_code(error: &Value) -> &str {
    let data = error.get("data");
    data.and_then(|d| d.get("reasonCode"))
        .and_then(Value::as_str)
        .filter(|code| is_valid_extension_error_code(code))
        .or_else(|| {
            data.and_then(|d| d.get("code"))
                .and_then(Value::as_str)
                .filter(|code| is_valid_extension_error_code(code))
        })
        .unwrap_or("extension_action_failed")
}

fn callback_capability(method: &str) -> Option<&'static str> {
    match method {
        profile::METHOD_HOST_UI_PUBLISH => Some(profile::CAPABILITY_HOST_UI_PUBLISH),
        profile::METHOD_HOST_AGENT_EXECUTE | profile::METHOD_HOST_AGENT_CANCEL => {
            Some(profile::CAPABILITY_HOST_AGENT_EXECUTE)
        }
        profile::METHOD_HOST_COLLABORATION_UPSERT => {
            Some(profile::CAPABILITY_HOST_COLLABORATION_WRITE)
        }
        profile::METHOD_HOST_PROJECT_UPSERT_VIRTUAL_NODE
        | profile::METHOD_HOST_PROJECT_UPSERT_VIRTUAL_NODE_SNAKE => {
            Some(profile::CAPABILITY_HOST_PROJECT_WRITE)
        }
        profile::METHOD_HOST_NOTIFY_POST => Some(profile::CAPABILITY_HOST_NOTIFY_POST),
        profile::METHOD_HOST_CUSTODY_GET
        | profile::METHOD_HOST_CUSTODY_SET
        | profile::METHOD_HOST_CUSTODY_SET_IF_ABSENT
        | profile::METHOD_HOST_CUSTODY_DELETE
        | profile::METHOD_HOST_CUSTODY_DELETE_IF_MATCHES => {
            Some(profile::CAPABILITY_HOST_CUSTODY_ACCESS)
        }
        profile::METHOD_HOST_PEER_STATUS
        | profile::METHOD_HOST_PEER_SYNC_COORDINATION
        | profile::METHOD_HOST_PEER_REQUEST_HANDOFF => Some(profile::CAPABILITY_HOST_PEER_HANDOFF),
        _ => None,
    }
}

struct PluginScopedProjectAuthority {
    granted: lico_project::AuthorityReference,
}

impl lico_project::ProjectAuthorityDirectory for PluginScopedProjectAuthority {
    fn admits(&self, reference: &lico_project::AuthorityReference) -> bool {
        reference == &self.granted
    }
}

fn resolve_plugin_org_scope(
    plugin_id: &str,
    explicit_org: Option<&str>,
    authority_ref: Option<&str>,
) -> Result<String, ApplicationFailure> {
    if let Some(raw_auth) = authority_ref.map(str::trim).filter(|s| !s.is_empty()) {
        for prefix in ["extension:", "plugin:"] {
            if let Some(rest) = raw_auth.strip_prefix(prefix) {
                let claimed_plugin = rest.split(':').next().unwrap_or_default();
                if claimed_plugin != plugin_id {
                    return Err(refusal("host_project_authority_spoof_refused", STAGE)
                        .with_field("authorityRef"));
                }
            }
        }
    }
    if let Some(org) = explicit_org.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(normalize_project_identifier(org));
    }
    if let Some(raw_auth) = authority_ref.map(str::trim).filter(|s| !s.is_empty())
        && let Some((_, org_tail)) = raw_auth.split_once(":org:")
        && !org_tail.is_empty()
    {
        return Ok(normalize_project_identifier(org_tail));
    }
    Ok("default".to_owned())
}

fn normalize_project_identifier(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains("..") || trimmed.contains('\0') {
        return String::new();
    }
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || matches!(lower, '-' | '_' | '.' | ':') {
            out.push(lower);
        } else if matches!(lower, '/' | ' ') {
            out.push('-');
        } else {
            return String::new();
        }
    }
    out
}

fn encode_scoped_workspace_id(plugin_id: &str, org_scope: &str, workspace_id: &str) -> String {
    let canonical = serde_json::to_vec(&[plugin_id, org_scope, workspace_id]).unwrap_or_default();
    let digest = Sha256::digest(&canonical);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    format!("workspace:sha256:{hex}")
}

fn map_project_failure(err: lico_project::ProjectFailure) -> ApplicationFailure {
    refusal(err.code(), err.stage())
}

fn os_pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Some(pid) = libc::pid_t::try_from(pid).ok().filter(|&id| id > 0) else {
            return false;
        };
        // SAFETY: signal zero checks a single positive PID without delivering a signal.
        unsafe { libc::kill(pid, 0) == 0 }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn invalid_pids_are_not_live() {
        assert!(!os_pid_alive(0));
        assert!(!os_pid_alive(u32::MAX));
    }

    fn sample_installed(
        source: PackageSource,
        trust_channel: PackageLifecycle,
    ) -> InstalledPackage {
        InstalledPackage {
            package_id: "com.example.plugin".to_owned(),
            version: "1.0.0".to_owned(),
            digest: "sha256:0000".to_owned(),
            source,
            trust_channel,
            installed_at_unix_ms: 0,
            compressed_bytes: 0,
            expanded_bytes: 0,
            entry_count: 0,
            install_scripts: Vec::new(),
            runtime_ref: None,
            permissions: Vec::new(),
            registrations: Vec::new(),
        }
    }

    #[test]
    fn sanitize_extension_error_code_accepts_valid_codes_and_never_leaks_message() {
        let from_reason = json!({
            "message": "raw internal error message",
            "data": { "reasonCode": "plugin_action_denied_1", "code": "other_code" }
        });
        assert_eq!(
            sanitize_extension_error_code(&from_reason),
            "plugin_action_denied_1"
        );

        let from_data_code = json!({
            "message": "raw internal error message",
            "data": { "reasonCode": "Bad-Code!", "code": "fallback_data_code" }
        });
        assert_eq!(
            sanitize_extension_error_code(&from_data_code),
            "fallback_data_code"
        );

        let max_len = "a".repeat(64);
        let at_limit = json!({ "data": { "reasonCode": max_len } });
        assert_eq!(sanitize_extension_error_code(&at_limit), max_len);

        let over_limit = "a".repeat(65);
        for bad in [
            json!({ "message": "raw_valid_looking_message" }),
            json!({ "message": "Secret stack trace", "data": { "reasonCode": "" } }),
            json!({ "data": { "reasonCode": "1starts_with_digit" } }),
            json!({ "data": { "reasonCode": "_starts_with_underscore" } }),
            json!({ "data": { "reasonCode": "HasUppercase" } }),
            json!({ "data": { "reasonCode": "has-hyphen" } }),
            json!({ "data": { "reasonCode": "has space" } }),
            json!({ "data": { "code": over_limit } }),
        ] {
            assert_eq!(
                sanitize_extension_error_code(&bad),
                "extension_action_failed",
                "unexpected acceptance for {bad}"
            );
        }
    }

    #[test]
    fn effective_mode_always_enforces_restricted_sandbox() {
        let dir = tempfile::tempdir().expect("tempdir");
        let local = sample_installed(PackageSource::LocalImport, PackageLifecycle::LocalApproved);
        let verified =
            sample_installed(PackageSource::OfficialDirectory, PackageLifecycle::Verified);
        let third_party = sample_installed(
            PackageSource::ThirdPartyDirectory,
            PackageLifecycle::Verified,
        );

        for sup in [
            HostBridgeSupervisor::open(dir.path(), None).expect("open auto"),
            HostBridgeSupervisor::open(dir.path(), IsolationMode::Restricted).expect("open"),
            HostBridgeSupervisor::open(dir.path(), IsolationMode::TrustedLocal).expect("open"),
        ] {
            assert_eq!(sup.effective_mode(&local), IsolationMode::Restricted);
            assert_eq!(sup.effective_mode(&verified), IsolationMode::Restricted);
            assert_eq!(sup.effective_mode(&third_party), IsolationMode::Restricted);
        }
    }

    #[test]
    fn host_project_upsert_virtual_node_enforces_unbound_workspace_wakeup_policies_and_org_isolation()
     {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_home = dir.path().join("lico-home");
        let real_workspace = dir.path().join("workspace-repo");
        std::fs::create_dir_all(&data_home).expect("data_home");
        std::fs::create_dir_all(&real_workspace).expect("workspace");

        let sup = HostBridgeSupervisor::open(&data_home, IsolationMode::Restricted).expect("open");

        let manifest: PackageManifest = serde_json::from_value(json!({
            "schema": "licoup.extension-package.v1",
            "id": "io.example.entry",
            "version": "1.0.0",
            "displayName": "Entry Ext",
            "hostProtocol": { "major": 1, "minimumMinor": 0 },
            "compatibility": { "clientVersions": [">=0.1.0, <2.0.0"] },
            "profiles": [{ "id": "host-bridge", "major": 1, "capabilities": [] }],
            "runtime": { "mode": "process", "entry": "bin/ext" },
            "activation": "on-demand",
            "permissions": [
                { "capability": "licoup.host/project.write", "scope": "plugin:io.example.entry" },
                { "capability": "licoup.host/agent.execute", "scope": "workspace:governed" }
            ],
            "contributions": []
        }))
        .expect("manifest");

        let installed = InstalledPackage {
            package_id: "io.example.entry".to_owned(),
            version: "1.0.0".to_owned(),
            digest: "sha256:1111".to_owned(),
            source: PackageSource::LocalImport,
            trust_channel: PackageLifecycle::LocalApproved,
            installed_at_unix_ms: 0,
            compressed_bytes: 0,
            expanded_bytes: 0,
            entry_count: 0,
            install_scripts: Vec::new(),
            runtime_ref: None,
            permissions: manifest.permissions.clone(),
            registrations: Vec::new(),
        };

        let mut tracker = CallbackTracker::default();

        // 1. notify_only returns projected: false and writes nothing to lico-project.
        let notify_res = sup
            .handle_host_callback(
                "host.project.upsertVirtualNode",
                json!({
                    "projectId": "example-org1-ValoriusAI-Lico",
                    "planId": "plan-77",
                    "workspacePath": Value::Null,
                    "organizationId": "org1",
                    "authorityRef": "extension:io.example.entry",
                    "source": {
                        "sourceId": "example-plan-77",
                        "sourceKind": "organizational-virtual-node",
                        "locator": "https://mcp.example.test/mcp#plan=77&node=1"
                    },
                    "virtualNode": {
                        "workItemId": "node-1",
                        "title": "Build bridge",
                        "outcome": "Bridge verified",
                        "acceptance": ["cargo test passes"],
                        "roles": [{ "roleId": "developer", "scope": "work-item" }],
                        "sourceAnchor": "task:1"
                    },
                    "wakeupPolicy": "notify_only"
                }),
                &installed,
                &manifest,
                &mut tracker,
            )
            .expect("notify_only");
        assert_eq!(notify_res["projected"], false);
        assert_eq!(notify_res["applied"], false);

        // 2. project_and_confirm with workspacePath: null succeeds using confined staging root.
        let confirm_res = sup
            .handle_host_callback(
                "host.project.upsert_virtual_node",
                json!({
                    "projectId": "example-org1-ValoriusAI-Lico",
                    "planId": "plan-77",
                    "workspacePath": Value::Null,
                    "organizationId": "org1",
                    "authorityRef": "extension:io.example.entry",
                    "source": {
                        "sourceId": "example-plan-77",
                        "sourceKind": "organizational-virtual-node",
                        "locator": "https://mcp.example.test/mcp#plan=77&node=1"
                    },
                    "virtualNode": {
                        "workItemId": "node-1",
                        "title": "Build bridge",
                        "outcome": "Bridge verified",
                        "acceptance": ["cargo test passes"]
                    },
                    "wakeupPolicy": "project_and_confirm"
                }),
                &installed,
                &manifest,
                &mut tracker,
            )
            .expect("project_and_confirm unbound");
        assert_eq!(confirm_res["projected"], true);
        assert_eq!(confirm_res["applied"], true);
        assert_eq!(confirm_res["revision"], 1);
        assert_eq!(confirm_res["projectId"], "example-org1-valoriusai-lico");

        // 3. Spoofed authorityRef for another plugin is refused.
        let spoof_err = sup
            .handle_host_callback(
                "host.project.upsertVirtualNode",
                json!({
                    "projectId": "example-org1-ValoriusAI-Lico",
                    "planId": "plan-77",
                    "authorityRef": "extension:com.evil.plugin",
                    "source": { "sourceId": "s1", "locator": "https://example.com" },
                    "virtualNode": { "workItemId": "n1", "outcome": "x" }
                }),
                &installed,
                &manifest,
                &mut tracker,
            )
            .expect_err("spoofed authorityRef must fail");
        assert_eq!(spoof_err.code, "host_project_authority_spoof_refused");

        // 4. auto_dispatch without explicit high-risk agent.execute grant is default-deny!
        let unapproved_auto = sup
            .handle_host_callback(
                "host.project.upsertVirtualNode",
                json!({
                    "projectId": "example-org1-ValoriusAI-Lico",
                    "planId": "plan-77",
                    "workspacePath": real_workspace.to_string_lossy(),
                    "organizationId": "org1",
                    "source": {
                        "sourceId": "example-plan-77",
                        "locator": "https://mcp.example.test/mcp#plan=77&node=1"
                    },
                    "virtualNode": {
                        "workItemId": "node-1",
                        "outcome": "Bridge verified"
                    },
                    "wakeupPolicy": "auto_dispatch"
                }),
                &installed,
                &manifest,
                &mut tracker,
            )
            .expect_err("auto_dispatch requires explicit high-risk grant");
        assert_eq!(unapproved_auto.code, "plugin_permission_required");

        // Grant allow-always for licoup.host/agent.execute on exact (id, version, digest).
        sup.record_permission_for_generation(
            "io.example.entry",
            "1.0.0",
            "sha256:1111",
            profile::CAPABILITY_HOST_AGENT_EXECUTE,
            PermissionDecisionKind::AllowAlways,
        )
        .expect("record grant");

        // auto_dispatch with workspacePath: null is refused even with grant.
        let missing_wp = sup
            .handle_host_callback(
                "host.project.upsertVirtualNode",
                json!({
                    "projectId": "example-org1-ValoriusAI-Lico",
                    "planId": "plan-77",
                    "workspacePath": Value::Null,
                    "organizationId": "org1",
                    "source": {
                        "sourceId": "example-plan-77",
                        "locator": "https://mcp.example.test/mcp#plan=77&node=1"
                    },
                    "virtualNode": {
                        "workItemId": "node-1",
                        "outcome": "Bridge verified"
                    },
                    "wakeupPolicy": "auto_dispatch"
                }),
                &installed,
                &manifest,
                &mut tracker,
            )
            .expect_err("auto_dispatch requires bound workspacePath");
        assert_eq!(missing_wp.code, "host_agent_workspace_unavailable");

        // auto_dispatch with bound real workspacePath upgrades authorized_root and succeeds!
        let auto_ok = sup
            .handle_host_callback(
                "host.project.upsertVirtualNode",
                json!({
                    "projectId": "example-org1-ValoriusAI-Lico",
                    "planId": "plan-77",
                    "workspacePath": real_workspace.to_string_lossy(),
                    "organizationId": "org1",
                    "source": {
                        "sourceId": "example-plan-77",
                        "locator": "https://mcp.example.test/mcp#plan=77&node=1"
                    },
                    "virtualNode": {
                        "workItemId": "node-1",
                        "outcome": "Bridge verified",
                        "acceptance": ["cargo test passes"]
                    },
                    "wakeupPolicy": "auto_dispatch"
                }),
                &installed,
                &manifest,
                &mut tracker,
            )
            .expect("auto_dispatch with grant + workspace succeeds");
        assert_eq!(auto_ok["projected"], true);
        assert_eq!(auto_ok["wakeupPolicy"], "auto_dispatch");

        let proj_store = lico_project::ProjectIdentityStore::open(sup.data_home()).unwrap();
        let stored_proj = proj_store
            .read(&lico_project::ProjectId::declare("example-org1-valoriusai-lico").unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(
            stored_proj.authorized_root.as_str(),
            real_workspace.to_string_lossy()
        );

        // Two distinct orgs using the EXACT same planId ("plan-77") under default
        // workspaceId must NOT collide on UNIQUE(workspace_id, plan_id).
        let org2_ok = sup
            .handle_host_callback(
                "host.project.upsertVirtualNode",
                json!({
                    "projectId": "example-org2-ValoriusAI-Lico",
                    "planId": "plan-77",
                    "workspacePath": Value::Null,
                    "organizationId": "org2",
                    "authorityRef": "plugin:io.example.entry:org:org2",
                    "source": {
                        "sourceId": "example-plan-77",
                        "locator": "https://mcp.example.test/mcp#org=org2&plan=77&node=1"
                    },
                    "virtualNode": {
                        "workItemId": "node-1",
                        "outcome": "Org2 independent plan with same planId",
                        "acceptance": ["passes"]
                    },
                    "wakeupPolicy": "project_and_confirm"
                }),
                &installed,
                &manifest,
                &mut tracker,
            )
            .expect("org2 with same planId must not collide with org1");
        assert_eq!(org2_ok["projected"], true);
        assert_eq!(org2_ok["projectId"], "example-org2-valoriusai-lico");
    }

    #[test]
    fn host_project_write_does_not_fallback_to_collaboration_write_and_network_outbound_requires_explicit_grant()
     {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_home = dir.path().join("lico-home");
        std::fs::create_dir_all(&data_home).expect("data_home");
        let sup = HostBridgeSupervisor::open(&data_home, IsolationMode::Restricted).expect("open");

        let manifest: PackageManifest = serde_json::from_value(json!({
            "schema": "licoup.extension-package.v1",
            "id": "io.example.entry",
            "version": "1.0.0",
            "displayName": "Entry Ext",
            "hostProtocol": { "major": 1, "minimumMinor": 0 },
            "compatibility": { "clientVersions": [">=0.1.0, <2.0.0"] },
            "profiles": [{ "id": "host-bridge", "major": 1, "capabilities": [] }],
            "runtime": { "mode": "process", "entry": "bin/ext" },
            "activation": "startup",
            "permissions": [
                { "capability": "licoup.host/collaboration.write", "scope": "plugin:io.example.entry" },
                { "capability": "licoup.host/carrier.background", "scope": "plugin:io.example.entry" },
                { "capability": "licoup.host/network.outbound", "scope": "cloud:mcp" }
            ],
            "contributions": []
        }))
        .expect("manifest");
        let installed = InstalledPackage {
            package_id: "io.example.entry".to_owned(),
            version: "1.0.0".to_owned(),
            digest: "sha256:2222".to_owned(),
            source: PackageSource::LocalImport,
            trust_channel: PackageLifecycle::LocalApproved,
            installed_at_unix_ms: 0,
            compressed_bytes: 0,
            expanded_bytes: 0,
            entry_count: 0,
            install_scripts: Vec::new(),
            runtime_ref: None,
            permissions: manifest.permissions.clone(),
            registrations: Vec::new(),
        };

        // 1. collaboration.write alone MUST NOT authorize host.project.upsertVirtualNode.
        let mut tracker = CallbackTracker::default();
        let err = sup
            .handle_host_callback(
                "host.project.upsertVirtualNode",
                json!({
                    "projectId": "org1-repo",
                    "planId": "plan-1",
                    "source": { "sourceId": "s1", "locator": "https://mcp.example.test/mcp#1" },
                    "virtualNode": { "workItemId": "n1", "outcome": "o" }
                }),
                &installed,
                &manifest,
                &mut tracker,
            )
            .expect_err("collaboration.write must not satisfy project.write");
        assert_eq!(err.code, "plugin_capability_undeclared");

        // 2. network.outbound is High-risk -> NetworkGrant::Denied until explicitly granted,
        //    and granting carrier.background MUST NOT bypass a denied/ungranted network.outbound.
        sup.record_permission_for_generation(
            "io.example.entry",
            "1.0.0",
            "sha256:2222",
            profile::CAPABILITY_HOST_CARRIER_BACKGROUND,
            PermissionDecisionKind::AllowAlways,
        )
        .expect("grant carrier.background");
        sup.record_permission_for_generation(
            "io.example.entry",
            "1.0.0",
            "sha256:2222",
            profile::CAPABILITY_HOST_NETWORK_OUTBOUND,
            PermissionDecisionKind::Deny,
        )
        .expect("deny network.outbound");
        assert_eq!(
            sup.resolve_network_grant(&installed, &manifest)
                .expect("resolve with carrier.background allowed and network.outbound denied"),
            NetworkGrant::Denied
        );

        // 3. AllowOnce on network.outbound grants Outbound atomically to AT MOST ONE
        //    concurrent caller and consumes the grant.
        sup.record_permission_for_generation(
            "io.example.entry",
            "1.0.0",
            "sha256:2222",
            profile::CAPABILITY_HOST_NETWORK_OUTBOUND,
            PermissionDecisionKind::AllowOnce,
        )
        .expect("grant outbound once");
        let sup_a = HostBridgeSupervisor::open(&data_home, IsolationMode::Restricted).unwrap();
        let sup_b = HostBridgeSupervisor::open(&data_home, IsolationMode::Restricted).unwrap();
        let inst_a = installed.clone();
        let man_a = manifest.clone();
        let inst_b = installed.clone();
        let man_b = manifest.clone();
        let t_a = thread::spawn(move || sup_a.resolve_network_grant(&inst_a, &man_a).unwrap());
        let t_b = thread::spawn(move || sup_b.resolve_network_grant(&inst_b, &man_b).unwrap());
        let results = [t_a.join().unwrap(), t_b.join().unwrap()];
        assert_eq!(
            results
                .iter()
                .filter(|g| **g == NetworkGrant::Outbound)
                .count(),
            1,
            "exactly one concurrent caller may consume AllowOnce"
        );
        assert_eq!(
            results
                .iter()
                .filter(|g| **g == NetworkGrant::Denied)
                .count(),
            1
        );

        // 4. Scoped workspace IDs with embedded `:` in tuple fields never collide.
        assert_ne!(
            encode_scoped_workspace_id("io.example.entry", "a:b", "c"),
            encode_scoped_workspace_id("io.example.entry", "a", "b:c")
        );

        sup.record_permission_for_generation(
            "io.example.entry",
            "1.0.0",
            "sha256:2222",
            profile::CAPABILITY_HOST_NETWORK_OUTBOUND,
            PermissionDecisionKind::AllowAlways,
        )
        .expect("grant outbound always");
        assert_eq!(
            sup.resolve_network_grant(&installed, &manifest)
                .expect("resolve after AllowAlways"),
            NetworkGrant::Outbound
        );
    }
}
