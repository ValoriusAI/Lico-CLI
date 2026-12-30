//! Host-side integration bridge to local `Orditela` (`orditela-sdk` + persistent
//! `orditela-shim` IPC daemon).
//!
//! Dependency direction is strictly one-way (`lico-agent-runtime` -> `orditela-sdk`):
//! `Orditela` remains 100% host-neutral with zero knowledge of Lico or Prism.
//!
//! Default behavior preserves the user's real runtime environment
//! (`EnvPolicy::Inherit`) while supporting OS filesystem write-boundary guards
//! (`WriteBoundary::ConfinedRoot` / `CowSnapshot`), dynamic memory limits,
//! durable `yield` / `resume`, single-ledger `InDoubt` effect reconciliation,
//! and bounded `GraphPolicy` / `WasmPolicy` evaluation.

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
mod bridge_impl {
    use anyhow::{Context, Result, anyhow};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use orditela_sdk::host::{
        EffectIdWire, EffectState, EnvPolicy, LocalKernel, MemoryLimits, SupervisionEvent,
        SupervisionEventKind, SupervisionPolicy, TaskSnapshot, TaskSpec, WriteBoundary,
        rights as host_rights,
    };
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    use orditela_sdk::ipc::{
        DrainStatus, EventsPage, LocalShimClient, LocalShimServer, ORDITELA_HOME_ENV,
        ORDITELA_SHIM_BIN_ENV, ShimConnectConfig, ShimInfo,
    };
    use orditela_sdk::policy::{
        Budget, GraphPolicy, PolicyDecision, PolicyHook, WasmBudget, WasmPolicy,
    };
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    #[cfg(target_os = "windows")]
    const ORDITELA_HOME_ENV: &str = "ORDITELA_HOME";
    #[cfg(target_os = "windows")]
    const ORDITELA_SHIM_BIN_ENV: &str = "ORDITELA_SHIM_BIN";

    #[cfg(target_os = "windows")]
    #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct ShimInfo {}

    #[cfg(target_os = "windows")]
    fn default_orditela_home() -> PathBuf {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join(".orditela"))
            .unwrap_or_else(|| PathBuf::from(".orditela"))
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn default_orditela_home() -> PathBuf {
        orditela_sdk::ipc::default_home()
    }

    /// Transport mode used by a bridge operation.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum OrditelaTransport {
        /// Connected to a persistent `orditela-shim` UDS JSON-RPC daemon.
        ShimIpc,
        /// Direct in-process `LocalKernel` over `<home>/kernel.sqlite` WAL.
        LocalKernel,
    }

    /// Configuration for connecting `Lico` to a local `Orditela` runtime.
    #[derive(Clone, Debug)]
    pub struct OrditelaBridgeConfig {
        pub home: PathBuf,
        pub shim_binary: Option<PathBuf>,
        pub prefer_shim: bool,
        pub idle_timeout: Duration,
        pub connect_timeout: Duration,
    }

    impl OrditelaBridgeConfig {
        /// Resolve the isolated Orditela home directory:
        /// 1. explicit override if provided,
        /// 2. `$ORDITELA_HOME` if set and non-empty,
        /// 3. `<data_home>/client-state/orditela` if a Lico data home is supplied,
        /// 4. `orditela_sdk::ipc::default_home()`.
        pub fn resolve(explicit_home: Option<PathBuf>, lico_data_home: Option<&Path>) -> Self {
            let home = explicit_home
                .filter(|p| !p.as_os_str().is_empty())
                .or_else(|| {
                    std::env::var_os(ORDITELA_HOME_ENV)
                        .filter(|v| !v.is_empty())
                        .map(PathBuf::from)
                })
                .or_else(|| lico_data_home.map(|root| root.join("client-state").join("orditela")))
                .unwrap_or_else(default_orditela_home);
            Self {
                home,
                shim_binary: std::env::var_os(ORDITELA_SHIM_BIN_ENV)
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from),
                prefer_shim: cfg!(any(target_os = "macos", target_os = "linux")),
                idle_timeout: Duration::from_secs(300),
                connect_timeout: Duration::from_secs(5),
            }
        }
    }

    /// Status projection of the local `Orditela` runtime.
    #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct OrditelaStatus {
        pub ok: bool,
        pub connected: bool,
        pub transport: OrditelaTransport,
        pub home: PathBuf,
        pub shim: Option<ShimInfo>,
        pub tasks_count: usize,
        pub shim_binary_available: bool,
    }

    /// Typed task dispatch request accepted over CLI and JSON-RPC 2.0.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct OrditelaDispatchRequest {
        #[serde(default)]
        pub task_id: Option<String>,
        #[serde(default = "default_domain")]
        pub domain: String,
        pub program: String,
        #[serde(default)]
        pub args: Vec<String>,
        #[serde(default)]
        pub cwd: Option<PathBuf>,
        #[serde(default)]
        pub env_policy: EnvPolicy,
        #[serde(default)]
        pub write_boundary: WriteBoundary,
        #[serde(default)]
        pub memory_limits: Option<MemoryLimits>,
        #[serde(default)]
        pub supervision: SupervisionPolicy,
        #[serde(default)]
        pub metadata: BTreeMap<String, String>,
        #[serde(default)]
        pub await_completion: bool,
        #[serde(default)]
        pub ord_home: Option<PathBuf>,
    }

    fn default_domain() -> String {
        "local".to_owned()
    }

    impl OrditelaDispatchRequest {
        pub fn into_task_spec(self) -> TaskSpec {
            TaskSpec {
                task_id: self.task_id,
                domain: if self.domain.trim().is_empty() {
                    default_domain()
                } else {
                    self.domain
                },
                program: self.program,
                args: self.args,
                cwd: self.cwd,
                env_policy: self.env_policy,
                write_boundary: self.write_boundary,
                memory_limits: self.memory_limits,
                supervision: self.supervision,
                metadata: self.metadata,
            }
        }
    }

    /// Result returned after dispatching a task to local `Orditela`.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct OrditelaDispatchOutcome {
        pub ok: bool,
        pub transport: OrditelaTransport,
        pub home: PathBuf,
        pub task: TaskSnapshot,
        #[serde(default)]
        pub next_cursor: u64,
        #[serde(default)]
        pub stdout: String,
        #[serde(default)]
        pub stderr: String,
        #[serde(default)]
        pub events: Vec<SupervisionEvent>,
    }

    /// Bounded supervision event page with UTF-8 preview aggregation.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct OrditelaEventsView {
        pub ok: bool,
        pub transport: OrditelaTransport,
        pub events: Vec<SupervisionEvent>,
        pub next_cursor: u64,
        pub done: bool,
        pub stdout: String,
        pub stderr: String,
    }

    /// Bounded policy evaluation request supporting both `GraphPolicy` and `WasmPolicy`.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct OrditelaPolicyRequest {
        #[serde(
            default,
            alias = "graph",
            deserialize_with = "deserialize_opt_string_or_json"
        )]
        pub graph_json: Option<String>,
        #[serde(default)]
        pub wasm_b64: Option<String>,
        pub condition: String,
        pub eligible: Vec<String>,
        #[serde(default)]
        pub max_fuel: Option<u64>,
        #[serde(default)]
        pub max_memory_bytes: Option<usize>,
    }

    fn deserialize_opt_string_or_json<'de, D>(
        deserializer: D,
    ) -> std::result::Result<Option<String>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Option::<serde_json::Value>::deserialize(deserializer)?;
        match value {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(s)) => Ok(Some(s)),
            Some(other) => serde_json::to_string(&other)
                .map(Some)
                .map_err(serde::de::Error::custom),
        }
    }

    /// Result of deterministic bounded policy evaluation.
    #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct OrditelaPolicyOutcome {
        pub ok: bool,
        pub kind: String,
        pub channel: String,
        pub digest: String,
        pub steps_or_fuel: u64,
    }

    /// Embedded in-process persistent UDS shim handle (useful for host daemons
    /// and integration tests when no standalone `orditela-shim` binary is on PATH).
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub struct EmbeddedOrditelaShim {
        server: LocalShimServer,
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    impl EmbeddedOrditelaShim {
        pub fn start(home: impl Into<PathBuf>, idle_timeout: Duration) -> Result<Self> {
            let server = LocalShimServer::start(home, idle_timeout)
                .map_err(|e| anyhow!("orditela_shim_start_failed: {e}"))?;
            Ok(Self { server })
        }

        pub fn home(&self) -> &Path {
            self.server.home()
        }

        pub fn generation(&self) -> u64 {
            self.server.generation()
        }
    }

    /// One-way host bridge from `Lico` to local `Orditela`.
    #[derive(Clone, Debug)]
    pub struct OrditelaBridge {
        config: OrditelaBridgeConfig,
    }

    impl OrditelaBridge {
        pub fn new(config: OrditelaBridgeConfig) -> Self {
            Self { config }
        }

        pub fn for_lico_data_home(
            explicit_home: Option<PathBuf>,
            lico_data_home: Option<&Path>,
        ) -> Self {
            Self::new(OrditelaBridgeConfig::resolve(explicit_home, lico_data_home))
        }

        pub fn home(&self) -> &Path {
            &self.config.home
        }

        #[cfg(any(target_os = "macos", target_os = "linux"))]
        fn discover_shim_binary(&self) -> Option<PathBuf> {
            if let Some(ref bin) = self.config.shim_binary
                && bin.is_file()
            {
                return Some(bin.clone());
            }
            if let Some(explicit) = std::env::var_os(ORDITELA_SHIM_BIN_ENV)
                && !explicit.is_empty()
            {
                let p = PathBuf::from(explicit);
                if p.is_file() {
                    return Some(p);
                }
            }
            if let Ok(exe) = std::env::current_exe() {
                let mut cursor = exe.parent();
                for _ in 0..6 {
                    let Some(dir) = cursor else { break };
                    let candidate = dir.join("orditela-shim");
                    if candidate.is_file() {
                        return Some(candidate);
                    }
                    cursor = dir.parent();
                }
            }
            if let Some(path) = std::env::var_os("PATH") {
                for dir in std::env::split_paths(&path) {
                    let candidate = dir.join("orditela-shim");
                    if candidate.is_file() {
                        return Some(candidate);
                    }
                }
            }
            None
        }

        #[cfg(target_os = "windows")]
        fn discover_shim_binary(&self) -> Option<PathBuf> {
            None
        }

        /// Try attaching to an already running shim, or auto-starting one if
        /// configured and `orditela-shim` is available. Returns `None` if no
        /// live shim or binary is available so callers can fall back to the
        /// shared `LocalKernel` WAL ledger.
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        fn try_connect_shim(&self, allow_autostart: bool) -> Result<Option<LocalShimClient>> {
            if let Ok(client) = LocalShimClient::connect(&self.config.home) {
                return Ok(Some(client));
            }
            if !allow_autostart || !self.config.prefer_shim {
                return Ok(None);
            }
            let Some(shim_bin) = self.discover_shim_binary() else {
                return Ok(None);
            };
            let mut cfg = ShimConnectConfig::for_home(&self.config.home);
            cfg.shim_binary = Some(shim_bin);
            cfg.idle_timeout = self.config.idle_timeout;
            cfg.connect_timeout = self.config.connect_timeout;
            let client = LocalShimClient::connect_or_start(cfg)
                .map_err(|e| anyhow!("orditela_shim_connect_failed: {e}"))?;
            Ok(Some(client))
        }

        /// Inspect local `Orditela` shim and WAL ledger status without mutating state.
        pub fn status(&self) -> Result<OrditelaStatus> {
            let shim_binary_available = self.discover_shim_binary().is_some();
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if let Ok(client) = LocalShimClient::connect(&self.config.home) {
                let info = client
                    .ping()
                    .map_err(|e| anyhow!("orditela_shim_ping_failed: {e}"))?;
                let tasks = client
                    .list_tasks()
                    .map_err(|e| anyhow!("orditela_task_list_failed: {e}"))?;
                return Ok(OrditelaStatus {
                    ok: true,
                    connected: true,
                    transport: OrditelaTransport::ShimIpc,
                    home: info.home.clone(),
                    shim: Some(info),
                    tasks_count: tasks.len(),
                    shim_binary_available,
                });
            }
            let kernel = LocalKernel::open(&self.config.home)
                .map_err(|e| anyhow!("orditela_kernel_open_failed: {e}"))?;
            let tasks = kernel
                .list_tasks()
                .map_err(|e| anyhow!("orditela_task_list_failed: {e}"))?;
            Ok(OrditelaStatus {
                ok: true,
                connected: true,
                transport: OrditelaTransport::LocalKernel,
                home: kernel.home().to_path_buf(),
                shim: None,
                tasks_count: tasks.len(),
                shim_binary_available,
            })
        }

        /// Submit a local supervised task to `Orditela` (auto-attaching/starting
        /// persistent `orditela-shim` when available, else running through the
        /// shared `LocalKernel` WAL ledger).
        pub fn dispatch_task(
            &self,
            request: OrditelaDispatchRequest,
        ) -> Result<OrditelaDispatchOutcome> {
            self.dispatch_task_streaming(request, |_| {})
        }

        pub fn dispatch_task_streaming(
            &self,
            request: OrditelaDispatchRequest,
            mut on_event: impl FnMut(&SupervisionEvent),
        ) -> Result<OrditelaDispatchOutcome> {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            let await_completion = request.await_completion;
            let spec = request.into_task_spec();

            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if let Some(client) = self.try_connect_shim(true)? {
                let submitted = client
                    .submit_task(spec)
                    .map_err(|e| anyhow!("orditela_task_submit_failed: {e}"))?;
                if await_completion {
                    let mut collected = Vec::new();
                    let (final_snap, next_cursor) = client
                        .wait_task(&submitted.task_id, 0, |ev| {
                            on_event(ev);
                            collected.push(ev.clone());
                        })
                        .map_err(|e| anyhow!("orditela_task_wait_failed: {e}"))?;
                    let (stdout, stderr) = collect_streams(&collected);
                    return Ok(OrditelaDispatchOutcome {
                        ok: true,
                        transport: OrditelaTransport::ShimIpc,
                        home: client.home().to_path_buf(),
                        task: final_snap,
                        next_cursor,
                        stdout,
                        stderr,
                        events: collected,
                    });
                }
                let page = client
                    .poll_events(Some(&submitted.task_id), 0, 256)
                    .map_err(|e| anyhow!("orditela_task_events_failed: {e}"))?;
                for ev in &page.events {
                    on_event(ev);
                }
                let (stdout, stderr) = collect_streams(&page.events);
                return Ok(OrditelaDispatchOutcome {
                    ok: true,
                    transport: OrditelaTransport::ShimIpc,
                    home: client.home().to_path_buf(),
                    task: submitted,
                    next_cursor: page.next_cursor,
                    stdout,
                    stderr,
                    events: page.events,
                });
            }

            let mut kernel = LocalKernel::open(&self.config.home)
                .map_err(|e| anyhow!("orditela_kernel_open_failed: {e}"))?;
            let cap_root = match &spec.write_boundary {
                WriteBoundary::ConfinedRoot { writable_root, .. } => Some(writable_root.clone()),
                WriteBoundary::CowSnapshot { workspace_root, .. } => Some(workspace_root.clone()),
                WriteBoundary::Unrestricted => None,
            };
            let cap = kernel.mint_root_cap(host_rights::ALL, cap_root);
            let snap = kernel
                .execute_local_process(&cap, spec)
                .map_err(|e| anyhow!("orditela_local_exec_failed: {e}"))?;
            let events = kernel
                .events_since(Some(&snap.task_id), 0, 1024)
                .map_err(|e| anyhow!("orditela_events_read_failed: {e}"))?;
            for ev in &events {
                on_event(ev);
            }
            let next_cursor = events.last().map(|e| e.seq).unwrap_or(snap.last_seq);
            let (stdout, stderr) = collect_streams(&events);
            Ok(OrditelaDispatchOutcome {
                ok: true,
                transport: OrditelaTransport::LocalKernel,
                home: kernel.home().to_path_buf(),
                task: snap,
                next_cursor,
                stdout,
                stderr,
                events,
            })
        }

        pub fn task_status(&self, task_id: &str) -> Result<(OrditelaTransport, TaskSnapshot)> {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if let Some(client) = self.try_connect_shim(false)? {
                let snap = client
                    .task_status(task_id)
                    .map_err(|e| anyhow!("orditela_task_status_failed: {e}"))?;
                return Ok((OrditelaTransport::ShimIpc, snap));
            }
            let kernel = LocalKernel::open(&self.config.home)
                .map_err(|e| anyhow!("orditela_kernel_open_failed: {e}"))?;
            let snap = kernel
                .task_snapshot(task_id)
                .map_err(|e| anyhow!("orditela_task_not_found: {e}"))?;
            Ok((OrditelaTransport::LocalKernel, snap))
        }

        pub fn list_tasks(&self) -> Result<(OrditelaTransport, Vec<TaskSnapshot>)> {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if let Some(client) = self.try_connect_shim(false)? {
                let tasks = client
                    .list_tasks()
                    .map_err(|e| anyhow!("orditela_task_list_failed: {e}"))?;
                return Ok((OrditelaTransport::ShimIpc, tasks));
            }
            let kernel = LocalKernel::open(&self.config.home)
                .map_err(|e| anyhow!("orditela_kernel_open_failed: {e}"))?;
            let tasks = kernel
                .list_tasks()
                .map_err(|e| anyhow!("orditela_task_list_failed: {e}"))?;
            Ok((OrditelaTransport::LocalKernel, tasks))
        }

        pub fn poll_events(
            &self,
            task_id: Option<&str>,
            after_seq: u64,
            limit: usize,
        ) -> Result<OrditelaEventsView> {
            let limit = limit.clamp(1, 1024);
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if let Some(client) = self.try_connect_shim(false)? {
                let EventsPage {
                    events,
                    next_cursor,
                    done,
                } = client
                    .poll_events(task_id, after_seq, limit)
                    .map_err(|e| anyhow!("orditela_task_events_failed: {e}"))?;
                let (stdout, stderr) = collect_streams(&events);
                return Ok(OrditelaEventsView {
                    ok: true,
                    transport: OrditelaTransport::ShimIpc,
                    events,
                    next_cursor,
                    done,
                    stdout,
                    stderr,
                });
            }
            let kernel = LocalKernel::open(&self.config.home)
                .map_err(|e| anyhow!("orditela_kernel_open_failed: {e}"))?;
            let events = kernel
                .events_since(task_id, after_seq, limit)
                .map_err(|e| anyhow!("orditela_task_events_failed: {e}"))?;
            let next_cursor = events.last().map(|e| e.seq).unwrap_or(after_seq);
            let done = match task_id {
                Some(tid) => kernel
                    .task_snapshot(tid)
                    .map(|s| {
                        s.state.is_terminal() || s.state == orditela_sdk::host::TaskState::Yielded
                    })
                    .unwrap_or(true),
                None => true,
            };
            let (stdout, stderr) = collect_streams(&events);
            Ok(OrditelaEventsView {
                ok: true,
                transport: OrditelaTransport::LocalKernel,
                events,
                next_cursor,
                done,
                stdout,
                stderr,
            })
        }

        /// Stream supervision events for `task_id` after `after_seq` until the
        /// task finishes or yields.
        pub fn wait_task(
            &self,
            task_id: &str,
            after_seq: u64,
            mut on_event: impl FnMut(&SupervisionEvent),
        ) -> Result<OrditelaDispatchOutcome> {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if let Some(client) = self.try_connect_shim(false)? {
                let mut collected = Vec::new();
                let (snap, next_cursor) = client
                    .wait_task(task_id, after_seq, |ev| {
                        on_event(ev);
                        collected.push(ev.clone());
                    })
                    .map_err(|e| anyhow!("orditela_task_wait_failed: {e}"))?;
                let (stdout, stderr) = collect_streams(&collected);
                return Ok(OrditelaDispatchOutcome {
                    ok: true,
                    transport: OrditelaTransport::ShimIpc,
                    home: client.home().to_path_buf(),
                    task: snap,
                    next_cursor,
                    stdout,
                    stderr,
                    events: collected,
                });
            }
            let kernel = LocalKernel::open(&self.config.home)
                .map_err(|e| anyhow!("orditela_kernel_open_failed: {e}"))?;
            let snap = kernel
                .task_snapshot(task_id)
                .map_err(|e| anyhow!("orditela_task_not_found: {e}"))?;
            let events = kernel
                .events_since(Some(task_id), after_seq, 1024)
                .map_err(|e| anyhow!("orditela_task_events_failed: {e}"))?;
            for ev in &events {
                on_event(ev);
            }
            let next_cursor = events.last().map(|e| e.seq).unwrap_or(after_seq);
            let (stdout, stderr) = collect_streams(&events);
            Ok(OrditelaDispatchOutcome {
                ok: true,
                transport: OrditelaTransport::LocalKernel,
                home: kernel.home().to_path_buf(),
                task: snap,
                next_cursor,
                stdout,
                stderr,
                events,
            })
        }

        pub fn yield_task(
            &self,
            task_id: &str,
            reason: orditela_sdk::host::YieldReasonWire,
            wake: orditela_sdk::host::WakeConditionWire,
            continuation: Vec<u8>,
        ) -> Result<(OrditelaTransport, TaskSnapshot)> {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if let Some(client) = self.try_connect_shim(false)? {
                let snap = client
                    .yield_task(task_id, reason.into(), wake.into(), continuation)
                    .map_err(|e| anyhow!("orditela_task_yield_failed: {e}"))?;
                return Ok((OrditelaTransport::ShimIpc, snap));
            }
            let mut kernel = LocalKernel::open(&self.config.home)
                .map_err(|e| anyhow!("orditela_kernel_open_failed: {e}"))?;
            let snap = kernel
                .yield_task(task_id, reason.into(), wake.into(), continuation)
                .map_err(|e| anyhow!("orditela_task_yield_failed: {e}"))?;
            Ok((OrditelaTransport::LocalKernel, snap))
        }

        pub fn resume_task(
            &self,
            task_id: &str,
            wake: orditela_sdk::host::WakeConditionWire,
        ) -> Result<(OrditelaTransport, TaskSnapshot)> {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if let Some(client) = self.try_connect_shim(false)? {
                let snap = client
                    .resume_task(task_id, wake.into())
                    .map_err(|e| anyhow!("orditela_task_resume_failed: {e}"))?;
                return Ok((OrditelaTransport::ShimIpc, snap));
            }
            let mut kernel = LocalKernel::open(&self.config.home)
                .map_err(|e| anyhow!("orditela_kernel_open_failed: {e}"))?;
            let cap = kernel.mint_root_cap(host_rights::ALL, None);
            let snap = kernel
                .resume_task(&cap, task_id, wake.into())
                .map_err(|e| anyhow!("orditela_task_resume_failed: {e}"))?;
            Ok((OrditelaTransport::LocalKernel, snap))
        }

        pub fn cancel_task(&self, task_id: &str) -> Result<(OrditelaTransport, TaskSnapshot)> {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if let Some(client) = self.try_connect_shim(false)? {
                let snap = client
                    .cancel_task(task_id)
                    .map_err(|e| anyhow!("orditela_task_cancel_failed: {e}"))?;
                return Ok((OrditelaTransport::ShimIpc, snap));
            }
            let mut kernel = LocalKernel::open(&self.config.home)
                .map_err(|e| anyhow!("orditela_kernel_open_failed: {e}"))?;
            let cap = kernel.mint_root_cap(host_rights::ALL, None);
            let snap = kernel
                .cancel_task(&cap, task_id)
                .map_err(|e| anyhow!("orditela_task_cancel_failed: {e}"))?;
            Ok((OrditelaTransport::LocalKernel, snap))
        }

        pub fn reconcile_effect(
            &self,
            task_id: &str,
            effect_id: EffectIdWire,
            settled_outcome: Option<Vec<u8>>,
        ) -> Result<(OrditelaTransport, EffectState)> {
            let core_id = effect_id.into();
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if let Some(client) = self.try_connect_shim(false)? {
                let state = client
                    .reconcile_effect(task_id, &core_id, settled_outcome)
                    .map_err(|e| anyhow!("orditela_effect_reconcile_failed: {e}"))?;
                return Ok((OrditelaTransport::ShimIpc, state));
            }
            let mut kernel = LocalKernel::open(&self.config.home)
                .map_err(|e| anyhow!("orditela_kernel_open_failed: {e}"))?;
            let state = kernel
                .reconcile_effect(task_id, &core_id, |_| settled_outcome)
                .map_err(|e| anyhow!("orditela_effect_reconcile_failed: {e}"))?;
            Ok((OrditelaTransport::LocalKernel, state))
        }

        /// Evaluate a bounded deterministic `GraphPolicy` or `WasmPolicy` hook.
        pub fn evaluate_policy(
            &self,
            request: OrditelaPolicyRequest,
        ) -> Result<OrditelaPolicyOutcome> {
            match (request.graph_json.as_deref(), request.wasm_b64.as_deref()) {
                (Some(graph_json), None) => {
                    #[cfg(any(target_os = "macos", target_os = "linux"))]
                    if let Some(client) = self.try_connect_shim(false)? {
                        let res = client
                            .evaluate_graph_policy(
                                graph_json,
                                &request.condition,
                                &request.eligible,
                            )
                            .map_err(|e| anyhow!("orditela_policy_eval_failed: {e}"))?;
                        return Ok(OrditelaPolicyOutcome {
                            ok: true,
                            kind: "graph".to_owned(),
                            channel: res.channel,
                            digest: res.digest,
                            steps_or_fuel: res.steps,
                        });
                    }
                    let policy = GraphPolicy::load_json(graph_json, Budget::default())
                        .map_err(|e| anyhow!("orditela_policy_admission_failed: {e}"))?;
                    let decision: PolicyDecision = PolicyHook::Graph(policy)
                        .select_channel(&request.condition, &request.eligible)
                        .map_err(|e| anyhow!("orditela_policy_eval_failed: {e}"))?;
                    Ok(OrditelaPolicyOutcome {
                        ok: true,
                        kind: "graph".to_owned(),
                        channel: decision.channel,
                        digest: decision.digest,
                        steps_or_fuel: decision.steps_or_fuel,
                    })
                }
                (None, Some(wasm_b64)) => {
                    let bytes = BASE64
                        .decode(wasm_b64)
                        .context("orditela_policy_wasm_base64_invalid")?;
                    let mut budget = WasmBudget::default();
                    if let Some(fuel) = request.max_fuel {
                        budget.fuel_limit = fuel;
                    }
                    if let Some(mem) = request.max_memory_bytes {
                        budget.max_memory_bytes = mem;
                    }
                    let policy = WasmPolicy::load_bytes(&bytes, budget)
                        .map_err(|e| anyhow!("orditela_policy_wasm_admission_failed: {e}"))?;
                    let decision = PolicyHook::Wasm(policy)
                        .select_channel(&request.condition, &request.eligible)
                        .map_err(|e| anyhow!("orditela_policy_wasm_eval_failed: {e}"))?;
                    Ok(OrditelaPolicyOutcome {
                        ok: true,
                        kind: "wasm".to_owned(),
                        channel: decision.channel,
                        digest: decision.digest,
                        steps_or_fuel: decision.steps_or_fuel,
                    })
                }
                _ => Err(anyhow!(
                    "orditela_policy_invalid: provide exactly one of graphJson or wasmB64"
                )),
            }
        }

        pub fn drain(&self, force: bool) -> Result<Value> {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if let Some(client) = self.try_connect_shim(false)? {
                let DrainStatus {
                    draining,
                    active_tasks,
                } = client
                    .drain(force)
                    .map_err(|e| anyhow!("orditela_shim_drain_failed: {e}"))?;
                return Ok(json!({
                    "ok": true,
                    "transport": OrditelaTransport::ShimIpc,
                    "draining": draining,
                    "activeTasks": active_tasks,
                }));
            }
            #[cfg(target_os = "windows")]
            let _ = force;
            Ok(json!({
                "ok": true,
                "transport": OrditelaTransport::LocalKernel,
                "draining": false,
                "activeTasks": 0,
            }))
        }
    }

    /// Collect UTF-8 lossy stdout and stderr text from a slice of supervision events.
    pub fn collect_streams(events: &[SupervisionEvent]) -> (String, String) {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        for ev in events {
            match &ev.kind {
                SupervisionEventKind::Stdout { bytes } => stdout.extend_from_slice(bytes),
                SupervisionEventKind::Stderr { bytes } => stderr.extend_from_slice(bytes),
                _ => {}
            }
        }
        (
            String::from_utf8_lossy(&stdout).into_owned(),
            String::from_utf8_lossy(&stderr).into_owned(),
        )
    }

    #[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
    mod tests {
        use super::*;
        use orditela_sdk::host::{TaskState, WakeConditionWire, YieldReasonWire};
        use std::fs;
        use std::time::Duration;

        #[test]
        fn dispatches_over_persistent_shim_inheriting_real_user_env_and_confining_writes() {
            let tmp = tempfile::tempdir().expect("tempdir");
            let home = tmp.path().join("orditela-home");
            let allowed = tmp.path().join("workspace");
            let forbidden = tmp.path().join("outside");
            fs::create_dir_all(&allowed).expect("allowed dir");
            fs::create_dir_all(&forbidden).expect("forbidden dir");

            let _shim =
                EmbeddedOrditelaShim::start(&home, Duration::from_secs(30)).expect("start shim");
            let bridge = OrditelaBridge::for_lico_data_home(Some(home.clone()), None);
            let status = bridge.status().expect("status");
            assert_eq!(status.transport, OrditelaTransport::ShimIpc);
            assert!(status.shim.is_some());

            // 1. Default EnvPolicy::Inherit preserves caller's real PATH & HOME.
            let expected_path = std::env::var("PATH").unwrap_or_default();
            let env_outcome = bridge
                .dispatch_task(OrditelaDispatchRequest {
                    task_id: None,
                    domain: "lico-test".to_owned(),
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), "printf '%s' \"$PATH\"".to_owned()],
                    cwd: Some(allowed.clone()),
                    env_policy: EnvPolicy::Inherit,
                    write_boundary: WriteBoundary::ConfinedRoot {
                        writable_root: allowed.clone(),
                        allow_network: false,
                        allow_children: true,
                    },
                    memory_limits: None,
                    supervision: SupervisionPolicy::OneForOne,
                    metadata: BTreeMap::new(),
                    await_completion: true,
                    ord_home: None,
                })
                .expect("dispatch env task");
            assert_eq!(env_outcome.transport, OrditelaTransport::ShimIpc);
            assert_eq!(env_outcome.task.state, TaskState::Completed);
            assert_eq!(env_outcome.stdout, expected_path);

            // 2. WriteBoundary::ConfinedRoot allows writes inside `allowed` and blocks `forbidden`.
            let inside_file = allowed.join("ok.txt");
            let outside_file = forbidden.join("nope.txt");
            let script = format!(
                "echo ok > '{}' && (echo nope > '{}' 2>/dev/null && exit 9 || exit 0)",
                inside_file.display(),
                outside_file.display()
            );
            let boundary_outcome = bridge
                .dispatch_task(OrditelaDispatchRequest {
                    task_id: None,
                    domain: "lico-test".to_owned(),
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), script],
                    cwd: Some(allowed.clone()),
                    env_policy: EnvPolicy::Inherit,
                    write_boundary: WriteBoundary::ConfinedRoot {
                        writable_root: allowed.clone(),
                        allow_network: false,
                        allow_children: true,
                    },
                    memory_limits: None,
                    supervision: SupervisionPolicy::OneForOne,
                    metadata: BTreeMap::new(),
                    await_completion: true,
                    ord_home: None,
                })
                .expect("dispatch boundary task");
            assert_eq!(boundary_outcome.task.state, TaskState::Completed);
            assert_eq!(boundary_outcome.task.exit_code, Some(0));
            assert!(inside_file.is_file());
            assert!(!outside_file.exists());

            // 3. Yield / resume round-trip across a fresh bridge instance (reattach).
            let yieldable = bridge
                .dispatch_task(OrditelaDispatchRequest {
                    task_id: Some("yield-demo".to_owned()),
                    domain: "lico-test".to_owned(),
                    program: "/bin/sleep".to_owned(),
                    args: vec!["5".to_owned()],
                    cwd: Some(allowed),
                    env_policy: EnvPolicy::Inherit,
                    write_boundary: WriteBoundary::Unrestricted,
                    memory_limits: None,
                    supervision: SupervisionPolicy::OneForOne,
                    metadata: BTreeMap::new(),
                    await_completion: false,
                    ord_home: None,
                })
                .expect("submit sleep task");
            let yielded = bridge
                .yield_task(
                    &yieldable.task.task_id,
                    YieldReasonWire::Approval,
                    WakeConditionWire::ApprovalGranted,
                    b"checkpoint-v1".to_vec(),
                )
                .expect("yield task");
            assert_eq!(yielded.1.state, TaskState::Yielded);

            // Fresh bridge instance reattaches to the same persistent shim.
            let bridge2 = OrditelaBridge::for_lico_data_home(Some(home), None);
            let resumed = bridge2
                .resume_task(&yieldable.task.task_id, WakeConditionWire::ApprovalGranted)
                .expect("resume task");
            assert_eq!(resumed.1.state, TaskState::Running);
            let cancelled = bridge2
                .cancel_task(&yieldable.task.task_id)
                .expect("cancel sleep task");
            assert!(cancelled.1.cancel_requested);
        }

        #[test]
        fn terminal_full_profile_exposes_agentops_and_immutable_defense() {
            let tmp = tempfile::tempdir().expect("tempdir");
            let layout = orditela_sdk::agentops::AgentOpsLayout::open(tmp.path())
                .expect("open agentops layout");
            assert!(layout.telostate_dir().is_dir());
            let _telostate = layout.open_telostate().expect("open telostate store");
            let _nomosica = layout.open_nomosica().expect("open nomosica store");

            let disabled_low_risk = orditela_sdk::defense::CommandDefensePolicy {
                enabled: false,
                blocked_patterns: Vec::new(),
                allowed_overrides: vec!["rm -rf /".to_owned()],
                require_trash_for_deletes: false,
            };
            let blocked = disabled_low_risk.evaluate_runtime("rm -rf /");
            assert!(!blocked.is_allowed());
            assert!(
                blocked
                    .high_risk
                    .contains(&orditela_sdk::defense::HighRiskViolation::RootDelete)
            );
            let prose = disabled_low_risk
                .evaluate_inbound("The credential-free endpoint exposes /metrics.");
            assert!(prose.is_allowed());
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub use bridge_impl::*;

/// Guarded extension turns run in a child so the host's PATH never changes.
pub mod extension_defense {
    use orditela_sdk::{defense, runner::CoreRunner};
    use serde_json::Value;
    use std::{
        path::Path,
        process::{Command, Stdio},
    };

    /// Inspect ACP requests before either the approval broker or a turn grant.
    pub fn permission_blocked(frame: &Value) -> bool {
        if std::env::var_os(defense::ORDITELA_DEFENSE_SHIM_DIR_ENV).is_none() {
            return false;
        }
        let tool = &frame["params"]["toolCall"];
        defense::evaluate_permission(
            &defense::CommandDefensePolicy::default(),
            tool["title"].as_str().unwrap_or_default(),
            Some(tool),
        )
        .is_blocked()
    }

    pub fn rejection(prompt: &str) -> Option<String> {
        defense::evaluate_inbound_prompt(&defense::CommandDefensePolicy::default(), prompt)
            .quarantine_error_code()
    }

    pub fn send(home: &Path, workspace: &Path, params: &Value) -> anyhow::Result<Value> {
        let exe = std::env::current_exe()?;
        let private = tempfile::Builder::new()
            .prefix("extension-turn-")
            .tempdir_in(home)?;
        let mut runner = CoreRunner::open(private.path(), home.join("virtual-agent"))?;
        let shims = runner.install_path_shims(&exe, "defense-shim")?;
        runner.mount_workspace_defense_hooks(workspace, &exe)?;
        let path = defense::prepend_shim_dir_to_path(&shims, std::env::var_os("PATH").as_deref());
        let mut child = Command::new(exe)
            .arg("--data-home")
            .arg(home)
            .args([
                "agent",
                "conversation",
                "send",
                "--stdin-json",
                "true",
                "--json",
            ])
            .env("PATH", path)
            .env(defense::ORDITELA_DEFENSE_SHIM_DIR_ENV, &shims)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let write = serde_json::to_writer(
            child
                .stdin
                .take()
                .ok_or_else(|| anyhow::anyhow!("missing dispatch stdin"))?,
            params,
        );
        let output = child.wait_with_output()?;
        defense::cleanup_protected_path_shims(&shims)?;
        write?;
        anyhow::ensure!(output.status.success(), "guarded dispatch failed");
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    pub fn entry(args: &[String]) -> Option<i32> {
        let policy = defense::CommandDefensePolicy::default();
        match args {
            [op, tool, sep, rest @ ..] if op == "defense-shim" && sep == "--" => {
                Some(match defense::execute_defense_shim(&policy, tool, rest) {
                    Ok(code) => code,
                    Err(defense::DefenseError::Blocked { code, .. }) => {
                        eprintln!("{code}");
                        126
                    }
                    Err(_) => 127,
                })
            }
            [op, opts @ ..] if op == "hook-check" => {
                let flag = |name: &str| {
                    opts.windows(2).find_map(|pair| match pair {
                        [key, value] if key == name => Some(value.as_str()),
                        _ => None,
                    })
                };
                let outcome = defense::run_hook_check_reader(
                    flag("--harness"),
                    &policy,
                    flag("--workspace-root").map(Path::new),
                    std::io::stdin().lock(),
                );
                println!("{}", outcome.stdout_json);
                if let Some(message) = outcome.stderr_text {
                    eprintln!("{message}");
                }
                Some(outcome.exit_code)
            }
            _ => None,
        }
    }
}
