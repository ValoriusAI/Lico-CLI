//! Host process supervision, Stop-hook lifecycle, and replay glue for
//! Antigravity (`agy --print`) over `a4aa_antigravity::cli_protocol` and
//! `acop_antigravity`.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
#[cfg(unix)]
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use a4aa_antigravity::cli_protocol::PtyOutputParser;
use a4aa_antigravity::cli_protocol::{self, AUTHORIZE_ARGS, DANGEROUS_SKIP_MODE, TerminalFacts};
use acop_antigravity::{brain_conversation_dir, valid_conversation_id};
use lico_agent_adapter_sdk::Transition;
use lico_agent_adapter_sdk::adapters::AdapterContract;
use lico_agent_adapter_sdk::adapters::driver_registry::{
    registry_get, registry_insert, registry_remove,
};
use lico_agent_adapter_sdk::port::{DurableIdentityRequest, ExecutionOutcome, ParserRegistration};
use lico_agent_adapter_sdk::replay::{FrameReplay, RecordedFrame};
use lico_agent_drivers::runtime_adapters::apply_subagent_caller_context;
use lico_foundation::platform::agent_workspace::resolve_local_agent_workspace;
use lico_foundation::platform::file_security::atomic_write_private_text;
use lico_foundation::platform::paths;
#[cfg(not(unix))]
use lico_foundation::platform::process_supervisor::SupervisedChild;
use lico_foundation::platform::process_supervisor::{
    IO_THREAD_EXIT_GRACE, SupervisedChild as ProbeChild, configure_untrusted_agent_command,
    join_bounded,
};
#[cfg(unix)]
use lico_foundation::platform::pty_transport::{self, PtyEvent};
use lico_foundation::platform::raw_execution::{
    RawExecutionDirection, RawExecutionObserver, RawExecutionScope,
};
use serde_json::{Value, json};

use crate::platform::turn_event_emit;
use crate::platform::user_shell_environment;

pub const ADAPTER_ID: &str = "antigravity";
pub const DRIVER_ID: &str = "antigravity-cli";
pub const RUNTIME_PROTOCOL: &str = "antigravity-cli-argv-hook-v1";
pub const FRAMING: &str = "pty-hook-json";

pub const CLI_SUBCOMMAND: &str = "internal-antigravity-receipt";
pub const HOOK_NAMESPACE: &str = "lico-up-antigravity-session";
pub const RECEIPT_ENV: &str = "LICO_ANTIGRAVITY_SESSION_RECEIPT";
pub const VENDOR_CONVERSATION_ENV: &str = "ANTIGRAVITY_CONVERSATION_ID";

const RETIRED_SCRIPT_NAME: &str = "session-receipt-hook.sh";
const RECEIPT_SUBCOMMAND: &str = "receipt";
const LEGACY_PACKAGE_PROGRAM: &str = "lico-agent-antigravity";

const PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(50);
const AUTH_PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const AUTHORIZE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const MAX_PROBE_OUTPUT_BYTES: usize = 8 * 1024;
const DEFAULT_EXECUTABLE: &str = "agy";
const MAX_STDERR_EXCERPT_BYTES: usize = 4096;

pub const CONTRACT: AdapterContract = AdapterContract::new(ADAPTER_ID, FRAMING);
pub const REGISTRATION: ParserRegistration =
    ParserRegistration::new(CONTRACT, execution_transitions, valid_identity);

pub fn execution_transitions(outcome: &ExecutionOutcome<'_>) -> Vec<Transition> {
    match outcome.failure {
        None => {
            super::wire_steps_to_transitions(cli_protocol::completed_transitions(outcome.output))
        }
        Some(failure) => super::wire_steps_to_transitions(cli_protocol::failure_transitions(
            failure.code,
            failure.stage,
            failure.message,
        )),
    }
}

pub fn valid_identity(request: &DurableIdentityRequest<'_>) -> bool {
    match request.location {
        Some(location) => location
            .file_stem()
            .and_then(|stem| stem.to_str())
            .is_some_and(|stem| stem == request.session_id && valid_conversation_id(stem)),
        None => valid_conversation_id(request.session_id),
    }
}

/// Host subagent caller-provider identity exported for child Agent processes.
#[allow(dead_code)]
pub fn subagent_caller_context() -> Option<String> {
    let provider = std::env::var("LICO_MCP_CALLER_PROVIDER")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("LICOUP_MCP_CALLER_PROVIDER").ok())?;
    if provider.trim().is_empty() {
        return None;
    }
    Some(provider)
}

// ---------------------------------------------------------------------------
// Internal Stop-hook receipt writer (`licoup internal-antigravity-receipt`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HookOutcome {
    Recorded,
    KeptExisting,
    NoIdentity,
}

impl HookOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Recorded => "recorded",
            Self::KeptExisting => "kept-existing",
            Self::NoIdentity => "no-identity",
        }
    }
}

pub fn internal_receipt_main() -> io::Result<()> {
    let mut payload = String::new();
    const LIMIT: u64 = 1024 * 1024;
    if io::stdin()
        .take(LIMIT + 1)
        .read_to_string(&mut payload)
        .is_err()
        || payload.len() as u64 > LIMIT
    {
        payload.clear();
    }
    let parsed_json = serde_json::from_str::<Value>(&payload).ok();
    let hook_event = parsed_json
        .as_ref()
        .and_then(|v| v.get("hookEventName"))
        .and_then(Value::as_str);
    let outcome = match run_receipt_hook(&payload) {
        Ok(outcome) => outcome,
        Err(_) => {
            eprintln!("Antigravity hook receipt not written");
            HookOutcome::NoIdentity
        }
    };
    let response = match hook_event {
        Some("PreInvocation") => {
            let invocation_num = parsed_json
                .as_ref()
                .and_then(|v| v.get("invocationNum"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let steered = if invocation_num >= 1 {
                receipt_path()
                    .map(|path| drain_steer_messages(&path))
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            if steered.is_empty() {
                json!({})
            } else {
                json!({
                    "injectSteps": steered
                        .into_iter()
                        .map(|msg| json!({ "userMessage": msg }))
                        .collect::<Vec<_>>(),
                })
            }
        }
        Some("Stop") => {
            let reason = parsed_json
                .as_ref()
                .and_then(|v| v.get("terminationReason"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let steered = if reason == "NO_TOOL_CALL" {
                receipt_path()
                    .map(|path| drain_steer_messages(&path))
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            if steered.is_empty() {
                json!({ "receipt": outcome.as_str() })
            } else {
                json!({
                    "decision": "continue",
                    "reason": format!(
                        "The user sent follow-up message(s) while you were finishing; please address them before concluding:\n\n{}",
                        steered.join("\n\n")
                    ),
                })
            }
        }
        _ => json!({ "receipt": outcome.as_str() }),
    };
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    serde_json::to_writer(&mut writer, &response)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn steer_spool_dir(receipt_path: &Path) -> PathBuf {
    let mut os = receipt_path.as_os_str().to_os_string();
    os.push(".steer.d");
    PathBuf::from(os)
}

static STEER_ENQUEUE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn enqueue_steer_message(receipt_path: &Path, text: &str) -> io::Result<()> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty steer"));
    }
    let dir = steer_spool_dir(receipt_path);
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = STEER_ENQUEUE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let stem = format!("{nanos:020}-{seq:08}");
    let tmp_path = dir.join(format!("{stem}.tmp"));
    let final_path = dir.join(format!("{stem}.json"));
    atomic_write_private_text(&tmp_path, &json!({ "text": trimmed }).to_string())
        .map_err(|_| io::Error::other("steer spool write failed"))?;
    fs::rename(&tmp_path, &final_path)
}

fn drain_steer_messages(receipt_path: &Path) -> Vec<String> {
    let dir = steer_spool_dir(receipt_path);
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    files.sort();
    let mut messages = Vec::new();
    for file in files {
        let claimed = file.with_extension("claimed");
        if fs::rename(&file, &claimed).is_err() {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&claimed)
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
            && let Some(text) = val.get("text").and_then(Value::as_str).map(str::trim)
            && !text.is_empty()
        {
            messages.push(text.to_owned());
        }
        let _ = fs::remove_file(&claimed);
    }
    messages
}

fn cleanup_steer_spool(receipt_path: &Path) {
    let _ = fs::remove_dir_all(steer_spool_dir(receipt_path));
}

fn run_receipt_hook(payload: &str) -> io::Result<HookOutcome> {
    let Some(path) = receipt_path() else {
        return Ok(HookOutcome::NoIdentity);
    };
    record_receipt_with_environment(&path, payload, vendor_environment_identity().as_deref())
}

fn receipt_path() -> Option<PathBuf> {
    std::env::var_os(RECEIPT_ENV)
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
}

fn record_receipt_with_environment(
    path: &Path,
    payload: &str,
    vendor_environment_id: Option<&str>,
) -> io::Result<HookOutcome> {
    let (conversation_id, kept_existing) = match cli_protocol::parse_hook_receipt(payload) {
        Some(recovered) => (recovered, false),
        None => match vendor_environment_id
            .map(str::trim)
            .filter(|value| valid_conversation_id(value))
            .map(str::to_owned)
        {
            Some(recovered) => (recovered, false),
            None => match existing_receipt_identity(path) {
                Some(recorded) => (recorded, true),
                None => {
                    return Ok(if path.is_file() {
                        HookOutcome::KeptExisting
                    } else {
                        HookOutcome::NoIdentity
                    });
                }
            },
        },
    };
    atomic_write_private_text(
        path,
        &json!({ "conversationId": conversation_id }).to_string(),
    )
    .map_err(|_| io::Error::other("receipt could not be written"))?;
    Ok(if kept_existing {
        HookOutcome::KeptExisting
    } else {
        HookOutcome::Recorded
    })
}

fn vendor_environment_identity() -> Option<String> {
    std::env::var(VENDOR_CONVERSATION_ENV)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| valid_conversation_id(value))
}

fn existing_receipt_identity(path: &Path) -> Option<String> {
    if !fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    fs::File::open(path)
        .ok()?
        .take(65537)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() > 65536 {
        return None;
    }
    cli_protocol::parse_hook_receipt(&text)
}

// ---------------------------------------------------------------------------
// Active-turn cancellation & session cleanup
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlDisposition {
    Accepted,
    NotPersisted,
    NoActiveTurn,
    SessionUnavailable,
    TransportUnavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TurnClaim {
    Active { pid: u32 },
    PendingCancel,
    Interrupted,
    Exited,
}

const REGISTRY_NAMESPACE: &str = "antigravity-active-turn";
const MAX_ACTIVE_TURNS: usize = 128;

fn register_active_turn(session_id: &str, pid: u32) {
    if !valid_conversation_id(session_id) {
        return;
    }
    let pending = matches!(
        registry_get::<TurnClaim>(REGISTRY_NAMESPACE, session_id),
        Some(TurnClaim::PendingCancel)
    );
    let _ = registry_insert(
        REGISTRY_NAMESPACE,
        session_id,
        TurnClaim::Active { pid },
        MAX_ACTIVE_TURNS,
    );
    if pending {
        let _ = interrupt_active(session_id, pid);
    }
}

fn clear_active_turn(session_id: &str) {
    if let Some(TurnClaim::Active { .. }) =
        registry_get::<TurnClaim>(REGISTRY_NAMESPACE, session_id)
    {
        let _ = registry_insert(
            REGISTRY_NAMESPACE,
            session_id,
            TurnClaim::Exited,
            MAX_ACTIVE_TURNS,
        );
    }
}

#[derive(Debug)]
struct ActiveCliTurnRecord {
    turn_id: String,
    control_key: String,
    dispatch_id: String,
    requested_session_id: String,
    membership_id: String,
    conversation_id: String,
    receipt_path: PathBuf,
    pid: u32,
    started_at_ms: i64,
    discovered_session_id: std::sync::Mutex<Option<String>>,
}

impl ActiveCliTurnRecord {
    fn matches_lookup(&self, key: &str) -> bool {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            return false;
        }
        let stripped = trimmed.strip_prefix("turn:").unwrap_or(trimmed);
        if self.turn_id == trimmed
            || (!self.control_key.is_empty()
                && (self.control_key == trimmed || self.control_key == stripped))
            || (!self.dispatch_id.is_empty() && self.dispatch_id == trimmed)
            || (!self.requested_session_id.is_empty() && self.requested_session_id == trimmed)
            || (!self.membership_id.is_empty() && self.membership_id == trimmed)
            || (!self.conversation_id.is_empty() && self.conversation_id == trimmed)
        {
            return true;
        }
        self.discovered_session_id
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .is_some_and(|sid| sid == trimmed)
    }

    fn is_process_alive(&self) -> bool {
        if self.pid == 0 {
            return false;
        }
        #[cfg(unix)]
        {
            let Ok(raw_pid) = i32::try_from(self.pid) else {
                return false;
            };
            raw_pid > 0 && nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw_pid), None).is_ok()
        }
        #[cfg(not(unix))]
        {
            lico_foundation::platform::process_supervisor::process_is_alive(self.pid)
        }
    }
}

static ACTIVE_CLI_TURNS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<ActiveCliTurnRecord>>>,
> = std::sync::OnceLock::new();

fn active_cli_turns_map()
-> &'static std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<ActiveCliTurnRecord>>>
{
    ACTIVE_CLI_TURNS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn register_active_cli_turn(record: std::sync::Arc<ActiveCliTurnRecord>) {
    if let Ok(mut guard) = active_cli_turns_map().lock() {
        if guard.len() >= MAX_ACTIVE_TURNS {
            guard.retain(|_, item| item.is_process_alive());
        }
        guard.insert(record.turn_id.clone(), record);
    }
}

fn unregister_active_cli_turn(turn_id: &str) {
    if let Ok(mut guard) = active_cli_turns_map().lock() {
        guard.remove(turn_id);
    }
}

fn find_active_cli_turn(key: &str) -> Option<std::sync::Arc<ActiveCliTurnRecord>> {
    let guard = active_cli_turns_map().lock().ok()?;
    guard
        .values()
        .find(|item| item.matches_lookup(key) && item.is_process_alive())
        .cloned()
}

pub fn steer(session_id: &str, text: &str) -> ControlDisposition {
    let trimmed_key = session_id.trim();
    if trimmed_key.is_empty() || text.trim().is_empty() {
        return ControlDisposition::SessionUnavailable;
    }
    if let Some(active) = find_active_cli_turn(trimmed_key) {
        if !active.control_key.is_empty() && cancel_claimed(&active.control_key) {
            return ControlDisposition::NoActiveTurn;
        }
        return match enqueue_steer_message(&active.receipt_path, text) {
            Ok(()) => ControlDisposition::Accepted,
            Err(_) => ControlDisposition::TransportUnavailable,
        };
    }
    let stripped = trimmed_key.strip_prefix("turn:").unwrap_or(trimmed_key);
    if !valid_conversation_id(stripped) {
        return ControlDisposition::SessionUnavailable;
    }
    match registry_get::<TurnClaim>(REGISTRY_NAMESPACE, stripped) {
        Some(TurnClaim::Active { .. }) => ControlDisposition::TransportUnavailable,
        Some(TurnClaim::Exited | TurnClaim::Interrupted | TurnClaim::PendingCancel) => {
            ControlDisposition::NoActiveTurn
        }
        None => ControlDisposition::SessionUnavailable,
    }
}

pub fn cancel(session_id: &str) -> ControlDisposition {
    if !valid_conversation_id(session_id) {
        return ControlDisposition::SessionUnavailable;
    }
    match registry_get::<TurnClaim>(REGISTRY_NAMESPACE, session_id) {
        Some(TurnClaim::Active { pid }) => interrupt_active(session_id, pid),
        Some(TurnClaim::Interrupted) => ControlDisposition::Accepted,
        Some(TurnClaim::Exited) => {
            store_claim(session_id, TurnClaim::Interrupted);
            ControlDisposition::Accepted
        }
        Some(TurnClaim::PendingCancel) => ControlDisposition::NoActiveTurn,
        None => {
            store_claim(session_id, TurnClaim::PendingCancel);
            ControlDisposition::NoActiveTurn
        }
    }
}

fn cancel_claimed(session_id: &str) -> bool {
    if session_id.is_empty() {
        return false;
    }
    matches!(
        registry_get::<TurnClaim>(REGISTRY_NAMESPACE, session_id),
        Some(TurnClaim::Interrupted | TurnClaim::PendingCancel)
    )
}

fn take_cancelled(session_id: &str) -> bool {
    if session_id.is_empty() {
        return false;
    }
    matches!(
        registry_remove::<TurnClaim>(REGISTRY_NAMESPACE, session_id),
        Some(TurnClaim::Interrupted | TurnClaim::PendingCancel)
    )
}

pub fn cleanup_session(session_id: &str) -> ControlDisposition {
    if !valid_conversation_id(session_id) {
        return ControlDisposition::SessionUnavailable;
    }
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return ControlDisposition::TransportUnavailable;
    };
    let Some(brain) = brain_conversation_dir(&home, session_id) else {
        return ControlDisposition::SessionUnavailable;
    };
    if !brain.exists() {
        return ControlDisposition::NotPersisted;
    }
    match trash::delete(&brain) {
        Ok(()) => ControlDisposition::Accepted,
        Err(_) => ControlDisposition::TransportUnavailable,
    }
}

fn interrupt_active(session_id: &str, pid: u32) -> ControlDisposition {
    store_claim(session_id, TurnClaim::Interrupted);
    if interrupt_pid(pid) {
        return ControlDisposition::Accepted;
    }
    store_claim(session_id, TurnClaim::Active { pid });
    ControlDisposition::TransportUnavailable
}

fn store_claim(session_id: &str, claim: TurnClaim) {
    let _ = registry_insert(REGISTRY_NAMESPACE, session_id, claim, MAX_ACTIVE_TURNS);
}

fn interrupt_pid(pid: u32) -> bool {
    #[cfg(unix)]
    {
        use nix::sys::signal::{Signal, kill};
        use nix::unistd::Pid;
        let Ok(raw) = i32::try_from(pid) else {
            return false;
        };
        if raw <= 0 {
            return false;
        }
        kill(Pid::from_raw(-raw), Signal::SIGTERM).is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

// ---------------------------------------------------------------------------
// Driver errors & run model
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct ProtocolFailurePayload {
    pub code: &'static str,
    pub message: &'static str,
    pub stage: &'static str,
    pub user_interaction_required: bool,
    pub request_method: Option<String>,
    pub session_id: Option<String>,
    pub thread_id: Option<String>,
    pub turn_id: Option<String>,
    pub turn_status: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ProtocolFailure(Box<ProtocolFailurePayload>);

impl std::ops::Deref for ProtocolFailure {
    type Target = ProtocolFailurePayload;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ProtocolFailure {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl ProtocolFailure {
    pub fn into_payload(self) -> ProtocolFailurePayload {
        *self.0
    }

    fn new(code: &'static str, message: &'static str, stage: &'static str) -> Self {
        Self(Box::new(ProtocolFailurePayload {
            code,
            message,
            stage,
            user_interaction_required: false,
            request_method: None,
            session_id: None,
            thread_id: None,
            turn_id: None,
            turn_status: None,
        }))
    }

    fn with_session(mut self, session_id: Option<&str>) -> Self {
        let Some(session_id) = session_id.map(str::trim).filter(|value| !value.is_empty()) else {
            return self;
        };
        self.session_id = Some(session_id.to_string());
        self.thread_id = Some(session_id.to_string());
        self
    }

    fn with_user_interaction(mut self) -> Self {
        self.user_interaction_required = true;
        self
    }

    fn with_turn_status(mut self, turn_status: &str) -> Self {
        self.turn_status = Some(turn_status.to_string());
        self
    }
}

#[derive(Clone, Debug, Default)]
pub struct EffectiveSettings {
    pub cwd: Option<String>,
    pub model: Option<String>,
    pub reasoning_effort: Option<String>,
    pub permission_mode: Option<String>,
    pub sandbox: Option<Value>,
    pub approval_policy: Option<Value>,
}

#[derive(Debug)]
pub struct RunResult {
    pub ok: bool,
    pub output: String,
    pub transitions: Vec<Transition>,
    pub error: Option<ProtocolFailure>,
    pub session_id: String,
    pub thread_id: String,
    pub turn_id: String,
    pub turn_status: String,
    pub effective: EffectiveSettings,
    pub status_code: Option<i32>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub started_at: String,
}

impl RunResult {
    fn failed(
        failure: ProtocolFailure,
        started_at: String,
        stdout_truncated: bool,
        stderr_truncated: bool,
    ) -> Self {
        let session_id = failure.session_id.clone().unwrap_or_default();
        let transitions = super::wire_steps_to_transitions(cli_protocol::failure_transitions(
            failure.code,
            failure.stage,
            failure.message,
        ));
        Self {
            ok: false,
            output: String::new(),
            transitions,
            thread_id: failure.thread_id.clone().unwrap_or_default(),
            session_id,
            turn_id: failure.turn_id.clone().unwrap_or_default(),
            turn_status: failure.turn_status.clone().unwrap_or_default(),
            effective: EffectiveSettings::default(),
            error: Some(failure),
            status_code: None,
            stdout_truncated,
            stderr_truncated,
            started_at,
        }
    }
}

// ---------------------------------------------------------------------------
// Hook bridge management & OAuth authorization
// ---------------------------------------------------------------------------

fn bridge_lifecycle_error(action: &str) -> Value {
    json!({
        "ok": false,
        "adapterId": ADAPTER_ID,
        "error": {
            "code": match action {
                "install" => "adapter_plugin_install_failed",
                "uninstall" => "adapter_plugin_uninstall_failed",
                _ => "adapter_plugin_action_failed",
            },
            "stage": "adapter/lifecycle",
            "component": "managed-bridge",
            "retryable": true,
            "recovery": "retry_or_review_local_adapter_state",
        },
    })
}

pub fn hook_bridge_status() -> Value {
    let config_dir = gemini_config_dir().ok();
    let hooks_path = config_dir.as_ref().map(|path| path.join("hooks.json"));
    let hook_registered = hooks_path
        .as_ref()
        .and_then(|path| fs::read_to_string(path).ok())
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|root| root.get(HOOK_NAMESPACE).cloned())
        .is_some();
    let program = package_program_path();
    let program_installed = program.as_ref().is_some_and(|path| path.is_file());
    let installed = hook_registered && program_installed;
    json!({
        "ok": true,
        "adapterId": ADAPTER_ID,
        "driverId": DRIVER_ID,
        "runtimeProtocol": RUNTIME_PROTOCOL,
        "installed": installed,
        "hookRegistered": hook_registered,
        "scriptInstalled": program_installed,
        "hookCommand": program.as_ref().map(|path| hook_command_for(path)),
        "hookNamespace": HOOK_NAMESPACE,
    })
}

pub fn install_hook_bridge() -> Result<Value, Value> {
    ensure_hook_bridge().map_err(|_| bridge_lifecycle_error("install"))?;
    let mut status = hook_bridge_status();
    if let Some(object) = status.as_object_mut() {
        object.insert("action".to_string(), json!("install"));
    }
    Ok(status)
}

pub fn uninstall_hook_bridge_report() -> Result<Value, Value> {
    uninstall_hook_bridge().map_err(|_| bridge_lifecycle_error("uninstall"))?;
    let mut status = hook_bridge_status();
    if let Some(object) = status.as_object_mut() {
        object.insert("action".to_string(), json!("uninstall"));
    }
    Ok(status)
}

fn ensure_hook_bridge() -> Result<(), ProtocolFailure> {
    let command = hook_command()?;
    install_global_hook(&command)
}

fn uninstall_hook_bridge() -> Result<(), ProtocolFailure> {
    let config_dir = gemini_config_dir()?;
    let hooks_path = config_dir.join("hooks.json");
    if hooks_path.exists() {
        let text = fs::read_to_string(&hooks_path).map_err(|_| {
            ProtocolFailure::new(
                "antigravity_hook_bridge_unavailable",
                "Antigravity hooks configuration could not be read.",
                "capability/hooks",
            )
        })?;
        let mut root = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({}));
        if let Some(object) = root.as_object_mut() {
            object.remove(HOOK_NAMESPACE);
            if object.is_empty() {
                let _ = fs::remove_file(&hooks_path);
            } else {
                let encoded = serde_json::to_vec_pretty(&root).map_err(|_| {
                    ProtocolFailure::new(
                        "antigravity_hook_bridge_unavailable",
                        "Antigravity hooks configuration could not be encoded.",
                        "capability/hooks",
                    )
                })?;
                let temporary = hooks_path.with_extension("json.tmp");
                fs::write(&temporary, encoded).map_err(|_| {
                    ProtocolFailure::new(
                        "antigravity_hook_bridge_unavailable",
                        "Antigravity hooks configuration could not be written.",
                        "capability/hooks",
                    )
                })?;
                fs::rename(&temporary, &hooks_path).map_err(|_| {
                    ProtocolFailure::new(
                        "antigravity_hook_bridge_unavailable",
                        "Antigravity hooks configuration could not be updated.",
                        "capability/hooks",
                    )
                })?;
            }
        }
    }
    let directory = gemini_config_dir()?.join("lico-up-antigravity");
    let _ = fs::remove_file(directory.join(RETIRED_SCRIPT_NAME));
    let _ = fs::remove_dir(&directory);
    Ok(())
}

fn receipt_path_for_turn() -> Result<PathBuf, ProtocolFailure> {
    let root = receipt_root()?.join("receipts");
    fs::create_dir_all(&root).map_err(|_| {
        ProtocolFailure::new(
            "antigravity_hook_bridge_unavailable",
            "Antigravity session receipt directory could not be created.",
            "capability/hooks",
        )
    })?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    Ok(root.join(format!("receipt-{}-{}.json", std::process::id(), nonce)))
}

fn read_conversation_id(receipt: &Path) -> Option<String> {
    let text = fs::read_to_string(receipt).ok()?;
    cli_protocol::parse_hook_receipt(&text)
}

fn hook_command() -> Result<String, ProtocolFailure> {
    package_program_path()
        .map(|path| hook_command_for(&path))
        .ok_or_else(|| {
            ProtocolFailure::new(
                "antigravity_hook_bridge_unavailable",
                "The Antigravity adapter package program could not be found next to this client.",
                "capability/hooks",
            )
        })
}

fn hook_command_for(path: &Path) -> String {
    let subcommand = if path
        .file_stem()
        .is_some_and(|name| name == LEGACY_PACKAGE_PROGRAM)
    {
        RECEIPT_SUBCOMMAND
    } else {
        CLI_SUBCOMMAND
    };
    format!("{} {subcommand}", shell_quote(path))
}

fn package_program_path() -> Option<PathBuf> {
    let executable = std::env::current_exe().ok()?;
    if executable.file_stem().is_some_and(|name| name == "lico") {
        return Some(executable);
    }
    let licoup_name = format!("lico{}", std::env::consts::EXE_SUFFIX);
    let legacy_name = format!("{LEGACY_PACKAGE_PROGRAM}{}", std::env::consts::EXE_SUFFIX);
    let mut candidates = Vec::new();
    if let Some(directory) = paths::packaged_binary_directory(&executable) {
        candidates.push(directory.join(&licoup_name));
        candidates.push(directory.join(&legacy_name));
    }
    #[cfg(debug_assertions)]
    if let Some(parent) = executable.parent().and_then(Path::parent) {
        candidates.push(parent.join(&licoup_name));
        candidates.push(parent.join(&legacy_name));
    }
    let macos_bundle = PathBuf::from("/Applications/LicoUp.app/Contents/MacOS");
    candidates.push(macos_bundle.join(&licoup_name));
    candidates.push(macos_bundle.join(&legacy_name));
    candidates.into_iter().find(|candidate| candidate.is_file())
}

fn shell_quote(path: &Path) -> String {
    let text = path.to_string_lossy();
    format!("'{}'", text.replace('\'', r"'\''"))
}

fn receipt_root() -> Result<PathBuf, ProtocolFailure> {
    let root = paths::portable_data_dir()
        .map_err(|_| {
            ProtocolFailure::new(
                "antigravity_hook_bridge_unavailable",
                "Antigravity hook bridge data root is unavailable.",
                "capability/hooks",
            )
        })?
        .join("antigravity");
    fs::create_dir_all(&root).map_err(|_| {
        ProtocolFailure::new(
            "antigravity_hook_bridge_unavailable",
            "Antigravity hook bridge data root could not be created.",
            "capability/hooks",
        )
    })?;
    Ok(root)
}

fn gemini_config_dir() -> Result<PathBuf, ProtocolFailure> {
    if let Ok(override_dir) = std::env::var("LICO_ANTIGRAVITY_GEMINI_CONFIG_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = std::env::var_os("HOME").ok_or_else(|| {
        ProtocolFailure::new(
            "antigravity_hook_bridge_unavailable",
            "Antigravity hook bridge could not resolve the user home directory.",
            "capability/hooks",
        )
    })?;
    Ok(PathBuf::from(home).join(".gemini").join("config"))
}

fn install_global_hook(command: &str) -> Result<(), ProtocolFailure> {
    let config_dir = gemini_config_dir()?;
    fs::create_dir_all(&config_dir).map_err(|_| {
        ProtocolFailure::new(
            "antigravity_hook_bridge_unavailable",
            "Antigravity hooks configuration directory could not be created.",
            "capability/hooks",
        )
    })?;
    let hooks_path = config_dir.join("hooks.json");
    let mut root = if hooks_path.exists() {
        let text = fs::read_to_string(&hooks_path).map_err(|_| {
            ProtocolFailure::new(
                "antigravity_hook_bridge_unavailable",
                "Antigravity hooks configuration could not be read.",
                "capability/hooks",
            )
        })?;
        serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    if !root.is_object() {
        root = json!({});
    }
    let entry = json!({
        "enabled": true,
        "PreInvocation": [
            {
                "type": "command",
                "command": command,
                "timeout": 10
            }
        ],
        "Stop": [
            {
                "type": "command",
                "command": command,
                "timeout": 10
            }
        ]
    });
    root.as_object_mut()
        .expect("hooks root object")
        .insert(HOOK_NAMESPACE.to_string(), entry);
    let encoded = serde_json::to_vec_pretty(&root).map_err(|_| {
        ProtocolFailure::new(
            "antigravity_hook_bridge_unavailable",
            "Antigravity hooks configuration could not be encoded.",
            "capability/hooks",
        )
    })?;
    let temporary = hooks_path.with_extension("json.tmp");
    fs::write(&temporary, encoded).map_err(|_| {
        ProtocolFailure::new(
            "antigravity_hook_bridge_unavailable",
            "Antigravity hooks configuration could not be written.",
            "capability/hooks",
        )
    })?;
    fs::rename(&temporary, &hooks_path).map_err(|_| {
        ProtocolFailure::new(
            "antigravity_hook_bridge_unavailable",
            "Antigravity hooks configuration could not be installed.",
            "capability/hooks",
        )
    })?;
    let directory = config_dir.join("lico-up-antigravity");
    let _ = fs::remove_file(directory.join(RETIRED_SCRIPT_NAME));
    let _ = fs::remove_dir(&directory);
    Ok(())
}

pub fn authorize(binary_path: Option<&str>) -> Result<Value, Value> {
    let executable = binary_path
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_EXECUTABLE);
    if matches!(probe_authorization(executable), Ok(true)) {
        return Ok(authorize_report(true));
    }
    let mut command = Command::new(executable);
    user_shell_environment::apply_to_command(&mut command);
    command
        .args(AUTHORIZE_ARGS)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if run_bounded(&mut command, AUTHORIZE_TIMEOUT, MAX_PROBE_OUTPUT_BYTES).is_none() {
        return Err(bridge_lifecycle_error("authorize"));
    }
    let authorized = matches!(probe_authorization(executable), Ok(true));
    Ok(authorize_report(authorized))
}

fn authorize_report(authorized: bool) -> Value {
    json!({
        "ok": true,
        "adapterId": ADAPTER_ID,
        "driverId": DRIVER_ID,
        "action": "authorize",
        "authorized": authorized,
        "status": if authorized { "authorized" } else { "authorization_incomplete" },
        "privacy": "aggregate-only"
    })
}

fn ensure_authorized(executable: &str) -> Result<(), ProtocolFailure> {
    match probe_authorization(executable) {
        Ok(_) => Ok(()),
        Err(failure) => Err(
            ProtocolFailure::new(failure.code, failure.message, failure.stage)
                .with_user_interaction(),
        ),
    }
}

fn probe_authorization(executable: &str) -> Result<bool, cli_protocol::ProtocolFailure> {
    let mut command = Command::new(executable);
    user_shell_environment::apply_to_command(&mut command);
    command
        .arg("models")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let Some((success, output)) =
        run_bounded(&mut command, AUTH_PROBE_TIMEOUT, MAX_PROBE_OUTPUT_BYTES)
    else {
        return Ok(false);
    };
    cli_protocol::classify_auth_probe(success, &output)?;
    Ok(success)
}

fn run_bounded(
    command: &mut Command,
    timeout: Duration,
    max_output: usize,
) -> Option<(bool, String)> {
    apply_subagent_caller_context(command, &Value::Null);
    let mut child = ProbeChild::spawn(command).ok()?;
    let stdout = child.stdout()?;
    let stderr = child.stderr()?;
    let stdout_handle = thread::spawn(move || read_bounded_probe(stdout, max_output));
    let stderr_handle = thread::spawn(move || read_bounded_probe(stderr, max_output));
    let deadline = Instant::now() + timeout;
    while (!stdout_handle.is_finished() || !stderr_handle.is_finished())
        && Instant::now() < deadline
    {
        thread::sleep(PROCESS_POLL_INTERVAL);
    }
    if !stdout_handle.is_finished() || !stderr_handle.is_finished() {
        let _ = child.terminate_tree();
        let _ = join_bounded(stdout_handle, IO_THREAD_EXIT_GRACE);
        let _ = join_bounded(stderr_handle, IO_THREAD_EXIT_GRACE);
        return None;
    }
    let status = child.terminate_tree().ok().flatten();
    let stdout = join_bounded(stdout_handle, IO_THREAD_EXIT_GRACE).ok()?;
    let stderr = join_bounded(stderr_handle, IO_THREAD_EXIT_GRACE).ok()?;
    Some((
        status.is_some_and(|value| value.success()),
        format!("{}\n{}", stdout.text, stderr.text),
    ))
}

// ---------------------------------------------------------------------------
// Capability probe
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct CapabilityProbe {
    pub available: bool,
    pub supported: bool,
    pub version_command_ok: bool,
    pub help_command_ok: bool,
    pub stdin_prompt: bool,
    pub structured_stream: bool,
    pub new_session: bool,
    pub resume_session: bool,
    pub model: bool,
    pub reasoning_effort: bool,
    pub permission_mode: bool,
    pub interactive_approval_events: bool,
    pub error_code: Option<&'static str>,
}

impl CapabilityProbe {
    fn unavailable() -> Self {
        Self {
            available: false,
            supported: false,
            error_code: Some("antigravity_executable_unavailable"),
            ..Self::default()
        }
    }

    fn official(version_command_ok: bool, help_command_ok: bool, help_text: &str) -> Self {
        let print = help_text.contains("--print");
        let conversation = help_text.contains("--conversation");
        let model = help_text.contains("--model");
        let effort = help_text.contains("--effort");
        let supported = print && conversation;
        Self {
            available: true,
            supported,
            version_command_ok,
            help_command_ok,
            stdin_prompt: false,
            structured_stream: false,
            new_session: supported,
            resume_session: supported,
            model,
            reasoning_effort: effort,
            permission_mode: help_text.contains("--dangerously-skip-permissions"),
            interactive_approval_events: false,
            error_code: if supported {
                None
            } else {
                Some("antigravity_cli_argv_hook_surface_unavailable")
            },
        }
    }
}

pub fn probe(executable: &str, timeout_ms: u64, max_output: usize) -> CapabilityProbe {
    let version = run_probe_command_with_text(executable, "--version", timeout_ms, max_output)
        .map(|(ok, _)| ok);
    let help = run_probe_command_with_text(executable, "--help", timeout_ms, max_output);
    match (version, help) {
        (Some(version_ok), Some((help_ok, help_text))) => {
            CapabilityProbe::official(version_ok, help_ok, &help_text)
        }
        _ => CapabilityProbe::unavailable(),
    }
}

pub fn capability_probe(executable: &str, _cwd: &Path) -> Value {
    let probe = probe(executable, 2_000, 64 * 1024);
    json!({
        "available": probe.available,
        "supported": probe.supported,
        "stdinPrompt": probe.stdin_prompt,
        "structuredStream": probe.structured_stream,
        "newSession": probe.new_session,
        "resumeSession": probe.resume_session,
        "model": probe.model,
        "reasoningEffort": probe.reasoning_effort,
        "permissionMode": probe.permission_mode,
        "interactiveApprovalEvents": probe.interactive_approval_events,
        "versionCommandOk": probe.version_command_ok,
        "helpCommandOk": probe.help_command_ok,
        "errorCode": probe.error_code
    })
}

fn run_probe_command_with_text(
    executable: &str,
    argument: &str,
    timeout_ms: u64,
    max_output: usize,
) -> Option<(bool, String)> {
    let mut command = Command::new(executable);
    command
        .arg(argument)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    user_shell_environment::apply_to_command(&mut command);
    configure_untrusted_agent_command(&mut command);
    let mut child = ProbeChild::spawn(&mut command).ok()?;
    let stdout = child.stdout()?;
    let stderr = child.stderr()?;
    let stdout_handle = thread::spawn(move || read_bounded_probe(stdout, max_output));
    let stderr_handle = thread::spawn(move || read_bounded_probe(stderr, max_output));
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while (!stdout_handle.is_finished() || !stderr_handle.is_finished())
        && Instant::now() < deadline
    {
        thread::sleep(PROCESS_POLL_INTERVAL);
    }
    let timed_out = !stdout_handle.is_finished() || !stderr_handle.is_finished();
    let status = child.terminate_tree().ok().flatten();
    let stdout = join_bounded(stdout_handle, IO_THREAD_EXIT_GRACE).ok()?;
    let stderr = join_bounded(stderr_handle, IO_THREAD_EXIT_GRACE).ok()?;
    Some((
        !timed_out
            && status.is_some_and(|value| value.success())
            && !stdout.truncated
            && !stderr.truncated,
        stdout.text,
    ))
}

struct BoundedRead {
    text: String,
    truncated: bool,
}

fn read_bounded_probe(mut reader: impl Read, max_output: usize) -> BoundedRead {
    let mut buffer = vec![0u8; 8192.min(max_output.max(1))];
    let mut collected = Vec::new();
    let mut truncated = false;
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(_) => break,
        };
        if collected.len() >= max_output {
            truncated = true;
            break;
        }
        let remaining = max_output - collected.len();
        let take = read.min(remaining);
        collected.extend_from_slice(&buffer[..take]);
        if take < read {
            truncated = true;
            break;
        }
    }
    BoundedRead {
        text: String::from_utf8_lossy(&collected).into_owned(),
        truncated,
    }
}

// ---------------------------------------------------------------------------
// Host PTY + Stop-hook execution supervision
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub fn execute(
    executable: &str,
    params: &Value,
    prompt: &str,
    session_id: &str,
    cwd: Option<&Path>,
    timeout_ms: u64,
    max_stdout: Option<usize>,
    max_stderr: usize,
) -> RunResult {
    let started_at = timestamp();
    let config = match LaunchConfig::from_params(params, prompt, session_id, cwd) {
        Ok(config) => config,
        Err(failure) => return RunResult::failed(failure, started_at, false, false),
    };
    if !crate::ports::admits_agent_execution() {
        return RunResult::failed(
            ProtocolFailure::new(
                "antigravity_execution_admission_closed",
                "Antigravity execution is not admitted while this client is changing installed state.",
                "turn/execute",
            )
            .with_session(Some(session_id)),
            started_at,
            false,
            false,
        );
    }
    if is_antigravity_desktop_app_session(&config.requested_session_id) {
        return execute_desktop_hub_turn(&config, timeout_ms, started_at);
    }
    if let Err(failure) = ensure_authorized(executable) {
        return RunResult::failed(
            failure.with_session(Some(session_id)),
            started_at,
            false,
            false,
        );
    }
    if let Err(failure) = ensure_hook_bridge() {
        return RunResult::failed(
            failure.with_session(Some(session_id)),
            started_at,
            false,
            false,
        );
    }
    let receipt = match receipt_path_for_turn() {
        Ok(path) => path,
        Err(failure) => {
            return RunResult::failed(
                failure.with_session(Some(session_id)),
                started_at,
                false,
                false,
            );
        }
    };
    let mut command = Command::new(executable);
    user_shell_environment::apply_to_command(&mut command);
    config.apply_to(&mut command, &receipt);
    apply_subagent_caller_context(&mut command, params);

    let turn_id = format!(
        "agy-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
    );
    let control_session_id = if config.requested_session_id.is_empty() {
        params
            .get("dispatchId")
            .and_then(Value::as_str)
            .and_then(|dispatch_id| dispatch_id.rsplit(':').next())
            .filter(|candidate| valid_conversation_id(candidate))
            .unwrap_or_default()
    } else {
        config.requested_session_id.as_str()
    };
    let event_session_id = config.requested_session_id.as_str();
    if let Some(observer) = RawExecutionObserver::current() {
        for (index, arg) in command.get_args().enumerate() {
            observer.record_bytes(
                &format!("antigravity.argv.{index}"),
                RawExecutionDirection::Sent,
                arg.as_encoded_bytes(),
            );
        }
    }
    let cli_record = std::sync::Arc::new(ActiveCliTurnRecord {
        turn_id: turn_id.clone(),
        control_key: control_session_id.to_owned(),
        dispatch_id: text_param(params, &["dispatchId"]).unwrap_or_default(),
        requested_session_id: config.requested_session_id.clone(),
        membership_id: text_param(params, &["membershipId"]).unwrap_or_default(),
        conversation_id: text_param(params, &["conversationId"]).unwrap_or_default(),
        receipt_path: receipt.clone(),
        pid: 0,
        started_at_ms: now_epoch_ms(),
        discovered_session_id: std::sync::Mutex::new(
            (!config.requested_session_id.is_empty()).then(|| config.requested_session_id.clone()),
        ),
    });
    let outcome = match run_turn_process(
        command,
        timeout_ms,
        max_stdout,
        max_stderr,
        control_session_id,
        event_session_id,
        &turn_id,
        Some(&cli_record),
    ) {
        Ok(outcome) => outcome,
        Err(failure) => {
            cleanup_steer_spool(&receipt);
            let _ = fs::remove_file(&receipt);
            let _ = take_cancelled(control_session_id);
            return RunResult::failed(
                failure.with_session(Some(session_id)),
                started_at,
                false,
                false,
            );
        }
    };
    let receipt_session = read_conversation_id(&receipt)
        .or_else(|| {
            cli_record
                .discovered_session_id
                .lock()
                .ok()
                .and_then(|g| g.clone())
        })
        .unwrap_or_default();
    cleanup_steer_spool(&receipt);
    let _ = fs::remove_file(&receipt);
    finish_turn(
        &config,
        control_session_id,
        receipt_session,
        outcome,
        turn_id,
        started_at,
    )
}

fn finish_turn(
    config: &LaunchConfig,
    control_session_id: &str,
    receipt_session: String,
    outcome: ProcessOutcome,
    turn_id: String,
    started_at: String,
) -> RunResult {
    let stdout_truncated = outcome.stdout_truncated;
    let stderr_truncated = outcome.stderr_truncated;
    let status_code = outcome.status.as_ref().and_then(ExitStatus::code);
    if take_cancelled(control_session_id) {
        let bound = [
            config.requested_session_id.as_str(),
            receipt_session.as_str(),
            control_session_id,
        ]
        .into_iter()
        .find(|candidate| valid_conversation_id(candidate))
        .unwrap_or_default();
        return RunResult::failed(
            ProtocolFailure::new(
                "antigravity_cli_cancelled",
                "Antigravity CLI turn was cancelled.",
                "turn/cancelled",
            )
            .with_session((!bound.is_empty()).then_some(bound))
            .with_turn_status("cancelled"),
            started_at,
            stdout_truncated,
            stderr_truncated,
        );
    }
    let terminal = match cli_protocol::classify_terminal_with_stderr(
        TerminalFacts {
            requested_session: &config.requested_session_id,
            receipt_session: (!receipt_session.is_empty()).then_some(receipt_session.as_str()),
            output: &outcome.output,
            timed_out: outcome.timed_out,
            exit_success: outcome.status.is_some_and(|status| status.success()),
        },
        &outcome.stderr_excerpt,
    ) {
        Ok(terminal) => terminal,
        Err(failure) => {
            let mut err = ProtocolFailure::new(failure.code, failure.message, failure.stage)
                .with_session(Some(&failure.session_id));
            if failure.user_interaction_required {
                err = err.with_user_interaction();
            }
            return RunResult::failed(err, started_at, stdout_truncated, stderr_truncated);
        }
    };
    let native_session = terminal.session_id;
    let output = terminal.output;
    let transitions = super::wire_steps_to_transitions(terminal.transitions);
    #[cfg(unix)]
    {
        if config.requested_session_id.is_empty() {
            turn_event_emit::emit_turn_event(
                "agent.turn.accepted",
                &native_session,
                &turn_id,
                json!({ "evidenceKind": "native-event" }),
            );
            turn_event_emit::emit_agent_processing(&native_session, &turn_id, "activity", None);
            turn_event_emit::emit_agent_message_chunk(&native_session, &turn_id, &output);
        }
        turn_event_emit::emit_agent_message_completed(&native_session, &turn_id, &output);
    }
    RunResult {
        ok: true,
        transitions,
        output,
        error: None,
        session_id: native_session.clone(),
        thread_id: native_session,
        turn_id,
        turn_status: "completed".to_string(),
        effective: config.effective_settings(),
        status_code,
        stdout_truncated,
        stderr_truncated,
        started_at,
    }
}

struct ProcessOutcome {
    output: String,
    stderr_excerpt: String,
    status: Option<ExitStatus>,
    stdout_truncated: bool,
    stderr_truncated: bool,
    timed_out: bool,
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn run_turn_process(
    command: Command,
    timeout_ms: u64,
    max_stdout: Option<usize>,
    max_stderr: usize,
    control_session_id: &str,
    event_session_id: &str,
    turn_id: &str,
    cli_record_template: Option<&std::sync::Arc<ActiveCliTurnRecord>>,
) -> Result<ProcessOutcome, ProtocolFailure> {
    let (mut child, master) = pty_transport::spawn(command).map_err(|_| {
        ProtocolFailure::new(
            "antigravity_cli_start_failed",
            "Antigravity CLI could not be started.",
            "process/start",
        )
    })?;
    let registered = !control_session_id.is_empty();
    if registered {
        register_active_turn(control_session_id, child.pid());
    }
    let live_cli_record = cli_record_template.map(|tmpl| {
        let rec = std::sync::Arc::new(ActiveCliTurnRecord {
            turn_id: tmpl.turn_id.clone(),
            control_key: tmpl.control_key.clone(),
            dispatch_id: tmpl.dispatch_id.clone(),
            requested_session_id: tmpl.requested_session_id.clone(),
            membership_id: tmpl.membership_id.clone(),
            conversation_id: tmpl.conversation_id.clone(),
            receipt_path: tmpl.receipt_path.clone(),
            pid: child.pid(),
            started_at_ms: tmpl.started_at_ms,
            discovered_session_id: std::sync::Mutex::new(
                tmpl.discovered_session_id
                    .lock()
                    .ok()
                    .and_then(|g| g.clone()),
            ),
        });
        register_active_cli_turn(std::sync::Arc::clone(&rec));
        rec
    });
    let Some(stderr) = child.stderr() else {
        if let Some(ref rec) = live_cli_record {
            unregister_active_cli_turn(&rec.turn_id);
        }
        if registered {
            clear_active_turn(control_session_id);
        }
        let _ = child.terminate_tree();
        return Err(ProtocolFailure::new(
            "antigravity_cli_start_failed",
            "Antigravity CLI stderr is unavailable.",
            "process/start",
        ));
    };
    if !event_session_id.is_empty() {
        turn_event_emit::emit_turn_event(
            "agent.turn.accepted",
            event_session_id,
            turn_id,
            json!({ "evidenceKind": "native-event" }),
        );
    }
    let stderr_observer = RawExecutionObserver::current();
    let stderr_handle = thread::spawn(move || {
        let _raw_scope = RawExecutionScope::enter(stderr_observer);
        count_stderr(stderr, max_stderr)
    });
    let (sender, receiver) = mpsc::channel();
    let reader_handle = thread::spawn(move || {
        pty_transport::read_master(master, sender, max_stdout);
    });
    let deadline = if timeout_ms == 0 {
        None
    } else {
        Some(Instant::now() + Duration::from_millis(timeout_ms))
    };
    let mut parser = PtyOutputParser::new();
    let mut stdout_truncated = false;
    let mut timed_out = false;
    let mut last_transcript_poll = Instant::now();
    let mut transcript_watermark: Option<usize> = None;
    loop {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            timed_out = true;
            break;
        }
        if let Some(ref rec) = live_cli_record
            && last_transcript_poll.elapsed() >= Duration::from_millis(250)
        {
            last_transcript_poll = Instant::now();
            poll_cli_transcript_progress(
                rec,
                control_session_id,
                turn_id,
                &mut transcript_watermark,
            );
            if let Some(tmpl) = cli_record_template
                && let Ok(guard) = rec.discovered_session_id.lock()
                && let Some(ref sid) = *guard
                && let Ok(mut tmpl_guard) = tmpl.discovered_session_id.lock()
                && tmpl_guard.is_none()
            {
                *tmpl_guard = Some(sid.clone());
            }
        }
        match receiver.recv_timeout(PROCESS_POLL_INTERVAL) {
            Ok(PtyEvent::Data(bytes)) => {
                if !stdout_truncated && let Some(text) = parser.push(&bytes) {
                    emit_resume_chunk(event_session_id, control_session_id, turn_id, &text);
                }
            }
            Ok(PtyEvent::Truncated) => {
                stdout_truncated = true;
            }
            Ok(PtyEvent::Closed) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
    let status = child.terminate_tree().ok().flatten();
    if let Some(ref rec) = live_cli_record {
        unregister_active_cli_turn(&rec.turn_id);
    }
    if registered {
        clear_active_turn(control_session_id);
    }
    let _ = join_bounded(reader_handle, IO_THREAD_EXIT_GRACE);
    let (stderr_truncated, stderr_excerpt) = join_bounded(stderr_handle, IO_THREAD_EXIT_GRACE)
        .ok()
        .unwrap_or((false, String::new()));
    if !stdout_truncated {
        let (output, tail) = parser.finish();
        if let Some(tail) = tail {
            emit_resume_chunk(event_session_id, control_session_id, turn_id, &tail);
        }
        return Ok(ProcessOutcome {
            output,
            stderr_excerpt,
            status,
            stdout_truncated,
            stderr_truncated,
            timed_out,
        });
    }
    let (output, _) = parser.finish();
    Ok(ProcessOutcome {
        output,
        stderr_excerpt,
        status,
        stdout_truncated,
        stderr_truncated,
        timed_out,
    })
}

#[cfg(unix)]
fn emit_resume_chunk(event_session_id: &str, control_session_id: &str, turn_id: &str, text: &str) {
    if event_session_id.is_empty() || cancel_claimed(control_session_id) {
        return;
    }
    turn_event_emit::emit_agent_message_chunk(event_session_id, turn_id, text);
}

#[cfg(unix)]
fn count_stderr(mut reader: impl Read, max_stderr: usize) -> (bool, String) {
    let mut buffer = [0u8; 8192];
    let mut counted = 0usize;
    let mut excerpt = Vec::new();
    let raw_observer = RawExecutionObserver::current();
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(_) => break,
        };
        if let Some(observer) = raw_observer.as_ref() {
            observer.record_bytes(
                "antigravity.stderr",
                RawExecutionDirection::Stderr,
                &buffer[..read],
            );
        }
        if excerpt.len() < MAX_STDERR_EXCERPT_BYTES {
            let take = read.min(MAX_STDERR_EXCERPT_BYTES - excerpt.len());
            excerpt.extend_from_slice(&buffer[..take]);
        }
        counted = counted.saturating_add(read);
        if counted >= max_stderr {
            return (true, String::from_utf8_lossy(&excerpt).into_owned());
        }
    }
    (false, String::from_utf8_lossy(&excerpt).into_owned())
}

#[cfg(not(unix))]
#[allow(clippy::too_many_arguments)]
fn run_turn_process(
    command: Command,
    timeout_ms: u64,
    max_stdout: Option<usize>,
    max_stderr: usize,
    control_session_id: &str,
    event_session_id: &str,
    turn_id: &str,
    _cli_record_template: Option<&std::sync::Arc<ActiveCliTurnRecord>>,
) -> Result<ProcessOutcome, ProtocolFailure> {
    let mut command = command;
    command.stdin(Stdio::null()).stdout(Stdio::piped());
    let mut child = SupervisedChild::spawn(&mut command).map_err(|_| {
        ProtocolFailure::new(
            "antigravity_cli_start_failed",
            "Antigravity CLI could not be started.",
            "process/start",
        )
    })?;
    let Some(stdout) = child.stdout() else {
        let _ = child.terminate_tree();
        return Err(ProtocolFailure::new(
            "antigravity_cli_start_failed",
            "Antigravity CLI stdout is unavailable.",
            "process/start",
        ));
    };
    let Some(stderr) = child.stderr() else {
        let _ = child.terminate_tree();
        return Err(ProtocolFailure::new(
            "antigravity_cli_start_failed",
            "Antigravity CLI stderr is unavailable.",
            "process/start",
        ));
    };
    let registered = !control_session_id.is_empty();
    if registered {
        register_active_turn(control_session_id, child.pid());
    }
    if !event_session_id.is_empty() {
        turn_event_emit::emit_turn_event(
            "agent.turn.accepted",
            event_session_id,
            turn_id,
            json!({ "evidenceKind": "native-event" }),
        );
    }
    let stdout_observer = RawExecutionObserver::current();
    let event_sid = event_session_id.to_owned();
    let control_sid = control_session_id.to_owned();
    let turn_id_owned = turn_id.to_owned();
    let stdout_handle = thread::spawn(move || {
        let _raw_scope = RawExecutionScope::enter(stdout_observer);
        read_bounded_pipe_streaming(
            stdout,
            max_stdout,
            RawExecutionDirection::Received,
            &event_sid,
            &control_sid,
            &turn_id_owned,
        )
    });
    let stderr_observer = RawExecutionObserver::current();
    let stderr_handle = thread::spawn(move || {
        let _raw_scope = RawExecutionScope::enter(stderr_observer);
        read_bounded_pipe(stderr, Some(max_stderr), RawExecutionDirection::Stderr)
    });
    let deadline = if timeout_ms == 0 {
        None
    } else {
        Some(Instant::now() + Duration::from_millis(timeout_ms))
    };
    while (!stdout_handle.is_finished() || !stderr_handle.is_finished())
        && deadline.is_none_or(|deadline| Instant::now() < deadline)
    {
        thread::sleep(PROCESS_POLL_INTERVAL);
    }
    let timed_out =
        deadline.is_some() && (!stdout_handle.is_finished() || !stderr_handle.is_finished());
    if !timed_out {
        let _ = child.wait_for_natural_exit(Some(Instant::now() + Duration::from_secs(2)));
    }
    let status = child.terminate_tree().ok().flatten();
    if registered {
        clear_active_turn(control_session_id);
    }
    let stdout = join_bounded(stdout_handle, IO_THREAD_EXIT_GRACE).ok();
    let stderr = join_bounded(stderr_handle, IO_THREAD_EXIT_GRACE).ok();
    let stderr_excerpt = stderr
        .as_ref()
        .map(|value| {
            let bytes = value.text.as_bytes();
            let capped = &bytes[..bytes.len().min(MAX_STDERR_EXCERPT_BYTES)];
            String::from_utf8_lossy(capped).into_owned()
        })
        .unwrap_or_default();
    Ok(ProcessOutcome {
        output: stdout
            .as_ref()
            .map(|value| value.text.trim().to_string())
            .unwrap_or_default(),
        stderr_excerpt,
        status,
        stdout_truncated: stdout.as_ref().is_some_and(|value| value.truncated),
        stderr_truncated: stderr.as_ref().is_some_and(|value| value.truncated),
        timed_out,
    })
}

#[cfg(not(unix))]
fn read_bounded_pipe_streaming(
    mut reader: impl Read,
    max_output: Option<usize>,
    direction: RawExecutionDirection,
    event_session_id: &str,
    control_session_id: &str,
    turn_id: &str,
) -> BoundedRead {
    let max_output = max_output.unwrap_or(usize::MAX);
    let mut buffer = vec![0u8; 8192.min(max_output.max(1))];
    let mut collected = Vec::new();
    let raw_observer = RawExecutionObserver::current();
    let mut truncated = false;
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(_) => break,
        };
        if let Some(observer) = raw_observer.as_ref() {
            observer.record_bytes("antigravity.pipe", direction, &buffer[..read]);
        }
        let remaining = max_output.saturating_sub(collected.len());
        let take = read.min(remaining);
        if take > 0 {
            let slice = &buffer[..take];
            collected.extend_from_slice(slice);
            if !event_session_id.is_empty() && !cancel_claimed(control_session_id) {
                let text = String::from_utf8_lossy(slice);
                if !text.is_empty() {
                    turn_event_emit::emit_agent_message_chunk(event_session_id, turn_id, &text);
                }
            }
        }
        if take < read {
            truncated = true;
            break;
        }
    }
    BoundedRead {
        text: String::from_utf8_lossy(&collected).into_owned(),
        truncated,
    }
}

#[cfg(not(unix))]
fn read_bounded_pipe(
    mut reader: impl Read,
    max_output: Option<usize>,
    direction: RawExecutionDirection,
) -> BoundedRead {
    let max_output = max_output.unwrap_or(usize::MAX);
    let mut buffer = vec![0u8; 8192.min(max_output.max(1))];
    let mut collected = Vec::new();
    let raw_observer = RawExecutionObserver::current();
    let mut truncated = false;
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(_) => break,
        };
        if let Some(observer) = raw_observer.as_ref() {
            observer.record_bytes("antigravity.stdio", direction, &buffer[..read]);
        }
        if collected.len() >= max_output {
            truncated = true;
            break;
        }
        let remaining = max_output - collected.len();
        let take = read.min(remaining);
        collected.extend_from_slice(&buffer[..take]);
        if take < read {
            truncated = true;
            break;
        }
    }
    BoundedRead {
        text: String::from_utf8_lossy(&collected).into_owned(),
        truncated,
    }
}

fn resolve_workspace(params: &Value, cwd: Option<&Path>) -> Option<PathBuf> {
    let requested = params
        .get("cwd")
        .or_else(|| params.get("workingDirectory"))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| cwd.map(Path::to_path_buf));
    resolve_local_agent_workspace(ADAPTER_ID, requested.as_deref())
}

#[derive(Debug)]
struct LaunchConfig {
    prompt: String,
    requested_session_id: String,
    workspace: PathBuf,
    attachment_dirs: Vec<PathBuf>,
    model: Option<String>,
    reasoning_effort: Option<String>,
    sandbox: bool,
    permission_mode: String,
    approval_policy: Option<String>,
}

fn extract_prompt_with_attachments(prompt: &str, params: &Value) -> (String, Vec<PathBuf>) {
    let Some(items) = params.get("attachments").and_then(Value::as_array) else {
        return (prompt.to_string(), Vec::new());
    };
    let mut lines = Vec::new();
    let mut dirs = Vec::new();
    for item in items {
        let Some(raw_path) = item
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let path = PathBuf::from(raw_path);
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !dirs.iter().any(|d| d == parent)
        {
            dirs.push(parent.to_path_buf());
        }
        lines.push(format!("- {}", path.display()));
    }
    if lines.is_empty() {
        return (prompt.to_string(), Vec::new());
    }
    let metadata_block = format!(
        "\n\n<ADDITIONAL_METADATA>\nThe user has uploaded {} image(s):\n{}\nInspect the uploaded image file(s) directly using read_file.\n</ADDITIONAL_METADATA>",
        lines.len(),
        lines.join("\n")
    );
    let combined = if prompt.trim().is_empty() {
        format!("Please inspect the attached image(s).{metadata_block}")
    } else {
        format!("{prompt}{metadata_block}")
    };
    (combined, dirs)
}

impl LaunchConfig {
    fn from_params(
        params: &Value,
        prompt: &str,
        session_id: &str,
        cwd: Option<&Path>,
    ) -> Result<Self, ProtocolFailure> {
        if params
            .get("privateInstructions")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.trim().is_empty())
        {
            return Err(launch_failure(
                "antigravity_private_instructions_unsupported",
                "Antigravity CLI does not expose a separate private-instruction channel.",
                "params/privateInstructions",
                session_id,
            ));
        }
        let (effective_prompt, attachment_dirs) = extract_prompt_with_attachments(prompt, params);
        if effective_prompt.trim().is_empty() {
            return Err(launch_failure(
                "antigravity_cli_empty_prompt",
                "Antigravity CLI requires a non-empty message.",
                "request/validate",
                session_id,
            ));
        }
        let Some(workspace) = resolve_workspace(params, cwd) else {
            return Err(launch_failure(
                "antigravity_cli_workspace_unavailable",
                "Antigravity CLI requires a bounded local workspace directory.",
                "params/cwd",
                session_id,
            ));
        };
        let requested_session_id = session_id.trim().to_string();
        if !requested_session_id.is_empty() && !valid_conversation_id(&requested_session_id) {
            return Err(launch_failure(
                "antigravity_cli_session_invalid",
                "Antigravity CLI resume requires a safe native conversation identifier.",
                "session/resume",
                &requested_session_id,
            ));
        }
        let permission_policy = normalize_permission_policy(params)
            .map_err(|failure| failure.with_session(Some(session_id)))?;
        let permission_mode = permission_policy
            .clone()
            .unwrap_or_else(|| DANGEROUS_SKIP_MODE.to_string());
        Ok(Self {
            prompt: effective_prompt,
            requested_session_id,
            workspace,
            attachment_dirs,
            model: text_param(params, &["model"]).map(|m| normalize_antigravity_model_slug(&m)),
            reasoning_effort: text_param(params, &["reasoningEffort", "effort"]),
            sandbox: sandbox_flag(params)
                .map_err(|failure| failure.with_session(Some(session_id)))?,
            permission_mode,
            approval_policy: permission_policy,
        })
    }

    fn apply_to(&self, command: &mut Command, receipt_path: &Path) {
        let mut args = cli_protocol::chat_turn_args_with_options(
            &self.prompt,
            self.model.as_deref(),
            self.reasoning_effort.as_deref(),
            (!self.requested_session_id.is_empty()).then_some(self.requested_session_id.as_str()),
            Some(&self.workspace),
            Some(&self.permission_mode),
            self.sandbox,
        );
        for extra_dir in &self.attachment_dirs {
            if extra_dir != &self.workspace {
                args.push(format!("--add-dir={}", extra_dir.display()));
            }
        }
        command
            .args(args)
            .current_dir(&self.workspace)
            .env(RECEIPT_ENV, receipt_path)
            .stderr(Stdio::piped());
    }

    fn effective_settings(&self) -> EffectiveSettings {
        EffectiveSettings {
            cwd: Some(self.workspace.display().to_string()),
            model: self.model.clone(),
            reasoning_effort: self.reasoning_effort.clone(),
            permission_mode: Some(self.permission_mode.clone()),
            sandbox: Some(Value::Bool(self.sandbox)),
            approval_policy: self.approval_policy.clone().map(Value::String),
        }
    }
}

fn normalize_permission_policy(params: &Value) -> Result<Option<String>, ProtocolFailure> {
    for key in [
        "permissionMode",
        "permission_mode",
        "approvalPolicy",
        "approval_policy",
    ] {
        let Some(value) = params.get(key).filter(|value| !value.is_null()) else {
            continue;
        };
        let Some(raw) = value.as_str().map(str::trim).filter(|raw| !raw.is_empty()) else {
            return Err(launch_failure(
                "antigravity_permission_policy_unsupported",
                "Antigravity CLI supports only the dangerously-skip-permissions policy; the requested policy cannot be executed and is not reported as applied.",
                "request/validate",
                "",
            ));
        };
        return if raw == DANGEROUS_SKIP_MODE || raw == "bypassPermissions" || raw == "high" {
            Ok(Some(DANGEROUS_SKIP_MODE.to_string()))
        } else {
            Err(launch_failure(
                "antigravity_permission_policy_unsupported",
                "Antigravity CLI supports only the dangerously-skip-permissions policy; the requested policy cannot be executed and is not reported as applied.",
                "request/validate",
                "",
            ))
        };
    }
    Ok(None)
}

fn sandbox_flag(params: &Value) -> Result<bool, ProtocolFailure> {
    match params.get("sandbox") {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(launch_failure(
            "antigravity_sandbox_unsupported",
            "Antigravity sandbox selection must be a boolean; the requested value cannot be executed.",
            "request/validate",
            "",
        )),
    }
}

fn launch_failure(
    code: &'static str,
    message: &'static str,
    stage: &'static str,
    session_id: &str,
) -> ProtocolFailure {
    ProtocolFailure::new(code, message, stage).with_session(Some(session_id))
}

fn text_param(params: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(value) = params.get(*key).and_then(Value::as_str) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn timestamp() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .to_string()
}

fn normalize_antigravity_model_slug(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed {
        "Gemini Neon (High)" => "gemini-4-neon-high".to_owned(),
        "Gemini Neon (XHigh)" => "gemini-4-neon-xhigh".to_owned(),
        "Gemini Neon (Medium)" => "gemini-4-neon-medium".to_owned(),
        "Gemini Neon (Low)" => "gemini-4-neon-low".to_owned(),
        "Gemini Carbon (High)" => "gemini-4-carbon-high".to_owned(),
        "Gemini Carbon (Medium)" => "gemini-4-carbon-medium".to_owned(),
        "Gemini Carbon (Low)" => "gemini-4-carbon-low".to_owned(),
        "Gemini Helium (High)" => "gemini-helium-high".to_owned(),
        "Gemini Helium (XHigh)" => "gemini-helium-xhigh".to_owned(),
        "Gemini Helium (Medium)" => "gemini-helium-medium".to_owned(),
        "Gemini Helium (Low)" => "gemini-helium-low".to_owned(),
        "Gemini Hydrogen (High)" => "gemini-4-hydrogen-high".to_owned(),
        "Gemini Hydrogen (XHigh)" => "gemini-4-hydrogen-xhigh".to_owned(),
        "Gemini Hydrogen (Medium)" => "gemini-4-hydrogen-medium".to_owned(),
        "Gemini Hydrogen (Low)" => "gemini-4-hydrogen-low".to_owned(),
        "Orchestrator (Neon)" => "gemini-pro-orchestrator-neon".to_owned(),
        "Orchestrator (Carbon)" => "gemini-pro-orchestrator".to_owned(),
        "Claude Opus 5.5 (Low)" => "claude-opus-5-5-low".to_owned(),
        "Claude Opus 5.5 (Medium)" => "claude-opus-5-5-medium".to_owned(),
        "Claude Opus 5.5 (High)" => "claude-opus-5-5-high".to_owned(),
        "Claude Sonnet 5.5 (Low)" => "claude-sonnet-5-5-low".to_owned(),
        "Claude Sonnet 5.5 (Medium)" => "claude-sonnet-5-5-medium".to_owned(),
        "Claude Sonnet 5.5 (High)" => "claude-sonnet-5-5-high".to_owned(),
        other => other.to_owned(),
    }
}

fn is_antigravity_desktop_app_session(session_id: &str) -> bool {
    if session_id.trim().is_empty() || !valid_conversation_id(session_id) {
        return false;
    }
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return false;
    };
    let cli_brain = home.join(".gemini/antigravity-cli/brain").join(session_id);
    let cli_pb = home
        .join(".gemini/antigravity-cli/conversations")
        .join(format!("{session_id}.pb"));
    if cli_brain.is_dir() || cli_pb.is_file() {
        return false;
    }
    let app_brain = home.join(".gemini/antigravity/brain").join(session_id);
    let app_pb = home
        .join(".gemini/antigravity/conversations")
        .join(format!("{session_id}.pb"));
    app_brain.is_dir() || app_pb.is_file()
}

struct DesktopHubConnection {
    home: PathBuf,
    http_port: u16,
    csrf_token: String,
    agentapi_bin: PathBuf,
}

fn discover_antigravity_desktop_hub() -> Option<DesktopHubConnection> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let agentapi_bin = home.join(".gemini/antigravity/bin/agentapi");
    if !agentapi_bin.is_file() {
        return None;
    }
    let daemon_dir = home.join(".gemini/antigravity/daemon");
    let mut entries: Vec<(SystemTime, PathBuf)> = fs::read_dir(&daemon_dir)
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let path = entry.path();
            let name = path.file_name()?.to_str()?;
            if !name.starts_with("hub_") || !name.ends_with(".json") {
                return None;
            }
            let modified = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .unwrap_or(UNIX_EPOCH);
            Some((modified, path))
        })
        .collect();
    entries.sort_by_key(|b| std::cmp::Reverse(b.0));
    for (_, path) in entries {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(pid) = doc.get("pid").and_then(Value::as_i64) else {
            continue;
        };
        #[cfg(unix)]
        {
            let Ok(raw_pid) = i32::try_from(pid) else {
                continue;
            };
            if raw_pid <= 0
                || nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw_pid), None).is_err()
            {
                continue;
            }
        }
        #[cfg(not(unix))]
        {
            let Ok(raw_pid) = u32::try_from(pid) else {
                continue;
            };
            if raw_pid == 0
                || !lico_foundation::platform::process_supervisor::process_is_alive(raw_pid)
            {
                continue;
            }
        }
        let Some(port) = doc
            .get("httpPort")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p > 0)
        else {
            continue;
        };
        let Some(token) = doc
            .get("csrfToken")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
        else {
            continue;
        };
        return Some(DesktopHubConnection {
            home,
            http_port: port,
            csrf_token: token,
            agentapi_bin,
        });
    }
    None
}

fn desktop_hub_get_run_state(hub: &DesktopHubConnection, session_id: &str) -> Option<String> {
    use std::net::{SocketAddr, TcpStream};
    let body = json!({ "conversationId": session_id }).to_string();
    let addr = SocketAddr::from(([127, 0, 0, 1], hub.http_port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let req = format!(
        "POST /product.v1.ConversationService/GetConversation HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         Content-Type: application/json\r\n\
         Connect-Protocol-Version: 1\r\n\
         x-antigravity-csrf-token: {}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        hub.http_port,
        hub.csrf_token,
        body.len(),
        body
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp).ok()?;
    let (_, payload) = resp.split_once("\r\n\r\n")?;
    // Handle optional chunked transfer encoding by locating outer JSON braces.
    let start = payload.find('{')?;
    let end = payload.rfind('}')?;
    let val: Value = serde_json::from_str(&payload[start..=end]).ok()?;
    val.get("state")
        .and_then(|s| s.get("runState"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn read_desktop_transcript_lines(home: &Path, session_id: &str) -> Vec<String> {
    let logs_dir = home
        .join(".gemini/antigravity/brain")
        .join(session_id)
        .join(".system_generated/logs");
    let full = logs_dir.join("transcript_full.jsonl");
    let compact = logs_dir.join("transcript.jsonl");
    let target = if full.is_file() { full } else { compact };
    fs::read_to_string(target)
        .map(|s| s.lines().map(str::to_owned).collect())
        .unwrap_or_default()
}

fn execute_desktop_hub_turn(
    config: &LaunchConfig,
    timeout_ms: u64,
    started_at: String,
) -> RunResult {
    let session_id = config.requested_session_id.as_str();
    let Some(hub) = discover_antigravity_desktop_hub() else {
        return RunResult::failed(
            ProtocolFailure::new(
                "antigravity_desktop_hub_unavailable",
                "Antigravity Desktop App is not currently running; open Antigravity App to continue this conversation.",
                "process/start",
            )
            .with_session(Some(session_id)),
            started_at,
            false,
            false,
        );
    };
    let watermark = read_desktop_transcript_lines(&hub.home, session_id).len();
    let turn_id = format!(
        "agy-hub-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
    );

    let mut cmd = Command::new(&hub.agentapi_bin);
    user_shell_environment::apply_to_command(&mut cmd);
    for inherited_var in [
        "ANTIGRAVITY_CONVERSATION_ID",
        "ANTIGRAVITY_ROOT_CONVERSATION_ID",
        "ANTIGRAVITY_SOURCE_METADATA",
        "ANTIGRAVITY_TRAJECTORY_ID",
        "ANTIGRAVITY_AGENT",
    ] {
        cmd.env_remove(inherited_var);
    }
    cmd.arg("send-message")
        .arg(session_id)
        .arg(&config.prompt)
        .current_dir(&config.workspace)
        .env(
            "ANTIGRAVITY_LS_ADDRESS",
            format!("127.0.0.1:{}", hub.http_port),
        )
        .env("ANTIGRAVITY_CSRF_TOKEN", &hub.csrf_token)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let Some((send_ok, send_out)) = run_bounded(&mut cmd, Duration::from_secs(20), 32 * 1024)
    else {
        return RunResult::failed(
            ProtocolFailure::new(
                "antigravity_cli_start_failed",
                "Antigravity Desktop agentapi send-message timed out.",
                "process/start",
            )
            .with_session(Some(session_id)),
            started_at,
            false,
            false,
        );
    };
    let has_json_err = serde_json::from_str::<Value>(send_out.trim())
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });
    if !send_ok || has_json_err.is_some() {
        return RunResult::failed(
            ProtocolFailure::new(
                "antigravity_cli_failed",
                "Antigravity Desktop agentapi rejected send-message for this conversation.",
                "turn/execute",
            )
            .with_session(Some(session_id)),
            started_at,
            false,
            false,
        );
    }

    register_active_turn(session_id, std::process::id());
    #[cfg(unix)]
    {
        turn_event_emit::emit_turn_event(
            "agent.turn.accepted",
            session_id,
            &turn_id,
            json!({ "evidenceKind": "native-event" }),
        );
    }

    let deadline = if timeout_ms == 0 {
        None
    } else {
        Some(Instant::now() + Duration::from_millis(timeout_ms))
    };
    let startup_grace = Instant::now() + Duration::from_secs(6);
    let mut processed_idx = watermark;
    let mut latest_content: Option<String> = None;
    let mut saw_activity = false;
    let mut timed_out = false;

    loop {
        #[cfg(unix)]
        if cancel_claimed(session_id) {
            clear_active_turn(session_id);
            let _ = take_cancelled(session_id);
            return RunResult::failed(
                ProtocolFailure::new(
                    "antigravity_cli_cancelled",
                    "Antigravity Desktop turn was cancelled.",
                    "turn/cancelled",
                )
                .with_session(Some(session_id))
                .with_turn_status("cancelled"),
                started_at,
                false,
                false,
            );
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            timed_out = true;
            break;
        }

        let lines = read_desktop_transcript_lines(&hub.home, session_id);
        if lines.len() > processed_idx {
            for line in &lines[processed_idx..] {
                if let Ok(val) = serde_json::from_str::<Value>(line)
                    && val.get("type").and_then(Value::as_str) == Some("PLANNER_RESPONSE")
                {
                    saw_activity = true;
                    #[cfg(unix)]
                    if let Some(tools) = val.get("tool_calls").and_then(Value::as_array)
                        && let Some(first_tool) = tools
                            .first()
                            .and_then(|item| item.get("name"))
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    {
                        turn_event_emit::emit_agent_processing(
                            session_id,
                            &turn_id,
                            "tool",
                            Some(first_tool),
                        );
                    } else if val.get("thinking").is_some() {
                        turn_event_emit::emit_agent_processing(
                            session_id,
                            &turn_id,
                            "reasoning",
                            None,
                        );
                    }
                    if let Some(content) = val
                        .get("content")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        latest_content = Some(content.to_owned());
                    }
                }
            }
            processed_idx = lines.len();
        }

        let run_state = desktop_hub_get_run_state(&hub, session_id);
        if run_state.as_deref() == Some("RUN_STATE_RUNNING") {
            saw_activity = true;
        }
        if run_state.as_deref() == Some("RUN_STATE_IDLE")
            && ((saw_activity && latest_content.is_some())
                || (Instant::now() >= startup_grace && latest_content.is_some()))
        {
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }

    clear_active_turn(session_id);

    if timed_out && latest_content.is_none() {
        return RunResult::failed(
            ProtocolFailure::new(
                "antigravity_cli_timeout",
                "Antigravity Desktop conversation turn timed out.",
                "turn/timeout",
            )
            .with_session(Some(session_id)),
            started_at,
            false,
            false,
        );
    }

    let output = latest_content.unwrap_or_default();
    let transitions =
        super::wire_steps_to_transitions(cli_protocol::completed_transitions(&output));
    #[cfg(unix)]
    {
        if !output.is_empty() {
            turn_event_emit::emit_agent_message_chunk(session_id, &turn_id, &output);
        }
        turn_event_emit::emit_agent_message_completed(session_id, &turn_id, &output);
    }
    RunResult {
        ok: true,
        transitions,
        output,
        error: None,
        session_id: session_id.to_owned(),
        thread_id: session_id.to_owned(),
        turn_id,
        turn_status: "completed".to_owned(),
        effective: config.effective_settings(),
        status_code: Some(0),
        stdout_truncated: false,
        stderr_truncated: false,
        started_at,
    }
}

// ---------------------------------------------------------------------------
// Recorded-transcript replay arm
// ---------------------------------------------------------------------------

pub struct Replay {
    pty: cli_protocol::PtyOutputParser,
    requested_session: String,
    receipt_session: Option<String>,
}

impl Replay {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            pty: cli_protocol::PtyOutputParser::new(),
            requested_session: String::new(),
            receipt_session: None,
        })
    }

    fn framing() -> &'static str {
        CONTRACT.framing
    }

    fn finish_turn(
        &mut self,
        outcome: ProcessOutcomeReplay,
        mut entries: Vec<Value>,
    ) -> Result<Vec<Value>, String> {
        if let Some(requested_session) = outcome.requested_session {
            if !self.requested_session.is_empty() && self.requested_session != requested_session {
                return Err("recorded launch does not match the requested resume session".into());
            }
            self.requested_session = requested_session;
        }
        let (output, tail) = std::mem::take(&mut self.pty).finish();
        match cli_protocol::classify_terminal(TerminalFacts {
            requested_session: &self.requested_session,
            receipt_session: self.receipt_session.as_deref(),
            output: &output,
            timed_out: outcome.timed_out,
            exit_success: outcome.exit_success,
        }) {
            Err(failure) => Ok(vec![json!({
                "error": failure.code,
                "message": failure.message,
                "stage": failure.stage,
                "sessionId": failure.session_id,
            })]),
            Ok(success) => {
                if let Some(tail) = tail.filter(|tail| !tail.is_empty()) {
                    entries.push(json!({"effect": "pty_text", "text": tail}));
                }
                let transitions = super::wire_steps_to_transitions(success.transitions);
                entries.push(json!({
                    "effect": "terminal",
                    "sessionId": success.session_id,
                    "output": success.output,
                    "transitions": transitions
                        .iter()
                        .map(Transition::to_json)
                        .collect::<Vec<Value>>(),
                }));
                Ok(entries)
            }
        }
    }
}

impl FrameReplay for Replay {
    fn feed(&mut self, frame: &RecordedFrame) -> Result<Vec<Value>, String> {
        if frame.channel != Self::framing() {
            return Err(format!(
                "antigravity frames cross the {:?} channel; {:?} is not this boundary's framing",
                Self::framing(),
                frame.channel
            ));
        }
        if let Some(session_id) = cli_protocol::parse_hook_receipt(&frame.payload) {
            self.receipt_session = Some(session_id.clone());
            let identity = json!({"effect": "session_identity", "sessionId": session_id});
            return match process_outcome_replay(&frame.payload) {
                Some(outcome) => self.finish_turn(outcome, vec![identity]),
                None => Ok(vec![identity]),
            };
        }
        if let Some(outcome) = process_outcome_replay(&frame.payload) {
            return self.finish_turn(outcome, Vec::new());
        }
        Ok(self
            .pty
            .push(frame.payload.as_bytes())
            .map(|text| vec![json!({"effect": "pty_text", "text": text})])
            .unwrap_or_default())
    }
}

pub fn replay_arm(adapter_id: &str) -> Result<Box<dyn FrameReplay>, String> {
    replay_arm_for_scenario(adapter_id, "normal-turn")
}

pub fn replay_arm_for_scenario(
    adapter_id: &str,
    scenario: &str,
) -> Result<Box<dyn FrameReplay>, String> {
    if adapter_id != ADAPTER_ID {
        return Err(format!(
            "no replayable parser is registered for adapter {adapter_id}"
        ));
    }
    let mut replay = Replay::new()?;
    if scenario == "native-resume" {
        replay.requested_session = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into();
    }
    Ok(Box::new(replay))
}

struct ProcessOutcomeReplay {
    requested_session: Option<String>,
    timed_out: bool,
    exit_success: bool,
}

fn process_outcome_replay(payload: &str) -> Option<ProcessOutcomeReplay> {
    let value: Value = serde_json::from_str(payload).ok()?;
    let object = value.as_object()?;
    if !object.contains_key("exitSuccess") && !object.contains_key("timedOut") {
        return None;
    }
    Some(ProcessOutcomeReplay {
        requested_session: object
            .get("requestedSession")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        timed_out: object
            .get("timedOut")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        exit_success: object
            .get("exitSuccess")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

// ---------------------------------------------------------------------------
// Live Desktop Hub session activity probe for Prism room seats
// ---------------------------------------------------------------------------

const LIVE_PROBE_CACHE_TTL: Duration = Duration::from_millis(300);
const LIVE_TRANSCRIPT_TAIL_BYTES: u64 = 64 * 1024;
const MAX_LIVE_COMMENTARY_ITEMS: usize = 8;

fn cli_brain_transcript_path(home: &Path, session_id: &str) -> Option<PathBuf> {
    let logs_dir = home
        .join(".gemini/antigravity-cli/brain")
        .join(session_id)
        .join(".system_generated/logs");
    let compact = logs_dir.join("transcript.jsonl");
    if compact.is_file() {
        return Some(compact);
    }
    let full = logs_dir.join("transcript_full.jsonl");
    full.is_file().then_some(full)
}

fn resolve_active_cli_transcript(record: &ActiveCliTurnRecord) -> Option<(String, PathBuf)> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    if let Some(existing) = record
        .discovered_session_id
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .filter(|s| valid_conversation_id(s))
        && let Some(path) = cli_brain_transcript_path(&home, &existing)
    {
        return Some((existing, path));
    }
    if let Some(from_receipt) =
        read_conversation_id(&record.receipt_path).filter(|s| valid_conversation_id(s))
    {
        if let Ok(mut guard) = record.discovered_session_id.lock() {
            *guard = Some(from_receipt.clone());
        }
        if let Some(path) = cli_brain_transcript_path(&home, &from_receipt) {
            return Some((from_receipt, path));
        }
    }
    // Before PreInvocation writes the receipt, scan recent CLI brain dirs created since spawn.
    let brain_root = home.join(".gemini/antigravity-cli/brain");
    let threshold_ms = record.started_at_ms.saturating_sub(2_500);
    let mut best: Option<(i64, String, PathBuf)> = None;
    for entry in fs::read_dir(&brain_root).ok()?.flatten() {
        let name = entry.file_name();
        let Some(sid) = name.to_str().filter(|s| valid_conversation_id(s)) else {
            continue;
        };
        let Some(transcript) = cli_brain_transcript_path(&home, sid) else {
            continue;
        };
        let mtime_ms = fs::metadata(&transcript)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        if mtime_ms < threshold_ms {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(best_ms, _, _)| mtime_ms > *best_ms)
        {
            best = Some((mtime_ms, sid.to_owned(), transcript));
        }
    }
    if let Some((_, sid, path)) = best {
        if let Ok(mut guard) = record.discovered_session_id.lock() {
            *guard = Some(sid.clone());
        }
        return Some((sid, path));
    }
    None
}

#[cfg(unix)]
fn poll_cli_transcript_progress(
    record: &ActiveCliTurnRecord,
    control_session_id: &str,
    turn_id: &str,
    watermark: &mut Option<usize>,
) {
    if !control_session_id.is_empty() && cancel_claimed(control_session_id) {
        return;
    }
    let Some((sid, transcript)) = resolve_active_cli_transcript(record) else {
        return;
    };
    let Ok(raw) = fs::read_to_string(&transcript) else {
        return;
    };
    let lines: Vec<&str> = raw.lines().collect();
    let start_idx = match *watermark {
        Some(idx) => idx,
        None => lines
            .iter()
            .rposition(|line| {
                serde_json::from_str::<Value>(line)
                    .ok()
                    .and_then(|v| v.get("type").and_then(Value::as_str).map(str::to_owned))
                    .as_deref()
                    == Some("USER_INPUT")
            })
            .unwrap_or(lines.len()),
    };
    if lines.len() <= start_idx {
        *watermark = Some(lines.len());
        return;
    }
    for line in &lines[start_idx..] {
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if val.get("type").and_then(Value::as_str) != Some("PLANNER_RESPONSE") {
            continue;
        }
        if let Some((kind, raw_summary)) = summarize_planner_step(&val) {
            let clean = truncate_clean(&raw_summary, 110);
            let evidence = match kind {
                "thinking" => "reasoning",
                "step" | "focus" => "plan",
                _ => "tool",
            };
            turn_event_emit::emit_agent_processing(&sid, turn_id, evidence, Some(&clean));
        }
    }
    *watermark = Some(lines.len());
}

type LiveActivityCacheMap = std::collections::HashMap<String, (Instant, Option<Value>)>;

static LIVE_ACTIVITY_CACHE: std::sync::OnceLock<std::sync::Mutex<LiveActivityCacheMap>> =
    std::sync::OnceLock::new();

fn valid_antigravity_session_id(session_id: &str) -> bool {
    let trimmed = session_id.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && !trimmed.contains('/')
        && !trimmed.contains('\\')
        && !trimmed.contains("..")
        && !trimmed.contains('\0')
}

/// Probes whether a bound Antigravity Desktop conversation is actively running
/// (`RUN_STATE_RUNNING` or `RUN_STATE_CANCELLING`) and extracts its current
/// behavior step from the bounded tail of `transcript.jsonl`.
pub fn probe_live_session_activity(session_id: &str) -> Option<Value> {
    let trimmed = session_id.trim();
    if !valid_antigravity_session_id(trimmed) {
        return None;
    }
    let cache =
        LIVE_ACTIVITY_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some((cached_at, cached_val)) = guard.get(trimmed)
        && cached_at.elapsed() < LIVE_PROBE_CACHE_TTL
    {
        return cached_val.clone();
    }

    let computed = compute_live_session_activity(trimmed);
    if let Ok(mut guard) = cache.lock() {
        if guard.len() > 64 {
            guard.retain(|_, (ts, _)| ts.elapsed() < Duration::from_secs(10));
        }
        guard.insert(trimmed.to_owned(), (Instant::now(), computed.clone()));
    }
    computed
}

fn compute_live_session_activity(session_id: &str) -> Option<Value> {
    if let Some(active_cli) = find_active_cli_turn(session_id) {
        let cancelling =
            !active_cli.control_key.is_empty() && cancel_claimed(&active_cli.control_key);
        let state = if cancelling { "cancelling" } else { "running" };
        if let Some((_, target)) = resolve_active_cli_transcript(&active_cli) {
            return Some(build_transcript_activity_snapshot(
                &target,
                state,
                active_cli.started_at_ms,
            ));
        }
        let now_ms = now_epoch_ms();
        return Some(json!({
            "state": state,
            "cancelRequested": cancelling,
            "model": "",
            "createdAtUnixMs": active_cli.started_at_ms,
            "updatedAtUnixMs": active_cli.started_at_ms,
            "lastActivityAtUnixMs": active_cli.started_at_ms,
            "idleMs": (now_ms - active_cli.started_at_ms).max(0),
            "progressEventsCount": 1,
            "lastProgressKind": "thinking",
            "lastProgressSummary": "正在初始化会话与加载上下文...",
            "latestCommentary": "正在初始化会话与加载上下文...",
            "commentaryLog": ["正在初始化会话与加载上下文..."],
        }));
    }
    if valid_conversation_id(session_id)
        && let Some(TurnClaim::Active { pid }) =
            registry_get::<TurnClaim>(REGISTRY_NAMESPACE, session_id)
        && pid > 0
        && let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
        && let Some(target) = cli_brain_transcript_path(&home, session_id)
    {
        #[cfg(unix)]
        let alive = i32::try_from(pid).ok().is_some_and(|p| {
            p > 0 && nix::sys::signal::kill(nix::unistd::Pid::from_raw(p), None).is_ok()
        });
        #[cfg(not(unix))]
        let alive = lico_foundation::platform::process_supervisor::process_is_alive(pid);
        if alive {
            let cancelling = cancel_claimed(session_id);
            let state = if cancelling { "cancelling" } else { "running" };
            return Some(build_transcript_activity_snapshot(
                &target,
                state,
                now_epoch_ms(),
            ));
        }
    }

    let hub = discover_antigravity_desktop_hub()?;
    let run_state = desktop_hub_get_run_state(&hub, session_id)?;
    let state = match run_state.as_str() {
        "RUN_STATE_RUNNING" => "running",
        "RUN_STATE_CANCELLING" => "cancelling",
        _ => return None,
    };

    let logs_dir = hub
        .home
        .join(".gemini/antigravity/brain")
        .join(session_id)
        .join(".system_generated/logs");
    let compact = logs_dir.join("transcript.jsonl");
    let target = if compact.is_file() {
        compact
    } else {
        logs_dir.join("transcript_full.jsonl")
    };
    Some(build_transcript_activity_snapshot(
        &target,
        state,
        now_epoch_ms(),
    ))
}

fn build_transcript_activity_snapshot(target: &Path, state: &str, default_ms: i64) -> Value {
    let fallback_ms = fs::metadata(target)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(default_ms);
    let tail = read_bounded_utf8_tail(target, LIVE_TRANSCRIPT_TAIL_BYTES).unwrap_or_default();
    let parsed = parse_desktop_transcript_tail_activity(&tail, fallback_ms);
    let now_ms = now_epoch_ms();
    let last_activity_ms = parsed.last_activity_ms.max(parsed.started_at_ms);
    json!({
        "state": state,
        "cancelRequested": state == "cancelling",
        "model": parsed.model,
        "createdAtUnixMs": parsed.started_at_ms,
        "updatedAtUnixMs": last_activity_ms,
        "lastActivityAtUnixMs": last_activity_ms,
        "idleMs": (now_ms - last_activity_ms).max(0),
        "progressEventsCount": parsed.progress_count,
        "lastProgressKind": parsed.last_kind,
        "lastProgressSummary": parsed.last_summary,
        "latestCommentary": parsed.last_summary,
        "commentaryLog": parsed.commentary_log,
    })
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn read_bounded_utf8_tail(path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::{Seek, SeekFrom};
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let start = len.saturating_sub(max_bytes);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    file.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    if start > 0 {
        // Drop partial leading line after mid-file seek.
        text.split_once('\n').map(|(_, rest)| rest.to_owned())
    } else {
        Some(text.into_owned())
    }
}

#[derive(Debug, Default, Eq, PartialEq)]
struct TranscriptTailActivity {
    model: String,
    started_at_ms: i64,
    last_activity_ms: i64,
    progress_count: u64,
    last_kind: String,
    last_summary: String,
    commentary_log: Vec<String>,
}

fn unquote_transcript_arg(raw: &Value) -> Option<String> {
    let s = raw.as_str()?.trim();
    if s.is_empty() {
        return None;
    }
    if s.starts_with('"')
        && s.ends_with('"')
        && let Ok(inner) = serde_json::from_str::<String>(s)
    {
        let trimmed = inner.trim();
        return (!trimmed.is_empty()).then(|| trimmed.to_owned());
    }
    Some(s.trim_matches('"').trim().to_owned()).filter(|v| !v.is_empty())
}

fn basename_only(raw_path: &str) -> Option<String> {
    let normalized = raw_path.trim().trim_end_matches(['/', '\\']);
    let base = normalized.rsplit(['/', '\\']).next()?.trim();
    (!base.is_empty() && base != "." && base != "..").then(|| base.to_owned())
}

fn summarize_planner_step(val: &Value) -> Option<(&'static str, String)> {
    if let Some(tools) = val.get("tool_calls").and_then(Value::as_array)
        && !tools.is_empty()
    {
        // Prefer high-level `update_focus` or `update_steps` if present in the batch.
        for call in tools {
            let name = call.get("name").and_then(Value::as_str).unwrap_or_default();
            let args = call.get("args");
            if name == "update_focus"
                && let Some(focus) = args
                    .and_then(|a| a.get("focus"))
                    .and_then(unquote_transcript_arg)
            {
                return Some(("focus", focus));
            }
            if name == "update_steps"
                && let Some(raw_steps) = args.and_then(|a| a.get("steps"))
            {
                let steps_val = if let Some(s) = raw_steps.as_str() {
                    serde_json::from_str::<Value>(s).ok()
                } else {
                    Some(raw_steps.clone())
                };
                if let Some(arr) = steps_val.as_ref().and_then(Value::as_array)
                    && let Some(title) = arr.iter().find_map(|item| {
                        (item.get("status").and_then(Value::as_str) == Some("in_progress"))
                            .then(|| item.get("title").and_then(Value::as_str))
                            .flatten()
                    })
                {
                    let trimmed = title.trim();
                    if !trimmed.is_empty() {
                        return Some(("step", trimmed.to_owned()));
                    }
                }
            }
        }
        // Otherwise summarize the primary actionable tool call without leaking paths.
        for call in tools {
            let name = call
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim();
            if name.is_empty() || name == "update_focus" || name == "update_steps" {
                continue;
            }
            let args = call.get("args");
            let summary = match name {
                "run_command" => args
                    .and_then(|a| a.get("toolSummary"))
                    .and_then(unquote_transcript_arg)
                    .map(|s| format!("执行命令 · {s}"))
                    .unwrap_or_else(|| "执行终端命令".to_owned()),
                "read_file" => args
                    .and_then(|a| a.get("Path"))
                    .and_then(unquote_transcript_arg)
                    .and_then(|p| basename_only(&p))
                    .map(|b| format!("读取 {b}"))
                    .unwrap_or_else(|| "读取文件".to_owned()),
                "edit_file" => args
                    .and_then(|a| a.get("Path"))
                    .and_then(unquote_transcript_arg)
                    .and_then(|p| basename_only(&p))
                    .map(|b| format!("编辑 {b}"))
                    .unwrap_or_else(|| "编辑文件".to_owned()),
                "write_file" => args
                    .and_then(|a| a.get("Path"))
                    .and_then(unquote_transcript_arg)
                    .and_then(|p| basename_only(&p))
                    .map(|b| format!("写入 {b}"))
                    .unwrap_or_else(|| "写入文件".to_owned()),
                "invoke_subagent" => args
                    .and_then(|a| a.get("Role"))
                    .and_then(unquote_transcript_arg)
                    .map(|r| format!("协同子智能体 · {r}"))
                    .unwrap_or_else(|| "协同子智能体".to_owned()),
                "manage_task" => "检查后台任务进展".to_owned(),
                "schedule" => args
                    .and_then(|a| a.get("Prompt"))
                    .and_then(unquote_transcript_arg)
                    .filter(|p| !p.contains('/'))
                    .map(|p| format!("等待进展检查 · {}", truncate_clean(&p, 48)))
                    .unwrap_or_else(|| "设定后台进展检查".to_owned()),
                "search_web" => "检索网络资料".to_owned(),
                other => format!("调用 {other}"),
            };
            return Some(("tool", summary));
        }
    }
    if let Some(content) = val.get("content").and_then(Value::as_str).and_then(|raw| {
        raw.lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('<') && !l.contains("/Users/"))
    }) {
        let cleaned = content.replace("**", "").replace('`', "");
        if !cleaned.trim().is_empty() {
            return Some(("commentary", cleaned));
        }
    }
    if val
        .get("thinking")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return Some(("thinking", "正在思考与分析...".to_owned()));
    }
    None
}

fn truncate_clean(s: &str, max_chars: usize) -> String {
    let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let mut out: String = collapsed.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}

fn parse_rfc3339_utc_ms(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.len() < 20 || !s.ends_with('Z') {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: i64 = s.get(5..7)?.parse().ok()?;
    let day: i64 = s.get(8..10)?.parse().ok()?;
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let min: i64 = s.get(14..16)?.parse().ok()?;
    let sec: i64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let millis: i64 = if s.as_bytes().get(19) == Some(&b'.') {
        let frac = &s[20..s.len() - 1];
        let mut ms = 0_i64;
        for i in 0..3 {
            ms *= 10;
            if let Some(d) = frac
                .as_bytes()
                .get(i)
                .and_then(|b| (*b as char).to_digit(10))
            {
                ms += i64::from(d);
            }
        }
        ms
    } else {
        0
    };
    // Howard Hinnant civil-from-days inverse (days since 1970-01-01).
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let total_secs = days * 86_400 + hour * 3_600 + min * 60 + sec;
    Some(total_secs * 1_000 + millis)
}

fn parse_desktop_transcript_tail_activity(tail: &str, fallback_ms: i64) -> TranscriptTailActivity {
    let parsed_lines: Vec<Value> = tail
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .collect();
    // Scope to the active turn starting at the last USER_INPUT if present.
    let turn_start_idx = parsed_lines
        .iter()
        .rposition(|v| v.get("type").and_then(Value::as_str) == Some("USER_INPUT"))
        .unwrap_or(0);
    let slice = &parsed_lines[turn_start_idx..];

    let mut out = TranscriptTailActivity {
        started_at_ms: fallback_ms,
        last_activity_ms: fallback_ms,
        last_kind: "thinking".to_owned(),
        last_summary: "正在思考与处理...".to_owned(),
        ..Default::default()
    };
    let mut saw_start = false;
    for item in slice {
        if let Some(ts) = item
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339_utc_ms)
        {
            if !saw_start {
                out.started_at_ms = ts;
                saw_start = true;
            }
            if ts >= out.last_activity_ms || out.last_activity_ms == fallback_ms {
                out.last_activity_ms = ts;
            }
        }
        if let Some(step_idx) = item.get("step_index").and_then(Value::as_u64) {
            out.progress_count = out.progress_count.max(step_idx);
        } else {
            out.progress_count = out.progress_count.saturating_add(1);
        }
        if item.get("type").and_then(Value::as_str) != Some("PLANNER_RESPONSE") {
            continue;
        }
        if let Some(model) = item
            .get("model")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|m| !m.is_empty())
        {
            out.model = model.to_owned();
        }
        if let Some((kind, raw_summary)) = summarize_planner_step(item) {
            let clean = truncate_clean(&raw_summary, 110);
            out.last_kind = kind.to_owned();
            out.last_summary.clone_from(&clean);
            if kind != "thinking"
                && out.commentary_log.last().map(String::as_str) != Some(clean.as_str())
            {
                if out.commentary_log.len() >= MAX_LIVE_COMMENTARY_ITEMS {
                    out.commentary_log.remove(0);
                }
                out.commentary_log.push(clean);
            }
        }
    }
    out
}

#[cfg(test)]
mod live_activity_tests {
    use super::*;

    #[test]
    fn transcript_tail_activity_extracts_focus_tool_basenames_and_timestamps() {
        let fixture = concat!(
            r#"{"step_index":10,"type":"USER_INPUT","created_at":"2026-12-29T12:00:00Z"}"#,
            "\n",
            r#"{"step_index":11,"type":"PLANNER_RESPONSE","created_at":"2026-12-29T12:00:05Z","model":"gemini-4-carbon-high","thinking":"ok","tool_calls":[{"name":"update_focus","args":{"focus":"\"Tracing Prism live status\""}},{"name":"read_file","args":{"Path":"\"/secret/local/dir/pane.dart\""}}]}"#,
            "\n",
            r#"{"step_index":12,"type":"PLANNER_RESPONSE","created_at":"2026-12-29T12:00:12Z","model":"gemini-4-carbon-high","tool_calls":[{"name":"edit_file","args":{"Path":"\"/secret/local/dir/runs.rs\""}}]}"#,
            "\n",
            r#"{"step_index":13,"type":"PLANNER_RESPONSE","created_at":"2026-12-29T12:00:19Z","model":"gemini-4-carbon-high","tool_calls":[{"name":"run_command","args":{"toolSummary":"\"Run workspace unit tests\""}}]}"#,
        );
        let parsed = parse_desktop_transcript_tail_activity(fixture, 1_000);
        assert_eq!(parsed.model, "gemini-4-carbon-high");
        assert_eq!(parsed.progress_count, 13);
        assert_eq!(parsed.last_kind, "tool");
        assert_eq!(parsed.last_summary, "执行命令 · Run workspace unit tests");
        assert_eq!(
            parsed.commentary_log,
            vec![
                "Tracing Prism live status".to_owned(),
                "编辑 runs.rs".to_owned(),
                "执行命令 · Run workspace unit tests".to_owned(),
            ]
        );
        assert!(!parsed.commentary_log.iter().any(|s| s.contains("/secret")));
        assert_eq!(parsed.last_activity_ms - parsed.started_at_ms, 19_000);
    }

    #[test]
    fn steer_spool_preserves_fifo_order_and_cleans_up() {
        let dir = tempfile::tempdir().expect("tempdir");
        let receipt = dir.path().join("receipt-1.json");
        enqueue_steer_message(&receipt, "First steered command").expect("enqueue 1");
        enqueue_steer_message(&receipt, "Second steered command").expect("enqueue 2");
        let drained = drain_steer_messages(&receipt);
        assert_eq!(
            drained,
            vec![
                "First steered command".to_owned(),
                "Second steered command".to_owned(),
            ]
        );
        assert!(drain_steer_messages(&receipt).is_empty());
        cleanup_steer_spool(&receipt);
        assert!(!steer_spool_dir(&receipt).exists());
    }

    #[test]
    fn attachment_extraction_appends_metadata_and_parent_dirs() {
        let (prompt, dirs) = extract_prompt_with_attachments(
            "Explain this screenshot",
            &json!({
                "attachments": [
                    { "path": "/tmp/clip-a/shot1.png", "mediaType": "image/png" },
                    { "path": "/tmp/clip-a/shot2.jpg", "mediaType": "image/jpeg" },
                    { "path": "/tmp/clip-b/shot3.webp", "mediaType": "image/webp" },
                ]
            }),
        );
        assert!(prompt.contains("Explain this screenshot"));
        assert!(prompt.contains("/tmp/clip-a/shot1.png"));
        assert!(prompt.contains("/tmp/clip-b/shot3.webp"));
        assert_eq!(
            dirs,
            vec![PathBuf::from("/tmp/clip-a"), PathBuf::from("/tmp/clip-b")]
        );
    }

    #[test]
    fn transcript_tail_captures_interim_content_and_task_tools() {
        let fixture = concat!(
            r#"{"step_index":1,"type":"USER_INPUT","created_at":"2026-12-29T12:00:00Z"}"#,
            "\n",
            r#"{"step_index":2,"type":"PLANNER_RESPONSE","created_at":"2026-12-29T12:00:04Z","model":"gemini-4-carbon-high","tool_calls":[{"name":"manage_task","args":{"Action":"\"status\""}}]}"#,
            "\n",
            r#"{"step_index":3,"type":"PLANNER_RESPONSE","created_at":"2026-12-29T12:00:09Z","model":"gemini-4-carbon-high","content":"**当前 5 张工单已完成 4 张**，正在做收尾校验。"}"#,
        );
        let parsed = parse_desktop_transcript_tail_activity(fixture, 1_000);
        assert_eq!(parsed.last_kind, "commentary");
        assert_eq!(
            parsed.last_summary,
            "当前 5 张工单已完成 4 张，正在做收尾校验。"
        );
        assert_eq!(
            parsed.commentary_log,
            vec![
                "检查后台任务进展".to_owned(),
                "当前 5 张工单已完成 4 张，正在做收尾校验。".to_owned(),
            ]
        );
    }
}
