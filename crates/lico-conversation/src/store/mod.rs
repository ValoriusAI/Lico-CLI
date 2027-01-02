use super::{
    Conversation, ConversationArchiveReport, ConversationClearReport, ConversationDispatch,
    ConversationEvent, ConversationSummary, DEFAULT_LOCAL_AGENT_GROUP_ID,
    DEFAULT_LOCAL_AGENT_GROUP_TITLE, DirectTurn, DispatchSessionMode, DispatchState, EventKind,
    EventPage, EventPart, EventPartKind, ImageAttachment, LICOUP_GUIDE_SKILL_ID, Membership,
    MembershipAccess, Principal, PrincipalKind, PrivateRuntimeBinding, ProfileIntent,
    ProfileIntentUpdate, ProfileResponsibility, RuntimeBinding, SourceLink, TurnState,
};
use anyhow::{Result, anyhow};
use rusqlite::{
    Connection, OptionalExtension, Row, Statement, TransactionBehavior, params, params_from_iter,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
#[cfg(any(test, feature = "test-counters"))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

mod admission;
mod admission_keys;
mod blackboards;
pub use blackboards::{RoomBlackboard, RoomSection, SectionPatch};
mod blind_room_bindings;
pub use blind_room_bindings::ConversationBlindRoomBinding;
mod continuity_seam;
mod conversations;
mod dispatches;
mod events;
mod execution;
mod lifecycle;
mod native_sessions;
mod path_security;
mod prism;
mod prism_wakes;
pub use prism::*;
mod recovery;
pub mod rotation;
mod schema;
mod specialists;
mod telostate_bridge;

use schema::{configure_connection, initialize_schema};

pub use admission::{
    LocalWorkBlocker, LocalWorkKind, MAX_UNFINISHED_LOCAL_WORK, UnfinishedLocalWork,
    local_work_database_path, read_unfinished_local_work,
};
pub use admission_keys::EventAppendOutcome;
pub use continuity_seam::ContinuityUnitOfWork;
pub use conversations::ConversationRepository;
pub use dispatches::{DispatchRepository, MAX_SUBAGENT_INVOCATION_DEPTH};
pub use events::{EventPagePosition, EventRepository};
pub use execution::{
    ExecutionRecord, NativeExecutionReference, NativeExecutionReferenceIndex,
    RuntimeExecutionSnapshot, RuntimeFrameRecord,
};
pub use native_sessions::NativeSessionReference;
pub use recovery::{ColdRecoverableConversationStore, ColdRecoveryReport};
pub use telostate_bridge::{
    AgentWakeContext, ConciseTimelineEntry, DOC_BLACKBOARD, DOC_BLIND_ROOM_BINDING, DOC_ROSTER,
    DOC_RUNTIME_BINDINGS, DOC_WRITE_SCOPES, DecisionOption, DecisionRequest, HandoffCard,
    ScopeCollision, WorkspaceCoordinate, WriteScopeClaim, default_local_workspace_roots,
    derive_workspace_coordinate, is_cross_os_absolute_path, is_posix_absolute_path,
    is_windows_drive_path, normalize_scope_for_workspace, normalize_scope_path,
    resolve_portable_working_directory, scopes_overlap, strip_blob_handle,
};

pub const DEFAULT_EVENT_PAGE_SIZE: usize = 20;
pub const MAX_EVENT_PAGE_SIZE: usize = 100;
/// Bounded conversation SQLite pool size. Long-running processes reuse at
/// most this many configured connections; acquisition blocks on a condition
/// variable instead of opening unbounded connections.
pub const DEFAULT_CONVERSATION_POOL_SIZE: usize = 4;
pub type StoreError = anyhow::Error;
pub type StoreResult<T> = Result<T, StoreError>;

pub const STORES_DIR: &str = "stores";
pub const TELOSTATE_STORE_DIR: &str = "telostate";
pub const DATABASE_FILE: &str = "telostate.sqlite3";

pub fn conversation_store_root(portable_root: &Path) -> PathBuf {
    portable_root.join(STORES_DIR).join(TELOSTATE_STORE_DIR)
}

pub fn canonical_database_path(portable_root: &Path) -> PathBuf {
    conversation_store_root(portable_root).join(DATABASE_FILE)
}

/// Resolve the portable data root from a canonical Telostate database path
/// (`<portable_root>/stores/telostate/telostate.sqlite3`).
pub fn resolve_portable_root_from_db_path(db_path: &Path) -> Option<PathBuf> {
    let parent = db_path.parent()?;
    let grand = parent.parent()?;
    if parent.file_name().and_then(|s| s.to_str()) == Some(TELOSTATE_STORE_DIR)
        && grand.file_name().and_then(|s| s.to_str()) == Some(STORES_DIR)
    {
        return grand.parent().map(Path::to_path_buf);
    }
    None
}

#[derive(Clone)]
pub struct ConversationStore {
    data_root: Option<PathBuf>,
    structure_provider: Option<Arc<dyn lico_project::WorkspaceStructureProvider>>,
    pool: Arc<ConversationPool>,
    telostate: Option<Arc<Mutex<telostate::store::Store>>>,
    governance: Arc<OnceLock<Arc<crate::governance::GovernanceHub>>>,
    // Drop the private fixture only after both SQLite handles have closed.
    _fixture: Option<Arc<tempfile::TempDir>>,
}

impl std::fmt::Debug for ConversationStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConversationStore")
            .field("data_root", &self.data_root)
            .field("pool", &self.pool)
            .finish_non_exhaustive()
    }
}

/// Owned bounded SQLite state for one long-running Conversation authority.
/// Connections are configured (WAL, foreign keys, timeout, hardening) once at
/// creation and are checked out only for local database work; a checkout can
/// never escape into agent, network, or subprocess callbacks because it is
/// scoped to the `with_connection` closure.
#[derive(Debug)]
struct ConversationPool {
    db_path: PathBuf,
    state: Mutex<PoolState>,
    available: Condvar,
    #[cfg(any(test, feature = "test-counters"))]
    counters: Arc<ConversationCounters>,
}

#[derive(Debug, Default)]
struct PoolState {
    idle: Vec<Connection>,
    in_flight: usize,
    opened: usize,
}

/// Privacy-safe counters for the focused suite: connection opens, SQL query
/// statements, pool leases, and in-flight direct turns. They never carry
/// content, paths, credentials, or runtime data, and their read accessors are
/// test-only so production never reports them.
#[cfg(any(test, feature = "test-counters"))]
#[derive(Debug, Default)]
#[doc(hidden)]
pub struct ConversationCounters {
    opens: AtomicUsize,
    queries: AtomicUsize,
    leases: AtomicUsize,
    peak_in_flight: AtomicUsize,
    in_flight_turns: AtomicUsize,
    peak_in_flight_turns: AtomicUsize,
}

#[cfg(any(test, feature = "test-counters"))]
impl ConversationCounters {
    pub fn opens(&self) -> usize {
        self.opens.load(Ordering::Relaxed)
    }

    pub fn queries(&self) -> usize {
        self.queries.load(Ordering::Relaxed)
    }

    pub fn leases(&self) -> usize {
        self.leases.load(Ordering::Relaxed)
    }

    pub fn peak_in_flight(&self) -> usize {
        self.peak_in_flight.load(Ordering::Relaxed)
    }

    pub fn in_flight_turns(&self) -> usize {
        self.in_flight_turns.load(Ordering::Relaxed)
    }

    pub fn peak_in_flight_turns(&self) -> usize {
        self.peak_in_flight_turns.load(Ordering::Relaxed)
    }

    pub fn begin_turn(&self) {
        let in_flight = self.in_flight_turns.fetch_add(1, Ordering::Relaxed) + 1;
        self.peak_in_flight_turns
            .fetch_max(in_flight, Ordering::Relaxed);
    }

    pub fn end_turn(&self) {
        self.in_flight_turns.fetch_sub(1, Ordering::Relaxed);
    }
}

/// RAII checkout of one pooled connection. Returning the connection to the
/// pool happens on drop, so a lease can never span a runtime callback.
struct PooledConnection {
    pool: Arc<ConversationPool>,
    connection: Option<Connection>,
}

impl Deref for PooledConnection {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        self.connection.as_ref().expect("pooled connection present")
    }
}

impl DerefMut for PooledConnection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.connection.as_mut().expect("pooled connection present")
    }
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        if let Some(connection) = self.connection.take() {
            self.pool.release(connection);
        }
    }
}

impl ConversationPool {
    fn new(db_path: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            db_path,
            state: Mutex::new(PoolState::default()),
            available: Condvar::new(),
            #[cfg(any(test, feature = "test-counters"))]
            counters: Arc::new(ConversationCounters::default()),
        })
    }

    fn acquire(self: &Arc<Self>) -> StoreResult<PooledConnection> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let connection = loop {
            if let Some(connection) = state.idle.pop() {
                break connection;
            }
            if state.in_flight < DEFAULT_CONVERSATION_POOL_SIZE {
                let connection = match open_pooled_connection(&self.db_path) {
                    Ok(connection) => connection,
                    Err(error) => {
                        self.available.notify_all();
                        return Err(error);
                    }
                };
                state.opened += 1;
                #[cfg(any(test, feature = "test-counters"))]
                self.counters.opens.fetch_add(1, Ordering::Relaxed);
                break connection;
            }
            state = self
                .available
                .wait(state)
                .unwrap_or_else(|poison| poison.into_inner());
        };
        state.in_flight += 1;
        #[cfg(any(test, feature = "test-counters"))]
        {
            self.counters.leases.fetch_add(1, Ordering::Relaxed);
            self.counters
                .peak_in_flight
                .fetch_max(state.in_flight, Ordering::Relaxed);
        }
        Ok(PooledConnection {
            pool: Arc::clone(self),
            connection: Some(connection),
        })
    }

    fn release(&self, connection: Connection) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        state.idle.push(connection);
        state.in_flight -= 1;
        self.available.notify_one();
    }
}

fn open_pooled_connection(db_path: &Path) -> StoreResult<Connection> {
    path_security::validate_existing_private_file(db_path)?;
    let connection = Connection::open(db_path)
        .map_err(|error| anyhow!("conversation_database_open_failed: {error}"))?;
    configure_connection(&connection)?;
    path_security::harden_private_path(db_path)?;
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        path_security::harden_private_path(Path::new(&sidecar))?;
    }
    Ok(connection)
}

fn preflight_database_path(db_path: &Path) -> StoreResult<()> {
    let exists = path_security::validate_existing_private_file(db_path)?;
    let mut sidecars_exist = false;
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        sidecars_exist |= path_security::validate_existing_private_file(Path::new(&sidecar))?;
    }
    if !exists && sidecars_exist {
        return Err(anyhow!("conversation_database_sidecar_without_database"));
    }
    Ok(())
}

/// Query-counting view over one checked-out connection. It counts every SQL
/// statement preparation or execution on the pooled connection so the focused
/// suite can prove query counts are independent of page size.
struct CountedConnection<'a> {
    connection: &'a mut Connection,
    #[cfg(any(test, feature = "test-counters"))]
    counters: &'a ConversationCounters,
}

impl<'a> CountedConnection<'a> {
    fn new(
        connection: &'a mut Connection,
        #[cfg(any(test, feature = "test-counters"))] counters: &'a ConversationCounters,
    ) -> Self {
        Self {
            connection,
            #[cfg(any(test, feature = "test-counters"))]
            counters,
        }
    }

    fn count(&self) {
        #[cfg(any(test, feature = "test-counters"))]
        self.counters.queries.fetch_add(1, Ordering::Relaxed);
    }

    fn query_row<T, P, F>(&self, sql: &str, params: P, f: F) -> rusqlite::Result<T>
    where
        P: rusqlite::Params,
        F: FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    {
        self.count();
        self.connection.query_row(sql, params, f)
    }

    fn execute<P: rusqlite::Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize> {
        self.count();
        self.connection.execute(sql, params)
    }

    fn transaction_with_behavior(
        &mut self,
        behavior: TransactionBehavior,
    ) -> rusqlite::Result<CountedTransaction<'_>> {
        self.count();
        let transaction = self.connection.transaction_with_behavior(behavior)?;
        Ok(CountedTransaction {
            transaction,
            #[cfg(any(test, feature = "test-counters"))]
            counters: self.counters,
        })
    }

    fn unchecked_transaction(&mut self) -> rusqlite::Result<CountedTransaction<'_>> {
        self.count();
        let transaction = self.connection.unchecked_transaction()?;
        Ok(CountedTransaction {
            transaction,
            #[cfg(any(test, feature = "test-counters"))]
            counters: self.counters,
        })
    }
}

impl<'a> Deref for CountedConnection<'a> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        self.connection
    }
}

impl<'a> DerefMut for CountedConnection<'a> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.connection
    }
}

struct CountedTransaction<'a> {
    transaction: rusqlite::Transaction<'a>,
    #[cfg(any(test, feature = "test-counters"))]
    counters: &'a ConversationCounters,
}

impl<'a> CountedTransaction<'a> {
    fn count(&self) {
        #[cfg(any(test, feature = "test-counters"))]
        self.counters.queries.fetch_add(1, Ordering::Relaxed);
    }

    fn query_row<T, P, F>(&self, sql: &str, params: P, f: F) -> rusqlite::Result<T>
    where
        P: rusqlite::Params,
        F: FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    {
        self.count();
        self.transaction.query_row(sql, params, f)
    }

    fn execute<P: rusqlite::Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize> {
        self.count();
        self.transaction.execute(sql, params)
    }

    fn commit(self) -> rusqlite::Result<()> {
        self.count();
        self.transaction.commit()
    }
}

impl Deref for CountedTransaction<'_> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        &self.transaction
    }
}

/// Counting view shared by checked-out connections and their transactions so
/// inner helpers accept either without bypassing statement counting. Every
/// SQL statement prepared or executed through this view increments the
/// privacy-safe query counter once; the counter carries no content.
trait CountedSqlite {
    fn prepare(&self, sql: &str) -> rusqlite::Result<Statement<'_>>;
    fn query_row<T, P, F>(&self, sql: &str, params: P, f: F) -> rusqlite::Result<T>
    where
        P: rusqlite::Params,
        F: FnOnce(&Row<'_>) -> rusqlite::Result<T>;
    fn execute<P: rusqlite::Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize>;
}

impl CountedSqlite for Connection {
    // A read-only connection has no counter: readers that must not open,
    // initialise or recover the canonical store still share the same SQL.
    fn prepare(&self, sql: &str) -> rusqlite::Result<Statement<'_>> {
        self.prepare(sql)
    }

    fn query_row<T, P, F>(&self, sql: &str, params: P, f: F) -> rusqlite::Result<T>
    where
        P: rusqlite::Params,
        F: FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    {
        self.query_row(sql, params, f)
    }

    fn execute<P: rusqlite::Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize> {
        self.execute(sql, params)
    }
}

impl CountedSqlite for CountedConnection<'_> {
    fn prepare(&self, sql: &str) -> rusqlite::Result<Statement<'_>> {
        self.count();
        self.connection.prepare(sql)
    }

    fn query_row<T, P, F>(&self, sql: &str, params: P, f: F) -> rusqlite::Result<T>
    where
        P: rusqlite::Params,
        F: FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    {
        self.count();
        self.connection.query_row(sql, params, f)
    }

    fn execute<P: rusqlite::Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize> {
        self.count();
        self.connection.execute(sql, params)
    }
}

impl CountedSqlite for CountedTransaction<'_> {
    fn prepare(&self, sql: &str) -> rusqlite::Result<Statement<'_>> {
        self.count();
        self.transaction.prepare(sql)
    }

    fn query_row<T, P, F>(&self, sql: &str, params: P, f: F) -> rusqlite::Result<T>
    where
        P: rusqlite::Params,
        F: FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    {
        self.count();
        self.transaction.query_row(sql, params, f)
    }

    fn execute<P: rusqlite::Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize> {
        self.count();
        self.transaction.execute(sql, params)
    }
}

/// One stored image part reference: the durable part identity plus its
/// decoded attachment metadata, carried to member dispatch so the wire id
/// traces back to the canonical Event Part.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImageAttachmentReference {
    pub part_id: String,
    pub attachment: ImageAttachment,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectTurnExecutionContext {
    pub turn: DirectTurn,
    pub agent_id: String,
    pub source_content: String,
    pub source_attachments: Vec<ImageAttachmentReference>,
    pub is_assistant: bool,
    pub preferred_model: Option<String>,
    pub preferred_reasoning_effort: Option<String>,
    /// The Agent's runtime install source this turn binds to (`desktop-app`,
    /// `cli`, …). Absent or stale: the highest-priority healthy source.
    pub preferred_source_id: Option<String>,
    pub preferred_permission_mode: Option<String>,
    pub preferred_instructions: Option<String>,
    pub preferred_context_window: Option<u64>,
    pub runtime_session_id: Option<String>,
    pub runtime_conversation_path: Option<String>,
    pub working_directory: Option<String>,
}

impl DirectTurnExecutionContext {
    /// Private request-only guidance for the canonical Assistant membership.
    /// The value is derived at dispatch time and is never stored as Event text.
    pub fn private_instructions(&self) -> Option<&'static str> {
        self.is_assistant.then(super::direct_assistant_guidance)
    }
}

/// Private canonical ownership for one persistent desktop Agent turn. The
/// dispatch id is also the opaque transport handle; conversation and
/// membership ids are required on every later attach or control operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConversationRuntimeScope {
    pub dispatch_id: String,
    pub conversation_id: String,
    pub membership_id: String,
    pub event_id: String,
}

fn live_conversation_host_active(portable_root: &Path) -> bool {
    let owner_lock = portable_root
        .join("client-state")
        .join("conversation-runtime")
        .join("host-owner.lock");
    if !owner_lock.is_file() {
        return false;
    }
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&owner_lock)
    else {
        return false;
    };
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(std::fs::TryLockError::WouldBlock) => true,
        Err(std::fs::TryLockError::Error(_)) => false,
    }
}

impl ConversationStore {
    fn admit_arrival(&self) -> anyhow::Result<Option<std::fs::File>> {
        self.data_root
            .as_deref()
            .map(lico_foundation::platform::maintenance::admit_conversation_arrival)
            .transpose()
    }

    pub fn open(portable_root: &Path) -> StoreResult<Self> {
        let stores_dir = portable_root.join(STORES_DIR);
        let store_root = conversation_store_root(portable_root);
        let db_path = store_root.join(DATABASE_FILE);
        path_security::ensure_private_dir(&stores_dir)?;
        path_security::ensure_private_dir(&store_root)?;
        let lock = lico_foundation::platform::file_security::open_private_lock_file(
            &store_root.join("open.lock"),
        )?;
        lock.lock()?;
        preflight_database_path(&db_path)?;
        // Projection failures must not replace the SQLite authority or
        // acknowledge jobs in a throwaway store. Reopen retries the outbox.
        let telostate = match telostate_bridge::open_projections(&store_root) {
            Ok(store) => Some(Arc::new(Mutex::new(store))),
            Err(error) => {
                eprintln!(
                    "Lico warning: Telostate projections deferred, preserving queued jobs: {error}"
                );
                None
            }
        };
        let store = Self {
            data_root: Some(portable_root.to_path_buf()),
            structure_provider: None,
            pool: ConversationPool::new(db_path),
            telostate,
            governance: Arc::new(OnceLock::new()),
            _fixture: None,
        };
        store.initialize()?;
        if !live_conversation_host_active(portable_root) {
            store.cold_recover()?;
        }
        Ok(store)
    }

    /// Open a canonical Conversation store at an exact SQLite file path for
    /// isolated store tests and direct storage access.
    pub fn open_at_exact_path(db_path: &Path) -> StoreResult<Self> {
        if let Some(parent) = db_path.parent() {
            path_security::ensure_private_dir(parent)?;
        }
        preflight_database_path(db_path)?;
        let mut telostate_store = telostate::store::Store::open(db_path)
            .map_err(|error| anyhow!("telostate_open_failed: {error}"))?;
        telostate_bridge::register_schemas(&mut telostate_store)?;
        let store = Self {
            data_root: None,
            structure_provider: None,
            pool: ConversationPool::new(db_path.to_path_buf()),
            telostate: Some(Arc::new(Mutex::new(telostate_store))),
            governance: Arc::new(OnceLock::new()),
            _fixture: None,
        };
        store.initialize()?;
        store.cold_recover()?;
        Ok(store)
    }

    fn initialize(&self) -> StoreResult<()> {
        initialize_schema(&mut *self.pool.acquire()?)?;
        self.flush_projections();
        Ok(())
    }

    /// Use a private temporary database so both stores see the same transactions.
    pub fn open_in_memory() -> StoreResult<Self> {
        let fixture = tempfile::Builder::new()
            .prefix("lico-telostate-")
            .tempdir()?;
        let dir = fixture.path().to_owned();
        path_security::ensure_private_dir(&dir)?;
        let mut telostate_store = telostate::store::Store::open_root(&dir)
            .map_err(|error| anyhow!("telostate_open_in_memory_failed: {error}"))?;
        let path = dir.join(DATABASE_FILE);
        telostate_bridge::register_schemas(&mut telostate_store)?;
        let store = Self {
            data_root: None,
            structure_provider: None,
            pool: ConversationPool::new(path),
            telostate: Some(Arc::new(Mutex::new(telostate_store))),
            governance: Arc::new(OnceLock::new()),
            _fixture: Some(Arc::new(fixture)),
        };
        store.initialize()?;
        Ok(store)
    }

    /// Lazily open or return the shared `Telostate` + `AgentOps-Runtime`
    /// governance authority bound to this store's `portable_root` (or an
    /// isolated in-memory authority for `open_in_memory()` stores).
    pub fn governance(&self) -> StoreResult<Arc<crate::governance::GovernanceHub>> {
        if let Some(existing) = self.governance.get() {
            return Ok(Arc::clone(existing));
        }
        let initialized = match self.data_root.as_deref() {
            Some(root) => crate::governance::GovernanceHub::open_for_portable_root(root)?,
            None => crate::governance::GovernanceHub::open_in_memory()?,
        };
        let _ = self.governance.set(Arc::clone(&initialized));
        Ok(self.governance.get().cloned().unwrap_or(initialized))
    }

    /// Return the store's portable root when backed by disk.
    pub fn portable_root(&self) -> Option<&Path> {
        self.data_root.as_deref()
    }

    /// Flush WAL into the main file and fsync before resetting the log.
    /// `synchronous=FULL` makes this checkpoint durable; TRUNCATE then drops
    /// the WAL so a later SIGKILL cannot replay a torn main file.
    pub fn checkpoint(&self) -> StoreResult<()> {
        self.with_connection(|connection| {
            connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
            Ok(())
        })
    }

    /// Reuse the idempotent reserved-default-group normalization after a
    /// legacy import may have adopted the historical default group, before
    /// the legacy completion marker is written. Naturally idempotent: events
    /// already removed stay absent, already-active memberships stay active,
    /// already-contiguous sequences are rewritten to the same values, and the
    /// retired default title is migrated once to the current product name.
    #[doc(hidden)]
    pub fn normalize_reserved_default_group_after_legacy_import(&self) -> StoreResult<()> {
        self.with_connection(|connection| normalize_reserved_group_after_legacy_import(connection))
    }

    /// Ensure the reserved Prism group exists in the canonical
    /// Conversation store. Legacy imports are adopted into the stable identity
    /// instead of creating a second group or reopening the retired JSON store.
    #[doc(hidden)]
    pub fn ensure_default_local_group(&self) -> StoreResult<Conversation> {
        self.with_connection(ensure_default_local_group_inner)
    }

    /// A room operation must never re-run startup consolidation. Another
    /// active room can gain Prism events while the default group is empty.
    pub(crate) fn ensure_default_room(&self) -> StoreResult<()> {
        let exists: bool = self.with_connection(|db| {
            Ok(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM conversations WHERE id=?1 AND is_group=1 AND archived=0)",
                [DEFAULT_LOCAL_AGENT_GROUP_ID], |row| row.get(0),
            )?)
        })?;
        if !exists {
            self.ensure_default_local_group()?;
        }
        Ok(())
    }

    pub fn db_path(&self) -> &Path {
        &self.pool.db_path
    }

    fn with_connection<T>(
        &self,
        operation: impl FnOnce(&mut CountedConnection<'_>) -> StoreResult<T>,
    ) -> StoreResult<T> {
        let mut connection = self.pool.acquire()?;
        let before = connection.total_changes();
        let mut counted = CountedConnection::new(
            &mut connection,
            #[cfg(any(test, feature = "test-counters"))]
            &self.pool.counters,
        );
        let result = operation(&mut counted)?;
        if connection.total_changes() != before
            && connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM conversation_projections)",
                [],
                |r| r.get::<_, bool>(0),
            )?
        {
            drop(connection);
            self.flush_projections();
        }
        Ok(result)
    }

    /// Test-only view of the pool counters shared by every clone of this
    /// store, so the focused suite can assert reuse and query bounds.
    #[cfg(any(test, feature = "test-counters"))]
    #[doc(hidden)]
    pub fn counters(&self) -> &Arc<ConversationCounters> {
        &self.pool.counters
    }

    pub fn ensure_principal(&self, principal: &Principal) -> StoreResult<()> {
        validate_identifier(&principal.id, "principal_id")?;
        validate_required_text(&principal.display_name, "principal_display_name")?;
        self.with_connection(|connection| upsert_principal(connection, principal))
    }
}

pub struct MessageTargets<'a> {
    pub membership_ids: &'a [String],
    pub specialists: &'a [(Principal, ProfileIntentUpdate)],
}

/// Optional flat 2-level Thread coordinates attached to a persisted Event.
/// Strictly decoupled from `causation_id` so runtime dispatch and cascade
/// deletion semantics remain untouched.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EventThreadLink<'a> {
    pub thread_root_event_id: Option<&'a str>,
    pub reply_to_event_id: Option<&'a str>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewEventPart {
    #[serde(default)]
    pub id: String,
    pub kind: EventPartKind,
    #[serde(deserialize_with = "deserialize_string_or_json")]
    pub content: String,
}

fn deserialize_string_or_json<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    match value {
        serde_json::Value::String(s) => Ok(s),
        serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
            serde_json::to_string(&value).map_err(serde::de::Error::custom)
        }
        other => Err(serde::de::Error::custom(format!(
            "expected string or JSON object/array for event part content, got {other}"
        ))),
    }
}

impl NewEventPart {
    /// One image part whose content is the canonical attachment metadata
    /// encoding. Admission and validation happen before this write door.
    pub fn image(attachment: &ImageAttachment) -> Self {
        Self {
            id: String::new(),
            kind: EventPartKind::Image,
            content: attachment.part_content(),
        }
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[path = "runtime_dispatch.rs"]
mod runtime_dispatch;

#[path = "membership_profiles.rs"]
mod membership_profiles;

#[path = "event_writes.rs"]
mod event_writes;
pub use event_writes::{CancelQueuedOutcome, QueuedMessageEntry};

#[path = "bindings_and_export.rs"]
mod bindings_and_export;

#[path = "group_queries.rs"]
mod group_queries;
use group_queries::{
    all_events_inner, ensure_column, ensure_default_local_group_inner, list_inner, memberships,
    normalize_reserved_group_after_legacy_import,
};

#[path = "event_queries.rs"]
mod event_queries;
use event_queries::{
    direct_turn_execution_context, enqueue_mention_turns_in_transaction, ensure_conversation,
    event_by_id, get_inner, image_attachment_for_part, image_attachments_for_event, insert_event,
    insert_event_with_thread, page_events_inner, page_events_window_inner, search_inner,
    upsert_principal, validate_import_entry,
};

#[path = "member_updates.rs"]
mod member_updates;
use member_updates::{
    archive_continuity_children, clear_native_sessions_archived, delete_conversation_events,
    insert_import_entry, mark_native_sessions_archived, refuse_in_flight_group_work,
    reopen_group_conversation, reset_reserved_default_group, rotate_assistant_membership,
    table_exists,
};

#[path = "row_mapping.rs"]
mod row_mapping;
use row_mapping::{
    append_domain_event, bump_revision, decode, direct_turn_from_row, dispatch_by_id,
    dispatch_from_row, ensure_local_owner, ensure_membership_profile_default, enum_wire,
    event_from_row, insert_runtime_event_part, load_trusted_response_mode, membership_from_row,
    new_id, normalized_skill_references, now_ms, parse_profile_responsibility, part_from_row,
    profile_intent_from_row, runtime_frame_is_user_speech, runtime_frame_parts,
    runtime_semantic_parts, runtime_source_identity, runtime_terminal_diagnostic,
    set_profile_responsibility, source_link_from_row, summary_from_row, validate_identifier,
    validate_required_text, validate_text,
};
