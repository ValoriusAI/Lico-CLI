//! Zero-polling cross-process SQLite WAL watcher (`conversation.observe`) for
//! instant CLI <-> Desktop reactivity (`#88` C.2 + `A5` `money-saver`).
//!
//! Uses macOS `kqueue` (`EVFILT_VNODE`) on the Telostate store directory,
//! `telostate.sqlite3`, and `telostate.sqlite3-wal` plus a self-pipe
//! for instant cancellation and in-process write wakeups — consuming 0% CPU
//! while idle and delivering `licoup.stream.event` (`topic: "conversation.store_changed"`)
//! within milliseconds whenever an external `lico` CLI process commits!

use super::super::*;
use super::{CancelRegistry, CancellationEntry};
use rusqlite::{Connection, OpenFlags};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Duration;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct StoreSnapshot {
    revisions: BTreeMap<String, i64>,
    event_sequences: BTreeMap<String, i64>,
    blackboard_revisions: BTreeMap<String, i64>,
    prism_run_updates: BTreeMap<String, i64>,
    native_transcript_marks: BTreeMap<String, (u64, u64)>,
    native_transcript_paths: Vec<PathBuf>,
}

/// Process-wide conversation store change hub so in-process writes AND
/// cancellation wake watchers immediately without waiting for any timer.
static STORE_CHANGE_HUB: OnceLock<Arc<(Mutex<u64>, Condvar)>> = OnceLock::new();

#[cfg(target_os = "macos")]
static WAKE_FDS: OnceLock<Mutex<Vec<i32>>> = OnceLock::new();

fn store_change_hub() -> Arc<(Mutex<u64>, Condvar)> {
    Arc::clone(STORE_CHANGE_HUB.get_or_init(|| Arc::new((Mutex::new(0), Condvar::new()))))
}

pub(super) fn notify_conversation_store_changed() {
    let hub = store_change_hub();
    {
        let mut generation = hub.0.lock().unwrap_or_else(|p| p.into_inner());
        *generation = generation.wrapping_add(1);
    }
    hub.1.notify_all();
    #[cfg(target_os = "macos")]
    {
        let fds = WAKE_FDS.get_or_init(|| Mutex::new(Vec::new()));
        let guard = fds.lock().unwrap_or_else(|p| p.into_inner());
        for &fd in guard.iter() {
            let byte: u8 = 1;
            unsafe {
                let _ = libc::write(fd, (&byte as *const u8).cast(), 1);
            }
        }
    }
}

fn read_store_snapshot(db_path: &Path) -> Option<StoreSnapshot> {
    if !db_path.is_file() {
        return None;
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let _ = conn.execute_batch("PRAGMA query_only=ON; PRAGMA busy_timeout=1000;");
    let _data_version: i64 = conn
        .query_row("PRAGMA data_version", [], |r| r.get(0))
        .unwrap_or(0);
    let mut revisions = BTreeMap::new();
    if let Ok(mut stmt) = conn.prepare("SELECT id, revision FROM conversations")
        && let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
    {
        for row in rows.flatten() {
            revisions.insert(row.0, row.1);
        }
    }
    let mut event_sequences = BTreeMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT conversation_id, COALESCE(MAX(sequence), 0) FROM events GROUP BY conversation_id",
    ) && let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
    {
        for row in rows.flatten() {
            event_sequences.insert(row.0, row.1);
        }
    }
    let mut blackboard_revisions = BTreeMap::new();
    if let Ok(mut stmt) = conn.prepare("SELECT conversation_id, revision FROM room_blackboards")
        && let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
    {
        for row in rows.flatten() {
            blackboard_revisions.insert(row.0, row.1);
        }
    }
    let mut prism_run_updates = BTreeMap::new();
    if let Ok(mut stmt) =
        conn.prepare("SELECT conversation_id, COALESCE(MAX(updated_at), 0) FROM prism_runs GROUP BY conversation_id")
        && let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
    {
        for row in rows.flatten() {
            prism_run_updates.insert(row.0, row.1);
        }
    }
    let mut native_transcript_marks: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut native_transcript_paths = Vec::new();
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
        && let Ok(mut stmt) = conn.prepare(
            "SELECT s.conversation_id, s.native_session_id
             FROM conversation_native_sessions s
             JOIN conversations c ON c.id = s.conversation_id
             JOIN memberships m ON m.id = s.membership_id AND m.conversation_id = s.conversation_id
             JOIN principals p ON p.id = m.principal_id
             WHERE c.is_group = 1 AND c.archived_at IS NULL AND p.agent_id = 'antigravity'",
        )
        && let Ok(rows) =
            stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
    {
        for (conv_id, sess_id) in rows.flatten() {
            let trimmed = sess_id.trim();
            if trimmed.is_empty()
                || trimmed.contains('/')
                || trimmed.contains('\\')
                || trimmed.contains("..")
            {
                continue;
            }
            let logs = home
                .join(".gemini/antigravity/brain")
                .join(trimmed)
                .join(".system_generated/logs/transcript.jsonl");
            if let Ok(meta) = std::fs::metadata(&logs) {
                let len = meta.len();
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0);
                let entry = native_transcript_marks.entry(conv_id).or_insert((0, 0));
                entry.0 = entry.0.wrapping_add(len);
                entry.1 = entry.1.max(mtime);
                if native_transcript_paths.len() < 8 && !native_transcript_paths.contains(&logs) {
                    native_transcript_paths.push(logs);
                }
            }
        }
    }
    Some(StoreSnapshot {
        revisions,
        event_sequences,
        blackboard_revisions,
        prism_run_updates,
        native_transcript_marks,
        native_transcript_paths,
    })
}

fn diff_snapshots(prev: &StoreSnapshot, next: &StoreSnapshot) -> Vec<String> {
    let mut changed = Vec::new();
    for (id, rev) in &next.revisions {
        if prev.revisions.get(id) != Some(rev) {
            changed.push(id.clone());
        }
    }
    for id in prev.revisions.keys() {
        if !next.revisions.contains_key(id) && !changed.contains(id) {
            changed.push(id.clone());
        }
    }
    for (id, seq) in &next.event_sequences {
        if prev.event_sequences.get(id) != Some(seq) && !changed.contains(id) {
            changed.push(id.clone());
        }
    }
    for (id, rev) in &next.blackboard_revisions {
        if prev.blackboard_revisions.get(id) != Some(rev) && !changed.contains(id) {
            changed.push(id.clone());
        }
    }
    for (id, ts) in &next.prism_run_updates {
        if prev.prism_run_updates.get(id) != Some(ts) && !changed.contains(id) {
            changed.push(id.clone());
        }
    }
    for (id, mark) in &next.native_transcript_marks {
        if prev.native_transcript_marks.get(id) != Some(mark) && !changed.contains(id) {
            changed.push(id.clone());
        }
    }
    changed.sort();
    changed
}

fn build_change_payload(snapshot: &StoreSnapshot, changed_ids: &[String]) -> Value {
    let primary_id = changed_ids.first().cloned().unwrap_or_default();
    let primary_rev = snapshot.revisions.get(&primary_id).copied().unwrap_or(0);
    let primary_bb_rev = snapshot
        .blackboard_revisions
        .get(&primary_id)
        .copied()
        .unwrap_or(0);
    json!({
        "conversationId": primary_id,
        "revision": primary_rev,
        "blackboardRevision": primary_bb_rev,
        "changedIds": changed_ids,
        "revisions": snapshot.revisions,
        "blackboardRevisions": snapshot.blackboard_revisions,
    })
}

pub(super) fn spawn_conversation_store_observation<W: Write + Send + 'static>(
    writer: Arc<StdioRpcWriter<W>>,
    request_id: String,
    workflow_id: String,
    portable_data_dir: Option<PathBuf>,
    entry: Arc<CancellationEntry>,
    cancellations: CancelRegistry,
) -> Result<std::thread::JoinHandle<()>> {
    let db_path = {
        let _guard = PortableDataDirOverrideGuard::set(portable_data_dir);
        let root = lico_foundation::platform::paths::portable_data_dir()?;
        lico_conversation::store::canonical_database_path(&root)
    };
    std::thread::Builder::new()
        .name("conversation-store-watch".to_owned())
        .spawn(move || {
            let mut sequence = 0_u64;
            let mut last = read_store_snapshot(&db_path).unwrap_or_default();
            // Emit initial ready/baseline event so subscriber knows watch is active.
            sequence += 1;
            if write_rpc_stream_event(
                writer.stream(),
                &typed_id_value(&request_id, &workflow_id),
                "conversation.store_changed",
                sequence,
                json!({
                    "ready": true,
                    "changedIds": [],
                    "revisions": last.revisions,
                    "blackboardRevisions": last.blackboard_revisions,
                }),
            )
            .is_err()
            {
                cancellations
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&RequestKey::from_worker(&request_id, &workflow_id));
                return;
            }

            #[cfg(target_os = "macos")]
            watch_loop_kqueue(
                &db_path,
                &writer,
                &request_id,
                &workflow_id,
                &entry,
                &mut sequence,
                &mut last,
            );

            #[cfg(not(target_os = "macos"))]
            watch_loop_fallback(
                &db_path,
                &writer,
                &request_id,
                &workflow_id,
                &entry,
                &mut sequence,
                &mut last,
            );

            cancellations
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&RequestKey::from_worker(&request_id, &workflow_id));
        })
        .map_err(Into::into)
}

#[cfg(target_os = "macos")]
fn watch_loop_kqueue<W: Write>(
    db_path: &Path,
    writer: &Arc<StdioRpcWriter<W>>,
    request_id: &str,
    workflow_id: &str,
    entry: &Arc<CancellationEntry>,
    sequence: &mut u64,
    last: &mut StoreSnapshot,
) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let kq = unsafe { libc::kqueue() };
    if kq < 0 {
        watch_loop_fallback(
            db_path,
            writer,
            request_id,
            workflow_id,
            entry,
            sequence,
            last,
        );
        return;
    }

    let mut pipe_fds = [0_i32; 2];
    let has_pipe = unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } == 0;
    if has_pipe {
        unsafe {
            let flags = libc::fcntl(pipe_fds[0], libc::F_GETFL);
            libc::fcntl(pipe_fds[0], libc::F_SETFL, flags | libc::O_NONBLOCK);
            let wflags = libc::fcntl(pipe_fds[1], libc::F_GETFL);
            libc::fcntl(pipe_fds[1], libc::F_SETFL, wflags | libc::O_NONBLOCK);
        }
        let fds = WAKE_FDS.get_or_init(|| Mutex::new(Vec::new()));
        fds.lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(pipe_fds[1]);
        let ev = libc::kevent {
            ident: pipe_fds[0] as usize,
            filter: libc::EVFILT_READ,
            flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR,
            fflags: 0,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        unsafe {
            libc::kevent(kq, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null());
        }
    }

    let open_evtonly = |path: &Path| -> Option<i32> {
        let c = CString::new(path.as_os_str().as_bytes()).ok()?;
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_EVTONLY) };
        (fd >= 0).then_some(fd)
    };

    let register_vnode = |kq: i32, fd: i32| {
        let ev = libc::kevent {
            ident: fd as usize,
            filter: libc::EVFILT_VNODE,
            flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR,
            fflags: libc::NOTE_WRITE
                | libc::NOTE_EXTEND
                | libc::NOTE_ATTRIB
                | libc::NOTE_RENAME
                | libc::NOTE_DELETE
                | libc::NOTE_REVOKE,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        unsafe {
            libc::kevent(kq, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null());
        }
    };

    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let dir_path = db_path.parent().map(Path::to_path_buf);

    let mut dir_fd: Option<i32> = None;
    let mut db_fd: Option<i32> = None;
    let mut wal_fd: Option<i32> = None;
    let mut transcript_fds: BTreeMap<PathBuf, i32> = BTreeMap::new();

    let sync_transcript_fds = |paths: &[PathBuf], fds: &mut BTreeMap<PathBuf, i32>| {
        fds.retain(|path, fd| {
            if paths.contains(path) {
                true
            } else {
                unsafe { libc::close(*fd) };
                false
            }
        });
        for path in paths {
            if !fds.contains_key(path)
                && let Some(fd) = open_evtonly(path)
            {
                register_vnode(kq, fd);
                fds.insert(path.clone(), fd);
            }
        }
    };

    let refresh_fds =
        |dir_fd: &mut Option<i32>, db_fd: &mut Option<i32>, wal_fd: &mut Option<i32>| {
            if dir_fd.is_none()
                && let Some(ref d) = dir_path
                && let Some(fd) = open_evtonly(d)
            {
                register_vnode(kq, fd);
                *dir_fd = Some(fd);
            }
            if db_fd.is_none()
                && let Some(fd) = open_evtonly(db_path)
            {
                register_vnode(kq, fd);
                *db_fd = Some(fd);
            }
            if wal_fd.is_none()
                && let Some(fd) = open_evtonly(&wal_path)
            {
                register_vnode(kq, fd);
                *wal_fd = Some(fd);
            }
        };
    refresh_fds(&mut dir_fd, &mut db_fd, &mut wal_fd);
    sync_transcript_fds(&last.native_transcript_paths, &mut transcript_fds);

    let mut events = [libc::kevent {
        ident: 0,
        filter: 0,
        flags: 0,
        fflags: 0,
        data: 0,
        udata: std::ptr::null_mut(),
    }; 8];

    loop {
        if entry.flag.load(Ordering::Acquire) {
            let _ = write_stdio_rpc_success_shared(
                writer.stream(),
                request_id,
                workflow_id,
                json!({"cancelled": true}),
            );
            break;
        }
        // Sleep inside kernel kevent() with 0% CPU. 500ms timeout checks the
        // cancellation flag cleanly without busy-looping.
        let timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: 500_000_000,
        };
        let n = unsafe {
            libc::kevent(
                kq,
                std::ptr::null(),
                0,
                events.as_mut_ptr(),
                events.len() as i32,
                &timeout,
            )
        };
        if entry.flag.load(Ordering::Acquire) {
            let _ = write_stdio_rpc_success_shared(
                writer.stream(),
                request_id,
                workflow_id,
                json!({"cancelled": true}),
            );
            break;
        }
        if n > 0 {
            let mut reopen_wal = false;
            let mut reopen_db = false;
            for ev in &events[..(n as usize)] {
                if has_pipe && ev.ident == pipe_fds[0] as usize {
                    let mut drain = [0_u8; 64];
                    unsafe {
                        while libc::read(pipe_fds[0], drain.as_mut_ptr().cast(), drain.len()) > 0 {}
                    }
                }
                if ev.filter == libc::EVFILT_VNODE
                    && (ev.fflags & (libc::NOTE_DELETE | libc::NOTE_RENAME | libc::NOTE_REVOKE))
                        != 0
                {
                    if wal_fd == Some(ev.ident as i32) {
                        reopen_wal = true;
                    }
                    if db_fd == Some(ev.ident as i32) {
                        reopen_db = true;
                    }
                }
            }
            if reopen_wal && let Some(fd) = wal_fd.take() {
                unsafe { libc::close(fd) };
            }
            if reopen_db && let Some(fd) = db_fd.take() {
                unsafe { libc::close(fd) };
            }
            refresh_fds(&mut dir_fd, &mut db_fd, &mut wal_fd);

            if let Some(next) = read_store_snapshot(db_path) {
                sync_transcript_fds(&next.native_transcript_paths, &mut transcript_fds);
                let changed_ids = diff_snapshots(last, &next);
                if !changed_ids.is_empty() {
                    *sequence += 1;
                    let payload = build_change_payload(&next, &changed_ids);
                    *last = next;
                    if write_rpc_stream_event(
                        writer.stream(),
                        &typed_id_value(request_id, workflow_id),
                        "conversation.store_changed",
                        *sequence,
                        payload,
                    )
                    .is_err()
                    {
                        break;
                    }
                } else {
                    last.native_transcript_paths = next.native_transcript_paths;
                }
            }
        } else {
            // Re-attach WAL/DB fds lazily if the database was created after subscribe.
            refresh_fds(&mut dir_fd, &mut db_fd, &mut wal_fd);
        }
    }

    for (_, fd) in transcript_fds {
        unsafe { libc::close(fd) };
    }

    if let Some(fd) = wal_fd {
        unsafe { libc::close(fd) };
    }
    if let Some(fd) = db_fd {
        unsafe { libc::close(fd) };
    }
    if let Some(fd) = dir_fd {
        unsafe { libc::close(fd) };
    }
    if has_pipe {
        let fds = WAKE_FDS.get_or_init(|| Mutex::new(Vec::new()));
        fds.lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|&fd| fd != pipe_fds[1]);
        unsafe {
            libc::close(pipe_fds[0]);
            libc::close(pipe_fds[1]);
        }
    }
    unsafe { libc::close(kq) };
}

fn watch_loop_fallback<W: Write>(
    db_path: &Path,
    writer: &Arc<StdioRpcWriter<W>>,
    request_id: &str,
    workflow_id: &str,
    entry: &Arc<CancellationEntry>,
    sequence: &mut u64,
    last: &mut StoreSnapshot,
) {
    loop {
        {
            let guard = entry.notice.0.lock().unwrap_or_else(|p| p.into_inner());
            if !entry.flag.load(Ordering::Acquire) {
                let _ = entry
                    .notice
                    .1
                    .wait_timeout(guard, Duration::from_millis(500))
                    .unwrap_or_else(|p| p.into_inner());
            }
        }
        if entry.flag.load(Ordering::Acquire) {
            let _ = write_stdio_rpc_success_shared(
                writer.stream(),
                request_id,
                workflow_id,
                json!({"cancelled": true}),
            );
            break;
        }
        if let Some(next) = read_store_snapshot(db_path) {
            let changed_ids = diff_snapshots(last, &next);
            if !changed_ids.is_empty() {
                *sequence += 1;
                let payload = build_change_payload(&next, &changed_ids);
                *last = next;
                if write_rpc_stream_event(
                    writer.stream(),
                    &typed_id_value(request_id, workflow_id),
                    "conversation.store_changed",
                    *sequence,
                    payload,
                )
                .is_err()
                {
                    break;
                }
            }
        }
    }
}
