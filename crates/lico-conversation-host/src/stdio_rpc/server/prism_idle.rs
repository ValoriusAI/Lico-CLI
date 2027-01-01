//! One monotonic idle deadline per specialist. The waiting host remains
//! releasable even if a transport hangs before announcing its session id.
use super::{PortableDataDirOverrideGuard, PrismHost, RuntimeAdapterError};
use crate::domain::assistant_continuity::rotation;
use crate::domain::client_conversation::ActiveSubprocess;
use lico_agent_drivers::acp_session_transport::governance::bind_worker;
use lico_conversation::store::rotation::Usage;
use lico_foundation::platform::raw_execution::{
    RawExecutionDirection, RawExecutionObserver, RawExecutionScope,
};
use serde_json::{Value, json};

fn elapsed(raw: &str) -> Option<u64> {
    let (days, clock) = raw.split_once('-').unwrap_or(("0", raw));
    let mut seconds = 0u64;
    for field in clock.split(':') {
        seconds = seconds.checked_mul(60)?.checked_add(field.parse().ok()?)?;
    }
    days.parse::<u64>()
        .ok()?
        .checked_mul(86400)?
        .checked_add(seconds)
}

fn descendant(root: u32, ps: &str) -> Option<ActiveSubprocess> {
    let mut parents = std::collections::HashMap::new();
    let mut candidates = Vec::new();
    for line in ps.lines() {
        let mut fields = line.split_whitespace();
        let mut number = || fields.next()?.parse::<u32>().ok();
        let (Some(pid), Some(ppid)) = (number(), number()) else {
            continue;
        };
        parents.insert(pid, ppid);
        let Some(cpu_percent) = fields
            .next()
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v > 0.0)
        else {
            continue;
        };
        let Some(elapsed_secs) = fields.next().and_then(elapsed) else {
            continue;
        };
        let path = fields.collect::<Vec<_>>().join(" ");
        let Some(name) = path.rsplit('/').next() else {
            continue;
        };
        if matches!(
            name,
            "cargo"
                | "rustc"
                | "clippy-driver"
                | "cargo-nextest"
                | "vitest"
                | "flutter"
                | "dart"
                | "node"
                | "tsc"
                | "pytest"
                | "go"
        ) {
            candidates.push(ActiveSubprocess {
                pid,
                name: name.into(),
                cpu_percent,
                elapsed_secs,
            });
        }
    }
    candidates
        .into_iter()
        .filter(|p| {
            let mut cursor = p.pid;
            for _ in 0..parents.len() {
                let Some(parent) = parents.get(&cursor) else {
                    break;
                };
                if *parent == root {
                    return true;
                }
                if *parent == 0 || *parent == cursor {
                    break;
                }
                cursor = *parent;
            }
            false
        })
        .max_by(|a, b| a.cpu_percent.total_cmp(&b.cpu_percent))
}

fn snapshot() -> Option<ActiveSubprocess> {
    if !cfg!(unix) {
        return None;
    }
    match std::process::Command::new("ps")
        .args(["-ax", "-o", "pid=,ppid=,pcpu=,etime=,comm="])
        .env("LC_ALL", "C")
        .output()
    {
        Ok(out) if out.status.success() => {
            descendant(std::process::id(), &String::from_utf8_lossy(&out.stdout))
        }
        _ => {
            log::debug!("Prism process activity unavailable");
            None
        }
    }
}
use std::{
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

type Response = Result<Value, RuntimeAdapterError>;

#[derive(Clone)]
struct Activity(Arc<Mutex<Instant>>);
impl Activity {
    fn touch(&self) {
        *self.0.lock().unwrap_or_else(|p| p.into_inner()) = Instant::now()
    }
    fn remaining(&self, window: Duration) -> Duration {
        window.saturating_sub(self.0.lock().unwrap_or_else(|p| p.into_inner()).elapsed())
    }
    fn wait(
        &self,
        window: Duration,
        rx: mpsc::Receiver<Response>,
        interval: Duration,
        mut probe: impl FnMut() -> bool,
    ) -> Result<Response, mpsc::RecvTimeoutError> {
        let mut next_probe = Instant::now() + self.remaining(interval);
        loop {
            let until_probe = next_probe.saturating_duration_since(Instant::now());
            match rx.recv_timeout(self.remaining(window).min(until_probe)) {
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if Instant::now() >= next_probe {
                        if self.remaining(interval).is_zero() && probe() {
                            self.touch();
                        }
                        next_probe = Instant::now() + interval;
                    }
                    if self.remaining(window).is_zero() {
                        return Err(mpsc::RecvTimeoutError::Timeout);
                    }
                }
                result => return result,
            }
        }
    }
}

pub(super) fn send(host: &PrismHost, params: &Value) -> Response {
    let run = params["prismRunId"].as_str().unwrap_or_default().to_owned();
    let room = params["conversationId"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let agent = params["agentId"].as_str().unwrap_or_default().to_owned();
    let model = params["model"].as_str().map(str::to_owned);
    let window = Duration::from_millis(
        params["idleTimeoutMs"]
            .as_u64()
            .filter(|ms| *ms > 0)
            .unwrap_or(900_000),
    );
    let mut request = params.clone();
    // Driver deadlines are absolute. Only the host may expire an idle run.
    request["timeoutUnbounded"] = json!(true);
    request["streamEvents"] = json!(true);
    let activity = Activity(Arc::new(Mutex::new(Instant::now())));
    let pulse = activity.clone();
    let hub = host.hub.clone();
    let run_id = run.clone();
    let root = host.root.clone();
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("prism-native".into())
        .spawn(bind_worker(move || {
            let _home = PortableDataDirOverrideGuard::set(Some(root.clone()));
            let usage = Arc::new(Mutex::new(Usage::default()));
            let raw_usage = usage.clone();
            let raw_pulse = pulse.clone();
            let observer = RawExecutionObserver::new(move |_, direction, text| {
                if direction == RawExecutionDirection::Received {
                    raw_pulse.touch();
                    rotation::observe_raw(
                        &mut raw_usage.lock().unwrap_or_else(|p| p.into_inner()),
                        text,
                    );
                }
                Ok(())
            });
            let _raw = RawExecutionScope::enter(Some(observer.clone()));
            let tools = Arc::new(Mutex::new(Vec::new()));
            let observed = tools.clone();
            let frames = usage.clone();
            crate::platform::install_stream_sink(Box::new(move |frame| {
                pulse.touch();
                if frame["event"] == "agent.tool.call"
                    && let Some(tool) = frame["payload"]["toolName"]
                        .as_str()
                        .or_else(|| frame["payload"]["tool"].as_str())
                {
                    observed
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push(tool.chars().take(100).collect::<String>());
                }
                rotation::observe(
                    &mut frames.lock().unwrap_or_else(|p| p.into_inner()),
                    &frame,
                );
                if let Some((sid, tid)) =
                    hub.record_stream_frame(&room, &run_id, &agent, model.as_deref(), &frame)
                    && lico_conversation::ConversationStore::open(&root)
                        .and_then(|store| {
                            store.update_prism_run_native_identity(
                                &run_id,
                                sid.as_deref(),
                                tid.as_deref(),
                            )
                        })
                        .is_err()
                {
                    log::warn!("Prism session identity update failed")
                }
            }));
            let _guard = crate::platform::StreamSinkGuard;
            let mut result = crate::send_agent_turn(&request);
            observer.close();
            if let Ok(reply) = &mut result
                && reply.is_object()
            {
                reply["prismTools"] = json!(*tools.lock().unwrap_or_else(|p| p.into_inner()));
                let captured = usage.lock().unwrap_or_else(|p| p.into_inner());
                reply["continuityUsage"] =
                    json!({"totalTokens":captured.tokens,"modifiedFiles":captured.modified_files});
            }
            if tx.send(result).is_err() {
                log::debug!("discarded late Prism response")
            }
        }))
        .map_err(|_| RuntimeAdapterError::ConversationDispatchFailed)?;
    let result = activity.wait(window, rx, Duration::from_secs(10), || {
        let live = snapshot();
        let active = live.is_some();
        host.hub.subprocess(&run, live);
        active
    });
    host.hub.subprocess(&run, None);
    match result {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(RuntimeAdapterError::ConversationDispatchFailed)
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            let (_, sid, tid, agent) = host.hub.mark_cancel_requested(&run);
            if let (Some(sid), Some(agent)) = (sid, agent)
                && crate::cancel_agent_turn(
                    &json!({"agent":agent,"agentId":agent,"sessionId":sid,"turnId":tid}),
                )
                .is_err()
            {
                log::warn!("Prism idle cancellation was not acknowledged")
            }
            Ok(
                json!({"ok":false,"turnStatus":"timeout","idleMs":window.as_millis(),"error":{"code":"prism_idle_timeout","stage":"room/summon/idle"}}),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compiler_descendant_refreshes_the_watchdog() {
        let ps = "21 10 0.0 00:15 /bin/sh\n22 21 1.0 00:10 cargo\n23 22 82.5 1-01:02:03 /bin/rustc\n24 999 99 00:04 node";
        let worker = descendant(10, ps).unwrap();
        assert_eq!(worker.pid, 23);
        assert_eq!(worker.elapsed_secs, 90123);
        assert!(descendant(1, ps).is_none());
        let activity = Activity(Arc::new(Mutex::new(
            Instant::now() - Duration::from_secs(20),
        )));
        let (tx, rx) = mpsc::channel();
        let result = activity.wait(Duration::from_secs(15), rx, Duration::from_secs(10), || {
            tx.send(Ok(json!(true))).unwrap();
            descendant(10, ps).is_some()
        });
        assert_eq!(result.unwrap().unwrap(), true);
        assert!(!activity.remaining(Duration::from_secs(10)).is_zero());
    }

    #[test]
    fn activity_restarts_the_full_window() {
        let window = Duration::from_millis(900_000);
        let activity = Activity(Arc::new(Mutex::new(Instant::now() - window)));
        let (_sender, receiver) = mpsc::channel();
        assert!(matches!(
            activity.wait(window, receiver, Duration::from_secs(10), || false),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        activity.touch();
        assert!(activity.remaining(window) > Duration::from_secs(899));
    }
}
