//! One monotonic idle deadline per specialist. The waiting host remains
//! releasable even if a transport hangs before announcing its session id.
use super::{PortableDataDirOverrideGuard, PrismHost, RuntimeAdapterError};
use crate::domain::assistant_continuity::rotation;
use lico_agent_drivers::acp_session_transport::governance::bind_worker;
use lico_conversation::store::rotation::Usage;
use lico_foundation::platform::raw_execution::{
    RawExecutionDirection, RawExecutionObserver, RawExecutionScope,
};
use serde_json::{Value, json};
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
    ) -> Result<Response, mpsc::RecvTimeoutError> {
        loop {
            match rx.recv_timeout(self.remaining(window)) {
                Err(mpsc::RecvTimeoutError::Timeout) if !self.remaining(window).is_zero() => {
                    continue;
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
            let frames = usage.clone();
            crate::platform::install_stream_sink(Box::new(move |frame| {
                pulse.touch();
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
                let captured = usage.lock().unwrap_or_else(|p| p.into_inner());
                reply["continuityUsage"] =
                    json!({"totalTokens":captured.tokens,"modifiedFiles":captured.modified_files});
            }
            if tx.send(result).is_err() {
                log::debug!("discarded late Prism response")
            }
        }))
        .map_err(|_| RuntimeAdapterError::ConversationDispatchFailed)?;
    match activity.wait(window, rx) {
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
                json!({"ok":false,"turnStatus":"timeout","error":{"code":"prism_idle_timeout","stage":"room/summon/idle"}}),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn activity_restarts_the_full_window() {
        let window = Duration::from_millis(900_000);
        let activity = Activity(Arc::new(Mutex::new(Instant::now() - window)));
        let (_sender, receiver) = mpsc::channel();
        assert!(matches!(
            activity.wait(window, receiver),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        activity.touch();
        assert!(activity.remaining(window) > Duration::from_secs(899));
    }
}
