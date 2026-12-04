//! Background supervisor tasks (1 Hz storage reserve & idle camera reconnect, 250ms active
//! failure & capture timer polling, network SSE status bridge, LED/voice cue tracker) and
//! graceful daemon shutdown with clean `mount.clean` catalog marker persistence.

use super::BoundDaemon;
use super::gateway_backend::{controller_status_to_openapi, degraded_network_status_with_scheme};
use miro_ego_api::{EventReplayBuffer, GatewayBackend};
use miro_ego_hw::{IndicatorController, IndicatorState, VoiceCue, VoiceFeedback};
use miro_ego_storage::{
    CaptureEvent, CaptureEventType, CapturePhase, CaptureStopRequest, ReserveEnforcementOutcome,
};
use serde_json::{Value, json};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct SupervisorStopSignal {
    stopped: Mutex<bool>,
    cvar: Condvar,
}

impl SupervisorStopSignal {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            stopped: Mutex::new(false),
            cvar: Condvar::new(),
        })
    }

    fn trigger(&self) {
        if let Ok(mut guard) = self.stopped.lock() {
            *guard = true;
            self.cvar.notify_all();
        }
    }

    fn is_stopped(&self) -> bool {
        self.stopped.lock().map(|g| *g).unwrap_or(true)
    }

    fn wait_timeout(&self, dur: Duration) -> bool {
        let Ok(guard) = self.stopped.lock() else {
            return true;
        };
        if *guard {
            return true;
        }
        match self
            .cvar
            .wait_timeout_while(guard, dur, |stopped| !*stopped)
        {
            Ok((guard, _)) => *guard,
            Err(_) => true,
        }
    }
}

const DEFAULT_NETWORK_IDLE_POLL_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_NETWORK_ACTIVE_POLL_INTERVAL: Duration = Duration::from_millis(250);
const DEFAULT_NETWORK_RECORDING_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Select Task 4 network poll interval based on transaction activity and capture phase:
/// - `250 ms` while a network mutation transaction is active (responsive SSE updates),
/// - `5 s` during `Recording` / `Paused` (network mutations are prohibited; minimizes background wakeups),
/// - `1 s` while idle or transitioning (validated in `<1 ms` with zero `nmcli` forks via the
///   network controller's Linux kernel fingerprint cache when links are steady).
fn network_poll_interval(tx_active: bool, phase: Option<CapturePhase>) -> Duration {
    if tx_active {
        DEFAULT_NETWORK_ACTIVE_POLL_INTERVAL
    } else if matches!(phase, Some(CapturePhase::Recording | CapturePhase::Paused)) {
        DEFAULT_NETWORK_RECORDING_POLL_INTERVAL
    } else {
        DEFAULT_NETWORK_IDLE_POLL_INTERVAL
    }
}

/// Serve a [`BoundDaemon`] together with its background supervisor tasks until `shutdown` fires,
/// then gracefully drain HTTP connections, seal any active capture, flush audit logs, mark the
/// session catalog clean (`mount.clean`), and restore LED/voice hardware.
pub async fn run_bound_daemon_with_shutdown<F>(
    daemon: BoundDaemon,
    shutdown: F,
) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let BoundDaemon {
        server,
        backend,
        reserve_poll_interval,
        timer_poll_interval,
    } = daemon;

    if let Some(led) = backend.indicator().cloned() {
        let _ = tokio::task::spawn_blocking(move || {
            let _ = led.set_state(IndicatorState::Ready);
        })
        .await;
    }
    if backend.voice_controller().is_some() {
        let boot_backend = Arc::clone(&backend);
        let _ = tokio::task::spawn_blocking(move || {
            if boot_backend.is_device_clock_ready() {
                boot_backend.announce_device_ready_once();
            }
        })
        .await;
    }

    let bg_stop = Arc::new(AtomicBool::new(false));
    let supervisor_stop = SupervisorStopSignal::new();

    // Task 1: Capture event bridge -> SSE replay buffer + LED + voice feedback + capture-active watch (`API-09`).
    let event_sub = backend.coordinator().subscribe_events();
    let event_buf = backend.capture_event_buffer();
    let event_stop = Arc::clone(&bg_stop);
    let event_led = backend.indicator().cloned();
    let event_voice = backend.voice_controller().cloned();
    let event_backend = Arc::clone(&backend);
    let event_thread = thread::Builder::new()
        .name("miro-ego-event-bridge".to_owned())
        .spawn(move || {
            let mut tracker = EventFeedbackTracker::default();
            while !event_stop.load(Ordering::Acquire) {
                match event_sub.recv_timeout(Duration::from_millis(200)) {
                    Ok(ev) => {
                        let led_ref = event_led.as_deref().map(|l| l as &dyn IndicatorController);
                        let voice_ref = event_voice.as_deref().map(|v| v as &dyn VoiceFeedback);
                        forward_capture_event(&mut tracker, &ev, &event_buf, led_ref, voice_ref);
                        event_backend.set_capture_active(tracker.is_capture_active());
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        })
        .ok();

    // Task 2: 1 Hz storage reserve enforcement, audit expiry & RAM fallback flush, and idle
    // camera reconnect — isolated onto a dedicated OS thread so HTTP `spawn_blocking` bursts can
    // never starve safety-critical reserve enforcement (`API-01`).
    let reserve_coord = Arc::clone(backend.coordinator());
    let reserve_backend = Arc::clone(&backend);
    let reserve_native_cam = backend.native_capture().cloned();
    let reserve_voice = backend.voice_controller().cloned();
    let reserve_stop = Arc::clone(&supervisor_stop);
    let reserve_interval = reserve_poll_interval.max(Duration::from_millis(50));
    let reserve_thread = thread::Builder::new()
        .name("miro-ego-reserve-supervisor".to_owned())
        .spawn(move || {
            while !reserve_stop.is_stopped() {
                // R2-API-01: Always enforce safety-critical storage reserve FIRST and keep
                // periodic audit maintenance strictly non-blocking so slow exFAT audit I/O or
                // unauth traffic can never delay 1 Hz reserve enforcement.
                if let Ok(ReserveEnforcementOutcome::StoppedForReserve { .. }) =
                    reserve_coord.enforce_storage_reserve()
                    && let Some(ref voice) = reserve_voice
                {
                    let _ = voice.play_cue(VoiceCue::StorageLow);
                }
                if !reserve_backend.has_announced_device_ready()
                    && reserve_backend.is_device_clock_ready()
                {
                    reserve_backend.announce_device_ready_once();
                }
                if let Some(ref native) = reserve_native_cam
                    && matches!(reserve_coord.phase(), Ok(CapturePhase::Idle))
                    && !native.is_preview_worker_running()
                {
                    let _ = native.try_connect_camera();
                }
                reserve_backend.tick_periodic_audit_flush_nonblocking();
                if reserve_stop.wait_timeout(reserve_interval) {
                    break;
                }
            }
        })
        .ok();

    // Task 3: Active failure supervisor & capture timer expiration monitor — isolated onto a
    // dedicated OS thread (`API-01`), gated on `Recording | Paused`, and eliminating the duplicate
    // `poll_active_failure()` call (`API-16`, since `poll_capture_timer()` invokes it first).
    let timer_coord = Arc::clone(backend.coordinator());
    let timer_stop = Arc::clone(&supervisor_stop);
    let timer_interval = timer_poll_interval.max(Duration::from_millis(50));
    let timer_thread = thread::Builder::new()
        .name("miro-ego-timer-supervisor".to_owned())
        .spawn(move || {
            while !timer_stop.is_stopped() {
                if matches!(
                    timer_coord.phase(),
                    Ok(CapturePhase::Recording | CapturePhase::Paused)
                ) {
                    let _ = timer_coord.poll_capture_timer();
                }
                if timer_stop.wait_timeout(timer_interval) {
                    break;
                }
            }
        })
        .ok();

    // Task 4: Background network status poller feeding live `/api/v1/network/events` SSE
    // subscribers, warming `ProductionGatewayBackend`'s short-TTL network status cache (`API-13`),
    // refreshing cached controller health, and refreshing `NativeCaptureBackend`'s non-blocking
    // network observation cache — isolated onto a dedicated OS thread (`API-01`).
    let net_native_cam = backend.native_capture().cloned();
    let net_thread = backend.network_probe_client().and_then(|probe_client| {
        let net_buf = backend.network_event_buffer();
        let net_backend = Arc::clone(&backend);
        let net_coord = Arc::clone(backend.coordinator());
        let net_stop = Arc::clone(&supervisor_stop);
        let dev_id = backend.config.device_config.device.device_id.clone();
        let listen_port = backend.config.device_config.listen.port;
        let mdns_scheme = backend.config.mdns_scheme();
        thread::Builder::new()
            .name("miro-ego-net-supervisor".to_owned())
            .spawn(move || {
                let mut next_delay = Duration::from_millis(10);
                let mut had_live_status = false;
                loop {
                    if net_stop.wait_timeout(next_delay) {
                        break;
                    }
                    match probe_client.status() {
                        Ok(st) => {
                            had_live_status = true;
                            net_backend.set_network_controller_healthy(true);
                            if let Some(ref native) = net_native_cam {
                                native.refresh_cached_network_status(Some(&st));
                            }
                            let tx_active = st.transaction.current.is_some();
                            let val = controller_status_to_openapi(
                                &st,
                                &dev_id,
                                listen_port,
                                mdns_scheme,
                            );
                            next_delay = network_poll_interval(tx_active, net_coord.phase().ok());
                            net_backend.update_cached_network_status_with_ttl(
                                val.clone(),
                                next_delay + Duration::from_millis(500),
                            );
                            let _ = net_buf.observe(val);
                        }
                        Err(_) => {
                            net_backend.set_network_controller_healthy(false);
                            net_backend.invalidate_cached_network_status();
                            if let Some(ref native) = net_native_cam {
                                native.refresh_cached_network_status(None);
                            }
                            next_delay = network_poll_interval(false, net_coord.phase().ok());
                            if had_live_status {
                                had_live_status = false;
                                let val = degraded_network_status_with_scheme(
                                    &dev_id,
                                    listen_port,
                                    mdns_scheme,
                                    "controller_unavailable",
                                );
                                net_backend.update_cached_network_status_with_ttl(
                                    val.clone(),
                                    next_delay + Duration::from_millis(500),
                                );
                                let _ = net_buf.observe(val);
                            }
                        }
                    }
                }
            })
            .ok()
    });

    // Retain handle to GatewayState so shutdown can drain all tracked detached gateway tasks
    // before closing coordinator and deciding whether to persist `mount.clean` (`API-03`).
    let gateway_state = server.state();

    // Run HTTP/HTTPS gateway until shutdown signal resolves.
    let serve_result = server.serve_with_graceful_shutdown(shutdown).await;

    // Graceful shutdown sequence:
    // 1. Stop periodic supervisor threads first so they do not race with final capture stop/seal.
    supervisor_stop.trigger();
    backend.signal_shutdown();
    let _ = tokio::task::spawn_blocking(move || {
        if let Some(h) = reserve_thread {
            let _ = h.join();
        }
        if let Some(h) = timer_thread {
            let _ = h.join();
        }
        if let Some(h) = net_thread {
            let _ = h.join();
        }
    })
    .await;

    // 1b. Drain all tracked detached gateway & backend tasks (in-flight mutations, session
    //     deletes, file-streaming download readers, offline firmware lease watchers, and
    //     single-flight refresh tasks) BEFORE coordinator teardown and `mark_mount_clean()` (`API-03`).
    let gateway_drained = gateway_state
        .drain_background_tasks(Duration::from_secs(15))
        .await;
    let backend_drained = backend
        .drain_background_tasks(Duration::from_secs(10))
        .await;
    let tasks_drained = gateway_drained && backend_drained;
    drop(gateway_state);

    // 2. Cleanly settle `Starting`/`Recording`/`Stopping`, seal any active capture, close coordinator,
    //    flush coalesced + RAM-fallback audit events on the dedicated audit writer thread, and write
    //    `mount.clean` ONLY when detached tasks drained AND `coordinator.close()` succeeded (`API-03`).
    let shutdown_coord = Arc::clone(backend.coordinator());
    let shutdown_catalog = Arc::clone(backend.catalog());
    let shutdown_volume = Arc::clone(backend.volume());
    let shutdown_backend = Arc::clone(&backend);
    let _ = tokio::task::spawn_blocking(move || {
        let start_wait_deadline = Instant::now() + Duration::from_secs(5);
        while matches!(shutdown_coord.phase(), Ok(CapturePhase::Starting))
            && Instant::now() < start_wait_deadline
        {
            thread::sleep(Duration::from_millis(20));
        }
        let _ = shutdown_coord.poll_active_failure();
        if matches!(
            shutdown_coord.phase(),
            Ok(CapturePhase::Recording | CapturePhase::Paused)
        ) {
            let _ = shutdown_coord.stop_capture(CaptureStopRequest::user(), None);
        }
        let stop_wait_deadline = Instant::now() + Duration::from_secs(30);
        while matches!(shutdown_coord.phase(), Ok(CapturePhase::Stopping))
            && Instant::now() < stop_wait_deadline
        {
            thread::sleep(Duration::from_millis(20));
        }
        let close_ok = shutdown_coord.close().is_ok();
        if let Some(native) = shutdown_backend.native_capture() {
            native.shutdown();
        }
        shutdown_backend.shutdown_audit_writer();
        if should_mark_mount_clean(
            tasks_drained,
            close_ok,
            shutdown_volume.is_volume_released(),
            shutdown_volume.is_mounted_and_writable(),
        ) {
            shutdown_catalog.mark_mount_clean();
        }
    })
    .await;

    // 3. Stop event bridge after terminal coordinator state/safe-swap events have been drained.
    bg_stop.store(true, Ordering::Release);
    if let Some(handle) = event_thread {
        let _ = tokio::task::spawn_blocking(move || {
            let _ = handle.join();
        })
        .await;
    }

    // 4. Restore LED state & close background voice queue on exit.
    let shutdown_led = backend.indicator().cloned();
    let shutdown_voice = backend.voice_controller().cloned();
    if shutdown_led.is_some() || shutdown_voice.is_some() {
        let _ = tokio::task::spawn_blocking(move || {
            if let Some(led) = shutdown_led {
                let _ = led.restore();
            }
            if let Some(voice) = shutdown_voice {
                voice.close();
            }
        })
        .await;
    }

    serve_result.map_err(|err| format!("gateway server exited with error: {err}"))
}

/// Stateful LED & voice cue transition tracker for `miro-ego-event-bridge`.
#[derive(Debug, Default)]
pub struct EventFeedbackTracker {
    capture_active: bool,
    verifying_active: bool,
    suppress_next_idle_saved_cue: bool,
    pending_failure_cue: Option<VoiceCue>,
    blocked_latched: bool,
    error_latched_session: Option<String>,
}

fn diagnostic_failure_stage(ev: &CaptureEvent) -> Option<&str> {
    ev.data
        .get("diagnostic")
        .and_then(|d| d.get("details"))
        .and_then(|d| d.get("failure_stage"))
        .and_then(Value::as_str)
}

impl EventFeedbackTracker {
    pub fn is_capture_active(&self) -> bool {
        self.capture_active
    }

    pub fn observe(
        &mut self,
        ev: &CaptureEvent,
        led: Option<&dyn IndicatorController>,
        voice: Option<&dyn VoiceFeedback>,
    ) {
        match ev.event_type {
            CaptureEventType::State => {
                let Some(state_str) = ev.data.get("state").and_then(Value::as_str) else {
                    return;
                };
                match state_str {
                    "recording" => {
                        self.blocked_latched = false;
                        self.error_latched_session = None;
                        self.pending_failure_cue = None;
                        self.verifying_active = false;
                        self.suppress_next_idle_saved_cue = false;
                        if !self.capture_active {
                            self.capture_active = true;
                            if let Some(l) = led {
                                let _ = l.set_state(IndicatorState::Recording);
                            }
                            if let Some(v) = voice {
                                let _ = v.play_cue(VoiceCue::RecordingStarted);
                            }
                        }
                    }
                    "paused" => {
                        self.blocked_latched = false;
                        self.error_latched_session = None;
                        self.pending_failure_cue = None;
                        self.verifying_active = false;
                        if !self.capture_active {
                            self.capture_active = true;
                            if let Some(l) = led {
                                let _ = l.set_state(IndicatorState::Recording);
                            }
                        }
                    }
                    "finalizing" | "encoding" => {
                        self.capture_active = true;
                    }
                    "verifying" => {
                        self.capture_active = true;
                        self.verifying_active = true;
                    }
                    "failed" | "recoverable" | "abandoned" => {
                        let cue =
                            self.pending_failure_cue
                                .take()
                                .unwrap_or(if self.verifying_active {
                                    VoiceCue::SaveFailed
                                } else {
                                    VoiceCue::ErrorAlert
                                });
                        self.capture_active = false;
                        self.verifying_active = false;
                        self.suppress_next_idle_saved_cue = false;
                        let already_latched = ev.session_id.is_some()
                            && self.error_latched_session.as_deref() == ev.session_id.as_deref();
                        if !already_latched {
                            self.error_latched_session = ev.session_id.clone();
                            if let Some(l) = led {
                                let _ = l.set_state(IndicatorState::Error);
                            }
                            if let Some(v) = voice {
                                let _ = v.play_cue(cue);
                            }
                        }
                    }
                    "idle" => {
                        self.blocked_latched = false;
                        self.verifying_active = false;
                        self.pending_failure_cue = None;
                        if self.capture_active {
                            self.capture_active = false;
                            let suppress = std::mem::take(&mut self.suppress_next_idle_saved_cue);
                            if let Some(l) = led {
                                let _ = l.set_state(IndicatorState::Ready);
                            }
                            if !suppress && let Some(v) = voice {
                                let _ = v.play_cue(VoiceCue::RecordingStopped);
                            }
                        } else {
                            self.suppress_next_idle_saved_cue = false;
                        }
                    }
                    _ => {}
                }
            }
            CaptureEventType::Diagnostic => {
                let is_error = ev
                    .data
                    .get("diagnostic")
                    .and_then(|d| d.get("severity"))
                    .and_then(Value::as_str)
                    == Some("error");
                if is_error {
                    let stage = diagnostic_failure_stage(ev);
                    if self.capture_active {
                        self.pending_failure_cue = Some(match stage {
                            Some("save") => VoiceCue::SaveFailed,
                            Some("start") => VoiceCue::StartFailed,
                            _ if self.verifying_active => VoiceCue::SaveFailed,
                            _ => VoiceCue::ErrorAlert,
                        });
                    } else {
                        let already_latched = ev.session_id.is_some()
                            && self.error_latched_session.as_deref() == ev.session_id.as_deref();
                        if !already_latched {
                            self.error_latched_session = ev.session_id.clone();
                            if let Some(l) = led {
                                let _ = l.set_state(IndicatorState::Error);
                            }
                            let cue = match stage {
                                Some("save") => VoiceCue::SaveFailed,
                                Some("recording") => VoiceCue::ErrorAlert,
                                _ => VoiceCue::StartFailed,
                            };
                            if let Some(v) = voice {
                                let _ = v.play_cue(cue);
                            }
                        }
                    }
                }
            }
            CaptureEventType::SafeSwap => {
                if self.capture_active {
                    self.suppress_next_idle_saved_cue = true;
                }
            }
            CaptureEventType::Snapshot => {
                let Some(device_state) = ev.data.get("device_state").and_then(Value::as_str) else {
                    return;
                };
                match device_state {
                    "recording" => {
                        self.blocked_latched = false;
                        self.error_latched_session = None;
                        self.pending_failure_cue = None;
                        self.verifying_active = false;
                        self.suppress_next_idle_saved_cue = false;
                        if !self.capture_active {
                            self.capture_active = true;
                            if let Some(l) = led {
                                let _ = l.set_state(IndicatorState::Recording);
                            }
                            if let Some(v) = voice {
                                let _ = v.play_cue(VoiceCue::RecordingStarted);
                            }
                        }
                    }
                    "paused" => {
                        self.blocked_latched = false;
                        self.error_latched_session = None;
                        self.pending_failure_cue = None;
                        self.verifying_active = false;
                        if !self.capture_active {
                            self.capture_active = true;
                            if let Some(l) = led {
                                let _ = l.set_state(IndicatorState::Recording);
                            }
                        }
                    }
                    "finalizing" | "encoding" => {
                        self.blocked_latched = false;
                        self.capture_active = true;
                    }
                    "verifying" => {
                        self.blocked_latched = false;
                        self.capture_active = true;
                        self.verifying_active = true;
                    }
                    "idle" => {
                        self.blocked_latched = false;
                        self.verifying_active = false;
                        self.pending_failure_cue = None;
                        if self.capture_active {
                            self.capture_active = false;
                            let suppress = std::mem::take(&mut self.suppress_next_idle_saved_cue);
                            if let Some(l) = led {
                                let _ = l.set_state(IndicatorState::Ready);
                            }
                            if !suppress && let Some(v) = voice {
                                let _ = v.play_cue(VoiceCue::RecordingStopped);
                            }
                        } else {
                            self.suppress_next_idle_saved_cue = false;
                        }
                    }
                    "blocked" => {
                        let cue =
                            self.pending_failure_cue
                                .take()
                                .unwrap_or(if self.verifying_active {
                                    VoiceCue::SaveFailed
                                } else {
                                    VoiceCue::ErrorAlert
                                });
                        self.capture_active = false;
                        self.verifying_active = false;
                        self.suppress_next_idle_saved_cue = false;
                        if let Some(l) = led {
                            let _ = l.set_state(IndicatorState::Error);
                        }
                        if !self.blocked_latched && self.error_latched_session.is_none() {
                            self.blocked_latched = true;
                            if let Some(v) = voice {
                                let _ = v.play_cue(cue);
                            }
                        } else {
                            self.blocked_latched = true;
                        }
                    }
                    _ => {}
                }
            }
            CaptureEventType::Progress => {}
        }
    }
}

fn forward_capture_event(
    tracker: &mut EventFeedbackTracker,
    ev: &CaptureEvent,
    event_buf: &EventReplayBuffer,
    led: Option<&dyn IndicatorController>,
    voice: Option<&dyn VoiceFeedback>,
) {
    let ev_type = match ev.event_type {
        CaptureEventType::Snapshot => "snapshot",
        CaptureEventType::State => "state",
        CaptureEventType::Progress => "progress",
        CaptureEventType::Diagnostic => "diagnostic",
        CaptureEventType::SafeSwap => "safe_swap",
    };
    let payload = json!({
        "authority_epoch": ev.authority_epoch,
        "source_revision": ev.source_revision,
        "type": ev_type,
        "occurred_at": ev.occurred_at,
        "session_id": ev.session_id,
        "data": ev.data,
    });
    let _ = event_buf.publish(payload);
    tracker.observe(ev, led, voice);
}

/// Wait for `SIGINT` or `SIGTERM` on Unix systems.
pub async fn wait_for_termination_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let sigterm = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        _ = ctrl_c => {}
        _ = sigterm => {}
    }
}

/// Gate `mark_mount_clean()` strictly on complete background-task drain AND `coordinator.close().is_ok()`
/// while `/data` remains mounted and writable (`API-03`).
fn should_mark_mount_clean(
    tasks_drained: bool,
    close_ok: bool,
    volume_released: bool,
    mounted_writable: bool,
) -> bool {
    tasks_drained && close_ok && !volume_released && mounted_writable
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_poll_interval_adapts_to_tx_activity_and_capture_phase() {
        // Active network transaction always polls at 250 ms for responsive SSE updates.
        for phase in [
            None,
            Some(CapturePhase::Idle),
            Some(CapturePhase::Starting),
            Some(CapturePhase::Recording),
            Some(CapturePhase::Paused),
            Some(CapturePhase::Stopping),
        ] {
            assert_eq!(
                network_poll_interval(true, phase),
                Duration::from_millis(250),
                "tx_active=true must keep 250ms poll for phase={phase:?}"
            );
        }

        // Active Recording / Paused relaxes background polling to 5 s.
        assert_eq!(
            network_poll_interval(false, Some(CapturePhase::Recording)),
            Duration::from_secs(5)
        );
        assert_eq!(
            network_poll_interval(false, Some(CapturePhase::Paused)),
            Duration::from_secs(5)
        );

        // Idle & non-recording phases keep the 1 s poll cadence.
        for phase in [
            None,
            Some(CapturePhase::Idle),
            Some(CapturePhase::Starting),
            Some(CapturePhase::Stopping),
            Some(CapturePhase::Recovering),
            Some(CapturePhase::Deleting),
            Some(CapturePhase::Failed),
            Some(CapturePhase::Closing),
        ] {
            assert_eq!(
                network_poll_interval(false, phase),
                Duration::from_secs(1),
                "tx_active=false must use 1s poll for phase={phase:?}"
            );
        }
    }

    #[test]
    fn api03_and_api09_mount_clean_gate_and_capture_active_tracker() {
        // API-03: `mark_mount_clean()` requires BOTH full task drain AND `coordinator.close().is_ok()`.
        assert!(should_mark_mount_clean(true, true, false, true));
        assert!(!should_mark_mount_clean(false, true, false, true));
        assert!(!should_mark_mount_clean(true, false, false, true));
        assert!(!should_mark_mount_clean(true, true, true, true));
        assert!(!should_mark_mount_clean(true, true, false, false));

        // API-09: `EventFeedbackTracker::is_capture_active()` tracks capture-busy states.
        let mut tracker = EventFeedbackTracker::default();
        assert!(!tracker.is_capture_active());
        tracker.observe(
            &CaptureEvent {
                schema: "miro-ego.capture-event.v1".to_owned(),
                sse_delivery_id: "1".to_owned(),
                authority_epoch: "epoch-1".to_owned(),
                source_revision: 1,
                event_type: CaptureEventType::State,
                occurred_at: "2026-12-04T05:00:00Z".to_owned(),
                session_id: Some("sess-1".to_owned()),
                data: serde_json::json!({ "state": "recording" }),
            },
            None,
            None,
        );
        assert!(tracker.is_capture_active());
        tracker.observe(
            &CaptureEvent {
                schema: "miro-ego.capture-event.v1".to_owned(),
                sse_delivery_id: "1".to_owned(),
                authority_epoch: "epoch-1".to_owned(),
                source_revision: 2,
                event_type: CaptureEventType::State,
                occurred_at: "2026-12-04T05:00:05Z".to_owned(),
                session_id: Some("sess-1".to_owned()),
                data: serde_json::json!({ "state": "finalizing" }),
            },
            None,
            None,
        );
        assert!(tracker.is_capture_active());
        tracker.observe(
            &CaptureEvent {
                schema: "miro-ego.capture-event.v1".to_owned(),
                sse_delivery_id: "1".to_owned(),
                authority_epoch: "epoch-1".to_owned(),
                source_revision: 3,
                event_type: CaptureEventType::State,
                occurred_at: "2026-12-04T05:00:06Z".to_owned(),
                session_id: None,
                data: serde_json::json!({ "state": "idle" }),
            },
            None,
            None,
        );
        assert!(!tracker.is_capture_active());
    }
}
