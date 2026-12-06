//! Core `CaptureCoordinator` state machine (`CapturePhase` transitions), `startCapture`,
//! camera focus, capture timer, status/readiness snapshots, and graceful `close()`.

use super::events::{CaptureEventBroadcaster, CaptureEventSubscription};
use super::receipts::{InFlightRegistration, InFlightTracker, ReceiptStore};
use super::types::{
    ActiveCaptureHandle, ActiveCaptureTimer, BackendStartRequest, CAMERA_FOCUS_SET_SCHEMA,
    CAPTURE_DIAGNOSTIC_EVENT_SCHEMA, CAPTURE_PAUSE_SCHEMA, CAPTURE_READINESS_SCHEMA,
    CAPTURE_RESUME_SCHEMA, CAPTURE_SNAPSHOT_EVENT_SCHEMA, CAPTURE_STATE_EVENT_SCHEMA,
    CAPTURE_STATUS_SCHEMA, CAPTURE_TIMER_SCHEMA, CAPTURE_TIMER_SET_SCHEMA,
    CLOCK_CALIBRATION_SCHEMA, CameraFocusSetRequest, CameraFocusStatus, CaptureBackend,
    CaptureBusyState, CaptureEventType, CaptureMode, CapturePhase, CaptureProgressSnapshot,
    CaptureReadiness, CaptureReadinessStorage, CaptureSnapshotEventData, CaptureSnapshotRecording,
    CaptureStartRequest, CaptureStatusSnapshot, CaptureTimerSetRequest, CaptureTimerSettings,
    CaptureTimerStatus, CapturedArtifact, ClockSyncProbe, CoordinatorConfig, IdempotentOutcome,
    MAX_CALIBRATION_FILE_BYTES, MAX_TIMER_DURATION_SECONDS, RECORDING_STATE_SCHEMA,
    RETAINED_UNSUCCESSFUL_SCHEMA, RecordingDiagnostic, RecordingState, RecordingStateProgress,
    RecordingStateStorage, RetainedUnsuccessfulSessionResource, SAFE_SWAP_RECEIPT_RESOURCE_SCHEMA,
    SafeSwapReceiptResource, StopReason, TakeRequest, VerificationCounter, map_start_volume_error,
    request_fingerprint, sanitize_diag_code, sanitize_diag_message, validate_idempotency_key,
    validate_start_request,
};
use crate::audit::AuditLogger;
use crate::catalog::BinarySessionCatalog;
use crate::recovery::quarantine_session_directory;
use crate::util::{VolumeHandleLease, now_rfc3339_utc, sha256_hex, sweep_stale_atomic_temps};
use crate::volume::{ExfatVolumeManager, ReserveStatus, VolumeAdmission};
use crate::{StorageError, StorageResult, VolumeManager};
use miro_ego_core::CoreError;
use miro_ego_core::config::{
    RecordingEncoding, RecordingFormatSettings, VideoLayout, load_recording_format_or_default,
    save_recording_format_atomic,
};
use miro_ego_core::ids::{is_valid_uuid_v7, new_uuid_v4, new_uuid_v7};
use miro_ego_core::locks::{FlockGuard, LockMode, acquire_maintenance_lock};
use miro_ego_core::sys::clock::monotonic_ns;
use miro_ego_core::sys::fs::{
    fsync_directory, is_exfat_or_msdos, open_create_exclusive, open_directory_safe,
    read_bounded_bytes, read_bounded_json, syncfs_directory, write_bytes_atomic,
};
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone)]
pub(super) struct SessionMetadata {
    pub session_id: String,
    pub take_id: String,
    pub take_sequence: u64,
    pub continuation_of: Option<String>,
    pub mode: CaptureMode,
    pub display_name: String,
    pub started_at: String,
    pub staging_dir: PathBuf,
    pub admission: VolumeAdmission,
    pub encoding: RecordingEncoding,
    pub diagnostics: Vec<RecordingDiagnostic>,
    pub extra_logs: Vec<CapturedArtifact>,
}

pub(super) struct ActiveSessionContext {
    pub session_id: String,
    pub take_id: String,
    pub take_sequence: u64,
    pub continuation_of: Option<String>,
    pub mode: CaptureMode,
    pub display_name: String,
    pub started_at: String,
    pub started_monotonic_ns: u64,
    pub staging_dir: PathBuf,
    pub admission: VolumeAdmission,
    pub encoding: RecordingEncoding,
    pub recording_stage: String,
    pub stop_reason: Option<StopReason>,
    pub last_progress: CaptureProgressSnapshot,
    pub verification_progress: Option<VerificationCounter>,
    pub diagnostics: Vec<RecordingDiagnostic>,
    pub extra_logs: Vec<CapturedArtifact>,
    pub timer_deadline_ns: Option<u64>,
    pub timer_duration_seconds: Option<u32>,
    pub paused_started_ns: Option<u64>,
    pub paused_accumulated_ns: u64,
    pub handle: Option<Box<dyn ActiveCaptureHandle>>,
    pub _maintenance_lock: Option<Arc<FlockGuard>>,
}

impl ActiveSessionContext {
    pub(super) fn effective_paused_ns(&self, now_ns: u64) -> u64 {
        self.paused_accumulated_ns.saturating_add(
            self.paused_started_ns
                .map(|started| now_ns.saturating_sub(started))
                .unwrap_or(0),
        )
    }

    pub(super) fn snapshot_progress(
        &self,
        mut progress: CaptureProgressSnapshot,
    ) -> CaptureProgressSnapshot {
        let now_ns = monotonic_ns().unwrap_or(self.started_monotonic_ns);
        let paused_secs = self.effective_paused_ns(now_ns.max(self.started_monotonic_ns)) as f64
            / 1_000_000_000.0;
        if progress.elapsed_seconds > 0.0 {
            progress.elapsed_seconds = (progress.elapsed_seconds - paused_secs).max(0.0);
        }
        progress
    }

    pub(super) fn metadata_snapshot(&self) -> SessionMetadata {
        SessionMetadata {
            session_id: self.session_id.clone(),
            take_id: self.take_id.clone(),
            take_sequence: self.take_sequence,
            continuation_of: self.continuation_of.clone(),
            mode: self.mode,
            display_name: self.display_name.clone(),
            started_at: self.started_at.clone(),
            staging_dir: self.staging_dir.clone(),
            admission: self.admission.clone(),
            encoding: self.encoding.clone(),
            diagnostics: self.diagnostics.clone(),
            extra_logs: self.extra_logs.clone(),
        }
    }
}

pub(super) struct CoordinatorState {
    pub phase: CapturePhase,
    pub phase_atomic: Arc<AtomicU8>,
    pub authority_epoch: String,
    pub source_revision: u64,
    pub admission: Option<VolumeAdmission>,
    pub active_volume_id: Option<String>,
    pub volume_released: bool,
    pub safe_swap_in_progress: bool,
    pub volume_admission_in_progress: bool,
    pub phase_c_deletions_in_flight: usize,
    pub closing_requested: bool,
    pub released_mount_signature: Option<(String, u64, String)>,
    pub saw_unmount_since_release: bool,
    pub last_failed_released_mount_identity: Option<String>,
    pub active: Option<ActiveSessionContext>,
    pub retained_unsuccessful: Option<CaptureSnapshotRecording>,
    pub timer_settings: CaptureTimerSettings,
    pub recording_format: RecordingFormatSettings,
    pub last_failure_reason: Option<String>,
    pub recovery_failure_streak: u32,
    pub next_recovery_retry_at: Option<Instant>,
}

impl CoordinatorState {
    pub(super) fn transition(&mut self, next: CapturePhase) -> StorageResult<()> {
        if !self.phase.can_transition_to(next) {
            return Err(StorageError::conflict(
                "invalid_state_transition",
                format!(
                    "cannot transition capture phase from {} to {}",
                    self.phase.as_str(),
                    next.as_str()
                ),
            ));
        }
        self.phase = next;
        self.phase_atomic.store(next.to_u8(), Ordering::Release);
        self.source_revision = self.source_revision.saturating_add(1);
        Ok(())
    }

    pub(super) fn bump_revision(&mut self) -> u64 {
        self.source_revision = self.source_revision.saturating_add(1);
        self.source_revision
    }

    pub(super) fn is_busy_for_ops(&self) -> bool {
        self.phase.is_busy()
            || self.safe_swap_in_progress
            || self.volume_admission_in_progress
            || self.closing_requested
    }

    pub(super) fn busy_error(&self, action: &str) -> StorageError {
        if self.phase == CapturePhase::Idle {
            if self.closing_requested {
                return StorageError::conflict(
                    "coordinator_closing",
                    format!("cannot {action} while coordinator is closing"),
                );
            }
            if self.safe_swap_in_progress {
                return StorageError::conflict(
                    "capture_busy",
                    format!("cannot {action} while safe swap is in progress"),
                );
            }
            if self.volume_admission_in_progress {
                return StorageError::conflict(
                    "capture_busy",
                    format!("cannot {action} while volume admission is in progress"),
                );
            }
            if self.phase_c_deletions_in_flight > 0 {
                return StorageError::conflict(
                    "capture_busy",
                    format!("cannot {action} while background deletion cleanup is in progress"),
                );
            }
        }
        let msg = format!(
            "cannot {action} while coordinator is in phase {}",
            self.phase.as_str()
        );
        match self.phase {
            CapturePhase::Starting | CapturePhase::Recording => {
                StorageError::capture_busy(CaptureBusyState::Recording, msg)
            }
            CapturePhase::Paused => StorageError::capture_busy(CaptureBusyState::Paused, msg),
            CapturePhase::Stopping => {
                let stage = self
                    .active
                    .as_ref()
                    .map(|ctx| CaptureBusyState::from_recording_stage(&ctx.recording_stage))
                    .unwrap_or(CaptureBusyState::Finalizing);
                StorageError::capture_busy(stage, msg)
            }
            _ => StorageError::conflict("capture_busy", msg),
        }
    }
}

pub(super) type SafeSwapReleaseHook = Arc<dyn Fn() + Send + Sync>;

/// Authoritative native Rust capture coordinator managing the capture FSM, volume reserve
/// enforcement, zero-reread sealing, catalog admission, batch deletion, and events.
pub struct CaptureCoordinator {
    pub(super) config: CoordinatorConfig,
    pub(super) volume: Arc<ExfatVolumeManager>,
    pub(super) catalog: Arc<BinarySessionCatalog>,
    pub(super) backend: Arc<dyn CaptureBackend>,
    pub(super) receipts: ReceiptStore,
    pub(super) inflight: InFlightTracker,
    pub(super) events: CaptureEventBroadcaster,
    pub(super) phase_atomic: Arc<AtomicU8>,
    pub(super) timer_write_lock: Mutex<()>,
    pub(super) format_write_lock: Mutex<()>,
    pub(super) audit_logger: Mutex<Option<Arc<AuditLogger>>>,
    pub(super) clock_probe: Mutex<Option<Arc<dyn ClockSyncProbe>>>,
    pub(super) release_hooks: Mutex<Vec<SafeSwapReleaseHook>>,
    pub(super) audio_requested_mode: Mutex<String>,
    pub(super) safe_swap_drain_timeout_ms: AtomicU64,
    pub(super) state: Mutex<CoordinatorState>,
    pub(super) phase_cv: Condvar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IdempotencyReplayPolicy {
    Allow { disk_allowed: bool },
    Skip,
}

impl CaptureCoordinator {
    pub fn new(
        config: CoordinatorConfig,
        volume: Arc<ExfatVolumeManager>,
        catalog: Arc<BinarySessionCatalog>,
        backend: Arc<dyn CaptureBackend>,
    ) -> Self {
        let timer_settings = config
            .timer_settings_path
            .as_deref()
            .and_then(|p| read_bounded_json::<CaptureTimerSettings>(p, 4096, 8).ok())
            .filter(|s| (1..=MAX_TIMER_DURATION_SECONDS).contains(&s.duration_seconds))
            .unwrap_or_default();
        let default_format = config.encoding.format_settings();
        let recording_format = config
            .recording_format_path
            .as_deref()
            .and_then(|p| load_recording_format_or_default(p, default_format).ok())
            .unwrap_or(default_format);

        volume.set_volume_released(false);
        let admission = volume.admit(None).ok();
        let volume_writable = admission.as_ref().is_some_and(|a| a.writable);
        let active_volume_id = admission.as_ref().map(|a| a.volume_id.clone());
        let receipts = ReceiptStore::open(
            volume.paths().clone(),
            volume_writable,
            active_volume_id.as_deref(),
        );
        let vol_for_receipts = Arc::clone(&volume);
        receipts.set_on_disk_error(Arc::new(move || {
            vol_for_receipts.invalidate_writable_cache();
        }));
        let vol_for_catalog = Arc::clone(&volume);
        catalog.set_on_disk_error(Arc::new(move || {
            vol_for_catalog.invalidate_writable_cache();
        }));

        // Invalidate stale safe-swap receipt if it does not match the current mount generation.
        if let Ok(Some(existing_receipt)) = receipts.get_safe_swap(volume_writable) {
            let matches_current = admission.as_ref().is_some_and(|a| {
                a.volume_id == existing_receipt.volume_id
                    && a.generation_id == existing_receipt.generation_id
            });
            if !matches_current {
                receipts.set_safe_swap(None, volume_writable);
            }
        }

        let phase_atomic = Arc::new(AtomicU8::new(CapturePhase::Idle.to_u8()));

        Self {
            config,
            volume,
            catalog,
            backend,
            receipts,
            inflight: InFlightTracker::new(),
            events: CaptureEventBroadcaster::new(),
            phase_atomic: Arc::clone(&phase_atomic),
            timer_write_lock: Mutex::new(()),
            format_write_lock: Mutex::new(()),
            audit_logger: Mutex::new(None),
            clock_probe: Mutex::new(None),
            release_hooks: Mutex::new(Vec::new()),
            audio_requested_mode: Mutex::new("device_default".to_owned()),
            safe_swap_drain_timeout_ms: AtomicU64::new(5_000),
            state: Mutex::new(CoordinatorState {
                phase: CapturePhase::Idle,
                phase_atomic,
                authority_epoch: new_uuid_v4(),
                source_revision: 0,
                admission,
                active_volume_id,
                volume_released: false,
                safe_swap_in_progress: false,
                volume_admission_in_progress: false,
                phase_c_deletions_in_flight: 0,
                closing_requested: false,
                released_mount_signature: None,
                saw_unmount_since_release: false,
                last_failed_released_mount_identity: None,
                active: None,
                retained_unsuccessful: None,
                timer_settings,
                recording_format,
                last_failure_reason: None,
                recovery_failure_streak: 0,
                next_recovery_retry_at: None,
            }),
            phase_cv: Condvar::new(),
        }
    }

    /// Register an [`AuditLogger`] whose active `/data/logs/audit` handle is flushed and closed
    /// automatically before emitting a `SafeSwapReceipt`.
    pub fn with_audit_logger(self, audit: Arc<AuditLogger>) -> Self {
        self.set_audit_logger(audit);
        self
    }

    pub fn set_audit_logger(&self, audit: Arc<AuditLogger>) {
        if let Ok(mut guard) = self.audit_logger.lock() {
            *guard = Some(audit);
        }
    }

    /// Register a [`ClockSyncProbe`] used to enforce boot-scoped clock synchronization
    /// (when `config.require_clock_sync == true`) and emit `logs/clock-calibration.json`.
    pub fn with_clock_probe(self, probe: Arc<dyn ClockSyncProbe>) -> Self {
        self.set_clock_probe(probe);
        self
    }

    pub fn set_clock_probe(&self, probe: Arc<dyn ClockSyncProbe>) {
        if let Ok(mut guard) = self.clock_probe.lock() {
            *guard = Some(probe);
        }
    }

    /// Register an additional zero-handle release callback invoked during `StopReason::SafeSwap`.
    pub fn with_safe_swap_release_hook(self, hook: SafeSwapReleaseHook) -> Self {
        self.set_safe_swap_release_hook(hook);
        self
    }

    pub fn set_safe_swap_release_hook(&self, hook: SafeSwapReleaseHook) {
        if let Ok(mut guard) = self.release_hooks.lock() {
            guard.push(hook);
        }
    }

    /// Override the maximum time `StopReason::SafeSwap` waits for in-flight `VolumeHandleLease`s
    /// to drain to `0` before failing closed with `503 volume_busy` (default `5s`).
    pub fn set_safe_swap_drain_timeout(&self, timeout: Duration) {
        let ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        self.safe_swap_drain_timeout_ms.store(ms, Ordering::Release);
    }

    /// Configure the default `audio_requested_mode` (`"device_default" | "disabled" | "enabled"`)
    /// persisted into staging `capture.json` for crash recovery provenance.
    pub fn with_audio_requested_mode(self, mode: impl Into<String>) -> Self {
        self.set_audio_requested_mode(mode);
        self
    }

    pub fn set_audio_requested_mode(&self, mode: impl Into<String>) {
        let candidate = mode.into();
        if matches!(
            candidate.as_str(),
            "device_default" | "disabled" | "enabled"
        ) && let Ok(mut guard) = self.audio_requested_mode.lock()
        {
            *guard = candidate;
        }
    }

    /// Shared open-handle counter for tracking active artifact/log file descriptors on `/data`.
    pub fn open_handle_counter(&self) -> Arc<AtomicUsize> {
        self.volume.handle_counter()
    }

    /// Current number of open file handles tracked on `/data` (including `AuditLogger` if open).
    pub fn open_handle_count(&self) -> usize {
        let audit_open = self
            .audit_logger
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|a| usize::from(a.has_open_file())))
            .unwrap_or(0);
        self.volume.open_handle_count().saturating_add(audit_open)
    }

    /// Acquire an RAII [`VolumeHandleLease`] on the recording volume.
    pub fn acquire_open_handle_lease(&self) -> VolumeHandleLease {
        self.volume.acquire_handle_lease()
    }

    /// Atomically acquire an RAII [`VolumeHandleLease`] only when the volume is not released.
    pub fn try_acquire_open_handle_lease(&self) -> Option<VolumeHandleLease> {
        self.volume.try_acquire_handle_lease()
    }

    pub(super) fn close_all_volume_handles_for_safe_swap(&self) {
        let close_audit = || {
            if let Ok(guard) = self.audit_logger.lock()
                && let Some(audit) = guard.as_ref()
            {
                audit.close_active_file();
            }
        };
        close_audit();
        let hooks = self
            .release_hooks
            .lock()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default();
        for hook in hooks {
            hook();
        }
        close_audit();
    }

    pub fn volume(&self) -> &Arc<ExfatVolumeManager> {
        &self.volume
    }

    pub fn catalog(&self) -> &Arc<BinarySessionCatalog> {
        &self.catalog
    }

    pub fn events(&self) -> &CaptureEventBroadcaster {
        &self.events
    }

    pub fn subscribe_events(&self) -> CaptureEventSubscription {
        self.events.subscribe()
    }

    /// Lock-free read of the current [`CapturePhase`] FSM state (`AtomicU8` mirror).
    pub fn phase(&self) -> StorageResult<CapturePhase> {
        Ok(CapturePhase::from_u8(
            self.phase_atomic.load(Ordering::Acquire),
        ))
    }

    /// Whether this coordinator enforces boot-scoped clock synchronization before capture start.
    pub fn requires_clock_sync(&self) -> bool {
        self.config.require_clock_sync
    }

    /// Return the current retained unsuccessful session ID (if any) for change detection.
    pub fn retained_unsuccessful_session_id(&self) -> Option<String> {
        let guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard
            .retained_unsuccessful
            .as_ref()
            .map(|rec| rec.recording_state.session_id.clone())
    }

    /// Return the typed [`CaptureBusyState`] if capture/finalization is currently active.
    pub fn current_busy_state(&self) -> StorageResult<Option<CaptureBusyState>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
        let state = match guard.phase {
            CapturePhase::Starting | CapturePhase::Recording => Some(CaptureBusyState::Recording),
            CapturePhase::Paused => Some(CaptureBusyState::Paused),
            CapturePhase::Stopping => Some(
                guard
                    .active
                    .as_ref()
                    .map(|ctx| CaptureBusyState::from_recording_stage(&ctx.recording_stage))
                    .unwrap_or(CaptureBusyState::Finalizing),
            ),
            _ => None,
        };
        Ok(state)
    }

    /// Wait until the coordinator exits any busy phase (`Starting`/`Recording`/`Stopping`/`Recovering`/`Deleting`).
    pub fn wait_until_not_busy(&self, timeout: Duration) -> StorageResult<CapturePhase> {
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
        while guard.is_busy_for_ops() {
            let now = Instant::now();
            if now >= deadline {
                return Ok(guard.phase);
            }
            let (next, _) = self
                .phase_cv
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            guard = next;
        }
        Ok(guard.phase)
    }

    pub(super) fn acquire_shared_maintenance_lock(&self) -> StorageResult<Option<Arc<FlockGuard>>> {
        let Some(run_dir) = &self.config.run_dir else {
            return Ok(None);
        };
        let deadline = Instant::now() + Duration::from_millis(150);
        loop {
            match acquire_maintenance_lock(run_dir, LockMode::Shared, true) {
                Ok(lock) => return Ok(Some(Arc::new(lock))),
                Err(CoreError::LockBusy { .. }) => {
                    if Instant::now() >= deadline {
                        return Err(StorageError::service_unavailable(
                            "maintenance_busy",
                            "maintenance operation holds exclusive lock; retry shortly",
                        ));
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(other) => return Err(StorageError::from(other)),
            }
        }
    }

    fn current_clock_probe(&self) -> Option<Arc<dyn ClockSyncProbe>> {
        self.clock_probe.lock().ok().and_then(|g| g.clone())
    }

    fn is_clock_synchronized(&self) -> bool {
        self.current_clock_probe()
            .is_some_and(|p| p.snapshot().source.is_synchronized())
    }

    /// Return current authority-bearing capture status snapshot (`miro-ego.capture-status.v1`).
    pub fn capture_status(&self) -> StorageResult<CaptureStatusSnapshot> {
        let runtime = self.backend.runtime_observation().to_openapi_runtime_json();
        let guard = self
            .state
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
        Ok(self.build_status_snapshot_locked(&guard, runtime))
    }

    /// Evaluate read-only capture admission readiness (`miro-ego.capture-readiness.v1`).
    pub fn capture_readiness(&self) -> StorageResult<CaptureReadiness> {
        let volume_released = self.volume.is_volume_released()
            || self
                .state
                .lock()
                .map(|g| g.volume_released)
                .unwrap_or(false);
        if volume_released {
            // Do NOT open `/data` while logically released for `SafeSwap` so readiness polls
            // cannot race with `umount /data` (`EBUSY`).
            let reserve = ReserveStatus {
                ok: false,
                code: "volume_released".to_owned(),
                message: "recording volume has been released for safe swap".to_owned(),
                recording: None,
                system: None,
                available_bytes: 0,
                required_bytes: self.volume.policy().minimum_available_bytes,
                available_inodes: 0,
                required_inodes: self.volume.policy().minimum_available_inodes,
                writable: false,
            };
            return self.capture_readiness_with_reserve(reserve);
        }
        let reserve = self.volume.check_reserve()?;
        self.capture_readiness_with_reserve(reserve)
    }

    /// Evaluate read-only capture admission readiness using a pre-computed [`ReserveStatus`],
    /// avoiding duplicate volume/system probes when the caller already inspected `/data`.
    pub fn capture_readiness_with_reserve(
        &self,
        reserve: ReserveStatus,
    ) -> StorageResult<CaptureReadiness> {
        let (phase, volume_released, busy_ops) = {
            let guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            (guard.phase, guard.volume_released, guard.is_busy_for_ops())
        };

        let camera_connected = self.backend.is_camera_connected();

        let (code, message) = if phase == CapturePhase::Recovering {
            (
                "recovery_pending".to_owned(),
                "recovering interrupted capture; please wait".to_owned(),
            )
        } else if phase == CapturePhase::Closing {
            (
                "capture_busy".to_owned(),
                "capture coordinator is closing".to_owned(),
            )
        } else if busy_ops {
            (
                "capture_busy".to_owned(),
                "capture or finalization is active".to_owned(),
            )
        } else if phase == CapturePhase::Failed {
            (
                "coordinator_failed".to_owned(),
                "capture coordinator requires recovery before starting".to_owned(),
            )
        } else if volume_released {
            (
                "volume_released".to_owned(),
                "recording volume has been released for safe swap".to_owned(),
            )
        } else if !reserve.ok {
            (reserve.code, reserve.message)
        } else if !camera_connected {
            (
                "hardware_unavailable".to_owned(),
                "configured camera is not connected".to_owned(),
            )
        } else if self.config.require_clock_sync && !self.is_clock_synchronized() {
            (
                "clock_unsynchronized".to_owned(),
                "device clock must be synchronized in this boot before starting capture".to_owned(),
            )
        } else {
            ("ready".to_owned(), "ready to start capture".to_owned())
        };

        Ok(CaptureReadiness {
            schema: CAPTURE_READINESS_SCHEMA.to_owned(),
            allowed: code == "ready",
            code,
            message,
            storage: CaptureReadinessStorage {
                recording: reserve.recording,
                system: reserve.system,
                backing: None,
            },
        })
    }

    /// Read current V4L2 camera focus status.
    pub fn get_camera_focus(&self) -> StorageResult<CameraFocusStatus> {
        if !self.backend.is_camera_connected() {
            return Err(StorageError::camera_not_connected(
                "configured camera is not connected",
            ));
        }
        self.backend.camera_focus()?.ok_or_else(|| {
            StorageError::unsupported(
                "camera_focus_unsupported",
                "camera does not expose focus_absolute control",
            )
        })
    }

    /// Idempotently update manual or automatic camera focus.
    pub fn set_camera_focus(
        &self,
        req: CameraFocusSetRequest,
        idempotency_key: Option<&str>,
    ) -> StorageResult<IdempotentOutcome<CameraFocusStatus>> {
        self.set_camera_focus_for_principal(req, idempotency_key, "")
    }

    /// Synchronize `ReceiptStore` volume binding before idempotency replay without adding an extra
    /// `probe_volume()` call in the steady-state same-volume path.
    ///
    /// - When the recording volume is released for `SafeSwap`, only `stop_capture`
    ///   (`allow_released_replay == true`) may replay cached RAM receipts (e.g. SafeSwap retry);
    ///   all other mutations skip Card-A RAM replay so they fail closed against the released state.
    /// - When the volume is not released and `/data/.miro-ego/volume.json` is unreadable (e.g.
    ///   unannounced card eject or swap to a fresh uninitialized card), clears Card-A's bound RAM
    ///   state and sets `disk_allowed = false` so orphaned disk receipts without a valid
    ///   `volume.json` are never loaded or replayed.
    pub(super) fn sync_volume_binding_before_idempotency(
        &self,
        allow_released_replay: bool,
    ) -> IdempotencyReplayPolicy {
        if self.volume.is_volume_released() {
            return if allow_released_replay {
                IdempotencyReplayPolicy::Allow {
                    disk_allowed: false,
                }
            } else {
                IdempotencyReplayPolicy::Skip
            };
        }
        match self.volume.read_volume_id_cached() {
            Ok(volume_id) => {
                if !self.receipts.matches_bound_volume(&volume_id) {
                    let writable = self.volume.is_mounted_and_writable();
                    self.receipts.bind_volume(Some(&volume_id), writable);
                }
                IdempotencyReplayPolicy::Allow { disk_allowed: true }
            }
            Err(_) => {
                if self.receipts.has_bound_volume()
                    && (!allow_released_replay || !self.receipts.has_unpersisted_ram_changes())
                {
                    self.receipts.unbind_volume();
                }
                IdempotencyReplayPolicy::Allow {
                    disk_allowed: false,
                }
            }
        }
    }

    pub fn set_camera_focus_for_principal(
        &self,
        req: CameraFocusSetRequest,
        idempotency_key: Option<&str>,
        principal_id: &str,
    ) -> StorageResult<IdempotentOutcome<CameraFocusStatus>> {
        if req.schema != CAMERA_FOCUS_SET_SCHEMA {
            return Err(StorageError::invalid_input(
                "invalid_request",
                format!("camera focus request schema must be {CAMERA_FOCUS_SET_SCHEMA}"),
            ));
        }
        if req.value.is_none() && req.auto_enabled.is_none() {
            return Err(StorageError::invalid_input(
                "invalid_request",
                "camera focus request must specify value, auto_enabled, or both",
            ));
        }

        let req_hash = request_fingerprint(&req)?;
        let mut inflight_guard = None;
        if let Some(key) = idempotency_key {
            validate_idempotency_key(key)?;
            let replay_policy = self.sync_volume_binding_before_idempotency(false);
            if let IdempotencyReplayPolicy::Allow { disk_allowed } = replay_policy
                && let Some(cached) = self.receipts.lookup_idempotency_lazy(
                    principal_id,
                    "set_camera_focus",
                    key,
                    &req_hash,
                    || disk_allowed && self.volume.is_mounted_and_writable(),
                )?
            {
                let status: CameraFocusStatus =
                    serde_json::from_value(cached).map_err(|err| StorageError::Catalog {
                        message: format!("corrupt cached focus receipt: {err}"),
                    })?;
                return Ok(IdempotentOutcome {
                    value: status,
                    replayed: true,
                });
            }
            match self
                .inflight
                .acquire(principal_id, "set_camera_focus", key, &req_hash)?
            {
                InFlightRegistration::Replayed(cached) => {
                    let status: CameraFocusStatus =
                        serde_json::from_value(cached).map_err(|err| StorageError::Catalog {
                            message: format!("corrupt replayed focus receipt: {err}"),
                        })?;
                    return Ok(IdempotentOutcome {
                        value: status,
                        replayed: true,
                    });
                }
                InFlightRegistration::Leader(leader) => {
                    if let IdempotencyReplayPolicy::Allow { disk_allowed } = replay_policy
                        && let Some(cached) = self.receipts.lookup_idempotency_lazy(
                            principal_id,
                            "set_camera_focus",
                            key,
                            &req_hash,
                            || disk_allowed && self.volume.is_mounted_and_writable(),
                        )?
                    {
                        let status: CameraFocusStatus = serde_json::from_value(cached.clone())
                            .map_err(|err| StorageError::Catalog {
                                message: format!("corrupt cached focus receipt: {err}"),
                            })?;
                        leader.succeed(cached);
                        return Ok(IdempotentOutcome {
                            value: status,
                            replayed: true,
                        });
                    }
                    inflight_guard = Some(leader);
                }
            }
        }

        let exec_res: StorageResult<CameraFocusStatus> = (|| {
            if !self.backend.is_camera_connected() {
                return Err(StorageError::camera_not_connected(
                    "configured camera is not connected",
                ));
            }
            let current = self.backend.camera_focus()?.ok_or_else(|| {
                StorageError::unsupported(
                    "camera_focus_unsupported",
                    "camera does not expose focus_absolute control",
                )
            })?;

            if let Some(val) = req.value {
                if val < current.minimum || val > current.maximum {
                    return Err(StorageError::unprocessable(
                        "invalid_camera_focus",
                        format!(
                            "focus value {val} outside allowed range {}..={}",
                            current.minimum, current.maximum
                        ),
                    ));
                }
                if current.step > 1 && (val - current.minimum) % current.step != 0 {
                    return Err(StorageError::unprocessable(
                        "invalid_camera_focus",
                        format!(
                            "focus value {val} is not aligned with step {}",
                            current.step
                        ),
                    ));
                }
            }
            if req.auto_enabled.is_some() && !current.auto_supported {
                return Err(StorageError::unprocessable(
                    "invalid_camera_focus",
                    "camera does not expose focus_auto control",
                ));
            }

            self.backend.set_camera_focus(&req)
        })();

        let updated = match exec_res {
            Ok(u) => u,
            Err(err) => {
                if let Some(leader) = inflight_guard {
                    leader.fail(&err);
                }
                return Err(err);
            }
        };
        if let Some(key) = idempotency_key {
            let json_val = serde_json::to_value(&updated).unwrap_or(Value::Null);
            self.receipts.store_idempotency(
                principal_id,
                "set_camera_focus",
                key,
                &req_hash,
                json_val.clone(),
                self.volume.is_mounted_and_writable(),
            );
            if let Some(leader) = inflight_guard {
                leader.succeed(json_val);
            }
        }
        Ok(IdempotentOutcome {
            value: updated,
            replayed: false,
        })
    }

    /// Read persistent capture timer settings and active take countdown.
    pub fn get_capture_timer(&self) -> StorageResult<CaptureTimerStatus> {
        let now_ns = monotonic_ns().unwrap_or(0);
        let guard = self
            .state
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
        let active = if matches!(guard.phase, CapturePhase::Recording | CapturePhase::Paused) {
            guard.active.as_ref().and_then(|ctx| {
                let deadline = ctx.timer_deadline_ns?;
                let duration = ctx.timer_duration_seconds?;
                let effective_now_ns = if guard.phase == CapturePhase::Paused {
                    ctx.paused_started_ns.unwrap_or(now_ns)
                } else {
                    now_ns
                };
                let remaining = if effective_now_ns >= deadline {
                    0.0
                } else {
                    (deadline - effective_now_ns) as f64 / 1_000_000_000.0
                };
                Some(ActiveCaptureTimer {
                    session_id: ctx.session_id.clone(),
                    duration_seconds: duration,
                    remaining_seconds: remaining.min(f64::from(duration)),
                })
            })
        } else {
            None
        };
        Ok(CaptureTimerStatus {
            schema: CAPTURE_TIMER_SCHEMA.to_owned(),
            settings: guard.timer_settings,
            active,
        })
    }

    /// Replace persistent capture timer settings while idle.
    pub fn set_capture_timer(
        &self,
        req: CaptureTimerSetRequest,
    ) -> StorageResult<CaptureTimerStatus> {
        if req.schema != CAPTURE_TIMER_SET_SCHEMA {
            return Err(StorageError::invalid_input(
                "invalid_request",
                format!("timer request schema must be {CAPTURE_TIMER_SET_SCHEMA}"),
            ));
        }
        if !(1..=MAX_TIMER_DURATION_SECONDS).contains(&req.duration_seconds) {
            return Err(StorageError::invalid_input(
                "invalid_timer",
                format!("duration_seconds must be in 1..={MAX_TIMER_DURATION_SECONDS}"),
            ));
        }

        let new_settings = CaptureTimerSettings {
            enabled: req.enabled,
            duration_seconds: req.duration_seconds,
        };

        let _timer_io_guard = self
            .timer_write_lock
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("timer_write_lock")))?;

        // STO-15: Check idle state briefly, then perform atomic disk write + fsync OUTSIDE
        // `self.state.lock()` so `capture_status()` / SSE polls never stall on disk I/O.
        let prev_settings = {
            let guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            if guard.is_busy_for_ops() || guard.phase == CapturePhase::Closing {
                return Err(guard.busy_error("change capture timer settings"));
            }
            guard.timer_settings
        };

        if let Some(path) = &self.config.timer_settings_path {
            let mut bytes = serde_json::to_vec_pretty(&new_settings).map_err(|err| {
                StorageError::invalid_input("timer_encode_failed", err.to_string())
            })?;
            bytes.push(b'\n');
            write_bytes_atomic(path, &bytes, 0o640, true).map_err(|err| {
                StorageError::io("timer_save_failed", "persist capture timer settings", err)
            })?;
        }

        let commit_res: StorageResult<()> = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            if guard.is_busy_for_ops() || guard.phase == CapturePhase::Closing {
                Err(guard.busy_error("change capture timer settings"))
            } else {
                guard.timer_settings = new_settings;
                Ok(())
            }
        };
        if let Err(err) = commit_res {
            // Capture started while we were persisting: restore prior settings on disk.
            if let Some(path) = &self.config.timer_settings_path
                && let Ok(mut prev_bytes) = serde_json::to_vec_pretty(&prev_settings)
            {
                prev_bytes.push(b'\n');
                let _ = write_bytes_atomic(path, &prev_bytes, 0o640, true);
            }
            return Err(err);
        }

        self.get_capture_timer()
    }

    /// Read current persisted recording container layout and IMU sidecar settings.
    pub fn get_recording_format(&self) -> StorageResult<RecordingFormatSettings> {
        let guard = self
            .state
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
        Ok(guard.recording_format)
    }

    /// Persist updated recording container layout and IMU sidecar settings while Idle.
    pub fn set_recording_format(
        &self,
        new_settings: RecordingFormatSettings,
    ) -> StorageResult<RecordingFormatSettings> {
        let _write_guard = self
            .format_write_lock
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("format_write_lock")))?;

        let prev_settings = {
            let guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            if guard.is_busy_for_ops() || guard.phase == CapturePhase::Closing {
                return Err(guard.busy_error("change recording format settings"));
            }
            guard.recording_format
        };

        if let Some(path) = &self.config.recording_format_path {
            save_recording_format_atomic(path, new_settings).map_err(StorageError::Core)?;
        }

        let commit_res: StorageResult<()> = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            if guard.is_busy_for_ops() || guard.phase == CapturePhase::Closing {
                Err(guard.busy_error("change recording format settings"))
            } else {
                guard.recording_format = new_settings;
                Ok(())
            }
        };
        if let Err(err) = commit_res {
            if let Some(path) = &self.config.recording_format_path {
                let _ = save_recording_format_atomic(path, prev_settings);
            }
            return Err(err);
        }

        Ok(new_settings)
    }

    /// Idempotently start a new capture or continuation take.
    pub fn start_capture(
        &self,
        req: CaptureStartRequest,
        idempotency_key: Option<&str>,
    ) -> StorageResult<IdempotentOutcome<CaptureStatusSnapshot>> {
        self.start_capture_for_principal(req, idempotency_key, "")
    }

    /// Idempotently start a new capture or continuation take scoped to `principal_id`.
    pub fn start_capture_for_principal(
        &self,
        req: CaptureStartRequest,
        idempotency_key: Option<&str>,
        principal_id: &str,
    ) -> StorageResult<IdempotentOutcome<CaptureStatusSnapshot>> {
        validate_start_request(&req)?;
        let req_hash = request_fingerprint(&req)?;
        let mut inflight_guard = None;
        if let Some(key) = idempotency_key {
            validate_idempotency_key(key)?;
            let replay_policy = self.sync_volume_binding_before_idempotency(false);
            if let IdempotencyReplayPolicy::Allow { disk_allowed } = replay_policy
                && let Some(cached) = self.receipts.lookup_idempotency_lazy(
                    principal_id,
                    "start_capture",
                    key,
                    &req_hash,
                    || disk_allowed && self.volume.is_mounted_and_writable(),
                )?
            {
                let snap: CaptureStatusSnapshot =
                    serde_json::from_value(cached).map_err(|e| StorageError::Catalog {
                        message: format!("corrupt cached start receipt: {e}"),
                    })?;
                return Ok(IdempotentOutcome {
                    value: snap,
                    replayed: true,
                });
            }
            match self
                .inflight
                .acquire(principal_id, "start_capture", key, &req_hash)?
            {
                InFlightRegistration::Replayed(cached) => {
                    let snap: CaptureStatusSnapshot =
                        serde_json::from_value(cached).map_err(|e| StorageError::Catalog {
                            message: format!("corrupt replayed start receipt: {e}"),
                        })?;
                    return Ok(IdempotentOutcome {
                        value: snap,
                        replayed: true,
                    });
                }
                InFlightRegistration::Leader(leader) => {
                    if let IdempotencyReplayPolicy::Allow { disk_allowed } = replay_policy
                        && let Some(cached) = self.receipts.lookup_idempotency_lazy(
                            principal_id,
                            "start_capture",
                            key,
                            &req_hash,
                            || disk_allowed && self.volume.is_mounted_and_writable(),
                        )?
                    {
                        let snap: CaptureStatusSnapshot = serde_json::from_value(cached.clone())
                            .map_err(|e| StorageError::Catalog {
                                message: format!("corrupt cached start receipt: {e}"),
                            })?;
                        leader.succeed(cached);
                        return Ok(IdempotentOutcome {
                            value: snap,
                            replayed: true,
                        });
                    }
                    inflight_guard = Some(leader);
                }
            }
        }

        let exec_res =
            self.execute_start_capture_inner(&req, principal_id, idempotency_key, &req_hash);
        match exec_res {
            Ok(status_snapshot) => {
                if let Some(leader) = inflight_guard {
                    let json_val = serde_json::to_value(&status_snapshot).unwrap_or(Value::Null);
                    leader.succeed(json_val);
                }
                Ok(IdempotentOutcome {
                    value: status_snapshot,
                    replayed: false,
                })
            }
            Err(err) => {
                if let Some(leader) = inflight_guard {
                    leader.fail(&err);
                }
                Err(err)
            }
        }
    }

    fn execute_start_capture_inner(
        &self,
        req: &CaptureStartRequest,
        principal_id: &str,
        idempotency_key: Option<&str>,
        req_hash: &str,
    ) -> StorageResult<CaptureStatusSnapshot> {
        let prev_admission = {
            let guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            if guard.phase != CapturePhase::Idle || guard.is_busy_for_ops() {
                return Err(guard.busy_error("start capture"));
            }
            if guard.volume_released || self.volume.is_volume_released() {
                return Err(StorageError::conflict(
                    "volume_released",
                    "recording volume was released for safe swap",
                ));
            }
            guard.admission.clone()
        };

        if let TakeRequest::Continue { continuation_of } = &req.take {
            let _ = self.resolve_continuation_locked(continuation_of, None)?;
        }

        if !self.backend.is_camera_connected() {
            return Err(StorageError::camera_not_connected(
                "configured camera is not connected",
            ));
        }

        // Enforce boot-scoped clock synchronization guard before side effects.
        let clock_snapshot = self.current_clock_probe().map(|p| p.snapshot());
        if self.config.require_clock_sync
            && !clock_snapshot
                .as_ref()
                .is_some_and(|snap| snap.source.is_synchronized())
        {
            return Err(StorageError::conflict(
                "clock_unsynchronized",
                "device clock must be synchronized via NTP or /api/v1/clock/sync in the current boot before starting capture",
            ));
        }

        // Validate optional external camera/IMU calibration file before entering Starting.
        let external_calibration_bytes = if let Some(ref cal_path) = self.config.calibration_file {
            let raw = read_bounded_bytes(cal_path, MAX_CALIBRATION_FILE_BYTES).map_err(|err| {
                StorageError::service_unavailable(
                    "calibration_unavailable",
                    format!("unable to read configured calibration_file: {err}"),
                )
            })?;
            let parsed: Value = serde_json::from_slice(&raw).map_err(|err| {
                StorageError::service_unavailable(
                    "calibration_unavailable",
                    format!("configured calibration_file is not valid JSON: {err}"),
                )
            })?;
            let mut normalized = serde_json::to_vec_pretty(&parsed).map_err(|err| {
                StorageError::service_unavailable(
                    "calibration_unavailable",
                    format!("failed to normalize calibration_file JSON: {err}"),
                )
            })?;
            normalized.push(b'\n');
            Some(normalized)
        } else {
            None
        };

        let prev_binding = prev_admission.as_ref().map(|p| {
            (
                p.volume_id.as_str(),
                p.device_id,
                p.mount_identity.as_str(),
                p.generation_id.as_str(),
            )
        });
        let admission = self
            .volume
            .admit_cached(prev_binding)
            .map_err(map_start_volume_error)?;
        self.receipts
            .bind_volume(Some(&admission.volume_id), admission.writable);

        if let Some(requested_vid) = &req.volume_id
            && requested_vid != &admission.volume_id
        {
            return Err(StorageError::unprocessable(
                "volume_mismatch",
                "requested volume_id does not match admitted recording volume",
            ));
        }
        let reserve = self.volume.check_reserve_with_admission(&admission)?;
        if !reserve.ok {
            let reserve_code = match reserve.code.as_str() {
                "insufficient_space" => "insufficient_space",
                "insufficient_inodes" => "insufficient_inodes",
                "volume_invalid" => "volume_invalid",
                _ => "storage_unavailable",
            };
            return Err(StorageError::unprocessable(reserve_code, reserve.message));
        }

        let maintenance_lock = self.acquire_shared_maintenance_lock()?;
        let local_starting_lock = maintenance_lock.clone();

        let session_id = new_uuid_v7();
        let started_at = now_rfc3339_utc();
        let started_monotonic_ns = monotonic_ns().unwrap_or(1).max(1);
        let display_name = req
            .display_name
            .clone()
            .unwrap_or_else(|| format!("Miro-Ego {started_at}"));
        let staging_dir = self
            .volume
            .paths()
            .staging_dir()
            .join(format!("{session_id}.partial"));

        let (
            authority_epoch,
            starting_rev,
            take_id,
            take_sequence,
            continuation_of,
            effective_encoding,
        ) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            if guard.phase != CapturePhase::Idle || guard.is_busy_for_ops() {
                return Err(guard.busy_error("start capture"));
            }
            if guard.volume_released || self.volume.is_volume_released() {
                return Err(StorageError::conflict(
                    "volume_released",
                    "recording volume was released for safe swap",
                ));
            }

            let (take_id, take_sequence, continuation_of) = match &req.take {
                TakeRequest::New => (new_uuid_v7(), 1_u64, None),
                TakeRequest::Continue { continuation_of } => {
                    let active_cont = guard
                        .active
                        .as_ref()
                        .and_then(|a| a.continuation_of.as_deref());
                    let (tid, seq) =
                        self.resolve_continuation_locked(continuation_of, active_cont)?;
                    (tid, seq, Some(continuation_of.clone()))
                }
            };

            let (timer_deadline_ns, timer_duration_seconds) = if guard.timer_settings.enabled {
                let duration_ns = u64::from(guard.timer_settings.duration_seconds) * 1_000_000_000;
                (
                    Some(started_monotonic_ns.saturating_add(duration_ns)),
                    Some(guard.timer_settings.duration_seconds),
                )
            } else {
                (None, None)
            };

            let mut effective_encoding = self.config.encoding.clone();
            effective_encoding.video_layout = if req.mode == CaptureMode::Calibration {
                VideoLayout::SplitEyes
            } else {
                guard.recording_format.video_layout
            };
            effective_encoding.imu_sidecar = guard.recording_format.imu_sidecar;

            guard.active = Some(ActiveSessionContext {
                session_id: session_id.clone(),
                take_id: take_id.clone(),
                take_sequence,
                continuation_of: continuation_of.clone(),
                mode: req.mode,
                display_name: display_name.clone(),
                started_at: started_at.clone(),
                started_monotonic_ns,
                staging_dir: staging_dir.clone(),
                admission: admission.clone(),
                encoding: effective_encoding.clone(),
                recording_stage: "recording".to_owned(),
                stop_reason: None,
                last_progress: CaptureProgressSnapshot::default(),
                verification_progress: None,
                diagnostics: Vec::new(),
                extra_logs: Vec::new(),
                timer_deadline_ns,
                timer_duration_seconds,
                paused_started_ns: None,
                paused_accumulated_ns: 0,
                handle: None,
                _maintenance_lock: maintenance_lock,
            });
            guard.active_volume_id = Some(admission.volume_id.clone());
            guard.admission = Some(admission.clone());
            guard.transition(CapturePhase::Starting)?;
            self.phase_cv.notify_all();
            (
                guard.authority_epoch.clone(),
                guard.source_revision,
                take_id,
                take_sequence,
                continuation_of,
                effective_encoding,
            )
        };
        self.catalog.mark_mount_dirty();
        self.receipts.set_safe_swap(None, admission.writable);

        if let Err(err) = fs::create_dir_all(staging_dir.join("video")) {
            cleanup_empty_staging_attempt(&staging_dir);
            let storage_err = StorageError::io(
                "staging_create_failed",
                "create staging partial directory",
                err,
            );
            self.fail_start_attempt(
                &session_id,
                &take_id,
                &display_name,
                &admission,
                "staging_create_failed",
                &storage_err.to_string(),
            );
            drop(local_starting_lock);
            return Err(storage_err);
        }

        let staging_on_exfat = match open_directory_safe(&staging_dir) {
            Ok(dir) => is_exfat_or_msdos(dir.as_raw_fd()).unwrap_or(false),
            Err(err) => {
                cleanup_empty_staging_attempt(&staging_dir);
                let storage_err = StorageError::io(
                    "staging_sync_failed",
                    "open staging directory for sync",
                    err,
                );
                self.fail_start_attempt(
                    &session_id,
                    &take_id,
                    &display_name,
                    &admission,
                    storage_err.code(),
                    &storage_err.to_string(),
                );
                drop(local_starting_lock);
                return Err(storage_err);
            }
        };

        // Persist provenance log artifacts (`logs/clock-calibration.json`, `logs/camera-calibration.json`)
        // when configured.
        let mut staged_extra_logs: Vec<CapturedArtifact> = Vec::new();
        let provenance_res: StorageResult<()> = (|| {
            if clock_snapshot.is_some() || external_calibration_bytes.is_some() {
                fs::create_dir_all(staging_dir.join("logs")).map_err(|err| {
                    StorageError::io("staging_logs_create_failed", "create staging logs/", err)
                })?;
            }
            if let Some(ref clk) = clock_snapshot {
                let doc = json!({
                    "schema": CLOCK_CALIBRATION_SCHEMA,
                    "session_id": session_id,
                    "captured_at": started_at,
                    "boot_id": clk.boot_id,
                    "source": clk.source.as_str(),
                    "unix_time_ms": clk.unix_time_ms,
                    "monotonic_ns": clk.monotonic_ns,
                    "synchronized_at_ms": clk.synchronized_at_ms,
                });
                let mut clk_bytes =
                    serde_json::to_vec_pretty(&doc).map_err(|err| StorageError::Catalog {
                        message: format!("serialize clock-calibration.json failed: {err}"),
                    })?;
                clk_bytes.push(b'\n');
                let clk_sha = sha256_hex(&clk_bytes);
                write_new_staging_startup_file(
                    &staging_dir.join("logs/clock-calibration.json"),
                    &clk_bytes,
                    staging_on_exfat,
                )
                .map_err(|err| {
                    StorageError::io(
                        "clock_calibration_write_failed",
                        "write clock-calibration.json",
                        err,
                    )
                })?;
                staged_extra_logs.push(CapturedArtifact {
                    role: "log.clock-calibration".to_owned(),
                    path: "logs/clock-calibration.json".to_owned(),
                    media_type: "application/json".to_owned(),
                    bytes: clk_bytes.len() as u64,
                    sha256: Some(clk_sha),
                });
            }
            if let Some(ref cal_bytes) = external_calibration_bytes {
                let cal_sha = sha256_hex(cal_bytes);
                write_new_staging_startup_file(
                    &staging_dir.join("logs/camera-calibration.json"),
                    cal_bytes,
                    staging_on_exfat,
                )
                .map_err(|err| {
                    StorageError::io(
                        "camera_calibration_write_failed",
                        "write camera-calibration.json",
                        err,
                    )
                })?;
                staged_extra_logs.push(CapturedArtifact {
                    role: "log.camera-calibration".to_owned(),
                    path: "logs/camera-calibration.json".to_owned(),
                    media_type: "application/json".to_owned(),
                    bytes: cal_bytes.len() as u64,
                    sha256: Some(cal_sha),
                });
            }
            Ok(())
        })();
        if let Err(storage_err) = provenance_res {
            cleanup_empty_staging_attempt(&staging_dir);
            self.fail_start_attempt(
                &session_id,
                &take_id,
                &display_name,
                &admission,
                storage_err.code(),
                &storage_err.to_string(),
            );
            drop(local_starting_lock);
            return Err(storage_err);
        }

        let audio_req_mode = self
            .audio_requested_mode
            .lock()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_else(|| "device_default".to_owned());
        let capture_marker = json!({
            "session_id": session_id,
            "take_id": take_id,
            "take_sequence": take_sequence,
            "continuation_of": continuation_of,
            "volume_id": admission.volume_id,
            "capture_mode": req.mode.as_str(),
            "display_name": display_name,
            "started_at": started_at,
            "timezone": self.config.timezone,
            "segment_frames": self.config.segment_frames,
            "audio_requested_mode": audio_req_mode,
            "device": {
                "device_id": self.config.device_id,
                "device_label": self.config.device_label,
                "hardware_fingerprint": self.config.hardware_fingerprint,
                "platform": self.config.platform,
                "software_version": self.config.software_version,
                "commit": self.config.commit,
            },
            "camera": {
                "width": self.config.camera_width,
                "height": self.config.camera_height,
                "sensor_fps": self.config.sensor_fps,
                "frame_decimation": self.config.frame_decimation,
            },
            "encoding": effective_encoding,
        });
        let capture_marker_res: StorageResult<()> = (|| {
            let mut bytes = serde_json::to_vec_pretty(&capture_marker).map_err(|err| {
                StorageError::Catalog {
                    message: format!("serialize capture.json failed: {err}"),
                }
            })?;
            bytes.push(b'\n');
            write_new_staging_startup_file(
                &staging_dir.join("capture.json"),
                &bytes,
                staging_on_exfat,
            )
            .map_err(|err| {
                StorageError::io("capture_marker_write_failed", "write capture.json", err)
            })
        })();
        if let Err(storage_err) = capture_marker_res {
            cleanup_empty_staging_attempt(&staging_dir);
            self.fail_start_attempt(
                &session_id,
                &take_id,
                &display_name,
                &admission,
                storage_err.code(),
                &storage_err.to_string(),
            );
            drop(local_starting_lock);
            return Err(storage_err);
        }

        // Write `recording.json` ONCE before `begin_capture()` with the target `Recording`
        // revision (`starting_rev + 1`) and batch it under the single pre-capture directory sync
        // below, avoiding a second atomic temp+fsync+rename right after `begin_capture()`.
        let recording_rev = starting_rev.saturating_add(1);
        let initial_rec_state = RecordingState {
            schema: RECORDING_STATE_SCHEMA.to_owned(),
            state: "recording".to_owned(),
            authority_epoch: authority_epoch.clone(),
            state_revision: recording_rev,
            updated_at: started_at.clone(),
            session_id: session_id.clone(),
            take_id: take_id.clone(),
            display_name: display_name.clone(),
            device: self.config.device_identity(),
            storage: RecordingStateStorage {
                volume_id: admission.volume_id.clone(),
                status: "mounted".to_owned(),
                writable: admission.writable,
                remaining_bytes: Some(admission.available_bytes),
            },
            progress: RecordingStateProgress {
                elapsed_seconds: 0.0,
                captured_frames: 0,
                bytes_written: 0,
                verification: None,
            },
            diagnostics: Vec::new(),
        };
        let recording_marker_res: StorageResult<()> = (|| {
            let mut bytes = serde_json::to_vec_pretty(&initial_rec_state).map_err(|err| {
                StorageError::Catalog {
                    message: format!("serialize recording.json failed: {err}"),
                }
            })?;
            bytes.push(b'\n');
            write_new_staging_startup_file(
                &staging_dir.join("recording.json"),
                &bytes,
                staging_on_exfat,
            )
            .map_err(|err| {
                StorageError::io("recording_marker_write_failed", "write recording.json", err)
            })?;
            Ok(())
        })();
        if let Err(storage_err) = recording_marker_res {
            cleanup_empty_staging_attempt(&staging_dir);
            self.fail_start_attempt(
                &session_id,
                &take_id,
                &display_name,
                &admission,
                storage_err.code(),
                &storage_err.to_string(),
            );
            drop(local_starting_lock);
            return Err(storage_err);
        }

        let pre_start_check: StorageResult<()> = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            if guard.phase == CapturePhase::Closing {
                if guard
                    .active
                    .as_ref()
                    .is_some_and(|c| c.session_id == session_id)
                {
                    let _ = guard.active.take();
                }
                Err(guard.busy_error("start capture"))
            } else if guard.phase != CapturePhase::Starting
                || guard
                    .active
                    .as_ref()
                    .is_none_or(|c| c.session_id != session_id)
            {
                Err(guard.busy_error("start capture"))
            } else {
                Ok(())
            }
        };
        if let Err(err) = pre_start_check {
            cleanup_empty_staging_attempt(&staging_dir);
            drop(local_starting_lock);
            return Err(err);
        }

        let backend_req = BackendStartRequest {
            session_id: session_id.clone(),
            take_id: take_id.clone(),
            mode: req.mode,
            staging_dir: staging_dir.clone(),
            started_at: started_at.clone(),
            started_monotonic_ns,
            encoding: effective_encoding,
        };
        let has_staged_extra_logs = !staged_extra_logs.is_empty();
        // Overlap the batched startup durability barrier (`syncfs(2)` on exFAT / dir `fsync` on
        // POSIX) with `backend.begin_capture()` (IMU/ALSA/warm-encoder init) so both complete
        // before transitioning to `Recording` and returning `202 Accepted`, cutting ~50-100 ms
        // from `Start` latency without weakening Linux 6.1 exFAT crash durability.
        let (sync_res, begin_res) = std::thread::scope(|scope| {
            let sync_handle = scope.spawn(|| {
                if staging_on_exfat {
                    match syncfs_directory(&staging_dir) {
                        Ok(()) => Ok(()),
                        Err(err)
                            if matches!(
                                err.raw_os_error(),
                                Some(libc::ENOSYS | libc::EOPNOTSUPP)
                            ) =>
                        {
                            for rel in [
                                "logs/clock-calibration.json",
                                "logs/camera-calibration.json",
                                "capture.json",
                                "recording.json",
                            ] {
                                let path = staging_dir.join(rel);
                                if path.is_file() {
                                    fs::File::open(&path).and_then(|f| f.sync_all()).map_err(
                                        |sync_err| {
                                            StorageError::io(
                                                "staging_file_sync_failed",
                                                format!("fsync staging file {rel}"),
                                                sync_err,
                                            )
                                        },
                                    )?;
                                }
                            }
                            if has_staged_extra_logs {
                                fsync_directory(&staging_dir.join("logs")).map_err(|sync_err| {
                                    StorageError::io(
                                        "staging_logs_sync_failed",
                                        "fsync staging logs directory",
                                        sync_err,
                                    )
                                })?;
                            }
                            fsync_directory(&staging_dir).map_err(|sync_err| {
                                StorageError::io(
                                    "staging_sync_failed",
                                    "fsync staging directory",
                                    sync_err,
                                )
                            })
                        }
                        Err(err) => Err(StorageError::io(
                            "staging_sync_failed",
                            "syncfs staging filesystem",
                            err,
                        )),
                    }
                } else {
                    if has_staged_extra_logs {
                        fsync_directory(&staging_dir.join("logs")).map_err(|err| {
                            StorageError::io(
                                "staging_logs_sync_failed",
                                "fsync staging logs directory",
                                err,
                            )
                        })?;
                    }
                    fsync_directory(&staging_dir).map_err(|err| {
                        StorageError::io("staging_sync_failed", "fsync staging directory", err)
                    })
                }
            });
            let begin_res = self.backend.begin_capture(&backend_req);
            let sync_res = sync_handle.join().unwrap_or_else(|_| {
                Err(StorageError::Core(CoreError::poisoned(
                    "staging_sync_thread",
                )))
            });
            (sync_res, begin_res)
        });
        let handle = match begin_res {
            Ok(h) => {
                if let Err(storage_err) = sync_res {
                    h.abort();
                    cleanup_empty_staging_attempt(&staging_dir);
                    self.fail_start_attempt(
                        &session_id,
                        &take_id,
                        &display_name,
                        &admission,
                        storage_err.code(),
                        &storage_err.to_string(),
                    );
                    drop(local_starting_lock);
                    return Err(storage_err);
                }
                h
            }
            Err(err) => {
                cleanup_empty_staging_attempt(&staging_dir);
                if matches!(
                    err.code(),
                    "camera_not_connected" | "calibration_unavailable"
                ) {
                    let released = {
                        let mut guard = match self.state.lock() {
                            Ok(g) => g,
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        if guard
                            .active
                            .as_ref()
                            .is_some_and(|c| c.session_id == session_id)
                        {
                            let r = guard.active.take();
                            let _ = guard.transition(CapturePhase::Idle);
                            self.phase_cv.notify_all();
                            r
                        } else {
                            None
                        }
                    };
                    drop(released);
                } else {
                    self.fail_start_attempt(
                        &session_id,
                        &take_id,
                        &display_name,
                        &admission,
                        err.code(),
                        &err.to_string(),
                    );
                }
                drop(local_starting_lock);
                return Err(err);
            }
        };

        // `capture.json`, `recording.json`, and `logs/*` were already durably synced before
        // `begin_capture()`; transition `Starting -> Recording` directly without a duplicate
        // `recording.json` atomic write + `fsync`.
        let runtime_json = self.backend.runtime_observation().to_openapi_runtime_json();
        let (status_snapshot, rev) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            let session_matches = guard
                .active
                .as_ref()
                .is_some_and(|c| c.session_id == session_id);
            if !session_matches || guard.phase == CapturePhase::Closing {
                let err = guard.busy_error("start capture");
                let released = if session_matches {
                    guard.active.take()
                } else {
                    None
                };
                self.phase_cv.notify_all();
                drop(guard);
                handle.abort();
                drop(released);
                cleanup_empty_staging_attempt(&staging_dir);
                drop(local_starting_lock);
                return Err(err);
            }
            if let Err(err) = guard.transition(CapturePhase::Recording) {
                let released = if guard
                    .active
                    .as_ref()
                    .is_some_and(|c| c.session_id == session_id)
                {
                    guard.active.take()
                } else {
                    None
                };
                self.phase_cv.notify_all();
                drop(guard);
                handle.abort();
                drop(released);
                cleanup_empty_staging_attempt(&staging_dir);
                drop(local_starting_lock);
                return Err(err);
            }
            guard.retained_unsuccessful = None;
            if let Some(ctx) = guard.active.as_mut() {
                ctx.extra_logs = staged_extra_logs;
                ctx.handle = Some(handle);
            }
            self.phase_cv.notify_all();
            let snap = self.build_status_snapshot_locked(&guard, runtime_json);
            (snap, guard.source_revision)
        };
        drop(local_starting_lock);

        self.events.emit(
            &authority_epoch,
            rev,
            CaptureEventType::State,
            Some(session_id.clone()),
            json!({
                "schema": CAPTURE_STATE_EVENT_SCHEMA,
                "state": "recording",
                "volume_id": admission.volume_id,
                "generation_id": admission.generation_id,
            }),
        );
        self.events.emit(
            &authority_epoch,
            rev,
            CaptureEventType::Snapshot,
            Some(session_id),
            serde_json::to_value(&status_snapshot.snapshot).unwrap_or(Value::Null),
        );

        if let Some(key) = idempotency_key
            && let Ok(json_val) = serde_json::to_value(&status_snapshot)
        {
            self.receipts.store_idempotency(
                principal_id,
                "start_capture",
                key,
                req_hash,
                json_val,
                admission.writable,
            );
        }

        Ok(status_snapshot)
    }

    /// Pause an active `Recording` session (`POST /api/v1/capture/pause`).
    pub fn pause_capture_for_principal(
        &self,
        idempotency_key: Option<&str>,
        principal_id: &str,
    ) -> StorageResult<IdempotentOutcome<CaptureStatusSnapshot>> {
        self.set_capture_paused_for_principal(true, idempotency_key, principal_id)
    }

    /// Resume a `Paused` recording session (`POST /api/v1/capture/resume`).
    pub fn resume_capture_for_principal(
        &self,
        idempotency_key: Option<&str>,
        principal_id: &str,
    ) -> StorageResult<IdempotentOutcome<CaptureStatusSnapshot>> {
        self.set_capture_paused_for_principal(false, idempotency_key, principal_id)
    }

    fn set_capture_paused_for_principal(
        &self,
        target_paused: bool,
        idempotency_key: Option<&str>,
        principal_id: &str,
    ) -> StorageResult<IdempotentOutcome<CaptureStatusSnapshot>> {
        let op_name = if target_paused {
            "pause_capture"
        } else {
            "resume_capture"
        };
        let action_label = if target_paused {
            "pause capture"
        } else {
            "resume capture"
        };
        let req_hash = request_fingerprint(&serde_json::json!({
            "schema": if target_paused { CAPTURE_PAUSE_SCHEMA } else { CAPTURE_RESUME_SCHEMA }
        }))?;

        let mut inflight_guard = None;
        if let Some(key) = idempotency_key {
            validate_idempotency_key(key)?;
            let replay_policy = self.sync_volume_binding_before_idempotency(false);
            if let IdempotencyReplayPolicy::Allow { disk_allowed } = replay_policy
                && let Some(cached) = self.receipts.lookup_idempotency_lazy(
                    principal_id,
                    op_name,
                    key,
                    &req_hash,
                    || disk_allowed && self.volume.is_mounted_and_writable(),
                )?
            {
                let snap: CaptureStatusSnapshot =
                    serde_json::from_value(cached).map_err(|e| StorageError::Catalog {
                        message: format!("corrupt cached {op_name} receipt: {e}"),
                    })?;
                return Ok(IdempotentOutcome {
                    value: snap,
                    replayed: true,
                });
            }
            match self
                .inflight
                .acquire(principal_id, op_name, key, &req_hash)?
            {
                InFlightRegistration::Replayed(cached) => {
                    let snap: CaptureStatusSnapshot =
                        serde_json::from_value(cached).map_err(|e| StorageError::Catalog {
                            message: format!("corrupt replayed {op_name} receipt: {e}"),
                        })?;
                    return Ok(IdempotentOutcome {
                        value: snap,
                        replayed: true,
                    });
                }
                InFlightRegistration::Leader(leader) => {
                    if let IdempotencyReplayPolicy::Allow { disk_allowed } = replay_policy
                        && let Some(cached) = self.receipts.lookup_idempotency_lazy(
                            principal_id,
                            op_name,
                            key,
                            &req_hash,
                            || disk_allowed && self.volume.is_mounted_and_writable(),
                        )?
                    {
                        let snap: CaptureStatusSnapshot = serde_json::from_value(cached.clone())
                            .map_err(|e| StorageError::Catalog {
                                message: format!("corrupt cached {op_name} receipt: {e}"),
                            })?;
                        leader.succeed(cached);
                        return Ok(IdempotentOutcome {
                            value: snap,
                            replayed: true,
                        });
                    }
                    inflight_guard = Some(leader);
                }
            }
        }

        let runtime_json = self.backend.runtime_observation().to_openapi_runtime_json();
        let res: StorageResult<(
            CaptureStatusSnapshot,
            String,
            u64,
            String,
            String,
            String,
            bool,
        )> = (|| {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            let expected_phase = if target_paused {
                CapturePhase::Recording
            } else {
                CapturePhase::Paused
            };
            let next_phase = if target_paused {
                CapturePhase::Paused
            } else {
                CapturePhase::Recording
            };
            if guard.phase == next_phase {
                let snap = self.build_status_snapshot_locked(&guard, runtime_json);
                return Ok((
                    snap,
                    guard.authority_epoch.clone(),
                    guard.source_revision,
                    String::new(),
                    String::new(),
                    String::new(),
                    false,
                ));
            }
            if guard.phase != expected_phase {
                if matches!(guard.phase, CapturePhase::Idle | CapturePhase::Failed) {
                    return Err(StorageError::conflict(
                        "invalid_state",
                        format!(
                            "cannot {action_label} when device is {}",
                            guard.phase.as_str()
                        ),
                    ));
                }
                return Err(guard.busy_error(action_label));
            }
            let stage_str = next_phase.as_str().to_owned();
            let now_ns = monotonic_ns().unwrap_or(0);
            {
                let ctx = guard.active.as_mut().ok_or_else(|| {
                    StorageError::conflict("invalid_state", "missing active session context")
                })?;
                let handle = ctx.handle.as_ref().ok_or_else(|| {
                    StorageError::conflict("invalid_state", "missing active capture backend handle")
                })?;
                if target_paused {
                    handle.pause()?;
                    ctx.paused_started_ns = Some(now_ns.max(ctx.started_monotonic_ns));
                } else {
                    handle.resume()?;
                    if let Some(paused_at) = ctx.paused_started_ns.take() {
                        let delta = now_ns.saturating_sub(paused_at);
                        ctx.paused_accumulated_ns = ctx.paused_accumulated_ns.saturating_add(delta);
                        if let Some(deadline) = ctx.timer_deadline_ns.as_mut() {
                            *deadline = deadline.saturating_add(delta);
                        }
                    }
                }
                ctx.recording_stage = stage_str.clone();
            }
            guard.transition(next_phase)?;
            self.phase_cv.notify_all();
            let snap = self.build_status_snapshot_locked(&guard, runtime_json);
            let epoch = guard.authority_epoch.clone();
            let rev = guard.source_revision;
            let (sid, vid, gid) = guard
                .active
                .as_ref()
                .map(|c| {
                    (
                        c.session_id.clone(),
                        c.admission.volume_id.clone(),
                        c.admission.generation_id.clone(),
                    )
                })
                .unwrap_or_default();
            Ok((snap, epoch, rev, sid, vid, gid, true))
        })();

        let (status_snapshot, epoch, rev, session_id, volume_id, generation_id, transitioned) =
            match res {
                Ok(v) => v,
                Err(err) => {
                    if let Some(leader) = inflight_guard {
                        leader.fail(&err);
                    }
                    return Err(err);
                }
            };

        if transitioned {
            self.events.emit(
                &epoch,
                rev,
                CaptureEventType::State,
                Some(session_id.clone()),
                json!({
                    "schema": CAPTURE_STATE_EVENT_SCHEMA,
                    "state": if target_paused { "paused" } else { "recording" },
                    "volume_id": volume_id,
                    "generation_id": generation_id,
                }),
            );
            self.events.emit(
                &epoch,
                rev,
                CaptureEventType::Snapshot,
                Some(session_id),
                serde_json::to_value(&status_snapshot.snapshot).unwrap_or(Value::Null),
            );
        }

        if let Some(key) = idempotency_key
            && let Ok(json_val) = serde_json::to_value(&status_snapshot)
        {
            self.receipts.store_idempotency(
                principal_id,
                op_name,
                key,
                &req_hash,
                json_val.clone(),
                self.volume.is_mounted_and_writable(),
            );
            if let Some(leader) = inflight_guard {
                leader.succeed(json_val);
            }
        } else if let Some(leader) = inflight_guard {
            let json_val = serde_json::to_value(&status_snapshot).unwrap_or(Value::Null);
            leader.succeed(json_val);
        }

        Ok(IdempotentOutcome {
            value: status_snapshot,
            replayed: false,
        })
    }

    fn resolve_continuation_locked(
        &self,
        continuation_of: &str,
        active_continuation: Option<&str>,
    ) -> StorageResult<(String, u64)> {
        if active_continuation == Some(continuation_of) {
            return Err(StorageError::unprocessable(
                "invalid_continuation",
                "predecessor session already has an active continuation take",
            ));
        }
        let pred = self
            .catalog
            .get_indexed_session(continuation_of)?
            .ok_or_else(|| {
                StorageError::unprocessable(
                    "invalid_continuation",
                    "predecessor session does not exist in catalog",
                )
            })?;
        if pred.device.device_id != self.config.device_id {
            return Err(StorageError::unprocessable(
                "invalid_continuation",
                "predecessor session belongs to a different device",
            ));
        }
        if !self.catalog.continuations_of(continuation_of)?.is_empty() {
            return Err(StorageError::unprocessable(
                "invalid_continuation",
                "predecessor session already has a continuation branch",
            ));
        }
        Ok((pred.take_id, pred.take_sequence.saturating_add(1)))
    }

    /// Recover the current successful safe-swap handoff receipt (`GET /api/v1/capture/safe-swap`).
    pub fn safe_swap_receipt(&self) -> StorageResult<Option<SafeSwapReceiptResource>> {
        let (volume_released, admission) = {
            let guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            (guard.volume_released, guard.admission.clone())
        };
        if !volume_released {
            return Ok(None);
        }
        let Some(adm) = admission else {
            return Ok(None);
        };
        let receipt = self
            .receipts
            .get_safe_swap(self.volume.is_mounted_and_writable())?;
        Ok(receipt
            .filter(|r| r.volume_id == adm.volume_id && r.generation_id == adm.generation_id)
            .map(|r| SafeSwapReceiptResource {
                schema: SAFE_SWAP_RECEIPT_RESOURCE_SCHEMA.to_owned(),
                receipt: r,
            }))
    }

    /// Read one per-session retained unsuccessful terminal outcome
    /// (`GET /api/v1/sessions/{session_id}/unsuccessful-outcome`).
    pub fn retained_unsuccessful_outcome(
        &self,
        session_id: &str,
    ) -> StorageResult<Option<RetainedUnsuccessfulSessionResource>> {
        if !is_valid_uuid_v7(session_id) {
            return Err(StorageError::invalid_input(
                "invalid_session_id",
                "session_id must be a canonical lowercase UUIDv7",
            ));
        }
        self.receipts
            .get_unsuccessful(session_id, self.volume.is_mounted_and_writable())
    }

    /// Gracefully close the coordinator (`Closing` terminal phase), waiting for any in-flight
    /// `Starting`, `Stopping`, `Recovering`, `Deleting`, or Phase-C background deletion cleanup
    /// before returning `Ok(())` (`API-03`).
    pub fn close(&self) -> StorageResult<()> {
        self.close_with_timeout(Duration::from_secs(30))
    }

    fn close_with_timeout(&self, timeout: Duration) -> StorageResult<()> {
        let active_ctx = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            if guard.phase == CapturePhase::Closing {
                return Ok(());
            }
            let own_closing_flag = !guard.closing_requested;
            if own_closing_flag {
                guard.closing_requested = true;
            }
            let finish_deadline = Instant::now() + timeout;
            while matches!(
                guard.phase,
                CapturePhase::Starting
                    | CapturePhase::Stopping
                    | CapturePhase::Recovering
                    | CapturePhase::Deleting
            ) || guard.safe_swap_in_progress
                || guard.volume_admission_in_progress
                || guard.phase_c_deletions_in_flight > 0
            {
                let now = Instant::now();
                if now >= finish_deadline {
                    if own_closing_flag {
                        guard.closing_requested = false;
                        self.phase_cv.notify_all();
                    }
                    return Err(guard.busy_error("close coordinator"));
                }
                let (next_guard, _) = self
                    .phase_cv
                    .wait_timeout(guard, finish_deadline.saturating_duration_since(now))
                    .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
                guard = next_guard;
            }
            if guard.phase == CapturePhase::Closing {
                if own_closing_flag {
                    guard.closing_requested = false;
                }
                return Ok(());
            }
            let res = guard.transition(CapturePhase::Closing);
            if own_closing_flag {
                guard.closing_requested = false;
            }
            res?;
            self.phase_cv.notify_all();
            guard.active.take()
        };
        if let Some(mut ctx) = active_ctx
            && let Some(handle) = ctx.handle.take()
        {
            handle.abort();
        }
        self.receipts
            .flush_if_dirty(self.volume.is_mounted_and_writable());
        Ok(())
    }

    pub(super) fn fail_start_attempt(
        &self,
        session_id: &str,
        take_id: &str,
        display_name: &str,
        admission: &VolumeAdmission,
        error_code: &str,
        error_message: &str,
    ) {
        let diag = RecordingDiagnostic {
            code: sanitize_diag_code(error_code),
            severity: "error".to_owned(),
            message: sanitize_diag_message(error_message),
            at: now_rfc3339_utc(),
            recoverable: false,
            details: Some(json!({ "failure_stage": "start" })),
        };
        let (epoch, rev, outcome, released_ctx) = {
            let mut guard = match self.state.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let released = if guard
                .active
                .as_ref()
                .is_some_and(|c| c.session_id == session_id)
            {
                let r = guard.active.take();
                let _ = guard.transition(CapturePhase::Idle);
                self.phase_cv.notify_all();
                r
            } else {
                None
            };
            let rev = guard.source_revision;
            let epoch = guard.authority_epoch.clone();
            let rec = CaptureSnapshotRecording {
                generation_id: admission.generation_id.clone(),
                recording_state: RecordingState {
                    schema: RECORDING_STATE_SCHEMA.to_owned(),
                    state: "failed".to_owned(),
                    authority_epoch: epoch.clone(),
                    state_revision: rev,
                    updated_at: now_rfc3339_utc(),
                    session_id: session_id.to_owned(),
                    take_id: take_id.to_owned(),
                    display_name: display_name.to_owned(),
                    device: self.config.device_identity(),
                    storage: RecordingStateStorage {
                        volume_id: admission.volume_id.clone(),
                        status: "mounted".to_owned(),
                        writable: admission.writable,
                        remaining_bytes: Some(admission.available_bytes),
                    },
                    progress: RecordingStateProgress {
                        elapsed_seconds: 0.0,
                        captured_frames: 0,
                        bytes_written: 0,
                        verification: None,
                    },
                    diagnostics: vec![diag.clone()],
                },
            };
            guard.retained_unsuccessful = Some(rec.clone());
            (epoch, rev, rec, released)
        };
        drop(released_ctx);

        self.receipts.record_unsuccessful(
            RetainedUnsuccessfulSessionResource {
                schema: RETAINED_UNSUCCESSFUL_SCHEMA.to_owned(),
                authority_epoch: epoch.clone(),
                source_revision: rev,
                outcome,
            },
            self.volume.is_mounted_and_writable(),
        );
        self.events.emit(
            &epoch,
            rev,
            CaptureEventType::Diagnostic,
            Some(session_id.to_owned()),
            json!({
                "schema": CAPTURE_DIAGNOSTIC_EVENT_SCHEMA,
                "diagnostic": diag,
            }),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_unsuccessful_stop(
        &self,
        ctx: &SessionMetadata,
        progress: CaptureProgressSnapshot,
        terminal_state: &str,
        error_code: &str,
        error_message: &str,
        media_lost: bool,
        from_stop: bool,
    ) -> CaptureStatusSnapshot {
        if media_lost {
            self.volume.invalidate_admission_cache();
        }
        let volume_writable = !media_lost && self.volume.is_mounted_and_writable_live();
        if volume_writable && terminal_state != "recoverable" && ctx.staging_dir.exists() {
            let base_name = ctx
                .staging_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&ctx.session_id);
            let _ = quarantine_session_directory(self.volume.paths(), &ctx.staging_dir, base_name);
        }

        let safe_msg = sanitize_diag_message(error_message);
        let diag = RecordingDiagnostic {
            code: if media_lost {
                "media_lost".to_owned()
            } else {
                sanitize_diag_code(error_code)
            },
            severity: "error".to_owned(),
            message: safe_msg.clone(),
            at: now_rfc3339_utc(),
            recoverable: terminal_state == "recoverable",
            details: Some(json!({
                "failure_stage": if from_stop { "save" } else { "recording" }
            })),
        };

        let runtime_json = self.backend.runtime_observation().to_openapi_runtime_json();
        let (epoch, rev, outcome, status_snapshot, released_ctx) = {
            let mut guard = match self.state.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let released = guard.active.take();
            let target_phase = if media_lost {
                guard.last_failure_reason = Some(safe_msg);
                guard.saw_unmount_since_release = true;
                guard.recovery_failure_streak = 0;
                guard.next_recovery_retry_at = None;
                guard.last_failed_released_mount_identity = None;
                CapturePhase::Failed
            } else {
                CapturePhase::Idle
            };
            let _ = guard.transition(target_phase);
            self.phase_cv.notify_all();
            let rev = guard.source_revision;
            let epoch = guard.authority_epoch.clone();
            let mut diags = ctx.diagnostics.clone();
            diags.push(diag.clone());

            let rec = CaptureSnapshotRecording {
                generation_id: ctx.admission.generation_id.clone(),
                recording_state: RecordingState {
                    schema: RECORDING_STATE_SCHEMA.to_owned(),
                    state: terminal_state.to_owned(),
                    authority_epoch: epoch.clone(),
                    state_revision: rev,
                    updated_at: now_rfc3339_utc(),
                    session_id: ctx.session_id.clone(),
                    take_id: ctx.take_id.clone(),
                    display_name: ctx.display_name.clone(),
                    device: self.config.device_identity(),
                    storage: RecordingStateStorage {
                        volume_id: ctx.admission.volume_id.clone(),
                        status: if media_lost {
                            "media_lost".to_owned()
                        } else {
                            "mounted".to_owned()
                        },
                        writable: !media_lost && ctx.admission.writable,
                        remaining_bytes: if media_lost {
                            None
                        } else {
                            Some(ctx.admission.available_bytes)
                        },
                    },
                    progress: RecordingStateProgress {
                        elapsed_seconds: progress.elapsed_seconds.max(0.0),
                        captured_frames: progress.captured_frames,
                        bytes_written: progress.bytes_written,
                        verification: None,
                    },
                    diagnostics: diags,
                },
            };
            if !media_lost {
                guard.retained_unsuccessful = Some(rec.clone());
            } else {
                guard.retained_unsuccessful = None;
            }
            let snap = self.build_status_snapshot_locked(&guard, runtime_json);
            (epoch, rev, rec, snap, released)
        };
        drop(released_ctx);

        self.receipts.record_unsuccessful(
            RetainedUnsuccessfulSessionResource {
                schema: RETAINED_UNSUCCESSFUL_SCHEMA.to_owned(),
                authority_epoch: epoch.clone(),
                source_revision: rev,
                outcome,
            },
            volume_writable,
        );

        self.events.emit(
            &epoch,
            rev,
            CaptureEventType::Diagnostic,
            Some(ctx.session_id.clone()),
            json!({
                "schema": CAPTURE_DIAGNOSTIC_EVENT_SCHEMA,
                "diagnostic": diag,
            }),
        );
        self.events.emit(
            &epoch,
            rev,
            CaptureEventType::State,
            Some(ctx.session_id.clone()),
            json!({
                "schema": CAPTURE_STATE_EVENT_SCHEMA,
                "state": terminal_state,
                "volume_id": ctx.admission.volume_id,
                "generation_id": ctx.admission.generation_id,
            }),
        );
        self.events.emit(
            &epoch,
            rev,
            CaptureEventType::Snapshot,
            None,
            serde_json::to_value(&status_snapshot.snapshot).unwrap_or(Value::Null),
        );
        status_snapshot
    }

    pub(super) fn build_status_snapshot_locked(
        &self,
        guard: &CoordinatorState,
        runtime_json: Value,
    ) -> CaptureStatusSnapshot {
        let (device_state, active_recording, retained_unsuccessful) = match guard.phase {
            CapturePhase::Starting | CapturePhase::Recording | CapturePhase::Paused => {
                let is_paused = guard.phase == CapturePhase::Paused;
                let now_ns = monotonic_ns().unwrap_or(0);
                let active_rec = guard.active.as_ref().map(|ctx| {
                    let progress = ctx
                        .handle
                        .as_ref()
                        .map(|h| h.progress())
                        .unwrap_or_default();
                    let paused_secs = ctx.effective_paused_ns(now_ns.max(ctx.started_monotonic_ns))
                        as f64
                        / 1_000_000_000.0;
                    let elapsed_seconds = if progress.elapsed_seconds > 0.0 {
                        (progress.elapsed_seconds - paused_secs).max(0.0)
                    } else {
                        now_ns
                            .max(ctx.started_monotonic_ns)
                            .saturating_sub(ctx.started_monotonic_ns)
                            .saturating_sub(
                                ctx.effective_paused_ns(now_ns.max(ctx.started_monotonic_ns)),
                            ) as f64
                            / 1_000_000_000.0
                    };
                    CaptureSnapshotRecording {
                        generation_id: ctx.admission.generation_id.clone(),
                        recording_state: RecordingState {
                            schema: RECORDING_STATE_SCHEMA.to_owned(),
                            state: ctx.recording_stage.clone(),
                            authority_epoch: guard.authority_epoch.clone(),
                            state_revision: guard.source_revision,
                            updated_at: now_rfc3339_utc(),
                            session_id: ctx.session_id.clone(),
                            take_id: ctx.take_id.clone(),
                            display_name: ctx.display_name.clone(),
                            device: self.config.device_identity(),
                            storage: RecordingStateStorage {
                                volume_id: ctx.admission.volume_id.clone(),
                                status: "mounted".to_owned(),
                                writable: ctx.admission.writable,
                                remaining_bytes: Some(ctx.admission.available_bytes),
                            },
                            progress: RecordingStateProgress {
                                elapsed_seconds: elapsed_seconds.max(0.0),
                                captured_frames: progress.captured_frames,
                                bytes_written: progress.bytes_written,
                                verification: ctx.verification_progress,
                            },
                            diagnostics: ctx.diagnostics.clone(),
                        },
                    }
                });
                let state_str = if active_rec.is_some() {
                    if is_paused { "paused" } else { "recording" }
                } else {
                    "blocked"
                };
                (state_str.to_owned(), active_rec, None)
            }
            CapturePhase::Stopping => {
                let stage = guard
                    .active
                    .as_ref()
                    .map(|ctx| match ctx.recording_stage.as_str() {
                        "encoding" | "verifying" => ctx.recording_stage.clone(),
                        _ => "finalizing".to_owned(),
                    })
                    .unwrap_or_else(|| "finalizing".to_owned());
                let active_rec = guard.active.as_ref().map(|ctx| {
                    let progress = ctx.last_progress;
                    let elapsed_seconds = if progress.elapsed_seconds > 0.0 {
                        progress.elapsed_seconds
                    } else {
                        let now_ns = monotonic_ns().unwrap_or(ctx.started_monotonic_ns);
                        now_ns
                            .max(ctx.started_monotonic_ns)
                            .saturating_sub(ctx.started_monotonic_ns)
                            .saturating_sub(
                                ctx.effective_paused_ns(now_ns.max(ctx.started_monotonic_ns)),
                            ) as f64
                            / 1_000_000_000.0
                    };
                    let verification = if stage == "verifying" {
                        Some(ctx.verification_progress.unwrap_or(VerificationCounter {
                            completed: 0,
                            total: 0,
                        }))
                    } else {
                        ctx.verification_progress
                    };
                    CaptureSnapshotRecording {
                        generation_id: ctx.admission.generation_id.clone(),
                        recording_state: RecordingState {
                            schema: RECORDING_STATE_SCHEMA.to_owned(),
                            state: stage.clone(),
                            authority_epoch: guard.authority_epoch.clone(),
                            state_revision: guard.source_revision,
                            updated_at: now_rfc3339_utc(),
                            session_id: ctx.session_id.clone(),
                            take_id: ctx.take_id.clone(),
                            display_name: ctx.display_name.clone(),
                            device: self.config.device_identity(),
                            storage: RecordingStateStorage {
                                volume_id: ctx.admission.volume_id.clone(),
                                status: "sealing".to_owned(),
                                writable: ctx.admission.writable,
                                remaining_bytes: Some(ctx.admission.available_bytes),
                            },
                            progress: RecordingStateProgress {
                                elapsed_seconds: elapsed_seconds.max(0.0),
                                captured_frames: progress.captured_frames,
                                bytes_written: progress.bytes_written,
                                verification,
                            },
                            diagnostics: ctx.diagnostics.clone(),
                        },
                    }
                });
                if active_rec.is_some() {
                    (stage, active_rec, None)
                } else {
                    ("blocked".to_owned(), None, None)
                }
            }
            CapturePhase::Recovering | CapturePhase::Failed | CapturePhase::Closing => {
                ("blocked".to_owned(), None, None)
            }
            CapturePhase::Idle | CapturePhase::Deleting => {
                ("idle".to_owned(), None, guard.retained_unsuccessful.clone())
            }
        };

        CaptureStatusSnapshot {
            schema: CAPTURE_STATUS_SCHEMA.to_owned(),
            authority_epoch: guard.authority_epoch.clone(),
            source_revision: guard.source_revision,
            snapshot: CaptureSnapshotEventData {
                schema: CAPTURE_SNAPSHOT_EVENT_SCHEMA.to_owned(),
                device_state,
                active_recording,
                retained_unsuccessful,
                runtime: runtime_json,
            },
        }
    }
}

fn write_new_staging_startup_file(
    path: &Path,
    payload: &[u8],
    on_exfat: bool,
) -> std::io::Result<()> {
    if on_exfat {
        // Freshly created `<session_id>.partial/` directory: write directly and flush all startup
        // files' data + metadata + directory entries in the single batched `fsync_directory`
        // (`syncfs(/data)`) immediately before `begin_capture()`.
        let mut file = open_create_exclusive(path, 0o640)?;
        file.write_all(payload)?;
        Ok(())
    } else {
        // POSIX `fsync_directory` does not flush regular-file data pages, so flush data via
        // atomic temp + `file.sync_all()` + rename (deferring dir fsync to the batch sync).
        write_bytes_atomic(path, payload, 0o640, false)
    }
}

/// Safely clean up an aborted pre-recording staging directory without invoking `fs::remove_dir_all`
/// on populated recording directories.
pub(super) fn cleanup_empty_staging_attempt(staging_dir: &Path) {
    if !staging_dir.exists() {
        return;
    }
    for marker in [
        "capture.json",
        "recording.json",
        "checkpoint.json",
        "logs/clock-calibration.json",
        "logs/camera-calibration.json",
    ] {
        let _ = fs::remove_file(staging_dir.join(marker));
    }
    let _ = sweep_stale_atomic_temps(staging_dir);
    let _ = fs::remove_dir(staging_dir.join("logs"));
    let _ = fs::remove_dir(staging_dir.join("video"));
    let _ = fs::remove_dir(staging_dir.join("audio"));
    if fs::remove_dir(staging_dir).is_err()
        && let Some(meta_dir) = staging_dir.parent().and_then(Path::parent)
    {
        let quarantine_root = meta_dir.join("quarantine");
        if fs::create_dir_all(&quarantine_root).is_ok()
            && let Some(name) = staging_dir.file_name().and_then(|n| n.to_str())
        {
            for ordinal in 1..=999_u32 {
                let candidate = if ordinal == 1 {
                    format!("{name}.aborted")
                } else {
                    format!("{name}.aborted_{ordinal:02}")
                };
                let dst = quarantine_root.join(candidate);
                if !dst.exists() && fs::rename(staging_dir, &dst).is_ok() {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::types::{
        CapturedAudioOutcome, CapturedSessionArtifacts, CapturedVideoSegment, ClockSyncSnapshot,
        ClockSyncSource, RuntimeObservation,
    };
    use crate::volume::{FsCapacity, VolumePolicy, VolumeProbe};
    use miro_ego_core::paths::DataVolumePaths;
    use std::io;
    use std::os::unix::fs::MetadataExt;

    static FSM_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct CountingVolumeProbe {
        cap: Mutex<FsCapacity>,
        volume_probes: AtomicUsize,
        system_probes: AtomicUsize,
        physical_probes: AtomicUsize,
    }

    impl CountingVolumeProbe {
        fn new(root: &Path) -> Self {
            let meta = fs::metadata(root).unwrap();
            Self {
                cap: Mutex::new(FsCapacity {
                    total_bytes: 32 * 1024 * 1024 * 1024,
                    available_bytes: 20 * 1024 * 1024 * 1024,
                    available_inodes: 100_000,
                    read_only: false,
                    writable: true,
                    is_exfat: true,
                    device_id: meta.dev(),
                    mount_identity: format!("mount:fsm:{}", meta.dev()),
                    mounted: true,
                }),
                volume_probes: AtomicUsize::new(0),
                system_probes: AtomicUsize::new(0),
                physical_probes: AtomicUsize::new(0),
            }
        }

        fn reset_counts(&self) {
            self.volume_probes.store(0, Ordering::SeqCst);
            self.system_probes.store(0, Ordering::SeqCst);
            self.physical_probes.store(0, Ordering::SeqCst);
        }

        fn counts(&self) -> (usize, usize) {
            (
                self.volume_probes.load(Ordering::SeqCst),
                self.system_probes.load(Ordering::SeqCst),
            )
        }

        fn physical_probe_count(&self) -> usize {
            self.physical_probes.load(Ordering::SeqCst)
        }
    }

    impl VolumeProbe for CountingVolumeProbe {
        fn probe_volume(&self, _mountpoint: &Path) -> io::Result<FsCapacity> {
            self.volume_probes.fetch_add(1, Ordering::SeqCst);
            Ok(self.cap.lock().unwrap().clone())
        }

        fn probe_system(&self, _state_root: &Path) -> io::Result<(u64, u64)> {
            self.system_probes.fetch_add(1, Ordering::SeqCst);
            Ok((4 * 1024 * 1024 * 1024, 50_000))
        }

        fn probe_physical_identity(
            &self,
            _mountpoint: &Path,
            _device_id: u64,
        ) -> crate::volume::PhysicalVolumeIdentity {
            self.physical_probes.fetch_add(1, Ordering::SeqCst);
            crate::volume::PhysicalVolumeIdentity {
                label: Some(miro_ego_core::paths::RECORDING_VOLUME_LABEL.to_owned()),
                uuid: None,
                partuuid: None,
            }
        }
    }

    struct StaticClockProbe;
    impl ClockSyncProbe for StaticClockProbe {
        fn snapshot(&self) -> ClockSyncSnapshot {
            ClockSyncSnapshot {
                boot_id: "00000000-0000-4000-8000-000000000001".to_owned(),
                source: ClockSyncSource::Ntp,
                unix_time_ms: 1_764_200_000_000,
                monotonic_ns: 1_000_000_000,
                synchronized_at_ms: Some(1_764_200_000_000),
            }
        }
    }

    struct StubCaptureHandle {
        staging_dir: PathBuf,
    }

    impl ActiveCaptureHandle for StubCaptureHandle {
        fn progress(&self) -> CaptureProgressSnapshot {
            CaptureProgressSnapshot {
                elapsed_seconds: 0.5,
                captured_frames: 15,
                bytes_written: 1024,
            }
        }

        fn finish(self: Box<Self>, _reason: StopReason) -> StorageResult<CapturedSessionArtifacts> {
            let left_bytes = b"stub-left-mp4".to_vec();
            let right_bytes = b"stub-right-mp4".to_vec();
            let frames_bytes = b"{\"frame\":0}\n".to_vec();
            let imu_bytes = b"{\"seq\":0}\n".to_vec();
            fs::write(self.staging_dir.join("video/left_00000.mp4"), &left_bytes).unwrap();
            fs::write(self.staging_dir.join("video/right_00000.mp4"), &right_bytes).unwrap();
            fs::write(self.staging_dir.join("frames.ndjson"), &frames_bytes).unwrap();
            fs::write(self.staging_dir.join("imu.ndjson"), &imu_bytes).unwrap();
            Ok(CapturedSessionArtifacts {
                duration_seconds: 0.5,
                effective_fps: 30.0,
                frames_count: 1,
                imu_sample_count: 1,
                dropped_frames: 0,
                drop_events: Vec::new(),
                segments: vec![CapturedVideoSegment {
                    index: 0,
                    start_frame: 0,
                    end_frame: 1,
                    start_time_seconds: 0.0,
                    end_time_seconds: 0.5,
                    left_path: "video/left_00000.mp4".to_owned(),
                    left_bytes: left_bytes.len() as u64,
                    left_sha256: Some(sha256_hex(&left_bytes)),
                    right_path: "video/right_00000.mp4".to_owned(),
                    right_bytes: right_bytes.len() as u64,
                    right_sha256: Some(sha256_hex(&right_bytes)),
                }],
                frames_artifact: CapturedArtifact {
                    role: "frames.index".to_owned(),
                    path: "frames.ndjson".to_owned(),
                    media_type: "application/x-ndjson".to_owned(),
                    bytes: frames_bytes.len() as u64,
                    sha256: Some(sha256_hex(&frames_bytes)),
                },
                imu_artifact: CapturedArtifact {
                    role: "imu.samples".to_owned(),
                    path: "imu.ndjson".to_owned(),
                    media_type: "application/x-ndjson".to_owned(),
                    bytes: imu_bytes.len() as u64,
                    sha256: Some(sha256_hex(&imu_bytes)),
                },
                audio: CapturedAudioOutcome::NotRecorded {
                    requested_mode: "disabled".to_owned(),
                    reason: "user_disabled".to_owned(),
                },
                logs: Vec::new(),
                synced_fmp4: None,
            })
        }

        fn abort(self: Box<Self>) {}
    }

    struct StubCaptureBackend;
    impl CaptureBackend for StubCaptureBackend {
        fn is_camera_connected(&self) -> bool {
            true
        }
        fn camera_focus(&self) -> StorageResult<Option<CameraFocusStatus>> {
            Ok(None)
        }
        fn set_camera_focus(
            &self,
            _req: &CameraFocusSetRequest,
        ) -> StorageResult<CameraFocusStatus> {
            Err(StorageError::unsupported("camera_focus_unsupported", "n/a"))
        }
        fn begin_capture(
            &self,
            req: &BackendStartRequest,
        ) -> StorageResult<Box<dyn ActiveCaptureHandle>> {
            Ok(Box::new(StubCaptureHandle {
                staging_dir: req.staging_dir.clone(),
            }))
        }
        fn runtime_observation(&self) -> RuntimeObservation {
            RuntimeObservation::default_with_camera(true, None)
        }
    }

    #[test]
    fn start_capture_probes_once_batches_staging_writes_and_persists_hot_idempotency_to_wal() {
        let seq = FSM_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("miro-ego-fsm-unit-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let paths = DataVolumePaths::new(&root);
        let mut policy = VolumePolicy::production(1024 * 1024 * 1024, 100);
        policy.system_state_root = Some(root.clone());
        let probe = Arc::new(CountingVolumeProbe::new(&root));
        let vol = Arc::new(ExfatVolumeManager::with_probe(
            paths.clone(),
            policy,
            Arc::clone(&probe) as Arc<dyn VolumeProbe>,
        ));
        let _ = vol.ensure_layout().unwrap();
        let cat = Arc::new(BinarySessionCatalog::open(paths.clone()).unwrap());
        let backend: Arc<dyn CaptureBackend> = Arc::new(StubCaptureBackend);
        let coord = CaptureCoordinator::new(
            CoordinatorConfig::default(),
            Arc::clone(&vol),
            Arc::clone(&cat),
            Arc::clone(&backend),
        )
        .with_clock_probe(Arc::new(StaticClockProbe));

        // 1. start_capture with Idempotency-Key must probe /data ONCE and system ONCE.
        probe.reset_counts();
        let start_req = CaptureStartRequest::new_production();
        let started = coord
            .start_capture_for_principal(start_req.clone(), Some("k-start-1"), "op-1")
            .unwrap();
        assert!(!started.replayed);
        assert_eq!(probe.counts(), (1, 1));

        // Verify batched staging files exist and post-begin recording.json updated.
        let sid = started
            .value
            .snapshot
            .active_recording
            .as_ref()
            .unwrap()
            .recording_state
            .session_id
            .clone();
        let staging_dir = paths.staging_dir().join(format!("{sid}.partial"));
        assert!(staging_dir.join("capture.json").is_file());
        assert!(staging_dir.join("recording.json").is_file());
        assert!(staging_dir.join("logs/clock-calibration.json").is_file());
        let rec_doc: RecordingState =
            read_bounded_json(&staging_dir.join("recording.json"), 64 * 1024, 16).unwrap();
        assert!(rec_doc.state_revision >= 2);

        // set_safe_swap(None) short-circuited and store_idempotency wrote to WAL only.
        let json_path = paths.receipts_dir().join("coordinator-receipts.json");
        let wal_path = paths.receipts_dir().join("coordinator-receipts.wal");
        assert!(!json_path.exists());
        assert!(wal_path.is_file());

        // 2. Idempotent start replay requires ZERO volume/system probes.
        probe.reset_counts();
        let replayed = coord
            .start_capture_for_principal(start_req.clone(), Some("k-start-1"), "op-1")
            .unwrap();
        assert!(replayed.replayed);
        assert_eq!(probe.counts(), (0, 0));

        // 3. Pause & Resume with Idempotency-Key append to WAL without creating JSON snapshot.
        let paused = coord
            .pause_capture_for_principal(Some("k-pause-1"), "op-1")
            .unwrap();
        assert_eq!(paused.value.snapshot.device_state, "paused");
        let resumed = coord
            .resume_capture_for_principal(Some("k-resume-1"), "op-1")
            .unwrap();
        assert_eq!(resumed.value.snapshot.device_state, "recording");
        assert!(!json_path.exists());
        assert!(wal_path.is_file());

        // 4. capture_readiness_with_reserve reuses pre-probed capacity cleanly.
        let _ = coord
            .stop_capture(crate::coordinator::types::CaptureStopRequest::user(), None)
            .unwrap();
        probe.reset_counts();
        let (_info, cap, _meta) = vol.inspect_volume_and_capacity().unwrap();
        let reserve = vol.check_reserve_for_capacity(&cap).unwrap();
        let readiness = coord.capture_readiness_with_reserve(reserve).unwrap();
        assert!(readiness.allowed);
        assert_eq!(probe.counts(), (1, 1));

        // 5. Graceful close compacts WAL into coordinator-receipts.json and removes WAL.
        coord.close().unwrap();
        assert!(json_path.is_file());
        assert!(!wal_path.exists());

        // 6. Fresh coordinator after restart replays start/pause/resume receipts from disk.
        let coord2 = CaptureCoordinator::new(CoordinatorConfig::default(), vol, cat, backend);
        let replay_start = coord2
            .start_capture_for_principal(start_req, Some("k-start-1"), "op-1")
            .unwrap();
        assert!(replay_start.replayed);
        let replay_pause = coord2
            .pause_capture_for_principal(Some("k-pause-1"), "op-1")
            .unwrap();
        assert!(replay_pause.replayed);
        let replay_resume = coord2
            .resume_capture_for_principal(Some("k-resume-1"), "op-1")
            .unwrap();
        assert!(replay_resume.replayed);

        let _ = fs::remove_dir_all(&root);
    }

    struct RecordingMarkerSpyBackend {
        pre_begin_recording_ino_and_bytes: Mutex<Option<(u64, Vec<u8>)>>,
    }

    impl RecordingMarkerSpyBackend {
        fn new() -> Self {
            Self {
                pre_begin_recording_ino_and_bytes: Mutex::new(None),
            }
        }
    }

    impl CaptureBackend for RecordingMarkerSpyBackend {
        fn is_camera_connected(&self) -> bool {
            true
        }
        fn camera_focus(&self) -> StorageResult<Option<CameraFocusStatus>> {
            Ok(None)
        }
        fn set_camera_focus(
            &self,
            _req: &CameraFocusSetRequest,
        ) -> StorageResult<CameraFocusStatus> {
            Err(StorageError::unsupported("camera_focus_unsupported", "n/a"))
        }
        fn begin_capture(
            &self,
            req: &BackendStartRequest,
        ) -> StorageResult<Box<dyn ActiveCaptureHandle>> {
            let rec_path = req.staging_dir.join("recording.json");
            let ino = fs::metadata(&rec_path).unwrap().ino();
            let raw = fs::read(&rec_path).unwrap();
            *self.pre_begin_recording_ino_and_bytes.lock().unwrap() = Some((ino, raw));
            Ok(Box::new(StubCaptureHandle {
                staging_dir: req.staging_dir.clone(),
            }))
        }
        fn runtime_observation(&self) -> RuntimeObservation {
            RuntimeObservation::default_with_camera(true, None)
        }
    }

    #[test]
    fn start_capture_writes_recording_json_once_and_reuses_cached_volume_admission() {
        let seq = FSM_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "miro-ego-fsm-dedup-unit-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let paths = DataVolumePaths::new(&root);
        let mut policy = VolumePolicy::production(1024 * 1024 * 1024, 100);
        policy.system_state_root = Some(root.clone());
        let probe = Arc::new(CountingVolumeProbe::new(&root));
        let vol = Arc::new(ExfatVolumeManager::with_probe(
            paths.clone(),
            policy,
            Arc::clone(&probe) as Arc<dyn VolumeProbe>,
        ));
        let _ = vol.ensure_layout().unwrap();
        let cat = Arc::new(BinarySessionCatalog::open(paths.clone()).unwrap());
        let spy = Arc::new(RecordingMarkerSpyBackend::new());
        let backend: Arc<dyn CaptureBackend> = Arc::clone(&spy) as Arc<dyn CaptureBackend>;
        let coord = CaptureCoordinator::new(
            CoordinatorConfig::default(),
            Arc::clone(&vol),
            Arc::clone(&cat),
            Arc::clone(&backend),
        )
        .with_clock_probe(Arc::new(StaticClockProbe));

        // 1. Steady-state start_capture hits cached admission (0 physical identity probes)
        //    and writes recording.json ONCE before begin_capture() with ZERO post-begin rewrite.
        probe.reset_counts();
        let started = coord
            .start_capture_for_principal(CaptureStartRequest::new_production(), None, "op-1")
            .unwrap();
        assert_eq!(probe.counts(), (1, 1));
        assert_eq!(
            probe.physical_probe_count(),
            0,
            "steady-state start_capture must reuse cached volume admission"
        );

        let sid = started
            .value
            .snapshot
            .active_recording
            .as_ref()
            .unwrap()
            .recording_state
            .session_id
            .clone();
        let rec_path = paths
            .staging_dir()
            .join(format!("{sid}.partial"))
            .join("recording.json");
        let (pre_ino, pre_bytes) = spy
            .pre_begin_recording_ino_and_bytes
            .lock()
            .unwrap()
            .clone()
            .expect("recording.json must already exist when begin_capture runs");
        let post_ino = fs::metadata(&rec_path).unwrap().ino();
        let post_bytes = fs::read(&rec_path).unwrap();
        assert_eq!(
            post_ino, pre_ino,
            "recording.json must NOT be atomically rewritten after begin_capture()"
        );
        assert_eq!(post_bytes, pre_bytes);
        let rec_doc: RecordingState = serde_json::from_slice(&post_bytes).unwrap();
        assert_eq!(rec_doc.state, "recording");
        assert_eq!(rec_doc.state_revision, started.value.source_revision);

        // 2. SafeSwap stop invalidates cached volume admission; refreshing re-runs full validation.
        let _ = coord
            .stop_capture(
                crate::coordinator::types::CaptureStopRequest::safe_swap(),
                None,
            )
            .unwrap();
        probe.reset_counts();
        let _ = coord.refresh_volume_admission().unwrap();
        assert_eq!(probe.physical_probe_count(), 1);

        // 3. Subsequent start_capture hits fresh cache again (0 physical probes).
        probe.reset_counts();
        let _ = coord
            .start_capture_for_principal(CaptureStartRequest::new_production(), None, "op-1")
            .unwrap();
        assert_eq!(probe.physical_probe_count(), 0);
        let _ = coord
            .stop_capture(crate::coordinator::types::CaptureStopRequest::user(), None)
            .unwrap();

        // 4. write_new_staging_startup_file direct (exFAT) vs atomic (POSIX) behavior.
        let direct_path = root.join("startup-exfat.json");
        write_new_staging_startup_file(&direct_path, b"{\"x\":1}\n", true).unwrap();
        assert_eq!(fs::read(&direct_path).unwrap(), b"{\"x\":1}\n");
        assert_eq!(
            write_new_staging_startup_file(&direct_path, b"{\"x\":2}\n", true)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        let posix_path = root.join("startup-posix.json");
        write_new_staging_startup_file(&posix_path, b"{\"y\":2}\n", false).unwrap();
        assert_eq!(fs::read(&posix_path).unwrap(), b"{\"y\":2}\n");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn idempotency_does_not_replay_card_a_ram_receipts_after_safe_swap_or_blank_card_eject() {
        let seq = FSM_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "miro-ego-fsm-idem-swap-unit-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let paths = DataVolumePaths::new(&root);
        let mut policy = VolumePolicy::production(1024 * 1024 * 1024, 100);
        policy.system_state_root = Some(root.clone());
        let probe = Arc::new(CountingVolumeProbe::new(&root));
        let vol = Arc::new(ExfatVolumeManager::with_probe(
            paths.clone(),
            policy,
            Arc::clone(&probe) as Arc<dyn VolumeProbe>,
        ));
        let _ = vol.ensure_layout().unwrap();
        let cat = Arc::new(BinarySessionCatalog::open(paths.clone()).unwrap());
        let spy = Arc::new(RecordingMarkerSpyBackend::new());
        let backend: Arc<dyn CaptureBackend> = Arc::clone(&spy) as Arc<dyn CaptureBackend>;
        let coord = CaptureCoordinator::new(
            CoordinatorConfig::default(),
            Arc::clone(&vol),
            Arc::clone(&cat),
            Arc::clone(&backend),
        )
        .with_clock_probe(Arc::new(StaticClockProbe));

        // 1. Start capture with key K1 on Card A, then SafeSwap stop with key K_swap.
        let started = coord
            .start_capture_for_principal(
                CaptureStartRequest::new_production(),
                Some("k-start-a"),
                "op-1",
            )
            .unwrap();
        assert!(!started.replayed);
        let swapped = coord
            .stop_capture_for_principal(
                crate::coordinator::types::CaptureStopRequest::safe_swap(),
                Some("k-swap-a"),
                "op-1",
            )
            .unwrap();
        assert!(!swapped.replayed);
        assert!(vol.is_volume_released());

        // Retrying SafeSwap stop_capture with K_swap MUST still replay while volume is released!
        let swapped_retry = coord
            .stop_capture_for_principal(
                crate::coordinator::types::CaptureStopRequest::safe_swap(),
                Some("k-swap-a"),
                "op-1",
            )
            .unwrap();
        assert!(swapped_retry.replayed);

        // Retrying start_capture with K1 while released MUST NOT replay Card A's RAM receipt!
        let err_released = coord
            .start_capture_for_principal(
                CaptureStartRequest::new_production(),
                Some("k-start-a"),
                "op-1",
            )
            .unwrap_err();
        assert_eq!(err_released.code(), "volume_released");

        // 2. Now re-admit volume, start+stop a normal recording with key K2, then simulate an
        //    unannounced card eject / swap to a freshly formatted blank card (no volume.json):
        //    volume is NOT marked released, `.miro-ego/volume.json` is absent.
        let _ = coord.refresh_volume_admission().unwrap();
        let started_a2 = coord
            .start_capture_for_principal(
                CaptureStartRequest::new_production(),
                Some("k-start-a2"),
                "op-1",
            )
            .unwrap();
        assert!(!started_a2.replayed);
        let _ = coord
            .stop_capture(crate::coordinator::types::CaptureStopRequest::user(), None)
            .unwrap();

        fs::remove_file(paths.volume_metadata_file()).unwrap();
        // Start capture with Card A's key K2 while volume.json is missing must NOT replay Card A's
        // RAM receipt; it must fail closed with `volume_invalid`!
        let err_missing = coord
            .start_capture_for_principal(
                CaptureStartRequest::new_production(),
                Some("k-start-a2"),
                "op-1",
            )
            .unwrap_err();
        assert_eq!(err_missing.code(), "volume_invalid");

        // Now initialize a fresh Card B (new volume_id, no Card-A receipts): Card A's key K2
        // must start a brand-new session rather than replaying or merging Card A's receipts!
        let _ = fs::remove_dir_all(paths.receipts_dir());
        let _ = vol.ensure_layout().unwrap();
        let started_new = coord
            .start_capture_for_principal(
                CaptureStartRequest::new_production(),
                Some("k-start-a2"),
                "op-1",
            )
            .unwrap();
        assert!(
            !started_new.replayed,
            "fresh Card B must not replay Card A RAM receipt"
        );
        let old_sid = started_a2
            .value
            .snapshot
            .active_recording
            .as_ref()
            .unwrap()
            .recording_state
            .session_id
            .clone();
        let new_sid = started_new
            .value
            .snapshot
            .active_recording
            .as_ref()
            .unwrap()
            .recording_state
            .session_id
            .clone();
        assert_ne!(old_sid, new_sid);
        let _ = coord.stop_capture(crate::coordinator::types::CaptureStopRequest::user(), None);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn api_03_close_waits_for_inflight_phase_c_deletion_and_times_out_if_stuck() {
        use std::sync::atomic::AtomicBool;

        let seq = FSM_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("miro-ego-fsm-api03-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let paths = DataVolumePaths::new(&root);
        let mut policy = VolumePolicy::production(1024 * 1024 * 1024, 100);
        policy.system_state_root = Some(root.clone());
        let probe = Arc::new(CountingVolumeProbe::new(&root));
        let vol = Arc::new(ExfatVolumeManager::with_probe(
            paths.clone(),
            policy,
            Arc::clone(&probe) as Arc<dyn VolumeProbe>,
        ));
        let _ = vol.ensure_layout().unwrap();
        let cat = Arc::new(BinarySessionCatalog::open(paths.clone()).unwrap());
        let backend: Arc<dyn CaptureBackend> = Arc::new(StubCaptureBackend);
        let coord = Arc::new(
            CaptureCoordinator::new(
                CoordinatorConfig::default(),
                Arc::clone(&vol),
                Arc::clone(&cat),
                Arc::clone(&backend),
            )
            .with_clock_probe(Arc::new(StaticClockProbe)),
        );

        // Simulate an in-flight Phase C background deletion worker after `Deleting -> Idle`.
        {
            let mut guard = coord.state.lock().unwrap();
            assert_eq!(guard.phase, CapturePhase::Idle);
            guard.phase_c_deletions_in_flight = 1;
        }

        // 1. Short-timeout close must fail closed (`capture_busy`) without entering `Closing`.
        let err = coord
            .close_with_timeout(Duration::from_millis(30))
            .unwrap_err();
        assert_eq!(err.code(), "capture_busy");
        assert_eq!(coord.phase().unwrap(), CapturePhase::Idle);

        // 2. Full `close()` blocks until Phase C finishes and blocks new starts while draining.
        let closed = Arc::new(AtomicBool::new(false));
        let closed_worker = Arc::clone(&closed);
        let coord_worker = Arc::clone(&coord);
        let closer = thread::spawn(move || {
            let res = coord_worker.close();
            closed_worker.store(true, Ordering::Release);
            res
        });

        // Wait until `close()` has registered `closing_requested`.
        let deadline = Instant::now() + Duration::from_secs(2);
        while !coord.state.lock().unwrap().closing_requested {
            assert!(Instant::now() < deadline, "close() did not start waiting");
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !closed.load(Ordering::Acquire),
            "close() must not return Ok(()) while Phase C deletion is still in flight"
        );
        // New capture starts must be rejected while closing is draining.
        let start_err = coord
            .start_capture(CaptureStartRequest::new_production(), None)
            .unwrap_err();
        assert_eq!(start_err.code(), "coordinator_closing");

        // Now complete Phase C deletion and wake `phase_cv`.
        {
            let mut guard = coord.state.lock().unwrap();
            guard.phase_c_deletions_in_flight = 0;
            coord.phase_cv.notify_all();
        }
        closer.join().unwrap().unwrap();
        assert!(closed.load(Ordering::Acquire));
        assert_eq!(coord.phase().unwrap(), CapturePhase::Closing);
        assert_eq!(coord.open_handle_count(), 0);

        let _ = fs::remove_dir_all(&root);
    }
}
