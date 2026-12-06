//! Production implementation of [`GatewayBackend`] bridging all 7 workspace crates
//! (`miro-ego-core`, `miro-ego-storage`, `miro-ego-capture`, `miro-ego-api`, `miro-ego-network`,
//! `miro-ego-deploy`, and `miro-ego-hw`).

use super::clock::{ClockStateService, now_unix_secs};
use super::error_map::{
    map_deploy_error, map_hw_error, map_network_error, map_network_mutation_error,
    map_storage_error, network_mutation_unavailable,
};
use super::firmware::{
    DEFAULT_FIRMWARE_FORCE_CHECK_COOLDOWN, FIRMWARE_CHECK_CACHE_TTL, FirmwareRuntimeState,
    build_firmware_status_payload, format_firmware_status_from_parts, load_firmware_status_parts,
};
use super::native_capture::NativeCaptureBackend;
use super::web_assets::load_embedded_web_assets;
use super::{NoopHealthChecker, NoopSystemctlRunner, rfc3339_now_utc};
use async_trait::async_trait;
use bytes::Bytes;
use miro_ego_api::{
    ApiError, ApiResult, AuditEvent, CommandOutcome, EventReplayBuffer, GatewayBackend,
    H264PreviewHub, IdempotentCommand, ListLogsQuery, ListSessionsQuery, LogEtagCache,
    MjpegPreviewHub, NETWORK_MUTATION_SCOPE, NetworkEventReplayBuffer, OpenRepresentation,
    RawManifest, SecurityProfile, StaticAsset, TaskGuard, TaskTracker,
    open_safe_log_file_with_cache,
};
use miro_ego_core::config::{
    DeviceConfig, ImuSidecarMode, RECORDING_FORMAT_SCHEMA, RecordingFormatSettings, SecurityConfig,
    VideoLayout,
};
use miro_ego_core::ids::hex_encode;
use miro_ego_deploy::{
    CurlOtaTransport, DEFAULT_MANIFEST_TIMEOUT, DefaultOfflinePackageHook, DeployError,
    DeployRpcClient, OfflinePackageHook, OtaTransport, ReleaseManager, ReleaseManagerPaths,
    configured_release_channel, fetch_remote_release_manifest,
    fetch_remote_release_manifest_with_key_and_channel, is_newer_version, parse_semver_tuple,
    validate_commit_sha,
};
use miro_ego_hw::{SysfsLedController, VoiceController, VoiceCue, VoiceFeedback};
use miro_ego_network::{
    ApplyDesiredState, ControllerStatus, MdnsScheme, NetworkError, NetworkRpcClient,
    derive_rescue_identity,
};
use miro_ego_storage::coordinator::CAPTURE_TIMER_SET_SCHEMA;
use miro_ego_storage::volume::{
    PosixVolumeProbe, SYSTEM_RESERVE_BYTES, SYSTEM_RESERVE_INODES, VolumeProbe,
};
use miro_ego_storage::{
    ApiAuditEvent, AuditLogger, AuditWriteTarget, BinarySessionCatalog, CameraFocusSetRequest,
    CaptureBackend, CaptureCoordinator, CapturePhase, CaptureStartRequest, CaptureStopRequest,
    CaptureTimerSetRequest, ClockSyncProbe, DeleteSessionsRequest, ExfatVolumeManager, LogStore,
    StorageError, VolumeHandleLease, VolumeManager, open_manifest,
    open_verified_artifact_checked_with_volume,
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DEFAULT_NETWORK_MUTATION_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_NETWORK_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_NETWORK_HEALTH_TIMEOUT: Duration = Duration::from_millis(800);
const DEFAULT_DEPLOY_STATUS_TIMEOUT: Duration = Duration::from_secs(5);
const AUDIT_POLL_COALESCE_WINDOW: Duration = Duration::from_secs(30);
const AUDIT_POLL_COALESCE_MAX_COUNT: u64 = 20;
const AUDIT_POLL_COALESCE_MAX_KEYS: usize = 64;
const AUDIT_UNAUTH_COALESCE_WINDOW: Duration = Duration::from_secs(30);
/// Must exceed the total distinct `(operation_id, outcome)` unauth keys across all v1 routes (80)
/// so rotating across endpoints cannot bypass coalescing (`R2-API-01`).
const AUDIT_UNAUTH_COALESCE_MAX_KEYS: usize = 128;
const AUDIT_UNAUTH_OVERFLOW_OP: &str = "_overflow";
const AUDIT_WRITER_QUEUE_CAPACITY: usize = 256;
/// Queue slots strictly reserved for authenticated writes, SafeSwap `FlushAndClose`, and `Shutdown`
/// so fire-and-forget unauth writes can never saturate `AuditDiskWriter` (`R2-API-01`).
const AUDIT_WRITER_RESERVED_HEADROOM: usize = 64;
const DEVICE_RELEASE_STATUS_CACHE_TTL: Duration = Duration::from_secs(5);
const VOLUME_ID_CACHE_TTL: Duration = Duration::from_secs(5);
/// Default network status cache TTL aligned with idle supervisor cadence (`1 s` + grace, `R2-API-14`).
const NETWORK_STATUS_CACHE_TTL: Duration = Duration::from_millis(1500);
const NETWORK_STATUS_ACTIVE_TX_CACHE_TTL: Duration = Duration::from_millis(500);
const NETWORK_STATUS_RECORDING_CACHE_TTL: Duration = Duration::from_secs(5);
const COMPLETED_RPC_IDEMPOTENCY_CAPACITY: usize = 512;
const COMPLETED_RPC_IDEMPOTENCY_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const OFFLINE_FIRMWARE_LEASE_WATCH_MAX: Duration = Duration::from_secs(180);

/// Maximum Tokio blocking threads configured in `commands.rs` (`API-02`).
const MAX_BLOCKING_THREADS: usize = 40;
/// External download streaming workers bounded by `GatewayRuntimeConfig::max_concurrent_downloads`.
const DOWNLOAD_STREAM_BLOCKING_CONCURRENCY: usize = 8;

/// Bounded backend blocking-pool semaphores sized so the sum of ALL concurrent blocking tasks
/// (including `max_concurrent_downloads = 8`) stays strictly below `max_blocking_threads(40)`
/// (`API-02`), reserving dedicated blocking capacity for `stop_capture`, capture lifecycle control,
/// loopback health checks, and supervisor graceful teardown.
const IO_OPEN_CONCURRENCY: usize = 4;
/// Sub-cap for log file opening/hashing nested strictly inside `io_open_sem` (`API-07`) so log
/// hashing can never starve `/sessions` or artifact opens; adds 0 extra blocking threads.
const LOG_OPEN_CONCURRENCY: usize = 2;
const DELETE_SESSIONS_CONCURRENCY: usize = 2;
const STATUS_PROBE_CONCURRENCY: usize = 4;
const LOOPBACK_HEALTH_CONCURRENCY: usize = 2;
const CAPTURE_CONTROL_CONCURRENCY: usize = 2;
const CAPTURE_STOP_CONCURRENCY: usize = 1;
const DEVICE_CONFIG_WRITE_CONCURRENCY: usize = 2;
const FIRMWARE_BLOCKING_CONCURRENCY: usize = 2;
const FIRMWARE_CHECK_BLOCKING_CONCURRENCY: usize = 1;
const NETWORK_SCAN_CONCURRENCY: usize = 1;
const NETWORK_STATUS_CONCURRENCY: usize = 1;
const NETWORK_MUTATION_CONCURRENCY: usize = 2;
const CLOCK_RPC_CONCURRENCY: usize = 2;
const BACKGROUND_HELPER_CONCURRENCY: usize = 1;
const AUDIT_FALLBACK_BLOCKING_CONCURRENCY: usize = 1;

const TOTAL_BLOCKING_BUDGET: usize = DOWNLOAD_STREAM_BLOCKING_CONCURRENCY
    + IO_OPEN_CONCURRENCY
    + DELETE_SESSIONS_CONCURRENCY
    + STATUS_PROBE_CONCURRENCY
    + LOOPBACK_HEALTH_CONCURRENCY
    + CAPTURE_CONTROL_CONCURRENCY
    + CAPTURE_STOP_CONCURRENCY
    + DEVICE_CONFIG_WRITE_CONCURRENCY
    + FIRMWARE_BLOCKING_CONCURRENCY
    + FIRMWARE_CHECK_BLOCKING_CONCURRENCY
    + NETWORK_SCAN_CONCURRENCY
    + NETWORK_STATUS_CONCURRENCY
    + NETWORK_MUTATION_CONCURRENCY
    + CLOCK_RPC_CONCURRENCY
    + BACKGROUND_HELPER_CONCURRENCY
    + AUDIT_FALLBACK_BLOCKING_CONCURRENCY;

const _: () = assert!(LOG_OPEN_CONCURRENCY < IO_OPEN_CONCURRENCY);
const _: () = assert!(TOTAL_BLOCKING_BUDGET < MAX_BLOCKING_THREADS);

const BACKEND_SEMAPHORE_WAIT: Duration = Duration::from_millis(100);
const CAPTURE_CONTROL_SEMAPHORE_WAIT: Duration = Duration::from_millis(500);

type AuditPollKey = (Option<String>, String);
type AuditUnauthKey = (String, String);

fn is_coalesceable_poll_operation(operation_id: &str) -> bool {
    matches!(
        operation_id,
        "getCaptureStatus"
            | "getCaptureReadiness"
            | "getCaptureTimer"
            | "getDevice"
            | "getDeviceClock"
            | "inspectDeviceClock"
            | "getNetworkStatus"
            | "getPreview"
            | "getRecordingFormat"
            | "getVoice"
            | "listSessions"
            | "listLogs"
            | "getCurrentSafeSwapReceipt"
            | "firmwareStatus"
    )
}

fn is_unauthenticated_rejection(event: &ApiAuditEvent) -> bool {
    event.principal_id.is_none()
        && matches!(event.outcome.as_str(), "unauthorized" | "origin_forbidden")
}

struct PendingAuditPoll {
    event: ApiAuditEvent,
    count: u64,
    started_at: Instant,
}

struct AuditPollCoalescer {
    seen_initial: HashMap<AuditPollKey, Instant>,
    pending: HashMap<AuditPollKey, PendingAuditPoll>,
    seen_unauth: HashMap<AuditUnauthKey, Instant>,
    pending_unauth: HashMap<AuditUnauthKey, PendingAuditPoll>,
    last_write_durable: bool,
}

impl Default for AuditPollCoalescer {
    fn default() -> Self {
        Self {
            seen_initial: HashMap::new(),
            pending: HashMap::new(),
            seen_unauth: HashMap::new(),
            pending_unauth: HashMap::new(),
            last_write_durable: true,
        }
    }
}

enum AuditWriteReply {
    Async(tokio::sync::oneshot::Sender<ApiResult<bool>>),
    Sync(std::sync::mpsc::SyncSender<ApiResult<bool>>),
}

enum AuditWriteCmd {
    WriteBatch {
        events: Vec<ApiAuditEvent>,
        reply: Option<AuditWriteReply>,
    },
    FlushFallback {
        reply: Option<std::sync::mpsc::SyncSender<usize>>,
    },
    FlushAndClose {
        events: Vec<ApiAuditEvent>,
        reply: std::sync::mpsc::SyncSender<()>,
    },
    Shutdown {
        events: Vec<ApiAuditEvent>,
        flush_fallback: bool,
        close_file: bool,
        reply: std::sync::mpsc::SyncSender<()>,
    },
}

fn write_storage_events_direct(
    audit: &AuditLogger,
    volume: &ExfatVolumeManager,
    last_write_durable: &AtomicBool,
    events: &[ApiAuditEvent],
) -> ApiResult<bool> {
    if events.is_empty() {
        return Ok(last_write_durable.load(Ordering::Acquire) && !volume.is_volume_released());
    }
    let mut durable = !volume.is_volume_released();
    let mut first_err: Option<ApiError> = None;
    let write_res = if events.len() == 1 {
        audit.record(&events[0])
    } else {
        audit.record_batch(events)
    };
    match write_res {
        Ok(AuditWriteTarget::Disk) => {}
        Ok(AuditWriteTarget::MemoryFallback) => {
            durable = false;
        }
        Ok(AuditWriteTarget::Unavailable) => {
            durable = false;
            first_err = Some(ApiError::audit_unavailable());
        }
        Err(err) => {
            durable = false;
            first_err = Some(map_storage_error(err));
        }
    }
    last_write_durable.store(durable, Ordering::Release);
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(durable)
}

/// Dedicated bounded OS writer thread serializing all audit disk persistence off Tokio's
/// async worker and blocking pools (`API-11`).
///
/// Holds ONLY `Arc<AuditLogger>`, `Arc<ExfatVolumeManager>`, and `Arc<AtomicBool>` (never
/// `Arc<ProductionGatewayBackend>`) so there is no reference cycle on daemon teardown.
struct AuditDiskWriter {
    audit: Arc<AuditLogger>,
    volume: Arc<ExfatVolumeManager>,
    last_write_durable: Arc<AtomicBool>,
    shutting_down: Arc<AtomicBool>,
    fallback_blocking_sem: Arc<tokio::sync::Semaphore>,
    tx: Mutex<Option<tokio::sync::mpsc::Sender<AuditWriteCmd>>>,
    join_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl AuditDiskWriter {
    fn new(audit: Arc<AuditLogger>, volume: Arc<ExfatVolumeManager>) -> Self {
        let last_write_durable = Arc::new(AtomicBool::new(true));
        let shutting_down = Arc::new(AtomicBool::new(false));
        let fallback_blocking_sem = Arc::new(tokio::sync::Semaphore::new(
            AUDIT_FALLBACK_BLOCKING_CONCURRENCY,
        ));
        let (tx, mut rx) = tokio::sync::mpsc::channel::<AuditWriteCmd>(AUDIT_WRITER_QUEUE_CAPACITY);
        let audit_bg = Arc::clone(&audit);
        let volume_bg = Arc::clone(&volume);
        let durable_bg = Arc::clone(&last_write_durable);

        let spawned = std::thread::Builder::new()
            .name("miro-ego-audit-writer".to_owned())
            .spawn(move || {
                while let Some(cmd) = rx.blocking_recv() {
                    match cmd {
                        AuditWriteCmd::WriteBatch { events, reply } => {
                            let res = write_storage_events_direct(
                                &audit_bg,
                                &volume_bg,
                                &durable_bg,
                                &events,
                            );
                            if let Some(rep) = reply {
                                match rep {
                                    AuditWriteReply::Async(ch) => {
                                        let _ = ch.send(res);
                                    }
                                    AuditWriteReply::Sync(ch) => {
                                        let _ = ch.send(res);
                                    }
                                }
                            }
                        }
                        AuditWriteCmd::FlushFallback { reply } => {
                            let flushed = audit_bg.flush_fallback_to_disk().unwrap_or(0);
                            if let Some(ch) = reply {
                                let _ = ch.send(flushed);
                            }
                        }
                        AuditWriteCmd::FlushAndClose { events, reply } => {
                            let _ = write_storage_events_direct(
                                &audit_bg,
                                &volume_bg,
                                &durable_bg,
                                &events,
                            );
                            audit_bg.close_active_file();
                            let _ = reply.send(());
                        }
                        AuditWriteCmd::Shutdown {
                            events,
                            flush_fallback,
                            close_file,
                            reply,
                        } => {
                            let _ = write_storage_events_direct(
                                &audit_bg,
                                &volume_bg,
                                &durable_bg,
                                &events,
                            );
                            if flush_fallback {
                                let _ = audit_bg.flush_fallback_to_disk();
                            }
                            if close_file {
                                audit_bg.close_active_file();
                            }
                            let _ = reply.send(());
                            break;
                        }
                    }
                }
            });

        match spawned {
            Ok(handle) => Self {
                audit,
                volume,
                last_write_durable,
                shutting_down,
                fallback_blocking_sem,
                tx: Mutex::new(Some(tx)),
                join_handle: Mutex::new(Some(handle)),
            },
            Err(err) => {
                eprintln!(
                    "miro-ego: warning: failed to spawn audit writer thread ({err}); using offloaded fallback"
                );
                Self {
                    audit,
                    volume,
                    last_write_durable,
                    shutting_down,
                    fallback_blocking_sem,
                    tx: Mutex::new(None),
                    join_handle: Mutex::new(None),
                }
            }
        }
    }

    fn last_write_durable(&self) -> bool {
        self.last_write_durable.load(Ordering::Acquire)
    }

    fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    fn sender(&self) -> Option<tokio::sync::mpsc::Sender<AuditWriteCmd>> {
        self.tx.lock().ok().and_then(|g| g.clone())
    }

    /// Fire-and-forget non-blocking enqueue (for unauthenticated rejections). Preserves
    /// `AUDIT_WRITER_RESERVED_HEADROOM` queue slots for authenticated writes, SafeSwap barriers,
    /// and shutdown (`R2-API-01`), returning `Err(events)` so the caller folds them back into
    /// the coalescer without stalling HTTP workers, running sync disk I/O on async workers, or
    /// reopening audit files after shutdown (`API-06`).
    fn try_send_fire_and_forget(
        &self,
        events: Vec<ApiAuditEvent>,
    ) -> Result<(), Vec<ApiAuditEvent>> {
        if events.is_empty() || self.is_shutting_down() {
            return Ok(());
        }
        let Some(tx) = self.sender() else {
            return Err(events);
        };
        if tx.capacity() < AUDIT_WRITER_RESERVED_HEADROOM {
            return Err(events);
        }
        match tx.try_send(AuditWriteCmd::WriteBatch {
            events,
            reply: None,
        }) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(AuditWriteCmd::WriteBatch {
                events,
                ..
            })) => Err(events),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(AuditWriteCmd::WriteBatch {
                events,
                ..
            })) => {
                if self.is_shutting_down() {
                    Ok(())
                } else {
                    Err(events)
                }
            }
            Err(_) => Ok(()),
        }
    }

    /// Best-effort non-blocking enqueue for periodic supervisor audit flushes (`R2-API-01`, `API-06`).
    fn try_send_batch_nonblocking(
        &self,
        events: Vec<ApiAuditEvent>,
    ) -> Result<(), Vec<ApiAuditEvent>> {
        if events.is_empty() || self.is_shutting_down() {
            return Ok(());
        }
        let Some(tx) = self.sender() else {
            return Err(events);
        };
        match tx.try_send(AuditWriteCmd::WriteBatch {
            events,
            reply: None,
        }) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(AuditWriteCmd::WriteBatch {
                events,
                ..
            })) => Err(events),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(AuditWriteCmd::WriteBatch {
                events,
                ..
            })) => {
                if self.is_shutting_down() {
                    Ok(())
                } else {
                    Err(events)
                }
            }
            Err(_) => Ok(()),
        }
    }

    fn has_pending_fallback_or_open_file(&self) -> bool {
        if self.audit.has_open_file() {
            return true;
        }
        self.audit
            .fallback_stats()
            .map(|stats| stats.entry_count > 0)
            .unwrap_or(true)
    }

    /// Non-blocking fallback flush trigger used by `miro-ego-reserve-supervisor` so storage
    /// reserve enforcement can never stall waiting on `AuditDiskWriter` (`R2-API-01`, `API-06`).
    fn trigger_flush_fallback_nonblocking(&self) {
        if self.is_shutting_down() || !self.has_pending_fallback_or_open_file() {
            return;
        }
        let Some(tx) = self.sender() else {
            return;
        };
        let _ = tx.try_send(AuditWriteCmd::FlushFallback { reply: None });
    }

    async fn write_storage_events_offloaded(&self, events: Vec<ApiAuditEvent>) -> ApiResult<bool> {
        if self.is_shutting_down() {
            return Err(ApiError::audit_unavailable());
        }
        let audit = Arc::clone(&self.audit);
        let volume = Arc::clone(&self.volume);
        let last_write_durable = Arc::clone(&self.last_write_durable);
        let shutting_down = Arc::clone(&self.shutting_down);
        run_blocking_with_permit(
            &self.fallback_blocking_sem,
            BACKEND_SEMAPHORE_WAIT,
            ApiError::audit_unavailable,
            move || {
                if shutting_down.load(Ordering::Acquire) {
                    return Err(ApiError::audit_unavailable());
                }
                write_storage_events_direct(&audit, &volume, &last_write_durable, &events)
            },
        )
        .await
    }

    async fn send_batch_async(&self, events: Vec<ApiAuditEvent>) -> ApiResult<bool> {
        if self.is_shutting_down() {
            return Err(ApiError::audit_unavailable());
        }
        let Some(tx) = self.sender() else {
            return self.write_storage_events_offloaded(events).await;
        };
        let (rep_tx, rep_rx) = tokio::sync::oneshot::channel();
        if let Err(tokio::sync::mpsc::error::SendError(AuditWriteCmd::WriteBatch {
            events, ..
        })) = tx
            .send(AuditWriteCmd::WriteBatch {
                events,
                reply: Some(AuditWriteReply::Async(rep_tx)),
            })
            .await
        {
            return self.write_storage_events_offloaded(events).await;
        }
        rep_rx
            .await
            .unwrap_or_else(|_| Err(ApiError::audit_unavailable()))
    }

    fn enqueue_sync(&self, mut cmd: AuditWriteCmd) -> Result<(), AuditWriteCmd> {
        let Some(tx) = self.sender() else {
            return Err(cmd);
        };
        loop {
            match tx.try_send(cmd) {
                Ok(()) => return Ok(()),
                Err(tokio::sync::mpsc::error::TrySendError::Full(returned)) => {
                    cmd = returned;
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(returned)) => {
                    return Err(returned);
                }
            }
        }
    }

    fn send_batch_sync(&self, events: Vec<ApiAuditEvent>) -> ApiResult<bool> {
        let (rep_tx, rep_rx) = std::sync::mpsc::sync_channel(1);
        if let Err(AuditWriteCmd::WriteBatch { events, .. }) =
            self.enqueue_sync(AuditWriteCmd::WriteBatch {
                events,
                reply: Some(AuditWriteReply::Sync(rep_tx)),
            })
        {
            return write_storage_events_direct(
                &self.audit,
                &self.volume,
                &self.last_write_durable,
                &events,
            );
        }
        rep_rx
            .recv()
            .unwrap_or_else(|_| Err(ApiError::audit_unavailable()))
    }

    fn flush_fallback_sync(&self) -> usize {
        if !self.has_pending_fallback_or_open_file() {
            return 0;
        }
        let (rep_tx, rep_rx) = std::sync::mpsc::sync_channel(1);
        if self
            .enqueue_sync(AuditWriteCmd::FlushFallback {
                reply: Some(rep_tx),
            })
            .is_err()
        {
            return self.audit.flush_fallback_to_disk().unwrap_or(0);
        }
        rep_rx.recv().unwrap_or(0)
    }

    fn flush_and_close_sync(&self, events: Vec<ApiAuditEvent>) {
        let (rep_tx, rep_rx) = std::sync::mpsc::sync_channel(1);
        if let Err(AuditWriteCmd::FlushAndClose { events, .. }) =
            self.enqueue_sync(AuditWriteCmd::FlushAndClose {
                events,
                reply: rep_tx,
            })
        {
            let _ = write_storage_events_direct(
                &self.audit,
                &self.volume,
                &self.last_write_durable,
                &events,
            );
            self.audit.close_active_file();
            return;
        }
        let _ = rep_rx.recv();
    }

    fn shutdown_sync(&self, events: Vec<ApiAuditEvent>) {
        self.shutting_down.store(true, Ordering::Release);
        let tx_opt = self.tx.lock().ok().and_then(|mut g| g.take());
        if let Some(tx) = tx_opt {
            let (rep_tx, rep_rx) = std::sync::mpsc::sync_channel(1);
            let mut cmd = AuditWriteCmd::Shutdown {
                events,
                flush_fallback: true,
                close_file: true,
                reply: rep_tx,
            };
            let unsent = loop {
                match tx.try_send(cmd) {
                    Ok(()) => break None,
                    Err(tokio::sync::mpsc::error::TrySendError::Full(returned)) => {
                        cmd = returned;
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(returned)) => {
                        break Some(returned);
                    }
                }
            };
            if let Some(AuditWriteCmd::Shutdown { events, .. }) = unsent {
                let _ = write_storage_events_direct(
                    &self.audit,
                    &self.volume,
                    &self.last_write_durable,
                    &events,
                );
                let _ = self.audit.flush_fallback_to_disk();
                self.audit.close_active_file();
            } else {
                let _ = rep_rx.recv();
            }
        } else {
            let _ = write_storage_events_direct(
                &self.audit,
                &self.volume,
                &self.last_write_durable,
                &events,
            );
            let _ = self.audit.flush_fallback_to_disk();
            self.audit.close_active_file();
        }
        if let Ok(mut jg) = self.join_handle.lock()
            && let Some(handle) = jg.take()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for AuditDiskWriter {
    fn drop(&mut self) {
        self.shutting_down.store(true, Ordering::Release);
        if let Ok(mut g) = self.tx.lock() {
            let _ = g.take();
        }
        if let Ok(mut jg) = self.join_handle.lock()
            && let Some(handle) = jg.take()
        {
            let _ = handle.join();
        }
    }
}

struct CachedVolumeIdentity {
    cached_at: Instant,
    device_id: u64,
    mount_identity: String,
    volume_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NetworkStatusRevisionKey {
    authority_epoch: String,
    source_revision: u64,
    degraded_reason: Option<String>,
}

fn extract_network_revision_key(value: &Value) -> NetworkStatusRevisionKey {
    let authority_epoch = value
        .get("authority_epoch")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let source_revision = value
        .get("source_revision")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let degraded_reason = value
        .get("mutation_capability")
        .and_then(|c| c.get("disabled_reason"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    NetworkStatusRevisionKey {
        authority_epoch,
        source_revision,
        degraded_reason,
    }
}

fn network_status_materially_equal(a: &Value, b: &Value) -> bool {
    const FIELDS: [&str; 9] = [
        "schema",
        "authority_epoch",
        "source_revision",
        "saved",
        "verified",
        "desired",
        "observed",
        "transaction",
        "mutation_capability",
    ];
    FIELDS.iter().all(|k| a.get(*k) == b.get(*k))
}

struct CachedNetworkStatus {
    expires_at: Instant,
    revision: NetworkStatusRevisionKey,
    value: Value,
    /// Lazily encoded on `/api/v1/network` JSON reads and reused across polls while
    /// `(authority_epoch, source_revision)` and material status fields are unchanged (`R2-API-14`).
    json_bytes: Option<Bytes>,
}

type NetworkStatusInflightRx = tokio::sync::watch::Receiver<Option<ApiResult<Value>>>;

struct NetworkStatusInflightGuard {
    slot: Arc<Mutex<Option<NetworkStatusInflightRx>>>,
    tx: Option<tokio::sync::watch::Sender<Option<ApiResult<Value>>>>,
}

impl NetworkStatusInflightGuard {
    fn finish(mut self, result: ApiResult<Value>) {
        if let Ok(mut guard) = self.slot.lock() {
            *guard = None;
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(result));
        }
    }
}

impl Drop for NetworkStatusInflightGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            if let Ok(mut guard) = self.slot.lock() {
                *guard = None;
            }
            let _ = tx.send(Some(Err(network_busy_error(
                "network_busy",
                "in-flight network status refresh interrupted; retry",
            ))));
        }
    }
}

type FirmwareCheckInflightRx = tokio::sync::watch::Receiver<Option<ApiResult<Value>>>;

struct FirmwareCheckInflightGuard {
    slot: Arc<Mutex<Option<FirmwareCheckInflightRx>>>,
    tx: Option<tokio::sync::watch::Sender<Option<ApiResult<Value>>>>,
}

impl FirmwareCheckInflightGuard {
    fn finish(mut self, result: ApiResult<Value>) {
        if let Ok(mut guard) = self.slot.lock() {
            *guard = None;
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(result));
        }
    }
}

impl Drop for FirmwareCheckInflightGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            if let Ok(mut guard) = self.slot.lock() {
                *guard = None;
            }
            let _ = tx.send(Some(Err(firmware_busy_error())));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CompletedRpcKey {
    principal_id: String,
    scope: String,
    idempotency_key: String,
}

#[derive(Debug, Clone)]
struct CompletedRpcRecord {
    operation_id: String,
    request_hash: String,
    outcome: CommandOutcome,
    expires_at: Instant,
}

enum CompletedRpcLookup {
    Match { outcome: CommandOutcome },
    Conflict,
    Miss,
}

#[derive(Default)]
struct CompletedRpcIdempotencyCache {
    entries: HashMap<CompletedRpcKey, CompletedRpcRecord>,
    order: VecDeque<CompletedRpcKey>,
}

impl CompletedRpcIdempotencyCache {
    fn prune_expired(&mut self, now: Instant) {
        while let Some(front) = self.order.front() {
            let expired = self
                .entries
                .get(front)
                .is_none_or(|rec| rec.expires_at <= now);
            if expired {
                if let Some(k) = self.order.pop_front() {
                    self.entries.remove(&k);
                }
            } else {
                break;
            }
        }
    }

    fn lookup(
        &mut self,
        principal_id: &str,
        scope: &str,
        operation_id: &str,
        idempotency_key: &str,
        request_hash: &str,
    ) -> CompletedRpcLookup {
        let now = Instant::now();
        self.prune_expired(now);
        let key = CompletedRpcKey {
            principal_id: principal_id.to_owned(),
            scope: scope.to_owned(),
            idempotency_key: idempotency_key.to_owned(),
        };
        let Some(rec) = self.entries.get(&key) else {
            return CompletedRpcLookup::Miss;
        };
        if rec.operation_id == operation_id && rec.request_hash == request_hash {
            CompletedRpcLookup::Match {
                outcome: rec.outcome.clone(),
            }
        } else {
            CompletedRpcLookup::Conflict
        }
    }

    fn record(
        &mut self,
        principal_id: &str,
        scope: &str,
        operation_id: &str,
        idempotency_key: &str,
        request_hash: &str,
        outcome: CommandOutcome,
    ) {
        let now = Instant::now();
        self.prune_expired(now);
        let key = CompletedRpcKey {
            principal_id: principal_id.to_owned(),
            scope: scope.to_owned(),
            idempotency_key: idempotency_key.to_owned(),
        };
        if self.entries.contains_key(&key) {
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                let _ = self.order.remove(pos);
            }
        } else {
            while self.entries.len() >= COMPLETED_RPC_IDEMPOTENCY_CAPACITY {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(
            key,
            CompletedRpcRecord {
                operation_id: operation_id.to_owned(),
                request_hash: request_hash.to_owned(),
                outcome,
                expires_at: now + COMPLETED_RPC_IDEMPOTENCY_TTL,
            },
        );
    }
}

struct CachedReleaseStatus {
    cached_at: Instant,
    current_commit: Option<String>,
    current_version: Option<String>,
}

/// Configuration knobs for constructing a [`ProductionGatewayBackend`].
#[derive(Clone)]
pub struct ProductionBackendConfig {
    pub device_config: DeviceConfig,
    pub software_commit: String,
    pub network_socket: Option<PathBuf>,
    pub run_dir: Option<PathBuf>,
    pub deploy_socket: Option<PathBuf>,
    pub release_paths: ReleaseManagerPaths,
    pub enable_h264_preview: bool,
    pub mock_mode: bool,
    pub voice_controller: Option<Arc<VoiceController>>,
    pub indicator: Option<Arc<SysfsLedController>>,
    pub ota_manifest_url: Option<String>,
    pub ota_transport: Arc<dyn OtaTransport>,
    /// Optional explicit trusted Ed25519 public key for hermetic OTA integration tests.
    /// Production configurations always leave this `None` so `DEP-07` dev-key rejection applies.
    pub ota_trusted_pubkey: Option<[u8; 32]>,
    /// Minimum cooldown between forced firmware update checks (`?force=true`, `API-05`).
    pub firmware_force_check_cooldown: Duration,
}

impl ProductionBackendConfig {
    pub fn from_device_config(device_config: DeviceConfig) -> Self {
        Self {
            device_config,
            software_commit: option_env!("MIRO_EGO_GIT_COMMIT")
                .map(str::to_owned)
                .filter(|s| {
                    (40..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
                })
                .unwrap_or_else(|| "0".repeat(40)),
            network_socket: Some(PathBuf::from(miro_ego_network::DEFAULT_CONTROL_SOCKET_PATH)),
            run_dir: None,
            deploy_socket: std::env::var_os("MIRO_EGO_DEPLOY_SOCKET").map(PathBuf::from),
            release_paths: ReleaseManagerPaths::canonical(),
            enable_h264_preview: false,
            mock_mode: false,
            voice_controller: None,
            indicator: None,
            ota_manifest_url: None,
            ota_transport: Arc::new(CurlOtaTransport::default()),
            ota_trusted_pubkey: None,
            firmware_force_check_cooldown: DEFAULT_FIRMWARE_FORCE_CHECK_COOLDOWN,
        }
    }

    pub(super) fn mdns_scheme(&self) -> MdnsScheme {
        match self.device_config.security {
            SecurityConfig::Customer { .. } => MdnsScheme::Https,
            SecurityConfig::Lab { .. } => MdnsScheme::Http,
        }
    }
}

/// Complete production implementation of [`GatewayBackend`] bridging all 7 workspace crates.
pub struct ProductionGatewayBackend {
    pub(super) config: ProductionBackendConfig,
    coordinator: Arc<CaptureCoordinator>,
    capture_backend: Option<Arc<dyn CaptureBackend>>,
    native_capture: Option<Arc<NativeCaptureBackend>>,
    volume: Arc<ExfatVolumeManager>,
    catalog: Arc<BinarySessionCatalog>,
    audit: Arc<AuditLogger>,
    audit_coalescer: Mutex<AuditPollCoalescer>,
    audit_writer: AuditDiskWriter,
    logs: Arc<LogStore>,
    network_client: Option<NetworkRpcClient>,
    network_probe_client: Option<NetworkRpcClient>,
    network_controller_healthy: Arc<AtomicBool>,
    cached_network_status: Arc<Mutex<Option<CachedNetworkStatus>>>,
    network_status_inflight: Arc<Mutex<Option<NetworkStatusInflightRx>>>,
    firmware_check_inflight: Arc<Mutex<Option<FirmwareCheckInflightRx>>>,
    completed_rpc_idempotency: Mutex<CompletedRpcIdempotencyCache>,
    deploy_client: Option<DeployRpcClient>,
    deploy_status_client: Option<DeployRpcClient>,
    release_manager: Arc<ReleaseManager>,
    cached_volume_id: Arc<Mutex<Option<CachedVolumeIdentity>>>,
    cached_release_status: Arc<Mutex<Option<CachedReleaseStatus>>>,
    firmware_blocking_sem: Arc<tokio::sync::Semaphore>,
    firmware_check_blocking_sem: Arc<tokio::sync::Semaphore>,
    network_scan_sem: Arc<tokio::sync::Semaphore>,
    network_status_sem: Arc<tokio::sync::Semaphore>,
    network_mutation_sem: Arc<tokio::sync::Semaphore>,
    clock_rpc_sem: Arc<tokio::sync::Semaphore>,
    io_open_sem: Arc<tokio::sync::Semaphore>,
    log_open_sem: Arc<tokio::sync::Semaphore>,
    delete_sessions_sem: Arc<tokio::sync::Semaphore>,
    status_probe_sem: Arc<tokio::sync::Semaphore>,
    loopback_health_sem: Arc<tokio::sync::Semaphore>,
    capture_control_sem: Arc<tokio::sync::Semaphore>,
    capture_stop_sem: Arc<tokio::sync::Semaphore>,
    device_config_write_sem: Arc<tokio::sync::Semaphore>,
    background_helper_sem: Arc<tokio::sync::Semaphore>,
    bg_tasks: Arc<TaskTracker>,
    capture_active_tx: tokio::sync::watch::Sender<bool>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    mjpeg_hub: Arc<MjpegPreviewHub>,
    h264_hub: Option<Arc<H264PreviewHub>>,
    capture_events: Arc<EventReplayBuffer>,
    network_events: Arc<NetworkEventReplayBuffer>,
    log_etag_cache: Arc<LogEtagCache>,
    clock: Arc<ClockStateService>,
    announced_device_ready: Arc<AtomicBool>,
    voice_fallback_volume: Mutex<u8>,
    firmware: Arc<Mutex<FirmwareRuntimeState>>,
    web_assets: HashMap<String, StaticAsset>,
}

impl ProductionGatewayBackend {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: ProductionBackendConfig,
        coordinator: Arc<CaptureCoordinator>,
        volume: Arc<ExfatVolumeManager>,
        catalog: Arc<BinarySessionCatalog>,
        audit: Arc<AuditLogger>,
        logs: Arc<LogStore>,
        mjpeg_hub: Arc<MjpegPreviewHub>,
        h264_hub: Option<Arc<H264PreviewHub>>,
    ) -> Self {
        let network_client = config
            .network_socket
            .as_ref()
            .map(|sock| NetworkRpcClient::new(sock).with_timeout(DEFAULT_NETWORK_MUTATION_TIMEOUT));
        let network_probe_client = config
            .network_socket
            .as_ref()
            .map(|sock| NetworkRpcClient::new(sock).with_timeout(DEFAULT_NETWORK_PROBE_TIMEOUT));

        let run_dir = config.run_dir.clone().or_else(|| {
            config
                .network_socket
                .as_ref()
                .and_then(|sock| sock.parent())
                .filter(|parent| !parent.as_os_str().is_empty())
                .map(Path::to_path_buf)
        });
        let clock = Arc::new(ClockStateService::new(
            run_dir,
            network_probe_client,
            network_client,
            !config.mock_mode,
        ));
        Self::new_with_clock(
            config,
            coordinator,
            volume,
            catalog,
            audit,
            logs,
            mjpeg_hub,
            h264_hub,
            clock,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn new_with_clock(
        config: ProductionBackendConfig,
        coordinator: Arc<CaptureCoordinator>,
        volume: Arc<ExfatVolumeManager>,
        catalog: Arc<BinarySessionCatalog>,
        audit: Arc<AuditLogger>,
        logs: Arc<LogStore>,
        mjpeg_hub: Arc<MjpegPreviewHub>,
        h264_hub: Option<Arc<H264PreviewHub>>,
        clock: Arc<ClockStateService>,
    ) -> Self {
        let network_client = config
            .network_socket
            .as_ref()
            .map(|sock| NetworkRpcClient::new(sock).with_timeout(DEFAULT_NETWORK_MUTATION_TIMEOUT));
        let network_probe_client = config
            .network_socket
            .as_ref()
            .map(|sock| NetworkRpcClient::new(sock).with_timeout(DEFAULT_NETWORK_PROBE_TIMEOUT));
        let initial_network_healthy = config.network_socket.as_ref().is_some_and(|sock| {
            let client = NetworkRpcClient::new(sock).with_timeout(DEFAULT_NETWORK_HEALTH_TIMEOUT);
            match tokio::runtime::Handle::try_current() {
                Ok(handle)
                    if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread =>
                {
                    tokio::task::block_in_place(|| client.health().is_ok())
                }
                _ => client.health().is_ok(),
            }
        });
        let network_controller_healthy = Arc::new(AtomicBool::new(initial_network_healthy));

        let deploy_client = config
            .deploy_socket
            .as_ref()
            .map(|sock| DeployRpcClient::new(sock).with_timeout(Duration::from_secs(30)));
        let deploy_status_client = config
            .deploy_socket
            .as_ref()
            .map(|sock| DeployRpcClient::new(sock).with_timeout(DEFAULT_DEPLOY_STATUS_TIMEOUT));

        let release_manager = Arc::new(ReleaseManager::new(
            config.release_paths.clone(),
            Arc::new(NoopSystemctlRunner),
            Arc::new(NoopHealthChecker),
        ));

        let audit_writer = AuditDiskWriter::new(Arc::clone(&audit), Arc::clone(&volume));
        let initial_capture_active = coordinator.phase().is_ok_and(CapturePhase::is_busy);
        let (capture_active_tx, _capture_active_rx) =
            tokio::sync::watch::channel(initial_capture_active);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        Self {
            config,
            coordinator,
            capture_backend: None,
            native_capture: None,
            volume,
            catalog,
            audit,
            audit_coalescer: Mutex::new(AuditPollCoalescer::default()),
            audit_writer,
            logs,
            network_client,
            network_probe_client,
            network_controller_healthy,
            cached_network_status: Arc::new(Mutex::new(None)),
            network_status_inflight: Arc::new(Mutex::new(None)),
            firmware_check_inflight: Arc::new(Mutex::new(None)),
            completed_rpc_idempotency: Mutex::new(CompletedRpcIdempotencyCache::default()),
            deploy_client,
            deploy_status_client,
            release_manager,
            cached_volume_id: Arc::new(Mutex::new(None)),
            cached_release_status: Arc::new(Mutex::new(None)),
            firmware_blocking_sem: Arc::new(tokio::sync::Semaphore::new(
                FIRMWARE_BLOCKING_CONCURRENCY,
            )),
            firmware_check_blocking_sem: Arc::new(tokio::sync::Semaphore::new(
                FIRMWARE_CHECK_BLOCKING_CONCURRENCY,
            )),
            network_scan_sem: Arc::new(tokio::sync::Semaphore::new(NETWORK_SCAN_CONCURRENCY)),
            network_status_sem: Arc::new(tokio::sync::Semaphore::new(NETWORK_STATUS_CONCURRENCY)),
            network_mutation_sem: Arc::new(tokio::sync::Semaphore::new(
                NETWORK_MUTATION_CONCURRENCY,
            )),
            clock_rpc_sem: Arc::new(tokio::sync::Semaphore::new(CLOCK_RPC_CONCURRENCY)),
            io_open_sem: Arc::new(tokio::sync::Semaphore::new(IO_OPEN_CONCURRENCY)),
            log_open_sem: Arc::new(tokio::sync::Semaphore::new(LOG_OPEN_CONCURRENCY)),
            delete_sessions_sem: Arc::new(tokio::sync::Semaphore::new(DELETE_SESSIONS_CONCURRENCY)),
            status_probe_sem: Arc::new(tokio::sync::Semaphore::new(STATUS_PROBE_CONCURRENCY)),
            loopback_health_sem: Arc::new(tokio::sync::Semaphore::new(LOOPBACK_HEALTH_CONCURRENCY)),
            capture_control_sem: Arc::new(tokio::sync::Semaphore::new(CAPTURE_CONTROL_CONCURRENCY)),
            capture_stop_sem: Arc::new(tokio::sync::Semaphore::new(CAPTURE_STOP_CONCURRENCY)),
            device_config_write_sem: Arc::new(tokio::sync::Semaphore::new(
                DEVICE_CONFIG_WRITE_CONCURRENCY,
            )),
            background_helper_sem: Arc::new(tokio::sync::Semaphore::new(
                BACKGROUND_HELPER_CONCURRENCY,
            )),
            bg_tasks: TaskTracker::new(),
            capture_active_tx,
            shutdown_tx,
            shutdown_rx,
            mjpeg_hub,
            h264_hub,
            capture_events: Arc::new(EventReplayBuffer::default()),
            network_events: Arc::new(NetworkEventReplayBuffer::default()),
            log_etag_cache: Arc::new(LogEtagCache::default()),
            clock,
            announced_device_ready: Arc::new(AtomicBool::new(false)),
            voice_fallback_volume: Mutex::new(80),
            firmware: Arc::new(Mutex::new(FirmwareRuntimeState::default())),
            web_assets: load_embedded_web_assets(),
        }
    }

    /// Broadcast live capture-active state to active artifact downloads (`API-09`).
    pub fn set_capture_active(&self, active: bool) {
        let _ = self.capture_active_tx.send_if_modified(|cur| {
            if *cur == active {
                false
            } else {
                *cur = active;
                true
            }
        });
    }

    /// Signal backend background tasks (lease watchers, deferred network flushes) to cancel
    /// immediately during graceful daemon shutdown (`API-03`).
    pub fn signal_shutdown(&self) {
        let _ = self.shutdown_tx.send_if_modified(|cur| {
            if *cur {
                false
            } else {
                *cur = true;
                true
            }
        });
    }

    /// Wait up to `timeout` for all tracked detached backend tasks to exit cleanly (`API-03`).
    pub async fn drain_background_tasks(&self, timeout: Duration) -> bool {
        self.bg_tasks.drain(timeout).await
    }

    pub fn with_capture_backend(mut self, capture_backend: Arc<dyn CaptureBackend>) -> Self {
        self.capture_backend = Some(capture_backend);
        self
    }

    pub(super) fn with_native_capture(mut self, native: Option<Arc<NativeCaptureBackend>>) -> Self {
        self.native_capture = native;
        self
    }

    pub(super) fn native_capture(&self) -> Option<&Arc<NativeCaptureBackend>> {
        self.native_capture.as_ref()
    }

    pub fn coordinator(&self) -> &Arc<CaptureCoordinator> {
        &self.coordinator
    }

    pub fn volume(&self) -> &Arc<ExfatVolumeManager> {
        &self.volume
    }

    pub fn catalog(&self) -> &Arc<BinarySessionCatalog> {
        &self.catalog
    }

    pub fn audit(&self) -> &Arc<AuditLogger> {
        &self.audit
    }

    pub fn indicator(&self) -> Option<&Arc<SysfsLedController>> {
        self.config.indicator.as_ref()
    }

    pub fn voice_controller(&self) -> Option<&Arc<VoiceController>> {
        self.config.voice_controller.as_ref()
    }

    pub fn is_device_clock_ready(&self) -> bool {
        !self.coordinator.requires_clock_sync() || self.clock.snapshot().source.is_synchronized()
    }

    pub fn has_announced_device_ready(&self) -> bool {
        self.announced_device_ready.load(Ordering::Acquire)
    }

    pub fn announce_device_ready_once(&self) {
        if let Some(voice) = self.voice_controller()
            && !self.announced_device_ready.swap(true, Ordering::AcqRel)
        {
            let _ = voice.play_cue(VoiceCue::DeviceReady);
        }
    }

    pub(super) fn network_probe_client(&self) -> Option<NetworkRpcClient> {
        self.network_probe_client.clone()
    }

    pub(super) fn set_network_controller_healthy(&self, healthy: bool) {
        self.network_controller_healthy
            .store(healthy, Ordering::Release);
    }

    fn require_network_scan_client(&self) -> ApiResult<NetworkRpcClient> {
        self.network_client.clone().ok_or_else(|| {
            ApiError::service_unavailable(
                "network_controller_unavailable",
                "network control socket is not configured",
            )
            .with_header("Retry-After", "1")
            .with_error_code_header()
        })
    }

    fn require_network_mutation_client(&self) -> ApiResult<NetworkRpcClient> {
        self.network_client.clone().ok_or_else(|| {
            network_mutation_unavailable("not_enabled", "network control socket is not configured")
        })
    }

    pub(super) fn invalidate_cached_volume_id(&self) {
        if let Ok(mut guard) = self.cached_volume_id.lock() {
            *guard = None;
        }
    }

    #[cfg(test)]
    pub(super) fn update_cached_network_status(&self, value: Value) {
        let tx_active = value
            .get("transaction")
            .and_then(|t| t.get("current"))
            .is_some_and(|c| !c.is_null());
        let ttl = if tx_active {
            NETWORK_STATUS_ACTIVE_TX_CACHE_TTL
        } else if matches!(
            self.coordinator.phase().ok(),
            Some(CapturePhase::Recording | CapturePhase::Paused)
        ) {
            NETWORK_STATUS_RECORDING_CACHE_TTL
        } else {
            NETWORK_STATUS_CACHE_TTL
        };
        self.update_cached_network_status_with_ttl(value, ttl);
    }

    /// Update the network status cache without eagerly serializing JSON (`R2-API-14`).
    /// Preserves any already-encoded `json_bytes` when `(authority_epoch, source_revision)` and
    /// material status fields are unchanged; otherwise defers `serde_json::to_vec` until an
    /// HTTP `/api/v1/network` reader requests JSON bytes.
    pub(super) fn update_cached_network_status_with_ttl(&self, value: Value, ttl: Duration) {
        let revision = extract_network_revision_key(&value);
        let expires_at = Instant::now() + ttl.max(Duration::from_millis(100));
        if let Ok(mut guard) = self.cached_network_status.lock() {
            let preserved_bytes = guard.as_ref().and_then(|prev| {
                if prev.revision == revision && network_status_materially_equal(&prev.value, &value)
                {
                    prev.json_bytes.clone()
                } else {
                    None
                }
            });
            *guard = Some(CachedNetworkStatus {
                expires_at,
                revision,
                value,
                json_bytes: preserved_bytes,
            });
        }
    }

    pub(super) fn invalidate_cached_network_status(&self) {
        if let Ok(mut guard) = self.cached_network_status.lock() {
            *guard = None;
        }
    }

    fn drain_all_pending_sorted<K>(
        pending: &mut HashMap<K, PendingAuditPoll>,
    ) -> Vec<ApiAuditEvent> {
        let mut entries: Vec<PendingAuditPoll> = pending.drain().map(|(_, p)| p).collect();
        entries.sort_by_key(|p| p.started_at);
        entries
            .into_iter()
            .map(|mut p| {
                p.event.poll_count = Some(p.count);
                p.event
            })
            .collect()
    }

    fn drain_expired_sorted<K: Clone + Eq + std::hash::Hash>(
        pending: &mut HashMap<K, PendingAuditPoll>,
        now: Instant,
        window: Duration,
    ) -> Vec<ApiAuditEvent> {
        let expired_keys: Vec<K> = pending
            .iter()
            .filter(|(_, p)| now.saturating_duration_since(p.started_at) >= window)
            .map(|(k, _)| k.clone())
            .collect();
        let mut entries: Vec<PendingAuditPoll> = expired_keys
            .into_iter()
            .filter_map(|k| pending.remove(&k))
            .collect();
        entries.sort_by_key(|p| p.started_at);
        entries
            .into_iter()
            .map(|mut p| {
                p.event.poll_count = Some(p.count);
                p.event
            })
            .collect()
    }

    fn drain_all_coalesced_locked(guard: &mut AuditPollCoalescer) -> Vec<ApiAuditEvent> {
        guard.seen_initial.clear();
        guard.seen_unauth.clear();
        let mut out = Self::drain_all_pending_sorted(&mut guard.pending);
        out.extend(Self::drain_all_pending_sorted(&mut guard.pending_unauth));
        out
    }

    fn fold_unauth_backpressure(&self, events: Vec<ApiAuditEvent>, now: Instant) {
        let Ok(mut guard) = self.audit_coalescer.lock() else {
            return;
        };
        for mut ev in events {
            let add_count = ev.poll_count.take().unwrap_or(1);
            let mut key = (ev.operation_id.clone(), ev.outcome.clone());
            if !guard.pending_unauth.contains_key(&key)
                && guard.pending_unauth.len() >= AUDIT_UNAUTH_COALESCE_MAX_KEYS
            {
                key = (AUDIT_UNAUTH_OVERFLOW_OP.to_owned(), ev.outcome.clone());
                ev.operation_id = AUDIT_UNAUTH_OVERFLOW_OP.to_owned();
            }
            if let Some(existing) = guard.pending_unauth.get_mut(&key) {
                existing.count = existing.count.saturating_add(add_count);
                existing.event.recorded_at = ev.recorded_at;
                existing.event.request_id = ev.request_id;
            } else {
                guard.pending_unauth.insert(
                    key,
                    PendingAuditPoll {
                        event: ev,
                        count: add_count,
                        started_at: now,
                    },
                );
            }
        }
    }

    fn drain_expired_coalesced_at(&self, now: Instant) -> Vec<ApiAuditEvent> {
        let volume_released = self.volume.is_volume_released();
        let Ok(mut guard) = self.audit_coalescer.lock() else {
            return Vec::new();
        };
        guard
            .seen_initial
            .retain(|_, ts| now.saturating_duration_since(*ts) < AUDIT_POLL_COALESCE_WINDOW);
        guard
            .seen_unauth
            .retain(|_, ts| now.saturating_duration_since(*ts) < AUDIT_UNAUTH_COALESCE_WINDOW);
        let mut batch = if volume_released {
            guard.last_write_durable = false;
            guard.seen_initial.clear();
            Self::drain_all_pending_sorted(&mut guard.pending)
        } else {
            Self::drain_expired_sorted(&mut guard.pending, now, AUDIT_POLL_COALESCE_WINDOW)
        };
        batch.extend(Self::drain_expired_sorted(
            &mut guard.pending_unauth,
            now,
            AUDIT_UNAUTH_COALESCE_WINDOW,
        ));
        batch
    }

    fn flush_expired_coalesced_audit_at(&self, now: Instant) -> usize {
        let to_flush = self.drain_expired_coalesced_at(now);
        let count = to_flush.len();
        if count > 0 {
            let durable = self.audit_writer.send_batch_sync(to_flush).unwrap_or(false);
            if let Ok(mut guard) = self.audit_coalescer.lock() {
                guard.last_write_durable = durable;
                if !durable {
                    guard.seen_initial.clear();
                }
            }
        }
        count
    }

    /// Non-blocking 1 Hz supervisor audit maintenance (`R2-API-01`): flushes expired coalesced
    /// entries and triggers RAM fallback drain via `try_send` so `miro-ego-reserve-supervisor`
    /// never blocks waiting on `AuditDiskWriter` or slow exFAT I/O.
    pub(super) fn tick_periodic_audit_flush_nonblocking(&self) {
        let now = Instant::now();
        let to_flush = self.drain_expired_coalesced_at(now);
        if !to_flush.is_empty()
            && let Err(unsent) = self.audit_writer.try_send_batch_nonblocking(to_flush)
        {
            let mut unauth = Vec::new();
            if let Ok(mut guard) = self.audit_coalescer.lock() {
                for mut ev in unsent {
                    if is_unauthenticated_rejection(&ev) {
                        unauth.push(ev);
                    } else {
                        let add_count = ev.poll_count.take().unwrap_or(1);
                        let key = (ev.principal_id.clone(), ev.operation_id.clone());
                        if let Some(existing) = guard.pending.get_mut(&key) {
                            existing.count = existing.count.saturating_add(add_count);
                        } else if guard.pending.len() < AUDIT_POLL_COALESCE_MAX_KEYS {
                            guard.pending.insert(
                                key,
                                PendingAuditPoll {
                                    event: ev,
                                    count: add_count,
                                    started_at: now - AUDIT_POLL_COALESCE_WINDOW,
                                },
                            );
                        }
                    }
                }
            }
            if !unauth.is_empty() {
                self.fold_unauth_backpressure(unauth, now);
            }
        }
        self.audit_writer.trigger_flush_fallback_nonblocking();
    }

    /// Flush only expired (`>= 30s`) coalesced poll and unauthenticated rejection audit entries
    /// to the background writer (called periodically by the 1 Hz supervisor).
    pub fn flush_expired_coalesced_audit(&self) {
        let _ = self.flush_expired_coalesced_audit_at(Instant::now());
    }

    /// Flush RAM audit fallback records to disk on the dedicated audit writer thread.
    pub fn flush_fallback_to_disk(&self) -> usize {
        self.audit_writer.flush_fallback_sync()
    }

    /// Flush ALL pending coalesced audit entries (and wait for the FIFO background writer queue
    /// to commit them to disk).
    pub fn flush_all_coalesced_audit(&self) {
        let to_flush: Vec<ApiAuditEvent> = self
            .audit_coalescer
            .lock()
            .ok()
            .map(|mut guard| Self::drain_all_coalesced_locked(&mut guard))
            .unwrap_or_default();
        let had_events = !to_flush.is_empty();
        let durable = self.audit_writer.send_batch_sync(to_flush).unwrap_or(false);
        if had_events && let Ok(mut guard) = self.audit_coalescer.lock() {
            guard.last_write_durable = durable;
            if !durable {
                guard.seen_initial.clear();
            }
        }
    }

    /// Flush ALL pending coalesced audit entries, drain queued background writes, and close the
    /// active audit file descriptor synchronously (called by the SafeSwap volume release hook).
    pub fn flush_all_and_close_audit(&self) {
        let to_flush: Vec<ApiAuditEvent> = self
            .audit_coalescer
            .lock()
            .ok()
            .map(|mut guard| {
                guard.last_write_durable = false;
                Self::drain_all_coalesced_locked(&mut guard)
            })
            .unwrap_or_default();
        self.audit_writer.flush_and_close_sync(to_flush);
    }

    /// Drain all pending coalesced audit entries, flush RAM fallback to disk, close the active
    /// audit file descriptor, and join the background writer thread cleanly on daemon shutdown.
    pub fn shutdown_audit_writer(&self) {
        let to_flush: Vec<ApiAuditEvent> = self
            .audit_coalescer
            .lock()
            .ok()
            .map(|mut guard| Self::drain_all_coalesced_locked(&mut guard))
            .unwrap_or_default();
        self.audit_writer.shutdown_sync(to_flush);
    }

    /// Alias for [`Self::flush_all_coalesced_audit`].
    pub fn flush_coalesced_audit(&self) {
        self.flush_all_coalesced_audit();
    }

    /// Classify an incoming audit event under the in-memory coalescer lock (microseconds, zero
    /// disk I/O), returning `(to_write, coalesced_in_memory, is_unauth)`.
    fn prepare_audit_batch(
        &self,
        event: AuditEvent,
        now: Instant,
    ) -> (Vec<ApiAuditEvent>, bool, bool) {
        let mut storage_event = ApiAuditEvent {
            schema: event.schema,
            recorded_at: event.recorded_at,
            request_id: event.request_id,
            principal_id: event.principal_id,
            operation_id: event.operation_id,
            poll_count: None,
            resource_id: event.resource_id,
            outcome: event.outcome,
        };

        let is_unauth = is_unauthenticated_rejection(&storage_event);
        let volume_released = self.volume.is_volume_released();
        let writer_durable = self.audit_writer.last_write_durable();

        let mut to_write: Vec<ApiAuditEvent> = Vec::with_capacity(2);
        let mut coalesced = false;

        if let Ok(mut guard) = self.audit_coalescer.lock() {
            if !writer_durable {
                guard.last_write_durable = false;
            }
            guard
                .seen_initial
                .retain(|_, ts| now.saturating_duration_since(*ts) < AUDIT_POLL_COALESCE_WINDOW);
            guard
                .seen_unauth
                .retain(|_, ts| now.saturating_duration_since(*ts) < AUDIT_UNAUTH_COALESCE_WINDOW);

            if is_unauth {
                // API-02 / R2-API-01: Coalesce unauthenticated rejections per `(operation_id, outcome)`
                // within `AUDIT_UNAUTH_COALESCE_WINDOW` (strictly window-based, never flushing
                // legitimate authenticated polls). Never evict unexpired `seen_unauth` keys; fold
                // any keys past `AUDIT_UNAUTH_COALESCE_MAX_KEYS` into a fixed `("_overflow", outcome)`
                // bucket so rotating across endpoints cannot bypass coalescing.
                let mut key = (
                    storage_event.operation_id.clone(),
                    storage_event.outcome.clone(),
                );
                if !guard.seen_unauth.contains_key(&key)
                    && guard.seen_unauth.len() >= AUDIT_UNAUTH_COALESCE_MAX_KEYS
                {
                    key = (
                        AUDIT_UNAUTH_OVERFLOW_OP.to_owned(),
                        storage_event.outcome.clone(),
                    );
                    storage_event.operation_id = AUDIT_UNAUTH_OVERFLOW_OP.to_owned();
                }
                if !guard.seen_unauth.contains_key(&key) {
                    if let Some(mut prev) = guard.pending_unauth.remove(&key) {
                        prev.event.poll_count = Some(prev.count);
                        to_write.push(prev.event);
                    }
                    guard.seen_unauth.insert(key, now);
                    to_write.push(storage_event);
                } else {
                    let can_coalesce = guard.pending_unauth.get(&key).is_some_and(|pending| {
                        now.saturating_duration_since(pending.started_at)
                            < AUDIT_UNAUTH_COALESCE_WINDOW
                    });
                    if can_coalesce {
                        if let Some(pending) = guard.pending_unauth.get_mut(&key) {
                            pending.count = pending.count.saturating_add(1);
                            pending.event.recorded_at = storage_event.recorded_at;
                            pending.event.request_id = storage_event.request_id;
                            coalesced = true;
                        }
                    } else {
                        if let Some(mut prev) = guard.pending_unauth.remove(&key) {
                            prev.event.poll_count = Some(prev.count);
                            to_write.push(prev.event);
                        }
                        if !guard.pending_unauth.contains_key(&key)
                            && guard.pending_unauth.len() >= AUDIT_UNAUTH_COALESCE_MAX_KEYS
                        {
                            key = (
                                AUDIT_UNAUTH_OVERFLOW_OP.to_owned(),
                                storage_event.outcome.clone(),
                            );
                            storage_event.operation_id = AUDIT_UNAUTH_OVERFLOW_OP.to_owned();
                        }
                        if let Some(existing) = guard.pending_unauth.get_mut(&key) {
                            existing.count = existing.count.saturating_add(1);
                            existing.event.recorded_at = storage_event.recorded_at;
                            existing.event.request_id = storage_event.request_id;
                        } else {
                            guard.pending_unauth.insert(
                                key,
                                PendingAuditPoll {
                                    event: storage_event,
                                    count: 1,
                                    started_at: now,
                                },
                            );
                        }
                        if to_write.is_empty() {
                            coalesced = true;
                        }
                    }
                }
            } else {
                let candidate_poll = !volume_released
                    && is_coalesceable_poll_operation(&storage_event.operation_id)
                    && storage_event.outcome == "allowed"
                    && storage_event.resource_id.is_none();

                if candidate_poll && guard.last_write_durable {
                    let key = (
                        storage_event.principal_id.clone(),
                        storage_event.operation_id.clone(),
                    );
                    let had_initial = guard.seen_initial.contains_key(&key);
                    if !had_initial {
                        if let Some(mut prev) = guard.pending.remove(&key) {
                            prev.event.poll_count = Some(prev.count);
                            to_write.push(prev.event);
                        }
                        if guard.seen_initial.len() >= AUDIT_POLL_COALESCE_MAX_KEYS
                            && let Some(oldest_key) = guard
                                .seen_initial
                                .iter()
                                .min_by_key(|(_, ts)| **ts)
                                .map(|(k, _)| k.clone())
                        {
                            guard.seen_initial.remove(&oldest_key);
                        }
                        guard.seen_initial.insert(key, now);
                        to_write.push(storage_event);
                    } else {
                        let can_coalesce_existing =
                            guard.pending.get(&key).is_some_and(|pending| {
                                now.saturating_duration_since(pending.started_at)
                                    < AUDIT_POLL_COALESCE_WINDOW
                                    && pending.count < AUDIT_POLL_COALESCE_MAX_COUNT
                            });
                        if can_coalesce_existing {
                            if let Some(pending) = guard.pending.get_mut(&key) {
                                pending.count += 1;
                                pending.event.recorded_at = storage_event.recorded_at;
                                pending.event.request_id = storage_event.request_id;
                                coalesced = true;
                            }
                        } else {
                            if let Some(mut prev) = guard.pending.remove(&key) {
                                prev.event.poll_count = Some(prev.count);
                                to_write.push(prev.event);
                            }
                            if guard.pending.len() >= AUDIT_POLL_COALESCE_MAX_KEYS
                                && let Some(oldest_key) = guard
                                    .pending
                                    .iter()
                                    .min_by_key(|(_, p)| p.started_at)
                                    .map(|(k, _)| k.clone())
                                && let Some(mut evicted) = guard.pending.remove(&oldest_key)
                            {
                                evicted.event.poll_count = Some(evicted.count);
                                to_write.push(evicted.event);
                            }
                            guard.pending.insert(
                                key,
                                PendingAuditPoll {
                                    event: storage_event,
                                    count: 1,
                                    started_at: now,
                                },
                            );
                            if to_write.is_empty() {
                                coalesced = true;
                            }
                        }
                    }
                } else {
                    to_write.extend(Self::drain_all_pending_sorted(&mut guard.pending));
                    if volume_released {
                        guard.last_write_durable = false;
                        guard.seen_initial.clear();
                    }
                    to_write.push(storage_event);
                }
            }
        } else {
            to_write.push(storage_event);
        }

        (to_write, coalesced, is_unauth)
    }

    fn update_durability_after_write(&self, durable: bool) -> Vec<ApiAuditEvent> {
        if let Ok(mut guard) = self.audit_coalescer.lock() {
            guard.last_write_durable = durable;
            if !durable {
                guard.seen_initial.clear();
                return Self::drain_all_pending_sorted(&mut guard.pending);
            }
        }
        Vec::new()
    }

    async fn record_audit_durable_at_async(
        &self,
        event: AuditEvent,
        now: Instant,
    ) -> ApiResult<bool> {
        let (to_write, coalesced, is_unauth) = self.prepare_audit_batch(event, now);
        if coalesced && to_write.is_empty() {
            return Ok(true);
        }
        if is_unauth {
            if let Err(dropped) = self.audit_writer.try_send_fire_and_forget(to_write) {
                self.fold_unauth_backpressure(dropped, now);
            }
            return Ok(self.audit_writer.last_write_durable());
        }

        let res = self.audit_writer.send_batch_async(to_write).await;
        let durable = matches!(res, Ok(true));
        let extra = self.update_durability_after_write(durable);
        if !extra.is_empty() {
            let extra_res = self.audit_writer.send_batch_async(extra).await;
            return match (res, extra_res) {
                (Err(err), _) => Err(err),
                (Ok(_), Err(err)) => Err(err),
                (Ok(d1), Ok(d2)) => Ok(d1 && d2),
            };
        }
        res
    }

    fn record_audit_durable_at(&self, event: AuditEvent, now: Instant) -> ApiResult<bool> {
        let (to_write, coalesced, is_unauth) = self.prepare_audit_batch(event, now);
        if coalesced && to_write.is_empty() {
            return Ok(true);
        }
        let res = self.audit_writer.send_batch_sync(to_write);
        if is_unauth {
            return res;
        }
        let durable = matches!(res, Ok(true));
        let extra = self.update_durability_after_write(durable);
        if !extra.is_empty() {
            let extra_res = self.audit_writer.send_batch_sync(extra);
            return match (res, extra_res) {
                (Err(err), _) => Err(err),
                (Ok(_), Err(err)) => Err(err),
                (Ok(d1), Ok(d2)) => Ok(d1 && d2),
            };
        }
        res
    }
}

pub(super) fn controller_status_to_openapi(
    status: &ControllerStatus,
    device_id: &str,
    listen_port: u16,
    mdns_scheme: MdnsScheme,
) -> Value {
    let mut observed = serde_json::to_value(&status.observed).unwrap_or_else(|_| {
        json!({
            "ap": {
                "state": "unavailable",
                "interface": Value::Null,
                "addresses": [],
                "peer_or_ssid": Value::Null,
            },
            "wifi_client": {
                "state": "unavailable",
                "interface": Value::Null,
                "addresses": [],
                "peer_or_ssid": Value::Null,
            },
            "wired": {
                "state": "unavailable",
                "interface": Value::Null,
                "addresses": [],
                "peer_or_ssid": Value::Null,
            },
            "default_route": "none",
            "mdns": {
                "hostname": "miro-ego.local",
                "service": miro_ego_network::MDNS_SERVICE_TYPE,
                "aliases": [mdns_scheme.alias_service_type()],
                "port": listen_port.max(1),
            },
            "devices": [],
        })
    });

    if let Some(obs_obj) = observed.as_object_mut() {
        let rescue_ssid = status
            .rescue_ssid
            .clone()
            .or_else(|| derive_rescue_identity(device_id).ok().map(|(ssid, _)| ssid));
        if let Some(ap_obj) = obs_obj.get_mut("ap").and_then(Value::as_object_mut) {
            let needs_ssid = ap_obj.get("peer_or_ssid").is_none_or(Value::is_null);
            if needs_ssid {
                if let Some(ssid) = rescue_ssid {
                    ap_obj.insert("peer_or_ssid".to_owned(), Value::String(ssid));
                }
            }
        }
        if let Some(mdns_obj) = obs_obj.get_mut("mdns").and_then(Value::as_object_mut) {
            if mdns_obj.get("port").and_then(Value::as_u64).unwrap_or(0) == 0 {
                mdns_obj.insert("port".to_owned(), json!(listen_port.max(1)));
            }
        }
    }

    json!({
        "schema": miro_ego_network::NETWORK_STATUS_SCHEMA,
        "authority_epoch": status.authority_epoch,
        "source_revision": status.source_revision,
        "observed_at": rfc3339_now_utc(),
        "saved": status.saved,
        "verified": status.verified,
        "desired": status.desired,
        "observed": observed,
        "transaction": status.transaction,
        "mutation_capability": status.capability,
        "concurrency_capability": {
            "rescue_ap_required": true,
            "same_phy_ap_sta": "supported",
            "exclusive_client_failure_timeout_seconds": 10,
            "max_managed_interfaces": 1,
            "max_ap_interfaces": 1,
        }
    })
}

pub fn degraded_network_status(device_id: &str, listen_port: u16, disabled_reason: &str) -> Value {
    degraded_network_status_with_scheme(device_id, listen_port, MdnsScheme::Http, disabled_reason)
}

pub fn degraded_network_status_with_scheme(
    device_id: &str,
    listen_port: u16,
    mdns_scheme: MdnsScheme,
    disabled_reason: &str,
) -> Value {
    let rescue_ssid = derive_rescue_identity(device_id)
        .ok()
        .map(|(ssid, _)| Value::String(ssid))
        .unwrap_or(Value::Null);
    let normalized_reason = match disabled_reason {
        "not_enabled"
        | "auth_profile_unavailable"
        | "controller_unavailable"
        | "network_manager_unavailable"
        | "rescue_ap_not_validated"
        | "capture_active"
        | "recovery_required"
        | "maintenance_window_closed"
        | "unsupported_concurrency" => disabled_reason,
        "network_controller_not_configured" => "not_enabled",
        _ => "controller_unavailable",
    };
    json!({
        "schema": miro_ego_network::NETWORK_STATUS_SCHEMA,
        "authority_epoch": "00000000-0000-4000-8000-000000000000",
        "source_revision": 0,
        "observed_at": rfc3339_now_utc(),
        "saved": false,
        "verified": false,
        "desired": {
            "mode": "hotspot",
            "wifi_client": Value::Null,
            "ethernet": Value::Null,
        },
        "observed": {
            "ap": {
                "state": "unavailable",
                "interface": Value::Null,
                "addresses": [],
                "peer_or_ssid": rescue_ssid,
            },
            "wifi_client": {
                "state": "unavailable",
                "interface": Value::Null,
                "addresses": [],
                "peer_or_ssid": Value::Null,
            },
            "wired": {
                "state": "unavailable",
                "interface": Value::Null,
                "addresses": [],
                "peer_or_ssid": Value::Null,
            },
            "default_route": "none",
            "mdns": {
                "hostname": "miro-ego.local",
                "service": miro_ego_network::MDNS_SERVICE_TYPE,
                "aliases": [mdns_scheme.alias_service_type()],
                "port": listen_port.max(1),
            },
            "devices": [],
        },
        "transaction": {
            "current": Value::Null,
            "latest": Value::Null,
        },
        "mutation_capability": {
            "enabled": false,
            "disabled_reason": normalized_reason,
            "operations": ["apply", "retry", "forget"],
            "idempotency_key_required": true,
            "secret_handling": "opaque_credential_reference_only",
            "active_state_policy": "idle_only",
        },
        "concurrency_capability": {
            "rescue_ap_required": true,
            "same_phy_ap_sta": "unverified",
            "exclusive_client_failure_timeout_seconds": 10,
            "max_managed_interfaces": 1,
            "max_ap_interfaces": 1,
        }
    })
}

/// Acquire an `OwnedSemaphorePermit` with bounded wait and move it INSIDE the `spawn_blocking`
/// closure so client disconnects never release the concurrency slot before the blocking OS thread
/// exits (`API-01`, `API-02`).
async fn run_blocking_with_permit<F, T>(
    sem: &Arc<tokio::sync::Semaphore>,
    wait_timeout: Duration,
    busy_err: impl FnOnce() -> ApiError,
    f: F,
) -> ApiResult<T>
where
    F: FnOnce() -> ApiResult<T> + Send + 'static,
    T: Send + 'static,
{
    let Ok(Ok(permit)) = tokio::time::timeout(wait_timeout, Arc::clone(sem).acquire_owned()).await
    else {
        return Err(busy_err());
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|err| ApiError::internal("task_join_failed", format!("blocking task failed: {err}")))?
}

fn encode_json_bytes<T: serde::Serialize>(value: &T, label: &str) -> ApiResult<Bytes> {
    serde_json::to_vec(value)
        .map(Bytes::from)
        .map_err(|err| ApiError::internal("serialize_failed", format!("serialize {label}: {err}")))
}

fn storage_busy_error() -> ApiError {
    ApiError::service_unavailable(
        "storage_busy",
        "too many concurrent storage I/O operations; retry later",
    )
    .with_header("Retry-After", "1")
    .with_error_code_header()
}

fn clock_busy_error() -> ApiError {
    ApiError::service_unavailable(
        "clock_busy",
        "too many concurrent clock requests; retry later",
    )
    .with_header("Retry-After", "1")
    .with_error_code_header()
}

fn network_busy_error(code: &str, msg: &str) -> ApiError {
    ApiError::service_unavailable(code, msg)
        .with_header("Retry-After", "1")
        .with_error_code_header()
}

fn firmware_busy_error() -> ApiError {
    ApiError::service_unavailable("firmware_busy", "firmware control channel is busy")
        .with_header("Retry-After", "1")
        .with_error_code_header()
}

fn status_probe_busy_error() -> ApiError {
    ApiError::service_unavailable(
        "status_busy",
        "too many concurrent status probe requests; retry later",
    )
    .with_header("Retry-After", "1")
    .with_error_code_header()
}

fn capture_control_busy_error() -> ApiError {
    ApiError::service_unavailable(
        "capture_control_busy",
        "capture control channel is busy; retry later",
    )
    .with_header("Retry-After", "1")
    .with_error_code_header()
}

fn device_config_busy_error() -> ApiError {
    ApiError::service_unavailable(
        "device_busy",
        "too many concurrent device configuration requests; retry later",
    )
    .with_header("Retry-After", "1")
    .with_error_code_header()
}

#[derive(Serialize)]
struct DeviceIdentityView {
    device_id: String,
    device_label: String,
}

#[derive(Serialize)]
struct DeviceBuildView {
    package_version: String,
    commit: String,
    build_id: String,
}

#[derive(Serialize)]
struct CalibrationCaptureView {
    supported: bool,
    enabled: bool,
    disabled_reason: Option<&'static str>,
    required_video_layout: &'static str,
}

#[derive(Serialize)]
struct DeviceCapabilitiesView {
    capture: bool,
    preview: bool,
    preview_h264: bool,
    diagnostic_logs: bool,
    range_download: bool,
    network_mutation: bool,
    session_list: bool,
    session_detail: bool,
    artifact_download: bool,
    capture_status: bool,
    session_deletion: bool,
    calibration_capture: CalibrationCaptureView,
}

#[derive(Serialize)]
struct DeviceStorageView {
    volume_id: String,
    total_bytes: u64,
    available_bytes: u64,
    writable: bool,
}

#[derive(Serialize)]
struct DeviceInfoResponse {
    schema: &'static str,
    device: DeviceIdentityView,
    hardware_fingerprint: String,
    api_version: &'static str,
    build: DeviceBuildView,
    security_profile: &'static str,
    capabilities: DeviceCapabilitiesView,
    storage: DeviceStorageView,
    runtime: Value,
}

#[allow(clippy::too_many_arguments)]
fn build_device_info_response_blocking(
    cfg: DeviceConfig,
    volume: Arc<ExfatVolumeManager>,
    coordinator: Arc<CaptureCoordinator>,
    release_manager: Arc<ReleaseManager>,
    cached_volume_id: Arc<Mutex<Option<CachedVolumeIdentity>>>,
    cached_release_status: Arc<Mutex<Option<CachedReleaseStatus>>>,
    fallback_commit: String,
    preview_h264: bool,
    network_controller_healthy: Arc<AtomicBool>,
    security_profile: SecurityProfile,
) -> ApiResult<DeviceInfoResponse> {
    let released = volume.is_volume_released();
    let (vol_cap, volume_id) = if released {
        if let Ok(mut guard) = cached_volume_id.lock() {
            *guard = None;
        }
        (None, "00000000-0000-4000-8000-000000000000".to_owned())
    } else {
        let cached = cached_volume_id.lock().ok().and_then(|g| {
            g.as_ref()
                .map(|c| (c.device_id, c.mount_identity.clone(), c.volume_id.clone()))
        });
        if let Some((cached_dev, cached_mnt, cached_vid)) = cached {
            match volume.inspect_capacity_checked().ok() {
                Some(cap) if cap.device_id == cached_dev && cap.mount_identity == cached_mnt => {
                    (Some(cap), cached_vid)
                }
                Some(cap) => {
                    let meta_vid = volume.read_metadata().ok().map(|m| m.volume_id);
                    if let Ok(mut guard) = cached_volume_id.lock() {
                        *guard = meta_vid.as_ref().map(|vid| CachedVolumeIdentity {
                            cached_at: Instant::now(),
                            device_id: cap.device_id,
                            mount_identity: cap.mount_identity.clone(),
                            volume_id: vid.clone(),
                        });
                    }
                    let vid = meta_vid
                        .unwrap_or_else(|| "00000000-0000-4000-8000-000000000000".to_owned());
                    (Some(cap), vid)
                }
                None => {
                    if let Ok(mut guard) = cached_volume_id.lock() {
                        *guard = None;
                    }
                    let vid = volume
                        .read_metadata()
                        .ok()
                        .map(|m| m.volume_id)
                        .unwrap_or_else(|| "00000000-0000-4000-8000-000000000000".to_owned());
                    (None, vid)
                }
            }
        } else {
            match volume.inspect_volume_and_capacity().ok() {
                Some((_info, cap, meta)) => {
                    let meta_vid = meta.map(|m| m.volume_id);
                    if let Some(ref vid) = meta_vid
                        && let Ok(mut guard) = cached_volume_id.lock()
                    {
                        *guard = Some(CachedVolumeIdentity {
                            cached_at: Instant::now(),
                            device_id: cap.device_id,
                            mount_identity: cap.mount_identity.clone(),
                            volume_id: vid.clone(),
                        });
                    }
                    let vid = meta_vid
                        .unwrap_or_else(|| "00000000-0000-4000-8000-000000000000".to_owned());
                    (Some(cap), vid)
                }
                None => {
                    let vid = volume
                        .read_metadata()
                        .ok()
                        .map(|m| m.volume_id)
                        .unwrap_or_else(|| "00000000-0000-4000-8000-000000000000".to_owned());
                    (None, vid)
                }
            }
        }
    };
    let writable = vol_cap.is_some();
    let status = coordinator.capture_status().map_err(map_storage_error)?;
    let phase = coordinator.phase().ok();
    let phase_busy = phase.is_some_and(CapturePhase::is_busy);

    let (cached_commit, cached_pkg_version) = {
        let now = Instant::now();
        let hit = cached_release_status.lock().ok().and_then(|g| {
            g.as_ref()
                .filter(|c| {
                    now.saturating_duration_since(c.cached_at) < DEVICE_RELEASE_STATUS_CACHE_TTL
                })
                .map(|c| (c.current_commit.clone(), c.current_version.clone()))
        });
        if let Some(vals) = hit {
            vals
        } else {
            let deploy = release_manager.status().ok();
            let cur = deploy.as_ref().and_then(|d| d.current.clone());
            let ver = deploy.as_ref().and_then(|d| d.current_version.clone());
            if let Ok(mut guard) = cached_release_status.lock() {
                *guard = Some(CachedReleaseStatus {
                    cached_at: now,
                    current_commit: cur.clone(),
                    current_version: ver.clone(),
                });
            }
            (cur, ver)
        }
    };
    let commit = cached_commit.unwrap_or(fallback_commit);
    let pkg_version = cached_pkg_version.unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
    let network_mutation = network_controller_healthy.load(Ordering::Acquire);

    let camera_connected = status
        .snapshot
        .runtime
        .get("camera")
        .and_then(|c| c.get("state"))
        .and_then(Value::as_str)
        != Some("disconnected");
    let active_state = matches!(
        status.snapshot.device_state.as_str(),
        "recording" | "paused" | "finalizing" | "encoding" | "verifying"
    );
    let (cal_enabled, cal_disabled_reason) = if !camera_connected {
        (false, Some("hardware_unavailable"))
    } else if phase_busy || active_state {
        (false, Some("maintenance_or_capture_busy"))
    } else {
        let policy = volume.policy();
        let recording_reserve_ok = vol_cap.as_ref().is_some_and(|cap| {
            cap.available_bytes >= policy.minimum_available_bytes
                && cap.available_inodes >= policy.minimum_available_inodes
        });
        let storage_ready = writable
            && matches!(phase, Some(CapturePhase::Idle))
            && status.snapshot.device_state != "blocked"
            && recording_reserve_ok
            && match &policy.system_state_root {
                Some(state_root) => {
                    PosixVolumeProbe
                        .probe_system(state_root)
                        .is_ok_and(|(avail, inodes)| {
                            avail >= SYSTEM_RESERVE_BYTES && inodes >= SYSTEM_RESERVE_INODES
                        })
                }
                None => true,
            };
        if !storage_ready {
            (false, Some("storage_unavailable"))
        } else {
            (true, None)
        }
    };

    Ok(DeviceInfoResponse {
        schema: "miro-ego.device.v1",
        device: DeviceIdentityView {
            device_id: cfg.device.device_id,
            device_label: cfg.device.device_label,
        },
        hardware_fingerprint: cfg.device.hardware_fingerprint,
        api_version: "1.0",
        build: DeviceBuildView {
            build_id: format!("miro-ego-{pkg_version}-rust"),
            package_version: pkg_version,
            commit,
        },
        security_profile: security_profile.as_str(),
        capabilities: DeviceCapabilitiesView {
            capture: true,
            preview: true,
            preview_h264,
            diagnostic_logs: true,
            range_download: true,
            network_mutation,
            session_list: true,
            session_detail: true,
            artifact_download: true,
            capture_status: true,
            session_deletion: true,
            calibration_capture: CalibrationCaptureView {
                supported: true,
                enabled: cal_enabled,
                disabled_reason: cal_disabled_reason,
                required_video_layout: "split-eyes",
            },
        },
        storage: DeviceStorageView {
            volume_id,
            total_bytes: vol_cap.as_ref().map(|v| v.total_bytes).unwrap_or(0),
            available_bytes: vol_cap.as_ref().map(|v| v.available_bytes).unwrap_or(0),
            writable,
        },
        runtime: status.snapshot.runtime,
    })
}

fn spawn_offline_firmware_lease_watcher(
    lease: VolumeHandleLease,
    task_id: String,
    deploy_status_client: Option<DeployRpcClient>,
    release_manager: Arc<ReleaseManager>,
    helper_sem: Arc<tokio::sync::Semaphore>,
    task_guard: TaskGuard,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        let _task_guard = task_guard;
        let _lease = lease;
        let deadline = Instant::now() + OFFLINE_FIRMWARE_LEASE_WATCH_MAX;
        loop {
            if *shutdown_rx.borrow() {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        return;
                    }
                }
            }
            if *shutdown_rx.borrow() || Instant::now() >= deadline {
                return;
            }
            let rm = Arc::clone(&release_manager);
            let client = deploy_status_client.clone();
            let expected_id = task_id.clone();
            // API-06: Run both `read_public_firmware_status()` and `client.status()` inside a
            // bounded `spawn_blocking` task rather than executing sync disk reads on async workers.
            let finished = run_blocking_with_permit(
                &helper_sem,
                BACKEND_SEMAPHORE_WAIT,
                firmware_busy_error,
                move || {
                    if let Some(mirror) = rm.read_public_firmware_status()
                        && let Some(t) = mirror.latest_task
                        && t.id == expected_id
                        && t.status.is_terminal()
                    {
                        return Ok(true);
                    }
                    let Some(c) = client else {
                        return Ok(true);
                    };
                    match c.status() {
                        Ok(ctrl) => match ctrl.task {
                            Some(t) if t.id == expected_id => Ok(t.status.is_terminal()),
                            Some(_) | None => Ok(true),
                        },
                        // Controller gone/restarted -> offline read is no longer running.
                        Err(_) => Ok(true),
                    }
                },
            )
            .await
            .unwrap_or_default();
            if finished {
                return;
            }
        }
    });
}

fn resolve_cached_or_live_volume_id(
    volume: &ExfatVolumeManager,
    cached_volume_id: &Mutex<Option<CachedVolumeIdentity>>,
) -> Option<String> {
    if volume.is_volume_released() {
        if let Ok(mut guard) = cached_volume_id.lock() {
            *guard = None;
        }
        return None;
    }
    let cached = cached_volume_id.lock().ok().and_then(|g| {
        g.as_ref()
            .filter(|c| c.cached_at.elapsed() < VOLUME_ID_CACHE_TTL)
            .map(|c| c.volume_id.clone())
    });
    if let Some(vid) = cached {
        return Some(vid);
    }
    if let Ok((_info, cap, meta)) = volume.inspect_volume_and_capacity() {
        let vid = meta.map(|m| m.volume_id);
        if let Some(ref v) = vid
            && let Ok(mut guard) = cached_volume_id.lock()
        {
            *guard = Some(CachedVolumeIdentity {
                cached_at: Instant::now(),
                device_id: cap.device_id,
                mount_identity: cap.mount_identity,
                volume_id: v.clone(),
            });
        }
        vid
    } else {
        volume.read_metadata().ok().map(|m| m.volume_id)
    }
}

fn spawn_deferred_network_response_flush(
    client: NetworkRpcClient,
    helper_sem: Arc<tokio::sync::Semaphore>,
    task_guard: TaskGuard,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            let _task_guard = task_guard;
            if *shutdown_rx.borrow() {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(15)) => {}
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        return;
                    }
                }
            }
            if *shutdown_rx.borrow() {
                return;
            }
            let _ = run_blocking_with_permit(
                &helper_sem,
                BACKEND_SEMAPHORE_WAIT,
                || network_busy_error("network_busy", "background helper busy"),
                move || {
                    let _ = client.notify_response_flushed();
                    Ok(())
                },
            )
            .await;
        });
    }
}

fn read_updates_dir_entries(updates_dir: &Path) -> Option<Vec<String>> {
    let entries = fs::read_dir(updates_dir).ok()?;
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    Some(names)
}

#[allow(clippy::too_many_arguments)]
fn run_firmware_check_blocking(
    force: bool,
    force_check_cooldown: Duration,
    volume: Arc<ExfatVolumeManager>,
    coordinator: Arc<CaptureCoordinator>,
    updates_dir: PathBuf,
    deploy_client: Option<DeployRpcClient>,
    release_manager: Arc<ReleaseManager>,
    fallback_commit: String,
    ota_manifest_url: Option<String>,
    ota_transport: Arc<dyn OtaTransport>,
    ota_trusted_pubkey: Option<[u8; 32]>,
    firmware: Arc<Mutex<FirmwareRuntimeState>>,
) -> ApiResult<Value> {
    let volume_unavailable = volume.is_volume_released() || !volume.is_mounted_and_writable();
    let current_updates_entries = if ota_manifest_url.is_none() && !volume_unavailable {
        read_updates_dir_entries(&updates_dir)
    } else {
        None
    };

    let cached_hit = {
        let guard = firmware
            .lock()
            .map_err(|_| ApiError::internal("firmware_poisoned", "firmware state poisoned"))?;
        let stale_offline =
            guard.available.is_some() && !guard.available_is_online && volume_unavailable;
        let normal_cache_hit = !force
            && !stale_offline
            && guard.checked_at.is_some()
            && guard
                .checked_instant
                .is_some_and(|ts| ts.elapsed() < FIRMWARE_CHECK_CACHE_TTL);
        let force_cooldown_hit = force
            && !stale_offline
            && guard.checked_at.is_some()
            && !force_check_cooldown.is_zero()
            && guard
                .last_force_check_instant
                .is_some_and(|ts| ts.elapsed() < force_check_cooldown)
            && (ota_manifest_url.is_some() || guard.updates_dir_entries == current_updates_entries);
        if normal_cache_hit || force_cooldown_hit {
            Some((
                guard.checked_at,
                guard.available.clone(),
                guard.task.clone(),
            ))
        } else {
            None
        }
    };

    if let Some((checked_at, available, task)) = cached_hit {
        return Ok(build_firmware_status_payload(
            deploy_client.as_ref(),
            &release_manager,
            &fallback_commit,
            checked_at,
            available,
            task,
        ));
    }

    let now = now_unix_secs();
    let (deploy, rpc_task) =
        load_firmware_status_parts(deploy_client.as_ref(), &release_manager, None);
    let current_commit = deploy
        .as_ref()
        .and_then(|d| d.current.clone())
        .unwrap_or_else(|| fallback_commit.clone());
    let current_version = deploy
        .as_ref()
        .and_then(|d| d.current_version.clone())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());

    let packages = if let Some(_lease) = coordinator.try_acquire_open_handle_lease() {
        if !volume_unavailable {
            DefaultOfflinePackageHook
                .discover_packages(&updates_dir)
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    // API-05: Enforce strict semver newer-version filtering on offline bundles and pick
    // the highest valid newer semver so stale/older bundles never appear as updates.
    let offline_pkg = packages
        .into_iter()
        .filter(|pkg| {
            pkg.commit != current_commit && is_newer_version(&pkg.version, &current_version)
        })
        .max_by_key(|pkg| parse_semver_tuple(&pkg.version));

    let remote_pkg = ota_manifest_url.as_deref().and_then(|url| {
        let fetch_result = match ota_trusted_pubkey {
            Some(pubkey) => configured_release_channel().and_then(|channel| {
                fetch_remote_release_manifest_with_key_and_channel(
                    ota_transport.as_ref(),
                    url,
                    DEFAULT_MANIFEST_TIMEOUT,
                    &pubkey,
                    &channel,
                )
            }),
            None => {
                fetch_remote_release_manifest(ota_transport.as_ref(), url, DEFAULT_MANIFEST_TIMEOUT)
            }
        };
        match fetch_result {
            Ok(remote)
                if remote.commit != current_commit
                    && is_newer_version(&remote.version, &current_version) =>
            {
                Some(remote)
            }
            Ok(_) => None,
            Err(err) => {
                eprintln!("miro-ego: warning: online firmware check failed ({url}): {err}");
                None
            }
        }
    });

    let format_remote = |remote: miro_ego_deploy::RemoteReleaseManifest| {
        let mut obj = serde_json::Map::new();
        obj.insert("version".to_owned(), json!(remote.version));
        obj.insert("commit".to_owned(), json!(remote.commit));
        if let Some(notes) = remote.release_notes {
            obj.insert("release_notes".to_owned(), json!(notes));
        }
        if let Some(published) = remote.published_at {
            obj.insert("published_at".to_owned(), json!(published));
        }
        Value::Object(obj)
    };

    let (discovered_available, discovered_is_online) = match (offline_pkg, remote_pkg) {
        (Some(off), Some(rem)) => {
            let off_v = parse_semver_tuple(&off.version);
            let rem_v = parse_semver_tuple(&rem.version);
            if off_v > rem_v && off.commit != rem.commit {
                (
                    Some(json!({
                        "version": off.version,
                        "commit": off.commit,
                    })),
                    false,
                )
            } else {
                (Some(format_remote(rem)), true)
            }
        }
        (Some(off), None) => (
            Some(json!({
                "version": off.version,
                "commit": off.commit,
            })),
            false,
        ),
        (None, Some(rem)) => (Some(format_remote(rem)), true),
        (None, None) => (None, false),
    };

    let fallback_task = {
        let mut guard = firmware
            .lock()
            .map_err(|_| ApiError::internal("firmware_poisoned", "firmware state poisoned"))?;
        let checked_now = Instant::now();
        guard.checked_at = Some(now);
        guard.checked_instant = Some(checked_now);
        if force {
            guard.last_force_check_instant = Some(checked_now);
        }
        guard.updates_dir_entries = current_updates_entries;
        guard.available = discovered_available.clone();
        guard.available_is_online = discovered_is_online;
        if let Some(ref t) = rpc_task {
            guard.task = Some(t.clone());
        }
        guard.task.clone()
    };

    Ok(format_firmware_status_from_parts(
        deploy,
        &fallback_commit,
        Some(now),
        discovered_available,
        rpc_task.or(fallback_task),
    ))
}

impl ProductionGatewayBackend {
    /// Read-only status refresh for cached `202` firmware replays (`API-04`): inspects the
    /// root-authored public firmware mirror and, if still non-terminal, read-only `deploy status`
    /// RPC without EVER dispatching a mutating install/OTA/rollback RPC or touching `/data`.
    async fn try_refresh_firmware_task_readonly(&self, task_id: &str) -> Option<Value> {
        let release_manager = Arc::clone(&self.release_manager);
        let deploy_status_client = self.deploy_status_client.clone();
        let expected_id = task_id.to_owned();
        run_blocking_with_permit(
            &self.firmware_blocking_sem,
            BACKEND_SEMAPHORE_WAIT,
            firmware_busy_error,
            move || {
                let mut fallback_mirror = None;
                if let Some(mirror) = release_manager.read_public_firmware_status()
                    && let Some(t) = mirror.latest_task
                    && t.id == expected_id
                {
                    if t.status.is_terminal() {
                        return Ok(serde_json::to_value(t).ok());
                    }
                    fallback_mirror = serde_json::to_value(t).ok();
                }
                if let Some(client) = deploy_status_client
                    && let Ok(ctrl) = client.status()
                    && let Some(t) = ctrl.task
                    && t.id == expected_id
                {
                    return Ok(serde_json::to_value(t).ok());
                }
                Ok(fallback_mirror)
            },
        )
        .await
        .ok()
        .flatten()
    }
}

#[async_trait]
impl GatewayBackend for ProductionGatewayBackend {
    async fn device_info(&self, security_profile: SecurityProfile) -> ApiResult<Value> {
        let cfg = self.config.device_config.clone();
        let volume = Arc::clone(&self.volume);
        let coordinator = Arc::clone(&self.coordinator);
        let release_manager = Arc::clone(&self.release_manager);
        let cached_volume_id = Arc::clone(&self.cached_volume_id);
        let cached_release_status = Arc::clone(&self.cached_release_status);
        let fallback_commit = self.config.software_commit.clone();
        let preview_h264 = self.h264_hub.is_some();
        let network_controller_healthy = Arc::clone(&self.network_controller_healthy);

        run_blocking_with_permit(
            &self.status_probe_sem,
            BACKEND_SEMAPHORE_WAIT,
            status_probe_busy_error,
            move || {
                let resp = build_device_info_response_blocking(
                    cfg,
                    volume,
                    coordinator,
                    release_manager,
                    cached_volume_id,
                    cached_release_status,
                    fallback_commit,
                    preview_h264,
                    network_controller_healthy,
                    security_profile,
                )?;
                serde_json::to_value(&resp).map_err(|err| {
                    ApiError::internal("serialize_failed", format!("serialize device info: {err}"))
                })
            },
        )
        .await
    }

    async fn device_info_json(&self, security_profile: SecurityProfile) -> ApiResult<Bytes> {
        self.device_info_json_for_peer(security_profile, false)
            .await
    }

    async fn device_info_json_for_peer(
        &self,
        security_profile: SecurityProfile,
        is_loopback: bool,
    ) -> ApiResult<Bytes> {
        let cfg = self.config.device_config.clone();
        let volume = Arc::clone(&self.volume);
        let coordinator = Arc::clone(&self.coordinator);
        let release_manager = Arc::clone(&self.release_manager);
        let cached_volume_id = Arc::clone(&self.cached_volume_id);
        let cached_release_status = Arc::clone(&self.cached_release_status);
        let fallback_commit = self.config.software_commit.clone();
        let preview_h264 = self.h264_hub.is_some();
        let network_controller_healthy = Arc::clone(&self.network_controller_healthy);
        let sem = if is_loopback {
            &self.loopback_health_sem
        } else {
            &self.status_probe_sem
        };

        run_blocking_with_permit(
            sem,
            BACKEND_SEMAPHORE_WAIT,
            status_probe_busy_error,
            move || {
                let resp = build_device_info_response_blocking(
                    cfg,
                    volume,
                    coordinator,
                    release_manager,
                    cached_volume_id,
                    cached_release_status,
                    fallback_commit,
                    preview_h264,
                    network_controller_healthy,
                    security_profile,
                )?;
                encode_json_bytes(&resp, "device info")
            },
        )
        .await
    }

    fn owns_completed_idempotency(&self) -> bool {
        true
    }

    async fn capture_status(&self) -> ApiResult<Value> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking_with_permit(
            &self.status_probe_sem,
            BACKEND_SEMAPHORE_WAIT,
            status_probe_busy_error,
            move || {
                let status = coordinator.capture_status().map_err(map_storage_error)?;
                serde_json::to_value(status).map_err(|err| {
                    ApiError::internal(
                        "serialize_failed",
                        format!("serialize capture status: {err}"),
                    )
                })
            },
        )
        .await
    }

    async fn capture_status_json(&self) -> ApiResult<Bytes> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking_with_permit(
            &self.status_probe_sem,
            BACKEND_SEMAPHORE_WAIT,
            status_probe_busy_error,
            move || {
                let status = coordinator.capture_status().map_err(map_storage_error)?;
                encode_json_bytes(&status, "capture status")
            },
        )
        .await
    }

    async fn capture_snapshot_event(&self) -> ApiResult<Value> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking_with_permit(
            &self.status_probe_sem,
            BACKEND_SEMAPHORE_WAIT,
            status_probe_busy_error,
            move || {
                let status = coordinator.capture_status().map_err(map_storage_error)?;
                let session_id = status
                    .snapshot
                    .active_recording
                    .as_ref()
                    .map(|r| r.recording_state.session_id.clone());
                Ok(json!({
                    "authority_epoch": status.authority_epoch,
                    "source_revision": status.source_revision,
                    "type": "snapshot",
                    "occurred_at": rfc3339_now_utc(),
                    "session_id": session_id,
                    "data": status.snapshot,
                }))
            },
        )
        .await
    }

    async fn capture_readiness(&self) -> ApiResult<Value> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking_with_permit(
            &self.status_probe_sem,
            BACKEND_SEMAPHORE_WAIT,
            status_probe_busy_error,
            move || {
                let readiness = coordinator.capture_readiness().map_err(map_storage_error)?;
                serde_json::to_value(readiness).map_err(|err| {
                    ApiError::internal("serialize_failed", format!("serialize readiness: {err}"))
                })
            },
        )
        .await
    }

    async fn capture_readiness_json(&self) -> ApiResult<Bytes> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking_with_permit(
            &self.status_probe_sem,
            BACKEND_SEMAPHORE_WAIT,
            status_probe_busy_error,
            move || {
                let readiness = coordinator.capture_readiness().map_err(map_storage_error)?;
                encode_json_bytes(&readiness, "readiness")
            },
        )
        .await
    }

    async fn capture_safe_swap(&self) -> ApiResult<Option<Value>> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking_with_permit(
            &self.status_probe_sem,
            BACKEND_SEMAPHORE_WAIT,
            status_probe_busy_error,
            move || {
                let receipt = coordinator.safe_swap_receipt().map_err(map_storage_error)?;
                match receipt {
                    Some(r) => serde_json::to_value(r).map(Some).map_err(|err| {
                        ApiError::internal(
                            "serialize_failed",
                            format!("serialize safe-swap: {err}"),
                        )
                    }),
                    None => Ok(None),
                }
            },
        )
        .await
    }

    async fn capture_safe_swap_json(&self) -> ApiResult<Option<Bytes>> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking_with_permit(
            &self.status_probe_sem,
            BACKEND_SEMAPHORE_WAIT,
            status_probe_busy_error,
            move || {
                let receipt = coordinator.safe_swap_receipt().map_err(map_storage_error)?;
                match receipt {
                    Some(r) => encode_json_bytes(&r, "safe-swap").map(Some),
                    None => Ok(None),
                }
            },
        )
        .await
    }

    async fn start_capture(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        let req: CaptureStartRequest = serde_json::from_value(cmd.body).map_err(|err| {
            ApiError::bad_request(format!("invalid capture start request: {err}"))
        })?;
        let coordinator = Arc::clone(&self.coordinator);
        let voice = self.config.voice_controller.clone();
        let key = cmd.idempotency_key;
        let principal_id = cmd.principal_id;
        let capture_active_tx = self.capture_active_tx.clone();
        run_blocking_with_permit(
            &self.capture_control_sem,
            CAPTURE_CONTROL_SEMAPHORE_WAIT,
            capture_control_busy_error,
            move || {
                let before_unsuccessful_sid = coordinator.retained_unsuccessful_session_id();
                let outcome =
                    match coordinator.start_capture_for_principal(req, Some(&key), &principal_id) {
                        Ok(outcome) => outcome,
                        Err(storage_err) => {
                            if let Some(ref voice) = voice {
                                let after_unsuccessful_sid =
                                    coordinator.retained_unsuccessful_session_id();
                                let diagnostic_emitted = after_unsuccessful_sid
                                    != before_unsuccessful_sid
                                    && after_unsuccessful_sid.is_some();
                                let code = storage_err.code();
                                let busy_while_active =
                                    matches!(code, "capture_busy" | "invalid_state")
                                        && coordinator.phase().is_ok_and(|p| p.is_busy());
                                match code {
                                    "clock_unsynchronized" | "clock_sync_unavailable" => {
                                        let _ = voice.play_cue(VoiceCue::ClockRequired);
                                    }
                                    "insufficient_space" | "insufficient_inodes" => {
                                        let _ = voice.play_cue(VoiceCue::StorageLow);
                                    }
                                    _ if !diagnostic_emitted && !busy_while_active => {
                                        let _ = voice.play_cue(VoiceCue::StartFailed);
                                    }
                                    _ => {}
                                }
                            }
                            return Err(map_storage_error(storage_err));
                        }
                    };
                // API-09: Immediately abort active artifact downloads once capture owns microSD I/O
                // (without falsely latching `true` on a late idempotent replay after returning to Idle).
                let active_now = coordinator.phase().is_ok_and(CapturePhase::is_busy);
                let _ = capture_active_tx.send_if_modified(|cur| {
                    if *cur == active_now {
                        false
                    } else {
                        *cur = active_now;
                        true
                    }
                });
                let body = serde_json::to_value(&outcome.value).map_err(|err| {
                    ApiError::internal("serialize_failed", format!("serialize start status: {err}"))
                })?;
                Ok(CommandOutcome::accepted(body, outcome.replayed))
            },
        )
        .await
    }

    async fn pause_capture(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        let coordinator = Arc::clone(&self.coordinator);
        let key = cmd.idempotency_key;
        let principal_id = cmd.principal_id;
        run_blocking_with_permit(
            &self.capture_control_sem,
            CAPTURE_CONTROL_SEMAPHORE_WAIT,
            capture_control_busy_error,
            move || {
                let outcome = coordinator
                    .pause_capture_for_principal(Some(&key), &principal_id)
                    .map_err(map_storage_error)?;
                let body = serde_json::to_value(&outcome.value).map_err(|err| {
                    ApiError::internal("serialize_failed", format!("serialize pause status: {err}"))
                })?;
                Ok(CommandOutcome::ok(body, outcome.replayed))
            },
        )
        .await
    }

    async fn resume_capture(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        let coordinator = Arc::clone(&self.coordinator);
        let key = cmd.idempotency_key;
        let principal_id = cmd.principal_id;
        run_blocking_with_permit(
            &self.capture_control_sem,
            CAPTURE_CONTROL_SEMAPHORE_WAIT,
            capture_control_busy_error,
            move || {
                let outcome = coordinator
                    .resume_capture_for_principal(Some(&key), &principal_id)
                    .map_err(map_storage_error)?;
                let body = serde_json::to_value(&outcome.value).map_err(|err| {
                    ApiError::internal(
                        "serialize_failed",
                        format!("serialize resume status: {err}"),
                    )
                })?;
                Ok(CommandOutcome::ok(body, outcome.replayed))
            },
        )
        .await
    }

    async fn stop_capture(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        let req: CaptureStopRequest = serde_json::from_value(cmd.body)
            .map_err(|err| ApiError::bad_request(format!("invalid capture stop request: {err}")))?;
        let coordinator = Arc::clone(&self.coordinator);
        let key = cmd.idempotency_key;
        let principal_id = cmd.principal_id;
        let capture_active_tx = self.capture_active_tx.clone();
        run_blocking_with_permit(
            &self.capture_stop_sem,
            CAPTURE_CONTROL_SEMAPHORE_WAIT,
            capture_control_busy_error,
            move || {
                let outcome = coordinator
                    .begin_stop_capture_for_principal(req, Some(&key), &principal_id)
                    .map_err(map_storage_error)?;
                let active_now = coordinator.phase().is_ok_and(CapturePhase::is_busy);
                let _ = capture_active_tx.send_if_modified(|cur| {
                    if *cur == active_now {
                        false
                    } else {
                        *cur = active_now;
                        true
                    }
                });
                match outcome.value {
                    Some(snapshot) => {
                        let body = serde_json::to_value(&snapshot).map_err(|err| {
                            ApiError::internal(
                                "serialize_failed",
                                format!("serialize stop status: {err}"),
                            )
                        })?;
                        Ok(CommandOutcome::accepted(body, outcome.replayed))
                    }
                    None => Ok(CommandOutcome::no_content(outcome.replayed)),
                }
            },
        )
        .await
    }

    async fn capture_timer(&self) -> ApiResult<Value> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking_with_permit(
            &self.status_probe_sem,
            BACKEND_SEMAPHORE_WAIT,
            status_probe_busy_error,
            move || {
                let status = coordinator.get_capture_timer().map_err(map_storage_error)?;
                serde_json::to_value(status).map_err(|err| {
                    ApiError::internal("serialize_failed", format!("serialize timer: {err}"))
                })
            },
        )
        .await
    }

    async fn capture_timer_json(&self) -> ApiResult<Bytes> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking_with_permit(
            &self.status_probe_sem,
            BACKEND_SEMAPHORE_WAIT,
            status_probe_busy_error,
            move || {
                let status = coordinator.get_capture_timer().map_err(map_storage_error)?;
                encode_json_bytes(&status, "timer")
            },
        )
        .await
    }

    async fn set_capture_timer(&self, enabled: bool, duration_seconds: u64) -> ApiResult<Value> {
        let dur_u32 = u32::try_from(duration_seconds)
            .map_err(|_| ApiError::bad_request("duration_seconds exceeds supported range"))?;
        let req = CaptureTimerSetRequest {
            schema: CAPTURE_TIMER_SET_SCHEMA.to_owned(),
            enabled,
            duration_seconds: dur_u32,
        };
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking_with_permit(
            &self.device_config_write_sem,
            BACKEND_SEMAPHORE_WAIT,
            device_config_busy_error,
            move || {
                let status = coordinator
                    .set_capture_timer(req)
                    .map_err(map_storage_error)?;
                serde_json::to_value(status).map_err(|err| {
                    ApiError::internal("serialize_failed", format!("serialize timer: {err}"))
                })
            },
        )
        .await
    }

    async fn camera_focus(&self) -> ApiResult<Option<Value>> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking_with_permit(
            &self.status_probe_sem,
            BACKEND_SEMAPHORE_WAIT,
            status_probe_busy_error,
            move || match coordinator.get_camera_focus() {
                Ok(focus) => serde_json::to_value(focus).map(Some).map_err(|err| {
                    ApiError::internal("serialize_failed", format!("serialize focus: {err}"))
                }),
                Err(StorageError::Unsupported { .. }) => Ok(None),
                Err(err) => Err(map_storage_error(err)),
            },
        )
        .await
    }

    async fn camera_focus_json(&self) -> ApiResult<Option<Bytes>> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking_with_permit(
            &self.status_probe_sem,
            BACKEND_SEMAPHORE_WAIT,
            status_probe_busy_error,
            move || match coordinator.get_camera_focus() {
                Ok(focus) => encode_json_bytes(&focus, "focus").map(Some),
                Err(StorageError::Unsupported { .. }) => Ok(None),
                Err(err) => Err(map_storage_error(err)),
            },
        )
        .await
    }

    async fn set_camera_focus(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        let req: CameraFocusSetRequest = serde_json::from_value(cmd.body)
            .map_err(|err| ApiError::bad_request(format!("invalid camera focus request: {err}")))?;
        let coordinator = Arc::clone(&self.coordinator);
        let key = cmd.idempotency_key;
        let principal_id = cmd.principal_id;
        run_blocking_with_permit(
            &self.device_config_write_sem,
            BACKEND_SEMAPHORE_WAIT,
            device_config_busy_error,
            move || {
                let outcome = coordinator
                    .set_camera_focus_for_principal(req, Some(&key), &principal_id)
                    .map_err(map_storage_error)?;
                let body = serde_json::to_value(&outcome.value).map_err(|err| {
                    ApiError::internal("serialize_failed", format!("serialize focus: {err}"))
                })?;
                Ok(CommandOutcome::ok(body, outcome.replayed))
            },
        )
        .await
    }

    async fn list_sessions(&self, query: ListSessionsQuery) -> ApiResult<Value> {
        let catalog = Arc::clone(&self.catalog);
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking_with_permit(
            &self.io_open_sem,
            BACKEND_SEMAPHORE_WAIT,
            storage_busy_error,
            move || {
                let Some(_lease) = coordinator.try_acquire_open_handle_lease() else {
                    return Err(ApiError::storage_unavailable(
                        "recording volume has been released for safe swap",
                    ));
                };
                let page = catalog
                    .list_sessions_page(
                        Some(query.limit),
                        query.cursor.as_deref(),
                        query.include_recovery,
                        query.take_id.as_deref(),
                    )
                    .map_err(map_storage_error)?;
                serde_json::to_value(page).map_err(|err| {
                    ApiError::internal("serialize_failed", format!("serialize session list: {err}"))
                })
            },
        )
        .await
    }

    async fn list_sessions_json(&self, query: ListSessionsQuery) -> ApiResult<Bytes> {
        let catalog = Arc::clone(&self.catalog);
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking_with_permit(
            &self.io_open_sem,
            BACKEND_SEMAPHORE_WAIT,
            storage_busy_error,
            move || {
                let Some(_lease) = coordinator.try_acquire_open_handle_lease() else {
                    return Err(ApiError::storage_unavailable(
                        "recording volume has been released for safe swap",
                    ));
                };
                let page = catalog
                    .list_sessions_page(
                        Some(query.limit),
                        query.cursor.as_deref(),
                        query.include_recovery,
                        query.take_id.as_deref(),
                    )
                    .map_err(map_storage_error)?;
                encode_json_bytes(&page, "session list")
            },
        )
        .await
    }

    async fn open_session_manifest(&self, session_id: &str) -> ApiResult<RawManifest> {
        let catalog = Arc::clone(&self.catalog);
        let coordinator = Arc::clone(&self.coordinator);
        let recordings_root = self.volume.paths().recordings_dir();
        let sid = session_id.to_owned();
        run_blocking_with_permit(
            &self.io_open_sem,
            BACKEND_SEMAPHORE_WAIT,
            storage_busy_error,
            move || {
                let Some(_lease) = coordinator.try_acquire_open_handle_lease() else {
                    return Err(ApiError::storage_unavailable(
                        "recording volume has been released for safe swap",
                    ));
                };
                let indexed = catalog
                    .get_indexed_session(&sid)
                    .map_err(map_storage_error)?
                    .ok_or_else(|| ApiError::not_found("session not found or not sealed"))?;
                let opened = open_manifest(&recordings_root, &indexed.relative_dir, Some(&sid))
                    .map_err(map_storage_error)?;
                Ok(RawManifest {
                    bytes: Bytes::from(opened.raw_bytes),
                    sha256: opened.sha256,
                })
            },
        )
        .await
    }

    async fn retained_unsuccessful_outcome(&self, session_id: &str) -> ApiResult<Option<Value>> {
        let coordinator = Arc::clone(&self.coordinator);
        let sid = session_id.to_owned();
        run_blocking_with_permit(
            &self.status_probe_sem,
            BACKEND_SEMAPHORE_WAIT,
            status_probe_busy_error,
            move || {
                let out = coordinator
                    .retained_unsuccessful_outcome(&sid)
                    .map_err(map_storage_error)?;
                match out {
                    Some(res) => serde_json::to_value(res).map(Some).map_err(|err| {
                        ApiError::internal(
                            "serialize_failed",
                            format!("serialize unsuccessful outcome: {err}"),
                        )
                    }),
                    None => Ok(None),
                }
            },
        )
        .await
    }

    async fn retained_unsuccessful_outcome_json(
        &self,
        session_id: &str,
    ) -> ApiResult<Option<Bytes>> {
        let coordinator = Arc::clone(&self.coordinator);
        let sid = session_id.to_owned();
        run_blocking_with_permit(
            &self.status_probe_sem,
            BACKEND_SEMAPHORE_WAIT,
            status_probe_busy_error,
            move || {
                let out = coordinator
                    .retained_unsuccessful_outcome(&sid)
                    .map_err(map_storage_error)?;
                match out {
                    Some(res) => encode_json_bytes(&res, "unsuccessful outcome").map(Some),
                    None => Ok(None),
                }
            },
        )
        .await
    }

    async fn artifact_io_busy_state(&self) -> ApiResult<Option<String>> {
        let phase = self.coordinator.phase().map_err(map_storage_error)?;
        let busy = match phase {
            CapturePhase::Starting | CapturePhase::Recording => Some("recording".to_owned()),
            CapturePhase::Paused => Some("paused".to_owned()),
            CapturePhase::Stopping | CapturePhase::Recovering => Some("finalizing".to_owned()),
            CapturePhase::Idle
            | CapturePhase::Deleting
            | CapturePhase::Failed
            | CapturePhase::Closing => None,
        };
        self.set_capture_active(busy.is_some());
        Ok(busy)
    }

    fn subscribe_capture_active(&self) -> Option<tokio::sync::watch::Receiver<bool>> {
        Some(self.capture_active_tx.subscribe())
    }

    async fn open_session_artifact(
        &self,
        session_id: &str,
        artifact_id: &str,
    ) -> ApiResult<OpenRepresentation> {
        let catalog = Arc::clone(&self.catalog);
        let volume = Arc::clone(&self.volume);
        let coordinator = Arc::clone(&self.coordinator);
        let recordings_root = self.volume.paths().recordings_dir();
        let sid = session_id.to_owned();
        let aid = artifact_id.to_owned();
        run_blocking_with_permit(
            &self.io_open_sem,
            BACKEND_SEMAPHORE_WAIT,
            storage_busy_error,
            move || {
                let Some(_lookup_lease) = coordinator.try_acquire_open_handle_lease() else {
                    return Err(ApiError::storage_unavailable(
                        "recording volume has been released for safe swap",
                    ));
                };
                let indexed = catalog
                    .get_indexed_session(&sid)
                    .map_err(map_storage_error)?
                    .ok_or_else(|| ApiError::not_found("session not found"))?;
                let Some(ref verification) = indexed.verification else {
                    return Err(ApiError::session_not_verified("absent"));
                };
                if verification.manifest_sha256 != indexed.manifest_sha256 {
                    return Err(ApiError::session_not_verified("stale"));
                }
                if verification.verdict != "usable" {
                    let reason = match verification.verdict.as_str() {
                        "absent" => "absent",
                        "stale" => "stale",
                        _ => "unusable",
                    };
                    return Err(ApiError::session_not_verified(reason));
                }
                let verified = open_verified_artifact_checked_with_volume(
                    &recordings_root,
                    &indexed.relative_dir,
                    &aid,
                    Some(&sid),
                    Some(&verification.manifest_sha256),
                    false,
                    Some(&volume),
                )
                .map_err(|err| match err {
                    StorageError::Integrity {
                        code: "manifest_sha256_mismatch",
                        ..
                    } => ApiError::session_not_verified("stale"),
                    other => map_storage_error(other),
                })?;
                let media_type = verified.descriptor.media_type.clone();
                let etag = verified.descriptor.etag();
                let bytes = verified.descriptor.bytes;
                let (file, lease) = verified.into_file();
                let mut repr = OpenRepresentation::from_file(media_type, etag, file, bytes);
                if let Some(l) = lease {
                    repr = repr.with_lease_guard(l);
                }
                Ok(repr)
            },
        )
        .await
    }

    async fn check_delete_sessions_idempotency(
        &self,
        cmd: &IdempotentCommand,
    ) -> ApiResult<Option<CommandOutcome>> {
        let req: DeleteSessionsRequest = serde_json::from_value(cmd.body.clone())
            .map_err(|err| ApiError::bad_request(format!("invalid delete request: {err}")))?;
        let coordinator = Arc::clone(&self.coordinator);
        let key = cmd.idempotency_key.clone();
        let principal_id = cmd.principal_id.clone();
        run_blocking_with_permit(
            &self.io_open_sem,
            BACKEND_SEMAPHORE_WAIT,
            storage_busy_error,
            move || {
                let Some(replayed) = coordinator
                    .lookup_delete_sessions_idempotency(&req, &key, &principal_id)
                    .map_err(map_storage_error)?
                else {
                    return Ok(None);
                };
                let body = serde_json::to_value(&replayed).map_err(|err| {
                    ApiError::internal(
                        "serialize_failed",
                        format!("serialize delete result: {err}"),
                    )
                })?;
                Ok(Some(CommandOutcome::ok(body, true)))
            },
        )
        .await
    }

    async fn delete_sessions(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        let req: DeleteSessionsRequest = serde_json::from_value(cmd.body)
            .map_err(|err| ApiError::bad_request(format!("invalid delete request: {err}")))?;
        let coordinator = Arc::clone(&self.coordinator);
        let key = cmd.idempotency_key;
        let principal_id = cmd.principal_id;
        run_blocking_with_permit(
            &self.delete_sessions_sem,
            BACKEND_SEMAPHORE_WAIT,
            storage_busy_error,
            move || {
                let outcome = coordinator
                    .delete_sessions_for_principal(req, &key, &principal_id)
                    .map_err(map_storage_error)?;
                let body = serde_json::to_value(&outcome.value).map_err(|err| {
                    ApiError::internal(
                        "serialize_failed",
                        format!("serialize delete result: {err}"),
                    )
                })?;
                Ok(CommandOutcome::ok(body, outcome.replayed))
            },
        )
        .await
    }

    async fn list_logs(&self, query: ListLogsQuery) -> ApiResult<Value> {
        let logs = Arc::clone(&self.logs);
        let volume = Arc::clone(&self.volume);
        let coordinator = Arc::clone(&self.coordinator);
        let cached_volume_id = Arc::clone(&self.cached_volume_id);
        run_blocking_with_permit(
            &self.io_open_sem,
            BACKEND_SEMAPHORE_WAIT,
            storage_busy_error,
            move || {
                let Some(_lease) = coordinator.try_acquire_open_handle_lease() else {
                    return Err(ApiError::storage_unavailable(
                        "diagnostic logs are unavailable while storage volume is unmounted or released",
                    ));
                };
                let volume_id = resolve_cached_or_live_volume_id(&volume, &cached_volume_id);
                let list = logs
                    .list_logs(query.prefix.as_deref(), Some(query.limit), volume_id)
                    .map_err(map_storage_error)?;
                serde_json::to_value(list).map_err(|err| {
                    ApiError::internal("serialize_failed", format!("serialize log list: {err}"))
                })
            },
        )
        .await
    }

    async fn list_logs_json(&self, query: ListLogsQuery) -> ApiResult<Bytes> {
        let logs = Arc::clone(&self.logs);
        let volume = Arc::clone(&self.volume);
        let coordinator = Arc::clone(&self.coordinator);
        let cached_volume_id = Arc::clone(&self.cached_volume_id);
        run_blocking_with_permit(
            &self.io_open_sem,
            BACKEND_SEMAPHORE_WAIT,
            storage_busy_error,
            move || {
                let Some(_lease) = coordinator.try_acquire_open_handle_lease() else {
                    return Err(ApiError::storage_unavailable(
                        "diagnostic logs are unavailable while storage volume is unmounted or released",
                    ));
                };
                let volume_id = resolve_cached_or_live_volume_id(&volume, &cached_volume_id);
                let list = logs
                    .list_logs(query.prefix.as_deref(), Some(query.limit), volume_id)
                    .map_err(map_storage_error)?;
                encode_json_bytes(&list, "log list")
            },
        )
        .await
    }

    async fn open_log_file(&self, name: &str) -> ApiResult<OpenRepresentation> {
        // API-07: Sub-cap log opening/SHA-256 hashing strictly below `io_open_sem` so concurrent
        // uncached log opens can never starve `/sessions` or artifact opens. Lock order is always
        // `log_open_sem` -> `io_open_sem`, and both permits are moved into `spawn_blocking`.
        let Ok(Ok(log_permit)) = tokio::time::timeout(
            BACKEND_SEMAPHORE_WAIT,
            Arc::clone(&self.log_open_sem).acquire_owned(),
        )
        .await
        else {
            return Err(storage_busy_error());
        };
        let volume = Arc::clone(&self.volume);
        let coordinator = Arc::clone(&self.coordinator);
        let logs_dir = self.volume.paths().logs_dir();
        let etag_cache = Arc::clone(&self.log_etag_cache);
        let log_name = name.to_owned();
        run_blocking_with_permit(
            &self.io_open_sem,
            BACKEND_SEMAPHORE_WAIT,
            storage_busy_error,
            move || {
                let _log_permit = log_permit;
                let Some(lease) = coordinator.try_acquire_open_handle_lease() else {
                    return Err(ApiError::storage_unavailable(
                        "diagnostic logs are unavailable while storage volume is unmounted or released",
                    ));
                };
                if !volume.is_mounted_and_writable() {
                    return Err(ApiError::storage_unavailable(
                        "diagnostic logs are unavailable while storage volume is unmounted or released",
                    ));
                }
                let repr = open_safe_log_file_with_cache(&logs_dir, &log_name, &etag_cache)?;
                Ok(repr.with_lease_guard(lease))
            },
        )
        .await
    }

    fn preview_mjpeg_hub(&self) -> Option<Arc<MjpegPreviewHub>> {
        Some(Arc::clone(&self.mjpeg_hub))
    }

    fn preview_h264_hub(&self) -> Option<Arc<H264PreviewHub>> {
        self.h264_hub.as_ref().map(Arc::clone)
    }

    async fn open_preview_mjpeg(&self, _fps: Option<u32>) -> ApiResult<Arc<MjpegPreviewHub>> {
        let hub = self
            .preview_mjpeg_hub()
            .ok_or_else(|| ApiError::preview_unavailable("preview stream is unavailable"))?;
        // R2-API-02 / R2-API-07: `coordinator.phase()` is an atomic load and
        // `is_camera_connected()` is pure in-memory state — evaluate inline without `spawn_blocking`.
        let phase = self.coordinator.phase().map_err(map_storage_error)?;
        if matches!(
            phase,
            CapturePhase::Stopping
                | CapturePhase::Recovering
                | CapturePhase::Closing
                | CapturePhase::Failed
        ) {
            return Err(ApiError::conflict(
                "preview_state_conflict",
                format!(
                    "preview stream is unavailable while device is in {} state",
                    phase.as_str()
                ),
            )
            .with_error_code_header());
        }
        if let Some(ref backend) = self.capture_backend
            && !backend.is_camera_connected()
        {
            return Err(ApiError::camera_not_connected("camera is not connected"));
        }
        Ok(hub)
    }

    async fn open_preview_h264(
        &self,
        _fps: Option<u32>,
        _bitrate_kbps: Option<u32>,
    ) -> ApiResult<Arc<H264PreviewHub>> {
        let hub = self
            .preview_h264_hub()
            .ok_or_else(ApiError::preview_h264_unsupported)?;
        let phase = self.coordinator.phase().map_err(map_storage_error)?;
        if matches!(
            phase,
            CapturePhase::Stopping
                | CapturePhase::Recovering
                | CapturePhase::Closing
                | CapturePhase::Failed
        ) {
            return Err(ApiError::conflict(
                "preview_state_conflict",
                format!(
                    "preview stream is unavailable while device is in {} state",
                    phase.as_str()
                ),
            )
            .with_error_code_header());
        }
        if let Some(ref backend) = self.capture_backend
            && !backend.is_camera_connected()
        {
            return Err(ApiError::camera_not_connected("camera is not connected"));
        }
        Ok(hub)
    }

    fn capture_event_buffer(&self) -> Arc<EventReplayBuffer> {
        Arc::clone(&self.capture_events)
    }

    fn network_event_buffer(&self) -> Arc<NetworkEventReplayBuffer> {
        Arc::clone(&self.network_events)
    }

    async fn clock_status(&self, principal_id: &str) -> ApiResult<Value> {
        self.clock_status_for_principal(principal_id, true).await
    }

    async fn clock_inspect(&self, principal_id: &str) -> ApiResult<Value> {
        self.clock_inspect_for_principal(principal_id, true).await
    }

    async fn clock_status_for_principal(
        &self,
        principal_id: &str,
        can_sync: bool,
    ) -> ApiResult<Value> {
        let clock = Arc::clone(&self.clock);
        let principal = principal_id.to_owned();
        run_blocking_with_permit(
            &self.clock_rpc_sem,
            BACKEND_SEMAPHORE_WAIT,
            clock_busy_error,
            move || clock.status_blocking_for_principal(&principal, false, can_sync),
        )
        .await
    }

    async fn clock_inspect_for_principal(
        &self,
        principal_id: &str,
        can_sync: bool,
    ) -> ApiResult<Value> {
        let clock = Arc::clone(&self.clock);
        let principal = principal_id.to_owned();
        run_blocking_with_permit(
            &self.clock_rpc_sem,
            BACKEND_SEMAPHORE_WAIT,
            clock_busy_error,
            move || clock.status_blocking_for_principal(&principal, true, can_sync),
        )
        .await
    }

    async fn clock_sync(&self, principal_id: &str, body: Value) -> ApiResult<Value> {
        if self
            .coordinator
            .phase()
            .map_err(map_storage_error)?
            .is_busy()
        {
            return Err(ApiError::conflict(
                "capture_active",
                "clock sync is prohibited while capture is active",
            )
            .with_error_code_header());
        }
        let challenge = body
            .get("challenge")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::bad_request("missing clock challenge"))?
            .to_owned();
        let unix_time_ms = body
            .get("unix_time_ms")
            .and_then(Value::as_u64)
            .ok_or_else(|| ApiError::bad_request("missing unix_time_ms"))?;
        let replace = body
            .get("replace")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let clock = Arc::clone(&self.clock);
        let coordinator = Arc::clone(&self.coordinator);
        let voice = self.config.voice_controller.clone();
        let announced_device_ready = Arc::clone(&self.announced_device_ready);
        let principal = principal_id.to_owned();
        run_blocking_with_permit(
            &self.clock_rpc_sem,
            BACKEND_SEMAPHORE_WAIT,
            clock_busy_error,
            move || {
                let before_synced = clock.snapshot().source.is_synchronized();
                let result = clock.sync_blocking(
                    &principal,
                    &challenge,
                    unix_time_ms,
                    replace,
                    move || {
                        if coordinator.phase().map_err(map_storage_error)?.is_busy() {
                            Err(ApiError::conflict(
                                "capture_active",
                                "clock sync is prohibited while capture is active",
                            )
                            .with_error_code_header())
                        } else {
                            Ok(())
                        }
                    },
                )?;
                let after_source = result.get("source").and_then(Value::as_str);
                if !before_synced
                    && matches!(after_source, Some("client" | "ntp"))
                    && let Some(ref voice) = voice
                    && !announced_device_ready.swap(true, Ordering::AcqRel)
                {
                    let _ = voice.play_cue(VoiceCue::DeviceReady);
                }
                Ok(result)
            },
        )
        .await
    }

    async fn voice_status(&self) -> ApiResult<Value> {
        if let Some(voice) = self.config.voice_controller.clone() {
            return run_blocking_with_permit(
                &self.status_probe_sem,
                BACKEND_SEMAPHORE_WAIT,
                status_probe_busy_error,
                move || {
                    let status = voice.status().map_err(map_hw_error)?;
                    serde_json::to_value(status).map_err(|err| {
                        ApiError::internal(
                            "serialize_failed",
                            format!("serialize voice status: {err}"),
                        )
                    })
                },
            )
            .await;
        }
        if self.config.mock_mode {
            let volume = self.voice_fallback_volume.lock().map(|g| *g).unwrap_or(80);
            return Ok(json!({
                "schema": miro_ego_hw::VOICE_STATUS_SCHEMA,
                "enabled": volume > 0,
                "volume": volume,
            }));
        }
        Ok(json!({
            "schema": miro_ego_hw::VOICE_STATUS_SCHEMA,
            "enabled": false,
            "volume": 0,
        }))
    }

    async fn recording_format(&self) -> ApiResult<Value> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking_with_permit(
            &self.status_probe_sem,
            BACKEND_SEMAPHORE_WAIT,
            status_probe_busy_error,
            move || {
                let settings = coordinator
                    .get_recording_format()
                    .map_err(map_storage_error)?;
                Ok(json!({
                    "schema": RECORDING_FORMAT_SCHEMA,
                    "video_layout": settings.video_layout.as_str(),
                    "imu_sidecar": settings.imu_sidecar.as_str(),
                    "calibration_video_layout": VideoLayout::SplitEyes.as_str(),
                }))
            },
        )
        .await
    }

    async fn recording_format_json(&self) -> ApiResult<Bytes> {
        let val = self.recording_format().await?;
        encode_json_bytes(&val, "recording format")
    }

    async fn set_recording_format(
        &self,
        video_layout: VideoLayout,
        imu_sidecar: ImuSidecarMode,
    ) -> ApiResult<Value> {
        let coordinator = Arc::clone(&self.coordinator);
        let desired = RecordingFormatSettings {
            video_layout,
            imu_sidecar,
        };
        run_blocking_with_permit(
            &self.device_config_write_sem,
            BACKEND_SEMAPHORE_WAIT,
            device_config_busy_error,
            move || {
                let updated = coordinator
                    .set_recording_format(desired)
                    .map_err(map_storage_error)?;
                Ok(json!({
                    "schema": RECORDING_FORMAT_SCHEMA,
                    "video_layout": updated.video_layout.as_str(),
                    "imu_sidecar": updated.imu_sidecar.as_str(),
                    "calibration_video_layout": VideoLayout::SplitEyes.as_str(),
                }))
            },
        )
        .await
    }

    async fn voice_status_json(&self) -> ApiResult<Bytes> {
        if let Some(voice) = self.config.voice_controller.clone() {
            return run_blocking_with_permit(
                &self.status_probe_sem,
                BACKEND_SEMAPHORE_WAIT,
                status_probe_busy_error,
                move || {
                    let status = voice.status().map_err(map_hw_error)?;
                    encode_json_bytes(&status, "voice status")
                },
            )
            .await;
        }
        let val = self.voice_status().await?;
        encode_json_bytes(&val, "voice status")
    }

    async fn set_voice_volume(&self, volume: u8) -> ApiResult<Value> {
        if self
            .coordinator
            .phase()
            .map_err(map_storage_error)?
            .is_busy()
        {
            return Err(ApiError::conflict(
                "capture_active",
                "voice volume cannot be modified while capture is active",
            )
            .with_error_code_header());
        }
        if let Some(voice) = self.config.voice_controller.clone() {
            return run_blocking_with_permit(
                &self.device_config_write_sem,
                BACKEND_SEMAPHORE_WAIT,
                device_config_busy_error,
                move || {
                    let status = voice.set_volume(volume).map_err(map_hw_error)?;
                    serde_json::to_value(status).map_err(|err| {
                        ApiError::internal(
                            "serialize_failed",
                            format!("serialize voice status: {err}"),
                        )
                    })
                },
            )
            .await;
        }
        if !self.config.mock_mode {
            return Err(ApiError::service_unavailable(
                "voice_unavailable",
                "voice prompt controller is unavailable; volume cannot be persisted",
            )
            .with_header("Retry-After", "1")
            .with_error_code_header());
        }
        if let Ok(mut guard) = self.voice_fallback_volume.lock() {
            *guard = volume;
        }
        Ok(json!({
            "schema": miro_ego_hw::VOICE_STATUS_SCHEMA,
            "enabled": volume > 0,
            "volume": volume,
        }))
    }

    async fn network_status(&self) -> ApiResult<Value> {
        let now = Instant::now();
        if let Ok(guard) = self.cached_network_status.lock()
            && let Some(ref cached) = *guard
            && now < cached.expires_at
        {
            return Ok(cached.value.clone());
        }

        // R2-API-14: Single-flight coalesce concurrent cache-miss refreshes onto a single
        // `miro-ego-networkd` Unix-socket RPC.
        let (leader_guard, mut rx) = {
            let mut inflight = self.network_status_inflight.lock().map_err(|_| {
                ApiError::internal(
                    "network_poisoned",
                    "network status single-flight mutex poisoned",
                )
            })?;
            if let Ok(guard) = self.cached_network_status.lock()
                && let Some(ref cached) = *guard
                && Instant::now() < cached.expires_at
            {
                return Ok(cached.value.clone());
            }
            if let Some(existing_rx) = inflight.as_ref() {
                (None, existing_rx.clone())
            } else {
                let (tx, rx) = tokio::sync::watch::channel(None);
                *inflight = Some(rx.clone());
                (
                    Some(NetworkStatusInflightGuard {
                        slot: Arc::clone(&self.network_status_inflight),
                        tx: Some(tx),
                    }),
                    rx,
                )
            }
        };

        if let Some(guard) = leader_guard {
            let client = self.network_probe_client.clone();
            let native_capture = self.native_capture.clone();
            let network_controller_healthy = Arc::clone(&self.network_controller_healthy);
            let device_id = self.config.device_config.device.device_id.clone();
            let port = self.config.device_config.listen.port;
            let scheme = self.config.mdns_scheme();
            let sem = Arc::clone(&self.network_status_sem);
            let cached_slot = Arc::clone(&self.cached_network_status);
            let coordinator = Arc::clone(&self.coordinator);
            let network_events = Arc::clone(&self.network_events);
            let task_guard = self.bg_tasks.track();

            // Spawn detached tracked leader so a disconnecting caller cannot abort an in-flight RPC
            // shared by followers or release the semaphore permit prematurely, while graceful
            // shutdown drains it before teardown (`API-03`).
            tokio::spawn(async move {
                let _task_guard = task_guard;
                let res = run_blocking_with_permit(
                    &sem,
                    BACKEND_SEMAPHORE_WAIT,
                    || network_busy_error("network_busy", "network status channel is busy"),
                    move || {
                        let val = match client {
                            Some(ref c) => match c.status() {
                                Ok(st) => {
                                    network_controller_healthy.store(true, Ordering::Release);
                                    if let Some(ref native) = native_capture {
                                        native.refresh_cached_network_status(Some(&st));
                                    }
                                    controller_status_to_openapi(&st, &device_id, port, scheme)
                                }
                                Err(_) => {
                                    network_controller_healthy.store(false, Ordering::Release);
                                    if let Some(ref native) = native_capture {
                                        native.refresh_cached_network_status(None);
                                    }
                                    degraded_network_status_with_scheme(
                                        &device_id,
                                        port,
                                        scheme,
                                        "controller_unavailable",
                                    )
                                }
                            },
                            None => {
                                network_controller_healthy.store(false, Ordering::Release);
                                if let Some(ref native) = native_capture {
                                    native.refresh_cached_network_status(None);
                                }
                                degraded_network_status_with_scheme(
                                    &device_id,
                                    port,
                                    scheme,
                                    "not_enabled",
                                )
                            }
                        };
                        Ok(val)
                    },
                )
                .await;
                if let Ok(ref status_json) = res {
                    let tx_active = status_json
                        .get("transaction")
                        .and_then(|t| t.get("current"))
                        .is_some_and(|c| !c.is_null());
                    let ttl = if tx_active {
                        NETWORK_STATUS_ACTIVE_TX_CACHE_TTL
                    } else if matches!(
                        coordinator.phase().ok(),
                        Some(CapturePhase::Recording | CapturePhase::Paused)
                    ) {
                        NETWORK_STATUS_RECORDING_CACHE_TTL
                    } else {
                        NETWORK_STATUS_CACHE_TTL
                    };
                    let revision = extract_network_revision_key(status_json);
                    let expires_at = Instant::now() + ttl;
                    if let Ok(mut cache_guard) = cached_slot.lock() {
                        let preserved_bytes = cache_guard.as_ref().and_then(|prev| {
                            if prev.revision == revision
                                && network_status_materially_equal(&prev.value, status_json)
                            {
                                prev.json_bytes.clone()
                            } else {
                                None
                            }
                        });
                        *cache_guard = Some(CachedNetworkStatus {
                            expires_at,
                            revision,
                            value: status_json.clone(),
                            json_bytes: preserved_bytes,
                        });
                    }
                    let _ = network_events.observe(status_json.clone());
                }
                guard.finish(res);
            });
        }

        loop {
            if let Some(res) = rx.borrow_and_update().clone() {
                return res;
            }
            if rx.changed().await.is_err() {
                return Err(network_busy_error(
                    "network_busy",
                    "in-flight network status refresh interrupted; retry",
                ));
            }
        }
    }

    async fn network_status_json(&self) -> ApiResult<Bytes> {
        let now = Instant::now();
        {
            if let Ok(mut guard) = self.cached_network_status.lock()
                && let Some(ref mut cached) = *guard
                && now < cached.expires_at
            {
                if let Some(ref encoded) = cached.json_bytes {
                    return Ok(encoded.clone());
                }
                let encoded = encode_json_bytes(&cached.value, "network status")?;
                cached.json_bytes = Some(encoded.clone());
                return Ok(encoded);
            }
        }
        let val = self.network_status().await?;
        if let Ok(mut guard) = self.cached_network_status.lock()
            && let Some(ref mut cached) = *guard
        {
            if let Some(ref encoded) = cached.json_bytes {
                return Ok(encoded.clone());
            }
            let encoded = encode_json_bytes(&cached.value, "network status")?;
            cached.json_bytes = Some(encoded.clone());
            return Ok(encoded);
        }
        encode_json_bytes(&val, "network status")
    }

    async fn network_scan(&self) -> ApiResult<Value> {
        if self
            .coordinator
            .phase()
            .map_err(map_storage_error)?
            .is_busy()
        {
            return Err(ApiError::service_unavailable(
                "capture_active",
                "Wi-Fi scan is temporarily unavailable while capture is active",
            )
            .with_header("Retry-After", "1")
            .with_error_code_header());
        }
        let client = self.require_network_scan_client()?;
        let res = run_blocking_with_permit(
            &self.network_scan_sem,
            BACKEND_SEMAPHORE_WAIT,
            || {
                network_busy_error(
                    "network_scan_busy",
                    "too many concurrent Wi-Fi scans; retry later",
                )
            },
            move || {
                let scan = client.scan().map_err(|err| match err {
                    NetworkError::Busy { ref message } | NetworkError::Backend { ref message }
                        if err.error_code() == Some("capture_active")
                            || message.contains("capture_active") =>
                    {
                        ApiError::service_unavailable("capture_active", message.clone())
                            .with_header("Retry-After", "1")
                            .with_error_code_header()
                    }
                    other => map_network_error(other),
                })?;
                serde_json::to_value(scan).map_err(|err| {
                    ApiError::internal("serialize_failed", format!("serialize network scan: {err}"))
                })
            },
        )
        .await;
        self.invalidate_cached_network_status();
        res
    }

    async fn network_scan_json(&self) -> ApiResult<Bytes> {
        if self
            .coordinator
            .phase()
            .map_err(map_storage_error)?
            .is_busy()
        {
            return Err(ApiError::service_unavailable(
                "capture_active",
                "Wi-Fi scan is temporarily unavailable while capture is active",
            )
            .with_header("Retry-After", "1")
            .with_error_code_header());
        }
        let client = self.require_network_scan_client()?;
        let res = run_blocking_with_permit(
            &self.network_scan_sem,
            BACKEND_SEMAPHORE_WAIT,
            || {
                network_busy_error(
                    "network_scan_busy",
                    "too many concurrent Wi-Fi scans; retry later",
                )
            },
            move || {
                let scan = client.scan().map_err(|err| match err {
                    NetworkError::Busy { ref message } | NetworkError::Backend { ref message }
                        if err.error_code() == Some("capture_active")
                            || message.contains("capture_active") =>
                    {
                        ApiError::service_unavailable("capture_active", message.clone())
                            .with_header("Retry-After", "1")
                            .with_error_code_header()
                    }
                    other => map_network_error(other),
                })?;
                encode_json_bytes(&scan, "network scan")
            },
        )
        .await;
        self.invalidate_cached_network_status();
        res
    }

    async fn create_network_credential(
        &self,
        principal_id: &str,
        passphrase: &str,
    ) -> ApiResult<Value> {
        if self
            .coordinator
            .phase()
            .map_err(map_storage_error)?
            .is_busy()
        {
            return Err(network_mutation_unavailable(
                "capture_active",
                "network credential creation is unavailable while capture is active",
            ));
        }
        let client = self.require_network_mutation_client()?;
        let principal = principal_id.to_owned();
        let pass = passphrase.to_owned();
        let res = run_blocking_with_permit(
            &self.network_mutation_sem,
            BACKEND_SEMAPHORE_WAIT,
            || {
                network_busy_error(
                    "network_busy",
                    "too many concurrent network requests; retry later",
                )
            },
            move || {
                let receipt = client
                    .create_credential(&principal, &pass)
                    .map_err(map_network_mutation_error)?;
                serde_json::to_value(receipt).map_err(|err| {
                    ApiError::internal(
                        "serialize_failed",
                        format!("serialize network credential receipt: {err}"),
                    )
                })
            },
        )
        .await;
        self.invalidate_cached_network_status();
        res
    }

    async fn apply_network_desired_state(
        &self,
        cmd: IdempotentCommand,
    ) -> ApiResult<CommandOutcome> {
        let req_hash = hex_encode(Sha256::digest(&cmd.canonical_body).as_slice());
        match self
            .completed_rpc_idempotency
            .lock()
            .map(|mut g| {
                g.lookup(
                    &cmd.principal_id,
                    NETWORK_MUTATION_SCOPE,
                    "applyNetworkDesiredState",
                    &cmd.idempotency_key,
                    &req_hash,
                )
            })
            .unwrap_or(CompletedRpcLookup::Miss)
        {
            CompletedRpcLookup::Conflict => {
                return Err(ApiError::network_idempotency_conflict(None));
            }
            CompletedRpcLookup::Match { mut outcome } => {
                outcome.replayed = true;
                return Ok(outcome);
            }
            CompletedRpcLookup::Miss => {}
        }

        let capture_busy = self
            .coordinator
            .phase()
            .map_err(map_storage_error)?
            .is_busy();
        if capture_busy {
            return Err(network_mutation_unavailable(
                "capture_active",
                "network changes are unavailable while capture is active",
            ));
        }
        let desired_val = cmd
            .body
            .get("desired")
            .cloned()
            .ok_or_else(|| ApiError::bad_request("missing desired network state"))?;
        let desired: ApplyDesiredState = serde_json::from_value(desired_val).map_err(|err| {
            ApiError::bad_request(format!("invalid desired network state: {err}"))
        })?;
        let client = self.require_network_mutation_client()?;
        let flush_client = self
            .network_probe_client
            .clone()
            .unwrap_or_else(|| client.clone());
        let principal = cmd.principal_id.clone();
        let key = cmd.idempotency_key.clone();

        let outcome = run_blocking_with_permit(
            &self.network_mutation_sem,
            BACKEND_SEMAPHORE_WAIT,
            || {
                network_busy_error(
                    "network_busy",
                    "too many concurrent network requests; retry later",
                )
            },
            move || {
                let res = client
                    .apply(&principal, &key, &desired)
                    .map_err(map_network_mutation_error)?;
                let body = serde_json::to_value(&res.receipt).map_err(|err| {
                    ApiError::internal(
                        "serialize_failed",
                        format!("serialize network receipt: {err}"),
                    )
                })?;
                Ok(CommandOutcome::accepted(body, res.replayed))
            },
        )
        .await?;
        if let Ok(mut guard) = self.completed_rpc_idempotency.lock() {
            guard.record(
                &cmd.principal_id,
                NETWORK_MUTATION_SCOPE,
                "applyNetworkDesiredState",
                &cmd.idempotency_key,
                &req_hash,
                outcome.clone(),
            );
        }
        self.invalidate_cached_network_status();
        if !outcome.replayed {
            spawn_deferred_network_response_flush(
                flush_client,
                Arc::clone(&self.background_helper_sem),
                self.bg_tasks.track(),
                self.shutdown_rx.clone(),
            );
        }
        Ok(outcome)
    }

    async fn retry_network_transaction(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        let req_hash = hex_encode(Sha256::digest(&cmd.canonical_body).as_slice());
        match self
            .completed_rpc_idempotency
            .lock()
            .map(|mut g| {
                g.lookup(
                    &cmd.principal_id,
                    NETWORK_MUTATION_SCOPE,
                    "retryNetworkTransaction",
                    &cmd.idempotency_key,
                    &req_hash,
                )
            })
            .unwrap_or(CompletedRpcLookup::Miss)
        {
            CompletedRpcLookup::Conflict => {
                return Err(ApiError::network_idempotency_conflict(None));
            }
            CompletedRpcLookup::Match { mut outcome } => {
                outcome.replayed = true;
                return Ok(outcome);
            }
            CompletedRpcLookup::Miss => {}
        }

        let capture_busy = self
            .coordinator
            .phase()
            .map_err(map_storage_error)?
            .is_busy();
        if capture_busy {
            return Err(network_mutation_unavailable(
                "capture_active",
                "network retry is unavailable while capture is active",
            ));
        }
        let tx_id = cmd
            .body
            .get("transaction_id")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::bad_request("missing transaction_id"))?
            .to_owned();
        let client = self.require_network_mutation_client()?;
        let flush_client = self
            .network_probe_client
            .clone()
            .unwrap_or_else(|| client.clone());
        let principal = cmd.principal_id.clone();
        let key = cmd.idempotency_key.clone();

        let outcome = run_blocking_with_permit(
            &self.network_mutation_sem,
            BACKEND_SEMAPHORE_WAIT,
            || {
                network_busy_error(
                    "network_busy",
                    "too many concurrent network requests; retry later",
                )
            },
            move || {
                let res = client.retry(&principal, &key, &tx_id).map_err(|err| {
                    if err.error_code() == Some("transaction_not_found")
                        || err.to_string().contains("transaction_not_found")
                    {
                        ApiError::network_transaction_not_found(&tx_id)
                    } else {
                        map_network_mutation_error(err)
                    }
                })?;
                let body = serde_json::to_value(&res.receipt).map_err(|err| {
                    ApiError::internal(
                        "serialize_failed",
                        format!("serialize retry receipt: {err}"),
                    )
                })?;
                Ok(CommandOutcome::accepted(body, res.replayed))
            },
        )
        .await?;
        if let Ok(mut guard) = self.completed_rpc_idempotency.lock() {
            guard.record(
                &cmd.principal_id,
                NETWORK_MUTATION_SCOPE,
                "retryNetworkTransaction",
                &cmd.idempotency_key,
                &req_hash,
                outcome.clone(),
            );
        }
        self.invalidate_cached_network_status();
        if !outcome.replayed {
            spawn_deferred_network_response_flush(
                flush_client,
                Arc::clone(&self.background_helper_sem),
                self.bg_tasks.track(),
                self.shutdown_rx.clone(),
            );
        }
        Ok(outcome)
    }

    async fn forget_network_client_profile(
        &self,
        cmd: IdempotentCommand,
    ) -> ApiResult<CommandOutcome> {
        let req_hash = hex_encode(Sha256::digest(&cmd.canonical_body).as_slice());
        match self
            .completed_rpc_idempotency
            .lock()
            .map(|mut g| {
                g.lookup(
                    &cmd.principal_id,
                    NETWORK_MUTATION_SCOPE,
                    "forgetNetworkClientProfile",
                    &cmd.idempotency_key,
                    &req_hash,
                )
            })
            .unwrap_or(CompletedRpcLookup::Miss)
        {
            CompletedRpcLookup::Conflict => {
                return Err(ApiError::network_idempotency_conflict(None));
            }
            CompletedRpcLookup::Match { mut outcome } => {
                outcome.replayed = true;
                return Ok(outcome);
            }
            CompletedRpcLookup::Miss => {}
        }

        let capture_busy = self
            .coordinator
            .phase()
            .map_err(map_storage_error)?
            .is_busy();
        if capture_busy {
            return Err(network_mutation_unavailable(
                "capture_active",
                "forgetting Wi-Fi profile is unavailable while capture is active",
            ));
        }
        let client = self.require_network_mutation_client()?;
        let flush_client = self
            .network_probe_client
            .clone()
            .unwrap_or_else(|| client.clone());
        let principal = cmd.principal_id.clone();
        let key = cmd.idempotency_key.clone();

        let outcome = run_blocking_with_permit(
            &self.network_mutation_sem,
            BACKEND_SEMAPHORE_WAIT,
            || {
                network_busy_error(
                    "network_busy",
                    "too many concurrent network requests; retry later",
                )
            },
            move || {
                let res = client
                    .forget(&principal, &key)
                    .map_err(map_network_mutation_error)?;
                let body = serde_json::to_value(&res.receipt).map_err(|err| {
                    ApiError::internal(
                        "serialize_failed",
                        format!("serialize forget receipt: {err}"),
                    )
                })?;
                Ok(CommandOutcome::accepted(body, res.replayed))
            },
        )
        .await?;
        if let Ok(mut guard) = self.completed_rpc_idempotency.lock() {
            guard.record(
                &cmd.principal_id,
                NETWORK_MUTATION_SCOPE,
                "forgetNetworkClientProfile",
                &cmd.idempotency_key,
                &req_hash,
                outcome.clone(),
            );
        }
        self.invalidate_cached_network_status();
        if !outcome.replayed {
            spawn_deferred_network_response_flush(
                flush_client,
                Arc::clone(&self.background_helper_sem),
                self.bg_tasks.track(),
                self.shutdown_rx.clone(),
            );
        }
        Ok(outcome)
    }

    async fn firmware_status(&self) -> ApiResult<Value> {
        let (checked_at, available, available_is_online, task) = self
            .firmware
            .lock()
            .map(|g| {
                (
                    g.checked_at,
                    g.available.clone(),
                    g.available_is_online,
                    g.task.clone(),
                )
            })
            .map_err(|_| ApiError::internal("firmware_poisoned", "firmware state poisoned"))?;
        let volume = Arc::clone(&self.volume);
        let deploy_client = self.deploy_status_client.clone();
        let release_manager = Arc::clone(&self.release_manager);
        let fallback_commit = self.config.software_commit.clone();
        run_blocking_with_permit(
            &self.firmware_blocking_sem,
            BACKEND_SEMAPHORE_WAIT,
            firmware_busy_error,
            move || {
                // R2-API-03: Never advertise a cached offline-only `/data/updates` bundle while
                // `/data` is released or unmounted (online OTA releases remain valid on rootfs).
                let effective_available = if available.is_some()
                    && !available_is_online
                    && (volume.is_volume_released() || !volume.is_mounted_and_writable())
                {
                    None
                } else {
                    available
                };
                Ok(build_firmware_status_payload(
                    deploy_client.as_ref(),
                    &release_manager,
                    &fallback_commit,
                    checked_at,
                    effective_available,
                    task,
                ))
            },
        )
        .await
    }

    async fn firmware_check(&self, force: bool) -> ApiResult<Value> {
        // API-05 + API-06: Never perform sync mount/fs checks on Tokio async workers; serve
        // isolated checks on `firmware_check_blocking_sem` (never `firmware_blocking_sem`),
        // enforce `firmware_force_check_cooldown` on `?force=true`, and single-flight coalesce
        // concurrent live refreshes onto one tracked leader task.
        let cache_hit_candidate = !force
            && self.firmware.lock().is_ok_and(|g| {
                g.checked_at.is_some()
                    && g.checked_instant
                        .is_some_and(|ts| ts.elapsed() < FIRMWARE_CHECK_CACHE_TTL)
            });

        if cache_hit_candidate {
            let existing_rx = self
                .firmware_check_inflight
                .lock()
                .ok()
                .and_then(|g| g.clone());
            if let Some(mut rx) = existing_rx {
                loop {
                    if let Some(res) = rx.borrow_and_update().clone() {
                        return res;
                    }
                    if rx.changed().await.is_err() {
                        return Err(firmware_busy_error());
                    }
                }
            }
            let volume = Arc::clone(&self.volume);
            let coordinator = Arc::clone(&self.coordinator);
            let updates_dir = self.volume.paths().updates_dir();
            let deploy_client = self.deploy_status_client.clone();
            let release_manager = Arc::clone(&self.release_manager);
            let fallback_commit = self.config.software_commit.clone();
            let ota_manifest_url = self.config.ota_manifest_url.clone();
            let ota_transport = Arc::clone(&self.config.ota_transport);
            let ota_trusted_pubkey = self.config.ota_trusted_pubkey;
            let firmware = Arc::clone(&self.firmware);
            let cooldown = self.config.firmware_force_check_cooldown;
            return run_blocking_with_permit(
                &self.firmware_check_blocking_sem,
                BACKEND_SEMAPHORE_WAIT,
                firmware_busy_error,
                move || {
                    run_firmware_check_blocking(
                        false,
                        cooldown,
                        volume,
                        coordinator,
                        updates_dir,
                        deploy_client,
                        release_manager,
                        fallback_commit,
                        ota_manifest_url,
                        ota_transport,
                        ota_trusted_pubkey,
                        firmware,
                    )
                },
            )
            .await;
        }

        let (leader_guard, mut rx) = {
            let mut inflight = self.firmware_check_inflight.lock().map_err(|_| {
                ApiError::internal(
                    "firmware_poisoned",
                    "firmware check single-flight mutex poisoned",
                )
            })?;
            if let Some(existing_rx) = inflight.as_ref() {
                (None, existing_rx.clone())
            } else {
                let (tx, rx) = tokio::sync::watch::channel(None);
                *inflight = Some(rx.clone());
                (
                    Some(FirmwareCheckInflightGuard {
                        slot: Arc::clone(&self.firmware_check_inflight),
                        tx: Some(tx),
                    }),
                    rx,
                )
            }
        };

        if let Some(guard) = leader_guard {
            let volume = Arc::clone(&self.volume);
            let coordinator = Arc::clone(&self.coordinator);
            let updates_dir = self.volume.paths().updates_dir();
            let deploy_client = self.deploy_status_client.clone();
            let release_manager = Arc::clone(&self.release_manager);
            let fallback_commit = self.config.software_commit.clone();
            let ota_manifest_url = self.config.ota_manifest_url.clone();
            let ota_transport = Arc::clone(&self.config.ota_transport);
            let ota_trusted_pubkey = self.config.ota_trusted_pubkey;
            let firmware = Arc::clone(&self.firmware);
            let cooldown = self.config.firmware_force_check_cooldown;
            let sem = Arc::clone(&self.firmware_check_blocking_sem);
            let task_guard = self.bg_tasks.track();

            tokio::spawn(async move {
                let _task_guard = task_guard;
                let res = run_blocking_with_permit(
                    &sem,
                    BACKEND_SEMAPHORE_WAIT,
                    firmware_busy_error,
                    move || {
                        run_firmware_check_blocking(
                            force,
                            cooldown,
                            volume,
                            coordinator,
                            updates_dir,
                            deploy_client,
                            release_manager,
                            fallback_commit,
                            ota_manifest_url,
                            ota_transport,
                            ota_trusted_pubkey,
                            firmware,
                        )
                    },
                )
                .await;
                guard.finish(res);
            });
        }

        loop {
            if let Some(res) = rx.borrow_and_update().clone() {
                return res;
            }
            if rx.changed().await.is_err() {
                return Err(firmware_busy_error());
            }
        }
    }

    async fn firmware_update(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        let commit = cmd
            .body
            .get("commit")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::bad_request("missing commit"))?
            .to_owned();
        validate_commit_sha(&commit).map_err(map_deploy_error)?;

        let req_hash = hex_encode(Sha256::digest(&cmd.canonical_body).as_slice());
        match self
            .completed_rpc_idempotency
            .lock()
            .map(|mut g| {
                g.lookup(
                    &cmd.principal_id,
                    "firmwareUpdate",
                    "firmwareUpdate",
                    &cmd.idempotency_key,
                    &req_hash,
                )
            })
            .unwrap_or(CompletedRpcLookup::Miss)
        {
            CompletedRpcLookup::Conflict => {
                return Err(ApiError::conflict(
                    "idempotency_conflict",
                    "Idempotency-Key reused with different firmware payload",
                )
                .with_error_code_header());
            }
            // API-04: Return the cached `202` acceptance response directly (optionally refreshed
            // via strictly read-only status inspection) without EVER bypassing `capture_busy` or
            // `VolumeHandleLease` to trigger a fresh mutating RPC.
            CompletedRpcLookup::Match { mut outcome } => {
                outcome.replayed = true;
                if let Some(task_id) = outcome
                    .body
                    .as_ref()
                    .and_then(|b| b.get("id"))
                    .and_then(Value::as_str)
                    && let Some(refreshed) = self.try_refresh_firmware_task_readonly(task_id).await
                {
                    outcome.body = Some(refreshed);
                }
                return Ok(outcome);
            }
            CompletedRpcLookup::Miss => {}
        }

        let capture_busy = self
            .coordinator
            .phase()
            .map_err(map_storage_error)?
            .is_busy();
        if capture_busy {
            return Err(ApiError::conflict(
                "capture_active",
                "firmware update is prohibited while capture is active",
            )
            .with_error_code_header());
        }
        let Some(rpc) = self.deploy_client.clone() else {
            return Err(ApiError::service_unavailable(
                "firmware_unavailable",
                "privileged firmware deploy controller is unavailable",
            )
            .with_header("Retry-After", "1")
            .with_error_code_header());
        };

        let volume = Arc::clone(&self.volume);
        let staged_bundle = self.volume.paths().updates_dir().join(&commit);
        let ota_enabled = self.config.ota_manifest_url.is_some();
        let deploy_status_client = self.deploy_status_client.clone();
        let release_manager = Arc::clone(&self.release_manager);
        let commit_for_task = commit.clone();
        let principal_for_rpc = cmd.principal_id.clone();
        let idem_for_rpc = cmd.idempotency_key.clone();
        let req_hash_for_task = req_hash.clone();

        let (task, rpc_replayed, offline_lease_to_watch) = run_blocking_with_permit(
            &self.firmware_blocking_sem,
            BACKEND_SEMAPHORE_WAIT,
            firmware_busy_error,
            move || {
                // R2-API-03 / API-04: Always validate `VolumeHandleLease`, volume mount state,
                // and non-symlink directory checks before dispatching an offline bundle install.
                // When `/data` is released/unmounted and online OTA is enabled, proceed directly
                // to `rpc.ota_update_idempotent` (which stages on ext4 rootfs without `/data`).
                let mut offline_lease: Option<VolumeHandleLease> = None;
                let mut bundle_exists = false;
                if let Some(lease) = volume.try_acquire_handle_lease() {
                    if !volume.is_volume_released() && volume.is_mounted_and_writable() {
                        match fs::symlink_metadata(&staged_bundle) {
                            Ok(meta) => {
                                if meta.file_type().is_symlink() || !meta.is_dir() {
                                    return Err(ApiError::unprocessable(
                                        "invalid_firmware_bundle",
                                        "staged firmware bundle path must be a non-symlink directory",
                                    )
                                    .with_error_code_header());
                                }
                                bundle_exists = true;
                                offline_lease = Some(lease);
                            }
                            Err(_) => {
                                drop(lease);
                            }
                        }
                    } else {
                        drop(lease);
                    }
                }

                let use_online_ota = if bundle_exists {
                    false
                } else if ota_enabled {
                    true
                } else if volume.is_volume_released() || !volume.is_mounted_and_writable() {
                    return Err(ApiError::storage_unavailable(
                        "recording volume is unavailable or released for safe swap",
                    ));
                } else {
                    false
                };

                let out = if use_online_ota {
                    drop(offline_lease.take());
                    rpc.ota_update_idempotent(
                        &commit_for_task,
                        true,
                        Some(&principal_for_rpc),
                        Some(&idem_for_rpc),
                        Some(&req_hash_for_task),
                    )
                    .map_err(map_deploy_error)?
                } else {
                    match rpc.install_idempotent(
                        &staged_bundle,
                        &commit_for_task,
                        true,
                        Some(&principal_for_rpc),
                        Some(&idem_for_rpc),
                        Some(&req_hash_for_task),
                    ) {
                        Ok(out) => out,
                        Err(DeployError::InvalidBundle { .. }) if !bundle_exists => {
                            return Err(ApiError::conflict(
                                "update_not_staged",
                                format!(
                                    "offline firmware bundle for commit {commit_for_task} is not staged under /data/updates/"
                                ),
                            )
                            .with_error_code_header());
                        }
                        Err(err) => return Err(map_deploy_error(err)),
                    }
                };
                let lease_for_watcher = if !use_online_ota
                    && !out.replayed
                    && !out.task.status.is_terminal()
                {
                    offline_lease.take().map(|lease| (lease, out.task.id.clone()))
                } else {
                    None
                };
                let val = serde_json::to_value(out.task).map_err(|err| {
                    ApiError::internal(
                        "serialize_failed",
                        format!("serialize firmware task: {err}"),
                    )
                })?;
                Ok((val, out.replayed, lease_for_watcher))
            },
        )
        .await?;

        if let Some((lease, task_id)) = offline_lease_to_watch {
            spawn_offline_firmware_lease_watcher(
                lease,
                task_id,
                deploy_status_client,
                release_manager,
                Arc::clone(&self.background_helper_sem),
                self.bg_tasks.track(),
                self.shutdown_rx.clone(),
            );
        }
        let outcome = CommandOutcome::accepted(task.clone(), rpc_replayed);
        if let Ok(mut guard) = self.completed_rpc_idempotency.lock() {
            guard.record(
                &cmd.principal_id,
                "firmwareUpdate",
                "firmwareUpdate",
                &cmd.idempotency_key,
                &req_hash,
                outcome.clone(),
            );
        }

        let mut guard = self
            .firmware
            .lock()
            .map_err(|_| ApiError::internal("firmware_poisoned", "firmware state poisoned"))?;
        guard.checked_instant = None;
        guard.last_force_check_instant = None;
        guard.task = Some(task);
        if let Ok(mut rel_cache) = self.cached_release_status.lock() {
            *rel_cache = None;
        }
        Ok(outcome)
    }

    async fn firmware_rollback(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        let commit = cmd
            .body
            .get("commit")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::bad_request("missing commit"))?
            .to_owned();
        validate_commit_sha(&commit).map_err(map_deploy_error)?;

        let req_hash = hex_encode(Sha256::digest(&cmd.canonical_body).as_slice());
        match self
            .completed_rpc_idempotency
            .lock()
            .map(|mut g| {
                g.lookup(
                    &cmd.principal_id,
                    "rollbackFirmware",
                    "rollbackFirmware",
                    &cmd.idempotency_key,
                    &req_hash,
                )
            })
            .unwrap_or(CompletedRpcLookup::Miss)
        {
            CompletedRpcLookup::Conflict => {
                return Err(ApiError::conflict(
                    "idempotency_conflict",
                    "Idempotency-Key reused with different firmware rollback payload",
                )
                .with_error_code_header());
            }
            // API-04: Return the cached `202` acceptance response directly (with optional
            // strictly read-only status refresh) without dispatching a mutating rollback RPC.
            CompletedRpcLookup::Match { mut outcome } => {
                outcome.replayed = true;
                if let Some(task_id) = outcome
                    .body
                    .as_ref()
                    .and_then(|b| b.get("id"))
                    .and_then(Value::as_str)
                    && let Some(refreshed) = self.try_refresh_firmware_task_readonly(task_id).await
                {
                    outcome.body = Some(refreshed);
                }
                return Ok(outcome);
            }
            CompletedRpcLookup::Miss => {}
        }

        let capture_busy = self
            .coordinator
            .phase()
            .map_err(map_storage_error)?
            .is_busy();
        if capture_busy {
            return Err(ApiError::conflict(
                "capture_active",
                "firmware rollback is prohibited while capture is active",
            )
            .with_error_code_header());
        }
        let Some(rpc) = self.deploy_client.clone() else {
            return Err(ApiError::service_unavailable(
                "firmware_unavailable",
                "privileged firmware deploy controller is unavailable",
            )
            .with_header("Retry-After", "1")
            .with_error_code_header());
        };

        let commit_for_task = commit.clone();
        let principal_for_rpc = cmd.principal_id.clone();
        let idem_for_rpc = cmd.idempotency_key.clone();
        let req_hash_for_task = req_hash.clone();
        let (task, rpc_replayed) = run_blocking_with_permit(
            &self.firmware_blocking_sem,
            BACKEND_SEMAPHORE_WAIT,
            firmware_busy_error,
            move || {
                let out = rpc
                    .rollback_idempotent(
                        &commit_for_task,
                        true,
                        Some(&principal_for_rpc),
                        Some(&idem_for_rpc),
                        Some(&req_hash_for_task),
                    )
                    .map_err(map_deploy_error)?;
                let val = serde_json::to_value(out.task).map_err(|err| {
                    ApiError::internal(
                        "serialize_failed",
                        format!("serialize firmware task: {err}"),
                    )
                })?;
                Ok((val, out.replayed))
            },
        )
        .await?;
        let outcome = CommandOutcome::accepted(task.clone(), rpc_replayed);
        if let Ok(mut guard) = self.completed_rpc_idempotency.lock() {
            guard.record(
                &cmd.principal_id,
                "rollbackFirmware",
                "rollbackFirmware",
                &cmd.idempotency_key,
                &req_hash,
                outcome.clone(),
            );
        }

        let mut guard = self
            .firmware
            .lock()
            .map_err(|_| ApiError::internal("firmware_poisoned", "firmware state poisoned"))?;
        guard.checked_instant = None;
        guard.last_force_check_instant = None;
        guard.task = Some(task);
        if let Ok(mut rel_cache) = self.cached_release_status.lock() {
            *rel_cache = None;
        }
        Ok(outcome)
    }

    fn record_audit(&self, event: AuditEvent) -> ApiResult<()> {
        let _ = self.record_audit_durable_at(event, Instant::now())?;
        Ok(())
    }

    async fn record_audit_durable(&self, event: AuditEvent) -> ApiResult<bool> {
        self.record_audit_durable_at_async(event, Instant::now())
            .await
    }

    fn get_web_asset(&self, name: &str) -> Option<StaticAsset> {
        self.web_assets.get(name).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::MockCaptureBackend;
    use miro_ego_core::config::{
        AudioConfig, CameraConfig, DEVICE_CONFIG_SCHEMA, DeviceIdentity, ListenConfig,
        RecordingEncoding, StorageConfig,
    };
    use miro_ego_core::paths::DataVolumePaths;
    use miro_ego_storage::volume::{FsCapacity, VolumePolicy};
    use miro_ego_storage::{AuditConfig, ClockSyncProbe, ClockSyncSource, CoordinatorConfig};
    use std::io;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::AtomicUsize;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct CountingVolumeProbe {
        volume_probes: AtomicUsize,
        available_bytes: u64,
    }

    impl VolumeProbe for CountingVolumeProbe {
        fn probe_volume(&self, _mountpoint: &Path) -> io::Result<FsCapacity> {
            self.volume_probes.fetch_add(1, Ordering::SeqCst);
            Ok(FsCapacity {
                total_bytes: 64 * 1024 * 1024 * 1024,
                available_bytes: self.available_bytes,
                available_inodes: 100_000,
                read_only: false,
                writable: true,
                is_exfat: true,
                device_id: 42,
                mount_identity: "42:1".to_owned(),
                mounted: true,
            })
        }

        fn probe_system(&self, _state_root: &Path) -> io::Result<(u64, u64)> {
            Ok((2 * 1024 * 1024 * 1024, 100_000))
        }
    }

    #[tokio::test]
    async fn device_info_uses_cached_network_health_single_volume_probe_and_wires_run_dir() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-gw-devinfo-{}-{unique}",
            std::process::id()
        ));
        let data_dir = root.join("data");
        let state_dir = root.join("state");
        let run_dir = root.join("run");
        for dir in [&data_dir, &state_dir, &run_dir] {
            fs::create_dir_all(dir).unwrap();
        }

        let probe = Arc::new(CountingVolumeProbe {
            volume_probes: AtomicUsize::new(0),
            available_bytes: 16 * 1024 * 1024 * 1024,
        });
        let paths = DataVolumePaths::new(data_dir.clone());
        let volume = Arc::new(ExfatVolumeManager::with_probe(
            paths.clone(),
            VolumePolicy::relaxed_for_tests(1024 * 1024),
            Arc::clone(&probe) as Arc<dyn VolumeProbe>,
        ));
        volume.ensure_layout().unwrap();
        let _ = volume.ensure_metadata().unwrap();

        let catalog = Arc::new(BinarySessionCatalog::open(paths.clone()).unwrap());
        let v_audit = Arc::clone(&volume);
        let audit = Arc::new(AuditLogger::new(
            paths.clone(),
            AuditConfig::default(),
            Arc::new(move || v_audit.is_mounted_and_writable()),
        ));
        let v_logs = Arc::clone(&volume);
        let logs = Arc::new(LogStore::new(
            paths,
            Arc::new(move || v_logs.is_mounted_and_writable()),
        ));
        let mjpeg_hub = Arc::new(MjpegPreviewHub::new(30));
        let capture_backend: Arc<dyn CaptureBackend> =
            Arc::new(MockCaptureBackend::new(30, Arc::clone(&mjpeg_hub), None));
        let coordinator = Arc::new(CaptureCoordinator::new(
            CoordinatorConfig::default(),
            Arc::clone(&volume),
            Arc::clone(&catalog),
            Arc::clone(&capture_backend),
        ));

        // Bind a counting Unix socket that rejects/closes immediately so startup probe finishes
        // quickly, while recording every connection accepted on the socket.
        let sock_path = run_dir.join("network-control.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let accepts = Arc::new(AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let accepts_bg = Arc::clone(&accepts);
        let accept_thread = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                if let Ok((_stream, _)) = listener.accept() {
                    accepts_bg.fetch_add(1, Ordering::SeqCst);
                } else {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        });

        let boot_id = super::super::clock::read_linux_boot_id();
        fs::write(
            run_dir.join("clock-state.json"),
            serde_json::to_vec(&json!({
                "schema": miro_ego_network::clock::CLOCK_STATE_SCHEMA,
                "boot_id": boot_id,
                "synchronized_at_ms": 1_765_000_000_000_u64,
                "synchronized_mono_ns": 1_000_000_000_u64,
            }))
            .unwrap(),
        )
        .unwrap();

        let dev_cfg = DeviceConfig {
            schema: DEVICE_CONFIG_SCHEMA.to_owned(),
            device: DeviceIdentity {
                device_id: "rdk-x5-unit-01".to_owned(),
                device_label: "Miro-Ego-UNIT01".to_owned(),
                hardware_fingerprint: "hw-unit-01".to_owned(),
            },
            listen: ListenConfig {
                host: "127.0.0.1".to_owned(),
                port: 8080,
            },
            storage: StorageConfig {
                mountpoint: data_dir.clone(),
                minimum_available_bytes: 1024 * 1024,
                minimum_available_inodes: 1,
            },
            state_root: state_dir,
            camera: CameraConfig {
                device: PathBuf::from("/dev/video0"),
                width: 2560,
                height: 720,
                fps: 30,
                frame_decimation: 1,
                exposure_time_absolute: None,
                calibration_file: None,
                camera_audio_offset_ns: 0,
                camera_imu_offset_ns: 0,
            },
            recording: RecordingEncoding::default(),
            audio: AudioConfig::default(),
            security: SecurityConfig::Lab {
                isolated_network: true,
            },
            segment_seconds: 60.0,
        };

        let mut backend_cfg = ProductionBackendConfig::from_device_config(dev_cfg);
        backend_cfg.network_socket = Some(sock_path);
        backend_cfg.run_dir = Some(run_dir);
        backend_cfg.mock_mode = true;

        let backend = ProductionGatewayBackend::new(
            backend_cfg,
            coordinator,
            Arc::clone(&volume),
            catalog,
            audit,
            logs,
            mjpeg_hub,
            None,
        );

        // Startup probe connected once (and saw EOF -> unhealthy).
        let startup_accepts = accepts.load(Ordering::SeqCst);
        assert_eq!(startup_accepts, 1);

        // `ProductionGatewayBackend::new` passed `run_dir` to `ClockStateService` so `snapshot()`
        // resolves locally with zero RPC connections!
        let clk_snap = backend.clock.snapshot();
        assert_eq!(clk_snap.source, ClockSyncSource::Client);
        assert_eq!(accepts.load(Ordering::SeqCst), startup_accepts);

        // Reset volume probe counter and call `device_info()`: must probe `/data` ONCE and make 0 RPCs!
        probe.volume_probes.store(0, Ordering::SeqCst);
        let info1 = backend.device_info(SecurityProfile::Lab).await.unwrap();
        assert_eq!(probe.volume_probes.load(Ordering::SeqCst), 1);
        assert_eq!(accepts.load(Ordering::SeqCst), startup_accepts);
        assert_eq!(info1["capabilities"]["network_mutation"], false);
        assert_eq!(
            info1["capabilities"]["calibration_capture"]["enabled"],
            true
        );
        assert_eq!(info1["storage"]["writable"], true);

        // Updating cached health via supervisor/network_status immediately reflects in `device_info()`
        // without touching the Unix socket!
        backend.set_network_controller_healthy(true);
        let info2 = backend.device_info(SecurityProfile::Lab).await.unwrap();
        assert_eq!(probe.volume_probes.load(Ordering::SeqCst), 2);
        assert_eq!(accepts.load(Ordering::SeqCst), startup_accepts);
        assert_eq!(info2["capabilities"]["network_mutation"], true);

        // When volume is released for SafeSwap, `device_info()` performs 0 volume probes!
        volume.set_volume_released(true);
        let info3 = backend.device_info(SecurityProfile::Lab).await.unwrap();
        assert_eq!(probe.volume_probes.load(Ordering::SeqCst), 2);
        assert_eq!(info3["storage"]["writable"], false);
        assert_eq!(
            info3["capabilities"]["calibration_capture"]["enabled"],
            false
        );
        assert_eq!(
            info3["capabilities"]["calibration_capture"]["disabled_reason"],
            "storage_unavailable"
        );

        stop.store(true, Ordering::Release);
        let _ = accept_thread.join();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn audit_poll_coalescer_coalesces_multi_endpoint_polls_and_respects_expiry_window() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-gw-audit-coalesce-{}-{unique}",
            std::process::id()
        ));
        let data_dir = root.join("data");
        let state_dir = root.join("state");
        for dir in [&data_dir, &state_dir] {
            fs::create_dir_all(dir).unwrap();
        }

        let probe = Arc::new(CountingVolumeProbe {
            volume_probes: AtomicUsize::new(0),
            available_bytes: 16 * 1024 * 1024 * 1024,
        });
        let paths = DataVolumePaths::new(data_dir.clone());
        let volume = Arc::new(ExfatVolumeManager::with_probe(
            paths.clone(),
            VolumePolicy::relaxed_for_tests(1024 * 1024),
            Arc::clone(&probe) as Arc<dyn VolumeProbe>,
        ));
        volume.ensure_layout().unwrap();
        let _ = volume.ensure_metadata().unwrap();

        let catalog = Arc::new(BinarySessionCatalog::open(paths.clone()).unwrap());
        let v_audit = Arc::clone(&volume);
        let audit = Arc::new(AuditLogger::new(
            paths.clone(),
            AuditConfig::default(),
            Arc::new(move || v_audit.is_mounted_and_writable()),
        ));
        let v_logs = Arc::clone(&volume);
        let logs = Arc::new(LogStore::new(
            paths,
            Arc::new(move || v_logs.is_mounted_and_writable()),
        ));
        let mjpeg_hub = Arc::new(MjpegPreviewHub::new(30));
        let capture_backend: Arc<dyn CaptureBackend> =
            Arc::new(MockCaptureBackend::new(30, Arc::clone(&mjpeg_hub), None));
        let coordinator = Arc::new(CaptureCoordinator::new(
            CoordinatorConfig::default(),
            Arc::clone(&volume),
            Arc::clone(&catalog),
            Arc::clone(&capture_backend),
        ));

        let dev_cfg = DeviceConfig {
            schema: DEVICE_CONFIG_SCHEMA.to_owned(),
            device: DeviceIdentity {
                device_id: "rdk-x5-audit-01".to_owned(),
                device_label: "Miro-Ego-AUDIT01".to_owned(),
                hardware_fingerprint: "hw-audit-01".to_owned(),
            },
            listen: ListenConfig {
                host: "127.0.0.1".to_owned(),
                port: 8080,
            },
            storage: StorageConfig {
                mountpoint: data_dir.clone(),
                minimum_available_bytes: 1024 * 1024,
                minimum_available_inodes: 1,
            },
            state_root: state_dir,
            camera: CameraConfig {
                device: PathBuf::from("/dev/video0"),
                width: 2560,
                height: 720,
                fps: 30,
                frame_decimation: 1,
                exposure_time_absolute: None,
                calibration_file: None,
                camera_audio_offset_ns: 0,
                camera_imu_offset_ns: 0,
            },
            recording: RecordingEncoding::default(),
            audio: AudioConfig::default(),
            security: SecurityConfig::Lab {
                isolated_network: true,
            },
            segment_seconds: 60.0,
        };
        let mut backend_cfg = ProductionBackendConfig::from_device_config(dev_cfg);
        backend_cfg.network_socket = None;
        backend_cfg.mock_mode = true;

        let backend = ProductionGatewayBackend::new(
            backend_cfg,
            coordinator,
            Arc::clone(&volume),
            catalog,
            Arc::clone(&audit),
            logs,
            mjpeg_hub,
            None,
        );

        let make_poll = |req_id: &str, principal: Option<&str>, op: &str| AuditEvent {
            schema: miro_ego_storage::audit::API_AUDIT_EVENT_SCHEMA.to_owned(),
            recorded_at: "2026-12-02T12:00:00Z".to_owned(),
            request_id: req_id.to_owned(),
            principal_id: principal.map(str::to_owned),
            operation_id: op.to_owned(),
            resource_id: None,
            outcome: "allowed".to_owned(),
        };

        let t0 = Instant::now();
        // Initial poll for each of the 3 alternating endpoints writes once immediately.
        for op in ["getDevice", "getCaptureStatus", "getNetworkStatus"] {
            assert!(
                backend
                    .record_audit_durable_at(make_poll(&format!("init-{op}"), Some("ui"), op), t0)
                    .unwrap()
            );
        }
        let audit_path = audit.active_log_path();
        let initial_lines: Vec<Value> = fs::read_to_string(&audit_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(initial_lines.len(), 3);

        // Now interleave 5 rounds of all 3 endpoints within the 30s window:
        // must coalesce completely with ZERO disk writes and ZERO volume probes!
        probe.volume_probes.store(0, Ordering::SeqCst);
        for round in 1..=5_u64 {
            let ts = t0 + Duration::from_secs(round);
            for op in ["getDevice", "getCaptureStatus", "getNetworkStatus"] {
                assert!(
                    backend
                        .record_audit_durable_at(
                            make_poll(&format!("r{round}-{op}"), Some("ui"), op),
                            ts,
                        )
                        .unwrap()
                );
            }
        }
        assert_eq!(
            probe.volume_probes.load(Ordering::SeqCst),
            0,
            "coalesced poll hits must perform zero volume probes"
        );
        let mid_lines: Vec<String> = fs::read_to_string(&audit_path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            mid_lines.len(),
            3,
            "interleaved multi-endpoint polls must not evict each other"
        );

        // `flush_expired_coalesced_audit` before 30s must NOT flush fresh entries!
        assert_eq!(
            backend.flush_expired_coalesced_audit_at(t0 + Duration::from_secs(10)),
            0
        );
        assert_eq!(fs::read_to_string(&audit_path).unwrap().lines().count(), 3);

        // After 30s expires, `flush_expired_coalesced_audit` flushes all 3 with poll_count=5.
        assert_eq!(
            backend.flush_expired_coalesced_audit_at(t0 + Duration::from_secs(31)),
            3
        );
        let flushed_lines: Vec<Value> = fs::read_to_string(&audit_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(flushed_lines.len(), 6);
        for rec in &flushed_lines[3..6] {
            assert_eq!(rec["poll_count"], 5);
        }

        // Verify bounded 64-key cap evicts the oldest key instead of growing unbounded.
        let t_cap = t0 + Duration::from_secs(100);
        for i in 0..=AUDIT_POLL_COALESCE_MAX_KEYS {
            let p = format!("p-{i}");
            backend
                .record_audit_durable_at(
                    make_poll(&format!("init-{i}"), Some(&p), "getDevice"),
                    t_cap,
                )
                .unwrap();
            backend
                .record_audit_durable_at(
                    make_poll(&format!("coal-{i}"), Some(&p), "getDevice"),
                    t_cap + Duration::from_millis(i as u64 + 1),
                )
                .unwrap();
        }
        let pending_len = backend.audit_coalescer.lock().unwrap().pending.len();
        assert_eq!(pending_len, AUDIT_POLL_COALESCE_MAX_KEYS);
        backend.flush_all_coalesced_audit();
        assert!(backend.audit_coalescer.lock().unwrap().pending.is_empty());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn audit_poll_coalescer_covers_all_web_ui_read_polls_without_disk_writes() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-gw-audit-all-polls-{}-{unique}",
            std::process::id()
        ));
        let data_dir = root.join("data");
        let state_dir = root.join("state");
        for dir in [&data_dir, &state_dir] {
            fs::create_dir_all(dir).unwrap();
        }

        let probe = Arc::new(CountingVolumeProbe {
            volume_probes: AtomicUsize::new(0),
            available_bytes: 16 * 1024 * 1024 * 1024,
        });
        let paths = DataVolumePaths::new(data_dir.clone());
        let volume = Arc::new(ExfatVolumeManager::with_probe(
            paths.clone(),
            VolumePolicy::relaxed_for_tests(1024 * 1024),
            Arc::clone(&probe) as Arc<dyn VolumeProbe>,
        ));
        volume.ensure_layout().unwrap();
        let _ = volume.ensure_metadata().unwrap();

        let catalog = Arc::new(BinarySessionCatalog::open(paths.clone()).unwrap());
        let v_audit = Arc::clone(&volume);
        let audit = Arc::new(AuditLogger::new(
            paths.clone(),
            AuditConfig::default(),
            Arc::new(move || v_audit.is_mounted_and_writable()),
        ));
        let v_logs = Arc::clone(&volume);
        let logs = Arc::new(LogStore::new(
            paths,
            Arc::new(move || v_logs.is_mounted_and_writable()),
        ));
        let mjpeg_hub = Arc::new(MjpegPreviewHub::new(30));
        let capture_backend: Arc<dyn CaptureBackend> =
            Arc::new(MockCaptureBackend::new(30, Arc::clone(&mjpeg_hub), None));
        let coordinator = Arc::new(CaptureCoordinator::new(
            CoordinatorConfig::default(),
            Arc::clone(&volume),
            Arc::clone(&catalog),
            Arc::clone(&capture_backend),
        ));

        let dev_cfg = DeviceConfig {
            schema: DEVICE_CONFIG_SCHEMA.to_owned(),
            device: DeviceIdentity {
                device_id: "rdk-x5-audit-02".to_owned(),
                device_label: "Miro-Ego-AUDIT02".to_owned(),
                hardware_fingerprint: "hw-audit-02".to_owned(),
            },
            listen: ListenConfig {
                host: "127.0.0.1".to_owned(),
                port: 8080,
            },
            storage: StorageConfig {
                mountpoint: data_dir,
                minimum_available_bytes: 1024 * 1024,
                minimum_available_inodes: 1,
            },
            state_root: state_dir,
            camera: CameraConfig {
                device: PathBuf::from("/dev/video0"),
                width: 2560,
                height: 720,
                fps: 30,
                frame_decimation: 1,
                exposure_time_absolute: None,
                calibration_file: None,
                camera_audio_offset_ns: 0,
                camera_imu_offset_ns: 0,
            },
            recording: RecordingEncoding::default(),
            audio: AudioConfig::default(),
            security: SecurityConfig::Lab {
                isolated_network: true,
            },
            segment_seconds: 60.0,
        };
        let mut backend_cfg = ProductionBackendConfig::from_device_config(dev_cfg);
        backend_cfg.network_socket = None;
        backend_cfg.mock_mode = true;

        let backend = ProductionGatewayBackend::new(
            backend_cfg,
            coordinator,
            Arc::clone(&volume),
            catalog,
            Arc::clone(&audit),
            logs,
            mjpeg_hub,
            None,
        );

        let all_poll_ops = [
            "getDevice",
            "getCaptureStatus",
            "getNetworkStatus",
            "getCaptureReadiness",
            "getCaptureTimer",
            "getVoice",
            "getDeviceClock",
            "inspectDeviceClock",
            "listSessions",
            "listLogs",
            "getCurrentSafeSwapReceipt",
            "firmwareStatus",
        ];
        let make_poll = |req_id: &str, op: &str| AuditEvent {
            schema: miro_ego_storage::audit::API_AUDIT_EVENT_SCHEMA.to_owned(),
            recorded_at: "2026-12-02T12:00:00Z".to_owned(),
            request_id: req_id.to_owned(),
            principal_id: Some("web-ui".to_owned()),
            operation_id: op.to_owned(),
            resource_id: None,
            outcome: "allowed".to_owned(),
        };

        let t0 = Instant::now();
        for op in all_poll_ops {
            assert!(
                backend
                    .record_audit_durable_at(make_poll(&format!("init-{op}"), op), t0)
                    .unwrap()
            );
        }
        let audit_path = audit.active_log_path();
        assert_eq!(
            fs::read_to_string(&audit_path).unwrap().lines().count(),
            all_poll_ops.len()
        );

        // Interleaving all 8 Web UI read poll ops must coalesce cleanly with zero disk writes
        // and zero volume probes!
        probe.volume_probes.store(0, Ordering::SeqCst);
        for round in 1..=6_u64 {
            let ts = t0 + Duration::from_secs(round);
            for op in all_poll_ops {
                assert!(
                    backend
                        .record_audit_durable_at(make_poll(&format!("r{round}-{op}"), op), ts)
                        .unwrap()
                );
            }
        }
        assert_eq!(probe.volume_probes.load(Ordering::SeqCst), 0);
        assert_eq!(
            fs::read_to_string(&audit_path).unwrap().lines().count(),
            all_poll_ops.len(),
            "alternating Web UI poll ops must not flush pending audit entries to /data"
        );

        assert_eq!(
            backend.flush_expired_coalesced_audit_at(t0 + Duration::from_secs(31)),
            all_poll_ops.len()
        );
        let flushed: Vec<Value> = fs::read_to_string(&audit_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(flushed.len(), all_poll_ops.len() * 2);
        for rec in &flushed[all_poll_ops.len()..] {
            assert_eq!(rec["poll_count"], 6);
        }

        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn data_read_endpoints_enforce_open_handle_leases_when_volume_released_for_safe_swap() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-gw-safeswap-lease-{}-{unique}",
            std::process::id()
        ));
        let data_dir = root.join("data");
        let state_dir = root.join("state");
        for dir in [&data_dir, &state_dir] {
            fs::create_dir_all(dir).unwrap();
        }

        let probe = Arc::new(CountingVolumeProbe {
            volume_probes: AtomicUsize::new(0),
            available_bytes: 16 * 1024 * 1024 * 1024,
        });
        let paths = DataVolumePaths::new(data_dir.clone());
        let volume = Arc::new(ExfatVolumeManager::with_probe(
            paths.clone(),
            VolumePolicy::relaxed_for_tests(1024 * 1024),
            Arc::clone(&probe) as Arc<dyn VolumeProbe>,
        ));
        volume.ensure_layout().unwrap();
        let _ = volume.ensure_metadata().unwrap();
        fs::write(paths.logs_dir().join("device.log"), b"hello-log\n").unwrap();

        let catalog = Arc::new(BinarySessionCatalog::open(paths.clone()).unwrap());
        let v_audit = Arc::clone(&volume);
        let audit = Arc::new(AuditLogger::new(
            paths.clone(),
            AuditConfig::default(),
            Arc::new(move || v_audit.is_mounted_and_writable()),
        ));
        let v_logs = Arc::clone(&volume);
        let logs = Arc::new(LogStore::new(
            paths,
            Arc::new(move || v_logs.is_mounted_and_writable()),
        ));
        let mjpeg_hub = Arc::new(MjpegPreviewHub::new(30));
        let capture_backend: Arc<dyn CaptureBackend> =
            Arc::new(MockCaptureBackend::new(30, Arc::clone(&mjpeg_hub), None));
        let coordinator = Arc::new(CaptureCoordinator::new(
            CoordinatorConfig::default(),
            Arc::clone(&volume),
            Arc::clone(&catalog),
            Arc::clone(&capture_backend),
        ));

        let dev_cfg = DeviceConfig {
            schema: DEVICE_CONFIG_SCHEMA.to_owned(),
            device: DeviceIdentity {
                device_id: "rdk-x5-lease-01".to_owned(),
                device_label: "Miro-Ego-LEASE01".to_owned(),
                hardware_fingerprint: "hw-lease-01".to_owned(),
            },
            listen: ListenConfig {
                host: "127.0.0.1".to_owned(),
                port: 8080,
            },
            storage: StorageConfig {
                mountpoint: data_dir,
                minimum_available_bytes: 1024 * 1024,
                minimum_available_inodes: 1,
            },
            state_root: state_dir,
            camera: CameraConfig {
                device: PathBuf::from("/dev/video0"),
                width: 2560,
                height: 720,
                fps: 30,
                frame_decimation: 1,
                exposure_time_absolute: None,
                calibration_file: None,
                camera_audio_offset_ns: 0,
                camera_imu_offset_ns: 0,
            },
            recording: RecordingEncoding::default(),
            audio: AudioConfig::default(),
            security: SecurityConfig::Lab {
                isolated_network: true,
            },
            segment_seconds: 60.0,
        };
        let mut backend_cfg = ProductionBackendConfig::from_device_config(dev_cfg);
        backend_cfg.network_socket = None;
        backend_cfg.mock_mode = true;

        let backend = ProductionGatewayBackend::new(
            backend_cfg,
            Arc::clone(&coordinator),
            Arc::clone(&volume),
            catalog,
            audit,
            logs,
            mjpeg_hub,
            None,
        );

        // Before SafeSwap release: `list_logs` succeeds and `open_session_manifest` reaches catalog lookup (`not_found`),
        // and all open-handle leases are cleanly released afterwards.
        let logs_ok = backend
            .list_logs(ListLogsQuery {
                prefix: None,
                limit: 50,
            })
            .await
            .unwrap();
        assert_eq!(logs_ok["items"].as_array().unwrap().len(), 1);
        let missing_manifest_err = backend
            .open_session_manifest("00000000-0000-4000-8000-000000000001")
            .await
            .unwrap_err();
        assert_eq!(missing_manifest_err.code, "not_found");
        assert_eq!(coordinator.open_handle_count(), 0);

        // Once volume is released for SafeSwap, `try_acquire_open_handle_lease()` returns None:
        // - `open_session_manifest`, `open_session_artifact`, and `list_logs` reject with `storage_unavailable`
        // - `firmware_check` skips `/data/updates` without probing `/data`
        volume.set_volume_released(true);
        probe.volume_probes.store(0, Ordering::SeqCst);

        let manifest_err = backend
            .open_session_manifest("00000000-0000-4000-8000-000000000001")
            .await
            .unwrap_err();
        assert_eq!(manifest_err.code, "storage_unavailable");

        let artifact_err = backend
            .open_session_artifact("00000000-0000-4000-8000-000000000001", "left_video")
            .await
            .err()
            .expect("open_session_artifact must fail when SafeSwap lease is unavailable");
        assert_eq!(artifact_err.code, "storage_unavailable");

        let list_logs_err = backend
            .list_logs(ListLogsQuery {
                prefix: None,
                limit: 50,
            })
            .await
            .unwrap_err();
        assert_eq!(list_logs_err.code, "storage_unavailable");

        let list_sessions_err = backend
            .list_sessions(ListSessionsQuery {
                cursor: None,
                limit: 50,
                take_id: None,
                include_recovery: false,
            })
            .await
            .unwrap_err();
        assert_eq!(list_sessions_err.code, "storage_unavailable");

        let fw_check = backend.firmware_check(true).await.unwrap();
        assert_eq!(fw_check["has_update"], false);
        assert_eq!(
            probe.volume_probes.load(Ordering::SeqCst),
            0,
            "firmware_check must not probe or read /data/updates when SafeSwap lease is unavailable"
        );
        assert_eq!(coordinator.open_handle_count(), 0);

        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn run_blocking_with_permit_pins_permit_across_abort_and_rejects_excess() {
        let sem = Arc::new(tokio::sync::Semaphore::new(1));
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);

        let sem_c = Arc::clone(&sem);
        let h = tokio::spawn(async move {
            run_blocking_with_permit(
                &sem_c,
                Duration::from_millis(50),
                firmware_busy_error,
                move || {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                    Ok(())
                },
            )
            .await
        });

        entered_rx.await.unwrap();
        // Abort outer async future while blocking thread is still running.
        h.abort();
        let _ = h.await;
        tokio::time::sleep(Duration::from_millis(15)).await;

        // Permit MUST remain pinned inside the blocking closure until it finishes!
        let err =
            run_blocking_with_permit(&sem, Duration::from_millis(25), firmware_busy_error, || {
                Ok(())
            })
            .await
            .unwrap_err();
        assert_eq!(err.status_code, 503);
        assert_eq!(err.code, "firmware_busy");
        assert!(
            err.headers
                .iter()
                .flat_map(|v| v.iter())
                .any(|(k, v)| k.eq_ignore_ascii_case("Retry-After") && v == "1")
        );

        // Release blocking closure -> permit is returned and next call succeeds.
        release_tx.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        run_blocking_with_permit(
            &sem,
            Duration::from_millis(100),
            firmware_busy_error,
            || Ok(()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn unauthenticated_rejection_flood_coalesces_without_flushing_legitimate_polls_and_closes_cleanly()
     {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-gw-unauth-audit-{}-{unique}",
            std::process::id()
        ));
        let data_dir = root.join("data");
        let state_dir = root.join("state");
        for dir in [&data_dir, &state_dir] {
            fs::create_dir_all(dir).unwrap();
        }

        let probe = Arc::new(CountingVolumeProbe {
            volume_probes: AtomicUsize::new(0),
            available_bytes: 16 * 1024 * 1024 * 1024,
        });
        let paths = DataVolumePaths::new(data_dir.clone());
        let volume = Arc::new(ExfatVolumeManager::with_probe(
            paths.clone(),
            VolumePolicy::relaxed_for_tests(1024 * 1024),
            Arc::clone(&probe) as Arc<dyn VolumeProbe>,
        ));
        volume.ensure_layout().unwrap();
        let _ = volume.ensure_metadata().unwrap();

        let catalog = Arc::new(BinarySessionCatalog::open(paths.clone()).unwrap());
        let v_audit = Arc::clone(&volume);
        let audit = Arc::new(AuditLogger::new(
            paths.clone(),
            AuditConfig::default(),
            Arc::new(move || v_audit.is_mounted_and_writable()),
        ));
        let v_logs = Arc::clone(&volume);
        let logs = Arc::new(LogStore::new(
            paths,
            Arc::new(move || v_logs.is_mounted_and_writable()),
        ));
        let mjpeg_hub = Arc::new(MjpegPreviewHub::new(30));
        let capture_backend: Arc<dyn CaptureBackend> =
            Arc::new(MockCaptureBackend::new(30, Arc::clone(&mjpeg_hub), None));
        let coordinator = Arc::new(CaptureCoordinator::new(
            CoordinatorConfig::default(),
            Arc::clone(&volume),
            Arc::clone(&catalog),
            Arc::clone(&capture_backend),
        ));

        let dev_cfg = DeviceConfig {
            schema: DEVICE_CONFIG_SCHEMA.to_owned(),
            device: DeviceIdentity {
                device_id: "rdk-x5-unauth-01".to_owned(),
                device_label: "Miro-Ego-UNAUTH01".to_owned(),
                hardware_fingerprint: "hw-unauth-01".to_owned(),
            },
            listen: ListenConfig {
                host: "127.0.0.1".to_owned(),
                port: 8080,
            },
            storage: StorageConfig {
                mountpoint: data_dir,
                minimum_available_bytes: 1024 * 1024,
                minimum_available_inodes: 1,
            },
            state_root: state_dir,
            camera: CameraConfig {
                device: PathBuf::from("/dev/video0"),
                width: 2560,
                height: 720,
                fps: 30,
                frame_decimation: 1,
                exposure_time_absolute: None,
                calibration_file: None,
                camera_audio_offset_ns: 0,
                camera_imu_offset_ns: 0,
            },
            recording: RecordingEncoding::default(),
            audio: AudioConfig::default(),
            security: SecurityConfig::Lab {
                isolated_network: true,
            },
            segment_seconds: 60.0,
        };
        let mut backend_cfg = ProductionBackendConfig::from_device_config(dev_cfg);
        backend_cfg.network_socket = None;
        backend_cfg.mock_mode = true;

        let backend = ProductionGatewayBackend::new(
            backend_cfg,
            coordinator,
            Arc::clone(&volume),
            catalog,
            Arc::clone(&audit),
            logs,
            mjpeg_hub,
            None,
        );

        let t0 = Instant::now();
        // Seed an authenticated poll so a pending entry sits in `audit_coalescer.pending`.
        let make_auth_poll = |id: &str| AuditEvent {
            schema: miro_ego_storage::audit::API_AUDIT_EVENT_SCHEMA.to_owned(),
            recorded_at: "2026-12-03T12:00:00Z".to_owned(),
            request_id: id.to_owned(),
            principal_id: Some("operator-1".to_owned()),
            operation_id: "getCaptureStatus".to_owned(),
            resource_id: None,
            outcome: "allowed".to_owned(),
        };
        backend
            .record_audit_durable_at_async(make_auth_poll("poll-init"), t0)
            .await
            .unwrap();
        backend
            .record_audit_durable_at_async(
                make_auth_poll("poll-pending"),
                t0 + Duration::from_secs(1),
            )
            .await
            .unwrap();
        assert_eq!(backend.audit_coalescer.lock().unwrap().pending.len(), 1);

        // Flood 500 unauthenticated `unauthorized` and 250 `origin_forbidden` rejections inside
        // the 30s window via the async HTTP audit path!
        for i in 0..500_u64 {
            backend
                .record_audit_durable_at_async(
                    AuditEvent {
                        schema: miro_ego_storage::audit::API_AUDIT_EVENT_SCHEMA.to_owned(),
                        recorded_at: "2026-12-03T12:00:02Z".to_owned(),
                        request_id: format!("unauth-{i}"),
                        principal_id: None,
                        operation_id: "getDevice".to_owned(),
                        resource_id: None,
                        outcome: "unauthorized".to_owned(),
                    },
                    t0 + Duration::from_secs(2),
                )
                .await
                .unwrap();
        }
        for i in 0..250_u64 {
            backend
                .record_audit_durable_at_async(
                    AuditEvent {
                        schema: miro_ego_storage::audit::API_AUDIT_EVENT_SCHEMA.to_owned(),
                        recorded_at: "2026-12-03T12:00:02Z".to_owned(),
                        request_id: format!("host-{i}"),
                        principal_id: None,
                        operation_id: "gatewayHost".to_owned(),
                        resource_id: None,
                        outcome: "origin_forbidden".to_owned(),
                    },
                    t0 + Duration::from_secs(2),
                )
                .await
                .unwrap();
        }

        // Legitimate authenticated pending poll MUST remain coalesced (unauth flood must NOT drain it!).
        assert_eq!(backend.audit_coalescer.lock().unwrap().pending.len(), 1);

        // Wait on background writer by flushing expired entries before window expiry (0 expired)
        // and verify disk only received 3 lines (1 auth poll + 1 unauthorized + 1 origin_forbidden).
        assert_eq!(
            backend.flush_expired_coalesced_audit_at(t0 + Duration::from_secs(10)),
            0
        );
        // Send a 0-event FIFO barrier through `audit_writer` so fire-and-forget writes land first.
        backend.audit_writer.send_batch_sync(Vec::new()).unwrap();
        let audit_path = audit.active_log_path();
        let before_expiry_lines: Vec<ApiAuditEvent> = fs::read_to_string(&audit_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            before_expiry_lines.len(),
            3,
            "750 unauth rejections must coalesce to just 2 initial disk lines inside the 30s window"
        );

        // After 30s expiry, flush emits the 1 pending auth poll + 2 suppressed unauth summaries
        // carrying `poll_count: Some(499)` and `poll_count: Some(249)`, all passing schema validation!
        assert_eq!(
            backend.flush_expired_coalesced_audit_at(t0 + Duration::from_secs(33)),
            3
        );
        let after_expiry_lines: Vec<ApiAuditEvent> = fs::read_to_string(&audit_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(after_expiry_lines.len(), 6);
        for ev in &after_expiry_lines {
            ev.validate()
                .expect("coalesced audit record must pass schema validation");
        }
        assert!(after_expiry_lines.iter().any(|ev| {
            ev.operation_id == "getDevice"
                && ev.outcome == "unauthorized"
                && ev.poll_count == Some(499)
        }));
        assert!(after_expiry_lines.iter().any(|ev| {
            ev.operation_id == "gatewayHost"
                && ev.outcome == "origin_forbidden"
                && ev.poll_count == Some(249)
        }));

        // API-11: SafeSwap `flush_all_and_close_audit` closes the active file synchronously.
        assert!(audit.has_open_file());
        backend.flush_all_and_close_audit();
        assert!(!audit.has_open_file());

        // Shutdown drains & joins background writer cleanly.
        backend.shutdown_audit_writer();
        assert!(!audit.has_open_file());

        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn network_status_cache_list_logs_volume_cache_and_single_pass_json_parity() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-gw-perf-caches-{}-{unique}",
            std::process::id()
        ));
        let data_dir = root.join("data");
        let state_dir = root.join("state");
        let run_dir = root.join("run");
        for dir in [&data_dir, &state_dir, &run_dir] {
            fs::create_dir_all(dir).unwrap();
        }

        let probe = Arc::new(CountingVolumeProbe {
            volume_probes: AtomicUsize::new(0),
            available_bytes: 16 * 1024 * 1024 * 1024,
        });
        let paths = DataVolumePaths::new(data_dir.clone());
        let volume = Arc::new(ExfatVolumeManager::with_probe(
            paths.clone(),
            VolumePolicy::relaxed_for_tests(1024 * 1024),
            Arc::clone(&probe) as Arc<dyn VolumeProbe>,
        ));
        volume.ensure_layout().unwrap();
        let (meta, _) = volume.ensure_metadata().unwrap();
        fs::write(paths.logs_dir().join("daemon.log"), b"sample-log\n").unwrap();

        let catalog = Arc::new(BinarySessionCatalog::open(paths.clone()).unwrap());
        let v_audit = Arc::clone(&volume);
        let audit = Arc::new(AuditLogger::new(
            paths.clone(),
            AuditConfig::default(),
            Arc::new(move || v_audit.is_mounted_and_writable()),
        ));
        let v_logs = Arc::clone(&volume);
        let logs = Arc::new(LogStore::new(
            paths,
            Arc::new(move || v_logs.is_mounted_and_writable()),
        ));
        let mjpeg_hub = Arc::new(MjpegPreviewHub::new(30));
        let capture_backend: Arc<dyn CaptureBackend> =
            Arc::new(MockCaptureBackend::new(30, Arc::clone(&mjpeg_hub), None));
        let coordinator = Arc::new(CaptureCoordinator::new(
            CoordinatorConfig::default(),
            Arc::clone(&volume),
            Arc::clone(&catalog),
            Arc::clone(&capture_backend),
        ));

        let sock_path = run_dir.join("net-cache-test.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let accepts = Arc::new(AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let accepts_bg = Arc::clone(&accepts);
        let accept_thread = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                if let Ok((_stream, _)) = listener.accept() {
                    accepts_bg.fetch_add(1, Ordering::SeqCst);
                } else {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        });

        let dev_cfg = DeviceConfig {
            schema: DEVICE_CONFIG_SCHEMA.to_owned(),
            device: DeviceIdentity {
                device_id: "rdk-x5-perf-01".to_owned(),
                device_label: "Miro-Ego-PERF01".to_owned(),
                hardware_fingerprint: "hw-perf-01".to_owned(),
            },
            listen: ListenConfig {
                host: "127.0.0.1".to_owned(),
                port: 8080,
            },
            storage: StorageConfig {
                mountpoint: data_dir,
                minimum_available_bytes: 1024 * 1024,
                minimum_available_inodes: 1,
            },
            state_root: state_dir,
            camera: CameraConfig {
                device: PathBuf::from("/dev/video0"),
                width: 2560,
                height: 720,
                fps: 30,
                frame_decimation: 1,
                exposure_time_absolute: None,
                calibration_file: None,
                camera_audio_offset_ns: 0,
                camera_imu_offset_ns: 0,
            },
            recording: RecordingEncoding::default(),
            audio: AudioConfig::default(),
            security: SecurityConfig::Lab {
                isolated_network: true,
            },
            segment_seconds: 60.0,
        };
        let mut backend_cfg = ProductionBackendConfig::from_device_config(dev_cfg);
        backend_cfg.network_socket = Some(sock_path);
        backend_cfg.run_dir = Some(run_dir);
        backend_cfg.mock_mode = true;

        let backend = ProductionGatewayBackend::new(
            backend_cfg,
            coordinator,
            Arc::clone(&volume),
            catalog,
            audit,
            logs,
            mjpeg_hub,
            None,
        );

        // 1. API-13: Repeated `network_status` / `network_status_json` within 500ms TTL hits RAM
        //    cache (0 additional RPC accepts); invalidation forces a fresh RPC.
        let before_net = accepts.load(Ordering::SeqCst);
        let ns1 = backend.network_status().await.unwrap();
        let after_first = accepts.load(Ordering::SeqCst);
        assert_eq!(after_first, before_net + 1);

        let ns2_bytes = backend.network_status_json().await.unwrap();
        let ns2: Value = serde_json::from_slice(&ns2_bytes).unwrap();
        assert_eq!(ns1, ns2);
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            after_first,
            "second network_status within TTL must hit RAM cache with zero RPCs"
        );

        backend.invalidate_cached_network_status();
        let _ = backend.network_status().await.unwrap();
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            after_first + 1,
            "invalidation must force fresh network RPC"
        );

        // 2. API-16: `list_logs` / `list_logs_json` reuses `cached_volume_id` without re-probing!
        probe.volume_probes.store(0, Ordering::SeqCst);
        let logs1 = backend
            .list_logs(ListLogsQuery {
                prefix: None,
                limit: 50,
            })
            .await
            .unwrap();
        assert_eq!(logs1["volume_id"], meta.volume_id);
        let probes_after_first = probe.volume_probes.load(Ordering::SeqCst);

        let logs2_bytes = backend
            .list_logs_json(ListLogsQuery {
                prefix: None,
                limit: 50,
            })
            .await
            .unwrap();
        let logs2: Value = serde_json::from_slice(&logs2_bytes).unwrap();
        assert_eq!(logs2["volume_id"], meta.volume_id);
        assert_eq!(logs2["items"], logs1["items"]);
        // Note: `LogStore::list_logs` calls `is_mounted_and_writable()` once per call, while
        // `resolve_cached_or_live_volume_id` reuses `cached_volume_id` (saving the extra volume
        // inspection + `volume.json` read on every call).
        assert!(
            backend.cached_volume_id.lock().unwrap().is_some(),
            "list_logs must populate and reuse cached_volume_id"
        );
        let probes_after_second = probe.volume_probes.load(Ordering::SeqCst);
        assert!(
            probes_after_second - probes_after_first < probes_after_first,
            "cached volume_id path must perform fewer volume probes than cold path ({probes_after_first} -> {probes_after_second})"
        );

        // 3. API-14: Single-pass `*_json()` endpoints match `Value` endpoints identically.
        let cs_val = backend.capture_status().await.unwrap();
        let cs_json: Value =
            serde_json::from_slice(&backend.capture_status_json().await.unwrap()).unwrap();
        assert_eq!(cs_val["authority_epoch"], cs_json["authority_epoch"]);
        assert_eq!(cs_val["source_revision"], cs_json["source_revision"]);

        let cr_val = backend.capture_readiness().await.unwrap();
        let cr_json: Value =
            serde_json::from_slice(&backend.capture_readiness_json().await.unwrap()).unwrap();
        assert_eq!(cr_val["schema"], cr_json["schema"]);
        assert_eq!(cr_val["ready"], cr_json["ready"]);

        let ls_val = backend
            .list_sessions(ListSessionsQuery {
                cursor: None,
                limit: 20,
                take_id: None,
                include_recovery: false,
            })
            .await
            .unwrap();
        let ls_json: Value = serde_json::from_slice(
            &backend
                .list_sessions_json(ListSessionsQuery {
                    cursor: None,
                    limit: 20,
                    take_id: None,
                    include_recovery: false,
                })
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ls_val, ls_json);

        stop.store(true, Ordering::Release);
        let _ = accept_thread.join();
        backend.shutdown_audit_writer();
        fs::remove_dir_all(root).unwrap();
    }

    fn make_r2_test_fixture(
        label: &str,
        network_socket: Option<PathBuf>,
        deploy_socket: Option<PathBuf>,
        ota_manifest_url: Option<String>,
    ) -> (
        PathBuf,
        Arc<CountingVolumeProbe>,
        Arc<ExfatVolumeManager>,
        Arc<CaptureCoordinator>,
        Arc<AuditLogger>,
        ProductionGatewayBackend,
    ) {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-gw-r2-{label}-{}-{unique}",
            std::process::id()
        ));
        let data_dir = root.join("data");
        let state_dir = root.join("state");
        let run_dir = root.join("run");
        for dir in [&data_dir, &state_dir, &run_dir] {
            fs::create_dir_all(dir).unwrap();
        }
        let probe = Arc::new(CountingVolumeProbe {
            volume_probes: AtomicUsize::new(0),
            available_bytes: 16 * 1024 * 1024 * 1024,
        });
        let paths = DataVolumePaths::new(data_dir.clone());
        let volume = if matches!(label, "api06" | "api02-budget" | "api04-replay") {
            Arc::new(ExfatVolumeManager::new(
                paths.clone(),
                VolumePolicy::relaxed_for_tests(1024 * 1024),
            ))
        } else {
            Arc::new(ExfatVolumeManager::with_probe(
                paths.clone(),
                VolumePolicy::relaxed_for_tests(1024 * 1024),
                Arc::clone(&probe) as Arc<dyn VolumeProbe>,
            ))
        };
        volume.ensure_layout().unwrap();
        let _ = volume.ensure_metadata().unwrap();

        let catalog = Arc::new(BinarySessionCatalog::open(paths.clone()).unwrap());
        let v_audit = Arc::clone(&volume);
        let audit = Arc::new(AuditLogger::new(
            paths.clone(),
            AuditConfig::default(),
            Arc::new(move || v_audit.is_mounted_and_writable()),
        ));
        let v_logs = Arc::clone(&volume);
        let logs = Arc::new(LogStore::new(
            paths,
            Arc::new(move || v_logs.is_mounted_and_writable()),
        ));
        let mjpeg_hub = Arc::new(MjpegPreviewHub::new(30));
        let _ = mjpeg_hub.publish(Bytes::from_static(b"\xff\xd8\xff\xd9"));
        let capture_backend: Arc<dyn CaptureBackend> =
            Arc::new(MockCaptureBackend::new(30, Arc::clone(&mjpeg_hub), None));
        let coordinator = Arc::new(CaptureCoordinator::new(
            CoordinatorConfig::default(),
            Arc::clone(&volume),
            Arc::clone(&catalog),
            Arc::clone(&capture_backend),
        ));
        let dev_cfg = DeviceConfig {
            schema: DEVICE_CONFIG_SCHEMA.to_owned(),
            device: DeviceIdentity {
                device_id: format!("rdk-x5-{label}"),
                device_label: format!("Miro-Ego-{label}"),
                hardware_fingerprint: format!("hw-{label}"),
            },
            listen: ListenConfig {
                host: "127.0.0.1".to_owned(),
                port: 8080,
            },
            storage: StorageConfig {
                mountpoint: data_dir,
                minimum_available_bytes: 1024 * 1024,
                minimum_available_inodes: 1,
            },
            state_root: state_dir,
            camera: CameraConfig {
                device: PathBuf::from("/dev/video0"),
                width: 2560,
                height: 720,
                fps: 30,
                frame_decimation: 1,
                exposure_time_absolute: None,
                calibration_file: None,
                camera_audio_offset_ns: 0,
                camera_imu_offset_ns: 0,
            },
            recording: RecordingEncoding::default(),
            audio: AudioConfig::default(),
            security: SecurityConfig::Lab {
                isolated_network: true,
            },
            segment_seconds: 60.0,
        };
        let mut backend_cfg = ProductionBackendConfig::from_device_config(dev_cfg);
        backend_cfg.network_socket = network_socket;
        backend_cfg.deploy_socket = deploy_socket;
        backend_cfg.ota_manifest_url = ota_manifest_url;
        backend_cfg.run_dir = Some(run_dir);
        backend_cfg.mock_mode = true;

        let backend = ProductionGatewayBackend::new(
            backend_cfg,
            Arc::clone(&coordinator),
            Arc::clone(&volume),
            catalog,
            Arc::clone(&audit),
            logs,
            mjpeg_hub,
            None,
        );
        (root, probe, volume, coordinator, audit, backend)
    }

    #[tokio::test]
    async fn r2_api_01_02_unauth_overflow_coalescing_nonblocking_flush_and_preview_poll() {
        let (root, _probe, _volume, _coordinator, audit, backend) =
            make_r2_test_fixture("api0102", None, None, None);

        // R2-API-02: `"getPreview"` is coalesceable and does not flush other pending polls,
        // and `open_preview_mjpeg` runs inline without spawning blocking work.
        assert!(is_coalesceable_poll_operation("getPreview"));
        let hub = backend.open_preview_mjpeg(Some(15)).await.unwrap();
        assert!(hub.latest().is_some());

        let t0 = Instant::now();
        backend
            .record_audit_durable_at_async(
                AuditEvent {
                    schema: miro_ego_storage::audit::API_AUDIT_EVENT_SCHEMA.to_owned(),
                    recorded_at: "2026-12-04T05:00:00Z".to_owned(),
                    request_id: "auth-cap-1".to_owned(),
                    principal_id: Some("op-1".to_owned()),
                    operation_id: "getCaptureStatus".to_owned(),
                    resource_id: None,
                    outcome: "allowed".to_owned(),
                },
                t0,
            )
            .await
            .unwrap();
        backend
            .record_audit_durable_at_async(
                AuditEvent {
                    schema: miro_ego_storage::audit::API_AUDIT_EVENT_SCHEMA.to_owned(),
                    recorded_at: "2026-12-04T05:00:01Z".to_owned(),
                    request_id: "auth-cap-2".to_owned(),
                    principal_id: Some("op-1".to_owned()),
                    operation_id: "getCaptureStatus".to_owned(),
                    resource_id: None,
                    outcome: "allowed".to_owned(),
                },
                t0 + Duration::from_secs(1),
            )
            .await
            .unwrap();
        for i in 0..50_u64 {
            backend
                .record_audit_durable_at_async(
                    AuditEvent {
                        schema: miro_ego_storage::audit::API_AUDIT_EVENT_SCHEMA.to_owned(),
                        recorded_at: "2026-12-04T05:00:02Z".to_owned(),
                        request_id: format!("prev-{i}"),
                        principal_id: Some("op-1".to_owned()),
                        operation_id: "getPreview".to_owned(),
                        resource_id: None,
                        outcome: "allowed".to_owned(),
                    },
                    t0 + Duration::from_secs(2),
                )
                .await
                .unwrap();
        }
        assert_eq!(
            backend.audit_coalescer.lock().unwrap().pending.len(),
            2,
            "getPreview polls must coalesce alongside getCaptureStatus without flushing it"
        );

        // R2-API-01: Rotating 160 distinct unauth `(operation_id, outcome)` keys (> 128 cap)
        // must NOT evict unexpired `seen_unauth` keys; overflow keys fold into `("_overflow", outcome)`.
        for round in 0..3_u64 {
            for idx in 0..160_u64 {
                backend
                    .record_audit_durable_at_async(
                        AuditEvent {
                            schema: miro_ego_storage::audit::API_AUDIT_EVENT_SCHEMA.to_owned(),
                            recorded_at: "2026-12-04T05:00:03Z".to_owned(),
                            request_id: format!("unauth-{round}-{idx}"),
                            principal_id: None,
                            operation_id: format!("op_{idx}"),
                            resource_id: None,
                            outcome: "unauthorized".to_owned(),
                        },
                        t0 + Duration::from_secs(3),
                    )
                    .await
                    .unwrap();
            }
        }
        {
            let coalescer = backend.audit_coalescer.lock().unwrap();
            // 128 tracked unauth keys + 1 fixed `("_overflow", "unauthorized")` overflow key!
            assert_eq!(
                coalescer.seen_unauth.len(),
                AUDIT_UNAUTH_COALESCE_MAX_KEYS + 1
            );
            let overflow = coalescer
                .pending_unauth
                .get(&(
                    AUDIT_UNAUTH_OVERFLOW_OP.to_owned(),
                    "unauthorized".to_owned(),
                ))
                .expect("overflow bucket must accumulate excess unauth keys");
            // 160 - 128 = 32 overflow keys per round * 3 rounds = 96 events (1 initial + 95 coalesced)
            assert!(
                overflow.count >= 95,
                "expected overflow bucket count >= 95, got {}",
                overflow.count
            );
        }

        // Non-blocking periodic flush ticks return cleanly and never block reserve supervisor.
        backend.tick_periodic_audit_flush_nonblocking();
        backend.audit_writer.send_batch_sync(Vec::new()).unwrap();
        let disk_lines = fs::read_to_string(audit.active_log_path())
            .unwrap()
            .lines()
            .count();
        // 2 auth initial lines + 2 getPreview cap-20 summaries + 128 tracked unauth initials +
        // 1 overflow initial = 133 exact (vs 480+ lines if eviction had bypassed coalescing!).
        assert_eq!(
            disk_lines, 133,
            "unauth rotation across 480 requests must stay bounded at 133 lines, got {disk_lines}"
        );

        // Closing audit + calling `flush_fallback_sync` when fallback is empty is a fast no-op.
        backend.flush_all_and_close_audit();
        assert!(!audit.has_open_file());
        backend.audit_writer.flush_fallback_sync();
        assert!(!audit.has_open_file());

        backend.shutdown_audit_writer();
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn r2_api_03_firmware_online_ota_works_when_data_released_and_suppresses_stale_offline_cache()
     {
        use miro_ego_deploy::{
            DEPLOY_RESPONSE_SCHEMA, DeployRpcRequest, DeployRpcResponse, FirmwareTaskAction,
            FirmwareTaskSnapshot, FirmwareTaskStatus,
        };
        use std::io::{BufRead, BufReader, Write};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock_dir = std::env::temp_dir().join(format!(
            "miro-ego-mock-deploy-r203-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&sock_dir).unwrap();
        let deploy_sock = sock_dir.join("deploy-control.sock");
        let listener = UnixListener::bind(&deploy_sock).unwrap();
        listener.set_nonblocking(true).unwrap();

        let ota_calls = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let ota_calls_bg = Arc::clone(&ota_calls);
        let stop_bg = Arc::clone(&stop);
        let target_commit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();
        let commit_bg = target_commit.clone();
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut line = String::new();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    if reader.read_line(&mut line).unwrap_or(0) > 0 {
                        let req: DeployRpcRequest = serde_json::from_str(line.trim()).unwrap();
                        let resp = if req.operation == "ota_update" {
                            ota_calls_bg.fetch_add(1, Ordering::SeqCst);
                            let task = FirmwareTaskSnapshot {
                                id: "task-r2-03-ota".to_owned(),
                                action: FirmwareTaskAction::Update,
                                target_commit: commit_bg.clone(),
                                status: FirmwareTaskStatus::Accepted,
                                message: "accepted online OTA update".to_owned(),
                                started_at: 1_766_500_000,
                                finished_at: None,
                            };
                            DeployRpcResponse {
                                schema: DEPLOY_RESPONSE_SCHEMA.to_owned(),
                                ok: true,
                                operation: Some("ota_update".to_owned()),
                                status: Some(202),
                                body: Some(serde_json::to_value(task).unwrap()),
                                replayed: Some(false),
                                error: None,
                                retryable: None,
                            }
                        } else {
                            DeployRpcResponse::error(
                                "unsupported",
                                "unexpected op",
                                Some(&req.operation),
                                false,
                            )
                        };
                        let encoded = format!("{}\n", serde_json::to_string(&resp).unwrap());
                        let _ = stream.write_all(encoded.as_bytes());
                        let _ = stream.flush();
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        });

        let (root, probe, volume, coordinator, _audit, backend) = make_r2_test_fixture(
            "api03",
            None,
            Some(deploy_sock),
            Some("https://releases.example.invalid/manifest.json".to_owned()),
        );

        // 1. Seed a cached OFFLINE `/data/updates` release, then release `/data` for SafeSwap:
        //    `firmware_status` MUST suppress the stale offline release!
        {
            let mut fw = backend.firmware.lock().unwrap();
            fw.available = Some(serde_json::json!({
                "version": "9.9.9",
                "commit": target_commit.clone(),
                "release_notes": "offline bundle"
            }));
            fw.available_is_online = false;
            fw.checked_at = Some(1_766_500_000);
            fw.checked_instant = Some(Instant::now());
        }
        volume.set_volume_released(true);
        let st_offline = backend.firmware_status().await.unwrap();
        assert_eq!(st_offline["has_update"], false);
        assert!(st_offline["available"].is_null());

        // 2. Seed a cached ONLINE OTA release while `/data` is still released:
        //    `firmware_status` keeps advertising it AND `firmware_update` delegates straight to
        //    `rpc.ota_update_idempotent` with ZERO `/data` probes and ZERO `VolumeHandleLease`!
        {
            let mut fw = backend.firmware.lock().unwrap();
            fw.available_is_online = true;
        }
        let st_online = backend.firmware_status().await.unwrap();
        assert_eq!(st_online["has_update"], true);
        assert_eq!(st_online["available"]["commit"], target_commit);

        probe.volume_probes.store(0, Ordering::SeqCst);
        let body = serde_json::json!({ "commit": target_commit });
        let canonical = serde_json::to_vec(&body).unwrap();
        let outcome = backend
            .firmware_update(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "r2-03-ota-key".to_owned(),
                body,
                canonical_body: canonical,
            })
            .await
            .expect("online OTA firmware_update must succeed when /data is released");
        assert_eq!(outcome.status_code, 202);
        assert_eq!(ota_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            probe.volume_probes.load(Ordering::SeqCst),
            0,
            "online OTA update with /data released must not probe /data"
        );
        assert_eq!(
            coordinator.open_handle_count(),
            0,
            "online OTA update must not hold any /data VolumeHandleLease"
        );

        stop.store(true, Ordering::Release);
        let _ = srv.join();
        backend.shutdown_audit_writer();
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(sock_dir).unwrap();
    }

    #[tokio::test]
    async fn r2_api_06_completed_202_idempotent_retries_replay_during_active_capture() {
        use miro_ego_deploy::{
            DEPLOY_RESPONSE_SCHEMA, DeployControlStatus, DeployRpcRequest, DeployRpcResponse,
            DeploymentStatus, FirmwareTaskAction, FirmwareTaskSnapshot, FirmwareTaskStatus,
        };
        use miro_ego_network::{
            AuthoritativeNetworkController, CommandOutput, CommandRunner, ControllerConfig,
            MockSystemClockBackend, NetworkResult, NetworkRpcServer, NetworkStateStore,
            NmcliBackend, RpcServerConfig,
        };
        use std::io::{BufRead, BufReader, Write};

        struct StubNmcli;
        impl CommandRunner for StubNmcli {
            fn run(
                &self,
                _program: &str,
                _args: &[&str],
                _timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let rpc_root = std::env::temp_dir().join(format!(
            "miro-ego-r206-rpcs-{}-{unique}",
            std::process::id()
        ));
        let net_profiles = rpc_root.join("nm-profiles");
        let net_run = rpc_root.join("net-run");
        fs::create_dir_all(&net_profiles).unwrap();
        fs::create_dir_all(&net_run).unwrap();
        let net_sock = rpc_root.join("network-control.sock");
        let state_store =
            NetworkStateStore::open_or_init(rpc_root.join("network-state.json")).unwrap();
        let nmcli = NmcliBackend::new(Arc::new(StubNmcli), net_profiles, "wlan0", "eth0");
        let mock_clock = Arc::new(MockSystemClockBackend::new(
            miro_ego_core::ids::new_uuid_v4(),
            1_766_500_000_000,
            1_000_000_000,
        ));
        let controller = Arc::new(
            AuthoritativeNetworkController::new(
                nmcli,
                state_store,
                ControllerConfig::new("rdk-x5-api06".to_owned(), net_run)
                    .with_clock_backend(mock_clock),
            )
            .unwrap(),
        );
        let net_server =
            NetworkRpcServer::bind(&net_sock, controller, RpcServerConfig::default()).unwrap();

        // Lightweight mock deploy RPC tracking mutating calls vs read-only `status` checks.
        let deploy_sock = rpc_root.join("deploy-control.sock");
        let deploy_listener = UnixListener::bind(&deploy_sock).unwrap();
        deploy_listener.set_nonblocking(true).unwrap();
        let stop_deploy = Arc::new(AtomicBool::new(false));
        let stop_deploy_bg = Arc::clone(&stop_deploy);
        let deploy_mutating_calls = Arc::new(AtomicUsize::new(0));
        let deploy_mutating_bg = Arc::clone(&deploy_mutating_calls);
        let target_commit = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned();
        let commit_bg = target_commit.clone();
        let deploy_srv = std::thread::spawn(move || {
            let mut latest_task: Option<FirmwareTaskSnapshot> = None;
            while !stop_deploy_bg.load(Ordering::Acquire) {
                if let Ok((mut stream, _)) = deploy_listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut line = String::new();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    if reader.read_line(&mut line).unwrap_or(0) > 0 {
                        let req: DeployRpcRequest = serde_json::from_str(line.trim()).unwrap();
                        let resp = if req.operation == "status" {
                            let task = latest_task.as_ref().map(|existing| {
                                let mut updated = existing.clone();
                                updated.status = FirmwareTaskStatus::Succeeded;
                                updated.finished_at = Some(1_766_500_010);
                                updated
                            });
                            let ctrl_status = DeployControlStatus {
                                deployment: DeploymentStatus {
                                    schema: "miro-ego.deployment-status.v1".to_owned(),
                                    installed: true,
                                    current: Some(commit_bg.clone()),
                                    current_version: Some("0.3.4".to_owned()),
                                    previous: None,
                                    previous_version: None,
                                    transaction_pending: false,
                                    activation_failure: None,
                                    recovery_delegated: false,
                                },
                                task,
                            };
                            DeployRpcResponse {
                                schema: DEPLOY_RESPONSE_SCHEMA.to_owned(),
                                ok: true,
                                operation: Some(req.operation),
                                status: Some(200),
                                body: Some(serde_json::to_value(ctrl_status).unwrap()),
                                replayed: None,
                                error: None,
                                retryable: None,
                            }
                        } else {
                            deploy_mutating_bg.fetch_add(1, Ordering::SeqCst);
                            let key = req.idempotency_key.clone().unwrap_or_default();
                            let fresh = FirmwareTaskSnapshot {
                                id: format!("task-{key}"),
                                action: FirmwareTaskAction::Update,
                                target_commit: commit_bg.clone(),
                                status: FirmwareTaskStatus::Accepted,
                                message: "accepted".to_owned(),
                                started_at: 1_766_500_000,
                                finished_at: None,
                            };
                            latest_task = Some(fresh.clone());
                            DeployRpcResponse {
                                schema: DEPLOY_RESPONSE_SCHEMA.to_owned(),
                                ok: true,
                                operation: Some(req.operation),
                                status: Some(202),
                                body: Some(serde_json::to_value(fresh).unwrap()),
                                replayed: Some(false),
                                error: None,
                                retryable: None,
                            }
                        };
                        let encoded = format!("{}\n", serde_json::to_string(&resp).unwrap());
                        let _ = stream.write_all(encoded.as_bytes());
                        let _ = stream.flush();
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        });

        let (root, _probe, _volume, coordinator, _audit, backend) = make_r2_test_fixture(
            "api06",
            Some(net_sock),
            Some(deploy_sock),
            Some("https://releases.example.invalid/manifest.json".to_owned()),
        );

        // 1. Accept network apply + firmware update while Idle.
        let net_body = serde_json::json!({
            "schema": "miro-ego.network-apply-request.v1",
            "desired": { "mode": "hotspot", "wifi_client": null, "ethernet": null }
        });
        let net_canon = serde_json::to_vec(&net_body).unwrap();
        let net_res1 = backend
            .apply_network_desired_state(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "key-net-1".to_owned(),
                body: net_body.clone(),
                canonical_body: net_canon.clone(),
            })
            .await
            .unwrap();
        assert_eq!(net_res1.status_code, 202);
        assert!(!net_res1.replayed);

        let fw_body = serde_json::json!({ "commit": target_commit });
        let fw_canon = serde_json::to_vec(&fw_body).unwrap();
        let fw_res1 = backend
            .firmware_update(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "key-fw-1".to_owned(),
                body: fw_body.clone(),
                canonical_body: fw_canon.clone(),
            })
            .await
            .unwrap();
        assert_eq!(fw_res1.status_code, 202);
        assert!(!fw_res1.replayed);

        // 2. Start active capture (`Recording`, `is_busy() == true`).
        let cap_start_body = serde_json::json!({
            "schema": "miro-ego.capture-start.v1",
            "mode": "production",
            "display_name": "R2-API-06 Active Capture",
            "take": { "kind": "new" }
        });
        let cap_start_canon = serde_json::to_vec(&cap_start_body).unwrap();
        let _ = backend
            .start_capture(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "cap-start-1".to_owned(),
                body: cap_start_body,
                canonical_body: cap_start_canon,
            })
            .await
            .unwrap();
        assert!(coordinator.phase().unwrap().is_busy());

        // 3. Retrying previously accepted `key-net-1` during active capture MUST replay 202!
        let net_replay = backend
            .apply_network_desired_state(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "key-net-1".to_owned(),
                body: net_body.clone(),
                canonical_body: net_canon.clone(),
            })
            .await
            .expect("completed network 202 retry must replay during active capture");
        assert_eq!(net_replay.status_code, 202);
        assert!(net_replay.replayed);

        // 4. Reusing `key-net-1` on `/network/forget` must return 409 idempotency_conflict!
        let forget_conflict = backend
            .forget_network_client_profile(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "key-net-1".to_owned(),
                body: serde_json::json!({"schema": "miro-ego.network-forget-request.v1"}),
                canonical_body: br#"{"schema":"miro-ego.network-forget-request.v1"}"#.to_vec(),
            })
            .await
            .unwrap_err();
        assert_eq!(forget_conflict.status_code, 409);
        assert_eq!(forget_conflict.code, "idempotency_conflict");

        // 5. Brand-new network key during active capture MUST be rejected with 503 capture_active!
        let net_new_err = backend
            .apply_network_desired_state(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "key-net-brand-new".to_owned(),
                body: net_body,
                canonical_body: net_canon,
            })
            .await
            .unwrap_err();
        assert_eq!(net_new_err.status_code, 503);
        assert_eq!(net_new_err.code, "network_mutation_unavailable");

        // 6. Retrying previously accepted `key-fw-1` during active capture MUST replay cached 202
        //    (refreshed read-only) without dispatching a second mutating deploy RPC (`API-04`)!
        let fw_replay = backend
            .firmware_update(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "key-fw-1".to_owned(),
                body: fw_body.clone(),
                canonical_body: fw_canon.clone(),
            })
            .await
            .expect("completed firmware 202 retry must replay during active capture");
        assert_eq!(fw_replay.status_code, 202);
        assert!(fw_replay.replayed);
        assert_eq!(fw_replay.body.unwrap()["status"], "succeeded");
        assert_eq!(
            deploy_mutating_calls.load(Ordering::SeqCst),
            1,
            "firmware replay during active capture must dispatch ZERO mutating deploy RPCs"
        );

        // 7. Brand-new firmware key during active capture MUST be rejected with 409 capture_active!
        let fw_new_err = backend
            .firmware_update(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "key-fw-brand-new".to_owned(),
                body: fw_body,
                canonical_body: fw_canon,
            })
            .await
            .unwrap_err();
        assert_eq!(fw_new_err.status_code, 409);
        assert_eq!(fw_new_err.code, "capture_active");

        let cap_stop_body = serde_json::json!({
            "schema": "miro-ego.capture-stop.v1",
            "reason": "user"
        });
        let cap_stop_canon = serde_json::to_vec(&cap_stop_body).unwrap();
        let _ = backend
            .stop_capture(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "cap-stop-1".to_owned(),
                body: cap_stop_body,
                canonical_body: cap_stop_canon,
            })
            .await;
        // Wait for async stop finalization to finish writing before removing temp dir.
        for _ in 0..50 {
            if !coordinator.phase().unwrap().is_busy() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        net_server.shutdown();
        stop_deploy.store(true, Ordering::Release);
        let _ = deploy_srv.join();
        backend.shutdown_audit_writer();
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(rpc_root).unwrap();
    }

    #[tokio::test]
    async fn r2_api_07_14_single_flight_network_cache_lazy_json_and_bounded_probes() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock_dir =
            std::env::temp_dir().join(format!("miro-ego-r214-net-{}-{unique}", std::process::id()));
        fs::create_dir_all(&sock_dir).unwrap();
        let sock_path = sock_dir.join("net-sf.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        listener.set_nonblocking(true).unwrap();

        let accepts = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let accepts_bg = Arc::clone(&accepts);
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                if let Ok((_stream, _)) = listener.accept() {
                    accepts_bg.fetch_add(1, Ordering::SeqCst);
                    // Hold briefly so concurrent callers join the single-flight watch channel.
                    std::thread::sleep(Duration::from_millis(60));
                } else {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        });

        let (root, _probe, _volume, _coordinator, _audit, backend) =
            make_r2_test_fixture("api0714", Some(sock_path), None, None);
        let backend = Arc::new(backend);

        // 1. R2-API-14 lazy JSON serialization & unchanged-revision preservation:
        let v1 = serde_json::json!({
            "schema": "miro-ego.network-status.v1",
            "authority_epoch": "epoch-1",
            "source_revision": 7,
            "transaction": { "current": null }
        });
        backend.update_cached_network_status(v1.clone());
        assert!(
            backend
                .cached_network_status
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .json_bytes
                .is_none(),
            "supervisor cache update must defer JSON serialization lazily until read"
        );
        let encoded_1 = backend.network_status_json().await.unwrap();
        let ptr_1 = encoded_1.as_ptr();
        // Updating with identical revision & content must preserve cached Bytes zero-copy.
        backend.update_cached_network_status_with_ttl(v1, Duration::from_secs(5));
        let encoded_2 = backend.network_status_json().await.unwrap();
        assert_eq!(
            encoded_2.as_ptr(),
            ptr_1,
            "unchanged revision update must reuse cached JSON Bytes without re-encoding"
        );
        // Bumping source_revision invalidates cached bytes so the next read re-encodes.
        let v2 = serde_json::json!({
            "schema": "miro-ego.network-status.v1",
            "authority_epoch": "epoch-1",
            "source_revision": 8,
            "transaction": { "current": null }
        });
        backend.update_cached_network_status_with_ttl(v2, Duration::from_secs(5));
        let encoded_3 = backend.network_status_json().await.unwrap();
        let parsed_3: Value = serde_json::from_slice(&encoded_3).unwrap();
        assert_eq!(parsed_3["source_revision"], 8);

        // 2. R2-API-14 single-flight coalescing on cache miss: 6 concurrent callers -> 1 RPC!
        backend.invalidate_cached_network_status();
        accepts.store(0, Ordering::SeqCst);
        let mut joins = Vec::new();
        for _ in 0..6 {
            let b = Arc::clone(&backend);
            joins.push(tokio::spawn(
                async move { b.network_status().await.unwrap() },
            ));
        }
        for j in joins {
            let _ = j.await.unwrap();
        }
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "6 concurrent cache-miss network_status() calls must coalesce into 1 RPC"
        );

        // 3. R2-API-07 bounded blocking probes (`status_probe_sem` + `io_open_sem`):
        let _dev = backend.device_info(SecurityProfile::Lab).await.unwrap();
        let _ready = backend.capture_readiness_json().await.unwrap();
        let del_body = serde_json::json!({
            "schema": "miro-ego.sessions-delete.v1",
            "sessions": [{
                "session_id": "11111111-2222-4333-8444-555555555555",
                "manifest_sha256": "a".repeat(64)
            }]
        });
        let del_canon = serde_json::to_vec(&del_body).unwrap();
        assert!(
            backend
                .check_delete_sessions_idempotency(&IdempotentCommand {
                    principal_id: "op-1".to_owned(),
                    idempotency_key: "k-none".to_owned(),
                    body: del_body,
                    canonical_body: del_canon,
                })
                .await
                .unwrap()
                .is_none()
        );
        // Saturating `status_probe_sem` rejects excess `device_info` cleanly with 503 instead
        // of queueing unbounded blocking threads!
        let held_permits = backend
            .status_probe_sem
            .acquire_many(STATUS_PROBE_CONCURRENCY as u32)
            .await
            .unwrap();
        let busy_err = backend.device_info(SecurityProfile::Lab).await.unwrap_err();
        assert_eq!(busy_err.status_code, 503);
        drop(held_permits);
        // Once permits are released, `device_info` succeeds immediately.
        let _dev_after = backend.device_info(SecurityProfile::Lab).await.unwrap();

        stop.store(true, Ordering::Release);
        let _ = srv.join();
        backend.shutdown_audit_writer();
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(sock_dir).unwrap();
    }

    #[tokio::test]
    async fn api02_bounded_blocking_semaphores_isolate_capture_control_and_loopback_health() {
        const {
            assert!(TOTAL_BLOCKING_BUDGET < MAX_BLOCKING_THREADS);
        }
        let (root, _probe, _volume, coordinator, _audit, backend) =
            make_r2_test_fixture("api02-budget", None, None, None);

        // Saturate ALL external status probe permits.
        let held_status = backend
            .status_probe_sem
            .acquire_many(STATUS_PROBE_CONCURRENCY as u32)
            .await
            .unwrap();

        assert_eq!(backend.capture_status().await.unwrap_err().status_code, 503);
        assert_eq!(backend.capture_timer().await.unwrap_err().status_code, 503);
        assert_eq!(backend.camera_focus().await.unwrap_err().status_code, 503);
        assert_eq!(
            backend.capture_safe_swap().await.unwrap_err().status_code,
            503
        );
        assert_eq!(
            backend
                .device_info_json_for_peer(SecurityProfile::Lab, false)
                .await
                .unwrap_err()
                .status_code,
            503
        );

        // Loopback health probe MUST still succeed on its reserved `loopback_health_sem`!
        let lo_bytes = backend
            .device_info_json_for_peer(SecurityProfile::Lab, true)
            .await
            .expect("loopback /device must remain available when status probes are saturated");
        let lo_val: Value = serde_json::from_slice(&lo_bytes).unwrap();
        assert_eq!(lo_val["schema"], "miro-ego.device.v1");

        // Dedicated `capture_control_sem` and `capture_stop_sem` MUST still execute start/stop!
        let start_body = serde_json::json!({
            "schema": "miro-ego.capture-start.v1",
            "mode": "production",
            "display_name": "API-02 Isolated Control",
            "take": { "kind": "new" }
        });
        let start_canon = serde_json::to_vec(&start_body).unwrap();
        let start_res = backend
            .start_capture(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "api02-start-1".to_owned(),
                body: start_body,
                canonical_body: start_canon,
            })
            .await
            .expect("start_capture must succeed even when status_probe_sem is saturated");
        assert_eq!(start_res.status_code, 202);

        // Even if `capture_control_sem` is ALSO saturated, `stop_capture` has its own dedicated slot!
        let held_ctrl = backend
            .capture_control_sem
            .acquire_many(CAPTURE_CONTROL_CONCURRENCY as u32)
            .await
            .unwrap();
        let stop_body = serde_json::json!({
            "schema": "miro-ego.capture-stop.v1",
            "reason": "user"
        });
        let stop_canon = serde_json::to_vec(&stop_body).unwrap();
        let stop_res = backend
            .stop_capture(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "api02-stop-1".to_owned(),
                body: stop_body,
                canonical_body: stop_canon,
            })
            .await
            .expect("stop_capture must succeed on dedicated capture_stop_sem");
        assert_eq!(stop_res.status_code, 202);

        drop((held_ctrl, held_status));
        for _ in 0..50 {
            if !coordinator.phase().unwrap().is_busy() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        backend.shutdown_audit_writer();
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn api03_signal_shutdown_cancels_offline_lease_watcher_and_drains_bg_tasks() {
        let (root, _probe, volume, coordinator, _audit, backend) =
            make_r2_test_fixture("api03-watcher", None, None, None);

        let lease = volume
            .try_acquire_handle_lease()
            .expect("acquire volume lease");
        assert_eq!(coordinator.open_handle_count(), 1);
        spawn_offline_firmware_lease_watcher(
            lease,
            "task-nonterminal".to_owned(),
            None,
            Arc::clone(&backend.release_manager),
            Arc::clone(&backend.background_helper_sem),
            backend.bg_tasks.track(),
            backend.shutdown_rx.clone(),
        );
        assert_eq!(backend.bg_tasks.active_count(), 1);

        // Signaling shutdown cancels the 100ms sleep + watcher immediately without waiting 180s.
        backend.signal_shutdown();
        assert!(
            backend.drain_background_tasks(Duration::from_secs(1)).await,
            "offline firmware lease watcher must exit promptly on signal_shutdown"
        );
        assert_eq!(
            coordinator.open_handle_count(),
            0,
            "lease held by offline watcher must be dropped on shutdown"
        );

        backend.shutdown_audit_writer();
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn api04_firmware_replay_returns_cached_202_without_mutating_rpc_or_lease_bypass() {
        use miro_ego_deploy::{
            DEPLOY_RESPONSE_SCHEMA, DeployRpcRequest, DeployRpcResponse, FirmwareTaskAction,
            FirmwareTaskSnapshot, FirmwareTaskStatus,
        };
        use std::io::{BufRead, BufReader, Write};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock_dir = std::env::temp_dir().join(format!(
            "miro-ego-api04-deploy-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&sock_dir).unwrap();
        let deploy_sock = sock_dir.join("deploy-control.sock");
        let listener = UnixListener::bind(&deploy_sock).unwrap();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let mutating_calls = Arc::new(AtomicUsize::new(0));
        let mutating_bg = Arc::clone(&mutating_calls);
        let commit_up = "c".repeat(40);
        let commit_rb = "d".repeat(40);

        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut line = String::new();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    if reader.read_line(&mut line).unwrap_or(0) > 0 {
                        let req: DeployRpcRequest = serde_json::from_str(line.trim()).unwrap();
                        if req.operation == "status" {
                            // Simulate evicted/restarted controller with no task.
                            continue;
                        }
                        let n = mutating_bg.fetch_add(1, Ordering::SeqCst) + 1;
                        let action = if req.operation == "rollback" {
                            FirmwareTaskAction::Rollback
                        } else {
                            FirmwareTaskAction::Update
                        };
                        let target = req
                            .body
                            .as_ref()
                            .and_then(|b| b.get("expected_commit").or_else(|| b.get("commit")))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let task = FirmwareTaskSnapshot {
                            id: format!("task-api04-{n}"),
                            action,
                            target_commit: target,
                            status: FirmwareTaskStatus::Accepted,
                            message: "accepted".to_owned(),
                            started_at: 1_766_600_000,
                            finished_at: None,
                        };
                        let resp = DeployRpcResponse {
                            schema: DEPLOY_RESPONSE_SCHEMA.to_owned(),
                            ok: true,
                            operation: Some(req.operation),
                            status: Some(202),
                            body: Some(serde_json::to_value(task).unwrap()),
                            replayed: Some(false),
                            error: None,
                            retryable: None,
                        };
                        let encoded = format!("{}\n", serde_json::to_string(&resp).unwrap());
                        let _ = stream.write_all(encoded.as_bytes());
                        let _ = stream.flush();
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        });

        let (root, probe, volume, coordinator, _audit, backend) =
            make_r2_test_fixture("api04-replay", None, Some(deploy_sock), None);
        // Stage an offline bundle directory so the initial update takes the offline bundle path!
        fs::create_dir_all(volume.paths().updates_dir().join(&commit_up)).unwrap();

        let up_body = serde_json::json!({ "commit": commit_up });
        let up_canon = serde_json::to_vec(&up_body).unwrap();
        let up1 = backend
            .firmware_update(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "api04-up-key".to_owned(),
                body: up_body.clone(),
                canonical_body: up_canon.clone(),
            })
            .await
            .unwrap();
        assert_eq!(up1.status_code, 202);
        assert!(!up1.replayed);

        let rb_body = serde_json::json!({ "commit": commit_rb });
        let rb_canon = serde_json::to_vec(&rb_body).unwrap();
        let rb1 = backend
            .firmware_rollback(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "api04-rb-key".to_owned(),
                body: rb_body.clone(),
                canonical_body: rb_canon.clone(),
            })
            .await
            .unwrap();
        assert_eq!(rb1.status_code, 202);
        assert!(!rb1.replayed);
        assert_eq!(mutating_calls.load(Ordering::SeqCst), 2);

        // Shut down mock deploy server completely (simulating eviction/restart), start active
        // capture, AND release `/data` for SafeSwap.
        stop.store(true, Ordering::Release);
        let _ = srv.join();
        backend.signal_shutdown();
        let _ = backend.drain_background_tasks(Duration::from_secs(1)).await;

        let cap_body = serde_json::json!({
            "schema": "miro-ego.capture-start.v1",
            "mode": "production",
            "display_name": "API-04 Active Capture",
            "take": { "kind": "new" }
        });
        let cap_canon = serde_json::to_vec(&cap_body).unwrap();
        let _ = backend
            .start_capture(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "api04-cap-start".to_owned(),
                body: cap_body,
                canonical_body: cap_canon,
            })
            .await
            .unwrap();
        assert!(coordinator.phase().unwrap().is_busy());
        volume.set_volume_released(true);
        probe.volume_probes.store(0, Ordering::SeqCst);

        // Replays of BOTH offline update AND rollback MUST return cached 202 with `replayed=true`,
        // dispatching ZERO mutating RPCs and ZERO `/data` probes!
        let up_replay = backend
            .firmware_update(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "api04-up-key".to_owned(),
                body: up_body.clone(),
                canonical_body: up_canon.clone(),
            })
            .await
            .expect("cached 202 update replay must succeed even with deploy server down");
        assert_eq!(up_replay.status_code, 202);
        assert!(up_replay.replayed);
        assert_eq!(up_replay.body, up1.body);

        let rb_replay = backend
            .firmware_rollback(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "api04-rb-key".to_owned(),
                body: rb_body,
                canonical_body: rb_canon,
            })
            .await
            .expect("cached 202 rollback replay must succeed even with deploy server down");
        assert_eq!(rb_replay.status_code, 202);
        assert!(rb_replay.replayed);
        assert_eq!(rb_replay.body, rb1.body);

        assert_eq!(mutating_calls.load(Ordering::SeqCst), 2);
        assert_eq!(probe.volume_probes.load(Ordering::SeqCst), 0);

        // Payload mismatch on same key returns 409 idempotency_conflict; fresh key returns 409 capture_active.
        let conflict_body = serde_json::json!({ "commit": "e".repeat(40) });
        let conflict_canon = serde_json::to_vec(&conflict_body).unwrap();
        let conflict_err = backend
            .firmware_update(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "api04-up-key".to_owned(),
                body: conflict_body,
                canonical_body: conflict_canon,
            })
            .await
            .unwrap_err();
        assert_eq!(conflict_err.status_code, 409);
        assert_eq!(conflict_err.code, "idempotency_conflict");

        let fresh_err = backend
            .firmware_update(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "api04-fresh-key".to_owned(),
                body: up_body,
                canonical_body: up_canon,
            })
            .await
            .unwrap_err();
        assert_eq!(fresh_err.status_code, 409);
        assert_eq!(fresh_err.code, "capture_active");

        volume.set_volume_released(false);
        let stop_body = serde_json::json!({
            "schema": "miro-ego.capture-stop.v1",
            "reason": "user"
        });
        let stop_canon = serde_json::to_vec(&stop_body).unwrap();
        let _ = backend
            .stop_capture(IdempotentCommand {
                principal_id: "op-1".to_owned(),
                idempotency_key: "api04-cap-stop".to_owned(),
                body: stop_body,
                canonical_body: stop_canon,
            })
            .await;
        for _ in 0..50 {
            if !coordinator.phase().unwrap().is_busy() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        backend.shutdown_audit_writer();
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(sock_dir).unwrap();
    }

    #[tokio::test]
    async fn api05_firmware_check_single_flight_isolation_and_force_cooldown() {
        struct SlowCountingOta {
            fetches: AtomicUsize,
            delay: Duration,
            manifest_bytes: Vec<u8>,
            sig_bytes: Vec<u8>,
        }

        impl OtaTransport for SlowCountingOta {
            fn fetch_bytes(
                &self,
                url: &str,
                _max_bytes: usize,
                _timeout: Duration,
            ) -> miro_ego_deploy::DeployResult<Vec<u8>> {
                if url.ends_with(".sig") {
                    return Ok(self.sig_bytes.clone());
                }
                self.fetches.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(self.delay);
                Ok(self.manifest_bytes.clone())
            }

            fn download_to_file(
                &self,
                _url: &str,
                _dest: &Path,
                _max_bytes: u64,
                _timeout: Duration,
            ) -> miro_ego_deploy::DeployResult<()> {
                Ok(())
            }
        }

        let new_commit = "9".repeat(40);
        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schema": miro_ego_deploy::RELEASE_MANIFEST_SCHEMA,
            "platform": miro_ego_deploy::TARGET_PLATFORM,
            "version": "9.9.9",
            "commit": new_commit,
            "published_at": "2026-12-04T05:00:00Z",
            "release_notes": "API-05 single-flight test",
            "bundle": {
                "url": "https://releases.example.invalid/bundle.tar.gz",
                "sha256": "a".repeat(64),
                "bytes": 1024
            }
        }))
        .unwrap();
        let sig_hex = miro_ego_deploy::sign_remote_release_manifest_with_seed(
            &manifest_bytes,
            miro_ego_deploy::DEFAULT_RELEASE_CHANNEL,
            &miro_ego_deploy::default_release_signing_seed(),
        );
        let transport = Arc::new(SlowCountingOta {
            fetches: AtomicUsize::new(0),
            delay: Duration::from_millis(120),
            manifest_bytes,
            sig_bytes: format!("{sig_hex}\n").into_bytes(),
        });

        let (root, _probe, volume, coordinator, audit, mut backend) = make_r2_test_fixture(
            "api05-sf",
            None,
            None,
            Some("https://releases.example.invalid/latest.json".to_owned()),
        );
        backend.config.ota_transport = Arc::clone(&transport) as Arc<dyn OtaTransport>;
        backend.config.ota_trusted_pubkey = Some(miro_ego_deploy::default_release_public_key());
        backend.config.firmware_force_check_cooldown = Duration::from_millis(220);
        let backend = Arc::new(backend);

        // 1. Fire 5 concurrent `firmware_check(true)` calls -> single-flight coalesced to 1 fetch!
        let mut joins = Vec::new();
        for _ in 0..5 {
            let b = Arc::clone(&backend);
            joins.push(tokio::spawn(async move { b.firmware_check(true).await }));
        }
        // 2. While slow `firmware_check(true)` is in flight, `firmware_status()` MUST return
        //    immediately on its isolated `firmware_blocking_sem` (not blocked by 120ms fetch)!
        tokio::time::sleep(Duration::from_millis(20)).await;
        let t_status = Instant::now();
        let st = backend.firmware_status().await.unwrap();
        assert_eq!(st["supported"], true);
        assert!(
            t_status.elapsed() < Duration::from_millis(90),
            "firmware_status must not wait on in-flight firmware_check (took {:?})",
            t_status.elapsed()
        );

        for j in joins {
            let doc = j.await.unwrap().unwrap();
            assert_eq!(doc["has_update"], true);
            assert_eq!(doc["available"]["version"], "9.9.9");
        }
        assert_eq!(
            transport.fetches.load(Ordering::SeqCst),
            1,
            "5 concurrent ?force=true checks must coalesce into exactly 1 remote manifest fetch"
        );

        // 3. Immediate follow-up `?force=true` within cooldown MUST NOT trigger another fetch!
        let cooldown_doc = backend.firmware_check(true).await.unwrap();
        assert_eq!(cooldown_doc["has_update"], true);
        assert_eq!(
            transport.fetches.load(Ordering::SeqCst),
            1,
            "?force=true within cooldown must serve cached result without remote fetch"
        );

        // 4. After cooldown expires, intentional `?force=true` performs a fresh remote fetch!
        tokio::time::sleep(Duration::from_millis(250)).await;
        let after_doc = backend.firmware_check(true).await.unwrap();
        assert_eq!(after_doc["has_update"], true);
        assert_eq!(
            transport.fetches.load(Ordering::SeqCst),
            2,
            "?force=true after cooldown must perform fresh manifest fetch"
        );

        drop((volume, coordinator, audit));
        backend.shutdown_audit_writer();
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn api06_api07_and_api10_audit_shutdown_log_subcap_and_device_info_json_parity() {
        let (root, _probe, volume, _coordinator, audit, backend) =
            make_r2_test_fixture("api060710", None, None, None);

        // 1. API-10: `device_info_json` typed direct encoding matches `device_info` `Value` 1:1.
        let as_value = backend.device_info(SecurityProfile::Lab).await.unwrap();
        let as_bytes = backend
            .device_info_json(SecurityProfile::Lab)
            .await
            .unwrap();
        let parsed: Value = serde_json::from_slice(&as_bytes).unwrap();
        assert_eq!(parsed, as_value);

        // 2. API-07: Saturating `log_open_sem(2)` rejects `open_log_file` with 503 while leaving
        //    `io_open_sem(4)` headroom available for `list_sessions`!
        fs::write(volume.paths().logs_dir().join("app.log"), b"hello log\n").unwrap();
        let held_log = backend
            .log_open_sem
            .acquire_many(LOG_OPEN_CONCURRENCY as u32)
            .await
            .unwrap();
        let log_err = match backend.open_log_file("app.log").await {
            Err(err) => err,
            Ok(_) => panic!("open_log_file must return 503 when log_open_sem is saturated"),
        };
        assert_eq!(log_err.status_code, 503);
        let sessions = backend
            .list_sessions(ListSessionsQuery {
                limit: 20,
                ..ListSessionsQuery::default()
            })
            .await
            .expect("list_sessions must still succeed when log_open_sem is saturated");
        assert!(sessions.get("items").is_some());
        drop(held_log);
        let _opened = backend.open_log_file("app.log").await.unwrap();

        // 3. API-06: After `shutdown_audit_writer()`, `AuditDiskWriter` fails closed without
        //    reopening `/data` audit files or doing sync disk writes on async workers.
        backend
            .record_audit_durable(AuditEvent {
                schema: miro_ego_storage::audit::API_AUDIT_EVENT_SCHEMA.to_owned(),
                recorded_at: "2026-12-04T05:00:00Z".to_owned(),
                request_id: "pre-shutdown".to_owned(),
                principal_id: Some("op-1".to_owned()),
                operation_id: "startCapture".to_owned(),
                resource_id: None,
                outcome: "allowed".to_owned(),
            })
            .await
            .unwrap();
        assert!(audit.has_open_file());

        backend.shutdown_audit_writer();
        assert!(!audit.has_open_file());

        let post_ev = ApiAuditEvent {
            schema: miro_ego_storage::audit::API_AUDIT_EVENT_SCHEMA.to_owned(),
            recorded_at: "2026-12-04T05:00:05Z".to_owned(),
            request_id: "post-shutdown".to_owned(),
            principal_id: None,
            operation_id: "getDevice".to_owned(),
            poll_count: None,
            resource_id: None,
            outcome: "unauthorized".to_owned(),
        };
        assert!(
            backend
                .audit_writer
                .try_send_fire_and_forget(vec![post_ev.clone()])
                .is_ok()
        );
        let err = backend
            .audit_writer
            .send_batch_async(vec![post_ev])
            .await
            .unwrap_err();
        assert_eq!(err.code, "audit_unavailable");
        assert!(
            !audit.has_open_file(),
            "post-shutdown audit calls must fail closed without reopening /data audit file"
        );

        fs::remove_dir_all(root).unwrap();
    }
}
