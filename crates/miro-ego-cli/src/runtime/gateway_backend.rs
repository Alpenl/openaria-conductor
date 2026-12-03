//! Production implementation of [`GatewayBackend`] bridging all 7 workspace crates
//! (`miro-ego-core`, `miro-ego-storage`, `miro-ego-capture`, `miro-ego-api`, `miro-ego-network`,
//! `miro-ego-deploy`, and `miro-ego-hw`).

use super::clock::{ClockStateService, now_unix_secs};
use super::error_map::{
    map_deploy_error, map_hw_error, map_network_error, map_network_mutation_error,
    map_storage_error, network_mutation_unavailable,
};
use super::firmware::{
    FIRMWARE_CHECK_CACHE_TTL, FirmwareRuntimeState, build_firmware_status_payload,
    format_firmware_status_from_parts, load_firmware_status_parts,
};
use super::native_capture::NativeCaptureBackend;
use super::web_assets::load_embedded_web_assets;
use super::{NoopHealthChecker, NoopSystemctlRunner, rfc3339_now_utc};
use async_trait::async_trait;
use bytes::Bytes;
use miro_ego_api::{
    ApiError, ApiResult, AuditEvent, CommandOutcome, EventReplayBuffer, GatewayBackend,
    H264PreviewHub, IdempotentCommand, ListLogsQuery, ListSessionsQuery, LogEtagCache,
    MjpegPreviewHub, NetworkEventReplayBuffer, OpenRepresentation, RawManifest, SecurityProfile,
    StaticAsset, open_safe_log_file_with_cache,
};
use miro_ego_core::config::{DeviceConfig, SecurityConfig};
use miro_ego_core::ids::hex_encode;
use miro_ego_deploy::{
    CurlOtaTransport, DEFAULT_MANIFEST_TIMEOUT, DefaultOfflinePackageHook, DeployError,
    DeployRpcClient, OfflinePackageHook, OtaTransport, ReleaseManager, ReleaseManagerPaths,
    fetch_remote_release_manifest, is_newer_version, parse_semver_tuple, validate_commit_sha,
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
    StorageError, VolumeManager, open_manifest, open_verified_artifact_checked_with_volume,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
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
const AUDIT_UNAUTH_COALESCE_MAX_KEYS: usize = 64;
const AUDIT_WRITER_QUEUE_CAPACITY: usize = 256;
const DEVICE_RELEASE_STATUS_CACHE_TTL: Duration = Duration::from_secs(5);
const VOLUME_ID_CACHE_TTL: Duration = Duration::from_secs(5);
const NETWORK_STATUS_CACHE_TTL: Duration = Duration::from_millis(500);

const FIRMWARE_BLOCKING_CONCURRENCY: usize = 4;
const NETWORK_SCAN_CONCURRENCY: usize = 2;
const NETWORK_STATUS_CONCURRENCY: usize = 4;
const NETWORK_MUTATION_CONCURRENCY: usize = 4;
const CLOCK_RPC_CONCURRENCY: usize = 4;
const IO_OPEN_CONCURRENCY: usize = 8;
const BACKEND_SEMAPHORE_WAIT: Duration = Duration::from_millis(100);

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
        reply: std::sync::mpsc::SyncSender<usize>,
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
    for ev in events {
        match audit.record(ev) {
            Ok(AuditWriteTarget::Disk) => {}
            Ok(AuditWriteTarget::MemoryFallback) => {
                durable = false;
            }
            Ok(AuditWriteTarget::Unavailable) => {
                durable = false;
                if first_err.is_none() {
                    first_err = Some(ApiError::audit_unavailable());
                }
            }
            Err(err) => {
                durable = false;
                if first_err.is_none() {
                    first_err = Some(map_storage_error(err));
                }
            }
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
    tx: Mutex<Option<tokio::sync::mpsc::Sender<AuditWriteCmd>>>,
    join_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl AuditDiskWriter {
    fn new(audit: Arc<AuditLogger>, volume: Arc<ExfatVolumeManager>) -> Self {
        let last_write_durable = Arc::new(AtomicBool::new(true));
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
                            let _ = reply.send(flushed);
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
                tx: Mutex::new(Some(tx)),
                join_handle: Mutex::new(Some(handle)),
            },
            Err(err) => {
                eprintln!(
                    "miro-ego: warning: failed to spawn audit writer thread ({err}); using inline fallback"
                );
                Self {
                    audit,
                    volume,
                    last_write_durable,
                    tx: Mutex::new(None),
                    join_handle: Mutex::new(None),
                }
            }
        }
    }

    fn last_write_durable(&self) -> bool {
        self.last_write_durable.load(Ordering::Acquire)
    }

    fn sender(&self) -> Option<tokio::sync::mpsc::Sender<AuditWriteCmd>> {
        self.tx.lock().ok().and_then(|g| g.clone())
    }

    /// Fire-and-forget non-blocking enqueue (for unauthenticated rejections). Returns
    /// `Err(events)` if the bounded queue is full so the caller can fold them back into the
    /// coalescer without stalling HTTP workers.
    fn try_send_fire_and_forget(
        &self,
        events: Vec<ApiAuditEvent>,
    ) -> Result<(), Vec<ApiAuditEvent>> {
        if events.is_empty() {
            return Ok(());
        }
        let Some(tx) = self.sender() else {
            let _ = write_storage_events_direct(
                &self.audit,
                &self.volume,
                &self.last_write_durable,
                &events,
            );
            return Ok(());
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
                let _ = write_storage_events_direct(
                    &self.audit,
                    &self.volume,
                    &self.last_write_durable,
                    &events,
                );
                Ok(())
            }
            Err(_) => Ok(()),
        }
    }

    async fn send_batch_async(&self, events: Vec<ApiAuditEvent>) -> ApiResult<bool> {
        let Some(tx) = self.sender() else {
            return write_storage_events_direct(
                &self.audit,
                &self.volume,
                &self.last_write_durable,
                &events,
            );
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
            return write_storage_events_direct(
                &self.audit,
                &self.volume,
                &self.last_write_durable,
                &events,
            );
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
        let (rep_tx, rep_rx) = std::sync::mpsc::sync_channel(1);
        if self
            .enqueue_sync(AuditWriteCmd::FlushFallback { reply: rep_tx })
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

struct CachedNetworkStatus {
    cached_at: Instant,
    value: Value,
    json_bytes: Bytes,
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
    deploy_client: Option<DeployRpcClient>,
    deploy_status_client: Option<DeployRpcClient>,
    release_manager: Arc<ReleaseManager>,
    cached_volume_id: Arc<Mutex<Option<CachedVolumeIdentity>>>,
    cached_release_status: Arc<Mutex<Option<CachedReleaseStatus>>>,
    firmware_blocking_sem: Arc<tokio::sync::Semaphore>,
    network_scan_sem: Arc<tokio::sync::Semaphore>,
    network_status_sem: Arc<tokio::sync::Semaphore>,
    network_mutation_sem: Arc<tokio::sync::Semaphore>,
    clock_rpc_sem: Arc<tokio::sync::Semaphore>,
    io_open_sem: Arc<tokio::sync::Semaphore>,
    mjpeg_hub: Arc<MjpegPreviewHub>,
    h264_hub: Option<Arc<H264PreviewHub>>,
    capture_events: Arc<EventReplayBuffer>,
    network_events: Arc<NetworkEventReplayBuffer>,
    log_etag_cache: Arc<LogEtagCache>,
    clock: Arc<ClockStateService>,
    announced_device_ready: Arc<AtomicBool>,
    voice_fallback_volume: Mutex<u8>,
    firmware: Mutex<FirmwareRuntimeState>,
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
            deploy_client,
            deploy_status_client,
            release_manager,
            cached_volume_id: Arc::new(Mutex::new(None)),
            cached_release_status: Arc::new(Mutex::new(None)),
            firmware_blocking_sem: Arc::new(tokio::sync::Semaphore::new(
                FIRMWARE_BLOCKING_CONCURRENCY,
            )),
            network_scan_sem: Arc::new(tokio::sync::Semaphore::new(NETWORK_SCAN_CONCURRENCY)),
            network_status_sem: Arc::new(tokio::sync::Semaphore::new(NETWORK_STATUS_CONCURRENCY)),
            network_mutation_sem: Arc::new(tokio::sync::Semaphore::new(
                NETWORK_MUTATION_CONCURRENCY,
            )),
            clock_rpc_sem: Arc::new(tokio::sync::Semaphore::new(CLOCK_RPC_CONCURRENCY)),
            io_open_sem: Arc::new(tokio::sync::Semaphore::new(IO_OPEN_CONCURRENCY)),
            mjpeg_hub,
            h264_hub,
            capture_events: Arc::new(EventReplayBuffer::default()),
            network_events: Arc::new(NetworkEventReplayBuffer::default()),
            log_etag_cache: Arc::new(LogEtagCache::default()),
            clock,
            announced_device_ready: Arc::new(AtomicBool::new(false)),
            voice_fallback_volume: Mutex::new(80),
            firmware: Mutex::new(FirmwareRuntimeState::default()),
            web_assets: load_embedded_web_assets(),
        }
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

    pub(super) fn update_cached_network_status(&self, value: Value) {
        let Ok(raw) = serde_json::to_vec(&value) else {
            return;
        };
        if let Ok(mut guard) = self.cached_network_status.lock() {
            *guard = Some(CachedNetworkStatus {
                cached_at: Instant::now(),
                value,
                json_bytes: Bytes::from(raw),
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
            let key = (ev.operation_id.clone(), ev.outcome.clone());
            if let Some(existing) = guard.pending_unauth.get_mut(&key) {
                existing.count = existing.count.saturating_add(add_count);
                existing.event.recorded_at = ev.recorded_at;
                existing.event.request_id = ev.request_id;
            } else if guard.pending_unauth.len() < AUDIT_UNAUTH_COALESCE_MAX_KEYS {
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

    fn flush_expired_coalesced_audit_at(&self, now: Instant) -> usize {
        let volume_released = self.volume.is_volume_released();
        let to_flush: Vec<ApiAuditEvent> = {
            let Ok(mut guard) = self.audit_coalescer.lock() else {
                return 0;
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
        };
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
        let storage_event = ApiAuditEvent {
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
                // API-02: Coalesce unauthenticated rejections per `(operation_id, outcome)` within
                // `AUDIT_UNAUTH_COALESCE_WINDOW` (strictly window-based, never flushing legitimate
                // authenticated polls).
                let key = (
                    storage_event.operation_id.clone(),
                    storage_event.outcome.clone(),
                );
                if !guard.seen_unauth.contains_key(&key) {
                    if let Some(mut prev) = guard.pending_unauth.remove(&key) {
                        prev.event.poll_count = Some(prev.count);
                        to_write.push(prev.event);
                    }
                    if guard.seen_unauth.len() >= AUDIT_UNAUTH_COALESCE_MAX_KEYS
                        && let Some(oldest_key) = guard
                            .seen_unauth
                            .iter()
                            .min_by_key(|(_, ts)| **ts)
                            .map(|(k, _)| k.clone())
                    {
                        guard.seen_unauth.remove(&oldest_key);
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
                        if guard.pending_unauth.len() >= AUDIT_UNAUTH_COALESCE_MAX_KEYS
                            && let Some(oldest_key) = guard
                                .pending_unauth
                                .iter()
                                .min_by_key(|(_, p)| p.started_at)
                                .map(|(k, _)| k.clone())
                            && let Some(mut evicted) = guard.pending_unauth.remove(&oldest_key)
                        {
                            evicted.event.poll_count = Some(evicted.count);
                            to_write.push(evicted.event);
                        }
                        guard.pending_unauth.insert(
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

async fn run_blocking<F, T>(f: F) -> ApiResult<T>
where
    F: FnOnce() -> ApiResult<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|err| {
        ApiError::internal("task_join_failed", format!("blocking task failed: {err}"))
    })?
}

/// Acquire an `OwnedSemaphorePermit` with bounded wait and move it INSIDE the `spawn_blocking`
/// closure so client disconnects never release the concurrency slot before the blocking OS thread
/// exits (`API-01`).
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

fn spawn_deferred_network_response_flush(client: NetworkRpcClient) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let _ = tokio::task::spawn_blocking(move || {
                let _ = client.notify_response_flushed();
            })
            .await;
        });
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

        run_blocking(move || {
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
                        Some(cap)
                            if cap.device_id == cached_dev && cap.mount_identity == cached_mnt =>
                        {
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
                            let vid = meta_vid.unwrap_or_else(|| {
                                "00000000-0000-4000-8000-000000000000".to_owned()
                            });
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
                                .unwrap_or_else(|| {
                                    "00000000-0000-4000-8000-000000000000".to_owned()
                                });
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
                            let vid = meta_vid.unwrap_or_else(|| {
                                "00000000-0000-4000-8000-000000000000".to_owned()
                            });
                            (Some(cap), vid)
                        }
                        None => {
                            let vid = volume
                                .read_metadata()
                                .ok()
                                .map(|m| m.volume_id)
                                .unwrap_or_else(|| {
                                    "00000000-0000-4000-8000-000000000000".to_owned()
                                });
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
                            now.saturating_duration_since(c.cached_at)
                                < DEVICE_RELEASE_STATUS_CACHE_TTL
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
            let pkg_version =
                cached_pkg_version.unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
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
                (false, Value::String("hardware_unavailable".to_owned()))
            } else if phase_busy || active_state {
                (
                    false,
                    Value::String("maintenance_or_capture_busy".to_owned()),
                )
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
                        Some(state_root) => PosixVolumeProbe.probe_system(state_root).is_ok_and(
                            |(avail, inodes)| {
                                avail >= SYSTEM_RESERVE_BYTES && inodes >= SYSTEM_RESERVE_INODES
                            },
                        ),
                        None => true,
                    };
                if !storage_ready {
                    (false, Value::String("storage_unavailable".to_owned()))
                } else {
                    (true, Value::Null)
                }
            };

            Ok(json!({
                "schema": "miro-ego.device.v1",
                "device": {
                    "device_id": cfg.device.device_id,
                    "device_label": cfg.device.device_label,
                },
                "hardware_fingerprint": cfg.device.hardware_fingerprint,
                "api_version": "1.0",
                "build": {
                    "package_version": pkg_version,
                    "commit": commit,
                    "build_id": format!("miro-ego-{pkg_version}-rust"),
                },
                "security_profile": security_profile.as_str(),
                "capabilities": {
                    "capture": true,
                    "preview": true,
                    "preview_h264": preview_h264,
                    "diagnostic_logs": true,
                    "range_download": true,
                    "network_mutation": network_mutation,
                    "session_list": true,
                    "session_detail": true,
                    "artifact_download": true,
                    "capture_status": true,
                    "session_deletion": true,
                    "calibration_capture": {
                        "supported": true,
                        "enabled": cal_enabled,
                        "disabled_reason": cal_disabled_reason,
                        "required_video_layout": "split-eyes",
                    },
                },
                "storage": {
                    "volume_id": volume_id,
                    "total_bytes": vol_cap.as_ref().map(|v| v.total_bytes).unwrap_or(0),
                    "available_bytes": vol_cap.as_ref().map(|v| v.available_bytes).unwrap_or(0),
                    "writable": writable,
                },
                "runtime": status.snapshot.runtime,
            }))
        })
        .await
    }

    fn owns_completed_idempotency(&self) -> bool {
        true
    }

    async fn capture_status(&self) -> ApiResult<Value> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking(move || {
            let status = coordinator.capture_status().map_err(map_storage_error)?;
            serde_json::to_value(status).map_err(|err| {
                ApiError::internal(
                    "serialize_failed",
                    format!("serialize capture status: {err}"),
                )
            })
        })
        .await
    }

    async fn capture_status_json(&self) -> ApiResult<Bytes> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking(move || {
            let status = coordinator.capture_status().map_err(map_storage_error)?;
            encode_json_bytes(&status, "capture status")
        })
        .await
    }

    async fn capture_snapshot_event(&self) -> ApiResult<Value> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking(move || {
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
        })
        .await
    }

    async fn capture_readiness(&self) -> ApiResult<Value> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking(move || {
            let readiness = coordinator.capture_readiness().map_err(map_storage_error)?;
            serde_json::to_value(readiness).map_err(|err| {
                ApiError::internal("serialize_failed", format!("serialize readiness: {err}"))
            })
        })
        .await
    }

    async fn capture_readiness_json(&self) -> ApiResult<Bytes> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking(move || {
            let readiness = coordinator.capture_readiness().map_err(map_storage_error)?;
            encode_json_bytes(&readiness, "readiness")
        })
        .await
    }

    async fn capture_safe_swap(&self) -> ApiResult<Option<Value>> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking(move || {
            let receipt = coordinator.safe_swap_receipt().map_err(map_storage_error)?;
            match receipt {
                Some(r) => serde_json::to_value(r).map(Some).map_err(|err| {
                    ApiError::internal("serialize_failed", format!("serialize safe-swap: {err}"))
                }),
                None => Ok(None),
            }
        })
        .await
    }

    async fn capture_safe_swap_json(&self) -> ApiResult<Option<Bytes>> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking(move || {
            let receipt = coordinator.safe_swap_receipt().map_err(map_storage_error)?;
            match receipt {
                Some(r) => encode_json_bytes(&r, "safe-swap").map(Some),
                None => Ok(None),
            }
        })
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
        run_blocking(move || {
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
            let body = serde_json::to_value(&outcome.value).map_err(|err| {
                ApiError::internal("serialize_failed", format!("serialize start status: {err}"))
            })?;
            Ok(CommandOutcome::accepted(body, outcome.replayed))
        })
        .await
    }

    async fn pause_capture(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        let coordinator = Arc::clone(&self.coordinator);
        let key = cmd.idempotency_key;
        let principal_id = cmd.principal_id;
        run_blocking(move || {
            let outcome = coordinator
                .pause_capture_for_principal(Some(&key), &principal_id)
                .map_err(map_storage_error)?;
            let body = serde_json::to_value(&outcome.value).map_err(|err| {
                ApiError::internal("serialize_failed", format!("serialize pause status: {err}"))
            })?;
            Ok(CommandOutcome::ok(body, outcome.replayed))
        })
        .await
    }

    async fn resume_capture(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        let coordinator = Arc::clone(&self.coordinator);
        let key = cmd.idempotency_key;
        let principal_id = cmd.principal_id;
        run_blocking(move || {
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
        })
        .await
    }

    async fn stop_capture(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        let req: CaptureStopRequest = serde_json::from_value(cmd.body)
            .map_err(|err| ApiError::bad_request(format!("invalid capture stop request: {err}")))?;
        let coordinator = Arc::clone(&self.coordinator);
        let key = cmd.idempotency_key;
        let principal_id = cmd.principal_id;
        run_blocking(move || {
            let outcome = coordinator
                .begin_stop_capture_for_principal(req, Some(&key), &principal_id)
                .map_err(map_storage_error)?;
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
        })
        .await
    }

    async fn capture_timer(&self) -> ApiResult<Value> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking(move || {
            let status = coordinator.get_capture_timer().map_err(map_storage_error)?;
            serde_json::to_value(status).map_err(|err| {
                ApiError::internal("serialize_failed", format!("serialize timer: {err}"))
            })
        })
        .await
    }

    async fn capture_timer_json(&self) -> ApiResult<Bytes> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking(move || {
            let status = coordinator.get_capture_timer().map_err(map_storage_error)?;
            encode_json_bytes(&status, "timer")
        })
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
        run_blocking(move || {
            let status = coordinator
                .set_capture_timer(req)
                .map_err(map_storage_error)?;
            serde_json::to_value(status).map_err(|err| {
                ApiError::internal("serialize_failed", format!("serialize timer: {err}"))
            })
        })
        .await
    }

    async fn camera_focus(&self) -> ApiResult<Option<Value>> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking(move || match coordinator.get_camera_focus() {
            Ok(focus) => serde_json::to_value(focus).map(Some).map_err(|err| {
                ApiError::internal("serialize_failed", format!("serialize focus: {err}"))
            }),
            Err(StorageError::Unsupported { .. }) => Ok(None),
            Err(err) => Err(map_storage_error(err)),
        })
        .await
    }

    async fn camera_focus_json(&self) -> ApiResult<Option<Bytes>> {
        let coordinator = Arc::clone(&self.coordinator);
        run_blocking(move || match coordinator.get_camera_focus() {
            Ok(focus) => encode_json_bytes(&focus, "focus").map(Some),
            Err(StorageError::Unsupported { .. }) => Ok(None),
            Err(err) => Err(map_storage_error(err)),
        })
        .await
    }

    async fn set_camera_focus(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        let req: CameraFocusSetRequest = serde_json::from_value(cmd.body)
            .map_err(|err| ApiError::bad_request(format!("invalid camera focus request: {err}")))?;
        let coordinator = Arc::clone(&self.coordinator);
        let key = cmd.idempotency_key;
        let principal_id = cmd.principal_id;
        run_blocking(move || {
            let outcome = coordinator
                .set_camera_focus_for_principal(req, Some(&key), &principal_id)
                .map_err(map_storage_error)?;
            let body = serde_json::to_value(&outcome.value).map_err(|err| {
                ApiError::internal("serialize_failed", format!("serialize focus: {err}"))
            })?;
            Ok(CommandOutcome::ok(body, outcome.replayed))
        })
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
        run_blocking(move || {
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
        })
        .await
    }

    async fn retained_unsuccessful_outcome_json(
        &self,
        session_id: &str,
    ) -> ApiResult<Option<Bytes>> {
        let coordinator = Arc::clone(&self.coordinator);
        let sid = session_id.to_owned();
        run_blocking(move || {
            let out = coordinator
                .retained_unsuccessful_outcome(&sid)
                .map_err(map_storage_error)?;
            match out {
                Some(res) => encode_json_bytes(&res, "unsuccessful outcome").map(Some),
                None => Ok(None),
            }
        })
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
        Ok(busy)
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
                let mut verified = open_verified_artifact_checked_with_volume(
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
                let lease = verified.take_lease();
                let cloned_file = verified.file().try_clone().map_err(|err| {
                    ApiError::provider_failure(format!("clone verified artifact descriptor: {err}"))
                })?;
                let mut repr = OpenRepresentation::from_file(
                    verified.descriptor.media_type.clone(),
                    verified.descriptor.etag(),
                    cloned_file,
                    verified.descriptor.bytes,
                );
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
        run_blocking(move || {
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
        })
        .await
    }

    async fn delete_sessions(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        let req: DeleteSessionsRequest = serde_json::from_value(cmd.body)
            .map_err(|err| ApiError::bad_request(format!("invalid delete request: {err}")))?;
        let coordinator = Arc::clone(&self.coordinator);
        let key = cmd.idempotency_key;
        let principal_id = cmd.principal_id;
        run_blocking(move || {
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
        })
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
        let coordinator = Arc::clone(&self.coordinator);
        let capture_backend = self.capture_backend.clone();
        run_blocking(move || {
            let phase = coordinator.phase().map_err(map_storage_error)?;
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
            if let Some(ref backend) = capture_backend {
                if !backend.is_camera_connected() {
                    return Err(ApiError::camera_not_connected("camera is not connected"));
                }
            }
            Ok(hub)
        })
        .await
    }

    async fn open_preview_h264(
        &self,
        _fps: Option<u32>,
        _bitrate_kbps: Option<u32>,
    ) -> ApiResult<Arc<H264PreviewHub>> {
        let hub = self
            .preview_h264_hub()
            .ok_or_else(ApiError::preview_h264_unsupported)?;
        let coordinator = Arc::clone(&self.coordinator);
        let capture_backend = self.capture_backend.clone();
        run_blocking(move || {
            let phase = coordinator.phase().map_err(map_storage_error)?;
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
            if let Some(ref backend) = capture_backend {
                if !backend.is_camera_connected() {
                    return Err(ApiError::camera_not_connected("camera is not connected"));
                }
            }
            Ok(hub)
        })
        .await
    }

    fn capture_event_buffer(&self) -> Arc<EventReplayBuffer> {
        Arc::clone(&self.capture_events)
    }

    fn network_event_buffer(&self) -> Arc<NetworkEventReplayBuffer> {
        Arc::clone(&self.network_events)
    }

    async fn clock_status(&self, principal_id: &str) -> ApiResult<Value> {
        let clock = Arc::clone(&self.clock);
        let principal = principal_id.to_owned();
        run_blocking_with_permit(
            &self.clock_rpc_sem,
            BACKEND_SEMAPHORE_WAIT,
            clock_busy_error,
            move || clock.status_blocking(&principal, false),
        )
        .await
    }

    async fn clock_inspect(&self, principal_id: &str) -> ApiResult<Value> {
        let clock = Arc::clone(&self.clock);
        let principal = principal_id.to_owned();
        run_blocking_with_permit(
            &self.clock_rpc_sem,
            BACKEND_SEMAPHORE_WAIT,
            clock_busy_error,
            move || clock.status_blocking(&principal, true),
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
            return run_blocking(move || {
                let status = voice.status().map_err(map_hw_error)?;
                serde_json::to_value(status).map_err(|err| {
                    ApiError::internal("serialize_failed", format!("serialize voice status: {err}"))
                })
            })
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

    async fn voice_status_json(&self) -> ApiResult<Bytes> {
        if let Some(voice) = self.config.voice_controller.clone() {
            return run_blocking(move || {
                let status = voice.status().map_err(map_hw_error)?;
                encode_json_bytes(&status, "voice status")
            })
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
            return run_blocking(move || {
                let status = voice.set_volume(volume).map_err(map_hw_error)?;
                serde_json::to_value(status).map_err(|err| {
                    ApiError::internal("serialize_failed", format!("serialize voice status: {err}"))
                })
            })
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
        if let Ok(guard) = self.cached_network_status.lock()
            && let Some(ref cached) = *guard
            && cached.cached_at.elapsed() < NETWORK_STATUS_CACHE_TTL
        {
            return Ok(cached.value.clone());
        }
        let client = self.network_probe_client.clone();
        let native_capture = self.native_capture.clone();
        let network_controller_healthy = Arc::clone(&self.network_controller_healthy);
        let device_id = self.config.device_config.device.device_id.clone();
        let port = self.config.device_config.listen.port;
        let scheme = self.config.mdns_scheme();
        let status_json = run_blocking_with_permit(
            &self.network_status_sem,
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
                        degraded_network_status_with_scheme(&device_id, port, scheme, "not_enabled")
                    }
                };
                Ok(val)
            },
        )
        .await?;
        self.update_cached_network_status(status_json.clone());
        let _ = self.network_events.observe(status_json.clone());
        Ok(status_json)
    }

    async fn network_status_json(&self) -> ApiResult<Bytes> {
        if let Ok(guard) = self.cached_network_status.lock()
            && let Some(ref cached) = *guard
            && cached.cached_at.elapsed() < NETWORK_STATUS_CACHE_TTL
        {
            return Ok(cached.json_bytes.clone());
        }
        let val = self.network_status().await?;
        if let Ok(guard) = self.cached_network_status.lock()
            && let Some(ref cached) = *guard
        {
            return Ok(cached.json_bytes.clone());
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
        if self
            .coordinator
            .phase()
            .map_err(map_storage_error)?
            .is_busy()
        {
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
        let principal = cmd.principal_id;
        let key = cmd.idempotency_key;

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
        self.invalidate_cached_network_status();
        if !outcome.replayed {
            spawn_deferred_network_response_flush(flush_client);
        }
        Ok(outcome)
    }

    async fn retry_network_transaction(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        if self
            .coordinator
            .phase()
            .map_err(map_storage_error)?
            .is_busy()
        {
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
        let principal = cmd.principal_id;
        let key = cmd.idempotency_key;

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
        self.invalidate_cached_network_status();
        if !outcome.replayed {
            spawn_deferred_network_response_flush(flush_client);
        }
        Ok(outcome)
    }

    async fn forget_network_client_profile(
        &self,
        cmd: IdempotentCommand,
    ) -> ApiResult<CommandOutcome> {
        if self
            .coordinator
            .phase()
            .map_err(map_storage_error)?
            .is_busy()
        {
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
        let principal = cmd.principal_id;
        let key = cmd.idempotency_key;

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
        self.invalidate_cached_network_status();
        if !outcome.replayed {
            spawn_deferred_network_response_flush(flush_client);
        }
        Ok(outcome)
    }

    async fn firmware_status(&self) -> ApiResult<Value> {
        let (checked_at, available, task) = self
            .firmware
            .lock()
            .map(|g| (g.checked_at, g.available.clone(), g.task.clone()))
            .map_err(|_| ApiError::internal("firmware_poisoned", "firmware state poisoned"))?;
        let deploy_client = self.deploy_status_client.clone();
        let release_manager = Arc::clone(&self.release_manager);
        let fallback_commit = self.config.software_commit.clone();
        run_blocking_with_permit(
            &self.firmware_blocking_sem,
            BACKEND_SEMAPHORE_WAIT,
            firmware_busy_error,
            move || {
                Ok(build_firmware_status_payload(
                    deploy_client.as_ref(),
                    &release_manager,
                    &fallback_commit,
                    checked_at,
                    available,
                    task,
                ))
            },
        )
        .await
    }

    async fn firmware_check(&self, force: bool) -> ApiResult<Value> {
        if !force {
            let cached = self
                .firmware
                .lock()
                .map_err(|_| ApiError::internal("firmware_poisoned", "firmware state poisoned"))
                .map(|g| {
                    if g.checked_at.is_some()
                        && g.checked_instant
                            .is_some_and(|ts| ts.elapsed() < FIRMWARE_CHECK_CACHE_TTL)
                    {
                        Some((g.checked_at, g.available.clone(), g.task.clone()))
                    } else {
                        None
                    }
                })?;
            if let Some((checked_at, available, task)) = cached {
                let deploy_client = self.deploy_status_client.clone();
                let release_manager = Arc::clone(&self.release_manager);
                let fallback_commit = self.config.software_commit.clone();
                return run_blocking_with_permit(
                    &self.firmware_blocking_sem,
                    BACKEND_SEMAPHORE_WAIT,
                    firmware_busy_error,
                    move || {
                        Ok(build_firmware_status_payload(
                            deploy_client.as_ref(),
                            &release_manager,
                            &fallback_commit,
                            checked_at,
                            available,
                            task,
                        ))
                    },
                )
                .await;
            }
        }

        let now = now_unix_secs();
        let volume = Arc::clone(&self.volume);
        let coordinator = Arc::clone(&self.coordinator);
        let updates_dir = self.volume.paths().updates_dir();
        let deploy_client = self.deploy_status_client.clone();
        let release_manager = Arc::clone(&self.release_manager);
        let fallback_commit = self.config.software_commit.clone();
        let ota_manifest_url = self.config.ota_manifest_url.clone();
        let ota_transport = Arc::clone(&self.config.ota_transport);

        let (discovered_available, deploy, rpc_task) = run_blocking_with_permit(
            &self.firmware_blocking_sem,
            BACKEND_SEMAPHORE_WAIT,
            firmware_busy_error,
            move || {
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
                    if volume.is_mounted_and_writable() {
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
                        pkg.commit != current_commit
                            && is_newer_version(&pkg.version, &current_version)
                    })
                    .max_by_key(|pkg| parse_semver_tuple(&pkg.version));

                let remote_pkg =
                    ota_manifest_url.as_deref().and_then(
                        |url| match fetch_remote_release_manifest(
                            ota_transport.as_ref(),
                            url,
                            DEFAULT_MANIFEST_TIMEOUT,
                        ) {
                            Ok(remote)
                                if remote.commit != current_commit
                                    && is_newer_version(&remote.version, &current_version) =>
                            {
                                Some(remote)
                            }
                            Ok(_) => None,
                            Err(err) => {
                                eprintln!(
                                    "miro-ego: warning: online firmware check failed ({url}): {err}"
                                );
                                None
                            }
                        },
                    );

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

                let next_pkg = match (offline_pkg, remote_pkg) {
                    (Some(off), Some(rem)) => {
                        let off_v = parse_semver_tuple(&off.version);
                        let rem_v = parse_semver_tuple(&rem.version);
                        if off_v > rem_v && off.commit != rem.commit {
                            Some(json!({
                                "version": off.version,
                                "commit": off.commit,
                            }))
                        } else {
                            Some(format_remote(rem))
                        }
                    }
                    (Some(off), None) => Some(json!({
                        "version": off.version,
                        "commit": off.commit,
                    })),
                    (None, Some(rem)) => Some(format_remote(rem)),
                    (None, None) => None,
                };
                Ok((next_pkg, deploy, rpc_task))
            },
        )
        .await?;

        let fallback_task = {
            let mut guard = self
                .firmware
                .lock()
                .map_err(|_| ApiError::internal("firmware_poisoned", "firmware state poisoned"))?;
            guard.checked_at = Some(now);
            guard.checked_instant = Some(Instant::now());
            guard.available = discovered_available.clone();
            if let Some(ref t) = rpc_task {
                guard.task = Some(t.clone());
            }
            guard.task.clone()
        };

        Ok(format_firmware_status_from_parts(
            deploy,
            &self.config.software_commit,
            Some(now),
            discovered_available,
            rpc_task.or(fallback_task),
        ))
    }

    async fn firmware_update(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        if self
            .coordinator
            .phase()
            .map_err(map_storage_error)?
            .is_busy()
        {
            return Err(ApiError::conflict(
                "capture_active",
                "firmware update is prohibited while capture is active",
            )
            .with_error_code_header());
        }
        let commit = cmd
            .body
            .get("commit")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::bad_request("missing commit"))?
            .to_owned();
        validate_commit_sha(&commit).map_err(map_deploy_error)?;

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
        let commit_for_task = commit.clone();
        let principal_for_rpc = cmd.principal_id.clone();
        let idem_for_rpc = cmd.idempotency_key.clone();
        let req_hash = hex_encode(Sha256::digest(&cmd.canonical_body).as_slice());
        let (task, rpc_replayed) = run_blocking_with_permit(
            &self.firmware_blocking_sem,
            BACKEND_SEMAPHORE_WAIT,
            firmware_busy_error,
            move || {
                // Gate firmware updates against `SafeSwap` BEFORE starting the privileged deploy RPC:
                // acquire a `VolumeHandleLease` so `SafeSwap` cannot observe `open_handle_count == 0`
                // during preflight/RPC handoff and a released volume fails closed immediately.
                let _volume_lease = volume.try_acquire_handle_lease().ok_or_else(|| {
                    ApiError::storage_unavailable(
                        "recording volume is unavailable or released for safe swap",
                    )
                })?;
                let bundle_meta = fs::symlink_metadata(&staged_bundle);
                let use_online_ota = match &bundle_meta {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(ApiError::unprocessable(
                                "invalid_firmware_bundle",
                                "staged firmware bundle path must be a non-symlink directory",
                            )
                            .with_error_code_header());
                        }
                        false
                    }
                    Err(_) => {
                        if volume.is_volume_released() || !volume.is_mounted_and_writable() {
                            return Err(ApiError::storage_unavailable(
                                "recording volume is unavailable or released for safe swap",
                            ));
                        }
                        ota_enabled
                    }
                };
                let out = if use_online_ota {
                    rpc.ota_update_idempotent(
                        &commit_for_task,
                        true,
                        Some(&principal_for_rpc),
                        Some(&idem_for_rpc),
                        Some(&req_hash),
                    )
                    .map_err(map_deploy_error)?
                } else {
                    match rpc.install_idempotent(
                        &staged_bundle,
                        &commit_for_task,
                        true,
                        Some(&principal_for_rpc),
                        Some(&idem_for_rpc),
                        Some(&req_hash),
                    ) {
                        Ok(out) => out,
                        Err(DeployError::InvalidBundle { .. }) if bundle_meta.is_err() => {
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

        let mut guard = self
            .firmware
            .lock()
            .map_err(|_| ApiError::internal("firmware_poisoned", "firmware state poisoned"))?;
        guard.checked_instant = None;
        guard.task = Some(task.clone());
        if let Ok(mut rel_cache) = self.cached_release_status.lock() {
            *rel_cache = None;
        }
        Ok(CommandOutcome::accepted(task, rpc_replayed))
    }

    async fn firmware_rollback(&self, cmd: IdempotentCommand) -> ApiResult<CommandOutcome> {
        if self
            .coordinator
            .phase()
            .map_err(map_storage_error)?
            .is_busy()
        {
            return Err(ApiError::conflict(
                "capture_active",
                "firmware rollback is prohibited while capture is active",
            )
            .with_error_code_header());
        }
        let commit = cmd
            .body
            .get("commit")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::bad_request("missing commit"))?
            .to_owned();
        validate_commit_sha(&commit).map_err(map_deploy_error)?;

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
        let req_hash = hex_encode(Sha256::digest(&cmd.canonical_body).as_slice());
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
                        Some(&req_hash),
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

        let mut guard = self
            .firmware
            .lock()
            .map_err(|_| ApiError::internal("firmware_poisoned", "firmware state poisoned"))?;
        guard.checked_instant = None;
        guard.task = Some(task.clone());
        if let Ok(mut rel_cache) = self.cached_release_status.lock() {
            *rel_cache = None;
        }
        Ok(CommandOutcome::accepted(task, rpc_replayed))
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
}
