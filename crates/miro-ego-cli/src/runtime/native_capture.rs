//! Real on-device hardware capture backend (`NativeCaptureBackend`) and shared
//! `network-operation.lock` wrapper (`NetworkLockCaptureBackend`).

use super::error_map::map_camera_focus_error;
use super::rfc3339_now_utc;
use bytes::Bytes;
use miro_ego_api::MjpegPreviewHub;
use miro_ego_capture::audio::{self, SyncedAudioCapture};
use miro_ego_capture::hardware::imu::{
    Collector as ImuCollector, ImuObservation, invalidate_xu_cache as invalidate_imu_xu_cache,
};
use miro_ego_capture::hardware::imu_preview::{self, Preview as ImuPreview};
use miro_ego_capture::hardware::native_camera::{Stream as NativeCameraStream, StreamConfig};
use miro_ego_capture::hardware::preview::LatestBuffer;
use miro_ego_capture::session::active_take::ActiveTakeWriter;
use miro_ego_capture::session::capture_runtime::{
    FailureSink, RecordingTarget, Runtime, SyncedCaptureConfig, SyncedImuQueue,
};
use miro_ego_capture::session::recording::RecordingSegmentPlanner;
use miro_ego_capture::session::shm_ring::ShmRingConfig;
use miro_ego_capture::session::stereo_encoder::{
    EncoderAbortHandle, EncoderConfig, EncoderProcess, EncoderTransport, PersistentSessionConfig,
    WarmEncoderConfig, WarmEncoderManager, min_shm_slot_capacity,
};
use miro_ego_core::CoreError;
use miro_ego_core::config::{
    DeviceConfig, RECORDING_FORMAT_FILENAME, RecordingEncoding, load_recording_format_or_default,
};
use miro_ego_core::locks::{FlockGuard, LockMode, acquire_network_operation_lock};
use miro_ego_core::sys::clock::monotonic_ns;
use miro_ego_hw::thermal::read_soc_temperature_c_cached;
use miro_ego_network::{ControllerStatus, NetworkRpcClient, ObservedDefaultRoute};
use miro_ego_storage::coordinator::{CAMERA_FOCUS_SCHEMA, DropEventRecord, SyncedFmp4Artifacts};
use miro_ego_storage::{
    ActiveCaptureHandle, BackendStartRequest, CameraFocusSetRequest, CameraFocusStatus,
    CaptureBackend, CaptureMode, CaptureProgressSnapshot, CapturedArtifact, CapturedAudioOutcome,
    CapturedSessionArtifacts, RuntimeObservation, StopReason, StorageError, StorageResult,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub(super) struct CaptureFailureLog {
    last_error: Mutex<Option<(String, String)>>,
}

impl CaptureFailureLog {
    pub(super) fn new() -> Self {
        Self {
            last_error: Mutex::new(None),
        }
    }

    pub(super) fn take(&self) -> Option<(String, String)> {
        self.last_error.lock().ok().and_then(|mut g| g.take())
    }

    pub(super) fn has_error(&self) -> bool {
        self.last_error.lock().is_ok_and(|g| g.is_some())
    }
}

impl FailureSink for CaptureFailureLog {
    fn on_failure(&self, code: &str, message: &str) {
        if let Ok(mut guard) = self.last_error.lock() {
            if guard.is_none() {
                *guard = Some((code.to_owned(), message.to_owned()));
            }
        }
    }
}

fn imu_observation_to_openapi(obs: &ImuObservation, session_id: Option<&str>) -> Value {
    let sample = &obs.samples[1];
    let quality = match sample.sync_quality {
        "good" => "good",
        "degraded" => "degraded",
        _ => "insufficient",
    };
    json!({
        "session_id": session_id,
        "clock": {
            "time_base": "host_monotonic",
            "timestamp_ns": sample.host_monotonic_ns,
        },
        "raw": {
            "units": "raw_int16",
            "accelerometer": {
                "x": sample.accelerometer.x,
                "y": sample.accelerometer.y,
                "z": sample.accelerometer.z,
            },
            "gyroscope": {
                "x": sample.gyroscope.x,
                "y": sample.gyroscope.y,
                "z": sample.gyroscope.z,
            },
        },
        "sync": {
            "quality": quality,
        },
    })
}

fn start_idle_imu_preview_worker(
    imu_preview: &ImuPreview,
    imu_device: Option<&Path>,
    imu_xu_unavailable: &AtomicBool,
) {
    if imu_xu_unavailable.load(Ordering::Acquire) {
        return;
    }
    let Some(dev_str) = imu_device.and_then(Path::to_str) else {
        return;
    };
    imu_preview.start(imu_preview::Config {
        device: dev_str.to_owned(),
        unit: None,
        selector: 1,
        stale_poll_interval: Duration::from_millis(1),
        timeout: Duration::from_millis(50),
    });
}

fn derive_connection_method_from_observed(st: &ControllerStatus) -> &'static str {
    let is_up = |state: &str| matches!(state, "connected" | "active" | "degraded");
    if matches!(st.observed.default_route, ObservedDefaultRoute::Wired)
        && is_up(&st.observed.wired.state)
    {
        "ethernet_lan"
    } else if is_up(&st.observed.wifi_client.state) {
        "wifi_client"
    } else if is_up(&st.observed.ap.state) {
        "wifi_ap"
    } else if is_up(&st.observed.wired.state) {
        "ethernet_direct"
    } else {
        "offline"
    }
}

fn project_network_observation(st: Option<&ControllerStatus>) -> (String, Value) {
    match st {
        Some(st) => {
            let method = derive_connection_method_from_observed(st).to_owned();
            let mut ap_json = serde_json::to_value(&st.observed.ap).unwrap_or_else(|_| {
                json!({
                    "state": "unavailable",
                    "interface": Value::Null,
                    "addresses": [],
                    "peer_or_ssid": Value::Null,
                })
            });
            if ap_json.get("peer_or_ssid").is_some_and(Value::is_null) {
                if let Some(ref ssid) = st.rescue_ssid {
                    if let Some(obj) = ap_json.as_object_mut() {
                        obj.insert("peer_or_ssid".to_owned(), Value::String(ssid.clone()));
                    }
                }
            }
            let net = json!({
                "ap": ap_json,
                "wifi_client": st.observed.wifi_client,
                "wired": st.observed.wired,
                "default_route": st.observed.default_route,
            });
            (method, net)
        }
        None => (
            "offline".to_owned(),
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
            }),
        ),
    }
}

/// Wrapper around any [`CaptureBackend`] that holds a shared `flock` (`LOCK_SH`) on
/// `<run_dir>/network-operation.lock` for the entire lifetime of an active capture handle,
/// preventing `AuthoritativeNetworkController` and `miro-ego-wifi-watchdog` (`LOCK_EX | LOCK_NB`)
/// from disrupting active Wi-Fi/Ethernet links mid-recording.
pub struct NetworkLockCaptureBackend {
    inner: Arc<dyn CaptureBackend>,
    run_dir: PathBuf,
}

impl NetworkLockCaptureBackend {
    pub fn new(inner: Arc<dyn CaptureBackend>, run_dir: PathBuf) -> Self {
        Self { inner, run_dir }
    }
}

struct NetworkLockedActiveHandle {
    inner: Option<Box<dyn ActiveCaptureHandle>>,
    _network_lock: Option<FlockGuard>,
}

impl ActiveCaptureHandle for NetworkLockedActiveHandle {
    fn progress(&self) -> CaptureProgressSnapshot {
        match &self.inner {
            Some(h) => h.progress(),
            None => CaptureProgressSnapshot {
                elapsed_seconds: 0.0,
                captured_frames: 0,
                bytes_written: 0,
            },
        }
    }

    fn take_failure(&self) -> Option<(String, String)> {
        self.inner.as_ref().and_then(|h| h.take_failure())
    }

    fn pause(&self) -> StorageResult<()> {
        match &self.inner {
            Some(h) => h.pause(),
            None => Err(StorageError::service_unavailable(
                "capture_handle_missing",
                "active capture handle already consumed",
            )),
        }
    }

    fn resume(&self) -> StorageResult<()> {
        match &self.inner {
            Some(h) => h.resume(),
            None => Err(StorageError::service_unavailable(
                "capture_handle_missing",
                "active capture handle already consumed",
            )),
        }
    }

    fn finish(mut self: Box<Self>, reason: StopReason) -> StorageResult<CapturedSessionArtifacts> {
        let res = match self.inner.take() {
            Some(h) => h.finish(reason),
            None => Err(StorageError::service_unavailable(
                "capture_handle_missing",
                "active capture handle already consumed",
            )),
        };
        let _ = self._network_lock.take();
        res
    }

    fn abort(mut self: Box<Self>) {
        if let Some(h) = self.inner.take() {
            h.abort();
        }
        let _ = self._network_lock.take();
    }
}

impl Drop for NetworkLockedActiveHandle {
    fn drop(&mut self) {
        if let Some(h) = self.inner.take() {
            h.abort();
        }
        let _ = self._network_lock.take();
    }
}

impl CaptureBackend for NetworkLockCaptureBackend {
    fn is_camera_connected(&self) -> bool {
        self.inner.is_camera_connected()
    }

    fn camera_focus(&self) -> StorageResult<Option<CameraFocusStatus>> {
        self.inner.camera_focus()
    }

    fn set_camera_focus(&self, req: &CameraFocusSetRequest) -> StorageResult<CameraFocusStatus> {
        self.inner.set_camera_focus(req)
    }

    fn begin_capture(
        &self,
        req: &BackendStartRequest,
    ) -> StorageResult<Box<dyn ActiveCaptureHandle>> {
        let deadline = Instant::now() + Duration::from_millis(250);
        let lock_guard = loop {
            match acquire_network_operation_lock(&self.run_dir, LockMode::Shared, true) {
                Ok(guard) => break guard,
                Err(CoreError::LockBusy { message }) => {
                    if Instant::now() >= deadline {
                        return Err(StorageError::service_unavailable(
                            "network_busy",
                            format!(
                                "network operation lock is busy; cannot start capture: {message}"
                            ),
                        ));
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    return Err(StorageError::service_unavailable(
                        "network_operation_lock_failed",
                        format!("failed to acquire shared network-operation.lock: {err}"),
                    ));
                }
            }
        };
        let handle = self.inner.begin_capture(req)?;
        Ok(Box::new(NetworkLockedActiveHandle {
            inner: Some(handle),
            _network_lock: Some(lock_guard),
        }))
    }

    fn runtime_observation(&self) -> RuntimeObservation {
        self.inner.runtime_observation()
    }
}

type ActiveImuSlot = Arc<Mutex<Option<(String, Arc<ImuCollector>)>>>;

/// Zero-copy owner wrapper allowing `Bytes::from_owner` to hand an `Arc<[u8]>` MJPEG frame
/// directly to `MjpegPreviewHub` without copying ~300 KiB per frame at 30 fps.
#[repr(transparent)]
struct SharedJpegOwner(Arc<[u8]>);

impl AsRef<[u8]> for SharedJpegOwner {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

fn shared_jpeg_to_bytes(jpeg: Arc<[u8]>) -> Bytes {
    Bytes::from_owner(SharedJpegOwner(jpeg))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CachedCameraFocus {
    Unknown,
    Unsupported,
    Supported(CameraFocusStatus),
}

struct FocusCache {
    state: Mutex<CachedCameraFocus>,
    generation: AtomicU64,
}

impl FocusCache {
    fn new() -> Self {
        Self {
            state: Mutex::new(CachedCameraFocus::Unknown),
            generation: AtomicU64::new(0),
        }
    }

    fn invalidate(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.state.lock() {
            *guard = CachedCameraFocus::Unknown;
        }
    }

    fn get_cached(&self) -> Option<Option<CameraFocusStatus>> {
        let guard = self.state.lock().ok()?;
        match &*guard {
            CachedCameraFocus::Unknown => None,
            CachedCameraFocus::Unsupported => Some(None),
            CachedCameraFocus::Supported(status) => Some(Some(status.clone())),
        }
    }

    fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn store_if_generation(&self, expected_gen: u64, status: Option<CameraFocusStatus>) {
        if let Ok(mut guard) = self.state.lock() {
            if self.generation.load(Ordering::Acquire) == expected_gen {
                *guard = match status {
                    Some(s) => CachedCameraFocus::Supported(s),
                    None => CachedCameraFocus::Unsupported,
                };
            }
        }
    }

    fn update_supported(&self, status: CameraFocusStatus) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.state.lock() {
            *guard = CachedCameraFocus::Supported(status);
        }
    }
}

/// Real on-device hardware capture backend wiring `miro-ego-capture` (`NativeCameraStream`,
/// `Runtime`, persistent `WarmEncoderManager` / `EncoderProcess` over `MEGO_SHM` v1, optional IMU
/// & ALSA audio) to `miro-ego-storage::CaptureCoordinator`.
pub struct NativeCaptureBackend {
    config: DeviceConfig,
    encoder_bin: PathBuf,
    warm_encoder: Option<WarmEncoderManager>,
    imu_device: Option<PathBuf>,
    imu_preview: Arc<ImuPreview>,
    imu_xu_unavailable: Arc<AtomicBool>,
    focus_cache: FocusCache,
    active_imu: ActiveImuSlot,
    /// Shared immutable projection updated by background pollers; stored behind `Arc` so status
    /// polls release the mutex immediately without deep-cloning under the lock (`API-10`).
    cached_network: Mutex<Arc<(String, Value)>>,
    connect_lock: Mutex<()>,
    stream: Mutex<Option<Arc<NativeCameraStream>>>,
    runtime: Mutex<Option<Arc<Runtime>>>,
    preview_buf: Arc<LatestBuffer>,
    recording_demand: Arc<AtomicBool>,
    mjpeg_hub: Arc<MjpegPreviewHub>,
}

impl NativeCaptureBackend {
    pub fn open(
        config: DeviceConfig,
        encoder_bin: PathBuf,
        imu_device: Option<PathBuf>,
        mjpeg_hub: Arc<MjpegPreviewHub>,
    ) -> StorageResult<Self> {
        Self::open_with_network(config, encoder_bin, imu_device, mjpeg_hub, None)
    }

    pub fn open_with_network(
        config: DeviceConfig,
        encoder_bin: PathBuf,
        imu_device: Option<PathBuf>,
        mjpeg_hub: Arc<MjpegPreviewHub>,
        network_client: Option<NetworkRpcClient>,
    ) -> StorageResult<Self> {
        let preview_fps = config.camera.fps.clamp(1, 30);
        let preview_buf = Arc::new(LatestBuffer::new(preview_fps).map_err(|err| {
            StorageError::service_unavailable("preview_init_failed", err.message)
        })?);
        let preview_hub = Arc::clone(&mjpeg_hub);
        preview_buf.set_on_publish(Some(Arc::new(move |jpeg: &Arc<[u8]>| {
            let _ = preview_hub.publish(shared_jpeg_to_bytes(Arc::clone(jpeg)));
        })));
        let recording_demand = Arc::new(AtomicBool::new(false));
        let initial_net = project_network_observation(
            network_client
                .as_ref()
                .and_then(|client| client.status().ok())
                .as_ref(),
        );
        let effective_fps = (f64::from(config.camera.fps)
            / f64::from(config.camera.frame_decimation.max(1)))
        .max(1.0)
        .round() as u64;
        let mut warm_encoding = config.recording.clone();
        let default_format = config.recording.format_settings();
        let persisted_format = load_recording_format_or_default(
            &config.state_root.join(RECORDING_FORMAT_FILENAME),
            default_format,
        )
        .unwrap_or(default_format);
        warm_encoding.video_layout = persisted_format.video_layout;
        warm_encoding.imu_sidecar = persisted_format.imu_sidecar;
        let warm_encoder = WarmEncoderConfig::from_recording_encoding(
            encoder_bin.clone(),
            u64::from(config.camera.width),
            u64::from(config.camera.height),
            effective_fps,
            &warm_encoding,
        )
        .ok()
        .and_then(|mut warm_cfg| {
            warm_cfg.shm_config.slot_capacity =
                warm_cfg.shm_config.slot_capacity.max(4 * 1024 * 1024);
            WarmEncoderManager::new(warm_cfg).ok()
        });
        if let Some(ref manager) = warm_encoder {
            // Non-blocking background prewarm of persistent encoder + Hobot codecs; holds zero
            // `/data` file descriptors while idle (SafeSwap invariant).
            let _ = manager.spawn_prewarm();
        }
        let backend = Self {
            config,
            encoder_bin,
            warm_encoder,
            imu_device,
            imu_preview: Arc::new(ImuPreview::default()),
            imu_xu_unavailable: Arc::new(AtomicBool::new(false)),
            focus_cache: FocusCache::new(),
            active_imu: Arc::new(Mutex::new(None)),
            cached_network: Mutex::new(Arc::new(initial_net)),
            connect_lock: Mutex::new(()),
            stream: Mutex::new(None),
            runtime: Mutex::new(None),
            preview_buf,
            recording_demand,
            mjpeg_hub,
        };
        // Best-effort camera open at startup so daemon still boots even if camera is unplugged.
        let _ = backend.try_connect_camera();
        Ok(backend)
    }

    /// Update the non-blocking in-memory network observation projection from background pollers
    /// so `runtime_observation()` never blocks capture start/pause/resume/stop on `nmcli` RPCs.
    pub fn refresh_cached_network_status(&self, status: Option<&ControllerStatus>) {
        let projected = project_network_observation(status);
        if let Ok(mut guard) = self.cached_network.lock()
            && **guard != projected
        {
            *guard = Arc::new(projected);
        }
    }

    /// Snapshot the shared `Arc<(String, Value)>` network observation without deep cloning (`API-10`).
    pub fn cached_network_observation(&self) -> Arc<(String, Value)> {
        self.cached_network
            .lock()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|_| Arc::new(project_network_observation(None)))
    }

    /// Attempt to open (or recover an exited preview worker on) the V4L2 camera stream.
    /// Invoked at daemon startup, from the 1 Hz background supervisor while `Idle`, and on `begin_capture`.
    pub fn try_connect_camera(&self) -> StorageResult<()> {
        let _connect_guard = self.connect_lock.lock().map_err(|_| {
            StorageError::service_unavailable("camera_poisoned", "camera connect mutex poisoned")
        })?;

        let (has_stream, existing_rt) = {
            let stream_guard = self.stream.lock().map_err(|_| {
                StorageError::service_unavailable("camera_poisoned", "camera mutex poisoned")
            })?;
            let rt = self.runtime.lock().ok().and_then(|g| g.clone());
            (stream_guard.is_some(), rt)
        };

        if has_stream {
            if let Some(rt) = existing_rt {
                if rt.snapshot().is_ok_and(|snap| snap.running) {
                    return Ok(());
                }
                if rt.start_preview().is_ok() {
                    self.focus_cache.invalidate();
                    if self.active_imu.lock().ok().is_some_and(|g| g.is_none()) {
                        start_idle_imu_preview_worker(
                            &self.imu_preview,
                            self.imu_device.as_deref(),
                            &self.imu_xu_unavailable,
                        );
                    }
                    return Ok(());
                }
                let _ = rt.close(Duration::from_millis(500));
            }
            if let Ok(mut rt_guard) = self.runtime.lock() {
                *rt_guard = None;
            }
            let old_stream = self.stream.lock().ok().and_then(|mut g| g.take());
            if let Some(old) = old_stream {
                let _ = old.close();
            }
            self.mjpeg_hub.clear();
            self.focus_cache.invalidate();
            self.imu_preview.stop();
            invalidate_imu_xu_cache(self.imu_device.as_deref().and_then(Path::to_str));
        }

        let device_str = self.config.camera.device.to_string_lossy().into_owned();
        let stream = NativeCameraStream::open_with_exposure(
            StreamConfig {
                device: &device_str,
                width: self.config.camera.width,
                height: self.config.camera.height,
                fps: self.config.camera.fps,
                encoding: "mjpeg",
                buffer_count: 6,
                queue_capacity: 16,
                split_eyes: false,
            },
            self.config.camera.exposure_time_absolute.clone(),
        )
        .map_err(|err| StorageError::camera_not_connected(err.message))?;
        let stream = Arc::new(stream);
        let demand_flag = Arc::clone(&self.recording_demand);
        let demand_hub = Arc::clone(&self.mjpeg_hub);
        stream.set_full_rate_predicate(Some(Arc::new(move || {
            demand_flag.load(Ordering::Acquire) || demand_hub.needs_full_rate()
        })));
        let runtime = Arc::new(
            Runtime::new(
                Arc::clone(&stream),
                Arc::clone(&self.preview_buf),
                u64::from(self.config.camera.frame_decimation),
                Duration::from_millis(1000),
                None,
            )
            .map_err(|err| {
                StorageError::service_unavailable("capture_runtime_failed", err.message)
            })?,
        );
        runtime
            .start_preview()
            .map_err(|err| StorageError::camera_not_connected(err.message))?;

        self.focus_cache.invalidate();
        self.imu_xu_unavailable.store(false, Ordering::Release);
        invalidate_imu_xu_cache(self.imu_device.as_deref().and_then(Path::to_str));
        {
            let mut stream_guard = self.stream.lock().map_err(|_| {
                StorageError::service_unavailable("camera_poisoned", "camera mutex poisoned")
            })?;
            *stream_guard = Some(stream);
        }
        if let Ok(mut rt_guard) = self.runtime.lock() {
            *rt_guard = Some(runtime);
        }
        if self.active_imu.lock().ok().is_some_and(|g| g.is_none()) {
            start_idle_imu_preview_worker(
                &self.imu_preview,
                self.imu_device.as_deref(),
                &self.imu_xu_unavailable,
            );
        }
        Ok(())
    }

    pub(super) fn is_preview_worker_running(&self) -> bool {
        let has_stream = self.stream.lock().ok().is_some_and(|g| g.is_some());
        if !has_stream {
            self.mjpeg_hub.clear();
            return false;
        }
        let running = self
            .runtime
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .is_some_and(|rt| rt.snapshot().is_ok_and(|snap| snap.running));
        if !running {
            // API-08: Camera preview worker exited / camera disconnected -> clear MJPEG hub so
            // connected viewers close promptly and release `preview_semaphore` slots.
            self.mjpeg_hub.clear();
        }
        running
    }

    /// Acquire an encoder process for a single capture session: uses the persistent
    /// [`WarmEncoderManager`] by default whenever supported, automatically falling back to
    /// one-shot `spawn_async()` / `wait_ready()` if the encoder binary rejects `--persistent`.
    #[allow(clippy::too_many_arguments)]
    fn acquire_encoder_for_session(
        &self,
        staging_dir: &Path,
        effective_fps: u64,
        fragment_frames: u64,
        timescale: u32,
        audio_tracks: u8,
        encoding: &RecordingEncoding,
        shm_cfg: ShmRingConfig,
    ) -> StorageResult<Arc<Mutex<EncoderProcess>>> {
        if let Some(ref manager) = self.warm_encoder {
            if !manager.is_persistent_unsupported() {
                // Coordinator-managed seals immediately publish staging via `manifest_builder` +
                // `publish_staging_directory()` (which performs `syncfs(/data)` on exFAT), so the
                // encoder only needs `fdatasync(session.mp4)` and can skip redundant `syncfs`.
                let session_cfg = PersistentSessionConfig::from_recording_encoding(
                    staging_dir.to_path_buf(),
                    "session.mp4",
                    u64::from(self.config.camera.width),
                    u64::from(self.config.camera.height),
                    effective_fps,
                    fragment_frames,
                    timescale,
                    audio_tracks,
                    encoding,
                )
                .with_sync_dir(false);
                match manager.acquire_session(&session_cfg) {
                    Ok(encoder) => return Ok(encoder),
                    Err(err) if err.is_persistent_unsupported() => {
                        eprintln!(
                            "miro-ego: encoder binary {} does not support --persistent ({}); falling back to one-shot mode",
                            self.encoder_bin.display(),
                            err.message
                        );
                    }
                    Err(err) => {
                        if matches!(
                            err.code.as_str(),
                            "invalid_argument" | "invalid_configuration"
                        ) {
                            return Err(StorageError::invalid_input(
                                "encoder_config_invalid",
                                err.message,
                            ));
                        }
                        return Err(StorageError::service_unavailable(
                            "encoder_start_failed",
                            err.message,
                        ));
                    }
                }
            }
        }

        // Only pass `--video-layout`, `--imu-sidecar`, and `--no-dir-sync` in one-shot mode when
        // the binary was not downgraded due to lacking `--persistent` (legacy encoder binaries
        // lack these flags).
        let legacy_encoder = self
            .warm_encoder
            .as_ref()
            .is_some_and(WarmEncoderManager::is_persistent_unsupported);
        let one_shot_bitrate = if legacy_encoder {
            u64::from(encoding.bitrate_kbps)
        } else {
            u64::from(encoding.effective_encoder_bitrate_kbps())
        };
        let mut encoder = EncoderProcess::with_transport(
            EncoderConfig {
                out_dir: staging_dir,
                executable: &self.encoder_bin,
                width: u64::from(self.config.camera.width),
                height: u64::from(self.config.camera.height),
                fps: effective_fps,
                bitrate_kbps: one_shot_bitrate,
                segment_frames: fragment_frames,
                path_prefix: "",
            },
            EncoderTransport::ShmRing(shm_cfg),
        )
        .map_err(|err| StorageError::service_unavailable("encoder_init_failed", err.message))?;

        let raw_args = encoding.encoder_arguments();
        let filtered_args: Vec<String> = if legacy_encoder {
            let mut out = Vec::with_capacity(raw_args.len());
            let mut iter = raw_args.into_iter();
            while let Some(arg) = iter.next() {
                if arg == "--video-layout" {
                    let _ = iter.next();
                    continue;
                }
                if arg == "--bitrate-kbps" {
                    let _ = iter.next();
                    out.push(arg);
                    out.push(encoding.bitrate_kbps.to_string());
                    continue;
                }
                out.push(arg);
            }
            out
        } else {
            raw_args
        };
        if let Err(err) = encoder.configure(&filtered_args) {
            encoder.abort();
            return Err(StorageError::invalid_input(
                "encoder_config_invalid",
                err.message,
            ));
        }
        if let Err(err) =
            encoder.set_fmp4_options("session.mp4", fragment_frames, timescale, audio_tracks)
        {
            encoder.abort();
            return Err(StorageError::invalid_input(
                "encoder_config_invalid",
                err.message,
            ));
        }
        if !legacy_encoder {
            if let Err(err) = encoder.set_imu_sidecar(encoding.imu_sidecar.sidecar_filename()) {
                encoder.abort();
                return Err(StorageError::invalid_input(
                    "encoder_config_invalid",
                    err.message,
                ));
            }
            if let Err(err) = encoder.set_sync_dir(false) {
                encoder.abort();
                return Err(StorageError::invalid_input(
                    "encoder_config_invalid",
                    err.message,
                ));
            }
        }
        if let Err(err) = encoder.spawn_async().and_then(|()| encoder.wait_ready()) {
            encoder.abort();
            return Err(StorageError::service_unavailable(
                "encoder_start_failed",
                err.message,
            ));
        }
        Ok(Arc::new(Mutex::new(encoder)))
    }

    pub fn shutdown(&self) {
        self.focus_cache.invalidate();
        self.imu_preview.stop();
        invalidate_imu_xu_cache(self.imu_device.as_deref().and_then(Path::to_str));
        if let Ok(mut guard) = self.active_imu.lock() {
            *guard = None;
        }
        self.recording_demand.store(false, Ordering::Release);
        self.preview_buf.set_on_publish(None);
        self.mjpeg_hub.clear();
        if let Ok(mut guard) = self.runtime.lock() {
            if let Some(rt) = guard.take() {
                let _ = rt.close(Duration::from_secs(3));
            }
        }
        if let Ok(mut guard) = self.stream.lock() {
            if let Some(stream) = guard.take() {
                let _ = stream.close();
            }
        }
        if let Some(ref manager) = self.warm_encoder {
            manager.shutdown();
        }
    }
}

impl Drop for NativeCaptureBackend {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct NativeActiveHandle {
    runtime: Arc<Runtime>,
    active_take: Arc<Mutex<ActiveTakeWriter>>,
    encoder: Arc<Mutex<EncoderProcess>>,
    encoder_abort: EncoderAbortHandle,
    failure_log: Arc<CaptureFailureLog>,
    synced_audio: Option<Arc<SyncedAudioCapture>>,
    imu_queue: Arc<SyncedImuQueue>,
    frames_written: Arc<AtomicU64>,
    bytes_written: Arc<AtomicU64>,
    audio_requested_mode: String,
    audio_not_recorded_reason: String,
    audio_sample_rate_hz: u32,
    audio_channels: u16,
    imu_preview: Arc<ImuPreview>,
    imu_device: Option<PathBuf>,
    imu_xu_unavailable: Arc<AtomicBool>,
    active_imu: ActiveImuSlot,
    recording_demand: Arc<AtomicBool>,
    started_monotonic_ns: u64,
    effective_fps: f64,
    completed: bool,
}

impl NativeActiveHandle {
    fn release_active_imu_and_resume_preview(&self) {
        if let Ok(mut guard) = self.active_imu.lock() {
            *guard = None;
        }
        start_idle_imu_preview_worker(
            &self.imu_preview,
            self.imu_device.as_deref(),
            &self.imu_xu_unavailable,
        );
    }

    fn abort_resources(&mut self) {
        if self.completed {
            return;
        }
        self.completed = true;
        self.recording_demand.store(false, Ordering::Release);
        if let Some(ref audio) = self.synced_audio {
            audio.request_stop();
        }
        self.encoder_abort.abort();
        let stop_ok = self.runtime.stop_recording(Duration::from_secs(2)).is_ok();
        if let Some(audio) = self.synced_audio.take() {
            let _ = audio.stop();
        }
        if let Ok(mut enc) = self.encoder.lock() {
            enc.abort();
        }
        if stop_ok {
            self.release_active_imu_and_resume_preview();
        }
    }

    fn finish_with_stop_timeout(
        &mut self,
        _reason: StopReason,
        stop_timeout: Duration,
    ) -> StorageResult<CapturedSessionArtifacts> {
        // Guarantee at least one recorded frame on immediate `Start -> Stop` or `Start -> 0-frame
        // Pause -> Stop` (matching `ShmActiveHandle`'s `min_frames = 1` contract) so the stereo
        // encoder always opens and seals a valid `session.mp4`.
        // When `frames_written > 0`, preserve `paused` across `stop_recording()` so paused camera
        // frames are never leaked into the tail of `session.mp4`.
        if self.frames_written.load(Ordering::Acquire) == 0 && !self.failure_log.has_error() {
            let _ = self.runtime.set_recording_paused(false);
            let min_frame_deadline = Instant::now() + Duration::from_millis(350);
            while self.frames_written.load(Ordering::Acquire) == 0
                && !self.failure_log.has_error()
                && Instant::now() < min_frame_deadline
            {
                thread::sleep(Duration::from_millis(2));
            }
        }
        // Stop video runtime FIRST so the 1-frame lookahead tail receives its live audio PCM slice
        // before SyncedAudioCapture shuts down.
        let stop_res = self.runtime.stop_recording(stop_timeout);
        self.recording_demand.store(false, Ordering::Release);
        let stopped_monotonic_ns = monotonic_ns().unwrap_or(self.started_monotonic_ns);

        if let Some((code, msg)) = self.failure_log.take() {
            if let Some(ref audio) = self.synced_audio {
                audio.request_stop();
            }
            self.encoder_abort.abort();
            let stop_ok = if stop_res.is_err() {
                self.runtime.stop_recording(Duration::from_secs(2)).is_ok()
            } else {
                true
            };
            if let Some(audio) = self.synced_audio.take() {
                let _ = audio.stop();
            }
            if let Ok(mut enc) = self.encoder.lock() {
                enc.abort();
            }
            self.completed = true;
            if stop_ok {
                self.release_active_imu_and_resume_preview();
            }
            return Err(StorageError::service_unavailable(
                "capture_failed",
                format!("{code}: {msg}"),
            ));
        }

        if let Err(stop_err) = stop_res {
            // Never call `signal_eof()` while `capture-record` may still be writing SHM frames:
            // lock-free abort wakes any blocked SHM push, retry stop to reap the worker, stop
            // audio cleanly, abort the encoder, and return the stop error.
            if let Some(ref audio) = self.synced_audio {
                audio.request_stop();
            }
            self.encoder_abort.abort();
            let stop_ok = self.runtime.stop_recording(Duration::from_secs(2)).is_ok();
            if let Some(audio) = self.synced_audio.take() {
                let _ = audio.stop();
            }
            if let Ok(mut enc) = self.encoder.lock() {
                enc.abort();
            }
            self.completed = true;
            if stop_ok {
                self.release_active_imu_and_resume_preview();
            }
            return Err(StorageError::service_unavailable(
                "capture_stop_failed",
                format!("{}: {}", stop_err.code, stop_err.message),
            ));
        }

        // Signal encoder EOF IMMEDIATELY before ALSA teardown and IMU preview resumption so C
        // codec drain + tail/mfra fdatasync overlap with audio/IMU cleanup.
        let eof_signal_res = self
            .encoder
            .lock()
            .map_err(|_| {
                StorageError::service_unavailable("encoder_poisoned", "encoder mutex poisoned")
            })
            .and_then(|mut enc| {
                enc.signal_eof().map_err(|err| {
                    StorageError::service_unavailable(
                        "encoder_finish_failed",
                        format!("{}: {}", err.code, err.message),
                    )
                })
            });

        // Overlap ALSA teardown and idle IMU preview resumption (USB EP0 is already fenced by
        // `runtime.stop_recording()`) with C encoder drain/sealing.
        let audio_stop_result = self.synced_audio.take().map(|audio| audio.stop());
        self.release_active_imu_and_resume_preview();
        eof_signal_res?;

        let media_outcome_res = {
            let mut enc = self.encoder.lock().map_err(|_| {
                StorageError::service_unavailable("encoder_poisoned", "encoder mutex poisoned")
            })?;
            enc.finish_media(Duration::from_secs(60)).map_err(|err| {
                StorageError::service_unavailable(
                    "encoder_finish_failed",
                    format!("{}: {}", err.code, err.message),
                )
            })
        };
        // All active hardware/encoder resources are now cleanly settled (whether finish_media
        // succeeded or failed/shutdown_hard'd); mark completed so Drop never signals abort onto
        // an idle persistent warm worker.
        self.completed = true;
        let media_outcome = media_outcome_res?;
        let mut sealed = media_outcome.sealed.ok_or_else(|| {
            StorageError::integrity(
                "encoder_sealed_missing",
                "stereo encoder completed without emitting sealed session.mp4 event",
            )
        })?;
        sealed.timescale = self.audio_sample_rate_hz;
        self.bytes_written.store(sealed.bytes, Ordering::Release);

        let duration_seconds = if sealed.duration_ticks > 0 && sealed.timescale > 0 {
            (sealed.duration_ticks as f64) / f64::from(sealed.timescale)
        } else {
            (stopped_monotonic_ns.saturating_sub(self.started_monotonic_ns) as f64
                / 1_000_000_000.0)
                .max(0.001)
        };

        let take_summary = {
            let mut take = self.active_take.lock().map_err(|_| {
                StorageError::service_unavailable("take_poisoned", "active take mutex poisoned")
            })?;
            take.finish().map_err(|err| {
                StorageError::integrity(
                    "active_take_finish_failed",
                    format!("{}: {}", err.code, err.message),
                )
            })?
        };

        let (audio, audio_capture_clock) = match audio_stop_result {
            Some(Ok(res)) if sealed.audio_samples > 0 => {
                let clock_json = json!({
                    "schema": "miro-ego.audio-clock.v1",
                    "clock": "host_monotonic_raw",
                    "timestamp_source": "alsa_htimestamp_dma_raw",
                    "continuity": "verified",
                    "device": res.device,
                    "period_frames": res.period_frames,
                    "buffer_frames": res.buffer_frames,
                    "thread_started_monotonic_ns": res.started_monotonic_ns,
                    "thread_stopped_monotonic_ns": res.stopped_monotonic_ns,
                    "max_residual_ns": res.max_residual_ns,
                    "effective_rate_hz": res.effective_rate_hz,
                });
                (
                    CapturedAudioOutcome::RecordedWithClock {
                        requested_mode: self.audio_requested_mode.clone(),
                        sample_rate: res.sample_rate_hz,
                        channels: res.channels,
                        sample_count: sealed.audio_samples,
                        start_time_seconds: 0.0,
                        end_time_seconds: duration_seconds,
                        segments: Vec::new(),
                        capture_clock: Some(clock_json.clone()),
                    },
                    Some(clock_json),
                )
            }
            Some(Ok(_)) | Some(Err(_)) => (
                CapturedAudioOutcome::NotRecorded {
                    requested_mode: self.audio_requested_mode.clone(),
                    reason: "recording_interrupted".to_owned(),
                },
                None,
            ),
            None => (
                CapturedAudioOutcome::NotRecorded {
                    requested_mode: self.audio_requested_mode.clone(),
                    reason: self.audio_not_recorded_reason.clone(),
                },
                None,
            ),
        };

        let dropped_frames = take_summary.dropped_frames;
        let drop_events = take_summary
            .drop_events
            .into_iter()
            .map(|ev| DropEventRecord {
                start_frame: ev.start_frame,
                end_frame: ev.end_frame,
                at_time_seconds: ev.at_time_seconds,
                reason: ev.reason.to_owned(),
                dropped: ev.dropped,
            })
            .collect();

        let frames_count = sealed.frames.max(take_summary.frames_written);
        let imu_sample_count = self.imu_queue.emitted_samples().max(sealed.imu_samples);
        sealed.imu_samples = imu_sample_count;
        let media_bytes = sealed.bytes;
        let media_sha = sealed.sha256.clone();

        self.completed = true;

        let placeholder_artifact = CapturedArtifact {
            role: "media.session".to_owned(),
            path: "session.mp4".to_owned(),
            media_type: "video/mp4".to_owned(),
            bytes: media_bytes,
            sha256: Some(media_sha),
        };

        Ok(CapturedSessionArtifacts {
            segments: Vec::new(),
            frames_artifact: placeholder_artifact.clone(),
            frames_count,
            imu_artifact: placeholder_artifact,
            imu_sample_count,
            audio,
            synced_fmp4: Some(SyncedFmp4Artifacts {
                sealed,
                fragments: media_outcome.fragments,
                audio_sample_rate: Some(self.audio_sample_rate_hz),
                audio_channels: Some(self.audio_channels),
                audio_capture_clock,
            }),
            logs: Vec::new(),
            dropped_frames,
            drop_events,
            duration_seconds,
            effective_fps: self.effective_fps,
        })
    }
}

impl Drop for NativeActiveHandle {
    fn drop(&mut self) {
        self.abort_resources();
    }
}

impl ActiveCaptureHandle for NativeActiveHandle {
    fn progress(&self) -> CaptureProgressSnapshot {
        let now_ns = monotonic_ns().unwrap_or(self.started_monotonic_ns);
        let elapsed_seconds =
            now_ns.saturating_sub(self.started_monotonic_ns) as f64 / 1_000_000_000.0;
        // Lock-free atomic progress: never perform exFAT `fs::metadata("session.mp4")`
        // or block on encoder/take mutexes while CoordinatorState is locked.
        let frames = self.frames_written.load(Ordering::Acquire);
        let bytes_written = self.bytes_written.load(Ordering::Acquire);
        CaptureProgressSnapshot {
            elapsed_seconds,
            captured_frames: frames,
            bytes_written,
        }
    }

    fn pause(&self) -> StorageResult<()> {
        self.runtime.set_recording_paused(true).map_err(|err| {
            StorageError::service_unavailable("capture_runtime_unavailable", err.message)
        })
    }

    fn resume(&self) -> StorageResult<()> {
        self.runtime.set_recording_paused(false).map_err(|err| {
            StorageError::service_unavailable("capture_runtime_unavailable", err.message)
        })
    }

    fn take_failure(&self) -> Option<(String, String)> {
        self.failure_log.take()
    }

    fn finish(mut self: Box<Self>, reason: StopReason) -> StorageResult<CapturedSessionArtifacts> {
        self.finish_with_stop_timeout(reason, Duration::from_secs(5))
    }

    fn abort(mut self: Box<Self>) {
        self.abort_resources();
    }
}

impl CaptureBackend for NativeCaptureBackend {
    /// Non-mutating camera liveness check safe for read-only HTTP endpoints
    /// (`GET /device`, `GET /capture/status`, `GET /preview`, `GET /camera/focus`).
    fn is_camera_connected(&self) -> bool {
        self.is_preview_worker_running()
    }

    fn camera_focus(&self) -> StorageResult<Option<CameraFocusStatus>> {
        if !self.is_camera_connected() {
            self.focus_cache.invalidate();
            return Err(StorageError::camera_not_connected(
                "camera is not connected",
            ));
        }
        if let Some(cached) = self.focus_cache.get_cached() {
            return Ok(cached);
        }
        let Some(stream) = self.stream.lock().ok().and_then(|g| g.clone()) else {
            self.focus_cache.invalidate();
            return Err(StorageError::camera_not_connected(
                "camera is not connected",
            ));
        };
        let generation = self.focus_cache.current_generation();
        let status = stream
            .focus_status()
            .map_err(|err| map_camera_focus_error(err.code, err.message))?;
        let mapped = status.map(|f| CameraFocusStatus {
            schema: CAMERA_FOCUS_SCHEMA.to_owned(),
            value: u32::try_from(f.value).unwrap_or(0),
            minimum: u32::try_from(f.minimum).unwrap_or(0),
            maximum: u32::try_from(f.maximum).unwrap_or(0),
            step: u32::try_from(f.step).unwrap_or(1).max(1),
            default: u32::try_from(f.default_value).unwrap_or(0),
            auto_supported: f.auto_supported,
            auto_enabled: f.auto_enabled,
        });
        self.focus_cache
            .store_if_generation(generation, mapped.clone());
        Ok(mapped)
    }

    fn set_camera_focus(&self, req: &CameraFocusSetRequest) -> StorageResult<CameraFocusStatus> {
        if !self.is_camera_connected() {
            self.focus_cache.invalidate();
            return Err(StorageError::camera_not_connected(
                "camera is not connected",
            ));
        }
        let Some(stream) = self.stream.lock().ok().and_then(|g| g.clone()) else {
            self.focus_cache.invalidate();
            return Err(StorageError::camera_not_connected(
                "camera is not connected",
            ));
        };
        let val = req.value.map(i32::try_from).transpose().map_err(|_| {
            StorageError::unprocessable("invalid_camera_focus", "focus out of range")
        })?;
        let updated = match stream.set_focus(val, req.auto_enabled) {
            Ok(updated) => updated,
            Err(err) => {
                self.focus_cache.invalidate();
                return Err(map_camera_focus_error(err.code, err.message));
            }
        };
        let status = CameraFocusStatus {
            schema: CAMERA_FOCUS_SCHEMA.to_owned(),
            value: u32::try_from(updated.value).unwrap_or(0),
            minimum: u32::try_from(updated.minimum).unwrap_or(0),
            maximum: u32::try_from(updated.maximum).unwrap_or(0),
            step: u32::try_from(updated.step).unwrap_or(1).max(1),
            default: u32::try_from(updated.default_value).unwrap_or(0),
            auto_supported: updated.auto_supported,
            auto_enabled: updated.auto_enabled,
        };
        self.focus_cache.update_supported(status.clone());
        Ok(status)
    }

    fn begin_capture(
        &self,
        req: &BackendStartRequest,
    ) -> StorageResult<Box<dyn ActiveCaptureHandle>> {
        self.try_connect_camera()?;
        let runtime = self
            .runtime
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .ok_or_else(|| StorageError::camera_not_connected("capture runtime unavailable"))?;

        let imu_device_str = match self.imu_device.as_deref() {
            Some(dev_path) => {
                let Some(dev_str) = dev_path.to_str() else {
                    return Err(StorageError::invalid_input(
                        "imu_device_invalid",
                        "IMU device path is not valid UTF-8",
                    ));
                };
                Some((dev_path, dev_str))
            }
            None => None,
        };

        let effective_fps = (f64::from(self.config.camera.fps)
            / f64::from(self.config.camera.frame_decimation))
        .max(1.0);
        let gop = u64::from(req.encoding.gop_frames.max(1));
        let raw_frag_frames = (effective_fps.round() as u64).max(gop);
        let fragment_frames = raw_frag_frames.div_ceil(gop) * gop;

        let audio_enabled = self.config.audio.enabled && req.mode != CaptureMode::Calibration;
        let timescale = if audio_enabled {
            self.config.audio.sample_rate_hz.max(8_000)
        } else {
            48_000
        };
        let audio_requested_mode = if audio_enabled {
            "enabled".to_owned()
        } else {
            "disabled".to_owned()
        };
        let optimistic_audio_tracks = if audio_enabled && audio::available() {
            1_u8
        } else {
            0_u8
        };

        let min_slot_cap = min_shm_slot_capacity(
            u64::from(self.config.camera.width),
            u64::from(self.config.camera.height),
        )
        .map_err(|err| StorageError::invalid_input("encoder_config_invalid", err.message))?;
        let slot_capacity = u32::try_from(min_slot_cap)
            .map_err(|_| {
                StorageError::invalid_input(
                    "encoder_config_invalid",
                    "SHM slot capacity exceeds u32::MAX",
                )
            })?
            .max(4 * 1024 * 1024);
        let shm_cfg = ShmRingConfig {
            slot_capacity,
            ..ShmRingConfig::default()
        };

        struct ImuPreviewRestoreGuard<'a> {
            imu_preview: &'a ImuPreview,
            imu_device: Option<&'a Path>,
            imu_xu_unavailable: &'a AtomicBool,
            active_imu: &'a ActiveImuSlot,
            recording_demand: &'a AtomicBool,
            armed: bool,
        }
        impl Drop for ImuPreviewRestoreGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.recording_demand.store(false, Ordering::Release);
                    if let Ok(mut guard) = self.active_imu.lock() {
                        *guard = None;
                    }
                    start_idle_imu_preview_worker(
                        self.imu_preview,
                        self.imu_device,
                        self.imu_xu_unavailable,
                    );
                }
            }
        }
        // Switch camera producer to full 30 fps before encoder/IMU/audio setup so full-cadence
        // frames are already flowing when `runtime.start_recording()` activates.
        self.recording_demand.store(true, Ordering::Release);
        // Arm before `thread::scope` so all scoped setup threads always join BEFORE
        // `ImuPreviewRestoreGuard::drop` can restart idle preview on any error path.
        let mut imu_restore_guard = ImuPreviewRestoreGuard {
            imu_preview: &self.imu_preview,
            imu_device: self.imu_device.as_deref(),
            imu_xu_unavailable: &self.imu_xu_unavailable,
            active_imu: &self.active_imu,
            recording_demand: &self.recording_demand,
            armed: true,
        };

        let acquire_encoder = |audio_tracks: u8| -> StorageResult<Arc<Mutex<EncoderProcess>>> {
            self.acquire_encoder_for_session(
                &req.staging_dir,
                effective_fps.round() as u64,
                fragment_frames,
                timescale,
                audio_tracks,
                &req.encoding,
                shm_cfg,
            )
        };

        // Reap any lingering `capture-imu` / `record` workers from a prior async failure
        // synchronously BEFORE `thread::scope` touches USB EP0 (`ImuCollector::open`) or acquires
        // a new encoder session (`<10 us` empty lock check on the healthy path).
        runtime
            .prepare_recording(Duration::from_secs(2))
            .map_err(|err| {
                StorageError::service_unavailable("capture_prepare_failed", err.message)
            })?;

        // Run IMU preview stop + collector open, ALSA SyncedAudioCapture startup, and
        // persistent warm encoder acquisition (or one-shot fallback) concurrently.
        let (imu_res, audio_outcome, encoder_res) = thread::scope(|scope| {
            let imu_handle = scope.spawn(|| {
                // Stop idle IMU preview BEFORE opening the recording IMU collector so preview
                // never steals packets or contends on the UVC Extension Unit control channel.
                self.imu_preview.stop();
                match imu_device_str {
                    Some((dev_path, dev_str)) => match ImuCollector::open(dev_str, None, 1, None) {
                        Ok(collector) => {
                            self.imu_xu_unavailable.store(false, Ordering::Release);
                            Ok(Some(Arc::new(collector)))
                        }
                        Err(err) if err.is_xu_not_found() || err.is_xu_unavailable() => {
                            self.imu_xu_unavailable.store(true, Ordering::Release);
                            eprintln!(
                                "miro-ego: IMU XU unavailable on {} ({}: {}); proceeding without IMU",
                                dev_path.display(),
                                err.code,
                                err.message
                            );
                            Ok(None)
                        }
                        Err(err) => Err(StorageError::service_unavailable(
                            "imu_open_failed",
                            format!("{}: {}", err.code, err.message),
                        )),
                    },
                    None => Ok(None),
                }
            });

            let audio_handle = scope.spawn(|| -> (Option<Arc<SyncedAudioCapture>>, String) {
                if !audio_enabled {
                    return (None, "device_default_disabled".to_owned());
                }
                if !audio::available() {
                    eprintln!(
                        "miro-ego: audio enabled in config ({}) but ALSA capture is unavailable; recording without audio",
                        self.config.audio.device
                    );
                    return (None, "audio_open_failed".to_owned());
                }
                match SyncedAudioCapture::new(
                    &self.config.audio.device,
                    timescale,
                    self.config.audio.channels,
                ) {
                    Ok(rec) => {
                        let rec = Arc::new(rec);
                        match rec.start() {
                            Ok(()) => (Some(rec), "device_default_disabled".to_owned()),
                            Err(err) => {
                                eprintln!(
                                    "miro-ego: failed starting ALSA audio capture on {}: {}; recording without audio",
                                    self.config.audio.device, err.message
                                );
                                (None, "audio_open_failed".to_owned())
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!(
                            "miro-ego: failed opening ALSA audio capture on {}: {}; recording without audio",
                            self.config.audio.device, err.message
                        );
                        (None, "audio_open_failed".to_owned())
                    }
                }
            });

            let enc_res = acquire_encoder(optimistic_audio_tracks);
            let imu_res = imu_handle.join().unwrap_or_else(|_| {
                Err(StorageError::service_unavailable(
                    "imu_open_failed",
                    "IMU startup thread panicked",
                ))
            });
            let audio_res = audio_handle
                .join()
                .unwrap_or_else(|_| (None, "audio_open_failed".to_owned()));
            (imu_res, audio_res, enc_res)
        });

        let (synced_audio, audio_not_recorded_reason) = audio_outcome;
        let imu = match imu_res {
            Ok(imu) => imu,
            Err(err) => {
                if let Ok(enc_arc) = encoder_res {
                    if let Ok(mut enc) = enc_arc.lock() {
                        enc.abort();
                    }
                }
                if let Some(audio) = synced_audio {
                    let _ = audio.stop();
                }
                return Err(err);
            }
        };
        let mut encoder = match encoder_res {
            Ok(enc) => enc,
            Err(err) => {
                if let Some(audio) = synced_audio {
                    let _ = audio.stop();
                }
                return Err(err);
            }
        };

        let actual_audio_tracks = if synced_audio.is_some() { 1_u8 } else { 0_u8 };
        if actual_audio_tracks != optimistic_audio_tracks {
            // Rare fallback: ALSA audio failed to start after we optimistically started the
            // encoder with an audio track; abort the optimistic session and release the lock
            // before re-acquiring with 0 audio tracks.
            if let Ok(mut enc) = encoder.lock() {
                enc.abort();
            }
            drop(encoder);
            encoder = match acquire_encoder(actual_audio_tracks) {
                Ok(enc) => enc,
                Err(err) => {
                    if let Some(audio) = synced_audio {
                        let _ = audio.stop();
                    }
                    return Err(err);
                }
            };
        }

        let active_take = match ActiveTakeWriter::new(&req.session_id) {
            Ok(t) => t,
            Err(err) => {
                if let Ok(mut enc) = encoder.lock() {
                    enc.abort();
                }
                if let Some(audio) = synced_audio {
                    let _ = audio.stop();
                }
                return Err(StorageError::service_unavailable(
                    "take_create_failed",
                    err.message,
                ));
            }
        };
        let segment_planner = match RecordingSegmentPlanner::new(fragment_frames) {
            Ok(p) => p,
            Err(err) => {
                if let Ok(mut enc) = encoder.lock() {
                    enc.abort();
                }
                if let Some(audio) = synced_audio {
                    let _ = audio.stop();
                }
                return Err(StorageError::invalid_input("segment_invalid", err.message));
            }
        };

        let (encoder_abort, bytes_written) = {
            let enc = encoder.lock().map_err(|_| {
                StorageError::service_unavailable("encoder_poisoned", "encoder mutex poisoned")
            })?;
            (enc.abort_handle(), enc.bytes_written_counter())
        };
        let active_take = Arc::new(Mutex::new(active_take));
        let segment_planner = Arc::new(Mutex::new(segment_planner));
        let failure_log = Arc::new(CaptureFailureLog::new());
        let imu_queue = Arc::new(SyncedImuQueue::new());
        let frames_written = Arc::new(AtomicU64::new(0));
        let synced_cfg = SyncedCaptureConfig {
            audio: synced_audio.clone(),
            imu_queue: Arc::clone(&imu_queue),
            timescale,
            fps: effective_fps.round() as u32,
            frames_written: Some(Arc::clone(&frames_written)),
            // `EncoderProcess::bytes_written_counter()` is updated directly by the encoder
            // event thread on every fragment/sealed event without polling per frame.
            bytes_written: None,
            camera_audio_offset_ns: self.config.camera.camera_audio_offset_ns,
            camera_imu_offset_ns: self.config.camera.camera_imu_offset_ns,
        };

        if let Some(ref collector) = imu {
            if let Ok(mut guard) = self.active_imu.lock() {
                *guard = Some((req.session_id.clone(), Arc::clone(collector)));
            }
        }

        let handle = Box::new(NativeActiveHandle {
            runtime: Arc::clone(&runtime),
            active_take: Arc::clone(&active_take),
            encoder: Arc::clone(&encoder),
            encoder_abort,
            failure_log: Arc::clone(&failure_log),
            synced_audio,
            imu_queue,
            frames_written,
            bytes_written,
            audio_requested_mode,
            audio_not_recorded_reason,
            audio_sample_rate_hz: timescale,
            audio_channels: self.config.audio.channels,
            imu_preview: Arc::clone(&self.imu_preview),
            imu_device: self.imu_device.clone(),
            imu_xu_unavailable: Arc::clone(&self.imu_xu_unavailable),
            active_imu: Arc::clone(&self.active_imu),
            recording_demand: Arc::clone(&self.recording_demand),
            started_monotonic_ns: req.started_monotonic_ns,
            effective_fps,
            completed: false,
        });
        imu_restore_guard.armed = false;

        runtime
            .start_recording(RecordingTarget {
                active_take,
                sink: None,
                encoder,
                segment_planner,
                recording_start_monotonic_ns: req.started_monotonic_ns,
                on_failure: failure_log as Arc<dyn FailureSink>,
                imu,
                imu_timeout: Duration::from_millis(50),
                audio: None,
                capture_stopped_monotonic_ns: Arc::new(AtomicU64::new(0)),
                recover_source_gaps: true,
                synced: Some(synced_cfg),
            })
            .map_err(|err| {
                StorageError::service_unavailable("capture_start_failed", err.message)
            })?;

        Ok(handle)
    }

    fn runtime_observation(&self) -> RuntimeObservation {
        let connected = self.is_preview_worker_running();
        let focus = if connected {
            self.camera_focus().ok().flatten()
        } else {
            None
        };
        let temperature_celsius = read_soc_temperature_c_cached()
            .map(|t| t.clamp(-40.0, 125.0))
            .unwrap_or(0.0);

        let cached_net = self.cached_network_observation();
        let (connection_method, network) = (cached_net.0.clone(), cached_net.1.clone());

        let active_imu_entry = self.active_imu.lock().ok().and_then(|g| g.clone());
        let live_imu = match active_imu_entry {
            Some((session_id, collector)) => collector
                .latest_observation()
                .ok()
                .flatten()
                .map(|obs| imu_observation_to_openapi(&obs, Some(&session_id))),
            None => self
                .imu_preview
                .latest()
                .map(|obs| imu_observation_to_openapi(&obs, None)),
        };

        RuntimeObservation {
            observed_at: rfc3339_now_utc(),
            connection_method,
            temperature_celsius,
            network,
            live_imu,
            camera_connected: connected,
            camera_focus: focus,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_focus(value: u32) -> CameraFocusStatus {
        CameraFocusStatus {
            schema: CAMERA_FOCUS_SCHEMA.to_owned(),
            value,
            minimum: 0,
            maximum: 1000,
            step: 5,
            default: 100,
            auto_supported: true,
            auto_enabled: Some(false),
        }
    }

    #[test]
    fn zero_copy_preview_bytes_shares_backing_arc_and_releases_on_drop() {
        let backing: Arc<[u8]> = Arc::from(vec![0xff_u8, 0xd8, 0xaa, 0xbb, 0xff, 0xd9]);
        let ptr = backing.as_ptr();
        let weak = Arc::downgrade(&backing);

        let bytes = shared_jpeg_to_bytes(backing);
        assert_eq!(bytes.as_ptr(), ptr);
        assert_eq!(bytes.as_ref(), &[0xff, 0xd8, 0xaa, 0xbb, 0xff, 0xd9]);

        let slice = bytes.slice(2..4);
        assert_eq!(slice.as_ref(), &[0xaa, 0xbb]);
        drop(bytes);
        assert!(weak.upgrade().is_some());

        drop(slice);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn focus_cache_handles_supported_unsupported_invalidation_and_generation_guard() {
        let cache = FocusCache::new();
        assert_eq!(cache.get_cached(), None);

        // Initial probe populates supported state.
        let gen0 = cache.current_generation();
        cache.store_if_generation(gen0, Some(sample_focus(250)));
        assert_eq!(cache.get_cached(), Some(Some(sample_focus(250))));

        // Invalidation clears cache and bumps generation so a stale probe cannot overwrite it.
        let stale_gen = cache.current_generation();
        cache.invalidate();
        assert_eq!(cache.get_cached(), None);
        cache.store_if_generation(stale_gen, Some(sample_focus(111)));
        assert_eq!(cache.get_cached(), None);

        // set_camera_focus updates cache and bumps generation.
        let probe_gen = cache.current_generation();
        cache.update_supported(sample_focus(400));
        assert_eq!(cache.get_cached(), Some(Some(sample_focus(400))));
        // Stale probe from before update_supported must NOT clobber 400.
        cache.store_if_generation(probe_gen, Some(sample_focus(250)));
        assert_eq!(cache.get_cached(), Some(Some(sample_focus(400))));

        // Unsupported probe caches Ok(None).
        cache.invalidate();
        let gen_unsup = cache.current_generation();
        cache.store_if_generation(gen_unsup, None);
        assert_eq!(cache.get_cached(), Some(None));
    }

    #[test]
    fn native_backend_prewarms_persistent_encoder_and_shuts_down_cleanly() {
        use miro_ego_core::config::{
            AudioConfig, CameraConfig, DEVICE_CONFIG_SCHEMA, DeviceIdentity, ListenConfig,
            RecordingEncoding, SecurityConfig, StorageConfig,
        };
        use std::os::unix::fs::PermissionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-native-warm-test-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let encoder_script = dir.join("mock-persistent-encoder.sh");
        std::fs::write(
            &encoder_script,
            "#!/bin/sh\n\
             printf '{\"event\":\"ready\"}\\n'\n\
             while IFS= read -r line; do\n\
               case \"$line\" in\n\
                 *shutdown*) exit 0 ;;\n\
               esac\n\
             done\n",
        )
        .unwrap();
        std::fs::set_permissions(&encoder_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let cfg = DeviceConfig {
            schema: DEVICE_CONFIG_SCHEMA.to_owned(),
            listen: ListenConfig {
                host: "127.0.0.1".to_owned(),
                port: 8080,
            },
            camera: CameraConfig {
                device: dir.join("nonexistent-video0"),
                width: 64,
                height: 32,
                fps: 30,
                frame_decimation: 1,
                exposure_time_absolute: None,
                calibration_file: None,
                camera_audio_offset_ns: 0,
                camera_imu_offset_ns: 0,
            },
            storage: StorageConfig {
                mountpoint: dir.join("data"),
                minimum_available_bytes: 1024 * 1024,
                minimum_available_inodes: 16,
            },
            state_root: dir.join("state"),
            device: DeviceIdentity {
                device_id: "00000000-0000-4000-8000-000000000001".to_owned(),
                device_label: "Miro-Ego-Test".to_owned(),
                hardware_fingerprint: format!("sha256:{}", "a".repeat(64)),
            },
            security: SecurityConfig::Lab {
                isolated_network: true,
            },
            audio: AudioConfig {
                enabled: false,
                ..AudioConfig::default()
            },
            recording: RecordingEncoding {
                gop_frames: 3,
                ..RecordingEncoding::default()
            },
            segment_seconds: 1.0,
        };

        let hub = Arc::new(MjpegPreviewHub::new(30));
        let backend = NativeCaptureBackend::open(cfg, encoder_script, None, hub).unwrap();
        let manager = backend
            .warm_encoder
            .as_ref()
            .expect("warm encoder manager must be configured");
        manager.prewarm().unwrap();
        assert!(manager.is_warm());

        let obs = backend.runtime_observation();
        assert!(!obs.camera_connected);
        assert!(obs.camera_focus.is_none());

        backend.shutdown();
        assert!(!manager.is_warm());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_backend_falls_back_to_oneshot_when_persistent_unsupported() {
        use miro_ego_core::config::{
            AudioConfig, CameraConfig, DEVICE_CONFIG_SCHEMA, DeviceIdentity, ListenConfig,
            SecurityConfig, StorageConfig,
        };
        use std::os::unix::fs::PermissionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-native-fallback-test-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let spawn_log = dir.join("spawns.log");
        let encoder_script = dir.join("legacy-encoder.sh");
        let sha = "b".repeat(64);
        std::fs::write(
            &encoder_script,
            format!(
                r#"#!/bin/sh
echo "$*" >> "{spawn_log}"
SHM=""
while [ $# -gt 0 ]; do
  case "$1" in
    --persistent)
      echo "usage: miro-ego-encoder --out-dir DIR ..." >&2
      exit 2
      ;;
    --shm-fd)
      SHM="$2"
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done
printf '{{"event":"ready"}}\n'
while true; do
  FLAG_BYTE=$(dd if="/proc/self/fd/$SHM" bs=1 skip=20 count=1 2>/dev/null | od -An -tu1 | tr -d ' \n')
  if [ "${{FLAG_BYTE:-0}}" -ge 1 ]; then
    break
  fi
  sleep 0.005
done
printf '{{"event":"fragment","index":0,"start_frame":0,"end_frame":1,"duration_ticks":1600,"frag_offset":64,"frag_bytes":2048}}\n'
printf '{{"event":"sealed","path":"session.mp4","bytes":4096,"sha256":"{sha}","frames":1,"duration_ticks":1600,"moof_count":1,"has_audio":false}}\n'
printf '{{"event":"done","frames":1}}\n'
exit 0
"#,
                spawn_log = spawn_log.display(),
                sha = sha,
            ),
        )
        .unwrap();
        std::fs::set_permissions(&encoder_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let encoding = RecordingEncoding {
            gop_frames: 3,
            ..RecordingEncoding::default()
        };
        let cfg = DeviceConfig {
            schema: DEVICE_CONFIG_SCHEMA.to_owned(),
            listen: ListenConfig {
                host: "127.0.0.1".to_owned(),
                port: 8080,
            },
            camera: CameraConfig {
                device: dir.join("nonexistent-video0"),
                width: 64,
                height: 32,
                fps: 30,
                frame_decimation: 1,
                exposure_time_absolute: None,
                calibration_file: None,
                camera_audio_offset_ns: 0,
                camera_imu_offset_ns: 0,
            },
            storage: StorageConfig {
                mountpoint: dir.join("data"),
                minimum_available_bytes: 1024 * 1024,
                minimum_available_inodes: 16,
            },
            state_root: dir.join("state"),
            device: DeviceIdentity {
                device_id: "00000000-0000-4000-8000-000000000001".to_owned(),
                device_label: "Miro-Ego-Test".to_owned(),
                hardware_fingerprint: format!("sha256:{}", "a".repeat(64)),
            },
            security: SecurityConfig::Lab {
                isolated_network: true,
            },
            audio: AudioConfig {
                enabled: false,
                ..AudioConfig::default()
            },
            recording: encoding.clone(),
            segment_seconds: 1.0,
        };

        let hub = Arc::new(MjpegPreviewHub::new(30));
        let backend = NativeCaptureBackend::open(cfg, encoder_script, None, hub).unwrap();
        let shm_cfg = ShmRingConfig {
            slot_count: 4,
            slot_capacity: 2 * 1024 * 1024,
        };

        // Two consecutive sessions both succeed via automatic one-shot fallback.
        for idx in 1..=2 {
            let staging = dir.join(format!("session-{idx}"));
            std::fs::create_dir_all(&staging).unwrap();
            let enc_arc = backend
                .acquire_encoder_for_session(&staging, 30, 3, 48_000, 0, &encoding, shm_cfg)
                .unwrap();
            let mut enc = enc_arc.lock().unwrap();
            assert!(!enc.is_persistent(), "expected one-shot fallback encoder");
            enc.submit_frame(0, 1_000, &[0xAA; 64]).unwrap();
            enc.signal_eof().unwrap();
            let outcome = enc.finish_media(Duration::from_secs(3)).unwrap();
            assert_eq!(outcome.sealed.as_ref().unwrap().bytes, 4096);
        }

        assert!(
            backend
                .warm_encoder
                .as_ref()
                .expect("warm encoder present")
                .is_persistent_unsupported()
        );
        let log_contents = std::fs::read_to_string(&spawn_log).unwrap();
        let persistent_attempts = log_contents
            .lines()
            .filter(|line| line.contains("--persistent"))
            .count();
        let oneshot_attempts = log_contents
            .lines()
            .filter(|line| !line.contains("--persistent"))
            .count();
        assert_eq!(persistent_attempts, 1);
        assert_eq!(oneshot_attempts, 2);

        backend.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_active_handle_finish_aborts_encoder_instead_of_signaling_eof_on_stop_error() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-stop-err-test-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let eof_marker = dir.join("saw_eof.txt");
        let abort_marker = dir.join("saw_abort.txt");
        let encoder_script = dir.join("mock-stop-err-encoder.sh");
        std::fs::write(
            &encoder_script,
            format!(
                r#"#!/usr/bin/env bash
SHM=""
while [ $# -gt 0 ]; do
  case "$1" in
    --shm-fd) SHM="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf '{{"event":"ready"}}\n'
while IFS= read -r line; do
  case "$line" in
    *'"cmd":"start_session"'*)
      printf '{{"event":"session_ready","warm_hit":true}}\n'
      while true; do
        if read -t 0.01 -r mid 2>/dev/null; then
          case "$mid" in
            *'"cmd":"abort_session"'*)
              echo "aborted" > "{abort_marker}"
              printf '{{"event":"error","code":"session_aborted","message":"aborted"}}\n'
              printf '{{"event":"done","frames":0}}\n'
              break
              ;;
            *'"cmd":"shutdown"'*)
              exit 0
              ;;
          esac
        fi
        FLAG_BYTE=$(dd if="/proc/self/fd/$SHM" bs=1 skip=20 count=1 2>/dev/null | od -An -tu1 | tr -d ' \n')
        if [ "${{FLAG_BYTE:-0}}" -ge 1 ]; then
          echo "eof" > "{eof_marker}"
          printf '{{"event":"done","frames":0}}\n'
          break
        fi
      done
      ;;
    *'"cmd":"shutdown"'*)
      exit 0
      ;;
  esac
done
"#,
                abort_marker = abort_marker.display(),
                eof_marker = eof_marker.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&encoder_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let encoding = RecordingEncoding {
            gop_frames: 3,
            ..RecordingEncoding::default()
        };
        let mut warm_cfg =
            WarmEncoderConfig::from_recording_encoding(encoder_script, 64, 32, 30, &encoding)
                .unwrap();
        warm_cfg.shm_config = ShmRingConfig {
            slot_count: 4,
            slot_capacity: 2 * 1024 * 1024,
        };
        let manager = WarmEncoderManager::new(warm_cfg).unwrap();
        let session_cfg = PersistentSessionConfig::from_recording_encoding(
            dir.join("session"),
            "session.mp4",
            64,
            32,
            30,
            3,
            48_000,
            0,
            &encoding,
        );
        let encoder = manager.acquire_session(&session_cfg).unwrap();
        let (encoder_abort, bytes_written) = {
            let enc = encoder.lock().unwrap();
            (enc.abort_handle(), enc.bytes_written_counter())
        };

        let stream = Arc::new(NativeCameraStream::test_idle(8));
        let preview_buf = Arc::new(LatestBuffer::new(30).unwrap());
        let runtime = Arc::new(
            Runtime::new(stream, preview_buf, 1, Duration::from_millis(100), None).unwrap(),
        );
        let recording_demand = Arc::new(AtomicBool::new(true));
        let mut handle = Box::new(NativeActiveHandle {
            runtime,
            active_take: Arc::new(Mutex::new(ActiveTakeWriter::new("test-stop-err").unwrap())),
            encoder: Arc::clone(&encoder),
            encoder_abort,
            failure_log: Arc::new(CaptureFailureLog::new()),
            synced_audio: None,
            imu_queue: Arc::new(SyncedImuQueue::new()),
            frames_written: Arc::new(AtomicU64::new(1)),
            bytes_written,
            audio_requested_mode: "disabled".to_owned(),
            audio_not_recorded_reason: "device_default_disabled".to_owned(),
            audio_sample_rate_hz: 48_000,
            audio_channels: 2,
            imu_preview: Arc::new(ImuPreview::default()),
            imu_device: None,
            imu_xu_unavailable: Arc::new(AtomicBool::new(false)),
            active_imu: Arc::new(Mutex::new(None)),
            recording_demand: Arc::clone(&recording_demand),
            started_monotonic_ns: monotonic_ns().unwrap_or(1),
            effective_fps: 30.0,
            completed: false,
        });

        // Passing Duration::ZERO forces `runtime.stop_recording()` to return Err.
        let err = handle
            .finish_with_stop_timeout(StopReason::User, Duration::ZERO)
            .unwrap_err();
        assert_eq!(err.code(), "capture_stop_failed");
        assert!(
            !recording_demand.load(Ordering::Acquire),
            "recording_demand must clear even when stop_recording fails"
        );
        assert!(
            abort_marker.is_file(),
            "encoder must be aborted cleanly when stop_recording fails"
        );
        assert!(
            !eof_marker.exists(),
            "signal_eof must NOT be called when stop_recording fails"
        );

        manager.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn api08_and_api10_native_capture_clears_hub_on_shutdown_and_shares_network_arc() {
        use miro_ego_core::config::{
            AudioConfig, CameraConfig, DEVICE_CONFIG_SCHEMA, DeviceIdentity, ListenConfig,
            SecurityConfig, StorageConfig,
        };
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-native-api0810-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = DeviceConfig {
            schema: DEVICE_CONFIG_SCHEMA.to_owned(),
            listen: ListenConfig {
                host: "127.0.0.1".to_owned(),
                port: 8080,
            },
            camera: CameraConfig {
                device: dir.join("nonexistent-video0"),
                width: 64,
                height: 32,
                fps: 30,
                frame_decimation: 1,
                exposure_time_absolute: None,
                calibration_file: None,
                camera_audio_offset_ns: 0,
                camera_imu_offset_ns: 0,
            },
            storage: StorageConfig {
                mountpoint: dir.join("data"),
                minimum_available_bytes: 1024 * 1024,
                minimum_available_inodes: 16,
            },
            state_root: dir.join("state"),
            device: DeviceIdentity {
                device_id: "00000000-0000-4000-8000-000000000002".to_owned(),
                device_label: "Miro-Ego-API0810".to_owned(),
                hardware_fingerprint: format!("sha256:{}", "c".repeat(64)),
            },
            security: SecurityConfig::Lab {
                isolated_network: true,
            },
            audio: AudioConfig::default(),
            recording: RecordingEncoding::default(),
            segment_seconds: 1.0,
        };

        let hub = Arc::new(MjpegPreviewHub::new(30));
        let backend =
            NativeCaptureBackend::open(cfg, dir.join("no-encoder"), None, Arc::clone(&hub))
                .unwrap();

        // API-10: Repeated reads of cached network observation share one Arc without cloning.
        let obs1 = backend.cached_network_observation();
        let obs2 = backend.cached_network_observation();
        assert!(Arc::ptr_eq(&obs1, &obs2));
        backend.refresh_cached_network_status(None);
        let obs3 = backend.cached_network_observation();
        assert!(
            Arc::ptr_eq(&obs1, &obs3),
            "unchanged network refresh must retain existing Arc without allocating"
        );

        // API-08: Disconnecting / shutting down clears stale MJPEG frames so viewers close cleanly.
        hub.publish(Bytes::from_static(b"\xff\xd8\xde\xad\xff\xd9"))
            .unwrap();
        assert!(hub.latest().is_some());
        backend.shutdown();
        assert!(
            hub.latest().is_none(),
            "NativeCaptureBackend::shutdown must clear MjpegPreviewHub"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
