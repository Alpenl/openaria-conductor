use crate::session::session_io;
use crate::session::shm_ring::{
    ShmRingConfig, ShmRingError, ShmRingProducer, SyncSlotBundle, create_eventfd,
    min_slot_capacity_for_dimensions, wake_eventfd_best_effort,
};
use miro_ego_core::config::{RecordingEncoding, VideoLayout};
use miro_ego_core::ids::is_valid_sha256;
use miro_ego_core::sys::clock::monotonic_ns;
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const READY_TIMEOUT: Duration = Duration::from_secs(15);
const ABORT_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
const SHM_SUBMIT_TIMEOUT: Duration = Duration::from_secs(10);
const STDERR_DRAIN_GRACE: Duration = Duration::from_millis(50);
const SPAWN_ETXTBSY_MAX_ATTEMPTS: usize = 8;
const SPAWN_ETXTBSY_BACKOFF: Duration = Duration::from_millis(10);
const MAX_EVENT_LINE_BYTES: usize = 64 * 1024;
const MAX_STDERR_BYTES: usize = 8 * 1024;
const MAX_ENCODER_DIMENSION: u64 = 16_384;
const MAX_ENCODER_FPS: u64 = 60;
const MAX_ENCODER_BITRATE_KBPS: u64 = 100_000;
const MAX_ENCODER_SEGMENT_FRAMES: u64 = 1_000_000;
const MAX_ENCODER_INTRA_PERIOD: u64 = 300;
const MAX_ENCODER_VBV_MS: u64 = 3_000;
const MAX_ENCODER_TIMESCALE: u32 = 1_000_000;
const SYNCED_AUDIO_TIMESCALE: u32 = 48_000;
const MAX_FDATASYNC_EVERY_FRAGMENTS: u32 = 60;
const DEFAULT_MIN_QP: u8 = 20;
const DEFAULT_MAX_QP: u8 = 51;
const DEFAULT_INTRA_QP: u8 = 22;
const DEFAULT_INITIAL_QP: u8 = 24;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncoderEventError {
    pub code: &'static str,
    pub message: String,
}

impl EncoderEventError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

pub use miro_ego_core::media_types::{FragmentEvent, SealedMediaEvent, SegmentEvent};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncoderMediaOutcome {
    pub fragments: Vec<FragmentEvent>,
    pub sealed: Option<SealedMediaEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncoderEvent {
    Ready,
    SessionReady { warm_hit: bool },
    Segment(SegmentEvent),
    Fragment(FragmentEvent),
    Sealed(SealedMediaEvent),
    Stats(BTreeMap<String, i64>),
    Done(BTreeMap<String, i64>),
    Error { code: String, message: String },
}

pub const PERSISTENT_UNSUPPORTED_CODE: &str = "persistent_unsupported";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncoderProcessError {
    pub code: String,
    pub message: String,
}

impl EncoderProcessError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn is_persistent_unsupported(&self) -> bool {
        self.code == PERSISTENT_UNSUPPORTED_CODE
    }
}

impl From<EncoderEventError> for EncoderProcessError {
    fn from(error: EncoderEventError) -> Self {
        Self::new(error.code, error.message)
    }
}

impl From<session_io::SessionIoError> for EncoderProcessError {
    fn from(error: session_io::SessionIoError) -> Self {
        Self::new(error.code, error.message)
    }
}

impl From<ShmRingError> for EncoderProcessError {
    fn from(error: ShmRingError) -> Self {
        Self::new(error.code, error.message)
    }
}

/// Frame transport between Rust capture runtime and `miro-ego-encoder`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncoderTransport {
    /// Default production zero-copy `memfd` + `eventfd` SHM ring (`--shm-fd --kick-fd --done-fd`).
    ShmRing(ShmRingConfig),
    /// Debug / test fallback piping framed MJPEG records over stdin (`--stdin`).
    StdinPipe,
}

impl Default for EncoderTransport {
    fn default() -> Self {
        Self::ShmRing(ShmRingConfig::default())
    }
}

enum ActiveTransport {
    ShmRing(ShmRingProducer),
    StdinPipe(ChildStdin),
}

struct ProcessState {
    ready: bool,
    session_ready: bool,
    last_warm_hit: bool,
    closed: bool,
    saw_done: bool,
    stderr_closed: bool,
    failure: Option<EncoderProcessError>,
    segments: Vec<SegmentEvent>,
    fragments: Vec<FragmentEvent>,
    sealed: Option<SealedMediaEvent>,
    stats: BTreeMap<String, i64>,
    stderr_ring: VecDeque<u8>,
    wake_done_fd: Option<OwnedFd>,
}

impl ProcessState {
    fn new() -> Self {
        Self {
            ready: false,
            session_ready: false,
            last_warm_hit: false,
            closed: false,
            saw_done: false,
            stderr_closed: false,
            failure: None,
            segments: Vec::new(),
            fragments: Vec::new(),
            sealed: None,
            stats: BTreeMap::new(),
            stderr_ring: VecDeque::new(),
            wake_done_fd: None,
        }
    }

    fn reset_for_session(&mut self) {
        self.session_ready = false;
        self.last_warm_hit = false;
        self.saw_done = false;
        self.failure = None;
        self.segments.clear();
        self.fragments.clear();
        self.sealed = None;
        self.stats.clear();
    }

    fn append_stderr(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if bytes.len() >= MAX_STDERR_BYTES {
            self.stderr_ring.clear();
            self.stderr_ring
                .extend(bytes[bytes.len() - MAX_STDERR_BYTES..].iter().copied());
            return;
        }
        let excess = (self.stderr_ring.len() + bytes.len()).saturating_sub(MAX_STDERR_BYTES);
        if excess > 0 {
            self.stderr_ring.drain(..excess);
        }
        self.stderr_ring.extend(bytes.iter().copied());
    }

    fn stderr_snippet(&self) -> Option<String> {
        if self.stderr_ring.is_empty() {
            return None;
        }
        let bytes: Vec<u8> = self.stderr_ring.iter().copied().collect();
        let text = String::from_utf8_lossy(&bytes).trim().to_owned();
        if text.is_empty() { None } else { Some(text) }
    }

    fn wake_producer(&self) {
        if let Some(fd) = self.wake_done_fd.as_ref() {
            wake_eventfd_best_effort(fd.as_raw_fd());
        }
    }

    fn unexpected_eof_error(&self) -> EncoderProcessError {
        let base = if self.ready {
            "encoder stdout closed before done event"
        } else {
            "encoder exited before ready"
        };
        let message = match self.stderr_snippet() {
            Some(stderr) => format!("{base}; stderr={stderr}"),
            None => base.to_owned(),
        };
        EncoderProcessError::new("encoder_unexpected_eof", message)
    }

    fn effective_failure(&self) -> Option<EncoderProcessError> {
        if let Some(failure) = &self.failure {
            return Some(failure.clone());
        }
        if self.closed && !self.saw_done {
            return Some(self.unexpected_eof_error());
        }
        None
    }
}

struct SharedProcess {
    persistent: bool,
    state: Mutex<ProcessState>,
    changed: Condvar,
    aborted: AtomicBool,
    shutdown_requested: AtomicBool,
    bytes_written: Arc<AtomicU64>,
    live_pgid: Mutex<Option<i32>>,
}

impl SharedProcess {
    fn new(persistent: bool) -> Self {
        Self {
            persistent,
            state: Mutex::new(ProcessState::new()),
            changed: Condvar::new(),
            aborted: AtomicBool::new(false),
            shutdown_requested: AtomicBool::new(false),
            bytes_written: Arc::new(AtomicU64::new(0)),
            live_pgid: Mutex::new(None),
        }
    }

    fn raise_if_failed(&self) -> Result<(), EncoderProcessError> {
        let state = self.state.lock().map_err(|_| {
            EncoderProcessError::new("encoder_failed", "encoder process mutex is poisoned")
        })?;
        if let Some(error) = state.effective_failure() {
            return Err(error);
        }
        if self.aborted.load(Ordering::Acquire) {
            return Err(EncoderProcessError::new(
                "encoder_aborted",
                "encoder process was aborted",
            ));
        }
        Ok(())
    }

    fn wake_producer(&self) {
        if let Ok(state) = self.state.lock() {
            state.wake_producer();
        }
        self.changed.notify_all();
    }

    fn wake_raw_fd(&self) -> Option<libc::c_int> {
        self.state
            .lock()
            .ok()
            .and_then(|state| state.wake_done_fd.as_ref().map(AsRawFd::as_raw_fd))
    }

    fn kill_process_group(&self) {
        if let Ok(guard) = self.live_pgid.lock() {
            if let Some(pgid) = *guard {
                if pgid > 0 {
                    // SAFETY: `live_pgid` is cleared atomically under `live_pgid` lock when
                    // `try_wait` reaps the child, so `pgid` cannot refer to a recycled PID.
                    // The child is spawned with `process_group(0)` so `-pgid` kills the group.
                    unsafe {
                        let _ = libc::kill(-pgid, libc::SIGKILL);
                        let _ = libc::kill(pgid, libc::SIGKILL);
                    }
                }
            }
        }
    }

    fn signal_abort(&self) {
        self.aborted.store(true, Ordering::Release);
        if let Ok(mut state) = self.state.lock() {
            if state.failure.is_none() {
                state.failure = Some(EncoderProcessError::new(
                    "encoder_aborted",
                    "encoder process was aborted",
                ));
            }
            state.wake_producer();
            self.changed.notify_all();
        }
        if !self.persistent {
            self.kill_process_group();
        }
    }
}

/// Lock-free handle capable of aborting or waking a blocked [`EncoderProcess`] without
/// waiting on an external `Mutex<EncoderProcess>` held by an in-flight `submit_frame`.
#[derive(Clone)]
pub struct EncoderAbortHandle {
    shared: Arc<SharedProcess>,
}

impl EncoderAbortHandle {
    pub fn abort(&self) {
        self.shared.signal_abort();
    }

    pub fn wake(&self) {
        self.shared.wake_producer();
    }

    pub fn is_aborted(&self) -> bool {
        self.shared.aborted.load(Ordering::Acquire)
    }
}

/// Minimum SHM slot capacity (bytes) sized for compressed stereo MJPEG payloads:
/// page-aligned `(width * height)` clamped to `2 MiB ..= 8 MiB`.
pub fn min_shm_slot_capacity(width: u64, height: u64) -> Result<usize, EncoderProcessError> {
    if width == 0 || height == 0 {
        return Err(EncoderProcessError::new(
            "invalid_argument",
            "encoder frame dimensions must be positive",
        ));
    }
    let sized = min_slot_capacity_for_dimensions(width, height).ok_or_else(|| {
        EncoderProcessError::new("invalid_argument", "encoder frame dimensions overflow")
    })?;
    usize::try_from(sized).map_err(|_| {
        EncoderProcessError::new(
            "invalid_argument",
            "encoder frame buffer size exceeds usize",
        )
    })
}

pub struct EncoderProcess {
    executable: PathBuf,
    base_args: Vec<String>,
    args: Vec<String>,
    fps: u64,
    segment_frames: u64,
    base_intra_period: Option<u64>,
    intra_period: Option<u64>,
    min_qp: Option<u8>,
    max_qp: Option<u8>,
    intra_qp: Option<u8>,
    initial_qp: Option<u8>,
    transport_mode: EncoderTransport,
    persistent: bool,
    sync_dir: bool,
    fdatasync_every_fragments: u32,
    session_active: bool,
    eof_signaled: bool,
    shm_slot_capacity: u32,
    shared: Arc<SharedProcess>,
    child: Option<Child>,
    exit_status: Option<std::process::ExitStatus>,
    control_stdin: Option<ChildStdin>,
    active_transport: Option<ActiveTransport>,
    reader: Option<JoinHandle<()>>,
    stderr_reader: Option<JoinHandle<()>>,
    submitted: u64,
}

pub struct EncoderConfig<'a> {
    pub out_dir: &'a Path,
    pub executable: &'a Path,
    pub width: u64,
    pub height: u64,
    pub fps: u64,
    pub bitrate_kbps: u64,
    pub segment_frames: u64,
    pub path_prefix: &'a str,
}

/// Startup parameters for a persistent warm-standby `miro-ego-encoder --persistent` worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmEncoderConfig {
    pub executable: PathBuf,
    pub width: u64,
    pub height: u64,
    pub fps: u64,
    pub bitrate_kbps: u64,
    pub video_layout: String,
    pub codec: String,
    pub rc_mode: String,
    pub intra_period: u64,
    pub min_qp: u8,
    pub max_qp: u8,
    pub intra_qp: u8,
    pub initial_qp: u8,
    pub vbv_ms: u64,
    pub shm_config: ShmRingConfig,
}

impl WarmEncoderConfig {
    pub fn from_recording_encoding(
        executable: PathBuf,
        width: u64,
        height: u64,
        fps: u64,
        encoding: &RecordingEncoding,
    ) -> Result<Self, EncoderProcessError> {
        let width_u32 = u32::try_from(width).unwrap_or(u32::MAX);
        let height_u32 = u32::try_from(height).unwrap_or(u32::MAX);
        let cfg = Self {
            executable,
            width,
            height,
            fps,
            bitrate_kbps: u64::from(encoding.effective_encoder_bitrate_kbps()),
            video_layout: encoding.video_layout.as_str().to_owned(),
            codec: encoding.codec.as_str().to_owned(),
            rc_mode: encoding.rate_control.as_str().to_owned(),
            intra_period: u64::from(encoding.gop_frames),
            min_qp: encoding.min_qp,
            max_qp: encoding.max_qp,
            intra_qp: encoding.intra_qp,
            initial_qp: encoding.initial_qp,
            vbv_ms: u64::from(encoding.vbv_ms),
            shm_config: ShmRingConfig::for_dimensions(width_u32, height_u32),
        };
        validate_warm_encoder_config(&cfg)?;
        Ok(cfg)
    }
}

/// Per-recording parameters sent to a persistent `miro-ego-encoder --persistent` worker via
/// `{"cmd":"start_session",...}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistentSessionConfig {
    pub out_dir: PathBuf,
    pub output_file: String,
    pub imu_sidecar: Option<String>,
    pub width: u64,
    pub height: u64,
    pub fps: u64,
    pub bitrate_kbps: u64,
    pub video_layout: String,
    pub fragment_frames: u64,
    pub timescale: u32,
    pub audio_tracks: u8,
    pub codec: String,
    pub rc_mode: String,
    pub intra_period: u64,
    pub min_qp: u8,
    pub max_qp: u8,
    pub intra_qp: u8,
    pub initial_qp: u8,
    pub vbv_ms: u64,
    pub sync_dir: bool,
    pub fdatasync_every_fragments: u32,
}

impl PersistentSessionConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn from_recording_encoding(
        out_dir: PathBuf,
        output_file: impl Into<String>,
        width: u64,
        height: u64,
        fps: u64,
        fragment_frames: u64,
        timescale: u32,
        audio_tracks: u8,
        encoding: &RecordingEncoding,
    ) -> Self {
        Self {
            out_dir,
            output_file: output_file.into(),
            imu_sidecar: encoding.imu_sidecar.sidecar_filename().map(str::to_owned),
            width,
            height,
            fps,
            bitrate_kbps: u64::from(encoding.effective_encoder_bitrate_kbps()),
            video_layout: encoding.video_layout.as_str().to_owned(),
            fragment_frames,
            timescale,
            audio_tracks,
            codec: encoding.codec.as_str().to_owned(),
            rc_mode: encoding.rate_control.as_str().to_owned(),
            intra_period: u64::from(encoding.gop_frames),
            min_qp: encoding.min_qp,
            max_qp: encoding.max_qp,
            intra_qp: encoding.intra_qp,
            initial_qp: encoding.initial_qp,
            vbv_ms: u64::from(encoding.vbv_ms),
            sync_dir: true,
            fdatasync_every_fragments: 1,
        }
    }

    pub fn with_imu_sidecar(mut self, imu_sidecar: Option<String>) -> Self {
        self.imu_sidecar = imu_sidecar;
        self
    }

    /// Controls whether `miro-ego-encoder` fsyncs/syncfs `out_dir` after sealing `session.mp4`.
    /// When `false`, the encoder still calls `fdatasync(out_fd)` on the MP4 file data and skips
    /// only the parent directory sync (for coordinator-managed seals that run `syncfs` on publish).
    pub fn with_sync_dir(mut self, sync_dir: bool) -> Self {
        self.sync_dir = sync_dir;
        self
    }

    /// Controls how frequently `miro-ego-encoder` calls `fdatasync(out_fd)` during streaming
    /// (`1` = every fragment, default; `2..=60` = every N fragments). Final seal always executes
    /// a durable `fdatasync(out_fd)` regardless of cadence.
    pub fn with_fdatasync_every_fragments(mut self, every: u32) -> Self {
        self.fdatasync_every_fragments = every;
        self
    }
}

impl EncoderProcess {
    pub fn new(config: EncoderConfig<'_>) -> Result<Self, EncoderProcessError> {
        let width = u32::try_from(config.width).unwrap_or(u32::MAX);
        let height = u32::try_from(config.height).unwrap_or(u32::MAX);
        Self::with_transport(
            config,
            EncoderTransport::ShmRing(ShmRingConfig::for_dimensions(width, height)),
        )
    }

    pub fn with_transport(
        config: EncoderConfig<'_>,
        transport_mode: EncoderTransport,
    ) -> Result<Self, EncoderProcessError> {
        if config.width == 0
            || config.width % 4 != 0
            || config.width > MAX_ENCODER_DIMENSION
            || config.height == 0
            || config.height % 2 != 0
            || config.height > MAX_ENCODER_DIMENSION
            || config.fps == 0
            || config.fps > MAX_ENCODER_FPS
            || config.bitrate_kbps == 0
            || config.bitrate_kbps > MAX_ENCODER_BITRATE_KBPS
            || config.segment_frames == 0
            || config.segment_frames > MAX_ENCODER_SEGMENT_FRAMES
        {
            return Err(EncoderProcessError::new(
                "invalid_argument",
                "invalid encoder parameters",
            ));
        }
        let transport_mode = if transport_mode == EncoderTransport::default() {
            let width = u32::try_from(config.width).unwrap_or(u32::MAX);
            let height = u32::try_from(config.height).unwrap_or(u32::MAX);
            EncoderTransport::ShmRing(ShmRingConfig::for_dimensions(width, height))
        } else {
            transport_mode
        };
        if let EncoderTransport::ShmRing(shm_cfg) = transport_mode {
            shm_cfg.validate()?;
            let min_capacity = min_shm_slot_capacity(config.width, config.height)?;
            if (shm_cfg.slot_capacity as usize) < min_capacity {
                return Err(EncoderProcessError::new(
                    "invalid_shm_config",
                    format!(
                        "SHM ring slot_capacity ({}) is smaller than minimum bitstream buffer ({min_capacity}) for {}x{}",
                        shm_cfg.slot_capacity, config.width, config.height
                    ),
                ));
            }
        }
        let base_args = vec![
            "--out-dir".to_owned(),
            config.out_dir.to_string_lossy().into_owned(),
            "--path-prefix".to_owned(),
            config.path_prefix.to_owned(),
            "--width".to_owned(),
            config.width.to_string(),
            "--height".to_owned(),
            config.height.to_string(),
            "--fps".to_owned(),
            config.fps.to_string(),
            "--bitrate-kbps".to_owned(),
            config.bitrate_kbps.to_string(),
            "--segment-frames".to_owned(),
            config.segment_frames.to_string(),
        ];
        let shm_slot_capacity = match transport_mode {
            EncoderTransport::ShmRing(shm_cfg) => shm_cfg.slot_capacity,
            EncoderTransport::StdinPipe => 0,
        };
        Ok(Self {
            executable: config.executable.to_path_buf(),
            args: base_args.clone(),
            base_args,
            fps: config.fps,
            segment_frames: config.segment_frames,
            base_intra_period: None,
            intra_period: None,
            min_qp: None,
            max_qp: None,
            intra_qp: None,
            initial_qp: None,
            transport_mode,
            persistent: false,
            sync_dir: true,
            fdatasync_every_fragments: 1,
            session_active: false,
            eof_signaled: false,
            shm_slot_capacity,
            shared: Arc::new(SharedProcess::new(false)),
            child: None,
            exit_status: None,
            control_stdin: None,
            active_transport: None,
            reader: None,
            stderr_reader: None,
            submitted: 0,
        })
    }

    /// Create a persistent warm-standby `miro-ego-encoder --persistent` worker reusing a single
    /// `MEGO_SHM` ring across consecutive recording sessions (holding zero `/data` FDs while idle).
    pub fn new_persistent(config: WarmEncoderConfig) -> Result<Self, EncoderProcessError> {
        validate_warm_encoder_config(&config)?;
        let base_args = vec![
            "--persistent".to_owned(),
            "--width".to_owned(),
            config.width.to_string(),
            "--height".to_owned(),
            config.height.to_string(),
            "--fps".to_owned(),
            config.fps.to_string(),
            "--bitrate-kbps".to_owned(),
            config.bitrate_kbps.to_string(),
            "--video-layout".to_owned(),
            config.video_layout.clone(),
            "--codec".to_owned(),
            config.codec.clone(),
            "--rc-mode".to_owned(),
            config.rc_mode.clone(),
            "--intra-period".to_owned(),
            config.intra_period.to_string(),
            "--min-qp".to_owned(),
            config.min_qp.to_string(),
            "--max-qp".to_owned(),
            config.max_qp.to_string(),
            "--intra-qp".to_owned(),
            config.intra_qp.to_string(),
            "--initial-qp".to_owned(),
            config.initial_qp.to_string(),
            "--vbv-ms".to_owned(),
            config.vbv_ms.to_string(),
        ];
        Ok(Self {
            executable: config.executable,
            args: base_args.clone(),
            base_args,
            fps: config.fps,
            segment_frames: 0,
            base_intra_period: Some(config.intra_period),
            intra_period: Some(config.intra_period),
            min_qp: Some(config.min_qp),
            max_qp: Some(config.max_qp),
            intra_qp: Some(config.intra_qp),
            initial_qp: Some(config.initial_qp),
            transport_mode: EncoderTransport::ShmRing(config.shm_config),
            persistent: true,
            sync_dir: true,
            fdatasync_every_fragments: 1,
            session_active: false,
            eof_signaled: false,
            shm_slot_capacity: config.shm_config.slot_capacity,
            shared: Arc::new(SharedProcess::new(true)),
            child: None,
            exit_status: None,
            control_stdin: None,
            active_transport: None,
            reader: None,
            stderr_reader: None,
            submitted: 0,
        })
    }

    pub fn with_transport_and_intra_period(
        config: EncoderConfig<'_>,
        intra_period: u64,
        transport_mode: EncoderTransport,
    ) -> Result<Self, EncoderProcessError> {
        if intra_period > MAX_ENCODER_INTRA_PERIOD {
            return Err(EncoderProcessError::new(
                "invalid_argument",
                "intra_period must be in 0..=300",
            ));
        }
        let mut proc = Self::with_transport(config, transport_mode)?;
        proc.base_intra_period = Some(intra_period);
        proc.intra_period = Some(intra_period);
        proc.validate_segment_gop()?;
        proc.base_args.push("--intra-period".to_owned());
        proc.base_args.push(intra_period.to_string());
        proc.args = proc.base_args.clone();
        Ok(proc)
    }

    pub fn set_fmp4_options(
        &mut self,
        output_file: &str,
        fragment_frames: u64,
        timescale: u32,
        audio_tracks: u8,
    ) -> Result<(), EncoderProcessError> {
        if self.child.is_some()
            || !is_valid_output_filename(output_file)
            || timescale == 0
            || timescale > MAX_ENCODER_TIMESCALE
            || audio_tracks > 1
            || (audio_tracks > 0 && timescale != SYNCED_AUDIO_TIMESCALE)
        {
            return Err(EncoderProcessError::new(
                "invalid_argument",
                "invalid fMP4 encoder options",
            ));
        }
        let eff_frag = if fragment_frames > 0 {
            fragment_frames
        } else {
            self.segment_frames
        };
        let eff_gop = self.intra_period.filter(|&p| p > 0).unwrap_or(self.fps);
        if eff_frag > 0 && (eff_gop == 0 || eff_frag % eff_gop != 0) {
            return Err(EncoderProcessError::new(
                "invalid_argument",
                format!(
                    "fragment_frames ({eff_frag}) must be a multiple of effective intra_period ({eff_gop})"
                ),
            ));
        }
        self.segment_frames = eff_frag;
        let updates = [
            ("--output-file", output_file.to_owned()),
            ("--fragment-frames", eff_frag.to_string()),
            ("--segment-frames", eff_frag.to_string()),
            ("--timescale", timescale.to_string()),
            ("--audio-tracks", audio_tracks.to_string()),
        ];
        for (flag, val) in updates {
            upsert_flag_pair(&mut self.base_args, flag, &val);
            upsert_flag_pair(&mut self.args, flag, &val);
        }
        Ok(())
    }

    pub fn set_imu_sidecar(
        &mut self,
        imu_sidecar: Option<&str>,
    ) -> Result<(), EncoderProcessError> {
        if self.child.is_some() {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "encoder imu_sidecar cannot be changed after spawn",
            ));
        }
        if self.persistent {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "persistent encoder imu_sidecar is configured per session via PersistentSessionConfig",
            ));
        }
        match imu_sidecar {
            Some(name) if !name.is_empty() => {
                if !is_valid_output_filename(name) {
                    return Err(EncoderProcessError::new(
                        "invalid_argument",
                        "invalid imu_sidecar filename",
                    ));
                }
                upsert_flag_pair(&mut self.base_args, "--imu-sidecar", name);
                upsert_flag_pair(&mut self.args, "--imu-sidecar", name);
            }
            _ => {
                remove_flag_pair(&mut self.base_args, "--imu-sidecar");
                remove_flag_pair(&mut self.args, "--imu-sidecar");
            }
        }
        Ok(())
    }

    /// Controls whether a one-shot `miro-ego-encoder` process fsyncs/syncfs `out_dir` on seal.
    /// Defaults to `true`. When `false`, passes `--no-dir-sync` (keeping `fdatasync(out_fd)` on
    /// `session.mp4` while skipping the parent directory sync).
    pub fn set_sync_dir(&mut self, sync_dir: bool) -> Result<(), EncoderProcessError> {
        if self.child.is_some() {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "encoder sync_dir cannot be changed after spawn",
            ));
        }
        if self.persistent {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "persistent encoder sync_dir is configured per session via PersistentSessionConfig::with_sync_dir",
            ));
        }
        self.sync_dir = sync_dir;
        Ok(())
    }

    /// Builder-style variant of [`EncoderProcess::set_sync_dir`] for one-shot encoders.
    pub fn with_sync_dir(mut self, sync_dir: bool) -> Result<Self, EncoderProcessError> {
        self.set_sync_dir(sync_dir)?;
        Ok(self)
    }

    pub fn sync_dir(&self) -> bool {
        self.sync_dir
    }

    /// Controls how frequently a one-shot `miro-ego-encoder` process calls `fdatasync(out_fd)`
    /// while streaming fragments (`1` = every fragment, default; `2..=60` = every N fragments).
    /// Final seal always performs `fdatasync(out_fd)` regardless of cadence.
    pub fn set_fdatasync_every_fragments(&mut self, every: u32) -> Result<(), EncoderProcessError> {
        if self.child.is_some() {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "encoder fdatasync_every_fragments cannot be changed after spawn",
            ));
        }
        if self.persistent {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "persistent encoder fdatasync_every_fragments is configured per session via PersistentSessionConfig::with_fdatasync_every_fragments",
            ));
        }
        if !(1..=MAX_FDATASYNC_EVERY_FRAGMENTS).contains(&every) {
            return Err(EncoderProcessError::new(
                "invalid_argument",
                format!("fdatasync_every_fragments must be in 1..={MAX_FDATASYNC_EVERY_FRAGMENTS}"),
            ));
        }
        self.fdatasync_every_fragments = every;
        Ok(())
    }

    /// Builder-style variant of [`EncoderProcess::set_fdatasync_every_fragments`] for one-shot encoders.
    pub fn with_fdatasync_every_fragments(
        mut self,
        every: u32,
    ) -> Result<Self, EncoderProcessError> {
        self.set_fdatasync_every_fragments(every)?;
        Ok(self)
    }

    pub fn fdatasync_every_fragments(&self) -> u32 {
        self.fdatasync_every_fragments
    }

    fn validate_qp_bounds(&self) -> Result<(), EncoderProcessError> {
        validate_effective_qp_bounds(self.min_qp, self.max_qp, self.intra_qp, self.initial_qp)
    }

    fn validate_segment_gop(&self) -> Result<(), EncoderProcessError> {
        let effective_gop = self.intra_period.filter(|&p| p > 0).unwrap_or(self.fps);
        if self.segment_frames > 0
            && (effective_gop == 0 || self.segment_frames % effective_gop != 0)
        {
            return Err(EncoderProcessError::new(
                "invalid_argument",
                format!(
                    "segment_frames ({}) must be a multiple of effective intra_period ({effective_gop})",
                    self.segment_frames
                ),
            ));
        }
        Ok(())
    }

    pub fn transport_mode(&self) -> EncoderTransport {
        self.transport_mode
    }

    pub fn abort_handle(&self) -> EncoderAbortHandle {
        EncoderAbortHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    pub fn is_persistent(&self) -> bool {
        self.persistent
    }

    /// Lock-free cumulative byte counter updated from `fragment` and `sealed` events for the
    /// active recording session (reset to `0` at the start of each session).
    pub fn bytes_written_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.shared.bytes_written)
    }

    /// Returns `true` if the child encoder process is currently running and its event stream
    /// has not closed.
    pub fn is_alive(&mut self) -> bool {
        let Some(child) = self.child.as_mut() else {
            return false;
        };
        let closed = self
            .shared
            .state
            .lock()
            .map(|state| state.closed)
            .unwrap_or(true);
        if closed {
            return false;
        }
        let mut pgid_guard = self.shared.live_pgid.lock().ok();
        match child.try_wait() {
            Ok(None) => true,
            Ok(Some(status)) => {
                self.exit_status = Some(status);
                if let Some(guard) = pgid_guard.as_mut() {
                    **guard = None;
                }
                false
            }
            Err(_) => false,
        }
    }

    fn was_ready(&self) -> bool {
        self.shared
            .state
            .lock()
            .map(|state| state.ready)
            .unwrap_or(false)
    }

    /// Reap a persistent encoder that closed stdout or exited before emitting `{"event":"ready"}`
    /// without prematurely SIGKILLing it, so an older binary's exit status 2 / usage error for
    /// `--persistent` is accurately classified as [`PERSISTENT_UNSUPPORTED_CODE`].
    fn finish_persistent_pre_ready_exit(&mut self) -> Option<EncoderProcessError> {
        if !self.persistent || self.was_ready() {
            return None;
        }
        let _ = self.control_stdin.take();
        let status = if let Some(status) = self.exit_status {
            let _ = self.child.take();
            Some(status)
        } else if let Some(mut child) = self.child.take() {
            match wait_child_and_clear_pgid(&mut child, &self.shared, ABORT_WAIT_TIMEOUT) {
                Ok(Some(status)) => {
                    self.exit_status = Some(status);
                    Some(status)
                }
                Ok(None) | Err(_) => {
                    self.child = Some(child);
                    self.shutdown_hard();
                    return None;
                }
            }
        } else {
            None
        };
        let _ = self.active_transport.take();
        if let Ok(mut state) = self.shared.state.lock() {
            state.wake_done_fd = None;
        }
        let _ = self.join_readers();
        self.session_active = false;
        self.eof_signaled = false;

        let (has_protocol_failure, stderr_text) = self
            .shared
            .state
            .lock()
            .ok()
            .map(|state| (state.failure.is_some(), state.stderr_snippet()))
            .unwrap_or((false, None));
        if has_protocol_failure {
            return None;
        }
        let exit_code = status.and_then(|st| st.code());
        if is_persistent_unsupported_exit(exit_code, stderr_text.as_deref()) {
            let detail = match exit_code {
                Some(code) => {
                    format!("encoder rejected --persistent mode before ready (exit status {code})")
                }
                None => "encoder rejected --persistent mode before ready".to_owned(),
            };
            return Some(EncoderProcessError::new(
                PERSISTENT_UNSUPPORTED_CODE,
                self.with_stderr(detail),
            ));
        }
        None
    }

    /// Spawn the encoder child process and event/stderr reader threads without blocking on
    /// `{"event":"ready"}`. Follow with [`EncoderProcess::wait_ready`] before submitting frames.
    pub fn spawn_async(&mut self) -> Result<(), EncoderProcessError> {
        if self.child.is_some() {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "encoder child can only be started once",
            ));
        }
        if !self.persistent {
            self.validate_segment_gop()?;
            self.validate_qp_bounds()?;
        }
        self.submitted = 0;
        self.session_active = false;
        self.eof_signaled = false;
        self.exit_status = None;
        self.shared.aborted.store(false, Ordering::Release);
        self.shared
            .shutdown_requested
            .store(false, Ordering::Release);
        self.shared.bytes_written.store(0, Ordering::Release);
        if let Ok(mut pgid) = self.shared.live_pgid.lock() {
            *pgid = None;
        }
        {
            let mut state = self.shared.state.lock().map_err(|_| {
                EncoderProcessError::new("encoder_failed", "encoder process mutex is poisoned")
            })?;
            *state = ProcessState::new();
        }

        let mut command = Command::new(&self.executable);
        command.args(&self.args);
        if !self.persistent && !self.sync_dir {
            command.arg("--no-dir-sync");
        }
        if !self.persistent && self.fdatasync_every_fragments > 1 {
            command.arg("--fdatasync-every-fragments");
            command.arg(self.fdatasync_every_fragments.to_string());
        }
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        command.process_group(0);

        let (shm_producer, wake_done_fd) = match self.transport_mode {
            EncoderTransport::ShmRing(shm_config) => {
                let producer = ShmRingProducer::create(shm_config)?;
                let wake_fd = producer.clone_done_wakeup_fd()?;
                let shm_fd = producer.shm_raw_fd();
                let kick_fd = producer.kick_raw_fd();
                let done_fd = producer.done_raw_fd();
                command.args([
                    "--shm-fd".to_owned(),
                    shm_fd.to_string(),
                    "--kick-fd".to_owned(),
                    kick_fd.to_string(),
                    "--done-fd".to_owned(),
                    done_fd.to_string(),
                ]);
                if self.persistent {
                    command.stdin(Stdio::piped());
                } else {
                    command.stdin(Stdio::null());
                }
                // SAFETY: `pre_exec` runs only async-signal-safe `libc::fcntl(fd, F_SETFD, 0)`
                // on the three descriptors explicitly passed to the child process so the parent
                // retains `FD_CLOEXEC` for every other fork/exec.
                unsafe {
                    command.pre_exec(move || {
                        for fd in [shm_fd, kick_fd, done_fd] {
                            if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                        }
                        Ok(())
                    });
                }
                (Some(producer), Some(wake_fd))
            }
            EncoderTransport::StdinPipe => {
                let wake_fd = create_eventfd()?;
                command.stdin(Stdio::piped());
                (None, Some(wake_fd))
            }
        };

        let mut child = spawn_with_etxtbsy_retry(&mut command).map_err(|error| {
            EncoderProcessError::new(
                "encoder_unavailable",
                format!("failed to spawn encoder: {error}"),
            )
        })?;
        if let Ok(pid) = i32::try_from(child.id()) {
            if pid > 0 {
                if let Ok(mut guard) = self.shared.live_pgid.lock() {
                    *guard = Some(pid);
                }
            }
        }
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let stdin = child.stdin.take();
        self.child = Some(child);

        {
            let mut state = self.shared.state.lock().map_err(|_| {
                EncoderProcessError::new("encoder_failed", "encoder process mutex is poisoned")
            })?;
            state.wake_done_fd = wake_done_fd;
            if stderr.is_none() {
                state.stderr_closed = true;
            }
        }

        self.active_transport = match shm_producer {
            Some(producer) => {
                if self.persistent {
                    let Some(ctrl_pipe) = stdin else {
                        self.shutdown_hard();
                        return Err(EncoderProcessError::new(
                            "encoder_failed",
                            "unable to open persistent encoder control stdin",
                        ));
                    };
                    self.control_stdin = Some(ctrl_pipe);
                }
                Some(ActiveTransport::ShmRing(producer))
            }
            None => match stdin {
                Some(pipe) => {
                    if let Err(error) = set_fd_nonblocking(pipe.as_raw_fd()) {
                        self.abort();
                        return Err(EncoderProcessError::new(
                            "encoder_failed",
                            format!("failed to configure non-blocking encoder stdin: {error}"),
                        ));
                    }
                    Some(ActiveTransport::StdinPipe(pipe))
                }
                None => {
                    self.abort();
                    return Err(EncoderProcessError::new(
                        "encoder_failed",
                        "unable to open encoder stdin",
                    ));
                }
            },
        };

        let Some(stdout) = stdout else {
            self.shutdown_hard();
            return Err(EncoderProcessError::new(
                "encoder_failed",
                "unable to open encoder stdout event stream",
            ));
        };
        let shared = Arc::clone(&self.shared);
        self.reader = Some(
            match thread::Builder::new()
                .name("encoder-events".to_owned())
                .spawn(move || {
                    read_events(stdout, shared);
                }) {
                Ok(handle) => handle,
                Err(error) => {
                    self.shutdown_hard();
                    return Err(EncoderProcessError::new(
                        "encoder_failed",
                        format!("failed to start encoder event thread: {error}"),
                    ));
                }
            },
        );
        if let Some(stderr) = stderr {
            let shared_err = Arc::clone(&self.shared);
            self.stderr_reader = Some(
                match thread::Builder::new()
                    .name("encoder-stderr".to_owned())
                    .spawn(move || {
                        read_stderr(stderr, shared_err);
                    }) {
                    Ok(handle) => handle,
                    Err(error) => {
                        self.shutdown_hard();
                        return Err(EncoderProcessError::new(
                            "encoder_failed",
                            format!("failed to start encoder stderr thread: {error}"),
                        ));
                    }
                },
            );
        }
        Ok(())
    }

    pub fn start(&mut self) -> Result<(), EncoderProcessError> {
        self.spawn_async()?;
        self.wait_ready()
    }

    /// Start a new recording session on an already-running persistent `miro-ego-encoder` worker.
    /// Reuses the existing `memfd` SHM ring after resetting indices/flags and returns whether the
    /// worker hit pre-warmed Hobot JPU/VPU codecs (`true`) or reconfigured them (`false`).
    pub fn start_session(
        &mut self,
        session: &PersistentSessionConfig,
    ) -> Result<bool, EncoderProcessError> {
        if !self.persistent {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "start_session requires a persistent encoder process",
            ));
        }
        validate_persistent_session_config(session)?;
        if self.child.is_none() {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "persistent encoder process not started",
            ));
        }
        if self.session_active {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "persistent encoder session already active",
            ));
        }
        let already_ready = {
            let state = self.shared.state.lock().map_err(|_| {
                EncoderProcessError::new("encoder_failed", "encoder process mutex is poisoned")
            })?;
            if state.closed {
                let was_ready = state.ready;
                drop(state);
                if !was_ready {
                    if let Some(err) = self.finish_persistent_pre_ready_exit() {
                        return Err(err);
                    }
                }
                self.shutdown_hard();
                return Err(EncoderProcessError::new(
                    "encoder_unexpected_eof",
                    self.with_stderr("persistent encoder exited before start_session"),
                ));
            }
            state.ready
        };
        if !already_ready {
            self.wait_ready()?;
        }
        if !self.is_alive() {
            self.shutdown_hard();
            return Err(EncoderProcessError::new(
                "encoder_unexpected_eof",
                self.with_stderr("persistent encoder exited before start_session"),
            ));
        }
        let min_cap = min_shm_slot_capacity(session.width, session.height)?;
        if (self.shm_slot_capacity as usize) < min_cap {
            return Err(EncoderProcessError::new(
                "invalid_shm_config",
                format!(
                    "SHM ring slot_capacity ({}) is smaller than minimum bitstream buffer ({min_cap}) for {}x{}",
                    self.shm_slot_capacity, session.width, session.height
                ),
            ));
        }

        match self.active_transport.as_mut() {
            Some(ActiveTransport::ShmRing(ring)) => {
                ring.reset_for_next_session()?;
            }
            _ => {
                return Err(EncoderProcessError::new(
                    "invalid_state",
                    "persistent encoder missing SHM ring",
                ));
            }
        }

        self.submitted = 0;
        self.eof_signaled = false;
        self.shared.aborted.store(false, Ordering::Release);
        self.shared.bytes_written.store(0, Ordering::Release);
        {
            let mut state = self.shared.state.lock().map_err(|_| {
                EncoderProcessError::new("encoder_failed", "encoder process mutex is poisoned")
            })?;
            if state.closed {
                let was_ready = state.ready;
                drop(state);
                if !was_ready {
                    if let Some(err) = self.finish_persistent_pre_ready_exit() {
                        return Err(err);
                    }
                }
                self.shutdown_hard();
                return Err(EncoderProcessError::new(
                    "encoder_unexpected_eof",
                    self.with_stderr("persistent encoder exited before start_session"),
                ));
            }
            state.reset_for_session();
        }

        let mut cmd_json = json!({
            "cmd": "start_session",
            "out_dir": session.out_dir.to_string_lossy(),
            "output_file": session.output_file,
            "imu_sidecar": session.imu_sidecar,
            "width": session.width,
            "height": session.height,
            "fps": session.fps,
            "bitrate_kbps": session.bitrate_kbps,
            "video_layout": session.video_layout,
            "fragment_frames": session.fragment_frames,
            "timescale": session.timescale,
            "audio_tracks": session.audio_tracks,
            "codec": session.codec,
            "rc_mode": session.rc_mode,
            "intra_period": session.intra_period,
            "min_qp": session.min_qp,
            "max_qp": session.max_qp,
            "intra_qp": session.intra_qp,
            "initial_qp": session.initial_qp,
            "vbv_ms": session.vbv_ms,
            "sync_dir": session.sync_dir,
        });
        if session.fdatasync_every_fragments != 1 {
            if let Some(obj) = cmd_json.as_object_mut() {
                obj.insert(
                    "fdatasync_every_fragments".to_owned(),
                    json!(session.fdatasync_every_fragments),
                );
            }
        }
        let mut line = serde_json::to_string(&cmd_json).map_err(|err| {
            EncoderProcessError::new(
                "invalid_argument",
                format!("failed to serialize start_session command: {err}"),
            )
        })?;
        line.push('\n');

        let write_result = match self.control_stdin.as_mut() {
            Some(stdin) => stdin
                .write_all(line.as_bytes())
                .and_then(|()| stdin.flush()),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "persistent encoder control stdin closed",
            )),
        };
        if let Err(error) = write_result {
            self.shutdown_hard();
            return Err(EncoderProcessError::new(
                "encoder_unexpected_eof",
                self.with_stderr(format!("failed writing start_session command: {error}")),
            ));
        }

        let deadline = Instant::now() + READY_TIMEOUT;
        let mut state = self.shared.state.lock().map_err(|_| {
            EncoderProcessError::new("encoder_failed", "encoder process mutex is poisoned")
        })?;
        while !state.session_ready && !state.closed && state.failure.is_none() {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let timeout = deadline.saturating_duration_since(now);
            let (next_state, wait_result) = self
                .shared
                .changed
                .wait_timeout(state, timeout)
                .map_err(|_| {
                    EncoderProcessError::new("encoder_failed", "encoder process mutex is poisoned")
                })?;
            state = next_state;
            if wait_result.timed_out() {
                break;
            }
        }
        if let Some(error) = state.failure.clone() {
            let closed = state.closed;
            drop(state);
            if closed {
                self.shutdown_hard();
            }
            return Err(error);
        }
        if !state.session_ready {
            let closed = state.closed;
            drop(state);
            self.shutdown_hard();
            return Err(EncoderProcessError::new(
                "encoder_unavailable",
                self.with_stderr(if closed {
                    "persistent encoder exited before session_ready"
                } else {
                    "persistent encoder timed out waiting for session_ready"
                }),
            ));
        }
        let warm_hit = state.last_warm_hit;
        drop(state);
        self.session_active = true;
        Ok(warm_hit)
    }

    /// Idempotently signal end-of-stream to the encoder so callers can kick codec drain and disk
    /// flush BEFORE stopping ALSA audio, then call [`EncoderProcess::finish_media`].
    pub fn signal_eof(&mut self) -> Result<(), EncoderProcessError> {
        if self.child.is_none() {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "encoder process not started",
            ));
        }
        if self.persistent && !self.session_active {
            return Ok(());
        }
        if self.eof_signaled {
            return Ok(());
        }
        self.eof_signaled = true;
        match self.active_transport.take() {
            Some(ActiveTransport::ShmRing(ring)) => {
                let res = ring.signal_eof();
                // Keep `ring` alive until child/session completes so mmap/fds remain valid.
                self.active_transport = Some(ActiveTransport::ShmRing(ring));
                res?;
            }
            Some(ActiveTransport::StdinPipe(stdin)) => {
                drop(stdin);
            }
            None => {}
        }
        Ok(())
    }

    pub fn configure(&mut self, args: &[String]) -> Result<(), EncoderProcessError> {
        if self.persistent {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "persistent encoder settings are configured per session via start_session",
            ));
        }
        if self.child.is_some() || args.len() % 2 != 0 {
            return Err(EncoderProcessError::new(
                "invalid_argument",
                "invalid encoder settings",
            ));
        }
        // Start from constructor defaults so reconfiguring never retains stale overrides or
        // duplicate CLI flags from an earlier `configure()` call.
        let mut next_intra_period = self.base_intra_period;
        let mut saw_intra_period = false;
        let mut next_min_qp: Option<u8> = None;
        let mut next_max_qp: Option<u8> = None;
        let mut next_intra_qp: Option<u8> = None;
        let mut next_initial_qp: Option<u8> = None;
        let mut overrides: Vec<(String, String)> = Vec::with_capacity(args.len() / 2);

        for pair in args.chunks_exact(2) {
            let flag = pair[0].as_str();
            let value = pair[1].as_str();
            if value.starts_with('-') {
                return Err(EncoderProcessError::new(
                    "invalid_argument",
                    "unsupported encoder setting",
                ));
            }
            match flag {
                "--codec" => {
                    if !matches!(value, "h264" | "hevc") {
                        return Err(EncoderProcessError::new(
                            "invalid_argument",
                            "unsupported codec value",
                        ));
                    }
                }
                "--rc-mode" => {
                    if !matches!(value, "cbr" | "vbr" | "fixqp" | "avbr") {
                        return Err(EncoderProcessError::new(
                            "invalid_argument",
                            "unsupported rc-mode value",
                        ));
                    }
                }
                "--video-layout" => {
                    if !matches!(value, "side-by-side" | "split-eyes") {
                        return Err(EncoderProcessError::new(
                            "invalid_argument",
                            "unsupported video-layout value",
                        ));
                    }
                }
                "--imu-sidecar" => {
                    if !is_valid_output_filename(value) {
                        return Err(EncoderProcessError::new(
                            "invalid_argument",
                            "invalid imu-sidecar filename",
                        ));
                    }
                }
                "--bitrate-kbps" => {
                    let kbps = value.parse::<u64>().map_err(|_| {
                        EncoderProcessError::new("invalid_argument", "invalid bitrate-kbps")
                    })?;
                    if !(1..=MAX_ENCODER_BITRATE_KBPS).contains(&kbps) {
                        return Err(EncoderProcessError::new(
                            "invalid_argument",
                            "bitrate-kbps out of range",
                        ));
                    }
                }
                "--min-qp" | "--max-qp" | "--intra-qp" | "--initial-qp" => {
                    let qp = value.parse::<u8>().map_err(|_| {
                        EncoderProcessError::new("invalid_argument", "invalid qp setting")
                    })?;
                    if qp > 51 {
                        return Err(EncoderProcessError::new(
                            "invalid_argument",
                            "qp setting must be in 0..=51",
                        ));
                    }
                    match flag {
                        "--min-qp" => next_min_qp = Some(qp),
                        "--max-qp" => next_max_qp = Some(qp),
                        "--intra-qp" => next_intra_qp = Some(qp),
                        "--initial-qp" => next_initial_qp = Some(qp),
                        _ => unreachable!(),
                    }
                }
                "--intra-period" => {
                    let period = value.parse::<u64>().map_err(|_| {
                        EncoderProcessError::new("invalid_argument", "invalid intra-period")
                    })?;
                    if period > MAX_ENCODER_INTRA_PERIOD {
                        return Err(EncoderProcessError::new(
                            "invalid_argument",
                            "intra-period must be in 0..=300",
                        ));
                    }
                    next_intra_period = Some(period);
                    saw_intra_period = true;
                }
                "--vbv-ms" => {
                    let vbv = value.parse::<u64>().map_err(|_| {
                        EncoderProcessError::new("invalid_argument", "invalid vbv-ms")
                    })?;
                    if !(1..=MAX_ENCODER_VBV_MS).contains(&vbv) {
                        return Err(EncoderProcessError::new(
                            "invalid_argument",
                            "vbv-ms must be in 1..=3000",
                        ));
                    }
                }
                _ => {
                    return Err(EncoderProcessError::new(
                        "invalid_argument",
                        "unsupported encoder setting",
                    ));
                }
            }
            if let Some(existing) = overrides.iter_mut().find(|(k, _)| k == flag) {
                existing.1 = value.to_owned();
            } else {
                overrides.push((flag.to_owned(), value.to_owned()));
            }
        }

        validate_effective_qp_bounds(next_min_qp, next_max_qp, next_intra_qp, next_initial_qp)?;

        if saw_intra_period || next_intra_period.is_some() {
            let effective_gop = next_intra_period.filter(|&p| p > 0).unwrap_or(self.fps);
            if self.segment_frames > 0
                && (effective_gop == 0 || self.segment_frames % effective_gop != 0)
            {
                return Err(EncoderProcessError::new(
                    "invalid_argument",
                    format!(
                        "segment_frames ({}) must be a multiple of effective intra_period ({effective_gop})",
                        self.segment_frames
                    ),
                ));
            }
        }

        let mut merged_args = Vec::with_capacity(self.base_args.len() + overrides.len() * 2);
        for base_pair in self.base_args.chunks_exact(2) {
            if !overrides.iter().any(|(flag, _)| flag == &base_pair[0]) {
                merged_args.push(base_pair[0].clone());
                merged_args.push(base_pair[1].clone());
            }
        }
        for (flag, value) in overrides {
            merged_args.push(flag);
            merged_args.push(value);
        }

        self.intra_period = next_intra_period;
        self.min_qp = next_min_qp;
        self.max_qp = next_max_qp;
        self.intra_qp = next_intra_qp;
        self.initial_qp = next_initial_qp;
        self.args = merged_args;
        self.submitted = 0;
        self.shared.aborted.store(false, Ordering::Release);
        if let Ok(mut pgid) = self.shared.live_pgid.lock() {
            *pgid = None;
        }
        if let Ok(mut state) = self.shared.state.lock() {
            *state = ProcessState::new();
        }
        Ok(())
    }

    pub fn submit(&mut self, jpeg: &[u8]) -> Result<u64, EncoderProcessError> {
        let now_ns = monotonic_ns().unwrap_or(0);
        self.submit_frame(self.submitted, now_ns, jpeg)
    }

    pub fn submit_frame(
        &mut self,
        frame_seq: u64,
        host_monotonic_ns: u64,
        jpeg: &[u8],
    ) -> Result<u64, EncoderProcessError> {
        self.submit_frame_with_stop_check(frame_seq, host_monotonic_ns, jpeg, || false)
    }

    pub fn submit_frame_with_stop_check<F>(
        &mut self,
        frame_seq: u64,
        host_monotonic_ns: u64,
        jpeg: &[u8],
        mut stop_check: F,
    ) -> Result<u64, EncoderProcessError>
    where
        F: FnMut() -> bool,
    {
        if jpeg.is_empty() {
            return Err(EncoderProcessError::new(
                "invalid_argument",
                "encoder frame payload must not be empty",
            ));
        }
        if self.persistent && !self.session_active {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "persistent encoder session is not active",
            ));
        }
        self.raise_if_failed()?;
        let shared = &self.shared;
        let wake_fd = shared.wake_raw_fd();
        let transport = self.active_transport.as_mut().ok_or_else(|| {
            EncoderProcessError::new("invalid_state", "encoder process not started")
        })?;
        let written = match transport {
            ActiveTransport::ShmRing(ring) => {
                match ring.push_wait_with_backpressure_check(
                    frame_seq,
                    host_monotonic_ns,
                    0,
                    jpeg,
                    SHM_SUBMIT_TIMEOUT,
                    |is_full| {
                        shared.raise_if_failed()?;
                        if is_full && stop_check() {
                            return Err(EncoderProcessError::new(
                                "capture_stopped",
                                "capture stopped while encoder input was backpressured",
                            ));
                        }
                        Ok(())
                    },
                ) {
                    Ok(_) => u64::try_from(jpeg.len()).unwrap_or(u64::MAX),
                    Err(error) => {
                        shared.raise_if_failed()?;
                        return Err(error);
                    }
                }
            }
            ActiveTransport::StdinPipe(stdin) => {
                let mut check_error: Option<EncoderProcessError> = None;
                match session_io::write_encoder_frame_nonblocking(
                    stdin.as_raw_fd(),
                    wake_fd,
                    jpeg,
                    SHM_SUBMIT_TIMEOUT,
                    |mid_frame, would_block| {
                        if let Err(causal) = shared.raise_if_failed() {
                            check_error = Some(causal);
                            return Err(session_io::SessionIoError {
                                code: "write_failed",
                                message: "encoder process failed".to_owned(),
                            });
                        }
                        if would_block && !mid_frame && stop_check() {
                            check_error = Some(EncoderProcessError::new(
                                "capture_stopped",
                                "capture stopped while encoder stdin pipe was backpressured",
                            ));
                            return Err(session_io::SessionIoError {
                                code: "write_failed",
                                message: "capture stopped".to_owned(),
                            });
                        }
                        Ok(())
                    },
                ) {
                    Ok(written) => written,
                    Err(error) => {
                        if let Some(captured) = check_error {
                            return Err(captured);
                        }
                        // Prefer the helper's causal error over the subsequent EPIPE.
                        shared.raise_if_failed()?;
                        return Err(error.into());
                    }
                }
            }
        };
        self.submitted = self.submitted.checked_add(1).ok_or_else(|| {
            EncoderProcessError::new(
                "counter_overflow",
                "encoder submitted frame count overflowed",
            )
        })?;
        Ok(written)
    }

    pub fn submit_sync_bundle_with_stop_check<F>(
        &mut self,
        bundle: SyncSlotBundle<'_>,
        mut stop_check: F,
    ) -> Result<u64, EncoderProcessError>
    where
        F: FnMut() -> bool,
    {
        if bundle.jpeg.is_empty() {
            return Err(EncoderProcessError::new(
                "invalid_argument",
                "encoder frame payload must not be empty",
            ));
        }
        if self.persistent && !self.session_active {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "persistent encoder session is not active",
            ));
        }
        self.raise_if_failed()?;
        let shared = &self.shared;
        let wake_fd = shared.wake_raw_fd();
        let transport = self.active_transport.as_mut().ok_or_else(|| {
            EncoderProcessError::new("invalid_state", "encoder process not started")
        })?;
        let written = match transport {
            ActiveTransport::ShmRing(ring) => {
                match ring.push_bundle_wait_with_backpressure_check(
                    bundle,
                    SHM_SUBMIT_TIMEOUT,
                    |is_full| {
                        shared.raise_if_failed()?;
                        if is_full && stop_check() {
                            return Err(EncoderProcessError::new(
                                "capture_stopped",
                                "capture stopped while encoder input was backpressured",
                            ));
                        }
                        Ok(())
                    },
                ) {
                    Ok(_) => u64::try_from(bundle.jpeg.len()).unwrap_or(u64::MAX),
                    Err(error) => {
                        shared.raise_if_failed()?;
                        return Err(error);
                    }
                }
            }
            ActiveTransport::StdinPipe(stdin) => {
                let mut check_error: Option<EncoderProcessError> = None;
                match session_io::write_encoder_frame_nonblocking(
                    stdin.as_raw_fd(),
                    wake_fd,
                    bundle.jpeg,
                    SHM_SUBMIT_TIMEOUT,
                    |mid_frame, would_block| {
                        if let Err(causal) = shared.raise_if_failed() {
                            check_error = Some(causal);
                            return Err(session_io::SessionIoError {
                                code: "write_failed",
                                message: "encoder process failed".to_owned(),
                            });
                        }
                        if would_block && !mid_frame && stop_check() {
                            check_error = Some(EncoderProcessError::new(
                                "capture_stopped",
                                "capture stopped while encoder stdin pipe was backpressured",
                            ));
                            return Err(session_io::SessionIoError {
                                code: "write_failed",
                                message: "capture stopped".to_owned(),
                            });
                        }
                        Ok(())
                    },
                ) {
                    Ok(written) => written,
                    Err(error) => {
                        if let Some(captured) = check_error {
                            return Err(captured);
                        }
                        shared.raise_if_failed()?;
                        return Err(error.into());
                    }
                }
            }
        };
        self.submitted = self.submitted.checked_add(1).ok_or_else(|| {
            EncoderProcessError::new(
                "counter_overflow",
                "encoder submitted frame count overflowed",
            )
        })?;
        Ok(written)
    }

    pub fn finish(&mut self, timeout: Duration) -> Result<Vec<SegmentEvent>, EncoderProcessError> {
        self.finish_internal(timeout)?;
        Ok(self.segments())
    }

    pub fn finish_media(
        &mut self,
        timeout: Duration,
    ) -> Result<EncoderMediaOutcome, EncoderProcessError> {
        self.finish_internal(timeout)?;
        Ok(EncoderMediaOutcome {
            fragments: self.fragments(),
            sealed: self.sealed(),
        })
    }

    fn finish_internal(&mut self, timeout: Duration) -> Result<(), EncoderProcessError> {
        if timeout.is_zero() {
            return Err(EncoderProcessError::new(
                "invalid_argument",
                "finish timeout must be positive",
            ));
        }
        if self.child.is_none() {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "encoder process not started",
            ));
        }
        if self.persistent {
            return self.finish_persistent_session(timeout);
        }
        // Idempotently signal EOF to the encoder (no-op if caller already called signal_eof()).
        let _ = self.signal_eof();
        let status = {
            let child = self.child.as_mut().ok_or_else(|| {
                EncoderProcessError::new("invalid_state", "encoder process not started")
            })?;
            wait_child_and_clear_pgid(child, &self.shared, timeout).map_err(|error| {
                EncoderProcessError::new("encoder_failed", format!("wait encoder failed: {error}"))
            })?
        };
        let Some(status) = status else {
            let pre_abort_failure = self.failure();
            self.abort();
            if let Some(failure) = pre_abort_failure {
                return Err(failure);
            }
            if let Some(failure) = self.failure().filter(|err| err.code != "encoder_aborted") {
                return Err(failure);
            }
            return Err(EncoderProcessError::new(
                "encoder_failed",
                self.with_stderr("encoder did not exit before timeout"),
            ));
        };
        let _ = self.active_transport.take();
        self.join_readers()?;
        self.raise_if_failed()?;
        if !status.success() {
            return Err(EncoderProcessError::new(
                "encoder_failed",
                self.with_stderr(format!("encoder exit code {}", status.code().unwrap_or(-1))),
            ));
        }
        Ok(())
    }

    fn finish_persistent_session(&mut self, timeout: Duration) -> Result<(), EncoderProcessError> {
        if !self.session_active {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "no active persistent encoder session",
            ));
        }
        let _ = self.signal_eof();
        let deadline = Instant::now() + timeout;
        let mut state = self.shared.state.lock().map_err(|_| {
            EncoderProcessError::new("encoder_failed", "encoder process mutex is poisoned")
        })?;
        while !state.saw_done && !state.closed {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            let (next_state, wait_result) = self
                .shared
                .changed
                .wait_timeout(state, remaining)
                .map_err(|_| {
                    EncoderProcessError::new("encoder_failed", "encoder process mutex is poisoned")
                })?;
            state = next_state;
            if wait_result.timed_out() {
                break;
            }
        }
        if state.saw_done {
            let closed = state.closed;
            let failure = state.failure.clone();
            drop(state);
            self.session_active = false;
            self.eof_signaled = false;
            if closed {
                // Worker exited cleanly right after emitting `sealed` + `done` (e.g. on SIGTERM):
                // reap the exited child so the next session respawns cleanly without discarding
                // this already-sealed recording.
                self.shutdown_hard();
            }
            if let Some(err) = failure {
                return Err(err);
            }
            if self.shared.aborted.load(Ordering::Acquire) {
                return Err(EncoderProcessError::new(
                    "encoder_aborted",
                    "encoder process was aborted",
                ));
            }
            return Ok(());
        }
        let pre_failure = state.effective_failure();
        drop(state);
        self.shutdown_hard();
        if let Some(failure) = pre_failure {
            return Err(failure);
        }
        if let Some(failure) = self.failure().filter(|err| err.code != "encoder_aborted") {
            return Err(failure);
        }
        Err(EncoderProcessError::new(
            "encoder_failed",
            self.with_stderr("persistent encoder session did not finish before timeout"),
        ))
    }

    pub fn abort(&mut self) {
        if self.persistent {
            self.abort_persistent_session(ABORT_WAIT_TIMEOUT);
        } else {
            self.abort_with_timeout(ABORT_WAIT_TIMEOUT);
        }
    }

    fn abort_persistent_session(&mut self, wait_timeout: Duration) {
        if !self.session_active {
            if self.child.is_some() && !self.is_alive() {
                self.shutdown_hard();
            }
            return;
        }
        self.shared.signal_abort();
        let write_ok = self
            .control_stdin
            .as_mut()
            .and_then(|stdin| {
                stdin
                    .write_all(b"{\"cmd\":\"abort_session\"}\n")
                    .and_then(|()| stdin.flush())
                    .ok()
            })
            .is_some();
        if !write_ok {
            if let Some(ActiveTransport::ShmRing(ring)) = self.active_transport.as_ref() {
                let _ = ring.signal_eof();
            }
        }
        if write_ok {
            let deadline = Instant::now() + wait_timeout;
            let mut clean_abort = false;
            if let Ok(mut state) = self.shared.state.lock() {
                loop {
                    if state.saw_done && !state.closed {
                        clean_abort = true;
                        break;
                    }
                    if state.closed {
                        break;
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    match self.shared.changed.wait_timeout(state, remaining) {
                        Ok((next_state, wait_result)) => {
                            state = next_state;
                            if wait_result.timed_out() {
                                if state.saw_done && !state.closed {
                                    clean_abort = true;
                                }
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            if clean_abort {
                self.session_active = false;
                self.eof_signaled = false;
                return;
            }
        }
        // Escalate to SIGKILL + process-group reap if the persistent worker hung or died.
        self.shutdown_hard();
    }

    /// Gracefully shut down a persistent encoder worker (releasing Hobot codecs and SHM ring),
    /// escalating to SIGKILL if it fails to exit within `ABORT_WAIT_TIMEOUT`. For one-shot
    /// encoders, behaves identically to [`EncoderProcess::abort`].
    pub fn shutdown(&mut self) {
        if !self.persistent {
            self.abort();
            return;
        }
        if self.child.is_none() {
            let _ = self.control_stdin.take();
            let _ = self.active_transport.take();
            let _ = self.join_readers();
            self.session_active = false;
            self.eof_signaled = false;
            return;
        }
        self.shared
            .shutdown_requested
            .store(true, Ordering::Release);
        if let Some(mut stdin) = self.control_stdin.take() {
            let _ = stdin.write_all(b"{\"cmd\":\"shutdown\"}\n");
            let _ = stdin.flush();
            drop(stdin);
        }
        if self.session_active {
            if let Some(ActiveTransport::ShmRing(ring)) = self.active_transport.as_ref() {
                let _ = ring.signal_eof();
            }
        }
        if let Some(mut child) = self.child.take() {
            match wait_child_and_clear_pgid(&mut child, &self.shared, ABORT_WAIT_TIMEOUT) {
                Ok(Some(_)) => {
                    let _ = self.active_transport.take();
                    if let Ok(mut state) = self.shared.state.lock() {
                        state.wake_done_fd = None;
                    }
                    let _ = self.join_readers();
                    self.session_active = false;
                    self.eof_signaled = false;
                    return;
                }
                Ok(None) | Err(_) => {
                    self.child = Some(child);
                }
            }
        }
        self.shutdown_hard();
    }

    fn shutdown_hard(&mut self) {
        self.shared
            .shutdown_requested
            .store(true, Ordering::Release);
        let _ = self.control_stdin.take();
        self.abort_with_timeout(ABORT_WAIT_TIMEOUT);
        self.session_active = false;
        self.eof_signaled = false;
    }

    fn abort_with_timeout(&mut self, wait_timeout: Duration) {
        if let Some(ActiveTransport::ShmRing(ring)) = self.active_transport.as_ref() {
            let _ = ring.signal_eof();
        }
        self.shared.signal_abort();
        self.shared.kill_process_group();
        let mut child_reaped = true;
        if let Some(mut child) = self.child.take() {
            match wait_child_and_clear_pgid(&mut child, &self.shared, wait_timeout) {
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => {
                    // Uninterruptible kernel D-state child cannot be waited forever on close;
                    // hand `child` to a detached background reaper so zombie PIDs never leak.
                    child_reaped = false;
                    spawn_detached_child_reaper(child, Arc::clone(&self.shared));
                }
            }
        }
        let _ = self.control_stdin.take();
        let _ = self.active_transport.take();
        if let Ok(mut state) = self.shared.state.lock() {
            state.wake_done_fd = None;
        }
        if child_reaped {
            let _ = self.join_readers();
        } else {
            // Child pipes may remain open until kernel unblocks; detach reader handles.
            self.reader.take();
            self.stderr_reader.take();
        }
    }

    pub fn segments(&self) -> Vec<SegmentEvent> {
        match self.shared.state.lock() {
            Ok(state) => state.segments.clone(),
            Err(_) => Vec::new(),
        }
    }

    pub fn segments_since(&self, offset: usize) -> Result<Vec<SegmentEvent>, EncoderProcessError> {
        let state = self.shared.state.lock().map_err(|_| {
            EncoderProcessError::new("encoder_failed", "encoder process mutex is poisoned")
        })?;
        let tail = state.segments.get(offset..).ok_or_else(|| {
            EncoderProcessError::new("segment_invalid", "encoder segment list regressed")
        })?;
        Ok(tail.to_vec())
    }

    pub fn fragments(&self) -> Vec<FragmentEvent> {
        match self.shared.state.lock() {
            Ok(state) => state.fragments.clone(),
            Err(_) => Vec::new(),
        }
    }

    pub fn fragments_since(
        &self,
        offset: usize,
    ) -> Result<Vec<FragmentEvent>, EncoderProcessError> {
        let state = self.shared.state.lock().map_err(|_| {
            EncoderProcessError::new("encoder_failed", "encoder process mutex is poisoned")
        })?;
        let tail = state.fragments.get(offset..).ok_or_else(|| {
            EncoderProcessError::new("segment_invalid", "encoder fragment list regressed")
        })?;
        Ok(tail.to_vec())
    }

    pub fn sealed(&self) -> Option<SealedMediaEvent> {
        self.shared
            .state
            .lock()
            .ok()
            .and_then(|state| state.sealed.clone())
    }

    pub fn stats(&self) -> BTreeMap<String, i64> {
        match self.shared.state.lock() {
            Ok(state) => state.stats.clone(),
            Err(_) => BTreeMap::new(),
        }
    }

    pub fn failure(&self) -> Option<EncoderProcessError> {
        self.shared.state.lock().ok()?.effective_failure()
    }

    pub fn submitted_frames(&self) -> u64 {
        self.submitted
    }

    fn with_stderr(&self, message: impl Into<String>) -> String {
        let base = message.into();
        let snippet = self
            .shared
            .state
            .lock()
            .ok()
            .and_then(|state| state.stderr_snippet());
        match snippet {
            Some(stderr) => format!("{base}; stderr={stderr}"),
            None => base,
        }
    }

    pub fn wait_ready(&mut self) -> Result<(), EncoderProcessError> {
        if self.child.is_none() {
            return Err(EncoderProcessError::new(
                "invalid_state",
                "encoder process not started",
            ));
        }
        let deadline = Instant::now() + READY_TIMEOUT;
        let mut state = self.shared.state.lock().map_err(|_| {
            EncoderProcessError::new("encoder_failed", "encoder process mutex is poisoned")
        })?;
        while !state.ready && !state.closed && state.failure.is_none() {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let timeout = deadline.saturating_duration_since(now);
            let (next_state, wait_result) = self
                .shared
                .changed
                .wait_timeout(state, timeout)
                .map_err(|_| {
                    EncoderProcessError::new("encoder_failed", "encoder process mutex is poisoned")
                })?;
            state = next_state;
            if wait_result.timed_out() {
                break;
            }
        }
        if let Some(error) = state.failure.clone() {
            drop(state);
            if self.persistent {
                self.shutdown_hard();
            } else {
                self.abort();
            }
            return Err(error);
        }
        if !state.ready {
            let closed = state.closed;
            drop(state);
            if self.persistent && closed {
                if let Some(err) = self.finish_persistent_pre_ready_exit() {
                    return Err(err);
                }
            }
            if self.persistent {
                self.shutdown_hard();
            } else {
                self.abort();
            }
            return Err(EncoderProcessError::new(
                "encoder_unavailable",
                self.with_stderr(if closed {
                    "encoder exited before ready"
                } else {
                    "encoder timed out waiting for ready"
                }),
            ));
        }
        Ok(())
    }

    fn raise_if_failed(&self) -> Result<(), EncoderProcessError> {
        self.shared.raise_if_failed()
    }

    fn join_readers(&mut self) -> Result<(), EncoderProcessError> {
        if let Some(stderr_reader) = self.stderr_reader.take() {
            let _ = stderr_reader.join();
        }
        if let Some(reader) = self.reader.take() {
            if reader.join().is_err() {
                return Err(EncoderProcessError::new(
                    "encoder_failed",
                    "encoder event thread panicked",
                ));
            }
        }
        if let Ok(mut state) = self.shared.state.lock() {
            state.wake_done_fd = None;
        }
        Ok(())
    }
}

impl Drop for EncoderProcess {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Manages a persistent warm-standby `miro-ego-encoder --persistent` worker and its reusable
/// 64 MiB `MEGO_SHM` ring across consecutive capture sessions.
///
/// - Zero `/data` file descriptors held during Idle standby (SafeSwap compliant).
/// - Automatic crash recovery: if the persistent worker exits, crashes, or hangs, the next
///   [`WarmEncoderManager::acquire_session`] transparently spawns a fresh persistent worker.
/// - Clean teardown via [`WarmEncoderManager::shutdown`] and `Drop`.
pub struct WarmEncoderManager {
    config: WarmEncoderConfig,
    worker: Mutex<Option<Arc<Mutex<EncoderProcess>>>>,
    persistent_unsupported: AtomicBool,
}

impl WarmEncoderManager {
    pub fn new(config: WarmEncoderConfig) -> Result<Self, EncoderProcessError> {
        validate_warm_encoder_config(&config)?;
        Ok(Self {
            config,
            worker: Mutex::new(None),
            persistent_unsupported: AtomicBool::new(false),
        })
    }

    /// Returns `true` once the configured encoder binary has rejected `--persistent` (exit status
    /// 2 / usage error before `ready`), signaling callers to use one-shot mode instead.
    pub fn is_persistent_unsupported(&self) -> bool {
        self.persistent_unsupported.load(Ordering::Acquire)
    }

    fn persistent_unsupported_error(&self) -> EncoderProcessError {
        EncoderProcessError::new(
            PERSISTENT_UNSUPPORTED_CODE,
            format!(
                "encoder binary {} does not support --persistent mode",
                self.config.executable.display()
            ),
        )
    }

    /// Spawn the persistent encoder worker in the background without blocking on `ready`.
    /// Subsequent [`WarmEncoderManager::acquire_session`] calls wait only for any remaining boot
    /// time (instant when already warm).
    pub fn spawn_prewarm(&self) -> Result<(), EncoderProcessError> {
        if self.is_persistent_unsupported() {
            return Err(self.persistent_unsupported_error());
        }
        let mut slot = self.worker.lock().map_err(|_| {
            EncoderProcessError::new("encoder_failed", "warm encoder manager mutex is poisoned")
        })?;
        if self.is_persistent_unsupported() {
            return Err(self.persistent_unsupported_error());
        }
        if let Some(existing) = slot.as_ref() {
            let existing = Arc::clone(existing);
            let mut unsupported_err = None;
            let alive = if let Ok(mut enc) = existing.lock() {
                if enc.is_alive() {
                    true
                } else {
                    if !enc.was_ready() {
                        unsupported_err = enc.finish_persistent_pre_ready_exit();
                    }
                    enc.shutdown();
                    false
                }
            } else {
                false
            };
            if alive {
                return Ok(());
            }
            *slot = None;
            if let Some(err) = unsupported_err {
                self.persistent_unsupported.store(true, Ordering::Release);
                return Err(err);
            }
        }
        let mut enc = EncoderProcess::new_persistent(self.config.clone())?;
        enc.spawn_async()?;
        *slot = Some(Arc::new(Mutex::new(enc)));
        Ok(())
    }

    /// Ensure a persistent encoder worker is spawned and ready (blocking until `{"event":"ready"}`).
    pub fn prewarm(&self) -> Result<(), EncoderProcessError> {
        if self.is_persistent_unsupported() {
            return Err(self.persistent_unsupported_error());
        }
        let mut slot = self.worker.lock().map_err(|_| {
            EncoderProcessError::new("encoder_failed", "warm encoder manager mutex is poisoned")
        })?;
        if self.is_persistent_unsupported() {
            return Err(self.persistent_unsupported_error());
        }
        if let Some(existing) = slot.as_ref() {
            let existing = Arc::clone(existing);
            let mut unsupported_err = None;
            if let Ok(mut enc) = existing.lock() {
                if enc.is_alive() {
                    match enc.wait_ready() {
                        Ok(()) => return Ok(()),
                        Err(err) if err.is_persistent_unsupported() => {
                            unsupported_err = Some(err);
                        }
                        Err(_) => {
                            enc.shutdown();
                        }
                    }
                } else {
                    if !enc.was_ready() {
                        unsupported_err = enc.finish_persistent_pre_ready_exit();
                    }
                    enc.shutdown();
                }
            }
            *slot = None;
            if let Some(err) = unsupported_err {
                self.persistent_unsupported.store(true, Ordering::Release);
                return Err(err);
            }
        }
        let mut enc = EncoderProcess::new_persistent(self.config.clone())?;
        if let Err(err) = enc.start() {
            if err.is_persistent_unsupported() {
                self.persistent_unsupported.store(true, Ordering::Release);
            }
            return Err(err);
        }
        *slot = Some(Arc::new(Mutex::new(enc)));
        Ok(())
    }

    /// Acquire the persistent encoder for a new recording session. Reuses the warm worker and
    /// 64 MiB SHM ring when alive and appropriately sized; lazily spawns or automatically
    /// recovers from a crashed/wedged worker otherwise.
    pub fn acquire_session(
        &self,
        session: &PersistentSessionConfig,
    ) -> Result<Arc<Mutex<EncoderProcess>>, EncoderProcessError> {
        if self.is_persistent_unsupported() {
            return Err(self.persistent_unsupported_error());
        }
        validate_persistent_session_config(session)?;
        let required_slot_cap = min_shm_slot_capacity(session.width, session.height)?;

        let mut slot = self.worker.lock().map_err(|_| {
            EncoderProcessError::new("encoder_failed", "warm encoder manager mutex is poisoned")
        })?;
        if self.is_persistent_unsupported() {
            return Err(self.persistent_unsupported_error());
        }

        if let Some(existing) = slot.as_ref() {
            let existing = Arc::clone(existing);
            let mut unsupported_err = None;
            let reused = match existing.lock() {
                Ok(mut enc) => {
                    if enc.session_active {
                        return Err(EncoderProcessError::new(
                            "invalid_state",
                            "persistent encoder session already active",
                        ));
                    }
                    if !enc.is_alive() {
                        if !enc.was_ready() {
                            unsupported_err = enc.finish_persistent_pre_ready_exit();
                        }
                        enc.shutdown();
                        false
                    } else if (enc.shm_slot_capacity as usize) >= required_slot_cap {
                        match enc.start_session(session) {
                            Ok(_warm_hit) => true,
                            Err(err) if err.is_persistent_unsupported() => {
                                unsupported_err = Some(err);
                                false
                            }
                            Err(err)
                                if matches!(
                                    err.code.as_str(),
                                    "invalid_argument" | "invalid_configuration"
                                ) =>
                            {
                                return Err(err);
                            }
                            Err(_) => {
                                enc.shutdown();
                                false
                            }
                        }
                    } else {
                        enc.shutdown();
                        false
                    }
                }
                Err(_) => false,
            };
            if reused {
                return Ok(existing);
            }
            *slot = None;
            if let Some(err) = unsupported_err {
                self.persistent_unsupported.store(true, Ordering::Release);
                return Err(err);
            }
        }

        // Lazy first spawn or automatic crash recovery: build a fresh persistent worker matching
        // this session's video parameters and required SHM slot capacity.
        let mut spawn_cfg = self.config.clone();
        spawn_cfg.width = session.width;
        spawn_cfg.height = session.height;
        spawn_cfg.fps = session.fps;
        spawn_cfg.bitrate_kbps = session.bitrate_kbps;
        spawn_cfg.video_layout = session.video_layout.clone();
        spawn_cfg.codec = session.codec.clone();
        spawn_cfg.rc_mode = session.rc_mode.clone();
        spawn_cfg.intra_period = session.intra_period;
        spawn_cfg.min_qp = session.min_qp;
        spawn_cfg.max_qp = session.max_qp;
        spawn_cfg.intra_qp = session.intra_qp;
        spawn_cfg.initial_qp = session.initial_qp;
        spawn_cfg.vbv_ms = session.vbv_ms;
        let width_u32 = u32::try_from(session.width).unwrap_or(u32::MAX);
        let height_u32 = u32::try_from(session.height).unwrap_or(u32::MAX);
        let scaled = ShmRingConfig::for_dimensions(width_u32, height_u32);
        spawn_cfg.shm_config.slot_capacity =
            spawn_cfg.shm_config.slot_capacity.max(scaled.slot_capacity);

        let mut enc = EncoderProcess::new_persistent(spawn_cfg)?;
        if let Err(err) = enc.start() {
            if err.is_persistent_unsupported() {
                self.persistent_unsupported.store(true, Ordering::Release);
            }
            return Err(err);
        }
        if let Err(err) = enc.start_session(session) {
            if err.is_persistent_unsupported() {
                self.persistent_unsupported.store(true, Ordering::Release);
            }
            return Err(err);
        }
        let arc = Arc::new(Mutex::new(enc));
        *slot = Some(Arc::clone(&arc));
        Ok(arc)
    }

    pub fn is_warm(&self) -> bool {
        self.worker
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(Arc::clone))
            .is_some_and(|arc| arc.lock().is_ok_and(|mut enc| enc.is_alive()))
    }

    pub fn shutdown(&self) {
        let worker = self.worker.lock().ok().and_then(|mut slot| slot.take());
        if let Some(arc) = worker {
            if let Ok(mut enc) = arc.lock() {
                enc.shutdown();
            }
        }
    }
}

impl Drop for WarmEncoderManager {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn is_persistent_unsupported_exit(exit_code: Option<i32>, stderr: Option<&str>) -> bool {
    if exit_code == Some(2) {
        return true;
    }
    if exit_code.is_some_and(|code| code != 0) {
        if let Some(text) = stderr {
            let lower = text.to_ascii_lowercase();
            let mentions_usage = lower.contains("usage:");
            let mentions_persistent = lower.contains("--persistent")
                && (lower.contains("unknown")
                    || lower.contains("unrecognized")
                    || lower.contains("unsupported")
                    || lower.contains("invalid")
                    || lower.contains("unexpected"));
            return mentions_usage || mentions_persistent;
        }
    }
    false
}

fn validate_warm_encoder_config(config: &WarmEncoderConfig) -> Result<(), EncoderProcessError> {
    if config.width == 0
        || config.width % 4 != 0
        || config.width > MAX_ENCODER_DIMENSION
        || config.height == 0
        || config.height % 2 != 0
        || config.height > MAX_ENCODER_DIMENSION
        || config.fps == 0
        || config.fps > MAX_ENCODER_FPS
        || config.bitrate_kbps == 0
        || config.bitrate_kbps > MAX_ENCODER_BITRATE_KBPS
        || config.intra_period > MAX_ENCODER_INTRA_PERIOD
        || config.vbv_ms == 0
        || config.vbv_ms > MAX_ENCODER_VBV_MS
        || !matches!(config.codec.as_str(), "h264" | "hevc")
        || !matches!(config.rc_mode.as_str(), "cbr" | "vbr" | "fixqp" | "avbr")
        || !matches!(config.video_layout.as_str(), "side-by-side" | "split-eyes")
        || config.min_qp > 51
        || config.max_qp > 51
        || config.intra_qp > 51
        || config.initial_qp > 51
    {
        return Err(EncoderProcessError::new(
            "invalid_argument",
            "invalid warm encoder parameters",
        ));
    }
    validate_effective_qp_bounds(
        Some(config.min_qp),
        Some(config.max_qp),
        Some(config.intra_qp),
        Some(config.initial_qp),
    )?;
    config.shm_config.validate()?;
    let min_capacity = min_shm_slot_capacity(config.width, config.height)?;
    if (config.shm_config.slot_capacity as usize) < min_capacity {
        return Err(EncoderProcessError::new(
            "invalid_shm_config",
            format!(
                "SHM ring slot_capacity ({}) is smaller than minimum bitstream buffer ({min_capacity}) for {}x{}",
                config.shm_config.slot_capacity, config.width, config.height
            ),
        ));
    }
    Ok(())
}

fn is_valid_output_filename(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    !name
        .bytes()
        .any(|b| b == b'/' || b == b'\\' || b < 0x20 || b == 0x7f)
}

fn validate_persistent_session_config(
    session: &PersistentSessionConfig,
) -> Result<(), EncoderProcessError> {
    if session.out_dir.as_os_str().is_empty()
        || !is_valid_output_filename(&session.output_file)
        || session.width == 0
        || session.width % 4 != 0
        || session.width > MAX_ENCODER_DIMENSION
        || session.height == 0
        || session.height % 2 != 0
        || session.height > MAX_ENCODER_DIMENSION
        || session.fps == 0
        || session.fps > MAX_ENCODER_FPS
        || session.bitrate_kbps == 0
        || session.bitrate_kbps > MAX_ENCODER_BITRATE_KBPS
        || session.fragment_frames == 0
        || session.fragment_frames > MAX_ENCODER_SEGMENT_FRAMES
        || session.timescale == 0
        || session.timescale > MAX_ENCODER_TIMESCALE
        || session.audio_tracks > 1
        || (session.audio_tracks > 0 && session.timescale != SYNCED_AUDIO_TIMESCALE)
        || session.fdatasync_every_fragments == 0
        || session.fdatasync_every_fragments > MAX_FDATASYNC_EVERY_FRAGMENTS
        || session.intra_period > MAX_ENCODER_INTRA_PERIOD
        || session.vbv_ms == 0
        || session.vbv_ms > MAX_ENCODER_VBV_MS
        || !matches!(session.codec.as_str(), "h264" | "hevc")
        || !matches!(session.rc_mode.as_str(), "cbr" | "vbr" | "fixqp" | "avbr")
        || !matches!(session.video_layout.as_str(), "side-by-side" | "split-eyes")
        || session
            .imu_sidecar
            .as_deref()
            .is_some_and(|name| !is_valid_output_filename(name) || name == session.output_file)
        || session.min_qp > 51
        || session.max_qp > 51
        || session.intra_qp > 51
        || session.initial_qp > 51
    {
        return Err(EncoderProcessError::new(
            "invalid_argument",
            "invalid persistent session parameters",
        ));
    }
    validate_effective_qp_bounds(
        Some(session.min_qp),
        Some(session.max_qp),
        Some(session.intra_qp),
        Some(session.initial_qp),
    )?;
    let eff_gop = if session.intra_period > 0 {
        session.intra_period
    } else {
        session.fps
    };
    if eff_gop == 0 || session.fragment_frames % eff_gop != 0 {
        return Err(EncoderProcessError::new(
            "invalid_argument",
            format!(
                "fragment_frames ({}) must be a multiple of effective intra_period ({eff_gop})",
                session.fragment_frames
            ),
        ));
    }
    Ok(())
}

fn validate_effective_qp_bounds(
    min_qp: Option<u8>,
    max_qp: Option<u8>,
    intra_qp: Option<u8>,
    initial_qp: Option<u8>,
) -> Result<(), EncoderProcessError> {
    let eff_min = min_qp.unwrap_or(DEFAULT_MIN_QP);
    let eff_max = max_qp.unwrap_or(DEFAULT_MAX_QP);
    let eff_intra = intra_qp.unwrap_or(DEFAULT_INTRA_QP);
    let eff_initial = initial_qp.unwrap_or(DEFAULT_INITIAL_QP);
    if eff_min > eff_max {
        return Err(EncoderProcessError::new(
            "invalid_argument",
            "min-qp must not exceed max-qp",
        ));
    }
    if !(eff_min..=eff_max).contains(&eff_intra) {
        return Err(EncoderProcessError::new(
            "invalid_argument",
            format!(
                "intra-qp ({eff_intra}) must be within min-qp..=max-qp ({eff_min}..={eff_max})"
            ),
        ));
    }
    if !(eff_min..=eff_max).contains(&eff_initial) {
        return Err(EncoderProcessError::new(
            "invalid_argument",
            format!(
                "initial-qp ({eff_initial}) must be within min-qp..=max-qp ({eff_min}..={eff_max})"
            ),
        ));
    }
    Ok(())
}

fn spawn_detached_child_reaper(mut child: Child, shared: Arc<SharedProcess>) {
    let _ = thread::Builder::new()
        .name("encoder-reaper".to_owned())
        .spawn(move || {
            let _ = child.wait();
            if let Ok(mut pgid_guard) = shared.live_pgid.lock() {
                *pgid_guard = None;
            }
        });
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<Vec<u8>>, EncoderProcessError> {
    let max_read = (limit as u64).saturating_add(1);
    let mut line = Vec::new();
    loop {
        let remaining = max_read.saturating_sub(line.len() as u64);
        match reader.by_ref().take(remaining).read_until(b'\n', &mut line) {
            Ok(0) => {
                if line.is_empty() {
                    return Ok(None);
                }
                if line.len() > limit {
                    return Err(EncoderProcessError::new(
                        "encoder_failed",
                        "encoder stdout line exceeds maximum length",
                    ));
                }
                return Ok(Some(line));
            }
            Ok(_) => {
                if line.last() == Some(&b'\n') {
                    line.pop();
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    if line.len() > limit {
                        return Err(EncoderProcessError::new(
                            "encoder_failed",
                            "encoder stdout line exceeds maximum length",
                        ));
                    }
                    return Ok(Some(line));
                }
                if line.len() > limit {
                    return Err(EncoderProcessError::new(
                        "encoder_failed",
                        "encoder stdout line exceeds maximum length",
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(EncoderProcessError::new(
                    "encoder_failed",
                    format!("encoder event stream error: {error}"),
                ));
            }
        }
    }
}

fn read_events(stdout: std::process::ChildStdout, shared: Arc<SharedProcess>) {
    let mut reader = BufReader::new(stdout);
    loop {
        match read_bounded_line(&mut reader, MAX_EVENT_LINE_BYTES) {
            Ok(Some(line)) => {
                if let Err(error) = handle_event(&shared, &line) {
                    set_failure(&shared, error);
                    break;
                }
            }
            Ok(None) => break,
            Err(error) => {
                set_failure(&shared, error);
                break;
            }
        }
    }
    if let Ok(mut state) = shared.state.lock() {
        let expected_shutdown = shared.shutdown_requested.load(Ordering::Acquire);
        if !expected_shutdown && state.ready && !state.saw_done && state.failure.is_none() {
            let deadline = Instant::now() + STDERR_DRAIN_GRACE;
            while !state.stderr_closed {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let Ok((next_state, wait_res)) = shared.changed.wait_timeout(state, remaining)
                else {
                    return;
                };
                state = next_state;
                if wait_res.timed_out() {
                    break;
                }
            }
            if state.failure.is_none() {
                state.failure = Some(state.unexpected_eof_error());
            }
        }
        state.closed = true;
        state.wake_producer();
        shared.changed.notify_all();
    }
}

fn read_stderr(stderr: std::process::ChildStderr, shared: Arc<SharedProcess>) {
    let mut reader = BufReader::with_capacity(MAX_STDERR_BYTES, stderr);
    let mut chunk = Vec::with_capacity(1024);
    loop {
        chunk.clear();
        match reader
            .by_ref()
            .take(MAX_EVENT_LINE_BYTES as u64)
            .read_until(b'\n', &mut chunk)
        {
            Ok(0) => break,
            Ok(_) => {
                if let Ok(mut state) = shared.state.lock() {
                    state.append_stderr(&chunk);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if let Ok(mut state) = shared.state.lock() {
        state.stderr_closed = true;
        shared.changed.notify_all();
    }
}

fn handle_event(shared: &SharedProcess, line: &[u8]) -> Result<(), EncoderProcessError> {
    let Some(event) = parse_event(line)? else {
        return Ok(());
    };
    let mut state = shared.state.lock().map_err(|_| {
        EncoderProcessError::new("encoder_failed", "encoder process mutex is poisoned")
    })?;
    match event {
        EncoderEvent::Ready => {
            state.ready = true;
        }
        EncoderEvent::SessionReady { warm_hit } => {
            state.session_ready = true;
            state.last_warm_hit = warm_hit;
        }
        EncoderEvent::Segment(segment) => {
            state.segments.push(segment);
        }
        EncoderEvent::Fragment(fragment) => {
            shared
                .bytes_written
                .fetch_add(fragment.bytes, Ordering::Relaxed);
            state.fragments.push(fragment);
        }
        EncoderEvent::Sealed(sealed) => {
            shared.bytes_written.store(sealed.bytes, Ordering::Relaxed);
            state.sealed = Some(sealed);
        }
        EncoderEvent::Stats(stats) => {
            state.stats = stats;
        }
        EncoderEvent::Done(stats) => {
            state.stats = stats;
            state.saw_done = true;
        }
        EncoderEvent::Error { code, message } => {
            if state.failure.is_none() {
                state.failure = Some(EncoderProcessError::new(code, message));
            }
            state.wake_producer();
        }
    }
    shared.changed.notify_all();
    Ok(())
}

fn set_failure(shared: &SharedProcess, error: EncoderProcessError) {
    if let Ok(mut state) = shared.state.lock() {
        if state.failure.is_none() {
            state.failure = Some(error);
        }
        state.wake_producer();
        shared.changed.notify_all();
    }
}

fn spawn_with_etxtbsy_retry(command: &mut Command) -> std::io::Result<Child> {
    retry_on_etxtbsy(SPAWN_ETXTBSY_MAX_ATTEMPTS, SPAWN_ETXTBSY_BACKOFF, || {
        command.spawn()
    })
}

fn retry_on_etxtbsy<T, F>(max_attempts: usize, backoff: Duration, mut op: F) -> std::io::Result<T>
where
    F: FnMut() -> std::io::Result<T>,
{
    let max_retries = max_attempts.saturating_sub(1);
    let mut retries = 0;
    loop {
        match op() {
            Ok(value) => return Ok(value),
            Err(error) if error.raw_os_error() == Some(libc::ETXTBSY) && retries < max_retries => {
                retries += 1;
                thread::sleep(backoff);
            }
            Err(error) => return Err(error),
        }
    }
}

fn set_fd_nonblocking(fd: libc::c_int) -> std::io::Result<()> {
    // SAFETY: `fd` is an open owned pipe write descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn wait_child_and_clear_pgid(
    child: &mut Child,
    shared: &SharedProcess,
    timeout: Duration,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    const FALLBACK_POLL_SLICE: Duration = Duration::from_millis(25);
    const POST_CLOSE_POLL_SLICE: Duration = Duration::from_millis(1);
    let deadline = Instant::now() + timeout;
    loop {
        {
            let mut pgid_guard = shared.live_pgid.lock().ok();
            if let Some(status) = child.try_wait()? {
                if let Some(guard) = pgid_guard.as_mut() {
                    **guard = None;
                }
                return Ok(Some(status));
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        // Event-driven wait on `shared.changed` Condvar (`state.closed`) when stdout is still
        // open, with bounded fallback slices so raw/detached children still reap on time.
        let already_closed = match shared.state.lock() {
            Ok(state) => {
                if !state.closed {
                    let wait_slice = remaining.min(FALLBACK_POLL_SLICE);
                    let _ = shared.changed.wait_timeout(state, wait_slice);
                    false
                } else {
                    true
                }
            }
            Err(_) => true,
        };
        if already_closed {
            thread::sleep(remaining.min(POST_CLOSE_POLL_SLICE));
        }
    }
}

pub fn parse_event(line: &[u8]) -> Result<Option<EncoderEvent>, EncoderEventError> {
    let text = std::str::from_utf8(line)
        .map_err(|_| EncoderEventError::new("encoder_failed", "encoder output is not UTF-8"))?
        .trim();
    if text.is_empty() {
        return Ok(None);
    }
    let value: Value = serde_json::from_str(text)
        .map_err(|_| EncoderEventError::new("encoder_failed", "encoder output is not JSON"))?;
    let object = value.as_object().ok_or_else(|| {
        EncoderEventError::new("encoder_failed", "encoder output JSON is not an object")
    })?;
    let Some(kind) = object.get("event").and_then(Value::as_str) else {
        return Ok(None);
    };
    match kind {
        "ready" => Ok(Some(EncoderEvent::Ready)),
        "session_ready" => {
            let warm_hit = object
                .get("warm_hit")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(Some(EncoderEvent::SessionReady { warm_hit }))
        }
        "segment" => Ok(Some(EncoderEvent::Segment(parse_segment(object)?))),
        "fragment" => Ok(Some(EncoderEvent::Fragment(parse_fragment(object)?))),
        "sealed" => Ok(Some(EncoderEvent::Sealed(parse_sealed(object)?))),
        "stats" => {
            let stats = object
                .iter()
                .filter_map(|(key, value)| {
                    if key == "event" {
                        None
                    } else {
                        value.as_i64().map(|number| (key.clone(), number))
                    }
                })
                .collect();
            Ok(Some(EncoderEvent::Stats(stats)))
        }
        "done" => {
            let stats = object
                .iter()
                .filter_map(|(key, value)| {
                    if key == "event" {
                        None
                    } else {
                        value.as_i64().map(|number| (key.clone(), number))
                    }
                })
                .collect();
            Ok(Some(EncoderEvent::Done(stats)))
        }
        "error" => Ok(Some(EncoderEvent::Error {
            code: object
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("encoder_failed")
                .to_owned(),
            message: object
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("encoder reported failure")
                .to_owned(),
        })),
        _ => Ok(None),
    }
}

fn parse_segment(
    object: &serde_json::Map<String, Value>,
) -> Result<SegmentEvent, EncoderEventError> {
    let index = required_u64(object, "index")?;
    let start_frame = required_u64(object, "start_frame")?;
    let end_frame = required_u64(object, "end_frame")?;

    // Primary Miro-Ego v1 flat format:
    // {"event":"segment","index":0,"start_frame":0,"end_frame":90,
    //  "left_path":"...","left_bytes":...,"left_sha256":"<64-hex>",
    //  "right_path":"...","right_bytes":...,"right_sha256":"<64-hex>"}
    if object.contains_key("left_path") || object.contains_key("right_path") {
        let left_path = required_str(object, "left_path")?;
        let left_bytes = required_u64(object, "left_bytes")?;
        let left_sha256 = optional_sha256(object, "left_sha256")?;
        let right_path = required_str(object, "right_path")?;
        let right_bytes = required_u64(object, "right_bytes")?;
        let right_sha256 = optional_sha256(object, "right_sha256")?;
        return Ok(SegmentEvent {
            index,
            start_frame,
            end_frame,
            left_path,
            left_bytes,
            left_sha256,
            right_path,
            right_bytes,
            right_sha256,
        });
    }

    // Fallback nested artifact format:
    // {"left":{"path":"...","bytes":...,"sha256":"..."},"right":{...}}
    Ok(SegmentEvent {
        index,
        start_frame,
        end_frame,
        left_path: required_artifact_path(object, "left")?,
        left_bytes: required_artifact_bytes(object, "left")?,
        left_sha256: optional_artifact_sha256(object, "left")?,
        right_path: required_artifact_path(object, "right")?,
        right_bytes: required_artifact_bytes(object, "right")?,
        right_sha256: optional_artifact_sha256(object, "right")?,
    })
}

fn required_u64(
    object: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<u64, EncoderEventError> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| EncoderEventError::new("encoder_failed", format!("segment missing {key}")))
}

fn required_str(
    object: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<String, EncoderEventError> {
    object
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| EncoderEventError::new("encoder_failed", format!("segment missing {key}")))
}

fn optional_sha256(
    object: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<Option<String>, EncoderEventError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(hex)) if is_valid_sha256(hex) => Ok(Some(hex.clone())),
        Some(_) => Err(EncoderEventError::new(
            "encoder_failed",
            format!("segment {key} must be 64 lowercase hex characters"),
        )),
    }
}

fn upsert_flag_pair(args: &mut Vec<String>, flag: &str, value: &str) {
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == flag {
            args[i + 1] = value.to_owned();
            return;
        }
        i += 2;
    }
    args.push(flag.to_owned());
    args.push(value.to_owned());
}

fn remove_flag_pair(args: &mut Vec<String>, flag: &str) {
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == flag {
            args.drain(i..i + 2);
            continue;
        }
        i += 2;
    }
}

fn parse_fragment(
    object: &serde_json::Map<String, Value>,
) -> Result<FragmentEvent, EncoderEventError> {
    let bytes = object
        .get("bytes")
        .or_else(|| object.get("frag_bytes"))
        .and_then(Value::as_u64)
        .ok_or_else(|| EncoderEventError::new("encoder_failed", "fragment missing bytes"))?;
    Ok(FragmentEvent {
        index: required_u64(object, "index")?,
        start_frame: required_u64(object, "start_frame")?,
        end_frame: required_u64(object, "end_frame")?,
        duration_ticks: required_u64(object, "duration_ticks")?,
        bytes,
    })
}

fn parse_sealed(
    object: &serde_json::Map<String, Value>,
) -> Result<SealedMediaEvent, EncoderEventError> {
    let sha256 = required_str(object, "sha256")?;
    if !is_valid_sha256(&sha256) {
        return Err(EncoderEventError::new(
            "encoder_failed",
            "sealed sha256 must be 64 lowercase hex characters",
        ));
    }
    let fragments = object
        .get("fragments")
        .or_else(|| object.get("moof_count"))
        .and_then(Value::as_u64)
        .ok_or_else(|| EncoderEventError::new("encoder_failed", "sealed missing moof_count"))?;
    let duration_ticks = required_u64(object, "duration_ticks")?;
    let timescale = object
        .get("timescale")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(48_000);
    let has_audio = object
        .get("has_audio")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let audio_samples = object
        .get("audio_samples")
        .and_then(Value::as_u64)
        .unwrap_or(if has_audio { duration_ticks } else { 0 });
    let imu_samples = object
        .get("imu_samples")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let video_layout = match object.get("video_layout") {
        None | Some(Value::Null) => VideoLayout::SplitEyes,
        Some(Value::String(raw)) => VideoLayout::parse(raw).ok_or_else(|| {
            EncoderEventError::new(
                "encoder_failed",
                format!("invalid sealed video_layout: {raw}"),
            )
        })?,
        Some(_) => {
            return Err(EncoderEventError::new(
                "encoder_failed",
                "sealed video_layout must be a string",
            ));
        }
    };
    let raw_imu_path = object.get("imu_sidecar_path").filter(|v| !v.is_null());
    let raw_imu_bytes = object.get("imu_sidecar_bytes").filter(|v| !v.is_null());
    let raw_imu_sha = object.get("imu_sidecar_sha256").filter(|v| !v.is_null());
    let (imu_sidecar_path, imu_sidecar_bytes, imu_sidecar_sha256) =
        if raw_imu_path.is_some() || raw_imu_bytes.is_some() || raw_imu_sha.is_some() {
            let p = raw_imu_path
                .and_then(Value::as_str)
                .filter(|name| is_valid_output_filename(name))
                .ok_or_else(|| {
                    EncoderEventError::new("encoder_failed", "invalid sealed imu_sidecar_path")
                })?;
            let b = raw_imu_bytes.and_then(Value::as_u64).ok_or_else(|| {
                EncoderEventError::new("encoder_failed", "invalid sealed imu_sidecar_bytes")
            })?;
            let s = raw_imu_sha
                .and_then(Value::as_str)
                .filter(|hex| is_valid_sha256(hex))
                .ok_or_else(|| {
                    EncoderEventError::new(
                        "encoder_failed",
                        "sealed imu_sidecar_sha256 must be 64 lowercase hex characters",
                    )
                })?;
            (Some(p.to_owned()), Some(b), Some(s.to_owned()))
        } else {
            (None, None, None)
        };
    Ok(SealedMediaEvent {
        path: required_str(object, "path")?,
        bytes: required_u64(object, "bytes")?,
        sha256,
        frames: required_u64(object, "frames")?,
        fragments,
        duration_ticks,
        timescale,
        audio_samples,
        imu_samples,
        video_layout,
        imu_sidecar_path,
        imu_sidecar_bytes,
        imu_sidecar_sha256,
    })
}

fn required_artifact_path(
    object: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<String, EncoderEventError> {
    object
        .get(key)
        .and_then(Value::as_object)
        .and_then(|artifact| artifact.get("path"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            EncoderEventError::new("encoder_failed", format!("segment missing {key}.path"))
        })
}

fn required_artifact_bytes(
    object: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<u64, EncoderEventError> {
    object
        .get(key)
        .and_then(Value::as_object)
        .and_then(|artifact| artifact.get("bytes"))
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            EncoderEventError::new("encoder_failed", format!("segment missing {key}.bytes"))
        })
}

fn optional_artifact_sha256(
    object: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<Option<String>, EncoderEventError> {
    let Some(artifact) = object.get(key).and_then(Value::as_object) else {
        return Ok(None);
    };
    optional_sha256(artifact, "sha256")
}

#[cfg(test)]
mod tests {
    use super::{
        EncoderConfig, EncoderEvent, EncoderProcess, EncoderTransport, MAX_EVENT_LINE_BYTES,
        MAX_STDERR_BYTES, ProcessState, SegmentEvent, parse_event, read_bounded_line,
    };
    use crate::session::shm_ring::ShmRingConfig;
    use std::collections::BTreeMap;
    use std::io::Cursor;

    #[test]
    fn preserves_first_codec_failure_after_later_errors_and_stats() {
        let encoder = EncoderProcess::new(EncoderConfig {
            out_dir: std::path::Path::new("/unused"),
            executable: std::path::Path::new("/unused/helper"),
            width: 3840,
            height: 1080,
            fps: 30,
            bitrate_kbps: 12000,
            segment_frames: 150,
            path_prefix: "video/",
        })
        .unwrap();
        super::handle_event(
            &encoder.shared,
            br#"{"event":"error","code":"frame_rejected","message":"decoder_input_dequeue_failed: ret=-42"}"#,
        )
        .unwrap();
        super::handle_event(
            &encoder.shared,
            br#"{"event":"error","code":"pipeline_failed","message":"drain failed"}"#,
        )
        .unwrap();
        super::handle_event(
            &encoder.shared,
            br#"{"event":"done","submitted":8,"decoded":7}"#,
        )
        .unwrap();
        let failure = encoder.failure().unwrap();
        assert_eq!(failure.code, "frame_rejected");
        assert_eq!(failure.message, "decoder_input_dequeue_failed: ret=-42");
        assert_eq!(encoder.stats()["decoded"], 7);
        assert_eq!(encoder.raise_if_failed(), Err(failure));
    }

    #[test]
    fn parses_flat_miro_ego_segment_events_with_streaming_sha256() {
        let left_sha = "a".repeat(64);
        let right_sha = "b".repeat(64);
        let line = format!(
            r#"{{"event":"segment","index":0,"start_frame":0,"end_frame":90,"left_path":"video/left_00000.mp4","left_bytes":1024,"left_sha256":"{left_sha}","right_path":"video/right_00000.mp4","right_bytes":2048,"right_sha256":"{right_sha}"}}"#
        );
        assert_eq!(
            parse_event(line.as_bytes()).unwrap(),
            Some(EncoderEvent::Segment(SegmentEvent {
                index: 0,
                start_frame: 0,
                end_frame: 90,
                left_path: "video/left_00000.mp4".to_owned(),
                left_bytes: 1024,
                left_sha256: Some(left_sha),
                right_path: "video/right_00000.mp4".to_owned(),
                right_bytes: 2048,
                right_sha256: Some(right_sha),
            }))
        );

        let bad_sha = br#"{"event":"segment","index":0,"start_frame":0,"end_frame":90,"left_path":"video/l.mp4","left_bytes":1,"left_sha256":"INVALID","right_path":"video/r.mp4","right_bytes":1}"#;
        assert_eq!(parse_event(bad_sha).unwrap_err().code, "encoder_failed");
    }

    #[test]
    fn parses_fragment_and_sealed_events_and_fmp4_options() {
        let frag_line = br#"{"event":"fragment","index":2,"start_frame":60,"end_frame":90,"duration_ticks":48000,"frag_offset":10240,"frag_bytes":51200}"#;
        assert_eq!(
            parse_event(frag_line).unwrap(),
            Some(EncoderEvent::Fragment(super::FragmentEvent {
                index: 2,
                start_frame: 60,
                end_frame: 90,
                duration_ticks: 48000,
                bytes: 51200,
            }))
        );

        let sha = "c".repeat(64);
        let sealed_line = format!(
            r#"{{"event":"sealed","path":"session.mp4","bytes":99999,"sha256":"{sha}","frames":180,"duration_ticks":288000,"moof_count":6,"has_audio":true}}"#
        );
        assert_eq!(
            parse_event(sealed_line.as_bytes()).unwrap(),
            Some(EncoderEvent::Sealed(super::SealedMediaEvent {
                path: "session.mp4".to_owned(),
                bytes: 99999,
                sha256: sha,
                frames: 180,
                fragments: 6,
                duration_ticks: 288000,
                timescale: 48_000,
                audio_samples: 288000,
                imu_samples: 0,
                video_layout: super::VideoLayout::SplitEyes,
                imu_sidecar_path: None,
                imu_sidecar_bytes: None,
                imu_sidecar_sha256: None,
            }))
        );

        let mut enc = EncoderProcess::new(EncoderConfig {
            out_dir: std::path::Path::new("/tmp"),
            executable: std::path::Path::new("/bin/true"),
            width: 3840,
            height: 1080,
            fps: 30,
            bitrate_kbps: 8192,
            segment_frames: 30,
            path_prefix: "",
        })
        .unwrap();
        enc.set_fmp4_options("session.mp4", 30, 48000, 1).unwrap();
        assert!(
            enc.args
                .windows(2)
                .any(|w| w == ["--output-file", "session.mp4"])
        );
        assert!(
            enc.args
                .windows(2)
                .any(|w| w == ["--fragment-frames", "30"])
        );
        assert!(enc.args.windows(2).any(|w| w == ["--timescale", "48000"]));
        assert!(enc.args.windows(2).any(|w| w == ["--audio-tracks", "1"]));
    }

    #[test]
    fn parses_ready_nested_segment_done_and_error_events() {
        assert_eq!(
            parse_event(br#"{"event":"ready"}"#).unwrap(),
            Some(EncoderEvent::Ready)
        );
        assert_eq!(
            parse_event(
                br#"{"event":"segment","index":2,"start_frame":10,"end_frame":20,"left":{"path":"video/left_00002.mp4","bytes":123},"right":{"path":"video/right_00002.mp4","bytes":456}}"#,
            )
            .unwrap(),
            Some(EncoderEvent::Segment(SegmentEvent {
                index: 2,
                start_frame: 10,
                end_frame: 20,
                left_path: "video/left_00002.mp4".to_owned(),
                left_bytes: 123,
                left_sha256: None,
                right_path: "video/right_00002.mp4".to_owned(),
                right_bytes: 456,
                right_sha256: None,
            }))
        );
        assert_eq!(
            parse_event(br#"{"event":"stats","frames":3,"ignored":"x"}"#).unwrap(),
            Some(EncoderEvent::Stats(BTreeMap::from([(
                "frames".to_owned(),
                3
            )])))
        );
        assert_eq!(
            parse_event(br#"{"event":"done","frames":7,"ignored":"x"}"#).unwrap(),
            Some(EncoderEvent::Done(BTreeMap::from([(
                "frames".to_owned(),
                7
            )])))
        );
        assert_eq!(
            parse_event(br#"{"event":"error","code":"vpu_failed","message":"bad"}"#).unwrap(),
            Some(EncoderEvent::Error {
                code: "vpu_failed".to_owned(),
                message: "bad".to_owned(),
            })
        );
    }

    #[test]
    fn ignores_empty_and_unknown_events_but_rejects_malformed_json() {
        assert_eq!(parse_event(b"\n").unwrap(), None);
        assert_eq!(parse_event(br#"{"event":"progress"}"#).unwrap(), None);
        let error = parse_event(b"not-json").unwrap_err();
        assert_eq!(error.code, "encoder_failed");
        assert!(error.message.contains("JSON"));
    }

    #[test]
    fn caps_stdout_event_lines_at_64_kib() {
        let mut cursor = Cursor::new(vec![b'x'; MAX_EVENT_LINE_BYTES + 10]);
        let error = read_bounded_line(&mut cursor, MAX_EVENT_LINE_BYTES).unwrap_err();
        assert_eq!(error.code, "encoder_failed");
        assert!(error.message.contains("maximum length"));

        let mut ok_payload = vec![b'a'; MAX_EVENT_LINE_BYTES];
        ok_payload.push(b'\n');
        let mut ok_cursor = Cursor::new(ok_payload);
        let line = read_bounded_line(&mut ok_cursor, MAX_EVENT_LINE_BYTES)
            .unwrap()
            .unwrap();
        assert_eq!(line.len(), MAX_EVENT_LINE_BYTES);
    }

    #[test]
    fn stderr_ring_buffer_keeps_only_bounded_tail() {
        let mut state = ProcessState::new();
        let prefix = vec![b'A'; MAX_STDERR_BYTES];
        state.append_stderr(&prefix);
        state.append_stderr(b"tail-diagnostic");
        let snippet = state.stderr_snippet().unwrap();
        assert_eq!(snippet.len(), MAX_STDERR_BYTES);
        assert!(snippet.ends_with("tail-diagnostic"));
    }

    #[test]
    fn shm_transport_inherits_memfd_and_eventfds_across_exec() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-encoder-shm-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let helper = root.join("shm-check-helper.sh");
        // Inspect the inherited --shm-fd, --kick-fd, --done-fd arguments and verify all three
        // descriptors exist in /proc/self/fd/ and that shm_fd starts with MEGO_SHM magic.
        std::fs::write(
            &helper,
            "#!/bin/sh\nset -e\nSHM=\"\"; KICK=\"\"; DONE=\"\"\nwhile [ \"$#\" -gt 0 ]; do\n  case \"$1\" in\n    --shm-fd) SHM=\"$2\"; shift 2 ;;\n    --kick-fd) KICK=\"$2\"; shift 2 ;;\n    --done-fd) DONE=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\ntest -e \"/proc/self/fd/$SHM\"\ntest -e \"/proc/self/fd/$KICK\"\ntest -e \"/proc/self/fd/$DONE\"\nMAGIC=$(dd if=\"/proc/self/fd/$SHM\" bs=8 count=1 2>/dev/null)\ntest \"$MAGIC\" = \"MEGO_SHM\"\nprintf '{\"event\":\"ready\"}\\n'\nprintf '{\"event\":\"done\",\"frames\":0}\\n'\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&helper).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&helper, perms).unwrap();

        let mut encoder = EncoderProcess::with_transport(
            EncoderConfig {
                out_dir: &root,
                executable: &helper,
                width: 64,
                height: 32,
                fps: 30,
                bitrate_kbps: 8192,
                segment_frames: 30,
                path_prefix: "video/",
            },
            EncoderTransport::ShmRing(ShmRingConfig {
                slot_count: 4,
                slot_capacity: 2 * 1024 * 1024,
            }),
        )
        .unwrap();
        encoder.start().unwrap();
        let segments = encoder.finish(std::time::Duration::from_secs(2)).unwrap();
        assert!(segments.is_empty());
        assert_eq!(encoder.stats().get("frames"), Some(&0));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn finish_timeout_escalates_to_sigkill_and_reaps_child() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-encoder-kill-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let pid_file = root.join("child.pid");
        let helper = root.join("stall-helper.sh");
        std::fs::write(
            &helper,
            format!(
                "#!/bin/sh\ntrap '' TERM\necho $$ > \"{}\"\nprintf '{{\"event\":\"ready\"}}\\n'\nexec sleep 30\n",
                pid_file.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&helper).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&helper, perms).unwrap();

        let mut encoder = EncoderProcess::with_transport(
            EncoderConfig {
                out_dir: &root,
                executable: &helper,
                width: 3840,
                height: 1080,
                fps: 30,
                bitrate_kbps: 8192,
                segment_frames: 30,
                path_prefix: "video/",
            },
            EncoderTransport::StdinPipe,
        )
        .unwrap();
        encoder.start().unwrap();
        let pid: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let started = std::time::Instant::now();
        let err = encoder
            .finish(std::time::Duration::from_millis(50))
            .unwrap_err();
        assert_eq!(err.code, "encoder_failed");
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert!(encoder.child.is_none());
        // Child was SIGKILLed and reaped (kill(pid, 0) fails with ESRCH).
        let alive = unsafe { libc::kill(pid, 0) };
        assert_eq!(alive, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retry_on_etxtbsy_handles_transient_permanent_and_other_errors() {
        let mut attempts = 0;
        let value = super::retry_on_etxtbsy(4, std::time::Duration::ZERO, || {
            attempts += 1;
            if attempts < 3 {
                Err(std::io::Error::from_raw_os_error(libc::ETXTBSY))
            } else {
                Ok("spawned")
            }
        })
        .unwrap();
        assert_eq!(value, "spawned");
        assert_eq!(attempts, 3);

        let mut enoent_attempts = 0;
        let err =
            super::retry_on_etxtbsy(4, std::time::Duration::ZERO, || -> std::io::Result<()> {
                enoent_attempts += 1;
                Err(std::io::Error::from_raw_os_error(libc::ENOENT))
            })
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
        assert_eq!(enoent_attempts, 1);

        let mut exhausted_attempts = 0;
        let err =
            super::retry_on_etxtbsy(3, std::time::Duration::ZERO, || -> std::io::Result<()> {
                exhausted_attempts += 1;
                Err(std::io::Error::from_raw_os_error(libc::ETXTBSY))
            })
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ETXTBSY));
        assert_eq!(exhausted_attempts, 3);
    }

    #[test]
    fn validates_dimensions_fps_segment_bounds_gop_alignment_and_empty_frames() {
        let valid = || EncoderConfig {
            out_dir: std::path::Path::new("/unused"),
            executable: std::path::Path::new("/unused/helper"),
            width: 3840,
            height: 1080,
            fps: 30,
            bitrate_kbps: 12_000,
            segment_frames: 150,
            path_prefix: "video/",
        };

        // Odd height rejected
        let mut odd_h = valid();
        odd_h.height = 1081;
        assert!(EncoderProcess::new(odd_h).is_err());

        // Dimensions > 16384 rejected
        let mut big_w = valid();
        big_w.width = 16_388;
        assert!(EncoderProcess::new(big_w).is_err());

        // FPS > 60 rejected
        let mut big_fps = valid();
        big_fps.fps = 90;
        assert!(EncoderProcess::new(big_fps).is_err());

        // segment_frames > 1_000_000 rejected
        let mut big_seg = valid();
        big_seg.segment_frames = 1_000_001;
        assert!(EncoderProcess::new(big_seg).is_err());

        // segment_frames % intra_period != 0 rejected on configure() and start()
        let mut enc = EncoderProcess::new(valid()).unwrap();
        assert_eq!(
            enc.configure(&["--intra-period".to_owned(), "60".to_owned()])
                .unwrap_err()
                .code,
            "invalid_argument"
        );
        let mut misaligned_default = valid();
        misaligned_default.segment_frames = 100; // 100 % 30 != 0
        let mut misaligned_enc = EncoderProcess::new(misaligned_default).unwrap();
        assert_eq!(misaligned_enc.start().unwrap_err().code, "invalid_argument");

        // 0-byte frame rejected up front
        let mut zero_check = EncoderProcess::new(valid()).unwrap();
        assert_eq!(
            zero_check.submit_frame(0, 100, b"").unwrap_err().code,
            "invalid_argument"
        );
    }

    #[test]
    fn shm_encoder_crash_after_ready_fails_fast_with_stderr_and_never_stalls_10s() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-encoder-crash-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let gate = root.join("crash.gate");
        let helper = root.join("crash-helper.sh");
        // Emit ready + stats (not done!), wait until test fills the 4 SHM slots, write stderr,
        // and exit non-zero without emitting error or done.
        std::fs::write(
            &helper,
            format!(
                "#!/bin/sh\nprintf '{{\"event\":\"ready\"}}\\n'\nprintf '{{\"event\":\"stats\",\"frames\":0}}\\n'\nwhile [ ! -e \"{}\" ]; do sleep 0.01; done\nprintf 'fatal simulated VPU SIGSEGV\\n' >&2\nexit 139\n",
                gate.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&helper).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&helper, perms).unwrap();

        let mut encoder = EncoderProcess::with_transport(
            EncoderConfig {
                out_dir: &root,
                executable: &helper,
                width: 64,
                height: 32,
                fps: 30,
                bitrate_kbps: 8192,
                segment_frames: 30,
                path_prefix: "video/",
            },
            EncoderTransport::ShmRing(ShmRingConfig {
                slot_count: 4,
                slot_capacity: 2 * 1024 * 1024,
            }),
        )
        .unwrap();
        encoder.start().unwrap();

        // Fill all 4 SHM slots while helper is alive.
        for seq in 0..4_u64 {
            encoder
                .submit_frame(seq, (seq + 1) * 1_000_000, &[0xAB; 64])
                .unwrap();
        }
        assert_eq!(encoder.submitted_frames(), 4);

        // Trigger helper crash after a short delay while submit_frame(4) is blocked on full ring!
        let gate_clone = gate.clone();
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            std::fs::write(gate_clone, b"crash").unwrap();
        });

        let started = Instant::now();
        let err = encoder.submit_frame(4, 5_000_000, &[0xCD; 64]).unwrap_err();
        let elapsed = started.elapsed();
        trigger.join().unwrap();

        assert_eq!(err.code, "encoder_unexpected_eof");
        assert!(
            err.message.contains("fatal simulated VPU SIGSEGV"),
            "expected stderr tail in error message, got: {}",
            err.message
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "submit_frame stalled for {elapsed:?} instead of waking immediately on crash"
        );
        assert_eq!(encoder.submitted_frames(), 4);
        assert_eq!(encoder.failure().unwrap().code, "encoder_unexpected_eof");

        encoder.abort();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn shm_slot_capacity_validates_mjpeg_sizing_and_accepts_4mib_default() {
        let cfg = || EncoderConfig {
            out_dir: std::path::Path::new("/unused"),
            executable: std::path::Path::new("/unused/helper"),
            width: 3840,
            height: 1080,
            fps: 30,
            bitrate_kbps: 12_000,
            segment_frames: 150,
            path_prefix: "video/",
        };
        let min_sbs = super::min_shm_slot_capacity(3840, 1080).unwrap();
        assert_eq!(min_sbs, 4_149_248);
        assert_eq!(
            super::min_shm_slot_capacity(64, 32).unwrap(),
            2 * 1024 * 1024
        );
        assert_eq!(
            super::min_shm_slot_capacity(7680, 2160).unwrap(),
            8 * 1024 * 1024
        );
        let err = match EncoderProcess::with_transport(
            cfg(),
            EncoderTransport::ShmRing(ShmRingConfig {
                slot_count: 8,
                slot_capacity: 2 * 1024 * 1024,
            }),
        ) {
            Ok(_) => panic!("expected 2 MiB slot_capacity to be rejected for 3840x1080"),
            Err(err) => err,
        };
        assert_eq!(err.code, "invalid_shm_config");
        assert!(EncoderProcess::new(cfg()).is_ok());

        let uhd_cfg = || EncoderConfig {
            width: 3840,
            height: 2160,
            ..cfg()
        };
        let uhd_new = EncoderProcess::new(uhd_cfg()).unwrap();
        assert_eq!(
            uhd_new.transport_mode(),
            EncoderTransport::ShmRing(ShmRingConfig::for_dimensions(3840, 2160))
        );
        let uhd_default =
            EncoderProcess::with_transport(uhd_cfg(), EncoderTransport::default()).unwrap();
        assert_eq!(
            uhd_default.transport_mode(),
            EncoderTransport::ShmRing(ShmRingConfig::for_dimensions(3840, 2160))
        );
    }

    #[test]
    fn configure_validates_all_qp_bounds_clears_stale_state_and_reaper_prevents_zombies() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

        let mut enc = EncoderProcess::new(EncoderConfig {
            out_dir: std::path::Path::new("/unused"),
            executable: std::path::Path::new("/unused/helper"),
            width: 3840,
            height: 1080,
            fps: 30,
            bitrate_kbps: 12_000,
            segment_frames: 150,
            path_prefix: "video/",
        })
        .unwrap();
        // Inverted min > max rejected
        assert_eq!(
            enc.configure(&[
                "--min-qp".to_owned(),
                "42".to_owned(),
                "--max-qp".to_owned(),
                "30".to_owned(),
            ])
            .unwrap_err()
            .code,
            "invalid_argument"
        );
        // Raising min-qp above default intra_qp (22) / initial_qp (24) without updating them is rejected
        assert_eq!(
            enc.configure(&["--min-qp".to_owned(), "35".to_owned()])
                .unwrap_err()
                .code,
            "invalid_argument"
        );
        // Explicit intra-qp outside min..=max is rejected
        assert_eq!(
            enc.configure(&[
                "--min-qp".to_owned(),
                "20".to_owned(),
                "--max-qp".to_owned(),
                "35".to_owned(),
                "--intra-qp".to_owned(),
                "18".to_owned(),
                "--initial-qp".to_owned(),
                "24".to_owned(),
            ])
            .unwrap_err()
            .code,
            "invalid_argument"
        );
        // Explicit initial-qp outside min..=max is rejected
        assert_eq!(
            enc.configure(&[
                "--min-qp".to_owned(),
                "20".to_owned(),
                "--max-qp".to_owned(),
                "35".to_owned(),
                "--intra-qp".to_owned(),
                "22".to_owned(),
                "--initial-qp".to_owned(),
                "40".to_owned(),
            ])
            .unwrap_err()
            .code,
            "invalid_argument"
        );

        // Valid high-QP set succeeds, and subsequent reconfigure clears stale QP/args/failure state!
        enc.configure(&[
            "--min-qp".to_owned(),
            "35".to_owned(),
            "--max-qp".to_owned(),
            "45".to_owned(),
            "--intra-qp".to_owned(),
            "36".to_owned(),
            "--initial-qp".to_owned(),
            "38".to_owned(),
            "--bitrate-kbps".to_owned(),
            "16000".to_owned(),
        ])
        .unwrap();
        super::handle_event(
            &enc.shared,
            br#"{"event":"error","code":"stale_err","message":"stale"}"#,
        )
        .unwrap();
        assert!(enc.failure().is_some());
        enc.submitted = 12;

        // Reconfigure back to codec=hevc: clears stale min_qp=35, deduplicates --bitrate-kbps, and resets state
        enc.configure(&["--codec".to_owned(), "hevc".to_owned()])
            .unwrap();
        assert!(enc.failure().is_none());
        assert_eq!(enc.submitted_frames(), 0);
        assert_eq!(enc.min_qp, None);
        assert_eq!(
            enc.args
                .iter()
                .filter(|a| a.as_str() == "--bitrate-kbps")
                .count(),
            1
        );

        // Verify detached background reaper reaps child if wait times out during abort
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("0.15")
            .spawn()
            .unwrap();
        let child_pid = child.id() as i32;
        enc.shared.live_pgid.lock().unwrap().replace(child_pid);
        assert!(
            super::wait_child_and_clear_pgid(&mut child, &enc.shared, Duration::ZERO)
                .unwrap()
                .is_none()
        );
        super::spawn_detached_child_reaper(child, std::sync::Arc::clone(&enc.shared));
        let reap_deadline = Instant::now() + Duration::from_secs(2);
        while enc.shared.live_pgid.lock().unwrap().is_some() {
            assert!(
                Instant::now() < reap_deadline,
                "detached encoder reaper failed to reap child and clear live_pgid"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(unsafe { libc::kill(child_pid, 0) }, -1);

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-encoder-causal-timeout-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let helper = root.join("causal-timeout.sh");
        std::fs::write(
            &helper,
            "#!/bin/sh\nprintf '{\"event\":\"ready\"}\\n'\ncat >/dev/null\nprintf '{\"event\":\"error\",\"code\":\"vpu_hw_timeout\",\"message\":\"hardware hung\"}\\n'\nexec sleep 30\n",
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut encoder = EncoderProcess::with_transport(
            EncoderConfig {
                out_dir: &root,
                executable: &helper,
                width: 64,
                height: 32,
                fps: 30,
                bitrate_kbps: 8192,
                segment_frames: 30,
                path_prefix: "video/",
            },
            EncoderTransport::StdinPipe,
        )
        .unwrap();
        encoder.start().unwrap();
        let err = encoder.finish(Duration::from_millis(80)).unwrap_err();
        assert_eq!(err.code, "vpu_hw_timeout");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn abort_handle_unblocks_full_stdin_submission_and_kills_process_group() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-encoder-pgid-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let sub_pid_file = root.join("grandchild.pid");
        let helper = root.join("pgid-helper.sh");
        // Spawn a grandchild sleep in the same process group and never read stdin so pipe fills!
        std::fs::write(
            &helper,
            format!(
                "#!/bin/sh\nsleep 30 &\necho $! > \"{}\"\nprintf '{{\"event\":\"ready\"}}\\n'\nwait\n",
                sub_pid_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut encoder = EncoderProcess::with_transport(
            EncoderConfig {
                out_dir: &root,
                executable: &helper,
                width: 64,
                height: 32,
                fps: 30,
                bitrate_kbps: 8192,
                segment_frames: 30,
                path_prefix: "video/",
            },
            EncoderTransport::StdinPipe,
        )
        .unwrap();
        encoder.start().unwrap();
        let abort_handle = encoder.abort_handle();
        let encoder = std::sync::Arc::new(std::sync::Mutex::new(encoder));

        let grandchild_pid: i32 = std::fs::read_to_string(&sub_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();

        let enc_writer = std::sync::Arc::clone(&encoder);
        let writer = std::thread::spawn(move || {
            let mut guard = enc_writer.lock().unwrap();
            let big = vec![0x55_u8; 256 * 1024];
            for seq in 0..64_u64 {
                guard.submit_frame(seq, (seq + 1) * 1000, &big)?;
            }
            Ok::<(), super::EncoderProcessError>(())
        });

        std::thread::sleep(Duration::from_millis(40));
        let started = Instant::now();
        abort_handle.abort();
        let err = writer.join().unwrap().unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(matches!(
            err.code.as_str(),
            "encoder_aborted" | "encoder_unexpected_eof" | "write_failed"
        ));
        encoder.lock().unwrap().abort();

        // Wait briefly for grandchild in process group to die (or become a zombie when PID 1 in a
        // minimal PID namespace does not immediately reap reparented children).
        let reap_deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let alive = unsafe { libc::kill(grandchild_pid, 0) };
            let is_zombie = alive == 0
                && std::fs::read_to_string(format!("/proc/{grandchild_pid}/stat"))
                    .ok()
                    .and_then(|stat| {
                        stat.rsplit_once(") ")
                            .and_then(|(_, rest)| rest.chars().next())
                    })
                    .is_some_and(|state| matches!(state, 'Z' | 'X'));
            if alive == -1 || is_zombie {
                break;
            }
            assert!(
                Instant::now() < reap_deadline,
                "grandchild in encoder process group survived abort()"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn parses_session_ready_and_supports_async_spawn_and_idempotent_signal_eof() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        assert_eq!(
            parse_event(br#"{"event":"session_ready","warm_hit":true}"#).unwrap(),
            Some(EncoderEvent::SessionReady { warm_hit: true })
        );
        assert_eq!(
            parse_event(br#"{"event":"session_ready","warm_hit":false}"#).unwrap(),
            Some(EncoderEvent::SessionReady { warm_hit: false })
        );
        assert_eq!(
            parse_event(br#"{"event":"session_ready"}"#).unwrap(),
            Some(EncoderEvent::SessionReady { warm_hit: false })
        );

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-encoder-async-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let helper = root.join("async-helper.sh");
        let sha = "d".repeat(64);
        std::fs::write(
            &helper,
            format!(
                "#!/bin/sh\nprintf '{{\"event\":\"ready\"}}\\n'\ncat >/dev/null\nprintf '{{\"event\":\"fragment\",\"index\":0,\"start_frame\":0,\"end_frame\":1,\"duration_ticks\":1600,\"frag_offset\":100,\"frag_bytes\":512}}\\n'\nprintf '{{\"event\":\"sealed\",\"path\":\"session.mp4\",\"bytes\":1024,\"sha256\":\"{sha}\",\"frames\":1,\"duration_ticks\":1600,\"moof_count\":1,\"has_audio\":false}}\\n'\nprintf '{{\"event\":\"done\",\"muxed_frames\":1}}\\n'\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut encoder = EncoderProcess::with_transport(
            EncoderConfig {
                out_dir: &root,
                executable: &helper,
                width: 64,
                height: 32,
                fps: 30,
                bitrate_kbps: 8192,
                segment_frames: 30,
                path_prefix: "",
            },
            EncoderTransport::StdinPipe,
        )
        .unwrap();
        let bytes_counter = encoder.bytes_written_counter();
        assert_eq!(bytes_counter.load(std::sync::atomic::Ordering::Relaxed), 0);

        encoder.spawn_async().unwrap();
        encoder.wait_ready().unwrap();
        encoder.submit_frame(0, 1000, &[0xAB; 32]).unwrap();
        // Calling signal_eof() multiple times before finish_media() must be idempotent.
        encoder.signal_eof().unwrap();
        encoder.signal_eof().unwrap();

        let outcome = encoder.finish_media(Duration::from_secs(2)).unwrap();
        assert_eq!(outcome.fragments.len(), 1);
        assert_eq!(outcome.sealed.as_ref().unwrap().bytes, 1024);
        assert_eq!(
            bytes_counter.load(std::sync::atomic::Ordering::Relaxed),
            1024
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn warm_encoder_manager_reuses_worker_handles_abort_and_recovers_from_crash() {
        use miro_ego_core::config::{EncodingPreset, RecordingEncoding};
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("miro-ego-warm-mgr-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let pid_log = root.join("pids.log");
        let helper = root.join("persistent-helper.sh");
        let sha = "e".repeat(64);
        std::fs::write(
            &helper,
            format!(
                r#"#!/usr/bin/env bash
set -e
PERSIST=0; SHM=""; KICK=""; DONE=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --persistent) PERSIST=1; shift ;;
    --out-dir) exit 99 ;;
    --shm-fd) SHM="$2"; shift 2 ;;
    --kick-fd) KICK="$2"; shift 2 ;;
    --done-fd) DONE="$2"; shift 2 ;;
    *) shift ;;
  esac
done
test "$PERSIST" = "1"
test -e "/proc/self/fd/$SHM"
test -e "/proc/self/fd/$KICK"
test -e "/proc/self/fd/$DONE"
echo "$$" >> "{pid_log}"
printf '{{"event":"ready"}}\n'
SESSION=0
while IFS= read -r line; do
  case "$line" in
    *'"cmd":"shutdown"'*)
      exit 0
      ;;
    *'"cmd":"start_session"'*)
      SESSION=$((SESSION + 1))
      printf '{{"event":"session_ready","warm_hit":true}}\n'
      ABORTED=0
      while true; do
        if read -t 0.01 -r mid 2>/dev/null; then
          case "$mid" in
            *'"cmd":"abort_session"'*)
              ABORTED=1
              break
              ;;
            *'"cmd":"shutdown"'*)
              printf '{{"event":"error","code":"session_aborted","message":"shutdown"}}\n'
              printf '{{"event":"done","session":%d}}\n' "$SESSION"
              exit 0
              ;;
          esac
        fi
        FLAG_BYTE=$(dd if="/proc/self/fd/$SHM" bs=1 skip=20 count=1 2>/dev/null | od -An -tu1 | tr -d ' \n')
        if [ "${{FLAG_BYTE:-0}}" -ge 1 ]; then
          break
        fi
      done
      if [ "$ABORTED" = "1" ]; then
        printf '{{"event":"error","code":"session_aborted","message":"session aborted"}}\n'
        printf '{{"event":"done","session":%d}}\n' "$SESSION"
      else
        printf '{{"event":"fragment","index":0,"start_frame":0,"end_frame":1,"duration_ticks":1600,"frag_offset":64,"frag_bytes":4096}}\n'
        printf '{{"event":"sealed","path":"session.mp4","bytes":8192,"sha256":"{sha}","frames":1,"duration_ticks":1600,"moof_count":1,"has_audio":false}}\n'
        printf '{{"event":"done","session":%d}}\n' "$SESSION"
      fi
      ;;
  esac
done
"#,
                pid_log = pid_log.display(),
                sha = sha,
            ),
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let encoding = RecordingEncoding::from_preset(EncodingPreset::Standard);
        let mut warm_cfg = super::WarmEncoderConfig::from_recording_encoding(
            helper.clone(),
            64,
            32,
            30,
            &encoding,
        )
        .unwrap();
        warm_cfg.shm_config = ShmRingConfig {
            slot_count: 4,
            slot_capacity: 2 * 1024 * 1024,
        };
        let manager = super::WarmEncoderManager::new(warm_cfg).unwrap();
        assert!(!manager.is_warm());
        manager.spawn_prewarm().unwrap();

        let make_session = |name: &str| {
            super::PersistentSessionConfig::from_recording_encoding(
                root.join(name),
                "session.mp4",
                64,
                32,
                30,
                30,
                48_000,
                0,
                &encoding,
            )
        };

        // Session 1: acquires pre-warmed worker
        let s1 = manager.acquire_session(&make_session("s1")).unwrap();
        assert!(manager.is_warm());
        let bytes_counter = s1.lock().unwrap().bytes_written_counter();
        {
            let mut enc = s1.lock().unwrap();
            assert!(enc.is_persistent());
            enc.submit_frame(0, 1_000, &[0xAA; 64]).unwrap();
            enc.signal_eof().unwrap();
            enc.signal_eof().unwrap(); // idempotent
            let outcome = enc.finish_media(Duration::from_secs(3)).unwrap();
            assert_eq!(outcome.fragments.len(), 1);
            assert_eq!(outcome.sealed.as_ref().unwrap().bytes, 8192);
            assert_eq!(
                bytes_counter.load(std::sync::atomic::Ordering::Relaxed),
                8192
            );
            assert_eq!(enc.stats().get("session"), Some(&1));
            assert_eq!(
                enc.submit_frame(0, 2_000, &[0xBB; 32]).unwrap_err().code,
                "invalid_state"
            );
        }

        // Session 2: reuses the EXACT same persistent worker PID + SHM ring
        let s2 = manager.acquire_session(&make_session("s2")).unwrap();
        assert_eq!(
            bytes_counter.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "bytes_written counter must reset on new session"
        );
        {
            let mut enc = s2.lock().unwrap();
            enc.submit_frame(0, 3_000, &[0xCC; 64]).unwrap();
            let outcome = enc.finish_media(Duration::from_secs(3)).unwrap();
            assert_eq!(outcome.sealed.as_ref().unwrap().bytes, 8192);
            assert_eq!(enc.stats().get("session"), Some(&2));
        }

        // Session 3: mid-session abort keeps the persistent worker ALIVE
        let s3 = manager.acquire_session(&make_session("s3")).unwrap();
        {
            let mut enc = s3.lock().unwrap();
            enc.submit_frame(0, 4_000, &[0xDD; 64]).unwrap();
            let abort_h = enc.abort_handle();
            abort_h.abort();
            enc.abort();
            assert!(
                enc.is_alive(),
                "clean mid-session abort should keep warm worker alive"
            );
        }

        // Session 4: still reuses the SAME PID after mid-session abort
        let s4 = manager.acquire_session(&make_session("s4")).unwrap();
        {
            let mut enc = s4.lock().unwrap();
            enc.submit_frame(0, 5_000, &[0xEE; 64]).unwrap();
            let outcome = enc.finish_media(Duration::from_secs(3)).unwrap();
            assert_eq!(outcome.sealed.as_ref().unwrap().bytes, 8192);
            assert_eq!(enc.stats().get("session"), Some(&4));
        }

        let pids_before_crash: Vec<i32> = std::fs::read_to_string(&pid_log)
            .unwrap()
            .lines()
            .map(|l| l.trim().parse().unwrap())
            .collect();
        assert_eq!(
            pids_before_crash.len(),
            1,
            "sessions 1..4 should have reused a single worker PID, got: {pids_before_crash:?}"
        );
        let first_pid = pids_before_crash[0];

        // Simulate external crash (SIGKILL) while idle -> manager must auto-recover on Session 5
        unsafe {
            libc::kill(first_pid, libc::SIGKILL);
        }
        std::thread::sleep(Duration::from_millis(40));

        let s5 = manager.acquire_session(&make_session("s5")).unwrap();
        {
            let mut enc = s5.lock().unwrap();
            enc.submit_frame(0, 6_000, &[0xFF; 64]).unwrap();
            let outcome = enc.finish_media(Duration::from_secs(3)).unwrap();
            assert_eq!(outcome.sealed.as_ref().unwrap().bytes, 8192);
            assert_eq!(enc.stats().get("session"), Some(&1));
        }

        let pids_after_crash: Vec<i32> = std::fs::read_to_string(&pid_log)
            .unwrap()
            .lines()
            .map(|l| l.trim().parse().unwrap())
            .collect();
        assert_eq!(pids_after_crash.len(), 2);
        let second_pid = pids_after_crash[1];
        assert_ne!(first_pid, second_pid);

        // Clean shutdown terminates and reaps the recovered worker.
        manager.shutdown();
        assert!(!manager.is_warm());
        assert_eq!(unsafe { libc::kill(second_pid, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn warm_encoder_manager_interoperates_with_compiled_c_mock_encoder_if_built() {
        use crate::session::shm_ring::SyncSlotBundle;
        use miro_ego_core::config::{EncodingPreset, RecordingEncoding};
        use sha2::{Digest, Sha256};
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let mock_bin = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../csrc/miro-ego-encoder/tests/build/miro-ego-encoder-mock");
        if !mock_bin.is_file() {
            return;
        }

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-warm-c-interop-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();

        let mut h264_enc = RecordingEncoding::from_preset(EncodingPreset::Standard);
        h264_enc.bitrate_kbps = 4096;
        h264_enc.gop_frames = 3;

        let mut warm_cfg =
            super::WarmEncoderConfig::from_recording_encoding(mock_bin, 64, 32, 30, &h264_enc)
                .unwrap();
        warm_cfg.shm_config = ShmRingConfig {
            slot_count: 8,
            slot_capacity: 2 * 1024 * 1024,
        };
        let manager = super::WarmEncoderManager::new(warm_cfg).unwrap();
        manager.prewarm().unwrap();
        assert!(manager.is_warm());

        let jpeg = [0xAA_u8; 128];
        let pcm = [0x11_u8; 1600 * 4];
        let meta = br#"{"seq":0}"#;

        // Session 1: H.264 + audio, 5 frames (1 full frag + 1 tail frag merged with mfra)
        let dir1 = root.join("s1");
        let s1_cfg = super::PersistentSessionConfig::from_recording_encoding(
            dir1.clone(),
            "session.mp4",
            64,
            32,
            30,
            3,
            48_000,
            1,
            &h264_enc,
        );
        let s1 = manager.acquire_session(&s1_cfg).unwrap();
        {
            let mut enc = s1.lock().unwrap();
            for seq in 0..5_u64 {
                enc.submit_sync_bundle_with_stop_check(
                    SyncSlotBundle {
                        frame_seq: seq,
                        monotonic_ns: (seq + 1) * 33_333_000,
                        sample_number: seq * 1600,
                        duration_ticks: 1600,
                        jpeg: &jpeg,
                        pcm: &pcm,
                        meta,
                    },
                    || false,
                )
                .unwrap();
            }
            enc.signal_eof().unwrap();
            let outcome = enc.finish_media(Duration::from_secs(5)).unwrap();
            assert_eq!(outcome.fragments.len(), 2);
            let sealed = outcome.sealed.unwrap();
            assert_eq!(sealed.frames, 5);
            let disk_bytes = std::fs::read(dir1.join("session.mp4")).unwrap();
            assert_eq!(disk_bytes.len() as u64, sealed.bytes);
            let actual_sha = format!("{:x}", Sha256::digest(&disk_bytes));
            assert_eq!(actual_sha, sealed.sha256);
            assert_eq!(enc.stats().get("fdatasync_count"), Some(&2));
            assert_eq!(enc.stats().get("dir_sync_count"), Some(&1));
        }

        // Session 2: Param change to HEVC, 6 frames, no audio
        let mut hevc_enc = RecordingEncoding::from_preset(EncodingPreset::Efficient);
        hevc_enc.bitrate_kbps = 8192;
        hevc_enc.gop_frames = 6;
        let dir2 = root.join("s2");
        let s2_cfg = super::PersistentSessionConfig::from_recording_encoding(
            dir2.clone(),
            "session.mp4",
            64,
            32,
            30,
            6,
            48_000,
            0,
            &hevc_enc,
        );
        let s2 = manager.acquire_session(&s2_cfg).unwrap();
        {
            let mut enc = s2.lock().unwrap();
            for seq in 0..6_u64 {
                enc.submit_frame(seq, (seq + 1) * 33_333_000, &jpeg)
                    .unwrap();
            }
            let outcome = enc.finish_media(Duration::from_secs(5)).unwrap();
            assert_eq!(outcome.fragments.len(), 1);
            let sealed = outcome.sealed.unwrap();
            assert_eq!(sealed.frames, 6);
            let disk_bytes = std::fs::read(dir2.join("session.mp4")).unwrap();
            assert_eq!(disk_bytes.len() as u64, sealed.bytes);
            assert!(disk_bytes.windows(4).any(|w| w == b"hvc1"));
            let actual_sha = format!("{:x}", Sha256::digest(&disk_bytes));
            assert_eq!(actual_sha, sealed.sha256);
        }

        // Session 3: Mid-session abort keeps C worker alive, followed by Session 4 recovery
        let dir3 = root.join("s3");
        let s3_cfg = super::PersistentSessionConfig::from_recording_encoding(
            dir3,
            "session.mp4",
            64,
            32,
            30,
            6,
            48_000,
            0,
            &hevc_enc,
        );
        let s3 = manager.acquire_session(&s3_cfg).unwrap();
        {
            let mut enc = s3.lock().unwrap();
            enc.submit_frame(0, 1_000_000, &jpeg).unwrap();
            enc.abort_handle().abort();
            enc.abort();
            assert!(enc.is_alive());
        }

        let dir4 = root.join("s4");
        let s4_cfg = super::PersistentSessionConfig::from_recording_encoding(
            dir4.clone(),
            "session.mp4",
            64,
            32,
            30,
            6,
            48_000,
            0,
            &hevc_enc,
        )
        .with_sync_dir(false);
        assert!(!s4_cfg.sync_dir);
        let s4 = manager.acquire_session(&s4_cfg).unwrap();
        {
            let mut enc = s4.lock().unwrap();
            for seq in 0..3_u64 {
                enc.submit_frame(seq, (seq + 1) * 33_333_000, &jpeg)
                    .unwrap();
            }
            let outcome = enc.finish_media(Duration::from_secs(5)).unwrap();
            let sealed = outcome.sealed.unwrap();
            assert_eq!(sealed.frames, 3);
            let disk_bytes = std::fs::read(dir4.join("session.mp4")).unwrap();
            let actual_sha = format!("{:x}", Sha256::digest(&disk_bytes));
            assert_eq!(actual_sha, sealed.sha256);
            assert_eq!(enc.stats().get("dir_sync_count"), Some(&0));
            assert!(
                enc.stats()
                    .get("fdatasync_count")
                    .copied()
                    .unwrap_or_default()
                    >= 1
            );
        }

        // Default Session 1 had sync_dir=true -> verify dir_sync_count=1 on Session 2 above and
        // also verify one-shot with_sync_dir(false) passes --no-dir-sync against real C mock.
        let oneshot_dir = root.join("oneshot_nosync");
        let mut oneshot = EncoderProcess::with_transport(
            EncoderConfig {
                out_dir: &oneshot_dir,
                executable: &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../csrc/miro-ego-encoder/tests/build/miro-ego-encoder-mock"),
                width: 64,
                height: 32,
                fps: 30,
                bitrate_kbps: 4096,
                segment_frames: 3,
                path_prefix: "",
            },
            EncoderTransport::ShmRing(ShmRingConfig {
                slot_count: 8,
                slot_capacity: 2 * 1024 * 1024,
            }),
        )
        .unwrap()
        .with_sync_dir(false)
        .unwrap();
        oneshot.configure(&h264_enc.encoder_arguments()).unwrap();
        oneshot
            .set_fmp4_options("session.mp4", 3, 48_000, 0)
            .unwrap();
        assert!(!oneshot.sync_dir());
        oneshot.start().unwrap();
        for seq in 0..3_u64 {
            oneshot
                .submit_frame(seq, (seq + 1) * 33_333_000, &jpeg)
                .unwrap();
        }
        let outcome = oneshot.finish_media(Duration::from_secs(5)).unwrap();
        let sealed = outcome.sealed.unwrap();
        assert_eq!(sealed.frames, 3);
        let disk_bytes = std::fs::read(oneshot_dir.join("session.mp4")).unwrap();
        assert_eq!(format!("{:x}", Sha256::digest(&disk_bytes)), sealed.sha256);
        assert_eq!(oneshot.stats().get("dir_sync_count"), Some(&0));
        assert!(
            oneshot
                .stats()
                .get("fdatasync_count")
                .copied()
                .unwrap_or_default()
                >= 1
        );

        manager.shutdown();
        assert!(!manager.is_warm());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn sync_dir_defaults_true_and_propagates_to_oneshot_cli_and_persistent_json() {
        use miro_ego_core::config::{EncodingPreset, RecordingEncoding};
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-sync-dir-wire-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();

        let encoding = RecordingEncoding::from_preset(EncodingPreset::Standard);
        let default_session = super::PersistentSessionConfig::from_recording_encoding(
            root.join("s1"),
            "session.mp4",
            64,
            32,
            30,
            30,
            48_000,
            0,
            &encoding,
        );
        assert!(default_session.sync_dir);
        let no_sync_session = default_session.clone().with_sync_dir(false);
        assert!(!no_sync_session.sync_dir);

        // One-shot EncoderProcess defaults to sync_dir=true, preserves false across configure()
        // and set_fmp4_options(), and rejects set_sync_dir() on persistent workers.
        let mut oneshot_cfg = EncoderProcess::new(EncoderConfig {
            out_dir: &root,
            executable: std::path::Path::new("/bin/true"),
            width: 3840,
            height: 1080,
            fps: 30,
            bitrate_kbps: 8192,
            segment_frames: 30,
            path_prefix: "",
        })
        .unwrap();
        assert!(oneshot_cfg.sync_dir());
        oneshot_cfg.set_sync_dir(false).unwrap();
        assert!(!oneshot_cfg.sync_dir());
        oneshot_cfg
            .configure(&encoding.encoder_arguments())
            .unwrap();
        oneshot_cfg
            .set_fmp4_options("session.mp4", 30, 48_000, 0)
            .unwrap();
        assert!(!oneshot_cfg.sync_dir());

        let mut warm_cfg = super::WarmEncoderConfig::from_recording_encoding(
            std::path::PathBuf::from("/bin/true"),
            64,
            32,
            30,
            &encoding,
        )
        .unwrap();
        warm_cfg.shm_config = ShmRingConfig {
            slot_count: 4,
            slot_capacity: 2 * 1024 * 1024,
        };
        let mut persist_proc = EncoderProcess::new_persistent(warm_cfg.clone()).unwrap();
        assert_eq!(
            persist_proc.set_sync_dir(false).unwrap_err().code,
            "invalid_state"
        );

        // Wire-level verification against a capture script:
        // 1) One-shot default omits --no-dir-sync; with_sync_dir(false) passes --no-dir-sync.
        // 2) Persistent start_session JSON carries "sync_dir":true by default and "sync_dir":false
        //    when configured with with_sync_dir(false).
        let args_log = root.join("args.log");
        let ctrl_log = root.join("ctrl.log");
        let script = root.join("capture-args.sh");
        std::fs::write(
            &script,
            format!(
                r#"#!/bin/sh
echo "$*" >> "{args_log}"
PERSIST=0
for arg in "$@"; do
  if [ "$arg" = "--persistent" ]; then
    PERSIST=1
  fi
done
printf '{{"event":"ready"}}\n'
if [ "$PERSIST" = "1" ]; then
  while IFS= read -r line; do
    echo "$line" >> "{ctrl_log}"
    case "$line" in
      *'"cmd":"shutdown"'*)
        exit 0
        ;;
      *'"cmd":"start_session"'*)
        printf '{{"event":"session_ready","warm_hit":true}}\n'
        printf '{{"event":"done","submitted":0}}\n'
        ;;
    esac
  done
else
  printf '{{"event":"done","submitted":0}}\n'
fi
"#,
                args_log = args_log.display(),
                ctrl_log = ctrl_log.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut p_default = EncoderProcess::with_transport(
            EncoderConfig {
                out_dir: &root,
                executable: &script,
                width: 64,
                height: 32,
                fps: 30,
                bitrate_kbps: 4096,
                segment_frames: 30,
                path_prefix: "",
            },
            EncoderTransport::StdinPipe,
        )
        .unwrap();
        p_default.start().unwrap();
        assert_eq!(
            p_default.set_sync_dir(false).unwrap_err().code,
            "invalid_state"
        );
        p_default.finish_media(Duration::from_secs(3)).unwrap();

        let mut p_nosync = EncoderProcess::with_transport(
            EncoderConfig {
                out_dir: &root,
                executable: &script,
                width: 64,
                height: 32,
                fps: 30,
                bitrate_kbps: 4096,
                segment_frames: 30,
                path_prefix: "",
            },
            EncoderTransport::StdinPipe,
        )
        .unwrap()
        .with_sync_dir(false)
        .unwrap();
        p_nosync.start().unwrap();
        p_nosync.finish_media(Duration::from_secs(3)).unwrap();

        warm_cfg.executable = script;
        let manager = super::WarmEncoderManager::new(warm_cfg).unwrap();
        {
            let arc = manager.acquire_session(&default_session).unwrap();
            let mut enc = arc.lock().unwrap();
            enc.finish_media(Duration::from_secs(3)).unwrap();
        }
        {
            let arc = manager.acquire_session(&no_sync_session).unwrap();
            let mut enc = arc.lock().unwrap();
            enc.finish_media(Duration::from_secs(3)).unwrap();
        }
        manager.shutdown();

        let args_lines: Vec<String> = std::fs::read_to_string(&args_log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(args_lines.len(), 3);
        assert!(!args_lines[0].contains("--no-dir-sync"));
        assert!(args_lines[1].contains("--no-dir-sync"));
        assert!(args_lines[2].contains("--persistent"));
        assert!(!args_lines[2].contains("--no-dir-sync"));

        let ctrl_lines: Vec<String> = std::fs::read_to_string(&ctrl_log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let start_cmds: Vec<serde_json::Value> = ctrl_lines
            .iter()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|v| v.get("cmd").and_then(|c| c.as_str()) == Some("start_session"))
            .collect();
        assert_eq!(start_cmds.len(), 2);
        assert_eq!(
            start_cmds[0].get("sync_dir").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            start_cmds[1].get("sync_dir").and_then(|v| v.as_bool()),
            Some(false)
        );

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn warm_encoder_manager_detects_persistent_unsupported_and_allows_oneshot_fallback() {
        use miro_ego_core::config::{EncodingPreset, RecordingEncoding};
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-persist-unsup-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let spawn_log = root.join("spawns.log");
        let helper = root.join("legacy-oneshot-encoder.sh");
        let sha = "c".repeat(64);
        std::fs::write(
            &helper,
            format!(
                r#"#!/bin/sh
echo "$*" >> "{spawn_log}"
SHM=""
while [ $# -gt 0 ]; do
  case "$1" in
    --persistent)
      echo "usage: miro-ego-encoder --out-dir DIR [--shm-fd FD --kick-fd FD --done-fd FD]" >&2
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
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let encoding = RecordingEncoding::from_preset(EncodingPreset::Standard);
        let mut warm_cfg = super::WarmEncoderConfig::from_recording_encoding(
            helper.clone(),
            64,
            32,
            30,
            &encoding,
        )
        .unwrap();
        warm_cfg.shm_config = ShmRingConfig {
            slot_count: 4,
            slot_capacity: 2 * 1024 * 1024,
        };
        let session_cfg = super::PersistentSessionConfig::from_recording_encoding(
            root.join("s1"),
            "session.mp4",
            64,
            32,
            30,
            30,
            48_000,
            0,
            &encoding,
        );

        // Path A: spawn_prewarm() + acquire_session() detects exit 2 before ready on the
        // prewarmed child without spawning a redundant second --persistent child.
        let manager = super::WarmEncoderManager::new(warm_cfg.clone()).unwrap();
        manager.spawn_prewarm().unwrap();
        let err = match manager.acquire_session(&session_cfg) {
            Ok(_) => panic!("expected persistent_unsupported error"),
            Err(err) => err,
        };
        assert!(err.is_persistent_unsupported(), "unexpected error: {err:?}");
        assert!(manager.is_persistent_unsupported());
        assert!(!manager.is_warm());

        // Subsequent acquire_session() short-circuits immediately without respawning.
        let err2 = match manager.acquire_session(&session_cfg) {
            Ok(_) => panic!("expected cached persistent_unsupported error"),
            Err(err) => err,
        };
        assert!(err2.is_persistent_unsupported());
        let persistent_spawns = std::fs::read_to_string(&spawn_log)
            .unwrap()
            .lines()
            .filter(|line| line.contains("--persistent"))
            .count();
        assert_eq!(
            persistent_spawns, 1,
            "legacy binary must only be probed with --persistent once"
        );

        // One-shot fallback via spawn_async() + wait_ready() succeeds against the same binary.
        let mut oneshot = EncoderProcess::with_transport(
            EncoderConfig {
                out_dir: &root.join("oneshot"),
                executable: &helper,
                width: 64,
                height: 32,
                fps: 30,
                bitrate_kbps: u64::from(encoding.bitrate_kbps),
                segment_frames: 30,
                path_prefix: "",
            },
            EncoderTransport::ShmRing(warm_cfg.shm_config),
        )
        .unwrap();
        oneshot.configure(&encoding.encoder_arguments()).unwrap();
        oneshot
            .set_fmp4_options("session.mp4", 30, 48_000, 0)
            .unwrap();
        oneshot.spawn_async().unwrap();
        oneshot.wait_ready().unwrap();
        assert!(!oneshot.is_persistent());
        oneshot.submit_frame(0, 1_000, &[0xAA; 64]).unwrap();
        oneshot.signal_eof().unwrap();
        let outcome = oneshot.finish_media(Duration::from_secs(3)).unwrap();
        assert_eq!(outcome.sealed.as_ref().unwrap().bytes, 4096);

        // Path B: a persistent-capable binary that fails with a structured JSON error (exit 3)
        // must NOT be misclassified as persistent_unsupported.
        let failing_persistent = root.join("failing-persistent-encoder.sh");
        std::fs::write(
            &failing_persistent,
            "#!/bin/sh\nprintf '{\"event\":\"error\",\"code\":\"pipeline_open_failed\",\"message\":\"jpu_unavailable\"}\\n'\nexit 3\n",
        )
        .unwrap();
        std::fs::set_permissions(&failing_persistent, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let mut failing_cfg = warm_cfg;
        failing_cfg.executable = failing_persistent;
        let manager_fail = super::WarmEncoderManager::new(failing_cfg).unwrap();
        let fail_err = match manager_fail.acquire_session(&session_cfg) {
            Ok(_) => panic!("expected pipeline_open_failed"),
            Err(err) => err,
        };
        assert_eq!(fail_err.code, "pipeline_open_failed");
        assert!(!fail_err.is_persistent_unsupported());
        assert!(!manager_fail.is_persistent_unsupported());

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_output_path_traversal_audio_timescale_mismatch_persistent_configure_and_validates_fdatasync_cadence()
     {
        let root = std::env::temp_dir().join(format!(
            "miro-ego-cap-sec-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let encoding = super::RecordingEncoding::default();
        let mut oneshot = EncoderProcess::new(EncoderConfig {
            out_dir: &root,
            executable: std::path::Path::new("/bin/true"),
            width: 64,
            height: 32,
            fps: 30,
            bitrate_kbps: 4000,
            segment_frames: 30,
            path_prefix: "",
        })
        .unwrap();

        // CAP-03: reject path traversal, absolute paths, subdirectories, '.', '..', control chars.
        for bad in [
            "",
            ".",
            "..",
            "/tmp/escape.mp4",
            "../escape.mp4",
            "sub/session.mp4",
            "sub\\session.mp4",
            "bad\n.mp4",
        ] {
            assert_eq!(
                oneshot
                    .set_fmp4_options(bad, 30, 48_000, 0)
                    .unwrap_err()
                    .code,
                "invalid_argument",
                "one-shot must reject output_file={bad:?}"
            );
            let bad_session = super::PersistentSessionConfig::from_recording_encoding(
                root.clone(),
                bad,
                64,
                32,
                30,
                30,
                48_000,
                0,
                &encoding,
            );
            assert_eq!(
                super::validate_persistent_session_config(&bad_session)
                    .unwrap_err()
                    .code,
                "invalid_argument",
                "persistent must reject output_file={bad:?}"
            );
        }

        // CAP-05: reject audio_tracks=1 with non-48000 timescale and timescale > 1_000_000.
        assert_eq!(
            oneshot
                .set_fmp4_options("session.mp4", 30, 90_000, 1)
                .unwrap_err()
                .code,
            "invalid_argument"
        );
        assert_eq!(
            oneshot
                .set_fmp4_options("session.mp4", 30, 1_000_001, 0)
                .unwrap_err()
                .code,
            "invalid_argument"
        );
        oneshot
            .set_fmp4_options("session.mp4", 30, 48_000, 1)
            .unwrap();
        let bad_audio_session = super::PersistentSessionConfig::from_recording_encoding(
            root.clone(),
            "session.mp4",
            64,
            32,
            30,
            30,
            90_000,
            1,
            &encoding,
        );
        assert_eq!(
            super::validate_persistent_session_config(&bad_audio_session)
                .unwrap_err()
                .code,
            "invalid_argument"
        );

        // CAP-07: calling configure() on a persistent EncoderProcess must fail with invalid_state
        // instead of misaligning `--persistent` in base_args.
        let warm_cfg = super::WarmEncoderConfig::from_recording_encoding(
            std::path::PathBuf::from("/bin/true"),
            64,
            32,
            30,
            &encoding,
        )
        .unwrap();
        let mut persistent = EncoderProcess::new_persistent(warm_cfg).unwrap();
        let before_args = persistent.args.clone();
        assert_eq!(
            persistent
                .configure(&["--codec".to_owned(), "hevc".to_owned()])
                .unwrap_err()
                .code,
            "invalid_state"
        );
        assert_eq!(persistent.args, before_args);

        // CAP-16: fdatasync_every_fragments defaults to 1, validates 1..=60, and rejects persistent.
        assert_eq!(oneshot.fdatasync_every_fragments(), 1);
        assert_eq!(
            oneshot.set_fdatasync_every_fragments(0).unwrap_err().code,
            "invalid_argument"
        );
        assert_eq!(
            oneshot.set_fdatasync_every_fragments(61).unwrap_err().code,
            "invalid_argument"
        );
        oneshot.set_fdatasync_every_fragments(5).unwrap();
        assert_eq!(oneshot.fdatasync_every_fragments(), 5);
        assert_eq!(
            persistent
                .set_fdatasync_every_fragments(5)
                .unwrap_err()
                .code,
            "invalid_state"
        );

        let valid_session = super::PersistentSessionConfig::from_recording_encoding(
            root.clone(),
            "session.mp4",
            64,
            32,
            30,
            30,
            48_000,
            1,
            &encoding,
        );
        assert_eq!(valid_session.fdatasync_every_fragments, 1);
        assert!(super::validate_persistent_session_config(&valid_session).is_ok());
        assert!(
            super::validate_persistent_session_config(
                &valid_session.clone().with_fdatasync_every_fragments(5)
            )
            .is_ok()
        );
        assert_eq!(
            super::validate_persistent_session_config(
                &valid_session.clone().with_fdatasync_every_fragments(0)
            )
            .unwrap_err()
            .code,
            "invalid_argument"
        );
        assert_eq!(
            super::validate_persistent_session_config(
                &valid_session.with_fdatasync_every_fragments(61)
            )
            .unwrap_err()
            .code,
            "invalid_argument"
        );

        std::fs::remove_dir_all(root).unwrap();
    }
}
