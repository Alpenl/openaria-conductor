use crate::hardware::bounded::{self, Consumer, Producer};
use crate::hardware::jpeg;
use crate::hardware::preview::{LatestBuffer, PreviewDemandPredicate};
use crate::hardware::turbojpeg::{TransformHandle, TurboJpegError};
use crate::hardware::v4l2::{
    Capture, CaptureError, ExposureConfig, FocusStatus, FrameProcessOutcome,
    MAX_CONSECUTIVE_BAD_FRAMES,
};
use miro_ego_core::config::ExposureSetting;
use std::fmt;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub type DropCallback = Arc<dyn Fn(u64, u64) + Send + Sync>;
pub type FullRatePredicate = Arc<dyn Fn() -> bool + Send + Sync>;

const PRODUCER_POLL: Duration = Duration::from_millis(50);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(2);
/// Keepalive frame interval when no recorder or preview viewer needs full sensor cadence (~3 Hz).
const IDLE_KEEPALIVE_INTERVAL: Duration = Duration::from_millis(333);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamError {
    pub code: &'static str,
    pub message: String,
}

impl StreamError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl From<CaptureError> for StreamError {
    fn from(error: CaptureError) -> Self {
        Self::new(error.code, error.message)
    }
}

impl From<TurboJpegError> for StreamError {
    fn from(error: TurboJpegError) -> Self {
        Self::new(error.code, error.message)
    }
}

/// Number of independent pool slots for zero-alloc frame byte recycling on the RT camera thread.
const FRAME_POOL_SLOTS: usize = 32;
/// Buffers pre-allocated and pre-faulted on `SCHED_OTHER` before `native-camera` enters `SCHED_FIFO`.
const FRAME_POOL_PREWARM: usize = 12;
/// Maximum retained capacity per pooled buffer (prevents hoarding an anomalous multi-MiB frame).
const FRAME_POOL_MAX_RETAINED_BYTES: usize = 4 * 1024 * 1024;

/// Lock-free-on-RT byte buffer pool using independent per-slot `try_lock` cells so the
/// `SCHED_FIFO` `native-camera` producer never blocks on `SCHED_OTHER` consumers recycling frames.
pub(crate) struct FrameBufferPool {
    slots: [Mutex<Option<Vec<u8>>>; FRAME_POOL_SLOTS],
    acquire_cursor: AtomicUsize,
    recycle_cursor: AtomicUsize,
    initial_capacity: usize,
    #[cfg(test)]
    heap_allocations: AtomicU64,
}

impl FrameBufferPool {
    pub(crate) fn new(width: i32, height: i32) -> Arc<Self> {
        let initial_capacity = ((width.max(0) as usize).saturating_mul(height.max(0) as usize) / 4)
            .clamp(64 * 1024, 768 * 1024);
        let pool = Arc::new(Self {
            slots: std::array::from_fn(|_| Mutex::new(None)),
            acquire_cursor: AtomicUsize::new(0),
            recycle_cursor: AtomicUsize::new(0),
            initial_capacity,
            #[cfg(test)]
            heap_allocations: AtomicU64::new(0),
        });
        // Pre-allocate and pre-fault buffers while still SCHED_OTHER to eliminate RT page faults.
        for slot in pool.slots.iter().take(FRAME_POOL_PREWARM) {
            let mut buf = vec![0_u8; initial_capacity];
            buf.clear();
            if let Ok(mut guard) = slot.lock() {
                *guard = Some(buf);
            }
        }
        pool
    }

    pub(crate) fn acquire_copy(self: &Arc<Self>, payload: &[u8]) -> FrameBytes {
        let start = self.acquire_cursor.fetch_add(1, Ordering::Relaxed);
        let mut chosen: Option<Vec<u8>> = None;
        for offset in 0..FRAME_POOL_SLOTS {
            let idx = (start + offset) % FRAME_POOL_SLOTS;
            if let Ok(mut guard) = self.slots[idx].try_lock()
                && let Some(buf) = guard.take()
            {
                chosen = Some(buf);
                break;
            }
        }
        let mut buf = match chosen {
            Some(mut buf) => {
                buf.clear();
                if buf.capacity() < payload.len() {
                    #[cfg(test)]
                    self.heap_allocations.fetch_add(1, Ordering::Relaxed);
                    buf.reserve(payload.len());
                }
                buf
            }
            None => {
                #[cfg(test)]
                self.heap_allocations.fetch_add(1, Ordering::Relaxed);
                Vec::with_capacity(payload.len().max(self.initial_capacity))
            }
        };
        buf.extend_from_slice(payload);
        FrameBytes::Pooled(PooledFrameBytes {
            data: buf,
            pool: Arc::clone(self),
        })
    }

    fn recycle(&self, mut buf: Vec<u8>) {
        if buf.capacity() == 0 || buf.capacity() > FRAME_POOL_MAX_RETAINED_BYTES {
            return;
        }
        buf.clear();
        let start = self.recycle_cursor.fetch_add(1, Ordering::Relaxed);
        for offset in 0..FRAME_POOL_SLOTS {
            let idx = (start + offset) % FRAME_POOL_SLOTS;
            if let Ok(mut guard) = self.slots[idx].try_lock()
                && guard.is_none()
            {
                *guard = Some(buf);
                return;
            }
        }
    }
}

pub struct PooledFrameBytes {
    data: Vec<u8>,
    pool: Arc<FrameBufferPool>,
}

impl Drop for PooledFrameBytes {
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.data);
        self.pool.recycle(buf);
    }
}

/// Owned frame byte storage backed either by a recycled [`FrameBufferPool`] buffer (zero per-frame
/// heap allocation on the RT camera thread) or a shared `Arc<[u8]>`.
pub enum FrameBytes {
    Pooled(PooledFrameBytes),
    Shared(Arc<[u8]>),
}

impl FrameBytes {
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Pooled(buf) => buf.data.as_slice(),
            Self::Shared(arc) => arc,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }

    /// Materializes a shared `Arc<[u8]>` for preview fan-out (invoked only on `SCHED_OTHER`
    /// when a preview consumer is active).
    pub fn to_shared_arc(&self) -> Arc<[u8]> {
        match self {
            Self::Pooled(buf) => Arc::from(buf.data.as_slice()),
            Self::Shared(arc) => Arc::clone(arc),
        }
    }
}

impl Default for FrameBytes {
    fn default() -> Self {
        Self::Shared(Arc::from([]))
    }
}

impl Deref for FrameBytes {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[u8]> for FrameBytes {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl fmt::Debug for FrameBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameBytes")
            .field("len", &self.len())
            .field("pooled", &matches!(self, Self::Pooled(_)))
            .finish()
    }
}

impl From<Arc<[u8]>> for FrameBytes {
    fn from(arc: Arc<[u8]>) -> Self {
        Self::Shared(arc)
    }
}

impl From<Vec<u8>> for FrameBytes {
    fn from(vec: Vec<u8>) -> Self {
        Self::Shared(Arc::from(vec))
    }
}

impl From<&[u8]> for FrameBytes {
    fn from(slice: &[u8]) -> Self {
        Self::Shared(Arc::from(slice))
    }
}

pub struct Frame {
    pub buffer_flags: u32,
    pub dequeue_monotonic_ns: u64,
    pub source_sequence: u64,
    pub host_monotonic_ns: u64,
    pub host_monotonic_raw_ns: u64,
    pub application_dropped_before: u64,
    pub corrupt_dropped_before: u64,
    pub idle_skipped_before: u64,
    pub producer_max_interval_ns: u64,
    pub producer_max_control_ns: u64,
    pub producer_max_read_ns: u64,
    pub jpeg_bounds: Option<(usize, usize)>,
    pub left: Vec<u8>,
    pub right: Vec<u8>,
    pub raw_side_by_side: FrameBytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameValidation {
    pub dropped_before: u64,
    pub queue_rejected: u64,
    pub source_gap: u64,
}

#[derive(Debug, Default)]
pub struct FrameValidator {
    last_source_sequence: Option<u64>,
    last_host_time: Option<u64>,
}

impl FrameValidator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.last_source_sequence = None;
        self.last_host_time = None;
    }

    pub fn validate(
        &mut self,
        source_sequence: i64,
        host_monotonic_ns: i64,
        valid: bool,
        has_payload: bool,
        application_dropped_before: i64,
    ) -> Result<FrameValidation, StreamError> {
        self.validate_with_idle_skips(
            source_sequence,
            host_monotonic_ns,
            valid,
            has_payload,
            application_dropped_before,
            0,
        )
    }

    pub fn validate_with_idle_skips(
        &mut self,
        source_sequence: i64,
        host_monotonic_ns: i64,
        valid: bool,
        has_payload: bool,
        application_dropped_before: i64,
        idle_skipped_before: u64,
    ) -> Result<FrameValidation, StreamError> {
        if !valid || source_sequence < 0 || host_monotonic_ns < 0 || !has_payload {
            return Err(StreamError::new(
                "bad_frame",
                "camera returned incomplete or invalid stereo frame",
            ));
        }
        if application_dropped_before < 0 {
            return Err(StreamError::new(
                "invalid_drop_accounting",
                "application dropped frame count must not be negative",
            ));
        }
        let source_sequence = u64::try_from(source_sequence)
            .map_err(|_| StreamError::new("bad_frame", "camera source sequence is out of range"))?;
        let host_monotonic_ns = u64::try_from(host_monotonic_ns)
            .map_err(|_| StreamError::new("bad_frame", "camera timestamp is out of range"))?;
        let application_dropped_before =
            u64::try_from(application_dropped_before).map_err(|_| {
                StreamError::new(
                    "invalid_drop_accounting",
                    "application dropped frame count is out of range",
                )
            })?;

        let mut dropped_before = 0;
        let mut queue_rejected = 0;
        let mut source_gap = 0;
        if let Some(last_source_sequence) = self.last_source_sequence {
            if source_sequence <= last_source_sequence {
                return Err(StreamError::new(
                    "sequence_regression",
                    "camera source sequence repeated or regressed",
                ));
            }
            let total_gap = source_sequence - last_source_sequence - 1;
            let accounted = application_dropped_before.checked_add(idle_skipped_before);
            if accounted.is_none_or(|sum| sum > total_gap) {
                return Err(StreamError::new(
                    "invalid_drop_accounting",
                    "application dropped frame count exceeds camera source sequence gap",
                ));
            }
            dropped_before = total_gap - idle_skipped_before;
            queue_rejected = application_dropped_before;
            source_gap = dropped_before - application_dropped_before;
        } else if application_dropped_before != 0 {
            dropped_before = application_dropped_before;
            queue_rejected = application_dropped_before;
        }

        if let Some(last_host_time) = self.last_host_time {
            if host_monotonic_ns <= last_host_time {
                return Err(StreamError::new(
                    "timestamp_regression",
                    "camera host timestamp repeated or regressed",
                ));
            }
        }
        self.last_source_sequence = Some(source_sequence);
        self.last_host_time = Some(host_monotonic_ns);
        Ok(FrameValidation {
            dropped_before,
            queue_rejected,
            source_gap,
        })
    }
}

struct Resources {
    capture: Capture,
    splitter: Option<TransformHandle>,
    width: i32,
    height: i32,
    controls: Option<Receiver<ControlCommand>>,
}

impl Resources {
    fn close(&mut self) {
        self.capture.close();
        if let Some(splitter) = self.splitter.as_mut() {
            splitter.close();
        }
    }
}

enum ControlCommand {
    FocusStatus(Sender<Result<Option<FocusStatus>, CaptureError>>),
    SetFocus {
        value: Option<i32>,
        auto_enabled: Option<bool>,
        response: Sender<Result<FocusStatus, CaptureError>>,
    },
    SetExposure {
        exposure: ExposureSetting,
        response: Sender<Result<ExposureConfig, CaptureError>>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Open,
    Running,
    Stopping,
    Stopped,
    Closed,
}

struct Lifecycle {
    state: State,
    resources: Option<Resources>,
    worker: Option<JoinHandle<Option<Resources>>>,
}

pub struct StreamConfig<'a> {
    pub device: &'a str,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub encoding: &'a str,
    pub buffer_count: u32,
    pub queue_capacity: usize,
    pub split_eyes: bool,
}

pub(crate) const RECORD_PHASE_UNSET: u64 = u64::MAX;

struct ProducerSkipHint {
    sensor_fps: AtomicU64,
    frame_decimation: AtomicU64,
    record_phase: AtomicU64,
    recording_active: AtomicBool,
    recording_paused: AtomicBool,
    preview_gen: AtomicU64,
    preview: Mutex<Option<Arc<LatestBuffer>>>,
}

impl ProducerSkipHint {
    fn new(sensor_fps: u32) -> Self {
        Self {
            sensor_fps: AtomicU64::new(u64::from(sensor_fps.max(1))),
            frame_decimation: AtomicU64::new(1),
            record_phase: AtomicU64::new(RECORD_PHASE_UNSET),
            recording_active: AtomicBool::new(false),
            recording_paused: AtomicBool::new(false),
            preview_gen: AtomicU64::new(0),
            preview: Mutex::new(None),
        }
    }
}

pub struct Stream {
    lifecycle: Mutex<Lifecycle>,
    lifecycle_changed: Condvar,
    stop: Arc<AtomicBool>,
    producer: Producer<Frame>,
    consumer: Consumer<Frame>,
    controls: Sender<ControlCommand>,
    terminal_error: Arc<Mutex<Option<StreamError>>>,
    corrupt_frames_dropped: Arc<AtomicU64>,
    drop_callback: Arc<Mutex<Option<DropCallback>>>,
    full_rate_predicate: Arc<Mutex<Option<FullRatePredicate>>>,
    full_rate_predicate_gen: Arc<AtomicU64>,
    skip_hint: Arc<ProducerSkipHint>,
}

impl Stream {
    pub fn queue_stats(&self) -> (usize, usize, usize) {
        self.consumer.queue_stats()
    }

    pub fn corrupt_frames_dropped(&self) -> u64 {
        self.corrupt_frames_dropped.load(Ordering::Acquire)
    }

    pub fn set_drop_callback(&self, callback: Option<DropCallback>) {
        if let Ok(mut guard) = self.drop_callback.lock() {
            *guard = callback;
        }
    }

    /// Install an optional demand predicate indicating whether downstream consumers (recording or
    /// preview) currently need full sensor frame rate. When `None` (default), every frame is
    /// emitted at full rate; when `Some(pred)` returns `false`, intermediate V4L2 frames between
    /// ~3 Hz keepalives are dequeued and requeued zero-copy without allocating or waking downstream.
    pub fn set_full_rate_predicate(&self, predicate: Option<FullRatePredicate>) {
        if let Ok(mut guard) = self.full_rate_predicate.lock() {
            *guard = predicate;
            self.full_rate_predicate_gen.fetch_add(1, Ordering::Release);
        }
    }

    pub(crate) fn attach_runtime_hint(&self, preview: Arc<LatestBuffer>, frame_decimation: u64) {
        self.skip_hint
            .frame_decimation
            .store(frame_decimation.max(1), Ordering::Release);
        if let Ok(mut guard) = self.skip_hint.preview.lock() {
            *guard = Some(preview);
            self.skip_hint.preview_gen.fetch_add(1, Ordering::Release);
        }
    }

    pub(crate) fn set_recording_state(&self, active: bool, paused: bool, phase: u64) {
        self.skip_hint.record_phase.store(phase, Ordering::Release);
        self.skip_hint
            .recording_paused
            .store(paused, Ordering::Release);
        self.skip_hint
            .recording_active
            .store(active, Ordering::Release);
    }

    pub(crate) fn set_recording_paused(&self, paused: bool) {
        if !paused {
            self.skip_hint
                .record_phase
                .store(RECORD_PHASE_UNSET, Ordering::Release);
        }
        self.skip_hint
            .recording_paused
            .store(paused, Ordering::Release);
    }

    pub(crate) fn set_recording_phase(&self, phase: u64) {
        self.skip_hint.record_phase.store(phase, Ordering::Release);
    }

    pub fn open(config: StreamConfig<'_>) -> Result<Self, StreamError> {
        Self::open_with_exposure(config, None)
    }

    pub fn open_with_exposure(
        config: StreamConfig<'_>,
        exposure: Option<ExposureSetting>,
    ) -> Result<Self, StreamError> {
        if config.queue_capacity == 0 {
            return Err(StreamError::new(
                "invalid_argument",
                "native camera queue capacity must be positive",
            ));
        }
        let capture = Capture::open(
            config.device,
            config.width,
            config.height,
            config.fps,
            config.encoding,
            config.buffer_count,
        )?;
        if let Some(ref setting) = exposure {
            capture.set_exposure(setting)?;
        }
        let splitter = if config.split_eyes {
            Some(TransformHandle::open()?)
        } else {
            None
        };
        Self::from_parts_with_fps(
            capture,
            splitter,
            config.width,
            config.height,
            config.fps,
            config.queue_capacity,
        )
    }

    #[cfg(test)]
    fn from_parts(
        capture: Capture,
        splitter: Option<TransformHandle>,
        width: u32,
        height: u32,
        queue_capacity: usize,
    ) -> Result<Self, StreamError> {
        Self::from_parts_with_fps(capture, splitter, width, height, 60, queue_capacity)
    }

    fn from_parts_with_fps(
        capture: Capture,
        splitter: Option<TransformHandle>,
        width: u32,
        height: u32,
        fps: u32,
        queue_capacity: usize,
    ) -> Result<Self, StreamError> {
        // Absorb short codec/storage stalls without allowing large MJPEG frames
        // to turn a frame-count bound into unbounded memory pressure.
        let (producer, consumer) =
            bounded::weighted_channel(queue_capacity, 128 * 1024 * 1024, |frame: &Frame| {
                frame.raw_side_by_side.len() + frame.left.len() + frame.right.len()
            });
        let (control_sender, control_receiver) = mpsc::channel();
        Ok(Self {
            lifecycle: Mutex::new(Lifecycle {
                state: State::Open,
                resources: Some(Resources {
                    capture,
                    splitter,
                    width: i32::try_from(width).map_err(|_| {
                        StreamError::new("unsupported_mode", "capture width is too large")
                    })?,
                    height: i32::try_from(height).map_err(|_| {
                        StreamError::new("unsupported_mode", "capture height is too large")
                    })?,
                    controls: Some(control_receiver),
                }),
                worker: None,
            }),
            lifecycle_changed: Condvar::new(),
            stop: Arc::new(AtomicBool::new(false)),
            producer,
            consumer,
            controls: control_sender,
            terminal_error: Arc::new(Mutex::new(None)),
            corrupt_frames_dropped: Arc::new(AtomicU64::new(0)),
            drop_callback: Arc::new(Mutex::new(None)),
            full_rate_predicate: Arc::new(Mutex::new(None)),
            full_rate_predicate_gen: Arc::new(AtomicU64::new(0)),
            skip_hint: Arc::new(ProducerSkipHint::new(fps)),
        })
    }

    pub fn start(&self) -> Result<(), StreamError> {
        let mut lifecycle = self.lifecycle.lock().map_err(|_| {
            StreamError::new("native_camera_poisoned", "native camera mutex is poisoned")
        })?;
        if !matches!(lifecycle.state, State::Open | State::Stopped) {
            return Err(StreamError::new(
                "invalid_state",
                "native camera can only be started once",
            ));
        }
        let mut resources = lifecycle.resources.take().ok_or_else(|| {
            StreamError::new("invalid_state", "native camera resources are missing")
        })?;
        if let Err(error) = resources.capture.start() {
            resources.close();
            lifecycle.state = State::Closed;
            self.lifecycle_changed.notify_all();
            return Err(error.into());
        }
        self.stop.store(false, Ordering::Release);
        self.consumer.reopen();
        *self
            .terminal_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        let stop = Arc::clone(&self.stop);
        let producer = self.producer.clone();
        let terminal_error = Arc::clone(&self.terminal_error);
        let corrupt_counter = Arc::clone(&self.corrupt_frames_dropped);
        let drop_callback = Arc::clone(&self.drop_callback);
        let full_rate_predicate = Arc::clone(&self.full_rate_predicate);
        let full_rate_predicate_gen = Arc::clone(&self.full_rate_predicate_gen);
        let skip_hint = Arc::clone(&self.skip_hint);
        let slot = Arc::new(Mutex::new(Some(resources)));
        let worker_slot = Arc::clone(&slot);
        let worker = thread::Builder::new()
            .name("native-camera".to_owned())
            .spawn(move || {
                let mut resources = match worker_slot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                {
                    Some(resources) => resources,
                    None => {
                        producer.close();
                        return None;
                    }
                };
                // Pre-allocate and pre-fault the recycled frame buffer pool at SCHED_OTHER before
                // elevating `native-camera` to SCHED_FIFO prio 12 for the steady-state frame loop.
                let frame_pool = FrameBufferPool::new(resources.width, resources.height);
                {
                    let _rt_guard = crate::RealtimePriorityGuard::enter(12);
                    run_producer(
                        &mut resources,
                        &producer,
                        &frame_pool,
                        &stop,
                        &terminal_error,
                        &corrupt_counter,
                        &drop_callback,
                        &full_rate_predicate,
                        &full_rate_predicate_gen,
                        &skip_hint,
                    );
                }
                if let Some(controls) = resources.controls.as_ref() {
                    drain_pending_controls(controls);
                }
                let fatal_exit = terminal_error
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .is_some();
                if fatal_exit {
                    drop(resources.controls.take());
                }
                producer.close();
                Some(resources)
            })
            .map_err(|error| {
                if let Some(mut resources) = slot.lock().ok().and_then(|mut guard| guard.take()) {
                    resources.close();
                }
                lifecycle.state = State::Closed;
                self.lifecycle_changed.notify_all();
                StreamError::new(
                    "native_camera_start_failed",
                    format!("spawn camera worker: {error}"),
                )
            })?;
        lifecycle.worker = Some(worker);
        lifecycle.state = State::Running;
        self.lifecycle_changed.notify_all();
        Ok(())
    }

    pub fn read(&self, timeout: Duration) -> Result<Frame, StreamError> {
        let state = self
            .lifecycle
            .lock()
            .map_err(|_| {
                StreamError::new("native_camera_poisoned", "native camera mutex is poisoned")
            })?
            .state;
        if state != State::Running {
            return Err(StreamError::new(
                "invalid_state",
                "native camera is not running",
            ));
        }
        match self.consumer.receive(timeout) {
            Ok(frame) => Ok(frame),
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
                let terminal = self
                    .terminal_error
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                if let Some(error) = terminal {
                    Err(error)
                } else {
                    Err(StreamError::new(
                        "frame_timeout",
                        "native camera frame timed out",
                    ))
                }
            }
        }
    }

    fn check_terminal_error(&self) -> Result<(), StreamError> {
        if let Some(error) = self
            .terminal_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
        {
            return Err(error);
        }
        Ok(())
    }

    fn send_control<T>(
        &self,
        timeout_message: &'static str,
        build: impl FnOnce(Sender<Result<T, CaptureError>>) -> ControlCommand,
        direct: impl FnOnce(&Capture) -> Result<T, CaptureError>,
    ) -> Result<T, StreamError> {
        let lifecycle = self.lifecycle.lock().map_err(|_| {
            StreamError::new("native_camera_poisoned", "native camera mutex is poisoned")
        })?;
        match lifecycle.state {
            State::Open | State::Stopped => direct(
                &lifecycle
                    .resources
                    .as_ref()
                    .ok_or_else(|| {
                        StreamError::new("invalid_state", "native camera resources are missing")
                    })?
                    .capture,
            )
            .map_err(StreamError::from),
            State::Running => {
                self.check_terminal_error()?;
                let (response, result) = mpsc::channel();
                if self.controls.send(build(response)).is_err() {
                    self.check_terminal_error()?;
                    return Err(StreamError::new(
                        "native_camera_control_failed",
                        "native camera control channel is closed",
                    ));
                }
                drop(lifecycle);
                match result.recv_timeout(CONTROL_TIMEOUT) {
                    Ok(reply) => reply.map_err(StreamError::from),
                    Err(RecvTimeoutError::Disconnected) => {
                        self.check_terminal_error()?;
                        Err(StreamError::new(
                            "native_camera_control_failed",
                            "native camera control channel is closed",
                        ))
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        self.check_terminal_error()?;
                        Err(StreamError::new(
                            "native_camera_control_timeout",
                            timeout_message,
                        ))
                    }
                }
            }
            State::Stopping | State::Closed => {
                Err(StreamError::new("invalid_state", "native camera is closed"))
            }
        }
    }

    pub fn focus_status(&self) -> Result<Option<FocusStatus>, StreamError> {
        self.send_control(
            "native camera focus query timed out",
            ControlCommand::FocusStatus,
            Capture::focus_status,
        )
    }

    pub fn set_focus(
        &self,
        value: Option<i32>,
        auto_enabled: Option<bool>,
    ) -> Result<FocusStatus, StreamError> {
        self.send_control(
            "native camera focus update timed out",
            |response| ControlCommand::SetFocus {
                value,
                auto_enabled,
                response,
            },
            |capture| capture.set_focus(value, auto_enabled),
        )
    }

    pub fn set_exposure(&self, exposure: &ExposureSetting) -> Result<ExposureConfig, StreamError> {
        self.send_control(
            "native camera exposure update timed out",
            |response| ControlCommand::SetExposure {
                exposure: exposure.clone(),
                response,
            },
            |capture| capture.set_exposure(exposure),
        )
    }

    pub fn stop(&self) -> Result<(), StreamError> {
        let worker = {
            let mut lifecycle = self.lifecycle.lock().map_err(|_| {
                StreamError::new("native_camera_poisoned", "native camera mutex is poisoned")
            })?;
            while lifecycle.state == State::Stopping {
                lifecycle = self.lifecycle_changed.wait(lifecycle).map_err(|_| {
                    StreamError::new("native_camera_poisoned", "native camera mutex is poisoned")
                })?;
            }
            match lifecycle.state {
                State::Open => {
                    lifecycle.state = State::Stopped;
                    self.lifecycle_changed.notify_all();
                    return Ok(());
                }
                State::Stopped | State::Closed => return Ok(()),
                State::Stopping => unreachable!("waited until Stopping finished"),
                State::Running => {
                    self.stop.store(true, Ordering::Release);
                    lifecycle.state = State::Stopping;
                    lifecycle.worker.take()
                }
            }
        };
        let joined = worker
            .ok_or_else(|| StreamError::new("invalid_state", "native camera worker is missing"))
            .and_then(|handle| {
                handle.join().map_err(|_| {
                    StreamError::new(
                        "native_camera_worker_failed",
                        "native camera worker panicked",
                    )
                })
            })
            .and_then(|maybe_resources| {
                maybe_resources.ok_or_else(|| {
                    StreamError::new("invalid_state", "native camera resources are missing")
                })
            });
        match joined {
            Ok(mut resources) => {
                if let Some(controls) = resources.controls.as_ref() {
                    drain_pending_controls(controls);
                }
                let stop_result = if resources.capture.is_closed() {
                    Ok(())
                } else {
                    resources.capture.stop().map_err(StreamError::from)
                };
                let must_close = stop_result.is_err() || resources.capture.is_closed();
                if must_close {
                    resources.close();
                }
                let mut lifecycle = self.lifecycle.lock().map_err(|_| {
                    resources.close();
                    StreamError::new("native_camera_poisoned", "native camera mutex is poisoned")
                })?;
                if let Some(controls) = resources.controls.as_ref() {
                    drain_pending_controls(controls);
                }
                if must_close {
                    lifecycle.resources = None;
                    lifecycle.state = State::Closed;
                } else {
                    lifecycle.resources = Some(resources);
                    lifecycle.state = State::Stopped;
                }
                self.terminal_error
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .get_or_insert_with(|| {
                        StreamError::new("capture_stopped", "native camera capture stopped")
                    });
                self.consumer.close_and_clear();
                self.lifecycle_changed.notify_all();
                stop_result
            }
            Err(error) => {
                if let Ok(mut lifecycle) = self.lifecycle.lock() {
                    lifecycle.state = State::Closed;
                }
                self.consumer.close_and_clear();
                self.lifecycle_changed.notify_all();
                Err(error)
            }
        }
    }

    pub fn close(&self) -> Result<(), StreamError> {
        let stop_result = self.stop();
        let mut lifecycle = self.lifecycle.lock().map_err(|_| {
            StreamError::new("native_camera_poisoned", "native camera mutex is poisoned")
        })?;
        if lifecycle.state == State::Closed {
            return stop_result;
        }
        if let Some(resources) = lifecycle.resources.as_mut() {
            resources.close();
        }
        lifecycle.resources = None;
        lifecycle.state = State::Closed;
        self.lifecycle_changed.notify_all();
        stop_result
    }

    #[doc(hidden)]
    pub fn test_idle(queue_capacity: usize) -> Self {
        let (producer, consumer) =
            bounded::weighted_channel(queue_capacity, 128 * 1024 * 1024, |frame: &Frame| {
                frame.raw_side_by_side.len() + frame.left.len() + frame.right.len()
            });
        let (control_sender, _control_receiver) = mpsc::channel();
        Self {
            lifecycle: Mutex::new(Lifecycle {
                state: State::Stopped,
                resources: None,
                worker: None,
            }),
            lifecycle_changed: Condvar::new(),
            stop: Arc::new(AtomicBool::new(false)),
            producer,
            consumer,
            controls: control_sender,
            terminal_error: Arc::new(Mutex::new(None)),
            corrupt_frames_dropped: Arc::new(AtomicU64::new(0)),
            drop_callback: Arc::new(Mutex::new(None)),
            full_rate_predicate: Arc::new(Mutex::new(None)),
            full_rate_predicate_gen: Arc::new(AtomicU64::new(0)),
            skip_hint: Arc::new(ProducerSkipHint::new(60)),
        }
    }

    #[cfg(test)]
    pub(crate) fn test_fake(fail_start: bool, queue_capacity: usize) -> Self {
        let capture = Capture::test_fake(fail_start).unwrap();
        Self::from_parts(capture, None, 3840, 1080, queue_capacity).unwrap()
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

fn notify_corrupt_drop(
    corrupt_counter: &AtomicU64,
    drop_callback: &Mutex<Option<DropCallback>>,
    dropped: u64,
    host_monotonic_ns: u64,
) {
    corrupt_counter.fetch_add(dropped, Ordering::AcqRel);
    let cb = drop_callback.lock().ok().and_then(|guard| guard.clone());
    if let Some(cb) = cb {
        cb(dropped, host_monotonic_ns);
    }
}

struct ValidatedReadFrame {
    source_sequence: u64,
    host_monotonic_ns: u64,
    jpeg_bounds: Option<(usize, usize)>,
    raw_side_by_side: FrameBytes,
}

#[allow(clippy::too_many_arguments)]
fn run_producer(
    resources: &mut Resources,
    producer: &Producer<Frame>,
    frame_pool: &Arc<FrameBufferPool>,
    stop: &AtomicBool,
    terminal_error: &Mutex<Option<StreamError>>,
    corrupt_counter: &AtomicU64,
    drop_callback: &Mutex<Option<DropCallback>>,
    full_rate_predicate: &Mutex<Option<FullRatePredicate>>,
    full_rate_predicate_gen: &AtomicU64,
    skip_hint: &ProducerSkipHint,
) {
    let mut pending_rejected = 0_u64;
    let mut pending_corrupt_drops = 0_u64;
    let mut pending_idle_skipped = 0_u64;
    let mut consecutive_bad_frames = 0_u32;
    let mut previous_frame = Instant::now();
    let mut last_emitted = Instant::now();
    let mut emitted_once = false;
    let mut timings = [(0_u64, 0_u64, 0_u64); 64];
    let mut timing_index = 0;
    let mut cached_pred_gen = u64::MAX;
    let mut cached_pred: Option<FullRatePredicate> = None;
    let mut cached_preview_gen = u64::MAX;
    let mut cached_preview: Option<Arc<LatestBuffer>> = None;
    let mut cached_preview_demand_gen = u64::MAX;
    let mut cached_preview_demand_pred: Option<PreviewDemandPredicate> = None;
    while !stop.load(Ordering::Acquire) {
        let control_started = Instant::now();
        process_control_commands(resources);
        let control_ns = control_started.elapsed().as_nanos() as u64;
        match resources.capture.wait(PRODUCER_POLL) {
            Ok(()) => {}
            Err(error) if error.code == "frame_timeout" => continue,
            Err(error) => {
                *terminal_error
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(error.into());
                return;
            }
        }
        let pred_gen = full_rate_predicate_gen.load(Ordering::Acquire);
        if pred_gen != cached_pred_gen {
            cached_pred = full_rate_predicate
                .lock()
                .ok()
                .and_then(|guard| guard.clone());
            cached_pred_gen = pred_gen;
        }
        let preview_gen = skip_hint.preview_gen.load(Ordering::Acquire);
        if preview_gen != cached_preview_gen {
            cached_preview = skip_hint
                .preview
                .lock()
                .ok()
                .and_then(|guard| guard.clone());
            cached_preview_gen = preview_gen;
            cached_preview_demand_gen = u64::MAX;
            cached_preview_demand_pred = None;
        }
        let full_rate_pred_active = cached_pred.as_ref().is_none_or(|check| check());
        let recording_active = skip_hint.recording_active.load(Ordering::Acquire);
        let recording_paused = skip_hint.recording_paused.load(Ordering::Acquire);
        let decimation = skip_hint.frame_decimation.load(Ordering::Acquire).max(1);
        let record_phase = skip_hint.record_phase.load(Ordering::Acquire);
        let sensor_fps = skip_hint.sensor_fps.load(Ordering::Acquire).max(1);
        let preview_active = cached_preview.as_ref().is_some_and(|preview| {
            preview.has_active_consumers_with_cache(
                &mut cached_preview_demand_gen,
                &mut cached_preview_demand_pred,
            )
        });

        // While paused with no active preview viewer, throttle to ~3 Hz keepalive zero-copy.
        let want_full_rate = if recording_paused {
            full_rate_pred_active && preview_active
        } else {
            full_rate_pred_active
        };
        let should_emit =
            !emitted_once || want_full_rate || last_emitted.elapsed() >= IDLE_KEEPALIVE_INTERVAL;
        if !should_emit {
            match resources.capture.skip_ready_frame() {
                Ok(_seq) => {
                    consecutive_bad_frames = 0;
                    pending_idle_skipped = pending_idle_skipped.saturating_add(1);
                    previous_frame = Instant::now();
                    continue;
                }
                Err(error) if error.code == "frame_timeout" => continue,
                Err(error) if error.code == "bad_frame" => {
                    let ts = resources.capture.last_dequeue_monotonic_ns;
                    notify_corrupt_drop(corrupt_counter, drop_callback, 1, ts);
                    pending_corrupt_drops = pending_corrupt_drops.saturating_add(1);
                    consecutive_bad_frames = consecutive_bad_frames.saturating_add(1);
                    if resources.capture.is_closed()
                        || consecutive_bad_frames >= MAX_CONSECUTIVE_BAD_FRAMES
                    {
                        resources.capture.close();
                        *terminal_error
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(error.into());
                        return;
                    }
                    continue;
                }
                Err(error) => {
                    resources.capture.close();
                    *terminal_error
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(error.into());
                    return;
                }
            }
        }

        // During decimated recording (e.g. 60 fps sensor -> 30 fps recording with frame_decimation=2),
        // skip contiguous non-recording frames zero-copy at V4L2 whenever no preview consumer needs
        // higher than the decimated cadence. Reuses `preview_active` computed above without re-locking.
        let can_decimate_at_source = emitted_once
            && (recording_active || recording_paused)
            && decimation > 1
            && record_phase != RECORD_PHASE_UNSET
            && cached_preview.as_ref().is_none_or(|preview| {
                !preview_active || (sensor_fps / decimation) >= u64::from(preview.stream_fps())
            });

        let read_started = Instant::now();
        let read_res = resources.capture.read_or_skip_ready_validated_with(
            |seq| can_decimate_at_source && (seq % decimation) != record_phase,
            |source_sequence, host_monotonic_ns, payload| {
                // Validate complete MJPEG SOI..EOI framing directly on the zero-copy V4L2 mmap
                // slice before copying into a recycled pool buffer; returning `Corrupt` ensures
                // V4L2 resets `FrameTimestampPll` and increments `consecutive_bad_frames`.
                let jpeg_bounds = if let Some(bounds) = jpeg::fast_single_frame_range(payload) {
                    Some(bounds)
                } else {
                    let found = jpeg::ranges(payload);
                    if found.is_empty() {
                        return Ok(FrameProcessOutcome::Corrupt);
                    }
                    if found.len() == 1 {
                        Some(found[0])
                    } else {
                        None
                    }
                };
                Ok(FrameProcessOutcome::Valid(ValidatedReadFrame {
                    source_sequence,
                    host_monotonic_ns,
                    jpeg_bounds,
                    raw_side_by_side: frame_pool.acquire_copy(payload),
                }))
            },
        );
        let (source_sequence, host_monotonic_ns, jpeg_bounds, raw_side_by_side) = match read_res {
            Ok(None) => {
                consecutive_bad_frames = 0;
                pending_idle_skipped = pending_idle_skipped.saturating_add(1);
                previous_frame = Instant::now();
                continue;
            }
            Ok(Some(ValidatedReadFrame {
                source_sequence,
                host_monotonic_ns,
                jpeg_bounds,
                raw_side_by_side,
            })) => (
                source_sequence,
                host_monotonic_ns,
                jpeg_bounds,
                raw_side_by_side,
            ),
            Err(error) if error.code == "frame_timeout" => continue,
            Err(error) if error.code == "bad_frame" => {
                let ts = resources.capture.last_dequeue_monotonic_ns;
                notify_corrupt_drop(corrupt_counter, drop_callback, 1, ts);
                pending_corrupt_drops = pending_corrupt_drops.saturating_add(1);
                consecutive_bad_frames = consecutive_bad_frames.saturating_add(1);
                if resources.capture.is_closed()
                    || consecutive_bad_frames >= MAX_CONSECUTIVE_BAD_FRAMES
                {
                    resources.capture.close();
                    *terminal_error
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(error.into());
                    return;
                }
                continue;
            }
            Err(error) => {
                resources.capture.close();
                *terminal_error
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(error.into());
                return;
            }
        };

        let split_res = if let Some(splitter) = resources.splitter.as_mut() {
            splitter
                .split_sbs(&raw_side_by_side, resources.width, resources.height)
                .map_err(|error| StreamError::new(error.code, error.message))
        } else {
            Ok((Vec::new(), Vec::new()))
        };
        let (left, right) = match split_res {
            Ok(pair) => pair,
            Err(error) => {
                resources.capture.notify_software_corrupt_frame();
                notify_corrupt_drop(corrupt_counter, drop_callback, 1, host_monotonic_ns);
                pending_corrupt_drops = pending_corrupt_drops.saturating_add(1);
                consecutive_bad_frames = consecutive_bad_frames.saturating_add(1);
                if consecutive_bad_frames >= MAX_CONSECUTIVE_BAD_FRAMES {
                    resources.capture.close();
                    *terminal_error
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(error);
                    return;
                }
                continue;
            }
        };

        consecutive_bad_frames = 0;
        let now = Instant::now();
        timings[timing_index] = (
            now.duration_since(previous_frame).as_nanos() as u64,
            control_ns,
            read_started.elapsed().as_nanos() as u64,
        );
        timing_index = (timing_index + 1) % timings.len();
        previous_frame = now;
        last_emitted = now;
        emitted_once = true;
        let frame = Frame {
            buffer_flags: resources.capture.last_buffer_flags,
            dequeue_monotonic_ns: resources.capture.last_dequeue_monotonic_ns,
            source_sequence,
            host_monotonic_ns,
            host_monotonic_raw_ns: resources.capture.last_host_monotonic_raw_ns,
            application_dropped_before: pending_rejected,
            corrupt_dropped_before: pending_corrupt_drops,
            idle_skipped_before: pending_idle_skipped,
            producer_max_interval_ns: timings.iter().map(|value| value.0).max().unwrap_or(0),
            producer_max_control_ns: timings.iter().map(|value| value.1).max().unwrap_or(0),
            producer_max_read_ns: timings.iter().map(|value| value.2).max().unwrap_or(0),
            jpeg_bounds,
            left,
            right,
            raw_side_by_side,
        };
        match producer.try_push(frame) {
            Ok(()) => {
                pending_rejected = 0;
                pending_corrupt_drops = 0;
                pending_idle_skipped = 0;
            }
            Err(frame) => {
                pending_rejected = frame.application_dropped_before + 1;
                pending_corrupt_drops = frame.corrupt_dropped_before;
                pending_idle_skipped = frame.idle_skipped_before;
            }
        }
    }
}

fn process_control_commands(resources: &Resources) {
    let Some(controls) = resources.controls.as_ref() else {
        return;
    };
    let first = match controls.try_recv() {
        Ok(cmd) => cmd,
        Err(TryRecvError::Empty | TryRecvError::Disconnected) => return,
    };
    // Temporarily drop back to SCHED_OTHER around blocking V4L2/UVC control ioctls so slow
    // USB control transfers never execute at SCHED_FIFO real-time priority.
    let dropped_rt = crate::try_restore_normal_priority();
    let mut current = Some(first);
    while let Some(command) = current.take() {
        match command {
            ControlCommand::FocusStatus(response) => {
                let _ = response.send(resources.capture.focus_status());
            }
            ControlCommand::SetFocus {
                value,
                auto_enabled,
                response,
            } => {
                let _ = response.send(resources.capture.set_focus(value, auto_enabled));
            }
            ControlCommand::SetExposure { exposure, response } => {
                let _ = response.send(resources.capture.set_exposure(&exposure));
            }
        }
        current = controls.try_recv().ok();
    }
    if dropped_rt {
        let _ = miro_ego_core::sys::clock::try_enable_realtime_priority(12);
    }
}

fn drain_pending_controls(controls: &Receiver<ControlCommand>) {
    while let Ok(command) = controls.try_recv() {
        let error = CaptureError::new("invalid_state", "native camera is stopped");
        match command {
            ControlCommand::FocusStatus(response) => {
                let _ = response.send(Err(error));
            }
            ControlCommand::SetFocus { response, .. } => {
                let _ = response.send(Err(error));
            }
            ControlCommand::SetExposure { response, .. } => {
                let _ = response.send(Err(error));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::FrameValidator;

    #[test]
    fn validator_separates_queue_rejection_from_source_gap() {
        let mut validator = FrameValidator::new();
        let first = validator.validate(10, 100, true, true, 0).unwrap();
        assert_eq!(first.dropped_before, 0);
        assert_eq!(first.queue_rejected, 0);
        assert_eq!(first.source_gap, 0);

        let second = validator.validate(14, 200, true, true, 2).unwrap();
        assert_eq!(second.dropped_before, 3);
        assert_eq!(second.queue_rejected, 2);
        assert_eq!(second.source_gap, 1);
    }

    #[test]
    fn validator_rejects_regressions_and_bad_drop_accounting() {
        let mut validator = FrameValidator::new();
        validator.validate(2, 100, true, true, 0).unwrap();
        let sequence = validator.validate(2, 200, true, true, 0).unwrap_err();
        assert_eq!(sequence.code, "sequence_regression");

        validator.reset();
        validator.validate(2, 100, true, true, 0).unwrap();
        let timestamp = validator.validate(3, 100, true, true, 0).unwrap_err();
        assert_eq!(timestamp.code, "timestamp_regression");

        validator.reset();
        validator.validate(2, 100, true, true, 0).unwrap();
        let drops = validator.validate(3, 200, true, true, 2).unwrap_err();
        assert_eq!(drops.code, "invalid_drop_accounting");
    }

    #[test]
    fn validator_reset_starts_a_new_stream() {
        let mut validator = FrameValidator::new();
        validator.validate(10, 100, true, true, 0).unwrap();
        validator.reset();
        let result = validator.validate(3, 50, true, true, 1).unwrap();
        assert_eq!(result.dropped_before, 1);
        assert_eq!(result.queue_rejected, 1);
        assert_eq!(result.source_gap, 0);
    }

    #[test]
    fn stream_start_failure_closes_and_rolls_back_state() {
        let capture = crate::hardware::v4l2::Capture::test_fake(true).unwrap();
        let stream = super::Stream::from_parts(capture, None, 3840, 1080, 4).unwrap();
        let err = stream.start().unwrap_err();
        assert_eq!(err.code, "v4l2_ioctl_failed");
        assert_eq!(stream.lifecycle.lock().unwrap().state, super::State::Closed);
        assert!(stream.lifecycle.lock().unwrap().resources.is_none());
    }

    #[test]
    fn stream_stop_drains_pending_controls_and_unblocks_callers_promptly() {
        let (drain_tx, drain_rx) = std::sync::mpsc::channel();
        let (status_tx, status_rx) = std::sync::mpsc::channel();
        drain_tx
            .send(super::ControlCommand::FocusStatus(status_tx))
            .unwrap();
        super::drain_pending_controls(&drain_rx);
        assert_eq!(
            status_rx.try_recv().unwrap().unwrap_err().code,
            "invalid_state"
        );

        let capture = crate::hardware::v4l2::Capture::test_fake(false).unwrap();
        let stream =
            std::sync::Arc::new(super::Stream::from_parts(capture, None, 3840, 1080, 4).unwrap());
        stream.start().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        stream
            .controls
            .send(super::ControlCommand::FocusStatus(tx))
            .unwrap();
        let started = std::time::Instant::now();
        stream.stop().unwrap();
        let result = rx
            .recv_timeout(std::time::Duration::from_millis(250))
            .unwrap();
        if let Err(err) = result {
            assert_eq!(err.code, "invalid_state");
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert_eq!(
            stream.lifecycle.lock().unwrap().state,
            super::State::Stopped
        );
        // Subsequent focus_status on Stopped returns directly from capture.
        assert!(stream.focus_status().unwrap().is_some());
    }

    #[test]
    fn stop_preserves_causal_terminal_error_and_transitions_closed_capture_to_closed() {
        let mut capture = crate::hardware::v4l2::Capture::test_fake(false).unwrap();
        capture.close();
        assert!(capture.is_closed());
        let stream =
            std::sync::Arc::new(super::Stream::from_parts(capture, None, 3840, 1080, 4).unwrap());
        {
            let mut lifecycle = stream.lifecycle.lock().unwrap();
            let resources = lifecycle.resources.take().unwrap();
            lifecycle.state = super::State::Running;
            lifecycle.worker = Some(std::thread::spawn(move || Some(resources)));
        }
        *stream.terminal_error.lock().unwrap() = Some(super::StreamError::new(
            "device_disconnected",
            "usb camera unplugged",
        ));
        stream.stop().unwrap();
        let lifecycle = stream.lifecycle.lock().unwrap();
        assert_eq!(lifecycle.state, super::State::Closed);
        assert!(lifecycle.resources.is_none());
        let err_guard = stream.terminal_error.lock().unwrap();
        assert_eq!(err_guard.as_ref().unwrap().code, "device_disconnected");
        assert_eq!(err_guard.as_ref().unwrap().message, "usb camera unplugged");
    }

    #[test]
    fn producer_recovers_from_transient_corrupt_mjpeg_and_exposes_drop_callback() {
        use miro_ego_core::config::ExposureSetting;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::Duration;

        let capture = crate::hardware::v4l2::Capture::test_fake_with_frames(vec![
            (10, 1_000_000_000, b"\xff\xd8first\xff\xd9".to_vec(), 0x2000),
            // Truncated MJPEG missing EOI: must be dropped, requeued, and counted!
            (
                11,
                1_016_666_667,
                b"\xff\xd8truncated-no-eoi".to_vec(),
                0x2000,
            ),
            (12, 1_033_333_333, b"\xff\xd8third\xff\xd9".to_vec(), 0x2000),
        ])
        .unwrap();
        let stream = super::Stream::from_parts(capture, None, 3840, 1080, 4).unwrap();

        // Exposure control works cleanly through Stream::set_exposure before and during streaming.
        let exp = stream.set_exposure(&ExposureSetting::Manual(45)).unwrap();
        assert_eq!(exp.auto_exposure, 1);
        assert_eq!(exp.exposure_time_absolute, Some(45));

        let cb_drops = std::sync::Arc::new(AtomicU64::new(0));
        let cb_drops_clone = std::sync::Arc::clone(&cb_drops);
        stream.set_drop_callback(Some(std::sync::Arc::new(move |dropped, _ts| {
            cb_drops_clone.fetch_add(dropped, Ordering::AcqRel);
        })));

        stream.start().unwrap();
        let f1 = stream.read(Duration::from_secs(1)).unwrap();
        assert_eq!(f1.source_sequence, 10);
        assert_eq!(f1.corrupt_dropped_before, 0);

        let f2 = stream.read(Duration::from_secs(1)).unwrap();
        assert_eq!(f2.source_sequence, 12);
        assert_eq!(f2.corrupt_dropped_before, 1);
        assert_eq!(stream.corrupt_frames_dropped(), 1);
        assert_eq!(cb_drops.load(Ordering::Acquire), 1);

        stream.close().unwrap();
    }

    #[test]
    fn control_calls_fail_immediately_after_producer_fatal_exit() {
        use miro_ego_core::config::ExposureSetting;
        use std::time::{Duration, Instant};

        // Two consecutive truncated frames hit MAX_CONSECUTIVE_BAD_FRAMES? No, feed 6 consecutive
        // bad frames or wait for fake stream EOF/bad_frame fatal exit.
        let bad_frames = (1_u32..=super::MAX_CONSECUTIVE_BAD_FRAMES + 1)
            .map(|seq| {
                (
                    seq,
                    u64::from(seq) * 16_000_000,
                    b"\xff\xd8truncated".to_vec(),
                    0x2000,
                )
            })
            .collect();
        let capture = crate::hardware::v4l2::Capture::test_fake_with_frames(bad_frames).unwrap();
        let stream = super::Stream::from_parts(capture, None, 3840, 1080, 4).unwrap();
        stream.start().unwrap();

        let Err(err) = stream.read(Duration::from_secs(2)) else {
            panic!("expected fatal bad_frame error");
        };
        assert_eq!(err.code, "bad_frame");

        // Wait briefly for worker exit to finish dropping `resources.controls` too.
        std::thread::sleep(Duration::from_millis(20));

        let started = Instant::now();
        assert_eq!(stream.focus_status().unwrap_err().code, "bad_frame");
        assert_eq!(
            stream.set_focus(Some(10), Some(false)).unwrap_err().code,
            "bad_frame"
        );
        assert_eq!(
            stream
                .set_exposure(&ExposureSetting::Manual(50))
                .unwrap_err()
                .code,
            "bad_frame"
        );
        assert!(
            started.elapsed() < Duration::from_millis(250),
            "control calls stalled for {:?}",
            started.elapsed()
        );
        stream.close().unwrap();
    }

    #[test]
    fn validator_accounts_for_idle_skipped_frames_without_false_source_gaps() {
        let mut validator = FrameValidator::new();
        let first = validator
            .validate_with_idle_skips(100, 1_000_000, true, true, 0, 0)
            .unwrap();
        assert_eq!(first.dropped_before, 0);
        assert_eq!(first.source_gap, 0);

        // 7 frames intentionally skipped while idle: zero drops and zero source gap.
        let keepalive = validator
            .validate_with_idle_skips(108, 250_000_000, true, true, 0, 7)
            .unwrap();
        assert_eq!(keepalive.dropped_before, 0);
        assert_eq!(keepalive.queue_rejected, 0);
        assert_eq!(keepalive.source_gap, 0);

        // 5 idle skips + 1 queue rejection + 1 genuine USB drop (total gap = 7).
        let mixed = validator
            .validate_with_idle_skips(116, 500_000_000, true, true, 1, 5)
            .unwrap();
        assert_eq!(mixed.dropped_before, 2);
        assert_eq!(mixed.queue_rejected, 1);
        assert_eq!(mixed.source_gap, 1);

        // Accounting exceeding total gap is still rejected.
        let err = validator
            .validate_with_idle_skips(118, 600_000_000, true, true, 1, 2)
            .unwrap_err();
        assert_eq!(err.code, "invalid_drop_accounting");
    }

    #[test]
    fn idle_gating_skips_frames_zero_copy_and_resumes_full_rate_on_demand() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let frames = (1_u32..=12)
            .map(|seq| {
                (
                    seq,
                    u64::from(seq) * 16_000_000,
                    b"\xff\xd8frame\xff\xd9".to_vec(),
                    0x2000,
                )
            })
            .collect();
        let capture = crate::hardware::v4l2::Capture::test_fake_with_frames(frames).unwrap();
        let stream = super::Stream::from_parts(capture, None, 3840, 1080, 16).unwrap();

        let full_rate = std::sync::Arc::new(AtomicBool::new(false));
        let pred_flag = std::sync::Arc::clone(&full_rate);
        stream.set_full_rate_predicate(Some(std::sync::Arc::new(move || {
            pred_flag.load(Ordering::Acquire)
        })));
        stream.start().unwrap();

        // First frame is always emitted immediately for initial preview population.
        let first = stream.read(Duration::from_secs(1)).unwrap();
        assert_eq!(first.source_sequence, 1);
        assert_eq!(first.idle_skipped_before, 0);

        // Remaining rapid fake frames within the 333ms keepalive window are skipped zero-copy
        // until the stream exhausts or full_rate is raised; wait briefly so skipped frames drain.
        std::thread::sleep(Duration::from_millis(20));
        // Fake capture has no delay between frames, so frames 2..=12 were skipped without queuing.
        assert_eq!(stream.queue_stats().0, 0);
        stream.close().unwrap();
    }

    #[test]
    fn r2_cap05_zero_copy_jpeg_bounds_decimated_skip_and_pause_skip() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        // Build a valid standard single-frame JPEG with APP0 + SOS + EOI + trailing zero pad.
        let mut standard_jpeg = vec![
            0xff, 0xd8, 0xff, 0xe0, 0x00, 0x06, b'A', b'V', b'I', b'1', 0xff, 0xda, 0x00, 0x04,
            0x01, 0x00, 0x11, 0x22, 0xff, 0xd9, 0x00, 0x00,
        ];
        let expected_eoi_end = standard_jpeg.len() - 2;
        assert_eq!(
            crate::hardware::jpeg::fast_single_frame_range(&standard_jpeg),
            Some((0, expected_eoi_end))
        );

        // 1. Active recording with frame_decimation=2 and record_phase=1 (odd sequences recorded):
        // contiguous even frames 2, 4, 6 are skipped zero-copy at V4L2, while a non-contiguous
        // USB gap (seq=8 after seq=6 -> skips 7) is NOT skipped so gap accounting stays exact!
        let frames = vec![
            (1_u32, 16_000_000_u64, standard_jpeg.clone(), 0x2000),
            (2, 32_000_000, standard_jpeg.clone(), 0x2000),
            (3, 48_000_000, standard_jpeg.clone(), 0x2000),
            (4, 64_000_000, standard_jpeg.clone(), 0x2000),
            (5, 80_000_000, standard_jpeg.clone(), 0x2000),
            (6, 96_000_000, standard_jpeg.clone(), 0x2000),
            // Gap: seq 7 missing! Even though 8 % 2 == 0 != phase(1), non-contiguous seq 8 MUST emit.
            (8, 128_000_000, standard_jpeg.clone(), 0x2000),
        ];
        let capture = crate::hardware::v4l2::Capture::test_fake_with_frames(frames).unwrap();
        let stream = super::Stream::from_parts_with_fps(capture, None, 3840, 1080, 60, 16).unwrap();
        let preview = std::sync::Arc::new(crate::hardware::preview::LatestBuffer::new(30).unwrap());
        stream.attach_runtime_hint(preview, 2);
        stream.set_recording_state(true, false, 1);
        stream.start().unwrap();

        let f1 = stream.read(Duration::from_secs(1)).unwrap();
        assert_eq!(f1.source_sequence, 1);
        assert_eq!(f1.idle_skipped_before, 0);
        assert_eq!(f1.jpeg_bounds, Some((0, expected_eoi_end)));

        let f3 = stream.read(Duration::from_secs(1)).unwrap();
        assert_eq!(f3.source_sequence, 3);
        assert_eq!(f3.idle_skipped_before, 1);
        assert_eq!(f3.jpeg_bounds, Some((0, expected_eoi_end)));

        let f5 = stream.read(Duration::from_secs(1)).unwrap();
        assert_eq!(f5.source_sequence, 5);
        assert_eq!(f5.idle_skipped_before, 1);

        let f8 = stream.read(Duration::from_secs(1)).unwrap();
        assert_eq!(f8.source_sequence, 8);
        assert_eq!(f8.idle_skipped_before, 1);
        stream.close().unwrap();

        // 2. Paused recording with 0 preview consumers skips frames zero-copy even when
        //    full_rate_predicate returns true!
        let paused_frames: Vec<_> = (1_u32..=10)
            .map(|seq| {
                (
                    seq,
                    u64::from(seq) * 16_000_000,
                    standard_jpeg.clone(),
                    0x2000,
                )
            })
            .collect();
        standard_jpeg.clear();
        let capture_p =
            crate::hardware::v4l2::Capture::test_fake_with_frames(paused_frames).unwrap();
        let stream_p =
            super::Stream::from_parts_with_fps(capture_p, None, 3840, 1080, 60, 16).unwrap();
        let preview_p =
            std::sync::Arc::new(crate::hardware::preview::LatestBuffer::new(30).unwrap());
        stream_p.attach_runtime_hint(preview_p, 2);
        let always_true = std::sync::Arc::new(AtomicBool::new(true));
        let flag = std::sync::Arc::clone(&always_true);
        stream_p.set_full_rate_predicate(Some(std::sync::Arc::new(move || {
            flag.load(Ordering::Acquire)
        })));
        stream_p.set_recording_state(true, true, super::RECORD_PHASE_UNSET);
        stream_p.start().unwrap();

        let first_p = stream_p.read(Duration::from_secs(1)).unwrap();
        assert_eq!(first_p.source_sequence, 1);
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(
            stream_p.queue_stats().0,
            0,
            "paused frames with 0 preview consumers must be skipped zero-copy"
        );
        stream_p.close().unwrap();
    }

    #[test]
    fn cap04_frame_buffer_pool_recycles_buffers_with_zero_steady_state_heap_allocs() {
        let pool = super::FrameBufferPool::new(3840, 1080);
        let payload = vec![0xab_u8; 400 * 1024];

        // Steady-state acquire -> consume -> drop across 100 frames must perform ZERO heap allocs.
        let mut seen_ptrs = std::collections::HashSet::new();
        for _ in 0..100 {
            let bytes = pool.acquire_copy(&payload);
            assert_eq!(bytes.len(), payload.len());
            assert_eq!(bytes[0], 0xab);
            seen_ptrs.insert(bytes.as_ptr() as usize);
            drop(bytes);
        }
        assert_eq!(
            pool.heap_allocations
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "steady-state frame capture must reuse pre-warmed buffers with zero heap allocations"
        );
        assert!(
            seen_ptrs.len() <= super::FRAME_POOL_PREWARM,
            "expected recycled pointers within pre-warmed pool, saw {}",
            seen_ptrs.len()
        );

        // `to_shared_arc()` creates an independent preview Arc while keeping pooled recycling intact.
        let pooled = pool.acquire_copy(&payload);
        let shared = pooled.to_shared_arc();
        assert_eq!(&*shared, payload.as_slice());
        drop(pooled);
        assert_eq!(
            pool.heap_allocations
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
    }
}
