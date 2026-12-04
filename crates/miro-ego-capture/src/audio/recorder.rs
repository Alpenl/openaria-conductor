use crate::audio::alsa_ffi::{Pcm, ReadOutcome};
use crate::audio::clock;
use crate::audio::wav_writer::SegmentWriter;
use crate::audio::{
    AudioError, AudioProgress, AudioRecordingResult, AudioRecordingSnapshot, BYTES_PER_SAMPLE,
    ClockCheckpoint, DEFAULT_PERIOD_FRAMES, MAX_CHANNELS, MAX_PENDING_COMMITS, QUEUE_BLOCKS,
    SAMPLE_CODEC, SAMPLE_FORMAT,
};
use miro_ego_core::sys::clock as sys_clock;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const START_TIMEOUT: Duration = Duration::from_secs(2);
const START_TIMEOUT_JOIN_WAIT: Duration = Duration::from_millis(200);
const ABORT_JOIN_TIMEOUT: Duration = Duration::from_secs(2);
const READ_WAIT_TIMEOUT_MS: u32 = 20;
const MAX_CLOCK_OBSERVATIONS: usize = 65_536;

#[derive(Clone)]
pub struct RecorderConfig {
    pub session_root: PathBuf,
    pub device: String,
    pub sample_rate_hz: u32,
    pub channels: u16,
    pub segment_seconds: f64,
}

pub struct Recorder {
    config: RecorderConfig,
    lifecycle: Mutex<Lifecycle>,
    lifecycle_changed: Condvar,
    stop: Arc<AtomicBool>,
    aborted: Arc<AtomicBool>,
    progress: Arc<AudioProgress>,
}

struct Lifecycle {
    state: State,
    abort_requested: bool,
    done: Option<Receiver<Result<AudioRecordingResult, AudioError>>>,
    worker: Option<JoinHandle<()>>,
    result: Option<AudioRecordingResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Open,
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
    Aborted,
    Closed,
}

impl Recorder {
    pub fn new(
        session_root: &str,
        device: &str,
        sample_rate_hz: u32,
        channels: u16,
        segment_seconds: f64,
    ) -> Result<Self, AudioError> {
        if device.is_empty()
            || sample_rate_hz == 0
            || channels == 0
            || channels > MAX_CHANNELS
            || !segment_seconds.is_finite()
            || segment_seconds <= 0.0
        {
            return Err(AudioError::new(
                "invalid_argument",
                "native audio recorder parameters are invalid",
            ));
        }
        Ok(Self {
            config: RecorderConfig {
                session_root: PathBuf::from(session_root),
                device: device.to_owned(),
                sample_rate_hz,
                channels,
                segment_seconds,
            },
            lifecycle: Mutex::new(Lifecycle {
                state: State::Open,
                abort_requested: false,
                done: None,
                worker: None,
                result: None,
            }),
            lifecycle_changed: Condvar::new(),
            stop: Arc::new(AtomicBool::new(false)),
            aborted: Arc::new(AtomicBool::new(false)),
            progress: Arc::new(AudioProgress::default()),
        })
    }

    pub fn start(&self) -> Result<(), AudioError> {
        {
            let mut lifecycle = self
                .lifecycle
                .lock()
                .map_err(|_| AudioError::new("native_audio_poisoned", "audio mutex is poisoned"))?;
            if lifecycle.state != State::Open {
                return Err(AudioError::new(
                    "invalid_state",
                    "native audio recorder can only be started once",
                ));
            }
            lifecycle.state = State::Starting;
            lifecycle.abort_requested = false;
        }
        self.stop.store(false, Ordering::Release);
        self.aborted.store(false, Ordering::Release);
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (done_tx, done_rx) = mpsc::channel();
        let config = self.config.clone();
        let stop = Arc::clone(&self.stop);
        let aborted = Arc::clone(&self.aborted);
        let progress = Arc::clone(&self.progress);
        let worker = match thread::Builder::new()
            .name("audio-capture".to_owned())
            .spawn(move || {
                let result =
                    start_and_capture(config, stop, aborted, Arc::clone(&progress), ready_tx);
                if let Err(error) = &result {
                    progress.fail(error.clone());
                }
                let _ = done_tx.send(result);
            }) {
            Ok(worker) => worker,
            Err(error) => {
                if let Ok(mut lifecycle) = self.lifecycle.lock() {
                    if lifecycle.state == State::Starting {
                        lifecycle.state = if lifecycle.abort_requested {
                            State::Aborted
                        } else {
                            State::Closed
                        };
                    }
                    self.lifecycle_changed.notify_all();
                }
                return Err(AudioError::new(
                    "audio_start_failed",
                    format!("spawn audio capture worker: {error}"),
                ));
            }
        };

        match ready_rx.recv_timeout(START_TIMEOUT) {
            Ok(Ok(())) => {
                let mut lifecycle = self.lifecycle.lock().map_err(|_| {
                    AudioError::new("native_audio_poisoned", "audio mutex is poisoned")
                })?;
                if lifecycle.state != State::Starting || lifecycle.abort_requested {
                    self.aborted.store(true, Ordering::Release);
                    self.stop.store(true, Ordering::Release);
                    lifecycle.state = State::Aborted;
                    self.lifecycle_changed.notify_all();
                    drop(lifecycle);
                    join_worker_bounded(worker, Some(done_rx), ABORT_JOIN_TIMEOUT);
                    return Err(AudioError::new(
                        "invalid_state",
                        "native audio recorder was stopped during start",
                    ));
                }
                lifecycle.done = Some(done_rx);
                lifecycle.worker = Some(worker);
                lifecycle.state = State::Running;
                self.lifecycle_changed.notify_all();
                Ok(())
            }
            Ok(Err(error)) => {
                let _ = worker.join();
                let mut lifecycle = self.lifecycle.lock().map_err(|_| {
                    AudioError::new("native_audio_poisoned", "audio mutex is poisoned")
                })?;
                if lifecycle.state == State::Starting {
                    lifecycle.state = if lifecycle.abort_requested {
                        State::Aborted
                    } else {
                        State::Closed
                    };
                }
                self.lifecycle_changed.notify_all();
                Err(error)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.stop.store(true, Ordering::Release);
                let joined = if done_rx.recv_timeout(START_TIMEOUT_JOIN_WAIT).is_ok() {
                    let _ = worker.join();
                    None
                } else {
                    Some((done_rx, worker))
                };
                if let Ok(mut lifecycle) = self.lifecycle.lock() {
                    if let Some((done_rx, worker)) = joined {
                        lifecycle.done = Some(done_rx);
                        lifecycle.worker = Some(worker);
                        if lifecycle.state == State::Starting {
                            lifecycle.state = if lifecycle.abort_requested {
                                State::Aborted
                            } else {
                                State::Failed
                            };
                        }
                    } else if lifecycle.state == State::Starting {
                        lifecycle.state = if lifecycle.abort_requested {
                            State::Aborted
                        } else {
                            State::Closed
                        };
                    }
                    self.lifecycle_changed.notify_all();
                }
                Err(AudioError::new(
                    "audio_start_timeout",
                    "native audio recorder did not initialize in time",
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = worker.join();
                if let Ok(mut lifecycle) = self.lifecycle.lock() {
                    if lifecycle.state == State::Starting {
                        lifecycle.state = if lifecycle.abort_requested {
                            State::Aborted
                        } else {
                            State::Closed
                        };
                    }
                    self.lifecycle_changed.notify_all();
                }
                Err(AudioError::new(
                    "audio_start_failed",
                    "native audio recorder worker exited before ready",
                ))
            }
        }
    }

    /// Signal capture only. The worker still drains accepted PCM and commits it;
    /// stop() retains ownership of waiting, joining, and reporting its result.
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    #[cfg(test)]
    pub fn stop_requested(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    pub fn stop(&self, timeout: Duration) -> Result<AudioRecordingResult, AudioError> {
        let (done, worker) = {
            let mut lifecycle = self
                .lifecycle
                .lock()
                .map_err(|_| AudioError::new("native_audio_poisoned", "audio mutex is poisoned"))?;
            match lifecycle.state {
                State::Stopped => {
                    return lifecycle.result.clone().ok_or_else(|| {
                        AudioError::new("invalid_state", "native audio result is missing")
                    });
                }
                State::Open => {
                    lifecycle.state = State::Stopped;
                    return Err(AudioError::new(
                        "invalid_state",
                        "native audio recorder was not started",
                    ));
                }
                State::Starting | State::Stopping => {
                    return Err(AudioError::new(
                        "invalid_state",
                        "native audio recorder transition is already in progress",
                    ));
                }
                State::Failed | State::Aborted | State::Closed => {
                    return Err(AudioError::new(
                        "invalid_state",
                        "native audio recorder is already closed",
                    ));
                }
                State::Running => {
                    self.stop.store(true, Ordering::Release);
                    lifecycle.state = State::Stopping;
                    (
                        lifecycle.done.take().ok_or_else(|| {
                            AudioError::new("invalid_state", "native audio done channel is missing")
                        })?,
                        lifecycle.worker.take().ok_or_else(|| {
                            AudioError::new("invalid_state", "native audio worker is missing")
                        })?,
                    )
                }
            }
        };

        match done.recv_timeout(timeout) {
            Ok(result) => {
                let join_res = worker.join();
                let mut lifecycle = self.lifecycle.lock().map_err(|_| {
                    AudioError::new("native_audio_poisoned", "audio mutex is poisoned")
                })?;
                if lifecycle.abort_requested {
                    lifecycle.state = State::Aborted;
                } else if lifecycle.state == State::Stopping {
                    match (&join_res, &result) {
                        (Ok(()), Ok(ok_result)) => {
                            lifecycle.state = State::Stopped;
                            lifecycle.result = Some(ok_result.clone());
                        }
                        _ => {
                            lifecycle.state = State::Failed;
                        }
                    }
                }
                self.lifecycle_changed.notify_all();
                drop(lifecycle);
                join_res.map_err(|_| {
                    AudioError::new("native_audio_worker_failed", "audio worker panicked")
                })?;
                result
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(mut lifecycle) = self.lifecycle.lock() {
                    lifecycle.done = Some(done);
                    lifecycle.worker = Some(worker);
                    if lifecycle.abort_requested {
                        lifecycle.state = State::Aborted;
                    } else if lifecycle.state == State::Stopping {
                        lifecycle.state = State::Running;
                    }
                    self.lifecycle_changed.notify_all();
                }
                Err(AudioError::new(
                    "audio_stop_timeout",
                    "native audio recorder did not stop in time",
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let join_res = worker.join();
                let mut lifecycle = self.lifecycle.lock().map_err(|_| {
                    AudioError::new("native_audio_poisoned", "audio mutex is poisoned")
                })?;
                if lifecycle.abort_requested {
                    lifecycle.state = State::Aborted;
                } else if lifecycle.state == State::Stopping {
                    lifecycle.state = State::Closed;
                }
                self.lifecycle_changed.notify_all();
                drop(lifecycle);
                join_res.map_err(|_| {
                    AudioError::new("native_audio_worker_failed", "audio worker panicked")
                })?;
                Err(AudioError::new(
                    "audio_failed",
                    "native audio recorder exited without a result",
                ))
            }
        }
    }

    pub fn snapshot(&self) -> AudioRecordingSnapshot {
        self.progress.snapshot()
    }

    pub fn check_health(&self) -> Result<(), AudioError> {
        self.progress.check()
    }

    #[cfg(test)]
    pub fn inject_failure(&self, error: AudioError) {
        self.progress.fail(error);
    }

    #[cfg(test)]
    pub fn inject_completed_failure(&self, error: AudioError) {
        self.progress.fail(error.clone());
        let (sender, receiver) = mpsc::channel();
        if let Ok(worker) = thread::Builder::new()
            .name("audio-test-failure".to_owned())
            .spawn(move || {
                let _ = sender.send(Err(error));
            })
        {
            if let Ok(mut lifecycle) = self.lifecycle.lock() {
                lifecycle.state = State::Running;
                lifecycle.done = Some(receiver);
                lifecycle.worker = Some(worker);
            }
        }
    }

    pub fn abort(&self) {
        self.abort_with_timeout(ABORT_JOIN_TIMEOUT);
    }

    fn abort_with_timeout(&self, join_timeout: Duration) {
        self.aborted.store(true, Ordering::Release);
        self.stop.store(true, Ordering::Release);
        let deadline = Instant::now() + join_timeout;
        let (done, worker) = match self.lifecycle.lock() {
            Ok(mut lifecycle) => {
                lifecycle.abort_requested = true;
                while matches!(lifecycle.state, State::Starting | State::Stopping) {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    match self.lifecycle_changed.wait_timeout(lifecycle, remaining) {
                        Ok((guard, res)) => {
                            lifecycle = guard;
                            if res.timed_out() {
                                break;
                            }
                        }
                        Err(poisoned) => {
                            lifecycle = poisoned.into_inner().0;
                        }
                    }
                }
                let done = lifecycle.done.take();
                if !matches!(lifecycle.state, State::Stopped | State::Closed) {
                    lifecycle.state = State::Aborted;
                }
                let worker = lifecycle.worker.take();
                self.lifecycle_changed.notify_all();
                (done, worker)
            }
            Err(poisoned) => {
                let mut lifecycle = poisoned.into_inner();
                lifecycle.abort_requested = true;
                let done = lifecycle.done.take();
                let worker = lifecycle.worker.take();
                (done, worker)
            }
        };
        if let Some(worker) = worker {
            if worker.thread().id() != thread::current().id() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                join_worker_bounded(worker, done, remaining);
            }
        }
    }

    pub fn close(&self) {
        self.abort();
        if let Ok(mut lifecycle) = self.lifecycle.lock() {
            lifecycle.state = State::Closed;
            self.lifecycle_changed.notify_all();
        }
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.abort();
    }
}

fn join_worker_bounded(
    worker: JoinHandle<()>,
    done: Option<Receiver<Result<AudioRecordingResult, AudioError>>>,
    timeout: Duration,
) {
    let finished = if worker.is_finished() {
        true
    } else if let Some(done_rx) = done {
        match done_rx.recv_timeout(timeout) {
            Ok(_) | Err(mpsc::RecvTimeoutError::Disconnected) => true,
            Err(mpsc::RecvTimeoutError::Timeout) => worker.is_finished(),
        }
    } else {
        let deadline = Instant::now() + timeout;
        loop {
            if worker.is_finished() {
                break true;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break false;
            }
            thread::sleep(remaining.min(Duration::from_millis(5)));
        }
    };
    if finished {
        let _ = worker.join();
    } else {
        let _ = thread::Builder::new()
            .name("audio-reaper".to_owned())
            .spawn(move || {
                let _ = worker.join();
            });
    }
}

fn start_and_capture(
    config: RecorderConfig,
    stop: Arc<AtomicBool>,
    aborted: Arc<AtomicBool>,
    progress: Arc<AudioProgress>,
    ready: mpsc::SyncSender<Result<(), AudioError>>,
) -> Result<AudioRecordingResult, AudioError> {
    let mut pcm = match Pcm::open(&config) {
        Ok(pcm) => pcm,
        Err(error) => {
            let _ = ready.send(Err(error.clone()));
            return Err(error);
        }
    };
    if stop.load(Ordering::Acquire) {
        let _ = pcm.close();
        let error = AudioError::new(
            "invalid_state",
            "native audio recorder was stopped during start",
        );
        let _ = ready.send(Err(error.clone()));
        return Err(error);
    }
    let mut writer = match SegmentWriter::with_progress(&config, Arc::clone(&progress)) {
        Ok(writer) => writer,
        Err(error) => {
            let _ = ready.send(Err(error.clone()));
            return Err(error);
        }
    };
    let bytes_per_frame = u64::from(config.channels) * BYTES_PER_SAMPLE;
    let period_frames = DEFAULT_PERIOD_FRAMES;
    let block_bytes = match usize::try_from(period_frames * bytes_per_frame) {
        Ok(bytes) => bytes,
        Err(_) => {
            let error = AudioError::new("invalid_argument", "audio period buffer is too large");
            let _ = ready.send(Err(error.clone()));
            return Err(error);
        }
    };
    let started_monotonic_ns = match monotonic_ns() {
        Ok(ns) => ns,
        Err(error) => {
            let _ = ready.send(Err(error.clone()));
            return Err(error);
        }
    };
    let (blocks_tx, blocks_rx) = mpsc::sync_channel::<(Vec<u8>, u64)>(QUEUE_BLOCKS);
    let (pool_tx, pool_rx) = mpsc::sync_channel(QUEUE_BLOCKS + 1);
    for _ in 0..=QUEUE_BLOCKS {
        if pool_tx.send(vec![0_u8; block_bytes]).is_err() {
            let error = AudioError::new("audio_failed", "audio buffer pool initialization failed");
            let _ = ready.send(Err(error.clone()));
            return Err(error);
        }
    }
    let writer_progress = Arc::clone(&progress);
    let disk = match thread::Builder::new()
        .name("audio-writer".to_owned())
        .spawn(move || {
            let mut written = 0;
            let mut failure = None;
            for (buffer, frames) in blocks_rx {
                writer_progress
                    .queued_frames
                    .fetch_sub(frames, Ordering::AcqRel);
                let started = std::time::Instant::now();
                if let Err(error) = writer.write_frames(
                    &buffer[..(frames * bytes_per_frame) as usize],
                    frames,
                    &mut written,
                ) {
                    writer_progress.fail(error.clone());
                    failure = Some(error);
                    break;
                }
                writer_progress
                    .max_write_ns
                    .fetch_max(started.elapsed().as_nanos() as u64, Ordering::Relaxed);
                let _ = pool_tx.try_send(buffer);
            }
            // Even on capture or disk failure, seal the prefix whose writes completed.
            let finished = writer.finish();
            if let Some(error) = failure {
                return Err(error);
            }
            finished.map(|segments| (written, segments))
        }) {
        Ok(handle) => handle,
        Err(error) => {
            let error =
                AudioError::new("audio_failed", format!("spawn audio disk writer: {error}"));
            let _ = ready.send(Err(error.clone()));
            return Err(error);
        }
    };
    if let Ok(mut guard) = progress.clock_checkpoint.lock() {
        *guard = Some(ClockCheckpoint {
            started: started_monotonic_ns,
            period_frames: pcm.period_frames,
            buffer_frames: pcm.buffer_frames,
            base_index: 0,
            anchors: Vec::new(),
            last_anchor: None,
        });
    }
    let _ = ready.send(Ok(()));
    let mut sample_count = 0_u64;
    let mut anchors: Vec<clock::Anchor> = Vec::new();
    let mut last_anchor = None;
    // Diagnostic observations never replace or smooth the authoritative anchors.
    let mut clock_observations: Vec<[u64; 5]> = Vec::new();
    let mut observations_omitted = 0_u64;
    let mut bridge_rejections = 0_u64;
    let mut rejected_bridges: Vec<clock::Anchor> = Vec::new();
    let mut next_observation_ns = 0;
    let enqueue = |buffer, frames| {
        let queued = progress.queued_frames.fetch_add(frames, Ordering::AcqRel) + frames;
        progress
            .queue_peak_frames
            .fetch_max(queued, Ordering::Relaxed);
        blocks_tx.try_send((buffer, frames)).map_err(|_| {
            AudioError::new(
                "audio_failed",
                "audio writer queue exhausted or disconnected",
            )
        })
    };
    let pcm_period_ns =
        pcm.period_frames.saturating_mul(1_000_000_000) / u64::from(config.sample_rate_hz.max(1));
    let mut last_read_started = std::time::Instant::now();
    let mut max_read_gap_ns = 0_u64;
    let captured = (|| {
        let mut buffer = pool_rx
            .try_recv()
            .map_err(|_| AudioError::new("audio_failed", "audio writer buffer pool exhausted"))?;
        let mut buffered_frames = 0;
        while !stop.load(Ordering::Acquire) {
            progress.check()?;
            let offset = (buffered_frames * bytes_per_frame) as usize;
            let now = std::time::Instant::now();
            let read_gap_ns = now.duration_since(last_read_started).as_nanos() as u64;
            max_read_gap_ns = max_read_gap_ns.max(read_gap_ns);
            last_read_started = now;
            let read = pcm
                .readi(&mut buffer[offset..], period_frames - buffered_frames)
                .map_err(|error| {
                    AudioError::new(
                        error.code,
                        format!(
                            "{}; read_gap_ns={read_gap_ns}; buffer_frames={}",
                            error.message, pcm.buffer_frames
                        ),
                    )
                })?;
            match read {
                ReadOutcome::Frames(frames) => {
                    sample_count += frames;
                    buffered_frames += frames;
                    let (observed_anchor, _) = clock::observe_anchor_with_period(
                        pcm_period_ns,
                        || {
                            let (position, timestamp) = pcm.clock_anchor(sample_count)?;
                            let before_raw = clock_ns(libc::CLOCK_MONOTONIC_RAW)?;
                            let observed_mono = monotonic_ns()?;
                            let after_raw = clock_ns(libc::CLOCK_MONOTONIC_RAW)?;
                            Ok([position, timestamp, observed_mono, before_raw, after_raw])
                        },
                        |row| {
                            bridge_rejections += 1;
                            if rejected_bridges.len() < 64 {
                                rejected_bridges.push(row);
                            }
                        },
                    )?;
                    let anchor = clock::retain_same_point(last_anchor, observed_anchor);
                    let mapped_mono = clock::mapped_ns_with_period(&anchor, pcm_period_ns)
                        .map_err(|message| AudioError::new("audio_failed", message))?;
                    let [position, timestamp, observed_mono, before_raw, after_raw] = anchor;
                    let timestamp_due = timestamp >= next_observation_ns;
                    if timestamp_due {
                        next_observation_ns = timestamp.saturating_add(100_000_000);
                    }
                    {
                        let mut guard = progress.clock_checkpoint.lock().map_err(|_| {
                            AudioError::new(
                                "native_audio_poisoned",
                                "audio clock checkpoint mutex is poisoned",
                            )
                        })?;
                        if let Some(clock) = guard.as_mut() {
                            clock.last_anchor = Some(anchor);
                            if timestamp_due {
                                clock.anchors.push(anchor);
                            }
                        }
                    }
                    if timestamp_due {
                        if clock_observations.len() < MAX_CLOCK_OBSERVATIONS {
                            clock_observations.push([
                                position,
                                mapped_mono,
                                observed_mono,
                                before_raw + (after_raw - before_raw) / 2,
                                sample_count,
                            ]);
                        } else {
                            observations_omitted += 1;
                        }
                    }
                    if anchors
                        .last()
                        .is_none_or(|last| position >= last[0] + u64::from(config.sample_rate_hz))
                    {
                        anchors.push(anchor);
                    }
                    last_anchor = Some(anchor);
                    // USB reads can contain only a few milliseconds. Fill a
                    // block so queue capacity measures PCM time, not USB polls.
                    if buffered_frames == period_frames {
                        enqueue(buffer, buffered_frames)?;
                        buffered_frames = 0;
                        buffer = pool_rx.try_recv().map_err(|_| {
                            AudioError::new("audio_failed", "audio writer buffer pool exhausted")
                        })?;
                    }
                }
                ReadOutcome::Again => {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = pcm.wait(READ_WAIT_TIMEOUT_MS).map_err(|error| {
                        AudioError::new(
                            error.code,
                            format!(
                                "{}; read_gap_ns={read_gap_ns}; buffer_frames={}",
                                error.message, pcm.buffer_frames
                            ),
                        )
                    })?;
                }
            }
        }
        if buffered_frames > 0 {
            enqueue(buffer, buffered_frames)?;
        }
        Ok::<(), AudioError>(())
    })();
    if let Err(error) = &captured {
        progress.fail(error.clone());
    }
    let stopped_monotonic_ns = match monotonic_ns() {
        Ok(ns) => ns,
        Err(error) => {
            let _ = pcm.close();
            drop(blocks_tx);
            let _ = disk.join();
            return Err(error);
        }
    };
    let min_tail_gap = (u64::from(config.sample_rate_hz) / 10).max(1);
    if let Some(anchor) = last_anchor {
        let mut guard = progress
            .clock_checkpoint
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(clock) = guard.as_mut() {
            clock.last_anchor = Some(anchor);
            let total_len = clock.base_index.saturating_add(clock.anchors.len());
            append_or_replace_tail_anchor(
                &mut clock.anchors,
                anchor,
                min_tail_gap,
                total_len,
                u64::from(config.sample_rate_hz),
                pcm.buffer_frames,
                pcm.period_frames,
            );
        }
    }
    let closed = pcm.close();
    drop(blocks_tx);
    let disk_result = disk
        .join()
        .map_err(|_| AudioError::new("audio_failed", "audio writer panicked"))?;
    if let Some(anchor) = last_anchor {
        let total_len = anchors.len();
        append_or_replace_tail_anchor(
            &mut anchors,
            anchor,
            min_tail_gap,
            total_len,
            u64::from(config.sample_rate_hz),
            pcm.buffer_frames,
            pcm.period_frames,
        );
    }
    let clock_result = capture_clock(
        &config,
        (pcm.period_frames, pcm.buffer_frames),
        sample_count,
        started_monotonic_ns,
        stopped_monotonic_ns,
        &anchors,
        &progress,
    );
    let failure = captured
        .as_ref()
        .err()
        .or(closed.as_ref().err())
        .or(disk_result.as_ref().err())
        .or(clock_result.as_ref().err());
    let diagnostic = serde_json::json!({
        "schema": "miro-ego.audio-capture-diagnostic.v1", "sample_count": sample_count,
        "anchors": anchors, "anchor_fields": ["sample_position", "alsa_raw_ns", "observed_monotonic_ns", "raw_before_ns", "raw_after_ns"], "thread_started_monotonic_ns": started_monotonic_ns,
        "thread_stopped_monotonic_ns": stopped_monotonic_ns,
        "error": failure.map(|error| serde_json::json!({"code": error.code, "message": error.message})),
        "clock_observation_fields": ["sample_position", "mapped_monotonic_ns", "observed_monotonic_ns", "observed_raw_ns", "read_samples"],
        "clock_observations": clock_observations,
        "clock_observations_omitted": observations_omitted,
        "clock_bridge_rejections": bridge_rejections,
        "rejected_clock_bridges": rejected_bridges,
        "rejected_clock_bridges_omitted": bridge_rejections.saturating_sub(rejected_bridges.len() as u64),
        "io_histogram_upper_bounds_ns": crate::audio::diagnostics::IO_BUCKET_NS,
        "writer_io": progress.writer_diagnostics.lock().ok().map(|value| value.json()),
        "queue_capacity_frames": QUEUE_BLOCKS as u64 * DEFAULT_PERIOD_FRAMES,
        "queue_peak_frames": progress.queue_peak_frames.load(Ordering::Relaxed),
        "durable_commit_capacity_segments": MAX_PENDING_COMMITS,
        "durable_commit_peak_segments": progress.peak_pending_commits.load(Ordering::Relaxed),
        "durable_sample_count": progress.durable_samples.load(Ordering::Acquire),
        "max_write_ns": progress.max_write_ns.load(Ordering::Relaxed),
        "max_read_gap_ns": max_read_gap_ns,
        "period_frames": pcm.period_frames,
        "buffer_frames": pcm.buffer_frames,
    });
    if !aborted.load(Ordering::Acquire) && !config.session_root.as_os_str().is_empty() {
        let audio_dir = config.session_root.join("audio");
        if std::fs::create_dir_all(&audio_dir).is_ok() {
            let diagnostic_path = audio_dir.join("capture-clock.json");
            if let Ok(payload) = serde_json::to_vec(&diagnostic) {
                let _ = miro_ego_core::sys::fs::write_bytes_atomic(
                    &diagnostic_path,
                    &payload,
                    0o640,
                    true,
                );
            }
        }
    }
    captured?;
    closed?;
    let (written, segments) = disk_result?;
    if written != sample_count {
        return Err(AudioError::new(
            "audio_failed",
            "audio queue did not drain completely",
        ));
    }
    let capture_clock = clock_result?;
    if sample_count == 0 || segments.is_empty() {
        return Err(AudioError::new(
            "audio_empty",
            "native audio recorder did not capture samples",
        ));
    }
    Ok(AudioRecordingResult {
        capture_clock,
        device: config.device,
        sample_rate_hz: config.sample_rate_hz,
        channels: config.channels,
        sample_format: SAMPLE_FORMAT,
        codec: SAMPLE_CODEC,
        container: "wav",
        sample_count,
        started_monotonic_ns,
        stopped_monotonic_ns,
        segments,
    })
}

fn append_or_replace_tail_anchor(
    anchors: &mut Vec<clock::Anchor>,
    anchor: clock::Anchor,
    min_tail_gap: u64,
    total_len: usize,
    rate: u64,
    buffer_frames: u64,
    period_frames: u64,
) {
    if anchors.is_empty() {
        if total_len == 0 {
            anchors.push(anchor);
        }
        return;
    }
    let Some(last) = anchors.last().copied() else {
        return;
    };
    if last == anchor {
        return;
    }
    let close_tail = anchor[0] >= last[0] && anchor[0] - last[0] < min_tail_gap;
    let prev_anchor_within_window = anchors.len() < 2
        || anchor[0].saturating_sub(anchors[anchors.len() - 2][0])
            <= rate.saturating_add(buffer_frames);
    if close_tail
        && prev_anchor_within_window
        && (total_len >= 2
            || (total_len == 1 && anchor[0] <= buffer_frames.saturating_add(period_frames)))
    {
        if let Some(tail) = anchors.last_mut() {
            *tail = anchor;
        }
    } else if anchor[0] > last[0] {
        anchors.push(anchor);
    }
}

fn capture_clock(
    config: &RecorderConfig,
    hardware_frames: (u64, u64),
    samples: u64,
    started: u64,
    stopped: u64,
    anchors: &[clock::Anchor],
    progress: &AudioProgress,
) -> Result<serde_json::Value, AudioError> {
    let model = clock::evaluate(
        anchors,
        config.sample_rate_hz,
        samples,
        hardware_frames.0,
        hardware_frames.1,
    )
    .map_err(|message| AudioError::new("audio_failed", message))?;
    let period_ns =
        hardware_frames.0.saturating_mul(1_000_000_000) / u64::from(config.sample_rate_hz.max(1));
    let lifetime_margin = clock::max_htimestamp_age_ns(period_ns) as f64;
    let sample_start = model.start_ns;
    let sample_end = model.end_ns;
    let residual = model.residual_ns;
    if sample_start < started as f64 - lifetime_margin
        || sample_end > stopped as f64 + lifetime_margin
    {
        return Err(AudioError::new(
            "audio_failed",
            "sample clock outside capture lifetime",
        ));
    }
    Ok(serde_json::json!({
        "schema": "miro-ego.audio-clock.v1", "clock": "host_monotonic",
        "timestamp_source": "alsa_htimestamp_dma_raw", "continuity": "verified",
        "device": config.device, "period_frames": hardware_frames.0, "buffer_frames": hardware_frames.1,
        "thread_started_monotonic_ns": started, "thread_stopped_monotonic_ns": stopped,
        "sample_start_monotonic_ns": sample_start.round() as u64,
        "sample_end_monotonic_ns": sample_end.round() as u64,
        "max_residual_ns": residual.ceil() as u64, "anchors": anchors,
        "queue_capacity_frames": QUEUE_BLOCKS as u64 * DEFAULT_PERIOD_FRAMES,
        "queue_peak_frames": progress.queue_peak_frames.load(Ordering::Relaxed),
        "max_write_ns": progress.max_write_ns.load(Ordering::Relaxed),
        "xrun_count": 0, "suspend_count": 0,
    }))
}

fn monotonic_ns() -> Result<u64, AudioError> {
    clock_ns(libc::CLOCK_MONOTONIC)
}

fn clock_ns(clock: libc::clockid_t) -> Result<u64, AudioError> {
    sys_clock::clock_ns(clock)
        .map_err(|error| AudioError::io("clock_failed", "clock_gettime", error))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anchor(sample: u64, time: u64) -> clock::Anchor {
        [sample, time, time, time, time]
    }

    fn tempfile_dir() -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-audio-rec-test-{}-{}",
            std::process::id(),
            unique
        ));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn rejects_excessive_channel_count() {
        assert_eq!(
            Recorder::new("/tmp", "hw:0,0", 48000, MAX_CHANNELS + 1, 5.0)
                .err()
                .unwrap()
                .code,
            "invalid_argument"
        );
    }

    #[test]
    fn stop_signal_never_waits_for_lifecycle_lock_or_durable_commit() {
        let root = tempfile_dir();
        let recorder =
            Arc::new(Recorder::new(root.to_str().unwrap(), "test", 48000, 2, 5.0).unwrap());
        let flag = Arc::clone(&recorder.stop);
        let (observed_tx, observed_rx) = mpsc::channel();
        let (commit_tx, commit_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !flag.load(Ordering::Acquire) {
                assert!(std::time::Instant::now() < deadline);
                std::thread::yield_now();
            }
            observed_tx.send(()).unwrap();
            commit_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            done_tx
                .send(Err(AudioError::new("audio_failed", "commit failed")))
                .unwrap();
        });
        {
            let mut lifecycle = recorder.lifecycle.lock().unwrap();
            lifecycle.state = State::Running;
            lifecycle.done = Some(done_rx);
            lifecycle.worker = Some(worker);
            recorder.request_stop();
            recorder.request_stop();
            observed_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(lifecycle.worker.is_some());
            assert_eq!(lifecycle.state, State::Running);
        }
        let pending = Arc::clone(&recorder);
        let (result_tx, result_rx) = mpsc::channel();
        let stopper = std::thread::spawn(move || {
            result_tx
                .send(pending.stop(Duration::from_secs(5)))
                .unwrap();
        });
        assert!(result_rx.recv_timeout(Duration::from_millis(50)).is_err());
        commit_tx.send(()).unwrap();
        let error = result_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap_err();
        assert_eq!(error.code, "audio_failed");
        assert_eq!(error.message, "commit failed");
        stopper.join().unwrap();
        assert_eq!(recorder.lifecycle.lock().unwrap().state, State::Failed);
        drop(recorder);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn concurrent_abort_during_stop_waits_for_worker_and_preserves_aborted_state() {
        let root = tempfile_dir();
        let recorder =
            Arc::new(Recorder::new(root.to_str().unwrap(), "test", 48000, 2, 5.0).unwrap());
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (exited_tx, exited_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            entered_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
            let _ = done_tx.send(Err(AudioError::new("audio_failed", "aborted")));
            let _ = exited_tx.send(());
        });
        {
            let mut lifecycle = recorder.lifecycle.lock().unwrap();
            lifecycle.state = State::Running;
            lifecycle.done = Some(done_rx);
            lifecycle.worker = Some(worker);
        }
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let stopper_rec = Arc::clone(&recorder);
        let stopper = std::thread::spawn(move || stopper_rec.stop(Duration::from_millis(50)));
        std::thread::sleep(Duration::from_millis(10));

        let aborter_rec = Arc::clone(&recorder);
        let (abort_done_tx, abort_done_rx) = mpsc::channel();
        let aborter = std::thread::spawn(move || {
            aborter_rec.abort();
            abort_done_tx.send(()).unwrap();
        });

        // Stopper times out while worker is still blocked; aborter must NOT return until worker exits!
        let stop_res = stopper.join().unwrap();
        assert_eq!(stop_res.unwrap_err().code, "audio_stop_timeout");
        assert!(
            abort_done_rx
                .recv_timeout(Duration::from_millis(30))
                .is_err()
        );

        release_tx.send(()).unwrap();
        abort_done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        aborter.join().unwrap();
        // Worker is guaranteed to have exited before abort() returned.
        assert!(exited_rx.try_recv().is_ok());
        assert_eq!(recorder.lifecycle.lock().unwrap().state, State::Aborted);
        assert!(recorder.lifecycle.lock().unwrap().worker.is_none());

        // Wedged worker during abort_with_timeout detaches cleanly within bounded latency
        // and sets aborted=true so capture-clock.json is skipped.
        let wedged_rec = Recorder::new(root.to_str().unwrap(), "test", 48000, 2, 5.0).unwrap();
        let (unblock_tx, unblock_rx) = mpsc::channel::<()>();
        let (_w_done_tx, w_done_rx) = mpsc::channel();
        let wedged_worker = std::thread::spawn(move || {
            let _ = unblock_rx.recv_timeout(Duration::from_secs(5));
        });
        {
            let mut lifecycle = wedged_rec.lifecycle.lock().unwrap();
            lifecycle.state = State::Running;
            lifecycle.done = Some(w_done_rx);
            lifecycle.worker = Some(wedged_worker);
        }
        let abort_started = Instant::now();
        wedged_rec.abort_with_timeout(Duration::from_millis(25));
        assert!(abort_started.elapsed() < Duration::from_millis(500));
        assert!(wedged_rec.aborted.load(Ordering::Acquire));
        assert!(!root.join("audio/capture-clock.json").exists());
        let _ = unblock_tx.send(());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn sub_millisecond_tail_anchor_replaces_last_anchor_without_rate_jitter_error() {
        let mut anchors = vec![
            [
                48,
                2_001_000_000,
                1_101_400_000,
                2_001_010_000,
                2_001_810_000,
            ],
            [
                48_048,
                3_001_000_000,
                2_101_400_000,
                3_001_010_000,
                3_001_810_000,
            ],
        ];
        // Final read only 24 samples (0.5ms) later with slightly shifted valid host bracket:
        let tail = [
            48_072,
            3_001_500_000,
            2_102_250_000,
            3_001_550_000,
            3_002_350_000,
        ];
        let len = anchors.len();
        append_or_replace_tail_anchor(&mut anchors, tail, 4_800, len, 48_000, 48_000, 1024);
        assert_eq!(anchors.len(), 2);
        assert_eq!(anchors[1], tail);

        let config = RecorderConfig {
            session_root: PathBuf::new(),
            device: "hw:test".into(),
            sample_rate_hz: 48_000,
            channels: 2,
            segment_seconds: 5.0,
        };
        let progress = AudioProgress::default();
        let clock = capture_clock(
            &config,
            (1024, 48_000),
            48_072,
            1_100_000_000,
            2_105_000_000,
            &anchors,
            &progress,
        )
        .unwrap();
        assert_eq!(clock["continuity"], "verified");
    }

    #[test]
    fn small_buffer_tail_stop_after_one_second_boundary_pushes_instead_of_widening_gap() {
        let mut anchors = vec![
            [
                48,
                2_001_000_000,
                1_101_400_000,
                2_001_010_000,
                2_001_810_000,
            ],
            [
                48_048,
                3_001_000_000,
                2_101_400_000,
                3_001_010_000,
                3_001_810_000,
            ],
        ];
        // 4_152 samples (~86.5ms) after the 1s boundary: within min_tail_gap=4_800,
        // but 52_200 - 48 = 52_152 > rate (48_000) + buffer_frames (4_096) = 52_096.
        let dt_ns = 4_152_u64 * 1_000_000_000 / 48_000;
        let tail = [
            52_200,
            3_001_000_000 + dt_ns,
            2_101_400_000 + dt_ns,
            3_001_010_000 + dt_ns,
            3_001_810_000 + dt_ns,
        ];
        let len = anchors.len();
        append_or_replace_tail_anchor(&mut anchors, tail, 4_800, len, 48_000, 4_096, 1_024);
        assert_eq!(anchors.len(), 3);
        assert_eq!(anchors[2], tail);

        let config = RecorderConfig {
            session_root: PathBuf::new(),
            device: "hw:test".into(),
            sample_rate_hz: 48_000,
            channels: 2,
            segment_seconds: 5.0,
        };
        let progress = AudioProgress::default();
        let clock = capture_clock(
            &config,
            (1_024, 4_096),
            52_200,
            1_100_000_000,
            2_200_000_000,
            &anchors,
            &progress,
        )
        .unwrap();
        assert_eq!(clock["continuity"], "verified");
    }

    #[test]
    fn first_audio_failure_is_visible_before_stop_and_survives_cleanup_errors() {
        let progress = AudioProgress::default();
        assert!(progress.check().is_ok());
        progress.fail(AudioError::new("audio_failed", "xrun"));
        progress.fail(AudioError::new("write_failed", "cleanup"));
        assert_eq!(progress.check().unwrap_err().message, "xrun");
    }

    #[test]
    fn native_clock_emits_verified_miro_ego_schema_and_bounds() {
        let config = RecorderConfig {
            session_root: PathBuf::new(),
            device: "hw:CARD=D2UQ2,DEV=0".into(),
            sample_rate_hz: 10_000,
            channels: 2,
            segment_seconds: 5.0,
        };
        let progress = AudioProgress::default();
        progress.queue_peak_frames.store(1024, Ordering::Relaxed);
        let clock = capture_clock(
            &config,
            (1024, 8192),
            20000,
            1_100_000_000,
            3_110_000_000,
            &[
                anchor(1024, 1_202_400_000),
                anchor(11024, 2_202_400_000),
                anchor(20000, 3_100_000_000),
            ],
            &progress,
        )
        .unwrap();
        assert_eq!(clock["schema"], "miro-ego.audio-clock.v1");
        assert_eq!(clock["clock"], "host_monotonic");
        assert_eq!(clock["continuity"], "verified");
        assert_eq!(clock["xrun_count"], 0);
        assert_eq!(clock["suspend_count"], 0);
        assert_eq!(clock["anchors"].as_array().unwrap().len(), 3);
        let start_ns = clock["sample_start_monotonic_ns"].as_u64().unwrap();
        let end_ns = clock["sample_end_monotonic_ns"].as_u64().unwrap();
        assert!(start_ns >= 1_080_000_000 && end_ns <= 3_130_000_000);
        assert!(end_ns > start_ns);
    }

    #[test]
    fn sample_clock_rejects_steps_without_rewriting_thread_times() {
        let config = RecorderConfig {
            session_root: PathBuf::new(),
            device: "hw:test".into(),
            sample_rate_hz: 10_000,
            channels: 2,
            segment_seconds: 30.0,
        };
        let progress = AudioProgress::default();
        let anchors = [
            anchor(1024, 1_202_400_000),
            anchor(11024, 2_202_400_000),
            anchor(20000, 3_100_000_000),
        ];
        let clock = capture_clock(
            &config,
            (1024, 8192),
            20000,
            1_100_000_000,
            3_110_000_000,
            &anchors,
            &progress,
        )
        .unwrap();
        assert_eq!(clock["sample_start_monotonic_ns"], 1_100_000_000_u64);
        assert_eq!(clock["sample_end_monotonic_ns"], 3_100_000_000_u64);
        assert_eq!(clock["thread_stopped_monotonic_ns"], 3_110_000_000_u64);
        let mut broken = anchors;
        broken[1][1] += 50_000_000;
        assert!(
            capture_clock(
                &config,
                (1024, 8192),
                20000,
                1_100_000_000,
                3_110_000_000,
                &broken,
                &progress
            )
            .is_err()
        );
    }

    #[test]
    fn synced_audio_clock_bridge_and_slice_extraction_preserve_zero_gap() {
        let mut bridge = SyncedAudioBridge::new(48_000, 2);
        // Simulate 48004.835 Hz (+100.7 ppm) hardware crystal
        let true_rate = 48_004.835_f64;
        for step in 0..64_u64 {
            let hw_sample = step * 512 + 512;
            let raw_ns = 10_000_000_000_u64 + ((hw_sample as f64 / true_rate) * 1e9) as u64;
            bridge.observe_anchor(raw_ns, hw_sample);
        }
        assert!(bridge.has_anchor);
        assert!((bridge.effective_rate_hz() - true_rate).abs() < 2.0);
        // Check mapping accuracy across 2 frames (~33.3 ms apart)
        let s0 = bridge
            .map_raw_ns_to_sample(10_000_000_000 + 300_000_000)
            .unwrap();
        let s1 = bridge
            .map_raw_ns_to_sample(10_000_000_000 + 333_333_333)
            .unwrap();
        assert!((1598..=1602).contains(&(s1 - s0)));

        // Push synthetic PCM up to sample 20_000 and slice exact [s0, s1)
        let mut pcm_bytes = Vec::with_capacity(20_000 * 4);
        for s in 0..20_000_u64 {
            let val = (s & 0x7fff) as i16;
            pcm_bytes.extend_from_slice(&val.to_le_bytes());
            pcm_bytes.extend_from_slice(&val.wrapping_neg().to_le_bytes());
        }
        bridge.push_pcm_bytes(&pcm_bytes, 20_000);
        let slice = bridge.slice_pcm(s0, s1, false).unwrap();
        assert_eq!(slice.len(), ((s1 - s0) * 4) as usize);
        let first_sample = i16::from_le_bytes([slice[0], slice[1]]);
        assert_eq!(first_sample, (s0 & 0x7fff) as i16);
    }

    #[test]
    fn synced_audio_bridge_bulk_copy_handles_ring_wraparound_and_padding() {
        let mut bridge = SyncedAudioBridge::new(100, 2); // capacity = 100 * 2 * 2 * 2 = 800 bytes = 200 frames
        let encode_frames = |start: u64, count: u64| -> Vec<u8> {
            let mut buf = Vec::with_capacity((count * 4) as usize);
            for f in start..start + count {
                let l = (f as i16).wrapping_mul(3);
                let r = (f as i16).wrapping_mul(-5);
                buf.extend_from_slice(&l.to_le_bytes());
                buf.extend_from_slice(&r.to_le_bytes());
            }
            buf
        };

        // Push 160 frames, drop 100, then push 120 more -> forces VecDeque head/tail wraparound.
        let batch1 = encode_frames(0, 160);
        bridge.push_pcm_bytes(&batch1, 160);
        bridge.drop_before(100);
        let batch2 = encode_frames(160, 120);
        bridge.push_pcm_bytes(&batch2, 120);

        let (front, back) = bridge.pcm.as_slices();
        assert!(
            !front.is_empty() && !back.is_empty(),
            "test requires non-empty front and back VecDeque slices to exercise wraparound"
        );

        // 1. Slice entirely in front half.
        let s_front = bridge.slice_pcm(100, 130, false).unwrap();
        assert_eq!(s_front, encode_frames(100, 30));

        // 2. Slice spanning across front -> back boundary.
        let s_cross = bridge.slice_pcm(110, 260, false).unwrap();
        assert_eq!(s_cross, encode_frames(110, 150));

        // 3. Slice entirely in back half.
        let s_back = bridge.slice_pcm(230, 280, false).unwrap();
        assert_eq!(s_back, encode_frames(230, 50));

        // 4. Missing future samples return None when allow_tail_pad == false, and zero-pad when true.
        assert!(bridge.slice_pcm(270, 290, false).is_none());
        let s_tail = bridge.slice_pcm(270, 290, true).unwrap();
        let mut expected_tail = encode_frames(270, 10);
        expected_tail.extend_from_slice(&[0_u8; 10 * 4]);
        assert_eq!(s_tail, expected_tail);

        // 5. Leading samples before base_sample are zero-padded.
        let s_lead = bridge.slice_pcm(95, 110, false).unwrap();
        let mut expected_lead = vec![0_u8; 5 * 4];
        expected_lead.extend_from_slice(&encode_frames(100, 10));
        assert_eq!(s_lead, expected_lead);
    }

    #[test]
    fn synced_audio_bridge_preserves_nanosecond_precision_beyond_104_days_uptime() {
        // Test well past 2^53 ns (~104.25 days) where naive `raw_ns as f64 - ref_raw_ns as f64`
        // loses sub-ULP precision (at 2^63 ns, f64 ULP is 2048 ns, misrounding +/-10_500 ns).
        let mut bridge = SyncedAudioBridge::new(48_000, 2);
        let base_ns = 1_u64 << 63;
        bridge.observe_anchor(base_ns, 1_000);
        assert_eq!(bridge.ref_raw_ns, base_ns);
        // 10_500 ns * 48_000 / 1e9 = 0.504 samples -> rounds to +1 / -1 sample.
        // Broken f64 subtraction rounds (base_ns + 10_500) to (base_ns + 10_240) -> 0.49152 -> 0!
        assert_eq!(bridge.map_raw_ns_to_sample(base_ns + 10_500), Some(1_001));
        assert_eq!(bridge.map_raw_ns_to_sample(base_ns - 10_500), Some(999));

        // Also check full OLS regression around ~417 days uptime ((1 << 55) ns).
        let mut ols_bridge = SyncedAudioBridge::new(48_000, 2);
        let uptime_ns = (1_u64 << 55) + 123_456_789;
        for step in 0..16_u64 {
            let hw_sample = step * 512 + 512;
            let raw_ns = uptime_ns + (hw_sample * 1_000_000_000) / 48_000;
            ols_bridge.observe_anchor(raw_ns, hw_sample);
        }
        let s_a = ols_bridge
            .map_raw_ns_to_sample(uptime_ns + 100_000_000)
            .unwrap();
        let s_b = ols_bridge
            .map_raw_ns_to_sample(uptime_ns + 100_000_000 + 20_833)
            .unwrap();
        assert_eq!(s_b, s_a + 1);
    }

    #[test]
    fn synced_audio_capture_guards_double_start_and_bounds_timeout_join() {
        // 1. Double-start guard rejects a second start while a worker is already running.
        let capture = SyncedAudioCapture::new("default", 48_000, 2).unwrap();
        capture
            .start_with_worker(
                Duration::from_millis(200),
                Duration::from_millis(50),
                |stop, _state, _changed, ready_tx| {
                    let _ = ready_tx.send(Ok(()));
                    while !stop.load(Ordering::Acquire) {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Ok(SyncedAudioSummary {
                        device: "default".to_owned(),
                        sample_rate_hz: 48_000,
                        channels: 2,
                        sample_count: 0,
                        period_frames: SYNC_AUDIO_PERIOD_FRAMES,
                        buffer_frames: 0,
                        started_monotonic_ns: 0,
                        stopped_monotonic_ns: 0,
                        max_residual_ns: 0,
                        effective_rate_hz: 48_000.0,
                    })
                },
            )
            .unwrap();

        let dup_err = capture.start().unwrap_err();
        assert_eq!(dup_err.code, "invalid_state");
        capture.stop().unwrap();

        // 2. Hung worker (simulating wedged ALSA `snd_pcm_open`) times out cleanly within
        //    START_TIMEOUT + START_TIMEOUT_JOIN_WAIT without blocking forever in `handle.join()`,
        //    still blocks re-entry via `self.worker`, and drops without hanging.
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let hung = SyncedAudioCapture::new("default", 48_000, 2).unwrap();
        let t0 = Instant::now();
        let err = hung
            .start_with_worker(
                Duration::from_millis(30),
                Duration::from_millis(30),
                move |_stop, _state, _changed, _ready_tx| {
                    let _ = release_rx.recv();
                    Err(AudioError::new("audio_open_failed", "simulated hang ended"))
                },
            )
            .unwrap_err();
        assert_eq!(err.code, "audio_start_timeout");
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "start() timeout join must be bounded, took {:?}",
            t0.elapsed()
        );
        // Double-start while timed-out worker is still active must also be rejected.
        assert_eq!(hung.start().unwrap_err().code, "invalid_state");
        let drop_t0 = Instant::now();
        drop(hung);
        assert!(
            drop_t0.elapsed() < Duration::from_millis(200),
            "Drop must not hang on a timed-out worker, took {:?}",
            drop_t0.elapsed()
        );
        let _ = release_tx.send(());
    }
}

/// Summary metrics emitted when [`SyncedAudioCapture`] stops.
#[derive(Debug, Clone)]
pub struct SyncedAudioSummary {
    pub device: String,
    pub sample_rate_hz: u32,
    pub channels: u16,
    pub sample_count: u64,
    pub period_frames: u64,
    pub buffer_frames: u64,
    pub started_monotonic_ns: u64,
    pub stopped_monotonic_ns: u64,
    pub max_residual_ns: u64,
    pub effective_rate_hz: f64,
}

/// 5 × 48 frames = exact 5.000 ms USB High-Speed isochronous audio packet multiple at 48 kHz.
const SYNC_AUDIO_PERIOD_FRAMES: u64 = 240;
/// Pre-roll anchor count (~20 ms PCM at 5 ms/period) required before signaling start readiness,
/// guaranteeing continuous rolling PCM and an initialized 4-point OLS bridge before Frame 0.
const SYNC_AUDIO_WARMUP_ANCHORS: usize = 4;
const SYNC_AUDIO_WAIT_TIMEOUT_MS: u32 = 25;
/// ~1.0 s sliding clock window at 5 ms ALSA periods.
const SYNC_CLOCK_WINDOW: usize = 200;
const SYNC_PCM_MAX_SECONDS: u64 = 12;
const SYNC_ROBUST_MIN_POINTS: usize = 8;
/// Run full OLS on every period during initial warmup (80 ms), then decimate to every 10th
/// period (20 Hz) in steady state so Cortex-A55 avoids 200 Hz sort + 2-pass MAD overhead.
const SYNC_REFIT_WARMUP_ANCHORS: u64 = 16;
const SYNC_REFIT_DECIMATION: u64 = 10;
const SYNC_ROBUST_MAD_SCALE: f64 = 3.5 * 1.4826;
const SYNC_ROBUST_MIN_THRESHOLD_NS: f64 = 150_000.0;

struct ClockFitSnapshot {
    points: [(u64, u64); SYNC_CLOCK_WINDOW],
    len: usize,
    sample_rate_hz: u32,
    anchor_seq: u64,
}

struct ClockFitResult {
    ref_raw_ns: u64,
    ref_sample: f64,
    slope_samples_per_ns: f64,
    max_residual_ns: Option<u64>,
    anchor_seq: u64,
}

struct SyncedAudioBridge {
    sample_rate_hz: u32,
    channels: u16,
    warmup_anchors: usize,
    pcm: std::collections::VecDeque<u8>,
    base_sample: u64,
    total_samples: u64,
    clock_points: std::collections::VecDeque<(u64, u64)>,
    observed_anchors: u64,
    last_fit_anchor_seq: u64,
    #[cfg(test)]
    fit_invocations: u64,
    has_anchor: bool,
    ref_raw_ns: u64,
    ref_sample: f64,
    slope_samples_per_ns: f64,
    max_residual_ns: u64,
    error: Option<AudioError>,
    has_error: Arc<AtomicBool>,
    stopped: bool,
}

impl SyncedAudioBridge {
    #[cfg(test)]
    fn new(sample_rate_hz: u32, channels: u16) -> Self {
        Self::with_error_flag(sample_rate_hz, channels, Arc::new(AtomicBool::new(false)))
    }

    fn with_error_flag(sample_rate_hz: u32, channels: u16, has_error: Arc<AtomicBool>) -> Self {
        Self {
            sample_rate_hz,
            channels,
            warmup_anchors: SYNC_AUDIO_WARMUP_ANCHORS,
            pcm: std::collections::VecDeque::with_capacity(
                (u64::from(sample_rate_hz) * u64::from(channels) * BYTES_PER_SAMPLE * 2) as usize,
            ),
            base_sample: 0,
            total_samples: 0,
            clock_points: std::collections::VecDeque::with_capacity(SYNC_CLOCK_WINDOW),
            observed_anchors: 0,
            last_fit_anchor_seq: 0,
            #[cfg(test)]
            fit_invocations: 0,
            has_anchor: false,
            ref_raw_ns: 0,
            ref_sample: 0.0,
            slope_samples_per_ns: f64::from(sample_rate_hz) / 1_000_000_000.0,
            max_residual_ns: 0,
            error: None,
            has_error,
            stopped: false,
        }
    }

    fn set_error(&mut self, error: AudioError) {
        if self.error.is_none() {
            self.error = Some(error);
            self.has_error.store(true, Ordering::Release);
        }
    }

    #[inline]
    fn bytes_per_frame(&self) -> usize {
        usize::from(self.channels) * BYTES_PER_SAMPLE as usize
    }

    fn effective_rate_hz(&self) -> f64 {
        self.slope_samples_per_ns * 1_000_000_000.0
    }

    fn push_pcm_bytes(&mut self, bytes: &[u8], frames: u64) {
        let valid_bytes = bytes.len() & !1;
        self.pcm.extend(&bytes[..valid_bytes]);
        self.total_samples = self.total_samples.saturating_add(frames);
        let max_frames = u64::from(self.sample_rate_hz) * SYNC_PCM_MAX_SECONDS;
        if self.total_samples.saturating_sub(self.base_sample) > max_frames {
            let evict_frames = self.total_samples - self.base_sample - max_frames;
            let bpf = self.bytes_per_frame();
            let evict_bytes = (evict_frames as usize).saturating_mul(bpf);
            let aligned_avail = (self.pcm.len() / bpf) * bpf;
            let to_drain = evict_bytes.min(aligned_avail);
            self.pcm.drain(..to_drain);
            self.base_sample = self
                .base_sample
                .saturating_add(u64::try_from(to_drain / bpf).unwrap_or(0));
        }
    }

    fn fit_ols_subset(
        points: &[(u64, u64)],
        indices: &[usize],
        t0: u64,
        y0: u64,
        nominal: f64,
    ) -> (f64, f64, f64) {
        let m_f = indices.len() as f64;
        let mut sum_x = 0.0_f64;
        let mut sum_y = 0.0_f64;
        for &idx in indices {
            let (ti, yi) = points[idx];
            sum_x += (ti.saturating_sub(t0)) as f64;
            sum_y += (yi.saturating_sub(y0)) as f64;
        }
        let mx = sum_x / m_f;
        let my = sum_y / m_f;
        let mut sxx = 0.0_f64;
        let mut sxy = 0.0_f64;
        for &idx in indices {
            let (ti, yi) = points[idx];
            let dx = (ti.saturating_sub(t0)) as f64 - mx;
            let dy = (yi.saturating_sub(y0)) as f64 - my;
            sxx += dx * dx;
            sxy += dx * dy;
        }
        let slope = if sxx > 0.0 && sxx.is_finite() {
            let est = sxy / sxx;
            if est.is_finite() && (est / nominal - 1.0).abs() <= 0.01 {
                est
            } else {
                nominal
            }
        } else {
            nominal
        };
        (mx, my, slope)
    }

    #[inline]
    fn is_warmed_up(&self) -> bool {
        self.clock_points.len() >= self.warmup_anchors
    }

    fn record_anchor_for_fit(
        &mut self,
        raw_ns: u64,
        hw_sample_pos: u64,
    ) -> Option<ClockFitSnapshot> {
        if raw_ns == 0 || hw_sample_pos == 0 {
            return None;
        }
        if let Some(&(prev_t, prev_s)) = self.clock_points.back() {
            if raw_ns <= prev_t || hw_sample_pos <= prev_s {
                return None;
            }
        }
        if self.clock_points.len() >= SYNC_CLOCK_WINDOW {
            self.clock_points.pop_front();
        }
        self.clock_points.push_back((raw_ns, hw_sample_pos));
        self.observed_anchors = self.observed_anchors.saturating_add(1);
        self.has_anchor = true;

        let n = self.clock_points.len();
        let nominal = f64::from(self.sample_rate_hz) / 1_000_000_000.0;
        if n < 4 {
            self.ref_raw_ns = raw_ns;
            self.ref_sample = hw_sample_pos as f64;
            self.slope_samples_per_ns = nominal;
            return None;
        }

        let should_refit = self.observed_anchors <= SYNC_REFIT_WARMUP_ANCHORS
            || n == self.warmup_anchors
            || (self.observed_anchors - SYNC_REFIT_WARMUP_ANCHORS) % SYNC_REFIT_DECIMATION == 0;
        if !should_refit {
            return None;
        }

        let mut points = [(0_u64, 0_u64); SYNC_CLOCK_WINDOW];
        let (front, back) = self.clock_points.as_slices();
        points[..front.len()].copy_from_slice(front);
        points[front.len()..front.len() + back.len()].copy_from_slice(back);
        Some(ClockFitSnapshot {
            points,
            len: n,
            sample_rate_hz: self.sample_rate_hz,
            anchor_seq: self.observed_anchors,
        })
    }

    fn compute_clock_fit(snap: &ClockFitSnapshot) -> ClockFitResult {
        let n = snap.len;
        let points = &snap.points[..n];
        let nominal = f64::from(snap.sample_rate_hz) / 1_000_000_000.0;
        let (t0, y0) = points[0];
        let mut all_indices = [0_usize; SYNC_CLOCK_WINDOW];
        for (i, slot) in all_indices[..n].iter_mut().enumerate() {
            *slot = i;
        }
        let (mx1, my1, slope1) = Self::fit_ols_subset(points, &all_indices[..n], t0, y0, nominal);

        // During early warmup (n < SYNC_ROBUST_MIN_POINTS), MAD outlier filtering is not yet
        // active; update the linear bridge without latching unfiltered startup jitter spikes into
        // monotonic `max_residual_ns`.
        if n < SYNC_ROBUST_MIN_POINTS {
            return ClockFitResult {
                ref_raw_ns: t0.saturating_add(mx1.round() as u64),
                ref_sample: y0 as f64 + my1,
                slope_samples_per_ns: slope1,
                max_residual_ns: None,
                anchor_seq: snap.anchor_seq,
            };
        }

        let inv_slope1 = 1.0 / slope1;
        let mut ranked = [(0_usize, 0.0_f64); SYNC_CLOCK_WINDOW];
        for (i, slot) in ranked[..n].iter_mut().enumerate() {
            let (ti, yi) = points[i];
            let pred_s = my1 + slope1 * ((ti.saturating_sub(t0)) as f64 - mx1);
            let err_s = ((yi.saturating_sub(y0)) as f64 - pred_s).abs();
            *slot = (i, err_s * inv_slope1);
        }

        // Pass 2: MAD-filtered robust OLS rejecting isolated USB scheduling spikes while
        // keeping at least 60% of window points so sustained clock instability stays visible.
        ranked[..n].sort_unstable_by(|a, b| a.1.total_cmp(&b.1));
        let mad_ns = if n % 2 == 1 {
            ranked[n / 2].1
        } else {
            0.5 * (ranked[n / 2 - 1].1 + ranked[n / 2].1)
        };
        let threshold_ns = (SYNC_ROBUST_MAD_SCALE * mad_ns).max(SYNC_ROBUST_MIN_THRESHOLD_NS);
        let min_inliers = (n * 3).div_ceil(5).max(4);
        let within_threshold = ranked[..n]
            .iter()
            .take_while(|&&(_, res_ns)| res_ns <= threshold_ns)
            .count();
        let inlier_count = within_threshold.max(min_inliers).min(n);

        let mut inlier_indices = [0_usize; SYNC_CLOCK_WINDOW];
        for (slot, &(idx, _)) in inlier_indices[..inlier_count]
            .iter_mut()
            .zip(&ranked[..inlier_count])
        {
            *slot = idx;
        }
        let (mx2, my2, slope2) =
            Self::fit_ols_subset(points, &inlier_indices[..inlier_count], t0, y0, nominal);
        let inv_slope2 = 1.0 / slope2;
        let mut worst_ns = 0_u64;
        for &idx in &inlier_indices[..inlier_count] {
            let (ti, yi) = points[idx];
            let pred_s = my2 + slope2 * ((ti.saturating_sub(t0)) as f64 - mx2);
            let err_s = ((yi.saturating_sub(y0)) as f64 - pred_s).abs();
            let err_ns = (err_s * inv_slope2) as u64;
            worst_ns = worst_ns.max(err_ns);
        }
        ClockFitResult {
            ref_raw_ns: t0.saturating_add(mx2.round() as u64),
            ref_sample: y0 as f64 + my2,
            slope_samples_per_ns: slope2,
            max_residual_ns: Some(worst_ns),
            anchor_seq: snap.anchor_seq,
        }
    }

    fn apply_clock_fit(&mut self, fit: ClockFitResult) {
        if fit.anchor_seq < self.last_fit_anchor_seq {
            return;
        }
        self.last_fit_anchor_seq = fit.anchor_seq;
        #[cfg(test)]
        {
            self.fit_invocations = self.fit_invocations.saturating_add(1);
        }
        if let Some(worst_ns) = fit.max_residual_ns {
            self.max_residual_ns = self.max_residual_ns.max(worst_ns);
        }
        self.ref_raw_ns = fit.ref_raw_ns;
        self.ref_sample = fit.ref_sample;
        self.slope_samples_per_ns = fit.slope_samples_per_ns;
    }

    #[cfg(test)]
    fn observe_anchor(&mut self, raw_ns: u64, hw_sample_pos: u64) {
        if let Some(snap) = self.record_anchor_for_fit(raw_ns, hw_sample_pos) {
            let fit = Self::compute_clock_fit(&snap);
            self.apply_clock_fit(fit);
        }
    }

    fn map_raw_ns_to_signed_sample(&self, raw_ns: u64) -> Option<i64> {
        if !self.has_anchor {
            return None;
        }
        let dt = (i128::from(raw_ns) - i128::from(self.ref_raw_ns)) as f64;
        let pred = self.ref_sample + dt * self.slope_samples_per_ns;
        if !pred.is_finite() {
            return None;
        }
        Some(pred.round().clamp(i64::MIN as f64, i64::MAX as f64) as i64)
    }

    fn map_raw_ns_to_sample(&self, raw_ns: u64) -> Option<u64> {
        let signed = self.map_raw_ns_to_signed_sample(raw_ns)?;
        u64::try_from(signed).ok()
    }

    fn drop_before(&mut self, sample: u64) {
        if sample <= self.base_sample {
            return;
        }
        let target = sample.min(self.total_samples);
        let frames = target - self.base_sample;
        let bpf = self.bytes_per_frame();
        let count_bytes = (frames as usize).saturating_mul(bpf);
        let aligned_avail = (self.pcm.len() / bpf) * bpf;
        let to_drain = count_bytes.min(aligned_avail);
        self.pcm.drain(..to_drain);
        self.base_sample += u64::try_from(to_drain / bpf).unwrap_or(0);
    }

    fn validate_slice_frames(
        sample_rate_hz: u32,
        channels: u16,
        frames_needed: u64,
    ) -> Result<usize, AudioError> {
        if frames_needed == 0 {
            return Ok(0);
        }
        let max_frames = u64::from(sample_rate_hz).saturating_mul(SYNC_PCM_MAX_SECONDS);
        if frames_needed > max_frames {
            return Err(AudioError::new(
                "invalid_argument",
                format!(
                    "PCM slice span ({frames_needed} frames) exceeds maximum {max_frames} frames"
                ),
            ));
        }
        let bpf = usize::from(channels) * BYTES_PER_SAMPLE as usize;
        usize::try_from(frames_needed)
            .ok()
            .and_then(|n| n.checked_mul(bpf))
            .ok_or_else(|| {
                AudioError::new("invalid_argument", "PCM slice byte length overflows usize")
            })
    }

    #[cfg(test)]
    fn validate_slice_span(&self, start_sample: u64, end_sample: u64) -> Result<usize, AudioError> {
        if end_sample <= start_sample {
            return Ok(0);
        }
        Self::validate_slice_frames(
            self.sample_rate_hz,
            self.channels,
            end_sample - start_sample,
        )
    }

    #[cfg(test)]
    fn slice_pcm(
        &self,
        start_sample: u64,
        end_sample: u64,
        allow_tail_pad: bool,
    ) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        match self.slice_pcm_into(start_sample, end_sample, allow_tail_pad, &mut out) {
            Ok(true) => Some(out),
            Ok(false) | Err(_) => None,
        }
    }

    #[cfg(test)]
    fn slice_pcm_into(
        &self,
        start_sample: u64,
        end_sample: u64,
        allow_tail_pad: bool,
        out: &mut Vec<u8>,
    ) -> Result<bool, AudioError> {
        let total_bytes = self.validate_slice_span(start_sample, end_sample)?;
        if total_bytes == 0 {
            out.clear();
            return Ok(true);
        }
        if !allow_tail_pad && self.total_samples < end_sample {
            return Ok(false);
        }
        out.clear();
        out.resize(total_bytes, 0);
        self.copy_pcm_into_prezeroed(i128::from(start_sample), i128::from(end_sample), out);
        Ok(true)
    }

    /// Copies available PCM covering `[start_sample, end_sample)` into an already-zeroed buffer
    /// of exact byte length `(end_sample - start_sample) * bytes_per_frame()`. Samples `< 0`,
    /// `< self.base_sample`, or `>= self.total_samples` remain zero-padded without heap allocation.
    fn copy_pcm_into_prezeroed(&self, start_sample: i128, end_sample: i128, out: &mut [u8]) {
        if end_sample <= start_sample || end_sample <= 0 {
            return;
        }
        let bpf = self.bytes_per_frame();
        let copy_start = start_sample.max(i128::from(self.base_sample));
        let copy_end = end_sample.min(i128::from(self.total_samples));
        if copy_end <= copy_start {
            return;
        }
        let dst_byte_off = match usize::try_from(copy_start - start_sample)
            .ok()
            .and_then(|n| n.checked_mul(bpf))
        {
            Some(off) => off,
            None => return,
        };
        let src_byte_off = usize::try_from(copy_start - i128::from(self.base_sample))
            .ok()
            .and_then(|n| n.checked_mul(bpf))
            .unwrap_or(usize::MAX);
        let requested_bytes = match usize::try_from(copy_end - copy_start)
            .ok()
            .and_then(|n| n.checked_mul(bpf))
        {
            Some(n) => n,
            None => return,
        };
        let avail_bytes = self.pcm.len().saturating_sub(src_byte_off);
        let dst_avail = out.len().saturating_sub(dst_byte_off);
        let n_bytes = requested_bytes.min(avail_bytes).min(dst_avail);
        if n_bytes > 0 {
            let (front, back) = self.pcm.as_slices();
            if src_byte_off < front.len() {
                let first = n_bytes.min(front.len() - src_byte_off);
                out[dst_byte_off..dst_byte_off + first]
                    .copy_from_slice(&front[src_byte_off..src_byte_off + first]);
                let rest = n_bytes - first;
                if rest > 0 {
                    out[dst_byte_off + first..dst_byte_off + n_bytes]
                        .copy_from_slice(&back[..rest]);
                }
            } else {
                let back_off = src_byte_off - front.len();
                out[dst_byte_off..dst_byte_off + n_bytes]
                    .copy_from_slice(&back[back_off..back_off + n_bytes]);
            }
        }
    }
}

struct SyncedWorkerHandle {
    handle: JoinHandle<Result<SyncedAudioSummary, AudioError>>,
    done_rx: Receiver<()>,
    start_timed_out: bool,
}

struct SyncedWorkerSlot {
    starting: bool,
    worker: Option<SyncedWorkerHandle>,
}

struct DoneSignal(mpsc::SyncSender<()>);

impl Drop for DoneSignal {
    fn drop(&mut self) {
        let _ = self.0.try_send(());
    }
}

fn ingest_synced_period(
    state: &Mutex<SyncedAudioBridge>,
    changed: &Condvar,
    pcm_bytes: &[u8],
    frames: u64,
    anchor: (u64, u64),
    ready_sent: &mut bool,
    ready_tx: &mpsc::SyncSender<Result<(), AudioError>>,
) -> Result<(), AudioError> {
    let (fit_job, mut warmed_up) = {
        let mut guard = state
            .lock()
            .map_err(|_| AudioError::new("native_audio_poisoned", "synced audio mutex poisoned"))?;
        guard.push_pcm_bytes(pcm_bytes, frames);
        let fit_job = guard.record_anchor_for_fit(anchor.1, anchor.0);
        let warmed_up = guard.is_warmed_up();
        changed.notify_all();
        (fit_job, warmed_up)
    };
    if let Some(snap) = fit_job {
        // Compute 2-pass MAD OLS outside the shared bridge mutex so `capture-record` never
        // blocks behind sorting or floating-point regression on Cortex-A55.
        let fit = SyncedAudioBridge::compute_clock_fit(&snap);
        let mut guard = state
            .lock()
            .map_err(|_| AudioError::new("native_audio_poisoned", "synced audio mutex poisoned"))?;
        guard.apply_clock_fit(fit);
        warmed_up = guard.is_warmed_up();
        changed.notify_all();
    }
    if !*ready_sent && warmed_up {
        *ready_sent = true;
        let _ = ready_tx.send(Ok(()));
    }
    Ok(())
}

/// Live ALSA capture maintaining a continuous rolling PCM sample ring +
/// `CLOCK_MONOTONIC_RAW` OLS clock bridge for zero-boundary-gap video/audio pairing.
pub struct SyncedAudioCapture {
    config: RecorderConfig,
    stop: Arc<AtomicBool>,
    has_error: Arc<AtomicBool>,
    state: Arc<Mutex<SyncedAudioBridge>>,
    changed: Arc<Condvar>,
    worker: Mutex<SyncedWorkerSlot>,
    summary: Mutex<Option<SyncedAudioSummary>>,
}

impl SyncedAudioCapture {
    pub fn new(device: &str, sample_rate_hz: u32, channels: u16) -> Result<Self, AudioError> {
        if device.is_empty() || sample_rate_hz == 0 || channels == 0 || channels > MAX_CHANNELS {
            return Err(AudioError::new(
                "invalid_argument",
                "synced audio capture parameters are invalid",
            ));
        }
        let has_error = Arc::new(AtomicBool::new(false));
        Ok(Self {
            config: RecorderConfig {
                session_root: PathBuf::new(),
                device: device.to_owned(),
                sample_rate_hz,
                channels,
                segment_seconds: 1.0,
            },
            stop: Arc::new(AtomicBool::new(false)),
            has_error: Arc::clone(&has_error),
            state: Arc::new(Mutex::new(SyncedAudioBridge::with_error_flag(
                sample_rate_hz,
                channels,
                has_error,
            ))),
            changed: Arc::new(Condvar::new()),
            worker: Mutex::new(SyncedWorkerSlot {
                starting: false,
                worker: None,
            }),
            summary: Mutex::new(None),
        })
    }

    /// Computes the number of 5 ms warmup anchors needed to pre-roll at least
    /// `(-camera_audio_offset_ns).max(0) + 20 ms` of PCM before Frame 0 is admitted.
    pub fn warmup_anchors_for_offset(camera_audio_offset_ns: i64, sample_rate_hz: u32) -> usize {
        if camera_audio_offset_ns >= 0 || sample_rate_hz == 0 {
            return SYNC_AUDIO_WARMUP_ANCHORS;
        }
        let neg_ns = u128::from(camera_audio_offset_ns.unsigned_abs());
        let extra_samples =
            (neg_ns.saturating_mul(u128::from(sample_rate_hz))).div_ceil(1_000_000_000);
        let extra_anchors =
            usize::try_from(extra_samples.div_ceil(u128::from(SYNC_AUDIO_PERIOD_FRAMES)))
                .unwrap_or(SYNC_CLOCK_WINDOW);
        SYNC_AUDIO_WARMUP_ANCHORS
            .saturating_add(extra_anchors)
            .min(SYNC_CLOCK_WINDOW)
    }

    /// Extends warmup pre-roll to cover negative `camera_audio_offset_ns` (`(-offset).max(0) + 20 ms`)
    /// so Frame 0 maps directly into live pre-rolled ALSA PCM rather than collapsing to sample 0.
    pub fn with_camera_audio_offset_ns(self, camera_audio_offset_ns: i64) -> Self {
        let anchors =
            Self::warmup_anchors_for_offset(camera_audio_offset_ns, self.config.sample_rate_hz);
        if let Ok(mut guard) = self.state.lock() {
            guard.warmup_anchors = anchors;
        }
        self
    }

    /// Returns `true` when the background ALSA capture worker thread is currently active.
    pub fn is_running(&self) -> bool {
        self.worker
            .lock()
            .ok()
            .is_some_and(|slot| slot.worker.is_some())
    }

    /// If a live ALSA capture worker is running and `camera_audio_offset_ns < 0`, waits until
    /// enough pre-roll PCM has accumulated to cover `(-camera_audio_offset_ns) + 20 ms`.
    /// No-op when `camera_audio_offset_ns >= 0` or when no worker thread is running (e.g. tests).
    pub fn wait_for_offset_preroll_if_running(
        &self,
        camera_audio_offset_ns: i64,
        timeout: Duration,
    ) -> Result<(), AudioError> {
        if camera_audio_offset_ns >= 0 || !self.is_running() {
            return Ok(());
        }
        let required_anchors =
            Self::warmup_anchors_for_offset(camera_audio_offset_ns, self.config.sample_rate_hz);
        let required_samples = (required_anchors as u64).saturating_mul(SYNC_AUDIO_PERIOD_FRAMES);
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| AudioError::new("native_audio_poisoned", "synced audio mutex poisoned"))?;
        loop {
            if let Some(err) = &guard.error {
                return Err(err.clone());
            }
            if guard.stopped
                || (guard.total_samples >= required_samples
                    && guard.clock_points.len() >= required_anchors)
            {
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(());
            }
            let (next, _) = self.changed.wait_timeout(guard, remaining).map_err(|_| {
                AudioError::new("native_audio_poisoned", "synced audio mutex poisoned")
            })?;
            guard = next;
        }
    }

    pub fn start(&self) -> Result<(), AudioError> {
        let config = self.config.clone();
        self.start_with_worker(
            START_TIMEOUT,
            START_TIMEOUT_JOIN_WAIT,
            move |stop, state, changed, ready_tx| {
                // Keep ALSA open/hw-param/config I/O and buffer allocation at SCHED_OTHER so
                // libasound never holds global non-PI locks under SCHED_FIFO.
                let mut pcm = match Pcm::open_with_period(&config, SYNC_AUDIO_PERIOD_FRAMES) {
                    Ok(pcm) => pcm,
                    Err(error) => {
                        if let Ok(mut guard) = state.lock() {
                            guard.set_error(error.clone());
                            guard.stopped = true;
                            changed.notify_all();
                        }
                        let _ = ready_tx.send(Err(error.clone()));
                        return Err(error);
                    }
                };
                let started_ns = sys_clock::monotonic_raw_ns().unwrap_or(0);
                let bytes_per_frame = usize::from(config.channels) * 2;
                let period_frames = pcm.period_frames.max(SYNC_AUDIO_PERIOD_FRAMES);
                let buffer_frames = pcm.buffer_frames;
                let mut period_buf = vec![0_u8; period_frames as usize * bytes_per_frame];
                let mut read_samples = 0_u64;
                let mut ready_sent = false;

                let capture_res = {
                    let _rt_guard = crate::RealtimePriorityGuard::enter(15);
                    (|| {
                        while !stop.load(Ordering::Acquire) {
                            match pcm.readi(&mut period_buf, period_frames)? {
                                ReadOutcome::Frames(frames) if frames > 0 => {
                                    read_samples = read_samples.saturating_add(frames);
                                    let byte_len = frames as usize * bytes_per_frame;
                                    let anchor = pcm.clock_anchor(read_samples)?;
                                    ingest_synced_period(
                                        &state,
                                        &changed,
                                        &period_buf[..byte_len],
                                        frames,
                                        anchor,
                                        &mut ready_sent,
                                        &ready_tx,
                                    )?;
                                }
                                ReadOutcome::Frames(_) | ReadOutcome::Again => {
                                    if stop.load(Ordering::Acquire) {
                                        break;
                                    }
                                    let _ = pcm.wait(SYNC_AUDIO_WAIT_TIMEOUT_MS)?;
                                }
                            }
                        }
                        Ok::<(), AudioError>(())
                    })()
                };

                let stopped_ns = sys_clock::monotonic_raw_ns().unwrap_or(started_ns);
                let close_res = pcm.close();
                let final_res = capture_res.and(close_res);
                let (max_residual_ns, effective_rate_hz) = {
                    let mut guard = state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.stopped = true;
                    if let Err(err) = &final_res {
                        guard.set_error(err.clone());
                    }
                    changed.notify_all();
                    (guard.max_residual_ns, guard.effective_rate_hz())
                };
                if !ready_sent {
                    let err = final_res.as_ref().err().cloned().unwrap_or_else(|| {
                        AudioError::new("audio_empty", "synced audio stopped before ready")
                    });
                    let _ = ready_tx.send(Err(err));
                }
                final_res.map(|()| SyncedAudioSummary {
                    device: config.device,
                    sample_rate_hz: config.sample_rate_hz,
                    channels: config.channels,
                    sample_count: read_samples,
                    period_frames,
                    buffer_frames,
                    started_monotonic_ns: started_ns,
                    stopped_monotonic_ns: stopped_ns,
                    max_residual_ns,
                    effective_rate_hz,
                })
            },
        )
    }

    fn start_with_worker<F>(
        &self,
        start_timeout: Duration,
        join_wait: Duration,
        worker_fn: F,
    ) -> Result<(), AudioError>
    where
        F: FnOnce(
                Arc<AtomicBool>,
                Arc<Mutex<SyncedAudioBridge>>,
                Arc<Condvar>,
                mpsc::SyncSender<Result<(), AudioError>>,
            ) -> Result<SyncedAudioSummary, AudioError>
            + Send
            + 'static,
    {
        {
            let mut slot = self.worker.lock().map_err(|_| {
                AudioError::new("native_audio_poisoned", "synced audio mutex poisoned")
            })?;
            if slot.starting || slot.worker.is_some() {
                return Err(AudioError::new(
                    "invalid_state",
                    "synced audio capture is already running",
                ));
            }
            slot.starting = true;
        }
        self.stop.store(false, Ordering::Release);
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        let stop = Arc::clone(&self.stop);
        let state = Arc::clone(&self.state);
        let changed = Arc::clone(&self.changed);
        let handle = match thread::Builder::new()
            .name("audio-sync-capture".to_owned())
            .spawn(move || {
                let _done = DoneSignal(done_tx);
                worker_fn(stop, state, changed, ready_tx)
            }) {
            Ok(handle) => handle,
            Err(e) => {
                if let Ok(mut slot) = self.worker.lock() {
                    slot.starting = false;
                }
                return Err(AudioError::new(
                    "audio_start_failed",
                    format!("spawn audio thread: {e}"),
                ));
            }
        };

        let finish_bounded_cleanup =
            |handle: JoinHandle<Result<SyncedAudioSummary, AudioError>>, done_rx: Receiver<()>| {
                let finished = handle.is_finished()
                    || matches!(
                        done_rx.recv_timeout(join_wait),
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected)
                    )
                    || handle.is_finished();
                let retained = if finished {
                    let _ = handle.join();
                    None
                } else {
                    Some(SyncedWorkerHandle {
                        handle,
                        done_rx,
                        start_timed_out: true,
                    })
                };
                if let Ok(mut slot) = self.worker.lock() {
                    slot.starting = false;
                    slot.worker = retained;
                }
            };

        match ready_rx.recv_timeout(start_timeout) {
            Ok(Ok(())) => {
                if let Ok(mut slot) = self.worker.lock() {
                    slot.starting = false;
                    slot.worker = Some(SyncedWorkerHandle {
                        handle,
                        done_rx,
                        start_timed_out: false,
                    });
                }
                Ok(())
            }
            Ok(Err(error)) => {
                self.request_stop();
                finish_bounded_cleanup(handle, done_rx);
                Err(error)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.request_stop();
                finish_bounded_cleanup(handle, done_rx);
                Err(AudioError::new(
                    "audio_start_timeout",
                    "timed out waiting for ALSA DMA warmup clock anchors",
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.request_stop();
                finish_bounded_cleanup(handle, done_rx);
                Err(AudioError::new(
                    "audio_start_failed",
                    "synced audio worker exited before ready",
                ))
            }
        }
    }

    pub fn map_raw_ns_to_signed_sample(&self, raw_ns: u64) -> Option<i64> {
        self.state.lock().ok()?.map_raw_ns_to_signed_sample(raw_ns)
    }

    pub fn map_raw_ns_to_sample(&self, raw_ns: u64) -> Option<u64> {
        self.state.lock().ok()?.map_raw_ns_to_sample(raw_ns)
    }

    pub fn wait_and_read_pcm_slice(
        &self,
        start_sample: u64,
        end_sample: u64,
        timeout: Duration,
    ) -> Result<Vec<u8>, AudioError> {
        let mut out = Vec::new();
        self.wait_and_read_pcm_slice_into(start_sample, end_sample, timeout, &mut out)?;
        Ok(out)
    }

    pub fn wait_and_read_pcm_slice_into(
        &self,
        start_sample: u64,
        end_sample: u64,
        timeout: Duration,
        out: &mut Vec<u8>,
    ) -> Result<(), AudioError> {
        self.wait_and_read_pcm_slice_range_into(
            i128::from(start_sample),
            i128::from(end_sample),
            timeout,
            out,
        )
    }

    /// Reads PCM covering signed sample range `[start_sample, end_sample)` into `out`,
    /// zero-padding any leading samples before ALSA sample 0 (for negative camera-audio offsets)
    /// and performing buffer allocation/zeroing outside the non-PI `state` mutex.
    pub fn wait_and_read_pcm_slice_signed_into(
        &self,
        start_sample: i64,
        end_sample: i64,
        timeout: Duration,
        out: &mut Vec<u8>,
    ) -> Result<(), AudioError> {
        self.wait_and_read_pcm_slice_range_into(
            i128::from(start_sample),
            i128::from(end_sample),
            timeout,
            out,
        )
    }

    fn wait_and_read_pcm_slice_range_into(
        &self,
        start_sample: i128,
        end_sample: i128,
        timeout: Duration,
        out: &mut Vec<u8>,
    ) -> Result<(), AudioError> {
        if end_sample <= start_sample {
            out.clear();
            return Ok(());
        }
        let frames_needed = u64::try_from(end_sample - start_sample)
            .map_err(|_| AudioError::new("invalid_argument", "PCM slice span overflows u64"))?;
        // Validate span and allocate/zero `out` BEFORE acquiring the non-PI `state` mutex shared
        // with the SCHED_FIFO audio capture thread.
        let total_bytes = SyncedAudioBridge::validate_slice_frames(
            self.config.sample_rate_hz,
            self.config.channels,
            frames_needed,
        )?;
        out.clear();
        out.resize(total_bytes, 0);
        if end_sample <= 0 {
            return Ok(());
        }
        let required_end = u64::try_from(end_sample).unwrap_or(u64::MAX);
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| AudioError::new("native_audio_poisoned", "synced audio mutex poisoned"))?;
        loop {
            if let Some(err) = &guard.error {
                out.clear();
                return Err(err.clone());
            }
            if guard.stopped || guard.total_samples >= required_end {
                guard.copy_pcm_into_prezeroed(start_sample, end_sample, out);
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let have = guard.total_samples;
                drop(guard);
                out.clear();
                return Err(AudioError::new(
                    "audio_timeout",
                    format!(
                        "timed out waiting for PCM samples [{start_sample}..{end_sample}) (have {have})"
                    ),
                ));
            }
            let (next, _) = self.changed.wait_timeout(guard, remaining).map_err(|_| {
                AudioError::new("native_audio_poisoned", "synced audio mutex poisoned")
            })?;
            guard = next;
        }
    }

    pub fn drop_samples_before(&self, sample: u64) {
        if let Ok(mut guard) = self.state.lock() {
            guard.drop_before(sample);
        }
    }

    pub fn check_health(&self) -> Result<(), AudioError> {
        if !self.has_error.load(Ordering::Acquire) {
            return Ok(());
        }
        let guard = self
            .state
            .lock()
            .map_err(|_| AudioError::new("native_audio_poisoned", "synced audio mutex poisoned"))?;
        if let Some(err) = &guard.error {
            return Err(err.clone());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn test_inject_error(&self, error: AudioError) {
        if let Ok(mut guard) = self.state.lock() {
            guard.set_error(error);
            guard.stopped = true;
            self.changed.notify_all();
        }
    }

    #[cfg(test)]
    pub(crate) fn test_observe_anchor(&self, raw_ns: u64, hw_sample_pos: u64) {
        if let Ok(mut guard) = self.state.lock() {
            guard.observe_anchor(raw_ns, hw_sample_pos);
        }
    }

    pub fn sample_count(&self) -> u64 {
        self.state
            .lock()
            .map(|guard| guard.total_samples)
            .unwrap_or(0)
    }

    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
        self.changed.notify_all();
    }

    pub fn stop(&self) -> Result<SyncedAudioSummary, AudioError> {
        self.request_stop();
        let worker_opt = self
            .worker
            .lock()
            .ok()
            .and_then(|mut slot| slot.worker.take());
        if let Some(worker) = worker_opt {
            let join_wait = if worker.start_timed_out {
                START_TIMEOUT_JOIN_WAIT
            } else {
                Duration::from_secs(2)
            };
            let finished = worker.handle.is_finished()
                || matches!(
                    worker.done_rx.recv_timeout(join_wait),
                    Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected)
                )
                || worker.handle.is_finished();
            if !finished {
                if let Ok(mut slot) = self.worker.lock() {
                    slot.worker = Some(worker);
                }
                return Err(AudioError::new(
                    "audio_stop_timeout",
                    "synced audio worker did not exit in time",
                ));
            }
            let res = worker
                .handle
                .join()
                .map_err(|_| AudioError::new("audio_failed", "synced audio thread panicked"))??;
            if let Ok(mut sum) = self.summary.lock() {
                *sum = Some(res.clone());
            }
            return Ok(res);
        }
        if let Ok(sum) = self.summary.lock() {
            if let Some(res) = sum.clone() {
                return Ok(res);
            }
        }
        let guard = self
            .state
            .lock()
            .map_err(|_| AudioError::new("native_audio_poisoned", "synced audio mutex poisoned"))?;
        if let Some(err) = &guard.error {
            return Err(err.clone());
        }
        Ok(SyncedAudioSummary {
            device: self.config.device.clone(),
            sample_rate_hz: self.config.sample_rate_hz,
            channels: self.config.channels,
            sample_count: guard.total_samples,
            period_frames: SYNC_AUDIO_PERIOD_FRAMES,
            buffer_frames: 0,
            started_monotonic_ns: 0,
            stopped_monotonic_ns: 0,
            max_residual_ns: guard.max_residual_ns,
            effective_rate_hz: guard.effective_rate_hz(),
        })
    }
}

impl Drop for SyncedAudioCapture {
    fn drop(&mut self) {
        self.request_stop();
        if let Ok(mut slot) = self.worker.lock() {
            if let Some(worker) = slot.worker.take() {
                let wait = if worker.start_timed_out {
                    Duration::ZERO
                } else {
                    ABORT_JOIN_TIMEOUT
                };
                let finished = worker.handle.is_finished()
                    || (!wait.is_zero()
                        && matches!(
                            worker.done_rx.recv_timeout(wait),
                            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected)
                        ))
                    || worker.handle.is_finished();
                if finished {
                    let _ = worker.handle.join();
                }
            }
        }
    }
}

#[cfg(test)]
mod synced_bridge_tests {
    use super::*;

    #[test]
    fn synced_audio_bridge_ignores_zero_raw_timestamp_anchor() {
        let mut bridge = SyncedAudioBridge::new(48_000, 2);
        // Zero raw_ns or sample_pos must be ignored instead of poisoning the 64-point OLS window.
        bridge.observe_anchor(0, 512);
        bridge.observe_anchor(1_000_000_000, 0);
        assert!(!bridge.has_anchor);

        let base_ns = 100_000_000_000_u64;
        for step in 1..=6_u64 {
            let t = base_ns + step * 10_000_000;
            let s = step * 480;
            bridge.observe_anchor(t, s);
        }
        let mapped = bridge
            .map_raw_ns_to_sample(base_ns + 70_000_000)
            .expect("valid anchor");
        assert!(
            (mapped as i64 - 3360).abs() <= 4,
            "unexpected mapped sample: {mapped}"
        );
    }

    #[test]
    fn synced_audio_slice_rejects_excessive_span_and_reuses_scratch_capacity() {
        let capture = SyncedAudioCapture::new("hw:0,0", 48_000, 2).unwrap();
        {
            let mut guard = capture.state.lock().unwrap();
            let pcm = vec![0x5a_u8; 4 * 256];
            guard.push_pcm_bytes(&pcm, 256);
            guard.stopped = true;
        }

        // Huge/overflowing sample spans must return invalid_argument instead of panicking or OOMing (CAP-11).
        let err_max = capture
            .wait_and_read_pcm_slice(0, u64::MAX, Duration::from_millis(5))
            .unwrap_err();
        assert_eq!(err_max.code, "invalid_argument");

        let over_cap = 48_000_u64 * SYNC_PCM_MAX_SECONDS + 1;
        let err_over = capture
            .wait_and_read_pcm_slice(10, 10 + over_cap, Duration::from_millis(5))
            .unwrap_err();
        assert_eq!(err_over.code, "invalid_argument");

        // Reusing a scratch buffer avoids reallocating across consecutive slices (CAP-15).
        let mut scratch = Vec::with_capacity(2048);
        let initial_cap = scratch.capacity();
        capture
            .wait_and_read_pcm_slice_into(0, 128, Duration::from_millis(5), &mut scratch)
            .unwrap();
        assert_eq!(scratch.len(), 128 * 4);
        assert!(scratch.iter().all(|&b| b == 0x5a));
        assert_eq!(scratch.capacity(), initial_cap);

        // Tail-padded slice zeroes trailing bytes cleanly without growing capacity.
        capture
            .wait_and_read_pcm_slice_into(200, 300, Duration::from_millis(5), &mut scratch)
            .unwrap();
        assert_eq!(scratch.len(), 100 * 4);
        assert!(scratch[..56 * 4].iter().all(|&b| b == 0x5a));
        assert!(scratch[56 * 4..].iter().all(|&b| b == 0));
        assert_eq!(scratch.capacity(), initial_cap);
    }

    #[test]
    fn synced_audio_check_health_lock_free_fast_path_and_error_visibility() {
        let capture = SyncedAudioCapture::new("hw:0,0", 48_000, 2).unwrap();
        // Holding `capture.state` on the same thread proves `check_health()` takes the
        // lock-free AtomicBool fast path when healthy (locking `state` would deadlock).
        {
            let _guard = capture.state.lock().unwrap();
            assert!(capture.check_health().is_ok());
        }
        capture.test_inject_error(AudioError::new("alsa_read_failed", "device disconnected"));
        let err = capture.check_health().unwrap_err();
        assert_eq!(err.code, "alsa_read_failed");
        assert_eq!(err.message, "device disconnected");
    }

    #[test]
    fn synced_audio_warmup_gates_ready_until_four_valid_anchors_and_preroll_pcm() {
        assert_eq!(SYNC_AUDIO_PERIOD_FRAMES, 240);
        assert_eq!(SYNC_AUDIO_WARMUP_ANCHORS, 4);
        assert_eq!(SYNC_CLOCK_WINDOW, 200);

        // 1. Feed 3 valid anchors + invalid/duplicate anchors -> must NOT signal ready until the 4th!
        let (step_tx, step_rx) = mpsc::channel::<(u64, u64)>();
        let capture = Arc::new(SyncedAudioCapture::new("hw:0,0", 48_000, 2).unwrap());
        let cap_for_starter = Arc::clone(&capture);
        let (started_tx, started_rx) = mpsc::channel();
        let starter = thread::spawn(move || {
            let res = cap_for_starter.start_with_worker(
                Duration::from_secs(2),
                Duration::from_millis(50),
                move |stop, state, changed, ready_tx| {
                    let pcm = vec![0x11_u8; SYNC_AUDIO_PERIOD_FRAMES as usize * 4];
                    let mut ready_sent = false;
                    let mut read_samples = 0_u64;
                    while !stop.load(Ordering::Acquire) {
                        match step_rx.recv_timeout(Duration::from_millis(5)) {
                            Ok((hw_sample, raw_ns)) => {
                                read_samples =
                                    read_samples.saturating_add(SYNC_AUDIO_PERIOD_FRAMES);
                                ingest_synced_period(
                                    &state,
                                    &changed,
                                    &pcm,
                                    SYNC_AUDIO_PERIOD_FRAMES,
                                    (hw_sample, raw_ns),
                                    &mut ready_sent,
                                    &ready_tx,
                                )?;
                            }
                            Err(mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    }
                    if !ready_sent {
                        let _ = ready_tx.send(Err(AudioError::new(
                            "audio_empty",
                            "synced audio stopped before ready",
                        )));
                    }
                    Ok(SyncedAudioSummary {
                        device: "hw:0,0".to_owned(),
                        sample_rate_hz: 48_000,
                        channels: 2,
                        sample_count: read_samples,
                        period_frames: SYNC_AUDIO_PERIOD_FRAMES,
                        buffer_frames: 48_000,
                        started_monotonic_ns: 0,
                        stopped_monotonic_ns: 0,
                        max_residual_ns: 0,
                        effective_rate_hz: 48_000.0,
                    })
                },
            );
            let _ = started_tx.send(res);
        });

        let base_ns = 10_000_000_000_u64;
        // Invalid zero anchor + first 3 valid anchors must keep start() waiting.
        step_tx.send((240, 0)).unwrap();
        step_tx.send((240, base_ns + 5_000_000)).unwrap();
        step_tx.send((240, base_ns + 5_000_000)).unwrap(); // duplicate ignored
        step_tx.send((480, base_ns + 10_000_000)).unwrap();
        step_tx.send((720, base_ns + 15_000_000)).unwrap();
        assert!(
            started_rx.recv_timeout(Duration::from_millis(40)).is_err(),
            "start() must wait for SYNC_AUDIO_WARMUP_ANCHORS=4 valid anchors"
        );

        // 4th valid anchor unlocks start() immediately with 4-point OLS + >=960 pre-roll frames.
        step_tx.send((960, base_ns + 20_000_000)).unwrap();
        started_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .unwrap();
        starter.join().unwrap();

        {
            let guard = capture.state.lock().unwrap();
            assert_eq!(guard.clock_points.len(), SYNC_AUDIO_WARMUP_ANCHORS);
            assert!(guard.total_samples >= SYNC_AUDIO_PERIOD_FRAMES * 4);
        }
        // Frame 0 arriving right after warmup maps cleanly inside pre-rolled PCM without s0=0 clamping!
        let s_frame0 = capture
            .map_raw_ns_to_sample(base_ns + 15_000_000)
            .expect("warmed-up bridge maps Frame 0");
        assert_eq!(s_frame0, 720);
        capture.stop().unwrap();

        // 2. Stopping before 4 warmup anchors fails start() cleanly without hanging.
        let incomplete = SyncedAudioCapture::new("hw:0,0", 48_000, 2).unwrap();
        let err = incomplete
            .start_with_worker(
                Duration::from_millis(200),
                Duration::from_millis(50),
                move |stop, state, changed, ready_tx| {
                    let pcm = vec![0_u8; SYNC_AUDIO_PERIOD_FRAMES as usize * 4];
                    let mut ready_sent = false;
                    for step in 1..=2_u64 {
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                        ingest_synced_period(
                            &state,
                            &changed,
                            &pcm,
                            SYNC_AUDIO_PERIOD_FRAMES,
                            (step * 240, base_ns + step * 5_000_000),
                            &mut ready_sent,
                            &ready_tx,
                        )?;
                    }
                    if !ready_sent {
                        let _ = ready_tx.send(Err(AudioError::new(
                            "audio_empty",
                            "synced audio stopped before ready",
                        )));
                    }
                    Err(AudioError::new(
                        "audio_empty",
                        "synced audio stopped before ready",
                    ))
                },
            )
            .unwrap_err();
        assert_eq!(err.code, "audio_empty");
    }

    #[test]
    fn synced_audio_bridge_mad_robust_ols_rejects_isolated_spikes_and_detects_sustained_jitter() {
        // 1. Isolated +3 ms USB scheduling spikes in a 200-anchor window must neither bias slope/mapping
        //    nor explode max_residual_ns.
        let mut bridge = SyncedAudioBridge::new(48_000, 2);
        let base_ns = 50_000_000_000_u64;
        let true_rate = 48_004.8_f64; // +100 ppm real crystal
        for step in 1..=200_u64 {
            let hw_sample = step * SYNC_AUDIO_PERIOD_FRAMES;
            let ideal_ns = base_ns + ((hw_sample as f64 / true_rate) * 1e9).round() as u64;
            // Inject isolated scheduling spikes at steps 40, 110, 180 (+2.5 ms .. +3.5 ms).
            let raw_ns = match step {
                40 => ideal_ns + 2_500_000,
                110 => ideal_ns + 3_500_000,
                180 => ideal_ns + 3_000_000,
                _ => ideal_ns,
            };
            bridge.observe_anchor(raw_ns, hw_sample);
        }
        assert_eq!(bridge.clock_points.len(), SYNC_CLOCK_WINDOW);
        assert!(
            (bridge.effective_rate_hz() - true_rate).abs() < 1.0,
            "isolated spikes biased rate: {}",
            bridge.effective_rate_hz()
        );
        assert!(
            bridge.max_residual_ns < 50_000,
            "isolated spikes exploded max_residual_ns: {} ns",
            bridge.max_residual_ns
        );
        let probe_sample = 200 * SYNC_AUDIO_PERIOD_FRAMES;
        let probe_ns = base_ns + ((probe_sample as f64 / true_rate) * 1e9).round() as u64;
        let mapped = bridge.map_raw_ns_to_sample(probe_ns).unwrap();
        assert!(
            (mapped as i64 - probe_sample as i64).abs() <= 1,
            "isolated spikes biased mapping: mapped={mapped}, expected={probe_sample}"
        );

        // 2. Genuine sustained instability across the whole window (>=50% points jittered by ±1.5 ms)
        //    MUST still be detected via max_residual_ns because >=60% inliers are retained.
        let mut unstable = SyncedAudioBridge::new(48_000, 2);
        for step in 1..=40_u64 {
            let hw_sample = step * SYNC_AUDIO_PERIOD_FRAMES;
            let ideal_ns = base_ns + (hw_sample * 1_000_000_000) / 48_000;
            let jittered_ns = if step % 2 == 0 {
                ideal_ns + 1_500_000
            } else {
                ideal_ns.saturating_sub(1_500_000)
            };
            unstable.observe_anchor(jittered_ns, hw_sample);
        }
        assert!(
            unstable.max_residual_ns >= 1_000_000,
            "sustained instability must still report large max_residual_ns, got {} ns",
            unstable.max_residual_ns
        );
    }

    #[test]
    fn cap02_negative_camera_audio_offset_preroll_and_signed_slice_mapping() {
        assert_eq!(
            SyncedAudioCapture::warmup_anchors_for_offset(0, 48_000),
            SYNC_AUDIO_WARMUP_ANCHORS
        );
        assert_eq!(
            SyncedAudioCapture::warmup_anchors_for_offset(250_000_000, 48_000),
            SYNC_AUDIO_WARMUP_ANCHORS
        );
        assert_eq!(
            SyncedAudioCapture::warmup_anchors_for_offset(-50_000_000, 48_000),
            14
        );
        assert_eq!(
            SyncedAudioCapture::warmup_anchors_for_offset(-250_000_000, 48_000),
            54
        );

        // 1. Extended pre-roll gates readiness until (-offset).max(0) + 20 ms (54 periods for -250 ms).
        let (step_tx, step_rx) = mpsc::channel::<(u64, u64)>();
        let capture = Arc::new(
            SyncedAudioCapture::new("hw:0,0", 48_000, 2)
                .unwrap()
                .with_camera_audio_offset_ns(-250_000_000),
        );
        let cap_for_starter = Arc::clone(&capture);
        let (started_tx, started_rx) = mpsc::channel();
        let starter = thread::spawn(move || {
            let res = cap_for_starter.start_with_worker(
                Duration::from_secs(2),
                Duration::from_millis(50),
                move |stop, state, changed, ready_tx| {
                    let pcm = vec![0x22_u8; SYNC_AUDIO_PERIOD_FRAMES as usize * 4];
                    let mut ready_sent = false;
                    let mut read_samples = 0_u64;
                    while !stop.load(Ordering::Acquire) {
                        match step_rx.recv_timeout(Duration::from_millis(5)) {
                            Ok((hw_sample, raw_ns)) => {
                                read_samples =
                                    read_samples.saturating_add(SYNC_AUDIO_PERIOD_FRAMES);
                                ingest_synced_period(
                                    &state,
                                    &changed,
                                    &pcm,
                                    SYNC_AUDIO_PERIOD_FRAMES,
                                    (hw_sample, raw_ns),
                                    &mut ready_sent,
                                    &ready_tx,
                                )?;
                            }
                            Err(mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    }
                    Ok(SyncedAudioSummary {
                        device: "hw:0,0".to_owned(),
                        sample_rate_hz: 48_000,
                        channels: 2,
                        sample_count: read_samples,
                        period_frames: SYNC_AUDIO_PERIOD_FRAMES,
                        buffer_frames: 48_000,
                        started_monotonic_ns: 0,
                        stopped_monotonic_ns: 0,
                        max_residual_ns: 0,
                        effective_rate_hz: 48_000.0,
                    })
                },
            );
            let _ = started_tx.send(res);
        });

        let base_ns = 10_000_000_000_u64;
        for step in 1..=53_u64 {
            step_tx
                .send((step * SYNC_AUDIO_PERIOD_FRAMES, base_ns + step * 5_000_000))
                .unwrap();
        }
        assert!(
            started_rx.recv_timeout(Duration::from_millis(40)).is_err(),
            "start() must wait for all 54 warmup anchors covering -250 ms + 20 ms pre-roll"
        );
        step_tx
            .send((54 * SYNC_AUDIO_PERIOD_FRAMES, base_ns + 54 * 5_000_000))
            .unwrap();
        started_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .unwrap();
        starter.join().unwrap();

        // Frame 0 arriving right after 270 ms pre-roll with -250 ms offset maps to +960 (real PCM).
        let shifted_frame0 = (base_ns + 270_000_000) - 250_000_000;
        assert_eq!(capture.map_raw_ns_to_sample(shifted_frame0), Some(960));
        capture.stop().unwrap();

        // 2. Signed mapping & leading zero-PCM slice padding when shifted timestamps precede sample 0.
        let short_cap = SyncedAudioCapture::new("hw:0,0", 48_000, 2).unwrap();
        {
            let mut guard = short_cap.state.lock().unwrap();
            let mut pcm = Vec::with_capacity(960 * 4);
            for s in 0..960_u64 {
                let v = (s as i16).wrapping_add(1);
                pcm.extend_from_slice(&v.to_le_bytes());
                pcm.extend_from_slice(&(-v).to_le_bytes());
            }
            guard.push_pcm_bytes(&pcm, 960);
            for step in 1..=4_u64 {
                guard.observe_anchor(base_ns + step * 5_000_000, step * 240);
            }
        }
        // Timestamp 230 ms before ALSA sample 0: unsigned map returns None (never clamps to Some(0)),
        // while signed map preserves exact -11_040 sample index.
        let pre_start_ns = base_ns - 230_000_000;
        assert_eq!(short_cap.map_raw_ns_to_sample(pre_start_ns), None);
        assert_eq!(
            short_cap.map_raw_ns_to_signed_sample(pre_start_ns),
            Some(-11_040)
        );

        let mut out = Vec::with_capacity(65_536 * 4);
        let initial_cap = out.capacity();
        // Fully pre-start slice [-3200, -1600): all zero PCM without waiting on ALSA.
        short_cap
            .wait_and_read_pcm_slice_signed_into(
                -3_200,
                -1_600,
                Duration::from_millis(10),
                &mut out,
            )
            .unwrap();
        assert_eq!(out.len(), 1_600 * 4);
        assert!(out.iter().all(|&b| b == 0));
        assert_eq!(out.capacity(), initial_cap);

        // Straddling slice [-1440, +160): 1440 leading zero frames + 160 real ALSA frames [0..160).
        short_cap
            .wait_and_read_pcm_slice_signed_into(-1_440, 160, Duration::from_millis(10), &mut out)
            .unwrap();
        assert_eq!(out.len(), 1_600 * 4);
        assert!(out[..1_440 * 4].iter().all(|&b| b == 0));
        let first_real = i16::from_le_bytes([out[1_440 * 4], out[1_440 * 4 + 1]]);
        assert_eq!(first_real, 1);
        let last_real = i16::from_le_bytes([out[1_599 * 4], out[1_599 * 4 + 1]]);
        assert_eq!(last_real, 160);
        assert_eq!(out.capacity(), initial_cap);
    }

    #[test]
    fn cap06_decimated_refit_and_startup_spike_does_not_poison_max_residual() {
        let mut bridge = SyncedAudioBridge::new(48_000, 2);
        let base_ns = 80_000_000_000_u64;
        let true_rate = 48_004.8_f64;

        // Inject a +4 ms USB scheduling spike during early warmup (step 5, n < SYNC_ROBUST_MIN_POINTS = 8).
        for step in 1..=7_u64 {
            let hw_sample = step * SYNC_AUDIO_PERIOD_FRAMES;
            let ideal_ns = base_ns + ((hw_sample as f64 / true_rate) * 1e9).round() as u64;
            let raw_ns = if step == 5 {
                ideal_ns + 4_000_000
            } else {
                ideal_ns
            };
            bridge.observe_anchor(raw_ns, hw_sample);
        }
        assert_eq!(
            bridge.max_residual_ns, 0,
            "unfiltered warmup spikes (n < SYNC_ROBUST_MIN_POINTS) must not latch into max_residual_ns"
        );

        // Continue to 200 anchors: MAD filtering activates at n=8, rejects the step-5 spike,
        // and steady-state refits are decimated to every 10th period after warmup (16 anchors).
        for step in 8..=200_u64 {
            let hw_sample = step * SYNC_AUDIO_PERIOD_FRAMES;
            let ideal_ns = base_ns + ((hw_sample as f64 / true_rate) * 1e9).round() as u64;
            bridge.observe_anchor(ideal_ns, hw_sample);
        }
        assert!(
            bridge.max_residual_ns < 50_000,
            "startup spike should be filtered once MAD activates, got {} ns",
            bridge.max_residual_ns
        );
        assert!(
            (bridge.effective_rate_hz() - true_rate).abs() < 1.0,
            "decimated MAD refit must still track crystal rate accurately: {}",
            bridge.effective_rate_hz()
        );
        // 13 fits during warmup (n = 4..=16) + 18 decimated fits (26, 36, ..., 196) = 31 fits vs 197 undecimated.
        assert!(
            bridge.fit_invocations <= 40,
            "expected decimated refits (<= 40) across 200 periods, got {}",
            bridge.fit_invocations
        );
    }
}
