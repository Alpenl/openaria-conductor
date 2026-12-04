use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub const MULTIPART_BOUNDARY: &str = "miro-ego-preview";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewError {
    pub code: &'static str,
    pub message: String,
}

impl PreviewError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Zero-copy shared JPEG frame handle. Cloning clones only the `Arc` pointer.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub sequence: u64,
    pub jpeg: Arc<[u8]>,
}

struct Frame {
    sequence: u64,
    jpeg: Arc<[u8]>,
}

struct State {
    sequence: u64,
    latest: Option<Frame>,
}

/// Callback invoked with each newly published JPEG frame after the internal buffer lock is released.
pub type PreviewPublishCallback = Arc<dyn Fn(&Arc<[u8]>) + Send + Sync>;

/// Optional predicate indicating whether an installed `on_publish` consumer currently needs updates.
pub type PreviewDemandPredicate = Arc<dyn Fn() -> bool + Send + Sync>;

/// Lock-minimal latest-frame broadcaster supporting zero-copy fan-out to many subscribers.
pub struct LatestBuffer {
    stream_fps: u32,
    state: Mutex<State>,
    changed: Condvar,
    on_publish: Mutex<Option<PreviewPublishCallback>>,
    has_on_publish: AtomicBool,
    demand_predicate: Mutex<Option<PreviewDemandPredicate>>,
    has_demand_predicate: AtomicBool,
    demand_predicate_gen: AtomicU64,
    active_subscribers: AtomicUsize,
    active_waiters: AtomicUsize,
}

/// Independent subscriber cursor that always yields the newest unread frame without copying bytes.
pub struct PreviewSubscriber {
    buffer: Arc<LatestBuffer>,
    last_sequence: u64,
}

impl Drop for PreviewSubscriber {
    fn drop(&mut self) {
        self.buffer
            .active_subscribers
            .fetch_sub(1, Ordering::AcqRel);
    }
}

struct WaiterGuard<'a>(&'a AtomicUsize);

impl<'a> WaiterGuard<'a> {
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl PreviewSubscriber {
    pub fn last_sequence(&self) -> u64 {
        self.last_sequence
    }

    /// Wait up to `timeout` for a frame newer than `last_sequence`, returning a zero-copy
    /// [`Snapshot`] (`Arc<[u8]>`). Returns `Ok(None)` on timeout or stop signal.
    pub fn recv_latest(
        &mut self,
        stop: &AtomicBool,
        timeout: Duration,
    ) -> Result<Option<Snapshot>, PreviewError> {
        self.buffer.wait_after(self.last_sequence, stop, timeout)?;
        if stop.load(Ordering::Acquire) {
            return Ok(None);
        }
        match self.buffer.snapshot() {
            Ok(snapshot) if snapshot.sequence > self.last_sequence => {
                self.last_sequence = snapshot.sequence;
                Ok(Some(snapshot))
            }
            Ok(_) => Ok(None),
            Err(err) if err.code == "preview_unavailable" => Ok(None),
            Err(err) => Err(err),
        }
    }
}

impl LatestBuffer {
    pub fn new(stream_fps: u32) -> Result<Self, PreviewError> {
        if stream_fps < 1 {
            return Err(PreviewError::new(
                "invalid_argument",
                "stream_fps must be at least 1",
            ));
        }
        Ok(Self {
            stream_fps,
            state: Mutex::new(State {
                sequence: 0,
                latest: None,
            }),
            changed: Condvar::new(),
            on_publish: Mutex::new(None),
            has_on_publish: AtomicBool::new(false),
            demand_predicate: Mutex::new(None),
            has_demand_predicate: AtomicBool::new(false),
            demand_predicate_gen: AtomicU64::new(0),
            active_subscribers: AtomicUsize::new(0),
            active_waiters: AtomicUsize::new(0),
        })
    }

    /// Install or clear a direct publish hook invoked on every frame after releasing the buffer lock.
    pub fn set_on_publish(&self, callback: Option<PreviewPublishCallback>) {
        if let Ok(mut guard) = self.on_publish.lock() {
            let has_hook = callback.is_some();
            *guard = callback;
            self.has_on_publish.store(has_hook, Ordering::Release);
        }
    }

    /// Install an optional lock-minimal demand predicate for `on_publish` hooks so producers can
    /// gate high-rate publishing when the downstream hook has zero active viewers.
    pub fn set_demand_predicate(&self, predicate: Option<PreviewDemandPredicate>) {
        if let Ok(mut guard) = self.demand_predicate.lock() {
            let has_pred = predicate.is_some();
            *guard = predicate;
            self.has_demand_predicate.store(has_pred, Ordering::Release);
            self.demand_predicate_gen.fetch_add(1, Ordering::AcqRel);
        }
    }

    pub fn active_subscribers(&self) -> usize {
        self.active_subscribers.load(Ordering::Acquire)
    }

    pub fn has_on_publish(&self) -> bool {
        self.has_on_publish.load(Ordering::Acquire)
    }

    /// Lock-free fast path indicating whether any subscriber, waiter, or active publish hook
    /// currently requires live preview updates.
    pub fn has_active_consumers(&self) -> bool {
        if self.active_subscribers.load(Ordering::Acquire) > 0
            || self.active_waiters.load(Ordering::Acquire) > 0
        {
            return true;
        }
        if !self.has_on_publish.load(Ordering::Acquire) {
            return false;
        }
        if !self.has_demand_predicate.load(Ordering::Acquire) {
            return true;
        }
        self.demand_predicate
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
            .is_none_or(|pred| pred())
    }

    /// Lock-free hot-path consumer check for RT threads (`native-camera`): refreshes the cached
    /// demand predicate only when `set_demand_predicate` bumps `demand_predicate_gen`.
    pub(crate) fn has_active_consumers_with_cache(
        &self,
        cached_gen: &mut u64,
        cached_pred: &mut Option<PreviewDemandPredicate>,
    ) -> bool {
        if self.active_subscribers.load(Ordering::Acquire) > 0
            || self.active_waiters.load(Ordering::Acquire) > 0
        {
            return true;
        }
        if !self.has_on_publish.load(Ordering::Acquire) {
            return false;
        }
        if !self.has_demand_predicate.load(Ordering::Acquire) {
            return true;
        }
        let pred_gen = self.demand_predicate_gen.load(Ordering::Acquire);
        if pred_gen != *cached_gen {
            *cached_pred = self
                .demand_predicate
                .lock()
                .ok()
                .and_then(|guard| guard.clone());
            *cached_gen = pred_gen;
        }
        cached_pred.as_ref().is_none_or(|pred| pred())
    }

    pub fn stream_fps(&self) -> u32 {
        self.stream_fps
    }

    /// Create a zero-copy latest-frame fan-out subscriber backed by this buffer.
    pub fn subscribe(self: &Arc<Self>) -> PreviewSubscriber {
        self.active_subscribers.fetch_add(1, Ordering::AcqRel);
        PreviewSubscriber {
            buffer: Arc::clone(self),
            last_sequence: 0,
        }
    }

    pub fn publish(&self, jpeg: &[u8]) -> Result<u64, PreviewError> {
        self.publish_shared(Arc::from(jpeg))
    }

    /// Publish an owned `Vec<u8>` without copying its bytes (converts into `Arc<[u8]>`).
    pub fn publish_owned(&self, jpeg: Vec<u8>) -> Result<u64, PreviewError> {
        self.publish_shared(Arc::from(jpeg))
    }

    /// Publish an `Arc<Vec<u8>>` by cloning bytes only if needed or sharing via `Arc<[u8]>`.
    pub fn publish_vec(&self, jpeg: Arc<Vec<u8>>) -> Result<u64, PreviewError> {
        match Arc::try_unwrap(jpeg) {
            Ok(owned) => self.publish_owned(owned),
            Err(shared) => self.publish(shared.as_slice()),
        }
    }

    pub fn publish_shared(&self, jpeg: Arc<[u8]>) -> Result<u64, PreviewError> {
        if jpeg.is_empty() {
            return Err(PreviewError::new(
                "invalid_argument",
                "preview JPEG must be non-empty bytes",
            ));
        }
        let sequence = {
            let mut state = self.state.lock().map_err(|_| {
                PreviewError::new(
                    "preview_buffer_poisoned",
                    "preview buffer mutex is poisoned",
                )
            })?;
            let sequence = state.sequence.checked_add(1).ok_or_else(|| {
                PreviewError::new("sequence_overflow", "preview sequence number overflowed")
            })?;
            state.sequence = sequence;
            state.latest = Some(Frame {
                sequence,
                jpeg: Arc::clone(&jpeg),
            });
            if self.active_subscribers.load(Ordering::Acquire) > 0
                || self.active_waiters.load(Ordering::Acquire) > 0
            {
                self.changed.notify_all();
            }
            sequence
        };
        if self.has_on_publish.load(Ordering::Acquire) {
            let hook = self.on_publish.lock().ok().and_then(|guard| guard.clone());
            if let Some(callback) = hook {
                callback(&jpeg);
            }
        }
        Ok(sequence)
    }

    pub fn clear(&self) -> Result<(), PreviewError> {
        let mut state = self.state.lock().map_err(|_| {
            PreviewError::new(
                "preview_buffer_poisoned",
                "preview buffer mutex is poisoned",
            )
        })?;
        state.latest = None;
        self.changed.notify_all();
        Ok(())
    }

    pub fn snapshot(&self) -> Result<Snapshot, PreviewError> {
        let state = self.state.lock().map_err(|_| {
            PreviewError::new(
                "preview_buffer_poisoned",
                "preview buffer mutex is poisoned",
            )
        })?;
        let frame = state.latest.as_ref().ok_or_else(|| {
            PreviewError::new(
                "preview_unavailable",
                "no preview frame is currently available",
            )
        })?;
        Ok(Snapshot {
            sequence: frame.sequence,
            jpeg: Arc::clone(&frame.jpeg),
        })
    }

    pub fn wait_after(
        &self,
        last_sequence: u64,
        stop: &AtomicBool,
        timeout: Duration,
    ) -> Result<(), PreviewError> {
        let _waiter = WaiterGuard::enter(&self.active_waiters);
        let state = self.state.lock().map_err(|_| {
            PreviewError::new(
                "preview_buffer_poisoned",
                "preview buffer mutex is poisoned",
            )
        })?;
        let _unused = self
            .changed
            .wait_timeout_while(state, timeout, |state| {
                !stop.load(Ordering::Acquire)
                    && state
                        .latest
                        .as_ref()
                        .is_none_or(|frame| frame.sequence <= last_sequence)
            })
            .map_err(|_| {
                PreviewError::new(
                    "preview_buffer_poisoned",
                    "preview buffer mutex is poisoned",
                )
            })?;
        Ok(())
    }

    pub fn wait_until_stop(
        &self,
        stop: &AtomicBool,
        timeout: Duration,
    ) -> Result<(), PreviewError> {
        let _waiter = WaiterGuard::enter(&self.active_waiters);
        let state = self.state.lock().map_err(|_| {
            PreviewError::new(
                "preview_buffer_poisoned",
                "preview buffer mutex is poisoned",
            )
        })?;
        let _unused = self
            .changed
            .wait_timeout_while(state, timeout, |_| !stop.load(Ordering::Acquire))
            .map_err(|_| {
                PreviewError::new(
                    "preview_buffer_poisoned",
                    "preview buffer mutex is poisoned",
                )
            })?;
        Ok(())
    }

    pub fn wake_streams(&self) {
        let _guard = self.state.lock();
        self.changed.notify_all();
    }
}

/// Format only the MJPEG multipart part header so callers can scatter-gather
/// `[header, &snapshot.jpeg, b"\r\n"]` without copying the JPEG payload.
pub fn multipart_part_header(jpeg_len: usize) -> String {
    format!(
        "--{MULTIPART_BOUNDARY}\r\nContent-Type: image/jpeg\r\nContent-Length: {jpeg_len}\r\n\r\n"
    )
}

pub fn multipart_part(jpeg: &[u8]) -> Vec<u8> {
    let header = multipart_part_header(jpeg.len());
    let trailer = b"\r\n";
    let mut payload = Vec::with_capacity(header.len() + jpeg.len() + trailer.len());
    payload.extend_from_slice(header.as_bytes());
    payload.extend_from_slice(jpeg);
    payload.extend_from_slice(trailer);
    payload
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;

    #[test]
    fn shared_snapshots_retain_payload_until_the_last_owner_releases_it() {
        let buffer = LatestBuffer::new(25).unwrap();
        let first: Arc<[u8]> = Arc::from(&b"first JPEG"[..]);
        let first_lifetime = Arc::downgrade(&first);
        assert_eq!(buffer.publish_shared(Arc::clone(&first)).unwrap(), 1);
        let old = buffer.snapshot().unwrap();
        assert!(Arc::ptr_eq(&first, &old.jpeg));
        drop(first);

        let second: Arc<[u8]> = Arc::from(&b"second JPEG"[..]);
        let second_lifetime = Arc::downgrade(&second);
        assert_eq!(buffer.publish_shared(second).unwrap(), 2);
        assert_eq!(old.jpeg.as_ref(), b"first JPEG");
        assert_eq!(buffer.snapshot().unwrap().jpeg.as_ref(), b"second JPEG");
        assert!(first_lifetime.upgrade().is_some());
        drop(old);
        assert!(first_lifetime.upgrade().is_none());

        buffer.clear().unwrap();
        assert!(second_lifetime.upgrade().is_none());
        assert!(buffer.snapshot().is_err());
    }

    #[test]
    fn multi_subscriber_fanout_shares_same_arc_and_skips_stale_frames() {
        let buffer = Arc::new(LatestBuffer::new(30).unwrap());
        let stop = AtomicBool::new(false);
        let mut sub_a = buffer.subscribe();
        let mut sub_b = buffer.subscribe();

        let frame1: Arc<[u8]> = Arc::from(vec![0xaa_u8; 1024]);
        let frame2: Arc<[u8]> = Arc::from(vec![0xbb_u8; 2048]);
        assert_eq!(buffer.publish_shared(Arc::clone(&frame1)).unwrap(), 1);
        assert_eq!(buffer.publish_shared(Arc::clone(&frame2)).unwrap(), 2);

        // Both subscribers skip stale frame 1 and receive frame 2 with zero copy
        let snap_a = sub_a
            .recv_latest(&stop, Duration::from_millis(50))
            .unwrap()
            .unwrap();
        let snap_b = sub_b
            .recv_latest(&stop, Duration::from_millis(50))
            .unwrap()
            .unwrap();
        assert_eq!(snap_a.sequence, 2);
        assert_eq!(snap_b.sequence, 2);
        assert!(Arc::ptr_eq(&frame2, &snap_a.jpeg));
        assert!(Arc::ptr_eq(&frame2, &snap_b.jpeg));

        // multipart header uses miro-ego-preview boundary
        let header = multipart_part_header(snap_a.jpeg.len());
        assert!(header.starts_with("--miro-ego-preview\r\n"));
        assert!(header.contains("Content-Length: 2048\r\n"));
    }

    #[test]
    fn borrowed_publication_copies_input_and_empty_payloads_do_not_advance_sequence() {
        let buffer = LatestBuffer::new(25).unwrap();
        let mut borrowed = b"borrowed JPEG".to_vec();
        assert_eq!(buffer.publish(&borrowed).unwrap(), 1);
        borrowed.fill(0);
        assert_eq!(buffer.snapshot().unwrap().jpeg.as_ref(), b"borrowed JPEG");
        assert_eq!(buffer.publish(&[]).unwrap_err().code, "invalid_argument");
        assert_eq!(
            buffer.publish_shared(Arc::from([])).unwrap_err().code,
            "invalid_argument"
        );
        assert_eq!(buffer.snapshot().unwrap().sequence, 1);
    }

    #[test]
    fn concurrent_snapshots_never_mix_payloads_or_regress_sequence() {
        let buffer = Arc::new(LatestBuffer::new(25).unwrap());
        buffer.publish_shared(Arc::from(vec![1_u8; 4096])).unwrap();
        let ready = Arc::new(Barrier::new(3));
        let done = Arc::new(AtomicBool::new(false));
        let readers: Vec<_> = (0..2)
            .map(|_| {
                let buffer = Arc::clone(&buffer);
                let ready = Arc::clone(&ready);
                let done = Arc::clone(&done);
                thread::spawn(move || {
                    let first = buffer.snapshot().unwrap();
                    ready.wait();
                    let mut last_sequence = 0;
                    loop {
                        let snapshot = buffer.snapshot().unwrap();
                        assert!(snapshot.sequence >= last_sequence);
                        assert!(
                            snapshot
                                .jpeg
                                .iter()
                                .all(|&byte| byte == snapshot.sequence as u8)
                        );
                        last_sequence = snapshot.sequence;
                        if done.load(Ordering::Acquire) {
                            break;
                        }
                        thread::yield_now();
                    }
                    assert!(first.jpeg.iter().all(|&byte| byte == 1));
                })
            })
            .collect();
        ready.wait();
        for sequence in 2..=1000 {
            let payload: Arc<[u8]> = Arc::from(vec![sequence as u8; 4096]);
            assert_eq!(buffer.publish_shared(payload).unwrap(), sequence);
            thread::yield_now();
        }
        done.store(true, Ordering::Release);
        for reader in readers {
            reader.join().unwrap();
        }
        assert_eq!(buffer.snapshot().unwrap().sequence, 1000);
    }

    #[test]
    fn on_publish_callback_receives_zero_copy_arc_without_holding_buffer_lock() {
        let buffer = Arc::new(LatestBuffer::new(30).unwrap());
        let seen = Arc::new(Mutex::new(Vec::<(usize, usize)>::new()));
        let seen_cb = Arc::clone(&seen);
        let buf_cb = Arc::clone(&buffer);
        buffer.set_on_publish(Some(Arc::new(move |jpeg: &Arc<[u8]>| {
            // Re-entering `snapshot()` inside the callback must not deadlock.
            let snap = buf_cb.snapshot().unwrap();
            seen_cb
                .lock()
                .unwrap()
                .push((jpeg.as_ptr() as usize, snap.jpeg.as_ptr() as usize));
        })));

        let frame: Arc<[u8]> = Arc::from(vec![0xff, 0xd8, 0xaa, 0xff, 0xd9]);
        let ptr = frame.as_ptr() as usize;
        buffer.publish_shared(frame).unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![(ptr, ptr)]);

        buffer.set_on_publish(None);
        buffer.publish_shared(Arc::from(vec![1, 2, 3])).unwrap();
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn subscriber_and_hook_tracking_reflects_active_consumers_lock_free() {
        let buffer = Arc::new(LatestBuffer::new(30).unwrap());
        assert_eq!(buffer.active_subscribers(), 0);
        assert!(!buffer.has_on_publish());
        assert!(!buffer.has_active_consumers());

        {
            let _sub_a = buffer.subscribe();
            let _sub_b = buffer.subscribe();
            assert_eq!(buffer.active_subscribers(), 2);
            assert!(buffer.has_active_consumers());
        }
        assert_eq!(buffer.active_subscribers(), 0);
        assert!(!buffer.has_active_consumers());

        let hook_demand = Arc::new(AtomicBool::new(false));
        let hook_demand_clone = Arc::clone(&hook_demand);
        buffer.set_on_publish(Some(Arc::new(|_| {})));
        assert!(buffer.has_on_publish());
        assert!(buffer.has_active_consumers());

        buffer.set_demand_predicate(Some(Arc::new(move || {
            hook_demand_clone.load(Ordering::Acquire)
        })));
        assert!(!buffer.has_active_consumers());
        hook_demand.store(true, Ordering::Release);
        assert!(buffer.has_active_consumers());
        buffer.set_on_publish(None);
        assert!(!buffer.has_active_consumers());
    }

    #[test]
    fn cap04_cached_demand_predicate_tracks_updates_without_per_frame_lock() {
        let buffer = Arc::new(LatestBuffer::new(30).unwrap());
        let active = Arc::new(AtomicBool::new(false));
        let active_cb = Arc::clone(&active);
        buffer.set_on_publish(Some(Arc::new(|_| {})));
        buffer.set_demand_predicate(Some(Arc::new(move || active_cb.load(Ordering::Acquire))));

        let mut cached_gen = u64::MAX;
        let mut cached_pred = None;
        assert!(!buffer.has_active_consumers_with_cache(&mut cached_gen, &mut cached_pred));
        assert_eq!(cached_gen, 1);

        // Flip atomic demand without changing predicate: cached path sees new state immediately
        // without changing generation or re-locking demand_predicate.
        active.store(true, Ordering::Release);
        assert!(buffer.has_active_consumers_with_cache(&mut cached_gen, &mut cached_pred));
        assert_eq!(cached_gen, 1);

        // Replacing predicate bumps generation and refreshes cache cleanly.
        buffer.set_demand_predicate(Some(Arc::new(|| false)));
        assert!(!buffer.has_active_consumers_with_cache(&mut cached_gen, &mut cached_pred));
        assert_eq!(cached_gen, 2);
    }
}
