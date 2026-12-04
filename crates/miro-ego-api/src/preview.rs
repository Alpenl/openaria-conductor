//! Zero-copy MJPEG (`GET /api/v1/preview`) and H.264 fMP4 / Annex-B (`GET /api/v1/preview/h264`)
//! preview fanout hubs using `tokio::sync::watch` and `tokio::sync::broadcast` of refcounted `Bytes`.

use crate::error::{ApiError, ApiResult};
use crate::middleware::{DEFAULT_PREVIEW_FRAME_INACTIVITY_TIMEOUT, TaskGuard};
use bytes::{BufMut, Bytes, BytesMut};
use futures_util::Stream;
use std::fmt::Write as _;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, broadcast, watch};

pub const MJPEG_BOUNDARY: &str = "miro-ego-preview";
pub const MJPEG_CONTENT_TYPE: &str = "multipart/x-mixed-replace; boundary=miro-ego-preview";

/// One immutable latest-only JPEG preview frame shared zero-copy across all connected viewers.
#[derive(Debug, Clone)]
pub struct PreviewFrame {
    pub sequence: u64,
    pub jpeg: Bytes,
    /// Optional pre-built continuation boundary header
    /// `"\r\n--miro-ego-preview\r\nContent-Type: image/jpeg\r\nContent-Length: <len>\r\n\r\n"`.
    /// Populated eagerly only when `active_viewers > 0` (`API-10`) and formatted lazily otherwise.
    part_header: Option<Bytes>,
}

impl PreviewFrame {
    fn first_part_header(&self) -> Bytes {
        match &self.part_header {
            Some(header) => header.slice(2..),
            None => encode_mjpeg_part_header(self.jpeg.len()),
        }
    }

    fn continuation_part_header(&self) -> Bytes {
        match &self.part_header {
            Some(header) => header.clone(),
            None => encode_mjpeg_continuation_header(self.jpeg.len()),
        }
    }

    #[cfg(test)]
    pub(crate) fn has_preformatted_header(&self) -> bool {
        self.part_header.is_some()
    }
}

const PREVIEW_DEMAND_HOLD: Duration = Duration::from_secs(5);

/// Latest-only MJPEG fanout hub backed by `tokio::sync::watch`.
///
/// Publishing never blocks or backpressures capture: slow viewers automatically skip
/// intermediate frames and always receive the newest available `Arc<Bytes>` frame.
pub struct MjpegPreviewHub {
    max_fps: u32,
    seq: AtomicU64,
    epoch: Instant,
    active_viewers: AtomicUsize,
    last_demand_ms: AtomicU64,
    tx: watch::Sender<Option<PreviewFrame>>,
}

struct MjpegViewerGuard {
    hub: Arc<MjpegPreviewHub>,
}

impl MjpegViewerGuard {
    fn new(hub: Arc<MjpegPreviewHub>) -> Self {
        hub.active_viewers.fetch_add(1, Ordering::AcqRel);
        Self { hub }
    }
}

impl Drop for MjpegViewerGuard {
    fn drop(&mut self) {
        self.hub.active_viewers.fetch_sub(1, Ordering::AcqRel);
    }
}

impl MjpegPreviewHub {
    pub fn new(max_fps: u32) -> Self {
        let (tx, _) = watch::channel(None);
        Self {
            max_fps: max_fps.max(1),
            seq: AtomicU64::new(0),
            epoch: Instant::now(),
            active_viewers: AtomicUsize::new(0),
            last_demand_ms: AtomicU64::new(0),
            tx,
        }
    }

    pub fn max_fps(&self) -> u32 {
        self.max_fps
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis())
            .unwrap_or(u64::MAX - 1)
            .saturating_add(1)
    }

    /// Record recent preview demand (e.g., snapshot or MJPEG stream request) so the upstream
    /// camera producer can immediately switch from idle keepalive cadence to full frame rate.
    pub fn note_demand(&self) {
        self.last_demand_ms.store(self.now_ms(), Ordering::Release);
    }

    /// Current number of connected multipart MJPEG stream viewers.
    pub fn active_stream_viewers(&self) -> usize {
        self.active_viewers.load(Ordering::Acquire)
    }

    /// Returns `true` while any MJPEG stream viewer is connected or within 5 seconds of a
    /// recent preview demand signal.
    pub fn needs_full_rate(&self) -> bool {
        self.needs_full_rate_within(PREVIEW_DEMAND_HOLD)
    }

    /// Testable variant of [`Self::needs_full_rate`] with an explicit recent-demand window.
    pub fn needs_full_rate_within(&self, hold: Duration) -> bool {
        if self.active_viewers.load(Ordering::Acquire) > 0 {
            return true;
        }
        let last = self.last_demand_ms.load(Ordering::Acquire);
        if last == 0 {
            return false;
        }
        let hold_ms = u64::try_from(hold.as_millis()).unwrap_or(u64::MAX);
        self.now_ms().saturating_sub(last) < hold_ms
    }

    /// Publish a new JPEG frame (shared zero-copy across subscribers via bare `Bytes`, skipping
    /// multipart header allocation when no MJPEG stream viewers are connected, `API-10`).
    pub fn publish(&self, jpeg: Bytes) -> ApiResult<u64> {
        if jpeg.is_empty() {
            return Err(ApiError::bad_request("preview JPEG must be non-empty"));
        }
        let part_header = if self.active_viewers.load(Ordering::Acquire) > 0 {
            Some(encode_mjpeg_continuation_header(jpeg.len()))
        } else {
            None
        };
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let frame = PreviewFrame {
            sequence: seq,
            jpeg,
            part_header,
        };
        self.tx.send_replace(Some(frame));
        Ok(seq)
    }

    /// Clear the latest frame and notify connected MJPEG streams so viewers terminate promptly
    /// on camera disconnect (`API-08`). No-op if already cleared.
    pub fn clear(&self) {
        self.tx.send_if_modified(|slot| slot.take().is_some());
    }

    pub fn latest(&self) -> Option<PreviewFrame> {
        self.tx.borrow().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<Option<PreviewFrame>> {
        self.tx.subscribe()
    }
}

const MJPEG_PART_TRAILER: Bytes = Bytes::from_static(b"\r\n");

fn encode_mjpeg_continuation_header(jpeg_len: usize) -> Bytes {
    let mut buf = BytesMut::with_capacity(96);
    let _ = write!(
        buf,
        "\r\n--{MJPEG_BOUNDARY}\r\nContent-Type: image/jpeg\r\nContent-Length: {jpeg_len}\r\n\r\n"
    );
    buf.freeze()
}

/// Format only the multipart MJPEG part header for a JPEG payload of `jpeg_len` bytes.
pub fn encode_mjpeg_part_header(jpeg_len: usize) -> Bytes {
    encode_mjpeg_continuation_header(jpeg_len).slice(2..)
}

/// Format one multipart MJPEG part as 3 zero-copy `Bytes` chunks (`header`, `jpeg`, `"\r\n"`),
/// avoiding per-viewer payload allocation and `memcpy` while preserving exact wire bytes.
pub fn encode_mjpeg_part_chunks(jpeg: &Bytes) -> [Bytes; 3] {
    [
        encode_mjpeg_part_header(jpeg.len()),
        jpeg.clone(),
        MJPEG_PART_TRAILER.clone(),
    ]
}

/// Format one multipart MJPEG part with `miro-ego-preview` boundary into a single contiguous buffer.
pub fn encode_mjpeg_part(jpeg: &[u8]) -> Bytes {
    let header = encode_mjpeg_part_header(jpeg.len());
    let mut buf = BytesMut::with_capacity(header.len() + jpeg.len() + 2);
    buf.put_slice(&header);
    buf.put_slice(jpeg);
    buf.put_slice(b"\r\n");
    buf.freeze()
}

fn advance_mjpeg_pace_deadline(
    next_allowed: tokio::time::Instant,
    min_period: Duration,
    now: tokio::time::Instant,
) -> tokio::time::Instant {
    (next_allowed + min_period).max(now)
}

enum MjpegStreamStep {
    EmitHeader { header: Bytes, jpeg: Bytes },
    EmitJpeg(Bytes),
    AwaitNext,
}

struct MjpegStreamState<P> {
    _permit: P,
    _viewer_guard: MjpegViewerGuard,
    rx: watch::Receiver<Option<PreviewFrame>>,
    shutdown_rx: watch::Receiver<bool>,
    min_period: Duration,
    frame_inactivity_timeout: Duration,
    next_allowed: tokio::time::Instant,
    last_seq: u64,
    step: MjpegStreamStep,
}

/// Build an async zero-copy MJPEG `multipart/x-mixed-replace` stream directly from the
/// `watch::Receiver` (no extra Tokio task, no intermediate `mpsc::channel`, and 2 zero-copy
/// chunks per frame with `\r\n` folded onto each subsequent part header).
///
/// Holds the preview concurrency `permit` and viewer count guard until the viewer disconnects,
/// `shutdown_rx` triggers, `hub.clear()` fires on camera disconnect, or frame inactivity exceeds
/// the timeout (`API-08`).
pub fn mjpeg_stream_body(
    hub: Arc<MjpegPreviewHub>,
    requested_fps: Option<u32>,
    initial_frame: PreviewFrame,
    permit: OwnedSemaphorePermit,
    shutdown_rx: watch::Receiver<bool>,
) -> axum::body::Body {
    mjpeg_stream_body_with_timeout(
        hub,
        requested_fps,
        initial_frame,
        permit,
        shutdown_rx,
        DEFAULT_PREVIEW_FRAME_INACTIVITY_TIMEOUT,
    )
}

/// Build an async zero-copy MJPEG stream with explicit frame-inactivity timeout and generic permit
/// (`API-01`, `API-08`).
pub fn mjpeg_stream_body_with_timeout<P: Send + 'static>(
    hub: Arc<MjpegPreviewHub>,
    requested_fps: Option<u32>,
    initial_frame: PreviewFrame,
    permit: P,
    shutdown_rx: watch::Receiver<bool>,
    frame_inactivity_timeout: Duration,
) -> axum::body::Body {
    let effective_fps = requested_fps
        .map(|f| f.clamp(1, hub.max_fps()))
        .unwrap_or_else(|| hub.max_fps());
    let min_period = Duration::from_secs_f64(1.0 / f64::from(effective_fps));
    let frame_inactivity_timeout = frame_inactivity_timeout.max(Duration::from_millis(20));
    let rx = hub.subscribe();
    let viewer_guard = MjpegViewerGuard::new(Arc::clone(&hub));
    let initial_state = MjpegStreamState {
        _permit: permit,
        _viewer_guard: viewer_guard,
        rx,
        shutdown_rx,
        min_period,
        frame_inactivity_timeout,
        next_allowed: tokio::time::Instant::now() + min_period,
        last_seq: initial_frame.sequence,
        step: MjpegStreamStep::EmitHeader {
            header: initial_frame.first_part_header(),
            jpeg: initial_frame.jpeg,
        },
    };

    let stream = futures_util::stream::unfold(initial_state, |mut state| async move {
        if *state.shutdown_rx.borrow_and_update() {
            return None;
        }
        match std::mem::replace(&mut state.step, MjpegStreamStep::AwaitNext) {
            MjpegStreamStep::EmitHeader { header, jpeg } => {
                state.step = MjpegStreamStep::EmitJpeg(jpeg);
                return Some((Ok::<Bytes, std::io::Error>(header), state));
            }
            MjpegStreamStep::EmitJpeg(jpeg) => {
                return Some((Ok::<Bytes, std::io::Error>(jpeg), state));
            }
            MjpegStreamStep::AwaitNext => {}
        }

        let inactivity_deadline = tokio::time::Instant::now() + state.frame_inactivity_timeout;
        loop {
            let current = state.rx.borrow_and_update().clone();
            let Some(current_frame) = current else {
                // Hub was cleared (camera disconnected) -> close stream immediately (`API-08`).
                return None;
            };
            let frame = if current_frame.sequence != state.last_seq {
                current_frame
            } else {
                tokio::select! {
                    biased;
                    _ = crate::sse::wait_for_shutdown(&mut state.shutdown_rx) => return None,
                    _ = tokio::time::sleep_until(inactivity_deadline) => return None,
                    changed = state.rx.changed() => {
                        if changed.is_err() {
                            return None;
                        }
                    }
                }
                let now = tokio::time::Instant::now();
                if now < state.next_allowed {
                    tokio::select! {
                        biased;
                        _ = crate::sse::wait_for_shutdown(&mut state.shutdown_rx) => return None,
                        _ = tokio::time::sleep_until(state.next_allowed) => {}
                    }
                }
                let Some(f) = state.rx.borrow_and_update().clone() else {
                    // Hub was cleared while waiting -> close stream immediately (`API-08`).
                    return None;
                };
                if f.sequence == state.last_seq {
                    continue;
                }
                f
            };

            let now = tokio::time::Instant::now();
            if now < state.next_allowed {
                tokio::select! {
                    biased;
                    _ = crate::sse::wait_for_shutdown(&mut state.shutdown_rx) => return None,
                    _ = tokio::time::sleep_until(state.next_allowed) => {}
                }
                let Some(freshed) = state.rx.borrow_and_update().clone() else {
                    // Hub was cleared during pacing sleep -> close stream immediately (`API-08`).
                    return None;
                };
                if freshed.sequence == state.last_seq {
                    continue;
                }
                state.last_seq = freshed.sequence;
                state.next_allowed = advance_mjpeg_pace_deadline(
                    state.next_allowed,
                    state.min_period,
                    tokio::time::Instant::now(),
                );
                let header = freshed.continuation_part_header();
                let jpeg = freshed.jpeg;
                state.step = MjpegStreamStep::EmitJpeg(jpeg);
                return Some((Ok::<Bytes, std::io::Error>(header), state));
            }

            state.last_seq = frame.sequence;
            state.next_allowed = advance_mjpeg_pace_deadline(
                state.next_allowed,
                state.min_period,
                tokio::time::Instant::now(),
            );
            let header = frame.continuation_part_header();
            let jpeg = frame.jpeg;
            state.step = MjpegStreamStep::EmitJpeg(jpeg);
            return Some((Ok::<Bytes, std::io::Error>(header), state));
        }
    });

    axum::body::Body::from_stream(stream)
}

const MAX_H264_GOP_FRAGMENTS: usize = 120;
const PREVIEW_SEND_STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// One H.264 media fragment carried over the preview broadcast channel.
#[derive(Debug, Clone)]
pub struct H264Fragment {
    pub bytes: Bytes,
    pub is_keyframe: bool,
}

#[derive(Default)]
struct H264HubState {
    init_segment: Option<Bytes>,
    gop_fragments: Vec<Bytes>,
}

/// Low-bandwidth H.264 fragmented MP4 (`video/mp4`) or Annex-B (`video/h264`) preview hub.
pub struct H264PreviewHub {
    content_type: String,
    state: std::sync::Mutex<H264HubState>,
    last_hints: std::sync::Mutex<(Option<u32>, Option<u32>)>,
    tx: broadcast::Sender<H264Fragment>,
}

impl H264PreviewHub {
    pub fn new_fmp4(capacity: usize) -> Self {
        Self::with_content_type("video/mp4", capacity)
    }

    pub fn new_annex_b(capacity: usize) -> Self {
        Self::with_content_type("video/h264", capacity)
    }

    pub fn with_content_type(content_type: impl Into<String>, capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self {
            content_type: content_type.into(),
            state: std::sync::Mutex::new(H264HubState::default()),
            last_hints: std::sync::Mutex::new((None, None)),
            tx,
        }
    }

    pub fn content_type(&self) -> &str {
        &self.content_type
    }

    /// Record optional caller-requested `(fps, bitrate_kbps)` upper-bound hints without
    /// clobbering active non-empty hints with `(None, None)`.
    pub fn record_stream_hints(&self, fps: Option<u32>, bitrate_kbps: Option<u32>) {
        if fps.is_none() && bitrate_kbps.is_none() {
            return;
        }
        if let Ok(mut guard) = self.last_hints.lock() {
            if let Some(f) = fps {
                guard.0 = Some(f);
            }
            if let Some(b) = bitrate_kbps {
                guard.1 = Some(b);
            }
        }
    }

    /// Return the most recent caller-requested `(fps, bitrate_kbps)` stream hints.
    pub fn last_stream_hints(&self) -> (Option<u32>, Option<u32>) {
        self.last_hints.lock().map(|g| *g).unwrap_or((None, None))
    }

    /// Store or update the initialization segment (e.g. fMP4 `ftyp+moov` or SPS/PPS header).
    pub async fn set_init_segment(&self, segment: Bytes) {
        self.set_init_segment_blocking(segment);
    }

    /// Synchronously set the initialization segment (for setup/tests), clearing cached GOP
    /// fragments whenever `init_segment` changes so viewers never mix mismatched SPS/PPS state.
    pub fn set_init_segment_blocking(&self, segment: Bytes) {
        if let Ok(mut state) = self.state.lock() {
            let next = if segment.is_empty() {
                None
            } else {
                Some(segment)
            };
            let changed = match (&state.init_segment, &next) {
                (None, None) => false,
                (Some(prev), Some(curr)) => prev.as_ref() != curr.as_ref(),
                _ => true,
            };
            if changed {
                state.gop_fragments.clear();
            }
            state.init_segment = next;
        }
    }

    pub async fn init_segment(&self) -> Option<Bytes> {
        self.state.lock().ok().and_then(|g| g.init_segment.clone())
    }

    /// Broadcast an IDR-keyframe H.264 media fragment, resetting the cached current-GOP buffer
    /// so late-joining viewers immediately begin decoding from this keyframe.
    pub fn publish_keyframe_fragment(&self, fragment: Bytes) -> usize {
        self.publish_fragment_inner(fragment, true)
    }

    /// Broadcast one H.264 media fragment (`moof+mdat` or Annex-B frame) zero-copy across viewers.
    /// For `video/mp4` (fMP4 / AVCC) hubs, detects keyframes strictly via ISO/IEC 14496-12
    /// `moof`/`traf`/`tfhd`/`trun` sample flags (never scanning AVCC lengths/payload for Annex-B
    /// start codes, `R2-API-09`). For Annex-B hubs (`video/h264`), scans Annex-B IDR/SPS NALUs.
    pub fn publish_fragment(&self, fragment: Bytes) -> usize {
        let is_idr = if self
            .content_type
            .split(';')
            .next()
            .is_some_and(|ct| ct.trim().eq_ignore_ascii_case("video/mp4"))
        {
            is_fmp4_keyframe_fragment(&fragment)
        } else {
            is_annex_b_idr_or_sps(&fragment)
        };
        self.publish_fragment_inner(fragment, is_idr)
    }

    fn publish_fragment_inner(&self, fragment: Bytes, is_keyframe: bool) -> usize {
        if fragment.is_empty() {
            return 0;
        }
        let item = H264Fragment {
            bytes: fragment.clone(),
            is_keyframe,
        };
        if let Ok(mut state) = self.state.lock() {
            if is_keyframe {
                state.gop_fragments.clear();
                state.gop_fragments.push(fragment);
            } else if !state.gop_fragments.is_empty() {
                if state.gop_fragments.len() >= MAX_H264_GOP_FRAGMENTS {
                    // GOP exceeded cap; clear cached fragments and wait for the next IDR
                    // rather than serving a truncated prefix.
                    state.gop_fragments.clear();
                } else {
                    state.gop_fragments.push(fragment);
                }
            }
            return self.tx.send(item).unwrap_or(0);
        }
        self.tx.send(item).unwrap_or(0)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<H264Fragment> {
        self.tx.subscribe()
    }

    /// Atomically snapshot `init_segment` and cached current-GOP fragments (starting from the
    /// latest IDR keyframe) and subscribe to subsequent live fragments without race windows.
    pub fn subscribe_with_gop(
        &self,
    ) -> (Option<Bytes>, Vec<Bytes>, broadcast::Receiver<H264Fragment>) {
        if let Ok(state) = self.state.lock() {
            let rx = self.tx.subscribe();
            return (state.init_segment.clone(), state.gop_fragments.clone(), rx);
        }
        (None, Vec::new(), self.tx.subscribe())
    }
}

fn read_be_u32(buf: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn read_be_u64(buf: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = buf.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

fn next_isobmff_box(buf: &[u8], pos: usize) -> Option<([u8; 4], &[u8], usize)> {
    let sz32 = read_be_u32(buf, pos)?;
    let fourcc: [u8; 4] = buf.get(pos + 4..pos + 8)?.try_into().ok()?;
    let (hdr_len, total_len) = if sz32 == 1 {
        let ext = usize::try_from(read_be_u64(buf, pos + 8)?).ok()?;
        (16usize, ext)
    } else if sz32 == 0 {
        (8usize, buf.len().checked_sub(pos)?)
    } else {
        (8usize, usize::try_from(sz32).ok()?)
    };
    if total_len < hdr_len {
        return None;
    }
    let end = pos.checked_add(total_len)?;
    if end > buf.len() {
        return None;
    }
    Some((fourcc, &buf[pos + hdr_len..end], end))
}

/// ISO/IEC 14496-12 §8.8.3.1 sample_flags keyframe classification:
/// - bit 16 (`0x0001_0000`): `sample_is_non_sync_sample` must be 0
/// - bits 25..24 (`sample_depends_on`): must not be 1 (depends on other samples)
fn is_isobmff_sync_sample_flags(flags: u32) -> bool {
    let non_sync = (flags & 0x0001_0000) != 0;
    let depends_on = (flags >> 24) & 0x03;
    !non_sync && depends_on != 1
}

/// Inspect ISO/IEC 14496-12 `moof` -> `traf` -> `tfhd`/`trun` sample flags to determine whether
/// an fMP4 fragment begins on a sync (IDR) sample without falsely matching AVCC length prefixes
/// or `mdat` payload bytes (`R2-API-09`).
pub(crate) fn is_fmp4_keyframe_fragment(buf: &[u8]) -> bool {
    let mut pos = 0;
    while pos < buf.len() {
        let Some((fourcc, payload, next_pos)) = next_isobmff_box(buf, pos) else {
            return false;
        };
        if &fourcc == b"moof" {
            let mut mpos = 0;
            while mpos < payload.len() {
                let Some((child_type, child_payload, next_mpos)) = next_isobmff_box(payload, mpos)
                else {
                    break;
                };
                if &child_type == b"traf" {
                    let mut default_sample_flags: Option<u32> = None;
                    let mut trun_first_sample_flags: Option<u32> = None;
                    let mut tpos = 0;
                    while tpos < child_payload.len() {
                        let Some((leaf_type, leaf, next_tpos)) =
                            next_isobmff_box(child_payload, tpos)
                        else {
                            break;
                        };
                        if &leaf_type == b"tfhd" {
                            if let Some(vf) = read_be_u32(leaf, 0) {
                                let tf_flags = vf & 0x00ff_ffff;
                                // Skip version+flags (4B) + track_id (4B)
                                let mut off = 8usize;
                                if (tf_flags & 0x0000_0001) != 0 {
                                    off = off.saturating_add(8);
                                }
                                if (tf_flags & 0x0000_0002) != 0 {
                                    off = off.saturating_add(4);
                                }
                                if (tf_flags & 0x0000_0008) != 0 {
                                    off = off.saturating_add(4);
                                }
                                if (tf_flags & 0x0000_0010) != 0 {
                                    off = off.saturating_add(4);
                                }
                                if (tf_flags & 0x0000_0020) != 0 {
                                    default_sample_flags = read_be_u32(leaf, off);
                                }
                            }
                        } else if &leaf_type == b"trun"
                            && trun_first_sample_flags.is_none()
                            && let (Some(vf), Some(sample_count)) =
                                (read_be_u32(leaf, 0), read_be_u32(leaf, 4))
                            && sample_count > 0
                        {
                            let tr_flags = vf & 0x00ff_ffff;
                            let mut off = 8usize;
                            if (tr_flags & 0x0000_0001) != 0 {
                                off = off.saturating_add(4);
                            }
                            if (tr_flags & 0x0000_0004) != 0 {
                                trun_first_sample_flags = read_be_u32(leaf, off);
                            } else if (tr_flags & 0x0000_0400) != 0 {
                                if (tr_flags & 0x0000_0100) != 0 {
                                    off = off.saturating_add(4);
                                }
                                if (tr_flags & 0x0000_0200) != 0 {
                                    off = off.saturating_add(4);
                                }
                                trun_first_sample_flags = read_be_u32(leaf, off);
                            }
                        }
                        tpos = next_tpos;
                    }
                    if let Some(flags) = trun_first_sample_flags.or(default_sample_flags) {
                        return is_isobmff_sync_sample_flags(flags);
                    }
                }
                mpos = next_mpos;
            }
        }
        pos = next_pos;
    }
    false
}

fn is_annex_b_idr_or_sps(buf: &[u8]) -> bool {
    let mut i = 0;
    while i + 3 < buf.len() {
        if buf[i] == 0 && buf[i + 1] == 0 {
            if buf[i + 2] == 1 {
                let nal_type = buf[i + 3] & 0x1f;
                if matches!(nal_type, 5 | 7) {
                    return true;
                }
                i += 4;
                continue;
            }
            if i + 4 < buf.len() && buf[i + 2] == 0 && buf[i + 3] == 1 {
                let nal_type = buf[i + 4] & 0x1f;
                if matches!(nal_type, 5 | 7) {
                    return true;
                }
                i += 5;
                continue;
            }
        }
        i += 1;
    }
    false
}

/// Build an async streaming `axum::body::Body` for `GET /api/v1/preview/h264`.
pub fn h264_stream_body(
    init_segment: Option<Bytes>,
    rx: broadcast::Receiver<H264Fragment>,
    permit: OwnedSemaphorePermit,
    shutdown_rx: watch::Receiver<bool>,
) -> axum::body::Body {
    h264_stream_body_with_gop(init_segment, Vec::new(), rx, permit, shutdown_rx)
}

/// Build an async streaming `axum::body::Body` for `GET /api/v1/preview/h264`, replaying
/// `gop_fragments` (from the latest IDR keyframe) immediately after `init_segment` before live frames.
pub fn h264_stream_body_with_gop(
    init_segment: Option<Bytes>,
    gop_fragments: Vec<Bytes>,
    rx: broadcast::Receiver<H264Fragment>,
    permit: OwnedSemaphorePermit,
    shutdown_rx: watch::Receiver<bool>,
) -> axum::body::Body {
    h264_stream_body_with_options(
        init_segment,
        gop_fragments,
        rx,
        permit,
        shutdown_rx,
        DEFAULT_PREVIEW_FRAME_INACTIVITY_TIMEOUT,
        None,
    )
}

/// Build an async streaming `axum::body::Body` for `GET /api/v1/preview/h264` with explicit
/// frame-inactivity timeout, generic permit, and shutdown task guard (`API-01`, `API-03`, `API-08`).
#[allow(clippy::too_many_arguments)]
pub fn h264_stream_body_with_options<P: Send + 'static>(
    init_segment: Option<Bytes>,
    gop_fragments: Vec<Bytes>,
    mut rx: broadcast::Receiver<H264Fragment>,
    permit: P,
    mut shutdown_rx: watch::Receiver<bool>,
    frame_inactivity_timeout: Duration,
    task_guard: Option<TaskGuard>,
) -> axum::body::Body {
    let frame_inactivity_timeout = frame_inactivity_timeout.max(Duration::from_millis(20));
    let (tx, out_rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    tokio::spawn(async move {
        let _task_guard = task_guard;
        let _permit = permit;
        if let Some(chunk) = init_segment {
            tokio::select! {
                biased;
                _ = crate::sse::wait_for_shutdown(&mut shutdown_rx) => return,
                res = tokio::time::timeout(PREVIEW_SEND_STALL_TIMEOUT, tx.send(Ok(chunk))) => {
                    if !matches!(res, Ok(Ok(()))) {
                        return;
                    }
                }
            }
        }
        let mut awaiting_keyframe = gop_fragments.is_empty();
        for chunk in gop_fragments {
            tokio::select! {
                biased;
                _ = crate::sse::wait_for_shutdown(&mut shutdown_rx) => return,
                res = tokio::time::timeout(PREVIEW_SEND_STALL_TIMEOUT, tx.send(Ok(chunk))) => {
                    if !matches!(res, Ok(Ok(()))) {
                        return;
                    }
                }
            }
        }
        let mut inactivity_deadline = tokio::time::Instant::now() + frame_inactivity_timeout;
        loop {
            tokio::select! {
                biased;
                _ = crate::sse::wait_for_shutdown(&mut shutdown_rx) => return,
                _ = tx.closed() => return,
                _ = tokio::time::sleep_until(inactivity_deadline) => return,
                msg = rx.recv() => {
                    match msg {
                        Ok(fragment) => {
                            if awaiting_keyframe {
                                if !fragment.is_keyframe {
                                    continue;
                                }
                                awaiting_keyframe = false;
                            }
                            let chunk = fragment.bytes;
                            tokio::select! {
                                biased;
                                _ = crate::sse::wait_for_shutdown(&mut shutdown_rx) => return,
                                res = tokio::time::timeout(PREVIEW_SEND_STALL_TIMEOUT, tx.send(Ok(chunk))) => {
                                    if !matches!(res, Ok(Ok(()))) {
                                        return;
                                    }
                                }
                            }
                            inactivity_deadline = tokio::time::Instant::now() + frame_inactivity_timeout;
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            // Slow viewer dropped intermediate fragments; skip non-keyframes until next IDR.
                            awaiting_keyframe = true;
                            continue;
                        }
                        Err(broadcast::error::RecvError::Closed) => return,
                    }
                }
            }
        }
    });
    axum::body::Body::from_stream(PreviewByteStream(out_rx))
}

struct PreviewByteStream(tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>);

impl Stream for PreviewByteStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;
    use tokio::sync::Semaphore;

    #[test]
    fn h264_hub_atomic_init_clears_gop_on_change_and_clears_oversized_gop() {
        let hub = H264PreviewHub::new_fmp4(16);
        hub.set_init_segment_blocking(Bytes::from_static(b"INIT-A"));
        hub.publish_keyframe_fragment(Bytes::from_static(b"IDR-1"));
        hub.publish_fragment(Bytes::from_static(b"P-1"));

        let (init1, gop1, _rx1) = hub.subscribe_with_gop();
        assert_eq!(init1.as_deref(), Some(b"INIT-A".as_slice()));
        assert_eq!(gop1.len(), 2);

        // Changing init_segment atomically clears stale GOP fragments.
        hub.set_init_segment_blocking(Bytes::from_static(b"INIT-B"));
        let (init2, gop2, _rx2) = hub.subscribe_with_gop();
        assert_eq!(init2.as_deref(), Some(b"INIT-B".as_slice()));
        assert!(gop2.is_empty(), "changing init_segment must clear GOP");

        // Exceeding MAX_H264_GOP_FRAGMENTS clears cached GOP instead of keeping truncated prefix.
        hub.publish_keyframe_fragment(Bytes::from_static(b"IDR-2"));
        for idx in 1..MAX_H264_GOP_FRAGMENTS {
            hub.publish_fragment(Bytes::from(format!("P-{idx}")));
        }
        assert_eq!(hub.subscribe_with_gop().1.len(), MAX_H264_GOP_FRAGMENTS);
        hub.publish_fragment(Bytes::from_static(b"P-OVERFLOW"));
        assert!(
            hub.subscribe_with_gop().1.is_empty(),
            "oversized GOP must be cleared until next IDR"
        );
    }

    #[tokio::test]
    async fn h264_stream_body_skips_inter_frames_after_lag_until_next_keyframe() {
        let hub = H264PreviewHub::new_fmp4(16);
        hub.set_init_segment_blocking(Bytes::from_static(b"INIT"));
        let (init, gop, rx) = hub.subscribe_with_gop();
        assert!(gop.is_empty());

        let sem = Arc::new(Semaphore::new(1));
        let permit = sem.acquire_owned().await.unwrap();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let body = h264_stream_body_with_gop(init, gop, rx, permit, shutdown_rx);
        let mut stream = body.into_data_stream();

        // First chunk must be INIT.
        assert_eq!(
            stream.next().await.unwrap().unwrap(),
            Bytes::from_static(b"INIT")
        );

        // Overflow the 16-slot broadcast channel so receiver lags, ending with P-frames then IDR-NEXT.
        hub.publish_keyframe_fragment(Bytes::from_static(b"IDR-DROPPED"));
        for idx in 0..20 {
            hub.publish_fragment(Bytes::from(format!("P-DROPPED-{idx}")));
        }
        hub.publish_fragment(Bytes::from_static(b"P-AFTER-LAG-BEFORE-IDR"));
        hub.publish_keyframe_fragment(Bytes::from_static(b"IDR-RESYNC"));
        hub.publish_fragment(Bytes::from_static(b"P-AFTER-RESYNC"));

        let next1 = stream.next().await.unwrap().unwrap();
        assert_eq!(next1, Bytes::from_static(b"IDR-RESYNC"));
        let next2 = stream.next().await.unwrap().unwrap();
        assert_eq!(next2, Bytes::from_static(b"P-AFTER-RESYNC"));
    }

    #[tokio::test]
    async fn mjpeg_stream_body_preserves_wire_bytes_and_reuses_zero_copy_jpeg_pointer() {
        let hub = Arc::new(MjpegPreviewHub::new(60));
        let mut raw1 = vec![0xab_u8; 4096];
        raw1[0] = 0xff;
        raw1[1] = 0xd8;
        raw1[4094] = 0xff;
        raw1[4095] = 0xd9;
        let expected1 = encode_mjpeg_part(&raw1);
        let bytes1 = Bytes::from(raw1);
        let ptr1 = bytes1.as_ptr();
        let len1 = bytes1.len();

        hub.publish(bytes1).unwrap();
        let initial = hub.latest().unwrap();

        let sem = Arc::new(Semaphore::new(1));
        let permit = sem.acquire_owned().await.unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let body = mjpeg_stream_body(Arc::clone(&hub), Some(60), initial, permit, shutdown_rx);
        let mut stream = body.into_data_stream();

        // Initial frame arrives as 2 zero-copy chunks (`header`, `jpeg`), avoiding a tiny 2-byte `\r\n` trailer.
        let h1 = stream.next().await.unwrap().unwrap();
        let p1 = stream.next().await.unwrap().unwrap();
        assert_eq!(p1.as_ptr(), ptr1, "initial JPEG chunk must be zero-copy");
        assert_eq!(p1.len(), len1);

        // Subsequent live frame prepends `\r\n` to its boundary header and reuses backing JPEG pointer zero-copy.
        let mut raw2 = vec![0xcd_u8; 8192];
        raw2[0] = 0xff;
        raw2[1] = 0xd8;
        raw2[8190] = 0xff;
        raw2[8191] = 0xd9;
        let expected2 = encode_mjpeg_part(&raw2);
        let bytes2 = Bytes::from(raw2);
        let ptr2 = bytes2.as_ptr();
        let len2 = bytes2.len();
        hub.publish(bytes2).unwrap();

        let h2 = stream.next().await.unwrap().unwrap();
        let p2 = stream.next().await.unwrap().unwrap();
        assert!(
            h2.starts_with(b"\r\n--miro-ego-preview\r\n"),
            "continuation header must fold prior part CRLF"
        );
        assert_eq!(p2.as_ptr(), ptr2, "live JPEG chunk must be zero-copy");
        assert_eq!(p2.len(), len2);

        // Concatenated wire bytes match exact multipart/x-mixed-replace framing.
        let mut wire = Vec::new();
        wire.extend_from_slice(&h1);
        wire.extend_from_slice(&p1);
        wire.extend_from_slice(&h2);
        wire.extend_from_slice(&p2);
        wire.extend_from_slice(b"\r\n");
        let mut expected = Vec::new();
        expected.extend_from_slice(&expected1);
        expected.extend_from_slice(&expected2);
        assert_eq!(wire, expected);

        let _ = shutdown_tx.send(true);
    }

    #[tokio::test]
    async fn mjpeg_pace_deadline_avoids_jitter_drift_and_clamps_on_lag() {
        let t0 = tokio::time::Instant::now();
        let period = Duration::from_millis(33);
        let prev = t0 + period;

        // Timer wakes 2ms late: next deadline advances by exact `period` without +2ms drift.
        let slightly_late = prev + Duration::from_millis(2);
        assert_eq!(
            advance_mjpeg_pace_deadline(prev, period, slightly_late),
            prev + period
        );

        // Long pause/lag: next deadline clamps to `now` instead of accumulating backlog.
        let lagged = prev + Duration::from_millis(500);
        assert_eq!(advance_mjpeg_pace_deadline(prev, period, lagged), lagged);
    }

    #[tokio::test]
    async fn mjpeg_preview_hub_tracks_demand_and_active_stream_viewers() {
        let hub = Arc::new(MjpegPreviewHub::new(30));
        assert_eq!(hub.active_stream_viewers(), 0);
        assert!(!hub.needs_full_rate());

        // Snapshot demand warms full-rate window temporarily and expires cleanly.
        hub.note_demand();
        assert!(hub.needs_full_rate());
        assert!(!hub.needs_full_rate_within(Duration::ZERO));

        // Connected MJPEG viewer keeps full-rate active until shutdown/disconnect drops guard.
        hub.publish(Bytes::from_static(b"\xff\xd8\xff\xd9"))
            .unwrap();
        let initial = hub.latest().unwrap();
        let sem = Arc::new(Semaphore::new(1));
        let permit = sem.acquire_owned().await.unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let body = mjpeg_stream_body(Arc::clone(&hub), Some(15), initial, permit, shutdown_rx);
        assert_eq!(hub.active_stream_viewers(), 1);
        assert!(hub.needs_full_rate_within(Duration::ZERO));

        drop(body);
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), async {
            while hub.active_stream_viewers() > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("viewer guard must release after stream disconnect");
        assert_eq!(hub.active_stream_viewers(), 0);
        assert!(!hub.needs_full_rate_within(Duration::ZERO));
    }

    fn make_isobmff_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = u32::try_from(8 + payload.len()).unwrap();
        let mut out = Vec::with_capacity(total as usize);
        out.extend_from_slice(&total.to_be_bytes());
        out.extend_from_slice(fourcc);
        out.extend_from_slice(payload);
        out
    }

    fn make_fmp4_fragment(
        tfhd_default_flags: Option<u32>,
        trun_first_flags: Option<u32>,
        mdat_payload: &[u8],
    ) -> Bytes {
        let mut tfhd_payload = Vec::new();
        let tf_flags: u32 = if tfhd_default_flags.is_some() {
            0x0000_0020
        } else {
            0
        };
        tfhd_payload.extend_from_slice(&tf_flags.to_be_bytes());
        tfhd_payload.extend_from_slice(&1_u32.to_be_bytes()); // track_id
        if let Some(def) = tfhd_default_flags {
            tfhd_payload.extend_from_slice(&def.to_be_bytes());
        }
        let tfhd = make_isobmff_box(b"tfhd", &tfhd_payload);

        let mut trun_payload = Vec::new();
        let tr_flags: u32 = if trun_first_flags.is_some() {
            0x0000_0004
        } else {
            0
        };
        trun_payload.extend_from_slice(&tr_flags.to_be_bytes());
        trun_payload.extend_from_slice(&1_u32.to_be_bytes()); // sample_count = 1
        if let Some(first) = trun_first_flags {
            trun_payload.extend_from_slice(&first.to_be_bytes());
        }
        let trun = make_isobmff_box(b"trun", &trun_payload);

        let mut traf_payload = Vec::new();
        traf_payload.extend_from_slice(&tfhd);
        traf_payload.extend_from_slice(&trun);
        let traf = make_isobmff_box(b"traf", &traf_payload);

        let moof = make_isobmff_box(b"moof", &traf);
        let mdat = make_isobmff_box(b"mdat", mdat_payload);
        let mut frag = Vec::with_capacity(moof.len() + mdat.len());
        frag.extend_from_slice(&moof);
        frag.extend_from_slice(&mdat);
        Bytes::from(frag)
    }

    #[test]
    fn fmp4_hub_detects_keyframes_via_moof_sample_flags_and_ignores_avcc_payload_bytes() {
        let hub = H264PreviewHub::with_content_type("video/mp4; codecs=\"avc1.640028\"", 16);
        hub.set_init_segment_blocking(Bytes::from_static(b"\x00\x00\x00\x08ftyp"));

        // 1. Keyframe via `trun` first-sample-flags (sample_depends_on=2, non_sync=0).
        let idr_frag = make_fmp4_fragment(None, Some(0x0200_0000), b"avcc-idr-data");
        assert!(is_fmp4_keyframe_fragment(&idr_frag));
        hub.publish_fragment(idr_frag.clone());

        // 2. Non-IDR delta fragment whose `mdat` contains AVCC 4-byte length `00 00 01 05` (261 B)
        //    AND fake Annex-B `00 00 00 01 65`: MUST NOT reset the GOP buffer on a `video/mp4` hub!
        let p_frag = make_fmp4_fragment(
            None,
            Some(0x0101_0000),
            &[0x00, 0x00, 0x01, 0x05, 0x00, 0x00, 0x00, 0x01, 0x65, 0xaa],
        );
        assert!(!is_fmp4_keyframe_fragment(&p_frag));
        hub.publish_fragment(p_frag.clone());

        let (_init, gop, _rx) = hub.subscribe_with_gop();
        assert_eq!(
            gop.len(),
            2,
            "non-IDR fMP4 fragment with 00 00 01 05 bytes must append to GOP instead of clearing it"
        );
        assert_eq!(gop[0], idr_frag);
        assert_eq!(gop[1], p_frag);

        // 3. Keyframe via `tfhd` default-sample-flags when `trun` carries no sample flags.
        let tfhd_idr = make_fmp4_fragment(Some(0x0200_0000), None, b"tfhd-idr");
        assert!(is_fmp4_keyframe_fragment(&tfhd_idr));
        let tfhd_non_sync = make_fmp4_fragment(Some(0x0101_0000), None, b"\x00\x00\x01\x05");
        assert!(!is_fmp4_keyframe_fragment(&tfhd_non_sync));
        hub.publish_fragment(tfhd_idr.clone());
        let (_init2, gop2, _rx2) = hub.subscribe_with_gop();
        assert_eq!(gop2.len(), 1);
        assert_eq!(gop2[0], tfhd_idr);

        // 4. Non-fMP4 (`video/h264` Annex-B) hubs continue detecting Annex-B IDR/SPS start codes.
        let annexb_hub = H264PreviewHub::new_annex_b(16);
        annexb_hub.set_init_segment_blocking(Bytes::from_static(b"\x00\x00\x00\x01\x67sps"));
        annexb_hub.publish_fragment(Bytes::from_static(b"\x00\x00\x00\x01\x65idr"));
        annexb_hub.publish_fragment(Bytes::from_static(b"\x00\x00\x00\x01\x41slice"));
        let (_a_init, a_gop, _a_rx) = annexb_hub.subscribe_with_gop();
        assert_eq!(a_gop.len(), 2);
    }

    #[tokio::test]
    async fn api08_mjpeg_stream_closes_on_clear_and_inactivity_timeout_and_h264_times_out() {
        use futures_util::StreamExt;

        // 1. MJPEG stream terminates promptly when `hub.clear()` publishes `None` (camera disconnect).
        let hub = Arc::new(MjpegPreviewHub::new(30));
        hub.publish(Bytes::from_static(b"\xff\xd8\xaa\xff\xd9"))
            .unwrap();
        let initial = hub.latest().unwrap();
        let sem = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        let (_sd_tx, sd_rx) = watch::channel(false);
        let body = mjpeg_stream_body_with_timeout(
            Arc::clone(&hub),
            Some(30),
            initial,
            permit,
            sd_rx.clone(),
            Duration::from_secs(10),
        );
        assert_eq!(hub.active_stream_viewers(), 1);
        let mut stream = body.into_data_stream();
        // Drain initial header + jpeg.
        let _ = stream.next().await.unwrap().unwrap();
        let _ = stream.next().await.unwrap().unwrap();

        hub.clear();
        let tail = tokio::time::timeout(Duration::from_millis(500), stream.next())
            .await
            .expect("MJPEG stream must close immediately on hub.clear()");
        assert!(tail.is_none());
        drop(stream);
        assert_eq!(hub.active_stream_viewers(), 0);
        assert_eq!(sem.available_permits(), 1);

        // 2. MJPEG stream closes on frame-inactivity timeout even without `hub.clear()`.
        hub.publish(Bytes::from_static(b"\xff\xd8\xbb\xff\xd9"))
            .unwrap();
        let initial2 = hub.latest().unwrap();
        let permit2 = Arc::clone(&sem).acquire_owned().await.unwrap();
        let body2 = mjpeg_stream_body_with_timeout(
            Arc::clone(&hub),
            Some(30),
            initial2,
            permit2,
            sd_rx.clone(),
            Duration::from_millis(70),
        );
        let mut stream2 = body2.into_data_stream();
        let _ = stream2.next().await.unwrap().unwrap();
        let _ = stream2.next().await.unwrap().unwrap();
        let tail2 = tokio::time::timeout(Duration::from_millis(500), stream2.next())
            .await
            .expect("MJPEG stream must close on frame-inactivity timeout");
        assert!(tail2.is_none());
        drop(stream2);
        assert_eq!(hub.active_stream_viewers(), 0);
        assert_eq!(sem.available_permits(), 1);

        // 3. H.264 stream closes on frame-inactivity timeout and releases permit + TaskGuard.
        let h264_hub = H264PreviewHub::new_annex_b(8);
        h264_hub.set_init_segment_blocking(Bytes::from_static(b"\x00\x00\x00\x01\x67sps"));
        h264_hub.publish_fragment(Bytes::from_static(b"\x00\x00\x00\x01\x65idr"));
        let (init_seg, gop, rx) = h264_hub.subscribe_with_gop();
        let tracker = crate::middleware::TaskTracker::new();
        let h264_permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        let h264_body = h264_stream_body_with_options(
            init_seg,
            gop,
            rx,
            h264_permit,
            sd_rx,
            Duration::from_millis(70),
            Some(tracker.track()),
        );
        let mut h264_stream = h264_body.into_data_stream();
        let _ = h264_stream.next().await.unwrap().unwrap(); // init
        let _ = h264_stream.next().await.unwrap().unwrap(); // keyframe
        let h264_tail = tokio::time::timeout(Duration::from_millis(500), h264_stream.next())
            .await
            .expect("H.264 stream must close on frame-inactivity timeout");
        assert!(h264_tail.is_none());
        assert!(tracker.drain(Duration::from_secs(1)).await);
        assert_eq!(sem.available_permits(), 1);
    }

    #[tokio::test]
    async fn api10_mjpeg_hub_defers_header_when_no_viewers_and_preserves_bare_bytes() {
        let hub = Arc::new(MjpegPreviewHub::new(30));
        let raw_idle = Bytes::from_static(b"\xff\xd8\x11\x22\xff\xd9");
        hub.publish(raw_idle.clone()).unwrap();
        let frame_idle = hub.latest().unwrap();
        assert!(
            !frame_idle.has_preformatted_header(),
            "publish with active_viewers == 0 must skip eager multipart header allocation"
        );
        assert_eq!(
            frame_idle.jpeg.as_ptr(),
            raw_idle.as_ptr(),
            "PreviewFrame.jpeg must store bare Bytes zero-copy"
        );
        // Lazy header formatting still produces exact Content-Length header when needed.
        let lazy_hdr = frame_idle.first_part_header();
        assert!(
            std::str::from_utf8(&lazy_hdr)
                .unwrap()
                .contains(&format!("Content-Length: {}", raw_idle.len()))
        );

        // Once a viewer is connected, publish pre-formats the multipart header once for fan-out.
        let _guard = MjpegViewerGuard::new(Arc::clone(&hub));
        let raw_live = Bytes::from_static(b"\xff\xd8\x33\x44\x55\xff\xd9");
        hub.publish(raw_live.clone()).unwrap();
        let frame_live = hub.latest().unwrap();
        assert!(
            frame_live.has_preformatted_header(),
            "publish with active_viewers > 0 must pre-format shared multipart header"
        );
        assert_eq!(frame_live.jpeg.as_ptr(), raw_live.as_ptr());
    }
}
