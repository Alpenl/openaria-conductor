//! High-throughput RFC 9110 Range + `If-Range` async file streaming with
//! `posix_fadvise` sequential read-ahead and `POSIX_FADV_DONTNEED` page-cache eviction.

use crate::backend::CommandOutcome;
use crate::error::{ApiError, ApiResult};
use crate::middleware::{
    DEFAULT_DOWNLOAD_MIN_BYTES_PER_SEC, DEFAULT_DOWNLOAD_STALL_TIMEOUT, TaskGuard,
};
use crate::range::{
    ByteRange, if_range_allows_partial, infer_log_media_type, is_valid_log_name, parse_single_range,
};
use bytes::Bytes;
use futures_util::Stream;
use miro_ego_core::ids::hex_encode;
use miro_ego_core::sys::fs::{
    DEFAULT_IO_BUFFER_BYTES, aligned_io_capacity, fadvise_dontneed, fadvise_sequential, fstat,
    fstatat_nofollow, open_directory_safe, openat_retry,
};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedRwLockReadGuard, OwnedSemaphorePermit, watch};

pub const DEFAULT_LOG_ETAG_CACHE_CAPACITY: usize = 256;
pub const DEFAULT_MAX_IN_FLIGHT_DELETES: usize = 16;
const PAGE_BYTES: u64 = 4096;
const DELETE_REPLAY_CACHE_CAPACITY: usize = 512;
const DELETE_REPLAY_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const DOWNLOAD_CHANNEL_DEPTH: usize = 4;
const DOWNLOAD_BUFFER_POOL_SLOTS: usize = 6;
/// Global retained slab ceiling across all HTTP download streams (`32 × 256 KiB = 8 MiB` max
/// warm idle RAM, sized for `max_concurrent_downloads (8) × 4` slabs, `R2-API-12`).
const GLOBAL_DOWNLOAD_SLAB_POOL_CAPACITY: usize = 32;
const DOWNLOAD_SLAB_BYTES: usize = DEFAULT_IO_BUFFER_BYTES;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct LogEtagCacheKey {
    logs_root: PathBuf,
    relative_name: String,
    st_dev: u64,
    st_ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    st_ctime: i64,
    st_ctime_nsec: i64,
}

struct LogHashInflight {
    result: Mutex<Option<ApiResult<String>>>,
    cvar: Condvar,
}

impl LogHashInflight {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            result: Mutex::new(None),
            cvar: Condvar::new(),
        })
    }

    fn publish(&self, res: ApiResult<String>) {
        if let Ok(mut guard) = self.result.lock() {
            *guard = Some(res);
            self.cvar.notify_all();
        }
    }

    fn wait(&self) -> ApiResult<String> {
        let Ok(guard) = self.result.lock() else {
            return Err(ApiError::storage_unavailable(
                "log etag single-flight state poisoned; retry",
            ));
        };
        let Ok(done) = self.cvar.wait_while(guard, |slot| slot.is_none()) else {
            return Err(ApiError::storage_unavailable(
                "log etag single-flight waiter poisoned; retry",
            ));
        };
        done.clone().unwrap_or_else(|| {
            Err(ApiError::storage_unavailable(
                "log etag computation interrupted; retry",
            ))
        })
    }
}

struct LogHashLeaderGuard<'a> {
    cache: &'a LogEtagCache,
    key: LogEtagCacheKey,
    inflight: Arc<LogHashInflight>,
    finished: bool,
}

impl<'a> LogHashLeaderGuard<'a> {
    fn complete(mut self, res: &ApiResult<String>) {
        if let Ok(mut guard) = self.cache.inner.lock() {
            guard.in_flight.remove(&self.key);
            if let Ok(etag_hex) = res {
                insert_log_etag_locked(&mut guard, self.key.clone(), etag_hex.clone());
            }
        }
        self.finished = true;
        self.inflight.publish(res.clone());
    }
}

impl Drop for LogHashLeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            if let Ok(mut guard) = self.cache.inner.lock() {
                guard.in_flight.remove(&self.key);
            }
            self.inflight.publish(Err(ApiError::storage_unavailable(
                "log etag computation interrupted; retry",
            )));
        }
    }
}

fn insert_log_etag_locked(guard: &mut LogEtagCacheInner, key: LogEtagCacheKey, etag_hex: String) {
    if guard.entries.contains_key(&key) {
        guard.entries.insert(key.clone(), etag_hex);
        if let Some(pos) = guard.lru_order.iter().position(|k| k == &key)
            && let Some(item) = guard.lru_order.remove(pos)
        {
            guard.lru_order.push_back(item);
        }
        return;
    }
    while guard.entries.len() >= guard.capacity {
        if let Some(oldest) = guard.lru_order.pop_front() {
            guard.entries.remove(&oldest);
        } else {
            break;
        }
    }
    guard.lru_order.push_back(key.clone());
    guard.entries.insert(key, etag_hex);
}

struct LogEtagCacheInner {
    capacity: usize,
    entries: HashMap<LogEtagCacheKey, String>,
    lru_order: VecDeque<LogEtagCacheKey>,
    in_flight: HashMap<LogEtagCacheKey, Arc<LogHashInflight>>,
}

/// Bounded LRU strong-ETag (`sha256`) cache with single-flight miss coalescing keyed by
/// `(logs_root, relative_name, st_dev, st_ino, size, mtime_sec, mtime_nsec, st_ctime, st_ctime_nsec)`.
///
/// Validates `fstat` in O(1) on repeated `Range` downloads of unchanged `/api/v1/logs/{name}` files
/// and deduplicates concurrent cache-miss SHA-256 scans (`API-07`).
pub struct LogEtagCache {
    inner: Mutex<LogEtagCacheInner>,
    hits: AtomicU64,
    misses: AtomicU64,
    coalesced: AtomicU64,
}

impl Default for LogEtagCache {
    fn default() -> Self {
        Self::new(DEFAULT_LOG_ETAG_CACHE_CAPACITY)
    }
}

impl LogEtagCache {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Mutex::new(LogEtagCacheInner {
                capacity: cap,
                entries: HashMap::with_capacity(cap),
                lru_order: VecDeque::with_capacity(cap),
                in_flight: HashMap::new(),
            }),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            coalesced: AtomicU64::new(0),
        }
    }

    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    pub fn coalesced(&self) -> u64 {
        self.coalesced.load(Ordering::Relaxed)
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.entries.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn get_or_compute(
        &self,
        key: LogEtagCacheKey,
        compute: impl FnOnce() -> ApiResult<String>,
    ) -> ApiResult<String> {
        let leader = {
            let mut guard = self.inner.lock().map_err(|_| {
                ApiError::internal("state_poisoned", "log etag cache mutex poisoned")
            })?;
            if let Some(digest) = guard.entries.get(&key).cloned() {
                if let Some(pos) = guard.lru_order.iter().position(|k| k == &key)
                    && let Some(item) = guard.lru_order.remove(pos)
                {
                    guard.lru_order.push_back(item);
                }
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(digest);
            }
            if let Some(inflight) = guard.in_flight.get(&key).cloned() {
                self.coalesced.fetch_add(1, Ordering::Relaxed);
                drop(guard);
                return inflight.wait();
            }
            let inflight = LogHashInflight::new();
            guard.in_flight.insert(key.clone(), Arc::clone(&inflight));
            self.misses.fetch_add(1, Ordering::Relaxed);
            LogHashLeaderGuard {
                cache: self,
                key,
                inflight,
                finished: false,
            }
        };

        let res = compute();
        leader.complete(&res);
        res
    }
}

fn default_log_etag_cache() -> &'static LogEtagCache {
    static CACHE: OnceLock<LogEtagCache> = OnceLock::new();
    CACHE.get_or_init(LogEtagCache::default)
}

#[derive(Debug, Clone)]
struct CompletedDeleteReplay {
    canonical_body: Arc<[u8]>,
    outcome: CommandOutcome,
    expires_at: Instant,
}

struct InFlightDelete {
    canonical_body: Arc<[u8]>,
    rx: watch::Receiver<Option<ApiResult<CommandOutcome>>>,
}

struct ArtifactDeleteGateInner {
    max_in_flight_deletes: usize,
    active_downloads: HashMap<String, usize>,
    deleting_sessions: HashSet<String>,
    completed_replays: HashMap<(String, String), CompletedDeleteReplay>,
    completed_order: VecDeque<(String, String)>,
    in_flight_deletes: HashMap<(String, String), InFlightDelete>,
}

/// Per-session artifact download vs. `deleteSessions` coordination gate with
/// idempotency replay and in-flight duplicate retry coalescing.
pub struct ArtifactDeleteGate {
    inner: Mutex<ArtifactDeleteGateInner>,
}

impl Default for ArtifactDeleteGate {
    fn default() -> Self {
        Self::new()
    }
}

/// RAII per-session download lease held while streaming a session artifact.
pub struct SessionDownloadLease {
    gate: Arc<ArtifactDeleteGate>,
    session_id: String,
}

impl Drop for SessionDownloadLease {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.gate.inner.lock()
            && let Some(count) = guard.active_downloads.get_mut(&self.session_id)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.active_downloads.remove(&self.session_id);
            }
        }
    }
}

pub(crate) enum DeleteReplayLookup {
    Replay(CommandOutcome),
    Coalesce(watch::Receiver<Option<ApiResult<CommandOutcome>>>),
    Miss,
}

pub(crate) enum DeleteBeginResult {
    Replay(CommandOutcome),
    Coalesce(watch::Receiver<Option<ApiResult<CommandOutcome>>>),
    Execute(
        DeleteExecutionGuard,
        watch::Receiver<Option<ApiResult<CommandOutcome>>>,
    ),
}

pub(crate) struct DeleteExecutionGuard {
    gate: Arc<ArtifactDeleteGate>,
    idem_key: (String, String),
    canonical_body: Arc<[u8]>,
    target_sids: Vec<String>,
    cache_completed: bool,
    tx: Option<watch::Sender<Option<ApiResult<CommandOutcome>>>>,
}

impl DeleteExecutionGuard {
    pub(crate) fn finish(mut self, result: &ApiResult<CommandOutcome>) {
        if let Ok(mut guard) = self.gate.inner.lock() {
            for sid in &self.target_sids {
                guard.deleting_sessions.remove(sid);
            }
            guard.in_flight_deletes.remove(&self.idem_key);
            if self.cache_completed
                && let Ok(outcome) = result
            {
                while guard.completed_replays.len() >= DELETE_REPLAY_CACHE_CAPACITY {
                    if let Some(oldest) = guard.completed_order.pop_front() {
                        guard.completed_replays.remove(&oldest);
                    } else {
                        break;
                    }
                }
                guard.completed_order.push_back(self.idem_key.clone());
                guard.completed_replays.insert(
                    self.idem_key.clone(),
                    CompletedDeleteReplay {
                        canonical_body: self.canonical_body.clone(),
                        outcome: outcome.clone(),
                        expires_at: Instant::now() + DELETE_REPLAY_TTL,
                    },
                );
            }
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(result.clone()));
        }
    }
}

impl Drop for DeleteExecutionGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            if let Ok(mut guard) = self.gate.inner.lock() {
                for sid in &self.target_sids {
                    guard.deleting_sessions.remove(sid);
                }
                guard.in_flight_deletes.remove(&self.idem_key);
            }
            let _ = tx.send(Some(Err(ApiError::service_unavailable(
                "delete_interrupted",
                "in-flight session deletion was interrupted; retry",
            )
            .with_header("Retry-After", "1"))));
        }
    }
}

impl ArtifactDeleteGate {
    pub fn new() -> Self {
        Self::with_max_in_flight(DEFAULT_MAX_IN_FLIGHT_DELETES)
    }

    pub fn with_max_in_flight(max_in_flight_deletes: usize) -> Self {
        Self {
            inner: Mutex::new(ArtifactDeleteGateInner {
                max_in_flight_deletes: max_in_flight_deletes.max(1),
                active_downloads: HashMap::new(),
                deleting_sessions: HashSet::new(),
                completed_replays: HashMap::new(),
                completed_order: VecDeque::new(),
                in_flight_deletes: HashMap::new(),
            }),
        }
    }

    /// Acquire a per-session download lease for `session_id`, failing with `409 session_deleting`
    /// if `session_id` is currently being deleted (never returning a fake `423 capture_busy`).
    pub fn try_acquire_download(
        self: &Arc<Self>,
        session_id: &str,
    ) -> ApiResult<SessionDownloadLease> {
        let mut guard = self.inner.lock().map_err(|_| {
            ApiError::internal("state_poisoned", "artifact delete gate mutex poisoned")
        })?;
        if guard.deleting_sessions.contains(session_id) {
            return Err(ApiError::conflict(
                "session_deleting",
                "session is currently being deleted",
            )
            .with_retryable(false)
            .with_error_code_header());
        }
        *guard
            .active_downloads
            .entry(session_id.to_owned())
            .or_insert(0) += 1;
        Ok(SessionDownloadLease {
            gate: Arc::clone(self),
            session_id: session_id.to_owned(),
        })
    }

    pub fn active_download_count(&self, session_id: &str) -> usize {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.active_downloads.get(session_id).copied())
            .unwrap_or(0)
    }

    pub(crate) fn lookup_replay_or_inflight(
        &self,
        principal_id: &str,
        idempotency_key: &str,
        canonical_body: &[u8],
        consult_completed_cache: bool,
    ) -> ApiResult<DeleteReplayLookup> {
        let mut guard = self.inner.lock().map_err(|_| {
            ApiError::internal("state_poisoned", "artifact delete gate mutex poisoned")
        })?;
        prune_expired_replays(&mut guard);
        let key = (principal_id.to_owned(), idempotency_key.to_owned());
        if consult_completed_cache && let Some(done) = guard.completed_replays.get(&key) {
            if done.canonical_body.as_ref() == canonical_body {
                let mut replayed = done.outcome.clone();
                replayed.replayed = true;
                return Ok(DeleteReplayLookup::Replay(replayed));
            }
            return Err(ApiError::conflict(
                "idempotency_conflict",
                "Idempotency-Key reused with different request payload",
            )
            .with_error_code_header());
        }
        if let Some(inflight) = guard.in_flight_deletes.get(&key) {
            if inflight.canonical_body.as_ref() == canonical_body {
                return Ok(DeleteReplayLookup::Coalesce(inflight.rx.clone()));
            }
            return Err(ApiError::conflict(
                "idempotency_conflict",
                "Idempotency-Key reused with different request payload",
            )
            .with_error_code_header());
        }
        Ok(DeleteReplayLookup::Miss)
    }

    pub(crate) fn try_begin_delete(
        self: &Arc<Self>,
        principal_id: &str,
        idempotency_key: &str,
        canonical_body: Vec<u8>,
        target_sids: &[String],
        cache_completed: bool,
    ) -> ApiResult<DeleteBeginResult> {
        let mut guard = self.inner.lock().map_err(|_| {
            ApiError::internal("state_poisoned", "artifact delete gate mutex poisoned")
        })?;
        prune_expired_replays(&mut guard);
        let key = (principal_id.to_owned(), idempotency_key.to_owned());
        if cache_completed && let Some(done) = guard.completed_replays.get(&key) {
            if done.canonical_body.as_ref() == canonical_body.as_slice() {
                let mut replayed = done.outcome.clone();
                replayed.replayed = true;
                return Ok(DeleteBeginResult::Replay(replayed));
            }
            return Err(ApiError::conflict(
                "idempotency_conflict",
                "Idempotency-Key reused with different request payload",
            )
            .with_error_code_header());
        }
        if let Some(inflight) = guard.in_flight_deletes.get(&key) {
            if inflight.canonical_body.as_ref() == canonical_body.as_slice() {
                return Ok(DeleteBeginResult::Coalesce(inflight.rx.clone()));
            }
            return Err(ApiError::conflict(
                "idempotency_conflict",
                "Idempotency-Key reused with different request payload",
            )
            .with_error_code_header());
        }

        if guard.in_flight_deletes.len() >= guard.max_in_flight_deletes {
            return Err(ApiError::service_unavailable(
                "delete_capacity_exhausted",
                "too many concurrent session deletions in flight; retry later",
            )
            .with_header("Retry-After", "1")
            .with_error_code_header());
        }

        for sid in target_sids {
            if guard.active_downloads.get(sid).copied().unwrap_or(0) > 0 {
                return Err(ApiError::conflict(
                    "open_downloads",
                    "cannot delete sessions while artifact downloads are open",
                )
                .with_retryable(true)
                .with_error_code_header());
            }
        }
        for sid in target_sids {
            if guard.deleting_sessions.contains(sid) {
                return Err(ApiError::conflict(
                    "session_deleting",
                    "session is already being deleted by an active request",
                )
                .with_retryable(true)
                .with_error_code_header());
            }
        }

        for sid in target_sids {
            guard.deleting_sessions.insert(sid.clone());
        }
        let shared_body: Arc<[u8]> = Arc::from(canonical_body);
        let (tx, rx) = watch::channel(None);
        guard.in_flight_deletes.insert(
            key.clone(),
            InFlightDelete {
                canonical_body: Arc::clone(&shared_body),
                rx: rx.clone(),
            },
        );
        Ok(DeleteBeginResult::Execute(
            DeleteExecutionGuard {
                gate: Arc::clone(self),
                idem_key: key,
                canonical_body: shared_body,
                target_sids: target_sids.to_vec(),
                cache_completed,
                tx: Some(tx),
            },
            rx,
        ))
    }
}

fn prune_expired_replays(guard: &mut ArtifactDeleteGateInner) {
    let now = Instant::now();
    while let Some(front) = guard.completed_order.front() {
        let expired = guard
            .completed_replays
            .get(front)
            .is_none_or(|entry| entry.expires_at <= now);
        if expired {
            if let Some(key) = guard.completed_order.pop_front() {
                guard.completed_replays.remove(&key);
            }
        } else {
            break;
        }
    }
}

/// Compute the next 4 KiB page-aligned `[adv_off, adv_off + adv_len)` range eligible for
/// `POSIX_FADV_DONTNEED` so pages straddling unaligned `Range` or partial `pread` chunk
/// boundaries are never skipped. When `reached_eof` is true, `adv_len == 0` evicts through EOF.
pub fn compute_page_aligned_dontneed(
    evicted_until: u64,
    new_cursor: u64,
    reached_eof: bool,
) -> Option<(i64, i64, u64)> {
    if reached_eof {
        if new_cursor > evicted_until
            && let Ok(adv_off) = i64::try_from(evicted_until)
        {
            return Some((adv_off, 0, new_cursor));
        }
        return None;
    }
    let aligned_end = new_cursor & !(PAGE_BYTES - 1);
    if aligned_end > evicted_until {
        let len = aligned_end - evicted_until;
        if let (Ok(adv_off), Ok(adv_len)) = (i64::try_from(evicted_until), i64::try_from(len)) {
            return Some((adv_off, adv_len, aligned_end));
        }
    }
    None
}

/// Backing byte source for an opened downloadable representation (artifact or log file).
pub enum DownloadSource {
    /// Regular file descriptor streamed asynchronously with `pread` + `posix_fadvise`.
    File(Arc<File>),
    /// Immutable in-memory byte slice (used by mock backends or small pre-verified payloads).
    Memory(Bytes),
}

/// Metadata and handle for an opened immutable artifact or diagnostic log file.
pub struct OpenRepresentation {
    pub content_type: String,
    pub etag: String,
    pub size: u64,
    pub content_disposition: Option<String>,
    pub source: DownloadSource,
    pub lease_guard: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

impl OpenRepresentation {
    pub fn from_memory(
        content_type: impl Into<String>,
        etag: impl Into<String>,
        bytes: Bytes,
    ) -> Self {
        let size = bytes.len() as u64;
        Self {
            content_type: content_type.into(),
            etag: etag.into(),
            size,
            content_disposition: None,
            source: DownloadSource::Memory(bytes),
            lease_guard: None,
        }
    }

    pub fn from_file(
        content_type: impl Into<String>,
        etag: impl Into<String>,
        file: File,
        size: u64,
    ) -> Self {
        Self {
            content_type: content_type.into(),
            etag: etag.into(),
            size,
            content_disposition: None,
            source: DownloadSource::File(Arc::new(file)),
            lease_guard: None,
        }
    }

    pub fn with_content_disposition(mut self, value: impl Into<String>) -> Self {
        self.content_disposition = Some(value.into());
        self
    }

    /// Attach an opaque RAII open-handle lease (e.g. `VolumeHandleLease`) held until HTTP
    /// streaming finishes or the client disconnects.
    pub fn with_lease_guard<T: Send + Sync + 'static>(mut self, guard: T) -> Self {
        self.lease_guard = Some(Arc::new(guard));
        self
    }
}

/// Resolved HTTP range selection ready to stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedRange {
    pub status: u16,
    pub offset: u64,
    pub length: u64,
    pub content_range: Option<ByteRange>,
}

/// Resolve `Range` and `If-Range` headers against `representation` according to RFC 9110.
pub fn resolve_range_selection(
    range_header: Option<&str>,
    range_is_single: bool,
    if_range_header: Option<&str>,
    if_range_is_single: bool,
    representation: &OpenRepresentation,
    head: bool,
) -> ApiResult<ResolvedRange> {
    if head {
        return Ok(ResolvedRange {
            status: 200,
            offset: 0,
            length: representation.size,
            content_range: None,
        });
    }
    if !range_is_single {
        return Err(ApiError::range_not_satisfiable(
            representation.size,
            "multiple Range headers are not supported",
        ));
    }
    let apply_range =
        if_range_allows_partial(if_range_header, if_range_is_single, &representation.etag);
    if !apply_range || range_header.is_none() {
        return Ok(ResolvedRange {
            status: 200,
            offset: 0,
            length: representation.size,
            content_range: None,
        });
    }
    let parsed = parse_single_range(range_header, representation.size).map_err(|err| {
        ApiError::range_not_satisfiable(err.complete_size, "requested byte range is unsatisfiable")
    })?;
    match parsed {
        None => Ok(ResolvedRange {
            status: 200,
            offset: 0,
            length: representation.size,
            content_range: None,
        }),
        Some(range) => Ok(ResolvedRange {
            status: 206,
            offset: range.first,
            length: range.length(),
            content_range: Some(range),
        }),
    }
}

/// Streaming lifecycle, cancellation, and throughput-floor controls for download bodies
/// (`API-01`, `API-03`, `API-09`).
pub struct DownloadStreamOptions {
    pub lease_guard: Option<Arc<dyn std::any::Any + Send + Sync>>,
    pub range_reaches_file_eof: bool,
    pub shutdown_rx: Option<watch::Receiver<bool>>,
    pub capture_active_rx: Option<watch::Receiver<bool>>,
    pub task_guard: Option<TaskGuard>,
    pub stall_timeout: Duration,
    pub min_bytes_per_sec: u64,
}

impl Default for DownloadStreamOptions {
    fn default() -> Self {
        Self {
            lease_guard: None,
            range_reaches_file_eof: false,
            shutdown_rx: None,
            capture_active_rx: None,
            task_guard: None,
            stall_timeout: DEFAULT_DOWNLOAD_STALL_TIMEOUT,
            min_bytes_per_sec: DEFAULT_DOWNLOAD_MIN_BYTES_PER_SEC,
        }
    }
}

/// Build an async streaming `axum::body::Body` over `[offset, offset + length)` using
/// 256 KiB–1 MiB page-aligned chunks and `posix_fadvise` sequential/dontneed hints.
///
/// The download semaphore `permit` is held until streaming finishes or the client disconnects.
pub fn stream_download_body(
    source: DownloadSource,
    offset: u64,
    length: u64,
    chunk_bytes: usize,
    permit: OwnedSemaphorePermit,
) -> axum::body::Body {
    stream_download_body_inner(
        source,
        offset,
        length,
        chunk_bytes,
        permit,
        None,
        None,
        DownloadStreamOptions::default(),
    )
}

/// Build an async streaming `axum::body::Body` holding `permit` and an optional opaque
/// backend open-handle lease guard until streaming finishes or the client disconnects.
pub fn stream_download_body_with_guard(
    source: DownloadSource,
    offset: u64,
    length: u64,
    chunk_bytes: usize,
    permit: OwnedSemaphorePermit,
    lease_guard: Option<Arc<dyn std::any::Any + Send + Sync>>,
    range_reaches_file_eof: bool,
) -> axum::body::Body {
    stream_download_body_inner(
        source,
        offset,
        length,
        chunk_bytes,
        permit,
        None,
        None,
        DownloadStreamOptions {
            lease_guard,
            range_reaches_file_eof,
            ..DownloadStreamOptions::default()
        },
    )
}

/// Build an async streaming `axum::body::Body` holding both `permit` and an optional
/// shared artifact-delete read lease until streaming finishes or the client disconnects.
pub fn stream_download_body_with_lease(
    source: DownloadSource,
    offset: u64,
    length: u64,
    chunk_bytes: usize,
    permit: OwnedSemaphorePermit,
    delete_lease: Option<OwnedRwLockReadGuard<()>>,
) -> axum::body::Body {
    stream_download_body_inner(
        source,
        offset,
        length,
        chunk_bytes,
        permit,
        delete_lease,
        None,
        DownloadStreamOptions::default(),
    )
}

/// Build an async streaming `axum::body::Body` holding `permit` and an optional
/// per-session [`SessionDownloadLease`] until streaming finishes or the client disconnects.
pub fn stream_download_body_with_session_lease(
    source: DownloadSource,
    offset: u64,
    length: u64,
    chunk_bytes: usize,
    permit: OwnedSemaphorePermit,
    session_lease: Option<SessionDownloadLease>,
) -> axum::body::Body {
    stream_download_body_inner(
        source,
        offset,
        length,
        chunk_bytes,
        permit,
        None,
        session_lease,
        DownloadStreamOptions::default(),
    )
}

/// Build an async streaming `axum::body::Body` holding `permit`, `session_lease`, and an
/// optional opaque backend open-handle lease guard until streaming finishes or disconnects.
#[allow(clippy::too_many_arguments)]
pub fn stream_download_body_with_session_and_guard(
    source: DownloadSource,
    offset: u64,
    length: u64,
    chunk_bytes: usize,
    permit: OwnedSemaphorePermit,
    session_lease: Option<SessionDownloadLease>,
    lease_guard: Option<Arc<dyn std::any::Any + Send + Sync>>,
    range_reaches_file_eof: bool,
) -> axum::body::Body {
    stream_download_body_inner(
        source,
        offset,
        length,
        chunk_bytes,
        permit,
        None,
        session_lease,
        DownloadStreamOptions {
            lease_guard,
            range_reaches_file_eof,
            ..DownloadStreamOptions::default()
        },
    )
}

/// Build an async streaming `axum::body::Body` with full per-IP permit, task-tracker, shutdown,
/// capture-active abort, and rolling throughput-floor controls (`API-01`, `API-03`, `API-09`).
pub fn stream_download_body_with_options<P: Send + 'static>(
    source: DownloadSource,
    offset: u64,
    length: u64,
    chunk_bytes: usize,
    permit: P,
    session_lease: Option<SessionDownloadLease>,
    options: DownloadStreamOptions,
) -> axum::body::Body {
    stream_download_body_inner(
        source,
        offset,
        length,
        chunk_bytes,
        permit,
        None,
        session_lease,
        options,
    )
}

async fn wait_optional_watch_true(rx: &mut Option<watch::Receiver<bool>>) {
    match rx {
        Some(r) => crate::sse::wait_for_shutdown(r).await,
        None => std::future::pending::<()>().await,
    }
}

fn watch_is_true(rx: &Option<watch::Receiver<bool>>) -> bool {
    rx.as_ref().is_some_and(|r| *r.borrow())
}

struct RollingThroughputTracker {
    window_start: Instant,
    window_consumed_start: u64,
    stall_timeout: Duration,
    min_bytes_per_sec: u64,
    armed: bool,
}

impl RollingThroughputTracker {
    fn new(stall_timeout: Duration, min_bytes_per_sec: u64) -> Self {
        Self {
            window_start: Instant::now(),
            window_consumed_start: 0,
            stall_timeout: stall_timeout.max(Duration::from_millis(20)),
            min_bytes_per_sec,
            armed: false,
        }
    }

    /// Check whether the consumer has sustained at least `min_bytes_per_sec` over the last
    /// `stall_timeout` window once backpressure or multi-chunk streaming engages.
    fn check(&mut self, consumed_now: u64) -> bool {
        if self.min_bytes_per_sec == 0 {
            return true;
        }
        if !self.armed {
            self.armed = true;
            self.window_start = Instant::now();
            self.window_consumed_start = consumed_now;
            return true;
        }
        let elapsed = self.window_start.elapsed();
        if elapsed < self.stall_timeout {
            return true;
        }
        let delta = consumed_now.saturating_sub(self.window_consumed_start);
        let required = ((self.min_bytes_per_sec as f64) * elapsed.as_secs_f64()).floor() as u64;
        if delta < required.max(1) {
            return false;
        }
        self.window_start = Instant::now();
        self.window_consumed_start = consumed_now;
        true
    }
}

enum ChunkSendOutcome {
    Sent,
    ClosedOrShutdown,
    CaptureAborted,
    Stalled,
}

async fn send_chunk_bounded(
    tx: &tokio::sync::mpsc::Sender<Result<Bytes, io::Error>>,
    chunk: Bytes,
    shutdown_rx: &mut Option<watch::Receiver<bool>>,
    capture_active_rx: &mut Option<watch::Receiver<bool>>,
    stall_timeout: Duration,
) -> ChunkSendOutcome {
    if watch_is_true(shutdown_rx) {
        return ChunkSendOutcome::ClosedOrShutdown;
    }
    if watch_is_true(capture_active_rx) {
        return ChunkSendOutcome::CaptureAborted;
    }
    tokio::select! {
        biased;
        _ = wait_optional_watch_true(shutdown_rx) => ChunkSendOutcome::ClosedOrShutdown,
        _ = wait_optional_watch_true(capture_active_rx) => ChunkSendOutcome::CaptureAborted,
        _ = tokio::time::sleep(stall_timeout) => ChunkSendOutcome::Stalled,
        res = tx.send(Ok(chunk)) => {
            if res.is_ok() {
                ChunkSendOutcome::Sent
            } else {
                ChunkSendOutcome::ClosedOrShutdown
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn stream_download_body_inner<P: Send + 'static>(
    source: DownloadSource,
    offset: u64,
    length: u64,
    chunk_bytes: usize,
    permit: P,
    delete_lease: Option<OwnedRwLockReadGuard<()>>,
    session_lease: Option<SessionDownloadLease>,
    options: DownloadStreamOptions,
) -> axum::body::Body {
    let DownloadStreamOptions {
        lease_guard,
        range_reaches_file_eof,
        mut shutdown_rx,
        mut capture_active_rx,
        task_guard,
        stall_timeout,
        min_bytes_per_sec,
    } = options;
    let stall_timeout = stall_timeout.max(Duration::from_millis(20));

    if length == 0 {
        drop(source);
        drop(lease_guard);
        drop(session_lease);
        drop(delete_lease);
        drop(permit);
        drop(task_guard);
        return axum::body::Body::empty();
    }
    let chunk_size = aligned_io_capacity(chunk_bytes.max(DEFAULT_IO_BUFFER_BYTES));
    let bytes_consumed = Arc::new(AtomicU64::new(0));
    match source {
        DownloadSource::Memory(bytes) => {
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, io::Error>>(4);
            let consumed_ref = Arc::clone(&bytes_consumed);
            tokio::spawn(async move {
                let _task_guard = task_guard;
                let _permit = permit;
                let _delete_lease = delete_lease;
                let _session_lease = session_lease;
                let _lease_guard = lease_guard;
                let mut throughput =
                    RollingThroughputTracker::new(stall_timeout, min_bytes_per_sec);
                let mut pos = offset as usize;
                let end = (offset.saturating_add(length) as usize).min(bytes.len());
                let mut chunks_sent: usize = 0;
                while pos < end {
                    if watch_is_true(&shutdown_rx) {
                        return;
                    }
                    if watch_is_true(&capture_active_rx) {
                        let _ = tx.try_send(Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "artifact download aborted: capture started",
                        )));
                        return;
                    }
                    if chunks_sent >= 4 && !throughput.check(consumed_ref.load(Ordering::Acquire)) {
                        let _ = tx.try_send(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "download throughput below minimum sustained floor",
                        )));
                        return;
                    }
                    let next_end = (pos + chunk_size).min(end);
                    let slice = bytes.slice(pos..next_end);
                    pos = next_end;
                    match send_chunk_bounded(
                        &tx,
                        slice,
                        &mut shutdown_rx,
                        &mut capture_active_rx,
                        stall_timeout,
                    )
                    .await
                    {
                        ChunkSendOutcome::Sent => {
                            chunks_sent += 1;
                        }
                        ChunkSendOutcome::ClosedOrShutdown => return,
                        ChunkSendOutcome::CaptureAborted => {
                            let _ = tx.try_send(Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "artifact download aborted: capture started",
                            )));
                            return;
                        }
                        ChunkSendOutcome::Stalled => {
                            let _ = tx.try_send(Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "download consumer stalled",
                            )));
                            return;
                        }
                    }
                }
            });
            axum::body::Body::from_stream(DownloadByteStream {
                rx,
                bytes_consumed,
                pool: None,
            })
        }
        DownloadSource::File(file) => {
            let (tx, rx) =
                tokio::sync::mpsc::channel::<Result<Bytes, io::Error>>(DOWNLOAD_CHANNEL_DEPTH);
            let pool_slots = length
                .div_ceil(chunk_size as u64)
                .min(DOWNLOAD_BUFFER_POOL_SLOTS as u64)
                .max(1) as usize;
            let buf_cap = if chunk_size <= DOWNLOAD_SLAB_BYTES {
                DOWNLOAD_SLAB_BYTES
            } else {
                length.min(chunk_size as u64) as usize
            };
            let pool = Arc::new(DownloadBufferPool::new(
                pool_slots,
                global_download_slab_pool(),
            ));
            let pool_for_stream = Arc::clone(&pool);
            let consumed_ref = Arc::clone(&bytes_consumed);
            let rt_handle = tokio::runtime::Handle::current();
            tokio::task::spawn_blocking(move || {
                // Reverse drop order: `file` closes FIRST, then `lease_guard` (`VolumeHandleLease`),
                // then `session_lease` (`SessionDownloadLease`), `delete_lease`, `permit`, and
                // finally `task_guard` (`API-03`).
                let _task_guard = task_guard;
                let _permit = permit;
                let _delete_lease = delete_lease;
                let _session_lease = session_lease;
                let _lease_guard = lease_guard;
                let file = file;
                if let (Ok(off_i64), Ok(len_i64)) = (i64::try_from(offset), i64::try_from(length)) {
                    let _ = fadvise_sequential(file.as_raw_fd(), off_i64, len_i64);
                }
                let mut throughput =
                    RollingThroughputTracker::new(stall_timeout, min_bytes_per_sec);
                let mut allocated_buffers: usize = 0;
                let mut chunks_sent: usize = 0;
                let mut cursor = offset;
                let mut remaining = length;
                let mut evicted_until = offset.div_ceil(PAGE_BYTES).saturating_mul(PAGE_BYTES);
                while remaining > 0 {
                    if tx.is_closed() || watch_is_true(&shutdown_rx) {
                        return;
                    }
                    if watch_is_true(&capture_active_rx) {
                        let _ = tx.try_send(Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "artifact download aborted: capture started",
                        )));
                        return;
                    }
                    if chunks_sent >= DOWNLOAD_CHANNEL_DEPTH
                        && !throughput.check(consumed_ref.load(Ordering::Acquire))
                    {
                        let _ = tx.try_send(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "download throughput below minimum sustained floor",
                        )));
                        return;
                    }
                    let want = (remaining.min(chunk_size as u64)) as usize;
                    let off_t = match libc::off_t::try_from(cursor) {
                        Ok(v) => v,
                        Err(_) => {
                            let _ = tx.try_send(Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "file offset overflow",
                            )));
                            return;
                        }
                    };
                    let buf_result = acquire_recycled_buffer(
                        &pool,
                        &mut allocated_buffers,
                        pool_slots,
                        buf_cap,
                        &tx,
                        &shutdown_rx,
                        &capture_active_rx,
                        stall_timeout,
                        &mut throughput,
                        &consumed_ref,
                    );
                    let mut buf = match buf_result {
                        BufferAcquireOutcome::Ready(buf) => buf,
                        BufferAcquireOutcome::ClosedOrShutdown => return,
                        BufferAcquireOutcome::CaptureAborted => {
                            let _ = tx.try_send(Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "artifact download aborted: capture started",
                            )));
                            return;
                        }
                        BufferAcquireOutcome::Stalled => {
                            let _ = tx.try_send(Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "download consumer stalled waiting for buffer recycle",
                            )));
                            return;
                        }
                    };
                    if buf.len() < want {
                        buf.resize_with(want, MaybeUninit::uninit);
                    }
                    let mut filled = 0;
                    while filled < want {
                        if watch_is_true(&shutdown_rx) || watch_is_true(&capture_active_rx) {
                            let _ = tx.try_send(Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "artifact download aborted",
                            )));
                            return;
                        }
                        let Some(cur_off) = libc::off_t::try_from(filled)
                            .ok()
                            .and_then(|f| off_t.checked_add(f))
                        else {
                            let _ = tx.try_send(Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "file offset overflow",
                            )));
                            return;
                        };
                        match pread_uninit_retry(file.as_raw_fd(), &mut buf[filled..want], cur_off)
                        {
                            Ok(0) => break,
                            Ok(n) => filled += n,
                            Err(err) => {
                                let _ = tx.try_send(Err(err));
                                return;
                            }
                        }
                    }
                    if filled == 0 {
                        let _ = tx.try_send(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "file truncated during download stream",
                        )));
                        return;
                    }
                    let n = filled as u64;
                    let new_cursor = cursor.saturating_add(n);
                    let next_remaining = remaining.saturating_sub(n);
                    let reached_eof = next_remaining == 0 && range_reaches_file_eof;
                    if let Some((adv_off, adv_len, updated_evicted)) =
                        compute_page_aligned_dontneed(evicted_until, new_cursor, reached_eof)
                    {
                        let _ = fadvise_dontneed(file.as_raw_fd(), adv_off, adv_len);
                        evicted_until = updated_evicted;
                    }
                    cursor = new_cursor;
                    remaining = next_remaining;
                    let chunk = Bytes::from_owner(RecycledDownloadBuf {
                        buf: Some(buf),
                        len: filled,
                        pool: Arc::clone(&pool),
                    });
                    match rt_handle.block_on(send_chunk_bounded(
                        &tx,
                        chunk,
                        &mut shutdown_rx,
                        &mut capture_active_rx,
                        stall_timeout,
                    )) {
                        ChunkSendOutcome::Sent => {
                            chunks_sent += 1;
                        }
                        ChunkSendOutcome::ClosedOrShutdown => return,
                        ChunkSendOutcome::CaptureAborted => {
                            let _ = tx.try_send(Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "artifact download aborted: capture started",
                            )));
                            return;
                        }
                        ChunkSendOutcome::Stalled => {
                            let _ = tx.try_send(Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "download consumer stalled",
                            )));
                            return;
                        }
                    }
                }
            });
            axum::body::Body::from_stream(DownloadByteStream {
                rx,
                bytes_consumed,
                pool: Some(pool_for_stream),
            })
        }
    }
}

/// Process-wide bounded slab cache of pre-sized `256 KiB` uninitialized download buffers
/// shared across all active and sequential HTTP download / Range streams (`R2-API-12`).
struct GlobalDownloadSlabPool {
    max_retained: usize,
    slab_bytes: usize,
    free: Mutex<Vec<Vec<MaybeUninit<u8>>>>,
    hits: AtomicU64,
    allocs: AtomicU64,
}

impl GlobalDownloadSlabPool {
    fn new(max_retained: usize, slab_bytes: usize) -> Self {
        Self {
            max_retained,
            slab_bytes,
            free: Mutex::new(Vec::with_capacity(max_retained)),
            hits: AtomicU64::new(0),
            allocs: AtomicU64::new(0),
        }
    }

    fn checkout(&self, min_cap: usize) -> Vec<MaybeUninit<u8>> {
        if min_cap <= self.slab_bytes
            && let Ok(mut guard) = self.free.lock()
            && let Some(buf) = guard.pop()
        {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return buf;
        }
        self.allocs.fetch_add(1, Ordering::Relaxed);
        let target = min_cap.max(self.slab_bytes);
        let mut buf = Vec::<MaybeUninit<u8>>::with_capacity(target);
        // SAFETY: `MaybeUninit<u8>` requires no initialization; `pread_uninit_retry` initializes
        // `0..filled` before any slice is exposed as `&[u8]`.
        unsafe {
            buf.set_len(target);
        }
        buf
    }

    fn checkin_batch(&self, buffers: Vec<Vec<MaybeUninit<u8>>>) {
        let Ok(mut guard) = self.free.lock() else {
            return;
        };
        for buf in buffers {
            if buf.capacity() == self.slab_bytes
                && buf.len() == self.slab_bytes
                && guard.len() < self.max_retained
            {
                guard.push(buf);
            }
        }
    }

    #[cfg(test)]
    fn stats(&self) -> (u64, u64, usize) {
        let retained = self.free.lock().map(|g| g.len()).unwrap_or(0);
        (
            self.hits.load(Ordering::Relaxed),
            self.allocs.load(Ordering::Relaxed),
            retained,
        )
    }
}

fn global_download_slab_pool() -> &'static GlobalDownloadSlabPool {
    static POOL: OnceLock<GlobalDownloadSlabPool> = OnceLock::new();
    POOL.get_or_init(|| {
        GlobalDownloadSlabPool::new(GLOBAL_DOWNLOAD_SLAB_POOL_CAPACITY, DOWNLOAD_SLAB_BYTES)
    })
}

fn pread_uninit_retry(
    fd: std::os::fd::RawFd,
    buf: &mut [MaybeUninit<u8>],
    offset: libc::off_t,
) -> io::Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    loop {
        // SAFETY: `fd` is a valid open regular file descriptor owned by `Arc<File>`, and
        // `buf.as_mut_ptr()` points to `buf.len()` writable bytes. The kernel writes `rc`
        // bytes starting at `buf.as_mut_ptr()`, initializing `buf[..rc]` on success.
        let rc = unsafe { libc::pread(fd, buf.as_mut_ptr().cast(), buf.len(), offset) };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

struct DownloadBufferPool {
    free: Mutex<Vec<Vec<MaybeUninit<u8>>>>,
    available: Condvar,
    global: &'static GlobalDownloadSlabPool,
}

impl DownloadBufferPool {
    fn new(capacity: usize, global: &'static GlobalDownloadSlabPool) -> Self {
        Self {
            free: Mutex::new(Vec::with_capacity(capacity)),
            available: Condvar::new(),
            global,
        }
    }
}

impl Drop for DownloadBufferPool {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.free.lock() {
            let drained = std::mem::take(&mut *guard);
            drop(guard);
            self.global.checkin_batch(drained);
        }
    }
}

struct RecycledDownloadBuf {
    buf: Option<Vec<MaybeUninit<u8>>>,
    len: usize,
    pool: Arc<DownloadBufferPool>,
}

impl AsRef<[u8]> for RecycledDownloadBuf {
    fn as_ref(&self) -> &[u8] {
        match self.buf.as_deref() {
            Some(slice) => {
                let len = self.len.min(slice.len());
                // SAFETY: `pread_uninit_retry` initialized `slice[..self.len]` before
                // constructing `RecycledDownloadBuf`.
                unsafe { std::slice::from_raw_parts(slice.as_ptr().cast::<u8>(), len) }
            }
            None => &[],
        }
    }
}

impl Drop for RecycledDownloadBuf {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take()
            && let Ok(mut guard) = self.pool.free.lock()
        {
            guard.push(buf);
            self.pool.available.notify_one();
        }
    }
}

enum BufferAcquireOutcome {
    Ready(Vec<MaybeUninit<u8>>),
    ClosedOrShutdown,
    CaptureAborted,
    Stalled,
}

#[allow(clippy::too_many_arguments)]
fn acquire_recycled_buffer(
    pool: &DownloadBufferPool,
    allocated: &mut usize,
    max_slots: usize,
    buf_cap: usize,
    tx: &tokio::sync::mpsc::Sender<Result<Bytes, io::Error>>,
    shutdown_rx: &Option<watch::Receiver<bool>>,
    capture_active_rx: &Option<watch::Receiver<bool>>,
    stall_timeout: Duration,
    throughput: &mut RollingThroughputTracker,
    bytes_consumed: &AtomicU64,
) -> BufferAcquireOutcome {
    let deadline = Instant::now() + stall_timeout;
    loop {
        if tx.is_closed() || watch_is_true(shutdown_rx) {
            return BufferAcquireOutcome::ClosedOrShutdown;
        }
        if watch_is_true(capture_active_rx) {
            return BufferAcquireOutcome::CaptureAborted;
        }
        let Ok(mut guard) = pool.free.lock() else {
            return BufferAcquireOutcome::ClosedOrShutdown;
        };
        if let Some(buf) = guard.pop() {
            return BufferAcquireOutcome::Ready(buf);
        }
        if *allocated < max_slots {
            *allocated += 1;
            drop(guard);
            return BufferAcquireOutcome::Ready(pool.global.checkout(buf_cap));
        }
        let now = Instant::now();
        if now >= deadline || !throughput.check(bytes_consumed.load(Ordering::Acquire)) {
            return BufferAcquireOutcome::Stalled;
        }
        let step = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(50));
        let Ok((next_guard, _)) = pool.available.wait_timeout(guard, step) else {
            return BufferAcquireOutcome::ClosedOrShutdown;
        };
        drop(next_guard);
    }
}

struct DownloadByteStream {
    rx: tokio::sync::mpsc::Receiver<Result<Bytes, io::Error>>,
    bytes_consumed: Arc<AtomicU64>,
    pool: Option<Arc<DownloadBufferPool>>,
}

impl Drop for DownloadByteStream {
    fn drop(&mut self) {
        self.rx.close();
        if let Some(ref pool) = self.pool {
            pool.available.notify_all();
        }
    }
}

impl Stream for DownloadByteStream {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let poll = self.rx.poll_recv(cx);
        if let Poll::Ready(Some(Ok(ref bytes))) = poll {
            self.bytes_consumed
                .fetch_add(bytes.len() as u64, Ordering::AcqRel);
        }
        poll
    }
}

/// Safely open a regular diagnostic log file under `logs_root` using per-segment
/// `O_DIRECTORY | O_NOFOLLOW` traversal, rejecting symlinks, hidden dotfiles, hardlinks,
/// and path traversal. Uses the default bounded [`LogEtagCache`].
pub fn open_safe_log_file(logs_root: &Path, relative_name: &str) -> ApiResult<OpenRepresentation> {
    open_safe_log_file_with_cache(logs_root, relative_name, default_log_etag_cache())
}

/// Safely open a regular diagnostic log file under `logs_root`, validating `fstat` against
/// `etag_cache` in O(1) on unchanged files so `Range` requests do not re-hash the full file.
pub fn open_safe_log_file_with_cache(
    logs_root: &Path,
    relative_name: &str,
    etag_cache: &LogEtagCache,
) -> ApiResult<OpenRepresentation> {
    if !is_valid_log_name(relative_name) {
        return Err(ApiError::bad_request(
            "invalid diagnostic log path; traversal and hidden files are forbidden",
        ));
    }
    let mut current_dir = open_directory_safe(logs_root).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            ApiError::storage_unavailable("diagnostic logs directory is unavailable")
        } else {
            ApiError::storage_unavailable(format!("failed to open logs directory: {err}"))
        }
    })?;

    let segments: Vec<&str> = relative_name.split('/').collect();
    let Some((leaf, parents)) = segments.split_last() else {
        return Err(ApiError::bad_request("log path cannot be empty"));
    };

    for dir_name in parents {
        let c_name = CString::new(*dir_name)
            .map_err(|_| ApiError::bad_request("log path contains NUL byte"))?;
        current_dir = openat_retry(
            current_dir.as_raw_fd(),
            &c_name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
        .map_err(|err| map_log_open_error(err, relative_name))?;
    }

    let leaf_c =
        CString::new(*leaf).map_err(|_| ApiError::bad_request("log path contains NUL byte"))?;
    let expected = fstatat_nofollow(current_dir.as_raw_fd(), &leaf_c)
        .map_err(|err| map_log_open_error(err, relative_name))?;
    if (expected.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(ApiError::not_found("diagnostic log file not found"));
    }

    let file = openat_retry(
        current_dir.as_raw_fd(),
        &leaf_c,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
    )
    .map_err(|err| map_log_open_error(err, relative_name))?;
    let stat = fstat(file.as_raw_fd()).map_err(|err| map_log_open_error(err, relative_name))?;
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(ApiError::not_found("diagnostic log file not found"));
    }
    #[allow(clippy::useless_conversion)]
    if u64::from(stat.st_nlink) != 1 {
        return Err(ApiError::not_found(
            "diagnostic log file must not have hardlinks",
        ));
    }
    let size = u64::try_from(stat.st_size)
        .map_err(|_| ApiError::internal("invalid_source_state", "negative log file size"))?;

    #[allow(clippy::useless_conversion)]
    let cache_key = LogEtagCacheKey {
        logs_root: logs_root.to_path_buf(),
        relative_name: relative_name.to_owned(),
        st_dev: u64::from(stat.st_dev),
        st_ino: u64::from(stat.st_ino),
        size,
        mtime_sec: i64::from(stat.st_mtime),
        mtime_nsec: i64::from(stat.st_mtime_nsec),
        st_ctime: i64::from(stat.st_ctime),
        st_ctime_nsec: i64::from(stat.st_ctime_nsec),
    };

    let etag_hex = etag_cache.get_or_compute(cache_key, || {
        // Compute strong SHA-256 ETag matching OpenAPI `^"[0-9a-f]{64}"$` while evicting clean pages,
        // verifying post-read `fstat` so concurrently truncated/rotated logs never mismatch ETag vs size.
        let computed = sha256_fd(&file, size)?;
        let after =
            fstat(file.as_raw_fd()).map_err(|err| map_log_open_error(err, relative_name))?;
        let after_size = u64::try_from(after.st_size)
            .map_err(|_| ApiError::internal("invalid_source_state", "negative log file size"))?;
        if after.st_dev != stat.st_dev
            || after.st_ino != stat.st_ino
            || after_size != size
            || after.st_mtime != stat.st_mtime
            || after.st_mtime_nsec != stat.st_mtime_nsec
            || after.st_ctime != stat.st_ctime
            || after.st_ctime_nsec != stat.st_ctime_nsec
        {
            return Err(ApiError::storage_unavailable(
                "diagnostic log file changed concurrently during read; retry",
            ));
        }
        Ok(computed)
    })?;

    let etag = format!("\"{etag_hex}\"");
    let media_type = infer_log_media_type(relative_name);
    let safe_filename = leaf.replace('"', "");

    Ok(OpenRepresentation::from_file(media_type, etag, file, size)
        .with_content_disposition(format!("attachment; filename=\"{safe_filename}\"")))
}

struct GlobalSlabGuard<'a> {
    pool: &'a GlobalDownloadSlabPool,
    buf: Option<Vec<MaybeUninit<u8>>>,
}

impl<'a> GlobalSlabGuard<'a> {
    fn checkout(pool: &'a GlobalDownloadSlabPool, min_cap: usize) -> Self {
        Self {
            pool,
            buf: Some(pool.checkout(min_cap)),
        }
    }

    fn as_mut_slice(&mut self) -> &mut [MaybeUninit<u8>] {
        self.buf.as_deref_mut().unwrap_or(&mut [])
    }
}

impl Drop for GlobalSlabGuard<'_> {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take() {
            self.pool.checkin_batch(vec![buf]);
        }
    }
}

fn sha256_fd(file: &File, size: u64) -> ApiResult<String> {
    let fd = file.as_raw_fd();
    if let Ok(len_i64) = i64::try_from(size) {
        let _ = fadvise_sequential(fd, 0, len_i64);
    }
    let mut hasher = Sha256::new();
    let mut offset: u64 = 0;
    let mut evicted_until: u64 = 0;
    // API-07: Reuse pre-sized uninitialized 256 KiB slabs from `GlobalDownloadSlabPool`
    // instead of allocating and zero-initializing a fresh heap `Vec` on every cache miss.
    let mut slab = GlobalSlabGuard::checkout(global_download_slab_pool(), DOWNLOAD_SLAB_BYTES);
    let buf = slab.as_mut_slice();
    while offset < size {
        let want = (size - offset).min(buf.len() as u64) as usize;
        let off_t = libc::off_t::try_from(offset)
            .map_err(|_| ApiError::internal("invalid_source_state", "file offset overflow"))?;
        let n = pread_uninit_retry(fd, &mut buf[..want], off_t)
            .map_err(|err| ApiError::provider_failure(format!("read log file: {err}")))?;
        if n == 0 {
            return Err(ApiError::storage_unavailable(
                "diagnostic log file was truncated during read; retry",
            ));
        }
        // SAFETY: `pread_uninit_retry` initialized `buf[..n]` on `Ok(n)`.
        let initialized = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n) };
        hasher.update(initialized);
        offset = offset.saturating_add(n as u64);
        let reached_eof = offset >= size;
        if let Some((adv_off, adv_len, next_evicted)) =
            compute_page_aligned_dontneed(evicted_until, offset, reached_eof)
        {
            let _ = fadvise_dontneed(fd, adv_off, adv_len);
            evicted_until = next_evicted;
        }
    }
    if offset != size {
        return Err(ApiError::storage_unavailable(
            "diagnostic log file size changed during read; retry",
        ));
    }
    Ok(hex_encode(&hasher.finalize()))
}

fn map_log_open_error(err: io::Error, _name: &str) -> ApiError {
    match err.raw_os_error() {
        Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP) => {
            ApiError::not_found("diagnostic log file not found")
        }
        _ => ApiError::storage_unavailable(format!("failed to read diagnostic log: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::sync::Semaphore;

    #[test]
    fn sha256_fd_rejects_mid_read_file_truncation_with_503_storage_unavailable() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "miro-ego-log-trunc-{}-{unique}.log",
            std::process::id()
        ));
        std::fs::write(&path, b"short-payload").unwrap();
        let file = File::open(&path).unwrap();
        // Simulate pre-stat seeing 4096 bytes before concurrent O_TRUNC shrank the file to 13 bytes.
        let err = sha256_fd(&file, 4096).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.status_code, 503);
        assert_eq!(err.code, "storage_unavailable");
        assert!(err.retryable);
    }

    #[test]
    fn compute_page_aligned_dontneed_skips_tail_when_range_does_not_reach_eof() {
        // Partial Range download [0, 5000) of a larger file: `reached_eof == false`
        // must only evict full aligned pages [0, 4096) with len = 4096, never len = 0.
        assert_eq!(
            compute_page_aligned_dontneed(0, 100, false),
            None,
            "sub-page partial range must not emit len=0 DONTNEED"
        );
        assert_eq!(
            compute_page_aligned_dontneed(0, 5000, false),
            Some((0, 4096, 4096)),
            "partial range must emit explicit page-aligned length, not 0"
        );
        // Only when `reached_eof == true` (range reaches file EOF) is `adv_len = 0` emitted.
        assert_eq!(
            compute_page_aligned_dontneed(4096, 5000, true),
            Some((4096, 0, 5000))
        );
    }

    #[tokio::test]
    async fn stream_download_body_drops_file_before_lease_guard_and_handles_partial_range() {
        use futures_util::StreamExt;
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
        use tokio::sync::Semaphore;

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "miro-ego-drop-order-{}-{unique}.bin",
            std::process::id()
        ));
        std::fs::write(&path, vec![0x42_u8; 8192]).unwrap();
        let file = Arc::new(File::open(&path).unwrap());
        let weak_file = Arc::downgrade(&file);

        struct AssertFileDroppedBeforeGuard {
            weak_file: std::sync::Weak<File>,
            saw_file_already_dropped: Arc<AtomicBool>,
        }
        impl Drop for AssertFileDroppedBeforeGuard {
            fn drop(&mut self) {
                self.saw_file_already_dropped
                    .store(self.weak_file.strong_count() == 0, AtomicOrdering::Release);
            }
        }

        let saw_dropped = Arc::new(AtomicBool::new(false));
        let guard = Arc::new(AssertFileDroppedBeforeGuard {
            weak_file,
            saw_file_already_dropped: Arc::clone(&saw_dropped),
        });
        let sem = Arc::new(Semaphore::new(1));
        let permit = sem.acquire_owned().await.unwrap();

        let body = stream_download_body_with_guard(
            DownloadSource::File(file),
            0,
            100,
            4096,
            permit,
            Some(guard),
            false,
        );
        let mut stream = body.into_data_stream();
        let mut collected = Vec::new();
        while let Some(chunk) = stream.next().await {
            collected.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(collected.len(), 100);

        // Give the blocking task a moment to finish unwinding its stack locals after closing tx.
        for _ in 0..20 {
            if saw_dropped.load(AtomicOrdering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let _ = std::fs::remove_file(&path);
        assert!(
            saw_dropped.load(AtomicOrdering::Acquire),
            "Arc<File> must drop before lease_guard"
        );
    }

    #[test]
    fn log_etag_cache_misses_when_inode_changes_with_identical_size_and_mtime() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("miro-ego-log-ino-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("daemon.log");
        std::fs::write(&log_path, b"first-content-1234").unwrap();

        let cache = LogEtagCache::new(16);
        let rep1 = open_safe_log_file_with_cache(&dir, "daemon.log", &cache).unwrap();
        assert_eq!(cache.misses(), 1);
        assert_eq!(cache.hits(), 0);

        // Second read of same inode hits cache.
        let _rep1b = open_safe_log_file_with_cache(&dir, "daemon.log", &cache).unwrap();
        assert_eq!(cache.hits(), 1);

        // Replace with a new inode of the same size and mtime.
        let mtime = std::fs::metadata(&log_path).unwrap().modified().unwrap();
        let tmp_path = dir.join(".replacement.tmp");
        std::fs::write(&tmp_path, b"other-content-5678").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&tmp_path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        std::fs::rename(&tmp_path, &log_path).unwrap();

        let rep2 = open_safe_log_file_with_cache(&dir, "daemon.log", &cache).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(cache.misses(), 2, "new inode must miss ETag cache");
        assert_ne!(rep1.etag, rep2.etag);
    }

    #[test]
    fn artifact_delete_gate_caps_inflight_deletes_with_503_retry_after() {
        let gate = Arc::new(ArtifactDeleteGate::with_max_in_flight(1));
        let first = gate
            .try_begin_delete(
                "op-1",
                "del-key-1",
                b"body-1".to_vec(),
                &["sess-a".to_owned()],
                true,
            )
            .unwrap();
        let DeleteBeginResult::Execute(guard, _rx) = first else {
            panic!("expected DeleteBeginResult::Execute");
        };

        let err = gate
            .try_begin_delete(
                "op-1",
                "del-key-2",
                b"body-2".to_vec(),
                &["sess-b".to_owned()],
                true,
            )
            .err()
            .expect("second concurrent delete must fail with 503 when capacity=1");
        assert_eq!(err.status_code, 503);
        assert_eq!(err.code, "delete_capacity_exhausted");
        assert!(
            err.headers
                .iter()
                .flat_map(|v| v.iter())
                .any(|(k, v)| k.eq_ignore_ascii_case("Retry-After") && v == "1")
        );

        // Follower of the already in-flight key still coalesces cleanly even while full.
        let coalesce = gate
            .try_begin_delete(
                "op-1",
                "del-key-1",
                b"body-1".to_vec(),
                &["sess-a".to_owned()],
                true,
            )
            .unwrap();
        assert!(matches!(coalesce, DeleteBeginResult::Coalesce(_)));

        // Completing the first delete frees capacity for the next key.
        guard.finish(&Ok(CommandOutcome {
            status_code: 200,
            body: Some(serde_json::json!({"deleted_session_ids": ["sess-a"]})),
            replayed: false,
        }));
        let second = gate
            .try_begin_delete(
                "op-1",
                "del-key-2",
                b"body-2".to_vec(),
                &["sess-b".to_owned()],
                true,
            )
            .unwrap();
        assert!(matches!(second, DeleteBeginResult::Execute(_, _)));
    }

    #[tokio::test]
    async fn stream_download_body_recycles_file_chunk_buffers_and_preserves_bytes() {
        use futures_util::StreamExt;
        use std::collections::HashSet;

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "miro-ego-dl-pool-{}-{unique}.bin",
            std::process::id()
        ));
        // 10 chunks of 256 KiB = 2.5 MiB (> DOWNLOAD_BUFFER_POOL_SLOTS=6 so buffers must recycle).
        let chunk_bytes = 256 * 1024;
        let total_len = chunk_bytes * 10;
        let expected: Vec<u8> = (0..total_len).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &expected).unwrap();
        let file = Arc::new(File::open(&path).unwrap());

        let sem = Arc::new(Semaphore::new(1));
        let permit = sem.acquire_owned().await.unwrap();
        let body = stream_download_body(
            DownloadSource::File(file),
            0,
            total_len as u64,
            chunk_bytes,
            permit,
        );
        let mut stream = body.into_data_stream();
        let mut collected = Vec::with_capacity(total_len);
        let mut unique_ptrs = HashSet::new();
        let mut chunk_count = 0usize;
        while let Some(chunk) = stream.next().await {
            let bytes = chunk.unwrap();
            unique_ptrs.insert(bytes.as_ptr() as usize);
            collected.extend_from_slice(&bytes);
            chunk_count += 1;
        }
        let _ = std::fs::remove_file(&path);
        assert_eq!(collected, expected);
        assert_eq!(chunk_count, 10);
        assert!(
            unique_ptrs.len() <= DOWNLOAD_BUFFER_POOL_SLOTS,
            "expected recycled buffers <= {DOWNLOAD_BUFFER_POOL_SLOTS}, got {} distinct pointers across {chunk_count} chunks",
            unique_ptrs.len()
        );
    }

    #[tokio::test]
    async fn global_download_slab_pool_reuses_slabs_across_sequential_downloads_within_cap() {
        use futures_util::StreamExt;

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "miro-ego-global-slab-{}-{unique}.bin",
            std::process::id()
        ));
        let chunk_bytes = 256 * 1024;
        let total_len = chunk_bytes * 4;
        let expected: Vec<u8> = (0..total_len).map(|i| ((i * 31) % 251) as u8).collect();
        std::fs::write(&path, &expected).unwrap();

        let sem = Arc::new(Semaphore::new(2));

        // First download warms the global 256 KiB slab pool and returns slabs on stream Drop.
        {
            let file = Arc::new(File::open(&path).unwrap());
            let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
            let body = stream_download_body(
                DownloadSource::File(file),
                0,
                total_len as u64,
                chunk_bytes,
                permit,
            );
            let mut stream = body.into_data_stream();
            let mut got = Vec::with_capacity(total_len);
            while let Some(chunk) = stream.next().await {
                got.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(got, expected);
        }

        // Wait briefly for the reader blocking task to drop its local pool and return slabs.
        for _ in 0..40 {
            if global_download_slab_pool().stats().2 > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let (hits_before, _misses_before, idle_after_first) = global_download_slab_pool().stats();
        assert!(
            idle_after_first > 0 && idle_after_first <= GLOBAL_DOWNLOAD_SLAB_POOL_CAPACITY,
            "expected warm idle slabs in 1..={GLOBAL_DOWNLOAD_SLAB_POOL_CAPACITY}, got {idle_after_first}"
        );

        // Second independent download must hit the global reusable slab pool!
        {
            let file = Arc::new(File::open(&path).unwrap());
            let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
            let body = stream_download_body(
                DownloadSource::File(file),
                0,
                total_len as u64,
                chunk_bytes,
                permit,
            );
            let mut stream = body.into_data_stream();
            let mut got = Vec::with_capacity(total_len);
            while let Some(chunk) = stream.next().await {
                got.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(got, expected);
        }

        let (hits_after, _misses_after, idle_after_second) = global_download_slab_pool().stats();
        let _ = std::fs::remove_file(&path);
        assert!(
            hits_after > hits_before,
            "second download must reuse warm global slabs (hits {hits_before} -> {hits_after})"
        );
        assert!(
            idle_after_second <= GLOBAL_DOWNLOAD_SLAB_POOL_CAPACITY,
            "global slab pool must stay bounded <= {GLOBAL_DOWNLOAD_SLAB_POOL_CAPACITY}"
        );
    }

    #[tokio::test]
    async fn api01_stream_download_aborts_on_stalled_consumer_and_releases_permits() {
        use crate::middleware::TaskTracker;
        use futures_util::StreamExt;
        use std::sync::atomic::AtomicBool;

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "miro-ego-api01-stall-{}-{unique}.bin",
            std::process::id()
        ));
        // 10 chunks of 256 KiB (>= DEFAULT_IO_BUFFER_BYTES) so channel + pool fill when consumer stalls.
        let chunk_bytes = 256 * 1024;
        let total_len = chunk_bytes * 10;
        std::fs::write(&path, vec![0xab_u8; total_len]).unwrap();
        let file = Arc::new(File::open(&path).unwrap());

        let sem = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        let tracker = TaskTracker::new();
        let lease_dropped = Arc::new(AtomicBool::new(false));
        struct FlagGuard(Arc<AtomicBool>);
        impl Drop for FlagGuard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let body = stream_download_body_with_options(
            DownloadSource::File(file),
            0,
            total_len as u64,
            chunk_bytes,
            permit,
            None,
            DownloadStreamOptions {
                lease_guard: Some(Arc::new(FlagGuard(Arc::clone(&lease_dropped)))),
                range_reaches_file_eof: true,
                shutdown_rx: None,
                capture_active_rx: None,
                task_guard: Some(tracker.track()),
                stall_timeout: Duration::from_millis(80),
                min_bytes_per_sec: 16 * 1024,
            },
        );
        let mut stream = body.into_data_stream();
        let first = stream.next().await.expect("first chunk").unwrap();
        assert_eq!(first.len(), chunk_bytes);

        // Stall consumer well beyond stall_timeout without draining channel: producer MUST abort
        // and release permit, TaskGuard, and lease_guard instead of pinning forever.
        tokio::time::sleep(Duration::from_millis(220)).await;
        assert!(
            tracker.drain(Duration::from_secs(2)).await,
            "stalled download reader must exit and drop TaskGuard"
        );
        assert!(
            lease_dropped.load(Ordering::SeqCst),
            "stalled download must release VolumeHandleLease guard"
        );
        assert_eq!(
            sem.available_permits(),
            1,
            "stalled download must release download permit"
        );
        drop(stream);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn api03_and_api09_stream_download_aborts_on_shutdown_and_capture_active() {
        use crate::middleware::TaskTracker;
        use futures_util::StreamExt;
        use std::sync::atomic::AtomicBool;

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "miro-ego-api0309-abort-{}-{unique}.bin",
            std::process::id()
        ));
        let chunk_bytes = 64 * 1024;
        let total_len = chunk_bytes * 16;
        std::fs::write(&path, vec![0xcd_u8; total_len]).unwrap();

        struct DropCounter(Arc<AtomicBool>);
        impl Drop for DropCounter {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        // 1. API-03: shutdown_rx immediately terminates download and drains TaskTracker.
        {
            let file = Arc::new(File::open(&path).unwrap());
            let sem = Arc::new(Semaphore::new(1));
            let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
            let tracker = TaskTracker::new();
            let (sd_tx, sd_rx) = watch::channel(false);
            let lease_dropped = Arc::new(AtomicBool::new(false));
            let body = stream_download_body_with_options(
                DownloadSource::File(file),
                0,
                total_len as u64,
                chunk_bytes,
                permit,
                None,
                DownloadStreamOptions {
                    lease_guard: Some(Arc::new(DropCounter(Arc::clone(&lease_dropped)))),
                    range_reaches_file_eof: true,
                    shutdown_rx: Some(sd_rx),
                    capture_active_rx: None,
                    task_guard: Some(tracker.track()),
                    stall_timeout: Duration::from_secs(5),
                    min_bytes_per_sec: 16 * 1024,
                },
            );
            let mut stream = body.into_data_stream();
            let _ = stream.next().await.unwrap().unwrap();
            let _ = sd_tx.send(true);
            assert!(tracker.drain(Duration::from_secs(2)).await);
            assert!(lease_dropped.load(Ordering::SeqCst));
            assert_eq!(sem.available_permits(), 1);
        }

        // 2. API-09: capture_active_rx aborts active artifact download cleanly.
        {
            let file = Arc::new(File::open(&path).unwrap());
            let sem = Arc::new(Semaphore::new(1));
            let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
            let tracker = TaskTracker::new();
            let (cap_tx, cap_rx) = watch::channel(false);
            let lease_dropped = Arc::new(AtomicBool::new(false));
            let body = stream_download_body_with_options(
                DownloadSource::File(file),
                0,
                total_len as u64,
                chunk_bytes,
                permit,
                None,
                DownloadStreamOptions {
                    lease_guard: Some(Arc::new(DropCounter(Arc::clone(&lease_dropped)))),
                    range_reaches_file_eof: true,
                    shutdown_rx: None,
                    capture_active_rx: Some(cap_rx),
                    task_guard: Some(tracker.track()),
                    stall_timeout: Duration::from_secs(5),
                    min_bytes_per_sec: 16 * 1024,
                },
            );
            let mut stream = body.into_data_stream();
            let _ = stream.next().await.unwrap().unwrap();
            let _ = cap_tx.send(true);
            let mut received = chunk_bytes;
            let mut saw_err = false;
            while let Some(item) = stream.next().await {
                match item {
                    Ok(chunk) => received += chunk.len(),
                    Err(_) => {
                        saw_err = true;
                        break;
                    }
                }
            }
            assert!(
                saw_err || received < total_len,
                "capture_active signal must abort download before transferring all {total_len} bytes"
            );
            assert!(tracker.drain(Duration::from_secs(2)).await);
            assert!(lease_dropped.load(Ordering::SeqCst));
            assert_eq!(sem.available_permits(), 1);
        }

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn api07_log_etag_cache_coalesces_concurrent_misses_and_reuses_slab_pool() {
        use std::sync::Barrier;

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-api07-coalesce-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("big.log");
        let content: Vec<u8> = (0..(1024 * 1024)).map(|i| (i % 251) as u8).collect();
        std::fs::write(&log_path, &content).unwrap();

        let (hits_before, allocs_before, _) = global_download_slab_pool().stats();
        let cache = Arc::new(LogEtagCache::new(16));
        let barrier = Arc::new(Barrier::new(6));
        let mut handles = Vec::new();
        for _ in 0..6 {
            let dir_c = dir.clone();
            let cache_c = Arc::clone(&cache);
            let bar_c = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar_c.wait();
                open_safe_log_file_with_cache(&dir_c, "big.log", &cache_c)
                    .unwrap()
                    .etag
            }));
        }
        let etags: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for e in &etags[1..] {
            assert_eq!(e, &etags[0]);
        }
        assert_eq!(
            cache.misses(),
            1,
            "6 concurrent cache misses on identical log inode must run exactly 1 SHA-256 hash"
        );
        assert_eq!(cache.coalesced() + cache.hits(), 5);
        let (hits_after, allocs_after, _) = global_download_slab_pool().stats();
        assert!(
            hits_after + allocs_after > hits_before + allocs_before,
            "sha256_fd must check out its 256 KiB slab from GlobalDownloadSlabPool"
        );

        // Deterministically verify GlobalSlabGuard returns and reuses its 256 KiB slab
        // without racing against parallel download tests using the process-global pool.
        let local_pool = GlobalDownloadSlabPool::new(2, DOWNLOAD_SLAB_BYTES);
        {
            let _guard = GlobalSlabGuard::checkout(&local_pool, DOWNLOAD_SLAB_BYTES);
        }
        assert_eq!(local_pool.stats(), (0, 1, 1));
        {
            let _guard = GlobalSlabGuard::checkout(&local_pool, DOWNLOAD_SLAB_BYTES);
        }
        assert_eq!(local_pool.stats(), (1, 1, 1));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
