//! Bounded rotating API authorization audit logger with zero-system-disk RAM fallback.
//!
//! Writes `miro-ego.api-audit-event.v1` NDJSON records to `/data/.miro-ego/audit/api-audit.ndjson`
//! with fixed-size rotation (default 16 MiB x 2). Whenever `/data` is unmounted, read-only,
//! or out of space, audit events fall back automatically to
//! [`miro_ego_core::telemetry::BoundedRingLog`] in RAM (`<= 4 MiB`), guaranteeing ZERO
//! writes to the 20 GiB ext4 system disk.

use crate::util::{now_rfc3339_utc, parse_rfc3339_utc_nanos};
use crate::volume::ExfatVolumeManager;
use crate::{StorageError, StorageResult};
use miro_ego_core::paths::DataVolumePaths;
use miro_ego_core::sys::clock::monotonic_ns;
use miro_ego_core::sys::fs::{
    fstat, fstatat_nofollow, fsync_dir_fd, open_directory_safe, pread_retry, renameat_retry,
    unlinkat_retry,
};
use miro_ego_core::telemetry::{
    BoundedRingLog, LogLevel, MAX_RING_BYTES, RingStats, TelemetryEntry,
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DEFAULT_ENOSPC_BACKOFF: Duration = Duration::from_millis(250);
const DEFAULT_IDLE_HANDLE_TIMEOUT: Duration = Duration::from_secs(5);
const FALLBACK_DRAIN_BATCH_SIZE: usize = 256;
const AUDIT_BUFWRITER_CAPACITY: usize = 16 * 1024;
const COALESCED_FLUSH_THRESHOLD_BYTES: usize = 8 * 1024;

pub const API_AUDIT_EVENT_SCHEMA: &str = "miro-ego.api-audit-event.v1";
pub const AUDIT_LOG_FILENAME: &str = "api-audit.ndjson";
/// Default max bytes per active audit log generation (16 MiB).
pub const DEFAULT_AUDIT_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Default number of retained generations (active + 1 rotated backup = 32 MiB max).
pub const DEFAULT_AUDIT_MAX_GENERATIONS: usize = 2;

/// Re-export alias for the bounded in-memory telemetry ring fallback.
pub type BoundedRingBuffer = BoundedRingLog;

/// Closed schema matching `contracts/schemas/miro-ego-api-audit-event-v1.schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiAuditEvent {
    pub schema: String,
    pub recorded_at: String,
    pub request_id: String,
    pub principal_id: Option<String>,
    pub operation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_count: Option<u64>,
    pub resource_id: Option<String>,
    pub outcome: String,
}

impl ApiAuditEvent {
    pub fn new(
        request_id: impl Into<String>,
        principal_id: Option<String>,
        operation_id: impl Into<String>,
        resource_id: Option<String>,
        outcome: impl Into<String>,
    ) -> Self {
        Self {
            schema: API_AUDIT_EVENT_SCHEMA.to_owned(),
            recorded_at: now_rfc3339_utc(),
            request_id: request_id.into(),
            principal_id,
            operation_id: operation_id.into(),
            poll_count: None,
            resource_id,
            outcome: outcome.into(),
        }
    }

    pub fn validate(&self) -> StorageResult<()> {
        if self.schema != API_AUDIT_EVENT_SCHEMA {
            return Err(StorageError::invalid_input(
                "invalid_audit_event",
                format!("audit event schema must be {API_AUDIT_EVENT_SCHEMA}"),
            ));
        }
        if parse_rfc3339_utc_nanos(&self.recorded_at).is_none() {
            return Err(StorageError::invalid_input(
                "invalid_audit_event",
                "audit recorded_at must be a valid RFC 3339 date-time",
            ));
        }
        if !(1..=128).contains(&self.request_id.chars().count()) {
            return Err(StorageError::invalid_input(
                "invalid_audit_event",
                "audit request_id must be 1..=128 chars",
            ));
        }
        if !(1..=128).contains(&self.operation_id.chars().count()) {
            return Err(StorageError::invalid_input(
                "invalid_audit_event",
                "audit operation_id must be 1..=128 chars",
            ));
        }
        if !(1..=128).contains(&self.outcome.chars().count()) {
            return Err(StorageError::invalid_input(
                "invalid_audit_event",
                "audit outcome must be 1..=128 chars",
            ));
        }
        if let Some(principal) = &self.principal_id {
            if principal.chars().count() > 128 {
                return Err(StorageError::invalid_input(
                    "invalid_audit_event",
                    "audit principal_id exceeds 128 chars",
                ));
            }
        }
        if let Some(resource) = &self.resource_id {
            if resource.chars().count() > 512 {
                return Err(StorageError::invalid_input(
                    "invalid_audit_event",
                    "audit resource_id exceeds 512 chars",
                ));
            }
        }
        if let Some(count) = self.poll_count {
            if count == 0 {
                return Err(StorageError::invalid_input(
                    "invalid_audit_event",
                    "audit poll_count must be >= 1",
                ));
            }
        }
        Ok(())
    }
}

/// Configuration for [`AuditLogger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditConfig {
    pub max_file_bytes: u64,
    pub max_generations: usize,
    pub fallback_ring_bytes: usize,
    pub idle_close_after: Duration,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_AUDIT_MAX_FILE_BYTES,
            max_generations: DEFAULT_AUDIT_MAX_GENERATIONS,
            fallback_ring_bytes: MAX_RING_BYTES,
            idle_close_after: DEFAULT_IDLE_HANDLE_TIMEOUT,
        }
    }
}

/// Where an individual audit record was durably or transiently stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditWriteTarget {
    Disk,
    MemoryFallback,
    Unavailable,
}

impl AuditWriteTarget {
    /// Returns `Some("unavailable")` when the `Miro-Ego-Audit-Status` header should warn clients.
    pub fn header_status(self) -> Option<&'static str> {
        match self {
            Self::Disk => None,
            Self::MemoryFallback | Self::Unavailable => Some("unavailable"),
        }
    }
}

type VolumeReadyFn = Arc<dyn Fn() -> bool + Send + Sync>;
type DiskErrorHookFn = Arc<dyn Fn() + Send + Sync>;

type FallbackBatch = Vec<(u64, Option<Vec<u8>>)>;

struct StoredFallbackEntry {
    seq: u64,
    monotonic_ns: u64,
    level: LogLevel,
    target: String,
    event: String,
    /// Pre-validated NDJSON line (including trailing `\n`), or `None` for truncated markers.
    serialized_line: Option<Vec<u8>>,
    truncated_original_bytes: Option<usize>,
    approx_bytes: usize,
}

impl StoredFallbackEntry {
    fn to_telemetry_entry(&self) -> TelemetryEntry {
        let payload = match (&self.serialized_line, self.truncated_original_bytes) {
            (Some(line), _) => {
                let trimmed = line.strip_suffix(b"\n").unwrap_or(line);
                serde_json::from_slice(trimmed).unwrap_or(serde_json::Value::Null)
            }
            (None, Some(original_bytes)) => serde_json::json!({
                "truncated": true,
                "original_bytes": original_bytes,
            }),
            (None, None) => serde_json::Value::Null,
        };
        TelemetryEntry {
            seq: self.seq,
            monotonic_ns: self.monotonic_ns,
            level: self.level,
            target: self.target.clone(),
            event: self.event.clone(),
            payload,
        }
    }
}

struct FallbackRingState {
    entries: VecDeque<StoredFallbackEntry>,
    used_bytes: usize,
    dropped_entries: u64,
    dropped_bytes: u64,
    next_seq: u64,
}

struct AuditFallbackRing {
    max_bytes: usize,
    state: Mutex<FallbackRingState>,
}

fn utf8_truncate_prefix(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut boundary = max_bytes;
    while boundary > 0 && !text.is_char_boundary(boundary) {
        boundary -= 1;
    }
    text[..boundary].to_owned()
}

fn estimate_serialized_entry_bytes(line_len: usize, target_len: usize, event_len: usize) -> usize {
    line_len
        .saturating_add(target_len)
        .saturating_add(event_len)
        .saturating_add(128)
}

impl AuditFallbackRing {
    fn new(max_bytes: usize) -> Self {
        let clamped = max_bytes.clamp(1024, MAX_RING_BYTES);
        Self {
            max_bytes: clamped,
            state: Mutex::new(FallbackRingState {
                entries: VecDeque::new(),
                used_bytes: 0,
                dropped_entries: 0,
                dropped_bytes: 0,
                next_seq: 0,
            }),
        }
    }

    fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    fn push_serialized_line(
        &self,
        level: LogLevel,
        target: impl Into<String>,
        event: impl Into<String>,
        serialized_line: Vec<u8>,
    ) -> Result<u64, miro_ego_core::CoreError> {
        let now_ns = monotonic_ns().unwrap_or(0);
        let raw_target = target.into();
        let raw_event = event.into();
        let short_target = utf8_truncate_prefix(&raw_target, 128);
        let short_event = utf8_truncate_prefix(&raw_event, 128);

        let mut guard = self
            .state
            .lock()
            .map_err(|_| miro_ego_core::CoreError::poisoned("audit_fallback_ring"))?;
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);

        let mut approx_bytes = estimate_serialized_entry_bytes(
            serialized_line.len(),
            raw_target.len(),
            raw_event.len(),
        );
        let stored = if approx_bytes > self.max_bytes {
            let original_bytes = approx_bytes;
            approx_bytes =
                estimate_serialized_entry_bytes(64, short_target.len(), short_event.len());
            if approx_bytes > self.max_bytes {
                guard.dropped_entries = guard.dropped_entries.saturating_add(1);
                guard.dropped_bytes = guard.dropped_bytes.saturating_add(approx_bytes as u64);
                return Ok(seq);
            }
            StoredFallbackEntry {
                seq,
                monotonic_ns: now_ns,
                level,
                target: short_target,
                event: short_event,
                serialized_line: None,
                truncated_original_bytes: Some(original_bytes),
                approx_bytes,
            }
        } else {
            StoredFallbackEntry {
                seq,
                monotonic_ns: now_ns,
                level,
                target: raw_target,
                event: raw_event,
                serialized_line: Some(serialized_line),
                truncated_original_bytes: None,
                approx_bytes,
            }
        };

        while guard.used_bytes + stored.approx_bytes > self.max_bytes {
            let Some(evicted) = guard.entries.pop_front() else {
                break;
            };
            guard.used_bytes = guard.used_bytes.saturating_sub(evicted.approx_bytes);
            guard.dropped_entries = guard.dropped_entries.saturating_add(1);
            guard.dropped_bytes = guard
                .dropped_bytes
                .saturating_add(evicted.approx_bytes as u64);
        }

        guard.used_bytes += stored.approx_bytes;
        guard.entries.push_back(stored);
        Ok(seq)
    }

    fn peek_batch(&self, max_count: usize) -> Result<FallbackBatch, miro_ego_core::CoreError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| miro_ego_core::CoreError::poisoned("audit_fallback_ring"))?;
        let count = guard.entries.len().min(max_count);
        let mut batch = Vec::with_capacity(count);
        for entry in guard.entries.iter().take(count) {
            batch.push((entry.seq, entry.serialized_line.clone()));
        }
        Ok(batch)
    }

    fn pop_up_to_seq(&self, max_seq: u64) -> Result<usize, miro_ego_core::CoreError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| miro_ego_core::CoreError::poisoned("audit_fallback_ring"))?;
        let mut popped = 0_usize;
        while guard.entries.front().is_some_and(|s| s.seq <= max_seq) {
            if let Some(removed) = guard.entries.pop_front() {
                guard.used_bytes = guard.used_bytes.saturating_sub(removed.approx_bytes);
                popped += 1;
            }
        }
        Ok(popped)
    }

    fn is_empty(&self) -> bool {
        match self.state.lock() {
            Ok(guard) => guard.entries.is_empty(),
            Err(poisoned) => poisoned.into_inner().entries.is_empty(),
        }
    }

    fn stats(&self) -> Result<RingStats, miro_ego_core::CoreError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| miro_ego_core::CoreError::poisoned("audit_fallback_ring"))?;
        Ok(RingStats {
            entry_count: guard.entries.len(),
            used_bytes: guard.used_bytes,
            max_bytes: self.max_bytes,
            dropped_entries: guard.dropped_entries,
            dropped_bytes: guard.dropped_bytes,
            next_seq: guard.next_seq,
        })
    }

    fn snapshot(&self) -> Result<Vec<TelemetryEntry>, miro_ego_core::CoreError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| miro_ego_core::CoreError::poisoned("audit_fallback_ring"))?;
        Ok(guard
            .entries
            .iter()
            .map(StoredFallbackEntry::to_telemetry_entry)
            .collect())
    }
}

struct AuditDiskState {
    active_file: Option<io::BufWriter<File>>,
    active_bytes: u64,
    last_write_at: Option<Instant>,
    last_flush_at: Option<Instant>,
    has_unflushed_bytes: bool,
    /// Exact `(operation_id, line_bytes)` pairs currently buffered inside `active_file` for
    /// live writes (capped at `<= AUDIT_BUFWRITER_CAPACITY`), salvaged into `AuditFallbackRing`
    /// on any flush/close/rotate error so buffered lines are never silently dropped (`R2-STO-03`).
    unflushed_live_lines: VecDeque<(String, Vec<u8>)>,
    enospc_backoff_until: Option<Instant>,
}

/// Thread-safe rotating NDJSON audit logger with automatic RAM ring fallback.
pub struct AuditLogger {
    paths: DataVolumePaths,
    config: AuditConfig,
    enospc_backoff: Duration,
    idle_handle_timeout: Duration,
    flush_interval: Duration,
    volume_ready: VolumeReadyFn,
    released_flag: Option<Arc<AtomicBool>>,
    on_disk_error: Option<DiskErrorHookFn>,
    open_flag: AtomicBool,
    disk: Mutex<AuditDiskState>,
    fallback: AuditFallbackRing,
}

impl AuditLogger {
    pub fn new(paths: DataVolumePaths, config: AuditConfig, volume_ready: VolumeReadyFn) -> Self {
        let clamped_gens = config.max_generations.max(1);
        let clamped_file_bytes = config.max_file_bytes.max(512);
        let fallback = AuditFallbackRing::new(config.fallback_ring_bytes);
        Self {
            paths,
            config: AuditConfig {
                max_file_bytes: clamped_file_bytes,
                max_generations: clamped_gens,
                fallback_ring_bytes: fallback.max_bytes(),
                idle_close_after: config.idle_close_after,
            },
            enospc_backoff: DEFAULT_ENOSPC_BACKOFF,
            idle_handle_timeout: config.idle_close_after,
            flush_interval: Duration::ZERO,
            volume_ready,
            released_flag: None,
            on_disk_error: None,
            open_flag: AtomicBool::new(false),
            disk: Mutex::new(AuditDiskState {
                active_file: None,
                active_bytes: 0,
                last_write_at: None,
                last_flush_at: None,
                has_unflushed_bytes: false,
                unflushed_live_lines: VecDeque::new(),
                enospc_backoff_until: None,
            }),
            fallback,
        }
    }

    /// Bind an [`ExfatVolumeManager`] so `SafeSwap` release checks use a single atomic load
    /// and disk write errors immediately invalidate the volume manager's writable cache.
    pub fn with_volume(mut self, volume: &ExfatVolumeManager) -> Self {
        self.released_flag = Some(volume.released_flag());
        let vol_clone = volume.clone();
        self.on_disk_error = Some(Arc::new(move || {
            vol_clone.invalidate_writable_cache();
        }));
        self
    }

    /// Configure a live-write flush coalescing interval (`Duration::ZERO` flushes each call).
    ///
    /// When non-zero, buffered lines flush when the buffer reaches 8 KiB, when `interval`
    /// elapses, on rotation, or when [`Self::flush`], [`Self::flush_fallback_to_disk`],
    /// [`Self::evict_idle_handle`], or [`Self::close_active_file`] is called.
    pub fn with_flush_interval(mut self, interval: Duration) -> Self {
        self.flush_interval = interval;
        self
    }

    /// Override the idle duration after which `evict_idle_handle` closes the active descriptor.
    pub fn with_idle_handle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_handle_timeout = timeout;
        self
    }

    /// Override the retry backoff duration after an `ENOSPC` / `EDQUOT` write failure.
    pub fn with_enospc_backoff(mut self, backoff: Duration) -> Self {
        self.enospc_backoff = backoff;
        self
    }

    pub fn active_log_path(&self) -> PathBuf {
        self.paths.audit_dir().join(AUDIT_LOG_FILENAME)
    }

    pub fn rotated_log_path(&self, generation: usize) -> PathBuf {
        self.paths
            .audit_dir()
            .join(format!("{AUDIT_LOG_FILENAME}.{generation}"))
    }

    fn is_volume_ready_fast(&self) -> bool {
        if self
            .released_flag
            .as_ref()
            .is_some_and(|released| released.load(Ordering::SeqCst))
        {
            return false;
        }
        (self.volume_ready)()
    }

    /// Flush any coalesced in-memory `BufWriter` bytes to the OS file descriptor.
    ///
    /// On flush failure, any unwritten buffered lines are salvaged into `AuditFallbackRing`
    /// before resetting the descriptor (`R2-STO-03`).
    pub fn flush(&self) -> StorageResult<()> {
        if !self.has_open_file() {
            return Ok(());
        }
        let mut guard = self
            .disk
            .lock()
            .map_err(|_| StorageError::Core(miro_ego_core::CoreError::poisoned("audit_disk")))?;
        if !guard.has_unflushed_bytes && guard.unflushed_live_lines.is_empty() {
            return Ok(());
        }
        self.flush_live_writer_locked(&mut guard)
            .map_err(|err| StorageError::io("audit_flush_failed", "flush active audit log", err))
    }

    /// Flush, fsync, and close any open active audit file handle (invoked on `SafeSwap` release).
    pub fn close_active_file(&self) {
        let mut guard = match self.disk.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.flush_live_writer_locked(&mut guard).is_ok()
            && let Some(writer) = guard.active_file.take()
            && let Ok(file) = writer.into_inner()
        {
            let _ = file.sync_all();
        }
        self.open_flag.store(false, Ordering::Release);
        guard.active_bytes = 0;
        guard.last_write_at = None;
        guard.last_flush_at = None;
        guard.has_unflushed_bytes = false;
    }

    /// Close the active `/data` audit file descriptor if it has been idle for `>= idle_handle_timeout`,
    /// preventing indefinite open descriptor retention across idle periods.
    pub fn evict_idle_handle(&self) -> bool {
        if !self.has_open_file() {
            return false;
        }
        let mut guard = match self.disk.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let expired = guard
            .last_write_at
            .is_some_and(|last| last.elapsed() >= self.idle_handle_timeout);
        if guard.active_file.is_some() && (expired || !self.is_volume_ready_fast()) {
            let released = self
                .released_flag
                .as_ref()
                .is_some_and(|r| r.load(Ordering::SeqCst));
            if released {
                self.salvage_unflushed_live_lines_locked(&mut guard);
                guard.active_file = None;
            } else if self.flush_live_writer_locked(&mut guard).is_ok()
                && let Some(writer) = guard.active_file.take()
                && let Ok(file) = writer.into_inner()
            {
                let _ = file.sync_all();
            }
            self.open_flag.store(false, Ordering::Release);
            guard.active_bytes = 0;
            guard.last_write_at = None;
            guard.last_flush_at = None;
            guard.has_unflushed_bytes = false;
            return true;
        }
        false
    }

    /// Return whether an active audit file descriptor is currently held open.
    pub fn has_open_file(&self) -> bool {
        self.open_flag.load(Ordering::Acquire)
    }

    /// Record one `miro-ego.api-audit-event.v1` event.
    ///
    /// Writes to `/data/.miro-ego/audit/api-audit.ndjson` (with fixed-size rotation) when
    /// the volume is mounted and writable; otherwise stores into the bounded RAM ring with
    /// ZERO system-disk writes.
    pub fn record(&self, event: &ApiAuditEvent) -> StorageResult<AuditWriteTarget> {
        event.validate()?;
        let mut line = serde_json::to_vec(event)
            .map_err(|err| StorageError::invalid_input("audit_encode_failed", err.to_string()))?;
        line.push(b'\n');

        let batch = [(event.operation_id.as_str(), line)];
        match self.write_lines_to_disk_and_drain_fallback(&batch) {
            Ok(()) => Ok(AuditWriteTarget::Disk),
            Err((_, start_idx)) => {
                if start_idx == 0 {
                    let [(_, line)] = batch;
                    Ok(self.push_line_to_fallback(&event.operation_id, line))
                } else {
                    // Already salvaged by `flush_live_writer_locked` on flush failure.
                    Ok(AuditWriteTarget::MemoryFallback)
                }
            }
        }
    }

    /// Record a batch of `miro-ego.api-audit-event.v1` events in one buffered disk write
    /// (falling back cleanly to the RAM ring without duplicating already-committed lines).
    pub fn record_batch(&self, events: &[ApiAuditEvent]) -> StorageResult<AuditWriteTarget> {
        if events.is_empty() {
            return Ok(AuditWriteTarget::Disk);
        }
        let mut batch = Vec::with_capacity(events.len());
        for event in events {
            event.validate()?;
            let mut line = serde_json::to_vec(event).map_err(|err| {
                StorageError::invalid_input("audit_encode_failed", err.to_string())
            })?;
            line.push(b'\n');
            batch.push((event.operation_id.as_str(), line));
        }

        match self.write_lines_to_disk_and_drain_fallback(&batch) {
            Ok(()) => Ok(AuditWriteTarget::Disk),
            Err((_, start_idx)) => {
                let mut target = AuditWriteTarget::MemoryFallback;
                for (op_id, line) in batch.into_iter().skip(start_idx) {
                    if self.push_line_to_fallback(op_id, line) == AuditWriteTarget::Unavailable {
                        target = AuditWriteTarget::Unavailable;
                    }
                }
                Ok(target)
            }
        }
    }

    /// Flush buffered RAM-fallback audit entries (and any coalesced live writes) to
    /// `/data/.miro-ego/audit/api-audit.ndjson` once the recording volume is mounted and writable.
    pub fn flush_fallback_to_disk(&self) -> StorageResult<usize> {
        if self.fallback.is_empty() && !self.has_open_file() {
            return Ok(0);
        }
        let mut guard = self
            .disk
            .lock()
            .map_err(|_| StorageError::Core(miro_ego_core::CoreError::poisoned("audit_disk")))?;
        if !self.is_volume_ready_fast() {
            self.close_disk_handle_locked(&mut guard, true);
            return Ok(0);
        }
        if self.fallback.is_empty() {
            if guard.has_unflushed_bytes || !guard.unflushed_live_lines.is_empty() {
                self.flush_live_writer_locked(&mut guard).map_err(|err| {
                    StorageError::io("audit_flush_failed", "flush buffered audit log", err)
                })?;
            }
            return Ok(0);
        }
        if guard
            .enospc_backoff_until
            .is_some_and(|until| Instant::now() < until)
        {
            return Ok(0);
        }
        match self.flush_fallback_locked(&mut guard) {
            Ok(count) => Ok(count),
            Err(err) => {
                self.reset_disk_state_on_error(&mut guard, &err);
                Err(StorageError::io(
                    "audit_flush_failed",
                    "flush fallback audit log",
                    err,
                ))
            }
        }
    }

    pub fn fallback_stats(&self) -> StorageResult<RingStats> {
        self.fallback.stats().map_err(StorageError::from)
    }

    pub fn fallback_snapshot(&self) -> StorageResult<Vec<TelemetryEntry>> {
        self.fallback.snapshot().map_err(StorageError::from)
    }

    fn salvage_unflushed_live_lines_locked(&self, guard: &mut AuditDiskState) {
        while let Some((op_id, line)) = guard.unflushed_live_lines.pop_front() {
            let _ = self.push_line_to_fallback(&op_id, line);
        }
    }

    fn flush_live_writer_locked(&self, guard: &mut AuditDiskState) -> io::Result<()> {
        if !guard.has_unflushed_bytes && guard.unflushed_live_lines.is_empty() {
            return Ok(());
        }
        let Some(writer) = guard.active_file.as_mut() else {
            self.salvage_unflushed_live_lines_locked(guard);
            guard.has_unflushed_bytes = false;
            return Ok(());
        };
        let total_buffered: usize = guard
            .unflushed_live_lines
            .iter()
            .map(|(_, line)| line.len())
            .sum();
        match writer.flush() {
            Ok(()) => {
                guard.unflushed_live_lines.clear();
                guard.has_unflushed_bytes = false;
                guard.last_flush_at = Some(Instant::now());
                Ok(())
            }
            Err(err) => {
                let remaining = writer.buffer().len();
                let written_to_fd = total_buffered.saturating_sub(remaining);
                let mut acc = 0_usize;
                while let Some((_, line)) = guard.unflushed_live_lines.front() {
                    let next_acc = acc.saturating_add(line.len());
                    if next_acc <= written_to_fd {
                        acc = next_acc;
                        guard.unflushed_live_lines.pop_front();
                    } else {
                        break;
                    }
                }
                self.salvage_unflushed_live_lines_locked(guard);
                self.reset_disk_state_on_error(guard, &err);
                Err(err)
            }
        }
    }

    fn close_disk_handle_locked(&self, guard: &mut AuditDiskState, clear_backoff: bool) {
        let released = self
            .released_flag
            .as_ref()
            .is_some_and(|r| r.load(Ordering::SeqCst));
        if released {
            self.salvage_unflushed_live_lines_locked(guard);
        } else {
            let _ = self.flush_live_writer_locked(guard);
        }
        guard.active_file = None;
        self.open_flag.store(false, Ordering::Release);
        guard.active_bytes = 0;
        guard.last_write_at = None;
        guard.last_flush_at = None;
        guard.has_unflushed_bytes = false;
        if clear_backoff {
            guard.enospc_backoff_until = None;
        }
    }

    fn reset_disk_state_on_error(&self, guard: &mut AuditDiskState, err: &io::Error) {
        self.salvage_unflushed_live_lines_locked(guard);
        guard.active_file = None;
        self.open_flag.store(false, Ordering::Release);
        guard.active_bytes = 0;
        guard.last_write_at = None;
        guard.last_flush_at = None;
        guard.has_unflushed_bytes = false;
        if matches!(err.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))
            && !self.enospc_backoff.is_zero()
        {
            guard.enospc_backoff_until = Some(Instant::now() + self.enospc_backoff);
        }
        if let Some(ref hook) = self.on_disk_error {
            hook();
        }
    }

    fn push_line_to_fallback(&self, operation_id: &str, line: Vec<u8>) -> AuditWriteTarget {
        match self
            .fallback
            .push_serialized_line(LogLevel::Info, "api-audit", operation_id, line)
        {
            Ok(_) => AuditWriteTarget::MemoryFallback,
            Err(_) => AuditWriteTarget::Unavailable,
        }
    }

    fn write_lines_to_disk_and_drain_fallback(
        &self,
        lines: &[(&str, Vec<u8>)],
    ) -> Result<(), (io::Error, usize)> {
        let mut guard = self
            .disk
            .lock()
            .map_err(|_| (io::Error::other("audit disk lock poisoned"), 0))?;

        if !self.is_volume_ready_fast() {
            self.close_disk_handle_locked(&mut guard, true);
            return Err((io::Error::other("recording volume unavailable"), 0));
        }

        if guard
            .enospc_backoff_until
            .is_some_and(|until| Instant::now() < until)
        {
            return Err((io::Error::from_raw_os_error(libc::ENOSPC), 0));
        }

        // Drain any previously buffered RAM events first to preserve chronological order.
        if !self.fallback.is_empty() {
            if let Err(err) = self.flush_fallback_locked(&mut guard) {
                self.reset_disk_state_on_error(&mut guard, &err);
                return Err((err, 0));
            }
        }

        for (idx, (op_id, line)) in lines.iter().enumerate() {
            let incoming = line.len() as u64;
            let needs_rotate = guard.active_file.is_some()
                && guard.active_bytes > 0
                && guard.active_bytes.saturating_add(incoming) > self.config.max_file_bytes;
            let would_overflow_buf = guard.active_file.as_ref().is_some_and(|w| {
                !w.buffer().is_empty()
                    && w.buffer().len().saturating_add(line.len()) > AUDIT_BUFWRITER_CAPACITY
            });
            if (needs_rotate || would_overflow_buf)
                && (guard.has_unflushed_bytes || !guard.unflushed_live_lines.is_empty())
            {
                // Flush & commit prior buffered lines before exceeding `BufWriter` capacity or
                // rotating so a mid-batch `ENOSPC`/`EIO` never duplicates already-written lines.
                if let Err(err) = self.flush_live_writer_locked(&mut guard) {
                    return Err((err, idx));
                }
            }

            if line.len() > AUDIT_BUFWRITER_CAPACITY {
                // Single oversized line exceeds buffer capacity; write and flush it directly.
                let oversized_res = (|| -> io::Result<()> {
                    self.write_line_buffered_locked(&mut guard, line)?;
                    if let Some(writer) = guard.active_file.as_mut() {
                        writer.flush()?;
                        guard.has_unflushed_bytes = false;
                        guard.last_flush_at = Some(Instant::now());
                    }
                    Ok(())
                })();
                if let Err(err) = oversized_res {
                    self.reset_disk_state_on_error(&mut guard, &err);
                    return Err((err, idx));
                }
                continue;
            }

            if let Err(err) = self.write_line_buffered_locked(&mut guard, line) {
                self.reset_disk_state_on_error(&mut guard, &err);
                return Err((err, idx));
            }
            guard
                .unflushed_live_lines
                .push_back(((*op_id).to_owned(), line.clone()));
        }

        let should_flush = self.flush_interval.is_zero()
            || guard
                .active_file
                .as_ref()
                .is_some_and(|w| w.buffer().len() >= COALESCED_FLUSH_THRESHOLD_BYTES)
            || guard
                .last_flush_at
                .is_none_or(|last| last.elapsed() >= self.flush_interval);
        if should_flush && (guard.has_unflushed_bytes || !guard.unflushed_live_lines.is_empty()) {
            if let Err(err) = self.flush_live_writer_locked(&mut guard) {
                // Unwritten buffered lines from `lines` were already salvaged in exact order.
                return Err((err, lines.len()));
            }
        }
        guard.enospc_backoff_until = None;
        Ok(())
    }

    fn flush_fallback_chunk_locked(
        &self,
        guard: &mut AuditDiskState,
        chunk_lines: &mut Vec<(u64, usize)>,
        chunk_bytes: &mut usize,
        chunk_last_seq: &mut Option<u64>,
        chunk_written: &mut usize,
        flushed: &mut usize,
    ) -> io::Result<()> {
        let Some(last_seq) = chunk_last_seq.take() else {
            return Ok(());
        };
        if guard.has_unflushed_bytes
            && let Some(writer) = guard.active_file.as_mut()
        {
            if let Err(err) = writer.flush() {
                // On partial-write ENOSPC, compute how many complete lines were actually written
                // to the OS fd and pop those so retries never duplicate already-persisted lines.
                let remaining = writer.buffer().len();
                let written_to_fd = chunk_bytes.saturating_sub(remaining);
                let mut acc = 0_usize;
                let mut committed_seq: Option<u64> = None;
                for &(seq, len) in chunk_lines.iter() {
                    let next_acc = acc.saturating_add(len);
                    if next_acc <= written_to_fd {
                        acc = next_acc;
                        committed_seq = Some(seq);
                    } else {
                        break;
                    }
                }
                if let Some(done_seq) = committed_seq {
                    let _ = self.fallback.pop_up_to_seq(done_seq);
                }
                chunk_lines.clear();
                *chunk_bytes = 0;
                *chunk_written = 0;
                return Err(err);
            }
            guard.has_unflushed_bytes = false;
            guard.last_flush_at = Some(Instant::now());
        }
        let _ = self
            .fallback
            .pop_up_to_seq(last_seq)
            .map_err(|err| io::Error::other(err.to_string()))?;
        *flushed = flushed.saturating_add(*chunk_written);
        chunk_lines.clear();
        *chunk_bytes = 0;
        *chunk_written = 0;
        Ok(())
    }

    fn flush_fallback_locked(&self, guard: &mut AuditDiskState) -> io::Result<usize> {
        // Flush any pre-existing live coalesced lines first so `active_file` buffer holds
        // strictly fallback lines inside the drain loop below.
        if guard.has_unflushed_bytes || !guard.unflushed_live_lines.is_empty() {
            self.flush_live_writer_locked(guard)?;
        }

        let mut flushed = 0_usize;
        let mut chunk_lines: Vec<(u64, usize)> = Vec::new();
        loop {
            let batch = self
                .fallback
                .peek_batch(FALLBACK_DRAIN_BATCH_SIZE)
                .map_err(|err| io::Error::other(err.to_string()))?;
            if batch.is_empty() {
                break;
            }
            chunk_lines.clear();
            let mut chunk_bytes = 0_usize;
            let mut chunk_last_seq: Option<u64> = None;
            let mut chunk_written = 0_usize;
            for (seq, maybe_line) in batch {
                let Some(line) = maybe_line else {
                    // Truncated marker — skip writing to NDJSON and include in pop watermark.
                    chunk_lines.push((seq, 0));
                    chunk_last_seq = Some(seq);
                    continue;
                };
                let incoming = line.len() as u64;
                let needs_rotate = guard.active_file.is_some()
                    && guard.active_bytes > 0
                    && guard.active_bytes.saturating_add(incoming) > self.config.max_file_bytes;
                // Cap each drain+flush+pop chunk to `<= AUDIT_BUFWRITER_CAPACITY` (16 KiB) so
                // `BufWriter` never auto-flushes lines before `pop_up_to_seq` (`R2-STO-03`).
                let exceeds_chunk_cap = chunk_bytes > 0
                    && chunk_bytes.saturating_add(line.len()) > AUDIT_BUFWRITER_CAPACITY;
                if (needs_rotate || exceeds_chunk_cap) && chunk_last_seq.is_some() {
                    self.flush_fallback_chunk_locked(
                        guard,
                        &mut chunk_lines,
                        &mut chunk_bytes,
                        &mut chunk_last_seq,
                        &mut chunk_written,
                        &mut flushed,
                    )?;
                }

                if line.len() > AUDIT_BUFWRITER_CAPACITY {
                    self.write_line_buffered_locked(guard, &line)?;
                    if guard.has_unflushed_bytes
                        && let Some(writer) = guard.active_file.as_mut()
                    {
                        writer.flush()?;
                        guard.has_unflushed_bytes = false;
                        guard.last_flush_at = Some(Instant::now());
                    }
                    let _ = self
                        .fallback
                        .pop_up_to_seq(seq)
                        .map_err(|err| io::Error::other(err.to_string()))?;
                    flushed += 1;
                    continue;
                }

                self.write_line_buffered_locked(guard, &line)?;
                chunk_lines.push((seq, line.len()));
                chunk_bytes = chunk_bytes.saturating_add(line.len());
                chunk_last_seq = Some(seq);
                chunk_written += 1;
            }
            self.flush_fallback_chunk_locked(
                guard,
                &mut chunk_lines,
                &mut chunk_bytes,
                &mut chunk_last_seq,
                &mut chunk_written,
                &mut flushed,
            )?;
        }
        if flushed > 0 {
            guard.enospc_backoff_until = None;
        }
        Ok(flushed)
    }

    fn write_line_buffered_locked(
        &self,
        guard: &mut AuditDiskState,
        line: &[u8],
    ) -> io::Result<()> {
        let incoming = line.len() as u64;
        if guard.active_file.is_none() {
            let audit_dir = self.paths.audit_dir();
            // Pin audit directory descriptor (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`) and anchor
            // active log open directly to `dir_fd` (STO-06).
            let dir_fd = open_directory_safe(&audit_dir)?;
            let active_c = CString::new(AUDIT_LOG_FILENAME).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid audit log filename")
            })?;
            let (file, size) = open_active_audit_file_in_dir(dir_fd.as_raw_fd(), &active_c)?;
            guard.active_file = Some(io::BufWriter::with_capacity(AUDIT_BUFWRITER_CAPACITY, file));
            self.open_flag.store(true, Ordering::Release);
            guard.active_bytes = size;
            guard.has_unflushed_bytes = false;
        }

        if guard.active_bytes > 0
            && guard.active_bytes.saturating_add(incoming) > self.config.max_file_bytes
        {
            let audit_dir = self.paths.audit_dir();
            let dir_fd = open_directory_safe(&audit_dir)?;
            self.rotate_locked(guard, &dir_fd)?;
        }

        let writer = match guard.active_file.as_mut() {
            Some(writer) => writer,
            None => {
                let audit_dir = self.paths.audit_dir();
                let dir_fd = open_directory_safe(&audit_dir)?;
                let active_c = CString::new(AUDIT_LOG_FILENAME).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid audit log filename")
                })?;
                let (opened, size) = open_active_audit_file_in_dir(dir_fd.as_raw_fd(), &active_c)?;
                guard.active_bytes = size;
                self.open_flag.store(true, Ordering::Release);
                guard.active_file.insert(io::BufWriter::with_capacity(
                    AUDIT_BUFWRITER_CAPACITY,
                    opened,
                ))
            }
        };
        writer.write_all(line)?;
        guard.active_bytes = guard.active_bytes.saturating_add(incoming);
        guard.last_write_at = Some(Instant::now());
        guard.has_unflushed_bytes = true;
        Ok(())
    }

    fn rotate_locked(&self, guard: &mut AuditDiskState, audit_dir_fd: &File) -> io::Result<()> {
        // R2-STO-03: Flush & sync the active file BEFORE unlinking the oldest backup or renaming;
        // propagate any flush error (after salvaging buffered lines) so rotation never truncates
        // or destroys older backups on ENOSPC/EIO.
        if guard.active_file.is_some() {
            if guard.has_unflushed_bytes || !guard.unflushed_live_lines.is_empty() {
                self.flush_live_writer_locked(guard)?;
            }
            if let Some(mut writer) = guard.active_file.take() {
                writer.flush()?;
                match writer.into_inner() {
                    Ok(file) => file.sync_all()?,
                    Err(into_err) => return Err(into_err.into_error()),
                }
            }
        }
        self.open_flag.store(false, Ordering::Release);
        guard.active_bytes = 0;
        guard.has_unflushed_bytes = false;

        let dir_fd = audit_dir_fd.as_raw_fd();
        let active_c = CString::new(AUDIT_LOG_FILENAME)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid audit filename"))?;
        let rotated_c = |generation: usize| -> io::Result<CString> {
            CString::new(format!("{AUDIT_LOG_FILENAME}.{generation}")).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid rotated audit filename",
                )
            })
        };

        // STO-06: Anchor every unlink/rename/open/fsync strictly to pinned `audit_dir_fd`.
        let max_backups = self.config.max_generations.saturating_sub(1);
        if max_backups == 0 {
            match unlinkat_retry(dir_fd, &active_c, 0) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        } else {
            let oldest_c = rotated_c(max_backups)?;
            match unlinkat_retry(dir_fd, &oldest_c, 0) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
            for generation in (1..max_backups).rev() {
                let src_c = rotated_c(generation)?;
                let dst_c = rotated_c(generation + 1)?;
                if fstatat_nofollow(dir_fd, &src_c).is_ok() {
                    renameat_retry(dir_fd, &src_c, dir_fd, &dst_c)?;
                }
            }
            if fstatat_nofollow(dir_fd, &active_c).is_ok() {
                let first_backup_c = rotated_c(1)?;
                renameat_retry(dir_fd, &active_c, dir_fd, &first_backup_c)?;
            }
        }
        let _ = fsync_dir_fd(audit_dir_fd);

        let (file, size) = open_active_audit_file_in_dir(dir_fd, &active_c)?;
        guard.active_file = Some(io::BufWriter::with_capacity(AUDIT_BUFWRITER_CAPACITY, file));
        self.open_flag.store(true, Ordering::Release);
        guard.active_bytes = size;
        guard.last_flush_at = Some(Instant::now());
        Ok(())
    }
}

fn open_active_audit_file_in_dir(dir_fd: RawFd, name: &CStr) -> io::Result<(File, u64)> {
    if dir_fd < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    let dir_dev = fstat(dir_fd)?.st_dev;
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_APPEND | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let file = loop {
        // SAFETY: `dir_fd` is a valid pinned directory fd, `name` is a NUL-terminated single
        // component, and `0o640` is passed as `libc::c_uint` for variadic `openat(2)`.
        let fd = unsafe { libc::openat(dir_fd, name.as_ptr(), flags, 0o640 as libc::c_uint) };
        if fd >= 0 {
            // SAFETY: `fd` is a newly opened owned descriptor.
            break unsafe { File::from_raw_fd(fd) };
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    };
    let st = fstat(file.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_dev != dir_dev {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "audit log target is not a local regular file",
        ));
    }
    #[allow(clippy::useless_conversion)]
    let nlink = u64::from(st.st_nlink);
    if nlink != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "audit log target must not be hardlinked",
        ));
    }
    let size = u64::try_from(st.st_size)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative audit log size"))?;
    let repaired_size = repair_active_audit_tail(&file, size)?;
    Ok((file, repaired_size))
}

fn ftruncate_audit_fd(fd: libc::c_int, new_size: u64) -> io::Result<()> {
    let off = libc::off_t::try_from(new_size)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "audit truncate size overflow"))?;
    loop {
        // SAFETY: `fd` is a valid open regular file descriptor owned by `File`.
        if unsafe { libc::ftruncate(fd, off) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn find_last_newline_before(file: &File, end_offset: u64) -> io::Result<Option<u64>> {
    const CHUNK: usize = 8192;
    let mut cursor = end_offset;
    let mut buf = [0_u8; CHUNK];
    while cursor > 0 {
        let read_len = usize::try_from(cursor.min(CHUNK as u64)).unwrap_or(CHUNK);
        let start = cursor - read_len as u64;
        let off = libc::off_t::try_from(start)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "audit offset overflow"))?;
        let n = pread_retry(file.as_raw_fd(), &mut buf[..read_len], off)?;
        if n == 0 {
            break;
        }
        if let Some(rel) = buf[..n].iter().rposition(|&b| b == b'\n') {
            return Ok(Some(start + rel as u64));
        }
        cursor = start;
    }
    Ok(None)
}

/// Inspect the tail of a reopened non-empty `api-audit.ndjson` file and truncate any
/// unterminated partial line (or corrupt trailing line from an interrupted write) back to
/// the last clean `\n` boundary before appending new records.
fn repair_active_audit_tail(file: &File, initial_size: u64) -> io::Result<u64> {
    if initial_size == 0 {
        return Ok(0);
    }

    let mut last_byte = [0_u8; 1];
    let last_off = libc::off_t::try_from(initial_size - 1)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "audit offset overflow"))?;
    let n = pread_retry(file.as_raw_fd(), &mut last_byte, last_off)?;
    let mut clean_size = initial_size;

    if n != 1 || last_byte[0] != b'\n' {
        clean_size = match find_last_newline_before(file, initial_size)? {
            Some(nl_pos) => nl_pos + 1,
            None => 0,
        };
        ftruncate_audit_fd(file.as_raw_fd(), clean_size)?;
        file.sync_all()?;
    }

    // Also verify the trailing newline-terminated record is schema-valid JSON so a prior
    // fused/corrupt line cannot remain at the tail.
    if clean_size > 0 {
        let prev_boundary = match find_last_newline_before(file, clean_size - 1)? {
            Some(nl_pos) => nl_pos + 1,
            None => 0,
        };
        let line_len = clean_size - prev_boundary;
        const MAX_AUDIT_LINE_BYTES: u64 = 64 * 1024;
        let line_valid = if line_len == 0 || line_len > MAX_AUDIT_LINE_BYTES {
            false
        } else {
            let len_usize = line_len as usize;
            let mut line_buf = vec![0_u8; len_usize];
            let off = libc::off_t::try_from(prev_boundary).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "audit offset overflow")
            })?;
            let read = pread_retry(file.as_raw_fd(), &mut line_buf, off)?;
            if read != len_usize {
                false
            } else {
                let trimmed = line_buf.strip_suffix(b"\n").unwrap_or(&line_buf);
                let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
                serde_json::from_slice::<ApiAuditEvent>(trimmed)
                    .is_ok_and(|ev| ev.validate().is_ok())
            }
        };
        if !line_valid {
            clean_size = prev_boundary;
            ftruncate_audit_fd(file.as_raw_fd(), clean_size)?;
            file.sync_all()?;
        }
    }

    Ok(clean_size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::fs::{self, OpenOptions};

    fn make_event(req_id: &str, op: &str) -> ApiAuditEvent {
        ApiAuditEvent::new(req_id, Some("op-1".to_owned()), op, None, "ok")
    }

    #[test]
    fn r2_sto_03_salvages_buffered_lines_propagates_rotate_flush_and_avoids_duplication() {
        let root = std::env::temp_dir().join(format!(
            "miro-ego-audit-r2sto03-{}",
            miro_ego_core::ids::new_uuid_v4()
        ));
        let paths = DataVolumePaths::new(&root);
        fs::create_dir_all(paths.audit_dir()).unwrap();

        let ready = Arc::new(AtomicBool::new(true));
        let ready_cb = Arc::clone(&ready);
        let logger = AuditLogger::new(
            paths.clone(),
            AuditConfig {
                max_file_bytes: 2048,
                max_generations: 2,
                fallback_ring_bytes: 256 * 1024,
                idle_close_after: Duration::from_secs(30),
            },
            Arc::new(move || ready_cb.load(Ordering::Acquire)),
        )
        .with_flush_interval(Duration::from_secs(60))
        .with_enospc_backoff(Duration::ZERO);

        // Prime `last_flush_at` with an initial flushed record so subsequent writes stay buffered
        // inside `BufWriter` under `flush_interval = 60s`.
        assert_eq!(
            logger.record(&make_event("req-init", "opInit")).unwrap(),
            AuditWriteTarget::Disk
        );
        // (a) Coalesced live lines buffered under `flush_interval > 0` MUST be salvaged into
        // `AuditFallbackRing` when `flush()` hits a write error (zero silent audit loss).
        assert_eq!(
            logger.record(&make_event("req-buf-1", "opA")).unwrap(),
            AuditWriteTarget::Disk
        );
        assert_eq!(
            logger.record(&make_event("req-buf-2", "opB")).unwrap(),
            AuditWriteTarget::Disk
        );
        {
            // Swap underlying writer to a failing sink (`/dev/full` ENOSPC or read-only fd EBADF)
            // while keeping the exact buffered bytes and `unflushed_live_lines` intact.
            let mut guard = logger.disk.lock().unwrap();
            let buffered_bytes = guard.active_file.as_ref().unwrap().buffer().to_vec();
            assert!(!buffered_bytes.is_empty());
            let failing_file = OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap_or_else(|_| {
                    OpenOptions::new()
                        .read(true)
                        .open(logger.active_log_path())
                        .unwrap()
                });
            let mut bw = io::BufWriter::with_capacity(AUDIT_BUFWRITER_CAPACITY, failing_file);
            bw.write_all(&buffered_bytes).unwrap();
            guard.active_file = Some(bw);
        }
        assert!(logger.flush().is_err());
        let salvaged = logger.fallback_snapshot().unwrap();
        let salvaged_ids: Vec<&str> = salvaged
            .iter()
            .map(|e| e.payload["request_id"].as_str().unwrap())
            .collect();
        assert_eq!(salvaged_ids, vec!["req-buf-1", "req-buf-2"]);

        // Now flush salvaged entries back to the real disk file cleanly.
        let drained = logger.flush_fallback_to_disk().unwrap();
        assert_eq!(drained, 2);
        assert_eq!(logger.fallback_stats().unwrap().entry_count, 0);

        // (b) `rotate_locked` MUST propagate `flush()` errors BEFORE unlinking the oldest backup!
        let backup1 = logger.rotated_log_path(1);
        fs::write(&backup1, b"precious-backup-gen1\n").unwrap();
        assert_eq!(
            logger.record(&make_event("req-rot-1", "opRot")).unwrap(),
            AuditWriteTarget::Disk
        );
        {
            let mut guard = logger.disk.lock().unwrap();
            let buffered_bytes = guard.active_file.as_ref().unwrap().buffer().to_vec();
            let failing_file = OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap_or_else(|_| {
                    OpenOptions::new()
                        .read(true)
                        .open(logger.active_log_path())
                        .unwrap()
                });
            let mut bw = io::BufWriter::with_capacity(AUDIT_BUFWRITER_CAPACITY, failing_file);
            bw.write_all(&buffered_bytes).unwrap();
            guard.active_file = Some(bw);
            let audit_dir_fd = open_directory_safe(&paths.audit_dir()).unwrap();
            let rot_res = logger.rotate_locked(&mut guard, &audit_dir_fd);
            assert!(
                rot_res.is_err(),
                "rotate_locked must propagate flush error instead of truncating"
            );
        }
        assert_eq!(
            fs::read_to_string(&backup1).unwrap(),
            "precious-backup-gen1\n",
            "oldest backup generation must NOT be deleted when pre-rotate flush fails"
        );
        assert_eq!(logger.fallback_stats().unwrap().entry_count, 1);
        let _ = fs::remove_file(&backup1);
        assert_eq!(logger.flush_fallback_to_disk().unwrap(), 1);

        // (c) `flush_fallback_locked` drains > 16 KiB (> AUDIT_BUFWRITER_CAPACITY) across
        // bounded `<= 16 KiB` chunks with ZERO duplicate lines!
        let big_logger = AuditLogger::new(
            paths.clone(),
            AuditConfig {
                max_file_bytes: 1024 * 1024,
                max_generations: 2,
                fallback_ring_bytes: 512 * 1024,
                idle_close_after: Duration::from_secs(30),
            },
            Arc::new({
                let r = Arc::clone(&ready);
                move || r.load(Ordering::Acquire)
            }),
        )
        .with_enospc_backoff(Duration::ZERO);
        let _ = fs::remove_file(big_logger.active_log_path());

        ready.store(false, Ordering::Release);
        for i in 0..160_u32 {
            assert_eq!(
                big_logger
                    .record(&make_event(&format!("req-bulk-{i:04}"), "bulkOp"))
                    .unwrap(),
                AuditWriteTarget::MemoryFallback
            );
        }
        let bulk_bytes = big_logger.fallback_stats().unwrap().used_bytes;
        assert!(
            bulk_bytes > AUDIT_BUFWRITER_CAPACITY * 2,
            "bulk fallback ({bulk_bytes} B) should exceed 2x BufWriter capacity"
        );
        ready.store(true, Ordering::Release);
        let flushed = big_logger.flush_fallback_to_disk().unwrap();
        assert_eq!(flushed, 160);
        assert_eq!(big_logger.fallback_stats().unwrap().entry_count, 0);

        let disk_text = fs::read_to_string(big_logger.active_log_path()).unwrap();
        let mut seen_ids = HashSet::new();
        for line in disk_text.lines() {
            let ev: ApiAuditEvent = serde_json::from_str(line).unwrap();
            assert!(
                seen_ids.insert(ev.request_id.clone()),
                "duplicate audit event {}",
                ev.request_id
            );
        }
        assert_eq!(seen_ids.len(), 160);

        // (d) `record_batch` spanning a chunk boundary that fails mid-batch MUST NOT push
        // already-flushed lines back into `AuditFallbackRing`.
        let batch_logger = AuditLogger::new(
            paths.clone(),
            AuditConfig {
                max_file_bytes: 600,
                max_generations: 2,
                fallback_ring_bytes: 256 * 1024,
                idle_close_after: Duration::from_secs(30),
            },
            Arc::new(move || ready.load(Ordering::Acquire)),
        )
        .with_enospc_backoff(Duration::ZERO);
        let _ = fs::remove_file(batch_logger.active_log_path());
        let events: Vec<ApiAuditEvent> = (0..12_u32)
            .map(|i| make_event(&format!("req-batch-{i:02}"), "batchOp"))
            .collect();
        assert_eq!(
            batch_logger.record_batch(&events).unwrap(),
            AuditWriteTarget::Disk
        );
        batch_logger.close_active_file();

        // Count unique lines across active + rotated generation (no duplicates).
        let mut batch_ids = HashSet::new();
        let mut total_lines = 0_usize;
        for path in [
            batch_logger.active_log_path(),
            batch_logger.rotated_log_path(1),
        ] {
            if let Ok(content) = fs::read_to_string(&path) {
                for line in content.lines() {
                    let ev: ApiAuditEvent = serde_json::from_str(line).unwrap();
                    assert!(batch_ids.insert(ev.request_id));
                    total_lines += 1;
                }
            }
        }
        assert!(total_lines > 0);
        assert_eq!(batch_ids.len(), total_lines);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sto_06_audit_logger_rejects_symlink_dir_and_rotates_via_pinned_dirfd() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "miro-ego-audit-sto06-{}",
            miro_ego_core::ids::new_uuid_v4()
        ));
        let paths = DataVolumePaths::new(&root);
        let real_outside = root.join("outside_audit");
        fs::create_dir_all(&real_outside).unwrap();
        fs::create_dir_all(paths.hidden_meta_dir()).unwrap();
        symlink(&real_outside, paths.audit_dir()).unwrap();

        let logger = AuditLogger::new(
            paths.clone(),
            AuditConfig {
                max_file_bytes: 512,
                max_generations: 3,
                fallback_ring_bytes: 64 * 1024,
                idle_close_after: Duration::from_secs(30),
            },
            Arc::new(|| true),
        );
        // Must fall back to RAM ring rather than writing through symlinked `audit_dir`.
        assert_eq!(
            logger.record(&make_event("req-sym", "opSym")).unwrap(),
            AuditWriteTarget::MemoryFallback
        );
        assert!(
            fs::read_dir(&real_outside).unwrap().next().is_none(),
            "audit logger must never write through symlinked audit directory"
        );

        // Replace symlink with real audit directory and verify pinned dirfd rotation across 3 gens.
        fs::remove_file(paths.audit_dir()).unwrap();
        fs::create_dir_all(paths.audit_dir()).unwrap();
        for i in 0..16_u32 {
            assert_eq!(
                logger
                    .record(&make_event(&format!("req-rot-{i:02}"), "opRot"))
                    .unwrap(),
                AuditWriteTarget::Disk
            );
        }
        logger.close_active_file();
        assert!(logger.active_log_path().is_file());
        assert!(logger.rotated_log_path(1).is_file());
        assert!(logger.rotated_log_path(2).is_file());
        assert!(!logger.rotated_log_path(3).exists());

        let _ = fs::remove_dir_all(&root);
    }
}
