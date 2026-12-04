//! Bounded in-memory ring logger and audit fallback (`<= 4 MiB`).
//!
//! When `/data` is unmounted or read-only, operational logs and audit events stay in
//! this fixed-cap RAM ring buffer rather than writing unbounded files to the 20 GiB
//! ext4 system disk.

use crate::error::{CoreError, CoreResult};
use crate::sys::clock::monotonic_ns;
use crate::sys::fs::{
    create_unique_temp_file_at, fstatat_nofollow, fsync_dir_fd, open_directory_safe,
    renameat_retry, renameat2_noreplace_at, sync_and_evict_page_cache, unlinkat_retry,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;
use std::ffi::CString;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Mutex;

/// Hard upper bound for in-memory telemetry fallback (4 MiB).
pub const MAX_RING_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryEntry {
    pub seq: u64,
    pub monotonic_ns: u64,
    pub level: LogLevel,
    pub target: String,
    pub event: String,
    pub payload: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingStats {
    pub entry_count: usize,
    pub used_bytes: usize,
    pub max_bytes: usize,
    pub dropped_entries: u64,
    pub dropped_bytes: u64,
    pub next_seq: u64,
}

const STORED_ENTRY_OVERHEAD_BYTES: usize = 64;
const DRAIN_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum byte delta added when splicing `,"seq":<u64>` into an object before `}`:
/// `,"seq":` (7 bytes) + 20 decimal digits for `u64::MAX`.
const MAX_SEQ_SUFFIX_BYTES: usize = 27;

#[derive(Serialize)]
struct TelemetryEntryBody<'a> {
    monotonic_ns: u64,
    level: LogLevel,
    target: &'a str,
    event: &'a str,
    payload: &'a Value,
}

struct StoredEntry {
    seq: u64,
    serialized_line: String,
    approx_bytes: usize,
}

struct RingState {
    entries: VecDeque<StoredEntry>,
    used_bytes: usize,
    dropped_entries: u64,
    dropped_bytes: u64,
    next_seq: u64,
}

fn floor_char_boundary_at(value: &str, max_bytes: usize) -> usize {
    if max_bytes >= value.len() {
        return value.len();
    }
    let mut index = max_bytes;
    while index > 0 && !value.is_char_boundary(index) {
        index -= 1;
    }
    index
}

/// Thread-safe FIFO ring buffer whose retained footprint never exceeds `max_bytes` (`<= 4 MiB`).
pub struct BoundedRingLog {
    max_bytes: usize,
    state: Mutex<RingState>,
}

impl BoundedRingLog {
    /// Create a ring buffer capped at `max_bytes.clamp(1024, MAX_RING_BYTES)`.
    pub fn new(max_bytes: usize) -> Self {
        let clamped = max_bytes.clamp(1024, MAX_RING_BYTES);
        Self {
            max_bytes: clamped,
            state: Mutex::new(RingState {
                entries: VecDeque::new(),
                used_bytes: 0,
                dropped_entries: 0,
                dropped_bytes: 0,
                next_seq: 0,
            }),
        }
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Push a structured event into the bounded ring buffer, evicting oldest entries as needed.
    ///
    /// If a single serialized entry exceeds `max_bytes`, its payload is replaced with a compact
    /// truncation marker so the ring invariant `used_bytes <= max_bytes` is never violated.
    pub fn push(
        &self,
        level: LogLevel,
        target: impl Into<String>,
        event: impl Into<String>,
        payload: Value,
    ) -> CoreResult<u64> {
        let now_ns = monotonic_ns().unwrap_or(0);
        let target = target.into();
        let event = event.into();

        // Serialize and size-check the entry outside the ring mutex, pre-building any
        // truncated fallback and reserving spare capacity for `,"seq":<u64>` so the mutex
        // critical section never serializes, duplicates, or reallocates the body (STO-12).
        let mut serialized_line = serialize_entry_body(&TelemetryEntryBody {
            monotonic_ns: now_ns,
            level,
            target: &target,
            event: &event,
            payload: &payload,
        })?;
        validate_serialized_object(&serialized_line, "serialized telemetry entry not object")?;

        let max_estimated_bytes = serialized_line
            .len()
            .saturating_add(MAX_SEQ_SUFFIX_BYTES)
            .saturating_add(STORED_ENTRY_OVERHEAD_BYTES);
        if max_estimated_bytes > self.max_bytes {
            let trunc_target_end = floor_char_boundary_at(&target, 128);
            let trunc_event_end = floor_char_boundary_at(&event, 128);
            let original_bytes = serialized_line
                .len()
                .saturating_add(STORED_ENTRY_OVERHEAD_BYTES);
            let truncated_payload = serde_json::json!({
                "truncated": true,
                "original_bytes": original_bytes,
            });
            serialized_line = serialize_entry_body(&TelemetryEntryBody {
                monotonic_ns: now_ns,
                level,
                target: &target[..trunc_target_end],
                event: &event[..trunc_event_end],
                payload: &truncated_payload,
            })?;
            validate_serialized_object(
                &serialized_line,
                "serialized truncated telemetry entry not object",
            )?;
        }
        serialized_line.reserve(MAX_SEQ_SUFFIX_BYTES);

        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::poisoned("telemetry_ring"))?;
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);

        append_seq_in_place(&mut serialized_line, seq);
        let approx_bytes = serialized_line
            .len()
            .saturating_add(STORED_ENTRY_OVERHEAD_BYTES);
        if approx_bytes > self.max_bytes {
            guard.dropped_entries = guard.dropped_entries.saturating_add(1);
            guard.dropped_bytes = guard.dropped_bytes.saturating_add(approx_bytes as u64);
            return Ok(seq);
        }

        while guard.used_bytes + approx_bytes > self.max_bytes {
            let Some(evicted) = guard.entries.pop_front() else {
                break;
            };
            guard.used_bytes = guard.used_bytes.saturating_sub(evicted.approx_bytes);
            guard.dropped_entries = guard.dropped_entries.saturating_add(1);
            guard.dropped_bytes = guard
                .dropped_bytes
                .saturating_add(evicted.approx_bytes as u64);
        }

        guard.used_bytes += approx_bytes;
        guard.entries.push_back(StoredEntry {
            seq,
            serialized_line,
            approx_bytes,
        });
        Ok(seq)
    }

    pub fn stats(&self) -> CoreResult<RingStats> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::poisoned("telemetry_ring"))?;
        Ok(RingStats {
            entry_count: guard.entries.len(),
            used_bytes: guard.used_bytes,
            max_bytes: self.max_bytes,
            dropped_entries: guard.dropped_entries,
            dropped_bytes: guard.dropped_bytes,
            next_seq: guard.next_seq,
        })
    }

    /// Snapshot all currently buffered entries in chronological order without draining.
    pub fn snapshot(&self) -> CoreResult<Vec<TelemetryEntry>> {
        let raw_lines: Vec<String> = {
            let guard = self
                .state
                .lock()
                .map_err(|_| CoreError::poisoned("telemetry_ring"))?;
            guard
                .entries
                .iter()
                .map(|s| s.serialized_line.clone())
                .collect()
        };
        raw_lines
            .iter()
            .map(|line| deserialize_entry_line(line))
            .collect()
    }

    /// Drain all buffered entries in chronological order and reset `used_bytes` to 0.
    pub fn drain(&self) -> CoreResult<Vec<TelemetryEntry>> {
        let drained: VecDeque<StoredEntry> = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::poisoned("telemetry_ring"))?;
            guard.used_bytes = 0;
            std::mem::take(&mut guard.entries)
        };
        drained
            .iter()
            .map(|s| deserialize_entry_line(&s.serialized_line))
            .collect()
    }

    /// Flush buffered entries to a new NDJSON file (e.g., on `/data/.miro-ego/telemetry/`
    /// once the recording volume is mounted) and return the number of written entries.
    ///
    /// Snapshot-first and fail-safe: buffered entries remain in the ring if creating,
    /// writing, syncing, or atomically publishing `path` fails, and concurrent pushes
    /// arriving during disk I/O (`seq > last_seq`) are preserved.
    pub fn drain_to_ndjson_file(&self, path: &Path) -> CoreResult<usize> {
        let raw_parent = path.parent().ok_or_else(|| {
            CoreError::invalid_input(
                "telemetry_flush_failed",
                "telemetry path has no parent directory",
            )
        })?;
        let parent = if raw_parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            raw_parent
        };
        let file_name = path.file_name().ok_or_else(|| {
            CoreError::invalid_input("telemetry_flush_failed", "telemetry path has no file name")
        })?;
        let dst_name_c = CString::new(file_name.as_bytes()).map_err(|_| {
            CoreError::invalid_input(
                "telemetry_flush_failed",
                "telemetry file name contains NUL byte",
            )
        })?;

        let (first_seq, last_seq) = {
            let guard = self
                .state
                .lock()
                .map_err(|_| CoreError::poisoned("telemetry_ring"))?;
            let Some(front) = guard.entries.front() else {
                return Ok(0);
            };
            let Some(back) = guard.entries.back() else {
                return Ok(0);
            };
            (front.seq, back.seq)
        };

        // Pin parent directory first (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`) so symlinked or
        // TOCTOU-swapped parent directories can never be written through (STO-01).
        let parent_dir = open_directory_safe(parent).map_err(|err| {
            CoreError::io("telemetry_flush_failed", "open telemetry directory", err)
        })?;
        let dir_fd = parent_dir.as_raw_fd();

        match fstatat_nofollow(dir_fd, &dst_name_c) {
            Ok(_) => {
                return Err(CoreError::io(
                    "telemetry_flush_failed",
                    "telemetry dump already exists",
                    io::Error::from_raw_os_error(libc::EEXIST),
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(CoreError::io(
                    "telemetry_flush_failed",
                    "stat telemetry dump target",
                    err,
                ));
            }
        }

        let (temp_name_c, file) = create_unique_temp_file_at(dir_fd, file_name, 0o640)
            .map_err(|err| CoreError::io("telemetry_flush_failed", "create telemetry dump", err))?;

        let write_result = (|| -> CoreResult<usize> {
            let mut writer = io::BufWriter::with_capacity(DRAIN_CHUNK_BYTES, file);
            let mut next_seq = first_seq;
            let mut written_count = 0_usize;
            let mut chunk: Vec<(u64, String)> = Vec::new();
            loop {
                chunk.clear();
                {
                    let guard = self
                        .state
                        .lock()
                        .map_err(|_| CoreError::poisoned("telemetry_ring"))?;
                    let mut chunk_bytes = 0_usize;
                    let start_idx = guard.entries.partition_point(|entry| entry.seq < next_seq);
                    for entry in guard.entries.iter().skip(start_idx) {
                        if entry.seq > last_seq {
                            break;
                        }
                        if !chunk.is_empty()
                            && chunk_bytes.saturating_add(entry.serialized_line.len())
                                > DRAIN_CHUNK_BYTES
                        {
                            break;
                        }
                        chunk_bytes = chunk_bytes.saturating_add(entry.serialized_line.len());
                        chunk.push((entry.seq, entry.serialized_line.clone()));
                    }
                }
                if chunk.is_empty() {
                    break;
                }
                for (seq, line) in &chunk {
                    writer
                        .write_all(line.as_bytes())
                        .and_then(|()| writer.write_all(b"\n"))
                        .map_err(|err| {
                            CoreError::io("telemetry_flush_failed", "write telemetry dump", err)
                        })?;
                    written_count = written_count.saturating_add(1);
                    next_seq = seq.saturating_add(1);
                }
                if next_seq > last_seq {
                    break;
                }
            }
            writer.flush().map_err(|err| {
                CoreError::io("telemetry_flush_failed", "flush telemetry dump", err)
            })?;
            let file = writer.into_inner().map_err(|err| {
                CoreError::io(
                    "telemetry_flush_failed",
                    "flush telemetry dump",
                    err.into_error(),
                )
            })?;
            sync_and_evict_page_cache(&file).map_err(|err| {
                CoreError::io("telemetry_flush_failed", "sync telemetry dump", err)
            })?;
            drop(file);

            match renameat2_noreplace_at(dir_fd, &temp_name_c, dir_fd, &dst_name_c) {
                Ok(()) => {}
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
                    ) =>
                {
                    match fstatat_nofollow(dir_fd, &dst_name_c) {
                        Ok(_) => {
                            return Err(CoreError::io(
                                "telemetry_flush_failed",
                                "telemetry dump already exists",
                                io::Error::from_raw_os_error(libc::EEXIST),
                            ));
                        }
                        Err(stat_err) if stat_err.kind() == io::ErrorKind::NotFound => {}
                        Err(stat_err) => {
                            return Err(CoreError::io(
                                "telemetry_flush_failed",
                                "stat telemetry dump target",
                                stat_err,
                            ));
                        }
                    }
                    renameat_retry(dir_fd, &temp_name_c, dir_fd, &dst_name_c).map_err(
                        |rename_err| {
                            CoreError::io(
                                "telemetry_flush_failed",
                                "publish telemetry dump",
                                rename_err,
                            )
                        },
                    )?;
                }
                Err(err) => {
                    return Err(CoreError::io(
                        "telemetry_flush_failed",
                        "publish telemetry dump",
                        err,
                    ));
                }
            }

            fsync_dir_fd(&parent_dir).map_err(|err| {
                CoreError::io("telemetry_flush_failed", "sync telemetry directory", err)
            })?;
            Ok(written_count)
        })();

        let written_count = match write_result {
            Ok(count) => count,
            Err(err) => {
                let _ = unlinkat_retry(dir_fd, &temp_name_c, 0);
                return Err(err);
            }
        };

        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::poisoned("telemetry_ring"))?;
        while let Some(front) = guard.entries.front() {
            if front.seq <= last_seq {
                if let Some(removed) = guard.entries.pop_front() {
                    guard.used_bytes = guard.used_bytes.saturating_sub(removed.approx_bytes);
                }
            } else {
                break;
            }
        }
        Ok(written_count)
    }
}

impl Default for BoundedRingLog {
    fn default() -> Self {
        Self::new(MAX_RING_BYTES)
    }
}

fn serialize_entry_body(body: &TelemetryEntryBody<'_>) -> CoreResult<String> {
    serde_json::to_string(body)
        .map_err(|err| CoreError::invalid_input("telemetry_encode", err.to_string()))
}

fn validate_serialized_object(json: &str, message: &'static str) -> CoreResult<()> {
    if !json.starts_with('{') || !json.ends_with('}') {
        return Err(CoreError::invalid_input("telemetry_encode", message));
    }
    Ok(())
}

fn append_seq_in_place(serialized_object: &mut String, seq: u64) {
    let popped = serialized_object.pop();
    debug_assert_eq!(popped, Some('}'));
    let _ = std::fmt::Write::write_fmt(serialized_object, format_args!(",\"seq\":{seq}}}"));
}

fn deserialize_entry_line(line: &str) -> CoreResult<TelemetryEntry> {
    serde_json::from_str(line)
        .map_err(|err| CoreError::invalid_input("telemetry_decode", err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn enforces_hard_4mib_cap_and_evicts_oldest_entries_fifo() {
        let capped = BoundedRingLog::new(64 * 1024 * 1024);
        assert_eq!(capped.max_bytes(), MAX_RING_BYTES);

        let small = BoundedRingLog::new(2048);
        assert_eq!(small.max_bytes(), 2048);
        for idx in 0..50_u64 {
            small
                .push(
                    LogLevel::Info,
                    "storage",
                    "heartbeat",
                    serde_json::json!({ "idx": idx, "msg": "0123456789abcdef0123456789abcdef" }),
                )
                .unwrap();
        }
        let stats = small.stats().unwrap();
        assert!(stats.used_bytes <= small.max_bytes());
        assert!(stats.dropped_entries > 0);
        assert!(stats.entry_count > 0);

        let snap = small.snapshot().unwrap();
        assert_eq!(snap.last().unwrap().seq, 49);
        assert!(snap.first().unwrap().seq > 0);
    }

    #[test]
    fn truncates_oversized_single_entry_and_drains_to_ndjson() {
        let ring = BoundedRingLog::new(2048);
        let huge = "x".repeat(8192);
        ring.push(
            LogLevel::Warn,
            "audit",
            "oversized",
            serde_json::json!({ "blob": huge }),
        )
        .unwrap();
        let stats = ring.stats().unwrap();
        assert!(stats.used_bytes <= 2048);
        assert_eq!(stats.entry_count, 1);

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-telemetry-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        let out = dir.join("fallback.ndjson");
        let flushed = ring.drain_to_ndjson_file(&out).unwrap();
        assert_eq!(flushed, 1);
        assert_eq!(ring.stats().unwrap().used_bytes, 0);

        let text = fs::read_to_string(&out).unwrap();
        let parsed: TelemetryEntry = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(parsed.payload["truncated"], true);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn utf8_multibyte_truncation_never_panics_and_failed_drain_preserves_entries() {
        let ring = BoundedRingLog::new(1024);
        // Construct strings where byte 128 lands inside a 3-byte CJK character and 4-byte emoji.
        let multibyte_target = format!("{}{}", "a".repeat(127), "中文测试".repeat(20));
        let multibyte_event = format!("{}{}", "b".repeat(126), "🦀🔥🚀".repeat(20));
        assert!(!multibyte_target.is_char_boundary(128));
        assert!(!multibyte_event.is_char_boundary(128));

        let seq0 = ring
            .push(
                LogLevel::Error,
                multibyte_target,
                multibyte_event,
                serde_json::json!({ "blob": "z".repeat(4096) }),
            )
            .unwrap();
        assert_eq!(seq0, 0);
        let snap = ring.snapshot().unwrap();
        assert_eq!(snap.len(), 1);
        assert!(snap[0].target.len() <= 128);
        assert!(snap[0].event.len() <= 128);
        assert_eq!(snap[0].payload["truncated"], true);

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-telemetry-preserve-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();

        // Drain to missing directory fails without losing buffered entries.
        let missing = dir.join("missing-sub").join("dump.ndjson");
        assert!(ring.drain_to_ndjson_file(&missing).is_err());
        assert_eq!(ring.stats().unwrap().entry_count, 1);
        assert!(ring.stats().unwrap().used_bytes > 0);

        // Drain to pre-existing file fails without overwriting or losing entries.
        let existing = dir.join("existing.ndjson");
        fs::write(&existing, b"keep\n").unwrap();
        assert!(ring.drain_to_ndjson_file(&existing).is_err());
        assert_eq!(fs::read_to_string(&existing).unwrap(), "keep\n");
        assert_eq!(ring.stats().unwrap().entry_count, 1);

        // Subsequent drain to valid target succeeds and empties ring.
        let valid = dir.join("ok.ndjson");
        assert_eq!(ring.drain_to_ndjson_file(&valid).unwrap(), 1);
        assert_eq!(ring.stats().unwrap().entry_count, 0);
        assert_eq!(ring.stats().unwrap().used_bytes, 0);

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn r2_sto_12_single_representation_footprint_and_chunked_ndjson_drain() {
        // Prove StoredEntry no longer embeds a duplicate TelemetryEntry / serde_json::Value tree.
        assert!(
            std::mem::size_of::<StoredEntry>() <= 48,
            "StoredEntry must stay single-representation (got {} bytes)",
            std::mem::size_of::<StoredEntry>()
        );

        let ring = BoundedRingLog::new(256 * 1024);
        // Push > 128 KiB (> 2 drain chunks of 64 KiB) to exercise multi-chunk streaming drain.
        let pad = "p".repeat(1024);
        for idx in 0..160_u64 {
            ring.push(
                LogLevel::Info,
                "storage",
                "chunk_test",
                serde_json::json!({ "idx": idx, "pad": pad }),
            )
            .unwrap();
        }
        let before = ring.stats().unwrap();
        assert_eq!(before.entry_count, 160);
        assert!(before.used_bytes > DRAIN_CHUNK_BYTES * 2);

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-telemetry-r2sto12-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        let out = dir.join("chunked.ndjson");
        let written = ring.drain_to_ndjson_file(&out).unwrap();
        assert_eq!(written, 160);
        assert_eq!(ring.stats().unwrap().entry_count, 0);
        assert_eq!(ring.stats().unwrap().used_bytes, 0);

        let text = fs::read_to_string(&out).unwrap();
        let parsed: Vec<TelemetryEntry> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(parsed.len(), 160);
        assert_eq!(parsed[0].seq, 0);
        assert_eq!(parsed[0].payload["idx"], 0);
        assert_eq!(parsed[159].seq, 159);
        assert_eq!(parsed[159].payload["idx"], 159);

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sto_01_drain_to_ndjson_file_rejects_symlink_parent_without_writing_or_losing_entries() {
        use std::os::unix::fs::symlink;

        let ring = BoundedRingLog::new(4096);
        ring.push(
            LogLevel::Warn,
            "storage",
            "symlink_parent_test",
            serde_json::json!({ "ok": true }),
        )
        .unwrap();

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-telemetry-sto01-{}-{unique}",
            std::process::id()
        ));
        let real_target = root.join("real");
        let parent_link = root.join("link");
        fs::create_dir_all(&real_target).unwrap();
        symlink(&real_target, &parent_link).unwrap();

        let err = ring
            .drain_to_ndjson_file(&parent_link.join("fallback.ndjson"))
            .unwrap_err();
        assert_eq!(err.code(), "telemetry_flush_failed");
        assert!(
            fs::read_dir(&real_target).unwrap().next().is_none(),
            "drain_to_ndjson_file must never create files through a symlink parent"
        );
        assert_eq!(ring.stats().unwrap().entry_count, 1);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn sto_12_in_place_seq_append_avoids_reallocation_and_handles_boundary_sizes() {
        let mut line = serialize_entry_body(&TelemetryEntryBody {
            monotonic_ns: 42,
            level: LogLevel::Info,
            target: "storage",
            event: "zero_copy_seq",
            payload: &serde_json::json!({ "k": "v" }),
        })
        .unwrap();
        line.reserve(MAX_SEQ_SUFFIX_BYTES);
        let ptr_before = line.as_ptr();
        append_seq_in_place(&mut line, u64::MAX);
        assert_eq!(
            line.as_ptr(),
            ptr_before,
            "append_seq_in_place must not reallocate after pre-reserve"
        );
        let parsed = deserialize_entry_line(&line).unwrap();
        assert_eq!(parsed.seq, u64::MAX);
        assert_eq!(parsed.event, "zero_copy_seq");

        // Payloads right at the boundary of max_bytes truncate cleanly and preserve ring cap.
        let ring = BoundedRingLog::new(1024);
        for pad_len in [800_usize, 900, 940, 960, 1024, 4096] {
            let seq = ring
                .push(
                    LogLevel::Info,
                    "storage",
                    "boundary",
                    serde_json::json!({ "pad": "a".repeat(pad_len) }),
                )
                .unwrap();
            let stats = ring.stats().unwrap();
            assert!(
                stats.used_bytes <= ring.max_bytes(),
                "ring cap violated for pad_len={pad_len}"
            );
            let snap = ring.snapshot().unwrap();
            assert_eq!(snap.last().unwrap().seq, seq);
        }
    }
}
