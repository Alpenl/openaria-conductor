//! Bounded receipt persistence (`/data/.miro-ego/receipts/coordinator-receipts.json`
//! plus append-only hot-path WAL `coordinator-receipts.wal`) with unmounted RAM fallback,
//! pre-release `SafeSwapReceipt` bundle commits, crash-safe `PendingDeleteIntent` journal,
//! and in-flight idempotent coalescing.

use super::types::{RetainedUnsuccessfulSessionResource, SafeSwapReceipt};
use crate::util::{crc32_ieee, now_rfc3339_utc, sweep_stale_atomic_temps};
use crate::{StorageError, StorageResult};
use miro_ego_core::CoreError;
use miro_ego_core::paths::DataVolumePaths;
use miro_ego_core::sys::fs::{
    fstat, fsync_directory, read_bounded_bytes, read_bounded_json, write_bytes_atomic,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

const RECEIPTS_SNAPSHOT_FILE: &str = "coordinator-receipts.json";
const RECEIPTS_WAL_FILE: &str = "coordinator-receipts.wal";
const MAX_IDEMPOTENCY_ENTRIES: usize = 256;
const MAX_FOCUS_IDEMPOTENCY_ENTRIES: usize = 32;
const MAX_UNSUCCESSFUL_OUTCOMES: usize = 64;
const MAX_RECEIPT_FILE_BYTES: usize = 1024 * 1024;
const MAX_RECEIPT_WAL_BYTES: usize = 128 * 1024;
const MAX_RECEIPT_WAL_ENTRIES: usize = 64;
const MAX_RECEIPT_WAL_READ_BYTES: usize = MAX_RECEIPT_FILE_BYTES;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IdempotencyRecord {
    #[serde(default)]
    principal_id: String,
    key: String,
    operation: String,
    request_hash: String,
    response_json: Value,
    recorded_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct PendingDeleteIntent {
    pub principal_id: String,
    pub key: String,
    pub request_hash: String,
    pub targets: Vec<(String, String)>,
    pub recorded_at: String,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedReceipts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    volume_id: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    snapshot_seq: u64,
    idempotency: VecDeque<IdempotencyRecord>,
    safe_swap: Option<SafeSwapReceipt>,
    unsuccessful: VecDeque<RetainedUnsuccessfulSessionResource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_delete: Option<PendingDeleteIntent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReceiptWalEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    volume_id: Option<String>,
    base_seq: u64,
    record: IdempotencyRecord,
}

struct ReceiptStoreState {
    receipts: PersistedReceipts,
    loaded_from_disk: bool,
    has_unpersisted_ram_changes: bool,
    active_volume_id: Option<String>,
    wal_bytes: usize,
    wal_entries: usize,
}

type DiskErrorHookFn = Arc<dyn Fn() + Send + Sync>;

pub(super) struct ReceiptStore {
    paths: DataVolumePaths,
    state: Mutex<ReceiptStoreState>,
    on_disk_error: Mutex<Option<DiskErrorHookFn>>,
}

fn encode_wal_line(entry: &ReceiptWalEntry) -> Option<Vec<u8>> {
    let json = serde_json::to_vec(entry).ok()?;
    let crc = crc32_ieee(&json);
    let mut line = Vec::with_capacity(9 + json.len() + 1);
    line.extend_from_slice(format!("{crc:08x} ").as_bytes());
    line.extend_from_slice(&json);
    line.push(b'\n');
    Some(line)
}

fn parse_wal_line(line: &[u8]) -> Option<ReceiptWalEntry> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.len() < 10 || line[8] != b' ' {
        return None;
    }
    let crc_hex = std::str::from_utf8(&line[..8]).ok()?;
    let expected_crc = u32::from_str_radix(crc_hex, 16).ok()?;
    let payload = &line[9..];
    if crc32_ieee(payload) != expected_crc {
        return None;
    }
    serde_json::from_slice::<ReceiptWalEntry>(payload).ok()
}

fn load_receipts_from_disk(
    receipts_dir: &Path,
    expected_volume_id: Option<&str>,
    repair_wal: bool,
) -> Option<(PersistedReceipts, usize, usize)> {
    let json_path = receipts_dir.join(RECEIPTS_SNAPSHOT_FILE);
    let wal_path = receipts_dir.join(RECEIPTS_WAL_FILE);
    let snapshot_opt =
        read_bounded_json::<PersistedReceipts>(&json_path, MAX_RECEIPT_FILE_BYTES, 16).ok();
    let wal_raw_opt = read_bounded_bytes(&wal_path, MAX_RECEIPT_WAL_READ_BYTES).ok();

    if snapshot_opt.is_none() && wal_raw_opt.is_none() {
        return None;
    }

    if let Some(ref snap) = snapshot_opt
        && let (Some(expected_vid), Some(disk_vid)) =
            (expected_volume_id, snap.volume_id.as_deref())
        && disk_vid != expected_vid
    {
        return None;
    }

    let mut data = snapshot_opt.unwrap_or_default();
    let mut wal_bytes = 0_usize;
    let mut wal_entries = 0_usize;

    if let Some(raw) = wal_raw_opt {
        let mut cursor = 0_usize;
        let mut last_valid_end = 0_usize;
        let mut saw_torn_or_corrupt = false;
        let mut saw_stale_seq = false;
        let mut saw_wrong_volume = false;

        while cursor < raw.len() {
            let Some(rel_nl) = raw[cursor..].iter().position(|&b| b == b'\n') else {
                saw_torn_or_corrupt = true;
                break;
            };
            let line_end = cursor + rel_nl + 1;
            let line = &raw[cursor..cursor + rel_nl];
            cursor = line_end;
            if line.is_empty() {
                last_valid_end = line_end;
                continue;
            }
            let Some(entry) = parse_wal_line(line) else {
                saw_torn_or_corrupt = true;
                break;
            };
            last_valid_end = line_end;
            if entry.base_seq != data.snapshot_seq {
                saw_stale_seq = true;
                continue;
            }
            let target_vid = expected_volume_id.or(data.volume_id.as_deref());
            if let (Some(t), Some(e)) = (target_vid, entry.volume_id.as_deref())
                && t != e
            {
                saw_wrong_volume = true;
                continue;
            }
            if data.volume_id.is_none() && entry.volume_id.is_some() {
                data.volume_id = entry.volume_id;
            }
            ReceiptStore::push_idempotency_record(&mut data, entry.record);
            wal_entries += 1;
        }

        if repair_wal {
            if wal_entries == 0
                && !saw_wrong_volume
                && (saw_stale_seq || saw_torn_or_corrupt || raw.is_empty())
            {
                match fs::remove_file(&wal_path) {
                    Ok(()) => wal_bytes = 0,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => wal_bytes = 0,
                    Err(_) => {
                        wal_bytes = raw.len();
                        wal_entries = MAX_RECEIPT_WAL_ENTRIES;
                    }
                }
            } else if saw_torn_or_corrupt && !saw_wrong_volume && last_valid_end < raw.len() {
                let truncated = OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&wal_path)
                    .and_then(|file| {
                        let st = fstat(file.as_raw_fd())?;
                        #[allow(clippy::useless_conversion)]
                        let nlink = u64::from(st.st_nlink);
                        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || nlink != 1 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "receipt wal is not a regular single-link file",
                            ));
                        }
                        file.set_len(last_valid_end as u64)?;
                        file.sync_data()
                    })
                    .is_ok();
                if truncated {
                    wal_bytes = last_valid_end;
                } else {
                    wal_bytes = raw.len();
                    wal_entries = MAX_RECEIPT_WAL_ENTRIES;
                }
            } else if wal_entries == 0 && saw_wrong_volume {
                wal_bytes = 0;
                if saw_torn_or_corrupt {
                    // Force snapshot compaction on next write instead of appending past a torn tail.
                    wal_entries = MAX_RECEIPT_WAL_ENTRIES;
                }
            } else {
                wal_bytes = raw.len();
                if saw_torn_or_corrupt {
                    wal_entries = MAX_RECEIPT_WAL_ENTRIES;
                }
            }
        } else {
            wal_bytes = last_valid_end;
        }
    }

    Some((data, wal_bytes, wal_entries))
}

impl ReceiptStore {
    pub(super) fn open(
        paths: DataVolumePaths,
        volume_writable: bool,
        initial_volume_id: Option<&str>,
    ) -> Self {
        let (mut loaded, loaded_from_disk, wal_bytes, wal_entries) =
            if volume_writable && paths.receipts_dir().is_dir() {
                let _ = sweep_stale_atomic_temps(&paths.receipts_dir());
                match load_receipts_from_disk(&paths.receipts_dir(), initial_volume_id, true) {
                    Some((data, wb, we)) => (data, true, wb, we),
                    None => (PersistedReceipts::default(), true, 0, 0),
                }
            } else {
                (PersistedReceipts::default(), false, 0, 0)
            };
        if let Some(vid) = initial_volume_id {
            loaded.volume_id = Some(vid.to_owned());
        }
        Self {
            paths,
            state: Mutex::new(ReceiptStoreState {
                receipts: loaded,
                loaded_from_disk,
                has_unpersisted_ram_changes: false,
                active_volume_id: initial_volume_id.map(str::to_owned),
                wal_bytes,
                wal_entries,
            }),
            on_disk_error: Mutex::new(None),
        }
    }

    pub(super) fn set_on_disk_error(&self, hook: DiskErrorHookFn) {
        match self.on_disk_error.lock() {
            Ok(mut guard) => *guard = Some(hook),
            Err(poisoned) => *poisoned.into_inner() = Some(hook),
        }
    }

    fn notify_disk_error(&self) {
        let hook = match self.on_disk_error.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        if let Some(cb) = hook {
            cb();
        }
    }

    pub(super) fn is_loaded_from_disk(&self) -> bool {
        self.state.lock().is_ok_and(|g| g.loaded_from_disk)
    }

    /// Bind the receipt store to `new_volume_id`: when a different volume/card is inserted,
    /// isolate RAM state from the prior card and load the new card's receipts atomically.
    pub(super) fn bind_volume(&self, new_volume_id: Option<&str>, volume_writable: bool) {
        self.bind_volume_with_reload(new_volume_id, volume_writable, false);
    }

    /// Bind the receipt store to `new_volume_id`, forcing a fresh reload from disk when
    /// `force_reload` is `true` (e.g. external unmount/remount or generation change of the same
    /// `volume_id`) so subsequent `set_safe_swap(None)` cannot short-circuit against stale RAM.
    pub(super) fn bind_volume_with_reload(
        &self,
        new_volume_id: Option<&str>,
        volume_writable: bool,
        force_reload: bool,
    ) {
        let Some(vid) = new_volume_id else {
            return;
        };
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        let switching_cards = guard
            .active_volume_id
            .as_deref()
            .is_some_and(|prev| prev != vid);
        if switching_cards {
            guard.receipts = PersistedReceipts {
                volume_id: Some(vid.to_owned()),
                ..PersistedReceipts::default()
            };
            guard.loaded_from_disk = false;
            guard.has_unpersisted_ram_changes = false;
            guard.active_volume_id = Some(vid.to_owned());
            guard.wal_bytes = 0;
            guard.wal_entries = 0;
        } else {
            if guard.active_volume_id.is_none() {
                guard.active_volume_id = Some(vid.to_owned());
                guard.receipts.volume_id = Some(vid.to_owned());
            }
            if force_reload {
                guard.loaded_from_disk = false;
                if !guard.has_unpersisted_ram_changes {
                    guard.receipts = PersistedReceipts {
                        volume_id: Some(vid.to_owned()),
                        ..PersistedReceipts::default()
                    };
                    guard.wal_bytes = 0;
                    guard.wal_entries = 0;
                }
            }
        }
        self.ensure_loaded_from_disk_locked(&mut guard, volume_writable);
    }

    pub(super) fn matches_bound_volume(&self, volume_id: &str) -> bool {
        let Ok(guard) = self.state.lock() else {
            return false;
        };
        guard.active_volume_id.as_deref() == Some(volume_id)
    }

    pub(super) fn has_bound_volume(&self) -> bool {
        let Ok(guard) = self.state.lock() else {
            return false;
        };
        guard.active_volume_id.is_some()
    }

    pub(super) fn has_unpersisted_ram_changes(&self) -> bool {
        let Ok(guard) = self.state.lock() else {
            return false;
        };
        guard.has_unpersisted_ram_changes
    }

    /// Clear volume-bound RAM receipt state when a previously bound card is unannounced-ejected
    /// or swapped for an uninitialized blank card without `.miro-ego/volume.json`, so Card-A
    /// receipts can never replay or leak onto Card B.
    pub(super) fn unbind_volume(&self) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        if guard.active_volume_id.is_none() {
            return;
        }
        guard.receipts = PersistedReceipts::default();
        guard.loaded_from_disk = false;
        guard.has_unpersisted_ram_changes = false;
        guard.active_volume_id = None;
        guard.wal_bytes = 0;
        guard.wal_entries = 0;
    }

    /// Reload and merge on-disk `coordinator-receipts.json` + `coordinator-receipts.wal`
    /// when transitioning from an unmounted boot into a mounted writable recording volume
    /// so prior receipts are never wiped.
    pub(super) fn ensure_loaded_from_disk(&self, volume_writable: bool) {
        if !volume_writable {
            return;
        }
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        self.ensure_loaded_from_disk_locked(&mut guard, volume_writable);
    }

    fn ensure_loaded_from_disk_locked(&self, guard: &mut ReceiptStoreState, volume_writable: bool) {
        if !volume_writable || guard.loaded_from_disk {
            return;
        }
        let receipts_dir = self.paths.receipts_dir();
        if !receipts_dir.is_dir() {
            return;
        }
        let _ = sweep_stale_atomic_temps(&receipts_dir);
        let had_in_ram_changes = guard.has_unpersisted_ram_changes
            || !guard.receipts.idempotency.is_empty()
            || !guard.receipts.unsuccessful.is_empty()
            || guard.receipts.safe_swap.is_some()
            || guard.receipts.pending_delete.is_some();

        if let Some((disk, disk_wal_bytes, disk_wal_entries)) =
            load_receipts_from_disk(&receipts_dir, guard.active_volume_id.as_deref(), true)
        {
            let same_volume = match (&guard.active_volume_id, &disk.volume_id) {
                (Some(active_vid), Some(disk_vid)) => active_vid == disk_vid,
                _ => true,
            };
            if same_volume {
                if guard.active_volume_id.is_none() {
                    guard.active_volume_id = disk.volume_id.clone();
                }
                if guard.receipts.volume_id.is_none() {
                    guard.receipts.volume_id =
                        guard.active_volume_id.clone().or(disk.volume_id.clone());
                }
                guard.receipts.snapshot_seq = disk.snapshot_seq;
                guard.wal_bytes = disk_wal_bytes;
                guard.wal_entries = disk_wal_entries;

                let mut merged_unsuccessful = disk.unsuccessful;
                for mem_item in guard.receipts.unsuccessful.drain(..) {
                    let sid = mem_item.outcome.recording_state.session_id.clone();
                    merged_unsuccessful
                        .retain(|existing| existing.outcome.recording_state.session_id != sid);
                    merged_unsuccessful.push_back(mem_item);
                }
                while merged_unsuccessful.len() > MAX_UNSUCCESSFUL_OUTCOMES {
                    merged_unsuccessful.pop_front();
                }
                guard.receipts.unsuccessful = merged_unsuccessful;

                let mut merged_idem = disk.idempotency;
                for mem_rec in guard.receipts.idempotency.drain(..) {
                    merged_idem.retain(|r| {
                        !(r.principal_id == mem_rec.principal_id
                            && r.operation == mem_rec.operation
                            && r.key == mem_rec.key)
                    });
                    merged_idem.push_back(mem_rec);
                }
                while merged_idem.len() > MAX_IDEMPOTENCY_ENTRIES {
                    merged_idem.pop_front();
                }
                guard.receipts.idempotency = merged_idem;

                if guard.receipts.safe_swap.is_none() {
                    guard.receipts.safe_swap = disk.safe_swap;
                }
                if guard.receipts.pending_delete.is_none() {
                    guard.receipts.pending_delete = disk.pending_delete;
                }
            }
        }

        guard.loaded_from_disk = true;
        if had_in_ram_changes {
            let _ = self.persist_locked(guard, true);
        }
    }

    pub(super) fn lookup_idempotency(
        &self,
        principal_id: &str,
        operation: &str,
        key: &str,
        request_hash: &str,
        volume_writable: bool,
    ) -> StorageResult<Option<Value>> {
        self.ensure_loaded_from_disk(volume_writable);
        let guard = self
            .state
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("receipt_store")))?;
        if let Some(found) =
            guard.receipts.idempotency.iter().find(|r| {
                r.principal_id == principal_id && r.operation == operation && r.key == key
            })
        {
            if found.request_hash != request_hash {
                return Err(StorageError::conflict(
                    "idempotency_conflict",
                    "Idempotency-Key reused with different request parameters",
                ));
            }
            return Ok(Some(found.response_json.clone()));
        }
        Ok(None)
    }

    /// Look up an idempotency receipt while only invoking `probe_writable` if receipts
    /// have not yet been loaded from `/data`.
    pub(super) fn lookup_idempotency_lazy(
        &self,
        principal_id: &str,
        operation: &str,
        key: &str,
        request_hash: &str,
        probe_writable: impl FnOnce() -> bool,
    ) -> StorageResult<Option<Value>> {
        let volume_writable = if self.is_loaded_from_disk() {
            false
        } else {
            probe_writable()
        };
        self.lookup_idempotency(principal_id, operation, key, request_hash, volume_writable)
    }

    fn push_idempotency_record(receipts: &mut PersistedReceipts, record: IdempotencyRecord) {
        receipts.idempotency.retain(|r| {
            !(r.principal_id == record.principal_id
                && r.operation == record.operation
                && r.key == record.key)
        });
        if record.operation == "set_camera_focus" {
            let focus_count = receipts
                .idempotency
                .iter()
                .filter(|r| r.operation == "set_camera_focus")
                .count();
            if focus_count >= MAX_FOCUS_IDEMPOTENCY_ENTRIES
                && let Some(pos) = receipts
                    .idempotency
                    .iter()
                    .position(|r| r.operation == "set_camera_focus")
            {
                receipts.idempotency.remove(pos);
            }
        }
        while receipts.idempotency.len() >= MAX_IDEMPOTENCY_ENTRIES {
            receipts.idempotency.pop_front();
        }
        receipts.idempotency.push_back(record);
    }

    fn insert_idempotency_locked(
        receipts: &mut PersistedReceipts,
        principal_id: &str,
        operation: &str,
        key: &str,
        request_hash: &str,
        response_json: Value,
    ) -> IdempotencyRecord {
        let record = IdempotencyRecord {
            principal_id: principal_id.to_owned(),
            key: key.to_owned(),
            operation: operation.to_owned(),
            request_hash: request_hash.to_owned(),
            response_json,
            recorded_at: now_rfc3339_utc(),
        };
        Self::push_idempotency_record(receipts, record.clone());
        record
    }

    /// Persist a hot-path idempotency receipt (`start_capture`, `pause_capture`,
    /// `resume_capture`, `stop_capture`, `set_camera_focus`) by appending a single
    /// CRC32-checked record to `coordinator-receipts.wal` with zero full-file rewrite
    /// and zero `syncfs(/data)`, compacting atomically without `syncfs` when bounded.
    pub(super) fn store_idempotency(
        &self,
        principal_id: &str,
        operation: &str,
        key: &str,
        request_hash: &str,
        response_json: Value,
        volume_writable: bool,
    ) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        self.ensure_loaded_from_disk_locked(&mut guard, volume_writable);
        let record = Self::insert_idempotency_locked(
            &mut guard.receipts,
            principal_id,
            operation,
            key,
            request_hash,
            response_json,
        );
        if volume_writable {
            if guard.has_unpersisted_ram_changes {
                let _ = self.persist_locked(&mut guard, true);
            } else {
                self.append_wal_locked(&mut guard, record);
            }
        } else {
            guard.has_unpersisted_ram_changes = true;
        }
    }

    /// Compact any pending `coordinator-receipts.wal` entries (or unpersisted RAM changes)
    /// durably into `coordinator-receipts.json` (used during graceful coordinator shutdown).
    pub(super) fn flush_if_dirty(&self, volume_writable: bool) {
        if !volume_writable {
            return;
        }
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        if (guard.loaded_from_disk && guard.wal_entries > 0) || guard.has_unpersisted_ram_changes {
            let _ = self.persist_locked(&mut guard, true);
        }
    }

    /// Atomically persist `safe_swap` (when `Some`) and the optional `stop_capture` idempotency
    /// receipt in a single durable write BEFORE the recording volume is marked `released = true`.
    /// Fails closed if the volume is not writable or persistence fails, rolling back in-memory
    /// receipt state (STO-07).
    pub(super) fn commit_safe_swap_bundle(
        &self,
        idem_entry: Option<(&str, &str, &str, Value)>,
        receipt: Option<SafeSwapReceipt>,
        volume_id: Option<&str>,
        volume_writable: bool,
    ) -> StorageResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("receipt_store")))?;
        self.ensure_loaded_from_disk_locked(&mut guard, volume_writable);
        if !volume_writable {
            return Err(StorageError::Unavailable {
                message: "recording volume is not writable to persist safe_swap receipt".to_owned(),
            });
        }
        let prev_receipts = guard.receipts.clone();
        let prev_active_vid = guard.active_volume_id.clone();
        if let Some(vid) = volume_id.or_else(|| receipt.as_ref().map(|r| r.volume_id.as_str())) {
            guard.receipts.volume_id = Some(vid.to_owned());
            guard.active_volume_id = Some(vid.to_owned());
        }
        guard.receipts.safe_swap = receipt;
        if let Some((principal_id, key, req_hash, response_json)) = idem_entry {
            let _ = Self::insert_idempotency_locked(
                &mut guard.receipts,
                principal_id,
                "stop_capture",
                key,
                req_hash,
                response_json,
            );
        }
        if let Err(err) = self.persist_locked(&mut guard, true) {
            guard.receipts = prev_receipts;
            guard.active_volume_id = prev_active_vid;
            return Err(err);
        }
        Ok(())
    }

    /// Roll back an aborted `SafeSwap` receipt (and optional `stop_capture` idempotency entry)
    /// when post-commit zero-handle verification detects lingering handles.
    pub(super) fn rollback_safe_swap_bundle(
        &self,
        idem_key: Option<(&str, &str)>,
        volume_writable: bool,
    ) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        self.ensure_loaded_from_disk_locked(&mut guard, volume_writable);
        guard.receipts.safe_swap = None;
        if let Some((principal_id, key)) = idem_key {
            guard.receipts.idempotency.retain(|r| {
                !(r.principal_id == principal_id && r.operation == "stop_capture" && r.key == key)
            });
        }
        if volume_writable {
            let _ = self.persist_locked(&mut guard, true);
        } else {
            guard.has_unpersisted_ram_changes = true;
        }
    }

    pub(super) fn set_pending_delete_intent(
        &self,
        intent: Option<PendingDeleteIntent>,
        volume_writable: bool,
    ) -> StorageResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("receipt_store")))?;
        self.ensure_loaded_from_disk_locked(&mut guard, volume_writable);
        if intent.is_some() && !volume_writable {
            return Err(StorageError::Unavailable {
                message: "recording volume is not writable to persist pending_delete intent"
                    .to_owned(),
            });
        }
        let prev_pending = guard.receipts.pending_delete.clone();
        guard.receipts.pending_delete = intent;
        if volume_writable {
            if let Err(err) = self.persist_locked(&mut guard, true) {
                guard.receipts.pending_delete = prev_pending;
                return Err(err);
            }
        } else {
            guard.has_unpersisted_ram_changes = true;
        }
        Ok(())
    }

    /// Peek any uncompleted `PendingDeleteIntent` without clearing it from disk until
    /// `commit_delete_sessions_bundle` succeeds after unlink + `forget_paths`.
    pub(super) fn peek_pending_delete_intent(
        &self,
        volume_writable: bool,
    ) -> Option<PendingDeleteIntent> {
        self.ensure_loaded_from_disk(volume_writable);
        let Ok(guard) = self.state.lock() else {
            return None;
        };
        guard.receipts.pending_delete.clone()
    }

    /// Atomically clear `pending_delete` and commit the `delete_sessions` idempotency receipt
    /// BEFORE unlinking directories inside `.miro-ego/deleting/`.
    ///
    /// R2-STO-05: Rolls back the full `PersistedReceipts` snapshot (including the idempotency
    /// entry and `has_unpersisted_ram_changes`) on failure so RAM idempotency never diverges
    /// from on-disk receipts.
    pub(super) fn commit_delete_sessions_bundle(
        &self,
        principal_id: &str,
        key: &str,
        request_hash: &str,
        response_json: Value,
        volume_writable: bool,
    ) -> StorageResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("receipt_store")))?;
        self.ensure_loaded_from_disk_locked(&mut guard, volume_writable);
        if !volume_writable {
            return Err(StorageError::Unavailable {
                message: "recording volume is not writable to persist delete_sessions receipt"
                    .to_owned(),
            });
        }
        let prev_receipts = guard.receipts.clone();
        let prev_unpersisted = guard.has_unpersisted_ram_changes;
        guard.receipts.pending_delete = None;
        let _ = Self::insert_idempotency_locked(
            &mut guard.receipts,
            principal_id,
            "delete_sessions",
            key,
            request_hash,
            response_json,
        );
        if let Err(err) = self.persist_locked(&mut guard, true) {
            guard.receipts = prev_receipts;
            guard.has_unpersisted_ram_changes = prev_unpersisted;
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn set_safe_swap(&self, receipt: Option<SafeSwapReceipt>, volume_writable: bool) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        self.ensure_loaded_from_disk_locked(&mut guard, volume_writable);
        if guard.receipts.safe_swap == receipt {
            return;
        }
        guard.receipts.safe_swap = receipt;
        if volume_writable {
            let _ = self.persist_locked(&mut guard, true);
        } else {
            guard.has_unpersisted_ram_changes = true;
        }
    }

    pub(super) fn get_safe_swap(
        &self,
        volume_writable: bool,
    ) -> StorageResult<Option<SafeSwapReceipt>> {
        self.ensure_loaded_from_disk(volume_writable);
        let guard = self
            .state
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("receipt_store")))?;
        Ok(guard.receipts.safe_swap.clone())
    }

    pub(super) fn record_unsuccessful(
        &self,
        resource: RetainedUnsuccessfulSessionResource,
        volume_writable: bool,
    ) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        self.ensure_loaded_from_disk_locked(&mut guard, volume_writable);
        let sid = resource.outcome.recording_state.session_id.clone();
        guard
            .receipts
            .unsuccessful
            .retain(|item| item.outcome.recording_state.session_id != sid);
        while guard.receipts.unsuccessful.len() >= MAX_UNSUCCESSFUL_OUTCOMES {
            guard.receipts.unsuccessful.pop_front();
        }
        guard.receipts.unsuccessful.push_back(resource);
        if volume_writable {
            let _ = self.persist_locked(&mut guard, true);
        } else {
            guard.has_unpersisted_ram_changes = true;
        }
    }

    pub(super) fn get_unsuccessful(
        &self,
        session_id: &str,
        volume_writable: bool,
    ) -> StorageResult<Option<RetainedUnsuccessfulSessionResource>> {
        self.ensure_loaded_from_disk(volume_writable);
        let guard = self
            .state
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("receipt_store")))?;
        Ok(guard
            .receipts
            .unsuccessful
            .iter()
            .find(|item| item.outcome.recording_state.session_id == session_id)
            .cloned())
    }

    /// Append a single CRC32-framed idempotency entry to `coordinator-receipts.wal`,
    /// syncing file data (`sync_data()`; plus `sync_all()` + `fsync_directory` once when
    /// creating a new WAL file) and closing the descriptor immediately so zero open handles
    /// remain on `/data`. When the WAL reaches its bounded size or entry cap, compacts
    /// atomically and durably (`fsync_directory` before unlinking the WAL) to
    /// `coordinator-receipts.json`.
    fn append_wal_locked(&self, state: &mut ReceiptStoreState, record: IdempotencyRecord) {
        let receipts_dir = self.paths.receipts_dir();
        if !receipts_dir.is_dir() {
            state.has_unpersisted_ram_changes = true;
            self.notify_disk_error();
            return;
        }
        let entry = ReceiptWalEntry {
            volume_id: state
                .receipts
                .volume_id
                .clone()
                .or_else(|| state.active_volume_id.clone()),
            base_seq: state.receipts.snapshot_seq,
            record,
        };
        let Some(line) = encode_wal_line(&entry) else {
            state.has_unpersisted_ram_changes = true;
            return;
        };
        if state.wal_entries >= MAX_RECEIPT_WAL_ENTRIES
            || state.wal_bytes.saturating_add(line.len()) > MAX_RECEIPT_WAL_BYTES
        {
            let _ = self.persist_locked(state, true);
            return;
        }
        let wal_path = receipts_dir.join(RECEIPTS_WAL_FILE);
        let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o640)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&wal_path)
        else {
            state.has_unpersisted_ram_changes = true;
            self.notify_disk_error();
            return;
        };
        let Ok(st) = fstat(file.as_raw_fd()) else {
            state.has_unpersisted_ram_changes = true;
            self.notify_disk_error();
            return;
        };
        #[allow(clippy::useless_conversion)]
        let nlink = u64::from(st.st_nlink);
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || nlink != 1 {
            state.has_unpersisted_ram_changes = true;
            return;
        }
        let Ok(orig_len) = u64::try_from(st.st_size) else {
            state.has_unpersisted_ram_changes = true;
            return;
        };
        let durable_write: io::Result<()> = (|| {
            file.write_all(&line)?;
            if orig_len == 0 {
                // Newly created WAL file: sync inode/data and directory entry once per
                // compaction cycle so the file name and contents survive power loss on exFAT.
                file.sync_all()?;
                fsync_directory(&receipts_dir)?;
            } else {
                // Existing WAL file: single-file fdatasync keeps hot-path appends crash-safe
                // without triggering whole-FS syncfs.
                file.sync_data()?;
            }
            Ok(())
        })();
        if durable_write.is_ok() {
            state.wal_bytes = state.wal_bytes.saturating_add(line.len());
            state.wal_entries = state.wal_entries.saturating_add(1);
        } else {
            state.has_unpersisted_ram_changes = true;
            self.notify_disk_error();
            if file.set_len(orig_len).is_err() || file.sync_data().is_err() {
                state.wal_entries = MAX_RECEIPT_WAL_ENTRIES;
            }
        }
    }

    /// Persist receipts strictly onto `/data/.miro-ego/receipts/` when mounted and writable,
    /// evicting oldest idempotency entries until serialized size `<= MAX_RECEIPT_FILE_BYTES`.
    /// Always syncs the renamed `coordinator-receipts.json` directory entry BEFORE unlinking
    /// `coordinator-receipts.wal`, and never zeroes WAL counters if unlinking fails.
    fn persist_locked(&self, state: &mut ReceiptStoreState, sync_dir: bool) -> StorageResult<()> {
        let receipts_dir = self.paths.receipts_dir();
        if !receipts_dir.is_dir() {
            state.has_unpersisted_ram_changes = true;
            self.notify_disk_error();
            return Err(StorageError::Unavailable {
                message: format!(
                    "receipts directory {} is unavailable",
                    receipts_dir.display()
                ),
            });
        }
        let prev_seq = state.receipts.snapshot_seq;
        state.receipts.snapshot_seq = prev_seq.wrapping_add(1);
        loop {
            let mut bytes = match serde_json::to_vec(&state.receipts) {
                Ok(bytes) => bytes,
                Err(err) => {
                    state.receipts.snapshot_seq = prev_seq;
                    state.has_unpersisted_ram_changes = true;
                    return Err(StorageError::io(
                        "receipt_serialize_failed",
                        "serialize coordinator receipts",
                        io::Error::other(err),
                    ));
                }
            };
            bytes.push(b'\n');
            if bytes.len() <= MAX_RECEIPT_FILE_BYTES {
                let json_path = receipts_dir.join(RECEIPTS_SNAPSHOT_FILE);
                // ALWAYS pass `sync_dir = true` to `write_bytes_atomic` so the atomic
                // `rename(temp -> coordinator-receipts.json)` is durably synced in the
                // directory BEFORE removing `coordinator-receipts.wal`.
                match write_bytes_atomic(&json_path, &bytes, 0o640, true) {
                    Ok(()) => {
                        state.has_unpersisted_ram_changes = false;
                        let wal_path = receipts_dir.join(RECEIPTS_WAL_FILE);
                        match fs::remove_file(&wal_path) {
                            Ok(()) => {
                                state.wal_bytes = 0;
                                state.wal_entries = 0;
                                if sync_dir {
                                    let _ = fsync_directory(&receipts_dir);
                                }
                            }
                            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                                state.wal_bytes = 0;
                                state.wal_entries = 0;
                            }
                            Err(_) => {
                                // Unlink failed: keep WAL counters non-zero/saturated so the next
                                // write does not append mixed `base_seq` entries or grow unbounded.
                                state.wal_entries = state.wal_entries.max(MAX_RECEIPT_WAL_ENTRIES);
                                state.wal_bytes = state.wal_bytes.max(MAX_RECEIPT_WAL_BYTES);
                            }
                        }
                        return Ok(());
                    }
                    Err(err) => {
                        state.receipts.snapshot_seq = prev_seq;
                        state.has_unpersisted_ram_changes = true;
                        self.notify_disk_error();
                        return Err(StorageError::io(
                            "receipt_persist_failed",
                            "persist coordinator receipts",
                            err,
                        ));
                    }
                }
            }
            if state.receipts.idempotency.pop_front().is_some() {
                continue;
            }
            if state.receipts.unsuccessful.len() > 1 {
                state.receipts.unsuccessful.pop_front();
                continue;
            }
            state.receipts.snapshot_seq = prev_seq;
            state.has_unpersisted_ram_changes = true;
            return Err(StorageError::Unavailable {
                message: format!(
                    "coordinator receipts exceed maximum persisted size ({MAX_RECEIPT_FILE_BYTES} bytes)"
                ),
            });
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct InFlightKey {
    principal_id: String,
    operation: &'static str,
    key: String,
}

enum InFlightOutcome {
    Running,
    Succeeded(Value),
    Failed(StorageError),
}

struct InFlightSlot {
    request_hash: String,
    outcome: Mutex<InFlightOutcome>,
    cv: Condvar,
}

pub(super) struct InFlightTracker {
    entries: Mutex<HashMap<InFlightKey, Arc<InFlightSlot>>>,
}

pub(super) enum InFlightRegistration<'a> {
    Leader(InFlightLeaderGuard<'a>),
    Replayed(Value),
}

pub(super) struct InFlightLeaderGuard<'a> {
    tracker: &'a InFlightTracker,
    key: InFlightKey,
    slot: Arc<InFlightSlot>,
    completed: bool,
}

impl InFlightLeaderGuard<'_> {
    pub(super) fn succeed(mut self, response_json: Value) {
        if let Ok(mut guard) = self.slot.outcome.lock() {
            *guard = InFlightOutcome::Succeeded(response_json);
        }
        if let Ok(mut map) = self.tracker.entries.lock() {
            map.remove(&self.key);
        }
        self.slot.cv.notify_all();
        self.completed = true;
    }

    pub(super) fn fail(mut self, err: &StorageError) {
        if let Ok(mut guard) = self.slot.outcome.lock() {
            *guard = InFlightOutcome::Failed(clone_storage_error(err));
        }
        if let Ok(mut map) = self.tracker.entries.lock() {
            map.remove(&self.key);
        }
        self.slot.cv.notify_all();
        self.completed = true;
    }
}

impl Drop for InFlightLeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            if let Ok(mut guard) = self.slot.outcome.lock() {
                *guard = InFlightOutcome::Failed(StorageError::conflict(
                    "idempotency_aborted",
                    "in-flight idempotent command aborted before completion",
                ));
            }
            if let Ok(mut map) = self.tracker.entries.lock() {
                map.remove(&self.key);
            }
            self.slot.cv.notify_all();
        }
    }
}

impl InFlightTracker {
    pub(super) fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub(super) fn acquire(
        &self,
        principal_id: &str,
        operation: &'static str,
        key: &str,
        request_hash: &str,
    ) -> StorageResult<InFlightRegistration<'_>> {
        let map_key = InFlightKey {
            principal_id: principal_id.to_owned(),
            operation,
            key: key.to_owned(),
        };
        let existing_slot = {
            let mut map = self
                .entries
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("inflight_idempotency")))?;
            if let Some(existing) = map.get(&map_key) {
                if existing.request_hash != request_hash {
                    return Err(StorageError::conflict(
                        "idempotency_conflict",
                        "Idempotency-Key is currently in flight with different request parameters",
                    ));
                }
                Some(Arc::clone(existing))
            } else {
                let slot = Arc::new(InFlightSlot {
                    request_hash: request_hash.to_owned(),
                    outcome: Mutex::new(InFlightOutcome::Running),
                    cv: Condvar::new(),
                });
                map.insert(map_key.clone(), Arc::clone(&slot));
                return Ok(InFlightRegistration::Leader(InFlightLeaderGuard {
                    tracker: self,
                    key: map_key,
                    slot,
                    completed: false,
                }));
            }
        };

        let Some(slot) = existing_slot else {
            return Err(StorageError::conflict(
                "idempotency_aborted",
                "missing in-flight idempotency slot",
            ));
        };
        let mut guard = slot
            .outcome
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("inflight_slot")))?;
        while matches!(*guard, InFlightOutcome::Running) {
            let (next, wait_res) = slot
                .cv
                .wait_timeout(guard, Duration::from_secs(30))
                .map_err(|_| StorageError::Core(CoreError::poisoned("inflight_slot")))?;
            guard = next;
            if wait_res.timed_out() && matches!(*guard, InFlightOutcome::Running) {
                return Err(StorageError::conflict(
                    "capture_busy",
                    "timed out waiting for concurrent idempotent operation to finish",
                ));
            }
        }
        match &*guard {
            InFlightOutcome::Succeeded(val) => Ok(InFlightRegistration::Replayed(val.clone())),
            InFlightOutcome::Failed(err) => Err(clone_storage_error(err)),
            InFlightOutcome::Running => Err(StorageError::conflict(
                "capture_busy",
                "concurrent idempotent operation is still running",
            )),
        }
    }
}

pub(super) fn clone_storage_error(err: &StorageError) -> StorageError {
    match err {
        StorageError::Unavailable { message } => StorageError::Unavailable {
            message: message.clone(),
        },
        StorageError::ServiceUnavailable { code, message } => StorageError::ServiceUnavailable {
            code,
            message: message.clone(),
        },
        StorageError::VolumeInvalid { message } => StorageError::VolumeInvalid {
            message: message.clone(),
        },
        StorageError::NotFound { session_id } => StorageError::NotFound {
            session_id: session_id.clone(),
        },
        StorageError::Catalog { message } => StorageError::Catalog {
            message: message.clone(),
        },
        StorageError::CatalogChanged { catalog_revision } => StorageError::CatalogChanged {
            catalog_revision: catalog_revision.clone(),
        },
        StorageError::InvalidInput { code, message } => StorageError::InvalidInput {
            code,
            message: message.clone(),
        },
        StorageError::Conflict { code, message } => StorageError::Conflict {
            code,
            message: message.clone(),
        },
        StorageError::CaptureBusy { state, message } => StorageError::CaptureBusy {
            state: *state,
            message: message.clone(),
        },
        StorageError::Unprocessable { code, message } => StorageError::Unprocessable {
            code,
            message: message.clone(),
        },
        StorageError::Locked { code, message } => StorageError::Locked {
            code,
            message: message.clone(),
        },
        StorageError::Unsupported { code, message } => StorageError::Unsupported {
            code,
            message: message.clone(),
        },
        StorageError::Integrity { code, message } => StorageError::Integrity {
            code,
            message: message.clone(),
        },
        StorageError::RangeNotSatisfiable { total_bytes } => StorageError::RangeNotSatisfiable {
            total_bytes: *total_bytes,
        },
        StorageError::Io {
            code,
            context,
            source,
        } => StorageError::Io {
            code,
            context: context.clone(),
            source: io::Error::new(source.kind(), source.to_string()),
        },
        StorageError::Core(core_err) => match core_err {
            CoreError::InvalidInput { code, message } => {
                StorageError::Core(CoreError::InvalidInput {
                    code,
                    message: message.clone(),
                })
            }
            CoreError::InvalidConfig { code, message } => {
                StorageError::Core(CoreError::InvalidConfig {
                    code,
                    message: message.clone(),
                })
            }
            CoreError::LockBusy { message } => StorageError::Core(CoreError::LockBusy {
                message: message.clone(),
            }),
            CoreError::Poisoned { resource } => StorageError::Core(CoreError::poisoned(resource)),
            CoreError::Io {
                code,
                context,
                source,
            } => StorageError::Core(CoreError::Io {
                code,
                context: context.clone(),
                source: io::Error::new(source.kind(), source.to_string()),
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::types::SAFE_SWAP_RECEIPT_SCHEMA;
    use miro_ego_core::ids::{new_uuid_v4, new_uuid_v7};
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempReceiptsEnv {
        root: PathBuf,
        paths: DataVolumePaths,
    }

    impl TempReceiptsEnv {
        fn new(label: &str) -> Self {
            let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "miro-ego-receipts-unit-{label}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let paths = DataVolumePaths::new(&root);
            fs::create_dir_all(paths.receipts_dir()).unwrap();
            Self { root, paths }
        }

        fn json_path(&self) -> PathBuf {
            self.paths.receipts_dir().join(RECEIPTS_SNAPSHOT_FILE)
        }

        fn wal_path(&self) -> PathBuf {
            self.paths.receipts_dir().join(RECEIPTS_WAL_FILE)
        }
    }

    impl Drop for TempReceiptsEnv {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn sample_safe_swap(volume_id: &str) -> SafeSwapReceipt {
        SafeSwapReceipt {
            schema: SAFE_SWAP_RECEIPT_SCHEMA.to_owned(),
            session_id: new_uuid_v7(),
            volume_id: volume_id.to_owned(),
            generation_id: new_uuid_v4(),
            manifest_id: new_uuid_v7(),
            manifest_sha256: "a".repeat(64),
            sealed_at: "2026-12-02T00:00:00Z".to_owned(),
            released_at: "2026-12-02T00:00:01Z".to_owned(),
            release_state: "device-released".to_owned(),
            open_handle_count: 0,
        }
    }

    #[test]
    fn set_safe_swap_short_circuits_with_zero_disk_io_when_unchanged() {
        let env = TempReceiptsEnv::new("short-circuit");
        let vid = new_uuid_v4();
        let store = ReceiptStore::open(env.paths.clone(), true, Some(&vid));

        // Calling set_safe_swap(None) when already None must not create any file on disk.
        store.set_safe_swap(None, true);
        assert!(!env.json_path().exists());
        assert!(!env.wal_path().exists());

        // Transition None -> Some(receipt) persists snapshot_seq = 1.
        let receipt = sample_safe_swap(&vid);
        store.set_safe_swap(Some(receipt.clone()), true);
        let snap1: PersistedReceipts =
            serde_json::from_slice(&fs::read(env.json_path()).unwrap()).unwrap();
        assert_eq!(snap1.snapshot_seq, 1);
        assert_eq!(snap1.safe_swap.as_ref(), Some(&receipt));

        // Setting identical Some(receipt) again short-circuits (snapshot_seq remains 1).
        store.set_safe_swap(Some(receipt.clone()), true);
        let snap1_again: PersistedReceipts =
            serde_json::from_slice(&fs::read(env.json_path()).unwrap()).unwrap();
        assert_eq!(snap1_again.snapshot_seq, 1);

        // Transition Some -> None persists snapshot_seq = 2.
        store.set_safe_swap(None, true);
        let snap2: PersistedReceipts =
            serde_json::from_slice(&fs::read(env.json_path()).unwrap()).unwrap();
        assert_eq!(snap2.snapshot_seq, 2);
        assert!(snap2.safe_swap.is_none());

        // Calling set_safe_swap(None) again short-circuits (snapshot_seq remains 2).
        store.set_safe_swap(None, true);
        let snap2_again: PersistedReceipts =
            serde_json::from_slice(&fs::read(env.json_path()).unwrap()).unwrap();
        assert_eq!(snap2_again.snapshot_seq, 2);
    }

    #[test]
    fn store_idempotency_wal_replays_repairs_torn_tail_isolates_volumes_and_compacts() {
        let env = TempReceiptsEnv::new("wal-replay");
        let vid_a = new_uuid_v4();
        let vid_b = new_uuid_v4();
        let store = ReceiptStore::open(env.paths.clone(), true, Some(&vid_a));

        // Hot-path idempotency writes go to WAL only (no full-file rewrite of JSON).
        store.store_idempotency(
            "op-1",
            "pause_capture",
            "pause-k1",
            "hash-p1",
            json!({"state": "paused"}),
            true,
        );
        store.store_idempotency(
            "op-1",
            "resume_capture",
            "resume-k1",
            "hash-r1",
            json!({"state": "recording"}),
            true,
        );
        assert!(env.wal_path().is_file());
        assert!(!env.json_path().exists());

        // Reopen without flush -> WAL replays both records and preserves conflict detection.
        let reopened = ReceiptStore::open(env.paths.clone(), true, Some(&vid_a));
        assert_eq!(
            reopened
                .lookup_idempotency("op-1", "pause_capture", "pause-k1", "hash-p1", true)
                .unwrap(),
            Some(json!({"state": "paused"}))
        );
        assert_eq!(
            reopened
                .lookup_idempotency("op-1", "resume_capture", "resume-k1", "hash-r1", true)
                .unwrap(),
            Some(json!({"state": "recording"}))
        );
        let conflict = reopened
            .lookup_idempotency("op-1", "pause_capture", "pause-k1", "wrong-hash", true)
            .unwrap_err();
        assert_eq!(conflict.code(), "idempotency_conflict");

        // Volume isolation (with volume_writable = true so load_receipts_from_disk actually runs):
        // opening with a different volume_id must NOT replay vid_a WAL entries and must NOT unlink
        // another volume's WAL.
        let other_card = ReceiptStore::open(env.paths.clone(), true, Some(&vid_b));
        assert_eq!(
            other_card
                .lookup_idempotency("op-1", "pause_capture", "pause-k1", "hash-p1", true)
                .unwrap(),
            None
        );
        assert!(
            env.wal_path().is_file(),
            "mismatched volume_id open must not silently unlink another volume's WAL"
        );

        // Append torn/corrupt tail to WAL -> reopen repairs tail, preserves valid prefix,
        // and subsequent appends survive the next reopen.
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(env.wal_path())
                .unwrap();
            f.write_all(b"deadbeef {\"broken\":true}\n{\"unterminated")
                .unwrap();
        }
        let repaired = ReceiptStore::open(env.paths.clone(), true, Some(&vid_a));
        assert_eq!(
            repaired
                .lookup_idempotency("op-1", "pause_capture", "pause-k1", "hash-p1", true)
                .unwrap(),
            Some(json!({"state": "paused"}))
        );
        repaired.store_idempotency(
            "op-1",
            "stop_capture",
            "stop-k1",
            "hash-s1",
            json!({"state": "finalizing"}),
            true,
        );
        let after_repair = ReceiptStore::open(env.paths.clone(), true, Some(&vid_a));
        assert_eq!(
            after_repair
                .lookup_idempotency("op-1", "stop_capture", "stop-k1", "hash-s1", true)
                .unwrap(),
            Some(json!({"state": "finalizing"}))
        );

        // SafeSwap bundle commit compacts snapshot and removes WAL cleanly.
        let receipt = sample_safe_swap(&vid_a);
        after_repair
            .commit_safe_swap_bundle(
                Some(("op-1", "swap-k1", "hash-sw1", json!(null))),
                Some(receipt.clone()),
                Some(&vid_a),
                true,
            )
            .unwrap();
        assert!(env.json_path().is_file());
        assert!(!env.wal_path().exists());

        // Plant a stale WAL entry with base_seq=0 (snapshot is now seq=1) -> ignored & deleted on reopen.
        let stale_line = encode_wal_line(&ReceiptWalEntry {
            volume_id: Some(vid_a.clone()),
            base_seq: 0,
            record: IdempotencyRecord {
                principal_id: "op-1".to_owned(),
                key: "stale-k".to_owned(),
                operation: "pause_capture".to_owned(),
                request_hash: "stale-h".to_owned(),
                response_json: json!({"stale": true}),
                recorded_at: now_rfc3339_utc(),
            },
        })
        .unwrap();
        fs::write(env.wal_path(), stale_line).unwrap();
        let post_swap = ReceiptStore::open(env.paths.clone(), true, Some(&vid_a));
        assert_eq!(
            post_swap
                .lookup_idempotency("op-1", "pause_capture", "stale-k", "stale-h", true)
                .unwrap(),
            None
        );
        assert!(!env.wal_path().exists());
        assert_eq!(post_swap.get_safe_swap(true).unwrap(), Some(receipt));

        // Mismatched snapshot volume_id must short-circuit immediately without replaying any
        // base_seq=0, volume_id=None WAL entry and without unlinking the WAL.
        let unlabelled_wal = encode_wal_line(&ReceiptWalEntry {
            volume_id: None,
            base_seq: 0,
            record: IdempotencyRecord {
                principal_id: "op-1".to_owned(),
                key: "unlabelled-k".to_owned(),
                operation: "pause_capture".to_owned(),
                request_hash: "unlabelled-h".to_owned(),
                response_json: json!({"leaked": true}),
                recorded_at: now_rfc3339_utc(),
            },
        })
        .unwrap();
        fs::write(env.wal_path(), unlabelled_wal).unwrap();
        let mismatched_snap = ReceiptStore::open(env.paths.clone(), true, Some(&vid_b));
        assert_eq!(
            mismatched_snap
                .lookup_idempotency(
                    "op-1",
                    "pause_capture",
                    "unlabelled-k",
                    "unlabelled-h",
                    true
                )
                .unwrap(),
            None
        );
        assert!(mismatched_snap.get_safe_swap(true).unwrap().is_none());
        assert!(
            env.wal_path().is_file(),
            "snapshot volume mismatch must not unlink another volume's WAL"
        );
    }

    #[test]
    fn store_idempotency_auto_compacts_when_wal_entry_cap_reached() {
        let env = TempReceiptsEnv::new("wal-compact");
        let vid = new_uuid_v4();
        let store = ReceiptStore::open(env.paths.clone(), true, Some(&vid));

        for i in 0..(MAX_RECEIPT_WAL_ENTRIES + 5) {
            store.store_idempotency(
                "op-1",
                "pause_capture",
                &format!("k-{i}"),
                &format!("h-{i}"),
                json!({"idx": i}),
                true,
            );
        }

        // Compaction must have materialized coordinator-receipts.json while keeping WAL small.
        assert!(env.json_path().is_file());
        let wal_size = fs::metadata(env.wal_path()).map_or(0, |m| m.len());
        assert!(wal_size < MAX_RECEIPT_WAL_BYTES as u64);

        // Flush on graceful close compacts remaining WAL entries and deletes WAL.
        store.flush_if_dirty(true);
        assert!(!env.wal_path().exists());

        let reopened = ReceiptStore::open(env.paths.clone(), true, Some(&vid));
        for i in 0..(MAX_RECEIPT_WAL_ENTRIES + 5) {
            assert_eq!(
                reopened
                    .lookup_idempotency(
                        "op-1",
                        "pause_capture",
                        &format!("k-{i}"),
                        &format!("h-{i}"),
                        true
                    )
                    .unwrap(),
                Some(json!({"idx": i}))
            );
        }
    }

    #[test]
    fn compaction_preserves_wal_counters_when_wal_unlink_fails_and_persists_snapshot_first() {
        let env = TempReceiptsEnv::new("wal-unlink-err");
        let vid = new_uuid_v4();
        let store = ReceiptStore::open(env.paths.clone(), true, Some(&vid));

        store.store_idempotency(
            "op-1",
            "pause_capture",
            "k-before-err",
            "h-before-err",
            json!({"ok": true}),
            true,
        );
        assert!(env.wal_path().is_file());

        // Replace WAL with a directory so `fs::remove_file(&wal_path)` fails with EISDIR.
        fs::remove_file(env.wal_path()).unwrap();
        fs::create_dir(env.wal_path()).unwrap();

        let receipt = sample_safe_swap(&vid);
        store.set_safe_swap(Some(receipt.clone()), true);

        // Snapshot MUST have been persisted atomically first despite WAL remove failure!
        let snap: PersistedReceipts =
            serde_json::from_slice(&fs::read(env.json_path()).unwrap()).unwrap();
        assert_eq!(snap.snapshot_seq, 1);
        assert_eq!(snap.safe_swap.as_ref(), Some(&receipt));

        // WAL counters must NOT have been silently zeroed when unlink failed!
        {
            let guard = store.state.lock().unwrap();
            assert!(
                guard.wal_entries >= MAX_RECEIPT_WAL_ENTRIES,
                "wal_entries must stay non-zero/saturated when remove_file fails"
            );
            assert!(
                guard.wal_bytes >= MAX_RECEIPT_WAL_BYTES,
                "wal_bytes must stay non-zero/saturated when remove_file fails"
            );
        }

        // Clearing the obstruction lets the next compaction clean up and reset WAL counters.
        fs::remove_dir(env.wal_path()).unwrap();
        store.store_idempotency(
            "op-1",
            "resume_capture",
            "k-after-err",
            "h-after-err",
            json!({"ok": 2}),
            true,
        );
        {
            let guard = store.state.lock().unwrap();
            assert_eq!(guard.wal_entries, 0);
            assert_eq!(guard.wal_bytes, 0);
        }
        let snap2: PersistedReceipts =
            serde_json::from_slice(&fs::read(env.json_path()).unwrap()).unwrap();
        assert_eq!(snap2.snapshot_seq, 2);
        assert!(snap2.idempotency.iter().any(|r| r.key == "k-after-err"));
    }

    #[test]
    fn bind_volume_with_force_reload_reloads_same_volume_id_from_disk_and_clears_safe_swap() {
        let env = TempReceiptsEnv::new("same-vid-remount");
        let vid = new_uuid_v4();
        let store = ReceiptStore::open(env.paths.clone(), true, Some(&vid));
        assert!(store.is_loaded_from_disk());
        assert!(store.get_safe_swap(true).unwrap().is_none());

        // Simulate external unmount/remount of the SAME `volume_id` where disk now contains a
        // SafeSwap receipt and a newer idempotency record written outside this store instance.
        let ext_receipt = sample_safe_swap(&vid);
        let external_store = ReceiptStore::open(env.paths.clone(), true, Some(&vid));
        external_store
            .commit_safe_swap_bundle(
                Some(("op-ext", "ext-key", "ext-hash", json!({"external": true}))),
                Some(ext_receipt.clone()),
                Some(&vid),
                true,
            )
            .unwrap();

        // Without `force_reload`, `bind_volume` stays on cached RAM state (fast path).
        store.bind_volume(Some(&vid), true);
        assert!(store.get_safe_swap(true).unwrap().is_none());

        // With `force_reload = true` (`generation_changed`), `bind_volume_with_reload` resets
        // `loaded_from_disk` and reloads fresh disk state for the same `volume_id`.
        store.bind_volume_with_reload(Some(&vid), true, true);
        assert_eq!(store.get_safe_swap(true).unwrap(), Some(ext_receipt));
        assert_eq!(
            store
                .lookup_idempotency("op-ext", "stop_capture", "ext-key", "ext-hash", true)
                .unwrap(),
            Some(json!({"external": true}))
        );

        // Subsequent `set_safe_swap(None)` must NOT short-circuit and must clear disk receipt!
        store.set_safe_swap(None, true);
        let disk_snap: PersistedReceipts =
            serde_json::from_slice(&fs::read(env.json_path()).unwrap()).unwrap();
        assert!(
            disk_snap.safe_swap.is_none(),
            "set_safe_swap(None) must clear disk safe_swap after same-volume_id remount reload"
        );
    }

    #[test]
    fn r2_sto_05_commit_delete_sessions_bundle_rolls_back_full_ram_state_on_error() {
        let env = TempReceiptsEnv::new("r2sto05-rollback");
        let vid = new_uuid_v4();
        let store = ReceiptStore::open(env.paths.clone(), true, Some(&vid));
        let intent = PendingDeleteIntent {
            principal_id: "op-1".to_owned(),
            key: "del-key-1".to_owned(),
            request_hash: "req-hash-1".to_owned(),
            targets: vec![("sid-1".to_owned(), "2026-12-04/10-00-00".to_owned())],
            recorded_at: "2026-12-04T10:00:00Z".to_owned(),
        };
        store
            .set_pending_delete_intent(Some(intent.clone()), true)
            .unwrap();

        // 1) Volume not writable -> fails closed without mutating RAM idempotency or dirty flag.
        assert!(
            store
                .commit_delete_sessions_bundle(
                    "op-1",
                    "del-key-1",
                    "req-hash-1",
                    json!({"deleted_session_ids": ["sid-1"], "failed_sessions": []}),
                    false,
                )
                .is_err()
        );
        assert!(
            store
                .lookup_idempotency("op-1", "delete_sessions", "del-key-1", "req-hash-1", false)
                .unwrap()
                .is_none(),
            "unpersisted delete_sessions idempotency must NOT linger in RAM when unwritable"
        );
        assert!(!store.has_unpersisted_ram_changes());
        assert_eq!(
            store.peek_pending_delete_intent(false),
            Some(intent.clone())
        );

        // 2) Disk persist failure (receipts_dir removed) -> rolls back BOTH pending_delete AND
        //    idempotency entry AND `has_unpersisted_ram_changes`.
        fs::remove_dir_all(env.paths.receipts_dir()).unwrap();
        assert!(
            store
                .commit_delete_sessions_bundle(
                    "op-1",
                    "del-key-1",
                    "req-hash-1",
                    json!({"deleted_session_ids": ["sid-1"], "failed_sessions": []}),
                    true,
                )
                .is_err()
        );
        assert!(
            store
                .lookup_idempotency("op-1", "delete_sessions", "del-key-1", "req-hash-1", false)
                .unwrap()
                .is_none(),
            "failed persist_locked must roll back RAM delete_sessions idempotency entry"
        );
        assert!(!store.has_unpersisted_ram_changes());
        assert_eq!(store.peek_pending_delete_intent(false), Some(intent));
    }
}
