//! High-speed in-memory session index (`RwLock<CatalogIndex>`) persisted via atomic
//! binary snapshots (`/data/.miro-ego/index/catalog.bin`).
//!
//! Zero SQLite WAL on exFAT! Binary framing:
//! - `[0..8]`   `MEGOCAT1` magic (`CATALOG_BINARY_MAGIC`)
//! - `[8..12]`  format version `u32` little-endian (`CATALOG_FORMAT_VERSION = 1`)
//! - `[12..16]` IEEE CRC32 checksum `u32` little-endian over payload bytes
//! - `[16..20]` payload length `u32` little-endian (`<= MAX_CATALOG_BIN_BYTES`)
//! - `[20..]`   UTF-8 serialized JSON snapshot payload
//!
//! If `catalog.bin` is missing or corrupt (bad magic, bad version, truncated, CRC mismatch,
//! or malformed payload), [`BinarySessionCatalog`] automatically rebuilds from
//! `/data/recordings/YYYY-MM-DD/HH-MM-SS/manifest.json` and writes a clean atomic snapshot.

use crate::artifact_io::{
    extract_all_manifest_artifacts, open_manifest_in_dir_with_stat, open_pinned_directory,
    open_relative_regular_in_dir, unique_downloadable_artifact_bytes,
};
use crate::recovery::sweep_control_markers_best_effort_in_pinned_dir;
use crate::util::{
    UNKNOWN_DATE_DIR_NAME, base64url_decode, base64url_encode, crc32_ieee,
    is_canonical_session_relative_dir, is_date_dir_name, now_rfc3339_utc, parse_rfc3339_utc_nanos,
    sha256_hex, sweep_stale_atomic_temps,
};
use crate::{
    CATALOG_BINARY_FORMAT_VERSION, CATALOG_BINARY_MAGIC, CATALOG_FORMAT_VERSION, CATALOG_WAL_MAGIC,
    CATALOG_WAL_V2_MAGIC, CatalogEntry, SessionCatalog, SessionState, StorageError, StorageResult,
};
use miro_ego_core::CoreError;
use miro_ego_core::artifact_verify::{
    is_allowed_artifact_media_type, validate_artifact_storage_encoding,
};
use miro_ego_core::ids::{is_valid_sha256, is_valid_uuid_v4, is_valid_uuid_v7, new_uuid_v4};
use miro_ego_core::locks::{FlockGuard, LockMode, acquire_flock};
use miro_ego_core::paths::DataVolumePaths;
use miro_ego_core::sys::fs::{
    fstat, fstatat_nofollow, fsync_directory, is_exfat_or_msdos, list_dir_names_pinned,
    open_directory_safe, openat_retry, read_bounded_bytes, write_bytes_atomic,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const SESSION_LIST_SCHEMA: &str = "miro-ego.session-list.v1";
pub const DEVICE_SESSION_SCHEMA: &str = "miro-ego.device-session.v1";
pub const DEVICE_SESSION_V2_SCHEMA: &str = "miro-ego.device-session.v2";
pub const DEFAULT_PAGE_LIMIT: usize = 50;
pub const MAX_PAGE_LIMIT: usize = 200;
/// Hard cap for `/data/.miro-ego/index/catalog.bin` (16 MiB).
pub const MAX_CATALOG_BIN_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_CATALOG_WAL_BYTES: usize = 8 * 1024 * 1024;
/// Maximum permitted encoded pagination cursor token length in bytes (STO-11).
pub const MAX_CURSOR_TOKEN_LEN: usize = 1024;
const CATALOG_HEADER_BYTES: usize = 20;
const CATALOG_WAL_V2_HEADER_BYTES: usize = 16;
const READONLY_FLOCK_RETRY_TIMEOUT: Duration = Duration::from_millis(250);
const WAL_COMPACT_THRESHOLD: usize = 64;
const WAL_OP_ADMIT: u8 = 1;
const WAL_OP_SET_VERIFICATION: u8 = 2;
const WAL_OP_FORGET_PATHS: u8 = 3;

/// Device identity snapshot copied verbatim from a sealed manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionDeviceIdentity {
    pub device_id: String,
    pub device_label: String,
}

/// Validator metadata embedded in [`GatewayVerification`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayValidatorInfo {
    pub name: String,
    pub version: String,
    pub build_sha256: String,
}

/// Gateway verification diagnostic matching OpenAPI `GatewayVerificationDiagnostic`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayVerificationDiagnostic {
    pub code: String,
    pub summary: String,
}

/// Gateway verification verdict matching OpenAPI `GatewayVerification`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayVerification {
    pub actor: String,
    pub validator: GatewayValidatorInfo,
    pub manifest_sha256: String,
    pub verified_at: String,
    pub verdict: String,
    pub diagnostics: Vec<GatewayVerificationDiagnostic>,
}

/// OpenAPI `SessionSummary` projection for `/api/v1/sessions`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovered_prefix: Option<bool>,
    pub session_id: String,
    pub producer_outcome: String,
    pub take_id: String,
    pub take_sequence: u64,
    pub continuation_of: Option<String>,
    pub display_name: String,
    pub device: SessionDeviceIdentity,
    pub started_at: String,
    pub ended_at: String,
    pub duration_seconds: f64,
    pub total_bytes: u64,
    pub verification: Option<GatewayVerification>,
}

/// OpenAPI `SessionDiscoveryDiagnostic` error categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryDiagnosticCode {
    ManifestUnreadable,
    UnsupportedSchema,
    ManifestInvalid,
    ManifestNotSealed,
}

/// OpenAPI `SessionDiscoveryDiagnostic` for unreadable/corrupt/duplicate candidates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionDiscoveryDiagnostic {
    pub quarantine_id: String,
    pub code: DiscoveryDiagnosticCode,
    pub observed_at: String,
    pub message: String,
}

/// OpenAPI `SessionList` response (`miro-ego.session-list.v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionListPage {
    pub schema: String,
    pub catalog_revision: String,
    pub items: Vec<SessionSummary>,
    pub diagnostics: Vec<SessionDiscoveryDiagnostic>,
    pub next_cursor: Option<String>,
}

/// Full indexed session record kept in RAM and serialized into `catalog.bin`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IndexedSession {
    pub session_id: String,
    pub take_id: String,
    pub take_sequence: u64,
    pub continuation_of: Option<String>,
    pub display_name: String,
    pub device: SessionDeviceIdentity,
    pub relative_dir: String,
    pub started_at: String,
    pub ended_at: String,
    pub duration_seconds: f64,
    pub total_bytes: u64,
    pub manifest_sha256: String,
    pub state: SessionState,
    #[serde(default)]
    pub recovered_prefix: bool,
    #[serde(default)]
    pub verification: Option<GatewayVerification>,
}

impl IndexedSession {
    pub fn to_catalog_entry(&self) -> CatalogEntry {
        CatalogEntry {
            session_id: self.session_id.clone(),
            display_name: self.display_name.clone(),
            relative_dir: self.relative_dir.clone(),
            started_at: self.started_at.clone(),
            duration_seconds: self.duration_seconds,
            total_bytes: self.total_bytes,
            manifest_sha256: self.manifest_sha256.clone(),
            state: self.state,
        }
    }

    pub fn to_summary(&self, include_recovery: bool) -> SessionSummary {
        SessionSummary {
            recovered_prefix: if include_recovery && self.recovered_prefix {
                Some(true)
            } else {
                None
            },
            session_id: self.session_id.clone(),
            producer_outcome: "sealed".to_owned(),
            take_id: self.take_id.clone(),
            take_sequence: self.take_sequence,
            continuation_of: self.continuation_of.clone(),
            display_name: self.display_name.clone(),
            device: self.device.clone(),
            started_at: self.started_at.clone(),
            ended_at: self.ended_at.clone(),
            duration_seconds: self.duration_seconds,
            total_bytes: self.total_bytes,
            verification: self.verification.clone(),
        }
    }

    pub fn from_basic_entry(entry: CatalogEntry) -> Self {
        Self {
            take_id: entry.session_id.clone(),
            take_sequence: 1,
            continuation_of: None,
            device: SessionDeviceIdentity {
                device_id: "00000000-0000-4000-8000-000000000000".to_owned(),
                device_label: "Miro-Ego-00000000".to_owned(),
            },
            ended_at: entry.started_at.clone(),
            session_id: entry.session_id,
            display_name: entry.display_name,
            relative_dir: entry.relative_dir,
            started_at: entry.started_at,
            duration_seconds: entry.duration_seconds,
            total_bytes: entry.total_bytes,
            manifest_sha256: entry.manifest_sha256,
            state: entry.state,
            recovered_prefix: false,
            verification: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiagnosticRecord {
    relative_dir: String,
    diagnostic: SessionDiscoveryDiagnostic,
}

/// Serializable snapshot body encoded inside `/data/.miro-ego/index/catalog.bin`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CatalogSnapshotPayload {
    revision_seq: u64,
    entries: Vec<IndexedSession>,
    diagnostics: Vec<DiagnosticRecord>,
}

/// Racy-clean window (2 seconds) enforced on exFAT/vfat/FUSE where `st_ino` is volatile
/// (`ino = 0`) and `st_mtime` granularity can be as coarse as 2 s (`R2-STO-06`).
const EXFAT_RACY_CLEAN_WINDOW_NS: i128 = 2_000_000_000;
const MAX_LOCKFREE_RECONCILE_RETRIES: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ManifestStatSig {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
    exfat: bool,
}

impl ManifestStatSig {
    fn from_stat(st: &libc::stat, exfat: bool) -> Option<Self> {
        let size = u64::try_from(st.st_size).ok()?;
        let mtime_ns = i128::from(st.st_mtime) * 1_000_000_000 + i128::from(st.st_mtime_nsec);
        let ctime_ns = i128::from(st.st_ctime) * 1_000_000_000 + i128::from(st.st_ctime_nsec);
        Some(Self {
            dev: st.st_dev,
            ino: if exfat { 0 } else { st.st_ino },
            size,
            mtime_ns,
            ctime_ns,
            exfat,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ManifestStatCacheEntry {
    sig: ManifestStatSig,
    /// Wall-clock Unix timestamp (ns) when this signature was cached from a post-open `fstat`.
    cached_at_unix_ns: i128,
}

impl ManifestStatCacheEntry {
    fn new(sig: ManifestStatSig, cached_at_unix_ns: i128) -> Self {
        Self {
            sig,
            cached_at_unix_ns,
        }
    }

    /// Return `true` only when `observed` matches `self.sig` AND (on exFAT/FAT/FUSE) the file
    /// timestamp is safely outside the 2-second racy-clean window relative to both the cache
    /// insertion time and `now_unix_ns` (`R2-STO-06`).
    fn matches_trustworthy(&self, observed: &ManifestStatSig, now_unix_ns: i128) -> bool {
        if self.sig != *observed {
            return false;
        }
        if !observed.exfat {
            return true;
        }
        let file_ts = observed.mtime_ns.max(observed.ctime_ns);
        self.cached_at_unix_ns >= file_ts.saturating_add(EXFAT_RACY_CLEAN_WINDOW_NS)
            && now_unix_ns >= file_ts.saturating_add(EXFAT_RACY_CLEAN_WINDOW_NS)
    }
}

fn current_unix_ns() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| i128::try_from(dur.as_nanos()).unwrap_or(i128::MAX))
}

fn xor_digest(acc: &mut [u8; 32], val: &[u8; 32]) {
    for (a, b) in acc.iter_mut().zip(val.iter()) {
        *a ^= *b;
    }
}

fn feed_hash_str(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

fn feed_hash_opt_str(h: &mut Sha256, s: Option<&str>) {
    match s {
        Some(v) => {
            h.update([1_u8]);
            feed_hash_str(h, v);
        }
        None => h.update([0_u8]),
    }
}

fn hash_indexed_session(entry: &IndexedSession) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"miro-ego.catalog-entry.v1\0");
    feed_hash_str(&mut hasher, &entry.session_id);
    feed_hash_str(&mut hasher, &entry.take_id);
    hasher.update(entry.take_sequence.to_le_bytes());
    feed_hash_opt_str(&mut hasher, entry.continuation_of.as_deref());
    feed_hash_str(&mut hasher, &entry.relative_dir);
    feed_hash_str(&mut hasher, &entry.display_name);
    feed_hash_str(&mut hasher, &entry.device.device_id);
    feed_hash_str(&mut hasher, &entry.device.device_label);
    feed_hash_str(&mut hasher, &entry.started_at);
    feed_hash_str(&mut hasher, &entry.ended_at);
    hasher.update(entry.duration_seconds.to_bits().to_le_bytes());
    hasher.update(entry.total_bytes.to_le_bytes());
    hasher.update([entry.recovered_prefix as u8]);
    feed_hash_str(&mut hasher, &entry.manifest_sha256);
    match &entry.verification {
        Some(ver) => {
            hasher.update([1_u8]);
            feed_hash_str(&mut hasher, &ver.actor);
            feed_hash_str(&mut hasher, &ver.verdict);
            feed_hash_str(&mut hasher, &ver.verified_at);
            feed_hash_str(&mut hasher, &ver.manifest_sha256);
            hasher.update((ver.diagnostics.len() as u64).to_le_bytes());
            for d in &ver.diagnostics {
                feed_hash_str(&mut hasher, &d.code);
                feed_hash_str(&mut hasher, &d.summary);
            }
        }
        None => hasher.update([0_u8]),
    }
    hasher.finalize().into()
}

fn hash_diagnostic(path: &str, diag: &SessionDiscoveryDiagnostic) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"miro-ego.catalog-diag.v1\0");
    feed_hash_str(&mut hasher, path);
    feed_hash_str(&mut hasher, &diag.quarantine_id);
    let code_tag: u8 = match diag.code {
        DiscoveryDiagnosticCode::ManifestUnreadable => 1,
        DiscoveryDiagnosticCode::UnsupportedSchema => 2,
        DiscoveryDiagnosticCode::ManifestInvalid => 3,
        DiscoveryDiagnosticCode::ManifestNotSealed => 4,
    };
    hasher.update([code_tag]);
    feed_hash_str(&mut hasher, &diag.observed_at);
    feed_hash_str(&mut hasher, &diag.message);
    hasher.finalize().into()
}

fn cmp_session_order(
    a_id: &str,
    a_utc: Option<i128>,
    a_started: &str,
    b_id: &str,
    b_utc: Option<i128>,
    b_started: &str,
) -> std::cmp::Ordering {
    match (b_utc, a_utc) {
        (Some(bn), Some(an)) => bn.cmp(&an),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => b_started.cmp(a_started),
    }
    .then_with(|| b_id.cmp(a_id))
}

/// In-memory index protected by `RwLock` inside [`BinarySessionCatalog`].
#[derive(Debug, Clone, Default)]
pub struct CatalogIndex {
    revision_seq: u64,
    catalog_revision: String,
    by_id: HashMap<String, IndexedSession>,
    by_path: HashMap<String, String>,
    by_continuation_of: HashMap<String, Vec<String>>,
    started_at_ns: HashMap<String, Option<i128>>,
    sorted_ids: Vec<String>,
    entry_hashes: HashMap<String, [u8; 32]>,
    entries_xor_digest: [u8; 32],
    diagnostics_by_path: BTreeMap<String, SessionDiscoveryDiagnostic>,
    diagnostic_hashes: HashMap<String, [u8; 32]>,
    diagnostics_xor_digest: [u8; 32],
    manifest_stat_cache: HashMap<String, ManifestStatCacheEntry>,
}

impl CatalogIndex {
    fn new_empty() -> Self {
        let mut idx = Self::default();
        idx.finalize_revision_string();
        idx
    }

    fn finalize_revision_string(&mut self) {
        let mut hasher = Sha256::new();
        hasher.update(b"miro-ego.catalog-revision.v2\0");
        hasher.update(self.revision_seq.to_le_bytes());
        hasher.update((self.by_id.len() as u64).to_le_bytes());
        hasher.update(self.entries_xor_digest);
        hasher.update((self.diagnostics_by_path.len() as u64).to_le_bytes());
        hasher.update(self.diagnostics_xor_digest);
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(7 + 64);
        hex.push_str("sha256:");
        for b in digest {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            hex.push(HEX[(b >> 4) as usize] as char);
            hex.push(HEX[(b & 0x0f) as usize] as char);
        }
        self.catalog_revision = hex;
    }

    fn rebuild_sorted_cache(&mut self) {
        self.started_at_ns
            .retain(|sid, _| self.by_id.contains_key(sid));
        for (sid, entry) in &self.by_id {
            self.started_at_ns
                .entry(sid.clone())
                .or_insert_with(|| parse_rfc3339_utc_nanos(&entry.started_at));
        }
        let mut ids: Vec<String> = self.by_id.keys().cloned().collect();
        ids.sort_by(|a_id, b_id| {
            let a_utc = self.started_at_ns.get(a_id).copied().flatten();
            let b_utc = self.started_at_ns.get(b_id).copied().flatten();
            let a_str = self
                .by_id
                .get(a_id)
                .map(|e| e.started_at.as_str())
                .unwrap_or("");
            let b_str = self
                .by_id
                .get(b_id)
                .map(|e| e.started_at.as_str())
                .unwrap_or("");
            cmp_session_order(a_id, a_utc, a_str, b_id, b_utc, b_str)
        });
        self.sorted_ids = ids;
    }

    fn recompute_revision(&mut self) {
        self.rebuild_sorted_cache();
        self.by_continuation_of.clear();
        self.entry_hashes.clear();
        self.entries_xor_digest = [0_u8; 32];
        for (sid, entry) in &self.by_id {
            if let Some(parent_id) = &entry.continuation_of {
                self.by_continuation_of
                    .entry(parent_id.clone())
                    .or_default()
                    .push(sid.clone());
            }
            let h = hash_indexed_session(entry);
            xor_digest(&mut self.entries_xor_digest, &h);
            self.entry_hashes.insert(sid.clone(), h);
        }
        for children in self.by_continuation_of.values_mut() {
            children.sort();
        }
        self.diagnostic_hashes.clear();
        self.diagnostics_xor_digest = [0_u8; 32];
        for (path, diag) in &self.diagnostics_by_path {
            let h = hash_diagnostic(path, diag);
            xor_digest(&mut self.diagnostics_xor_digest, &h);
            self.diagnostic_hashes.insert(path.clone(), h);
        }
        self.finalize_revision_string();
    }

    fn bump_revision(&mut self) {
        self.revision_seq = self.revision_seq.saturating_add(1);
        self.finalize_revision_string();
    }

    fn add_continuation_index(&mut self, parent_id: &str, child_id: &str) {
        let list = self
            .by_continuation_of
            .entry(parent_id.to_owned())
            .or_default();
        if let Err(pos) = list.binary_search_by(|s| s.as_str().cmp(child_id)) {
            list.insert(pos, child_id.to_owned());
        }
    }

    fn remove_continuation_index(&mut self, parent_id: &str, child_id: &str) {
        if let Some(list) = self.by_continuation_of.get_mut(parent_id) {
            if let Ok(pos) = list.binary_search_by(|s| s.as_str().cmp(child_id)) {
                list.remove(pos);
            } else if let Some(pos) = list.iter().position(|s| s == child_id) {
                list.remove(pos);
            }
            if list.is_empty() {
                self.by_continuation_of.remove(parent_id);
            }
        }
    }

    fn insert_sorted_id(&mut self, sid: &str, utc: Option<i128>, started: &str) {
        let pos = self
            .sorted_ids
            .binary_search_by(|existing_id| {
                let ex_utc = self.started_at_ns.get(existing_id).copied().flatten();
                let ex_str = self
                    .by_id
                    .get(existing_id)
                    .map(|e| e.started_at.as_str())
                    .unwrap_or("");
                cmp_session_order(existing_id, ex_utc, ex_str, sid, utc, started)
            })
            .unwrap_or_else(|idx| idx);
        if self.sorted_ids.get(pos).map(String::as_str) != Some(sid) {
            self.sorted_ids.insert(pos, sid.to_owned());
        }
    }

    fn remove_sorted_id(&mut self, sid: &str, utc: Option<i128>, started: &str) {
        if let Ok(pos) = self.sorted_ids.binary_search_by(|existing_id| {
            if existing_id == sid {
                return std::cmp::Ordering::Equal;
            }
            let ex_utc = self.started_at_ns.get(existing_id).copied().flatten();
            let ex_str = self
                .by_id
                .get(existing_id)
                .map(|e| e.started_at.as_str())
                .unwrap_or("");
            cmp_session_order(existing_id, ex_utc, ex_str, sid, utc, started)
        }) {
            self.sorted_ids.remove(pos);
        } else if let Some(pos) = self.sorted_ids.iter().position(|id| id == sid) {
            self.sorted_ids.remove(pos);
        }
    }

    fn remove_diagnostic_incremental(&mut self, rel: &str) -> bool {
        let removed = self.diagnostics_by_path.remove(rel).is_some();
        if let Some(old_h) = self.diagnostic_hashes.remove(rel) {
            xor_digest(&mut self.diagnostics_xor_digest, &old_h);
        }
        removed
    }

    fn upsert_diagnostic_incremental(&mut self, rel: String, diag: SessionDiscoveryDiagnostic) {
        let new_h = hash_diagnostic(&rel, &diag);
        if let Some(old_h) = self.diagnostic_hashes.insert(rel.clone(), new_h) {
            xor_digest(&mut self.diagnostics_xor_digest, &old_h);
        }
        xor_digest(&mut self.diagnostics_xor_digest, &new_h);
        self.diagnostics_by_path.insert(rel, diag);
    }

    fn upsert_entry_incremental(&mut self, entry: IndexedSession) {
        // R2-STO-06: Always evict any cached stat signature for `entry.relative_dir` on upsert
        // (including same-path re-admits) so stale pre-mutation signatures cannot linger.
        self.manifest_stat_cache.remove(&entry.relative_dir);
        self.remove_diagnostic_incremental(&entry.relative_dir);
        let sid = entry.session_id.clone();
        if let Some(prev_sid) = self.by_path.get(&entry.relative_dir).cloned()
            && prev_sid != sid
        {
            self.remove_path_incremental(&entry.relative_dir);
        }
        let new_utc = parse_rfc3339_utc_nanos(&entry.started_at);
        let new_hash = hash_indexed_session(&entry);

        if let Some(old) = self.by_id.remove(&sid) {
            let old_utc = self.started_at_ns.get(&sid).copied().flatten();
            if old.relative_dir != entry.relative_dir {
                self.by_path.remove(&old.relative_dir);
                self.manifest_stat_cache.remove(&old.relative_dir);
            }
            if old.continuation_of != entry.continuation_of {
                if let Some(old_parent) = old.continuation_of.as_deref() {
                    self.remove_continuation_index(old_parent, &sid);
                }
                if let Some(new_parent) = entry.continuation_of.as_deref() {
                    self.add_continuation_index(new_parent, &sid);
                }
            }
            if let Some(old_h) = self.entry_hashes.insert(sid.clone(), new_hash) {
                xor_digest(&mut self.entries_xor_digest, &old_h);
            }
            xor_digest(&mut self.entries_xor_digest, &new_hash);

            let order_changed = old.started_at != entry.started_at || old_utc != new_utc;
            if order_changed {
                self.remove_sorted_id(&sid, old_utc, &old.started_at);
            }
            self.started_at_ns.insert(sid.clone(), new_utc);
            self.by_path.insert(entry.relative_dir.clone(), sid.clone());
            let started_clone = entry.started_at.clone();
            self.by_id.insert(sid.clone(), entry);
            if order_changed {
                self.insert_sorted_id(&sid, new_utc, &started_clone);
            }
        } else {
            if let Some(new_parent) = entry.continuation_of.as_deref() {
                self.add_continuation_index(new_parent, &sid);
            }
            self.entry_hashes.insert(sid.clone(), new_hash);
            xor_digest(&mut self.entries_xor_digest, &new_hash);
            self.started_at_ns.insert(sid.clone(), new_utc);
            self.by_path.insert(entry.relative_dir.clone(), sid.clone());
            let started_clone = entry.started_at.clone();
            self.by_id.insert(sid.clone(), entry);
            self.insert_sorted_id(&sid, new_utc, &started_clone);
        }
    }

    fn set_verification_incremental(
        &mut self,
        session_id: &str,
        verification: Option<GatewayVerification>,
    ) -> bool {
        let Some(entry) = self.by_id.get_mut(session_id) else {
            return false;
        };
        entry.verification = verification;
        let new_hash = hash_indexed_session(entry);
        if let Some(old_h) = self.entry_hashes.insert(session_id.to_owned(), new_hash) {
            xor_digest(&mut self.entries_xor_digest, &old_h);
        }
        xor_digest(&mut self.entries_xor_digest, &new_hash);
        true
    }

    fn remove_path_incremental(&mut self, rel: &str) -> bool {
        self.manifest_stat_cache.remove(rel);
        let mut changed = self.remove_diagnostic_incremental(rel);
        if let Some(sid) = self.by_path.remove(rel)
            && let Some(old) = self.by_id.remove(&sid)
        {
            let old_utc = self.started_at_ns.remove(&sid).flatten();
            self.remove_sorted_id(&sid, old_utc, &old.started_at);
            if let Some(parent_id) = old.continuation_of.as_deref() {
                self.remove_continuation_index(parent_id, &sid);
            }
            if let Some(old_h) = self.entry_hashes.remove(&sid) {
                xor_digest(&mut self.entries_xor_digest, &old_h);
            }
            changed = true;
        }
        changed
    }

    fn sorted_sessions(&self) -> Vec<&IndexedSession> {
        if self.sorted_ids.len() == self.by_id.len() {
            let mut out = Vec::with_capacity(self.sorted_ids.len());
            for sid in &self.sorted_ids {
                if let Some(entry) = self.by_id.get(sid) {
                    out.push(entry);
                }
            }
            if out.len() == self.by_id.len() {
                return out;
            }
        }
        let mut items: Vec<&IndexedSession> = self.by_id.values().collect();
        items.sort_by(|a, b| {
            let a_utc = parse_rfc3339_utc_nanos(&a.started_at);
            let b_utc = parse_rfc3339_utc_nanos(&b.started_at);
            cmp_session_order(
                &a.session_id,
                a_utc,
                &a.started_at,
                &b.session_id,
                b_utc,
                &b.started_at,
            )
        });
        items
    }

    fn apply_wal_mutation_in_place(&mut self, op: WalMutation) {
        match op {
            WalMutation::Admit(entry) => {
                self.upsert_entry_incremental(entry);
            }
            WalMutation::SetVerification {
                session_id,
                verification,
            } => {
                let _ = self.set_verification_incremental(&session_id, verification);
            }
            WalMutation::ForgetPaths(paths) => {
                for rel in paths {
                    let _ = self.remove_path_incremental(&rel);
                }
            }
        }
        self.bump_revision();
    }

    fn from_payload(payload: CatalogSnapshotPayload) -> StorageResult<Self> {
        let mut idx = Self {
            revision_seq: payload.revision_seq,
            catalog_revision: String::new(),
            by_id: HashMap::with_capacity(payload.entries.len()),
            by_path: HashMap::with_capacity(payload.entries.len()),
            by_continuation_of: HashMap::new(),
            started_at_ns: HashMap::with_capacity(payload.entries.len()),
            sorted_ids: Vec::with_capacity(payload.entries.len()),
            entry_hashes: HashMap::with_capacity(payload.entries.len()),
            entries_xor_digest: [0_u8; 32],
            diagnostics_by_path: BTreeMap::new(),
            diagnostic_hashes: HashMap::with_capacity(payload.diagnostics.len()),
            diagnostics_xor_digest: [0_u8; 32],
            manifest_stat_cache: HashMap::new(),
        };
        for entry in payload.entries {
            validate_indexed_session_record(&entry)?;
            if idx.by_id.contains_key(&entry.session_id)
                || idx.by_path.contains_key(&entry.relative_dir)
            {
                return Err(StorageError::Catalog {
                    message: "corrupt catalog snapshot contains duplicate session_id or path"
                        .to_owned(),
                });
            }
            idx.by_path
                .insert(entry.relative_dir.clone(), entry.session_id.clone());
            idx.by_id.insert(entry.session_id.clone(), entry);
        }
        for rec in payload.diagnostics {
            if !is_canonical_session_relative_dir(&rec.relative_dir)
                || !is_valid_uuid_v4(&rec.diagnostic.quarantine_id)
            {
                return Err(StorageError::Catalog {
                    message: "corrupt catalog snapshot contains invalid diagnostic path or id"
                        .to_owned(),
                });
            }
            idx.diagnostics_by_path
                .insert(rec.relative_dir, rec.diagnostic);
        }
        idx.recompute_revision();
        Ok(idx)
    }

    /// Decode and strictly validate a framed `MEGOCAT1` binary catalog snapshot.
    pub fn decode_binary(raw: &[u8]) -> StorageResult<Self> {
        let payload = decode_catalog_binary(raw)?;
        Self::from_payload(payload)
    }
}

fn validate_indexed_session_record(entry: &IndexedSession) -> StorageResult<()> {
    if !is_valid_uuid_v7(&entry.session_id) || !is_valid_uuid_v7(&entry.take_id) {
        return Err(StorageError::Catalog {
            message: "catalog entry session_id and take_id must be canonical UUIDv7".to_owned(),
        });
    }
    if entry.take_sequence < 1 {
        return Err(StorageError::Catalog {
            message: "catalog entry take_sequence must be >= 1".to_owned(),
        });
    }
    match &entry.continuation_of {
        Some(cid) => {
            if !is_valid_uuid_v7(cid) || entry.take_sequence < 2 {
                return Err(StorageError::Catalog {
                    message: "catalog entry continuation_of requires UUIDv7 and take_sequence >= 2"
                        .to_owned(),
                });
            }
        }
        None => {
            if entry.take_sequence != 1 {
                return Err(StorageError::Catalog {
                    message: "catalog entry without continuation_of must have take_sequence == 1"
                        .to_owned(),
                });
            }
        }
    }
    if !is_canonical_session_relative_dir(&entry.relative_dir) {
        return Err(StorageError::Catalog {
            message: format!(
                "catalog entry has non-canonical relative_dir '{}'",
                entry.relative_dir
            ),
        });
    }
    if !is_valid_sha256(&entry.manifest_sha256) {
        return Err(StorageError::Catalog {
            message: "catalog entry manifest_sha256 must be a 64-char lowercase hex digest"
                .to_owned(),
        });
    }
    if !is_valid_uuid_v4(&entry.device.device_id) {
        return Err(StorageError::Catalog {
            message: "catalog entry device_id must be a canonical UUIDv4".to_owned(),
        });
    }
    if !entry.duration_seconds.is_finite() || entry.duration_seconds < 0.0 {
        return Err(StorageError::Catalog {
            message: "catalog entry duration_seconds must be finite and >= 0".to_owned(),
        });
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PageCursorToken {
    rev: String,
    offset: usize,
    take_id: Option<String>,
    include_recovery: bool,
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
enum WalMutation {
    Admit(IndexedSession),
    SetVerification {
        session_id: String,
        verification: Option<GatewayVerification>,
    },
    ForgetPaths(Vec<String>),
}

struct ReadOnlyFlockGuard {
    file: File,
}

impl Drop for ReadOnlyFlockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.file` holds an open valid file descriptor until after drop.
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

type CatalogDiskErrorHookFn = Arc<dyn Fn() + Send + Sync>;

/// High-speed in-memory session catalog backed by `/data/.miro-ego/index/catalog.bin`
/// (`MEGOCAT1` compact binary v2) and append-only `/data/.miro-ego/index/catalog.wal`.
pub struct BinarySessionCatalog {
    paths: DataVolumePaths,
    write_lock: Mutex<()>,
    wal_ops: AtomicUsize,
    index: RwLock<CatalogIndex>,
    on_disk_error: Mutex<Option<CatalogDiskErrorHookFn>>,
}

impl BinarySessionCatalog {
    /// Open the catalog: loads `catalog.bin` (+ `catalog.wal`) when valid and reconciles it
    /// against `/data/recordings/`, or automatically rebuilds if `catalog.bin` is missing or corrupt.
    pub fn open(paths: DataVolumePaths) -> StorageResult<Self> {
        let catalog = Self {
            paths,
            write_lock: Mutex::new(()),
            wal_ops: AtomicUsize::new(0),
            index: RwLock::new(CatalogIndex::new_empty()),
            on_disk_error: Mutex::new(None),
        };
        let _flock = catalog.acquire_index_flock(LockMode::Exclusive)?;
        let _ = sweep_stale_atomic_temps(&catalog.paths.index_dir());
        let loaded_res = catalog.load_snapshot_and_wal_from_disk(true);
        drop(_flock);
        catalog.mark_mount_dirty();
        match loaded_res {
            Ok((loaded, wal_count, _)) => {
                catalog.wal_ops.store(wal_count, Ordering::Release);
                {
                    let mut guard = catalog
                        .index
                        .write()
                        .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
                    *guard = loaded;
                }
                let _ = catalog.reconcile()?;
                Ok(catalog)
            }
            Err(_) => {
                if catalog.paths.recordings_dir().is_dir() {
                    let _ = catalog.rebuild_index()?;
                }
                Ok(catalog)
            }
        }
    }

    /// Fast startup open: when `/data/.miro-ego/index/mount-clean.marker` is present, no
    /// `.partial` staging or interrupted `deleting/` directories exist, `catalog.bin` (+
    /// `catalog.wal`) decodes cleanly, AND the on-disk `/data/recordings/<date>/<session>`
    /// directory set still matches the indexed entries (detecting offline SD card edits made on
    /// another host), binds the index without opening or parsing every `manifest.json`.
    /// Returns `(catalog, skipped_full_scan)`.
    pub fn open_fast_if_clean(paths: DataVolumePaths) -> StorageResult<(Self, bool)> {
        let is_clean_hint = paths.mount_clean_marker_file().is_file()
            && !dir_has_entries(&paths.staging_dir(), Some(".partial"))
            && !dir_has_entries(&paths.deleting_dir(), None);
        if is_clean_hint {
            let catalog = Self {
                paths: paths.clone(),
                write_lock: Mutex::new(()),
                wal_ops: AtomicUsize::new(0),
                index: RwLock::new(CatalogIndex::new_empty()),
                on_disk_error: Mutex::new(None),
            };
            match catalog.acquire_index_flock(LockMode::Shared) {
                Ok(_flock) => {
                    if let Ok((loaded, wal_count, torn_wal)) =
                        catalog.load_snapshot_and_wal_from_disk(false)
                        && !torn_wal
                        && loaded.diagnostics_by_path.is_empty()
                        && recordings_tree_matches_index(&paths.recordings_dir(), &loaded)
                    {
                        drop(_flock);
                        catalog.mark_mount_dirty();
                        catalog.wal_ops.store(wal_count, Ordering::Release);
                        let wrote = if let Ok(mut guard) = catalog.index.write() {
                            *guard = loaded;
                            true
                        } else {
                            false
                        };
                        if wrote {
                            return Ok((catalog, true));
                        }
                    }
                }
                Err(StorageError::Core(CoreError::LockBusy { .. })) => {
                    // Active writer holds exclusive lock past shared-lock retry budget:
                    // fall back to blocking `Self::open` rather than reading unlocked (STO-08).
                }
                Err(err) => return Err(err),
            }
        }
        let catalog = Self::open(paths)?;
        Ok((catalog, false))
    }

    /// Strictly read-only catalog open for CLI `miro-ego status`: never sweeps temp files,
    /// never mutates `catalog.bin`/`catalog.wal`, and never contends destructively with a live daemon.
    pub fn open_read_only(paths: DataVolumePaths) -> StorageResult<Self> {
        let catalog = Self {
            paths,
            write_lock: Mutex::new(()),
            wal_ops: AtomicUsize::new(0),
            index: RwLock::new(CatalogIndex::new_empty()),
            on_disk_error: Mutex::new(None),
        };
        let _flock = catalog.acquire_readonly_shared_index_flock()?;
        match catalog.load_snapshot_and_wal_from_disk(false) {
            Ok((loaded, wal_count, _)) => {
                catalog.wal_ops.store(wal_count, Ordering::Release);
                {
                    let mut guard = catalog
                        .index
                        .write()
                        .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
                    *guard = loaded;
                }
                Ok(catalog)
            }
            Err(_) => {
                let recordings_root = catalog.paths.recordings_dir();
                if recordings_root.is_dir() {
                    let outcomes = scan_recordings_tree_delta(&recordings_root, None, true, false)?;
                    let mut staged = CatalogIndex::new_empty();
                    for outcome in outcomes {
                        match outcome {
                            ScannedPathOutcome::Diagnostic {
                                relative_dir,
                                diagnostic,
                            } => {
                                staged.diagnostics_by_path.insert(relative_dir, diagnostic);
                            }
                            ScannedPathOutcome::Parsed { entry, .. } => {
                                if !staged.by_id.contains_key(&entry.session_id) {
                                    staged.by_path.insert(
                                        entry.relative_dir.clone(),
                                        entry.session_id.clone(),
                                    );
                                    staged.by_id.insert(entry.session_id.clone(), *entry);
                                }
                            }
                            ScannedPathOutcome::UnchangedCached { .. } => {}
                        }
                    }
                    staged.recompute_revision();
                    {
                        let mut guard = catalog.index.write().map_err(|_| {
                            StorageError::Core(CoreError::poisoned("catalog_index"))
                        })?;
                        *guard = staged;
                    }
                }
                Ok(catalog)
            }
        }
    }

    /// Create an empty catalog instance without triggering an initial scan.
    pub fn new_empty(paths: DataVolumePaths) -> Self {
        Self {
            paths,
            write_lock: Mutex::new(()),
            wal_ops: AtomicUsize::new(0),
            index: RwLock::new(CatalogIndex::new_empty()),
            on_disk_error: Mutex::new(None),
        }
    }

    /// Register a callback invoked whenever catalog persistence encounters a storage I/O or
    /// unavailability error (used by `CaptureCoordinator` to invalidate the volume writable cache).
    pub fn set_on_disk_error(&self, hook: CatalogDiskErrorHookFn) {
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

    /// Clear `mount-clean.marker` before mutating `/data/recordings/` or `/data/.miro-ego/staging/`.
    pub fn mark_mount_dirty(&self) {
        let marker = self.paths.mount_clean_marker_file();
        match fs::remove_file(&marker) {
            Ok(()) => {
                let _ = fsync_directory(&self.paths.index_dir());
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {
                let _ = fsync_directory(&self.paths.index_dir());
            }
        }
    }

    /// Compact any pending `catalog.wal` operations into `catalog.bin` and record `mount-clean.marker`
    /// on graceful daemon shutdown when no staging/deleting work remains.
    ///
    /// R2-STO-04: Never writes `mount-clean.marker` if `compact()` fails, ensuring next boot
    /// runs full `reconcile()` instead of trusting a stale snapshot.
    pub fn mark_mount_clean(&self) {
        if self.compact().is_err() {
            return;
        }
        if self.paths.index_dir().is_dir()
            && !dir_has_entries(&self.paths.staging_dir(), Some(".partial"))
            && !dir_has_entries(&self.paths.deleting_dir(), None)
        {
            let _ = write_bytes_atomic(
                &self.paths.mount_clean_marker_file(),
                b"clean\n",
                0o640,
                true,
            );
        }
    }

    /// Compact `catalog.bin` + `catalog.wal` into a single fresh `MEGOCAT1` v2 snapshot
    /// without cloning `IndexedSession` or `DiagnosticRecord` values (`R2-STO-10`).
    pub fn compact(&self) -> StorageResult<()> {
        let _persist_guard = self
            .write_lock
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_write")))?;
        let flock = self.acquire_index_flock(LockMode::Exclusive)?;
        let bytes = {
            let guard = self
                .index
                .read()
                .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
            encode_catalog_index_binary_v2(&guard)?
        };
        self.write_snapshot_and_clear_wal(&bytes, flock.is_some())?;
        Ok(())
    }

    fn acquire_index_flock(&self, mode: LockMode) -> StorageResult<Option<FlockGuard>> {
        let index_dir = self.paths.index_dir();
        match fs::symlink_metadata(&index_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(StorageError::Catalog {
                        message: "catalog index directory must not be a symlink or non-directory"
                            .to_owned(),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // R2-STO-07: For exclusive writers, create `index_dir` when `hidden_meta_dir` is
                // a valid non-symlink directory and acquire `catalog.lock` rather than returning
                // `Ok(None)` and letting concurrent writers race on initial catalog creation.
                if mode != LockMode::Exclusive {
                    return Ok(None);
                }
                let hidden_meta_dir = self.paths.hidden_meta_dir();
                match fs::symlink_metadata(&hidden_meta_dir) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(StorageError::Catalog {
                                message:
                                    "hidden metadata directory must not be a symlink or non-directory"
                                        .to_owned(),
                            });
                        }
                    }
                    Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound => {
                        // Volume metadata tree does not exist at all (e.g. uninitialized or EROFS
                        // fallback); `write_snapshot_and_clear_wal` refuses unlocked writes.
                        return Ok(None);
                    }
                    Err(meta_err) => {
                        self.notify_disk_error();
                        return Err(StorageError::io(
                            "catalog_lock_dir_stat",
                            "stat hidden metadata directory",
                            meta_err,
                        ));
                    }
                }
                match fs::create_dir(&index_dir) {
                    Ok(()) => {}
                    Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(create_err) => {
                        self.notify_disk_error();
                        return Err(StorageError::io(
                            "catalog_dir_create_failed",
                            "create catalog index directory for flock",
                            create_err,
                        ));
                    }
                }
                let created_meta = fs::symlink_metadata(&index_dir).map_err(|stat_err| {
                    self.notify_disk_error();
                    StorageError::io(
                        "catalog_lock_dir_stat",
                        "stat created catalog index directory",
                        stat_err,
                    )
                })?;
                if created_meta.file_type().is_symlink() || !created_meta.is_dir() {
                    return Err(StorageError::Catalog {
                        message: "catalog index directory must not be a symlink or non-directory"
                            .to_owned(),
                    });
                }
            }
            Err(err) => {
                self.notify_disk_error();
                return Err(StorageError::io(
                    "catalog_lock_dir_stat",
                    "stat catalog index directory",
                    err,
                ));
            }
        }
        let lock_path = self.paths.catalog_lock_file();
        match mode {
            LockMode::Exclusive => acquire_flock(&lock_path, LockMode::Exclusive, false)
                .map(Some)
                .map_err(|err| {
                    let mapped = map_catalog_lock_err(err);
                    if matches!(mapped, StorageError::Io { .. }) {
                        self.notify_disk_error();
                    }
                    mapped
                }),
            LockMode::Shared => {
                let deadline = Instant::now() + READONLY_FLOCK_RETRY_TIMEOUT;
                loop {
                    match acquire_flock(&lock_path, LockMode::Shared, true) {
                        Ok(guard) => return Ok(Some(guard)),
                        Err(CoreError::LockBusy { .. }) if Instant::now() < deadline => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(err) => return Err(map_catalog_lock_err(err)),
                    }
                }
            }
        }
    }

    fn acquire_readonly_shared_index_flock(&self) -> StorageResult<Option<ReadOnlyFlockGuard>> {
        let lock_path = self.paths.catalog_lock_file();
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&lock_path)
        {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(StorageError::io(
                    "catalog_lock_open",
                    "open catalog.lock read-only",
                    err,
                ));
            }
        };
        let st = fstat(file.as_raw_fd())
            .map_err(|err| StorageError::io("catalog_lock_stat", "fstat catalog.lock", err))?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(StorageError::Catalog {
                message: "catalog.lock must be a regular file".to_owned(),
            });
        }
        let deadline = Instant::now() + READONLY_FLOCK_RETRY_TIMEOUT;
        loop {
            // SAFETY: `file` is an open regular descriptor owned by this scope.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
                return Ok(Some(ReadOnlyFlockGuard { file }));
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock
                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
            {
                if Instant::now() >= deadline {
                    return Err(StorageError::Core(CoreError::lock_busy(format!(
                        "catalog lock busy: {}",
                        lock_path.display()
                    ))));
                }
                thread::sleep(Duration::from_millis(10));
                continue;
            }
            return Err(StorageError::io(
                "catalog_lock_failed",
                "acquire shared catalog.lock",
                err,
            ));
        }
    }

    pub fn paths(&self) -> &DataVolumePaths {
        &self.paths
    }

    /// Current canonical domain-separated `sha256:...` catalog revision.
    pub fn catalog_revision(&self) -> StorageResult<String> {
        let guard = self
            .index
            .read()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
        Ok(guard.catalog_revision.clone())
    }

    /// Current monotonically increasing catalog revision counter.
    pub fn revision_seq(&self) -> StorageResult<u64> {
        let guard = self
            .index
            .read()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
        Ok(guard.revision_seq)
    }

    /// Look up the full [`IndexedSession`] record by `session_id`.
    pub fn get_indexed_session(&self, session_id: &str) -> StorageResult<Option<IndexedSession>> {
        let guard = self
            .index
            .read()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
        Ok(guard.by_id.get(session_id).cloned())
    }

    /// Return the OpenAPI `SessionSummary` for `session_id`.
    pub fn session_summary(
        &self,
        session_id: &str,
        include_recovery: bool,
    ) -> StorageResult<Option<SessionSummary>> {
        let guard = self
            .index
            .read()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
        Ok(guard
            .by_id
            .get(session_id)
            .map(|entry| entry.to_summary(include_recovery)))
    }

    /// Return all indexed sessions whose `continuation_of == Some(session_id)` in $O(\text{degree})$
    /// via the secondary `by_continuation_of` index (STO-13).
    pub fn continuations_of(&self, session_id: &str) -> StorageResult<Vec<IndexedSession>> {
        let guard = self
            .index
            .read()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
        let Some(child_ids) = guard.by_continuation_of.get(session_id) else {
            return Ok(Vec::new());
        };
        let mut children: Vec<IndexedSession> = child_ids
            .iter()
            .filter_map(|cid| guard.by_id.get(cid).cloned())
            .collect();
        children.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        Ok(children)
    }

    /// Admit a rich [`IndexedSession`] into RAM and persist `catalog.bin` atomically.
    ///
    /// Rejects duplicate `session_id` pointing to a different `relative_dir` to protect
    /// catalog integrity, and persists `catalog.bin` / `catalog.wal` on disk before
    /// mutating the in-memory index in place without cloning the full catalog HashMap.
    pub fn admit_indexed_session(&self, entry: IndexedSession) -> StorageResult<()> {
        self.admit_indexed_session_with_stat(entry, None)
    }

    fn admit_indexed_session_with_stat(
        &self,
        entry: IndexedSession,
        stat_entry: Option<ManifestStatCacheEntry>,
    ) -> StorageResult<()> {
        validate_indexed_session_record(&entry)?;
        let stat_update = stat_entry.map(|se| (entry.relative_dir.clone(), se));
        self.mutate_and_persist_with_stat(
            |index| {
                if let Some(existing) = index.by_id.get(&entry.session_id)
                    && existing.relative_dir != entry.relative_dir
                {
                    return Err(StorageError::conflict(
                        "duplicate_session_id",
                        format!(
                            "session_id {} already indexed at another path",
                            entry.session_id
                        ),
                    ));
                }
                if let Some(existing_id) = index.by_path.get(&entry.relative_dir)
                    && existing_id != &entry.session_id
                {
                    return Err(StorageError::conflict(
                        "duplicate_session_path",
                        "directory path already belongs to another session_id",
                    ));
                }
                Ok(((), Some(WalMutation::Admit(entry))))
            },
            stat_update,
        )
    }

    /// Admit a rich [`IndexedSession`] into RAM without writing `catalog.bin`, used as a
    /// fallback when a recording is already durably sealed in `/data/recordings/` and
    /// persisting `catalog.bin` encounters a transient storage error (`ENOSPC`/`EROFS`/`EIO`).
    pub fn admit_in_memory(&self, entry: IndexedSession) -> StorageResult<()> {
        validate_indexed_session_record(&entry)?;
        let _persist_guard = self
            .write_lock
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_write")))?;
        let mut guard = self
            .index
            .write()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
        if let Some(existing) = guard.by_id.get(&entry.session_id) {
            if existing.relative_dir != entry.relative_dir {
                return Err(StorageError::conflict(
                    "duplicate_session_id",
                    format!(
                        "session_id {} already indexed at another path",
                        entry.session_id
                    ),
                ));
            }
        }
        if let Some(existing_id) = guard.by_path.get(&entry.relative_dir) {
            if existing_id != &entry.session_id {
                return Err(StorageError::conflict(
                    "duplicate_session_path",
                    "directory path already belongs to another session_id",
                ));
            }
        }
        guard.apply_wal_mutation_in_place(WalMutation::Admit(entry));
        // Mirror `forget_paths_in_memory()`: in-memory `revision_seq` now leads the on-disk
        // snapshot without a WAL frame, so saturate `wal_ops` to force full compaction on the
        // next persistent mutation instead of writing a mismatched-base `MEGOWAL2` header.
        self.wal_ops.store(WAL_COMPACT_THRESHOLD, Ordering::Release);
        Ok(())
    }

    /// Reconcile the in-memory catalog against `/data/recordings/`:
    /// - prunes ghost entries whose directories no longer exist on disk,
    /// - sweeps leftover control markers inside sealed directories,
    /// - indexes newly discovered `recordings/<day>/<time>/manifest.json` directories, and
    /// - preserves cached [`GatewayVerification`] for unchanged `(session_id, relative_dir, manifest_sha256)`
    ///   while computing fresh verification verdicts for unverified or new sessions.
    pub fn reconcile(&self) -> StorageResult<usize> {
        self.scan_and_commit_from_disk(false)
    }

    /// Parse and admit one sealed session directory under `/data/recordings/<relative_dir>`.
    pub fn admit_from_session_dir(&self, relative_dir: &str) -> StorageResult<IndexedSession> {
        let (dir_file, root_dev, exfat) =
            open_pinned_directory(&self.paths.recordings_dir(), relative_dir)?;
        // R2-STO-06: Derive `ManifestStatSig` strictly from the post-open `fstat` inside
        // `open_manifest_in_dir_with_stat` (eliminating pre-open `fstatat` TOCTOU) and commit
        // the stat cache entry inside the SAME `index.write()` lock as admission.
        let (opened, manifest_st) =
            open_manifest_in_dir_with_stat(&dir_file, root_dev, exfat, None)?;
        let stat_entry = ManifestStatSig::from_stat(&manifest_st, exfat)
            .map(|sig| ManifestStatCacheEntry::new(sig, current_unix_ns()));
        sweep_leftover_control_markers_best_effort(&dir_file, root_dev, &opened.parsed);
        let mut indexed =
            parse_indexed_session_from_manifest(relative_dir, &opened.parsed, &opened.sha256)?;
        indexed.verification = Some(verify_discovered_session_artifacts(
            &dir_file,
            root_dev,
            &opened.parsed,
            &opened.sha256,
        ));
        self.admit_indexed_session_with_stat(indexed.clone(), stat_entry)?;
        Ok(indexed)
    }

    /// Update or clear the gateway verification verdict for an indexed session.
    pub fn set_verification(
        &self,
        session_id: &str,
        verification: Option<GatewayVerification>,
    ) -> StorageResult<bool> {
        self.mutate_and_persist(|index| {
            if !index.by_id.contains_key(session_id) {
                return Ok((false, None));
            }
            Ok((
                true,
                Some(WalMutation::SetVerification {
                    session_id: session_id.to_owned(),
                    verification,
                }),
            ))
        })
    }

    /// Remove any indexed session or discovery diagnostic associated with `relative_dir`,
    /// monotonically bumping `catalog_revision` and appending an $O(1)$ WAL record.
    pub fn forget_path(&self, relative_dir: &str) -> StorageResult<bool> {
        let removed = self.forget_paths(&[relative_dir.to_owned()])?;
        Ok(removed > 0)
    }

    /// Batch-remove multiple session `relative_dir` paths in a single revision bump and
    /// single WAL append ($O(1)$ disk syncs instead of $O(N^2)$ full-catalog rewrites).
    pub fn forget_paths(&self, relative_dirs: &[String]) -> StorageResult<usize> {
        if relative_dirs.is_empty() {
            return Ok(0);
        }
        self.mutate_and_persist(|index| {
            let mut seen = HashSet::with_capacity(relative_dirs.len());
            let mut removed_paths = Vec::new();
            for rel in relative_dirs {
                if !seen.insert(rel.as_str()) {
                    continue;
                }
                let has_entry = index
                    .by_path
                    .get(rel.as_str())
                    .is_some_and(|sid| index.by_id.contains_key(sid));
                let has_diag = index.diagnostics_by_path.contains_key(rel.as_str());
                if has_entry || has_diag {
                    removed_paths.push(rel.clone());
                }
            }
            if removed_paths.is_empty() {
                return Ok((0, None));
            }
            let count = removed_paths.len();
            Ok((count, Some(WalMutation::ForgetPaths(removed_paths))))
        })
    }

    /// In-memory fallback for [`Self::forget_paths`] when disk persistence fails after
    /// sessions were physically removed from `/data/recordings/`. Marks `wal_ops` at the
    /// compaction threshold so the next mutation writes a clean snapshot.
    pub fn forget_paths_in_memory(&self, relative_dirs: &[String]) -> StorageResult<usize> {
        if relative_dirs.is_empty() {
            return Ok(0);
        }
        let _persist_guard = self
            .write_lock
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_write")))?;
        let mut guard = self
            .index
            .write()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
        let mut count = 0_usize;
        for rel in relative_dirs {
            if guard.remove_path_incremental(rel.as_str()) {
                count += 1;
            }
        }
        if count > 0 {
            guard.bump_revision();
        }
        self.wal_ops.store(WAL_COMPACT_THRESHOLD, Ordering::Release);
        Ok(count)
    }

    /// Deterministic cursor-paginated listing matching OpenAPI v1 `GET /api/v1/sessions`
    /// (`limit`, `cursor`, `Prefer: include-recovery`, optional `take_id` filter).
    pub fn list_sessions_page(
        &self,
        limit: Option<usize>,
        cursor: Option<&str>,
        include_recovery: bool,
        take_id: Option<&str>,
    ) -> StorageResult<SessionListPage> {
        let effective_limit = limit.unwrap_or(DEFAULT_PAGE_LIMIT);
        if !(1..=MAX_PAGE_LIMIT).contains(&effective_limit) {
            return Err(StorageError::invalid_input(
                "invalid_limit",
                format!("limit must be in 1..={MAX_PAGE_LIMIT}"),
            ));
        }
        if let Some(tid) = take_id {
            if !is_valid_uuid_v7(tid) {
                return Err(StorageError::invalid_input(
                    "invalid_take_id",
                    "take_id must be a canonical lowercase UUIDv7",
                ));
            }
        }

        let guard = self
            .index
            .read()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;

        let offset = match cursor {
            Some(raw_token) => {
                let decoded = decode_cursor(raw_token)?;
                if decoded.take_id.as_deref() != take_id
                    || decoded.include_recovery != include_recovery
                {
                    return Err(StorageError::invalid_input(
                        "invalid_cursor",
                        "cursor filter parameters do not match request",
                    ));
                }
                if decoded.rev != guard.catalog_revision {
                    return Err(StorageError::CatalogChanged {
                        catalog_revision: guard.catalog_revision.clone(),
                    });
                }
                decoded.offset
            }
            None => 0,
        };

        // Filtered schema-valid item references (newest started_at first, session_id desc tie-break).
        // When `take_id` is absent and `sorted_ids` is in sync, slice in O(limit) directly without
        // allocating an O(N) intermediate vector.
        let total_diags = guard.diagnostics_by_path.len();
        let (total_items, page_items): (usize, Vec<SessionSummary>) =
            if take_id.is_none() && guard.sorted_ids.len() == guard.by_id.len() {
                let total_items = guard.sorted_ids.len();
                let total_combined = total_items + total_diags;
                if offset > total_combined {
                    return Err(StorageError::invalid_input(
                        "invalid_cursor",
                        "cursor offset exceeds catalog length",
                    ));
                }
                let end = (offset + effective_limit).min(total_combined);
                let item_start = offset.min(total_items);
                let item_end = end.min(total_items);
                let items = guard.sorted_ids[item_start..item_end]
                    .iter()
                    .filter_map(|sid| guard.by_id.get(sid))
                    .map(|entry| entry.to_summary(include_recovery))
                    .collect();
                (total_items, items)
            } else {
                let matching_items: Vec<&IndexedSession> = guard
                    .sorted_sessions()
                    .into_iter()
                    .filter(|entry| take_id.is_none_or(|tid| entry.take_id == tid))
                    .collect();
                let total_items = matching_items.len();
                let total_combined = total_items + total_diags;
                if offset > total_combined {
                    return Err(StorageError::invalid_input(
                        "invalid_cursor",
                        "cursor offset exceeds catalog length",
                    ));
                }
                let end = (offset + effective_limit).min(total_combined);
                let item_start = offset.min(total_items);
                let item_end = end.min(total_items);
                let items = matching_items[item_start..item_end]
                    .iter()
                    .map(|entry| entry.to_summary(include_recovery))
                    .collect();
                (total_items, items)
            };

        let total_combined = total_items + total_diags;
        let end = (offset + effective_limit).min(total_combined);

        let page_diags: Vec<SessionDiscoveryDiagnostic> = if end > total_items {
            let diag_start = offset.saturating_sub(total_items);
            let diag_count = end.saturating_sub(offset.max(total_items));
            guard
                .diagnostics_by_path
                .values()
                .skip(diag_start)
                .take(diag_count)
                .cloned()
                .collect()
        } else {
            Vec::new()
        };

        let next_cursor = if end < total_combined {
            Some(encode_cursor(&PageCursorToken {
                rev: guard.catalog_revision.clone(),
                offset: end,
                take_id: take_id.map(str::to_owned),
                include_recovery,
            })?)
        } else {
            None
        };

        Ok(SessionListPage {
            schema: SESSION_LIST_SCHEMA.to_owned(),
            catalog_revision: guard.catalog_revision.clone(),
            items: page_items,
            diagnostics: page_diags,
            next_cursor,
        })
    }

    fn mutate_and_persist<T, F>(&self, planner: F) -> StorageResult<T>
    where
        F: FnOnce(&CatalogIndex) -> StorageResult<(T, Option<WalMutation>)>,
    {
        self.mutate_and_persist_with_stat(planner, None)
    }

    fn mutate_and_persist_with_stat<T, F>(
        &self,
        planner: F,
        stat_update: Option<(String, ManifestStatCacheEntry)>,
    ) -> StorageResult<T>
    where
        F: FnOnce(&CatalogIndex) -> StorageResult<(T, Option<WalMutation>)>,
    {
        let _persist_guard = self
            .write_lock
            .lock()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_write")))?;
        let flock = self.acquire_index_flock(LockMode::Exclusive)?;

        let (base_revision_seq, out, wal_op_opt) = {
            let guard = self
                .index
                .read()
                .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
            let base_seq = guard.revision_seq;
            let (out, wal_op) = planner(&guard)?;
            (base_seq, out, wal_op)
        };
        let Some(wal_op) = wal_op_opt else {
            return Ok(out);
        };

        let cur_wal_ops = self.wal_ops.load(Ordering::Acquire);
        let can_append_wal = flock.is_some()
            && cur_wal_ops < WAL_COMPACT_THRESHOLD
            && self.paths.catalog_file().is_file();
        if can_append_wal && self.append_wal_mutation(&wal_op, base_revision_seq).is_ok() {
            self.wal_ops.fetch_add(1, Ordering::AcqRel);
        } else {
            let snapshot_bytes = {
                let guard = self
                    .index
                    .read()
                    .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
                encode_catalog_index_with_wal_mutation_v2(&guard, &wal_op)?
            };
            self.write_snapshot_and_clear_wal(&snapshot_bytes, flock.is_some())?;
        }

        let mut guard = self
            .index
            .write()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
        guard.apply_wal_mutation_in_place(wal_op);
        if let Some((rel, sig_entry)) = stat_update {
            guard.manifest_stat_cache.insert(rel, sig_entry);
        }
        Ok(out)
    }

    fn load_snapshot_and_wal_from_disk(
        &self,
        repair_torn_wal: bool,
    ) -> StorageResult<(CatalogIndex, usize, bool)> {
        let path = self.paths.catalog_file();
        let raw = read_bounded_bytes(&path, MAX_CATALOG_BIN_BYTES).map_err(|err| {
            StorageError::Catalog {
                message: format!("unable to read catalog.bin: {err}"),
            }
        })?;
        let payload = decode_catalog_binary(&raw)?;
        let mut idx = CatalogIndex::from_payload(payload)?;
        let (wal_replayed, torn_wal) =
            replay_catalog_wal(&self.paths.catalog_wal_file(), &mut idx, repair_torn_wal)?;
        Ok((idx, wal_replayed, torn_wal))
    }

    fn append_wal_mutation(&self, op: &WalMutation, base_revision_seq: u64) -> StorageResult<()> {
        let wal_path = self.paths.catalog_wal_file();
        let frame = encode_wal_frame(op)?;
        let (mut file, wal_created) = open_or_create_catalog_wal(&wal_path)?;
        let st = fstat(file.as_raw_fd())
            .map_err(|err| StorageError::io("catalog_wal_stat", "fstat catalog.wal", err))?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(StorageError::Catalog {
                message: "catalog.wal is not a regular file".to_owned(),
            });
        }
        #[allow(clippy::useless_conversion)]
        let nlink = u64::from(st.st_nlink);
        if nlink != 1 {
            return Err(StorageError::Catalog {
                message: "catalog.wal must not have hardlinks".to_owned(),
            });
        }
        let cur_len = u64::try_from(st.st_size).map_err(|_| StorageError::Catalog {
            message: "negative catalog.wal size".to_owned(),
        })?;
        if cur_len > 0 && self.wal_ops.load(Ordering::Acquire) == 0 {
            return Err(StorageError::Catalog {
                message: "catalog.wal unexpectedly non-empty with zero active wal ops".to_owned(),
            });
        }
        let header_bytes = if cur_len == 0 {
            CATALOG_WAL_V2_HEADER_BYTES
        } else {
            0
        };
        if cur_len as usize + header_bytes + frame.len() > MAX_CATALOG_WAL_BYTES {
            return Err(StorageError::Catalog {
                message: "catalog.wal exceeded compaction size threshold".to_owned(),
            });
        }
        let write_res: StorageResult<()> = (|| {
            if cur_len == 0 {
                let mut hdr = [0_u8; CATALOG_WAL_V2_HEADER_BYTES];
                hdr[..8].copy_from_slice(&CATALOG_WAL_V2_MAGIC);
                hdr[8..16].copy_from_slice(&base_revision_seq.to_le_bytes());
                file.write_all(&hdr).map_err(|err| {
                    StorageError::io("catalog_wal_write", "write wal v2 header", err)
                })?;
            }
            file.write_all(&frame)
                .map_err(|err| StorageError::io("catalog_wal_write", "append wal frame", err))?;
            sync_wal_append_with(
                needs_wal_dir_sync(wal_created, cur_len),
                || {
                    file.sync_all().map_err(|err| {
                        StorageError::io("catalog_wal_sync", "fsync new catalog.wal", err)
                    })
                },
                || {
                    file.sync_data().map_err(|err| {
                        StorageError::io("catalog_wal_sync", "fdatasync catalog.wal", err)
                    })
                },
                || {
                    fsync_directory(&self.paths.index_dir()).map_err(|err| {
                        StorageError::io(
                            "catalog_wal_dir_sync",
                            "fsync index dir after creating catalog.wal",
                            err,
                        )
                    })
                },
            )?;
            Ok(())
        })();
        if let Err(err) = write_res {
            if let Ok(off) = libc::off_t::try_from(cur_len) {
                // SAFETY: `file` is a valid open regular descriptor and `off` is original length.
                let _ = unsafe { libc::ftruncate(file.as_raw_fd(), off) };
                let _ = file.sync_data();
            }
            self.wal_ops.store(WAL_COMPACT_THRESHOLD, Ordering::Release);
            if matches!(
                err,
                StorageError::Io { .. } | StorageError::Unavailable { .. }
            ) {
                self.notify_disk_error();
            }
            return Err(err);
        }
        Ok(())
    }

    fn write_snapshot_and_clear_wal(&self, bytes: &[u8], has_flock: bool) -> StorageResult<()> {
        if !has_flock {
            self.notify_disk_error();
            return Err(StorageError::Unavailable {
                message: "catalog index directory unavailable for locked persistence".to_owned(),
            });
        }
        let index_dir = self.paths.index_dir();
        if !index_dir.is_dir() {
            self.notify_disk_error();
            return Err(StorageError::Unavailable {
                message: "catalog index directory does not exist".to_owned(),
            });
        }
        let wal_path = self.paths.catalog_wal_file();
        // Always sync `index_dir` after renaming `.catalog.bin.tmp -> catalog.bin` BEFORE unlinking
        // `catalog.wal` (matching `receipts.rs`), avoiding dead `lstat`+`fstatfs` syscalls (STO-13).
        write_bytes_atomic(&self.paths.catalog_file(), bytes, 0o640, true).map_err(|err| {
            self.notify_disk_error();
            StorageError::io("catalog_write_failed", "write catalog.bin atomically", err)
        })?;
        match fs::remove_file(&wal_path) {
            Ok(()) => {
                fsync_directory(&index_dir).map_err(|err| {
                    self.notify_disk_error();
                    StorageError::io(
                        "catalog_wal_clear_sync",
                        "fsync index dir after removing catalog.wal",
                        err,
                    )
                })?;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                self.notify_disk_error();
                return Err(StorageError::io(
                    "catalog_wal_remove_failed",
                    "remove compacted catalog.wal",
                    err,
                ));
            }
        }
        self.wal_ops.store(0, Ordering::Release);
        Ok(())
    }

    fn snapshot_compact_scan_hints(&self) -> StorageResult<CompactScanSnapshot> {
        let guard = self
            .index
            .read()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
        let mut by_path = HashMap::with_capacity(guard.by_path.len());
        for (rel, sid) in &guard.by_path {
            if let Some(entry) = guard.by_id.get(sid) {
                by_path.insert(
                    rel.clone(),
                    CompactSessionHint {
                        session_id: sid.clone(),
                        has_verification: entry.verification.is_some(),
                        stat_entry: guard.manifest_stat_cache.get(rel).copied(),
                    },
                );
            }
        }
        let mut by_id = HashMap::with_capacity(guard.by_id.len());
        for (sid, entry) in &guard.by_id {
            let ver_matches = entry
                .verification
                .as_ref()
                .is_some_and(|v| v.manifest_sha256 == entry.manifest_sha256);
            by_id.insert(
                sid.clone(),
                (
                    entry.relative_dir.clone(),
                    entry.manifest_sha256.clone(),
                    ver_matches,
                ),
            );
        }
        Ok(CompactScanSnapshot {
            base_revision_seq: guard.revision_seq,
            by_path,
            by_id,
        })
    }

    /// Reconcile `/data/recordings/` into the catalog without holding `write_lock` or exclusive
    /// `catalog.lock` across the disk tree walk, avoiding deep-cloning unchanged `IndexedSession`
    /// records (`R2-STO-10`), and saturating `wal_ops` if snapshot persistence fails (`R2-STO-04`).
    fn scan_and_commit_from_disk(&self, force_bump: bool) -> StorageResult<usize> {
        let recordings_root = self.paths.recordings_dir();

        // Phase 1: Walk `/data/recordings/` outside `write_lock` and `catalog.lock` so concurrent
        // `open_read_only()` (`miro-ego status`) never starves past `READONLY_FLOCK_RETRY_TIMEOUT`.
        // If a concurrent in-process catalog mutation raced our lock-free scan, retry briefly
        // before falling back to scanning under `write_lock` (still outside `catalog.lock`).
        let mut attempts = 0_usize;
        let (persist_guard, mut outcomes) = loop {
            // STO-05: On `force_bump == true` (`rebuild_index()`), pass `previous = None` so
            // Phase 1 always re-verifies every session's artifacts on disk and sweeps any
            // leftover control markers outside locks instead of reusing stale `"usable"` verdicts.
            let (base_rev, outcomes) = if force_bump {
                let rev = {
                    let guard = self
                        .index
                        .read()
                        .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
                    guard.revision_seq
                };
                let outcomes = scan_recordings_tree_delta(&recordings_root, None, false, false)?;
                (rev, outcomes)
            } else {
                let hints = self.snapshot_compact_scan_hints()?;
                let outcomes =
                    scan_recordings_tree_delta(&recordings_root, Some(&hints), false, true)?;
                (hints.base_revision_seq, outcomes)
            };

            let persist_guard = self
                .write_lock
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_write")))?;
            let live_rev = {
                let guard = self
                    .index
                    .read()
                    .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
                guard.revision_seq
            };
            if live_rev == base_rev {
                break (persist_guard, outcomes);
            }
            attempts += 1;
            if attempts > MAX_LOCKFREE_RECONCILE_RETRIES {
                let fresh_outcomes = if force_bump {
                    scan_recordings_tree_delta(&recordings_root, None, false, false)?
                } else {
                    let fresh_hints = self.snapshot_compact_scan_hints()?;
                    scan_recordings_tree_delta(&recordings_root, Some(&fresh_hints), false, true)?
                };
                break (persist_guard, fresh_outcomes);
            }
            drop(persist_guard);
        };
        let _persist_guard = persist_guard;

        // STO-05: Resolve reusable verifications from live RAM index and perform any fallback
        // disk verification BEFORE acquiring `catalog.lock` (and without holding `index.read()`
        // across disk I/O), passing the observed `exfat` boolean into manifest verification.
        let mut missing_verification_indices: Vec<usize> = Vec::new();
        {
            let live = self
                .index
                .read()
                .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
            for (idx, outcome) in outcomes.iter_mut().enumerate() {
                if let ScannedPathOutcome::Parsed {
                    entry,
                    reuse_existing_verification,
                    ..
                } = outcome
                {
                    if *reuse_existing_verification
                        && entry.verification.is_none()
                        && let Some(prev_entry) = live.by_id.get(&entry.session_id)
                        && prev_entry.relative_dir == entry.relative_dir
                        && prev_entry.manifest_sha256 == entry.manifest_sha256
                        && let Some(ver) = prev_entry
                            .verification
                            .as_ref()
                            .filter(|v| v.manifest_sha256 == entry.manifest_sha256)
                    {
                        entry.verification = Some(ver.clone());
                    }
                    if entry.verification.is_none() {
                        missing_verification_indices.push(idx);
                    }
                }
            }
        }
        for idx in missing_verification_indices {
            if let ScannedPathOutcome::Parsed { entry, .. } = &mut outcomes[idx]
                && let Ok((session_dir, root_dev, exfat)) =
                    open_pinned_directory(&recordings_root, &entry.relative_dir)
                && let Ok((opened, _)) =
                    open_manifest_in_dir_with_stat(&session_dir, root_dev, exfat, None)
            {
                entry.verification = Some(verify_discovered_session_artifacts(
                    &session_dir,
                    root_dev,
                    &opened.parsed,
                    &entry.manifest_sha256,
                ));
            }
        }

        // Phase 2: Acquire `catalog.lock` ONLY for the fast delta check + snapshot commit
        // (zero disk I/O inside `catalog.lock` + `index.read()`).
        let flock = self.acquire_index_flock(LockMode::Exclusive)?;

        // Compute the minimal delta under `index.read()` without cloning unchanged sessions.
        let (delta, final_count, snapshot_bytes) = {
            let live = self
                .index
                .read()
                .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;

            // Track all observed relative_dirs and detect duplicate session_ids across paths.
            let mut seen_paths: HashSet<String> = HashSet::with_capacity(outcomes.len());
            let mut id_to_paths: HashMap<String, Vec<String>> =
                HashMap::with_capacity(outcomes.len());
            for outcome in &outcomes {
                match outcome {
                    ScannedPathOutcome::UnchangedCached {
                        relative_dir,
                        session_id,
                        ..
                    } => {
                        seen_paths.insert(relative_dir.clone());
                        id_to_paths
                            .entry(session_id.clone())
                            .or_default()
                            .push(relative_dir.clone());
                    }
                    ScannedPathOutcome::Parsed { entry, .. } => {
                        seen_paths.insert(entry.relative_dir.clone());
                        id_to_paths
                            .entry(entry.session_id.clone())
                            .or_default()
                            .push(entry.relative_dir.clone());
                    }
                    ScannedPathOutcome::Diagnostic { relative_dir, .. } => {
                        seen_paths.insert(relative_dir.clone());
                    }
                }
            }

            let mut duplicate_paths: HashSet<String> = HashSet::new();
            for paths in id_to_paths.values() {
                if paths.len() > 1 {
                    for p in paths {
                        duplicate_paths.insert(p.clone());
                    }
                }
            }

            let mut remove_paths: HashSet<String> = HashSet::new();
            let mut remove_diag_paths: HashSet<String> = HashSet::new();
            for rel in live.by_path.keys() {
                if !seen_paths.contains(rel) || duplicate_paths.contains(rel) {
                    remove_paths.insert(rel.clone());
                }
            }
            for rel in live.diagnostics_by_path.keys() {
                if !seen_paths.contains(rel) {
                    remove_diag_paths.insert(rel.clone());
                }
            }

            let mut upsert_sessions: Vec<IndexedSession> = Vec::new();
            let mut upsert_diags: BTreeMap<String, SessionDiscoveryDiagnostic> = BTreeMap::new();
            let mut updated_stat_cache: HashMap<String, ManifestStatCacheEntry> =
                HashMap::with_capacity(outcomes.len());
            let mut active_session_count = 0_usize;

            for outcome in outcomes {
                match outcome {
                    ScannedPathOutcome::UnchangedCached {
                        relative_dir,
                        session_id,
                        stat_entry,
                    } => {
                        if duplicate_paths.contains(&relative_dir) {
                            continue;
                        }
                        active_session_count += 1;
                        updated_stat_cache.insert(relative_dir.clone(), stat_entry);
                        if live.diagnostics_by_path.contains_key(&relative_dir) {
                            remove_diag_paths.insert(relative_dir.clone());
                        }
                        let still_same = live
                            .by_path
                            .get(&relative_dir)
                            .is_some_and(|s| s == &session_id)
                            && live.by_id.contains_key(&session_id);
                        if !still_same {
                            // Defensive: if live index diverged, remove stale mapping.
                            remove_paths.insert(relative_dir);
                        }
                    }
                    ScannedPathOutcome::Parsed {
                        entry,
                        stat_entry,
                        reuse_existing_verification: _,
                    } => {
                        if duplicate_paths.contains(&entry.relative_dir) {
                            continue;
                        }
                        active_session_count += 1;
                        if let Some(se) = stat_entry {
                            updated_stat_cache.insert(entry.relative_dir.clone(), se);
                        }
                        if live.diagnostics_by_path.contains_key(&entry.relative_dir) {
                            remove_diag_paths.insert(entry.relative_dir.clone());
                        }
                        let same_as_live = live.by_path.get(&entry.relative_dir)
                            == Some(&entry.session_id)
                            && live.by_id.get(&entry.session_id) == Some(entry.as_ref());
                        if !same_as_live {
                            upsert_sessions.push(*entry);
                        }
                    }
                    ScannedPathOutcome::Diagnostic {
                        relative_dir,
                        mut diagnostic,
                    } => {
                        if live.by_path.contains_key(&relative_dir) {
                            remove_paths.insert(relative_dir.clone());
                        }
                        if let Some(prev_diag) = live.diagnostics_by_path.get(&relative_dir)
                            && prev_diag.code == diagnostic.code
                            && prev_diag.message == diagnostic.message
                        {
                            diagnostic = prev_diag.clone();
                        }
                        if live.diagnostics_by_path.get(&relative_dir) != Some(&diagnostic) {
                            upsert_diags.insert(relative_dir, diagnostic);
                        }
                    }
                }
            }

            // Duplicate session_id safety: surface deterministic discovery diagnostics for all
            // colliding paths and never retain stat-cache entries for them.
            if !duplicate_paths.is_empty() {
                let mut sorted_dups: Vec<String> = duplicate_paths.into_iter().collect();
                sorted_dups.sort();
                let dup_msg =
                    "duplicate session identity detected across multiple recording directories";
                for rel in sorted_dups {
                    let diag = match live.diagnostics_by_path.get(&rel) {
                        Some(prev_diag)
                            if prev_diag.code == DiscoveryDiagnosticCode::ManifestInvalid
                                && prev_diag.message == dup_msg =>
                        {
                            prev_diag.clone()
                        }
                        _ => SessionDiscoveryDiagnostic {
                            quarantine_id: new_uuid_v4(),
                            code: DiscoveryDiagnosticCode::ManifestInvalid,
                            observed_at: now_rfc3339_utc(),
                            message: dup_msg.to_owned(),
                        },
                    };
                    if live.diagnostics_by_path.get(&rel) != Some(&diag) {
                        upsert_diags.insert(rel, diag);
                    }
                }
            }

            let unchanged = !force_bump
                && remove_paths.is_empty()
                && remove_diag_paths.is_empty()
                && upsert_sessions.is_empty()
                && upsert_diags.is_empty();

            let delta = ReconcileDelta {
                remove_paths,
                remove_diag_paths,
                upsert_sessions,
                upsert_diags,
                updated_stat_cache,
            };

            let snapshot_bytes = if unchanged {
                None
            } else {
                Some(encode_catalog_index_with_delta_v2(&live, &delta)?)
            };
            (delta, active_session_count, snapshot_bytes)
        };

        let Some(snapshot_bytes) = snapshot_bytes else {
            let needs_stat_update = {
                let live = self
                    .index
                    .read()
                    .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
                live.manifest_stat_cache != delta.updated_stat_cache
            };
            if needs_stat_update && let Ok(mut guard) = self.index.write() {
                guard.manifest_stat_cache = delta.updated_stat_cache;
            }
            return Ok(final_count);
        };
        if let Err(err) = self.write_snapshot_and_clear_wal(&snapshot_bytes, flock.is_some()) {
            if !is_persist_ignorable_on_rebuild(&err) {
                return Err(err);
            }
            // R2-STO-04: Snapshot persistence failed with an ignorable error (`ENOSPC`/`EROFS`/
            // `EIO`/`Unavailable`), so RAM `revision_seq` will now lead on-disk `catalog.bin`.
            // Saturate `wal_ops` to force a full snapshot rewrite once writability returns rather
            // than emitting a `MEGOWAL2` header stamped with an unmatched `base_revision_seq`.
            self.wal_ops.store(WAL_COMPACT_THRESHOLD, Ordering::Release);
        }

        let mut guard = self
            .index
            .write()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
        for rel in &delta.remove_paths {
            let _ = guard.remove_path_incremental(rel);
        }
        for rel in &delta.remove_diag_paths {
            let _ = guard.remove_diagnostic_incremental(rel);
        }
        for entry in delta.upsert_sessions {
            guard.upsert_entry_incremental(entry);
        }
        for (rel, diag) in delta.upsert_diags {
            guard.upsert_diagnostic_incremental(rel, diag);
        }
        guard.manifest_stat_cache = delta.updated_stat_cache;
        guard.bump_revision();
        Ok(guard.by_id.len())
    }
}

fn open_or_create_catalog_wal(wal_path: &Path) -> StorageResult<(File, bool)> {
    let flags = libc::O_NOFOLLOW | libc::O_CLOEXEC;
    match OpenOptions::new()
        .read(true)
        .append(true)
        .custom_flags(flags)
        .open(wal_path)
    {
        Ok(file) => Ok((file, false)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => match OpenOptions::new()
            .read(true)
            .append(true)
            .create_new(true)
            .mode(0o640)
            .custom_flags(flags)
            .open(wal_path)
        {
            Ok(file) => Ok((file, true)),
            Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {
                let file = OpenOptions::new()
                    .read(true)
                    .append(true)
                    .custom_flags(flags)
                    .open(wal_path)
                    .map_err(|open_err| {
                        StorageError::io("catalog_wal_open", "open catalog.wal", open_err)
                    })?;
                Ok((file, false))
            }
            Err(create_err) => Err(StorageError::io(
                "catalog_wal_open",
                "create catalog.wal",
                create_err,
            )),
        },
        Err(err) => Err(StorageError::io(
            "catalog_wal_open",
            "open catalog.wal",
            err,
        )),
    }
}

fn needs_wal_dir_sync(wal_created: bool, cur_len: u64) -> bool {
    wal_created || cur_len == 0
}

fn sync_wal_append_with(
    needs_dir_sync: bool,
    sync_all: impl FnOnce() -> StorageResult<()>,
    sync_data: impl FnOnce() -> StorageResult<()>,
    sync_dir: impl FnOnce() -> StorageResult<()>,
) -> StorageResult<()> {
    if needs_dir_sync {
        sync_all()?;
        sync_dir()?;
    } else {
        sync_data()?;
    }
    Ok(())
}

fn map_catalog_lock_err(err: CoreError) -> StorageError {
    match err {
        CoreError::Io {
            context, source, ..
        } => StorageError::io("catalog_lock_failed", context, source),
        other => StorageError::Core(other),
    }
}

#[cfg(test)]
fn compact_snapshot_sync_dir(_on_exfat: bool, _wal_exists: bool) -> bool {
    // Always sync `index_dir` after renaming `.catalog.bin.tmp -> catalog.bin` BEFORE unlinking
    // `catalog.wal` (matching `receipts.rs`), so power loss on non-journaled exFAT cannot persist
    // `unlink(catalog.wal)` while dropping `rename(tmp -> catalog.bin)`.
    true
}

fn is_persist_ignorable_on_rebuild(err: &StorageError) -> bool {
    match err {
        StorageError::Unavailable { .. } => true,
        StorageError::Io { source, .. } => matches!(
            source.raw_os_error(),
            Some(libc::EROFS | libc::ENOSPC | libc::EIO | libc::EDQUOT | libc::EACCES)
        ),
        _ => false,
    }
}

impl SessionCatalog for BinarySessionCatalog {
    fn list_sessions(&self) -> StorageResult<Vec<CatalogEntry>> {
        let guard = self
            .index
            .read()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
        Ok(guard
            .sorted_sessions()
            .into_iter()
            .map(IndexedSession::to_catalog_entry)
            .collect())
    }

    fn get_session(&self, session_id: &str) -> StorageResult<Option<CatalogEntry>> {
        let guard = self
            .index
            .read()
            .map_err(|_| StorageError::Core(CoreError::poisoned("catalog_index")))?;
        Ok(guard
            .by_id
            .get(session_id)
            .map(IndexedSession::to_catalog_entry))
    }

    fn admit_session(&self, entry: CatalogEntry) -> StorageResult<()> {
        self.admit_indexed_session(IndexedSession::from_basic_entry(entry))
    }

    fn remove_session(&self, session_id: &str) -> StorageResult<bool> {
        self.mutate_and_persist(|index| {
            let Some(existing) = index.by_id.get(session_id) else {
                return Ok((false, None));
            };
            Ok((
                true,
                Some(WalMutation::ForgetPaths(vec![
                    existing.relative_dir.clone(),
                ])),
            ))
        })
    }

    fn rebuild_index(&self) -> StorageResult<usize> {
        self.scan_and_commit_from_disk(true)
    }
}

fn dir_has_entries(dir: &Path, required_suffix: Option<&str>) -> bool {
    let Ok(dir_file) = open_directory_safe(dir) else {
        return false;
    };
    let Ok(entries) = list_dir_names_pinned(dir_file.as_raw_fd()) else {
        return false;
    };
    for c_name in entries {
        let Ok(name) = c_name.to_str() else {
            return true;
        };
        if name.starts_with('.') {
            continue;
        }
        if required_suffix.is_none_or(|sfx| name.ends_with(sfx)) {
            return true;
        }
    }
    false
}

/// Fast O(directories) directory-entry check confirming that the set of
/// `<date>/<session>` directories under `/data/recordings/` matches `loaded.by_id`.
///
/// Catches offline deletions (which would otherwise leave ghost catalog entries) and offline
/// additions made while the SD card was mounted on another host, without opening or parsing
/// any `manifest.json` files on the clean-boot fast path. Anchored strictly to pinned dirfds (`STO-06`).
fn recordings_tree_matches_index(recordings_dir: &Path, loaded: &CatalogIndex) -> bool {
    let root_dir = match open_directory_safe(recordings_dir) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return loaded.by_id.is_empty();
        }
        Err(_) => return false,
    };
    let Ok(root_st) = fstat(root_dir.as_raw_fd()) else {
        return false;
    };
    let root_dev = root_st.st_dev;
    let Ok(date_names) = list_dir_names_pinned(root_dir.as_raw_fd()) else {
        return false;
    };

    let mut disk_dirs: HashSet<String> = HashSet::with_capacity(loaded.by_id.len());
    for day_c in date_names {
        let Ok(date_name) = day_c.to_str() else {
            return false;
        };
        if date_name.starts_with('.') || date_name.ends_with(".partial") {
            continue;
        }
        if !is_date_dir_name(date_name) && date_name != UNKNOWN_DATE_DIR_NAME {
            continue;
        }
        let Ok(day_st) = fstatat_nofollow(root_dir.as_raw_fd(), &day_c) else {
            return false;
        };
        if (day_st.st_mode & libc::S_IFMT) != libc::S_IFDIR || day_st.st_dev != root_dev {
            return false;
        }
        let Ok(day_dir) = openat_retry(
            root_dir.as_raw_fd(),
            &day_c,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        ) else {
            return false;
        };
        let Ok(day_open_st) = fstat(day_dir.as_raw_fd()) else {
            return false;
        };
        if day_open_st.st_dev != root_dev {
            return false;
        }
        let Ok(sess_names) = list_dir_names_pinned(day_dir.as_raw_fd()) else {
            return false;
        };
        for sess_c in sess_names {
            let Ok(sess_name) = sess_c.to_str() else {
                return false;
            };
            if sess_name.starts_with('.') || sess_name.ends_with(".partial") {
                continue;
            }
            let rel = format!("{date_name}/{sess_name}");
            if !is_canonical_session_relative_dir(&rel) {
                continue;
            }
            let Ok(sess_st) = fstatat_nofollow(day_dir.as_raw_fd(), &sess_c) else {
                return false;
            };
            if (sess_st.st_mode & libc::S_IFMT) != libc::S_IFDIR || sess_st.st_dev != root_dev {
                return false;
            }
            disk_dirs.insert(rel);
        }
    }
    disk_dirs.len() == loaded.by_id.len()
        && loaded
            .by_id
            .values()
            .all(|sess| disk_dirs.contains(&sess.relative_dir))
}

struct ReconcileDelta {
    remove_paths: HashSet<String>,
    remove_diag_paths: HashSet<String>,
    upsert_sessions: Vec<IndexedSession>,
    upsert_diags: BTreeMap<String, SessionDiscoveryDiagnostic>,
    updated_stat_cache: HashMap<String, ManifestStatCacheEntry>,
}

struct CompactSessionHint {
    session_id: String,
    has_verification: bool,
    stat_entry: Option<ManifestStatCacheEntry>,
}

struct CompactScanSnapshot {
    base_revision_seq: u64,
    by_path: HashMap<String, CompactSessionHint>,
    by_id: HashMap<String, (String, String, bool)>,
}

enum ScannedPathOutcome {
    UnchangedCached {
        relative_dir: String,
        session_id: String,
        stat_entry: ManifestStatCacheEntry,
    },
    Parsed {
        entry: Box<IndexedSession>,
        stat_entry: Option<ManifestStatCacheEntry>,
        reuse_existing_verification: bool,
    },
    Diagnostic {
        relative_dir: String,
        diagnostic: SessionDiscoveryDiagnostic,
    },
}

fn finish_framed_catalog_binary_v2(mut out: Vec<u8>) -> StorageResult<Vec<u8>> {
    if out.len() > MAX_CATALOG_BIN_BYTES {
        return Err(StorageError::Catalog {
            message: "catalog snapshot exceeds maximum 16 MiB size".to_owned(),
        });
    }
    let body_len = out.len().saturating_sub(CATALOG_HEADER_BYTES);
    let payload_len = u32::try_from(body_len).map_err(|_| StorageError::Catalog {
        message: "catalog payload length overflow".to_owned(),
    })?;
    let crc = crc32_ieee(&out[CATALOG_HEADER_BYTES..]);
    out[0..8].copy_from_slice(&CATALOG_BINARY_MAGIC);
    out[8..12].copy_from_slice(&CATALOG_BINARY_FORMAT_VERSION.to_le_bytes());
    out[12..16].copy_from_slice(&crc.to_le_bytes());
    out[16..20].copy_from_slice(&payload_len.to_le_bytes());
    Ok(out)
}

fn encode_diagnostic_v2(
    out: &mut Vec<u8>,
    relative_dir: &str,
    diag: &SessionDiscoveryDiagnostic,
) -> StorageResult<()> {
    put_str(out, relative_dir)?;
    put_str(out, &diag.quarantine_id)?;
    let code_tag = match diag.code {
        DiscoveryDiagnosticCode::ManifestUnreadable => 0_u8,
        DiscoveryDiagnosticCode::UnsupportedSchema => 1_u8,
        DiscoveryDiagnosticCode::ManifestInvalid => 2_u8,
        DiscoveryDiagnosticCode::ManifestNotSealed => 3_u8,
    };
    out.push(code_tag);
    put_str(out, &diag.observed_at)?;
    put_str(out, &diag.message)
}

/// Encode `&CatalogIndex` directly into framed `MEGOCAT1` compact binary v2 with zero record clones
/// (`R2-STO-10`).
fn encode_catalog_index_binary_v2(index: &CatalogIndex) -> StorageResult<Vec<u8>> {
    let entries = index.sorted_sessions();
    let mut out = Vec::with_capacity(CATALOG_HEADER_BYTES + 256 + entries.len() * 320);
    out.resize(CATALOG_HEADER_BYTES, 0);
    put_u64(&mut out, index.revision_seq);
    let ec = u32::try_from(entries.len()).map_err(|_| StorageError::Catalog {
        message: "catalog entries count overflow".to_owned(),
    })?;
    put_u32(&mut out, ec);
    for entry in entries {
        encode_indexed_session_v2(&mut out, entry)?;
    }
    let dc = u32::try_from(index.diagnostics_by_path.len()).map_err(|_| StorageError::Catalog {
        message: "catalog diagnostics count overflow".to_owned(),
    })?;
    put_u32(&mut out, dc);
    for (rel, diag) in &index.diagnostics_by_path {
        encode_diagnostic_v2(&mut out, rel, diag)?;
    }
    finish_framed_catalog_binary_v2(out)
}

/// Encode `&CatalogIndex` + one pending `WalMutation` directly into framed `MEGOCAT1` v2 without
/// cloning `IndexedSession` / `DiagnosticRecord` values and with $O(\log N)$ sorted insertion for
/// `WalMutation::Admit` (`R2-STO-10`).
fn encode_catalog_index_with_wal_mutation_v2(
    index: &CatalogIndex,
    op: &WalMutation,
) -> StorageResult<Vec<u8>> {
    let next_rev = index.revision_seq.saturating_add(1);
    let mut out = Vec::with_capacity(CATALOG_HEADER_BYTES + 256 + (index.by_id.len() + 1) * 320);
    out.resize(CATALOG_HEADER_BYTES, 0);
    put_u64(&mut out, next_rev);

    match op {
        WalMutation::Admit(incoming) => {
            let incoming_utc = parse_rfc3339_utc_nanos(&incoming.started_at);
            let mut refs: Vec<&IndexedSession> = index
                .sorted_sessions()
                .into_iter()
                .filter(|e| {
                    e.session_id != incoming.session_id && e.relative_dir != incoming.relative_dir
                })
                .collect();
            let pos = refs
                .binary_search_by(|existing| {
                    let ex_utc = index
                        .started_at_ns
                        .get(&existing.session_id)
                        .copied()
                        .flatten();
                    cmp_session_order(
                        &existing.session_id,
                        ex_utc,
                        &existing.started_at,
                        &incoming.session_id,
                        incoming_utc,
                        &incoming.started_at,
                    )
                })
                .unwrap_or_else(|idx| idx);
            refs.insert(pos, incoming);
            let ec = u32::try_from(refs.len()).map_err(|_| StorageError::Catalog {
                message: "catalog entries count overflow".to_owned(),
            })?;
            put_u32(&mut out, ec);
            for entry in refs {
                encode_indexed_session_v2(&mut out, entry)?;
            }

            let diag_count = index
                .diagnostics_by_path
                .keys()
                .filter(|rel| rel.as_str() != incoming.relative_dir.as_str())
                .count();
            let dc = u32::try_from(diag_count).map_err(|_| StorageError::Catalog {
                message: "catalog diagnostics count overflow".to_owned(),
            })?;
            put_u32(&mut out, dc);
            for (rel, diag) in &index.diagnostics_by_path {
                if rel.as_str() != incoming.relative_dir.as_str() {
                    encode_diagnostic_v2(&mut out, rel, diag)?;
                }
            }
        }
        WalMutation::SetVerification {
            session_id,
            verification,
        } => {
            let refs = index.sorted_sessions();
            let ec = u32::try_from(refs.len()).map_err(|_| StorageError::Catalog {
                message: "catalog entries count overflow".to_owned(),
            })?;
            put_u32(&mut out, ec);
            for entry in refs {
                if entry.session_id == *session_id {
                    encode_indexed_session_v2_with_verification(
                        &mut out,
                        entry,
                        verification.as_ref(),
                    )?;
                } else {
                    encode_indexed_session_v2(&mut out, entry)?;
                }
            }

            let dc = u32::try_from(index.diagnostics_by_path.len()).map_err(|_| {
                StorageError::Catalog {
                    message: "catalog diagnostics count overflow".to_owned(),
                }
            })?;
            put_u32(&mut out, dc);
            for (rel, diag) in &index.diagnostics_by_path {
                encode_diagnostic_v2(&mut out, rel, diag)?;
            }
        }
        WalMutation::ForgetPaths(paths) => {
            let removed: HashSet<&str> = paths.iter().map(String::as_str).collect();
            let refs: Vec<&IndexedSession> = index
                .sorted_sessions()
                .into_iter()
                .filter(|e| !removed.contains(e.relative_dir.as_str()))
                .collect();
            let ec = u32::try_from(refs.len()).map_err(|_| StorageError::Catalog {
                message: "catalog entries count overflow".to_owned(),
            })?;
            put_u32(&mut out, ec);
            for entry in refs {
                encode_indexed_session_v2(&mut out, entry)?;
            }

            let diag_count = index
                .diagnostics_by_path
                .keys()
                .filter(|rel| !removed.contains(rel.as_str()))
                .count();
            let dc = u32::try_from(diag_count).map_err(|_| StorageError::Catalog {
                message: "catalog diagnostics count overflow".to_owned(),
            })?;
            put_u32(&mut out, dc);
            for (rel, diag) in &index.diagnostics_by_path {
                if !removed.contains(rel.as_str()) {
                    encode_diagnostic_v2(&mut out, rel, diag)?;
                }
            }
        }
    }

    finish_framed_catalog_binary_v2(out)
}

/// Encode `&CatalogIndex` + `&ReconcileDelta` directly into framed `MEGOCAT1` v2 without cloning
/// unchanged `IndexedSession` records (`R2-STO-10`).
fn encode_catalog_index_with_delta_v2(
    index: &CatalogIndex,
    delta: &ReconcileDelta,
) -> StorageResult<Vec<u8>> {
    let upsert_ids: HashSet<&str> = delta
        .upsert_sessions
        .iter()
        .map(|e| e.session_id.as_str())
        .collect();
    let upsert_paths: HashSet<&str> = delta
        .upsert_sessions
        .iter()
        .map(|e| e.relative_dir.as_str())
        .collect();

    let mut refs: Vec<(&IndexedSession, Option<i128>)> = index
        .sorted_sessions()
        .into_iter()
        .filter(|e| {
            !delta.remove_paths.contains(&e.relative_dir)
                && !upsert_ids.contains(e.session_id.as_str())
                && !upsert_paths.contains(e.relative_dir.as_str())
        })
        .map(|e| {
            let utc = index.started_at_ns.get(&e.session_id).copied().flatten();
            (e, utc)
        })
        .collect();

    for incoming in &delta.upsert_sessions {
        let in_utc = parse_rfc3339_utc_nanos(&incoming.started_at);
        let pos = refs
            .binary_search_by(|(existing, ex_utc)| {
                cmp_session_order(
                    &existing.session_id,
                    *ex_utc,
                    &existing.started_at,
                    &incoming.session_id,
                    in_utc,
                    &incoming.started_at,
                )
            })
            .unwrap_or_else(|idx| idx);
        refs.insert(pos, (incoming, in_utc));
    }

    let mut merged_diags: BTreeMap<&str, &SessionDiscoveryDiagnostic> = BTreeMap::new();
    for (rel, diag) in &index.diagnostics_by_path {
        if !delta.remove_diag_paths.contains(rel)
            && !delta.remove_paths.contains(rel)
            && !upsert_paths.contains(rel.as_str())
            && !delta.upsert_diags.contains_key(rel)
        {
            merged_diags.insert(rel.as_str(), diag);
        }
    }
    for (rel, diag) in &delta.upsert_diags {
        merged_diags.insert(rel.as_str(), diag);
    }

    let mut out = Vec::with_capacity(CATALOG_HEADER_BYTES + 256 + refs.len() * 320);
    out.resize(CATALOG_HEADER_BYTES, 0);
    put_u64(&mut out, index.revision_seq.saturating_add(1));
    let ec = u32::try_from(refs.len()).map_err(|_| StorageError::Catalog {
        message: "catalog entries count overflow".to_owned(),
    })?;
    put_u32(&mut out, ec);
    for (entry, _) in refs {
        encode_indexed_session_v2(&mut out, entry)?;
    }
    let dc = u32::try_from(merged_diags.len()).map_err(|_| StorageError::Catalog {
        message: "catalog diagnostics count overflow".to_owned(),
    })?;
    put_u32(&mut out, dc);
    for (rel, diag) in merged_diags {
        encode_diagnostic_v2(&mut out, rel, diag)?;
    }
    finish_framed_catalog_binary_v2(out)
}

/// Decode and strictly verify a `MEGOCAT1` binary catalog file (`v1` JSON or `v2` compact binary).
fn decode_catalog_binary(raw: &[u8]) -> StorageResult<CatalogSnapshotPayload> {
    if raw.len() < CATALOG_HEADER_BYTES {
        return Err(StorageError::Catalog {
            message: "catalog.bin truncated below header size".to_owned(),
        });
    }
    if raw[0..8] != CATALOG_BINARY_MAGIC {
        return Err(StorageError::Catalog {
            message: "catalog.bin has invalid magic bytes".to_owned(),
        });
    }
    let version = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let expected_crc = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let declared_len = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]) as usize;
    let payload_slice = &raw[CATALOG_HEADER_BYTES..];
    if payload_slice.len() != declared_len {
        return Err(StorageError::Catalog {
            message: "catalog.bin payload length mismatch".to_owned(),
        });
    }
    let actual_crc = crc32_ieee(payload_slice);
    if actual_crc != expected_crc {
        return Err(StorageError::Catalog {
            message: "catalog.bin CRC32 checksum mismatch".to_owned(),
        });
    }
    match version {
        v if v == CATALOG_FORMAT_VERSION => {
            serde_json::from_slice(payload_slice).map_err(|err| StorageError::Catalog {
                message: format!("catalog.bin v1 payload decode failed: {err}"),
            })
        }
        v if v == CATALOG_BINARY_FORMAT_VERSION => decode_binary_payload_v2(payload_slice),
        other => Err(StorageError::Catalog {
            message: format!("unsupported catalog.bin format version {other}"),
        }),
    }
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_str(out: &mut Vec<u8>, s: &str) -> StorageResult<()> {
    let len = u32::try_from(s.len()).map_err(|_| StorageError::Catalog {
        message: "catalog string exceeds u32 length".to_owned(),
    })?;
    put_u32(out, len);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn put_opt_str(out: &mut Vec<u8>, opt: Option<&str>) -> StorageResult<()> {
    match opt {
        Some(s) => {
            out.push(1);
            put_str(out, s)
        }
        None => {
            out.push(0);
            Ok(())
        }
    }
}

fn encode_verification_v2(
    out: &mut Vec<u8>,
    ver: Option<&GatewayVerification>,
) -> StorageResult<()> {
    let Some(v) = ver else {
        out.push(0);
        return Ok(());
    };
    out.push(1);
    put_str(out, &v.actor)?;
    put_str(out, &v.validator.name)?;
    put_str(out, &v.validator.version)?;
    put_str(out, &v.validator.build_sha256)?;
    put_str(out, &v.manifest_sha256)?;
    put_str(out, &v.verified_at)?;
    put_str(out, &v.verdict)?;
    let dlen = u32::try_from(v.diagnostics.len()).map_err(|_| StorageError::Catalog {
        message: "verification diagnostics count overflow".to_owned(),
    })?;
    put_u32(out, dlen);
    for d in &v.diagnostics {
        put_str(out, &d.code)?;
        put_str(out, &d.summary)?;
    }
    Ok(())
}

fn encode_indexed_session_v2(out: &mut Vec<u8>, e: &IndexedSession) -> StorageResult<()> {
    encode_indexed_session_v2_with_verification(out, e, e.verification.as_ref())
}

fn encode_indexed_session_v2_with_verification(
    out: &mut Vec<u8>,
    e: &IndexedSession,
    verification: Option<&GatewayVerification>,
) -> StorageResult<()> {
    put_str(out, &e.session_id)?;
    put_str(out, &e.take_id)?;
    put_u64(out, e.take_sequence);
    put_opt_str(out, e.continuation_of.as_deref())?;
    put_str(out, &e.display_name)?;
    put_str(out, &e.device.device_id)?;
    put_str(out, &e.device.device_label)?;
    put_str(out, &e.relative_dir)?;
    put_str(out, &e.started_at)?;
    put_str(out, &e.ended_at)?;
    out.extend_from_slice(&e.duration_seconds.to_bits().to_le_bytes());
    put_u64(out, e.total_bytes);
    put_str(out, &e.manifest_sha256)?;
    let state_tag = match e.state {
        SessionState::Sealed => 0_u8,
        SessionState::Staging => 1_u8,
        SessionState::Quarantined => 2_u8,
    };
    out.push(state_tag);
    out.push(u8::from(e.recovered_prefix));
    encode_verification_v2(out, verification)
}

struct BinCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> StorageResult<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| StorageError::Catalog {
                message: "binary catalog cursor overflow".to_owned(),
            })?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| StorageError::Catalog {
                message: "binary catalog unexpectedly truncated".to_owned(),
            })?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> StorageResult<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> StorageResult<u32> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u64(&mut self) -> StorageResult<u64> {
        let s = self.take(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn str(&mut self) -> StorageResult<String> {
        let len = self.u32()? as usize;
        if len > 1024 * 1024 {
            return Err(StorageError::Catalog {
                message: "binary catalog string exceeds 1 MiB".to_owned(),
            });
        }
        let raw = self.take(len)?;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|_| StorageError::Catalog {
                message: "invalid UTF-8 in binary catalog".to_owned(),
            })
    }

    fn opt_str(&mut self) -> StorageResult<Option<String>> {
        match self.u8()? {
            0 => Ok(None),
            1 => self.str().map(Some),
            _ => Err(StorageError::Catalog {
                message: "invalid option tag in binary catalog".to_owned(),
            }),
        }
    }
}

fn decode_verification_v2(cur: &mut BinCursor<'_>) -> StorageResult<Option<GatewayVerification>> {
    match cur.u8()? {
        0 => Ok(None),
        1 => {
            let actor = cur.str()?;
            let name = cur.str()?;
            let version = cur.str()?;
            let build_sha256 = cur.str()?;
            let manifest_sha256 = cur.str()?;
            let verified_at = cur.str()?;
            let verdict = cur.str()?;
            let dcount = cur.u32()? as usize;
            if dcount > 4096 {
                return Err(StorageError::Catalog {
                    message: "excessive verification diagnostics in binary catalog".to_owned(),
                });
            }
            let mut diagnostics = Vec::with_capacity(dcount.min(64));
            for _ in 0..dcount {
                diagnostics.push(GatewayVerificationDiagnostic {
                    code: cur.str()?,
                    summary: cur.str()?,
                });
            }
            Ok(Some(GatewayVerification {
                actor,
                validator: GatewayValidatorInfo {
                    name,
                    version,
                    build_sha256,
                },
                manifest_sha256,
                verified_at,
                verdict,
                diagnostics,
            }))
        }
        _ => Err(StorageError::Catalog {
            message: "invalid verification tag in binary catalog".to_owned(),
        }),
    }
}

fn decode_indexed_session_v2(cur: &mut BinCursor<'_>) -> StorageResult<IndexedSession> {
    let session_id = cur.str()?;
    let take_id = cur.str()?;
    let take_sequence = cur.u64()?;
    let continuation_of = cur.opt_str()?;
    let display_name = cur.str()?;
    let device_id = cur.str()?;
    let device_label = cur.str()?;
    let relative_dir = cur.str()?;
    let started_at = cur.str()?;
    let ended_at = cur.str()?;
    let duration_seconds = f64::from_bits(cur.u64()?);
    let total_bytes = cur.u64()?;
    let manifest_sha256 = cur.str()?;
    let state = match cur.u8()? {
        0 => SessionState::Sealed,
        1 => SessionState::Staging,
        2 => SessionState::Quarantined,
        _ => {
            return Err(StorageError::Catalog {
                message: "invalid session state tag in binary catalog".to_owned(),
            });
        }
    };
    let recovered_prefix = match cur.u8()? {
        0 => false,
        1 => true,
        _ => {
            return Err(StorageError::Catalog {
                message: "invalid bool tag in binary catalog".to_owned(),
            });
        }
    };
    let verification = decode_verification_v2(cur)?;
    Ok(IndexedSession {
        session_id,
        take_id,
        take_sequence,
        continuation_of,
        display_name,
        device: SessionDeviceIdentity {
            device_id,
            device_label,
        },
        relative_dir,
        started_at,
        ended_at,
        duration_seconds,
        total_bytes,
        manifest_sha256,
        state,
        recovered_prefix,
        verification,
    })
}

fn decode_binary_payload_v2(raw: &[u8]) -> StorageResult<CatalogSnapshotPayload> {
    let mut cur = BinCursor::new(raw);
    let revision_seq = cur.u64()?;
    let ecount = cur.u32()? as usize;
    if ecount > 200_000 {
        return Err(StorageError::Catalog {
            message: "binary catalog entry count exceeds sanity limit".to_owned(),
        });
    }
    let mut entries = Vec::with_capacity(ecount.min(1024));
    for _ in 0..ecount {
        entries.push(decode_indexed_session_v2(&mut cur)?);
    }
    let dcount = cur.u32()? as usize;
    if dcount > 200_000 {
        return Err(StorageError::Catalog {
            message: "binary catalog diagnostic count exceeds sanity limit".to_owned(),
        });
    }
    let mut diagnostics = Vec::with_capacity(dcount.min(256));
    for _ in 0..dcount {
        let relative_dir = cur.str()?;
        let quarantine_id = cur.str()?;
        let code = match cur.u8()? {
            0 => DiscoveryDiagnosticCode::ManifestUnreadable,
            1 => DiscoveryDiagnosticCode::UnsupportedSchema,
            2 => DiscoveryDiagnosticCode::ManifestInvalid,
            3 => DiscoveryDiagnosticCode::ManifestNotSealed,
            _ => {
                return Err(StorageError::Catalog {
                    message: "invalid diagnostic code tag in binary catalog".to_owned(),
                });
            }
        };
        let observed_at = cur.str()?;
        let message = cur.str()?;
        diagnostics.push(DiagnosticRecord {
            relative_dir,
            diagnostic: SessionDiscoveryDiagnostic {
                quarantine_id,
                code,
                observed_at,
                message,
            },
        });
    }
    if cur.pos != raw.len() {
        return Err(StorageError::Catalog {
            message: "trailing bytes in binary v2 catalog payload".to_owned(),
        });
    }
    Ok(CatalogSnapshotPayload {
        revision_seq,
        entries,
        diagnostics,
    })
}

fn encode_wal_frame(op: &WalMutation) -> StorageResult<Vec<u8>> {
    let (tag, body) = match op {
        WalMutation::Admit(entry) => {
            let mut b = Vec::with_capacity(320);
            encode_indexed_session_v2(&mut b, entry)?;
            (WAL_OP_ADMIT, b)
        }
        WalMutation::SetVerification {
            session_id,
            verification,
        } => {
            let mut b = Vec::with_capacity(256);
            put_str(&mut b, session_id)?;
            encode_verification_v2(&mut b, verification.as_ref())?;
            (WAL_OP_SET_VERIFICATION, b)
        }
        WalMutation::ForgetPaths(paths) => {
            let mut b = Vec::with_capacity(64 * paths.len());
            let cnt = u32::try_from(paths.len()).map_err(|_| StorageError::Catalog {
                message: "wal forget batch overflow".to_owned(),
            })?;
            put_u32(&mut b, cnt);
            for p in paths {
                put_str(&mut b, p)?;
            }
            (WAL_OP_FORGET_PATHS, b)
        }
    };
    let len = u32::try_from(body.len()).map_err(|_| StorageError::Catalog {
        message: "wal frame length overflow".to_owned(),
    })?;
    let crc = crc32_ieee(&body);
    let mut frame = Vec::with_capacity(9 + body.len());
    frame.push(tag);
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&crc.to_le_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

fn replay_catalog_wal(
    wal_path: &Path,
    idx: &mut CatalogIndex,
    repair_torn_tail: bool,
) -> StorageResult<(usize, bool)> {
    let raw = match read_bounded_bytes(wal_path, MAX_CATALOG_WAL_BYTES) {
        Ok(b) => b,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok((0, false)),
        Err(err) => {
            return Err(StorageError::Catalog {
                message: format!("unable to read catalog.wal: {err}"),
            });
        }
    };

    let mut offset =
        if raw.len() >= CATALOG_WAL_V2_HEADER_BYTES && raw[0..8] == CATALOG_WAL_V2_MAGIC {
            let base_revision_seq = u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]);
            if base_revision_seq != idx.revision_seq {
                if repair_torn_tail {
                    let _ = fs::remove_file(wal_path);
                    if let Some(parent) = wal_path.parent() {
                        let _ = fsync_directory(parent);
                    }
                }
                return Ok((0, false));
            }
            CATALOG_WAL_V2_HEADER_BYTES
        } else if raw.len() >= CATALOG_WAL_MAGIC.len() && raw[0..8] == CATALOG_WAL_MAGIC {
            CATALOG_WAL_MAGIC.len()
        } else {
            if repair_torn_tail {
                let _ = fs::remove_file(wal_path);
                if let Some(parent) = wal_path.parent() {
                    let _ = fsync_directory(parent);
                }
            }
            return Ok((0, true));
        };
    let mut applied = 0_usize;
    while offset < raw.len() {
        if raw.len() - offset < 9 {
            break;
        }
        let tag = raw[offset];
        let body_len = u32::from_le_bytes([
            raw[offset + 1],
            raw[offset + 2],
            raw[offset + 3],
            raw[offset + 4],
        ]) as usize;
        let expected_crc = u32::from_le_bytes([
            raw[offset + 5],
            raw[offset + 6],
            raw[offset + 7],
            raw[offset + 8],
        ]);
        let Some(frame_end) = (offset + 9).checked_add(body_len) else {
            break;
        };
        let Some(body) = raw.get(offset + 9..frame_end) else {
            break;
        };
        if crc32_ieee(body) != expected_crc {
            break;
        }
        let mut cur = BinCursor::new(body);
        let apply_ok = match tag {
            WAL_OP_ADMIT => match decode_indexed_session_v2(&mut cur) {
                Ok(entry)
                    if cur.pos == body.len() && validate_indexed_session_record(&entry).is_ok() =>
                {
                    // R2-STO-07: Reuse `upsert_entry_incremental` so conflicting prior
                    // `session_id` or `relative_dir` mappings are evicted cleanly.
                    idx.upsert_entry_incremental(entry);
                    idx.revision_seq = idx.revision_seq.saturating_add(1);
                    true
                }
                _ => false,
            },
            WAL_OP_SET_VERIFICATION => match (cur.str(), decode_verification_v2(&mut cur)) {
                (Ok(sid), Ok(ver)) if cur.pos == body.len() => {
                    if idx.set_verification_incremental(&sid, ver) {
                        idx.revision_seq = idx.revision_seq.saturating_add(1);
                    }
                    true
                }
                _ => false,
            },
            WAL_OP_FORGET_PATHS => match cur.u32() {
                Ok(cnt) if (cnt as usize) <= 10_000 => {
                    let mut paths = Vec::with_capacity((cnt as usize).min(256));
                    let mut ok = true;
                    for _ in 0..cnt {
                        match cur.str() {
                            Ok(s) => paths.push(s),
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok && cur.pos == body.len() {
                        for rel in paths {
                            let _ = idx.remove_path_incremental(&rel);
                        }
                        idx.revision_seq = idx.revision_seq.saturating_add(1);
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            },
            _ => false,
        };
        if !apply_ok {
            break;
        }
        offset = frame_end;
        applied += 1;
    }

    let torn_tail = offset < raw.len();
    if repair_torn_tail
        && torn_tail
        && let Ok(file) = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(wal_path)
        && let Ok(off) = libc::off_t::try_from(offset)
    {
        // SAFETY: `file` is a valid open regular descriptor and `off` is within bounds.
        let _ = unsafe { libc::ftruncate(file.as_raw_fd(), off) };
        let _ = file.sync_data();
    }
    if applied > 0 {
        idx.finalize_revision_string();
    }
    Ok((applied, torn_tail))
}

fn encode_cursor(token: &PageCursorToken) -> StorageResult<String> {
    let raw = serde_json::to_vec(token).map_err(|err| StorageError::Catalog {
        message: format!("encode pagination cursor failed: {err}"),
    })?;
    Ok(base64url_encode(&raw))
}

fn decode_cursor(token: &str) -> StorageResult<PageCursorToken> {
    if token.is_empty() || token.len() > MAX_CURSOR_TOKEN_LEN {
        return Err(StorageError::invalid_input(
            "invalid_cursor",
            "cursor token is empty or exceeds maximum length",
        ));
    }
    let raw = base64url_decode(token)
        .map_err(|err| StorageError::invalid_input("invalid_cursor", err))?;
    serde_json::from_slice(&raw)
        .map_err(|_| StorageError::invalid_input("invalid_cursor", "malformed cursor token"))
}

/// Scan `/data/recordings/` (`YYYY-MM-DD/HH-MM-SS[_NN]` and `unknown-date/recording_NN`)
/// using compact hints so unchanged verified sessions never clone `IndexedSession` (`R2-STO-10`)
/// and stat signatures are derived strictly from post-open `fstat` with an exFAT racy-clean guard
/// (`R2-STO-06`).
fn scan_recordings_tree_delta(
    recordings_root: &Path,
    previous: Option<&CompactScanSnapshot>,
    read_only: bool,
    use_stat_cache: bool,
) -> StorageResult<Vec<ScannedPathOutcome>> {
    let root_dir = match open_directory_safe(recordings_root) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(err) => {
            return Err(StorageError::Unavailable {
                message: format!("cannot open recordings root: {err}"),
            });
        }
    };
    let root_stat = fstat(root_dir.as_raw_fd())
        .map_err(|err| StorageError::io("recordings_stat_failed", "fstat recordings root", err))?;
    let root_dev = root_stat.st_dev;
    let exfat = is_exfat_or_msdos(root_dir.as_raw_fd()).unwrap_or(false);

    let mut outcomes = Vec::new();
    let manifest_c = CString::new("manifest.json")
        .map_err(|_| StorageError::invalid_input("invalid_path", "invalid manifest filename"))?;

    let mut day_names: Vec<String> = list_dir_names_pinned(root_dir.as_raw_fd())
        .map_err(|err| StorageError::io("recordings_readdir_failed", "readdir recordings", err))?
        .into_iter()
        .filter_map(|c_name| c_name.into_string().ok())
        .filter(|name| !name.starts_with('.') && !name.ends_with(".partial"))
        .collect();
    day_names.sort();

    for day_name in day_names {
        let is_dated = is_date_dir_name(&day_name);
        let is_unknown = day_name == UNKNOWN_DATE_DIR_NAME;
        if !is_dated && !is_unknown {
            continue;
        }
        let Ok(day_c) = CString::new(day_name.as_str()) else {
            continue;
        };
        let Ok(day_st) = fstatat_nofollow(root_dir.as_raw_fd(), &day_c) else {
            continue;
        };
        if (day_st.st_mode & libc::S_IFMT) != libc::S_IFDIR || day_st.st_dev != root_dev {
            continue;
        }
        let Ok(day_dir) = openat_retry(
            root_dir.as_raw_fd(),
            &day_c,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        ) else {
            continue;
        };
        if !fstat(day_dir.as_raw_fd()).is_ok_and(|st| st.st_dev == root_dev) {
            continue;
        }

        let mut child_names: Vec<String> = match list_dir_names_pinned(day_dir.as_raw_fd()) {
            Ok(it) => it
                .into_iter()
                .filter_map(|c_name| c_name.into_string().ok())
                .filter(|name| !name.starts_with('.') && !name.ends_with(".partial"))
                .collect(),
            Err(_) => continue,
        };
        child_names.sort();

        for child in child_names {
            let rel_dir = format!("{day_name}/{child}");
            if !is_canonical_session_relative_dir(&rel_dir) {
                continue;
            }
            let Ok(child_c) = CString::new(child.as_str()) else {
                continue;
            };
            let Ok(child_st) = fstatat_nofollow(day_dir.as_raw_fd(), &child_c) else {
                continue;
            };
            if (child_st.st_mode & libc::S_IFMT) != libc::S_IFDIR || child_st.st_dev != root_dev {
                outcomes.push(ScannedPathOutcome::Diagnostic {
                    relative_dir: rel_dir,
                    diagnostic: SessionDiscoveryDiagnostic {
                        quarantine_id: new_uuid_v4(),
                        code: DiscoveryDiagnosticCode::ManifestUnreadable,
                        observed_at: now_rfc3339_utc(),
                        message: "session entry is not a valid local directory".to_owned(),
                    },
                });
                continue;
            }
            let session_dir = match openat_retry(
                day_dir.as_raw_fd(),
                &child_c,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            ) {
                Ok(dir) => {
                    if fstat(dir.as_raw_fd()).is_ok_and(|st| st.st_dev == root_dev) {
                        dir
                    } else {
                        outcomes.push(ScannedPathOutcome::Diagnostic {
                            relative_dir: rel_dir,
                            diagnostic: SessionDiscoveryDiagnostic {
                                quarantine_id: new_uuid_v4(),
                                code: DiscoveryDiagnosticCode::ManifestUnreadable,
                                observed_at: now_rfc3339_utc(),
                                message: "session directory crosses filesystem boundary".to_owned(),
                            },
                        });
                        continue;
                    }
                }
                Err(_) => {
                    outcomes.push(ScannedPathOutcome::Diagnostic {
                        relative_dir: rel_dir,
                        diagnostic: SessionDiscoveryDiagnostic {
                            quarantine_id: new_uuid_v4(),
                            code: DiscoveryDiagnosticCode::ManifestUnreadable,
                            observed_at: now_rfc3339_utc(),
                            message: "unable to open session directory safely".to_owned(),
                        },
                    });
                    continue;
                }
            };

            // Fast reconcile path (`STO-13`, `R2-STO-06`, `R2-STO-10`):
            // Only probe `fstatat_nofollow` when a prior cached stat entry exists for `rel_dir`
            // (eliminating a wasted syscall on cold misses). On exFAT/FAT, require the entry to
            // be outside the 2-second racy-clean window before trusting it.
            if use_stat_cache
                && let Some(hint) = previous.and_then(|prev| prev.by_path.get(&rel_dir))
                && hint.has_verification
                && let Some(cached_entry) = hint.stat_entry
                && let Some(observed_sig) = fstatat_nofollow(session_dir.as_raw_fd(), &manifest_c)
                    .ok()
                    .filter(|st| {
                        (st.st_mode & libc::S_IFMT) == libc::S_IFREG
                            && st.st_dev == root_dev
                            && st.st_nlink == 1
                    })
                    .and_then(|st| ManifestStatSig::from_stat(&st, exfat))
                && cached_entry.matches_trustworthy(&observed_sig, current_unix_ns())
            {
                outcomes.push(ScannedPathOutcome::UnchangedCached {
                    relative_dir: rel_dir,
                    session_id: hint.session_id.clone(),
                    stat_entry: cached_entry,
                });
                continue;
            }

            // Cache miss or racy-clean re-read: derive `ManifestStatSig` strictly from the
            // post-open `fstat` inside `open_manifest_in_dir_with_stat` (`R2-STO-06`).
            match open_manifest_in_dir_with_stat(&session_dir, root_dev, exfat, None) {
                Ok((opened, manifest_st)) => {
                    let post_open_stat_entry = ManifestStatSig::from_stat(&manifest_st, exfat)
                        .map(|sig| ManifestStatCacheEntry::new(sig, current_unix_ns()));
                    match classify_and_parse_manifest(&rel_dir, &opened.parsed, &opened.sha256) {
                        Ok(mut indexed) => {
                            let prev_id_matches = previous
                                .and_then(|prev| prev.by_id.get(&indexed.session_id))
                                .is_some_and(|(prev_rel, prev_sha, ver_matches)| {
                                    prev_rel == &indexed.relative_dir
                                        && prev_sha == &indexed.manifest_sha256
                                        && *ver_matches
                                });
                            if !read_only && !prev_id_matches {
                                sweep_leftover_control_markers_best_effort(
                                    &session_dir,
                                    root_dev,
                                    &opened.parsed,
                                );
                            }
                            if !prev_id_matches {
                                indexed.verification = Some(verify_discovered_session_artifacts(
                                    &session_dir,
                                    root_dev,
                                    &opened.parsed,
                                    &opened.sha256,
                                ));
                            }
                            outcomes.push(ScannedPathOutcome::Parsed {
                                entry: Box::new(indexed),
                                stat_entry: post_open_stat_entry,
                                reuse_existing_verification: prev_id_matches,
                            });
                        }
                        Err((code, message)) => {
                            outcomes.push(ScannedPathOutcome::Diagnostic {
                                relative_dir: rel_dir,
                                diagnostic: SessionDiscoveryDiagnostic {
                                    quarantine_id: new_uuid_v4(),
                                    code,
                                    observed_at: now_rfc3339_utc(),
                                    message,
                                },
                            });
                        }
                    }
                }
                Err(_) => {
                    outcomes.push(ScannedPathOutcome::Diagnostic {
                        relative_dir: rel_dir,
                        diagnostic: SessionDiscoveryDiagnostic {
                            quarantine_id: new_uuid_v4(),
                            code: DiscoveryDiagnosticCode::ManifestUnreadable,
                            observed_at: now_rfc3339_utc(),
                            message: "session manifest is missing or unreadable".to_owned(),
                        },
                    });
                }
            }
        }
    }

    Ok(outcomes)
}

fn sweep_leftover_control_markers_best_effort(session_dir: &File, root_dev: u64, manifest: &Value) {
    if manifest.get("sealed").and_then(Value::as_bool) != Some(true) {
        return;
    }
    let declared_capture_clock =
        manifest
            .get("logs")
            .and_then(Value::as_array)
            .is_some_and(|logs| {
                logs.iter().any(|item| {
                    item.get("path")
                        .and_then(Value::as_str)
                        .is_some_and(|p| p.eq_ignore_ascii_case("audio/capture-clock.json"))
                })
            });
    let declared_logs = if declared_capture_clock {
        vec!["audio/capture-clock.json".to_owned()]
    } else {
        Vec::new()
    };
    sweep_control_markers_best_effort_in_pinned_dir(session_dir, root_dev, &declared_logs);
}

/// Perform a pinned-descriptor stat + size + regular-file integrity check over all declared
/// manifest artifacts to populate [`GatewayVerification`] during catalog discovery/rebuild.
pub(crate) fn verify_discovered_session_artifacts(
    session_dir: &fs::File,
    root_dev: u64,
    manifest: &Value,
    manifest_sha256: &str,
) -> GatewayVerification {
    let device_obj = manifest.get("device").and_then(Value::as_object);
    let version = device_obj
        .and_then(|d| d.get("software_version"))
        .and_then(Value::as_str)
        .filter(|s| (1..=64).contains(&s.chars().count()))
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .to_owned();
    let commit = device_obj
        .and_then(|d| d.get("commit"))
        .and_then(Value::as_str)
        .unwrap_or("0000000000000000000000000000000000000000");
    let build_sha256 = sha256_hex(format!("miro-ego:{version}:{commit}").as_bytes());
    let verified_at = now_rfc3339_utc();

    let descriptors = match extract_all_manifest_artifacts(manifest) {
        Ok(list) => list,
        Err(_) => {
            return GatewayVerification {
                actor: "gateway".to_owned(),
                validator: GatewayValidatorInfo {
                    name: "miro-ego".to_owned(),
                    version,
                    build_sha256,
                },
                manifest_sha256: manifest_sha256.to_owned(),
                verified_at,
                verdict: "unusable".to_owned(),
                diagnostics: vec![GatewayVerificationDiagnostic {
                    code: "manifest_invalid".to_owned(),
                    summary: "manifest artifact inventory failed structural validation".to_owned(),
                }],
            };
        }
    };

    let mut diagnostics = Vec::new();
    for desc in &descriptors {
        let file = match open_relative_regular_in_dir(session_dir, root_dev, &desc.path) {
            Ok(f) => f,
            Err(_) => {
                diagnostics.push(GatewayVerificationDiagnostic {
                    code: "artifact_invalid".to_owned(),
                    summary: format!(
                        "declared artifact for role '{}' is missing or unsafe on disk",
                        desc.role
                    ),
                });
                continue;
            }
        };
        let Ok(st) = fstat(file.as_raw_fd()) else {
            diagnostics.push(GatewayVerificationDiagnostic {
                code: "verification_failed".to_owned(),
                summary: format!("unable to stat declared artifact for role '{}'", desc.role),
            });
            continue;
        };
        #[allow(clippy::useless_conversion)]
        let nlink = u64::from(st.st_nlink);
        let size_ok = u64::try_from(st.st_size).is_ok_and(|sz| sz == desc.bytes);
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || st.st_dev != root_dev
            || nlink != 1
            || !size_ok
        {
            diagnostics.push(GatewayVerificationDiagnostic {
                code: "artifact_invalid".to_owned(),
                summary: format!(
                    "declared artifact for role '{}' failed size or regular-file identity check",
                    desc.role
                ),
            });
        }
    }

    let verdict = if diagnostics.is_empty() {
        "usable".to_owned()
    } else {
        "unusable".to_owned()
    };

    GatewayVerification {
        actor: "gateway".to_owned(),
        validator: GatewayValidatorInfo {
            name: "miro-ego".to_owned(),
            version,
            build_sha256,
        },
        manifest_sha256: manifest_sha256.to_owned(),
        verified_at,
        verdict,
        diagnostics,
    }
}

fn classify_and_parse_manifest(
    relative_dir: &str,
    parsed: &Value,
    manifest_sha256: &str,
) -> Result<IndexedSession, (DiscoveryDiagnosticCode, String)> {
    let Some(obj) = parsed.as_object() else {
        return Err((
            DiscoveryDiagnosticCode::ManifestInvalid,
            "manifest root is not a JSON object".to_owned(),
        ));
    };
    let Some(schema) = obj.get("schema").and_then(Value::as_str) else {
        return Err((
            DiscoveryDiagnosticCode::UnsupportedSchema,
            "manifest missing schema discriminator".to_owned(),
        ));
    };
    if schema != DEVICE_SESSION_SCHEMA && schema != DEVICE_SESSION_V2_SCHEMA {
        return Err((
            DiscoveryDiagnosticCode::UnsupportedSchema,
            format!("unsupported manifest schema '{schema}'"),
        ));
    }
    if obj.get("sealed").and_then(Value::as_bool) != Some(true) {
        return Err((
            DiscoveryDiagnosticCode::ManifestNotSealed,
            "manifest is not marked sealed=true".to_owned(),
        ));
    }

    parse_indexed_session_from_manifest(relative_dir, parsed, manifest_sha256)
        .map_err(|err| (DiscoveryDiagnosticCode::ManifestInvalid, err.to_string()))
}

/// Extract and validate an [`IndexedSession`] from a parsed `miro-ego.device-session.v1` or `.v2` JSON value.
pub fn parse_indexed_session_from_manifest(
    relative_dir: &str,
    parsed: &Value,
    manifest_sha256: &str,
) -> StorageResult<IndexedSession> {
    if !is_valid_sha256(manifest_sha256) {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "manifest_sha256 is invalid",
        ));
    }
    let obj = parsed
        .as_object()
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "manifest must be object"))?;

    let schema = obj
        .get("schema")
        .and_then(Value::as_str)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing manifest schema"))?;
    if schema != DEVICE_SESSION_SCHEMA && schema != DEVICE_SESSION_V2_SCHEMA {
        return Err(StorageError::integrity(
            "manifest_invalid",
            format!(
                "manifest schema must be {DEVICE_SESSION_SCHEMA} or {DEVICE_SESSION_V2_SCHEMA}"
            ),
        ));
    }

    if schema == DEVICE_SESSION_V2_SCHEMA {
        ensure_allowed_keys(
            obj,
            &[
                "schema",
                "manifest_id",
                "sealed",
                "sealed_at",
                "session_id",
                "volume_id",
                "capture_mode",
                "display_name",
                "device",
                "time",
                "take",
                "camera",
                "media",
                "video",
                "imu",
                "frames",
                "audio",
                "logs",
                "integrity",
                "capture_audit",
            ],
            "manifest",
        )?;
    } else {
        ensure_allowed_keys(
            obj,
            &[
                "schema",
                "manifest_id",
                "sealed",
                "sealed_at",
                "session_id",
                "volume_id",
                "capture_mode",
                "display_name",
                "device",
                "time",
                "take",
                "camera",
                "video",
                "imu",
                "frames",
                "audio",
                "logs",
                "integrity",
                "capture_audit",
            ],
            "manifest",
        )?;
    }
    if !obj
        .get("manifest_id")
        .and_then(Value::as_str)
        .is_some_and(is_valid_uuid_v7)
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "manifest_id must be a valid UUIDv7",
        ));
    }
    if obj.get("sealed").and_then(Value::as_bool) != Some(true) {
        return Err(StorageError::integrity(
            "manifest_not_sealed",
            "manifest is not sealed",
        ));
    }
    if obj
        .get("sealed_at")
        .and_then(Value::as_str)
        .is_none_or(|s| parse_rfc3339_utc_nanos(s).is_none())
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "sealed_at must be a valid RFC 3339 date-time",
        ));
    }

    let session_id = obj
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|s| is_valid_uuid_v7(s))
        .ok_or_else(|| {
            StorageError::integrity("manifest_invalid", "session_id must be a valid UUIDv7")
        })?
        .to_owned();

    if !obj
        .get("volume_id")
        .and_then(Value::as_str)
        .is_some_and(is_valid_uuid_v4)
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "volume_id must be a valid UUIDv4",
        ));
    }

    if !matches!(
        obj.get("capture_mode").and_then(Value::as_str),
        Some("production" | "calibration")
    ) {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "capture_mode must be 'production' or 'calibration'",
        ));
    }

    let display_name = obj
        .get("display_name")
        .and_then(Value::as_str)
        .filter(|s| {
            let count = s.chars().count();
            (1..=160).contains(&count)
        })
        .ok_or_else(|| {
            StorageError::integrity("manifest_invalid", "display_name must be 1..=160 chars")
        })?
        .to_owned();

    let take = obj
        .get("take")
        .and_then(Value::as_object)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing take object"))?;
    ensure_allowed_keys(take, &["take_id", "sequence", "continuation_of"], "take")?;
    let take_id = take
        .get("take_id")
        .and_then(Value::as_str)
        .filter(|s| is_valid_uuid_v7(s))
        .ok_or_else(|| {
            StorageError::integrity("manifest_invalid", "take.take_id must be a valid UUIDv7")
        })?
        .to_owned();
    let take_sequence = take
        .get("sequence")
        .and_then(Value::as_u64)
        .filter(|&seq| seq >= 1)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "take.sequence must be >= 1"))?;
    let continuation_of = match take.get("continuation_of") {
        Some(Value::Null) => {
            if take_sequence != 1 {
                return Err(StorageError::integrity(
                    "manifest_invalid",
                    "take.continuation_of is required when take.sequence >= 2",
                ));
            }
            None
        }
        Some(Value::String(prev)) if is_valid_uuid_v7(prev) => {
            if take_sequence < 2 {
                return Err(StorageError::integrity(
                    "manifest_invalid",
                    "take.sequence must be >= 2 when continuation_of is present",
                ));
            }
            Some(prev.clone())
        }
        _ => {
            return Err(StorageError::integrity(
                "manifest_invalid",
                "take.continuation_of must be present as null or UUIDv7",
            ));
        }
    };

    let device_obj = obj
        .get("device")
        .and_then(Value::as_object)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing device object"))?;
    ensure_allowed_keys(
        device_obj,
        &[
            "device_id",
            "device_label",
            "hardware_fingerprint",
            "platform",
            "software_version",
            "commit",
        ],
        "device",
    )?;
    let device_id = device_obj
        .get("device_id")
        .and_then(Value::as_str)
        .filter(|s| is_valid_uuid_v4(s))
        .ok_or_else(|| {
            StorageError::integrity("manifest_invalid", "device.device_id must be UUIDv4")
        })?
        .to_owned();
    let device_label = device_obj
        .get("device_label")
        .and_then(Value::as_str)
        .filter(|s| miro_ego_core::config::is_valid_device_label(s))
        .ok_or_else(|| {
            StorageError::integrity("manifest_invalid", "device.device_label is invalid")
        })?
        .to_owned();
    if !device_obj
        .get("hardware_fingerprint")
        .and_then(Value::as_str)
        .and_then(|s| s.strip_prefix("sha256:"))
        .is_some_and(is_valid_sha256)
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "device.hardware_fingerprint must match sha256:<64-lower-hex>",
        ));
    }
    if !device_obj
        .get("platform")
        .and_then(Value::as_str)
        .is_some_and(|s| (1..=128).contains(&s.chars().count()))
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "device.platform must be 1..=128 chars",
        ));
    }
    if !device_obj
        .get("software_version")
        .and_then(Value::as_str)
        .is_some_and(|s| (1..=64).contains(&s.chars().count()))
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "device.software_version must be 1..=64 chars",
        ));
    }
    if !device_obj
        .get("commit")
        .and_then(Value::as_str)
        .is_some_and(|s| {
            (40..=64).contains(&s.len())
                && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "device.commit must be 40..=64 lowercase hex characters",
        ));
    }

    let time_obj = obj
        .get("time")
        .and_then(Value::as_object)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing time object"))?;
    ensure_allowed_keys(
        time_obj,
        &[
            "started_at",
            "ended_at",
            "timezone",
            "duration_seconds",
            "duration_clock",
        ],
        "time",
    )?;
    let started_at = time_obj
        .get("started_at")
        .and_then(Value::as_str)
        .filter(|s| parse_rfc3339_utc_nanos(s).is_some())
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "invalid time.started_at"))?
        .to_owned();
    let ended_at = time_obj
        .get("ended_at")
        .and_then(Value::as_str)
        .filter(|s| parse_rfc3339_utc_nanos(s).is_some())
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "invalid time.ended_at"))?
        .to_owned();
    if !time_obj
        .get("timezone")
        .and_then(Value::as_str)
        .is_some_and(is_valid_iana_timezone)
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "invalid time.timezone",
        ));
    }
    let duration_seconds = time_obj
        .get("duration_seconds")
        .and_then(Value::as_f64)
        .filter(|d| d.is_finite() && *d >= 0.0)
        .ok_or_else(|| {
            StorageError::integrity("manifest_invalid", "time.duration_seconds invalid")
        })?;
    if let Some(clock_val) = time_obj.get("duration_clock") {
        let valid_clock = matches!(
            (schema == DEVICE_SESSION_V2_SCHEMA, clock_val.as_str()),
            (_, Some("host_monotonic")) | (true, Some("audio_hardware_samples"))
        );
        if !valid_clock {
            return Err(StorageError::integrity(
                "manifest_invalid",
                "time.duration_clock is invalid for manifest schema",
            ));
        }
    }

    validate_manifest_camera_and_media(obj, schema)?;

    let total_bytes = unique_downloadable_artifact_bytes(parsed)?;

    let recovered_prefix = if let Some(ca_val) = obj.get("capture_audit") {
        let ca_obj = ca_val.as_object().ok_or_else(|| {
            StorageError::integrity("manifest_invalid", "capture_audit must be an object")
        })?;
        if ca_obj.get("schema").and_then(Value::as_str) != Some("miro-ego.capture-audit.v1") {
            return Err(StorageError::integrity(
                "manifest_invalid",
                "capture_audit.schema must be 'miro-ego.capture-audit.v1'",
            ));
        }
        ca_obj
            .get("recovery")
            .and_then(Value::as_object)
            .and_then(|rec| rec.get("recovered_prefix"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    } else {
        false
    };

    Ok(IndexedSession {
        session_id,
        take_id,
        take_sequence,
        continuation_of,
        display_name,
        device: SessionDeviceIdentity {
            device_id,
            device_label,
        },
        relative_dir: relative_dir.to_owned(),
        started_at,
        ended_at,
        duration_seconds,
        total_bytes,
        manifest_sha256: manifest_sha256.to_owned(),
        state: SessionState::Sealed,
        recovered_prefix,
        verification: None,
    })
}

fn ensure_allowed_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    context: &str,
) -> StorageResult<()> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(StorageError::integrity(
                "manifest_invalid",
                format!("unexpected property '{key}' in {context}"),
            ));
        }
    }
    Ok(())
}

fn is_valid_iana_timezone(tz: &str) -> bool {
    let mut parts = tz.split('/');
    let Some(first) = parts.next() else {
        return false;
    };
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_') {
        return false;
    }
    let mut sub_count = 0_usize;
    for seg in parts {
        sub_count += 1;
        if seg.is_empty()
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'.' | b'-'))
        {
            return false;
        }
    }
    sub_count >= 1
}

fn is_valid_artifact_role(role: &str) -> bool {
    if role.is_empty() || role.len() > 96 {
        return false;
    }
    let bytes = role.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    let mut saw_sep = false;
    let mut prev_sep = false;
    for &b in &bytes[1..] {
        if matches!(b, b'.' | b'_' | b'-') {
            if prev_sep {
                return false;
            }
            saw_sep = true;
            prev_sep = true;
        } else if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_sep = false;
        } else {
            return false;
        }
    }
    saw_sep && !prev_sep
}

fn validate_closed_artifact(raw: &Value, expected_role: Option<&str>) -> StorageResult<()> {
    let obj = raw
        .as_object()
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "artifact must be object"))?;
    ensure_allowed_keys(
        obj,
        &[
            "artifact_id",
            "role",
            "path",
            "media_type",
            "bytes",
            "sha256",
            "storage_encoding",
        ],
        "artifact",
    )?;
    let role = obj
        .get("role")
        .and_then(Value::as_str)
        .filter(|r| is_valid_artifact_role(r))
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "invalid artifact.role"))?;
    if let Some(exp) = expected_role {
        if role != exp {
            return Err(StorageError::integrity(
                "manifest_invalid",
                format!("artifact.role '{role}' must be '{exp}'"),
            ));
        }
    }
    let media_type = obj
        .get("media_type")
        .and_then(Value::as_str)
        .filter(|m| is_allowed_artifact_media_type(m))
        .ok_or_else(|| {
            StorageError::integrity(
                "manifest_invalid",
                "invalid or disallowed artifact.media_type",
            )
        })?;
    let path = obj
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing artifact.path"))?;
    crate::artifact_io::validate_artifact_relative_path(path)?;
    validate_artifact_storage_encoding(obj, media_type, path)
        .map_err(|err| StorageError::integrity("manifest_invalid", err.message))?;
    Ok(())
}

fn validate_manifest_camera_and_media(obj: &Map<String, Value>, schema: &str) -> StorageResult<()> {
    // Camera section
    let cam = obj
        .get("camera")
        .and_then(Value::as_object)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing camera object"))?;
    ensure_allowed_keys(
        cam,
        &[
            "width",
            "height",
            "eye_width",
            "sensor_fps",
            "frame_decimation",
            "nominal_fps",
            "effective_fps",
            "coordinate_frame",
        ],
        "camera",
    )?;
    for int_key in ["width", "height", "eye_width", "frame_decimation"] {
        if cam.get(int_key).and_then(Value::as_u64).unwrap_or(0) < 1 {
            return Err(StorageError::integrity(
                "manifest_invalid",
                format!("camera.{int_key} must be an integer >= 1"),
            ));
        }
    }
    if !cam
        .get("sensor_fps")
        .and_then(Value::as_f64)
        .is_some_and(|v| v.is_finite() && v > 0.0)
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "camera.sensor_fps must be > 0",
        ));
    }
    if let Some(nom) = cam.get("nominal_fps") {
        if !nom.as_f64().is_some_and(|v| v.is_finite() && v > 0.0) {
            return Err(StorageError::integrity(
                "manifest_invalid",
                "camera.nominal_fps must be > 0",
            ));
        }
    }
    if !cam
        .get("effective_fps")
        .and_then(Value::as_f64)
        .is_some_and(|v| v.is_finite() && v >= 0.0)
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "camera.effective_fps must be >= 0",
        ));
    }
    if cam.get("coordinate_frame").and_then(Value::as_str) != Some("opencv_optical") {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "camera.coordinate_frame must be 'opencv_optical'",
        ));
    }

    if schema == DEVICE_SESSION_V2_SCHEMA {
        validate_v2_media_imu_frames_audio(obj)?;
    } else {
        validate_v1_video_imu_frames_audio(obj)?;
    }

    // Logs section
    let logs = obj
        .get("logs")
        .and_then(Value::as_array)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing logs array"))?;
    for log_item in logs {
        validate_closed_artifact(log_item, None)?;
        let role = log_item
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !role.starts_with("log.") && !role.starts_with("log_") && !role.starts_with("log-") {
            return Err(StorageError::integrity(
                "manifest_invalid",
                "logs[].role must match log[._-]*",
            ));
        }
    }

    // Integrity section
    let integ = obj
        .get("integrity")
        .and_then(Value::as_object)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing integrity object"))?;
    ensure_allowed_keys(
        integ,
        &[
            "verified_at",
            "dropped_frames",
            "drop_events",
            "quality_policy",
            "media_write_throughput_bytes_per_second",
            "fatal_errors",
        ],
        "integrity",
    )?;
    if integ
        .get("verified_at")
        .and_then(Value::as_str)
        .is_none_or(|s| parse_rfc3339_utc_nanos(s).is_none())
        || integ
            .get("dropped_frames")
            .and_then(Value::as_u64)
            .is_none()
        || !integ
            .get("fatal_errors")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "integrity fields invalid or fatal_errors non-empty",
        ));
    }
    let drop_events = integ
        .get("drop_events")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            StorageError::integrity("manifest_invalid", "missing integrity.drop_events")
        })?;
    for de in drop_events {
        let de_obj = de.as_object().ok_or_else(|| {
            StorageError::integrity("manifest_invalid", "drop_event must be object")
        })?;
        ensure_allowed_keys(
            de_obj,
            &[
                "start_frame",
                "end_frame",
                "at_time_seconds",
                "reason",
                "dropped",
            ],
            "integrity.drop_events[]",
        )?;
        if de_obj.get("start_frame").and_then(Value::as_u64).is_none()
            || de_obj.get("end_frame").and_then(Value::as_u64).unwrap_or(0) < 1
            || !de_obj
                .get("at_time_seconds")
                .and_then(Value::as_f64)
                .is_some_and(|v| v.is_finite() && v >= 0.0)
            || de_obj.get("reason").and_then(Value::as_str) != Some("write_backpressure")
            || de_obj.get("dropped").and_then(Value::as_u64).unwrap_or(0) < 1
        {
            return Err(StorageError::integrity(
                "manifest_invalid",
                "invalid integrity.drop_events entry",
            ));
        }
    }
    if let Some(tput) = integ.get("media_write_throughput_bytes_per_second") {
        if tput.as_u64().is_none() {
            return Err(StorageError::integrity(
                "manifest_invalid",
                "media_write_throughput_bytes_per_second must be integer >= 0",
            ));
        }
    }
    if let Some(qp) = integ.get("quality_policy") {
        let qp_obj = qp.as_object().ok_or_else(|| {
            StorageError::integrity("manifest_invalid", "quality_policy must be object")
        })?;
        ensure_allowed_keys(
            qp_obj,
            &[
                "policy_id",
                "max_contiguous_dropped_frames",
                "max_total_dropped_frames",
                "max_drop_fraction",
                "window_seconds",
                "max_dropped_frames_per_window",
            ],
            "integrity.quality_policy",
        )?;
        if qp_obj.get("policy_id").and_then(Value::as_str) != Some("rdk-x5-lossless-v1")
            || qp_obj
                .get("max_contiguous_dropped_frames")
                .and_then(Value::as_u64)
                != Some(0)
            || qp_obj
                .get("max_total_dropped_frames")
                .and_then(Value::as_u64)
                != Some(0)
            || qp_obj.get("max_drop_fraction").and_then(Value::as_f64) != Some(0.0)
            || !qp_obj
                .get("window_seconds")
                .and_then(Value::as_f64)
                .is_some_and(|v| v.is_finite() && v > 0.0)
            || qp_obj
                .get("max_dropped_frames_per_window")
                .and_then(Value::as_u64)
                != Some(0)
        {
            return Err(StorageError::integrity(
                "manifest_invalid",
                "integrity.quality_policy violates rdk-x5-lossless-v1 constraints",
            ));
        }
    }

    Ok(())
}

fn validate_video_encoding_object(
    video: &Map<String, Value>,
    video_codec: &str,
) -> StorageResult<()> {
    let enc = video
        .get("encoding")
        .and_then(Value::as_object)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing video.encoding"))?;
    ensure_allowed_keys(
        enc,
        &[
            "schema",
            "codec",
            "rate_control",
            "profile",
            "pixel_format",
            "bit_depth",
            "b_frames",
            "bitrate_kbps",
            "min_qp",
            "max_qp",
            "intra_qp",
            "initial_qp",
            "gop_frames",
            "vbv_ms",
        ],
        "video.encoding",
    )?;
    let expected_profile = if video_codec == "h264" {
        "high"
    } else {
        "main"
    };
    if enc.get("schema").and_then(Value::as_str) != Some("miro-ego.recording-encoding.v1")
        || enc.get("codec").and_then(Value::as_str) != Some(video_codec)
        || enc.get("profile").and_then(Value::as_str) != Some(expected_profile)
        || enc.get("pixel_format").and_then(Value::as_str) != Some("yuv420p")
        || enc.get("bit_depth").and_then(Value::as_u64) != Some(8)
        || enc.get("b_frames").and_then(Value::as_u64) != Some(0)
        || enc
            .get("intra_qp")
            .and_then(Value::as_u64)
            .is_none_or(|v| v > 51)
        || !enc
            .get("gop_frames")
            .and_then(Value::as_u64)
            .is_some_and(|v| (1..=300).contains(&v))
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "video.encoding fields violate schema constraints",
        ));
    }
    match enc.get("rate_control").and_then(Value::as_str) {
        Some("cbr" | "avbr") => {
            if !enc
                .get("bitrate_kbps")
                .and_then(Value::as_u64)
                .is_some_and(|v| (1..=100_000).contains(&v))
                || enc
                    .get("min_qp")
                    .and_then(Value::as_u64)
                    .is_none_or(|v| v > 51)
                || enc
                    .get("max_qp")
                    .and_then(Value::as_u64)
                    .is_none_or(|v| v > 51)
                || enc
                    .get("initial_qp")
                    .and_then(Value::as_u64)
                    .is_none_or(|v| v > 51)
                || !enc
                    .get("vbv_ms")
                    .and_then(Value::as_u64)
                    .is_some_and(|v| (1..=3000).contains(&v))
            {
                return Err(StorageError::integrity(
                    "manifest_invalid",
                    "cbr/avbr video.encoding parameters invalid",
                ));
            }
        }
        Some("vbr") => {
            if !matches!(enc.get("bitrate_kbps"), Some(Value::Null))
                || !matches!(enc.get("min_qp"), Some(Value::Null))
                || !matches!(enc.get("max_qp"), Some(Value::Null))
                || !matches!(enc.get("vbv_ms"), Some(Value::Null))
                || !matches!(enc.get("initial_qp"), Some(Value::Null))
            {
                return Err(StorageError::integrity(
                    "manifest_invalid",
                    "vbr video.encoding requires null rate-control bounds",
                ));
            }
        }
        Some("fixqp") => {
            if !matches!(enc.get("bitrate_kbps"), Some(Value::Null))
                || !matches!(enc.get("min_qp"), Some(Value::Null))
                || !matches!(enc.get("max_qp"), Some(Value::Null))
                || !matches!(enc.get("vbv_ms"), Some(Value::Null))
                || enc
                    .get("initial_qp")
                    .and_then(Value::as_u64)
                    .is_none_or(|v| v > 51)
            {
                return Err(StorageError::integrity(
                    "manifest_invalid",
                    "fixqp video.encoding parameters invalid",
                ));
            }
        }
        _ => {
            return Err(StorageError::integrity(
                "manifest_invalid",
                "invalid video.encoding.rate_control",
            ));
        }
    }
    Ok(())
}

fn validate_not_recorded_audio_fields(audio: &Map<String, Value>) -> StorageResult<()> {
    ensure_allowed_keys(
        audio,
        &["state", "requested_mode", "resolved_mode", "reason"],
        "audio",
    )?;
    if !matches!(
        audio.get("requested_mode").and_then(Value::as_str),
        Some("device_default" | "disabled" | "enabled")
    ) || audio.get("resolved_mode").and_then(Value::as_str) != Some("disabled")
        || !matches!(
            audio.get("reason").and_then(Value::as_str),
            Some(
                "user_disabled"
                    | "device_default_disabled"
                    | "recording_interrupted"
                    | "audio_open_failed"
            )
        )
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "not_recorded audio fields invalid",
        ));
    }
    Ok(())
}

fn validate_v2_media_imu_frames_audio(obj: &Map<String, Value>) -> StorageResult<()> {
    let media = obj
        .get("media")
        .and_then(Value::as_object)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing media object"))?;
    ensure_allowed_keys(
        media,
        &[
            "container",
            "layout",
            "timescale",
            "duration_ticks",
            "fragment_count",
            "artifact",
        ],
        "media",
    )?;
    if media.get("container").and_then(Value::as_str) != Some("fmp4")
        || media.get("layout").and_then(Value::as_str) != Some("synced-fmp4")
        || media.get("timescale").and_then(Value::as_u64).unwrap_or(0) < 1
        || media
            .get("duration_ticks")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            < 1
        || media
            .get("fragment_count")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            < 1
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "media fields violate schema v2 constraints",
        ));
    }
    let media_art = media
        .get("artifact")
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing media.artifact"))?;
    validate_closed_artifact(media_art, Some("media.session"))?;
    if media_art.get("media_type").and_then(Value::as_str) != Some("video/mp4") {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "media.artifact.media_type must be video/mp4",
        ));
    }

    let video = obj
        .get("video")
        .and_then(Value::as_object)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing video object"))?;
    ensure_allowed_keys(
        video,
        &[
            "layout",
            "codec",
            "container",
            "frame_count",
            "tracks",
            "encoding",
        ],
        "video",
    )?;
    let video_layout = video
        .get("layout")
        .and_then(Value::as_str)
        .filter(|&l| l == "side-by-side" || l == "split-eyes");
    if video_layout.is_none()
        || video.get("container").and_then(Value::as_str) != Some("fmp4")
        || video
            .get("frame_count")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            < 1
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "v2 video must use side-by-side or split-eyes fmp4 layout with frame_count >= 1",
        ));
    }
    let is_single_sbs = video_layout == Some("side-by-side");
    let video_codec = video
        .get("codec")
        .and_then(Value::as_str)
        .filter(|&c| c == "h264" || c == "hevc")
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "invalid video.codec"))?;
    let tracks = video
        .get("tracks")
        .and_then(Value::as_object)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing video.tracks"))?;
    if is_single_sbs {
        ensure_allowed_keys(tracks, &["stereo_track_id"], "video.tracks")?;
        if tracks.get("stereo_track_id").and_then(Value::as_u64) != Some(1) {
            return Err(StorageError::integrity(
                "manifest_invalid",
                "side-by-side video.tracks must declare stereo_track_id=1",
            ));
        }
    } else {
        ensure_allowed_keys(tracks, &["left_track_id", "right_track_id"], "video.tracks")?;
        if tracks.get("left_track_id").and_then(Value::as_u64) != Some(1)
            || tracks.get("right_track_id").and_then(Value::as_u64) != Some(2)
        {
            return Err(StorageError::integrity(
                "manifest_invalid",
                "video.tracks must declare left_track_id=1 and right_track_id=2",
            ));
        }
    }
    validate_video_encoding_object(video, video_codec)?;

    let expected_no_audio_meta_tid = if is_single_sbs { 2_u64 } else { 3_u64 };
    let expected_audio_tid = if is_single_sbs { 2_u64 } else { 3_u64 };
    let expected_with_audio_meta_tid = if is_single_sbs { 3_u64 } else { 4_u64 };

    let imu = obj
        .get("imu")
        .and_then(Value::as_object)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing imu object"))?;
    ensure_allowed_keys(
        imu,
        &[
            "embedded_in",
            "track_id",
            "mime_type",
            "sample_count",
            "units",
            "coordinate_frame",
            "artifact",
        ],
        "imu",
    )?;
    let imu_track_id = imu.get("track_id").and_then(Value::as_u64).unwrap_or(0);
    if imu.get("embedded_in").and_then(Value::as_str) != Some("media.session")
        || (imu_track_id != expected_no_audio_meta_tid
            && imu_track_id != expected_with_audio_meta_tid)
        || imu.get("mime_type").and_then(Value::as_str) != Some("application/x-miro-ego-sync+json")
        || imu.get("sample_count").and_then(Value::as_u64).is_none()
        || imu.get("units").and_then(Value::as_str) != Some("raw_int16")
        || imu.get("coordinate_frame").and_then(Value::as_str) != Some("raw_device_axes")
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "v2 imu metadata invalid",
        ));
    }
    if let Some(imu_art) = imu.get("artifact") {
        validate_closed_artifact(imu_art, Some("imu.samples"))?;
        if imu_art.get("media_type").and_then(Value::as_str) != Some("application/json") {
            return Err(StorageError::integrity(
                "manifest_invalid",
                "imu.artifact.media_type must be application/json",
            ));
        }
    }

    let frames = obj
        .get("frames")
        .and_then(Value::as_object)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing frames object"))?;
    ensure_allowed_keys(
        frames,
        &["embedded_in", "track_id", "mime_type", "count"],
        "frames",
    )?;
    let frames_track_id = frames.get("track_id").and_then(Value::as_u64).unwrap_or(0);
    if frames.get("embedded_in").and_then(Value::as_str) != Some("media.session")
        || (frames_track_id != expected_no_audio_meta_tid
            && frames_track_id != expected_with_audio_meta_tid)
        || frames_track_id != imu_track_id
        || frames.get("mime_type").and_then(Value::as_str)
            != Some("application/x-miro-ego-sync+json")
        || frames.get("count").and_then(Value::as_u64).unwrap_or(0) < 1
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "v2 frames metadata invalid",
        ));
    }

    let audio = obj
        .get("audio")
        .and_then(Value::as_object)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing audio object"))?;
    match audio.get("state").and_then(Value::as_str) {
        Some("not_recorded") => {
            validate_not_recorded_audio_fields(audio)?;
            if frames_track_id != expected_no_audio_meta_tid {
                return Err(StorageError::integrity(
                    "manifest_invalid",
                    format!(
                        "v2 not_recorded audio requires metadata track_id={expected_no_audio_meta_tid}"
                    ),
                ));
            }
        }
        Some("recorded") => {
            ensure_allowed_keys(
                audio,
                &[
                    "state",
                    "requested_mode",
                    "resolved_mode",
                    "codec",
                    "container",
                    "track_id",
                    "sample_format",
                    "sample_rate",
                    "channels",
                    "sample_count",
                    "sync",
                    "capture_clock",
                ],
                "audio",
            )?;
            if !matches!(
                audio.get("requested_mode").and_then(Value::as_str),
                Some("device_default" | "enabled")
            ) || audio.get("resolved_mode").and_then(Value::as_str) != Some("enabled")
                || audio.get("codec").and_then(Value::as_str) != Some("flac")
                || audio.get("container").and_then(Value::as_str) != Some("fmp4")
                || audio.get("track_id").and_then(Value::as_u64) != Some(expected_audio_tid)
                || frames_track_id != expected_with_audio_meta_tid
                || audio.get("sample_format").and_then(Value::as_str) != Some("S16_LE")
                || !audio
                    .get("sample_rate")
                    .and_then(Value::as_u64)
                    .is_some_and(|v| (8_000..=384_000).contains(&v))
                || !audio
                    .get("channels")
                    .and_then(Value::as_u64)
                    .is_some_and(|v| (1..=8).contains(&v))
                || audio
                    .get("sample_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    < 1
            {
                return Err(StorageError::integrity(
                    "manifest_invalid",
                    "v2 recorded audio metadata invalid",
                ));
            }
            let sync = audio
                .get("sync")
                .and_then(Value::as_object)
                .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing audio.sync"))?;
            ensure_allowed_keys(
                sync,
                &["time_base", "timescale", "boundary_gap_samples"],
                "audio.sync",
            )?;
            if sync.get("time_base").and_then(Value::as_str) != Some("audio_hardware_samples")
                || sync.get("timescale").and_then(Value::as_u64).unwrap_or(0) < 1
                || sync.get("boundary_gap_samples").and_then(Value::as_u64) != Some(0)
            {
                return Err(StorageError::integrity(
                    "manifest_invalid",
                    "v2 audio.sync invalid",
                ));
            }
            if let Some(cc) = audio.get("capture_clock") {
                if cc
                    .as_object()
                    .and_then(|o| o.get("schema"))
                    .and_then(Value::as_str)
                    != Some("miro-ego.audio-clock.v1")
                {
                    return Err(StorageError::integrity(
                        "manifest_invalid",
                        "invalid audio.capture_clock",
                    ));
                }
            }
        }
        _ => {
            return Err(StorageError::integrity(
                "manifest_invalid",
                "audio.state must be 'recorded' or 'not_recorded'",
            ));
        }
    }
    Ok(())
}

fn validate_v1_video_imu_frames_audio(obj: &Map<String, Value>) -> StorageResult<()> {
    // Video section
    let video = obj
        .get("video")
        .and_then(Value::as_object)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing video object"))?;
    ensure_allowed_keys(
        video,
        &["layout", "codec", "container", "segments", "encoding"],
        "video",
    )?;
    if video.get("layout").and_then(Value::as_str) != Some("split-eyes")
        || video.get("container").and_then(Value::as_str) != Some("mp4")
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "video must use split-eyes mp4 layout",
        ));
    }
    let video_codec = video
        .get("codec")
        .and_then(Value::as_str)
        .filter(|&c| c == "h264" || c == "hevc")
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "invalid video.codec"))?;

    let v_segments = video
        .get("segments")
        .and_then(Value::as_array)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            StorageError::integrity(
                "manifest_invalid",
                "video.segments must be a non-empty array",
            )
        })?;
    for seg in v_segments {
        let s_obj = seg.as_object().ok_or_else(|| {
            StorageError::integrity("manifest_invalid", "video segment must be object")
        })?;
        ensure_allowed_keys(
            s_obj,
            &[
                "index",
                "start_frame",
                "end_frame",
                "start_time_seconds",
                "end_time_seconds",
                "artifacts",
            ],
            "video.segments[]",
        )?;
        if s_obj.get("index").and_then(Value::as_u64).is_none()
            || s_obj.get("start_frame").and_then(Value::as_u64).is_none()
            || s_obj.get("end_frame").and_then(Value::as_u64).unwrap_or(0) < 1
            || !s_obj
                .get("start_time_seconds")
                .and_then(Value::as_f64)
                .is_some_and(|v| v.is_finite() && v >= 0.0)
            || !s_obj
                .get("end_time_seconds")
                .and_then(Value::as_f64)
                .is_some_and(|v| v.is_finite() && v > 0.0)
        {
            return Err(StorageError::integrity(
                "manifest_invalid",
                "video segment frame/time bounds invalid",
            ));
        }
        let arts = s_obj
            .get("artifacts")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                StorageError::integrity("manifest_invalid", "missing video segment artifacts")
            })?;
        ensure_allowed_keys(arts, &["left", "right"], "video.segments[].artifacts")?;
        let left = arts.get("left").ok_or_else(|| {
            StorageError::integrity("manifest_invalid", "missing video.left artifact")
        })?;
        let right = arts.get("right").ok_or_else(|| {
            StorageError::integrity("manifest_invalid", "missing video.right artifact")
        })?;
        validate_closed_artifact(left, Some("video.left"))?;
        validate_closed_artifact(right, Some("video.right"))?;
        if left.get("media_type").and_then(Value::as_str) != Some("video/mp4")
            || right.get("media_type").and_then(Value::as_str) != Some("video/mp4")
        {
            return Err(StorageError::integrity(
                "manifest_invalid",
                "video segment media_type must be video/mp4",
            ));
        }
    }

    validate_video_encoding_object(video, video_codec)?;

    // IMU & Frames sections
    let imu = obj
        .get("imu")
        .and_then(Value::as_object)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing imu object"))?;
    ensure_allowed_keys(
        imu,
        &["artifact", "sample_count", "units", "coordinate_frame"],
        "imu",
    )?;
    if imu.get("sample_count").and_then(Value::as_u64).is_none()
        || imu.get("units").and_then(Value::as_str) != Some("raw_int16")
        || imu.get("coordinate_frame").and_then(Value::as_str) != Some("raw_device_axes")
    {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "imu metadata invalid",
        ));
    }
    let imu_art = imu
        .get("artifact")
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing imu.artifact"))?;
    validate_closed_artifact(imu_art, Some("imu.samples"))?;
    if !matches!(
        imu_art.get("media_type").and_then(Value::as_str),
        Some("application/x-ndjson" | "application/zstd")
    ) {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "invalid imu.artifact.media_type",
        ));
    }

    let frames = obj
        .get("frames")
        .and_then(Value::as_object)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing frames object"))?;
    ensure_allowed_keys(frames, &["artifact", "count"], "frames")?;
    if frames.get("count").and_then(Value::as_u64).is_none() {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "frames.count must be integer >= 0",
        ));
    }
    let frames_art = frames
        .get("artifact")
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing frames.artifact"))?;
    validate_closed_artifact(frames_art, Some("frames.index"))?;
    if !matches!(
        frames_art.get("media_type").and_then(Value::as_str),
        Some("application/x-ndjson" | "application/zstd")
    ) {
        return Err(StorageError::integrity(
            "manifest_invalid",
            "invalid frames.artifact.media_type",
        ));
    }

    // Audio section
    let audio = obj
        .get("audio")
        .and_then(Value::as_object)
        .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing audio object"))?;
    match audio.get("state").and_then(Value::as_str) {
        Some("not_recorded") => validate_not_recorded_audio_fields(audio)?,
        Some("recorded") => {
            ensure_allowed_keys(
                audio,
                &[
                    "state",
                    "requested_mode",
                    "resolved_mode",
                    "codec",
                    "container",
                    "sample_format",
                    "sample_rate",
                    "channels",
                    "sample_count",
                    "sync",
                    "segments",
                    "capture_clock",
                ],
                "audio",
            )?;
            if !matches!(
                audio.get("requested_mode").and_then(Value::as_str),
                Some("device_default" | "enabled")
            ) || audio.get("resolved_mode").and_then(Value::as_str) != Some("enabled")
                || audio.get("codec").and_then(Value::as_str) != Some("pcm_s16le")
                || audio.get("container").and_then(Value::as_str) != Some("wav")
                || audio.get("sample_format").and_then(Value::as_str) != Some("S16_LE")
                || !audio
                    .get("sample_rate")
                    .and_then(Value::as_u64)
                    .is_some_and(|v| (8_000..=384_000).contains(&v))
                || !audio
                    .get("channels")
                    .and_then(Value::as_u64)
                    .is_some_and(|v| (1..=8).contains(&v))
                || audio
                    .get("sample_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    < 1
            {
                return Err(StorageError::integrity(
                    "manifest_invalid",
                    "recorded audio metadata invalid",
                ));
            }
            let sync = audio
                .get("sync")
                .and_then(Value::as_object)
                .ok_or_else(|| StorageError::integrity("manifest_invalid", "missing audio.sync"))?;
            ensure_allowed_keys(
                sync,
                &[
                    "time_base",
                    "start_time_seconds",
                    "end_time_seconds",
                    "video_time_reference",
                ],
                "audio.sync",
            )?;
            if sync.get("time_base").and_then(Value::as_str) != Some("host_monotonic")
                || sync.get("video_time_reference").and_then(Value::as_str)
                    != Some("session_time_seconds")
                || !sync
                    .get("start_time_seconds")
                    .and_then(Value::as_f64)
                    .is_some_and(|v| v.is_finite() && v >= 0.0)
                || !sync
                    .get("end_time_seconds")
                    .and_then(Value::as_f64)
                    .is_some_and(|v| v.is_finite() && v > 0.0)
            {
                return Err(StorageError::integrity(
                    "manifest_invalid",
                    "audio.sync invalid",
                ));
            }
            if let Some(cc) = audio.get("capture_clock") {
                if cc
                    .as_object()
                    .and_then(|o| o.get("schema"))
                    .and_then(Value::as_str)
                    != Some("miro-ego.audio-clock.v1")
                {
                    return Err(StorageError::integrity(
                        "manifest_invalid",
                        "invalid audio.capture_clock",
                    ));
                }
            }
            let a_segs = audio
                .get("segments")
                .and_then(Value::as_array)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    StorageError::integrity("manifest_invalid", "audio.segments must be non-empty")
                })?;
            for aseg in a_segs {
                let as_obj = aseg.as_object().ok_or_else(|| {
                    StorageError::integrity("manifest_invalid", "audio segment must be object")
                })?;
                ensure_allowed_keys(
                    as_obj,
                    &[
                        "index",
                        "start_sample",
                        "end_sample",
                        "start_time_seconds",
                        "end_time_seconds",
                        "pcm_payload_bytes",
                        "wav_header_bytes",
                        "artifact",
                    ],
                    "audio.segments[]",
                )?;
                if as_obj.get("index").and_then(Value::as_u64).is_none()
                    || as_obj.get("start_sample").and_then(Value::as_u64).is_none()
                    || as_obj
                        .get("end_sample")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        < 1
                    || as_obj
                        .get("pcm_payload_bytes")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        < 1
                    || !as_obj
                        .get("wav_header_bytes")
                        .and_then(Value::as_u64)
                        .is_some_and(|v| (44..=65536).contains(&v))
                    || !as_obj
                        .get("start_time_seconds")
                        .and_then(Value::as_f64)
                        .is_some_and(|v| v.is_finite() && v >= 0.0)
                    || !as_obj
                        .get("end_time_seconds")
                        .and_then(Value::as_f64)
                        .is_some_and(|v| v.is_finite() && v > 0.0)
                {
                    return Err(StorageError::integrity(
                        "manifest_invalid",
                        "audio segment bounds invalid",
                    ));
                }
                let art = as_obj.get("artifact").ok_or_else(|| {
                    StorageError::integrity("manifest_invalid", "missing audio segment artifact")
                })?;
                validate_closed_artifact(art, Some("audio.wav"))?;
                if !matches!(
                    art.get("media_type").and_then(Value::as_str),
                    Some("audio/wav" | "audio/flac")
                ) {
                    return Err(StorageError::integrity(
                        "manifest_invalid",
                        "invalid audio segment media_type",
                    ));
                }
            }
        }
        _ => {
            return Err(StorageError::integrity(
                "manifest_invalid",
                "audio.state must be 'recorded' or 'not_recorded'",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static CAT_UNIT_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn sample_indexed_session(rel: &str, started_at: &str) -> IndexedSession {
        let sid = miro_ego_core::ids::new_uuid_v7();
        let tid = miro_ego_core::ids::new_uuid_v7();
        IndexedSession {
            session_id: sid,
            take_id: tid,
            take_sequence: 1,
            continuation_of: None,
            display_name: "Unit Catalog Session".to_owned(),
            device: SessionDeviceIdentity {
                device_id: "00000000-0000-4000-8000-000000000001".to_owned(),
                device_label: "Miro-Ego-Test".to_owned(),
            },
            relative_dir: rel.to_owned(),
            started_at: started_at.to_owned(),
            ended_at: started_at.to_owned(),
            duration_seconds: 1.0,
            total_bytes: 1024,
            manifest_sha256: "a".repeat(64),
            state: SessionState::Sealed,
            recovered_prefix: false,
            verification: None,
        }
    }

    #[test]
    fn wal_sync_skips_dir_fsync_when_wal_already_exists_and_compact_coalesces_exfat_syncfs() {
        // 1. New WAL creation (wal_created=true, cur_len=0) runs sync_all + sync_dir.
        assert!(needs_wal_dir_sync(true, 0));
        assert!(needs_wal_dir_sync(false, 0));
        assert!(!needs_wal_dir_sync(false, 128));

        let (mut all_n, mut data_n, mut dir_n) = (0_usize, 0_usize, 0_usize);
        sync_wal_append_with(
            needs_wal_dir_sync(true, 0),
            || {
                all_n += 1;
                Ok(())
            },
            || {
                data_n += 1;
                Ok(())
            },
            || {
                dir_n += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!((all_n, data_n, dir_n), (1, 0, 1));

        // 2. Existing 0-byte WAL (e.g. truncated after a prior failed create) also runs
        //    sync_all + sync_dir when writing the WAL v2 header to a potentially unsynced entry.
        sync_wal_append_with(
            needs_wal_dir_sync(false, 0),
            || {
                all_n += 1;
                Ok(())
            },
            || {
                data_n += 1;
                Ok(())
            },
            || {
                dir_n += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!((all_n, data_n, dir_n), (2, 0, 2));

        // 3. Steady-state existing non-empty WAL append runs ONLY sync_data (zero sync_all,
        //    zero dir fsync / syncfs).
        sync_wal_append_with(
            needs_wal_dir_sync(false, 128),
            || {
                all_n += 1;
                Ok(())
            },
            || {
                data_n += 1;
                Ok(())
            },
            || {
                dir_n += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!((all_n, data_n, dir_n), (2, 1, 2));

        // 3. Snapshot compaction ALWAYS syncs `index_dir` before unlinking `catalog.wal` on both
        //    exFAT and POSIX to preserve snapshot-before-WAL-unlink crash ordering.
        assert!(compact_snapshot_sync_dir(true, true));
        assert!(compact_snapshot_sync_dir(true, false));
        assert!(compact_snapshot_sync_dir(false, true));
        assert!(compact_snapshot_sync_dir(false, false));

        // 4. open_or_create_catalog_wal accurately reports newly-created vs pre-existing WAL
        //    across steady-state appends and post-compaction recreation.
        let seq = CAT_UNIT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "miro-ego-cat-wal-unit-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let paths = DataVolumePaths::new(&root);
        fs::create_dir_all(paths.recordings_dir()).unwrap();
        fs::create_dir_all(paths.index_dir()).unwrap();

        let wal_path = paths.catalog_wal_file();
        let (_f1, created1) = open_or_create_catalog_wal(&wal_path).unwrap();
        assert!(created1, "first open must create catalog.wal");
        let (_f2, created2) = open_or_create_catalog_wal(&wal_path).unwrap();
        assert!(!created2, "subsequent open must reuse existing catalog.wal");
        let _ = fs::remove_file(&wal_path);

        // 5. End-to-end admit + reopen + compact round-trip through BinarySessionCatalog.
        let cat = BinarySessionCatalog::open(paths.clone()).unwrap();
        assert!(!wal_path.exists());
        let s1 = sample_indexed_session("2026-12-02/10-00-00", "2026-12-02T10:00:00Z");
        let s2 = sample_indexed_session("2026-12-02/10-01-00", "2026-12-02T10:01:00Z");
        cat.admit_indexed_session(s1.clone()).unwrap();
        assert!(wal_path.is_file());
        let wal_len_after_1 = fs::metadata(&wal_path).unwrap().len();
        cat.admit_indexed_session(s2.clone()).unwrap();
        let wal_len_after_2 = fs::metadata(&wal_path).unwrap().len();
        assert!(wal_len_after_2 > wal_len_after_1);

        let ro = BinarySessionCatalog::open_read_only(paths.clone()).unwrap();
        assert!(ro.get_indexed_session(&s1.session_id).unwrap().is_some());
        assert!(ro.get_indexed_session(&s2.session_id).unwrap().is_some());

        cat.compact().unwrap();
        assert!(!wal_path.exists());
        let ro2 = BinarySessionCatalog::open_read_only(paths.clone()).unwrap();
        assert!(ro2.get_indexed_session(&s1.session_id).unwrap().is_some());
        assert!(ro2.get_indexed_session(&s2.session_id).unwrap().is_some());

        // 6. `admit_in_memory()` saturates `wal_ops` so the next persistent mutation writes a
        //    full snapshot instead of a WAL frame with a mismatched `base_revision_seq`.
        let s3 = sample_indexed_session("2026-12-02/10-02-00", "2026-12-02T10:02:00Z");
        let s4 = sample_indexed_session("2026-12-02/10-03-00", "2026-12-02T10:03:00Z");
        cat.admit_in_memory(s3.clone()).unwrap();
        cat.admit_indexed_session(s4.clone()).unwrap();
        assert!(
            !wal_path.exists(),
            "mutation after admit_in_memory must compact snapshot rather than writing mismatched WAL"
        );
        let ro3 = BinarySessionCatalog::open_read_only(paths).unwrap();
        assert!(ro3.get_indexed_session(&s3.session_id).unwrap().is_some());
        assert!(ro3.get_indexed_session(&s4.session_id).unwrap().is_some());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn open_fast_if_clean_falls_back_when_recordings_modified_offline() {
        let root = std::env::temp_dir().join(format!(
            "miro-ego-cat-offline-mod-{}",
            miro_ego_core::ids::new_uuid_v4()
        ));
        let paths = DataVolumePaths::new(&root);
        fs::create_dir_all(paths.recordings_dir()).unwrap();
        fs::create_dir_all(paths.index_dir()).unwrap();

        let s1 = sample_indexed_session("2026-12-03/10-00-00", "2026-12-03T10:00:00Z");
        let s1_dir = paths.recordings_dir().join(&s1.relative_dir);
        fs::create_dir_all(&s1_dir).unwrap();
        let cat = BinarySessionCatalog::open(paths.clone()).unwrap();
        cat.admit_indexed_session(s1.clone()).unwrap();
        cat.mark_mount_clean();

        // Matching directory set uses fast path.
        let (fast1, skipped1) = BinarySessionCatalog::open_fast_if_clean(paths.clone()).unwrap();
        assert!(skipped1, "matching tree should take fast path");
        assert!(fast1.get_indexed_session(&s1.session_id).unwrap().is_some());
        fast1.mark_mount_clean();

        // Offline deletion on another host must invalidate clean-mount fast path and prune ghost!
        fs::remove_dir_all(&s1_dir).unwrap();
        let (reconciled, skipped2) =
            BinarySessionCatalog::open_fast_if_clean(paths.clone()).unwrap();
        assert!(
            !skipped2,
            "offline deletion under /data/recordings must force full reconciliation"
        );
        assert!(
            reconciled
                .get_indexed_session(&s1.session_id)
                .unwrap()
                .is_none(),
            "ghost session must be pruned after offline deletion"
        );

        // Offline addition of an unindexed directory must also force full scan!
        reconciled.mark_mount_clean();
        fs::create_dir_all(paths.recordings_dir().join("2026-12-03/11-00-00")).unwrap();
        let (_reconciled2, skipped3) =
            BinarySessionCatalog::open_fast_if_clean(paths.clone()).unwrap();
        assert!(
            !skipped3,
            "offline addition under /data/recordings must force full reconciliation"
        );

        // Non-canonical nested folders (e.g. OS metadata or user notes) must NOT disable fast path,
        // while canonical-named symlinks or non-dir files MUST force full scan!
        fs::remove_dir_all(paths.recordings_dir().join("2026-12-03/11-00-00")).unwrap();
        let cat_clean = BinarySessionCatalog::open(paths.clone()).unwrap();
        cat_clean.mark_mount_clean();
        fs::create_dir_all(
            paths
                .recordings_dir()
                .join("System Volume Information/nested"),
        )
        .unwrap();
        let (_fast_ignored, skipped4) =
            BinarySessionCatalog::open_fast_if_clean(paths.clone()).unwrap();
        assert!(
            skipped4,
            "non-canonical dirs should not permanently disable clean-mount fast path"
        );

        // Canonical-named regular file (or symlink) must force full scan so diagnostics are emitted.
        fs::create_dir_all(paths.recordings_dir().join("2026-12-03")).unwrap();
        fs::write(
            paths.recordings_dir().join("2026-12-03/12-00-00"),
            b"not-a-dir",
        )
        .unwrap();
        let (_reconciled3, skipped5) = BinarySessionCatalog::open_fast_if_clean(paths).unwrap();
        assert!(
            !skipped5,
            "canonical-named non-directory entry must force full reconciliation"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r2_sto_06_exfat_racy_clean_window_and_same_path_upsert_stat_eviction() {
        let base_ts: i128 = 1_760_000_000_000_000_000;
        let exfat_sig = ManifestStatSig {
            dev: 179,
            ino: 0,
            size: 512,
            mtime_ns: base_ts,
            ctime_ns: base_ts,
            exfat: true,
        };

        // Cached within 2 s of file mtime (racy window): MUST NOT be trusted even much later!
        let racy_entry = ManifestStatCacheEntry::new(exfat_sig, base_ts + 100_000_000);
        assert!(
            !racy_entry.matches_trustworthy(&exfat_sig, base_ts + 500_000_000),
            "racy exFAT entry must not hit within 2s"
        );
        assert!(
            !racy_entry.matches_trustworthy(&exfat_sig, base_ts + 10_000_000_000),
            "racy exFAT entry inserted < 2s after mtime must force one post-window re-read"
        );

        // Cached >= 2 s after file mtime AND checked >= 2 s after mtime: clean cache hit!
        let clean_entry =
            ManifestStatCacheEntry::new(exfat_sig, base_ts + EXFAT_RACY_CLEAN_WINDOW_NS);
        assert!(
            clean_entry
                .matches_trustworthy(&exfat_sig, base_ts + EXFAT_RACY_CLEAN_WINDOW_NS + 1_000_000)
        );
        // Future/same-tick mtime (e.g. clock step back) still rejected safely.
        assert!(!clean_entry.matches_trustworthy(&exfat_sig, base_ts + 1_000_000_000));

        // Same-path upsert MUST unconditionally evict `manifest_stat_cache` for that path.
        let mut idx = CatalogIndex::new_empty();
        let s1 = sample_indexed_session("2026-12-04/10-00-00", "2026-12-04T10:00:00Z");
        idx.upsert_entry_incremental(s1.clone());
        idx.manifest_stat_cache
            .insert(s1.relative_dir.clone(), clean_entry);
        assert!(idx.manifest_stat_cache.contains_key(&s1.relative_dir));

        let mut s1_updated = s1.clone();
        s1_updated.display_name = "Updated Title".to_owned();
        idx.upsert_entry_incremental(s1_updated);
        assert!(
            !idx.manifest_stat_cache.contains_key(&s1.relative_dir),
            "same-path upsert must evict cached ManifestStatSig"
        );
    }

    #[test]
    fn r2_sto_07_wal_admit_replay_evicts_conflicting_entries_and_exclusive_flock_creates_dir() {
        let root = std::env::temp_dir().join(format!(
            "miro-ego-cat-r2sto07-{}",
            miro_ego_core::ids::new_uuid_v4()
        ));
        let paths = DataVolumePaths::new(&root);
        fs::create_dir_all(paths.recordings_dir()).unwrap();
        fs::create_dir_all(paths.hidden_meta_dir()).unwrap();
        // Deliberately keep `index_dir` missing while `hidden_meta_dir` exists!
        assert!(!paths.index_dir().exists());

        let cat = BinarySessionCatalog::new_empty(paths.clone());
        {
            let flock = cat.acquire_index_flock(LockMode::Exclusive).unwrap();
            assert!(
                flock.is_some(),
                "Exclusive acquire_index_flock must create index_dir and acquire catalog.lock"
            );
            assert!(paths.index_dir().is_dir());
            assert!(paths.catalog_lock_file().is_file());
        }

        // Admit s1 at rel1, compact to catalog.bin, then append a raw WAL_OP_ADMIT replacing
        // the SAME rel1 with s2 AND moving s3 onto a conflicting path -> replay must evict!
        let rel1 = "2026-12-04/11-00-00";
        let s1 = sample_indexed_session(rel1, "2026-12-04T11:00:00Z");
        let s2 = sample_indexed_session(rel1, "2026-12-04T11:00:00Z");
        cat.admit_indexed_session(s1.clone()).unwrap();
        cat.compact().unwrap();
        let base_rev = cat.revision_seq().unwrap();

        let wal_frame = encode_wal_frame(&WalMutation::Admit(s2.clone())).unwrap();
        let mut wal_bytes = Vec::new();
        wal_bytes.extend_from_slice(&CATALOG_WAL_V2_MAGIC);
        wal_bytes.extend_from_slice(&base_rev.to_le_bytes());
        wal_bytes.extend_from_slice(&wal_frame);
        fs::write(paths.catalog_wal_file(), &wal_bytes).unwrap();

        // Reload via open_read_only (replays WAL_OP_ADMIT without scanning recordings).
        let reloaded = BinarySessionCatalog::open_read_only(paths.clone()).unwrap();
        assert!(
            reloaded
                .get_indexed_session(&s1.session_id)
                .unwrap()
                .is_none(),
            "conflicting old session_id at rel1 must be evicted on WAL_OP_ADMIT replay"
        );
        assert!(
            reloaded
                .get_indexed_session(&s2.session_id)
                .unwrap()
                .is_some(),
            "replacement session s2 must be present after WAL_OP_ADMIT replay"
        );
        let list = reloaded.list_sessions().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].session_id, s2.session_id);

        // Compact & reload must succeed cleanly (no duplicate path/id snapshot corruption).
        reloaded.compact().unwrap();
        let reloaded2 = BinarySessionCatalog::open_read_only(paths).unwrap();
        assert_eq!(reloaded2.list_sessions().unwrap().len(), 1);

        let _ = fs::remove_dir_all(&root);
    }
}
