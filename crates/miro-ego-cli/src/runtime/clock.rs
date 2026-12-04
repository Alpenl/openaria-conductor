//! Boot-scoped clock synchronization state (`clock-state.json` under `<run_dir>`),
//! single-use principal-bound `/clock` & `/clock/check` challenges, kernel NTP status probing,
//! and [`ClockSyncProbe`] integration for `CaptureCoordinator`.

use super::error_map::map_clock_rpc_error;
use miro_ego_api::{ApiError, ApiResult};
use miro_ego_core::CoreError;
use miro_ego_core::ids::new_uuid_v4;
use miro_ego_core::locks::{LockMode, acquire_network_operation_lock};
use miro_ego_core::sys::clock::monotonic_ns;
use miro_ego_core::sys::fs::{read_bounded_bytes, read_bounded_json, write_bytes_atomic};
use miro_ego_network::NetworkRpcClient;
use miro_ego_storage::{ClockSyncProbe, ClockSyncSnapshot, ClockSyncSource};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_CLOCK_CHALLENGES: usize = 64;
const CLOCK_STATE_SCHEMA: &str = "miro-ego.clock-runtime-state.v1";
const CLOCK_STATE_MAX_BYTES: usize = 4096;

pub(super) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn is_canonical_uuid(value: &str) -> bool {
    if value.len() != 36 {
        return false;
    }
    value.bytes().enumerate().all(|(idx, b)| match idx {
        8 | 13 | 18 | 23 => b == b'-',
        _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
    })
}

pub(super) fn read_linux_boot_id() -> String {
    if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/random/boot_id") {
        let candidate = raw.trim().to_ascii_lowercase();
        if is_canonical_uuid(&candidate) {
            return candidate;
        }
    }
    new_uuid_v4()
}

/// Inspect the Linux kernel discipline status via `adjtimex(2)` (`MOD_OFFSET == 0`, read-only)
/// to check whether `STA_UNSYNC` has been cleared by NTP (`systemd-timesyncd` / `chronyd`).
fn is_kernel_ntp_synchronized() -> bool {
    // SAFETY: `libc::timex` is a POD C struct; zero-initializing `modes = 0` performs a pure
    // read-only kernel clock status query without mutating kernel time state.
    let mut tx: libc::timex = unsafe { std::mem::zeroed() };
    tx.modes = 0;
    let rc = unsafe { libc::adjtimex(&mut tx) };
    rc >= 0 && rc != libc::TIME_ERROR && (tx.status & libc::STA_UNSYNC) == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedClockState {
    schema: String,
    boot_id: String,
    synced: bool,
    offset_ms: i64,
    synchronized_at_ms: Option<u64>,
    synchronized_mono_ns: Option<u64>,
}

struct ClockChallenge {
    principal_id: String,
    from_check: bool,
    expires_at: Instant,
}

fn adjusted_unix_ms(offset_ms: i64) -> u64 {
    let base = now_unix_ms() as i128;
    let adjusted = base + i128::from(offset_ms);
    u64::try_from(adjusted.max(0)).unwrap_or(u64::MAX)
}

fn parse_sync_source(source: &str) -> ClockSyncSource {
    match source {
        "ntp" => ClockSyncSource::Ntp,
        "client" => ClockSyncSource::Client,
        _ => ClockSyncSource::Unsynchronized,
    }
}

#[derive(Debug, Clone)]
struct CachedBootSync {
    boot_id: String,
    source: ClockSyncSource,
    offset_ms: i64,
    synchronized_at_ms: Option<u64>,
    synchronized_mono_ns: Option<u64>,
}

#[derive(Debug, Clone)]
enum NetworkClockFileRead {
    Valid(NetworkPersistedClockState),
    AbsentOrStale,
    Unreadable,
}

struct ClockRuntimeInner {
    boot_id: String,
    synced: bool,
    offset_ms: i64,
    synchronized_at_ms: Option<u64>,
    synchronized_mono_ns: Option<u64>,
    cached_rpc_sync: Option<CachedBootSync>,
    rpc_probe_backoff_until: Option<Instant>,
    cached_file_bytes: Option<Vec<u8>>,
    cached_file_state: Option<NetworkPersistedClockState>,
    challenges: HashMap<String, ClockChallenge>,
}

impl ClockRuntimeInner {
    fn load(boot_id: String, state_path: Option<&Path>) -> Self {
        if let Some(path) = state_path {
            if let Ok(persisted) =
                read_bounded_json::<PersistedClockState>(path, CLOCK_STATE_MAX_BYTES, 8)
            {
                if persisted.schema == CLOCK_STATE_SCHEMA && persisted.boot_id == boot_id {
                    return Self {
                        boot_id,
                        synced: persisted.synced,
                        offset_ms: persisted.offset_ms,
                        synchronized_at_ms: persisted.synchronized_at_ms,
                        synchronized_mono_ns: persisted.synchronized_mono_ns,
                        cached_rpc_sync: None,
                        rpc_probe_backoff_until: None,
                        cached_file_bytes: None,
                        cached_file_state: None,
                        challenges: HashMap::new(),
                    };
                }
            }
        }
        Self {
            boot_id,
            synced: false,
            offset_ms: 0,
            synchronized_at_ms: None,
            synchronized_mono_ns: None,
            cached_rpc_sync: None,
            rpc_probe_backoff_until: None,
            cached_file_bytes: None,
            cached_file_state: None,
            challenges: HashMap::new(),
        }
    }

    fn persist_best_effort(&self, state_path: Option<&Path>) {
        let Some(path) = state_path else {
            return;
        };
        let doc = PersistedClockState {
            schema: CLOCK_STATE_SCHEMA.to_owned(),
            boot_id: self.boot_id.clone(),
            synced: self.synced,
            offset_ms: self.offset_ms,
            synchronized_at_ms: self.synchronized_at_ms,
            synchronized_mono_ns: self.synchronized_mono_ns,
        };
        if let Ok(mut raw) = serde_json::to_vec_pretty(&doc) {
            raw.push(b'\n');
            let _ = write_bytes_atomic(path, &raw, 0o600, true);
        }
    }

    fn current_unix_ms(&self) -> u64 {
        adjusted_unix_ms(self.offset_ms)
    }

    fn age_seconds(&self) -> Option<u64> {
        let synced_ns = self.synchronized_mono_ns?;
        let now_ns = monotonic_ns().unwrap_or(synced_ns);
        Some(now_ns.saturating_sub(synced_ns) / 1_000_000_000)
    }

    /// Issue a 32-hex challenge token.
    ///
    /// `R2-API-08`:
    /// - Read-only callers (`can_sync == false`) receive a schema-compliant ephemeral token that
    ///   is never inserted into `self.challenges`, so they occupy zero slots and can never evict
    ///   any write/operator sync challenge.
    /// - Among write-capable principals (`can_sync == true`), eviction targets the earliest-expiring
    ///   entry owned by the principal holding the highest active challenge count (fair per-principal
    ///   protection), preserving single-principal FIFO eviction at cap 64 while preventing one
    ///   principal from evicting another operator's pending challenge.
    fn issue_challenge(&mut self, principal_id: &str, from_check: bool, can_sync: bool) -> String {
        let token = new_uuid_v4().replace('-', "");
        if !can_sync {
            return token;
        }
        let now = Instant::now();
        self.challenges.retain(|_, v| v.expires_at > now);
        while self.challenges.len() >= MAX_CLOCK_CHALLENGES {
            let mut counts: HashMap<&str, usize> = HashMap::new();
            for rec in self.challenges.values() {
                *counts.entry(rec.principal_id.as_str()).or_insert(0) += 1;
            }
            let max_count = counts.values().copied().max().unwrap_or(0);
            let Some(evict_key) = self
                .challenges
                .iter()
                .filter(|(_, v)| {
                    counts.get(v.principal_id.as_str()).copied().unwrap_or(0) == max_count
                })
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.challenges.remove(&evict_key);
        }
        self.challenges.insert(
            token.clone(),
            ClockChallenge {
                principal_id: principal_id.to_owned(),
                from_check,
                expires_at: now + Duration::from_secs(5),
            },
        );
        token
    }

    fn take_valid_challenge(
        &mut self,
        challenge: &str,
        principal_id: &str,
        replace: bool,
    ) -> ApiResult<()> {
        let Some(record) = self.challenges.remove(challenge) else {
            return Err(ApiError::conflict(
                "clock_challenge_invalid",
                "clock challenge is expired, already used, or unknown",
            )
            .with_error_code_header());
        };
        if record.expires_at <= Instant::now() || record.principal_id != principal_id {
            return Err(ApiError::conflict(
                "clock_challenge_invalid",
                "clock challenge expired or bound to a different principal",
            )
            .with_error_code_header());
        }
        if replace && !record.from_check {
            return Err(ApiError::conflict(
                "clock_challenge_invalid",
                "replace=true requires a fresh /clock/check challenge",
            )
            .with_error_code_header());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkPersistedClockState {
    schema: String,
    boot_id: String,
    synchronized_at_ms: u64,
    synchronized_mono_ns: u64,
}

/// Shared boot-scoped clock service bridging `/api/v1/clock*`, `NetworkRpcClient`,
/// `<run_dir>/clock-state.json`, and `CaptureCoordinator`'s [`ClockSyncProbe`].
pub struct ClockStateService {
    run_dir: Option<PathBuf>,
    state_path: Option<PathBuf>,
    network_state_fallback_path: Option<PathBuf>,
    network_probe_client: Option<NetworkRpcClient>,
    network_mutation_client: Option<NetworkRpcClient>,
    allow_kernel_ntp: bool,
    inner: Mutex<ClockRuntimeInner>,
}

impl ClockStateService {
    pub fn new(
        run_dir: Option<PathBuf>,
        network_probe_client: Option<NetworkRpcClient>,
        network_mutation_client: Option<NetworkRpcClient>,
        allow_kernel_ntp: bool,
    ) -> Self {
        let boot_id = read_linux_boot_id();
        let network_state_fallback_path = run_dir.as_ref().map(|dir| dir.join("clock-state.json"));
        // When `miro-ego-network` RPC is configured, `AuthoritativeNetworkController` owns
        // `<run_dir>/clock-state.json`; only use local file persistence in standalone mode.
        let state_path = if network_probe_client.is_none() && network_mutation_client.is_none() {
            network_state_fallback_path.clone()
        } else {
            None
        };
        let inner = ClockRuntimeInner::load(boot_id, state_path.as_deref());
        Self {
            run_dir,
            state_path,
            network_state_fallback_path,
            network_probe_client,
            network_mutation_client,
            allow_kernel_ntp,
            inner: Mutex::new(inner),
        }
    }

    fn read_network_clock_state_fallback(&self, expected_boot_id: &str) -> NetworkClockFileRead {
        let Some(path) = self.network_state_fallback_path.as_deref() else {
            return NetworkClockFileRead::Unreadable;
        };
        let bytes = match read_bounded_bytes(path, 8192) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return NetworkClockFileRead::AbsentOrStale;
            }
            Err(_) => return NetworkClockFileRead::Unreadable,
        };
        let Ok(loaded) = serde_json::from_slice::<NetworkPersistedClockState>(&bytes) else {
            return NetworkClockFileRead::AbsentOrStale;
        };
        if loaded.schema != miro_ego_network::clock::CLOCK_STATE_SCHEMA
            || loaded.boot_id != expected_boot_id
        {
            return NetworkClockFileRead::AbsentOrStale;
        }
        NetworkClockFileRead::Valid(loaded)
    }

    fn read_network_clock_state_cached(
        &self,
        guard: &mut ClockRuntimeInner,
    ) -> NetworkClockFileRead {
        let Some(path) = self.network_state_fallback_path.as_deref() else {
            return NetworkClockFileRead::Unreadable;
        };
        let bytes = match read_bounded_bytes(path, 8192) {
            Ok(bytes) => bytes,
            Err(err) => {
                guard.cached_file_bytes = None;
                guard.cached_file_state = None;
                return if err.kind() == std::io::ErrorKind::NotFound {
                    NetworkClockFileRead::AbsentOrStale
                } else {
                    NetworkClockFileRead::Unreadable
                };
            }
        };
        if guard.cached_file_bytes.as_deref() == Some(bytes.as_slice()) {
            if let Some(ref cached) = guard.cached_file_state {
                if cached.boot_id == guard.boot_id {
                    return NetworkClockFileRead::Valid(cached.clone());
                }
            }
        }
        let Ok(loaded) = serde_json::from_slice::<NetworkPersistedClockState>(&bytes) else {
            guard.cached_file_bytes = None;
            guard.cached_file_state = None;
            return NetworkClockFileRead::AbsentOrStale;
        };
        if loaded.schema != miro_ego_network::clock::CLOCK_STATE_SCHEMA
            || loaded.boot_id != guard.boot_id
        {
            guard.cached_file_bytes = None;
            guard.cached_file_state = None;
            return NetworkClockFileRead::AbsentOrStale;
        }
        guard.cached_file_bytes = Some(bytes);
        guard.cached_file_state = Some(loaded.clone());
        NetworkClockFileRead::Valid(loaded)
    }

    fn update_rpc_sync_cache(
        &self,
        guard: &mut ClockRuntimeInner,
        snap: &miro_ego_network::ClockStatusSnapshot,
    ) {
        let synchronized_mono_ns = snap.age_seconds.map(|age| {
            monotonic_ns()
                .unwrap_or(0)
                .saturating_sub(age.saturating_mul(1_000_000_000))
        });
        match parse_sync_source(&snap.source) {
            ClockSyncSource::Client => {
                let offset_ms = if self.allow_kernel_ntp {
                    0
                } else {
                    let sys_now = now_unix_ms() as i128;
                    (i128::from(snap.unix_time_ms) - sys_now)
                        .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
                        as i64
                };
                guard.cached_rpc_sync = Some(CachedBootSync {
                    boot_id: snap.boot_id.clone(),
                    source: ClockSyncSource::Client,
                    offset_ms,
                    synchronized_at_ms: snap.synchronized_at_ms.or(Some(snap.unix_time_ms)),
                    synchronized_mono_ns,
                });
            }
            ClockSyncSource::Ntp if !self.allow_kernel_ntp => {
                let sys_now = now_unix_ms() as i128;
                let offset_ms = (i128::from(snap.unix_time_ms) - sys_now)
                    .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
                    as i64;
                guard.cached_rpc_sync = Some(CachedBootSync {
                    boot_id: snap.boot_id.clone(),
                    source: ClockSyncSource::Ntp,
                    offset_ms,
                    synchronized_at_ms: snap.synchronized_at_ms,
                    synchronized_mono_ns,
                });
            }
            ClockSyncSource::Ntp => {
                // Live `adjtimex(MOD_OFFSET=0)` is authoritative when `allow_kernel_ntp == true`.
            }
            ClockSyncSource::Unsynchronized => {
                guard.cached_rpc_sync = None;
            }
        }
    }

    fn snapshot_with_ntp_probe(&self, ntp_probe: impl FnOnce() -> bool) -> ClockSyncSnapshot {
        let mono_ns = monotonic_ns().unwrap_or(0);
        let kernel_ntp = self.allow_kernel_ntp && ntp_probe();

        // Standalone mode (no network RPC clients configured): purely in-process.
        if self.network_probe_client.is_none() && self.network_mutation_client.is_none() {
            if let Ok(guard) = self.inner.lock() {
                let source = if kernel_ntp {
                    ClockSyncSource::Ntp
                } else if guard.synced {
                    ClockSyncSource::Client
                } else {
                    ClockSyncSource::Unsynchronized
                };
                return ClockSyncSnapshot {
                    boot_id: guard.boot_id.clone(),
                    source,
                    unix_time_ms: if source == ClockSyncSource::Ntp {
                        now_unix_ms()
                    } else {
                        guard.current_unix_ms()
                    },
                    monotonic_ns: mono_ns,
                    synchronized_at_ms: guard.synchronized_at_ms,
                };
            }
            return ClockSyncSnapshot {
                boot_id: read_linux_boot_id(),
                source: if kernel_ntp {
                    ClockSyncSource::Ntp
                } else {
                    ClockSyncSource::Unsynchronized
                },
                unix_time_ms: now_unix_ms(),
                monotonic_ns: mono_ns,
                synchronized_at_ms: None,
            };
        }

        // RPC-backed daemon mode: prefer lock-free/in-process kernel NTP + boot-scoped cache +
        // `<run_dir>/clock-state.json` so `start_capture` and `capture_readiness` never block on
        // a synchronous Unix-socket RPC to `network-control`.
        let mut should_try_rpc = false;
        let fallback_boot_id = if let Ok(mut guard) = self.inner.lock() {
            if kernel_ntp {
                let unix_time_ms = now_unix_ms();
                let synchronized_at_ms = guard
                    .cached_rpc_sync
                    .as_ref()
                    .and_then(|c| c.synchronized_at_ms)
                    .or_else(|| {
                        guard
                            .cached_file_state
                            .as_ref()
                            .filter(|s| s.boot_id == guard.boot_id)
                            .map(|s| s.synchronized_at_ms)
                    })
                    .or_else(|| {
                        (unix_time_ms >= miro_ego_network::clock::CLOCK_MIN_MS)
                            .then_some(unix_time_ms)
                    });
                return ClockSyncSnapshot {
                    boot_id: guard.boot_id.clone(),
                    source: ClockSyncSource::Ntp,
                    unix_time_ms,
                    monotonic_ns: mono_ns,
                    synchronized_at_ms,
                };
            }

            if self.network_state_fallback_path.is_some() {
                // Always consult `<run_dir>/clock-state.json` BEFORE `cached_rpc_sync` so
                // out-of-band `clock.sync(replace=true)` updates are never shadowed by an
                // earlier RPC snapshot.
                match self.read_network_clock_state_cached(&mut guard) {
                    NetworkClockFileRead::Valid(net_st) => {
                        guard.rpc_probe_backoff_until = None;
                        return ClockSyncSnapshot {
                            boot_id: net_st.boot_id,
                            source: ClockSyncSource::Client,
                            unix_time_ms: now_unix_ms(),
                            monotonic_ns: mono_ns,
                            synchronized_at_ms: Some(net_st.synchronized_at_ms),
                        };
                    }
                    NetworkClockFileRead::AbsentOrStale => {
                        if let Some(ref cached) = guard.cached_rpc_sync {
                            return ClockSyncSnapshot {
                                boot_id: cached.boot_id.clone(),
                                source: cached.source,
                                unix_time_ms: adjusted_unix_ms(cached.offset_ms),
                                monotonic_ns: mono_ns,
                                synchronized_at_ms: cached.synchronized_at_ms,
                            };
                        }
                        return ClockSyncSnapshot {
                            boot_id: guard.boot_id.clone(),
                            source: ClockSyncSource::Unsynchronized,
                            unix_time_ms: now_unix_ms(),
                            monotonic_ns: mono_ns,
                            synchronized_at_ms: None,
                        };
                    }
                    NetworkClockFileRead::Unreadable => {
                        if let Some(ref cached) = guard.cached_rpc_sync {
                            return ClockSyncSnapshot {
                                boot_id: cached.boot_id.clone(),
                                source: cached.source,
                                unix_time_ms: adjusted_unix_ms(cached.offset_ms),
                                monotonic_ns: mono_ns,
                                synchronized_at_ms: cached.synchronized_at_ms,
                            };
                        }
                        // `PermissionDenied` or other IO error on `<run_dir>/clock-state.json`:
                        // fall back to `network_probe_client.clock_status()`, bounded by a short
                        // negative-cache backoff so 2s readiness polls cannot loop blocking RPCs.
                        if guard
                            .rpc_probe_backoff_until
                            .is_none_or(|until| Instant::now() >= until)
                        {
                            should_try_rpc = true;
                        }
                        guard.boot_id.clone()
                    }
                }
            } else {
                if let Some(ref cached) = guard.cached_rpc_sync {
                    return ClockSyncSnapshot {
                        boot_id: cached.boot_id.clone(),
                        source: cached.source,
                        unix_time_ms: adjusted_unix_ms(cached.offset_ms),
                        monotonic_ns: mono_ns,
                        synchronized_at_ms: cached.synchronized_at_ms,
                    };
                }
                // No `run_dir` was configured and no local sync is cached yet: fall back to RPC.
                if guard
                    .rpc_probe_backoff_until
                    .is_none_or(|until| Instant::now() >= until)
                {
                    should_try_rpc = true;
                }
                guard.boot_id.clone()
            }
        } else {
            read_linux_boot_id()
        };

        if should_try_rpc {
            if let Some(ref rpc) = self.network_probe_client {
                match rpc.clock_status() {
                    Ok(snap) => {
                        let source = parse_sync_source(&snap.source);
                        if let Ok(mut guard) = self.inner.lock() {
                            self.update_rpc_sync_cache(&mut guard, &snap);
                            guard.rpc_probe_backoff_until =
                                if source == ClockSyncSource::Unsynchronized {
                                    Some(Instant::now() + Duration::from_secs(5))
                                } else {
                                    None
                                };
                        }
                        return ClockSyncSnapshot {
                            boot_id: snap.boot_id,
                            source,
                            unix_time_ms: snap.unix_time_ms,
                            monotonic_ns: mono_ns,
                            synchronized_at_ms: snap.synchronized_at_ms,
                        };
                    }
                    Err(_) => {
                        if let Ok(mut guard) = self.inner.lock() {
                            guard.rpc_probe_backoff_until =
                                Some(Instant::now() + Duration::from_secs(5));
                        }
                    }
                }
            }
        }

        ClockSyncSnapshot {
            boot_id: fallback_boot_id,
            source: ClockSyncSource::Unsynchronized,
            unix_time_ms: now_unix_ms(),
            monotonic_ns: mono_ns,
            synchronized_at_ms: None,
        }
    }

    fn local_source_with_ntp_probe(
        &self,
        guard: &ClockRuntimeInner,
        ntp_probe: impl FnOnce() -> bool,
    ) -> ClockSyncSource {
        if self.allow_kernel_ntp && ntp_probe() {
            ClockSyncSource::Ntp
        } else if guard.synced {
            ClockSyncSource::Client
        } else {
            ClockSyncSource::Unsynchronized
        }
    }

    pub fn status_blocking(&self, principal_id: &str, inspect: bool) -> ApiResult<Value> {
        self.status_blocking_for_principal(principal_id, inspect, true)
    }

    pub fn status_blocking_for_principal(
        &self,
        principal_id: &str,
        inspect: bool,
        can_sync: bool,
    ) -> ApiResult<Value> {
        self.status_blocking_with_ntp_probe(
            principal_id,
            inspect,
            can_sync,
            is_kernel_ntp_synchronized,
        )
    }

    fn status_blocking_with_ntp_probe(
        &self,
        principal_id: &str,
        inspect: bool,
        can_sync: bool,
        ntp_probe: impl Fn() -> bool,
    ) -> ApiResult<Value> {
        if let Some(ref rpc) = self.network_probe_client {
            match rpc.clock_status() {
                Ok(snap) => {
                    let mut guard = self.inner.lock().map_err(|_| {
                        ApiError::internal("clock_poisoned", "clock state mutex poisoned")
                    })?;
                    self.update_rpc_sync_cache(&mut guard, &snap);
                    let (challenge, expires_in_ms) = if inspect {
                        (
                            Value::String(guard.issue_challenge(principal_id, true, can_sync)),
                            5000_u64,
                        )
                    } else if snap.source == "unsynchronized" {
                        (
                            Value::String(guard.issue_challenge(principal_id, false, can_sync)),
                            5000_u64,
                        )
                    } else {
                        (Value::Null, 0_u64)
                    };
                    return Ok(json!({
                        "schema": "miro-ego.clock-status.v1",
                        "source": snap.source,
                        "unix_time_ms": snap.unix_time_ms,
                        "challenge": challenge,
                        "expires_in_ms": expires_in_ms,
                        "applied": snap.applied,
                        "boot_id": snap.boot_id,
                        "synchronized_at_ms": snap.synchronized_at_ms,
                        "age_seconds": snap.age_seconds,
                    }));
                }
                Err(rpc_err) => {
                    let mut guard = self.inner.lock().map_err(|_| {
                        ApiError::internal("clock_poisoned", "clock state mutex poisoned")
                    })?;
                    match self.read_network_clock_state_fallback(&guard.boot_id) {
                        NetworkClockFileRead::Valid(net_st) => {
                            let source = if self.allow_kernel_ntp && ntp_probe() {
                                ClockSyncSource::Ntp
                            } else {
                                ClockSyncSource::Client
                            };
                            let mono_now = monotonic_ns().unwrap_or(net_st.synchronized_mono_ns);
                            let age_seconds = mono_now.saturating_sub(net_st.synchronized_mono_ns)
                                / 1_000_000_000;
                            let (challenge, expires_in_ms) = if inspect {
                                (
                                    Value::String(guard.issue_challenge(
                                        principal_id,
                                        true,
                                        can_sync,
                                    )),
                                    5000_u64,
                                )
                            } else {
                                (Value::Null, 0_u64)
                            };
                            return Ok(json!({
                                "schema": "miro-ego.clock-status.v1",
                                "source": source.as_str(),
                                "unix_time_ms": now_unix_ms(),
                                "challenge": challenge,
                                "expires_in_ms": expires_in_ms,
                                "applied": source == ClockSyncSource::Client,
                                "boot_id": net_st.boot_id,
                                "synchronized_at_ms": net_st.synchronized_at_ms,
                                "age_seconds": age_seconds,
                            }));
                        }
                        NetworkClockFileRead::Unreadable => {
                            if let Some(cached) = guard
                                .cached_rpc_sync
                                .as_ref()
                                .filter(|c| c.boot_id == guard.boot_id)
                                .cloned()
                            {
                                let source = if self.allow_kernel_ntp && ntp_probe() {
                                    ClockSyncSource::Ntp
                                } else {
                                    cached.source
                                };
                                let age_seconds = cached.synchronized_mono_ns.map(|synced_ns| {
                                    monotonic_ns()
                                        .unwrap_or(synced_ns)
                                        .saturating_sub(synced_ns)
                                        / 1_000_000_000
                                });
                                let (challenge, expires_in_ms) = if inspect {
                                    (
                                        Value::String(guard.issue_challenge(
                                            principal_id,
                                            true,
                                            can_sync,
                                        )),
                                        5000_u64,
                                    )
                                } else {
                                    (Value::Null, 0_u64)
                                };
                                return Ok(json!({
                                    "schema": "miro-ego.clock-status.v1",
                                    "source": source.as_str(),
                                    "unix_time_ms": adjusted_unix_ms(cached.offset_ms),
                                    "challenge": challenge,
                                    "expires_in_ms": expires_in_ms,
                                    "applied": source == ClockSyncSource::Client,
                                    "boot_id": cached.boot_id,
                                    "synchronized_at_ms": cached.synchronized_at_ms,
                                    "age_seconds": age_seconds,
                                }));
                            }
                        }
                        NetworkClockFileRead::AbsentOrStale => {}
                    }
                    return Err(map_clock_rpc_error(rpc_err));
                }
            }
        }

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ApiError::internal("clock_poisoned", "clock state mutex poisoned"))?;
        let source = self.local_source_with_ntp_probe(&guard, ntp_probe);
        let (challenge, expires_in_ms) = if inspect {
            (
                Value::String(guard.issue_challenge(principal_id, true, can_sync)),
                5000_u64,
            )
        } else if source == ClockSyncSource::Unsynchronized {
            (
                Value::String(guard.issue_challenge(principal_id, false, can_sync)),
                5000_u64,
            )
        } else {
            (Value::Null, 0_u64)
        };
        let unix_time_ms = if source == ClockSyncSource::Ntp {
            now_unix_ms()
        } else {
            guard.current_unix_ms()
        };
        Ok(json!({
            "schema": "miro-ego.clock-status.v1",
            "source": source.as_str(),
            "unix_time_ms": unix_time_ms,
            "challenge": challenge,
            "expires_in_ms": expires_in_ms,
            "applied": source == ClockSyncSource::Client,
            "boot_id": guard.boot_id,
            "synchronized_at_ms": guard.synchronized_at_ms,
            "age_seconds": guard.age_seconds(),
        }))
    }

    pub fn sync_blocking(
        &self,
        principal_id: &str,
        challenge: &str,
        unix_time_ms: u64,
        replace: bool,
        check_capture_busy: impl Fn() -> ApiResult<()>,
    ) -> ApiResult<Value> {
        self.sync_blocking_with_ntp_probe(
            principal_id,
            challenge,
            unix_time_ms,
            replace,
            check_capture_busy,
            is_kernel_ntp_synchronized,
        )
    }

    fn sync_blocking_with_ntp_probe(
        &self,
        principal_id: &str,
        challenge: &str,
        unix_time_ms: u64,
        replace: bool,
        check_capture_busy: impl Fn() -> ApiResult<()>,
        ntp_probe: impl Fn() -> bool,
    ) -> ApiResult<Value> {
        // API-08: Acquire exclusive `network-operation.lock` (`LOCK_EX | LOCK_NB`) so `clock_sync`
        // cannot race with `NetworkLockCaptureBackend` (`LOCK_SH`) and step `CLOCK_REALTIME`
        // while capture is starting or active.
        let _net_lock = match self.run_dir.as_deref() {
            Some(dir) => match acquire_network_operation_lock(dir, LockMode::Exclusive, true) {
                Ok(guard) => Some(guard),
                Err(CoreError::LockBusy { .. }) => {
                    check_capture_busy()?;
                    return Err(ApiError::conflict(
                        "capture_active",
                        "clock sync is prohibited while capture or a network operation is active",
                    )
                    .with_error_code_header());
                }
                Err(err) => {
                    return Err(ApiError::service_unavailable(
                        "clock_lock_unavailable",
                        format!("failed to acquire exclusive network-operation.lock: {err}"),
                    )
                    .with_header("Retry-After", "1")
                    .with_error_code_header());
                }
            },
            None => None,
        };

        if let Some(ref rpc) = self.network_mutation_client {
            check_capture_busy()?;
            {
                let mut guard = self.inner.lock().map_err(|_| {
                    ApiError::internal("clock_poisoned", "clock state mutex poisoned")
                })?;
                guard.take_valid_challenge(challenge, principal_id, replace)?;
            }
            let snap = rpc
                .clock_sync(unix_time_ms, replace)
                .map_err(map_clock_rpc_error)?;
            if let Ok(mut guard) = self.inner.lock() {
                self.update_rpc_sync_cache(&mut guard, &snap);
                if snap.source != "unsynchronized" {
                    let sys_now = now_unix_ms() as i128;
                    guard.offset_ms = (i128::from(snap.unix_time_ms) - sys_now)
                        .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
                        as i64;
                    guard.synced = true;
                    guard.synchronized_at_ms = snap.synchronized_at_ms.or(Some(snap.unix_time_ms));
                    guard.synchronized_mono_ns = Some(monotonic_ns().unwrap_or(0));
                    guard.persist_best_effort(self.state_path.as_deref());
                }
            }
            return Ok(json!({
                "schema": "miro-ego.clock-status.v1",
                "source": snap.source,
                "unix_time_ms": snap.unix_time_ms,
                "challenge": Value::Null,
                "expires_in_ms": 0,
                "applied": snap.applied,
                "boot_id": snap.boot_id,
                "synchronized_at_ms": snap.synchronized_at_ms,
                "age_seconds": snap.age_seconds,
            }));
        }

        check_capture_busy()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ApiError::internal("clock_poisoned", "clock state mutex poisoned"))?;
        guard.take_valid_challenge(challenge, principal_id, replace)?;

        // API-08: Never overwrite an NTP-disciplined clock with a client timestamp, even when
        // `replace == true`.
        let current_source = self.local_source_with_ntp_probe(&guard, &ntp_probe);
        let applied = if current_source != ClockSyncSource::Ntp
            && (!current_source.is_synchronized() || replace)
        {
            let sys_now = now_unix_ms() as i128;
            guard.offset_ms = (i128::from(unix_time_ms) - sys_now)
                .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
                as i64;
            guard.synced = true;
            guard.synchronized_at_ms = Some(unix_time_ms);
            guard.synchronized_mono_ns = Some(monotonic_ns().unwrap_or(0));
            guard.persist_best_effort(self.state_path.as_deref());
            true
        } else {
            false
        };
        let final_source = self.local_source_with_ntp_probe(&guard, &ntp_probe);
        let age_seconds = if applied {
            Some(0)
        } else {
            guard.age_seconds()
        };
        let current_unix_ms = if final_source == ClockSyncSource::Ntp {
            now_unix_ms()
        } else {
            guard.current_unix_ms()
        };
        Ok(json!({
            "schema": "miro-ego.clock-status.v1",
            "source": final_source.as_str(),
            "unix_time_ms": current_unix_ms,
            "challenge": Value::Null,
            "expires_in_ms": 0,
            "applied": applied,
            "boot_id": guard.boot_id,
            "synchronized_at_ms": guard.synchronized_at_ms,
            "age_seconds": age_seconds,
        }))
    }
}

impl ClockSyncProbe for ClockStateService {
    fn snapshot(&self) -> ClockSyncSnapshot {
        self.snapshot_with_ntp_probe(is_kernel_ntp_synchronized)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn clock_state_service_falls_back_to_run_dir_clock_state_json_on_rpc_failure() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let run_dir = std::env::temp_dir().join(format!(
            "miro-ego-cli-clock-fb-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&run_dir).unwrap();

        let boot_id = read_linux_boot_id();
        let doc = json!({
            "schema": miro_ego_network::clock::CLOCK_STATE_SCHEMA,
            "boot_id": boot_id,
            "synchronized_at_ms": 1_760_000_000_000_u64,
            "synchronized_mono_ns": 1_000_000_000_u64,
        });
        fs::write(
            run_dir.join("clock-state.json"),
            serde_json::to_vec(&doc).unwrap(),
        )
        .unwrap();

        let unreachable_sock = run_dir.join("missing-network.sock");
        let svc = ClockStateService::new(
            Some(run_dir.clone()),
            Some(NetworkRpcClient::new(&unreachable_sock).with_timeout(Duration::from_millis(50))),
            None,
            false,
        );

        let snap = svc.snapshot();
        assert_eq!(snap.source, ClockSyncSource::Client);
        assert_eq!(snap.boot_id, boot_id);
        assert_eq!(snap.synchronized_at_ms, Some(1_760_000_000_000));

        let status = svc.status_blocking("p1", false).unwrap();
        assert_eq!(status["source"], "client");
        assert_eq!(status["applied"], true);

        // Wrong boot_id must NOT be accepted!
        let stale_doc = json!({
            "schema": miro_ego_network::clock::CLOCK_STATE_SCHEMA,
            "boot_id": "00000000-0000-4000-8000-000000000000",
            "synchronized_at_ms": 1_760_000_000_000_u64,
            "synchronized_mono_ns": 1_000_000_000_u64,
        });
        fs::write(
            run_dir.join("clock-state.json"),
            serde_json::to_vec(&stale_doc).unwrap(),
        )
        .unwrap();
        let stale_snap = svc.snapshot();
        assert_eq!(stale_snap.source, ClockSyncSource::Unsynchronized);
        assert!(svc.status_blocking("p1", false).is_err());

        fs::remove_dir_all(run_dir).unwrap();
    }

    #[test]
    fn snapshot_reads_local_run_dir_and_ntp_without_touching_rpc_socket() {
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let run_dir = std::env::temp_dir().join(format!(
            "miro-ego-cli-clock-local-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&run_dir).unwrap();

        let sock_path = run_dir.join("counting.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let accepts = Arc::new(AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let accepts_bg = Arc::clone(&accepts);
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                if let Ok((_stream, _)) = listener.accept() {
                    accepts_bg.fetch_add(1, Ordering::SeqCst);
                } else {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });

        let boot_id = read_linux_boot_id();
        let svc = ClockStateService::new(
            Some(run_dir.clone()),
            Some(NetworkRpcClient::new(&sock_path).with_timeout(Duration::from_millis(200))),
            None,
            true,
        );

        // 1. Before sync & without NTP: local fast path returns Unsynchronized with 0 RPC calls.
        let s0 = svc.snapshot_with_ntp_probe(|| false);
        assert_eq!(s0.source, ClockSyncSource::Unsynchronized);
        assert_eq!(s0.boot_id, boot_id);
        assert_eq!(accepts.load(Ordering::SeqCst), 0);

        // 2. Write valid boot-scoped clock-state.json -> Client sync with 0 RPC calls.
        let doc = json!({
            "schema": miro_ego_network::clock::CLOCK_STATE_SCHEMA,
            "boot_id": boot_id,
            "synchronized_at_ms": 1_765_000_000_000_u64,
            "synchronized_mono_ns": 2_000_000_000_u64,
        });
        fs::write(
            run_dir.join("clock-state.json"),
            serde_json::to_vec(&doc).unwrap(),
        )
        .unwrap();
        let s1 = svc.snapshot_with_ntp_probe(|| false);
        assert_eq!(s1.source, ClockSyncSource::Client);
        assert_eq!(s1.synchronized_at_ms, Some(1_765_000_000_000));
        // Second call hits cached file bytes without re-parsing or hitting RPC.
        let s2 = svc.snapshot_with_ntp_probe(|| false);
        assert_eq!(s2.source, ClockSyncSource::Client);
        assert_eq!(s2.synchronized_at_ms, Some(1_765_000_000_000));
        assert_eq!(accepts.load(Ordering::SeqCst), 0);

        // 3. Client -> NTP transition: kernel NTP takes precedence immediately with 0 RPC calls.
        let s_ntp = svc.snapshot_with_ntp_probe(|| true);
        assert_eq!(s_ntp.source, ClockSyncSource::Ntp);
        assert_eq!(s_ntp.synchronized_at_ms, Some(1_765_000_000_000));
        assert_eq!(accepts.load(Ordering::SeqCst), 0);

        // 4. NTP -> Client transition if kernel loses NTP discipline: client state still valid!
        let s_back = svc.snapshot_with_ntp_probe(|| false);
        assert_eq!(s_back.source, ClockSyncSource::Client);
        assert_eq!(accepts.load(Ordering::SeqCst), 0);

        stop.store(true, Ordering::Release);
        let _ = handle.join();
        fs::remove_dir_all(run_dir).unwrap();
    }

    #[test]
    fn snapshot_caches_rpc_sync_when_run_dir_is_absent_and_updates_on_sync_blocking() {
        use miro_ego_network::{
            AuthoritativeNetworkController, CommandOutput, CommandRunner, ControllerConfig,
            MockSystemClockBackend, NetworkResult, NetworkRpcServer, NetworkStateStore,
            NmcliBackend, RpcServerConfig,
        };
        use std::sync::Arc;

        struct EmptyRunner;
        impl CommandRunner for EmptyRunner {
            fn run(
                &self,
                _program: &str,
                _args: &[&str],
                _timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-cli-clock-rpc-cache-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("profiles")).unwrap();
        fs::create_dir_all(root.join("net-run")).unwrap();

        let sock = root.join("net.sock");
        let mock_clock = Arc::new(MockSystemClockBackend::new(
            "22222222-3333-4444-8555-666666666666",
            1_764_000_000_000,
            10_000_000_000,
        ));
        let backend = NmcliBackend::new(
            Arc::new(EmptyRunner),
            root.join("profiles"),
            "wlan0",
            "eth0",
        );
        let state = NetworkStateStore::open_or_init(root.join("state.json")).unwrap();
        let ctrl = Arc::new(
            AuthoritativeNetworkController::new(
                backend,
                state,
                ControllerConfig::new("rdk-x5-clk-cache", root.join("net-run"))
                    .with_clock_backend(mock_clock),
            )
            .unwrap(),
        );
        let server =
            NetworkRpcServer::bind(&sock, Arc::clone(&ctrl), RpcServerConfig::default()).unwrap();

        // Construct ClockStateService WITHOUT run_dir so snapshot falls back to RPC until synced.
        let svc = ClockStateService::new(
            None,
            Some(NetworkRpcClient::new(&sock).with_timeout(Duration::from_secs(2))),
            Some(NetworkRpcClient::new(&sock).with_timeout(Duration::from_secs(2))),
            false,
        );

        assert_eq!(svc.snapshot().source, ClockSyncSource::Unsynchronized);

        // Sync via `status_blocking` + `sync_blocking` -> populates in-memory boot cache.
        let st = svc.status_blocking("p1", false).unwrap();
        let challenge = st["challenge"].as_str().unwrap();
        let synced = svc
            .sync_blocking("p1", challenge, 1_764_500_000_000, false, || Ok(()))
            .unwrap();
        assert_eq!(synced["source"], "client");

        // Shut down RPC server completely -> `snapshot()` must still return cached `Client` sync
        // purely from in-memory cache with zero RPC!
        server.shutdown();
        let cached_snap = svc.snapshot();
        assert_eq!(cached_snap.source, ClockSyncSource::Client);
        assert_eq!(cached_snap.boot_id, "22222222-3333-4444-8555-666666666666");
        assert_eq!(cached_snap.synchronized_at_ms, Some(1_764_500_000_000));

        // Also test a second ClockStateService without `run_dir` where sync happens externally on
        // the server: `snapshot()` falls back to RPC once, caches the synced result, and continues
        // serving it from memory even after the server shuts down.
        let sock2 = root.join("net2.sock");
        let server2 =
            NetworkRpcServer::bind(&sock2, Arc::clone(&ctrl), RpcServerConfig::default()).unwrap();
        let svc2 = ClockStateService::new(
            None,
            Some(NetworkRpcClient::new(&sock2).with_timeout(Duration::from_secs(2))),
            None,
            false,
        );
        let fallback_snap = svc2.snapshot();
        assert_eq!(fallback_snap.source, ClockSyncSource::Client);
        assert_eq!(fallback_snap.synchronized_at_ms, Some(1_764_500_000_000));
        server2.shutdown();
        let cached_after_fallback = svc2.snapshot();
        assert_eq!(cached_after_fallback.source, ClockSyncSource::Client);
        assert_eq!(
            cached_after_fallback.boot_id,
            "22222222-3333-4444-8555-666666666666"
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn snapshot_falls_back_to_rpc_when_clock_state_file_is_permission_denied() {
        use miro_ego_network::{
            AuthoritativeNetworkController, CommandOutput, CommandRunner, ControllerConfig,
            MockSystemClockBackend, NetworkResult, NetworkRpcServer, NetworkStateStore,
            NmcliBackend, RpcServerConfig,
        };
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;

        struct EmptyRunner;
        impl CommandRunner for EmptyRunner {
            fn run(
                &self,
                _program: &str,
                _args: &[&str],
                _timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-cli-clock-eacces-{}-{unique}",
            std::process::id()
        ));
        let profiles_dir = root.join("profiles");
        let server_run_dir = root.join("server-run");
        let client_run_dir = root.join("client-run");
        for dir in [&profiles_dir, &server_run_dir, &client_run_dir] {
            fs::create_dir_all(dir).unwrap();
        }

        let boot_id = read_linux_boot_id();
        let sock = root.join("net.sock");
        let mock_clock = Arc::new(MockSystemClockBackend::new(
            &boot_id,
            1_766_000_000_000,
            10_000_000_000,
        ));
        let backend = NmcliBackend::new(Arc::new(EmptyRunner), &profiles_dir, "wlan0", "eth0");
        let state = NetworkStateStore::open_or_init(root.join("state.json")).unwrap();
        let ctrl = Arc::new(
            AuthoritativeNetworkController::new(
                backend,
                state,
                ControllerConfig::new("rdk-x5-clk-eacces", &server_run_dir)
                    .with_clock_backend(mock_clock),
            )
            .unwrap(),
        );
        // Perform a real client clock sync on the privileged controller.
        let synced = ctrl.clock_sync(1_766_123_456_000, false).unwrap();
        assert_eq!(synced.source, "client");
        let server =
            NetworkRpcServer::bind(&sock, Arc::clone(&ctrl), RpcServerConfig::default()).unwrap();

        // Point `ClockStateService` at a separate `client_run_dir` containing an unreadable
        // `clock-state.json` (or unreadable directory / non-regular symlink to trigger IO error
        // even if executed as root).
        let clock_file = client_run_dir.join("clock-state.json");
        fs::write(&clock_file, b"{}").unwrap();
        // SAFETY: `geteuid` has no preconditions.
        let running_as_root = unsafe { libc::geteuid() == 0 };
        if running_as_root {
            // Root ignores `0o000`, so replace with a directory (open/fstat fails with non-NotFound
            // IO error) to still verify unreadable-file RPC fallback deterministically.
            fs::remove_file(&clock_file).unwrap();
            fs::create_dir(&clock_file).unwrap();
        } else {
            fs::set_permissions(&clock_file, fs::Permissions::from_mode(0o000)).unwrap();
            assert_eq!(
                fs::read(&clock_file).unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }

        let svc = ClockStateService::new(
            Some(client_run_dir.clone()),
            Some(NetworkRpcClient::new(&sock).with_timeout(Duration::from_secs(2))),
            None,
            false,
        );

        // Must NOT falsely return `Unsynchronized`; must fall back to RPC and cache `Client` sync.
        let snap = svc.snapshot_with_ntp_probe(|| false);
        assert_eq!(snap.source, ClockSyncSource::Client);
        assert_eq!(snap.boot_id, boot_id);
        assert_eq!(snap.synchronized_at_ms, Some(1_766_123_456_000));

        // After RPC stops while `clock-state.json` is still unreadable, `status_blocking()` must
        // fall back to the cached boot-scoped RPC sync instead of failing.
        server.shutdown();
        let status = svc.status_blocking("p1", false).unwrap();
        assert_eq!(status["source"], "client");
        assert_eq!(status["boot_id"], boot_id);
        assert_eq!(status["synchronized_at_ms"], 1_766_123_456_000_u64);

        if !running_as_root {
            let _ = fs::set_permissions(&clock_file, fs::Permissions::from_mode(0o644));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn snapshot_prefers_updated_clock_state_file_and_status_falls_back_when_run_dir_is_none() {
        use miro_ego_network::{
            AuthoritativeNetworkController, CommandOutput, CommandRunner, ControllerConfig,
            MockSystemClockBackend, NetworkResult, NetworkRpcServer, NetworkStateStore,
            NmcliBackend, RpcServerConfig,
        };
        use std::sync::Arc;

        struct EmptyRunner;
        impl CommandRunner for EmptyRunner {
            fn run(
                &self,
                _program: &str,
                _args: &[&str],
                _timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-cli-clock-update-{}-{unique}",
            std::process::id()
        ));
        let profiles_dir = root.join("profiles");
        let run_dir = root.join("run");
        for dir in [&profiles_dir, &run_dir] {
            fs::create_dir_all(dir).unwrap();
        }
        let boot_id = read_linux_boot_id();
        let sock = root.join("net.sock");
        let mock_clock = Arc::new(MockSystemClockBackend::new(
            &boot_id,
            1_766_000_000_000,
            10_000_000_000,
        ));
        let backend = NmcliBackend::new(Arc::new(EmptyRunner), &profiles_dir, "wlan0", "eth0");
        let state = NetworkStateStore::open_or_init(root.join("state.json")).unwrap();
        let ctrl = Arc::new(
            AuthoritativeNetworkController::new(
                backend,
                state,
                ControllerConfig::new("rdk-x5-clk-upd", &run_dir).with_clock_backend(mock_clock),
            )
            .unwrap(),
        );
        ctrl.clock_sync(1_766_100_000_000, false).unwrap();
        let server =
            NetworkRpcServer::bind(&sock, Arc::clone(&ctrl), RpcServerConfig::default()).unwrap();

        // 1. `run_dir = Some(...)`: initial status_blocking populates `cached_rpc_sync` (t1),
        //    then an out-of-band `clock_sync(t2, replace=true)` updates `clock-state.json`.
        //    `snapshot()` MUST observe `t2` instead of returning stale `cached_rpc_sync` (`t1`).
        let svc_with_dir = ClockStateService::new(
            Some(run_dir.clone()),
            Some(NetworkRpcClient::new(&sock).with_timeout(Duration::from_secs(2))),
            None,
            false,
        );
        let st1 = svc_with_dir.status_blocking("p1", false).unwrap();
        assert_eq!(st1["synchronized_at_ms"], 1_766_100_000_000_u64);

        ctrl.clock_sync(1_766_200_000_000, true).unwrap();
        let snap2 = svc_with_dir.snapshot_with_ntp_probe(|| false);
        assert_eq!(snap2.source, ClockSyncSource::Client);
        assert_eq!(snap2.synchronized_at_ms, Some(1_766_200_000_000));

        // 2. `run_dir = None`: once RPC caches sync, `status_blocking()` must fall back to
        //    `cached_rpc_sync` after the RPC server stops instead of returning 503.
        let svc_no_dir = ClockStateService::new(
            None,
            Some(NetworkRpcClient::new(&sock).with_timeout(Duration::from_secs(2))),
            None,
            false,
        );
        let st_ok = svc_no_dir.status_blocking("p1", false).unwrap();
        assert_eq!(st_ok["synchronized_at_ms"], 1_766_200_000_000_u64);
        server.shutdown();
        let st_fb = svc_no_dir.status_blocking("p1", false).unwrap();
        assert_eq!(st_fb["source"], "client");
        assert_eq!(st_fb["synchronized_at_ms"], 1_766_200_000_000_u64);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn clock_sync_enforces_exclusive_network_operation_lock_and_preserves_ntp() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-cli-clock-api08-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();

        let svc = ClockStateService::new(Some(root.clone()), None, None, true);
        let inspect = svc.status_blocking("op-1", true).unwrap();
        let challenge = inspect["challenge"].as_str().unwrap().to_owned();

        // 1. Hold shared `network-operation.lock` (`LOCK_SH`, simulating active capture) ->
        //    `sync_blocking` MUST fail closed with 409 `capture_active` WITHOUT burning challenge!
        let shared_lock = acquire_network_operation_lock(&root, LockMode::Shared, true).unwrap();
        let err = svc
            .sync_blocking_with_ntp_probe(
                "op-1",
                &challenge,
                1_766_500_000_000,
                true,
                || Ok(()),
                || false,
            )
            .unwrap_err();
        assert_eq!(err.status_code, 409);
        assert_eq!(err.code, "capture_active");
        drop(shared_lock);

        // 2. With kernel NTP synchronized (`ntp_probe == true`), even `replace = true` MUST NOT
        //    overwrite `ClockSyncSource::Ntp` with `Client` (`applied == false`, `source == "ntp"`).
        let ntp_res = svc
            .sync_blocking_with_ntp_probe(
                "op-1",
                &challenge,
                1_766_500_000_000,
                true,
                || Ok(()),
                || true,
            )
            .unwrap();
        assert_eq!(ntp_res["source"], "ntp");
        assert_eq!(ntp_res["applied"], false);

        // 3. When kernel NTP is unsynchronized (`ntp_probe == false`), client sync applies cleanly.
        let inspect2 = svc.status_blocking("op-1", true).unwrap();
        let ch2 = inspect2["challenge"].as_str().unwrap().to_owned();
        let cli_res = svc
            .sync_blocking_with_ntp_probe(
                "op-1",
                &ch2,
                1_766_500_000_000,
                false,
                || Ok(()),
                || false,
            )
            .unwrap();
        assert_eq!(cli_res["source"], "client");
        assert_eq!(cli_res["applied"], true);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn standalone_ntp_status_reports_applied_false_matching_web_ui() {
        // R2-API-04: In standalone mode (`network_probe_client = None`) with kernel NTP active,
        // `status_blocking` must emit `source == "ntp"` and `applied == false` so Web UI's
        // `validateClockStatus` (`doc.applied && doc.source !== "client"`) accepts it.
        let svc = ClockStateService::new(None, None, None, true);
        let st = svc
            .status_blocking_with_ntp_probe("op-1", false, true, || true)
            .unwrap();
        assert_eq!(st["source"], "ntp");
        assert_eq!(st["applied"], false);
        assert!(st["unix_time_ms"].as_u64().unwrap() > 0);
        assert!(st["challenge"].is_null());

        let st_inspect = svc
            .status_blocking_with_ntp_probe("op-1", true, true, || true)
            .unwrap();
        assert_eq!(st_inspect["source"], "ntp");
        assert_eq!(st_inspect["applied"], false);
        assert_eq!(st_inspect["challenge"].as_str().unwrap().len(), 32);
    }

    #[test]
    fn clock_challenges_isolate_readonly_callers_and_prevent_cross_principal_eviction() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-cli-clock-r2-08-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();

        let svc = ClockStateService::new(Some(root.clone()), None, None, false);

        // 1. Operator `op-1` obtains a write-capable challenge.
        let op1_status = svc
            .status_blocking_for_principal("op-1", false, true)
            .unwrap();
        let op1_challenge = op1_status["challenge"].as_str().unwrap().to_owned();

        // 2. Read-only caller (`can_sync = false`) floods 100 status/inspect requests:
        //    must receive valid tokens without touching or evicting stored challenges.
        for _ in 0..100 {
            let ro = svc
                .status_blocking_for_principal("viewer-ro", true, false)
                .unwrap();
            assert_eq!(ro["challenge"].as_str().unwrap().len(), 32);
        }
        assert_eq!(svc.inner.lock().unwrap().challenges.len(), 1);

        // 3. Another write-capable operator (`op-2`) floods 100 challenges: fair max-holder-first
        //    eviction must evict `op-2`'s own oldest challenges and preserve `op-1`'s challenge!
        for _ in 0..100 {
            let _ = svc
                .status_blocking_for_principal("op-2", false, true)
                .unwrap();
        }
        assert_eq!(
            svc.inner.lock().unwrap().challenges.len(),
            MAX_CLOCK_CHALLENGES
        );

        // `op-1`'s challenge must still be valid and accepted by `sync_blocking`!
        let sync_res = svc
            .sync_blocking_with_ntp_probe(
                "op-1",
                &op1_challenge,
                1_766_500_000_000,
                false,
                || Ok(()),
                || false,
            )
            .unwrap();
        assert_eq!(sync_res["source"], "client");
        assert_eq!(sync_res["applied"], true);

        fs::remove_dir_all(root).unwrap();
    }
}
