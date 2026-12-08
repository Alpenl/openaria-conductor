//! Authoritative network controller, transaction state machine, rescue hotspot failover,
//! watchdog-mode evaluator, and ephemeral single-use Wi-Fi credential store.

use crate::clock::{
    ClockStatusSnapshot, LinuxSystemClockBackend, SystemClockBackend, evaluate_clock_status,
    execute_clock_sync,
};
use crate::mdns::{
    AVAHI_SERVICE_FILENAME, AvahiServiceRecord, DEFAULT_AVAHI_SERVICES_DIR, DEFAULT_MDNS_PORT,
    MdnsScheme, is_valid_device_label,
};
use crate::nmcli::{
    DEFAULT_ACTIVATION_WAIT_SECS, DEFAULT_HOTSPOT_IPV4_CIDR, KernelNetworkFingerprint,
    LinuxKernelNetworkFingerprintProbe, NetworkFingerprintProbe, NmcliBackend,
    ObservedDefaultRoute, ObservedNetworkState, ProfileSpec, RESCUE_HOTSPOT_PSK_FILENAME,
    RescueHotspotInfo, StaticIpv4Config, WifiScanEntry, WifiSecurity, derive_rescue_identity,
    managed_profile_name, validate_wifi_psk, validate_wifi_ssid,
};
use crate::state::{
    CredentialState, DesiredEthernet, DesiredMode, DesiredState, EthernetAddressing,
    NetworkDeviceDeadline, NetworkStateStore, NetworkTransaction, PersistedNetworkState,
    RecoveryAction, RetainedCandidate, StateSnapshot, TransactionError, TransactionOperation,
    TransactionReceipt, TransactionStage, TransactionStatus, TransactionUpdate, TransactionWindow,
    format_utc_iso8601, utc_now_iso8601,
};
use crate::{NetworkController, NetworkError, NetworkResult, StationCredentials, WifiStatus};
use miro_ego_core::ids::{hex_encode, new_uuid_v4};
use miro_ego_core::locks::{FlockGuard, LockMode, acquire_network_operation_lock};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const NETWORK_CONTROLLER_STATUS_SCHEMA: &str = "miro-ego.network-controller-status.v1";
pub const NETWORK_SCAN_SCHEMA: &str = "miro-ego.network-scan.v1";
pub const NETWORK_CREDENTIAL_RECEIPT_SCHEMA: &str = "miro-ego.network-credential-receipt.v1";
pub const DEFAULT_CREDENTIAL_TTL_SECS: u64 = 60;
pub const MAX_CREDENTIAL_STORE_ENTRIES: usize = 32;
const CONTROLLER_OBSERVED_CACHE_TTL: Duration = Duration::from_millis(300);
const CONTROLLER_FINGERPRINT_CACHE_SAFETY_TTL: Duration = Duration::from_secs(15);

/// Watchdog mode decision consumed by `/usr/local/sbin/miro-ego-wifi-watchdog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchdogMode {
    #[serde(rename = "wifi-client")]
    WifiClient,
    #[serde(rename = "hotspot")]
    Hotspot,
    #[serde(rename = "ethernet-dhcp")]
    EthernetDhcp,
    #[serde(rename = "ethernet-static")]
    EthernetStatic,
    #[serde(rename = "defer")]
    Defer,
}

impl WatchdogMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WifiClient => "wifi-client",
            Self::Hotspot => "hotspot",
            Self::EthernetDhcp => "ethernet-dhcp",
            Self::EthernetStatic => "ethernet-static",
            Self::Defer => "defer",
        }
    }
}

impl fmt::Display for WatchdogMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Evaluate `watchdog-mode` from an authoritative state snapshot.
///
/// Mirrors the `miro-ego-wifi-watchdog` contract:
/// - `hotspot`, `ethernet-dhcp`, `ethernet-static` are returned directly.
/// - `wifi-client` returns `defer` whenever a transaction is active OR the latest transaction
///   ended in `rescued`/`failed` so the watchdog does not tear down the rescue AP.
pub fn compute_watchdog_mode(snapshot: &StateSnapshot) -> WatchdogMode {
    match snapshot.desired.mode {
        DesiredMode::Hotspot => WatchdogMode::Hotspot,
        DesiredMode::EthernetDhcp => WatchdogMode::EthernetDhcp,
        DesiredMode::EthernetStatic => WatchdogMode::EthernetStatic,
        DesiredMode::WifiClient => {
            if !snapshot.verified || snapshot.transaction.current.is_some() {
                return WatchdogMode::Defer;
            }
            if let Some(latest) = &snapshot.transaction.latest {
                if matches!(
                    latest.status,
                    TransactionStatus::Rescued | TransactionStatus::Failed
                ) {
                    return WatchdogMode::Defer;
                }
            }
            WatchdogMode::WifiClient
        }
    }
}

/// Receipt returned when storing a short-lived single-use Wi-Fi passphrase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialReceipt {
    pub schema: String,
    pub credential_ref: String,
    pub issued_at: String,
    pub expires_at: String,
    pub ttl_seconds: u64,
    pub single_use: bool,
}

struct StoredCredential {
    owner_principal: Option<String>,
    passphrase: Option<String>,
    expires_at: Instant,
}

impl Drop for StoredCredential {
    fn drop(&mut self) {
        if let Some(ref mut secret) = self.passphrase {
            crate::zeroize_string(secret);
        }
    }
}

/// In-memory ephemeral single-use credential vault (passphrases never hit disk).
pub struct EphemeralCredentialStore {
    ttl: Duration,
    entries: Mutex<HashMap<String, StoredCredential>>,
}

impl EphemeralCredentialStore {
    pub fn new(ttl_seconds: u64) -> Self {
        let clamped = ttl_seconds.clamp(1, 120);
        Self {
            ttl: Duration::from_secs(clamped),
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn issue(&self, passphrase: &str) -> NetworkResult<CredentialReceipt> {
        self.issue_inner(None, passphrase)
    }

    /// Issue a principal-bound single-use `credential_ref` that can only be consumed by
    /// `principal_id`.
    pub fn issue_for_principal(
        &self,
        principal_id: &str,
        passphrase: &str,
    ) -> NetworkResult<CredentialReceipt> {
        let valid_principal = (1..=128).contains(&principal_id.len())
            && principal_id.bytes().all(|b| (0x21..=0x7E).contains(&b));
        if !valid_principal {
            return Err(NetworkError::Invalid {
                message: "request_invalid: principal_id must be 1..=128 visible ASCII characters"
                    .to_owned(),
            });
        }
        self.issue_inner(Some(principal_id.to_owned()), passphrase)
    }

    fn issue_inner(
        &self,
        owner_principal: Option<String>,
        passphrase: &str,
    ) -> NetworkResult<CredentialReceipt> {
        validate_wifi_psk(passphrase)?;
        let now_inst = Instant::now();
        let mut map = self.entries.lock().map_err(|_| NetworkError::Backend {
            message: "credential store mutex poisoned".to_owned(),
        })?;
        map.retain(|_, v| v.expires_at > now_inst);
        let unconsumed_count = map.values().filter(|v| v.passphrase.is_some()).count();
        if unconsumed_count >= MAX_CREDENTIAL_STORE_ENTRIES {
            return Err(NetworkError::Busy {
                message: "credential_store_full: too many pending credentials".to_owned(),
            });
        }
        if map.len() >= MAX_CREDENTIAL_STORE_ENTRIES.saturating_mul(2) {
            if let Some(oldest_used_key) = map
                .iter()
                .filter(|(_, v)| v.passphrase.is_none())
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_used_key);
            }
        }
        let credential_ref = format!("cred-{}", new_uuid_v4().replace('-', ""));
        map.insert(
            credential_ref.clone(),
            StoredCredential {
                owner_principal,
                passphrase: Some(passphrase.to_owned()),
                expires_at: now_inst + self.ttl,
            },
        );
        let now_secs = miro_ego_core::sys::clock::realtime_ns()
            .map(|ns| ns / 1_000_000_000)
            .unwrap_or(0);
        let ttl_secs = self.ttl.as_secs();
        Ok(CredentialReceipt {
            schema: NETWORK_CREDENTIAL_RECEIPT_SCHEMA.to_owned(),
            credential_ref,
            issued_at: format_utc_iso8601(now_secs),
            expires_at: format_utc_iso8601(now_secs.saturating_add(ttl_secs)),
            ttl_seconds: ttl_secs,
            single_use: true,
        })
    }

    /// Consume an unscoped single-use credential reference.
    pub fn consume(&self, credential_ref: &str) -> NetworkResult<String> {
        self.consume_inner(None, credential_ref)
    }

    /// Consume a single-use credential reference bound to `principal_id`.
    pub fn consume_for_principal(
        &self,
        principal_id: &str,
        credential_ref: &str,
    ) -> NetworkResult<String> {
        self.consume_inner(Some(principal_id), credential_ref)
    }

    fn consume_inner(
        &self,
        principal_id: Option<&str>,
        credential_ref: &str,
    ) -> NetworkResult<String> {
        let now_inst = Instant::now();
        let mut map = self.entries.lock().map_err(|_| NetworkError::Backend {
            message: "credential store mutex poisoned".to_owned(),
        })?;
        let Some(entry) = map.get_mut(credential_ref) else {
            return Err(NetworkError::Invalid {
                message: "credential_ref_invalid: credential reference is unknown".to_owned(),
            });
        };
        if entry.expires_at <= now_inst {
            map.remove(credential_ref);
            return Err(NetworkError::Invalid {
                message: "credential_ref_expired: credential reference has expired".to_owned(),
            });
        }
        if let Some(owner) = &entry.owner_principal {
            if principal_id != Some(owner.as_str()) {
                return Err(NetworkError::Invalid {
                    message:
                        "credential_ref_not_allowed: credential reference belongs to another principal"
                            .to_owned(),
                });
            }
        }
        let Some(passphrase) = entry.passphrase.take() else {
            return Err(NetworkError::Invalid {
                message: "credential_ref_already_used: credential reference was already consumed"
                    .to_owned(),
            });
        };
        Ok(passphrase)
    }

    pub fn clear(&self) {
        if let Ok(mut map) = self.entries.lock() {
            map.clear();
        }
    }
}

/// Desired Wi-Fi client specification for `apply` requests (uses opaque `credential_ref`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyWifiClient {
    pub ssid: String,
    pub security: WifiSecurity,
    #[serde(default)]
    pub credential_ref: Option<String>,
}

/// Desired target state submitted to `apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyDesiredState {
    pub mode: DesiredMode,
    #[serde(default)]
    pub wifi_client: Option<ApplyWifiClient>,
    #[serde(default)]
    pub ethernet: Option<DesiredEthernet>,
}

/// Authoritative mutation capability projection matching OpenAPI `NetworkMutationCapability`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationCapability {
    pub enabled: bool,
    pub disabled_reason: Option<String>,
    pub operations: Vec<String>,
    pub idempotency_key_required: bool,
    pub secret_handling: String,
    pub active_state_policy: String,
}

impl MutationCapability {
    pub fn enabled_default() -> Self {
        Self {
            enabled: true,
            disabled_reason: None,
            operations: vec!["apply".to_owned(), "retry".to_owned(), "forget".to_owned()],
            idempotency_key_required: true,
            secret_handling: "opaque_credential_reference_only".to_owned(),
            active_state_policy: "idle_only".to_owned(),
        }
    }
}

/// Secret-free controller status returned by RPC `status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControllerStatus {
    pub schema: String,
    pub authority_epoch: String,
    pub source_revision: u64,
    pub saved: bool,
    pub verified: bool,
    pub desired: DesiredState,
    #[serde(default)]
    pub rescue_ssid: Option<String>,
    #[serde(default)]
    pub observed: ObservedNetworkState,
    pub transaction: TransactionWindow,
    pub capability: MutationCapability,
}

/// Redacted Wi-Fi scan response matching OpenAPI `NetworkScanResult`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanResponse {
    pub schema: String,
    pub authority_epoch: String,
    pub source_revision: u64,
    pub scanned_at: String,
    pub networks: Vec<WifiScanEntry>,
}

/// Outcome of an authoritative mutation (`apply`, `retry`, `forget`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MutationOutcome {
    pub receipt: TransactionReceipt,
    pub replayed: bool,
    pub final_status: TransactionStatus,
}

/// Configuration for [`AuthoritativeNetworkController`].
#[derive(Clone)]
pub struct ControllerConfig {
    pub device_id: String,
    pub run_dir: PathBuf,
    pub avahi_dir: Option<PathBuf>,
    pub mdns_port: u16,
    pub mdns_scheme: MdnsScheme,
    pub activation_wait_secs: u64,
    pub mdns_hostname: Option<String>,
    pub device_label: Option<String>,
    pub synchronous_mutations: bool,
    pub clock_backend: Option<Arc<dyn SystemClockBackend>>,
    pub fingerprint_probe: Option<Arc<dyn NetworkFingerprintProbe>>,
    pub observed_cache_safety_ttl: Option<Duration>,
}

impl fmt::Debug for ControllerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControllerConfig")
            .field("device_id", &self.device_id)
            .field("run_dir", &self.run_dir)
            .field("avahi_dir", &self.avahi_dir)
            .field("mdns_port", &self.mdns_port)
            .field("mdns_scheme", &self.mdns_scheme)
            .field("activation_wait_secs", &self.activation_wait_secs)
            .field("mdns_hostname", &self.mdns_hostname)
            .field("device_label", &self.device_label)
            .field("synchronous_mutations", &self.synchronous_mutations)
            .field("has_custom_clock_backend", &self.clock_backend.is_some())
            .field(
                "has_custom_fingerprint_probe",
                &self.fingerprint_probe.is_some(),
            )
            .field("observed_cache_safety_ttl", &self.observed_cache_safety_ttl)
            .finish()
    }
}

impl ControllerConfig {
    pub fn new(device_id: impl Into<String>, run_dir: impl Into<PathBuf>) -> Self {
        Self {
            device_id: device_id.into(),
            run_dir: run_dir.into(),
            avahi_dir: None,
            mdns_port: DEFAULT_MDNS_PORT,
            mdns_scheme: MdnsScheme::Http,
            activation_wait_secs: DEFAULT_ACTIVATION_WAIT_SECS,
            mdns_hostname: None,
            device_label: None,
            synchronous_mutations: false,
            clock_backend: None,
            fingerprint_probe: None,
            observed_cache_safety_ttl: None,
        }
    }

    /// Configure mutations (`apply`, `retry`, `forget`) to wait synchronously for terminal
    /// completion instead of returning `Accepted` while the worker runs in the background.
    pub fn with_synchronous_mutations(mut self, synchronous: bool) -> Self {
        self.synchronous_mutations = synchronous;
        self
    }

    pub fn with_mdns_hostname(mut self, hostname: impl Into<String>) -> Self {
        self.mdns_hostname = Some(hostname.into());
        self
    }

    /// Configure a custom Avahi mDNS instance label (matching `device.device_label` in
    /// `device.json`) so network controller Avahi refreshes preserve it instead of resetting to
    /// `Miro-Ego on %h`.
    pub fn with_device_label(mut self, label: impl Into<String>) -> Self {
        self.device_label = Some(label.into());
        self
    }

    pub fn with_clock_backend(mut self, backend: Arc<dyn SystemClockBackend>) -> Self {
        self.clock_backend = Some(backend);
        self
    }

    /// Inject a custom zero-fork [`NetworkFingerprintProbe`] for validating cached observed
    /// network snapshots (defaults automatically to [`LinuxKernelNetworkFingerprintProbe`] when
    /// backed by [`crate::nmcli::SystemCommandRunner`]).
    pub fn with_fingerprint_probe(mut self, probe: Arc<dyn NetworkFingerprintProbe>) -> Self {
        self.fingerprint_probe = Some(probe);
        self
    }

    /// Override the safety TTL used when a [`NetworkFingerprintProbe`] validates steady-state
    /// cached observations (defaults to 15 seconds).
    pub fn with_observed_cache_safety_ttl(mut self, ttl: Duration) -> Self {
        self.observed_cache_safety_ttl = Some(ttl);
        self
    }
}

enum BackgroundTask {
    RescueCommit {
        tx_id: String,
    },
    CandidateActivation {
        tx_id: String,
        profile_name: String,
        spec: Box<ProfileSpec>,
        desired: Box<DesiredState>,
    },
    Forget {
        tx_id: String,
    },
}

struct WorkerSync {
    state: Mutex<WorkerState>,
    idle_cv: Condvar,
    response_flushed_cv: Condvar,
}

struct WorkerState {
    active: bool,
    response_flushed: bool,
    handle: Option<JoinHandle<()>>,
}

impl WorkerSync {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(WorkerState {
                active: false,
                response_flushed: false,
                handle: None,
            }),
            idle_cv: Condvar::new(),
            response_flushed_cv: Condvar::new(),
        })
    }
}

struct CachedObservedStatus {
    observed_at: Instant,
    source_revision: u64,
    rescue_ssid: Option<String>,
    fingerprint: Option<KernelNetworkFingerprint>,
    steady: bool,
    observed: ObservedNetworkState,
}

#[derive(Default)]
struct ObservedCacheState {
    epoch: u64,
    entry: Option<CachedObservedStatus>,
}

fn is_steady_observed_state(observed: &ObservedNetworkState) -> bool {
    let all_unavailable = observed.ap.state == "unavailable"
        && observed.wifi_client.state == "unavailable"
        && observed.wired.state == "unavailable"
        && observed.devices.is_empty();
    if all_unavailable {
        return false;
    }
    if observed.ap.state == "starting"
        || observed.wifi_client.state == "connecting"
        || observed.wired.state == "connecting"
    {
        return false;
    }
    !observed
        .devices
        .iter()
        .any(|d| matches!(d.state.as_str(), "connecting" | "disconnecting"))
}

struct ControllerCore {
    backend: NmcliBackend,
    state: NetworkStateStore,
    credentials: EphemeralCredentialStore,
    clock: Arc<dyn SystemClockBackend>,
    clock_lock: Mutex<()>,
    config: ControllerConfig,
    rescue_info: Mutex<Option<RescueHotspotInfo>>,
    observed_refresh_lock: Mutex<()>,
    observed_cache: Mutex<ObservedCacheState>,
    fingerprint_probe: Option<Arc<dyn NetworkFingerprintProbe>>,
    fingerprint_cache_safety_ttl: Duration,
    worker: Arc<WorkerSync>,
}

struct NetworkWorkerDropGuard {
    core: Arc<ControllerCore>,
    held_lock: Option<FlockGuard>,
    completed_cleanly: bool,
}

impl Drop for NetworkWorkerDropGuard {
    fn drop(&mut self) {
        if !self.completed_cleanly {
            let _ = self
                .core
                .state
                .recover_interrupted_transaction(false, utc_now_iso8601());
        }
        // Release `network-operation.lock` BEFORE clearing `wguard.active` and
        // notifying `idle_cv` so waking callers never hit `LockBusy` while
        // `is_busy() == false` (which `map_lock_error` would misreport as `capture_active`).
        drop(self.held_lock.take());
        let mut wguard = self
            .core
            .worker
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        wguard.active = false;
        self.core.invalidate_observed_cache();
        self.core.worker.idle_cv.notify_all();
    }
}

/// Authoritative privileged network controller coordinating `nmcli`, bounded state,
/// rescue hotspot failover, and `network-operation.lock`.
pub struct AuthoritativeNetworkController {
    core: Arc<ControllerCore>,
}

impl AuthoritativeNetworkController {
    pub fn new(
        mut backend: NmcliBackend,
        state: NetworkStateStore,
        mut config: ControllerConfig,
    ) -> NetworkResult<Self> {
        backend.validate_interfaces()?;
        let default_psk_path = state
            .path()
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(&config.run_dir)
            .join(RESCUE_HOTSPOT_PSK_FILENAME);
        backend.set_rescue_psk_path_if_unset(default_psk_path);
        let clock = config
            .clock_backend
            .take()
            .unwrap_or_else(|| Arc::new(LinuxSystemClockBackend::new()));
        let fingerprint_probe = config.fingerprint_probe.take().or_else(|| {
            backend.is_system_runner().then(|| {
                Arc::new(LinuxKernelNetworkFingerprintProbe::new(
                    backend.wifi_interface(),
                    backend.ethernet_interface(),
                    backend.profile_dir(),
                    backend.runtime_profile_dir(),
                )) as Arc<dyn NetworkFingerprintProbe>
            })
        });
        let fingerprint_cache_safety_ttl = config
            .observed_cache_safety_ttl
            .unwrap_or(CONTROLLER_FINGERPRINT_CACHE_SAFETY_TTL);
        let controller = Self {
            core: Arc::new(ControllerCore {
                backend,
                state,
                credentials: EphemeralCredentialStore::new(DEFAULT_CREDENTIAL_TTL_SECS),
                clock,
                clock_lock: Mutex::new(()),
                config,
                rescue_info: Mutex::new(None),
                observed_refresh_lock: Mutex::new(()),
                observed_cache: Mutex::new(ObservedCacheState::default()),
                fingerprint_probe,
                fingerprint_cache_safety_ttl,
                worker: WorkerSync::new(),
            }),
        };
        controller.ensure_rescue_hotspot(true)?;
        // Perform startup recovery & link reconciliation; if physical radio hardware is
        // temporarily absent at boot, interrupted transactions are still settled cleanly
        // while keeping the RPC socket available.
        if let Err(err) = controller.reconcile_startup() {
            eprintln!("miro-ego-network: startup reconciliation failed: {err}");
        }
        Ok(controller)
    }

    pub fn backend(&self) -> &NmcliBackend {
        &self.core.backend
    }

    pub fn state_store(&self) -> &NetworkStateStore {
        &self.core.state
    }

    /// Inspect privileged OS clock status (`adjtimex`, `boot_id`, `<run_dir>/clock-state.json`).
    pub fn clock_status(&self) -> NetworkResult<ClockStatusSnapshot> {
        let _guard = self
            .core
            .clock_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        evaluate_clock_status(self.core.clock.as_ref(), &self.core.config.run_dir)
    }

    /// Synchronize OS wall clock via `clock_settime(CLOCK_REALTIME)` and persist boot-bound
    /// calibration state under `<run_dir>/clock-state.json`.
    pub fn clock_sync(
        &self,
        unix_time_ms: u64,
        replace: bool,
    ) -> NetworkResult<ClockStatusSnapshot> {
        let _guard = self
            .core
            .clock_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        execute_clock_sync(
            self.core.clock.as_ref(),
            &self.core.config.run_dir,
            unix_time_ms,
            replace,
        )
    }

    /// Reconcile interrupted transactions and active NetworkManager links on startup.
    ///
    /// Executed under `network-operation.lock`:
    /// 1. Transitions any non-terminal `transaction.current` (`Accepted` / `Running`) to
    ///    terminal `Rescued` (after bringing up the rescue AP) or `Failed` (`current = None`).
    /// 2. Otherwise reconciles links to match `state.desired.mode`:
    ///    - `WifiClient`: activates `lkg_wifi_profile` when verified/available, falling back
    ///      automatically to the rescue hotspot (marking `verified = false`) if absent,
    ///      rescued/failed, or unreachable.
    ///    - `Hotspot`: ensures the rescue hotspot is active on `wlan0`.
    ///    - `EthernetDhcp` / `EthernetStatic`: activates `lkg_ethernet_profile` if healthy and
    ///      present, falling back automatically to the rescue hotspot if missing or unreachable.
    pub fn reconcile_startup(&self) -> NetworkResult<()> {
        self.core.invalidate_observed_cache();
        let _lock = self.core.acquire_op_lock()?;
        let _info = self.core.ensure_rescue_hotspot_locked(true)?;
        let full = self.core.state.full_state()?;

        if full.transaction.current.is_some() {
            let rescue_res = self.core.activate_rescue_hotspot_locked();
            let rescued = rescue_res.is_ok();
            let _ = self
                .core
                .state
                .recover_interrupted_transaction(rescued, utc_now_iso8601())?;
            return rescue_res;
        }

        let latest_unhealthy = full.transaction.latest.as_ref().is_some_and(|tx| {
            matches!(
                tx.status,
                TransactionStatus::Rescued | TransactionStatus::Failed
            )
        });

        match full.desired.mode {
            DesiredMode::Hotspot => {
                // On an uninitialized fresh state (never explicitly configured via the network
                // controller), preserve an already healthy pre-provisioned Wi-Fi client link
                // rather than tearing it down for the rescue AP.
                let uninitialized_default =
                    full.source_revision == 0 && full.transaction.latest.is_none();
                if uninitialized_default
                    && !self.core.is_rescue_hotspot_active_on_wlan()
                    && self.core.backend.is_any_wifi_client_connected_healthy()
                {
                    self.core.invalidate_observed_cache();
                    return Ok(());
                }
                // Avoid tearing down and re-activating an already healthy rescue AP across
                // service restarts / OTA upgrades so connected clients are not dropped.
                if self.core.is_rescue_hotspot_already_healthy_locked() {
                    self.core.invalidate_observed_cache();
                    return Ok(());
                }
                self.core.activate_rescue_hotspot_locked()
            }
            DesiredMode::WifiClient => {
                if full.verified || !latest_unhealthy {
                    if let (Some(lkg_profile), Some(wifi)) =
                        (&full.lkg_wifi_profile, &full.desired.wifi_client)
                    {
                        if self
                            .core
                            .backend
                            .profile_path(lkg_profile)
                            .is_ok_and(|p| p.is_file())
                        {
                            let spec = ProfileSpec::WifiClient {
                                ssid: wifi.ssid.clone(),
                                security: wifi.security,
                                psk: None,
                            };
                            let already_healthy = self
                                .core
                                .backend
                                .verify_activated_profile(lkg_profile, &spec)
                                .is_ok()
                                || (!self.core.is_rescue_hotspot_active_on_wlan()
                                    && self
                                        .core
                                        .backend
                                        .is_wifi_connected_to_ssid_healthy(&wifi.ssid));
                            let connected_ok = if already_healthy {
                                Ok(())
                            } else {
                                self.core
                                    .backend
                                    .activate_connection(
                                        lkg_profile,
                                        self.core.backend.wifi_interface(),
                                        self.core.config.activation_wait_secs,
                                        true,
                                    )
                                    .and_then(|()| {
                                        self.core
                                            .backend
                                            .verify_activated_profile(lkg_profile, &spec)
                                            .map(|_| ())
                                    })
                            };
                            if connected_ok.is_ok() {
                                self.core.invalidate_observed_cache();
                                let _ = self
                                    .core
                                    .backend
                                    .promote_wifi_client_autoconnect(lkg_profile);
                                if full.verified && latest_unhealthy {
                                    let _ = self
                                        .core
                                        .state
                                        .record_startup_wifi_recovered(utc_now_iso8601());
                                }
                                return Ok(());
                            }
                            if full.verified {
                                let rescue_res = self.core.activate_rescue_hotspot_locked();
                                if rescue_res.is_ok() {
                                    let _ =
                                        self.core.state.record_startup_rescue_preserving_verified(
                                            true,
                                            utc_now_iso8601(),
                                        );
                                }
                                return rescue_res;
                            }
                        }
                    }
                }
                let _ = self.core.state.set_verified(false);
                self.core.activate_rescue_hotspot_locked()
            }
            DesiredMode::EthernetDhcp => {
                self.reconcile_ethernet_startup(&full, latest_unhealthy, &ProfileSpec::EthernetDhcp)
            }
            DesiredMode::EthernetStatic => {
                if let Some(cfg) = full
                    .desired
                    .ethernet
                    .as_ref()
                    .and_then(|e| e.static_ipv4.clone())
                {
                    return self.reconcile_ethernet_startup(
                        &full,
                        latest_unhealthy,
                        &ProfileSpec::EthernetStatic(cfg),
                    );
                }
                let _ = self.core.state.set_verified(false);
                self.core.activate_rescue_hotspot_locked()
            }
        }
    }

    fn reconcile_ethernet_startup(
        &self,
        full: &PersistedNetworkState,
        latest_unhealthy: bool,
        spec: &ProfileSpec,
    ) -> NetworkResult<()> {
        if full.verified || !latest_unhealthy {
            if let Some(lkg_eth) = &full.lkg_ethernet_profile {
                if self
                    .core
                    .backend
                    .profile_path(lkg_eth)
                    .is_ok_and(|p| p.is_file())
                {
                    let already_healthy = self
                        .core
                        .backend
                        .verify_activated_profile(lkg_eth, spec)
                        .is_ok();
                    let connected_ok = if already_healthy {
                        Ok(())
                    } else {
                        self.core
                            .backend
                            .activate_connection(
                                lkg_eth,
                                self.core.backend.ethernet_interface(),
                                self.core.config.activation_wait_secs,
                                false,
                            )
                            .and_then(|()| {
                                self.core
                                    .backend
                                    .verify_activated_profile(lkg_eth, spec)
                                    .map(|_| ())
                            })
                    };
                    if connected_ok.is_ok() {
                        self.core.invalidate_observed_cache();
                        let _ = self
                            .core
                            .backend
                            .disconnect_device(self.core.backend.wifi_interface());
                        if full.verified && latest_unhealthy {
                            let _ = self
                                .core
                                .state
                                .record_startup_wifi_recovered(utc_now_iso8601());
                        }
                        return Ok(());
                    }
                    if full.verified {
                        let rescue_res = self.core.activate_rescue_hotspot_locked();
                        if rescue_res.is_ok() {
                            let _ = self
                                .core
                                .state
                                .record_startup_rescue_preserving_verified(true, utc_now_iso8601());
                        }
                        return rescue_res;
                    }
                }
            }
        }
        let _ = self.core.state.set_verified(false);
        self.core.activate_rescue_hotspot_locked()
    }

    /// Notify any newly accepted background mutation that the RPC server has flushed its
    /// `202 Accepted` response bytes to the client socket so interface changes can begin immediately.
    pub fn notify_rpc_response_flushed(&self) {
        if let Ok(mut guard) = self.core.worker.state.lock() {
            guard.response_flushed = true;
            self.core.worker.response_flushed_cv.notify_all();
        }
    }

    /// Wait until any in-flight asynchronous network transaction finishes and return
    /// `transaction.latest` once idle.
    pub fn wait_for_idle(&self, timeout: Duration) -> NetworkResult<Option<NetworkTransaction>> {
        self.notify_rpc_response_flushed();
        let deadline = Instant::now() + timeout;
        let mut handle_to_join = None;
        {
            let mut guard = self
                .core
                .worker
                .state
                .lock()
                .map_err(|_| NetworkError::Backend {
                    message: "network worker mutex poisoned".to_owned(),
                })?;
            while guard.active {
                let now = Instant::now();
                if now >= deadline {
                    return Err(NetworkError::Busy {
                        message:
                            "controller_busy: timed out waiting for active network transaction"
                                .to_owned(),
                    });
                }
                let wait_for = deadline.saturating_duration_since(now);
                let (next_guard, _) = self
                    .core
                    .worker
                    .idle_cv
                    .wait_timeout(guard, wait_for)
                    .map_err(|_| NetworkError::Backend {
                        message: "network worker condvar poisoned".to_owned(),
                    })?;
                guard = next_guard;
            }
            if guard
                .handle
                .as_ref()
                .is_some_and(std::thread::JoinHandle::is_finished)
            {
                handle_to_join = guard.handle.take();
            }
        }
        if let Some(h) = handle_to_join {
            let _ = h.join();
        }
        Ok(self.core.state.snapshot()?.transaction.latest)
    }

    /// Ensure the device rescue hotspot (`MiroEgo-XXXXXXXX`) exists, preserving any custom PSK.
    pub fn ensure_rescue_hotspot(
        &self,
        preserve_existing_psk: bool,
    ) -> NetworkResult<RescueHotspotInfo> {
        let _lock = self.core.acquire_op_lock()?;
        self.core
            .ensure_rescue_hotspot_locked(preserve_existing_psk)
    }

    /// Issue a short-lived single-use opaque `credential_ref` for a Wi-Fi passphrase.
    pub fn create_credential(&self, passphrase: &str) -> NetworkResult<CredentialReceipt> {
        self.core.credentials.issue(passphrase)
    }

    /// Issue a principal-bound short-lived single-use opaque `credential_ref` for a Wi-Fi passphrase.
    pub fn create_credential_for_principal(
        &self,
        principal_id: &str,
        passphrase: &str,
    ) -> NetworkResult<CredentialReceipt> {
        self.core
            .credentials
            .issue_for_principal(principal_id, passphrase)
    }

    /// Return the authoritative controller status projection, including live `observed` link state
    /// and canonical `rescue_ssid`.
    ///
    /// When backed by [`crate::nmcli::SystemCommandRunner`] (or an injected
    /// [`NetworkFingerprintProbe`]), idle steady-state observations are validated on every read
    /// against a `<0.2 ms` zero-fork Linux kernel network fingerprint (sysfs operstate/carrier/
    /// carrier_changes/ifindex, `getifaddrs` IPv4, `/proc/net/route` default routes, and
    /// NetworkManager profile directory metadata) with a 15s safety TTL, eliminating 1 Hz `nmcli`
    /// forks while invalidating immediately on any link, IP, route, profile, or transaction change.
    pub fn controller_status(&self) -> NetworkResult<ControllerStatus> {
        // DEP-08: Read `StateSnapshot` + `rescue_ssid` without cloning `receipts`.
        let (snap, state_rescue_ssid) = self.core.state.status_snapshot()?;
        let rescue_ssid = self
            .core
            .rescue_info
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|i| i.ssid.clone()))
            .or(state_rescue_ssid)
            .or_else(|| {
                derive_rescue_identity(&self.core.config.device_id)
                    .ok()
                    .map(|(ssid, _)| ssid)
            });
        let can_use_cache = snap.transaction.current.is_none();
        let probe_cache = |live_fp: &Option<KernelNetworkFingerprint>, now_ts: Instant| {
            self.core
                .observed_cache
                .lock()
                .map(|guard| {
                    let mut fp_changed = false;
                    let hit = guard
                        .entry
                        .as_ref()
                        .filter(|c| {
                            if c.source_revision != snap.source_revision
                                || c.rescue_ssid != rescue_ssid
                            {
                                return false;
                            }
                            let age = now_ts.saturating_duration_since(c.observed_at);
                            match (&self.core.fingerprint_probe, live_fp, &c.fingerprint) {
                                (Some(_), Some(live_fp), Some(cached_fp)) => {
                                    if live_fp != cached_fp {
                                        fp_changed = true;
                                        return false;
                                    }
                                    let ttl = if c.steady {
                                        self.core.fingerprint_cache_safety_ttl
                                    } else {
                                        CONTROLLER_OBSERVED_CACHE_TTL
                                    };
                                    age < ttl
                                }
                                // Fail closed whenever a configured fingerprint probe returns None.
                                (Some(_), None, _) => false,
                                (Some(_), Some(_), None) => age < CONTROLLER_OBSERVED_CACHE_TTL,
                                // Mock-runner mode without fingerprint probe keeps the 300ms TTL.
                                (None, _, _) => age < CONTROLLER_OBSERVED_CACHE_TTL,
                            }
                        })
                        .map(|c| c.observed.clone());
                    (hit, guard.epoch, fp_changed)
                })
                .unwrap_or((None, 0, false))
        };

        let cached_observed = if can_use_cache {
            let live_fingerprint = self
                .core
                .fingerprint_probe
                .as_ref()
                .and_then(|probe| probe.fingerprint());
            probe_cache(&live_fingerprint, Instant::now()).0
        } else {
            None
        };
        let observed = match cached_observed {
            Some(obs) => obs,
            None => {
                // Single-flight double-checked refresh for idle cache misses so concurrent
                // `/api/v1/device` + `/api/v1/network` probes coalesce onto a single `nmcli`
                // invocation. Strict lock order: `observed_refresh_lock -> worker.state -> observed_cache`.
                let _refresh_guard = can_use_cache.then(|| {
                    self.core
                        .observed_refresh_lock
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                });
                let live_fingerprint = if can_use_cache {
                    self.core
                        .fingerprint_probe
                        .as_ref()
                        .and_then(|probe| probe.fingerprint())
                } else {
                    None
                };
                let (recheck_hit, epoch_before, fingerprint_changed) = if can_use_cache {
                    probe_cache(&live_fingerprint, Instant::now())
                } else {
                    (None, 0, false)
                };
                if let Some(obs) = recheck_hit {
                    obs
                } else {
                    if fingerprint_changed {
                        self.core.backend.invalidate_ssid_cache();
                    }
                    let hostname = self.core.resolve_mdns_hostname();
                    let fresh = self.core.backend.observed_network_state(
                        rescue_ssid.as_deref(),
                        &hostname,
                        self.core.config.mdns_port,
                        self.core.config.mdns_scheme,
                    );
                    if can_use_cache {
                        // Re-probe after `nmcli` finishes so a mid-probe link/IP/route transition
                        // never poisons the steady-state cache.
                        let stable_fingerprint =
                            match (&self.core.fingerprint_probe, &live_fingerprint) {
                                (Some(probe), Some(before_fp)) => {
                                    let after_fp = probe.fingerprint();
                                    if after_fp.as_ref() == Some(before_fp) {
                                        Some(Some(before_fp.clone()))
                                    } else {
                                        None
                                    }
                                }
                                (Some(_), None) => None,
                                (None, _) => Some(None),
                            };
                        // Check `is_busy()` BEFORE acquiring `observed_cache` to preserve strict lock
                        // ordering (`observed_refresh_lock -> worker.state -> observed_cache`).
                        let still_idle = !self.core.is_busy().unwrap_or(true);
                        let steady = is_steady_observed_state(&fresh);
                        if let Ok(mut guard) = self.core.observed_cache.lock() {
                            if guard.epoch == epoch_before {
                                match (still_idle, stable_fingerprint) {
                                    (true, Some(fp)) => {
                                        guard.entry = Some(CachedObservedStatus {
                                            observed_at: Instant::now(),
                                            source_revision: snap.source_revision,
                                            rescue_ssid: rescue_ssid.clone(),
                                            fingerprint: fp,
                                            steady,
                                            observed: fresh.clone(),
                                        });
                                    }
                                    _ => {
                                        guard.entry = None;
                                    }
                                }
                            }
                        }
                    }
                    fresh
                }
            }
        };
        Ok(ControllerStatus {
            schema: NETWORK_CONTROLLER_STATUS_SCHEMA.to_owned(),
            authority_epoch: snap.authority_epoch,
            source_revision: snap.source_revision,
            saved: snap.saved,
            verified: snap.verified,
            desired: snap.desired,
            rescue_ssid,
            observed,
            transaction: snap.transaction,
            capability: MutationCapability::enabled_default(),
        })
    }

    /// Return the `watchdog-mode` decision for `miro-ego-wifi-watchdog`.
    ///
    /// When a zero-fork kernel fingerprint probe is active (production `SystemCommandRunner`),
    /// reuses `controller_status()`'s fingerprint-validated `observed_cache` so idle 1-minute
    /// watchdog ticks avoid redundant `nmcli` forks.
    pub fn watchdog_mode(&self) -> NetworkResult<WatchdogMode> {
        let snap = self.core.state.snapshot()?;
        let mode = compute_watchdog_mode(&snap);
        if snap.desired.mode == DesiredMode::WifiClient && self.core.is_busy()? {
            return Ok(WatchdogMode::Defer);
        }
        let needs_wlan_check = mode == WatchdogMode::WifiClient
            || (mode == WatchdogMode::Defer
                && snap.desired.mode == DesiredMode::WifiClient
                && snap.verified
                && snap.transaction.current.is_none());
        if !needs_wlan_check {
            return Ok(mode);
        }

        if self.core.fingerprint_probe.is_some() && snap.transaction.current.is_none() {
            let status = self.controller_status()?;
            let rescue_ap_active =
                matches!(status.observed.ap.state.as_str(), "active" | "starting");
            if mode == WatchdogMode::WifiClient && rescue_ap_active {
                return Ok(WatchdogMode::Defer);
            }
            if mode == WatchdogMode::Defer && !rescue_ap_active {
                let wifi_healthy = snap.desired.wifi_client.as_ref().is_some_and(|w| {
                    status.observed.wifi_client.state == "connected"
                        && !status.observed.wifi_client.addresses.is_empty()
                        && status.observed.default_route == ObservedDefaultRoute::WifiClient
                        && status.observed.wifi_client.peer_or_ssid.as_deref()
                            == Some(w.ssid.as_str())
                });
                if wifi_healthy {
                    let _ = self
                        .core
                        .state
                        .record_startup_wifi_recovered(utc_now_iso8601());
                }
                return Ok(WatchdogMode::WifiClient);
            }
            return Ok(mode);
        }

        if mode == WatchdogMode::WifiClient && self.core.is_rescue_hotspot_active_on_wlan() {
            return Ok(WatchdogMode::Defer);
        }
        // Never trap a verified `wifi-client` board in `Defer` when NO rescue hotspot is actually
        // active on `wlan0` (e.g. after manual client recovery OR if both client and rescue AP
        // failed during transient SDIO firmware init, which would otherwise create a radio-silent
        // black hole where neither Wi-Fi client, rescue AP, nor watchdog recovery runs).
        if mode == WatchdogMode::Defer
            && snap.desired.mode == DesiredMode::WifiClient
            && snap.verified
            && snap.transaction.current.is_none()
            && !self.core.is_rescue_hotspot_active_on_wlan()
        {
            if snap
                .desired
                .wifi_client
                .as_ref()
                .is_some_and(|w| self.core.backend.is_wifi_connected_to_ssid_healthy(&w.ssid))
            {
                let _ = self
                    .core
                    .state
                    .record_startup_wifi_recovered(utc_now_iso8601());
            }
            return Ok(WatchdogMode::WifiClient);
        }
        Ok(mode)
    }

    /// Non-disruptively attempt reconnecting from an idle passive rescue hotspot (or a completely
    /// disconnected radio-silent `wlan0`) back to the verified `lkg_wifi_profile` when
    /// `desired.mode == wifi-client` and zero stations are associated to the rescue AP.
    /// Restores the rescue AP immediately on failure.
    ///
    /// When `synchronous_mutations` is `false` (default production RPC mode), dispatches the
    /// bounded reconnect attempt onto the background worker thread so RPC callers and operator
    /// mutations are never blocked for tens of seconds.
    pub fn try_rescue_reconnect(&self) -> NetworkResult<serde_json::Value> {
        if self.core.is_busy()? {
            return Ok(serde_json::json!({
                "action": "skipped",
                "reason": "controller_busy",
            }));
        }
        let Ok(lock_guard) =
            acquire_network_operation_lock(&self.core.config.run_dir, LockMode::Exclusive, true)
        else {
            return Ok(serde_json::json!({
                "action": "skipped",
                "reason": "lock_busy",
            }));
        };
        if self.core.is_busy()? {
            return Ok(serde_json::json!({
                "action": "skipped",
                "reason": "controller_busy",
            }));
        }

        let full = self.core.state.full_state()?;
        if full.desired.mode != DesiredMode::WifiClient {
            return Ok(serde_json::json!({
                "action": "skipped",
                "reason": "desired_mode_not_wifi_client",
            }));
        }
        if !full.saved || !full.verified {
            return Ok(serde_json::json!({
                "action": "skipped",
                "reason": "wifi_client_not_verified",
            }));
        }
        if full.transaction.current.is_some() {
            return Ok(serde_json::json!({
                "action": "skipped",
                "reason": "transaction_active",
            }));
        }
        let (Some(lkg_profile), Some(wifi)) = (&full.lkg_wifi_profile, &full.desired.wifi_client)
        else {
            return Ok(serde_json::json!({
                "action": "skipped",
                "reason": "missing_lkg_profile",
            }));
        };
        if !self
            .core
            .backend
            .profile_path(lkg_profile)
            .is_ok_and(|p| p.is_file())
        {
            return Ok(serde_json::json!({
                "action": "skipped",
                "reason": "missing_lkg_profile",
            }));
        }
        if self.core.is_rescue_hotspot_active_on_wlan() {
            match self.core.backend.ap_station_count() {
                Ok(0) => {}
                Ok(count) => {
                    return Ok(serde_json::json!({
                        "action": "skipped",
                        "reason": "ap_clients_connected",
                        "station_count": count,
                    }));
                }
                Err(err) => {
                    return Ok(serde_json::json!({
                        "action": "skipped",
                        "reason": "station_check_failed",
                        "detail": err.to_string(),
                    }));
                }
            }
        } else {
            let wlan_disconnected = self
                .core
                .backend
                .inspect_device_link_only(self.core.backend.wifi_interface())
                .map(|d| !d.connected)
                .unwrap_or(false);
            if !wlan_disconnected {
                if self
                    .core
                    .backend
                    .is_wifi_connected_to_ssid_healthy(&wifi.ssid)
                    && full.transaction.latest.as_ref().is_some_and(|tx| {
                        matches!(
                            tx.status,
                            TransactionStatus::Rescued | TransactionStatus::Failed
                        )
                    })
                {
                    let _ = self
                        .core
                        .state
                        .record_startup_wifi_recovered(utc_now_iso8601());
                }
                return Ok(serde_json::json!({
                    "action": "skipped",
                    "reason": "rescue_hotspot_not_active",
                }));
            }
        }

        if self.core.config.synchronous_mutations {
            let _held = lock_guard;
            return Ok(self.core.execute_rescue_reconnect_locked(
                lkg_profile,
                &wifi.ssid,
                wifi.security,
            ));
        }

        let prev_handle = {
            let mut guard = self
                .core
                .worker
                .state
                .lock()
                .map_err(|_| NetworkError::Backend {
                    message: "network worker mutex poisoned".to_owned(),
                })?;
            if guard.active {
                return Ok(serde_json::json!({
                    "action": "skipped",
                    "reason": "controller_busy",
                }));
            }
            guard.active = true;
            guard.handle.take()
        };
        if let Some(prev) = prev_handle {
            let _ = prev.join();
        }

        let core_clone = Arc::clone(&self.core);
        let profile_owned = lkg_profile.clone();
        let ssid_owned = wifi.ssid.clone();
        let security = wifi.security;
        let spawn_res = std::thread::Builder::new()
            .name("miro-ego-net-reconnect".to_owned())
            .spawn(move || {
                let mut worker_guard = NetworkWorkerDropGuard {
                    core: Arc::clone(&core_clone),
                    held_lock: Some(lock_guard),
                    completed_cleanly: false,
                };
                let _ = core_clone.execute_rescue_reconnect_locked(
                    &profile_owned,
                    &ssid_owned,
                    security,
                );
                worker_guard.completed_cleanly = true;
            });

        match spawn_res {
            Ok(handle) => {
                if let Ok(mut guard) = self.core.worker.state.lock() {
                    guard.handle = Some(handle);
                }
                Ok(serde_json::json!({
                    "action": "accepted",
                    "ssid": wifi.ssid,
                }))
            }
            Err(err) => {
                if let Ok(mut guard) = self.core.worker.state.lock() {
                    guard.active = false;
                    self.core.worker.idle_cv.notify_all();
                }
                Err(NetworkError::Backend {
                    message: format!("failed spawning rescue reconnect worker: {err}"),
                })
            }
        }
    }

    /// Scan Wi-Fi networks while holding a shared `network-operation.lock` across the scan,
    /// without mutating or fsyncing `network-state.json`.
    pub fn scan(&self) -> NetworkResult<ScanResponse> {
        if self.core.is_busy()? {
            return Err(NetworkError::Busy {
                message: "controller_busy: another network transaction is still active".to_owned(),
            });
        }
        let _lock =
            acquire_network_operation_lock(&self.core.config.run_dir, LockMode::Shared, true)
                .map_err(|err| self.core.map_lock_error(err))?;
        let networks = self.core.backend.scan_wifi()?;
        let snap = self.core.state.snapshot()?;
        Ok(ScanResponse {
            schema: NETWORK_SCAN_SCHEMA.to_owned(),
            authority_epoch: snap.authority_epoch,
            source_revision: snap.source_revision,
            scanned_at: utc_now_iso8601(),
            networks,
        })
    }

    /// Apply a desired network mode transactionally with automatic rescue-hotspot failover.
    pub fn apply(
        &self,
        principal_id: &str,
        idempotency_key: &str,
        desired_input: &ApplyDesiredState,
    ) -> NetworkResult<MutationOutcome> {
        validate_principal_and_key(principal_id, idempotency_key)?;
        let fingerprint = compute_request_fingerprint("apply", desired_input)?;

        if let Some(receipt) = self.core.state.replay_receipt_for_operation(
            principal_id,
            TransactionOperation::Apply,
            idempotency_key,
            &fingerprint,
        )? {
            let final_status = self
                .core
                .state
                .find_transaction_status(&receipt.transaction.transaction_id)?
                .unwrap_or(receipt.transaction.status);
            return Ok(MutationOutcome {
                receipt,
                replayed: true,
                final_status,
            });
        }

        // Validate shape and verify controller is idle BEFORE consuming any single-use credential_ref!
        validate_apply_input_shape(desired_input)?;
        if self.core.is_busy()? {
            return Err(NetworkError::Busy {
                message: "controller_busy: another network transaction is still active".to_owned(),
            });
        }
        let lock_guard = self.core.acquire_op_lock()?;
        if self.core.is_busy()? {
            return Err(NetworkError::Busy {
                message: "controller_busy: another network transaction is still active".to_owned(),
            });
        }

        let (normalized_desired, maybe_spec) =
            self.core.resolve_apply_spec(principal_id, desired_input)?;
        let candidate_profile = maybe_spec.as_ref().map(|spec| {
            managed_profile_name(
                spec.mode_slug(),
                &format!("{idempotency_key}:{fingerprint}"),
            )
        });

        // Stage candidate profile with autoconnect=false before accepting the transaction so
        // validation errors fail fast and unverified Ethernet candidates never auto-activate.
        if let (Some(profile), Some(spec)) = (&candidate_profile, &maybe_spec) {
            self.core.backend.write_profile_staged(profile, spec)?;
            if let Err(err) = self.core.write_avahi_if_configured() {
                let _ = self.core.backend.delete_connection(profile);
                return Err(err);
            }
        }

        let accepted = match self.core.state.accept_transaction(
            TransactionOperation::Apply,
            normalized_desired.clone(),
            principal_id,
            idempotency_key,
            &fingerprint,
            utc_now_iso8601(),
            true,
            None,
        ) {
            Ok(acc) => acc,
            Err(err) => {
                if let Some(profile) = &candidate_profile {
                    let _ = self.core.backend.delete_connection(profile);
                }
                return Err(err);
            }
        };
        if accepted.replayed {
            let final_status = self
                .core
                .state
                .find_transaction_status(&accepted.receipt.transaction.transaction_id)?
                .unwrap_or(accepted.receipt.transaction.status);
            return Ok(MutationOutcome {
                final_status,
                receipt: accepted.receipt,
                replayed: true,
            });
        }

        let tx_id = accepted.receipt.transaction.transaction_id.clone();
        let task = match (candidate_profile, maybe_spec) {
            (None, None) => BackgroundTask::RescueCommit { tx_id },
            (Some(profile_name), Some(spec)) => BackgroundTask::CandidateActivation {
                tx_id,
                profile_name,
                spec: Box::new(spec),
                desired: Box::new(normalized_desired),
            },
            _ => {
                return Err(NetworkError::Backend {
                    message: "inconsistent candidate profile state".to_owned(),
                });
            }
        };

        self.dispatch_mutation_task(accepted.receipt, lock_guard, task)
    }

    /// Retry the latest `rescued` or `failed` transaction using its retained candidate profile.
    pub fn retry(
        &self,
        principal_id: &str,
        idempotency_key: &str,
        source_transaction_id: &str,
    ) -> NetworkResult<MutationOutcome> {
        validate_principal_and_key(principal_id, idempotency_key)?;
        let fingerprint = compute_request_fingerprint("retry", &source_transaction_id)?;

        if let Some(receipt) = self.core.state.replay_receipt_for_operation(
            principal_id,
            TransactionOperation::Retry,
            idempotency_key,
            &fingerprint,
        )? {
            let final_status = self
                .core
                .state
                .find_transaction_status(&receipt.transaction.transaction_id)?
                .unwrap_or(receipt.transaction.status);
            return Ok(MutationOutcome {
                receipt,
                replayed: true,
                final_status,
            });
        }

        if self.core.is_busy()? {
            return Err(NetworkError::Busy {
                message: "controller_busy: another network transaction is still active".to_owned(),
            });
        }
        let lock_guard = self.core.acquire_op_lock()?;
        if self.core.is_busy()? {
            return Err(NetworkError::Busy {
                message: "controller_busy: another network transaction is still active".to_owned(),
            });
        }

        let full = self.core.state.full_state()?;
        let Some(latest) = &full.transaction.latest else {
            return Err(NetworkError::Invalid {
                message: "transaction_not_found: no previous transaction to retry".to_owned(),
            });
        };
        if latest.transaction_id != source_transaction_id {
            return Err(NetworkError::Invalid {
                message: "transaction_not_found: requested transaction is not retained".to_owned(),
            });
        }
        if !matches!(
            latest.status,
            TransactionStatus::Rescued | TransactionStatus::Failed
        ) {
            return Err(NetworkError::Invalid {
                message: "transaction_not_retryable: transaction did not fail or rescue".to_owned(),
            });
        }
        let Some(retained) = full.retained_candidate else {
            return Err(NetworkError::Invalid {
                message: "transaction_not_retryable: no retained candidate profile".to_owned(),
            });
        };
        if retained.transaction_id != source_transaction_id {
            return Err(NetworkError::Invalid {
                message: format!(
                    "transaction_not_retryable: retained candidate belongs to {}, not {source_transaction_id}",
                    retained.transaction_id
                ),
            });
        }
        let retained_profile_path = self.core.backend.profile_path(&retained.profile_name)?;
        let profile_valid = std::fs::symlink_metadata(&retained_profile_path)
            .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file());
        if !profile_valid {
            return Err(NetworkError::Invalid {
                message: format!(
                    "transaction_not_retryable: retained candidate profile {} is unavailable",
                    retained.profile_name
                ),
            });
        }
        let spec = spec_from_retained_desired(&retained.desired)?;

        let accepted = self.core.state.accept_transaction(
            TransactionOperation::Retry,
            retained.desired.clone(),
            principal_id,
            idempotency_key,
            &fingerprint,
            utc_now_iso8601(),
            true,
            Some(retained.clone()),
        )?;
        if accepted.replayed {
            let final_status = self
                .core
                .state
                .find_transaction_status(&accepted.receipt.transaction.transaction_id)?
                .unwrap_or(accepted.receipt.transaction.status);
            return Ok(MutationOutcome {
                final_status,
                receipt: accepted.receipt,
                replayed: true,
            });
        }

        let tx_id = accepted.receipt.transaction.transaction_id.clone();
        let task = BackgroundTask::CandidateActivation {
            tx_id,
            profile_name: retained.profile_name,
            spec: Box::new(spec),
            desired: Box::new(retained.desired),
        };
        self.dispatch_mutation_task(accepted.receipt, lock_guard, task)
    }

    /// Forget saved Wi-Fi client profiles and return safely to the rescue hotspot.
    pub fn forget(
        &self,
        principal_id: &str,
        idempotency_key: &str,
    ) -> NetworkResult<MutationOutcome> {
        validate_principal_and_key(principal_id, idempotency_key)?;
        let fingerprint = compute_request_fingerprint("forget", &serde_json::json!({}))?;

        if let Some(receipt) = self.core.state.replay_receipt_for_operation(
            principal_id,
            TransactionOperation::Forget,
            idempotency_key,
            &fingerprint,
        )? {
            let final_status = self
                .core
                .state
                .find_transaction_status(&receipt.transaction.transaction_id)?
                .unwrap_or(receipt.transaction.status);
            return Ok(MutationOutcome {
                receipt,
                replayed: true,
                final_status,
            });
        }

        if self.core.is_busy()? {
            return Err(NetworkError::Busy {
                message: "controller_busy: another network transaction is still active".to_owned(),
            });
        }
        let lock_guard = self.core.acquire_op_lock()?;
        if self.core.is_busy()? {
            return Err(NetworkError::Busy {
                message: "controller_busy: another network transaction is still active".to_owned(),
            });
        }

        let accepted = self.core.state.accept_transaction(
            TransactionOperation::Forget,
            DesiredState::hotspot(),
            principal_id,
            idempotency_key,
            &fingerprint,
            utc_now_iso8601(),
            false,
            None,
        )?;
        if accepted.replayed {
            let final_status = self
                .core
                .state
                .find_transaction_status(&accepted.receipt.transaction.transaction_id)?
                .unwrap_or(accepted.receipt.transaction.status);
            return Ok(MutationOutcome {
                final_status,
                receipt: accepted.receipt,
                replayed: true,
            });
        }

        let tx_id = accepted.receipt.transaction.transaction_id.clone();
        let task = BackgroundTask::Forget { tx_id };
        self.dispatch_mutation_task(accepted.receipt, lock_guard, task)
    }

    fn dispatch_mutation_task(
        &self,
        receipt: TransactionReceipt,
        lock_guard: FlockGuard,
        task: BackgroundTask,
    ) -> NetworkResult<MutationOutcome> {
        if self.core.config.synchronous_mutations {
            let _held = lock_guard;
            let final_status = self.core.run_task(task)?;
            return Ok(MutationOutcome {
                receipt,
                replayed: false,
                final_status,
            });
        }

        let prev_handle = {
            let mut guard = self
                .core
                .worker
                .state
                .lock()
                .map_err(|_| NetworkError::Backend {
                    message: "network worker mutex poisoned".to_owned(),
                })?;
            guard.active = true;
            guard.response_flushed = false;
            guard.handle.take()
        };
        if let Some(prev) = prev_handle {
            let _ = prev.join();
        }

        let core_clone = Arc::clone(&self.core);
        let spawn_res = std::thread::Builder::new()
            .name("miro-ego-net-tx".to_owned())
            .spawn(move || {
                let mut worker_guard = NetworkWorkerDropGuard {
                    core: Arc::clone(&core_clone),
                    held_lock: Some(lock_guard),
                    completed_cleanly: false,
                };
                // Wait up to 500ms for the HTTP gateway to flush the 202 Accepted reply over
                // wlan0 before tearing down the AP (woken early by `notify_response_flushed`).
                {
                    let wguard = core_clone
                        .worker
                        .state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if !wguard.response_flushed {
                        let _ = core_clone
                            .worker
                            .response_flushed_cv
                            .wait_timeout(wguard, Duration::from_millis(500));
                    }
                }
                let _ = core_clone.run_task(task);
                worker_guard.completed_cleanly = true;
            });

        match spawn_res {
            Ok(handle) => {
                if let Ok(mut guard) = self.core.worker.state.lock() {
                    guard.handle = Some(handle);
                }
                Ok(MutationOutcome {
                    receipt,
                    replayed: false,
                    final_status: TransactionStatus::Accepted,
                })
            }
            Err(err) => {
                if let Ok(mut guard) = self.core.worker.state.lock() {
                    guard.active = false;
                    self.core.worker.idle_cv.notify_all();
                }
                let tx_id = receipt.transaction.transaction_id.clone();
                let spawn_err = NetworkError::Backend {
                    message: format!("failed to spawn network transaction worker: {err}"),
                };
                let _ = self.core.fallback_to_rescue(&tx_id, &spawn_err, None);
                Err(spawn_err)
            }
        }
    }
}

impl Drop for AuthoritativeNetworkController {
    fn drop(&mut self) {
        self.notify_rpc_response_flushed();
        let handle = self
            .core
            .worker
            .state
            .lock()
            .ok()
            .and_then(|mut g| g.handle.take());
        if let Some(h) = handle {
            let _ = h.join();
        }
    }
}

impl ControllerCore {
    fn invalidate_observed_cache(&self) {
        if let Ok(mut guard) = self.observed_cache.lock() {
            guard.epoch = guard.epoch.wrapping_add(1);
            guard.entry = None;
        }
    }

    fn is_busy(&self) -> NetworkResult<bool> {
        let worker_busy = self
            .worker
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active;
        Ok(worker_busy || self.state.has_active_transaction()?)
    }

    fn is_rescue_hotspot_active_on_wlan(&self) -> bool {
        let Ok(wlan) = self
            .backend
            .inspect_device_link_only(self.backend.wifi_interface())
        else {
            return false;
        };
        if !wlan.connected {
            return false;
        }
        let rescue_profile = self
            .rescue_info
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|i| i.profile_name.clone()))
            .or_else(|| self.state.rescue_profile().ok().flatten());
        // DEP-09: Match only exact `rescue_profile`, managed hotspot prefix, or verified keyfile
        // `[wifi] mode=ap` — never arbitrary `"hotspot"` substrings or IP `10.42.0.1/24`.
        wlan.connection.as_deref().is_some_and(|conn| {
            rescue_profile.as_deref() == Some(conn) || self.backend.is_wlan_ap_mode(Some(conn))
        })
    }

    fn execute_rescue_reconnect_locked(
        &self,
        lkg_profile: &str,
        ssid: &str,
        security: WifiSecurity,
    ) -> serde_json::Value {
        // Do NOT gate on `scan_wifi()` while `wlan0` is operating in AP mode: on single-radio
        // SDIO Wi-Fi (`aic8800_fdrv` on RDK X5), `nmcli device wifi list --rescan auto` cannot
        // off-channel scan while broadcasting AP beacons and returns a non-empty list containing
        // only the local rescue AP BSS (`MiroEgo-XXXXXXXX`), which would permanently trap the
        // device in `"ssid_not_visible"`. Since `ap_station_count() == 0` is verified before
        // calling here, directly activating `lkg_profile` with a bounded 10s wait lets
        // `wpa_supplicant` perform a real multi-channel scan and restores the rescue AP
        // immediately below if the upstream router is absent.
        let spec = ProfileSpec::WifiClient {
            ssid: ssid.to_owned(),
            security,
            psk: None,
        };
        let wait_secs = self.config.activation_wait_secs.clamp(1, 10);
        self.invalidate_observed_cache();
        let reconnect_res = self
            .backend
            .activate_connection(lkg_profile, self.backend.wifi_interface(), wait_secs, true)
            .and_then(|()| {
                self.backend
                    .verify_activated_profile(lkg_profile, &spec)
                    .map(|_| ())
            });

        match reconnect_res {
            Ok(()) => {
                self.invalidate_observed_cache();
                let _ = self.backend.promote_wifi_client_autoconnect(lkg_profile);
                let _ = self.state.record_startup_wifi_recovered(utc_now_iso8601());
                serde_json::json!({
                    "action": "reconnected",
                    "ssid": ssid,
                })
            }
            Err(err) => {
                self.invalidate_observed_cache();
                let rescue_restored = self.activate_rescue_hotspot_locked().is_ok();
                serde_json::json!({
                    "action": "kept_rescue",
                    "rescue_restored": rescue_restored,
                    "reason": err.to_string(),
                })
            }
        }
    }

    fn ensure_rescue_hotspot_locked(
        &self,
        preserve_existing_psk: bool,
    ) -> NetworkResult<RescueHotspotInfo> {
        let info = self
            .backend
            .ensure_rescue_hotspot(&self.config.device_id, preserve_existing_psk)?;
        self.write_avahi_if_configured()?;
        self.state
            .set_rescue_info(info.profile_name.clone(), info.ssid.clone())?;
        if let Ok(mut guard) = self.rescue_info.lock() {
            *guard = Some(info.clone());
        }
        Ok(info)
    }

    fn resolve_mdns_hostname(&self) -> String {
        if let Some(host) = &self.config.mdns_hostname {
            if !host.trim().is_empty() {
                return host.trim().to_owned();
            }
        }
        std::fs::read_to_string("/etc/hostname")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "miro-ego".to_owned())
    }

    fn run_task(&self, task: BackgroundTask) -> NetworkResult<TransactionStatus> {
        self.invalidate_observed_cache();
        let res = match task {
            BackgroundTask::RescueCommit { tx_id } => self.execute_rescue_commit(&tx_id),
            BackgroundTask::CandidateActivation {
                tx_id,
                profile_name,
                spec,
                desired,
            } => self.execute_candidate_activation(&tx_id, &profile_name, &spec, &desired),
            BackgroundTask::Forget { tx_id } => self.execute_forget(&tx_id),
        };
        self.invalidate_observed_cache();
        res
    }

    fn execute_forget(&self, tx_id: &str) -> NetworkResult<TransactionStatus> {
        self.state.transition(
            tx_id,
            TransactionUpdate {
                status: TransactionStatus::Running,
                stage: TransactionStage::Forgetting,
                updated_at: utc_now_iso8601(),
                deadline: None,
                recovery_action: RecoveryAction::AwaitDevice,
                ap_validated: None,
                error: None,
                desired: None,
                publish_desired: false,
                saved: None,
                verified: None,
                retained_candidate: None,
            },
        )?;

        let mut ap_activated = false;
        let result = (|| -> NetworkResult<()> {
            self.activate_rescue_hotspot_locked()?;
            ap_activated = true;
            self.cleanup_managed_ethernet_if_leaving()?;
            let keep = HashSet::new();
            let _ = self.backend.prune_managed_profiles(&keep)?;
            self.credentials.clear();
            self.state.set_lkg_profile(true, None)?;
            self.state.set_lkg_profile(false, None)?;
            Ok(())
        })();

        match result {
            Ok(()) => {
                self.state.transition(
                    tx_id,
                    TransactionUpdate {
                        status: TransactionStatus::Committed,
                        stage: TransactionStage::Forgotten,
                        updated_at: utc_now_iso8601(),
                        deadline: None,
                        recovery_action: RecoveryAction::ReconnectRescueAp,
                        ap_validated: Some(true),
                        error: None,
                        desired: Some(DesiredState::hotspot()),
                        publish_desired: true,
                        saved: Some(false),
                        verified: Some(false),
                        retained_candidate: Some(None),
                    },
                )?;
                Ok(TransactionStatus::Committed)
            }
            Err(err) if ap_activated => self.fallback_to_rescue(tx_id, &err, None),
            Err(err) => {
                let mut tx_err = map_transaction_error(&err);
                tx_err.retryable = false;
                self.state.transition(
                    tx_id,
                    TransactionUpdate {
                        status: TransactionStatus::Failed,
                        stage: TransactionStage::Failed,
                        updated_at: utc_now_iso8601(),
                        deadline: None,
                        recovery_action: RecoveryAction::ServiceRequired,
                        ap_validated: Some(false),
                        error: Some(tx_err),
                        desired: None,
                        publish_desired: false,
                        saved: None,
                        verified: Some(false),
                        retained_candidate: Some(None),
                    },
                )?;
                Ok(TransactionStatus::Failed)
            }
        }
    }

    fn cleanup_managed_ethernet_if_leaving(&self) -> NetworkResult<()> {
        let had_lkg_eth = self.state.lkg_ethernet_profile().ok().flatten().is_some();
        let active_managed_eth = self
            .backend
            .inspect_device_link_only(self.backend.ethernet_interface())
            .ok()
            .and_then(|snap| snap.connection)
            .is_some_and(|conn| conn.starts_with("miro-ego-ethernet-"));
        if had_lkg_eth || active_managed_eth {
            let _ = self
                .backend
                .disconnect_device(self.backend.ethernet_interface());
            self.state.set_lkg_profile(false, None)?;
        }
        Ok(())
    }

    fn execute_rescue_commit(&self, tx_id: &str) -> NetworkResult<TransactionStatus> {
        self.state.transition(
            tx_id,
            TransactionUpdate {
                status: TransactionStatus::Running,
                stage: TransactionStage::Prepared,
                updated_at: utc_now_iso8601(),
                deadline: None,
                recovery_action: RecoveryAction::AwaitDevice,
                ap_validated: None,
                error: None,
                desired: None,
                publish_desired: false,
                saved: None,
                verified: None,
                retained_candidate: None,
            },
        )?;

        match self.activate_rescue_hotspot_locked() {
            Ok(()) => {
                let _ = self.cleanup_managed_ethernet_if_leaving();
                let keep = HashSet::new();
                let _ = self.backend.prune_managed_profiles(&keep);
                let _ = self.state.set_lkg_profile(true, None);
                let _ = self.state.set_lkg_profile(false, None);
                self.state.transition(
                    tx_id,
                    TransactionUpdate {
                        status: TransactionStatus::Running,
                        stage: TransactionStage::ApReady,
                        updated_at: utc_now_iso8601(),
                        deadline: None,
                        recovery_action: RecoveryAction::AwaitDevice,
                        ap_validated: Some(true),
                        error: None,
                        desired: None,
                        publish_desired: false,
                        saved: None,
                        verified: None,
                        retained_candidate: None,
                    },
                )?;
                self.state.transition(
                    tx_id,
                    TransactionUpdate {
                        status: TransactionStatus::Committed,
                        stage: TransactionStage::Committed,
                        updated_at: utc_now_iso8601(),
                        deadline: None,
                        recovery_action: RecoveryAction::ReconnectRescueAp,
                        ap_validated: Some(true),
                        error: None,
                        desired: Some(DesiredState::hotspot()),
                        publish_desired: true,
                        saved: Some(false),
                        verified: Some(false),
                        retained_candidate: Some(None),
                    },
                )?;
                Ok(TransactionStatus::Committed)
            }
            Err(err) => {
                // Rescue hotspot activation already failed above; record terminal Failed directly
                // without redundantly invoking `activate_rescue_hotspot_locked()` a second time.
                let mut tx_err = map_transaction_error(&err);
                tx_err.retryable = false;
                self.state.transition(
                    tx_id,
                    TransactionUpdate {
                        status: TransactionStatus::Failed,
                        stage: TransactionStage::Failed,
                        updated_at: utc_now_iso8601(),
                        deadline: None,
                        recovery_action: RecoveryAction::ServiceRequired,
                        ap_validated: Some(false),
                        error: Some(tx_err),
                        desired: None,
                        publish_desired: false,
                        saved: None,
                        verified: Some(false),
                        retained_candidate: Some(None),
                    },
                )?;
                Ok(TransactionStatus::Failed)
            }
        }
    }

    fn validate_rescue_profile_ready_locked(&self) -> NetworkResult<()> {
        let info = {
            let existing = self.rescue_info.lock().ok().and_then(|g| g.clone());
            match existing {
                Some(info) => info,
                None => {
                    let ensured = self
                        .backend
                        .ensure_rescue_hotspot(&self.config.device_id, true)?;
                    if let Ok(mut guard) = self.rescue_info.lock() {
                        *guard = Some(ensured.clone());
                    }
                    ensured
                }
            }
        };
        let path = self.backend.profile_path(&info.profile_name)?;
        let meta = std::fs::symlink_metadata(&path).map_err(|err| NetworkError::Backend {
            message: format!(
                "rescue_ap_unavailable: rescue profile {} missing: {err}",
                info.profile_name
            ),
        })?;
        if !meta.file_type().is_file() {
            return Err(NetworkError::Backend {
                message: format!(
                    "rescue_ap_unavailable: rescue profile {} is not a regular file",
                    info.profile_name
                ),
            });
        }
        Ok(())
    }

    fn execute_candidate_activation(
        &self,
        tx_id: &str,
        profile_name: &str,
        spec: &ProfileSpec,
        desired: &DesiredState,
    ) -> NetworkResult<TransactionStatus> {
        self.state.transition(
            tx_id,
            TransactionUpdate {
                status: TransactionStatus::Running,
                stage: TransactionStage::Prepared,
                updated_at: utc_now_iso8601(),
                deadline: None,
                recovery_action: RecoveryAction::AwaitDevice,
                ap_validated: Some(false),
                error: None,
                desired: None,
                publish_desired: false,
                saved: None,
                verified: None,
                retained_candidate: None,
            },
        )?;

        if let Err(err) = self.validate_rescue_profile_ready_locked() {
            let retained = RetainedCandidate {
                transaction_id: tx_id.to_owned(),
                profile_name: profile_name.to_owned(),
                desired: desired.clone(),
            };
            return self.fallback_to_rescue(tx_id, &err, Some(retained));
        }

        self.state.transition(
            tx_id,
            TransactionUpdate {
                status: TransactionStatus::Running,
                stage: TransactionStage::ApReady,
                updated_at: utc_now_iso8601(),
                deadline: None,
                recovery_action: RecoveryAction::AwaitDevice,
                ap_validated: Some(true),
                error: None,
                desired: None,
                publish_desired: false,
                saved: None,
                verified: None,
                retained_candidate: None,
            },
        )?;

        let wait_secs = self.config.activation_wait_secs.clamp(1, 10);
        let now_mono_ns = miro_ego_core::sys::clock::monotonic_ns().unwrap_or(0);
        let deadline_ns = now_mono_ns.saturating_add(wait_secs.saturating_mul(1_000_000_000));
        let activating_deadline =
            NetworkDeviceDeadline::device_monotonic(deadline_ns, wait_secs as f64);

        self.state.transition(
            tx_id,
            TransactionUpdate {
                status: TransactionStatus::Running,
                stage: TransactionStage::Activating,
                updated_at: utc_now_iso8601(),
                deadline: Some(activating_deadline),
                recovery_action: RecoveryAction::AwaitDevice,
                ap_validated: Some(true),
                error: None,
                desired: None,
                publish_desired: false,
                saved: None,
                verified: None,
                retained_candidate: None,
            },
        )?;

        let iface = spec.interface_name(
            self.backend.wifi_interface(),
            self.backend.ethernet_interface(),
        );
        let is_wifi_client = matches!(spec, ProfileSpec::WifiClient { .. });

        let outcome = (|| -> NetworkResult<()> {
            self.backend
                .activate_connection(profile_name, iface, wait_secs, is_wifi_client)?;
            let observed_ns = miro_ego_core::sys::clock::monotonic_ns().unwrap_or(now_mono_ns);
            let remaining_secs = (deadline_ns.saturating_sub(observed_ns) as f64) / 1_000_000_000.0;
            let verifying_deadline =
                NetworkDeviceDeadline::device_monotonic(deadline_ns, remaining_secs);
            self.state.transition(
                tx_id,
                TransactionUpdate {
                    status: TransactionStatus::Running,
                    stage: TransactionStage::Verifying,
                    updated_at: utc_now_iso8601(),
                    deadline: Some(verifying_deadline),
                    recovery_action: RecoveryAction::AwaitDevice,
                    ap_validated: Some(true),
                    error: None,
                    desired: None,
                    publish_desired: false,
                    saved: None,
                    verified: None,
                    retained_candidate: None,
                },
            )?;
            let _ = self.backend.verify_activated_profile(profile_name, spec)?;
            if is_wifi_client {
                self.backend.promote_wifi_client_autoconnect(profile_name)?;
            } else {
                self.backend
                    .promote_profile_autoconnect(profile_name, spec)?;
            }
            Ok(())
        })();

        match outcome {
            Ok(()) => {
                let mut keep = HashSet::new();
                keep.insert(profile_name.to_owned());
                if is_wifi_client {
                    let _ = self.cleanup_managed_ethernet_if_leaving();
                    self.state
                        .set_lkg_profile(true, Some(profile_name.to_owned()))?;
                } else {
                    let _ = self
                        .backend
                        .disconnect_device(self.backend.wifi_interface());
                    if let Some(existing_wifi) = self.state.lkg_wifi_profile().ok().flatten() {
                        let _ = self.backend.demote_wifi_client_autoconnect(&existing_wifi);
                        keep.insert(existing_wifi);
                    }
                    self.state
                        .set_lkg_profile(false, Some(profile_name.to_owned()))?;
                }
                let _ = self.backend.prune_managed_profiles(&keep);
                self.state.transition(
                    tx_id,
                    TransactionUpdate {
                        status: TransactionStatus::Committed,
                        stage: TransactionStage::Committed,
                        updated_at: utc_now_iso8601(),
                        deadline: None,
                        recovery_action: RecoveryAction::ReconnectTargetLan,
                        ap_validated: Some(true),
                        error: None,
                        desired: Some(desired.clone()),
                        publish_desired: true,
                        saved: Some(true),
                        verified: Some(true),
                        retained_candidate: Some(None),
                    },
                )?;
                Ok(TransactionStatus::Committed)
            }
            Err(err) => {
                let retained = RetainedCandidate {
                    transaction_id: tx_id.to_owned(),
                    profile_name: profile_name.to_owned(),
                    desired: desired.clone(),
                };
                self.fallback_to_rescue(tx_id, &err, Some(retained))
            }
        }
    }

    fn fallback_to_rescue(
        &self,
        tx_id: &str,
        cause: &NetworkError,
        retained: Option<RetainedCandidate>,
    ) -> NetworkResult<TransactionStatus> {
        let _ = self.state.transition(
            tx_id,
            TransactionUpdate {
                status: TransactionStatus::Running,
                stage: TransactionStage::FallingBack,
                updated_at: utc_now_iso8601(),
                deadline: None,
                recovery_action: RecoveryAction::AwaitDevice,
                ap_validated: None,
                error: None,
                desired: None,
                publish_desired: false,
                saved: None,
                verified: None,
                retained_candidate: None,
            },
        );

        let rescued = self.activate_rescue_hotspot_locked().is_ok();
        let mut keep = HashSet::new();
        if let Ok((lkg_wifi, lkg_eth)) = self.state.lkg_profiles() {
            if let Some(lkg_wifi) = lkg_wifi {
                keep.insert(lkg_wifi);
            }
            if let Some(lkg_eth) = lkg_eth {
                keep.insert(lkg_eth);
            }
        }
        if let Some(ref cand) = retained {
            keep.insert(cand.profile_name.clone());
        }
        let _ = self.backend.prune_managed_profiles(&keep);

        let (status, stage, recovery_action) = if rescued {
            (
                TransactionStatus::Rescued,
                TransactionStage::Rescued,
                RecoveryAction::ReconnectRescueAp,
            )
        } else {
            (
                TransactionStatus::Failed,
                TransactionStage::Failed,
                RecoveryAction::ServiceRequired,
            )
        };

        let mut tx_err = map_transaction_error(cause);
        tx_err.retryable = retained.is_some();

        self.state.transition(
            tx_id,
            TransactionUpdate {
                status,
                stage,
                updated_at: utc_now_iso8601(),
                deadline: None,
                recovery_action,
                ap_validated: Some(rescued),
                error: Some(tx_err),
                desired: None,
                publish_desired: false,
                saved: None,
                verified: Some(false),
                retained_candidate: Some(retained),
            },
        )?;
        Ok(status)
    }

    fn is_rescue_hotspot_already_healthy_locked(&self) -> bool {
        let Some(info) = self
            .rescue_info
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .or_else(|| {
                self.backend
                    .ensure_rescue_hotspot(&self.config.device_id, true)
                    .ok()
            })
        else {
            return false;
        };
        let hotspot_spec = ProfileSpec::Hotspot {
            ssid: info.ssid.clone(),
            psk: "placeholder-preserved".to_owned(),
            ipv4_cidr: DEFAULT_HOTSPOT_IPV4_CIDR.to_owned(),
        };
        self.backend
            .verify_activated_profile(&info.profile_name, &hotspot_spec)
            .is_ok()
    }

    fn activate_rescue_hotspot_locked(&self) -> NetworkResult<()> {
        let info = {
            let existing = self.rescue_info.lock().ok().and_then(|g| g.clone());
            match existing {
                Some(info) => info,
                None => self
                    .backend
                    .ensure_rescue_hotspot(&self.config.device_id, true)?,
            }
        };
        let hotspot_spec = ProfileSpec::Hotspot {
            ssid: info.ssid.clone(),
            psk: "placeholder-preserved".to_owned(),
            ipv4_cidr: DEFAULT_HOTSPOT_IPV4_CIDR.to_owned(),
        };
        self.backend.activate_connection(
            &info.profile_name,
            self.backend.wifi_interface(),
            self.config.activation_wait_secs,
            false,
        )?;
        let _ = self
            .backend
            .verify_activated_profile(&info.profile_name, &hotspot_spec)?;
        self.invalidate_observed_cache();
        Ok(())
    }

    fn resolve_apply_spec(
        &self,
        principal_id: &str,
        input: &ApplyDesiredState,
    ) -> NetworkResult<(DesiredState, Option<ProfileSpec>)> {
        match input.mode {
            DesiredMode::Hotspot => Ok((DesiredState::hotspot(), None)),
            DesiredMode::WifiClient => {
                let Some(wifi) = &input.wifi_client else {
                    return Err(NetworkError::Invalid {
                        message:
                            "invalid_network_desired_state: wifi-client mode requires wifi_client object"
                                .to_owned(),
                    });
                };
                validate_wifi_ssid(&wifi.ssid)?;
                let (psk, cred_state) = match wifi.security {
                    WifiSecurity::Open => {
                        if wifi.credential_ref.is_some() {
                            return Err(NetworkError::Invalid {
                                message:
                                    "security_mismatch: open Wi-Fi must not include credential_ref"
                                        .to_owned(),
                            });
                        }
                        (None, CredentialState::Absent)
                    }
                    _ => {
                        let Some(cred_ref) = wifi.credential_ref.as_deref() else {
                            return Err(NetworkError::Invalid {
                                message:
                                    "missing_credential_ref: protected Wi-Fi requires credential_ref"
                                        .to_owned(),
                            });
                        };
                        let passphrase = self
                            .credentials
                            .consume_for_principal(principal_id, cred_ref)?;
                        (Some(passphrase), CredentialState::Stored)
                    }
                };
                let desired =
                    DesiredState::wifi_client(wifi.ssid.clone(), wifi.security, cred_state);
                let spec = ProfileSpec::WifiClient {
                    ssid: wifi.ssid.clone(),
                    security: wifi.security,
                    psk,
                };
                Ok((desired, Some(spec)))
            }
            DesiredMode::EthernetDhcp => Ok((
                DesiredState::ethernet_dhcp(),
                Some(ProfileSpec::EthernetDhcp),
            )),
            DesiredMode::EthernetStatic => {
                let Some(eth) = &input.ethernet else {
                    return Err(NetworkError::Invalid {
                        message: "invalid_static_ipv4: ethernet-static requires ethernet object"
                            .to_owned(),
                    });
                };
                if eth.addressing != EthernetAddressing::Static {
                    return Err(NetworkError::Invalid {
                        message: "invalid_static_ipv4: ethernet-static requires addressing=static"
                            .to_owned(),
                    });
                };
                let Some(static_cfg) = eth.static_ipv4.clone() else {
                    return Err(NetworkError::Invalid {
                        message:
                            "invalid_static_ipv4: ethernet-static requires static_ipv4 configuration"
                                .to_owned(),
                    });
                };
                static_cfg.validate()?;
                Ok((
                    DesiredState::ethernet_static(static_cfg.clone()),
                    Some(ProfileSpec::EthernetStatic(static_cfg)),
                ))
            }
        }
    }

    fn acquire_op_lock(&self) -> NetworkResult<FlockGuard> {
        acquire_network_operation_lock(&self.config.run_dir, LockMode::Exclusive, true)
            .map_err(|err| self.map_lock_error(err))
    }

    fn map_lock_error(&self, err: miro_ego_core::CoreError) -> NetworkError {
        match err {
            miro_ego_core::CoreError::LockBusy { message } => {
                if self.is_busy().unwrap_or(false) {
                    NetworkError::Busy {
                        message: "controller_busy: another network transaction is still active"
                            .to_owned(),
                    }
                } else {
                    NetworkError::Busy {
                        message: format!("capture_active: {message}"),
                    }
                }
            }
            other => NetworkError::Core(other),
        }
    }

    fn write_avahi_if_configured(&self) -> NetworkResult<()> {
        let Some(dir) = &self.config.avahi_dir else {
            return Ok(());
        };
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if !meta.file_type().is_dir() {
                    eprintln!(
                        "miro-ego-network: skipping Avahi write because {} is not a directory",
                        dir.display()
                    );
                    return Ok(());
                }
            }
            Err(err) if is_skippable_avahi_io_error(&err) => {
                eprintln!(
                    "miro-ego-network: skipping Avahi write at {} ({err})",
                    dir.display()
                );
                return Ok(());
            }
            Err(err) => {
                return Err(NetworkError::Backend {
                    message: format!("failed to inspect Avahi directory {}: {err}", dir.display()),
                });
            }
        }

        let effective_label = self
            .config
            .device_label
            .as_deref()
            .map(str::trim)
            .filter(|s| is_valid_device_label(s))
            .map(str::to_owned)
            .or_else(|| {
                if dir == Path::new(DEFAULT_AVAHI_SERVICES_DIR) {
                    read_device_label_from_config(Path::new("/etc/miro-ego/device.json"))
                } else {
                    None
                }
            });
        let record = match effective_label {
            Some(label) => AvahiServiceRecord::for_device_label(
                &label,
                self.config.mdns_port,
                self.config.mdns_scheme,
            ),
            None => AvahiServiceRecord::standard(self.config.mdns_port, self.config.mdns_scheme),
        };
        let xml = record.render_xml()?;
        let target = dir.join(AVAHI_SERVICE_FILENAME);
        if let Ok(meta) = std::fs::symlink_metadata(&target)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
            && (meta.permissions().mode() & 0o777) == 0o644
            && std::fs::read(&target).is_ok_and(|existing| existing == xml.as_bytes())
        {
            return Ok(());
        }
        match miro_ego_core::sys::fs::write_bytes_atomic(&target, xml.as_bytes(), 0o644, true) {
            Ok(()) => Ok(()),
            Err(err) if is_skippable_avahi_io_error(&err) => {
                eprintln!(
                    "miro-ego-network: skipping Avahi write at {} ({err})",
                    target.display()
                );
                Ok(())
            }
            Err(err) => Err(NetworkError::Backend {
                message: format!("failed to write Avahi service {}: {err}", target.display()),
            }),
        }
    }
}

fn read_device_label_from_config(path: &Path) -> Option<String> {
    let val = miro_ego_core::sys::fs::read_bounded_json_value(path, 64 * 1024, 16).ok()?;
    val.get("device")
        .and_then(|d| d.get("device_label"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| is_valid_device_label(s))
        .map(str::to_owned)
}

fn is_skippable_avahi_io_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::NotFound
            | std::io::ErrorKind::PermissionDenied
            | std::io::ErrorKind::ReadOnlyFilesystem
    ) || matches!(
        err.raw_os_error(),
        Some(libc::ENOENT | libc::EACCES | libc::EPERM | libc::EROFS)
    )
}

fn validate_apply_input_shape(input: &ApplyDesiredState) -> NetworkResult<()> {
    match input.mode {
        DesiredMode::Hotspot => Ok(()),
        DesiredMode::WifiClient => {
            let Some(wifi) = &input.wifi_client else {
                return Err(NetworkError::Invalid {
                    message:
                        "invalid_network_desired_state: wifi-client mode requires wifi_client object"
                            .to_owned(),
                });
            };
            validate_wifi_ssid(&wifi.ssid)?;
            match wifi.security {
                WifiSecurity::Open => {
                    if wifi.credential_ref.is_some() {
                        return Err(NetworkError::Invalid {
                            message:
                                "security_mismatch: open Wi-Fi must not include credential_ref"
                                    .to_owned(),
                        });
                    }
                }
                _ => {
                    if wifi.credential_ref.as_deref().is_none_or(str::is_empty) {
                        return Err(NetworkError::Invalid {
                            message:
                                "missing_credential_ref: protected Wi-Fi requires credential_ref"
                                    .to_owned(),
                        });
                    }
                }
            }
            Ok(())
        }
        DesiredMode::EthernetDhcp => Ok(()),
        DesiredMode::EthernetStatic => {
            let Some(eth) = &input.ethernet else {
                return Err(NetworkError::Invalid {
                    message: "invalid_static_ipv4: ethernet-static requires ethernet object"
                        .to_owned(),
                });
            };
            if eth.addressing != EthernetAddressing::Static {
                return Err(NetworkError::Invalid {
                    message: "invalid_static_ipv4: ethernet-static requires addressing=static"
                        .to_owned(),
                });
            };
            let Some(static_cfg) = &eth.static_ipv4 else {
                return Err(NetworkError::Invalid {
                    message:
                        "invalid_static_ipv4: ethernet-static requires static_ipv4 configuration"
                            .to_owned(),
                });
            };
            static_cfg.validate()
        }
    }
}

impl NetworkController for AuthoritativeNetworkController {
    fn status(&self) -> NetworkResult<WifiStatus> {
        self.core.backend.wifi_status()
    }

    fn start_hotspot(&self, ssid: &str) -> NetworkResult<WifiStatus> {
        validate_wifi_ssid(ssid)?;
        let _lock = self.core.acquire_op_lock()?;
        let profile_name = managed_profile_name("hotspot", ssid);
        let existing_path = self.core.backend.profile_path(&profile_name)?;
        let psk = self.core.backend.default_rescue_psk()?;
        let spec = ProfileSpec::Hotspot {
            ssid: ssid.to_owned(),
            psk,
            ipv4_cidr: DEFAULT_HOTSPOT_IPV4_CIDR.to_owned(),
        };
        // Preserve any existing hotspot profile & PSK rather than overwriting it.
        if !existing_path.exists() {
            self.core.backend.write_profile(&profile_name, &spec)?;
        }
        self.core.backend.activate_connection(
            &profile_name,
            self.core.backend.wifi_interface(),
            self.core.config.activation_wait_secs,
            false,
        )?;
        let _ = self
            .core
            .backend
            .verify_activated_profile(&profile_name, &spec)?;
        self.core.invalidate_observed_cache();
        self.core.backend.wifi_status()
    }

    fn connect_station(&self, credentials: &StationCredentials) -> NetworkResult<WifiStatus> {
        validate_wifi_ssid(&credentials.ssid)?;
        let security = if credentials.passphrase.is_empty() {
            WifiSecurity::Open
        } else {
            validate_wifi_psk(&credentials.passphrase)?;
            WifiSecurity::Wpa2Personal
        };
        let cred_ref = if security.requires_credential() {
            Some(
                self.create_credential_for_principal("local-controller", &credentials.passphrase)?
                    .credential_ref,
            )
        } else {
            None
        };
        let idem_key = format!("station-{}", new_uuid_v4());
        let outcome = self.apply(
            "local-controller",
            &idem_key,
            &ApplyDesiredState {
                mode: DesiredMode::WifiClient,
                wifi_client: Some(ApplyWifiClient {
                    ssid: credentials.ssid.clone(),
                    security,
                    credential_ref: cred_ref,
                }),
                ethernet: None,
            },
        )?;
        let terminal_status = if outcome.final_status.is_terminal() {
            outcome.final_status
        } else {
            let wait_timeout = Duration::from_secs(
                self.core
                    .config
                    .activation_wait_secs
                    .saturating_mul(3)
                    .max(15),
            );
            let _ = self.wait_for_idle(wait_timeout)?;
            self.core
                .state
                .find_transaction_status(&outcome.receipt.transaction.transaction_id)?
                .unwrap_or(outcome.final_status)
        };
        if terminal_status != TransactionStatus::Committed {
            return Err(NetworkError::Backend {
                message: format!(
                    "station connection did not commit (status={terminal_status:?}; fell back to rescue hotspot)"
                ),
            });
        }
        self.core.backend.wifi_status()
    }
}

fn spec_from_retained_desired(desired: &DesiredState) -> NetworkResult<ProfileSpec> {
    match desired.mode {
        DesiredMode::Hotspot => Err(NetworkError::Invalid {
            message: "hotspot does not use a retained client candidate".to_owned(),
        }),
        DesiredMode::WifiClient => {
            let Some(wifi) = &desired.wifi_client else {
                return Err(NetworkError::Invalid {
                    message: "retained wifi_client state missing".to_owned(),
                });
            };
            Ok(ProfileSpec::WifiClient {
                ssid: wifi.ssid.clone(),
                security: wifi.security,
                psk: None,
            })
        }
        DesiredMode::EthernetDhcp => Ok(ProfileSpec::EthernetDhcp),
        DesiredMode::EthernetStatic => {
            let Some(StaticIpv4Config { .. }) = desired
                .ethernet
                .as_ref()
                .and_then(|e| e.static_ipv4.as_ref())
            else {
                return Err(NetworkError::Invalid {
                    message: "retained static_ipv4 configuration missing".to_owned(),
                });
            };
            let cfg = desired
                .ethernet
                .as_ref()
                .and_then(|e| e.static_ipv4.clone())
                .ok_or_else(|| NetworkError::Invalid {
                    message: "retained static_ipv4 configuration missing".to_owned(),
                })?;
            Ok(ProfileSpec::EthernetStatic(cfg))
        }
    }
}

fn validate_principal_and_key(principal_id: &str, idempotency_key: &str) -> NetworkResult<()> {
    let valid_token =
        |s: &str| (1..=128).contains(&s.len()) && s.bytes().all(|b| (0x21..=0x7E).contains(&b));
    if !valid_token(principal_id) {
        return Err(NetworkError::Invalid {
            message: "principal_id must be 1..=128 visible ASCII characters".to_owned(),
        });
    }
    if !valid_token(idempotency_key) {
        return Err(NetworkError::Invalid {
            message: "idempotency_key must be 1..=128 visible ASCII characters".to_owned(),
        });
    }
    Ok(())
}

fn compute_request_fingerprint<T: Serialize>(operation: &str, body: &T) -> NetworkResult<String> {
    let payload = serde_json::to_vec(&serde_json::json!({
        "operation": operation,
        "body": body,
    }))
    .map_err(|err| NetworkError::Invalid {
        message: format!("failed to serialize request fingerprint: {err}"),
    })?;
    Ok(hex_encode(Sha256::digest(&payload).as_slice()))
}

fn map_transaction_error(error: &NetworkError) -> TransactionError {
    let text = error.to_string();
    let (code, message) = if text.contains("wifi_auth_failed") {
        ("credential_rejected", "Wi-Fi credential was rejected")
    } else if text.contains("dhcp_timeout") || text.contains("network_timeout") {
        ("dhcp_timeout", "network activation exceeded the deadline")
    } else if text.contains("default_route_missing") {
        ("route_lost", "candidate did not establish a default route")
    } else if text.contains("rescue") || text.contains("hotspot_address_missing") {
        ("rescue_ap_unavailable", "rescue AP could not be validated")
    } else {
        (
            "network_manager_unavailable",
            "NetworkManager could not apply the candidate",
        )
    };
    TransactionError {
        code: code.to_owned(),
        message: message.to_owned(),
        retryable: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nmcli::{CommandOutput, CommandRunner};
    use std::fs;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(tag: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-ctrl-{tag}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct MockNmcliState {
        active_wlan_profile: Option<String>,
        active_wlan_ip: Option<String>,
        active_wlan_route: Option<String>,
        active_eth_profile: Option<String>,
        active_eth_ip: Option<String>,
        active_eth_route: Option<String>,
        fail_client_activation: bool,
        fail_rescue_activation: bool,
        ap_stations: usize,
        fail_station_dump: bool,
        ap_only_wifi_list: bool,
        calls: Vec<Vec<String>>,
    }

    struct MockNmcli {
        inner: Mutex<MockNmcliState>,
    }

    impl MockNmcli {
        fn new(fail_client_activation: bool) -> Arc<Self> {
            Arc::new(Self {
                inner: Mutex::new(MockNmcliState {
                    active_wlan_profile: None,
                    active_wlan_ip: None,
                    active_wlan_route: None,
                    active_eth_profile: None,
                    active_eth_ip: None,
                    active_eth_route: None,
                    fail_client_activation,
                    fail_rescue_activation: false,
                    ap_stations: 0,
                    fail_station_dump: false,
                    ap_only_wifi_list: false,
                    calls: Vec::new(),
                }),
            })
        }
    }

    impl CommandRunner for MockNmcli {
        fn run(
            &self,
            program: &str,
            args: &[&str],
            _timeout: Duration,
        ) -> NetworkResult<CommandOutput> {
            let mut st = self.inner.lock().unwrap();
            st.calls
                .push(args.iter().map(|s| (*s).to_owned()).collect());

            if program == "iw" && args.ends_with(&["station", "dump"]) {
                if st.fail_station_dump {
                    return Ok(CommandOutput {
                        exit_code: 237,
                        stdout: String::new(),
                        stderr: "command failed: No such device (-19)".to_owned(),
                    });
                }
                let mut stdout = String::new();
                for idx in 0..st.ap_stations {
                    stdout.push_str(&format!("Station aa:bb:cc:dd:ee:{idx:02x} (on wlan0)\n"));
                }
                return Ok(CommandOutput {
                    exit_code: 0,
                    stdout,
                    stderr: String::new(),
                });
            }

            if args == ["connection", "reload"] {
                return Ok(CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }

            if args.len() == 3 && args[0] == "device" && args[1] == "disconnect" {
                if args[2] == "eth0" {
                    st.active_eth_profile = None;
                    st.active_eth_ip = None;
                    st.active_eth_route = None;
                } else if args[2] == "wlan0" {
                    st.active_wlan_profile = None;
                    st.active_wlan_ip = None;
                    st.active_wlan_route = None;
                }
                return Ok(CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }

            if args.contains(&"connection") && args.contains(&"up") {
                let id_idx = args.iter().position(|a| *a == "id").unwrap();
                let if_idx = args.iter().position(|a| *a == "ifname").unwrap();
                let profile = args[id_idx + 1];
                let iface = args[if_idx + 1];

                if profile.contains("hotspot") {
                    if st.fail_rescue_activation {
                        return Ok(CommandOutput {
                            exit_code: 4,
                            stdout: String::new(),
                            stderr: "hotspot failed".to_owned(),
                        });
                    }
                    st.active_wlan_profile = Some(profile.to_owned());
                    st.active_wlan_ip = Some(DEFAULT_HOTSPOT_IPV4_CIDR.to_owned());
                    st.active_wlan_route = None;
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    });
                }

                if st.fail_client_activation {
                    return Ok(CommandOutput {
                        exit_code: 4,
                        stdout: String::new(),
                        stderr: "Error: Secrets were required, but not provided (password)"
                            .to_owned(),
                    });
                }

                if iface == "wlan0" {
                    st.active_wlan_profile = Some(profile.to_owned());
                    st.active_wlan_ip = Some("192.168.1.50/24".to_owned());
                    st.active_wlan_route =
                        Some("dst = 0.0.0.0/0, nh = 192.168.1.1, mt = 600".to_owned());
                } else {
                    st.active_eth_profile = Some(profile.to_owned());
                    st.active_eth_ip = Some("10.0.0.20/24".to_owned());
                    st.active_eth_route =
                        Some("dst = 0.0.0.0/0, nh = 10.0.0.1, mt = 100".to_owned());
                }
                return Ok(CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }

            if args.contains(&"device") && args.contains(&"show") {
                let iface = *args.last().unwrap();
                let (conn, ip, route) = if iface == "wlan0" {
                    (
                        st.active_wlan_profile.clone(),
                        st.active_wlan_ip.clone(),
                        st.active_wlan_route.clone(),
                    )
                } else {
                    (
                        st.active_eth_profile.clone(),
                        st.active_eth_ip.clone(),
                        st.active_eth_route.clone(),
                    )
                };
                let mut stdout = String::new();
                if let Some(c) = conn {
                    stdout.push_str("GENERAL.STATE:100 (connected)\n");
                    stdout.push_str(&format!("GENERAL.CONNECTION:{c}\n"));
                    if let Some(a) = ip {
                        stdout.push_str(&format!("IP4.ADDRESS[1]:{a}\n"));
                    }
                    if let Some(r) = route {
                        stdout.push_str(&format!("IP4.ROUTE[1]:{r}\n"));
                    }
                } else {
                    stdout.push_str("GENERAL.STATE:30 (disconnected)\n");
                    stdout.push_str("GENERAL.CONNECTION:--\n");
                }
                return Ok(CommandOutput {
                    exit_code: 0,
                    stdout,
                    stderr: String::new(),
                });
            }

            if args.contains(&"wifi") && args.contains(&"list") {
                let is_ap = st
                    .active_wlan_profile
                    .as_deref()
                    .is_some_and(|p| p.starts_with("miro-ego-hotspot-"));
                let stdout = if st.ap_only_wifi_list && is_ap {
                    "MiroEgo-5B8C4012:WPA2:0\n".to_owned()
                } else {
                    "LabWiFi:WPA2:76\n".to_owned()
                };
                return Ok(CommandOutput {
                    exit_code: 0,
                    stdout,
                    stderr: String::new(),
                });
            }

            Ok(CommandOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    #[test]
    fn failed_station_apply_falls_back_to_rescue_hotspot_and_defers_watchdog() {
        let root = temp_root("failover");
        let mock = MockNmcli::new(true);
        let backend = NmcliBackend::new(mock.clone(), root.join("profiles"), "wlan0", "eth0");
        let state = NetworkStateStore::open_or_init(root.join("network-state.json")).unwrap();
        let cfg = ControllerConfig::new("rdk-x5-serial-42", root.join("run"));
        let ctrl = AuthoritativeNetworkController::new(backend, state, cfg).unwrap();

        assert_eq!(ctrl.watchdog_mode().unwrap(), WatchdogMode::Hotspot);
        let init_status = ctrl.controller_status().unwrap();
        assert!(
            init_status
                .rescue_ssid
                .as_deref()
                .unwrap()
                .starts_with("MiroEgo-")
        );
        assert_eq!(init_status.observed.ap.state, "active");
        assert_eq!(init_status.observed.ap.addresses, vec!["10.42.0.1"]);

        let cred = ctrl.create_credential("wrong-passphrase").unwrap();
        let cred_ref = cred.credential_ref.clone();
        let outcome = ctrl
            .apply(
                "client-1",
                "idem-failover-1",
                &ApplyDesiredState {
                    mode: DesiredMode::WifiClient,
                    wifi_client: Some(ApplyWifiClient {
                        ssid: "LabWiFi".to_owned(),
                        security: WifiSecurity::Wpa2Personal,
                        credential_ref: Some(cred_ref.clone()),
                    }),
                    ethernet: None,
                },
            )
            .unwrap();
        assert_eq!(outcome.final_status, TransactionStatus::Accepted);
        let settled = ctrl.wait_for_idle(Duration::from_secs(5)).unwrap().unwrap();
        assert_eq!(settled.status, TransactionStatus::Rescued);

        // Idempotent replay of the rescued request reflects terminal Rescued status!
        let replayed = ctrl
            .apply(
                "client-1",
                "idem-failover-1",
                &ApplyDesiredState {
                    mode: DesiredMode::WifiClient,
                    wifi_client: Some(ApplyWifiClient {
                        ssid: "LabWiFi".to_owned(),
                        security: WifiSecurity::Wpa2Personal,
                        credential_ref: Some(cred_ref),
                    }),
                    ethernet: None,
                },
            )
            .unwrap();
        assert!(replayed.replayed);
        assert_eq!(replayed.final_status, TransactionStatus::Rescued);
        assert_eq!(
            replayed.receipt.transaction.status,
            TransactionStatus::Rescued
        );

        // Watchdog MUST defer when desired is wifi-client and latest tx is rescued!
        assert_eq!(ctrl.watchdog_mode().unwrap(), WatchdogMode::Defer);

        // Active link must be rescue hotspot (10.42.0.1/24).
        let status = ctrl.status().unwrap();
        assert_eq!(status.mode, crate::NetworkMode::Hotspot);
        assert_eq!(status.ipv4.as_deref(), Some("10.42.0.1"));

        // Now fix upstream and retry the retained candidate!
        mock.inner.lock().unwrap().fail_client_activation = false;
        let retry_outcome = ctrl
            .retry(
                "client-1",
                "idem-retry-1",
                &outcome.receipt.transaction.transaction_id,
            )
            .unwrap();
        assert_eq!(retry_outcome.final_status, TransactionStatus::Accepted);
        let retry_settled = ctrl.wait_for_idle(Duration::from_secs(5)).unwrap().unwrap();
        assert_eq!(retry_settled.status, TransactionStatus::Committed);
        assert_eq!(ctrl.watchdog_mode().unwrap(), WatchdogMode::WifiClient);
        let committed_status = ctrl.controller_status().unwrap();
        assert_eq!(committed_status.observed.wifi_client.state, "connected");
        assert_eq!(
            committed_status.observed.wifi_client.addresses,
            vec!["192.168.1.50"]
        );
        assert_eq!(
            committed_status.observed.default_route,
            crate::nmcli::ObservedDefaultRoute::WifiClient
        );
        let committed_latest = committed_status.transaction.latest.unwrap();
        assert!(committed_latest.rescue.ap_validated);
        assert!(committed_latest.deadline.is_none());
        let tx_json = serde_json::to_value(&committed_latest).unwrap();
        assert!(tx_json.as_object().unwrap().contains_key("deadline"));
        assert!(tx_json["deadline"].is_null());

        // Replay of retry idempotency key returns Committed (even after later transactions!).
        let retry_replay = ctrl
            .retry(
                "client-1",
                "idem-retry-1",
                &outcome.receipt.transaction.transaction_id,
            )
            .unwrap();
        assert!(retry_replay.replayed);
        assert_eq!(retry_replay.final_status, TransactionStatus::Committed);
        assert_eq!(
            retry_replay.receipt.transaction.status,
            TransactionStatus::Committed
        );

        // Forget restores hotspot and removes managed wifi-client profiles.
        let forget_outcome = ctrl.forget("client-1", "idem-forget-1").unwrap();
        assert_eq!(forget_outcome.final_status, TransactionStatus::Accepted);
        let forget_settled = ctrl.wait_for_idle(Duration::from_secs(5)).unwrap().unwrap();
        assert_eq!(forget_settled.status, TransactionStatus::Committed);
        assert_eq!(ctrl.watchdog_mode().unwrap(), WatchdogMode::Hotspot);
        assert!(!ctrl.controller_status().unwrap().saved);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn watchdog_mode_matrix_covers_all_five_modes() {
        let base =
            |mode: DesiredMode, current_active: bool, latest_status: Option<TransactionStatus>| {
                let make_tx = |status: TransactionStatus| crate::state::NetworkTransaction {
                    schema: crate::state::NETWORK_TRANSACTION_SCHEMA.to_owned(),
                    authority_epoch: new_uuid_v4(),
                    source_revision: 1,
                    transaction_id: miro_ego_core::ids::new_uuid_v7(),
                    operation: TransactionOperation::Apply,
                    status,
                    stage: TransactionStage::Committed,
                    desired: DesiredState::hotspot(),
                    accepted_at: "2026-01-01T00:00:00Z".to_owned(),
                    updated_at: "2026-01-01T00:00:01Z".to_owned(),
                    deadline: None,
                    recovery_action: RecoveryAction::None,
                    rescue: Default::default(),
                    error: None,
                };
                StateSnapshot {
                    authority_epoch: new_uuid_v4(),
                    source_revision: 1,
                    saved: mode != DesiredMode::Hotspot,
                    verified: mode != DesiredMode::Hotspot,
                    desired: DesiredState {
                        mode,
                        wifi_client: None,
                        ethernet: None,
                    },
                    transaction: TransactionWindow {
                        current: current_active.then(|| make_tx(TransactionStatus::Running)),
                        latest: latest_status.map(make_tx),
                    },
                }
            };

        assert_eq!(
            compute_watchdog_mode(&base(DesiredMode::Hotspot, false, None)),
            WatchdogMode::Hotspot
        );
        assert_eq!(
            compute_watchdog_mode(&base(DesiredMode::EthernetDhcp, false, None)),
            WatchdogMode::EthernetDhcp
        );
        assert_eq!(
            compute_watchdog_mode(&base(DesiredMode::EthernetStatic, false, None)),
            WatchdogMode::EthernetStatic
        );
        assert_eq!(
            compute_watchdog_mode(&base(
                DesiredMode::WifiClient,
                false,
                Some(TransactionStatus::Committed)
            )),
            WatchdogMode::WifiClient
        );
        assert_eq!(
            compute_watchdog_mode(&base(DesiredMode::WifiClient, true, None)),
            WatchdogMode::Defer
        );
        assert_eq!(
            compute_watchdog_mode(&base(
                DesiredMode::WifiClient,
                false,
                Some(TransactionStatus::Rescued)
            )),
            WatchdogMode::Defer
        );
        assert_eq!(
            compute_watchdog_mode(&base(
                DesiredMode::WifiClient,
                false,
                Some(TransactionStatus::Failed)
            )),
            WatchdogMode::Defer
        );
    }

    #[test]
    fn respects_network_operation_lock_when_held_by_capture() {
        let root = temp_root("oplock");
        let mock = MockNmcli::new(false);
        let backend = NmcliBackend::new(mock, root.join("profiles"), "wlan0", "eth0");
        let state = NetworkStateStore::open_or_init(root.join("network-state.json")).unwrap();
        let cfg = ControllerConfig::new("rdk-x5-lock", root.join("run"));
        let ctrl = AuthoritativeNetworkController::new(backend, state, cfg).unwrap();

        let _capture_guard =
            acquire_network_operation_lock(root.join("run"), LockMode::Exclusive, true).unwrap();

        let err = ctrl.scan().unwrap_err();
        assert!(matches!(err, NetworkError::Busy { .. }));

        let err_forget = ctrl.forget("principal-1", "idem-busy").unwrap_err();
        assert!(matches!(err_forget, NetworkError::Busy { .. }));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn applies_ethernet_static_and_dhcp_modes_cleanly() {
        let root = temp_root("eth-modes");
        let mock = MockNmcli::new(false);
        let backend = NmcliBackend::new(mock.clone(), root.join("profiles"), "wlan0", "eth0");
        let state = NetworkStateStore::open_or_init(root.join("network-state.json")).unwrap();
        let cfg =
            ControllerConfig::new("rdk-x5-eth", root.join("run")).with_synchronous_mutations(true);
        let ctrl = AuthoritativeNetworkController::new(backend, state, cfg).unwrap();

        let dhcp = ctrl
            .apply(
                "client-eth",
                "idem-eth-dhcp",
                &ApplyDesiredState {
                    mode: DesiredMode::EthernetDhcp,
                    wifi_client: None,
                    ethernet: Some(DesiredEthernet {
                        addressing: EthernetAddressing::Dhcp,
                        static_ipv4: None,
                    }),
                },
            )
            .unwrap();
        assert_eq!(dhcp.final_status, TransactionStatus::Committed);
        assert_eq!(ctrl.watchdog_mode().unwrap(), WatchdogMode::EthernetDhcp);

        let static_res = ctrl
            .apply(
                "client-eth",
                "idem-eth-static",
                &ApplyDesiredState {
                    mode: DesiredMode::EthernetStatic,
                    wifi_client: None,
                    ethernet: Some(DesiredEthernet {
                        addressing: EthernetAddressing::Static,
                        static_ipv4: Some(StaticIpv4Config {
                            address: "10.0.0.20".to_owned(),
                            prefix_length: 24,
                            gateway: Some("10.0.0.1".to_owned()),
                            dns: vec!["1.1.1.1".to_owned()],
                        }),
                    }),
                },
            )
            .unwrap();
        assert_eq!(static_res.final_status, TransactionStatus::Committed);
        assert_eq!(ctrl.watchdog_mode().unwrap(), WatchdogMode::EthernetStatic);
        let eth_latest = ctrl
            .controller_status()
            .unwrap()
            .transaction
            .latest
            .unwrap();
        assert!(eth_latest.rescue.ap_validated);
        assert!(eth_latest.deadline.is_none());

        // Superseded ethernet-dhcp profile must have been pruned on EthernetStatic commit!
        let remaining_profiles: Vec<String> = fs::read_dir(root.join("profiles"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !remaining_profiles
                .iter()
                .any(|n| n.starts_with("miro-ego-ethernet-dhcp-"))
        );
        assert!(
            remaining_profiles
                .iter()
                .any(|n| n.starts_with("miro-ego-ethernet-static-"))
        );

        // Switching back to hotspot disconnects managed eth0 and prunes ethernet-static!
        let back_to_ap = ctrl
            .apply(
                "client-eth",
                "idem-back-ap",
                &ApplyDesiredState {
                    mode: DesiredMode::Hotspot,
                    wifi_client: None,
                    ethernet: None,
                },
            )
            .unwrap();
        assert_eq!(back_to_ap.final_status, TransactionStatus::Committed);
        assert!(mock.inner.lock().unwrap().active_eth_profile.is_none());
        let after_ap_profiles: Vec<String> = fs::read_dir(root.join("profiles"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(after_ap_profiles.len(), 1);
        assert!(after_ap_profiles[0].starts_with("miro-ego-hotspot-rescue-"));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn startup_reconciliation_recovers_interrupted_tx_and_preserves_credential_when_busy() {
        let root = temp_root("startup-reconcile");
        let state_path = root.join("network-state.json");

        // Seed an interrupted `Running` transaction on disk to simulate SIGKILL/power-loss.
        {
            let store = NetworkStateStore::open_or_init(&state_path).unwrap();
            let _ = store
                .accept_transaction(
                    TransactionOperation::Apply,
                    DesiredState::wifi_client(
                        "DeadRouter",
                        WifiSecurity::Wpa2Personal,
                        CredentialState::Stored,
                    ),
                    "client-crash",
                    "idem-crashed",
                    "fp-crashed",
                    "2026-11-26T00:00:00Z".to_owned(),
                    true,
                    None,
                )
                .unwrap();
            assert!(store.has_active_transaction().unwrap());
        }

        // Constructing a new controller reconciles startup: brings up rescue AP and settles
        // the interrupted transaction to `Rescued` (`current = None`)!
        let mock = MockNmcli::new(false);
        let backend = NmcliBackend::new(mock.clone(), root.join("profiles"), "wlan0", "eth0");
        let state = NetworkStateStore::open_or_init(&state_path).unwrap();
        let cfg = ControllerConfig::new("rdk-x5-crash", root.join("run"));
        let ctrl = AuthoritativeNetworkController::new(backend, state, cfg).unwrap();

        let status = ctrl.controller_status().unwrap();
        assert!(status.transaction.current.is_none());
        let latest = status.transaction.latest.unwrap();
        assert_eq!(latest.status, TransactionStatus::Rescued);
        assert_eq!(latest.recovery_action, RecoveryAction::ReconnectRescueAp);
        assert_eq!(status.observed.ap.state, "active");

        // Scan must NOT increment source_revision or rewrite network-state.json!
        let rev_before = status.source_revision;
        let scan_res = ctrl.scan().unwrap();
        assert_eq!(scan_res.source_revision, rev_before);
        assert_eq!(
            ctrl.controller_status().unwrap().source_revision,
            rev_before
        );

        // When network-operation.lock is held, `apply` MUST reject with Busy BEFORE consuming
        // single-use `credential_ref`, allowing the same `credential_ref` to succeed once idle!
        let cred = ctrl.create_credential("valid-passphrase-123").unwrap();
        {
            let _ext_lock =
                acquire_network_operation_lock(root.join("run"), LockMode::Exclusive, true)
                    .unwrap();
            let busy_err = ctrl
                .apply(
                    "client-1",
                    "idem-after-lock",
                    &ApplyDesiredState {
                        mode: DesiredMode::WifiClient,
                        wifi_client: Some(ApplyWifiClient {
                            ssid: "LabWiFi".to_owned(),
                            security: WifiSecurity::Wpa2Personal,
                            credential_ref: Some(cred.credential_ref.clone()),
                        }),
                        ethernet: None,
                    },
                )
                .unwrap_err();
            assert!(matches!(busy_err, NetworkError::Busy { .. }));
            assert!(busy_err.to_string().contains("capture_active"));
        }

        // Now that the lock is released, the SAME single-use credential_ref succeeds!
        let ok_apply = ctrl
            .apply(
                "client-1",
                "idem-after-lock",
                &ApplyDesiredState {
                    mode: DesiredMode::WifiClient,
                    wifi_client: Some(ApplyWifiClient {
                        ssid: "LabWiFi".to_owned(),
                        security: WifiSecurity::Wpa2Personal,
                        credential_ref: Some(cred.credential_ref),
                    }),
                    ethernet: None,
                },
            )
            .unwrap();
        assert_eq!(ok_apply.final_status, TransactionStatus::Accepted);
        let settled = ctrl.wait_for_idle(Duration::from_secs(5)).unwrap().unwrap();
        assert_eq!(settled.status, TransactionStatus::Committed);

        // Simulate reboot in WifiClient mode when upstream router is transiently down ->
        // activates rescue AP operationally (Rescued) WITHOUT clobbering persisted.verified=true,
        // defers wifi-watchdog while rescue AP is active, and reconnects cleanly on a later boot!
        let lkg_wifi_prof = ctrl
            .state_store()
            .full_state()
            .unwrap()
            .lkg_wifi_profile
            .unwrap();
        let wifi_keyfile =
            fs::read_to_string(ctrl.backend().profile_path(&lkg_wifi_prof).unwrap()).unwrap();
        assert!(
            wifi_keyfile.contains("autoconnect=true"),
            "verified WifiClient profile must be promoted to autoconnect=true"
        );
        assert!(
            mock.inner.lock().unwrap().calls.iter().any(|c| {
                c == &[
                    "connection".to_owned(),
                    "modify".to_owned(),
                    "id".to_owned(),
                    lkg_wifi_prof.clone(),
                    "connection.autoconnect".to_owned(),
                    "yes".to_owned(),
                ]
            }),
            "verified WifiClient commit must run nmcli connection modify id <profile> connection.autoconnect yes"
        );

        drop(ctrl);
        let mock_down = MockNmcli::new(true);
        let backend2 = NmcliBackend::new(mock_down, root.join("profiles"), "wlan0", "eth0");
        let state2 = NetworkStateStore::open_or_init(&state_path).unwrap();
        let mut cfg2 = ControllerConfig::new("rdk-x5-crash", root.join("run"));
        // Non-existent Avahi directory must gracefully skip without failing startup!
        cfg2.avahi_dir = Some(root.join("missing-etc-avahi-services"));
        let ctrl2 = AuthoritativeNetworkController::new(backend2, state2, cfg2).unwrap();
        assert_eq!(ctrl2.status().unwrap().mode, crate::NetworkMode::Hotspot);
        let st2 = ctrl2.controller_status().unwrap();
        assert!(
            st2.verified,
            "transient router outage at boot must NOT clobber persisted.verified=true"
        );
        assert_eq!(
            st2.transaction.latest.as_ref().map(|t| t.status),
            Some(TransactionStatus::Rescued)
        );
        assert_eq!(ctrl2.watchdog_mode().unwrap(), WatchdogMode::Defer);

        // Next boot when router comes back online -> reconnects automatically without rescue lock-in!
        drop(ctrl2);
        let mock_up_again = MockNmcli::new(false);
        let backend3 = NmcliBackend::new(mock_up_again, root.join("profiles"), "wlan0", "eth0");
        let state3 = NetworkStateStore::open_or_init(&state_path).unwrap();
        let ctrl3 = AuthoritativeNetworkController::new(
            backend3,
            state3,
            ControllerConfig::new("rdk-x5-crash", root.join("run")),
        )
        .unwrap();
        assert_eq!(ctrl3.status().unwrap().mode, crate::NetworkMode::Station);
        assert!(ctrl3.controller_status().unwrap().verified);
        assert_eq!(ctrl3.watchdog_mode().unwrap(), WatchdogMode::WifiClient);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn enforces_principal_bound_credentials_and_operation_scoped_idempotency() {
        let root = temp_root("principal-idem");
        let mock = MockNmcli::new(false);
        let backend = NmcliBackend::new(mock, root.join("profiles"), "wlan0", "eth0");
        let state = NetworkStateStore::open_or_init(root.join("network-state.json")).unwrap();
        let cfg =
            ControllerConfig::new("rdk-x5-sec", root.join("run")).with_synchronous_mutations(true);
        let ctrl = AuthoritativeNetworkController::new(backend, state, cfg).unwrap();

        let cred = ctrl
            .create_credential_for_principal("alice", "alice-secret-psk")
            .unwrap();

        // Different principal cannot consume alice's credential_ref, and alice's ref stays valid!
        let hijack_err = ctrl
            .apply(
                "bob",
                "shared-idem-key",
                &ApplyDesiredState {
                    mode: DesiredMode::WifiClient,
                    wifi_client: Some(ApplyWifiClient {
                        ssid: "LabWiFi".to_owned(),
                        security: WifiSecurity::Wpa2Personal,
                        credential_ref: Some(cred.credential_ref.clone()),
                    }),
                    ethernet: None,
                },
            )
            .unwrap_err();
        assert_eq!(hijack_err.error_code(), Some("credential_ref_not_allowed"));

        // Alice consumes her credential_ref successfully.
        let alice_apply = ctrl
            .apply(
                "alice",
                "shared-idem-key",
                &ApplyDesiredState {
                    mode: DesiredMode::WifiClient,
                    wifi_client: Some(ApplyWifiClient {
                        ssid: "LabWiFi".to_owned(),
                        security: WifiSecurity::Wpa2Personal,
                        credential_ref: Some(cred.credential_ref.clone()),
                    }),
                    ethernet: None,
                },
            )
            .unwrap();
        assert_eq!(alice_apply.final_status, TransactionStatus::Committed);

        // Reusing the already-consumed credential_ref under a new idempotency key returns credential_ref_already_used!
        let reuse_err = ctrl
            .apply(
                "alice",
                "second-idem-key",
                &ApplyDesiredState {
                    mode: DesiredMode::WifiClient,
                    wifi_client: Some(ApplyWifiClient {
                        ssid: "LabWiFi".to_owned(),
                        security: WifiSecurity::Wpa2Personal,
                        credential_ref: Some(cred.credential_ref),
                    }),
                    ethernet: None,
                },
            )
            .unwrap_err();
        assert_eq!(reuse_err.error_code(), Some("credential_ref_already_used"));

        // Same principal + same idempotency_key on a DIFFERENT operation (`forget` vs `apply`)
        // does NOT collide because idempotency is scoped by (principal_id, operation, idempotency_key)!
        let alice_forget = ctrl.forget("alice", "shared-idem-key").unwrap();
        assert!(!alice_forget.replayed);
        assert_eq!(alice_forget.final_status, TransactionStatus::Committed);

        // Different principal using the same key on `apply` also does NOT collide!
        let bob_apply = ctrl
            .apply(
                "bob",
                "shared-idem-key",
                &ApplyDesiredState {
                    mode: DesiredMode::EthernetDhcp,
                    wifi_client: None,
                    ethernet: Some(DesiredEthernet {
                        addressing: EthernetAddressing::Dhcp,
                        static_ipv4: None,
                    }),
                },
            )
            .unwrap();
        assert!(!bob_apply.replayed);
        assert_eq!(bob_apply.final_status, TransactionStatus::Committed);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ethernet_stages_autoconnect_false_disconnects_wlan_on_commit_and_falls_back_on_boot() {
        let root = temp_root("eth-stage-boot");
        let state_path = root.join("network-state.json");
        let mock = MockNmcli::new(true);
        let backend = NmcliBackend::new(mock.clone(), root.join("profiles"), "wlan0", "eth0");
        let state = NetworkStateStore::open_or_init(&state_path).unwrap();
        let cfg = ControllerConfig::new("rdk-x5-eth-boot", root.join("run"))
            .with_synchronous_mutations(true);
        let ctrl = AuthoritativeNetworkController::new(backend, state, cfg).unwrap();

        // 1. Failed EthernetDhcp apply leaves retained candidate with autoconnect=false!
        let failed = ctrl
            .apply(
                "client-eth",
                "idem-eth-fail",
                &ApplyDesiredState {
                    mode: DesiredMode::EthernetDhcp,
                    wifi_client: None,
                    ethernet: Some(DesiredEthernet {
                        addressing: EthernetAddressing::Dhcp,
                        static_ipv4: None,
                    }),
                },
            )
            .unwrap();
        assert_eq!(failed.final_status, TransactionStatus::Rescued);
        let retained_prof = ctrl
            .state_store()
            .full_state()
            .unwrap()
            .retained_candidate
            .unwrap()
            .profile_name;
        let staged_txt =
            fs::read_to_string(ctrl.backend().profile_path(&retained_prof).unwrap()).unwrap();
        assert!(
            staged_txt.contains("autoconnect=false"),
            "unverified Ethernet candidate must remain autoconnect=false"
        );

        // 2. Retry succeeds -> promotes Ethernet profile to autoconnect=true and disconnects wlan0!
        mock.inner.lock().unwrap().fail_client_activation = false;
        let retried = ctrl
            .retry(
                "client-eth",
                "idem-eth-retry",
                &failed.receipt.transaction.transaction_id,
            )
            .unwrap();
        assert_eq!(retried.final_status, TransactionStatus::Committed);
        let promoted_txt =
            fs::read_to_string(ctrl.backend().profile_path(&retained_prof).unwrap()).unwrap();
        assert!(
            promoted_txt.contains("autoconnect=true"),
            "verified Ethernet LKG profile must be promoted to autoconnect=true"
        );
        assert!(
            mock.inner.lock().unwrap().active_wlan_profile.is_none(),
            "committing Ethernet mode must disconnect wlan0"
        );

        // 3. Reboot with eth0 cable unplugged -> reconcile_startup falls back to rescue hotspot
        //    while preserving `verified = true` so subsequent reboots retry eth0!
        drop(ctrl);
        let mock_unplugged = MockNmcli::new(true);
        let backend2 = NmcliBackend::new(mock_unplugged, root.join("profiles"), "wlan0", "eth0");
        let state2 = NetworkStateStore::open_or_init(&state_path).unwrap();
        let ctrl2 = AuthoritativeNetworkController::new(
            backend2,
            state2,
            ControllerConfig::new("rdk-x5-eth-boot", root.join("run")),
        )
        .unwrap();
        assert_eq!(ctrl2.status().unwrap().mode, crate::NetworkMode::Hotspot);
        assert!(ctrl2.controller_status().unwrap().verified);

        // 4. Reboot with eth0 cable plugged back in -> recovers EthernetDhcp automatically!
        drop(ctrl2);
        let mock_plugged = MockNmcli::new(false);
        let backend3 = NmcliBackend::new(mock_plugged, root.join("profiles"), "wlan0", "eth0");
        let state3 = NetworkStateStore::open_or_init(&state_path).unwrap();
        let ctrl3 = AuthoritativeNetworkController::new(
            backend3,
            state3,
            ControllerConfig::new("rdk-x5-eth-boot", root.join("run")),
        )
        .unwrap();
        assert_eq!(ctrl3.status().unwrap().mode, crate::NetworkMode::Offline);
        assert!(ctrl3.controller_status().unwrap().verified);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ethernet_static_startup_unplugged_preserves_verified_and_recovers() {
        let root = temp_root("eth-static-boot");
        let state_path = root.join("network-state.json");
        let mock = MockNmcli::new(false);
        let backend = NmcliBackend::new(mock, root.join("profiles"), "wlan0", "eth0");
        let state = NetworkStateStore::open_or_init(&state_path).unwrap();
        let cfg = ControllerConfig::new("rdk-x5-eth-static", root.join("run"))
            .with_synchronous_mutations(true);
        let ctrl = AuthoritativeNetworkController::new(backend, state, cfg).unwrap();

        let applied = ctrl
            .apply(
                "client-eth",
                "idem-eth-static",
                &ApplyDesiredState {
                    mode: DesiredMode::EthernetStatic,
                    wifi_client: None,
                    ethernet: Some(DesiredEthernet {
                        addressing: EthernetAddressing::Static,
                        static_ipv4: Some(StaticIpv4Config {
                            address: "10.0.0.20".to_owned(),
                            prefix_length: 24,
                            gateway: Some("10.0.0.1".to_owned()),
                            dns: vec!["1.1.1.1".to_owned()],
                        }),
                    }),
                },
            )
            .unwrap();
        assert_eq!(applied.final_status, TransactionStatus::Committed);

        // Reboot with cable unplugged -> Hotspot, verified preserved!
        drop(ctrl);
        let mock_unplugged = MockNmcli::new(true);
        let backend2 = NmcliBackend::new(mock_unplugged, root.join("profiles"), "wlan0", "eth0");
        let state2 = NetworkStateStore::open_or_init(&state_path).unwrap();
        let ctrl2 = AuthoritativeNetworkController::new(
            backend2,
            state2,
            ControllerConfig::new("rdk-x5-eth-static", root.join("run")),
        )
        .unwrap();
        assert_eq!(ctrl2.status().unwrap().mode, crate::NetworkMode::Hotspot);
        assert!(ctrl2.controller_status().unwrap().verified);

        // Reboot with cable plugged back in -> EthernetStatic restored!
        drop(ctrl2);
        let mock_plugged = MockNmcli::new(false);
        let backend3 = NmcliBackend::new(mock_plugged, root.join("profiles"), "wlan0", "eth0");
        let state3 = NetworkStateStore::open_or_init(&state_path).unwrap();
        let ctrl3 = AuthoritativeNetworkController::new(
            backend3,
            state3,
            ControllerConfig::new("rdk-x5-eth-static", root.join("run")),
        )
        .unwrap();
        assert_eq!(ctrl3.status().unwrap().mode, crate::NetworkMode::Offline);
        assert!(ctrl3.controller_status().unwrap().verified);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn non_disruptive_startup_and_idle_rescue_reconnect_preserve_active_sessions() {
        let root = temp_root("rescue-reconnect");
        let state_path = root.join("network-state.json");
        let mock = MockNmcli::new(false);
        let backend = NmcliBackend::new(mock.clone(), root.join("profiles"), "wlan0", "eth0");
        let state = NetworkStateStore::open_or_init(&state_path).unwrap();
        let cfg = ControllerConfig::new("rdk-x5-nondisrupt", root.join("run"))
            .with_synchronous_mutations(true);
        let ctrl = AuthoritativeNetworkController::new(backend, state, cfg).unwrap();

        // Explicit hotspot mode must never auto-reconnect via try_rescue_reconnect.
        let skip_hotspot = ctrl.try_rescue_reconnect().unwrap();
        assert_eq!(skip_hotspot["action"], "skipped");
        assert_eq!(skip_hotspot["reason"], "desired_mode_not_wifi_client");

        // Commit a verified WifiClient profile.
        let cred = ctrl.create_credential("valid-passphrase-123").unwrap();
        let committed = ctrl
            .apply(
                "client-1",
                "idem-wifi-ok",
                &ApplyDesiredState {
                    mode: DesiredMode::WifiClient,
                    wifi_client: Some(ApplyWifiClient {
                        ssid: "LabWiFi".to_owned(),
                        security: WifiSecurity::Wpa2Personal,
                        credential_ref: Some(cred.credential_ref),
                    }),
                    ethernet: None,
                },
            )
            .unwrap();
        assert_eq!(committed.final_status, TransactionStatus::Committed);

        // 1. Restarting controller on the SAME already-connected MockNmcli must NOT call `connection up`!
        drop(ctrl);
        mock.inner.lock().unwrap().calls.clear();
        let backend_restart =
            NmcliBackend::new(mock.clone(), root.join("profiles"), "wlan0", "eth0");
        let state_restart = NetworkStateStore::open_or_init(&state_path).unwrap();
        let ctrl_restart = AuthoritativeNetworkController::new(
            backend_restart,
            state_restart,
            ControllerConfig::new("rdk-x5-nondisrupt", root.join("run")),
        )
        .unwrap();
        assert!(
            !mock
                .inner
                .lock()
                .unwrap()
                .calls
                .iter()
                .any(|c| c.contains(&"up".to_owned())),
            "reconcile_startup must not tear down or re-up an already healthy Wi-Fi client"
        );
        assert_eq!(
            ctrl_restart.watchdog_mode().unwrap(),
            WatchdogMode::WifiClient
        );

        // 2. Simulate transient router outage at boot -> enters passive rescue hotspot (`Rescued`, `Defer`).
        drop(ctrl_restart);
        let mock_rescue = MockNmcli::new(true);
        let backend_rescue =
            NmcliBackend::new(mock_rescue.clone(), root.join("profiles"), "wlan0", "eth0");
        let state_rescue = NetworkStateStore::open_or_init(&state_path).unwrap();
        let ctrl_rescue = AuthoritativeNetworkController::new(
            backend_rescue,
            state_rescue,
            ControllerConfig::new("rdk-x5-nondisrupt", root.join("run"))
                .with_synchronous_mutations(true),
        )
        .unwrap();
        assert_eq!(ctrl_rescue.watchdog_mode().unwrap(), WatchdogMode::Defer);

        // 3. When >=1 station is associated to the rescue AP, try_rescue_reconnect MUST skip!
        mock_rescue.inner.lock().unwrap().ap_stations = 1;
        mock_rescue.inner.lock().unwrap().fail_client_activation = false;
        let skip_client = ctrl_rescue.try_rescue_reconnect().unwrap();
        assert_eq!(skip_client["action"], "skipped");
        assert_eq!(skip_client["reason"], "ap_clients_connected");
        assert_eq!(skip_client["station_count"], 1);
        assert_eq!(
            ctrl_rescue.status().unwrap().mode,
            crate::NetworkMode::Hotspot
        );

        // Fail-closed if `iw station dump` fails!
        mock_rescue.inner.lock().unwrap().ap_stations = 0;
        mock_rescue.inner.lock().unwrap().fail_station_dump = true;
        let skip_iw_err = ctrl_rescue.try_rescue_reconnect().unwrap();
        assert_eq!(skip_iw_err["action"], "skipped");
        assert_eq!(skip_iw_err["reason"], "station_check_failed");

        // 4. When 0 stations are connected, if router is still failing, rescue AP is restored immediately!
        mock_rescue.inner.lock().unwrap().fail_station_dump = false;
        mock_rescue.inner.lock().unwrap().fail_client_activation = true;
        let kept = ctrl_rescue.try_rescue_reconnect().unwrap();
        assert_eq!(kept["action"], "kept_rescue");
        assert_eq!(kept["rescue_restored"], true);
        assert_eq!(
            ctrl_rescue.status().unwrap().mode,
            crate::NetworkMode::Hotspot
        );
        assert_eq!(ctrl_rescue.watchdog_mode().unwrap(), WatchdogMode::Defer);

        // 5. When 0 stations are connected and router recovers, try_rescue_reconnect reconnects & clears Defer
        //    EVEN when single-radio AP mode only lists its own `MiroEgo-*` SSID prior to station switch!
        mock_rescue.inner.lock().unwrap().ap_only_wifi_list = true;
        mock_rescue.inner.lock().unwrap().fail_client_activation = false;
        let reconnected = ctrl_rescue.try_rescue_reconnect().unwrap();
        assert_eq!(reconnected["action"], "reconnected");
        assert_eq!(reconnected["ssid"], "LabWiFi");
        assert_eq!(
            ctrl_rescue.status().unwrap().mode,
            crate::NetworkMode::Station
        );
        assert_eq!(
            ctrl_rescue.watchdog_mode().unwrap(),
            WatchdogMode::WifiClient
        );

        // 6. Also verify manual Wi-Fi reconnect auto-clears stale `Rescued` defer in `watchdog_mode()`!
        ctrl_rescue
            .state_store()
            .record_startup_rescue_preserving_verified(true, "2026-11-28T12:00:00Z".to_owned())
            .unwrap();
        assert_eq!(
            ctrl_rescue.watchdog_mode().unwrap(),
            WatchdogMode::WifiClient,
            "watchdog_mode must auto-clear stale Rescued defer when wlan0 is already healthy on desired SSID"
        );

        // 7. Regression for the overnight "radio-silent black hole": if BOTH Wi-Fi client AND
        //    rescue AP fail during startup reconciliation (e.g. `wlan0` still unavailable right
        //    after `modprobe aic8800_fdrv` or regdomain `00` AP failure), `watchdog_mode()` MUST
        //    remain `WifiClient` (never `Defer`) so `miro-ego-wifi-watchdog` keeps recovering,
        //    and `try_rescue_reconnect()` heals `wlan0` once radio hardware becomes ready!
        drop(ctrl_rescue);
        let mock_dead_radio = MockNmcli::new(true);
        mock_dead_radio.inner.lock().unwrap().fail_rescue_activation = true;
        let backend_dead = NmcliBackend::new(
            mock_dead_radio.clone(),
            root.join("profiles"),
            "wlan0",
            "eth0",
        );
        let state_dead = NetworkStateStore::open_or_init(&state_path).unwrap();
        let ctrl_dead = AuthoritativeNetworkController::new(
            backend_dead,
            state_dead,
            ControllerConfig::new("rdk-x5-nondisrupt", root.join("run"))
                .with_synchronous_mutations(true),
        )
        .unwrap();
        assert_eq!(
            ctrl_dead.status().unwrap().mode,
            crate::NetworkMode::Offline
        );
        assert_eq!(
            ctrl_dead.watchdog_mode().unwrap(),
            WatchdogMode::WifiClient,
            "verified wifi-client must NEVER enter Defer when neither Wi-Fi client nor rescue AP is active"
        );
        // Even if a prior boot had left `Rescued` on disk before radio died, `watchdog_mode()`
        // still returns `WifiClient` while `wlan0` is radio-silent!
        ctrl_dead
            .state_store()
            .record_startup_rescue_preserving_verified(true, "2026-11-29T02:00:00Z".to_owned())
            .unwrap();
        assert_eq!(ctrl_dead.watchdog_mode().unwrap(), WatchdogMode::WifiClient);
        // Once SDIO firmware finishes initializing, `try_rescue_reconnect()` brings up either
        // the rescue AP (if router is still down) or the verified Wi-Fi client!
        mock_dead_radio.inner.lock().unwrap().fail_rescue_activation = false;
        let healed_ap = ctrl_dead.try_rescue_reconnect().unwrap();
        assert_eq!(healed_ap["action"], "kept_rescue");
        assert_eq!(healed_ap["rescue_restored"], true);
        assert_eq!(
            ctrl_dead.status().unwrap().mode,
            crate::NetworkMode::Hotspot
        );
        assert_eq!(ctrl_dead.watchdog_mode().unwrap(), WatchdogMode::Defer);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn controller_status_caches_observed_state_for_short_ttl_and_invalidates_on_mutation() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingRunner {
            inner: Arc<MockNmcli>,
            device_show_calls: AtomicUsize,
        }
        impl CommandRunner for CountingRunner {
            fn run(
                &self,
                program: &str,
                args: &[&str],
                timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                if program == "nmcli" && args.windows(2).any(|w| w == ["device", "show"]) {
                    self.device_show_calls.fetch_add(1, Ordering::SeqCst);
                }
                self.inner.run(program, args, timeout)
            }
        }

        let root = temp_root("status-cache");
        let mock = MockNmcli::new(false);
        let runner = Arc::new(CountingRunner {
            inner: mock,
            device_show_calls: AtomicUsize::new(0),
        });
        let backend = NmcliBackend::new(
            Arc::clone(&runner) as Arc<dyn CommandRunner>,
            root.join("profiles"),
            "wlan0",
            "eth0",
        );
        let state = NetworkStateStore::open_or_init(root.join("state.json")).unwrap();
        let ctrl = AuthoritativeNetworkController::new(
            backend,
            state,
            ControllerConfig::new("rdk-x5-status-cache", root.join("run"))
                .with_synchronous_mutations(true),
        )
        .unwrap();

        runner.device_show_calls.store(0, Ordering::SeqCst);
        let st1 = ctrl.controller_status().unwrap();
        let after_first = runner.device_show_calls.load(Ordering::SeqCst);
        assert!(after_first >= 1);

        // Back-to-back call within TTL must hit the read cache with ZERO extra nmcli spawns!
        let st2 = ctrl.controller_status().unwrap();
        assert_eq!(runner.device_show_calls.load(Ordering::SeqCst), after_first);
        assert_eq!(st1.observed, st2.observed);

        // Mutation invalidates the cache immediately so the next status call re-probes nmcli.
        let _ = ctrl.forget("op-1", "forget-invalidate-cache").unwrap();
        let after_mutation = runner.device_show_calls.load(Ordering::SeqCst);
        let _st3 = ctrl.controller_status().unwrap();
        assert!(
            runner.device_show_calls.load(Ordering::SeqCst) > after_mutation,
            "mutation must invalidate observed status cache"
        );

        fs::remove_dir_all(root).unwrap();
    }

    struct MockFingerprintProbe {
        current: Mutex<Option<KernelNetworkFingerprint>>,
    }

    impl MockFingerprintProbe {
        fn new(initial: KernelNetworkFingerprint) -> Arc<Self> {
            Arc::new(Self {
                current: Mutex::new(Some(initial)),
            })
        }

        fn update(&self, f: impl FnOnce(&mut KernelNetworkFingerprint)) {
            if let Some(fp) = self.current.lock().unwrap().as_mut() {
                f(fp);
            }
        }

        fn set(&self, next: Option<KernelNetworkFingerprint>) {
            *self.current.lock().unwrap() = next;
        }
    }

    impl NetworkFingerprintProbe for MockFingerprintProbe {
        fn fingerprint(&self) -> Option<KernelNetworkFingerprint> {
            self.current.lock().unwrap().clone()
        }
    }

    fn sample_steady_fingerprint() -> KernelNetworkFingerprint {
        use crate::nmcli::{
            DefaultRouteFingerprint, InterfaceKernelFingerprint, PathMetadataStamp,
            ProfileDirFingerprint,
        };
        use std::net::Ipv4Addr;

        KernelNetworkFingerprint {
            sys_net_interfaces: vec!["eth0".to_owned(), "lo".to_owned(), "wlan0".to_owned()],
            wifi: InterfaceKernelFingerprint {
                operstate: Some("up".to_owned()),
                carrier: Some("1".to_owned()),
                carrier_changes: Some("2".to_owned()),
                ifindex: Some("3".to_owned()),
                ipv4_addrs: vec![(Ipv4Addr::new(10, 42, 0, 1), Ipv4Addr::new(255, 255, 255, 0))],
            },
            ethernet: InterfaceKernelFingerprint {
                operstate: Some("down".to_owned()),
                carrier: Some("0".to_owned()),
                carrier_changes: Some("1".to_owned()),
                ifindex: Some("2".to_owned()),
                ipv4_addrs: Vec::new(),
            },
            default_routes: vec![DefaultRouteFingerprint {
                interface: "wlan0".to_owned(),
                gateway_hex: "0101A8C0".to_owned(),
                flags: 0x0003,
                metric: 600,
            }],
            profile_dir: ProfileDirFingerprint {
                dir_meta: Some(PathMetadataStamp {
                    ino: 100,
                    size: 4096,
                    mtime_sec: 1_700_000_000,
                    mtime_nsec: 0,
                    ctime_sec: 1_700_000_000,
                    ctime_nsec: 0,
                }),
                entries: Vec::new(),
            },
            runtime_profile_dir: ProfileDirFingerprint::default(),
            hostname_meta: None,
        }
    }

    #[test]
    fn fingerprint_cache_reuses_steady_state_over_1s_and_invalidates_on_kernel_change() {
        use crate::nmcli::DefaultRouteFingerprint;
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct HookedCountingRunner {
            inner: Arc<MockNmcli>,
            device_show_calls: AtomicUsize,
            flip_fp_on_next_show: AtomicBool,
            probe: Arc<MockFingerprintProbe>,
        }
        impl CommandRunner for HookedCountingRunner {
            fn run(
                &self,
                program: &str,
                args: &[&str],
                timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                if program == "nmcli" && args.windows(2).any(|w| w == ["device", "show"]) {
                    self.device_show_calls.fetch_add(1, Ordering::SeqCst);
                    if self.flip_fp_on_next_show.swap(false, Ordering::SeqCst) {
                        self.probe.update(|fp| {
                            fp.wifi.carrier_changes = Some("99".to_owned());
                        });
                    }
                }
                self.inner.run(program, args, timeout)
            }
        }

        let root = temp_root("fp-cache-steady");
        let mock = MockNmcli::new(false);
        let probe = MockFingerprintProbe::new(sample_steady_fingerprint());
        let runner = Arc::new(HookedCountingRunner {
            inner: mock,
            device_show_calls: AtomicUsize::new(0),
            flip_fp_on_next_show: AtomicBool::new(false),
            probe: Arc::clone(&probe),
        });
        let backend = NmcliBackend::new(
            Arc::clone(&runner) as Arc<dyn CommandRunner>,
            root.join("profiles"),
            "wlan0",
            "eth0",
        );
        let state = NetworkStateStore::open_or_init(root.join("state.json")).unwrap();
        let ctrl = AuthoritativeNetworkController::new(
            backend,
            state,
            ControllerConfig::new("rdk-x5-fp-steady", root.join("run"))
                .with_synchronous_mutations(true)
                .with_fingerprint_probe(Arc::clone(&probe) as Arc<dyn NetworkFingerprintProbe>),
        )
        .unwrap();

        // (a) Steady-state repeated reads across >1s reuse cache with ZERO nmcli calls!
        runner.device_show_calls.store(0, Ordering::SeqCst);
        let st1 = ctrl.controller_status().unwrap();
        let after_cold = runner.device_show_calls.load(Ordering::SeqCst);
        assert!(after_cold >= 1);

        std::thread::sleep(Duration::from_millis(1050));
        for _ in 0..3 {
            let st_cached = ctrl.controller_status().unwrap();
            assert_eq!(st_cached.observed, st1.observed);
        }
        assert_eq!(
            runner.device_show_calls.load(Ordering::SeqCst),
            after_cold,
            "steady-state reads across >1s with unchanged kernel fingerprint must make 0 nmcli calls"
        );

        // (b) Kernel link carrier/operstate change immediately invalidates cache.
        probe.update(|fp| {
            fp.wifi.carrier = Some("0".to_owned());
            fp.wifi.operstate = Some("down".to_owned());
        });
        let _ = ctrl.controller_status().unwrap();
        let after_link_change = runner.device_show_calls.load(Ordering::SeqCst);
        assert!(
            after_link_change > after_cold,
            "operstate/carrier change must immediately invalidate cache"
        );

        // Next read with steady new fingerprint hits cache again.
        let _ = ctrl.controller_status().unwrap();
        assert_eq!(
            runner.device_show_calls.load(Ordering::SeqCst),
            after_link_change
        );

        // IPv4 address change immediately invalidates cache.
        probe.update(|fp| {
            fp.wifi.ipv4_addrs = vec![(
                Ipv4Addr::new(192, 168, 110, 186),
                Ipv4Addr::new(255, 255, 255, 0),
            )];
        });
        let _ = ctrl.controller_status().unwrap();
        let after_ip_change = runner.device_show_calls.load(Ordering::SeqCst);
        assert!(
            after_ip_change > after_link_change,
            "IPv4 change must immediately invalidate cache"
        );

        // Default route change immediately invalidates cache.
        probe.update(|fp| {
            fp.default_routes.push(DefaultRouteFingerprint {
                interface: "eth0".to_owned(),
                gateway_hex: "0100000A".to_owned(),
                flags: 0x0003,
                metric: 100,
            });
        });
        let _ = ctrl.controller_status().unwrap();
        let after_route_change = runner.device_show_calls.load(Ordering::SeqCst);
        assert!(
            after_route_change > after_ip_change,
            "default route change must immediately invalidate cache"
        );

        // Profile directory mtime change immediately invalidates cache.
        probe.update(|fp| {
            if let Some(meta) = fp.profile_dir.dir_meta.as_mut() {
                meta.mtime_sec += 1;
            }
        });
        let _ = ctrl.controller_status().unwrap();
        let after_dir_change = runner.device_show_calls.load(Ordering::SeqCst);
        assert!(
            after_dir_change > after_route_change,
            "profile directory mtime change must immediately invalidate cache"
        );

        // Mid-probe kernel transition must NOT poison the cache.
        probe.update(|fp| {
            fp.wifi.carrier_changes = Some("50".to_owned());
        });
        runner.flip_fp_on_next_show.store(true, Ordering::SeqCst);
        let _ = ctrl.controller_status().unwrap();
        let after_mid_probe = runner.device_show_calls.load(Ordering::SeqCst);
        assert!(after_mid_probe > after_dir_change);
        let _ = ctrl.controller_status().unwrap();
        let after_post_mid_probe = runner.device_show_calls.load(Ordering::SeqCst);
        assert!(
            after_post_mid_probe > after_mid_probe,
            "snapshot collected across a mid-probe kernel change must not be cached"
        );

        // Fail-closed: if fingerprint probe returns None, cache is bypassed.
        probe.set(None);
        let _ = ctrl.controller_status().unwrap();
        let after_none_1 = runner.device_show_calls.load(Ordering::SeqCst);
        assert!(after_none_1 > after_post_mid_probe);
        let _ = ctrl.controller_status().unwrap();
        assert!(
            runner.device_show_calls.load(Ordering::SeqCst) > after_none_1,
            "fingerprint probe returning None must fail closed and re-run nmcli"
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn fingerprint_cache_bypasses_tx_active_and_refreshes_on_safety_ttl_expiry() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingRunner {
            inner: Arc<MockNmcli>,
            device_show_calls: AtomicUsize,
        }
        impl CommandRunner for CountingRunner {
            fn run(
                &self,
                program: &str,
                args: &[&str],
                timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                if program == "nmcli" && args.windows(2).any(|w| w == ["device", "show"]) {
                    self.device_show_calls.fetch_add(1, Ordering::SeqCst);
                }
                self.inner.run(program, args, timeout)
            }
        }

        let root = temp_root("fp-cache-tx-ttl");
        let mock = MockNmcli::new(false);
        let runner = Arc::new(CountingRunner {
            inner: mock,
            device_show_calls: AtomicUsize::new(0),
        });
        let probe = MockFingerprintProbe::new(sample_steady_fingerprint());
        let backend = NmcliBackend::new(
            Arc::clone(&runner) as Arc<dyn CommandRunner>,
            root.join("profiles"),
            "wlan0",
            "eth0",
        );
        let state = NetworkStateStore::open_or_init(root.join("state.json")).unwrap();
        let ctrl = AuthoritativeNetworkController::new(
            backend,
            state,
            ControllerConfig::new("rdk-x5-fp-ttl", root.join("run"))
                .with_synchronous_mutations(true)
                .with_fingerprint_probe(Arc::clone(&probe) as Arc<dyn NetworkFingerprintProbe>)
                .with_observed_cache_safety_ttl(Duration::from_millis(80)),
        )
        .unwrap();

        // Warm cache -> immediate second read hits cache.
        runner.device_show_calls.store(0, Ordering::SeqCst);
        let _ = ctrl.controller_status().unwrap();
        let after_warm = runner.device_show_calls.load(Ordering::SeqCst);
        assert!(after_warm >= 1);
        let _ = ctrl.controller_status().unwrap();
        assert_eq!(runner.device_show_calls.load(Ordering::SeqCst), after_warm);

        // (c) `tx_active == true` bypasses steady-state cache on every call even with identical fingerprint.
        let _ = ctrl
            .state_store()
            .accept_transaction(
                TransactionOperation::Apply,
                DesiredState::hotspot(),
                "principal-tx",
                "idem-tx-active",
                "fp-tx-active",
                "2026-12-02T00:00:00Z".to_owned(),
                true,
                None,
            )
            .unwrap();
        let _ = ctrl.controller_status().unwrap();
        let after_tx_1 = runner.device_show_calls.load(Ordering::SeqCst);
        assert!(after_tx_1 > after_warm);
        let _ = ctrl.controller_status().unwrap();
        let after_tx_2 = runner.device_show_calls.load(Ordering::SeqCst);
        assert!(
            after_tx_2 > after_tx_1,
            "tx_active=true must bypass steady-state observed cache on every read"
        );

        // Settle transaction -> steady-state caching resumes.
        let _ = ctrl
            .state_store()
            .recover_interrupted_transaction(true, "2026-12-02T00:00:01Z".to_owned())
            .unwrap();
        let _ = ctrl.controller_status().unwrap();
        let after_settled = runner.device_show_calls.load(Ordering::SeqCst);
        let _ = ctrl.controller_status().unwrap();
        assert_eq!(
            runner.device_show_calls.load(Ordering::SeqCst),
            after_settled
        );

        // (d) Safety TTL expiry refreshes even when fingerprint is completely unchanged!
        std::thread::sleep(Duration::from_millis(100));
        let _ = ctrl.controller_status().unwrap();
        assert!(
            runner.device_show_calls.load(Ordering::SeqCst) > after_settled,
            "safety TTL expiry must refresh via nmcli even when kernel fingerprint is unchanged"
        );

        // Verify steady vs transitional / failed observation classifier.
        let mut obs = ObservedNetworkState::default();
        assert!(
            !is_steady_observed_state(&obs),
            "all-unavailable empty observation must not be treated as steady"
        );
        obs.ap.state = "active".to_owned();
        assert!(is_steady_observed_state(&obs));
        obs.wifi_client.state = "connecting".to_owned();
        assert!(!is_steady_observed_state(&obs));

        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_real_fingerprint_probe_validates_controller_cache_on_host() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingRunner {
            inner: Arc<MockNmcli>,
            device_show_calls: AtomicUsize,
        }
        impl CommandRunner for CountingRunner {
            fn run(
                &self,
                program: &str,
                args: &[&str],
                timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                if program == "nmcli" && args.windows(2).any(|w| w == ["device", "show"]) {
                    self.device_show_calls.fetch_add(1, Ordering::SeqCst);
                }
                self.inner.run(program, args, timeout)
            }
        }

        let root = temp_root("fp-linux-real");
        let etc_dir = root.join("profiles");
        let run_dir = root.join("runtime-profiles");
        fs::create_dir_all(&etc_dir).unwrap();
        fs::create_dir_all(&run_dir).unwrap();

        let mock = MockNmcli::new(false);
        let runner = Arc::new(CountingRunner {
            inner: mock,
            device_show_calls: AtomicUsize::new(0),
        });
        let backend = NmcliBackend::new(
            Arc::clone(&runner) as Arc<dyn CommandRunner>,
            &etc_dir,
            "wlan0",
            "eth0",
        )
        .with_runtime_profile_dir(&run_dir);
        let state = NetworkStateStore::open_or_init(root.join("state.json")).unwrap();
        let real_probe = Arc::new(LinuxKernelNetworkFingerprintProbe::new(
            "lo",
            "miro-nonexistent-eth99",
            &etc_dir,
            &run_dir,
        ));
        assert!(
            real_probe.fingerprint().is_some(),
            "real Linux fingerprint probe must succeed on host"
        );

        let ctrl = AuthoritativeNetworkController::new(
            backend,
            state,
            ControllerConfig::new("rdk-x5-fp-host", root.join("run"))
                .with_fingerprint_probe(real_probe),
        )
        .unwrap();

        runner.device_show_calls.store(0, Ordering::SeqCst);
        let st1 = ctrl.controller_status().unwrap();
        let after_first = runner.device_show_calls.load(Ordering::SeqCst);
        assert!(after_first >= 1);

        // Sleep past legacy 300ms TTL: real Linux fingerprint validates cache with 0 extra nmcli calls!
        std::thread::sleep(Duration::from_millis(350));
        let st2 = ctrl.controller_status().unwrap();
        assert_eq!(st1.observed, st2.observed);
        assert_eq!(
            runner.device_show_calls.load(Ordering::SeqCst),
            after_first,
            "real Linux kernel fingerprint must keep cache warm past 300ms with 0 nmcli calls"
        );

        // Writing a new profile into etc_dir invalidates cache immediately on the next read.
        fs::write(
            etc_dir.join("external-edit.nmconnection"),
            "[connection]\nid=external\n",
        )
        .unwrap();
        let _ = ctrl.controller_status().unwrap();
        assert!(
            runner.device_show_calls.load(Ordering::SeqCst) > after_first,
            "creating a profile in etc_dir must invalidate real Linux fingerprint cache immediately"
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn controller_status_single_flights_concurrent_cache_miss_nmcli_refreshes() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct SlowCountingRunner {
            inner: Arc<MockNmcli>,
            device_show_calls: AtomicUsize,
        }
        impl CommandRunner for SlowCountingRunner {
            fn run(
                &self,
                program: &str,
                args: &[&str],
                timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                if program == "nmcli" && args.windows(2).any(|w| w == ["device", "show"]) {
                    self.device_show_calls.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(60));
                }
                self.inner.run(program, args, timeout)
            }
        }

        let root = temp_root("singleflight-status");
        let etc_dir = root.join("profiles");
        fs::create_dir_all(&etc_dir).unwrap();
        let runner = Arc::new(SlowCountingRunner {
            inner: MockNmcli::new(false),
            device_show_calls: AtomicUsize::new(0),
        });
        let backend = NmcliBackend::new(
            Arc::clone(&runner) as Arc<dyn CommandRunner>,
            &etc_dir,
            "wlan0",
            "eth0",
        );
        let state = NetworkStateStore::open_or_init(root.join("state.json")).unwrap();
        let ctrl = Arc::new(
            AuthoritativeNetworkController::new(
                backend,
                state,
                ControllerConfig::new("rdk-x5-sf", root.join("run")),
            )
            .unwrap(),
        );
        runner.device_show_calls.store(0, Ordering::SeqCst);
        let _ = ctrl.controller_status().unwrap();
        let single_refresh_calls = runner.device_show_calls.load(Ordering::SeqCst);
        assert!(single_refresh_calls >= 1);

        ctrl.core.invalidate_observed_cache();
        runner.device_show_calls.store(0, Ordering::SeqCst);

        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let c = Arc::clone(&ctrl);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                c.controller_status().unwrap()
            }));
        }
        for h in handles {
            let st = h.join().unwrap();
            assert_eq!(st.schema, NETWORK_CONTROLLER_STATUS_SCHEMA);
        }
        assert_eq!(
            runner.device_show_calls.load(Ordering::SeqCst),
            single_refresh_calls,
            "4 concurrent cold-cache controller_status() calls must coalesce to 1 refresh"
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn dep11_dep12_dep14_dep16_dep19_controller_hardening_and_perf_regression() {
        use std::os::unix::fs::MetadataExt;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct RecordingRunner {
            calls: Mutex<Vec<Vec<String>>>,
            fail_client_up: AtomicBool,
            delay_client_up: Mutex<Duration>,
            wlan_mode: Mutex<String>, // "hotspot" or "client"
            hotspot_profile: Mutex<String>,
            client_profile: Mutex<String>,
            wifi_list_calls: AtomicUsize,
        }

        impl CommandRunner for RecordingRunner {
            fn run(
                &self,
                program: &str,
                args: &[&str],
                _timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                self.calls
                    .lock()
                    .unwrap()
                    .push(args.iter().map(|s| (*s).to_owned()).collect());
                if program == "iw" {
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    });
                }
                if args.contains(&"wifi") && args.contains(&"list") {
                    self.wifi_list_calls.fetch_add(1, Ordering::SeqCst);
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: "yes:StudioWiFi:82\n".to_owned(),
                        stderr: String::new(),
                    });
                }
                if args.contains(&"up") {
                    let id = args
                        .windows(2)
                        .find(|w| w[0] == "id")
                        .map(|w| w[1])
                        .unwrap_or("");
                    if id.contains("wifi-client") {
                        let d = *self.delay_client_up.lock().unwrap();
                        if !d.is_zero() {
                            std::thread::sleep(d);
                        }
                        if self.fail_client_up.load(Ordering::SeqCst) {
                            return Ok(CommandOutput {
                                exit_code: 4,
                                stdout: String::new(),
                                stderr: "Error: IP configuration could not be reserved".to_owned(),
                            });
                        }
                        *self.wlan_mode.lock().unwrap() = "client".to_owned();
                        *self.client_profile.lock().unwrap() = id.to_owned();
                    } else if id.contains("hotspot") {
                        *self.wlan_mode.lock().unwrap() = "hotspot".to_owned();
                        *self.hotspot_profile.lock().unwrap() = id.to_owned();
                    }
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    });
                }
                if args.contains(&"show") && args.contains(&"device") {
                    let mode = self.wlan_mode.lock().unwrap().clone();
                    let prof = self.client_profile.lock().unwrap().clone();
                    let hotspot_prof = self.hotspot_profile.lock().unwrap().clone();
                    let is_all = args.ends_with(&["device", "show"]);
                    let stdout = if mode == "client" {
                        if is_all {
                            format!(
                                "GENERAL.DEVICE:wlan0\nGENERAL.TYPE:wifi\nGENERAL.STATE:100 (connected)\nGENERAL.CONNECTION:{prof}\nIP4.ADDRESS[1]:192.168.1.55/24\nIP4.ROUTE[1]:dst = 0.0.0.0/0, nh = 192.168.1.1, mt = 600\n\nGENERAL.DEVICE:eth0\nGENERAL.TYPE:ethernet\nGENERAL.STATE:20 (unavailable)\nGENERAL.CONNECTION:--\n"
                            )
                        } else {
                            format!(
                                "GENERAL.STATE:100 (connected)\nGENERAL.CONNECTION:{prof}\nIP4.ADDRESS[1]:192.168.1.55/24\nIP4.ROUTE[1]:dst = 0.0.0.0/0, nh = 192.168.1.1, mt = 600\n"
                            )
                        }
                    } else if is_all {
                        format!(
                            "GENERAL.DEVICE:wlan0\nGENERAL.TYPE:wifi\nGENERAL.STATE:100 (connected)\nGENERAL.CONNECTION:{hotspot_prof}\nIP4.ADDRESS[1]:10.42.0.1/24\n\nGENERAL.DEVICE:eth0\nGENERAL.TYPE:ethernet\nGENERAL.STATE:20 (unavailable)\nGENERAL.CONNECTION:--\n"
                        )
                    } else {
                        format!(
                            "GENERAL.STATE:100 (connected)\nGENERAL.CONNECTION:{hotspot_prof}\nIP4.ADDRESS[1]:10.42.0.1/24\n"
                        )
                    };
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout,
                        stderr: String::new(),
                    });
                }
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }

        struct StaticFpProbe(KernelNetworkFingerprint);
        impl NetworkFingerprintProbe for StaticFpProbe {
            fn fingerprint(&self) -> Option<KernelNetworkFingerprint> {
                Some(self.0.clone())
            }
        }

        let root = temp_root("hardening-perf");
        let avahi_dir = root.join("avahi");
        fs::create_dir_all(&avahi_dir).unwrap();
        let runner = Arc::new(RecordingRunner {
            calls: Mutex::new(Vec::new()),
            fail_client_up: AtomicBool::new(false),
            delay_client_up: Mutex::new(Duration::ZERO),
            wlan_mode: Mutex::new("hotspot".to_owned()),
            hotspot_profile: Mutex::new("miro-ego-hotspot-rescue-init".to_owned()),
            client_profile: Mutex::new(String::new()),
            wifi_list_calls: AtomicUsize::new(0),
        });
        let backend = NmcliBackend::new(runner.clone(), root.join("profiles"), "wlan0", "eth0");
        let state = NetworkStateStore::open_or_init(root.join("state.json")).unwrap();
        let mut cfg = ControllerConfig::new("rdk-x5-hardening", root.join("run"))
            .with_synchronous_mutations(true)
            .with_device_label("Studio Rig #1");
        cfg.avahi_dir = Some(avahi_dir.clone());
        cfg.mdns_port = 8443;
        cfg.mdns_scheme = MdnsScheme::Https;
        let ctrl = AuthoritativeNetworkController::new(backend, state, cfg).unwrap();

        // DEP-12: Avahi preserves custom `device_label` and skips redundant rewrite when unchanged.
        let avahi_file = avahi_dir.join(AVAHI_SERVICE_FILENAME);
        let avahi_xml = fs::read_to_string(&avahi_file).unwrap();
        assert!(avahi_xml.contains("<name replace-wildcards=\"no\">Studio Rig #1</name>"));
        assert!(avahi_xml.contains("<port>8443</port>"));
        assert!(avahi_xml.contains("<txt-record>scheme=https</txt-record>"));
        let ino_before = fs::symlink_metadata(&avahi_file).unwrap().ino();
        ctrl.ensure_rescue_hotspot(true).unwrap();
        let ino_after = fs::symlink_metadata(&avahi_file).unwrap().ino();
        assert_eq!(
            ino_before, ino_after,
            "unchanged Avahi XML must skip atomic rewrite/fsync"
        );

        // DEP-11 + DEP-19: Candidate activation passes clamped `--wait 10` (not default 25s) and
        // `verify_activated_profile` never invokes `nmcli device wifi list`.
        runner.calls.lock().unwrap().clear();
        runner.wifi_list_calls.store(0, Ordering::SeqCst);
        let cred = ctrl.create_credential("StrongPassphrase!1").unwrap();
        let applied = ctrl
            .apply(
                "op",
                "idem-apply-1",
                &ApplyDesiredState {
                    mode: DesiredMode::WifiClient,
                    wifi_client: Some(ApplyWifiClient {
                        ssid: "StudioWiFi".to_owned(),
                        security: WifiSecurity::Wpa2Personal,
                        credential_ref: Some(cred.credential_ref),
                    }),
                    ethernet: None,
                },
            )
            .unwrap();
        assert_eq!(applied.final_status, TransactionStatus::Committed);
        let up_call = runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.contains(&"up".to_owned()))
            .cloned()
            .unwrap();
        let wait_idx = up_call.iter().position(|a| a == "--wait").unwrap();
        assert_eq!(
            up_call[wait_idx + 1],
            "10",
            "DEP-11: candidate activation must pass clamped wait_secs=10"
        );
        assert_eq!(
            runner.wifi_list_calls.load(Ordering::SeqCst),
            0,
            "DEP-19: activation verification must not invoke nmcli device wifi list"
        );

        // DEP-14: Failed tx1 retains candidate; subsequent interrupted tx2 MUST clear retained
        // candidate and reject retry cleanly!
        runner.fail_client_up.store(true, Ordering::SeqCst);
        let cred2 = ctrl.create_credential("StrongPassphrase!2").unwrap();
        let rescued_tx1 = ctrl
            .apply(
                "op",
                "idem-apply-2",
                &ApplyDesiredState {
                    mode: DesiredMode::WifiClient,
                    wifi_client: Some(ApplyWifiClient {
                        ssid: "FlakyAP".to_owned(),
                        security: WifiSecurity::Wpa2Personal,
                        credential_ref: Some(cred2.credential_ref),
                    }),
                    ethernet: None,
                },
            )
            .unwrap();
        assert_eq!(rescued_tx1.final_status, TransactionStatus::Rescued);
        let retained_before = ctrl
            .state_store()
            .full_state()
            .unwrap()
            .retained_candidate
            .unwrap();
        assert_eq!(
            retained_before.transaction_id,
            rescued_tx1.receipt.transaction.transaction_id
        );

        // Deleting the retained profile file makes retry fail cleanly even with matching tx_id.
        let prof_path = ctrl
            .backend()
            .profile_path(&retained_before.profile_name)
            .unwrap();
        let saved_profile_bytes = fs::read(&prof_path).unwrap();
        fs::remove_file(&prof_path).unwrap();
        let missing_err = ctrl
            .retry(
                "op",
                "idem-retry-missing",
                &rescued_tx1.receipt.transaction.transaction_id,
            )
            .unwrap_err();
        assert!(
            missing_err
                .to_string()
                .contains("transaction_not_retryable")
        );
        fs::write(&prof_path, &saved_profile_bytes).unwrap();

        // Starting a new Apply (non-retry) clears stale retained_candidate immediately, and
        // `recover_interrupted_transaction` also clears it.
        let tx2_accepted = ctrl
            .state_store()
            .accept_transaction(
                TransactionOperation::Apply,
                DesiredState::ethernet_dhcp(),
                "op",
                "idem-apply-3",
                "fp-apply-3",
                "2026-12-03T00:00:00Z".to_owned(),
                false,
                None,
            )
            .unwrap();
        assert!(
            ctrl.state_store()
                .full_state()
                .unwrap()
                .retained_candidate
                .is_none()
        );
        let recovered = ctrl
            .state_store()
            .recover_interrupted_transaction(true, "2026-12-03T00:00:05Z".to_owned())
            .unwrap()
            .unwrap();
        assert_eq!(
            recovered.transaction_id,
            tx2_accepted.receipt.transaction.transaction_id
        );
        assert!(
            ctrl.state_store()
                .full_state()
                .unwrap()
                .retained_candidate
                .is_none()
        );
        let stale_retry_err = ctrl
            .retry("op", "idem-retry-tx2", &recovered.transaction_id)
            .unwrap_err();
        assert!(
            stale_retry_err
                .to_string()
                .contains("transaction_not_retryable")
        );

        // DEP-16 + DEP-19 (fingerprint cache in watchdog_mode + async non-blocking rescue_reconnect):
        drop(ctrl);
        let root_async = temp_root("async-reconnect-fp");
        let state_async = NetworkStateStore::open_or_init(root_async.join("state.json")).unwrap();
        let runner_async = Arc::new(RecordingRunner {
            calls: Mutex::new(Vec::new()),
            fail_client_up: AtomicBool::new(false),
            delay_client_up: Mutex::new(Duration::ZERO),
            wlan_mode: Mutex::new("hotspot".to_owned()),
            hotspot_profile: Mutex::new("miro-ego-hotspot-rescue-init".to_owned()),
            client_profile: Mutex::new(String::new()),
            wifi_list_calls: AtomicUsize::new(0),
        });
        let backend_async = NmcliBackend::new(
            runner_async.clone(),
            root_async.join("profiles"),
            "wlan0",
            "eth0",
        );
        let fp = KernelNetworkFingerprint::default();
        let cfg_sync_setup = ControllerConfig::new("rdk-x5-async", root_async.join("run"))
            .with_synchronous_mutations(true);
        let ctrl_setup =
            AuthoritativeNetworkController::new(backend_async, state_async, cfg_sync_setup)
                .unwrap();
        let cred_a = ctrl_setup.create_credential("StrongPassphrase!9").unwrap();
        ctrl_setup
            .apply(
                "op",
                "idem-a1",
                &ApplyDesiredState {
                    mode: DesiredMode::WifiClient,
                    wifi_client: Some(ApplyWifiClient {
                        ssid: "StudioWiFi".to_owned(),
                        security: WifiSecurity::Wpa2Personal,
                        credential_ref: Some(cred_a.credential_ref),
                    }),
                    ethernet: None,
                },
            )
            .unwrap();
        drop(ctrl_setup);

        // Restart in production async mode (`synchronous_mutations: false`) with fingerprint probe,
        // simulating rescue AP active while upstream router is temporarily slow (200ms).
        *runner_async.wlan_mode.lock().unwrap() = "hotspot".to_owned();
        runner_async.fail_client_up.store(true, Ordering::SeqCst);
        let backend_prod = NmcliBackend::new(
            runner_async.clone(),
            root_async.join("profiles"),
            "wlan0",
            "eth0",
        );
        let state_prod = NetworkStateStore::open_or_init(root_async.join("state.json")).unwrap();
        let ctrl_prod = AuthoritativeNetworkController::new(
            backend_prod,
            state_prod,
            ControllerConfig::new("rdk-x5-async", root_async.join("run"))
                .with_fingerprint_probe(Arc::new(StaticFpProbe(fp))),
        )
        .unwrap();

        // Warm fingerprint cache via one watchdog_mode(), then verify 5 subsequent calls fork 0 nmcli!
        assert_eq!(ctrl_prod.watchdog_mode().unwrap(), WatchdogMode::Defer);
        runner_async.calls.lock().unwrap().clear();
        for _ in 0..5 {
            assert_eq!(ctrl_prod.watchdog_mode().unwrap(), WatchdogMode::Defer);
        }
        assert!(
            runner_async.calls.lock().unwrap().is_empty(),
            "DEP-19: cached watchdog_mode() with unchanged kernel fingerprint must spawn 0 nmcli calls"
        );

        // Async try_rescue_reconnect must return "accepted" immediately even while activation sleeps 200ms!
        runner_async.fail_client_up.store(false, Ordering::SeqCst);
        *runner_async.delay_client_up.lock().unwrap() = Duration::from_millis(200);
        runner_async.calls.lock().unwrap().clear();
        let t0 = Instant::now();
        let resp = ctrl_prod.try_rescue_reconnect().unwrap();
        assert_eq!(resp["action"], "accepted");
        assert_eq!(resp["ssid"], "StudioWiFi");
        assert!(
            t0.elapsed() < Duration::from_millis(120),
            "DEP-16: async rescue_reconnect must return immediately, elapsed={:?}",
            t0.elapsed()
        );
        // Concurrent reconnect while worker is active returns skipped/controller_busy immediately!
        let busy = ctrl_prod.try_rescue_reconnect().unwrap();
        assert_eq!(busy["action"], "skipped");
        // Wait for async worker to finish and verify `--wait 10` was passed.
        ctrl_prod.wait_for_idle(Duration::from_secs(5)).unwrap();
        let reconnect_up = runner_async
            .calls
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.contains(&"up".to_owned()))
            .cloned()
            .unwrap();
        let wait_pos = reconnect_up.iter().position(|a| a == "--wait").unwrap();
        assert_eq!(reconnect_up[wait_pos + 1], "10");

        drop(ctrl_prod);
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(root_async).unwrap();
    }

    #[test]
    fn r2_dep04_worker_drop_releases_flock_before_idle_wakeup() {
        let root = temp_root("r2-dep04-lock-order");
        let state = NetworkStateStore::open_or_init(root.join("state.json")).unwrap();
        let runner = MockNmcli::new(false);
        let backend = NmcliBackend::new(runner, root.join("profiles"), "wlan0", "eth0");
        let ctrl = AuthoritativeNetworkController::new(
            backend,
            state,
            ControllerConfig::new("rdk-x5-dep04", root.join("run")),
        )
        .unwrap();

        // Direct deterministic drop-ordering verification: hold `network-operation.lock` inside
        // `NetworkWorkerDropGuard` while a waiter sleeps on `idle_cv` for `!active`. The instant
        // the waiter wakes, acquiring `network-operation.lock` non-blockingly MUST succeed (never
        // seeing `LockBusy` / spurious `capture_active`).
        for _ in 0..25 {
            let lock = ctrl.core.acquire_op_lock().unwrap();
            {
                let mut wg = ctrl.core.worker.state.lock().unwrap();
                wg.active = true;
            }
            let core_waiter = Arc::clone(&ctrl.core);
            let waiter = std::thread::spawn(move || {
                let mut wg = core_waiter.worker.state.lock().unwrap();
                while wg.active {
                    wg = core_waiter.worker.idle_cv.wait(wg).unwrap();
                }
                drop(wg);
                core_waiter.acquire_op_lock().expect(
                    "R2-DEP-04: flock must already be released before idle_cv wakes callers",
                );
            });
            std::thread::sleep(Duration::from_millis(2));
            let worker_guard = NetworkWorkerDropGuard {
                core: Arc::clone(&ctrl.core),
                held_lock: Some(lock),
                completed_cleanly: true,
            };
            drop(worker_guard);
            waiter.join().unwrap();
        }

        // End-to-end async mutation followed immediately by another op-lock acquisition after
        // `wait_for_idle` must never spuriously report `capture_active`.
        ctrl.apply(
            "op",
            "idem-dep04-1",
            &ApplyDesiredState {
                mode: DesiredMode::EthernetDhcp,
                wifi_client: None,
                ethernet: None,
            },
        )
        .unwrap();
        ctrl.wait_for_idle(Duration::from_secs(5)).unwrap();
        let immediate_lock = ctrl.core.acquire_op_lock();
        assert!(
            immediate_lock.is_ok(),
            "R2-DEP-04: op lock must be free immediately after wait_for_idle, got {:?}",
            immediate_lock.err()
        );
        drop(immediate_lock);
        drop(ctrl);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn r2_dep10_watchdog_mode_defers_while_async_rescue_reconnect_is_busy() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct BlockingReconnectRunner {
            arm_block: AtomicBool,
            wlan_disconnected: AtomicBool,
            active_profile: Mutex<String>,
            entered_up: Arc<(Mutex<bool>, std::sync::Condvar)>,
            release_up: Arc<(Mutex<bool>, std::sync::Condvar)>,
        }
        impl CommandRunner for BlockingReconnectRunner {
            fn run(
                &self,
                program: &str,
                args: &[&str],
                _timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                if program == "iw" {
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    });
                }
                if args.contains(&"up") {
                    if let Some(pos) = args.iter().position(|a| *a == "id")
                        && let Some(prof) = args.get(pos + 1)
                    {
                        *self.active_profile.lock().unwrap() = (*prof).to_owned();
                    }
                    if self.arm_block.swap(false, Ordering::SeqCst) {
                        // Simulate tearing down rescue AP while probing upstream Wi-Fi!
                        self.wlan_disconnected.store(true, Ordering::SeqCst);
                        {
                            let (lock, cv) = &*self.entered_up;
                            *lock.lock().unwrap() = true;
                            cv.notify_all();
                        }
                        let (lock, cv) = &*self.release_up;
                        let mut released = lock.lock().unwrap();
                        while !*released {
                            released = cv.wait(released).unwrap();
                        }
                        self.wlan_disconnected.store(false, Ordering::SeqCst);
                    }
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    });
                }
                if args.contains(&"show") && args.contains(&"wlan0") {
                    if self.wlan_disconnected.load(Ordering::SeqCst) {
                        return Ok(CommandOutput {
                            exit_code: 0,
                            stdout: "GENERAL.STATE:30 (disconnected)\nGENERAL.CONNECTION:--\n"
                                .to_owned(),
                            stderr: String::new(),
                        });
                    }
                    let prof = self.active_profile.lock().unwrap().clone();
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: format!(
                            "GENERAL.STATE:100 (connected)\nGENERAL.CONNECTION:{prof}\nIP4.ADDRESS[1]:192.0.2.55/24\nIP4.ROUTE[1]:dst = 0.0.0.0/0, nh = 192.0.2.1, mt = 600\n"
                        ),
                        stderr: String::new(),
                    });
                }
                if args.contains(&"wifi") && args.contains(&"list") {
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: "yes:LabNet:80\n".to_owned(),
                        stderr: String::new(),
                    });
                }
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }

        let root = temp_root("r2-dep10-watchdog-busy");
        let entered_up = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let release_up = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let runner = Arc::new(BlockingReconnectRunner {
            arm_block: AtomicBool::new(false),
            wlan_disconnected: AtomicBool::new(false),
            active_profile: Mutex::new("miro-ego-wifi-client".to_owned()),
            entered_up: Arc::clone(&entered_up),
            release_up: Arc::clone(&release_up),
        });

        // First commit a verified wifi-client LKG profile cleanly (synchronous setup).
        {
            let setup_state = NetworkStateStore::open_or_init(root.join("state.json")).unwrap();
            let setup_backend = NmcliBackend::new(
                MockNmcli::new(false),
                root.join("profiles"),
                "wlan0",
                "eth0",
            );
            let setup_ctrl = AuthoritativeNetworkController::new(
                setup_backend,
                setup_state,
                ControllerConfig::new("rdk-x5-dep10", root.join("run"))
                    .with_synchronous_mutations(true),
            )
            .unwrap();
            let cred = setup_ctrl.create_credential("StrongPass123!").unwrap();
            setup_ctrl
                .apply(
                    "op",
                    "idem-dep10-setup",
                    &ApplyDesiredState {
                        mode: DesiredMode::WifiClient,
                        wifi_client: Some(ApplyWifiClient {
                            ssid: "LabNet".to_owned(),
                            security: WifiSecurity::Wpa2Personal,
                            credential_ref: Some(cred.credential_ref),
                        }),
                        ethernet: None,
                    },
                )
                .unwrap();
            setup_ctrl
                .state_store()
                .record_startup_rescue_preserving_verified(true, utc_now_iso8601())
                .unwrap();
        }

        // Start async controller cleanly, THEN set wlan0 disconnected and arm the reconnect barrier.
        let state = NetworkStateStore::open_or_init(root.join("state.json")).unwrap();
        let backend = NmcliBackend::new(runner.clone(), root.join("profiles"), "wlan0", "eth0");
        let ctrl = AuthoritativeNetworkController::new(
            backend,
            state,
            ControllerConfig::new("rdk-x5-dep10", root.join("run")),
        )
        .unwrap();
        runner.wlan_disconnected.store(true, Ordering::SeqCst);
        runner.arm_block.store(true, Ordering::SeqCst);

        let resp = ctrl.try_rescue_reconnect().unwrap();
        assert_eq!(resp["action"], "accepted");

        // Wait until async worker is inside `nmcli connection up` (wlan0 disconnected, no AP).
        {
            let (lock, cv) = &*entered_up;
            let mut started = lock.lock().unwrap();
            while !*started {
                started = cv.wait(started).unwrap();
            }
        }
        assert!(ctrl.core.is_busy().unwrap());
        assert_eq!(
            ctrl.watchdog_mode().unwrap(),
            WatchdogMode::Defer,
            "R2-DEP-10: watchdog_mode() must return Defer while async rescue_reconnect is busy"
        );

        // Release worker and verify it settles back to WifiClient.
        {
            let (lock, cv) = &*release_up;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        ctrl.wait_for_idle(Duration::from_secs(5)).unwrap();
        assert_eq!(ctrl.watchdog_mode().unwrap(), WatchdogMode::WifiClient);

        drop(ctrl);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn v34_dep09_dep11_watchdog_does_not_defer_on_client_10_42_or_hotspot_name_and_zeroizes_creds()
    {
        // DEP-09: A verified Wi-Fi client connected to a tether assigning `10.42.0.1/24` (or a
        // client profile named `"Lab-hotspot"`) MUST NOT trigger `is_rescue_hotspot_active_on_wlan`
        // or force `watchdog_mode()` to `Defer`!
        struct TetherClientRunner;
        impl CommandRunner for TetherClientRunner {
            fn run(
                &self,
                _program: &str,
                args: &[&str],
                _timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                let stdout = if args.contains(&"show") && args.contains(&"wlan0") {
                    concat!(
                        "GENERAL.STATE:100 (connected)\n",
                        "GENERAL.CONNECTION:Lab-hotspot\n",
                        "IP4.ADDRESS[1]:10.42.0.1/24\n",
                        "IP4.ROUTE[1]:dst = 0.0.0.0/0, nh = 10.42.0.254, mt = 600\n",
                    )
                    .to_owned()
                } else if args.contains(&"show") && !args.contains(&"eth0") {
                    concat!(
                        "GENERAL.DEVICE:wlan0\n",
                        "GENERAL.TYPE:wifi\n",
                        "GENERAL.STATE:100 (connected)\n",
                        "GENERAL.CONNECTION:Lab-hotspot\n",
                        "IP4.ADDRESS[1]:10.42.0.1/24\n",
                        "IP4.ROUTE[1]:dst = 0.0.0.0/0, nh = 10.42.0.254, mt = 600\n",
                    )
                    .to_owned()
                } else if args.contains(&"wifi") && args.contains(&"list") {
                    "yes:PhoneTether:80\n".to_owned()
                } else {
                    String::new()
                };
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout,
                    stderr: String::new(),
                })
            }
        }

        let root = std::env::temp_dir().join(format!("miro-ego-v34-ctrl-dep09-{}", new_uuid_v4()));
        fs::create_dir_all(root.join("run")).unwrap();
        fs::create_dir_all(root.join("profiles")).unwrap();
        let state_path = root.join("state.json");
        let state = NetworkStateStore::open_or_init(&state_path).unwrap();
        let lkg_prof = "miro-ego-wifi-client-112233445566".to_owned();
        fs::write(
            root.join("profiles").join(format!("{lkg_prof}.nmconnection")),
            "[connection]\nid=miro-ego-wifi-client-112233445566\ntype=wifi\nautoconnect=true\n[wifi]\nmode=infrastructure\nssid=PhoneTether\n",
        )
        .unwrap();
        let accepted = state
            .accept_transaction(
                TransactionOperation::Apply,
                DesiredState::wifi_client(
                    "PhoneTether".to_owned(),
                    WifiSecurity::Wpa2Personal,
                    CredentialState::Stored,
                ),
                "op-1",
                "k-dep09",
                &"c".repeat(64),
                utc_now_iso8601(),
                true,
                None,
            )
            .unwrap();
        state.set_lkg_profile(true, Some(lkg_prof)).unwrap();
        state
            .transition(
                &accepted.receipt.transaction.transaction_id,
                TransactionUpdate {
                    status: TransactionStatus::Committed,
                    stage: TransactionStage::Committed,
                    updated_at: utc_now_iso8601(),
                    deadline: None,
                    recovery_action: RecoveryAction::ReconnectTargetLan,
                    ap_validated: Some(true),
                    error: None,
                    desired: Some(DesiredState::wifi_client(
                        "PhoneTether".to_owned(),
                        WifiSecurity::Wpa2Personal,
                        CredentialState::Stored,
                    )),
                    publish_desired: true,
                    saved: Some(true),
                    verified: Some(true),
                    retained_candidate: Some(None),
                },
            )
            .unwrap();

        let backend = NmcliBackend::new(
            Arc::new(TetherClientRunner),
            root.join("profiles"),
            "wlan0",
            "eth0",
        );
        let ctrl = AuthoritativeNetworkController::new(
            backend,
            state,
            ControllerConfig::new("rdk-x5-dep09", root.join("run")),
        )
        .unwrap();
        assert!(
            !ctrl.core.is_rescue_hotspot_active_on_wlan(),
            "DEP-09: client profile 'Lab-hotspot' with 10.42.0.1/24 must NOT be treated as rescue AP"
        );
        assert_eq!(
            ctrl.watchdog_mode().unwrap(),
            WatchdogMode::WifiClient,
            "DEP-09: watchdog_mode() must remain WifiClient, not Defer"
        );

        // DEP-11: EphemeralCredentialStore clear/drop zeroizes stored passphrases cleanly.
        let store = EphemeralCredentialStore::new(60);
        let receipt = store
            .issue_for_principal("op-1", "my-ephemeral-secret-99")
            .unwrap();
        store.clear();
        assert!(
            store
                .consume_for_principal("op-1", &receipt.credential_ref)
                .is_err()
        );

        drop(ctrl);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reconcile_startup_preserves_healthy_links_avoids_double_rescue_and_false_retryable() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Uninitialized default state (`source_revision == 0`, `latest == None`) preserves an
        // already healthy pre-provisioned Wi-Fi client link instead of tearing it down for AP.
        struct HealthyWifiRunner {
            up_calls: Arc<AtomicUsize>,
        }
        impl CommandRunner for HealthyWifiRunner {
            fn run(
                &self,
                program: &str,
                args: &[&str],
                _t: Duration,
            ) -> NetworkResult<CommandOutput> {
                if program == "nmcli" && args.contains(&"up") {
                    self.up_calls.fetch_add(1, Ordering::SeqCst);
                }
                if program == "nmcli" && args.contains(&"show") && args.contains(&"device") {
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: concat!(
                            "GENERAL.DEVICE:wlan0\n",
                            "GENERAL.TYPE:wifi\n",
                            "GENERAL.STATE:100 (connected)\n",
                            "GENERAL.CONNECTION:FactoryLabWiFi\n",
                            "IP4.ADDRESS[1]:192.168.110.2/24\n",
                            "IP4.ROUTE[1]:dst = 0.0.0.0/0, nh = 192.168.110.1, mt = 600\n",
                        )
                        .to_owned(),
                        stderr: String::new(),
                    });
                }
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }
        let root1 = temp_root("startup-preserve-wifi");
        fs::create_dir_all(root1.join("profiles")).unwrap();
        let up_calls_1 = Arc::new(AtomicUsize::new(0));
        let backend1 = NmcliBackend::new(
            Arc::new(HealthyWifiRunner {
                up_calls: Arc::clone(&up_calls_1),
            }),
            root1.join("profiles"),
            "wlan0",
            "eth0",
        );
        let state1 = NetworkStateStore::open_or_init(root1.join("state.json")).unwrap();
        let ctrl1 = AuthoritativeNetworkController::new(
            backend1,
            state1,
            ControllerConfig::new("rdk-x5-preserve-wifi", root1.join("run")),
        )
        .unwrap();
        assert_eq!(
            up_calls_1.load(Ordering::SeqCst),
            0,
            "uninitialized default state must preserve already healthy Wi-Fi client"
        );
        drop(ctrl1);
        fs::remove_dir_all(root1).unwrap();

        // 2. Explicit `Hotspot` mode with an already healthy rescue AP must NOT call `nmcli up`
        // again on startup / OTA restart.
        struct HealthyHotspotRunner {
            rescue_profile: String,
            up_calls: Arc<AtomicUsize>,
        }
        impl CommandRunner for HealthyHotspotRunner {
            fn run(
                &self,
                program: &str,
                args: &[&str],
                _t: Duration,
            ) -> NetworkResult<CommandOutput> {
                if program == "nmcli" && args.contains(&"up") {
                    self.up_calls.fetch_add(1, Ordering::SeqCst);
                }
                if program == "nmcli" && args.contains(&"show") && args.contains(&"device") {
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: format!(
                            "GENERAL.STATE:100 (connected)\nGENERAL.CONNECTION:{}\nIP4.ADDRESS[1]:10.42.0.1/24\n",
                            self.rescue_profile
                        ),
                        stderr: String::new(),
                    });
                }
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }
        let root2 = temp_root("startup-preserve-ap");
        fs::create_dir_all(root2.join("profiles")).unwrap();
        let (_, rescue_prof) = derive_rescue_identity("rdk-x5-preserve-ap").unwrap();
        let state2 = NetworkStateStore::open_or_init(root2.join("state.json")).unwrap();
        let acc2 = state2
            .accept_transaction(
                TransactionOperation::Apply,
                DesiredState::hotspot(),
                "op-1",
                "k-ap-1",
                &"d".repeat(64),
                utc_now_iso8601(),
                true,
                None,
            )
            .unwrap();
        state2
            .transition(
                &acc2.receipt.transaction.transaction_id,
                TransactionUpdate {
                    status: TransactionStatus::Committed,
                    stage: TransactionStage::Committed,
                    updated_at: utc_now_iso8601(),
                    deadline: None,
                    recovery_action: RecoveryAction::ReconnectRescueAp,
                    ap_validated: Some(true),
                    error: None,
                    desired: Some(DesiredState::hotspot()),
                    publish_desired: true,
                    saved: Some(false),
                    verified: Some(false),
                    retained_candidate: Some(None),
                },
            )
            .unwrap();
        let up_calls_2 = Arc::new(AtomicUsize::new(0));
        let backend2 = NmcliBackend::new(
            Arc::new(HealthyHotspotRunner {
                rescue_profile: rescue_prof,
                up_calls: Arc::clone(&up_calls_2),
            }),
            root2.join("profiles"),
            "wlan0",
            "eth0",
        );
        let ctrl2 = AuthoritativeNetworkController::new(
            backend2,
            state2,
            ControllerConfig::new("rdk-x5-preserve-ap", root2.join("run")),
        )
        .unwrap();
        assert_eq!(
            up_calls_2.load(Ordering::SeqCst),
            0,
            "already healthy rescue hotspot must not be bounced on startup/OTA restart"
        );
        drop(ctrl2);
        fs::remove_dir_all(root2).unwrap();

        // 3. `execute_rescue_commit` failure does NOT invoke `nmcli connection up` twice and
        // marks `retryable == false` (no retained candidate).
        struct FailingUpRunner {
            up_calls: Arc<AtomicUsize>,
        }
        impl CommandRunner for FailingUpRunner {
            fn run(
                &self,
                program: &str,
                args: &[&str],
                _t: Duration,
            ) -> NetworkResult<CommandOutput> {
                if program == "nmcli" && args.contains(&"up") {
                    self.up_calls.fetch_add(1, Ordering::SeqCst);
                    return Ok(CommandOutput {
                        exit_code: 4,
                        stdout: String::new(),
                        stderr: "Error: Connection activation failed".to_owned(),
                    });
                }
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }
        let root3 = temp_root("rescue-fail-once");
        fs::create_dir_all(root3.join("profiles")).unwrap();
        let up_calls_3 = Arc::new(AtomicUsize::new(0));
        let backend3 = NmcliBackend::new(
            Arc::new(FailingUpRunner {
                up_calls: Arc::clone(&up_calls_3),
            }),
            root3.join("profiles"),
            "wlan0",
            "eth0",
        );
        let state3 = NetworkStateStore::open_or_init(root3.join("state.json")).unwrap();
        let ctrl3 = AuthoritativeNetworkController::new(
            backend3,
            state3,
            ControllerConfig::new("rdk-x5-fail-once", root3.join("run"))
                .with_synchronous_mutations(true),
        )
        .unwrap();
        up_calls_3.store(0, Ordering::SeqCst);
        let outcome = ctrl3
            .apply(
                "op-1",
                "k-fail-ap",
                &ApplyDesiredState {
                    mode: DesiredMode::Hotspot,
                    wifi_client: None,
                    ethernet: None,
                },
            )
            .unwrap();
        assert_eq!(outcome.final_status, TransactionStatus::Failed);
        assert_eq!(
            up_calls_3.load(Ordering::SeqCst),
            1,
            "failed rescue commit must not redundantly retry hotspot activation twice"
        );
        let latest = ctrl3
            .controller_status()
            .unwrap()
            .transaction
            .latest
            .unwrap();
        assert_eq!(
            latest.error.as_ref().map(|e| e.retryable),
            Some(false),
            "failed rescue commit without retained candidate must have retryable=false"
        );
        drop(ctrl3);
        fs::remove_dir_all(root3).unwrap();

        // 4. Startup Ethernet fallback message mentions Ethernet (not Wi-Fi) and `retryable=false`,
        // and interrupted transaction recovery sets `retryable=false`.
        let root4 = temp_root("startup-eth-msg");
        let state4 = NetworkStateStore::open_or_init(root4.join("state.json")).unwrap();
        let acc4 = state4
            .accept_transaction(
                TransactionOperation::Apply,
                DesiredState::ethernet_dhcp(),
                "op-1",
                "k-eth-1",
                &"e".repeat(64),
                utc_now_iso8601(),
                true,
                None,
            )
            .unwrap();
        let recovered = state4
            .recover_interrupted_transaction(true, utc_now_iso8601())
            .unwrap()
            .unwrap();
        assert_eq!(
            recovered.error.as_ref().map(|e| e.retryable),
            Some(false),
            "interrupted recovery clears retained_candidate so retryable must be false"
        );
        let _ = acc4;
        state4
            .record_startup_rescue_preserving_verified(true, utc_now_iso8601())
            .unwrap();
        let eth_fallback_tx = state4.snapshot().unwrap().transaction.latest.unwrap();
        let eth_err = eth_fallback_tx.error.unwrap();
        assert!(
            eth_err.message.contains("Ethernet"),
            "Ethernet startup fallback must not report Wi-Fi message: {}",
            eth_err.message
        );
        assert!(
            !eth_err.retryable,
            "startup fallback without retained_candidate must have retryable=false"
        );
        fs::remove_dir_all(root4).unwrap();
    }
}
