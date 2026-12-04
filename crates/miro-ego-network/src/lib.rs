//! Wi-Fi hotspot/station management, privileged network control socket, bounded network
//! state store, and mDNS service configuration (`_miro-ego._tcp`) for Miro-Ego.

pub mod clock;
pub mod controller;
pub mod error;
pub mod mdns;
pub mod nmcli;
pub mod rpc;
pub mod state;

use serde::{Deserialize, Serialize};

pub use clock::{
    CLOCK_STATE_FILENAME, CLOCK_STATE_SCHEMA, ClockStatusSnapshot, LinuxSystemClockBackend,
    MockSystemClockBackend, PersistedClockState, SystemClockBackend,
};
pub use error::{NetworkError, NetworkResult};

pub use controller::{
    ApplyDesiredState, ApplyWifiClient, AuthoritativeNetworkController, ControllerConfig,
    ControllerStatus, CredentialReceipt, EphemeralCredentialStore, MutationCapability,
    MutationOutcome, ScanResponse, WatchdogMode, compute_watchdog_mode,
};
pub use mdns::{
    AVAHI_SERVICE_FILENAME, AvahiServiceRecord, DEFAULT_AVAHI_SERVICES_DIR, DEFAULT_MDNS_API_PATH,
    DEFAULT_MDNS_PORT, MdnsScheme, MdnsServiceConfig, MdnsStatus,
};
pub use nmcli::{
    CommandOutput, CommandRunner, ConnectionSummary, DEFAULT_ETHERNET_INTERFACE,
    DEFAULT_HOTSPOT_IPV4_CIDR, DEFAULT_WIFI_INTERFACE, DeviceLinkSnapshot, NetworkDeviceInfo,
    NmcliBackend, ObservedDefaultRoute, ObservedInterfaceStatus, ObservedNetworkState, ProfileSpec,
    RESCUE_HOTSPOT_PSK_FILENAME, RescueHotspotInfo, StaticIpv4Config, SystemCommandRunner,
    WifiScanEntry, WifiSecurity, derive_rescue_identity, generate_rescue_hotspot_psk,
    is_managed_hotspot_profile, is_weak_rescue_psk, managed_profile_name, parse_wifi_scan_output,
    validate_interface_name, validate_managed_profile_name,
};
pub use rpc::{
    CONTROL_REQUEST_SCHEMA, CONTROL_RESPONSE_SCHEMA, DEFAULT_CONTROL_SOCKET_PATH,
    MAX_RPC_LINE_BYTES, NetworkRpcClient, NetworkRpcServer, RpcErrorBody, RpcRequest, RpcResponse,
    RpcServerConfig,
};
pub use state::{
    CredentialState, DEFAULT_NETWORK_STATE_FILE, DEVICE_MONOTONIC_TIME_BASE, DesiredEthernet,
    DesiredMode, DesiredState, DesiredWifiClient, EthernetAddressing, MAX_RETAINED_RECEIPTS,
    MAX_STATE_FILE_BYTES, NETWORK_RECEIPT_SCHEMA, NETWORK_STATE_SCHEMA, NETWORK_TRANSACTION_SCHEMA,
    NetworkDeviceDeadline, NetworkStateStore, NetworkTransaction, PersistedNetworkState,
    RecoveryAction, RescueMetadata, RetainedCandidate, StateSnapshot, TransactionError,
    TransactionOperation, TransactionReceipt, TransactionStage, TransactionStatus,
    TransactionUpdate, TransactionWindow,
};

pub const MDNS_SERVICE_TYPE: &str = "_miro-ego._tcp";
pub const HOTSPOT_SSID_PREFIX: &str = "MiroEgo-";
pub const NETWORK_STATUS_SCHEMA: &str = "miro-ego.network-status.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    Hotspot,
    Station,
    Offline,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiStatus {
    pub schema: String,
    pub mode: NetworkMode,
    pub interface: String,
    pub ssid: Option<String>,
    pub ipv4: Option<String>,
    pub signal_dbm: Option<i32>,
}

/// Best-effort volatile zeroization of heap `String` secret bytes before deallocation (`DEP-11`).
pub(crate) fn zeroize_string(secret: &mut String) {
    // SAFETY: We overwrite every initialized byte of the underlying Vec<u8> with 0 via
    // `write_volatile` and immediately clear the Vec, preserving valid UTF-8 (empty string).
    unsafe {
        let bytes = secret.as_mut_vec();
        for b in bytes.iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        bytes.clear();
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StationCredentials {
    pub ssid: String,
    pub passphrase: String,
    pub country_code: Option<String>,
}

impl std::fmt::Debug for StationCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StationCredentials")
            .field("ssid", &self.ssid)
            .field("passphrase", &"[REDACTED]")
            .field("country_code", &self.country_code)
            .finish()
    }
}

impl Drop for StationCredentials {
    fn drop(&mut self) {
        zeroize_string(&mut self.passphrase);
    }
}

/// Privileged network control-plane trait implemented by [`AuthoritativeNetworkController`].
pub trait NetworkController: Send + Sync {
    fn status(&self) -> NetworkResult<WifiStatus>;
    fn start_hotspot(&self, ssid: &str) -> NetworkResult<WifiStatus>;
    fn connect_station(&self, credentials: &StationCredentials) -> NetworkResult<WifiStatus>;
}
