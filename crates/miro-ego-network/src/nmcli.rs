//! Pure-Rust `nmcli` backend with `CommandRunner` trait abstraction, scan request
//! coalescing, hotspot PSK preservation, Ethernet DHCP/static profiles, and link inspection.

use crate::{
    HOTSPOT_SSID_PREFIX, NETWORK_STATUS_SCHEMA, NetworkError, NetworkMode, NetworkResult,
    WifiStatus,
};
use miro_ego_core::ids::hex_encode;
use miro_ego_core::sys::fs::{fsync_directory, write_bytes_atomic};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const DEFAULT_WIFI_INTERFACE: &str = "wlan0";
pub const DEFAULT_ETHERNET_INTERFACE: &str = "eth0";
pub const DEFAULT_HOTSPOT_IPV4_CIDR: &str = "10.42.0.1/24";
/// Filename for the persisted per-device cryptographically random rescue hotspot PSK (`0600 root:root`).
pub const RESCUE_HOTSPOT_PSK_FILENAME: &str = "rescue-hotspot.psk";
const LEGACY_INSECURE_RESCUE_PSK: &str = "12345678";
const MAX_RESCUE_PSK_FILE_BYTES: usize = 256;
const RESCUE_PSK_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
pub const DEFAULT_ACTIVATION_WAIT_SECS: u64 = 25;
pub const DEFAULT_NMCLI_TIMEOUT: Duration = Duration::from_secs(27);
pub const MAX_SCAN_ENTRIES: usize = 256;
pub const MAX_COMMAND_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const RUNTIME_NM_CONNECTIONS_DIR: &str = "/run/NetworkManager/system-connections";
const SSID_CACHE_TTL: Duration = Duration::from_secs(60);
const SSID_CACHE_MAX_ENTRIES: usize = 64;
const MAX_NM_PROFILE_SCAN_FILES: usize = 64;

/// Output captured from a subprocess invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Subprocess execution trait allowing deterministic mocking of `nmcli`.
pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[&str], timeout: Duration) -> NetworkResult<CommandOutput>;

    /// Return `true` when this runner invokes real host OS commands (e.g.
    /// [`SystemCommandRunner`]), enabling zero-fork Linux kernel fingerprint validation
    /// of cached network observation snapshots.
    fn is_system_runner(&self) -> bool {
        false
    }
}

/// Real OS subprocess runner with bounded execution timeout.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemCommandRunner;

/// Return `true` when `psk` is empty, fails WPA2 PSK validation, or matches the legacy insecure
/// `"12345678"` default PSK.
pub fn is_weak_rescue_psk(psk: &str) -> bool {
    psk == LEGACY_INSECURE_RESCUE_PSK || validate_wifi_psk(psk).is_err()
}

fn fill_csprng_bytes(buf: &mut [u8]) -> NetworkResult<()> {
    let mut offset = 0usize;
    while offset < buf.len() {
        // SAFETY: `buf[offset..]` is a valid writable byte slice.
        let rc = unsafe {
            libc::getrandom(
                buf[offset..].as_mut_ptr().cast::<libc::c_void>(),
                buf.len() - offset,
                0,
            )
        };
        if rc > 0 {
            offset += rc as usize;
            continue;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == ErrorKind::Interrupted {
            continue;
        }
        if err.raw_os_error() == Some(libc::ENOSYS) {
            let mut urandom =
                fs::File::open("/dev/urandom").map_err(|io_err| NetworkError::Backend {
                    message: format!("failed opening /dev/urandom for rescue PSK: {io_err}"),
                })?;
            urandom
                .read_exact(&mut buf[offset..])
                .map_err(|io_err| NetworkError::Backend {
                    message: format!("failed reading /dev/urandom for rescue PSK: {io_err}"),
                })?;
            return Ok(());
        }
        return Err(NetworkError::Backend {
            message: format!("getrandom failed while generating rescue PSK: {err}"),
        });
    }
    Ok(())
}

/// Generate a cryptographically random per-device WPA2 rescue hotspot PSK (`XXXX-XXXX-XXXX-XXXX`,
/// 80 bits of entropy) using Linux `getrandom(2)` (with `/dev/urandom` fallback).
pub fn generate_rescue_hotspot_psk() -> NetworkResult<String> {
    let mut raw = [0u8; 16];
    fill_csprng_bytes(&mut raw)?;
    let mut out = String::with_capacity(19);
    for (idx, byte) in raw.iter().enumerate() {
        if idx > 0 && idx % 4 == 0 {
            out.push('-');
        }
        out.push(RESCUE_PSK_ALPHABET[usize::from(byte & 0x1f)] as char);
    }
    Ok(out)
}

fn read_rescue_psk_file_safe(path: &Path) -> NetworkResult<Option<String>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(NetworkError::Backend {
                message: format!("cannot open rescue PSK file {}: {err}", path.display()),
            });
        }
    };
    let meta = file.metadata().map_err(|err| NetworkError::Backend {
        message: format!("cannot stat rescue PSK file {}: {err}", path.display()),
    })?;
    if !meta.file_type().is_file() || meta.nlink() != 1 {
        return Err(NetworkError::Invalid {
            message: format!(
                "rescue PSK file {} must be a single-link regular file",
                path.display()
            ),
        });
    }
    if (meta.permissions().mode() & 0o777) != 0o600 {
        // SAFETY: `file` is an open fd to the verified regular file.
        let _ = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
    }
    if unsafe { libc::geteuid() } == 0 && (meta.uid() != 0 || meta.gid() != 0) {
        // SAFETY: `file` is an open fd to the verified regular file.
        let _ = unsafe { libc::fchown(file.as_raw_fd(), 0, 0) };
    }
    let mut buf = Vec::new();
    file.take((MAX_RESCUE_PSK_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|err| NetworkError::Backend {
            message: format!("cannot read rescue PSK file {}: {err}", path.display()),
        })?;
    if buf.len() > MAX_RESCUE_PSK_FILE_BYTES {
        return Err(NetworkError::Invalid {
            message: format!("rescue PSK file {} exceeds max bytes", path.display()),
        });
    }
    let raw = String::from_utf8(buf).map_err(|_| NetworkError::Invalid {
        message: format!("rescue PSK file {} is not valid UTF-8", path.display()),
    })?;
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(trimmed.to_owned()))
}

fn persist_rescue_psk_file_safe(path: &Path, psk: &str) -> NetworkResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| NetworkError::Backend {
            message: format!(
                "failed creating rescue PSK directory {}: {err}",
                parent.display()
            ),
        })?;
    }
    let payload = format!("{psk}\n");
    write_bytes_atomic(path, payload.as_bytes(), 0o600, true).map_err(|err| {
        NetworkError::Backend {
            message: format!("failed writing rescue PSK file {}: {err}", path.display()),
        }
    })?;
    if unsafe { libc::geteuid() } == 0
        && let Ok(file) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    {
        // SAFETY: `file` is an open fd to the newly written regular PSK file.
        let _ = unsafe { libc::fchown(file.as_raw_fd(), 0, 0) };
        let _ = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
    }
    Ok(())
}

fn set_fd_nonblocking(fd: libc::c_int) -> NetworkResult<()> {
    // SAFETY: standard fcntl(F_GETFL/F_SETFL) on a valid pipe descriptor owned by this process.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(NetworkError::Backend {
            message: format!(
                "failed reading pipe flags: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if rc < 0 {
        return Err(NetworkError::Backend {
            message: format!(
                "failed setting pipe nonblocking: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    Ok(())
}

fn drain_nonblocking_pipe<R: Read>(pipe: &mut R, out: &mut Vec<u8>, max_bytes: usize) -> bool {
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => return true, // EOF
            Ok(n) => {
                if out.len() < max_bytes {
                    let take = n.min(max_bytes - out.len());
                    out.extend_from_slice(&chunk[..take]);
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == ErrorKind::WouldBlock => return false,
            Err(_) => return true,
        }
    }
}

fn kill_child_process_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    if let Ok(pid) = libc::pid_t::try_from(child.id()) {
        if pid > 0 {
            // SAFETY: `child` was placed in its own process group (`process_group(0)`),
            // so `-pid` terminates only the subprocess and its descendants.
            let _ = unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[&str], timeout: Duration) -> NetworkResult<CommandOutput> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd.spawn().map_err(|err| NetworkError::Backend {
            message: format!("failed to spawn {program}: {err}"),
        })?;

        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();
        if let Some(ref p) = stdout_pipe
            && let Err(err) = set_fd_nonblocking(p.as_raw_fd())
        {
            kill_child_process_group(&mut child);
            return Err(err);
        }
        if let Some(ref p) = stderr_pipe
            && let Err(err) = set_fd_nonblocking(p.as_raw_fd())
        {
            kill_child_process_group(&mut child);
            return Err(err);
        }

        let mut stdout_bytes = Vec::new();
        let mut stderr_bytes = Vec::new();
        let deadline = Instant::now() + timeout;

        // Single-thread nonblocking poll() loop draining both stdout & stderr without spawning
        // per-invocation helper threads or burning wakeups in a try_wait() sleep loop.
        while stdout_pipe.is_some() || stderr_pipe.is_some() {
            let now = Instant::now();
            if now >= deadline {
                kill_child_process_group(&mut child);
                return Err(NetworkError::Backend {
                    message: format!(
                        "network_timeout: {program} timed out after {}ms",
                        timeout.as_millis()
                    ),
                });
            }
            let remaining = deadline.saturating_duration_since(now);
            let timeout_ms =
                i32::try_from(remaining.as_millis().clamp(1, i32::MAX as u128)).unwrap_or(i32::MAX);

            let mut pfds = [
                libc::pollfd {
                    fd: -1,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: -1,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let mut nfds: libc::nfds_t = 0;
            let mut out_idx: Option<usize> = None;
            let mut err_idx: Option<usize> = None;
            if let Some(ref p) = stdout_pipe {
                out_idx = Some(nfds as usize);
                pfds[nfds as usize].fd = p.as_raw_fd();
                nfds += 1;
            }
            if let Some(ref p) = stderr_pipe {
                err_idx = Some(nfds as usize);
                pfds[nfds as usize].fd = p.as_raw_fd();
                nfds += 1;
            }

            // SAFETY: `pfds[..nfds]` contains valid open pipe file descriptors.
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                kill_child_process_group(&mut child);
                return Err(NetworkError::Backend {
                    message: format!("poll failed waiting on {program}: {err}"),
                });
            }
            if rc == 0 {
                continue;
            }

            if let Some(idx) = out_idx
                && pfds[idx].revents != 0
                && let Some(ref mut p) = stdout_pipe
                && drain_nonblocking_pipe(p, &mut stdout_bytes, MAX_COMMAND_OUTPUT_BYTES)
            {
                stdout_pipe = None;
            }
            if let Some(idx) = err_idx
                && pfds[idx].revents != 0
                && let Some(ref mut p) = stderr_pipe
                && drain_nonblocking_pipe(p, &mut stderr_bytes, MAX_COMMAND_OUTPUT_BYTES)
            {
                stderr_pipe = None;
            }
        }

        let mut wait_sleep = Duration::from_millis(1);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        kill_child_process_group(&mut child);
                        return Err(NetworkError::Backend {
                            message: format!(
                                "network_timeout: {program} timed out after {}ms",
                                timeout.as_millis()
                            ),
                        });
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    std::thread::sleep(wait_sleep.min(remaining));
                    wait_sleep = (wait_sleep * 2).min(Duration::from_millis(10));
                }
                Err(err) => {
                    kill_child_process_group(&mut child);
                    return Err(NetworkError::Backend {
                        message: format!("failed waiting on {program}: {err}"),
                    });
                }
            }
        };

        Ok(CommandOutput {
            exit_code: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        })
    }

    fn is_system_runner(&self) -> bool {
        true
    }
}

/// Supported Wi-Fi client security modes matching OpenAPI `NetworkWifiSecurity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum WifiSecurity {
    #[serde(rename = "open")]
    Open,
    #[serde(rename = "wpa2-personal")]
    Wpa2Personal,
    #[serde(rename = "wpa3-personal")]
    Wpa3Personal,
    #[serde(rename = "wpa2-wpa3-personal")]
    Wpa2Wpa3Personal,
}

impl WifiSecurity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Wpa2Personal => "wpa2-personal",
            Self::Wpa3Personal => "wpa3-personal",
            Self::Wpa2Wpa3Personal => "wpa2-wpa3-personal",
        }
    }

    pub fn requires_credential(self) -> bool {
        !matches!(self, Self::Open)
    }
}

/// Redacted Wi-Fi scan result entry matching OpenAPI `NetworkScanEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiScanEntry {
    pub ssid: Option<String>,
    pub hidden: bool,
    pub security: WifiSecurity,
    pub signal_dbm: i32,
    pub credential_required: bool,
}

/// Summary of an `nmcli connection show` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionSummary {
    pub name: String,
    pub uuid: String,
    pub conn_type: String,
    pub device: Option<String>,
}

/// Summary of an `nmcli device status` entry matching OpenAPI `NetworkDeviceStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkDeviceInfo {
    pub interface: String,
    #[serde(rename = "type")]
    pub device_type: String,
    pub state: String,
}

/// Interface class currently owning the default route (`NetworkObservedState.default_route`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ObservedDefaultRoute {
    WifiClient,
    Wired,
    #[default]
    None,
}

/// Live interface observation matching OpenAPI `NetworkInterfaceStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedInterfaceStatus {
    pub state: String,
    pub interface: Option<String>,
    pub addresses: Vec<String>,
    pub peer_or_ssid: Option<String>,
}

impl Default for ObservedInterfaceStatus {
    fn default() -> Self {
        Self {
            state: "unavailable".to_owned(),
            interface: None,
            addresses: Vec::new(),
            peer_or_ssid: None,
        }
    }
}

/// Live network state snapshot matching OpenAPI `NetworkObservedState`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedNetworkState {
    pub ap: ObservedInterfaceStatus,
    pub wifi_client: ObservedInterfaceStatus,
    pub wired: ObservedInterfaceStatus,
    pub default_route: ObservedDefaultRoute,
    pub mdns: crate::mdns::MdnsStatus,
    pub devices: Vec<NetworkDeviceInfo>,
}

impl Default for ObservedNetworkState {
    fn default() -> Self {
        Self {
            ap: ObservedInterfaceStatus::default(),
            wifi_client: ObservedInterfaceStatus::default(),
            wired: ObservedInterfaceStatus::default(),
            default_route: ObservedDefaultRoute::None,
            mdns: crate::mdns::MdnsStatus::for_host(
                "miro-ego",
                crate::mdns::DEFAULT_MDNS_PORT,
                crate::mdns::MdnsScheme::Http,
            ),
            devices: Vec::new(),
        }
    }
}

/// Observed link, IPv4, route, and signal snapshot for an interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLinkSnapshot {
    pub interface: String,
    pub connected: bool,
    pub connection: Option<String>,
    pub ipv4_addresses: Vec<String>,
    pub routes: Vec<String>,
    pub ssid: Option<String>,
    pub signal_dbm: Option<i32>,
}

/// Static IPv4 configuration for `ethernet-static` mode matching OpenAPI `NetworkStaticIpv4`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticIpv4Config {
    pub address: String,
    pub prefix_length: u8,
    pub gateway: Option<String>,
    #[serde(default)]
    pub dns: Vec<String>,
}

impl StaticIpv4Config {
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.address, self.prefix_length)
    }

    pub fn validate(&self) -> NetworkResult<()> {
        let addr: Ipv4Addr = self.address.parse().map_err(|_| NetworkError::Invalid {
            message: format!(
                "invalid_static_ipv4: invalid static IPv4 address: {}",
                self.address
            ),
        })?;
        if !is_usable_ipv4(addr) {
            return Err(NetworkError::Invalid {
                message: format!(
                    "invalid_static_ipv4: unusable static IPv4 address: {}",
                    self.address
                ),
            });
        }
        if !(1..=32).contains(&self.prefix_length) {
            return Err(NetworkError::Invalid {
                message: "invalid_static_ipv4: prefix_length must be in 1..=32".to_owned(),
            });
        }
        if let Some(gw) = &self.gateway {
            let gw_addr: Ipv4Addr = gw.parse().map_err(|_| NetworkError::Invalid {
                message: format!("invalid_static_ipv4: invalid static IPv4 gateway: {gw}"),
            })?;
            if !is_usable_ipv4(gw_addr) || gw_addr == addr {
                return Err(NetworkError::Invalid {
                    message: format!("invalid_static_ipv4: unusable static IPv4 gateway: {gw}"),
                });
            }
        }
        if self.dns.len() > 3 {
            return Err(NetworkError::Invalid {
                message: "invalid_static_ipv4: at most 3 DNS servers are supported".to_owned(),
            });
        }
        let mut seen = HashSet::new();
        for server in &self.dns {
            let ip: Ipv4Addr = server.parse().map_err(|_| NetworkError::Invalid {
                message: format!("invalid_static_ipv4: invalid DNS IPv4 address: {server}"),
            })?;
            if !is_usable_ipv4(ip) {
                return Err(NetworkError::Invalid {
                    message: format!("invalid_static_ipv4: unusable DNS IPv4 address: {server}"),
                });
            }
            if !seen.insert(ip) {
                return Err(NetworkError::Invalid {
                    message: format!("invalid_static_ipv4: duplicate DNS IPv4 address: {server}"),
                });
            }
        }
        Ok(())
    }
}

/// Validate a Linux network interface name (`^[A-Za-z0-9_.-]{1,15}$`, non-leading `-`/`.`, no `..`).
pub fn validate_interface_name(interface: &str) -> NetworkResult<()> {
    let bytes = interface.as_bytes();
    if bytes.is_empty() || bytes.len() > 15 {
        return Err(NetworkError::Invalid {
            message: format!("invalid_interface_name: {interface:?} must be 1..=15 bytes"),
        });
    }
    if bytes[0] == b'-' || bytes[0] == b'.' || interface.contains("..") {
        return Err(NetworkError::Invalid {
            message: format!(
                "invalid_interface_name: {interface:?} must not start with '-' or '.' or contain '..'"
            ),
        });
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(NetworkError::Invalid {
            message: format!(
                "invalid_interface_name: {interface:?} contains unsupported characters"
            ),
        });
    }
    Ok(())
}

/// Strictly validate a Miro-Ego managed NetworkManager profile name (`^miro-ego-[a-z0-9-]+$`).
pub fn validate_managed_profile_name(profile_name: &str) -> NetworkResult<()> {
    let Some(rest) = profile_name.strip_prefix("miro-ego-") else {
        return Err(NetworkError::Invalid {
            message: format!("invalid_profile_name: {profile_name:?} must start with 'miro-ego-'"),
        });
    };
    if rest.is_empty() || profile_name.len() > 128 {
        return Err(NetworkError::Invalid {
            message: format!("invalid_profile_name: {profile_name:?} has invalid length"),
        });
    }
    if !rest
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(NetworkError::Invalid {
            message: format!(
                "invalid_profile_name: {profile_name:?} must match ^miro-ego-[a-z0-9-]+$"
            ),
        });
    }
    Ok(())
}

/// Return `true` when `profile_name` is a Miro-Ego managed hotspot/AP profile name.
pub fn is_managed_hotspot_profile(profile_name: &str) -> bool {
    profile_name == "miro-ego-hotspot" || profile_name.starts_with("miro-ego-hotspot-")
}

/// Profile specification for writing a NetworkManager `.nmconnection` file.
#[derive(Clone, PartialEq, Eq)]
pub enum ProfileSpec {
    Hotspot {
        ssid: String,
        psk: String,
        ipv4_cidr: String,
    },
    WifiClient {
        ssid: String,
        security: WifiSecurity,
        psk: Option<String>,
    },
    EthernetDhcp,
    EthernetStatic(StaticIpv4Config),
}

impl std::fmt::Debug for ProfileSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Hotspot {
                ssid, ipv4_cidr, ..
            } => f
                .debug_struct("Hotspot")
                .field("ssid", ssid)
                .field("psk", &"[REDACTED]")
                .field("ipv4_cidr", ipv4_cidr)
                .finish(),
            Self::WifiClient {
                ssid,
                security,
                psk,
            } => f
                .debug_struct("WifiClient")
                .field("ssid", ssid)
                .field("security", security)
                .field("psk", &psk.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::EthernetDhcp => f.write_str("EthernetDhcp"),
            Self::EthernetStatic(cfg) => f.debug_tuple("EthernetStatic").field(cfg).finish(),
        }
    }
}

impl Drop for ProfileSpec {
    fn drop(&mut self) {
        match self {
            Self::Hotspot { psk, .. } => crate::zeroize_string(psk),
            Self::WifiClient {
                psk: Some(secret), ..
            } => crate::zeroize_string(secret),
            _ => {}
        }
    }
}

impl ProfileSpec {
    pub fn mode_slug(&self) -> &'static str {
        match self {
            Self::Hotspot { .. } => "hotspot",
            Self::WifiClient { .. } => "wifi-client",
            Self::EthernetDhcp => "ethernet-dhcp",
            Self::EthernetStatic(_) => "ethernet-static",
        }
    }

    pub fn interface_name<'a>(&self, wifi_iface: &'a str, eth_iface: &'a str) -> &'a str {
        match self {
            Self::Hotspot { .. } | Self::WifiClient { .. } => wifi_iface,
            Self::EthernetDhcp | Self::EthernetStatic(_) => eth_iface,
        }
    }

    pub fn validate(&self) -> NetworkResult<()> {
        match self {
            Self::Hotspot { ssid, psk, .. } => {
                validate_wifi_ssid(ssid)?;
                validate_wifi_psk(psk)?;
                Ok(())
            }
            Self::WifiClient {
                ssid,
                security,
                psk,
            } => {
                validate_wifi_ssid(ssid)?;
                match (security, psk) {
                    (WifiSecurity::Open, Some(_)) => Err(NetworkError::Invalid {
                        message:
                            "security_mismatch: open Wi-Fi network must not include a passphrase"
                                .to_owned(),
                    }),
                    (WifiSecurity::Open, None) => Ok(()),
                    (_, Some(pass)) => validate_wifi_psk(pass),
                    (_, None) => Err(NetworkError::Invalid {
                        message:
                            "missing_credential_ref: protected Wi-Fi network requires a passphrase"
                                .to_owned(),
                    }),
                }
            }
            Self::EthernetDhcp => Ok(()),
            Self::EthernetStatic(cfg) => cfg.validate(),
        }
    }
}

/// Rescue hotspot metadata returned after ensuring/migrating the rescue profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RescueHotspotInfo {
    pub profile_name: String,
    pub ssid: String,
    pub interface: String,
    pub preserved_existing_psk: bool,
}

/// Derive canonical rescue hotspot SSID `MiroEgo-XXXXXXXX` and profile name from `device_id`.
pub fn derive_rescue_identity(device_id: &str) -> NetworkResult<(String, String)> {
    if device_id.is_empty()
        || device_id.len() > 256
        || device_id.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(NetworkError::Invalid {
            message: "device_id is invalid for rescue hotspot derivation".to_owned(),
        });
    }
    let digest = hex_encode(Sha256::digest(device_id.as_bytes()).as_slice());
    let suffix_upper = digest[..8].to_ascii_uppercase();
    let profile_suffix = &digest[..12];
    Ok((
        format!("{HOTSPOT_SSID_PREFIX}{suffix_upper}"),
        format!("miro-ego-hotspot-rescue-{profile_suffix}"),
    ))
}

/// Derive deterministic managed profile name `miro-ego-<mode>-<12hex>`.
pub fn managed_profile_name(mode_slug: &str, seed: &str) -> String {
    let digest = hex_encode(Sha256::digest(seed.as_bytes()).as_slice());
    format!("miro-ego-{mode_slug}-{}", &digest[..12])
}

/// Validate a Wi-Fi SSID (1..=32 UTF-8 bytes, no ASCII control chars).
pub fn validate_wifi_ssid(ssid: &str) -> NetworkResult<()> {
    let len = ssid.len();
    if len > 32 {
        return Err(NetworkError::Invalid {
            message:
                "ssid_too_long: Wi-Fi SSID must be 1..=32 UTF-8 bytes without control characters"
                    .to_owned(),
        });
    }
    if len == 0 || ssid.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(NetworkError::Invalid {
            message: "invalid_network_desired_state: Wi-Fi SSID must be 1..=32 UTF-8 bytes without control characters".to_owned(),
        });
    }
    Ok(())
}

/// Validate a WPA2/WPA3 personal passphrase (8..=63 UTF-8 bytes, no ASCII control chars).
pub fn validate_wifi_psk(psk: &str) -> NetworkResult<()> {
    let len = psk.len();
    if !(8..=63).contains(&len) || psk.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(NetworkError::Invalid {
            message: "Wi-Fi passphrase must be 8..=63 UTF-8 bytes without control characters"
                .to_owned(),
        });
    }
    Ok(())
}

pub fn is_usable_ipv4(addr: Ipv4Addr) -> bool {
    !addr.is_unspecified()
        && !addr.is_loopback()
        && !addr.is_link_local()
        && !addr.is_multicast()
        && !addr.is_broadcast()
}

/// Escape leading whitespace and backslashes for NetworkManager keyfiles.
fn keyfile_escape(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\");
    let mut out = String::with_capacity(escaped.len() + 4);
    let mut chars = escaped.chars().peekable();
    while let Some(&ch) = chars.peek() {
        match ch {
            ' ' => {
                out.push_str("\\s");
                chars.next();
            }
            '\t' => {
                out.push_str("\\t");
                chars.next();
            }
            _ => break,
        }
    }
    out.extend(chars);
    out
}

/// Unescape a `GKeyFile` string value (stripping only unescaped leading horizontal whitespace
/// after `=` while preserving valid trailing spaces).
fn keyfile_unescape(raw_after_eq: &str) -> String {
    let trimmed_start = raw_after_eq
        .trim_end_matches('\r')
        .trim_start_matches([' ', '\t']);
    let mut out = String::with_capacity(trimmed_start.len());
    let mut chars = trimmed_start.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('s') => out.push(' '),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Return `true` when `value` would be parsed by NetworkManager's `read_array_of_uint8`
/// (`g_key_file_get_integer_list` with all elements in `0..=255`), which would otherwise
/// misinterpret numeric/semicolon SSIDs such as `"101"` or `"10;20"` as raw byte indices.
fn is_nm_uint8_list_ambiguous(value: &str) -> bool {
    let body = value.strip_suffix(';').unwrap_or(value);
    if body.is_empty() {
        return false;
    }
    let mut count = 0usize;
    for part in body.split(';') {
        let token = part.trim();
        if token.is_empty() {
            return false;
        }
        let Ok(num) = token.parse::<i64>() else {
            return false;
        };
        if !(0..=255).contains(&num) {
            return false;
        }
        count += 1;
    }
    count > 0
}

/// Encode an SSID for `[wifi] ssid=` in `.nmconnection`, protecting integer-shaped SSIDs
/// from NetworkManager's `uint8` array ambiguity while keeping normal ASCII SSIDs readable.
fn format_nm_ssid_value(ssid: &str) -> String {
    if is_nm_uint8_list_ambiguous(ssid) {
        let mut encoded: Vec<String> = ssid.bytes().map(|b| b.to_string()).collect();
        encoded.push(String::new());
        encoded.join(";")
    } else {
        keyfile_escape(ssid)
    }
}

/// Parse `[wifi] ssid=` from `.nmconnection`, handling both `uint8;` byte lists and
/// `GKeyFile`-escaped UTF-8 strings (preserving valid trailing spaces).
fn parse_nm_ssid_value(raw_after_eq: &str) -> Option<String> {
    let trimmed = raw_after_eq
        .trim_end_matches('\r')
        .trim_start_matches([' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains(';') && is_nm_uint8_list_ambiguous(trimmed) {
        let body = trimmed.strip_suffix(';').unwrap_or(trimmed);
        let mut bytes = Vec::new();
        for part in body.split(';') {
            let b: u8 = part.trim().parse().ok()?;
            bytes.push(b);
        }
        if let Ok(decoded) = String::from_utf8(bytes) {
            if !decoded.is_empty() {
                return Some(decoded);
            }
        }
    }
    let unescaped = keyfile_unescape(raw_after_eq);
    (!unescaped.is_empty()).then_some(unescaped)
}

/// Generate a deterministic RFC 4122-shaped UUID from a profile name without external dependencies.
fn deterministic_profile_uuid(name: &str) -> String {
    let digest = Sha256::digest(format!("miro-ego.network.{name}").as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50; // version 5
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant
    let h = hex_encode(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Render a NetworkManager `.nmconnection` keyfile for the given spec.
pub fn render_nmconnection(
    profile_name: &str,
    spec: &ProfileSpec,
    wifi_iface: &str,
    eth_iface: &str,
) -> NetworkResult<String> {
    render_nmconnection_with_autoconnect(profile_name, spec, wifi_iface, eth_iface, None)
}

fn render_nmconnection_with_autoconnect(
    profile_name: &str,
    spec: &ProfileSpec,
    wifi_iface: &str,
    eth_iface: &str,
    autoconnect_override: Option<bool>,
) -> NetworkResult<String> {
    spec.validate()?;
    let iface = spec.interface_name(wifi_iface, eth_iface);
    let conn_type = if iface == wifi_iface {
        "wifi"
    } else {
        "ethernet"
    };
    let (default_autoconnect, priority) = match spec {
        ProfileSpec::Hotspot { .. } => (false, 100),
        ProfileSpec::WifiClient { .. } => (false, 800),
        ProfileSpec::EthernetDhcp | ProfileSpec::EthernetStatic(_) => (true, 900),
    };
    let autoconnect = if autoconnect_override.unwrap_or(default_autoconnect) {
        "true"
    } else {
        "false"
    };
    let uuid = deterministic_profile_uuid(profile_name);

    let mut lines = vec![
        "[connection]".to_owned(),
        format!("id={profile_name}"),
        format!("uuid={uuid}"),
        format!("type={conn_type}"),
        format!("interface-name={iface}"),
        format!("autoconnect={autoconnect}"),
        format!("autoconnect-priority={priority}"),
        String::new(),
    ];

    match spec {
        ProfileSpec::Hotspot {
            ssid,
            psk,
            ipv4_cidr,
        } => {
            lines.extend([
                "[wifi]".to_owned(),
                "mode=ap".to_owned(),
                "band=bg".to_owned(),
                "powersave=2".to_owned(),
                format!("ssid={}", format_nm_ssid_value(ssid)),
                String::new(),
                "[wifi-security]".to_owned(),
                "key-mgmt=wpa-psk".to_owned(),
                format!("psk={}", keyfile_escape(psk)),
                String::new(),
                "[ipv4]".to_owned(),
                "method=shared".to_owned(),
                format!("address1={ipv4_cidr}"),
                "never-default=true".to_owned(),
            ]);
        }
        ProfileSpec::WifiClient {
            ssid,
            security,
            psk,
        } => {
            lines.extend([
                "[wifi]".to_owned(),
                "mode=infrastructure".to_owned(),
                "powersave=2".to_owned(),
                format!("ssid={}", format_nm_ssid_value(ssid)),
                String::new(),
            ]);
            if *security != WifiSecurity::Open {
                if let Some(pass) = psk {
                    let key_mgmt = if *security == WifiSecurity::Wpa3Personal {
                        "sae"
                    } else {
                        "wpa-psk"
                    };
                    lines.extend([
                        "[wifi-security]".to_owned(),
                        format!("key-mgmt={key_mgmt}"),
                        format!("psk={}", keyfile_escape(pass)),
                        String::new(),
                    ]);
                }
            }
            lines.extend([
                "[ipv4]".to_owned(),
                "method=auto".to_owned(),
                "may-fail=false".to_owned(),
                "route-metric=600".to_owned(),
            ]);
        }
        ProfileSpec::EthernetDhcp => {
            lines.extend([
                "[ipv4]".to_owned(),
                "method=auto".to_owned(),
                "may-fail=false".to_owned(),
                "route-metric=600".to_owned(),
            ]);
        }
        ProfileSpec::EthernetStatic(cfg) => {
            let addr_entry = match &cfg.gateway {
                Some(gw) => format!("{},{gw}", cfg.cidr()),
                None => cfg.cidr(),
            };
            lines.extend([
                "[ipv4]".to_owned(),
                "method=manual".to_owned(),
                format!("address1={addr_entry}"),
            ]);
            if !cfg.dns.is_empty() {
                lines.push(format!("dns={};", cfg.dns.join(";")));
            }
            let never_default = if cfg.gateway.is_none() {
                "true"
            } else {
                "false"
            };
            lines.push(format!("never-default={never_default}"));
        }
    }

    lines.extend([
        String::new(),
        "[ipv6]".to_owned(),
        "method=disabled".to_owned(),
        String::new(),
    ]);
    Ok(lines.join("\n"))
}

/// Parsed subset of an existing `.nmconnection` file used to preserve existing hotspot PSK
/// and operator customizations.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExistingHotspotProfile {
    existing_psk: Option<String>,
    existing_ssid: Option<String>,
    has_wifi_security_key_mgmt: bool,
    autoconnect_false: bool,
    wifi_band_present: bool,
    wifi_powersave_disabled: bool,
    customized_outside_psk: bool,
}

fn inspect_existing_hotspot_profile(content: &str, expected_ssid: &str) -> ExistingHotspotProfile {
    let mut section = String::new();
    let mut existing_psk: Option<String> = None;
    let mut existing_ssid: Option<String> = None;
    let mut wifi_band: Option<String> = None;
    let mut key_mgmt: Option<String> = None;
    let mut ipv4_addr: Option<String> = None;
    let mut autoconnect_false = false;
    let mut wifi_powersave_disabled = false;
    let mut has_timestamp_or_perms = false;

    for raw_line in content.lines() {
        let no_cr = raw_line.trim_end_matches('\r');
        let line = no_cr.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].to_owned();
            continue;
        }
        if let Some((k, v)) = no_cr.split_once('=') {
            let key = k.trim();
            let val_trimmed = v.trim();
            match (section.as_str(), key) {
                ("connection", "autoconnect") => autoconnect_false = val_trimmed == "false",
                ("connection", "timestamp") | ("connection", "permissions") => {
                    has_timestamp_or_perms = true;
                }
                ("wifi", "ssid") => {
                    if let Some(parsed_ssid) = parse_nm_ssid_value(v) {
                        existing_ssid = Some(parsed_ssid);
                    }
                }
                ("wifi", "band") => {
                    if !val_trimmed.is_empty() {
                        wifi_band = Some(val_trimmed.to_owned());
                    }
                }
                ("wifi", "powersave") => wifi_powersave_disabled = val_trimmed == "2",
                ("wifi-security", "psk") => {
                    let parsed_psk = keyfile_unescape(v);
                    if !parsed_psk.is_empty() {
                        existing_psk = Some(parsed_psk);
                    }
                }
                ("wifi-security", "key-mgmt") => key_mgmt = Some(val_trimmed.to_owned()),
                ("ipv4", "address1") => ipv4_addr = Some(val_trimmed.to_owned()),
                _ => {}
            }
        }
    }

    let has_wifi_security_key_mgmt = key_mgmt
        .as_deref()
        .is_some_and(|km| matches!(km, "wpa-psk" | "sae"));
    let customized_outside_psk = has_timestamp_or_perms
        || wifi_band.as_deref().is_some_and(|b| b != "bg")
        || key_mgmt.as_deref().unwrap_or("wpa-psk") != "wpa-psk"
        || existing_ssid.as_deref() != Some(expected_ssid)
        || ipv4_addr.as_deref() != Some(DEFAULT_HOTSPOT_IPV4_CIDR);

    ExistingHotspotProfile {
        existing_psk,
        existing_ssid,
        has_wifi_security_key_mgmt,
        autoconnect_false,
        wifi_band_present: wifi_band.is_some(),
        wifi_powersave_disabled,
        customized_outside_psk,
    }
}

fn push_key_before_section_gap(out: &mut String, key: &str, value: &str) {
    let had_blank_gap = out.ends_with("\n\n");
    if had_blank_gap {
        out.pop();
    } else if !out.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&format!("{key}={value}\n"));
    if had_blank_gap {
        out.push('\n');
    }
}

/// Rewrite or insert `<key>=<value>` inside `<section_header>` while preserving all other fields.
/// If `<section_header>` does not exist, appends the section with `<key>=<value>`.
fn rewrite_section_key(content: &str, section_header: &str, key: &str, value: &str) -> String {
    let mut in_section = false;
    let mut section_found = false;
    let mut replaced = false;
    let mut out =
        String::with_capacity(content.len() + section_header.len() + key.len() + value.len() + 12);

    for line in content.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_section && !replaced {
                push_key_before_section_gap(&mut out, key, value);
                replaced = true;
            }
            in_section = trimmed == section_header;
            if in_section {
                section_found = true;
            }
            out.push_str(line);
            continue;
        }
        if in_section
            && trimmed
                .split_once('=')
                .is_some_and(|(k, _)| k.trim() == key)
        {
            if line.ends_with('\n') {
                out.push_str(&format!("{key}={value}\n"));
            } else {
                out.push_str(&format!("{key}={value}"));
            }
            replaced = true;
        } else {
            out.push_str(line);
        }
    }
    if in_section && !replaced {
        push_key_before_section_gap(&mut out, key, value);
    } else if !section_found {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(section_header);
        out.push('\n');
        out.push_str(&format!("{key}={value}\n"));
    }
    out
}

/// Rewrite only `autoconnect=<enabled>` inside `[connection]` while preserving PSK and all other settings.
fn rewrite_autoconnect(content: &str, enabled: bool) -> String {
    let target_val = if enabled { "true" } else { "false" };
    rewrite_section_key(content, "[connection]", "autoconnect", target_val)
}

/// Rewrite only `autoconnect=false` inside `[connection]` while preserving PSK and all other settings.
fn rewrite_autoconnect_false(content: &str) -> String {
    rewrite_autoconnect(content, false)
}

/// Rewrite only `[wifi]` `band=bg` (2.4 GHz, permitted in world regdomain `00`) while preserving PSK.
fn rewrite_wifi_band_bg(content: &str) -> String {
    rewrite_section_key(content, "[wifi]", "band", "bg")
}

/// Rewrite only `[wifi]` `powersave=2` while preserving PSK and all other settings.
fn rewrite_wifi_powersave_disabled(content: &str) -> String {
    rewrite_section_key(content, "[wifi]", "powersave", "2")
}

/// Split an `nmcli --terse --escape yes` line respecting `\` escapes.
pub fn split_nmcli_terse_escaped(line: &str) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut escaped = false;

    for ch in line.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ':' {
            fields.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    if escaped {
        return None;
    }
    fields.push(current);
    Some(fields)
}

fn classify_scan_security(raw: &str) -> Option<WifiSecurity> {
    let normalized = raw.trim().to_ascii_uppercase();
    if normalized.is_empty() || normalized == "--" {
        return Some(WifiSecurity::Open);
    }
    if ["802.1X", "ENTERPRISE", "EAP", "WEP"]
        .iter()
        .any(|marker| normalized.contains(marker))
    {
        return None;
    }
    let has_wpa3 = normalized.contains("WPA3") || normalized.contains("SAE");
    let has_wpa2 =
        normalized.contains("WPA2") || normalized.contains("WPA1") || normalized == "WPA";
    match (has_wpa2, has_wpa3) {
        (true, true) => Some(WifiSecurity::Wpa2Wpa3Personal),
        (false, true) => Some(WifiSecurity::Wpa3Personal),
        (true, false) => Some(WifiSecurity::Wpa2Personal),
        (false, false) => None,
    }
}

/// Parse `nmcli --terse --escape yes --fields SSID,SECURITY,SIGNAL device wifi list` output.
pub fn parse_wifi_scan_output(stdout: &str) -> Vec<WifiScanEntry> {
    let mut strongest: BTreeMap<(Option<String>, WifiSecurity), WifiScanEntry> = BTreeMap::new();

    for line in stdout.lines() {
        let Some(fields) = split_nmcli_terse_escaped(line) else {
            continue;
        };
        if fields.len() != 3 {
            continue;
        }
        let raw_ssid = &fields[0];
        let Some(security) = classify_scan_security(&fields[1]) else {
            continue;
        };
        let Ok(signal_pct) = fields[2].trim().parse::<i32>() else {
            continue;
        };
        if !(0..=100).contains(&signal_pct) {
            continue;
        }

        let hidden = raw_ssid.is_empty();
        let ssid = if hidden {
            None
        } else {
            if validate_wifi_ssid(raw_ssid).is_err() {
                continue;
            }
            Some(raw_ssid.clone())
        };

        // Round half-to-even / nearest matching Python's `round(signal_percent / 2 - 100)`.
        let signal_dbm = ((signal_pct as f64) / 2.0 - 100.0).round() as i32;
        let entry = WifiScanEntry {
            ssid: ssid.clone(),
            hidden,
            security,
            signal_dbm,
            credential_required: security.requires_credential(),
        };
        let key = (ssid, security);
        let replace = match strongest.get(&key) {
            None => true,
            Some(prev) => entry.signal_dbm > prev.signal_dbm,
        };
        if replace {
            strongest.insert(key, entry);
        }
    }

    let mut entries: Vec<WifiScanEntry> = strongest.into_values().collect();
    entries.sort_by(|a, b| {
        b.signal_dbm
            .cmp(&a.signal_dbm)
            .then_with(|| a.ssid.is_none().cmp(&b.ssid.is_none()))
            .then_with(|| {
                a.ssid
                    .as_deref()
                    .unwrap_or("")
                    .cmp(b.ssid.as_deref().unwrap_or(""))
            })
            .then_with(|| a.security.as_str().cmp(b.security.as_str()))
    });
    entries.truncate(MAX_SCAN_ENTRIES);
    entries
}

/// Check whether an `IP4.ROUTE` list contains a default route (`0.0.0.0/0`).
pub fn has_default_route(routes: &[String]) -> bool {
    routes.iter().any(|route| {
        let trimmed = route.trim();
        if trimmed == "0.0.0.0/0"
            || trimmed.starts_with("0.0.0.0/0 ")
            || trimmed.starts_with("0.0.0.0/0\t")
        {
            return true;
        }
        trimmed.split(',').any(|part| {
            let p = part.trim();
            if let Some(val) = p.strip_prefix("dst") {
                val.trim_start()
                    .strip_prefix('=')
                    .is_some_and(|rhs| rhs.trim() == "0.0.0.0/0")
            } else {
                false
            }
        })
    })
}

/// Filter `IP4.ADDRESS` entries (e.g. `192.168.1.42/24`) to usable IPv4 addresses.
pub fn usable_ipv4_cidrs(addresses: &[String]) -> Vec<String> {
    let mut usable = Vec::new();
    for cidr in addresses {
        let Some((ip_part, prefix_part)) = cidr.split_once('/') else {
            continue;
        };
        let Ok(ip) = ip_part.parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(prefix) = prefix_part.parse::<u8>() else {
            continue;
        };
        if (1..=32).contains(&prefix) && is_usable_ipv4(ip) {
            usable.push(cidr.clone());
        }
    }
    usable
}

fn classify_activation_error(stderr: &str, is_wifi_client: bool) -> NetworkError {
    let lower = stderr.to_ascii_lowercase();
    if is_wifi_client
        && (lower.contains("secret")
            || lower.contains("password")
            || lower.contains("802-11-wireless-security"))
    {
        return NetworkError::Backend {
            message: "wifi_auth_failed: Wi-Fi credentials were rejected".to_owned(),
        };
    }
    if lower.contains("dhcp")
        || lower.contains("ip-config-unavailable")
        || lower.contains("timeout")
    {
        return NetworkError::Backend {
            message: "dhcp_timeout: IP configuration did not complete within deadline".to_owned(),
        };
    }
    NetworkError::Backend {
        message: format!("activation_failed: {}", stderr.trim()),
    }
}

/// In-flight shared scan state for request coalescing across concurrent callers.
struct ScanFlight {
    state: Mutex<Option<Result<Vec<WifiScanEntry>, String>>>,
    ready: Condvar,
}

impl ScanFlight {
    fn new() -> Self {
        Self {
            state: Mutex::new(None),
            ready: Condvar::new(),
        }
    }

    fn complete(&self, outcome: Result<Vec<WifiScanEntry>, String>) {
        if let Ok(mut guard) = self.state.lock() {
            *guard = Some(outcome);
            self.ready.notify_all();
        }
    }

    fn wait(&self) -> NetworkResult<Vec<WifiScanEntry>> {
        let mut guard = self.state.lock().map_err(|_| NetworkError::Backend {
            message: "scan coalescing lock poisoned".to_owned(),
        })?;
        while guard.is_none() {
            guard = self.ready.wait(guard).map_err(|_| NetworkError::Backend {
                message: "scan coalescing condvar poisoned".to_owned(),
            })?;
        }
        match guard.as_ref() {
            Some(Ok(entries)) => Ok(entries.clone()),
            Some(Err(msg)) => Err(NetworkError::Backend {
                message: msg.clone(),
            }),
            None => Err(NetworkError::Backend {
                message: "scan coalescing ended without result".to_owned(),
            }),
        }
    }
}

/// High-level NetworkManager `nmcli` backend with coalesced Wi-Fi scanning.
pub struct NmcliBackend {
    runner: Arc<dyn CommandRunner>,
    profile_dir: PathBuf,
    runtime_profile_dir: PathBuf,
    wifi_interface: String,
    ethernet_interface: String,
    rescue_psk_path: Option<PathBuf>,
    rescue_psk_override: Option<String>,
    reject_weak_rescue_psk: bool,
    inflight_scan: Mutex<Option<Arc<ScanFlight>>>,
    ssid_cache: Mutex<HashMap<String, (String, Instant)>>,
}

impl Drop for NmcliBackend {
    fn drop(&mut self) {
        if let Some(ref mut psk) = self.rescue_psk_override {
            crate::zeroize_string(psk);
        }
    }
}

impl NmcliBackend {
    pub fn new(
        runner: Arc<dyn CommandRunner>,
        profile_dir: impl Into<PathBuf>,
        wifi_interface: impl Into<String>,
        ethernet_interface: impl Into<String>,
    ) -> Self {
        Self {
            runner,
            profile_dir: profile_dir.into(),
            runtime_profile_dir: PathBuf::from(RUNTIME_NM_CONNECTIONS_DIR),
            wifi_interface: wifi_interface.into(),
            ethernet_interface: ethernet_interface.into(),
            rescue_psk_path: None,
            rescue_psk_override: None,
            reject_weak_rescue_psk: true,
            inflight_scan: Mutex::new(None),
            ssid_cache: Mutex::new(HashMap::new()),
        }
    }

    /// Override the runtime NetworkManager connections directory (defaults to
    /// `/run/NetworkManager/system-connections`, used by Netplan-generated profiles).
    pub fn with_runtime_profile_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.runtime_profile_dir = dir.into();
        self
    }

    /// Configure the `0600 root:root` path where the per-device generated rescue hotspot PSK is
    /// persisted (e.g. `/var/lib/miro-ego-network/rescue-hotspot.psk`).
    pub fn with_rescue_psk_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.rescue_psk_path = Some(path.into());
        self
    }

    /// Override the rescue hotspot PSK (intended for deterministic factory provisioning or tests).
    pub fn with_rescue_psk_override(mut self, psk: impl Into<String>) -> Self {
        self.rescue_psk_override = Some(psk.into());
        self
    }

    /// Control whether the legacy insecure `"12345678"` rescue PSK is rejected and rotated
    /// automatically (defaults to `true`).
    pub fn with_reject_weak_rescue_psk(mut self, reject: bool) -> Self {
        self.reject_weak_rescue_psk = reject;
        self
    }

    pub(crate) fn set_rescue_psk_path_if_unset(&mut self, path: PathBuf) {
        if self.rescue_psk_path.is_none() {
            self.rescue_psk_path = Some(path);
        }
    }

    /// Load the persisted per-device rescue hotspot PSK from disk (`0600 root:root`), or generate
    /// and atomically persist a fresh cryptographically random PSK if absent or weak.
    pub fn load_or_generate_rescue_psk(&self) -> NetworkResult<String> {
        if let Some(ref override_psk) = self.rescue_psk_override {
            validate_wifi_psk(override_psk)?;
            if self.reject_weak_rescue_psk && is_weak_rescue_psk(override_psk) {
                return Err(NetworkError::Invalid {
                    message:
                        "weak_rescue_psk_rejected: default rescue hotspot PSK 12345678 is forbidden"
                            .to_owned(),
                });
            }
            return Ok(override_psk.clone());
        }

        let psk_path = self
            .rescue_psk_path
            .clone()
            .unwrap_or_else(|| self.profile_dir.join(RESCUE_HOTSPOT_PSK_FILENAME));
        if let Some(existing) = read_rescue_psk_file_safe(&psk_path)?
            && validate_wifi_psk(&existing).is_ok()
            && (!self.reject_weak_rescue_psk || !is_weak_rescue_psk(&existing))
        {
            return Ok(existing);
        }

        let generated = generate_rescue_hotspot_psk()?;
        persist_rescue_psk_file_safe(&psk_path, &generated)?;
        Ok(generated)
    }

    pub(crate) fn invalidate_ssid_cache(&self) {
        if let Ok(mut guard) = self.ssid_cache.lock() {
            guard.clear();
        }
    }

    fn cache_connection_ssid(&self, connection_name: &str, ssid: &str) {
        if let Ok(mut guard) = self.ssid_cache.lock() {
            let now = Instant::now();
            guard.retain(|_, (_, ts)| now.saturating_duration_since(*ts) < SSID_CACHE_TTL);
            if guard.len() >= SSID_CACHE_MAX_ENTRIES && !guard.contains_key(connection_name) {
                if let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest_key);
                }
            }
            guard.insert(connection_name.to_owned(), (ssid.to_owned(), now));
        }
    }

    fn resolve_connection_ssid_cached(&self, profile_name: &str) -> Option<String> {
        let now = Instant::now();
        if let Ok(guard) = self.ssid_cache.lock() {
            if let Some((ssid, ts)) = guard.get(profile_name) {
                if now.saturating_duration_since(*ts) < SSID_CACHE_TTL {
                    return Some(ssid.clone());
                }
            }
        }
        let ssid = self.read_profile_ssid(profile_name)?;
        self.cache_connection_ssid(profile_name, &ssid);
        Some(ssid)
    }

    pub fn system_default() -> Self {
        Self::new(
            Arc::new(SystemCommandRunner),
            "/etc/NetworkManager/system-connections",
            DEFAULT_WIFI_INTERFACE,
            DEFAULT_ETHERNET_INTERFACE,
        )
    }

    pub fn wifi_interface(&self) -> &str {
        &self.wifi_interface
    }

    pub fn ethernet_interface(&self) -> &str {
        &self.ethernet_interface
    }

    pub fn is_system_runner(&self) -> bool {
        self.runner.is_system_runner()
    }

    pub fn profile_dir(&self) -> &Path {
        &self.profile_dir
    }

    pub fn runtime_profile_dir(&self) -> &Path {
        &self.runtime_profile_dir
    }

    pub fn validate_interfaces(&self) -> NetworkResult<()> {
        validate_interface_name(&self.wifi_interface)?;
        validate_interface_name(&self.ethernet_interface)?;
        Ok(())
    }

    /// Capture a zero-fork Linux kernel network fingerprint for this backend's configured
    /// interfaces and NetworkManager profile directories.
    pub fn kernel_network_fingerprint(&self) -> Option<KernelNetworkFingerprint> {
        if self.validate_interfaces().is_err() {
            return None;
        }
        probe_linux_kernel_network_fingerprint(
            &self.wifi_interface,
            &self.ethernet_interface,
            &self.profile_dir,
            &self.runtime_profile_dir,
        )
    }

    pub fn profile_path(&self, profile_name: &str) -> NetworkResult<PathBuf> {
        validate_managed_profile_name(profile_name)?;
        Ok(self
            .profile_dir
            .join(format!("{profile_name}.nmconnection")))
    }

    /// Scan Wi-Fi networks, coalescing concurrent in-flight callers onto a single `nmcli` call.
    pub fn scan_wifi(&self) -> NetworkResult<Vec<WifiScanEntry>> {
        let (flight, is_leader) = {
            let mut slot = self
                .inflight_scan
                .lock()
                .map_err(|_| NetworkError::Backend {
                    message: "scan coalescer mutex poisoned".to_owned(),
                })?;
            if let Some(existing) = slot.as_ref() {
                (Arc::clone(existing), false)
            } else {
                let created = Arc::new(ScanFlight::new());
                *slot = Some(Arc::clone(&created));
                (created, true)
            }
        };

        if !is_leader {
            return flight.wait();
        }

        let outcome = self.execute_wifi_scan();
        {
            if let Ok(mut slot) = self.inflight_scan.lock() {
                if slot.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &flight)) {
                    *slot = None;
                }
            }
        }
        match &outcome {
            Ok(entries) => flight.complete(Ok(entries.clone())),
            Err(err) => flight.complete(Err(err.to_string())),
        }
        outcome
    }

    fn execute_wifi_scan(&self) -> NetworkResult<Vec<WifiScanEntry>> {
        validate_interface_name(&self.wifi_interface)?;
        let out = self.runner.run(
            "nmcli",
            &[
                "--terse",
                "--escape",
                "yes",
                "--fields",
                "SSID,SECURITY,SIGNAL",
                "device",
                "wifi",
                "list",
                "ifname",
                &self.wifi_interface,
                "--rescan",
                "auto",
            ],
            DEFAULT_NMCLI_TIMEOUT,
        )?;
        if out.exit_code != 0 {
            return Err(NetworkError::Backend {
                message: format!("network_scan_failed: {}", out.stderr.trim()),
            });
        }
        Ok(parse_wifi_scan_output(&out.stdout))
    }

    /// Reload NetworkManager keyfiles from disk.
    pub fn reload_connections(&self) -> NetworkResult<()> {
        self.invalidate_ssid_cache();
        let out = self
            .runner
            .run("nmcli", &["connection", "reload"], Duration::from_secs(10))?;
        if out.exit_code != 0 {
            return Err(NetworkError::Backend {
                message: format!("reload_failed: {}", out.stderr.trim()),
            });
        }
        Ok(())
    }

    /// List all NetworkManager connections.
    pub fn list_connections(&self) -> NetworkResult<Vec<ConnectionSummary>> {
        let out = self.runner.run(
            "nmcli",
            &[
                "--terse",
                "--escape",
                "yes",
                "--fields",
                "NAME,UUID,TYPE,DEVICE",
                "connection",
                "show",
            ],
            Duration::from_secs(10),
        )?;
        if out.exit_code != 0 {
            return Err(NetworkError::Backend {
                message: format!("connection_list_failed: {}", out.stderr.trim()),
            });
        }
        let mut items = Vec::new();
        for line in out.stdout.lines() {
            let Some(fields) = split_nmcli_terse_escaped(line) else {
                continue;
            };
            if fields.len() != 4 {
                continue;
            }
            let device = if fields[3].is_empty() || fields[3] == "--" {
                None
            } else {
                Some(fields[3].clone())
            };
            items.push(ConnectionSummary {
                name: fields[0].clone(),
                uuid: fields[1].clone(),
                conn_type: fields[2].clone(),
                device,
            });
        }
        Ok(items)
    }

    /// List NetworkManager devices (`DEVICE,TYPE,STATE`) using `--escape yes`.
    pub fn list_devices(&self) -> NetworkResult<Vec<NetworkDeviceInfo>> {
        let out = self.runner.run(
            "nmcli",
            &[
                "--terse",
                "--escape",
                "yes",
                "--fields",
                "DEVICE,TYPE,STATE",
                "device",
                "status",
            ],
            Duration::from_secs(10),
        )?;
        if out.exit_code != 0 {
            return Err(NetworkError::Backend {
                message: format!("network_status_failed: {}", out.stderr.trim()),
            });
        }
        let mut devices = Vec::new();
        for line in out.stdout.lines() {
            let Some(fields) = split_nmcli_terse_escaped(line) else {
                continue;
            };
            if fields.len() == 3 && !fields[0].is_empty() {
                devices.push(NetworkDeviceInfo {
                    interface: sanitize_device_token(&fields[0]),
                    device_type: sanitize_device_token(&fields[1]),
                    state: sanitize_device_state_token(&fields[2]),
                });
            }
        }
        devices.truncate(64);
        Ok(devices)
    }

    /// Disconnect a NetworkManager-managed interface (e.g. when leaving managed Ethernet mode).
    pub fn disconnect_device(&self, interface: &str) -> NetworkResult<()> {
        validate_interface_name(interface)?;
        let out = self.runner.run(
            "nmcli",
            &["device", "disconnect", interface],
            Duration::from_secs(10),
        )?;
        if out.exit_code != 0 {
            return Err(NetworkError::Backend {
                message: format!(
                    "device_disconnect_failed: {interface}: {}",
                    out.stderr.trim()
                ),
            });
        }
        Ok(())
    }

    /// Write a `.nmconnection` profile atomically (`0600`) and reload NetworkManager.
    pub fn write_profile(&self, profile_name: &str, spec: &ProfileSpec) -> NetworkResult<PathBuf> {
        self.write_profile_inner(profile_name, spec, None)
    }

    /// Stage a candidate `.nmconnection` profile with `autoconnect=false` until its activation
    /// and routing are verified.
    pub fn write_profile_staged(
        &self,
        profile_name: &str,
        spec: &ProfileSpec,
    ) -> NetworkResult<PathBuf> {
        self.write_profile_inner(profile_name, spec, Some(false))
    }

    /// Promote a verified Ethernet profile to `autoconnect=true` and reload NetworkManager.
    pub fn promote_profile_autoconnect(
        &self,
        profile_name: &str,
        spec: &ProfileSpec,
    ) -> NetworkResult<()> {
        if matches!(
            spec,
            ProfileSpec::EthernetDhcp | ProfileSpec::EthernetStatic(_)
        ) {
            let _ = self.write_profile_inner(profile_name, spec, Some(true))?;
        }
        Ok(())
    }

    /// Promote a verified `WifiClient` profile to `autoconnect=true` across reboots via
    /// `nmcli connection modify id <profile> connection.autoconnect yes` while preserving any
    /// stored keyfile passphrase on disk.
    pub fn promote_wifi_client_autoconnect(&self, profile_name: &str) -> NetworkResult<()> {
        let path = self.profile_path(profile_name)?;
        let mut rollback_prev: Option<String> = None;
        if path.is_file() {
            let previous = fs::read_to_string(&path).map_err(|err| NetworkError::Backend {
                message: format!("cannot read Wi-Fi profile {}: {err}", path.display()),
            })?;
            let updated = rewrite_autoconnect(&previous, true);
            if updated == previous {
                return Ok(());
            }
            self.atomic_update_with_rollback(&path, &previous, &updated)?;
            rollback_prev = Some(previous);
        }
        let modify_res = self.runner.run(
            "nmcli",
            &[
                "connection",
                "modify",
                "id",
                profile_name,
                "connection.autoconnect",
                "yes",
            ],
            Duration::from_secs(10),
        );
        match modify_res {
            Ok(out) if out.exit_code == 0 => Ok(()),
            Ok(out) => {
                if let Some(prev) = rollback_prev {
                    let _ = write_bytes_atomic(&path, prev.as_bytes(), 0o600, true);
                    let _ = self.reload_connections();
                }
                Err(NetworkError::Backend {
                    message: format!(
                        "autoconnect_promote_failed: {profile_name}: {}",
                        out.stderr.trim()
                    ),
                })
            }
            Err(err) => {
                if let Some(prev) = rollback_prev {
                    let _ = write_bytes_atomic(&path, prev.as_bytes(), 0o600, true);
                    let _ = self.reload_connections();
                }
                Err(err)
            }
        }
    }

    fn write_profile_inner(
        &self,
        profile_name: &str,
        spec: &ProfileSpec,
        autoconnect_override: Option<bool>,
    ) -> NetworkResult<PathBuf> {
        self.validate_interfaces()?;
        let path = self.profile_path(profile_name)?;
        let rendered = render_nmconnection_with_autoconnect(
            profile_name,
            spec,
            &self.wifi_interface,
            &self.ethernet_interface,
            autoconnect_override,
        )?;
        fs::create_dir_all(&self.profile_dir).map_err(|err| NetworkError::Backend {
            message: format!(
                "failed to create profile dir {}: {err}",
                self.profile_dir.display()
            ),
        })?;
        let prior_bytes = match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_file() => {
                Some(fs::read(&path).map_err(|err| NetworkError::Backend {
                    message: format!(
                        "failed to snapshot existing profile {}: {err}",
                        path.display()
                    ),
                })?)
            }
            Ok(_) => {
                return Err(NetworkError::Invalid {
                    message: format!("profile path {} must be a regular file", path.display()),
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                return Err(NetworkError::Backend {
                    message: format!("failed to inspect profile {}: {err}", path.display()),
                });
            }
        };
        write_bytes_atomic(&path, rendered.as_bytes(), 0o600, true).map_err(|err| {
            NetworkError::Backend {
                message: format!("failed to write profile {}: {err}", path.display()),
            }
        })?;
        if let Err(err) = self.reload_connections() {
            if let Some(prev) = prior_bytes {
                let _ = write_bytes_atomic(&path, &prev, 0o600, true);
                let _ = self.reload_connections();
            } else {
                let _ = fs::remove_file(&path);
                let _ = fsync_directory(&self.profile_dir);
            }
            return Err(err);
        }
        Ok(path)
    }

    /// Ensure the per-device rescue hotspot `MiroEgo-XXXXXXXX` exists while PRESERVING any
    /// existing PSK (and operator customizations) instead of overwriting them!
    pub fn ensure_rescue_hotspot(
        &self,
        device_id: &str,
        preserve_existing_psk: bool,
    ) -> NetworkResult<RescueHotspotInfo> {
        let (ssid, profile_name) = derive_rescue_identity(device_id)?;
        fs::create_dir_all(&self.profile_dir).map_err(|err| NetworkError::Backend {
            message: format!(
                "failed to create profile dir {}: {err}",
                self.profile_dir.display()
            ),
        })?;
        let path = self.profile_path(&profile_name)?;

        if path.exists() {
            let meta = fs::symlink_metadata(&path).map_err(|err| NetworkError::Backend {
                message: format!("cannot stat rescue profile {}: {err}", path.display()),
            })?;
            if !meta.file_type().is_file() {
                return Err(NetworkError::Invalid {
                    message: "rescue profile path must be a regular file".to_owned(),
                });
            }
            let previous = fs::read_to_string(&path).map_err(|err| NetworkError::Backend {
                message: format!("cannot read rescue profile {}: {err}", path.display()),
            })?;
            let inspected = inspect_existing_hotspot_profile(&previous, &ssid);
            let existing_psk_acceptable = inspected.existing_psk.as_deref().is_some_and(|psk| {
                validate_wifi_psk(psk).is_ok()
                    && (!self.reject_weak_rescue_psk || !is_weak_rescue_psk(psk))
            });
            let has_preserved_psk = preserve_existing_psk && existing_psk_acceptable;

            if inspected.customized_outside_psk || has_preserved_psk {
                // Preserve acceptable existing PSK and custom fields; rotate weak/missing PSK,
                // ensure `[wifi-security]` has `key-mgmt=wpa-psk` (never leaving an open AP),
                // and enforce autoconnect=false, band=bg, and powersave=2.
                let mut updated = previous.clone();
                if !has_preserved_psk {
                    let fresh_psk = self.load_or_generate_rescue_psk()?;
                    if !inspected.has_wifi_security_key_mgmt {
                        updated =
                            rewrite_section_key(&updated, "[wifi-security]", "key-mgmt", "wpa-psk");
                    }
                    updated = rewrite_section_key(
                        &updated,
                        "[wifi-security]",
                        "psk",
                        &keyfile_escape(&fresh_psk),
                    );
                } else if !inspected.has_wifi_security_key_mgmt {
                    updated =
                        rewrite_section_key(&updated, "[wifi-security]", "key-mgmt", "wpa-psk");
                }
                if !inspected.autoconnect_false {
                    updated = rewrite_autoconnect_false(&updated);
                }
                if !inspected.wifi_band_present {
                    updated = rewrite_wifi_band_bg(&updated);
                }
                if !inspected.wifi_powersave_disabled {
                    updated = rewrite_wifi_powersave_disabled(&updated);
                }
                if updated != previous {
                    self.atomic_update_with_rollback(&path, &previous, &updated)?;
                }
                // Ensure strict 0600 permissions.
                let mode = meta.permissions().mode() & 0o777;
                if mode != 0o600 {
                    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
                }
                return Ok(RescueHotspotInfo {
                    profile_name,
                    ssid: inspected.existing_ssid.unwrap_or(ssid),
                    interface: self.wifi_interface.clone(),
                    preserved_existing_psk: has_preserved_psk,
                });
            }

            let fresh_psk = self.load_or_generate_rescue_psk()?;
            let expected = render_nmconnection(
                &profile_name,
                &ProfileSpec::Hotspot {
                    ssid: ssid.clone(),
                    psk: fresh_psk,
                    ipv4_cidr: DEFAULT_HOTSPOT_IPV4_CIDR.to_owned(),
                },
                &self.wifi_interface,
                &self.ethernet_interface,
            )?;
            if previous != expected {
                self.atomic_update_with_rollback(&path, &previous, &expected)?;
            }
            return Ok(RescueHotspotInfo {
                profile_name,
                ssid,
                interface: self.wifi_interface.clone(),
                preserved_existing_psk: false,
            });
        }

        // First-time creation of rescue hotspot profile with a per-device CSPRNG PSK.
        let fresh_psk = self.load_or_generate_rescue_psk()?;
        self.write_profile(
            &profile_name,
            &ProfileSpec::Hotspot {
                ssid: ssid.clone(),
                psk: fresh_psk,
                ipv4_cidr: DEFAULT_HOTSPOT_IPV4_CIDR.to_owned(),
            },
        )?;
        Ok(RescueHotspotInfo {
            profile_name,
            ssid,
            interface: self.wifi_interface.clone(),
            preserved_existing_psk: false,
        })
    }

    fn atomic_update_with_rollback(
        &self,
        path: &Path,
        previous: &str,
        updated: &str,
    ) -> NetworkResult<()> {
        write_bytes_atomic(path, updated.as_bytes(), 0o600, true).map_err(|err| {
            NetworkError::Backend {
                message: format!("failed to update rescue profile: {err}"),
            }
        })?;
        if let Err(err) = self.reload_connections() {
            let _ = write_bytes_atomic(path, previous.as_bytes(), 0o600, true);
            let _ = self.reload_connections();
            return Err(err);
        }
        Ok(())
    }

    /// Activate an existing NetworkManager profile on `interface`.
    pub fn activate_connection(
        &self,
        profile_name: &str,
        interface: &str,
        wait_secs: u64,
        is_wifi_client: bool,
    ) -> NetworkResult<()> {
        validate_managed_profile_name(profile_name)?;
        validate_interface_name(interface)?;
        let wait_arg = wait_secs.max(1).to_string();
        let timeout = Duration::from_secs(wait_secs.saturating_add(2).max(5));
        let out = self.runner.run(
            "nmcli",
            &[
                "--wait",
                &wait_arg,
                "connection",
                "up",
                "id",
                profile_name,
                "ifname",
                interface,
            ],
            timeout,
        )?;
        if out.exit_code != 0 {
            return Err(classify_activation_error(&out.stderr, is_wifi_client));
        }
        Ok(())
    }

    /// Delete a connection via `nmcli` and remove its keyfile if present.
    pub fn delete_connection(&self, profile_name: &str) -> NetworkResult<()> {
        self.invalidate_ssid_cache();
        let path = self.profile_path(profile_name)?;
        let removed_file = match fs::remove_file(&path) {
            Ok(()) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                return Err(NetworkError::Backend {
                    message: format!("failed to delete profile file {}: {err}", path.display()),
                });
            }
        };
        if removed_file {
            let _ = fsync_directory(&self.profile_dir);
            return self.reload_connections();
        }
        let out = self.runner.run(
            "nmcli",
            &["connection", "delete", "id", profile_name],
            Duration::from_secs(10),
        )?;
        if out.exit_code != 0 {
            return Err(NetworkError::Backend {
                message: format!("connection_delete_failed: {}", out.stderr.trim()),
            });
        }
        Ok(())
    }

    /// Inspect link state, active connection, IPv4 addresses, and routes WITHOUT invoking
    /// `nmcli device wifi list --rescan no` (saving a subprocess fork when SSID/signal are unused).
    pub fn inspect_device_link_only(&self, interface: &str) -> NetworkResult<DeviceLinkSnapshot> {
        validate_interface_name(interface)?;
        let out = self.runner.run(
            "nmcli",
            &[
                "--terse",
                "--escape",
                "no",
                "--fields",
                "GENERAL.STATE,GENERAL.CONNECTION,IP4.ADDRESS,IP4.ROUTE",
                "device",
                "show",
                interface,
            ],
            Duration::from_secs(10),
        )?;
        if out.exit_code != 0 {
            return Err(NetworkError::Backend {
                message: format!("interface_unavailable: {interface}: {}", out.stderr.trim()),
            });
        }

        let mut state_code = String::new();
        let mut connection: Option<String> = None;
        let mut ipv4_addresses = Vec::new();
        let mut routes = Vec::new();

        for line in out.stdout.lines() {
            let Some((raw_key, value)) = line.split_once(':') else {
                continue;
            };
            let base_key = raw_key.split('[').next().unwrap_or(raw_key);
            let trimmed = value.trim();
            match base_key {
                "GENERAL.STATE" => {
                    if let Some(code) = trimmed.split_whitespace().next() {
                        state_code = code.to_owned();
                    }
                }
                "GENERAL.CONNECTION" if !trimmed.is_empty() && trimmed != "--" => {
                    connection = Some(trimmed.to_owned());
                }
                "IP4.ADDRESS" if !trimmed.is_empty() => {
                    ipv4_addresses.push(trimmed.to_owned());
                }
                "IP4.ROUTE" if !trimmed.is_empty() => {
                    routes.push(trimmed.to_owned());
                }
                _ => {}
            }
        }

        let connected = state_code == "100";
        Ok(DeviceLinkSnapshot {
            interface: interface.to_owned(),
            connected,
            connection,
            ipv4_addresses,
            routes,
            ssid: None,
            signal_dbm: None,
        })
    }

    /// Inspect link state, active connection, IPv4 addresses, routes, and (for Wi-Fi) SSID/signal.
    pub fn inspect_device(&self, interface: &str) -> NetworkResult<DeviceLinkSnapshot> {
        let mut snap = self.inspect_device_link_only(interface)?;
        if snap.connected && interface == self.wifi_interface {
            let (ssid, signal_dbm) = self.inspect_active_wifi_signal(interface);
            snap.ssid = ssid;
            snap.signal_dbm = signal_dbm;
        }
        Ok(snap)
    }

    fn inspect_active_wifi_signal(&self, interface: &str) -> (Option<String>, Option<i32>) {
        if validate_interface_name(interface).is_err() {
            return (None, None);
        }
        let Ok(out) = self.runner.run(
            "nmcli",
            &[
                "--terse",
                "--escape",
                "yes",
                "--fields",
                "ACTIVE,SSID,SIGNAL",
                "device",
                "wifi",
                "list",
                "ifname",
                interface,
                "--rescan",
                "no",
            ],
            Duration::from_secs(5),
        ) else {
            return (None, None);
        };
        if out.exit_code != 0 {
            return (None, None);
        }
        for line in out.stdout.lines() {
            let Some(fields) = split_nmcli_terse_escaped(line) else {
                continue;
            };
            if fields.len() == 3 && fields[0] == "yes" {
                let ssid = if fields[1].is_empty() {
                    None
                } else {
                    Some(fields[1].clone())
                };
                let signal_dbm = fields[2]
                    .trim()
                    .parse::<i32>()
                    .ok()
                    .filter(|&p| (0..=100).contains(&p))
                    .map(|p| ((p as f64) / 2.0 - 100.0).round() as i32);
                return (ssid, signal_dbm);
            }
        }
        (None, None)
    }

    /// Determine whether an active `wlan` connection is operating in AP/hotspot mode (`DEP-09`).
    ///
    /// Matches managed AP profile names (`miro-ego-hotspot` / `miro-ego-hotspot-*`) or explicit
    /// `[wifi] mode=ap` in an unmanaged NetworkManager keyfile — never arbitrary `"hotspot"`
    /// substrings or IP `10.42.0.1/24` leases.
    pub fn is_wlan_ap_mode(&self, connection: Option<&str>) -> bool {
        let Some(conn) = connection else {
            return false;
        };
        if is_managed_hotspot_profile(conn) {
            return true;
        }
        if conn.starts_with("miro-ego-") {
            return false;
        }
        self.read_profile_is_ap_mode(conn).unwrap_or(false)
    }

    /// Build a `WifiStatus` projection for `NetworkController::status()`.
    pub fn wifi_status(&self) -> NetworkResult<WifiStatus> {
        let snap = self.inspect_device(&self.wifi_interface)?;
        let ipv4 = snap
            .ipv4_addresses
            .first()
            .map(|cidr| cidr.split('/').next().unwrap_or(cidr).to_owned());

        let mode = if !snap.connected {
            NetworkMode::Offline
        } else if self.is_wlan_ap_mode(snap.connection.as_deref()) {
            NetworkMode::Hotspot
        } else {
            NetworkMode::Station
        };

        let ssid = snap.ssid.or_else(|| {
            snap.connection
                .as_deref()
                .and_then(|profile| self.resolve_connection_ssid_cached(profile))
        });

        Ok(WifiStatus {
            schema: NETWORK_STATUS_SCHEMA.to_owned(),
            mode,
            interface: self.wifi_interface.clone(),
            ssid,
            ipv4,
            signal_dbm: snap.signal_dbm,
        })
    }

    /// Count currently associated stations on `wifi_interface` via `iw dev <iface> station dump`.
    /// Fails closed (`Err`) whenever `iw` exits non-zero or cannot be spawned.
    pub fn ap_station_count(&self) -> NetworkResult<usize> {
        validate_interface_name(&self.wifi_interface)?;
        let out = self.runner.run(
            "iw",
            &["dev", &self.wifi_interface, "station", "dump"],
            Duration::from_secs(5),
        )?;
        if out.exit_code != 0 {
            return Err(NetworkError::Backend {
                message: format!(
                    "station_dump_failed: {}: {}",
                    self.wifi_interface,
                    out.stderr.trim()
                ),
            });
        }
        let count = out
            .stdout
            .lines()
            .filter(|line| line.starts_with("Station "))
            .count();
        Ok(count)
    }

    /// Return `true` when `wifi_interface` is actively connected as a Wi-Fi client to `ssid`
    /// with a usable IPv4 address and owns the default route.
    pub fn is_wifi_connected_to_ssid_healthy(&self, ssid: &str) -> bool {
        let obs = self.observed_network_state(
            None,
            "miro-ego",
            crate::mdns::DEFAULT_MDNS_PORT,
            crate::mdns::MdnsScheme::Http,
        );
        obs.wifi_client.state == "connected"
            && obs.wifi_client.peer_or_ssid.as_deref() == Some(ssid)
            && matches!(obs.default_route, ObservedDefaultRoute::WifiClient)
    }

    fn read_profile_ssid(&self, profile_name: &str) -> Option<String> {
        if profile_name.is_empty()
            || profile_name.contains('/')
            || profile_name.contains('\\')
            || profile_name.contains('\0')
            || profile_name.contains("..")
        {
            return None;
        }
        read_profile_ssid_in_dir(&self.profile_dir, profile_name)
            .or_else(|| read_profile_ssid_in_dir(&self.runtime_profile_dir, profile_name))
    }

    fn read_profile_is_ap_mode(&self, profile_name: &str) -> Option<bool> {
        if profile_name.is_empty()
            || profile_name.contains('/')
            || profile_name.contains('\\')
            || profile_name.contains('\0')
            || profile_name.contains("..")
        {
            return None;
        }
        read_profile_is_ap_mode_in_dir(&self.profile_dir, profile_name)
            .or_else(|| read_profile_is_ap_mode_in_dir(&self.runtime_profile_dir, profile_name))
    }

    /// Attempt to gather `wlan`, `eth`, and full `devices` list in a single `nmcli device show`
    /// subprocess call.
    ///
    /// Returns `Ok(Some(...))` when at least one `GENERAL.DEVICE:` record is parsed, `Ok(None)`
    /// when a legacy mock or older `nmcli` returns empty/unstructured output (allowing fallback to
    /// per-interface queries), and `Err(_)` if spawning or waiting on `nmcli` fails/times out.
    #[allow(clippy::type_complexity)]
    fn inspect_all_devices_for_observation(
        &self,
    ) -> NetworkResult<
        Option<(
            Option<DeviceLinkSnapshot>,
            Option<DeviceLinkSnapshot>,
            Vec<NetworkDeviceInfo>,
        )>,
    > {
        let out = self.runner.run(
            "nmcli",
            &[
                "--terse",
                "--escape",
                "no",
                "--fields",
                "GENERAL.DEVICE,GENERAL.TYPE,GENERAL.STATE,GENERAL.CONNECTION,IP4.ADDRESS,IP4.ROUTE",
                "device",
                "show",
            ],
            Duration::from_secs(10),
        )?;
        if out.exit_code != 0 {
            return Ok(None);
        }
        let parsed = parse_all_devices_show_output(&out.stdout);
        if parsed.is_empty() {
            return Ok(None);
        }

        let mut devices = Vec::with_capacity(parsed.len().min(64));
        let mut wlan_snap = None;
        let mut eth_snap = None;

        for entry in parsed {
            let Some(dev_name) = entry.device else {
                continue;
            };
            if devices.len() < 64 {
                devices.push(NetworkDeviceInfo {
                    interface: sanitize_device_token(&dev_name),
                    device_type: sanitize_device_token(
                        entry.device_type.as_deref().unwrap_or("unknown"),
                    ),
                    state: entry.state,
                });
            }
            if dev_name == self.wifi_interface && wlan_snap.is_none() {
                wlan_snap = Some(DeviceLinkSnapshot {
                    interface: dev_name,
                    connected: entry.connected,
                    connection: entry.connection,
                    ipv4_addresses: entry.ipv4_addresses,
                    routes: entry.routes,
                    ssid: None,
                    signal_dbm: None,
                });
            } else if dev_name == self.ethernet_interface && eth_snap.is_none() {
                eth_snap = Some(DeviceLinkSnapshot {
                    interface: dev_name,
                    connected: entry.connected,
                    connection: entry.connection,
                    ipv4_addresses: entry.ipv4_addresses,
                    routes: entry.routes,
                    ssid: None,
                    signal_dbm: None,
                });
            }
        }

        Ok(Some((wlan_snap, eth_snap, devices)))
    }

    /// Build a live `ObservedNetworkState` snapshot matching OpenAPI `NetworkObservedState`.
    pub fn observed_network_state(
        &self,
        rescue_ssid: Option<&str>,
        mdns_hostname: &str,
        mdns_port: u16,
        mdns_scheme: crate::mdns::MdnsScheme,
    ) -> ObservedNetworkState {
        let (wlan_snap, eth_snap, devices, used_consolidated) =
            match self.inspect_all_devices_for_observation() {
                Ok(Some((wlan, eth, devs))) => (wlan, eth, devs, true),
                Ok(None) => (
                    self.inspect_device(&self.wifi_interface).ok(),
                    self.inspect_device(&self.ethernet_interface).ok(),
                    self.list_devices().unwrap_or_default(),
                    false,
                ),
                Err(_) => (None, None, Vec::new(), true),
            };

        let (ap, wifi_client, wifi_default_metric) = match &wlan_snap {
            None => (
                ObservedInterfaceStatus {
                    state: "unavailable".to_owned(),
                    interface: None,
                    addresses: Vec::new(),
                    peer_or_ssid: rescue_ssid.map(str::to_owned),
                },
                ObservedInterfaceStatus {
                    state: "unavailable".to_owned(),
                    interface: None,
                    addresses: Vec::new(),
                    peer_or_ssid: None,
                },
                None,
            ),
            Some(snap) if snap.connected => {
                let is_ap = self.is_wlan_ap_mode(snap.connection.as_deref());
                let ips = strip_cidr_prefixes(&usable_ipv4_cidrs(&snap.ipv4_addresses));
                let resolved_ssid = snap
                    .ssid
                    .clone()
                    .or_else(|| {
                        snap.connection
                            .as_deref()
                            .and_then(|profile| self.resolve_connection_ssid_cached(profile))
                    })
                    .or_else(|| {
                        if used_consolidated && !is_ap {
                            let ssid = self.inspect_active_wifi_signal(&self.wifi_interface).0;
                            if let (Some(profile), Some(resolved)) =
                                (snap.connection.as_deref(), ssid.as_deref())
                            {
                                self.cache_connection_ssid(profile, resolved);
                            }
                            ssid
                        } else {
                            None
                        }
                    });
                if is_ap {
                    let ap_ssid = resolved_ssid.or_else(|| rescue_ssid.map(str::to_owned));
                    let ap_status = if ips.is_empty() {
                        ObservedInterfaceStatus {
                            state: "starting".to_owned(),
                            interface: Some(self.wifi_interface.clone()),
                            addresses: Vec::new(),
                            peer_or_ssid: ap_ssid,
                        }
                    } else {
                        ObservedInterfaceStatus {
                            state: "active".to_owned(),
                            interface: Some(self.wifi_interface.clone()),
                            addresses: ips,
                            peer_or_ssid: ap_ssid,
                        }
                    };
                    let sta_status = ObservedInterfaceStatus {
                        state: "disconnected".to_owned(),
                        interface: Some(self.wifi_interface.clone()),
                        addresses: Vec::new(),
                        peer_or_ssid: None,
                    };
                    (ap_status, sta_status, None)
                } else {
                    let ap_status = ObservedInterfaceStatus {
                        state: "disabled".to_owned(),
                        interface: Some(self.wifi_interface.clone()),
                        addresses: Vec::new(),
                        peer_or_ssid: rescue_ssid.map(str::to_owned),
                    };
                    let metric = has_default_route(&snap.routes)
                        .then(|| default_route_metric(&snap.routes).unwrap_or(600));
                    let sta_status = if ips.is_empty() {
                        ObservedInterfaceStatus {
                            state: "connecting".to_owned(),
                            interface: Some(self.wifi_interface.clone()),
                            addresses: Vec::new(),
                            peer_or_ssid: resolved_ssid,
                        }
                    } else {
                        ObservedInterfaceStatus {
                            state: "connected".to_owned(),
                            interface: Some(self.wifi_interface.clone()),
                            addresses: ips,
                            peer_or_ssid: resolved_ssid,
                        }
                    };
                    (ap_status, sta_status, metric)
                }
            }
            Some(_) => (
                ObservedInterfaceStatus {
                    state: "disabled".to_owned(),
                    interface: Some(self.wifi_interface.clone()),
                    addresses: Vec::new(),
                    peer_or_ssid: rescue_ssid.map(str::to_owned),
                },
                ObservedInterfaceStatus {
                    state: "disconnected".to_owned(),
                    interface: Some(self.wifi_interface.clone()),
                    addresses: Vec::new(),
                    peer_or_ssid: None,
                },
                None,
            ),
        };

        let (wired, eth_default_metric) = match &eth_snap {
            None => (
                ObservedInterfaceStatus {
                    state: "unavailable".to_owned(),
                    interface: None,
                    addresses: Vec::new(),
                    peer_or_ssid: None,
                },
                None,
            ),
            Some(snap) if snap.connected => {
                let ips = strip_cidr_prefixes(&usable_ipv4_cidrs(&snap.ipv4_addresses));
                let metric = has_default_route(&snap.routes)
                    .then(|| default_route_metric(&snap.routes).unwrap_or(100));
                let status = if ips.is_empty() {
                    ObservedInterfaceStatus {
                        state: "connecting".to_owned(),
                        interface: Some(self.ethernet_interface.clone()),
                        addresses: Vec::new(),
                        peer_or_ssid: None,
                    }
                } else {
                    ObservedInterfaceStatus {
                        state: "connected".to_owned(),
                        interface: Some(self.ethernet_interface.clone()),
                        addresses: ips,
                        peer_or_ssid: None,
                    }
                };
                (status, metric)
            }
            Some(_) => (
                ObservedInterfaceStatus {
                    state: "disconnected".to_owned(),
                    interface: Some(self.ethernet_interface.clone()),
                    addresses: Vec::new(),
                    peer_or_ssid: None,
                },
                None,
            ),
        };

        let default_route = match (wifi_default_metric, eth_default_metric) {
            (Some(wm), Some(em)) => {
                if wm < em {
                    ObservedDefaultRoute::WifiClient
                } else {
                    ObservedDefaultRoute::Wired
                }
            }
            (Some(_), None) => ObservedDefaultRoute::WifiClient,
            (None, Some(_)) => ObservedDefaultRoute::Wired,
            (None, None) => ObservedDefaultRoute::None,
        };

        let clean_host = sanitize_mdns_hostname(mdns_hostname);
        let mdns = crate::mdns::MdnsStatus::for_host(&clean_host, mdns_port, mdns_scheme);

        ObservedNetworkState {
            ap,
            wifi_client,
            wired,
            default_route,
            mdns,
            devices,
        }
    }

    /// Verify that `expected_profile` is active on the expected interface with valid IPv4 & routes.
    pub fn verify_activated_profile(
        &self,
        profile_name: &str,
        spec: &ProfileSpec,
    ) -> NetworkResult<DeviceLinkSnapshot> {
        let iface = spec.interface_name(&self.wifi_interface, &self.ethernet_interface);
        let snap = self.inspect_device_link_only(iface)?;
        if !snap.connected || snap.connection.as_deref() != Some(profile_name) {
            return Err(NetworkError::Backend {
                message: format!(
                    "activation_unverified: {iface} is not connected to {profile_name}"
                ),
            });
        }
        match spec {
            ProfileSpec::Hotspot { ipv4_cidr, .. } => {
                if !snap.ipv4_addresses.iter().any(|a| a == ipv4_cidr) {
                    return Err(NetworkError::Backend {
                        message: format!(
                            "hotspot_address_missing: expected {ipv4_cidr} on {iface}"
                        ),
                    });
                }
            }
            ProfileSpec::WifiClient { .. } | ProfileSpec::EthernetDhcp => {
                if usable_ipv4_cidrs(&snap.ipv4_addresses).is_empty() {
                    return Err(NetworkError::Backend {
                        message: format!("dhcp_timeout: no usable IPv4 on {iface}"),
                    });
                }
                if !has_default_route(&snap.routes) {
                    return Err(NetworkError::Backend {
                        message: format!("default_route_missing: no default route on {iface}"),
                    });
                }
            }
            ProfileSpec::EthernetStatic(cfg) => {
                let expected = cfg.cidr();
                if !snap.ipv4_addresses.iter().any(|a| a == &expected) {
                    return Err(NetworkError::Backend {
                        message: format!("static_address_mismatch: expected {expected} on {iface}"),
                    });
                }
                if cfg.gateway.is_some() && !has_default_route(&snap.routes) {
                    return Err(NetworkError::Backend {
                        message: format!("default_route_missing: gateway route missing on {iface}"),
                    });
                }
            }
        }
        Ok(snap)
    }

    /// Remove all managed `miro-ego-wifi-client-*.nmconnection` files and reload NM.
    pub fn remove_managed_wifi_client_profiles(&self) -> NetworkResult<Vec<String>> {
        let mut removed = Vec::new();
        if !self.profile_dir.is_dir() {
            return Ok(removed);
        }
        let entries = fs::read_dir(&self.profile_dir).map_err(|err| NetworkError::Backend {
            message: format!("failed to scan profile dir: {err}"),
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| NetworkError::Backend {
                message: format!("failed to read profile dir entry: {err}"),
            })?;
            let file_name = entry.file_name().to_string_lossy().into_owned();
            if file_name.starts_with("miro-ego-wifi-client-")
                && file_name.ends_with(".nmconnection")
            {
                fs::remove_file(entry.path()).map_err(|err| NetworkError::Backend {
                    message: format!("failed to remove profile {file_name}: {err}"),
                })?;
                removed.push(file_name);
            }
        }
        if !removed.is_empty() {
            let _ = fsync_directory(&self.profile_dir);
            self.reload_connections()?;
        }
        removed.sort();
        Ok(removed)
    }

    /// Prune superseded managed `miro-ego-*.nmconnection` profiles while always preserving
    /// `miro-ego-hotspot-rescue-*` and any profile stem listed in `keep_profiles`.
    pub fn prune_managed_profiles(
        &self,
        keep_profiles: &HashSet<String>,
    ) -> NetworkResult<Vec<String>> {
        let mut removed = Vec::new();
        if !self.profile_dir.is_dir() {
            return Ok(removed);
        }
        let entries = fs::read_dir(&self.profile_dir).map_err(|err| NetworkError::Backend {
            message: format!("failed to scan profile dir: {err}"),
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| NetworkError::Backend {
                message: format!("failed to read profile dir entry: {err}"),
            })?;
            let file_name = entry.file_name().to_string_lossy().into_owned();
            let Some(stem) = file_name.strip_suffix(".nmconnection") else {
                continue;
            };
            if !stem.starts_with("miro-ego-")
                || stem.starts_with("miro-ego-hotspot-rescue-")
                || keep_profiles.contains(stem)
            {
                continue;
            }
            fs::remove_file(entry.path()).map_err(|err| NetworkError::Backend {
                message: format!("failed to prune superseded profile {file_name}: {err}"),
            })?;
            removed.push(file_name);
        }
        if !removed.is_empty() {
            let _ = fsync_directory(&self.profile_dir);
            self.reload_connections()?;
        }
        removed.sort();
        Ok(removed)
    }
}

#[derive(Debug, Default)]
struct ParsedDeviceShowEntry {
    device: Option<String>,
    device_type: Option<String>,
    connected: bool,
    state: String,
    connection: Option<String>,
    ipv4_addresses: Vec<String>,
    routes: Vec<String>,
}

fn parse_nmconnection_id_and_wifi_mode(text: &str) -> (Option<String>, Option<bool>) {
    let mut section = "";
    let mut conn_id = None;
    let mut is_ap = None;
    for raw in text.lines() {
        let no_cr = raw.trim_end_matches('\r');
        let line = no_cr.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = line;
            continue;
        }
        let Some((k, v)) = no_cr.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if section == "[connection]" && key == "id" {
            let trimmed_id = v.trim();
            if !trimmed_id.is_empty() {
                conn_id = Some(keyfile_unescape(trimmed_id));
            }
        } else if section == "[wifi]" && key == "mode" {
            let mode = v.trim();
            if !mode.is_empty() {
                is_ap = Some(mode.eq_ignore_ascii_case("ap"));
            }
        }
        if conn_id.is_some() && is_ap.is_some() {
            break;
        }
    }
    (conn_id, is_ap)
}

fn read_profile_is_ap_mode_in_dir(dir: &Path, profile_name: &str) -> Option<bool> {
    let direct_path = dir.join(format!("{profile_name}.nmconnection"));
    if let Ok(text) = fs::read_to_string(&direct_path) {
        let (_, is_ap) = parse_nmconnection_id_and_wifi_mode(&text);
        if is_ap.is_some() {
            return is_ap;
        }
    }
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.take(MAX_NM_PROFILE_SCAN_FILES).flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("nmconnection") {
            continue;
        }
        if path == direct_path {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let (conn_id, is_ap) = parse_nmconnection_id_and_wifi_mode(&text);
        if conn_id.as_deref() == Some(profile_name) {
            return Some(is_ap.unwrap_or(false));
        }
    }
    None
}

fn parse_nmconnection_id_and_ssid(text: &str) -> (Option<String>, Option<String>) {
    let mut section = "";
    let mut conn_id = None;
    let mut wifi_ssid = None;
    for raw in text.lines() {
        let no_cr = raw.trim_end_matches('\r');
        let line = no_cr.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = line;
            continue;
        }
        let Some((k, v)) = no_cr.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if section == "[connection]" && key == "id" {
            let trimmed_id = v.trim();
            if !trimmed_id.is_empty() {
                conn_id = Some(keyfile_unescape(trimmed_id));
            }
        } else if section == "[wifi]" && key == "ssid" {
            if let Some(ssid) = parse_nm_ssid_value(v) {
                wifi_ssid = Some(ssid);
            }
        }
        if conn_id.is_some() && wifi_ssid.is_some() {
            break;
        }
    }
    (conn_id, wifi_ssid)
}

fn read_profile_ssid_in_dir(dir: &Path, profile_name: &str) -> Option<String> {
    let direct_path = dir.join(format!("{profile_name}.nmconnection"));
    if let Ok(text) = fs::read_to_string(&direct_path) {
        let (_, ssid) = parse_nmconnection_id_and_ssid(&text);
        if ssid.is_some() {
            return ssid;
        }
    }
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.take(MAX_NM_PROFILE_SCAN_FILES).flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("nmconnection") {
            continue;
        }
        if path == direct_path {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let (conn_id, ssid) = parse_nmconnection_id_and_ssid(&text);
        if conn_id.as_deref() == Some(profile_name) && ssid.is_some() {
            return ssid;
        }
    }
    None
}

fn parse_device_show_state(raw: &str) -> (bool, String) {
    let trimmed = raw.trim();
    let first_token = trimmed.split_whitespace().next().unwrap_or("");
    let is_numeric_code =
        !first_token.is_empty() && first_token.bytes().all(|b| b.is_ascii_digit());
    let connected = first_token == "100" || first_token == "connected";
    if is_numeric_code {
        let state_word = match first_token {
            "10" => "unmanaged",
            "20" => "unavailable",
            "30" => "disconnected",
            "40" | "50" | "60" | "70" | "80" | "90" => "connecting",
            "100" => "connected",
            "110" => "disconnecting",
            "120" => "failed",
            _ => "unknown",
        };
        (connected, state_word.to_owned())
    } else {
        (connected, sanitize_device_state_token(trimmed))
    }
}

fn parse_all_devices_show_output(stdout: &str) -> Vec<ParsedDeviceShowEntry> {
    let mut entries = Vec::new();
    let mut current = ParsedDeviceShowEntry::default();

    let flush = |cur: &mut ParsedDeviceShowEntry, out: &mut Vec<ParsedDeviceShowEntry>| {
        if cur.device.is_some() {
            let mut finished = std::mem::take(cur);
            if finished.state.is_empty() {
                finished.state = "unknown".to_owned();
            }
            out.push(finished);
        } else {
            *cur = ParsedDeviceShowEntry::default();
        }
    };

    for line in stdout.lines() {
        if line.trim().is_empty() {
            flush(&mut current, &mut entries);
            continue;
        }
        let Some((raw_key, value)) = line.split_once(':') else {
            continue;
        };
        let base_key = raw_key.split('[').next().unwrap_or(raw_key);
        let trimmed = value.trim();
        match base_key {
            "GENERAL.DEVICE" => {
                if current.device.is_some() {
                    flush(&mut current, &mut entries);
                }
                if !trimmed.is_empty() && trimmed != "--" {
                    current.device = Some(trimmed.to_owned());
                }
            }
            "GENERAL.TYPE" if !trimmed.is_empty() && trimmed != "--" => {
                current.device_type = Some(trimmed.to_owned());
            }
            "GENERAL.STATE" if !trimmed.is_empty() => {
                let (connected, state) = parse_device_show_state(trimmed);
                current.connected = connected;
                current.state = state;
            }
            "GENERAL.CONNECTION" if !trimmed.is_empty() && trimmed != "--" => {
                current.connection = Some(trimmed.to_owned());
            }
            "IP4.ADDRESS" if !trimmed.is_empty() => {
                current.ipv4_addresses.push(trimmed.to_owned());
            }
            "IP4.ROUTE" if !trimmed.is_empty() => {
                current.routes.push(trimmed.to_owned());
            }
            _ => {}
        }
    }
    flush(&mut current, &mut entries);
    entries
}

fn strip_cidr_prefixes(cidrs: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(cidrs.len());
    for cidr in cidrs {
        let ip = cidr.split('/').next().unwrap_or(cidr).to_owned();
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

fn default_route_metric(routes: &[String]) -> Option<u32> {
    let mut best: Option<u32> = None;
    for route in routes {
        if !has_default_route(std::slice::from_ref(route)) {
            continue;
        }
        for part in route.split(',') {
            let trimmed = part.trim();
            if let Some(rest) = trimmed.strip_prefix("mt") {
                if let Some(val) = rest.trim_start().strip_prefix('=') {
                    if let Ok(m) = val.trim().parse::<u32>() {
                        best = Some(best.map_or(m, |cur| cur.min(m)));
                    }
                }
            }
        }
    }
    best
}

fn sanitize_device_token(raw: &str) -> String {
    let mut out: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if out.is_empty() {
        out.push_str("unknown");
    }
    out
}

fn sanitize_device_state_token(raw: &str) -> String {
    let head = raw.split_whitespace().next().unwrap_or("unknown");
    sanitize_device_token(head)
}

fn sanitize_mdns_hostname(raw: &str) -> String {
    let stem = raw
        .trim()
        .strip_suffix(".local")
        .unwrap_or_else(|| raw.trim());
    let cleaned: String = stem
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        .take(120)
        .collect();
    if cleaned.is_empty() {
        "miro-ego".to_owned()
    } else {
        cleaned
    }
}

/// File/directory metadata digest used to detect profile or `/etc/hostname` updates without
/// spawning `nmcli`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PathMetadataStamp {
    pub ino: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

/// Directory fingerprint capturing both directory metadata (create/delete/rename) and bounded
/// child entry metadata (in-place edits when readable).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileDirFingerprint {
    pub dir_meta: Option<PathMetadataStamp>,
    pub entries: Vec<(String, PathMetadataStamp)>,
}

/// Zero-fork sysfs + `getifaddrs` IPv4 fingerprint for one Linux network interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterfaceKernelFingerprint {
    pub operstate: Option<String>,
    pub carrier: Option<String>,
    pub carrier_changes: Option<String>,
    pub ifindex: Option<String>,
    /// Sorted `(ipv4, netmask)` pairs observed via `libc::getifaddrs`.
    pub ipv4_addrs: Vec<(Ipv4Addr, Ipv4Addr)>,
}

/// Active default IPv4 route entry (`0.0.0.0/0`, `RTF_UP`) parsed from `/proc/net/route`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DefaultRouteFingerprint {
    pub interface: String,
    pub gateway_hex: String,
    pub flags: u32,
    pub metric: u32,
}

/// Zero-fork Linux kernel network fingerprint validating cached [`ObservedNetworkState`]
/// snapshots without spawning `nmcli`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelNetworkFingerprint {
    pub sys_net_interfaces: Vec<String>,
    pub wifi: InterfaceKernelFingerprint,
    pub ethernet: InterfaceKernelFingerprint,
    pub default_routes: Vec<DefaultRouteFingerprint>,
    pub profile_dir: ProfileDirFingerprint,
    pub runtime_profile_dir: ProfileDirFingerprint,
    pub hostname_meta: Option<PathMetadataStamp>,
}

/// Injectable zero-fork kernel network fingerprint probe for cache validation and unit tests.
///
/// Returning `None` indicates kernel fingerprinting is unavailable or failed closed, instructing
/// callers to bypass the extended cache and refresh via `nmcli`.
pub trait NetworkFingerprintProbe: Send + Sync {
    fn fingerprint(&self) -> Option<KernelNetworkFingerprint>;
}

/// Real Linux zero-fork kernel network fingerprint probe reading `/sys/class/net`,
/// `libc::getifaddrs`, `/proc/net/route`, NetworkManager profile directories, and `/etc/hostname`.
#[derive(Debug, Clone)]
pub struct LinuxKernelNetworkFingerprintProbe {
    wifi_interface: String,
    ethernet_interface: String,
    profile_dir: PathBuf,
    runtime_profile_dir: PathBuf,
}

impl LinuxKernelNetworkFingerprintProbe {
    pub fn new(
        wifi_interface: impl Into<String>,
        ethernet_interface: impl Into<String>,
        profile_dir: impl Into<PathBuf>,
        runtime_profile_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            wifi_interface: wifi_interface.into(),
            ethernet_interface: ethernet_interface.into(),
            profile_dir: profile_dir.into(),
            runtime_profile_dir: runtime_profile_dir.into(),
        }
    }
}

impl NetworkFingerprintProbe for LinuxKernelNetworkFingerprintProbe {
    fn fingerprint(&self) -> Option<KernelNetworkFingerprint> {
        probe_linux_kernel_network_fingerprint(
            &self.wifi_interface,
            &self.ethernet_interface,
            &self.profile_dir,
            &self.runtime_profile_dir,
        )
    }
}

/// Parse active IPv4 default routes (`Destination == 0`, `Mask == 0`, `RTF_UP`) from
/// `/proc/net/route`.
pub fn parse_proc_net_default_routes(content: &str) -> Vec<DefaultRouteFingerprint> {
    const RTF_UP: u32 = 0x0001;
    let mut routes = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        if idx == 0 {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let Ok(dest) = u32::from_str_radix(cols[1], 16) else {
            continue;
        };
        let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
            continue;
        };
        let Ok(metric) = cols[6].parse::<u32>() else {
            continue;
        };
        let Ok(mask) = u32::from_str_radix(cols[7], 16) else {
            continue;
        };
        if dest == 0 && mask == 0 && (flags & RTF_UP) != 0 {
            routes.push(DefaultRouteFingerprint {
                interface: cols[0].to_owned(),
                gateway_hex: cols[2].to_ascii_uppercase(),
                flags,
                metric,
            });
        }
    }
    routes.sort();
    routes.dedup();
    routes
}

#[cfg(target_os = "linux")]
fn is_safe_sysfs_iface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && name != "."
        && name != ".."
}

#[cfg(target_os = "linux")]
fn read_sysfs_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

#[cfg(target_os = "linux")]
fn read_sys_net_interfaces() -> Option<Vec<String>> {
    let rd = fs::read_dir("/sys/class/net").ok()?;
    let mut names = Vec::new();
    for entry in rd.take(256).flatten() {
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    names.truncate(64);
    Some(names)
}

#[cfg(target_os = "linux")]
fn metadata_to_stamp(meta: &fs::Metadata) -> PathMetadataStamp {
    use std::os::unix::fs::MetadataExt;
    PathMetadataStamp {
        ino: meta.ino(),
        size: meta.size(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        ctime_sec: meta.ctime(),
        ctime_nsec: meta.ctime_nsec(),
    }
}

#[cfg(target_os = "linux")]
fn read_path_metadata_stamp(path: &Path) -> Option<PathMetadataStamp> {
    fs::metadata(path).ok().map(|m| metadata_to_stamp(&m))
}

#[cfg(target_os = "linux")]
fn read_profile_dir_fingerprint(dir: &Path) -> ProfileDirFingerprint {
    let dir_meta = read_path_metadata_stamp(dir);
    let mut entries = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.take(256).flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Ok(meta) = fs::symlink_metadata(entry.path()) {
                entries.push((name, metadata_to_stamp(&meta)));
            }
        }
    }
    entries.sort();
    entries.truncate(MAX_NM_PROFILE_SCAN_FILES);
    ProfileDirFingerprint { dir_meta, entries }
}

#[cfg(target_os = "linux")]
#[allow(clippy::type_complexity)]
fn collect_ipv4_addresses_getifaddrs(
    wifi_iface: &str,
    eth_iface: &str,
) -> Option<(Vec<(Ipv4Addr, Ipv4Addr)>, Vec<(Ipv4Addr, Ipv4Addr)>)> {
    struct IfAddrsGuard(*mut libc::ifaddrs);
    impl Drop for IfAddrsGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was populated by a successful `libc::getifaddrs` call.
                unsafe { libc::freeifaddrs(self.0) };
            }
        }
    }

    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `ifap` is a valid aligned out-pointer for `libc::getifaddrs`.
    let rc = unsafe { libc::getifaddrs(&mut ifap) };
    if rc != 0 {
        return None;
    }
    let _guard = IfAddrsGuard(ifap);

    let mut wifi_addrs = Vec::new();
    let mut eth_addrs = Vec::new();
    let mut cur = ifap;
    let mut steps = 0usize;
    const MAX_IFADDR_NODES: usize = 4096;

    while !cur.is_null() && steps < MAX_IFADDR_NODES {
        steps += 1;
        // SAFETY: `cur` is a non-null node in the linked list owned by `_guard`.
        let node = unsafe { &*cur };
        cur = node.ifa_next;

        if node.ifa_name.is_null() || node.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: `ifa_name` is a NUL-terminated C string provided by `getifaddrs`.
        let Ok(name) = unsafe { std::ffi::CStr::from_ptr(node.ifa_name) }.to_str() else {
            continue;
        };
        let is_wifi = name == wifi_iface;
        let is_eth = name == eth_iface;
        if !is_wifi && !is_eth {
            continue;
        }

        // SAFETY: `ifa_addr` is non-null and points to a valid `sockaddr`.
        let sa_family = i32::from(unsafe { (*node.ifa_addr).sa_family });
        if sa_family != libc::AF_INET {
            continue;
        }

        // SAFETY: `sa_family == AF_INET`, so `ifa_addr` holds a `sockaddr_in`;
        // `read_unaligned` avoids alignment assumptions when casting from `sockaddr`.
        let sin = unsafe { std::ptr::read_unaligned(node.ifa_addr.cast::<libc::sockaddr_in>()) };
        let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());

        let netmask = if !node.ifa_netmask.is_null() {
            // SAFETY: `ifa_netmask` is non-null for an `AF_INET` entry; Linux may populate
            // either `AF_INET` or `AF_UNSPEC` (0) in `sa_family`.
            let mask_family = i32::from(unsafe { (*node.ifa_netmask).sa_family });
            if mask_family == libc::AF_INET || mask_family == libc::AF_UNSPEC {
                // SAFETY: `ifa_netmask` holds a `sockaddr_in` for this `AF_INET` entry.
                let sin_mask = unsafe {
                    std::ptr::read_unaligned(node.ifa_netmask.cast::<libc::sockaddr_in>())
                };
                Ipv4Addr::from(sin_mask.sin_addr.s_addr.to_ne_bytes())
            } else {
                Ipv4Addr::UNSPECIFIED
            }
        } else {
            Ipv4Addr::UNSPECIFIED
        };

        if is_wifi {
            wifi_addrs.push((ip, netmask));
        }
        if is_eth {
            eth_addrs.push((ip, netmask));
        }
    }

    if !cur.is_null() {
        return None;
    }

    wifi_addrs.sort();
    wifi_addrs.dedup();
    eth_addrs.sort();
    eth_addrs.dedup();
    Some((wifi_addrs, eth_addrs))
}

/// Probe Linux kernel network state in `<0.2 ms` with zero subprocess forks.
///
/// Captures `/sys/class/net` interface list, per-interface `{operstate,carrier,carrier_changes,ifindex}`,
/// IPv4 addresses/netmasks via `libc::getifaddrs`, active default routes from `/proc/net/route`,
/// NetworkManager profile directory metadata, and `/etc/hostname` metadata.
#[cfg(target_os = "linux")]
pub fn probe_linux_kernel_network_fingerprint(
    wifi_interface: &str,
    ethernet_interface: &str,
    profile_dir: &Path,
    runtime_profile_dir: &Path,
) -> Option<KernelNetworkFingerprint> {
    if !is_safe_sysfs_iface_name(wifi_interface) || !is_safe_sysfs_iface_name(ethernet_interface) {
        return None;
    }
    let sys_net_interfaces = read_sys_net_interfaces()?;
    let (wifi_addrs, eth_addrs) =
        collect_ipv4_addresses_getifaddrs(wifi_interface, ethernet_interface)?;
    let route_text = fs::read_to_string("/proc/net/route").ok()?;
    let default_routes = parse_proc_net_default_routes(&route_text);

    let read_iface = |iface: &str, ipv4_addrs: Vec<(Ipv4Addr, Ipv4Addr)>| {
        let base = Path::new("/sys/class/net").join(iface);
        InterfaceKernelFingerprint {
            operstate: read_sysfs_trimmed(&base.join("operstate")),
            carrier: read_sysfs_trimmed(&base.join("carrier")),
            carrier_changes: read_sysfs_trimmed(&base.join("carrier_changes")),
            ifindex: read_sysfs_trimmed(&base.join("ifindex")),
            ipv4_addrs,
        }
    };

    Some(KernelNetworkFingerprint {
        sys_net_interfaces,
        wifi: read_iface(wifi_interface, wifi_addrs),
        ethernet: read_iface(ethernet_interface, eth_addrs),
        default_routes,
        profile_dir: read_profile_dir_fingerprint(profile_dir),
        runtime_profile_dir: read_profile_dir_fingerprint(runtime_profile_dir),
        hostname_meta: read_path_metadata_stamp(Path::new("/etc/hostname")),
    })
}

/// Non-Linux fallback returning `None` so callers fail closed to the short-TTL cache.
#[cfg(not(target_os = "linux"))]
pub fn probe_linux_kernel_network_fingerprint(
    _wifi_interface: &str,
    _ethernet_interface: &str,
    _profile_dir: &Path,
    _runtime_profile_dir: &Path,
) -> Option<KernelNetworkFingerprint> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-nmcli-{tag}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct CountingScanRunner {
        calls: AtomicUsize,
        delay: Duration,
        stdout: String,
    }

    impl CommandRunner for CountingScanRunner {
        fn run(
            &self,
            _program: &str,
            args: &[&str],
            _timeout: Duration,
        ) -> NetworkResult<CommandOutput> {
            if args.contains(&"wifi") && args.contains(&"list") {
                self.calls.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(self.delay);
                return Ok(CommandOutput {
                    exit_code: 0,
                    stdout: self.stdout.clone(),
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
    fn coalesces_concurrent_wifi_scans_into_single_nmcli_invocation() {
        let dir = temp_dir("coalesce");
        let runner = Arc::new(CountingScanRunner {
            calls: AtomicUsize::new(0),
            delay: Duration::from_millis(80),
            stdout: "Office\\:5G:WPA2:82\nOffice\\:5G:WPA2:60\nGuest:--:50\nCorp:WPA2 802.1X:90\n:SAE:40\n"
                .to_owned(),
        });
        let backend = Arc::new(NmcliBackend::new(runner.clone(), &dir, "wlan0", "eth0"));

        let mut threads = Vec::new();
        for _ in 0..6 {
            let b = Arc::clone(&backend);
            threads.push(std::thread::spawn(move || b.scan_wifi().unwrap()));
        }
        for handle in threads {
            let entries = handle.join().unwrap();
            assert_eq!(entries.len(), 3);
            assert_eq!(entries[0].ssid.as_deref(), Some("Office:5G"));
            assert_eq!(entries[0].signal_dbm, -59);
            assert_eq!(entries[0].security, WifiSecurity::Wpa2Personal);
            assert!(entries[0].credential_required);
            assert_eq!(entries[1].ssid.as_deref(), Some("Guest"));
            assert_eq!(entries[1].security, WifiSecurity::Open);
            assert!(!entries[1].credential_required);
            assert!(entries[2].hidden);
            assert_eq!(entries[2].ssid, None);
            assert_eq!(entries[2].security, WifiSecurity::Wpa3Personal);
        }
        // All 6 concurrent callers coalesced onto a single nmcli call.
        assert_eq!(runner.calls.load(Ordering::SeqCst), 1);

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rescue_hotspot_preserves_existing_psk_instead_of_overwriting() {
        let dir = temp_dir("rescue-psk");
        let runner = Arc::new(CountingScanRunner {
            calls: AtomicUsize::new(0),
            delay: Duration::ZERO,
            stdout: String::new(),
        });
        let backend = NmcliBackend::new(runner, &dir, "wlan0", "eth0");

        let first = backend.ensure_rescue_hotspot("board-001", true).unwrap();
        assert!(first.ssid.starts_with(HOTSPOT_SSID_PREFIX));
        assert!(!first.preserved_existing_psk);

        // Generated per-device PSK must NOT be the insecure legacy "12345678", and must be
        // persisted with mode 0600!
        let path = backend.profile_path(&first.profile_name).unwrap();
        let original = fs::read_to_string(&path).unwrap();
        assert!(!original.contains("psk=12345678"));
        let psk_file = dir.join(RESCUE_HOTSPOT_PSK_FILENAME);
        assert!(psk_file.is_file());
        assert_eq!(
            fs::symlink_metadata(&psk_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let generated_psk = fs::read_to_string(&psk_file).unwrap().trim().to_owned();
        assert!(!is_weak_rescue_psk(&generated_psk));
        assert!(original.contains(&format!("psk={generated_psk}\n")));

        // Legacy weak "12345678" PSK in an existing profile MUST be rotated even when
        // preserve_existing_psk=true.
        let weakened = original.replace(&format!("psk={generated_psk}"), "psk=12345678");
        write_bytes_atomic(&path, weakened.as_bytes(), 0o600, true).unwrap();
        let rotated = backend.ensure_rescue_hotspot("board-001", true).unwrap();
        assert!(!rotated.preserved_existing_psk);
        let after_rotate = fs::read_to_string(&path).unwrap();
        assert!(!after_rotate.contains("psk=12345678"));
        assert!(after_rotate.contains(&format!("psk={generated_psk}\n")));

        // Simulate operator customizing PSK (strong) and setting autoconnect=true.
        let customized = after_rotate
            .replace(
                &format!("psk={generated_psk}"),
                "psk=CustomOperatorSecret99!",
            )
            .replace("autoconnect=false", "autoconnect=true");
        write_bytes_atomic(&path, customized.as_bytes(), 0o600, true).unwrap();

        let second = backend.ensure_rescue_hotspot("board-001", true).unwrap();
        assert!(second.preserved_existing_psk);
        let after = fs::read_to_string(&path).unwrap();
        assert!(after.contains("psk=CustomOperatorSecret99!"));
        assert!(after.contains("autoconnect=false"));
        assert!(after.contains("powersave=2"));
        assert!(!after.contains("psk=12345678"));

        let wifi_rendered = render_nmconnection(
            "miro-ego-wifi-client-powersave",
            &ProfileSpec::WifiClient {
                ssid: "Studio".to_owned(),
                security: WifiSecurity::Wpa2Personal,
                psk: Some("secret123".to_owned()),
            },
            "wlan0",
            "eth0",
        )
        .unwrap();
        assert!(wifi_rendered.contains("mode=infrastructure\npowersave=2\n"));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn validates_static_ipv4_and_renders_ethernet_profiles() {
        let static_cfg = StaticIpv4Config {
            address: "192.168.10.25".to_owned(),
            prefix_length: 24,
            gateway: Some("192.168.10.1".to_owned()),
            dns: vec!["1.1.1.1".to_owned(), "8.8.8.8".to_owned()],
        };
        let rendered = render_nmconnection(
            "miro-ego-ethernet-static-0123456789ab",
            &ProfileSpec::EthernetStatic(static_cfg),
            "wlan0",
            "eth0",
        )
        .unwrap();
        assert!(rendered.contains("type=ethernet"));
        assert!(rendered.contains("method=manual"));
        assert!(rendered.contains("address1=192.168.10.25/24,192.168.10.1"));
        assert!(rendered.contains("dns=1.1.1.1;8.8.8.8;"));
        assert!(rendered.contains("never-default=false"));

        // Reject loopback and duplicate DNS
        let bad = StaticIpv4Config {
            address: "127.0.0.1".to_owned(),
            prefix_length: 8,
            gateway: None,
            dns: vec![],
        };
        assert!(bad.validate().is_err());

        assert!(has_default_route(&[
            "dst = 0.0.0.0/0, nh = 192.168.10.1, mt = 100".to_owned()
        ]));
        assert!(!has_default_route(&[
            "dst = 192.168.10.0/24, nh = 0.0.0.0, mt = 100".to_owned()
        ]));
    }

    #[test]
    fn unescapes_keyfile_ssids_preserves_trailing_spaces_and_encodes_integer_ssids() {
        let dir = temp_dir("keyfile-ssid");
        let runner = Arc::new(CountingScanRunner {
            calls: AtomicUsize::new(0),
            delay: Duration::ZERO,
            stdout: String::new(),
        });
        let backend = NmcliBackend::new(runner, &dir, "wlan0", "eth0");

        // Leading/trailing spaces + backslashes round-trip without stripping trailing space.
        backend
            .write_profile(
                "miro-ego-wifi-client-spaced",
                &ProfileSpec::WifiClient {
                    ssid: "  Lab\\Cafe  ".to_owned(),
                    security: WifiSecurity::Open,
                    psk: None,
                },
            )
            .unwrap();
        assert_eq!(
            backend.read_profile_ssid("miro-ego-wifi-client-spaced"),
            Some("  Lab\\Cafe  ".to_owned())
        );

        // Numeric / semicolon-shaped SSIDs ("101", "10;20") encode safely as NM uint8 lists
        // and round-trip losslessly.
        for numeric_ssid in ["101", "0", "255", "10;20"] {
            let prof = format!("miro-ego-wifi-client-{}", numeric_ssid.replace(';', "-"));
            backend
                .write_profile(
                    &prof,
                    &ProfileSpec::WifiClient {
                        ssid: numeric_ssid.to_owned(),
                        security: WifiSecurity::Open,
                        psk: None,
                    },
                )
                .unwrap();
            let raw = fs::read_to_string(backend.profile_path(&prof).unwrap()).unwrap();
            assert!(!raw.contains(&format!("ssid={numeric_ssid}\n")));
            assert_eq!(
                backend.read_profile_ssid(&prof),
                Some(numeric_ssid.to_owned())
            );
        }

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn list_devices_uses_escaped_terse_parsing_for_colon_interfaces() {
        struct DeviceListRunner;
        impl CommandRunner for DeviceListRunner {
            fn run(
                &self,
                _program: &str,
                args: &[&str],
                _timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                assert!(args.windows(2).any(|w| w == ["--escape", "yes"]));
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: "wlan0:wifi:connected (externally)\neth0\\:0:ethernet:disconnected\n"
                        .to_owned(),
                    stderr: String::new(),
                })
            }
        }
        let dir = temp_dir("dev-list");
        let backend = NmcliBackend::new(Arc::new(DeviceListRunner), &dir, "wlan0", "eth0");
        let devs = backend.list_devices().unwrap();
        assert_eq!(devs.len(), 2);
        assert_eq!(devs[0].interface, "wlan0");
        assert_eq!(devs[0].state, "connected");
        assert_eq!(devs[1].interface, "eth0:0");
        assert_eq!(devs[1].device_type, "ethernet");
        assert_eq!(devs[1].state, "disconnected");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn read_profile_ssid_rejects_traversal_and_promote_rolls_back_on_nmcli_failure() {
        struct FailModifyRunner;
        impl CommandRunner for FailModifyRunner {
            fn run(
                &self,
                _program: &str,
                args: &[&str],
                _timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                if args.starts_with(&["connection", "modify"]) {
                    return Ok(CommandOutput {
                        exit_code: 1,
                        stdout: String::new(),
                        stderr: "simulated modify error".to_owned(),
                    });
                }
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }

        let dir = temp_dir("nmcli-safety");
        let backend = NmcliBackend::new(Arc::new(FailModifyRunner), &dir, "wlan0", "eth0");
        backend
            .write_profile_inner(
                "miro-ego-wifi-client-test",
                &ProfileSpec::WifiClient {
                    ssid: "TestNet".to_owned(),
                    security: WifiSecurity::Open,
                    psk: None,
                },
                Some(false),
            )
            .unwrap();
        // Traversal / invalid profile names must return None without reading outside `profile_dir`.
        assert_eq!(backend.read_profile_ssid(""), None);
        assert_eq!(backend.read_profile_ssid("../escape"), None);
        assert_eq!(backend.read_profile_ssid("sub/dir"), None);
        assert_eq!(
            backend.read_profile_ssid("miro-ego-wifi-client-test"),
            Some("TestNet".to_owned())
        );

        // If `nmcli connection modify` fails, promote must roll back `autoconnect=false` on disk!
        assert!(
            backend
                .promote_wifi_client_autoconnect("miro-ego-wifi-client-test")
                .is_err()
        );
        let keyfile =
            fs::read_to_string(backend.profile_path("miro-ego-wifi-client-test").unwrap()).unwrap();
        assert!(keyfile.contains("autoconnect=false"));

        // SystemCommandRunner bounds output and kills process groups cleanly on timeout.
        let mut child_out = Vec::new();
        let mut cursor = std::io::Cursor::new(vec![b'x'; 32]);
        assert!(drain_nonblocking_pipe(&mut cursor, &mut child_out, 10));
        assert_eq!(child_out.len(), 10);
        child_out.clear();

        let script = dir.join("hang.sh");
        fs::write(&script, b"#!/bin/sh\nsleep 10\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let started = Instant::now();
        let err = SystemCommandRunner
            .run(script.to_str().unwrap(), &[], Duration::from_millis(120))
            .unwrap_err();
        assert!(err.to_string().contains("network_timeout"));
        assert!(started.elapsed() < Duration::from_secs(2));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ensure_rescue_hotspot_backfills_powersave_disabled_while_preserving_psk() {
        struct NoopRunner;
        impl CommandRunner for NoopRunner {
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

        let dir = temp_dir("rescue-powersave-backfill");
        let backend = NmcliBackend::new(Arc::new(NoopRunner), &dir, "wlan0", "eth0");
        let (ssid, profile_name) = derive_rescue_identity("board-legacy").unwrap();
        let path = backend.profile_path(&profile_name).unwrap();
        let legacy_keyfile = format!(
            "[connection]\nid={profile_name}\nuuid=11111111-1111-1111-1111-111111111111\ntype=wifi\ninterface-name=wlan0\nautoconnect=true\n\n[wifi]\nmode=ap\nssid={ssid}\n\n[wifi-security]\nkey-mgmt=wpa-psk\npsk=operator-custom-psk\n\n[ipv4]\nmethod=shared\naddress1=10.42.0.1/24\n\n[ipv6]\nmethod=disabled\n"
        );
        fs::write(&path, legacy_keyfile).unwrap();

        let info = backend.ensure_rescue_hotspot("board-legacy", true).unwrap();
        assert!(info.preserved_existing_psk);

        let updated = fs::read_to_string(&path).unwrap();
        assert!(updated.contains("autoconnect=false\n"));
        assert!(updated.contains("[wifi]\nmode=ap\nssid="));
        assert!(updated.contains("band=bg\n"));
        assert!(updated.contains("powersave=2\n\n[wifi-security]"));
        assert!(updated.contains("psk=operator-custom-psk\n"));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn consolidated_observed_network_state_uses_single_nmcli_call_for_ap_managed_wifi_and_wired() {
        struct ConsolidatedRunner {
            calls: Mutex<Vec<Vec<String>>>,
            device_show_stdout: Mutex<String>,
            wifi_list_stdout: Mutex<String>,
        }

        impl CommandRunner for ConsolidatedRunner {
            fn run(
                &self,
                _program: &str,
                args: &[&str],
                _timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                self.calls
                    .lock()
                    .unwrap()
                    .push(args.iter().map(|s| (*s).to_owned()).collect());
                if args.ends_with(&["device", "show"]) {
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: self.device_show_stdout.lock().unwrap().clone(),
                        stderr: String::new(),
                    });
                }
                if args.contains(&"wifi") && args.contains(&"list") {
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: self.wifi_list_stdout.lock().unwrap().clone(),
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

        let dir = temp_dir("consolidated-obs");
        let runner = Arc::new(ConsolidatedRunner {
            calls: Mutex::new(Vec::new()),
            device_show_stdout: Mutex::new(
                concat!(
                    "GENERAL.DEVICE:wlan0\n",
                    "GENERAL.TYPE:wifi\n",
                    "GENERAL.STATE:100 (connected)\n",
                    "GENERAL.CONNECTION:miro-ego-hotspot-rescue-abc\n",
                    "IP4.ADDRESS[1]:10.42.0.1/24\n",
                    "\n",
                    "GENERAL.DEVICE:eth0\n",
                    "GENERAL.TYPE:ethernet\n",
                    "GENERAL.STATE:100 (connected (externally))\n",
                    "GENERAL.CONNECTION:Wired\n",
                    "IP4.ADDRESS[1]:192.168.10.25/24\n",
                    "IP4.ROUTE[1]:dst = 0.0.0.0/0, nh = 192.168.10.1, mt = 100\n",
                    "\n",
                    "GENERAL.DEVICE:lo\n",
                    "GENERAL.TYPE:loopback\n",
                    "GENERAL.STATE:10 (unmanaged)\n",
                    "GENERAL.CONNECTION:--\n",
                    "\n",
                    "GENERAL.DEVICE:eth0:0\n",
                    "GENERAL.TYPE:ethernet\n",
                    "GENERAL.STATE:30 (disconnected)\n",
                    "GENERAL.CONNECTION:--\n",
                )
                .to_owned(),
            ),
            wifi_list_stdout: Mutex::new("yes:UnmanagedLab:80\n".to_owned()),
        });
        let backend = NmcliBackend::new(runner.clone(), &dir, "wlan0", "eth0");

        // 1. Hotspot AP + Wired: ONE single `nmcli device show` subprocess!
        let obs = backend.observed_network_state(
            Some("MiroEgo-AABBCCDD"),
            "miro-ego.local",
            8080,
            crate::mdns::MdnsScheme::Http,
        );
        assert_eq!(runner.calls.lock().unwrap().len(), 1);
        assert_eq!(obs.ap.state, "active");
        assert_eq!(obs.ap.addresses, vec!["10.42.0.1"]);
        assert_eq!(obs.ap.peer_or_ssid.as_deref(), Some("MiroEgo-AABBCCDD"));
        assert_eq!(obs.wifi_client.state, "disconnected");
        assert_eq!(obs.wired.state, "connected");
        assert_eq!(obs.wired.addresses, vec!["192.168.10.25"]);
        assert_eq!(obs.default_route, ObservedDefaultRoute::Wired);
        assert_eq!(obs.devices.len(), 4);
        assert_eq!(obs.devices[0].interface, "wlan0");
        assert_eq!(obs.devices[0].state, "connected");
        assert_eq!(obs.devices[1].interface, "eth0");
        assert_eq!(obs.devices[1].state, "connected");
        assert_eq!(obs.devices[2].interface, "lo");
        assert_eq!(obs.devices[2].state, "unmanaged");
        assert_eq!(obs.devices[3].interface, "eth0:0");
        assert_eq!(obs.devices[3].state, "disconnected");

        // 2. Managed Wi-Fi client profile on disk: still ONE single `nmcli device show` call!
        backend
            .write_profile(
                "miro-ego-wifi-client-lab",
                &ProfileSpec::WifiClient {
                    ssid: "Studio5G".to_owned(),
                    security: WifiSecurity::Wpa2Personal,
                    psk: Some("secretpass123".to_owned()),
                },
            )
            .unwrap();
        runner.calls.lock().unwrap().clear();
        *runner.device_show_stdout.lock().unwrap() = concat!(
            "GENERAL.DEVICE:wlan0\n",
            "GENERAL.TYPE:wifi\n",
            "GENERAL.STATE:100 (connected)\n",
            "GENERAL.CONNECTION:miro-ego-wifi-client-lab\n",
            "IP4.ADDRESS[1]:192.168.50.12/24\n",
            "IP4.ROUTE[1]:dst = 0.0.0.0/0, nh = 192.168.50.1, mt = 600\n",
            "\n",
            "GENERAL.DEVICE:eth0\n",
            "GENERAL.TYPE:ethernet\n",
            "GENERAL.STATE:20 (unavailable)\n",
            "GENERAL.CONNECTION:--\n",
        )
        .to_owned();
        let obs_sta = backend.observed_network_state(
            Some("MiroEgo-AABBCCDD"),
            "miro-ego",
            8080,
            crate::mdns::MdnsScheme::Http,
        );
        assert_eq!(runner.calls.lock().unwrap().len(), 1);
        assert_eq!(obs_sta.ap.state, "disabled");
        assert_eq!(obs_sta.wifi_client.state, "connected");
        assert_eq!(obs_sta.wifi_client.addresses, vec!["192.168.50.12"]);
        assert_eq!(
            obs_sta.wifi_client.peer_or_ssid.as_deref(),
            Some("Studio5G")
        );
        assert_eq!(obs_sta.wired.state, "disconnected");
        assert_eq!(obs_sta.default_route, ObservedDefaultRoute::WifiClient);

        // 3. Unmanaged external Wi-Fi profile (not in profile_dir) falls back to `device wifi list --rescan no` for SSID.
        runner.calls.lock().unwrap().clear();
        *runner.device_show_stdout.lock().unwrap() = concat!(
            "GENERAL.DEVICE:wlan0\n",
            "GENERAL.TYPE:wifi\n",
            "GENERAL.STATE:100 (connected)\n",
            "GENERAL.CONNECTION:external-profile\n",
            "IP4.ADDRESS[1]:192.168.50.18/24\n",
            "IP4.ROUTE[1]:dst = 0.0.0.0/0, nh = 192.168.50.1, mt = 600\n",
        )
        .to_owned();
        let obs_ext = backend.observed_network_state(
            Some("MiroEgo-AABBCCDD"),
            "miro-ego",
            8080,
            crate::mdns::MdnsScheme::Http,
        );
        assert_eq!(runner.calls.lock().unwrap().len(), 2);
        assert_eq!(
            obs_ext.wifi_client.peer_or_ssid.as_deref(),
            Some("UnmanagedLab")
        );
        assert_eq!(obs_ext.wired.state, "unavailable");

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parse_device_show_state_and_legacy_fallback_handle_all_state_shapes() {
        assert_eq!(
            parse_device_show_state("100 (connected)"),
            (true, "connected".to_owned())
        );
        assert_eq!(
            parse_device_show_state("100 (connected (externally))"),
            (true, "connected".to_owned())
        );
        assert_eq!(
            parse_device_show_state("70 (connecting (getting IP configuration))"),
            (false, "connecting".to_owned())
        );
        assert_eq!(
            parse_device_show_state("30 (disconnected)"),
            (false, "disconnected".to_owned())
        );
        assert_eq!(
            parse_device_show_state("100"),
            (true, "connected".to_owned())
        );
        assert_eq!(
            parse_device_show_state("connected (externally)"),
            (true, "connected".to_owned())
        );

        // Legacy mock runner that only matches `device show <iface>` and `device status`:
        struct LegacyPerIfaceRunner;
        impl CommandRunner for LegacyPerIfaceRunner {
            fn run(
                &self,
                _program: &str,
                args: &[&str],
                _timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                let joined = args.join(" ");
                let stdout = if joined.ends_with("device show wlan0") {
                    "GENERAL.STATE:100 (connected)\nGENERAL.CONNECTION:miro-ego-hotspot-rescue\nIP4.ADDRESS[1]:10.42.0.1/24\n"
                        .to_owned()
                } else if joined.ends_with("device show eth0") {
                    "GENERAL.STATE:30 (disconnected)\nGENERAL.CONNECTION:--\n".to_owned()
                } else if joined.ends_with("device status") {
                    "wlan0:wifi:connected\neth0:ethernet:disconnected\n".to_owned()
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
        let dir = temp_dir("legacy-fallback");
        let backend = NmcliBackend::new(Arc::new(LegacyPerIfaceRunner), &dir, "wlan0", "eth0");
        let obs = backend.observed_network_state(
            Some("MiroEgo-12345678"),
            "miro-ego",
            8080,
            crate::mdns::MdnsScheme::Http,
        );
        assert_eq!(obs.ap.state, "active");
        assert_eq!(obs.ap.addresses, vec!["10.42.0.1"]);
        assert_eq!(obs.wired.state, "disconnected");
        assert_eq!(obs.devices.len(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parse_device_show_state_maps_localized_numeric_states_and_caches_netplan_and_fallback_ssids()
    {
        // Localized NM state strings (e.g. zh_CN) must map cleanly by numeric code instead of
        // corrupting parenthesized text into `___`.
        assert_eq!(
            parse_device_show_state("100 (已连接)"),
            (true, "connected".to_owned())
        );
        assert_eq!(
            parse_device_show_state("70 (正在连接 (获取 IP 配置))"),
            (false, "connecting".to_owned())
        );
        assert_eq!(
            parse_device_show_state("30 (已断开)"),
            (false, "disconnected".to_owned())
        );
        assert_eq!(
            parse_device_show_state("10 (未托管)"),
            (false, "unmanaged".to_owned())
        );
        assert_eq!(
            parse_device_show_state("20 (不可用)"),
            (false, "unavailable".to_owned())
        );
        assert_eq!(
            parse_device_show_state("110 (正在断开)"),
            (false, "disconnecting".to_owned())
        );
        assert_eq!(
            parse_device_show_state("120 (失败)"),
            (false, "failed".to_owned())
        );

        struct CountingWifiRunner {
            calls: Mutex<Vec<String>>,
            device_show_stdout: Mutex<String>,
        }
        impl CommandRunner for CountingWifiRunner {
            fn run(
                &self,
                _program: &str,
                args: &[&str],
                _timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                let joined = args.join(" ");
                self.calls.lock().unwrap().push(joined.clone());
                let stdout = if joined.ends_with("device show") {
                    self.device_show_stdout.lock().unwrap().clone()
                } else if joined.contains("device wifi list") {
                    "yes:CachedExternalNet:80\n".to_owned()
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

        let dir = temp_dir("ssid-cache-netplan");
        let etc_dir = dir.join("etc-conns");
        let run_dir = dir.join("run-conns");
        fs::create_dir_all(&etc_dir).unwrap();
        fs::create_dir_all(&run_dir).unwrap();

        // Plant a Netplan-generated profile under runtime dir whose filename differs from `id=`.
        fs::write(
            run_dir.join("netplan-wlan0-custom.nmconnection"),
            "[connection]\nid=netplan-lab-profile\ntype=wifi\n\n[wifi]\nssid=NetplanOffice5G\n",
        )
        .unwrap();

        let runner = Arc::new(CountingWifiRunner {
            calls: Mutex::new(Vec::new()),
            device_show_stdout: Mutex::new(
                concat!(
                    "GENERAL.DEVICE:wlan0\n",
                    "GENERAL.TYPE:wifi\n",
                    "GENERAL.STATE:100 (已连接)\n",
                    "GENERAL.CONNECTION:netplan-lab-profile\n",
                    "IP4.ADDRESS[1]:192.168.110.186/24\n",
                    "IP4.ROUTE[1]:dst = 0.0.0.0/0, nh = 192.168.110.1, mt = 600\n",
                )
                .to_owned(),
            ),
        });
        let backend = NmcliBackend::new(
            Arc::clone(&runner) as Arc<dyn CommandRunner>,
            &etc_dir,
            "wlan0",
            "eth0",
        )
        .with_runtime_profile_dir(&run_dir);

        // 1. Netplan profile under runtime dir resolves SSID in 1 `nmcli` call (0 `wifi list`).
        let obs1 = backend.observed_network_state(
            Some("MiroEgo-AABBCCDD"),
            "miro-ego",
            8080,
            crate::mdns::MdnsScheme::Http,
        );
        assert_eq!(runner.calls.lock().unwrap().len(), 1);
        assert_eq!(obs1.devices[0].state, "connected");
        assert_eq!(obs1.wifi_client.state, "connected");
        assert_eq!(
            obs1.wifi_client.peer_or_ssid.as_deref(),
            Some("NetplanOffice5G")
        );

        // 2. Unknown external profile falls back to `device wifi list` ONCE, then caches SSID!
        runner.calls.lock().unwrap().clear();
        *runner.device_show_stdout.lock().unwrap() = concat!(
            "GENERAL.DEVICE:wlan0\n",
            "GENERAL.TYPE:wifi\n",
            "GENERAL.STATE:100 (已连接)\n",
            "GENERAL.CONNECTION:unmanaged-ext-conn\n",
            "IP4.ADDRESS[1]:192.168.110.186/24\n",
            "IP4.ROUTE[1]:dst = 0.0.0.0/0, nh = 192.168.110.1, mt = 600\n",
        )
        .to_owned();
        let obs2 = backend.observed_network_state(
            Some("MiroEgo-AABBCCDD"),
            "miro-ego",
            8080,
            crate::mdns::MdnsScheme::Http,
        );
        assert_eq!(runner.calls.lock().unwrap().len(), 2);
        assert_eq!(
            obs2.wifi_client.peer_or_ssid.as_deref(),
            Some("CachedExternalNet")
        );

        // Second poll reuses cached `(connection -> ssid)`: ONLY 1 `nmcli` call!
        runner.calls.lock().unwrap().clear();
        let obs3 = backend.observed_network_state(
            Some("MiroEgo-AABBCCDD"),
            "miro-ego",
            8080,
            crate::mdns::MdnsScheme::Http,
        );
        assert_eq!(
            runner.calls.lock().unwrap().len(),
            1,
            "second poll must hit cached connection->ssid instead of spawning device wifi list"
        );
        assert_eq!(
            obs3.wifi_client.peer_or_ssid.as_deref(),
            Some("CachedExternalNet")
        );

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parse_proc_net_default_routes_filters_non_default_and_down_entries() {
        let sample = concat!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n",
            "wlan0\t00000000\t016ea8c0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n",
            "eth0\t00000000\t010aa8c0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
            "wlan0\t006ea8c0\t00000000\t0001\t0\t0\t600\t00ffffff\t0\t0\t0\n",
            "eth1\t00000000\t01010101\t0002\t0\t0\t50\t00000000\t0\t0\t0\n",
        );
        let routes = parse_proc_net_default_routes(sample);
        assert_eq!(
            routes,
            vec![
                DefaultRouteFingerprint {
                    interface: "eth0".to_owned(),
                    gateway_hex: "010AA8C0".to_owned(),
                    flags: 0x0003,
                    metric: 100,
                },
                DefaultRouteFingerprint {
                    interface: "wlan0".to_owned(),
                    gateway_hex: "016EA8C0".to_owned(),
                    flags: 0x0003,
                    metric: 600,
                },
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_kernel_network_fingerprint_probe_runs_cleanly_on_host_and_tracks_profile_changes() {
        let dir = temp_dir("kernel-fp");
        let etc_dir = dir.join("etc-nm");
        let run_dir = dir.join("run-nm");
        fs::create_dir_all(&etc_dir).unwrap();
        fs::create_dir_all(&run_dir).unwrap();

        assert!(SystemCommandRunner.is_system_runner());
        assert!(
            !CountingScanRunner {
                calls: AtomicUsize::new(0),
                delay: Duration::ZERO,
                stdout: String::new(),
            }
            .is_system_runner()
        );

        // Traversal interface names must fail closed.
        assert!(
            probe_linux_kernel_network_fingerprint("../etc", "eth0", &etc_dir, &run_dir).is_none()
        );

        let started = Instant::now();
        let fp1 = probe_linux_kernel_network_fingerprint(
            "lo",
            "miro-nonexistent-eth99",
            &etc_dir,
            &run_dir,
        )
        .expect("Linux host fingerprint probe must succeed");
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "zero-fork kernel fingerprint probe should be sub-millisecond"
        );
        assert!(fp1.sys_net_interfaces.iter().any(|n| n == "lo"));
        assert!(fp1.wifi.ifindex.is_some());
        assert!(
            fp1.wifi.ipv4_addrs.iter().any(
                |(ip, mask)| *ip == Ipv4Addr::LOCALHOST && *mask == Ipv4Addr::new(255, 0, 0, 0)
            ),
            "getifaddrs must report 127.0.0.1/8 on lo: {:?}",
            fp1.wifi.ipv4_addrs
        );
        assert_eq!(fp1.ethernet.operstate, None);
        assert_eq!(fp1.ethernet.carrier, None);
        assert_eq!(fp1.ethernet.ifindex, None);
        assert!(fp1.ethernet.ipv4_addrs.is_empty());

        let fp2 = probe_linux_kernel_network_fingerprint(
            "lo",
            "miro-nonexistent-eth99",
            &etc_dir,
            &run_dir,
        )
        .unwrap();
        assert_eq!(fp1, fp2);

        // Creating a profile in `etc_dir` changes the fingerprint immediately.
        let profile_file = etc_dir.join("miro-ego-wifi-client-test.nmconnection");
        fs::write(&profile_file, "[connection]\nid=test\n").unwrap();
        let fp3 = probe_linux_kernel_network_fingerprint(
            "lo",
            "miro-nonexistent-eth99",
            &etc_dir,
            &run_dir,
        )
        .unwrap();
        assert_ne!(fp3, fp2);

        // In-place edit of an existing profile also changes the fingerprint.
        fs::write(&profile_file, "[connection]\nid=test-updated-content\n").unwrap();
        let fp4 = probe_linux_kernel_network_fingerprint(
            "lo",
            "miro-nonexistent-eth99",
            &etc_dir,
            &run_dir,
        )
        .unwrap();
        assert_ne!(fp4, fp3);

        // Creating a runtime profile in `run_dir` also changes the fingerprint.
        fs::write(
            run_dir.join("netplan-wlan0.nmconnection"),
            "[connection]\nid=netplan-wlan0\n",
        )
        .unwrap();
        let fp5 = probe_linux_kernel_network_fingerprint(
            "lo",
            "miro-nonexistent-eth99",
            &etc_dir,
            &run_dir,
        )
        .unwrap();
        assert_ne!(fp5, fp4);

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn system_command_runner_poll_captures_streams_and_rejects_weak_rescue_psk() {
        // DEP-03: CSPRNG PSKs are unique, high-entropy, valid WPA2 PSKs, and "12345678" is rejected.
        let p1 = generate_rescue_hotspot_psk().unwrap();
        let p2 = generate_rescue_hotspot_psk().unwrap();
        assert_eq!(p1.len(), 19);
        assert_ne!(p1, p2);
        assert!(!is_weak_rescue_psk(&p1));
        assert!(is_weak_rescue_psk("12345678"));
        validate_wifi_psk(&p1).unwrap();

        let dir = temp_dir("psk-and-poll");
        let backend_weak = NmcliBackend::new(Arc::new(SystemCommandRunner), &dir, "wlan0", "eth0")
            .with_rescue_psk_override("12345678");
        let err = backend_weak.load_or_generate_rescue_psk().unwrap_err();
        assert!(err.to_string().contains("weak_rescue_psk_rejected"));

        // DEP-19: Single-thread poll() runner captures both stdout and stderr cleanly.
        let out = SystemCommandRunner
            .run(
                "/bin/sh",
                &["-c", "printf 'hello-out'; printf 'hello-err' >&2"],
                Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, "hello-out");
        assert_eq!(out.stderr, "hello-err");

        // inspect_device_link_only must NEVER spawn `wifi list`.
        struct LinkOnlyCheckRunner {
            wifi_list_seen: std::sync::atomic::AtomicBool,
        }
        impl CommandRunner for LinkOnlyCheckRunner {
            fn run(
                &self,
                _program: &str,
                args: &[&str],
                _timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                if args.contains(&"wifi") && args.contains(&"list") {
                    self.wifi_list_seen
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: "GENERAL.STATE:100 (connected)\nGENERAL.CONNECTION:miro-ego-hotspot-rescue-abc\nIP4.ADDRESS[1]:10.42.0.1/24\n".to_owned(),
                    stderr: String::new(),
                })
            }
        }
        let check_runner = Arc::new(LinkOnlyCheckRunner {
            wifi_list_seen: std::sync::atomic::AtomicBool::new(false),
        });
        let backend_link = NmcliBackend::new(check_runner.clone(), &dir, "wlan0", "eth0");
        let snap = backend_link.inspect_device_link_only("wlan0").unwrap();
        assert!(snap.connected);
        assert_eq!(
            snap.connection.as_deref(),
            Some("miro-ego-hotspot-rescue-abc")
        );
        assert!(
            !check_runner
                .wifi_list_seen
                .load(std::sync::atomic::Ordering::SeqCst)
        );

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn r2_dep09_rescue_hotspot_rotation_populates_missing_wifi_security() {
        struct NoopRunner;
        impl CommandRunner for NoopRunner {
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

        let dir = std::env::temp_dir().join(format!(
            "miro-ego-r2-dep09-{}",
            miro_ego_core::ids::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let mut backend = NmcliBackend::new(Arc::new(NoopRunner), &dir, "wlan0", "eth0");
        backend.set_rescue_psk_path_if_unset(dir.join("rescue-psk"));

        let (ssid, profile_name) = derive_rescue_identity("rdk-x5-open").unwrap();
        let profile_path = backend.profile_path(&profile_name).unwrap();
        // Customized profile with NO `[wifi-security]` section (previously silently left open!).
        let open_custom = format!(
            "[connection]\nid={profile_name}\ntype=wifi\ninterface-name=wlan0\nautoconnect=false\ntimestamp=1700000000\n\n[wifi]\nmode=ap\nband=bg\npowersave=2\nssid={ssid}\n\n[ipv4]\nmethod=shared\naddress1=10.42.0.1/24\n"
        );
        fs::write(&profile_path, &open_custom).unwrap();

        let info = backend.ensure_rescue_hotspot("rdk-x5-open", true).unwrap();
        assert!(!info.preserved_existing_psk);
        let updated = fs::read_to_string(&profile_path).unwrap();
        assert!(
            updated.contains("[wifi-security]"),
            "R2-DEP-09: missing [wifi-security] section must be created:\n{updated}"
        );
        assert!(
            updated.contains("key-mgmt=wpa-psk"),
            "R2-DEP-09: key-mgmt=wpa-psk must be populated:\n{updated}"
        );
        assert!(
            updated.lines().any(|l| {
                l.strip_prefix("psk=")
                    .is_some_and(|v| validate_wifi_psk(v).is_ok() && !is_weak_rescue_psk(v))
            }),
            "R2-DEP-09: strong CSPRNG psk must be populated:\n{updated}"
        );

        // Also test `[wifi-security]` present with `key-mgmt=none` + valid PSK -> forces wpa-psk.
        let bad_km = format!(
            "[connection]\nid={profile_name}\ntype=wifi\ninterface-name=wlan0\nautoconnect=false\ntimestamp=1700000000\n\n[wifi]\nmode=ap\nband=bg\npowersave=2\nssid={ssid}\n\n[wifi-security]\nkey-mgmt=none\npsk=StrongOperatorKey99!\n\n[ipv4]\nmethod=shared\naddress1=10.42.0.1/24\n"
        );
        fs::write(&profile_path, &bad_km).unwrap();
        let _ = backend.ensure_rescue_hotspot("rdk-x5-open", true).unwrap();
        let fixed_km = fs::read_to_string(&profile_path).unwrap();
        assert!(fixed_km.contains("key-mgmt=wpa-psk"), "got:\n{fixed_km}");
        assert!(!fixed_km.contains("key-mgmt=none"), "got:\n{fixed_km}");

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn r2_dep15_and_dep16_reload_failure_restores_existing_profile_and_skips_noop_modify() {
        use std::sync::atomic::AtomicBool;
        struct TrackingRunner {
            fail_reload: AtomicBool,
            calls: Mutex<Vec<Vec<String>>>,
        }
        impl CommandRunner for TrackingRunner {
            fn run(
                &self,
                _program: &str,
                args: &[&str],
                _timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                self.calls
                    .lock()
                    .unwrap()
                    .push(args.iter().map(|s| (*s).to_owned()).collect());
                if args == ["connection", "reload"]
                    && self.fail_reload.load(std::sync::atomic::Ordering::SeqCst)
                {
                    return Ok(CommandOutput {
                        exit_code: 1,
                        stdout: String::new(),
                        stderr: "transient reload failure".to_owned(),
                    });
                }
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "miro-ego-r2-dep15-16-{}",
            miro_ego_core::ids::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let runner = Arc::new(TrackingRunner {
            fail_reload: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        });
        let backend = NmcliBackend::new(runner.clone(), &dir, "wlan0", "eth0");

        // R2-DEP-15: Write staged Ethernet profile (`autoconnect=false`), then fail `nmcli reload`
        // during `promote_profile_autoconnect` -> existing file MUST be restored, NOT deleted!
        let eth_path = backend
            .write_profile_staged("miro-ego-eth-test", &ProfileSpec::EthernetDhcp)
            .unwrap();
        let original_bytes = fs::read(&eth_path).unwrap();
        assert!(String::from_utf8_lossy(&original_bytes).contains("autoconnect=false"));

        runner
            .fail_reload
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            backend
                .promote_profile_autoconnect("miro-ego-eth-test", &ProfileSpec::EthernetDhcp)
                .is_err()
        );
        assert!(
            eth_path.is_file(),
            "R2-DEP-15: existing Ethernet profile must NOT be deleted on reload failure"
        );
        assert_eq!(fs::read(&eth_path).unwrap(), original_bytes);

        // Brand-new profile failing reload IS still unlinked cleanly.
        assert!(
            backend
                .write_profile_staged("miro-ego-eth-new-fail", &ProfileSpec::EthernetDhcp)
                .is_err()
        );
        assert!(
            !backend
                .profile_path("miro-ego-eth-new-fail")
                .unwrap()
                .exists()
        );

        // R2-DEP-16(a): `promote_wifi_client_autoconnect` skips `nmcli connection modify` when
        // profile already has `autoconnect=true`, and runs it when `autoconnect=false`.
        runner
            .fail_reload
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let wifi_spec = ProfileSpec::WifiClient {
            ssid: "OfficeWiFi".to_owned(),
            security: WifiSecurity::Open,
            psk: None,
        };
        backend
            .write_profile_inner("miro-ego-wifi-noop", &wifi_spec, Some(true))
            .unwrap();
        runner.calls.lock().unwrap().clear();
        backend
            .promote_wifi_client_autoconnect("miro-ego-wifi-noop")
            .unwrap();
        assert!(
            runner.calls.lock().unwrap().is_empty(),
            "R2-DEP-16: no-op promote must skip nmcli modify, got {:?}",
            runner.calls.lock().unwrap()
        );

        // When profile has `autoconnect=false`, promote MUST update disk and call `nmcli modify`.
        backend
            .write_profile_inner("miro-ego-wifi-noop", &wifi_spec, Some(false))
            .unwrap();
        runner.calls.lock().unwrap().clear();
        backend
            .promote_wifi_client_autoconnect("miro-ego-wifi-noop")
            .unwrap();
        assert!(
            runner.calls.lock().unwrap().iter().any(|c| c.starts_with(&[
                "connection".to_owned(),
                "modify".to_owned(),
                "id".to_owned(),
                "miro-ego-wifi-noop".to_owned(),
            ])),
            "promote from autoconnect=false must invoke nmcli connection modify id <profile>"
        );

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn v34_dep09_dep10_dep11_ap_classification_validation_and_secret_redaction() {
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-v34-nmcli-{}",
            miro_ego_core::ids::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();

        // DEP-11: Debug output for ProfileSpec and StationCredentials MUST redact secrets.
        let hs_spec = ProfileSpec::Hotspot {
            ssid: "MiroEgo-12345678".to_owned(),
            psk: "SUPER-SECRET-AP-PSK".to_owned(),
            ipv4_cidr: DEFAULT_HOTSPOT_IPV4_CIDR.to_owned(),
        };
        let hs_dbg = format!("{hs_spec:?}");
        assert!(hs_dbg.contains("[REDACTED]"), "got: {hs_dbg}");
        assert!(!hs_dbg.contains("SUPER-SECRET-AP-PSK"), "got: {hs_dbg}");

        let sta_spec = ProfileSpec::WifiClient {
            ssid: "CorpNet".to_owned(),
            security: WifiSecurity::Wpa2Personal,
            psk: Some("CORP-SECRET-PASS".to_owned()),
        };
        let sta_dbg = format!("{sta_spec:?}");
        assert!(sta_dbg.contains("[REDACTED]"), "got: {sta_dbg}");
        assert!(!sta_dbg.contains("CORP-SECRET-PASS"), "got: {sta_dbg}");

        let creds = crate::StationCredentials {
            ssid: "CorpNet".to_owned(),
            passphrase: "STATION-SECRET-PASS".to_owned(),
            country_code: Some("US".to_owned()),
        };
        let creds_dbg = format!("{creds:?}");
        assert!(creds_dbg.contains("[REDACTED]"), "got: {creds_dbg}");
        assert!(
            !creds_dbg.contains("STATION-SECRET-PASS"),
            "got: {creds_dbg}"
        );

        // DEP-10: Interface and managed profile allowlists reject flags and path traversal.
        for bad_iface in [
            "",
            "-wlan0",
            ".wlan0",
            "eth..0",
            "a/b",
            "iface_name_too_long_16",
        ] {
            assert!(
                validate_interface_name(bad_iface).is_err(),
                "DEP-10: interface {bad_iface:?} must be rejected"
            );
        }
        for ok_iface in ["wlan0", "eth0", "enp1s0.10", "wlx001122"] {
            assert!(
                validate_interface_name(ok_iface).is_ok(),
                "DEP-10: interface {ok_iface:?} must be accepted"
            );
        }
        for bad_prof in [
            "",
            "../evil",
            "miro-ego-",
            "miro-ego-../escape",
            "-flag",
            "Lab-hotspot",
            "miro-ego-BadCase",
            "miro-ego-under_score",
        ] {
            assert!(
                validate_managed_profile_name(bad_prof).is_err(),
                "DEP-10: profile {bad_prof:?} must be rejected"
            );
        }
        struct StaticShowRunner {
            show_stdout: Mutex<String>,
        }
        impl CommandRunner for StaticShowRunner {
            fn run(
                &self,
                _program: &str,
                args: &[&str],
                _timeout: Duration,
            ) -> NetworkResult<CommandOutput> {
                let stdout = if args.contains(&"show") {
                    self.show_stdout.lock().unwrap().clone()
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
        let dummy_runner = Arc::new(StaticShowRunner {
            show_stdout: Mutex::new(String::new()),
        });
        let backend_bad_iface = NmcliBackend::new(dummy_runner, &dir, "-evil", "eth0");
        assert!(backend_bad_iface.validate_interfaces().is_err());
        assert!(backend_bad_iface.scan_wifi().is_err());
        assert!(backend_bad_iface.ap_station_count().is_err());
        assert!(backend_bad_iface.disconnect_device("-evil").is_err());
        assert!(backend_bad_iface.profile_path("../escape").is_err());

        // DEP-09: Wi-Fi client profile named `"Lab-hotspot"` OR client IP `10.42.0.1/24` MUST NOT
        // be misclassified as AP mode!
        let show_runner = Arc::new(StaticShowRunner {
            show_stdout: Mutex::new(
                concat!(
                    "GENERAL.DEVICE:wlan0\n",
                    "GENERAL.TYPE:wifi\n",
                    "GENERAL.STATE:100 (connected)\n",
                    "GENERAL.CONNECTION:Lab-hotspot\n",
                    "IP4.ADDRESS[1]:10.42.0.1/24\n",
                    "IP4.ROUTE[1]:dst = 0.0.0.0/0, nh = 10.42.0.254, mt = 600\n",
                )
                .to_owned(),
            ),
        });
        let backend = NmcliBackend::new(show_runner.clone(), &dir, "wlan0", "eth0");
        let ws = backend.wifi_status().unwrap();
        assert_eq!(
            ws.mode,
            NetworkMode::Station,
            "DEP-09: client profile containing 'hotspot' and IP 10.42.0.1/24 must classify as Station"
        );
        let obs = backend.observed_network_state(
            Some("MiroEgo-RESCUE01"),
            "miro-ego",
            8080,
            crate::mdns::MdnsScheme::Http,
        );
        assert_eq!(obs.wifi_client.state, "connected");
        assert_ne!(obs.ap.state, "active");

        // Conversely, managed `miro-ego-hotspot-rescue-*` DOES classify as Hotspot / active AP!
        *show_runner.show_stdout.lock().unwrap() = concat!(
            "GENERAL.DEVICE:wlan0\n",
            "GENERAL.TYPE:wifi\n",
            "GENERAL.STATE:100 (connected)\n",
            "GENERAL.CONNECTION:miro-ego-hotspot-rescue-0123456789ab\n",
            "IP4.ADDRESS[1]:10.42.0.1/24\n",
        )
        .to_owned();
        let ws_ap = backend.wifi_status().unwrap();
        assert_eq!(ws_ap.mode, NetworkMode::Hotspot);
        let obs_ap = backend.observed_network_state(
            Some("MiroEgo-RESCUE01"),
            "miro-ego",
            8080,
            crate::mdns::MdnsScheme::Http,
        );
        assert_eq!(obs_ap.ap.state, "active");
        assert_eq!(obs_ap.wifi_client.state, "disconnected");

        // Unmanaged profile with explicit `[wifi] mode=ap` keyfile also classifies as AP.
        fs::write(
            dir.join("external-ap.nmconnection"),
            "[connection]\nid=external-ap\n[wifi]\nmode=ap\nssid=ExtAP\n",
        )
        .unwrap();
        assert!(backend.is_wlan_ap_mode(Some("external-ap")));
        // Unmanaged profile with `[wifi] mode=infrastructure` (even if named "Lab-hotspot") is NOT AP.
        fs::write(
            dir.join("Lab-hotspot.nmconnection"),
            "[connection]\nid=Lab-hotspot\n[wifi]\nmode=infrastructure\nssid=LabHotspot\n",
        )
        .unwrap();
        assert!(!backend.is_wlan_ap_mode(Some("Lab-hotspot")));

        fs::remove_dir_all(dir).unwrap();
    }
}
