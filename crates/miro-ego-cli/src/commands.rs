//! Unified CLI argument parser and command executors for the `miro-ego` binary.
//!
//! Matches all `deploy/miro-ego/*.service` and helper script invocations:
//! - `miro-ego serve [--config <path>] [--mock] [--listen <host:port>] ...`
//! - `miro-ego network-control [serve ... | watchdog-mode ... | status ...]`
//! - `miro-ego button [--config <path>] [--device-config <path>] ...`
//! - `miro-ego deploy <status | install <bundle-dir> | rollback | recover | uninstall> ...`
//! - `miro-ego volume <init [mountpoint] | hide <path> | inspect [mountpoint]>`
//! - `miro-ego status [--config <path>] ...`
//! - `miro-ego probe`
//! - `miro-ego validate <session-dir>`
//! - `miro-ego version` / `--version` / `--help`

use crate::runtime::{
    CaptureModeKind, DaemonServeOptions, NoopHealthChecker, NoopSystemctlRunner, bind_daemon,
    run_bound_daemon_with_shutdown, wait_for_termination_signal,
};
use miro_ego_api::API_V1_PREFIX;
use miro_ego_capture::audio;
use miro_ego_capture::session::shm_ring::SHM_VERSION;
use miro_ego_core::config::{
    AudioConfig, CameraConfig, DEVICE_CONFIG_SCHEMA, DeviceConfig, DeviceIdentity, ExposureSetting,
    ListenConfig, RecordingEncoding, SecurityConfig, Settings, StorageConfig, load_device_config,
    load_settings,
};
use miro_ego_core::ids::{is_valid_uuid_v4, is_valid_uuid_v7, new_uuid_v4};
use miro_ego_core::paths::{
    DataVolumePaths, RECORDING_MOUNTPOINT, RECORDING_VOLUME_LABEL, SYSTEM_CONFIG_DIR,
    SYSTEM_ENCODER_BIN, SYSTEM_INSTALL_ROOT, SYSTEM_RUN_DIR, SYSTEM_STATE_DIR,
};
use miro_ego_core::sys::fs::{read_bounded_bytes, set_exfat_hidden, write_bytes_atomic};
use miro_ego_deploy::{
    CurlOtaTransport, DEFAULT_ALLOWED_UPDATES_ROOT, DEFAULT_DEPLOY_SOCKET_PATH,
    DEFAULT_DOWNLOAD_TIMEOUT, DEFAULT_MANIFEST_TIMEOUT, DeployRpcClient, DeployRpcServer,
    DeployRpcServerConfig, FIRMWARE_STATUS_SCHEMA, HealthChecker, LocalHttpHealthChecker,
    OtaLocalSources, RealSystemctlRunner, ReleaseManager, ReleaseManagerPaths,
    SYSTEM_DEPLOY_STATE_DIR, SystemctlRunner, configured_manifest_url, default_release_public_key,
    download_and_verify_ota_bundle_with_sources, fetch_remote_release_manifest,
};
use miro_ego_hw::thermal::{
    DEFAULT_THERMAL_ROOT, is_rdk_x5_model, read_board_model, read_soc_temperature_c,
    read_thermal_zones_in,
};
use miro_ego_hw::{
    AmixerPlaybackEnforcer, AplayAudioPlayer, ButtonConfig, ButtonMonitor,
    DEFAULT_BUTTON_CONFIG_PATH, DEFAULT_LEDS_SYSFS_ROOT, DEFAULT_VOICE_DEVICE, GpioButtonInput,
    IndicatorState, LocalHttpCaptureClient, PlatformGpioPin, SysfsGpioPin, SysfsLedController,
    VoiceController,
};
use miro_ego_network::{
    AuthoritativeNetworkController, ControllerConfig, DEFAULT_AVAHI_SERVICES_DIR,
    DEFAULT_CONTROL_SOCKET_PATH, DEFAULT_ETHERNET_INTERFACE, DEFAULT_NETWORK_STATE_FILE,
    DEFAULT_WIFI_INTERFACE, MDNS_SERVICE_TYPE, MdnsScheme, NetworkRpcClient, NetworkRpcServer,
    NetworkStateStore, NmcliBackend, RpcServerConfig, SystemCommandRunner,
};
use miro_ego_storage::artifact_io::extract_manifest_artifacts;
use miro_ego_storage::{
    BinarySessionCatalog, CATALOG_FORMAT_VERSION, ExfatVolumeManager, SessionCatalog,
    VOLUME_METADATA_SCHEMA, VolumeManager, VolumePolicy, open_manifest, open_verified_artifact,
};
use serde_json::{Value, json};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const DEFAULT_DEVICE_CONFIG_PATH: &str = "/etc/miro-ego/device.json";
const DEFAULT_NETWORK_PROFILES_DIR: &str = "/etc/NetworkManager/system-connections";
const DEFAULT_VOICE_ASSETS_DIR: &str = "/opt/miro-ego/current/share/voice";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeArgs {
    pub config: Option<PathBuf>,
    pub mock: bool,
    pub listen: Option<SocketAddr>,
    pub network_socket: Option<PathBuf>,
    pub encoder_bin: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub run_dir: Option<PathBuf>,
    pub relaxed_volume: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkControlSubcommand {
    Serve {
        socket: PathBuf,
        state: PathBuf,
        profiles_dir: PathBuf,
        run_dir: PathBuf,
        config: Option<PathBuf>,
        avahi_dir: Option<PathBuf>,
        device_id: Option<String>,
        wifi_iface: String,
        eth_iface: String,
    },
    WatchdogMode {
        socket: PathBuf,
    },
    Status {
        socket: PathBuf,
    },
    RescueReconnect {
        socket: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ButtonArgs {
    pub config: PathBuf,
    pub device_config: Option<PathBuf>,
    pub gpio_value: Option<PathBuf>,
    pub gpio_num: Option<u32>,
    pub api_addr: Option<SocketAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeployAction {
    Status,
    Install {
        bundle_dir: PathBuf,
        activate: bool,
    },
    Ota {
        manifest_url: Option<String>,
        activate: bool,
        updates_root: Option<PathBuf>,
    },
    Rollback {
        activate: bool,
    },
    Recover {
        service_start: bool,
    },
    Uninstall,
    ServeRpc {
        socket: PathBuf,
        idle_timeout_secs: Option<u64>,
        updates_root: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployArgs {
    pub action: DeployAction,
    pub install_root: PathBuf,
    pub config_root: PathBuf,
    pub state_root: PathBuf,
    pub run_dir: PathBuf,
    pub system_root: PathBuf,
    pub no_systemctl: bool,
    pub health_addr: SocketAddr,
    pub health_timeout_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Version,
    Help,
    Serve(ServeArgs),
    NetworkControl(NetworkControlSubcommand),
    Button(ButtonArgs),
    Deploy(DeployArgs),
    VolumeInit {
        mountpoint: PathBuf,
        relaxed_volume: bool,
    },
    VolumeHide {
        path: PathBuf,
    },
    VolumeInspect {
        mountpoint: PathBuf,
    },
    Status {
        config: PathBuf,
        network_socket: PathBuf,
        deploy_socket: PathBuf,
        install_root: PathBuf,
        state_root: PathBuf,
    },
    Probe,
    Validate {
        session_dir: PathBuf,
    },
}

fn is_help_flag(arg: &str) -> bool {
    matches!(arg, "-h" | "--help")
}

pub fn parse_args(args: &[String]) -> Result<Command, String> {
    let Some(first) = args.first().map(String::as_str) else {
        return Ok(Command::Help);
    };
    let rest = &args[1..];
    match first {
        "-V" | "--version" | "version" => {
            if rest.iter().any(|a| is_help_flag(a)) {
                return Ok(Command::Help);
            }
            if !rest.is_empty() {
                return Err(format!(
                    "version does not accept arguments: {}",
                    rest.join(" ")
                ));
            }
            Ok(Command::Version)
        }
        "-h" | "--help" | "help" => Ok(Command::Help),
        "serve" => parse_serve_args(rest),
        "network-control" => parse_network_control_args(rest),
        "button" => parse_button_args(rest),
        "deploy" => parse_deploy_args(rest),
        "volume" => parse_volume_args(rest),
        "status" => parse_status_args(rest),
        "probe" => parse_probe_args(rest),
        "validate" => parse_validate_args(rest),
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn parse_probe_args(args: &[String]) -> Result<Command, String> {
    if args.iter().any(|a| is_help_flag(a)) {
        return Ok(Command::Help);
    }
    if !args.is_empty() {
        return Err(format!(
            "probe does not accept arguments: {}",
            args.join(" ")
        ));
    }
    Ok(Command::Probe)
}

fn parse_validate_args(args: &[String]) -> Result<Command, String> {
    if args.iter().any(|a| is_help_flag(a)) {
        return Ok(Command::Help);
    }
    let mut session_dir: Option<PathBuf> = None;
    for arg in args {
        if arg.starts_with('-') {
            return Err(format!("unknown validate option: {arg}"));
        }
        if session_dir.is_some() {
            return Err("usage: miro-ego validate <session-dir>".to_owned());
        }
        session_dir = Some(PathBuf::from(arg));
    }
    let Some(dir) = session_dir else {
        return Err("usage: miro-ego validate <session-dir>".to_owned());
    };
    Ok(Command::Validate { session_dir: dir })
}

fn next_flag_value<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    *idx += 1;
    let val = args
        .get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("{flag} requires a value"))?;
    if is_help_flag(val) {
        return Err(format!("{flag} requires a value"));
    }
    Ok(val)
}

fn parse_serve_args(args: &[String]) -> Result<Command, String> {
    if args.iter().any(|a| is_help_flag(a)) {
        return Ok(Command::Help);
    }
    let mut parsed = ServeArgs {
        config: None,
        mock: false,
        listen: None,
        network_socket: None,
        encoder_bin: None,
        data_dir: None,
        state_dir: None,
        run_dir: None,
        relaxed_volume: false,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                parsed.config = Some(PathBuf::from(next_flag_value(args, &mut i, "--config")?));
            }
            "--mock" => {
                parsed.mock = true;
            }
            "--listen" => {
                let raw = next_flag_value(args, &mut i, "--listen")?;
                let addr: SocketAddr = raw
                    .parse()
                    .map_err(|err| format!("invalid --listen address '{raw}': {err}"))?;
                parsed.listen = Some(addr);
            }
            "--network-socket" => {
                parsed.network_socket = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut i,
                    "--network-socket",
                )?));
            }
            "--encoder-bin" => {
                parsed.encoder_bin = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut i,
                    "--encoder-bin",
                )?));
            }
            "--data-dir" => {
                parsed.data_dir = Some(PathBuf::from(next_flag_value(args, &mut i, "--data-dir")?));
            }
            "--state-dir" => {
                parsed.state_dir =
                    Some(PathBuf::from(next_flag_value(args, &mut i, "--state-dir")?));
            }
            "--run-dir" => {
                parsed.run_dir = Some(PathBuf::from(next_flag_value(args, &mut i, "--run-dir")?));
            }
            "--relaxed-volume" => {
                parsed.relaxed_volume = true;
            }
            other => return Err(format!("unknown serve option: {other}")),
        }
        i += 1;
    }
    Ok(Command::Serve(parsed))
}

fn default_network_state_path() -> PathBuf {
    if let Some(dir) = env::var_os("MIRO_EGO_NETWORK_STATE_DIR") {
        return PathBuf::from(dir).join("state.json");
    }
    PathBuf::from(DEFAULT_NETWORK_STATE_FILE)
}

fn parse_network_control_args(args: &[String]) -> Result<Command, String> {
    if args.iter().any(|a| is_help_flag(a)) {
        return Ok(Command::Help);
    }
    let (sub, rest) = match args.first().map(String::as_str) {
        None => ("serve", args),
        Some("help") => return Ok(Command::Help),
        Some(s) if s.starts_with('-') => ("serve", args),
        Some(s) => (s, &args[1..]),
    };
    let default_sock = env::var_os("MIRO_EGO_NETWORK_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONTROL_SOCKET_PATH));

    match sub {
        "serve" => {
            let mut socket = default_sock;
            let mut state = default_network_state_path();
            let mut profiles_dir = PathBuf::from(DEFAULT_NETWORK_PROFILES_DIR);
            let mut run_dir = PathBuf::from(SYSTEM_RUN_DIR);
            let mut config = None;
            let mut avahi_dir = env::var_os("MIRO_EGO_AVAHI_DIR").map(PathBuf::from);
            let mut device_id = None;
            let mut wifi_iface = DEFAULT_WIFI_INTERFACE.to_owned();
            let mut eth_iface = DEFAULT_ETHERNET_INTERFACE.to_owned();

            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--socket" => {
                        socket = PathBuf::from(next_flag_value(rest, &mut i, "--socket")?);
                    }
                    "--state" => {
                        state = PathBuf::from(next_flag_value(rest, &mut i, "--state")?);
                    }
                    "--profiles-dir" => {
                        profiles_dir =
                            PathBuf::from(next_flag_value(rest, &mut i, "--profiles-dir")?);
                    }
                    "--run-dir" => {
                        run_dir = PathBuf::from(next_flag_value(rest, &mut i, "--run-dir")?);
                    }
                    "--config" => {
                        config = Some(PathBuf::from(next_flag_value(rest, &mut i, "--config")?));
                    }
                    "--avahi-dir" => {
                        avahi_dir =
                            Some(PathBuf::from(next_flag_value(rest, &mut i, "--avahi-dir")?));
                    }
                    "--device-id" => {
                        device_id = Some(next_flag_value(rest, &mut i, "--device-id")?.to_owned());
                    }
                    "--wifi-iface" => {
                        wifi_iface = next_flag_value(rest, &mut i, "--wifi-iface")?.to_owned();
                    }
                    "--eth-iface" => {
                        eth_iface = next_flag_value(rest, &mut i, "--eth-iface")?.to_owned();
                    }
                    other => return Err(format!("unknown network-control serve option: {other}")),
                }
                i += 1;
            }
            Ok(Command::NetworkControl(NetworkControlSubcommand::Serve {
                socket,
                state,
                profiles_dir,
                run_dir,
                config,
                avahi_dir,
                device_id,
                wifi_iface,
                eth_iface,
            }))
        }
        "watchdog-mode" => {
            let socket = parse_single_socket_flag(rest, default_sock, "watchdog-mode")?;
            Ok(Command::NetworkControl(
                NetworkControlSubcommand::WatchdogMode { socket },
            ))
        }
        "status" => {
            let socket = parse_single_socket_flag(rest, default_sock, "status")?;
            Ok(Command::NetworkControl(NetworkControlSubcommand::Status {
                socket,
            }))
        }
        "rescue-reconnect" => {
            let socket = parse_single_socket_flag(rest, default_sock, "rescue-reconnect")?;
            Ok(Command::NetworkControl(
                NetworkControlSubcommand::RescueReconnect { socket },
            ))
        }
        other => Err(format!(
            "unknown network-control subcommand '{other}'; expected serve, watchdog-mode, status, or rescue-reconnect"
        )),
    }
}

fn parse_single_socket_flag(
    args: &[String],
    default_sock: PathBuf,
    sub_name: &str,
) -> Result<PathBuf, String> {
    let mut socket = default_sock;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => {
                socket = PathBuf::from(next_flag_value(args, &mut i, "--socket")?);
            }
            other => {
                return Err(format!(
                    "unknown network-control {sub_name} option: {other}"
                ));
            }
        }
        i += 1;
    }
    Ok(socket)
}

fn parse_button_args(args: &[String]) -> Result<Command, String> {
    if args.iter().any(|a| is_help_flag(a)) {
        return Ok(Command::Help);
    }
    let mut parsed = ButtonArgs {
        config: PathBuf::from(DEFAULT_BUTTON_CONFIG_PATH),
        device_config: None,
        gpio_value: None,
        gpio_num: None,
        api_addr: None,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                parsed.config = PathBuf::from(next_flag_value(args, &mut i, "--config")?);
            }
            "--device-config" => {
                parsed.device_config = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut i,
                    "--device-config",
                )?));
            }
            "--gpio-value" => {
                parsed.gpio_value = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut i,
                    "--gpio-value",
                )?));
            }
            "--gpio-num" => {
                let raw = next_flag_value(args, &mut i, "--gpio-num")?;
                let num: u32 = raw
                    .parse()
                    .map_err(|err| format!("invalid --gpio-num '{raw}': {err}"))?;
                parsed.gpio_num = Some(num);
            }
            "--api-addr" => {
                let raw = next_flag_value(args, &mut i, "--api-addr")?;
                let addr: SocketAddr = raw
                    .parse()
                    .map_err(|err| format!("invalid --api-addr '{raw}': {err}"))?;
                parsed.api_addr = Some(addr);
            }
            other => return Err(format!("unknown button option: {other}")),
        }
        i += 1;
    }
    Ok(Command::Button(parsed))
}

fn parse_deploy_args(args: &[String]) -> Result<Command, String> {
    if args.iter().any(|a| is_help_flag(a)) {
        return Ok(Command::Help);
    }
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(
            "usage: miro-ego deploy <status | install <bundle-dir> | ota | rollback | recover | uninstall | serve-rpc> [options]"
                .to_owned(),
        );
    };
    if sub == "help" {
        return Ok(Command::Help);
    }

    let mut install_root = PathBuf::from(SYSTEM_INSTALL_ROOT);
    let mut config_root = PathBuf::from(SYSTEM_CONFIG_DIR);
    let mut state_root = PathBuf::from(SYSTEM_STATE_DIR);
    let mut run_dir = PathBuf::from(SYSTEM_RUN_DIR);
    let mut system_root = PathBuf::from("/");
    let mut no_systemctl = false;
    let mut activate = true;
    let mut service_start = false;
    let mut health_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
    let mut health_timeout_secs = 20_u64;
    let mut rpc_socket: Option<PathBuf> = env::var_os("MIRO_EGO_DEPLOY_SOCKET").map(PathBuf::from);
    let mut idle_timeout_secs: Option<u64> = env::var("MIRO_EGO_DEPLOY_IDLE_TIMEOUT_SECS")
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok());
    let mut updates_root: Option<PathBuf> =
        env::var_os("MIRO_EGO_ALLOWED_UPDATES_ROOT").map(PathBuf::from);
    let mut manifest_url: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--install-root" => {
                install_root = PathBuf::from(next_flag_value(args, &mut i, "--install-root")?);
            }
            "--config-root" => {
                config_root = PathBuf::from(next_flag_value(args, &mut i, "--config-root")?);
            }
            "--state-root" => {
                state_root = PathBuf::from(next_flag_value(args, &mut i, "--state-root")?);
            }
            "--run-dir" => {
                run_dir = PathBuf::from(next_flag_value(args, &mut i, "--run-dir")?);
            }
            "--system-root" => {
                system_root = PathBuf::from(next_flag_value(args, &mut i, "--system-root")?);
            }
            "--socket" => {
                rpc_socket = Some(PathBuf::from(next_flag_value(args, &mut i, "--socket")?));
            }
            "--updates-root" => {
                updates_root = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut i,
                    "--updates-root",
                )?));
            }
            "--manifest-url" => {
                manifest_url = Some(next_flag_value(args, &mut i, "--manifest-url")?.to_string());
            }
            "--idle-timeout" => {
                let raw = next_flag_value(args, &mut i, "--idle-timeout")?;
                let secs: u64 = raw
                    .parse()
                    .map_err(|err| format!("invalid --idle-timeout '{raw}': {err}"))?;
                idle_timeout_secs = Some(secs);
            }
            "--no-systemctl" => {
                no_systemctl = true;
            }
            "--no-activate" => {
                activate = false;
            }
            "--service-start" => {
                service_start = true;
            }
            "--health-addr" => {
                let raw = next_flag_value(args, &mut i, "--health-addr")?;
                health_addr = raw
                    .parse()
                    .map_err(|err| format!("invalid --health-addr '{raw}': {err}"))?;
            }
            "--health-timeout" => {
                let raw = next_flag_value(args, &mut i, "--health-timeout")?;
                health_timeout_secs = raw
                    .parse()
                    .map_err(|err| format!("invalid --health-timeout '{raw}': {err}"))?;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown deploy option: {other}"));
            }
            other => positional.push(other.to_owned()),
        }
        i += 1;
    }

    let action = match sub {
        "status" => {
            if !positional.is_empty() {
                return Err("deploy status takes no positional arguments".to_owned());
            }
            DeployAction::Status
        }
        "install" => {
            let Some(bundle) = positional.first() else {
                return Err("deploy install requires <bundle-dir>".to_owned());
            };
            if positional.len() > 1 {
                return Err("deploy install accepts a single <bundle-dir>".to_owned());
            }
            DeployAction::Install {
                bundle_dir: PathBuf::from(bundle),
                activate,
            }
        }
        "ota" => {
            if !positional.is_empty() {
                return Err("deploy ota takes no positional arguments".to_owned());
            }
            DeployAction::Ota {
                manifest_url,
                activate,
                updates_root,
            }
        }
        "rollback" => {
            if !positional.is_empty() {
                return Err("deploy rollback takes no positional arguments".to_owned());
            }
            DeployAction::Rollback { activate }
        }
        "recover" => {
            if !positional.is_empty() {
                return Err("deploy recover takes no positional arguments".to_owned());
            }
            DeployAction::Recover { service_start }
        }
        "uninstall" => {
            if !positional.is_empty() {
                return Err("deploy uninstall takes no positional arguments".to_owned());
            }
            DeployAction::Uninstall
        }
        "serve-rpc" => {
            if !positional.is_empty() {
                return Err("deploy serve-rpc takes no positional arguments".to_owned());
            }
            let socket = rpc_socket.unwrap_or_else(|| {
                if run_dir != Path::new(SYSTEM_RUN_DIR) {
                    run_dir.join("deploy-control.sock")
                } else {
                    PathBuf::from(DEFAULT_DEPLOY_SOCKET_PATH)
                }
            });
            DeployAction::ServeRpc {
                socket,
                idle_timeout_secs,
                updates_root,
            }
        }
        other => {
            return Err(format!(
                "unknown deploy action '{other}'; expected status, install, ota, rollback, recover, uninstall, or serve-rpc"
            ));
        }
    };

    Ok(Command::Deploy(DeployArgs {
        action,
        install_root,
        config_root,
        state_root,
        run_dir,
        system_root,
        no_systemctl,
        health_addr,
        health_timeout_secs,
    }))
}

fn parse_volume_args(args: &[String]) -> Result<Command, String> {
    if args.iter().any(|a| is_help_flag(a)) {
        return Ok(Command::Help);
    }
    let sub = args.first().map(String::as_str);
    match sub {
        Some("help") => Ok(Command::Help),
        Some("init") => {
            let mut relaxed_volume = false;
            let mut mountpoint: Option<PathBuf> = None;
            for arg in &args[1..] {
                match arg.as_str() {
                    "--relaxed-volume" => {
                        relaxed_volume = true;
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown volume init option: {other}"));
                    }
                    pos => {
                        if mountpoint.is_some() {
                            return Err(
                                "usage: miro-ego volume init [--relaxed-volume] [mountpoint]"
                                    .to_owned(),
                            );
                        }
                        mountpoint = Some(PathBuf::from(pos));
                    }
                }
            }
            Ok(Command::VolumeInit {
                mountpoint: mountpoint.unwrap_or_else(|| PathBuf::from(RECORDING_MOUNTPOINT)),
                relaxed_volume,
            })
        }
        Some("hide") => {
            let mut target_path: Option<PathBuf> = None;
            for arg in &args[1..] {
                if arg.starts_with('-') {
                    return Err(format!("unknown volume hide option: {arg}"));
                }
                if target_path.is_some() {
                    return Err("usage: miro-ego volume hide <path>".to_owned());
                }
                target_path = Some(PathBuf::from(arg));
            }
            let path = target_path.ok_or_else(|| "volume hide requires <path>".to_owned())?;
            Ok(Command::VolumeHide { path })
        }
        Some("inspect") => {
            let mut mountpoint: Option<PathBuf> = None;
            for arg in &args[1..] {
                if arg.starts_with('-') {
                    return Err(format!("unknown volume inspect option: {arg}"));
                }
                if mountpoint.is_some() {
                    return Err("usage: miro-ego volume inspect [mountpoint]".to_owned());
                }
                mountpoint = Some(PathBuf::from(arg));
            }
            Ok(Command::VolumeInspect {
                mountpoint: mountpoint.unwrap_or_else(|| PathBuf::from(RECORDING_MOUNTPOINT)),
            })
        }
        _ => Err(
            "usage: miro-ego volume <init [--relaxed-volume] [mountpoint] | hide <path> | inspect [mountpoint]>"
                .to_owned(),
        ),
    }
}

fn parse_status_args(args: &[String]) -> Result<Command, String> {
    if args.iter().any(|a| is_help_flag(a)) {
        return Ok(Command::Help);
    }
    let mut config = PathBuf::from(DEFAULT_DEVICE_CONFIG_PATH);
    let mut network_socket = env::var_os("MIRO_EGO_NETWORK_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONTROL_SOCKET_PATH));
    let mut deploy_socket = env::var_os("MIRO_EGO_DEPLOY_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DEPLOY_SOCKET_PATH));
    let mut install_root = PathBuf::from(SYSTEM_INSTALL_ROOT);
    let mut state_root = PathBuf::from(SYSTEM_STATE_DIR);

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                config = PathBuf::from(next_flag_value(args, &mut i, "--config")?);
            }
            "--network-socket" => {
                network_socket = PathBuf::from(next_flag_value(args, &mut i, "--network-socket")?);
            }
            "--deploy-socket" => {
                deploy_socket = PathBuf::from(next_flag_value(args, &mut i, "--deploy-socket")?);
            }
            "--install-root" => {
                install_root = PathBuf::from(next_flag_value(args, &mut i, "--install-root")?);
            }
            "--state-root" => {
                state_root = PathBuf::from(next_flag_value(args, &mut i, "--state-root")?);
            }
            other => return Err(format!("unknown status option: {other}")),
        }
        i += 1;
    }
    Ok(Command::Status {
        config,
        network_socket,
        deploy_socket,
        install_root,
        state_root,
    })
}

pub fn run(command: Command) -> Result<(), String> {
    match command {
        Command::Version => {
            let commit = option_env!("MIRO_EGO_GIT_COMMIT").unwrap_or("unknown");
            println!(
                "miro-ego {} (commit={} api={} shm=v{} catalog=v{} mdns={} fw={} indicator={:?})",
                env!("CARGO_PKG_VERSION"),
                commit,
                API_V1_PREFIX,
                SHM_VERSION,
                CATALOG_FORMAT_VERSION,
                MDNS_SERVICE_TYPE,
                FIRMWARE_STATUS_SCHEMA,
                IndicatorState::Ready,
            );
            Ok(())
        }
        Command::Help => {
            println!(
                "miro-ego {} — unified native Rust device runtime\n\
                 \n\
                 USAGE:\n\
                 \tmiro-ego <COMMAND> [OPTIONS]\n\
                 \n\
                 COMMANDS:\n\
                 \tserve [--config <path>] [--mock] [--listen <host:port>]\n\
                 \tnetwork-control [serve | watchdog-mode | status | rescue-reconnect] [--socket <path>]\n\
                 \tbutton [--config <path>] [--device-config <path>]\n\
                 \tdeploy <status | install <bundle-dir> | ota | rollback | recover | uninstall | serve-rpc>\n\
                 \tvolume <init [--relaxed-volume] [mountpoint] | hide <path> | inspect [mountpoint]>\n\
                 \tstatus [--config <path>] [--network-socket <path>] [--deploy-socket <path>]\n\
                 \tprobe\n\
                 \tvalidate <session-dir>\n\
                 \tversion",
                env!("CARGO_PKG_VERSION")
            );
            Ok(())
        }
        Command::Serve(args) => run_serve(args),
        Command::NetworkControl(sub) => run_network_control(sub),
        Command::Button(args) => run_button(args),
        Command::Deploy(args) => run_deploy(args),
        Command::VolumeInit {
            mountpoint,
            relaxed_volume,
        } => run_volume_init(mountpoint, relaxed_volume),
        Command::VolumeHide { path } => run_volume_hide(path),
        Command::VolumeInspect { mountpoint } => run_volume_inspect(mountpoint),
        Command::Status {
            config,
            network_socket,
            deploy_socket,
            install_root,
            state_root,
        } => run_status(
            config,
            network_socket,
            deploy_socket,
            install_root,
            state_root,
        ),
        Command::Probe => run_probe(),
        Command::Validate { session_dir } => run_validate(&session_dir),
    }
}

// ---------------------------------------------------------------------------
// Command Implementations
// ---------------------------------------------------------------------------

fn run_serve(args: ServeArgs) -> Result<(), String> {
    let device_config = load_or_build_serve_config(&args)?;

    let mut options = DaemonServeOptions::from_device_config(device_config.clone(), args.mock);
    if let Some(listen) = args.listen {
        options.listen_override = Some(listen);
    }
    if let Some(sock) = args.network_socket {
        options.network_socket = Some(sock);
    }
    if let Some(run_dir) = args.run_dir {
        options.run_dir = Some(run_dir);
    }
    if args.relaxed_volume {
        options.relaxed_volume = true;
    }
    if let Some(enc) = args.encoder_bin {
        options.capture_mode = if args.mock {
            CaptureModeKind::ShmEncoder {
                encoder_bin: enc,
                segment_frames: 3,
            }
        } else {
            CaptureModeKind::Native {
                encoder_bin: enc,
                imu_device: Some(device_config.camera.device.clone()),
            }
        };
    }

    // Best-effort hardware peripherals (LED & voice): silently degrade on dev hosts / WSL2.
    if !args.mock {
        let button_cfg_path = args
            .config
            .as_deref()
            .and_then(Path::parent)
            .map(|dir| dir.join("button.json"))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from(DEFAULT_BUTTON_CONFIG_PATH));
        if let Some((led_name, inverted)) = resolve_serve_led_config(&button_cfg_path) {
            let led_dir = Path::new(DEFAULT_LEDS_SYSFS_ROOT).join(led_name);
            if let Ok(led) = SysfsLedController::open(led_dir, inverted) {
                options.indicator = Some(Arc::new(led));
            }
        }
        let voice_device = std::env::var("MIRO_EGO_VOICE_DEVICE")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_VOICE_DEVICE.to_owned());
        let voice_assets_dir = std::env::var("MIRO_EGO_VOICE_ASSETS_DIR")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_VOICE_ASSETS_DIR));
        let voice_settings_path = device_config.state_root.join("voice.json");
        match VoiceController::open_with_mixer_enforcer(
            voice_device,
            voice_assets_dir,
            &voice_settings_path,
            Arc::new(AplayAudioPlayer::default()),
            Arc::new(AmixerPlaybackEnforcer::default()),
        ) {
            Ok(voice) => {
                options.voice_controller = Some(Arc::new(voice));
            }
            Err(err) => {
                eprintln!(
                    "miro-ego: warning: failed to load voice settings {}: {err}",
                    voice_settings_path.display()
                );
            }
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .max_blocking_threads(40)
        .enable_all()
        .build()
        .map_err(|err| format!("failed to build tokio runtime: {err}"))?;

    rt.block_on(async move {
        let daemon = bind_daemon(options).await?;
        let bound_addr = daemon.server.local_addr();
        let scheme = if daemon.server.is_tls() {
            "https"
        } else {
            "http"
        };
        eprintln!("miro-ego: listening on {scheme}://{bound_addr}{API_V1_PREFIX}");
        run_bound_daemon_with_shutdown(daemon, wait_for_termination_signal()).await
    })
}

/// Resolve `(status_led, status_led_inverted)` for `miro-ego serve` from `button.json` when readable,
/// logging a warning when an existing `button.json` is malformed and falling back to `("ACT", false)`.
pub fn resolve_serve_led_config(button_config_path: &Path) -> Option<(String, bool)> {
    match fs::symlink_metadata(button_config_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Some(("ACT".to_owned(), false));
        }
        Err(err) => {
            eprintln!(
                "miro-ego: warning: failed to inspect button config {}: {err}; falling back to ACT LED",
                button_config_path.display()
            );
            return Some(("ACT".to_owned(), false));
        }
        Ok(_) => {}
    }
    match ButtonConfig::load(button_config_path) {
        Ok(cfg) => cfg.status_led.map(|name| (name, cfg.status_led_inverted)),
        Err(err) => {
            eprintln!(
                "miro-ego: warning: invalid button config {}: {err}; falling back to ACT LED",
                button_config_path.display()
            );
            Some(("ACT".to_owned(), false))
        }
    }
}

/// Validate mutable `Settings` against the device's `frame_decimation` and `segment_seconds`
/// (`Settings::validate_for_device`) and merge them onto `DeviceConfig`.
pub fn apply_settings_to_device_config(
    config: &mut DeviceConfig,
    settings: &Settings,
) -> Result<(), String> {
    settings
        .validate_for_device(config.camera.frame_decimation, config.segment_seconds)
        .map_err(|err| format!("invalid settings for device configuration: {err}"))?;
    config.camera.width = settings.camera.width;
    config.camera.height = settings.camera.height;
    config.camera.fps = settings.camera.fps;
    config.camera.exposure_time_absolute = settings.camera.exposure_time_absolute.clone();
    config.audio = settings.audio.clone();
    config.recording = settings.recording.clone();
    config.storage.minimum_available_bytes = settings.storage.minimum_available_bytes;
    config.storage.minimum_available_inodes = settings.storage.minimum_available_inodes;
    config
        .validate()
        .map_err(|err| format!("merged device configuration invalid: {err}"))
}

/// Load `settings.json` if present, validate it with `Settings::validate_for_device`, and apply
/// it to `config`. Returns `Ok(false)` when `settings_path` does not exist.
pub fn load_and_apply_settings_for_device(
    config: &mut DeviceConfig,
    settings_path: &Path,
) -> Result<bool, String> {
    match fs::symlink_metadata(settings_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(format!(
                "failed to inspect settings {}: {err}",
                settings_path.display()
            ));
        }
        Ok(_) => {}
    }
    let settings = load_settings(settings_path)
        .map_err(|err| format!("failed to load settings {}: {err}", settings_path.display()))?;
    apply_settings_to_device_config(config, &settings)?;
    Ok(true)
}

/// Create a private (`0o700`), non-symlink temporary directory with an unpredictable UUID suffix
/// for `miro-ego serve --mock` so other local users on shared `/tmp` cannot pre-create or hijack it (`API-11`).
fn create_secure_mock_temp_dir(base_dir: &Path, prefix: &str) -> Result<PathBuf, String> {
    for _ in 0..8 {
        let candidate = base_dir.join(format!("{prefix}-{}", new_uuid_v4()));
        let mut builder = fs::DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => {
                let meta = fs::symlink_metadata(&candidate).map_err(|err| {
                    format!(
                        "failed to inspect mock directory {}: {err}",
                        candidate.display()
                    )
                })?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!(
                        "refusing non-directory or symlink mock path {}",
                        candidate.display()
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let perms = fs::Permissions::from_mode(0o700);
                    fs::set_permissions(&candidate, perms).map_err(|err| {
                        format!(
                            "failed to set 0700 mode on mock directory {}: {err}",
                            candidate.display()
                        )
                    })?;
                }
                return Ok(candidate);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "failed to create mock directory {}: {err}",
                    candidate.display()
                ));
            }
        }
    }
    Err(format!(
        "failed to allocate unique mock directory under {}",
        base_dir.display()
    ))
}

fn load_or_build_serve_config(args: &ServeArgs) -> Result<DeviceConfig, String> {
    if let Some(ref cfg_path) = args.config {
        let mut cfg = load_device_config(cfg_path)
            .map_err(|err| format!("failed to load device config {}: {err}", cfg_path.display()))?;
        if let Some(parent) = cfg_path.parent() {
            let settings_path = parent.join("settings.json");
            let _ = load_and_apply_settings_for_device(&mut cfg, &settings_path)?;
        }
        if let Some(ref data_dir) = args.data_dir {
            cfg.storage.mountpoint = data_dir.clone();
        }
        if let Some(ref state_dir) = args.state_dir {
            cfg.state_root = state_dir.clone();
        }
        return Ok(cfg);
    }

    let default_path = Path::new(DEFAULT_DEVICE_CONFIG_PATH);
    if !args.mock && default_path.is_file() {
        let mut cfg = load_device_config(default_path).map_err(|err| {
            format!(
                "failed to load default device config {}: {err}",
                default_path.display()
            )
        })?;
        let default_settings = Path::new(SYSTEM_CONFIG_DIR).join("settings.json");
        let _ = load_and_apply_settings_for_device(&mut cfg, &default_settings)?;
        if let Some(ref data_dir) = args.data_dir {
            cfg.storage.mountpoint = data_dir.clone();
        }
        if let Some(ref state_dir) = args.state_dir {
            cfg.state_root = state_dir.clone();
        }
        return Ok(cfg);
    }

    if !args.mock {
        return Err(format!(
            "device config {} not found; pass --config <path> or --mock",
            default_path.display()
        ));
    }

    let mountpoint = match args.data_dir.clone() {
        Some(dir) => {
            fs::create_dir_all(&dir).map_err(|err| {
                format!(
                    "failed to create mock data directory {}: {err}",
                    dir.display()
                )
            })?;
            dir
        }
        None => create_secure_mock_temp_dir(&env::temp_dir(), "miro-ego-mock-data")?,
    };
    let state_root = match args.state_dir.clone() {
        Some(dir) => {
            fs::create_dir_all(&dir).map_err(|err| {
                format!(
                    "failed to create mock state directory {}: {err}",
                    dir.display()
                )
            })?;
            dir
        }
        None => create_secure_mock_temp_dir(&env::temp_dir(), "miro-ego-mock-state")?,
    };
    let paths = DataVolumePaths::new(mountpoint.clone());
    let _ = paths.ensure_layout();
    let _ = ensure_volume_metadata(&paths);

    let listen = match args.listen {
        Some(addr) => ListenConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
        },
        None => ListenConfig {
            host: "127.0.0.1".to_owned(),
            port: 8080,
        },
    };

    Ok(DeviceConfig {
        schema: DEVICE_CONFIG_SCHEMA.to_owned(),
        listen,
        camera: CameraConfig {
            device: PathBuf::from("/dev/video0"),
            width: 3840,
            height: 1080,
            fps: 60,
            frame_decimation: 2,
            exposure_time_absolute: Some(ExposureSetting::default()),
            calibration_file: None,
            camera_audio_offset_ns: 0,
            camera_imu_offset_ns: 0,
        },
        storage: StorageConfig {
            mountpoint,
            minimum_available_bytes: 16 * 1024 * 1024,
            minimum_available_inodes: 16,
        },
        state_root,
        device: DeviceIdentity {
            device_id: new_uuid_v4(),
            device_label: "Miro-Ego-0000MOCK".replace("MOCK", "1234"),
            hardware_fingerprint: format!("sha256:{}", "0".repeat(64)),
        },
        security: SecurityConfig::Lab {
            isolated_network: true,
        },
        audio: AudioConfig {
            enabled: false,
            ..AudioConfig::default()
        },
        recording: RecordingEncoding::default(),
        segment_seconds: 5.0,
    })
}

fn run_network_control(sub: NetworkControlSubcommand) -> Result<(), String> {
    match sub {
        NetworkControlSubcommand::WatchdogMode { socket } => {
            let client = NetworkRpcClient::new(socket);
            let mode = client
                .watchdog_mode()
                .map_err(|err| format!("failed to query network-control watchdog-mode: {err}"))?;
            println!("{mode}");
            Ok(())
        }
        NetworkControlSubcommand::Status { socket } => {
            let client = NetworkRpcClient::new(socket);
            let status = client
                .status()
                .map_err(|err| format!("failed to query network-control status: {err}"))?;
            print_json(&status)
        }
        NetworkControlSubcommand::RescueReconnect { socket } => {
            let client = NetworkRpcClient::new(socket);
            let out = client
                .rescue_reconnect()
                .map_err(|err| format!("failed to run network-control rescue-reconnect: {err}"))?;
            print_json(&out)
        }
        NetworkControlSubcommand::Serve {
            socket,
            state,
            profiles_dir,
            run_dir,
            config,
            avahi_dir,
            device_id,
            wifi_iface,
            eth_iface,
        } => {
            let cfg_path = config
                .clone()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_DEVICE_CONFIG_PATH));
            let ctrl_cfg = build_network_controller_config(
                &cfg_path,
                config.is_some(),
                device_id,
                run_dir,
                &profiles_dir,
                avahi_dir,
            )?;

            let state_store = NetworkStateStore::open_or_init(&state).map_err(|err| {
                format!("failed to open network state {}: {err}", state.display())
            })?;
            let backend = NmcliBackend::new(
                Arc::new(SystemCommandRunner),
                profiles_dir,
                wifi_iface,
                eth_iface,
            );
            let controller = Arc::new(
                AuthoritativeNetworkController::new(backend, state_store, ctrl_cfg)
                    .map_err(|err| format!("failed to initialize network controller: {err}"))?,
            );

            let server = if let Some(listener) = take_systemd_socket_fd() {
                NetworkRpcServer::from_listener(
                    listener,
                    None,
                    controller,
                    RpcServerConfig::default(),
                )
                .map_err(|err| format!("failed to attach systemd socket listener: {err}"))?
            } else {
                NetworkRpcServer::bind(&socket, controller, RpcServerConfig::default()).map_err(
                    |err| {
                        format!(
                            "failed to bind network-control socket {}: {err}",
                            socket.display()
                        )
                    },
                )?
            };

            notify_systemd("READY=1");

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| format!("failed to build signal runtime: {err}"))?;
            rt.block_on(wait_for_termination_signal());

            notify_systemd("STOPPING=1");
            server.shutdown();
            Ok(())
        }
    }
}

/// Check whether `fd` is an open, listening `AF_UNIX` `SOCK_STREAM` socket (`SO_ACCEPTCONN == 1`).
pub fn is_listening_unix_socket(fd: libc::c_int) -> bool {
    if fd < 0 {
        return false;
    }
    let mut accept_conn: libc::c_int = 0;
    let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `accept_conn` and `opt_len` are valid stack pointers matching `SO_ACCEPTCONN`.
    let rc_accept = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&raw mut accept_conn).cast::<libc::c_void>(),
            &raw mut opt_len,
        )
    };
    if rc_accept != 0 || accept_conn != 1 {
        return false;
    }

    let mut domain: libc::c_int = 0;
    let mut domain_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `domain` and `domain_len` are valid stack pointers matching `SO_DOMAIN`.
    let rc_domain = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            (&raw mut domain).cast::<libc::c_void>(),
            &raw mut domain_len,
        )
    };
    if rc_domain != 0 || domain != libc::AF_UNIX {
        return false;
    }

    let mut sock_type: libc::c_int = 0;
    let mut type_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `sock_type` and `type_len` are valid stack pointers matching `SO_TYPE`.
    let rc_type = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&raw mut sock_type).cast::<libc::c_void>(),
            &raw mut type_len,
        )
    };
    rc_type == 0 && sock_type == libc::SOCK_STREAM
}

/// Adopt a listening `AF_UNIX` socket descriptor as an owned [`UnixListener`].
///
/// When `dup_fd` is `true` (used for systemd `StandardInput=socket` on fd 0), duplicates the
/// descriptor atomically with `F_DUPFD_CLOEXEC` so the returned listener owns an independent fd.
pub fn adopt_listening_unix_socket_fd(fd: libc::c_int, dup_fd: bool) -> Option<UnixListener> {
    if !is_listening_unix_socket(fd) {
        return None;
    }
    if dup_fd {
        // SAFETY: `fd` was verified as a valid open listening Unix socket above.
        let duplicated = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if duplicated < 0 {
            return None;
        }
        // SAFETY: `duplicated` is a freshly duplicated owned fd referring to a listening Unix socket.
        return Some(unsafe { UnixListener::from_raw_fd(duplicated) });
    }
    // SAFETY: `fd` is owned exclusively by this process (SD_LISTEN_FDS_START) and verified above.
    let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    // SAFETY: `fd` was verified as a listening AF_UNIX SOCK_STREAM socket passed exclusively to us.
    Some(unsafe { UnixListener::from_raw_fd(fd) })
}

/// Adopt a systemd socket-activated listening Unix socket.
///
/// Supports both standard `LISTEN_PID`/`LISTEN_FDS` activation (fd 3) and
/// `StandardInput=socket` (`Accept=no`) activation (fd 0, as configured by
/// `deploy/miro-ego/miro-ego-network.service`).
pub fn take_systemd_socket_fd() -> Option<UnixListener> {
    if let (Ok(pid_str), Ok(fds_str)) = (env::var("LISTEN_PID"), env::var("LISTEN_FDS")) {
        if pid_str.parse::<u32>().ok() == Some(std::process::id())
            && fds_str.parse::<u32>().ok().is_some_and(|n| n >= 1)
        {
            if let Some(listener) = adopt_listening_unix_socket_fd(3, false) {
                return Some(listener);
            }
        }
    }
    adopt_listening_unix_socket_fd(libc::STDIN_FILENO, true)
}

/// Send an `sd_notify`-compatible datagram (`READY=1`, `STOPPING=1`) to `notify_socket`,
/// supporting both filesystem paths and Linux abstract namespace (`@...`) sockets.
pub fn notify_systemd_to(notify_socket: &OsStr, state: &str) -> bool {
    let bytes = notify_socket.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let Ok(sock) = UnixDatagram::unbound() else {
        return false;
    };
    if let Some(abstract_name) = bytes.strip_prefix(b"@") {
        if abstract_name.is_empty() {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            if let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name) {
                return sock.send_to_addr(state.as_bytes(), &addr).is_ok();
            }
        }
        return false;
    }
    sock.send_to(state.as_bytes(), Path::new(notify_socket))
        .is_ok()
}

fn notify_systemd(state: &str) {
    let Some(notify_socket) = env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let _ = notify_systemd_to(&notify_socket, state);
}

/// Construct [`ControllerConfig`] for `miro-ego network-control serve` from `/etc/miro-ego/device.json`
/// (populating `avahi_dir = Some("/etc/avahi/services")`, `mdns_port = listen.port`, and Customer `Https`).
pub fn build_network_controller_config(
    device_config_path: &Path,
    explicit_config: bool,
    device_id_override: Option<String>,
    run_dir: PathBuf,
    profiles_dir: &Path,
    avahi_dir_override: Option<PathBuf>,
) -> Result<ControllerConfig, String> {
    let loaded_cfg = match fs::symlink_metadata(device_config_path) {
        Err(err) if err.kind() == ErrorKind::NotFound && !explicit_config => None,
        Err(err) => {
            return Err(format!(
                "failed to inspect device config {}: {err}",
                device_config_path.display()
            ));
        }
        Ok(_) => Some(load_device_config(device_config_path).map_err(|err| {
            format!(
                "failed to load device config {}: {err}",
                device_config_path.display()
            )
        })?),
    };

    let resolved_device_id = device_id_override
        .or_else(|| loaded_cfg.as_ref().map(|c| c.device.device_id.clone()))
        .unwrap_or_else(new_uuid_v4);

    let mut ctrl_cfg = ControllerConfig::new(resolved_device_id, run_dir);
    if let Some(cfg) = &loaded_cfg {
        ctrl_cfg.mdns_port = cfg.listen.port;
        ctrl_cfg.mdns_scheme = match cfg.security {
            SecurityConfig::Customer { .. } => MdnsScheme::Https,
            SecurityConfig::Lab { .. } => MdnsScheme::Http,
        };
        if !cfg.device.device_label.trim().is_empty() {
            ctrl_cfg = ctrl_cfg.with_device_label(cfg.device.device_label.clone());
        }
    }
    ctrl_cfg.avahi_dir = match avahi_dir_override {
        Some(dir) => Some(dir),
        None if profiles_dir == Path::new(DEFAULT_NETWORK_PROFILES_DIR) => {
            Some(PathBuf::from(DEFAULT_AVAHI_SERVICES_DIR))
        }
        None => None,
    };
    Ok(ctrl_cfg)
}

/// Construct [`LocalHttpCaptureClient`] for `miro-ego button`, surfacing credential/TLS read errors
/// and echoing the Customer bearer token as `X-CSRF-Token` unless `MIRO_EGO_CSRF_TOKEN` overrides it.
pub fn build_button_capture_client(
    device_config_override: Option<&Path>,
    api_addr_override: Option<SocketAddr>,
    timeout_ms: u64,
) -> Result<LocalHttpCaptureClient, String> {
    let explicit = device_config_override.is_some();
    let cfg_path = device_config_override.unwrap_or_else(|| Path::new(DEFAULT_DEVICE_CONFIG_PATH));
    let config_exists = match fs::symlink_metadata(cfg_path) {
        Ok(_) => true,
        Err(err) if err.kind() == ErrorKind::NotFound && !explicit => false,
        Err(err) => {
            return Err(format!(
                "failed to inspect device config {}: {err}",
                cfg_path.display()
            ));
        }
    };

    let mut client = if config_exists {
        match api_addr_override {
            None => LocalHttpCaptureClient::from_device_config_path(cfg_path, timeout_ms)
                .map_err(|err| format!("failed to configure button HTTP client: {err}"))?,
            Some(addr) => {
                let cfg = load_device_config(cfg_path).map_err(|err| {
                    format!("failed to load device config {}: {err}", cfg_path.display())
                })?;
                match cfg.security {
                    SecurityConfig::Lab { .. } => {
                        LocalHttpCaptureClient::new(addr, None, timeout_ms)
                    }
                    SecurityConfig::Customer {
                        bearer_token_file,
                        tls_certificate_file,
                        ..
                    } => {
                        let raw_tok =
                            read_bounded_bytes(&bearer_token_file, 4096).map_err(|err| {
                                format!(
                                    "failed reading customer bearer token file {}: {err}",
                                    bearer_token_file.display()
                                )
                            })?;
                        let tok = String::from_utf8(raw_tok)
                            .map_err(|_| {
                                format!(
                                    "customer bearer token file {} is not valid UTF-8",
                                    bearer_token_file.display()
                                )
                            })?
                            .trim()
                            .to_owned();
                        if tok.is_empty() {
                            return Err(format!(
                                "customer bearer token file {} is empty",
                                bearer_token_file.display()
                            ));
                        }
                        LocalHttpCaptureClient::new(addr, Some(tok), timeout_ms)
                            .with_pinned_tls_cert_file(&tls_certificate_file)
                            .map_err(|err| {
                                format!(
                                    "failed loading customer TLS certificate {}: {err}",
                                    tls_certificate_file.display()
                                )
                            })?
                    }
                }
            }
        }
    } else {
        let addr = api_addr_override
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080));
        LocalHttpCaptureClient::new(addr, None, timeout_ms)
    };

    if let Ok(raw_csrf) = env::var("MIRO_EGO_CSRF_TOKEN") {
        let trimmed = raw_csrf.trim();
        if !trimmed.is_empty() {
            client = client.with_csrf_token(trimmed.to_owned());
        }
    }
    Ok(client)
}

fn run_button(args: ButtonArgs) -> Result<(), String> {
    let button_cfg = ButtonConfig::load(&args.config).map_err(|err| {
        format!(
            "failed to load button config {}: {err}",
            args.config.display()
        )
    })?;
    if !button_cfg.enabled {
        eprintln!("miro-ego button: disabled by configuration; exiting cleanly");
        return Ok(());
    }

    let client = build_button_capture_client(
        args.device_config.as_deref(),
        args.api_addr,
        button_cfg.request_timeout_ms,
    )?;

    let pin = if let Some(val_path) = args.gpio_value {
        PlatformGpioPin::from_value_path(val_path)
    } else if let Some(soc_num) = args.gpio_num {
        PlatformGpioPin::from_gpio_number(soc_num)
    } else if let Some(sysfs_root) = env::var_os("MIRO_EGO_GPIO_SYSFS_ROOT") {
        let sysfs_pin =
            SysfsGpioPin::open_rdk_x5_board_pin_in(Path::new(&sysfs_root), button_cfg.physical_pin)
                .map_err(|err| {
                    format!(
                        "failed to open RDK X5 GPIO board pin {}: {err}",
                        button_cfg.physical_pin
                    )
                })?;
        PlatformGpioPin::Sysfs(sysfs_pin)
    } else {
        PlatformGpioPin::open_rdk_x5_board_pin(button_cfg.physical_pin).map_err(|err| {
            format!(
                "failed to open RDK X5 GPIO board pin {}: {err}",
                button_cfg.physical_pin
            )
        })?
    };

    let pin_desc = pin.describe();
    let poll_slice_ms = button_cfg.poll_ms;
    let input = GpioButtonInput::new(pin, button_cfg.clone())
        .map_err(|err| format!("failed to initialize GPIO button input: {err}"))?;
    eprintln!(
        "miro-ego-button: ready (physical_pin={}, active_low={}, debounce_ms={}, cooldown_ms={}, poll_ms={}, gpio={})",
        button_cfg.physical_pin,
        button_cfg.active_low,
        button_cfg.debounce_ms,
        button_cfg.cooldown_ms,
        button_cfg.poll_ms,
        pin_desc
    );

    let monitor = ButtonMonitor::new(input, client);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_sig = Arc::clone(&stop);
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();

    let sig_thread = std::thread::Builder::new()
        .name("miro-ego-button-sig".to_owned())
        .spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(async move {
                    tokio::select! {
                        () = wait_for_termination_signal() => {
                            stop_sig.store(true, Ordering::Release);
                        }
                        _ = cancel_rx => {}
                    }
                });
            }
        })
        .ok();

    let result = monitor
        .run_until(&stop, poll_slice_ms)
        .map_err(|err| format!("button monitor exited with error: {err}"));
    stop.store(true, Ordering::Release);
    let _ = cancel_tx.send(());
    if let Some(handle) = sig_thread {
        let _ = handle.join();
    }
    result
}

fn run_deploy(args: DeployArgs) -> Result<(), String> {
    let deploy_state_root = if args.system_root != Path::new("/") {
        args.system_root.join("var/lib/miro-ego-deploy")
    } else if args.state_root != Path::new(SYSTEM_STATE_DIR) {
        args.state_root.join("deploy")
    } else {
        PathBuf::from(SYSTEM_DEPLOY_STATE_DIR)
    };
    let paths = ReleaseManagerPaths {
        install_root: args.install_root,
        config_root: args.config_root,
        state_root: args.state_root,
        deploy_state_root,
        run_dir: args.run_dir,
        system_root: args.system_root.clone(),
    };

    let hermetic = args.no_systemctl || args.system_root != Path::new("/");
    let systemctl: Arc<dyn SystemctlRunner> = if hermetic {
        Arc::new(NoopSystemctlRunner)
    } else {
        Arc::new(RealSystemctlRunner::with_timeout(Duration::from_secs(60)))
    };
    let health: Arc<dyn HealthChecker> = if hermetic {
        Arc::new(NoopHealthChecker)
    } else {
        let device_cfg_path = paths.config_root.join("device.json");
        let checker = LocalHttpHealthChecker::from_device_config_path(
            &device_cfg_path,
            args.health_addr,
            Duration::from_secs(args.health_timeout_secs.max(1)),
        )
        .map_err(|err| format!("failed to initialize deploy health checker: {err}"))?;
        Arc::new(checker)
    };

    let manager = Arc::new(ReleaseManager::new(paths, systemctl, health));
    match args.action {
        DeployAction::Status => {
            let st = manager
                .status()
                .map_err(|err| format!("deploy status failed: {err}"))?;
            print_json(&st)
        }
        DeployAction::Install {
            bundle_dir,
            activate,
        } => {
            let st = manager
                .install(&bundle_dir, activate)
                .map_err(|err| format!("deploy install failed: {err}"))?;
            print_json(&st)
        }
        DeployAction::Ota {
            manifest_url,
            activate,
            updates_root,
        } => {
            let resolved_url = manifest_url
                .or_else(configured_manifest_url)
                .ok_or_else(|| "online OTA release channel is disabled".to_owned())?;
            let transport = CurlOtaTransport::default();
            eprintln!("正在获取固件发布清单…");
            let manifest =
                fetch_remote_release_manifest(&transport, &resolved_url, DEFAULT_MANIFEST_TIMEOUT)
                    .map_err(|err| format!("deploy ota manifest fetch failed: {err}"))?;
            let releases_dir = manager.paths().releases_dir();
            let cas_dir = manager.paths().deploy_state_root.join("cas");
            let local_sources = OtaLocalSources::from_install_root(
                &manager.paths().install_root,
                Some(cas_dir),
                updates_root.as_deref(),
            );
            let pubkey = default_release_public_key();
            let (verified, cleanup_guard) = download_and_verify_ota_bundle_with_sources(
                &transport,
                &manifest,
                &manifest.commit,
                &releases_dir,
                &releases_dir,
                &pubkey,
                DEFAULT_DOWNLOAD_TIMEOUT,
                &local_sources,
                None,
                |stage_msg| eprintln!("{stage_msg}"),
            )
            .map_err(|err| format!("deploy ota download/verify failed: {err}"))?;
            eprintln!("正在安装固件 v{} 并重启服务…", verified.version());
            let st = manager
                .install_ota_verified(&verified, cleanup_guard, activate)
                .map_err(|err| format!("deploy ota install failed: {err}"))?;
            print_json(&st)
        }
        DeployAction::Rollback { activate } => {
            let st = manager
                .rollback(activate)
                .map_err(|err| format!("deploy rollback failed: {err}"))?;
            print_json(&st)
        }
        DeployAction::Recover { service_start } => {
            let st = manager
                .recover(service_start)
                .map_err(|err| format!("deploy recover failed: {err}"))?;
            print_json(&st)
        }
        DeployAction::Uninstall => {
            let report = manager
                .uninstall()
                .map_err(|err| format!("deploy uninstall failed: {err}"))?;
            print_json(&report)
        }
        DeployAction::ServeRpc {
            socket,
            idle_timeout_secs,
            updates_root,
        } => {
            let idle_secs = idle_timeout_secs.unwrap_or(30);
            let idle_opt = (idle_secs > 0).then(|| Duration::from_secs(idle_secs));
            let resolved_updates_root = updates_root
                .or_else(|| {
                    load_device_config(&manager.paths().config_root.join("device.json"))
                        .ok()
                        .map(|cfg| cfg.storage.mountpoint.join("updates"))
                })
                .unwrap_or_else(|| PathBuf::from(DEFAULT_ALLOWED_UPDATES_ROOT));
            let rpc_cfg = DeployRpcServerConfig::default()
                .with_allowed_updates_root(resolved_updates_root)
                .with_idle_timeout(idle_opt);

            let server = if let Some(listener) = take_systemd_socket_fd() {
                DeployRpcServer::from_listener(listener, None, manager, rpc_cfg).map_err(|err| {
                    format!("failed to attach systemd deploy socket listener: {err}")
                })?
            } else {
                DeployRpcServer::bind(&socket, manager, rpc_cfg).map_err(|err| {
                    format!(
                        "failed to bind deploy-control socket {}: {err}",
                        socket.display()
                    )
                })?
            };

            notify_systemd("READY=1");

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| format!("failed to build deploy signal runtime: {err}"))?;
            rt.block_on(async {
                if let Some(idle_limit) = idle_opt {
                    let mut interval = tokio::time::interval(Duration::from_millis(100));
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    let term_sig = wait_for_termination_signal();
                    tokio::pin!(term_sig);
                    loop {
                        tokio::select! {
                            () = &mut term_sig => break,
                            _ = interval.tick() => {
                                if server.has_exited_idle()
                                    || (server.is_idle() && server.idle_elapsed() >= idle_limit)
                                {
                                    break;
                                }
                            }
                        }
                    }
                } else {
                    wait_for_termination_signal().await;
                }
            });

            notify_systemd("STOPPING=1");
            let _ = server.wait_for_idle(Duration::from_secs(60));
            server.shutdown();
            Ok(())
        }
    }
}

fn run_volume_init(mountpoint: PathBuf, relaxed_volume: bool) -> Result<(), String> {
    let paths = DataVolumePaths::new(mountpoint);
    let policy = if relaxed_volume {
        VolumePolicy::relaxed_for_tests(0)
    } else {
        let mut prod = VolumePolicy::from_env_production();
        prod.minimum_available_bytes = 0;
        prod.minimum_available_inodes = 0;
        prod.system_state_root = None;
        prod
    };
    let manager = ExfatVolumeManager::new(paths.clone(), policy);
    let hidden_applied = manager
        .ensure_layout()
        .map_err(|err| format!("failed to initialize MIRO-EGO volume layout: {err}"))?;
    let (_, created_metadata) = manager
        .ensure_metadata()
        .map_err(|err| format!("failed to initialize MIRO-EGO volume metadata: {err}"))?;
    println!(
        "initialized {} (exfat_hidden_applied={hidden_applied}, volume_metadata_created={created_metadata})",
        paths.mountpoint().display()
    );
    Ok(())
}

fn run_volume_hide(path: PathBuf) -> Result<(), String> {
    let applied = set_exfat_hidden(&path, true)
        .map_err(|err| format!("failed to set ATTR_HIDDEN on {}: {err}", path.display()))?;
    println!("path={} exfat_hidden_applied={applied}", path.display());
    Ok(())
}

fn run_volume_inspect(mountpoint: PathBuf) -> Result<(), String> {
    let paths = DataVolumePaths::new(mountpoint);
    let manager = ExfatVolumeManager::new(paths, VolumePolicy::relaxed_for_tests(0));
    let info = manager
        .inspect_volume()
        .map_err(|err| format!("failed to inspect volume: {err}"))?;
    let metadata = manager.read_metadata().ok();
    let writable = manager.is_mounted_and_writable();
    let report = json!({
        "mountpoint": info.mountpoint,
        "label": info.label,
        "is_exfat": info.is_exfat,
        "writable": writable,
        "total_bytes": info.total_bytes,
        "available_bytes": info.available_bytes,
        "metadata": metadata,
    });
    print_json(&report)
}

fn run_status(
    config_path: PathBuf,
    network_socket: PathBuf,
    deploy_socket: PathBuf,
    install_root: PathBuf,
    state_root: PathBuf,
) -> Result<(), String> {
    let cfg = load_device_config(&config_path).ok();
    let mountpoint = cfg
        .as_ref()
        .map(|c| c.storage.mountpoint.clone())
        .unwrap_or_else(|| PathBuf::from(RECORDING_MOUNTPOINT));
    let paths = DataVolumePaths::new(mountpoint);
    let vol_mgr = ExfatVolumeManager::new(paths.clone(), VolumePolicy::relaxed_for_tests(0));
    let volume_info = vol_mgr.inspect_volume().ok();
    let volume_writable = vol_mgr.is_mounted_and_writable();
    let session_count = BinarySessionCatalog::open_read_only(paths)
        .ok()
        .and_then(|c| c.list_sessions().ok())
        .map(|s| s.len());

    let network_status = NetworkRpcClient::new(&network_socket)
        .with_timeout(Duration::from_secs(2))
        .status()
        .ok();

    let mut release_paths = ReleaseManagerPaths::canonical();
    release_paths.install_root = install_root;
    if state_root != Path::new(SYSTEM_STATE_DIR) {
        release_paths.deploy_state_root = state_root.join("deploy");
    }
    release_paths.state_root = state_root;
    let rpc_deploy = DeployRpcClient::new(&deploy_socket)
        .with_timeout(Duration::from_secs(2))
        .status()
        .ok();
    let deploy_status: Option<Value> = match rpc_deploy {
        Some(ctrl) => {
            let mut val = serde_json::to_value(&ctrl.deployment).unwrap_or(Value::Null);
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "task".to_owned(),
                    serde_json::to_value(ctrl.task).unwrap_or(Value::Null),
                );
            }
            Some(val)
        }
        None => ReleaseManager::new(
            release_paths,
            Arc::new(NoopSystemctlRunner),
            Arc::new(NoopHealthChecker),
        )
        .status()
        .ok()
        .and_then(|st| serde_json::to_value(st).ok()),
    };

    let board_model = read_board_model().ok();
    let soc_temp_c = read_soc_temperature_c();

    let report = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "commit": option_env!("MIRO_EGO_GIT_COMMIT").unwrap_or("unknown"),
        "config_path": config_path,
        "config_loaded": cfg.is_some(),
        "device": cfg.as_ref().map(|c| &c.device),
        "board_model": board_model,
        "soc_temperature_celsius": soc_temp_c,
        "volume": {
            "writable": volume_writable,
            "info": volume_info,
            "indexed_sessions": session_count,
        },
        "network": network_status,
        "deploy": deploy_status,
    });
    print_json(&report)
}

fn run_probe() -> Result<(), String> {
    let board_model = read_board_model().ok();
    let rdk_x5 = board_model.as_deref().is_some_and(is_rdk_x5_model);
    let thermal_zones = read_thermal_zones_in(Path::new(DEFAULT_THERMAL_ROOT));
    let soc_temp_c = read_soc_temperature_c();

    let mut video_devices = Vec::new();
    if let Ok(entries) = fs::read_dir("/dev") {
        for entry in entries.flatten() {
            if let Ok(name) = entry.file_name().into_string() {
                if name.starts_with("video") {
                    video_devices.push(format!("/dev/{name}"));
                }
            }
        }
    }
    video_devices.sort();

    let encoder_path = env::var_os("MIRO_EGO_ENCODER_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(SYSTEM_ENCODER_BIN));
    let encoder_present = encoder_path.is_file();

    let net_sock = env::var_os("MIRO_EGO_NETWORK_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONTROL_SOCKET_PATH));
    let network_rpc_reachable = NetworkRpcClient::new(&net_sock)
        .with_timeout(Duration::from_millis(500))
        .health()
        .is_ok();

    let data_paths = DataVolumePaths::canonical();
    let data_volume = ExfatVolumeManager::new(data_paths, VolumePolicy::relaxed_for_tests(0))
        .inspect_volume()
        .ok();

    let report = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "shm_version": SHM_VERSION,
        "catalog_version": CATALOG_FORMAT_VERSION,
        "board_model": board_model,
        "is_rdk_x5": rdk_x5,
        "soc_temperature_celsius": soc_temp_c,
        "thermal_zones": thermal_zones,
        "video_devices": video_devices,
        "alsa_available": audio::available(),
        "encoder_bin": {
            "path": encoder_path,
            "present": encoder_present,
        },
        "network_control_socket": {
            "path": net_sock,
            "reachable": network_rpc_reachable,
        },
        "data_volume": data_volume,
    });
    print_json(&report)
}

/// Validate a sealed `miro-ego.device-session.v1` session directory:
/// 1. Parses `manifest.json` using pinned-descriptor safe I/O.
/// 2. Validates `manifest.json` against the embedded JSON Schema Draft 2020-12 contract.
/// 3. Cryptographically verifies every declared artifact's exact byte size & SHA-256 digest.
pub fn validate_session_dir(session_dir: &Path) -> Result<Value, String> {
    let canonical_dir = fs::canonicalize(session_dir).map_err(|err| {
        format!(
            "failed to resolve session directory {}: {err}",
            session_dir.display()
        )
    })?;
    let parent = canonical_dir.parent().ok_or_else(|| {
        format!(
            "session directory has no parent directory: {}",
            canonical_dir.display()
        )
    })?;
    let leaf = canonical_dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            format!(
                "session directory name is not valid UTF-8: {}",
                canonical_dir.display()
            )
        })?;

    let opened = open_manifest(parent, leaf, None)
        .map_err(|err| format!("failed to open sealed manifest: {err}"))?;

    let _raw_str = std::str::from_utf8(&opened.raw_bytes)
        .map_err(|err| format!("manifest.json is not valid UTF-8: {err}"))?;
    let schema_name = validate_device_session_manifest(&opened.parsed)?;

    let session_id = opened
        .parsed
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "manifest.json missing session_id".to_owned())?
        .to_owned();

    let descriptors = extract_manifest_artifacts(&opened.parsed)
        .map_err(|err| format!("failed to extract manifest artifacts: {err}"))?;

    let mut verified_artifacts = Vec::with_capacity(descriptors.len());
    let mut total_bytes: u64 = 0;
    for desc in &descriptors {
        let verified =
            open_verified_artifact(parent, leaf, &desc.artifact_id, Some(&session_id), true)
                .map_err(|err| {
                    format!(
                        "artifact verification failed for {} ({}): {err}",
                        desc.path, desc.artifact_id
                    )
                })?;
        if schema_name == "miro-ego.device-session.v2" && desc.role == "media.session" {
            validate_fmp4_box_structure(verified.file(), &desc.path)?;
        } else if schema_name == "miro-ego.device-session.v2" && desc.role == "imu.samples" {
            validate_imu_sidecar_json(verified.file(), &desc.path, &opened.parsed)?;
        }
        total_bytes = total_bytes.saturating_add(verified.descriptor.bytes);
        verified_artifacts.push(json!({
            "role": verified.descriptor.role,
            "path": verified.descriptor.path,
            "bytes": verified.descriptor.bytes,
            "sha256": verified.descriptor.sha256,
        }));
    }

    Ok(json!({
        "valid": true,
        "schema": schema_name,
        "session_id": session_id,
        "manifest_sha256": opened.sha256,
        "artifact_count": verified_artifacts.len(),
        "total_bytes": total_bytes,
        "artifacts": verified_artifacts,
    }))
}

/// Strict typed/structural validator enforcing the full `miro-ego.device-session.v1` and
/// `miro-ego.device-session.v2` JSON Schema contracts without pulling runtime `jsonschema`
/// crates into the `miro-ego` release binary (`R2-REL-14`).
pub(crate) fn validate_device_session_manifest(manifest: &Value) -> Result<&'static str, String> {
    let obj = manifest
        .as_object()
        .ok_or_else(|| "manifest.json must be a JSON object".to_owned())?;
    let schema_str = obj
        .get("schema")
        .and_then(Value::as_str)
        .ok_or_else(|| "manifest.json missing schema discriminator".to_owned())?;
    let is_v2 = match schema_str {
        "miro-ego.device-session.v1" => false,
        "miro-ego.device-session.v2" => true,
        other => return Err(format!("unsupported manifest schema: {other}")),
    };
    let schema_name = if is_v2 {
        "miro-ego.device-session.v2"
    } else {
        "miro-ego.device-session.v1"
    };

    const V1_KEYS: &[&str] = &[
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
    ];
    const V2_KEYS: &[&str] = &[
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
    ];
    check_allowed_keys(obj, if is_v2 { V2_KEYS } else { V1_KEYS }, "manifest")?;

    req_uuid_v7(obj, "manifest_id", "manifest")?;
    if obj.get("sealed").and_then(Value::as_bool) != Some(true) {
        return Err("manifest.sealed must be true".to_owned());
    }
    req_rfc3339(obj, "sealed_at", "manifest")?;
    req_uuid_v7(obj, "session_id", "manifest")?;
    req_uuid_v4(obj, "volume_id", "manifest")?;
    req_enum_str(
        obj,
        "capture_mode",
        &["production", "calibration"],
        "manifest",
    )?;
    req_bounded_str(obj, "display_name", 1, 160, "manifest")?;

    validate_manifest_device(req_obj(obj, "device", "manifest")?)?;
    validate_manifest_time(req_obj(obj, "time", "manifest")?, is_v2)?;
    validate_manifest_take(req_obj(obj, "take", "manifest")?)?;
    validate_manifest_camera(req_obj(obj, "camera", "manifest")?)?;

    if is_v2 {
        validate_manifest_media_v2(req_obj(obj, "media", "manifest")?)?;
        let video_layout = validate_manifest_video_v2(req_obj(obj, "video", "manifest")?)?;
        let video_tracks = if video_layout == "side-by-side" {
            1_u64
        } else {
            2_u64
        };
        let imu_track_id = validate_manifest_imu_v2(req_obj(obj, "imu", "manifest")?)?;
        let frames_track_id = validate_manifest_frames_v2(req_obj(obj, "frames", "manifest")?)?;
        let audio_recorded =
            validate_manifest_audio_v2(req_obj(obj, "audio", "manifest")?, video_tracks + 1)?;
        if imu_track_id != frames_track_id {
            return Err(format!(
                "manifest.imu.track_id ({imu_track_id}) must equal manifest.frames.track_id ({frames_track_id})"
            ));
        }
        let expected_sync_track_id = video_tracks + u64::from(audio_recorded) + 1;
        if imu_track_id != expected_sync_track_id {
            return Err(format!(
                "manifest.imu.track_id and manifest.frames.track_id must be {expected_sync_track_id} for layout={video_layout} when manifest.audio.state is {}",
                if audio_recorded {
                    "recorded"
                } else {
                    "not_recorded"
                }
            ));
        }
    } else {
        validate_manifest_video_v1(req_obj(obj, "video", "manifest")?)?;
        validate_manifest_imu_v1(req_obj(obj, "imu", "manifest")?)?;
        validate_manifest_frames_v1(req_obj(obj, "frames", "manifest")?)?;
        validate_manifest_audio_v1(req_obj(obj, "audio", "manifest")?)?;
    }

    let logs = req_arr(obj, "logs", "manifest")?;
    for (idx, item) in logs.iter().enumerate() {
        let log_ctx = format!("manifest.logs[{idx}]");
        let log_obj = item
            .as_object()
            .ok_or_else(|| format!("{log_ctx} must be an object"))?;
        validate_manifest_artifact(log_obj, !is_v2, &log_ctx)?;
        let role = req_str(log_obj, "role", &log_ctx)?;
        if !is_valid_log_role(role) {
            return Err(format!(
                "{log_ctx}.role must match ^log(?:[._-][a-z0-9]+)+$"
            ));
        }
    }

    validate_manifest_integrity(req_obj(obj, "integrity", "manifest")?)?;

    if let Some(ca_val) = obj.get("capture_audit") {
        let ca_obj = ca_val
            .as_object()
            .ok_or_else(|| "manifest.capture_audit must be an object".to_owned())?;
        if ca_obj.get("schema").and_then(Value::as_str) != Some("miro-ego.capture-audit.v1") {
            return Err(
                "manifest.capture_audit.schema must be miro-ego.capture-audit.v1".to_owned(),
            );
        }
    }

    Ok(schema_name)
}

type JsonObj = serde_json::Map<String, Value>;

fn check_allowed_keys(obj: &JsonObj, allowed: &[&str], ctx: &str) -> Result<(), String> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{ctx} contains disallowed property '{key}'"));
        }
    }
    Ok(())
}

fn req_obj<'a>(obj: &'a JsonObj, key: &str, ctx: &str) -> Result<&'a JsonObj, String> {
    obj.get(key)
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{ctx}.{key} must be an object"))
}

fn req_arr<'a>(obj: &'a JsonObj, key: &str, ctx: &str) -> Result<&'a Vec<Value>, String> {
    obj.get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{ctx}.{key} must be an array"))
}

fn req_str<'a>(obj: &'a JsonObj, key: &str, ctx: &str) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{ctx}.{key} must be a string"))
}

fn req_const_str(obj: &JsonObj, key: &str, expected: &str, ctx: &str) -> Result<(), String> {
    let actual = req_str(obj, key, ctx)?;
    if actual != expected {
        return Err(format!("{ctx}.{key} must equal '{expected}'"));
    }
    Ok(())
}

fn req_enum_str<'a>(
    obj: &'a JsonObj,
    key: &str,
    allowed: &[&str],
    ctx: &str,
) -> Result<&'a str, String> {
    let actual = req_str(obj, key, ctx)?;
    if !allowed.contains(&actual) {
        return Err(format!("{ctx}.{key} has invalid value '{actual}'"));
    }
    Ok(actual)
}

fn req_bounded_str<'a>(
    obj: &'a JsonObj,
    key: &str,
    min_chars: usize,
    max_chars: usize,
    ctx: &str,
) -> Result<&'a str, String> {
    let s = req_str(obj, key, ctx)?;
    let n = s.chars().count();
    if !(min_chars..=max_chars).contains(&n) {
        return Err(format!(
            "{ctx}.{key} length must be within {min_chars}..={max_chars}"
        ));
    }
    Ok(s)
}

fn req_u64(obj: &JsonObj, key: &str, min: u64, max: Option<u64>, ctx: &str) -> Result<u64, String> {
    let val = obj
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{ctx}.{key} must be a non-negative integer"))?;
    if val < min || max.is_some_and(|m| val > m) {
        return Err(format!("{ctx}.{key} integer out of allowed bounds"));
    }
    Ok(val)
}

fn req_num_ge(obj: &JsonObj, key: &str, min: f64, ctx: &str) -> Result<f64, String> {
    let val = obj
        .get(key)
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
        .ok_or_else(|| format!("{ctx}.{key} must be a finite number"))?;
    if val < min {
        return Err(format!("{ctx}.{key} must be >= {min}"));
    }
    Ok(val)
}

fn req_num_gt(obj: &JsonObj, key: &str, min: f64, ctx: &str) -> Result<f64, String> {
    let val = obj
        .get(key)
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
        .ok_or_else(|| format!("{ctx}.{key} must be a finite number"))?;
    if val <= min {
        return Err(format!("{ctx}.{key} must be > {min}"));
    }
    Ok(val)
}

fn is_lower_hex_exact(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_lower_hex_range(s: &str, min_len: usize, max_len: usize) -> bool {
    (min_len..=max_len).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn req_sha256(obj: &JsonObj, key: &str, ctx: &str) -> Result<(), String> {
    let s = req_str(obj, key, ctx)?;
    if !is_lower_hex_exact(s, 64) {
        return Err(format!("{ctx}.{key} must be 64 lowercase hex characters"));
    }
    Ok(())
}

fn req_uuid_v4(obj: &JsonObj, key: &str, ctx: &str) -> Result<(), String> {
    let s = req_str(obj, key, ctx)?;
    if !is_valid_uuid_v4(s) || s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(format!("{ctx}.{key} must be a lowercase UUIDv4"));
    }
    Ok(())
}

fn req_uuid_v7(obj: &JsonObj, key: &str, ctx: &str) -> Result<(), String> {
    let s = req_str(obj, key, ctx)?;
    if !is_valid_uuid_v7(s) || s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(format!("{ctx}.{key} must be a lowercase UUIDv7"));
    }
    Ok(())
}

fn is_valid_rfc3339_datetime(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 {
        return false;
    }
    let parse2 = |off: usize| -> Option<u32> {
        let d0 = b.get(off)?.checked_sub(b'0')?;
        let d1 = b.get(off + 1)?.checked_sub(b'0')?;
        if d0 > 9 || d1 > 9 {
            return None;
        }
        Some(u32::from(d0) * 10 + u32::from(d1))
    };
    let (Some(y_hi), Some(y_lo), Some(month), Some(day), Some(hour), Some(min), Some(sec)) = (
        parse2(0),
        parse2(2),
        parse2(5),
        parse2(8),
        parse2(11),
        parse2(14),
        parse2(17),
    ) else {
        return false;
    };
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return false;
    }
    let year = y_hi * 100 + y_lo;
    if !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 60 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    if day < 1 || day > max_day {
        return false;
    }
    let mut pos = 19;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == frac_start {
            return false;
        }
    }
    match b.get(pos) {
        Some(b'Z' | b'z') => pos + 1 == b.len(),
        Some(b'+' | b'-') => {
            if pos + 6 != b.len() || b[pos + 3] != b':' {
                return false;
            }
            let (Some(oh), Some(om)) = (parse2(pos + 1), parse2(pos + 4)) else {
                return false;
            };
            oh <= 23 && om <= 59
        }
        _ => false,
    }
}

fn req_rfc3339(obj: &JsonObj, key: &str, ctx: &str) -> Result<(), String> {
    let s = req_str(obj, key, ctx)?;
    if !is_valid_rfc3339_datetime(s) {
        return Err(format!("{ctx}.{key} must be a valid RFC 3339 date-time"));
    }
    Ok(())
}

fn is_valid_iana_timezone(s: &str) -> bool {
    let mut segs = s.split('/');
    let Some(first) = segs.next() else {
        return false;
    };
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_') {
        return false;
    }
    let mut rest_count = 0usize;
    for seg in segs {
        if seg.is_empty()
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'.' | b'-'))
        {
            return false;
        }
        rest_count += 1;
    }
    rest_count >= 1
}

fn is_valid_relative_path(s: &str) -> bool {
    let char_len = s.chars().count();
    if !(1..=1024).contains(&char_len) {
        return false;
    }
    if s.starts_with('/') || s.ends_with('/') || s.contains('\\') {
        return false;
    }
    if s.chars().any(|c| {
        let code = c as u32;
        code <= 0x1f || (0x7f..=0x9f).contains(&code)
    }) {
        return false;
    }
    let mut first = true;
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        if first && matches!(seg, "manifest.json" | "recording.json") {
            return false;
        }
        first = false;
        if seg.ends_with(".tmp")
            || seg.contains(".tmp.")
            || seg.contains(".tmp_")
            || seg.contains(".tmp-")
        {
            return false;
        }
    }
    true
}

fn is_valid_role(s: &str) -> bool {
    if s.is_empty() || s.chars().count() > 96 {
        return false;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() && (bytes[i].is_ascii_lowercase() || bytes[i].is_ascii_digit()) {
        i += 1;
    }
    let mut groups = 0usize;
    while i < bytes.len() {
        if !matches!(bytes[i], b'.' | b'_' | b'-') {
            return false;
        }
        i += 1;
        let seg_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_lowercase() || bytes[i].is_ascii_digit()) {
            i += 1;
        }
        if i == seg_start {
            return false;
        }
        groups += 1;
    }
    groups >= 1
}

fn is_valid_log_role(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("log") else {
        return false;
    };
    if rest.is_empty() || s.chars().count() > 96 {
        return false;
    }
    let bytes = rest.as_bytes();
    let mut i = 0;
    let mut groups = 0usize;
    while i < bytes.len() {
        if !matches!(bytes[i], b'.' | b'_' | b'-') {
            return false;
        }
        i += 1;
        let seg_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_lowercase() || bytes[i].is_ascii_digit()) {
            i += 1;
        }
        if i == seg_start {
            return false;
        }
        groups += 1;
    }
    groups >= 1
}

fn is_valid_media_type(s: &str) -> bool {
    let Some((t, sub)) = s.split_once('/') else {
        return false;
    };
    let valid_token = |tok: &str| {
        !tok.is_empty()
            && tok.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(
                        b,
                        b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                    )
            })
    };
    valid_token(t) && valid_token(sub)
}

fn check_unique_values(items: &[Value], ctx: &str) -> Result<(), String> {
    for i in 0..items.len() {
        for j in (i + 1)..items.len() {
            if items[i] == items[j] {
                return Err(format!("{ctx} contains duplicate items"));
            }
        }
    }
    Ok(())
}

fn validate_manifest_device(dev: &JsonObj) -> Result<(), String> {
    check_allowed_keys(
        dev,
        &[
            "device_id",
            "device_label",
            "hardware_fingerprint",
            "platform",
            "software_version",
            "commit",
        ],
        "manifest.device",
    )?;
    req_uuid_v4(dev, "device_id", "manifest.device")?;
    let label = req_str(dev, "device_label", "manifest.device")?;
    let label_suffix = label.strip_prefix("Miro-Ego-").ok_or_else(|| {
        "manifest.device.device_label must match ^Miro-Ego-[0-9A-F]{8}$".to_owned()
    })?;
    if label_suffix.len() != 8
        || !label_suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
    {
        return Err("manifest.device.device_label must match ^Miro-Ego-[0-9A-F]{8}$".to_owned());
    }
    let fp = req_str(dev, "hardware_fingerprint", "manifest.device")?;
    let fp_hex = fp
        .strip_prefix("sha256:")
        .ok_or_else(|| "manifest.device.hardware_fingerprint must start with sha256:".to_owned())?;
    if !is_lower_hex_exact(fp_hex, 64) {
        return Err(
            "manifest.device.hardware_fingerprint must match ^sha256:[0-9a-f]{64}$".to_owned(),
        );
    }
    req_bounded_str(dev, "platform", 1, 128, "manifest.device")?;
    req_bounded_str(dev, "software_version", 1, 64, "manifest.device")?;
    let commit = req_str(dev, "commit", "manifest.device")?;
    if !is_lower_hex_range(commit, 40, 64) {
        return Err("manifest.device.commit must match ^[0-9a-f]{40,64}$".to_owned());
    }
    Ok(())
}

fn validate_manifest_time(time: &JsonObj, is_v2: bool) -> Result<(), String> {
    check_allowed_keys(
        time,
        &[
            "started_at",
            "ended_at",
            "timezone",
            "duration_seconds",
            "duration_clock",
        ],
        "manifest.time",
    )?;
    req_rfc3339(time, "started_at", "manifest.time")?;
    req_rfc3339(time, "ended_at", "manifest.time")?;
    let tz = req_str(time, "timezone", "manifest.time")?;
    if !is_valid_iana_timezone(tz) {
        return Err("manifest.time.timezone must be a valid IANA timezone".to_owned());
    }
    req_num_ge(time, "duration_seconds", 0.0, "manifest.time")?;
    if time.contains_key("duration_clock") {
        let allowed: &[&str] = if is_v2 {
            &["host_monotonic", "audio_hardware_samples"]
        } else {
            &["host_monotonic"]
        };
        req_enum_str(time, "duration_clock", allowed, "manifest.time")?;
    }
    Ok(())
}

fn validate_manifest_take(take: &JsonObj) -> Result<(), String> {
    check_allowed_keys(
        take,
        &["take_id", "sequence", "continuation_of"],
        "manifest.take",
    )?;
    req_uuid_v7(take, "take_id", "manifest.take")?;
    let seq = req_u64(take, "sequence", 1, None, "manifest.take")?;
    let cont = take
        .get("continuation_of")
        .ok_or_else(|| "manifest.take missing continuation_of".to_owned())?;
    if seq == 1 {
        if !cont.is_null() {
            return Err("manifest.take.continuation_of must be null when sequence == 1".to_owned());
        }
    } else {
        let Some(s) = cont.as_str() else {
            return Err(
                "manifest.take.continuation_of must be UUIDv7 when sequence >= 2".to_owned(),
            );
        };
        if !is_valid_uuid_v7(s) || s.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(
                "manifest.take.continuation_of must be lowercase UUIDv7 when sequence >= 2"
                    .to_owned(),
            );
        }
    }
    Ok(())
}

fn validate_manifest_camera(cam: &JsonObj) -> Result<(), String> {
    check_allowed_keys(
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
        "manifest.camera",
    )?;
    req_u64(cam, "width", 1, None, "manifest.camera")?;
    req_u64(cam, "height", 1, None, "manifest.camera")?;
    req_u64(cam, "eye_width", 1, None, "manifest.camera")?;
    req_num_gt(cam, "sensor_fps", 0.0, "manifest.camera")?;
    req_u64(cam, "frame_decimation", 1, None, "manifest.camera")?;
    if cam.contains_key("nominal_fps") {
        req_num_gt(cam, "nominal_fps", 0.0, "manifest.camera")?;
    }
    req_num_ge(cam, "effective_fps", 0.0, "manifest.camera")?;
    req_const_str(cam, "coordinate_frame", "opencv_optical", "manifest.camera")?;
    Ok(())
}

fn validate_manifest_artifact(
    art: &JsonObj,
    allow_storage_encoding: bool,
    ctx: &str,
) -> Result<(), String> {
    if allow_storage_encoding {
        check_allowed_keys(
            art,
            &[
                "artifact_id",
                "role",
                "path",
                "media_type",
                "bytes",
                "sha256",
                "storage_encoding",
            ],
            ctx,
        )?;
    } else {
        check_allowed_keys(
            art,
            &[
                "artifact_id",
                "role",
                "path",
                "media_type",
                "bytes",
                "sha256",
            ],
            ctx,
        )?;
    }
    req_sha256(art, "artifact_id", ctx)?;
    let role = req_str(art, "role", ctx)?;
    if !is_valid_role(role) {
        return Err(format!("{ctx}.role has invalid format"));
    }
    let path = req_str(art, "path", ctx)?;
    if !is_valid_relative_path(path) {
        return Err(format!("{ctx}.path is not a valid relative artifact path"));
    }
    let media_type = req_str(art, "media_type", ctx)?;
    if !is_valid_media_type(media_type) {
        return Err(format!("{ctx}.media_type has invalid format"));
    }
    req_u64(art, "bytes", 0, None, ctx)?;
    req_sha256(art, "sha256", ctx)?;

    if allow_storage_encoding {
        let mut codec_opt: Option<&str> = None;
        if let Some(se_val) = art.get("storage_encoding") {
            let se_ctx = format!("{ctx}.storage_encoding");
            let se = se_val
                .as_object()
                .ok_or_else(|| format!("{se_ctx} must be an object"))?;
            check_allowed_keys(
                se,
                &[
                    "codec",
                    "level",
                    "block_bytes",
                    "uncompressed_bytes",
                    "uncompressed_sha256",
                    "pcm_bytes",
                    "pcm_sha256",
                ],
                &se_ctx,
            )?;
            let codec = req_enum_str(se, "codec", &["zstd", "flac"], &se_ctx)?;
            codec_opt = Some(codec);
            if se.contains_key("level") {
                req_u64(se, "level", 1, Some(1), &se_ctx)?;
            }
            if se.contains_key("block_bytes") {
                req_u64(se, "block_bytes", 1_048_576, Some(1_048_576), &se_ctx)?;
            }
            if se.contains_key("uncompressed_bytes") {
                req_u64(se, "uncompressed_bytes", 0, None, &se_ctx)?;
            }
            if se.contains_key("uncompressed_sha256") {
                req_sha256(se, "uncompressed_sha256", &se_ctx)?;
            }
            if se.contains_key("pcm_bytes") {
                req_u64(se, "pcm_bytes", 0, None, &se_ctx)?;
            }
            if se.contains_key("pcm_sha256") {
                req_sha256(se, "pcm_sha256", &se_ctx)?;
            }
            match codec {
                "zstd" => {
                    req_u64(se, "level", 1, Some(1), &se_ctx)?;
                    req_u64(se, "block_bytes", 1_048_576, Some(1_048_576), &se_ctx)?;
                    req_u64(se, "uncompressed_bytes", 0, None, &se_ctx)?;
                    req_sha256(se, "uncompressed_sha256", &se_ctx)?;
                }
                "flac" => {
                    req_u64(se, "pcm_bytes", 0, None, &se_ctx)?;
                    req_sha256(se, "pcm_sha256", &se_ctx)?;
                }
                _ => {}
            }
        }
        if media_type == "application/zstd" {
            if codec_opt != Some("zstd") || !path.ends_with(".ndjson.zst") {
                return Err(format!(
                    "{ctx} with application/zstd requires storage_encoding.codec=zstd and .ndjson.zst suffix"
                ));
            }
        } else if media_type == "audio/flac"
            && (codec_opt != Some("flac") || !path.ends_with(".flac"))
        {
            return Err(format!(
                "{ctx} with audio/flac requires storage_encoding.codec=flac and .flac suffix"
            ));
        }
    }
    Ok(())
}

fn validate_manifest_video_encoding(enc: &JsonObj, expected_codec: &str) -> Result<(), String> {
    let ctx = "manifest.video.encoding";
    check_allowed_keys(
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
        ctx,
    )?;
    req_const_str(enc, "schema", "miro-ego.recording-encoding.v1", ctx)?;
    let codec = req_enum_str(enc, "codec", &["h264", "hevc"], ctx)?;
    if codec != expected_codec {
        return Err(format!("{ctx}.codec must match manifest.video.codec"));
    }
    let rc = req_enum_str(enc, "rate_control", &["cbr", "vbr", "avbr", "fixqp"], ctx)?;
    let profile = req_enum_str(enc, "profile", &["high", "main"], ctx)?;
    if (codec == "h264" && profile != "high") || (codec == "hevc" && profile != "main") {
        return Err(format!(
            "{ctx}.profile '{profile}' does not match codec '{codec}'"
        ));
    }
    req_const_str(enc, "pixel_format", "yuv420p", ctx)?;
    req_u64(enc, "bit_depth", 8, Some(8), ctx)?;
    req_u64(enc, "b_frames", 0, Some(0), ctx)?;
    req_u64(enc, "intra_qp", 0, Some(51), ctx)?;
    req_u64(enc, "gop_frames", 1, Some(300), ctx)?;

    let check_nullable_int =
        |key: &str, min: u64, max: u64, must_be_int: bool| -> Result<(), String> {
            let val = enc.get(key).ok_or_else(|| format!("{ctx} missing {key}"))?;
            if must_be_int {
                let n = val.as_u64().ok_or_else(|| {
                    format!("{ctx}.{key} must be an integer for rate_control={rc}")
                })?;
                if !(min..=max).contains(&n) {
                    return Err(format!("{ctx}.{key} must be within {min}..={max}"));
                }
            } else if !val.is_null() {
                return Err(format!("{ctx}.{key} must be null for rate_control={rc}"));
            }
            Ok(())
        };

    let cbr_or_avbr = matches!(rc, "cbr" | "avbr");
    check_nullable_int("bitrate_kbps", 1, 100_000, cbr_or_avbr)?;
    check_nullable_int("min_qp", 0, 51, cbr_or_avbr)?;
    check_nullable_int("max_qp", 0, 51, cbr_or_avbr)?;
    check_nullable_int("vbv_ms", 1, 3_000, cbr_or_avbr)?;
    check_nullable_int("initial_qp", 0, 51, rc != "vbr")?;
    Ok(())
}

fn validate_manifest_video_v1(video: &JsonObj) -> Result<(), String> {
    let ctx = "manifest.video";
    check_allowed_keys(
        video,
        &["layout", "codec", "container", "segments", "encoding"],
        ctx,
    )?;
    req_const_str(video, "layout", "split-eyes", ctx)?;
    let codec = req_enum_str(video, "codec", &["h264", "hevc"], ctx)?;
    req_const_str(video, "container", "mp4", ctx)?;
    let segments = req_arr(video, "segments", ctx)?;
    if segments.is_empty() {
        return Err("manifest.video.segments must contain at least 1 segment".to_owned());
    }
    check_unique_values(segments, "manifest.video.segments")?;
    for (idx, item) in segments.iter().enumerate() {
        let sctx = format!("manifest.video.segments[{idx}]");
        let seg = item
            .as_object()
            .ok_or_else(|| format!("{sctx} must be an object"))?;
        check_allowed_keys(
            seg,
            &[
                "index",
                "start_frame",
                "end_frame",
                "start_time_seconds",
                "end_time_seconds",
                "artifacts",
            ],
            &sctx,
        )?;
        req_u64(seg, "index", 0, None, &sctx)?;
        req_u64(seg, "start_frame", 0, None, &sctx)?;
        req_u64(seg, "end_frame", 1, None, &sctx)?;
        req_num_ge(seg, "start_time_seconds", 0.0, &sctx)?;
        req_num_gt(seg, "end_time_seconds", 0.0, &sctx)?;
        let arts = req_obj(seg, "artifacts", &sctx)?;
        check_allowed_keys(arts, &["left", "right"], &format!("{sctx}.artifacts"))?;
        let left = req_obj(arts, "left", &format!("{sctx}.artifacts"))?;
        validate_manifest_artifact(left, true, &format!("{sctx}.artifacts.left"))?;
        req_const_str(
            left,
            "role",
            "video.left",
            &format!("{sctx}.artifacts.left"),
        )?;
        req_const_str(
            left,
            "media_type",
            "video/mp4",
            &format!("{sctx}.artifacts.left"),
        )?;
        let right = req_obj(arts, "right", &format!("{sctx}.artifacts"))?;
        validate_manifest_artifact(right, true, &format!("{sctx}.artifacts.right"))?;
        req_const_str(
            right,
            "role",
            "video.right",
            &format!("{sctx}.artifacts.right"),
        )?;
        req_const_str(
            right,
            "media_type",
            "video/mp4",
            &format!("{sctx}.artifacts.right"),
        )?;
    }
    validate_manifest_video_encoding(req_obj(video, "encoding", ctx)?, codec)
}

fn validate_manifest_media_v2(media: &JsonObj) -> Result<(), String> {
    let ctx = "manifest.media";
    check_allowed_keys(
        media,
        &[
            "container",
            "layout",
            "timescale",
            "duration_ticks",
            "fragment_count",
            "artifact",
        ],
        ctx,
    )?;
    req_const_str(media, "container", "fmp4", ctx)?;
    req_const_str(media, "layout", "synced-fmp4", ctx)?;
    req_u64(media, "timescale", 1, None, ctx)?;
    req_u64(media, "duration_ticks", 1, None, ctx)?;
    req_u64(media, "fragment_count", 1, None, ctx)?;
    let art = req_obj(media, "artifact", ctx)?;
    validate_manifest_artifact(art, false, "manifest.media.artifact")?;
    req_const_str(art, "role", "media.session", "manifest.media.artifact")?;
    req_const_str(art, "media_type", "video/mp4", "manifest.media.artifact")?;
    Ok(())
}

fn validate_manifest_video_v2(video: &JsonObj) -> Result<&'static str, String> {
    let ctx = "manifest.video";
    check_allowed_keys(
        video,
        &[
            "layout",
            "codec",
            "container",
            "frame_count",
            "tracks",
            "encoding",
        ],
        ctx,
    )?;
    let layout = req_enum_str(video, "layout", &["side-by-side", "split-eyes"], ctx)?;
    let layout_static = if layout == "side-by-side" {
        "side-by-side"
    } else {
        "split-eyes"
    };
    let codec = req_enum_str(video, "codec", &["h264", "hevc"], ctx)?;
    req_const_str(video, "container", "fmp4", ctx)?;
    req_u64(video, "frame_count", 1, None, ctx)?;
    let tracks = req_obj(video, "tracks", ctx)?;
    if layout_static == "side-by-side" {
        check_allowed_keys(tracks, &["stereo_track_id"], "manifest.video.tracks")?;
        req_u64(
            tracks,
            "stereo_track_id",
            1,
            Some(1),
            "manifest.video.tracks",
        )?;
    } else {
        check_allowed_keys(
            tracks,
            &["left_track_id", "right_track_id"],
            "manifest.video.tracks",
        )?;
        req_u64(tracks, "left_track_id", 1, Some(1), "manifest.video.tracks")?;
        req_u64(
            tracks,
            "right_track_id",
            2,
            Some(2),
            "manifest.video.tracks",
        )?;
    }
    validate_manifest_video_encoding(req_obj(video, "encoding", ctx)?, codec)?;
    Ok(layout_static)
}

fn validate_manifest_imu_v1(imu: &JsonObj) -> Result<(), String> {
    let ctx = "manifest.imu";
    check_allowed_keys(
        imu,
        &["artifact", "sample_count", "units", "coordinate_frame"],
        ctx,
    )?;
    let art = req_obj(imu, "artifact", ctx)?;
    validate_manifest_artifact(art, true, "manifest.imu.artifact")?;
    req_const_str(art, "role", "imu.samples", "manifest.imu.artifact")?;
    req_enum_str(
        art,
        "media_type",
        &["application/x-ndjson", "application/zstd"],
        "manifest.imu.artifact",
    )?;
    req_u64(imu, "sample_count", 0, None, ctx)?;
    req_const_str(imu, "units", "raw_int16", ctx)?;
    req_const_str(imu, "coordinate_frame", "raw_device_axes", ctx)?;
    Ok(())
}

fn validate_manifest_imu_v2(imu: &JsonObj) -> Result<u64, String> {
    let ctx = "manifest.imu";
    check_allowed_keys(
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
        ctx,
    )?;
    req_const_str(imu, "embedded_in", "media.session", ctx)?;
    let track_id = req_u64(imu, "track_id", 2, Some(4), ctx)?;
    req_const_str(imu, "mime_type", "application/x-miro-ego-sync+json", ctx)?;
    req_u64(imu, "sample_count", 0, None, ctx)?;
    req_const_str(imu, "units", "raw_int16", ctx)?;
    req_const_str(imu, "coordinate_frame", "raw_device_axes", ctx)?;
    if let Some(art_val) = imu.get("artifact") {
        let art = art_val
            .as_object()
            .ok_or_else(|| "manifest.imu.artifact must be an object".to_owned())?;
        validate_manifest_artifact(art, false, "manifest.imu.artifact")?;
        req_const_str(art, "role", "imu.samples", "manifest.imu.artifact")?;
        req_const_str(
            art,
            "media_type",
            "application/json",
            "manifest.imu.artifact",
        )?;
    }
    Ok(track_id)
}

fn validate_manifest_frames_v1(frames: &JsonObj) -> Result<(), String> {
    let ctx = "manifest.frames";
    check_allowed_keys(frames, &["artifact", "count"], ctx)?;
    let art = req_obj(frames, "artifact", ctx)?;
    validate_manifest_artifact(art, true, "manifest.frames.artifact")?;
    req_const_str(art, "role", "frames.index", "manifest.frames.artifact")?;
    req_enum_str(
        art,
        "media_type",
        &["application/x-ndjson", "application/zstd"],
        "manifest.frames.artifact",
    )?;
    req_u64(frames, "count", 0, None, ctx)?;
    Ok(())
}

fn validate_manifest_frames_v2(frames: &JsonObj) -> Result<u64, String> {
    let ctx = "manifest.frames";
    check_allowed_keys(
        frames,
        &["embedded_in", "track_id", "mime_type", "count"],
        ctx,
    )?;
    req_const_str(frames, "embedded_in", "media.session", ctx)?;
    let track_id = req_u64(frames, "track_id", 2, Some(4), ctx)?;
    req_const_str(frames, "mime_type", "application/x-miro-ego-sync+json", ctx)?;
    req_u64(frames, "count", 1, None, ctx)?;
    Ok(track_id)
}

fn validate_not_recorded_audio(audio: &JsonObj) -> Result<(), String> {
    let ctx = "manifest.audio";
    check_allowed_keys(
        audio,
        &["state", "requested_mode", "resolved_mode", "reason"],
        ctx,
    )?;
    req_const_str(audio, "state", "not_recorded", ctx)?;
    req_enum_str(
        audio,
        "requested_mode",
        &["device_default", "disabled", "enabled"],
        ctx,
    )?;
    req_const_str(audio, "resolved_mode", "disabled", ctx)?;
    req_enum_str(
        audio,
        "reason",
        &[
            "user_disabled",
            "device_default_disabled",
            "recording_interrupted",
            "audio_open_failed",
        ],
        ctx,
    )?;
    Ok(())
}

fn validate_optional_audio_capture_clock(audio: &JsonObj) -> Result<(), String> {
    if let Some(cc_val) = audio.get("capture_clock") {
        let cc = cc_val
            .as_object()
            .ok_or_else(|| "manifest.audio.capture_clock must be an object".to_owned())?;
        if cc.get("schema").and_then(Value::as_str) != Some("miro-ego.audio-clock.v1") {
            return Err(
                "manifest.audio.capture_clock.schema must be miro-ego.audio-clock.v1".to_owned(),
            );
        }
    }
    Ok(())
}

fn validate_manifest_audio_v1(audio: &JsonObj) -> Result<(), String> {
    let ctx = "manifest.audio";
    match req_str(audio, "state", ctx)? {
        "not_recorded" => validate_not_recorded_audio(audio),
        "recorded" => {
            check_allowed_keys(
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
                ctx,
            )?;
            req_enum_str(audio, "requested_mode", &["device_default", "enabled"], ctx)?;
            req_const_str(audio, "resolved_mode", "enabled", ctx)?;
            req_const_str(audio, "codec", "pcm_s16le", ctx)?;
            req_const_str(audio, "container", "wav", ctx)?;
            req_const_str(audio, "sample_format", "S16_LE", ctx)?;
            req_u64(audio, "sample_rate", 8_000, Some(384_000), ctx)?;
            req_u64(audio, "channels", 1, Some(8), ctx)?;
            req_u64(audio, "sample_count", 1, None, ctx)?;
            let sync = req_obj(audio, "sync", ctx)?;
            check_allowed_keys(
                sync,
                &[
                    "time_base",
                    "start_time_seconds",
                    "end_time_seconds",
                    "video_time_reference",
                ],
                "manifest.audio.sync",
            )?;
            req_const_str(sync, "time_base", "host_monotonic", "manifest.audio.sync")?;
            req_num_ge(sync, "start_time_seconds", 0.0, "manifest.audio.sync")?;
            req_num_gt(sync, "end_time_seconds", 0.0, "manifest.audio.sync")?;
            req_const_str(
                sync,
                "video_time_reference",
                "session_time_seconds",
                "manifest.audio.sync",
            )?;
            let segments = req_arr(audio, "segments", ctx)?;
            if segments.is_empty() {
                return Err("manifest.audio.segments must contain at least 1 segment".to_owned());
            }
            check_unique_values(segments, "manifest.audio.segments")?;
            for (idx, item) in segments.iter().enumerate() {
                let sctx = format!("manifest.audio.segments[{idx}]");
                let seg = item
                    .as_object()
                    .ok_or_else(|| format!("{sctx} must be an object"))?;
                check_allowed_keys(
                    seg,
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
                    &sctx,
                )?;
                req_u64(seg, "index", 0, None, &sctx)?;
                req_u64(seg, "start_sample", 0, None, &sctx)?;
                req_u64(seg, "end_sample", 1, None, &sctx)?;
                req_num_ge(seg, "start_time_seconds", 0.0, &sctx)?;
                req_num_gt(seg, "end_time_seconds", 0.0, &sctx)?;
                req_u64(seg, "pcm_payload_bytes", 1, None, &sctx)?;
                req_u64(seg, "wav_header_bytes", 44, Some(65_536), &sctx)?;
                let art = req_obj(seg, "artifact", &sctx)?;
                validate_manifest_artifact(art, true, &format!("{sctx}.artifact"))?;
                req_const_str(art, "role", "audio.wav", &format!("{sctx}.artifact"))?;
                req_enum_str(
                    art,
                    "media_type",
                    &["audio/wav", "audio/flac"],
                    &format!("{sctx}.artifact"),
                )?;
            }
            validate_optional_audio_capture_clock(audio)
        }
        other => Err(format!("manifest.audio.state has invalid value '{other}'")),
    }
}

fn validate_manifest_audio_v2(audio: &JsonObj, expected_track_id: u64) -> Result<bool, String> {
    let ctx = "manifest.audio";
    match req_str(audio, "state", ctx)? {
        "not_recorded" => {
            validate_not_recorded_audio(audio)?;
            Ok(false)
        }
        "recorded" => {
            check_allowed_keys(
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
                ctx,
            )?;
            req_enum_str(audio, "requested_mode", &["device_default", "enabled"], ctx)?;
            req_const_str(audio, "resolved_mode", "enabled", ctx)?;
            req_const_str(audio, "codec", "flac", ctx)?;
            req_const_str(audio, "container", "fmp4", ctx)?;
            req_u64(
                audio,
                "track_id",
                expected_track_id,
                Some(expected_track_id),
                ctx,
            )?;
            req_const_str(audio, "sample_format", "S16_LE", ctx)?;
            req_u64(audio, "sample_rate", 8_000, Some(384_000), ctx)?;
            req_u64(audio, "channels", 1, Some(8), ctx)?;
            req_u64(audio, "sample_count", 1, None, ctx)?;
            let sync = req_obj(audio, "sync", ctx)?;
            check_allowed_keys(
                sync,
                &["time_base", "timescale", "boundary_gap_samples"],
                "manifest.audio.sync",
            )?;
            req_const_str(
                sync,
                "time_base",
                "audio_hardware_samples",
                "manifest.audio.sync",
            )?;
            req_u64(sync, "timescale", 1, None, "manifest.audio.sync")?;
            req_u64(
                sync,
                "boundary_gap_samples",
                0,
                Some(0),
                "manifest.audio.sync",
            )?;
            validate_optional_audio_capture_clock(audio)?;
            Ok(true)
        }
        other => Err(format!("manifest.audio.state has invalid value '{other}'")),
    }
}

fn validate_manifest_integrity(integrity: &JsonObj) -> Result<(), String> {
    let ctx = "manifest.integrity";
    check_allowed_keys(
        integrity,
        &[
            "verified_at",
            "dropped_frames",
            "drop_events",
            "quality_policy",
            "media_write_throughput_bytes_per_second",
            "fatal_errors",
        ],
        ctx,
    )?;
    req_rfc3339(integrity, "verified_at", ctx)?;
    req_u64(integrity, "dropped_frames", 0, None, ctx)?;
    let drop_events = req_arr(integrity, "drop_events", ctx)?;
    for (idx, item) in drop_events.iter().enumerate() {
        let dctx = format!("{ctx}.drop_events[{idx}]");
        let ev = item
            .as_object()
            .ok_or_else(|| format!("{dctx} must be an object"))?;
        check_allowed_keys(
            ev,
            &[
                "start_frame",
                "end_frame",
                "at_time_seconds",
                "reason",
                "dropped",
            ],
            &dctx,
        )?;
        req_u64(ev, "start_frame", 0, None, &dctx)?;
        req_u64(ev, "end_frame", 1, None, &dctx)?;
        req_num_ge(ev, "at_time_seconds", 0.0, &dctx)?;
        req_const_str(ev, "reason", "write_backpressure", &dctx)?;
        req_u64(ev, "dropped", 1, None, &dctx)?;
    }
    if let Some(qp_val) = integrity.get("quality_policy") {
        let qp_ctx = format!("{ctx}.quality_policy");
        let qp = qp_val
            .as_object()
            .ok_or_else(|| format!("{qp_ctx} must be an object"))?;
        check_allowed_keys(
            qp,
            &[
                "policy_id",
                "max_contiguous_dropped_frames",
                "max_total_dropped_frames",
                "max_drop_fraction",
                "window_seconds",
                "max_dropped_frames_per_window",
            ],
            &qp_ctx,
        )?;
        req_const_str(qp, "policy_id", "rdk-x5-lossless-v1", &qp_ctx)?;
        req_u64(qp, "max_contiguous_dropped_frames", 0, Some(0), &qp_ctx)?;
        req_u64(qp, "max_total_dropped_frames", 0, Some(0), &qp_ctx)?;
        let max_drop_frac = qp
            .get("max_drop_fraction")
            .and_then(Value::as_f64)
            .ok_or_else(|| format!("{qp_ctx}.max_drop_fraction must be 0"))?;
        if max_drop_frac != 0.0 {
            return Err(format!("{qp_ctx}.max_drop_fraction must equal 0"));
        }
        req_num_gt(qp, "window_seconds", 0.0, &qp_ctx)?;
        req_u64(qp, "max_dropped_frames_per_window", 0, Some(0), &qp_ctx)?;
    }
    if integrity.contains_key("media_write_throughput_bytes_per_second") {
        req_u64(
            integrity,
            "media_write_throughput_bytes_per_second",
            0,
            None,
            ctx,
        )?;
    }
    let fatal = req_arr(integrity, "fatal_errors", ctx)?;
    if !fatal.is_empty() {
        return Err("manifest.integrity.fatal_errors must be empty []".to_owned());
    }
    Ok(())
}

fn validate_fmp4_box_structure(mut file: &fs::File, display_path: &str) -> Result<(), String> {
    use std::io::{Read, Seek, SeekFrom};

    let file_len = file
        .metadata()
        .map_err(|err| format!("failed to stat {display_path}: {err}"))?
        .len();
    let mut pos = 0_u64;
    let mut saw_ftyp = false;
    let mut saw_moov = false;
    let mut saw_moof = false;
    let mut saw_mdat = false;

    while pos.saturating_add(8) <= file_len {
        file.seek(SeekFrom::Start(pos))
            .map_err(|err| format!("seek {display_path} box: {err}"))?;
        let mut hdr = [0_u8; 8];
        file.read_exact(&mut hdr)
            .map_err(|err| format!("read {display_path} box header: {err}"))?;
        let sz32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let tag = [hdr[4], hdr[5], hdr[6], hdr[7]];
        let (hdr_len, total_size) = if sz32 == 1 {
            let mut ext = [0_u8; 8];
            file.read_exact(&mut ext)
                .map_err(|err| format!("read {display_path} ext box size: {err}"))?;
            (16_u64, u64::from_be_bytes(ext))
        } else if sz32 == 0 {
            (8_u64, file_len - pos)
        } else {
            (8_u64, u64::from(sz32))
        };
        if total_size < hdr_len || pos.saturating_add(total_size) > file_len {
            return Err(format!("truncated ISO-BMFF box in {display_path}"));
        }
        if pos == 0 && &tag != b"ftyp" {
            return Err(format!("{display_path} does not start with ftyp box"));
        }
        match &tag {
            b"ftyp" => saw_ftyp = true,
            b"moov" => saw_moov = true,
            b"moof" => saw_moof = true,
            b"mdat" => saw_mdat = true,
            _ => {}
        }
        pos += total_size;
    }

    if pos != file_len || !saw_ftyp || !saw_moov || !saw_moof || !saw_mdat {
        return Err(format!(
            "{display_path} missing required fMP4 boxes (ftyp={saw_ftyp}, moov={saw_moov}, moof={saw_moof}, mdat={saw_mdat})"
        ));
    }
    Ok(())
}

fn validate_imu_sidecar_json(
    mut file: &fs::File,
    display_path: &str,
    manifest: &Value,
) -> Result<(), String> {
    use std::io::{BufReader, Seek, SeekFrom};

    file.seek(SeekFrom::Start(0))
        .map_err(|err| format!("seek {display_path}: {err}"))?;
    let doc: Value = serde_json::from_reader(BufReader::new(file))
        .map_err(|err| format!("failed to parse {display_path} as JSON: {err}"))?;
    let obj = doc
        .as_object()
        .ok_or_else(|| format!("{display_path} must be a JSON object"))?;

    req_const_str(
        obj,
        "schema",
        miro_ego_core::config::IMU_SIDECAR_SCHEMA,
        display_path,
    )?;
    req_const_str(obj, "units", "raw_int16", display_path)?;
    req_const_str(obj, "coordinate_frame", "raw_device_axes", display_path)?;

    let expected_timescale = manifest
        .pointer("/media/timescale")
        .and_then(Value::as_u64)
        .ok_or_else(|| "manifest.media.timescale missing".to_owned())?;
    let expected_duration = manifest
        .pointer("/media/duration_ticks")
        .and_then(Value::as_u64)
        .ok_or_else(|| "manifest.media.duration_ticks missing".to_owned())?;
    let expected_media_path = manifest
        .pointer("/media/artifact/path")
        .and_then(Value::as_str)
        .ok_or_else(|| "manifest.media.artifact.path missing".to_owned())?;
    let expected_media_sha = manifest
        .pointer("/media/artifact/sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| "manifest.media.artifact.sha256 missing".to_owned())?;
    let expected_frames = manifest
        .pointer("/video/frame_count")
        .and_then(Value::as_u64)
        .ok_or_else(|| "manifest.video.frame_count missing".to_owned())?;
    let expected_imu_samples = manifest
        .pointer("/imu/sample_count")
        .and_then(Value::as_u64)
        .ok_or_else(|| "manifest.imu.sample_count missing".to_owned())?;

    let timescale = req_u64(obj, "timescale", 1, None, display_path)?;
    if timescale != expected_timescale {
        return Err(format!(
            "{display_path}.timescale ({timescale}) does not match manifest.media.timescale ({expected_timescale})"
        ));
    }
    let frame_count = req_u64(obj, "frame_count", 1, None, display_path)?;
    if frame_count != expected_frames {
        return Err(format!(
            "{display_path}.frame_count ({frame_count}) does not match manifest.video.frame_count ({expected_frames})"
        ));
    }
    let duration_ticks = req_u64(obj, "duration_ticks", 1, None, display_path)?;
    if duration_ticks != expected_duration {
        return Err(format!(
            "{display_path}.duration_ticks ({duration_ticks}) does not match manifest.media.duration_ticks ({expected_duration})"
        ));
    }
    let imu_sample_count = req_u64(obj, "imu_sample_count", 0, None, display_path)?;
    if imu_sample_count != expected_imu_samples {
        return Err(format!(
            "{display_path}.imu_sample_count ({imu_sample_count}) does not match manifest.imu.sample_count ({expected_imu_samples})"
        ));
    }
    let media_file = req_str(obj, "media_file", display_path)?;
    if media_file != expected_media_path {
        return Err(format!(
            "{display_path}.media_file ({media_file}) does not match manifest.media.artifact.path ({expected_media_path})"
        ));
    }
    let media_sha256 = req_str(obj, "media_sha256", display_path)?;
    if media_sha256 != expected_media_sha {
        return Err(format!(
            "{display_path}.media_sha256 ({media_sha256}) does not match manifest.media.artifact.sha256 ({expected_media_sha})"
        ));
    }

    let frames = req_arr(obj, "frames", display_path)?;
    if frames.len() as u64 != frame_count {
        return Err(format!(
            "{display_path}.frames length ({}) does not match frame_count ({frame_count})",
            frames.len()
        ));
    }
    let mut prev_pts: Option<u64> = None;
    let mut counted_imu: u64 = 0;
    for (idx, frame_val) in frames.iter().enumerate() {
        let f_obj = frame_val
            .as_object()
            .ok_or_else(|| format!("{display_path}.frames[{idx}] must be an object"))?;
        let pts = f_obj
            .get("pts_ticks")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("{display_path}.frames[{idx}].pts_ticks must be an integer"))?;
        if idx == 0 && pts != 0 {
            return Err(format!(
                "{display_path}.frames[0].pts_ticks ({pts}) must start at 0"
            ));
        }
        if let Some(prev) = prev_pts
            && pts < prev
        {
            return Err(format!(
                "{display_path}.frames[{idx}].pts_ticks ({pts}) regressed below {prev}"
            ));
        }
        prev_pts = Some(pts);
        if let Some(imu_arr) = f_obj.get("imu").and_then(Value::as_array) {
            counted_imu = counted_imu.saturating_add(imu_arr.len() as u64);
        }
    }
    if counted_imu != imu_sample_count {
        return Err(format!(
            "{display_path} counted IMU samples ({counted_imu}) != imu_sample_count ({imu_sample_count})"
        ));
    }
    Ok(())
}

fn run_validate(session_dir: &Path) -> Result<(), String> {
    let report = validate_session_dir(session_dir)?;
    print_json(&report)
}

fn ensure_volume_metadata(paths: &DataVolumePaths) -> Result<bool, String> {
    let meta_path = paths.volume_metadata_file();
    match fs::symlink_metadata(&meta_path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(format!(
                    "existing volume metadata path is not a regular file: {}",
                    meta_path.display()
                ));
            }
            Ok(false)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let payload = json!({
                "schema": VOLUME_METADATA_SCHEMA,
                "volume_id": new_uuid_v4(),
                "label": RECORDING_VOLUME_LABEL,
            });
            let mut bytes = serde_json::to_vec(&payload)
                .map_err(|err| format!("failed to serialize volume metadata: {err}"))?;
            bytes.push(b'\n');
            write_bytes_atomic(&meta_path, &bytes, 0o640, true).map_err(|err| {
                format!(
                    "failed to write volume metadata {}: {err}",
                    meta_path.display()
                )
            })?;
            Ok(true)
        }
        Err(err) => Err(format!(
            "failed to inspect volume metadata {}: {err}",
            meta_path.display()
        )),
    }
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|err| format!("failed to format JSON output: {err}"))?;
    println!("{text}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_all_canonical_subcommands_and_flags() {
        assert_eq!(parse_args(&args(&["--version"])).unwrap(), Command::Version);
        assert_eq!(parse_args(&args(&["--help"])).unwrap(), Command::Help);
        assert_eq!(parse_args(&args(&["probe"])).unwrap(), Command::Probe);

        let serve = parse_args(&args(&[
            "serve",
            "--config",
            "/etc/miro-ego/device.json",
            "--mock",
            "--listen",
            "127.0.0.1:9090",
            "--run-dir",
            "/tmp/miro-ego-run",
        ]))
        .unwrap();
        assert_eq!(
            serve,
            Command::Serve(ServeArgs {
                config: Some(PathBuf::from("/etc/miro-ego/device.json")),
                mock: true,
                listen: Some("127.0.0.1:9090".parse().unwrap()),
                network_socket: None,
                encoder_bin: None,
                data_dir: None,
                state_dir: None,
                run_dir: Some(PathBuf::from("/tmp/miro-ego-run")),
                relaxed_volume: false,
            })
        );

        assert_eq!(
            parse_args(&args(&[
                "network-control",
                "watchdog-mode",
                "--socket",
                "/tmp/net.sock",
            ]))
            .unwrap(),
            Command::NetworkControl(NetworkControlSubcommand::WatchdogMode {
                socket: PathBuf::from("/tmp/net.sock"),
            })
        );

        assert_eq!(
            parse_args(&args(&[
                "button",
                "--config",
                "/etc/miro-ego/button.json",
                "--device-config",
                "/etc/miro-ego/device.json",
            ]))
            .unwrap(),
            Command::Button(ButtonArgs {
                config: PathBuf::from("/etc/miro-ego/button.json"),
                device_config: Some(PathBuf::from("/etc/miro-ego/device.json")),
                gpio_value: None,
                gpio_num: None,
                api_addr: None,
            })
        );

        let deploy = parse_args(&args(&[
            "deploy",
            "install",
            "/tmp/bundle",
            "--no-activate",
            "--no-systemctl",
            "--install-root",
            "/tmp/opt",
        ]))
        .unwrap();
        assert!(matches!(
            deploy,
            Command::Deploy(DeployArgs {
                action: DeployAction::Install {
                    bundle_dir,
                    activate: false,
                },
                no_systemctl: true,
                ..
            }) if bundle_dir == Path::new("/tmp/bundle")
        ));

        assert_eq!(
            parse_args(&args(&["volume", "init", "/mnt/test"])).unwrap(),
            Command::VolumeInit {
                mountpoint: PathBuf::from("/mnt/test"),
                relaxed_volume: false,
            }
        );
        assert_eq!(
            parse_args(&args(&["volume", "init", "--relaxed-volume", "/mnt/test"])).unwrap(),
            Command::VolumeInit {
                mountpoint: PathBuf::from("/mnt/test"),
                relaxed_volume: true,
            }
        );
        assert_eq!(
            parse_args(&args(&["volume", "hide", "/data/.miro-ego"])).unwrap(),
            Command::VolumeHide {
                path: PathBuf::from("/data/.miro-ego"),
            }
        );
        assert_eq!(
            parse_args(&args(&["volume", "inspect", "/data"])).unwrap(),
            Command::VolumeInspect {
                mountpoint: PathBuf::from("/data"),
            }
        );
        assert_eq!(
            parse_args(&args(&["validate", "/data/recordings/2026-11-26/10-00-00"])).unwrap(),
            Command::Validate {
                session_dir: PathBuf::from("/data/recordings/2026-11-26/10-00-00"),
            }
        );

        // Every subcommand handles `-h`/`--help` cleanly (never treated as paths).
        for help_args in [
            &["serve", "--help"][..],
            &["serve", "-h"],
            &["network-control", "--help"],
            &["network-control", "serve", "--help"],
            &["network-control", "watchdog-mode", "-h"],
            &["button", "--help"],
            &["deploy", "--help"],
            &["deploy", "install", "--help"],
            &["deploy", "ota", "--help"],
            &["deploy", "serve-rpc", "-h"],
            &["volume", "--help"],
            &["volume", "init", "--help"],
            &["volume", "hide", "-h"],
            &["volume", "inspect", "--help"],
            &["status", "--help"],
            &["probe", "--help"],
            &["validate", "--help"],
        ] {
            assert_eq!(
                parse_args(&args(help_args)).unwrap(),
                Command::Help,
                "expected Help for {help_args:?}"
            );
        }

        // Unknown flags and extra positional arguments fail closed.
        assert!(parse_args(&args(&["volume", "init", "--unknown-flag"])).is_err());
        assert!(parse_args(&args(&["volume", "init", "/a", "/b"])).is_err());
        assert!(parse_args(&args(&["volume", "hide", "--bad"])).is_err());
        assert!(parse_args(&args(&["volume", "inspect", "--bad"])).is_err());
        assert!(parse_args(&args(&["validate", "--bad"])).is_err());
        assert!(parse_args(&args(&["validate", "/a", "/b"])).is_err());
        assert!(parse_args(&args(&["volume", "hide"])).is_err());
        assert!(parse_args(&args(&["deploy"])).is_err());
        assert!(parse_args(&args(&["unknown"])).is_err());

        // Incremental online OTA CLI (`miro-ego deploy ota`).
        assert!(matches!(
            parse_args(&args(&["deploy", "ota"])).unwrap(),
            Command::Deploy(DeployArgs {
                no_systemctl: false,
                action: DeployAction::Ota {
                    manifest_url: None,
                    activate: true,
                    updates_root: None,
                },
                ..
            })
        ));
        assert!(matches!(
            parse_args(&args(&[
                "deploy",
                "ota",
                "--manifest-url",
                "https://firmware.example.invalid/rdk-x5/latest.json",
                "--updates-root",
                "/tmp/updates",
                "--no-activate",
                "--no-systemctl",
            ]))
            .unwrap(),
            Command::Deploy(DeployArgs {
                no_systemctl: true,
                action: DeployAction::Ota {
                    manifest_url: Some(ref url),
                    activate: false,
                    updates_root: Some(ref uroot),
                },
                ..
            }) if url == "https://firmware.example.invalid/rdk-x5/latest.json"
                && uroot == Path::new("/tmp/updates")
        ));
        assert!(parse_args(&args(&["deploy", "ota", "unexpected-arg"])).is_err());
    }

    #[test]
    fn volume_init_and_hide_commands_succeed_on_temp_dir() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("miro-ego-cli-vol-{}-{unique}", std::process::id()));
        fs::create_dir(&dir).unwrap();

        // Strict default refuses non-exFAT unmounted temp directories.
        assert!(
            run(Command::VolumeInit {
                mountpoint: dir.clone(),
                relaxed_volume: false,
            })
            .is_err(),
            "strict volume init must refuse non-exFAT unmounted directory"
        );

        run(Command::VolumeInit {
            mountpoint: dir.clone(),
            relaxed_volume: true,
        })
        .unwrap();
        assert!(dir.join("recordings").is_dir());
        assert!(dir.join("logs").is_dir());
        assert!(dir.join("updates").is_dir());
        assert!(dir.join(".miro-ego/index").is_dir());

        let meta_path = dir.join(".miro-ego/volume.json");
        let first_raw = fs::read(&meta_path).unwrap();
        let meta: Value = serde_json::from_slice(&first_raw).unwrap();
        assert_eq!(meta["schema"], VOLUME_METADATA_SCHEMA);
        assert_eq!(meta["label"], RECORDING_VOLUME_LABEL);
        assert!(miro_ego_core::ids::is_valid_uuid_v4(
            meta["volume_id"].as_str().unwrap()
        ));

        run(Command::VolumeInit {
            mountpoint: dir.clone(),
            relaxed_volume: true,
        })
        .unwrap();
        assert_eq!(fs::read(&meta_path).unwrap(), first_raw);

        run(Command::VolumeHide {
            path: dir.join(".miro-ego"),
        })
        .unwrap();

        run(Command::VolumeInspect {
            mountpoint: dir.clone(),
        })
        .unwrap();

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn adopts_listening_unix_socket_and_rejects_non_listening_fds() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-sock-adopt-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();

        let sock_path = dir.join("test.sock");
        let orig = UnixListener::bind(&sock_path).unwrap();
        assert!(is_listening_unix_socket(orig.as_raw_fd()));

        let adopted = adopt_listening_unix_socket_fd(orig.as_raw_fd(), true).unwrap();
        // Dropping the original fd must leave the duplicated listener fully functional.
        drop(orig);
        let client = UnixStream::connect(&sock_path).unwrap();
        let (_accepted, _) = adopted.accept().unwrap();
        drop(client);
        drop(adopted);

        // Non-listening datagram socket and regular file must be rejected.
        let dgram = UnixDatagram::unbound().unwrap();
        assert!(!is_listening_unix_socket(dgram.as_raw_fd()));
        assert!(adopt_listening_unix_socket_fd(dgram.as_raw_fd(), true).is_none());

        let file_path = dir.join("regular.txt");
        let reg = fs::File::create(&file_path).unwrap();
        assert!(!is_listening_unix_socket(reg.as_raw_fd()));
        assert!(adopt_listening_unix_socket_fd(reg.as_raw_fd(), true).is_none());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn notify_systemd_supports_filesystem_and_abstract_sockets() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-notify-test-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();

        // 1. Filesystem path socket
        let path_sock = dir.join("notify.sock");
        let rx_path = UnixDatagram::bind(&path_sock).unwrap();
        rx_path
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert!(notify_systemd_to(path_sock.as_os_str(), "READY=1"));
        let mut buf = [0u8; 32];
        let n = rx_path.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");

        // 2. Linux abstract namespace socket (@...)
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            let abs_name = format!("miro-ego-notify-{}-{unique}", std::process::id());
            let abs_addr =
                std::os::unix::net::SocketAddr::from_abstract_name(abs_name.as_bytes()).unwrap();
            let rx_abs = UnixDatagram::bind_addr(&abs_addr).unwrap();
            rx_abs
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let env_val = format!("@{abs_name}");
            assert!(notify_systemd_to(OsStr::new(&env_val), "READY=1"));
            let n2 = rx_abs.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n2], b"READY=1");
        }

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn validate_fmp4_box_structure_reads_pinned_fd_without_reopening_path() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-fmp4-fd-test-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let fmp4_path = dir.join("session.mp4");
        let mut valid_fmp4 = Vec::new();
        for tag in [b"ftyp", b"moov", b"moof", b"mdat"] {
            valid_fmp4.extend_from_slice(&8_u32.to_be_bytes());
            valid_fmp4.extend_from_slice(tag);
        }
        fs::write(&fmp4_path, &valid_fmp4).unwrap();

        // Pin the verified file descriptor, then unlink & replace the directory entry with garbage
        // to prove `validate_fmp4_box_structure` reads strictly from the pinned fd (API-06).
        let pinned_file = fs::File::open(&fmp4_path).unwrap();
        fs::remove_file(&fmp4_path).unwrap();
        fs::write(&fmp4_path, b"not-an-fmp4-after-swap").unwrap();

        validate_fmp4_box_structure(&pinned_file, "session.mp4")
            .expect("pinned fd must validate original fMP4 bytes even after path replacement");

        // Conversely, an open fd pointing at garbage must be rejected.
        let swapped_file = fs::File::open(&fmp4_path).unwrap();
        assert!(validate_fmp4_box_structure(&swapped_file, "session.mp4").is_err());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn validate_device_session_manifest_strictly_validates_v1_and_v2_without_jsonschema() {
        let sha = "a".repeat(64);
        let uuid4 = "11111111-2222-4333-8444-555555555555";
        let uuid7 = "0193d000-0000-7000-8000-000000000001";
        let make_artifact = |path: &str, role: &str, media_type: &str| {
            serde_json::json!({
                "artifact_id": sha,
                "role": role,
                "path": path,
                "media_type": media_type,
                "bytes": 128,
                "sha256": sha
            })
        };

        // 1. Valid `device-session.v2` manifest (synced fMP4 + embedded FLAC audio + CBR encoding).
        let valid_v2 = serde_json::json!({
            "schema": "miro-ego.device-session.v2",
            "manifest_id": uuid7,
            "sealed": true,
            "sealed_at": "2026-12-04T05:01:02Z",
            "session_id": uuid7,
            "volume_id": uuid4,
            "capture_mode": "production",
            "display_name": "Test Take",
            "device": {
                "device_id": uuid4,
                "device_label": "Miro-Ego-00ABCDEF",
                "hardware_fingerprint": format!("sha256:{sha}"),
                "platform": "rdk-x5",
                "software_version": "0.3.1",
                "commit": "0123456789abcdef0123456789abcdef01234567"
            },
            "time": {
                "started_at": "2026-12-04T05:00:00Z",
                "ended_at": "2026-12-04T05:01:00Z",
                "timezone": "Asia/Shanghai",
                "duration_seconds": 60.0,
                "duration_clock": "audio_hardware_samples"
            },
            "take": {
                "take_id": uuid7,
                "sequence": 1,
                "continuation_of": null
            },
            "camera": {
                "width": 2560,
                "height": 720,
                "eye_width": 1280,
                "sensor_fps": 30.0,
                "frame_decimation": 1,
                "nominal_fps": 30.0,
                "effective_fps": 30.0,
                "coordinate_frame": "opencv_optical"
            },
            "media": {
                "container": "fmp4",
                "layout": "synced-fmp4",
                "timescale": 90000,
                "duration_ticks": 5400000,
                "fragment_count": 60,
                "artifact": make_artifact("media/session.mp4", "media.session", "video/mp4")
            },
            "video": {
                "layout": "split-eyes",
                "codec": "h264",
                "container": "fmp4",
                "frame_count": 1800,
                "tracks": { "left_track_id": 1, "right_track_id": 2 },
                "encoding": {
                    "schema": "miro-ego.recording-encoding.v1",
                    "codec": "h264",
                    "rate_control": "cbr",
                    "profile": "high",
                    "pixel_format": "yuv420p",
                    "bit_depth": 8,
                    "b_frames": 0,
                    "bitrate_kbps": 8000,
                    "min_qp": 18,
                    "max_qp": 42,
                    "intra_qp": 26,
                    "initial_qp": 28,
                    "gop_frames": 30,
                    "vbv_ms": 1000
                }
            },
            "imu": {
                "embedded_in": "media.session",
                "track_id": 4,
                "mime_type": "application/x-miro-ego-sync+json",
                "sample_count": 6000,
                "units": "raw_int16",
                "coordinate_frame": "raw_device_axes"
            },
            "frames": {
                "embedded_in": "media.session",
                "track_id": 4,
                "mime_type": "application/x-miro-ego-sync+json",
                "count": 1800
            },
            "audio": {
                "state": "recorded",
                "requested_mode": "enabled",
                "resolved_mode": "enabled",
                "codec": "flac",
                "container": "fmp4",
                "track_id": 3,
                "sample_format": "S16_LE",
                "sample_rate": 48000,
                "channels": 2,
                "sample_count": 2880000,
                "sync": {
                    "time_base": "audio_hardware_samples",
                    "timescale": 48000,
                    "boundary_gap_samples": 0
                }
            },
            "logs": [],
            "integrity": {
                "verified_at": "2026-12-04T05:01:02Z",
                "dropped_frames": 0,
                "drop_events": [],
                "fatal_errors": []
            }
        });
        validate_device_session_manifest(&valid_v2).expect("valid v2 manifest must pass");

        // 2. Reject unknown top-level field (`additionalProperties: false`).
        let mut bad_extra = valid_v2.clone();
        bad_extra["unexpected_field"] = serde_json::json!(true);
        assert!(validate_device_session_manifest(&bad_extra).is_err());

        // 3. Reject path traversal in relativePath.
        let mut bad_path = valid_v2.clone();
        bad_path["media"]["artifact"]["path"] = serde_json::json!("../escape.mp4");
        assert!(validate_device_session_manifest(&bad_path).is_err());

        // 4. Reject invalid conditional encoding (`vbr` with non-null `bitrate_kbps`).
        let mut bad_enc = valid_v2.clone();
        bad_enc["video"]["encoding"]["rate_control"] = serde_json::json!("vbr");
        assert!(validate_device_session_manifest(&bad_enc).is_err());

        // 5. Reject non-empty `integrity.fatal_errors`.
        let mut bad_fatal = valid_v2.clone();
        bad_fatal["integrity"]["fatal_errors"] = serde_json::json!(["encoder_failed"]);
        assert!(validate_device_session_manifest(&bad_fatal).is_err());

        // 6. Valid `device-session.v1` manifest (`audio: not_recorded`, `fixqp`, zstd imu/frames).
        let valid_v1 = serde_json::json!({
            "schema": "miro-ego.device-session.v1",
            "manifest_id": uuid7,
            "sealed": true,
            "sealed_at": "2026-12-04T05:01:02Z",
            "session_id": uuid7,
            "volume_id": uuid4,
            "capture_mode": "production",
            "display_name": "V1 Take",
            "device": valid_v2["device"],
            "time": {
                "started_at": "2026-12-04T05:00:00Z",
                "ended_at": "2026-12-04T05:01:00Z",
                "timezone": "Etc/UTC",
                "duration_seconds": 60.0,
                "duration_clock": "host_monotonic"
            },
            "take": valid_v2["take"],
            "camera": valid_v2["camera"],
            "video": {
                "layout": "split-eyes",
                "codec": "hevc",
                "container": "mp4",
                "segments": [{
                    "index": 0,
                    "start_frame": 0,
                    "end_frame": 1800,
                    "start_time_seconds": 0.0,
                    "end_time_seconds": 60.0,
                    "artifacts": {
                        "left": make_artifact("video/left_0000.mp4", "video.left", "video/mp4"),
                        "right": make_artifact("video/right_0000.mp4", "video.right", "video/mp4")
                    }
                }],
                "encoding": {
                    "schema": "miro-ego.recording-encoding.v1",
                    "codec": "hevc",
                    "rate_control": "fixqp",
                    "profile": "main",
                    "pixel_format": "yuv420p",
                    "bit_depth": 8,
                    "b_frames": 0,
                    "bitrate_kbps": null,
                    "min_qp": null,
                    "max_qp": null,
                    "intra_qp": 24,
                    "initial_qp": 24,
                    "gop_frames": 30,
                    "vbv_ms": null
                }
            },
            "imu": {
                "artifact": {
                    "artifact_id": sha,
                    "role": "imu.samples",
                    "path": "imu/imu.ndjson.zst",
                    "media_type": "application/zstd",
                    "bytes": 64,
                    "sha256": sha,
                    "storage_encoding": {
                        "codec": "zstd",
                        "level": 1,
                        "block_bytes": 1048576,
                        "uncompressed_bytes": 256,
                        "uncompressed_sha256": sha
                    }
                },
                "sample_count": 100,
                "units": "raw_int16",
                "coordinate_frame": "raw_device_axes"
            },
            "frames": {
                "artifact": make_artifact("frames/frames.ndjson", "frames.index", "application/x-ndjson"),
                "count": 1800
            },
            "audio": {
                "state": "not_recorded",
                "requested_mode": "disabled",
                "resolved_mode": "disabled",
                "reason": "user_disabled"
            },
            "logs": [],
            "integrity": valid_v2["integrity"]
        });
        validate_device_session_manifest(&valid_v1).expect("valid v1 manifest must pass");

        // 7. Reject `device-session.v2` missing required `media` object.
        let mut bad_v2_no_media = valid_v1.clone();
        bad_v2_no_media["schema"] = serde_json::json!("miro-ego.device-session.v2");
        assert!(validate_device_session_manifest(&bad_v2_no_media).is_err());

        // 8. API-12: Cross-validate v2 `imu.track_id == frames.track_id == (if recorded {4} else {3})`.
        // Valid v2 with `audio.state == "recorded"` -> imu/frames track_id == 4 passes:
        let mut v2_recorded_ok = valid_v2.clone();
        v2_recorded_ok["imu"]["track_id"] = serde_json::json!(4);
        v2_recorded_ok["frames"]["track_id"] = serde_json::json!(4);
        v2_recorded_ok["audio"] = serde_json::json!({
            "state": "recorded",
            "requested_mode": "enabled",
            "resolved_mode": "enabled",
            "codec": "flac",
            "container": "fmp4",
            "track_id": 3,
            "sample_format": "S16_LE",
            "sample_rate": 48000,
            "channels": 2,
            "sample_count": 48000,
            "sync": {
                "time_base": "audio_hardware_samples",
                "timescale": 48000,
                "boundary_gap_samples": 0
            }
        });
        validate_device_session_manifest(&v2_recorded_ok)
            .expect("v2 with recorded audio on track 3 and imu/frames on track 4 must pass");

        // Reject imu.track_id != frames.track_id:
        let mut v2_mismatch = valid_v2.clone();
        v2_mismatch["imu"]["track_id"] = serde_json::json!(3);
        v2_mismatch["frames"]["track_id"] = serde_json::json!(4);
        let err_mismatch = validate_device_session_manifest(&v2_mismatch).unwrap_err();
        assert!(err_mismatch.contains("track_id"), "got: {err_mismatch}");

        // Reject recorded audio colliding with imu/frames on track 3:
        let mut v2_audio_collision = v2_recorded_ok.clone();
        v2_audio_collision["imu"]["track_id"] = serde_json::json!(3);
        v2_audio_collision["frames"]["track_id"] = serde_json::json!(3);
        let err_collision = validate_device_session_manifest(&v2_audio_collision).unwrap_err();
        assert!(err_collision.contains('4'), "got: {err_collision}");

        // Valid v2 with `audio.state == "not_recorded"` -> imu/frames track_id == 3 passes:
        let mut v2_not_recorded_ok = valid_v2.clone();
        v2_not_recorded_ok["imu"]["track_id"] = serde_json::json!(3);
        v2_not_recorded_ok["frames"]["track_id"] = serde_json::json!(3);
        v2_not_recorded_ok["audio"] = serde_json::json!({
            "state": "not_recorded",
            "requested_mode": "disabled",
            "resolved_mode": "disabled",
            "reason": "user_disabled"
        });
        validate_device_session_manifest(&v2_not_recorded_ok)
            .expect("v2 with not_recorded audio and imu/frames on track 3 must pass");

        // Reject not_recorded audio with imu/frames on track 4 instead of 3:
        let mut v2_no_audio_wrong_track = v2_not_recorded_ok.clone();
        v2_no_audio_wrong_track["imu"]["track_id"] = serde_json::json!(4);
        v2_no_audio_wrong_track["frames"]["track_id"] = serde_json::json!(4);
        let err_no_audio = validate_device_session_manifest(&v2_no_audio_wrong_track).unwrap_err();
        assert!(err_no_audio.contains('3'), "got: {err_no_audio}");
    }

    #[test]
    fn api11_create_secure_mock_temp_dir_uses_random_uuid_and_0700_mode() {
        let base = std::env::temp_dir().join(format!("miro-ego-api11-mock-{}", new_uuid_v4()));
        fs::create_dir_all(&base).unwrap();

        let dir1 = create_secure_mock_temp_dir(&base, "miro-ego-mock-data").unwrap();
        let dir2 = create_secure_mock_temp_dir(&base, "miro-ego-mock-data").unwrap();
        assert_ne!(dir1, dir2, "mock temp directories must use random UUIDs");
        for dir in [&dir1, &dir2] {
            let name = dir.file_name().unwrap().to_str().unwrap();
            let suffix = name.strip_prefix("miro-ego-mock-data-").unwrap();
            assert!(
                is_valid_uuid_v4(suffix),
                "mock directory suffix must be random UUIDv4, got {suffix}"
            );
            let meta = fs::symlink_metadata(dir).unwrap();
            assert!(meta.is_dir() && !meta.file_type().is_symlink());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    meta.permissions().mode() & 0o777,
                    0o700,
                    "mock directory must have private 0700 mode"
                );
            }
        }
        let _ = fs::remove_dir_all(&base);
    }
}
