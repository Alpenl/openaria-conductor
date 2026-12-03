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
use crate::{DEVICE_SESSION_V1_SCHEMA, DEVICE_SESSION_V2_SCHEMA};
use miro_ego_api::API_V1_PREFIX;
use miro_ego_capture::audio;
use miro_ego_capture::session::shm_ring::SHM_VERSION;
use miro_ego_core::config::{
    AudioConfig, CameraConfig, DEVICE_CONFIG_SCHEMA, DeviceConfig, DeviceIdentity, ExposureSetting,
    ListenConfig, RecordingEncoding, SecurityConfig, Settings, StorageConfig, load_device_config,
    load_settings,
};
use miro_ego_core::ids::new_uuid_v4;
use miro_ego_core::paths::{
    DataVolumePaths, RECORDING_MOUNTPOINT, RECORDING_VOLUME_LABEL, SYSTEM_CONFIG_DIR,
    SYSTEM_ENCODER_BIN, SYSTEM_INSTALL_ROOT, SYSTEM_RUN_DIR, SYSTEM_STATE_DIR,
};
use miro_ego_core::schema_validation::SchemaValidator;
use miro_ego_core::sys::fs::{read_bounded_bytes, set_exfat_hidden, write_bytes_atomic};
use miro_ego_deploy::{
    DEFAULT_ALLOWED_UPDATES_ROOT, DEFAULT_DEPLOY_SOCKET_PATH, DeployRpcClient, DeployRpcServer,
    DeployRpcServerConfig, FIRMWARE_STATUS_SCHEMA, HealthChecker, LocalHttpHealthChecker,
    RealSystemctlRunner, ReleaseManager, ReleaseManagerPaths, SYSTEM_DEPLOY_STATE_DIR,
    SystemctlRunner,
};
use miro_ego_hw::thermal::{
    DEFAULT_THERMAL_ROOT, is_rdk_x5_model, read_board_model, read_soc_temperature_c,
    read_thermal_zones_in,
};
use miro_ego_hw::{
    AplayAudioPlayer, ButtonConfig, ButtonMonitor, DEFAULT_BUTTON_CONFIG_PATH,
    DEFAULT_LEDS_SYSFS_ROOT, DEFAULT_VOICE_DEVICE, GpioButtonInput, GpioPin, IndicatorState,
    LocalHttpCaptureClient, PlatformGpioPin, SysfsGpioPin, SysfsLedController, VoiceController,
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
            "usage: miro-ego deploy <status | install <bundle-dir> | rollback | recover | uninstall | serve-rpc> [options]"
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
                "unknown deploy action '{other}'; expected status, install, rollback, recover, uninstall, or serve-rpc"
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
                 \tdeploy <status | install <bundle-dir> | rollback | recover | uninstall | serve-rpc>\n\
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
        match VoiceController::open(
            voice_device,
            voice_assets_dir,
            &voice_settings_path,
            Arc::new(AplayAudioPlayer::default()),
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

    let mountpoint = args.data_dir.clone().unwrap_or_else(|| {
        env::temp_dir().join(format!("miro-ego-mock-data-{}", std::process::id()))
    });
    let state_root = args.state_dir.clone().unwrap_or_else(|| {
        env::temp_dir().join(format!("miro-ego-mock-state-{}", std::process::id()))
    });
    fs::create_dir_all(&mountpoint).map_err(|err| {
        format!(
            "failed to create mock data directory {}: {err}",
            mountpoint.display()
        )
    })?;
    fs::create_dir_all(&state_root).map_err(|err| {
        format!(
            "failed to create mock state directory {}: {err}",
            state_root.display()
        )
    })?;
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

    let poll_slice_ms = if pin.supports_edge_events() {
        button_cfg.poll_ms.max(250)
    } else {
        button_cfg.poll_ms
    };
    let input = GpioButtonInput::new(pin, button_cfg.clone())
        .map_err(|err| format!("failed to initialize GPIO button input: {err}"))?;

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

    let raw_str = std::str::from_utf8(&opened.raw_bytes)
        .map_err(|err| format!("manifest.json is not valid UTF-8: {err}"))?;
    let schema_name = opened
        .parsed
        .get("schema")
        .and_then(Value::as_str)
        .ok_or_else(|| "manifest.json missing schema discriminator".to_owned())?;
    let schema_src = match schema_name {
        "miro-ego.device-session.v1" => DEVICE_SESSION_V1_SCHEMA,
        "miro-ego.device-session.v2" => DEVICE_SESSION_V2_SCHEMA,
        other => return Err(format!("unsupported manifest schema: {other}")),
    };
    let validator = SchemaValidator::new(schema_src)
        .map_err(|err| format!("failed to compile {schema_name} schema: {err}"))?;
    let schema_valid = validator
        .is_valid(raw_str)
        .map_err(|err| format!("schema validation error: {err}"))?;
    if !schema_valid {
        return Err(format!(
            "manifest.json failed {schema_name} JSON Schema validation"
        ));
    }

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
}
