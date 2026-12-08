//! Transactional A/B `ReleaseManager` implementing [`FirmwareManager`].
//!
//! Manages `/opt/miro-ego/releases/<commit>`, atomic `current` / `previous` symlinks,
//! `/var/lib/miro-ego/install-transaction.json`, exclusive `deployment.lock` & `maintenance.lock`,
//! explicit `0755`/`0644` asset modes immune to `UMask=0077`, trait-abstracted `systemctl` &
//! health checks, automatic rollback on activation failure, and crash transaction recovery.

use crate::bundle::{
    DefaultOfflinePackageHook, OfflinePackageHook, VerifiedBundle, compare_semver_strict,
    copy_and_verify_into_staging_direct, stage_verified_ota_file_direct, validate_commit_sha,
    verify_bundle_dir, verify_bundle_manifest,
};
use crate::ota::{
    MIN_OTA_FREE_SPACE_MARGIN_BYTES, StagingCleanupGuard, check_filesystem_free_space,
    sweep_stale_ota_staging_dirs_except,
};
use crate::{
    DeployError, DeployResult, FIRMWARE_STATUS_SCHEMA, FirmwareManager, ReleaseInfo, UpdateStage,
};
use miro_ego_core::config::{ListenConfig, SecurityConfig, load_device_config};
use miro_ego_core::ids::new_uuid_v4;
use miro_ego_core::locks::{LockMode, acquire_flock, acquire_maintenance_lock};
use miro_ego_core::paths::{
    SYSTEM_CONFIG_DIR, SYSTEM_INSTALL_ROOT, SYSTEM_RUN_DIR, SYSTEM_STATE_DIR,
};
use miro_ego_core::sys::fs::{
    dup_cloexec, fstat, fstatat_nofollow, fsync_directory, open_directory_safe, openat_retry,
    read_bounded_bytes, read_bounded_json, syncfs_fd, write_bytes_atomic,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

pub const RELEASE_METADATA_SCHEMA: &str = "miro-ego.installed-release.v1";
pub const INSTALLED_ASSETS_SCHEMA: &str = "miro-ego.installed-assets.v1";
pub const INSTALL_TRANSACTION_SCHEMA: &str = "miro-ego.install-transaction.v1";
pub const ACTIVATION_FAILURE_SCHEMA: &str = "miro-ego.activation-failure.v1";
pub const PUBLIC_FIRMWARE_STATUS_SCHEMA: &str = "miro-ego.firmware-status-public.v1";
pub const DEPLOYMENT_LOCK_NAME: &str = "deployment.lock";
pub const SYSTEM_DEPLOY_STATE_DIR: &str = "/var/lib/miro-ego-deploy";
pub const MAX_DEPLOY_JSON_BYTES: usize = 64 * 1024;
const INSTALLED_ASSETS_FILENAME: &str = "installed-assets.json";

/// Deployment asset specification mapping `deploy/miro-ego/<source>` to `<system_root>/<dest>`
/// with an explicit POSIX mode (immune to `UMask=0077`) and preservation flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssetSpec {
    pub source_name: &'static str,
    pub dest_relative: &'static str,
    pub mode: u32,
    pub preserve_if_exists: bool,
}

/// Canonical Miro-Ego systemd units, helper scripts, and zero-growth system configs.
pub const DEPLOYMENT_ASSETS: &[AssetSpec] = &[
    AssetSpec {
        source_name: "miro-ego-journal.conf",
        dest_relative: "etc/systemd/journald.conf.d/60-miro-ego-space.conf",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-logrotate.conf",
        dest_relative: "etc/logrotate.d/00-miro-ego-defaults",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-logrotate-timer.conf",
        dest_relative: "etc/systemd/system/logrotate.timer.d/60-miro-ego-space.conf",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-core-limits.conf",
        dest_relative: "etc/systemd/system.conf.d/60-miro-ego-space.conf",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-coredump.conf",
        dest_relative: "etc/systemd/coredump.conf.d/60-miro-ego-space.conf",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-apt-cache.conf",
        dest_relative: "etc/apt/apt.conf.d/99miro-ego-cache",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-idle-fstrim",
        dest_relative: "usr/local/sbin/miro-ego-idle-fstrim",
        mode: 0o755,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-idle-fstrim.conf",
        dest_relative: "etc/systemd/system/fstrim.service.d/50-miro-ego-idle.conf",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-recover",
        dest_relative: "usr/local/sbin/miro-ego-recover",
        mode: 0o755,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-recover.service",
        dest_relative: "usr/lib/systemd/system/miro-ego-recover.service",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-network.socket",
        dest_relative: "usr/lib/systemd/system/miro-ego-network.socket",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-network.service",
        dest_relative: "usr/lib/systemd/system/miro-ego-network.service",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego.service",
        dest_relative: "usr/lib/systemd/system/miro-ego.service",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-button.service",
        dest_relative: "usr/lib/systemd/system/miro-ego-button.service",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-button.json",
        dest_relative: "etc/miro-ego/button.json",
        mode: 0o644,
        preserve_if_exists: true,
    },
    AssetSpec {
        source_name: "miro-ego.avahi",
        dest_relative: "etc/avahi/services/miro-ego.service",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-data-volume",
        dest_relative: "usr/local/sbin/miro-ego-data-volume",
        mode: 0o755,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-data-volume.service",
        dest_relative: "usr/lib/systemd/system/miro-ego-data-volume.service",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-device-login",
        dest_relative: "usr/local/sbin/miro-ego-device-login",
        mode: 0o700,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego.sysusers",
        dest_relative: "usr/lib/sysusers.d/miro-ego.conf",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego.tmpfiles",
        dest_relative: "usr/lib/tmpfiles.d/miro-ego.conf",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-wifi-watchdog",
        dest_relative: "usr/local/sbin/miro-ego-wifi-watchdog",
        mode: 0o755,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-wifi-watchdog.service",
        dest_relative: "usr/lib/systemd/system/miro-ego-wifi-watchdog.service",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-wifi-watchdog.timer",
        dest_relative: "usr/lib/systemd/system/miro-ego-wifi-watchdog.timer",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-wifi-watchdog.default",
        dest_relative: "etc/default/miro-ego-wifi-watchdog",
        mode: 0o644,
        preserve_if_exists: true,
    },
    AssetSpec {
        source_name: "aic8800-miro-ego.conf",
        dest_relative: "etc/modprobe.d/aic8800-miro-ego.conf",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "uvcvideo-miro-ego.conf",
        dest_relative: "etc/modprobe.d/uvcvideo-miro-ego.conf",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "zz-miro-ego-wifi-powersave.conf",
        dest_relative: "etc/NetworkManager/conf.d/zz-miro-ego-wifi-powersave.conf",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "90-miro-ego-leds.rules",
        dest_relative: "etc/udev/rules.d/90-miro-ego-leds.rules",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-deploy.socket",
        dest_relative: "usr/lib/systemd/system/miro-ego-deploy.socket",
        mode: 0o644,
        preserve_if_exists: false,
    },
    AssetSpec {
        source_name: "miro-ego-deploy.service",
        dest_relative: "usr/lib/systemd/system/miro-ego-deploy.service",
        mode: 0o644,
        preserve_if_exists: false,
    },
];

const CORE_UNITS: &[&str] = &[
    "miro-ego-data-volume.service",
    "miro-ego-network.socket",
    "miro-ego.service",
];
const DEPLOY_SOCKET_UNIT: &str = "miro-ego-deploy.socket";
const RECOVER_UNIT: &str = "miro-ego-recover.service";
const NETWORK_SERVICE_UNIT: &str = "miro-ego-network.service";
const BUTTON_UNIT: &str = "miro-ego-button.service";
const WATCHDOG_SERVICE_UNIT: &str = "miro-ego-wifi-watchdog.service";
const WATCHDOG_TIMER_UNIT: &str = "miro-ego-wifi-watchdog.timer";
pub const DEFAULT_SYSTEM_COMMAND_TIMEOUT: Duration = Duration::from_secs(180);
/// Minimum timeout enforced for `systemctl enable --now ...` activation so dirty exFAT repair
/// (`miro-ego-data-volume.service` 120s) + offline Wi-Fi fallback (`miro-ego-network.service` 120s)
/// never trigger spurious rollback timeouts.
pub const ACTIVATION_SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(180);

/// Trait-abstracted `systemctl` / system bootstrap controller for hermetic testing.
pub trait SystemctlRunner: Send + Sync {
    fn run_systemctl(&self, args: &[&str]) -> DeployResult<()>;
    fn unit_load_state(&self, unit: &str) -> DeployResult<String>;

    /// Execute `systemctl` with at least `min_timeout` (used during service activation where
    /// dependent units may run `fsck.exfat` or offline Wi-Fi reconciliation). Defaults to
    /// [`Self::run_systemctl`] for test mocks.
    fn run_systemctl_with_timeout(&self, args: &[&str], min_timeout: Duration) -> DeployResult<()> {
        let _ = min_timeout;
        self.run_systemctl(args)
    }

    /// Query `LoadState` for multiple units in one `systemctl show` call where supported.
    /// Defaults to calling [`Self::unit_load_state`] per unit for mocks.
    fn units_load_states(&self, units: &[&str]) -> DeployResult<Vec<String>> {
        let mut out = Vec::with_capacity(units.len());
        for unit in units {
            out.push(self.unit_load_state(unit)?);
        }
        Ok(out)
    }

    /// Execute an auxiliary bootstrap utility (`systemd-sysusers`, `systemd-tmpfiles`,
    /// `udevadm`, `/usr/local/sbin/miro-ego-device-login`). Default is a no-op for mocks.
    fn run_bootstrap_command(&self, program: &str, args: &[&str]) -> DeployResult<()> {
        let _ = (program, args);
        Ok(())
    }
}

/// Real OS `systemctl` & bootstrap runner with bounded execution timeout.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealSystemctlRunner;

/// Configurable-timeout OS `systemctl` & bootstrap runner.
#[derive(Debug, Clone, Copy)]
pub struct BoundedSystemctlRunner {
    timeout: Duration,
}

impl RealSystemctlRunner {
    pub fn with_timeout(timeout: Duration) -> BoundedSystemctlRunner {
        BoundedSystemctlRunner { timeout }
    }
}

const MAX_BOUNDED_COMMAND_OUTPUT_BYTES: usize = 256 * 1024;

fn parse_truthy_env_value(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    )
}

fn env_flag_is_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| parse_truthy_env_value(&v))
}

fn set_pipe_nonblocking(fd: RawFd) -> DeployResult<()> {
    // SAFETY: standard fcntl(F_GETFL/F_SETFL) on a valid pipe descriptor owned by this process.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(DeployError::Failed {
            message: format!(
                "failed reading subprocess pipe flags: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if rc < 0 {
        return Err(DeployError::Failed {
            message: format!(
                "failed setting subprocess pipe nonblocking: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    Ok(())
}

fn drain_bounded_nonblocking_pipe<R: Read>(
    pipe: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> bool {
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => return true,
            Ok(n) => {
                if out.len() < max_bytes {
                    let take = n.min(max_bytes - out.len());
                    out.extend_from_slice(&chunk[..take]);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return false,
            Err(_) => return true,
        }
    }
}

fn kill_bounded_process_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    if let Ok(pid) = libc::pid_t::try_from(child.id()) {
        if pid > 0 {
            // SAFETY: `child` was placed in its own process group (`process_group(0)`),
            // so `-pid` targets only the spawned command and its descendants.
            let _ = unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn run_command_bounded(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> DeployResult<(i32, String, String)> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|err| DeployError::Failed {
        message: format!("failed to invoke {program} {}: {err}", args.join(" ")),
    })?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    if let Some(ref p) = stdout_pipe
        && let Err(err) = set_pipe_nonblocking(p.as_raw_fd())
    {
        kill_bounded_process_group(&mut child);
        return Err(err);
    }
    if let Some(ref p) = stderr_pipe
        && let Err(err) = set_pipe_nonblocking(p.as_raw_fd())
    {
        kill_bounded_process_group(&mut child);
        return Err(err);
    }

    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let deadline = Instant::now() + timeout;

    // Single-thread nonblocking poll() loop draining bounded stdout/stderr without spawning
    // per-invocation reader threads or busy-polling try_wait() every 20ms (`R2-DEP-16`).
    while stdout_pipe.is_some() || stderr_pipe.is_some() {
        let now = Instant::now();
        if now >= deadline {
            kill_bounded_process_group(&mut child);
            return Err(DeployError::Failed {
                message: format!(
                    "{program} {} timed out after {}s",
                    args.join(" "),
                    timeout.as_secs()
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

        // SAFETY: `pfds[..nfds]` contains valid open pipe descriptors.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            kill_bounded_process_group(&mut child);
            return Err(DeployError::Failed {
                message: format!("poll failed waiting on {program} {}: {err}", args.join(" ")),
            });
        }
        if rc == 0 {
            continue;
        }

        if let Some(idx) = out_idx
            && pfds[idx].revents != 0
            && let Some(ref mut p) = stdout_pipe
            && drain_bounded_nonblocking_pipe(
                p,
                &mut stdout_bytes,
                MAX_BOUNDED_COMMAND_OUTPUT_BYTES,
            )
        {
            stdout_pipe = None;
        }
        if let Some(idx) = err_idx
            && pfds[idx].revents != 0
            && let Some(ref mut p) = stderr_pipe
            && drain_bounded_nonblocking_pipe(
                p,
                &mut stderr_bytes,
                MAX_BOUNDED_COMMAND_OUTPUT_BYTES,
            )
        {
            stderr_pipe = None;
        }
    }

    let mut wait_sleep = Duration::from_millis(1);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    kill_bounded_process_group(&mut child);
                    return Err(DeployError::Failed {
                        message: format!(
                            "{program} {} timed out after {}s",
                            args.join(" "),
                            timeout.as_secs()
                        ),
                    });
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(wait_sleep.min(remaining));
                wait_sleep = (wait_sleep * 2).min(Duration::from_millis(10));
            }
            Err(err) => {
                kill_bounded_process_group(&mut child);
                return Err(DeployError::Failed {
                    message: format!("failed waiting on {program} {}: {err}", args.join(" ")),
                });
            }
        }
    };

    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
    Ok((status.code().unwrap_or(-1), stdout, stderr))
}

impl SystemctlRunner for BoundedSystemctlRunner {
    fn run_systemctl(&self, args: &[&str]) -> DeployResult<()> {
        self.run_systemctl_with_timeout(args, self.timeout)
    }

    fn run_systemctl_with_timeout(&self, args: &[&str], min_timeout: Duration) -> DeployResult<()> {
        let effective = self.timeout.max(min_timeout);
        let (code, _stdout, stderr) = run_command_bounded("systemctl", args, effective)?;
        if code != 0 {
            return Err(DeployError::Failed {
                message: format!(
                    "systemctl {} exited with status {code}: {}",
                    args.join(" "),
                    stderr.trim()
                ),
            });
        }
        Ok(())
    }

    fn unit_load_state(&self, unit: &str) -> DeployResult<String> {
        let (code, stdout, _stderr) = run_command_bounded(
            "systemctl",
            &["show", "--property=LoadState", "--value", unit],
            self.timeout,
        )?;
        let state = stdout.trim().to_owned();
        if code != 0 || state.is_empty() || state.contains('\n') {
            return Err(DeployError::Failed {
                message: format!("invalid systemd unit LoadState for {unit}"),
            });
        }
        Ok(state)
    }

    fn units_load_states(&self, units: &[&str]) -> DeployResult<Vec<String>> {
        if units.is_empty() {
            return Ok(Vec::new());
        }
        let mut args = Vec::with_capacity(units.len() + 3);
        args.push("show");
        args.push("--property=LoadState");
        args.push("--value");
        args.extend_from_slice(units);
        if let Ok((0, stdout, _)) = run_command_bounded("systemctl", &args, self.timeout) {
            let parsed: Vec<String> = stdout
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect();
            if parsed.len() == units.len() {
                return Ok(parsed);
            }
        }
        let mut out = Vec::with_capacity(units.len());
        for unit in units {
            out.push(self.unit_load_state(unit)?);
        }
        Ok(out)
    }

    fn run_bootstrap_command(&self, program: &str, args: &[&str]) -> DeployResult<()> {
        let (code, _stdout, stderr) = run_command_bounded(program, args, self.timeout)?;
        if code != 0 {
            return Err(DeployError::Failed {
                message: format!(
                    "{program} {} exited with status {code}: {}",
                    args.join(" "),
                    stderr.trim()
                ),
            });
        }
        Ok(())
    }
}

impl SystemctlRunner for RealSystemctlRunner {
    fn run_systemctl(&self, args: &[&str]) -> DeployResult<()> {
        Self::with_timeout(DEFAULT_SYSTEM_COMMAND_TIMEOUT).run_systemctl(args)
    }

    fn run_systemctl_with_timeout(&self, args: &[&str], min_timeout: Duration) -> DeployResult<()> {
        Self::with_timeout(DEFAULT_SYSTEM_COMMAND_TIMEOUT.max(min_timeout)).run_systemctl(args)
    }

    fn unit_load_state(&self, unit: &str) -> DeployResult<String> {
        Self::with_timeout(DEFAULT_SYSTEM_COMMAND_TIMEOUT).unit_load_state(unit)
    }

    fn units_load_states(&self, units: &[&str]) -> DeployResult<Vec<String>> {
        Self::with_timeout(DEFAULT_SYSTEM_COMMAND_TIMEOUT).units_load_states(units)
    }

    fn run_bootstrap_command(&self, program: &str, args: &[&str]) -> DeployResult<()> {
        Self::with_timeout(DEFAULT_SYSTEM_COMMAND_TIMEOUT).run_bootstrap_command(program, args)
    }
}

/// Trait-abstracted post-activation health checker.
pub trait HealthChecker: Send + Sync {
    fn check_health(&self) -> DeployResult<()>;
}

#[derive(Debug)]
struct PinnedCertVerifier {
    pinned_leaf: CertificateDer<'static>,
    supported: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let matched = self.pinned_leaf.as_ref().len() == end_entity.as_ref().len()
            && bool::from(self.pinned_leaf.as_ref().ct_eq(end_entity.as_ref()));
        if matched {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server certificate does not match pinned device leaf certificate".to_owned(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

fn build_pinned_cert_verifier(cert_pem: &[u8]) -> DeployResult<Arc<PinnedCertVerifier>> {
    let mut reader = Cursor::new(cert_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| DeployError::Failed {
            message: format!("failed parsing pinned TLS certificate PEM: {err}"),
        })?;
    let Some(pinned_leaf) = certs.into_iter().next() else {
        return Err(DeployError::Failed {
            message: "pinned TLS certificate PEM contains no CERTIFICATE blocks".to_owned(),
        });
    };
    let provider = rustls::crypto::ring::default_provider();
    let supported = provider.signature_verification_algorithms;
    Ok(Arc::new(PinnedCertVerifier {
        pinned_leaf,
        supported,
    }))
}

fn build_pinned_tls_client_config(cert_pem: &[u8]) -> DeployResult<Arc<ClientConfig>> {
    let verifier = build_pinned_cert_verifier(cert_pem)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| DeployError::Failed {
            message: format!("failed configuring TLS protocol versions: {err}"),
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn loopback_addr_from_listen(listen: &ListenConfig) -> Option<SocketAddr> {
    let ip: IpAddr = listen.host.parse().ok()?;
    let target_ip = match ip {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        concrete => concrete,
    };
    Some(SocketAddr::new(target_ip, listen.port))
}

fn format_authority_host(addr: &SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    }
}

fn validate_http_header_token(token: &str, label: &str) -> DeployResult<()> {
    if token.is_empty()
        || token
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b < 0x20 || b == 0x7f)
    {
        return Err(DeployError::Failed {
            message: format!("{label} contains invalid control or newline characters"),
        });
    }
    Ok(())
}

/// Loopback HTTP/HTTPS health checker querying `GET /api/v1/device` until healthy or timed out.
#[derive(Debug, Clone)]
pub struct LocalHttpHealthChecker {
    addr: SocketAddr,
    timeout: Duration,
    poll_interval: Duration,
    tls_config: Option<Arc<ClientConfig>>,
    bearer_token: Option<String>,
    config_path: Option<PathBuf>,
    fallback_addr: SocketAddr,
}

struct ResolvedProbeTarget {
    addr: SocketAddr,
    tls_config: Option<Arc<ClientConfig>>,
    bearer_token: Option<String>,
}

fn resolve_probe_target_from_path(
    config_path: &Path,
    fallback_addr: SocketAddr,
) -> DeployResult<ResolvedProbeTarget> {
    match fs::symlink_metadata(config_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ResolvedProbeTarget {
                addr: fallback_addr,
                tls_config: None,
                bearer_token: None,
            });
        }
        Err(err) => {
            return Err(DeployError::Failed {
                message: format!(
                    "cannot inspect device config {}: {err}",
                    config_path.display()
                ),
            });
        }
        Ok(_) => {}
    }

    let cfg = load_device_config(config_path).map_err(|err| DeployError::Failed {
        message: format!(
            "failed loading device config {}: {err}",
            config_path.display()
        ),
    })?;
    let addr = loopback_addr_from_listen(&cfg.listen).unwrap_or(fallback_addr);
    match cfg.security {
        SecurityConfig::Lab { .. } => Ok(ResolvedProbeTarget {
            addr,
            tls_config: None,
            bearer_token: None,
        }),
        SecurityConfig::Customer {
            bearer_token_file,
            tls_certificate_file,
            ..
        } => {
            let raw_tok = read_bounded_bytes(&bearer_token_file, 4096).map_err(|err| {
                DeployError::Failed {
                    message: format!(
                        "failed reading customer bearer token {}: {err}",
                        bearer_token_file.display()
                    ),
                }
            })?;
            let token = String::from_utf8(raw_tok)
                .map_err(|_| DeployError::Failed {
                    message: "customer bearer token is not valid UTF-8".to_owned(),
                })?
                .trim()
                .to_owned();
            if token.is_empty() {
                return Err(DeployError::Failed {
                    message: "customer bearer token file is empty".to_owned(),
                });
            }
            validate_http_header_token(&token, "customer bearer token")?;
            let cert_pem = read_bounded_bytes(&tls_certificate_file, 64 * 1024).map_err(|err| {
                DeployError::Failed {
                    message: format!(
                        "failed reading customer TLS certificate {}: {err}",
                        tls_certificate_file.display()
                    ),
                }
            })?;
            let tls_cfg = build_pinned_tls_client_config(&cert_pem)?;
            Ok(ResolvedProbeTarget {
                addr,
                tls_config: Some(tls_cfg),
                bearer_token: Some(token),
            })
        }
    }
}

impl LocalHttpHealthChecker {
    pub fn new(addr: SocketAddr, timeout: Duration) -> Self {
        Self {
            addr,
            timeout,
            poll_interval: Duration::from_millis(250),
            tls_config: None,
            bearer_token: None,
            config_path: None,
            fallback_addr: addr,
        }
    }

    /// Configure pinned-certificate TLS (`https`) and optional `Authorization: Bearer` token.
    pub fn with_tls_and_bearer(
        mut self,
        cert_pem: &[u8],
        bearer_token: Option<String>,
    ) -> DeployResult<Self> {
        if let Some(ref tok) = bearer_token {
            validate_http_header_token(tok, "bearer_token")?;
        }
        self.tls_config = Some(build_pinned_tls_client_config(cert_pem)?);
        self.bearer_token = bearer_token;
        self.config_path = None;
        Ok(self)
    }

    /// Construct a health checker from `/etc/miro-ego/device.json` (handling custom `listen.port`
    /// and `security.profile == "customer"` HTTPS + Bearer token), falling back to plain HTTP on
    /// `fallback_addr` when `config_path` does not exist yet, and dynamically reloading
    /// `device.json`, TLS certificate, and Bearer token on every `check_health()` call.
    pub fn from_device_config_path(
        config_path: &Path,
        fallback_addr: SocketAddr,
        timeout: Duration,
    ) -> DeployResult<Self> {
        let initial = resolve_probe_target_from_path(config_path, fallback_addr)?;
        Ok(Self {
            addr: initial.addr,
            timeout,
            poll_interval: Duration::from_millis(250),
            tls_config: initial.tls_config,
            bearer_token: initial.bearer_token,
            config_path: Some(config_path.to_path_buf()),
            fallback_addr,
        })
    }

    fn current_target(&self) -> Result<ResolvedProbeTarget, String> {
        if let Some(cfg_path) = &self.config_path {
            resolve_probe_target_from_path(cfg_path, self.fallback_addr).map_err(|e| e.to_string())
        } else {
            Ok(ResolvedProbeTarget {
                addr: self.addr,
                tls_config: self.tls_config.clone(),
                bearer_token: self.bearer_token.clone(),
            })
        }
    }

    fn probe_once_with_target(&self, target: &ResolvedProbeTarget) -> Result<(), String> {
        let tcp = TcpStream::connect_timeout(&target.addr, Duration::from_secs(2))
            .map_err(|e| e.to_string())?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));

        let authority = format_authority_host(&target.addr);
        let mut req = format!(
            "GET /api/v1/device HTTP/1.1\r\nHost: {authority}\r\nAccept: application/json\r\nConnection: close\r\n"
        );
        if let Some(tok) = &target.bearer_token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        req.push_str("\r\n");

        let mut buf = [0u8; 256];
        let n = if let Some(tls_cfg) = &target.tls_config {
            let server_name = ServerName::try_from("localhost").map_err(|e| e.to_string())?;
            let conn = ClientConnection::new(Arc::clone(tls_cfg), server_name)
                .map_err(|e| e.to_string())?;
            let mut tls_stream = StreamOwned::new(conn, tcp);
            tls_stream
                .write_all(req.as_bytes())
                .and_then(|()| tls_stream.flush())
                .map_err(|e| e.to_string())?;
            tls_stream.read(&mut buf).map_err(|e| e.to_string())?
        } else {
            let mut plain = tcp;
            plain
                .write_all(req.as_bytes())
                .and_then(|()| plain.flush())
                .map_err(|e| e.to_string())?;
            plain.read(&mut buf).map_err(|e| e.to_string())?
        };

        let line = String::from_utf8_lossy(&buf[..n]);
        if line.starts_with("HTTP/1.1 200") || line.starts_with("HTTP/1.0 200") {
            Ok(())
        } else {
            Err(format!(
                "unexpected health probe status: {}",
                line.lines().next().unwrap_or("")
            ))
        }
    }
}

impl HealthChecker for LocalHttpHealthChecker {
    fn check_health(&self) -> DeployResult<()> {
        let deadline = Instant::now() + self.timeout;
        let mut last_err = "service is not active".to_owned();
        // Resolve `device.json` / `rustls::ClientConfig` once per activation health check instead
        // of rebuilding TLS configs on every 250 ms poll iteration.
        let mut cached_target = self.current_target().ok();
        while Instant::now() < deadline {
            let target_res = match cached_target.as_ref() {
                Some(t) => Ok(t),
                None => match self.current_target() {
                    Ok(t) => Ok(&*cached_target.insert(t)),
                    Err(e) => Err(e),
                },
            };
            match target_res.and_then(|t| self.probe_once_with_target(t)) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    last_err = err;
                    // Invalidate cached target on probe failure so profile/TLS/port changes
                    // written during service startup or upgrade are re-read on the next poll.
                    cached_target = None;
                }
            }
            std::thread::sleep(self.poll_interval);
        }
        Err(DeployError::Failed {
            message: format!("activation health check timed out: {last_err}"),
        })
    }
}

/// On-disk metadata stored in `/opt/miro-ego/releases/<commit>/release.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledReleaseMetadata {
    pub schema: String,
    pub commit: String,
    pub version: String,
    pub bundle_sha256: String,
}

/// Per-release ledger of non-preserved system/config relative paths installed into `system_root`
/// (`/opt/miro-ego/releases/<commit>/installed-assets.json`) so rollback removes release-only
/// unit drop-ins and configs cleanly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledAssetsManifest {
    pub schema: String,
    pub installed_dest_paths: Vec<String>,
}

pub(crate) struct HeldDeployLocks {
    _deploy: miro_ego_core::locks::FlockGuard,
    maintenance: Option<miro_ego_core::locks::FlockGuard>,
}

impl HeldDeployLocks {
    pub(crate) fn new(
        deploy: miro_ego_core::locks::FlockGuard,
        maintenance: miro_ego_core::locks::FlockGuard,
    ) -> Self {
        Self {
            _deploy: deploy,
            maintenance: Some(maintenance),
        }
    }

    pub(crate) fn drop_maintenance(&mut self) {
        self.maintenance = None;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionAction {
    Install,
    Rollback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionState {
    Prepared,
    Switched,
}

/// Durable crash-recovery journal stored at `/var/lib/miro-ego/install-transaction.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallTransaction {
    pub schema: String,
    pub transaction_id: String,
    pub action: TransactionAction,
    pub old_current: Option<String>,
    #[serde(default)]
    pub old_previous: Option<String>,
    pub new_current: String,
    pub state: TransactionState,
    /// When replacing the live commit in-place (`old_current == Some(new_current)`), records the
    /// basename of `releases/.<commit>.backup-<uuid>` so crash recovery restores it instead of
    /// deleting it as an orphan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_dir_name: Option<String>,
}

/// Per-subsystem dirty flags returned by [`ReleaseManager::sync_assets_between_releases`] so live
/// upgrades skip redundant `systemctl daemon-reload`, `udevadm`, `systemd-sysusers`,
/// `systemd-tmpfiles`, `nmcli`, `miro-ego-device-login`, and `systemd-journald` restarts when
/// their managed assets are byte-and-mode identical on disk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AssetSyncChanges {
    systemd_units: bool,
    sysusers: bool,
    tmpfiles: bool,
    udev_rules: bool,
    nm_conf: bool,
    journald: bool,
    device_login: bool,
}

impl AssetSyncChanges {
    const fn all() -> Self {
        Self {
            systemd_units: true,
            sysusers: true,
            tmpfiles: true,
            udev_rules: true,
            nm_conf: true,
            journald: true,
            device_login: true,
        }
    }

    fn record_dest(&mut self, dest_rel: &str) {
        if dest_rel.starts_with("usr/lib/systemd/system/")
            || dest_rel.starts_with("etc/systemd/system/")
        {
            self.systemd_units = true;
        } else if dest_rel == "usr/lib/sysusers.d/miro-ego.conf" {
            self.sysusers = true;
        } else if dest_rel == "usr/lib/tmpfiles.d/miro-ego.conf" {
            self.tmpfiles = true;
        } else if dest_rel == "etc/udev/rules.d/90-miro-ego-leds.rules" {
            self.udev_rules = true;
        } else if dest_rel.starts_with("etc/NetworkManager/conf.d/") {
            self.nm_conf = true;
        } else if dest_rel.starts_with("etc/systemd/journald.conf.d/") {
            self.journald = true;
        } else if dest_rel == "usr/local/sbin/miro-ego-device-login" {
            self.device_login = true;
        }
    }
}

/// Persisted activation failure diagnostic written at `/var/lib/miro-ego/activation-failure.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivationFailureRecord {
    pub schema: String,
    pub release_commit: String,
    pub message: String,
    pub rolled_back_to: Option<String>,
}

/// Secret-free public mirror written at `/var/lib/miro-ego/firmware-status-public.json`
/// (`root:miro-ego 0o640`) so unprivileged `miro-ego.service` can serve idle
/// `GET /api/v1/firmware` polls without socket-activating root `miro-ego-deploy.service`.
///
/// Never read as authoritative input by privileged `miro-ego-deploy`, and strictly omits
/// `idempotency` records kept inside `root:root 0o600` `/var/lib/miro-ego-deploy/firmware-task.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicFirmwareStatusMirror {
    pub schema: String,
    #[serde(default)]
    pub latest_task: Option<crate::rpc::FirmwareTaskSnapshot>,
    #[serde(default)]
    pub activation_failure: Option<ActivationFailureRecord>,
}

/// Rich deployment status returned by `status`, `install`, `rollback`, and `recover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentStatus {
    pub schema: String,
    pub installed: bool,
    pub current: Option<String>,
    pub current_version: Option<String>,
    pub previous: Option<String>,
    #[serde(default)]
    pub previous_version: Option<String>,
    pub transaction_pending: bool,
    pub activation_failure: Option<ActivationFailureRecord>,
    pub recovery_delegated: bool,
}

/// Result returned by `uninstall`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallReport {
    pub installed: bool,
    pub config_preserved: bool,
    pub state_preserved: bool,
    pub removed_assets: Vec<String>,
}

/// Paths configuration for [`ReleaseManager`] (parameterizable for hermetic tests).
#[derive(Debug, Clone)]
pub struct ReleaseManagerPaths {
    pub install_root: PathBuf,
    pub config_root: PathBuf,
    pub state_root: PathBuf,
    pub deploy_state_root: PathBuf,
    pub run_dir: PathBuf,
    pub system_root: PathBuf,
}

impl ReleaseManagerPaths {
    pub fn canonical() -> Self {
        Self {
            install_root: PathBuf::from(SYSTEM_INSTALL_ROOT),
            config_root: PathBuf::from(SYSTEM_CONFIG_DIR),
            state_root: PathBuf::from(SYSTEM_STATE_DIR),
            deploy_state_root: PathBuf::from(SYSTEM_DEPLOY_STATE_DIR),
            run_dir: PathBuf::from(SYSTEM_RUN_DIR),
            system_root: PathBuf::from("/"),
        }
    }

    pub fn for_system_root(system_root: impl Into<PathBuf>) -> Self {
        let system_root = system_root.into();
        Self {
            install_root: system_root.join("opt/miro-ego"),
            config_root: system_root.join("etc/miro-ego"),
            state_root: system_root.join("var/lib/miro-ego"),
            deploy_state_root: system_root.join("var/lib/miro-ego-deploy"),
            run_dir: system_root.join("run/miro-ego"),
            system_root,
        }
    }

    pub fn releases_dir(&self) -> PathBuf {
        self.install_root.join("releases")
    }

    pub fn transaction_file(&self) -> PathBuf {
        self.deploy_state_root.join("install-transaction.json")
    }

    pub fn activation_failure_file(&self) -> PathBuf {
        self.deploy_state_root.join("activation-failure.json")
    }

    pub fn firmware_task_file(&self) -> PathBuf {
        self.deploy_state_root.join("firmware-task.json")
    }

    pub fn firmware_public_status_file(&self) -> PathBuf {
        self.state_root.join("firmware-status-public.json")
    }

    pub fn deployment_lock_file(&self) -> PathBuf {
        self.run_dir.join(DEPLOYMENT_LOCK_NAME)
    }
}

impl Default for ReleaseManagerPaths {
    fn default() -> Self {
        Self::canonical()
    }
}

/// Pure-Rust transactional A/B release manager implementing [`FirmwareManager`].
pub struct ReleaseManager {
    paths: ReleaseManagerPaths,
    systemctl: Arc<dyn SystemctlRunner>,
    health: Arc<dyn HealthChecker>,
    offline_hook: Arc<dyn OfflinePackageHook>,
    enforce_pinned_key_in_customer_profile: bool,
    allow_downgrade: bool,
}

impl ReleaseManager {
    pub fn new(
        paths: ReleaseManagerPaths,
        systemctl: Arc<dyn SystemctlRunner>,
        health: Arc<dyn HealthChecker>,
    ) -> Self {
        Self {
            paths,
            systemctl,
            health,
            offline_hook: Arc::new(DefaultOfflinePackageHook),
            enforce_pinned_key_in_customer_profile: !cfg!(test),
            allow_downgrade: false,
        }
    }

    /// Override whether `customer` security profile installations reject binaries compiled without
    /// a pinned `MIRO_EGO_RELEASE_PUBLIC_KEY_HEX`. Production builds always enforce this (`true`).
    pub fn with_enforce_pinned_key_in_customer_profile(mut self, enforce: bool) -> Self {
        self.enforce_pinned_key_in_customer_profile = enforce;
        self
    }

    /// Explicitly allow version downgrades or same-version replays for local development/testing.
    /// Always ignored (enforced `false`) in `customer` security profile.
    pub fn with_allow_downgrade(mut self, allow: bool) -> Self {
        self.allow_downgrade = allow;
        self
    }

    pub fn with_offline_hook(mut self, hook: Arc<dyn OfflinePackageHook>) -> Self {
        self.offline_hook = hook;
        self
    }

    /// Enforce monotonic SemVer 2.0 anti-downgrade policy across online and offline installs.
    ///
    /// Fails closed if either the installed release version or `target_version` is not valid
    /// SemVer. For distinct commits, strictly requires `target_version > current_version`.
    /// For same-commit installs, rejects unless `allow_same_commit` is true AND
    /// `target_version >= current_version`.
    pub(crate) fn check_anti_downgrade(
        &self,
        target_version: &str,
        target_commit: &str,
        allow_same_commit: bool,
    ) -> DeployResult<()> {
        let Some(old_commit) = self.read_link_commit("current")? else {
            return Ok(());
        };
        let is_customer = self.is_customer_tls_configured();
        let downgrade_override = !is_customer
            && (self.allow_downgrade || env_flag_is_truthy("MIRO_EGO_ALLOW_DOWNGRADE"));
        if downgrade_override {
            return Ok(());
        }

        let same_commit = old_commit == target_commit;
        if same_commit && !allow_same_commit {
            return Err(DeployError::Blocked {
                message: format!("already_installed: commit {target_commit} is already active"),
            });
        }

        let cur_meta = self.read_release_metadata(&old_commit).map_err(|err| {
            DeployError::Blocked {
                message: format!(
                    "downgrade_rejected: cannot read active release metadata for {old_commit}: {err}"
                ),
            }
        })?;
        let Some(ordering) = compare_semver_strict(target_version, &cur_meta.version) else {
            return Err(DeployError::Blocked {
                message: format!(
                    "downgrade_rejected: unparseable semver version (current={:?}, target={:?})",
                    cur_meta.version, target_version
                ),
            });
        };

        if same_commit {
            if ordering == std::cmp::Ordering::Less {
                return Err(DeployError::Blocked {
                    message: format!(
                        "downgrade_rejected: target version {target_version} is older than installed {}",
                        cur_meta.version
                    ),
                });
            }
        } else if ordering != std::cmp::Ordering::Greater {
            return Err(DeployError::Blocked {
                message: format!(
                    "downgrade_rejected: target version {target_version} ({target_commit}) is not newer than installed {} ({old_commit})",
                    cur_meta.version
                ),
            });
        }
        Ok(())
    }

    pub fn paths(&self) -> &ReleaseManagerPaths {
        &self.paths
    }

    pub fn offline_hook(&self) -> &dyn OfflinePackageHook {
        self.offline_hook.as_ref()
    }

    /// Inspect current A/B installation status without taking mutating locks.
    pub fn status(&self) -> DeployResult<DeploymentStatus> {
        let current = self.read_link_commit("current")?;
        let previous = self.read_link_commit("previous")?;
        let current_version = match &current {
            Some(commit) => self.read_release_metadata(commit).ok().map(|m| m.version),
            None => None,
        };
        let previous_version = match &previous {
            Some(commit) => self.read_release_metadata(commit).ok().map(|m| m.version),
            None => None,
        };
        let transaction_pending = fs::symlink_metadata(self.paths.transaction_file()).is_ok();
        let activation_failure = self.read_activation_failure();
        Ok(DeploymentStatus {
            schema: FIRMWARE_STATUS_SCHEMA.to_owned(),
            installed: current.is_some(),
            current,
            current_version,
            previous,
            previous_version,
            transaction_pending,
            activation_failure,
            recovery_delegated: false,
        })
    }

    pub(crate) fn check_pinned_release_signing_key(&self) -> DeployResult<()> {
        crate::bundle::ensure_trusted_release_signing_key_enforced(
            self.enforce_pinned_key_in_customer_profile,
        )
    }

    /// Transactionally install a verified native Miro-Ego release bundle with automatic
    /// rollback if activation health checks fail.
    pub fn install(&self, bundle_path: &Path, activate: bool) -> DeployResult<DeploymentStatus> {
        self.check_pinned_release_signing_key()?;
        let mut locks = self.acquire_exclusive_locks()?;
        let preflight = verify_bundle_manifest(bundle_path)?;
        self.install_verified_with_locks(&preflight, activate, &mut locks)
    }

    /// Transactionally install an already-verified [`VerifiedBundle`] without re-hashing the
    /// bundle files on disk.
    pub fn install_verified(
        &self,
        verified: &VerifiedBundle,
        activate: bool,
    ) -> DeployResult<DeploymentStatus> {
        let mut locks = self.acquire_exclusive_locks()?;
        self.install_verified_with_locks(verified, activate, &mut locks)
    }

    /// Transactionally install an already-verified online OTA [`VerifiedBundle`] while consuming
    /// its [`StagingCleanupGuard`] (enabling zero-copy same-FS moves when staged under
    /// `releases_dir` and removing transient `.ota-*` directories before `syncfs`).
    pub fn install_ota_verified(
        &self,
        verified: &VerifiedBundle,
        ota_cleanup: StagingCleanupGuard,
        activate: bool,
    ) -> DeployResult<DeploymentStatus> {
        let mut locks = self.acquire_exclusive_locks()?;
        self.install_verified_with_locks_consuming(
            verified,
            Some(ota_cleanup),
            activate,
            &mut locks,
        )
    }

    pub(crate) fn install_verified_with_locks(
        &self,
        verified: &VerifiedBundle,
        activate: bool,
        locks: &mut HeldDeployLocks,
    ) -> DeployResult<DeploymentStatus> {
        self.install_verified_with_locks_consuming(verified, None, activate, locks)
    }

    pub(crate) fn install_verified_with_locks_consuming(
        &self,
        verified: &VerifiedBundle,
        ota_cleanup: Option<StagingCleanupGuard>,
        activate: bool,
        locks: &mut HeldDeployLocks,
    ) -> DeployResult<DeploymentStatus> {
        self.ensure_layout()?;
        let _ = self.recover_locked_preserving(Some(&verified.root), false)?;

        self.check_pinned_release_signing_key()?;

        self.offline_hook.pre_install_verify(verified)?;

        let old_current = self.read_link_commit("current")?;
        let old_previous = self.read_link_commit("previous")?;
        let new_commit = verified.commit().to_owned();
        let release_changed = old_current.as_deref() != Some(new_commit.as_str());
        let replacing_live_commit = old_current.as_deref() == Some(new_commit.as_str())
            && self.paths.releases_dir().join(&new_commit).exists();

        // Enforce monotonic anti-downgrade across BOTH online and offline installs.
        self.check_anti_downgrade(verified.version(), &new_commit, replacing_live_commit)?;

        // Single-pass staging into a private `.staging-<uuid>` directory BEFORE quiescing live
        // services so corrupt payloads never interrupt running services AND same-commit
        // replacements never double-read the bundle or move live `releases/<commit>` before
        // persisting `install-transaction.json`!
        let prepared_stage = self.prepare_staged_release_inner(verified, ota_cleanup)?;

        // DEP-03: Only quiesce running services when `activate` is true so `--no-activate`
        // offline staging never stops live services without restarting them.
        let quiesced = activate && old_current.is_some();
        if quiesced && let Err(err) = self.quiesce_services() {
            if let PreparedRelease::StagedTemp { ref stage_dir, .. } = prepared_stage {
                let _ = fs::remove_dir_all(stage_dir);
            }
            return Err(err);
        }

        let releases = self.paths.releases_dir();
        let final_dir = releases.join(&new_commit);
        let planned_backup_name = match &prepared_stage {
            PreparedRelease::StagedTemp { .. } if final_dir.exists() => Some(format!(
                ".{new_commit}.backup-{}",
                new_uuid_v4().replace('-', "")
            )),
            _ => None,
        };
        let tx = InstallTransaction {
            schema: INSTALL_TRANSACTION_SCHEMA.to_owned(),
            transaction_id: new_uuid_v4(),
            action: TransactionAction::Install,
            old_current: old_current.clone(),
            old_previous: old_previous.clone(),
            new_current: new_commit.clone(),
            state: TransactionState::Prepared,
            backup_dir_name: planned_backup_name.clone(),
        };
        // Persist `install-transaction.json` (`state: Prepared`, with `backup_dir_name`) BEFORE
        // moving `releases/<commit>` aside to `.backup-*` so power loss at any point recovers cleanly!
        if let Err(err) = self.write_transaction(&tx) {
            if let PreparedRelease::StagedTemp { ref stage_dir, .. } = prepared_stage {
                let _ = fs::remove_dir_all(stage_dir);
            }
            if quiesced {
                locks.drop_maintenance();
                let _ = self.start_services(false);
            }
            return Err(err);
        }

        let (release_dir, backup_dir) =
            match self.promote_prepared_release(prepared_stage, planned_backup_name.as_deref()) {
                Ok(pair) => pair,
                Err(err) => {
                    let _ = fs::remove_file(self.paths.transaction_file());
                    let _ = fsync_directory(&self.paths.deploy_state_root);
                    if quiesced {
                        locks.drop_maintenance();
                        let _ = self.start_services(false);
                    }
                    return Err(err);
                }
            };

        let old_release_dir = if release_changed {
            old_current
                .as_ref()
                .map(|old| self.paths.releases_dir().join(old))
        } else {
            backup_dir.clone()
        };

        let switch_res = (|| -> DeployResult<AssetSyncChanges> {
            let raw_changes =
                self.sync_assets_between_releases(old_release_dir.as_deref(), &release_dir)?;
            let effective_changes = if old_current.is_some() {
                raw_changes
            } else {
                AssetSyncChanges::all()
            };
            if effective_changes.systemd_units {
                self.systemctl.run_systemctl(&["daemon-reload"])?;
            }
            self.bootstrap_system_for(&effective_changes)?;
            if release_changed {
                self.switch_current_for_transaction(&tx)?;
            } else {
                let _ = self.read_release_metadata(&tx.new_current)?;
                let mut switched = tx.clone();
                switched.state = TransactionState::Switched;
                self.write_transaction(&switched)?;
            }
            Ok(effective_changes)
        })();

        let effective_changes = match switch_res {
            Ok(changes) => changes,
            Err(err) => {
                // Collect `installed-assets.json` of the failed replacement BEFORE deleting it so
                // newly added drop-ins/units are cleaned up on rollback (`DEP-08`).
                let failed_assets = self.collect_release_owned_assets(&release_dir);
                if let Some(bak) = backup_dir {
                    let _ = fs::remove_dir_all(&release_dir);
                    let _ = fs::rename(&bak, &release_dir);
                    let _ = fsync_directory(&self.paths.releases_dir());
                }
                if let Some(old) = &old_current {
                    let old_dir = self.paths.releases_dir().join(old);
                    let _ = self.sync_assets_removing_stale(&failed_assets, &old_dir);
                }
                let _ =
                    self.revert_to_previous_links(old_current.as_deref(), old_previous.as_deref());
                if quiesced {
                    locks.drop_maintenance();
                    let _ = self.systemctl.run_systemctl(&["daemon-reload"]);
                    let _ = self.bootstrap_system();
                    let _ = self.start_services(false);
                }
                return Err(err);
            }
        };

        let committed_previous = if release_changed {
            old_current.as_deref()
        } else {
            old_previous.as_deref()
        };

        // Drop `maintenance.lock` BEFORE starting services while STILL holding `deployment.lock`,
        // so the newly started `miro-ego.service` daemon's `recover_on_startup()` never collides
        // with `503 maintenance_busy`!
        locks.drop_maintenance();

        if activate {
            self.activate_or_rollback(
                old_current.as_deref(),
                old_previous.as_deref(),
                committed_previous,
                &new_commit,
                backup_dir.as_deref(),
                effective_changes.journald,
            )?;
        } else {
            self.finalize_verified_switch(&new_commit, committed_previous)?;
            if let Some(bak) = backup_dir {
                let _ = fs::remove_dir_all(bak);
                let _ = fsync_directory(&self.paths.releases_dir());
            }
        }

        self.status()
    }

    /// Transactionally roll back `current` to `previous`, restoring previous release's unit assets.
    pub fn rollback(&self, activate: bool) -> DeployResult<DeploymentStatus> {
        let mut locks = self.acquire_exclusive_locks()?;
        self.rollback_with_locks(activate, &mut locks)
    }

    pub(crate) fn rollback_with_locks(
        &self,
        activate: bool,
        locks: &mut HeldDeployLocks,
    ) -> DeployResult<DeploymentStatus> {
        self.ensure_layout()?;
        let _ = self.recover_locked()?;

        let Some(current) = self.read_link_commit("current")? else {
            return Err(DeployError::Blocked {
                message: "rollback_unavailable: no active release installed".to_owned(),
            });
        };
        let Some(previous) = self.read_link_commit("previous")? else {
            return Err(DeployError::Blocked {
                message: "rollback_unavailable: no previous release available".to_owned(),
            });
        };
        let _ = self.read_release_metadata(&previous)?;

        // DEP-03: Only quiesce running services when `activate` is true so `--no-activate`
        // rollback never stops live services without restarting them.
        let quiesced = activate;
        if quiesced {
            self.quiesce_services()?;
        }
        let tx = InstallTransaction {
            schema: INSTALL_TRANSACTION_SCHEMA.to_owned(),
            transaction_id: new_uuid_v4(),
            action: TransactionAction::Rollback,
            old_current: Some(current.clone()),
            old_previous: Some(previous.clone()),
            new_current: previous.clone(),
            state: TransactionState::Prepared,
            backup_dir_name: None,
        };
        if let Err(err) = self.write_transaction(&tx) {
            if quiesced {
                locks.drop_maintenance();
                let _ = self.start_services(false);
            }
            return Err(err);
        }

        let cur_dir = self.paths.releases_dir().join(&current);
        let prev_dir = self.paths.releases_dir().join(&previous);
        let switch_res = (|| -> DeployResult<()> {
            self.sync_assets_between_releases(Some(&cur_dir), &prev_dir)?;
            self.systemctl.run_systemctl(&["daemon-reload"])?;
            self.bootstrap_system()?;
            self.switch_current_for_transaction(&tx)?;
            Ok(())
        })();

        if let Err(err) = switch_res {
            let _ = self.sync_assets_between_releases(Some(&prev_dir), &cur_dir);
            let _ = self.revert_to_previous_links(Some(&current), Some(&previous));
            if quiesced {
                locks.drop_maintenance();
                let _ = self.systemctl.run_systemctl(&["daemon-reload"]);
                let _ = self.bootstrap_system();
                let _ = self.start_services(false);
            }
            return Err(err);
        }

        // Drop `maintenance.lock` BEFORE starting services while STILL holding `deployment.lock`.
        locks.drop_maintenance();

        let committed_previous = (current != previous).then_some(current.as_str());
        if activate {
            self.activate_or_rollback(
                Some(&current),
                Some(&previous),
                committed_previous,
                &previous,
                None,
                true,
            )?;
        } else {
            self.finalize_verified_switch(&previous, committed_previous)?;
        }

        self.status()
    }

    /// Recover any interrupted install/rollback transaction (used on boot by `miro-ego-recover.service`).
    pub fn recover(&self, service_start: bool) -> DeployResult<DeploymentStatus> {
        match acquire_flock(self.paths.deployment_lock_file(), LockMode::Exclusive, true) {
            Ok(_deploy_guard) => {
                self.ensure_layout()?;
                self.recover_locked()
            }
            Err(miro_ego_core::CoreError::LockBusy { .. }) if service_start => {
                // During activation (`start_services(true)`), `miro-ego-deploy` holds
                // `deployment.lock` exclusively while `install-transaction.json` is in `Switched`
                // state awaiting post-activation health verification. Delegate cleanly instead
                // of fighting the active upgrade or prematurely rolling back!
                if let Some(tx) = self.read_transaction()? {
                    if tx.state != TransactionState::Switched {
                        return Err(DeployError::Blocked {
                            message: "deployment_busy: release transaction is uncommitted"
                                .to_owned(),
                        });
                    }
                }
                let Some(current) = self.read_link_commit("current")? else {
                    return Err(DeployError::Blocked {
                        message: "deployment_busy: no committed release available".to_owned(),
                    });
                };
                let _ = self.read_release_metadata(&current)?;
                let mut st = self.status()?;
                st.recovery_delegated = true;
                Ok(st)
            }
            Err(miro_ego_core::CoreError::LockBusy { message }) => {
                Err(DeployError::Blocked { message })
            }
            Err(err) => Err(DeployError::Core(err)),
        }
    }

    /// Uninstall Miro-Ego binaries and managed systemd/script assets while cleanly preserving
    /// `/etc/miro-ego/**`, `/var/lib/miro-ego/**`, and operator-owned config files.
    pub fn uninstall(&self) -> DeployResult<UninstallReport> {
        let _locks = self.acquire_exclusive_locks()?;
        self.deactivate_units(true)?;

        let mut extra_tracked_assets = HashSet::new();
        if let Ok(entries) = fs::read_dir(self.paths.releases_dir()) {
            for entry in entries.filter_map(Result::ok) {
                let rel_dir = entry.path();
                for dest in self.collect_release_owned_assets(&rel_dir) {
                    extra_tracked_assets.insert(dest);
                }
            }
        }

        if fs::symlink_metadata(&self.paths.install_root)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false)
        {
            fs::remove_dir_all(&self.paths.install_root).map_err(|err| DeployError::Failed {
                message: format!(
                    "failed removing install root {}: {err}",
                    self.paths.install_root.display()
                ),
            })?;
        }
        let _ = fs::remove_file(self.paths.transaction_file());

        let mut removed_assets = Vec::new();
        let mut removed_set = HashSet::new();
        for asset in DEPLOYMENT_ASSETS {
            if asset.preserve_if_exists {
                continue;
            }
            let target = self.paths.system_root.join(asset.dest_relative);
            if fs::symlink_metadata(&target).is_ok() {
                fs::remove_file(&target).map_err(|err| DeployError::Failed {
                    message: format!("failed removing asset {}: {err}", target.display()),
                })?;
                self.cleanup_empty_dropin_parent(&target);
                removed_set.insert(asset.dest_relative.to_owned());
                removed_assets.push(asset.dest_relative.to_owned());
            }
        }
        let mut sorted_extra: Vec<String> = extra_tracked_assets.into_iter().collect();
        sorted_extra.sort();
        for dest_rel in sorted_extra {
            if removed_set.contains(&dest_rel) || is_preserved_dest_relative(&dest_rel) {
                continue;
            }
            let target = self.paths.system_root.join(&dest_rel);
            if fs::symlink_metadata(&target).is_ok() {
                fs::remove_file(&target).map_err(|err| DeployError::Failed {
                    message: format!("failed removing asset {}: {err}", target.display()),
                })?;
                self.cleanup_empty_dropin_parent(&target);
                removed_assets.push(dest_rel);
            }
        }
        let _ = fs::remove_file(self.paths.run_dir.join("network-control.sock"));
        let _ = fs::remove_file(self.paths.run_dir.join("deploy-control.sock"));
        self.systemctl.run_systemctl(&["daemon-reload"])?;

        Ok(UninstallReport {
            installed: false,
            config_preserved: true,
            state_preserved: true,
            removed_assets,
        })
    }

    fn recover_locked(&self) -> DeployResult<DeploymentStatus> {
        self.recover_locked_preserving(None, true)
    }

    fn recover_locked_preserving(
        &self,
        preserve_ota_path: Option<&Path>,
        ensure_watchdog_enabled: bool,
    ) -> DeployResult<DeploymentStatus> {
        self.ensure_service_ownership_if_root()?;
        let mut assets_restored = false;
        let mut tx_recovered = false;
        if let Some(tx) = self.read_transaction()? {
            tx_recovered = true;
            let new_dir = self.paths.releases_dir().join(&tx.new_current);
            match tx.action {
                TransactionAction::Install => {
                    // An uncommitted `Install` transaction on disk (`Prepared` or `Switched`)
                    // never completed post-activation health verification: always revert safely
                    // back to `old_current` + `old_previous`!
                    // If this was a same-commit in-place replacement (`old_current == new_current`)
                    // with a recorded `.backup-*` directory, restore the backup directory BEFORE
                    // syncing assets or sweeping orphaned `.backup-*` entries!
                    if let Some(old) = &tx.old_current {
                        let old_dir = self.paths.releases_dir().join(old);
                        let mut failed_same_commit_assets: Option<HashSet<String>> = None;
                        if old == &tx.new_current
                            && let Some(bak_name) = tx.backup_dir_name.as_deref().filter(|n| {
                                n.starts_with('.')
                                    && n.contains(".backup-")
                                    && !n.contains('/')
                                    && !n.contains('\\')
                            })
                        {
                            let bak_path = self.paths.releases_dir().join(bak_name);
                            if bak_path.is_dir() {
                                // Collect failed replacement's installed-assets ledger BEFORE
                                // removing `old_dir` so newly added drop-ins are removed cleanly.
                                failed_same_commit_assets =
                                    Some(self.collect_release_owned_assets(&old_dir));
                                let _ = fs::remove_dir_all(&old_dir);
                                fs::rename(&bak_path, &old_dir).map_err(|err| {
                                    DeployError::Failed {
                                        message: format!(
                                            "failed restoring same-commit backup {} -> {}: {err}",
                                            bak_path.display(),
                                            old_dir.display()
                                        ),
                                    }
                                })?;
                                let _ = fsync_directory(&self.paths.releases_dir());
                            }
                        }
                        if self.release_is_complete(old) {
                            if let Some(failed_assets) = failed_same_commit_assets {
                                self.sync_assets_removing_stale(&failed_assets, &old_dir)?;
                            } else {
                                self.sync_assets_between_releases(
                                    Some(new_dir.as_path()),
                                    &old_dir,
                                )?;
                            }
                            assets_restored = true;
                            self.revert_to_previous_links(
                                Some(old.as_str()),
                                tx.old_previous.as_deref(),
                            )?;
                        } else {
                            self.revert_to_previous_links(None, tx.old_previous.as_deref())?;
                        }
                    } else {
                        self.revert_to_previous_links(None, tx.old_previous.as_deref())?;
                    }
                }
                TransactionAction::Rollback => {
                    let old_dir = tx
                        .old_current
                        .as_ref()
                        .map(|old| self.paths.releases_dir().join(old));
                    if self.release_is_complete(&tx.new_current) {
                        self.sync_assets_between_releases(old_dir.as_deref(), &new_dir)?;
                        assets_restored = true;
                        let next_prev = tx
                            .old_current
                            .as_deref()
                            .filter(|&o| o != tx.new_current.as_str());
                        self.switch_current_for_transaction(&tx)?;
                        self.finalize_verified_switch(&tx.new_current, next_prev)?;
                    } else if let Some(old) = &tx.old_current {
                        let fallback_old_dir = self.paths.releases_dir().join(old);
                        if self.release_is_complete(old) {
                            self.sync_assets_between_releases(Some(&new_dir), &fallback_old_dir)?;
                            assets_restored = true;
                        }
                        self.revert_to_previous_links(
                            Some(old.as_str()),
                            tx.old_previous.as_deref(),
                        )?;
                    } else {
                        self.revert_to_previous_links(None, tx.old_previous.as_deref())?;
                    }
                }
            }
        }

        // Defense-in-depth (`DEP-08`): if `current` is dangling/incomplete without a transaction
        // file on disk but a complete `.<current>.backup-*` directory exists, restore it BEFORE
        // sweeping orphaned `.backup-*` directories.
        if let Ok(Some(cur_commit)) = self.read_link_commit("current")
            && !self.release_is_complete(&cur_commit)
        {
            let prefix = format!(".{cur_commit}.backup-");
            if let Ok(entries) = fs::read_dir(self.paths.releases_dir()) {
                for entry in entries.filter_map(Result::ok) {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !name.starts_with(&prefix) {
                        continue;
                    }
                    let bak_path = entry.path();
                    if fs::symlink_metadata(&bak_path)
                        .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
                        .unwrap_or(false)
                        && bak_path.join("release.json").is_file()
                        && bak_path.join("bin/miro-ego").is_file()
                        && bak_path.join("bin/miro-ego-encoder").is_file()
                    {
                        let cur_dir = self.paths.releases_dir().join(&cur_commit);
                        let failed_assets = self.collect_release_owned_assets(&cur_dir);
                        let _ = fs::remove_dir_all(&cur_dir);
                        if fs::rename(&bak_path, &cur_dir).is_ok() {
                            let _ = fsync_directory(&self.paths.releases_dir());
                            let _ = self.sync_assets_removing_stale(&failed_assets, &cur_dir);
                            assets_restored = true;
                        }
                        break;
                    }
                }
            }
        }

        if assets_restored {
            let _ = self.systemctl.run_systemctl(&["daemon-reload"]);
            let _ = self.bootstrap_system();
        }
        // DEP-04: Ensure the Wi-Fi watchdog timer stays enabled after boot recovery or
        // crash-transaction recovery whenever an active release and timer unit exist.
        if (ensure_watchdog_enabled || assets_restored || tx_recovered)
            && self.read_link_commit("current").ok().flatten().is_some()
            && self.unit_exists(WATCHDOG_TIMER_UNIT).unwrap_or(false)
        {
            let _ = self
                .systemctl
                .run_systemctl(&["enable", "--now", WATCHDOG_TIMER_UNIT]);
        }

        // Remove any orphaned staging or backup directories left by crashed installs.
        if let Ok(entries) = fs::read_dir(self.paths.releases_dir()) {
            for entry in entries.filter_map(Result::ok) {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.')
                    && (name.contains(".staging-") || name.contains(".backup-"))
                {
                    let path = entry.path();
                    if fs::symlink_metadata(&path)
                        .map(|m| m.file_type().is_dir())
                        .unwrap_or(false)
                    {
                        let _ = fs::remove_dir_all(&path);
                    }
                }
            }
        }

        // Sweep any stale `.ota-*` directories left by killed/crashed OTA workers (`DEP-09`,
        // `R2-DEP-05`), preserving the active OTA bundle directory when called during
        // `install_verified_with_locks`.
        sweep_stale_ota_staging_dirs_except(&self.paths.releases_dir(), preserve_ota_path);
        sweep_stale_ota_staging_dirs_except(&self.paths.deploy_state_root, preserve_ota_path);
        let data_updates = self.paths.system_root.join("data/updates");
        if self.paths.system_root != Path::new("/")
            || crate::ota::verify_updates_root_mounted(&data_updates).is_ok()
        {
            sweep_stale_ota_staging_dirs_except(&data_updates, preserve_ota_path);
        }

        self.sync_public_firmware_status(None);
        self.status()
    }

    fn activate_or_rollback(
        &self,
        old_current: Option<&str>,
        old_previous: Option<&str>,
        committed_previous: Option<&str>,
        new_current: &str,
        backup_dir: Option<&Path>,
        restart_journald: bool,
    ) -> DeployResult<()> {
        match self.start_services_with_journald(true, restart_journald) {
            Ok(()) => {
                self.finalize_verified_switch(new_current, committed_previous)?;
                if let Some(bak) = backup_dir {
                    let _ = fs::remove_dir_all(bak);
                    let _ = fsync_directory(&self.paths.releases_dir());
                }
                let _ = fs::remove_file(self.paths.activation_failure_file());
                self.sync_public_firmware_status(None);
                Ok(())
            }
            Err(activation_err) => {
                let release_changed = old_current != Some(new_current);
                let rolled_back_to = if release_changed || backup_dir.is_some() {
                    old_current.map(str::to_owned)
                } else {
                    None
                };

                // Record failure diagnostic (best-effort so it never blocks rollback).
                let _ = self.record_activation_failure(
                    new_current,
                    &activation_err.to_string(),
                    rolled_back_to.clone(),
                );

                let rollback_result: DeployResult<()> = if let Some(old) = old_current {
                    if release_changed {
                        let failed_dir = self.paths.releases_dir().join(new_current);
                        let failed_assets = self.collect_release_owned_assets(&failed_dir);
                        self.restore_previous_release_with_stale_assets(
                            &failed_assets,
                            old,
                            old_previous,
                        )
                    } else if let Some(bak) = backup_dir {
                        let target_dir = self.paths.releases_dir().join(old);
                        // Collect failed replacement's installed-assets ledger BEFORE removing
                        // `target_dir` so newly introduced drop-ins/units are removed (`DEP-08`).
                        let failed_assets = self.collect_release_owned_assets(&target_dir);
                        let _ = fs::remove_dir_all(&target_dir);
                        match fs::rename(bak, &target_dir) {
                            Ok(()) => {
                                let _ = fsync_directory(&self.paths.releases_dir());
                                self.restore_previous_release_with_stale_assets(
                                    &failed_assets,
                                    old,
                                    old_previous,
                                )
                            }
                            Err(err) => Err(DeployError::Failed {
                                message: format!(
                                    "failed restoring backup release {}: {err}",
                                    target_dir.display()
                                ),
                            }),
                        }
                    } else {
                        let deact = self.deactivate_units(false);
                        let rev = self.revert_to_previous_links(Some(old), old_previous);
                        deact.and(rev)
                    }
                } else {
                    let deact = self.deactivate_units(false);
                    let failed_dir = self.paths.releases_dir().join(new_current);
                    for rel_dest in self.collect_release_owned_assets(&failed_dir) {
                        if !is_preserved_dest_relative(&rel_dest) {
                            let target = self.paths.system_root.join(&rel_dest);
                            let _ = fs::remove_file(&target);
                            self.cleanup_empty_dropin_parent(&target);
                        }
                    }
                    let rev = self.revert_to_previous_links(None, old_previous);
                    deact.and(rev)
                };

                if let Err(rb_err) = rollback_result {
                    return Err(DeployError::Failed {
                        message: format!(
                            "activation of {new_current} failed ({activation_err}) and automatic rollback failed ({rb_err})"
                        ),
                    });
                }

                Err(DeployError::Failed {
                    message: match rolled_back_to {
                        Some(old) => format!(
                            "activation of {new_current} failed ({activation_err}); automatically rolled back to {old}"
                        ),
                        None => format!(
                            "activation of {new_current} failed ({activation_err}); deactivated units"
                        ),
                    },
                })
            }
        }
    }

    fn restore_previous_release_with_stale_assets(
        &self,
        failed_assets: &HashSet<String>,
        old_current: &str,
        old_previous: Option<&str>,
    ) -> DeployResult<()> {
        // DEP-05: Quiescing during automatic rollback MUST be best-effort so a broken unit shipped
        // by the failed candidate release can never abort asset restoration or symlink reversion.
        self.quiesce_services_best_effort();
        let old_dir = self.paths.releases_dir().join(old_current);
        self.sync_assets_removing_stale(failed_assets, &old_dir)?;
        self.revert_to_previous_links(Some(old_current), old_previous)?;
        self.systemctl.run_systemctl(&["daemon-reload"])?;
        self.bootstrap_system()?;
        self.start_services(false)?;
        Ok(())
    }

    #[cfg(test)]
    fn prepare_staged_release(&self, verified: &VerifiedBundle) -> DeployResult<PreparedRelease> {
        self.prepare_staged_release_inner(verified, None)
    }

    fn prepare_staged_release_inner(
        &self,
        verified: &VerifiedBundle,
        mut ota_cleanup: Option<StagingCleanupGuard>,
    ) -> DeployResult<PreparedRelease> {
        let releases = self.paths.releases_dir();
        let final_dir = releases.join(verified.commit());
        if final_dir.exists() && self.release_is_complete(verified.commit()) {
            if let Ok(meta) = self.read_release_metadata(verified.commit()) {
                if meta.bundle_sha256 == verified.manifest_sha256 {
                    if !verified.payloads_verified() {
                        let _ = verify_bundle_dir(&verified.root)?;
                    }
                    drop(ota_cleanup.take());
                    return Ok(PreparedRelease::ReuseExisting(final_dir));
                }
            }
        }

        let same_fs = match (
            fs::symlink_metadata(&verified.root),
            fs::symlink_metadata(&releases),
        ) {
            (Ok(src_meta), Ok(dst_meta)) => src_meta.dev() == dst_meta.dev(),
            _ => false,
        };
        let consume_verified_ota = verified.payloads_verified() && ota_cleanup.is_some();
        let required_space = if consume_verified_ota && same_fs {
            MIN_OTA_FREE_SPACE_MARGIN_BYTES
        } else {
            verified
                .total_bytes
                .saturating_add(MIN_OTA_FREE_SPACE_MARGIN_BYTES)
        };
        check_filesystem_free_space(&releases, required_space, "releases directory")?;

        let stage_dir = releases.join(format!(
            ".{}.staging-{}",
            verified.commit(),
            new_uuid_v4().replace('-', "")
        ));
        create_dir_with_mode(&stage_dir, 0o755)?;

        let stage_res = (|| -> DeployResult<()> {
            let mut created_subdirs = HashSet::<PathBuf>::new();
            for entry in verified.all_entries() {
                let rel = Path::new(&entry.path);
                let dst = stage_dir.join(&entry.path);
                if let Some(parent) = dst.parent() {
                    ensure_dir_tree_mode(parent, &stage_dir, 0o755)?;
                    created_subdirs.insert(parent.to_path_buf());
                }
                let is_binary = entry.path.starts_with("bin/");
                let mode = staged_mode_for_bundle_entry(entry, is_binary);
                if consume_verified_ota {
                    let _ = stage_verified_ota_file_direct(
                        &verified.root,
                        rel,
                        &dst,
                        mode,
                        entry.bytes,
                        same_fs,
                    )?;
                } else {
                    let _ = copy_and_verify_into_staging_direct(
                        &verified.root,
                        rel,
                        &dst,
                        mode,
                        Some(entry.bytes),
                        &entry.sha256,
                        is_binary,
                    )?;
                }
            }

            let meta = InstalledReleaseMetadata {
                schema: RELEASE_METADATA_SCHEMA.to_owned(),
                commit: verified.commit().to_owned(),
                version: verified.version().to_owned(),
                bundle_sha256: verified.manifest_sha256.clone(),
            };
            let mut meta_bytes =
                serde_json::to_vec_pretty(&meta).map_err(|err| DeployError::Failed {
                    message: format!("failed serializing release.json: {err}"),
                })?;
            meta_bytes.push(b'\n');
            write_bytes_atomic(&stage_dir.join("release.json"), &meta_bytes, 0o644, false)
                .map_err(|err| DeployError::Failed {
                    message: format!("failed writing release.json: {err}"),
                })?;

            // Remove temporary `.ota-*` staging tree BEFORE `syncfs_fd()` so the rootfs sync
            // barrier does not flush dirty pages belonging to transient OTA metadata/files
            // that are immediately deleted (`R2-DEP-05`).
            drop(ota_cleanup.take());

            // Single batched durability barrier (`DEP-18`) instead of ~70 per-file ext4 fsyncs.
            let stage_fd = open_directory_safe(&stage_dir).map_err(|err| DeployError::Failed {
                message: format!(
                    "failed opening staged release dir {} for sync: {err}",
                    stage_dir.display()
                ),
            })?;
            if let Err(sync_err) = syncfs_fd(stage_fd.as_raw_fd()) {
                let unsupported = matches!(
                    sync_err.raw_os_error(),
                    Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL)
                );
                if !unsupported {
                    return Err(DeployError::Failed {
                        message: format!(
                            "failed syncing staged release filesystem {}: {sync_err}",
                            stage_dir.display()
                        ),
                    });
                }
                for dir in &created_subdirs {
                    let _ = fsync_directory(dir);
                }
            }
            let _ = fsync_directory(&stage_dir);
            Ok(())
        })();

        match stage_res {
            Ok(()) => Ok(PreparedRelease::StagedTemp {
                stage_dir,
                final_dir,
            }),
            Err(err) => {
                let _ = fs::remove_dir_all(&stage_dir);
                Err(err)
            }
        }
    }

    fn promote_prepared_release(
        &self,
        prepared: PreparedRelease,
        backup_dir_name: Option<&str>,
    ) -> DeployResult<(PathBuf, Option<PathBuf>)> {
        match prepared {
            PreparedRelease::ReuseExisting(final_dir) => Ok((final_dir, None)),
            PreparedRelease::StagedTemp {
                stage_dir,
                final_dir,
            } => {
                let releases = self.paths.releases_dir();
                let mut backup: Option<PathBuf> = None;
                if final_dir.exists() {
                    let bak = match backup_dir_name {
                        Some(name) => releases.join(name),
                        None => releases.join(format!(
                            ".{}.backup-{}",
                            final_dir
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("release"),
                            new_uuid_v4().replace('-', "")
                        )),
                    };
                    if let Err(err) = fs::rename(&final_dir, &bak) {
                        let _ = fs::remove_dir_all(&stage_dir);
                        return Err(DeployError::Failed {
                            message: format!("failed moving previous release aside: {err}"),
                        });
                    }
                    backup = Some(bak);
                }
                if let Err(err) = fs::rename(&stage_dir, &final_dir) {
                    if let Some(bak) = backup {
                        let _ = fs::rename(bak, &final_dir);
                    }
                    let _ = fs::remove_dir_all(&stage_dir);
                    return Err(DeployError::Failed {
                        message: format!("failed promoting staged release: {err}"),
                    });
                }
                let _ = fsync_directory(&releases);
                Ok((final_dir, backup))
            }
        }
    }

    #[cfg(test)]
    fn stage_release(&self, verified: &VerifiedBundle) -> DeployResult<(PathBuf, Option<PathBuf>)> {
        let prepared = self.prepare_staged_release(verified)?;
        self.promote_prepared_release(prepared, None)
    }

    /// Synchronize system/config assets when switching from `from_release_dir` to `to_release_dir`,
    /// installing `to_release_dir` assets (including dynamic Avahi rendering when `device.json`
    /// exists) and removing any non-preserved unit drop-ins or configs introduced only by
    /// `from_release_dir`.
    fn sync_assets_between_releases(
        &self,
        from_release_dir: Option<&Path>,
        to_release_dir: &Path,
    ) -> DeployResult<AssetSyncChanges> {
        let from_assets = match from_release_dir {
            Some(dir) => self.collect_release_owned_assets(dir),
            None => HashSet::new(),
        };
        self.sync_assets_removing_stale(&from_assets, to_release_dir)
    }

    fn sync_assets_removing_stale(
        &self,
        from_assets: &HashSet<String>,
        to_release_dir: &Path,
    ) -> DeployResult<AssetSyncChanges> {
        let (to_installed, mut changes) = self.install_assets_from_release(to_release_dir)?;
        let to_set: HashSet<String> = to_installed.into_iter().collect();

        for stale_rel in from_assets {
            if to_set.contains(stale_rel) || is_preserved_dest_relative(stale_rel) {
                continue;
            }
            let target = self.paths.system_root.join(stale_rel);
            if fs::symlink_metadata(&target).is_ok() {
                fs::remove_file(&target).map_err(|err| DeployError::Failed {
                    message: format!(
                        "failed removing rolled-back release asset {}: {err}",
                        target.display()
                    ),
                })?;
                changes.record_dest(stale_rel);
                self.cleanup_empty_dropin_parent(&target);
            }
        }
        Ok(changes)
    }

    fn cleanup_empty_dropin_parent(&self, removed_file: &Path) {
        let Some(parent) = removed_file.parent() else {
            return;
        };
        if parent == self.paths.system_root {
            return;
        }
        let is_dropin_dir = parent
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name.ends_with(".d"));
        if is_dropin_dir {
            let _ = fs::remove_dir(parent);
        }
        if let Some(grand) = parent.parent() {
            let _ = fsync_directory(grand);
        }
    }

    fn collect_release_owned_assets(&self, release_dir: &Path) -> HashSet<String> {
        let mut owned = HashSet::new();
        let ledger_path = release_dir.join(INSTALLED_ASSETS_FILENAME);
        if let Ok(manifest) =
            read_bounded_json::<InstalledAssetsManifest>(&ledger_path, MAX_DEPLOY_JSON_BYTES, 8)
        {
            if manifest.schema == INSTALLED_ASSETS_SCHEMA {
                for rel in manifest.installed_dest_paths {
                    if !is_preserved_dest_relative(&rel) {
                        owned.insert(rel);
                    }
                }
            }
        }
        for (_, dest_rel, preserve) in discover_release_asset_mappings(release_dir) {
            if !preserve {
                owned.insert(dest_rel);
            }
        }
        owned
    }

    fn write_installed_assets_ledger(
        &self,
        release_dir: &Path,
        installed_dest_paths: &[String],
    ) -> DeployResult<()> {
        if !release_dir.is_dir() {
            return Ok(());
        }
        let ledger = InstalledAssetsManifest {
            schema: INSTALLED_ASSETS_SCHEMA.to_owned(),
            installed_dest_paths: installed_dest_paths.to_vec(),
        };
        let mut raw = serde_json::to_vec_pretty(&ledger).map_err(|err| DeployError::Failed {
            message: format!("failed serializing {INSTALLED_ASSETS_FILENAME}: {err}"),
        })?;
        raw.push(b'\n');
        write_bytes_atomic(
            &release_dir.join(INSTALLED_ASSETS_FILENAME),
            &raw,
            0o644,
            true,
        )
        .map_err(|err| DeployError::Failed {
            message: format!("failed writing {INSTALLED_ASSETS_FILENAME}: {err}"),
        })
    }

    /// Install systemd units, drop-ins, and scripts from `<release>/deploy/miro-ego/` with explicit
    /// `0755`/`0700`/`0644` permissions (immune to `UMask=0077`), dynamically rendering
    /// `/etc/avahi/services/miro-ego.service` when `device.json` exists in `config_root`.
    fn install_assets_from_release(
        &self,
        release_dir: &Path,
    ) -> DeployResult<(Vec<String>, AssetSyncChanges)> {
        let deploy_dir = release_dir.join("deploy/miro-ego");
        let dynamic_avahi = self.render_dynamic_avahi_from_device_config();
        let mut installed_dest_paths: Vec<String> = Vec::new();
        let mut seen_dest: HashSet<String> = HashSet::new();
        let mut changes = AssetSyncChanges::default();

        if deploy_dir.is_dir() {
            let customer_tls = self.is_customer_tls_configured();

            for asset in DEPLOYMENT_ASSETS {
                if asset.source_name == "miro-ego.avahi" && dynamic_avahi.is_some() {
                    continue;
                }
                let source_name = if asset.source_name == "miro-ego.avahi" && customer_tls {
                    let customer_candidate = deploy_dir.join("miro-ego-customer.avahi");
                    if customer_candidate.is_file() {
                        "miro-ego-customer.avahi"
                    } else {
                        asset.source_name
                    }
                } else {
                    asset.source_name
                };

                let src_path = deploy_dir.join(source_name);
                if !src_path.is_file() {
                    continue;
                }
                let dest_path = self.paths.system_root.join(asset.dest_relative);
                if asset.preserve_if_exists && fs::symlink_metadata(&dest_path).is_ok() {
                    continue;
                }

                let changed = self.write_system_asset(
                    &dest_path,
                    &fs::read(&src_path).map_err(|err| DeployError::Failed {
                        message: format!("failed reading release asset {source_name}: {err}"),
                    })?,
                    asset.mode,
                )?;
                if changed {
                    changes.record_dest(asset.dest_relative);
                }

                if !asset.preserve_if_exists && seen_dest.insert(asset.dest_relative.to_owned()) {
                    installed_dest_paths.push(asset.dest_relative.to_owned());
                }
            }

            // Also install any additional systemd drop-ins (`<unit>.d/<name>.conf`) or extra
            // `miro-ego-*.{service,socket,timer,path,target}` units shipped in this release.
            for (src_path, dest_rel, preserve) in discover_extra_release_assets(&deploy_dir) {
                if seen_dest.contains(&dest_rel) {
                    continue;
                }
                let dest_path = self.paths.system_root.join(&dest_rel);
                if preserve && fs::symlink_metadata(&dest_path).is_ok() {
                    continue;
                }
                let payload = fs::read(&src_path).map_err(|err| DeployError::Failed {
                    message: format!(
                        "failed reading extra release asset {}: {err}",
                        src_path.display()
                    ),
                })?;
                if self.write_system_asset(&dest_path, &payload, 0o644)? {
                    changes.record_dest(&dest_rel);
                }
                if !preserve && seen_dest.insert(dest_rel.clone()) {
                    installed_dest_paths.push(dest_rel);
                }
            }
        }

        if let Some(avahi_xml) = dynamic_avahi {
            let avahi_rel = "etc/avahi/services/miro-ego.service";
            let avahi_dest = self.paths.system_root.join(avahi_rel);
            if self.write_system_asset(&avahi_dest, &avahi_xml, 0o644)? {
                changes.record_dest(avahi_rel);
            }
            if seen_dest.insert(avahi_rel.to_owned()) {
                installed_dest_paths.push(avahi_rel.to_owned());
            }
        }

        installed_dest_paths.sort();
        let _ = self.write_installed_assets_ledger(release_dir, &installed_dest_paths);
        Ok((installed_dest_paths, changes))
    }

    fn write_system_asset(
        &self,
        dest_path: &Path,
        payload: &[u8],
        mode: u32,
    ) -> DeployResult<bool> {
        if let Some(parent) = dest_path.parent() {
            let dir_mode = if parent == self.paths.system_root.join("etc/miro-ego") {
                0o750
            } else {
                0o755
            };
            ensure_dir_tree_mode(parent, &self.paths.system_root, dir_mode)?;
        }
        // Skip rewriting + fsyncing unchanged system assets on live upgrades (saves ~50+ ext4
        // fsync barriers when unit files, rules, and scripts are byte-and-mode identical).
        if let Ok(meta) = fs::symlink_metadata(dest_path)
            && meta.file_type().is_file()
            && (meta.permissions().mode() & 0o7777) == (mode & 0o7777)
            && meta.len() == payload.len() as u64
            && fs::read(dest_path).ok().as_deref() == Some(payload)
        {
            return Ok(false);
        }
        write_bytes_atomic(dest_path, payload, mode, true).map_err(|err| DeployError::Failed {
            message: format!("failed installing asset {}: {err}", dest_path.display()),
        })?;
        Ok(true)
    }

    /// Dynamically render `/etc/avahi/services/miro-ego.service` when `device.json` exists in
    /// `config_root`, using `device.device_label`, `listen.port`, and `_miro-ego._tcp` +
    /// `_http._tcp` (or `_https._tcp` for customer TLS).
    fn render_dynamic_avahi_from_device_config(&self) -> Option<Vec<u8>> {
        let cfg_path = self.paths.config_root.join("device.json");
        let val =
            miro_ego_core::sys::fs::read_bounded_json_value(&cfg_path, MAX_DEPLOY_JSON_BYTES, 16)
                .ok()?;
        let obj = val.as_object()?;

        let is_customer = obj
            .get("security")
            .and_then(|s| s.get("profile"))
            .and_then(serde_json::Value::as_str)
            == Some("customer");
        let port = obj
            .get("listen")
            .and_then(|l| l.get("port"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0)
            .unwrap_or(8080);
        let raw_label = obj
            .get("device")
            .and_then(|d| d.get("device_label"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| {
                !s.is_empty() && s.len() <= 63 && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
            });

        let (replace_wildcards, instance_name) = match raw_label {
            Some(label) => ("no", avahi_xml_escape(label)),
            None => ("yes", "Miro-Ego on %h".to_owned()),
        };
        let (scheme, alias_type) = if is_customer {
            ("https", "_https._tcp")
        } else {
            ("http", "_http._tcp")
        };

        let xml = format!(
            "<?xml version=\"1.0\" standalone='no'?>\n\
             <!DOCTYPE service-group SYSTEM \"avahi-service.dtd\">\n\
             <service-group>\n\
             \x20 <name replace-wildcards=\"{replace_wildcards}\">{instance_name}</name>\n\
             \x20 <service>\n\
             \x20   <type>_miro-ego._tcp</type>\n\
             \x20   <port>{port}</port>\n\
             \x20   <txt-record>scheme={scheme}</txt-record>\n\
             \x20   <txt-record>api=/api/v1/device</txt-record>\n\
             \x20 </service>\n\
             \x20 <service>\n\
             \x20   <type>{alias_type}</type>\n\
             \x20   <port>{port}</port>\n\
             \x20 </service>\n\
             </service-group>\n"
        );
        Some(xml.into_bytes())
    }

    fn is_customer_tls_configured(&self) -> bool {
        let cfg_path = self.paths.config_root.join("device.json");
        match miro_ego_core::sys::fs::read_bounded_json_value(&cfg_path, MAX_DEPLOY_JSON_BYTES, 16)
        {
            Ok(val) => {
                // DEP-07: Fail closed into customer mode for malformed roots or non-"lab" profiles.
                let Some(obj) = val.as_object() else {
                    return true;
                };
                match obj.get("security") {
                    None => false,
                    Some(sec) => match sec.as_object() {
                        Some(sec_obj) => match sec_obj.get("profile") {
                            None => false,
                            Some(profile) => profile.as_str() != Some("lab"),
                        },
                        None => true,
                    },
                }
            }
            // Only an absent `device.json` is non-customer; any read, symlink, size, or JSON parse
            // error fails CLOSED into customer mode!
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => true,
        }
    }

    fn switch_current_for_transaction(&self, tx: &InstallTransaction) -> DeployResult<()> {
        let _ = self.read_release_metadata(&tx.new_current)?;
        if tx.state == TransactionState::Prepared {
            self.switch_symlink("current", Some(&tx.new_current))?;
            let mut switched = tx.clone();
            switched.state = TransactionState::Switched;
            self.write_transaction(&switched)?;
        } else {
            self.switch_symlink("current", Some(&tx.new_current))?;
        }
        Ok(())
    }

    fn finalize_verified_switch(
        &self,
        new_current: &str,
        previous_target: Option<&str>,
    ) -> DeployResult<()> {
        let normalized_prev = previous_target.filter(|&prev| prev != new_current);
        self.switch_symlink("previous", normalized_prev)?;

        let mut keep = HashSet::new();
        keep.insert(new_current.to_owned());
        if let Some(prev) = normalized_prev {
            keep.insert(prev.to_owned());
        }
        self.prune_releases(&keep)?;

        let _ = fs::remove_file(self.paths.transaction_file());
        let _ = fsync_directory(&self.paths.deploy_state_root);
        self.sync_public_firmware_status(None);
        Ok(())
    }

    fn revert_to_previous_links(
        &self,
        old_current: Option<&str>,
        old_previous: Option<&str>,
    ) -> DeployResult<()> {
        self.switch_symlink("current", old_current)?;
        let normalized_prev = match (old_current, old_previous) {
            (Some(cur), Some(prev)) if cur == prev => None,
            (_, prev) => prev,
        };
        self.switch_symlink("previous", normalized_prev)?;

        let mut keep = HashSet::new();
        if let Some(cur) = old_current {
            keep.insert(cur.to_owned());
        }
        if let Some(prev) = normalized_prev {
            keep.insert(prev.to_owned());
        }
        self.prune_releases(&keep)?;

        let _ = fs::remove_file(self.paths.transaction_file());
        let _ = fsync_directory(&self.paths.deploy_state_root);
        self.sync_public_firmware_status(None);
        Ok(())
    }

    fn prune_releases(&self, keep: &HashSet<String>) -> DeployResult<()> {
        let releases = self.paths.releases_dir();
        let Ok(entries) = fs::read_dir(&releases) else {
            return Ok(());
        };
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if keep.contains(&name) {
                continue;
            }
            if validate_commit_sha(&name).is_ok() {
                let path = entry.path();
                if fs::symlink_metadata(&path)
                    .map(|m| m.file_type().is_dir())
                    .unwrap_or(false)
                {
                    let _ = fs::remove_dir_all(path);
                }
            }
        }
        let _ = fsync_directory(&releases);
        Ok(())
    }

    fn bootstrap_system(&self) -> DeployResult<()> {
        self.bootstrap_system_for(&AssetSyncChanges::all())
    }

    fn bootstrap_system_for(&self, changes: &AssetSyncChanges) -> DeployResult<()> {
        let sysusers_conf = self
            .paths
            .system_root
            .join("usr/lib/sysusers.d/miro-ego.conf");
        if changes.sysusers && sysusers_conf.is_file() {
            let arg = sysusers_conf.to_string_lossy().into_owned();
            self.systemctl
                .run_bootstrap_command("systemd-sysusers", &[&arg])?;
        }

        let tmpfiles_conf = self
            .paths
            .system_root
            .join("usr/lib/tmpfiles.d/miro-ego.conf");
        if changes.tmpfiles && tmpfiles_conf.is_file() {
            let arg = tmpfiles_conf.to_string_lossy().into_owned();
            self.systemctl
                .run_bootstrap_command("systemd-tmpfiles", &["--create", &arg])?;
        }

        self.ensure_service_ownership_if_root()?;

        let udev_rules = self
            .paths
            .system_root
            .join("etc/udev/rules.d/90-miro-ego-leds.rules");
        if changes.udev_rules && udev_rules.is_file() {
            self.systemctl
                .run_bootstrap_command("udevadm", &["control", "--reload-rules"])?;
            let _ = self
                .systemctl
                .run_bootstrap_command("udevadm", &["trigger", "--subsystem-match=leds"]);
        }

        let nm_powersave_conf = self
            .paths
            .system_root
            .join("etc/NetworkManager/conf.d/zz-miro-ego-wifi-powersave.conf");
        if changes.nm_conf && nm_powersave_conf.is_file() {
            let _ = self
                .systemctl
                .run_bootstrap_command("nmcli", &["general", "reload", "conf"]);
        }

        let uvcvideo_conf = self
            .paths
            .system_root
            .join("etc/modprobe.d/uvcvideo-miro-ego.conf");
        let uvcvideo_param = self
            .paths
            .system_root
            .join("sys/module/uvcvideo/parameters/hwtimestamps");
        if uvcvideo_conf.is_file() && uvcvideo_param.exists() {
            let _ = fs::write(&uvcvideo_param, b"1\n");
        }

        let device_login = self
            .paths
            .system_root
            .join("usr/local/sbin/miro-ego-device-login");
        // Never invoke the optional lab/factory login helper in `customer` security profile (`DEP-02`).
        if changes.device_login && device_login.is_file() && !self.is_customer_tls_configured() {
            let prog = device_login.to_string_lossy().into_owned();
            self.systemctl.run_bootstrap_command(&prog, &[])?;
        }
        Ok(())
    }

    fn resolve_system_path(&self, raw: &Path) -> PathBuf {
        if self.paths.system_root != Path::new("/") {
            if let Ok(rel) = raw.strip_prefix("/") {
                return self.paths.system_root.join(rel);
            }
        }
        raw.to_path_buf()
    }

    fn ensure_service_ownership_if_root(&self) -> DeployResult<()> {
        create_dir_with_mode(&self.paths.config_root, 0o750)?;
        create_dir_with_mode(&self.paths.state_root, 0o750)?;
        create_dir_with_mode(&self.paths.deploy_state_root, 0o750)?;
        create_dir_with_mode(&self.paths.run_dir, 0o2750)?;

        if unsafe { libc::geteuid() } != 0 {
            return Ok(());
        }
        if let Ok(deploy_fd) = open_directory_safe(&self.paths.deploy_state_root) {
            // SAFETY: `deploy_fd` is an open directory fd verified non-symlink.
            let _ = unsafe { libc::fchown(deploy_fd.as_raw_fd(), 0, 0) };
        }
        let (Some(uid), Some(gid)) = lookup_miro_ego_uid_gid() else {
            return Ok(());
        };

        if let Ok(cfg_fd) = open_directory_safe(&self.paths.config_root) {
            // SAFETY: `cfg_fd` is an open directory fd verified non-symlink.
            let _ = unsafe { libc::fchown(cfg_fd.as_raw_fd(), 0, gid) };
            for name in [
                "device.json",
                "settings.json",
                "button.json",
                "network.json",
                "bearer.token",
                "calibration.json",
            ] {
                chown_regular_entry_dirfd(cfg_fd.as_raw_fd(), name, 0, gid);
            }
            chown_tree_dirfd(cfg_fd.as_raw_fd(), 0, gid, false, &[], false, 0);

            let device_cfg_path = self.paths.config_root.join("device.json");
            for referenced in collect_device_config_referenced_paths(&device_cfg_path) {
                let resolved = self.resolve_system_path(&referenced);
                if let Ok(rel) = resolved.strip_prefix(&self.paths.config_root) {
                    chown_regular_rel_dirfd(cfg_fd.as_raw_fd(), rel, 0, gid);
                }
            }
        }

        // Traverse `state_root` strictly via directory fds (`openat(O_DIRECTORY|O_NOFOLLOW)` +
        // `fdopendir` + `fchown`), skipping `firmware-status-public.json` at depth 0 AND skipping
        // any root-owned (`st_uid == 0`) entry so unprivileged `miro-ego` can never hijack
        // root-authored files by renaming them into a subdirectory (`DEP-01`, `R2-DEP-06`).
        if let Ok(state_fd) = open_directory_safe(&self.paths.state_root) {
            // SAFETY: `state_fd` is an open directory fd verified non-symlink.
            let _ = unsafe { libc::fchown(state_fd.as_raw_fd(), uid, gid) };
            chown_tree_dirfd(
                state_fd.as_raw_fd(),
                uid,
                gid,
                true,
                &[b"firmware-status-public.json"],
                true,
                0,
            );
            // Pin root-authored `firmware-status-public.json` (`root:miro-ego 0640`) via
            // `openat(O_NOFOLLOW)` + `fstat` + `fchown`/`fchmod` (never path-based `set_permissions`).
            pin_root_group_file_dirfd(
                state_fd.as_raw_fd(),
                "firmware-status-public.json",
                gid,
                0o640,
            );
        }

        if let Ok(run_fd) = open_directory_safe(&self.paths.run_dir) {
            // SAFETY: `run_fd` is an open directory fd verified non-symlink.
            let _ = unsafe { libc::fchown(run_fd.as_raw_fd(), 0, gid) };
            // On Linux `fchown` clears the setgid (`0o2000`) bit; re-apply `0o2750` on the same fd.
            let _ = unsafe { libc::fchmod(run_fd.as_raw_fd(), 0o2750) };
            // Repair pre-existing `/run/miro-ego/clock-state.json` from older `0640 root:root`
            // releases via fd-pinned `openat(O_NOFOLLOW)` + `fchown`/`fchmod`.
            pin_root_group_file_dirfd(run_fd.as_raw_fd(), "clock-state.json", gid, 0o640);
        }
        Ok(())
    }

    fn unit_exists(&self, unit: &str) -> DeployResult<bool> {
        Ok(self.systemctl.unit_load_state(unit)? != "not-found")
    }

    fn units_exist(&self, units: &[&str]) -> DeployResult<Vec<bool>> {
        Ok(self
            .systemctl
            .units_load_states(units)?
            .into_iter()
            .map(|state| state != "not-found")
            .collect())
    }

    fn quiesce_services(&self) -> DeployResult<()> {
        let mut stopped_timer = false;
        let mut stopped_units: Vec<&str> = Vec::new();
        let stop_order = [
            WATCHDOG_SERVICE_UNIT,
            "miro-ego.service",
            "miro-ego-network.socket",
            NETWORK_SERVICE_UNIT,
        ];
        let mut probe_units = Vec::with_capacity(1 + stop_order.len());
        probe_units.push(WATCHDOG_TIMER_UNIT);
        probe_units.extend_from_slice(&stop_order);
        let exists = self.units_exist(&probe_units)?;

        let res = (|| -> DeployResult<()> {
            // DEP-04: Use `stop` (never `disable --now`) so a crash/power-loss/SIGKILL during
            // upgrade never deletes persistent `timers.target.wants` enablement.
            if exists.first().copied().unwrap_or(false) {
                self.systemctl
                    .run_systemctl(&["stop", WATCHDOG_TIMER_UNIT])?;
                stopped_timer = true;
            }
            for (idx, unit) in stop_order.iter().copied().enumerate() {
                if exists.get(idx + 1).copied().unwrap_or(false) {
                    self.systemctl.run_systemctl(&["stop", unit])?;
                    stopped_units.push(unit);
                }
            }
            Ok(())
        })();

        if let Err(err) = res {
            for unit in stopped_units.into_iter().rev() {
                if unit == WATCHDOG_SERVICE_UNIT {
                    continue;
                }
                let _ = self.systemctl.run_systemctl(&["start", unit]);
            }
            if stopped_timer {
                let _ = self
                    .systemctl
                    .run_systemctl(&["start", WATCHDOG_TIMER_UNIT]);
            }
            return Err(err);
        }
        Ok(())
    }

    /// Best-effort quiesce for automatic rollback (`DEP-05`): attempts to stop each service/timer
    /// independently without propagating `systemctl` failures (e.g. broken `LoadState=error` units).
    fn quiesce_services_best_effort(&self) {
        let stop_units = [
            WATCHDOG_TIMER_UNIT,
            WATCHDOG_SERVICE_UNIT,
            "miro-ego.service",
            "miro-ego-network.socket",
            NETWORK_SERVICE_UNIT,
        ];
        let exists = self.units_exist(&stop_units).ok();
        for (idx, unit) in stop_units.iter().copied().enumerate() {
            let should_stop = exists
                .as_ref()
                .and_then(|v| v.get(idx).copied())
                .unwrap_or(true);
            if should_stop {
                let _ = self.systemctl.run_systemctl(&["stop", unit]);
            }
        }
    }

    fn start_services(&self, check_health: bool) -> DeployResult<()> {
        self.start_services_with_journald(check_health, true)
    }

    fn start_services_with_journald(
        &self,
        check_health: bool,
        restart_journald: bool,
    ) -> DeployResult<()> {
        if restart_journald {
            self.systemctl
                .run_systemctl(&["try-restart", "systemd-journald.service"])?;
        }
        let exists = self.units_exist(&[
            "logrotate.timer",
            DEPLOY_SOCKET_UNIT,
            BUTTON_UNIT,
            WATCHDOG_TIMER_UNIT,
        ])?;
        let mut pre_health_args: Vec<&str> = Vec::with_capacity(2 + 2 + CORE_UNITS.len());
        pre_health_args.push("enable");
        pre_health_args.push("--now");
        if exists.first().copied().unwrap_or(false) {
            pre_health_args.push("logrotate.timer");
        }
        if exists.get(1).copied().unwrap_or(false) {
            pre_health_args.push(DEPLOY_SOCKET_UNIT);
        }
        pre_health_args.extend_from_slice(CORE_UNITS);
        self.systemctl
            .run_systemctl_with_timeout(&pre_health_args, ACTIVATION_SYSTEMCTL_TIMEOUT)?;
        if check_health {
            self.health.check_health()?;
        }
        if exists.get(2).copied().unwrap_or(false) {
            let button_enabled = self.button_config_enabled();
            let button_action = if button_enabled { "enable" } else { "disable" };
            self.systemctl
                .run_systemctl(&[button_action, "--now", BUTTON_UNIT])?;
        }
        if exists.get(3).copied().unwrap_or(false) {
            self.systemctl
                .run_systemctl(&["enable", "--now", WATCHDOG_TIMER_UNIT])?;
        }
        Ok(())
    }

    fn deactivate_units(&self, include_deploy_socket: bool) -> DeployResult<()> {
        for unit in [
            WATCHDOG_TIMER_UNIT,
            BUTTON_UNIT,
            "miro-ego.service",
            "miro-ego-network.socket",
        ] {
            if self.unit_exists(unit)? {
                self.systemctl.run_systemctl(&["disable", "--now", unit])?;
            }
        }
        if include_deploy_socket && self.unit_exists(DEPLOY_SOCKET_UNIT)? {
            self.systemctl
                .run_systemctl(&["disable", "--now", DEPLOY_SOCKET_UNIT])?;
        }
        for unit in [WATCHDOG_SERVICE_UNIT, NETWORK_SERVICE_UNIT, RECOVER_UNIT] {
            if self.unit_exists(unit)? {
                self.systemctl.run_systemctl(&["stop", unit])?;
            }
        }
        if self.unit_exists("miro-ego-data-volume.service")? {
            self.systemctl
                .run_systemctl(&["disable", "--now", "miro-ego-data-volume.service"])?;
        }
        Ok(())
    }

    fn button_config_enabled(&self) -> bool {
        let primary = self.paths.config_root.join("button.json");
        let fallback = self.paths.system_root.join("etc/miro-ego/button.json");
        let path = if primary.is_file() { primary } else { fallback };
        miro_ego_core::sys::fs::read_bounded_json_value(&path, 8 * 1024, 8)
            .ok()
            .and_then(|v| v.get("enabled").and_then(serde_json::Value::as_bool))
            .unwrap_or(true)
    }

    pub(crate) fn ensure_layout(&self) -> DeployResult<()> {
        create_dir_with_mode(&self.paths.install_root, 0o755)?;
        create_dir_with_mode(&self.paths.releases_dir(), 0o755)?;
        create_dir_with_mode(&self.paths.config_root, 0o750)?;
        create_dir_with_mode(&self.paths.state_root, 0o750)?;
        create_dir_with_mode(&self.paths.deploy_state_root, 0o750)?;
        create_dir_with_mode(&self.paths.run_dir, 0o2750)?;
        Ok(())
    }

    fn acquire_exclusive_locks(&self) -> DeployResult<HeldDeployLocks> {
        let deploy = acquire_flock(self.paths.deployment_lock_file(), LockMode::Exclusive, true)
            .map_err(map_lock_err)?;
        let maint = acquire_maintenance_lock(&self.paths.run_dir, LockMode::Exclusive, true)
            .map_err(map_lock_err)?;
        Ok(HeldDeployLocks::new(deploy, maint))
    }

    fn read_link_commit(&self, name: &str) -> DeployResult<Option<String>> {
        let link = self.paths.install_root.join(name);
        match fs::read_link(&link) {
            Ok(target) => {
                let rendered = target.to_string_lossy();
                let Some(commit) = rendered.strip_prefix("releases/") else {
                    return Err(DeployError::Failed {
                        message: format!("invalid {name} symlink target: {rendered}"),
                    });
                };
                if commit.contains('/') {
                    return Err(DeployError::Failed {
                        message: format!("invalid {name} symlink target: {rendered}"),
                    });
                }
                validate_commit_sha(commit)?;
                Ok(Some(commit.to_owned()))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(DeployError::Failed {
                message: format!("failed reading {name} symlink: {err}"),
            }),
        }
    }

    fn switch_symlink(&self, name: &str, commit: Option<&str>) -> DeployResult<()> {
        let link = self.paths.install_root.join(name);
        let Some(target_commit) = commit else {
            match fs::remove_file(&link) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(DeployError::Failed {
                        message: format!("failed removing {name} symlink: {err}"),
                    });
                }
            }
            let _ = fsync_directory(&self.paths.install_root);
            return Ok(());
        };
        validate_commit_sha(target_commit)?;
        let temp = self
            .paths
            .install_root
            .join(format!(".{name}.{}.tmp", new_uuid_v4().replace('-', "")));
        symlink(format!("releases/{target_commit}"), &temp).map_err(|err| DeployError::Failed {
            message: format!("failed creating temp symlink {name}: {err}"),
        })?;
        if let Err(err) = fs::rename(&temp, &link) {
            let _ = fs::remove_file(&temp);
            return Err(DeployError::Failed {
                message: format!("failed atomically replacing {name} symlink: {err}"),
            });
        }
        let _ = fsync_directory(&self.paths.install_root);
        Ok(())
    }

    fn read_release_metadata(&self, commit: &str) -> DeployResult<InstalledReleaseMetadata> {
        validate_commit_sha(commit)?;
        let path = self.paths.releases_dir().join(commit).join("release.json");
        let meta: InstalledReleaseMetadata = read_bounded_json(&path, MAX_DEPLOY_JSON_BYTES, 8)
            .map_err(|err| DeployError::Failed {
                message: format!("failed reading release metadata for {commit}: {err}"),
            })?;
        if meta.schema != RELEASE_METADATA_SCHEMA || meta.commit != commit {
            return Err(DeployError::Failed {
                message: format!("release metadata identity mismatch for {commit}"),
            });
        }
        Ok(meta)
    }

    fn release_is_complete(&self, commit: &str) -> bool {
        let dir = self.paths.releases_dir().join(commit);
        self.read_release_metadata(commit).is_ok()
            && dir.join("bin/miro-ego").is_file()
            && dir.join("bin/miro-ego-encoder").is_file()
    }

    fn read_transaction(&self) -> DeployResult<Option<InstallTransaction>> {
        let path = self.paths.transaction_file();
        if fs::symlink_metadata(&path).is_err() {
            return Ok(None);
        }
        let tx: InstallTransaction =
            read_bounded_json(&path, MAX_DEPLOY_JSON_BYTES, 8).map_err(|err| {
                DeployError::Failed {
                    message: format!("install transaction is unreadable or corrupt: {err}"),
                }
            })?;
        if tx.schema != INSTALL_TRANSACTION_SCHEMA {
            return Err(DeployError::Failed {
                message: format!("unexpected install transaction schema: {}", tx.schema),
            });
        }
        validate_commit_sha(&tx.new_current)?;
        if let Some(old) = &tx.old_current {
            validate_commit_sha(old)?;
        }
        if let Some(old_prev) = &tx.old_previous {
            validate_commit_sha(old_prev)?;
        }
        Ok(Some(tx))
    }

    fn write_transaction(&self, tx: &InstallTransaction) -> DeployResult<()> {
        let mut bytes = serde_json::to_vec_pretty(tx).map_err(|err| DeployError::Failed {
            message: format!("failed serializing install transaction: {err}"),
        })?;
        bytes.push(b'\n');
        write_bytes_atomic(&self.paths.transaction_file(), &bytes, 0o600, true).map_err(|err| {
            DeployError::Failed {
                message: format!("failed writing install transaction: {err}"),
            }
        })
    }

    fn record_activation_failure(
        &self,
        commit: &str,
        message: &str,
        rolled_back_to: Option<String>,
    ) -> DeployResult<()> {
        let rec = ActivationFailureRecord {
            schema: ACTIVATION_FAILURE_SCHEMA.to_owned(),
            release_commit: commit.to_owned(),
            message: message.to_owned(),
            rolled_back_to,
        };
        let mut bytes = serde_json::to_vec_pretty(&rec).map_err(|err| DeployError::Failed {
            message: format!("failed serializing activation failure: {err}"),
        })?;
        bytes.push(b'\n');
        write_bytes_atomic(&self.paths.activation_failure_file(), &bytes, 0o600, true).map_err(
            |err| DeployError::Failed {
                message: format!("failed writing activation failure record: {err}"),
            },
        )?;
        self.sync_public_firmware_status(None);
        Ok(())
    }

    fn read_activation_failure(&self) -> Option<ActivationFailureRecord> {
        let path = self.paths.activation_failure_file();
        if fs::symlink_metadata(&path).is_err() {
            return None;
        }
        read_bounded_json::<ActivationFailureRecord>(&path, MAX_DEPLOY_JSON_BYTES, 8)
            .ok()
            .filter(|r| r.schema == ACTIVATION_FAILURE_SCHEMA)
    }

    /// Read the secret-free public firmware status mirror (`/var/lib/miro-ego/firmware-status-public.json`).
    pub fn read_public_firmware_status(&self) -> Option<PublicFirmwareStatusMirror> {
        let path = self.paths.firmware_public_status_file();
        if fs::symlink_metadata(&path).is_err() {
            return None;
        }
        read_bounded_json::<PublicFirmwareStatusMirror>(&path, MAX_DEPLOY_JSON_BYTES, 12)
            .ok()
            .filter(|m| m.schema == PUBLIC_FIRMWARE_STATUS_SCHEMA)
    }

    /// Best-effort atomic update of the secret-free public firmware status mirror
    /// (`root:miro-ego 0o640`), omitting `idempotency` entries stored in `firmware-task.json`.
    pub(crate) fn sync_public_firmware_status(
        &self,
        latest_task_override: Option<Option<crate::rpc::FirmwareTaskSnapshot>>,
    ) {
        self.sync_public_firmware_status_with_sync(latest_task_override, true);
    }

    pub(crate) fn sync_public_firmware_status_with_sync(
        &self,
        latest_task_override: Option<Option<crate::rpc::FirmwareTaskSnapshot>>,
        sync: bool,
    ) {
        #[derive(Deserialize)]
        struct TaskFileLatestOnly {
            #[serde(default)]
            latest_task: Option<crate::rpc::FirmwareTaskSnapshot>,
        }

        let latest_task = match latest_task_override {
            Some(task) => task,
            None => read_bounded_json::<TaskFileLatestOnly>(
                &self.paths.firmware_task_file(),
                crate::rpc::MAX_DEPLOY_TASK_STATE_BYTES,
                16,
            )
            .ok()
            .and_then(|t| t.latest_task),
        };
        let mirror = PublicFirmwareStatusMirror {
            schema: PUBLIC_FIRMWARE_STATUS_SCHEMA.to_owned(),
            latest_task,
            activation_failure: self.read_activation_failure(),
        };
        let Ok(mut raw) = serde_json::to_vec_pretty(&mirror) else {
            return;
        };
        raw.push(b'\n');

        let dest = self.paths.firmware_public_status_file();
        let (Some(parent), Some(dest_name)) = (dest.parent(), dest.file_name()) else {
            return;
        };
        if fs::create_dir_all(parent).is_err() {
            return;
        }
        let Ok(parent_dir) = open_directory_safe(parent) else {
            return;
        };
        let Ok(dest_name_c) = CString::new(dest_name.as_bytes()) else {
            return;
        };
        let tmp_name = format!(
            ".firmware-status-public.{}.tmp",
            new_uuid_v4().replace('-', "")
        );
        let Ok(tmp_name_c) = CString::new(tmp_name.as_bytes()) else {
            return;
        };
        let write_ok = (|| -> std::io::Result<()> {
            let raw_fd = loop {
                // SAFETY: `parent_dir` is an open directory fd and `tmp_name_c` is NUL-terminated.
                let fd = unsafe {
                    libc::openat(
                        parent_dir.as_raw_fd(),
                        tmp_name_c.as_ptr(),
                        libc::O_WRONLY
                            | libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        0o640 as libc::mode_t,
                    )
                };
                if fd >= 0 {
                    break fd;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    return Err(err);
                }
            };
            // SAFETY: `raw_fd` is a newly created owned descriptor.
            let mut file = unsafe { File::from_raw_fd(raw_fd) };
            // SAFETY: `file` is an open regular descriptor.
            if unsafe { libc::fchmod(file.as_raw_fd(), 0o640) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if unsafe { libc::geteuid() } == 0
                && let (_, Some(gid)) = lookup_miro_ego_uid_gid()
            {
                // SAFETY: `file` is an open regular descriptor owned by root.
                let _ = unsafe { libc::fchown(file.as_raw_fd(), 0, gid) };
            }
            file.write_all(&raw)?;
            if sync {
                file.sync_all()?;
            }
            drop(file);
            // SAFETY: `parent_dir` is an open directory fd and both C strings are NUL-terminated.
            if unsafe {
                libc::renameat(
                    parent_dir.as_raw_fd(),
                    tmp_name_c.as_ptr(),
                    parent_dir.as_raw_fd(),
                    dest_name_c.as_ptr(),
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if sync {
                let _ = parent_dir.sync_all();
            }
            Ok(())
        })();
        if write_ok.is_err() {
            // SAFETY: `parent_dir` is an open directory fd and `tmp_name_c` is NUL-terminated.
            unsafe {
                let _ = libc::unlinkat(parent_dir.as_raw_fd(), tmp_name_c.as_ptr(), 0);
            }
        }
    }
}

impl FirmwareManager for ReleaseManager {
    fn current_release(&self) -> DeployResult<ReleaseInfo> {
        let status = self.status()?;
        let Some(commit) = status.current else {
            return Err(DeployError::Failed {
                message: "no release is currently installed".to_owned(),
            });
        };
        let meta = self.read_release_metadata(&commit)?;
        let stage = if status.transaction_pending {
            UpdateStage::Applying
        } else if status.activation_failure.is_some() {
            UpdateStage::RolledBack
        } else {
            UpdateStage::Idle
        };
        Ok(ReleaseInfo {
            schema: FIRMWARE_STATUS_SCHEMA.to_owned(),
            version: meta.version,
            commit_sha: meta.commit,
            stage,
        })
    }

    fn verify_bundle(&self, bundle_path: &Path) -> DeployResult<ReleaseInfo> {
        let verified = verify_bundle_dir(bundle_path)?;
        self.offline_hook.pre_install_verify(&verified)?;
        Ok(ReleaseInfo {
            schema: FIRMWARE_STATUS_SCHEMA.to_owned(),
            version: verified.version().to_owned(),
            commit_sha: verified.commit().to_owned(),
            stage: UpdateStage::Verified,
        })
    }

    fn apply_update(&self, bundle_path: &Path) -> DeployResult<ReleaseInfo> {
        let status = self.install(bundle_path, true)?;
        let commit = status.current.ok_or_else(|| DeployError::Failed {
            message: "release install completed without active current link".to_owned(),
        })?;
        let version = status
            .current_version
            .unwrap_or_else(|| "unknown".to_owned());
        Ok(ReleaseInfo {
            schema: FIRMWARE_STATUS_SCHEMA.to_owned(),
            version,
            commit_sha: commit,
            stage: UpdateStage::Idle,
        })
    }

    fn rollback(&self) -> DeployResult<ReleaseInfo> {
        let status = ReleaseManager::rollback(self, true)?;
        let commit = status.current.ok_or_else(|| DeployError::Failed {
            message: "rollback completed without active current link".to_owned(),
        })?;
        let version = status
            .current_version
            .unwrap_or_else(|| "unknown".to_owned());
        Ok(ReleaseInfo {
            schema: FIRMWARE_STATUS_SCHEMA.to_owned(),
            version,
            commit_sha: commit,
            stage: UpdateStage::RolledBack,
        })
    }
}

enum PreparedRelease {
    ReuseExisting(PathBuf),
    StagedTemp {
        stage_dir: PathBuf,
        final_dir: PathBuf,
    },
}

/// Determine explicit POSIX mode when staging a bundle file under `/opt/miro-ego/releases/<commit>/`,
/// respecting restrictive modes from `DEPLOYMENT_ASSETS` (such as `0o700` for
/// `deploy/miro-ego/miro-ego-device-login`) so sensitive scripts are never staged world-readably
/// (`DEP-02`).
fn staged_mode_for_bundle_entry(entry: &crate::bundle::BundleFileEntry, is_binary: bool) -> u32 {
    if let Some(asset_name) = entry.path.strip_prefix("deploy/miro-ego/")
        && !asset_name.contains('/')
        && let Some(spec) = DEPLOYMENT_ASSETS
            .iter()
            .find(|a| a.source_name == asset_name)
    {
        return spec.mode;
    }
    if entry.executable || is_binary {
        0o755
    } else {
        0o644
    }
}

fn is_preserved_dest_relative(dest_rel: &str) -> bool {
    DEPLOYMENT_ASSETS
        .iter()
        .any(|a| a.dest_relative == dest_rel && a.preserve_if_exists)
}

fn discover_release_asset_mappings(release_dir: &Path) -> Vec<(PathBuf, String, bool)> {
    let deploy_dir = release_dir.join("deploy/miro-ego");
    if !deploy_dir.is_dir() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for asset in DEPLOYMENT_ASSETS {
        let src = deploy_dir.join(asset.source_name);
        let alt_avahi = asset.source_name == "miro-ego.avahi"
            && deploy_dir.join("miro-ego-customer.avahi").is_file();
        if src.is_file() || alt_avahi {
            out.push((
                src,
                asset.dest_relative.to_owned(),
                asset.preserve_if_exists,
            ));
        }
    }
    out.extend(discover_extra_release_assets(&deploy_dir));
    out
}

fn discover_extra_release_assets(deploy_dir: &Path) -> Vec<(PathBuf, String, bool)> {
    let known_sources: HashSet<&str> = DEPLOYMENT_ASSETS
        .iter()
        .map(|a| a.source_name)
        .chain(std::iter::once("miro-ego-customer.avahi"))
        .collect();
    let mut extras = Vec::new();
    let Ok(entries) = fs::read_dir(deploy_dir) else {
        return extras;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_file() {
            if known_sources.contains(name.as_str()) {
                continue;
            }
            if name.starts_with("miro-ego-")
                && [".service", ".socket", ".timer", ".path", ".target"]
                    .iter()
                    .any(|ext| name.ends_with(ext))
            {
                extras.push((path, format!("usr/lib/systemd/system/{name}"), false));
            }
        } else if meta.file_type().is_dir() && crate::bundle::is_allowed_systemd_dropin_dir(&name) {
            if let Ok(sub_entries) = fs::read_dir(&path) {
                for sub in sub_entries.filter_map(Result::ok) {
                    let sub_path = sub.path();
                    let sub_name = sub.file_name().to_string_lossy().into_owned();
                    let Ok(sub_meta) = fs::symlink_metadata(&sub_path) else {
                        continue;
                    };
                    if !sub_meta.file_type().is_symlink()
                        && sub_meta.file_type().is_file()
                        && sub_name.ends_with(".conf")
                        && !sub_name.contains('/')
                    {
                        extras.push((
                            sub_path,
                            format!("etc/systemd/system/{name}/{sub_name}"),
                            false,
                        ));
                    }
                }
            }
        }
    }
    extras
}

fn avahi_xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn map_lock_err(err: miro_ego_core::CoreError) -> DeployError {
    match err {
        miro_ego_core::CoreError::LockBusy { message } => DeployError::Blocked { message },
        other => DeployError::Core(other),
    }
}

fn collect_device_config_referenced_paths(device_cfg_path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(val) =
        miro_ego_core::sys::fs::read_bounded_json_value(device_cfg_path, MAX_DEPLOY_JSON_BYTES, 16)
    else {
        return out;
    };
    if let Some(cal) = val
        .get("camera")
        .and_then(|c| c.get("calibration_file"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
    {
        out.push(PathBuf::from(cal));
    }
    if let Some(sec) = val.get("security").and_then(serde_json::Value::as_object) {
        for key in [
            "bearer_token_file",
            "tls_certificate_file",
            "tls_private_key_file",
            "tls_ca_file",
            "ca_certificate_file",
        ] {
            if let Some(p) = sec
                .get(key)
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
            {
                out.push(PathBuf::from(p));
            }
        }
    }
    out
}

struct DirHandleGuard(*mut libc::DIR);

impl Drop for DirHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was opened via `fdopendir` and is closed exactly once.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
}

const MAX_CHOWN_TREE_DEPTH: usize = 64;

/// Dirfd-pinned recursive ownership helper (`openat(O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)` +
/// `fdopendir` + `fchown`). Immune to intermediate directory symlink swapping inside
/// `miro-ego`-writable directories (`DEP-01`, `R2-DEP-06`), with no unchecked `fchownat` fallback.
fn chown_tree_dirfd(
    dir_fd: RawFd,
    uid: u32,
    gid: u32,
    include_regular_files: bool,
    skip_root_names: &[&[u8]],
    skip_root_owned: bool,
    depth: usize,
) {
    if depth >= MAX_CHOWN_TREE_DEPTH {
        return;
    }
    let Ok(dup_fd) = dup_cloexec(dir_fd) else {
        return;
    };
    // SAFETY: `dup_fd` is a valid owned directory descriptor; `fdopendir` takes ownership on success.
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        // SAFETY: `fdopendir` failed, so we still own `dup_fd`.
        unsafe {
            libc::close(dup_fd);
        }
        return;
    }
    let _dir_guard = DirHandleGuard(dirp);

    loop {
        // SAFETY: `dirp` is a valid open `DIR*` owned exclusively by this stack frame.
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            break;
        }
        // SAFETY: `d_name` in a non-null `dirent` is NUL-terminated.
        let name_c = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let name_bytes = name_c.to_bytes();
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        if depth == 0 && skip_root_names.contains(&name_bytes) {
            continue;
        }
        let Ok(st) = fstatat_nofollow(dir_fd, name_c) else {
            continue;
        };
        match st.st_mode & libc::S_IFMT {
            libc::S_IFLNK => continue,
            libc::S_IFDIR => {
                if let Ok(sub_dir) = openat_retry(
                    dir_fd,
                    name_c,
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                ) && let Ok(fst) = fstat(sub_dir.as_raw_fd())
                {
                    if (fst.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                        continue;
                    }
                    if skip_root_owned && uid != 0 && fst.st_uid == 0 {
                        continue;
                    }
                    // SAFETY: `sub_dir` is an open non-symlink directory fd pinned to `dir_fd`.
                    let _ = unsafe { libc::fchown(sub_dir.as_raw_fd(), uid, gid) };
                    chown_tree_dirfd(
                        sub_dir.as_raw_fd(),
                        uid,
                        gid,
                        include_regular_files,
                        &[],
                        skip_root_owned,
                        depth + 1,
                    );
                }
            }
            libc::S_IFREG if include_regular_files => {
                #[allow(clippy::useless_conversion)]
                let nlink = u64::from(st.st_nlink);
                if nlink != 1 {
                    continue;
                }
                if skip_root_owned && uid != 0 && st.st_uid == 0 {
                    continue;
                }
                if let Ok(file) = openat_retry(
                    dir_fd,
                    name_c,
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                ) && let Ok(fst) = fstat(file.as_raw_fd())
                {
                    #[allow(clippy::useless_conversion)]
                    let fnlink = u64::from(fst.st_nlink);
                    if (fst.st_mode & libc::S_IFMT) == libc::S_IFREG
                        && fnlink == 1
                        && !(skip_root_owned && uid != 0 && fst.st_uid == 0)
                    {
                        // SAFETY: `file` is an open regular non-hardlinked fd.
                        let _ = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
                    }
                }
                // Never fall back to path-based `fchownat` on `openat` failure (`R2-DEP-06`).
            }
            _ => {}
        }
    }
}

fn chown_regular_entry_dirfd(dir_fd: RawFd, name: &str, uid: u32, gid: u32) {
    let Ok(name_c) = CString::new(name.as_bytes()) else {
        return;
    };
    if let Ok(file) = openat_retry(
        dir_fd,
        &name_c,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
    ) && let Ok(fst) = fstat(file.as_raw_fd())
    {
        #[allow(clippy::useless_conversion)]
        let nlink = u64::from(fst.st_nlink);
        if (fst.st_mode & libc::S_IFMT) == libc::S_IFREG && nlink == 1 {
            // SAFETY: `file` is an open non-symlink regular file descriptor.
            let _ = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
        }
    }
}

fn chown_regular_rel_dirfd(root_fd: RawFd, rel: &Path, uid: u32, gid: u32) {
    let comps: Vec<_> = rel
        .components()
        .filter(|c| !matches!(c, Component::CurDir))
        .collect();
    if comps.is_empty() {
        return;
    }
    let Ok(dup_root) = dup_cloexec(root_fd) else {
        return;
    };
    // SAFETY: `dup_root` is a freshly duplicated owned directory fd.
    let mut cur = unsafe { File::from_raw_fd(dup_root) };
    for (idx, comp) in comps.iter().enumerate() {
        let Component::Normal(seg) = comp else {
            return;
        };
        let Ok(seg_c) = CString::new(seg.as_bytes()) else {
            return;
        };
        let is_last = idx + 1 == comps.len();
        if is_last {
            if let Ok(file) = openat_retry(
                cur.as_raw_fd(),
                &seg_c,
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            ) && let Ok(fst) = fstat(file.as_raw_fd())
            {
                #[allow(clippy::useless_conversion)]
                let nlink = u64::from(fst.st_nlink);
                if (fst.st_mode & libc::S_IFMT) == libc::S_IFREG && nlink == 1 {
                    // SAFETY: `file` is an open regular non-hardlinked descriptor.
                    let _ = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
                }
            }
            return;
        }
        let Ok(next) = openat_retry(
            cur.as_raw_fd(),
            &seg_c,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        ) else {
            return;
        };
        cur = next;
    }
}

/// Pin an existing root-authored file (`root:<gid> <mode>`) strictly via `openat(O_NOFOLLOW)` +
/// `fstat` (`S_ISREG && st_nlink == 1 && st_uid == 0`) + `fchown` + `fchmod`.
fn pin_root_group_file_dirfd(dir_fd: RawFd, name: &str, gid: u32, mode: u32) {
    let Ok(name_c) = CString::new(name.as_bytes()) else {
        return;
    };
    if let Ok(file) = openat_retry(
        dir_fd,
        &name_c,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
    ) && let Ok(fst) = fstat(file.as_raw_fd())
    {
        #[allow(clippy::useless_conversion)]
        let nlink = u64::from(fst.st_nlink);
        if (fst.st_mode & libc::S_IFMT) == libc::S_IFREG && nlink == 1 && fst.st_uid == 0 {
            // SAFETY: `file` is an open root-owned regular descriptor.
            let _ = unsafe { libc::fchown(file.as_raw_fd(), 0, gid) };
            let _ = unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) };
        }
    }
}

fn lookup_uid_r(name_c: &CString) -> Option<u32> {
    let init_len = match unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) } {
        n if n > 0 => (n as usize).clamp(1024, 65_536),
        _ => 4096,
    };
    let mut buf = vec![0u8; init_len];
    loop {
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwnam_r(
                name_c.as_ptr(),
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &raw mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1024 * 1024 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc == 0 && !result.is_null() {
            let pwd = unsafe { pwd.assume_init() };
            return Some(pwd.pw_uid);
        }
        return None;
    }
}

fn lookup_gid_r(name_c: &CString) -> Option<u32> {
    let init_len = match unsafe { libc::sysconf(libc::_SC_GETGR_R_SIZE_MAX) } {
        n if n > 0 => (n as usize).clamp(1024, 65_536),
        _ => 4096,
    };
    let mut buf = vec![0u8; init_len];
    loop {
        let mut grp = std::mem::MaybeUninit::<libc::group>::uninit();
        let mut result: *mut libc::group = std::ptr::null_mut();
        let rc = unsafe {
            libc::getgrnam_r(
                name_c.as_ptr(),
                grp.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &raw mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1024 * 1024 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc == 0 && !result.is_null() {
            let grp = unsafe { grp.assume_init() };
            return Some(grp.gr_gid);
        }
        return None;
    }
}

pub(crate) fn lookup_miro_ego_uid_gid() -> (Option<u32>, Option<u32>) {
    let Ok(name_c) = CString::new("miro-ego") else {
        return (None, None);
    };
    (lookup_uid_r(&name_c), lookup_gid_r(&name_c))
}

fn create_dir_with_mode(path: &Path, mode: u32) -> DeployResult<()> {
    let existed = fs::symlink_metadata(path).is_ok();
    fs::create_dir_all(path).map_err(|err| DeployError::Failed {
        message: format!("failed creating directory {}: {err}", path.display()),
    })?;
    let dir_file = open_directory_safe(path).map_err(|err| DeployError::Failed {
        message: format!("directory {} is unsafe or a symlink: {err}", path.display()),
    })?;
    if !existed || (mode & 0o777) == 0o750 {
        dir_file
            .set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|err| DeployError::Failed {
                message: format!("failed chmod directory {}: {err}", path.display()),
            })?;
    }
    Ok(())
}

/// Ensure every directory between `stop_root` and `dir` exists using `open_directory_safe` /
/// `openat(O_DIRECTORY | O_NOFOLLOW)`, applying explicit mode ONLY to newly created directories.
fn ensure_dir_tree_mode(dir: &Path, stop_root: &Path, leaf_mode: u32) -> DeployResult<()> {
    let rel = dir
        .strip_prefix(stop_root)
        .map_err(|_| DeployError::Failed {
            message: format!(
                "directory {} is not under root {}",
                dir.display(),
                stop_root.display()
            ),
        })?;
    let mut cur_dir: File = open_directory_safe(stop_root).map_err(|err| DeployError::Failed {
        message: format!(
            "root directory {} is unsafe or a symlink: {err}",
            stop_root.display()
        ),
    })?;

    let comps: Vec<_> = rel
        .components()
        .filter(|c| !matches!(c, Component::CurDir))
        .collect();
    for (idx, comp) in comps.iter().enumerate() {
        let Component::Normal(seg) = comp else {
            return Err(DeployError::Failed {
                message: format!("invalid directory component in {}", dir.display()),
            });
        };
        let seg_c = CString::new(seg.as_bytes()).map_err(|_| DeployError::Failed {
            message: format!("directory name contains NUL byte: {}", dir.display()),
        })?;
        let is_leaf = idx + 1 == comps.len();
        let mode = if is_leaf { leaf_mode } else { 0o755 };
        let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        cur_dir = match openat_retry(cur_dir.as_raw_fd(), &seg_c, dir_flags) {
            Ok(existing) => existing,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let mut created = false;
                // SAFETY: `cur_dir` is an open directory fd and `seg_c` is NUL-terminated.
                if unsafe { libc::mkdirat(cur_dir.as_raw_fd(), seg_c.as_ptr(), mode) } == 0 {
                    created = true;
                } else {
                    let mk_err = std::io::Error::last_os_error();
                    if mk_err.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(DeployError::Failed {
                            message: format!(
                                "failed creating directory {}: {mk_err}",
                                dir.display()
                            ),
                        });
                    }
                }
                let next_dir =
                    openat_retry(cur_dir.as_raw_fd(), &seg_c, dir_flags).map_err(|open_err| {
                        DeployError::Failed {
                            message: format!(
                                "directory {} is unsafe or a symlink: {open_err}",
                                dir.display()
                            ),
                        }
                    })?;
                if created {
                    next_dir
                        .set_permissions(fs::Permissions::from_mode(mode))
                        .map_err(|chmod_err| DeployError::Failed {
                            message: format!(
                                "failed chmod newly created directory {}: {chmod_err}",
                                dir.display()
                            ),
                        })?;
                }
                next_dir
            }
            Err(err) => {
                return Err(DeployError::Failed {
                    message: format!("directory {} is unsafe or a symlink: {err}", dir.display()),
                });
            }
        };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::test_support::build_valid_bundle;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_env(tag: &str) -> (PathBuf, ReleaseManagerPaths) {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-deploy-{tag}-{}-{unique}",
            std::process::id()
        ));
        let paths = ReleaseManagerPaths::for_system_root(&root);
        fs::create_dir_all(&root).unwrap();
        (root, paths)
    }

    struct MockSystemctl {
        commands: Mutex<Vec<Vec<String>>>,
        bootstrap_commands: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl MockSystemctl {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                commands: Mutex::new(Vec::new()),
                bootstrap_commands: Mutex::new(Vec::new()),
            })
        }

        fn take_commands(&self) -> Vec<Vec<String>> {
            std::mem::take(&mut *self.commands.lock().unwrap())
        }
    }

    impl SystemctlRunner for MockSystemctl {
        fn run_systemctl(&self, args: &[&str]) -> DeployResult<()> {
            self.commands
                .lock()
                .unwrap()
                .push(args.iter().map(|s| (*s).to_owned()).collect());
            Ok(())
        }

        fn unit_load_state(&self, _unit: &str) -> DeployResult<String> {
            Ok("loaded".to_owned())
        }

        fn run_bootstrap_command(&self, program: &str, args: &[&str]) -> DeployResult<()> {
            self.bootstrap_commands.lock().unwrap().push((
                program.to_owned(),
                args.iter().map(|s| (*s).to_owned()).collect(),
            ));
            Ok(())
        }
    }

    struct ToggleHealth {
        healthy: AtomicBool,
    }

    impl HealthChecker for ToggleHealth {
        fn check_health(&self) -> DeployResult<()> {
            if self.healthy.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(DeployError::Failed {
                    message: "simulated health check failure".to_owned(),
                })
            }
        }
    }

    #[test]
    fn ab_install_sets_explicit_modes_and_auto_rolls_back_on_health_failure() {
        let (root, paths) = temp_env("ab-rollback");
        let sysctl = MockSystemctl::new();
        let health = Arc::new(ToggleHealth {
            healthy: AtomicBool::new(true),
        });
        let mgr = ReleaseManager::new(paths.clone(), sysctl.clone(), health.clone());

        let commit_v1 = "1".repeat(40);
        let commit_v2 = "2".repeat(40);

        let b1 = root.join("bundles/v1");
        build_valid_bundle(
            &b1,
            "0.3.0",
            &commit_v1,
            &[
                (
                    "miro-ego.service",
                    b"[Unit]\nDescription=Miro-Ego v1\n",
                    false,
                ),
                ("miro-ego-data-volume", b"#!/bin/sh\necho v1\n", true),
                (
                    "miro-ego-button.json",
                    b"{\"enabled\":true,\"pin\":37}\n",
                    false,
                ),
            ],
        );

        // Install v1 cleanly.
        let st1 = mgr.install(&b1, true).unwrap();
        assert!(st1.installed);
        assert_eq!(st1.current.as_deref(), Some(commit_v1.as_str()));
        assert_eq!(st1.previous, None);
        assert!(!st1.transaction_pending);

        // Verify explicit 0644 / 0755 modes on installed unit and script!
        let unit_path = root.join("usr/lib/systemd/system/miro-ego.service");
        let script_path = root.join("usr/local/sbin/miro-ego-data-volume");
        assert_eq!(
            fs::metadata(&unit_path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            fs::metadata(&script_path).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(fs::read_to_string(&unit_path).unwrap().contains("v1"));

        // Operator customizes preserved button.json.
        let btn_path = root.join("etc/miro-ego/button.json");
        fs::write(&btn_path, b"{\"enabled\":true,\"pin\":33,\"custom\":1}\n").unwrap();

        // Build v2 bundle (including a v2-only drop-in!) and make health check FAIL on v2 activation!
        let b2 = root.join("bundles/v2");
        build_valid_bundle(
            &b2,
            "0.3.1",
            &commit_v2,
            &[
                (
                    "miro-ego.service",
                    b"[Unit]\nDescription=Miro-Ego v2\n",
                    false,
                ),
                ("miro-ego-data-volume", b"#!/bin/sh\necho v2\n", true),
                (
                    "miro-ego-button.json",
                    b"{\"enabled\":true,\"pin\":37}\n",
                    false,
                ),
                (
                    "miro-ego-idle-fstrim.conf",
                    b"[Service]\nExecStart=\n",
                    false,
                ),
                (
                    "deploy/miro-ego/miro-ego.service.d/10-v2-only.conf",
                    b"[Service]\nEnvironment=V2_ONLY=1\n",
                    false,
                ),
            ],
        );
        health.healthy.store(false, Ordering::SeqCst);
        let _ = sysctl.take_commands();

        let err = mgr.install(&b2, true).unwrap_err();
        assert!(err.to_string().contains("automatically rolled back"));

        // Current MUST be back on v1, previous MUST remain None (never point to failed v2!),
        // v1's unit file restored, v2-only drop-ins removed, daemon-reload ran, activation failure
        // recorded, and user button.json preserved!
        let after = mgr.status().unwrap();
        assert_eq!(after.current.as_deref(), Some(commit_v1.as_str()));
        assert_eq!(after.previous, None);
        assert_eq!(after.previous_version, None);
        assert!(!after.transaction_pending);
        assert!(after.activation_failure.is_some());
        assert!(fs::read_to_string(&unit_path).unwrap().contains("v1"));
        assert!(
            !root
                .join("etc/systemd/system/fstrim.service.d/50-miro-ego-idle.conf")
                .exists(),
            "v2-only canonical drop-in must be removed on rollback to v1"
        );
        assert!(
            !root
                .join("etc/systemd/system/miro-ego.service.d/10-v2-only.conf")
                .exists(),
            "v2-only extra unit drop-in must be removed on rollback to v1"
        );
        assert!(
            fs::read_to_string(&btn_path)
                .unwrap()
                .contains("\"custom\":1")
        );
        let cmds = sysctl.take_commands();
        assert!(cmds.iter().any(|c| c == &["daemon-reload"]));

        // Now test uninstall: removes /opt/miro-ego & managed units while preserving /etc/miro-ego!
        let report = mgr.uninstall().unwrap();
        assert!(!report.installed);
        assert!(report.config_preserved);
        assert!(!paths.install_root.exists());
        assert!(!unit_path.exists());
        assert!(btn_path.exists());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn crash_transaction_recovery_reverts_unverified_installs_and_settles_rollbacks() {
        let (root, paths) = temp_env("crash-recover");
        let sysctl = MockSystemctl::new();
        let health = Arc::new(ToggleHealth {
            healthy: AtomicBool::new(true),
        });
        let mgr = ReleaseManager::new(paths.clone(), sysctl.clone(), health);

        let commit_v0 = "0".repeat(40);
        let commit_v1 = "a".repeat(40);
        let commit_v2 = "b".repeat(40);
        let b0 = root.join("bundles/v0");
        let b1 = root.join("bundles/v1");
        let b2 = root.join("bundles/v2");
        build_valid_bundle(
            &b0,
            "0.2.9",
            &commit_v0,
            &[("miro-ego.service", b"[Unit]\nDescription=v0\n", false)],
        );
        build_valid_bundle(
            &b1,
            "0.3.0",
            &commit_v1,
            &[("miro-ego.service", b"[Unit]\nDescription=v1\n", false)],
        );
        build_valid_bundle(
            &b2,
            "0.3.1",
            &commit_v2,
            &[("miro-ego.service", b"[Unit]\nDescription=v2\n", false)],
        );

        // Install v0 then v1 normally so current=v1, previous=v0, then stage v2 and simulate crash
        // during an unverified `Install` (`Prepared` or `Switched` before health check passed)!
        mgr.install(&b0, false).unwrap();
        mgr.install(&b1, false).unwrap();
        assert_eq!(
            mgr.status().unwrap().previous_version.as_deref(),
            Some("0.2.9")
        );

        let v2_verified = verify_bundle_dir(&b2).unwrap();
        mgr.stage_release(&v2_verified).unwrap();
        fs::create_dir_all(paths.releases_dir().join(".deadbeef.staging-orphan")).unwrap();

        let crashed_tx = InstallTransaction {
            schema: INSTALL_TRANSACTION_SCHEMA.to_owned(),
            transaction_id: new_uuid_v4(),
            action: TransactionAction::Install,
            old_current: Some(commit_v1.clone()),
            old_previous: Some(commit_v0.clone()),
            new_current: commit_v2.clone(),
            state: TransactionState::Switched,
            backup_dir_name: None,
        };
        mgr.switch_symlink("current", Some(&commit_v2)).unwrap();
        mgr.write_transaction(&crashed_tx).unwrap();
        assert!(mgr.status().unwrap().transaction_pending);

        // Boot recovery MUST revert unverified Install back to old_current (v1) + old_previous (v0)!
        let recovered = mgr.recover(false).unwrap();
        assert!(!recovered.transaction_pending);
        assert_eq!(recovered.current.as_deref(), Some(commit_v1.as_str()));
        assert_eq!(recovered.previous.as_deref(), Some(commit_v0.as_str()));
        assert_eq!(recovered.previous_version.as_deref(), Some("0.2.9"));
        assert!(
            !paths
                .releases_dir()
                .join(".deadbeef.staging-orphan")
                .exists()
        );
        assert!(
            fs::read_to_string(root.join("usr/lib/systemd/system/miro-ego.service"))
                .unwrap()
                .contains("v1")
        );

        // Interrupted Rollback (v1 -> v0) settles cleanly to known-good v0!
        let rollback_tx = InstallTransaction {
            schema: INSTALL_TRANSACTION_SCHEMA.to_owned(),
            transaction_id: new_uuid_v4(),
            action: TransactionAction::Rollback,
            old_current: Some(commit_v1.clone()),
            old_previous: Some(commit_v0.clone()),
            new_current: commit_v0.clone(),
            state: TransactionState::Prepared,
            backup_dir_name: None,
        };
        mgr.write_transaction(&rollback_tx).unwrap();
        let settled_rb = mgr.recover(false).unwrap();
        assert!(!settled_rb.transaction_pending);
        assert_eq!(settled_rb.current.as_deref(), Some(commit_v0.as_str()));
        assert_eq!(settled_rb.previous.as_deref(), Some(commit_v1.as_str()));

        // Explicit rollback from v0 -> v1 via FirmwareManager trait!
        let rolled = FirmwareManager::rollback(&mgr).unwrap();
        assert_eq!(rolled.commit_sha, commit_v1);
        assert_eq!(rolled.stage, UpdateStage::RolledBack);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn blocks_concurrent_install_when_maintenance_lock_is_held() {
        let (root, paths) = temp_env("lock-busy");
        let sysctl = MockSystemctl::new();
        let health = Arc::new(ToggleHealth {
            healthy: AtomicBool::new(true),
        });
        let mgr = ReleaseManager::new(paths.clone(), sysctl, health);

        let commit = "d".repeat(40);
        let b1 = root.join("bundles/v1");
        build_valid_bundle(&b1, "0.3.0", &commit, &[]);

        let _capture_lock =
            acquire_maintenance_lock(&paths.run_dir, LockMode::Exclusive, true).unwrap();
        let err = mgr.install(&b1, false).unwrap_err();
        assert!(matches!(err, DeployError::Blocked { .. }));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn selects_customer_avahi_asset_and_delegates_service_start_recovery_when_lock_held() {
        let (root, paths) = temp_env("customer-avahi");
        let sysctl = MockSystemctl::new();
        let health = Arc::new(ToggleHealth {
            healthy: AtomicBool::new(true),
        });
        let mgr = ReleaseManager::new(paths.clone(), sysctl, health);

        fs::create_dir_all(&paths.config_root).unwrap();
        fs::write(
            paths.config_root.join("device.json"),
            b"{\"security\":{\"profile\":\"customer\"}}\n",
        )
        .unwrap();

        let commit = "e".repeat(40);
        let b1 = root.join("bundles/v1");
        build_valid_bundle(
            &b1,
            "0.3.0",
            &commit,
            &[
                ("miro-ego.avahi", b"<service>http</service>\n", false),
                (
                    "miro-ego-customer.avahi",
                    b"<service>https</service>\n",
                    false,
                ),
            ],
        );

        mgr.install(&b1, true).unwrap();
        let avahi = fs::read_to_string(root.join("etc/avahi/services/miro-ego.service")).unwrap();
        assert!(avahi.contains("https"));

        // While deployment.lock is held with no pending transaction, recover(service_start=true)
        // delegates cleanly; recover(service_start=false) returns Blocked.
        let _deploy_guard =
            acquire_flock(paths.deployment_lock_file(), LockMode::Exclusive, true).unwrap();
        let delegated = mgr.recover(true).unwrap();
        assert!(delegated.recovery_delegated);
        assert_eq!(delegated.current.as_deref(), Some(commit.as_str()));
        assert!(matches!(
            mgr.recover(false),
            Err(DeployError::Blocked { .. })
        ));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stages_voice_assets_runs_bootstrap_and_probes_customer_tls_health() {
        use miro_ego_core::config::{
            AudioConfig, CameraConfig, DEVICE_CONFIG_SCHEMA, DeviceConfig, DeviceIdentity,
            EncodingPreset, ListenConfig, RecordingEncoding, SecurityConfig, StorageConfig,
        };
        use rustls::pki_types::PrivateKeyDer;
        use rustls::{ServerConfig, ServerConnection};
        use std::net::TcpListener;

        let (root, paths) = temp_env("tls-bootstrap");
        fs::create_dir_all(&paths.config_root).unwrap();

        // Generate self-signed cert via rcgen without 127.0.0.1 SAN (proving pinned DER cert
        // verification succeeds despite hostname mismatch, while wrong cert is rejected!).
        let certified = rcgen::generate_simple_self_signed(vec!["miro-ego-device.local".into()])
            .expect("rcgen self-signed");
        let cert_pem = certified.cert.pem();
        let key_pem = certified.key_pair.serialize_pem();

        let other_cert = rcgen::generate_simple_self_signed(vec!["attacker.local".into()]).unwrap();
        let wrong_cert_pem = other_cert.cert.pem();

        let cert_file = paths.config_root.join("tls-cert.pem");
        let key_file = paths.config_root.join("tls-key.pem");
        let tok_file = paths.config_root.join("bearer.token");
        fs::write(&cert_file, cert_pem.as_bytes()).unwrap();
        fs::write(&key_file, key_pem.as_bytes()).unwrap();
        fs::write(&tok_file, b"secret-customer-token-99\n").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let bound_port = listener.local_addr().unwrap().port();

        let dev_cfg = DeviceConfig {
            schema: DEVICE_CONFIG_SCHEMA.to_owned(),
            listen: ListenConfig {
                host: "0.0.0.0".to_owned(),
                port: bound_port,
            },
            camera: CameraConfig {
                device: PathBuf::from("/dev/video0"),
                width: 3840,
                height: 1080,
                fps: 60,
                frame_decimation: 2,
                exposure_time_absolute: None,
                calibration_file: None,
                camera_audio_offset_ns: 0,
                camera_imu_offset_ns: 0,
            },
            storage: StorageConfig {
                mountpoint: PathBuf::from("/data"),
                minimum_available_bytes: 1024,
                minimum_available_inodes: 64,
            },
            state_root: paths.state_root.clone(),
            device: DeviceIdentity {
                device_id: new_uuid_v4(),
                device_label: "Miro-Ego-ABCD1234".to_owned(),
                hardware_fingerprint: format!("sha256:{}", "f".repeat(64)),
            },
            security: SecurityConfig::Customer {
                isolated_network: true,
                bearer_token_file: tok_file,
                tls_certificate_file: cert_file,
                tls_private_key_file: key_file,
                principal_id: "customer-admin".to_owned(),
            },
            audio: AudioConfig::default(),
            recording: RecordingEncoding::from_preset(EncodingPreset::Efficient),
            segment_seconds: 5.0,
        };
        let cfg_path = paths.config_root.join("device.json");
        fs::write(&cfg_path, serde_json::to_vec_pretty(&dev_cfg).unwrap()).unwrap();

        // Spawn a minimal rustls HTTPS server requiring `Authorization: Bearer secret-customer-token-99`.
        let cert_der = certified.cert.der().clone();
        let key_der = PrivateKeyDer::try_from(certified.key_pair.serialize_der()).unwrap();
        let srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        );
        listener.set_nonblocking(true).unwrap();
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_srv_loop = Arc::clone(&stop_srv);
        let srv_handle = std::thread::spawn(move || {
            while !stop_srv_loop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(Duration::from_millis(500)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_millis(500)));
                        let conn = ServerConnection::new(Arc::clone(&srv_cfg)).unwrap();
                        let mut tls = StreamOwned::new(conn, tcp);
                        let mut buf = [0u8; 2048];
                        if let Ok(n) = tls.read(&mut buf) {
                            let req = String::from_utf8_lossy(&buf[..n]);
                            if req.contains("Authorization: Bearer secret-customer-token-99\r\n") {
                                let _ = tls.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                                );
                            } else {
                                let _ = tls.write_all(
                                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                            }
                            let _ = tls.flush();
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        // Wrong pinned cert MUST fail verification!
        let bad_checker = LocalHttpHealthChecker::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bound_port),
            Duration::from_millis(300),
        )
        .with_tls_and_bearer(
            wrong_cert_pem.as_bytes(),
            Some("secret-customer-token-99".to_owned()),
        )
        .unwrap();
        assert!(bad_checker.check_health().is_err());

        // `from_device_config_path` loads Customer cert + Bearer token + custom port and succeeds!
        let good_checker = Arc::new(
            LocalHttpHealthChecker::from_device_config_path(
                &cfg_path,
                "127.0.0.1:8080".parse().unwrap(),
                Duration::from_secs(3),
            )
            .unwrap(),
        );

        struct RecordingBootstrapSystemctl {
            bootstrap_calls: Mutex<Vec<(String, Vec<String>)>>,
        }
        impl SystemctlRunner for RecordingBootstrapSystemctl {
            fn run_systemctl(&self, _args: &[&str]) -> DeployResult<()> {
                Ok(())
            }
            fn unit_load_state(&self, unit: &str) -> DeployResult<String> {
                if unit == RECOVER_UNIT {
                    Ok("not-found".to_owned())
                } else {
                    Ok("loaded".to_owned())
                }
            }
            fn run_bootstrap_command(&self, program: &str, args: &[&str]) -> DeployResult<()> {
                self.bootstrap_calls.lock().unwrap().push((
                    program.to_owned(),
                    args.iter().map(|s| (*s).to_owned()).collect(),
                ));
                Ok(())
            }
        }

        let sysctl = Arc::new(RecordingBootstrapSystemctl {
            bootstrap_calls: Mutex::new(Vec::new()),
        });
        let mgr = ReleaseManager::new(paths.clone(), sysctl.clone(), good_checker);
        let commit = "9".repeat(40);
        let bundle_dir = root.join("bundles/v-voice");
        build_valid_bundle(
            &bundle_dir,
            "0.3.2",
            &commit,
            &[
                ("miro-ego.sysusers", b"u miro-ego - \"Miro-Ego\"\n", false),
                (
                    "miro-ego.tmpfiles",
                    b"d /run/miro-ego 0750 root miro-ego -\n",
                    false,
                ),
                ("90-miro-ego-leds.rules", b"SUBSYSTEM==\"leds\"\n", false),
                ("miro-ego-device-login", b"#!/bin/sh\nexit 0\n", true),
                (
                    "miro-ego-deploy.socket",
                    b"[Socket]\nListenStream=/run/miro-ego/deploy-control.sock\n",
                    false,
                ),
                (
                    "miro-ego-deploy.service",
                    b"[Service]\nExecStart=/opt/miro-ego/current/bin/miro-ego\n",
                    false,
                ),
                (
                    "share/voice/recording_started.wav",
                    b"RIFF$\x00\x00\x00WAVE",
                    false,
                ),
            ],
        );

        let st = mgr.install(&bundle_dir, true).unwrap();
        assert_eq!(st.current.as_deref(), Some(commit.as_str()));
        assert!(
            paths
                .releases_dir()
                .join(&commit)
                .join("share/voice/recording_started.wav")
                .is_file()
        );
        assert!(
            root.join("etc/udev/rules.d/90-miro-ego-leds.rules")
                .is_file()
        );
        assert!(
            root.join("usr/lib/systemd/system/miro-ego-deploy.socket")
                .is_file()
        );
        assert!(
            root.join("usr/lib/systemd/system/miro-ego-deploy.service")
                .is_file()
        );
        // Sensitive helper script must be staged `0o700` (never world-readable `0o755`) (`DEP-02`).
        let staged_login = paths
            .releases_dir()
            .join(&commit)
            .join("deploy/miro-ego/miro-ego-device-login");
        assert_eq!(
            fs::symlink_metadata(&staged_login)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        let calls = sysctl.bootstrap_calls.lock().unwrap();
        assert!(calls.iter().any(|(p, _)| p == "systemd-sysusers"));
        assert!(calls.iter().any(|(p, _)| p == "systemd-tmpfiles"));
        assert!(calls.iter().any(|(p, _)| p == "udevadm"));
        assert!(
            !calls
                .iter()
                .any(|(p, _)| p.ends_with("miro-ego-device-login")),
            "miro-ego-device-login must never be executed in customer profile"
        );

        stop_srv.store(true, Ordering::Release);
        srv_handle.join().unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn quiesce_omits_recover_unit_restarts_on_partial_failure_prunes_failed_release_and_keeps_deploy_socket()
     {
        let (root, paths) = temp_env("p0-01-p1-22");
        let fail_network_stop = Arc::new(AtomicBool::new(false));
        let fail_flag = Arc::clone(&fail_network_stop);

        struct SelectiveFailSystemctl {
            commands: Mutex<Vec<Vec<String>>>,
            fail_network_stop: Arc<AtomicBool>,
        }
        impl SystemctlRunner for SelectiveFailSystemctl {
            fn run_systemctl(&self, args: &[&str]) -> DeployResult<()> {
                self.commands
                    .lock()
                    .unwrap()
                    .push(args.iter().map(|s| (*s).to_owned()).collect());
                if self.fail_network_stop.load(Ordering::SeqCst)
                    && args == ["stop", NETWORK_SERVICE_UNIT]
                {
                    return Err(DeployError::Failed {
                        message: "simulated systemctl stop failure".to_owned(),
                    });
                }
                Ok(())
            }
            fn unit_load_state(&self, _unit: &str) -> DeployResult<String> {
                Ok("loaded".to_owned())
            }
        }

        let sysctl = Arc::new(SelectiveFailSystemctl {
            commands: Mutex::new(Vec::new()),
            fail_network_stop: fail_flag,
        });
        let health = Arc::new(ToggleHealth {
            healthy: AtomicBool::new(false),
        });
        let mgr = ReleaseManager::new(paths.clone(), sysctl.clone(), health.clone());

        let commit_v1 = "1".repeat(40);
        let commit_v2 = "2".repeat(40);
        let b1 = root.join("bundles/v1");
        let b2 = root.join("bundles/v2");
        build_valid_bundle(&b1, "0.3.0", &commit_v1, &[]);
        build_valid_bundle(&b2, "0.3.1", &commit_v2, &[]);

        // First-install activation failure:
        // 1) MUST prune failed candidate `releases/<commit_v1>` (no 512 MiB leak!)
        // 2) MUST NOT disable `miro-ego-deploy.socket`!
        assert!(mgr.install(&b1, true).is_err());
        assert!(!paths.releases_dir().join(&commit_v1).exists());
        {
            let cmds = std::mem::take(&mut *sysctl.commands.lock().unwrap());
            assert!(
                !cmds
                    .iter()
                    .any(|c| c == &["disable", "--now", DEPLOY_SOCKET_UNIT]),
                "activate_or_rollback must never disable miro-ego-deploy.socket"
            );
        }

        // Now succeed installing v1, verify run_dir mode preserves setgid 0o2750!
        health.healthy.store(true, Ordering::SeqCst);
        mgr.install(&b1, true).unwrap();
        assert_eq!(
            fs::symlink_metadata(&paths.run_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o2750
        );

        // Quiesce failure partway (after stopping miro-ego.service & network.socket) MUST:
        // - never invoke `stop miro-ego-recover.service`
        // - best-effort restart already-stopped units (`miro-ego-network.socket`, `miro-ego.service`)!
        sysctl.commands.lock().unwrap().clear();
        fail_network_stop.store(true, Ordering::SeqCst);
        assert!(mgr.install(&b2, true).is_err());
        {
            let cmds = std::mem::take(&mut *sysctl.commands.lock().unwrap());
            assert!(
                !cmds.iter().any(|c| c == &["stop", RECOVER_UNIT]),
                "quiesce_services must never stop miro-ego-recover.service"
            );
            assert!(
                cmds.iter()
                    .any(|c| c == &["start", "miro-ego-network.socket"])
            );
            assert!(cmds.iter().any(|c| c == &["start", "miro-ego.service"]));
            assert!(
                !cmds.iter().any(|c| {
                    c.first().map(String::as_str) == Some("disable")
                        && c.last().map(String::as_str) == Some(WATCHDOG_TIMER_UNIT)
                }),
                "DEP-04: quiesce_services must never disable {WATCHDOG_TIMER_UNIT}: {cmds:?}"
            );
            assert!(cmds.iter().any(|c| c == &["stop", WATCHDOG_TIMER_UNIT]));
            assert!(cmds.iter().any(|c| c == &["start", WATCHDOG_TIMER_UNIT]));
        }

        // Upgrade v1 -> v2 failing health check MUST prune failed `releases/<commit_v2>`!
        fail_network_stop.store(false, Ordering::SeqCst);
        health.healthy.store(false, Ordering::SeqCst);
        assert!(mgr.install(&b2, true).is_err());
        assert!(paths.releases_dir().join(&commit_v1).exists());
        assert!(
            !paths.releases_dir().join(&commit_v2).exists(),
            "failed candidate v2 release directory must be pruned on rollback"
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn upgrade_drops_maintenance_lock_before_activation_and_recover_delegates_switched_tx() {
        let (root, paths) = temp_env("no-self-conflict");
        let paths_for_probe = paths.clone();

        // Simulate real `miro-ego.service` startup inside `HealthChecker::check_health()`
        // (`start_services(true)`):
        // 1) `miro-ego-recover.service` runs `mgr_probe.recover(true)` while `deployment.lock` is
        //    held AND `install-transaction.json` is in `TransactionState::Switched`!
        // 2) `miro-ego.service` runs `recover_on_startup()` which acquires `maintenance.lock`
        //    exclusively non-blocking (`acquire_maintenance_lock`)!
        // 3) Concurrent deploy attempts MUST still be blocked by `deployment.lock`!
        struct DaemonStartupSimHealth {
            paths: ReleaseManagerPaths,
        }
        impl HealthChecker for DaemonStartupSimHealth {
            fn check_health(&self) -> DeployResult<()> {
                assert!(
                    acquire_flock(self.paths.deployment_lock_file(), LockMode::Exclusive, true)
                        .is_err(),
                    "deployment.lock MUST remain held exclusively during start_services(true)"
                );
                let _maint =
                    acquire_maintenance_lock(&self.paths.run_dir, LockMode::Exclusive, true)
                        .expect("maintenance.lock MUST be dropped before start_services(true)");

                let probe_mgr = ReleaseManager::new(
                    self.paths.clone(),
                    MockSystemctl::new(),
                    Arc::new(ToggleHealth {
                        healthy: AtomicBool::new(true),
                    }),
                );
                let tx_on_disk = probe_mgr
                    .read_transaction()
                    .unwrap()
                    .expect("Switched transaction should still be on disk during health check");
                assert_eq!(tx_on_disk.state, TransactionState::Switched);

                let rec = probe_mgr
                    .recover(true)
                    .expect("recover(service_start=true) must delegate cleanly on Switched + held deployment.lock");
                assert!(rec.recovery_delegated);
                Ok(())
            }
        }

        fs::create_dir_all(&paths.config_root).unwrap();
        fs::write(
            paths.config_root.join("device.json"),
            br#"{
                "device": { "device_label": "Miro-Ego-Lab42" },
                "listen": { "host": "0.0.0.0", "port": 9443 },
                "security": { "profile": "customer" }
            }"#,
        )
        .unwrap();

        let mgr = ReleaseManager::new(
            paths.clone(),
            MockSystemctl::new(),
            Arc::new(DaemonStartupSimHealth {
                paths: paths_for_probe,
            }),
        );

        let c1 = "1".repeat(40);
        let c2 = "2".repeat(40);
        let b1 = root.join("bundles/v1");
        let b2 = root.join("bundles/v2");
        build_valid_bundle(&b1, "0.3.0", &c1, &[]);
        build_valid_bundle(
            &b2,
            "0.3.1",
            &c2,
            &[(
                "deploy/miro-ego/miro-ego.service.d/20-v2.conf",
                b"[Service]\nEnvironment=FOO=bar\n",
                false,
            )],
        );

        let st1 = mgr.install(&b1, true).unwrap();
        assert_eq!(st1.current.as_deref(), Some(c1.as_str()));

        // Verify dynamic Avahi rendering from device.json (`device_label`, `port`, `_https._tcp`).
        let avahi_xml =
            fs::read_to_string(root.join("etc/avahi/services/miro-ego.service")).unwrap();
        assert!(
            avahi_xml.contains("<name replace-wildcards=\"no\">Miro-Ego-Lab42</name>"),
            "unexpected avahi XML: {avahi_xml}"
        );
        assert!(avahi_xml.contains("<port>9443</port>"));
        assert!(avahi_xml.contains("<type>_miro-ego._tcp</type>"));
        assert!(avahi_xml.contains("<type>_https._tcp</type>"));

        // Live upgrade v1 -> v2 succeeds without maintenance.lock or recover(true) self-conflict!
        let st2 = mgr.install(&b2, true).unwrap();
        assert_eq!(st2.current.as_deref(), Some(c2.as_str()));
        assert!(
            root.join("etc/systemd/system/miro-ego.service.d/20-v2.conf")
                .is_file()
        );

        // Live rollback v2 -> v1 also drops maintenance.lock before activation AND removes v2 drop-in!
        let st_rb = mgr.rollback(true).unwrap();
        assert_eq!(st_rb.current.as_deref(), Some(c1.as_str()));
        assert!(
            !root
                .join("etc/systemd/system/miro-ego.service.d/20-v2.conf")
                .exists(),
            "explicit rollback must remove v2-only drop-in"
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn same_commit_reinstall_persists_switched_tx_and_restores_backup_on_activation_failure() {
        let (root, paths) = temp_env("same-commit-backup");
        let c1 = "1".repeat(40);
        let b1 = root.join("bundles/v1");
        let b1_reinstall = root.join("bundles/v1-reinstall");
        build_valid_bundle(
            &b1,
            "0.3.0",
            &c1,
            &[("miro-ego.service", b"[Unit]\nDescription=orig\n", false)],
        );
        build_valid_bundle(
            &b1_reinstall,
            "0.3.0+patch1",
            &c1,
            &[
                ("miro-ego.service", b"[Unit]\nDescription=broken\n", false),
                (
                    "deploy/miro-ego/miro-ego.service.d/88-failed-same-commit.conf",
                    b"[Service]\nEnvironment=LEAKED=1\n",
                    false,
                ),
            ],
        );

        let health = Arc::new(ToggleHealth {
            healthy: AtomicBool::new(true),
        });
        let mgr = ReleaseManager::new(paths.clone(), MockSystemctl::new(), health.clone());
        mgr.install(&b1, true).unwrap();
        assert!(paths.deploy_state_root.is_dir());
        assert!(!paths.state_root.join("install-transaction.json").exists());

        // Check Switched transaction state during activation AND backup preservation on failure!
        struct VerifySwitchedThenFail {
            paths: ReleaseManagerPaths,
            saw_switched: AtomicBool,
        }
        impl HealthChecker for VerifySwitchedThenFail {
            fn check_health(&self) -> DeployResult<()> {
                let tx = ReleaseManager::new(
                    self.paths.clone(),
                    MockSystemctl::new(),
                    Arc::new(ToggleHealth {
                        healthy: AtomicBool::new(true),
                    }),
                )
                .read_transaction()
                .unwrap()
                .expect("Switched tx must exist during same-commit reinstall activation");
                assert_eq!(tx.state, TransactionState::Switched);
                self.saw_switched.store(true, Ordering::SeqCst);
                Err(DeployError::Failed {
                    message: "simulated same-commit activation failure".to_owned(),
                })
            }
        }
        let fail_health = Arc::new(VerifySwitchedThenFail {
            paths: paths.clone(),
            saw_switched: AtomicBool::new(false),
        });
        let mgr_fail =
            ReleaseManager::new(paths.clone(), MockSystemctl::new(), fail_health.clone());
        assert!(mgr_fail.install(&b1_reinstall, true).is_err());
        assert!(fail_health.saw_switched.load(Ordering::SeqCst));
        assert!(paths.activation_failure_file().is_file());

        // Backup of original 0.3.0 release MUST have been restored and failed drop-in pruned!
        let restored_meta = mgr.read_release_metadata(&c1).unwrap();
        assert_eq!(restored_meta.version, "0.3.0");
        let unit_txt =
            fs::read_to_string(root.join("usr/lib/systemd/system/miro-ego.service")).unwrap();
        assert!(unit_txt.contains("Description=orig"));
        assert!(
            !root
                .join("etc/systemd/system/miro-ego.service.d/88-failed-same-commit.conf")
                .exists(),
            "same-commit activation rollback must remove newly introduced drop-ins"
        );

        // Ensure drop-in allowlist & bundle path check reject arbitrary drop-in dirs and CRLF tokens.
        assert!(!crate::bundle::is_allowed_bundle_asset_path(
            "deploy/miro-ego/sshd.service.d/evil.conf"
        ));
        assert!(crate::bundle::is_allowed_bundle_asset_path(
            "deploy/miro-ego/fstrim.service.d/50-miro-ego-idle.conf"
        ));
        assert!(
            LocalHttpHealthChecker::new("127.0.0.1:8080".parse().unwrap(), Duration::from_secs(1))
                .with_tls_and_bearer(
                    rcgen::generate_simple_self_signed(vec!["localhost".into()])
                        .unwrap()
                        .cert
                        .pem()
                        .as_bytes(),
                    Some("bad\r\ntoken".to_owned()),
                )
                .is_err()
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn nm_wifi_powersave_dropin_sorts_after_distro_default() {
        let asset = DEPLOYMENT_ASSETS
            .iter()
            .find(|a| a.source_name == "zz-miro-ego-wifi-powersave.conf")
            .expect("zz-miro-ego-wifi-powersave.conf missing from DEPLOYMENT_ASSETS");
        assert_eq!(
            asset.dest_relative,
            "etc/NetworkManager/conf.d/zz-miro-ego-wifi-powersave.conf"
        );
        assert!(asset.source_name > "default-wifi-powersave-on.conf");
    }

    #[test]
    fn run_dir_enforces_setgid_2750_even_on_existing_0750_dir() {
        let (root, paths) = temp_env("run-dir-setgid");
        let health = Arc::new(ToggleHealth {
            healthy: AtomicBool::new(true),
        });
        let mgr = ReleaseManager::new(paths.clone(), MockSystemctl::new(), health);

        // Pre-create `run_dir` with 0o750 (missing setgid bit) to simulate an existing/upgraded dir.
        fs::create_dir_all(&paths.run_dir).unwrap();
        fs::set_permissions(&paths.run_dir, fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(
            fs::symlink_metadata(&paths.run_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o750
        );

        // `ensure_layout()` must upgrade existing 0o750 -> 0o2750.
        mgr.ensure_layout().unwrap();
        assert_eq!(
            fs::symlink_metadata(&paths.run_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o2750
        );

        // `install()` must preserve/restore 0o2750 even if stripped back to 0o750.
        let commit_v1 = "a".repeat(40);
        let b1 = root.join("bundles/v1");
        build_valid_bundle(&b1, "0.3.0", &commit_v1, &[]);
        fs::set_permissions(&paths.run_dir, fs::Permissions::from_mode(0o750)).unwrap();
        mgr.install(&b1, true).unwrap();
        assert_eq!(
            fs::symlink_metadata(&paths.run_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o2750
        );

        // `recover()` (boot-time `miro-ego-recover.service`) must enforce 0o2750 instead of stripping it.
        fs::set_permissions(&paths.run_dir, fs::Permissions::from_mode(0o750)).unwrap();
        mgr.recover(false).unwrap();
        assert_eq!(
            fs::symlink_metadata(&paths.run_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o2750
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn recover_restores_same_commit_backup_dir_instead_of_deleting_it() {
        let (root, paths) = temp_env("same-commit-backup-recover");
        let health = Arc::new(ToggleHealth {
            healthy: AtomicBool::new(true),
        });
        let mgr = ReleaseManager::new(paths.clone(), MockSystemctl::new(), health);

        let commit = "d".repeat(40);
        let b_old = root.join("bundles/old");
        build_valid_bundle(
            &b_old,
            "0.3.0",
            &commit,
            &[("miro-ego.service", b"[Unit]\nDescription=old-good\n", false)],
        );
        mgr.install(&b_old, true).unwrap();

        // Simulate a crashed same-commit in-place replace where `old` was moved to `.d...backup-*`
        // and replaced by a broken `releases/<commit>` before crash recovery runs.
        let release_dir = paths.releases_dir().join(&commit);
        let bak_name = format!(".{commit}.backup-{}", "1".repeat(32));
        let bak_dir = paths.releases_dir().join(&bak_name);
        fs::rename(&release_dir, &bak_dir).unwrap();
        fs::create_dir_all(&release_dir).unwrap();
        fs::write(release_dir.join("broken.marker"), b"corrupt").unwrap();

        let tx = InstallTransaction {
            schema: INSTALL_TRANSACTION_SCHEMA.to_owned(),
            transaction_id: new_uuid_v4(),
            action: TransactionAction::Install,
            old_current: Some(commit.clone()),
            old_previous: None,
            new_current: commit.clone(),
            state: TransactionState::Switched,
            backup_dir_name: Some(bak_name),
        };
        mgr.write_transaction(&tx).unwrap();

        let recovered = mgr.recover(false).unwrap();
        assert_eq!(recovered.current.as_deref(), Some(commit.as_str()));
        assert!(!recovered.transaction_pending);
        assert!(!bak_dir.exists(), "backup dir should be moved back");
        assert!(
            !release_dir.join("broken.marker").exists(),
            "corrupt replacement should be discarded"
        );
        assert!(
            fs::read_to_string(root.join("usr/lib/systemd/system/miro-ego.service"))
                .unwrap()
                .contains("old-good")
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn customer_profile_rejects_default_dev_signing_key_when_enforced() {
        let (root, paths) = temp_env("customer-dev-key-reject");
        let health = Arc::new(ToggleHealth {
            healthy: AtomicBool::new(true),
        });
        let mgr = ReleaseManager::new(paths.clone(), MockSystemctl::new(), health)
            .with_enforce_pinned_key_in_customer_profile(true);

        fs::create_dir_all(&paths.config_root).unwrap();
        fs::write(
            paths.config_root.join("device.json"),
            b"{\"security\":{\"profile\":\"customer\"}}\n",
        )
        .unwrap();

        let commit = "f".repeat(40);
        let b = root.join("bundles/v1");
        build_valid_bundle(&b, "0.3.0", &commit, &[]);

        if crate::bundle::is_using_default_dev_signing_key() {
            let err = mgr.install(&b, true).unwrap_err();
            assert!(
                err.to_string()
                    .contains("default development Ed25519 signing key"),
                "unexpected error: {err}"
            );
        }

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn live_upgrade_skips_unchanged_subsystem_reloads() {
        let (root, paths) = temp_env("skip-unchanged-bootstrap");
        let sysctl = MockSystemctl::new();
        let health = Arc::new(ToggleHealth {
            healthy: AtomicBool::new(true),
        });
        let mgr = ReleaseManager::new(paths.clone(), sysctl.clone(), health);

        let assets: &[(&str, &[u8], bool)] = &[
            ("miro-ego.service", b"[Unit]\nDescription=same\n", false),
            ("miro-ego.sysusers", b"u miro-ego -\n", false),
            (
                "miro-ego.tmpfiles",
                b"d /run/miro-ego 2750 root miro-ego -\n",
                false,
            ),
            ("90-miro-ego-leds.rules", b"SUBSYSTEM==\"leds\"\n", false),
            (
                "miro-ego-journal.conf",
                b"[Journal]\nSystemMaxUse=64M\n",
                false,
            ),
        ];

        let c1 = "1".repeat(40);
        let b1 = root.join("bundles/v1");
        build_valid_bundle(&b1, "0.3.0", &c1, assets);
        mgr.install(&b1, true).unwrap();

        // Clear recorded calls after first install, then upgrade to a new commit with identical
        // system assets: daemon-reload, sysusers, tmpfiles, udevadm, and journald restart must all
        // be skipped.
        sysctl.commands.lock().unwrap().clear();
        sysctl.bootstrap_commands.lock().unwrap().clear();

        let c2 = "2".repeat(40);
        let b2 = root.join("bundles/v2");
        build_valid_bundle(&b2, "0.3.1", &c2, assets);
        mgr.install(&b2, true).unwrap();

        let sc_calls = sysctl.commands.lock().unwrap().clone();
        let bs_calls = sysctl.bootstrap_commands.lock().unwrap().clone();
        assert!(
            !sc_calls
                .iter()
                .any(|c| c.first().map(String::as_str) == Some("daemon-reload")),
            "daemon-reload should be skipped when unit files are unchanged: {sc_calls:?}"
        );
        assert!(
            !sc_calls
                .iter()
                .any(|c| c.iter().any(|a| a == "systemd-journald.service")),
            "journald try-restart should be skipped when journald conf is unchanged: {sc_calls:?}"
        );
        assert!(
            bs_calls.is_empty(),
            "bootstrap subprocesses should be skipped when assets are unchanged: {bs_calls:?}"
        );

        // Public firmware mirror must exist under `state_root` (0o640) with zero idempotency data.
        let mirror_path = paths.firmware_public_status_file();
        assert!(mirror_path.is_file());
        assert_eq!(
            fs::symlink_metadata(&mirror_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        let mirror_raw = fs::read_to_string(&mirror_path).unwrap();
        assert!(!mirror_raw.contains("idempotency"));
        let mirror = mgr.read_public_firmware_status().unwrap();
        assert_eq!(mirror.schema, PUBLIC_FIRMWARE_STATUS_SCHEMA);
        assert!(mirror.activation_failure.is_none());

        // Same-commit in-place reinstall dropping a previously shipped drop-in must prune it
        // using `backup_dir` as `old_release_dir`.
        let c3 = "3".repeat(40);
        let b3_with_dropin = root.join("bundles/v3-with-dropin");
        let b3_without_dropin = root.join("bundles/v3-without-dropin");
        build_valid_bundle(
            &b3_with_dropin,
            "0.3.2",
            &c3,
            &[(
                "deploy/miro-ego/miro-ego.service.d/99-temp.conf",
                b"[Service]\nEnvironment=TMP_DROPIN=1\n",
                false,
            )],
        );
        build_valid_bundle(&b3_without_dropin, "0.3.2+clean", &c3, &[]);
        mgr.install(&b3_with_dropin, true).unwrap();
        let dropin_dest = root.join("etc/systemd/system/miro-ego.service.d/99-temp.conf");
        assert!(dropin_dest.is_file());
        mgr.install(&b3_without_dropin, true).unwrap();
        assert!(
            !dropin_dest.exists(),
            "same-commit reinstall must prune drop-ins removed from the release"
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn enforces_monotonic_anti_downgrade_and_recovers_dangling_backup_and_stale_ota() {
        let (root, paths) = temp_env("anti-downgrade-and-recover");
        let health = Arc::new(ToggleHealth {
            healthy: AtomicBool::new(true),
        });
        let mgr = ReleaseManager::new(paths.clone(), MockSystemctl::new(), health);

        let c_030 = "1".repeat(40);
        let c_029 = "2".repeat(40);
        let c_030_replay = "3".repeat(40);
        let c_030_pre = "4".repeat(40);
        let c_bad_ver = "5".repeat(40);
        let c_031 = "6".repeat(40);

        let b_030 = root.join("bundles/0.3.0");
        let b_029 = root.join("bundles/0.2.9");
        let b_030_replay = root.join("bundles/0.3.0-replay");
        let b_030_pre = root.join("bundles/0.3.0-patch1");
        let b_bad_ver = root.join("bundles/bad-ver");
        let b_031 = root.join("bundles/0.3.1");

        build_valid_bundle(&b_030, "0.3.0", &c_030, &[]);
        build_valid_bundle(&b_029, "0.2.9", &c_029, &[]);
        build_valid_bundle(&b_030_replay, "0.3.0", &c_030_replay, &[]);
        build_valid_bundle(&b_030_pre, "0.3.0-patch1", &c_030_pre, &[]);
        build_valid_bundle(&b_bad_ver, "not-a-semver", &c_bad_ver, &[]);
        build_valid_bundle(&b_031, "0.3.1", &c_031, &[]);

        mgr.install(&b_030, true).unwrap();

        // Older version rejected (`DEP-06`).
        let err_old = mgr.install(&b_029, true).unwrap_err();
        assert!(
            err_old.to_string().contains("downgrade_rejected"),
            "got: {err_old}"
        );

        // Same-version different-commit replay rejected (`DEP-06`).
        let err_same = mgr.install(&b_030_replay, true).unwrap_err();
        assert!(
            err_same.to_string().contains("downgrade_rejected"),
            "got: {err_same}"
        );

        // Prerelease of same version rejected (`DEP-06`).
        let err_pre = mgr.install(&b_030_pre, true).unwrap_err();
        assert!(
            err_pre.to_string().contains("downgrade_rejected"),
            "got: {err_pre}"
        );

        // Unparseable version fails closed (`DEP-06`).
        let err_bad = mgr.install(&b_bad_ver, true).unwrap_err();
        assert!(
            err_bad.to_string().contains("downgrade_rejected"),
            "got: {err_bad}"
        );

        // Strictly newer version succeeds.
        mgr.install(&b_031, true).unwrap();
        assert_eq!(
            mgr.status().unwrap().current.as_deref(),
            Some(c_031.as_str())
        );

        // Dangling `current` with `.backup-*` present and NO tx file recovers backup instead of
        // deleting it as orphan (`DEP-08`), and stale `.ota-*` dirs are swept (`DEP-09`).
        let cur_dir = paths.releases_dir().join(&c_031);
        let bak_dir = paths
            .releases_dir()
            .join(format!(".{c_031}.backup-{}", "a".repeat(32)));
        fs::rename(&cur_dir, &bak_dir).unwrap();
        let stale_ota = paths.deploy_state_root.join(".ota-stale-crash");
        fs::create_dir_all(&stale_ota).unwrap();

        let rec = mgr.recover(false).unwrap();
        assert_eq!(rec.current.as_deref(), Some(c_031.as_str()));
        assert!(cur_dir.join("release.json").is_file());
        assert!(!bak_dir.exists());
        assert!(!stale_ota.exists());

        // `sync_public_firmware_status` atomically replaces a symlink without following it (`DEP-01`).
        let external = root.join("outside-target.txt");
        fs::write(&external, b"untouched").unwrap();
        let mirror_path = paths.firmware_public_status_file();
        let _ = fs::remove_file(&mirror_path);
        symlink(&external, &mirror_path).unwrap();
        mgr.sync_public_firmware_status(None);
        assert_eq!(fs::read_to_string(&external).unwrap(), "untouched");
        assert!(
            fs::symlink_metadata(&mirror_path)
                .unwrap()
                .file_type()
                .is_file()
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn r2_dep01_dep02_dep03_dep10_dep11_systemd_units_and_scripts_regression() {
        let deploy_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/miro-ego");

        // R2-DEP-02: deploy & recover units must allow /sys writes (`ProtectKernelTunables=no` +
        // explicit `/proc/sys` ReadOnlyPaths) while keeping `RestrictSUIDSGID` absent.
        for unit in ["miro-ego-deploy.service", "miro-ego-recover.service"] {
            let text = fs::read_to_string(deploy_dir.join(unit)).unwrap();
            assert!(
                text.contains("\nProtectKernelTunables=no\n"),
                "{unit} must set ProtectKernelTunables=no"
            );
            assert!(
                text.contains("\nReadOnlyPaths=/proc/sys "),
                "{unit} must protect /proc/sys via ReadOnlyPaths"
            );
            assert!(
                !text.contains("\nProtectKernelTunables=yes"),
                "{unit} must not set ProtectKernelTunables=yes"
            );
            assert!(
                !text.contains("\nRestrictSUIDSGID=yes"),
                "{unit} must keep RestrictSUIDSGID absent for /run/miro-ego 02750"
            );
        }

        // R2-DEP-03: miro-ego.service & miro-ego-wifi-watchdog.service must NEVER bind-mount /data*.
        for unit in ["miro-ego.service", "miro-ego-wifi-watchdog.service"] {
            let text = fs::read_to_string(deploy_dir.join(unit)).unwrap();
            assert!(
                text.contains("\nProtectSystem=full\n"),
                "{unit} must use ProtectSystem=full"
            );
            assert!(
                !text.contains("\nProtectSystem=strict"),
                "{unit} must not use ProtectSystem=strict"
            );
            assert!(
                !text.contains("\nReadWritePaths=-/data")
                    && !text.contains("\nReadWritePaths=/data"),
                "{unit} must never bind-mount /data or /data/logs"
            );
        }
        let data_vol_unit =
            fs::read_to_string(deploy_dir.join("miro-ego-data-volume.service")).unwrap();
        for forbidden in [
            "\nProtectSystem=",
            "\nPrivateTmp=",
            "\nProtectHome=",
            "\nReadWritePaths=",
        ] {
            assert!(
                !data_vol_unit.contains(forbidden),
                "miro-ego-data-volume.service must stay free of mount-namespace directive {forbidden}"
            );
        }

        // R2-DEP-11: miro-ego-network.service TimeoutStopSec must exceed worst-case ~39s failover.
        let net_unit = fs::read_to_string(deploy_dir.join("miro-ego-network.service")).unwrap();
        let stop_secs: u64 = net_unit
            .lines()
            .find_map(|l| l.strip_prefix("TimeoutStopSec="))
            .and_then(|v| v.strip_suffix('s'))
            .and_then(|v| v.parse().ok())
            .expect("TimeoutStopSec=<N>s present in miro-ego-network.service");
        assert!(
            stop_secs >= 45,
            "R2-DEP-11: TimeoutStopSec ({stop_secs}s) must exceed worst-case ~39s failover"
        );

        // R2-DEP-01: Live execution of `miro-ego-device-login` verifying:
        // (1) non-0:0 CONFIG_FILE ownership rejected;
        // (2) `.ssh` symlink TOCTOU rejected without touching target;
        // (3) primary GID from passwd entry used (group != username) and `authorized_keys` installed;
        // (4) `authorized_keys` symlink rejected without touching target.
        let root = std::env::temp_dir().join(format!("miro-ego-r2-dep01-{}", new_uuid_v4()));
        fs::create_dir_all(&root).unwrap();
        let login_script = deploy_dir.join("miro-ego-device-login");
        let cfg_file = root.join("device-login.env");
        let dev_cfg = root.join("device.json");
        fs::write(&dev_cfg, br#"{"security":{"profile":"lab"}}"#).unwrap();
        fs::write(
            &cfg_file,
            "MIRO_EGO_DEVICE_LOGIN_ENABLED=1\nMIRO_EGO_DEVICE_LOGIN_USER=labuser\nMIRO_EGO_DEVICE_LOGIN_AUTHORIZED_KEYS_FILE=/etc/hosts\n",
        )
        .unwrap();
        fs::set_permissions(&cfg_file, fs::Permissions::from_mode(0o600)).unwrap();

        // (1) With real `stat`, non-root owned CONFIG_FILE must be refused!
        if unsafe { libc::geteuid() } != 0 {
            let out = Command::new("/bin/sh")
                .arg(&login_script)
                .env("MIRO_EGO_DEVICE_LOGIN_CONFIG", &cfg_file)
                .env("MIRO_EGO_DEVICE_CONFIG", &dev_cfg)
                .output()
                .unwrap();
            assert!(
                !out.status.success(),
                "R2-DEP-01: non-root owned CONFIG_FILE must be refused"
            );
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("unsafe ownership/mode"),
                "stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        // Verify `miro-ego-device-login` removes root `install -d -o/-g` TOCTOU, resolves primary
        // GID from passwd field 4, and uses dirfd-pinned `O_DIRECTORY | O_NOFOLLOW` + `fchown`.
        let login_src = fs::read_to_string(&login_script).unwrap();
        assert!(!login_src.contains("install -d -o"));
        assert!(login_src.contains("awk -F: '{print $4}'"));
        assert!(login_src.contains("O_DIRECTORY | os.O_NOFOLLOW"));
        assert!(login_src.contains("os.fchown(ssh_fd, uid, gid)"));
        assert!(login_src.contains("src_dir_fd=ssh_fd, dst_dir_fd=ssh_fd"));

        // Set up mock `stat` + `getent` with distinct primary GID (euid/egid of test runner so
        // `os.fchown` succeeds without root while exercising real Python O_NOFOLLOW + fstat checks).
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        if uid > 0 && gid > 0 && Path::new("/etc/hosts").is_file() {
            let bin_dir = root.join("bin");
            let fake_home = root.join("home-labuser");
            let victim_dir = root.join("victim-root-ssh");
            let victim_file = root.join("victim-file");
            fs::create_dir_all(&bin_dir).unwrap();
            fs::create_dir_all(&fake_home).unwrap();
            fs::create_dir_all(&victim_dir).unwrap();
            fs::write(&victim_file, b"untouched").unwrap();

            let fake_stat = bin_dir.join("stat");
            fs::write(
                &fake_stat,
                format!(
                    "#!/bin/sh\nif [ \"$3\" = '{}' ]; then printf '0:0:600\\n'; else printf '0:644\\n'; fi\n",
                    cfg_file.display()
                ),
            )
            .unwrap();
            fs::set_permissions(&fake_stat, fs::Permissions::from_mode(0o755)).unwrap();

            let fake_getent = bin_dir.join("getent");
            fs::write(
                &fake_getent,
                format!(
                    "#!/bin/sh\nprintf 'labuser:x:{uid}:{gid}::{}:/bin/bash\\n'\n",
                    fake_home.display()
                ),
            )
            .unwrap();
            fs::set_permissions(&fake_getent, fs::Permissions::from_mode(0o755)).unwrap();

            let path_env = format!(
                "{}:{}",
                bin_dir.display(),
                std::env::var("PATH").unwrap_or_default()
            );

            let hosts_is_root_owned = fs::metadata("/etc/hosts")
                .map(|m| m.uid() == 0 && (m.permissions().mode() & 0o022) == 0)
                .unwrap_or(false);

            if hosts_is_root_owned {
                // (2) `.ssh` symlink -> victim_dir MUST fail without touching victim_dir!
                symlink(&victim_dir, fake_home.join(".ssh")).unwrap();
                let sym_dir_out = Command::new("/bin/sh")
                    .arg(&login_script)
                    .env("PATH", &path_env)
                    .env("MIRO_EGO_DEVICE_LOGIN_CONFIG", &cfg_file)
                    .env("MIRO_EGO_DEVICE_CONFIG", &dev_cfg)
                    .output()
                    .unwrap();
                assert!(
                    !sym_dir_out.status.success(),
                    "R2-DEP-01: .ssh symlink must be rejected"
                );
                assert!(!victim_dir.join("authorized_keys").exists());
                fs::remove_file(fake_home.join(".ssh")).unwrap();

                // (3) Clean home installs `.ssh` (0700) and `authorized_keys` (0600) cleanly.
                let ok_out = Command::new("/bin/sh")
                    .arg(&login_script)
                    .env("PATH", &path_env)
                    .env("MIRO_EGO_DEVICE_LOGIN_CONFIG", &cfg_file)
                    .env("MIRO_EGO_DEVICE_CONFIG", &dev_cfg)
                    .output()
                    .unwrap();
                assert!(
                    ok_out.status.success(),
                    "device-login clean install failed: {}",
                    String::from_utf8_lossy(&ok_out.stderr)
                );
                assert_eq!(
                    fs::symlink_metadata(fake_home.join(".ssh"))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o700
                );
                assert_eq!(
                    fs::symlink_metadata(fake_home.join(".ssh/authorized_keys"))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o600
                );
                assert_eq!(
                    fs::read(fake_home.join(".ssh/authorized_keys")).unwrap(),
                    fs::read("/etc/hosts").unwrap()
                );

                // (4) `authorized_keys` symlink -> victim_file MUST fail without modifying victim_file!
                fs::remove_file(fake_home.join(".ssh/authorized_keys")).unwrap();
                symlink(&victim_file, fake_home.join(".ssh/authorized_keys")).unwrap();
                let sym_file_out = Command::new("/bin/sh")
                    .arg(&login_script)
                    .env("PATH", &path_env)
                    .env("MIRO_EGO_DEVICE_LOGIN_CONFIG", &cfg_file)
                    .env("MIRO_EGO_DEVICE_CONFIG", &dev_cfg)
                    .output()
                    .unwrap();
                assert!(
                    !sym_file_out.status.success(),
                    "R2-DEP-01: authorized_keys symlink must be rejected"
                );
                assert_eq!(fs::read(&victim_file).unwrap(), b"untouched");
            } else {
                // In an unprivileged user-ns where host uid 0 maps to nobody (65534), verify the
                // Python fstat() guard rejects non-root-owned authorized_keys even with spoofed stat.
                let rej_out = Command::new("/bin/sh")
                    .arg(&login_script)
                    .env("PATH", &path_env)
                    .env("MIRO_EGO_DEVICE_LOGIN_CONFIG", &cfg_file)
                    .env("MIRO_EGO_DEVICE_CONFIG", &dev_cfg)
                    .output()
                    .unwrap();
                assert!(!rej_out.status.success());
                assert!(
                    String::from_utf8_lossy(&rej_out.stderr)
                        .contains("refusing unsafe authorized_keys source ownership/mode")
                );
            }
        }

        // R2-DEP-10 (shell part): `miro-ego-wifi-watchdog` treats `"action":"accepted"` as async
        // without immediately polling `watchdog-mode` or clearing `rescue-ap-idle-since`.
        let wd_root = root.join("watchdog");
        let wd_bin = wd_root.join("bin");
        let wd_run = wd_root.join("run");
        let wd_state = wd_root.join("state");
        fs::create_dir_all(&wd_bin).unwrap();
        fs::create_dir_all(&wd_run).unwrap();
        fs::create_dir_all(&wd_state).unwrap();
        let maint_lock = wd_root.join("maintenance.lock");
        let net_lock = wd_root.join("network-operation.lock");
        fs::write(&maint_lock, b"").unwrap();
        fs::write(&net_lock, b"").unwrap();
        fs::write(wd_run.join("rescue-ap-idle-since"), b"100\n").unwrap();
        let wd_mode_calls = wd_root.join("mode-calls.log");
        let fake_miro = wd_bin.join("miro-ego");
        fs::write(
            &fake_miro,
            format!(
                "#!/bin/sh\nif [ \"$2\" = \"rescue-reconnect\" ]; then\n  printf '{{\"action\":\"accepted\",\"ssid\":\"LabWiFi\"}}\\n'\n  exit 0\nfi\nprintf 'mode\\n' >> '{}'\nprintf 'defer\\n'\n",
                wd_mode_calls.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_miro, fs::Permissions::from_mode(0o755)).unwrap();
        let fake_iw = wd_bin.join("iw");
        fs::write(
            &fake_iw,
            "#!/bin/sh\nif [ \"$3\" = \"info\" ]; then printf 'Interface wlan0\\n\\ttype AP\\n'; fi\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&fake_iw, fs::Permissions::from_mode(0o755)).unwrap();
        let wd_path = format!(
            "{}:{}",
            wd_bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let wd_out = Command::new("/bin/sh")
            .arg(deploy_dir.join("miro-ego-wifi-watchdog"))
            .arg("check")
            .env("PATH", &wd_path)
            .env("WIFI_RESCUE_AP_IDLE_RECONNECT_SECONDS", "1")
            .env("WIFI_RESCUE_AP_RECONNECT_COOLDOWN_SECONDS", "1")
            .env("STATE_DIRECTORY", &wd_state)
            .env("RUNTIME_DIRECTORY", &wd_run)
            .env("MIRO_EGO_COMMAND", &fake_miro)
            .env("MIRO_EGO_NETWORK_OPERATION_LOCK_PATH", &net_lock)
            .env("MIRO_EGO_MAINTENANCE_LOCK", &maint_lock)
            .output()
            .unwrap();
        assert!(
            wd_out.status.success(),
            "watchdog async reconnect check failed: {}",
            String::from_utf8_lossy(&wd_out.stderr)
        );
        // Only the initial `ensure_wifi_client_mode` call should have queried `watchdog-mode`!
        assert_eq!(
            fs::read_to_string(&wd_mode_calls).unwrap().lines().count(),
            1,
            "R2-DEP-10: async accepted reconnect must not immediately re-poll watchdog-mode"
        );
        assert!(
            wd_run.join("rescue-ap-idle-since").is_file(),
            "R2-DEP-10: async accepted reconnect must not delete rescue-ap-idle-since"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r2_dep06_dep08_dep14_dep16_manager_hardening_and_poll_runner() {
        // R2-DEP-08: Explicit truthy parsing (`1`/`true`/`yes`); `0`/`false`/`no`/`""` must be false.
        for truthy in ["1", "true", "TRUE", "yes", " Yes "] {
            assert!(
                parse_truthy_env_value(truthy),
                "expected {truthy:?} to be truthy"
            );
        }
        for falsy in ["", "0", "false", "FALSE", "no", "off", "2", "disabled"] {
            assert!(
                !parse_truthy_env_value(falsy),
                "expected {falsy:?} to be falsy"
            );
        }

        // R2-DEP-06: `chown_tree_dirfd` safely traverses without `fchownat` fallback on openat error
        // (e.g. unreadable 0000 file) and skips symlinks, hardlinks, and depth-0 `skip_root_names`.
        let root = std::env::temp_dir().join(format!("miro-ego-r2-mgr-{}", new_uuid_v4()));
        let state_dir = root.join("state");
        fs::create_dir_all(state_dir.join("sub")).unwrap();
        fs::write(state_dir.join("firmware-status-public.json"), b"{}").unwrap();
        let unreadable = state_dir.join("sub/unreadable.dat");
        fs::write(&unreadable, b"x").unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        let hl_a = state_dir.join("hl_a");
        let hl_b = state_dir.join("hl_b");
        fs::write(&hl_a, b"hl").unwrap();
        fs::hard_link(&hl_a, &hl_b).unwrap();
        let target_outside = root.join("outside.txt");
        fs::write(&target_outside, b"outside").unwrap();
        symlink(&target_outside, state_dir.join("escape-link")).unwrap();

        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let state_fd = open_directory_safe(&state_dir).unwrap();
        chown_tree_dirfd(
            state_fd.as_raw_fd(),
            uid,
            gid,
            true,
            &[b"firmware-status-public.json"],
            true,
            0,
        );
        assert_eq!(fs::read(&target_outside).unwrap(), b"outside");
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600)).unwrap();

        // R2-DEP-14: `rollback_with_locks` restarts services and releases `maintenance.lock` if
        // `write_transaction` fails after `quiesce_services()`.
        struct BreakTxOnQuiesceSystemctl {
            inner: Arc<MockSystemctl>,
            tx_file: PathBuf,
            armed: AtomicBool,
        }
        impl SystemctlRunner for BreakTxOnQuiesceSystemctl {
            fn run_systemctl(&self, args: &[&str]) -> DeployResult<()> {
                self.inner.run_systemctl(args)?;
                if self.armed.load(Ordering::SeqCst) && args == ["stop", NETWORK_SERVICE_UNIT] {
                    let _ = fs::create_dir_all(self.tx_file.join("blocker"));
                }
                Ok(())
            }
            fn unit_load_state(&self, unit: &str) -> DeployResult<String> {
                self.inner.unit_load_state(unit)
            }
            fn run_bootstrap_command(&self, program: &str, args: &[&str]) -> DeployResult<()> {
                self.inner.run_bootstrap_command(program, args)
            }
        }
        let paths = ReleaseManagerPaths::for_system_root(root.join("sys"));
        let sysctl_inner = MockSystemctl::new();
        let sysctl = Arc::new(BreakTxOnQuiesceSystemctl {
            inner: sysctl_inner.clone(),
            tx_file: paths.transaction_file(),
            armed: AtomicBool::new(false),
        });
        let mgr = ReleaseManager::new(
            paths.clone(),
            sysctl.clone(),
            Arc::new(ToggleHealth {
                healthy: AtomicBool::new(true),
            }),
        );
        let c1 = "1".repeat(40);
        let c2 = "2".repeat(40);
        let b1 = root.join("b1");
        let b2 = root.join("b2");
        build_valid_bundle(&b1, "0.3.0", &c1, &[]);
        build_valid_bundle(&b2, "0.3.1", &c2, &[]);
        mgr.install(&b1, true).unwrap();
        mgr.install(&b2, true).unwrap();
        let _ = sysctl_inner.take_commands();

        // Arm fault injection so `write_transaction(&tx)` fails right after `quiesce_services()`!
        sysctl.armed.store(true, Ordering::SeqCst);
        let err = mgr.rollback(true).unwrap_err();
        assert!(
            err.to_string()
                .contains("failed writing install transaction"),
            "expected write_transaction failure, got: {err}"
        );
        let cmds: Vec<String> = sysctl_inner
            .take_commands()
            .into_iter()
            .map(|c| c.join(" "))
            .collect();
        assert!(
            cmds.iter().any(|c| c.starts_with("stop miro-ego.service")),
            "quiesce must have stopped miro-ego.service: {cmds:?}"
        );
        let last_stop = cmds
            .iter()
            .rposition(|c| c.starts_with("stop "))
            .expect("stop recorded");
        let restart_after_stop = cmds[last_stop + 1..]
            .iter()
            .any(|c| c.contains("miro-ego.service") && c.starts_with("enable --now"));
        assert!(
            restart_after_stop,
            "R2-DEP-14: rollback failure on write_transaction must restart quiesced services: {cmds:?}"
        );
        // `maintenance.lock` must be free immediately after rollback returns Err.
        let maint_guard = acquire_maintenance_lock(&paths.run_dir, LockMode::Exclusive, true);
        assert!(
            maint_guard.is_ok(),
            "R2-DEP-14: maintenance.lock must be released on rollback write_transaction failure"
        );
        drop(maint_guard);

        // R2-DEP-16(c): Single-thread poll() `run_command_bounded` bounds stdout/stderr and times out cleanly.
        let (code, stdout, stderr) = run_command_bounded(
            "/bin/sh",
            &[
                "-c",
                "head -c 400000 /dev/zero | tr '\\0' 'a'; printf 'err-ok' >&2",
            ],
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(stdout.len(), MAX_BOUNDED_COMMAND_OUTPUT_BYTES);
        assert_eq!(stderr, "err-ok");

        let hang_start = Instant::now();
        let hang_err =
            run_command_bounded("/bin/sh", &["-c", "sleep 10"], Duration::from_millis(150))
                .unwrap_err();
        assert!(
            hang_err.to_string().contains("timed out"),
            "got: {hang_err}"
        );
        assert!(hang_start.elapsed() < Duration::from_secs(2));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn v34_dep01_dep04_dep06_gap01_dep10_dep13_units_and_scripts_regression() {
        let deploy_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/miro-ego");

        // DEP-01: miro-ego-button.service locks down /dev and /sys.
        let button_unit = fs::read_to_string(deploy_dir.join("miro-ego-button.service")).unwrap();
        assert!(button_unit.contains("\nDevicePolicy=closed\n"));
        assert!(button_unit.contains("\nDeviceAllow=char-gpiochip rw\n"));
        assert!(button_unit.contains("\nRestrictNamespaces=yes\n"));
        assert!(button_unit.contains("\nSystemCallArchitectures=native\n"));
        assert!(
            button_unit.contains("\nReadOnlyPaths=/sys\n"),
            "button unit must set ReadOnlyPaths=/sys"
        );
        assert!(
            !button_unit.contains("ReadWritePaths=-/sys/class/leds"),
            "button unit does not drive LEDs and must not request /sys/class/leds write access"
        );

        // DEP-06 + GAP-01: miro-ego.service hardening without breaking Hobot/V4L2/ION/ALSA/LEDs.
        let main_unit = fs::read_to_string(deploy_dir.join("miro-ego.service")).unwrap();
        assert!(main_unit.contains("\nTimeoutStopSec=120s\n"));
        assert!(main_unit.contains("\nLimitRTTIME=500000\n"));
        assert!(main_unit.contains("\nRestrictNamespaces=yes\n"));
        assert!(main_unit.contains("\nSystemCallArchitectures=native\n"));
        assert!(
            main_unit.contains("\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n")
        );
        assert!(
            !main_unit.contains("MemoryDenyWriteExecute=yes"),
            "miro-ego.service must not enable MemoryDenyWriteExecute for Hobot vendor libs"
        );
        assert!(
            !main_unit.contains("\nReadOnlyPaths=/sys\n"),
            "miro-ego.service must not mount /sys RO (breaks /sys/class/leds -> ../../devices symlinks with EROFS)"
        );
        assert!(
            main_unit.contains(
                "\nReadOnlyPaths=-/sys/kernel -/sys/module -/sys/firmware -/sys/power -/sys/fs -/sys/bus -/sys/block -/sys/hypervisor\n"
            ),
            "miro-ego.service must lock down non-device sysfs subtrees explicitly"
        );
        assert!(
            main_unit.contains("\nReadWritePaths=-/sys/class/leds\n"),
            "miro-ego.service must keep ReadWritePaths=-/sys/class/leds"
        );

        // DEP-06: miro-ego-wifi-watchdog.service hardening.
        let wd_unit =
            fs::read_to_string(deploy_dir.join("miro-ego-wifi-watchdog.service")).unwrap();
        assert!(wd_unit.contains("\nPrivateDevices=yes\n"));
        assert!(wd_unit.contains("\nProtectClock=yes\n"));
        assert!(wd_unit.contains("\nProtectKernelLogs=yes\n"));
        assert!(wd_unit.contains("\nProtectHostname=yes\n"));
        assert!(wd_unit.contains("\nReadOnlyPaths=/opt /var\n"));
        assert!(wd_unit.contains("\nAmbientCapabilities=\n"));
        assert!(wd_unit.contains("\nRestrictNamespaces=yes\n"));
        assert!(wd_unit.contains("\nSystemCallArchitectures=native\n"));

        // DEP-04 + DEP-06: deploy, recover, network units.
        let deploy_unit = fs::read_to_string(deploy_dir.join("miro-ego-deploy.service")).unwrap();
        let deploy_stop_secs: u64 = deploy_unit
            .lines()
            .find_map(|l| l.strip_prefix("TimeoutStopSec="))
            .and_then(|v| v.strip_suffix('s'))
            .and_then(|v| v.parse().ok())
            .expect("TimeoutStopSec present on miro-ego-deploy.service");
        assert!(
            deploy_stop_secs > ACTIVATION_SYSTEMCTL_TIMEOUT.as_secs(),
            "DEP-04: deploy TimeoutStopSec ({deploy_stop_secs}s) must exceed ACTIVATION_SYSTEMCTL_TIMEOUT"
        );
        for unit in [
            "miro-ego-deploy.service",
            "miro-ego-recover.service",
            "miro-ego-network.service",
        ] {
            let text = fs::read_to_string(deploy_dir.join(unit)).unwrap();
            assert!(text.contains("\nProtectKernelLogs=yes\n"), "{unit}");
            assert!(text.contains("\nProtectHostname=yes\n"), "{unit}");
            assert!(text.contains("\nRestrictNamespaces=yes\n"), "{unit}");
            assert!(
                text.contains("\nSystemCallArchitectures=native\n"),
                "{unit}"
            );
        }

        // DEP-06: miro-ego-data-volume.service bounds capabilities without mount namespaces.
        let dv_unit = fs::read_to_string(deploy_dir.join("miro-ego-data-volume.service")).unwrap();
        let cap_line = dv_unit
            .lines()
            .find(|l| l.starts_with("CapabilityBoundingSet="))
            .expect("data-volume unit must set CapabilityBoundingSet=");
        assert!(cap_line.contains("CAP_SYS_ADMIN"));
        assert!(cap_line.contains("CAP_SETUID"));
        assert!(cap_line.contains("CAP_SETGID"));
        for forbidden_cap in ["CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_BOOT"] {
            assert!(
                !cap_line.contains(forbidden_cap),
                "data-volume CapabilityBoundingSet must not include {forbidden_cap}"
            );
        }
        assert!(dv_unit.contains("\nAmbientCapabilities=\n"));

        // DEP-07: miro-ego-device-login fails closed on multiline customer JSON, corrupt JSON, and symlink.
        let root = std::env::temp_dir().join(format!("miro-ego-v34-scripts-{}", new_uuid_v4()));
        fs::create_dir_all(&root).unwrap();
        let login_script = deploy_dir.join("miro-ego-device-login");
        let cfg_file = root.join("device-login.env");
        fs::write(&cfg_file, "MIRO_EGO_DEVICE_LOGIN_ENABLED=1\n").unwrap();
        fs::set_permissions(&cfg_file, fs::Permissions::from_mode(0o600)).unwrap();

        let multiline_customer = root.join("customer-multiline.json");
        fs::write(
            &multiline_customer,
            "{\n  \"security\": {\n    \"profile\":\n      \"customer\"\n  }\n}\n",
        )
        .unwrap();
        let out_cust = Command::new("/bin/sh")
            .arg(&login_script)
            .env("MIRO_EGO_DEVICE_LOGIN_CONFIG", &cfg_file)
            .env("MIRO_EGO_DEVICE_CONFIG", &multiline_customer)
            .output()
            .unwrap();
        assert!(
            out_cust.status.success(),
            "DEP-07: multiline customer device.json must cleanly no-op (exit 0), stderr: {}",
            String::from_utf8_lossy(&out_cust.stderr)
        );

        let corrupt_dev = root.join("corrupt.json");
        fs::write(&corrupt_dev, b"{not valid json").unwrap();
        let out_corrupt = Command::new("/bin/sh")
            .arg(&login_script)
            .env("MIRO_EGO_DEVICE_LOGIN_CONFIG", &cfg_file)
            .env("MIRO_EGO_DEVICE_CONFIG", &corrupt_dev)
            .output()
            .unwrap();
        assert!(
            !out_corrupt.status.success(),
            "DEP-07: corrupt device.json must fail closed in miro-ego-device-login"
        );

        let sym_dev = root.join("symlink-device.json");
        symlink(&multiline_customer, &sym_dev).unwrap();
        let out_sym = Command::new("/bin/sh")
            .arg(&login_script)
            .env("MIRO_EGO_DEVICE_LOGIN_CONFIG", &cfg_file)
            .env("MIRO_EGO_DEVICE_CONFIG", &sym_dev)
            .output()
            .unwrap();
        assert!(
            !out_sym.status.success(),
            "DEP-07: symlink device.json must fail closed in miro-ego-device-login"
        );

        // DEP-10: miro-ego-wifi-watchdog rejects flag-injection / malformed interface, module, gateway.
        let wd_script = deploy_dir.join("miro-ego-wifi-watchdog");
        for (env_k, env_v) in [
            ("WIFI_INTERFACE", "-o"),
            ("WIFI_INTERFACE", "../eth0"),
            ("WIFI_INTERFACE", "abcdefghijklmnop"),
            ("WIFI_DRIVER_MODULE", "-f"),
            ("WIFI_DRIVER_MODULE", "mod;id"),
            ("WIFI_GATEWAY", "-c"),
            ("WIFI_GATEWAY", "999.1.1.1"),
            ("WIFI_GATEWAY", "01.2.3.4"),
        ] {
            let out = Command::new("/bin/sh")
                .arg(&wd_script)
                .arg("check")
                .env(env_k, env_v)
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(2),
                "DEP-10: watchdog must reject {env_k}={env_v:?} with exit 2"
            );
        }

        // DEP-13: miro-ego-recover tries previous/new_current BEFORE old_current on rollback tx.
        let rec_root = root.join("recover-root");
        let old_sha = "a".repeat(40);
        let prev_sha = "b".repeat(40);
        let old_bin_dir = rec_root.join("releases").join(&old_sha).join("bin");
        let prev_bin_dir = rec_root.join("releases").join(&prev_sha).join("bin");
        fs::create_dir_all(&old_bin_dir).unwrap();
        fs::create_dir_all(&prev_bin_dir).unwrap();
        symlink(
            PathBuf::from("releases").join(&prev_sha),
            rec_root.join("previous"),
        )
        .unwrap();
        symlink(
            PathBuf::from("releases").join(&old_sha),
            rec_root.join("current"),
        )
        .unwrap();
        let rec_log = root.join("recover-invocations.log");
        let broken_bin = old_bin_dir.join("miro-ego");
        fs::write(
            &broken_bin,
            format!(
                "#!/bin/sh\nprintf 'broken\\n' >> '{}'\nexit 42\n",
                rec_log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&broken_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let good_bin = prev_bin_dir.join("miro-ego");
        fs::write(
            &good_bin,
            format!(
                "#!/bin/sh\nprintf 'good\\n' >> '{}'\nexit 0\n",
                rec_log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&good_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let tx_file = root.join("install-transaction.json");
        fs::write(
            &tx_file,
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema": INSTALL_TRANSACTION_SCHEMA,
                "transaction_id": "tx-rb-1",
                "action": "rollback",
                "old_current": old_sha,
                "old_previous": prev_sha,
                "new_current": prev_sha,
                "state": "prepared",
                "backup_dir_name": null
            }))
            .unwrap(),
        )
        .unwrap();
        let rec_out = Command::new("/bin/sh")
            .arg(deploy_dir.join("miro-ego-recover"))
            .env("MIRO_EGO_TX_FILE", &tx_file)
            .env("MIRO_EGO_INSTALL_ROOT", &rec_root)
            .output()
            .unwrap();
        assert!(
            rec_out.status.success(),
            "DEP-13: rollback recovery must succeed via previous/good binary, stderr: {}",
            String::from_utf8_lossy(&rec_out.stderr)
        );
        assert_eq!(
            fs::read_to_string(&rec_log).unwrap().trim(),
            "good",
            "DEP-13: rollback recovery must invoke known-good previous binary BEFORE broken old_current"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn v34_dep03_dep04_dep05_dep07_dep12_manager_security_and_reliability_regression() {
        let (root, paths) = temp_env("v34-mgr-reg");
        let sysctl = MockSystemctl::new();
        let health = Arc::new(ToggleHealth {
            healthy: AtomicBool::new(true),
        });
        let mgr = ReleaseManager::new(paths.clone(), sysctl.clone(), health.clone());

        let c1 = "1".repeat(40);
        let c2 = "2".repeat(40);
        let c3 = "3".repeat(40);
        let b1 = root.join("b1");
        let b2 = root.join("b2");
        let b3 = root.join("b3");
        build_valid_bundle(
            &b1,
            "0.3.1",
            &c1,
            &[("miro-ego.service", b"[Unit]\nDescription=v1\n", false)],
        );
        build_valid_bundle(
            &b2,
            "0.3.2",
            &c2,
            &[("miro-ego.service", b"[Unit]\nDescription=v2\n", false)],
        );
        build_valid_bundle(
            &b3,
            "0.3.3",
            &c3,
            &[(
                "miro-ego.service",
                b"[Unit]\nDescription=v3-broken\n",
                false,
            )],
        );

        // DEP-03: `install(..., false)` and `rollback(false)` with existing release must NEVER
        // call `quiesce_services()` (`stop miro-ego.service`, `stop miro-ego-wifi-watchdog.timer`).
        mgr.install(&b1, true).unwrap();
        sysctl.take_commands();
        mgr.install(&b2, false).unwrap();
        let no_act_install_cmds = sysctl.take_commands();
        assert!(
            !no_act_install_cmds
                .iter()
                .any(|c| c.first().map(String::as_str) == Some("stop")),
            "DEP-03: install(..., false) must not quiesce running services: {no_act_install_cmds:?}"
        );
        mgr.rollback(false).unwrap();
        let no_act_rb_cmds = sysctl.take_commands();
        assert!(
            !no_act_rb_cmds
                .iter()
                .any(|c| c.first().map(String::as_str) == Some("stop")),
            "DEP-03: rollback(false) must not quiesce running services: {no_act_rb_cmds:?}"
        );

        // DEP-04: `recover(true)` ensures `WATCHDOG_TIMER_UNIT` is re-enabled when installed.
        sysctl.take_commands();
        mgr.recover(true).unwrap();
        let rec_cmds = sysctl.take_commands();
        assert!(
            rec_cmds
                .iter()
                .any(|c| c == &["enable", "--now", WATCHDOG_TIMER_UNIT]),
            "DEP-04: recover(true) must ensure {WATCHDOG_TIMER_UNIT} is enabled: {rec_cmds:?}"
        );

        // DEP-05: Automatic rollback completes even if `systemctl stop` fails on broken units.
        struct FailStopDuringRollbackSysctl {
            fail_stops: AtomicBool,
            commands: Mutex<Vec<Vec<String>>>,
        }
        impl SystemctlRunner for FailStopDuringRollbackSysctl {
            fn run_systemctl(&self, args: &[&str]) -> DeployResult<()> {
                self.commands
                    .lock()
                    .unwrap()
                    .push(args.iter().map(|s| (*s).to_owned()).collect());
                if self.fail_stops.load(Ordering::SeqCst) && args.first().copied() == Some("stop") {
                    return Err(DeployError::Failed {
                        message: "unit LoadState=error".to_owned(),
                    });
                }
                Ok(())
            }
            fn unit_load_state(&self, _unit: &str) -> DeployResult<String> {
                Ok("error".to_owned())
            }
        }
        struct TriggerStopFailHealth {
            sysctl: Arc<FailStopDuringRollbackSysctl>,
        }
        impl HealthChecker for TriggerStopFailHealth {
            fn check_health(&self) -> DeployResult<()> {
                // Once activation runs and health check fails, subsequent `stop` calls during
                // automatic rollback return Err (simulating broken unit files in candidate release).
                self.sysctl.fail_stops.store(true, Ordering::SeqCst);
                Err(DeployError::Failed {
                    message: "candidate health failed".to_owned(),
                })
            }
        }
        let dep05_sysctl = Arc::new(FailStopDuringRollbackSysctl {
            fail_stops: AtomicBool::new(false),
            commands: Mutex::new(Vec::new()),
        });
        let dep05_health = Arc::new(TriggerStopFailHealth {
            sysctl: Arc::clone(&dep05_sysctl),
        });
        let dep05_mgr = ReleaseManager::new(paths.clone(), dep05_sysctl.clone(), dep05_health);
        let rb_err = dep05_mgr.install(&b3, true).unwrap_err();
        assert!(
            rb_err
                .to_string()
                .contains(&format!("automatically rolled back to {c1}")),
            "DEP-05: rollback must complete despite broken unit stop errors, got: {rb_err}"
        );
        assert_eq!(
            dep05_mgr.status().unwrap().current.as_deref(),
            Some(c1.as_str())
        );
        assert!(
            fs::read_to_string(root.join("usr/lib/systemd/system/miro-ego.service"))
                .unwrap()
                .contains("Description=v1")
        );

        // DEP-07: `is_customer_tls_configured()` fails CLOSED on corrupt/oversized/symlink/unknown
        // `device.json`, and enforced ReleaseManager rejects default dev signing key in LAB profile too.
        let cfg_path = paths.config_root.join("device.json");
        let _ = fs::remove_file(&cfg_path);
        assert!(!mgr.is_customer_tls_configured());
        fs::write(&cfg_path, b"{\"security\":{\"profile\":\"lab\"}}\n").unwrap();
        assert!(!mgr.is_customer_tls_configured());
        fs::write(&cfg_path, b"{\"security\":{\"profile\":\"customer\"}}\n").unwrap();
        assert!(mgr.is_customer_tls_configured());
        fs::write(&cfg_path, b"{corrupt json").unwrap();
        assert!(mgr.is_customer_tls_configured());
        fs::write(&cfg_path, b"[]").unwrap();
        assert!(mgr.is_customer_tls_configured());
        fs::write(&cfg_path, b"{\"security\":{\"profile\":\"unexpected\"}}\n").unwrap();
        assert!(mgr.is_customer_tls_configured());
        fs::write(&cfg_path, vec![b' '; MAX_DEPLOY_JSON_BYTES + 16]).unwrap();
        assert!(mgr.is_customer_tls_configured());
        fs::write(&cfg_path, b"{\"security\":{\"profile\":\"lab\"}}\n").unwrap();

        if crate::bundle::is_using_default_dev_signing_key()
            && !env_flag_is_truthy("MIRO_EGO_ALLOW_DEV_SIGNING_KEY")
        {
            let enforced_lab = ReleaseManager::new(
                paths.clone(),
                MockSystemctl::new(),
                Arc::new(ToggleHealth {
                    healthy: AtomicBool::new(true),
                }),
            )
            .with_enforce_pinned_key_in_customer_profile(true);
            let err_dev = enforced_lab.install(&b3, true).unwrap_err();
            assert!(
                err_dev
                    .to_string()
                    .contains("default development Ed25519 signing key"),
                "DEP-07: enforced manager must reject dev key in lab profile too, got: {err_dev}"
            );
        }

        // DEP-12: `build_pinned_cert_verifier` / `build_pinned_tls_client_config` pins strictly
        // leaf `certs[0]`, rejecting a server presenting the second PEM block (intermediate/CA cert)!
        let leaf_cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let other_cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let combined_pem = format!("{}{}", leaf_cert.cert.pem(), other_cert.cert.pem());
        let _ = build_pinned_tls_client_config(combined_pem.as_bytes()).unwrap();
        let verifier = build_pinned_cert_verifier(combined_pem.as_bytes()).unwrap();
        let server_name = ServerName::try_from("localhost").unwrap();
        assert!(
            verifier
                .verify_server_cert(
                    leaf_cert.cert.der(),
                    &[],
                    &server_name,
                    &[],
                    UnixTime::now(),
                )
                .is_ok(),
            "DEP-12: leaf cert (certs[0]) must match pinned verifier"
        );
        assert!(
            verifier
                .verify_server_cert(
                    other_cert.cert.der(),
                    &[],
                    &server_name,
                    &[],
                    UnixTime::now(),
                )
                .is_err(),
            "DEP-12: non-leaf cert (certs[1]) must NOT match pinned leaf verifier"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
