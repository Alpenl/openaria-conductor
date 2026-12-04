//! ExFAT-only `MIRO-EGO` recording volume manager and storage reserve monitor.
//!
//! Strictly enforces that recordings, logs, and internal metadata live on the mounted
//! exFAT recording volume (`/data`) and **never** fall back to the 20 GiB ext4 system disk.

use crate::util::{VolumeHandleLease, now_rfc3339_utc, sweep_stale_atomic_temps};
use crate::{StorageError, StorageResult, VOLUME_METADATA_SCHEMA, VolumeInfo, VolumeManager};
use miro_ego_core::ids::{is_valid_uuid_v4, new_uuid_v4};
use miro_ego_core::paths::{DataVolumePaths, RECORDING_VOLUME_LABEL};
use miro_ego_core::sys::fs::{
    EXFAT_SUPER_MAGIC, fstat, fstatat_nofollow, fsync_directory, open_directory_safe, openat_retry,
    parse_strict_json_value, read_bounded_json, read_retry, set_exfat_hidden, write_bytes_atomic,
};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Linux `<linux/fs.h>` `FS_IOC_GETFSLABEL = _IOR(0x94, 49, char[256])`.
const FS_IOC_GETFSLABEL: libc::Ioctl = 0x8100_9431_u32 as libc::Ioctl;
const MOUNTINFO_CACHE_TTL: Duration = Duration::from_millis(500);
const WRITABLE_CACHE_TTL: Duration = Duration::from_millis(500);

/// Kernel / block-layer physical filesystem identity observed independently of `volume.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhysicalVolumeIdentity {
    pub label: Option<String>,
    pub uuid: Option<String>,
    pub partuuid: Option<String>,
}

pub const DATA_VOLUME_UUID_ENV: &str = "MIRO_EGO_DATA_VOLUME_UUID";
pub const DATA_VOLUME_PARTUUID_ENV: &str = "MIRO_EGO_DATA_VOLUME_PARTUUID";

/// Default minimum free space reserved on `/data` before refusing new captures (2 GiB).
pub const DEFAULT_MIN_AVAILABLE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default minimum available allocation units / inodes on `/data`.
pub const DEFAULT_MIN_AVAILABLE_INODES: u64 = 1024;
/// Minimum free space required on the 20 GiB system disk (`/var/lib/miro-ego`) (256 MiB).
pub const SYSTEM_RESERVE_BYTES: u64 = 256 * 1024 * 1024;
/// Minimum free inodes required on the system disk.
pub const SYSTEM_RESERVE_INODES: u64 = 1024;
/// Maximum allowed size of `/data/.miro-ego/volume.json`.
pub const MAX_VOLUME_METADATA_BYTES: usize = 8 * 1024;

/// Persistent volume identity metadata written to `/data/.miro-ego/volume.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeMetadata {
    pub schema: String,
    pub volume_id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initialized_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partuuid: Option<String>,
}

/// Storage budget entry matching OpenAPI `CaptureStorageBudget`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureStorageBudget {
    pub available_bytes: u64,
    pub required_bytes: u64,
}

/// Result of inspecting a mounted filesystem's capacity and writable flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsCapacity {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub available_inodes: u64,
    pub read_only: bool,
    pub writable: bool,
    pub is_exfat: bool,
    pub device_id: u64,
    pub mount_identity: String,
    pub mounted: bool,
}

/// Admitted recording volume state for a single mount generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeAdmission {
    pub mountpoint: PathBuf,
    pub volume_id: String,
    pub generation_id: String,
    pub label: String,
    pub uuid: String,
    pub partuuid: String,
    pub device_id: u64,
    pub mount_identity: String,
    pub is_exfat: bool,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub available_inodes: u64,
    pub writable: bool,
}

/// Outcome of a storage reserve check on `/data` (and optional system disk check).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReserveStatus {
    pub ok: bool,
    pub code: String,
    pub message: String,
    pub recording: Option<CaptureStorageBudget>,
    pub system: Option<CaptureStorageBudget>,
    pub available_bytes: u64,
    pub required_bytes: u64,
    pub available_inodes: u64,
    pub required_inodes: u64,
    pub writable: bool,
}

/// Policy knobs for [`ExfatVolumeManager`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumePolicy {
    pub minimum_available_bytes: u64,
    pub minimum_available_inodes: u64,
    pub system_state_root: Option<PathBuf>,
    pub require_exfat: bool,
    pub require_mountpoint: bool,
    pub expected_label: String,
    pub expected_uuid: Option<String>,
    pub expected_partuuid: Option<String>,
}

impl VolumePolicy {
    /// Strict production policy for `/data` (`MIRO-EGO` exFAT mountpoint).
    pub fn production(minimum_available_bytes: u64, minimum_available_inodes: u64) -> Self {
        Self {
            minimum_available_bytes,
            minimum_available_inodes,
            system_state_root: Some(PathBuf::from(miro_ego_core::paths::SYSTEM_STATE_DIR)),
            require_exfat: true,
            require_mountpoint: true,
            expected_label: RECORDING_VOLUME_LABEL.to_owned(),
            expected_uuid: None,
            expected_partuuid: None,
        }
    }

    /// Production policy populated with `MIRO_EGO_DATA_VOLUME_UUID` and
    /// `MIRO_EGO_DATA_VOLUME_PARTUUID` environment overrides when set.
    pub fn from_env_production() -> Self {
        Self::production(DEFAULT_MIN_AVAILABLE_BYTES, DEFAULT_MIN_AVAILABLE_INODES)
            .with_env_volume_identity()
    }

    /// Populate `expected_uuid` / `expected_partuuid` from `MIRO_EGO_DATA_VOLUME_{UUID,PARTUUID}`.
    pub fn with_env_volume_identity(mut self) -> Self {
        let env_uuid = std::env::var(DATA_VOLUME_UUID_ENV).ok();
        let env_partuuid = std::env::var(DATA_VOLUME_PARTUUID_ENV).ok();
        self.apply_volume_identity_overrides(env_uuid.as_deref(), env_partuuid.as_deref());
        self
    }

    /// Apply optional trimmed `uuid` and `partuuid` identity expectations.
    pub fn apply_volume_identity_overrides(&mut self, uuid: Option<&str>, partuuid: Option<&str>) {
        if let Some(u) = uuid.map(str::trim).filter(|s| !s.is_empty()) {
            self.expected_uuid = Some(u.to_owned());
        }
        if let Some(p) = partuuid.map(str::trim).filter(|s| !s.is_empty()) {
            self.expected_partuuid = Some(p.to_owned());
        }
    }

    /// Hermetic policy for local directory testing (still enforces writability and reserves).
    pub fn relaxed_for_tests(minimum_available_bytes: u64) -> Self {
        Self {
            minimum_available_bytes,
            minimum_available_inodes: 1,
            system_state_root: None,
            require_exfat: false,
            require_mountpoint: false,
            expected_label: RECORDING_VOLUME_LABEL.to_owned(),
            expected_uuid: None,
            expected_partuuid: None,
        }
    }
}

impl Default for VolumePolicy {
    fn default() -> Self {
        Self::production(DEFAULT_MIN_AVAILABLE_BYTES, DEFAULT_MIN_AVAILABLE_INODES)
    }
}

/// Passive mount observation collected while the volume is released for `SafeSwap`,
/// without opening the mountpoint directory so `umount /data` can never race with `EBUSY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleasedMountObservation {
    /// Mountpoint is present in `/proc/self/mountinfo` with this `mount:<id>:<maj>:<min>` identity.
    Mounted { mount_identity: String },
    /// Mountpoint is present in `/proc/self/mountinfo` AND a kernel unmount/remount event was
    /// observed since release (defending against Linux 6.1 `mnt_id` reuse on rapid card swaps).
    Remounted { mount_identity: String },
    /// Mountpoint is absent from `/proc/self/mountinfo` (unmounted).
    Unmounted,
    /// Probe does not support passive mountinfo observation (e.g. unit-test mock probe).
    Unsupported,
}

/// Platform filesystem probe abstracted so unit tests can simulate exFAT, unmounted,
/// read-only (`errors=remount-ro`), or low-space conditions deterministically.
pub trait VolumeProbe: Send + Sync {
    fn probe_volume(&self, mountpoint: &Path) -> io::Result<FsCapacity>;
    fn probe_system(&self, state_root: &Path) -> io::Result<(u64, u64)>;
    fn probe_physical_identity(
        &self,
        _mountpoint: &Path,
        _device_id: u64,
    ) -> PhysicalVolumeIdentity {
        PhysicalVolumeIdentity::default()
    }
    /// Observe whether `mountpoint` is still mounted (and its mount identity) without
    /// opening `mountpoint` itself. Used during `SafeSwap` release to avoid `umount` `EBUSY` races.
    fn observe_released_mount(&self, _mountpoint: &Path) -> ReleasedMountObservation {
        ReleasedMountObservation::Unsupported
    }
    /// Whether this probe inspects the host kernel's `/proc/self/mountinfo` table (so kernel
    /// `poll(POLLPRI | POLLERR)` and `IN_UNMOUNT` notifications apply to it).
    fn uses_kernel_mountinfo(&self) -> bool {
        false
    }
}

/// Real POSIX/Linux filesystem probe using `statvfs`, `fstatfs`, `/proc/self/mountinfo`,
/// and `access(W_OK)`.
#[derive(Debug, Default, Clone, Copy)]
pub struct PosixVolumeProbe;

impl VolumeProbe for PosixVolumeProbe {
    fn probe_volume(&self, mountpoint: &Path) -> io::Result<FsCapacity> {
        let dir = open_directory_safe(mountpoint)?;
        let st = fstat(dir.as_raw_fd())?;
        let is_exfat = is_exfat_strict(dir.as_raw_fd())?;
        let vfs = fstatvfs_fd(dir.as_raw_fd())?;
        #[allow(clippy::useless_conversion)]
        let frsize = u64::from(vfs.f_frsize);
        #[allow(clippy::useless_conversion)]
        let blocks = u64::from(vfs.f_blocks);
        #[allow(clippy::useless_conversion)]
        let bavail = u64::from(vfs.f_bavail);
        #[allow(clippy::useless_conversion)]
        let files = u64::from(vfs.f_files);
        #[allow(clippy::useless_conversion)]
        let favail = u64::from(vfs.f_favail);

        let total_bytes = frsize.saturating_mul(blocks);
        let available_bytes = frsize.saturating_mul(bavail);
        // exFAT has no fixed inode table and reports f_files == f_favail == 0;
        // use free allocation units as a conservative creation budget.
        let available_inodes = if files == 0 { bavail } else { favail };

        let read_only = (vfs.f_flag & libc::ST_RDONLY) != 0;
        let writable = !read_only && check_dir_fd_writable(dir.as_raw_fd());
        let (mounted, mount_identity) = inspect_mountinfo(mountpoint, st.st_dev, st.st_ino);

        Ok(FsCapacity {
            total_bytes,
            available_bytes,
            available_inodes,
            read_only,
            writable,
            is_exfat,
            device_id: st.st_dev,
            mount_identity,
            mounted,
        })
    }

    fn probe_system(&self, state_root: &Path) -> io::Result<(u64, u64)> {
        let dir = open_directory_safe(state_root)?;
        let vfs = fstatvfs_fd(dir.as_raw_fd())?;
        #[allow(clippy::useless_conversion)]
        let frsize = u64::from(vfs.f_frsize);
        #[allow(clippy::useless_conversion)]
        let bavail = u64::from(vfs.f_bavail);
        #[allow(clippy::useless_conversion)]
        let files = u64::from(vfs.f_files);
        #[allow(clippy::useless_conversion)]
        let favail = u64::from(vfs.f_favail);
        let available_inodes = if files == 0 { bavail } else { favail };
        Ok((frsize.saturating_mul(bavail), available_inodes))
    }

    fn probe_physical_identity(&self, mountpoint: &Path, device_id: u64) -> PhysicalVolumeIdentity {
        probe_linux_physical_identity(mountpoint, device_id)
    }

    fn observe_released_mount(&self, mountpoint: &Path) -> ReleasedMountObservation {
        // Strictly inspect `/proc/self/mountinfo` without opening `mountpoint`, preventing
        // kernel directory-FD `EBUSY` races with `umount /data` during `SafeSwap` (STO-06).
        let target = normalize_mountinfo_target(mountpoint);
        match fs::read_to_string("/proc/self/mountinfo") {
            Ok(content) => match parse_mountinfo_passive_identity(&content, &target) {
                Some(mount_identity) => ReleasedMountObservation::Mounted { mount_identity },
                None => ReleasedMountObservation::Unmounted,
            },
            Err(_) => ReleasedMountObservation::Unsupported,
        }
    }

    fn uses_kernel_mountinfo(&self) -> bool {
        true
    }
}

fn probe_fs_label_ioctl(mountpoint: &Path) -> Option<String> {
    let dir = open_directory_safe(mountpoint).ok()?;
    let mut raw = [0_u8; 256];
    // SAFETY: `raw` is a writable 256-byte stack buffer matching `FS_IOC_GETFSLABEL`.
    let rc = unsafe { libc::ioctl(dir.as_raw_fd(), FS_IOC_GETFSLABEL, raw.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    let nul_pos = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let text = std::str::from_utf8(&raw[..nul_pos]).ok()?.trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_owned())
    }
}

fn decode_udev_hex_escapes(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 3 < bytes.len()
            && bytes[i] == b'\\'
            && bytes[i + 1] == b'x'
            && bytes[i + 2].is_ascii_hexdigit()
            && bytes[i + 3].is_ascii_hexdigit()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 4])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn scan_dev_disk_by_dir(by_dir: &Path, device_id: u64) -> Option<String> {
    let entries = fs::read_dir(by_dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        // Follow symlink to block node and compare `st_rdev` with the mounted filesystem's `st_dev`.
        if let Ok(meta) = fs::metadata(&path)
            && meta.rdev() == device_id
            && let Some(name) = entry.file_name().to_str()
        {
            let decoded = decode_udev_hex_escapes(name);
            if !decoded.trim().is_empty() {
                return Some(decoded);
            }
        }
    }
    None
}

fn probe_linux_physical_identity(mountpoint: &Path, device_id: u64) -> PhysicalVolumeIdentity {
    let mut out = PhysicalVolumeIdentity {
        label: probe_fs_label_ioctl(mountpoint),
        uuid: None,
        partuuid: None,
    };
    let maj = linux_dev_major(device_id);
    let min = linux_dev_minor(device_id);
    if maj == 0 && min == 0 {
        return out;
    }

    let udev_path = PathBuf::from(format!("/run/udev/data/b{maj}:{min}"));
    if let Ok(text) = fs::read_to_string(udev_path) {
        for line in text.lines() {
            if let Some(val) = line.strip_prefix("E:ID_FS_LABEL=") {
                if out.label.is_none() && !val.trim().is_empty() {
                    out.label = Some(val.trim().to_owned());
                }
            } else if let Some(val) = line.strip_prefix("E:ID_FS_UUID=") {
                if !val.trim().is_empty() {
                    out.uuid = Some(val.trim().to_owned());
                }
            } else if let Some(val) = line.strip_prefix("E:ID_PART_ENTRY_UUID=")
                && !val.trim().is_empty()
            {
                out.partuuid = Some(val.trim().to_owned());
            }
        }
    }

    if out.label.is_none() {
        out.label = scan_dev_disk_by_dir(Path::new("/dev/disk/by-label"), device_id);
    }
    if out.uuid.is_none() {
        out.uuid = scan_dev_disk_by_dir(Path::new("/dev/disk/by-uuid"), device_id);
    }
    if out.partuuid.is_none() {
        out.partuuid = scan_dev_disk_by_dir(Path::new("/dev/disk/by-partuuid"), device_id);
    }
    out
}

fn is_exfat_strict(fd: libc::c_int) -> io::Result<bool> {
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    loop {
        let mut buf = MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: `buf` points to writable `libc::statfs` memory.
        if unsafe { libc::fstatfs(fd, buf.as_mut_ptr()) } == 0 {
            // SAFETY: kernel initialized `buf` on 0 return.
            let st = unsafe { buf.assume_init() };
            #[allow(clippy::useless_conversion)]
            let fs_type = i64::from(st.f_type);
            return Ok(fs_type == EXFAT_SUPER_MAGIC);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn fstatvfs_fd(fd: libc::c_int) -> io::Result<libc::statvfs> {
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    loop {
        let mut buf = MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: `buf` points to writable `libc::statvfs` memory.
        if unsafe { libc::fstatvfs(fd, buf.as_mut_ptr()) } == 0 {
            // SAFETY: kernel initialized `buf` on 0 return.
            return Ok(unsafe { buf.assume_init() });
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn check_dir_fd_writable(dir_fd: libc::c_int) -> bool {
    if dir_fd < 0 {
        return false;
    }
    let dot = c".";
    loop {
        // SAFETY: `dir_fd` is a valid open directory fd and `dot` is NUL-terminated.
        let rc = unsafe {
            libc::faccessat(
                dir_fd,
                dot.as_ptr(),
                libc::W_OK,
                libc::AT_EACCESS | libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            return true;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.raw_os_error() == Some(libc::EINVAL) {
            // Fallback for kernels/libcs rejecting AT_EACCESS | AT_SYMLINK_NOFOLLOW on `.`.
            loop {
                // SAFETY: `dir_fd` is a valid open directory fd and `dot` is NUL-terminated.
                let rc2 = unsafe { libc::faccessat(dir_fd, dot.as_ptr(), libc::W_OK, 0) };
                if rc2 == 0 {
                    return true;
                }
                let err2 = io::Error::last_os_error();
                if err2.kind() != io::ErrorKind::Interrupted {
                    return false;
                }
            }
        }
        return false;
    }
}

pub(crate) fn linux_dev_major(dev: u64) -> u32 {
    (((dev >> 8) & 0xfff) as u32) | (((dev >> 32) as u32) & !0xfff)
}

pub(crate) fn linux_dev_minor(dev: u64) -> u32 {
    ((dev & 0xff) as u32) | (((dev >> 12) as u32) & !0xff)
}

pub(crate) fn escape_mountinfo_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for ch in path.chars() {
        match ch {
            '\\' => out.push_str("\\134"),
            ' ' => out.push_str("\\040"),
            '\t' => out.push_str("\\011"),
            '\n' => out.push_str("\\012"),
            other => out.push(other),
        }
    }
    out
}

pub(crate) fn normalize_mountinfo_target(mountpoint: &Path) -> String {
    let mut normalized = PathBuf::new();
    let mut is_absolute = false;
    for comp in mountpoint.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => {
                is_absolute = true;
                normalized.push("/");
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() && !is_absolute {
                    normalized.push("..");
                }
            }
            Component::Normal(seg) => normalized.push(seg),
        }
    }
    let raw = normalized.to_string_lossy();
    let trimmed = if raw.is_empty() {
        if is_absolute { "/" } else { "." }
    } else if raw == "/" {
        "/"
    } else {
        raw.trim_end_matches('/')
    };
    escape_mountinfo_path(trimmed)
}

/// Extract the full topmost `/proc/self/mountinfo` line for `mountpoint_escaped`.
pub(crate) fn parse_mountinfo_entry_line<'a>(
    mountinfo_text: &'a str,
    mountpoint_escaped: &str,
) -> Option<&'a str> {
    let mut last_line: Option<&'a str> = None;
    for line in mountinfo_text.lines() {
        let mut fields = line.split_whitespace();
        let _mnt_id = fields.next();
        let _parent_id = fields.next();
        let _maj_min = fields.next();
        let _root = fields.next();
        let Some(target) = fields.next() else {
            continue;
        };
        let Some(_opts) = fields.next() else {
            continue;
        };
        if target == mountpoint_escaped {
            last_line = Some(line);
        }
    }
    last_line
}

/// Extract the topmost `mount:<id>:<maj>:<min>` identity for `mountpoint_escaped` directly
/// from `/proc/self/mountinfo` without requiring a directory FD or `st_dev`.
pub(crate) fn parse_mountinfo_passive_identity(
    mountinfo_text: &str,
    mountpoint_escaped: &str,
) -> Option<String> {
    let line = parse_mountinfo_entry_line(mountinfo_text, mountpoint_escaped)?;
    let mut fields = line.split_whitespace();
    let mount_id = fields.next()?;
    let _parent_id = fields.next()?;
    let maj_min = fields.next()?;
    Some(format!("mount:{mount_id}:{maj_min}"))
}

/// Kernel passive mount watcher held ONLY while the volume is released for `SafeSwap`.
///
/// Uses `/proc/self/mountinfo` `poll(POLLPRI | POLLERR)` and a best-effort `inotify(IN_UNMOUNT)`
/// watch so rapid `umount /data && mount /data` transitions between 1 Hz ticks are detected even
/// when Linux 6.1's `mnt_alloc_id()` reuses the freed `mnt_id`, while holding ZERO `/data` FDs
/// and ZERO `vfsmount` references.
struct ReleasedMountMonitor {
    mountinfo_fd: Option<File>,
    inotify_fd: Option<File>,
    baseline_line: Option<String>,
    saw_remount_event: bool,
}

impl ReleasedMountMonitor {
    fn open(target_mountpoint: &Path) -> Self {
        let mountinfo_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC)
            .open("/proc/self/mountinfo")
            .ok();
        let target_escaped = normalize_mountinfo_target(target_mountpoint);
        let baseline_line = fs::read_to_string("/proc/self/mountinfo")
            .ok()
            .and_then(|txt| parse_mountinfo_entry_line(&txt, &target_escaped).map(str::to_owned));

        // Attach a best-effort `IN_UNMOUNT` inotify watch while `/data` is still mounted.
        // Linux releases the `vfsmount` ref inside `inotify_add_watch` before returning, so
        // `umount /data` never gets `EBUSY` and fires `IN_UNMOUNT` on superblock teardown.
        let inotify_fd = attach_unmount_inotify(target_mountpoint);

        Self {
            mountinfo_fd,
            inotify_fd,
            baseline_line,
            saw_remount_event: false,
        }
    }

    fn check_remount_event(&mut self, target_mountpoint: &Path) -> bool {
        if self.saw_remount_event {
            return true;
        }
        let inotify_unmounted = self
            .inotify_fd
            .as_ref()
            .is_some_and(|fd| drain_inotify_unmount(fd.as_raw_fd()));
        if inotify_unmounted {
            self.saw_remount_event = true;
            return true;
        }

        let mountinfo_changed = self
            .mountinfo_fd
            .as_ref()
            .is_some_and(|fd| poll_mountinfo_pri_err(fd.as_raw_fd()));
        if mountinfo_changed {
            let target_escaped = normalize_mountinfo_target(target_mountpoint);
            let current_line = fs::read_to_string("/proc/self/mountinfo")
                .ok()
                .and_then(|txt| {
                    parse_mountinfo_entry_line(&txt, &target_escaped).map(str::to_owned)
                });
            // If the target's full mountinfo line changed (different mnt_id, parent_id, dev,
            // root, peer group, fstype, source, or options), or if `inotify` wasn't active to
            // rule out a rapid same-line superblock swap, flag a remount event.
            if current_line != self.baseline_line || self.inotify_fd.is_none() {
                self.baseline_line = current_line;
                self.saw_remount_event = true;
                return true;
            }
        }
        false
    }
}

fn attach_unmount_inotify(target_mountpoint: &Path) -> Option<File> {
    let c_path = CString::new(target_mountpoint.as_os_str().as_bytes()).ok()?;
    // SAFETY: `inotify_init1` takes flags only and returns a new owned fd or -1.
    let raw_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if raw_fd < 0 {
        return None;
    }
    // SAFETY: `raw_fd` is a valid newly opened inotify descriptor.
    let file = unsafe { File::from_raw_fd(raw_fd) };
    // `IN_UNMOUNT` is always delivered automatically on superblock unmount; subscribe to
    // `IN_ATTRIB | IN_DELETE_SELF` as a minimal low-noise mask with `IN_DONT_FOLLOW`.
    // SAFETY: `c_path` is NUL-terminated and `file` owns `raw_fd`.
    let wd = unsafe {
        libc::inotify_add_watch(
            file.as_raw_fd(),
            c_path.as_ptr(),
            libc::IN_DELETE_SELF | libc::IN_DONT_FOLLOW | libc::IN_ONLYDIR,
        )
    };
    if wd < 0 {
        return None;
    }
    Some(file)
}

fn drain_inotify_unmount(fd: RawFd) -> bool {
    let mut saw_unmount = false;
    let mut buf = [0_u8; 512];
    let hdr_size = std::mem::size_of::<libc::inotify_event>();
    loop {
        // SAFETY: `buf` is valid writable memory and `fd` is an open non-blocking inotify fd.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n <= 0 {
            let err = io::Error::last_os_error();
            if n < 0 && err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        let total = n as usize;
        let mut off = 0_usize;
        while off + hdr_size <= total {
            // SAFETY: `buf[off..off + hdr_size]` is valid for unaligned read of `inotify_event`.
            let ev = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(off).cast::<libc::inotify_event>())
            };
            if (ev.mask & (libc::IN_UNMOUNT | libc::IN_IGNORED)) != 0 {
                saw_unmount = true;
            }
            let step = hdr_size.saturating_add(ev.len as usize);
            if step == 0 {
                break;
            }
            off = off.saturating_add(step);
        }
    }
    saw_unmount
}

fn poll_mountinfo_pri_err(fd: RawFd) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLPRI | libc::POLLERR,
        revents: 0,
    };
    loop {
        // SAFETY: `pfd` points to one valid `pollfd` struct; timeout=0 is non-blocking.
        let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
        if rc > 0 {
            return (pfd.revents & (libc::POLLPRI | libc::POLLERR)) != 0;
        }
        if rc == 0 {
            return false;
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return false;
        }
    }
}

pub(crate) fn parse_mountinfo_for_target(
    mountinfo_text: &str,
    mountpoint_escaped: &str,
    st_dev: u64,
) -> Option<(bool, String)> {
    let expected_maj_min = format!("{}:{}", linux_dev_major(st_dev), linux_dev_minor(st_dev));
    let mut last_for_target: Option<(&str, &str)> = None;
    for line in mountinfo_text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 6 && fields[4] == mountpoint_escaped {
            last_for_target = Some((fields[0], fields[2]));
        }
    }
    if let Some((mount_id, maj_min)) = last_for_target {
        if maj_min == expected_maj_min {
            return Some((true, format!("mount:{mount_id}:{maj_min}")));
        }
        return Some((
            false,
            format!("mismatch:{mount_id}:{maj_min}:{expected_maj_min}"),
        ));
    }
    None
}

type MountinfoCacheKey = (PathBuf, u64, u64);
type MountinfoCacheEntry = (MountinfoCacheKey, Instant, (bool, String));

fn mountinfo_cache() -> &'static Mutex<Option<MountinfoCacheEntry>> {
    static CACHE: OnceLock<Mutex<Option<MountinfoCacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

fn inspect_mountinfo(mountpoint: &Path, st_dev: u64, st_ino: u64) -> (bool, String) {
    let key = (mountpoint.to_path_buf(), st_dev, st_ino);
    if let Ok(guard) = mountinfo_cache().lock()
        && let Some((ref cached_key, cached_at, ref cached_val)) = *guard
        && cached_key == &key
        && cached_at.elapsed() < MOUNTINFO_CACHE_TTL
    {
        return cached_val.clone();
    }

    let canonical = fs::canonicalize(mountpoint).unwrap_or_else(|_| mountpoint.to_path_buf());
    let target = escape_mountinfo_path(&canonical.to_string_lossy());
    let computed = if let Ok(content) = fs::read_to_string("/proc/self/mountinfo")
        && let Some(found) = parse_mountinfo_for_target(&content, &target, st_dev)
    {
        found
    } else {
        // Check parent st_dev difference as secondary mountpoint signal when not listed as mount target.
        let mounted = canonical
            .parent()
            .and_then(|p| fs::symlink_metadata(p).ok())
            .is_some_and(|parent_meta| parent_meta.dev() != st_dev);
        (mounted, format!("path:{st_dev}:{st_ino}"))
    };

    if let Ok(mut guard) = mountinfo_cache().lock() {
        *guard = Some((key, Instant::now(), computed.clone()));
    }
    computed
}

fn clear_mountinfo_cache() {
    if let Ok(mut guard) = mountinfo_cache().lock() {
        *guard = None;
    } else if let Err(poisoned) = mountinfo_cache().lock() {
        *poisoned.into_inner() = None;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VolumeMetaFileSig {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

#[derive(Debug, Clone)]
struct CachedVolumeAdmission {
    mount_dev_id: u64,
    mount_root_ino: u64,
    mount_identity: String,
    meta_sig: VolumeMetaFileSig,
    volume_id: String,
    label: String,
    uuid: String,
    partuuid: String,
}

impl VolumeMetaFileSig {
    fn from_stat(st: &libc::stat) -> StorageResult<Self> {
        let len = u64::try_from(st.st_size).map_err(|_| StorageError::VolumeInvalid {
            message: "volume metadata has negative size".to_owned(),
        })?;
        Ok(Self {
            dev: st.st_dev,
            ino: st.st_ino,
            len,
            mtime: st.st_mtime,
            mtime_nsec: st.st_mtime_nsec,
            ctime: st.st_ctime,
            ctime_nsec: st.st_ctime_nsec,
        })
    }
}

fn validate_volume_meta_stat(
    st: &libc::stat,
    expected_dev: u64,
) -> StorageResult<VolumeMetaFileSig> {
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(StorageError::VolumeInvalid {
            message: "volume metadata must be a non-symlink regular file".to_owned(),
        });
    }
    #[allow(clippy::useless_conversion)]
    let nlink = u64::from(st.st_nlink);
    if nlink != 1 {
        return Err(StorageError::VolumeInvalid {
            message: "volume metadata must not have hardlinks".to_owned(),
        });
    }
    if st.st_dev != expected_dev {
        return Err(StorageError::VolumeInvalid {
            message: "volume metadata crosses filesystem boundary".to_owned(),
        });
    }
    let sig = VolumeMetaFileSig::from_stat(st)?;
    if sig.len > MAX_VOLUME_METADATA_BYTES as u64 {
        return Err(StorageError::VolumeInvalid {
            message: format!(
                "volume metadata exceeds maximum size of {MAX_VOLUME_METADATA_BYTES} bytes"
            ),
        });
    }
    Ok(sig)
}

/// Concrete exFAT-only `MIRO-EGO` volume manager and reserve monitor.
#[derive(Clone)]
pub struct ExfatVolumeManager {
    paths: DataVolumePaths,
    policy: VolumePolicy,
    probe: Arc<dyn VolumeProbe>,
    released: Arc<AtomicBool>,
    open_handles: Arc<AtomicUsize>,
    cached_admission: Arc<Mutex<Option<CachedVolumeAdmission>>>,
    writable_cache: Arc<Mutex<Option<(Instant, bool)>>>,
    volume_id_sig_cache: Arc<Mutex<Option<(VolumeMetaFileSig, String)>>>,
    canonical_mountpoint: Arc<Mutex<Option<PathBuf>>>,
    released_mount_monitor: Arc<Mutex<Option<ReleasedMountMonitor>>>,
}

impl std::fmt::Debug for ExfatVolumeManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExfatVolumeManager")
            .field("mountpoint", &self.paths.mountpoint())
            .field("policy", &self.policy)
            .field("released", &self.is_volume_released())
            .field("open_handles", &self.open_handle_count())
            .finish()
    }
}

impl ExfatVolumeManager {
    pub fn new(paths: DataVolumePaths, policy: VolumePolicy) -> Self {
        Self::with_probe(paths, policy, Arc::new(PosixVolumeProbe))
    }

    pub fn with_probe(
        paths: DataVolumePaths,
        policy: VolumePolicy,
        probe: Arc<dyn VolumeProbe>,
    ) -> Self {
        let canonical = fs::canonicalize(paths.mountpoint()).ok();
        Self {
            paths,
            policy,
            probe,
            released: Arc::new(AtomicBool::new(false)),
            open_handles: Arc::new(AtomicUsize::new(0)),
            cached_admission: Arc::new(Mutex::new(None)),
            writable_cache: Arc::new(Mutex::new(None)),
            volume_id_sig_cache: Arc::new(Mutex::new(None)),
            canonical_mountpoint: Arc::new(Mutex::new(canonical)),
            released_mount_monitor: Arc::new(Mutex::new(None)),
        }
    }

    pub fn policy(&self) -> &VolumePolicy {
        &self.policy
    }

    fn refresh_canonical_mountpoint(&self) -> PathBuf {
        if let Ok(canon) = fs::canonicalize(self.paths.mountpoint()) {
            match self.canonical_mountpoint.lock() {
                Ok(mut guard) => *guard = Some(canon.clone()),
                Err(poisoned) => *poisoned.into_inner() = Some(canon.clone()),
            }
            return canon;
        }
        self.cached_canonical_mountpoint()
    }

    fn cached_canonical_mountpoint(&self) -> PathBuf {
        let cached = match self.canonical_mountpoint.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        cached.unwrap_or_else(|| self.paths.mountpoint().to_path_buf())
    }

    /// Invalidate the short-lived `is_mounted_and_writable()` cache (e.g. on disk I/O error).
    pub fn invalidate_writable_cache(&self) {
        match self.writable_cache.lock() {
            Ok(mut guard) => *guard = None,
            Err(poisoned) => *poisoned.into_inner() = None,
        }
        clear_mountinfo_cache();
    }

    fn update_writable_cache(&self, writable: bool) {
        let entry = Some((Instant::now(), writable));
        match self.writable_cache.lock() {
            Ok(mut guard) => *guard = entry,
            Err(poisoned) => *poisoned.into_inner() = entry,
        }
    }

    /// Invalidate any cached volume admission and mountinfo snapshot so the next
    /// [`Self::admit_cached`] call performs full physical-identity, `volume.json`, and
    /// canonical-directory verification.
    pub fn invalidate_admission_cache(&self) {
        match self.cached_admission.lock() {
            Ok(mut guard) => *guard = None,
            Err(poisoned) => *poisoned.into_inner() = None,
        }
        self.invalidate_writable_cache();
        match self.volume_id_sig_cache.lock() {
            Ok(mut guard) => *guard = None,
            Err(poisoned) => *poisoned.into_inner() = None,
        }
        clear_mountinfo_cache();
    }

    /// Whether the volume has been logically released for `SafeSwap` handoff.
    pub fn is_volume_released(&self) -> bool {
        self.released.load(Ordering::SeqCst)
    }

    /// Mark or clear the `SafeSwap` volume-released state across all handles to this manager.
    pub fn set_volume_released(&self, released: bool) {
        if released {
            let target = self.refresh_canonical_mountpoint();
            if self.probe.uses_kernel_mountinfo() {
                let monitor = ReleasedMountMonitor::open(&target);
                match self.released_mount_monitor.lock() {
                    Ok(mut guard) => *guard = Some(monitor),
                    Err(poisoned) => *poisoned.into_inner() = Some(monitor),
                }
            }
        } else {
            match self.released_mount_monitor.lock() {
                Ok(mut guard) => *guard = None,
                Err(poisoned) => *poisoned.into_inner() = None,
            }
        }
        self.released.store(released, Ordering::SeqCst);
        self.invalidate_admission_cache();
    }

    /// Shared atomic flag tracking whether the volume is logically released for `SafeSwap`.
    pub fn released_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.released)
    }

    /// Shared atomic counter tracking open artifact/log/audit handles on `/data`.
    pub fn handle_counter(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.open_handles)
    }

    /// Number of currently tracked open handles on `/data`.
    pub fn open_handle_count(&self) -> usize {
        self.open_handles.load(Ordering::SeqCst)
    }

    /// Acquire an RAII lease incrementing [`Self::open_handle_count`] until dropped.
    pub fn acquire_handle_lease(&self) -> VolumeHandleLease {
        VolumeHandleLease::acquire(Arc::clone(&self.open_handles))
    }

    /// Atomically acquire a [`VolumeHandleLease`] only if the volume is not released for `SafeSwap`,
    /// using a `SeqCst` increment-then-check barrier paired with [`Self::set_volume_released`] +
    /// [`Self::open_handle_count`].
    pub fn try_acquire_handle_lease(&self) -> Option<VolumeHandleLease> {
        VolumeHandleLease::try_acquire(Arc::clone(&self.open_handles), &self.released)
    }

    /// Fast mount & write-availability check used by audit/receipt/log paths so:
    /// 1) unmounted `/data` NEVER falls back to writing on the root ext4 filesystem, and
    /// 2) a `SafeSwap`-released volume (`is_volume_released() == true`) reports `false`
    ///    immediately via a single atomic load without opening `/data`, and
    /// 3) hot callers (such as `AuditLogger`) reuse a short TTL cache (invalidated on
    ///    `SafeSwap` release, admission invalidation, or disk I/O errors) to avoid per-event
    ///    `statfs`/`mountinfo` syscall overhead (STO-12).
    pub fn is_mounted_and_writable(&self) -> bool {
        if self.is_volume_released() {
            return false;
        }
        let cached = match self.writable_cache.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        };
        if let Some((checked_at, writable)) = cached
            && checked_at.elapsed() < WRITABLE_CACHE_TTL
        {
            return writable;
        }
        let ok = self.inspect_capacity_checked().is_ok();
        self.update_writable_cache(ok);
        ok
    }

    /// Uncached live mount & write-availability check (still honoring [`Self::is_volume_released`]).
    ///
    /// Bypasses `WRITABLE_CACHE_TTL` and `MOUNTINFO_CACHE_TTL` so capture/seal failure
    /// `media_lost` classification never observes a stale cached `writable == true` (R2-STO-01).
    pub fn is_mounted_and_writable_live(&self) -> bool {
        if self.is_volume_released() {
            return false;
        }
        self.invalidate_writable_cache();
        let ok = self.inspect_capacity_checked().is_ok();
        self.update_writable_cache(ok);
        ok
    }

    /// Raw physical mount & writability check ignoring [`Self::is_volume_released`],
    /// used by supervisor polling to detect card swap or remount after `SafeSwap`.
    pub fn is_raw_mounted_and_writable(&self) -> bool {
        self.inspect_capacity_checked().is_ok()
    }

    /// Passively observe whether the released mountpoint is still mounted (and its mount ID)
    /// via `/proc/self/mountinfo` without opening the mountpoint directory (`STO-06`, `R2-STO-02`).
    pub fn observe_released_mount(
        &self,
        released_mount_identity: Option<&str>,
    ) -> ReleasedMountObservation {
        let expects_mountinfo_entry = self.policy.require_mountpoint
            || released_mount_identity.is_some_and(|id| id.starts_with("mount:"));
        if !expects_mountinfo_entry {
            return ReleasedMountObservation::Unsupported;
        }
        let target = self.cached_canonical_mountpoint();
        let obs = self.probe.observe_released_mount(&target);
        if self.probe.uses_kernel_mountinfo() {
            let mut monitor_guard = match self.released_mount_monitor.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let monitor = monitor_guard.get_or_insert_with(|| ReleasedMountMonitor::open(&target));
            let remount_event = monitor.check_remount_event(&target);
            if remount_event && let ReleasedMountObservation::Mounted { mount_identity } = obs {
                return ReleasedMountObservation::Remounted { mount_identity };
            }
        }
        obs
    }

    /// Probe raw volume capacity/mount identity (ignoring `released` and policy writability errors)
    /// so supervisor loops can observe unmount -> remount transitions without stale mountinfo.
    pub fn probe_raw_volume(&self) -> Option<FsCapacity> {
        self.invalidate_writable_cache();
        match self.volume_id_sig_cache.lock() {
            Ok(mut guard) => *guard = None,
            Err(poisoned) => *poisoned.into_inner() = None,
        }
        clear_mountinfo_cache();
        let mountpoint = self.paths.mountpoint();
        let lstat = fs::symlink_metadata(mountpoint).ok()?;
        if lstat.file_type().is_symlink() || !lstat.is_dir() {
            return None;
        }
        self.probe.probe_volume(mountpoint).ok()
    }

    fn open_hidden_meta_dir_pinned(&self, expected_dev: Option<u64>) -> StorageResult<(File, u64)> {
        let mount_dir = open_directory_safe(self.paths.mountpoint()).map_err(|err| {
            StorageError::VolumeInvalid {
                message: format!("volume mountpoint unreadable or invalid: {err}"),
            }
        })?;
        let mount_st = fstat(mount_dir.as_raw_fd()).map_err(|err| StorageError::VolumeInvalid {
            message: format!("volume mountpoint stat failed: {err}"),
        })?;
        let mount_dev = mount_st.st_dev;
        if let Some(exp) = expected_dev
            && mount_dev != exp
        {
            return Err(StorageError::VolumeInvalid {
                message: "volume mountpoint device changed during verification".to_owned(),
            });
        }
        let meta_dir_name = self
            .paths
            .hidden_meta_dir()
            .file_name()
            .and_then(|n| CString::new(n.as_bytes()).ok())
            .ok_or_else(|| StorageError::VolumeInvalid {
                message: "invalid hidden metadata directory name".to_owned(),
            })?;
        let meta_dir = openat_retry(
            mount_dir.as_raw_fd(),
            &meta_dir_name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
        .map_err(|err| StorageError::VolumeInvalid {
            message: format!("volume metadata directory unreadable or invalid: {err}"),
        })?;
        let meta_dir_st =
            fstat(meta_dir.as_raw_fd()).map_err(|err| StorageError::VolumeInvalid {
                message: format!("volume metadata directory stat failed: {err}"),
            })?;
        if meta_dir_st.st_dev != mount_dev {
            return Err(StorageError::VolumeInvalid {
                message: "volume metadata directory crosses filesystem boundary".to_owned(),
            });
        }
        Ok((meta_dir, mount_dev))
    }

    fn stat_volume_metadata_sig_pinned(
        &self,
        expected_dev: Option<u64>,
    ) -> StorageResult<(VolumeMetaFileSig, File, u64)> {
        let (meta_dir, mount_dev) = self.open_hidden_meta_dir_pinned(expected_dev)?;
        let st = fstatat_nofollow(meta_dir.as_raw_fd(), c"volume.json").map_err(|err| {
            StorageError::VolumeInvalid {
                message: format!("volume metadata unreadable or missing: {err}"),
            }
        })?;
        let sig = validate_volume_meta_stat(&st, mount_dev)?;
        Ok((sig, meta_dir, mount_dev))
    }

    fn read_metadata_from_dir_fd(
        &self,
        meta_dir_fd: RawFd,
        mount_dev: u64,
    ) -> StorageResult<(VolumeMetadata, VolumeMetaFileSig)> {
        let mut file = openat_retry(
            meta_dir_fd,
            c"volume.json",
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
        .map_err(|err| StorageError::VolumeInvalid {
            message: format!("volume metadata unreadable or invalid: {err}"),
        })?;
        let opened = fstat(file.as_raw_fd()).map_err(|err| StorageError::VolumeInvalid {
            message: format!("volume metadata stat failed: {err}"),
        })?;
        let sig = validate_volume_meta_stat(&opened, mount_dev)?;

        let limit = MAX_VOLUME_METADATA_BYTES + 1;
        let mut payload = Vec::with_capacity((sig.len as usize).min(MAX_VOLUME_METADATA_BYTES));
        let mut buf = [0_u8; 4096];
        while payload.len() < limit {
            let to_read = buf.len().min(limit - payload.len());
            let read = read_retry(&mut file, &mut buf[..to_read]).map_err(|err| {
                StorageError::VolumeInvalid {
                    message: format!("volume metadata unreadable or invalid: {err}"),
                }
            })?;
            if read == 0 {
                break;
            }
            payload.extend_from_slice(&buf[..read]);
        }
        if payload.len() > MAX_VOLUME_METADATA_BYTES {
            return Err(StorageError::VolumeInvalid {
                message: format!(
                    "volume metadata exceeds maximum size of {MAX_VOLUME_METADATA_BYTES} bytes"
                ),
            });
        }
        let after = fstat(file.as_raw_fd()).map_err(|err| StorageError::VolumeInvalid {
            message: format!("volume metadata post-read stat failed: {err}"),
        })?;
        let after_sig = validate_volume_meta_stat(&after, mount_dev)?;
        if after_sig != sig || payload.len() as u64 != sig.len {
            return Err(StorageError::VolumeInvalid {
                message: "volume metadata changed during read".to_owned(),
            });
        }
        let strict_val =
            parse_strict_json_value(&payload, 8).map_err(|err| StorageError::VolumeInvalid {
                message: format!("volume metadata unreadable or invalid: {err}"),
            })?;
        let meta: VolumeMetadata =
            serde_json::from_value(strict_val).map_err(|err| StorageError::VolumeInvalid {
                message: format!("volume metadata unreadable or invalid: {err}"),
            })?;
        validate_volume_metadata(&meta, &self.policy)?;
        Ok((meta, sig))
    }

    fn read_metadata_with_sig(
        &self,
        expected_dev: Option<u64>,
    ) -> StorageResult<(VolumeMetadata, VolumeMetaFileSig)> {
        let (meta_dir, mount_dev) = self.open_hidden_meta_dir_pinned(expected_dev)?;
        self.read_metadata_from_dir_fd(meta_dir.as_raw_fd(), mount_dev)
    }

    /// Read and validate `/data/.miro-ego/volume.json` via fd-pinned `openat` + `fstat`/`st_dev`.
    pub fn read_metadata(&self) -> StorageResult<VolumeMetadata> {
        self.read_metadata_with_sig(None).map(|(meta, _)| meta)
    }

    /// Fast `volume_id` lookup guarded by fd-pinned `fstatat` + `st_dev` signature on
    /// `/data/.miro-ego/volume.json` so hot idempotency checks avoid re-opening and strict-parsing
    /// JSON when unchanged while preventing symlink or cross-device bypasses (`STO-15`, `R2-STO-08`).
    pub fn read_volume_id_cached(&self) -> StorageResult<String> {
        let clear_cache = || match self.volume_id_sig_cache.lock() {
            Ok(mut guard) => *guard = None,
            Err(poisoned) => *poisoned.into_inner() = None,
        };
        let (sig, meta_dir, mount_dev) = match self.stat_volume_metadata_sig_pinned(None) {
            Ok(tuple) => tuple,
            Err(err) => {
                clear_cache();
                return Err(err);
            }
        };
        let cached = match self.volume_id_sig_cache.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        if let Some((cached_sig, cached_vid)) = cached
            && cached_sig == sig
        {
            return Ok(cached_vid);
        }
        let (meta, opened_sig) =
            match self.read_metadata_from_dir_fd(meta_dir.as_raw_fd(), mount_dev) {
                Ok(pair) => pair,
                Err(err) => {
                    clear_cache();
                    return Err(err);
                }
            };
        let vid = meta.volume_id;
        match self.volume_id_sig_cache.lock() {
            Ok(mut guard) => *guard = Some((opened_sig, vid.clone())),
            Err(poisoned) => *poisoned.into_inner() = Some((opened_sig, vid.clone())),
        }
        Ok(vid)
    }

    fn verify_physical_identity(&self, device_id: u64) -> StorageResult<PhysicalVolumeIdentity> {
        let strict_physical_mount = self.policy.require_exfat || self.policy.require_mountpoint;
        if !strict_physical_mount
            && self.policy.expected_uuid.is_none()
            && self.policy.expected_partuuid.is_none()
        {
            // Relaxed local-directory mode (`--relaxed-volume` / hermetic tests): the backing
            // host filesystem (e.g. GitHub Actions ext4 rootfs labeled `cloudimg-rootfs`) is not a
            // dedicated `MIRO-EGO` exFAT mountpoint, so do not enforce host rootfs labels or leak
            // host UUID/PARTUUID into temp `volume.json`.
            return Ok(PhysicalVolumeIdentity::default());
        }
        let phys = self
            .probe
            .probe_physical_identity(self.paths.mountpoint(), device_id);
        if strict_physical_mount {
            match phys.label.as_deref() {
                Some(obs_label) if obs_label == self.policy.expected_label => {}
                Some(obs_label) => {
                    return Err(StorageError::VolumeInvalid {
                        message: format!(
                            "physical filesystem label '{obs_label}' does not match expected '{}'",
                            self.policy.expected_label
                        ),
                    });
                }
                None => {
                    return Err(StorageError::VolumeInvalid {
                        message: format!(
                            "physical filesystem label unavailable or empty; expected '{}'",
                            self.policy.expected_label
                        ),
                    });
                }
            }
        }
        if let Some(exp_uuid) = &self.policy.expected_uuid {
            match phys.uuid.as_deref() {
                Some(obs_uuid) if obs_uuid.eq_ignore_ascii_case(exp_uuid) => {}
                Some(obs_uuid) => {
                    return Err(StorageError::VolumeInvalid {
                        message: format!(
                            "physical filesystem UUID '{obs_uuid}' does not match expected '{exp_uuid}'"
                        ),
                    });
                }
                None => {
                    return Err(StorageError::VolumeInvalid {
                        message: format!(
                            "physical filesystem UUID unavailable; expected '{exp_uuid}'"
                        ),
                    });
                }
            }
        }
        if let Some(exp_partuuid) = &self.policy.expected_partuuid {
            match phys.partuuid.as_deref() {
                Some(obs_partuuid) if obs_partuuid.eq_ignore_ascii_case(exp_partuuid) => {}
                Some(obs_partuuid) => {
                    return Err(StorageError::VolumeInvalid {
                        message: format!(
                            "physical partition PARTUUID '{obs_partuuid}' does not match expected '{exp_partuuid}'"
                        ),
                    });
                }
                None => {
                    return Err(StorageError::VolumeInvalid {
                        message: format!(
                            "physical partition PARTUUID unavailable; expected '{exp_partuuid}'"
                        ),
                    });
                }
            }
        }
        Ok(phys)
    }

    /// Ensure `/data/.miro-ego/volume.json` exists with a valid UUIDv4 `volume_id`,
    /// returning `(metadata, created_new)`.
    pub fn ensure_metadata(&self) -> StorageResult<(VolumeMetadata, bool)> {
        let cap = self.inspect_capacity_checked()?;
        let phys = self.verify_physical_identity(cap.device_id)?;
        let meta_path = self.paths.volume_metadata_file();
        match fs::symlink_metadata(&meta_path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(StorageError::VolumeInvalid {
                        message: "volume metadata path must be a regular file".to_owned(),
                    });
                }
                let mut existing: VolumeMetadata =
                    read_bounded_json(&meta_path, MAX_VOLUME_METADATA_BYTES, 8).map_err(|err| {
                        StorageError::VolumeInvalid {
                            message: format!("volume metadata unreadable or invalid: {err}"),
                        }
                    })?;
                validate_volume_metadata_base(&existing, &self.policy.expected_label)?;
                let mut backfilled = false;
                if existing.uuid.is_none() && phys.uuid.is_some() {
                    existing.uuid = phys.uuid;
                    backfilled = true;
                }
                if existing.partuuid.is_none() && phys.partuuid.is_some() {
                    existing.partuuid = phys.partuuid;
                    backfilled = true;
                }
                validate_volume_metadata(&existing, &self.policy)?;
                if backfilled {
                    let mut bytes = serde_json::to_vec_pretty(&existing).map_err(|e| {
                        StorageError::VolumeInvalid {
                            message: format!("serialize volume metadata failed: {e}"),
                        }
                    })?;
                    bytes.push(b'\n');
                    write_bytes_atomic(&meta_path, &bytes, 0o640, true).map_err(|e| {
                        StorageError::io("volume_metadata_write_failed", "write volume.json", e)
                    })?;
                    self.invalidate_admission_cache();
                }
                Ok((existing, false))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let created = VolumeMetadata {
                    schema: VOLUME_METADATA_SCHEMA.to_owned(),
                    volume_id: new_uuid_v4(),
                    label: self.policy.expected_label.clone(),
                    initialized_at: Some(now_rfc3339_utc()),
                    uuid: phys.uuid,
                    partuuid: phys.partuuid,
                };
                validate_volume_metadata(&created, &self.policy)?;
                let mut bytes = serde_json::to_vec_pretty(&created).map_err(|e| {
                    StorageError::VolumeInvalid {
                        message: format!("serialize volume metadata failed: {e}"),
                    }
                })?;
                bytes.push(b'\n');
                write_bytes_atomic(&meta_path, &bytes, 0o640, true).map_err(|e| {
                    StorageError::io("volume_metadata_write_failed", "write volume.json", e)
                })?;
                self.invalidate_admission_cache();
                Ok((created, true))
            }
            Err(err) => Err(StorageError::io(
                "volume_metadata_stat_failed",
                "stat volume.json",
                err,
            )),
        }
    }

    fn validate_capacity(&self, cap: &FsCapacity) -> StorageResult<()> {
        if self.policy.require_mountpoint && !cap.mounted {
            return Err(StorageError::Unavailable {
                message: "recording volume is not mounted".to_owned(),
            });
        }
        if self.policy.require_exfat && !cap.is_exfat {
            return Err(StorageError::VolumeInvalid {
                message: "recording volume must be formatted as exFAT".to_owned(),
            });
        }
        if cap.read_only || !cap.writable {
            return Err(StorageError::Unavailable {
                message: "recording volume is read-only or not writable".to_owned(),
            });
        }
        Ok(())
    }

    /// Inspect raw capacity with fail-closed mount, exFAT, and read-only enforcement.
    pub fn inspect_capacity_checked(&self) -> StorageResult<FsCapacity> {
        self.inspect_capacity_checked_with_ino().map(|(cap, _)| cap)
    }

    fn inspect_capacity_checked_with_ino(&self) -> StorageResult<(FsCapacity, u64)> {
        let mountpoint = self.paths.mountpoint();
        let lstat = match fs::symlink_metadata(mountpoint) {
            Ok(meta) => meta,
            Err(err) => {
                self.invalidate_admission_cache();
                return Err(StorageError::Unavailable {
                    message: format!("recording volume mountpoint unavailable: {err}"),
                });
            }
        };
        if lstat.file_type().is_symlink() || !lstat.is_dir() {
            self.invalidate_admission_cache();
            return Err(StorageError::VolumeInvalid {
                message: "recording volume mountpoint must be a non-symlink directory".to_owned(),
            });
        }
        let root_ino = lstat.ino();
        let _ = self.refresh_canonical_mountpoint();

        let cap = match self.probe.probe_volume(mountpoint) {
            Ok(cap) => cap,
            Err(err) => {
                self.invalidate_admission_cache();
                return Err(StorageError::Unavailable {
                    message: format!("failed to probe recording volume: {err}"),
                });
            }
        };

        if let Err(err) = self.validate_capacity(&cap) {
            self.invalidate_admission_cache();
            self.update_writable_cache(false);
            return Err(err);
        }
        self.update_writable_cache(true);
        Ok((cap, root_ino))
    }

    /// Inspect volume metadata and raw capacity in a single volume probe so callers such as
    /// `GET /api/v1/device` can reuse `FsCapacity` for reserve checks without probing `/data` again.
    pub fn inspect_volume_and_capacity(
        &self,
    ) -> StorageResult<(VolumeInfo, FsCapacity, Option<VolumeMetadata>)> {
        let cap = self.inspect_capacity_checked()?;
        let meta = self.read_metadata().ok();
        let label = meta
            .as_ref()
            .map(|m| m.label.clone())
            .unwrap_or_else(|| self.policy.expected_label.clone());
        let uuid = meta
            .as_ref()
            .and_then(|m| m.uuid.clone())
            .or_else(|| meta.as_ref().map(|m| m.volume_id.clone()))
            .unwrap_or_default();
        let partuuid = meta
            .as_ref()
            .and_then(|m| m.partuuid.clone())
            .unwrap_or_default();

        let info = VolumeInfo {
            label,
            mountpoint: self.paths.mountpoint().to_path_buf(),
            uuid,
            partuuid,
            is_exfat: cap.is_exfat,
            total_bytes: cap.total_bytes,
            available_bytes: cap.available_bytes,
        };
        Ok((info, cap, meta))
    }

    /// Admit the recording volume, verifying mountpoint, exFAT policy, writability,
    /// `volume.json` identity, and same-device non-symlink canonical subdirectories.
    pub fn admit(
        &self,
        previous_binding: Option<(&str, u64, &str, &str)>,
    ) -> StorageResult<VolumeAdmission> {
        let (cap, root_ino) = self.inspect_capacity_checked_with_ino()?;
        self.admit_with_capacity(cap, root_ino, previous_binding, false)
    }

    /// Admit the recording volume and clear `volume_released` ONLY IF admission succeeds,
    /// keeping `cached_admission` warm for the next `start_capture` while never momentarily
    /// un-releasing `/data` when a swapped-in card is rejected (`R2-STO-02`).
    pub fn admit_and_clear_released(
        &self,
        previous_binding: Option<(&str, u64, &str, &str)>,
    ) -> StorageResult<VolumeAdmission> {
        let (cap, root_ino) = self.inspect_capacity_checked_with_ino()?;
        self.admit_with_capacity(cap, root_ino, previous_binding, true)
    }

    /// Steady-state fast-path admission for `start_capture`: verifies live mountpoint, exFAT
    /// policy, writability, and fresh capacity via a single `probe_volume()` call and reuses the
    /// previously validated physical identity, `volume.json` payload, and canonical-directory
    /// check when `(device_id, root_ino, mount_identity)` and `volume.json`'s `lstat` signature
    /// match and the volume is not released for `SafeSwap`.
    ///
    /// Automatically invalidates and falls back to full validation on any mount/inode/identity
    /// change, `volume.json` mutation, `SafeSwap` release, or volume error (100% fail-closed).
    pub fn admit_cached(
        &self,
        previous_binding: Option<(&str, u64, &str, &str)>,
    ) -> StorageResult<VolumeAdmission> {
        let (cap, root_ino) = self.inspect_capacity_checked_with_ino()?;
        if self.is_volume_released() {
            self.invalidate_admission_cache();
            return self.admit_with_capacity(cap, root_ino, previous_binding, false);
        }
        let cached_opt = match self.cached_admission.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        if let Some(cached) = cached_opt
            && cached.mount_dev_id == cap.device_id
            && cached.mount_root_ino == root_ino
            && cached.mount_identity == cap.mount_identity
            && let Ok((meta_sig, _, _)) = self.stat_volume_metadata_sig_pinned(Some(cap.device_id))
            && meta_sig == cached.meta_sig
        {
            let generation_id = resolve_generation_id(
                previous_binding,
                &cached.volume_id,
                cap.device_id,
                &cap.mount_identity,
            );
            return Ok(VolumeAdmission {
                mountpoint: self.paths.mountpoint().to_path_buf(),
                volume_id: cached.volume_id,
                generation_id,
                label: cached.label,
                uuid: cached.uuid,
                partuuid: cached.partuuid,
                device_id: cap.device_id,
                mount_identity: cap.mount_identity,
                is_exfat: cap.is_exfat,
                total_bytes: cap.total_bytes,
                available_bytes: cap.available_bytes,
                available_inodes: cap.available_inodes,
                writable: cap.writable,
            });
        }
        self.invalidate_admission_cache();
        self.admit_with_capacity(cap, root_ino, previous_binding, false)
    }

    fn admit_with_capacity(
        &self,
        cap: FsCapacity,
        root_ino: u64,
        previous_binding: Option<(&str, u64, &str, &str)>,
        clear_released_on_success: bool,
    ) -> StorageResult<VolumeAdmission> {
        let full_res: StorageResult<(VolumeAdmission, VolumeMetaFileSig)> = (|| {
            let phys = self.verify_physical_identity(cap.device_id)?;
            let (meta, meta_sig) = self.read_metadata_with_sig(Some(cap.device_id))?;

            // Verify all canonical subdirectories (`recordings/`, `logs/`, `updates/`, `.miro-ego/*`)
            // do not escape the recording volume via symlinks or cross-device mounts.
            let canonical_dirs = [
                self.paths.recordings_dir(),
                self.paths.logs_dir(),
                self.paths.updates_dir(),
                self.paths.hidden_meta_dir(),
                self.paths.index_dir(),
                self.paths.staging_dir(),
                self.paths.deleting_dir(),
                self.paths.quarantine_dir(),
                self.paths.audit_dir(),
                self.paths.receipts_dir(),
                self.paths.telemetry_dir(),
            ];
            for dir in &canonical_dirs {
                match fs::symlink_metadata(dir) {
                    Ok(dir_meta) => {
                        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
                            return Err(StorageError::VolumeInvalid {
                                message: format!(
                                    "canonical volume directory must not be a symlink or file: {}",
                                    dir.display()
                                ),
                            });
                        }
                        if dir_meta.dev() != cap.device_id {
                            return Err(StorageError::VolumeInvalid {
                                message: format!(
                                    "canonical volume directory crosses filesystem boundary: {}",
                                    dir.display()
                                ),
                            });
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(StorageError::io(
                            "volume_dir_stat_failed",
                            format!("stat canonical volume directory {}", dir.display()),
                            err,
                        ));
                    }
                }
            }

            let generation_id = resolve_generation_id(
                previous_binding,
                &meta.volume_id,
                cap.device_id,
                &cap.mount_identity,
            );

            Ok((
                VolumeAdmission {
                    mountpoint: self.paths.mountpoint().to_path_buf(),
                    volume_id: meta.volume_id,
                    generation_id,
                    label: meta.label,
                    uuid: meta.uuid.or(phys.uuid).unwrap_or_default(),
                    partuuid: meta.partuuid.or(phys.partuuid).unwrap_or_default(),
                    device_id: cap.device_id,
                    mount_identity: cap.mount_identity,
                    is_exfat: cap.is_exfat,
                    total_bytes: cap.total_bytes,
                    available_bytes: cap.available_bytes,
                    available_inodes: cap.available_inodes,
                    writable: cap.writable,
                },
                meta_sig,
            ))
        })();

        match full_res {
            Ok((admission, meta_sig)) => {
                if clear_released_on_success && self.is_volume_released() {
                    match self.released_mount_monitor.lock() {
                        Ok(mut guard) => *guard = None,
                        Err(poisoned) => *poisoned.into_inner() = None,
                    }
                    self.released.store(false, Ordering::SeqCst);
                }
                if !self.is_volume_released() {
                    let entry = CachedVolumeAdmission {
                        mount_dev_id: admission.device_id,
                        mount_root_ino: root_ino,
                        mount_identity: admission.mount_identity.clone(),
                        meta_sig,
                        volume_id: admission.volume_id.clone(),
                        label: admission.label.clone(),
                        uuid: admission.uuid.clone(),
                        partuuid: admission.partuuid.clone(),
                    };
                    match self.cached_admission.lock() {
                        Ok(mut guard) => *guard = Some(entry),
                        Err(poisoned) => *poisoned.into_inner() = Some(entry),
                    }
                    match self.volume_id_sig_cache.lock() {
                        Ok(mut guard) => *guard = Some((meta_sig, admission.volume_id.clone())),
                        Err(poisoned) => {
                            *poisoned.into_inner() = Some((meta_sig, admission.volume_id.clone()))
                        }
                    }
                }
                Ok(admission)
            }
            Err(err) => {
                self.invalidate_admission_cache();
                Err(err)
            }
        }
    }

    /// Check storage reserve thresholds on `/data` (and optional system disk).
    ///
    /// Never falls back to system disk when `/data` is unmounted, read-only, or full.
    pub fn check_reserve(&self) -> StorageResult<ReserveStatus> {
        let sys_stats = self.probe_system_stats();
        let cap = self.inspect_capacity_checked();
        Ok(self.evaluate_reserve(cap.as_ref(), sys_stats))
    }

    /// Check storage reserve thresholds using a previously probed [`FsCapacity`],
    /// avoiding a duplicate `probe_volume()` syscall on `/data` while still probing
    /// the optional system disk at most once.
    pub fn check_reserve_for_capacity(&self, cap: &FsCapacity) -> StorageResult<ReserveStatus> {
        let sys_stats = self.probe_system_stats();
        let validated = self.validate_capacity(cap).map(|()| cap);
        Ok(self.evaluate_reserve(validated.as_deref(), sys_stats))
    }

    /// Check storage reserve thresholds using a freshly admitted [`VolumeAdmission`],
    /// reusing its probed `/data` capacity so start-capture probes `/data` and the system
    /// disk once each.
    pub fn check_reserve_with_admission(
        &self,
        admission: &VolumeAdmission,
    ) -> StorageResult<ReserveStatus> {
        let cap = FsCapacity {
            total_bytes: admission.total_bytes,
            available_bytes: admission.available_bytes,
            available_inodes: admission.available_inodes,
            read_only: !admission.writable,
            writable: admission.writable,
            is_exfat: admission.is_exfat,
            device_id: admission.device_id,
            mount_identity: admission.mount_identity.clone(),
            mounted: true,
        };
        self.check_reserve_for_capacity(&cap)
    }

    fn evaluate_reserve(
        &self,
        cap_result: Result<&FsCapacity, &StorageError>,
        sys_stats: Result<Option<(u64, u64)>, io::Error>,
    ) -> ReserveStatus {
        let system_budget = sys_stats
            .as_ref()
            .ok()
            .copied()
            .flatten()
            .map(|(avail, _)| CaptureStorageBudget {
                available_bytes: avail,
                required_bytes: SYSTEM_RESERVE_BYTES,
            });

        let cap = match cap_result {
            Ok(cap) => cap,
            Err(err) => {
                return ReserveStatus {
                    ok: false,
                    code: err.code().to_owned(),
                    message: err.to_string(),
                    recording: None,
                    system: system_budget,
                    available_bytes: 0,
                    required_bytes: self.policy.minimum_available_bytes,
                    available_inodes: 0,
                    required_inodes: self.policy.minimum_available_inodes,
                    writable: false,
                };
            }
        };

        let recording_budget = Some(CaptureStorageBudget {
            available_bytes: cap.available_bytes,
            required_bytes: self.policy.minimum_available_bytes,
        });

        let system = match sys_stats {
            Ok(Some((sys_avail, sys_inodes))) => {
                let budget = Some(CaptureStorageBudget {
                    available_bytes: sys_avail,
                    required_bytes: SYSTEM_RESERVE_BYTES,
                });
                if sys_avail < SYSTEM_RESERVE_BYTES {
                    return ReserveStatus {
                        ok: false,
                        code: "insufficient_space".to_owned(),
                        message: "system state disk available space is below 256 MiB reserve"
                            .to_owned(),
                        recording: recording_budget,
                        system: budget,
                        available_bytes: cap.available_bytes,
                        required_bytes: self.policy.minimum_available_bytes,
                        available_inodes: cap.available_inodes,
                        required_inodes: self.policy.minimum_available_inodes,
                        writable: cap.writable,
                    };
                }
                if sys_inodes < SYSTEM_RESERVE_INODES {
                    return ReserveStatus {
                        ok: false,
                        code: "insufficient_inodes".to_owned(),
                        message: "system state disk available inodes are below reserve".to_owned(),
                        recording: recording_budget,
                        system: budget,
                        available_bytes: cap.available_bytes,
                        required_bytes: self.policy.minimum_available_bytes,
                        available_inodes: cap.available_inodes,
                        required_inodes: self.policy.minimum_available_inodes,
                        writable: cap.writable,
                    };
                }
                budget
            }
            Ok(None) => None,
            Err(err) => {
                return ReserveStatus {
                    ok: false,
                    code: "storage_unavailable".to_owned(),
                    message: format!("unable to inspect system state disk: {err}"),
                    recording: recording_budget,
                    system: None,
                    available_bytes: cap.available_bytes,
                    required_bytes: self.policy.minimum_available_bytes,
                    available_inodes: cap.available_inodes,
                    required_inodes: self.policy.minimum_available_inodes,
                    writable: cap.writable,
                };
            }
        };

        if cap.available_bytes < self.policy.minimum_available_bytes {
            return ReserveStatus {
                ok: false,
                code: "insufficient_space".to_owned(),
                message: format!(
                    "recording volume available space ({} B) is below minimum reserve ({} B)",
                    cap.available_bytes, self.policy.minimum_available_bytes
                ),
                recording: recording_budget,
                system,
                available_bytes: cap.available_bytes,
                required_bytes: self.policy.minimum_available_bytes,
                available_inodes: cap.available_inodes,
                required_inodes: self.policy.minimum_available_inodes,
                writable: cap.writable,
            };
        }

        if cap.available_inodes < self.policy.minimum_available_inodes {
            return ReserveStatus {
                ok: false,
                code: "insufficient_inodes".to_owned(),
                message: format!(
                    "recording volume available allocation units ({}) below minimum reserve ({})",
                    cap.available_inodes, self.policy.minimum_available_inodes
                ),
                recording: recording_budget,
                system,
                available_bytes: cap.available_bytes,
                required_bytes: self.policy.minimum_available_bytes,
                available_inodes: cap.available_inodes,
                required_inodes: self.policy.minimum_available_inodes,
                writable: cap.writable,
            };
        }

        ReserveStatus {
            ok: true,
            code: "ready".to_owned(),
            message: "recording volume is ready".to_owned(),
            recording: recording_budget,
            system,
            available_bytes: cap.available_bytes,
            required_bytes: self.policy.minimum_available_bytes,
            available_inodes: cap.available_inodes,
            required_inodes: self.policy.minimum_available_inodes,
            writable: cap.writable,
        }
    }

    fn probe_system_stats(&self) -> Result<Option<(u64, u64)>, io::Error> {
        let Some(state_root) = &self.policy.system_state_root else {
            return Ok(None);
        };
        let stats = self.probe.probe_system(state_root)?;
        Ok(Some(stats))
    }
}

impl VolumeManager for ExfatVolumeManager {
    fn paths(&self) -> &DataVolumePaths {
        &self.paths
    }

    fn is_volume_released(&self) -> bool {
        ExfatVolumeManager::is_volume_released(self)
    }

    fn set_volume_released(&self, released: bool) {
        ExfatVolumeManager::set_volume_released(self, released);
    }

    fn inspect_volume(&self) -> StorageResult<VolumeInfo> {
        Ok(self.inspect_volume_and_capacity()?.0)
    }

    fn ensure_layout(&self) -> StorageResult<bool> {
        self.invalidate_admission_cache();
        let cap = self.inspect_capacity_checked()?;
        let _ = self.verify_physical_identity(cap.device_id)?;
        let dirs = [
            self.paths.recordings_dir(),
            self.paths.logs_dir(),
            self.paths.updates_dir(),
            self.paths.hidden_meta_dir(),
            self.paths.index_dir(),
            self.paths.staging_dir(),
            self.paths.deleting_dir(),
            self.paths.quarantine_dir(),
            self.paths.audit_dir(),
            self.paths.receipts_dir(),
            self.paths.telemetry_dir(),
        ];

        for dir in &dirs {
            if let Ok(meta) = fs::symlink_metadata(dir) {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(StorageError::VolumeInvalid {
                        message: format!(
                            "canonical volume path is a symlink or non-directory: {}",
                            dir.display()
                        ),
                    });
                }
                if meta.dev() != cap.device_id {
                    return Err(StorageError::VolumeInvalid {
                        message: format!(
                            "canonical volume path crosses device boundary: {}",
                            dir.display()
                        ),
                    });
                }
            } else {
                fs::create_dir_all(dir).map_err(|err| {
                    StorageError::io(
                        "volume_layout_create_failed",
                        format!("create directory {}", dir.display()),
                        err,
                    )
                })?;
            }
        }

        for sweep_dir in [
            self.paths.hidden_meta_dir(),
            self.paths.index_dir(),
            self.paths.receipts_dir(),
        ] {
            let _ = sweep_stale_atomic_temps(&sweep_dir);
        }

        let _ = self.ensure_metadata()?;
        let hidden_applied =
            set_exfat_hidden(&self.paths.hidden_meta_dir(), true).map_err(|e| {
                StorageError::io("exfat_hidden_failed", "apply ATTR_HIDDEN to .miro-ego", e)
            })?;
        let _ = fsync_directory(self.paths.mountpoint());
        Ok(hidden_applied)
    }
}

fn resolve_generation_id(
    previous_binding: Option<(&str, u64, &str, &str)>,
    volume_id: &str,
    device_id: u64,
    mount_identity: &str,
) -> String {
    match previous_binding {
        Some((prev_vol_id, prev_dev, prev_mount_id, prev_gen))
            if prev_vol_id == volume_id
                && prev_dev == device_id
                && prev_mount_id == mount_identity
                && is_valid_uuid_v4(prev_gen) =>
        {
            prev_gen.to_owned()
        }
        _ => new_uuid_v4(),
    }
}

fn validate_volume_metadata_base(meta: &VolumeMetadata, expected_label: &str) -> StorageResult<()> {
    if meta.schema != VOLUME_METADATA_SCHEMA {
        return Err(StorageError::VolumeInvalid {
            message: format!("volume metadata schema must be {VOLUME_METADATA_SCHEMA}"),
        });
    }
    if !is_valid_uuid_v4(&meta.volume_id) {
        return Err(StorageError::VolumeInvalid {
            message: "volume metadata volume_id must be a canonical lowercase UUIDv4".to_owned(),
        });
    }
    if meta.label != expected_label {
        return Err(StorageError::VolumeInvalid {
            message: format!(
                "volume metadata label '{}' does not match expected '{expected_label}'",
                meta.label
            ),
        });
    }
    Ok(())
}

fn validate_volume_metadata(meta: &VolumeMetadata, policy: &VolumePolicy) -> StorageResult<()> {
    validate_volume_metadata_base(meta, &policy.expected_label)?;
    if let Some(expected_uuid) = &policy.expected_uuid
        && !meta
            .uuid
            .as_deref()
            .is_some_and(|u| u.eq_ignore_ascii_case(expected_uuid))
    {
        return Err(StorageError::VolumeInvalid {
            message: format!(
                "volume metadata uuid {:?} does not match expected '{expected_uuid}'",
                meta.uuid
            ),
        });
    }
    if let Some(expected_partuuid) = &policy.expected_partuuid
        && !meta
            .partuuid
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case(expected_partuuid))
    {
        return Err(StorageError::VolumeInvalid {
            message: format!(
                "volume metadata partuuid {:?} does not match expected '{expected_partuuid}'",
                meta.partuuid
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    static VOL_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct CountingProbe {
        cap: Mutex<FsCapacity>,
        sys: Mutex<(u64, u64)>,
        phys: Mutex<PhysicalVolumeIdentity>,
        volume_probes: AtomicUsize,
        system_probes: AtomicUsize,
        physical_probes: AtomicUsize,
    }

    impl CountingProbe {
        fn new(root: &Path, avail_bytes: u64) -> Self {
            let meta = fs::metadata(root).unwrap();
            Self {
                cap: Mutex::new(FsCapacity {
                    total_bytes: avail_bytes.saturating_mul(2),
                    available_bytes: avail_bytes,
                    available_inodes: 100_000,
                    read_only: false,
                    writable: true,
                    is_exfat: true,
                    device_id: meta.dev(),
                    mount_identity: format!("mount:unit:{}", meta.dev()),
                    mounted: true,
                }),
                sys: Mutex::new((4 * 1024 * 1024 * 1024, 50_000)),
                phys: Mutex::new(PhysicalVolumeIdentity {
                    label: Some(RECORDING_VOLUME_LABEL.to_owned()),
                    uuid: None,
                    partuuid: None,
                }),
                volume_probes: AtomicUsize::new(0),
                system_probes: AtomicUsize::new(0),
                physical_probes: AtomicUsize::new(0),
            }
        }

        fn reset_counts(&self) {
            self.volume_probes.store(0, Ordering::SeqCst);
            self.system_probes.store(0, Ordering::SeqCst);
            self.physical_probes.store(0, Ordering::SeqCst);
        }

        fn counts(&self) -> (usize, usize) {
            (
                self.volume_probes.load(Ordering::SeqCst),
                self.system_probes.load(Ordering::SeqCst),
            )
        }

        fn physical_probe_count(&self) -> usize {
            self.physical_probes.load(Ordering::SeqCst)
        }
    }

    impl VolumeProbe for CountingProbe {
        fn probe_volume(&self, _mountpoint: &Path) -> io::Result<FsCapacity> {
            self.volume_probes.fetch_add(1, Ordering::SeqCst);
            Ok(self.cap.lock().unwrap().clone())
        }

        fn probe_system(&self, _state_root: &Path) -> io::Result<(u64, u64)> {
            self.system_probes.fetch_add(1, Ordering::SeqCst);
            Ok(*self.sys.lock().unwrap())
        }

        fn probe_physical_identity(
            &self,
            _mountpoint: &Path,
            _device_id: u64,
        ) -> PhysicalVolumeIdentity {
            self.physical_probes.fetch_add(1, Ordering::SeqCst);
            self.phys.lock().unwrap().clone()
        }
    }

    #[test]
    fn check_reserve_and_capacity_helpers_probe_each_filesystem_at_most_once() {
        let seq = VOL_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("miro-ego-vol-unit-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let paths = DataVolumePaths::new(&root);
        let mut policy = VolumePolicy::production(2 * 1024 * 1024 * 1024, 1024);
        policy.system_state_root = Some(root.clone());
        let probe = Arc::new(CountingProbe::new(&root, 16 * 1024 * 1024 * 1024));
        let mgr = ExfatVolumeManager::with_probe(
            paths,
            policy,
            Arc::clone(&probe) as Arc<dyn VolumeProbe>,
        );
        let _ = mgr.ensure_layout().unwrap();

        // 1. check_reserve() must probe volume ONCE and system disk ONCE (not twice!).
        probe.reset_counts();
        let reserve = mgr.check_reserve().unwrap();
        assert!(reserve.ok);
        assert_eq!(reserve.code, "ready");
        assert!(reserve.system.is_some());
        assert_eq!(probe.counts(), (1, 1));

        // 2. inspect_volume_and_capacity() + check_reserve_for_capacity() probes /data ONCE total.
        probe.reset_counts();
        let (info, cap, meta) = mgr.inspect_volume_and_capacity().unwrap();
        assert!(meta.is_some());
        assert_eq!(info.available_bytes, cap.available_bytes);
        assert_eq!(probe.counts(), (1, 0));

        let reserve_from_cap = mgr.check_reserve_for_capacity(&cap).unwrap();
        assert!(reserve_from_cap.ok);
        assert_eq!(probe.counts(), (1, 1));

        // 3. admit() + check_reserve_with_admission() probes /data ONCE and system ONCE total.
        probe.reset_counts();
        let admission = mgr.admit(None).unwrap();
        assert_eq!(probe.counts(), (1, 0));
        let reserve_from_adm = mgr.check_reserve_with_admission(&admission).unwrap();
        assert!(reserve_from_adm.ok);
        assert_eq!(probe.counts(), (1, 1));

        // 4. check_reserve_for_capacity() enforces policy failures without re-probing /data.
        probe.reset_counts();
        let mut low_cap = cap.clone();
        low_cap.available_bytes = 100;
        let low = mgr.check_reserve_for_capacity(&low_cap).unwrap();
        assert!(!low.ok);
        assert_eq!(low.code, "insufficient_space");
        assert_eq!(probe.counts(), (0, 1));

        probe.reset_counts();
        let mut unmounted_cap = cap.clone();
        unmounted_cap.mounted = false;
        let unmounted = mgr.check_reserve_for_capacity(&unmounted_cap).unwrap();
        assert!(!unmounted.ok);
        assert_eq!(unmounted.code, "storage_unavailable");
        assert!(unmounted.recording.is_none());
        assert!(unmounted.system.is_some());
        assert_eq!(probe.counts(), (0, 1));

        // 5. System disk below reserve fails cleanly with a single system probe.
        *probe.sys.lock().unwrap() = (64 * 1024 * 1024, 50_000);
        probe.reset_counts();
        let sys_low = mgr.check_reserve_with_admission(&admission).unwrap();
        assert!(!sys_low.ok);
        assert_eq!(sys_low.code, "insufficient_space");
        assert_eq!(probe.counts(), (0, 1));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn admit_cached_reuses_validated_mount_and_invalidates_on_mount_change_ro_safeswap_or_meta_edit()
     {
        let seq = VOL_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "miro-ego-vol-cache-unit-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let paths = DataVolumePaths::new(&root);
        let mut policy = VolumePolicy::production(2 * 1024 * 1024 * 1024, 1024);
        policy.system_state_root = None;
        let probe = Arc::new(CountingProbe::new(&root, 16 * 1024 * 1024 * 1024));
        let mgr = ExfatVolumeManager::with_probe(
            paths.clone(),
            policy,
            Arc::clone(&probe) as Arc<dyn VolumeProbe>,
        );
        let _ = mgr.ensure_layout().unwrap();

        // 1. Initial full admit populates cache (1 volume probe, 1 physical identity probe).
        probe.reset_counts();
        let adm1 = mgr.admit(None).unwrap();
        assert_eq!(probe.counts(), (1, 0));
        assert_eq!(probe.physical_probe_count(), 1);

        // 2. Steady-state admit_cached hits cache: 1 live volume probe, 0 physical identity probes,
        //    preserves generation_id for matching binding, and reflects fresh available_bytes.
        probe.reset_counts();
        probe.cap.lock().unwrap().available_bytes = 12 * 1024 * 1024 * 1024;
        let binding = (
            adm1.volume_id.as_str(),
            adm1.device_id,
            adm1.mount_identity.as_str(),
            adm1.generation_id.as_str(),
        );
        let adm2 = mgr.admit_cached(Some(binding)).unwrap();
        assert_eq!(probe.counts(), (1, 0));
        assert_eq!(probe.physical_probe_count(), 0);
        assert_eq!(adm2.volume_id, adm1.volume_id);
        assert_eq!(adm2.generation_id, adm1.generation_id);
        assert_eq!(adm2.available_bytes, 12 * 1024 * 1024 * 1024);

        // 3. Mount identity change (remount) invalidates cache and forces full re-validation
        //    with a fresh generation_id, STILL probing volume only once!
        probe.reset_counts();
        probe.cap.lock().unwrap().mount_identity = "mount:remounted:999".to_owned();
        let adm3 = mgr.admit_cached(Some(binding)).unwrap();
        assert_eq!(probe.counts(), (1, 0));
        assert_eq!(probe.physical_probe_count(), 1);
        assert_ne!(adm3.generation_id, adm1.generation_id);

        // 4. SafeSwap release invalidates cache immediately even on the same mount identity.
        mgr.set_volume_released(true);
        mgr.set_volume_released(false);
        probe.reset_counts();
        let binding3 = (
            adm3.volume_id.as_str(),
            adm3.device_id,
            adm3.mount_identity.as_str(),
            adm3.generation_id.as_str(),
        );
        let adm4 = mgr.admit_cached(Some(binding3)).unwrap();
        assert_eq!(probe.counts(), (1, 0));
        assert_eq!(probe.physical_probe_count(), 1);
        assert_eq!(adm4.generation_id, adm3.generation_id);

        // 5. Read-only flip fails closed immediately and invalidates cache.
        probe.reset_counts();
        {
            let mut cap = probe.cap.lock().unwrap();
            cap.read_only = true;
            cap.writable = false;
        }
        assert_eq!(
            mgr.admit_cached(Some(binding3)).unwrap_err().code(),
            "storage_unavailable"
        );
        {
            let mut cap = probe.cap.lock().unwrap();
            cap.read_only = false;
            cap.writable = true;
        }
        probe.reset_counts();
        let _ = mgr.admit_cached(Some(binding3)).unwrap();
        assert_eq!(
            probe.physical_probe_count(),
            1,
            "cache must be cleared after RO error"
        );

        // 6. Unmount fails closed immediately and invalidates cache.
        probe.cap.lock().unwrap().mounted = false;
        assert_eq!(
            mgr.admit_cached(Some(binding3)).unwrap_err().code(),
            "storage_unavailable"
        );
        probe.cap.lock().unwrap().mounted = true;
        probe.reset_counts();
        let _ = mgr.admit_cached(Some(binding3)).unwrap();
        assert_eq!(
            probe.physical_probe_count(),
            1,
            "cache must be cleared after unmount"
        );

        // 7. Corrupting volume.json invalidates cache and fails closed with volume_invalid.
        fs::write(paths.volume_metadata_file(), b"{broken").unwrap();
        probe.reset_counts();
        assert_eq!(
            mgr.admit_cached(Some(binding3)).unwrap_err().code(),
            "volume_invalid"
        );
        assert_eq!(probe.physical_probe_count(), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn physical_label_enforced_in_production_and_ignored_in_relaxed_local_mode() {
        let seq = VOL_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "miro-ego-vol-label-policy-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let paths = DataVolumePaths::new(&root);
        let probe = Arc::new(CountingProbe::new(&root, 16 * 1024 * 1024 * 1024));
        *probe.phys.lock().unwrap() = PhysicalVolumeIdentity {
            label: Some("cloudimg-rootfs".to_owned()),
            uuid: Some("11111111-2222-3333-4444-555555555555".to_owned()),
            partuuid: Some("aaaaaaaa-01".to_owned()),
        };

        // Strict production policy MUST fail closed on mismatched physical filesystem label.
        let mut prod_policy = VolumePolicy::production(2 * 1024 * 1024 * 1024, 1024);
        prod_policy.system_state_root = None;
        let prod_mgr = ExfatVolumeManager::with_probe(
            paths.clone(),
            prod_policy,
            Arc::clone(&probe) as Arc<dyn VolumeProbe>,
        );
        assert_eq!(
            prod_mgr.ensure_layout().unwrap_err().code(),
            "volume_invalid"
        );

        // Relaxed local-directory policy MUST succeed on labeled host filesystems (e.g. CI runners)
        // and MUST NOT leak host rootfs UUID/PARTUUID into temp `volume.json`.
        let relaxed_mgr = ExfatVolumeManager::with_probe(
            paths,
            VolumePolicy::relaxed_for_tests(0),
            Arc::clone(&probe) as Arc<dyn VolumeProbe>,
        );
        let _ = relaxed_mgr.ensure_layout().unwrap();
        let meta = relaxed_mgr.read_metadata().unwrap();
        assert_eq!(meta.label, RECORDING_VOLUME_LABEL);
        assert_eq!(meta.uuid, None);
        assert_eq!(meta.partuuid, None);
        assert!(relaxed_mgr.admit(None).is_ok());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn passive_mountinfo_parser_tracks_mounts_without_opening_target() {
        let mountinfo = "\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/mmcblk0p2 rw
89 22 179:3 / /data rw,nosuid,nodev,noexec shared:42 - exfat /dev/mmcblk1p1 rw,uid=1000
95 22 179:4 / /mnt/my\\040card rw shared:43 - exfat /dev/sda1 rw
";
        assert_eq!(
            parse_mountinfo_passive_identity(
                mountinfo,
                &normalize_mountinfo_target(Path::new("/data"))
            ),
            Some("mount:89:179:3".to_owned())
        );
        assert_eq!(
            parse_mountinfo_passive_identity(
                mountinfo,
                &normalize_mountinfo_target(Path::new("/data/"))
            ),
            Some("mount:89:179:3".to_owned())
        );
        assert_eq!(
            parse_mountinfo_passive_identity(
                mountinfo,
                &normalize_mountinfo_target(Path::new("/data//./"))
            ),
            Some("mount:89:179:3".to_owned())
        );
        assert_eq!(
            parse_mountinfo_passive_identity(
                mountinfo,
                &normalize_mountinfo_target(Path::new("/mnt/../data/."))
            ),
            Some("mount:89:179:3".to_owned())
        );
        assert_eq!(
            parse_mountinfo_passive_identity(
                mountinfo,
                &normalize_mountinfo_target(Path::new("/mnt/my card"))
            ),
            Some("mount:95:179:4".to_owned())
        );
        assert_eq!(
            parse_mountinfo_passive_identity(
                mountinfo,
                &normalize_mountinfo_target(Path::new("/missing"))
            ),
            None
        );

        // Stacked mounts on the same target must return the topmost (last) mount entry.
        let stacked = "\
89 22 179:3 / /data rw - exfat /dev/mmcblk1p1 rw
102 89 179:5 / /data rw - exfat /dev/mmcblk1p2 rw
";
        assert_eq!(
            parse_mountinfo_passive_identity(stacked, "/data"),
            Some("mount:102:179:5".to_owned())
        );
    }

    #[test]
    fn writable_check_cache_and_volume_id_lstat_cache_reduce_syscalls() {
        let seq = VOL_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("miro-ego-vol-caches-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let paths = DataVolumePaths::new(&root);
        let probe = Arc::new(CountingProbe::new(&root, 16 * 1024 * 1024 * 1024));
        let mgr = ExfatVolumeManager::with_probe(
            paths.clone(),
            VolumePolicy::relaxed_for_tests(0),
            Arc::clone(&probe) as Arc<dyn VolumeProbe>,
        );
        let _ = mgr.ensure_layout().unwrap();

        // Repeated `is_mounted_and_writable()` within 500 ms TTL hits cache (1 probe total).
        probe.volume_probes.store(0, Ordering::Release);
        for _ in 0..8 {
            assert!(mgr.is_mounted_and_writable());
        }
        assert_eq!(probe.volume_probes.load(Ordering::Acquire), 1);

        // Explicit invalidation forces fresh probe.
        mgr.invalidate_writable_cache();
        assert!(mgr.is_mounted_and_writable());
        assert_eq!(probe.volume_probes.load(Ordering::Acquire), 2);

        // Release flag short-circuits immediately with zero probes.
        mgr.set_volume_released(true);
        assert!(!mgr.is_mounted_and_writable());
        assert_eq!(probe.volume_probes.load(Ordering::Acquire), 2);
        mgr.set_volume_released(false);

        // `read_volume_id_cached()` tracks volume.json edits cleanly via lstat signature.
        let initial_vid = mgr.read_metadata().unwrap().volume_id;
        assert_eq!(mgr.read_volume_id_cached().unwrap(), initial_vid);
        assert_eq!(mgr.read_volume_id_cached().unwrap(), initial_vid);

        let new_vid = new_uuid_v4();
        let edited = serde_json::json!({
            "schema": VOLUME_METADATA_SCHEMA,
            "volume_id": new_vid,
            "label": RECORDING_VOLUME_LABEL,
            "extra_padding_to_change_size": "yes"
        });
        fs::write(
            paths.volume_metadata_file(),
            serde_json::to_vec_pretty(&edited).unwrap(),
        )
        .unwrap();
        assert_eq!(mgr.read_volume_id_cached().unwrap(), new_vid);

        let _ = fs::remove_dir_all(&root);
    }
}
