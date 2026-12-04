//! Online HTTPS OTA release manifest checking, bounded streaming download, pure-Rust single-pass
//! POSIX ustar streaming verification & extraction (zero external `tar` crate/subprocess), and
//! Ed25519 + SHA-256 bundle verification.

use crate::bundle::{
    BUNDLE_SIGNATURE_FILENAME, MAX_BINARY_BYTES, MAX_BUNDLE_FILES, MAX_MANIFEST_BYTES,
    MAX_SIGNATURE_FILE_BYTES, MAX_TOTAL_BUNDLE_BYTES, REQUIRED_BINARIES, TARGET_PLATFORM,
    VerifiedBundle, is_allowed_bundle_asset_path, validate_aarch64_elf64_header,
    validate_bundle_relative_path, validate_commit_sha, verify_bundle_manifest_bytes,
};
use crate::{DeployError, DeployResult};
use miro_ego_core::ids::{hex_encode, is_valid_sha256, new_uuid_v4};
use miro_ego_core::sys::fs::{
    fstat, open_directory_safe, open_readonly_safe, openat_retry, parse_strict_json_value,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const RELEASE_MANIFEST_SCHEMA: &str = "miro-ego.rdk-x5-release.v1";
pub const DEFAULT_RELEASE_MANIFEST_URL: &str =
    "https://openaria-firmware-cn.oss-cn-beijing.aliyuncs.com/rdk-x5/latest.json";
pub const MAX_REMOTE_MANIFEST_BYTES: usize = 64 * 1024;
pub const MAX_RELEASE_NOTES_BYTES: usize = 16 * 1024;
pub const DEFAULT_MANIFEST_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_ARCHIVE_ENTRIES: usize = MAX_BUNDLE_FILES + 64;
const MAX_OTA_REDIRECTS: usize = 3;
const MAX_PAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_GNU_LONGNAME_BYTES: usize = 4 * 1024;
const MAX_STDERR_DIAG_BYTES: usize = 4 * 1024;
/// Upper bound on total decompressed tar stream bytes (payload cap + headers/PAX/padding slack).
const MAX_DECOMPRESSED_TAR_BYTES: u64 =
    MAX_TOTAL_BUNDLE_BYTES + (MAX_ARCHIVE_ENTRIES as u64) * 8192 + 2 * 1024 * 1024;
const DEFAULT_EXTRACT_TIMEOUT: Duration = Duration::from_secs(180);
/// Minimum free-space reserve kept on target filesystems during OTA download/extract/staging.
pub(crate) const MIN_OTA_FREE_SPACE_MARGIN_BYTES: u64 = 64 * 1024 * 1024;

const CURL_MARKER_HTTP_CODE: &str = "__MIRO_EGO_HTTP_CODE__=";
const CURL_MARKER_REDIRECT_URL: &str = "__MIRO_EGO_REDIRECT_URL__=";
const CURL_MARKER_URL_EFFECTIVE: &str = "__MIRO_EGO_URL_EFFECTIVE__=";
const CURL_WRITE_OUT_FMT: &str = "%{stderr}\n__MIRO_EGO_HTTP_CODE__=%{http_code}\n__MIRO_EGO_REDIRECT_URL__=%{redirect_url}\n__MIRO_EGO_URL_EFFECTIVE__=%{url_effective}\n";

/// Published bundle archive reference inside [`RemoteReleaseManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteBundleAsset {
    pub url: String,
    pub bytes: u64,
    pub sha256: String,
}

/// Published online release manifest (`latest.json`, schema `miro-ego.rdk-x5-release.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteReleaseManifest {
    pub schema: String,
    pub platform: String,
    pub version: String,
    pub commit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    pub bundle: RemoteBundleAsset,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_hex: Option<String>,
}

/// Parse a strict `MAJOR.MINOR.PATCH` semver tuple.
pub fn parse_semver_tuple(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split('.');
    let major_s = parts.next()?;
    let minor_s = parts.next()?;
    let patch_s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    for seg in [major_s, minor_s, patch_s] {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if seg.len() > 1 && seg.starts_with('0') {
            return None;
        }
    }
    Some((
        major_s.parse().ok()?,
        minor_s.parse().ok()?,
        patch_s.parse().ok()?,
    ))
}

/// Return `true` when `candidate` is strictly newer than `current` by semver tuple.
pub fn is_newer_version(candidate: &str, current: &str) -> bool {
    match (parse_semver_tuple(candidate), parse_semver_tuple(current)) {
        (Some(c), Some(cur)) => c > cur,
        _ => false,
    }
}

/// Resolve the configured OTA release manifest URL from environment variables.
///
/// Set `MIRO_EGO_OTA_DISABLED=1` (or `true`) to disable online checks, or override the URL with
/// `MIRO_EGO_RELEASE_MANIFEST_URL`.
pub fn configured_manifest_url() -> Option<String> {
    if let Ok(disabled) = std::env::var("MIRO_EGO_OTA_DISABLED") {
        let norm = disabled.trim().to_ascii_lowercase();
        if matches!(norm.as_str(), "1" | "true" | "yes") {
            return None;
        }
    }
    if let Ok(custom) = std::env::var("MIRO_EGO_RELEASE_MANIFEST_URL") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    Some(DEFAULT_RELEASE_MANIFEST_URL.to_owned())
}

fn extract_https_origin(url: &str) -> DeployResult<String> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(DeployError::InvalidBundle {
            message: "release URL contains invalid whitespace or control characters".to_owned(),
        });
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(DeployError::InvalidBundle {
            message: format!("release URL must use https:// scheme: {url}"),
        });
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(DeployError::InvalidBundle {
            message: format!("release URL has invalid authority: {url}"),
        });
    }
    Ok(authority.to_ascii_lowercase())
}

/// Validate that `url` is a clean `https://` URL.
pub fn validate_https_url(url: &str) -> DeployResult<String> {
    extract_https_origin(url)
}

/// Parse and strictly validate a remote `latest.json` release manifest against `manifest_url`.
pub fn parse_and_validate_remote_manifest(
    raw: &[u8],
    manifest_url: &str,
) -> DeployResult<RemoteReleaseManifest> {
    if raw.is_empty() || raw.len() > MAX_REMOTE_MANIFEST_BYTES {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "remote release manifest size {} out of bounds (1..={MAX_REMOTE_MANIFEST_BYTES})",
                raw.len()
            ),
        });
    }
    let expected_origin = extract_https_origin(manifest_url)?;
    let value = parse_strict_json_value(raw, 16).map_err(|err| DeployError::InvalidBundle {
        message: format!("invalid remote release manifest JSON: {err}"),
    })?;
    let manifest: RemoteReleaseManifest =
        serde_json::from_value(value).map_err(|err| DeployError::InvalidBundle {
            message: format!("remote release manifest schema mismatch: {err}"),
        })?;

    if manifest.schema != RELEASE_MANIFEST_SCHEMA {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "remote release manifest schema must be {RELEASE_MANIFEST_SCHEMA}, got {:?}",
                manifest.schema
            ),
        });
    }
    if manifest.platform != TARGET_PLATFORM {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "remote release platform must be {TARGET_PLATFORM}, got {:?}",
                manifest.platform
            ),
        });
    }
    if parse_semver_tuple(&manifest.version).is_none() {
        return Err(DeployError::InvalidBundle {
            message: format!("remote release version is invalid: {:?}", manifest.version),
        });
    }
    validate_commit_sha(&manifest.commit)?;

    if manifest.bundle.bytes == 0 || manifest.bundle.bytes > MAX_TOTAL_BUNDLE_BYTES {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "remote bundle size {} out of bounds (1..={MAX_TOTAL_BUNDLE_BYTES})",
                manifest.bundle.bytes
            ),
        });
    }
    if !is_valid_sha256(&manifest.bundle.sha256) {
        return Err(DeployError::InvalidBundle {
            message: "remote bundle sha256 is invalid".to_owned(),
        });
    }
    let bundle_origin = extract_https_origin(&manifest.bundle.url)?;
    if bundle_origin != expected_origin {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "remote bundle origin {bundle_origin:?} does not match manifest origin {expected_origin:?}"
            ),
        });
    }
    if let Some(ref notes) = manifest.release_notes
        && notes.len() > MAX_RELEASE_NOTES_BYTES
    {
        return Err(DeployError::InvalidBundle {
            message: format!("remote release notes exceed {MAX_RELEASE_NOTES_BYTES} byte limit"),
        });
    }
    if let Some(ref published) = manifest.published_at
        && (published.is_empty() || published.len() > 128)
    {
        return Err(DeployError::InvalidBundle {
            message: "remote release published_at has invalid length".to_owned(),
        });
    }
    if let Some(ref msha) = manifest.manifest_sha256
        && !is_valid_sha256(msha)
    {
        return Err(DeployError::InvalidBundle {
            message: "remote release manifest_sha256 is invalid".to_owned(),
        });
    }
    if let Some(ref pubkey) = manifest.public_key_hex
        && !is_valid_sha256(pubkey)
    {
        return Err(DeployError::InvalidBundle {
            message: "remote release public_key_hex is invalid".to_owned(),
        });
    }

    Ok(manifest)
}

/// Trait-abstracted HTTPS transport for OTA manifest fetches and archive downloads.
pub trait OtaTransport: Send + Sync {
    fn fetch_bytes(&self, url: &str, max_bytes: usize, timeout: Duration) -> DeployResult<Vec<u8>>;

    fn download_to_file(
        &self,
        url: &str,
        dest: &Path,
        max_bytes: u64,
        timeout: Duration,
    ) -> DeployResult<()>;

    fn fetch_bytes_cancellable(
        &self,
        url: &str,
        max_bytes: usize,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> DeployResult<Vec<u8>> {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(DeployError::Blocked {
                message: "ota_cancelled: manifest fetch cancelled during shutdown".to_owned(),
            });
        }
        self.fetch_bytes(url, max_bytes, timeout)
    }

    fn download_to_file_cancellable(
        &self,
        url: &str,
        dest: &Path,
        max_bytes: u64,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> DeployResult<()> {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(DeployError::Blocked {
                message: "ota_cancelled: download cancelled during shutdown".to_owned(),
            });
        }
        self.download_to_file(url, dest, max_bytes, timeout)
    }
}

/// Production HTTPS transport invoking `/usr/bin/curl` with `-q` (first arg), `--globoff`,
/// strict HTTPS-only protocol pinning, manual same-origin redirect verification (max 3 hops,
/// zero cross-origin SSRF), bounded streaming stdout enforcement (chunked-safe), and process-group
/// cancellation.
#[derive(Debug, Clone)]
pub struct CurlOtaTransport {
    curl_bin: PathBuf,
}

impl Default for CurlOtaTransport {
    fn default() -> Self {
        Self {
            curl_bin: PathBuf::from("/usr/bin/curl"),
        }
    }
}

impl CurlOtaTransport {
    pub fn with_binary(path: impl Into<PathBuf>) -> Self {
        Self {
            curl_bin: path.into(),
        }
    }
}

fn set_fd_nonblocking(fd: RawFd) {
    // SAFETY: valid open pipe descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags >= 0 {
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    }
}

fn kill_child_process_group(child: &mut Child) {
    if let Ok(pid) = libc::pid_t::try_from(child.id())
        && pid > 0
    {
        // SAFETY: child was spawned in its own process group (`process_group(0)`).
        let _ = unsafe { libc::kill(-pid, libc::SIGKILL) };
    }
    let _ = child.kill();
    let _ = child.wait();
}

struct ChildProcessGroupGuard<'a> {
    child: &'a mut Child,
    reaped: bool,
}

impl<'a> ChildProcessGroupGuard<'a> {
    fn new(child: &'a mut Child) -> Self {
        Self {
            child,
            reaped: false,
        }
    }

    fn mark_reaped(&mut self) {
        self.reaped = true;
    }
}

impl Drop for ChildProcessGroupGuard<'_> {
    fn drop(&mut self) {
        if !self.reaped {
            kill_child_process_group(self.child);
        }
    }
}

#[derive(Default)]
struct CurlStderrParser {
    pending: Vec<u8>,
    diag: Vec<u8>,
    http_code: Option<u16>,
    redirect_url: Option<String>,
    url_effective: Option<String>,
}

impl CurlStderrParser {
    fn push_bytes(&mut self, chunk: &[u8]) {
        for &b in chunk {
            if b == b'\n' {
                self.flush_line();
            } else if self.pending.len() < 4096 {
                self.pending.push(b);
            }
        }
    }

    fn finish(&mut self) {
        if !self.pending.is_empty() {
            self.flush_line();
        }
    }

    fn flush_line(&mut self) {
        let line = String::from_utf8_lossy(&self.pending);
        let trimmed = line.trim_end_matches('\r');
        if let Some(rest) = trimmed.strip_prefix(CURL_MARKER_HTTP_CODE) {
            if let Ok(code) = rest.trim().parse::<u16>() {
                self.http_code = Some(code);
            }
        } else if let Some(rest) = trimmed.strip_prefix(CURL_MARKER_REDIRECT_URL) {
            let v = rest.trim();
            if !v.is_empty() {
                self.redirect_url = Some(v.to_owned());
            }
        } else if let Some(rest) = trimmed.strip_prefix(CURL_MARKER_URL_EFFECTIVE) {
            let v = rest.trim();
            if !v.is_empty() {
                self.url_effective = Some(v.to_owned());
            }
        } else if !trimmed.is_empty() && self.diag.len() < MAX_STDERR_DIAG_BYTES {
            if !self.diag.is_empty() {
                self.diag.push(b'\n');
            }
            let remaining = MAX_STDERR_DIAG_BYTES.saturating_sub(self.diag.len());
            let bytes = trimmed.as_bytes();
            let take = bytes.len().min(remaining);
            self.diag.extend_from_slice(&bytes[..take]);
        }
        self.pending.clear();
    }

    fn diag_string(&self) -> String {
        String::from_utf8_lossy(&self.diag).trim().to_owned()
    }
}

enum CurlSink<'a> {
    Buffer(Vec<u8>),
    File { dest: &'a Path, file: Option<File> },
}

impl CurlSink<'_> {
    fn reset_for_hop(&mut self) -> DeployResult<()> {
        match self {
            Self::Buffer(buf) => {
                buf.clear();
                Ok(())
            }
            Self::File { dest, file } => {
                *file = None;
                let dest_path: &Path = dest;
                let _ = fs::remove_file(dest_path);
                let created = create_exclusive_file_nofollow(dest_path, 0o600)?;
                *file = Some(created);
                Ok(())
            }
        }
    }

    fn write_all(&mut self, data: &[u8]) -> DeployResult<()> {
        match self {
            Self::Buffer(buf) => {
                buf.extend_from_slice(data);
                Ok(())
            }
            Self::File { dest, file } => {
                let Some(f) = file.as_mut() else {
                    return Err(DeployError::Failed {
                        message: format!("download file handle unavailable for {}", dest.display()),
                    });
                };
                f.write_all(data).map_err(|err| DeployError::Failed {
                    message: format!(
                        "failed writing downloaded bytes to {}: {err}",
                        dest.display()
                    ),
                })
            }
        }
    }

    fn cleanup_on_error(&mut self) {
        match self {
            Self::Buffer(buf) => buf.clear(),
            Self::File { dest, file } => {
                *file = None;
                let _ = fs::remove_file(dest);
            }
        }
    }

    fn finish_file(&mut self) -> DeployResult<()> {
        if let Self::File { dest, file } = self
            && let Some(mut f) = file.take()
        {
            f.flush().map_err(|err| DeployError::Failed {
                message: format!("failed flushing downloaded file {}: {err}", dest.display()),
            })?;
        }
        Ok(())
    }
}

fn create_exclusive_file_nofollow(path: &Path, mode: u32) -> DeployResult<File> {
    let parent = path.parent().ok_or_else(|| DeployError::Failed {
        message: format!("target path has no parent: {}", path.display()),
    })?;
    let parent_dir = open_directory_safe(parent).map_err(|err| DeployError::Failed {
        message: format!(
            "target parent {} is unsafe or not a directory: {err}",
            parent.display()
        ),
    })?;
    let name_bytes = path
        .file_name()
        .ok_or_else(|| DeployError::Failed {
            message: format!("target path has no filename: {}", path.display()),
        })?
        .as_bytes();
    let name_c = CString::new(name_bytes).map_err(|_| DeployError::Failed {
        message: format!("target filename contains NUL byte: {}", path.display()),
    })?;
    let fd = loop {
        // SAFETY: `parent_dir` is an open directory fd and `name_c` is NUL-terminated.
        let raw = unsafe {
            libc::openat(
                parent_dir.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode as libc::mode_t,
            )
        };
        if raw >= 0 {
            break raw;
        }
        let err = io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(DeployError::Failed {
                message: format!("failed creating exclusive file {}: {err}", path.display()),
            });
        }
    };
    // SAFETY: `fd` is a newly created owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[allow(clippy::too_many_arguments)]
fn stream_curl_bounded(
    curl_bin: &Path,
    initial_url: &str,
    max_bytes: u64,
    timeout: Duration,
    connect_timeout_secs: &str,
    retries: &str,
    retry_delay: &str,
    cancel: Option<&AtomicBool>,
    sink: &mut CurlSink<'_>,
) -> DeployResult<()> {
    let expected_origin = validate_https_url(initial_url)?;
    let deadline = Instant::now() + timeout.max(Duration::from_secs(1));
    let mut current_url = initial_url.to_owned();

    for hop in 0..=MAX_OTA_REDIRECTS {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            sink.cleanup_on_error();
            return Err(DeployError::Blocked {
                message: "ota_cancelled: OTA transfer cancelled during shutdown".to_owned(),
            });
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            sink.cleanup_on_error();
            return Err(DeployError::Failed {
                message: format!("curl timed out fetching {current_url}"),
            });
        };
        let remaining_secs = remaining.as_secs().max(1).to_string();
        let max_size_str = max_bytes.max(1).to_string();

        sink.reset_for_hop()?;

        let mut cmd = Command::new(curl_bin);
        // `-q` MUST be the very first argument so curl ignores `/root/.curlrc` and `$HOME/.curlrc`.
        cmd.args([
            "-q",
            "--globoff",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "0",
            "-fsS",
            "--connect-timeout",
            connect_timeout_secs,
            "--max-time",
            &remaining_secs,
            "--max-filesize",
            &max_size_str,
            "--retry",
            retries,
            "--retry-delay",
            retry_delay,
            "--write-out",
            CURL_WRITE_OUT_FMT,
            "--",
            &current_url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let mut child = cmd.spawn().map_err(|err| {
            sink.cleanup_on_error();
            DeployError::Failed {
                message: format!("failed spawning curl for {current_url}: {err}"),
            }
        })?;

        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();
        if let Some(ref p) = stdout_pipe {
            set_fd_nonblocking(p.as_raw_fd());
        }
        if let Some(ref p) = stderr_pipe {
            set_fd_nonblocking(p.as_raw_fd());
        }

        let mut guard = ChildProcessGroupGuard::new(&mut child);
        let mut stderr_parser = CurlStderrParser::default();
        let mut received_bytes: u64 = 0;
        let mut buf = [0u8; 32 * 1024];

        while stdout_pipe.is_some() || stderr_pipe.is_some() {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                drop(stdout_pipe);
                drop(stderr_pipe);
                drop(guard);
                sink.cleanup_on_error();
                return Err(DeployError::Blocked {
                    message: "ota_cancelled: OTA transfer cancelled during shutdown".to_owned(),
                });
            }
            let now = Instant::now();
            if now >= deadline {
                drop(stdout_pipe);
                drop(stderr_pipe);
                drop(guard);
                sink.cleanup_on_error();
                return Err(DeployError::Failed {
                    message: format!("curl timed out fetching {current_url}"),
                });
            }

            let mut pfds = [
                libc::pollfd {
                    fd: stdout_pipe.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: stderr_pipe.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let rem_ms = deadline
                .saturating_duration_since(now)
                .as_millis()
                .min(if cancel.is_some() { 50 } else { 250 })
                .max(1) as libc::c_int;

            // SAFETY: `pfds` is a valid stack array of 2 `pollfd` entries.
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, rem_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                drop(stdout_pipe);
                drop(stderr_pipe);
                drop(guard);
                sink.cleanup_on_error();
                return Err(DeployError::Failed {
                    message: format!("poll failed on curl pipes for {current_url}: {err}"),
                });
            }

            if pfds[0].revents != 0
                && let Some(ref mut out_p) = stdout_pipe
            {
                loop {
                    match out_p.read(&mut buf) {
                        Ok(0) => {
                            stdout_pipe = None;
                            break;
                        }
                        Ok(n) => {
                            let next_total = received_bytes.saturating_add(n as u64);
                            if next_total > max_bytes {
                                drop(stdout_pipe);
                                drop(stderr_pipe);
                                drop(guard);
                                sink.cleanup_on_error();
                                return Err(DeployError::InvalidBundle {
                                    message: format!(
                                        "remote payload exceeded {max_bytes} byte cap (received >= {next_total} bytes)"
                                    ),
                                });
                            }
                            if let Err(err) = sink.write_all(&buf[..n]) {
                                drop(stdout_pipe);
                                drop(stderr_pipe);
                                drop(guard);
                                sink.cleanup_on_error();
                                return Err(err);
                            }
                            received_bytes = next_total;
                        }
                        Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                        Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                        Err(err) => {
                            drop(stdout_pipe);
                            drop(stderr_pipe);
                            drop(guard);
                            sink.cleanup_on_error();
                            return Err(DeployError::Failed {
                                message: format!("failed reading curl stdout: {err}"),
                            });
                        }
                    }
                }
            }

            if pfds[1].revents != 0
                && let Some(ref mut err_p) = stderr_pipe
            {
                loop {
                    match err_p.read(&mut buf) {
                        Ok(0) => {
                            stderr_pipe = None;
                            break;
                        }
                        Ok(n) => stderr_parser.push_bytes(&buf[..n]),
                        Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                        Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => {
                            stderr_pipe = None;
                            break;
                        }
                    }
                }
            }
        }

        stderr_parser.finish();

        // Wait boundedly for child exit now that both pipes hit EOF.
        let status = loop {
            match guard.child.try_wait() {
                Ok(Some(st)) => {
                    guard.mark_reaped();
                    break st;
                }
                Ok(None) => {
                    if Instant::now() >= deadline
                        || cancel.is_some_and(|c| c.load(Ordering::Acquire))
                    {
                        drop(guard);
                        sink.cleanup_on_error();
                        return Err(DeployError::Failed {
                            message: format!("curl did not exit cleanly for {current_url}"),
                        });
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => {
                    drop(guard);
                    sink.cleanup_on_error();
                    return Err(DeployError::Failed {
                        message: format!("failed waiting on curl for {current_url}: {err}"),
                    });
                }
            }
        };

        if !status.success() {
            sink.cleanup_on_error();
            let diag = stderr_parser.diag_string();
            return Err(DeployError::Failed {
                message: if diag.is_empty() {
                    format!(
                        "curl failed fetching {current_url} (exit {:?})",
                        status.code()
                    )
                } else {
                    format!("curl failed fetching {current_url}: {diag}")
                },
            });
        }

        let http_code = stderr_parser.http_code.unwrap_or(0);
        if matches!(http_code, 301 | 302 | 303 | 307 | 308) {
            if hop >= MAX_OTA_REDIRECTS {
                sink.cleanup_on_error();
                return Err(DeployError::InvalidBundle {
                    message: format!(
                        "remote transfer exceeded max redirect hops ({MAX_OTA_REDIRECTS})"
                    ),
                });
            }
            let Some(next_url) = stderr_parser.redirect_url else {
                sink.cleanup_on_error();
                return Err(DeployError::InvalidBundle {
                    message: format!(
                        "HTTP {http_code} redirect response missing target redirect_url"
                    ),
                });
            };
            let next_origin = extract_https_origin(&next_url).inspect_err(|_| {
                sink.cleanup_on_error();
            })?;
            if next_origin != expected_origin {
                sink.cleanup_on_error();
                return Err(DeployError::InvalidBundle {
                    message: format!(
                        "cross-origin redirect rejected: {next_origin:?} != {expected_origin:?}"
                    ),
                });
            }
            current_url = next_url;
            continue;
        }

        if http_code != 200 {
            sink.cleanup_on_error();
            return Err(DeployError::Failed {
                message: format!("unexpected HTTP status {http_code} fetching {current_url}"),
            });
        }

        let Some(effective_url) = stderr_parser.url_effective else {
            sink.cleanup_on_error();
            return Err(DeployError::InvalidBundle {
                message: "curl response missing effective URL verification marker".to_owned(),
            });
        };
        let effective_origin = extract_https_origin(&effective_url).inspect_err(|_| {
            sink.cleanup_on_error();
        })?;
        if effective_origin != expected_origin {
            sink.cleanup_on_error();
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "post-redirect effective origin mismatch: {effective_origin:?} != {expected_origin:?}"
                ),
            });
        }

        sink.finish_file()?;
        return Ok(());
    }

    sink.cleanup_on_error();
    Err(DeployError::InvalidBundle {
        message: format!("remote transfer exceeded max redirect hops ({MAX_OTA_REDIRECTS})"),
    })
}

impl OtaTransport for CurlOtaTransport {
    fn fetch_bytes(&self, url: &str, max_bytes: usize, timeout: Duration) -> DeployResult<Vec<u8>> {
        self.fetch_bytes_cancellable(url, max_bytes, timeout, None)
    }

    fn download_to_file(
        &self,
        url: &str,
        dest: &Path,
        max_bytes: u64,
        timeout: Duration,
    ) -> DeployResult<()> {
        self.download_to_file_cancellable(url, dest, max_bytes, timeout, None)
    }

    fn fetch_bytes_cancellable(
        &self,
        url: &str,
        max_bytes: usize,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> DeployResult<Vec<u8>> {
        let mut sink = CurlSink::Buffer(Vec::new());
        stream_curl_bounded(
            &self.curl_bin,
            url,
            max_bytes as u64,
            timeout,
            "10",
            "2",
            "1",
            cancel,
            &mut sink,
        )?;
        match sink {
            CurlSink::Buffer(buf) => Ok(buf),
            CurlSink::File { .. } => Ok(Vec::new()),
        }
    }

    fn download_to_file_cancellable(
        &self,
        url: &str,
        dest: &Path,
        max_bytes: u64,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> DeployResult<()> {
        let mut sink = CurlSink::File { dest, file: None };
        stream_curl_bounded(
            &self.curl_bin,
            url,
            max_bytes,
            timeout,
            "15",
            "3",
            "2",
            cancel,
            &mut sink,
        )
    }
}

/// Fetch and validate the remote OTA release manifest from `manifest_url`.
pub fn fetch_remote_release_manifest(
    transport: &dyn OtaTransport,
    manifest_url: &str,
    timeout: Duration,
) -> DeployResult<RemoteReleaseManifest> {
    fetch_remote_release_manifest_cancellable(transport, manifest_url, timeout, None)
}

pub(crate) fn fetch_remote_release_manifest_cancellable(
    transport: &dyn OtaTransport,
    manifest_url: &str,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> DeployResult<RemoteReleaseManifest> {
    let raw = transport.fetch_bytes_cancellable(
        manifest_url,
        MAX_REMOTE_MANIFEST_BYTES,
        timeout,
        cancel,
    )?;
    parse_and_validate_remote_manifest(&raw, manifest_url)
}

/// RAII guard cleaning up temporary `.ota-*` staging directories.
#[derive(Debug)]
pub struct StagingCleanupGuard {
    dir: PathBuf,
    extra_dirs: Vec<PathBuf>,
}

impl StagingCleanupGuard {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            extra_dirs: Vec::new(),
        }
    }

    pub(crate) fn with_extra(dir: PathBuf, extra: PathBuf) -> Self {
        Self {
            dir,
            extra_dirs: vec![extra],
        }
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for StagingCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
        for extra in &self.extra_dirs {
            let _ = fs::remove_dir_all(extra);
        }
    }
}

/// Remove any stale `.ota-*` temporary staging directories left under `root` by an interrupted or
/// killed OTA worker. Safe to call only while holding `deployment.lock` exclusively.
pub fn sweep_stale_ota_staging_dirs(root: &Path) {
    sweep_stale_ota_staging_dirs_except(root, None);
}

/// Remove stale `.ota-*` temporary staging directories under `root`, preserving any directory
/// that equals or contains `preserve_path` (such as an active in-flight OTA bundle being
/// installed under `deployment.lock`).
pub(crate) fn sweep_stale_ota_staging_dirs_except(root: &Path, preserve_path: Option<&Path>) {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let canonical_preserve = preserve_path.and_then(|p| fs::canonicalize(p).ok());
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name();
        if !name.as_bytes().starts_with(b".ota-") {
            continue;
        }
        let path = entry.path();
        if !fs::symlink_metadata(&path)
            .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
            .unwrap_or(false)
        {
            continue;
        }
        if let Some(preserve) = preserve_path {
            if preserve == path || preserve.starts_with(&path) {
                continue;
            }
        }
        if let (Some(canon_preserve), Ok(canon_path)) =
            (canonical_preserve.as_ref(), fs::canonicalize(&path))
        {
            if canon_preserve == &canon_path || canon_preserve.starts_with(&canon_path) {
                continue;
            }
        }
        let _ = fs::remove_dir_all(&path);
    }
}

fn verify_separate_mountpoint(mount_root: &Path, parent_root: &Path) -> DeployResult<()> {
    let mount_meta = fs::symlink_metadata(mount_root).map_err(|err| DeployError::Blocked {
        message: format!(
            "data_volume_unmounted: {} unavailable ({err})",
            mount_root.display()
        ),
    })?;
    if mount_meta.file_type().is_symlink() || !mount_meta.file_type().is_dir() {
        return Err(DeployError::Blocked {
            message: format!(
                "data_volume_unmounted: {} is not a real directory",
                mount_root.display()
            ),
        });
    }
    let parent_meta = fs::symlink_metadata(parent_root).map_err(|err| DeployError::Blocked {
        message: format!(
            "data_volume_unmounted: cannot stat {}: {err}",
            parent_root.display()
        ),
    })?;
    if mount_meta.dev() == parent_meta.dev() {
        return Err(DeployError::Blocked {
            message: format!(
                "data_volume_unmounted: {} is not mounted on a separate block device (refusing to write onto rootfs)",
                mount_root.display()
            ),
        });
    }
    Ok(())
}

/// Compute required free bytes on `(download_root, extract_root)` before downloading an OTA
/// archive of `archive_bytes`.
pub(crate) fn required_ota_free_bytes(archive_bytes: u64, same_fs: bool) -> (u64, u64) {
    let unpacked_est = archive_bytes
        .saturating_mul(3)
        .max(archive_bytes)
        .min(MAX_TOTAL_BUNDLE_BYTES);
    if same_fs {
        let combined = archive_bytes
            .saturating_add(unpacked_est)
            .saturating_add(MIN_OTA_FREE_SPACE_MARGIN_BYTES);
        (combined, combined)
    } else {
        (
            archive_bytes.saturating_add(MIN_OTA_FREE_SPACE_MARGIN_BYTES),
            unpacked_est.saturating_add(MIN_OTA_FREE_SPACE_MARGIN_BYTES),
        )
    }
}

/// Preflight filesystem free space via `fstatvfs` on a safely opened directory descriptor.
pub(crate) fn check_filesystem_free_space(
    dir: &Path,
    required_bytes: u64,
    label: &str,
) -> DeployResult<()> {
    let dir_file = open_directory_safe(dir).map_err(|err| DeployError::Failed {
        message: format!(
            "failed opening {label} {} for space preflight: {err}",
            dir.display()
        ),
    })?;
    let mut vfs = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `dir_file` is an open directory fd and `vfs` is a valid out-pointer.
    let rc = unsafe { libc::fstatvfs(dir_file.as_raw_fd(), vfs.as_mut_ptr()) };
    if rc != 0 {
        return Err(DeployError::Failed {
            message: format!(
                "fstatvfs failed on {label} {}: {}",
                dir.display(),
                std::io::Error::last_os_error()
            ),
        });
    }
    // SAFETY: `fstatvfs` succeeded and initialized `vfs`.
    let st = unsafe { vfs.assume_init() };
    #[allow(clippy::unnecessary_cast)]
    let unit = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    #[allow(clippy::unnecessary_cast)]
    let available = (st.f_bavail as u64).saturating_mul(unit);
    if available < required_bytes {
        return Err(DeployError::Failed {
            message: format!(
                "insufficient_disk_space: {label} {} has {available} bytes available, require at least {required_bytes} bytes",
                dir.display()
            ),
        });
    }
    Ok(())
}

/// Verify that when `updates_root` targets `/data` (e.g. `/data/updates`), `/data` is genuinely
/// mounted on a separate filesystem (`st_dev != root st_dev`) so OTA staging never writes onto
/// the 20 GiB system rootfs beneath an unmounted `/data` directory.
pub fn verify_updates_root_mounted(updates_root: &Path) -> DeployResult<()> {
    let data_root = Path::new("/data");
    if updates_root == data_root || updates_root.starts_with(data_root) {
        verify_separate_mountpoint(data_root, Path::new("/"))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Single-pass streaming gzip + safe Rust POSIX ustar extractor & verifier
// ---------------------------------------------------------------------------

struct ExtractedEntryDigest {
    bytes: u64,
    sha256: String,
    header_64: Vec<u8>,
}

struct ExtractedTarReport {
    entry_count: usize,
    digests: HashMap<String, ExtractedEntryDigest>,
    manifest_bytes: Option<Vec<u8>>,
    sig_bytes: Option<Vec<u8>>,
    sha256sums_bytes: Option<Vec<u8>>,
}

struct BoundedDeadlinePipeReader {
    fd: File,
    deadline: Instant,
    max_bytes: u64,
    total_read: u64,
    cancel: Option<*const AtomicBool>,
}

impl BoundedDeadlinePipeReader {
    fn new(fd: File, deadline: Instant, max_bytes: u64, cancel: Option<&AtomicBool>) -> Self {
        set_fd_nonblocking(fd.as_raw_fd());
        Self {
            fd,
            deadline,
            max_bytes,
            total_read: 0,
            cancel: cancel.map(|c| c as *const AtomicBool),
        }
    }

    fn is_cancelled(&self) -> bool {
        // SAFETY: `cancel` lifetime strictly outlives `BoundedDeadlinePipeReader` within
        // `stream_extract_single_fd`.
        self.cancel
            .is_some_and(|ptr| unsafe { (*ptr).load(Ordering::Acquire) })
    }

    fn read_chunk(&mut self, buf: &mut [u8]) -> DeployResult<usize> {
        loop {
            if self.is_cancelled() {
                return Err(DeployError::Blocked {
                    message: "ota_cancelled: archive extraction cancelled during shutdown"
                        .to_owned(),
                });
            }
            let now = Instant::now();
            if now >= self.deadline {
                return Err(DeployError::InvalidBundle {
                    message: "bundle archive decompression timed out".to_owned(),
                });
            }
            match self.fd.read(buf) {
                Ok(0) => return Ok(0),
                Ok(n) => {
                    self.total_read = self.total_read.saturating_add(n as u64);
                    if self.total_read > self.max_bytes {
                        return Err(DeployError::InvalidBundle {
                            message: format!(
                                "decompressed archive exceeded safety cap ({} bytes)",
                                self.max_bytes
                            ),
                        });
                    }
                    return Ok(n);
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    let rem_ms = self
                        .deadline
                        .saturating_duration_since(now)
                        .as_millis()
                        .min(if self.cancel.is_some() { 50 } else { 250 })
                        .max(1) as libc::c_int;
                    let mut pfd = libc::pollfd {
                        fd: self.fd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: `pfd` references open owned `self.fd`.
                    let rc = unsafe { libc::poll(&raw mut pfd, 1, rem_ms) };
                    if rc < 0 {
                        let poll_err = io::Error::last_os_error();
                        if poll_err.kind() != ErrorKind::Interrupted {
                            return Err(DeployError::InvalidBundle {
                                message: format!("poll error reading archive stream: {poll_err}"),
                            });
                        }
                    }
                }
                Err(err) => {
                    return Err(DeployError::InvalidBundle {
                        message: format!("failed reading decompressed archive stream: {err}"),
                    });
                }
            }
        }
    }
}

enum TarByteSource<'a> {
    Pipe(BoundedDeadlinePipeReader),
    DirectFile {
        prefix: Vec<u8>,
        prefix_pos: usize,
        file: File,
        hasher: &'a mut Sha256,
        compressed_read: &'a mut u64,
        max_bytes: u64,
        deadline: Instant,
        cancel: Option<&'a AtomicBool>,
    },
}

impl TarByteSource<'_> {
    fn read_chunk(&mut self, buf: &mut [u8]) -> DeployResult<usize> {
        match self {
            Self::Pipe(reader) => reader.read_chunk(buf),
            Self::DirectFile {
                prefix,
                prefix_pos,
                file,
                hasher,
                compressed_read,
                max_bytes,
                deadline,
                cancel,
            } => {
                if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                    return Err(DeployError::Blocked {
                        message: "ota_cancelled: archive extraction cancelled during shutdown"
                            .to_owned(),
                    });
                }
                if Instant::now() >= *deadline {
                    return Err(DeployError::InvalidBundle {
                        message: "bundle archive extraction timed out".to_owned(),
                    });
                }
                if *prefix_pos < prefix.len() {
                    let avail = prefix.len() - *prefix_pos;
                    let n = avail.min(buf.len());
                    buf[..n].copy_from_slice(&prefix[*prefix_pos..*prefix_pos + n]);
                    *prefix_pos += n;
                    return Ok(n);
                }
                loop {
                    match file.read(buf) {
                        Ok(0) => return Ok(0),
                        Ok(n) => {
                            **compressed_read = (*compressed_read).saturating_add(n as u64);
                            if **compressed_read > *max_bytes {
                                return Err(DeployError::InvalidBundle {
                                    message: format!(
                                        "tar archive exceeded safety cap ({max_bytes} bytes)"
                                    ),
                                });
                            }
                            hasher.update(&buf[..n]);
                            return Ok(n);
                        }
                        Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                        Err(err) => {
                            return Err(DeployError::InvalidBundle {
                                message: format!("failed reading tar archive: {err}"),
                            });
                        }
                    }
                }
            }
        }
    }

    /// Read `buf.len()` bytes unless clean EOF occurs before ANY byte is read (returns `Ok(false)`).
    fn read_exact_or_eof(&mut self, buf: &mut [u8]) -> DeployResult<bool> {
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = self.read_chunk(&mut buf[filled..])?;
            if n == 0 {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(DeployError::InvalidBundle {
                    message: "unexpected EOF inside tar archive".to_owned(),
                });
            }
            filled += n;
        }
        Ok(true)
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> DeployResult<()> {
        if !self.read_exact_or_eof(buf)? {
            return Err(DeployError::InvalidBundle {
                message: "unexpected EOF inside tar archive".to_owned(),
            });
        }
        Ok(())
    }

    fn skip_exact(&mut self, mut remaining: u64) -> DeployResult<()> {
        let mut scratch = [0u8; 8192];
        while remaining > 0 {
            let want = (remaining as usize).min(scratch.len());
            self.read_exact(&mut scratch[..want])?;
            remaining -= want as u64;
        }
        Ok(())
    }

    fn drain_trailing_zeros_to_eof(&mut self) -> DeployResult<()> {
        let mut scratch = [0u8; 8192];
        loop {
            let n = self.read_chunk(&mut scratch)?;
            if n == 0 {
                return Ok(());
            }
            if scratch[..n].iter().any(|&b| b != 0) {
                return Err(DeployError::InvalidBundle {
                    message: "unexpected non-zero trailing data after tar end-of-archive"
                        .to_owned(),
                });
            }
        }
    }
}

fn parse_tar_octal_or_base256(field: &[u8]) -> DeployResult<u64> {
    if field.is_empty() {
        return Ok(0);
    }
    if (field[0] & 0x80) != 0 {
        // GNU base-256 positive integer encoding.
        if (field[0] & 0x40) != 0 {
            return Err(DeployError::InvalidBundle {
                message: "negative tar numeric field rejected".to_owned(),
            });
        }
        let mut val: u64 = u64::from(field[0] & 0x7f);
        for &b in &field[1..] {
            val = val
                .checked_mul(256)
                .and_then(|v| v.checked_add(u64::from(b)))
                .ok_or_else(|| DeployError::InvalidBundle {
                    message: "tar base-256 size overflow".to_owned(),
                })?;
        }
        return Ok(val);
    }
    let trimmed_bytes = field
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect::<Vec<u8>>();
    let s = std::str::from_utf8(&trimmed_bytes)
        .map_err(|_| DeployError::InvalidBundle {
            message: "non-UTF-8 tar octal field".to_owned(),
        })?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| DeployError::InvalidBundle {
        message: format!("invalid tar octal numeric field: {s:?}"),
    })
}

fn verify_tar_header_checksum(header: &[u8; 512]) -> DeployResult<()> {
    let declared = parse_tar_octal_or_base256(&header[148..156])?;
    let mut unsigned_sum: u64 = 0;
    let mut signed_sum: i64 = 0;
    for (idx, &b) in header.iter().enumerate() {
        let effective = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum += u64::from(effective);
        signed_sum += i64::from(effective as i8);
    }
    if declared == unsigned_sum || (signed_sum >= 0 && declared == signed_sum as u64) {
        Ok(())
    } else {
        Err(DeployError::InvalidBundle {
            message: format!(
                "tar header checksum mismatch (declared {declared}, computed {unsigned_sum})"
            ),
        })
    }
}

fn cstr_slice_utf8(raw: &[u8]) -> DeployResult<&str> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    std::str::from_utf8(&raw[..end]).map_err(|_| DeployError::InvalidBundle {
        message: "bundle archive contains non-UTF-8 entry name".to_owned(),
    })
}

fn parse_pax_records(
    raw: &[u8],
    pending_path: &mut Option<String>,
    pending_size: &mut Option<u64>,
) -> DeployResult<()> {
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(sp_rel) = raw[pos..].iter().position(|&b| b == b' ') else {
            return Err(DeployError::InvalidBundle {
                message: "malformed PAX extended header record".to_owned(),
            });
        };
        let len_str = std::str::from_utf8(&raw[pos..pos + sp_rel]).map_err(|_| {
            DeployError::InvalidBundle {
                message: "non-UTF-8 PAX record length".to_owned(),
            }
        })?;
        let rec_len: usize = len_str.parse().map_err(|_| DeployError::InvalidBundle {
            message: "invalid PAX record length".to_owned(),
        })?;
        if rec_len == 0 || pos.checked_add(rec_len).is_none_or(|end| end > raw.len()) {
            return Err(DeployError::InvalidBundle {
                message: "PAX record length out of bounds".to_owned(),
            });
        }
        let body_start = pos + sp_rel + 1;
        let body_end = pos + rec_len;
        if body_end <= body_start || raw[body_end - 1] != b'\n' {
            return Err(DeployError::InvalidBundle {
                message: "malformed PAX record terminator".to_owned(),
            });
        }
        let kv = std::str::from_utf8(&raw[body_start..body_end - 1]).map_err(|_| {
            DeployError::InvalidBundle {
                message: "non-UTF-8 PAX record payload".to_owned(),
            }
        })?;
        if let Some((k, v)) = kv.split_once('=') {
            if k == "linkpath" || k.starts_with("GNU.sparse") {
                return Err(DeployError::InvalidBundle {
                    message: format!("forbidden PAX attribute in bundle archive: {k}"),
                });
            }
            if k == "path" {
                *pending_path = Some(v.to_owned());
            } else if k == "size" {
                let parsed = v.parse::<u64>().map_err(|_| DeployError::InvalidBundle {
                    message: format!("invalid PAX size value: {v:?}"),
                })?;
                *pending_size = Some(parsed);
            }
        }
        pos = body_end;
    }
    Ok(())
}

fn normalize_tar_entry_path(raw: &str, is_dir: bool) -> DeployResult<Option<String>> {
    if raw.contains('\0') || raw.contains('\\') || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DeployError::InvalidBundle {
            message: format!("unsafe tar entry path: {raw:?}"),
        });
    }
    let mut trimmed = raw;
    while let Some(stripped) = trimmed.strip_prefix("./") {
        trimmed = stripped;
    }
    if is_dir {
        trimmed = trimmed.trim_end_matches('/');
    }
    if trimmed.is_empty() || trimmed == "." {
        return if is_dir {
            Ok(None)
        } else {
            Err(DeployError::InvalidBundle {
                message: format!("invalid empty regular file path in tar: {raw:?}"),
            })
        };
    }
    if trimmed.starts_with('/') || trimmed.ends_with('/') {
        return Err(DeployError::InvalidBundle {
            message: format!("unsafe tar entry path: {raw:?}"),
        });
    }
    let _ = validate_bundle_relative_path(trimmed)?;
    Ok(Some(trimmed.to_owned()))
}

fn ensure_dir_with_mode_nofollow(path: &Path, mode: u32) -> DeployResult<File> {
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(DeployError::Failed {
                message: format!("failed creating OTA directory {}: {err}", path.display()),
            });
        }
    }
    let dir = open_directory_safe(path).map_err(|err| DeployError::Failed {
        message: format!(
            "OTA directory {} is unsafe or a symlink: {err}",
            path.display()
        ),
    })?;
    let _ = dir.set_permissions(fs::Permissions::from_mode(mode));
    Ok(dir)
}

fn open_or_create_subdir_dirfd(root_fd: RawFd, rel_dir: &Path, mode: u32) -> DeployResult<File> {
    let dup_root =
        miro_ego_core::sys::fs::dup_cloexec(root_fd).map_err(|err| DeployError::Failed {
            message: format!("failed duplicating staging dir fd: {err}"),
        })?;
    // SAFETY: `dup_root` is a newly duplicated owned descriptor.
    let mut cur = unsafe { File::from_raw_fd(dup_root) };
    let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    for comp in rel_dir.components() {
        let Component::Normal(seg) = comp else {
            return Err(DeployError::InvalidBundle {
                message: format!("invalid subdirectory component in {}", rel_dir.display()),
            });
        };
        let seg_c = CString::new(seg.as_bytes()).map_err(|_| DeployError::InvalidBundle {
            message: format!("subdirectory contains NUL byte: {}", rel_dir.display()),
        })?;
        cur = match openat_retry(cur.as_raw_fd(), &seg_c, dir_flags) {
            Ok(d) => d,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                // SAFETY: `cur` is an open directory fd and `seg_c` is NUL-terminated.
                let rc = unsafe { libc::mkdirat(cur.as_raw_fd(), seg_c.as_ptr(), mode) };
                if rc != 0 {
                    let mk_err = io::Error::last_os_error();
                    if mk_err.kind() != ErrorKind::AlreadyExists {
                        return Err(DeployError::Failed {
                            message: format!(
                                "failed creating extracted directory {}: {mk_err}",
                                rel_dir.display()
                            ),
                        });
                    }
                }
                let opened = openat_retry(cur.as_raw_fd(), &seg_c, dir_flags).map_err(|e| {
                    DeployError::InvalidBundle {
                        message: format!(
                            "extracted directory {} is unsafe or a symlink: {e}",
                            rel_dir.display()
                        ),
                    }
                })?;
                let _ = opened.set_permissions(fs::Permissions::from_mode(mode));
                opened
            }
            Err(err) => {
                return Err(DeployError::InvalidBundle {
                    message: format!(
                        "extracted directory component {} is unsafe: {err}",
                        rel_dir.display()
                    ),
                });
            }
        };
    }
    Ok(cur)
}

fn create_extracted_file_dirfd(root_fd: RawFd, rel_path: &str) -> DeployResult<File> {
    let rel = Path::new(rel_path);
    let parent_file = match rel.parent() {
        Some(p) if !p.as_os_str().is_empty() => open_or_create_subdir_dirfd(root_fd, p, 0o700)?,
        _ => {
            let dup = miro_ego_core::sys::fs::dup_cloexec(root_fd).map_err(|err| {
                DeployError::Failed {
                    message: format!("failed duplicating root staging fd: {err}"),
                }
            })?;
            // SAFETY: `dup` is a freshly duplicated owned fd.
            unsafe { File::from_raw_fd(dup) }
        }
    };
    let name_bytes = rel
        .file_name()
        .ok_or_else(|| DeployError::InvalidBundle {
            message: format!("tar entry missing filename: {rel_path:?}"),
        })?
        .as_bytes();
    let name_c = CString::new(name_bytes).map_err(|_| DeployError::InvalidBundle {
        message: format!("tar entry filename contains NUL byte: {rel_path:?}"),
    })?;
    let fd = loop {
        // SAFETY: `parent_file` is an open directory fd and `name_c` is NUL-terminated.
        let raw = unsafe {
            libc::openat(
                parent_file.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::mode_t,
            )
        };
        if raw >= 0 {
            break raw;
        }
        let err = io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(DeployError::InvalidBundle {
                message: format!("failed creating extracted file {rel_path:?}: {err}"),
            });
        }
    };
    // SAFETY: `fd` is a newly created owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn parse_and_extract_tar_stream(
    source: &mut TarByteSource<'_>,
    dest_dir: &Path,
) -> DeployResult<ExtractedTarReport> {
    let dest_root = ensure_dir_with_mode_nofollow(dest_dir, 0o700)?;
    let root_fd = dest_root.as_raw_fd();

    let mut header_count = 0usize;
    let mut entry_count = 0usize;
    let mut cumulative_file_bytes: u64 = 0;
    let mut seen_paths = HashSet::<String>::new();
    let mut seen_lower = HashSet::<String>::new();
    let mut digests = HashMap::<String, ExtractedEntryDigest>::new();
    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut sig_bytes: Option<Vec<u8>> = None;
    let mut sha256sums_bytes: Option<Vec<u8>> = None;

    let mut pending_pax_path: Option<String> = None;
    let mut pending_pax_size: Option<u64> = None;
    let mut pending_gnu_longname: Option<String> = None;

    let mut header = [0u8; 512];
    let mut copy_buf = [0u8; 32 * 1024];

    loop {
        if !source.read_exact_or_eof(&mut header)? {
            break;
        }
        if header.iter().all(|&b| b == 0) {
            source.drain_trailing_zeros_to_eof()?;
            break;
        }
        verify_tar_header_checksum(&header)?;

        let typeflag = header[156];
        let header_size = parse_tar_octal_or_base256(&header[124..136])?;
        let pad_for = |sz: u64| -> u64 {
            let rem = sz % 512;
            if rem == 0 { 0 } else { 512 - rem }
        };

        if typeflag == b'x' || typeflag == b'g' {
            header_count += 1;
            if header_count > MAX_ARCHIVE_ENTRIES {
                return Err(DeployError::InvalidBundle {
                    message: format!(
                        "bundle archive exceeds max entry cap ({MAX_ARCHIVE_ENTRIES})"
                    ),
                });
            }
            if header_size > MAX_PAX_HEADER_BYTES as u64 {
                return Err(DeployError::InvalidBundle {
                    message: format!("PAX header exceeds {MAX_PAX_HEADER_BYTES} byte cap"),
                });
            }
            let mut pax_buf = vec![0u8; header_size as usize];
            source.read_exact(&mut pax_buf)?;
            source.skip_exact(pad_for(header_size))?;
            if typeflag == b'x' {
                parse_pax_records(&pax_buf, &mut pending_pax_path, &mut pending_pax_size)?;
            } else {
                // Global PAX header: still validate no forbidden sparse/linkpath attributes.
                let mut ignored_path = None;
                let mut ignored_size = None;
                parse_pax_records(&pax_buf, &mut ignored_path, &mut ignored_size)?;
            }
            continue;
        }
        if typeflag == b'L' {
            header_count += 1;
            if header_count > MAX_ARCHIVE_ENTRIES {
                return Err(DeployError::InvalidBundle {
                    message: format!(
                        "bundle archive exceeds max entry cap ({MAX_ARCHIVE_ENTRIES})"
                    ),
                });
            }
            if header_size == 0 || header_size > MAX_GNU_LONGNAME_BYTES as u64 {
                return Err(DeployError::InvalidBundle {
                    message: format!(
                        "GNU LongName header size {header_size} out of bounds (1..={MAX_GNU_LONGNAME_BYTES})"
                    ),
                });
            }
            let mut name_buf = vec![0u8; header_size as usize];
            source.read_exact(&mut name_buf)?;
            source.skip_exact(pad_for(header_size))?;
            while name_buf.last() == Some(&0) {
                name_buf.pop();
            }
            let long_str = String::from_utf8(name_buf).map_err(|_| DeployError::InvalidBundle {
                message: "GNU LongName entry is not valid UTF-8".to_owned(),
            })?;
            pending_gnu_longname = Some(long_str);
            continue;
        }

        let is_file = typeflag == b'0' || typeflag == 0;
        let is_dir = typeflag == b'5';
        if !is_file && !is_dir {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "bundle archive contains forbidden non-regular/non-dir entry type {typeflag:#x}"
                ),
            });
        }

        let entry_size = pending_pax_size.take().unwrap_or(header_size);
        let raw_name = if let Some(pax_p) = pending_pax_path.take() {
            let _ = pending_gnu_longname.take();
            pax_p
        } else if let Some(gnu_p) = pending_gnu_longname.take() {
            gnu_p
        } else {
            let name_part = cstr_slice_utf8(&header[0..100])?;
            let magic = &header[257..263];
            // Only POSIX ustar (`"ustar\0"`) defines `prefix` at bytes 345..500; GNU `oldgnu`
            // (`"ustar "`) stores `atime`/`ctime`/`offset`/sparse metadata in those bytes.
            let prefix_part = if magic == b"ustar\0" {
                cstr_slice_utf8(&header[345..500])?
            } else {
                ""
            };
            if prefix_part.is_empty() {
                name_part.to_owned()
            } else {
                format!("{prefix_part}/{name_part}")
            }
        };

        header_count += 1;
        entry_count += 1;
        if header_count > MAX_ARCHIVE_ENTRIES {
            return Err(DeployError::InvalidBundle {
                message: format!("bundle archive exceeds max entry cap ({MAX_ARCHIVE_ENTRIES})"),
            });
        }

        let Some(rel_path) = normalize_tar_entry_path(&raw_name, is_dir)? else {
            // Root directory `.` entry: ensure zero payload.
            if entry_size != 0 {
                return Err(DeployError::InvalidBundle {
                    message: "tar directory entry has non-zero size".to_owned(),
                });
            }
            continue;
        };

        if !seen_paths.insert(rel_path.clone()) || !seen_lower.insert(rel_path.to_ascii_lowercase())
        {
            return Err(DeployError::InvalidBundle {
                message: format!("duplicate entry in bundle archive: {rel_path:?}"),
            });
        }

        if is_dir {
            if entry_size != 0 {
                return Err(DeployError::InvalidBundle {
                    message: format!("tar directory entry {rel_path:?} has non-zero size"),
                });
            }
            let _ = open_or_create_subdir_dirfd(root_fd, Path::new(&rel_path), 0o700)?;
            continue;
        }

        // Regular file entry: enforce per-entry and cumulative byte caps before extracting.
        if entry_size > MAX_BINARY_BYTES {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "bundle archive file {rel_path:?} size {entry_size} exceeds {MAX_BINARY_BYTES} cap"
                ),
            });
        }
        let capture_cap = match rel_path.as_str() {
            "bundle.json" => Some(MAX_MANIFEST_BYTES),
            BUNDLE_SIGNATURE_FILENAME => Some(MAX_SIGNATURE_FILE_BYTES),
            "SHA256SUMS" => Some(MAX_MANIFEST_BYTES),
            _ => None,
        };
        if let Some(cap) = capture_cap
            && entry_size > cap as u64
        {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "bundle metadata file {rel_path:?} size {entry_size} exceeds {cap} byte cap"
                ),
            });
        }
        cumulative_file_bytes = cumulative_file_bytes
            .checked_add(entry_size)
            .ok_or_else(|| DeployError::InvalidBundle {
                message: "bundle archive cumulative size overflow".to_owned(),
            })?;
        if cumulative_file_bytes > MAX_TOTAL_BUNDLE_BYTES {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "bundle archive cumulative extracted bytes {cumulative_file_bytes} exceeds cap {MAX_TOTAL_BUNDLE_BYTES}"
                ),
            });
        }

        let mut out_file = create_extracted_file_dirfd(root_fd, &rel_path)?;
        let mut file_hasher = Sha256::new();
        let mut header_64 = Vec::with_capacity(64);
        let mut captured = capture_cap.map(|_| Vec::with_capacity(entry_size as usize));
        let mut remaining = entry_size;

        while remaining > 0 {
            let want = (remaining as usize).min(copy_buf.len());
            source.read_exact(&mut copy_buf[..want])?;
            let slice = &copy_buf[..want];
            if header_64.len() < 64 {
                let need = (64 - header_64.len()).min(want);
                header_64.extend_from_slice(&slice[..need]);
            }
            if let Some(ref mut mem) = captured {
                mem.extend_from_slice(slice);
            }
            file_hasher.update(slice);
            out_file
                .write_all(slice)
                .map_err(|err| DeployError::Failed {
                    message: format!("failed writing extracted file {rel_path:?}: {err}"),
                })?;
            remaining -= want as u64;
        }
        source.skip_exact(pad_for(entry_size))?;

        let sha256 = hex_encode(file_hasher.finalize().as_slice());
        digests.insert(
            rel_path.clone(),
            ExtractedEntryDigest {
                bytes: entry_size,
                sha256,
                header_64,
            },
        );
        if let Some(mem) = captured {
            match rel_path.as_str() {
                "bundle.json" => manifest_bytes = Some(mem),
                BUNDLE_SIGNATURE_FILENAME => sig_bytes = Some(mem),
                "SHA256SUMS" => sha256sums_bytes = Some(mem),
                _ => {}
            }
        }
    }

    if entry_count == 0 {
        return Err(DeployError::InvalidBundle {
            message: "bundle archive is empty".to_owned(),
        });
    }

    Ok(ExtractedTarReport {
        entry_count,
        digests,
        manifest_bytes,
        sig_bytes,
        sha256sums_bytes,
    })
}

fn stream_hash_and_extract_single_fd(
    archive: &Path,
    dest_dir: &Path,
    expected_compressed: Option<(u64, &str)>,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> DeployResult<ExtractedTarReport> {
    let mut archive_file =
        open_readonly_safe(archive).map_err(|err| DeployError::InvalidBundle {
            message: format!(
                "cannot safely open bundle archive {}: {err}",
                archive.display()
            ),
        })?;
    let stat = fstat(archive_file.as_raw_fd()).map_err(|err| DeployError::InvalidBundle {
        message: format!("cannot stat bundle archive {}: {err}", archive.display()),
    })?;
    let actual_file_size = u64::try_from(stat.st_size).unwrap_or(0);
    if actual_file_size == 0 || actual_file_size > MAX_TOTAL_BUNDLE_BYTES {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "bundle archive size {actual_file_size} out of bounds (1..={MAX_TOTAL_BUNDLE_BYTES})"
            ),
        });
    }
    if let Some((expected_bytes, _)) = expected_compressed
        && actual_file_size != expected_bytes
    {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "downloaded archive size mismatch: expected {expected_bytes} bytes, got {actual_file_size}"
            ),
        });
    }

    // Read initial header chunk ONCE from the single open fd to detect gzip vs uncompressed tar.
    let mut head = vec![0u8; 512];
    let mut head_len = 0usize;
    while head_len < head.len() {
        match archive_file.read(&mut head[head_len..]) {
            Ok(0) => break,
            Ok(n) => head_len += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(DeployError::InvalidBundle {
                    message: format!("failed reading bundle archive header: {err}"),
                });
            }
        }
    }
    head.truncate(head_len);
    if head.len() < 2 {
        return Err(DeployError::InvalidBundle {
            message: "bundle archive is truncated".to_owned(),
        });
    }

    let deadline = Instant::now() + timeout.max(Duration::from_secs(5));
    let max_compressed = expected_compressed.map_or(MAX_TOTAL_BUNDLE_BYTES, |(b, _)| b);
    let is_gzip = head[0] == 0x1f && head[1] == 0x8b;

    if is_gzip {
        let gzip_bin = if Path::new("/usr/bin/gzip").is_file() {
            Path::new("/usr/bin/gzip")
        } else {
            Path::new("gzip")
        };
        let mut cmd = Command::new(gzip_bin);
        cmd.args(["-dc"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd.spawn().map_err(|err| DeployError::Failed {
            message: format!("failed spawning gzip -dc for bundle extraction: {err}"),
        })?;
        let mut child_stdin = child.stdin.take().ok_or_else(|| DeployError::Failed {
            message: "gzip child stdin unavailable".to_owned(),
        })?;
        let child_stdout = child.stdout.take().ok_or_else(|| DeployError::Failed {
            message: "gzip child stdout unavailable".to_owned(),
        })?;
        let child_stderr = child.stderr.take();

        // Feed the exact bytes read from the single open `archive_file` fd into `gzip -dc` while
        // computing the compressed SHA-256 in the same single pass.
        let writer_abort = std::sync::Arc::new(AtomicBool::new(false));
        let writer_abort_clone = std::sync::Arc::clone(&writer_abort);
        let writer_handle = std::thread::spawn(move || -> DeployResult<(u64, String)> {
            let mut hasher = Sha256::new();
            let mut total: u64 = head.len() as u64;
            if total > max_compressed {
                return Err(DeployError::InvalidBundle {
                    message: "downloaded archive exceeded declared size during hashing".to_owned(),
                });
            }
            hasher.update(&head);
            let mut pipe_broken = child_stdin.write_all(&head).is_err();

            let mut buf = [0u8; 64 * 1024];
            loop {
                if writer_abort_clone.load(Ordering::Acquire) {
                    break;
                }
                let n = archive_file
                    .read(&mut buf)
                    .map_err(|err| DeployError::InvalidBundle {
                        message: format!("failed reading downloaded archive: {err}"),
                    })?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n as u64);
                if total > max_compressed {
                    return Err(DeployError::InvalidBundle {
                        message: "downloaded archive exceeded declared size during hashing"
                            .to_owned(),
                    });
                }
                hasher.update(&buf[..n]);
                if !pipe_broken && child_stdin.write_all(&buf[..n]).is_err() {
                    pipe_broken = true;
                }
            }
            drop(child_stdin);
            Ok((total, hex_encode(hasher.finalize().as_slice())))
        });

        // SAFETY: `child_stdout` is an owned pipe fd from `child`.
        let stdout_file =
            unsafe { File::from_raw_fd(std::os::fd::IntoRawFd::into_raw_fd(child_stdout)) };
        let mut guard = ChildProcessGroupGuard::new(&mut child);
        let pipe_reader = BoundedDeadlinePipeReader::new(
            stdout_file,
            deadline,
            MAX_DECOMPRESSED_TAR_BYTES,
            cancel,
        );
        let mut source = TarByteSource::Pipe(pipe_reader);

        let extract_res = parse_and_extract_tar_stream(&mut source, dest_dir);
        drop(source);

        if extract_res.is_err() {
            // Abort writer and kill gzip process group BEFORE joining writer thread so it unblocks immediately.
            writer_abort.store(true, Ordering::Release);
            drop(guard);
            let _ = writer_handle.join();
            return extract_res;
        }

        // Collect bounded stderr from gzip.
        let mut gzip_stderr = Vec::new();
        if let Some(mut err_pipe) = child_stderr {
            let mut tmp = [0u8; 1024];
            while gzip_stderr.len() < MAX_STDERR_DIAG_BYTES {
                match err_pipe.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let take = n.min(MAX_STDERR_DIAG_BYTES - gzip_stderr.len());
                        gzip_stderr.extend_from_slice(&tmp[..take]);
                    }
                }
            }
        }

        let writer_res = writer_handle.join().map_err(|_| DeployError::Failed {
            message: "archive hashing worker panicked".to_owned(),
        })?;

        let status = loop {
            match guard.child.try_wait() {
                Ok(Some(st)) => {
                    guard.mark_reaped();
                    break st;
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        drop(guard);
                        return Err(DeployError::InvalidBundle {
                            message: "gzip decompression timed out waiting for exit".to_owned(),
                        });
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => {
                    drop(guard);
                    return Err(DeployError::Failed {
                        message: format!("failed waiting on gzip: {err}"),
                    });
                }
            }
        };

        let (compressed_total, actual_sha) = writer_res?;
        if let Some((exp_bytes, exp_sha)) = expected_compressed {
            if compressed_total != exp_bytes {
                return Err(DeployError::InvalidBundle {
                    message: format!(
                        "downloaded archive truncated: expected {exp_bytes} bytes, hashed {compressed_total}"
                    ),
                });
            }
            if actual_sha != exp_sha {
                return Err(DeployError::InvalidBundle {
                    message: format!(
                        "downloaded archive sha256 mismatch: expected {exp_sha}, got {actual_sha}"
                    ),
                });
            }
        }
        if !status.success() {
            let err_txt = String::from_utf8_lossy(&gzip_stderr).trim().to_owned();
            return Err(DeployError::InvalidBundle {
                message: if err_txt.is_empty() {
                    format!("gzip decompression failed (exit {:?})", status.code())
                } else {
                    format!("gzip decompression failed: {err_txt}")
                },
            });
        }
        extract_res
    } else {
        // Non-gzip: accept ONLY valid uncompressed POSIX tar (reject xz/zstd/bzip2/garbage).
        let mut hasher = Sha256::new();
        hasher.update(&head);
        let mut compressed_read: u64 = head.len() as u64;

        // If compressed SHA-256 was expected and head doesn't look like valid tar, check SHA-256
        // across the rest of the single fd first so tampered archives report `sha256 mismatch`!
        let looks_like_tar = head.len() == 512 && {
            let mut h512 = [0u8; 512];
            h512.copy_from_slice(&head);
            verify_tar_header_checksum(&h512).is_ok()
        };
        if !looks_like_tar {
            if let Some((exp_bytes, exp_sha)) = expected_compressed {
                let mut buf = [0u8; 64 * 1024];
                loop {
                    let n =
                        archive_file
                            .read(&mut buf)
                            .map_err(|err| DeployError::InvalidBundle {
                                message: format!("failed reading downloaded archive: {err}"),
                            })?;
                    if n == 0 {
                        break;
                    }
                    compressed_read = compressed_read.saturating_add(n as u64);
                    if compressed_read > exp_bytes {
                        return Err(DeployError::InvalidBundle {
                            message: "downloaded archive exceeded declared size during hashing"
                                .to_owned(),
                        });
                    }
                    hasher.update(&buf[..n]);
                }
                let actual_sha = hex_encode(hasher.finalize().as_slice());
                if actual_sha != exp_sha {
                    return Err(DeployError::InvalidBundle {
                        message: format!(
                            "downloaded archive sha256 mismatch: expected {exp_sha}, got {actual_sha}"
                        ),
                    });
                }
            }
            return Err(DeployError::InvalidBundle {
                message: "unsupported archive format (only gzip-compressed or raw POSIX ustar tar is permitted)"
                    .to_owned(),
            });
        }

        let mut source = TarByteSource::DirectFile {
            prefix: head,
            prefix_pos: 0,
            file: archive_file,
            hasher: &mut hasher,
            compressed_read: &mut compressed_read,
            max_bytes: max_compressed,
            deadline,
            cancel,
        };
        let report = parse_and_extract_tar_stream(&mut source, dest_dir)?;
        drop(source);

        if let Some((exp_bytes, exp_sha)) = expected_compressed {
            if compressed_read != exp_bytes {
                return Err(DeployError::InvalidBundle {
                    message: format!(
                        "downloaded archive truncated: expected {exp_bytes} bytes, hashed {compressed_read}"
                    ),
                });
            }
            let actual_sha = hex_encode(hasher.finalize().as_slice());
            if actual_sha != exp_sha {
                return Err(DeployError::InvalidBundle {
                    message: format!(
                        "downloaded archive sha256 mismatch: expected {exp_sha}, got {actual_sha}"
                    ),
                });
            }
        }
        Ok(report)
    }
}

fn verify_sha256sums_against_digests(
    raw: &[u8],
    digests: &HashMap<String, ExtractedEntryDigest>,
) -> DeployResult<()> {
    let text = std::str::from_utf8(raw).map_err(|_| DeployError::InvalidBundle {
        message: "SHA256SUMS is not valid UTF-8".to_owned(),
    })?;
    let mut verified_lines = 0usize;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((digest_hex, rest)) = line.split_once(char::is_whitespace) else {
            return Err(DeployError::InvalidBundle {
                message: format!("malformed SHA256SUMS entry: {line:?}"),
            });
        };
        if !is_valid_sha256(digest_hex) {
            return Err(DeployError::InvalidBundle {
                message: format!("invalid sha256 in SHA256SUMS: {digest_hex:?}"),
            });
        }
        let path_part = rest.trim_start().trim_start_matches('*');
        let norm_path = path_part.strip_prefix("./").unwrap_or(path_part);
        if norm_path == "SHA256SUMS" {
            continue;
        }
        let Some(actual) = digests.get(norm_path) else {
            return Err(DeployError::InvalidBundle {
                message: format!("SHA256SUMS references missing file {norm_path:?}"),
            });
        };
        if actual.sha256 != digest_hex {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "SHA256SUMS mismatch for {norm_path:?}: expected {digest_hex}, got {}",
                    actual.sha256
                ),
            });
        }
        verified_lines += 1;
    }
    if verified_lines == 0 {
        return Err(DeployError::InvalidBundle {
            message: "SHA256SUMS file is empty".to_owned(),
        });
    }
    Ok(())
}

fn verify_extracted_report_against_key(
    bundle_dir: &Path,
    report: &ExtractedTarReport,
    trusted_pubkey: &[u8; 32],
) -> DeployResult<VerifiedBundle> {
    let Some(ref manifest_bytes) = report.manifest_bytes else {
        return Err(DeployError::InvalidBundle {
            message: "bundle archive missing bundle.json".to_owned(),
        });
    };
    let Some(ref sig_bytes) = report.sig_bytes else {
        return Err(DeployError::InvalidBundle {
            message: format!("bundle archive missing {BUNDLE_SIGNATURE_FILENAME}"),
        });
    };

    let (manifest, manifest_sha256) =
        verify_bundle_manifest_bytes(manifest_bytes, sig_bytes, trusted_pubkey)?;

    if let Some(ref sums_bytes) = report.sha256sums_bytes {
        verify_sha256sums_against_digests(sums_bytes, &report.digests)?;
    }

    let mut seen_paths = HashSet::new();
    let mut seen_binaries = HashSet::new();
    let mut total_bytes: u64 = 0;

    for entry in &manifest.binaries {
        let _ = validate_bundle_relative_path(&entry.path)?;
        if !entry.path.starts_with("bin/") {
            return Err(DeployError::InvalidBundle {
                message: format!("binary entry must live under bin/: {}", entry.path),
            });
        }
        if !seen_paths.insert(entry.path.as_str()) {
            return Err(DeployError::InvalidBundle {
                message: format!("duplicate bundle entry: {}", entry.path),
            });
        }
        if entry.bytes == 0 || entry.bytes > MAX_BINARY_BYTES || !is_valid_sha256(&entry.sha256) {
            return Err(DeployError::InvalidBundle {
                message: format!("invalid binary entry metadata for {}", entry.path),
            });
        }
        let Some(actual) = report.digests.get(&entry.path) else {
            return Err(DeployError::InvalidBundle {
                message: format!("bundle archive missing declared binary {}", entry.path),
            });
        };
        if actual.bytes != entry.bytes || actual.sha256 != entry.sha256 {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "digest or size mismatch for {} (expected {} bytes {}, got {} bytes {})",
                    entry.path, entry.bytes, entry.sha256, actual.bytes, actual.sha256
                ),
            });
        }
        validate_aarch64_elf64_header(&actual.header_64, &entry.path)?;
        total_bytes =
            total_bytes
                .checked_add(entry.bytes)
                .ok_or_else(|| DeployError::InvalidBundle {
                    message: "bundle total byte length overflow".to_owned(),
                })?;
        seen_binaries.insert(entry.path.as_str());
    }

    for required in REQUIRED_BINARIES {
        if !seen_binaries.contains(required) {
            return Err(DeployError::InvalidBundle {
                message: format!("bundle missing required native AArch64 binary: {required}"),
            });
        }
    }

    for entry in &manifest.assets {
        let _ = validate_bundle_relative_path(&entry.path)?;
        if !is_allowed_bundle_asset_path(&entry.path) {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "bundle asset must live under deploy/miro-ego/ or share/voice/*.wav: {}",
                    entry.path
                ),
            });
        }
        if !seen_paths.insert(entry.path.as_str()) {
            return Err(DeployError::InvalidBundle {
                message: format!("duplicate bundle entry: {}", entry.path),
            });
        }
        if entry.bytes == 0 || entry.bytes > MAX_BINARY_BYTES || !is_valid_sha256(&entry.sha256) {
            return Err(DeployError::InvalidBundle {
                message: format!("invalid asset entry metadata for {}", entry.path),
            });
        }
        let Some(actual) = report.digests.get(&entry.path) else {
            return Err(DeployError::InvalidBundle {
                message: format!("bundle archive missing declared asset {}", entry.path),
            });
        };
        if actual.bytes != entry.bytes || actual.sha256 != entry.sha256 {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "digest or size mismatch for {} (expected {} bytes {}, got {} bytes {})",
                    entry.path, entry.bytes, entry.sha256, actual.bytes, actual.sha256
                ),
            });
        }
        total_bytes =
            total_bytes
                .checked_add(entry.bytes)
                .ok_or_else(|| DeployError::InvalidBundle {
                    message: "bundle total byte length overflow".to_owned(),
                })?;
    }

    // Reject any undeclared extra file present in the archive outside signed manifest entries
    // and top-level bundle metadata (`bundle.json`, `bundle.json.sig`, `SHA256SUMS`).
    for extracted_path in report.digests.keys() {
        let allowed_meta = matches!(
            extracted_path.as_str(),
            "bundle.json" | BUNDLE_SIGNATURE_FILENAME | "SHA256SUMS"
        );
        if !allowed_meta && !seen_paths.contains(extracted_path.as_str()) {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "bundle archive contains undeclared extra file: {extracted_path:?}"
                ),
            });
        }
    }

    if total_bytes > MAX_TOTAL_BUNDLE_BYTES {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "bundle total bytes {total_bytes} exceeds cap {MAX_TOTAL_BUNDLE_BYTES}"
            ),
        });
    }

    Ok(VerifiedBundle {
        root: bundle_dir.to_path_buf(),
        manifest,
        manifest_sha256,
        total_bytes,
        payloads_verified: true,
    })
}

/// Safely inspect and extract a `.tar` or `.tar.gz` bundle archive into `dest_dir` in a single
/// streaming pass using safe Rust POSIX ustar parsing (zero `tar` subprocess, rejecting symlinks,
/// hardlinks, special files, path traversal, duplicates, and decompression bombs).
pub fn extract_bundle_archive_safe(archive: &Path, dest_dir: &Path) -> DeployResult<()> {
    let report =
        stream_hash_and_extract_single_fd(archive, dest_dir, None, DEFAULT_EXTRACT_TIMEOUT, None)?;
    if report.entry_count == 0 {
        return Err(DeployError::InvalidBundle {
            message: "bundle archive is empty".to_owned(),
        });
    }
    Ok(())
}

/// Download a verified remote OTA bundle onto `updates_root` (`/data/updates/.ota-*`), verify
/// archive SHA-256 + extract in a single streaming pass from one open fd, and strictly verify
/// `bundle.json.sig` + `SHA256SUMS` + all file digests against `trusted_pubkey`.
#[allow(clippy::too_many_arguments)]
pub fn download_and_verify_ota_bundle(
    transport: &dyn OtaTransport,
    manifest: &RemoteReleaseManifest,
    expected_commit: &str,
    updates_root: &Path,
    trusted_pubkey: &[u8; 32],
    download_timeout: Duration,
    on_stage: impl FnMut(&str),
) -> DeployResult<(VerifiedBundle, StagingCleanupGuard)> {
    download_and_verify_ota_bundle_with_extract_root(
        transport,
        manifest,
        expected_commit,
        updates_root,
        updates_root,
        trusted_pubkey,
        download_timeout,
        None,
        on_stage,
    )
}

/// Download into `download_root` (verifying `/data` mount if under `/data`) and extract in a
/// single streaming pass into a `root:root 0700` directory under `extract_root` (e.g.
/// `/var/lib/miro-ego-deploy`, immune to unprivileged `miro-ego` exFAT TOCTOU).
#[allow(clippy::too_many_arguments)]
pub(crate) fn download_and_verify_ota_bundle_with_extract_root(
    transport: &dyn OtaTransport,
    manifest: &RemoteReleaseManifest,
    expected_commit: &str,
    download_root: &Path,
    extract_root: &Path,
    trusted_pubkey: &[u8; 32],
    download_timeout: Duration,
    cancel: Option<&AtomicBool>,
    mut on_stage: impl FnMut(&str),
) -> DeployResult<(VerifiedBundle, StagingCleanupGuard)> {
    validate_commit_sha(expected_commit)?;
    if manifest.commit != expected_commit {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "commit_mismatch: remote manifest commit {} does not match requested {expected_commit}",
                manifest.commit
            ),
        });
    }

    verify_updates_root_mounted(download_root)?;
    fs::create_dir_all(download_root).map_err(|err| DeployError::Failed {
        message: format!(
            "failed ensuring OTA download root {}: {err}",
            download_root.display()
        ),
    })?;
    if extract_root != download_root {
        fs::create_dir_all(extract_root).map_err(|err| DeployError::Failed {
            message: format!(
                "failed ensuring OTA extract root {}: {err}",
                extract_root.display()
            ),
        })?;
    }

    // Preflight available filesystem space before downloading or extracting onto rootfs/storage.
    let same_fs = match (
        fs::symlink_metadata(download_root),
        fs::symlink_metadata(extract_root),
    ) {
        (Ok(dl_meta), Ok(ex_meta)) => dl_meta.dev() == ex_meta.dev(),
        _ => extract_root == download_root,
    };
    let (dl_required, ex_required) = required_ota_free_bytes(manifest.bundle.bytes, same_fs);
    check_filesystem_free_space(download_root, dl_required, "OTA download root")?;
    if !same_fs {
        check_filesystem_free_space(extract_root, ex_required, "OTA extract root")?;
    }

    let suffix = format!(".ota-{}-{}", expected_commit, new_uuid_v4());
    let download_work_dir = download_root.join(&suffix);
    let _ = ensure_dir_with_mode_nofollow(&download_work_dir, 0o700)?;

    let (extract_work_dir, cleanup) = if extract_root == download_root {
        (
            download_work_dir.clone(),
            StagingCleanupGuard::new(download_work_dir.clone()),
        )
    } else {
        let ext_dir = extract_root.join(&suffix);
        let _ = ensure_dir_with_mode_nofollow(&ext_dir, 0o700)?;
        (
            ext_dir.clone(),
            StagingCleanupGuard::with_extra(ext_dir, download_work_dir.clone()),
        )
    };

    let archive_path = download_work_dir.join("bundle.tar.gz");
    let bundle_dir = extract_work_dir.join("bundle");

    on_stage(&format!("正在下载固件 v{}…", manifest.version));
    transport.download_to_file_cancellable(
        &manifest.bundle.url,
        &archive_path,
        manifest.bundle.bytes,
        download_timeout,
        cancel,
    )?;

    on_stage(&format!("正在校验固件 v{} 签名与完整性…", manifest.version));
    let report = stream_hash_and_extract_single_fd(
        &archive_path,
        &bundle_dir,
        Some((manifest.bundle.bytes, &manifest.bundle.sha256)),
        download_timeout.min(DEFAULT_EXTRACT_TIMEOUT),
        cancel,
    )?;
    let _ = fs::remove_file(&archive_path);
    if download_work_dir != extract_work_dir {
        let _ = fs::remove_dir_all(&download_work_dir);
    }

    let verified = verify_extracted_report_against_key(&bundle_dir, &report, trusted_pubkey)?;
    if verified.commit() != expected_commit {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "commit_mismatch: verified bundle commit {} != expected {expected_commit}",
                verified.commit()
            ),
        });
    }
    if verified.version() != manifest.version {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "version_mismatch: verified bundle version {} != manifest {}",
                verified.version(),
                manifest.version
            ),
        });
    }
    if let Some(ref expected_manifest_sha256) = manifest.manifest_sha256
        && verified.manifest_sha256 != *expected_manifest_sha256
    {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "manifest_sha256_mismatch: verified bundle manifest sha256 {} != channel manifest {expected_manifest_sha256}",
                verified.manifest_sha256
            ),
        });
    }
    if let Some(ref expected_pubkey_hex) = manifest.public_key_hex {
        let trusted_pubkey_hex = hex_encode(trusted_pubkey);
        if trusted_pubkey_hex != *expected_pubkey_hex {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "public_key_mismatch: channel manifest public_key_hex {expected_pubkey_hex} does not match trusted key {trusted_pubkey_hex}"
                ),
            });
        }
    }
    Ok((verified, cleanup))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{
        BUNDLE_SCHEMA, BUNDLE_SIGNATURE_FILENAME, BundleFileEntry, BundleManifest,
        default_release_public_key, default_release_signing_seed, sign_bundle_manifest_with_seed,
    };
    use std::sync::Mutex;

    fn aarch64_elf_stub(payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&183u16.to_le_bytes());
        buf.extend_from_slice(payload);
        buf
    }

    fn build_signed_bundle_tar_gz(
        dir: &Path,
        version: &str,
        commit: &str,
    ) -> (PathBuf, u64, String) {
        let bundle_dir = dir.join("src-bundle");
        fs::create_dir_all(bundle_dir.join("bin")).unwrap();
        fs::create_dir_all(bundle_dir.join("share/voice")).unwrap();

        let miro_bytes = aarch64_elf_stub(b"miro-ego");
        let enc_bytes = aarch64_elf_stub(b"encoder");
        let wav_bytes = b"RIFF$\x00\x00\x00WAVEfmt ";
        fs::write(bundle_dir.join("bin/miro-ego"), &miro_bytes).unwrap();
        fs::write(bundle_dir.join("bin/miro-ego-encoder"), &enc_bytes).unwrap();
        fs::write(bundle_dir.join("share/voice/device_ready.wav"), wav_bytes).unwrap();

        let sha = |b: &[u8]| hex_encode(Sha256::digest(b).as_slice());
        let manifest = BundleManifest {
            schema: BUNDLE_SCHEMA.to_owned(),
            platform: TARGET_PLATFORM.to_owned(),
            version: version.to_owned(),
            commit: commit.to_owned(),
            binaries: vec![
                BundleFileEntry {
                    path: "bin/miro-ego".to_owned(),
                    bytes: miro_bytes.len() as u64,
                    sha256: sha(&miro_bytes),
                    executable: true,
                },
                BundleFileEntry {
                    path: "bin/miro-ego-encoder".to_owned(),
                    bytes: enc_bytes.len() as u64,
                    sha256: sha(&enc_bytes),
                    executable: true,
                },
            ],
            assets: vec![BundleFileEntry {
                path: "share/voice/device_ready.wav".to_owned(),
                bytes: wav_bytes.len() as u64,
                sha256: sha(wav_bytes),
                executable: false,
            }],
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        fs::write(bundle_dir.join("bundle.json"), &manifest_bytes).unwrap();
        let sig = sign_bundle_manifest_with_seed(&manifest_bytes, &default_release_signing_seed());
        fs::write(
            bundle_dir.join(BUNDLE_SIGNATURE_FILENAME),
            format!("{sig}\n"),
        )
        .unwrap();
        let sums = format!(
            "{}  bin/miro-ego\n{}  bin/miro-ego-encoder\n{}  share/voice/device_ready.wav\n",
            sha(&miro_bytes),
            sha(&enc_bytes),
            sha(wav_bytes),
        );
        fs::write(bundle_dir.join("SHA256SUMS"), sums).unwrap();

        let archive = dir.join("bundle.tar.gz");
        let status = Command::new("tar")
            .args(["-czf"])
            .arg(&archive)
            .arg("-C")
            .arg(&bundle_dir)
            .arg(".")
            .status()
            .unwrap();
        assert!(status.success());
        let raw = fs::read(&archive).unwrap();
        let digest = sha(&raw);
        (archive, raw.len() as u64, digest)
    }

    fn make_raw_ustar_header(name: &str, typeflag: u8, size: u64) -> [u8; 512] {
        let mut h = [0u8; 512];
        let nb = name.as_bytes();
        h[..nb.len()].copy_from_slice(nb);
        h[100..108].copy_from_slice(b"0000644\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        let sz = format!("{size:011o}\0");
        h[124..136].copy_from_slice(sz.as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[148..156].copy_from_slice(b"        ");
        h[156] = typeflag;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
        let chk = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(chk.as_bytes());
        h
    }

    struct MockOtaTransport {
        manifest_bytes: Vec<u8>,
        archive_bytes: Vec<u8>,
        fetched_urls: Mutex<Vec<String>>,
    }

    impl OtaTransport for MockOtaTransport {
        fn fetch_bytes(
            &self,
            url: &str,
            _max_bytes: usize,
            _timeout: Duration,
        ) -> DeployResult<Vec<u8>> {
            self.fetched_urls.lock().unwrap().push(url.to_owned());
            Ok(self.manifest_bytes.clone())
        }

        fn download_to_file(
            &self,
            url: &str,
            dest: &Path,
            _max_bytes: u64,
            _timeout: Duration,
        ) -> DeployResult<()> {
            self.fetched_urls.lock().unwrap().push(url.to_owned());
            fs::write(dest, &self.archive_bytes).map_err(|err| DeployError::Failed {
                message: err.to_string(),
            })
        }
    }

    #[test]
    fn semver_and_manifest_validation_enforce_https_same_origin_and_bounds() {
        assert!(is_newer_version("0.3.1", "0.3.0"));
        assert!(is_newer_version("0.3.10", "0.3.2"));
        assert!(is_newer_version("0.3.0", "0.2.16"));
        assert!(!is_newer_version("0.3.0", "0.3.0"));
        assert!(!is_newer_version("0.2.16", "0.3.0"));
        assert!(!is_newer_version("0.03.1", "0.3.0"));

        let commit = "a".repeat(40);
        let sha = "b".repeat(64);
        let manifest_url = "https://example.invalid/rdk-x5/latest.json";

        let valid = serde_json::to_vec(&serde_json::json!({
            "schema": RELEASE_MANIFEST_SCHEMA,
            "platform": TARGET_PLATFORM,
            "version": "0.3.1",
            "commit": commit,
            "release_notes": "Fix voice prompts",
            "published_at": "2026-12-03T10:00:00Z",
            "bundle": {
                "url": "https://example.invalid/rdk-x5/releases/aaa/bbb.tar.gz",
                "bytes": 1024,
                "sha256": sha,
            }
        }))
        .unwrap();
        let parsed = parse_and_validate_remote_manifest(&valid, manifest_url).unwrap();
        assert_eq!(parsed.version, "0.3.1");

        // Reject HTTP downgrade URL.
        let http_bad = serde_json::to_vec(&serde_json::json!({
            "schema": RELEASE_MANIFEST_SCHEMA,
            "platform": TARGET_PLATFORM,
            "version": "0.3.1",
            "commit": commit,
            "bundle": {
                "url": "http://example.invalid/rdk-x5/releases/aaa/bbb.tar.gz",
                "bytes": 1024,
                "sha256": sha,
            }
        }))
        .unwrap();
        assert!(parse_and_validate_remote_manifest(&http_bad, manifest_url).is_err());

        // Reject cross-origin bundle URL.
        let cross_origin = serde_json::to_vec(&serde_json::json!({
            "schema": RELEASE_MANIFEST_SCHEMA,
            "platform": TARGET_PLATFORM,
            "version": "0.3.1",
            "commit": commit,
            "bundle": {
                "url": "https://evil.invalid/rdk-x5/releases/aaa/bbb.tar.gz",
                "bytes": 1024,
                "sha256": sha,
            }
        }))
        .unwrap();
        assert!(parse_and_validate_remote_manifest(&cross_origin, manifest_url).is_err());
    }

    #[test]
    fn downloads_verifies_extracts_and_cleans_up_signed_ota_bundle() {
        let root = std::env::temp_dir().join(format!("miro-ego-ota-test-{}", new_uuid_v4()));
        fs::create_dir_all(&root).unwrap();
        let commit = "1".repeat(40);
        let (archive_path, bytes, sha) = build_signed_bundle_tar_gz(&root, "0.3.1", &commit);
        let archive_bytes = fs::read(&archive_path).unwrap();

        let manifest_url = "https://example.invalid/rdk-x5/latest.json";
        let manifest_doc = serde_json::to_vec(&serde_json::json!({
            "schema": RELEASE_MANIFEST_SCHEMA,
            "platform": TARGET_PLATFORM,
            "version": "0.3.1",
            "commit": commit,
            "release_notes": "OTA test",
            "published_at": "2026-12-03T10:00:00Z",
            "bundle": {
                "url": format!("https://example.invalid/rdk-x5/releases/{commit}/{sha}.tar.gz"),
                "bytes": bytes,
                "sha256": sha,
            }
        }))
        .unwrap();

        let transport = MockOtaTransport {
            manifest_bytes: manifest_doc,
            archive_bytes: archive_bytes.clone(),
            fetched_urls: Mutex::new(Vec::new()),
        };

        let manifest =
            fetch_remote_release_manifest(&transport, manifest_url, DEFAULT_MANIFEST_TIMEOUT)
                .unwrap();
        let updates_root = root.join("updates");
        let mut stages = Vec::new();
        let staging_path = {
            let (verified, guard) = download_and_verify_ota_bundle(
                &transport,
                &manifest,
                &commit,
                &updates_root,
                &default_release_public_key(),
                DEFAULT_DOWNLOAD_TIMEOUT,
                |msg| stages.push(msg.to_owned()),
            )
            .unwrap();
            assert_eq!(verified.version(), "0.3.1");
            assert_eq!(verified.commit(), commit);
            assert!(verified.payloads_verified());
            assert_eq!(stages.len(), 2);
            // Staging work dir must be locked to 0700.
            assert_eq!(
                fs::symlink_metadata(guard.path())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            guard.path().to_path_buf()
        };
        assert!(
            !staging_path.exists(),
            "StagingCleanupGuard must delete temporary OTA staging directory on drop"
        );

        // Tampered archive bytes fail SHA-256 check cleanly.
        let mut bad_bytes = archive_bytes;
        bad_bytes[0] ^= 0xff;
        let bad_transport = MockOtaTransport {
            manifest_bytes: Vec::new(),
            archive_bytes: bad_bytes,
            fetched_urls: Mutex::new(Vec::new()),
        };
        let err = download_and_verify_ota_bundle(
            &bad_transport,
            &manifest,
            &commit,
            &updates_root,
            &default_release_public_key(),
            DEFAULT_DOWNLOAD_TIMEOUT,
            |_| {},
        )
        .unwrap_err();
        assert!(err.to_string().contains("sha256 mismatch"), "got: {err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ustar_parser_rejects_symlinks_hardlinks_traversal_duplicates_and_oversized() {
        let root = std::env::temp_dir().join(format!("miro-ego-ustar-test-{}", new_uuid_v4()));
        fs::create_dir_all(&root).unwrap();

        let write_tar = |name: &str, bytes: &[u8]| -> PathBuf {
            let p = root.join(name);
            fs::write(&p, bytes).unwrap();
            p
        };

        // 1. Symlink entry (`typeflag = '2'`) rejected.
        let mut sym_tar = Vec::new();
        sym_tar.extend_from_slice(&make_raw_ustar_header("bin/evil", b'2', 0));
        sym_tar.extend_from_slice(&[0u8; 1024]);
        let sym_path = write_tar("sym.tar", &sym_tar);
        assert!(extract_bundle_archive_safe(&sym_path, &root.join("out-sym")).is_err());

        // 2. Hardlink entry (`typeflag = '1'`) rejected.
        let mut hl_tar = Vec::new();
        hl_tar.extend_from_slice(&make_raw_ustar_header("bin/hl", b'1', 0));
        hl_tar.extend_from_slice(&[0u8; 1024]);
        let hl_path = write_tar("hl.tar", &hl_tar);
        assert!(extract_bundle_archive_safe(&hl_path, &root.join("out-hl")).is_err());

        // 3. Path traversal (`../escape.txt`) rejected.
        let mut trav_tar = Vec::new();
        trav_tar.extend_from_slice(&make_raw_ustar_header("../escape.txt", b'0', 4));
        let mut block = [0u8; 512];
        block[..4].copy_from_slice(b"evil");
        trav_tar.extend_from_slice(&block);
        trav_tar.extend_from_slice(&[0u8; 1024]);
        let trav_path = write_tar("trav.tar", &trav_tar);
        assert!(extract_bundle_archive_safe(&trav_path, &root.join("out-trav")).is_err());

        // 4. Duplicate path rejected.
        let mut dup_tar = Vec::new();
        dup_tar.extend_from_slice(&make_raw_ustar_header("bin/a", b'0', 4));
        dup_tar.extend_from_slice(&block);
        dup_tar.extend_from_slice(&make_raw_ustar_header("./bin/a", b'0', 4));
        dup_tar.extend_from_slice(&block);
        dup_tar.extend_from_slice(&[0u8; 1024]);
        let dup_path = write_tar("dup.tar", &dup_tar);
        assert!(extract_bundle_archive_safe(&dup_path, &root.join("out-dup")).is_err());

        // 5. Oversized declared entry (> MAX_BINARY_BYTES) rejected before extraction.
        let mut big_tar = Vec::new();
        big_tar.extend_from_slice(&make_raw_ustar_header(
            "bin/bomb",
            b'0',
            MAX_BINARY_BYTES + 1,
        ));
        big_tar.extend_from_slice(&[0u8; 1024]);
        let big_path = write_tar("big.tar", &big_tar);
        assert!(extract_bundle_archive_safe(&big_path, &root.join("out-big")).is_err());

        // 6. Stale `.ota-*` sweep removes `.ota-*` dirs while preserving regular release bundles
        // and any active `.ota-*` extraction tree passed via `preserve_path`.
        let updates = root.join("sweep");
        fs::create_dir_all(updates.join(".ota-stale-123")).unwrap();
        let active_bundle = updates.join(".ota-active-456").join("bundle");
        fs::create_dir_all(&active_bundle).unwrap();
        fs::create_dir_all(updates.join("release-v1")).unwrap();
        sweep_stale_ota_staging_dirs_except(&updates, Some(&active_bundle));
        assert!(!updates.join(".ota-stale-123").exists());
        assert!(active_bundle.is_dir());
        assert!(updates.join("release-v1").is_dir());
        sweep_stale_ota_staging_dirs(&updates);
        assert!(!updates.join(".ota-active-456").exists());
        assert!(updates.join("release-v1").is_dir());

        // 7. Same-device mount check fails closed (`DEP-09`).
        assert!(verify_separate_mountpoint(&root, &root).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn curl_transport_enforces_flags_chunked_cap_and_same_origin_redirects() {
        let root = std::env::temp_dir().join(format!("miro-ego-curl-test-{}", new_uuid_v4()));
        fs::create_dir_all(&root).unwrap();

        // Mock curl that records argv and tests (a) -q first + --globoff, (b) same-origin 302,
        // (c) cross-origin 302 rejection without following, (d) chunked overflow kill!
        let mock_curl = root.join("mock-curl.sh");
        let argv_log = root.join("argv.log");
        let script = format!(
            r#"#!/bin/sh
set -eu
if [ "$1" != "-q" ]; then
    echo "first arg must be -q, got $1" >&2
    exit 99
fi
printf '%s\n' "$*" >> {argv_log}
url=""
for arg in "$@"; do
    url="$arg"
done
case "$url" in
    *"/ok"*)
        printf 'hello-ota'
        printf '\n__MIRO_EGO_HTTP_CODE__=200\n__MIRO_EGO_REDIRECT_URL__=\n__MIRO_EGO_URL_EFFECTIVE__=%s\n' "$url" >&2
        ;;
    *"/same-redir"*)
        printf '\n__MIRO_EGO_HTTP_CODE__=302\n__MIRO_EGO_REDIRECT_URL__=https://example.invalid/ok\n__MIRO_EGO_URL_EFFECTIVE__=%s\n' "$url" >&2
        ;;
    *"/evil-redir"*)
        printf '\n__MIRO_EGO_HTTP_CODE__=302\n__MIRO_EGO_REDIRECT_URL__=https://evil.invalid/ssrf\n__MIRO_EGO_URL_EFFECTIVE__=%s\n' "$url" >&2
        ;;
    *"/overflow"*)
        dd if=/dev/zero bs=1024 count=64 2>/dev/null || true
        printf '\n__MIRO_EGO_HTTP_CODE__=200\n__MIRO_EGO_REDIRECT_URL__=\n__MIRO_EGO_URL_EFFECTIVE__=%s\n' "$url" >&2
        ;;
esac
"#,
            argv_log = argv_log.display()
        );
        fs::write(&mock_curl, script).unwrap();
        fs::set_permissions(&mock_curl, fs::Permissions::from_mode(0o755)).unwrap();

        let transport = CurlOtaTransport::with_binary(&mock_curl);

        // 1. Same-origin 302 -> 200 succeeds and passes `-q` first + `--globoff`.
        let body = transport
            .fetch_bytes(
                "https://example.invalid/same-redir",
                1024,
                Duration::from_secs(5),
            )
            .unwrap();
        assert_eq!(body, b"hello-ota");
        let logged = fs::read_to_string(&argv_log).unwrap();
        assert!(logged.contains("-q --globoff --proto =https --proto-redir =https --max-redirs 0"));

        // 2. Cross-origin 302 rejected BEFORE connecting to evil.invalid.
        let err_redir = transport
            .fetch_bytes(
                "https://example.invalid/evil-redir",
                1024,
                Duration::from_secs(5),
            )
            .unwrap_err();
        assert!(
            err_redir.to_string().contains("cross-origin redirect"),
            "got: {err_redir}"
        );
        let logged_after = fs::read_to_string(&argv_log).unwrap();
        assert!(!logged_after.contains("evil.invalid"));

        // 3. Streaming chunked overflow (> max_bytes) killed immediately!
        let err_overflow = transport
            .fetch_bytes(
                "https://example.invalid/overflow",
                256,
                Duration::from_secs(5),
            )
            .unwrap_err();
        assert!(
            err_overflow.to_string().contains("exceeded 256 byte cap"),
            "got: {err_overflow}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r2_dep05_dep07_dep12_ustar_hardening_oldgnu_prefix_and_space_preflight() {
        let root = std::env::temp_dir().join(format!("miro-ego-r2-ota-{}", new_uuid_v4()));
        fs::create_dir_all(&root).unwrap();

        // R2-DEP-05: statvfs free-space preflight rejects impossible requirements and accepts small ones.
        let err_space = check_filesystem_free_space(&root, u64::MAX / 2, "test root").unwrap_err();
        assert!(
            err_space.to_string().contains("insufficient_disk_space"),
            "got: {err_space}"
        );
        check_filesystem_free_space(&root, 1024, "test root").unwrap();

        // R2-DEP-07(a): PAX `x`/`g` and GNU `L` headers count toward `MAX_ARCHIVE_ENTRIES`.
        let mut pax_flood = Vec::new();
        let pax_rec = b"13 comment=1\n";
        let mut pax_body = [0u8; 512];
        pax_body[..pax_rec.len()].copy_from_slice(pax_rec);
        for _ in 0..(MAX_ARCHIVE_ENTRIES + 2) {
            pax_flood.extend_from_slice(&make_raw_ustar_header(
                "PaxHeader",
                b'x',
                pax_rec.len() as u64,
            ));
            pax_flood.extend_from_slice(&pax_body);
        }
        pax_flood.extend_from_slice(&[0u8; 1024]);
        let pax_flood_path = root.join("pax-flood.tar");
        fs::write(&pax_flood_path, &pax_flood).unwrap();
        let err_pax =
            extract_bundle_archive_safe(&pax_flood_path, &root.join("out-pax")).unwrap_err();
        assert!(
            err_pax.to_string().contains("max entry cap"),
            "R2-DEP-07(a): PAX header flood must hit max entry cap, got: {err_pax}"
        );

        let mut gnu_flood = Vec::new();
        let long_name = b"bin/file\0";
        let mut long_body = [0u8; 512];
        long_body[..long_name.len()].copy_from_slice(long_name);
        for _ in 0..(MAX_ARCHIVE_ENTRIES + 2) {
            gnu_flood.extend_from_slice(&make_raw_ustar_header(
                "././@LongLink",
                b'L',
                long_name.len() as u64,
            ));
            gnu_flood.extend_from_slice(&long_body);
        }
        gnu_flood.extend_from_slice(&[0u8; 1024]);
        let gnu_flood_path = root.join("gnu-flood.tar");
        fs::write(&gnu_flood_path, &gnu_flood).unwrap();
        let err_gnu =
            extract_bundle_archive_safe(&gnu_flood_path, &root.join("out-gnu")).unwrap_err();
        assert!(
            err_gnu.to_string().contains("max entry cap"),
            "R2-DEP-07(a): GNU LongName flood must hit max entry cap, got: {err_gnu}"
        );

        // Metadata-only archive (single global PAX header, zero real files) rejected as empty.
        let mut meta_only = Vec::new();
        meta_only.extend_from_slice(&make_raw_ustar_header(
            "GlobalPax",
            b'g',
            pax_rec.len() as u64,
        ));
        meta_only.extend_from_slice(&pax_body);
        meta_only.extend_from_slice(&[0u8; 1024]);
        let meta_only_path = root.join("meta-only.tar");
        fs::write(&meta_only_path, &meta_only).unwrap();
        let err_empty =
            extract_bundle_archive_safe(&meta_only_path, &root.join("out-empty")).unwrap_err();
        assert!(err_empty.to_string().contains("empty"), "got: {err_empty}");

        // R2-DEP-12: GNU `oldgnu` (`"ustar "`) `atime` bytes at 345..357 must NOT be treated as
        // POSIX `prefix`, whereas POSIX `"ustar\0"` `prefix` IS interpreted.
        let make_header_with_magic_and_345 = |name: &str,
                                              magic: &[u8; 6],
                                              version: &[u8; 2],
                                              field345: &[u8],
                                              size: u64|
         -> [u8; 512] {
            let mut h = [0u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            h[100..108].copy_from_slice(b"0000644\0");
            h[108..116].copy_from_slice(b"0000000\0");
            h[116..124].copy_from_slice(b"0000000\0");
            let sz = format!("{size:011o}\0");
            h[124..136].copy_from_slice(sz.as_bytes());
            h[136..148].copy_from_slice(b"00000000000\0");
            h[148..156].copy_from_slice(b"        ");
            h[156] = b'0';
            h[257..263].copy_from_slice(magic);
            h[263..265].copy_from_slice(version);
            h[345..345 + field345.len()].copy_from_slice(field345);
            let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
            let chk = format!("{sum:06o}\0 ");
            h[148..156].copy_from_slice(chk.as_bytes());
            h
        };

        let mut payload = [0u8; 512];
        payload[..5].copy_from_slice(b"hello");
        let mut oldgnu_tar = Vec::new();
        oldgnu_tar.extend_from_slice(&make_header_with_magic_and_345(
            "bin/oldgnu-ok",
            b"ustar ",
            b" \0",
            b"14567012345\0",
            5,
        ));
        oldgnu_tar.extend_from_slice(&payload);
        oldgnu_tar.extend_from_slice(&make_header_with_magic_and_345(
            "posix-ok",
            b"ustar\0",
            b"00",
            b"sub/prefix\0",
            5,
        ));
        oldgnu_tar.extend_from_slice(&payload);
        oldgnu_tar.extend_from_slice(&[0u8; 1024]);

        let oldgnu_path = root.join("oldgnu.tar");
        fs::write(&oldgnu_path, &oldgnu_tar).unwrap();
        let oldgnu_out = root.join("out-oldgnu");
        extract_bundle_archive_safe(&oldgnu_path, &oldgnu_out).unwrap();
        assert_eq!(
            fs::read(oldgnu_out.join("bin/oldgnu-ok")).unwrap(),
            b"hello"
        );
        assert!(
            !oldgnu_out.join("14567012345").exists(),
            "R2-DEP-12: oldgnu atime must never be interpreted as prefix directory"
        );
        assert_eq!(
            fs::read(oldgnu_out.join("sub/prefix/posix-ok")).unwrap(),
            b"hello"
        );

        // R2-DEP-07(b): Reject undeclared extra files packed alongside a validly signed bundle.
        let commit = "2".repeat(40);
        let extra_work = root.join("extra-bundle");
        fs::create_dir_all(&extra_work).unwrap();
        let (_clean_archive, _, _) = build_signed_bundle_tar_gz(&extra_work, "0.3.2", &commit);
        let src_dir = extra_work.join("src-bundle");
        fs::write(src_dir.join("undeclared-junk.bin"), b"junk-payload").unwrap();
        let extra_archive = extra_work.join("extra.tar.gz");
        let st = Command::new("tar")
            .args(["-czf"])
            .arg(&extra_archive)
            .arg("-C")
            .arg(&src_dir)
            .arg(".")
            .status()
            .unwrap();
        assert!(st.success());
        let extra_bytes = fs::read(&extra_archive).unwrap();
        let extra_sha = hex_encode(Sha256::digest(&extra_bytes).as_slice());
        let extra_manifest = RemoteReleaseManifest {
            schema: RELEASE_MANIFEST_SCHEMA.to_owned(),
            platform: TARGET_PLATFORM.to_owned(),
            version: "0.3.2".to_owned(),
            commit: commit.clone(),
            release_notes: None,
            published_at: None,
            bundle: RemoteBundleAsset {
                url: "https://example.invalid/rdk-x5/extra.tar.gz".to_owned(),
                bytes: extra_bytes.len() as u64,
                sha256: extra_sha,
            },
            manifest_sha256: None,
            public_key_hex: None,
        };
        let extra_transport = MockOtaTransport {
            manifest_bytes: Vec::new(),
            archive_bytes: extra_bytes,
            fetched_urls: Mutex::new(Vec::new()),
        };
        let err_extra = download_and_verify_ota_bundle(
            &extra_transport,
            &extra_manifest,
            &commit,
            &root.join("stage-extra"),
            &default_release_public_key(),
            DEFAULT_DOWNLOAD_TIMEOUT,
            |_| {},
        )
        .unwrap_err();
        assert!(
            err_extra.to_string().contains("undeclared extra file"),
            "R2-DEP-07(b): undeclared extra file must be rejected, got: {err_extra}"
        );

        // R2-DEP-07(c): Cross-verify `manifest_sha256` and `public_key_hex` against verified bundle & key.
        let clean_work = root.join("clean-bundle");
        fs::create_dir_all(&clean_work).unwrap();
        let (clean_path, clean_len, clean_sha) =
            build_signed_bundle_tar_gz(&clean_work, "0.3.2", &commit);
        let clean_bytes = fs::read(&clean_path).unwrap();
        let actual_manifest_sha = hex_encode(
            Sha256::digest(fs::read(clean_work.join("src-bundle/bundle.json")).unwrap()).as_slice(),
        );
        let actual_pubkey_hex = hex_encode(&default_release_public_key());
        let clean_transport = MockOtaTransport {
            manifest_bytes: Vec::new(),
            archive_bytes: clean_bytes,
            fetched_urls: Mutex::new(Vec::new()),
        };

        let mut bad_msha_manifest = RemoteReleaseManifest {
            schema: RELEASE_MANIFEST_SCHEMA.to_owned(),
            platform: TARGET_PLATFORM.to_owned(),
            version: "0.3.2".to_owned(),
            commit: commit.clone(),
            release_notes: None,
            published_at: None,
            bundle: RemoteBundleAsset {
                url: "https://example.invalid/rdk-x5/clean.tar.gz".to_owned(),
                bytes: clean_len,
                sha256: clean_sha.clone(),
            },
            manifest_sha256: Some("0".repeat(64)),
            public_key_hex: Some(actual_pubkey_hex.clone()),
        };
        let err_msha = download_and_verify_ota_bundle(
            &clean_transport,
            &bad_msha_manifest,
            &commit,
            &root.join("stage-msha"),
            &default_release_public_key(),
            DEFAULT_DOWNLOAD_TIMEOUT,
            |_| {},
        )
        .unwrap_err();
        assert!(
            err_msha.to_string().contains("manifest_sha256_mismatch"),
            "got: {err_msha}"
        );

        bad_msha_manifest.manifest_sha256 = Some(actual_manifest_sha.clone());
        bad_msha_manifest.public_key_hex = Some("f".repeat(64));
        let err_pk = download_and_verify_ota_bundle(
            &clean_transport,
            &bad_msha_manifest,
            &commit,
            &root.join("stage-pk"),
            &default_release_public_key(),
            DEFAULT_DOWNLOAD_TIMEOUT,
            |_| {},
        )
        .unwrap_err();
        assert!(
            err_pk.to_string().contains("public_key_mismatch"),
            "got: {err_pk}"
        );

        // Matching `manifest_sha256` and `public_key_hex` succeed.
        bad_msha_manifest.public_key_hex = Some(actual_pubkey_hex);
        let (ok_verified, _ok_guard) = download_and_verify_ota_bundle(
            &clean_transport,
            &bad_msha_manifest,
            &commit,
            &root.join("stage-ok"),
            &default_release_public_key(),
            DEFAULT_DOWNLOAD_TIMEOUT,
            |_| {},
        )
        .unwrap();
        assert_eq!(ok_verified.manifest_sha256, actual_manifest_sha);

        let _ = fs::remove_dir_all(&root);
    }
}
