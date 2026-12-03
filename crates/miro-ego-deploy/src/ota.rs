//! Online HTTPS OTA release manifest checking, bounded streaming download, safe `.tar.gz`
//! extraction onto `/data/updates/`, and Ed25519 + SHA-256 bundle verification.

use crate::bundle::{
    MAX_BUNDLE_FILES, MAX_TOTAL_BUNDLE_BYTES, TARGET_PLATFORM, VerifiedBundle, validate_commit_sha,
    verify_bundle_dir_with_key,
};
use crate::{DeployError, DeployResult};
use miro_ego_core::ids::{hex_encode, is_valid_sha256, new_uuid_v4};
use miro_ego_core::sys::fs::parse_strict_json_value;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

pub const RELEASE_MANIFEST_SCHEMA: &str = "miro-ego.rdk-x5-release.v1";
pub const DEFAULT_RELEASE_MANIFEST_URL: &str =
    "https://openaria-firmware-cn.oss-cn-beijing.aliyuncs.com/rdk-x5/latest.json";
pub const MAX_REMOTE_MANIFEST_BYTES: usize = 64 * 1024;
pub const MAX_RELEASE_NOTES_BYTES: usize = 16 * 1024;
pub const DEFAULT_MANIFEST_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_ARCHIVE_ENTRIES: usize = MAX_BUNDLE_FILES + 64;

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
}

/// Production HTTPS transport invoking `/usr/bin/curl` with strict HTTPS-only protocol pinning.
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

impl OtaTransport for CurlOtaTransport {
    fn fetch_bytes(&self, url: &str, max_bytes: usize, timeout: Duration) -> DeployResult<Vec<u8>> {
        validate_https_url(url)?;
        let max_time = timeout.as_secs().max(1).to_string();
        let max_size = max_bytes.max(1).to_string();
        let output = Command::new(&self.curl_bin)
            .args([
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "-fsSL",
                "--connect-timeout",
                "10",
                "--max-time",
                &max_time,
                "--max-filesize",
                &max_size,
                "--retry",
                "2",
                "--retry-delay",
                "1",
                "--",
                url,
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|err| DeployError::Failed {
                message: format!("failed spawning curl for {url}: {err}"),
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(DeployError::Failed {
                message: if stderr.is_empty() {
                    format!(
                        "curl failed fetching {url} (exit {:?})",
                        output.status.code()
                    )
                } else {
                    format!("curl failed fetching {url}: {stderr}")
                },
            });
        }
        if output.stdout.len() > max_bytes {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "remote payload exceeded {max_bytes} byte cap ({} bytes)",
                    output.stdout.len()
                ),
            });
        }
        Ok(output.stdout)
    }

    fn download_to_file(
        &self,
        url: &str,
        dest: &Path,
        max_bytes: u64,
        timeout: Duration,
    ) -> DeployResult<()> {
        validate_https_url(url)?;
        let max_time = timeout.as_secs().max(1).to_string();
        let max_size = max_bytes.max(1).to_string();
        let output = Command::new(&self.curl_bin)
            .args([
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "-fsSL",
                "--connect-timeout",
                "15",
                "--max-time",
                &max_time,
                "--max-filesize",
                &max_size,
                "--retry",
                "3",
                "--retry-delay",
                "2",
                "-o",
            ])
            .arg(dest)
            .arg("--")
            .arg(url)
            .stdin(Stdio::null())
            .output()
            .map_err(|err| DeployError::Failed {
                message: format!("failed spawning curl download for {url}: {err}"),
            })?;
        if !output.status.success() {
            let _ = fs::remove_file(dest);
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(DeployError::Failed {
                message: if stderr.is_empty() {
                    format!(
                        "curl failed downloading {url} (exit {:?})",
                        output.status.code()
                    )
                } else {
                    format!("curl failed downloading {url}: {stderr}")
                },
            });
        }
        Ok(())
    }
}

/// Fetch and validate the remote OTA release manifest from `manifest_url`.
pub fn fetch_remote_release_manifest(
    transport: &dyn OtaTransport,
    manifest_url: &str,
    timeout: Duration,
) -> DeployResult<RemoteReleaseManifest> {
    let raw = transport.fetch_bytes(manifest_url, MAX_REMOTE_MANIFEST_BYTES, timeout)?;
    parse_and_validate_remote_manifest(&raw, manifest_url)
}

/// RAII guard cleaning up a temporary `.ota-*` staging directory under `/data/updates/`.
#[derive(Debug)]
pub struct StagingCleanupGuard {
    dir: PathBuf,
}

impl StagingCleanupGuard {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for StagingCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn verify_file_size_and_sha256(
    path: &Path,
    expected_bytes: u64,
    expected_sha256: &str,
) -> DeployResult<()> {
    let meta = fs::symlink_metadata(path).map_err(|err| DeployError::InvalidBundle {
        message: format!("cannot stat downloaded archive {}: {err}", path.display()),
    })?;
    if !meta.file_type().is_file() {
        return Err(DeployError::InvalidBundle {
            message: "downloaded archive is not a regular file".to_owned(),
        });
    }
    if meta.len() != expected_bytes {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "downloaded archive size mismatch: expected {expected_bytes} bytes, got {}",
                meta.len()
            ),
        });
    }

    let mut file = File::open(path).map_err(|err| DeployError::InvalidBundle {
        message: format!("cannot open downloaded archive {}: {err}", path.display()),
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| DeployError::InvalidBundle {
                message: format!("failed reading downloaded archive: {err}"),
            })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > expected_bytes {
            return Err(DeployError::InvalidBundle {
                message: "downloaded archive exceeded declared size during hashing".to_owned(),
            });
        }
        hasher.update(&buf[..n]);
    }
    if total != expected_bytes {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "downloaded archive truncated: expected {expected_bytes} bytes, hashed {total}"
            ),
        });
    }
    let actual_sha = hex_encode(hasher.finalize().as_slice());
    if actual_sha != expected_sha256 {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "downloaded archive sha256 mismatch: expected {expected_sha256}, got {actual_sha}"
            ),
        });
    }
    Ok(())
}

fn validate_tar_listing(listing: &str) -> DeployResult<()> {
    let mut count = 0usize;
    for raw_line in listing.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_ARCHIVE_ENTRIES {
            return Err(DeployError::InvalidBundle {
                message: format!("bundle archive exceeds max entry cap ({MAX_ARCHIVE_ENTRIES})"),
            });
        }
        let first = line.as_bytes().first().copied().unwrap_or(0);
        if !matches!(first, b'-' | b'd') {
            return Err(DeployError::InvalidBundle {
                message: format!("bundle archive contains non-regular/non-dir entry: {line}"),
            });
        }
        // GNU `tar -tvf` fields: perms owner/group size date time path...
        let mut fields = line.split_whitespace();
        for _ in 0..5 {
            if fields.next().is_none() {
                return Err(DeployError::InvalidBundle {
                    message: format!("malformed tar listing line: {line}"),
                });
            }
        }
        let Some(entry_path) = fields.next() else {
            return Err(DeployError::InvalidBundle {
                message: format!("tar entry missing path: {line}"),
            });
        };
        if fields.next().is_some() {
            return Err(DeployError::InvalidBundle {
                message: format!("tar entry contains unexpected whitespace or link target: {line}"),
            });
        }
        let trimmed = entry_path.strip_prefix("./").unwrap_or(entry_path);
        if trimmed.is_empty() || trimmed == "." {
            continue;
        }
        if trimmed.starts_with('/')
            || trimmed.contains('\\')
            || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(DeployError::InvalidBundle {
                message: format!("unsafe tar entry path: {entry_path:?}"),
            });
        }
        for segment in trimmed.split('/') {
            if segment == ".." {
                return Err(DeployError::InvalidBundle {
                    message: format!("path traversal in tar archive: {entry_path:?}"),
                });
            }
        }
    }
    if count == 0 {
        return Err(DeployError::InvalidBundle {
            message: "bundle archive is empty".to_owned(),
        });
    }
    Ok(())
}

/// Safely inspect and extract a `.tar` or `.tar.gz` bundle archive into `dest_dir`.
pub fn extract_bundle_archive_safe(archive: &Path, dest_dir: &Path) -> DeployResult<()> {
    let tar_bin = Path::new("/usr/bin/tar");
    let tar_prog = if tar_bin.is_file() {
        tar_bin
    } else {
        Path::new("tar")
    };

    let list_out = Command::new(tar_prog)
        .args(["-tvf"])
        .arg(archive)
        .stdin(Stdio::null())
        .output()
        .map_err(|err| DeployError::InvalidBundle {
            message: format!("failed inspecting bundle archive with tar: {err}"),
        })?;
    if !list_out.status.success() {
        let stderr = String::from_utf8_lossy(&list_out.stderr).trim().to_owned();
        return Err(DeployError::InvalidBundle {
            message: format!("bundle archive inspection failed: {stderr}"),
        });
    }
    let listing = String::from_utf8(list_out.stdout).map_err(|_| DeployError::InvalidBundle {
        message: "bundle archive contains non-UTF-8 entry names".to_owned(),
    })?;
    validate_tar_listing(&listing)?;

    fs::create_dir_all(dest_dir).map_err(|err| DeployError::Failed {
        message: format!(
            "failed creating OTA extraction directory {}: {err}",
            dest_dir.display()
        ),
    })?;

    let extract_out = Command::new(tar_prog)
        .args(["--no-same-owner", "--no-same-permissions", "-xf"])
        .arg(archive)
        .arg("-C")
        .arg(dest_dir)
        .stdin(Stdio::null())
        .output()
        .map_err(|err| DeployError::Failed {
            message: format!("failed extracting bundle archive with tar: {err}"),
        })?;
    if !extract_out.status.success() {
        let stderr = String::from_utf8_lossy(&extract_out.stderr)
            .trim()
            .to_owned();
        return Err(DeployError::InvalidBundle {
            message: format!("bundle archive extraction failed: {stderr}"),
        });
    }
    Ok(())
}

/// Download a verified remote OTA bundle onto `updates_root` (`/data/updates/.ota-*`), verify
/// archive SHA-256, safely extract it, and strictly verify `bundle.json.sig` + all file digests
/// against `trusted_pubkey`.
#[allow(clippy::too_many_arguments)]
pub fn download_and_verify_ota_bundle(
    transport: &dyn OtaTransport,
    manifest: &RemoteReleaseManifest,
    expected_commit: &str,
    updates_root: &Path,
    trusted_pubkey: &[u8; 32],
    download_timeout: Duration,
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

    fs::create_dir_all(updates_root).map_err(|err| DeployError::Failed {
        message: format!(
            "failed ensuring OTA staging root {}: {err}",
            updates_root.display()
        ),
    })?;
    let work_dir = updates_root.join(format!(".ota-{}-{}", expected_commit, new_uuid_v4()));
    fs::create_dir(&work_dir).map_err(|err| DeployError::Failed {
        message: format!(
            "failed creating OTA staging directory {}: {err}",
            work_dir.display()
        ),
    })?;
    let cleanup = StagingCleanupGuard::new(work_dir.clone());
    let archive_path = work_dir.join("bundle.tar.gz");
    let bundle_dir = work_dir.join("bundle");

    on_stage(&format!("正在下载固件 v{}…", manifest.version));
    transport.download_to_file(
        &manifest.bundle.url,
        &archive_path,
        manifest.bundle.bytes,
        download_timeout,
    )?;

    on_stage(&format!("正在校验固件 v{} 签名与完整性…", manifest.version));
    verify_file_size_and_sha256(
        &archive_path,
        manifest.bundle.bytes,
        &manifest.bundle.sha256,
    )?;
    extract_bundle_archive_safe(&archive_path, &bundle_dir)?;
    let _ = fs::remove_file(&archive_path);

    let verified = verify_bundle_dir_with_key(&bundle_dir, trusted_pubkey)?;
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
        assert!(err.to_string().contains("sha256 mismatch"));

        // Reject symlink inside tar archive before extraction.
        assert!(
            validate_tar_listing("lrwxrwxrwx 0/0 0 2026-01-01 00:00 ./bin/evil -> /etc/passwd\n")
                .is_err()
        );
        assert!(
            validate_tar_listing("-rw-r--r-- 0/0 10 2026-01-01 00:00 ../escape.txt\n").is_err()
        );

        let _ = fs::remove_dir_all(&root);
    }
}
