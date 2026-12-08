//! Online HTTPS OTA release manifest checking, bounded streaming download, pure-Rust single-pass
//! POSIX ustar streaming verification & extraction (zero external `tar` crate/subprocess), and
//! Ed25519 + SHA-256 bundle verification.

use crate::bundle::{
    BUNDLE_SIGNATURE_FILENAME, LocalCasStore, MAX_BINARY_BYTES, MAX_BUNDLE_FILES,
    MAX_MANIFEST_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_TOTAL_BUNDLE_BYTES, REQUIRED_BINARIES,
    StoreLayer, TARGET_PLATFORM, VerifiedBundle, copy_and_verify_into_staging_direct,
    decode_signature_hex_strict, default_release_public_key, ensure_trusted_release_signing_key,
    hash_file_safe, is_allowed_bundle_asset_path, resolve_no_symlinks,
    validate_aarch64_elf64_header, validate_bundle_relative_path, validate_commit_sha,
    verify_bundle_dir_with_key, verify_bundle_manifest_bytes,
};
use crate::delta::{
    DEFAULT_CAS_MAX_BYTES, DEFAULT_CAS_MAX_OBJECTS, DeltaBundleFileEntry, DeltaPatchEntry,
    MAX_DELTA_MANIFEST_BYTES, apply_delta_patch_files, delta_manifest_urls_for_bundle,
    parse_and_validate_delta_manifest, verify_delta_release_manifest_signature,
};
use crate::{DeployError, DeployResult};
use miro_ego_core::ids::{hex_encode, is_valid_sha256, new_uuid_v4};
use miro_ego_core::sys::fs::{
    fstat, open_directory_safe, open_readonly_safe, openat_retry, parse_strict_json_value,
};
use ring::signature::{ED25519, Ed25519KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

pub const RELEASE_MANIFEST_SCHEMA: &str = "miro-ego.rdk-x5-release.v1";
pub const RELEASE_MANIFEST_SIGNATURE_DOMAIN: &[u8] = b"miro-ego.rdk-x5-release-manifest.v1\n";
pub const DEFAULT_RELEASE_CHANNEL: &str = "production";
pub const DEFAULT_RELEASE_MANIFEST_URL: &str =
    "https://openaria-firmware-cn.oss-cn-beijing.aliyuncs.com/rdk-x5/latest.json";
pub const MAX_REMOTE_MANIFEST_BYTES: usize = 64 * 1024;
pub const MAX_RELEASE_NOTES_BYTES: usize = 16 * 1024;
pub const DEFAULT_MANIFEST_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const WALL_CLOCK_SANE_MIN_EPOCH: i64 = 1_735_689_600; // 2025-01-01T00:00:00Z
const MAX_MANIFEST_FUTURE_SKEW_SECS: i64 = 86_400; // 24 hours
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

/// Validate an OTA release channel name (`^[a-z0-9][a-z0-9._-]{0,31}$`).
pub fn validate_release_channel(channel: &str) -> DeployResult<()> {
    let bytes = channel.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(DeployError::InvalidBundle {
            message: format!("invalid release channel {channel:?}: length must be 1..=32"),
        });
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "invalid release channel {channel:?}: must start with lowercase ASCII alphanumeric"
            ),
        });
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(DeployError::InvalidBundle {
            message: format!("invalid release channel {channel:?}: only [a-z0-9._-] are permitted"),
        });
    }
    Ok(())
}

/// Resolve and validate the configured OTA release channel (`MIRO_EGO_RELEASE_CHANNEL`,
/// defaulting to `"production"`). Fails closed if the env var is malformed.
pub fn configured_release_channel() -> DeployResult<String> {
    match std::env::var("MIRO_EGO_RELEASE_CHANNEL") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(DEFAULT_RELEASE_CHANNEL.to_owned())
            } else {
                validate_release_channel(trimmed)?;
                Ok(trimmed.to_owned())
            }
        }
        Err(_) => Ok(DEFAULT_RELEASE_CHANNEL.to_owned()),
    }
}

/// Construct and verify the detached signature URL `format!("{manifest_url}.sig")` on the exact
/// same HTTPS origin as `manifest_url`.
pub fn release_manifest_signature_url(manifest_url: &str) -> DeployResult<String> {
    let expected_origin = extract_https_origin(manifest_url)?;
    if manifest_url.contains('?') || manifest_url.contains('#') {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "release manifest URL must not contain query or fragment components: {manifest_url}"
            ),
        });
    }
    let sig_url = format!("{manifest_url}.sig");
    let sig_origin = extract_https_origin(&sig_url)?;
    if sig_origin != expected_origin {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "release signature URL origin {sig_origin:?} does not match manifest origin {expected_origin:?}"
            ),
        });
    }
    Ok(sig_url)
}

fn build_remote_manifest_signing_payload(channel: &str, raw_manifest: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        RELEASE_MANIFEST_SIGNATURE_DOMAIN.len() + channel.len() + 1 + raw_manifest.len(),
    );
    msg.extend_from_slice(RELEASE_MANIFEST_SIGNATURE_DOMAIN);
    msg.extend_from_slice(channel.as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(raw_manifest);
    msg
}

/// Sign exact `latest.json` bytes bound to `channel` under domain
/// `b"miro-ego.rdk-x5-release-manifest.v1\n"` using a 32-byte Ed25519 seed, returning the
/// 128-character lowercase hex signature string (matching `scripts/publish_rdk_x5_oss.py`).
pub fn sign_remote_release_manifest_with_seed(
    manifest_bytes: &[u8],
    channel: &str,
    seed: &[u8; 32],
) -> String {
    let msg = build_remote_manifest_signing_payload(channel, manifest_bytes);
    match Ed25519KeyPair::from_seed_unchecked(seed) {
        Ok(kp) => hex_encode(kp.sign(&msg).as_ref()),
        Err(_) => String::new(),
    }
}

/// Verify detached Ed25519 signature bytes (`latest.json.sig`) over
/// `b"miro-ego.rdk-x5-release-manifest.v1\n" || channel || b"\n" || raw_manifest` against
/// `trusted_pubkey`.
pub fn verify_remote_release_manifest_signature(
    raw_manifest: &[u8],
    raw_sig: &[u8],
    channel: &str,
    trusted_pubkey: &[u8; 32],
) -> DeployResult<()> {
    validate_release_channel(channel)?;
    if raw_manifest.is_empty() || raw_manifest.len() > MAX_REMOTE_MANIFEST_BYTES {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "remote release manifest size {} out of bounds (1..={MAX_REMOTE_MANIFEST_BYTES})",
                raw_manifest.len()
            ),
        });
    }
    if raw_sig.is_empty() || raw_sig.len() > MAX_SIGNATURE_FILE_BYTES {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "latest.json.sig size {} out of bounds (1..={MAX_SIGNATURE_FILE_BYTES})",
                raw_sig.len()
            ),
        });
    }
    let signature_bytes = decode_signature_hex_strict(raw_sig, "latest.json.sig")?;
    let signed_message = build_remote_manifest_signing_payload(channel, raw_manifest);
    let verifier = UnparsedPublicKey::new(&ED25519, trusted_pubkey);
    verifier
        .verify(&signed_message, &signature_bytes)
        .map_err(|_| DeployError::InvalidBundle {
            message: format!(
                "latest.json.sig Ed25519 signature verification failed for channel {channel:?}"
            ),
        })
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Convert Gregorian `(year, month, day)` to days since `1970-01-01` (Howard Hinnant algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64; // [0, 399]
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + (doe as i64) - 719_468
}

fn parse_ascii_digits_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

/// Strictly parse an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|+HH:MM|-HH:MM)`) into
/// UTC Unix seconds.
pub fn parse_rfc3339_utc_secs(ts: &str) -> Option<i64> {
    let b = ts.as_bytes();
    if b.len() < 20 || b.len() > 64 {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year = i64::from(parse_ascii_digits_u32(&b[0..4])?);
    let month = parse_ascii_digits_u32(&b[5..7])?;
    let day = parse_ascii_digits_u32(&b[8..10])?;
    let hour = parse_ascii_digits_u32(&b[11..13])?;
    let minute = parse_ascii_digits_u32(&b[14..16])?;
    let second = parse_ascii_digits_u32(&b[17..19])?;

    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    let mut pos = 19usize;
    if pos < b.len() && b[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        let frac_len = pos - frac_start;
        if frac_len == 0 || frac_len > 9 {
            return None;
        }
    }

    let offset_secs: i64 = match b.get(pos).copied()? {
        b'Z' | b'z' => {
            if pos + 1 != b.len() {
                return None;
            }
            0
        }
        sign @ (b'+' | b'-') => {
            if pos + 6 != b.len() || b[pos + 3] != b':' {
                return None;
            }
            let off_h = parse_ascii_digits_u32(&b[pos + 1..pos + 3])?;
            let off_m = parse_ascii_digits_u32(&b[pos + 4..pos + 6])?;
            if off_h > 23 || off_m > 59 {
                return None;
            }
            let total = i64::from(off_h) * 3600 + i64::from(off_m) * 60;
            if sign == b'+' { total } else { -total }
        }
        _ => return None,
    };

    let days = days_from_civil(year, month, day);
    let secs_of_day = i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second.min(59));
    days.checked_mul(86_400)?
        .checked_add(secs_of_day)?
        .checked_sub(offset_secs)
}

fn configured_max_manifest_age_days() -> DeployResult<Option<u64>> {
    match std::env::var("MIRO_EGO_MAX_MANIFEST_AGE_DAYS") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let days = trimmed
                .parse::<u64>()
                .map_err(|_| DeployError::InvalidBundle {
                    message: format!("invalid MIRO_EGO_MAX_MANIFEST_AGE_DAYS value: {trimmed:?}"),
                })?;
            if days == 0 {
                return Err(DeployError::InvalidBundle {
                    message: "MIRO_EGO_MAX_MANIFEST_AGE_DAYS must be >= 1".to_owned(),
                });
            }
            Ok(Some(days))
        }
        Err(_) => Ok(None),
    }
}

fn validate_published_at_freshness(
    published: &str,
    now_secs: i64,
    max_age_days: Option<u64>,
) -> DeployResult<()> {
    let Some(published_secs) = parse_rfc3339_utc_secs(published) else {
        return Err(DeployError::InvalidBundle {
            message: format!("remote release published_at is not valid RFC 3339: {published:?}"),
        });
    };
    if now_secs >= WALL_CLOCK_SANE_MIN_EPOCH {
        if published_secs > now_secs.saturating_add(MAX_MANIFEST_FUTURE_SKEW_SECS) {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "remote release published_at ({published}) exceeds 24h future clock skew"
                ),
            });
        }
        if let Some(max_days) = max_age_days {
            if max_days == 0 {
                return Err(DeployError::InvalidBundle {
                    message: "MIRO_EGO_MAX_MANIFEST_AGE_DAYS must be >= 1".to_owned(),
                });
            }
            let max_age_secs = i64::try_from(max_days.saturating_mul(86_400)).unwrap_or(i64::MAX);
            if now_secs.saturating_sub(published_secs) > max_age_secs {
                return Err(DeployError::InvalidBundle {
                    message: format!(
                        "remote release manifest expired: published_at ({published}) exceeds max age of {max_days} days"
                    ),
                });
            }
        }
    }
    Ok(())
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
    if let Some(ref published) = manifest.published_at {
        if published.is_empty() || published.len() > 128 {
            return Err(DeployError::InvalidBundle {
                message: "remote release published_at has invalid length".to_owned(),
            });
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0);
        let max_age_days = configured_max_manifest_age_days()?;
        validate_published_at_freshness(published, now_secs, max_age_days)?;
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

pub(crate) fn create_exclusive_file_nofollow(path: &Path, mode: u32) -> DeployResult<File> {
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
            "--tlsv1.2",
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

/// Fetch, cryptographically verify (`latest.json.sig` via pinned Ed25519 key + channel domain
/// separation), and validate the remote OTA release manifest from `manifest_url`.
pub fn fetch_remote_release_manifest(
    transport: &dyn OtaTransport,
    manifest_url: &str,
    timeout: Duration,
) -> DeployResult<RemoteReleaseManifest> {
    ensure_trusted_release_signing_key()?;
    let channel = configured_release_channel()?;
    let pubkey = default_release_public_key();
    fetch_remote_release_manifest_cancellable_with_key_and_channel(
        transport,
        manifest_url,
        timeout,
        &pubkey,
        &channel,
        None,
    )
}

/// Fetch, cryptographically verify (`latest.json.sig`), and validate the remote OTA release
/// manifest against an explicit 32-byte Ed25519 `trusted_pubkey` and release `channel`.
pub fn fetch_remote_release_manifest_with_key_and_channel(
    transport: &dyn OtaTransport,
    manifest_url: &str,
    timeout: Duration,
    trusted_pubkey: &[u8; 32],
    channel: &str,
) -> DeployResult<RemoteReleaseManifest> {
    fetch_remote_release_manifest_cancellable_with_key_and_channel(
        transport,
        manifest_url,
        timeout,
        trusted_pubkey,
        channel,
        None,
    )
}

pub(crate) fn fetch_remote_release_manifest_cancellable(
    transport: &dyn OtaTransport,
    manifest_url: &str,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> DeployResult<RemoteReleaseManifest> {
    let channel = configured_release_channel()?;
    let pubkey = default_release_public_key();
    fetch_remote_release_manifest_cancellable_with_key_and_channel(
        transport,
        manifest_url,
        timeout,
        &pubkey,
        &channel,
        cancel,
    )
}

pub(crate) fn fetch_remote_release_manifest_cancellable_with_key_and_channel(
    transport: &dyn OtaTransport,
    manifest_url: &str,
    timeout: Duration,
    trusted_pubkey: &[u8; 32],
    channel: &str,
    cancel: Option<&AtomicBool>,
) -> DeployResult<RemoteReleaseManifest> {
    validate_release_channel(channel)?;
    let sig_url = release_manifest_signature_url(manifest_url)?;
    let raw = transport.fetch_bytes_cancellable(
        manifest_url,
        MAX_REMOTE_MANIFEST_BYTES,
        timeout,
        cancel,
    )?;
    let sig_raw =
        transport.fetch_bytes_cancellable(&sig_url, MAX_SIGNATURE_FILE_BYTES, timeout, cancel)?;
    // Verify Ed25519 signature over raw `latest.json` bytes BEFORE parsing untrusted JSON.
    verify_remote_release_manifest_signature(&raw, &sig_raw, channel, trusted_pubkey)?;
    let manifest = parse_and_validate_remote_manifest(&raw, manifest_url)?;
    if let Some(ref declared_pubkey_hex) = manifest.public_key_hex {
        let trusted_pubkey_hex = hex_encode(trusted_pubkey);
        if declared_pubkey_hex != &trusted_pubkey_hex {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "public_key_mismatch: channel manifest public_key_hex {declared_pubkey_hex} does not match trusted key {trusted_pubkey_hex}"
                ),
            });
        }
    }
    Ok(manifest)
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

fn verify_archive_fd_digest_before_extract(
    archive_file: &mut File,
    expected_bytes: u64,
    expected_sha256: &str,
    deadline: Instant,
    cancel: Option<&AtomicBool>,
) -> DeployResult<()> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;

    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(DeployError::Blocked {
                message: "ota_cancelled: archive verification cancelled during shutdown".to_owned(),
            });
        }
        if Instant::now() >= deadline {
            return Err(DeployError::InvalidBundle {
                message: "archive pre-extraction SHA-256 verification timed out".to_owned(),
            });
        }
        let n = match archive_file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(DeployError::InvalidBundle {
                    message: format!("failed reading downloaded archive: {err}"),
                });
            }
        };
        total = total.saturating_add(n as u64);
        if total > expected_bytes {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "downloaded archive size mismatch: expected {expected_bytes} bytes, read >= {total}"
                ),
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
    if !bool::from(actual_sha.as_bytes().ct_eq(expected_sha256.as_bytes())) {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "downloaded archive sha256 mismatch: expected {expected_sha256}, got {actual_sha}"
            ),
        });
    }
    archive_file
        .seek(SeekFrom::Start(0))
        .map_err(|err| DeployError::InvalidBundle {
            message: format!("failed rewinding verified archive fd: {err}"),
        })?;
    Ok(())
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
    let deadline = Instant::now() + timeout.max(Duration::from_secs(5));
    if let Some((expected_bytes, expected_sha)) = expected_compressed {
        if actual_file_size != expected_bytes {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "downloaded archive size mismatch: expected {expected_bytes} bytes, got {actual_file_size}"
                ),
            });
        }
        // DEP-02: Verify exact byte length and SHA-256 of the downloaded archive from the single
        // pinned fd BEFORE spawning `/usr/bin/gzip -dc` or creating any extraction output!
        verify_archive_fd_digest_before_extract(
            &mut archive_file,
            expected_bytes,
            expected_sha,
            deadline,
            cancel,
        )?;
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

/// Local read-only release slots and bounded CAS directories used by incremental/delta OTA.
#[derive(Debug, Clone)]
pub struct OtaLocalSources {
    /// Resolved release directories searched read-only for unchanged files and delta bases
    /// (e.g., `/opt/miro-ego/releases/<current>`, `/opt/miro-ego/releases/<previous>`).
    pub base_release_dirs: Vec<PathBuf>,
    /// Optional writable [`LocalCasStore`] directory populated and bounded-GC'd after
    /// incremental bundle assembly (created lazily only when writing blobs).
    pub cas_dir: Option<PathBuf>,
    /// Optional extra read-only CAS store directories checked without writing (e.g., an existing
    /// mounted `/data/updates/cas`).
    pub read_only_cas_dirs: Vec<PathBuf>,
    /// Hard upper bound on total bytes retained in `cas_dir` after bounded GC.
    pub cas_max_bytes: u64,
    /// Hard upper bound on total objects retained in `cas_dir` after bounded GC.
    pub cas_max_objects: usize,
    /// Optional explicit release channel bound into `delta.json.sig` (defaults to
    /// [`configured_release_channel`]).
    pub channel: Option<String>,
}

impl Default for OtaLocalSources {
    fn default() -> Self {
        Self {
            base_release_dirs: Vec::new(),
            cas_dir: None,
            read_only_cas_dirs: Vec::new(),
            cas_max_bytes: DEFAULT_CAS_MAX_BYTES,
            cas_max_objects: DEFAULT_CAS_MAX_OBJECTS,
            channel: None,
        }
    }
}

impl OtaLocalSources {
    /// Discover active (`current`) and rollback (`previous`) release directories safely beneath
    /// `install_root` (e.g. `/opt/miro-ego`), wire `cas_dir`, and optionally register an existing
    /// mounted `<updates_root>/cas` as a read-only lookup source without ever creating it.
    pub fn from_install_root(
        install_root: &Path,
        cas_dir: Option<PathBuf>,
        optional_updates_root: Option<&Path>,
    ) -> Self {
        let mut base_release_dirs = Vec::new();
        for link_name in ["current", "previous"] {
            let link_path = install_root.join(link_name);
            let Ok(target) = fs::read_link(&link_path) else {
                continue;
            };
            let rendered = target.to_string_lossy();
            let Some(commit) = rendered.strip_prefix("releases/") else {
                continue;
            };
            if commit.contains('/') || validate_commit_sha(commit).is_err() {
                continue;
            }
            let release_dir = install_root.join("releases").join(commit);
            if fs::symlink_metadata(&release_dir)
                .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
                .unwrap_or(false)
                && !base_release_dirs.contains(&release_dir)
            {
                base_release_dirs.push(release_dir);
            }
        }

        let mut read_only_cas_dirs = Vec::new();
        if let Some(updates_root) = optional_updates_root
            && verify_updates_root_mounted(updates_root).is_ok()
        {
            let updates_cas = updates_root.join("cas");
            if fs::symlink_metadata(&updates_cas)
                .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
                .unwrap_or(false)
                && cas_dir.as_deref() != Some(updates_cas.as_path())
            {
                read_only_cas_dirs.push(updates_cas);
            }
        }

        Self {
            base_release_dirs,
            cas_dir,
            read_only_cas_dirs,
            cas_max_bytes: DEFAULT_CAS_MAX_BYTES,
            cas_max_objects: DEFAULT_CAS_MAX_OBJECTS,
            channel: None,
        }
    }
}

fn is_ota_cancelled_err(err: &DeployError) -> bool {
    matches!(err, DeployError::Blocked { message } if message.starts_with("ota_cancelled"))
}

fn write_exclusive_bytes_nofollow(path: &Path, data: &[u8], mode: u32) -> DeployResult<()> {
    let mut f = create_exclusive_file_nofollow(path, 0o600)?;
    let res = (|| -> DeployResult<()> {
        f.write_all(data).map_err(|err| DeployError::Failed {
            message: format!("failed writing {}: {err}", path.display()),
        })?;
        f.flush().map_err(|err| DeployError::Failed {
            message: format!("failed flushing {}: {err}", path.display()),
        })?;
        f.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|err| DeployError::Failed {
                message: format!("failed setting permissions on {}: {err}", path.display()),
            })?;
        Ok(())
    })();
    drop(f);
    if res.is_err() {
        let _ = fs::remove_file(path);
    }
    res
}

/// Strictly verify compressed byte length & SHA-256 on a single pinned fd BEFORE spawning
/// `/usr/bin/gzip -dc`, bound decompressed output strictly to `expected_uncompressed_bytes`,
/// verify uncompressed SHA-256, and write atomically into an exclusive non-symlink `dest_path`.
#[allow(clippy::too_many_arguments)]
fn decompress_gzip_file_verified_to_file(
    gz_path: &Path,
    dest_path: &Path,
    expected_gz_bytes: u64,
    expected_gz_sha256: &str,
    expected_uncompressed_bytes: u64,
    expected_uncompressed_sha256: &str,
    mode: u32,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> DeployResult<u64> {
    let mut gz_file = open_readonly_safe(gz_path).map_err(|err| DeployError::InvalidBundle {
        message: format!(
            "cannot safely open gzip object {}: {err}",
            gz_path.display()
        ),
    })?;
    let stat = fstat(gz_file.as_raw_fd()).map_err(|err| DeployError::InvalidBundle {
        message: format!("cannot stat gzip object {}: {err}", gz_path.display()),
    })?;
    let actual_gz_size = u64::try_from(stat.st_size).unwrap_or(0);
    if actual_gz_size != expected_gz_bytes {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "downloaded gzip object size mismatch: expected {expected_gz_bytes}, got {actual_gz_size}"
            ),
        });
    }
    let deadline = Instant::now() + timeout.max(Duration::from_secs(5));
    verify_archive_fd_digest_before_extract(
        &mut gz_file,
        expected_gz_bytes,
        expected_gz_sha256,
        deadline,
        cancel,
    )?;

    let mut magic = [0u8; 2];
    gz_file
        .read_exact(&mut magic)
        .map_err(|err| DeployError::InvalidBundle {
            message: format!("failed reading gzip header: {err}"),
        })?;
    if magic != [0x1f, 0x8b] {
        return Err(DeployError::InvalidBundle {
            message: "downloaded compressed object is not valid gzip".to_owned(),
        });
    }
    gz_file
        .seek(SeekFrom::Start(0))
        .map_err(|err| DeployError::InvalidBundle {
            message: format!("failed rewinding gzip fd: {err}"),
        })?;

    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| DeployError::Failed {
            message: format!(
                "failed creating parent directory {}: {err}",
                parent.display()
            ),
        })?;
    }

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
        message: format!("failed spawning gzip -dc for incremental object: {err}"),
    })?;
    let mut child_stdin = child.stdin.take().ok_or_else(|| DeployError::Failed {
        message: "gzip child stdin unavailable".to_owned(),
    })?;
    let child_stdout = child.stdout.take().ok_or_else(|| DeployError::Failed {
        message: "gzip child stdout unavailable".to_owned(),
    })?;
    let child_stderr = child.stderr.take();

    let writer_abort = std::sync::Arc::new(AtomicBool::new(false));
    let writer_abort_clone = std::sync::Arc::clone(&writer_abort);
    let writer_handle = std::thread::spawn(move || -> DeployResult<(u64, String)> {
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        let mut pipe_broken = false;
        let mut buf = [0u8; 64 * 1024];
        loop {
            if writer_abort_clone.load(Ordering::Acquire) {
                break;
            }
            let n = gz_file
                .read(&mut buf)
                .map_err(|err| DeployError::InvalidBundle {
                    message: format!("failed reading gzip object: {err}"),
                })?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > expected_gz_bytes {
                return Err(DeployError::InvalidBundle {
                    message: "gzip object exceeded declared compressed length".to_owned(),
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
    let mut pipe_reader =
        BoundedDeadlinePipeReader::new(stdout_file, deadline, expected_uncompressed_bytes, cancel);

    let out_file = create_exclusive_file_nofollow(dest_path, 0o600)?;
    let stream_res = (|| -> DeployResult<(u64, String)> {
        let mut out_writer = io::BufWriter::with_capacity(64 * 1024, out_file);
        let mut out_hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total_written: u64 = 0;
        loop {
            let n = pipe_reader.read_chunk(&mut buf)?;
            if n == 0 {
                break;
            }
            out_hasher.update(&buf[..n]);
            out_writer
                .write_all(&buf[..n])
                .map_err(|err| DeployError::Failed {
                    message: format!(
                        "failed writing decompressed object {}: {err}",
                        dest_path.display()
                    ),
                })?;
            total_written = total_written.saturating_add(n as u64);
        }
        out_writer.flush().map_err(|err| DeployError::Failed {
            message: format!(
                "failed flushing decompressed object {}: {err}",
                dest_path.display()
            ),
        })?;
        let inner = out_writer.into_inner().map_err(|err| DeployError::Failed {
            message: format!(
                "failed finalizing decompressed object {}: {}",
                dest_path.display(),
                err.error()
            ),
        })?;
        inner
            .set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|err| DeployError::Failed {
                message: format!("failed setting mode on {}: {err}", dest_path.display()),
            })?;
        Ok((total_written, hex_encode(out_hasher.finalize().as_slice())))
    })();
    drop(pipe_reader);

    let (written_bytes, actual_uncompressed_sha) = match stream_res {
        Ok(pair) => pair,
        Err(err) => {
            writer_abort.store(true, Ordering::Release);
            drop(guard);
            let _ = writer_handle.join();
            let _ = fs::remove_file(dest_path);
            return Err(err);
        }
    };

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

    let writer_res = writer_handle.join().map_err(|_| {
        let _ = fs::remove_file(dest_path);
        DeployError::Failed {
            message: "gzip hashing worker panicked".to_owned(),
        }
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
                    let _ = fs::remove_file(dest_path);
                    return Err(DeployError::InvalidBundle {
                        message: "gzip decompression timed out waiting for exit".to_owned(),
                    });
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(err) => {
                drop(guard);
                let _ = fs::remove_file(dest_path);
                return Err(DeployError::Failed {
                    message: format!("failed waiting on gzip: {err}"),
                });
            }
        }
    };

    let (compressed_total, actual_gz_sha) = match writer_res {
        Ok(pair) => pair,
        Err(err) => {
            let _ = fs::remove_file(dest_path);
            return Err(err);
        }
    };
    if compressed_total != expected_gz_bytes
        || !bool::from(
            actual_gz_sha
                .as_bytes()
                .ct_eq(expected_gz_sha256.as_bytes()),
        )
    {
        let _ = fs::remove_file(dest_path);
        return Err(DeployError::InvalidBundle {
            message: "gzip object compressed digest changed during decompression".to_owned(),
        });
    }
    if !status.success() {
        let _ = fs::remove_file(dest_path);
        let err_txt = String::from_utf8_lossy(&gzip_stderr).trim().to_owned();
        return Err(DeployError::InvalidBundle {
            message: if err_txt.is_empty() {
                format!("gzip decompression failed (exit {:?})", status.code())
            } else {
                format!("gzip decompression failed: {err_txt}")
            },
        });
    }

    if written_bytes != expected_uncompressed_bytes
        || !bool::from(
            actual_uncompressed_sha
                .as_bytes()
                .ct_eq(expected_uncompressed_sha256.as_bytes()),
        )
    {
        let _ = fs::remove_file(dest_path);
        return Err(DeployError::InvalidBundle {
            message: format!(
                "decompressed object digest/size mismatch (expected {} B {}, got {} B {})",
                expected_uncompressed_bytes,
                expected_uncompressed_sha256,
                written_bytes,
                actual_uncompressed_sha
            ),
        });
    }
    Ok(written_bytes)
}

enum PlannedFileSource<'a> {
    ReuseLocal {
        src_path: PathBuf,
    },
    ApplyDelta {
        base_path: PathBuf,
        patch: &'a DeltaPatchEntry,
    },
    DownloadCasObject,
}

struct PlannedBundleFile<'a> {
    entry: &'a DeltaBundleFileEntry,
    source: PlannedFileSource<'a>,
}

type BaseSlotFileCache = HashMap<(usize, String), Option<(u64, String, PathBuf)>>;

fn find_verified_local_file(
    sha256: &str,
    expected_bytes: u64,
    rel_path: &str,
    cas_stores: &[LocalCasStore],
    base_release_dirs: &[PathBuf],
    base_hash_cache: &mut BaseSlotFileCache,
) -> Option<PathBuf> {
    for store in cas_stores {
        if let Ok(Some(p)) = store.verified_object_path(sha256, Some(expected_bytes)) {
            return Some(p);
        }
    }
    let rel = validate_bundle_relative_path(rel_path).ok()?;
    for (dir_idx, base_dir) in base_release_dirs.iter().enumerate() {
        let cache_key = (dir_idx, rel_path.to_owned());
        let cached = if let Some(existing) = base_hash_cache.get(&cache_key) {
            existing.clone()
        } else {
            let computed = resolve_no_symlinks(base_dir, &rel)
                .ok()
                .and_then(|resolved| {
                    let meta = fs::symlink_metadata(&resolved).ok()?;
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        return None;
                    }
                    let (sz, digest, _) = hash_file_safe(&resolved).ok()?;
                    Some((sz, digest, resolved))
                });
            base_hash_cache.insert(cache_key, computed.clone());
            computed
        };
        if let Some((sz, digest, resolved)) = cached
            && sz == expected_bytes
            && bool::from(digest.as_bytes().ct_eq(sha256.as_bytes()))
        {
            return Some(resolved);
        }
    }
    None
}

fn populate_and_gc_local_cas(
    cas_dir: &Path,
    bundle_dir: &Path,
    verified: &VerifiedBundle,
    max_bytes: u64,
    max_objects: usize,
) {
    let store = LocalCasStore::new(cas_dir);
    let mut preserve_hashes = HashSet::new();
    for entry in verified.all_entries() {
        preserve_hashes.insert(entry.sha256.clone());
        let src = bundle_dir.join(&entry.path);
        if let Err(err) = store.put_object(&src, &entry.sha256) {
            eprintln!(
                "miro-ego-deploy: warning: failed caching {} into local CAS: {err}",
                entry.path
            );
        }
    }
    if let Err(err) = store.gc_bounded(&preserve_hashes, max_bytes, max_objects) {
        eprintln!("miro-ego-deploy: warning: local CAS GC failed: {err}");
    }
}

#[allow(clippy::too_many_arguments)]
fn try_download_and_assemble_incremental_bundle(
    transport: &dyn OtaTransport,
    manifest: &RemoteReleaseManifest,
    expected_commit: &str,
    download_root: &Path,
    extract_root: &Path,
    trusted_pubkey: &[u8; 32],
    download_timeout: Duration,
    sources: &OtaLocalSources,
    cancel: Option<&AtomicBool>,
    on_stage: &mut impl FnMut(&str),
) -> DeployResult<Option<(VerifiedBundle, StagingCleanupGuard)>> {
    let (delta_url, delta_sig_url) = match delta_manifest_urls_for_bundle(&manifest.bundle.url) {
        Ok(urls) => urls,
        Err(err) => {
            eprintln!("miro-ego-deploy: incremental OTA skipped (invalid delta URL): {err}");
            return Ok(None);
        }
    };
    let channel = match sources.channel.as_deref() {
        Some(ch) => ch.to_owned(),
        None => match configured_release_channel() {
            Ok(ch) => ch,
            Err(err) => {
                eprintln!("miro-ego-deploy: incremental OTA skipped (invalid channel): {err}");
                return Ok(None);
            }
        },
    };

    let raw_delta = match transport.fetch_bytes_cancellable(
        &delta_url,
        MAX_DELTA_MANIFEST_BYTES,
        DEFAULT_MANIFEST_TIMEOUT.min(download_timeout),
        cancel,
    ) {
        Ok(bytes) => bytes,
        Err(err) if is_ota_cancelled_err(&err) => return Err(err),
        Err(err) => {
            eprintln!(
                "miro-ego-deploy: delta.json unavailable ({delta_url}), using full bundle: {err}"
            );
            return Ok(None);
        }
    };
    let raw_sig = match transport.fetch_bytes_cancellable(
        &delta_sig_url,
        MAX_SIGNATURE_FILE_BYTES,
        DEFAULT_MANIFEST_TIMEOUT.min(download_timeout),
        cancel,
    ) {
        Ok(bytes) => bytes,
        Err(err) if is_ota_cancelled_err(&err) => return Err(err),
        Err(err) => {
            eprintln!(
                "miro-ego-deploy: delta.json.sig unavailable ({delta_sig_url}), using full bundle: {err}"
            );
            return Ok(None);
        }
    };

    if let Err(err) =
        verify_delta_release_manifest_signature(&raw_delta, &raw_sig, &channel, trusted_pubkey)
    {
        eprintln!(
            "miro-ego-deploy: delta.json.sig verification failed, falling back to full bundle: {err}"
        );
        return Ok(None);
    }

    let (delta, _bundle_manifest) = match parse_and_validate_delta_manifest(
        &raw_delta,
        manifest,
        trusted_pubkey,
    ) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!(
                "miro-ego-deploy: delta.json validation failed, falling back to full bundle: {err}"
            );
            return Ok(None);
        }
    };

    // Build read-only CAS lookup list (writable CAS + extra read-only CAS dirs).
    let mut cas_stores: Vec<LocalCasStore> = Vec::new();
    if let Some(ref cas_dir) = sources.cas_dir {
        cas_stores.push(LocalCasStore::new(cas_dir));
    }
    for ro_dir in &sources.read_only_cas_dirs {
        cas_stores.push(LocalCasStore::new(ro_dir));
    }

    // Group available binary delta patches by target relative path.
    let mut deltas_by_path: HashMap<&str, Vec<&DeltaPatchEntry>> = HashMap::new();
    for patch_entry in &delta.deltas {
        deltas_by_path
            .entry(patch_entry.path.as_str())
            .or_default()
            .push(patch_entry);
    }

    let mut base_hash_cache: BaseSlotFileCache = HashMap::new();
    let mut plan: Vec<PlannedBundleFile<'_>> = Vec::with_capacity(delta.files.len());
    let mut reused_count: usize = 0;
    let mut patched_count: usize = 0;
    let mut estimated_download_bytes: u64 = 0;
    let mut max_temp_work_bytes: u64 = 0;
    let mut total_target_bytes: u64 = 0;

    for entry in &delta.files {
        total_target_bytes = total_target_bytes.saturating_add(entry.bytes);
        if let Some(local_exact) = find_verified_local_file(
            &entry.sha256,
            entry.bytes,
            &entry.path,
            &cas_stores,
            &sources.base_release_dirs,
            &mut base_hash_cache,
        ) {
            reused_count += 1;
            plan.push(PlannedBundleFile {
                entry,
                source: PlannedFileSource::ReuseLocal {
                    src_path: local_exact,
                },
            });
            continue;
        }

        // Layer B: look for the cheapest binary delta whose base is verified locally and smaller
        // than downloading the full gzipped CAS object.
        let mut best_delta: Option<(PathBuf, &DeltaPatchEntry)> = None;
        if let Some(candidates) = deltas_by_path.get(entry.path.as_str()) {
            let mut sorted = candidates.clone();
            sorted.sort_by_key(|d| d.patch.bytes);
            for cand in sorted {
                if cand.patch.bytes >= entry.object.bytes {
                    continue;
                }
                if let Some(base_path) = find_verified_local_file(
                    &cand.base_sha256,
                    cand.base_bytes,
                    &cand.path,
                    &cas_stores,
                    &sources.base_release_dirs,
                    &mut base_hash_cache,
                ) {
                    best_delta = Some((base_path, cand));
                    break;
                }
            }
        }

        if let Some((base_path, patch_entry)) = best_delta {
            patched_count += 1;
            estimated_download_bytes =
                estimated_download_bytes.saturating_add(patch_entry.patch.bytes);
            max_temp_work_bytes = max_temp_work_bytes.max(
                patch_entry
                    .patch
                    .bytes
                    .saturating_add(patch_entry.patch_raw_bytes),
            );
            plan.push(PlannedBundleFile {
                entry,
                source: PlannedFileSource::ApplyDelta {
                    base_path,
                    patch: patch_entry,
                },
            });
        } else {
            estimated_download_bytes = estimated_download_bytes.saturating_add(entry.object.bytes);
            max_temp_work_bytes = max_temp_work_bytes.max(entry.object.bytes);
            plan.push(PlannedBundleFile {
                entry,
                source: PlannedFileSource::DownloadCasObject,
            });
        }
    }

    if (reused_count == 0 && patched_count == 0)
        || estimated_download_bytes >= manifest.bundle.bytes
    {
        eprintln!(
            "miro-ego-deploy: incremental OTA not beneficial (reused={reused_count}, patched={patched_count}, est={estimated_download_bytes} B >= full={} B); falling back to full bundle",
            manifest.bundle.bytes
        );
        return Ok(None);
    }

    // Space preflight for incremental staging + scratch temp files.
    let same_fs = match (
        fs::symlink_metadata(download_root),
        fs::symlink_metadata(extract_root),
    ) {
        (Ok(dl_meta), Ok(ex_meta)) => dl_meta.dev() == ex_meta.dev(),
        _ => extract_root == download_root,
    };
    let (dl_req, ex_req) = if same_fs {
        let combined = total_target_bytes
            .saturating_add(max_temp_work_bytes)
            .saturating_add(MIN_OTA_FREE_SPACE_MARGIN_BYTES);
        (combined, combined)
    } else {
        (
            max_temp_work_bytes.saturating_add(MIN_OTA_FREE_SPACE_MARGIN_BYTES),
            total_target_bytes.saturating_add(MIN_OTA_FREE_SPACE_MARGIN_BYTES),
        )
    };
    if let Err(err) = check_filesystem_free_space(download_root, dl_req, "OTA download root") {
        eprintln!(
            "miro-ego-deploy: incremental OTA space preflight failed, falling back to full bundle: {err}"
        );
        return Ok(None);
    }
    if !same_fs
        && let Err(err) = check_filesystem_free_space(extract_root, ex_req, "OTA extract root")
    {
        eprintln!(
            "miro-ego-deploy: incremental OTA extract space preflight failed, falling back to full bundle: {err}"
        );
        return Ok(None);
    }

    let suffix = format!(".ota-inc-{}-{}", expected_commit, new_uuid_v4());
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
    let bundle_dir = extract_work_dir.join("bundle");
    let _ = ensure_dir_with_mode_nofollow(&bundle_dir, 0o700)?;

    on_stage(&format!("正在增量下载固件 v{}…", manifest.version));

    let assemble_res = (|| -> DeployResult<VerifiedBundle> {
        // Write verified metadata files into the reconstructed bundle directory.
        write_exclusive_bytes_nofollow(
            &bundle_dir.join("bundle.json"),
            delta.bundle_json.as_bytes(),
            0o644,
        )?;
        write_exclusive_bytes_nofollow(
            &bundle_dir.join(BUNDLE_SIGNATURE_FILENAME),
            delta.bundle_json_sig.as_bytes(),
            0o644,
        )?;
        write_exclusive_bytes_nofollow(
            &bundle_dir.join("SHA256SUMS"),
            delta.sha256sums.as_bytes(),
            0o644,
        )?;

        let mut announced_patching = false;
        let mut temp_seq: usize = 0;

        for item in &plan {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(DeployError::Blocked {
                    message: "ota_cancelled: incremental OTA cancelled during shutdown".to_owned(),
                });
            }
            let entry = item.entry;
            let rel = validate_bundle_relative_path(&entry.path)?;
            let dst = bundle_dir.join(&rel);
            let is_binary = entry.path.starts_with("bin/");
            let mode = if is_binary || entry.executable {
                0o755
            } else {
                0o644
            };

            match &item.source {
                PlannedFileSource::ReuseLocal { src_path } => {
                    let Some(src_parent) = src_path.parent() else {
                        return Err(DeployError::InvalidBundle {
                            message: format!("invalid local source path {}", src_path.display()),
                        });
                    };
                    let Some(src_name) = src_path.file_name() else {
                        return Err(DeployError::InvalidBundle {
                            message: format!(
                                "invalid local source filename {}",
                                src_path.display()
                            ),
                        });
                    };
                    let _ = copy_and_verify_into_staging_direct(
                        src_parent,
                        Path::new(src_name),
                        &dst,
                        mode,
                        Some(entry.bytes),
                        &entry.sha256,
                        is_binary,
                    )?;
                }
                PlannedFileSource::DownloadCasObject => {
                    temp_seq += 1;
                    let tmp_gz = download_work_dir.join(format!("obj-{temp_seq}.gz"));
                    transport.download_to_file_cancellable(
                        &entry.object.url,
                        &tmp_gz,
                        entry.object.bytes,
                        download_timeout,
                        cancel,
                    )?;
                    let decomp_res = decompress_gzip_file_verified_to_file(
                        &tmp_gz,
                        &dst,
                        entry.object.bytes,
                        &entry.object.sha256,
                        entry.bytes,
                        &entry.sha256,
                        mode,
                        download_timeout.min(DEFAULT_EXTRACT_TIMEOUT),
                        cancel,
                    );
                    let _ = fs::remove_file(&tmp_gz);
                    decomp_res?;
                }
                PlannedFileSource::ApplyDelta { base_path, patch } => {
                    temp_seq += 1;
                    let tmp_patch_gz = download_work_dir.join(format!("patch-{temp_seq}.patch.gz"));
                    let tmp_patch_raw = download_work_dir.join(format!("patch-{temp_seq}.patch"));
                    transport.download_to_file_cancellable(
                        &patch.patch.url,
                        &tmp_patch_gz,
                        patch.patch.bytes,
                        download_timeout,
                        cancel,
                    )?;
                    let decomp_res = decompress_gzip_file_verified_to_file(
                        &tmp_patch_gz,
                        &tmp_patch_raw,
                        patch.patch.bytes,
                        &patch.patch.sha256,
                        patch.patch_raw_bytes,
                        &patch.patch_raw_sha256,
                        0o600,
                        download_timeout.min(DEFAULT_EXTRACT_TIMEOUT),
                        cancel,
                    );
                    let _ = fs::remove_file(&tmp_patch_gz);
                    decomp_res?;

                    if !announced_patching {
                        on_stage(&format!("正在应用增量补丁 v{}…", manifest.version));
                        announced_patching = true;
                    }
                    if let Some(parent) = dst.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        fs::create_dir_all(parent).map_err(|err| DeployError::Failed {
                            message: format!(
                                "failed creating staged parent dir {}: {err}",
                                parent.display()
                            ),
                        })?;
                    }
                    let patch_res = apply_delta_patch_files(
                        base_path,
                        &tmp_patch_raw,
                        &dst,
                        &patch.base_sha256,
                        &patch.target_sha256,
                        patch.target_bytes,
                        mode,
                    );
                    let _ = fs::remove_file(&tmp_patch_raw);
                    patch_res?;
                }
            }
        }

        if download_work_dir != extract_work_dir {
            let _ = fs::remove_dir_all(&download_work_dir);
        }

        on_stage(&format!("正在校验固件 v{} 签名与完整性…", manifest.version));
        let verified = verify_bundle_dir_with_key(&bundle_dir, trusted_pubkey)?;
        verify_verified_bundle_matches_remote(
            &verified,
            manifest,
            expected_commit,
            trusted_pubkey,
        )?;

        // Defense-in-depth: also verify SHA256SUMS on disk matches the verified bundle entries.
        let mut digest_map: HashMap<String, ExtractedEntryDigest> = HashMap::new();
        digest_map.insert(
            "bundle.json".to_owned(),
            ExtractedEntryDigest {
                bytes: delta.bundle_json.len() as u64,
                sha256: verified.manifest_sha256.clone(),
                header_64: Vec::new(),
            },
        );
        for entry in verified.all_entries() {
            digest_map.insert(
                entry.path.clone(),
                ExtractedEntryDigest {
                    bytes: entry.bytes,
                    sha256: entry.sha256.clone(),
                    header_64: Vec::new(),
                },
            );
        }
        let sums_disk =
            fs::read(bundle_dir.join("SHA256SUMS")).map_err(|err| DeployError::InvalidBundle {
                message: format!("failed reading reconstructed SHA256SUMS: {err}"),
            })?;
        verify_sha256sums_against_digests(&sums_disk, &digest_map)?;

        if let Some(ref cas_dir) = sources.cas_dir {
            populate_and_gc_local_cas(
                cas_dir,
                &bundle_dir,
                &verified,
                sources.cas_max_bytes,
                sources.cas_max_objects,
            );
        }

        Ok(verified)
    })();

    match assemble_res {
        Ok(verified) => Ok(Some((verified, cleanup))),
        Err(err) if is_ota_cancelled_err(&err) => {
            drop(cleanup);
            Err(err)
        }
        Err(err) => {
            drop(cleanup);
            eprintln!(
                "miro-ego-deploy: incremental OTA failed during assembly, falling back to full bundle: {err}"
            );
            Ok(None)
        }
    }
}

fn verify_verified_bundle_matches_remote(
    verified: &VerifiedBundle,
    manifest: &RemoteReleaseManifest,
    expected_commit: &str,
    trusted_pubkey: &[u8; 32],
) -> DeployResult<()> {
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
    Ok(())
}

/// Download a verified remote OTA bundle onto `updates_root` (`/data/updates/.ota-*`), trying
/// incremental CAS + binary delta assembly when available and automatically falling back to
/// full-archive single-pass streaming verification & extraction against `trusted_pubkey`.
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
    let sources = OtaLocalSources {
        cas_dir: Some(updates_root.join("cas")),
        ..OtaLocalSources::default()
    };
    download_and_verify_ota_bundle_with_sources(
        transport,
        manifest,
        expected_commit,
        updates_root,
        updates_root,
        trusted_pubkey,
        download_timeout,
        &sources,
        None,
        on_stage,
    )
}

/// Download and verify a remote OTA bundle using explicit [`OtaLocalSources`] (`current`/`previous`
/// slots + bounded `LocalCasStore`) for two-layer incremental updates, automatically falling back
/// to full `bundle.tar.gz` download if delta metadata or patching is unavailable or invalid.
#[allow(clippy::too_many_arguments)]
pub fn download_and_verify_ota_bundle_with_sources(
    transport: &dyn OtaTransport,
    manifest: &RemoteReleaseManifest,
    expected_commit: &str,
    download_root: &Path,
    extract_root: &Path,
    trusted_pubkey: &[u8; 32],
    download_timeout: Duration,
    sources: &OtaLocalSources,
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

    // Layer A + Layer B incremental OTA attempt with fail-closed fallback to full `bundle.tar.gz`.
    if let Some(incremental_result) = try_download_and_assemble_incremental_bundle(
        transport,
        manifest,
        expected_commit,
        download_root,
        extract_root,
        trusted_pubkey,
        download_timeout,
        sources,
        cancel,
        &mut on_stage,
    )? {
        return Ok(incremental_result);
    }

    // Full-archive fallback path (100% compatible with legacy releases without `delta.json`).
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
    verify_verified_bundle_matches_remote(&verified, manifest, expected_commit, trusted_pubkey)?;
    Ok((verified, cleanup))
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
    sources: &OtaLocalSources,
    cancel: Option<&AtomicBool>,
    on_stage: impl FnMut(&str),
) -> DeployResult<(VerifiedBundle, StagingCleanupGuard)> {
    download_and_verify_ota_bundle_with_sources(
        transport,
        manifest,
        expected_commit,
        download_root,
        extract_root,
        trusted_pubkey,
        download_timeout,
        sources,
        cancel,
        on_stage,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{
        BUNDLE_SCHEMA, BUNDLE_SIGNATURE_FILENAME, BundleFileEntry, BundleManifest,
        default_release_public_key, default_release_signing_seed, sign_bundle_manifest_with_seed,
    };
    use crate::delta::{
        DELTA_MANIFEST_SCHEMA, DELTA_PATCH_FORMAT, DeltaBundleFileEntry, DeltaPatchEntry,
        DeltaReleaseManifest, RemoteDeltaObject, sign_delta_release_manifest_with_seed,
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
        manifest_sig_bytes: Option<Vec<u8>>,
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
            if url.ends_with(".sig") {
                return self
                    .manifest_sig_bytes
                    .clone()
                    .ok_or_else(|| DeployError::Failed {
                        message: format!("unexpected HTTP status 404 fetching {url}"),
                    });
            }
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

        let manifest_sig = format!(
            "{}\n",
            sign_remote_release_manifest_with_seed(
                &manifest_doc,
                DEFAULT_RELEASE_CHANNEL,
                &default_release_signing_seed(),
            )
        )
        .into_bytes();
        let transport = MockOtaTransport {
            manifest_bytes: manifest_doc,
            manifest_sig_bytes: Some(manifest_sig),
            archive_bytes: archive_bytes.clone(),
            fetched_urls: Mutex::new(Vec::new()),
        };

        let manifest =
            fetch_remote_release_manifest(&transport, manifest_url, DEFAULT_MANIFEST_TIMEOUT)
                .unwrap();
        assert_eq!(
            transport.fetched_urls.lock().unwrap().as_slice(),
            &[manifest_url.to_owned(), format!("{manifest_url}.sig"),]
        );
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
            manifest_sig_bytes: None,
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
        assert!(
            logged.contains(
                "-q --globoff --proto =https --proto-redir =https --tlsv1.2 --max-redirs 0"
            )
        );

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
            manifest_sig_bytes: None,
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
            manifest_sig_bytes: None,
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

    #[test]
    fn dep02_remote_manifest_detached_signature_channel_freshness_and_pre_gzip_sha256() {
        let root = std::env::temp_dir().join(format!("miro-ego-dep02-ota-{}", new_uuid_v4()));
        fs::create_dir_all(&root).unwrap();

        let commit = "4".repeat(40);
        let (archive_path, bytes, sha) = build_signed_bundle_tar_gz(&root, "0.3.5", &commit);
        let archive_bytes = fs::read(&archive_path).unwrap();
        let seed = default_release_signing_seed();
        let pubkey = default_release_public_key();

        let manifest_url = "https://example.invalid/rdk-x5/latest.json";
        let manifest_doc = serde_json::to_vec(&serde_json::json!({
            "schema": RELEASE_MANIFEST_SCHEMA,
            "platform": TARGET_PLATFORM,
            "version": "0.3.5",
            "commit": commit,
            "release_notes": "Signed channel manifest test",
            "published_at": "2026-12-03T12:00:00Z",
            "bundle": {
                "url": format!("https://example.invalid/rdk-x5/releases/{commit}/{sha}.tar.gz"),
                "bytes": bytes,
                "sha256": sha,
            }
        }))
        .unwrap();
        let prod_sig = format!(
            "{}\n",
            sign_remote_release_manifest_with_seed(&manifest_doc, "production", &seed)
        )
        .into_bytes();
        let staging_sig = format!(
            "{}\n",
            sign_remote_release_manifest_with_seed(&manifest_doc, "staging", &seed)
        )
        .into_bytes();

        // 1. Valid production signature succeeds.
        let ok_transport = MockOtaTransport {
            manifest_bytes: manifest_doc.clone(),
            manifest_sig_bytes: Some(prod_sig.clone()),
            archive_bytes: archive_bytes.clone(),
            fetched_urls: Mutex::new(Vec::new()),
        };
        let verified_manifest = fetch_remote_release_manifest_with_key_and_channel(
            &ok_transport,
            manifest_url,
            DEFAULT_MANIFEST_TIMEOUT,
            &pubkey,
            "production",
        )
        .unwrap();
        assert_eq!(verified_manifest.version, "0.3.5");

        // 2. Missing `latest.json.sig` MUST fail closed.
        let missing_sig = MockOtaTransport {
            manifest_bytes: manifest_doc.clone(),
            manifest_sig_bytes: None,
            archive_bytes: archive_bytes.clone(),
            fetched_urls: Mutex::new(Vec::new()),
        };
        assert!(
            fetch_remote_release_manifest_with_key_and_channel(
                &missing_sig,
                manifest_url,
                DEFAULT_MANIFEST_TIMEOUT,
                &pubkey,
                "production",
            )
            .is_err()
        );

        // 3. Tampered `latest.json` bytes MUST fail Ed25519 signature check.
        let mut tampered_doc = manifest_doc.clone();
        tampered_doc.push(b' ');
        let tampered_transport = MockOtaTransport {
            manifest_bytes: tampered_doc,
            manifest_sig_bytes: Some(prod_sig.clone()),
            archive_bytes: archive_bytes.clone(),
            fetched_urls: Mutex::new(Vec::new()),
        };
        let err_tampered = fetch_remote_release_manifest_with_key_and_channel(
            &tampered_transport,
            manifest_url,
            DEFAULT_MANIFEST_TIMEOUT,
            &pubkey,
            "production",
        )
        .unwrap_err();
        assert!(
            err_tampered
                .to_string()
                .contains("Ed25519 signature verification failed"),
            "got: {err_tampered}"
        );

        // 4. Cross-channel confusion: signature produced for `"staging"` MUST fail on `"production"`.
        let wrong_channel_transport = MockOtaTransport {
            manifest_bytes: manifest_doc.clone(),
            manifest_sig_bytes: Some(staging_sig.clone()),
            archive_bytes: archive_bytes.clone(),
            fetched_urls: Mutex::new(Vec::new()),
        };
        let err_channel = fetch_remote_release_manifest_with_key_and_channel(
            &wrong_channel_transport,
            manifest_url,
            DEFAULT_MANIFEST_TIMEOUT,
            &pubkey,
            "production",
        )
        .unwrap_err();
        assert!(
            err_channel
                .to_string()
                .contains("Ed25519 signature verification failed"),
            "got: {err_channel}"
        );
        // Same staging signature succeeds when channel explicitly matches `"staging"`.
        assert!(
            fetch_remote_release_manifest_with_key_and_channel(
                &wrong_channel_transport,
                manifest_url,
                DEFAULT_MANIFEST_TIMEOUT,
                &pubkey,
                "staging",
            )
            .is_ok()
        );

        // 5. Channel validation rejects invalid channel names.
        for bad_ch in [
            "",
            "Production",
            "-prod",
            ".prod",
            "prod/sub",
            "prod\nproduction",
            &"a".repeat(33),
        ] {
            assert!(
                validate_release_channel(bad_ch).is_err(),
                "expected {bad_ch:?} rejected"
            );
        }
        for ok_ch in ["production", "staging-1", "beta.2_rc", "0"] {
            assert!(
                validate_release_channel(ok_ch).is_ok(),
                "expected {ok_ch:?} accepted"
            );
        }

        // 6. RFC 3339 parsing and freshness/skew validation.
        assert_eq!(parse_rfc3339_utc_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_utc_secs("2025-01-01T00:00:00Z"),
            Some(1_735_689_600)
        );
        assert_eq!(
            parse_rfc3339_utc_secs("2024-02-29T12:34:56Z"),
            Some(1_709_210_096)
        );
        assert_eq!(
            parse_rfc3339_utc_secs("2024-02-29T20:34:56.123+08:00"),
            Some(1_709_210_096)
        );
        assert!(parse_rfc3339_utc_secs("2025-02-29T00:00:00Z").is_none());
        assert!(parse_rfc3339_utc_secs("not-a-timestamp").is_none());

        let now = 1_765_000_000i64; // > 2025-01-01
        // >24h future skew rejected when wall clock >= 2025-01-01.
        assert!(validate_published_at_freshness("2030-01-01T00:00:00Z", now, None).is_err());
        // Allowed when wall clock is unsynchronized (< 2025-01-01, e.g. RTC-less boot).
        assert!(
            validate_published_at_freshness("2030-01-01T00:00:00Z", 1_000_000, Some(30)).is_ok()
        );
        // Optional max age rejects expired manifest and accepts fresh manifest.
        assert!(validate_published_at_freshness("2025-01-01T00:00:00Z", now, Some(30)).is_err());
        assert!(validate_published_at_freshness("2025-12-01T00:00:00Z", now, Some(30)).is_ok());

        // 7. Mismatched archive SHA-256 MUST fail BEFORE spawning `/usr/bin/gzip -dc` and BEFORE
        // creating or writing any file in `dest_dir`, even if the file starts with gzip magic (`1f 8b`)!
        let mut fake_gzip_mismatch = archive_bytes.clone();
        let last = fake_gzip_mismatch.len() - 1;
        fake_gzip_mismatch[last] ^= 0x01; // Keeps 0x1f 0x8b gzip magic, breaks SHA-256!
        let mismatch_archive_path = root.join("mismatch.tar.gz");
        fs::write(&mismatch_archive_path, &fake_gzip_mismatch).unwrap();
        let extract_dest = root.join("must-never-be-created");
        let pre_err = match stream_hash_and_extract_single_fd(
            &mismatch_archive_path,
            &extract_dest,
            Some((bytes, &sha)),
            Duration::from_secs(10),
            None,
        ) {
            Ok(_) => panic!("expected pre-gzip SHA-256 mismatch error"),
            Err(err) => err,
        };
        assert!(
            pre_err.to_string().contains("sha256 mismatch"),
            "expected pre-gzip sha256 mismatch, got: {pre_err}"
        );
        assert!(
            !extract_dest.exists(),
            "DEP-02: pre-gzip SHA-256 failure must reject BEFORE spawning gzip or creating extract dir"
        );

        let _ = fs::remove_dir_all(&root);
    }

    struct RouteMockOtaTransport {
        routes: Mutex<HashMap<String, Vec<u8>>>,
        downloads: Mutex<Vec<(String, usize)>>,
    }

    impl RouteMockOtaTransport {
        fn new() -> Self {
            Self {
                routes: Mutex::new(HashMap::new()),
                downloads: Mutex::new(Vec::new()),
            }
        }

        fn insert(&self, url: impl Into<String>, body: Vec<u8>) {
            self.routes.lock().unwrap().insert(url.into(), body);
        }

        fn remove(&self, url: &str) {
            self.routes.lock().unwrap().remove(url);
        }

        fn fetched_urls(&self) -> Vec<String> {
            self.downloads
                .lock()
                .unwrap()
                .iter()
                .map(|(u, _)| u.clone())
                .collect()
        }

        fn total_bytes_downloaded(&self) -> usize {
            self.downloads.lock().unwrap().iter().map(|(_, n)| *n).sum()
        }

        fn reset_log(&self) {
            self.downloads.lock().unwrap().clear();
        }
    }

    impl OtaTransport for RouteMockOtaTransport {
        fn fetch_bytes(
            &self,
            url: &str,
            max_bytes: usize,
            _timeout: Duration,
        ) -> DeployResult<Vec<u8>> {
            let body = self
                .routes
                .lock()
                .unwrap()
                .get(url)
                .cloned()
                .ok_or_else(|| DeployError::Failed {
                    message: format!("HTTP 404 Not Found: {url}"),
                })?;
            if body.len() > max_bytes {
                return Err(DeployError::InvalidBundle {
                    message: format!("response exceeds {max_bytes} bytes"),
                });
            }
            self.downloads
                .lock()
                .unwrap()
                .push((url.to_owned(), body.len()));
            Ok(body)
        }

        fn download_to_file(
            &self,
            url: &str,
            dest: &Path,
            max_bytes: u64,
            _timeout: Duration,
        ) -> DeployResult<()> {
            let body = self
                .routes
                .lock()
                .unwrap()
                .get(url)
                .cloned()
                .ok_or_else(|| DeployError::Failed {
                    message: format!("HTTP 404 Not Found: {url}"),
                })?;
            if body.len() as u64 > max_bytes {
                return Err(DeployError::InvalidBundle {
                    message: format!("download exceeds {max_bytes} bytes"),
                });
            }
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(dest, &body).unwrap();
            self.downloads
                .lock()
                .unwrap()
                .push((url.to_owned(), body.len()));
            Ok(())
        }
    }

    fn deterministic_prng_bytes(mut seed: u64, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            out.extend_from_slice(&seed.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    fn gzip_bytes_deterministic(raw: &[u8]) -> Vec<u8> {
        let mut child = Command::new("gzip")
            .args(["-9", "-n", "-c"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(raw).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "gzip -9 -n -c failed");
        output.stdout
    }

    struct IncrementalTestFixture {
        v1_dir: PathBuf,
        v2_commit: String,
        remote: RemoteReleaseManifest,
        bundle_url: String,
        delta_url: String,
        delta_sig_url: String,
        delta_doc: DeltaReleaseManifest,
        delta_raw: Vec<u8>,
        delta_sig_raw: Vec<u8>,
        patch_url: String,
        patch_gz_bytes: Vec<u8>,
        unchanged_cas_urls: Vec<String>,
        transport: RouteMockOtaTransport,
    }

    fn build_incremental_ota_fixture(root: &Path) -> IncrementalTestFixture {
        use crate::delta::test_helpers::{TestDeltaOp, encode_patch};

        let seed = default_release_signing_seed();
        let pubkey = default_release_public_key();
        let pubkey_hex = hex_encode(&pubkey);
        let sha = |b: &[u8]| hex_encode(Sha256::digest(b).as_slice());

        let v1_commit = "1".repeat(40);
        let v2_commit = "2".repeat(40);

        // Incompressible pseudo-random payloads so bundle.tar.gz is ~450 KiB while delta is tiny!
        let v1_miro =
            aarch64_elf_stub(&deterministic_prng_bytes(0x1111_2222_3333_4444, 256 * 1024));
        let unchanged_enc =
            aarch64_elf_stub(&deterministic_prng_bytes(0x5555_6666_7777_8888, 128 * 1024));
        let mut unchanged_wav = b"RIFF$\x00\x00\x00WAVEfmt ".to_vec();
        unchanged_wav
            .extend_from_slice(&deterministic_prng_bytes(0x9999_AAAA_BBBB_CCCC, 64 * 1024));
        let unchanged_svc = b"[Unit]\nDescription=Miro-Ego\n".to_vec();

        // v2 `bin/miro-ego`: insert 1024 new bytes in the middle + sparse 20-byte diffs -> tiny patch!
        let split = 100 * 1024;
        let inserted = deterministic_prng_bytes(0xDEAD_BEEF_CAFE_0001, 1024);
        let tail_len = v1_miro.len() - split;
        let mut diff_stream = vec![0u8; tail_len];
        for i in (0..tail_len).step_by(4096) {
            diff_stream[i] = 0x10;
            if i + 1 < tail_len {
                diff_stream[i + 1] = 0xfe;
            }
        }
        let mut v2_miro = Vec::with_capacity(v1_miro.len() + inserted.len());
        v2_miro.extend_from_slice(&v1_miro[..split]);
        v2_miro.extend_from_slice(&inserted);
        for (i, &d) in diff_stream.iter().enumerate() {
            v2_miro.push(v1_miro[split + i].wrapping_add(d));
        }
        let new_conf = b"[Service]\nEnvironment=MIRO_EGO_DELTA=1\n".to_vec();

        // Materialize installed v1 slot directory.
        let v1_dir = root.join("v1-slot");
        fs::create_dir_all(v1_dir.join("bin")).unwrap();
        fs::create_dir_all(v1_dir.join("deploy/miro-ego")).unwrap();
        fs::create_dir_all(v1_dir.join("share/voice")).unwrap();
        fs::write(v1_dir.join("bin/miro-ego"), &v1_miro).unwrap();
        fs::write(v1_dir.join("bin/miro-ego-encoder"), &unchanged_enc).unwrap();
        fs::write(
            v1_dir.join("deploy/miro-ego/miro-ego.service"),
            &unchanged_svc,
        )
        .unwrap();
        fs::write(v1_dir.join("share/voice/device_ready.wav"), &unchanged_wav).unwrap();

        // Build v2 bundle dir, bundle.json, bundle.json.sig, SHA256SUMS, and bundle.tar.gz.
        let v2_dir = root.join("v2-src");
        fs::create_dir_all(v2_dir.join("bin")).unwrap();
        fs::create_dir_all(v2_dir.join("deploy/miro-ego/miro-ego.service.d")).unwrap();
        fs::create_dir_all(v2_dir.join("share/voice")).unwrap();
        fs::write(v2_dir.join("bin/miro-ego"), &v2_miro).unwrap();
        fs::write(v2_dir.join("bin/miro-ego-encoder"), &unchanged_enc).unwrap();
        fs::write(
            v2_dir.join("deploy/miro-ego/miro-ego.service"),
            &unchanged_svc,
        )
        .unwrap();
        fs::write(
            v2_dir.join("deploy/miro-ego/miro-ego.service.d/override.conf"),
            &new_conf,
        )
        .unwrap();
        fs::write(v2_dir.join("share/voice/device_ready.wav"), &unchanged_wav).unwrap();

        let v2_files_spec: Vec<(&str, &[u8], bool, bool)> = vec![
            ("bin/miro-ego", &v2_miro, true, true),
            ("bin/miro-ego-encoder", &unchanged_enc, true, true),
            (
                "deploy/miro-ego/miro-ego.service",
                &unchanged_svc,
                false,
                false,
            ),
            (
                "deploy/miro-ego/miro-ego.service.d/override.conf",
                &new_conf,
                false,
                false,
            ),
            ("share/voice/device_ready.wav", &unchanged_wav, false, false),
        ];

        let mut binaries = Vec::new();
        let mut assets = Vec::new();
        for &(rel, bytes, exec, is_bin) in &v2_files_spec {
            let entry = BundleFileEntry {
                path: rel.to_owned(),
                bytes: bytes.len() as u64,
                sha256: sha(bytes),
                executable: exec,
            };
            if is_bin {
                binaries.push(entry);
            } else {
                assets.push(entry);
            }
        }
        let v2_manifest = BundleManifest {
            schema: BUNDLE_SCHEMA.to_owned(),
            platform: TARGET_PLATFORM.to_owned(),
            version: "0.3.8".to_owned(),
            commit: v2_commit.clone(),
            binaries,
            assets,
        };
        let bundle_json = serde_json::to_string_pretty(&v2_manifest).unwrap();
        let bundle_manifest_sha = sha(bundle_json.as_bytes());
        let bundle_sig = format!(
            "{}\n",
            sign_bundle_manifest_with_seed(bundle_json.as_bytes(), &seed)
        );
        let mut sums_lines: Vec<String> = v2_files_spec
            .iter()
            .map(|(rel, bytes, _, _)| format!("{}  {rel}", sha(bytes)))
            .collect();
        sums_lines.push(format!("{bundle_manifest_sha}  bundle.json"));
        sums_lines.sort();
        let sha256sums = format!("{}\n", sums_lines.join("\n"));

        fs::write(v2_dir.join("bundle.json"), &bundle_json).unwrap();
        fs::write(v2_dir.join(BUNDLE_SIGNATURE_FILENAME), &bundle_sig).unwrap();
        fs::write(v2_dir.join("SHA256SUMS"), &sha256sums).unwrap();

        let archive_path = root.join("v2.tar.gz");
        let status = Command::new("tar")
            .args(["-czf"])
            .arg(&archive_path)
            .arg("-C")
            .arg(&v2_dir)
            .arg(".")
            .status()
            .unwrap();
        assert!(status.success(), "tar -czf failed");
        let archive_bytes = fs::read(&archive_path).unwrap();
        let archive_sha = sha(&archive_bytes);

        let base_url = "https://firmware.example.invalid/rdk-x5";
        let bundle_url = format!("{base_url}/releases/{v2_commit}/{archive_sha}.tar.gz");
        let delta_url = format!("{base_url}/releases/{v2_commit}/delta.json");
        let delta_sig_url = format!("{base_url}/releases/{v2_commit}/delta.json.sig");

        let transport = RouteMockOtaTransport::new();
        transport.insert(&bundle_url, archive_bytes.clone());

        let mut delta_files = Vec::new();
        let mut unchanged_cas_urls = Vec::new();
        for &(rel, raw, exec, _) in &v2_files_spec {
            let gz = gzip_bytes_deterministic(raw);
            let gz_sha = sha(&gz);
            let obj_url = format!("{base_url}/cas/sha256/{gz_sha}.gz");
            transport.insert(&obj_url, gz.clone());
            if rel != "bin/miro-ego" && rel != "deploy/miro-ego/miro-ego.service.d/override.conf" {
                unchanged_cas_urls.push(obj_url.clone());
            }
            delta_files.push(DeltaBundleFileEntry {
                path: rel.to_owned(),
                bytes: raw.len() as u64,
                sha256: sha(raw),
                executable: exec,
                object: RemoteDeltaObject {
                    url: obj_url,
                    bytes: gz.len() as u64,
                    sha256: gz_sha,
                },
            });
        }

        let raw_patch = encode_patch(
            &v1_miro,
            &v2_miro,
            &[
                TestDeltaOp::Copy {
                    base_offset: 0,
                    len: split as u64,
                },
                TestDeltaOp::Extra(&inserted),
                TestDeltaOp::Diff {
                    base_offset: split as u64,
                    diff: &diff_stream,
                },
            ],
        );
        let patch_gz_bytes = gzip_bytes_deterministic(&raw_patch);
        let patch_gz_sha = sha(&patch_gz_bytes);
        let patch_url = format!("{base_url}/releases/{v2_commit}/deltas/{patch_gz_sha}.patch.gz");
        transport.insert(&patch_url, patch_gz_bytes.clone());

        let delta_doc = DeltaReleaseManifest {
            schema: DELTA_MANIFEST_SCHEMA.to_owned(),
            platform: TARGET_PLATFORM.to_owned(),
            target_version: "0.3.8".to_owned(),
            target_commit: v2_commit.clone(),
            bundle_bytes: archive_bytes.len() as u64,
            bundle_sha256: archive_sha.clone(),
            bundle_manifest_sha256: bundle_manifest_sha.clone(),
            public_key_hex: pubkey_hex.clone(),
            bundle_json,
            bundle_json_sig: bundle_sig,
            sha256sums,
            files: delta_files,
            deltas: vec![DeltaPatchEntry {
                path: "bin/miro-ego".to_owned(),
                base_version: "0.3.7".to_owned(),
                base_commit: v1_commit,
                base_bytes: v1_miro.len() as u64,
                base_sha256: sha(&v1_miro),
                target_bytes: v2_miro.len() as u64,
                target_sha256: sha(&v2_miro),
                patch_format: DELTA_PATCH_FORMAT.to_owned(),
                patch_raw_bytes: raw_patch.len() as u64,
                patch_raw_sha256: sha(&raw_patch),
                patch: RemoteDeltaObject {
                    url: patch_url.clone(),
                    bytes: patch_gz_bytes.len() as u64,
                    sha256: patch_gz_sha,
                },
            }],
        };

        let delta_raw = serde_json::to_vec_pretty(&delta_doc).unwrap();
        let delta_sig_raw = format!(
            "{}\n",
            sign_delta_release_manifest_with_seed(&delta_raw, DEFAULT_RELEASE_CHANNEL, &seed)
        )
        .into_bytes();
        transport.insert(&delta_url, delta_raw.clone());
        transport.insert(&delta_sig_url, delta_sig_raw.clone());

        let remote = RemoteReleaseManifest {
            schema: RELEASE_MANIFEST_SCHEMA.to_owned(),
            platform: TARGET_PLATFORM.to_owned(),
            version: "0.3.8".to_owned(),
            commit: v2_commit.clone(),
            release_notes: Some("Delta OTA test".to_owned()),
            published_at: Some("2026-12-08T12:00:00Z".to_owned()),
            manifest_sha256: Some(bundle_manifest_sha),
            public_key_hex: Some(pubkey_hex),
            bundle: RemoteBundleAsset {
                url: bundle_url.clone(),
                bytes: archive_bytes.len() as u64,
                sha256: archive_sha,
            },
        };

        IncrementalTestFixture {
            v1_dir,
            v2_commit,
            remote,
            bundle_url,
            delta_url,
            delta_sig_url,
            delta_doc,
            delta_raw,
            delta_sig_raw,
            patch_url,
            patch_gz_bytes,
            unchanged_cas_urls,
            transport,
        }
    }

    #[test]
    fn incremental_ota_cas_reuse_and_binary_delta_saves_bandwidth_and_verifies_bundle() {
        let root = std::env::temp_dir().join(format!("miro-ego-inc-ota-{}", new_uuid_v4()));
        fs::create_dir_all(&root).unwrap();
        let fx = build_incremental_ota_fixture(&root);
        let pubkey = default_release_public_key();

        let cas_dir = root.join("local-cas");
        let sources = OtaLocalSources {
            base_release_dirs: vec![fx.v1_dir.clone()],
            cas_dir: Some(cas_dir.clone()),
            read_only_cas_dirs: Vec::new(),
            cas_max_bytes: DEFAULT_CAS_MAX_BYTES,
            cas_max_objects: DEFAULT_CAS_MAX_OBJECTS,
            channel: Some(DEFAULT_RELEASE_CHANNEL.to_owned()),
        };

        let mut stages = Vec::new();
        let (verified, guard) = download_and_verify_ota_bundle_with_sources(
            &fx.transport,
            &fx.remote,
            &fx.v2_commit,
            &root.join("stage-ok"),
            &root.join("stage-ok"),
            &pubkey,
            DEFAULT_DOWNLOAD_TIMEOUT,
            &sources,
            None,
            |s| stages.push(s.to_owned()),
        )
        .unwrap();

        assert_eq!(verified.manifest.version, "0.3.8");
        assert_eq!(verified.manifest.commit, fx.v2_commit);
        assert!(verified.payloads_verified);
        assert!(
            verified
                .root
                .join("deploy/miro-ego/miro-ego.service.d/override.conf")
                .is_file()
        );

        // Full bundle.tar.gz and all unchanged CAS objects MUST NOT be downloaded!
        let fetched = fx.transport.fetched_urls();
        assert!(
            !fetched.contains(&fx.bundle_url),
            "incremental OTA must NOT download full bundle.tar.gz: {fetched:?}"
        );
        for unchanged_url in &fx.unchanged_cas_urls {
            assert!(
                !fetched.contains(unchanged_url),
                "unchanged file {unchanged_url} must be reused locally without download"
            );
        }
        assert!(
            fetched.contains(&fx.patch_url),
            "expected binary delta patch to be downloaded: {fetched:?}"
        );

        // Total downloaded bytes MUST be dramatically smaller than full bundle.tar.gz (<10%).
        let total_dl = fx.transport.total_bytes_downloaded() as u64;
        assert!(
            total_dl * 10 < fx.remote.bundle.bytes,
            "expected >90% bandwidth savings: downloaded {total_dl} B vs full {} B",
            fx.remote.bundle.bytes
        );

        // Chinese progress messages cover incremental download, delta patching, and verification.
        assert!(
            stages.iter().any(|s| s.contains("正在增量下载固件 v0.3.8")),
            "expected incremental download stage, got {stages:?}"
        );
        assert!(
            stages.iter().any(|s| s.contains("正在应用增量补丁 v0.3.8")),
            "expected delta patching stage, got {stages:?}"
        );
        assert!(
            stages.iter().any(|s| s.contains("正在校验固件 v0.3.8")),
            "expected verification stage, got {stages:?}"
        );

        // Writable LocalCasStore MUST have been populated with verified v2 objects.
        let cas = LocalCasStore::new(&cas_dir);
        for entry in verified.all_entries() {
            assert!(
                cas.verified_object_path(&entry.sha256, Some(entry.bytes))
                    .unwrap()
                    .is_some(),
                "CAS must retain verified object for {}",
                entry.path
            );
        }

        drop(guard);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn incremental_ota_fail_closed_fallbacks_and_cancellation() {
        let root = std::env::temp_dir().join(format!("miro-ego-inc-fb-{}", new_uuid_v4()));
        fs::create_dir_all(&root).unwrap();
        let pubkey = default_release_public_key();
        let seed = default_release_signing_seed();

        let assert_fallback =
            |label: &str, fx: &IncrementalTestFixture, sources: &OtaLocalSources| {
                fx.transport.reset_log();
                let stage = root.join(format!("stage-{label}"));
                let (verified, guard) = download_and_verify_ota_bundle_with_sources(
                    &fx.transport,
                    &fx.remote,
                    &fx.v2_commit,
                    &stage,
                    &stage,
                    &pubkey,
                    DEFAULT_DOWNLOAD_TIMEOUT,
                    sources,
                    None,
                    |_| {},
                )
                .unwrap_or_else(|e| {
                    panic!("fallback case {label} should succeed via full bundle: {e}")
                });
                assert_eq!(verified.manifest.version, "0.3.8");
                assert!(
                    fx.transport.fetched_urls().contains(&fx.bundle_url),
                    "fallback case {label} must download full bundle.tar.gz"
                );
                drop(guard);
            };

        // Case 1: delta.json returns 404 -> seamless fallback to bundle.tar.gz.
        let fx = build_incremental_ota_fixture(&root);
        let base_sources = OtaLocalSources {
            base_release_dirs: vec![fx.v1_dir.clone()],
            cas_dir: None,
            read_only_cas_dirs: Vec::new(),
            cas_max_bytes: DEFAULT_CAS_MAX_BYTES,
            cas_max_objects: DEFAULT_CAS_MAX_OBJECTS,
            channel: Some(DEFAULT_RELEASE_CHANNEL.to_owned()),
        };
        fx.transport.remove(&fx.delta_url);
        assert_fallback("delta-404", &fx, &base_sources);

        // Case 2: delta.json.sig signed for wrong channel ("staging") -> fails closed & falls back.
        fx.transport.insert(&fx.delta_url, fx.delta_raw.clone());
        let wrong_ch_sig = format!(
            "{}\n",
            sign_delta_release_manifest_with_seed(&fx.delta_raw, "staging", &seed)
        )
        .into_bytes();
        fx.transport.insert(&fx.delta_sig_url, wrong_ch_sig);
        assert_fallback("wrong-channel-sig", &fx, &base_sources);

        // Case 3: Cross-origin URL inside signed delta.json -> fails closed & falls back.
        let mut ssrf_doc = fx.delta_doc.clone();
        ssrf_doc.files[0].object.url = "https://evil.invalid/rdk-x5/cas/sha256/bad.gz".to_owned();
        let ssrf_raw = serde_json::to_vec(&ssrf_doc).unwrap();
        let ssrf_sig = format!(
            "{}\n",
            sign_delta_release_manifest_with_seed(&ssrf_raw, DEFAULT_RELEASE_CHANNEL, &seed)
        )
        .into_bytes();
        fx.transport.insert(&fx.delta_url, ssrf_raw);
        fx.transport.insert(&fx.delta_sig_url, ssrf_sig);
        assert_fallback("ssrf-origin", &fx, &base_sources);

        // Case 4: Corrupted `.patch.gz` bytes -> fails closed & falls back.
        fx.transport.insert(&fx.delta_url, fx.delta_raw.clone());
        fx.transport
            .insert(&fx.delta_sig_url, fx.delta_sig_raw.clone());
        let mut bad_patch = fx.patch_gz_bytes.clone();
        let last = bad_patch.len() - 1;
        bad_patch[last] ^= 0xFF;
        fx.transport.insert(&fx.patch_url, bad_patch);
        assert_fallback("corrupt-patch", &fx, &base_sources);
        fx.transport
            .insert(&fx.patch_url, fx.patch_gz_bytes.clone());

        // Case 5: Empty local sources (no reusable base/CAS) -> skips incremental downloads
        // immediately (zero CAS/patch fetches) and falls back directly to bundle.tar.gz!
        let empty_sources = OtaLocalSources::default();
        assert_fallback("no-local-base-cost-gate", &fx, &empty_sources);
        assert!(
            !fx.transport.fetched_urls().contains(&fx.patch_url),
            "cost-benefit gate must not download patches when nothing can be reused locally"
        );

        // Case 6: Local base file tampered on disk -> base SHA mismatch -> skips patch & falls back
        // (remove CAS fallback for bin/miro-ego so incremental must fail closed to bundle.tar.gz).
        let miro_cas_url = fx.delta_doc.files[0].object.url.clone();
        fx.transport.remove(&miro_cas_url);
        let v1_miro_path = fx.v1_dir.join("bin/miro-ego");
        let orig_v1_miro = fs::read(&v1_miro_path).unwrap();
        let mut bad_v1_miro = orig_v1_miro.clone();
        bad_v1_miro[100] ^= 0x55;
        fs::write(&v1_miro_path, &bad_v1_miro).unwrap();
        assert_fallback("corrupt-local-base", &fx, &base_sources);
        fs::write(&v1_miro_path, &orig_v1_miro).unwrap();

        // Case 7: Shutdown cancellation (`cancel = true`) MUST propagate `ota_cancelled`
        // immediately without falling back to full bundle download!
        fx.transport.reset_log();
        let cancel = AtomicBool::new(true);
        let cancel_err = download_and_verify_ota_bundle_with_sources(
            &fx.transport,
            &fx.remote,
            &fx.v2_commit,
            &root.join("stage-cancel"),
            &root.join("stage-cancel"),
            &pubkey,
            DEFAULT_DOWNLOAD_TIMEOUT,
            &base_sources,
            Some(&cancel),
            |_| {},
        )
        .unwrap_err();
        assert!(
            cancel_err.to_string().contains("ota_cancelled"),
            "expected ota_cancelled, got: {cancel_err}"
        );
        assert!(
            !fx.transport.fetched_urls().contains(&fx.bundle_url),
            "cancelled OTA must not fall back to bundle.tar.gz"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
