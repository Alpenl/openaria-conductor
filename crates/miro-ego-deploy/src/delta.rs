//! Incremental / Delta OTA primitives for Miro-Ego:
//! - Pure-Rust, zero-unsafe, O(1)-RAM streaming applier for `MEGO-DELTA-v1` binary delta patches
//!   (`OP_COPY`, `OP_DIFF`, `OP_EXTRA`) with strict bounds and pre/post SHA-256 verification.
//! - Ed25519-signed detached `delta.json` + `delta.json.sig` (`miro-ego.rdk-x5-delta.v1`) with
//!   channel-bound domain separation (`miro-ego.rdk-x5-delta-manifest.v1\n`), same-origin HTTPS
//!   pinning (zero SSRF), and strict cryptographic binding to verified `latest.json` and
//!   `bundle.json.sig` (100% backward-compatible with `0.3.0–0.3.7` devices).

use crate::bundle::{
    BUNDLE_SIGNATURE_FILENAME, BundleManifest, MAX_BINARY_BYTES, MAX_BUNDLE_FILES,
    MAX_MANIFEST_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_TOTAL_BUNDLE_BYTES, REQUIRED_BINARIES,
    TARGET_PLATFORM, decode_signature_hex_strict, is_allowed_bundle_asset_path,
    validate_bundle_relative_path, validate_commit_sha, verify_bundle_manifest_bytes,
};
use crate::ota::{
    RemoteReleaseManifest, create_exclusive_file_nofollow, validate_https_url,
    validate_release_channel,
};
use crate::{DeployError, DeployResult};
use miro_ego_core::ids::{hex_encode, is_valid_sha256};
use miro_ego_core::sys::fs::{fstat, open_readonly_safe, parse_strict_json_value};
use ring::signature::{ED25519, Ed25519KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::Path;
use subtle::ConstantTimeEq;

pub const DELTA_PATCH_MAGIC: &[u8; 8] = b"MEGODLT1";
pub const DELTA_PATCH_FORMAT: &str = "mego-delta-v1";
pub const DELTA_PATCH_HEADER_LEN: usize = 120;
pub const MAX_DELTA_OPS: u32 = 4_000_000;
pub const MAX_DELTA_PATCH_RAW_BYTES: u64 = MAX_BINARY_BYTES + 16 * 1024 * 1024;
pub const MAX_DELTA_PATCH_COMPRESSED_BYTES: u64 = MAX_BINARY_BYTES;

pub const DELTA_MANIFEST_SCHEMA: &str = "miro-ego.rdk-x5-delta.v1";
pub const DELTA_MANIFEST_SIGNATURE_DOMAIN: &[u8] = b"miro-ego.rdk-x5-delta-manifest.v1\n";
pub const DELTA_MANIFEST_FILENAME: &str = "delta.json";
pub const DELTA_MANIFEST_SIGNATURE_FILENAME: &str = "delta.json.sig";
pub const MAX_DELTA_MANIFEST_BYTES: usize = 512 * 1024;
pub const MAX_DELTA_ENTRIES: usize = MAX_BUNDLE_FILES * 8;
pub const MAX_SHA256SUMS_BYTES: usize = 256 * 1024;

pub const DEFAULT_CAS_MAX_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_CAS_MAX_OBJECTS: usize = 512;

const OP_COPY: u8 = 0x01;
const OP_DIFF: u8 = 0x02;
const OP_EXTRA: u8 = 0x03;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Immutable content-addressed HTTPS blob reference inside [`DeltaReleaseManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteDeltaObject {
    pub url: String,
    pub bytes: u64,
    pub sha256: String,
}

/// Target bundle payload entry mapped to its compressed CAS object inside [`DeltaReleaseManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaBundleFileEntry {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
    #[serde(default)]
    pub executable: bool,
    pub object: RemoteDeltaObject,
}

/// Binary delta patch descriptor transitioning a single bundle file from a known base digest to
/// the target digest inside [`DeltaReleaseManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaPatchEntry {
    pub path: String,
    pub base_version: String,
    pub base_commit: String,
    pub base_bytes: u64,
    pub base_sha256: String,
    pub target_bytes: u64,
    pub target_sha256: String,
    pub patch_format: String,
    pub patch_raw_bytes: u64,
    pub patch_raw_sha256: String,
    pub patch: RemoteDeltaObject,
}

/// Detached Ed25519-signed incremental release manifest (`delta.json`, schema
/// `miro-ego.rdk-x5-delta.v1`), published alongside `releases/<commit>/<sha>.tar.gz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaReleaseManifest {
    pub schema: String,
    pub platform: String,
    pub target_version: String,
    pub target_commit: String,
    pub bundle_bytes: u64,
    pub bundle_sha256: String,
    pub bundle_manifest_sha256: String,
    pub public_key_hex: String,
    pub bundle_json: String,
    pub bundle_json_sig: String,
    pub sha256sums: String,
    pub files: Vec<DeltaBundleFileEntry>,
    #[serde(default)]
    pub deltas: Vec<DeltaPatchEntry>,
}

/// Parsed and validated fixed 120-byte `MEGO-DELTA-v1` binary patch header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaPatchHeader {
    pub flags: u32,
    pub op_count: u32,
    pub base_len: u64,
    pub target_len: u64,
    pub base_sha256: [u8; 32],
    pub target_sha256: [u8; 32],
    pub ctrl_len: u64,
    pub diff_len: u64,
    pub extra_len: u64,
}

impl DeltaPatchHeader {
    pub fn total_patch_bytes(&self) -> DeployResult<u64> {
        (DELTA_PATCH_HEADER_LEN as u64)
            .checked_add(self.ctrl_len)
            .and_then(|v| v.checked_add(self.diff_len))
            .and_then(|v| v.checked_add(self.extra_len))
            .ok_or_else(|| DeployError::InvalidBundle {
                message: "delta patch section length overflow".to_owned(),
            })
    }

    pub fn base_sha256_hex(&self) -> String {
        hex_encode(&self.base_sha256)
    }

    pub fn target_sha256_hex(&self) -> String {
        hex_encode(&self.target_sha256)
    }
}

fn read_u32_le(buf: &[u8], offset: usize) -> DeployResult<u32> {
    let slice = buf
        .get(offset..offset + 4)
        .ok_or_else(|| DeployError::InvalidBundle {
            message: "truncated delta patch header (u32)".to_owned(),
        })?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(slice);
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(buf: &[u8], offset: usize) -> DeployResult<u64> {
    let slice = buf
        .get(offset..offset + 8)
        .ok_or_else(|| DeployError::InvalidBundle {
            message: "truncated delta patch header (u64)".to_owned(),
        })?;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(slice);
    Ok(u64::from_le_bytes(arr))
}

fn read_sha256_32(buf: &[u8], offset: usize) -> DeployResult<[u8; 32]> {
    let slice = buf
        .get(offset..offset + 32)
        .ok_or_else(|| DeployError::InvalidBundle {
            message: "truncated delta patch header (sha256)".to_owned(),
        })?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(slice);
    Ok(arr)
}

/// Parse and strictly validate the fixed 120-byte `MEGO-DELTA-v1` header.
pub fn parse_delta_patch_header(raw: &[u8]) -> DeployResult<DeltaPatchHeader> {
    if raw.len() < DELTA_PATCH_HEADER_LEN {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta patch truncated: {} bytes < {DELTA_PATCH_HEADER_LEN} header",
                raw.len()
            ),
        });
    }
    if &raw[0..8] != DELTA_PATCH_MAGIC {
        return Err(DeployError::InvalidBundle {
            message: "invalid delta patch magic (expected MEGODLT1)".to_owned(),
        });
    }
    let flags = read_u32_le(raw, 8)?;
    if flags != 0 {
        return Err(DeployError::InvalidBundle {
            message: format!("unsupported delta patch flags: {flags}"),
        });
    }
    let op_count = read_u32_le(raw, 12)?;
    if op_count > MAX_DELTA_OPS {
        return Err(DeployError::InvalidBundle {
            message: format!("delta patch op_count {op_count} exceeds cap {MAX_DELTA_OPS}"),
        });
    }
    let base_len = read_u64_le(raw, 16)?;
    let target_len = read_u64_le(raw, 24)?;
    if base_len > MAX_BINARY_BYTES || target_len > MAX_BINARY_BYTES {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta patch sizes out of bounds (base={base_len}, target={target_len}, max={MAX_BINARY_BYTES})"
            ),
        });
    }
    let base_sha256 = read_sha256_32(raw, 32)?;
    let target_sha256 = read_sha256_32(raw, 64)?;
    let ctrl_len = read_u64_le(raw, 96)?;
    let diff_len = read_u64_le(raw, 104)?;
    let extra_len = read_u64_le(raw, 112)?;

    let header = DeltaPatchHeader {
        flags,
        op_count,
        base_len,
        target_len,
        base_sha256,
        target_sha256,
        ctrl_len,
        diff_len,
        extra_len,
    };
    let total = header.total_patch_bytes()?;
    if total > MAX_DELTA_PATCH_RAW_BYTES {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta patch declared size {total} exceeds cap {MAX_DELTA_PATCH_RAW_BYTES}"
            ),
        });
    }
    Ok(header)
}

fn read_uleb128<R: Read>(reader: &mut R, consumed: &mut u64, limit: u64) -> DeployResult<u64> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    let mut byte_buf = [0u8; 1];
    for _ in 0..10 {
        if *consumed >= limit {
            return Err(DeployError::InvalidBundle {
                message: "truncated uLEB128 varint in delta ctrl stream".to_owned(),
            });
        }
        reader
            .read_exact(&mut byte_buf)
            .map_err(|err| DeployError::InvalidBundle {
                message: format!("failed reading delta ctrl varint: {err}"),
            })?;
        *consumed += 1;
        let b = byte_buf[0];
        if shift == 63 && b > 1 {
            return Err(DeployError::InvalidBundle {
                message: "uLEB128 varint overflow in delta ctrl stream".to_owned(),
            });
        }
        result |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(DeployError::InvalidBundle {
        message: "oversized uLEB128 varint (>10 bytes) in delta ctrl stream".to_owned(),
    })
}

fn read_sleb_zigzag<R: Read>(reader: &mut R, consumed: &mut u64, limit: u64) -> DeployResult<i64> {
    let zz = read_uleb128(reader, consumed, limit)?;
    let shifted = (zz >> 1) as i64;
    if (zz & 1) == 0 {
        Ok(shifted)
    } else {
        Ok(-shifted - 1)
    }
}

fn checked_seek_base_pos(base_pos: u64, seek_delta: i64, base_len: u64) -> DeployResult<u64> {
    let next = i128::from(base_pos) + i128::from(seek_delta);
    if next < 0 || next > i128::from(base_len) {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta seek out of bounds (base_pos={base_pos}, delta={seek_delta}, base_len={base_len})"
            ),
        });
    }
    Ok(next as u64)
}

fn checked_advance_within(pos: u64, len: u64, limit: u64, label: &str) -> DeployResult<u64> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| DeployError::InvalidBundle {
            message: format!("delta {label} offset overflow"),
        })?;
    if end > limit {
        return Err(DeployError::InvalidBundle {
            message: format!("delta {label} range ({pos}..{end}) exceeds limit {limit}"),
        });
    }
    Ok(end)
}

/// Apply a verified in-memory `MEGO-DELTA-v1` patch to `base` and return the reconstructed target
/// bytes. Verifies exact `base_len`, `base_sha256`, every op bound, exact stream consumption,
/// `target_len`, and `target_sha256`.
pub fn apply_delta_patch_bytes(base: &[u8], patch: &[u8]) -> DeployResult<Vec<u8>> {
    let header = parse_delta_patch_header(patch)?;
    let expected_total = header.total_patch_bytes()?;
    if patch.len() as u64 != expected_total {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta patch byte length mismatch: actual {} != declared {expected_total}",
                patch.len()
            ),
        });
    }
    if base.len() as u64 != header.base_len {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta base length mismatch: expected {}, got {}",
                header.base_len,
                base.len()
            ),
        });
    }
    let actual_base_sha = Sha256::digest(base);
    if !bool::from(actual_base_sha.as_slice().ct_eq(&header.base_sha256)) {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta base sha256 mismatch: expected {}, got {}",
                header.base_sha256_hex(),
                hex_encode(actual_base_sha.as_slice())
            ),
        });
    }

    let ctrl_start = DELTA_PATCH_HEADER_LEN;
    let ctrl_end = ctrl_start + (header.ctrl_len as usize);
    let diff_start = ctrl_end;
    let diff_end = diff_start + (header.diff_len as usize);
    let extra_start = diff_end;
    let extra_end = extra_start + (header.extra_len as usize);

    let mut ctrl_cursor = io::Cursor::new(&patch[ctrl_start..ctrl_end]);
    let diff_slice = &patch[diff_start..diff_end];
    let extra_slice = &patch[extra_start..extra_end];

    let mut ctrl_consumed: u64 = 0;
    let mut diff_pos: u64 = 0;
    let mut extra_pos: u64 = 0;
    let mut base_pos: u64 = 0;
    let mut out = Vec::with_capacity((header.target_len as usize).min(16 * 1024 * 1024));
    let mut out_hasher = Sha256::new();

    for _ in 0..header.op_count {
        if ctrl_consumed >= header.ctrl_len {
            return Err(DeployError::InvalidBundle {
                message: "unexpected EOF in delta ctrl stream".to_owned(),
            });
        }
        let mut tag = [0u8; 1];
        ctrl_cursor
            .read_exact(&mut tag)
            .map_err(|err| DeployError::InvalidBundle {
                message: format!("failed reading delta opcode: {err}"),
            })?;
        ctrl_consumed += 1;

        match tag[0] {
            OP_COPY => {
                let seek_delta =
                    read_sleb_zigzag(&mut ctrl_cursor, &mut ctrl_consumed, header.ctrl_len)?;
                let len = read_uleb128(&mut ctrl_cursor, &mut ctrl_consumed, header.ctrl_len)?;
                if len == 0 {
                    return Err(DeployError::InvalidBundle {
                        message: "zero-length OP_COPY rejected".to_owned(),
                    });
                }
                let start_b = checked_seek_base_pos(base_pos, seek_delta, header.base_len)?;
                let end_b = checked_advance_within(start_b, len, header.base_len, "OP_COPY base")?;
                let _ = checked_advance_within(
                    out.len() as u64,
                    len,
                    header.target_len,
                    "OP_COPY output",
                )?;
                let src = &base[start_b as usize..end_b as usize];
                out.extend_from_slice(src);
                out_hasher.update(src);
                base_pos = end_b;
            }
            OP_DIFF => {
                let seek_delta =
                    read_sleb_zigzag(&mut ctrl_cursor, &mut ctrl_consumed, header.ctrl_len)?;
                let len = read_uleb128(&mut ctrl_cursor, &mut ctrl_consumed, header.ctrl_len)?;
                if len == 0 {
                    return Err(DeployError::InvalidBundle {
                        message: "zero-length OP_DIFF rejected".to_owned(),
                    });
                }
                let start_b = checked_seek_base_pos(base_pos, seek_delta, header.base_len)?;
                let end_b = checked_advance_within(start_b, len, header.base_len, "OP_DIFF base")?;
                let end_d = checked_advance_within(diff_pos, len, header.diff_len, "OP_DIFF diff")?;
                let _ = checked_advance_within(
                    out.len() as u64,
                    len,
                    header.target_len,
                    "OP_DIFF output",
                )?;
                let b_part = &base[start_b as usize..end_b as usize];
                let d_part = &diff_slice[diff_pos as usize..end_d as usize];
                let out_start = out.len();
                out.reserve(len as usize);
                for (&bb, &db) in b_part.iter().zip(d_part.iter()) {
                    out.push(bb.wrapping_add(db));
                }
                out_hasher.update(&out[out_start..]);
                base_pos = end_b;
                diff_pos = end_d;
            }
            OP_EXTRA => {
                let len = read_uleb128(&mut ctrl_cursor, &mut ctrl_consumed, header.ctrl_len)?;
                if len == 0 {
                    return Err(DeployError::InvalidBundle {
                        message: "zero-length OP_EXTRA rejected".to_owned(),
                    });
                }
                let end_e =
                    checked_advance_within(extra_pos, len, header.extra_len, "OP_EXTRA extra")?;
                let _ = checked_advance_within(
                    out.len() as u64,
                    len,
                    header.target_len,
                    "OP_EXTRA output",
                )?;
                let src = &extra_slice[extra_pos as usize..end_e as usize];
                out.extend_from_slice(src);
                out_hasher.update(src);
                extra_pos = end_e;
            }
            other => {
                return Err(DeployError::InvalidBundle {
                    message: format!("unknown delta opcode {other:#x}"),
                });
            }
        }
    }

    if ctrl_consumed != header.ctrl_len {
        return Err(DeployError::InvalidBundle {
            message: "trailing unconsumed bytes in delta ctrl stream".to_owned(),
        });
    }
    if diff_pos != header.diff_len {
        return Err(DeployError::InvalidBundle {
            message: "trailing unconsumed bytes in delta diff stream".to_owned(),
        });
    }
    if extra_pos != header.extra_len {
        return Err(DeployError::InvalidBundle {
            message: "trailing unconsumed bytes in delta extra stream".to_owned(),
        });
    }
    if out.len() as u64 != header.target_len {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta output length mismatch: expected {}, got {}",
                header.target_len,
                out.len()
            ),
        });
    }
    let actual_target_sha = out_hasher.finalize();
    if !bool::from(actual_target_sha.as_slice().ct_eq(&header.target_sha256)) {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta target sha256 mismatch: expected {}, got {}",
                header.target_sha256_hex(),
                hex_encode(actual_target_sha.as_slice())
            ),
        });
    }
    Ok(out)
}

/// Read-only bounded window over a pinned Unix `File` using positional `pread` (`read_exact_at`),
/// enabling simultaneous O(1)-RAM streaming of `ctrl`, `diff`, and `extra` sections from one fd.
struct PinnedFileSection<'a> {
    file: &'a File,
    offset: u64,
    remaining: u64,
}

impl<'a> PinnedFileSection<'a> {
    fn new(file: &'a File, offset: u64, len: u64) -> Self {
        Self {
            file,
            offset,
            remaining: len,
        }
    }
}

impl Read for PinnedFileSection<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = (self.remaining as usize).min(buf.len());
        loop {
            match self.file.read_at(&mut buf[..want], self.offset) {
                Ok(0) => return Ok(0),
                Ok(n) => {
                    self.offset = self.offset.saturating_add(n as u64);
                    self.remaining = self.remaining.saturating_sub(n as u64);
                    return Ok(n);
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

fn read_exact_at_retry(file: &File, mut buf: &mut [u8], mut offset: u64) -> DeployResult<()> {
    while !buf.is_empty() {
        match file.read_at(buf, offset) {
            Ok(0) => {
                return Err(DeployError::InvalidBundle {
                    message: "unexpected EOF reading file during delta patch apply".to_owned(),
                });
            }
            Ok(n) => {
                offset = offset.saturating_add(n as u64);
                buf = &mut buf[n..];
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(DeployError::Failed {
                    message: format!("failed positional read during delta patch apply: {err}"),
                });
            }
        }
    }
    Ok(())
}

fn hash_file_fd_bounded(file: &File, expected_len: u64) -> DeployResult<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut offset: u64 = 0;
    while offset < expected_len {
        let want = ((expected_len - offset) as usize).min(buf.len());
        read_exact_at_retry(file, &mut buf[..want], offset)?;
        hasher.update(&buf[..want]);
        offset += want as u64;
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(hasher.finalize().as_slice());
    Ok(digest)
}

/// Stream-apply a `MEGO-DELTA-v1` uncompressed patch file (`patch_path`) to a regular base file
/// (`base_path`), writing the reconstructed file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`) to
/// `output_path` with mode `mode`.
///
/// Uses O(1) RAM (~256 KiB buffers) regardless of binary size and verifies BOTH `base_sha256`
/// before patching AND `target_sha256` / `target_bytes` after patching (unlinking `output_path`
/// on any failure).
#[allow(clippy::too_many_arguments)]
pub fn apply_delta_patch_files(
    base_path: &Path,
    patch_path: &Path,
    output_path: &Path,
    expected_base_sha256: &str,
    expected_target_sha256: &str,
    expected_target_bytes: u64,
    mode: u32,
) -> DeployResult<u64> {
    if !is_valid_sha256(expected_base_sha256) || !is_valid_sha256(expected_target_sha256) {
        return Err(DeployError::InvalidBundle {
            message: "invalid expected SHA-256 digest for delta patch application".to_owned(),
        });
    }
    let base_file = open_readonly_safe(base_path).map_err(|err| DeployError::InvalidBundle {
        message: format!(
            "cannot safely open delta base {}: {err}",
            base_path.display()
        ),
    })?;
    let base_stat = fstat(base_file.as_raw_fd()).map_err(|err| DeployError::InvalidBundle {
        message: format!("cannot stat delta base {}: {err}", base_path.display()),
    })?;
    let base_file_len = u64::try_from(base_stat.st_size).unwrap_or(0);

    let patch_file = open_readonly_safe(patch_path).map_err(|err| DeployError::InvalidBundle {
        message: format!(
            "cannot safely open delta patch {}: {err}",
            patch_path.display()
        ),
    })?;
    let patch_stat = fstat(patch_file.as_raw_fd()).map_err(|err| DeployError::InvalidBundle {
        message: format!("cannot stat delta patch {}: {err}", patch_path.display()),
    })?;
    let patch_file_len = u64::try_from(patch_stat.st_size).unwrap_or(0);
    if patch_file_len < DELTA_PATCH_HEADER_LEN as u64 || patch_file_len > MAX_DELTA_PATCH_RAW_BYTES
    {
        return Err(DeployError::InvalidBundle {
            message: format!("delta patch file size {patch_file_len} out of bounds"),
        });
    }

    let mut header_raw = [0u8; DELTA_PATCH_HEADER_LEN];
    read_exact_at_retry(&patch_file, &mut header_raw, 0)?;
    let header = parse_delta_patch_header(&header_raw)?;
    let declared_total = header.total_patch_bytes()?;
    if patch_file_len != declared_total {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta patch file length mismatch: actual {patch_file_len} != declared {declared_total}"
            ),
        });
    }
    if header.base_len != base_file_len {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta base file size mismatch: patch expects {}, base file has {base_file_len}",
                header.base_len
            ),
        });
    }
    if header.target_len != expected_target_bytes {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta target size mismatch: patch declares {}, manifest expects {expected_target_bytes}",
                header.target_len
            ),
        });
    }
    let header_base_hex = header.base_sha256_hex();
    if !bool::from(
        header_base_hex
            .as_bytes()
            .ct_eq(expected_base_sha256.as_bytes()),
    ) {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta patch base_sha256 {header_base_hex} != manifest {expected_base_sha256}"
            ),
        });
    }
    let header_target_hex = header.target_sha256_hex();
    if !bool::from(
        header_target_hex
            .as_bytes()
            .ct_eq(expected_target_sha256.as_bytes()),
    ) {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta patch target_sha256 {header_target_hex} != manifest {expected_target_sha256}"
            ),
        });
    }

    // Verify exact base file SHA-256 BEFORE creating output file or running patch ops.
    let actual_base_digest = hash_file_fd_bounded(&base_file, base_file_len)?;
    if !bool::from(actual_base_digest.as_slice().ct_eq(&header.base_sha256)) {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta base file sha256 mismatch: expected {expected_base_sha256}, got {}",
                hex_encode(&actual_base_digest)
            ),
        });
    }

    let out_file = create_exclusive_file_nofollow(output_path, 0o600)?;
    let apply_res = (|| -> DeployResult<u64> {
        let mut writer = BufWriter::with_capacity(STREAM_CHUNK_BYTES, out_file);
        let ctrl_offset = DELTA_PATCH_HEADER_LEN as u64;
        let diff_offset = ctrl_offset + header.ctrl_len;
        let extra_offset = diff_offset + header.diff_len;

        let mut ctrl_reader = BufReader::with_capacity(
            STREAM_CHUNK_BYTES,
            PinnedFileSection::new(&patch_file, ctrl_offset, header.ctrl_len),
        );
        let mut ctrl_consumed: u64 = 0;
        let mut diff_pos: u64 = 0;
        let mut extra_pos: u64 = 0;
        let mut base_pos: u64 = 0;
        let mut out_written: u64 = 0;
        let mut out_hasher = Sha256::new();

        let mut base_buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut aux_buf = vec![0u8; STREAM_CHUNK_BYTES];

        for _ in 0..header.op_count {
            if ctrl_consumed >= header.ctrl_len {
                return Err(DeployError::InvalidBundle {
                    message: "unexpected EOF in delta ctrl stream".to_owned(),
                });
            }
            let mut tag = [0u8; 1];
            ctrl_reader
                .read_exact(&mut tag)
                .map_err(|err| DeployError::InvalidBundle {
                    message: format!("failed reading delta opcode: {err}"),
                })?;
            ctrl_consumed += 1;

            match tag[0] {
                OP_COPY => {
                    let seek_delta =
                        read_sleb_zigzag(&mut ctrl_reader, &mut ctrl_consumed, header.ctrl_len)?;
                    let len = read_uleb128(&mut ctrl_reader, &mut ctrl_consumed, header.ctrl_len)?;
                    if len == 0 {
                        return Err(DeployError::InvalidBundle {
                            message: "zero-length OP_COPY rejected".to_owned(),
                        });
                    }
                    let start_b = checked_seek_base_pos(base_pos, seek_delta, header.base_len)?;
                    let end_b =
                        checked_advance_within(start_b, len, header.base_len, "OP_COPY base")?;
                    let next_out = checked_advance_within(
                        out_written,
                        len,
                        header.target_len,
                        "OP_COPY output",
                    )?;
                    let mut rem = len;
                    let mut cur_b = start_b;
                    while rem > 0 {
                        let step = (rem as usize).min(base_buf.len());
                        read_exact_at_retry(&base_file, &mut base_buf[..step], cur_b)?;
                        out_hasher.update(&base_buf[..step]);
                        writer
                            .write_all(&base_buf[..step])
                            .map_err(|err| DeployError::Failed {
                                message: format!("failed writing patched output: {err}"),
                            })?;
                        cur_b += step as u64;
                        rem -= step as u64;
                    }
                    base_pos = end_b;
                    out_written = next_out;
                }
                OP_DIFF => {
                    let seek_delta =
                        read_sleb_zigzag(&mut ctrl_reader, &mut ctrl_consumed, header.ctrl_len)?;
                    let len = read_uleb128(&mut ctrl_reader, &mut ctrl_consumed, header.ctrl_len)?;
                    if len == 0 {
                        return Err(DeployError::InvalidBundle {
                            message: "zero-length OP_DIFF rejected".to_owned(),
                        });
                    }
                    let start_b = checked_seek_base_pos(base_pos, seek_delta, header.base_len)?;
                    let end_b =
                        checked_advance_within(start_b, len, header.base_len, "OP_DIFF base")?;
                    let end_d =
                        checked_advance_within(diff_pos, len, header.diff_len, "OP_DIFF diff")?;
                    let next_out = checked_advance_within(
                        out_written,
                        len,
                        header.target_len,
                        "OP_DIFF output",
                    )?;
                    let mut rem = len;
                    let mut cur_b = start_b;
                    let mut cur_d = diff_offset + diff_pos;
                    while rem > 0 {
                        let step = (rem as usize).min(base_buf.len());
                        read_exact_at_retry(&base_file, &mut base_buf[..step], cur_b)?;
                        read_exact_at_retry(&patch_file, &mut aux_buf[..step], cur_d)?;
                        for (b_slot, &d_val) in
                            base_buf[..step].iter_mut().zip(aux_buf[..step].iter())
                        {
                            *b_slot = b_slot.wrapping_add(d_val);
                        }
                        out_hasher.update(&base_buf[..step]);
                        writer
                            .write_all(&base_buf[..step])
                            .map_err(|err| DeployError::Failed {
                                message: format!("failed writing patched output: {err}"),
                            })?;
                        cur_b += step as u64;
                        cur_d += step as u64;
                        rem -= step as u64;
                    }
                    base_pos = end_b;
                    diff_pos = end_d;
                    out_written = next_out;
                }
                OP_EXTRA => {
                    let len = read_uleb128(&mut ctrl_reader, &mut ctrl_consumed, header.ctrl_len)?;
                    if len == 0 {
                        return Err(DeployError::InvalidBundle {
                            message: "zero-length OP_EXTRA rejected".to_owned(),
                        });
                    }
                    let end_e =
                        checked_advance_within(extra_pos, len, header.extra_len, "OP_EXTRA extra")?;
                    let next_out = checked_advance_within(
                        out_written,
                        len,
                        header.target_len,
                        "OP_EXTRA output",
                    )?;
                    let mut rem = len;
                    let mut cur_e = extra_offset + extra_pos;
                    while rem > 0 {
                        let step = (rem as usize).min(aux_buf.len());
                        read_exact_at_retry(&patch_file, &mut aux_buf[..step], cur_e)?;
                        out_hasher.update(&aux_buf[..step]);
                        writer
                            .write_all(&aux_buf[..step])
                            .map_err(|err| DeployError::Failed {
                                message: format!("failed writing patched output: {err}"),
                            })?;
                        cur_e += step as u64;
                        rem -= step as u64;
                    }
                    extra_pos = end_e;
                    out_written = next_out;
                }
                other => {
                    return Err(DeployError::InvalidBundle {
                        message: format!("unknown delta opcode {other:#x}"),
                    });
                }
            }
        }

        if ctrl_consumed != header.ctrl_len {
            return Err(DeployError::InvalidBundle {
                message: "trailing unconsumed bytes in delta ctrl stream".to_owned(),
            });
        }
        if diff_pos != header.diff_len {
            return Err(DeployError::InvalidBundle {
                message: "trailing unconsumed bytes in delta diff stream".to_owned(),
            });
        }
        if extra_pos != header.extra_len {
            return Err(DeployError::InvalidBundle {
                message: "trailing unconsumed bytes in delta extra stream".to_owned(),
            });
        }
        if out_written != header.target_len {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "delta output length mismatch: expected {}, got {out_written}",
                    header.target_len
                ),
            });
        }

        let actual_target_digest = out_hasher.finalize();
        if !bool::from(actual_target_digest.as_slice().ct_eq(&header.target_sha256)) {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "delta target sha256 mismatch: expected {expected_target_sha256}, got {}",
                    hex_encode(actual_target_digest.as_slice())
                ),
            });
        }

        writer.flush().map_err(|err| DeployError::Failed {
            message: format!("failed flushing patched output: {err}"),
        })?;
        let inner_file = writer.into_inner().map_err(|err| DeployError::Failed {
            message: format!("failed finalizing patched output buffer: {}", err.error()),
        })?;
        inner_file
            .set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|err| DeployError::Failed {
                message: format!("failed setting permissions on patched output: {err}"),
            })?;
        Ok(out_written)
    })();

    if apply_res.is_err() {
        let _ = fs::remove_file(output_path);
    }
    apply_res
}

// ---------------------------------------------------------------------------
// Detached Ed25519-Signed `delta.json` + `delta.json.sig` Verification
// ---------------------------------------------------------------------------

/// Derive `(delta.json, delta.json.sig)` HTTPS URLs strictly from the directory of
/// `manifest.bundle.url` on the exact same HTTPS origin (rejecting query/fragment/cross-origin).
pub fn delta_manifest_urls_for_bundle(bundle_url: &str) -> DeployResult<(String, String)> {
    let expected_origin = validate_https_url(bundle_url)?;
    if bundle_url.contains('?') || bundle_url.contains('#') {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "bundle URL must not contain query or fragment components: {bundle_url}"
            ),
        });
    }
    let after_scheme = &bundle_url["https://".len()..];
    let Some(first_slash_rel) = after_scheme.find('/') else {
        return Err(DeployError::InvalidBundle {
            message: format!("bundle URL missing path component: {bundle_url}"),
        });
    };
    let first_slash = "https://".len() + first_slash_rel;
    let Some(last_slash) = bundle_url.rfind('/') else {
        return Err(DeployError::InvalidBundle {
            message: format!("bundle URL missing directory separator: {bundle_url}"),
        });
    };
    if last_slash < first_slash {
        return Err(DeployError::InvalidBundle {
            message: format!("bundle URL has invalid directory path: {bundle_url}"),
        });
    }
    let dir_prefix = &bundle_url[..last_slash];
    let delta_url = format!("{dir_prefix}/{DELTA_MANIFEST_FILENAME}");
    let sig_url = format!("{dir_prefix}/{DELTA_MANIFEST_SIGNATURE_FILENAME}");
    if validate_https_url(&delta_url)? != expected_origin
        || validate_https_url(&sig_url)? != expected_origin
    {
        return Err(DeployError::InvalidBundle {
            message: "derived delta manifest URLs do not match bundle origin".to_owned(),
        });
    }
    Ok((delta_url, sig_url))
}

fn build_delta_manifest_signing_payload(channel: &str, raw_delta: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        DELTA_MANIFEST_SIGNATURE_DOMAIN.len() + channel.len() + 1 + raw_delta.len(),
    );
    msg.extend_from_slice(DELTA_MANIFEST_SIGNATURE_DOMAIN);
    msg.extend_from_slice(channel.as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(raw_delta);
    msg
}

/// Sign exact `delta.json` bytes bound to `channel` under domain
/// `b"miro-ego.rdk-x5-delta-manifest.v1\n"`, returning the 128-char lowercase hex signature.
pub fn sign_delta_release_manifest_with_seed(
    delta_bytes: &[u8],
    channel: &str,
    seed: &[u8; 32],
) -> String {
    let msg = build_delta_manifest_signing_payload(channel, delta_bytes);
    match Ed25519KeyPair::from_seed_unchecked(seed) {
        Ok(kp) => hex_encode(kp.sign(&msg).as_ref()),
        Err(_) => String::new(),
    }
}

/// Verify detached Ed25519 signature (`delta.json.sig`) over
/// `b"miro-ego.rdk-x5-delta-manifest.v1\n" || channel || b"\n" || raw_delta` against
/// `trusted_pubkey`.
pub fn verify_delta_release_manifest_signature(
    raw_delta: &[u8],
    raw_sig: &[u8],
    channel: &str,
    trusted_pubkey: &[u8; 32],
) -> DeployResult<()> {
    validate_release_channel(channel)?;
    if raw_delta.is_empty() || raw_delta.len() > MAX_DELTA_MANIFEST_BYTES {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta manifest size {} out of bounds (1..={MAX_DELTA_MANIFEST_BYTES})",
                raw_delta.len()
            ),
        });
    }
    if raw_sig.is_empty() || raw_sig.len() > MAX_SIGNATURE_FILE_BYTES {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "{DELTA_MANIFEST_SIGNATURE_FILENAME} size {} out of bounds (1..={MAX_SIGNATURE_FILE_BYTES})",
                raw_sig.len()
            ),
        });
    }
    let signature_bytes = decode_signature_hex_strict(raw_sig, DELTA_MANIFEST_SIGNATURE_FILENAME)?;
    let signed_message = build_delta_manifest_signing_payload(channel, raw_delta);
    let verifier = UnparsedPublicKey::new(&ED25519, trusted_pubkey);
    verifier
        .verify(&signed_message, &signature_bytes)
        .map_err(|_| DeployError::InvalidBundle {
            message: format!(
                "{DELTA_MANIFEST_SIGNATURE_FILENAME} Ed25519 signature verification failed for channel {channel:?}"
            ),
        })
}

fn validate_same_origin_object_url(
    url: &str,
    expected_origin: &str,
    label: &str,
) -> DeployResult<()> {
    if url.contains('?') || url.contains('#') {
        return Err(DeployError::InvalidBundle {
            message: format!("{label} URL must not contain query or fragment: {url}"),
        });
    }
    let actual_origin = validate_https_url(url)?;
    if actual_origin != expected_origin {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "{label} URL origin {actual_origin:?} does not match bundle origin {expected_origin:?}"
            ),
        });
    }
    Ok(())
}

fn validate_sha256sums_matches_bundle(
    sha256sums_text: &str,
    manifest_sha256: &str,
    expected_files: &HashMap<&str, &str>,
) -> DeployResult<()> {
    if sha256sums_text.is_empty() || sha256sums_text.len() > MAX_SHA256SUMS_BYTES {
        return Err(DeployError::InvalidBundle {
            message: "delta sha256sums size out of bounds".to_owned(),
        });
    }
    let mut parsed: HashMap<&str, &str> = HashMap::new();
    for line in sha256sums_text.lines() {
        let Some((digest_hex, rel)) = line.split_once("  ") else {
            return Err(DeployError::InvalidBundle {
                message: "malformed SHA256SUMS line in delta manifest".to_owned(),
            });
        };
        if !is_valid_sha256(digest_hex)
            || rel.is_empty()
            || parsed.insert(rel, digest_hex).is_some()
        {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "invalid or duplicate SHA256SUMS entry in delta manifest: {rel:?}"
                ),
            });
        }
    }
    if parsed.get("bundle.json").copied() != Some(manifest_sha256) {
        return Err(DeployError::InvalidBundle {
            message: "delta sha256sums bundle.json digest mismatch".to_owned(),
        });
    }
    if parsed.len() != expected_files.len() + 1 {
        return Err(DeployError::InvalidBundle {
            message: "delta sha256sums file set does not match signed bundle.json".to_owned(),
        });
    }
    for (rel, expected_sha) in expected_files {
        if parsed.get(rel).copied() != Some(*expected_sha) {
            return Err(DeployError::InvalidBundle {
                message: format!("delta sha256sums mismatch for {rel:?}"),
            });
        }
    }
    Ok(())
}

/// Parse and strictly cross-validate a signature-verified `delta.json` against the verified
/// `latest.json` (`remote_manifest`) and `trusted_pubkey`.
pub fn parse_and_validate_delta_manifest(
    raw: &[u8],
    remote_manifest: &RemoteReleaseManifest,
    trusted_pubkey: &[u8; 32],
) -> DeployResult<(DeltaReleaseManifest, BundleManifest)> {
    if raw.is_empty() || raw.len() > MAX_DELTA_MANIFEST_BYTES {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta manifest size {} out of bounds (1..={MAX_DELTA_MANIFEST_BYTES})",
                raw.len()
            ),
        });
    }
    let expected_origin = validate_https_url(&remote_manifest.bundle.url)?;
    let value = parse_strict_json_value(raw, 16).map_err(|err| DeployError::InvalidBundle {
        message: format!("invalid delta manifest JSON: {err}"),
    })?;
    let delta: DeltaReleaseManifest =
        serde_json::from_value(value).map_err(|err| DeployError::InvalidBundle {
            message: format!("delta manifest schema mismatch: {err}"),
        })?;

    if delta.schema != DELTA_MANIFEST_SCHEMA {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta manifest schema must be {DELTA_MANIFEST_SCHEMA}, got {:?}",
                delta.schema
            ),
        });
    }
    if delta.platform != TARGET_PLATFORM {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta manifest platform must be {TARGET_PLATFORM}, got {:?}",
                delta.platform
            ),
        });
    }
    if delta.target_version != remote_manifest.version {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta target_version {:?} != latest.json version {:?}",
                delta.target_version, remote_manifest.version
            ),
        });
    }
    validate_commit_sha(&delta.target_commit)?;
    if delta.target_commit != remote_manifest.commit {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta target_commit {} != latest.json commit {}",
                delta.target_commit, remote_manifest.commit
            ),
        });
    }
    if delta.bundle_bytes != remote_manifest.bundle.bytes
        || !bool::from(
            delta
                .bundle_sha256
                .as_bytes()
                .ct_eq(remote_manifest.bundle.sha256.as_bytes()),
        )
    {
        return Err(DeployError::InvalidBundle {
            message:
                "delta manifest bundle_bytes/bundle_sha256 does not match verified latest.json"
                    .to_owned(),
        });
    }
    let trusted_pubkey_hex = hex_encode(trusted_pubkey);
    if !bool::from(
        delta
            .public_key_hex
            .as_bytes()
            .ct_eq(trusted_pubkey_hex.as_bytes()),
    ) {
        return Err(DeployError::InvalidBundle {
            message: "delta manifest public_key_hex does not match trusted release key".to_owned(),
        });
    }
    if delta.bundle_json.len() > MAX_MANIFEST_BYTES
        || delta.bundle_json_sig.len() > MAX_SIGNATURE_FILE_BYTES
    {
        return Err(DeployError::InvalidBundle {
            message: "embedded bundle metadata in delta manifest exceeds size cap".to_owned(),
        });
    }

    // Verify embedded `bundle.json` + `bundle.json.sig` against trusted key right now.
    let (bundle_manifest, actual_manifest_sha) = verify_bundle_manifest_bytes(
        delta.bundle_json.as_bytes(),
        delta.bundle_json_sig.as_bytes(),
        trusted_pubkey,
    )?;
    if !bool::from(
        actual_manifest_sha
            .as_bytes()
            .ct_eq(delta.bundle_manifest_sha256.as_bytes()),
    ) {
        return Err(DeployError::InvalidBundle {
            message: "delta bundle_manifest_sha256 does not match embedded bundle.json".to_owned(),
        });
    }
    if let Some(ref latest_manifest_sha) = remote_manifest.manifest_sha256
        && !bool::from(
            actual_manifest_sha
                .as_bytes()
                .ct_eq(latest_manifest_sha.as_bytes()),
        )
    {
        return Err(DeployError::InvalidBundle {
            message: "delta bundle_manifest_sha256 does not match latest.json manifest_sha256"
                .to_owned(),
        });
    }
    if bundle_manifest.version != delta.target_version
        || bundle_manifest.commit != delta.target_commit
    {
        return Err(DeployError::InvalidBundle {
            message: "embedded bundle.json version/commit does not match delta manifest".to_owned(),
        });
    }

    // Build expected bundle file table from signed `bundle.json`.
    let mut bundle_entries: HashMap<&str, (u64, &str, bool)> = HashMap::new();
    let mut seen_bins: HashSet<&str> = HashSet::new();
    let mut total_uncompressed: u64 = 0;
    for entry in &bundle_manifest.binaries {
        let _ = validate_bundle_relative_path(&entry.path)?;
        if !entry.path.starts_with("bin/") {
            return Err(DeployError::InvalidBundle {
                message: format!("binary entry must live under bin/: {}", entry.path),
            });
        }
        if entry.bytes == 0 || entry.bytes > MAX_BINARY_BYTES || !is_valid_sha256(&entry.sha256) {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "invalid binary entry metadata in embedded bundle.json: {}",
                    entry.path
                ),
            });
        }
        if bundle_entries
            .insert(
                entry.path.as_str(),
                (entry.bytes, entry.sha256.as_str(), entry.executable),
            )
            .is_some()
        {
            return Err(DeployError::InvalidBundle {
                message: format!("duplicate path in embedded bundle.json: {}", entry.path),
            });
        }
        seen_bins.insert(entry.path.as_str());
        total_uncompressed = total_uncompressed.checked_add(entry.bytes).ok_or_else(|| {
            DeployError::InvalidBundle {
                message: "bundle total byte length overflow".to_owned(),
            }
        })?;
    }
    for required in REQUIRED_BINARIES {
        if !seen_bins.contains(required) {
            return Err(DeployError::InvalidBundle {
                message: format!("embedded bundle.json missing required binary: {required}"),
            });
        }
    }
    for entry in &bundle_manifest.assets {
        let _ = validate_bundle_relative_path(&entry.path)?;
        if !is_allowed_bundle_asset_path(&entry.path) {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "disallowed asset path in embedded bundle.json: {}",
                    entry.path
                ),
            });
        }
        if entry.bytes == 0 || entry.bytes > MAX_BINARY_BYTES || !is_valid_sha256(&entry.sha256) {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "invalid asset entry metadata in embedded bundle.json: {}",
                    entry.path
                ),
            });
        }
        if bundle_entries
            .insert(
                entry.path.as_str(),
                (entry.bytes, entry.sha256.as_str(), entry.executable),
            )
            .is_some()
        {
            return Err(DeployError::InvalidBundle {
                message: format!("duplicate path in embedded bundle.json: {}", entry.path),
            });
        }
        total_uncompressed = total_uncompressed.checked_add(entry.bytes).ok_or_else(|| {
            DeployError::InvalidBundle {
                message: "bundle total byte length overflow".to_owned(),
            }
        })?;
    }
    if total_uncompressed > MAX_TOTAL_BUNDLE_BYTES {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta total bundle size {total_uncompressed} exceeds cap {MAX_TOTAL_BUNDLE_BYTES}"
            ),
        });
    }

    let sums_map: HashMap<&str, &str> = bundle_entries
        .iter()
        .map(|(&k, &(_, sha, _))| (k, sha))
        .collect();
    validate_sha256sums_matches_bundle(&delta.sha256sums, &actual_manifest_sha, &sums_map)?;

    // Validate `delta.files` has exact 1-to-1 parity with signed `bundle.json`.
    if delta.files.len() != bundle_entries.len() {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta files count {} != bundle.json entry count {}",
                delta.files.len(),
                bundle_entries.len()
            ),
        });
    }
    let mut seen_delta_files: HashSet<&str> = HashSet::with_capacity(delta.files.len());
    for file in &delta.files {
        let _ = validate_bundle_relative_path(&file.path)?;
        if !seen_delta_files.insert(file.path.as_str()) {
            return Err(DeployError::InvalidBundle {
                message: format!("duplicate file entry in delta.json: {}", file.path),
            });
        }
        let Some(&(exp_bytes, exp_sha, exp_exec)) = bundle_entries.get(file.path.as_str()) else {
            return Err(DeployError::InvalidBundle {
                message: format!("undeclared file entry in delta.json: {}", file.path),
            });
        };
        if file.bytes != exp_bytes
            || file.sha256 != exp_sha
            || file.executable != exp_exec
            || file.object.bytes == 0
            || file.object.bytes > MAX_BINARY_BYTES
            || !is_valid_sha256(&file.object.sha256)
        {
            return Err(DeployError::InvalidBundle {
                message: format!("delta file entry metadata mismatch for {}", file.path),
            });
        }
        validate_same_origin_object_url(&file.object.url, &expected_origin, "CAS object")?;
    }

    if delta.deltas.len() > MAX_DELTA_ENTRIES {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "delta patch entry count {} exceeds cap {MAX_DELTA_ENTRIES}",
                delta.deltas.len()
            ),
        });
    }
    for patch_entry in &delta.deltas {
        let _ = validate_bundle_relative_path(&patch_entry.path)?;
        let Some(&(exp_bytes, exp_sha, _)) = bundle_entries.get(patch_entry.path.as_str()) else {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "delta patch references undeclared file path: {}",
                    patch_entry.path
                ),
            });
        };
        if patch_entry.base_version.is_empty()
            || patch_entry.base_version.len() > 64
            || patch_entry
                .base_version
                .bytes()
                .any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(DeployError::InvalidBundle {
                message: "delta patch has invalid base_version".to_owned(),
            });
        }
        validate_commit_sha(&patch_entry.base_commit)?;
        if patch_entry.base_bytes == 0
            || patch_entry.base_bytes > MAX_BINARY_BYTES
            || !is_valid_sha256(&patch_entry.base_sha256)
        {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "delta patch has invalid base metadata for {}",
                    patch_entry.path
                ),
            });
        }
        if patch_entry.target_bytes != exp_bytes || patch_entry.target_sha256 != exp_sha {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "delta patch target metadata mismatch for {}",
                    patch_entry.path
                ),
            });
        }
        if patch_entry.patch_format != DELTA_PATCH_FORMAT {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "unsupported delta patch_format {:?} (expected {DELTA_PATCH_FORMAT})",
                    patch_entry.patch_format
                ),
            });
        }
        if patch_entry.patch_raw_bytes < DELTA_PATCH_HEADER_LEN as u64
            || patch_entry.patch_raw_bytes > MAX_DELTA_PATCH_RAW_BYTES
            || !is_valid_sha256(&patch_entry.patch_raw_sha256)
        {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "delta patch raw metadata out of bounds for {}",
                    patch_entry.path
                ),
            });
        }
        if patch_entry.patch.bytes == 0
            || patch_entry.patch.bytes > MAX_DELTA_PATCH_COMPRESSED_BYTES
            || !is_valid_sha256(&patch_entry.patch.sha256)
        {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "delta patch compressed metadata out of bounds for {}",
                    patch_entry.path
                ),
            });
        }
        validate_same_origin_object_url(&patch_entry.patch.url, &expected_origin, "delta patch")?;
    }

    // Sanity check `bundle_json_sig` filename reference is kept consistent.
    let _ = BUNDLE_SIGNATURE_FILENAME;

    Ok((delta, bundle_manifest))
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;

    pub(crate) enum TestDeltaOp<'a> {
        Copy { base_offset: u64, len: u64 },
        Diff { base_offset: u64, diff: &'a [u8] },
        Extra(&'a [u8]),
    }

    fn encode_uleb128(mut value: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                b |= 0x80;
            }
            out.push(b);
            if value == 0 {
                break;
            }
        }
    }

    fn encode_sleb_zigzag(value: i64, out: &mut Vec<u8>) {
        let zz = ((value << 1) ^ (value >> 63)) as u64;
        encode_uleb128(zz, out);
    }

    pub(crate) fn encode_patch(base: &[u8], target: &[u8], ops: &[TestDeltaOp<'_>]) -> Vec<u8> {
        let mut ctrl = Vec::new();
        let mut diff = Vec::new();
        let mut extra = Vec::new();
        let mut base_pos: u64 = 0;

        for op in ops {
            match op {
                TestDeltaOp::Copy { base_offset, len } => {
                    let delta = (*base_offset as i128 - base_pos as i128) as i64;
                    ctrl.push(OP_COPY);
                    encode_sleb_zigzag(delta, &mut ctrl);
                    encode_uleb128(*len, &mut ctrl);
                    base_pos = base_offset + len;
                }
                TestDeltaOp::Diff {
                    base_offset,
                    diff: bytes,
                } => {
                    let delta = (*base_offset as i128 - base_pos as i128) as i64;
                    ctrl.push(OP_DIFF);
                    encode_sleb_zigzag(delta, &mut ctrl);
                    encode_uleb128(bytes.len() as u64, &mut ctrl);
                    diff.extend_from_slice(bytes);
                    base_pos = base_offset + bytes.len() as u64;
                }
                TestDeltaOp::Extra(bytes) => {
                    ctrl.push(OP_EXTRA);
                    encode_uleb128(bytes.len() as u64, &mut ctrl);
                    extra.extend_from_slice(bytes);
                }
            }
        }

        let base_sha = Sha256::digest(base);
        let target_sha = Sha256::digest(target);
        let mut out =
            Vec::with_capacity(DELTA_PATCH_HEADER_LEN + ctrl.len() + diff.len() + extra.len());
        out.extend_from_slice(DELTA_PATCH_MAGIC);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(ops.len() as u32).to_le_bytes());
        out.extend_from_slice(&(base.len() as u64).to_le_bytes());
        out.extend_from_slice(&(target.len() as u64).to_le_bytes());
        out.extend_from_slice(base_sha.as_slice());
        out.extend_from_slice(target_sha.as_slice());
        out.extend_from_slice(&(ctrl.len() as u64).to_le_bytes());
        out.extend_from_slice(&(diff.len() as u64).to_le_bytes());
        out.extend_from_slice(&(extra.len() as u64).to_le_bytes());
        out.extend_from_slice(&ctrl);
        out.extend_from_slice(&diff);
        out.extend_from_slice(&extra);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::{TestDeltaOp, encode_patch};
    use super::*;
    use crate::bundle::{
        BUNDLE_SCHEMA, BundleFileEntry, default_release_public_key, default_release_signing_seed,
        sign_bundle_manifest_with_seed,
    };
    use crate::ota::{RELEASE_MANIFEST_SCHEMA, RemoteBundleAsset};
    use miro_ego_core::ids::new_uuid_v4;

    #[test]
    fn delta_patch_roundtrip_copy_diff_extra_and_streaming_files() {
        // 1. Identical file (single OP_COPY).
        let base1 = b"ELF-header-and-code-region-identical-bytes-0123456789".to_vec();
        let patch1 = encode_patch(
            &base1,
            &base1,
            &[TestDeltaOp::Copy {
                base_offset: 0,
                len: base1.len() as u64,
            }],
        );
        assert_eq!(apply_delta_patch_bytes(&base1, &patch1).unwrap(), base1);

        // 2. Empty -> empty, empty -> extra, non-empty -> empty.
        let p_empty = encode_patch(b"", b"", &[]);
        assert_eq!(apply_delta_patch_bytes(b"", &p_empty).unwrap(), b"");

        let p_ins = encode_patch(
            b"",
            b"brand-new-payload",
            &[TestDeltaOp::Extra(b"brand-new-payload")],
        );
        assert_eq!(
            apply_delta_patch_bytes(b"", &p_ins).unwrap(),
            b"brand-new-payload"
        );

        let p_del = encode_patch(b"old-data", b"", &[]);
        assert_eq!(apply_delta_patch_bytes(b"old-data", &p_del).unwrap(), b"");

        // 3. Shifted ELF-like payload with COPY + DIFF (wrapping mod 256!) + EXTRA + backward seek!
        let mut base = vec![0u8; 200_000];
        for (i, slot) in base.iter_mut().enumerate() {
            *slot = ((i.wrapping_mul(31).wrapping_add(7)) & 0xff) as u8;
        }
        // Build target:
        // [0..70_000]: exact copy of base[0..70_000]
        // [70_000..74_096]: inserted new bytes (4096 bytes)
        // [74_096..154_096]: shifted base[70_000..150_000] with wrapping byte deltas every 64 bytes
        // [154_096..164_096]: backward-seek exact copy of base[10_000..20_000]
        let mut target = Vec::new();
        target.extend_from_slice(&base[0..70_000]);
        let inserted: Vec<u8> = (0..4096).map(|i| ((i * 13 + 3) & 0xff) as u8).collect();
        target.extend_from_slice(&inserted);
        let mut diff_bytes = vec![0u8; 80_000];
        for i in (0..80_000).step_by(64) {
            diff_bytes[i] = 0x20;
            diff_bytes[i + 1] = 0xfd; // tests wrapping u8 addition across 255 -> 0!
        }
        for (idx, &d) in diff_bytes.iter().enumerate() {
            target.push(base[70_000 + idx].wrapping_add(d));
        }
        target.extend_from_slice(&base[10_000..20_000]);

        let patch = encode_patch(
            &base,
            &target,
            &[
                TestDeltaOp::Copy {
                    base_offset: 0,
                    len: 70_000,
                },
                TestDeltaOp::Extra(&inserted),
                TestDeltaOp::Diff {
                    base_offset: 70_000,
                    diff: &diff_bytes,
                },
                TestDeltaOp::Copy {
                    base_offset: 10_000,
                    len: 10_000,
                },
            ],
        );
        assert_eq!(apply_delta_patch_bytes(&base, &patch).unwrap(), target);

        // 4. Streaming file-based applier produces exact byte-for-byte output & mode.
        let dir = std::env::temp_dir().join(format!("miro-ego-delta-stream-{}", new_uuid_v4()));
        fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("base.bin");
        let patch_path = dir.join("delta.patch");
        let out_path = dir.join("target.bin");
        fs::write(&base_path, &base).unwrap();
        fs::write(&patch_path, &patch).unwrap();
        let base_sha = hex_encode(Sha256::digest(&base).as_slice());
        let target_sha = hex_encode(Sha256::digest(&target).as_slice());
        let written = apply_delta_patch_files(
            &base_path,
            &patch_path,
            &out_path,
            &base_sha,
            &target_sha,
            target.len() as u64,
            0o755,
        )
        .unwrap();
        assert_eq!(written, target.len() as u64);
        assert_eq!(fs::read(&out_path).unwrap(), target);
        assert_eq!(
            fs::symlink_metadata(&out_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn delta_patch_rejects_corrupt_oob_wrong_base_and_tampered_target() {
        let base = b"0123456789abcdef0123456789abcdef".to_vec();
        let target = b"0123456789ABCDEF0123456789abcdef".to_vec();
        let diff: Vec<u8> = base
            .iter()
            .zip(target.iter())
            .map(|(&b, &t)| t.wrapping_sub(b))
            .collect();
        let valid_patch = encode_patch(
            &base,
            &target,
            &[TestDeltaOp::Diff {
                base_offset: 0,
                diff: &diff,
            }],
        );
        assert_eq!(
            apply_delta_patch_bytes(&base, &valid_patch).unwrap(),
            target
        );

        // 1. Wrong magic rejected.
        let mut bad_magic = valid_patch.clone();
        bad_magic[0] = b'X';
        assert!(apply_delta_patch_bytes(&base, &bad_magic).is_err());

        // 2. Non-zero flags rejected.
        let mut bad_flags = valid_patch.clone();
        bad_flags[8] = 1;
        assert!(apply_delta_patch_bytes(&base, &bad_flags).is_err());

        // 3. Oversized op_count (> MAX_DELTA_OPS) rejected.
        let mut bad_ops = valid_patch.clone();
        bad_ops[12..16].copy_from_slice(&(MAX_DELTA_OPS + 1).to_le_bytes());
        assert!(apply_delta_patch_bytes(&base, &bad_ops).is_err());

        // 4. Oversized target_len (> MAX_BINARY_BYTES) rejected.
        let mut bad_tlen = valid_patch.clone();
        bad_tlen[24..32].copy_from_slice(&(MAX_BINARY_BYTES + 1).to_le_bytes());
        assert!(apply_delta_patch_bytes(&base, &bad_tlen).is_err());

        // 5. Wrong base bytes (same length, different SHA-256) rejected.
        let mut wrong_base = base.clone();
        wrong_base[0] ^= 0x01;
        let err = apply_delta_patch_bytes(&wrong_base, &valid_patch).unwrap_err();
        assert!(
            err.to_string().contains("base sha256 mismatch"),
            "got: {err}"
        );

        // 6. Flipped diff byte fails target SHA-256 check!
        let mut flipped = valid_patch.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        let err_t = apply_delta_patch_bytes(&base, &flipped).unwrap_err();
        assert!(
            err_t.to_string().contains("target sha256 mismatch"),
            "got: {err_t}"
        );

        // 7. Trailing garbage byte rejected.
        let mut trailing = valid_patch.clone();
        trailing.push(0x00);
        assert!(apply_delta_patch_bytes(&base, &trailing).is_err());

        // 8. Out-of-bounds COPY base offset rejected.
        let oob_patch = encode_patch(
            &base,
            &target,
            &[TestDeltaOp::Copy {
                base_offset: 100,
                len: 32,
            }],
        );
        assert!(apply_delta_patch_bytes(&base, &oob_patch).is_err());

        // 9. File applier removes partial output on error.
        let dir = std::env::temp_dir().join(format!("miro-ego-delta-err-{}", new_uuid_v4()));
        fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("base.bin");
        let patch_path = dir.join("bad.patch");
        let out_path = dir.join("out.bin");
        fs::write(&base_path, &base).unwrap();
        fs::write(&patch_path, &flipped).unwrap();
        let base_sha = hex_encode(Sha256::digest(&base).as_slice());
        let target_sha = hex_encode(Sha256::digest(&target).as_slice());
        assert!(
            apply_delta_patch_files(
                &base_path,
                &patch_path,
                &out_path,
                &base_sha,
                &target_sha,
                target.len() as u64,
                0o644,
            )
            .is_err()
        );
        assert!(!out_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn delta_manifest_signature_domain_channel_and_cross_binding_checks() {
        let seed = default_release_signing_seed();
        let pubkey = default_release_public_key();
        let pubkey_hex = hex_encode(&pubkey);
        let commit = "7".repeat(40);
        let base_commit = "6".repeat(40);
        let bundle_sha = "a".repeat(64);
        let miro_sha = "1".repeat(64);
        let enc_sha = "2".repeat(64);
        let gz_miro_sha = "3".repeat(64);
        let gz_enc_sha = "4".repeat(64);
        let patch_raw_sha = "5".repeat(64);
        let patch_gz_sha = "8".repeat(64);

        let bundle_manifest = BundleManifest {
            schema: BUNDLE_SCHEMA.to_owned(),
            platform: TARGET_PLATFORM.to_owned(),
            version: "0.3.8".to_owned(),
            commit: commit.clone(),
            binaries: vec![
                BundleFileEntry {
                    path: "bin/miro-ego".to_owned(),
                    bytes: 4096,
                    sha256: miro_sha.clone(),
                    executable: true,
                },
                BundleFileEntry {
                    path: "bin/miro-ego-encoder".to_owned(),
                    bytes: 2048,
                    sha256: enc_sha.clone(),
                    executable: true,
                },
            ],
            assets: Vec::new(),
        };
        let bundle_json = format!(
            "{}\n",
            serde_json::to_string_pretty(&bundle_manifest).unwrap()
        );
        let bundle_json_sig = format!(
            "{}\n",
            sign_bundle_manifest_with_seed(bundle_json.as_bytes(), &seed)
        );
        let bundle_manifest_sha = hex_encode(Sha256::digest(bundle_json.as_bytes()).as_slice());
        let sha256sums = format!(
            "{miro_sha}  bin/miro-ego\n{enc_sha}  bin/miro-ego-encoder\n{bundle_manifest_sha}  bundle.json\n"
        );

        let remote = RemoteReleaseManifest {
            schema: RELEASE_MANIFEST_SCHEMA.to_owned(),
            platform: TARGET_PLATFORM.to_owned(),
            version: "0.3.8".to_owned(),
            commit: commit.clone(),
            release_notes: None,
            published_at: None,
            bundle: RemoteBundleAsset {
                url: format!(
                    "https://example.invalid/rdk-x5/releases/{commit}/{bundle_sha}.tar.gz"
                ),
                bytes: 9000,
                sha256: bundle_sha.clone(),
            },
            manifest_sha256: Some(bundle_manifest_sha.clone()),
            public_key_hex: Some(pubkey_hex.clone()),
        };

        let (delta_url, delta_sig_url) =
            delta_manifest_urls_for_bundle(&remote.bundle.url).unwrap();
        assert_eq!(
            delta_url,
            format!("https://example.invalid/rdk-x5/releases/{commit}/delta.json")
        );
        assert_eq!(
            delta_sig_url,
            format!("https://example.invalid/rdk-x5/releases/{commit}/delta.json.sig")
        );

        let delta_doc = DeltaReleaseManifest {
            schema: DELTA_MANIFEST_SCHEMA.to_owned(),
            platform: TARGET_PLATFORM.to_owned(),
            target_version: "0.3.8".to_owned(),
            target_commit: commit.clone(),
            bundle_bytes: 9000,
            bundle_sha256: bundle_sha.clone(),
            bundle_manifest_sha256: bundle_manifest_sha.clone(),
            public_key_hex: pubkey_hex.clone(),
            bundle_json,
            bundle_json_sig,
            sha256sums,
            files: vec![
                DeltaBundleFileEntry {
                    path: "bin/miro-ego".to_owned(),
                    bytes: 4096,
                    sha256: miro_sha.clone(),
                    executable: true,
                    object: RemoteDeltaObject {
                        url: format!("https://example.invalid/rdk-x5/cas/sha256/{gz_miro_sha}.gz"),
                        bytes: 2000,
                        sha256: gz_miro_sha,
                    },
                },
                DeltaBundleFileEntry {
                    path: "bin/miro-ego-encoder".to_owned(),
                    bytes: 2048,
                    sha256: enc_sha,
                    executable: true,
                    object: RemoteDeltaObject {
                        url: format!("https://example.invalid/rdk-x5/cas/sha256/{gz_enc_sha}.gz"),
                        bytes: 1000,
                        sha256: gz_enc_sha,
                    },
                },
            ],
            deltas: vec![DeltaPatchEntry {
                path: "bin/miro-ego".to_owned(),
                base_version: "0.3.7".to_owned(),
                base_commit,
                base_bytes: 4000,
                base_sha256: "9".repeat(64),
                target_bytes: 4096,
                target_sha256: miro_sha,
                patch_format: DELTA_PATCH_FORMAT.to_owned(),
                patch_raw_bytes: 512,
                patch_raw_sha256: patch_raw_sha,
                patch: RemoteDeltaObject {
                    url: format!(
                        "https://example.invalid/rdk-x5/releases/{commit}/deltas/{patch_gz_sha}.patch.gz"
                    ),
                    bytes: 256,
                    sha256: patch_gz_sha,
                },
            }],
        };

        let raw_delta = serde_json::to_vec_pretty(&delta_doc).unwrap();
        let prod_sig = format!(
            "{}\n",
            sign_delta_release_manifest_with_seed(&raw_delta, "production", &seed)
        )
        .into_bytes();
        let staging_sig = format!(
            "{}\n",
            sign_delta_release_manifest_with_seed(&raw_delta, "staging", &seed)
        )
        .into_bytes();

        // Valid signature + cross-binding succeeds.
        verify_delta_release_manifest_signature(&raw_delta, &prod_sig, "production", &pubkey)
            .unwrap();
        let (parsed, bm) = parse_and_validate_delta_manifest(&raw_delta, &remote, &pubkey).unwrap();
        assert_eq!(parsed.target_version, "0.3.8");
        assert_eq!(bm.commit, commit);

        // Cross-channel signature rejected.
        assert!(
            verify_delta_release_manifest_signature(
                &raw_delta,
                &staging_sig,
                "production",
                &pubkey
            )
            .is_err()
        );
        // latest.json domain signature cannot pass delta.json domain verification!
        let latest_domain_sig = format!(
            "{}\n",
            crate::ota::sign_remote_release_manifest_with_seed(&raw_delta, "production", &seed)
        )
        .into_bytes();
        assert!(
            verify_delta_release_manifest_signature(
                &raw_delta,
                &latest_domain_sig,
                "production",
                &pubkey
            )
            .is_err()
        );

        // Cross-origin CAS object URL rejected (SSRF protection).
        let mut ssrf_doc = delta_doc.clone();
        ssrf_doc.files[0].object.url = "https://evil.invalid/rdk-x5/cas/sha256/x.gz".to_owned();
        let ssrf_raw = serde_json::to_vec(&ssrf_doc).unwrap();
        assert!(parse_and_validate_delta_manifest(&ssrf_raw, &remote, &pubkey).is_err());

        // Mismatched latest.json bundle_sha256 rejected (anti-replay / binding).
        let mut mismatched_remote = remote.clone();
        mismatched_remote.bundle.sha256 = "f".repeat(64);
        assert!(
            parse_and_validate_delta_manifest(&raw_delta, &mismatched_remote, &pubkey).is_err()
        );
    }

    #[test]
    fn delta_patch_applies_python_delta_patch_py_golden_copy_diff_extra_vector() {
        // Exact MEGO-DELTA-v1 bytes produced by `scripts/delta_patch.py` exercising
        // OP_COPY, OP_EXTRA, and OP_DIFF in one patch (cross-language wire compatibility).
        let mut base = Vec::new();
        base.extend_from_slice(b"ELF_HDR_");
        for b in 0u8..=255 {
            base.push(b);
        }
        for _ in 0..16 {
            base.extend_from_slice(b"TAIL_SECTION_");
        }

        let mut target = Vec::new();
        target.extend_from_slice(b"ELF_HDR_");
        for b in 0u8..128 {
            target.push(b);
        }
        target.extend_from_slice(b"INSERTED_BLOCK!!");
        for (i, b) in (128u8..=255).enumerate() {
            if i % 16 == 0 {
                target.push(b.wrapping_add(5));
            } else {
                target.push(b);
            }
        }
        for _ in 0..16 {
            target.extend_from_slice(b"TAIL_SECTION_");
        }

        const GOLDEN_HEX: &str = concat!(
            "4d45474f444c54310000000004000000d801000000000000e801000000000000",
            "ba1540e31157d765fb3d21c20f1fc33084f71f6b8e04bdd4bbe6e2f0b6b27c12",
            "d32b0454ea2bcb68081c1e832bc3e69a52748ffd5a701c698cee657a6ecb9979",
            "0d00000000000000700000000000000011000000000000000100880103110202",
            "700100df01000000000000000000000000000000050000000000000000000000",
            "0000000005000000000000000000000000000000050000000000000000000000",
            "0000000005000000000000000000000000000000050000000000000000000000",
            "000000000500000000000000000000000000000005494e5345525445445f424c",
            "4f434b212185"
        );
        let patch: Vec<u8> = (0..GOLDEN_HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&GOLDEN_HEX[i..i + 2], 16).unwrap())
            .collect();

        let reconstructed = apply_delta_patch_bytes(&base, &patch).unwrap();
        assert_eq!(reconstructed, target);

        // Also test streaming file-to-file applier on the Python-generated patch.
        let root = std::env::temp_dir().join(format!("miro-ego-golden-delta-{}", new_uuid_v4()));
        fs::create_dir_all(&root).unwrap();
        let base_path = root.join("base.bin");
        let patch_path = root.join("patch.bin");
        let out_path = root.join("target.bin");
        fs::write(&base_path, &base).unwrap();
        fs::write(&patch_path, &patch).unwrap();
        let base_sha = hex_encode(Sha256::digest(&base).as_slice());
        let target_sha = hex_encode(Sha256::digest(&target).as_slice());
        let written = apply_delta_patch_files(
            &base_path,
            &patch_path,
            &out_path,
            &base_sha,
            &target_sha,
            target.len() as u64,
            0o644,
        )
        .unwrap();
        assert_eq!(written, target.len() as u64);
        assert_eq!(fs::read(&out_path).unwrap(), target);
        let _ = fs::remove_dir_all(&root);
    }
}
