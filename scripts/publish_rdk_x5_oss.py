#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["oss2==2.19.1"]
# ///
"""Prepare, verify, and publish a pure-native Miro-Ego RDK X5 bundle to Alibaba Cloud OSS."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.build_rdk_x5_bundle import (  # noqa: E402
    BUNDLE_SCHEMA,
    BUNDLE_SIG_DOMAIN,
    MAX_BINARY_BYTES,
    MAX_BUNDLE_FILES,
    MAX_TOTAL_BUNDLE_BYTES,
    MAX_VOICE_WAV_BYTES,
    MOCK_ENCODER_MARKER,
    REQUIRED_BINARIES,
    REQUIRED_DEPLOY_ASSETS,
    REQUIRED_VOICE_ASSETS,
    TARGET_PLATFORM,
    VOICE_STEM_RE,
    _is_executable_asset,
    default_public_key_hex,
    resolve_signing_seed,
    validate_aarch64_elf64,
    validate_pcm16_wav,
    validate_relative_path,
)
from scripts.delta_patch import (  # noqa: E402
    DELTA_PATCH_FORMAT,
    DELTA_PATCH_HEADER_LEN,
    MAX_DELTA_PATCH_RAW_BYTES,
    apply_delta_patch,
    compress_deterministic_gzip,
    generate_delta_patch,
    parse_delta_patch_header,
)
from scripts.release_version import VERSION as MIRO_EGO_VERSION_RE  # noqa: E402
from scripts.release_version import release_tag  # noqa: E402

BUNDLE_SIGNATURE_FILENAME = "bundle.json.sig"
RELEASE_MANIFEST_SIGNATURE_FILENAME = "latest.json.sig"
RELEASE_MANIFEST_SIG_DOMAIN = b"miro-ego.rdk-x5-release-manifest.v1\n"
DELTA_MANIFEST_SCHEMA = "miro-ego.rdk-x5-delta.v1"
DELTA_MANIFEST_FILENAME = "delta.json"
DELTA_MANIFEST_SIGNATURE_FILENAME = "delta.json.sig"
DELTA_MANIFEST_SIG_DOMAIN = b"miro-ego.rdk-x5-delta-manifest.v1\n"
DEFAULT_RELEASE_CHANNEL = "production"
RELEASE_CHANNEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}\Z")
RELEASE_SCHEMA = "miro-ego.rdk-x5-release.v1"
DEFAULT_CONFIG = ROOT / "deploy" / "oss-release.json"
SEMVER_RE = re.compile(r"([0-9]+)\.([0-9]+)\.([0-9]+)\Z")
COMMIT_RE = re.compile(r"[0-9a-f]{40}\Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
SIG_HEX_RE = re.compile(r"[0-9a-f]{128}\Z")
SHA256SUMS_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)\Z")
BUNDLE_MANIFEST_KEYS = frozenset({"schema", "platform", "version", "commit", "binaries", "assets"})
BUNDLE_ENTRY_KEYS = frozenset({"path", "bytes", "sha256", "executable"})
DELTA_MANIFEST_ALLOWED_KEYS = frozenset(
    {
        "schema",
        "platform",
        "target_version",
        "target_commit",
        "bundle_bytes",
        "bundle_sha256",
        "bundle_manifest_sha256",
        "public_key_hex",
        "bundle_json",
        "bundle_json_sig",
        "sha256sums",
        "files",
        "deltas",
    }
)
DELTA_OBJECT_ALLOWED_KEYS = frozenset({"url", "bytes", "sha256"})
DELTA_FILE_ALLOWED_KEYS = frozenset({"path", "bytes", "sha256", "executable", "object"})
DELTA_PATCH_ENTRY_ALLOWED_KEYS = frozenset(
    {
        "path",
        "base_version",
        "base_commit",
        "base_bytes",
        "base_sha256",
        "target_bytes",
        "target_sha256",
        "patch_format",
        "patch_raw_bytes",
        "patch_raw_sha256",
        "patch",
    }
)
MAX_DEPLOY_ASSET_BYTES = 1024 * 1024
MAX_MANIFEST_FILE_BYTES = 128 * 1024
MAX_DELTA_MANIFEST_FILE_BYTES = 512 * 1024
MAX_DELTA_ENTRIES = MAX_BUNDLE_FILES * 8
MAX_SIG_FILE_BYTES = 256
MAX_SHA256SUMS_FILE_BYTES = 256 * 1024
MAX_INSTALL_SCRIPT_BYTES = 512 * 1024
MAX_LOCK_FILE_BYTES = 2 * 1024 * 1024
DELTA_MIN_ASSET_BYTES = 1024


class PublishError(RuntimeError):
    """Secret-free controlled error raised during release verification or OSS publishing."""


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP or non-HTTPS redirects when fetching release metadata or verifying readback."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not resolved.startswith("https://"):
            raise urllib.error.URLError(f"Refusing non-HTTPS redirect target: {resolved!r}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


_HTTPS_OPENER = urllib.request.build_opener(_HttpsOnlyRedirectHandler())


def _urlopen_https(req: urllib.request.Request, *, timeout: int) -> Any:
    require_https_url(req.full_url)
    return _HTTPS_OPENER.open(req, timeout=timeout)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require_https_url(url: str) -> str:
    if not isinstance(url, str) or not url.startswith("https://"):
        raise ValueError(f"Release URL must use https://: {url!r}")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError(f"Release URL contains invalid characters: {url!r}")
    return url


def normalize_public_key_hex(public_key_hex: str) -> str:
    if not isinstance(public_key_hex, str):
        raise ValueError("public_key_hex must be a 64-character hex string")
    norm_pub = public_key_hex.strip().lower()
    if not SHA256_RE.fullmatch(norm_pub):
        raise ValueError("public_key_hex must be 64 lowercase hex characters")
    return norm_pub


def validate_release_channel(channel: str) -> str:
    if not isinstance(channel, str) or not RELEASE_CHANNEL_RE.fullmatch(channel):
        raise ValueError(
            f"Invalid release channel {channel!r} (expected ^[a-z0-9][a-z0-9._-]{{0,31}}$)"
        )
    return channel


def release_manifest_signing_payload(
    raw_latest_json: bytes, *, channel: str = DEFAULT_RELEASE_CHANNEL
) -> bytes:
    validated_channel = validate_release_channel(channel)
    return RELEASE_MANIFEST_SIG_DOMAIN + validated_channel.encode("ascii") + b"\n" + raw_latest_json


def sign_release_manifest_bytes(
    raw_latest_json: bytes,
    seed: bytes,
    *,
    channel: str = DEFAULT_RELEASE_CHANNEL,
) -> tuple[str, str]:
    """Sign detached ``latest.json.sig`` payload and return ``(sig_hex, public_key_hex)``."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if len(seed) != 32:
        raise ValueError("Ed25519 signing seed must be exactly 32 bytes")
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    public_key_hex = (
        private_key.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )
    payload = release_manifest_signing_payload(raw_latest_json, channel=channel)
    signature_hex = private_key.sign(payload).hex()
    return signature_hex, public_key_hex


def verify_release_manifest_signature(
    raw_latest_json: bytes,
    signature_hex: str,
    public_key_hex: str,
    *,
    channel: str = DEFAULT_RELEASE_CHANNEL,
) -> None:
    payload = release_manifest_signing_payload(raw_latest_json, channel=channel)
    _verify_ed25519_signature(
        public_key_hex,
        signature_hex,
        payload,
        label=RELEASE_MANIFEST_SIGNATURE_FILENAME,
    )


def delta_manifest_signing_payload(
    raw_delta_json: bytes, *, channel: str = DEFAULT_RELEASE_CHANNEL
) -> bytes:
    validated_channel = validate_release_channel(channel)
    return DELTA_MANIFEST_SIG_DOMAIN + validated_channel.encode("ascii") + b"\n" + raw_delta_json


def sign_delta_manifest_bytes(
    raw_delta_json: bytes,
    seed: bytes,
    *,
    channel: str = DEFAULT_RELEASE_CHANNEL,
) -> tuple[str, str]:
    """Sign detached ``delta.json.sig`` payload and return ``(sig_hex, public_key_hex)``."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if len(seed) != 32:
        raise ValueError("Ed25519 signing seed must be exactly 32 bytes")
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    public_key_hex = (
        private_key.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )
    payload = delta_manifest_signing_payload(raw_delta_json, channel=channel)
    signature_hex = private_key.sign(payload).hex()
    return signature_hex, public_key_hex


def verify_delta_manifest_signature(
    raw_delta_json: bytes,
    signature_hex: str,
    public_key_hex: str,
    *,
    channel: str = DEFAULT_RELEASE_CHANNEL,
) -> None:
    payload = delta_manifest_signing_payload(raw_delta_json, channel=channel)
    _verify_ed25519_signature(
        public_key_hex,
        signature_hex,
        payload,
        label=DELTA_MANIFEST_SIGNATURE_FILENAME,
    )


def _verify_ed25519_signature(
    public_key_hex: str,
    signature_hex: str,
    message: bytes,
    *,
    label: str = BUNDLE_SIGNATURE_FILENAME,
) -> None:
    norm_pub = normalize_public_key_hex(public_key_hex)
    if not SIG_HEX_RE.fullmatch(signature_hex):
        raise ValueError(f"Invalid Ed25519 {label} format")
    pub_bytes = bytes.fromhex(norm_pub)
    sig_bytes = bytes.fromhex(signature_hex)
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        _verify_ed25519_pure_python(pub_bytes, sig_bytes, message, label=label)
        return
    try:
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, message)
    except InvalidSignature as exc:
        raise ValueError(f"Invalid or untrusted Ed25519 signature in {label}") from exc


def _verify_ed25519_pure_python(
    pub_bytes: bytes,
    sig_bytes: bytes,
    message: bytes,
    *,
    label: str = BUNDLE_SIGNATURE_FILENAME,
) -> None:
    """RFC 8032 Ed25519 signature verification using stdlib only."""
    p = (1 << 255) - 19
    order_l = (1 << 252) + 27742317777372353535851937790883648493
    d = (-121665 * pow(121666, p - 2, p)) % p
    sqrt_m1 = pow(2, (p - 1) // 4, p)

    def xrecover(y: int) -> int | None:
        xx = (y * y - 1) * pow(d * y * y + 1, p - 2, p) % p
        x = pow(xx, (p + 3) // 8, p)
        if (x * x - xx) % p != 0:
            x = (x * sqrt_m1) % p
        if (x * x - xx) % p != 0:
            return None
        if x % 2 != 0:
            x = p - x
        return x

    def pt_add(
        p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
    ) -> tuple[int, int, int, int]:
        x1, y1, z1, t1 = p1
        x2, y2, z2, t2 = p2
        a = ((y1 - x1) * (y2 - x2)) % p
        b = ((y1 + x1) * (y2 + x2)) % p
        c = (2 * d * t1 * t2) % p
        dd = (2 * z1 * z2) % p
        e = (b - a) % p
        f = (dd - c) % p
        g = (dd + c) % p
        h = (b + a) % p
        return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)

    def scalarmult(pt: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
        res = (0, 1, 1, 0)
        addend = pt
        while scalar > 0:
            if scalar & 1:
                res = pt_add(res, addend)
            addend = pt_add(addend, addend)
            scalar >>= 1
        return res

    def decode_point(enc: bytes) -> tuple[int, int, int, int]:
        if len(enc) != 32:
            raise ValueError("Invalid Ed25519 point length")
        y = int.from_bytes(enc, "little")
        sign = y >> 255
        y &= (1 << 255) - 1
        if y >= p:
            raise ValueError("Non-canonical Ed25519 point encoding")
        x = xrecover(y)
        if x is None or (x == 0 and sign):
            raise ValueError("Invalid Ed25519 curve point")
        if (x & 1) != sign:
            x = p - x
        return (x, y, 1, (x * y) % p)

    def pt_eq(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
        return ((p1[0] * p2[2] - p2[0] * p1[2]) % p == 0) and (
            (p1[1] * p2[2] - p2[1] * p1[2]) % p == 0
        )

    if len(pub_bytes) != 32 or len(sig_bytes) != 64:
        raise ValueError("Invalid Ed25519 key or signature length")
    r_enc, s_enc = sig_bytes[:32], sig_bytes[32:]
    s_val = int.from_bytes(s_enc, "little")
    if s_val >= order_l:
        raise ValueError("Non-canonical Ed25519 signature scalar")
    a_pt = decode_point(pub_bytes)
    if pt_eq(scalarmult(a_pt, 8), (0, 1, 1, 0)):
        raise ValueError("Small-order Ed25519 public key rejected")
    r_pt = decode_point(r_enc)
    by = (4 * pow(5, p - 2, p)) % p
    bx = xrecover(by)
    assert bx is not None
    base_pt = (bx, by, 1, (bx * by) % p)
    k = int.from_bytes(hashlib.sha512(r_enc + pub_bytes + message).digest(), "little") % order_l
    if not pt_eq(scalarmult(base_pt, s_val), pt_add(r_pt, scalarmult(a_pt, k))):
        raise ValueError(f"Invalid or untrusted Ed25519 signature in {label}")


def parse_semver(value: str) -> tuple[int, int, int]:
    match = SEMVER_RE.fullmatch(value)
    if not match:
        raise ValueError(f"Invalid semantic version: {value!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def fetch_json_https(url: str, *, timeout: int = 20) -> dict[str, Any]:
    require_https_url(url)
    req = urllib.request.Request(
        url, headers={"Accept": "application/json", "User-Agent": "miro-ego-release/0.3"}
    )
    with _urlopen_https(req, timeout=timeout) as resp:
        raw = resp.read(128 * 1024 + 1)
    if len(raw) > 128 * 1024:
        raise ValueError(f"Remote JSON manifest from {url} exceeds 128 KiB limit")
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError(f"Expected JSON object from {url}")
    return doc


def verify_anonymous_download(url: str, expected_sha256: str, expected_bytes: int) -> None:
    require_https_url(url)
    last_err: Exception | None = None
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "miro-ego-release/0.3"})
            with _urlopen_https(req, timeout=180) as resp:
                h = hashlib.sha256()
                total = 0
                while chunk := resp.read(1024 * 1024):
                    total += len(chunk)
                    if total > expected_bytes:
                        raise ValueError(
                            f"Downloaded object {url} exceeded expected {expected_bytes} bytes"
                        )
                    h.update(chunk)
            if total != expected_bytes:
                raise ValueError(
                    f"Downloaded object {url} length mismatch: {total} != {expected_bytes}"
                )
            digest = h.hexdigest()
            if digest != expected_sha256:
                raise ValueError(
                    f"Downloaded object {url} SHA-256 mismatch: {digest} != {expected_sha256}"
                )
            return
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            last_err = exc
            if attempt < 3:
                time.sleep(2 * (attempt + 1))
    raise PublishError(f"Anonymous readback verification failed for {url}: {last_err}")


def check_channel_promotion(
    incoming_manifest: dict[str, Any],
    config: dict[str, Any],
    *,
    current_manifest: dict[str, Any] | None = None,
) -> None:
    """Reject downgrades or same-version content replacement on the public OSS channel."""
    if current_manifest is None:
        latest_url = require_https_url(config["public_base_url"]).rstrip("/") + "/latest.json"
        try:
            current_manifest = fetch_json_https(latest_url)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return
            raise

    current_version = current_manifest.get("version")
    if not isinstance(current_version, str):
        raise ValueError(f"Current channel manifest has invalid version: {current_version!r}")

    inc_ver = parse_semver(incoming_manifest["version"])
    cur_ver = parse_semver(current_version)
    if inc_ver < cur_ver:
        raise ValueError(
            f"Refusing to downgrade public release channel from {current_version} "
            f"to {incoming_manifest['version']}"
        )
    if inc_ver == cur_ver:
        same_commit = incoming_manifest.get("commit") == current_manifest.get("commit")
        same_bundle = incoming_manifest.get("bundle") == current_manifest.get("bundle")
        if not (same_commit and same_bundle):
            raise ValueError(
                f"Version {incoming_manifest['version']} is already published with different "
                "artifacts; bump the 0.3.x patch version instead"
            )


def _parse_sha256sums(raw_text: str) -> dict[str, str]:
    sums_map: dict[str, str] = {}
    for line in raw_text.splitlines():
        if not line:
            raise ValueError("Empty line in SHA256SUMS")
        matched = SHA256SUMS_LINE_RE.fullmatch(line)
        if matched is None:
            raise ValueError(f"Malformed SHA256SUMS line: {line!r}")
        digest_hex, rel = matched.group(1), matched.group(2)
        if rel in sums_map:
            raise ValueError(f"Duplicate path in SHA256SUMS: {rel!r}")
        sums_map[rel] = digest_hex
    if not sums_map:
        raise ValueError("SHA256SUMS is empty")
    return sums_map


def _resolve_publish_public_key_hex(
    public_key_hex: str | None, *, allow_dev_signing_key: bool = False
) -> str:
    if public_key_hex is not None and public_key_hex.strip():
        return normalize_public_key_hex(public_key_hex)
    if allow_dev_signing_key:
        return default_public_key_hex()
    raise ValueError(
        "Trusted release public_key_hex is required (pass --public-key-hex / "
        "MIRO_EGO_RELEASE_PUBLIC_KEY_HEX, or --allow-dev-signing-key for non-production dry runs)"
    )


def _open_regular_nofollow(path: Path) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError(f"Bundle missing or unsafe regular file: {path}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Expected regular non-symlink file: {path}")
        return fd, st
    except BaseException:
        os.close(fd)
        raise


def _read_regular_file_bounded(
    path: Path, max_bytes: int, label: str, *, allow_empty: bool = False
) -> bytes:
    fd, st = _open_regular_nofollow(path)
    try:
        if (not allow_empty and st.st_size == 0) or st.st_size > max_bytes:
            raise ValueError(f"{label} size {st.st_size} out of bounds (max {max_bytes})")
        with os.fdopen(fd, "rb") as src:
            fd = -1
            data = src.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if (not allow_empty and len(data) == 0) or len(data) > max_bytes or len(data) != st.st_size:
        raise ValueError(f"{label} size changed or out of bounds")
    return data


def _hash_regular_file_nofollow(
    path: Path,
    max_bytes: int,
    label: str,
    *,
    scan_marker: bytes | None = None,
) -> tuple[int, str, bytes, bool]:
    fd, st = _open_regular_nofollow(path)
    try:
        if st.st_size <= 0 or st.st_size > max_bytes:
            raise ValueError(f"{label} size {st.st_size} out of bounds (max {max_bytes})")
        hasher = hashlib.sha256()
        total = 0
        header = bytearray()
        marker_found = False
        overlap = (len(scan_marker) - 1) if scan_marker else 0
        tail = b""
        with os.fdopen(fd, "rb") as src:
            fd = -1
            while chunk := src.read(64 * 1024):
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"{label} size exceeded cap {max_bytes}")
                if len(header) < 64:
                    header.extend(chunk[: 64 - len(header)])
                hasher.update(chunk)
                if scan_marker and not marker_found:
                    window = tail + chunk
                    if scan_marker in window:
                        marker_found = True
                    tail = window[-overlap:] if overlap > 0 else b""
    finally:
        if fd >= 0:
            os.close(fd)
    if total != st.st_size:
        raise ValueError(f"{label} size changed during hashing")
    return total, hasher.hexdigest(), bytes(header), marker_found


class _HashingFileStream:
    """Wrap a binary stream to compute SHA-256 and byte count while streaming into tar."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self._hasher = hashlib.sha256()
        self.bytes_read = 0

    def read(self, size: int = -1) -> bytes:
        chunk = self._stream.read(size)
        if chunk:
            self.bytes_read += len(chunk)
            self._hasher.update(chunk)
        return chunk

    def hexdigest(self) -> str:
        return self._hasher.hexdigest()


class _HashingWriter:
    """Wrap a writable binary stream to compute SHA-256 and total written bytes in-flight."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self._hasher = hashlib.sha256()
        self.bytes_written = 0

    def write(self, data: bytes | bytearray | memoryview) -> int:
        written = self._stream.write(data)
        if written:
            view = memoryview(data)[:written]
            self._hasher.update(view)
            self.bytes_written += written
        return written

    def flush(self) -> None:
        self._stream.flush()

    def hexdigest(self) -> str:
        return self._hasher.hexdigest()


def load_and_verify_native_bundle(
    bundle_dir: Path,
    *,
    public_key_hex: str | None = None,
    allow_mock_encoder: bool = False,
    allow_dev_signing_key: bool = False,
    expected_version: str | None = None,
    expected_commit: str | None = None,
) -> dict[str, Any]:
    if bundle_dir.is_symlink() or not bundle_dir.is_dir():
        raise ValueError(f"Bundle directory does not exist or is a symlink: {bundle_dir}")
    bundle_dir = bundle_dir.resolve()
    resolved_pub_hex = _resolve_publish_public_key_hex(
        public_key_hex, allow_dev_signing_key=allow_dev_signing_key
    )

    manifest_path = bundle_dir / "bundle.json"
    sig_path = bundle_dir / BUNDLE_SIGNATURE_FILENAME
    sums_path = bundle_dir / "SHA256SUMS"
    manifest_raw = _read_regular_file_bounded(manifest_path, MAX_MANIFEST_FILE_BYTES, "bundle.json")
    sig_raw = _read_regular_file_bounded(sig_path, MAX_SIG_FILE_BYTES, BUNDLE_SIGNATURE_FILENAME)
    try:
        sig_text = sig_raw.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise ValueError("Invalid Ed25519 bundle.json.sig format") from exc
    _verify_ed25519_signature(resolved_pub_hex, sig_text, BUNDLE_SIG_DOMAIN + manifest_raw)

    manifest = json.loads(manifest_raw.decode("utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("bundle.json must be a JSON object")
    unknown_keys = set(manifest) - BUNDLE_MANIFEST_KEYS
    if unknown_keys:
        raise ValueError(f"bundle.json contains unknown field(s): {sorted(unknown_keys)}")
    if manifest.get("schema") != BUNDLE_SCHEMA:
        raise ValueError(f"Unexpected bundle schema: {manifest.get('schema')!r}")
    if manifest.get("platform") != TARGET_PLATFORM:
        raise ValueError(f"Unexpected bundle platform: {manifest.get('platform')!r}")

    version = str(manifest.get("version", ""))
    commit = str(manifest.get("commit", ""))
    if not MIRO_EGO_VERSION_RE.fullmatch(version):
        raise ValueError(f"Bundle version must match 0.3.x, got {version!r}")
    if not COMMIT_RE.fullmatch(commit):
        raise ValueError(f"Bundle commit must be 40-char lowercase hex SHA, got {commit!r}")
    if expected_version is not None and version != expected_version:
        raise ValueError(f"Bundle version {version!r} != tag version {expected_version!r}")
    if expected_commit is not None and commit != expected_commit:
        raise ValueError(f"Bundle commit {commit!r} != tag commit {expected_commit!r}")

    declared: dict[str, tuple[int, str, bool]] = {}
    declared_binaries: set[str] = set()
    seen_deploy: set[str] = set()
    seen_voice: set[str] = set()
    total_declared_bytes = 0
    mock_encoder_detected = False

    for section in ("binaries", "assets"):
        entries = manifest.get(section)
        if not isinstance(entries, list):
            raise ValueError(f"bundle.json missing {section} list")
        if section == "binaries" and not entries:
            raise ValueError("bundle.json binaries list must not be empty")
        for item in entries:
            if not isinstance(item, dict):
                raise ValueError(f"bundle.json {section} entry must be an object")
            extra_item_keys = set(item) - BUNDLE_ENTRY_KEYS
            if extra_item_keys:
                raise ValueError(f"bundle.json entry has unknown key(s): {sorted(extra_item_keys)}")
            rel = item.get("path")
            expected_size = item.get("bytes")
            expected_sha = item.get("sha256")
            executable = item.get("executable", False)
            if (
                not isinstance(rel, str)
                or type(expected_size) is not int
                or expected_size <= 0
                or expected_size > MAX_BINARY_BYTES
                or not isinstance(expected_sha, str)
                or not SHA256_RE.fullmatch(expected_sha)
                or type(executable) is not bool
            ):
                raise ValueError(f"Malformed bundle.json entry in {section}: {item!r}")
            validate_relative_path(rel)
            if rel in declared:
                raise ValueError(f"Duplicate entry path in bundle.json: {rel!r}")
            target = bundle_dir / rel
            if section == "binaries":
                if not rel.startswith("bin/"):
                    raise ValueError(f"Binary entry must live under bin/: {rel}")
                scan_marker = MOCK_ENCODER_MARKER if rel == "bin/miro-ego-encoder" else None
                actual_size, actual_sha, header, found_marker = _hash_regular_file_nofollow(
                    target, MAX_BINARY_BYTES, rel, scan_marker=scan_marker
                )
                if actual_size != expected_size or actual_sha != expected_sha:
                    raise ValueError(f"Bundle entry digest/size mismatch: {rel}")
                validate_aarch64_elf64(header, rel)
                if found_marker:
                    mock_encoder_detected = True
                declared_binaries.add(rel)
            elif rel.startswith("deploy/miro-ego/"):
                rest = rel.removeprefix("deploy/miro-ego/")
                if not rest or "/" in rest or expected_size > MAX_DEPLOY_ASSET_BYTES:
                    raise ValueError(f"Invalid deploy asset in bundle.json: {rel}")
                actual_size, actual_sha, _, _ = _hash_regular_file_nofollow(
                    target, MAX_DEPLOY_ASSET_BYTES, rel
                )
                if actual_size != expected_size or actual_sha != expected_sha:
                    raise ValueError(f"Bundle entry digest/size mismatch: {rel}")
                seen_deploy.add(rest)
            elif rel.startswith("share/voice/"):
                rest = rel.removeprefix("share/voice/")
                stem = rest[:-4] if rest.endswith(".wav") else ""
                if (
                    not rest
                    or "/" in rest
                    or not rest.endswith(".wav")
                    or not VOICE_STEM_RE.fullmatch(stem)
                    or executable
                    or expected_size > MAX_VOICE_WAV_BYTES
                ):
                    raise ValueError(f"Invalid voice asset in bundle.json: {rel}")
                wav_raw = _read_regular_file_bounded(target, MAX_VOICE_WAV_BYTES, rel)
                actual_size = len(wav_raw)
                actual_sha = sha256_bytes(wav_raw)
                if actual_size != expected_size or actual_sha != expected_sha:
                    raise ValueError(f"Bundle entry digest/size mismatch: {rel}")
                validate_pcm16_wav(wav_raw, rel)
                seen_voice.add(rest)
            else:
                raise ValueError(
                    f"bundle.json asset must live under deploy/miro-ego/ or share/voice/: {rel}"
                )
            declared[rel] = (actual_size, actual_sha, executable)
            total_declared_bytes += actual_size

    if len(declared) > MAX_BUNDLE_FILES:
        raise ValueError(f"Bundle entry count {len(declared)} exceeds cap {MAX_BUNDLE_FILES}")
    if total_declared_bytes > MAX_TOTAL_BUNDLE_BYTES:
        raise ValueError(
            f"Bundle declared total bytes {total_declared_bytes} exceeds cap "
            f"{MAX_TOTAL_BUNDLE_BYTES}"
        )

    for required_bin in REQUIRED_BINARIES:
        if required_bin not in declared_binaries:
            raise ValueError(f"Bundle missing required binary: {required_bin}")
    for required_asset in REQUIRED_DEPLOY_ASSETS:
        if required_asset not in seen_deploy:
            raise ValueError(
                f"Bundle missing required deploy asset: deploy/miro-ego/{required_asset}"
            )
    for required_voice in REQUIRED_VOICE_ASSETS:
        if required_voice not in seen_voice:
            raise ValueError(f"Bundle missing required voice asset: share/voice/{required_voice}")

    helper_raw = _read_regular_file_bounded(
        bundle_dir / "deploy/miro-ego/miro-ego-data-volume",
        MAX_DEPLOY_ASSET_BYTES,
        "deploy/miro-ego/miro-ego-data-volume",
    )
    unit_raw = _read_regular_file_bounded(
        bundle_dir / "deploy/miro-ego/miro-ego-data-volume.service",
        MAX_DEPLOY_ASSET_BYTES,
        "deploy/miro-ego/miro-ego-data-volume.service",
    )
    if (
        b"MIRO_EGO_DATA_VOLUME_PARTUUID" not in helper_raw
        or b"MIRO_EGO_DATA_VOLUME_UUID" not in helper_raw
        or b"exfat" not in helper_raw
    ):
        raise ValueError("Bundle data-volume helper does not support MIRO-EGO exFAT volumes")
    if b"losetup" in helper_raw or b"data-volume.img" in helper_raw:
        raise ValueError("Bundle data-volume helper contains unsupported loop-volume fallback")
    if (
        b"EnvironmentFile=" not in unit_raw
        or b"/etc/default/miro-ego-data-volume" not in unit_raw
        or b"miro-ego-data-volume" not in unit_raw
    ):
        raise ValueError("Bundle data-volume systemd unit does not configure exFAT environment")

    sums_raw = _read_regular_file_bounded(sums_path, MAX_SHA256SUMS_FILE_BYTES, "SHA256SUMS")
    sums_text = sums_raw.decode("utf-8")
    sums_map = _parse_sha256sums(sums_text)
    manifest_sha256 = sha256_bytes(manifest_raw)
    expected_sums = {rel: digest for rel, (_sz, digest, _exec) in declared.items()}
    expected_sums["bundle.json"] = manifest_sha256
    if sums_map != expected_sums:
        raise ValueError("SHA256SUMS does not match signed bundle.json manifest")

    allowed_files = set(declared) | {"bundle.json", BUNDLE_SIGNATURE_FILENAME, "SHA256SUMS"}
    actual_regular_files: set[str] = set()
    for entry in bundle_dir.rglob("*"):
        if entry.is_symlink():
            raise ValueError(f"Symlink forbidden in release bundle: {entry}")
        if entry.is_dir():
            continue
        if not entry.is_file():
            raise ValueError(f"Special file forbidden in release bundle: {entry}")
        rel = entry.relative_to(bundle_dir).as_posix()
        actual_regular_files.add(rel)

    undeclared = sorted(actual_regular_files - allowed_files)
    if undeclared:
        raise ValueError(f"Bundle directory contains undeclared file(s): {', '.join(undeclared)}")

    if not allow_mock_encoder and mock_encoder_detected:
        raise ValueError("Refusing to publish mock-SDK miro-ego-encoder to public OSS")

    expected_entries: dict[str, tuple[int, str, bool]] = dict(declared)
    expected_entries["bundle.json"] = (len(manifest_raw), manifest_sha256, False)
    expected_entries[BUNDLE_SIGNATURE_FILENAME] = (len(sig_raw), sha256_bytes(sig_raw), False)
    expected_entries["SHA256SUMS"] = (len(sums_raw), sha256_bytes(sums_raw), False)

    return {
        "bundle_dir": bundle_dir,
        "manifest": manifest,
        "manifest_sha256": manifest_sha256,
        "public_key_hex": resolved_pub_hex,
        "version": version,
        "commit": commit,
        "entry_count": len(declared),
        "allowed_files": allowed_files,
        "expected_entries": expected_entries,
    }


def write_deterministic_targz(
    bundle_dir: Path,
    archive_path: Path,
    *,
    allowed_files: set[str] | None = None,
    expected_entries: dict[str, tuple[int, str, bool]] | None = None,
) -> tuple[int, str]:
    files: list[Path] = []
    for entry in sorted(bundle_dir.rglob("*"), key=lambda p: p.relative_to(bundle_dir).as_posix()):
        if entry.is_symlink():
            raise ValueError(f"Symlink forbidden in release bundle: {entry}")
        if entry.is_dir():
            continue
        if not entry.is_file():
            raise ValueError(f"Special file forbidden in release bundle: {entry}")
        rel = entry.relative_to(bundle_dir).as_posix()
        if allowed_files is not None and rel not in allowed_files:
            raise ValueError(f"Undeclared file forbidden in release bundle: {rel}")
        if expected_entries is not None and rel not in expected_entries:
            raise ValueError(f"Undeclared file forbidden in release bundle: {rel}")
        files.append(entry)
    if not files:
        raise ValueError("Bundle directory contains no files")

    archived_rels: set[str] = set()
    try:
        with archive_path.open("wb") as raw:
            hashing_out = _HashingWriter(raw)
            with (
                gzip.GzipFile(fileobj=hashing_out, mode="wb", mtime=0, filename="") as gz,
                tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar,
            ):
                for item in files:
                    rel = item.relative_to(bundle_dir).as_posix()
                    validate_relative_path(rel)
                    fd, st = _open_regular_nofollow(item)
                    try:
                        expected = (
                            expected_entries.get(rel) if expected_entries is not None else None
                        )
                        if expected is not None:
                            exp_size, exp_sha, exp_exec = expected
                            if st.st_size != exp_size:
                                raise ValueError(
                                    f"Bundle entry size changed before archiving: {rel}"
                                )
                            is_exec = rel.startswith("bin/") or exp_exec
                        else:
                            exp_size = st.st_size
                            exp_sha = None
                            is_exec = rel.startswith("bin/") or (
                                rel.startswith("deploy/miro-ego/") and _is_executable_asset(item)
                            )
                        info = tarfile.TarInfo(rel)
                        info.size = exp_size
                        info.mtime = 0
                        info.uid = 0
                        info.gid = 0
                        info.uname = ""
                        info.gname = ""
                        info.mode = 0o755 if is_exec else 0o644
                        with os.fdopen(fd, "rb") as src:
                            fd = -1
                            stream = _HashingFileStream(src)
                            tar.addfile(info, stream)
                        if stream.bytes_read != exp_size:
                            raise ValueError(
                                f"Bundle entry byte count changed during archiving: {rel}"
                            )
                        if exp_sha is not None and stream.hexdigest() != exp_sha:
                            raise ValueError(
                                f"Bundle entry digest changed during archiving (TOCTOU): {rel}"
                            )
                        archived_rels.add(rel)
                    finally:
                        if fd >= 0:
                            os.close(fd)
        if expected_entries is not None and archived_rels != set(expected_entries):
            missing = sorted(set(expected_entries) - archived_rels)
            raise ValueError(f"Bundle files missing during archiving: {', '.join(missing)}")
        size = hashing_out.bytes_written
        if size == 0 or size > MAX_TOTAL_BUNDLE_BYTES:
            raise ValueError(f"Release archive size {size} out of bounds")
        return size, hashing_out.hexdigest()
    except BaseException:
        archive_path.unlink(missing_ok=True)
        raise


def render_install_script(
    base_url: str,
    public_key_hex: str,
    *,
    channel: str = DEFAULT_RELEASE_CHANNEL,
) -> str:
    default_manifest_url = shlex.quote(require_https_url(base_url).rstrip("/") + "/latest.json")
    pinned_pub = shlex.quote(normalize_public_key_hex(public_key_hex))
    release_channel = shlex.quote(validate_release_channel(channel))
    return f"""#!/bin/sh
set -eu
umask 022

DEFAULT_MANIFEST_URL={default_manifest_url}
PINNED_PUBLIC_KEY_HEX={pinned_pub}
RELEASE_CHANNEL={release_channel}
MANIFEST_URL="$DEFAULT_MANIFEST_URL"
DOWNLOAD_ONLY=0
CACHE_DIR=""

usage() {{
    cat <<'EOF'
Usage: install.sh [--download-only] [--cache-dir DIR] [MANIFEST_HTTPS_URL]

Install or upgrade Miro-Ego 0.3.x on D-Robotics RDK X5 from the signed HTTPS release channel.
EOF
}}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --download-only)
            DOWNLOAD_ONLY=1
            shift
            ;;
        --cache-dir)
            if [ "$#" -lt 2 ]; then
                echo "Missing value for --cache-dir" >&2
                exit 2
            fi
            CACHE_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        https://*)
            MANIFEST_URL="$1"
            shift
            ;;
        *)
            echo "Unsupported argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

for tool in curl python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Missing required tool: $tool" >&2
        exit 2
    fi
done

STAGE_DIR="$(mktemp -d)"
chmod 0700 "$STAGE_DIR"
trap 'rm -rf "$STAGE_DIR"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if [ -n "$CACHE_DIR" ]; then
    if [ -L "$CACHE_DIR" ]; then
        echo "Refusing symlink --cache-dir: $CACHE_DIR" >&2
        exit 1
    fi
    if [ ! -e "$CACHE_DIR" ]; then
        mkdir -p "$CACHE_DIR"
        chmod 0700 "$CACHE_DIR"
    fi
fi

BUNDLE_DIR_FILE="$STAGE_DIR/.verified-bundle-dir"

python3 - "$MANIFEST_URL" "$PINNED_PUBLIC_KEY_HEX" "$RELEASE_CHANNEL" \
    "$STAGE_DIR" "$CACHE_DIR" "$DOWNLOAD_ONLY" "$BUNDLE_DIR_FILE" <<'PY'
import gzip
import hashlib
import io
import json
import os
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
from pathlib import Path, PurePosixPath

BUNDLE_SIG_DOMAIN = b"miro-ego.rdk-x5-bundle-sig.v1\\n"
RELEASE_MANIFEST_SIG_DOMAIN = b"miro-ego.rdk-x5-release-manifest.v1\\n"
RELEASE_CHANNEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{{0,31}}\\Z")
MAX_MANIFEST_BYTES = 128 * 1024
MAX_BUNDLE_BYTES = 512 * 1024 * 1024
MAX_USTAR_STREAM_BYTES = MAX_BUNDLE_BYTES + 2 * 1024 * 1024
MAX_BUNDLE_MEMBERS = 264
MAX_BINARY_BYTES = 256 * 1024 * 1024
MAX_SIG_BYTES = 256
MAX_SUMS_BYTES = 256 * 1024
VERSION_RE = re.compile(r"^0\\.3\\.[0-9]+\\Z")
COMMIT_RE = re.compile(r"^[0-9a-f]{{40}}\\Z")
SHA256_RE = re.compile(r"^[0-9a-f]{{64}}\\Z")
SIG_RE = re.compile(r"^[0-9a-f]{{128}}\\Z")
SUMS_LINE_RE = re.compile(r"^([0-9a-f]{{64}})  (.+)\\Z")
MANIFEST_KEYS = frozenset({{"schema", "platform", "version", "commit", "binaries", "assets"}})
ENTRY_KEYS = frozenset({{"path", "bytes", "sha256", "executable"}})
REQUIRED_BINS = ("bin/miro-ego", "bin/miro-ego-encoder")
FORBIDDEN_TAR_TYPES = frozenset(
    {{
        tarfile.XHDTYPE,
        tarfile.XGLTYPE,
        tarfile.GNUTYPE_LONGNAME,
        tarfile.GNUTYPE_LONGLINK,
        tarfile.GNUTYPE_SPARSE,
    }}
)
ALLOWED_TAR_TYPES = frozenset({{b"0", b"\\x00", b"5"}})


def fail(msg, code=1):
    print(msg, file=sys.stderr)
    raise SystemExit(code)


def verify_ed25519(pub_hex, sig_hex, msg):
    if not SHA256_RE.fullmatch(pub_hex) or not SIG_RE.fullmatch(sig_hex):
        fail("Invalid Ed25519 key or signature format")
    pub_bytes = bytes.fromhex(pub_hex)
    sig_bytes = bytes.fromhex(sig_hex)
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        pass
    else:
        try:
            Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, msg)
            return
        except InvalidSignature:
            fail("Ed25519 bundle signature verification failed")

    # Self-contained RFC 8032 Ed25519 verifier when python3-cryptography is absent.
    p = (1 << 255) - 19
    order_l = (1 << 252) + 27742317777372353535851937790883648493
    d = (-121665 * pow(121666, p - 2, p)) % p
    sqrt_m1 = pow(2, (p - 1) // 4, p)

    def xrecover(y):
        xx = (y * y - 1) * pow(d * y * y + 1, p - 2, p) % p
        x = pow(xx, (p + 3) // 8, p)
        if (x * x - xx) % p != 0:
            x = (x * sqrt_m1) % p
        if (x * x - xx) % p != 0:
            return None
        return p - x if (x & 1) else x

    def pt_add(p1, p2):
        x1, y1, z1, t1 = p1
        x2, y2, z2, t2 = p2
        a = ((y1 - x1) * (y2 - x2)) % p
        b = ((y1 + x1) * (y2 + x2)) % p
        c = (2 * d * t1 * t2) % p
        dd = (2 * z1 * z2) % p
        e = (b - a) % p
        f = (dd - c) % p
        g = (dd + c) % p
        h = (b + a) % p
        return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)

    def scalarmult(pt, scalar):
        res = (0, 1, 1, 0)
        addend = pt
        while scalar > 0:
            if scalar & 1:
                res = pt_add(res, addend)
            addend = pt_add(addend, addend)
            scalar >>= 1
        return res

    def decode_point(enc):
        y = int.from_bytes(enc, "little")
        sign = y >> 255
        y &= (1 << 255) - 1
        if y >= p:
            fail("Non-canonical Ed25519 point encoding")
        x = xrecover(y)
        if x is None or (x == 0 and sign):
            fail("Invalid Ed25519 curve point")
        if (x & 1) != sign:
            x = p - x
        return (x, y, 1, (x * y) % p)

    def pt_eq(p1, p2):
        return ((p1[0] * p2[2] - p2[0] * p1[2]) % p == 0) and (
            (p1[1] * p2[2] - p2[1] * p1[2]) % p == 0
        )

    r_enc, s_enc = sig_bytes[:32], sig_bytes[32:]
    s_val = int.from_bytes(s_enc, "little")
    if s_val >= order_l:
        fail("Non-canonical Ed25519 signature scalar")
    a_pt = decode_point(pub_bytes)
    if pt_eq(scalarmult(a_pt, 8), (0, 1, 1, 0)):
        fail("Small-order Ed25519 public key rejected")
    r_pt = decode_point(r_enc)
    by = (4 * pow(5, p - 2, p)) % p
    bx = xrecover(by)
    base_pt = (bx, by, 1, (bx * by) % p)
    k = int.from_bytes(hashlib.sha512(r_enc + pub_bytes + msg).digest(), "little") % order_l
    if not pt_eq(scalarmult(base_pt, s_val), pt_add(r_pt, scalarmult(a_pt, k))):
        fail("Ed25519 bundle signature verification failed")


def parse_https_origin(url, label):
    if not isinstance(url, str) or not url.startswith("https://"):
        fail(f"{{label}} must use https://")
    if "\\\\" in url or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        fail(f"{{label}} contains invalid characters")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        fail(f"{{label}} must be a valid https:// URL")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        fail(f"{{label}} must not contain userinfo")
    host = parsed.hostname
    if not host:
        fail(f"{{label}} must include a valid hostname")
    try:
        port = parsed.port
    except ValueError:
        fail(f"{{label}} has an invalid port")
    if port is not None and not (1 <= port <= 65535):
        fail(f"{{label}} has an invalid port")
    return (host.lower(), port or 443)


def parse_http_headers(hdr_path):
    raw = hdr_path.read_bytes().decode("iso-8859-1", errors="replace")
    status_code = 0
    location = None
    for line in raw.splitlines():
        if line.upper().startswith("HTTP/"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])
                location = None
        elif ":" in line:
            k, v = line.split(":", 1)
            if k.strip().lower() == "location":
                location = v.strip()
    return status_code, location


def fetch_https_same_origin(url, expected_origin, dest_path, max_bytes, max_time, retries):
    current_url = url
    suffix = f".{{os.getpid()}}.{{time.time_ns()}}"
    hdr_path = dest_path.with_name(dest_path.name + suffix + ".headers")
    tmp_path = dest_path.with_name(dest_path.name + suffix + ".part")
    for _hop in range(4):
        last_err = None
        redirect_to = None
        for attempt in range(retries):
            hdr_path.unlink(missing_ok=True)
            tmp_path.unlink(missing_ok=True)
            cmd = [
                "curl",
                "-q",
                "--globoff",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "-sS",
                "--max-filesize",
                str(max_bytes),
                "--connect-timeout",
                "15",
                "--max-time",
                str(max_time),
                "-D",
                str(hdr_path),
                "--output",
                "-",
                "--",
                current_url,
            ]
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            hasher = hashlib.sha256()
            total = 0
            overflow = False
            try:
                assert proc.stdout is not None
                flags = (
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_CLOEXEC", 0)
                )
                fd = os.open(tmp_path, flags, 0o600)
                with os.fdopen(fd, "wb") as out:
                    while True:
                        chunk = proc.stdout.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_bytes:
                            overflow = True
                            proc.kill()
                            break
                        out.write(chunk)
                        hasher.update(chunk)
                _, stderr_bytes = proc.communicate(timeout=30)
            except BaseException:
                proc.kill()
                proc.wait()
                tmp_path.unlink(missing_ok=True)
                hdr_path.unlink(missing_ok=True)
                raise

            status_code, location = (
                parse_http_headers(hdr_path) if hdr_path.is_file() else (0, None)
            )
            hdr_path.unlink(missing_ok=True)

            if overflow:
                tmp_path.unlink(missing_ok=True)
                fail(f"Download from {{current_url}} exceeded maximum allowed {{max_bytes}} bytes")

            if proc.returncode == 0 and status_code in (301, 302, 303, 307, 308):
                tmp_path.unlink(missing_ok=True)
                if not location:
                    fail(f"Redirect HTTP {{status_code}} missing Location header")
                next_url = urllib.parse.urljoin(current_url, location)
                next_origin = parse_https_origin(next_url, "Redirect target")
                if next_origin != expected_origin:
                    fail(
                        f"Refusing cross-origin redirect from "
                        f"{{expected_origin[0]}}:{{expected_origin[1]}} "
                        f"to {{next_origin[0]}}:{{next_origin[1]}}"
                    )
                redirect_to = next_url
                break

            if proc.returncode == 0 and status_code == 200:
                os.replace(tmp_path, dest_path)
                return total, hasher.hexdigest()

            tmp_path.unlink(missing_ok=True)
            err_msg = stderr_bytes.decode("utf-8", errors="replace").strip()
            last_err = f"HTTP {{status_code}} curl rc={{proc.returncode}} {{err_msg}}"
            retryable = status_code in (0, 429) or status_code >= 500
            if not retryable or attempt + 1 >= retries:
                fail(f"Download failed for {{current_url}}: {{last_err}}")
            time.sleep(min(2 * (attempt + 1), 6))

        if redirect_to is not None:
            current_url = redirect_to
            continue
        fail(f"Download failed for {{current_url}}: {{last_err}}")

    fail("Too many HTTP redirects")


def validate_aarch64_elf(header, label):
    if len(header) < 64 or header[:4] != b"\\x7fELF":
        fail(f"{{label}} is not an ELF64 binary")
    if header[4] != 2 or header[5] != 1:
        fail(f"{{label}} must be 64-bit little-endian ELF")
    elf_type, elf_machine = struct.unpack_from("<HH", header, 16)
    if elf_type not in (2, 3) or elf_machine != 183:
        fail(f"{{label}} is not an AArch64 executable or PIE binary")


def normalize_tar_rel(name):
    if name in (".", "./"):
        return None
    rel_str = name[2:] if name.startswith("./") else name
    if (
        not rel_str
        or rel_str.startswith("/")
        or "\\\\" in rel_str
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in rel_str)
    ):
        fail(f"Unsafe archive entry path: {{name!r}}")
    parts = rel_str.split("/")
    if any(seg in ("", ".", "..") for seg in parts):
        fail(f"Path traversal in archive entry: {{name!r}}")
    return PurePosixPath(*parts).as_posix()


class _BoundedReader:
    def __init__(self, stream, max_bytes):
        self._stream = stream
        self._max_bytes = max_bytes
        self._read_bytes = 0

    def read(self, size=-1):
        if size is None or size < 0:
            to_read = self._max_bytes - self._read_bytes + 1
        else:
            to_read = min(size, self._max_bytes - self._read_bytes + 1)
        if to_read <= 0:
            fail("Release archive decompressed stream exceeds 512 MiB cap")
        chunk = self._stream.read(to_read)
        self._read_bytes += len(chunk)
        if self._read_bytes > self._max_bytes:
            fail("Release archive decompressed stream exceeds 512 MiB cap")
        return chunk


class _StrictUstarTarInfo(tarfile.TarInfo):
    @classmethod
    def frombuf(cls, buf, encoding, errors):
        obj = super().frombuf(buf, encoding, errors)
        if obj.type in FORBIDDEN_TAR_TYPES:
            fail("PAX/GNU extended tar headers are forbidden in release archive")
        return obj


def _parse_ustar_octal(field, label):
    if not field or (field[0] & 0x80):
        fail(f"Non-USTAR binary numeric field in tar header ({{label}})")
    trimmed = field.split(b"\\x00", 1)[0].strip()
    if not trimmed:
        return 0
    if any(b < ord("0") or b > ord("7") for b in trimmed):
        fail(f"Malformed octal field in tar header ({{label}})")
    return int(trimmed, 8)


def _read_exact(stream, count):
    chunks = []
    remaining = count
    while remaining > 0:
        piece = stream.read(min(65536, remaining))
        if not piece:
            break
        chunks.append(piece)
        remaining -= len(piece)
    return b"".join(chunks)


def scan_and_prevalidate_ustar_gzip_fd(archive_fd):
    # Fused Pass 0+1: pre-validate pure USTAR headers and capture metadata in one gzip pass.
    os.lseek(archive_fd, 0, os.SEEK_SET)
    raw = io.FileIO(archive_fd, mode="rb", closefd=False)
    regular_members = {{}}
    manifest_raw = None
    sig_raw = None
    sums_raw = None
    metadata_caps = {{
        "bundle.json": MAX_MANIFEST_BYTES,
        "bundle.json.sig": MAX_SIG_BYTES,
        "SHA256SUMS": MAX_SUMS_BYTES,
    }}
    try:
        with gzip.GzipFile(fileobj=raw, mode="rb") as gz:
            bounded = _BoundedReader(gz, MAX_USTAR_STREAM_BYTES)
            member_count = 0
            total_bytes = 0
            while True:
                hdr = _read_exact(bounded, 512)
                if not hdr:
                    break
                if len(hdr) != 512:
                    fail("Truncated tar header in release archive")
                if hdr == b"\\x00" * 512:
                    break
                expected_sum = _parse_ustar_octal(hdr[148:156], "chksum")
                actual_sum = sum(hdr[:148]) + (8 * 32) + sum(hdr[156:])
                if actual_sum != expected_sum:
                    fail("Invalid USTAR tar header checksum in release archive")
                typeflag = hdr[156:157]
                if typeflag in FORBIDDEN_TAR_TYPES:
                    fail("PAX/GNU extended tar headers are forbidden in release archive")
                if typeflag not in ALLOWED_TAR_TYPES:
                    fail("Refusing non-regular archive member (symlink/link/special)")
                magic = hdr[257:263]
                raw_name = hdr[0:100].split(b"\\x00", 1)[0]
                if magic == b"ustar\\x00":
                    raw_prefix = hdr[345:500].split(b"\\x00", 1)[0]
                    full_name_bytes = (
                        raw_prefix + b"/" + raw_name if raw_prefix else raw_name
                    )
                else:
                    if any(hdr[345:500]):
                        fail("Non-USTAR header prefix bytes are forbidden in release archive")
                    full_name_bytes = raw_name
                try:
                    name_str = full_name_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    fail("Non-UTF-8 archive member name in release archive")
                member_size = _parse_ustar_octal(hdr[124:136], "size")
                member_count += 1
                if member_count > MAX_BUNDLE_MEMBERS:
                    fail("Release archive exceeds maximum member count")
                if member_size < 0 or member_size > MAX_BUNDLE_BYTES:
                    fail("Release archive member size out of bounds")
                total_bytes += member_size
                if total_bytes > MAX_BUNDLE_BYTES:
                    fail("Release archive decompressed size exceeds 512 MiB cap")
                rel = normalize_tar_rel(name_str)
                is_dir = typeflag == b"5"
                if rel is None:
                    if not is_dir:
                        fail("Unsafe archive root member")
                elif not is_dir:
                    if rel in regular_members:
                        fail(f"Duplicate archive member: {{rel}}")
                    regular_members[rel] = member_size
                padded = ((member_size + 511) // 512) * 512
                cap = metadata_caps.get(rel) if (rel is not None and not is_dir) else None
                if cap is not None:
                    if member_size > cap:
                        fail(f"Archive member {{rel}} size out of bounds")
                    payload = _read_exact(bounded, member_size)
                    if len(payload) != member_size:
                        fail(f"Truncated tar member payload in release archive")
                    pad_rem = padded - member_size
                    if pad_rem > 0:
                        pad = _read_exact(bounded, pad_rem)
                        if len(pad) != pad_rem:
                            fail("Truncated tar member payload in release archive")
                    if rel == "bundle.json":
                        manifest_raw = payload
                    elif rel == "bundle.json.sig":
                        sig_raw = payload
                    elif rel == "SHA256SUMS":
                        sums_raw = payload
                else:
                    rem = padded
                    while rem > 0:
                        skipped = bounded.read(min(65536, rem))
                        if not skipped:
                            fail("Truncated tar member payload in release archive")
                        rem -= len(skipped)
    except (OSError, EOFError, tarfile.TarError) as exc:
        fail(f"Invalid gzip/USTAR release archive: {{exc}}")
    finally:
        raw.close()
    return regular_members, manifest_raw, sig_raw, sums_raw


def _open_ustar_gzip_fd(archive_fd):
    os.lseek(archive_fd, 0, os.SEEK_SET)
    raw = io.FileIO(archive_fd, mode="rb", closefd=False)
    gz = gzip.GzipFile(fileobj=raw, mode="rb")
    bounded = _BoundedReader(gz, MAX_USTAR_STREAM_BYTES)
    tar = tarfile.open(fileobj=bounded, mode="r|", tarinfo=_StrictUstarTarInfo)
    return raw, gz, tar


def _read_regular_nofollow(path, max_len, label):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_len:
            fail(f"Unsafe or oversized staged file: {{label}}")
        with os.fdopen(fd, "rb") as src:
            fd = -1
            data = src.read(max_len + 1)
        if len(data) != st.st_size:
            fail(f"Short read verifying staged file: {{label}}")
        return data
    finally:
        if fd >= 0:
            os.close(fd)


def _validate_private_dir(path, label, *, require_0700):
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        dfd = os.open(path, flags)
    except OSError as exc:
        fail(f"Unsafe {{label}} directory {{path}}: {{exc}}")
    try:
        st = os.fstat(dfd)
        if not stat.S_ISDIR(st.st_mode):
            fail(f"{{label}} is not a directory: {{path}}")
        if st.st_uid != os.geteuid():
            fail(
                f"{{label}} directory {{path}} must be owned by current user (uid={{os.geteuid()}})"
            )
        forbidden_bits = 0o077 if require_0700 else 0o022
        if stat.S_IMODE(st.st_mode) & forbidden_bits:
            fail(
                f"{{label}} directory {{path}} has unsafe permissions "
                f"{{oct(stat.S_IMODE(st.st_mode))}}"
            )
    finally:
        os.close(dfd)


def _write_file_exclusive_nofollow(path, data, mode=0o600):
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(path, flags, mode)
    try:
        with os.fdopen(fd, "wb") as dst:
            fd = -1
            dst.write(data)
            dst.flush()
            if hasattr(os, "fchmod"):
                os.fchmod(dst.fileno(), mode)
            os.fsync(dst.fileno())
    finally:
        if fd >= 0:
            os.close(fd)


def verify_and_extract_archive(
    archive_fd, bundle_dir, expected_version, expected_commit, pinned_pub_hex, extract_files
):
    # Fused Pass 0+1: pre-validate pure USTAR headers and read metadata in a single gzip pass
    # BEFORE invoking tarfile.open() or touching disk.
    regular_members, manifest_raw, sig_raw, sums_raw = scan_and_prevalidate_ustar_gzip_fd(
        archive_fd
    )

    if manifest_raw is None or sig_raw is None or sums_raw is None:
        fail("Release archive missing bundle.json, bundle.json.sig, or SHA256SUMS")

    sig_pass1_sha = hashlib.sha256(sig_raw).hexdigest()
    sums_pass1_sha = hashlib.sha256(sums_raw).hexdigest()

    try:
        sig_text = sig_raw.decode("ascii").strip()
    except UnicodeDecodeError:
        fail("bundle.json.sig is not valid ASCII")
    verify_ed25519(pinned_pub_hex, sig_text, BUNDLE_SIG_DOMAIN + manifest_raw)

    try:
        meta = json.loads(manifest_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        fail("bundle.json is not valid UTF-8 JSON")
    if not isinstance(meta, dict) or set(meta) - MANIFEST_KEYS:
        fail("bundle.json contains invalid or unknown fields")
    if meta.get("schema") != "miro-ego.rdk-x5-bundle.v1":
        fail("Unexpected bundle.json schema")
    if meta.get("platform") != "linux_aarch64_rdk_x5_v1":
        fail("Unexpected bundle.json platform")
    if meta.get("version") != expected_version or meta.get("commit") != expected_commit:
        fail("Signed bundle.json version/commit does not match release manifest")

    declared = {{}}
    declared_bins = set()
    declared_total = 0
    for section in ("binaries", "assets"):
        entries = meta.get(section)
        if not isinstance(entries, list) or (section == "binaries" and not entries):
            fail(f"bundle.json missing valid {{section}} list")
        for item in entries:
            if not isinstance(item, dict) or set(item) - ENTRY_KEYS:
                fail(f"Malformed bundle.json entry in {{section}}")
            rel = item.get("path")
            sz = item.get("bytes")
            digest = item.get("sha256")
            executable = item.get("executable", False)
            if (
                not isinstance(rel, str)
                or type(sz) is not int
                or sz <= 0
                or sz > MAX_BINARY_BYTES
                or not isinstance(digest, str)
                or not SHA256_RE.fullmatch(digest)
                or type(executable) is not bool
            ):
                fail(f"Invalid bundle.json entry metadata: {{rel!r}}")
            norm = normalize_tar_rel(rel)
            if norm != rel or rel in declared:
                fail(f"Unsafe or duplicate bundle.json entry: {{rel!r}}")
            if section == "binaries":
                if not rel.startswith("bin/"):
                    fail(f"Binary entry must live under bin/: {{rel}}")
                declared_bins.add(rel)
            elif not rel.startswith(("deploy/miro-ego/", "share/voice/")):
                fail(f"Unexpected asset path in bundle.json: {{rel}}")
            if regular_members.get(rel) != sz:
                fail(f"Archive entry missing or size mismatch for {{rel}}")
            declared[rel] = (sz, digest, executable)
            declared_total += sz
            if declared_total > MAX_BUNDLE_BYTES:
                fail("Declared bundle bytes exceed 512 MiB cap")

    for req_bin in REQUIRED_BINS:
        if req_bin not in declared_bins:
            fail(f"Signed bundle.json missing required binary {{req_bin}}")

    try:
        sums_text = sums_raw.decode("utf-8")
    except UnicodeDecodeError:
        fail("SHA256SUMS is not valid UTF-8")
    sums_map = {{}}
    for line in sums_text.splitlines():
        m = SUMS_LINE_RE.fullmatch(line)
        if not m or m.group(2) in sums_map:
            fail("Malformed or duplicate entry in SHA256SUMS")
        sums_map[m.group(2)] = m.group(1)

    expected_sums = {{rel: dig for rel, (_sz, dig, _ex) in declared.items()}}
    expected_sums["bundle.json"] = hashlib.sha256(manifest_raw).hexdigest()
    if sums_map != expected_sums:
        fail("SHA256SUMS does not match signed bundle.json manifest")

    allowed = set(declared) | {{"bundle.json", "bundle.json.sig", "SHA256SUMS"}}
    undeclared = sorted(set(regular_members) - allowed)
    if undeclared:
        fail("Archive contains undeclared file(s): " + ", ".join(undeclared))

    if extract_files:
        if bundle_dir.exists() or bundle_dir.is_symlink():
            fail("Refusing pre-existing bundle staging path")
        bundle_dir.mkdir(mode=0o700, parents=False, exist_ok=False)

    # Pass 2: re-stream SAME archive fd, re-verify every member AND bundle.json.sig + SHA256SUMS.
    verified_files = set()
    try:
        raw2, gz2, tar2 = _open_ustar_gzip_fd(archive_fd)
        try:
            for member in tar2:
                if member.isdir():
                    continue
                rel = normalize_tar_rel(member.name)
                if rel is None or rel not in allowed:
                    fail(f"Unexpected archive entry during extraction: {{member.name!r}}")
                extracted = tar2.extractfile(member)
                if extracted is None:
                    fail(f"Unable to read archive entry: {{rel}}")
                expected_sz = regular_members[rel]
                hasher = hashlib.sha256()
                header = bytearray()
                written = 0
                out_fd = None
                out_stream = None
                if extract_files:
                    target = bundle_dir / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    flags = (
                        os.O_WRONLY
                        | os.O_CREAT
                        | os.O_EXCL
                        | getattr(os, "O_NOFOLLOW", 0)
                        | getattr(os, "O_CLOEXEC", 0)
                    )
                    out_fd = os.open(target, flags, 0o600)
                    out_stream = os.fdopen(out_fd, "wb")
                try:
                    with extracted as src:
                        while True:
                            chunk = src.read(65536)
                            if not chunk:
                                break
                            written += len(chunk)
                            if written > expected_sz:
                                fail(f"Archive entry exceeded declared size: {{rel}}")
                            if len(header) < 64:
                                header.extend(chunk[: 64 - len(header)])
                            hasher.update(chunk)
                            if out_stream is not None:
                                out_stream.write(chunk)
                    if written != expected_sz:
                        fail(f"Short read extracting archive entry: {{rel}}")
                    digest = hasher.hexdigest()
                    if rel in declared:
                        exp_sz, exp_sha, is_exec = declared[rel]
                        if written != exp_sz or digest != exp_sha:
                            fail(f"Digest mismatch for archive entry: {{rel}}")
                        if rel.startswith("bin/"):
                            validate_aarch64_elf(bytes(header), rel)
                        mode = 0o755 if (rel.startswith("bin/") or is_exec) else 0o644
                    else:
                        if rel == "bundle.json" and digest != expected_sums["bundle.json"]:
                            fail("bundle.json digest changed between passes")
                        elif rel == "bundle.json.sig" and digest != sig_pass1_sha:
                            fail("bundle.json.sig digest changed between passes")
                        elif rel == "SHA256SUMS" and digest != sums_pass1_sha:
                            fail("SHA256SUMS digest changed between passes")
                        mode = 0o644
                    if out_stream is not None:
                        out_stream.flush()
                        if hasattr(os, "fchmod"):
                            os.fchmod(out_stream.fileno(), mode)
                finally:
                    if out_stream is not None:
                        out_stream.close()
                    elif out_fd is not None:
                        os.close(out_fd)
                verified_files.add(rel)
        finally:
            tar2.close()
            gz2.close()
            raw2.close()

        if verified_files != allowed:
            fail("Archive extraction incomplete")

        if extract_files:
            # Re-verify extracted bundle.json.sig + SHA256SUMS on disk before returning.
            disk_manifest = _read_regular_nofollow(
                bundle_dir / "bundle.json", MAX_MANIFEST_BYTES, "bundle.json"
            )
            disk_sig = _read_regular_nofollow(
                bundle_dir / "bundle.json.sig", MAX_SIG_BYTES, "bundle.json.sig"
            )
            disk_sums = _read_regular_nofollow(
                bundle_dir / "SHA256SUMS", MAX_SUMS_BYTES, "SHA256SUMS"
            )
            if (
                hashlib.sha256(disk_manifest).hexdigest() != expected_sums["bundle.json"]
                or hashlib.sha256(disk_sig).hexdigest() != sig_pass1_sha
                or hashlib.sha256(disk_sums).hexdigest() != sums_pass1_sha
            ):
                fail("Staged bundle metadata digest verification failed")
            verify_ed25519(
                pinned_pub_hex,
                disk_sig.decode("ascii").strip(),
                BUNDLE_SIG_DOMAIN + disk_manifest,
            )
    except BaseException:
        if extract_files and bundle_dir.exists() and not bundle_dir.is_symlink():
            shutil.rmtree(bundle_dir, ignore_errors=True)
        raise


def _atomic_copy_fd_to_dir(src_fd, dest_dir, filename):
    tmp_name = f".{{filename}}.{{os.getpid()}}.{{time.time_ns()}}.part"
    tmp_path = dest_dir / tmp_name
    final_path = dest_dir / filename
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    os.lseek(src_fd, 0, os.SEEK_SET)
    dfd = os.open(tmp_path, flags, 0o600)
    try:
        with os.fdopen(dfd, "wb") as out:
            dfd = -1
            while True:
                chunk = os.read(src_fd, 65536)
                if not chunk:
                    break
                out.write(chunk)
            out.flush()
            if hasattr(os, "fchmod"):
                os.fchmod(out.fileno(), 0o644)
            os.fsync(out.fileno())
        os.replace(tmp_path, final_path)
    except BaseException:
        if dfd >= 0:
            os.close(dfd)
        tmp_path.unlink(missing_ok=True)
        raise
    return final_path


manifest_url = sys.argv[1]
pinned_pub_hex = sys.argv[2]
release_channel = sys.argv[3]
stage_dir = Path(sys.argv[4])
cache_dir_raw = sys.argv[5]
download_only = sys.argv[6] == "1"
bundle_dir_file = Path(sys.argv[7])

if not RELEASE_CHANNEL_RE.fullmatch(release_channel):
    fail("Invalid release channel: " + repr(release_channel))

_validate_private_dir(stage_dir, "staging", require_0700=True)
cache_dir = Path(cache_dir_raw) if cache_dir_raw else None
if cache_dir is not None:
    _validate_private_dir(cache_dir, "--cache-dir", require_0700=False)

manifest_origin = parse_https_origin(manifest_url, "Manifest URL")
manifest_file = stage_dir / "latest.json"
fetch_https_same_origin(manifest_url, manifest_origin, manifest_file, MAX_MANIFEST_BYTES, 30, 3)

manifest_sig_url = manifest_url + ".sig"
manifest_sig_file = stage_dir / "latest.json.sig"
fetch_https_same_origin(
    manifest_sig_url, manifest_origin, manifest_sig_file, MAX_SIG_BYTES, 30, 3
)

manifest_raw = _read_regular_nofollow(manifest_file, MAX_MANIFEST_BYTES, "latest.json")
manifest_sig_raw = _read_regular_nofollow(
    manifest_sig_file, MAX_SIG_BYTES, "latest.json.sig"
)
try:
    manifest_sig_text = manifest_sig_raw.decode("ascii").strip()
except UnicodeDecodeError:
    fail("latest.json.sig is not valid ASCII")
verify_ed25519(
    pinned_pub_hex,
    manifest_sig_text,
    RELEASE_MANIFEST_SIG_DOMAIN + release_channel.encode("ascii") + b"\\n" + manifest_raw,
)

try:
    doc = json.loads(manifest_raw.decode("utf-8"))
except (UnicodeDecodeError, ValueError):
    fail("Release manifest is not valid UTF-8 JSON")

if not isinstance(doc, dict):
    fail("Release manifest must be a JSON object")
if doc.get("schema") != "miro-ego.rdk-x5-release.v1":
    fail("Unexpected release manifest schema: " + repr(doc.get("schema")))
if doc.get("platform") != "linux_aarch64_rdk_x5_v1":
    fail("Unexpected release platform: " + repr(doc.get("platform")))

rel_version = doc.get("version")
rel_commit = doc.get("commit")
if not isinstance(rel_version, str) or not VERSION_RE.fullmatch(rel_version):
    fail("Invalid release version in manifest: " + repr(rel_version))
if not isinstance(rel_commit, str) or not COMMIT_RE.fullmatch(rel_commit):
    fail("Invalid release commit in manifest: " + repr(rel_commit))

if "public_key_hex" in doc:
    doc_pub = doc["public_key_hex"]
    if not isinstance(doc_pub, str) or doc_pub.strip().lower() != pinned_pub_hex:
        fail("Release manifest public_key_hex does not match pinned release key")

bundle = doc.get("bundle")
if not isinstance(bundle, dict):
    fail("Release manifest missing bundle object")
b_url = bundle.get("url")
b_bytes = bundle.get("bytes")
b_sha256 = bundle.get("sha256")
b_origin = parse_https_origin(b_url, "Bundle URL")
if b_origin != manifest_origin:
    fail("Bundle URL origin does not match manifest URL origin")
if type(b_bytes) is not int or not (1 <= b_bytes <= MAX_BUNDLE_BYTES):
    fail("Invalid bundle byte length in manifest: " + repr(b_bytes))
if not isinstance(b_sha256, str) or not SHA256_RE.fullmatch(b_sha256):
    fail("Invalid bundle sha256 in manifest: " + repr(b_sha256))

archive_name = f"miro-ego-{{rel_version}}-{{rel_commit}}.tar.gz"
archive_file = stage_dir / archive_name
actual_bytes, actual_sha = fetch_https_same_origin(
    b_url, manifest_origin, archive_file, b_bytes, 600, 4
)
if actual_bytes != b_bytes:
    fail(f"Downloaded bundle size mismatch: {{actual_bytes}} != {{b_bytes}}")
if actual_sha != b_sha256:
    fail(f"Downloaded bundle SHA-256 mismatch: {{actual_sha}} != {{b_sha256}}")

open_rd_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
archive_fd = os.open(archive_file, open_rd_flags)
try:
    if download_only:
        verify_and_extract_archive(
            archive_fd,
            stage_dir / f"bundle-{{rel_commit}}",
            rel_version,
            rel_commit,
            pinned_pub_hex,
            extract_files=False,
        )
        reported_archive = archive_file
        if cache_dir is not None:
            mfd = os.open(manifest_file, open_rd_flags)
            try:
                _atomic_copy_fd_to_dir(mfd, cache_dir, "latest.json")
            finally:
                os.close(mfd)
            sfd = os.open(manifest_sig_file, open_rd_flags)
            try:
                _atomic_copy_fd_to_dir(sfd, cache_dir, "latest.json.sig")
            finally:
                os.close(sfd)
            reported_archive = _atomic_copy_fd_to_dir(archive_fd, cache_dir, archive_name)
        print(
            json.dumps(
                {{
                    "verified": True,
                    "version": rel_version,
                    "commit": rel_commit,
                    "archive": str(reported_archive),
                }}
            )
        )
        raise SystemExit(0)

    if platform.machine() != "aarch64":
        fail(
            "Refusing to install aarch64 RDK X5 bundle on host architecture "
            f"{{platform.machine()}}",
            code=2,
        )

    bundle_dir = stage_dir / f"bundle-{{rel_commit}}"
    verify_and_extract_archive(
        archive_fd,
        bundle_dir,
        rel_version,
        rel_commit,
        pinned_pub_hex,
        extract_files=True,
    )
    if cache_dir is not None:
        mfd = os.open(manifest_file, open_rd_flags)
        try:
            _atomic_copy_fd_to_dir(mfd, cache_dir, "latest.json")
        finally:
            os.close(mfd)
        sfd = os.open(manifest_sig_file, open_rd_flags)
        try:
            _atomic_copy_fd_to_dir(sfd, cache_dir, "latest.json.sig")
        finally:
            os.close(sfd)
        _atomic_copy_fd_to_dir(archive_fd, cache_dir, archive_name)
finally:
    os.close(archive_fd)

_write_file_exclusive_nofollow(bundle_dir_file, (str(bundle_dir) + "\\n").encode("utf-8"), 0o600)
PY

if [ "$DOWNLOAD_ONLY" -eq 1 ]; then
    exit 0
fi

if [ -L "$BUNDLE_DIR_FILE" ] || [ ! -f "$BUNDLE_DIR_FILE" ]; then
    echo "Verified bundle pointer file missing or unsafe" >&2
    exit 1
fi
IFS= read -r BUNDLE_DIR < "$BUNDLE_DIR_FILE"
rm -f "$BUNDLE_DIR_FILE"
case "$BUNDLE_DIR" in
    "$STAGE_DIR"/bundle-*) ;;
    *)
        echo "Verified bundle staging directory outside private stage dir" >&2
        exit 1
        ;;
esac
if [ -z "$BUNDLE_DIR" ] || [ -L "$BUNDLE_DIR" ] || [ ! -d "$BUNDLE_DIR" ]; then
    echo "Verified bundle staging directory missing" >&2
    exit 1
fi

INSTALLER_BIN="$BUNDLE_DIR/bin/miro-ego"
if [ -x /opt/miro-ego/current/bin/miro-ego ]; then
    INSTALLER_BIN="/opt/miro-ego/current/bin/miro-ego"
fi

if [ "$(id -u)" -eq 0 ]; then
    "$INSTALLER_BIN" deploy install "$BUNDLE_DIR"
else
    sudo "$INSTALLER_BIN" deploy install "$BUNDLE_DIR"
fi
"""


RELEASE_MANIFEST_ALLOWED_KEYS = frozenset(
    {
        "schema",
        "platform",
        "version",
        "commit",
        "bundle",
        "manifest_sha256",
        "public_key_hex",
        "release_notes",
        "published_at",
    }
)
RELEASE_BUNDLE_ALLOWED_KEYS = frozenset({"url", "bytes", "sha256"})


def validate_install_script(install_path: Path, *, require_shellcheck: bool = False) -> bool:
    """Validate POSIX shell syntax (and shellcheck when available or required) before publishing.

    Returns True iff ``shellcheck`` actually executed and passed.
    """
    if os.name == "posix" and Path("/bin/sh").exists():
        subprocess.run(["/bin/sh", "-n", str(install_path)], check=True)
    if shellcheck_bin := shutil.which("shellcheck"):
        subprocess.run([shellcheck_bin, str(install_path)], check=True)
        return True
    if require_shellcheck:
        raise PublishError("shellcheck is required (--require-shellcheck) but not found on PATH")
    return False


def _verify_archive_ustar_and_signature(
    archive_path: Path,
    *,
    public_key_hex: str,
    expected_version: str,
    expected_commit: str,
    expected_manifest_sha256: str | None,
    allow_mock_encoder: bool = False,
) -> None:
    """Verify a prepared ``bundle.tar.gz`` archive using public key only (no signing seed)."""
    forbidden_types = frozenset(
        {
            tarfile.XHDTYPE,
            tarfile.XGLTYPE,
            tarfile.GNUTYPE_LONGNAME,
            tarfile.GNUTYPE_LONGLINK,
            tarfile.GNUTYPE_SPARSE,
        }
    )
    allowed_types = frozenset({b"0", b"\x00", b"5"})
    fd, _st = _open_regular_nofollow(archive_path)
    try:
        with os.fdopen(fd, "rb") as raw_stream:
            fd = -1
            regular_members: dict[str, tuple[int, str]] = {}
            manifest_raw: bytes | None = None
            sig_raw: bytes | None = None
            sums_raw: bytes | None = None
            bin_headers: dict[str, bytes] = {}
            mock_encoder_found = False
            member_count = 0
            total_bytes = 0
            with gzip.GzipFile(fileobj=raw_stream, mode="rb") as gz:
                while True:
                    hdr = gz.read(512)
                    if not hdr:
                        break
                    if len(hdr) != 512:
                        raise ValueError("Truncated USTAR header in prepared bundle.tar.gz")
                    if hdr == b"\x00" * 512:
                        break
                    chksum_raw = hdr[148:156].split(b"\x00", 1)[0].strip()
                    if not chksum_raw or any(b < ord("0") or b > ord("7") for b in chksum_raw):
                        raise ValueError("Invalid USTAR checksum field in prepared bundle.tar.gz")
                    expected_sum = int(chksum_raw, 8)
                    actual_sum = sum(hdr[:148]) + (8 * 32) + sum(hdr[156:])
                    if actual_sum != expected_sum:
                        raise ValueError("Invalid USTAR header checksum in prepared bundle.tar.gz")
                    typeflag = hdr[156:157]
                    if typeflag in forbidden_types:
                        raise ValueError("PAX/GNU tar headers forbidden in prepared bundle.tar.gz")
                    if typeflag not in allowed_types:
                        raise ValueError(
                            "Non-regular tar member forbidden in prepared bundle.tar.gz"
                        )
                    magic = hdr[257:263]
                    raw_name = hdr[0:100].split(b"\x00", 1)[0]
                    if magic == b"ustar\x00":
                        raw_prefix = hdr[345:500].split(b"\x00", 1)[0]
                        full_name = (raw_prefix + b"/" + raw_name) if raw_prefix else raw_name
                    else:
                        if any(hdr[345:500]):
                            raise ValueError("Non-USTAR prefix bytes in prepared bundle.tar.gz")
                        full_name = raw_name
                    rel = full_name.decode("utf-8")
                    if rel.startswith("./"):
                        rel = rel[2:]
                    size_raw = hdr[124:136].split(b"\x00", 1)[0].strip()
                    member_size = int(size_raw, 8) if size_raw else 0
                    member_count += 1
                    total_bytes += member_size
                    if member_count > MAX_BUNDLE_FILES + 8 or total_bytes > MAX_TOTAL_BUNDLE_BYTES:
                        raise ValueError("Prepared bundle.tar.gz exceeds member or size caps")
                    padded = ((member_size + 511) // 512) * 512
                    is_dir = typeflag == b"5"
                    if not is_dir:
                        validate_relative_path(rel)
                        if rel in regular_members:
                            raise ValueError(f"Duplicate member in prepared bundle.tar.gz: {rel}")
                        hasher = hashlib.sha256()
                        captured = bytearray()
                        capture_limit = {
                            "bundle.json": MAX_MANIFEST_FILE_BYTES,
                            BUNDLE_SIGNATURE_FILENAME: MAX_SIG_FILE_BYTES,
                            "SHA256SUMS": MAX_SHA256SUMS_FILE_BYTES,
                        }.get(rel)
                        if capture_limit is not None and member_size > capture_limit:
                            raise ValueError(f"Prepared bundle.tar.gz member {rel} oversized")
                        header_buf = bytearray()
                        scan_marker = MOCK_ENCODER_MARKER if rel == "bin/miro-ego-encoder" else None
                        overlap = (len(scan_marker) - 1) if scan_marker else 0
                        tail = b""
                        rem = member_size
                        while rem > 0:
                            chunk = gz.read(min(65536, rem))
                            if not chunk:
                                raise ValueError(f"Truncated payload in bundle.tar.gz: {rel}")
                            rem -= len(chunk)
                            hasher.update(chunk)
                            if capture_limit is not None:
                                captured.extend(chunk)
                            if rel.startswith("bin/") and len(header_buf) < 64:
                                header_buf.extend(chunk[: 64 - len(header_buf)])
                            if scan_marker and not mock_encoder_found:
                                window = tail + chunk
                                if scan_marker in window:
                                    mock_encoder_found = True
                                tail = window[-overlap:] if overlap > 0 else b""
                        pad_rem = padded - member_size
                        while pad_rem > 0:
                            pad = gz.read(min(65536, pad_rem))
                            if not pad:
                                raise ValueError("Truncated tar padding in prepared bundle.tar.gz")
                            pad_rem -= len(pad)
                        regular_members[rel] = (member_size, hasher.hexdigest())
                        if rel == "bundle.json":
                            manifest_raw = bytes(captured)
                        elif rel == BUNDLE_SIGNATURE_FILENAME:
                            sig_raw = bytes(captured)
                        elif rel == "SHA256SUMS":
                            sums_raw = bytes(captured)
                        if rel.startswith("bin/"):
                            bin_headers[rel] = bytes(header_buf)
                    else:
                        rem = padded
                        while rem > 0:
                            pad = gz.read(min(65536, rem))
                            if not pad:
                                raise ValueError("Truncated directory entry in bundle.tar.gz")
                            rem -= len(pad)
    finally:
        if fd >= 0:
            os.close(fd)

    if manifest_raw is None or sig_raw is None or sums_raw is None:
        raise ValueError(
            "Prepared bundle.tar.gz missing bundle.json, bundle.json.sig, or SHA256SUMS"
        )
    try:
        sig_text = sig_raw.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise ValueError("Invalid Ed25519 bundle.json.sig format") from exc
    _verify_ed25519_signature(public_key_hex, sig_text, BUNDLE_SIG_DOMAIN + manifest_raw)
    manifest_sha = sha256_bytes(manifest_raw)
    if expected_manifest_sha256 is not None and manifest_sha != expected_manifest_sha256:
        raise ValueError("Prepared bundle.json SHA-256 does not match signed latest.json")
    meta = json.loads(manifest_raw.decode("utf-8"))
    if not isinstance(meta, dict) or set(meta) - BUNDLE_MANIFEST_KEYS:
        raise ValueError("Invalid bundle.json schema in prepared bundle.tar.gz")
    if meta.get("schema") != BUNDLE_SCHEMA or meta.get("platform") != TARGET_PLATFORM:
        raise ValueError("Unexpected bundle.json schema/platform in prepared bundle.tar.gz")
    if meta.get("version") != expected_version or meta.get("commit") != expected_commit:
        raise ValueError("Signed bundle.json version/commit mismatches latest.json")

    declared_sums: dict[str, str] = {"bundle.json": manifest_sha}
    seen_bins: set[str] = set()
    for section in ("binaries", "assets"):
        entries = meta.get(section)
        if not isinstance(entries, list) or (section == "binaries" and not entries):
            raise ValueError(f"Malformed {section} in bundle.json")
        for item in entries:
            if not isinstance(item, dict) or set(item) - BUNDLE_ENTRY_KEYS:
                raise ValueError(f"Malformed {section} item in bundle.json")
            rel = item["path"]
            exp_sz = item["bytes"]
            exp_sha = item["sha256"]
            if regular_members.get(rel) != (exp_sz, exp_sha):
                raise ValueError(f"Member {rel} in bundle.tar.gz mismatches signed bundle.json")
            if section == "binaries":
                validate_aarch64_elf64(bin_headers.get(rel, b""), rel)
                seen_bins.add(rel)
            declared_sums[rel] = exp_sha

    for req_bin in REQUIRED_BINARIES:
        if req_bin not in seen_bins:
            raise ValueError(f"Prepared bundle.tar.gz missing required binary {req_bin}")
    if _parse_sha256sums(sums_raw.decode("utf-8")) != declared_sums:
        raise ValueError("SHA256SUMS in prepared bundle.tar.gz mismatches signed bundle.json")
    allowed = set(declared_sums) | {BUNDLE_SIGNATURE_FILENAME, "SHA256SUMS"}
    undeclared = sorted(set(regular_members) - allowed)
    if undeclared:
        raise ValueError(
            f"Prepared bundle.tar.gz contains undeclared files: {', '.join(undeclared)}"
        )
    if not allow_mock_encoder and mock_encoder_found:
        raise ValueError("Refusing to publish mock-SDK miro-ego-encoder to public OSS")


def _extract_https_origin_tuple(url: str) -> tuple[str, int]:
    require_https_url(url)
    parsed = urllib.parse.urlparse(url)
    if (
        parsed.scheme.lower() != "https"
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or not parsed.hostname
    ):
        raise ValueError(f"Invalid HTTPS URL origin: {url!r}")
    return (parsed.hostname.lower(), parsed.port or 443)


def _decompress_gzip_bounded(
    gz_path: Path, *, max_bytes: int, label: str
) -> tuple[int, str, bytes]:
    """Bounded gzip decompression from a verified regular non-symlink file."""
    fd, _st = _open_regular_nofollow(gz_path)
    try:
        with os.fdopen(fd, "rb") as raw_stream:
            fd = -1
            out = bytearray()
            hasher = hashlib.sha256()
            with gzip.GzipFile(fileobj=raw_stream, mode="rb") as gz:
                while True:
                    chunk = gz.read(65536)
                    if not chunk:
                        break
                    if len(out) + len(chunk) > max_bytes:
                        raise ValueError(f"{label} decompressed payload exceeds {max_bytes} bytes")
                    out.extend(chunk)
                    hasher.update(chunk)
    finally:
        if fd >= 0:
            os.close(fd)
    data = bytes(out)
    return len(data), hasher.hexdigest(), data


def load_base_bundle_files(
    base_source: Path,
    *,
    public_key_hex: str,
    allow_mock_encoder: bool = False,
) -> dict[str, Any]:
    """Load and cryptographically verify a base bundle dir or ``.tar``/``.tar.gz`` archive."""
    if base_source.is_symlink():
        raise ValueError(f"Base bundle path must not be a symlink: {base_source}")
    resolved_pub = normalize_public_key_hex(public_key_hex)

    if base_source.is_dir():
        info = load_and_verify_native_bundle(
            base_source,
            public_key_hex=resolved_pub,
            allow_mock_encoder=allow_mock_encoder,
        )
        bdir: Path = info["bundle_dir"]
        manifest: dict[str, Any] = info["manifest"]
        files: dict[str, tuple[int, str, bytes]] = {}
        for section in ("binaries", "assets"):
            for item in manifest[section]:
                rel = str(item["path"])
                exp_sz = int(item["bytes"])
                exp_sha = str(item["sha256"])
                raw = _read_regular_file_bounded(bdir / rel, MAX_BINARY_BYTES, rel)
                if len(raw) != exp_sz or sha256_bytes(raw) != exp_sha:
                    raise ValueError(f"Base bundle file digest changed while reading: {rel}")
                files[rel] = (exp_sz, exp_sha, raw)
        return {
            "version": info["version"],
            "commit": info["commit"],
            "files": files,
        }

    if not base_source.is_file():
        raise ValueError(f"Base bundle path does not exist: {base_source}")

    # Archive path (`.tar.gz`, `.tgz`, or `.tar`): verify signature & all members before trusting.
    fd, st = _open_regular_nofollow(base_source)
    if st.st_size <= 0 or st.st_size > MAX_TOTAL_BUNDLE_BYTES:
        os.close(fd)
        raise ValueError(f"Base bundle archive size {st.st_size} out of bounds")
    members_raw: dict[str, bytes] = {}
    total_unpacked = 0
    try:
        with os.fdopen(fd, "rb") as raw_stream:
            fd = -1
            magic = raw_stream.read(2)
            raw_stream.seek(0)
            is_gz = magic == b"\x1f\x8b"
            if is_gz:
                gz_ctx: Any = gzip.GzipFile(fileobj=raw_stream, mode="rb")
            else:
                gz_ctx = None
            tar_fileobj = gz_ctx if gz_ctx is not None else raw_stream
            try:
                with tarfile.open(fileobj=tar_fileobj, mode="r|") as tar:
                    count = 0
                    for member in tar:
                        count += 1
                        if count > MAX_BUNDLE_FILES + 16:
                            raise ValueError("Base bundle archive exceeds member count cap")
                        if member.isdir():
                            continue
                        if not member.isreg():
                            raise ValueError(
                                f"Non-regular member forbidden in base bundle: {member.name!r}"
                            )
                        rel = member.name[2:] if member.name.startswith("./") else member.name
                        validate_relative_path(rel)
                        if rel in members_raw:
                            raise ValueError(f"Duplicate member in base bundle archive: {rel}")
                        if member.size < 0 or member.size > MAX_BINARY_BYTES:
                            raise ValueError(f"Base bundle member size out of bounds: {rel}")
                        total_unpacked += member.size
                        if total_unpacked > MAX_TOTAL_BUNDLE_BYTES:
                            raise ValueError("Base bundle unpacked size exceeds cap")
                        extracted = tar.extractfile(member)
                        if extracted is None:
                            raise ValueError(f"Cannot read base bundle archive member: {rel}")
                        data = extracted.read(member.size + 1)
                        if len(data) != member.size:
                            raise ValueError(f"Truncated member in base bundle archive: {rel}")
                        members_raw[rel] = data
            finally:
                if gz_ctx is not None:
                    gz_ctx.close()
    finally:
        if fd >= 0:
            os.close(fd)

    manifest_raw = members_raw.get("bundle.json")
    sig_raw = members_raw.get(BUNDLE_SIGNATURE_FILENAME)
    if manifest_raw is None or sig_raw is None:
        raise ValueError("Base bundle archive missing bundle.json or bundle.json.sig")
    try:
        sig_text = sig_raw.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise ValueError("Base bundle bundle.json.sig is not ASCII") from exc
    _verify_ed25519_signature(resolved_pub, sig_text, BUNDLE_SIG_DOMAIN + manifest_raw)

    meta = json.loads(manifest_raw.decode("utf-8"))
    if not isinstance(meta, dict) or set(meta) - BUNDLE_MANIFEST_KEYS:
        raise ValueError("Invalid bundle.json schema in base bundle archive")
    if meta.get("schema") != BUNDLE_SCHEMA or meta.get("platform") != TARGET_PLATFORM:
        raise ValueError("Unexpected schema/platform in base bundle archive")
    version = str(meta.get("version", ""))
    commit = str(meta.get("commit", ""))
    if not MIRO_EGO_VERSION_RE.fullmatch(version) or not COMMIT_RE.fullmatch(commit):
        raise ValueError("Invalid version or commit in base bundle archive")

    files = {}
    for section in ("binaries", "assets"):
        entries = meta.get(section)
        if not isinstance(entries, list):
            raise ValueError(f"Malformed {section} in base bundle archive")
        for item in entries:
            rel = str(item["path"])
            exp_sz = int(item["bytes"])
            exp_sha = str(item["sha256"])
            raw = members_raw.get(rel)
            if raw is None or len(raw) != exp_sz or sha256_bytes(raw) != exp_sha:
                raise ValueError(f"Base bundle archive member mismatch: {rel}")
            if section == "binaries":
                validate_aarch64_elf64(raw[:64], rel)
                if (
                    not allow_mock_encoder
                    and rel == "bin/miro-ego-encoder"
                    and MOCK_ENCODER_MARKER in raw
                ):
                    raise ValueError("Base bundle contains mock-SDK encoder")
            files[rel] = (exp_sz, exp_sha, raw)
    return {"version": version, "commit": commit, "files": files}


def fetch_previous_public_release_bundle(
    config: dict[str, Any],
    dest_path: Path,
    *,
    public_key_hex: str,
    channel: str = DEFAULT_RELEASE_CHANNEL,
    current_commit: str | None = None,
) -> Path | None:
    """Fetch & verify the currently published public ``bundle.tar.gz`` via anonymous HTTPS.

    Requires ZERO OSS credentials so ``sign-release`` stays strictly isolated (REL-02/REL-03).
    Returns ``None`` cleanly when no signed previous release exists (e.g. 404 or same commit).
    """
    base_url = require_https_url(config["public_base_url"]).rstrip("/")
    expected_origin = _extract_https_origin_tuple(base_url)
    latest_url = f"{base_url}/latest.json"
    latest_sig_url = f"{base_url}/{RELEASE_MANIFEST_SIGNATURE_FILENAME}"

    headers = {"User-Agent": "miro-ego-release/0.3", "Cache-Control": "no-cache"}

    def _fetch_bounded_with_retry(url: str, max_bytes: int, timeout: int) -> bytes | None:
        for attempt in range(3):
            try:
                req = urllib.request.Request(url, headers=headers)
                with _urlopen_https(req, timeout=timeout) as r:
                    return r.read(max_bytes + 1)
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    return None
                if (exc.code == 429 or exc.code >= 500) and attempt < 2:
                    time.sleep(2 ** (attempt + 1))
                    continue
                raise
            except (urllib.error.URLError, TimeoutError, OSError):
                if attempt < 2:
                    time.sleep(2 ** (attempt + 1))
                    continue
                raise
        return None

    latest_raw = _fetch_bounded_with_retry(latest_url, MAX_MANIFEST_FILE_BYTES, 20)
    if latest_raw is None:
        print(
            "No previous public latest.json found (404); skipping delta base",
            file=sys.stderr,
        )
        return None
    if len(latest_raw) > MAX_MANIFEST_FILE_BYTES:
        raise ValueError("Previous public latest.json exceeds 128 KiB limit")

    sig_raw = _fetch_bounded_with_retry(latest_sig_url, MAX_SIG_FILE_BYTES, 20)
    if sig_raw is None:
        print(
            "Previous public latest.json.sig missing (404); skipping unsigned base",
            file=sys.stderr,
        )
        return None
    if len(sig_raw) > MAX_SIG_FILE_BYTES:
        raise ValueError("Previous public latest.json.sig exceeds size limit")

    sig_text = sig_raw.decode("ascii").strip()
    verify_release_manifest_signature(latest_raw, sig_text, public_key_hex, channel=channel)

    doc = json.loads(latest_raw.decode("utf-8"))
    if not isinstance(doc, dict) or doc.get("schema") != RELEASE_SCHEMA:
        raise ValueError("Previous public latest.json has unexpected schema")
    prev_commit = str(doc.get("commit", ""))
    if not COMMIT_RE.fullmatch(prev_commit):
        raise ValueError(f"Previous public latest.json has invalid commit: {prev_commit!r}")
    if current_commit is not None and prev_commit == current_commit:
        print(
            f"Previous public release matches target commit {prev_commit}; skipping self-delta",
            file=sys.stderr,
        )
        return None

    bundle_obj = doc.get("bundle")
    if not isinstance(bundle_obj, dict):
        raise ValueError("Previous public latest.json missing bundle metadata")
    b_url = str(bundle_obj.get("url", ""))
    b_bytes = bundle_obj.get("bytes")
    b_sha = str(bundle_obj.get("sha256", ""))
    if _extract_https_origin_tuple(b_url) != expected_origin:
        raise ValueError("Previous public bundle URL origin mismatches public_base_url")
    if (
        type(b_bytes) is not int
        or not (1 <= b_bytes <= MAX_TOTAL_BUNDLE_BYTES)
        or not SHA256_RE.fullmatch(b_sha)
    ):
        raise ValueError("Previous public bundle metadata invalid")

    tmp_path = dest_path.with_suffix(".part")
    for attempt in range(3):
        hasher = hashlib.sha256()
        total = 0
        try:
            with (
                _urlopen_https(urllib.request.Request(b_url, headers=headers), timeout=180) as resp,
                tmp_path.open("wb") as out,
            ):
                while chunk := resp.read(256 * 1024):
                    total += len(chunk)
                    if total > b_bytes:
                        raise ValueError("Previous public bundle download exceeded declared bytes")
                    out.write(chunk)
                    hasher.update(chunk)
            if total != b_bytes or hasher.hexdigest() != b_sha:
                raise ValueError("Previous public bundle download size/SHA-256 mismatch")
            os.replace(tmp_path, dest_path)
            break
        except urllib.error.HTTPError as exc:
            tmp_path.unlink(missing_ok=True)
            if (exc.code == 429 or exc.code >= 500) and attempt < 2:
                time.sleep(2 ** (attempt + 1))
                continue
            raise
        except (urllib.error.URLError, TimeoutError, OSError):
            tmp_path.unlink(missing_ok=True)
            if attempt < 2:
                time.sleep(2 ** (attempt + 1))
                continue
            raise
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
    print(
        f"Fetched verified previous release {doc.get('version')} ({prev_commit[:12]}, "
        f"{b_bytes} bytes) for delta generation",
        file=sys.stderr,
        flush=True,
    )
    return dest_path


def _prepare_delta_artifacts(
    *,
    info: dict[str, Any],
    output: Path,
    base_url: str,
    commit: str,
    version: str,
    archive_bytes: int,
    archive_sha: str,
    resolved_pub_hex: str,
    signing_seed: bytes,
    channel: str,
    config: dict[str, Any],
    base_bundles: list[Path] | None,
    fetch_previous_release: bool,
    allow_mock_encoder: bool,
) -> dict[str, Any]:
    """Emit CAS ``.gz`` objects, Layer B ``MEGO-DELTA-v1`` patches, and signed ``delta.json``."""
    bdir: Path = info["bundle_dir"]
    bundle_manifest: dict[str, Any] = info["manifest"]
    expected_entries: dict[str, tuple[int, str, bool]] = info["expected_entries"]

    cas_out_dir = output / "cas" / "sha256"
    cas_out_dir.mkdir(parents=True, exist_ok=True)

    delta_files: list[dict[str, Any]] = []
    target_payloads: dict[str, tuple[bytes, str, int]] = {}
    cas_uploads_by_key: dict[str, tuple[Path, str, int]] = {}

    for section in ("binaries", "assets"):
        for item in bundle_manifest[section]:
            rel = str(item["path"])
            exp_sz, exp_sha, exp_exec = expected_entries[rel]
            raw = _read_regular_file_bounded(bdir / rel, MAX_BINARY_BYTES, rel)
            if len(raw) != exp_sz or sha256_bytes(raw) != exp_sha:
                raise ValueError(f"Bundle payload changed during delta preparation: {rel}")
            gz_bytes = compress_deterministic_gzip(raw, compresslevel=9)
            gz_sha = sha256_bytes(gz_bytes)
            gz_len = len(gz_bytes)
            cas_rel_key = f"cas/sha256/{gz_sha}.gz"
            cas_local = cas_out_dir / f"{gz_sha}.gz"
            if not cas_local.exists():
                cas_local.write_bytes(gz_bytes)
                cas_local.chmod(0o644)
            cas_uploads_by_key[cas_rel_key] = (cas_local, gz_sha, gz_len)
            target_payloads[rel] = (raw, exp_sha, gz_len)
            delta_files.append(
                {
                    "path": rel,
                    "bytes": exp_sz,
                    "sha256": exp_sha,
                    "executable": exp_exec,
                    "object": {
                        "url": f"{base_url}/{cas_rel_key}",
                        "bytes": gz_len,
                        "sha256": gz_sha,
                    },
                }
            )

    # Collect verified base bundles from explicit --base-bundle args and optional public fetch.
    loaded_bases: list[dict[str, Any]] = []
    seen_base_commits: set[str] = set()
    with tempfile.TemporaryDirectory(prefix="miro-ego-delta-base-") as tmp_base_dir:
        candidate_paths: list[Path] = list(base_bundles or [])
        if fetch_previous_release:
            prev_path = fetch_previous_public_release_bundle(
                config,
                Path(tmp_base_dir) / "previous-bundle.tar.gz",
                public_key_hex=resolved_pub_hex,
                channel=channel,
                current_commit=commit,
            )
            if prev_path is not None:
                candidate_paths.append(prev_path)

        for src_path in candidate_paths:
            base_info = load_base_bundle_files(
                src_path,
                public_key_hex=resolved_pub_hex,
                allow_mock_encoder=allow_mock_encoder,
            )
            base_commit = str(base_info["commit"])
            if base_commit == commit or base_commit in seen_base_commits:
                continue
            seen_base_commits.add(base_commit)
            loaded_bases.append(base_info)

    delta_patches: list[dict[str, Any]] = []
    patch_uploads_by_key: dict[str, tuple[Path, str, int]] = {}
    seen_patch_pairs: set[tuple[str, str, str]] = set()
    deltas_out_dir = output / "deltas"

    for base_info in loaded_bases:
        base_version = str(base_info["version"])
        base_commit = str(base_info["commit"])
        base_files: dict[str, tuple[int, str, bytes]] = base_info["files"]
        for rel, (target_raw, target_sha, target_gz_len) in target_payloads.items():
            base_entry = base_files.get(rel)
            if base_entry is None:
                continue
            base_sz, base_sha, base_raw = base_entry
            if base_sha == target_sha:
                continue
            if not rel.startswith("bin/") and len(target_raw) < DELTA_MIN_ASSET_BYTES:
                continue
            pair_key = (rel, base_sha, target_sha)
            if pair_key in seen_patch_pairs:
                continue
            seen_patch_pairs.add(pair_key)

            raw_patch = generate_delta_patch(base_raw, target_raw)
            if apply_delta_patch(base_raw, raw_patch) != target_raw:
                raise ValueError(f"Delta patch self-verification failed for {rel}")
            gz_patch = compress_deterministic_gzip(raw_patch, compresslevel=9)
            if len(gz_patch) >= target_gz_len:
                continue

            patch_raw_sha = sha256_bytes(raw_patch)
            patch_gz_sha = sha256_bytes(gz_patch)
            patch_gz_len = len(gz_patch)
            deltas_out_dir.mkdir(parents=True, exist_ok=True)
            patch_local = deltas_out_dir / f"{patch_gz_sha}.patch.gz"
            if not patch_local.exists():
                patch_local.write_bytes(gz_patch)
                patch_local.chmod(0o644)
            patch_rel_key = f"releases/{commit}/deltas/{patch_gz_sha}.patch.gz"
            patch_uploads_by_key[patch_rel_key] = (patch_local, patch_gz_sha, patch_gz_len)
            delta_patches.append(
                {
                    "path": rel,
                    "base_version": base_version,
                    "base_commit": base_commit,
                    "base_bytes": base_sz,
                    "base_sha256": base_sha,
                    "target_bytes": len(target_raw),
                    "target_sha256": target_sha,
                    "patch_format": DELTA_PATCH_FORMAT,
                    "patch_raw_bytes": len(raw_patch),
                    "patch_raw_sha256": patch_raw_sha,
                    "patch": {
                        "url": f"{base_url}/{patch_rel_key}",
                        "bytes": patch_gz_len,
                        "sha256": patch_gz_sha,
                    },
                }
            )

    bundle_json_text = _read_regular_file_bounded(
        bdir / "bundle.json", MAX_MANIFEST_FILE_BYTES, "bundle.json"
    ).decode("utf-8")
    bundle_sig_text = _read_regular_file_bounded(
        bdir / BUNDLE_SIGNATURE_FILENAME, MAX_SIG_FILE_BYTES, BUNDLE_SIGNATURE_FILENAME
    ).decode("ascii")
    sha256sums_text = _read_regular_file_bounded(
        bdir / "SHA256SUMS", MAX_SHA256SUMS_FILE_BYTES, "SHA256SUMS"
    ).decode("utf-8")

    delta_doc: dict[str, Any] = {
        "schema": DELTA_MANIFEST_SCHEMA,
        "platform": TARGET_PLATFORM,
        "target_version": version,
        "target_commit": commit,
        "bundle_bytes": archive_bytes,
        "bundle_sha256": archive_sha,
        "bundle_manifest_sha256": info["manifest_sha256"],
        "public_key_hex": resolved_pub_hex,
        "bundle_json": bundle_json_text,
        "bundle_json_sig": bundle_sig_text,
        "sha256sums": sha256sums_text,
        "files": delta_files,
        "deltas": delta_patches,
    }
    delta_bytes = (json.dumps(delta_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if len(delta_bytes) > MAX_DELTA_MANIFEST_FILE_BYTES:
        raise ValueError(
            f"Generated delta.json ({len(delta_bytes)} bytes) exceeds "
            f"{MAX_DELTA_MANIFEST_FILE_BYTES} byte cap"
        )
    delta_sha = sha256_bytes(delta_bytes)
    delta_path = output / DELTA_MANIFEST_FILENAME
    delta_path.write_bytes(delta_bytes)
    delta_path.chmod(0o644)

    delta_sig_hex, _ = sign_delta_manifest_bytes(delta_bytes, signing_seed, channel=channel)
    verify_delta_manifest_signature(delta_bytes, delta_sig_hex, resolved_pub_hex, channel=channel)
    delta_sig_bytes = f"{delta_sig_hex}\n".encode("ascii")
    delta_sig_sha = sha256_bytes(delta_sig_bytes)
    delta_sig_path = output / DELTA_MANIFEST_SIGNATURE_FILENAME
    delta_sig_path.write_bytes(delta_sig_bytes)
    delta_sig_path.chmod(0o644)

    return {
        "delta_enabled": True,
        "delta_manifest": delta_doc,
        "delta_key": f"releases/{commit}/{DELTA_MANIFEST_FILENAME}",
        "delta_bytes": delta_bytes,
        "delta_sha256": delta_sha,
        "delta_sig_key": f"releases/{commit}/{DELTA_MANIFEST_SIGNATURE_FILENAME}",
        "delta_sig_bytes": delta_sig_bytes,
        "delta_sig_sha256": delta_sig_sha,
        "delta_cas_uploads": [
            (rel_key, local, sha, sz)
            for rel_key, (local, sha, sz) in sorted(cas_uploads_by_key.items())
        ],
        "delta_patch_uploads": [
            (rel_key, local, sha, sz)
            for rel_key, (local, sha, sz) in sorted(patch_uploads_by_key.items())
        ],
    }


def _verify_prepared_delta_artifacts(
    *,
    prepared_dir: Path,
    manifest: dict[str, Any],
    base_url: str,
    resolved_pub_hex: str,
    channel: str,
) -> dict[str, Any]:
    """Verify prepared delta.json, delta.json.sig, cas/sha256/*.gz, and deltas/*.patch.gz
    using public key ONLY (zero signing seed).
    """
    delta_path = prepared_dir / DELTA_MANIFEST_FILENAME
    delta_sig_path = prepared_dir / DELTA_MANIFEST_SIGNATURE_FILENAME
    cas_dir = prepared_dir / "cas"
    deltas_dir = prepared_dir / "deltas"

    any_delta_present = any(
        p.exists() or p.is_symlink() for p in (delta_path, delta_sig_path, cas_dir, deltas_dir)
    )
    if not any_delta_present:
        return {"delta_enabled": False}

    delta_bytes = _read_regular_file_bounded(
        delta_path, MAX_DELTA_MANIFEST_FILE_BYTES, DELTA_MANIFEST_FILENAME
    )
    delta_sig_bytes = _read_regular_file_bounded(
        delta_sig_path, MAX_SIG_FILE_BYTES, DELTA_MANIFEST_SIGNATURE_FILENAME
    )
    try:
        delta_sig_text = delta_sig_bytes.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise ValueError("Invalid ASCII in prepared delta.json.sig") from exc
    verify_delta_manifest_signature(delta_bytes, delta_sig_text, resolved_pub_hex, channel=channel)

    delta_doc = json.loads(delta_bytes.decode("utf-8"))
    if not isinstance(delta_doc, dict):
        raise ValueError("Prepared delta.json must be a JSON object")
    extra_keys = set(delta_doc) - DELTA_MANIFEST_ALLOWED_KEYS
    if extra_keys:
        raise ValueError(f"Prepared delta.json contains unknown field(s): {sorted(extra_keys)}")
    if delta_doc.get("schema") != DELTA_MANIFEST_SCHEMA:
        raise ValueError(f"Unexpected prepared delta.json schema: {delta_doc.get('schema')!r}")
    if delta_doc.get("platform") != TARGET_PLATFORM:
        raise ValueError(f"Unexpected prepared delta.json platform: {delta_doc.get('platform')!r}")

    version = str(manifest["version"])
    commit = str(manifest["commit"])
    b_bytes = int(manifest["bundle"]["bytes"])
    b_sha = str(manifest["bundle"]["sha256"])
    m_sha = manifest.get("manifest_sha256")
    if (
        delta_doc.get("target_version") != version
        or delta_doc.get("target_commit") != commit
        or delta_doc.get("bundle_bytes") != b_bytes
        or delta_doc.get("bundle_sha256") != b_sha
        or delta_doc.get("public_key_hex") != resolved_pub_hex
    ):
        raise ValueError("Prepared delta.json does not match signed latest.json")

    embedded_bjson = delta_doc.get("bundle_json")
    embedded_bsig = delta_doc.get("bundle_json_sig")
    embedded_sums = delta_doc.get("sha256sums")
    if (
        not isinstance(embedded_bjson, str)
        or not isinstance(embedded_bsig, str)
        or not isinstance(embedded_sums, str)
    ):
        raise ValueError("Prepared delta.json missing embedded bundle metadata strings")
    embedded_bjson_bytes = embedded_bjson.encode("utf-8")
    _verify_ed25519_signature(
        resolved_pub_hex,
        embedded_bsig.strip(),
        BUNDLE_SIG_DOMAIN + embedded_bjson_bytes,
    )
    actual_msha = sha256_bytes(embedded_bjson_bytes)
    if delta_doc.get("bundle_manifest_sha256") != actual_msha or (
        m_sha is not None and actual_msha != m_sha
    ):
        raise ValueError("Prepared delta.json bundle_manifest_sha256 mismatch")

    bmeta = json.loads(embedded_bjson)
    expected_files: dict[str, tuple[int, str, bool]] = {}
    for section in ("binaries", "assets"):
        for item in bmeta[section]:
            expected_files[str(item["path"])] = (
                int(item["bytes"]),
                str(item["sha256"]),
                bool(item.get("executable", False)),
            )
    expected_sums = {rel: sha for rel, (_sz, sha, _ex) in expected_files.items()}
    expected_sums["bundle.json"] = actual_msha
    if _parse_sha256sums(embedded_sums) != expected_sums:
        raise ValueError("Prepared delta.json sha256sums mismatches embedded bundle.json")

    raw_files = delta_doc.get("files")
    if not isinstance(raw_files, list) or len(raw_files) != len(expected_files):
        raise ValueError("Prepared delta.json files list mismatches embedded bundle.json")

    cas_uploads_by_key: dict[str, tuple[Path, str, int]] = {}
    allowed_cas_paths: set[str] = set()
    seen_file_paths: set[str] = set()
    for item in raw_files:
        if not isinstance(item, dict) or set(item) - DELTA_FILE_ALLOWED_KEYS:
            raise ValueError("Prepared delta.json contains malformed file entry")
        rel = str(item.get("path", ""))
        if rel in seen_file_paths or rel not in expected_files:
            raise ValueError(f"Prepared delta.json invalid or duplicate file entry: {rel!r}")
        seen_file_paths.add(rel)
        exp_sz, exp_sha, exp_exec = expected_files[rel]
        if (
            item.get("bytes") != exp_sz
            or item.get("sha256") != exp_sha
            or item.get("executable") != exp_exec
        ):
            raise ValueError(f"Prepared delta.json entry metadata mismatch: {rel}")
        obj = item.get("object")
        if not isinstance(obj, dict) or set(obj) != DELTA_OBJECT_ALLOWED_KEYS:
            raise ValueError(f"Prepared delta.json malformed object metadata for {rel}")
        gz_sz = obj["bytes"]
        gz_sha = obj["sha256"]
        gz_url = obj["url"]
        if (
            type(gz_sz) is not int
            or not (1 <= gz_sz <= MAX_BINARY_BYTES)
            or not isinstance(gz_sha, str)
            or not SHA256_RE.fullmatch(gz_sha)
        ):
            raise ValueError(f"Prepared delta.json invalid CAS object size/sha256 for {rel}")
        cas_rel_key = f"cas/sha256/{gz_sha}.gz"
        if gz_url != f"{base_url}/{cas_rel_key}":
            raise ValueError(f"Prepared delta.json CAS URL mismatch for {rel}: {gz_url!r}")
        cas_local = prepared_dir / cas_rel_key
        act_gz_sz, act_gz_sha, _, _ = _hash_regular_file_nofollow(
            cas_local, MAX_BINARY_BYTES, cas_rel_key
        )
        if act_gz_sz != gz_sz or act_gz_sha != gz_sha:
            raise ValueError(f"Prepared CAS object {cas_rel_key} size/SHA-256 mismatch")
        dec_sz, dec_sha, _ = _decompress_gzip_bounded(
            cas_local, max_bytes=exp_sz, label=cas_rel_key
        )
        if dec_sz != exp_sz or dec_sha != exp_sha:
            raise ValueError(f"Prepared CAS object {cas_rel_key} decompressed digest mismatch")
        cas_uploads_by_key[cas_rel_key] = (cas_local, gz_sha, gz_sz)
        allowed_cas_paths.add(cas_rel_key)

    raw_deltas = delta_doc.get("deltas", [])
    if not isinstance(raw_deltas, list) or len(raw_deltas) > MAX_DELTA_ENTRIES:
        raise ValueError("Prepared delta.json deltas list invalid or exceeds cap")
    patch_uploads_by_key: dict[str, tuple[Path, str, int]] = {}
    allowed_delta_paths: set[str] = set()
    for p_item in raw_deltas:
        if not isinstance(p_item, dict) or set(p_item) - DELTA_PATCH_ENTRY_ALLOWED_KEYS:
            raise ValueError("Prepared delta.json contains malformed delta patch entry")
        rel = str(p_item.get("path", ""))
        if rel not in expected_files:
            raise ValueError(f"Prepared delta.json patch references undeclared path: {rel!r}")
        exp_sz, exp_sha, _ = expected_files[rel]
        if p_item.get("target_bytes") != exp_sz or p_item.get("target_sha256") != exp_sha:
            raise ValueError(f"Prepared delta.json patch target mismatch for {rel}")
        if p_item.get("patch_format") != DELTA_PATCH_FORMAT:
            raise ValueError(f"Unsupported patch_format in prepared delta.json: {p_item!r}")
        raw_sz = p_item.get("patch_raw_bytes")
        raw_sha = p_item.get("patch_raw_sha256")
        if (
            type(raw_sz) is not int
            or not (DELTA_PATCH_HEADER_LEN <= raw_sz <= MAX_DELTA_PATCH_RAW_BYTES)
            or not isinstance(raw_sha, str)
            or not SHA256_RE.fullmatch(raw_sha)
        ):
            raise ValueError(f"Invalid patch_raw metadata in prepared delta.json for {rel}")
        p_obj = p_item.get("patch")
        if not isinstance(p_obj, dict) or set(p_obj) != DELTA_OBJECT_ALLOWED_KEYS:
            raise ValueError(f"Malformed patch object in prepared delta.json for {rel}")
        pgz_sz = p_obj["bytes"]
        pgz_sha = p_obj["sha256"]
        pgz_url = p_obj["url"]
        if (
            type(pgz_sz) is not int
            or not (1 <= pgz_sz <= MAX_BINARY_BYTES)
            or not isinstance(pgz_sha, str)
            or not SHA256_RE.fullmatch(pgz_sha)
        ):
            raise ValueError(f"Invalid patch compressed metadata in delta.json for {rel}")
        patch_rel_key = f"releases/{commit}/deltas/{pgz_sha}.patch.gz"
        if pgz_url != f"{base_url}/{patch_rel_key}":
            raise ValueError(f"Prepared delta.json patch URL mismatch for {rel}: {pgz_url!r}")
        local_rel = f"deltas/{pgz_sha}.patch.gz"
        patch_local = prepared_dir / local_rel
        act_pgz_sz, act_pgz_sha, _, _ = _hash_regular_file_nofollow(
            patch_local, MAX_BINARY_BYTES, local_rel
        )
        if act_pgz_sz != pgz_sz or act_pgz_sha != pgz_sha:
            raise ValueError(f"Prepared delta patch {local_rel} size/SHA-256 mismatch")
        dec_sz, dec_sha, dec_raw = _decompress_gzip_bounded(
            patch_local, max_bytes=raw_sz, label=local_rel
        )
        if dec_sz != raw_sz or dec_sha != raw_sha:
            raise ValueError(f"Prepared delta patch {local_rel} decompressed digest mismatch")
        hdr = parse_delta_patch_header(dec_raw)
        if (
            hdr["base_len"] != p_item.get("base_bytes")
            or hdr["base_sha256"] != p_item.get("base_sha256")
            or hdr["target_len"] != exp_sz
            or hdr["target_sha256"] != exp_sha
        ):
            raise ValueError(f"Prepared delta patch {local_rel} header mismatches delta.json")
        patch_uploads_by_key[patch_rel_key] = (patch_local, pgz_sha, pgz_sz)
        allowed_delta_paths.add(local_rel)

    # Reject symlinks or undeclared extra files under cas/ and deltas/.
    for tree_root, allowed_set, label in (
        (cas_dir, allowed_cas_paths, "cas"),
        (deltas_dir, allowed_delta_paths, "deltas"),
    ):
        if tree_root.is_symlink():
            raise ValueError(f"Symlink forbidden at prepared {label} directory")
        if not tree_root.exists():
            if allowed_set:
                raise ValueError(f"Missing prepared {label} directory")
            continue
        actual_set: set[str] = set()
        for entry in tree_root.rglob("*"):
            if entry.is_symlink():
                raise ValueError(f"Symlink forbidden in prepared {label}/: {entry}")
            if entry.is_dir():
                continue
            if not entry.is_file():
                raise ValueError(f"Special file forbidden in prepared {label}/: {entry}")
            actual_set.add(entry.relative_to(prepared_dir).as_posix())
        undeclared = sorted(actual_set - allowed_set)
        if undeclared:
            raise ValueError(
                f"Prepared {label}/ contains undeclared file(s): {', '.join(undeclared)}"
            )

    return {
        "delta_enabled": True,
        "delta_manifest": delta_doc,
        "delta_key": f"releases/{commit}/{DELTA_MANIFEST_FILENAME}",
        "delta_bytes": delta_bytes,
        "delta_sha256": sha256_bytes(delta_bytes),
        "delta_sig_key": f"releases/{commit}/{DELTA_MANIFEST_SIGNATURE_FILENAME}",
        "delta_sig_bytes": delta_sig_bytes,
        "delta_sig_sha256": sha256_bytes(delta_sig_bytes),
        "delta_cas_uploads": [
            (rel_key, local, sha, sz)
            for rel_key, (local, sha, sz) in sorted(cas_uploads_by_key.items())
        ],
        "delta_patch_uploads": [
            (rel_key, local, sha, sz)
            for rel_key, (local, sha, sz) in sorted(patch_uploads_by_key.items())
        ],
    }


def prepare(
    bundle_dir: Path,
    output: Path,
    config: dict[str, Any],
    *,
    release_notes: str | None = None,
    public_key_hex: str | None = None,
    signing_seed_hex: str | None = None,
    channel: str = DEFAULT_RELEASE_CHANNEL,
    expected_version: str | None = None,
    expected_commit: str | None = None,
    allow_mock_encoder: bool = False,
    allow_dev_signing_key: bool = False,
    require_shellcheck: bool = False,
    emit_delta: bool = False,
    base_bundles: list[Path] | None = None,
    fetch_previous_release: bool = False,
) -> dict[str, Any]:
    validated_channel = validate_release_channel(channel)
    info = load_and_verify_native_bundle(
        bundle_dir,
        public_key_hex=public_key_hex,
        allow_mock_encoder=allow_mock_encoder,
        allow_dev_signing_key=allow_dev_signing_key,
        expected_version=expected_version,
        expected_commit=expected_commit,
    )
    signing_seed = resolve_signing_seed(
        signing_seed_hex, allow_dev_signing_key=allow_dev_signing_key
    )
    resolved_pub_hex = info["public_key_hex"]
    _, derived_pub_hex = sign_release_manifest_bytes(b"", signing_seed, channel=validated_channel)
    if derived_pub_hex != resolved_pub_hex:
        raise ValueError("Signing seed public key does not match trusted bundle public_key_hex")

    if output.is_symlink():
        raise ValueError(f"Output directory must not be a symlink: {output}")
    if output.exists() and any(output.iterdir()):
        raise ValueError(f"Output directory must be empty: {output}")
    output.mkdir(parents=True, exist_ok=True)

    archive_path = output / "bundle.tar.gz"
    archive_bytes, archive_sha = write_deterministic_targz(
        info["bundle_dir"],
        archive_path,
        allowed_files=info["allowed_files"],
        expected_entries=info["expected_entries"],
    )

    base_url = require_https_url(config["public_base_url"]).rstrip("/")
    commit = info["commit"]
    version = info["version"]
    bundle_key = f"releases/{commit}/{archive_sha}.tar.gz"

    manifest: dict[str, Any] = {
        "schema": RELEASE_SCHEMA,
        "platform": TARGET_PLATFORM,
        "version": version,
        "commit": commit,
        "bundle": {
            "url": f"{base_url}/{bundle_key}",
            "bytes": archive_bytes,
            "sha256": archive_sha,
        },
        "manifest_sha256": info["manifest_sha256"],
        "public_key_hex": resolved_pub_hex,
    }
    if release_notes is not None:
        cleaned_notes = release_notes.strip()
        if not cleaned_notes or len(cleaned_notes) > 16000:
            raise ValueError("release_notes must be 1..=16000 characters")
        manifest["release_notes"] = cleaned_notes
        manifest["published_at"] = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    latest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    latest_sha = sha256_bytes(latest_bytes)
    manifest_key = f"releases/{commit}/{latest_sha}.json"
    latest_path = output / "latest.json"
    latest_path.write_bytes(latest_bytes)
    latest_path.chmod(0o644)

    manifest_sig_hex, _ = sign_release_manifest_bytes(
        latest_bytes, signing_seed, channel=validated_channel
    )
    verify_release_manifest_signature(
        latest_bytes, manifest_sig_hex, resolved_pub_hex, channel=validated_channel
    )
    manifest_sig_bytes = f"{manifest_sig_hex}\n".encode("ascii")
    manifest_sig_sha = sha256_bytes(manifest_sig_bytes)
    manifest_sig_key = f"releases/{commit}/{latest_sha}.json.sig"
    manifest_sig_path = output / RELEASE_MANIFEST_SIGNATURE_FILENAME
    manifest_sig_path.write_bytes(manifest_sig_bytes)
    manifest_sig_path.chmod(0o644)

    install_text = render_install_script(base_url, resolved_pub_hex, channel=validated_channel)
    install_bytes = install_text.encode("utf-8")
    install_sha = sha256_bytes(install_bytes)
    install_path = output / "install.sh"
    install_path.write_bytes(install_bytes)
    install_path.chmod(0o755)
    shellcheck_ran = validate_install_script(install_path, require_shellcheck=require_shellcheck)

    delta_result: dict[str, Any] = {"delta_enabled": False}
    if emit_delta or base_bundles or fetch_previous_release:
        delta_result = _prepare_delta_artifacts(
            info=info,
            output=output,
            base_url=base_url,
            commit=commit,
            version=version,
            archive_bytes=archive_bytes,
            archive_sha=archive_sha,
            resolved_pub_hex=resolved_pub_hex,
            signing_seed=signing_seed,
            channel=validated_channel,
            config=config,
            base_bundles=base_bundles,
            fetch_previous_release=fetch_previous_release,
            allow_mock_encoder=allow_mock_encoder,
        )

    return {
        "output": output,
        "channel": validated_channel,
        "public_key_hex": resolved_pub_hex,
        "manifest": manifest,
        "bundle_key": bundle_key,
        "bundle_path": archive_path,
        "bundle_bytes": archive_bytes,
        "bundle_sha256": archive_sha,
        "manifest_key": manifest_key,
        "manifest_bytes": latest_bytes,
        "manifest_sha256": latest_sha,
        "manifest_sig_key": manifest_sig_key,
        "manifest_sig_bytes": manifest_sig_bytes,
        "manifest_sig_sha256": manifest_sig_sha,
        "install_bytes": install_bytes,
        "install_sha256": install_sha,
        "install_validated_sha256": install_sha,
        "install_validated_shellcheck": shellcheck_ran,
        **delta_result,
    }


def load_and_verify_prepared_release(
    prepared_dir: Path,
    config: dict[str, Any],
    *,
    public_key_hex: str | None = None,
    channel: str = DEFAULT_RELEASE_CHANNEL,
    expected_version: str | None = None,
    expected_commit: str | None = None,
    allow_mock_encoder: bool = False,
    allow_dev_signing_key: bool = False,
    require_shellcheck: bool = False,
) -> dict[str, Any]:
    """Verify an already-signed release output directory using public key only (zero seed)."""
    validated_channel = validate_release_channel(channel)
    if prepared_dir.is_symlink() or not prepared_dir.is_dir():
        raise ValueError(
            f"Prepared release directory does not exist or is a symlink: {prepared_dir}"
        )
    prepared_dir = prepared_dir.resolve()
    resolved_pub_hex = _resolve_publish_public_key_hex(
        public_key_hex, allow_dev_signing_key=allow_dev_signing_key
    )
    base_url = require_https_url(config["public_base_url"]).rstrip("/")

    latest_bytes = _read_regular_file_bounded(
        prepared_dir / "latest.json", MAX_MANIFEST_FILE_BYTES, "latest.json"
    )
    sig_bytes = _read_regular_file_bounded(
        prepared_dir / RELEASE_MANIFEST_SIGNATURE_FILENAME,
        MAX_SIG_FILE_BYTES,
        RELEASE_MANIFEST_SIGNATURE_FILENAME,
    )
    try:
        sig_text = sig_bytes.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise ValueError("Invalid Ed25519 latest.json.sig format") from exc
    verify_release_manifest_signature(
        latest_bytes, sig_text, resolved_pub_hex, channel=validated_channel
    )

    manifest = json.loads(latest_bytes.decode("utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("Prepared latest.json must be a JSON object")
    extra_keys = set(manifest) - RELEASE_MANIFEST_ALLOWED_KEYS
    if extra_keys:
        raise ValueError(f"Prepared latest.json contains unknown field(s): {sorted(extra_keys)}")
    if manifest.get("schema") != RELEASE_SCHEMA:
        raise ValueError(f"Unexpected latest.json schema: {manifest.get('schema')!r}")
    if manifest.get("platform") != TARGET_PLATFORM:
        raise ValueError(f"Unexpected latest.json platform: {manifest.get('platform')!r}")

    version = manifest.get("version")
    commit = manifest.get("commit")
    if not isinstance(version, str) or not MIRO_EGO_VERSION_RE.fullmatch(version):
        raise ValueError(f"Invalid version in prepared latest.json: {version!r}")
    if not isinstance(commit, str) or not COMMIT_RE.fullmatch(commit):
        raise ValueError(f"Invalid commit in prepared latest.json: {commit!r}")
    if expected_version is not None and version != expected_version:
        raise ValueError(f"Prepared version {version!r} != tag version {expected_version!r}")
    if expected_commit is not None and commit != expected_commit:
        raise ValueError(f"Prepared commit {commit!r} != tag commit {expected_commit!r}")

    manifest_pub = manifest.get("public_key_hex")
    if not isinstance(manifest_pub, str) or manifest_pub.strip().lower() != resolved_pub_hex:
        raise ValueError("Prepared latest.json public_key_hex does not match trusted public key")

    bundle = manifest.get("bundle")
    if not isinstance(bundle, dict) or set(bundle) != RELEASE_BUNDLE_ALLOWED_KEYS:
        raise ValueError("Prepared latest.json has malformed bundle object")
    b_bytes = bundle.get("bytes")
    b_sha = bundle.get("sha256")
    b_url = bundle.get("url")
    if (
        type(b_bytes) is not int
        or not (1 <= b_bytes <= MAX_TOTAL_BUNDLE_BYTES)
        or not isinstance(b_sha, str)
        or not SHA256_RE.fullmatch(b_sha)
        or not isinstance(b_url, str)
    ):
        raise ValueError("Prepared latest.json has invalid bundle metadata")
    bundle_key = f"releases/{commit}/{b_sha}.tar.gz"
    expected_bundle_url = f"{base_url}/{bundle_key}"
    if b_url != expected_bundle_url:
        raise ValueError(f"Prepared latest.json bundle.url {b_url!r} != {expected_bundle_url!r}")

    archive_path = prepared_dir / "bundle.tar.gz"
    actual_bytes, actual_sha, _, _ = _hash_regular_file_nofollow(
        archive_path, MAX_TOTAL_BUNDLE_BYTES, "bundle.tar.gz"
    )
    if actual_bytes != b_bytes or actual_sha != b_sha:
        raise ValueError("Prepared bundle.tar.gz size/SHA-256 mismatches signed latest.json")

    expected_manifest_sha = manifest.get("manifest_sha256")
    if expected_manifest_sha is not None and (
        not isinstance(expected_manifest_sha, str) or not SHA256_RE.fullmatch(expected_manifest_sha)
    ):
        raise ValueError("Prepared latest.json has invalid manifest_sha256")

    _verify_archive_ustar_and_signature(
        archive_path,
        public_key_hex=resolved_pub_hex,
        expected_version=version,
        expected_commit=commit,
        expected_manifest_sha256=expected_manifest_sha,
        allow_mock_encoder=allow_mock_encoder,
    )

    install_path = prepared_dir / "install.sh"
    install_bytes = _read_regular_file_bounded(install_path, MAX_INSTALL_SCRIPT_BYTES, "install.sh")
    expected_install_bytes = render_install_script(
        base_url, resolved_pub_hex, channel=validated_channel
    ).encode("utf-8")
    if install_bytes != expected_install_bytes:
        raise ValueError("Prepared install.sh does not match deterministic rendered installer")
    shellcheck_ran = validate_install_script(install_path, require_shellcheck=require_shellcheck)

    latest_sha = sha256_bytes(latest_bytes)
    install_sha = sha256_bytes(install_bytes)
    delta_result = _verify_prepared_delta_artifacts(
        prepared_dir=prepared_dir,
        manifest=manifest,
        base_url=base_url,
        resolved_pub_hex=resolved_pub_hex,
        channel=validated_channel,
    )
    return {
        "output": prepared_dir,
        "channel": validated_channel,
        "public_key_hex": resolved_pub_hex,
        "manifest": manifest,
        "bundle_key": bundle_key,
        "bundle_path": archive_path,
        "bundle_bytes": actual_bytes,
        "bundle_sha256": actual_sha,
        "manifest_key": f"releases/{commit}/{latest_sha}.json",
        "manifest_bytes": latest_bytes,
        "manifest_sha256": latest_sha,
        "manifest_sig_key": f"releases/{commit}/{latest_sha}.json.sig",
        "manifest_sig_bytes": sig_bytes,
        "manifest_sig_sha256": sha256_bytes(sig_bytes),
        "install_bytes": install_bytes,
        "install_sha256": install_sha,
        "install_validated_sha256": install_sha,
        "install_validated_shellcheck": shellcheck_ran,
        **delta_result,
    }


def load_oss_credentials(aliyun_profile: str | None) -> tuple[str, str, str | None]:
    if aliyun_profile:
        cfg_path = Path.home() / ".aliyun" / "config.json"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        for prof in cfg.get("profiles", []):
            if prof.get("name") == aliyun_profile:
                return (
                    str(prof["access_key_id"]),
                    str(prof["access_key_secret"]),
                    prof.get("sts_token") or None,
                )
        raise ValueError(f"Aliyun CLI profile not found: {aliyun_profile}")

    ak = os.environ.get("OSS_ACCESS_KEY_ID", "").strip()
    sk = os.environ.get("OSS_ACCESS_KEY_SECRET", "").strip()
    st = os.environ.get("OSS_SESSION_TOKEN", "").strip() or None
    if not ak or not sk:
        raise ValueError("OSS_ACCESS_KEY_ID and OSS_ACCESS_KEY_SECRET are required to publish")
    return ak, sk, st


_PUBLISH_LOCK_TTL_SECONDS = 900


def _is_oss_not_found(exc: Exception, oss2_mod: Any) -> bool:
    no_such_key = getattr(getattr(oss2_mod, "exceptions", None), "NoSuchKey", None)
    if no_such_key is not None and isinstance(exc, no_such_key):
        return True
    return getattr(exc, "status", 0) == 404 or getattr(exc, "code", "") == "NoSuchKey"


def _is_oss_already_exists(exc: Exception, oss2_mod: Any) -> bool:
    already_exists = getattr(getattr(oss2_mod, "exceptions", None), "ObjectAlreadyExists", None)
    if already_exists is not None and isinstance(exc, already_exists):
        return True
    return getattr(exc, "status", 0) == 409 and getattr(exc, "code", "") == "FileAlreadyExists"


def _is_oss_access_denied(exc: Exception) -> bool:
    return getattr(exc, "status", 0) == 403 or getattr(exc, "code", "") == "AccessDenied"


def _is_oss_append_unsupported(exc: Exception) -> bool:
    if isinstance(exc, (AttributeError, NotImplementedError)):
        return True
    code = str(getattr(exc, "code", "") or "")
    if code in ("OperationNotSupported", "ObjectNotAppendable", "NotImplemented"):
        return True
    return getattr(exc, "status", 0) == 400 and "append" in code.lower()


def _is_oss_position_conflict(exc: Exception, oss2_mod: Any) -> bool:
    code = str(getattr(exc, "code", "") or "")
    if code == "PositionNotEqualToLength":
        return True
    if _is_oss_already_exists(exc, oss2_mod):
        return True
    return getattr(exc, "status", 0) == 409 and not _is_oss_append_unsupported(exc)


def _cache_bust_https_url(url: str) -> str:
    require_https_url(url)
    sep = "&" if "?" in url else "?"
    return f"{url}{sep}_cb={uuid.uuid4().hex}"


def _fmt_oss_err(op: str, key: str, exc: Exception) -> str:
    return (
        f"OSS {op}({key}) failed: {type(exc).__name__} "
        f"HTTP {getattr(exc, 'status', '?')} code={getattr(exc, 'code', '?')}"
    )


def _read_lock_raw(
    bucket: Any,
    lock_key: str,
    public_lock_url: str | None,
    oss2_mod: Any,
    *,
    max_bytes: int = MAX_LOCK_FILE_BYTES,
) -> tuple[str, bytes | None]:
    """Read raw lock bytes via SDK or cache-busted HTTPS fallback; fail CLOSED on transport errors.

    Returns ``("ok", bytes)``, ``("missing", None)``, or ``("access_denied", None)``.
    """
    try:
        existing = bucket.get_object(lock_key)
        raw = existing.read(max_bytes + 1)
    except Exception as exc:
        if _is_oss_not_found(exc, oss2_mod):
            return ("missing", None)
        if not _is_oss_access_denied(exc):
            raise PublishError(_fmt_oss_err("get_object/lock", lock_key, exc)) from exc
        if not public_lock_url:
            return ("access_denied", None)
        req = urllib.request.Request(
            _cache_bust_https_url(public_lock_url),
            headers={
                "Cache-Control": "no-cache",
                "Pragma": "no-cache",
                "User-Agent": "miro-ego-release/0.3",
            },
        )
        try:
            with _urlopen_https(req, timeout=15) as resp:
                raw = resp.read(max_bytes + 1)
        except urllib.error.HTTPError as http_exc:
            if http_exc.code == 404:
                return ("missing", None)
            if http_exc.code == 403:
                return ("access_denied", None)
            raise PublishError(
                f"OSS lock HTTPS readback failed for {lock_key}: HTTP {http_exc.code}"
            ) from http_exc
        except Exception as net_exc:
            if _is_oss_access_denied(net_exc):
                return ("access_denied", None)
            raise PublishError(
                f"OSS lock HTTPS readback transport error for {lock_key}: {type(net_exc).__name__}"
            ) from net_exc
    if len(raw) > max_bytes:
        raise PublishError(f"OSS publish lock {lock_key} exceeds {max_bytes} byte limit")
    return ("ok", raw)


def _parse_lock_record(raw: bytes, *, ndjson: bool) -> dict[str, Any]:
    if ndjson:
        lines = [line for line in raw.splitlines() if line.strip()]
        if not lines:
            raise ValueError("Empty NDJSON lock object")
        target = lines[-1]
    else:
        target = raw
    doc = json.loads(target.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("OSS publish lock must be a JSON object")
    return doc


def _lock_record_is_active(doc: dict[str, Any], now: int) -> bool:
    if doc.get("released") is True:
        return False
    expires_at = doc.get("expires_at")
    if type(expires_at) is not int:
        raise ValueError("OSS publish lock has invalid expires_at field")
    return expires_at > now


def _read_lock_doc(
    bucket: Any,
    lock_key: str,
    public_lock_url: str | None,
    oss2_mod: Any | None = None,
) -> dict[str, Any]:
    """Read and parse a single-JSON OSS publish lock via SDK or cache-busted HTTPS fallback."""
    status, raw = _read_lock_raw(bucket, lock_key, public_lock_url, oss2_mod, max_bytes=16 * 1024)
    if status != "ok" or raw is None:
        raise PublishError(f"OSS publish lock {lock_key} unreadable (status={status})")
    return _parse_lock_record(raw, ndjson=False)


def _acquire_append_cas_lock(
    bucket: Any,
    lock_key: str,
    public_lock_url: str | None,
    lock_id: str,
    version: str,
    oss2_mod: Any,
) -> int:
    """Acquire a single AppendObject CAS lock at exact current byte length.

    Returns the acquired ``expires_at`` timestamp. Raises ``NotImplementedError`` if
    the bucket does not support ``AppendObject``.
    """
    if not hasattr(bucket, "append_object"):
        raise NotImplementedError("append_object not available")
    now = int(time.time())
    status, raw = _read_lock_raw(bucket, lock_key, public_lock_url, oss2_mod)
    unreadable_probe = status == "access_denied"
    if unreadable_probe or status == "missing" or not raw:
        # On private Aliyun OSS buckets where RAM denies GetObject/ListObjects, both SDK and
        # anonymous public HTTPS return 403 AccessDenied for non-existent keys. Probing
        # AppendObject at position=0 is server-side atomic: it creates a brand-new key with
        # public-read ACL and fails closed with 409 (PositionNotEqualToLength/ObjectNotAppendable)
        # if any unreadable non-empty or non-appendable lock object already exists.
        position = 0
    else:
        position = len(raw)
        try:
            last_doc = _parse_lock_record(raw, ndjson=True)
            is_active = _lock_record_is_active(last_doc, now)
        except (UnicodeDecodeError, ValueError) as exc:
            raise PublishError(
                f"Corrupt OSS CAS publish lock {lock_key}; refusing fail-open acquire"
            ) from exc
        if is_active:
            raise PublishError("Concurrent OSS publish lock is active; aborting to prevent race")

    expires_at = now + _PUBLISH_LOCK_TTL_SECONDS
    record = {
        "op": "acquire",
        "lock_id": lock_id,
        "version": version,
        "acquired_at": now,
        "expires_at": expires_at,
        "released": False,
    }
    line = (json.dumps(record, separators=(",", ":")) + "\n").encode("utf-8")
    headers = (
        {
            "Content-Type": "application/x-ndjson; charset=utf-8",
            "Cache-Control": "no-cache",
            "x-oss-object-acl": "public-read",
        }
        if position == 0
        else {}
    )
    try:
        bucket.append_object(lock_key, position, line, headers=headers)
    except Exception as exc:
        err_code = str(getattr(exc, "code", "") or "")
        if unreadable_probe and (
            err_code == "ObjectNotAppendable" or _is_oss_position_conflict(exc, oss2_mod)
        ):
            raise PublishError(
                f"OSS CAS publish lock {lock_key} is unreadable (403) and already exists "
                f"({err_code or getattr(exc, 'status', 409)}); refusing fail-open acquire"
            ) from exc
        if _is_oss_append_unsupported(exc):
            raise NotImplementedError("append_object unsupported by OSS bucket") from exc
        if _is_oss_position_conflict(exc, oss2_mod):
            raise PublishError("Concurrent OSS publish lock contention detected; aborting") from exc
        raise PublishError(_fmt_oss_err("append_object/acquire", lock_key, exc)) from exc
    return expires_at


def _release_append_cas_lock(
    bucket: Any,
    lock_key: str,
    public_lock_url: str | None,
    lock_id: str,
    version: str,
    oss2_mod: Any,
) -> None:
    try:
        status, raw = _read_lock_raw(bucket, lock_key, public_lock_url, oss2_mod)
        if status != "ok" or not raw:
            return
        last_doc = _parse_lock_record(raw, ndjson=True)
        if last_doc.get("lock_id") != lock_id or last_doc.get("released") is True:
            return
        release_record = {
            "op": "release",
            "lock_id": lock_id,
            "version": version,
            "released_at": int(time.time()),
            "expires_at": 0,
            "released": True,
        }
        line = (json.dumps(release_record, separators=(",", ":")) + "\n").encode("utf-8")
        bucket.append_object(lock_key, len(raw), line, headers={})
    except Exception:
        pass


def _acquire_put_lock(
    bucket: Any,
    lock_key: str,
    public_lock_url: str | None,
    lock_id: str,
    version: str,
    oss2_mod: Any,
) -> int:
    """Fallback PutObject lock using ``x-oss-forbid-overwrite: true`` and fail-closed reads."""
    now = int(time.time())
    expires_at = now + _PUBLISH_LOCK_TTL_SECONDS
    payload = json.dumps(
        {
            "lock_id": lock_id,
            "version": version,
            "acquired_at": now,
            "expires_at": expires_at,
            "released": False,
        }
    ).encode("utf-8")
    base_headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-cache",
        "x-oss-object-acl": "public-read",
    }
    create_headers = {**base_headers, "x-oss-forbid-overwrite": "true"}
    for _attempt in range(2):
        try:
            bucket.put_object(lock_key, payload, headers=create_headers)
            return expires_at
        except Exception as exc:
            if not _is_oss_already_exists(exc, oss2_mod):
                raise PublishError(_fmt_oss_err("put_object/create", lock_key, exc)) from exc
            # Fail CLOSED on transport/5xx/429/timeout read errors; only reclaim confirmed
            # released/expired locks, legacy 403 private locks, or confirmed corrupt JSON.
            status, raw = _read_lock_raw(
                bucket, lock_key, public_lock_url, oss2_mod, max_bytes=16 * 1024
            )
            if status == "ok" and raw is not None:
                try:
                    doc = _parse_lock_record(raw, ndjson=False)
                    is_active = _lock_record_is_active(doc, int(time.time()))
                except (UnicodeDecodeError, ValueError):
                    is_active = False
                if is_active:
                    raise PublishError(
                        "Concurrent OSS publish lock is active; aborting to prevent race"
                    ) from exc
            try:
                bucket.delete_object(lock_key)
            except Exception as del_exc:
                if not _is_oss_access_denied(del_exc):
                    raise PublishError(
                        _fmt_oss_err("delete_object", lock_key, del_exc)
                    ) from del_exc
                try:
                    bucket.put_object(lock_key, payload, headers=base_headers)
                except Exception as put_exc:
                    raise PublishError(
                        _fmt_oss_err("put_object/reclaim", lock_key, put_exc)
                    ) from put_exc
                verify_doc = _read_lock_doc(bucket, lock_key, public_lock_url, oss2_mod)
                if verify_doc.get("lock_id") != lock_id:
                    raise PublishError(
                        "Concurrent OSS publish lock contention detected; aborting"
                    ) from exc
                return expires_at
    raise PublishError("Failed to acquire OSS publish lock after reclaiming stale lock")


def _release_put_lock(
    bucket: Any,
    lock_key: str,
    public_lock_url: str | None,
    lock_id: str,
    oss2_mod: Any,
) -> None:
    try:
        doc = _read_lock_doc(bucket, lock_key, public_lock_url, oss2_mod)
        if doc.get("lock_id") != lock_id or doc.get("released") is True:
            return
        expires_at = doc.get("expires_at")
        if type(expires_at) is not int or expires_at <= int(time.time()):
            # Never delete/overwrite an expired lock that another publisher may be reclaiming.
            return
        try:
            bucket.delete_object(lock_key)
        except Exception as del_exc:
            if not _is_oss_access_denied(del_exc):
                raise
            released_payload = json.dumps(
                {"lock_id": lock_id, "released": True, "expires_at": 0}
            ).encode("utf-8")
            bucket.put_object(
                lock_key,
                released_payload,
                headers={
                    "Content-Type": "application/json; charset=utf-8",
                    "Cache-Control": "no-cache",
                    "x-oss-object-acl": "public-read",
                },
            )
    except Exception:
        pass


def _acquire_oss_publish_lock(
    bucket: Any,
    prefix: str,
    base_url: str,
    version: str,
    oss2_mod: Any,
) -> dict[str, Any]:
    """Acquire atomic OSS publish locks compatible with no-``DeleteObject`` RAM policies.

    Prefers server-side atomic ``AppendObject`` CAS on ``.publish-cas.lock`` plus per-version
    ``releases/v<version>/.publish.lock`` (covered by ``oss:PutObject`` with zero
    ``DeleteObject`` calls). Falls back to ``x-oss-forbid-overwrite: true`` locks when a
    bucket does not support ``AppendObject``.
    """

    def _k(rel: str) -> str:
        return f"{prefix}/{rel.lstrip('/')}" if prefix else rel.lstrip("/")

    lock_id = uuid.uuid4().hex
    legacy_key = _k(".publish.lock")
    legacy_url = f"{base_url}/.publish.lock"
    cas_key = _k(".publish-cas.lock")
    cas_url = f"{base_url}/.publish-cas.lock"
    version_rel = f"releases/v{version}/.publish.lock"
    version_key = _k(version_rel)
    version_url = f"{base_url}/{version_rel}"

    # Always honor any active legacy .publish.lock from an older publisher (fail closed on errors).
    legacy_status, legacy_raw = _read_lock_raw(
        bucket, legacy_key, legacy_url, oss2_mod, max_bytes=16 * 1024
    )
    if legacy_status == "ok" and legacy_raw is not None:
        try:
            legacy_doc = _parse_lock_record(legacy_raw, ndjson=False)
            if _lock_record_is_active(legacy_doc, int(time.time())):
                raise PublishError(
                    "Concurrent OSS publish lock is active; aborting to prevent race"
                )
        except (UnicodeDecodeError, ValueError):
            pass

    try:
        expires_at = _acquire_append_cas_lock(bucket, cas_key, cas_url, lock_id, version, oss2_mod)
        try:
            _acquire_append_cas_lock(bucket, version_key, version_url, lock_id, version, oss2_mod)
        except BaseException:
            _release_append_cas_lock(bucket, cas_key, cas_url, lock_id, version, oss2_mod)
            raise
        return {
            "mode": "append_cas",
            "lock_id": lock_id,
            "version": version,
            "channel_key": cas_key,
            "channel_url": cas_url,
            "version_key": version_key,
            "version_url": version_url,
            "expires_at": expires_at,
        }
    except NotImplementedError:
        pass

    expires_at = _acquire_put_lock(bucket, legacy_key, legacy_url, lock_id, version, oss2_mod)
    try:
        _acquire_put_lock(bucket, version_key, version_url, lock_id, version, oss2_mod)
    except BaseException:
        _release_put_lock(bucket, legacy_key, legacy_url, lock_id, oss2_mod)
        raise
    return {
        "mode": "put_legacy",
        "lock_id": lock_id,
        "version": version,
        "channel_key": legacy_key,
        "channel_url": legacy_url,
        "version_key": version_key,
        "version_url": version_url,
        "expires_at": expires_at,
    }


def _verify_oss_publish_lock_owner(bucket: Any, lock_state: dict[str, Any], oss2_mod: Any) -> None:
    """Re-verify unexpired channel and version lock ownership right before pointer flip."""
    ndjson = lock_state["mode"] == "append_cas"
    now = int(time.time())
    for key, url in (
        (lock_state["channel_key"], lock_state["channel_url"]),
        (lock_state["version_key"], lock_state["version_url"]),
    ):
        status, raw = _read_lock_raw(bucket, key, url, oss2_mod)
        if status != "ok" or not raw:
            raise PublishError(
                f"OSS publish lock {key} disappeared or became unreadable before pointer flip"
            )
        try:
            doc = _parse_lock_record(raw, ndjson=ndjson)
            active = _lock_record_is_active(doc, now)
        except (UnicodeDecodeError, ValueError) as exc:
            raise PublishError(
                f"OSS publish lock {key} corrupt during pre-flip ownership verification"
            ) from exc
        if doc.get("lock_id") != lock_state["lock_id"] or not active:
            raise PublishError(
                "OSS publish lock ownership lost or expired before pointer flip; aborting"
            )


def _release_oss_publish_lock(bucket: Any, lock_state: dict[str, Any], oss2_mod: Any) -> None:
    if lock_state["mode"] == "append_cas":
        _release_append_cas_lock(
            bucket,
            lock_state["version_key"],
            lock_state["version_url"],
            lock_state["lock_id"],
            lock_state["version"],
            oss2_mod,
        )
        _release_append_cas_lock(
            bucket,
            lock_state["channel_key"],
            lock_state["channel_url"],
            lock_state["lock_id"],
            lock_state["version"],
            oss2_mod,
        )
    else:
        _release_put_lock(
            bucket,
            lock_state["version_key"],
            lock_state["version_url"],
            lock_state["lock_id"],
            oss2_mod,
        )
        _release_put_lock(
            bucket,
            lock_state["channel_key"],
            lock_state["channel_url"],
            lock_state["lock_id"],
            oss2_mod,
        )


def publish_to_oss(
    prepared: dict[str, Any],
    config: dict[str, Any],
    *,
    aliyun_profile: str | None,
    require_shellcheck: bool = False,
) -> None:
    import oss2  # type: ignore[import-untyped]
    from oss2.credentials import (  # type: ignore[import-untyped]
        EnvironmentVariableCredentialsProvider,
        StaticCredentialsProvider,
    )

    output_dir: Path = prepared["output"]
    install_path = output_dir / "install.sh"
    already_validated = prepared.get("install_validated_sha256") == prepared.get(
        "install_sha256"
    ) and (not require_shellcheck or bool(prepared.get("install_validated_shellcheck")))
    if not already_validated:
        validate_install_script(install_path, require_shellcheck=require_shellcheck)

    # Always verify detached latest.json.sig with the trusted public key BEFORE touching OSS.
    channel = validate_release_channel(prepared.get("channel", DEFAULT_RELEASE_CHANNEL))
    manifest_pub = prepared.get("public_key_hex") or prepared["manifest"].get("public_key_hex")
    if not isinstance(manifest_pub, str) or not manifest_pub.strip():
        raise PublishError("Refusing to publish release without trusted public_key_hex")
    manifest_sig_bytes = prepared.get("manifest_sig_bytes")
    if not isinstance(manifest_sig_bytes, (bytes, bytearray)) or not manifest_sig_bytes:
        raise PublishError("Refusing to publish release without signed latest.json.sig")
    try:
        sig_text = bytes(manifest_sig_bytes).decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise PublishError("Invalid ASCII in latest.json.sig") from exc
    verify_release_manifest_signature(
        prepared["manifest_bytes"], sig_text, manifest_pub, channel=channel
    )
    if prepared.get("delta_enabled"):
        delta_sig_raw = prepared.get("delta_sig_bytes")
        delta_raw = prepared.get("delta_bytes")
        if (
            not isinstance(delta_raw, (bytes, bytearray))
            or not delta_raw
            or not isinstance(delta_sig_raw, (bytes, bytearray))
            or not delta_sig_raw
        ):
            raise PublishError("Refusing to publish delta artifacts without signed delta.json.sig")
        try:
            delta_sig_text = bytes(delta_sig_raw).decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise PublishError("Invalid ASCII in delta.json.sig") from exc
        verify_delta_manifest_signature(
            bytes(delta_raw), delta_sig_text, manifest_pub, channel=channel
        )

    if aliyun_profile:
        ak, sk, token = load_oss_credentials(aliyun_profile)
        provider = StaticCredentialsProvider(ak, sk, token or "")
    else:
        # Validate env credentials early with a clear message before invoking SDK.
        load_oss_credentials(None)
        provider = EnvironmentVariableCredentialsProvider()

    auth = oss2.ProviderAuthV4(provider)
    bucket = oss2.Bucket(
        auth,
        require_https_url(config["endpoint"]),
        config["bucket"],
        region=config["region"],
    )
    prefix = config["prefix"].strip("/")
    if not re.fullmatch(r"[a-z0-9][a-z0-9/\-]*", prefix):
        raise ValueError(f"Invalid OSS prefix: {prefix!r}")
    base_url = require_https_url(config["public_base_url"]).rstrip("/")

    def full_key(rel: str) -> str:
        return f"{prefix}/{rel.lstrip('/')}" if prefix else rel.lstrip("/")

    version = str(prepared["manifest"]["version"])
    lock_state = _acquire_oss_publish_lock(bucket, prefix, base_url, version, oss2)
    try:
        # Read authoritative current latest.json (with ETag) and prior latest.json.sig for rollback.
        latest_full_key = full_key("latest.json")
        latest_sig_full_key = full_key(RELEASE_MANIFEST_SIGNATURE_FILENAME)
        current_manifest: dict[str, Any] | None = None
        current_etag: str | None = None
        prior_latest_bytes: bytes | None = None
        prior_latest_sig_bytes: bytes | None = None
        try:
            existing_obj = bucket.get_object(latest_full_key)
            raw_latest = existing_obj.read(MAX_MANIFEST_FILE_BYTES + 1)
            if len(raw_latest) > MAX_MANIFEST_FILE_BYTES:
                raise PublishError("Current OSS latest.json exceeds 128 KiB limit")
            prior_latest_bytes = raw_latest
            current_manifest = json.loads(raw_latest.decode("utf-8"))
            current_etag = getattr(existing_obj, "etag", None) or (
                existing_obj.headers.get("ETag") if hasattr(existing_obj, "headers") else None
            )
        except Exception as exc:
            if _is_oss_not_found(exc, oss2):
                current_manifest = None
                current_etag = None
                prior_latest_bytes = None
            elif isinstance(exc, (PublishError, ValueError)):
                raise
            else:
                raise PublishError(_fmt_oss_err("get_object", latest_full_key, exc)) from exc

        sig_status, sig_raw = _read_lock_raw(
            bucket,
            latest_sig_full_key,
            f"{base_url}/{RELEASE_MANIFEST_SIGNATURE_FILENAME}",
            oss2,
            max_bytes=MAX_SIG_FILE_BYTES,
        )
        if sig_status == "ok":
            prior_latest_sig_bytes = sig_raw

        if current_manifest is not None:
            check_channel_promotion(prepared["manifest"], config, current_manifest=current_manifest)

        def upload_file(
            local: Path,
            rel: str,
            content_type: str,
            *,
            immutable: bool,
            expected_sha: str,
            expected_len: int,
            forbid_overwrite: bool | None = None,
        ) -> None:
            key = full_key(rel)
            forbid = immutable if forbid_overwrite is None else forbid_overwrite
            headers = {
                "Content-Type": content_type,
                "x-oss-object-acl": "public-read",
                "Cache-Control": "public, max-age=31536000, immutable" if immutable else "no-cache",
                "x-oss-meta-sha256": expected_sha,
            }
            if forbid:
                headers["x-oss-forbid-overwrite"] = "true"
            print(f"Uploading {rel} ({expected_len} bytes)", file=sys.stderr, flush=True)
            for attempt in range(3):
                try:
                    bucket.put_object_from_file(key, str(local), headers=headers)
                    break
                except Exception as exc:
                    if _is_oss_already_exists(exc, oss2):
                        # Immutable objects or retried initial-create (attempt > 0) may have landed
                        # on a prior timed-out attempt; verify_anonymous_download below confirms
                        # exact SHA-256 + byte-length before proceeding.
                        if immutable or (forbid and attempt > 0):
                            break
                        raise PublishError(_fmt_oss_err("put_object_from_file", key, exc)) from exc
                    status = getattr(exc, "status", 0)
                    retryable = (
                        status == 429 or status >= 500 or type(exc).__name__ == "RequestError"
                    )
                    if not retryable or attempt == 2:
                        raise PublishError(_fmt_oss_err("put_object_from_file", key, exc)) from exc
                    print(
                        f"Transient OSS upload error HTTP {status}; retrying...",
                        file=sys.stderr,
                        flush=True,
                    )
                    time.sleep(2 ** (attempt + 1))
            verify_anonymous_download(f"{base_url}/{rel}", expected_sha, expected_len)

        def _rollback_pointer(key: str, prior_bytes: bytes | None, content_type: str) -> str:
            if prior_bytes is not None:
                try:
                    bucket.put_object(
                        key,
                        prior_bytes,
                        headers={
                            "Content-Type": content_type,
                            "x-oss-object-acl": "public-read",
                            "Cache-Control": "no-cache",
                            "x-oss-meta-sha256": sha256_bytes(prior_bytes),
                        },
                    )
                    return "restored"
                except Exception as rb_exc:
                    return f"rollback-failed({_fmt_oss_err('put_object/rollback', key, rb_exc)})"
            try:
                bucket.delete_object(key)
                return "deleted"
            except Exception as del_exc:
                if _is_oss_access_denied(del_exc):
                    return "no-prior-and-delete-denied"
                return f"delete-failed({_fmt_oss_err('delete_object/rollback', key, del_exc)})"

        # 1. Upload immutable content-addressed archive + optional delta objects + manifest + sig.
        upload_file(
            prepared["bundle_path"],
            prepared["bundle_key"],
            "application/gzip",
            immutable=True,
            expected_sha=prepared["bundle_sha256"],
            expected_len=prepared["bundle_bytes"],
        )
        if prepared.get("delta_enabled"):
            for cas_key, cas_local, cas_sha, cas_len in prepared.get("delta_cas_uploads", []):
                upload_file(
                    cas_local,
                    cas_key,
                    "application/gzip",
                    immutable=True,
                    expected_sha=cas_sha,
                    expected_len=cas_len,
                )
            for patch_key, patch_local, patch_sha, patch_len in prepared.get(
                "delta_patch_uploads", []
            ):
                upload_file(
                    patch_local,
                    patch_key,
                    "application/gzip",
                    immutable=True,
                    expected_sha=patch_sha,
                    expected_len=patch_len,
                )
            upload_file(
                output_dir / DELTA_MANIFEST_FILENAME,
                prepared["delta_key"],
                "application/json; charset=utf-8",
                immutable=True,
                expected_sha=prepared["delta_sha256"],
                expected_len=len(prepared["delta_bytes"]),
            )
            upload_file(
                output_dir / DELTA_MANIFEST_SIGNATURE_FILENAME,
                prepared["delta_sig_key"],
                "text/plain; charset=ascii",
                immutable=True,
                expected_sha=prepared["delta_sig_sha256"],
                expected_len=len(prepared["delta_sig_bytes"]),
            )
        upload_file(
            output_dir / "latest.json",
            prepared["manifest_key"],
            "application/json; charset=utf-8",
            immutable=True,
            expected_sha=prepared["manifest_sha256"],
            expected_len=len(prepared["manifest_bytes"]),
        )
        upload_file(
            output_dir / RELEASE_MANIFEST_SIGNATURE_FILENAME,
            prepared["manifest_sig_key"],
            "text/plain; charset=ascii",
            immutable=True,
            expected_sha=prepared["manifest_sig_sha256"],
            expected_len=len(prepared["manifest_sig_bytes"]),
        )

        # 2. Re-verify lock ownership AND latest.json ETag immediately before flipping pointers.
        _verify_oss_publish_lock_owner(bucket, lock_state, oss2)
        if current_etag is not None:
            try:
                head_resp = bucket.head_object(latest_full_key)
            except Exception as exc:
                raise PublishError(_fmt_oss_err("head_object", latest_full_key, exc)) from exc
            observed_etag = getattr(head_resp, "etag", None) or (
                head_resp.headers.get("ETag") if hasattr(head_resp, "headers") else None
            )
            if observed_etag != current_etag:
                raise PublishError(
                    "Concurrent OSS release modification detected "
                    "(latest.json ETag changed); aborting"
                )

        # 3. Upload latest.json.sig right before flipping latest.json, then install.sh;
        #    roll back pointers cleanly on partial failure.
        upload_file(
            output_dir / RELEASE_MANIFEST_SIGNATURE_FILENAME,
            RELEASE_MANIFEST_SIGNATURE_FILENAME,
            "text/plain; charset=ascii",
            immutable=False,
            expected_sha=prepared["manifest_sig_sha256"],
            expected_len=len(prepared["manifest_sig_bytes"]),
            forbid_overwrite=(current_etag is None and prior_latest_sig_bytes is None),
        )
        try:
            upload_file(
                output_dir / "latest.json",
                "latest.json",
                "application/json; charset=utf-8",
                immutable=False,
                expected_sha=prepared["manifest_sha256"],
                expected_len=len(prepared["manifest_bytes"]),
                forbid_overwrite=(current_etag is None),
            )
        except Exception as latest_exc:
            sig_rb = _rollback_pointer(
                latest_sig_full_key, prior_latest_sig_bytes, "text/plain; charset=ascii"
            )
            raise PublishError(
                f"Partial OSS publish aborted after latest.json.sig flip "
                f"(latest.json upload failed: {latest_exc}; latest.json.sig rollback={sig_rb})"
            ) from latest_exc

        try:
            upload_file(
                install_path,
                "install.sh",
                "text/x-shellscript; charset=utf-8",
                immutable=False,
                expected_sha=prepared["install_sha256"],
                expected_len=len(prepared["install_bytes"]),
                forbid_overwrite=False,
            )
        except Exception as inst_exc:
            latest_rb = _rollback_pointer(
                latest_full_key, prior_latest_bytes, "application/json; charset=utf-8"
            )
            sig_rb = _rollback_pointer(
                latest_sig_full_key, prior_latest_sig_bytes, "text/plain; charset=ascii"
            )
            raise PublishError(
                f"Partial OSS publish detected: install.sh upload failed after pointer flip "
                f"({inst_exc}); rollback latest.json={latest_rb}, latest.json.sig={sig_rb}"
            ) from inst_exc
    finally:
        _release_oss_publish_lock(bucket, lock_state, oss2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prepare and publish Miro-Ego RDK X5 OSS release")
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--bundle-dir", type=Path, default=None)
    source_group.add_argument(
        "--prepared-dir",
        type=Path,
        default=None,
        help="Already-signed OSS release output directory to verify (public key only) and publish",
    )
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--tag", default=None, help="Annotated Git release tag v0.3.x")
    parser.add_argument("--notes-file", type=Path, default=None)
    parser.add_argument(
        "--channel",
        default=DEFAULT_RELEASE_CHANNEL,
        help="Release channel bound into latest.json.sig (default: production)",
    )
    parser.add_argument(
        "--public-key-hex", default=os.environ.get("MIRO_EGO_RELEASE_PUBLIC_KEY_HEX")
    )
    parser.add_argument("--publish", action="store_true")
    parser.add_argument("--aliyun-profile", default=None)
    parser.add_argument("--allow-mock-encoder", action="store_true")
    parser.add_argument(
        "--allow-dev-signing-key",
        action="store_true",
        help="Explicitly permit dry-run preparation with the built-in dev signing key",
    )
    parser.add_argument(
        "--require-shellcheck",
        action="store_true",
        help="Fail if shellcheck binary is unavailable when validating install.sh",
    )
    parser.add_argument(
        "--emit-delta",
        action="store_true",
        help="Emit signed delta.json + delta.json.sig and immutable cas/sha256/*.gz objects",
    )
    parser.add_argument(
        "--base-bundle",
        action="append",
        type=Path,
        default=None,
        help=(
            "Optional previous signed bundle directory or .tar/.tar.gz archive used to generate "
            "MEGO-DELTA-v1 binary patches (may be passed multiple times)"
        ),
    )
    parser.add_argument(
        "--fetch-previous-release",
        action="store_true",
        help=(
            "Fetch and verify the currently published public latest.json + bundle.tar.gz over "
            "anonymous HTTPS (zero OSS credentials) as a delta patch base"
        ),
    )
    args = parser.parse_args(argv)

    channel = validate_release_channel(args.channel)
    if args.bundle_dir is not None and args.output is None:
        raise ValueError("--output is required when using --bundle-dir")
    if args.prepared_dir is not None and (
        args.emit_delta or args.base_bundle or args.fetch_previous_release
    ):
        raise ValueError(
            "--emit-delta/--base-bundle/--fetch-previous-release cannot be combined with "
            "--prepared-dir"
        )

    config = json.loads(args.config.read_text(encoding="utf-8"))
    for env_key, cfg_key in (
        ("OSS_ENDPOINT", "endpoint"),
        ("OSS_BUCKET", "bucket"),
        ("OSS_PUBLIC_BASE_URL", "public_base_url"),
    ):
        override = os.environ.get(env_key, "").strip()
        if override:
            config[cfg_key] = override

    release_notes: str | None = None
    expected_version: str | None = None
    expected_commit: str | None = None
    if args.tag:
        tag_version, tag_notes = release_tag(args.tag)
        release_notes = tag_notes
        expected_version = tag_version
        expected_commit = subprocess.check_output(
            ["git", "rev-parse", f"refs/tags/{args.tag}^{{commit}}"], cwd=ROOT, text=True
        ).strip()
    elif args.notes_file:
        release_notes = args.notes_file.read_text(encoding="utf-8").strip()

    if args.publish and not args.tag:
        raise ValueError("Official OSS publish requires an annotated --tag v0.3.x")
    if args.publish and args.allow_mock_encoder:
        raise ValueError("Refusing to publish mock-SDK bundle to OSS")
    if args.publish and args.allow_dev_signing_key:
        raise ValueError("Refusing to publish dev-signed bundle to OSS")
    if args.publish and not (args.public_key_hex and args.public_key_hex.strip()):
        raise ValueError(
            "Official OSS publish requires --public-key-hex / MIRO_EGO_RELEASE_PUBLIC_KEY_HEX"
        )

    if args.prepared_dir is not None:
        if args.emit_delta or args.base_bundle or args.fetch_previous_release:
            raise ValueError(
                "--emit-delta, --base-bundle, and --fetch-previous-release "
                "cannot be combined with --prepared-dir"
            )
        prepared = load_and_verify_prepared_release(
            args.prepared_dir,
            config,
            public_key_hex=args.public_key_hex,
            channel=channel,
            expected_version=expected_version,
            expected_commit=expected_commit,
            allow_mock_encoder=args.allow_mock_encoder,
            allow_dev_signing_key=args.allow_dev_signing_key,
            require_shellcheck=args.require_shellcheck,
        )
    else:
        assert args.bundle_dir is not None and args.output is not None
        prepared = prepare(
            args.bundle_dir,
            args.output,
            config,
            release_notes=release_notes,
            public_key_hex=args.public_key_hex,
            channel=channel,
            expected_version=expected_version,
            expected_commit=expected_commit,
            allow_mock_encoder=args.allow_mock_encoder,
            allow_dev_signing_key=args.allow_dev_signing_key,
            require_shellcheck=args.require_shellcheck,
            emit_delta=args.emit_delta,
            base_bundles=args.base_bundle,
            fetch_previous_release=args.fetch_previous_release,
        )

    if args.publish:
        try:
            publish_to_oss(
                prepared,
                config,
                aliyun_profile=args.aliyun_profile,
                require_shellcheck=args.require_shellcheck,
            )
        except (PublishError, ValueError) as exc:
            print(f"OSS publish failed: {exc}", file=sys.stderr)
            return 2
        except Exception as exc:
            # Never emit raw OSS SDK exception bodies (may include signed request headers).
            print(
                f"OSS publish failed: {type(exc).__name__} "
                f"HTTP {getattr(exc, 'status', 'n/a')} code={getattr(exc, 'code', 'n/a')}",
                file=sys.stderr,
            )
            return 2

    base_url = config["public_base_url"].rstrip("/")
    summary: dict[str, Any] = {
        "schema": RELEASE_SCHEMA,
        "channel": channel,
        "published": bool(args.publish),
        "version": prepared["manifest"]["version"],
        "commit": prepared["manifest"]["commit"],
        "bundle_url": prepared["manifest"]["bundle"]["url"],
        "bundle_bytes": prepared["bundle_bytes"],
        "bundle_sha256": prepared["bundle_sha256"],
        "latest_url": base_url + "/latest.json",
        "latest_sig_url": base_url + "/" + RELEASE_MANIFEST_SIGNATURE_FILENAME,
        "latest_sig_sha256": prepared["manifest_sig_sha256"],
        "install_url": base_url + "/install.sh",
    }
    if prepared.get("delta_enabled"):
        summary["delta_url"] = base_url + "/" + prepared["delta_key"]
        summary["delta_sig_url"] = base_url + "/" + prepared["delta_sig_key"]
        summary["delta_sha256"] = prepared["delta_sha256"]
        summary["delta_sig_sha256"] = prepared["delta_sig_sha256"]
        summary["delta_cas_objects"] = len(prepared.get("delta_cas_uploads", []))
        summary["delta_patches"] = len(prepared.get("delta_patch_uploads", []))
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
