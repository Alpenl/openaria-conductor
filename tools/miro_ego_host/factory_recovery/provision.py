"""Compose unattended Miro-Ego recovery images via the vendor FAT32 CONFIG boot hook."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
import sys
import tarfile
from pathlib import Path, PurePosixPath
from typing import Any

if __package__:
    from .. import disks
    from . import device, partition_layout
else:
    _parent = str(Path(__file__).resolve().parents[1])
    if (Path(_parent) / "disks.py").is_file() and _parent not in sys.path:
        sys.path.insert(0, _parent)
    import device
    import disks
    import partition_layout

MAGIC = b"MEB1"
AUTOINSTALL_SCHEMA = "miro-ego.autoinstall.v1"
NATIVE_BUNDLE_SCHEMA = "miro-ego.rdk-x5-bundle.v1"
BUNDLE_SIG_DOMAIN = b"miro-ego.rdk-x5-bundle-sig.v1\n"
DEFAULT_SIGNING_SEED_MATERIAL = b"miro-ego-0.3.0-default-release-signing-seed"
TARGET_PLATFORM = "linux_aarch64_rdk_x5_v1"
REQUIRED_NATIVE_BINARIES = ("bin/miro-ego", "bin/miro-ego-encoder")
BUNDLE_MANIFEST_KEYS = frozenset({"schema", "platform", "version", "commit", "binaries", "assets"})
BUNDLE_ENTRY_KEYS = frozenset({"path", "bytes", "sha256", "executable"})
ELF_MACHINE_AARCH64 = 183
MAX_PROFILE_BYTES = 16 * 1024**2
MAX_BUNDLE_FILES = 256
MAX_BINARY_BYTES = 256 * 1024**2
MAX_BUNDLE_MANIFEST_BYTES = 128 * 1024
MAX_BUNDLE_SIG_BYTES = 256
MAX_SHA256SUMS_BYTES = 256 * 1024
MAX_DEPLOY_ASSET_BYTES = 1024**2
MAX_VOICE_ASSET_BYTES = 4 * 1024**2
MAX_TOTAL_DECLARED_BYTES = 512 * 1024**2
MAX_BUNDLE_MEMBERS = 10000
MAX_BUNDLE_TOTAL_BYTES = 4 * 1024**3
_VOICE_STEM_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")
_SHA256SUMS_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)\Z")
_COPY_BLOCK = 4 * 1024**2
_ZERO_BLOCK = bytes(_COPY_BLOCK)
_ZERO_VIEW = memoryview(_ZERO_BLOCK)
_MEB1_KDF_ITERATIONS = 100_000


def default_release_public_key_hex() -> str:
    """Return the compiled-in default 32-byte Ed25519 release public key as 64 lowercase hex."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    seed = hashlib.sha256(DEFAULT_SIGNING_SEED_MATERIAL).digest()
    pub = Ed25519PrivateKey.from_private_bytes(seed).public_key()
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def sign_bundle_manifest(manifest_bytes: bytes, *, seed: bytes | None = None) -> str:
    """Sign ``BUNDLE_SIG_DOMAIN + manifest_bytes`` and return ``<128-lowercase-hex>\\n``."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    raw_seed = seed if seed is not None else hashlib.sha256(DEFAULT_SIGNING_SEED_MATERIAL).digest()
    if len(raw_seed) != 32:
        raise RuntimeError("Ed25519 signing seed must be exactly 32 bytes")
    sig = Ed25519PrivateKey.from_private_bytes(raw_seed).sign(BUNDLE_SIG_DOMAIN + manifest_bytes)
    return sig.hex() + "\n"


def _resolve_trusted_public_key_bytes(
    trusted_public_key_hex: str | None,
    *,
    allow_dev_signing_key: bool = False,
) -> bytes:
    candidate = trusted_public_key_hex
    if candidate is None:
        env_key = os.environ.get("MIRO_EGO_RELEASE_PUBLIC_KEY_HEX", "").strip()
        if env_key:
            candidate = env_key
    if candidate is not None:
        cleaned = candidate.strip()
        if not re.fullmatch(r"[0-9a-fA-F]{64}", cleaned):
            raise RuntimeError("Invalid trusted release public key hex (expected 64 hex chars)")
        return bytes.fromhex(cleaned)
    if allow_dev_signing_key:
        return bytes.fromhex(default_release_public_key_hex())
    raise RuntimeError(
        "Trusted release public key is required: pass --trusted-public-key-hex or set "
        "MIRO_EGO_RELEASE_PUBLIC_KEY_HEX (or explicitly opt into --allow-dev-signing-key "
        "for non-production development bundles)"
    )


def _verify_bundle_signature(
    manifest_bytes: bytes,
    sig_raw: bytes,
    trusted_pubkey_bytes: bytes,
) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        sig_text = sig_raw.decode("ascii").rstrip(" \t\r\n")
    except UnicodeDecodeError as exc:
        raise RuntimeError("bundle.json.sig is not valid ASCII hex") from exc
    if not re.fullmatch(r"[0-9a-f]{128}", sig_text):
        raise RuntimeError("bundle.json.sig must contain 128 lowercase hex characters")
    try:
        Ed25519PublicKey.from_public_bytes(trusted_pubkey_bytes).verify(
            bytes.fromhex(sig_text),
            BUNDLE_SIG_DOMAIN + manifest_bytes,
        )
    except InvalidSignature as exc:
        raise RuntimeError("Invalid or untrusted Ed25519 signature in bundle.json.sig") from exc


HOOK = """#!/bin/bash -e
# Miro-Ego offline recovery; firstboot --register evacuates profile.bin off FAT32 before SSH.
/usr/bin/python3 -B /boot/config/miro-ego/firstboot.py --register
exit 0
"""

CLEAN_HOOK = """#!/bin/bash -e
# Miro-Ego offline factory recovery completed.
exit 0
"""


def _derive_meb1_key(board: str, nonce: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256",
        board.encode("utf-8"),
        b"miro-ego-board-v1:" + nonce,
        _MEB1_KDF_ITERATIONS,
        dklen=32,
    )


def seal_profile(profile: dict[str, Any]) -> bytes:
    """Seal a validated device profile bound to its physical board ID (``MEB1``).

    Security model: ``MEB1`` provides stretched board-binding and tamper authenticity so a
    recovery SD card cannot accidentally restore secrets onto a different RDK X5 board.
    Because the board serial number is readable on the target device itself, ``firstboot.py``
    synchronously evacuates ``profile.bin`` off FAT32 into root-only ``0700``/``0600``
    staging before SSH starts (``Before=ssh.service sshd.service``) and zero-wipes every
    copy in place before unlinking.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    device.validate(profile)
    board = profile.get("board", "")
    if not isinstance(board, str) or not re.fullmatch(r"[0-9a-f]{64}", board):
        raise RuntimeError("Invalid board binding")
    nonce = os.urandom(12)
    key = _derive_meb1_key(board, nonce)
    raw = json.dumps(profile, sort_keys=True).encode("utf-8")
    return MAGIC + nonce + AESGCM(key).encrypt(nonce, raw, MAGIC + nonce)


def open_profile(raw: bytes, board: str) -> dict[str, Any]:
    """Decrypt and authenticate a ``MEB1`` board-bound device profile."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if (
        len(raw) < 4 + 12 + 16
        or raw[:4] != MAGIC
        or len(raw) > MAX_PROFILE_BYTES
        or not isinstance(board, str)
        or not re.fullmatch(r"[0-9a-f]{64}", board)
    ):
        raise RuntimeError("Invalid board profile")
    nonce = raw[4:16]
    key = _derive_meb1_key(board, nonce)
    profile = json.loads(AESGCM(key).decrypt(nonce, raw[16:], MAGIC + nonce))
    device.validate(profile)
    if profile.get("board") != board:
        raise RuntimeError("Board mismatch")
    return profile


def boot_offset(image: str | Path) -> int:
    """Locate and validate the byte offset of the vendor FAT32 CONFIG partition."""
    image_path = Path(image)
    with image_path.open("rb") as src:
        mbr = src.read(512)
    if len(mbr) != 512 or mbr[510:512] != b"\x55\xaa" or mbr[450] not in (0x0B, 0x0C):
        raise RuntimeError("Expected vendor MBR and FAT32 CONFIG partition")
    start, sectors = struct.unpack_from("<II", mbr, 454)
    if start < 2048 or sectors < 262144 or (start + sectors) * 512 > image_path.stat().st_size:
        raise RuntimeError("Invalid boot partition bounds")
    return start * 512


def validate_aarch64_elf(header: bytes, *, name: str) -> None:
    """Validate an ELF64 little-endian AArch64 executable or PIE binary header."""
    if len(header) < 64:
        raise RuntimeError(f"Native binary {name} is truncated")
    if header[:4] != b"\x7fELF":
        raise RuntimeError(f"Native binary {name} is not an ELF executable")
    if header[4] != 2 or header[5] != 1:
        raise RuntimeError(f"Native binary {name} must be 64-bit little-endian ELF")
    elf_type, elf_machine = struct.unpack_from("<HH", header, 16)
    if elf_type not in (2, 3):
        raise RuntimeError(f"Native binary {name} must be an ELF executable or PIE")
    if elf_machine != ELF_MACHINE_AARCH64:
        raise RuntimeError(f"Native binary {name} must target AArch64 (EM_AARCH64)")


def _normalize_tar_path(name: str) -> PurePosixPath | None:
    if name in (".", "./"):
        return None
    normalized = name[2:] if name.startswith("./") else name
    path = PurePosixPath(normalized)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise RuntimeError(f"Unsafe archive path: {name!r}")
    return path


def _validate_bundle_manifest(
    metadata: Any,
    by_path: dict[str, tarfile.TarInfo],
) -> dict[str, tuple[int, str]]:
    if not isinstance(metadata, dict):
        raise RuntimeError("bundle.json must be a JSON object")
    unknown = set(metadata) - BUNDLE_MANIFEST_KEYS
    if unknown:
        raise RuntimeError(f"bundle.json contains unknown field(s): {', '.join(sorted(unknown))}")
    if metadata.get("schema") != NATIVE_BUNDLE_SCHEMA:
        raise RuntimeError(f"bundle.json schema must be {NATIVE_BUNDLE_SCHEMA}")
    if metadata.get("platform") != TARGET_PLATFORM:
        raise RuntimeError(f"bundle.json platform must be {TARGET_PLATFORM}")
    version = metadata.get("version")
    if (
        not isinstance(version, str)
        or not 1 <= len(version) <= 64
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in version)
    ):
        raise RuntimeError("bundle.json version is invalid")
    commit = metadata.get("commit")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise RuntimeError("bundle.json commit must be a 40-character lowercase hex SHA")
    binaries = metadata.get("binaries")
    assets = metadata.get("assets", [])
    if not isinstance(binaries, list) or not binaries or not isinstance(assets, list):
        raise RuntimeError("bundle.json must declare non-empty binaries list and valid assets list")

    total_entries = len(binaries) + len(assets)
    if total_entries > MAX_BUNDLE_FILES:
        raise RuntimeError(
            f"bundle.json entry count {total_entries} exceeds MAX_BUNDLE_FILES ({MAX_BUNDLE_FILES})"
        )

    declared_binaries: set[str] = set()
    declared_entries: dict[str, tuple[int, str]] = {}
    total_declared_bytes = 0
    for section_name, entries in (("binaries", binaries), ("assets", assets)):
        for entry in entries:
            if not isinstance(entry, dict):
                raise RuntimeError(f"bundle.json {section_name} entry must be an object")
            extra_keys = set(entry) - BUNDLE_ENTRY_KEYS
            if extra_keys:
                raise RuntimeError(f"bundle.json entry has unknown key(s): {sorted(extra_keys)}")
            rel = entry.get("path")
            size = entry.get("bytes")
            digest = entry.get("sha256")
            executable = entry.get("executable", False)
            if (
                not isinstance(rel, str)
                or type(size) is not int
                or size <= 0
                or size > MAX_BINARY_BYTES
                or not isinstance(digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or type(executable) is not bool
            ):
                raise RuntimeError(f"Malformed bundle.json entry in {section_name}")
            if (
                not rel
                or rel.startswith("/")
                or "\\" in rel
                or any(ord(c) < 0x20 or ord(c) == 0x7F for c in rel)
                or any(seg in ("", ".", "..") for seg in rel.split("/"))
            ):
                raise RuntimeError(f"Unsafe path in bundle.json: {rel!r}")
            if rel in declared_entries:
                raise RuntimeError(f"Duplicate entry path in bundle.json: {rel!r}")
            member = by_path.get(rel)
            if member is None or not member.isfile() or member.size != size:
                raise RuntimeError(f"bundle.json entry {rel!r} missing or size mismatch in tar")
            if section_name == "binaries":
                if not rel.startswith("bin/"):
                    raise RuntimeError(f"Binary entry must live under bin/: {rel}")
                declared_binaries.add(rel)
            elif rel.startswith("deploy/miro-ego/"):
                rest = rel.removeprefix("deploy/miro-ego/")
                if not rest or "/" in rest or size > MAX_DEPLOY_ASSET_BYTES:
                    raise RuntimeError(f"Invalid deploy asset in bundle.json: {rel}")
            elif rel.startswith("share/voice/"):
                rest = rel.removeprefix("share/voice/")
                stem = rest[:-4] if rest.endswith(".wav") else ""
                if (
                    not rest
                    or "/" in rest
                    or not rest.endswith(".wav")
                    or not _VOICE_STEM_RE.fullmatch(stem)
                    or executable
                    or size > MAX_VOICE_ASSET_BYTES
                ):
                    raise RuntimeError(f"Invalid voice asset in bundle.json: {rel}")
            else:
                raise RuntimeError(
                    f"bundle.json asset must live under deploy/miro-ego/ or share/voice/: {rel}"
                )
            declared_entries[rel] = (size, digest)
            total_declared_bytes += size
            if total_declared_bytes > MAX_TOTAL_DECLARED_BYTES:
                raise RuntimeError("bundle.json declared total bytes exceed limit")
    for required in REQUIRED_NATIVE_BINARIES:
        if required not in declared_binaries:
            raise RuntimeError(f"bundle.json missing required binary declaration: {required}")
    return declared_entries


def _parse_sha256sums(raw_text: str) -> dict[str, str]:
    sums_map: dict[str, str] = {}
    for line in raw_text.splitlines():
        if not line:
            raise RuntimeError("Empty line in SHA256SUMS")
        matched = _SHA256SUMS_LINE_RE.fullmatch(line)
        if matched is None:
            raise RuntimeError(f"Malformed SHA256SUMS line: {line!r}")
        digest_hex, rel = matched.group(1), matched.group(2)
        if rel in sums_map:
            raise RuntimeError(f"Duplicate path in SHA256SUMS: {rel!r}")
        sums_map[rel] = digest_hex
    if not sums_map:
        raise RuntimeError("SHA256SUMS is empty")
    return sums_map


_FORBIDDEN_TAR_TYPES = frozenset(
    {
        tarfile.XHDTYPE,
        tarfile.XGLTYPE,
        tarfile.GNUTYPE_LONGNAME,
        tarfile.GNUTYPE_LONGLINK,
        tarfile.GNUTYPE_SPARSE,
    }
)
_ALLOWED_TAR_TYPES = frozenset({b"0", b"\x00", b"5"})


class _StrictUstarTarInfo(tarfile.TarInfo):
    """Reject PAX and GNU extended headers before ``tarfile`` can buffer or recurse."""

    @classmethod
    def frombuf(cls, buf: bytes | bytearray, encoding: str, errors: str) -> tarfile.TarInfo:
        obj = super().frombuf(buf, encoding, errors)
        if obj.type in _FORBIDDEN_TAR_TYPES:
            raise RuntimeError("PAX/GNU extended tar headers are forbidden in firmware bundle")
        return obj


def _parse_ustar_octal(field: bytes, label: str) -> int:
    if not field or (field[0] & 0x80):
        raise RuntimeError(f"Non-USTAR binary numeric field in tar header ({label})")
    trimmed = field.split(b"\x00", 1)[0].strip()
    if not trimmed:
        return 0
    if any(b < ord("0") or b > ord("7") for b in trimmed):
        raise tarfile.ReadError(f"Malformed octal field in tar header ({label})")
    return int(trimmed, 8)


def _read_exact_stream(stream: Any, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        piece = stream.read(min(65536, remaining))
        if not piece:
            break
        chunks.append(piece)
        remaining -= len(piece)
    return b"".join(chunks)


def prevalidate_ustar_stream(
    stream: Any,
    *,
    max_members: int = MAX_BUNDLE_MEMBERS,
    max_total_bytes: int = MAX_BUNDLE_TOTAL_BYTES,
) -> None:
    """Validate pure 512-byte USTAR headers with strict caps before calling ``tarfile.open()``."""
    stream.seek(0)
    member_count = 0
    total_bytes = 0
    saw_header = False
    while True:
        hdr = _read_exact_stream(stream, 512)
        if not hdr:
            if not saw_header:
                raise tarfile.ReadError("Empty tar archive")
            break
        if len(hdr) != 512:
            raise tarfile.ReadError("Truncated USTAR tar header")
        if hdr == b"\x00" * 512:
            break
        expected_sum = _parse_ustar_octal(hdr[148:156], "chksum")
        actual_sum = sum(hdr[:148]) + (8 * 32) + sum(hdr[156:])
        if actual_sum != expected_sum:
            raise tarfile.ReadError("Invalid USTAR tar header checksum")
        saw_header = True
        typeflag = hdr[156:157]
        if typeflag in _FORBIDDEN_TAR_TYPES:
            raise RuntimeError("PAX/GNU extended tar headers are forbidden in firmware bundle")
        if typeflag not in _ALLOWED_TAR_TYPES:
            raise RuntimeError("Unsafe bundle member type (symlink/link/special)")
        magic = hdr[257:263]
        if magic != b"ustar\x00" and any(hdr[345:500]):
            raise RuntimeError("Non-USTAR header prefix bytes are forbidden in firmware bundle")
        member_size = _parse_ustar_octal(hdr[124:136], "size")
        member_count += 1
        if member_count > max_members:
            raise RuntimeError("Oversized firmware bundle")
        if member_size < 0 or member_size > max_total_bytes:
            raise RuntimeError("Oversized firmware bundle")
        total_bytes += member_size
        if total_bytes > max_total_bytes:
            raise RuntimeError("Oversized firmware bundle")
        padded = ((member_size + 511) // 512) * 512
        if padded > 0:
            cur_pos = stream.tell()
            end_pos = stream.seek(0, os.SEEK_END)
            if cur_pos + padded > end_pos:
                raise tarfile.ReadError("Truncated USTAR tar member payload")
            stream.seek(cur_pos + padded)


def require_native_bundle(
    bundle: str | Path,
    *,
    trusted_public_key_hex: str | None = None,
    allow_dev_signing_key: bool = False,
) -> None:
    """Validate a signed native AArch64 Miro-Ego bundle with exFAT data-volume support.

    Strictly matches ``crates/miro-ego-deploy/src/bundle.rs``: requires both
    ``bin/miro-ego`` and ``bin/miro-ego-encoder`` (AArch64 ELF64), ``bundle.json``
    (``miro-ego.rdk-x5-bundle.v1``, ``platform == "linux_aarch64_rdk_x5_v1"``),
    detached Ed25519 signature ``bundle.json.sig``, ``SHA256SUMS``, full per-member
    SHA-256 digest verification, and exFAT-only ``deploy/miro-ego/miro-ego-data-volume*``
    assets.
    """
    trusted_pubkey_bytes = _resolve_trusted_public_key_bytes(
        trusted_public_key_hex,
        allow_dev_signing_key=allow_dev_signing_key,
    )
    bundle_path = Path(bundle)
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(bundle_path, open_flags)
    with os.fdopen(fd, "rb") as raw_stream:
        prevalidate_ustar_stream(
            raw_stream,
            max_members=MAX_BUNDLE_MEMBERS,
            max_total_bytes=MAX_BUNDLE_TOTAL_BYTES,
        )
        raw_stream.seek(0)
        with tarfile.open(fileobj=raw_stream, mode="r:", tarinfo=_StrictUstarTarInfo) as archive:
            by_path: dict[str, tarfile.TarInfo] = {}
            member_count = 0
            total_bytes = 0
            for member in archive:
                member_count += 1
                if member.size < 0:
                    raise RuntimeError("Invalid negative member size in firmware bundle")
                total_bytes += member.size
                if member_count > MAX_BUNDLE_MEMBERS or total_bytes > MAX_BUNDLE_TOTAL_BYTES:
                    raise RuntimeError("Oversized firmware bundle")
                rel = _normalize_tar_path(member.name)
                if rel is None:
                    if not member.isdir():
                        raise RuntimeError("Unsafe archive root member")
                    continue
                if not (member.isfile() or member.isdir()):
                    raise RuntimeError(f"Unsafe bundle member type: {member.name!r}")
                key = rel.as_posix()
                if key in by_path:
                    raise RuntimeError(f"Duplicate bundle member: {key!r}")
                filename = rel.name
                lower_key = key.lower()
                if (
                    filename.endswith(".whl")
                    or (filename.startswith("cpython-") and filename.endswith(".tar.gz"))
                    or lower_key.startswith("runtime/")
                    or "/site-packages/" in lower_key
                    or lower_key.endswith("/python3")
                ):
                    raise RuntimeError(
                        "Legacy Python runtime/wheel bundles are unsupported; "
                        "supply a native Miro-Ego bundle"
                    )
                by_path[key] = member

            for binary_rel in REQUIRED_NATIVE_BINARIES:
                bin_member = by_path.get(binary_rel)
                if (
                    bin_member is None
                    or not bin_member.isfile()
                    or not 64 <= bin_member.size <= MAX_BINARY_BYTES
                ):
                    raise RuntimeError(f"Missing native AArch64 {binary_rel} executable in bundle")
                extracted_bin = archive.extractfile(bin_member)
                if extracted_bin is None:
                    raise RuntimeError(f"Unable to read {binary_rel} from bundle")
                with extracted_bin as src:
                    validate_aarch64_elf(src.read(64), name=binary_rel)

            bundle_meta = by_path.get("bundle.json")
            if (
                bundle_meta is None
                or not bundle_meta.isfile()
                or bundle_meta.size == 0
                or bundle_meta.size > MAX_BUNDLE_MANIFEST_BYTES
            ):
                raise RuntimeError("Missing or invalid bundle.json in native bundle")
            extracted_meta = archive.extractfile(bundle_meta)
            if extracted_meta is None:
                raise RuntimeError("Unable to read bundle.json")
            with extracted_meta as src:
                manifest_bytes = src.read(MAX_BUNDLE_MANIFEST_BYTES + 1)
            if len(manifest_bytes) != bundle_meta.size:
                raise RuntimeError("Short read on bundle.json")

            sig_member = by_path.get("bundle.json.sig")
            if (
                sig_member is None
                or not sig_member.isfile()
                or sig_member.size == 0
                or sig_member.size > MAX_BUNDLE_SIG_BYTES
            ):
                raise RuntimeError("Missing or invalid bundle.json.sig signature in native bundle")
            extracted_sig = archive.extractfile(sig_member)
            if extracted_sig is None:
                raise RuntimeError("Unable to read bundle.json.sig")
            with extracted_sig as src:
                sig_bytes = src.read(MAX_BUNDLE_SIG_BYTES + 1)
            if len(sig_bytes) != sig_member.size:
                raise RuntimeError("Short read on bundle.json.sig")
            _verify_bundle_signature(manifest_bytes, sig_bytes, trusted_pubkey_bytes)

            try:
                metadata = json.loads(manifest_bytes)
            except ValueError as exc:
                raise RuntimeError("bundle.json is not valid JSON") from exc
            declared_entries = _validate_bundle_manifest(metadata, by_path)

            sums = by_path.get("SHA256SUMS")
            if (
                sums is None
                or not sums.isfile()
                or sums.size == 0
                or sums.size > MAX_SHA256SUMS_BYTES
            ):
                raise RuntimeError("Missing SHA256SUMS manifest in native bundle")
            extracted_sums = archive.extractfile(sums)
            if extracted_sums is None:
                raise RuntimeError("Unable to read SHA256SUMS")
            with extracted_sums as src:
                sums_bytes = src.read(MAX_SHA256SUMS_BYTES + 1)
            if len(sums_bytes) != sums.size:
                raise RuntimeError("Short read on SHA256SUMS")
            try:
                sums_map = _parse_sha256sums(sums_bytes.decode("utf-8"))
            except UnicodeDecodeError as exc:
                raise RuntimeError("SHA256SUMS is not valid UTF-8") from exc

            expected_sums = {rel: digest for rel, (_sz, digest) in declared_entries.items()}
            expected_sums["bundle.json"] = hashlib.sha256(manifest_bytes).hexdigest()
            if sums_map != expected_sums:
                raise RuntimeError("SHA256SUMS does not match signed bundle.json manifest")

            regular_files = {key for key, m in by_path.items() if m.isfile()}
            allowed_files = set(declared_entries) | {"bundle.json", "bundle.json.sig", "SHA256SUMS"}
            undeclared = sorted(regular_files - allowed_files)
            if undeclared:
                raise RuntimeError(
                    f"Bundle archive contains undeclared file(s): {', '.join(undeclared)}"
                )

            for rel, (expected_size, expected_sha) in sorted(declared_entries.items()):
                member = by_path[rel]
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise RuntimeError(f"Unable to read {rel} from bundle")
                with extracted as src:
                    actual_sha, actual_size = disks.sha256_stream(src, expected_size)
                    extra = src.read(1)
                if extra or actual_size != expected_size or actual_sha != expected_sha:
                    raise RuntimeError(f"Digest or byte-length mismatch for bundle member {rel}")
                if rel.startswith("bin/"):
                    extracted_hdr = archive.extractfile(member)
                    if extracted_hdr is None:
                        raise RuntimeError(f"Unable to inspect ELF header of {rel}")
                    with extracted_hdr as src:
                        validate_aarch64_elf(src.read(64), name=rel)

            helper_member = by_path.get("deploy/miro-ego/miro-ego-data-volume")
            unit_member = by_path.get("deploy/miro-ego/miro-ego-data-volume.service")
            if (
                helper_member is None
                or unit_member is None
                or not helper_member.isfile()
                or not unit_member.isfile()
                or helper_member.size > MAX_DEPLOY_ASSET_BYTES
                or unit_member.size > MAX_DEPLOY_ASSET_BYTES
            ):
                raise RuntimeError("Missing Miro-Ego exFAT data-volume deployment assets in bundle")

            extracted_helper = archive.extractfile(helper_member)
            extracted_unit = archive.extractfile(unit_member)
            if extracted_helper is None or extracted_unit is None:
                raise RuntimeError("Unable to read data-volume assets from bundle")
            with extracted_helper as src:
                helper = src.read()
            with extracted_unit as src:
                unit = src.read()
            if (
                b"MIRO_EGO_DATA_VOLUME_PARTUUID" not in helper
                or b"MIRO_EGO_DATA_VOLUME_UUID" not in helper
                or b"exfat" not in helper
            ):
                raise RuntimeError(
                    "Firmware bundle does not support MIRO-EGO exFAT recording volumes"
                )
            if b"losetup" in helper or b"data-volume.img" in helper:
                raise RuntimeError("Firmware bundle contains unsupported loop-volume fallback")
            if (
                b"EnvironmentFile=" not in unit
                or b"/etc/default/miro-ego-data-volume" not in unit
                or b"miro-ego-data-volume" not in unit
            ):
                raise RuntimeError("Data-volume systemd unit does not configure exFAT environment")


def copy_budget(base: Path) -> int:
    """On POSIX, reserve only non-zero blocks plus headroom for the FAT payload."""
    if os.name != "posix":
        return base.stat().st_size
    required = 0
    with base.open("rb") as src:
        for block in iter(lambda: src.read(_COPY_BLOCK), b""):
            is_zero = (
                block == _ZERO_BLOCK
                if len(block) == _COPY_BLOCK
                else block == _ZERO_VIEW[: len(block)]
            )
            if not is_zero:
                required += _COPY_BLOCK
    return required


def copy_image(
    src: Any,
    dst: Any,
    *,
    hasher: Any | None = None,
    extra_hasher: Any | None = None,
    max_bytes: int | None = None,
) -> int:
    """Preserve exact raw image bytes while skipping zero-only extents on POSIX."""
    total = 0
    remaining = max_bytes
    while remaining is None or remaining > 0:
        to_read = _COPY_BLOCK if remaining is None else min(_COPY_BLOCK, remaining)
        block = src.read(to_read)
        if not block:
            break
        if hasher is not None:
            hasher.update(block)
        if extra_hasher is not None:
            extra_hasher.update(block)
        if os.name != "posix":
            dst.write(block)
        else:
            is_zero = (
                block == _ZERO_BLOCK
                if len(block) == _COPY_BLOCK
                else block == _ZERO_VIEW[: len(block)]
            )
            if is_zero:
                dst.seek(len(block), os.SEEK_CUR)
            else:
                dst.write(block)
        total += len(block)
        if remaining is not None:
            remaining -= len(block)
    if os.name == "posix":
        dst.truncate(dst.tell())
    return total


def _disks_module_path(source_dir: Path) -> Path:
    parent_candidate = source_dir.parent / "disks.py"
    if parent_candidate.is_file():
        return parent_candidate
    sibling_candidate = source_dir / "disks.py"
    if sibling_candidate.is_file():
        return sibling_candidate
    raise RuntimeError("Unable to locate shared disks.py helper module")


def compose(
    base: str | Path,
    base_sha: str,
    bundle: str | Path,
    bundle_sha: str,
    profile: dict[str, Any],
    output: str | Path,
    *,
    card_bytes: int,
    system_gib: int = partition_layout.SYSTEM_GIB,
    tools_directory: str | Path | None = None,
    trusted_public_key_hex: str | None = None,
    allow_dev_signing_key: bool = False,
) -> dict[str, Any]:
    """Compose an unattended 3-partition MIRO-EGO recovery image on any host OS."""
    from pyfatfs.PyFatFS import PyFatFS

    base_path, bundle_path, output_path = Path(base), Path(bundle), Path(output)
    if card_bytes is None:
        raise RuntimeError("Target card capacity (card_bytes) is required for MIRO-EGO layout")
    if (
        not base_path.is_file()
        or base_path.is_symlink()
        or not bundle_path.is_file()
        or bundle_path.is_symlink()
    ):
        raise RuntimeError("Image and firmware inputs must be regular files")

    sealed = seal_profile(profile)
    if disks.sha256_file(bundle_path) != bundle_sha.lower():
        raise RuntimeError("Input image or bundle digest mismatch")

    effective_trusted_key = (
        trusted_public_key_hex
        or os.environ.get("MIRO_EGO_RELEASE_PUBLIC_KEY_HEX", "").strip()
        or None
    )
    require_native_bundle(
        bundle_path,
        trusted_public_key_hex=effective_trusted_key,
        allow_dev_signing_key=allow_dev_signing_key,
    )
    offset = boot_offset(base_path)
    with base_path.open("rb") as src:
        orig_mbr = src.read(512)
        mbr, layout = partition_layout.plan(orig_mbr, card_bytes, system_gib)
    boot_start_lba, boot_sectors = struct.unpack_from("<II", orig_mbr, 454)
    head_end = (boot_start_lba + boot_sectors) * 512

    tools = Path(tools_directory) if tools_directory is not None else output_path.parent / "tools"
    exfatprogs_deb = partition_layout.prepare_tools(
        tools,
        partition_layout.EXFATPROGS_PACKAGE,
        partition_layout.EXFATPROGS_URL,
        partition_layout.EXFATPROGS_SHA256,
    )
    logrotate_deb = partition_layout.prepare_tools(
        tools,
        partition_layout.LOGROTATE_PACKAGE,
        partition_layout.LOGROTATE_URL,
        partition_layout.LOGROTATE_SHA256,
    )

    with PyFatFS(str(base_path), offset=offset, read_only=True) as fat:
        hook = fat.readtext("/hobot_config.sh")
        lines = [s.strip() for s in hook.splitlines() if s.strip() and not s.startswith("#")]
        if lines != ["exit 0"] or fat.exists("/miro-ego"):
            raise RuntimeError("Use an unmodified official image with an empty vendor hook")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    free_space = shutil.disk_usage(output_path.parent).free
    headroom = 512 * 1024**2
    if (
        free_space < base_path.stat().st_size + headroom
        and free_space < copy_budget(base_path) + headroom
    ):
        raise RuntimeError("Not enough space for the composed image")

    # Exclusive creation: never replace a prior image, block device, or symlink.
    fd = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        # 1. Copy only the MBR + FAT32 boot partition prefix (260 MiB) first, updating base_hasher.
        base_hasher = hashlib.sha256()
        with os.fdopen(fd, "wb") as dst, base_path.open("rb") as src:
            copied_head = copy_image(src, dst, hasher=base_hasher, max_bytes=head_end)
            if copied_head != head_end:
                raise RuntimeError("Truncated base image boot partition")
            dst.flush()

        # 2. Patch MBR (512 B) and FAT32 CONFIG partition inside the 260 MiB head prefix.
        with output_path.open("r+b") as dst:
            dst.write(mbr)
            dst.flush()

        source_dir = Path(__file__).resolve().parent
        disks_path = _disks_module_path(source_dir)
        with PyFatFS(str(output_path), offset=offset) as fat:
            fat.makedir("/miro-ego")
            fat.writebytes("/miro-ego/disks.py", disks_path.read_bytes())
            for name in (
                "firstboot.py",
                "device.py",
                "provision.py",
                "partition_layout.py",
                "storage_firstboot.py",
            ):
                fat.writebytes("/miro-ego/" + name, (source_dir / name).read_bytes())
            fat.writebytes("/miro-ego/" + exfatprogs_deb.name, exfatprogs_deb.read_bytes())
            fat.writebytes("/miro-ego/" + logrotate_deb.name, logrotate_deb.read_bytes())
            fat.writebytes("/miro-ego/profile.bin", sealed)
            with bundle_path.open("rb") as src, fat.openbin("/miro-ego/bundle.tar", "w") as dst:
                shutil.copyfileobj(src, dst, 4 * 1024**2)
            manifest_payload: dict[str, Any] = {
                "schema": AUTOINSTALL_SCHEMA,
                "bundle_sha256": bundle_sha.lower(),
                "profile_sha256": hashlib.sha256(sealed).hexdigest(),
                "storage": layout,
            }
            if effective_trusted_key:
                manifest_payload["bundle"] = {
                    "trusted_public_key_hex": effective_trusted_key.lower(),
                }
            elif allow_dev_signing_key:
                manifest_payload["bundle"] = {
                    "allow_dev_signing_key": True,
                }
            fat.writebytes(
                "/miro-ego/manifest.json",
                json.dumps(manifest_payload, indent=2).encode("utf-8"),
            )
            fat.writetext("/hobot_config.sh", HOOK)

        # 3. Hash the modified 260 MiB head once, then stream the untouched ~10 GiB ext4 tail
        #    ONCE while simultaneously computing both base_hasher and output_hasher.
        output_hasher = hashlib.sha256()
        with output_path.open("r+b") as dst, base_path.open("rb") as src:
            rem_head = head_end
            while rem_head > 0:
                chunk = dst.read(min(_COPY_BLOCK, rem_head))
                if not chunk:
                    raise RuntimeError("Truncated composed boot partition")
                output_hasher.update(chunk)
                rem_head -= len(chunk)
            dst.seek(head_end)
            src.seek(head_end)
            copy_image(src, dst, hasher=base_hasher, extra_hasher=output_hasher)
            if base_hasher.hexdigest() != base_sha.lower():
                raise RuntimeError("Input image or bundle digest mismatch")
            dst.flush()
            os.fsync(dst.fileno())

        result = {
            "image": str(output_path.resolve()),
            "sha256": output_hasher.hexdigest(),
            "bytes": output_path.stat().st_size,
            "mode": "offline-firstboot",
            "storage": layout,
        }
        with output_path.with_suffix(".json").open("x", encoding="utf-8") as dst:
            json.dump(result, dst, indent=2)
        return result
    except BaseException:
        output_path.unlink(missing_ok=True)
        raise
