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
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.build_rdk_x5_bundle import (  # noqa: E402
    BUNDLE_SCHEMA,
    MAX_TOTAL_BUNDLE_BYTES,
    MOCK_ENCODER_MARKER,
    TARGET_PLATFORM,
    _file_contains_bytes,
    _is_executable_asset,
    validate_relative_path,
)
from scripts.release_version import VERSION as MIRO_EGO_VERSION_RE  # noqa: E402
from scripts.release_version import release_tag  # noqa: E402

BUNDLE_SIGNATURE_FILENAME = "bundle.json.sig"
RELEASE_SCHEMA = "miro-ego.rdk-x5-release.v1"
DEFAULT_CONFIG = ROOT / "deploy" / "oss-release.json"
SEMVER_RE = re.compile(r"([0-9]+)\.([0-9]+)\.([0-9]+)\Z")
COMMIT_RE = re.compile(r"[0-9a-f]{40}\Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")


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
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(128 * 1024)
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
            with urllib.request.urlopen(req, timeout=180) as resp:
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
    raise RuntimeError(f"Anonymous readback verification failed for {url}: {last_err}")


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


def load_and_verify_native_bundle(
    bundle_dir: Path, *, allow_mock_encoder: bool = False
) -> dict[str, Any]:
    bundle_dir = bundle_dir.resolve()
    if not bundle_dir.is_dir():
        raise ValueError(f"Bundle directory does not exist: {bundle_dir}")

    manifest_path = bundle_dir / "bundle.json"
    sig_path = bundle_dir / BUNDLE_SIGNATURE_FILENAME
    sums_path = bundle_dir / "SHA256SUMS"
    for required in (manifest_path, sig_path, sums_path):
        if required.is_symlink() or not required.is_file():
            raise ValueError(f"Bundle missing required regular file: {required}")

    manifest_raw = manifest_path.read_bytes()
    manifest = json.loads(manifest_raw.decode("utf-8"))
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

    sig_text = sig_path.read_text(encoding="ascii").strip()
    if len(sig_text) != 128 or not all(ch in "0123456789abcdef" for ch in sig_text):
        raise ValueError("Invalid Ed25519 bundle.json.sig format")

    declared: dict[str, tuple[int, str]] = {}
    for section in ("binaries", "assets"):
        entries = manifest.get(section)
        if not isinstance(entries, list):
            raise ValueError(f"bundle.json missing {section} list")
        for item in entries:
            rel = str(item["path"])
            validate_relative_path(rel)
            target = bundle_dir / rel
            if target.is_symlink() or not target.is_file():
                raise ValueError(f"Bundle entry missing or symlink: {rel}")
            actual_size = target.stat().st_size
            actual_sha = sha256_file(target)
            if actual_size != item["bytes"] or actual_sha != item["sha256"]:
                raise ValueError(f"Bundle entry digest/size mismatch: {rel}")
            declared[rel] = (actual_size, actual_sha)

    enc_path = bundle_dir / "bin" / "miro-ego-encoder"
    if not allow_mock_encoder and _file_contains_bytes(enc_path, MOCK_ENCODER_MARKER):
        raise ValueError("Refusing to publish mock-SDK miro-ego-encoder to public OSS")

    return {
        "bundle_dir": bundle_dir,
        "manifest": manifest,
        "manifest_sha256": sha256_bytes(manifest_raw),
        "version": version,
        "commit": commit,
        "entry_count": len(declared),
    }


def write_deterministic_targz(bundle_dir: Path, archive_path: Path) -> tuple[int, str]:
    files = sorted(
        (p for p in bundle_dir.rglob("*") if p.is_file()),
        key=lambda p: p.relative_to(bundle_dir).as_posix(),
    )
    if not files:
        raise ValueError("Bundle directory contains no files")

    with (
        archive_path.open("wb") as raw,
        gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as gz,
        tarfile.open(fileobj=gz, mode="w") as tar,
    ):
        for item in files:
            if item.is_symlink():
                raise ValueError(f"Symlink forbidden in release bundle: {item}")
            rel = item.relative_to(bundle_dir).as_posix()
            validate_relative_path(rel)
            info = tarfile.TarInfo(rel)
            info.size = item.stat().st_size
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            is_exec = rel.startswith("bin/") or (
                rel.startswith("deploy/miro-ego/") and _is_executable_asset(item)
            )
            info.mode = 0o755 if is_exec else 0o644
            with item.open("rb") as src:
                tar.addfile(info, src)

    size = archive_path.stat().st_size
    if size == 0 or size > MAX_TOTAL_BUNDLE_BYTES:
        raise ValueError(f"Release archive size {size} out of bounds")
    return size, sha256_file(archive_path)


def render_install_script(base_url: str) -> str:
    default_manifest_url = shlex.quote(require_https_url(base_url).rstrip("/") + "/latest.json")
    return f"""#!/bin/sh
set -eu
umask 022

DEFAULT_MANIFEST_URL={default_manifest_url}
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

for tool in curl tar sha256sum python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Missing required tool: $tool" >&2
        exit 2
    fi
done

if [ -n "$CACHE_DIR" ]; then
    mkdir -p "$CACHE_DIR"
    WORK="$CACHE_DIR"
    CLEANUP=0
else
    WORK="$(mktemp -d)"
    CLEANUP=1
    trap 'rm -rf "$WORK"' EXIT HUP INT TERM
fi

MANIFEST_FILE="$WORK/latest.json"
curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --connect-timeout 15 \\
    --max-time 30 "$MANIFEST_URL" -o "$MANIFEST_FILE"

eval "$(python3 - "$MANIFEST_FILE" "$MANIFEST_URL" <<'PY'
import json, shlex, sys, urllib.parse
doc = json.load(open(sys.argv[1], encoding="utf-8"))
manifest_url = sys.argv[2]
if doc.get("schema") != "miro-ego.rdk-x5-release.v1":
    raise SystemExit("Unexpected release manifest schema: " + repr(doc.get("schema")))
if doc.get("platform") != "linux_aarch64_rdk_x5_v1":
    raise SystemExit("Unexpected release platform: " + repr(doc.get("platform")))
bundle = doc["bundle"]
b_url = bundle["url"]
if not b_url.startswith("https://"):
    raise SystemExit("Bundle URL must use https://")
b_host = urllib.parse.urlparse(b_url).netloc.lower()
m_host = urllib.parse.urlparse(manifest_url).netloc.lower()
if b_host != m_host:
    raise SystemExit("Bundle URL origin does not match manifest URL origin")
print("REL_VERSION=" + shlex.quote(str(doc["version"])))
print("REL_COMMIT=" + shlex.quote(str(doc["commit"])))
print("BUNDLE_URL=" + shlex.quote(str(b_url)))
print("BUNDLE_BYTES=" + shlex.quote(str(int(bundle["bytes"]))))
print("BUNDLE_SHA256=" + shlex.quote(str(bundle["sha256"])))
PY
)"

ARCHIVE_FILE="$WORK/miro-ego-${{REL_VERSION}}-${{REL_COMMIT}}.tar.gz"
curl --proto '=https' --proto-redir '=https' -fsSL --retry 4 --connect-timeout 15 \\
    --max-time 600 "$BUNDLE_URL" -o "$ARCHIVE_FILE"

ACTUAL_BYTES="$(wc -c < "$ARCHIVE_FILE" | tr -d '[:space:]')"
if [ "$ACTUAL_BYTES" != "$BUNDLE_BYTES" ]; then
    echo "Downloaded bundle size mismatch: $ACTUAL_BYTES != $BUNDLE_BYTES" >&2
    exit 1
fi
printf '%s  %s\\n' "$BUNDLE_SHA256" "$ARCHIVE_FILE" | sha256sum --check --strict --status

if [ "$DOWNLOAD_ONLY" -eq 1 ]; then
    printf '{{"verified": true, "version": "%s", "commit": "%s", "archive": "%s"}}\\n' \\
        "$REL_VERSION" "$REL_COMMIT" "$ARCHIVE_FILE"
    exit 0
fi

if [ "$(uname -m)" != "aarch64" ]; then
    echo "Refusing to install aarch64 RDK X5 bundle on host architecture $(uname -m)" >&2
    exit 2
fi

BUNDLE_DIR="$WORK/bundle-${{REL_COMMIT}}"
rm -rf "$BUNDLE_DIR"
mkdir -p "$BUNDLE_DIR"
tar --no-same-owner --no-same-permissions -xzf "$ARCHIVE_FILE" -C "$BUNDLE_DIR"
(cd "$BUNDLE_DIR" && sha256sum --check --strict --status SHA256SUMS)
chmod 0755 "$BUNDLE_DIR/bin/miro-ego" "$BUNDLE_DIR/bin/miro-ego-encoder"

if [ "$(id -u)" -eq 0 ]; then
    "$BUNDLE_DIR/bin/miro-ego" deploy install "$BUNDLE_DIR"
else
    sudo "$BUNDLE_DIR/bin/miro-ego" deploy install "$BUNDLE_DIR"
fi

if [ "$CLEANUP" -eq 0 ]; then
    rm -rf "$BUNDLE_DIR"
fi
"""


def prepare(
    bundle_dir: Path,
    output: Path,
    config: dict[str, Any],
    *,
    release_notes: str | None = None,
    public_key_hex: str | None = None,
    allow_mock_encoder: bool = False,
) -> dict[str, Any]:
    info = load_and_verify_native_bundle(bundle_dir, allow_mock_encoder=allow_mock_encoder)
    if output.exists() and any(output.iterdir()):
        raise ValueError(f"Output directory must be empty: {output}")
    output.mkdir(parents=True, exist_ok=True)

    archive_path = output / "bundle.tar.gz"
    archive_bytes, archive_sha = write_deterministic_targz(info["bundle_dir"], archive_path)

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
    }
    if release_notes is not None:
        cleaned_notes = release_notes.strip()
        if not cleaned_notes or len(cleaned_notes) > 16000:
            raise ValueError("release_notes must be 1..=16000 characters")
        manifest["release_notes"] = cleaned_notes
        manifest["published_at"] = datetime.now(UTC).isoformat()
    if public_key_hex:
        norm_pub = public_key_hex.strip().lower()
        if not SHA256_RE.fullmatch(norm_pub):
            raise ValueError("public_key_hex must be 64 lowercase hex characters")
        manifest["public_key_hex"] = norm_pub

    latest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    latest_sha = sha256_bytes(latest_bytes)
    manifest_key = f"releases/{commit}/{latest_sha}.json"
    (output / "latest.json").write_bytes(latest_bytes)

    install_text = render_install_script(base_url)
    install_bytes = install_text.encode("utf-8")
    install_path = output / "install.sh"
    install_path.write_bytes(install_bytes)
    install_path.chmod(0o755)

    return {
        "output": output,
        "manifest": manifest,
        "bundle_key": bundle_key,
        "bundle_path": archive_path,
        "bundle_bytes": archive_bytes,
        "bundle_sha256": archive_sha,
        "manifest_key": manifest_key,
        "manifest_bytes": latest_bytes,
        "manifest_sha256": latest_sha,
        "install_bytes": install_bytes,
        "install_sha256": sha256_bytes(install_bytes),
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


def publish_to_oss(
    prepared: dict[str, Any], config: dict[str, Any], *, aliyun_profile: str | None
) -> None:
    import oss2  # type: ignore[import-untyped]
    from oss2.credentials import (  # type: ignore[import-untyped]
        EnvironmentVariableCredentialsProvider,
        StaticCredentialsProvider,
    )

    check_channel_promotion(prepared["manifest"], config)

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

    def upload_file(
        local: Path,
        rel: str,
        content_type: str,
        *,
        immutable: bool,
        expected_sha: str,
        expected_len: int,
    ) -> None:
        key = full_key(rel)
        headers = {
            "Content-Type": content_type,
            "x-oss-object-acl": "public-read",
            "Cache-Control": "public, max-age=31536000, immutable" if immutable else "no-cache",
            "x-oss-meta-sha256": expected_sha,
        }
        if immutable:
            headers["x-oss-forbid-overwrite"] = "true"
        print(f"Uploading {rel} ({expected_len} bytes)", file=sys.stderr, flush=True)
        for attempt in range(3):
            try:
                bucket.put_object_from_file(key, str(local), headers=headers)
                break
            except oss2.exceptions.ObjectAlreadyExists:
                if not immutable:
                    raise
                break
            except Exception as exc:
                status = getattr(exc, "status", 0)
                if immutable and status == 409 and getattr(exc, "code", "") == "FileAlreadyExists":
                    break
                retryable = status == 429 or status >= 500 or type(exc).__name__ == "RequestError"
                if not retryable or attempt == 2:
                    raise
                print(
                    f"Transient OSS upload error HTTP {status}; retrying...",
                    file=sys.stderr,
                    flush=True,
                )
                time.sleep(2 ** (attempt + 1))
        verify_anonymous_download(f"{base_url}/{rel}", expected_sha, expected_len)

    output_dir: Path = prepared["output"]
    # 1. Upload immutable content-addressed archive + release manifest & verify anonymous download.
    upload_file(
        prepared["bundle_path"],
        prepared["bundle_key"],
        "application/gzip",
        immutable=True,
        expected_sha=prepared["bundle_sha256"],
        expected_len=prepared["bundle_bytes"],
    )
    upload_file(
        output_dir / "latest.json",
        prepared["manifest_key"],
        "application/json; charset=utf-8",
        immutable=True,
        expected_sha=prepared["manifest_sha256"],
        expected_len=len(prepared["manifest_bytes"]),
    )

    # 2. Flip mutable channel pointers (`install.sh` and `latest.json`) only AFTER verification.
    upload_file(
        output_dir / "install.sh",
        "install.sh",
        "text/x-shellscript; charset=utf-8",
        immutable=False,
        expected_sha=prepared["install_sha256"],
        expected_len=len(prepared["install_bytes"]),
    )
    upload_file(
        output_dir / "latest.json",
        "latest.json",
        "application/json; charset=utf-8",
        immutable=False,
        expected_sha=prepared["manifest_sha256"],
        expected_len=len(prepared["manifest_bytes"]),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prepare and publish Miro-Ego RDK X5 OSS release")
    parser.add_argument("--bundle-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--tag", default=None, help="Annotated Git release tag v0.3.x")
    parser.add_argument("--notes-file", type=Path, default=None)
    parser.add_argument(
        "--public-key-hex", default=os.environ.get("MIRO_EGO_RELEASE_PUBLIC_KEY_HEX")
    )
    parser.add_argument("--publish", action="store_true")
    parser.add_argument("--aliyun-profile", default=None)
    parser.add_argument("--allow-mock-encoder", action="store_true")
    args = parser.parse_args(argv)

    config = json.loads(args.config.read_text(encoding="utf-8"))
    release_notes: str | None = None
    if args.tag:
        tag_version, tag_notes = release_tag(args.tag)
        release_notes = tag_notes
        bundle_meta = json.loads((args.bundle_dir / "bundle.json").read_text(encoding="utf-8"))
        manifest_ver = bundle_meta["version"]
        if manifest_ver != tag_version:
            raise ValueError(f"Bundle version {manifest_ver!r} != tag version {tag_version!r}")
        tag_commit = subprocess.check_output(
            ["git", "rev-parse", f"refs/tags/{args.tag}^{{commit}}"], cwd=ROOT, text=True
        ).strip()
        if bundle_meta["commit"] != tag_commit:
            raise ValueError(
                f"Bundle commit {bundle_meta['commit']!r} != tag commit {tag_commit!r}"
            )
    elif args.notes_file:
        release_notes = args.notes_file.read_text(encoding="utf-8").strip()

    if args.publish and not args.tag:
        raise ValueError("Official OSS publish requires an annotated --tag v0.3.x")
    if args.publish and args.allow_mock_encoder:
        raise ValueError("Refusing to publish mock-SDK bundle to OSS")

    prepared = prepare(
        args.bundle_dir,
        args.output,
        config,
        release_notes=release_notes,
        public_key_hex=args.public_key_hex,
        allow_mock_encoder=args.allow_mock_encoder,
    )

    if args.publish:
        try:
            publish_to_oss(prepared, config, aliyun_profile=args.aliyun_profile)
        except Exception as exc:
            # Never emit raw OSS SDK exception bodies (may include signed request headers).
            print(
                f"OSS publish failed: {type(exc).__name__} "
                f"HTTP {getattr(exc, 'status', 'n/a')} code={getattr(exc, 'code', 'n/a')}",
                file=sys.stderr,
            )
            return 2

    summary = {
        "schema": RELEASE_SCHEMA,
        "published": bool(args.publish),
        "version": prepared["manifest"]["version"],
        "commit": prepared["manifest"]["commit"],
        "bundle_url": prepared["manifest"]["bundle"]["url"],
        "bundle_bytes": prepared["bundle_bytes"],
        "bundle_sha256": prepared["bundle_sha256"],
        "latest_url": config["public_base_url"].rstrip("/") + "/latest.json",
        "install_url": config["public_base_url"].rstrip("/") + "/install.sh",
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
