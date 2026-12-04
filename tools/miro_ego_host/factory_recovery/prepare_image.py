"""Download the pinned official RDK OS 3.5.0 image and generate a SHA-256 manifest."""

from __future__ import annotations

import hashlib
import json
import lzma
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from pathlib import Path
from typing import Any

NAME = "rdk-x5-ubuntu22-preinstalled-desktop-3.5.0-arm64.img.xz"
BASE = "https://archive.d-robotics.cc/downloads/os_images/rdk_x5/rdk_os_3.5.0-2026-4-9/"
MD5 = "b39cd58ab65e838929063e4f1e184d0b"
# TODO(release-pin): pin the verified 64-hex SHA-256 of the official 2.77 GB .img.xz once computed.
SHA256: str | None = None
ARCHIVE_BYTES = 2768107136
CHUNK_RETRIES = 4
_IO_CHUNK = 4 * 1024**2


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTPS->HTTP or non-HTTPS redirects when downloading official OS images."""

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


def _urlopen_https(request: urllib.request.Request, *, timeout: int = 120) -> Any:
    if not request.full_url.startswith("https://"):
        raise RuntimeError(f"Official image download URL must use https://: {request.full_url!r}")
    return _HTTPS_OPENER.open(request, timeout=timeout)


def _resolve_pinned_sha256(
    expected_sha256: str | None,
    *,
    allow_legacy_md5: bool = False,
) -> str | None:
    pinned_sha256 = expected_sha256 or os.environ.get("MIRO_EGO_RDK_IMAGE_ARCHIVE_SHA256") or SHA256
    if pinned_sha256 is None and not allow_legacy_md5:
        raise RuntimeError(
            "Refusing to verify RDK OS archive with MD5 alone: pass --archive-sha256 "
            "(or set MIRO_EGO_RDK_IMAGE_ARCHIVE_SHA256), or explicitly opt into "
            "--allow-legacy-md5-only"
        )
    if pinned_sha256 is None:
        return None
    normalized = pinned_sha256.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", normalized):
        raise RuntimeError("Invalid expected archive SHA-256")
    return normalized


class _HashingReader:
    """Wrap a binary stream to update MD5 and SHA-256 hashers in a single read pass."""

    def __init__(self, stream: Any, md5_hasher: Any, sha_hasher: Any) -> None:
        self._stream = stream
        self._md5 = md5_hasher
        self._sha = sha_hasher

    def read(self, size: int = -1) -> bytes:
        chunk = self._stream.read(size)
        if chunk:
            self._md5.update(chunk)
            self._sha.update(chunk)
        return chunk


def _verify_and_extract_single_pass(
    archive_path: Path,
    image_out_path: Path,
    expected_sha256: str | None,
    *,
    allow_legacy_md5: bool = False,
) -> tuple[str, str]:
    """Hash compressed archive (MD5 + SHA-256) and decompress to *image_out_path* in one read pass.

    Prefers multi-threaded ``xz -T0 -dc`` when available and falls back to stdlib ``lzma``.
    Unlinks *image_out_path* on any checksum or decompression failure.
    """
    normalized = _resolve_pinned_sha256(expected_sha256, allow_legacy_md5=allow_legacy_md5)
    md5_hasher = hashlib.md5()
    archive_sha_hasher = hashlib.sha256()
    image_sha_hasher = hashlib.sha256()

    xz_bin = shutil.which("xz")
    decompression_error: Exception | None = None
    try:
        if xz_bin is not None:
            feed_errors: list[Exception] = []
            stderr_chunks: list[bytes] = []
            with subprocess.Popen(
                [xz_bin, "-T0", "-dc"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as proc:

                def _feed_stdin() -> None:
                    assert proc.stdin is not None
                    try:
                        with archive_path.open("rb") as src:
                            while chunk := src.read(_IO_CHUNK):
                                md5_hasher.update(chunk)
                                archive_sha_hasher.update(chunk)
                                try:
                                    proc.stdin.write(chunk)
                                except BrokenPipeError:
                                    # Hash remaining bytes to report checksum mismatch accurately.
                                    while tail := src.read(_IO_CHUNK):
                                        md5_hasher.update(tail)
                                        archive_sha_hasher.update(tail)
                                    break
                        proc.stdin.flush()
                    except Exception as exc:
                        feed_errors.append(exc)
                    finally:
                        with suppress(OSError):
                            proc.stdin.close()

                def _drain_stderr() -> None:
                    assert proc.stderr is not None
                    while chunk := proc.stderr.read(4096):
                        if sum(len(c) for c in stderr_chunks) < 65536:
                            stderr_chunks.append(chunk)

                feeder = threading.Thread(target=_feed_stdin)
                err_drainer = threading.Thread(target=_drain_stderr)
                feeder.start()
                err_drainer.start()
                try:
                    assert proc.stdout is not None
                    with image_out_path.open("xb") as dst:
                        while out_chunk := proc.stdout.read(_IO_CHUNK):
                            dst.write(out_chunk)
                            image_sha_hasher.update(out_chunk)
                        dst.flush()
                        os.fsync(dst.fileno())
                finally:
                    feeder.join()
                    err_drainer.join()
                    rc = proc.wait()
            if feed_errors:
                decompression_error = feed_errors[0]
            elif rc != 0:
                detail = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
                decompression_error = RuntimeError(f"xz decompression failed (rc={rc}): {detail}")
        else:
            with archive_path.open("rb") as raw_src:
                hashing_src = _HashingReader(raw_src, md5_hasher, archive_sha_hasher)
                try:
                    with lzma.open(hashing_src, mode="rb") as src, image_out_path.open("xb") as dst:
                        while data := src.read(_IO_CHUNK):
                            dst.write(data)
                            image_sha_hasher.update(data)
                        dst.flush()
                        os.fsync(dst.fileno())
                except Exception as exc:
                    decompression_error = exc
                # Drain any remaining bytes so archive MD5/SHA-256 covers the full file.
                while hashing_src.read(_IO_CHUNK):
                    pass

        if md5_hasher.hexdigest() != MD5:
            raise RuntimeError("Official archive checksum mismatch")
        actual_archive_sha = archive_sha_hasher.hexdigest()
        if normalized is not None and actual_archive_sha != normalized:
            raise RuntimeError("Official archive SHA-256 mismatch")
        if decompression_error is not None:
            raise decompression_error
        return actual_archive_sha, image_sha_hasher.hexdigest()
    except BaseException:
        image_out_path.unlink(missing_ok=True)
        raise


def _verify_archive(
    path: Path,
    expected_sha256: str | None,
    *,
    allow_legacy_md5: bool = False,
) -> str:
    normalized = _resolve_pinned_sha256(expected_sha256, allow_legacy_md5=allow_legacy_md5)
    checksum = hashlib.md5()
    archive_sha = hashlib.sha256()
    with path.open("rb") as src:
        while data := src.read(_IO_CHUNK):
            checksum.update(data)
            archive_sha.update(data)
    if checksum.hexdigest() != MD5:
        raise RuntimeError("Official archive checksum mismatch")
    actual_sha256 = archive_sha.hexdigest()
    if normalized is not None and actual_sha256 != normalized:
        raise RuntimeError("Official archive SHA-256 mismatch")
    return actual_sha256


def _is_retryable_download_error(exc: Exception) -> bool:
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code == 429 or exc.code >= 500
    if isinstance(exc, urllib.error.URLError):
        return "non-HTTPS redirect" not in str(exc)
    if isinstance(exc, (TimeoutError, OSError)):
        return True
    return isinstance(exc, RuntimeError) and "Incomplete mirror response" in str(exc)


def prepare(
    root: str | Path,
    *,
    expected_sha256: str | None = None,
    allow_legacy_md5: bool = False,
) -> Path:
    """Download/verify the official RDK OS 3.5.0 archive and write ``image.json``."""
    root_path = Path(root)
    root_path.mkdir(parents=True, exist_ok=True)
    archive = root_path / NAME
    image = root_path / NAME.removesuffix(".xz")
    image_partial = image.with_suffix(image.suffix + ".partial")
    manifest = root_path / "image.json"
    if any(p.exists() for p in (image, image_partial, manifest)):
        raise RuntimeError("Image output already exists; choose an empty destination")

    # Fail closed if no SHA-256 is pinned and legacy MD5 is not opted in.
    _resolve_pinned_sha256(expected_sha256, allow_legacy_md5=allow_legacy_md5)

    if not archive.exists():
        partial = archive.with_suffix(archive.suffix + ".partial")
        print("Downloading official RDK OS 3.5.0 (2.77 GB)...", flush=True)
        size = ARCHIVE_BYTES
        chunk = 32 * 1024**2
        created_partial = False
        try:
            with partial.open("xb") as dst:
                created_partial = True
                dst.truncate(size)

            def download(bounds: tuple[int, int]) -> int:
                start, end = bounds
                last_err: Exception | None = None
                for attempt in range(CHUNK_RETRIES):
                    try:
                        request = urllib.request.Request(
                            BASE + NAME, headers={"Range": f"bytes={start}-{end - 1}"}
                        )
                        with (
                            _urlopen_https(request, timeout=120) as src,
                            partial.open("r+b") as dst,
                        ):
                            expected = f"bytes {start}-{end - 1}/{size}"
                            if src.status != 206 or src.headers.get("Content-Range") != expected:
                                raise RuntimeError("Mirror did not honor the byte range")
                            dst.seek(start)
                            remaining = end - start
                            while remaining:
                                data = src.read(min(_IO_CHUNK, remaining))
                                if not data:
                                    raise RuntimeError("Incomplete mirror response")
                                dst.write(data)
                                remaining -= len(data)
                            dst.flush()
                        return end - start
                    except Exception as exc:
                        last_err = exc
                        if not _is_retryable_download_error(exc) or attempt + 1 >= CHUNK_RETRIES:
                            raise
                        time.sleep(min(2**attempt, 8))
                assert last_err is not None
                raise last_err

            ranges = [(start, min(start + chunk, size)) for start in range(0, size, chunk)]
            with ThreadPoolExecutor(max_workers=8) as pool:
                done = 0
                for amount in pool.map(download, ranges):
                    done += amount
                    print(f"Downloaded {done // 1024**2} MiB", flush=True)
            with partial.open("r+b") as handle:
                os.fsync(handle.fileno())

            print("Verifying archive and extracting system image (single pass)...", flush=True)
            archive_sha_hex, image_sha_hex = _verify_and_extract_single_pass(
                partial,
                image_partial,
                expected_sha256,
                allow_legacy_md5=allow_legacy_md5,
            )
            os.replace(partial, archive)
            os.replace(image_partial, image)
        except BaseException:
            if created_partial:
                partial.unlink(missing_ok=True)
            image_partial.unlink(missing_ok=True)
            raise
    else:
        print("Verifying archive and extracting system image (single pass)...", flush=True)
        try:
            archive_sha_hex, image_sha_hex = _verify_and_extract_single_pass(
                archive,
                image_partial,
                expected_sha256,
                allow_legacy_md5=allow_legacy_md5,
            )
            os.replace(image_partial, image)
        except BaseException:
            image_partial.unlink(missing_ok=True)
            raise

    with manifest.open("x", encoding="utf-8") as out:
        json.dump(
            {
                "source": BASE + NAME,
                "official_md5": MD5,
                "archive_sha256": archive_sha_hex,
                "image": str(image.resolve()),
                "bytes": image.stat().st_size,
                "sha256": image_sha_hex,
            },
            out,
            indent=2,
        )
    print("Image verified and ready.", flush=True)
    return manifest


if __name__ == "__main__":
    import argparse

    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    cli.add_argument("--archive-sha256", help="Pinned 64-hex SHA-256 for the compressed .img.xz")
    cli.add_argument(
        "--allow-legacy-md5-only",
        action="store_true",
        help="Explicitly allow unpinned MD5-only verification when no archive SHA-256 is provided",
    )
    parsed = cli.parse_args()
    prepare(
        parsed.directory,
        expected_sha256=parsed.archive_sha256,
        allow_legacy_md5=parsed.allow_legacy_md5_only,
    )
