"""Download the pinned official RDK OS 3.5.0 image and generate a SHA-256 manifest."""

from __future__ import annotations

import hashlib
import json
import lzma
import os
import re
import shutil
import stat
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
MAX_DECOMPRESSED_IMAGE_BYTES = 16 * 1024**3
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


def _open_archive_nofollow(path: Path) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError(f"Unsafe or unreadable archive: {path}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"Archive must be a regular non-symlink file: {path}")
        if st.st_size != ARCHIVE_BYTES:
            raise RuntimeError(f"Official archive size mismatch: {st.st_size} != {ARCHIVE_BYTES}")
        return fd, st
    except BaseException:
        os.close(fd)
        raise


def _verify_and_extract_archive(
    archive_path: Path,
    image_out_path: Path,
    expected_sha256: str | None,
    *,
    allow_legacy_md5: bool = False,
    max_output_bytes: int = MAX_DECOMPRESSED_IMAGE_BYTES,
) -> tuple[str, str]:
    """Authenticate archive size/MD5/SHA-256 BEFORE decompressing from the same pinned fd.

    Verifies exact ``ARCHIVE_BYTES``, MD5, and pinned SHA-256 on an ``O_NOFOLLOW`` fd first,
    then rewinds the same fd and streams bounded decompression (``xz -T0 -dc`` or stdlib
    ``lzma``) capped at *max_output_bytes*. Unlinks *image_out_path* on any failure.
    """
    normalized = _resolve_pinned_sha256(expected_sha256, allow_legacy_md5=allow_legacy_md5)
    fd, _st = _open_archive_nofollow(archive_path)
    try:
        with os.fdopen(fd, "rb") as src_file:
            fd = -1
            md5_hasher = hashlib.md5()
            archive_sha_hasher = hashlib.sha256()
            total_archive_read = 0
            while chunk := src_file.read(_IO_CHUNK):
                total_archive_read += len(chunk)
                if total_archive_read > ARCHIVE_BYTES:
                    raise RuntimeError("Official archive size exceeded expected byte length")
                md5_hasher.update(chunk)
                archive_sha_hasher.update(chunk)
            if total_archive_read != ARCHIVE_BYTES:
                raise RuntimeError(
                    f"Official archive size mismatch: {total_archive_read} != {ARCHIVE_BYTES}"
                )
            if md5_hasher.hexdigest() != MD5:
                raise RuntimeError("Official archive checksum mismatch")
            actual_archive_sha = archive_sha_hasher.hexdigest()
            if normalized is not None and actual_archive_sha != normalized:
                raise RuntimeError("Official archive SHA-256 mismatch")

            # Rewind the ALREADY authenticated kernel fd (zero TOCTOU, zero feeder-thread deadlock).
            src_file.seek(0)
            os.lseek(src_file.fileno(), 0, os.SEEK_SET)

            image_sha_hasher = hashlib.sha256()
            total_out = 0
            xz_bin = shutil.which("xz")
            try:
                if xz_bin is not None:
                    stderr_chunks: list[bytes] = []
                    with subprocess.Popen(
                        [xz_bin, "-T0", "-dc"],
                        stdin=src_file,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                    ) as proc:

                        def _drain_stderr() -> None:
                            assert proc.stderr is not None
                            while err_chunk := proc.stderr.read(4096):
                                if sum(len(c) for c in stderr_chunks) < 65536:
                                    stderr_chunks.append(err_chunk)

                        err_drainer = threading.Thread(target=_drain_stderr)
                        err_drainer.start()
                        try:
                            assert proc.stdout is not None
                            with image_out_path.open("xb") as dst:
                                while out_chunk := proc.stdout.read(_IO_CHUNK):
                                    total_out += len(out_chunk)
                                    if total_out > max_output_bytes:
                                        msg = (
                                            f"Decompressed image exceeds {max_output_bytes}"
                                            " byte cap"
                                        )
                                        raise RuntimeError(msg)
                                    dst.write(out_chunk)
                                    image_sha_hasher.update(out_chunk)
                                dst.flush()
                                os.fsync(dst.fileno())
                        except BaseException:
                            with suppress(OSError):
                                proc.kill()
                            if proc.stdout is not None:
                                with suppress(OSError):
                                    proc.stdout.close()
                            raise
                        finally:
                            if proc.stdout is not None:
                                with suppress(OSError):
                                    proc.stdout.close()
                            err_drainer.join(timeout=5.0)
                            if err_drainer.is_alive():
                                with suppress(OSError):
                                    proc.kill()
                                if proc.stderr is not None:
                                    with suppress(OSError):
                                        proc.stderr.close()
                                err_drainer.join(timeout=5.0)
                            rc = proc.wait()
                    if rc != 0:
                        detail = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
                        raise RuntimeError(f"xz decompression failed (rc={rc}): {detail}")
                else:
                    with lzma.open(src_file, mode="rb") as lz_src, image_out_path.open("xb") as dst:
                        while data := lz_src.read(_IO_CHUNK):
                            total_out += len(data)
                            if total_out > max_output_bytes:
                                raise RuntimeError(
                                    f"Decompressed image exceeds {max_output_bytes} byte cap"
                                )
                            dst.write(data)
                            image_sha_hasher.update(data)
                        dst.flush()
                        os.fsync(dst.fileno())
                return actual_archive_sha, image_sha_hasher.hexdigest()
            except BaseException:
                image_out_path.unlink(missing_ok=True)
                raise
    finally:
        if fd >= 0:
            os.close(fd)


def _verify_archive(
    path: Path,
    expected_sha256: str | None,
    *,
    allow_legacy_md5: bool = False,
) -> str:
    normalized = _resolve_pinned_sha256(expected_sha256, allow_legacy_md5=allow_legacy_md5)
    fd, _st = _open_archive_nofollow(path)
    try:
        checksum = hashlib.md5()
        archive_sha = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb") as src:
            fd = -1
            while data := src.read(_IO_CHUNK):
                total += len(data)
                if total > ARCHIVE_BYTES:
                    raise RuntimeError("Official archive size exceeded expected byte length")
                checksum.update(data)
                archive_sha.update(data)
    finally:
        if fd >= 0:
            os.close(fd)
    if total != ARCHIVE_BYTES:
        raise RuntimeError(f"Official archive size mismatch: {total} != {ARCHIVE_BYTES}")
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
    if any(p.exists() or p.is_symlink() for p in (image, image_partial, manifest)):
        raise RuntimeError("Image output already exists; choose an empty destination")

    # Fail closed if no SHA-256 is pinned and legacy MD5 is not opted in.
    _resolve_pinned_sha256(expected_sha256, allow_legacy_md5=allow_legacy_md5)

    if archive.is_symlink():
        raise RuntimeError(f"Archive path must not be a symlink: {archive}")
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

            print("Verifying archive before extracting system image...", flush=True)
            archive_sha_hex, image_sha_hex = _verify_and_extract_archive(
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
        print("Verifying archive before extracting system image...", flush=True)
        try:
            archive_sha_hex, image_sha_hex = _verify_and_extract_archive(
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
