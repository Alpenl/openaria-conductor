"""Offline, board-bound Miro-Ego first-boot restoration and p1 CONFIG cleanup."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import uuid
from contextlib import suppress
from pathlib import Path, PurePosixPath
from typing import Any

if __package__:
    from .. import disks
    from . import device, partition_layout, provision, storage_firstboot
else:
    _parent = str(Path(__file__).resolve().parents[1])
    if (Path(_parent) / "disks.py").is_file() and _parent not in sys.path:
        sys.path.insert(0, _parent)
    import device
    import disks
    import partition_layout
    import provision
    import storage_firstboot

ROOT = Path("/var/lib/miro-ego-factory/firstboot")
BOOT = Path("/boot/config/miro-ego")
HOBOT_HOOK = Path("/boot/config/hobot_config.sh")
FIRSTBOOT_UNIT = Path("/etc/systemd/system/miro-ego-firstboot.service")
VOICE_STATE = Path("/var/lib/miro-ego/voice.json")
DEVICE_LOGIN_HELPER = Path("/usr/local/sbin/miro-ego-device-login")
SERVICE_USER = "miro-ego"

STATUS_SCHEMA = "miro-ego.autoinstall-status.v1"
KEEP_BOOT_FILES = frozenset({"status.json", "DO_NOT_DELETE.txt"})

DO_NOT_DELETE_TEXT = (
    "Miro-Ego RDK X5 CONFIG boot partition.\n"
    "\n"
    "Offline factory provisioning has completed and transient installation files\n"
    "have been cleaned up. Do NOT format this partition or delete boot files.\n"
    "Recordings and diagnostic logs are stored on the separate MIRO-EGO volume.\n"
)

UNIT = """[Unit]
Description=Miro-Ego offline factory recovery
Requires=hobot-resizefs.service
After=local-fs.target hobot-resizefs.service
Before=ssh.service sshd.service

[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/bin/python3 -B /boot/config/miro-ego/firstboot.py
TimeoutStartSec=30min
StandardOutput=append:/var/lib/miro-ego-factory/firstboot/install.log
StandardError=append:/var/lib/miro-ego-factory/firstboot/install.log
"""

PHASES = ("restoring", "configured", "installed", "cleaning", "complete")


def _atomic_write_text(
    path: Path,
    text: str,
    *,
    mode: int,
    strict_mode: bool = True,
    owner: tuple[int, int] | None = None,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(temporary, flags, mode)
    replaced = False
    try:
        try:
            stream = os.fdopen(fd, "w", encoding="utf-8")
        except BaseException:
            os.close(fd)
            raise
        with stream:
            if hasattr(os, "fchmod"):
                try:
                    os.fchmod(stream.fileno(), mode)
                except OSError as exc:
                    if strict_mode or exc.errno not in (
                        errno.EPERM,
                        errno.EINVAL,
                        errno.EOPNOTSUPP,
                    ):
                        raise
            if owner is not None and hasattr(os, "fchown"):
                os.fchown(stream.fileno(), owner[0], owner[1])
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        if not hasattr(os, "fchmod"):
            with suppress(OSError):
                temporary.chmod(mode)
        os.replace(temporary, path)
        replaced = True
        if os.name == "posix":
            dir_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    except BaseException:
        if not replaced:
            with suppress(OSError):
                temporary.unlink(missing_ok=True)
        raise


def atomic_json(
    path: str | Path,
    value: Any,
    *,
    mode: int = 0o600,
    strict_mode: bool = True,
    owner: tuple[int, int] | None = None,
) -> None:
    """Atomically write JSON to *path* with fsync and parent-dir sync."""
    _atomic_write_text(
        Path(path),
        json.dumps(value, indent=2, sort_keys=True) + "\n",
        mode=mode,
        strict_mode=strict_mode,
        owner=owner,
    )


def extract_bundle(archive: str | Path, destination: Path) -> None:
    """Validate every tar member incrementally before extraction; refuse links or traversal."""
    archive_path = Path(archive)
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(archive_path, open_flags)
    with os.fdopen(fd, "rb") as raw_stream:
        provision.prevalidate_ustar_stream(
            raw_stream,
            max_members=provision.MAX_BUNDLE_MEMBERS,
            max_total_bytes=provision.MAX_BUNDLE_TOTAL_BYTES,
        )
        raw_stream.seek(0)
        with tarfile.open(
            fileobj=raw_stream, mode="r:", tarinfo=provision._StrictUstarTarInfo
        ) as tar:
            members: list[tarfile.TarInfo] = []
            seen: set[PurePosixPath] = set()
            total_bytes = 0
            for member in tar:
                if member.size < 0:
                    raise RuntimeError("Invalid negative member size")
                total_bytes += member.size
                if (
                    len(members) + 1 > provision.MAX_BUNDLE_MEMBERS
                    or total_bytes > provision.MAX_BUNDLE_TOTAL_BYTES
                ):
                    raise RuntimeError("Oversized bundle")
                if member.name in (".", "./") and member.isdir():
                    continue
                rel = PurePosixPath(
                    member.name[2:] if member.name.startswith("./") else member.name
                )
                if rel.is_absolute() or ".." in rel.parts or not rel.parts or rel in seen:
                    raise RuntimeError("Unsafe bundle path")
                if not (member.isfile() or member.isdir()):
                    raise RuntimeError("Unsafe bundle member")
                seen.add(rel)
                members.append(member)

            destination.mkdir(mode=0o700)
            for member in members:
                rel = PurePosixPath(
                    member.name[2:] if member.name.startswith("./") else member.name
                )
                target = destination / rel
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    extracted = tar.extractfile(member)
                    if extracted is None:
                        raise RuntimeError(f"Failed to read bundle file: {rel}")
                    flags = (
                        os.O_WRONLY
                        | os.O_CREAT
                        | os.O_EXCL
                        | getattr(os, "O_NOFOLLOW", 0)
                        | getattr(os, "O_CLOEXEC", 0)
                    )
                    mode = 0o700 if member.mode & 0o111 else 0o600
                    out_fd = os.open(target, flags, 0o600)
                    with extracted as src, os.fdopen(out_fd, "wb") as dst:
                        remaining = member.size
                        while remaining > 0:
                            chunk = src.read(min(64 * 1024, remaining))
                            if not chunk:
                                raise RuntimeError(f"Short read extracting bundle file: {rel}")
                            dst.write(chunk)
                            remaining -= len(chunk)
                        dst.flush()
                        if hasattr(os, "fchmod"):
                            os.fchmod(dst.fileno(), mode)
                    if not hasattr(os, "fchmod"):
                        target.chmod(mode)


def run(*args: str, **kwargs: Any) -> subprocess.CompletedProcess[Any]:
    """Run a provisioning command and require exit code 0."""
    return subprocess.run(args, check=True, **kwargs)


def install_bundle(bundle: Path) -> None:
    """Install the native Miro-Ego release bundle via ``miro-ego deploy install``."""
    binary = bundle / "bin" / "miro-ego"
    if not binary.is_file() or binary.is_symlink():
        raise RuntimeError("Extracted bundle is missing native bin/miro-ego binary")
    binary.chmod(0o755)
    # Run under umask 0022 so installed binaries and units are readable by miro-ego.
    run(str(binary), "deploy", "install", str(bundle), umask=0o022)


def complete() -> bool:
    """Return True if persistent first-boot state on p2 is already marked complete."""
    path = ROOT / "state.json"
    return path.exists() and json.loads(path.read_bytes()).get("phase") == "complete"


def _read_profile_bounded(path: Path) -> bytes:
    """Read a regular non-symlink profile file strictly capped at ``MAX_PROFILE_BYTES``."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError(f"Unsafe or unreadable profile: {path}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError("Unsafe boot profile.bin")
        if st.st_size > provision.MAX_PROFILE_BYTES:
            raise RuntimeError(
                f"Profile exceeds maximum allowed size ({provision.MAX_PROFILE_BYTES} bytes)"
            )
        with os.fdopen(fd, "rb") as src:
            fd = -1
            data = src.read(provision.MAX_PROFILE_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > provision.MAX_PROFILE_BYTES:
        raise RuntimeError(
            f"Profile exceeds maximum allowed size ({provision.MAX_PROFILE_BYTES} bytes)"
        )
    return data


def _evacuate_boot_profile() -> Path:
    """Copy ``BOOT/profile.bin`` into 0700 ``ROOT/profile.bin`` (0600) and wipe the FAT32 copy."""
    ROOT.mkdir(parents=True, mode=0o700, exist_ok=True)
    if os.name == "posix":
        ROOT.chmod(0o700)
    boot_profile = BOOT / "profile.bin"
    private_profile = ROOT / "profile.bin"
    if boot_profile.exists() or boot_profile.is_symlink():
        if not private_profile.exists():
            if boot_profile.is_symlink() or not boot_profile.is_file():
                raise RuntimeError("Unsafe boot profile.bin")
            data = _read_profile_bounded(boot_profile)
            tmp = ROOT / f".profile.bin.{uuid.uuid4().hex}.tmp"
            flags = (
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            fd = os.open(tmp, flags, 0o600)
            try:
                with os.fdopen(fd, "wb") as dst:
                    if hasattr(os, "fchmod"):
                        os.fchmod(dst.fileno(), 0o600)
                    dst.write(data)
                    dst.flush()
                    os.fsync(dst.fileno())
                os.replace(tmp, private_profile)
                if os.name == "posix":
                    dfd = os.open(ROOT, os.O_RDONLY)
                    try:
                        os.fsync(dfd)
                    finally:
                        os.close(dfd)
            except BaseException:
                tmp.unlink(missing_ok=True)
                raise
        _secure_wipe_and_unlink(boot_profile)
        if os.name == "posix" and BOOT.is_dir():
            with suppress(OSError):
                bdfd = os.open(BOOT, os.O_RDONLY)
                try:
                    os.fsync(bdfd)
                finally:
                    os.close(bdfd)
    return private_profile


def _wipe_all_profiles() -> None:
    """Zero-overwrite and unlink ``profile.bin`` from both FAT32 ``BOOT`` and private ``ROOT``."""
    for candidate in (BOOT / "profile.bin", ROOT / "profile.bin"):
        if candidate.exists() or candidate.is_symlink():
            with suppress(OSError):
                _secure_wipe_and_unlink(candidate)


def register() -> None:
    """Evacuate secrets from FAT32 and run/start the first-boot unit before SSH starts."""
    ROOT.mkdir(parents=True, mode=0o700, exist_ok=True)
    ROOT.chmod(0o700)
    if complete():
        _wipe_all_profiles()
        return
    # Immediately move profile.bin off world-readable FAT32 before returning or starting SSH.
    _evacuate_boot_profile()
    _atomic_write_text(FIRSTBOOT_UNIT, UNIT, mode=0o644)
    run("systemctl", "daemon-reload")
    # Run synchronously (no --no-block) so SSH cannot start while recovery secrets exist.
    run("systemctl", "start", FIRSTBOOT_UNIT.name)


def _resolve_service_owner(user: str = SERVICE_USER) -> tuple[int, int] | None:
    if os.name != "posix":
        return None
    import pwd

    try:
        entry = pwd.getpwnam(user)
    except KeyError:
        return None
    return (entry.pw_uid, entry.pw_gid)


def restore_voice(
    profile: dict[str, Any] | None = None,
    *,
    voice_payload: dict[str, Any] | None = None,
    has_alsa_state: bool | None = None,
) -> None:
    """Persist ``miro-ego.voice-settings.v1`` owned by ``miro-ego`` and restore ALSA state."""
    if voice_payload is not None:
        payload = voice_payload
        restore_alsa = bool(has_alsa_state)
    else:
        if profile is None:
            raise RuntimeError("Missing voice settings profile")
        payload = device.voice_settings_payload(profile)
        restore_alsa = "var/lib/alsa/asound.state" in profile.get("files", {})
    owner = _resolve_service_owner(SERVICE_USER)
    run("systemctl", "stop", "miro-ego.service")
    atomic_json(VOICE_STATE, payload, mode=0o640, owner=owner)
    if restore_alsa:
        run("alsactl", "restore")
    run("systemctl", "start", "miro-ego.service")
    run("systemctl", "is-active", "--quiet", "miro-ego.service")


def ensure_device_login(helper: Path | None = None) -> bool:
    """Provision the ``MiroEgo`` SSH login account via ``miro-ego-device-login`` if present."""
    target = helper if helper is not None else DEVICE_LOGIN_HELPER
    if target.is_symlink():
        raise RuntimeError("Unsafe device-login helper")
    if not target.is_file():
        return False
    with suppress(OSError):
        target.chmod(0o700)
    run(str(target))
    return True


def _secure_wipe_and_unlink(path: Path) -> None:
    """Overwrite a regular non-symlink file in place with zeros + fsync before unlinking."""
    if path.is_symlink() or not path.is_file():
        path.unlink(missing_ok=True)
        return
    flags = os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        path.unlink(missing_ok=True)
        return
    try:
        size = os.fstat(fd).st_size
        zeros = bytes(min(size, 64 * 1024)) if size > 0 else b""
        remaining = size
        while remaining > 0:
            chunk = zeros if remaining >= len(zeros) else zeros[:remaining]
            written = os.write(fd, chunk)
            if written <= 0:
                break
            remaining -= written
        os.fsync(fd)
    finally:
        os.close(fd)
    path.unlink(missing_ok=True)


def cleanup_boot_partition(
    boot: Path,
    *,
    hook_path: Path | None = None,
    unit_path: Path | None = None,
) -> list[str]:
    """Delete transient first-boot payloads from p1 ``CONFIG``, keeping only status & notice.

    Zero-overwrites ``profile.bin`` in place before unlinking and removes ``bundle.tar``,
    ``manifest.json``, ``*.deb``, ``*.py``, and ``__pycache__/`` so only ``status.json`` and
    ``DO_NOT_DELETE.txt`` remain under ``/boot/config/miro-ego/``. Resets ``hobot_config.sh``
    to a clean no-op.
    """
    atomic_json(
        boot / "status.json",
        {"schema": STATUS_SCHEMA, "phase": "complete"},
        mode=0o644,
        strict_mode=False,
    )
    _atomic_write_text(
        boot / "DO_NOT_DELETE.txt",
        DO_NOT_DELETE_TEXT,
        mode=0o644,
        strict_mode=False,
    )

    removed: list[str] = []
    if boot.exists():
        entries = sorted(
            boot.iterdir(),
            key=lambda p: (1 if p.suffix == ".py" else 0, p.name),
        )
        for entry in entries:
            if entry.name in KEEP_BOOT_FILES:
                continue
            if entry.is_dir() and not entry.is_symlink():
                shutil.rmtree(entry)
            elif entry.name == "profile.bin":
                _secure_wipe_and_unlink(entry)
            else:
                entry.unlink(missing_ok=True)
            removed.append(entry.name)
        if os.name == "posix":
            dir_fd = os.open(boot, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)

    if hook_path is not None and hook_path.exists():
        _atomic_write_text(hook_path, provision.CLEAN_HOOK, mode=0o755, strict_mode=False)
    if unit_path is not None:
        unit_path.unlink(missing_ok=True)

    return removed


def execute() -> None:
    """Run the idempotent first-boot provisioning transaction and clean up p1 ``CONFIG``."""
    if complete():
        _wipe_all_profiles()
        return
    try:
        state_path = ROOT / "state.json"
        if state_path.exists():
            existing_state = json.loads(state_path.read_bytes())
            if existing_state.get("phase") == "cleaning":
                _wipe_all_profiles()
                cleanup_boot_partition(BOOT, hook_path=HOBOT_HOOK, unit_path=FIRSTBOOT_UNIT)
                shutil.rmtree(ROOT / "bundle", ignore_errors=True)
                existing_state["phase"] = "complete"
                atomic_json(state_path, existing_state)
                if hasattr(os, "sync"):
                    os.sync()
                run("systemctl", "reboot", "--no-block")
                return

        # Immediately evacuate profile.bin from world-readable FAT32 into 0700 ROOT.
        private_profile = _evacuate_boot_profile()

        manifest = json.loads((BOOT / "manifest.json").read_bytes())
        if manifest.get("schema") != provision.AUTOINSTALL_SCHEMA:
            raise RuntimeError("Invalid autoinstall manifest")
        if "storage" not in manifest or not isinstance(manifest["storage"], dict):
            raise RuntimeError("Missing MIRO-EGO exFAT storage layout in manifest")

        profile_sha = manifest.get("profile_sha256")
        bundle_sha = manifest.get("bundle_sha256")
        if not isinstance(profile_sha, str) or not isinstance(bundle_sha, str):
            raise RuntimeError("Invalid autoinstall manifest digests")

        job = hashlib.sha256(f"{profile_sha}:{bundle_sha}".encode()).hexdigest()
        profile: dict[str, Any] | None = None

        if state_path.exists():
            state = json.loads(state_path.read_bytes())
            if state.get("job") != job or state.get("phase") not in PHASES:
                raise RuntimeError("Unrelated or invalid recovery transaction")
        else:
            if not private_profile.is_file() or private_profile.is_symlink():
                raise RuntimeError("Profile missing")
            sealed = _read_profile_bounded(private_profile)
            if hashlib.sha256(sealed).hexdigest() != profile_sha:
                raise RuntimeError("Profile digest mismatch")
            profile = provision.open_profile(sealed, device.hardware())
            archive = BOOT / "bundle.tar"
            if disks.sha256_file(archive) != bundle_sha:
                raise RuntimeError("Bundle digest mismatch")
            device.require_fresh()
            state = {
                "job": job,
                "phase": "restoring",
                "voice_payload": device.voice_settings_payload(profile),
                "has_alsa_state": "var/lib/alsa/asound.state" in profile.get("files", {}),
            }
            atomic_json(state_path, state)

        archive = BOOT / "bundle.tar"
        if disks.sha256_file(archive) != bundle_sha:
            raise RuntimeError("Bundle digest mismatch")

        def advance(phase: str) -> None:
            state["phase"] = phase
            atomic_json(state_path, state)
            atomic_json(
                BOOT / "status.json",
                {"schema": STATUS_SCHEMA, "phase": phase},
                mode=0o644,
                strict_mode=False,
            )

        if state["phase"] == "restoring":
            if profile is None:
                if not private_profile.is_file() or private_profile.is_symlink():
                    raise RuntimeError("Profile missing")
                sealed = _read_profile_bounded(private_profile)
                if hashlib.sha256(sealed).hexdigest() != profile_sha:
                    raise RuntimeError("Profile digest mismatch")
                profile = provision.open_profile(sealed, device.hardware())
                state["voice_payload"] = device.voice_settings_payload(profile)
                state["has_alsa_state"] = "var/lib/alsa/asound.state" in profile.get("files", {})
            device.write_files(device.validate(profile))
            advance("configured")
            # Secrets are now written to root-protected paths; immediately zero-wipe profile.bin.
            _wipe_all_profiles()

        if state["phase"] == "configured":
            storage_layout = manifest["storage"]
            data_device, _ = storage_firstboot.prepare(storage_layout, BOOT, ROOT, atomic_json)
            if not shutil.which("logrotate"):
                logrotate_pkg = BOOT / partition_layout.LOGROTATE_PACKAGE
                expected_logrotate = storage_layout.get(
                    "logrotate_sha256", partition_layout.LOGROTATE_SHA256
                )
                if expected_logrotate != partition_layout.LOGROTATE_SHA256:
                    raise RuntimeError("Offline logrotate manifest digest mismatch")
                partition_layout.verify_deb(logrotate_pkg, partition_layout.LOGROTATE_SHA256)
                run(
                    "dpkg",
                    "-i",
                    "--force-confdef",
                    "--force-confold",
                    str(logrotate_pkg),
                    env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"},
                )

            bundle = ROOT / "bundle"
            if bundle.is_symlink():
                raise RuntimeError("Unsafe staging directory")
            if bundle.exists():
                shutil.rmtree(bundle)
            bundle_section = manifest.get("bundle")
            env_trusted_key = (
                os.environ.get("MIRO_EGO_RELEASE_PUBLIC_KEY_HEX") or ""
            ).strip() or None
            manifest_trusted_key = (
                bundle_section.get("trusted_public_key_hex").strip()
                if isinstance(bundle_section, dict)
                and isinstance(bundle_section.get("trusted_public_key_hex"), str)
                and bundle_section.get("trusted_public_key_hex").strip()
                else None
            )
            if (
                env_trusted_key is not None
                and manifest_trusted_key is not None
                and env_trusted_key.lower() != manifest_trusted_key.lower()
            ):
                raise RuntimeError(
                    "Unsigned manifest trusted_public_key_hex conflicts with "
                    "MIRO_EGO_RELEASE_PUBLIC_KEY_HEX"
                )
            trusted_public_key_hex = env_trusted_key or manifest_trusted_key
            allow_dev_signing_key = bool(
                env_trusted_key is None
                and isinstance(bundle_section, dict)
                and bundle_section.get("allow_dev_signing_key") is True
            )
            provision.require_native_bundle(
                archive,
                trusted_public_key_hex=trusted_public_key_hex,
                allow_dev_signing_key=allow_dev_signing_key,
            )
            extract_bundle(archive, bundle)
            run("sha256sum", "-c", "SHA256SUMS", cwd=bundle)
            install_bundle(bundle)
            storage_firstboot.mount_and_initialize(data_device)
            run("systemctl", "is-active", "--quiet", "miro-ego.service")
            advance("installed")

        if state["phase"] == "installed":
            ensure_device_login()
            device.apply_service_permissions()
            if "voice_payload" in state:
                restore_voice(
                    voice_payload=state["voice_payload"],
                    has_alsa_state=bool(state.get("has_alsa_state", False)),
                )
            else:
                restore_voice(profile)
            state["phase"] = "cleaning"
            atomic_json(state_path, state)

        if state["phase"] == "cleaning":
            cleanup_boot_partition(BOOT, hook_path=HOBOT_HOOK, unit_path=FIRSTBOOT_UNIT)
            shutil.rmtree(ROOT / "bundle", ignore_errors=True)
            state["phase"] = "complete"
            atomic_json(state_path, state)
            if hasattr(os, "sync"):
                os.sync()
            run("systemctl", "reboot", "--no-block")
    finally:
        # Always zero-wipe and unlink profile.bin from FAT32 and private staging even on failure.
        _wipe_all_profiles()


def main() -> None:
    import fcntl

    if os.geteuid() != 0:
        raise RuntimeError("Root required")
    os.umask(0o077)
    ROOT.mkdir(parents=True, mode=0o700, exist_ok=True)
    if "--register" in sys.argv:
        register()
        return
    with (ROOT / "lock").open("a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            execute()
        except Exception as error:
            # Never leak tracebacks or configuration secrets onto the readable FAT32 partition.
            atomic_json(
                BOOT / "status.json",
                {"schema": STATUS_SCHEMA, "phase": "failed", "error": type(error).__name__},
                mode=0o644,
                strict_mode=False,
            )
            print("Offline recovery failed: " + type(error).__name__, flush=True)
            raise SystemExit(1) from None


if __name__ == "__main__":
    main()
