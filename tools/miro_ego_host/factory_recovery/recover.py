#!/usr/bin/env python3
"""Miro-Ego factory card recovery CLI & interactive wizard.

Supports encrypted ``.mer`` device-config backup/restore (Scrypt + AES-GCM),
official RDK OS 3.5.0 image preparation, 3-partition ``MIRO-EGO`` exFAT image
composition, and verified raw SD-card flashing.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import select
import shlex
import sys
import threading
import time
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any

if __package__:
    from .. import disks
    from . import device, partition_layout, prepare_image, provision
else:
    _parent = str(Path(__file__).resolve().parents[1])
    if (Path(_parent) / "disks.py").is_file() and _parent not in sys.path:
        sys.path.insert(0, _parent)
    import device
    import disks
    import partition_layout
    import prepare_image
    import provision

BACKUP_MAGIC = b"MER1"
MAX_ENCRYPTED_PROFILE_BYTES = 16 * 1024**2
MIN_BACKUP_PASSWORD_LEN = 12


def encrypt(raw: bytes, password: str) -> bytes:
    """Encrypt a JSON profile payload into a Scrypt + AES-256-GCM ``.mer`` envelope."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode("utf-8"))
    ciphertext = AESGCM(key).encrypt(nonce, raw, BACKUP_MAGIC)
    return BACKUP_MAGIC + salt + nonce + ciphertext


def decrypt(raw: bytes, password: str) -> bytes:
    """Decrypt and authenticate a ``.mer`` (``MER1``) encrypted configuration backup."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    if (
        len(raw) < 4 + 16 + 12 + 16
        or raw[:4] != BACKUP_MAGIC
        or len(raw) > MAX_ENCRYPTED_PROFILE_BYTES
    ):
        raise RuntimeError("Invalid encrypted Miro-Ego recovery profile")
    key = Scrypt(salt=raw[4:20], length=32, n=2**15, r=8, p=1).derive(password.encode("utf-8"))
    return AESGCM(key).decrypt(raw[20:32], raw[32:], BACKUP_MAGIC)


def save_private(path: str | Path, raw: bytes) -> None:
    """Exclusively create *path* with mode 0600, write *raw*, and fsync."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())


def connection(host: str, user: str) -> tuple[Any, str]:
    """Establish an SSH connection with explicit host-key fingerprint verification."""
    import paramiko

    class ConfirmKey(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, client: Any, hostname: str, key: Any) -> None:
            fp = "SHA256:" + base64.b64encode(
                hashlib.sha256(key.asbytes()).digest()
            ).decode().rstrip("=")
            print(f"SSH host {hostname}: {fp}")
            if input("Verify with device/operator, then type the fingerprint: ").strip() != fp:
                raise RuntimeError("SSH host identity not confirmed")

    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(ConfirmKey())
    password = getpass.getpass("Device login / sudo password: ")
    try:
        client.connect(
            host,
            username=user,
            password=password,
            timeout=15,
            look_for_keys=False,
            allow_agent=False,
        )
    except paramiko.BadHostKeyException as changed:
        client.close()
        print("SSH key differs from this computer's saved key (expected after a clean reflash).")
        client = paramiko.SSHClient()
        ConfirmKey().missing_host_key(client, host, changed.key)
        client.get_host_keys().add(host, changed.key.get_name(), changed.key)
        client.connect(
            host,
            username=user,
            password=password,
            timeout=15,
            look_for_keys=False,
            allow_agent=False,
        )
    return client, password


def _drain_stream_bounded(
    stream: Any, max_bytes: int, out: list[bytes], err: list[Exception]
) -> None:
    try:
        chunks: list[bytes] = []
        total = 0
        try:
            first = stream.read(65536)
        except TypeError:
            # Compatibility with simple 0-arg mock streams in unit tests.
            first = stream.read()
            if len(first) > max_bytes:
                raise RuntimeError("Unexpected remote response size") from None
            out.append(first)
            return
        while first:
            total += len(first)
            if total > max_bytes:
                raise RuntimeError("Unexpected remote response size")
            chunks.append(first)
            first = stream.read(65536)
        out.append(b"".join(chunks))
    except Exception as exc:
        err.append(exc)


def _drain_ssh_channel(
    stdout: Any,
    stderr: Any,
    *,
    max_stdout: int,
    max_stderr: int,
    timeout: float = 900.0,
) -> tuple[bytes, bytes, int]:
    """Drain SSH stdout and stderr concurrently with strict incremental byte caps."""
    channel = getattr(stdout, "channel", None)
    has_paramiko_channel = (
        channel is not None
        and callable(getattr(channel, "recv_ready", None))
        and callable(getattr(channel, "recv_stderr_ready", None))
        and callable(getattr(channel, "recv", None))
        and callable(getattr(channel, "recv_stderr", None))
        and callable(getattr(channel, "exit_status_ready", None))
    )
    if not has_paramiko_channel:
        out_res: list[bytes] = []
        err_res: list[bytes] = []
        out_exc: list[Exception] = []
        err_exc: list[Exception] = []
        t_out = threading.Thread(
            target=_drain_stream_bounded, args=(stdout, max_stdout, out_res, out_exc)
        )
        t_err = threading.Thread(
            target=_drain_stream_bounded, args=(stderr, max_stderr, err_res, err_exc)
        )
        t_out.start()
        t_err.start()
        t_out.join()
        t_err.join()
        if out_exc:
            raise out_exc[0]
        if err_exc:
            raise err_exc[0]
        exit_code = channel.recv_exit_status() if channel is not None else 0
        return (out_res[0] if out_res else b"", err_res[0] if err_res else b"", exit_code)

    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_total = 0
    err_total = 0
    deadline = time.monotonic() + timeout
    can_select = callable(getattr(channel, "fileno", None))
    while True:
        progressed = False
        while channel.recv_ready():
            chunk = channel.recv(65536)
            if not chunk:
                break
            out_total += len(chunk)
            if out_total > max_stdout:
                if callable(getattr(channel, "close", None)):
                    channel.close()
                raise RuntimeError("Unexpected remote response size")
            out_chunks.append(chunk)
            progressed = True
        while channel.recv_stderr_ready():
            chunk = channel.recv_stderr(65536)
            if not chunk:
                break
            err_total += len(chunk)
            if err_total > max_stderr:
                if callable(getattr(channel, "close", None)):
                    channel.close()
                raise RuntimeError("Unexpected remote response size")
            err_chunks.append(chunk)
            progressed = True
        if (
            channel.exit_status_ready()
            and not channel.recv_ready()
            and not channel.recv_stderr_ready()
        ):
            break
        if time.monotonic() > deadline:
            if callable(getattr(channel, "close", None)):
                channel.close()
            raise RuntimeError("Remote SSH command timed out")
        if not progressed:
            if can_select:
                try:
                    select.select([channel], [], [], 0.05)
                except (OSError, TypeError, ValueError):
                    can_select = False
                    time.sleep(0.01)
            else:
                time.sleep(0.01)
    exit_code = channel.recv_exit_status()
    return b"".join(out_chunks), b"".join(err_chunks), exit_code


def remote(
    client: Any,
    password: str,
    user: str,
    script: str,
    args: tuple[str, ...] = (),
    payload: bytes = b"",
) -> bytes:
    """Execute a framed Python snippet over SSH without leaking credentials in argv."""
    code = base64.b64encode(script.encode("utf-8")).decode("ascii")
    marker = ("MIRO_EGO_INPUT_" + uuid.uuid4().hex + "\n").encode("ascii")
    wrapper = (
        "import base64,io,sys;"
        "raw=sys.stdin.buffer.read();"
        f"sys.stdin=io.TextIOWrapper(io.BytesIO(raw.split({marker!r},1)[1]));"
        f"exec(base64.b64decode({code!r}))"
    )
    command = "python3 -c " + shlex.quote(wrapper)
    if args:
        command += " " + " ".join(shlex.quote(a) for a in args)
    framed = marker + payload
    if user != "root":
        command = "sudo -S -p '' -- " + command
        framed = password.encode("utf-8") + b"\n" + framed
    stdin, stdout, stderr = client.exec_command(command, timeout=900)
    stdin.write(framed)
    stdin.flush()
    stdin.channel.shutdown_write()
    out, _err, exit_status = _drain_ssh_channel(
        stdout,
        stderr,
        max_stdout=MAX_ENCRYPTED_PROFILE_BYTES,
        max_stderr=1024**2,
        timeout=900.0,
    )
    if exit_status:
        # Never echo remote configuration, passwords, or untrusted tracebacks.
        raise RuntimeError("Device operation failed (remote details suppressed to protect secrets)")
    return out


def backup(args: argparse.Namespace) -> None:
    """Back up an idle Miro-Ego device's configuration to an encrypted ``.mer`` file."""
    if args.profile.exists():
        raise RuntimeError("Profile already exists; choose a new filename")
    password = getpass.getpass(
        f"Set backup encryption password (at least {MIN_BACKUP_PASSWORD_LEN} characters): "
    )
    if (
        len(password) < MIN_BACKUP_PASSWORD_LEN
        or getpass.getpass("Repeat backup password: ") != password
    ):
        raise RuntimeError("Backup passwords do not match or are too short")
    client, login = connection(args.host, args.user)
    try:
        raw = remote(
            client,
            login,
            args.user,
            Path(__file__).with_name("device.py").read_text(encoding="utf-8"),
            ("backup",),
        )
        device.validate(json.loads(raw))
        encrypted = encrypt(raw, password)
        if decrypt(encrypted, password) != raw:
            raise RuntimeError("Backup encryption self-check failed")
        save_private(args.profile, encrypted)
        print("Encrypted .mer configuration backup verified. No recordings or history included.")
    finally:
        client.close()


INSTALL = r"""
import hashlib, json, os, pathlib, shutil, stat, subprocess, sys, tarfile
stage = pathlib.Path(sys.argv[1])
if not stage.name.startswith('miro-ego-factory-') or '/' in stage.name or '..' in stage.name:
    raise RuntimeError('invalid staging directory')
stage_stat = os.lstat(stage)
if not stat.S_ISDIR(stage_stat.st_mode):
    raise RuntimeError('invalid staging directory')
persistent = pathlib.Path('/var/lib/miro-ego-factory')
if persistent.exists():
    if not stat.S_ISDIR(os.lstat(persistent).st_mode):
        raise RuntimeError('invalid persistent directory')
else:
    persistent.mkdir(mode=0o700, exist_ok=True)
os.chmod(persistent, 0o700)
target = persistent / stage.name
target.mkdir(mode=0o700, exist_ok=False)
try:
    if hasattr(os, 'chown') and os.geteuid() == 0:
        os.chown(target, 0, 0, follow_symlinks=False)

    expected_hashes = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {'bundle.tar': sys.argv[2]}
    if not isinstance(expected_hashes, dict) or expected_hashes.get('bundle.tar') != sys.argv[2]:
        raise RuntimeError('invalid expected file manifest')

    copy_flags_in = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
    copy_flags_out = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, 'O_NOFOLLOW', 0)
        | getattr(os, 'O_CLOEXEC', 0)
    )
    for rel_name, expected_sha in sorted(expected_hashes.items()):
        if (
            not isinstance(rel_name, str)
            or '/' in rel_name
            or '\\' in rel_name
            or rel_name in ('', '.', '..')
        ):
            raise RuntimeError('invalid staged filename')
        src_path = stage / rel_name
        dst_path = target / rel_name
        sfd = os.open(src_path, copy_flags_in)
        try:
            if not stat.S_ISREG(os.fstat(sfd).st_mode):
                raise RuntimeError('staged entry is not a regular file: ' + rel_name)
            dfd = os.open(dst_path, copy_flags_out, 0o600)
            try:
                with (
                    os.fdopen(sfd, 'rb', closefd=False) as src_f,
                    os.fdopen(dfd, 'wb', closefd=False) as dst_f,
                ):
                    h = hashlib.sha256()
                    for chunk in iter(lambda: src_f.read(1024 * 1024), b''):
                        h.update(chunk)
                        dst_f.write(chunk)
                    if h.hexdigest() != expected_sha:
                        raise RuntimeError('staged file digest mismatch: ' + rel_name)
                    if hasattr(os, 'fchown') and os.geteuid() == 0:
                        os.fchown(dfd, 0, 0)
                    if hasattr(os, 'fchmod'):
                        os.fchmod(dfd, 0o600)
                    dst_f.flush()
                    os.fsync(dfd)
            finally:
                os.close(dfd)
        finally:
            os.close(sfd)

    dir_fd = os.open(target, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)

    for entry in list(stage.iterdir()):
        try:
            if not stat.S_ISDIR(os.lstat(entry).st_mode):
                entry.unlink(missing_ok=True)
        except OSError:
            pass
    try:
        stage.rmdir()
    except OSError:
        pass

    root = target
    archive = root / 'bundle.tar'
    bundle = root / 'bundle'
    bundle.mkdir(mode=0o700)

    FORBIDDEN_TYPES = frozenset(
        (
            tarfile.XHDTYPE,
            tarfile.XGLTYPE,
            tarfile.GNUTYPE_LONGNAME,
            tarfile.GNUTYPE_LONGLINK,
            tarfile.GNUTYPE_SPARSE,
        )
    )
    ALLOWED_TYPES = frozenset((b'0', b'\x00', b'5'))

    class _StrictUstarTarInfo(tarfile.TarInfo):
        @classmethod
        def frombuf(cls, buf, encoding, errors):
            obj = super().frombuf(buf, encoding, errors)
            if obj.type in FORBIDDEN_TYPES:
                raise RuntimeError('PAX/GNU extended tar headers are forbidden')
            return obj

    def _parse_oct(field):
        if not field or (field[0] & 0x80):
            raise RuntimeError('non-ustar numeric field')
        trimmed = field.split(b'\x00', 1)[0].strip()
        if not trimmed:
            return 0
        if any(b < 48 or b > 55 for b in trimmed):
            raise RuntimeError('invalid octal tar header field')
        return int(trimmed, 8)

    afd = os.open(archive, copy_flags_in)
    with os.fdopen(afd, 'rb') as raw_tar:
        mc = 0
        tb = 0
        end_pos = raw_tar.seek(0, os.SEEK_END)
        raw_tar.seek(0)
        while True:
            hdr = raw_tar.read(512)
            if not hdr:
                break
            if len(hdr) != 512:
                raise RuntimeError('truncated tar header')
            if hdr == b'\x00' * 512:
                break
            if sum(hdr[:148]) + (8 * 32) + sum(hdr[156:]) != _parse_oct(hdr[148:156]):
                raise RuntimeError('invalid tar header checksum')
            tf = hdr[156:157]
            if tf in FORBIDDEN_TYPES:
                raise RuntimeError('PAX/GNU extended tar headers are forbidden')
            if tf not in ALLOWED_TYPES:
                raise RuntimeError('invalid archive member')
            if hdr[257:263] != b'ustar\x00' and any(hdr[345:500]):
                raise RuntimeError('non-ustar header prefix bytes forbidden')
            msz = _parse_oct(hdr[124:136])
            mc += 1
            tb += msz
            if mc > 10000 or msz < 0 or tb > 4 * 1024**3:
                raise RuntimeError('archive too large')
            pad = ((msz + 511) // 512) * 512
            if raw_tar.tell() + pad > end_pos:
                raise RuntimeError('truncated tar member payload')
            raw_tar.seek(pad, os.SEEK_CUR)
        raw_tar.seek(0)
        with tarfile.open(fileobj=raw_tar, mode='r:', tarinfo=_StrictUstarTarInfo) as tar:
            members = []
            seen = set()
            total_bytes = 0
            for m in tar:
                if m.size < 0:
                    raise RuntimeError('invalid archive member size')
                total_bytes += m.size
                if len(members) + 1 > 10000 or total_bytes > 4 * 1024**3:
                    raise RuntimeError('archive too large')
                if m.name in ('.', './') and m.isdir():
                    continue
                p = pathlib.PurePosixPath(m.name[2:] if m.name.startswith('./') else m.name)
                if p.is_absolute() or '..' in p.parts or not p.parts or p in seen:
                    raise RuntimeError('invalid archive path')
                seen.add(p)
                if not (m.isfile() or m.isdir()):
                    raise RuntimeError('invalid archive member')
                members.append(m)
            for m in members:
                rel = pathlib.PurePosixPath(m.name[2:] if m.name.startswith('./') else m.name)
                p = bundle / rel
                if m.isdir():
                    p.mkdir(parents=True, exist_ok=True)
                else:
                    p.parent.mkdir(parents=True, exist_ok=True)
                    mode = 0o755 if m.mode & 0o111 else 0o600
                    fd = os.open(p, copy_flags_out, 0o600)
                    with tar.extractfile(m) as src, os.fdopen(fd, 'wb') as dst:
                        remaining = m.size
                        while remaining > 0:
                            chunk = src.read(min(64 * 1024, remaining))
                            if not chunk:
                                raise RuntimeError('short read extracting archive member')
                            dst.write(chunk)
                            remaining -= len(chunk)
                        dst.flush()
                        if hasattr(os, 'fchmod'):
                            os.fchmod(dst.fileno(), mode)
                    if not hasattr(os, 'fchmod'):
                        p.chmod(mode)
    subprocess.run(
        ['sha256sum', '-c', 'SHA256SUMS'],
        cwd=bundle,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    print(json.dumps({'root': str(root)}))
except BaseException:
    shutil.rmtree(target, ignore_errors=True)
    raise
"""

ACTIVATE = r"""
import json, pathlib, subprocess, sys
root = pathlib.Path(sys.argv[1])
bundle = root / 'bundle'
binary = bundle / 'bin' / 'miro-ego'
binary.chmod(0o755)
unit = 'miro-ego-factory-' + root.name.removeprefix('miro-ego-factory-')
subprocess.run(
    [
        'systemd-run',
        '--unit=' + unit,
        '--property=Type=exec',
        '--property=UMask=0022',
        '--property=StandardOutput=append:' + str(root / 'install.log'),
        '--property=StandardError=append:' + str(root / 'install.log'),
        '/usr/bin/flock',
        '/run/miro-ego-factory.lock',
        str(binary),
        'deploy',
        'install',
        str(bundle),
    ],
    check=True,
    stdout=subprocess.DEVNULL,
)
print(json.dumps({'unit': unit, 'log': str(root / 'install.log')}))
"""


def restore(args: argparse.Namespace) -> None:
    """Restore a ``.mer`` encrypted profile and native Miro-Ego bundle over SSH."""
    if not args.bundle.is_file() or disks.sha256_file(args.bundle) != args.bundle_sha256.lower():
        raise RuntimeError("Offline firmware bundle SHA-256 mismatch")
    provision.require_native_bundle(
        args.bundle,
        trusted_public_key_hex=getattr(args, "trusted_public_key_hex", None),
        allow_dev_signing_key=bool(getattr(args, "allow_dev_signing_key", False)),
    )
    raw = decrypt(args.profile.read_bytes(), getpass.getpass("Backup encryption password: "))
    profile = json.loads(raw)
    device.validate(profile)
    tools_dir = getattr(args, "tools_directory", None) or (Path(__file__).parent / "tools")
    exfatprogs_deb = partition_layout.prepare_tools(
        tools_dir,
        partition_layout.EXFATPROGS_PACKAGE,
        partition_layout.EXFATPROGS_URL,
        partition_layout.EXFATPROGS_SHA256,
    )
    logrotate_deb = partition_layout.prepare_tools(
        tools_dir,
        partition_layout.LOGROTATE_PACKAGE,
        partition_layout.LOGROTATE_URL,
        partition_layout.LOGROTATE_SHA256,
    )
    client, login = connection(args.host, args.user)
    try:
        stage = "/tmp/miro-ego-factory-" + uuid.uuid4().hex
        recovery_dir = Path(__file__).resolve().parent
        expected_hashes: dict[str, str] = {
            "bundle.tar": args.bundle_sha256.lower(),
            exfatprogs_deb.name: disks.sha256_file(exfatprogs_deb),
            logrotate_deb.name: disks.sha256_file(logrotate_deb),
        }
        with client.open_sftp() as sftp:
            sftp.mkdir(stage, mode=0o700)
            sftp.put(str(args.bundle), stage + "/bundle.tar")
            sftp.put(str(exfatprogs_deb), stage + "/" + exfatprogs_deb.name)
            sftp.put(str(logrotate_deb), stage + "/" + logrotate_deb.name)
            for helper_name in ("device.py", "partition_layout.py", "storage_firstboot.py"):
                helper_path = recovery_dir / helper_name
                expected_hashes[helper_name] = disks.sha256_file(helper_path)
                sftp.put(str(helper_path), stage + "/" + helper_name)
        prepared = json.loads(
            remote(
                client,
                login,
                args.user,
                INSTALL,
                (stage, args.bundle_sha256.lower(), json.dumps(expected_hashes, sort_keys=True)),
            )
        )
        remote(
            client,
            login,
            args.user,
            (recovery_dir / "device.py").read_text(encoding="utf-8"),
            ("restore",),
            raw,
        )
        ensure_data_script = (
            "import json, pathlib, sys; "
            "root = pathlib.Path(sys.argv[1]); "
            "sys.path.insert(0, str(root)); "
            "import storage_firstboot; "
            "print(json.dumps(storage_firstboot.ensure_ssh_data_volume(tools_dir=root)))"
        )
        remote(client, login, args.user, ensure_data_script, (prepared["root"],))
        receipt = json.loads(remote(client, login, args.user, ACTIVATE, (prepared["root"],)))
        print("Persistent installation started. Remote log:", receipt["log"])
        for _ in range(180):
            script = (
                "import subprocess; print(subprocess.check_output("
                "['systemctl','show',"
                + repr(receipt["unit"])
                + ",'--property=ActiveState,Result','--value']).decode())"
            )
            state = remote(client, login, args.user, script).decode().split()
            if "failed" in state:
                raise RuntimeError("Installer failed; retain remote install log for diagnosis")
            if "inactive" in state and "success" in state:
                break
            time.sleep(5)
        else:
            raise RuntimeError("Install still pending; do not reflash or clear logs")

        voice_payload = device.voice_settings_payload(profile)
        has_alsa_state = "var/lib/alsa/asound.state" in profile["files"]
        finalize_script = f"""import json, os, pathlib, pwd, shutil, subprocess, sys, uuid
root = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(root))
import device
subprocess.run(['systemctl', 'is-active', '--quiet', 'miro-ego.service'], check=True)
subprocess.run(['systemctl', 'daemon-reload'], check=True)
subprocess.run(['systemctl', 'stop', 'miro-ego.service'], check=True)
login_helper = pathlib.Path('/usr/local/sbin/miro-ego-device-login')
if login_helper.is_symlink():
    raise RuntimeError('unsafe device-login helper')
if login_helper.is_file():
    login_helper.chmod(0o700)
    subprocess.run([str(login_helper)], check=True)
device.apply_service_permissions()
voice = pathlib.Path('/var/lib/miro-ego/voice.json')
voice.parent.mkdir(parents=True, exist_ok=True)
tmp = voice.with_name(f'.{{voice.name}}.{{uuid.uuid4().hex}}.tmp')
payload = json.dumps({voice_payload!r}, indent=2, sort_keys=True) + '\\n'
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
try:
    with os.fdopen(fd, 'w', encoding='utf-8') as out:
        os.fchmod(out.fileno(), 0o640)
        try:
            pw = pwd.getpwnam('miro-ego')
            os.fchown(out.fileno(), pw.pw_uid, pw.pw_gid)
        except KeyError:
            pass
        out.write(payload)
        out.flush()
        os.fsync(out.fileno())
    os.replace(tmp, voice)
except BaseException:
    tmp.unlink(missing_ok=True)
    raise
if {has_alsa_state!r}:
    subprocess.run(['alsactl', 'restore'], check=True)
subprocess.run(['systemctl', 'start', 'miro-ego.service'], check=True)
subprocess.run(['systemctl', 'is-active', '--quiet', 'miro-ego.service'], check=True)
(root / 'bundle.tar').unlink(missing_ok=True)
shutil.rmtree(root / 'bundle', ignore_errors=True)
shutil.rmtree(root, ignore_errors=True)
print('installed')
"""
        remote(client, login, args.user, finalize_script, (prepared["root"],))
        print("Software installed. Reboot to activate restored network, hostname, and machine-id.")
        print("DHCP may assign a different address. Check the router or use Ethernet.")
        if input("Reboot now? Type REBOOT: ") == "REBOOT":
            remote(
                client,
                login,
                args.user,
                "import subprocess; subprocess.run(['shutdown', '-r', '+1'], check=True)",
            )
            print("Reboot scheduled in one minute. Verify network and recording after boot.")
    finally:
        client.close()


def parser() -> argparse.ArgumentParser:
    """Build the Miro-Ego factory recovery CLI argument parser."""
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="action", required=True)
    sub.add_parser("disks", help="list eligible external whole disks")

    prep = sub.add_parser("prepare-image", help="download and verify official RDK OS 3.5.0 image")
    prep.add_argument("--directory", type=Path, default=Path(__file__).parent / "images")
    prep.add_argument("--archive-sha256", help="pinned 64-hex SHA-256 for the .img.xz archive")
    prep.add_argument(
        "--allow-legacy-md5-only",
        action="store_true",
        help="explicitly opt into unpinned MD5-only archive verification",
    )

    for action in ("compose", "auto-flash"):
        c = sub.add_parser(action, help="prepare offline first-boot MIRO-EGO recovery image")
        c.add_argument("--image", required=True, type=Path)
        c.add_argument("--sha256", required=True)
        c.add_argument("--bundle", required=True, type=Path)
        c.add_argument("--bundle-sha256", required=True)
        c.add_argument(
            "--trusted-public-key-hex",
            help="pinned 64-hex Ed25519 public key for bundle signature verification",
        )
        c.add_argument(
            "--allow-dev-signing-key",
            action="store_true",
            help="explicitly accept bundles signed with the publicly-known dev key",
        )
        c.add_argument("--profile", required=True, type=Path)
        c.add_argument("--output", required=True, type=Path)
        c.add_argument("--storage", choices=("exfat",), default="exfat")
        c.add_argument("--system-gib", type=int, choices=[20], default=20)
        c.add_argument("--tools-directory", type=Path, default=Path(__file__).parent / "tools")
        if action == "compose":
            c.add_argument(
                "--card-bytes",
                type=int,
                required=True,
                help="actual target card size in bytes for the 3-partition MIRO-EGO layout",
            )
        if action == "auto-flash":
            c.add_argument("--disk", required=True)
            c.add_argument(
                "--full-erase",
                action="store_true",
                help="zero every addressable sector before flashing",
            )

    for action in ("erase", "flash"):
        c = sub.add_parser(action)
        c.add_argument("--disk", required=True)
        if action == "flash":
            c.add_argument("--image", type=Path, required=True)
            c.add_argument("--sha256", required=True)
            c.add_argument(
                "--quick",
                action="store_true",
                help="Write image without full-card erasure",
            )

    for action in ("backup", "restore"):
        c = sub.add_parser(action)
        c.add_argument("--host", required=True)
        c.add_argument("--user", default="MiroEgo" if action == "backup" else "sunrise")
        c.add_argument("--profile", type=Path, required=True, help="path to encrypted .mer profile")
        if action == "restore":
            c.add_argument("--bundle", type=Path, required=True)
            c.add_argument("--bundle-sha256", required=True)
            c.add_argument(
                "--trusted-public-key-hex",
                help="pinned 64-hex Ed25519 public key for bundle signature verification",
            )
            c.add_argument(
                "--allow-dev-signing-key",
                action="store_true",
                help="explicitly accept bundles signed with the publicly-known dev key",
            )
            c.add_argument(
                "--tools-directory",
                type=Path,
                default=Path(__file__).parent / "tools",
            )
    return p


def _wizard_bundle_args(*, announce_commit: bool = False) -> list[str]:
    """Collect bundle path, SHA-256, and trusted Ed25519 public key for wizard flows."""
    args: list[str] = []
    pub_key: str | None = None
    bundled = Path(__file__).with_name("firmware.json")
    if bundled.is_file():
        info = json.loads(bundled.read_bytes())
        if announce_commit and "commit" in info:
            print("Using bundled firmware:", info["commit"])
        args += [
            "--bundle",
            str(bundled.parent / "bundle.tar"),
            "--bundle-sha256",
            info["sha256"],
        ]
        raw_pub = info.get("public_key_hex")
        if isinstance(raw_pub, str) and raw_pub.strip():
            pub_key = raw_pub.strip()
    else:
        args += [
            "--bundle",
            input("原生 Miro-Ego 离线软件 bundle.tar 路径: ").strip(),
            "--bundle-sha256",
            input("可信软件包 SHA-256: ").strip(),
        ]
    if not pub_key:
        env_pub = os.environ.get("MIRO_EGO_RELEASE_PUBLIC_KEY_HEX", "").strip()
        if env_pub:
            pub_key = env_pub
        else:
            prompted_pub = input(
                "可信发布 Ed25519 公钥（64 位十六进制，见 latest.json public_key_hex，"
                "留空使用环境变量）: "
            ).strip()
            if prompted_pub:
                pub_key = prompted_pub
    if pub_key:
        args += ["--trusted-public-key-hex", pub_key]
    return args


def wizard() -> list[str]:
    """Interactive menu when ``recover.py`` is launched without CLI arguments."""
    print("Miro-Ego 整卡恢复工具")
    print("0. 准备官方 RDK OS 3.5.0 镜像  1. 备份配置(.mer)  2. 整卡清空  3. 仅刷系统  4. 手动恢复")
    print("5. 一键刷机（20 GiB 系统区 + MIRO-EGO exFAT 录像区 + 离线原生固件，开机自动恢复）")
    choice = input("选择步骤 [0-5]: ").strip()
    if choice == "5":
        for d in disks.discover():
            print(d.path, d.size // 1024**3, "GiB", d.model, d.identity)
        args = [
            "auto-flash",
            "--disk",
            input("目标整卡路径: ").strip(),
            "--profile",
            input("加密配置备份 .mer 路径: ").strip(),
            "--output",
            input("电脑上的新刷机镜像路径（不可已存在）: ").strip(),
        ]
        prepared = Path(__file__).parent / "images" / "image.json"
        if prepared.is_file():
            info = json.loads(prepared.read_bytes())
            args += [
                "--image",
                str(prepared.parent / Path(info["image"]).name),
                "--sha256",
                info["sha256"],
            ]
        else:
            args += [
                "--image",
                input("官方 RDK OS 3.5.0 .img 路径: ").strip(),
                "--sha256",
                input("可信镜像 SHA-256（见 image.json）: ").strip(),
            ]
        args += _wizard_bundle_args(announce_commit=False)
        return args
    if choice == "0":
        archive_sha = input("官方镜像 .img.xz SHA-256（必填，或留空以环境变量提供）: ").strip()
        return ["prepare-image", *(["--archive-sha256", archive_sha] if archive_sha else [])]
    if choice in {"1", "4"}:
        action = "backup" if choice == "1" else "restore"
        default_user = "MiroEgo" if choice == "1" else "sunrise"
        args = [
            action,
            "--host",
            input("设备当前 IP: ").strip(),
            "--user",
            input(f"SSH 用户 [{default_user}]: ").strip() or default_user,
            "--profile",
            input("电脑上的加密配置备份 .mer 路径: ").strip(),
        ]
        if choice == "4":
            args += _wizard_bundle_args(announce_commit=True)
        return args
    if choice in {"2", "3"}:
        for d in disks.discover():
            print(d.path, d.size // 1024**3, "GiB", d.model, d.identity)
        args = ["erase" if choice == "2" else "flash", "--disk", input("目标整卡路径: ").strip()]
        if choice == "3":
            if input("快速刷写？跳过整卡清空，可能残留旧数据 [y/N]: ").strip().lower() == "y":
                args.append("--quick")
            prepared = Path(__file__).parent / "images" / "image.json"
            if prepared.is_file():
                info = json.loads(prepared.read_bytes())
                image = prepared.parent / Path(info["image"]).name
                args += ["--image", str(image), "--sha256", info["sha256"]]
            else:
                args += [
                    "--image",
                    input("已解压 RDK X5 .img 路径: ").strip(),
                    "--sha256",
                    input("可信镜像 SHA-256: ").strip(),
                ]
        return args
    raise RuntimeError("Invalid menu selection")


def main(argv: list[str] | None = None) -> None:
    cli_args = argv if argv is not None else (wizard() if len(sys.argv) == 1 else None)
    args = parser().parse_args(cli_args)
    if args.action == "disks":
        print(json.dumps([asdict(d) for d in disks.discover()], ensure_ascii=False, indent=2))
    elif args.action == "prepare-image":
        prepare_image.prepare(
            args.directory,
            expected_sha256=args.archive_sha256,
            allow_legacy_md5=args.allow_legacy_md5_only,
        )
    elif args.action == "backup":
        backup(args)
    elif args.action == "restore":
        restore(args)
    elif args.action in {"compose", "auto-flash"}:
        disk = disks.select(args.disk) if args.action == "auto-flash" else None
        if disk is not None:
            disks.check_path_not_on_disk(
                disk.path,
                args.output,
                message="Output image cannot be stored on target disk",
            )
        card_bytes = disk.size if disk is not None else args.card_bytes
        if card_bytes is None:
            raise RuntimeError("MIRO-EGO exFAT composition requires --card-bytes")
        profile = json.loads(
            decrypt(args.profile.read_bytes(), getpass.getpass("Backup encryption password: "))
        )
        receipt = provision.compose(
            args.image,
            args.sha256.lower(),
            args.bundle,
            args.bundle_sha256.lower(),
            profile,
            args.output,
            card_bytes=card_bytes,
            system_gib=args.system_gib,
            tools_directory=args.tools_directory,
            trusted_public_key_hex=args.trusted_public_key_hex,
            allow_dev_signing_key=args.allow_dev_signing_key,
        )
        print(json.dumps(receipt))
        if disk is not None:
            disks.operate(
                disk,
                args.output,
                receipt["sha256"],
                quick=not args.full_erase,
                fit_checker=partition_layout.check_fit,
                verify_source_before_write=False,
            )
            print(
                "Insert the card into the original RDK X5 board. "
                "Offline recovery installs Miro-Ego, initializes MIRO-EGO exFAT, "
                "cleans up p1 CONFIG, and reboots once."
            )
    else:
        disks.operate(
            disks.select(args.disk),
            getattr(args, "image", None),
            getattr(args, "sha256", None),
            quick=getattr(args, "quick", False),
            fit_checker=partition_layout.check_fit,
        )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(
            "Interrupted. Card may be incomplete; repeat the operation before use.",
            file=sys.stderr,
        )
        sys.exit(130)
    except Exception as error:
        # Never echo secrets from SSH, decryption errors, or configuration parsing.
        print(
            "Operation failed (" + type(error).__name__ + "). No success claimed.",
            file=sys.stderr,
        )
        sys.exit(1)
