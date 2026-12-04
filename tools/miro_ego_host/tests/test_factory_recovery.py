"""Unit tests for MEB1/MER1 crypto, device profiles, native bundles, and FAT32 composition."""

from __future__ import annotations

import errno
import hashlib
import io
import json
import lzma
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from miro_ego_host import disks
from miro_ego_host.factory_recovery import (
    device,
    partition_layout,
    prepare_image,
    provision,
    recover,
)
from miro_ego_host.tests.fixtures import (
    aarch64_elf_stub,
    factory_profile,
    make_native_bundle,
    vendor_mbr,
)


class FactoryRecoveryTests(unittest.TestCase):
    def test_meb1_board_profile_sealing_tamper_and_wrong_board_rejection(self) -> None:
        from cryptography.exceptions import InvalidTag

        profile = factory_profile(board="a" * 64, voice_volume=37)
        sealed = provision.seal_profile(profile)
        self.assertEqual(sealed[:4], b"MEB1")
        self.assertNotIn(profile["board"].encode(), sealed)
        self.assertNotIn(b"machine-id", sealed)
        self.assertEqual(provision.open_profile(sealed, "a" * 64), profile)

        # Wrong board or tampered ciphertext must fail authentication.
        for raw, board in (
            (sealed, "b" * 64),
            (sealed[:-1] + bytes([sealed[-1] ^ 1]), "a" * 64),
        ):
            with self.assertRaises(InvalidTag):
                provision.open_profile(raw, board)

        # Wrong magic or truncated blob rejected before decryption.
        with self.assertRaises(RuntimeError):
            provision.open_profile(b"BAD1" + sealed[4:], "a" * 64)
        with self.assertRaises(RuntimeError):
            provision.open_profile(b"MEB1short", "a" * 64)

    def test_mer_scrypt_aesgcm_encryption_and_tamper_rejection(self) -> None:
        from cryptography.exceptions import InvalidTag

        raw = json.dumps(factory_profile()).encode("utf-8")
        encrypted = recover.encrypt(raw, "strong-backup-password")
        self.assertEqual(encrypted[:4], b"MER1")
        self.assertNotIn(b"machine-id", encrypted)
        self.assertEqual(recover.decrypt(encrypted, "strong-backup-password"), raw)

        for payload, password in (
            (encrypted, "wrong-password"),
            (encrypted[:-1] + bytes([encrypted[-1] ^ 1]), "strong-backup-password"),
        ):
            with self.assertRaises(InvalidTag):
                recover.decrypt(payload, password)

        with self.assertRaises(RuntimeError):
            recover.decrypt(b"BAD1" + encrypted[4:], "strong-backup-password")

    def test_save_private_mer_no_overwrite_and_mode_600(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "board.mer"
            recover.save_private(path, b"encrypted-mer")
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                recover.save_private(path, b"replacement")
            self.assertEqual(path.read_bytes(), b"encrypted-mer")

    def test_device_allowlist_identity_and_idle_enforcement(self) -> None:
        for forbidden in (
            "data/recordings/a",
            "var/lib/miro-ego/catalog.bin",
            "etc/../etc/shadow",
            "/etc/netplan/01.yaml",
            "etc/netplan/sub/01.yaml",
            "etc/ssh/ssh_host_ed25519_key",
        ):
            self.assertFalse(device.allowed(forbidden))
            value = factory_profile()
            value["files"][forbidden] = next(iter(value["files"].values()))
            with self.assertRaises(RuntimeError):
                device.validate(value)

        # Valid allowlisted paths accepted.
        for ok_path in (
            "etc/miro-ego/device.json",
            "etc/miro-ego/settings.json",
            "etc/miro-ego/button.json",
            "etc/miro-ego/bearer.token",
            "etc/default/miro-ego-data-volume",
            "etc/NetworkManager/system-connections/lab.nmconnection",
            "var/lib/miro-ego/network-state.json",
            "var/lib/miro-ego-network/state.json",
        ):
            self.assertTrue(device.allowed(ok_path))

        # Voice bounds and enabled preservation checks (default enabled=True matches miro-ego-hw).
        legacy_vol_only = factory_profile(voice_volume=50, voice_enabled=None)
        device.validate(legacy_vol_only)
        self.assertEqual(
            device.voice_settings_payload(legacy_vol_only),
            {"schema": "miro-ego.voice-settings.v1", "enabled": True, "volume": 50},
        )
        disabled_voice = factory_profile(voice_volume=50, voice_enabled=False)
        device.validate(disabled_voice)
        self.assertEqual(
            device.voice_settings_payload(disabled_voice),
            {"schema": "miro-ego.voice-settings.v1", "enabled": False, "volume": 50},
        )
        omitted_voice = {k: v for k, v in factory_profile().items() if k != "voice"}
        self.assertEqual(
            device.voice_settings_payload(omitted_voice),
            {"schema": "miro-ego.voice-settings.v1", "enabled": True, "volume": 80},
        )
        enabled_voice = factory_profile(voice_volume=75, voice_enabled=True)
        device.validate(enabled_voice)
        self.assertEqual(
            device.voice_settings_payload(enabled_voice),
            {"schema": "miro-ego.voice-settings.v1", "enabled": True, "volume": 75},
        )
        for bad_vol in (-1, 101, True, "50"):
            value = factory_profile()
            value["voice"]["volume"] = bad_vol
            with self.assertRaises(RuntimeError):
                device.validate(value)
        for bad_enabled in (1, "true", None):
            value = factory_profile()
            value["voice"]["enabled"] = bad_enabled
            with self.assertRaises(RuntimeError):
                device.validate(value)
        extra_key_voice = factory_profile()
        extra_key_voice["voice"]["unexpected"] = 1
        with self.assertRaises(RuntimeError):
            device.validate(extra_key_voice)

        # Idle checks.
        device.require_idle(None)
        device.require_idle({"phase": "idle", "active_session": None, "pending_safe_swap": None})
        for busy in (
            {"active_session": {"session_id": "abc"}},
            {"pending_safe_swap": {"state": "pending"}},
            {"phase": "recording"},
        ):
            with self.assertRaises(RuntimeError):
                device.require_idle(busy)

    def test_device_restore_refuses_other_board_nonfresh_and_symlinks(self) -> None:
        profile = factory_profile(board="a" * 64)
        with (
            patch.object(device, "hardware", return_value="b" * 64),
            patch.object(Path, "mkdir") as mkdir_mock,
        ):
            with self.assertRaises(RuntimeError):
                device.restore(profile)
            mkdir_mock.assert_not_called()

        with (
            patch.object(device, "hardware", return_value="a" * 64),
            patch.object(Path, "exists", return_value=True),
            patch.object(Path, "mkdir") as mkdir_mock,
        ):
            with self.assertRaises(RuntimeError):
                device.restore(profile)
            mkdir_mock.assert_not_called()

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "etc/miro-ego").mkdir(parents=True)
            link_target = root / "etc/machine-id"
            used_mock_symlink = False
            try:
                link_target.symlink_to(root / "secret")
            except OSError as exc:
                if getattr(exc, "winerror", None) != 1314:
                    raise
                link_target.write_bytes(b"placeholder")
                used_mock_symlink = True

            def rooted(*parts: str) -> Path:
                return root / Path(*parts).relative_to("/")

            orig_is_symlink = Path.is_symlink

            def fake_is_symlink(self_path: Path) -> bool:
                if used_mock_symlink and self_path == link_target:
                    return True
                return orig_is_symlink(self_path)

            with (
                patch.object(device, "hardware", return_value="a" * 64),
                patch.object(device, "Path", side_effect=rooted),
                patch.object(Path, "is_symlink", fake_is_symlink),
                self.assertRaises(RuntimeError),
            ):
                device.restore(profile)
            self.assertFalse((root / "secret").exists())

        # Clean fresh restore writes files atomically with tight permissions.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)

            def rooted(*parts: str) -> Path:
                return root / Path(*parts).relative_to("/")

            with (
                patch.object(device, "hardware", return_value="a" * 64),
                patch.object(device, "Path", side_effect=rooted),
            ):
                result = device.restore(profile)
            self.assertTrue(result["restored"])
            self.assertEqual((root / "etc/machine-id").read_bytes(), b"a" * 32)
            if os.name == "posix":
                self.assertEqual((root / "etc/miro-ego/device.json").stat().st_mode & 0o777, 0o640)
                self.assertEqual((root / "etc/machine-id").stat().st_mode & 0o777, 0o644)

    def test_device_permissions_ownership_and_live_capture_guard(self) -> None:
        profile = factory_profile(
            board="a" * 64,
            extra_files={
                "etc/miro-ego/settings.json": b'{"ok":true}\n',
                "etc/miro-ego/button.json": b'{"enabled":true}\n',
                "etc/miro-ego/bearer.token": b"secret-bearer-token\n",
                "etc/miro-ego/device-login.env": b"MIRO_EGO_PASSWORD=secret\n",
                "etc/default/miro-ego-data-volume": (
                    b"MIRO_EGO_DATA_VOLUME_MODE=exfat\n"
                    b"MIRO_EGO_DATA_VOLUME_PARTUUID=db2e7205-03\n"
                    b"MIRO_EGO_DATA_VOLUME_UUID=ABCD-1234\n"
                ),
                "var/lib/miro-ego/voice.json": (
                    b'{"schema":"miro-ego.voice-settings.v1","enabled":true,"volume":80}\n'
                ),
                "var/lib/miro-ego-network/state.json": b'{"desired":{"mode":"hotspot"}}\n',
                "var/lib/miro-ego-network/rescue.json": b'{"psk":"secret"}\n',
            },
        )
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            chowned: dict[str, tuple[int, int]] = {}

            def rooted(*parts: str) -> Path:
                return root / Path(*parts).relative_to("/")

            def fake_fchown(fd: int, uid: int, gid: int) -> None:
                resolved = Path(os.readlink(f"/proc/self/fd/{fd}")).resolve()
                rel = resolved.relative_to(root.resolve()).as_posix()
                chowned[rel] = (uid, gid)

            with (
                patch.object(device, "Path", side_effect=rooted),
                patch.object(
                    device.os,
                    "chown",
                    side_effect=AssertionError("path-based os.chown must not be used"),
                    create=True,
                ),
                patch.object(device.os, "fchown", side_effect=fake_fchown, create=True),
            ):
                device.write_files(device.validate(profile), service_ids=(997, 998))

            self.assertEqual(chowned["etc/miro-ego"], (0, 998))
            self.assertEqual(chowned["etc/miro-ego/device.json"], (0, 998))
            self.assertEqual(chowned["etc/miro-ego/settings.json"], (0, 998))
            self.assertEqual(chowned["etc/miro-ego/bearer.token"], (0, 998))
            self.assertEqual(chowned["etc/miro-ego/device-login.env"], (0, 0))
            self.assertEqual(chowned["etc/miro-ego/button.json"], (0, 0))
            self.assertEqual(chowned["var/lib/miro-ego"], (997, 998))
            self.assertEqual(chowned["var/lib/miro-ego/voice.json"], (997, 998))
            self.assertEqual(chowned["var/lib/miro-ego-network"], (0, 0))
            self.assertEqual(chowned["var/lib/miro-ego-network/state.json"], (0, 0))
            self.assertEqual(chowned["var/lib/miro-ego-network/rescue.json"], (0, 0))

            if os.name == "posix":
                self.assertEqual((root / "etc/miro-ego").stat().st_mode & 0o777, 0o750)
                self.assertEqual((root / "etc/miro-ego/device.json").stat().st_mode & 0o777, 0o640)
                self.assertEqual((root / "etc/miro-ego/bearer.token").stat().st_mode & 0o777, 0o640)
                self.assertEqual(
                    (root / "etc/miro-ego/device-login.env").stat().st_mode & 0o777, 0o600
                )
                self.assertEqual((root / "etc/miro-ego/button.json").stat().st_mode & 0o777, 0o644)
                self.assertEqual(
                    (root / "etc/default/miro-ego-data-volume").stat().st_mode & 0o777, 0o644
                )
                self.assertEqual((root / "var/lib/miro-ego").stat().st_mode & 0o777, 0o750)
                self.assertEqual(
                    (root / "var/lib/miro-ego/voice.json").stat().st_mode & 0o777, 0o640
                )
                self.assertEqual((root / "var/lib/miro-ego-network").stat().st_mode & 0o777, 0o750)
                self.assertEqual(
                    (root / "var/lib/miro-ego-network/state.json").stat().st_mode & 0o777, 0o600
                )

            # Live staging recording.json blocks backup even without legacy capture-state.json.
            staging = root / "data/.miro-ego/staging/0198c9a8.partial"
            staging.mkdir(parents=True)
            (staging / "recording.json").write_text('{"state":"recording"}\n', encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "idle without active capture"):
                device._probe_live_capture_idle(
                    {"storage": {"mountpoint": str(root / "data")}, "listen": {"port": 9}}
                )

    def test_bundle_builder_includes_voice_cues_and_new_deploy_assets(self) -> None:
        import sys as _sys

        repo_root = Path(__file__).resolve().parents[3]
        if str(repo_root) not in _sys.path:
            _sys.path.insert(0, str(repo_root))
        from scripts.build_rdk_x5_bundle import REQUIRED_VOICE_ASSETS, build_bundle

        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            miro_bin = tmp / "miro-ego"
            enc_bin = tmp / "miro-ego-encoder"
            miro_bin.write_bytes(aarch64_elf_stub(payload=b"miro-ego"))
            enc_bin.write_bytes(aarch64_elf_stub(payload=b"encoder"))
            out_dir = tmp / "bundle"
            archive = tmp / "bundle.tar"

            # Without explicit seed or allow_dev_signing_key, build_bundle fails closed (REL-13).
            with self.assertRaisesRegex(ValueError, "allow-dev-signing-key"):
                build_bundle(
                    miro_ego_bin=miro_bin,
                    encoder_bin=enc_bin,
                    output=tmp / "denied-dev-bundle",
                    version="0.3.0",
                    commit="2" * 40,
                )

            summary = build_bundle(
                miro_ego_bin=miro_bin,
                encoder_bin=enc_bin,
                output=out_dir,
                archive=archive,
                version="0.3.0",
                commit="2" * 40,
                allow_dev_signing_key=True,
            )
            self.assertEqual(summary["public_key_hex"], provision.default_release_public_key_hex())
            self.assertTrue((out_dir / "bundle.json.sig").is_file())
            sig_text = (out_dir / "bundle.json.sig").read_text(encoding="ascii")
            self.assertTrue(sig_text.endswith("\n"))
            self.assertEqual(len(sig_text.strip()), 128)
            self.assertNotIn(
                "bundle.json.sig", (out_dir / "SHA256SUMS").read_text(encoding="utf-8")
            )
            with self.assertRaisesRegex(RuntimeError, "Trusted release public key is required"):
                provision.require_native_bundle(archive)
            provision.require_native_bundle(archive, allow_dev_signing_key=True)
            manifest = json.loads((out_dir / "bundle.json").read_text(encoding="utf-8"))
            asset_paths = {item["path"] for item in manifest["assets"]}
            self.assertNotIn("bundle.json.sig", asset_paths)
            for cue in REQUIRED_VOICE_ASSETS:
                self.assertIn(f"share/voice/{cue}", asset_paths)
                self.assertTrue((out_dir / "share/voice" / cue).is_file())
            for expected_deploy in (
                "deploy/miro-ego/90-miro-ego-leds.rules",
                "deploy/miro-ego/miro-ego-deploy.socket",
                "deploy/miro-ego/miro-ego-deploy.service",
            ):
                self.assertIn(expected_deploy, asset_paths)

            # Custom signing seed produces distinct public key verified by require_native_bundle.
            custom_seed_hex = "ab" * 32
            custom_dir = tmp / "custom-bundle"
            custom_archive = tmp / "custom-bundle.tar"
            custom_summary = build_bundle(
                miro_ego_bin=miro_bin,
                encoder_bin=enc_bin,
                output=custom_dir,
                archive=custom_archive,
                version="0.3.0",
                commit="3" * 40,
                signing_seed_hex=custom_seed_hex,
            )
            self.assertNotEqual(
                custom_summary["public_key_hex"], provision.default_release_public_key_hex()
            )
            with self.assertRaisesRegex(RuntimeError, "signature"):
                provision.require_native_bundle(custom_archive, allow_dev_signing_key=True)
            provision.require_native_bundle(
                custom_archive, trusted_public_key_hex=custom_summary["public_key_hex"]
            )
            with patch.dict(
                os.environ,
                {"MIRO_EGO_RELEASE_PUBLIC_KEY_HEX": custom_summary["public_key_hex"]},
            ):
                provision.require_native_bundle(custom_archive)

            # Reject invalid voice cue stem in build_bundle.
            bad_voice_dir = tmp / "bad-voice"
            shutil.copytree(repo_root / "share" / "voice", bad_voice_dir)
            shutil.copy2(bad_voice_dir / "device_ready.wav", bad_voice_dir / "bad cue.wav")
            with self.assertRaisesRegex(ValueError, "stem"):
                build_bundle(
                    miro_ego_bin=miro_bin,
                    encoder_bin=enc_bin,
                    output=tmp / "bad-voice-bundle",
                    voice_dir=bad_voice_dir,
                    version="0.3.0",
                    commit="4" * 40,
                    allow_dev_signing_key=True,
                )

            # Reject mock-SDK encoder binary unless --allow-mock-encoder is explicitly enabled.
            mock_enc_bin = tmp / "miro-ego-encoder-mock"
            mock_enc_bin.write_bytes(aarch64_elf_stub(payload=b"mock-hobot-sdk: initialize\x00"))
            with self.assertRaisesRegex(ValueError, "--allow-mock-encoder"):
                build_bundle(
                    miro_ego_bin=miro_bin,
                    encoder_bin=mock_enc_bin,
                    output=tmp / "rejected-mock-bundle",
                    version="0.3.0",
                    commit="5" * 40,
                    allow_dev_signing_key=True,
                )
            mock_archive = tmp / "allowed-mock-bundle.tar"
            build_bundle(
                miro_ego_bin=miro_bin,
                encoder_bin=mock_enc_bin,
                output=tmp / "allowed-mock-bundle",
                archive=mock_archive,
                version="0.3.0",
                commit="5" * 40,
                allow_mock_encoder=True,
                allow_dev_signing_key=True,
            )
            provision.require_native_bundle(mock_archive, allow_dev_signing_key=True)

    def test_native_bundle_validation_checks_aarch64_elf_and_exfat_support(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            good = make_native_bundle(root / "good.tar")
            provision.require_native_bundle(good, allow_dev_signing_key=True)

            # Reject x86_64 binary (e_machine=62 instead of EM_AARCH64=183).
            x86_bundle = make_native_bundle(
                root / "x86.tar",
                miro_ego_bytes=aarch64_elf_stub(elf_machine=62),
            )
            with self.assertRaisesRegex(RuntimeError, "AArch64"):
                provision.require_native_bundle(x86_bundle, allow_dev_signing_key=True)

            # Reject non-ELF binary.
            script_bundle = make_native_bundle(
                root / "script.tar",
                miro_ego_bytes=b"#!/bin/sh\necho fake\n" + b"x" * 64,
            )
            with self.assertRaisesRegex(RuntimeError, "ELF"):
                provision.require_native_bundle(script_bundle, allow_dev_signing_key=True)

            # Reject missing bin/miro-ego-encoder.
            no_enc = make_native_bundle(root / "no-enc.tar", include_encoder=False)
            with self.assertRaisesRegex(RuntimeError, "miro-ego-encoder"):
                provision.require_native_bundle(no_enc, allow_dev_signing_key=True)

            # Reject bad encoder architecture.
            bad_enc = make_native_bundle(
                root / "bad-enc.tar",
                encoder_bytes=aarch64_elf_stub(elf_machine=62),
            )
            with self.assertRaisesRegex(RuntimeError, "AArch64"):
                provision.require_native_bundle(bad_enc, allow_dev_signing_key=True)

            # Reject missing bundle.json, wrong platform, wrong schema, or unknown fields.
            no_meta = make_native_bundle(root / "no-meta.tar", bundle_schema=None)
            with self.assertRaisesRegex(RuntimeError, "bundle.json"):
                provision.require_native_bundle(no_meta, allow_dev_signing_key=True)

            wrong_platform = make_native_bundle(
                root / "wrong-platform.tar",
                bundle_platform="linux_x86_64",
            )
            with self.assertRaisesRegex(RuntimeError, "platform"):
                provision.require_native_bundle(wrong_platform, allow_dev_signing_key=True)

            wrong_schema = make_native_bundle(
                root / "wrong-schema.tar",
                bundle_schema="miro-ego.rdk-x5-bundle.v0",
            )
            with self.assertRaisesRegex(RuntimeError, "schema"):
                provision.require_native_bundle(wrong_schema, allow_dev_signing_key=True)

            unknown_field = make_native_bundle(
                root / "unknown-field.tar",
                bundle_extra_fields={"arch": "aarch64"},
            )
            with self.assertRaisesRegex(RuntimeError, "unknown field"):
                provision.require_native_bundle(unknown_field, allow_dev_signing_key=True)

            # Reject legacy Python wheel in bundle.
            wheel_bundle = make_native_bundle(
                root / "wheel.tar",
                extra_files={"legacy-0.1.0-py3-none-any.whl": b"PK\x03\x04"},
            )
            with self.assertRaisesRegex(RuntimeError, "wheel"):
                provision.require_native_bundle(wheel_bundle, allow_dev_signing_key=True)

            # Reject loop-volume fallback in data-volume script.
            loop_bundle = make_native_bundle(
                root / "loop.tar",
                helper_bytes=(
                    b"#!/bin/bash\nMIRO_EGO_DATA_VOLUME_PARTUUID=x\n"
                    b"MIRO_EGO_DATA_VOLUME_UUID=y\nexfat\nlosetup -f data-volume.img\n"
                ),
            )
            with self.assertRaisesRegex(RuntimeError, "loop-volume"):
                provision.require_native_bundle(loop_bundle, allow_dev_signing_key=True)

            # Reject missing data-volume assets.
            missing_assets = make_native_bundle(root / "no-assets.tar", helper_bytes=None)
            with self.assertRaisesRegex(RuntimeError, "data-volume"):
                provision.require_native_bundle(missing_assets, allow_dev_signing_key=True)

            # Reject tar symlink member.
            symlink_tar = root / "sym.tar"
            with tarfile.open(symlink_tar, "w") as tar:
                member = tarfile.TarInfo("bin/miro-ego")
                member.type = tarfile.SYMTYPE
                member.linkname = "/etc/shadow"
                tar.addfile(member)
            with self.assertRaisesRegex(RuntimeError, "Unsafe"):
                provision.require_native_bundle(symlink_tar, allow_dev_signing_key=True)

            # Reject unsigned bundle (missing bundle.json.sig).
            unsigned = make_native_bundle(root / "unsigned.tar", include_sig=False)
            with self.assertRaisesRegex(RuntimeError, "bundle.json.sig"):
                provision.require_native_bundle(unsigned, allow_dev_signing_key=True)

            # Reject malformed signature text.
            malformed_sig = make_native_bundle(root / "malformed-sig.tar", sig_bytes=b"not-hex\n")
            with self.assertRaisesRegex(RuntimeError, "bundle.json.sig"):
                provision.require_native_bundle(malformed_sig, allow_dev_signing_key=True)

            # Reject bundle signed with untrusted Ed25519 seed (even with valid SHA256SUMS).
            untrusted = make_native_bundle(root / "untrusted.tar", signing_seed=b"\x99" * 32)
            with self.assertRaisesRegex(RuntimeError, "signature"):
                provision.require_native_bundle(untrusted, allow_dev_signing_key=True)

            # Reject tampered member bytes even when byte size matches bundle.json!
            corrupted_bin = aarch64_elf_stub(payload=b"miro-ego-biX")
            tampered_payload = make_native_bundle(
                root / "tampered-bin.tar",
                tamper_after_signing={"bin/miro-ego": corrupted_bin},
            )
            with self.assertRaisesRegex(RuntimeError, "Digest or byte-length mismatch"):
                provision.require_native_bundle(tampered_payload, allow_dev_signing_key=True)

            # Reject undeclared extra file in tar archive.
            undeclared_tar = make_native_bundle(
                root / "undeclared.tar",
                extra_files={"deploy/miro-ego/rogue-script": b"#!/bin/sh\nid\n"},
            )
            with self.assertRaisesRegex(RuntimeError, "undeclared"):
                provision.require_native_bundle(undeclared_tar, allow_dev_signing_key=True)

            # Reject invalid voice cue stem in bundle.json.
            bad_voice = make_native_bundle(
                root / "bad-voice.tar",
                voice_files={"bad cue.wav": b"RIFF$\x00\x00\x00WAVE"},
            )
            with self.assertRaisesRegex(RuntimeError, "Invalid voice asset"):
                provision.require_native_bundle(bad_voice, allow_dev_signing_key=True)

            # Reject gzip-compressed tar archive (REL-17 explicit mode='r:').
            gz_bundle = root / "compressed.tar.gz"
            with tarfile.open(gz_bundle, "w:gz") as tar:
                info = tarfile.TarInfo("bundle.json")
                info.size = 2
                tar.addfile(info, io.BytesIO(b"{}"))
            with self.assertRaises(tarfile.ReadError):
                provision.require_native_bundle(gz_bundle, allow_dev_signing_key=True)

    def test_real_fat32_composition_embeds_miro_ego_payload_and_three_partition_mbr(self) -> None:
        from pyfatfs.PyFat import PyFat
        from pyfatfs.PyFatFS import PyFatFS

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            base, partition = root / "vendor.img", root / "fat"
            partition.touch()
            fat = PyFat()
            fat.mkfs(str(partition), PyFat.FAT_TYPE_FAT32, size=256 * 1024**2, label="CONFIG")
            fat.close()
            with PyFatFS(str(partition)) as fs:
                fs.writetext("/hobot_config.sh", "#!/bin/bash -e\nexit 0\n")
            with base.open("wb") as dst, partition.open("rb") as src:
                dst.write(vendor_mbr())
                dst.seek(8192 * 512)
                shutil.copyfileobj(src, dst)

            original_sha = disks.sha256_file(base)
            bundle = make_native_bundle(root / "bundle.tar")
            profile = factory_profile(board="a" * 64, voice_volume=55)
            output = root / "miro-ego-out.img"

            exfat_deb = root / partition_layout.EXFATPROGS_PACKAGE
            exfat_deb.write_bytes(b"exfatprogs-fixture")
            logrotate_deb = root / partition_layout.LOGROTATE_PACKAGE
            logrotate_deb.write_bytes(b"logrotate-fixture")

            with patch.object(
                partition_layout, "prepare_tools", side_effect=[exfat_deb, logrotate_deb]
            ):
                receipt = provision.compose(
                    base,
                    original_sha,
                    bundle,
                    disks.sha256_file(bundle),
                    profile,
                    output,
                    card_bytes=127_999_672_320,
                    allow_dev_signing_key=True,
                )

            self.assertEqual(disks.sha256_file(base), original_sha)
            self.assertEqual(disks.sha256_file(output), receipt["sha256"])
            partition_layout.check_fit(output, 127_999_672_320)

            with output.open("rb") as src:
                entries = partition_layout.partitions(src.read(512))
            self.assertEqual(entries[1], (0x83, 532480, 20 * 1024**3 // 512))
            self.assertEqual(entries[2][0], 0x07)

            with PyFatFS(str(output), offset=8192 * 512, read_only=True) as fs:
                self.assertIn(
                    "/boot/config/miro-ego/firstboot.py --register", fs.readtext("/hobot_config.sh")
                )
                manifest = json.loads(fs.readbytes("/miro-ego/manifest.json"))
                self.assertEqual(manifest["schema"], "miro-ego.autoinstall.v1")
                self.assertEqual(manifest["storage"]["label"], "MIRO-EGO")
                self.assertEqual(manifest["storage"], receipt["storage"])
                sealed = fs.readbytes("/miro-ego/profile.bin")
                self.assertEqual(provision.open_profile(sealed, "a" * 64), profile)
                self.assertEqual(fs.readbytes("/miro-ego/bundle.tar"), bundle.read_bytes())
                for script_name in (
                    "disks.py",
                    "firstboot.py",
                    "device.py",
                    "provision.py",
                    "partition_layout.py",
                    "storage_firstboot.py",
                ):
                    self.assertTrue(fs.exists("/miro-ego/" + script_name), script_name)
                self.assertEqual(
                    fs.readbytes("/miro-ego/" + exfat_deb.name), exfat_deb.read_bytes()
                )
                self.assertEqual(
                    fs.readbytes("/miro-ego/" + logrotate_deb.name), logrotate_deb.read_bytes()
                )

            # Never overwrite an existing composed output image.
            with (
                patch.object(
                    partition_layout, "prepare_tools", side_effect=[exfat_deb, logrotate_deb]
                ),
                self.assertRaises(FileExistsError),
            ):
                provision.compose(
                    base,
                    original_sha,
                    bundle,
                    disks.sha256_file(bundle),
                    profile,
                    output,
                    card_bytes=127_999_672_320,
                    allow_dev_signing_key=True,
                )

    def test_cli_parser_and_ssh_framing_and_prepare_image(self) -> None:
        parsed_auto = recover.parser().parse_args(
            [
                "auto-flash",
                "--image",
                "base.img",
                "--sha256",
                "a" * 64,
                "--bundle",
                "bundle.tar",
                "--bundle-sha256",
                "b" * 64,
                "--profile",
                "board.mer",
                "--output",
                "out.img",
                "--disk",
                "/dev/sdb",
            ]
        )
        self.assertFalse(parsed_auto.full_erase)

        parsed_compose = recover.parser().parse_args(
            [
                "compose",
                "--image",
                "base.img",
                "--sha256",
                "a" * 64,
                "--bundle",
                "bundle.tar",
                "--bundle-sha256",
                "b" * 64,
                "--profile",
                "board.mer",
                "--card-bytes",
                "64000000000",
                "--output",
                "out.img",
            ]
        )
        self.assertEqual(parsed_compose.card_bytes, 64_000_000_000)

        compile(recover.INSTALL, "install", "exec")
        compile(recover.ACTIVATE, "activate", "exec")

        # SSH framing test with root and sudo user.
        for user, consume_pw in (("root", False), ("MiroEgo", True)):
            pending = io.BytesIO()
            pending.channel = SimpleNamespace(shutdown_write=lambda: None)
            result: list[subprocess.CompletedProcess[bytes]] = []

            def exec_command(
                command: str,
                timeout: int,
                pending: io.BytesIO = pending,
                result: list[subprocess.CompletedProcess[bytes]] = result,
                consume_pw: bool = consume_pw,
            ):
                self.assertNotIn("secret-pw", command)

                def execute() -> subprocess.CompletedProcess[bytes]:
                    if not result:
                        data = pending.getvalue()
                        if consume_pw:
                            data = data.split(b"\n", 1)[1]
                        args = shlex.split(command)
                        args = [sys.executable, *args[args.index("python3") + 1 :]]
                        result.append(subprocess.run(args, input=data, capture_output=True))
                    return result[0]

                channel = SimpleNamespace(recv_exit_status=lambda: execute().returncode)
                return (
                    pending,
                    SimpleNamespace(read=lambda: execute().stdout, channel=channel),
                    SimpleNamespace(read=lambda: execute().stderr),
                )

            client = SimpleNamespace(exec_command=exec_command)
            out = recover.remote(
                client,
                "secret-pw",
                user,
                "import sys,json; print(json.dumps(json.load(sys.stdin)))",
                payload=b'{"ok":true}',
            )
            self.assertEqual(json.loads(out), {"ok": True})

        # prepare_image fails closed on MD5 alone without pinned SHA-256 or legacy opt-in (REL-10).
        raw = b"rdk-os-fixture" * 1024
        compressed = lzma.compress(raw)
        compressed_sha256 = hashlib.sha256(compressed).hexdigest()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / prepare_image.NAME).write_bytes(compressed)
            with self.assertRaisesRegex(RuntimeError, "MD5 alone"):
                prepare_image.prepare(root)
            with (
                patch.object(prepare_image, "ARCHIVE_BYTES", len(compressed)),
                patch.object(prepare_image, "MD5", hashlib.md5(compressed).hexdigest()),
                self.assertRaisesRegex(RuntimeError, "MD5 alone"),
            ):
                prepare_image.prepare(root)
            with (
                patch.object(prepare_image, "ARCHIVE_BYTES", len(compressed)),
                patch.object(prepare_image, "MD5", hashlib.md5(compressed).hexdigest()),
                self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch"),
            ):
                prepare_image.prepare(root, expected_sha256="0" * 64)
            with (
                patch.object(prepare_image, "ARCHIVE_BYTES", len(compressed)),
                patch.object(prepare_image, "MD5", hashlib.md5(compressed).hexdigest()),
            ):
                prepare_image.prepare(root, expected_sha256=compressed_sha256)
            manifest = json.loads((root / "image.json").read_bytes())
            self.assertEqual(manifest["sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(manifest["archive_sha256"], compressed_sha256)

        # Explicit opt-in allow_legacy_md5 works when MD5 matches.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / prepare_image.NAME).write_bytes(compressed)
            with (
                patch.object(prepare_image, "ARCHIVE_BYTES", len(compressed)),
                patch.object(prepare_image, "MD5", hashlib.md5(compressed).hexdigest()),
            ):
                prepare_image.prepare(root, allow_legacy_md5=True)
            self.assertTrue((root / "image.json").is_file())

        # REL-10: HTTPS->HTTP redirect downgrade must be rejected.
        import urllib.error
        import urllib.request

        handler = prepare_image._HttpsOnlyRedirectHandler()
        req = urllib.request.Request("https://archive.d-robotics.cc/image.img.xz")
        with self.assertRaisesRegex(urllib.error.URLError, "non-HTTPS redirect"):
            handler.redirect_request(
                req, None, 302, "Found", {}, "http://mirror.example.com/image.img.xz"
            )

    def test_customer_profile_backup_restore_permissions_and_https_live_probe(self) -> None:
        cust_profile = factory_profile(board="c" * 64, security_profile="customer", voice_volume=80)
        decoded = device.validate(cust_profile)
        self.assertIn("etc/miro-ego/tls.crt", decoded)
        self.assertIn("etc/miro-ego/tls.key", decoded)
        self.assertIn("etc/miro-ego/bearer.token", decoded)

        # Missing TLS key in customer profile must fail validation.
        missing_key = json.loads(json.dumps(cust_profile))
        del missing_key["files"]["etc/miro-ego/tls.key"]
        with self.assertRaisesRegex(RuntimeError, "missing required file"):
            device.validate(missing_key)

        # Restore customer profile and verify 0640 root:miro-ego on cert, key, and token.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            chowned: dict[str, tuple[int, int]] = {}

            def rooted(*parts: str) -> Path:
                return root / Path(*parts).relative_to("/")

            def fake_fchown(fd: int, uid: int, gid: int) -> None:
                resolved = Path(os.readlink(f"/proc/self/fd/{fd}")).resolve()
                rel = resolved.relative_to(root.resolve()).as_posix()
                chowned[rel] = (uid, gid)

            with (
                patch.object(device, "Path", side_effect=rooted),
                patch.object(device.os, "fchown", side_effect=fake_fchown, create=True),
            ):
                device.write_files(decoded, service_ids=(997, 998))

                self.assertEqual(chowned["etc/miro-ego/tls.crt"], (0, 998))
                self.assertEqual(chowned["etc/miro-ego/tls.key"], (0, 998))
                self.assertEqual(chowned["etc/miro-ego/bearer.token"], (0, 998))
                if os.name == "posix":
                    self.assertEqual((root / "etc/miro-ego/tls.crt").stat().st_mode & 0o777, 0o640)
                    self.assertEqual((root / "etc/miro-ego/tls.key").stat().st_mode & 0o777, 0o640)

                # Verify customer backup_locked + HTTPS Bearer live idle probe.
                seen_req: list[tuple[str, str | None, object]] = []

                class FakeResp:
                    status = 200

                    def __enter__(self):
                        return self

                    def __exit__(self, *_a: object) -> None:
                        return None

                    def read(self, _n: int = -1) -> bytes:
                        return b'{"snapshot":{"device_state":"idle"}}'

                def fake_open_probe(req: object, *, timeout: float = 1.0, context: object = None):
                    url = getattr(req, "full_url", "")
                    auth = req.get_header("Authorization")  # type: ignore[attr-defined]
                    seen_req.append((url, auth, context))
                    return FakeResp()

                with (
                    patch.object(device, "hardware", return_value="c" * 64),
                    patch.object(device, "_open_local_probe", side_effect=fake_open_probe),
                ):
                    backed_up = device.backup_locked()

                self.assertEqual(len(seen_req), 1)
                self.assertTrue(seen_req[0][0].startswith("https://127.0.0.1:8080/api/v1/"))
                self.assertEqual(seen_req[0][1], "Bearer customer-secret-token")
                import ssl as _ssl

                self.assertIsNotNone(seen_req[0][2])
                self.assertEqual(seen_req[0][2].verify_mode, _ssl.CERT_REQUIRED)  # type: ignore[union-attr]
                self.assertIn("etc/miro-ego/tls.crt", backed_up["files"])
                self.assertIn("etc/miro-ego/tls.key", backed_up["files"])

    def test_ssh_restore_uploads_offline_debs_and_cleans_up_factory_staging(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            bundle = make_native_bundle(tmp / "bundle.tar")
            bundle_sha = disks.sha256_file(bundle)
            prof_path = tmp / "device.mer"
            raw_prof = json.dumps(factory_profile()).encode("utf-8")
            prof_path.write_bytes(recover.encrypt(raw_prof, "strong-backup-password"))

            exfat_deb = tmp / partition_layout.EXFATPROGS_PACKAGE
            logrotate_deb = tmp / partition_layout.LOGROTATE_PACKAGE
            exfat_deb.write_bytes(b"exfat-deb")
            logrotate_deb.write_bytes(b"logrotate-deb")

            remote_root = tmp / "var_lib_miro_ego_factory" / "miro-ego-factory-1234"
            remote_root.mkdir(parents=True)
            (remote_root / "bundle.tar").write_bytes(b"staged-tar")
            (remote_root / "bundle").mkdir()
            (remote_root / "bundle" / "bin").write_bytes(b"staged-bin")
            shutil.copy2(Path(device.__file__).resolve(), remote_root / "device.py")
            voice_target = tmp / "voice.json"

            uploaded: list[str] = []
            remote_scripts: list[str] = []

            class FakeSftp:
                def __enter__(self):
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

                def mkdir(self, _p: str, mode: int = 0o700) -> None:
                    return None

                def put(self, local: str, remote_dest: str) -> None:
                    uploaded.append(Path(remote_dest).name)

            class FakeClient:
                def open_sftp(self) -> FakeSftp:
                    return FakeSftp()

                def close(self) -> None:
                    return None

            def fake_remote(
                _client: object,
                _pw: str,
                _user: str,
                script: str,
                r_args: tuple[str, ...] = (),
                _payload: bytes = b"",
            ) -> bytes:
                remote_scripts.append(script)
                if "bundle.tar" in script and "tarfile.open" in script:
                    return json.dumps({"root": str(remote_root)}).encode("utf-8")
                if "ensure_ssh_data_volume" in script:
                    self.assertIn("tools_dir=root", script)
                    return b'{"uuid":"ABCD-1234"}'
                if "systemd-run" in script:
                    return json.dumps(
                        {"unit": "miro-ego-factory-1234", "log": str(remote_root / "install.log")}
                    ).encode("utf-8")
                if "ActiveState,Result" in script:
                    return b"inactive\nsuccess\n"
                if "print('installed')" in script:
                    patched_script = script.replace(
                        "pathlib.Path('/var/lib/miro-ego/voice.json')",
                        f"pathlib.Path({str(voice_target)!r})",
                    ).replace(
                        "pathlib.Path('/usr/local/sbin/miro-ego-device-login')",
                        f"pathlib.Path({str(tmp / 'nonexistent-login')!r})",
                    )
                    with (
                        patch.object(subprocess, "run"),
                        patch.object(device, "apply_service_permissions"),
                    ):
                        ns = {"__name__": "__finalize__"}
                        with patch.object(sys, "argv", ["finalize", str(remote_root)]):
                            exec(patched_script, ns)
                    return b"installed\n"
                return b'{"restored":true}'

            args = recover.parser().parse_args(
                [
                    "restore",
                    "--host",
                    "192.0.2.10",
                    "--profile",
                    str(prof_path),
                    "--bundle",
                    str(bundle),
                    "--bundle-sha256",
                    bundle_sha,
                    "--allow-dev-signing-key",
                    "--tools-directory",
                    str(tmp),
                ]
            )
            with (
                patch.object(
                    partition_layout, "prepare_tools", side_effect=[exfat_deb, logrotate_deb]
                ) as prep_tools_mock,
                patch.object(recover.getpass, "getpass", return_value="strong-backup-password"),
                patch.object(recover, "connection", return_value=(FakeClient(), "pw")),
                patch.object(recover, "remote", side_effect=fake_remote),
                patch("builtins.input", return_value="NO"),
            ):
                recover.restore(args)

            self.assertEqual(prep_tools_mock.call_count, 2)
            self.assertIn(partition_layout.EXFATPROGS_PACKAGE, uploaded)
            self.assertIn(partition_layout.LOGROTATE_PACKAGE, uploaded)
            self.assertFalse((remote_root / "bundle.tar").exists())
            self.assertFalse((remote_root / "bundle").exists())
            self.assertFalse(remote_root.exists())
            self.assertTrue(voice_target.is_file())

    def test_release_version_strips_pgp_and_ssh_tag_signatures_and_deploy_units_hardened(
        self,
    ) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        if str(repo_root) not in sys.path:
            sys.path.insert(0, str(repo_root))
        from scripts.release_version import strip_tag_signature

        pgp_tagged = (
            "Miro-Ego 0.3.0 release\n\nAll hardware checks passed.\n"
            "-----BEGIN PGP SIGNATURE-----\nVersion: GnuPG v2\nabc123==\n"
            "-----END PGP SIGNATURE-----\n"
        )
        ssh_tagged = (
            "Miro-Ego 0.3.0 release\n\nSigned with SSH key.\n"
            "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n"
        )
        self.assertEqual(
            strip_tag_signature(pgp_tagged),
            "Miro-Ego 0.3.0 release\n\nAll hardware checks passed.",
        )
        self.assertEqual(
            strip_tag_signature(ssh_tagged),
            "Miro-Ego 0.3.0 release\n\nSigned with SSH key.",
        )

        deploy_dir = repo_root / "deploy" / "miro-ego"
        deploy_svc = (deploy_dir / "miro-ego-deploy.service").read_text(encoding="utf-8")
        self.assertIn("Requires=miro-ego-deploy.socket", deploy_svc)
        self.assertIn("Wants=miro-ego-recover.service", deploy_svc)
        self.assertNotIn("Requires=miro-ego-recover.service", deploy_svc)
        self.assertIn("TimeoutStopSec=210s", deploy_svc)

        main_svc = (deploy_dir / "miro-ego.service").read_text(encoding="utf-8")
        self.assertIn("LimitCORE=0\nLimitRTPRIO=20\nLimitRTTIME=500000\n", main_svc)
        self.assertIn("\nCapabilityBoundingSet=\n", main_svc)
        self.assertIn("TimeoutStopSec=120s", main_svc)
        self.assertIn("ProtectSystem=full", main_svc)
        self.assertNotIn("\nReadOnlyPaths=/sys\n", main_svc)
        self.assertIn(
            "ReadOnlyPaths=-/sys/kernel -/sys/module -/sys/firmware -/sys/power "
            "-/sys/fs -/sys/bus -/sys/block -/sys/hypervisor",
            main_svc,
        )
        self.assertIn("ReadOnlyPaths=/var", main_svc)
        self.assertIn("ReadWritePaths=/run/miro-ego", main_svc)
        self.assertIn("RestrictNamespaces=yes", main_svc)
        self.assertIn("SystemCallArchitectures=native", main_svc)
        self.assertIn(
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
            main_svc,
        )
        self.assertIn("After=data.mount ", main_svc)
        self.assertNotIn("Requires=data.mount", main_svc)
        self.assertNotIn("\nProtectSystem=strict", main_svc)
        self.assertNotIn("\nReadWritePaths=-/data", main_svc)

        btn_svc = (deploy_dir / "miro-ego-button.service").read_text(encoding="utf-8")
        self.assertIn("TimeoutStopSec=30s", btn_svc)
        self.assertIn("CapabilityBoundingSet=CAP_DAC_READ_SEARCH", btn_svc)
        self.assertIn("ReadOnlyPaths=/sys", btn_svc)
        self.assertNotIn("ReadWritePaths=-/sys/class/leds", btn_svc)
        self.assertIn("DevicePolicy=closed", btn_svc)
        self.assertIn("DeviceAllow=char-gpiochip rw", btn_svc)

        tmpfiles = (deploy_dir / "miro-ego.tmpfiles").read_text(encoding="utf-8")
        self.assertIn("d /run/miro-ego 2750 root miro-ego -", tmpfiles)
        self.assertIn("z /run/miro-ego 2750 root miro-ego -", tmpfiles)
        self.assertIn(
            "d /run/miro-ego 2750 root miro-ego -\nz /run/miro-ego 2750 root miro-ego -",
            tmpfiles,
        )

        recover_svc = (deploy_dir / "miro-ego-recover.service").read_text(encoding="utf-8")
        for line in (
            "NoNewPrivileges=yes",
            "PrivateDevices=yes",
            "PrivateTmp=yes",
            "ProtectKernelTunables=no",
            (
                "ReadOnlyPaths=/proc/sys -/proc/sysrq-trigger -/proc/latency_stats "
                "-/proc/acpi -/proc/timer_stats -/proc/fs -/proc/irq"
            ),
            "ProtectKernelModules=yes",
            "ProtectControlGroups=yes",
            "ProtectClock=yes",
            "LockPersonality=yes",
            (
                "CapabilityBoundingSet=CAP_CHOWN CAP_FOWNER "
                "CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FSETID"
            ),
            "AmbientCapabilities=",
            "AF_NETLINK",
            "ExecStart=/usr/local/sbin/miro-ego-recover",
        ):
            self.assertIn(line, recover_svc)
        for forbidden in (
            "ProtectKernelTunables=yes",
            "RestrictSUIDSGID=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "ReadWritePaths=-/data/updates",
        ):
            self.assertNotIn(f"\n{forbidden}", recover_svc)

        recover_script = deploy_dir / "miro-ego-recover"
        self.assertTrue(recover_script.is_file())
        if os.name == "posix":
            with tempfile.TemporaryDirectory() as folder:
                tmp = Path(folder)
                install_root = tmp / "opt-miro-ego"
                tx_file = tmp / "install-transaction.json"
                log_file = tmp / "invoked.log"
                commit_old = "a" * 40
                commit_new = "b" * 40
                bak_name = f".{commit_old}.backup-{'1' * 32}"

                def _make_fake_bin(path: Path, tag: str) -> None:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(
                        f'#!/bin/sh\necho {tag} "$*" >> {str(log_file)!r}\nexit 0\n',
                        encoding="utf-8",
                    )
                    path.chmod(0o755)

                _make_fake_bin(install_root / "releases" / bak_name / "bin" / "miro-ego", "bak")
                _make_fake_bin(install_root / "releases" / commit_old / "bin" / "miro-ego", "old")
                _make_fake_bin(install_root / "releases" / commit_new / "bin" / "miro-ego", "new")
                (install_root / "current").symlink_to(f"releases/{commit_new}")
                (install_root / "previous").symlink_to(f"releases/{commit_old}")

                env = dict(os.environ)
                env["MIRO_EGO_TX_FILE"] = str(tx_file)
                env["MIRO_EGO_INSTALL_ROOT"] = str(install_root)

                # 1. With backup_dir_name present, prefers backup_dir_name binary over new current.
                tx_file.write_text(
                    json.dumps(
                        {
                            "old_current": commit_old,
                            "new_current": commit_old,
                            "backup_dir_name": bak_name,
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
                subprocess.run(["/bin/sh", str(recover_script)], env=env, check=True)
                self.assertEqual(
                    log_file.read_text(encoding="utf-8").strip(),
                    "bak deploy recover --service-start",
                )

                # 2. Without backup_dir_name, prefers old_current binary over new current.
                log_file.unlink()
                tx_file.write_text(
                    json.dumps(
                        {
                            "old_current": commit_old,
                            "new_current": commit_new,
                            "backup_dir_name": None,
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
                subprocess.run(["/bin/sh", str(recover_script)], env=env, check=True)
                self.assertEqual(
                    log_file.read_text(encoding="utf-8").strip(),
                    "old deploy recover --service-start",
                )

        net_svc = (deploy_dir / "miro-ego-network.service").read_text(encoding="utf-8")
        self.assertIn("ReadWritePaths=/run/miro-ego", net_svc)

        wd_svc = (deploy_dir / "miro-ego-wifi-watchdog.service").read_text(encoding="utf-8")
        self.assertIn("After=data.mount ", wd_svc)
        self.assertIn("ProtectSystem=full", wd_svc)
        self.assertIn("ReadOnlyPaths=/opt /var", wd_svc)
        self.assertIn("ReadWritePaths=/run/miro-ego", wd_svc)
        self.assertIn("PrivateDevices=yes", wd_svc)
        self.assertIn("ProtectClock=yes", wd_svc)
        self.assertIn("ProtectKernelLogs=yes", wd_svc)
        self.assertIn("ProtectHostname=yes", wd_svc)
        self.assertIn("RestrictNamespaces=yes", wd_svc)
        self.assertIn("SystemCallArchitectures=native", wd_svc)
        self.assertIn("\nAmbientCapabilities=\n", wd_svc)
        self.assertNotIn("\nProtectSystem=strict", wd_svc)
        self.assertNotIn("\nReadWritePaths=-/data", wd_svc)

        fstrim_conf = (deploy_dir / "miro-ego-idle-fstrim.conf").read_text(encoding="utf-8")
        self.assertIn("RuntimeMaxSec=10min", fstrim_conf)

    @unittest.skipUnless(
        os.name == "posix" and shutil.which("flock") is not None,
        "POSIX sh + flock required for live watchdog lock behavior test",
    )
    def test_wifi_watchdog_passive_check_does_not_contend_on_operation_or_maintenance_locks(
        self,
    ) -> None:
        import fcntl

        repo_root = Path(__file__).resolve().parents[3]
        watchdog_script = repo_root / "deploy" / "miro-ego" / "miro-ego-wifi-watchdog"
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            net_sys = tmp / "sys_net" / "wlan0"
            net_sys.mkdir(parents=True)
            net_lock = tmp / "network-operation.lock"
            maint_lock = tmp / "maintenance.lock"
            net_lock.write_bytes(b"")
            maint_lock.write_bytes(b"")

            mode_file = tmp / "mode.txt"
            mode_file.write_text("wifi-client\n", encoding="utf-8")
            ping_rc_file = tmp / "ping_rc.txt"
            ping_rc_file.write_text("0\n", encoding="utf-8")

            fake_miro = bin_dir / "miro-ego"
            fake_miro.write_text(
                f"#!/bin/sh\ncat {str(mode_file)!r}\n",
                encoding="utf-8",
            )
            fake_miro.chmod(0o755)

            for helper_name, body in (
                ("logger", "#!/bin/sh\nexit 0\n"),
                ("ping", f"#!/bin/sh\nexit $(cat {str(ping_rc_file)!r})\n"),
            ):
                p = bin_dir / helper_name
                p.write_text(body, encoding="utf-8")
                p.chmod(0o755)

            env = {
                **os.environ,
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
                "WIFI_INTERFACE": "wlan0",
                "WIFI_GATEWAY": "192.0.2.1",
                "WIFI_FAILURE_THRESHOLD": "2",
                "STATE_DIRECTORY": str(tmp / "state"),
                "RUNTIME_DIRECTORY": str(tmp / "run"),
                "WIFI_SYS_CLASS_NET": str(tmp / "sys_net"),
                "MIRO_EGO_COMMAND": str(fake_miro),
                "MIRO_EGO_NETWORK_OPERATION_LOCK_PATH": str(net_lock),
                "MIRO_EGO_MAINTENANCE_LOCK": str(maint_lock),
            }

            # Hold BOTH network-operation.lock and maintenance.lock exclusively while running
            # passive check: passive probe must STILL run and record failure=1 without deferring!
            with net_lock.open("rb") as nl, maint_lock.open("rb") as ml:
                fcntl.flock(nl.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(ml.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                ping_rc_file.write_text("1\n", encoding="utf-8")
                proc1 = subprocess.run(
                    ["/bin/sh", str(watchdog_script), "check"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn("gateway probe failed (1/2)", proc1.stdout)
                self.assertEqual(
                    (tmp / "run" / "failures").read_text(encoding="utf-8").strip(), "1"
                )

                # Reaching threshold (2/2) while locks are busy defers disruptive driver reload!
                proc2 = subprocess.run(
                    ["/bin/sh", str(watchdog_script), "check"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn("deferring driver recovery", proc2.stdout)

    @unittest.skipUnless(
        os.name == "posix" and shutil.which("flock") is not None,
        "POSIX sh + flock required for idle rescue-AP reconnect watchdog test",
    )
    def test_wifi_watchdog_idle_rescue_ap_reconnect_and_station_guard(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        watchdog_script = repo_root / "deploy" / "miro-ego" / "miro-ego-wifi-watchdog"
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            net_lock = tmp / "network-operation.lock"
            maint_lock = tmp / "maintenance.lock"
            net_lock.write_bytes(b"")
            maint_lock.write_bytes(b"")

            mode_file = tmp / "mode.txt"
            mode_file.write_text("defer\n", encoding="utf-8")
            stations_file = tmp / "stations.txt"
            stations_file.write_text("Station aa:bb:cc:dd:ee:ff (on wlan0)\n", encoding="utf-8")
            reconnect_calls = tmp / "reconnect_calls.log"

            fake_miro = bin_dir / "miro-ego"
            fake_miro.write_text(
                f"""#!/bin/sh
if [ "$1" = "network-control" ] && [ "$2" = "rescue-reconnect" ]; then
    printf 'called\\n' >> {str(reconnect_calls)!r}
    printf 'wifi-client\\n' > {str(mode_file)!r}
    printf '{{"action":"reconnected","ssid":"HKU-CGVU"}}\\n'
    exit 0
fi
cat {str(mode_file)!r}
""",
                encoding="utf-8",
            )
            fake_miro.chmod(0o755)

            fake_iw = bin_dir / "iw"
            fake_iw.write_text(
                f"""#!/bin/sh
if [ "$3" = "info" ]; then
    printf 'Interface wlan0\\n\\ttype AP\\n'
    exit 0
fi
if [ "$3" = "station" ]; then
    cat {str(stations_file)!r}
    exit 0
fi
exit 0
""",
                encoding="utf-8",
            )
            fake_iw.chmod(0o755)

            env = {
                **os.environ,
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
                "WIFI_INTERFACE": "wlan0",
                "WIFI_RESCUE_AP_IDLE_RECONNECT_SECONDS": "1",
                "WIFI_RESCUE_AP_RECONNECT_COOLDOWN_SECONDS": "1",
                "STATE_DIRECTORY": str(tmp / "state"),
                "RUNTIME_DIRECTORY": str(tmp / "run"),
                "MIRO_EGO_COMMAND": str(fake_miro),
                "MIRO_EGO_NETWORK_OPERATION_LOCK_PATH": str(net_lock),
                "MIRO_EGO_MAINTENANCE_LOCK": str(maint_lock),
            }

            # 1. Station associated -> must NOT start idle timer or call rescue-reconnect!
            subprocess.run(
                ["/bin/sh", str(watchdog_script), "check"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertFalse(reconnect_calls.exists())
            self.assertFalse((tmp / "run" / "rescue-ap-idle-since").exists())

            # 2. Zero stations -> seeds idle-since, then triggers rescue-reconnect after 1s!
            stations_file.write_text("", encoding="utf-8")
            subprocess.run(
                ["/bin/sh", str(watchdog_script), "check"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertTrue((tmp / "run" / "rescue-ap-idle-since").exists())
            (tmp / "run" / "rescue-ap-idle-since").write_text("100\n", encoding="utf-8")
            proc_rec = subprocess.run(
                ["/bin/sh", str(watchdog_script), "check"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertTrue(reconnect_calls.exists())
            self.assertIn('rescue-reconnect: {"action":"reconnected"', proc_rec.stdout)
            self.assertIn("reconnected from idle rescue AP", proc_rec.stdout)
            self.assertFalse((tmp / "run" / "rescue-ap-idle-since").exists())

    @unittest.skipUnless(
        os.name == "posix" and shutil.which("flock") is not None,
        "POSIX sh + flock required for watchdog radio-silent recovery failure test",
    )
    def test_wifi_watchdog_driver_reload_rejects_radio_silent_defer_without_ap(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        watchdog_script = repo_root / "deploy" / "miro-ego" / "miro-ego-wifi-watchdog"
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            net_sys = tmp / "sys_net" / "wlan0"
            net_sys.mkdir(parents=True)
            net_lock = tmp / "network-operation.lock"
            maint_lock = tmp / "maintenance.lock"
            net_lock.write_bytes(b"")
            maint_lock.write_bytes(b"")

            mode_file = tmp / "mode.txt"
            mode_file.write_text("wifi-client\n", encoding="utf-8")
            iw_info_file = tmp / "iw_info.txt"
            iw_info_file.write_text("Interface wlan0\n\ttype managed\n", encoding="utf-8")
            reboot_marker = tmp / "rebooted.txt"

            fake_miro = bin_dir / "miro-ego"
            fake_miro.write_text(
                f"#!/bin/sh\ncat {str(mode_file)!r}\n",
                encoding="utf-8",
            )
            fake_miro.chmod(0o755)

            for name, script_body in (
                ("ping", "#!/bin/sh\nexit 1\n"),
                ("sleep", "#!/bin/sh\nexit 0\n"),
                ("modprobe", "#!/bin/sh\nexit 0\n"),
                (
                    "nmcli",
                    "#!/bin/sh\n"
                    'if [ "$1" = "--terse" ]; then printf \'wlan0:disconnected\\n\'; fi\n'
                    "exit 0\n",
                ),
                ("journalctl", "#!/bin/sh\nexit 0\n"),
                ("sync", "#!/bin/sh\nexit 0\n"),
                (
                    "iw",
                    "#!/bin/sh\n"
                    f'if [ "$3" = "info" ]; then cat {str(iw_info_file)!r}; fi\n'
                    "exit 0\n",
                ),
                (
                    "systemctl",
                    "#!/bin/sh\n"
                    f'if [ "$1" = "restart" ]; then\n'
                    f"    cat {str(tmp / 'post_mode.txt')!r} > {str(mode_file)!r}\n"
                    "    exit 0\n"
                    "fi\n"
                    'if [ "$1" = "reboot" ]; then\n'
                    f"    printf 'rebooted\\n' > {str(reboot_marker)!r}\n"
                    "    exit 0\n"
                    "fi\n"
                    "exit 0\n",
                ),
            ):
                helper = bin_dir / name
                helper.write_text(script_body, encoding="utf-8")
                helper.chmod(0o755)

            env = {
                **os.environ,
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
                "WIFI_INTERFACE": "wlan0",
                "WIFI_GATEWAY": "192.0.2.1",
                "WIFI_FAILURE_THRESHOLD": "1",
                "WIFI_RELOAD_TIMEOUT_SECONDS": "2",
                "WIFI_RECOVERY_COOLDOWN_SECONDS": "0",
                "WIFI_REBOOT_ON_RECOVERY_FAILURE": "1",
                "STATE_DIRECTORY": str(tmp / "state"),
                "RUNTIME_DIRECTORY": str(tmp / "run"),
                "WIFI_SYS_CLASS_NET": str(tmp / "sys_net"),
                "MIRO_EGO_COMMAND": str(fake_miro),
                "MIRO_EGO_NETWORK_OPERATION_LOCK_PATH": str(net_lock),
                "MIRO_EGO_MAINTENANCE_LOCK": str(maint_lock),
            }

            # Case 1: `defer` WITHOUT `type AP` must fail (`rc=1`), NOT claim convergence!
            (tmp / "post_mode.txt").write_text("defer\n", encoding="utf-8")
            proc_fail = subprocess.run(
                ["/bin/sh", str(watchdog_script), "recover"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_fail.returncode, 1)
            self.assertIn("not broadcasting an AP", proc_fail.stdout)
            self.assertNotIn("converged to active rescue AP", proc_fail.stdout)

            # Case 2: `wifi-client` (returned when no AP is active) triggers automatic reboot!
            mode_file.write_text("wifi-client\n", encoding="utf-8")
            (tmp / "post_mode.txt").write_text("wifi-client\n", encoding="utf-8")
            proc_rb = subprocess.run(
                ["/bin/sh", str(watchdog_script), "recover"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_rb.returncode, 1)
            self.assertTrue(reboot_marker.exists())

    def test_compose_records_trusted_public_key_and_auto_flash_checks_output_disk(self) -> None:
        import types

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        custom_seed = hashlib.sha256(b"custom-compose-seed-030").digest()
        custom_pub_hex = (
            Ed25519PrivateKey.from_private_bytes(custom_seed)
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            .hex()
        )

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            base_img = root / "vendor.img"
            with base_img.open("wb") as dst:
                dst.write(vendor_mbr())
                dst.truncate(532480 * 512)
            base_sha = disks.sha256_file(base_img)
            bundle = make_native_bundle(root / "bundle.tar", signing_seed=custom_seed)
            bundle_sha = disks.sha256_file(bundle)
            profile = factory_profile(board="a" * 64)
            output = root / "composed.img"
            exfat_deb = root / partition_layout.EXFATPROGS_PACKAGE
            logrotate_deb = root / partition_layout.LOGROTATE_PACKAGE
            exfat_deb.write_bytes(b"exfat")
            logrotate_deb.write_bytes(b"logrotate")

            fat_files: dict[str, bytes] = {}

            class FakePyFatFS:
                def __init__(self, *_a: object, **_kw: object) -> None:
                    pass

                def __enter__(self):
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

                def readtext(self, path: str) -> str:
                    if path == "/hobot_config.sh":
                        return "#!/bin/bash -e\nexit 0\n"
                    raise FileNotFoundError(path)

                def exists(self, path: str) -> bool:
                    return path in fat_files

                def makedir(self, _path: str) -> None:
                    return None

                def writebytes(self, path: str, data: bytes) -> None:
                    fat_files[path] = data

                def writetext(self, path: str, text: str) -> None:
                    fat_files[path] = text.encode("utf-8")

                def openbin(self, path: str, _mode: str = "r") -> io.BytesIO:
                    buf = io.BytesIO()
                    orig_close = buf.close

                    def save_on_close() -> None:
                        fat_files[path] = buf.getvalue()
                        orig_close()

                    buf.close = save_on_close  # type: ignore[method-assign]
                    return buf

            fake_pyfatfs = types.ModuleType("pyfatfs")
            fake_pyfatfs_sub = types.ModuleType("pyfatfs.PyFatFS")
            fake_pyfatfs_sub.PyFatFS = FakePyFatFS  # type: ignore[attr-defined]
            fake_pyfatfs.PyFatFS = fake_pyfatfs_sub  # type: ignore[attr-defined]

            with (
                patch.dict(
                    sys.modules,
                    {"pyfatfs": fake_pyfatfs, "pyfatfs.PyFatFS": fake_pyfatfs_sub},
                ),
                patch.dict(
                    os.environ,
                    {"MIRO_EGO_RELEASE_PUBLIC_KEY_HEX": custom_pub_hex.upper()},
                ),
                patch.object(
                    partition_layout, "prepare_tools", side_effect=[exfat_deb, logrotate_deb]
                ),
            ):
                provision.compose(
                    base_img,
                    base_sha,
                    bundle,
                    bundle_sha,
                    profile,
                    output,
                    card_bytes=64 * 1024**3,
                )

            manifest = json.loads(fat_files["/miro-ego/manifest.json"])
            self.assertEqual(manifest["bundle"]["trusted_public_key_hex"], custom_pub_hex)

            # auto-flash must check output path safety before compose() runs.
            fake_disk = disks.Disk("/dev/sdb", 64 * 1024**3, "SER", "SD Card")
            with (
                patch.object(disks, "select", return_value=fake_disk),
                patch.object(
                    disks,
                    "check_path_not_on_disk",
                    side_effect=RuntimeError("Output image cannot be stored on target disk"),
                ) as check_mock,
                patch.object(provision, "compose") as compose_mock,
                self.assertRaisesRegex(RuntimeError, "target disk"),
            ):
                recover.main(
                    [
                        "auto-flash",
                        "--image",
                        str(base_img),
                        "--sha256",
                        base_sha,
                        "--bundle",
                        str(bundle),
                        "--bundle-sha256",
                        bundle_sha,
                        "--profile",
                        str(root / "unused.mer"),
                        "--output",
                        str(root / "never-composed.img"),
                        "--disk",
                        "/dev/sdb",
                    ]
                )
            check_mock.assert_called_once()
            compose_mock.assert_not_called()

    def test_deploy_units_sockets_tmpfiles_and_shell_scripts_r3_hardening(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        deploy_dir = repo_root / "deploy" / "miro-ego"

        deploy_svc = (deploy_dir / "miro-ego-deploy.service").read_text(encoding="utf-8")
        for line in (
            (
                "After=local-fs.target systemd-tmpfiles-setup.service "
                "miro-ego-recover.service miro-ego-data-volume.service miro-ego-deploy.socket"
            ),
            "NoNewPrivileges=yes",
            "PrivateDevices=yes",
            "PrivateTmp=yes",
            "ProtectKernelTunables=no",
            (
                "ReadOnlyPaths=/proc/sys -/proc/sysrq-trigger -/proc/latency_stats "
                "-/proc/acpi -/proc/timer_stats -/proc/fs -/proc/irq"
            ),
            "ProtectKernelModules=yes",
            "ProtectControlGroups=yes",
            "ProtectClock=yes",
            "LockPersonality=yes",
            "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6",
            (
                "CapabilityBoundingSet=CAP_CHOWN CAP_FOWNER "
                "CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FSETID"
            ),
            "AmbientCapabilities=",
        ):
            self.assertIn(line, deploy_svc)
        for forbidden in (
            "ProtectKernelTunables=yes",
            "RestrictSUIDSGID=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "ReadWritePaths=-/data/updates",
        ):
            self.assertNotIn(f"\n{forbidden}", deploy_svc)

        btn_svc = (deploy_dir / "miro-ego-button.service").read_text(encoding="utf-8")
        self.assertIn("ProtectSystem=strict", btn_svc)
        self.assertIn("ReadOnlyPaths=/sys", btn_svc)
        self.assertNotIn("ReadWritePaths=-/sys/class/leds", btn_svc)

        data_vol_svc = (deploy_dir / "miro-ego-data-volume.service").read_text(encoding="utf-8")
        for line in (
            "LimitCORE=0",
            "NoNewPrivileges=yes",
            "ProtectHostname=yes",
            "LockPersonality=yes",
            "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
        ):
            self.assertIn(line, data_vol_svc)
        for forbidden in (
            "PrivateTmp=yes",
            "ProtectHome=yes",
            "ProtectKernelModules=yes",
            "ProtectControlGroups=yes",
            "ProtectKernelLogs=yes",
            "ProtectSystem=",
        ):
            self.assertNotIn(f"\n{forbidden}", data_vol_svc)

        login_script = (deploy_dir / "miro-ego-device-login").read_text(encoding="utf-8")
        self.assertNotIn("$6$", login_script)
        self.assertNotIn("chpasswd", login_script)
        self.assertIn("MIRO_EGO_DEVICE_LOGIN_AUTHORIZED_KEYS_FILE", login_script)

        tmpfiles = (deploy_dir / "miro-ego.tmpfiles").read_text(encoding="utf-8")
        self.assertIn("d /data - - - -", tmpfiles)
        self.assertNotIn("d /data 0755 root root -", tmpfiles)
        self.assertIn("d /var/lib/miro-ego-deploy 0750 root root -", tmpfiles)

        for sock_name in ("miro-ego-deploy.socket", "miro-ego-network.socket"):
            sock_text = (deploy_dir / sock_name).read_text(encoding="utf-8")
            self.assertIn("SocketUser=root", sock_text)
            self.assertIn("SocketGroup=miro-ego", sock_text)
            self.assertIn("SocketMode=0660", sock_text)

        idle_fstrim = (deploy_dir / "miro-ego-idle-fstrim").read_text(encoding="utf-8")
        self.assertNotIn('fstrim --verbose --quiet-unsupported "$DATA"', idle_fstrim)
        self.assertIn("fstrim --listed-in /etc/fstab:/proc/self/mountinfo", idle_fstrim)

        watchdog = (deploy_dir / "miro-ego-wifi-watchdog").read_text(encoding="utf-8")
        self.assertNotIn("logger -t", watchdog)
        self.assertIn("/^default via / {print $3; exit}", watchdog)

        data_vol = (deploy_dir / "miro-ego-data-volume").read_text(encoding="utf-8")
        self.assertIn("/etc/default/miro-ego-data-volume", data_vol)
        for req_opt in (
            '"uid=$capture_uid"',
            '"gid=$capture_gid"',
            '"nosuid"',
            '"nodev"',
            '"noexec"',
        ):
            self.assertIn(req_opt, data_vol)

        # miro-ego-device-login skips usermod when shell is already /bin/bash.
        if os.name == "posix":
            with tempfile.TemporaryDirectory() as folder:
                bin_dir = Path(folder)
                usermod_log = bin_dir / "usermod.log"
                (bin_dir / "getent").write_text(
                    "#!/bin/sh\nprintf 'MiroEgo:x:1001:1001::/home/MiroEgo:/bin/bash\\n'\n",
                    encoding="utf-8",
                )
                (bin_dir / "usermod").write_text(
                    f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> {str(usermod_log)!r}\n",
                    encoding="utf-8",
                )
                (bin_dir / "getent").chmod(0o755)
                (bin_dir / "usermod").chmod(0o755)
                subprocess.run(
                    ["/bin/sh", str(deploy_dir / "miro-ego-device-login")],
                    env={**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"},
                    check=True,
                )
                self.assertFalse(usermod_log.exists())

    def test_device_tls_probe_pins_cert_and_rejects_rogue_server_without_leaking_bearer(
        self,
    ) -> None:
        # REL-08: Verify real TLS cert pinning; rogue local server must never receive Bearer token.
        import socket
        import ssl
        import threading

        from miro_ego_host.tests.fixtures import make_self_signed_tls_pem

        self.assertNotIn("_create_unverified_context", Path(device.__file__).read_text("utf-8"))

        good_cert, good_key = make_self_signed_tls_pem("miro-ego-good.local")
        rogue_cert, rogue_key = make_self_signed_tls_pem("miro-ego-rogue.local")

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            etc_dir = root / "etc" / "miro-ego"
            etc_dir.mkdir(parents=True)
            (etc_dir / "tls.crt").write_bytes(good_cert)
            (etc_dir / "tls.key").write_bytes(good_key)
            (etc_dir / "bearer.token").write_text("top-secret-bearer\n", encoding="utf-8")
            rogue_crt_path = root / "rogue.crt"
            rogue_key_path = root / "rogue.key"
            rogue_crt_path.write_bytes(rogue_cert)
            rogue_key_path.write_bytes(rogue_key)

            def run_one_shot_https_server(
                cert_file: Path, key_file: Path, body: bytes
            ) -> tuple[int, list[bytes], threading.Thread]:
                sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                sctx.load_cert_chain(str(cert_file), str(key_file))
                srv = socket.socket()
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("127.0.0.1", 0))
                srv.listen(1)
                srv.settimeout(5.0)
                port = srv.getsockname()[1]
                received: list[bytes] = []

                def serve() -> None:
                    try:
                        conn, _ = srv.accept()
                        with conn:
                            conn.settimeout(2.0)
                            with sctx.wrap_socket(conn, server_side=True) as tls:
                                data = tls.recv(4096)
                                received.append(data)
                                resp = (
                                    b"HTTP/1.1 200 OK\r\n"
                                    b"Content-Type: application/json\r\n"
                                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                                    + b"Connection: close\r\n\r\n"
                                    + body
                                )
                                tls.sendall(resp)
                    except OSError:
                        pass
                    finally:
                        srv.close()

                t = threading.Thread(target=serve, daemon=True)
                t.start()
                return port, received, t

            def rooted(*parts: str) -> Path:
                return root / Path(*parts).relative_to("/")

            # 1. Rogue TLS server is rejected during handshake and NEVER receives the Bearer token.
            rogue_port, rogue_rx, rogue_thread = run_one_shot_https_server(
                rogue_crt_path, rogue_key_path, b'{"snapshot":{"device_state":"idle"}}'
            )
            cfg_rogue = {
                "storage": {"mountpoint": str(root / "data")},
                "listen": {"host": "127.0.0.1", "port": rogue_port},
                "security": {
                    "profile": "customer",
                    "tls_certificate_file": "/etc/miro-ego/tls.crt",
                    "bearer_token_file": "/etc/miro-ego/bearer.token",
                },
            }
            with patch.object(device, "Path", side_effect=rooted):
                device._probe_live_capture_idle(cfg_rogue)
            rogue_thread.join(timeout=3.0)
            self.assertEqual(b"".join(rogue_rx), b"")

            # 2. Legitimate pinned server succeeds, receives Bearer, and blocks active recording.
            good_port, good_rx, good_thread = run_one_shot_https_server(
                etc_dir / "tls.crt",
                etc_dir / "tls.key",
                b'{"snapshot":{"device_state":"recording"}}',
            )
            cfg_good = {
                **cfg_rogue,
                "listen": {"host": "127.0.0.1", "port": good_port},
            }
            with (
                patch.object(device, "Path", side_effect=rooted),
                self.assertRaisesRegex(RuntimeError, "idle without active capture"),
            ):
                device._probe_live_capture_idle(cfg_good)
            good_thread.join(timeout=3.0)
            self.assertIn(b"Authorization: Bearer top-secret-bearer", b"".join(good_rx))

    @unittest.skipUnless(os.name == "posix", "POSIX file/dir modes required")
    def test_device_network_conf_and_miro_ego_conf_permissions_are_strict(self) -> None:
        # R2-REL-08: NM/netplan .conf files must be 0600 inside 0700 dirs; non-allowlisted
        # etc/miro-ego/* files (credentials.conf, device-login.env) stay 0600 root:root,
        # while only explicitly allowlisted service files get 0640 root:miro-ego; local probe
        # bypasses env HTTP(S) proxies and refuses redirects.
        import http.server
        import socketserver
        import threading

        profile = factory_profile(
            board="a" * 64,
            extra_files={
                "etc/NetworkManager/system-connections/office.conf": (
                    b"[wifi-security]\npsk=secret\n"
                ),
                "etc/netplan/01-wifi.conf": b"network:\n  version: 2\n",
                "etc/miro-ego/credentials.conf": b"secret=1\n",
                "etc/miro-ego/device-login.env": b"SECRET_ENV=1\n",
            },
        )
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            chowned: dict[str, tuple[int, int]] = {}

            def rooted(*parts: str) -> Path:
                return root / Path(*parts).relative_to("/")

            def fake_fchown(fd: int, uid: int, gid: int) -> None:
                resolved = Path(os.readlink(f"/proc/self/fd/{fd}")).resolve()
                chowned[resolved.relative_to(root.resolve()).as_posix()] = (uid, gid)

            with (
                patch.object(device, "Path", side_effect=rooted),
                patch.object(device.os, "fchown", side_effect=fake_fchown, create=True),
            ):
                device.write_files(device.validate(profile), service_ids=(997, 998))

            self.assertEqual(
                (root / "etc/NetworkManager/system-connections").stat().st_mode & 0o777, 0o700
            )
            self.assertEqual(
                (root / "etc/NetworkManager/system-connections/office.conf").stat().st_mode & 0o777,
                0o600,
            )
            self.assertEqual((root / "etc/netplan").stat().st_mode & 0o777, 0o700)
            self.assertEqual((root / "etc/netplan/01-wifi.conf").stat().st_mode & 0o777, 0o600)
            self.assertEqual((root / "etc/miro-ego/credentials.conf").stat().st_mode & 0o777, 0o600)
            self.assertEqual((root / "etc/miro-ego/device-login.env").stat().st_mode & 0o777, 0o600)
            self.assertEqual((root / "etc/miro-ego/device.json").stat().st_mode & 0o777, 0o640)
            self.assertEqual(chowned["etc/miro-ego/credentials.conf"], (0, 0))
            self.assertEqual(chowned["etc/miro-ego/device-login.env"], (0, 0))
            self.assertEqual(chowned["etc/miro-ego/device.json"], (0, 998))

            # Verify _probe_live_capture_idle bypasses http_proxy and refuses 302 redirects.
            proxy_hits: list[str] = []

            class ProxyTrap(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:  # noqa: N802
                    proxy_hits.append(self.path)
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"snapshot":{"device_state":"idle"}}')

                def log_message(self, *_a: object) -> None:
                    return None

            class LocalRecordingHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:  # noqa: N802
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"snapshot":{"device_state":"recording"}}')

                def log_message(self, *_a: object) -> None:
                    return None

            with (
                socketserver.TCPServer(("127.0.0.1", 0), ProxyTrap) as proxy_srv,
                socketserver.TCPServer(("127.0.0.1", 0), LocalRecordingHandler) as local_srv,
            ):
                p_port = proxy_srv.server_address[1]
                l_port = local_srv.server_address[1]
                t_proxy = threading.Thread(target=proxy_srv.serve_forever, daemon=True)
                t_local = threading.Thread(target=local_srv.handle_request, daemon=True)
                t_proxy.start()
                t_local.start()
                try:
                    with (
                        patch.dict(
                            os.environ,
                            {
                                "http_proxy": f"http://127.0.0.1:{p_port}",
                                "HTTP_PROXY": f"http://127.0.0.1:{p_port}",
                            },
                        ),
                        self.assertRaisesRegex(RuntimeError, "idle without active capture"),
                    ):
                        device._probe_live_capture_idle(
                            {
                                "storage": {"mountpoint": str(root / "data")},
                                "listen": {"host": "127.0.0.1", "port": l_port},
                            }
                        )
                finally:
                    proxy_srv.shutdown()
                    t_local.join(timeout=2.0)
                    t_proxy.join(timeout=2.0)
            self.assertEqual(proxy_hits, [])

            # Redirect handler must refuse 302 redirects cleanly.
            import urllib.error
            import urllib.request

            redir_handler = device._NoRedirectHandler()
            with self.assertRaisesRegex(urllib.error.URLError, "Refusing redirect"):
                redir_handler.redirect_request(
                    urllib.request.Request("http://127.0.0.1:8080/api/v1/capture/status"),
                    None,
                    302,
                    "Found",
                    {},
                    "http://evil.example/steal",
                )

    @unittest.skipUnless(os.name == "posix", "POSIX symlink/mode checks for remote INSTALL")
    def test_remote_install_script_verifies_helper_sha256_and_rejects_symlinks(self) -> None:
        # REL-18: recover.INSTALL must reject symlinks and tampered helper scripts via SHA-256.
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            persistent = tmp / "var_lib_miro_ego_factory"
            stage_ok = tmp / "miro-ego-factory-good"
            stage_ok.mkdir(mode=0o700)
            bundle = make_native_bundle(stage_ok / "bundle.tar")
            helper = stage_ok / "device.py"
            helper.write_text("# trusted helper\n", encoding="utf-8")
            hashes = {
                "bundle.tar": disks.sha256_file(bundle),
                "device.py": disks.sha256_file(helper),
            }
            patched_install = recover.INSTALL.replace(
                "pathlib.Path('/var/lib/miro-ego-factory')",
                f"pathlib.Path({str(persistent)!r})",
            )

            proc_ok = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    patched_install,
                    str(stage_ok),
                    hashes["bundle.tar"],
                    json.dumps(hashes),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            res = json.loads(proc_ok.stdout)
            target = Path(res["root"])
            self.assertTrue((target / "device.py").is_file())
            self.assertEqual((target / "device.py").stat().st_mode & 0o777, 0o600)
            self.assertFalse(stage_ok.exists())

            # Symlinked helper script must be rejected (O_NOFOLLOW).
            stage_sym = tmp / "miro-ego-factory-sym"
            stage_sym.mkdir(mode=0o700)
            make_native_bundle(stage_sym / "bundle.tar")
            outside = tmp / "outside.py"
            outside.write_text("# outside\n", encoding="utf-8")
            (stage_sym / "device.py").symlink_to(outside)
            sym_hashes = {
                "bundle.tar": disks.sha256_file(stage_sym / "bundle.tar"),
                "device.py": disks.sha256_file(outside),
            }
            proc_sym = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    patched_install,
                    str(stage_sym),
                    sym_hashes["bundle.tar"],
                    json.dumps(sym_hashes),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_sym.returncode, 0)

            # Tampered helper script digest must be rejected.
            stage_bad = tmp / "miro-ego-factory-tampered"
            stage_bad.mkdir(mode=0o700)
            make_native_bundle(stage_bad / "bundle.tar")
            (stage_bad / "device.py").write_text("# tampered\n", encoding="utf-8")
            bad_hashes = {
                "bundle.tar": disks.sha256_file(stage_bad / "bundle.tar"),
                "device.py": "0" * 64,
            }
            proc_bad = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    patched_install,
                    str(stage_bad),
                    bad_hashes["bundle.tar"],
                    json.dumps(bad_hashes),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_bad.returncode, 0)
            self.assertIn("digest mismatch", proc_bad.stderr)

    def test_compose_fuses_base_sha256_into_copy_image_and_skips_redundant_budget_read(
        self,
    ) -> None:
        # REL-22: compose() hashes base image while copying and skips copy_budget when room exists.
        import types

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            base_img = root / "vendor.img"
            tail_payload = b"EXT4-TAIL-DATA!" * 16384  # 240 KiB beyond p1 head_end
            with base_img.open("wb") as dst:
                dst.write(vendor_mbr())
                dst.seek(532480 * 512)
                dst.write(tail_payload)
            base_sha = disks.sha256_file(base_img)
            bundle = make_native_bundle(root / "bundle.tar")
            bundle_sha = disks.sha256_file(bundle)
            profile = factory_profile(board="a" * 64)
            exfat_deb = root / partition_layout.EXFATPROGS_PACKAGE
            logrotate_deb = root / partition_layout.LOGROTATE_PACKAGE
            exfat_deb.write_bytes(b"exfat")
            logrotate_deb.write_bytes(b"logrotate")

            class FakePyFatFS:
                def __init__(self, *_a: object, **_kw: object) -> None:
                    self._files: dict[str, bytes] = {}

                def __enter__(self):
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

                def readtext(self, path: str) -> str:
                    if path == "/hobot_config.sh":
                        return "#!/bin/bash -e\nexit 0\n"
                    raise FileNotFoundError(path)

                def exists(self, path: str) -> bool:
                    return path in self._files

                def makedir(self, _path: str) -> None:
                    return None

                def writebytes(self, path: str, data: bytes) -> None:
                    self._files[path] = data

                def writetext(self, path: str, text: str) -> None:
                    self._files[path] = text.encode("utf-8")

                def openbin(self, _path: str, _mode: str = "r") -> io.BytesIO:
                    return io.BytesIO()

            fake_pyfatfs = types.ModuleType("pyfatfs")
            fake_pyfatfs_sub = types.ModuleType("pyfatfs.PyFatFS")
            fake_pyfatfs_sub.PyFatFS = FakePyFatFS  # type: ignore[attr-defined]
            fake_pyfatfs.PyFatFS = fake_pyfatfs_sub  # type: ignore[attr-defined]

            hashed_paths: list[Path] = []
            orig_sha256 = disks.sha256_file

            def spy_sha256(p: str | Path, **kw: object) -> str:
                hashed_paths.append(Path(p))
                return orig_sha256(p, **kw)  # type: ignore[arg-type]

            output_ok = root / "composed-ok.img"
            with (
                patch.dict(
                    sys.modules,
                    {"pyfatfs": fake_pyfatfs, "pyfatfs.PyFatFS": fake_pyfatfs_sub},
                ),
                patch.object(
                    partition_layout, "prepare_tools", side_effect=[exfat_deb, logrotate_deb]
                ),
                patch.object(
                    provision,
                    "copy_budget",
                    side_effect=AssertionError(
                        "copy_budget should be skipped when free space suffices"
                    ),
                ),
                patch.object(disks, "sha256_file", side_effect=spy_sha256),
            ):
                receipt = provision.compose(
                    base_img,
                    base_sha,
                    bundle,
                    bundle_sha,
                    profile,
                    output_ok,
                    card_bytes=64 * 1024**3,
                    allow_dev_signing_key=True,
                )
            # R2-REL-17: Neither base_img nor output_ok is re-read via disks.sha256_file!
            self.assertNotIn(base_img, hashed_paths)
            self.assertNotIn(output_ok, hashed_paths)
            self.assertEqual(receipt["sha256"], orig_sha256(output_ok))

            # Bad base_sha still fails closed and cleans up output file.
            output_bad = root / "composed-bad.img"
            with (
                patch.dict(
                    sys.modules,
                    {"pyfatfs": fake_pyfatfs, "pyfatfs.PyFatFS": fake_pyfatfs_sub},
                ),
                patch.object(
                    partition_layout, "prepare_tools", side_effect=[exfat_deb, logrotate_deb]
                ),
                self.assertRaisesRegex(RuntimeError, "digest mismatch"),
            ):
                provision.compose(
                    base_img,
                    "0" * 64,
                    bundle,
                    bundle_sha,
                    profile,
                    output_bad,
                    card_bytes=64 * 1024**3,
                    allow_dev_signing_key=True,
                )
            self.assertFalse(output_bad.exists())

    def test_r2_ustar_prevalidation_rejects_pax_and_gnu_in_provision_and_remote_install(
        self,
    ) -> None:
        # R2-REL-06 & R2-REL-12: Both provision.require_native_bundle and recover.INSTALL reject
        # PAX x/g & GNU L/K headers before tarfile.open, and recover.INSTALL removes persistent
        # target dir on any failure!
        def _ustar_hdr(name: bytes, size: int, typeflag: bytes) -> bytes:
            hdr = bytearray(512)
            hdr[0 : len(name)] = name
            hdr[100:108] = b"0000644\x00"
            hdr[108:116] = b"0000000\x00"
            hdr[116:124] = b"0000000\x00"
            hdr[124:136] = f"{size:011o}\x00".encode("ascii")
            hdr[136:148] = b"00000000000\x00"
            hdr[148:156] = b"        "
            hdr[156:157] = typeflag
            hdr[257:263] = b"ustar\x00"
            hdr[263:265] = b"00"
            chksum = sum(hdr)
            hdr[148:156] = f"{chksum:06o}\x00 ".encode("ascii")
            return bytes(hdr)

        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            cases = (
                ("pax-x", _ustar_hdr(b"PaxHeader", 50 * 1024 * 1024, b"x") + b"\x00" * 1024),
                ("pax-g-stack", _ustar_hdr(b"pax_global_header", 0, b"g") * 5000 + b"\x00" * 1024),
                ("gnu-L", _ustar_hdr(b"././@LongLink", 512, b"L") + b"a" * 512 + b"\x00" * 1024),
                ("gnu-K", _ustar_hdr(b"././@LongLink", 512, b"K") + b"b" * 512 + b"\x00" * 1024),
            )
            for label, payload in cases:
                tar_path = tmp / f"{label}.tar"
                tar_path.write_bytes(payload)
                with self.assertRaisesRegex(RuntimeError, "PAX/GNU", msg=label):
                    provision.require_native_bundle(tar_path, allow_dev_signing_key=True)

            # recover.INSTALL rejects PAX bundle and cleans up persistent target dir (R2-REL-12).
            persistent = tmp / "var_lib_miro_ego_factory"
            patched_install = recover.INSTALL.replace(
                "pathlib.Path('/var/lib/miro-ego-factory')",
                f"pathlib.Path({str(persistent)!r})",
            )
            stage_pax = tmp / "miro-ego-factory-paxbad"
            stage_pax.mkdir(mode=0o700)
            pax_bundle = stage_pax / "bundle.tar"
            pax_bundle.write_bytes(cases[0][1])
            pax_sha = disks.sha256_file(pax_bundle)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    patched_install,
                    str(stage_pax),
                    pax_sha,
                    json.dumps({"bundle.tar": pax_sha}),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("PAX/GNU", proc.stderr)
            self.assertFalse((persistent / "miro-ego-factory-paxbad").exists())

    def test_r2_recover_wizard_public_key_and_ssh_concurrent_drain_no_deadlock(self) -> None:
        # R2-REL-07: Interactive wizard options 4 & 5 populate --trusted-public-key-hex from
        # firmware.json, MIRO_EGO_RELEASE_PUBLIC_KEY_HEX, or user prompt!
        pub_from_json = "11" * 32
        pub_from_env = "22" * 32
        pub_from_prompt = "33" * 32

        with tempfile.TemporaryDirectory() as folder:
            fake_mod_dir = Path(folder)
            fake_recover_file = fake_mod_dir / "recover.py"
            fake_recover_file.write_text("", encoding="utf-8")

            # (a) Option 4 with firmware.json containing public_key_hex
            (fake_mod_dir / "bundle.tar").write_bytes(b"tar")
            (fake_mod_dir / "firmware.json").write_text(
                json.dumps({"sha256": "a" * 64, "public_key_hex": pub_from_json}),
                encoding="utf-8",
            )
            cleaned_env = dict(os.environ)
            cleaned_env.pop("MIRO_EGO_RELEASE_PUBLIC_KEY_HEX", None)
            with (
                patch.object(recover, "__file__", str(fake_recover_file)),
                patch.dict(os.environ, cleaned_env, clear=True),
                patch("builtins.input", side_effect=["4", "192.168.1.10", "", "/tmp/p.mer"]),
            ):
                args4 = recover.wizard()
            parsed4 = recover.parser().parse_args(args4)
            self.assertEqual(parsed4.action, "restore")
            self.assertEqual(parsed4.trusted_public_key_hex, pub_from_json)

            # (b) Option 5 with firmware.json lacking public_key_hex -> falls back to env var
            (fake_mod_dir / "firmware.json").write_text(
                json.dumps({"sha256": "b" * 64}), encoding="utf-8"
            )
            with (
                patch.object(recover, "__file__", str(fake_recover_file)),
                patch.dict(os.environ, {"MIRO_EGO_RELEASE_PUBLIC_KEY_HEX": pub_from_env}),
                patch.object(disks, "discover", return_value=[]),
                patch(
                    "builtins.input",
                    side_effect=[
                        "5",
                        "/dev/sdb",
                        "/tmp/p.mer",
                        "/tmp/out.img",
                        "/tmp/base.img",
                        "c" * 64,
                    ],
                ),
            ):
                args5_env = recover.wizard()
            parsed5_env = recover.parser().parse_args(args5_env)
            self.assertEqual(parsed5_env.action, "auto-flash")
            self.assertEqual(parsed5_env.trusted_public_key_hex, pub_from_env)

            # (c) Option 5 without firmware.json or env var -> prompts interactively for pubkey!
            (fake_mod_dir / "firmware.json").unlink()
            with (
                patch.object(recover, "__file__", str(fake_recover_file)),
                patch.dict(os.environ, cleaned_env, clear=True),
                patch.object(disks, "discover", return_value=[]),
                patch(
                    "builtins.input",
                    side_effect=[
                        "5",
                        "/dev/sdb",
                        "/tmp/p.mer",
                        "/tmp/out.img",
                        "/tmp/base.img",
                        "c" * 64,
                        "/tmp/bundle.tar",
                        "d" * 64,
                        pub_from_prompt,
                    ],
                ),
            ):
                args5_prompt = recover.wizard()
            parsed5_prompt = recover.parser().parse_args(args5_prompt)
            self.assertEqual(parsed5_prompt.trusted_public_key_hex, pub_from_prompt)

        # R2-REL-12: _drain_ssh_channel concurrently drains stdout + stderr without deadlock
        # and enforces incremental byte limits.
        class MockParamikoChannel:
            def __init__(self, out_chunks: list[bytes], err_chunks: list[bytes], rc: int = 0):
                self._out = list(out_chunks)
                self._err = list(err_chunks)
                self._rc = rc
                self._stdout_blocked_until_stderr_drained = True

            def recv_ready(self) -> bool:
                # Simulates a remote child blocked writing stderr before it can write more stdout!
                if self._stdout_blocked_until_stderr_drained and self._err:
                    return False
                return bool(self._out)

            def recv_stderr_ready(self) -> bool:
                return bool(self._err)

            def recv(self, _n: int) -> bytes:
                return self._out.pop(0) if self._out else b""

            def recv_stderr(self, _n: int) -> bytes:
                chunk = self._err.pop(0) if self._err else b""
                if not self._err:
                    self._stdout_blocked_until_stderr_drained = False
                return chunk

            def exit_status_ready(self) -> bool:
                return not self._out and not self._err

            def recv_exit_status(self) -> int:
                return self._rc

        class MockStream:
            def __init__(self, ch: MockParamikoChannel) -> None:
                self.channel = ch

        ch_ok = MockParamikoChannel([b"OUT1", b"OUT2"], [b"ERR" * 10000, b"ERR2"], rc=0)
        out_b, err_b, rc = recover._drain_ssh_channel(
            MockStream(ch_ok), MockStream(ch_ok), max_stdout=1024, max_stderr=65536, timeout=5.0
        )
        self.assertEqual(out_b, b"OUT1OUT2")
        self.assertEqual(err_b, b"ERR" * 10000 + b"ERR2")
        self.assertEqual(rc, 0)

        ch_oversize = MockParamikoChannel([b"x" * 200], [], rc=0)
        with self.assertRaisesRegex(RuntimeError, "Unexpected remote response size"):
            recover._drain_ssh_channel(
                MockStream(ch_oversize),
                MockStream(ch_oversize),
                max_stdout=100,
                max_stderr=100,
                timeout=5.0,
            )

    def test_r2_prepare_image_chunk_retries_and_single_pass_extraction(self) -> None:
        # R2-REL-17: Chunk download retries transient URLError/503; single-pass verify+extract
        # works with both xz (if available) and stdlib lzma fallback, reading archive once and
        # unlinking partial output on mismatch.
        import lzma
        import urllib.error

        raw = b"RDK-OS-SINGLE-PASS-TEST!" * 4096
        compressed = lzma.compress(raw)
        comp_md5 = hashlib.md5(compressed).hexdigest()
        comp_sha = hashlib.sha256(compressed).hexdigest()
        raw_sha = hashlib.sha256(raw).hexdigest()

        # 1. Chunked download retry recovers from transient 503 + URLError inside prepare().
        attempts = [0]

        class FakeChunkResp:
            def __init__(self, body: bytes, content_range: str) -> None:
                self._buf = io.BytesIO(body)
                self.status = 206
                self.headers = {"Content-Range": content_range}

            def __enter__(self):
                return self

            def __exit__(self, *_a: object) -> None:
                return None

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

        def flaky_urlopen(req: object, *, timeout: int = 120) -> FakeChunkResp:
            attempts[0] += 1
            if attempts[0] == 1:
                raise urllib.error.HTTPError(
                    getattr(req, "full_url", ""),
                    503,
                    "Busy",
                    {},
                    None,  # type: ignore[arg-type]
                )
            if attempts[0] == 2:
                raise urllib.error.URLError("transient reset")
            rng = req.get_header("Range")  # type: ignore[attr-defined]
            start_s, end_s = rng.removeprefix("bytes=").split("-")
            start_i, end_i = int(start_s), int(end_s)
            return FakeChunkResp(
                compressed[start_i : end_i + 1],
                f"bytes {start_i}-{end_i}/{len(compressed)}",
            )

        with tempfile.TemporaryDirectory() as folder:
            dl_root = Path(folder)
            with (
                patch.object(prepare_image, "ARCHIVE_BYTES", len(compressed)),
                patch.object(prepare_image, "MD5", comp_md5),
                patch.object(prepare_image, "_urlopen_https", side_effect=flaky_urlopen),
                patch.object(prepare_image.time, "sleep"),
            ):
                prepare_image.prepare(dl_root, expected_sha256=comp_sha)
            self.assertEqual((dl_root / prepare_image.NAME).read_bytes(), compressed)
            self.assertGreaterEqual(attempts[0], 3)
            dl_manifest = json.loads((dl_root / "image.json").read_bytes())
            self.assertEqual(dl_manifest["sha256"], raw_sha)
            self.assertEqual(dl_manifest["archive_sha256"], comp_sha)

        # 2. Pre-extract authentication works under pure-Python lzma fallback on a single fd open.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            archive = root / prepare_image.NAME
            archive.write_bytes(compressed)
            open_counts = [0]
            orig_os_open = os.open

            def counting_os_open(path: object, *a: object, **kw: object):
                if Path(str(path)) == archive:
                    open_counts[0] += 1
                return orig_os_open(path, *a, **kw)  # type: ignore[arg-type]

            with (
                patch.object(prepare_image, "ARCHIVE_BYTES", len(compressed)),
                patch.object(prepare_image, "MD5", comp_md5),
                patch.object(prepare_image.shutil, "which", return_value=None),
                patch.object(prepare_image.os, "open", side_effect=counting_os_open),
            ):
                prepare_image.prepare(root, expected_sha256=comp_sha)

            # Archive was opened strictly ONCE (verify + rewind + extract on same pinned fd).
            self.assertEqual(open_counts[0], 1)
            manifest = json.loads((root / "image.json").read_bytes())
            self.assertEqual(manifest["sha256"], raw_sha)
            self.assertEqual(manifest["archive_sha256"], comp_sha)

        # 3. REL-04: Mismatched archive size or SHA-256 aborts BEFORE spawning xz/lzma!
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / prepare_image.NAME).write_bytes(compressed)
            with (
                patch.object(prepare_image, "ARCHIVE_BYTES", len(compressed) + 1),
                patch.object(prepare_image, "MD5", comp_md5),
                patch.object(prepare_image.subprocess, "Popen") as popen_mock,
                patch.object(prepare_image.lzma, "open") as lzma_mock,
                self.assertRaisesRegex(RuntimeError, "size mismatch"),
            ):
                prepare_image.prepare(root, expected_sha256=comp_sha)
            popen_mock.assert_not_called()
            lzma_mock.assert_not_called()

            with (
                patch.object(prepare_image, "ARCHIVE_BYTES", len(compressed)),
                patch.object(prepare_image, "MD5", comp_md5),
                patch.object(prepare_image.subprocess, "Popen") as popen_mock,
                patch.object(prepare_image.lzma, "open") as lzma_mock,
                self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch"),
            ):
                prepare_image.prepare(root, expected_sha256="f" * 64)
            popen_mock.assert_not_called()
            lzma_mock.assert_not_called()
            img_name = prepare_image.NAME.removesuffix(".xz")
            self.assertFalse((root / img_name).exists())
            self.assertFalse((root / (img_name + ".partial")).exists())

        # 4. REL-04: Hard decompressed output cap & ENOSPC cleanup without deadlock (xz & lzma).
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            archive = root / prepare_image.NAME
            archive.write_bytes(compressed)
            out_lzma = root / "out-lzma.img"
            with (
                patch.object(prepare_image, "ARCHIVE_BYTES", len(compressed)),
                patch.object(prepare_image, "MD5", comp_md5),
                patch.object(prepare_image.shutil, "which", return_value=None),
                self.assertRaisesRegex(RuntimeError, "byte cap"),
            ):
                prepare_image._verify_and_extract_archive(
                    archive, out_lzma, comp_sha, max_output_bytes=1024
                )
            self.assertFalse(out_lzma.exists())

            if shutil.which("xz") is not None:
                out_xz = root / "out-xz.img"
                with (
                    patch.object(prepare_image, "ARCHIVE_BYTES", len(compressed)),
                    patch.object(prepare_image, "MD5", comp_md5),
                    self.assertRaisesRegex(RuntimeError, "byte cap"),
                ):
                    prepare_image._verify_and_extract_archive(
                        archive, out_xz, comp_sha, max_output_bytes=1024
                    )
                self.assertFalse(out_xz.exists())

                # Simulated ENOSPC during write must kill xz cleanly without deadlocking!
                out_enospc = root / "out-enospc.img"

                class _FullDiskWriter:
                    def __enter__(self):
                        return self

                    def __exit__(self, *_a: object) -> None:
                        return None

                    def write(self, _data: bytes) -> int:
                        raise OSError(errno.ENOSPC, "No space left on device")

                orig_path_open = Path.open

                def enospc_open(self_p: Path, *a: object, **kw: object):
                    if self_p == out_enospc:
                        return _FullDiskWriter()
                    return orig_path_open(self_p, *a, **kw)  # type: ignore[arg-type]

                with (
                    patch.object(prepare_image, "ARCHIVE_BYTES", len(compressed)),
                    patch.object(prepare_image, "MD5", comp_md5),
                    patch.object(Path, "open", enospc_open),
                    self.assertRaises(OSError),
                ):
                    prepare_image._verify_and_extract_archive(archive, out_enospc, comp_sha)
                self.assertFalse(out_enospc.exists())

    def test_rel07_device_idle_guard_blocks_paused_encoding_and_active_recording(self) -> None:
        # REL-07: require_idle and _probe_live_capture_idle must block paused, encoding,
        # non-idle device states, and non-null active_recording.
        for active_phase in ("paused", "encoding", "finalizing", "verifying"):
            with self.assertRaisesRegex(RuntimeError, "must be idle"):
                device.require_idle({"phase": active_phase})
        with self.assertRaisesRegex(RuntimeError, "must be idle"):
            device.require_idle({"active_recording": {"session_id": "s1"}})

        with tempfile.TemporaryDirectory() as folder:
            staging = Path(folder) / ".miro-ego" / "staging" / "rec-1.partial"
            staging.mkdir(parents=True)
            cfg = {"storage": {"mountpoint": folder}, "listen": {"host": "127.0.0.1", "port": 1}}
            for state in ("paused", "encoding"):
                (staging / "recording.json").write_text(
                    json.dumps({"state": state}), encoding="utf-8"
                )
                with self.assertRaisesRegex(RuntimeError, "must be idle"):
                    device._probe_live_capture_idle(cfg)
            (staging / "recording.json").write_text(
                json.dumps({"state": "abandoned"}), encoding="utf-8"
            )

            class _FakeResp:
                def __init__(self, payload: dict[str, object]) -> None:
                    self.status = 200
                    self._body = json.dumps(payload).encode("utf-8")

                def __enter__(self):
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

                def read(self, _n: int = -1) -> bytes:
                    return self._body

            for snap in (
                {"device_state": "paused", "active_recording": None},
                {"device_state": "encoding", "active_recording": None},
                {"device_state": "blocked", "active_recording": None},
                {"device_state": "idle", "active_recording": {"session_id": "s1"}},
            ):
                with (
                    patch.object(
                        device, "_open_local_probe", return_value=_FakeResp({"snapshot": snap})
                    ),
                    self.assertRaisesRegex(RuntimeError, "must be idle"),
                ):
                    device._probe_live_capture_idle(cfg)

            # Truly idle with null active_recording succeeds.
            with patch.object(
                device,
                "_open_local_probe",
                return_value=_FakeResp(
                    {"snapshot": {"device_state": "idle", "active_recording": None}}
                ),
            ):
                device._probe_live_capture_idle(cfg)


if __name__ == "__main__":
    unittest.main()
