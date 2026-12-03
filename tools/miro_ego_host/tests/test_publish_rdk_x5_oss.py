"""Unit tests for scripts/publish_rdk_x5_oss.py."""

from __future__ import annotations

import json
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import publish_rdk_x5_oss as pub  # noqa: E402
from scripts.build_rdk_x5_bundle import MOCK_ENCODER_MARKER, build_bundle  # noqa: E402
from scripts.release_version import project_version  # noqa: E402


def _make_fake_aarch64_elf(payload: bytes) -> bytes:
    header = bytearray(64)
    header[:4] = b"\x7fELF"
    header[4] = 2
    header[5] = 1
    header[6] = 1
    struct.pack_into("<HH", header, 16, 3, 183)
    return bytes(header) + payload


class TestPublishRdkX5Oss(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="miro-ego-oss-test-")
        self.tmp = Path(self._tmp.name)
        self.config = json.loads((ROOT / "deploy" / "oss-release.json").read_text(encoding="utf-8"))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _build_sample_bundle(self, *, mock_encoder: bool = False) -> Path:
        miro_bin = self.tmp / "miro-ego"
        enc_bin = self.tmp / "miro-ego-encoder"
        miro_bin.write_bytes(_make_fake_aarch64_elf(b"miro-ego-test-binary"))
        enc_payload = MOCK_ENCODER_MARKER + b"mock" if mock_encoder else b"real-hobot-vpu"
        enc_bin.write_bytes(_make_fake_aarch64_elf(enc_payload))
        bundle_dir = self.tmp / ("bundle-mock" if mock_encoder else "bundle-real")
        build_bundle(
            miro_ego_bin=miro_bin,
            encoder_bin=enc_bin,
            output=bundle_dir,
            version=project_version(),
            commit="a" * 40,
            allow_mock_encoder=mock_encoder,
        )
        return bundle_dir

    def test_prepare_deterministic_archive_manifest_and_install_script(self) -> None:
        bundle_dir = self._build_sample_bundle(mock_encoder=False)
        out1 = self.tmp / "out1"
        out2 = self.tmp / "out2"
        pub_key = "b" * 64

        res1 = pub.prepare(
            bundle_dir,
            out1,
            self.config,
            release_notes="Miro-Ego 0.3.0\n\nInitial native release.",
            public_key_hex=pub_key,
        )
        res2 = pub.prepare(
            bundle_dir,
            out2,
            self.config,
            release_notes="Miro-Ego 0.3.0\n\nInitial native release.",
            public_key_hex=pub_key,
        )

        self.assertEqual(res1["bundle_sha256"], res2["bundle_sha256"])
        self.assertEqual(res1["bundle_bytes"], res2["bundle_bytes"])

        manifest = json.loads((out1 / "latest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema"], pub.RELEASE_SCHEMA)
        self.assertEqual(manifest["platform"], "linux_aarch64_rdk_x5_v1")
        self.assertEqual(manifest["version"], project_version())
        self.assertEqual(manifest["commit"], "a" * 40)
        self.assertEqual(manifest["public_key_hex"], pub_key)
        self.assertIn("Initial native release.", manifest["release_notes"])
        self.assertTrue(manifest["published_at"])
        self.assertTrue(manifest["bundle"]["url"].startswith(self.config["public_base_url"] + "/"))
        self.assertEqual(manifest["bundle"]["sha256"], res1["bundle_sha256"])
        self.assertEqual(manifest["bundle"]["bytes"], res1["bundle_bytes"])

        with tarfile.open(out1 / "bundle.tar.gz", "r:gz") as tar:
            names = set(tar.getnames())
            self.assertIn("bundle.json", names)
            self.assertIn("bundle.json.sig", names)
            self.assertIn("SHA256SUMS", names)
            self.assertIn("bin/miro-ego", names)
            self.assertIn("bin/miro-ego-encoder", names)
            self.assertIn("share/voice/recording_started.wav", names)

        install_sh = out1 / "install.sh"
        self.assertTrue(install_sh.is_file())
        if shutil.which("/bin/sh"):
            subprocess.run(["/bin/sh", "-n", str(install_sh)], check=True)
            help_proc = subprocess.run(
                ["/bin/sh", str(install_sh), "--help"],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("Usage: install.sh", help_proc.stdout)

    def test_prepare_rejects_mock_sdk_encoder_by_default(self) -> None:
        bundle_dir = self._build_sample_bundle(mock_encoder=True)
        with self.assertRaisesRegex(ValueError, "mock-SDK"):
            pub.prepare(bundle_dir, self.tmp / "out-mock", self.config)

    def test_check_channel_promotion_guards_upgrades_downgrades_and_retries(self) -> None:
        incoming = {
            "schema": pub.RELEASE_SCHEMA,
            "platform": "linux_aarch64_rdk_x5_v1",
            "version": "0.3.0",
            "commit": "a" * 40,
            "bundle": {
                "url": self.config["public_base_url"] + "/releases/a/bundle.tar.gz",
                "bytes": 12345,
                "sha256": "c" * 64,
            },
        }

        # Promoting cleanly from prior 0.2.16 channel release succeeds.
        pub.check_channel_promotion(
            incoming,
            self.config,
            current_manifest={"schema": "legacy.rdk-x5-release.v1", "version": "0.2.16"},
        )

        # Idempotent retry of identical 0.3.0 artifacts succeeds.
        pub.check_channel_promotion(incoming, self.config, current_manifest=dict(incoming))

        # Replacing 0.3.0 with different commit/artifact fails.
        changed = dict(incoming, commit="d" * 40)
        with self.assertRaisesRegex(ValueError, "already published with different"):
            pub.check_channel_promotion(changed, self.config, current_manifest=incoming)

        # Downgrading from 0.3.1 to 0.3.0 fails.
        with self.assertRaisesRegex(ValueError, "downgrade"):
            pub.check_channel_promotion(
                incoming,
                self.config,
                current_manifest={"version": "0.3.1", "commit": "e" * 40},
            )


if __name__ == "__main__":
    unittest.main()
