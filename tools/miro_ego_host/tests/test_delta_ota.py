"""Unit and integration tests for binary delta patching and incremental OTA OSS publishing."""

from __future__ import annotations

import gzip
import io
import json
import os
import struct
import sys
import tempfile
import types
import unittest
import urllib.error
import urllib.parse
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import delta_patch as dp  # noqa: E402
from scripts import publish_rdk_x5_oss as pub  # noqa: E402
from scripts.build_rdk_x5_bundle import build_bundle  # noqa: E402
from scripts.release_version import project_version  # noqa: E402


def _make_fake_aarch64_elf(payload: bytes) -> bytes:
    header = bytearray(64)
    header[:4] = b"\x7fELF"
    header[4] = 2
    header[5] = 1
    header[6] = 1
    struct.pack_into("<HH", header, 16, 3, 183)
    return bytes(header) + payload


def _prng_bytes(seed: int, length: int) -> bytes:
    state = seed & 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while len(out) < length:
        state ^= (state << 13) & 0xFFFFFFFFFFFFFFFF
        state ^= state >> 7
        state ^= (state << 17) & 0xFFFFFFFFFFFFFFFF
        out.extend(struct.pack("<Q", state))
    return bytes(out[:length])


class TestDeltaPatchFormat(unittest.TestCase):
    def test_roundtrip_edge_cases_and_determinism(self) -> None:
        cases: list[tuple[str, bytes, bytes]] = [
            ("empty-to-empty", b"", b""),
            ("empty-to-small", b"", b"hello-delta-ota"),
            ("small-to-empty", b"goodbye-old-bytes", b""),
            ("identical-small", b"identical-content" * 10, b"identical-content" * 10),
            ("identical-large", _prng_bytes(0x1234, 96 * 1024), _prng_bytes(0x1234, 96 * 1024)),
            (
                "pure-insert",
                b"A" * 4096 + b"B" * 4096,
                b"A" * 4096 + b"INSERTED!" * 200 + b"B" * 4096,
            ),
            (
                "pure-delete",
                _prng_bytes(0x7777, 32 * 1024),
                _prng_bytes(0x7777, 32 * 1024)[4096:24576],
            ),
            (
                "disjoint-random",
                _prng_bytes(0xAAAA, 8192),
                _prng_bytes(0xBBBB, 8192),
            ),
        ]
        for label, base, target in cases:
            with self.subTest(case=label):
                p1 = dp.generate_delta_patch(base, target)
                p2 = dp.generate_delta_patch(base, target)
                self.assertEqual(p1, p2, "patch generation must be byte-for-byte deterministic")
                self.assertEqual(dp.apply_delta_patch(base, p1), target)
                gz1 = dp.compress_deterministic_gzip(p1)
                gz2 = dp.compress_deterministic_gzip(p2)
                self.assertEqual(gz1, gz2, "gzip wrapper must be byte-for-byte deterministic")
                self.assertEqual(gzip.decompress(gz1), p1)

    def test_shifted_elf_like_binary_achieves_high_compression_and_roundtrips(self) -> None:
        base = _make_fake_aarch64_elf(_prng_bytes(0x4242_1337, 256 * 1024))
        # Simulate realistic release edit: insert 2 KiB code + 100 relocated
        # 2-byte offsets + 1 rewritten function.
        mid = 90 * 1024
        inserted = _prng_bytes(0x9999_0001, 2048)
        tail = bytearray(base[mid:])
        for off in range(128, len(tail) - 4, 1500):
            tail[off] = (tail[off] + 8) & 0xFF
            tail[off + 1] = (tail[off + 1] - 3) & 0xFF
        tail[40_000:40_512] = _prng_bytes(0xFEED_FACE, 512)
        target = base[:mid] + inserted + bytes(tail)

        raw_patch = dp.generate_delta_patch(base, target)
        self.assertEqual(dp.apply_delta_patch(base, raw_patch), target)

        patch_gz = dp.compress_deterministic_gzip(raw_patch)
        target_gz = dp.compress_deterministic_gzip(target)
        # Incompressible 258 KiB target vs ~3-4 KiB compressed delta patch -> >95% reduction!
        self.assertLess(
            len(patch_gz) * 10,
            len(target_gz),
            f"expected >90% delta reduction: patch_gz={len(patch_gz)} "
            f"vs target_gz={len(target_gz)}",
        )

    def test_rejects_corrupt_header_oob_trailing_and_wrong_digests(self) -> None:
        base = _prng_bytes(0x5151, 8192)
        target = base[:4096] + b"PATCHED_SECTION!" + base[4096:]
        valid = dp.generate_delta_patch(base, target)

        # Bad magic
        bad_magic = b"BADMAGIC" + valid[8:]
        with self.assertRaisesRegex(ValueError, "magic"):
            dp.apply_delta_patch(base, bad_magic)

        # Non-zero flags
        bad_flags = bytearray(valid)
        bad_flags[8] = 1
        with self.assertRaisesRegex(ValueError, "flags"):
            dp.apply_delta_patch(base, bytes(bad_flags))

        # Excessive op_count
        bad_ops = bytearray(valid)
        struct.pack_into("<I", bad_ops, 12, dp.MAX_DELTA_OPS + 1)
        with self.assertRaisesRegex(ValueError, "op_count"):
            dp.apply_delta_patch(base, bytes(bad_ops))

        # Trailing byte
        with self.assertRaisesRegex(ValueError, "length mismatch"):
            dp.apply_delta_patch(base, valid + b"\x00")

        # Wrong base bytes
        wrong_base = bytearray(base)
        wrong_base[0] ^= 0xFF
        with self.assertRaisesRegex(ValueError, "Base SHA-256"):
            dp.apply_delta_patch(bytes(wrong_base), valid)

        # Corrupted payload byte -> target SHA-256 mismatch
        flipped = bytearray(valid)
        flipped[-1] ^= 0x01
        with self.assertRaisesRegex(ValueError, "Target SHA-256"):
            dp.apply_delta_patch(base, bytes(flipped))

        # Oversized target_len (> MAX_BINARY_BYTES) rejected
        bad_tlen = bytearray(valid)
        struct.pack_into("<Q", bad_tlen, 24, dp.MAX_BINARY_BYTES + 1)
        with self.assertRaisesRegex(ValueError, "target_len|exceeds|out of bounds"):
            dp.apply_delta_patch(base, bytes(bad_tlen))


class TestDeltaOtaOssPublishing(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="miro-ego-delta-oss-test-")
        self.tmp = Path(self._tmp.name)
        self.config = json.loads((ROOT / "deploy" / "oss-release.json").read_text(encoding="utf-8"))
        self.prod_seed = "22" * 32

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _build_bundle_pair(self) -> tuple[Path, Path, str, str, str]:
        """Build signed v1 (0.3.7) and v2 (current) bundles sharing encoder + voice assets."""
        v1_commit = "1" * 40
        v2_commit = "2" * 40
        shared_enc = _make_fake_aarch64_elf(_prng_bytes(0x5555_AAAA, 96 * 1024))
        v1_miro = _make_fake_aarch64_elf(_prng_bytes(0x1111_2222, 160 * 1024))
        # v2_miro: insert 1024 bytes + relocate sparse offsets
        mid = 64 * 1024
        ins = _prng_bytes(0xDEAD_C0DE, 1024)
        tail = bytearray(v1_miro[mid:])
        for off in range(64, len(tail) - 4, 2048):
            tail[off] = (tail[off] + 16) & 0xFF
        v2_miro = v1_miro[:mid] + ins + bytes(tail)

        enc_path = self.tmp / "miro-ego-encoder"
        enc_path.write_bytes(shared_enc)

        miro_v1_path = self.tmp / "miro-ego-v1"
        miro_v1_path.write_bytes(v1_miro)
        v1_dir = self.tmp / "bundle-v1"
        s1 = build_bundle(
            miro_ego_bin=miro_v1_path,
            encoder_bin=enc_path,
            output=v1_dir,
            version="0.3.7",
            commit=v1_commit,
            signing_seed_hex=self.prod_seed,
            allow_mock_encoder=False,
            allow_dev_signing_key=False,
        )

        miro_v2_path = self.tmp / "miro-ego-v2"
        miro_v2_path.write_bytes(v2_miro)
        v2_dir = self.tmp / "bundle-v2"
        s2 = build_bundle(
            miro_ego_bin=miro_v2_path,
            encoder_bin=enc_path,
            output=v2_dir,
            version=project_version(),
            commit=v2_commit,
            signing_seed_hex=self.prod_seed,
            allow_mock_encoder=False,
            allow_dev_signing_key=False,
        )
        self.assertEqual(s1["public_key_hex"], s2["public_key_hex"])
        return v1_dir, v2_dir, v1_commit, v2_commit, str(s2["public_key_hex"])

    def test_prepare_verify_and_publish_delta_keeps_latest_json_strictly_unchanged(self) -> None:
        v1_dir, v2_dir, v1_commit, v2_commit, pub_key = self._build_bundle_pair()
        out_dir = self.tmp / "prepared-v2"

        prepared = pub.prepare(
            v2_dir,
            out_dir,
            self.config,
            release_notes="Delta OTA release test",
            public_key_hex=pub_key,
            signing_seed_hex=self.prod_seed,
            emit_delta=True,
            base_bundles=[v1_dir],
        )

        # 1. Backward compatibility (0.3.0-0.3.7 deny_unknown_fields):
        # latest.json schema MUST NOT change!
        latest_doc = json.loads((out_dir / "latest.json").read_text(encoding="utf-8"))
        self.assertEqual(
            set(latest_doc.keys()),
            {
                "schema",
                "platform",
                "version",
                "commit",
                "release_notes",
                "published_at",
                "manifest_sha256",
                "public_key_hex",
                "bundle",
            },
        )
        self.assertEqual(latest_doc["schema"], pub.RELEASE_SCHEMA)
        self.assertNotIn("delta", latest_doc)
        self.assertNotIn("deltas", latest_doc)

        # 2. delta.json + delta.json.sig + cas/sha256/*.gz + deltas/*.patch.gz emitted & signed!
        self.assertTrue(prepared["delta_enabled"])
        delta_bytes = (out_dir / "delta.json").read_bytes()
        delta_sig = (out_dir / "delta.json.sig").read_text(encoding="ascii").strip()
        pub.verify_delta_manifest_signature(delta_bytes, delta_sig, pub_key, channel="production")
        with self.assertRaises(ValueError):
            pub.verify_delta_manifest_signature(delta_bytes, delta_sig, pub_key, channel="staging")
        # latest.json domain signature cannot validate as delta.json domain!
        with self.assertRaises(ValueError):
            pub.verify_release_manifest_signature(
                delta_bytes, delta_sig, pub_key, channel="production"
            )

        delta_doc = json.loads(delta_bytes.decode("utf-8"))
        self.assertEqual(delta_doc["schema"], pub.DELTA_MANIFEST_SCHEMA)
        self.assertEqual(delta_doc["target_commit"], v2_commit)
        self.assertEqual(delta_doc["bundle_sha256"], latest_doc["bundle"]["sha256"])
        self.assertEqual(delta_doc["bundle_bytes"], latest_doc["bundle"]["bytes"])
        self.assertEqual(len(delta_doc["deltas"]), 1)
        patch_entry = delta_doc["deltas"][0]
        self.assertEqual(patch_entry["path"], "bin/miro-ego")
        self.assertEqual(patch_entry["base_commit"], v1_commit)
        self.assertLess(
            patch_entry["patch"]["bytes"] * 10,
            latest_doc["bundle"]["bytes"],
            "compressed binary delta patch should be <10% of full bundle.tar.gz",
        )

        # 3. REL-02/REL-03: load_and_verify_prepared_release uses zero signing seed!
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MIRO_EGO_RELEASE_SIGNING_SEED_HEX", None)
            reloaded = pub.load_and_verify_prepared_release(
                out_dir,
                self.config,
                public_key_hex=pub_key,
                channel="production",
                expected_version=project_version(),
                expected_commit=v2_commit,
            )
        self.assertTrue(reloaded["delta_enabled"])
        self.assertEqual(reloaded["delta_sha256"], prepared["delta_sha256"])
        self.assertEqual(len(reloaded["delta_cas_uploads"]), len(delta_doc["files"]))
        self.assertEqual(len(reloaded["delta_patch_uploads"]), 1)

        # 4. Tamper checks in load_and_verify_prepared_release fail closed!
        # 4a. Undeclared extra file in cas/
        stray_cas = out_dir / "cas" / "sha256" / "stray.gz"
        stray_cas.write_bytes(b"rogue")
        with self.assertRaisesRegex(ValueError, "undeclared"):
            pub.load_and_verify_prepared_release(out_dir, self.config, public_key_hex=pub_key)
        stray_cas.unlink()

        # 4b. Tampered patch.gz fails digest verification!
        patch_local = out_dir / "deltas" / f"{patch_entry['patch']['sha256']}.patch.gz"
        orig_patch_gz = patch_local.read_bytes()
        patch_local.write_bytes(orig_patch_gz[:-1] + bytes([orig_patch_gz[-1] ^ 0xFF]))
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            pub.load_and_verify_prepared_release(out_dir, self.config, public_key_hex=pub_key)
        patch_local.write_bytes(orig_patch_gz)

        # 4c. Tampered delta.json fails Ed25519 signature verification!
        (out_dir / "delta.json").write_bytes(delta_bytes + b" ")
        with self.assertRaises(ValueError):
            pub.load_and_verify_prepared_release(out_dir, self.config, public_key_hex=pub_key)
        (out_dir / "delta.json").write_bytes(delta_bytes)

        # 5. publish_to_oss uploads immutable CAS + patches + delta.json* BEFORE mutable pointers!
        uploaded_keys: list[str] = []
        append_store: dict[str, bytearray] = {}

        class NoSuchKey(Exception):
            status = 404

        class PositionConflict(Exception):
            status = 409

        class FakeBucket:
            def __init__(self, *_a: object, **_kw: object) -> None:
                pass

            def head_object(self, key: str):
                if key in append_store:
                    return types.SimpleNamespace(content_length=len(append_store[key]))
                raise NoSuchKey()

            def get_object(self, key: str):
                if key in append_store:
                    return io.BytesIO(bytes(append_store[key]))
                raise NoSuchKey()

            def append_object(self, key: str, position: int, data: bytes, headers=None):
                buf = append_store.setdefault(key, bytearray())
                if position != len(buf):
                    raise PositionConflict()
                buf.extend(data)

            def put_object_from_file(self, key: str, _local: str, headers=None):
                uploaded_keys.append(key)

        class FakeHttpsResp:
            def __init__(self, body: bytes) -> None:
                self._body = body

            def __enter__(self):
                return self

            def __exit__(self, *_a: object) -> None:
                return None

            def read(self, n: int = -1) -> bytes:
                return self._body if n < 0 else self._body[:n]

        def fake_urlopen_https(req, *, timeout: int = 15):
            key = urllib.parse.urlparse(req.full_url).path.lstrip("/")
            if key not in append_store:
                raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)
            return FakeHttpsResp(bytes(append_store[key]))

        fake_oss2 = types.ModuleType("oss2")
        fake_oss2.exceptions = types.SimpleNamespace(
            NoSuchKey=NoSuchKey, ObjectAlreadyExists=PositionConflict
        )
        fake_oss2.ProviderAuthV4 = lambda p: p  # type: ignore[attr-defined]
        fake_oss2.Bucket = FakeBucket  # type: ignore[attr-defined]
        fake_creds = types.ModuleType("oss2.credentials")
        fake_creds.EnvironmentVariableCredentialsProvider = lambda: "env"  # type: ignore[attr-defined]
        fake_creds.StaticCredentialsProvider = lambda *a: a  # type: ignore[attr-defined]

        with (
            patch.dict(sys.modules, {"oss2": fake_oss2, "oss2.credentials": fake_creds}),
            patch.dict(os.environ, {"OSS_ACCESS_KEY_ID": "id", "OSS_ACCESS_KEY_SECRET": "sec"}),
            patch.object(pub, "verify_anonymous_download"),
            patch.object(pub, "_urlopen_https", side_effect=fake_urlopen_https),
        ):
            pub.publish_to_oss(reloaded, self.config, aliyun_profile=None)

        # Mutable pointer flip MUST remain the final 3 uploads in exact order!
        self.assertEqual(
            uploaded_keys[-3:],
            ["rdk-x5/latest.json.sig", "rdk-x5/latest.json", "rdk-x5/install.sh"],
        )
        immutable_prefix = uploaded_keys[:-3]
        self.assertIn(f"rdk-x5/releases/{v2_commit}/delta.json", immutable_prefix)
        self.assertIn(f"rdk-x5/releases/{v2_commit}/delta.json.sig", immutable_prefix)
        self.assertTrue(
            any(k.startswith("rdk-x5/cas/sha256/") and k.endswith(".gz") for k in immutable_prefix),
            f"expected CAS uploads before pointer flip: {immutable_prefix}",
        )
        self.assertTrue(
            any(
                k.startswith(f"rdk-x5/releases/{v2_commit}/deltas/") and k.endswith(".patch.gz")
                for k in immutable_prefix
            ),
            f"expected delta patch upload before pointer flip: {immutable_prefix}",
        )

    def test_fetch_previous_public_release_supports_tar_gz_base_and_handles_404(self) -> None:
        v1_dir, v2_dir, v1_commit, v2_commit, pub_key = self._build_bundle_pair()
        v1_prepared_dir = self.tmp / "prepared-v1"
        v1_prep = pub.prepare(
            v1_dir,
            v1_prepared_dir,
            self.config,
            release_notes="v1 base",
            public_key_hex=pub_key,
            signing_seed_hex=self.prod_seed,
        )
        base_url = self.config["public_base_url"].rstrip("/")
        v1_archive_path = Path(v1_prep["bundle_path"])
        routes: dict[str, bytes] = {
            f"{base_url}/latest.json": (v1_prepared_dir / "latest.json").read_bytes(),
            f"{base_url}/latest.json.sig": (v1_prepared_dir / "latest.json.sig").read_bytes(),
            v1_prep["manifest"]["bundle"]["url"]: v1_archive_path.read_bytes(),
        }

        class BytesResp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *_a: object) -> None:
                self.close()

        def fake_https(req, *, timeout: int = 20):
            url = req.full_url
            if url not in routes:
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
            return BytesResp(routes[url])

        # 1. Anonymous HTTPS fetch verifies previous bundle.tar.gz with ZERO OSS secrets!
        v2_out = self.tmp / "prepared-v2-from-public"
        with (
            patch.dict(os.environ, {}, clear=False),
            patch.object(pub, "_urlopen_https", side_effect=fake_https),
        ):
            os.environ.pop("OSS_ACCESS_KEY_ID", None)
            os.environ.pop("OSS_ACCESS_KEY_SECRET", None)
            prep2 = pub.prepare(
                v2_dir,
                v2_out,
                self.config,
                release_notes="v2 auto-delta",
                public_key_hex=pub_key,
                signing_seed_hex=self.prod_seed,
                emit_delta=True,
                fetch_previous_release=True,
            )
        self.assertTrue(prep2["delta_enabled"])
        self.assertEqual(len(prep2["delta_manifest"]["deltas"]), 1)
        self.assertEqual(prep2["delta_manifest"]["deltas"][0]["base_commit"], v1_commit)
        self.assertEqual(prep2["delta_manifest"]["target_commit"], v2_commit)

        # 2. First release on fresh channel (404) gracefully emits CAS-only delta.json.
        v2_fresh = self.tmp / "prepared-v2-fresh"
        with patch.object(
            pub,
            "_urlopen_https",
            side_effect=lambda req, timeout=20: (_ for _ in ()).throw(
                urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)
            ),
        ):
            prep_fresh = pub.prepare(
                v2_dir,
                v2_fresh,
                self.config,
                release_notes="v2 fresh channel",
                public_key_hex=pub_key,
                signing_seed_hex=self.prod_seed,
                emit_delta=True,
                fetch_previous_release=True,
            )
        self.assertTrue(prep_fresh["delta_enabled"])
        self.assertEqual(prep_fresh["delta_manifest"]["deltas"], [])
        self.assertGreater(len(prep_fresh["delta_manifest"]["files"]), 0)

        # 3. Tampered public latest.json.sig fails closed (refuses untrusted base bundle).
        tampered_routes = dict(routes)
        tampered_routes[f"{base_url}/latest.json"] += b" "

        def fake_https_tampered(req, *, timeout: int = 20):
            return BytesResp(tampered_routes[req.full_url])

        with (
            patch.object(pub, "_urlopen_https", side_effect=fake_https_tampered),
            self.assertRaises(ValueError),
        ):
            pub.fetch_previous_public_release_bundle(
                self.config,
                self.tmp / "should-not-exist.tar.gz",
                public_key_hex=pub_key,
            )

    def test_cli_rejects_delta_generation_flags_with_prepared_dir(self) -> None:
        dummy_dir = self.tmp / "dummy-prepared"
        dummy_dir.mkdir()
        with self.assertRaisesRegex(ValueError, "cannot be combined with --prepared-dir"):
            pub.main(["--prepared-dir", str(dummy_dir), "--emit-delta"])


if __name__ == "__main__":
    unittest.main()
