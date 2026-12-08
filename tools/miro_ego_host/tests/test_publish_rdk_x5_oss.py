"""Unit and security regression tests for OSS release pipeline, install.sh, and CI workflows."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import types
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import build_rdk_x5_bundle as builder  # noqa: E402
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


def _install_mock_curl(bin_dir: Path, routes: dict[str, tuple[int, dict[str, str], bytes]]) -> None:
    """Write a POSIX mock `curl` executable that serves *routes* keyed by exact URL."""
    routes_file = bin_dir / "routes.json"
    serialized = {}
    for url, (status, headers, body) in routes.items():
        body_path = bin_dir / f"body-{hashlib.sha256(url.encode()).hexdigest()[:16]}.bin"
        body_path.write_bytes(body)
        serialized[url] = {
            "status": status,
            "headers": headers,
            "body_path": str(body_path),
        }
    routes_file.write_text(json.dumps(serialized), encoding="utf-8")
    mock_curl = bin_dir / "curl"
    mock_curl.write_text(
        f"""#!{sys.executable}
import json, pathlib, sys

routes = json.loads(pathlib.Path({str(routes_file)!r}).read_text(encoding="utf-8"))
args = sys.argv[1:]
hdr_out = None
out_path = "-"
url = None
i = 0
while i < len(args):
    tok = args[i]
    if tok == "-D":
        hdr_out = args[i + 1]
        i += 2
    elif tok in ("-o", "--output"):
        out_path = args[i + 1]
        i += 2
    elif tok in (
        "--proto", "--proto-redir", "--max-filesize",
        "--connect-timeout", "--max-time", "--retry",
    ):
        i += 2
    elif tok == "--":
        url = args[i + 1]
        break
    elif tok.startswith("-"):
        i += 1
    else:
        url = tok
        i += 1

entry = routes.get(url)
if entry is None:
    print(f"mock curl 404: {{url}}", file=sys.stderr)
    if hdr_out:
        pathlib.Path(hdr_out).write_text("HTTP/1.1 404 Not Found\\r\\n\\r\\n", encoding="ascii")
    raise SystemExit(22)

if hdr_out:
    lines = [f"HTTP/1.1 {{entry['status']}} OK"]
    for k, v in entry["headers"].items():
        lines.append(f"{{k}}: {{v}}")
    pathlib.Path(hdr_out).write_text("\\r\\n".join(lines) + "\\r\\n\\r\\n", encoding="ascii")

raw = pathlib.Path(entry["body_path"]).read_bytes()
if out_path == "-":
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()
else:
    pathlib.Path(out_path).write_bytes(raw)
""",
        encoding="utf-8",
    )
    mock_curl.chmod(0o755)


class TestPublishRdkX5Oss(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="miro-ego-oss-test-")
        self.tmp = Path(self._tmp.name)
        self.config = json.loads((ROOT / "deploy" / "oss-release.json").read_text(encoding="utf-8"))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _build_sample_bundle(
        self,
        *,
        mock_encoder: bool = False,
        signing_seed_hex: str | None = None,
        name: str | None = None,
    ) -> tuple[Path, str]:
        miro_bin = self.tmp / "miro-ego"
        enc_bin = self.tmp / ("miro-ego-encoder-mock" if mock_encoder else "miro-ego-encoder")
        miro_bin.write_bytes(_make_fake_aarch64_elf(b"miro-ego-test-binary"))
        enc_payload = MOCK_ENCODER_MARKER + b"mock" if mock_encoder else b"real-hobot-vpu"
        enc_bin.write_bytes(_make_fake_aarch64_elf(enc_payload))
        dir_name = name or ("bundle-mock" if mock_encoder else "bundle-real")
        bundle_dir = self.tmp / dir_name
        summary = build_bundle(
            miro_ego_bin=miro_bin,
            encoder_bin=enc_bin,
            output=bundle_dir,
            version=project_version(),
            commit="a" * 40,
            signing_seed_hex=signing_seed_hex,
            allow_mock_encoder=mock_encoder,
            allow_dev_signing_key=(signing_seed_hex is None),
        )
        return bundle_dir, str(summary["public_key_hex"])

    def test_prepare_deterministic_archive_manifest_and_install_script(self) -> None:
        prod_seed = "11" * 32
        bundle_dir, pub_key = self._build_sample_bundle(
            mock_encoder=False, signing_seed_hex=prod_seed
        )
        out1 = self.tmp / "out1"
        out2 = self.tmp / "out2"

        res1 = pub.prepare(
            bundle_dir,
            out1,
            self.config,
            release_notes="Miro-Ego 0.3.0\n\nInitial native release.",
            public_key_hex=pub_key,
            signing_seed_hex=prod_seed,
        )
        res2 = pub.prepare(
            bundle_dir,
            out2,
            self.config,
            release_notes="Miro-Ego 0.3.0\n\nInitial native release.",
            public_key_hex=pub_key,
            signing_seed_hex=prod_seed,
        )

        self.assertEqual(res1["bundle_sha256"], res2["bundle_sha256"])
        self.assertEqual(res1["bundle_bytes"], res2["bundle_bytes"])
        self.assertTrue((out1 / "latest.json.sig").is_file())
        sig_text = (out1 / "latest.json.sig").read_text(encoding="ascii").strip()
        pub.verify_release_manifest_signature(
            (out1 / "latest.json").read_bytes(), sig_text, pub_key, channel="production"
        )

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
        install_text = install_sh.read_text(encoding="utf-8")
        self.assertTrue(install_sh.is_file())
        self.assertIn(f"PINNED_PUBLIC_KEY_HEX={pub_key}", install_text)
        self.assertIn("/opt/miro-ego/current/bin/miro-ego", install_text)
        self.assertNotIn("eval ", install_text)
        if shutil.which("/bin/sh"):
            subprocess.run(["/bin/sh", "-n", str(install_sh)], check=True)
            help_proc = subprocess.run(
                ["/bin/sh", str(install_sh), "--help"],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("Usage: install.sh", help_proc.stdout)

    def test_prepare_rejects_mock_sdk_encoder_and_standalone_bundle_tampering(self) -> None:
        # REL-06: standalone prepare must verify Ed25519 sig, SHA256SUMS, ELF, and no extras.
        mock_dir, mock_pub = self._build_sample_bundle(mock_encoder=True)
        with self.assertRaisesRegex(ValueError, "mock-SDK"):
            pub.prepare(
                mock_dir,
                self.tmp / "out-mock",
                self.config,
                public_key_hex=mock_pub,
                allow_dev_signing_key=True,
            )

        real_dir, real_pub = self._build_sample_bundle(
            mock_encoder=False, signing_seed_hex="22" * 32, name="bundle-verify"
        )
        # Missing public_key_hex without explicit dev opt-in fails closed.
        with self.assertRaisesRegex(ValueError, "public_key_hex is required"):
            pub.prepare(real_dir, self.tmp / "out-nokey", self.config, signing_seed_hex="22" * 32)

        # Wrong public key fails Ed25519 signature verification (REL-06).
        with self.assertRaisesRegex(ValueError, "signature"):
            pub.prepare(
                real_dir,
                self.tmp / "out-badkey",
                self.config,
                public_key_hex="b" * 64,
                signing_seed_hex="22" * 32,
            )

        # Mismatched signing seed vs trusted public_key_hex fails closed (DEP-02).
        with self.assertRaisesRegex(ValueError, "does not match"):
            pub.prepare(
                real_dir,
                self.tmp / "out-wrongseed",
                self.config,
                public_key_hex=real_pub,
                signing_seed_hex="23" * 32,
            )

        # Undeclared extra file in bundle_dir must be rejected (REL-06).
        extra_dir = self.tmp / "bundle-extra"
        shutil.copytree(real_dir, extra_dir)
        (extra_dir / "rogue.txt").write_text("undeclared\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "undeclared"):
            pub.prepare(
                extra_dir,
                self.tmp / "out-extra",
                self.config,
                public_key_hex=real_pub,
                signing_seed_hex="22" * 32,
            )

        # Tampered SHA256SUMS must be rejected (REL-06).
        bad_sums_dir = self.tmp / "bundle-badsums"
        shutil.copytree(real_dir, bad_sums_dir)
        (bad_sums_dir / "SHA256SUMS").write_text("0" * 64 + "  bundle.json\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "SHA256SUMS"):
            pub.prepare(
                bad_sums_dir,
                self.tmp / "out-badsums",
                self.config,
                public_key_hex=real_pub,
                signing_seed_hex="22" * 32,
            )

    def test_pure_python_ed25519_fallback_matches_cryptography(self) -> None:
        seed = bytes.fromhex("33" * 32)
        msg = builder.BUNDLE_SIG_DOMAIN + b'{"schema":"test"}\n'
        sig_hex, pub_hex = builder.sign_manifest_bytes(b'{"schema":"test"}\n', seed)
        pub_bytes = bytes.fromhex(pub_hex)
        sig_bytes = bytes.fromhex(sig_hex)

        pub._verify_ed25519_pure_python(pub_bytes, sig_bytes, msg)
        with self.assertRaises(ValueError):
            pub._verify_ed25519_pure_python(pub_bytes, sig_bytes, msg + b"!")
        with self.assertRaises(ValueError):
            pub._verify_ed25519_pure_python(
                bytes([pub_bytes[0] ^ 1]) + pub_bytes[1:], sig_bytes, msg
            )
        # Small-order identity point rejected.
        with self.assertRaises(ValueError):
            pub._verify_ed25519_pure_python(b"\x01" + b"\x00" * 31, sig_bytes, msg)

    @unittest.skipUnless(os.name == "posix" and Path("/bin/sh").exists(), "POSIX /bin/sh required")
    def test_install_sh_enforces_ed25519_same_origin_bounds_no_eval_and_upgrade_delegation(
        self,
    ) -> None:
        # REL-01, REL-02, REL-03 end-to-end execution of generated install.sh under /bin/sh!
        prod_seed = "44" * 32
        rogue_seed = "55" * 32
        bundle_dir, pub_key = self._build_sample_bundle(
            mock_encoder=False, signing_seed_hex=prod_seed, name="bundle-install"
        )
        rogue_dir, _rogue_pub = self._build_sample_bundle(
            mock_encoder=False, signing_seed_hex=rogue_seed, name="bundle-rogue"
        )

        out = self.tmp / "oss-dist"
        prepared = pub.prepare(
            bundle_dir, out, self.config, public_key_hex=pub_key, signing_seed_hex=prod_seed
        )
        install_sh = out / "install.sh"
        manifest_url = self.config["public_base_url"].rstrip("/") + "/latest.json"
        manifest_sig_url = manifest_url + ".sig"
        bundle_url = prepared["manifest"]["bundle"]["url"]
        valid_manifest_bytes = (out / "latest.json").read_bytes()
        valid_manifest_sig_bytes = (out / "latest.json.sig").read_bytes()
        valid_archive_bytes = (out / "bundle.tar.gz").read_bytes()

        def sign_manifest(raw_bytes: bytes, *, seed_hex: str = prod_seed) -> bytes:
            sig_hex, _ = pub.sign_release_manifest_bytes(
                raw_bytes, bytes.fromhex(seed_hex), channel="production"
            )
            return f"{sig_hex}\n".encode("ascii")

        def run_install(
            routes: dict[str, tuple[int, dict[str, str], bytes]],
            extra_args: list[str],
            *,
            extra_env: dict[str, str] | None = None,
            script_path: Path = install_sh,
        ) -> subprocess.CompletedProcess[str]:
            bin_dir = self.tmp / f"mock-bin-{hashlib.sha256(os.urandom(8)).hexdigest()[:8]}"
            bin_dir.mkdir()
            _install_mock_curl(bin_dir, routes)
            env = {
                **os.environ,
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
            }
            if extra_env:
                extra_path = extra_env.get("PATH")
                env.update(extra_env)
                if extra_path:
                    env["PATH"] = f"{bin_dir}:{extra_path}"
            return subprocess.run(
                ["/bin/sh", str(script_path), *extra_args, manifest_url],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )

        # 1. Valid signed bundle with --download-only and tricky cache-dir path (JSON escaped).
        tricky_cache = self.tmp / 'cache"quote'
        proc_ok = run_install(
            {
                manifest_url: (200, {}, valid_manifest_bytes),
                manifest_sig_url: (200, {}, valid_manifest_sig_bytes),
                bundle_url: (200, {}, valid_archive_bytes),
            },
            ["--download-only", "--cache-dir", str(tricky_cache)],
        )
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
        parsed_out = json.loads(proc_ok.stdout)
        self.assertTrue(parsed_out["verified"])
        self.assertEqual(parsed_out["version"], project_version())
        self.assertIn('cache"quote', parsed_out["archive"])
        self.assertTrue((tricky_cache / "latest.json.sig").is_file())

        # 2. REL-01: Bundle signed with ROGUE key MUST be rejected even when SHA-256 matches!
        rogue_tar = self.tmp / "rogue.tar.gz"
        rogue_sz, rogue_sha = pub.write_deterministic_targz(rogue_dir, rogue_tar)
        rogue_manifest = dict(prepared["manifest"])
        rogue_manifest["bundle"] = {"url": bundle_url, "bytes": rogue_sz, "sha256": rogue_sha}
        rogue_manifest_bytes = json.dumps(rogue_manifest).encode("utf-8")
        proc_rogue = run_install(
            {
                manifest_url: (200, {}, rogue_manifest_bytes),
                manifest_sig_url: (200, {}, sign_manifest(rogue_manifest_bytes)),
                bundle_url: (200, {}, rogue_tar.read_bytes()),
            },
            ["--download-only"],
        )
        self.assertNotEqual(proc_rogue.returncode, 0)
        self.assertIn("signature", proc_rogue.stderr.lower())

        # 3. REL-02: Inherited env vars MUST NOT bypass manifest validation failure!
        bad_manifest = dict(prepared["manifest"], schema="wrong.schema.v9")
        bad_manifest_bytes = json.dumps(bad_manifest).encode("utf-8")
        proc_env = run_install(
            {
                manifest_url: (200, {}, bad_manifest_bytes),
                manifest_sig_url: (200, {}, sign_manifest(bad_manifest_bytes)),
            },
            ["--download-only"],
            extra_env={
                "REL_VERSION": project_version(),
                "REL_COMMIT": "a" * 40,
                "BUNDLE_URL": bundle_url,
                "BUNDLE_BYTES": str(len(valid_archive_bytes)),
                "BUNDLE_SHA256": prepared["bundle_sha256"],
            },
        )
        self.assertNotEqual(proc_env.returncode, 0)
        self.assertIn("Unexpected release manifest schema", proc_env.stderr)

        # 4. REL-03: Path traversal in REL_COMMIT must be rejected before touching filesystem!
        trav_manifest = dict(prepared["manifest"], commit="../../../tmp/evil")
        trav_manifest_bytes = json.dumps(trav_manifest).encode("utf-8")
        proc_trav = run_install(
            {
                manifest_url: (200, {}, trav_manifest_bytes),
                manifest_sig_url: (200, {}, sign_manifest(trav_manifest_bytes)),
            },
            ["--download-only"],
        )
        self.assertNotEqual(proc_trav.returncode, 0)
        self.assertIn("Invalid release commit", proc_trav.stderr)

        # 5. REL-03: Cross-origin HTTPS 302 redirect MUST be rejected!
        proc_redir = run_install(
            {
                manifest_url: (200, {}, valid_manifest_bytes),
                manifest_sig_url: (200, {}, valid_manifest_sig_bytes),
                bundle_url: (302, {"Location": "https://evil.example.com/pwn.tar.gz"}, b""),
            },
            ["--download-only"],
        )
        self.assertNotEqual(proc_redir.returncode, 0)
        self.assertIn("cross-origin redirect", proc_redir.stderr)

        # 6. REL-03: Symlink member inside .tar.gz MUST be rejected!
        sym_tar = self.tmp / "symlink.tar.gz"
        with (
            sym_tar.open("wb") as raw,
            gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as gz,
            tarfile.open(fileobj=gz, mode="w") as tar,
        ):
            info = tarfile.TarInfo("bin/miro-ego")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/shadow"
            tar.addfile(info)
        sym_bytes = sym_tar.read_bytes()
        sym_manifest = dict(prepared["manifest"])
        sym_manifest["bundle"] = {
            "url": bundle_url,
            "bytes": len(sym_bytes),
            "sha256": hashlib.sha256(sym_bytes).hexdigest(),
        }
        sym_manifest_bytes = json.dumps(sym_manifest).encode("utf-8")
        proc_sym = run_install(
            {
                manifest_url: (200, {}, sym_manifest_bytes),
                manifest_sig_url: (200, {}, sign_manifest(sym_manifest_bytes)),
                bundle_url: (200, {}, sym_bytes),
            },
            ["--download-only"],
        )
        self.assertNotEqual(proc_sym.returncode, 0)
        self.assertIn("non-regular archive member", proc_sym.stderr)

        # 7. REL-03: Oversized stream exceeding bundle.bytes MUST be aborted!
        proc_over = run_install(
            {
                manifest_url: (200, {}, valid_manifest_bytes),
                manifest_sig_url: (200, {}, valid_manifest_sig_bytes),
                bundle_url: (200, {}, valid_archive_bytes + b"EXTRA_OVERFLOW_BYTES"),
            },
            ["--download-only"],
        )
        self.assertNotEqual(proc_over.returncode, 0)
        self.assertIn("exceeded maximum allowed", proc_over.stderr)

        # 8. REL-01: Upgrade path delegates to installed /opt/miro-ego/current/bin/miro-ego!
        fake_installed = self.tmp / "opt-current-miro-ego"
        invoked_log = self.tmp / "upgrade-invoked.log"
        fake_installed.write_text(
            f'#!/bin/sh\necho "INSTALLED:$*" > {str(invoked_log)!r}\n', encoding="utf-8"
        )
        fake_installed.chmod(0o755)
        fake_sudo_dir = self.tmp / "sudo-bin"
        fake_sudo_dir.mkdir()
        (fake_sudo_dir / "sudo").write_text('#!/bin/sh\nexec "$@"\n', encoding="utf-8")
        (fake_sudo_dir / "sudo").chmod(0o755)
        patched_install = self.tmp / "install-upgrade-test.sh"
        patched_text = (
            install_sh.read_text(encoding="utf-8")
            .replace("/opt/miro-ego/current/bin/miro-ego", str(fake_installed))
            .replace('if platform.machine() != "aarch64":', "if False:")
        )
        patched_install.write_text(patched_text, encoding="utf-8")
        patched_install.chmod(0o755)
        proc_up = run_install(
            {
                manifest_url: (200, {}, valid_manifest_bytes),
                manifest_sig_url: (200, {}, valid_manifest_sig_bytes),
                bundle_url: (200, {}, valid_archive_bytes),
            },
            [],
            extra_env={"PATH": f"{fake_sudo_dir}:{os.environ.get('PATH', '')}"},
            script_path=patched_install,
        )
        self.assertEqual(proc_up.returncode, 0, proc_up.stderr)
        self.assertTrue(invoked_log.is_file())
        self.assertIn("INSTALLED:deploy install ", invoked_log.read_text(encoding="utf-8"))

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

    def test_publish_to_oss_detects_concurrent_latest_json_etag_race(self) -> None:
        # REL-11: publish_to_oss reads latest.json ETag and aborts if ETag changed mid-publish.
        bundle_dir, pub_key = self._build_sample_bundle(
            mock_encoder=False, signing_seed_hex="66" * 32, name="bundle-etag"
        )
        out = self.tmp / "oss-etag"
        prepared = pub.prepare(
            bundle_dir, out, self.config, public_key_hex=pub_key, signing_seed_hex="66" * 32
        )

        uploaded_keys: list[str] = []
        head_etag = ["etag-v2-raced"]
        lock_store: dict[str, bytes] = {}

        class NoSuchKey(Exception):
            status = 404

        class ObjectAlreadyExists(Exception):
            status = 409

        class FakeObj:
            def __init__(self, body: bytes, etag: str) -> None:
                self._body = body
                self.etag = etag

            def read(self, n: int = -1) -> bytes:
                return self._body if n < 0 else self._body[:n]

        class FakeBucket:
            def __init__(self, *_a: object, **_kw: object) -> None:
                pass

            def get_object(self, key: str) -> FakeObj:
                if key.endswith(".publish.lock"):
                    if key not in lock_store:
                        raise NoSuchKey(key)
                    return FakeObj(lock_store[key], "lock-etag")
                prior = json.dumps({"version": "0.2.16"}).encode("utf-8")
                return FakeObj(prior, "etag-v1")

            def head_object(self, _key: str) -> FakeObj:
                return FakeObj(b"", head_etag[0])

            def put_object(self, key: str, data: bytes, headers: dict[str, str]) -> None:
                if headers.get("x-oss-forbid-overwrite") == "true" and key in lock_store:
                    raise ObjectAlreadyExists(key)
                lock_store[key] = data

            def delete_object(self, key: str) -> None:
                lock_store.pop(key, None)

            def put_object_from_file(self, key: str, _local: str, headers: dict[str, str]) -> None:
                uploaded_keys.append(key)

        fake_oss2 = types.ModuleType("oss2")
        fake_oss2.exceptions = types.SimpleNamespace(
            NoSuchKey=NoSuchKey, ObjectAlreadyExists=ObjectAlreadyExists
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
            self.assertRaisesRegex(RuntimeError, "Concurrent OSS release modification"),
        ):
            pub.publish_to_oss(prepared, self.config, aliyun_profile=None)

        # Immutable uploads ran, but neither mutable latest.json nor install.sh was touched!
        self.assertFalse(
            any(k.endswith("latest.json") or k.endswith("install.sh") for k in uploaded_keys)
        )

        # When ETag matches, latest.json.sig is uploaded right before latest.json then install.sh!
        uploaded_keys.clear()
        head_etag[0] = "etag-v1"
        with (
            patch.dict(sys.modules, {"oss2": fake_oss2, "oss2.credentials": fake_creds}),
            patch.dict(os.environ, {"OSS_ACCESS_KEY_ID": "id", "OSS_ACCESS_KEY_SECRET": "sec"}),
            patch.object(pub, "verify_anonymous_download"),
        ):
            pub.publish_to_oss(prepared, self.config, aliyun_profile=None)
        self.assertEqual(
            uploaded_keys[-3:],
            ["rdk-x5/latest.json.sig", "rdk-x5/latest.json", "rdk-x5/install.sh"],
        )
        self.assertEqual(lock_store, {})

    def test_publish_to_oss_initial_latest_409_retry_and_lock_contention(self) -> None:
        # R2-REL-10: initial latest.json bootstrap 409 on retry succeeds via readback verification,
        # while active .publish.lock blocks concurrent publishes and stale lock is reclaimed.
        bundle_dir, pub_key = self._build_sample_bundle(
            mock_encoder=False, signing_seed_hex="67" * 32, name="bundle-r2-rel-10"
        )
        out = self.tmp / "oss-r2-rel-10"
        prepared = pub.prepare(
            bundle_dir, out, self.config, public_key_hex=pub_key, signing_seed_hex="67" * 32
        )

        class NoSuchKey(Exception):
            status = 404

        class ObjectAlreadyExists(Exception):
            status = 409

        class RequestError(Exception):
            status = 0

        class FakeObj:
            def __init__(self, body: bytes, etag: str = "e1") -> None:
                self._body = body
                self.etag = etag

            def read(self, n: int = -1) -> bytes:
                return self._body if n < 0 else self._body[:n]

        lock_store: dict[str, bytes] = {}
        uploaded: list[str] = []
        latest_attempts = [0]

        class BootstrapBucket:
            def __init__(self, *_a: object, **_kw: object) -> None:
                pass

            def get_object(self, key: str) -> FakeObj:
                if key.endswith(".publish.lock"):
                    if key not in lock_store:
                        raise NoSuchKey(key)
                    return FakeObj(lock_store[key])
                raise NoSuchKey(key)

            def put_object(self, key: str, data: bytes, headers: dict[str, str]) -> None:
                if headers.get("x-oss-forbid-overwrite") == "true" and key in lock_store:
                    raise ObjectAlreadyExists(key)
                lock_store[key] = data

            def delete_object(self, key: str) -> None:
                lock_store.pop(key, None)

            def put_object_from_file(self, key: str, _local: str, headers: dict[str, str]) -> None:
                if key.endswith("/latest.json"):
                    latest_attempts[0] += 1
                    self.assert_forbid = headers.get("x-oss-forbid-overwrite")
                    if latest_attempts[0] == 1:
                        raise RequestError("simulated timeout after server commit")
                    if latest_attempts[0] == 2:
                        raise ObjectAlreadyExists("FileAlreadyExists on retry")
                uploaded.append(key)

        fake_oss2 = types.ModuleType("oss2")
        fake_oss2.exceptions = types.SimpleNamespace(
            NoSuchKey=NoSuchKey, ObjectAlreadyExists=ObjectAlreadyExists
        )
        fake_oss2.ProviderAuthV4 = lambda p: p  # type: ignore[attr-defined]
        fake_oss2.Bucket = BootstrapBucket  # type: ignore[attr-defined]
        fake_creds = types.ModuleType("oss2.credentials")
        fake_creds.EnvironmentVariableCredentialsProvider = lambda: "env"  # type: ignore[attr-defined]
        fake_creds.StaticCredentialsProvider = lambda *a: a  # type: ignore[attr-defined]

        # 1. Retry after timed-out attempt 0 hits 409 -> verifies readback & uploads install.sh.
        with (
            patch.dict(sys.modules, {"oss2": fake_oss2, "oss2.credentials": fake_creds}),
            patch.dict(os.environ, {"OSS_ACCESS_KEY_ID": "id", "OSS_ACCESS_KEY_SECRET": "sec"}),
            patch.object(pub, "verify_anonymous_download") as verify_mock,
            patch.object(pub.time, "sleep"),
        ):
            pub.publish_to_oss(prepared, self.config, aliyun_profile=None)
        self.assertEqual(latest_attempts[0], 2)
        self.assertTrue(any(k.endswith("/install.sh") for k in uploaded))
        self.assertEqual(verify_mock.call_count, 6)
        self.assertEqual(lock_store, {})

        # 2. Active lock held by another publisher blocks immediately before any upload!
        uploaded.clear()
        lock_store["rdk-x5/.publish.lock"] = json.dumps(
            {"lock_id": "other", "acquired_at": 10**10, "expires_at": 10**12}
        ).encode("utf-8")
        with (
            patch.dict(sys.modules, {"oss2": fake_oss2, "oss2.credentials": fake_creds}),
            patch.dict(os.environ, {"OSS_ACCESS_KEY_ID": "id", "OSS_ACCESS_KEY_SECRET": "sec"}),
            patch.object(pub, "verify_anonymous_download"),
            self.assertRaisesRegex(RuntimeError, "publish lock is active"),
        ):
            pub.publish_to_oss(prepared, self.config, aliyun_profile=None)
        self.assertEqual(uploaded, [])

        # 3. Expired stale lock is reclaimed atomically and publish succeeds!
        latest_attempts[0] = 0
        lock_store["rdk-x5/.publish.lock"] = json.dumps(
            {"lock_id": "stale", "acquired_at": 1, "expires_at": 2}
        ).encode("utf-8")
        with (
            patch.dict(sys.modules, {"oss2": fake_oss2, "oss2.credentials": fake_creds}),
            patch.dict(os.environ, {"OSS_ACCESS_KEY_ID": "id", "OSS_ACCESS_KEY_SECRET": "sec"}),
            patch.object(pub, "verify_anonymous_download"),
            patch.object(pub.time, "sleep"),
        ):
            pub.publish_to_oss(prepared, self.config, aliyun_profile=None)
        self.assertTrue(any(k.endswith("/install.sh") for k in uploaded))
        self.assertEqual(lock_store, {})

        # 4. Least-privilege RAM key (oss:DeleteObject denied + private GetObject denied -> 403):
        #    reclaims legacy private lock via public-read overwrite + readback, marks lock released
        #    with public-read ACL on finish, and allows immediate subsequent publishes!
        class AccessDenied(Exception):
            status = 403
            code = "AccessDenied"

        lock_acl = {"rdk-x5/.publish.lock": "private"}

        class NoDeletePrivateDeniedBucket(BootstrapBucket):
            def get_object(self, key: str) -> FakeObj:
                if key.endswith(".publish.lock") and lock_acl.get(key) != "public-read":
                    raise AccessDenied("private object GetObject denied by RAM policy")
                return super().get_object(key)

            def put_object(self, key: str, data: bytes, headers: dict[str, str]) -> None:
                super().put_object(key, data, headers)
                lock_acl[key] = headers.get("x-oss-object-acl", "private")

            def delete_object(self, _key: str) -> None:
                raise AccessDenied("DeleteObject denied by RAM policy")

        fake_oss2_nodelete = types.ModuleType("oss2")
        fake_oss2_nodelete.exceptions = types.SimpleNamespace(
            NoSuchKey=NoSuchKey, ObjectAlreadyExists=ObjectAlreadyExists
        )
        fake_oss2_nodelete.ProviderAuthV4 = lambda p: p  # type: ignore[attr-defined]
        fake_oss2_nodelete.Bucket = NoDeletePrivateDeniedBucket  # type: ignore[attr-defined]

        uploaded.clear()
        latest_attempts[0] = 0
        lock_store["rdk-x5/.publish.lock"] = json.dumps(
            {"lock_id": "stale-from-prior", "acquired_at": 1, "expires_at": 2}
        ).encode("utf-8")
        with (
            patch.dict(sys.modules, {"oss2": fake_oss2_nodelete, "oss2.credentials": fake_creds}),
            patch.dict(os.environ, {"OSS_ACCESS_KEY_ID": "id", "OSS_ACCESS_KEY_SECRET": "sec"}),
            patch.object(pub, "verify_anonymous_download"),
            patch.object(pub.time, "sleep"),
            patch.object(pub, "_urlopen_https", side_effect=AccessDenied("private anonymous")),
        ):
            pub.publish_to_oss(prepared, self.config, aliyun_profile=None)
        self.assertTrue(any(k.endswith("/install.sh") for k in uploaded))
        self.assertEqual(lock_acl["rdk-x5/.publish.lock"], "public-read")
        released_doc = json.loads(lock_store["rdk-x5/.publish.lock"].decode("utf-8"))
        self.assertTrue(released_doc["released"])
        self.assertEqual(released_doc["expires_at"], 0)

        # Immediate second publish reclaims the released marker even within the 900s TTL.
        uploaded.clear()
        latest_attempts[0] = 0
        with (
            patch.dict(sys.modules, {"oss2": fake_oss2_nodelete, "oss2.credentials": fake_creds}),
            patch.dict(os.environ, {"OSS_ACCESS_KEY_ID": "id", "OSS_ACCESS_KEY_SECRET": "sec"}),
            patch.object(pub, "verify_anonymous_download"),
            patch.object(pub.time, "sleep"),
        ):
            pub.publish_to_oss(prepared, self.config, aliyun_profile=None)
        self.assertTrue(any(k.endswith("/install.sh") for k in uploaded))

    @unittest.skipUnless(os.name == "posix" and Path("/bin/sh").exists(), "POSIX /bin/sh required")
    def test_install_sh_r2_cache_dir_ustar_pax_origin_and_dash_signal_traps(self) -> None:
        # Regression tests for R2-REL-03, R2-REL-06, and R2-REL-09.
        import signal
        import time as _time

        prod_seed = "88" * 32
        bundle_dir, pub_key = self._build_sample_bundle(
            mock_encoder=False, signing_seed_hex=prod_seed, name="bundle-r2-inst"
        )
        out = self.tmp / "oss-r2-inst"
        prepared = pub.prepare(
            bundle_dir, out, self.config, public_key_hex=pub_key, signing_seed_hex=prod_seed
        )
        install_sh = out / "install.sh"
        manifest_url = self.config["public_base_url"].rstrip("/") + "/latest.json"
        manifest_sig_url = manifest_url + ".sig"
        bundle_url = prepared["manifest"]["bundle"]["url"]
        valid_manifest_bytes = (out / "latest.json").read_bytes()
        valid_manifest_sig_bytes = (out / "latest.json.sig").read_bytes()
        valid_archive_bytes = (out / "bundle.tar.gz").read_bytes()

        def sign_manifest(raw_bytes: bytes) -> bytes:
            sig_hex, _ = pub.sign_release_manifest_bytes(
                raw_bytes, bytes.fromhex(prod_seed), channel="production"
            )
            return f"{sig_hex}\n".encode("ascii")

        # R2-REL-06: Produced bundle.tar.gz must use pure USTAR_FORMAT (no PAX/GNU headers).
        with gzip.open(out / "bundle.tar.gz", "rb") as gz:
            first_hdr = gz.read(512)
            self.assertEqual(first_hdr[257:263], b"ustar\x00")
            self.assertNotIn(first_hdr[156:157], (b"x", b"g", b"L", b"K"))

        def run_install(
            routes: dict[str, tuple[int, dict[str, str], bytes]],
            extra_args: list[str],
            *,
            url_arg: str = manifest_url,
            script_path: Path = install_sh,
        ) -> subprocess.CompletedProcess[str]:
            bin_dir = self.tmp / f"r2-bin-{hashlib.sha256(os.urandom(8)).hexdigest()[:8]}"
            bin_dir.mkdir()
            _install_mock_curl(bin_dir, routes)
            env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}
            return subprocess.run(
                ["/bin/sh", str(script_path), *extra_args, url_arg],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )

        # R2-REL-03(1): Symlink --cache-dir must be rejected.
        real_dir = self.tmp / "real-cache"
        real_dir.mkdir(mode=0o700)
        sym_cache = self.tmp / "sym-cache"
        sym_cache.symlink_to(real_dir)
        proc_sym = run_install({}, ["--download-only", "--cache-dir", str(sym_cache)])
        self.assertNotEqual(proc_sym.returncode, 0)
        self.assertIn("symlink", proc_sym.stderr.lower())

        # R2-REL-03(2): World-writable --cache-dir (e.g. /tmp or 0777) must be rejected.
        ww_cache = self.tmp / "world-writable-cache"
        ww_cache.mkdir()
        ww_cache.chmod(0o777)
        proc_ww = run_install({}, ["--download-only", "--cache-dir", str(ww_cache)])
        self.assertNotEqual(proc_ww.returncode, 0)
        self.assertIn("unsafe permissions", proc_ww.stderr.lower())

        # R2-REL-03(3): Pre-planted .verified-bundle-dir symlink in --cache-dir is NEVER followed!
        safe_cache = self.tmp / "safe-cache-r2"
        safe_cache.mkdir(mode=0o700)
        victim = self.tmp / "victim-file"
        victim.write_text("untouched", encoding="utf-8")
        (safe_cache / ".verified-bundle-dir").symlink_to(victim)
        proc_safe = run_install(
            {
                manifest_url: (200, {}, valid_manifest_bytes),
                manifest_sig_url: (200, {}, valid_manifest_sig_bytes),
                bundle_url: (200, {}, valid_archive_bytes),
            },
            ["--download-only", "--cache-dir", str(safe_cache)],
        )
        self.assertEqual(proc_safe.returncode, 0, proc_safe.stderr)
        self.assertEqual(victim.read_text(encoding="utf-8"), "untouched")

        # R2-REL-06(1): Malicious .tar.gz with 50 MiB PAX 'x' header rejected pre-signature!
        def _make_raw_ustar_header(name: bytes, size: int, typeflag: bytes) -> bytes:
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

        pax_x_tar = gzip.compress(
            _make_raw_ustar_header(b"PaxHeader", 50 * 1024 * 1024, b"x") + b"\x00" * 1024,
            mtime=0,
        )
        pax_manifest = dict(prepared["manifest"])
        pax_manifest["bundle"] = {
            "url": bundle_url,
            "bytes": len(pax_x_tar),
            "sha256": hashlib.sha256(pax_x_tar).hexdigest(),
        }
        pax_manifest_bytes = json.dumps(pax_manifest).encode("utf-8")
        proc_pax_x = run_install(
            {
                manifest_url: (200, {}, pax_manifest_bytes),
                manifest_sig_url: (200, {}, sign_manifest(pax_manifest_bytes)),
                bundle_url: (200, {}, pax_x_tar),
            },
            ["--download-only"],
        )
        self.assertNotEqual(proc_pax_x.returncode, 0)
        self.assertIn("PAX/GNU", proc_pax_x.stderr)

        # R2-REL-06(2): 5000 stacked PAX 'g' headers rejected immediately (zero RecursionError!).
        stacked_g = gzip.compress(
            _make_raw_ustar_header(b"pax_global_header", 0, b"g") * 5000 + b"\x00" * 1024,
            mtime=0,
        )
        g_manifest = dict(prepared["manifest"])
        g_manifest["bundle"] = {
            "url": bundle_url,
            "bytes": len(stacked_g),
            "sha256": hashlib.sha256(stacked_g).hexdigest(),
        }
        g_manifest_bytes = json.dumps(g_manifest).encode("utf-8")
        proc_pax_g = run_install(
            {
                manifest_url: (200, {}, g_manifest_bytes),
                manifest_sig_url: (200, {}, sign_manifest(g_manifest_bytes)),
                bundle_url: (200, {}, stacked_g),
            },
            ["--download-only"],
        )
        self.assertNotEqual(proc_pax_g.returncode, 0)
        self.assertIn("PAX/GNU", proc_pax_g.stderr)
        self.assertNotIn("RecursionError", proc_pax_g.stderr)

        # R2-REL-09(1): Same-origin :443 redirect succeeds; userinfo@ rejected!
        import urllib.parse

        parsed_b = urllib.parse.urlparse(bundle_url)
        redir_443_url = f"https://{parsed_b.hostname}:443{parsed_b.path}"
        proc_443 = run_install(
            {
                manifest_url: (200, {}, valid_manifest_bytes),
                manifest_sig_url: (200, {}, valid_manifest_sig_bytes),
                bundle_url: (302, {"Location": redir_443_url}, b""),
                redir_443_url: (200, {}, valid_archive_bytes),
            },
            ["--download-only"],
        )
        self.assertEqual(proc_443.returncode, 0, proc_443.stderr)

        userinfo_url = manifest_url.replace("https://", "https://attacker:pw@", 1)
        proc_ui = run_install({}, ["--download-only"], url_arg=userinfo_url)
        self.assertNotEqual(proc_ui.returncode, 0)
        self.assertIn("userinfo", proc_ui.stderr.lower())

        # R2-REL-09(2): /bin/sh (dash) SIGTERM trap actually exits 143 & cleans STAGE_DIR!
        install_text = install_sh.read_text(encoding="utf-8")
        self.assertIn("trap 'exit 143' TERM", install_text)
        self.assertIn("trap 'exit 130' INT", install_text)
        self.assertIn("trap 'exit 129' HUP", install_text)
        marker_file = self.tmp / "continued-after-term"
        ready_file = self.tmp / "trap-ready"
        probe_sh = self.tmp / "dash-trap-probe.sh"
        probe_sh.write_text(
            f"""#!/bin/sh
set -eu
STAGE_DIR="$(mktemp -d)"
printf '%s\\n' "$STAGE_DIR" > {str(ready_file)!r}
trap 'rm -rf "$STAGE_DIR"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
sleep 10 &
wait $!
echo "CONTINUED" > {str(marker_file)!r}
""",
            encoding="utf-8",
        )
        proc_sig = subprocess.Popen(["/bin/sh", str(probe_sh)])
        for _ in range(50):
            if ready_file.is_file() and ready_file.read_text(encoding="utf-8").strip():
                break
            _time.sleep(0.05)
        stage_created = Path(ready_file.read_text(encoding="utf-8").strip())
        self.assertTrue(stage_created.is_dir())
        proc_sig.send_signal(signal.SIGTERM)
        rc = proc_sig.wait(timeout=5)
        self.assertEqual(rc, 143)
        self.assertFalse(marker_file.exists())
        self.assertFalse(stage_created.exists())

    def test_build_bundle_deterministic_targz_and_refuses_cli_signing_seed_argv(self) -> None:
        # REL-19: .tar.gz archives built by build_rdk_x5_bundle must be byte-for-byte identical.
        miro_bin = self.tmp / "miro-det"
        enc_bin = self.tmp / "enc-det"
        miro_bin.write_bytes(_make_fake_aarch64_elf(b"det-miro"))
        enc_bin.write_bytes(_make_fake_aarch64_elf(b"det-enc"))
        gz1 = self.tmp / "det-one.tar.gz"
        gz2 = self.tmp / "det-two.tar.gz"
        build_bundle(
            miro_ego_bin=miro_bin,
            encoder_bin=enc_bin,
            output=self.tmp / "det-dir-1",
            archive=gz1,
            version=project_version(),
            commit="a" * 40,
            allow_dev_signing_key=True,
        )
        build_bundle(
            miro_ego_bin=miro_bin,
            encoder_bin=enc_bin,
            output=self.tmp / "det-dir-2",
            archive=gz2,
            version=project_version(),
            commit="a" * 40,
            allow_dev_signing_key=True,
        )
        self.assertEqual(pub.sha256_file(gz1), pub.sha256_file(gz2))
        # Gzip header mtime bytes [4:8] must be 0.
        self.assertEqual(gz1.read_bytes()[4:8], b"\x00\x00\x00\x00")

        # REL-04: Passing --signing-seed-hex on CLI argv must be refused.
        with self.assertRaisesRegex(ValueError, "CLI argv is forbidden"):
            builder.main(
                [
                    "--miro-ego-bin",
                    str(miro_bin),
                    "--encoder-bin",
                    str(enc_bin),
                    "--output",
                    str(self.tmp / "argv-denied"),
                    "--signing-seed-hex",
                    "77" * 32,
                ]
            )

    def test_ci_workflows_and_release_profile_hardening_invariants(self) -> None:
        # Verify R2-REL-01, R2-REL-02, R2-REL-14, R2-REL-15, and Round-1 workflow invariants.
        ci_raw = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        bundle_raw = (ROOT / ".github" / "workflows" / "rdk-x5-bundle.yml").read_text(
            encoding="utf-8"
        )
        ci_doc = yaml.safe_load(ci_raw)
        bundle_doc = yaml.safe_load(bundle_raw)

        # Workflow permissions are read-only; contents:write ONLY on publish-github-release.
        self.assertEqual(ci_doc["permissions"], {"contents": "read"})
        self.assertEqual(bundle_doc["permissions"], {"contents": "read"})
        for job_name, job_cfg in bundle_doc["jobs"].items():
            perms = job_cfg.get("permissions")
            if job_name == "publish-github-release":
                self.assertEqual(perms, {"contents": "write"})
            else:
                self.assertNotEqual(perms, {"contents": "write"})

        # Never pass --signing-seed-hex on argv; non-release jobs never receive prod secrets.
        self.assertNotIn("--signing-seed-hex", bundle_raw)
        for non_release_job in (
            "prepare",
            "verify-host",
            "verify-rust-clippy",
            "verify-rust-test",
            "build-smoke",
        ):
            job_json = json.dumps(bundle_doc["jobs"][non_release_job])
            self.assertNotIn("secrets.MIRO_EGO_RELEASE_SIGNING_SEED_HEX", job_json)
            self.assertNotIn("secrets.OSS_ACCESS_KEY_ID", job_json)
            self.assertNotIn("secrets.OSS_ACCESS_KEY_SECRET", job_json)
            self.assertNotIn("secrets.HOBOT_SDK_SYSROOT_URL", job_json)
            self.assertNotIn("secrets.HOBOT_SDK_SYSROOT_SHA256", job_json)

        # REL-02 & REL-03: Production release is split into zero-cache build-release-unsigned,
        # wheel-only sign-release (signing seed ONLY), and publish-release (OSS keys ONLY),
        # all under environment: release.
        self.assertNotIn("release", bundle_doc["jobs"])
        self.assertNotIn("sign-and-publish-release", bundle_doc["jobs"])
        build_rel = bundle_doc["jobs"]["build-release-unsigned"]
        sign_rel = bundle_doc["jobs"]["sign-release"]
        pub_rel = bundle_doc["jobs"]["publish-release"]
        gh_rel = bundle_doc["jobs"]["publish-github-release"]
        self.assertEqual(build_rel["environment"], "release")
        self.assertEqual(sign_rel["environment"], "release")
        self.assertEqual(pub_rel["environment"], "release")
        self.assertEqual(gh_rel["environment"], "release")
        self.assertEqual(pub_rel["concurrency"]["group"], "miro-ego-oss-publish")
        self.assertIn("concurrency", gh_rel)

        # Zero caches in prepare and all production release jobs.
        prep_dump = json.dumps(bundle_doc["jobs"]["prepare"])
        self.assertNotIn("setup-uv@", prep_dump)
        self.assertNotIn("uv sync", prep_dump)
        self.assertNotIn('"enable-cache": true', prep_dump)
        for prod_name, prod_job in (
            ("build-release-unsigned", build_rel),
            ("sign-release", sign_rel),
            ("publish-release", pub_rel),
        ):
            prod_dump = json.dumps(prod_job)
            self.assertNotIn("actions/cache@", prod_dump, prod_name)
            self.assertNotIn("Swatinem/rust-cache@", prod_dump, prod_name)
            self.assertNotIn('"enable-cache": true', prod_dump, prod_name)
            self.assertIn("--require-hashes --no-deps --no-cache", prod_dump, prod_name)

        # build-release-unsigned: zero seed/OSS, --only-binary :all:, CAP-07 hardening + readelf.
        build_rel_dump = json.dumps(build_rel)
        self.assertNotIn("MIRO_EGO_RELEASE_SIGNING_SEED_HEX", build_rel_dump)
        self.assertNotIn("OSS_ACCESS_KEY_", build_rel_dump)
        self.assertIn("HOBOT_SDK_SYSROOT_URL", build_rel_dump)
        self.assertIn("HOBOT_SDK_SYSROOT_SHA256", build_rel_dump)
        self.assertIn("--only-binary :all:", build_rel_dump)
        self.assertIn(
            "--proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 180",
            build_rel_dump,
        )
        self.assertNotIn("CARGO_PROFILE_RELEASE_LTO", build_rel_dump)
        for flag in (
            "-mcpu=cortex_a55",
            "-fPIE",
            "-pie",
            "-fstack-protector-strong",
            "-D_FORTIFY_SOURCE=2",
            "-Wl,-z,relro,-z,now",
            "-Wl,-z,noexecstack",
            "readelf -lW",
            "__stack_chk_fail",
        ):
            self.assertIn(flag, build_rel_dump)

        # sign-release: wheel-only requirements-sign.txt, seed ONLY, zero OSS creds/compilers.
        sign_dump = json.dumps(sign_rel)
        self.assertNotIn("cargo ", sign_dump)
        self.assertNotIn("rustup ", sign_dump)
        self.assertNotIn("zig ", sign_dump)
        self.assertNotIn("uv sync", sign_dump)
        self.assertNotIn("apt-get", sign_dump)
        self.assertNotIn("requirements-oss.txt", sign_dump)
        self.assertNotIn("OSS_ACCESS_KEY_", sign_dump)
        self.assertNotIn("secrets.OSS_ACCESS_KEY", sign_dump)
        self.assertNotIn("secrets.OSS_ENDPOINT", sign_dump)
        self.assertNotIn("secrets.OSS_BUCKET", sign_dump)
        self.assertIn(
            "vars.OSS_PUBLIC_BASE_URL || secrets.OSS_PUBLIC_BASE_URL",
            sign_dump,
        )
        self.assertIn("requirements-sign.txt", sign_dump)
        self.assertIn("--require-hashes --no-deps --no-cache --only-binary :all:", sign_dump)
        self.assertIn("sha256sum --check --strict", sign_dump)
        self.assertIn("MIRO_EGO_RELEASE_SIGNING_SEED_HEX", sign_dump)
        for out_key in (
            "bundle_tar_gz_sha256",
            "latest_json_sha256",
            "latest_json_sig_sha256",
            "delta_json_sha256",
            "delta_json_sig_sha256",
            "install_sh_sha256",
            "release_notes_sha256",
        ):
            self.assertIn(out_key, sign_rel["outputs"])
        self.assertIn("--emit-delta", sign_dump)
        self.assertIn("--fetch-previous-release", sign_dump)

        # requirements-sign.txt contains ONLY binary wheel deps (cryptography, cffi, pycparser).
        req_sign_raw = (ROOT / ".github" / "workflows" / "requirements-sign.txt").read_text(
            encoding="utf-8"
        )
        self.assertIn("cryptography==", req_sign_raw)
        self.assertIn("cffi==", req_sign_raw)
        self.assertIn("pycparser==", req_sign_raw)
        self.assertNotIn("oss2==", req_sign_raw)
        self.assertNotIn("crcmod==", req_sign_raw)

        # publish-release: OSS keys + public key ONLY, ZERO signing seed, checks all 7 digests.
        pub_dump = json.dumps(pub_rel)
        self.assertNotIn("MIRO_EGO_RELEASE_SIGNING_SEED_HEX", pub_dump)
        self.assertNotIn("cargo ", pub_dump)
        self.assertNotIn("zig ", pub_dump)
        self.assertIn("sha256sum --check --strict", pub_dump)
        self.assertIn("EXPECTED_DELTA_SHA", pub_dump)
        self.assertIn("EXPECTED_DELTA_SIG_SHA", pub_dump)
        self.assertIn("--prepared-dir dist-oss-release", pub_dump)
        self.assertIn("--require-shellcheck", pub_dump)
        self.assertIn("/tmp/miro-ego-oss-venv/bin/python", pub_dump)
        for oss_secret in (
            "OSS_ACCESS_KEY_ID",
            "OSS_ACCESS_KEY_SECRET",
            "OSS_ENDPOINT",
            "OSS_BUCKET",
            "OSS_PUBLIC_BASE_URL",
        ):
            self.assertIn(oss_secret, pub_dump)

        # publish-github-release: tag gate, verifies all 7 files, attaches .sig/delta, no --clobber.
        gh_dump = json.dumps(gh_rel)
        self.assertIn("refs/tags/v*", gh_dump)
        self.assertIn("sha256sum --check --strict", gh_dump)
        self.assertIn("latest.json.sig", gh_dump)
        self.assertIn("delta.json", gh_dump)
        self.assertIn("delta.json.sig", gh_dump)
        self.assertIn("release-notes.txt", gh_dump)
        self.assertNotIn("--clobber", gh_dump)
        self.assertNotIn("dist-oss-dryrun", bundle_raw)

        # R2-REL-02: build-smoke compiles mock encoder in-job and is strictly non-release.
        smoke_job = bundle_doc["jobs"]["build-smoke"]
        smoke_dump = json.dumps(smoke_job)
        self.assertIn("publish_release != 'true'", smoke_job["if"])
        self.assertIn("mock_hobot_sdk.c", smoke_dump)
        self.assertIn("readelf -lW", smoke_dump)
        self.assertIn("--emit-delta", smoke_dump)
        self.assertIn("--prepared-dir dist-oss-release", smoke_dump)

        # R2-REL-15: Parallel CI jobs, 3-way parallel tag verify vs zero-cache release build,
        # pinned rust-toolchain.toml.
        self.assertGreaterEqual(len(ci_doc["jobs"]), 4)
        for verify_job_name in ("verify-host", "verify-rust-clippy", "verify-rust-test"):
            self.assertEqual(bundle_doc["jobs"][verify_job_name]["needs"], "prepare")
            self.assertIn("run_full_checks == 'true'", bundle_doc["jobs"][verify_job_name]["if"])
        self.assertEqual(build_rel["needs"], "prepare")
        self.assertEqual(
            sign_rel["needs"],
            [
                "prepare",
                "verify-host",
                "verify-rust-clippy",
                "verify-rust-test",
                "build-release-unsigned",
            ],
        )
        self.assertEqual(pub_rel["needs"], ["prepare", "sign-release"])
        self.assertEqual(gh_rel["needs"], ["prepare", "sign-release", "publish-release"])
        self.assertNotIn("rustup toolchain install stable", ci_raw)
        self.assertNotIn("rustup toolchain install stable", bundle_raw)
        toolchain_doc = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))
        self.assertRegex(toolchain_doc["toolchain"]["channel"], r"^\d+\.\d+\.\d+\Z")

        # REL-10: ci.yml:build-release uses thin LTO + 16 codegen units for fast PR feedback.
        ci_build_dump = json.dumps(ci_doc["jobs"]["build-release"])
        self.assertIn('"CARGO_PROFILE_RELEASE_LTO": "thin"', ci_build_dump)
        self.assertIn('"CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "16"', ci_build_dump)

        # REL-09: scripts/check.py enforces --locked for cargo clippy and cargo test.
        check_src = (ROOT / "scripts" / "check.py").read_text(encoding="utf-8")
        self.assertIn('"clippy",\n                    "--locked",', check_src)
        self.assertIn('"test", "--locked", "--workspace"', check_src)

        prepare_run = next(
            s["run"]
            for s in bundle_doc["jobs"]["prepare"]["steps"]
            if "publish_release=" in s.get("run", "")
        )
        self.assertIn(
            'GITHUB_EVENT_NAME}" == "push" && "${GITHUB_REF}" == refs/tags/v*', prepare_run
        )
        self.assertIn(
            'GITHUB_EVENT_NAME}" == "workflow_dispatch" && "${INPUT_PUBLISH_OSS}" == "true"',
            prepare_run,
        )

        # Immutable 40-char Action SHA pinning & hashed pip lockfiles.
        self.assertIn("enable-cache: true", ci_raw)
        self.assertRegex(ci_raw, r"Swatinem/rust-cache@[0-9a-f]{40}")
        self.assertRegex(bundle_raw, r"Swatinem/rust-cache@[0-9a-f]{40}")
        self.assertIn("command -v shellcheck", ci_raw)
        self.assertIn("--require-hashes --no-deps", bundle_raw)
        self.assertIn("requirements-cross.txt", bundle_raw)
        self.assertIn("requirements-sign.txt", bundle_raw)
        self.assertIn("requirements-oss.txt", bundle_raw)
        for wf_name, wf_text in (("ci.yml", ci_raw), ("rdk-x5-bundle.yml", bundle_raw)):
            for match in re.finditer(r"^\s*-?\s*uses:\s*([^\s#]+)", wf_text, re.MULTILINE):
                self.assertRegex(
                    match.group(1),
                    r"^[^@]+@[0-9a-f]{40}\Z",
                    f"{wf_name} action not pinned to 40-char SHA: {match.group(1)}",
                )

        # REL-10 & R2-REL-14: Cargo.toml sets opt-level=3 for capture, storage, ring, sha2.
        cargo_doc = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        rel_prof = cargo_doc["profile"]["release"]
        self.assertEqual(rel_prof["opt-level"], "s")
        self.assertEqual(rel_prof["lto"], "fat")
        self.assertEqual(rel_prof["codegen-units"], 1)
        self.assertEqual(rel_prof["panic"], "abort")
        self.assertEqual(rel_prof["strip"], "symbols")
        self.assertEqual(rel_prof["package"]["miro-ego-capture"]["opt-level"], 3)
        self.assertEqual(rel_prof["package"]["miro-ego-storage"]["opt-level"], 3)
        self.assertEqual(rel_prof["package"]["ring"]["opt-level"], 3)
        self.assertEqual(rel_prof["package"]["sha2"]["opt-level"], 3)
        self.assertIn("-ffunction-sections -fdata-sections", bundle_raw)
        self.assertIn("-Wl,--gc-sections -Wl,-s", bundle_raw)

        # REL-11: Unused dissect.* dependencies removed from pyproject.toml and uv.lock.
        pyproject_raw = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        uv_lock_raw = (ROOT / "uv.lock").read_text(encoding="utf-8")
        self.assertNotIn("dissect.", pyproject_raw)
        self.assertNotIn("dissect-", uv_lock_raw)

    def test_dep02_latest_json_sig_payload_channels_prepared_dir_and_install_sh_gate(self) -> None:
        prod_seed = "91" * 32
        bundle_dir, pub_key = self._build_sample_bundle(
            mock_encoder=False, signing_seed_hex=prod_seed, name="bundle-dep02"
        )
        out = self.tmp / "out-dep02"
        prepared = pub.prepare(
            bundle_dir,
            out,
            self.config,
            release_notes="v0.3.4 DEP-02 test",
            public_key_hex=pub_key,
            signing_seed_hex=prod_seed,
            channel="canary-1.0_rc",
        )
        raw_latest = (out / "latest.json").read_bytes()
        raw_sig = (out / "latest.json.sig").read_bytes()
        sig_hex = raw_sig.decode("ascii").strip()

        # Verify EXACT byte-for-byte DEP-02 signing payload matching miro-ego-deploy!
        expected_payload = b"miro-ego.rdk-x5-release-manifest.v1\ncanary-1.0_rc\n" + raw_latest
        self.assertEqual(
            pub.release_manifest_signing_payload(raw_latest, channel="canary-1.0_rc"),
            expected_payload,
        )
        pub._verify_ed25519_signature(pub_key, sig_hex, expected_payload, label="latest.json.sig")
        self.assertEqual(len(raw_sig), 129)
        self.assertTrue(raw_sig.endswith(b"\n"))

        # Schema parity with live v0.3.4 (#[serde(deny_unknown_fields)]): zero unknown keys!
        latest_doc = json.loads(raw_latest.decode("utf-8"))
        self.assertTrue(set(latest_doc).issubset(pub.RELEASE_MANIFEST_ALLOWED_KEYS))
        self.assertNotIn("channel", latest_doc)
        self.assertNotIn("expires_at", latest_doc)

        # Channel validation rejects invalid channel names.
        for bad_ch in ("", "-bad", "UPPER", "has space", "a" * 33, "prod/evil"):
            with self.assertRaisesRegex(ValueError, "Invalid release channel"):
                pub.validate_release_channel(bad_ch)

        # Public-key-ONLY load_and_verify_prepared_release works with ZERO signing seed in env!
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MIRO_EGO_RELEASE_SIGNING_SEED_HEX", None)
            loaded = pub.load_and_verify_prepared_release(
                out,
                self.config,
                public_key_hex=pub_key,
                channel="canary-1.0_rc",
            )
            self.assertEqual(loaded["manifest_sig_sha256"], prepared["manifest_sig_sha256"])

            # Wrong channel fails signature verification.
            with self.assertRaisesRegex(ValueError, "signature"):
                pub.load_and_verify_prepared_release(
                    out,
                    self.config,
                    public_key_hex=pub_key,
                    channel="production",
                )

            # Tampered latest.json fails signature verification.
            bad_out = self.tmp / "out-dep02-tampered"
            shutil.copytree(out, bad_out)
            (bad_out / "latest.json").write_bytes(raw_latest + b" ")
            with self.assertRaisesRegex(ValueError, "signature"):
                pub.load_and_verify_prepared_release(
                    bad_out,
                    self.config,
                    public_key_hex=pub_key,
                    channel="canary-1.0_rc",
                )

            # Tampered install.sh fails deterministic check.
            bad_inst = self.tmp / "out-dep02-badinst"
            shutil.copytree(out, bad_inst)
            (bad_inst / "install.sh").write_bytes((bad_inst / "install.sh").read_bytes() + b"\n#x")
            with self.assertRaisesRegex(ValueError, "install.sh"):
                pub.load_and_verify_prepared_release(
                    bad_inst,
                    self.config,
                    public_key_hex=pub_key,
                    channel="canary-1.0_rc",
                )

        # install.sh rejects missing or wrong-channel latest.json.sig BEFORE requesting bundle_url!
        if os.name == "posix" and Path("/bin/sh").exists():
            manifest_url = self.config["public_base_url"].rstrip("/") + "/latest.json"
            manifest_sig_url = manifest_url + ".sig"
            bin_dir = self.tmp / "dep02-curl-bin"
            bin_dir.mkdir()
            wrong_ch_sig, _ = pub.sign_release_manifest_bytes(
                raw_latest, bytes.fromhex(prod_seed), channel="production"
            )
            _install_mock_curl(
                bin_dir,
                {
                    manifest_url: (200, {}, raw_latest),
                    manifest_sig_url: (200, {}, f"{wrong_ch_sig}\n".encode("ascii")),
                },
            )
            env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}
            proc = subprocess.run(
                ["/bin/sh", str(out / "install.sh"), "--download-only", manifest_url],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("signature", proc.stderr.lower())

    def test_rel01_append_cas_lock_fail_closed_https_and_pre_flip_fencing(self) -> None:
        import urllib.error

        prod_seed = "92" * 32
        bundle_dir, pub_key = self._build_sample_bundle(
            mock_encoder=False, signing_seed_hex=prod_seed, name="bundle-rel01"
        )
        out = self.tmp / "oss-rel01"
        prepared = pub.prepare(
            bundle_dir, out, self.config, public_key_hex=pub_key, signing_seed_hex=prod_seed
        )

        class NoSuchKey(Exception):
            status = 404
            code = "NoSuchKey"

        class AccessDenied(Exception):
            status = 403
            code = "AccessDenied"

        class PositionConflict(Exception):
            status = 409
            code = "PositionNotEqualToLength"

        class ServerError(Exception):
            status = 503
            code = "ServiceUnavailable"

        class FakeObj:
            def __init__(self, body: bytes, etag: str = "e1") -> None:
                self._body = body
                self.etag = etag

            def read(self, n: int = -1) -> bytes:
                return self._body if n < 0 else self._body[:n]

        append_store: dict[str, bytearray] = {}
        acl_store: dict[str, str] = {}
        uploaded_keys: list[str] = []
        force_conflict = [False]
        steal_before_flip = [False]
        fail_lock_read_503 = [False]

        class AppendCasNoDeleteBucket:
            def __init__(self, *_a: object, **_kw: object) -> None:
                pass

            def get_object(self, key: str) -> FakeObj:
                if fail_lock_read_503[0] and key.endswith(".lock"):
                    raise ServerError("transient 503")
                if key in append_store:
                    # Simulate RAM policy denying SDK GetObject on public-read lock -> HTTPS!
                    raise AccessDenied("private sdk get denied")
                raise NoSuchKey(key)

            def append_object(
                self, key: str, position: int, data: bytes, headers: dict[str, str] | None = None
            ) -> None:
                if force_conflict[0]:
                    raise PositionConflict("concurrent append won")
                buf = append_store.get(key)
                cur_len = 0 if buf is None else len(buf)
                if position != cur_len:
                    raise PositionConflict(f"{position} != {cur_len}")
                if buf is None:
                    append_store[key] = bytearray(data)
                    acl_store[key] = (headers or {}).get("x-oss-object-acl", "private")
                else:
                    # Subsequent appends must NOT resend x-oss-object-acl.
                    assert "x-oss-object-acl" not in (headers or {})
                    buf.extend(data)

            def delete_object(self, _key: str) -> None:
                raise AccessDenied("DeleteObject denied")

            def put_object(self, _key: str, _data: bytes, headers: dict[str, str]) -> None:
                raise AssertionError("put_object must not be used when AppendObject CAS works")

            def put_object_from_file(self, key: str, _local: str, headers: dict[str, str]) -> None:
                uploaded_keys.append(key)
                if steal_before_flip[0] and key.endswith(".json.sig") and "/releases/" in key:
                    # Another publisher takes over channel CAS lock right before pointer flip!
                    cas_key = "rdk-x5/.publish-cas.lock"
                    stolen = (
                        json.dumps(
                            {
                                "op": "acquire",
                                "lock_id": "stolen-other",
                                "expires_at": int(pub.time.time()) + 900,
                                "released": False,
                            }
                        )
                        + "\n"
                    ).encode("utf-8")
                    append_store[cas_key].extend(stolen)

        seen_https_urls: list[str] = []

        class FakeHttpsResp:
            def __init__(self, body: bytes) -> None:
                self._body = body

            def __enter__(self):
                return self

            def __exit__(self, *_a: object) -> None:
                return None

            def read(self, n: int = -1) -> bytes:
                return self._body if n < 0 else self._body[:n]

        def fake_urlopen_https(req: pub.urllib.request.Request, *, timeout: int = 15):
            seen_https_urls.append(req.full_url)
            self.assertIn("_cb=", req.full_url)
            parsed = pub.urllib.parse.urlparse(req.full_url)
            key = parsed.path.lstrip("/")
            if key not in append_store:
                raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)
            return FakeHttpsResp(bytes(append_store[key]))

        fake_oss2 = types.ModuleType("oss2")
        fake_oss2.exceptions = types.SimpleNamespace(
            NoSuchKey=NoSuchKey, ObjectAlreadyExists=PositionConflict
        )
        fake_oss2.ProviderAuthV4 = lambda p: p  # type: ignore[attr-defined]
        fake_oss2.Bucket = AppendCasNoDeleteBucket  # type: ignore[attr-defined]
        fake_creds = types.ModuleType("oss2.credentials")
        fake_creds.EnvironmentVariableCredentialsProvider = lambda: "env"  # type: ignore[attr-defined]
        fake_creds.StaticCredentialsProvider = lambda *a: a  # type: ignore[attr-defined]

        # 1. Consecutive publishes succeed with AppendObject CAS + zero DeleteObject!
        for _run_idx in range(2):
            uploaded_keys.clear()
            with (
                patch.dict(sys.modules, {"oss2": fake_oss2, "oss2.credentials": fake_creds}),
                patch.dict(os.environ, {"OSS_ACCESS_KEY_ID": "id", "OSS_ACCESS_KEY_SECRET": "sec"}),
                patch.object(pub, "verify_anonymous_download"),
                patch.object(pub, "_urlopen_https", side_effect=fake_urlopen_https),
            ):
                pub.publish_to_oss(prepared, self.config, aliyun_profile=None)
            self.assertEqual(
                uploaded_keys[-3:],
                ["rdk-x5/latest.json.sig", "rdk-x5/latest.json", "rdk-x5/install.sh"],
            )
        self.assertEqual(acl_store["rdk-x5/.publish-cas.lock"], "public-read")
        self.assertTrue(any("_cb=" in u for u in seen_https_urls))

        # 2. String "false" for released MUST NOT be treated as released=True!
        append_store["rdk-x5/.publish-cas.lock"].extend(
            (
                json.dumps(
                    {
                        "op": "acquire",
                        "lock_id": "active-str-false",
                        "expires_at": int(pub.time.time()) + 900,
                        "released": "false",
                    }
                )
                + "\n"
            ).encode("utf-8")
        )
        with (
            patch.dict(sys.modules, {"oss2": fake_oss2, "oss2.credentials": fake_creds}),
            patch.dict(os.environ, {"OSS_ACCESS_KEY_ID": "id", "OSS_ACCESS_KEY_SECRET": "sec"}),
            patch.object(pub, "verify_anonymous_download"),
            patch.object(pub, "_urlopen_https", side_effect=fake_urlopen_https),
            self.assertRaisesRegex(pub.PublishError, "publish lock is active"),
        ):
            pub.publish_to_oss(prepared, self.config, aliyun_profile=None)

        # Clear back to released state for subsequent checks.
        append_store["rdk-x5/.publish-cas.lock"].extend(
            (
                json.dumps({"op": "release", "lock_id": "active-str-false", "released": True})
                + "\n"
            ).encode("utf-8")
        )

        # 3. Transient 503 on lock read FAILS CLOSED (never steals lock!).
        fail_lock_read_503[0] = True
        with (
            patch.dict(sys.modules, {"oss2": fake_oss2, "oss2.credentials": fake_creds}),
            patch.dict(os.environ, {"OSS_ACCESS_KEY_ID": "id", "OSS_ACCESS_KEY_SECRET": "sec"}),
            patch.object(pub, "verify_anonymous_download"),
            patch.object(pub, "_urlopen_https", side_effect=fake_urlopen_https),
            self.assertRaisesRegex(pub.PublishError, "HTTP 503"),
        ):
            pub.publish_to_oss(prepared, self.config, aliyun_profile=None)
        fail_lock_read_503[0] = False

        # 4. Concurrent AppendObject 409 PositionNotEqualToLength aborts atomically.
        force_conflict[0] = True
        with (
            patch.dict(sys.modules, {"oss2": fake_oss2, "oss2.credentials": fake_creds}),
            patch.dict(os.environ, {"OSS_ACCESS_KEY_ID": "id", "OSS_ACCESS_KEY_SECRET": "sec"}),
            patch.object(pub, "verify_anonymous_download"),
            patch.object(pub, "_urlopen_https", side_effect=fake_urlopen_https),
            self.assertRaisesRegex(pub.PublishError, "contention"),
        ):
            pub.publish_to_oss(prepared, self.config, aliyun_profile=None)
        force_conflict[0] = False

        # 5. Lock lost before pointer flip aborts BEFORE touching latest.json* / install.sh!
        uploaded_keys.clear()
        steal_before_flip[0] = True
        with (
            patch.dict(sys.modules, {"oss2": fake_oss2, "oss2.credentials": fake_creds}),
            patch.dict(os.environ, {"OSS_ACCESS_KEY_ID": "id", "OSS_ACCESS_KEY_SECRET": "sec"}),
            patch.object(pub, "verify_anonymous_download"),
            patch.object(pub, "_urlopen_https", side_effect=fake_urlopen_https),
            self.assertRaisesRegex(pub.PublishError, "ownership lost"),
        ):
            pub.publish_to_oss(prepared, self.config, aliyun_profile=None)
        self.assertFalse(
            any(
                k in ("rdk-x5/latest.json.sig", "rdk-x5/latest.json", "rdk-x5/install.sh")
                for k in uploaded_keys
            )
        )

        # 6. HTTPS-only redirect handler rejects HTTP downgrade on lock readback.
        handler = pub._HttpsOnlyRedirectHandler()
        req = pub.urllib.request.Request("https://example.com/rdk-x5/.publish-cas.lock?_cb=1")
        with self.assertRaisesRegex(urllib.error.URLError, "non-HTTPS redirect"):
            handler.redirect_request(
                req, None, 302, "Found", {}, "http://evil.example.com/fake.lock"
            )

    def test_rel01_append_cas_lock_handles_403_missing_and_fails_closed_on_conflict(self) -> None:
        import io
        import types
        import urllib.error
        import urllib.parse
        import urllib.request

        class AccessDeniedErr(Exception):
            status = 403
            code = "AccessDenied"

        class PosConflictErr(Exception):
            status = 409
            code = "PositionNotEqualToLength"

        class NotAppendableErr(Exception):
            status = 409
            code = "ObjectNotAppendable"

        class FakeOss2Errs:
            class NoSuchKey(Exception):
                status = 404

            class ObjectAlreadyExists(Exception):
                status = 409

        fake_oss2 = types.SimpleNamespace(exceptions=FakeOss2Errs)
        store: dict[str, bytearray] = {}
        normal_private: set[str] = set()
        append_private: set[str] = set()
        put_calls: list[str] = []

        class PrivateBucket:
            def get_object(self, key: str) -> object:
                raise AccessDeniedErr("RAM denies private GetObject")

            def append_object(
                self,
                key: str,
                position: int,
                data: bytes,
                headers: dict[str, str] | None = None,
            ) -> object:
                if key in normal_private:
                    raise NotAppendableErr("normal private object exists")
                cur = store.get(key)
                if cur is None:
                    if position != 0:
                        raise PosConflictErr("missing key requires position 0")
                    store[key] = bytearray(data)
                    return types.SimpleNamespace(next_position=len(data))
                if position != len(cur):
                    raise PosConflictErr(f"expected {len(cur)}, got {position}")
                cur.extend(data)
                return types.SimpleNamespace(next_position=len(cur))

            def put_object(
                self, key: str, data: bytes, headers: dict[str, str] | None = None
            ) -> None:
                put_calls.append(key)

        def fake_urlopen_403_on_missing(req: urllib.request.Request, *, timeout: int) -> object:
            key = urllib.parse.urlparse(req.full_url).path.lstrip("/")
            if key in normal_private or key in append_private or key not in store:
                raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, None)  # type: ignore[arg-type]
            return io.BytesIO(bytes(store[key]))

        bucket = PrivateBucket()
        base_url = "https://example.com/rdk-x5"

        # 1. Brand-new lock keys returning 403 acquire cleanly via atomic AppendObject(0).
        with patch.object(pub, "_urlopen_https", side_effect=fake_urlopen_403_on_missing):
            lock_state = pub._acquire_oss_publish_lock(
                bucket, "rdk-x5", base_url, "0.3.5", fake_oss2
            )
            self.assertEqual(lock_state["mode"], "append_cas")
            self.assertEqual(put_calls, [])
            pub._verify_oss_publish_lock_owner(bucket, lock_state, fake_oss2)
            pub._release_oss_publish_lock(bucket, lock_state, fake_oss2)

        # 2. Pre-existing unreadable appendable lock (403 + 409) fails closed.
        store.clear()
        store["rdk-x5/.publish-cas.lock"] = bytearray(b'{"op":"acquire","released":false}\n')
        append_private.add("rdk-x5/.publish-cas.lock")
        with (
            patch.object(pub, "_urlopen_https", side_effect=fake_urlopen_403_on_missing),
            self.assertRaisesRegex(pub.PublishError, r"unreadable \(403\) and already exists"),
        ):
            pub._acquire_oss_publish_lock(bucket, "rdk-x5", base_url, "0.3.6", fake_oss2)
        self.assertEqual(put_calls, [])
        append_private.clear()

        # 3. Pre-existing unreadable normal lock (403 + 409 ObjectNotAppendable) fails closed
        #    and MUST NOT fall back to _acquire_put_lock or call put_object!
        store.clear()
        normal_private.add("rdk-x5/.publish-cas.lock")
        with (
            patch.object(pub, "_urlopen_https", side_effect=fake_urlopen_403_on_missing),
            self.assertRaisesRegex(pub.PublishError, r"unreadable \(403\) and already exists"),
        ):
            pub._acquire_oss_publish_lock(bucket, "rdk-x5", base_url, "0.3.7", fake_oss2)
        self.assertEqual(put_calls, [])

    def test_rel06_error_reporting_and_partial_publish_rollback(self) -> None:
        import io

        prod_seed = "93" * 32
        bundle_dir, pub_key = self._build_sample_bundle(
            mock_encoder=False, signing_seed_hex=prod_seed, name="bundle-rel06"
        )
        out = self.tmp / "oss-rel06"
        prepared = pub.prepare(
            bundle_dir, out, self.config, public_key_hex=pub_key, signing_seed_hex=prod_seed
        )

        prior_latest = json.dumps({"version": "0.3.0"}).encode("utf-8")
        prior_sig = (b"a" * 128) + b"\n"
        store: dict[str, bytes] = {
            "rdk-x5/latest.json": prior_latest,
            "rdk-x5/latest.json.sig": prior_sig,
        }

        class NoSuchKey(Exception):
            status = 404

        class ObjectAlreadyExists(Exception):
            status = 409

        class FailInstall(Exception):
            status = 500
            code = "InternalError"

        class FakeObj:
            def __init__(self, body: bytes, etag: str = "e-old") -> None:
                self._body = body
                self.etag = etag

            def read(self, n: int = -1) -> bytes:
                return self._body if n < 0 else self._body[:n]

        class RollbackBucket:
            def __init__(self, *_a: object, **_kw: object) -> None:
                pass

            def get_object(self, key: str) -> FakeObj:
                if key not in store:
                    raise NoSuchKey(key)
                return FakeObj(store[key], "e-old")

            def head_object(self, _key: str) -> FakeObj:
                return FakeObj(b"", "e-old")

            def put_object(self, key: str, data: bytes, headers: dict[str, str]) -> None:
                store[key] = data

            def delete_object(self, key: str) -> None:
                store.pop(key, None)

            def put_object_from_file(self, key: str, local: str, headers: dict[str, str]) -> None:
                if key == "rdk-x5/install.sh":
                    raise FailInstall("boom on install.sh")
                store[key] = Path(local).read_bytes()

        fake_oss2 = types.ModuleType("oss2")
        fake_oss2.exceptions = types.SimpleNamespace(
            NoSuchKey=NoSuchKey, ObjectAlreadyExists=ObjectAlreadyExists
        )
        fake_oss2.ProviderAuthV4 = lambda p: p  # type: ignore[attr-defined]
        fake_oss2.Bucket = RollbackBucket  # type: ignore[attr-defined]
        fake_creds = types.ModuleType("oss2.credentials")
        fake_creds.EnvironmentVariableCredentialsProvider = lambda: "env"  # type: ignore[attr-defined]
        fake_creds.StaticCredentialsProvider = lambda *a: a  # type: ignore[attr-defined]

        with (
            patch.dict(sys.modules, {"oss2": fake_oss2, "oss2.credentials": fake_creds}),
            patch.dict(os.environ, {"OSS_ACCESS_KEY_ID": "id", "OSS_ACCESS_KEY_SECRET": "sec"}),
            patch.object(pub, "verify_anonymous_download"),
            patch.object(pub.time, "sleep"),
            self.assertRaisesRegex(
                pub.PublishError,
                r"Partial OSS publish.*rollback latest\.json=restored, latest\.json\.sig=restored",
            ),
        ):
            pub.publish_to_oss(prepared, self.config, aliyun_profile=None)
        # Both mutable pointers were rolled back cleanly to their prior bytes!
        self.assertEqual(store["rdk-x5/latest.json"], prior_latest)
        self.assertEqual(store["rdk-x5/latest.json.sig"], prior_sig)

        # main() preserves secret-free PublishError text instead of erasing it to "HTTP n/a".
        stderr_buf = io.StringIO()
        with (
            patch.object(pub, "release_tag", return_value=(project_version(), "notes")),
            patch.object(pub.subprocess, "check_output", return_value="a" * 40 + "\n"),
            patch.object(
                pub,
                "publish_to_oss",
                side_effect=pub.PublishError("Concurrent OSS publish lock is active"),
            ),
            patch.object(sys, "stderr", stderr_buf),
        ):
            rc = pub.main(
                [
                    "--prepared-dir",
                    str(out),
                    "--tag",
                    f"v{project_version()}",
                    "--public-key-hex",
                    pub_key,
                    "--publish",
                ]
            )
        self.assertEqual(rc, 2)
        self.assertIn("Concurrent OSS publish lock is active", stderr_buf.getvalue())
        self.assertNotIn("HTTP n/a", stderr_buf.getvalue())

    def test_rel08_rel11_symlink_guards_toctou_tar_modes_and_single_validation(self) -> None:
        # REL-08: build_bundle must reject symlinks BEFORE .resolve() for all inputs.
        miro_real = self.tmp / "miro-real"
        enc_real = self.tmp / "enc-real"
        miro_real.write_bytes(_make_fake_aarch64_elf(b"miro-real"))
        enc_real.write_bytes(_make_fake_aarch64_elf(b"enc-real"))
        miro_sym = self.tmp / "miro-sym"
        enc_sym = self.tmp / "enc-sym"
        miro_sym.symlink_to(miro_real)
        enc_sym.symlink_to(enc_real)
        deploy_sym = self.tmp / "deploy-sym"
        deploy_sym.symlink_to(ROOT / "deploy" / "miro-ego")
        voice_sym = self.tmp / "voice-sym"
        voice_sym.symlink_to(ROOT / "share" / "voice")

        for label, kwargs in (
            ("miro_ego_bin", {"miro_ego_bin": miro_sym, "encoder_bin": enc_real}),
            ("encoder_bin", {"miro_ego_bin": miro_real, "encoder_bin": enc_sym}),
            (
                "deploy_dir",
                {"miro_ego_bin": miro_real, "encoder_bin": enc_real, "deploy_dir": deploy_sym},
            ),
            (
                "voice_dir",
                {"miro_ego_bin": miro_real, "encoder_bin": enc_real, "voice_dir": voice_sym},
            ),
        ):
            with self.assertRaisesRegex(ValueError, "non-symlink|symlink", msg=label):
                build_bundle(
                    output=self.tmp / f"out-sym-{label}",
                    version=project_version(),
                    commit="a" * 40,
                    allow_dev_signing_key=True,
                    **kwargs,
                )

        # REL-08: main() with --tag verifies Ed25519 signature BEFORE checking tag version/commit.
        prod_seed = "94" * 32
        bundle_dir, pub_key = self._build_sample_bundle(
            mock_encoder=False, signing_seed_hex=prod_seed, name="bundle-rel08"
        )
        tampered_dir = self.tmp / "bundle-rel08-tampered"
        shutil.copytree(bundle_dir, tampered_dir)
        tampered_manifest = json.loads((tampered_dir / "bundle.json").read_text(encoding="utf-8"))
        tampered_manifest["version"] = "0.3.99"
        (tampered_dir / "bundle.json").write_text(
            json.dumps(tampered_manifest, indent=2) + "\n", encoding="utf-8"
        )
        with (
            patch.object(pub, "release_tag", return_value=(project_version(), "notes")),
            patch.object(pub.subprocess, "check_output", return_value="a" * 40 + "\n"),
            patch.dict(os.environ, {"MIRO_EGO_RELEASE_SIGNING_SEED_HEX": prod_seed}),
            self.assertRaisesRegex(ValueError, "signature"),
        ):
            pub.main(
                [
                    "--bundle-dir",
                    str(tampered_dir),
                    "--output",
                    str(self.tmp / "out-rel08-tampered"),
                    "--tag",
                    f"v{project_version()}",
                    "--public-key-hex",
                    pub_key,
                ]
            )

        # REL-08: write_deterministic_targz detects TOCTOU mutation in-flight & honors signed modes.
        info = pub.load_and_verify_native_bundle(bundle_dir, public_key_hex=pub_key)
        expected_entries = dict(info["expected_entries"])
        # Mutate expected sha for one asset -> simulates on-disk TOCTOU change between verify & tar.
        bad_expected = dict(expected_entries)
        sz, _sha, is_exec = bad_expected["deploy/miro-ego/miro-ego.service"]
        bad_expected["deploy/miro-ego/miro-ego.service"] = (sz, "0" * 64, is_exec)
        toctou_tar = self.tmp / "toctou.tar.gz"
        with self.assertRaisesRegex(ValueError, "TOCTOU"):
            pub.write_deterministic_targz(
                bundle_dir,
                toctou_tar,
                allowed_files=info["allowed_files"],
                expected_entries=bad_expected,
            )
        self.assertFalse(toctou_tar.exists())

        # REL-11: install.sh fuses Pass 0+1 (only 2 gzip passes) & publish avoids double validation.
        out = self.tmp / "out-rel11"
        with patch.object(
            pub, "validate_install_script", wraps=pub.validate_install_script
        ) as val_spy:
            prepared = pub.prepare(
                bundle_dir, out, self.config, public_key_hex=pub_key, signing_seed_hex=prod_seed
            )
            self.assertEqual(val_spy.call_count, 1)
            install_text = (out / "install.sh").read_text(encoding="utf-8")
            self.assertIn("def scan_and_prevalidate_ustar_gzip_fd(", install_text)
            self.assertNotIn("def prevalidate_ustar_gzip_fd(", install_text)

            # publish_to_oss skips redundant validate_install_script when already validated.
            fake_oss2 = types.ModuleType("oss2")
            fake_creds = types.ModuleType("oss2.credentials")
            fake_creds.EnvironmentVariableCredentialsProvider = lambda: "env"  # type: ignore[attr-defined]
            fake_creds.StaticCredentialsProvider = lambda *a: a  # type: ignore[attr-defined]
            with (
                patch.dict(sys.modules, {"oss2": fake_oss2, "oss2.credentials": fake_creds}),
                patch.object(pub, "load_oss_credentials", side_effect=ValueError("stop-early")),
                self.assertRaisesRegex(ValueError, "stop-early"),
            ):
                pub.publish_to_oss(prepared, self.config, aliyun_profile=None)
            self.assertEqual(val_spy.call_count, 1)

        # CAP-07: build_rdk_x5_bundle.compile_encoder_binary passes all hardening + A55 flags.
        captured_cmds: list[list[str]] = []

        def fake_sub_run(cmd: list[str], **_kw: object) -> None:
            captured_cmds.append(list(cmd))

        fake_sdk = self.tmp / "fake-hobot-sdk"
        (fake_sdk / "include").mkdir(parents=True)
        (fake_sdk / "lib").mkdir(parents=True)
        (fake_sdk / "lib" / "libmultimedia.so").write_bytes(b"stub")
        with (
            patch.object(builder.shutil, "which", return_value="/usr/bin/zig"),
            patch.object(builder.subprocess, "run", side_effect=fake_sub_run),
        ):
            builder.compile_encoder_binary(
                self.tmp / "enc-out", hb_sdk_root=fake_sdk, allow_mock_encoder=False
            )
            builder.compile_encoder_binary(
                self.tmp / "enc-mock-out", hb_sdk_root=None, allow_mock_encoder=True
            )
        self.assertEqual(len(captured_cmds), 2)
        for cmd in captured_cmds:
            for req_flag in (
                "-mcpu=cortex_a55",
                "-fPIE",
                "-pie",
                "-fstack-protector-strong",
                "-D_FORTIFY_SOURCE=2",
                "-Wl,-z,relro,-z,now",
                "-Wl,-z,noexecstack",
            ):
                self.assertIn(req_flag, cmd)

        gcc_cmds: list[list[str]] = []

        def fake_gcc_run(cmd: list[str], **_kw: object) -> None:
            gcc_cmds.append(list(cmd))

        with (
            patch.object(
                builder.shutil,
                "which",
                side_effect=lambda name: (
                    "/usr/bin/aarch64-linux-gnu-gcc" if name == "aarch64-linux-gnu-gcc" else None
                ),
            ),
            patch.object(builder.subprocess, "run", side_effect=fake_gcc_run),
        ):
            builder.compile_encoder_binary(
                self.tmp / "enc-gcc-out", hb_sdk_root=fake_sdk, allow_mock_encoder=False
            )
        self.assertEqual(len(gcc_cmds), 1)
        self.assertIn("-mcpu=cortex-a55", gcc_cmds[0])
        self.assertNotIn("-mcpu=cortex_a55", gcc_cmds[0])


if __name__ == "__main__":
    unittest.main()
