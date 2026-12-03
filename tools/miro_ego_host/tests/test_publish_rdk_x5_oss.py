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
            pub.prepare(mock_dir, self.tmp / "out-mock", self.config, public_key_hex=mock_pub)

        real_dir, real_pub = self._build_sample_bundle(
            mock_encoder=False, signing_seed_hex="22" * 32, name="bundle-verify"
        )
        # Missing public_key_hex without explicit dev opt-in fails closed.
        with self.assertRaisesRegex(ValueError, "public_key_hex is required"):
            pub.prepare(real_dir, self.tmp / "out-nokey", self.config)

        # Wrong public key fails Ed25519 signature verification (REL-06).
        with self.assertRaisesRegex(ValueError, "signature"):
            pub.prepare(real_dir, self.tmp / "out-badkey", self.config, public_key_hex="b" * 64)

        # Undeclared extra file in bundle_dir must be rejected (REL-06).
        extra_dir = self.tmp / "bundle-extra"
        shutil.copytree(real_dir, extra_dir)
        (extra_dir / "rogue.txt").write_text("undeclared\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "undeclared"):
            pub.prepare(extra_dir, self.tmp / "out-extra", self.config, public_key_hex=real_pub)

        # Tampered SHA256SUMS must be rejected (REL-06).
        bad_sums_dir = self.tmp / "bundle-badsums"
        shutil.copytree(real_dir, bad_sums_dir)
        (bad_sums_dir / "SHA256SUMS").write_text("0" * 64 + "  bundle.json\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "SHA256SUMS"):
            pub.prepare(
                bad_sums_dir, self.tmp / "out-badsums", self.config, public_key_hex=real_pub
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
        prepared = pub.prepare(bundle_dir, out, self.config, public_key_hex=pub_key)
        install_sh = out / "install.sh"
        manifest_url = self.config["public_base_url"].rstrip("/") + "/latest.json"
        bundle_url = prepared["manifest"]["bundle"]["url"]
        valid_manifest_bytes = (out / "latest.json").read_bytes()
        valid_archive_bytes = (out / "bundle.tar.gz").read_bytes()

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
                bundle_url: (200, {}, valid_archive_bytes),
            },
            ["--download-only", "--cache-dir", str(tricky_cache)],
        )
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
        parsed_out = json.loads(proc_ok.stdout)
        self.assertTrue(parsed_out["verified"])
        self.assertEqual(parsed_out["version"], project_version())
        self.assertIn('cache"quote', parsed_out["archive"])

        # 2. REL-01: Bundle signed with ROGUE key MUST be rejected even when SHA-256 matches!
        rogue_tar = self.tmp / "rogue.tar.gz"
        rogue_sz, rogue_sha = pub.write_deterministic_targz(rogue_dir, rogue_tar)
        rogue_manifest = dict(prepared["manifest"])
        rogue_manifest["bundle"] = {"url": bundle_url, "bytes": rogue_sz, "sha256": rogue_sha}
        proc_rogue = run_install(
            {
                manifest_url: (200, {}, json.dumps(rogue_manifest).encode("utf-8")),
                bundle_url: (200, {}, rogue_tar.read_bytes()),
            },
            ["--download-only"],
        )
        self.assertNotEqual(proc_rogue.returncode, 0)
        self.assertIn("signature", proc_rogue.stderr.lower())

        # 3. REL-02: Inherited env vars MUST NOT bypass manifest validation failure!
        bad_manifest = dict(prepared["manifest"], schema="wrong.schema.v9")
        proc_env = run_install(
            {manifest_url: (200, {}, json.dumps(bad_manifest).encode("utf-8"))},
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
        proc_trav = run_install(
            {manifest_url: (200, {}, json.dumps(trav_manifest).encode("utf-8"))},
            ["--download-only"],
        )
        self.assertNotEqual(proc_trav.returncode, 0)
        self.assertIn("Invalid release commit", proc_trav.stderr)

        # 5. REL-03: Cross-origin HTTPS 302 redirect MUST be rejected!
        proc_redir = run_install(
            {
                manifest_url: (200, {}, valid_manifest_bytes),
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
        proc_sym = run_install(
            {
                manifest_url: (200, {}, json.dumps(sym_manifest).encode("utf-8")),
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
        prepared = pub.prepare(bundle_dir, out, self.config, public_key_hex=pub_key)

        uploaded_keys: list[str] = []
        head_etag = ["etag-v2-raced"]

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

            def get_object(self, _key: str) -> FakeObj:
                prior = json.dumps({"version": "0.2.16"}).encode("utf-8")
                return FakeObj(prior, "etag-v1")

            def head_object(self, _key: str) -> FakeObj:
                return FakeObj(b"", head_etag[0])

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

        # When ETag matches, latest.json is uploaded BEFORE install.sh!
        uploaded_keys.clear()
        head_etag[0] = "etag-v1"
        with (
            patch.dict(sys.modules, {"oss2": fake_oss2, "oss2.credentials": fake_creds}),
            patch.dict(os.environ, {"OSS_ACCESS_KEY_ID": "id", "OSS_ACCESS_KEY_SECRET": "sec"}),
            patch.object(pub, "verify_anonymous_download"),
        ):
            pub.publish_to_oss(prepared, self.config, aliyun_profile=None)
        self.assertEqual(uploaded_keys[-2:], ["rdk-x5/latest.json", "rdk-x5/install.sh"])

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
        # Verify REL-04, REL-05, REL-11, REL-20, REL-23 invariants in workflows and Cargo.toml.
        ci_raw = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        bundle_raw = (ROOT / ".github" / "workflows" / "rdk-x5-bundle.yml").read_text(
            encoding="utf-8"
        )
        ci_doc = yaml.safe_load(ci_raw)
        bundle_doc = yaml.safe_load(bundle_raw)

        # REL-05: Workflow permissions are read-only; contents:write ONLY on publish-github-release.
        self.assertEqual(ci_doc["permissions"], {"contents": "read"})
        self.assertEqual(bundle_doc["permissions"], {"contents": "read"})
        for job_name, job_cfg in bundle_doc["jobs"].items():
            perms = job_cfg.get("permissions")
            if job_name == "publish-github-release":
                self.assertEqual(perms, {"contents": "write"})
            else:
                self.assertNotEqual(perms, {"contents": "write"})

        # REL-04: Never pass --signing-seed-hex on argv; build-smoke never receives prod secrets.
        self.assertNotIn("--signing-seed-hex", bundle_raw)
        smoke_yaml = json.dumps(bundle_doc["jobs"]["build-smoke"])
        self.assertNotIn("secrets.MIRO_EGO_RELEASE_SIGNING_SEED_HEX", smoke_yaml)
        self.assertNotIn("secrets.OSS_ACCESS_KEY_ID", smoke_yaml)

        # REL-05: Sysroot curl enforces HTTPS + timeouts; oss2 pre-installed before credentials.
        self.assertIn(
            "--proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 180",
            bundle_raw,
        )
        release_steps = bundle_doc["jobs"]["release"]["steps"]
        publish_step = next(s for s in release_steps if "--publish" in s.get("run", ""))
        self.assertNotIn("uv run", publish_step["run"])
        self.assertIn("/tmp/miro-ego-oss-venv/bin/python", publish_step["run"])

        # REL-11: Concurrency group serializes OSS publish; sh -n runs before --publish;
        # workflow_dispatch with publish_oss=false does NOT set publish_release=true.
        self.assertEqual(
            bundle_doc["jobs"]["release"]["concurrency"]["group"], "miro-ego-oss-publish"
        )
        self.assertEqual(bundle_doc["jobs"]["release"]["environment"], "release")
        dryrun_idx = next(
            i
            for i, s in enumerate(release_steps)
            if "sh -n dist-oss-dryrun/install.sh" in s.get("run", "")
        )
        pub_idx = next(i for i, s in enumerate(release_steps) if "--publish" in s.get("run", ""))
        self.assertLess(dryrun_idx, pub_idx)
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

        # REL-05 & REL-20: immutable 40-char Action SHA pinning, hashed pip lockfiles & CI caches.
        self.assertIn("enable-cache: true", ci_raw)
        self.assertRegex(ci_raw, r"Swatinem/rust-cache@[0-9a-f]{40}")
        self.assertIn("enable-cache: true", bundle_raw)
        self.assertRegex(bundle_raw, r"Swatinem/rust-cache@[0-9a-f]{40}")
        self.assertIn("/tmp/miro-ego-cross", bundle_raw)
        self.assertIn("command -v shellcheck", ci_raw)
        self.assertIn("--require-hashes --no-deps", bundle_raw)
        self.assertIn("requirements-cross.txt", bundle_raw)
        self.assertIn("requirements-oss.txt", bundle_raw)
        for wf_name, wf_text in (("ci.yml", ci_raw), ("rdk-x5-bundle.yml", bundle_raw)):
            for match in re.finditer(r"^\s*-?\s*uses:\s*([^\s#]+)", wf_text, re.MULTILINE):
                self.assertRegex(
                    match.group(1),
                    r"^[^@]+@[0-9a-f]{40}\Z",
                    f"{wf_name} action not pinned to 40-char SHA: {match.group(1)}",
                )

        # REL-23: Cargo.toml sets strip="symbols" + lto="thin"; C cross-compile strips & GCs.
        cargo_doc = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertEqual(cargo_doc["profile"]["release"]["strip"], "symbols")
        self.assertEqual(cargo_doc["profile"]["release"]["lto"], "thin")
        self.assertIn("-ffunction-sections -fdata-sections", bundle_raw)
        self.assertIn("-Wl,--gc-sections -Wl,-s", bundle_raw)


if __name__ == "__main__":
    unittest.main()
