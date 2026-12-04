"""Unit tests for tools/miro_ego_host/disks.py host disk safety & streaming SHA-256."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from miro_ego_host import disks


class HostDisksTests(unittest.TestCase):
    def test_linux_source_on_disk_strict_prefix_and_partition_matching(self) -> None:
        # Valid whole-disk & partition matches
        for source, disk in (
            ("/dev/sda", "/dev/sda"),
            ("/dev/sda1", "/dev/sda"),
            ("/dev/sda15", "/dev/sda"),
            ("/dev/sda2[/subvol]", "/dev/sda"),
            ("/dev/mmcblk0", "/dev/mmcblk0"),
            ("/dev/mmcblk0p1", "/dev/mmcblk0"),
            ("/dev/mmcblk0p3[/data]", "/dev/mmcblk0"),
            ("/dev/nvme0n1p2", "/dev/nvme0n1"),
        ):
            self.assertTrue(
                disks.linux_source_on_disk(source, disk),
                f"expected {source} to match {disk}",
            )

        # Prefix-collision & unrelated-disk rejections
        for source, disk in (
            ("/dev/sdab1", "/dev/sda"),
            ("/dev/sdap1", "/dev/sda"),
            ("/dev/sdb1", "/dev/sda"),
            ("/dev/sda_backup", "/dev/sda"),
            ("/dev/mmcblk01", "/dev/mmcblk0"),
            ("/dev/mmcblk0p", "/dev/mmcblk0"),
            ("/dev/mmcblk1p3", "/dev/mmcblk0"),
            ("", "/dev/sda"),
            ("/dev/sda1", ""),
        ):
            self.assertFalse(
                disks.linux_source_on_disk(source, disk),
                f"expected {source} NOT to match {disk}",
            )

    def test_linux_disks_skips_zero_byte_readers_and_blocks_system_disks(self) -> None:
        good = {
            "path": "/dev/sdb",
            "type": "disk",
            "rm": True,
            "ro": False,
            "size": 64 * 1024**3,
            "tran": "usb",
            "serial": "SER-123",
            "model": "USB Card Reader ",
            "mountpoints": [None],
        }
        found = disks.linux_disks({"blockdevices": [good]})
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].path, "/dev/sdb")
        self.assertEqual(found[0].model, "USB Card Reader")

        for mutation in (
            {"size": 0},
            {"size": None},
            {"children": [{"type": "part", "mountpoints": ["/"]}]},
            {"children": [{"type": "part", "mountpoints": ["/boot/efi"]}]},
            {"children": [{"type": "part", "mountpoints": ["/home"]}]},
            {"children": [{"type": "part", "mountpoints": ["[SWAP]"]}]},
            {"children": [{"type": "crypt", "mountpoints": [None]}]},
            {"children": [{"type": "lvm", "mountpoints": [None]}]},
            {"ro": True},
            {"rm": False, "tran": "sata"},
            {"type": "part"},
            {"path": "/dev/nvme0n1"},
        ):
            bad = copy.deepcopy(good)
            bad.update(mutation)
            self.assertEqual(
                disks.linux_disks({"blockdevices": [bad]}),
                [],
                f"expected rejection for {mutation}",
            )

    def test_windows_disks_skips_zero_byte_and_blocks_boot_system_disks(self) -> None:
        good = {
            "Number": 3,
            "Size": 64 * 1024**3,
            "BusType": "USB",
            "IsBoot": False,
            "IsSystem": False,
            "IsReadOnly": False,
            "FriendlyName": "SD Reader",
        }
        self.assertEqual(disks.windows_disks(good)[0].path, r"\\.\PhysicalDrive3")

        for key, value in (
            ("Size", 0),
            ("Size", None),
            ("IsBoot", True),
            ("IsSystem", True),
            ("BusType", "SATA"),
            ("BusType", "NVMe"),
            ("IsReadOnly", True),
        ):
            bad = dict(good)
            bad[key] = value
            self.assertEqual(disks.windows_disks(bad), [], f"expected rejection for {key}={value}")

        # Even with filter_attributes=False, boot/system/0-byte disks remain blocked.
        for key, value in (("Size", 0), ("IsBoot", True), ("IsSystem", True)):
            bad = dict(good)
            bad[key] = value
            self.assertEqual(disks.windows_disks(bad, filter_attributes=False), [])

    def test_macos_disks_skips_zero_byte_and_blocks_apfs_boot_stores(self) -> None:
        def fake_run(*args: str) -> bytes:
            if args[1] == "list":
                value: object = {"WholeDisks": ["disk2", "disk4", "disk5"]}
            elif args[1] == "apfs":
                value = {"Containers": [{"PhysicalStores": [{"DeviceIdentifier": "disk2s2"}]}]}
            elif args[-1] == "/":
                value = {"ParentWholeDisk": "disk3"}
            elif args[-1] == "disk2s2":
                value = {"ParentWholeDisk": "disk2"}
            elif args[-1] == "/dev/disk5":
                value = {
                    "Whole": True,
                    "Internal": False,
                    "Writable": True,
                    "TotalSize": 0,
                    "DeviceTreePath": "empty-reader",
                }
            else:
                value = {
                    "Whole": True,
                    "Internal": False,
                    "Writable": True,
                    "TotalSize": 64 * 1024**3,
                    "DeviceTreePath": "usb-card",
                    "MediaName": "SD Card",
                }
            return plistlib.dumps(value)

        with (
            patch.object(disks.platform, "system", return_value="Darwin"),
            patch.object(disks, "run", side_effect=fake_run),
        ):
            self.assertEqual([d.path for d in disks.discover()], ["/dev/disk4"])

    def test_streaming_sha256_file_and_stream(self) -> None:
        payload = bytes(range(256)) * 513
        expected = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "sample.bin"
            target.write_bytes(payload)
            self.assertEqual(disks.sha256_file(target, chunk_size=1024), expected)
            self.assertEqual(disks.digest(target), expected)
        stream_hex, stream_bytes = disks.sha256_stream(io.BytesIO(payload), chunk_size=1024)
        self.assertEqual((stream_hex, stream_bytes), (expected, len(payload)))
        with self.assertRaises(RuntimeError):
            disks.sha256_stream(io.BytesIO(b"short"), size=100)

    def test_changed_disk_identity_refuses_unmount(self) -> None:
        d = disks.Disk("/dev/sdb", 64 * 1024**3, "serial-a", "card")
        with (
            patch.object(
                disks, "select", return_value=disks.Disk(d.path, d.size, "serial-b", "card")
            ),
            patch.object(disks, "run") as run_mock,
        ):
            with self.assertRaises(RuntimeError):
                disks.unmount(d)
            run_mock.assert_not_called()

    def test_operate_bad_digest_or_cancel_never_unmounts(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            image = Path(folder) / "base.img"
            image.write_bytes(bytes(1024**2))
            d = disks.Disk("/dev/sdb", 64 * 1024**3, "a", "card")
            with (
                patch.object(disks, "check_source"),
                patch.object(disks, "unmount") as unmount_mock,
            ):
                with self.assertRaises(RuntimeError):
                    disks.operate(d, image, "0" * 64)
                with patch("builtins.input", return_value="no"), self.assertRaises(RuntimeError):
                    disks.operate(d, image, disks.sha256_file(image))
                unmount_mock.assert_not_called()

    def test_write_card_full_erase_and_quick_mode(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            card = Path(folder) / "card"
            image = Path(folder) / "system.img"
            original = b"old-data" * 1024
            card.write_bytes(original)
            image.write_bytes(b"new-img!" * 100)
            d = disks.Disk(str(card), len(original), "test", "file")

            disks.write_card(str(card), os.O_RDWR, d, image, disks.sha256_file(image))
            self.assertEqual(card.read_bytes()[: image.stat().st_size], image.read_bytes())
            self.assertEqual(
                card.read_bytes()[image.stat().st_size :], bytes(d.size - image.stat().st_size)
            )

            card.write_bytes(original)
            disks.write_card(str(card), os.O_RDWR, d, image, disks.sha256_file(image), quick=True)
            self.assertEqual(
                card.read_bytes(), image.read_bytes() + original[image.stat().st_size :]
            )
            with self.assertRaises(RuntimeError):
                disks.write_card(str(card), os.O_RDWR, d, image, "0" * 64, quick=True)
            with self.assertRaises(RuntimeError):
                disks.operate(d, quick=True)

    def test_verify_rejects_partial_reads_and_corruption(self) -> None:
        for data, size, expected in ((b"", 1, None), (b"x", 1, None), (b"x", 1, "0" * 64)):
            with self.assertRaises(RuntimeError):
                disks.verify(io.BytesIO(data), size, expected, lambda *_: None)

    def test_windows_volume_locks_tolerates_raw_unpartitioned_cards_and_null_paths(self) -> None:
        from types import SimpleNamespace

        d = disks.Disk(r"\\.\PhysicalDrive3", 64 * 1024**3, "SER", "SD Reader")
        seen_cmds: list[str] = []

        class FakeWinDLL:
            def __init__(self, *_a: object, **_kw: object) -> None:
                self.CreateFileW = SimpleNamespace(argtypes=None, restype=None)
                self.CloseHandle = SimpleNamespace(argtypes=None)
                self.DeviceIoControl = SimpleNamespace(argtypes=None)

        for ps_output in (b"[]\r\n", b'[null, ""]\r\n', b"\r\n"):

            def fake_ps(cmd: str, out: bytes = ps_output) -> bytes:
                seen_cmds.append(cmd)
                return out

            with (
                patch.object(disks, "powershell", side_effect=fake_ps),
                patch("ctypes.WinDLL", FakeWinDLL, create=True),
                disks.windows_volume_locks(d),
            ):
                pass

        self.assertEqual(len(seen_cmds), 3)
        for cmd in seen_cmds:
            self.assertIn("Get-Partition -DiskNumber 3 -ErrorAction SilentlyContinue", cmd)
            self.assertIn("Get-Volume -ErrorAction SilentlyContinue", cmd)

    def test_windows_path_check_and_transient_disk_offline(self) -> None:
        # Multi-disk / mount-point JSON array blocks matching disk, allows mapped/unrelated disks.
        fake_win_path = type(
            "FakeWinPath",
            (),
            {
                "exists": lambda self: True,
                "parent": None,
                "drive": "C:",
                "__str__": lambda self: r"C:\Mounts\SDCard\image.img",
            },
        )()
        with (
            patch.object(disks.platform, "system", return_value="Windows"),
            patch.object(disks, "powershell", return_value=b"[0, 3]\r\n"),
            self.assertRaisesRegex(RuntimeError, "target disk"),
        ):
            disks.check_path_not_on_disk(
                r"\\.\PhysicalDrive3",
                fake_win_path,  # type: ignore[arg-type]
                message="Image is stored on target disk",
            )

        # Mapped drive returning empty JSON array must not crash or falsely reject.
        with (
            patch.object(disks.platform, "system", return_value="Windows"),
            patch.object(disks, "powershell", return_value=b"[]\r\n"),
        ):
            disks.check_path_not_on_disk(
                r"\\.\PhysicalDrive3",
                fake_win_path,  # type: ignore[arg-type]
                message="Image is stored on target disk",
            )

        # Verify windows_volume_locks offlines an online disk and brings it back online on exit.
        ioctls: list[int] = []

        class CallableWinDLL:
            def __init__(self, *_a: object, **_kw: object) -> None:
                def create_file(*_args: object) -> int:
                    return 42

                def close_handle(_h: int) -> int:
                    return 1

                def device_ioctl(_h: int, code: int, *_rest: object) -> int:
                    ioctls.append(code)
                    return 1

                self.CreateFileW = create_file
                self.CloseHandle = close_handle
                self.DeviceIoControl = device_ioctl

        d = disks.Disk(r"\\.\PhysicalDrive3", 64 * 1024**3, "SER", "SD Reader")
        vol_json = (json.dumps([r"\\?\Volume{abc}" + "\\"]) + "\r\n").encode("utf-8")
        with (
            patch.object(disks, "powershell", return_value=vol_json),
            patch("ctypes.WinDLL", CallableWinDLL, create=True),
            disks.windows_volume_locks(d),
        ):
            self.assertIn(0x00090018, ioctls)  # FSCTL_LOCK_VOLUME
            self.assertIn(0x00090020, ioctls)  # FSCTL_DISMOUNT_VOLUME
            self.assertIn(0x0007C0F4, ioctls)  # IOCTL_DISK_SET_DISK_ATTRIBUTES (offline)
        self.assertIn(0x00070140, ioctls)  # IOCTL_DISK_UPDATE_PROPERTIES on restore

    def test_check_path_not_on_disk_walks_up_to_existing_ancestor_on_linux_and_macos(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as folder:
            existing_parent = Path(folder)
            missing_output = existing_parent / "missing-dir" / "nested" / "out.img"

            seen_linux: list[tuple[str, ...]] = []

            def fake_linux_run(*args: str) -> bytes:
                seen_linux.append(args)
                return b"/dev/sdb1\n"

            with (
                patch.object(disks.platform, "system", return_value="Linux"),
                patch.object(disks, "run", side_effect=fake_linux_run),
                self.assertRaisesRegex(RuntimeError, "target disk"),
            ):
                disks.check_path_not_on_disk(
                    "/dev/sdb",
                    missing_output,
                    message="Output image cannot be stored on target disk",
                )
            self.assertEqual(
                seen_linux,
                [("findmnt", "-n", "-o", "SOURCE", "--target", str(existing_parent))],
            )

            seen_darwin: list[tuple[str, ...]] = []

            def fake_darwin_run(*args: str) -> bytes:
                seen_darwin.append(args)
                if args[0] == "df":
                    return (
                        b"Filesystem 512-blocks Used Available Capacity Mounted on\n"
                        b"/dev/disk4s1 1 1 1 1% /Volumes/Card\n"
                    )
                return plistlib.dumps({"ParentWholeDisk": "disk4"})

            with (
                patch.object(disks.platform, "system", return_value="Darwin"),
                patch.object(disks, "run", side_effect=fake_darwin_run),
                self.assertRaisesRegex(RuntimeError, "target disk"),
            ):
                disks.check_path_not_on_disk(
                    "/dev/disk4",
                    missing_output,
                    message="Output image cannot be stored on target disk",
                )
            self.assertEqual(seen_darwin[0], ("df", "-P", str(existing_parent)))

    def test_write_card_flushes_linux_block_cache_before_verify(self) -> None:
        import errno
        import fcntl

        with tempfile.TemporaryDirectory() as folder:
            card = Path(folder) / "card"
            image = Path(folder) / "system.img"
            card.write_bytes(b"old-data" * 512)
            image.write_bytes(b"new-img!" * 64)
            d = disks.Disk(str(card), card.stat().st_size, "test", "file")

            ioctl_codes: list[int] = []
            fadvise_calls: list[tuple[int, int, int]] = []

            def fake_ioctl(_fd: int, code: int) -> None:
                ioctl_codes.append(code)
                raise OSError(errno.ENOTTY, "not a block device")

            def fake_fadvise(_fd: int, offset: int, length: int, advice: int) -> None:
                fadvise_calls.append((offset, length, advice))

            with (
                patch.object(disks.platform, "system", return_value="Linux"),
                patch.object(fcntl, "ioctl", side_effect=fake_ioctl),
                patch.object(os, "posix_fadvise", side_effect=fake_fadvise, create=True),
                patch.object(os, "POSIX_FADV_DONTNEED", 4, create=True),
            ):
                disks.write_card(str(card), os.O_RDWR, d, image, disks.sha256_file(image))

            self.assertEqual(ioctl_codes, [disks._LINUX_BLKFLSBUF, disks._LINUX_BLKFLSBUF])
            self.assertEqual(fadvise_calls, [(0, 0, 4), (0, 0, 4)])

    def test_windows_path_check_uses_env_and_encoded_command_against_quote_injection(self) -> None:
        # Unicode curly single quotes (U+2018..U+201B) are legal in NTFS names and act as
        # string delimiters in PowerShell; path must NEVER be interpolated into the script.
        tricky_path = "C:\\Users\\o\u2019connor\u2018;Start-Process calc;\u2019\\image.img"
        fake_win_path = type(
            "FakeWinPath",
            (),
            {
                "exists": lambda self: True,
                "parent": None,
                "drive": "C:",
                "__str__": lambda self: tricky_path,
            },
        )()
        captured_calls: list[tuple[str, dict[str, str] | None]] = []

        def fake_ps(script: str, *, env: dict[str, str] | None = None) -> bytes:
            captured_calls.append((script, env))
            return b"[0]\r\n"

        with (
            patch.object(disks.platform, "system", return_value="Windows"),
            patch.object(disks, "powershell", side_effect=fake_ps),
        ):
            disks.check_path_not_on_disk(
                r"\\.\PhysicalDrive3",
                fake_win_path,  # type: ignore[arg-type]
                message="Image is stored on target disk",
            )

        self.assertEqual(len(captured_calls), 1)
        script_sent, env_sent = captured_calls[0]
        self.assertNotIn("Start-Process", script_sent)
        self.assertNotIn("\u2019", script_sent)
        self.assertIn("$env:MIRO_EGO_PROBE_PATH", script_sent)
        self.assertEqual(
            env_sent,
            {"MIRO_EGO_PROBE_PATH": tricky_path, "MIRO_EGO_PROBE_DRIVE": "C"},
        )

        # Verify disks.powershell() invokes -EncodedCommand rather than raw -Command.
        seen_run: list[tuple[tuple[str, ...], dict[str, str] | None]] = []

        def fake_run(*args: str, env: dict[str, str] | None = None) -> bytes:
            seen_run.append((args, env))
            return b"[]"

        with patch.object(disks, "run", side_effect=fake_run):
            disks.powershell("Get-Disk", env={"K": "V"})
        self.assertEqual(len(seen_run), 1)
        self.assertIn("-EncodedCommand", seen_run[0][0])
        self.assertNotIn("-Command", seen_run[0][0])
        self.assertEqual(seen_run[0][1], {"K": "V"})

    def test_transfer_fuses_sha256_and_operate_can_skip_redundant_pre_read(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            card = Path(folder) / "card"
            image = Path(folder) / "system.img"
            payload = b"factory-img!" * 1024 * 128  # 1.5 MiB (>= 1 MiB minimum)
            card.write_bytes(bytes(len(payload)))
            image.write_bytes(payload)
            expected = disks.sha256_file(image)
            d = disks.Disk(str(card), len(payload), "ser", "file")

            with (
                patch.object(disks, "check_source"),
                patch.object(disks, "unmount"),
                patch.object(disks, "select", return_value=d),
                patch.object(
                    disks,
                    "sha256_file",
                    side_effect=AssertionError("redundant pre-write sha256_file"),
                ),
                patch("builtins.input", return_value="ERASE " + d.path),
                patch.object(disks.platform, "system", return_value="Linux"),
            ):
                disks.operate(
                    d,
                    image,
                    expected,
                    quick=True,
                    verify_source_before_write=False,
                )
            self.assertEqual(card.read_bytes(), payload)

    def test_r2_canonical_path_ntfs_junction_rejection_and_linux_multi_mountpoints(self) -> None:
        # R2-REL-11(1): Relative paths and symlinks are canonicalized before findmnt.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            real_target = root / "real-mount"
            real_target.mkdir()
            link_target = root / "link-mount"
            link_target.symlink_to(real_target)
            seen_linux: list[tuple[str, ...]] = []

            def fake_linux_run(*args: str) -> bytes:
                seen_linux.append(args)
                return b"/dev/sda1\n"

            orig_cwd = os.getcwd()
            try:
                os.chdir(root)
                with (
                    patch.object(disks.platform, "system", return_value="Linux"),
                    patch.object(disks, "run", side_effect=fake_linux_run),
                ):
                    disks.check_path_not_on_disk(
                        "/dev/sdb",
                        Path("link-mount/missing-subdir/out.img"),
                        message="on target",
                    )
            finally:
                os.chdir(orig_cwd)
            self.assertEqual(
                seen_linux,
                [("findmnt", "-n", "-o", "SOURCE", "--target", str(real_target))],
            )

            # R2-REL-11(2): Windows NTFS junction/symlink in path is rejected before PowerShell.
            self.assertIn("ReparsePoint", disks._WINDOWS_PROBE_DISK_SCRIPT)
            with (
                patch.object(disks.platform, "system", return_value="Windows"),
                patch.object(
                    disks,
                    "powershell",
                    side_effect=AssertionError("junction must be rejected before PowerShell"),
                ),
                self.assertRaisesRegex(RuntimeError, "NTFS junction or symlink"),
            ):
                disks.check_path_not_on_disk(
                    r"\\.\PhysicalDrive3",
                    link_target / "out.img",
                    message="on target",
                )

        # R2-REL-11(3): Linux unmount() unmounts EVERY mountpoint on multi-mounted partitions.
        d = disks.Disk("/dev/sdb", 64 * 1024**3, "SER", "SD Reader")
        lsblk_payload = json.dumps(
            {
                "blockdevices": [
                    {
                        "path": "/dev/sdb",
                        "type": "disk",
                        "mountpoints": [None],
                        "children": [
                            {
                                "path": "/dev/sdb1",
                                "type": "part",
                                "mountpoints": ["/mnt/boot-a", "/mnt/boot-b"],
                            },
                            {
                                "path": "/dev/sdb3",
                                "type": "part",
                                "mountpoints": ["/mnt/data-1", "/mnt/data-2"],
                            },
                        ],
                    }
                ]
            }
        ).encode("utf-8")
        unmount_calls: list[tuple[str, ...]] = []

        def fake_unmount_run(*args: str) -> bytes:
            unmount_calls.append(args)
            if args[0] == "lsblk":
                return lsblk_payload
            return b""

        with (
            patch.object(disks.platform, "system", return_value="Linux"),
            patch.object(disks, "select", return_value=d),
            patch.object(disks, "run", side_effect=fake_unmount_run),
        ):
            disks.unmount(d)

        umount_targets = [c[1] for c in unmount_calls if c[0] == "umount"]
        self.assertEqual(
            set(umount_targets),
            {"/mnt/boot-a", "/mnt/boot-b", "/mnt/data-1", "/mnt/data-2"},
        )
        self.assertEqual(len(umount_targets), 4)


if __name__ == "__main__":
    unittest.main()
