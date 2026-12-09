#!/usr/bin/env python3
"""Unit tests for ExFAT on-disk structures (fsck.exfat -n) and PE32+ UEFI handoff."""

from __future__ import annotations

import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

BOOT_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = BOOT_DIR.parent
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
for extra_dir in (str(BOOT_DIR), str(SCRIPTS_DIR)):
    if extra_dir not in sys.path:
        sys.path.insert(0, extra_dir)

import create_disk_nosudo
import create_servo_disk
import fat32_builder


class TestExfatAndUefiBuilder(unittest.TestCase):
    """Gate R tests for ExFAT NameHash/SetChecksum/0x81 bitmap and UEFI PE32+ stubs."""

    def test_exfat_writer_passes_fsck_exfat_strict_verification(self) -> None:
        mkfs_bin = shutil.which("mkfs.exfat") or "/usr/sbin/mkfs.exfat"
        fsck_bin = shutil.which("fsck.exfat") or "/usr/sbin/fsck.exfat"
        self.assertTrue(os.path.isfile(mkfs_bin), "mkfs.exfat required for ExFAT Gate R test")
        self.assertTrue(os.path.isfile(fsck_bin), "fsck.exfat required for ExFAT Gate R test")

        with tempfile.TemporaryDirectory(prefix="hros_exfat_fsck_") as tmp_dir:
            tmp_path = pathlib.Path(tmp_dir)
            img_path = tmp_path / "servo_test.img"
            subprocess.run(["truncate", "-s", "8M", str(img_path)], check=True)
            subprocess.run([mkfs_bin, "-n", "SERVO", str(img_path)], check=True)

            with open(img_path, "r+b") as img:
                # Short filename, >15-char multi-0xC1 filename, multi-cluster payload, and empty file
                create_servo_disk.write_file_to_exfat(img, "page.html", b"<h1>Hello HR-OS</h1>\n")
                create_servo_disk.write_file_to_exfat(
                    img,
                    "desktop_shell_bundle_long_name.html",
                    b"X" * 98_304,
                )
                create_servo_disk.write_file_to_exfat(img, "empty.txt", b"")

            fsck = subprocess.run(
                [fsck_bin, "-n", str(img_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                fsck.returncode,
                0,
                f"fsck.exfat -n failed (rc={fsck.returncode}): {fsck.stdout}\n{fsck.stderr}",
            )

            # Also verify scripts/create_disk_nosudo.py produces an fsck.exfat-clean image
            sample_a = tmp_path / "sample_app.hr"
            sample_a.write_bytes(b"cook main || {uwu} ngl 42 >_< {owo}\n")
            nosudo_img = tmp_path / "nosudo.img"
            create_disk_nosudo.create_exfat_image(str(nosudo_img), [str(sample_a)])
            fsck_nosudo = subprocess.run(
                [fsck_bin, "-n", str(nosudo_img)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                fsck_nosudo.returncode,
                0,
                f"nosudo fsck.exfat -n failed: {fsck_nosudo.stdout}\n{fsck_nosudo.stderr}",
            )

    def test_uefi_pe32plus_virtualsize_wx_data_getmemorymap_and_aapcs64(self) -> None:
        for arch, expected_machine in (
            ("x86_64", create_servo_disk.IMAGE_FILE_MACHINE_AMD64),
            ("aarch64", create_servo_disk.IMAGE_FILE_MACHINE_ARM64),
        ):
            pe = create_servo_disk.build_uefi_pe32plus_executable(arch)
            self.assertEqual(len(pe), 1024)
            info = create_servo_disk.verify_uefi_pe32plus_executable(pe)
            self.assertTrue(info["valid"], f"{arch} UEFI verification failed: {info}")
            self.assertEqual(info["machine"], expected_machine)

            e_lfanew = struct.unpack_from("<I", pe, 0x3C)[0]
            num_sections = struct.unpack_from("<H", pe, e_lfanew + 6)[0]
            opt_hdr_size = struct.unpack_from("<H", pe, e_lfanew + 20)[0]
            sec_base = e_lfanew + 24 + opt_hdr_size

            # .text VirtualSize must match populated text_payload (>= 400 bytes, never truncated at 64!)
            t_name, t_vsize, t_vaddr, t_raw_sz, t_raw_ptr = struct.unpack_from(
                "<8sIIII", pe, sec_base
            )
            t_chars = struct.unpack_from("<I", pe, sec_base + 36)[0]
            self.assertEqual(t_name.rstrip(b"\x00"), b".text")
            self.assertGreaterEqual(t_vsize, 400)
            self.assertLessEqual(t_vsize, t_raw_sz)
            self.assertEqual(t_vaddr, 0x1000)
            self.assertEqual(t_raw_ptr, 0x200)
            self.assertEqual(t_chars & 0x80000000, 0, ".text must not be writable (W^X)")

            # .data section at RVA 0x2000 must be writable and non-executable
            self.assertGreaterEqual(num_sections, 3)
            d_name, d_vsize, d_vaddr, _d_raw_sz, _d_raw_ptr = struct.unpack_from(
                "<8sIIII", pe, sec_base + 40
            )
            d_chars = struct.unpack_from("<I", pe, sec_base + 40 + 36)[0]
            self.assertEqual(d_name.rstrip(b"\x00"), b".data")
            self.assertEqual(d_vaddr, 0x2000)
            self.assertGreaterEqual(d_vsize, 0x1000)
            self.assertNotEqual(d_chars & 0x80000000, 0)
            self.assertEqual(d_chars & 0x20000000, 0)
            if arch == "aarch64":
                self.assertIn(b"BOOTAA64.EFI", pe)
                self.assertEqual(info["kernel_handoff_entry"], 0x42200000)
            else:
                self.assertIn(b"BOOTX64.EFI", pe)
                self.assertEqual(info["kernel_handoff_entry"], 0x00100000)

    def test_pure_python_minimal_exfat_volume_passes_fsck_exfat(self) -> None:
        fsck_bin = shutil.which("fsck.exfat") or "/usr/sbin/fsck.exfat"
        self.assertTrue(os.path.isfile(fsck_bin), "fsck.exfat required for ExFAT Gate R test")
        raw_vol = create_servo_disk._build_minimal_exfat_volume(
            {
                "readme.txt": b"HR-OS Pure Python ExFAT Volume\n",
                "long_filename_verification_payload.txt": b"Z" * 16_384,
                "empty.dat": b"",
            }
        )
        serial = struct.unpack_from("<I", raw_vol, 0x64)[0]
        self.assertEqual(serial, create_servo_disk.EXFAT_VOLUME_SERIAL)
        with tempfile.TemporaryDirectory(prefix="hros_min_exfat_") as tmp_dir:
            vol_path = pathlib.Path(tmp_dir) / "minimal.exfat"
            vol_path.write_bytes(raw_vol)
            fsck = subprocess.run(
                [fsck_bin, "-n", str(vol_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                fsck.returncode,
                0,
                f"Pure-Python _build_minimal_exfat_volume failed fsck.exfat -n:\n{fsck.stdout}\n{fsck.stderr}",
            )

    def test_gpt_uefi_mode_builds_valid_fat32_esp_and_clean_exfat(self) -> None:
        fsck_bin = shutil.which("fsck.exfat") or "/usr/sbin/fsck.exfat"
        self.assertTrue(os.path.isfile(fsck_bin), "fsck.exfat required")
        with tempfile.TemporaryDirectory(prefix="hros_gpt_uefi_test_") as tmp_dir:
            tmp_path = pathlib.Path(tmp_dir)
            fake_kernel = tmp_path / "kernel_full_mb.elf"
            fake_kernel.write_bytes(b"\x7fELF" + b"\x00" * 4092)
            out_img = tmp_path / "hros_uefi_test.img"
            rc = create_servo_disk.main(
                [
                    "--gpt-uefi",
                    "--kernel",
                    str(fake_kernel),
                    "--size-mb",
                    "42",
                    "--arch",
                    "x86_64",
                    str(out_img),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(out_img.is_file())

            img_bytes = out_img.read_bytes()
            info = create_servo_disk.verify_gpt_disk_image(img_bytes)
            self.assertIs(info["valid"], True, f"GPT UEFI verification failed: {info}")
            self.assertEqual(info["esp_fs_type"], "FAT32")
            self.assertEqual(info["exfat_oem"], "EXFAT   ")
            self.assertEqual(info["esp_start_lba"], create_servo_disk.UEFI_GPT_ESP_START_LBA)

            esp_start = info["esp_start_lba"] * create_servo_disk.SECTOR_SIZE
            esp_end = (info["esp_end_lba"] + 1) * create_servo_disk.SECTOR_SIZE
            esp_bytes = img_bytes[esp_start:esp_end]
            esp_slice = tmp_path / "esp_check.fat"
            esp_slice.write_bytes(esp_bytes)
            fsck_vfat = shutil.which("fsck.vfat") or "/usr/sbin/fsck.vfat"
            if os.path.isfile(fsck_vfat):
                vfat_res = subprocess.run(
                    [fsck_vfat, "-n", str(esp_slice)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    vfat_res.returncode,
                    0,
                    f"FAT32 ESP failed fsck.vfat -n:\n{vfat_res.stdout}\n{vfat_res.stderr}",
                )
            efi_payload = fat32_builder.read_fat32_file(esp_bytes, "/EFI/BOOT/BOOTX64.EFI")
            self.assertTrue(efi_payload.startswith(b"MZ"), "BOOTX64.EFI must be a PE32+ image")
            kernel_payload = fat32_builder.read_fat32_file(esp_bytes, "/boot/kernel_full_mb.elf")
            self.assertEqual(kernel_payload, fake_kernel.read_bytes())
            if shutil.which("mdir"):
                efi_boot_list = subprocess.check_output(
                    ["mdir", "-i", str(esp_slice), "-b", "::/EFI/BOOT"], text=True
                )
                self.assertIn("BOOTX64.EFI", efi_boot_list.upper())
                boot_list = subprocess.check_output(
                    ["mdir", "-i", str(esp_slice), "-b", "::/boot"], text=True
                )
                self.assertIn("KERNEL_FULL_MB.ELF", boot_list.upper())

            exfat_start = info["exfat_start_lba"] * create_servo_disk.SECTOR_SIZE
            exfat_end = (info["exfat_end_lba"] + 1) * create_servo_disk.SECTOR_SIZE
            exfat_slice = tmp_path / "exfat_check.img"
            exfat_slice.write_bytes(img_bytes[exfat_start:exfat_end])
            exfat_serial = struct.unpack_from("<I", img_bytes, exfat_start + 0x64)[0]
            self.assertEqual(exfat_serial, create_servo_disk.EXFAT_VOLUME_SERIAL)
            fsck = subprocess.run(
                [fsck_bin, "-n", str(exfat_slice)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                fsck.returncode,
                0,
                f"GPT ExFAT partition failed fsck.exfat -n:\n{fsck.stdout}\n{fsck.stderr}",
            )

    def test_pure_python_fat32_builder_edge_cases_and_fsck_vfat(self) -> None:
        fsck_vfat = shutil.which("fsck.vfat") or "/usr/sbin/fsck.vfat"
        self.assertTrue(os.path.isfile(fsck_vfat), "fsck.vfat required for FAT32 Gate R test")

        # Verify 64 MiB and 34,627,072 B oscillation sizes compute valid FAT32 geometry cleanly.
        for sz in (34_627_072, 34 * 1024 * 1024, 64 * 1024 * 1024, 128 * 1024 * 1024):
            _tot, _spc, _fat, clusters = fat32_builder._compute_fat32_geometry(sz)
            self.assertGreaterEqual(clusters, fat32_builder.MIN_FAT32_CLUSTERS)

        # Build an image with non-BMP UTF-16LE surrogate pair, case-merged dirs, empty file,
        # and a 24-file multi-cluster subdirectory, then verify with fsck.vfat -n.
        files: dict[str, bytes] = {
            "/EFI/BOOT/A.EFI": b"MZ_UPPER",
            "/efi/boot/B.EFI": b"MZ_LOWER",
            "/🦀_emoji.txt": b"non-bmp-surrogate-ok",
            "/empty.bin": b"",
        }
        for i in range(24):
            files[f"/multi/long_subdir_entry_{i:02d}.dat"] = f"payload_{i}".encode("ascii")

        esp_img = fat32_builder.build_fat32_esp_image(64 * 1024 * 1024, files)
        self.assertEqual(fat32_builder.read_fat32_file(esp_img, "/EFI/BOOT/A.EFI"), b"MZ_UPPER")
        self.assertEqual(fat32_builder.read_fat32_file(esp_img, "/EFI/BOOT/B.EFI"), b"MZ_LOWER")
        self.assertEqual(fat32_builder.read_fat32_file(esp_img, "/🦀_emoji.txt"), b"non-bmp-surrogate-ok")
        self.assertEqual(fat32_builder.read_fat32_file(esp_img, "/empty.bin"), b"")
        self.assertEqual(fat32_builder.read_fat32_file(esp_img, "/multi/long_subdir_entry_23.dat"), b"payload_23")

        with tempfile.TemporaryDirectory(prefix="hros_fat32_edge_") as tmp_dir:
            fat_path = pathlib.Path(tmp_dir) / "edge_64m.fat"
            fat_path.write_bytes(esp_img)
            vfat_res = subprocess.run(
                [fsck_vfat, "-n", str(fat_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                vfat_res.returncode,
                0,
                f"64 MiB FAT32 edge-case image failed fsck.vfat -n:\n{vfat_res.stdout}\n{vfat_res.stderr}",
            )

        # Reject >255 UTF-16 code-unit LFN, dot components, and case-insensitive duplicate files.
        with self.assertRaises(ValueError):
            fat32_builder.build_fat32_esp_image(34 * 1024 * 1024, {"/" + "a" * 256: b"x"})
        with self.assertRaises(ValueError):
            fat32_builder.build_fat32_esp_image(34 * 1024 * 1024, {"/./bad.txt": b"x"})
        with self.assertRaises(ValueError):
            fat32_builder.build_fat32_esp_image(34 * 1024 * 1024, {"/../bad.txt": b"x"})
        with self.assertRaises(ValueError):
            fat32_builder.build_fat32_esp_image(34 * 1024 * 1024, {"/dup.txt": b"1", "/DUP.TXT": b"2"})

    def test_create_disk_nosudo_size_mb_serial_and_missing_file_error(self) -> None:
        self.assertTrue(create_disk_nosudo.DEFAULT_IMG_PATH.endswith(os.path.join("boot", "disk.img")))
        with tempfile.TemporaryDirectory(prefix="hros_nosudo_cli_") as tmp_dir:
            tmp_path = pathlib.Path(tmp_dir)
            sample = tmp_path / "hello.hr"
            sample.write_bytes(b"cook main || {uwu} cooked 0 >_< {owo}\n")
            out_img = tmp_path / "sized.img"
            rc_ok = create_disk_nosudo.main(["--size-mb", "6", str(out_img), str(sample)])
            self.assertEqual(rc_ok, 0)
            self.assertEqual(out_img.stat().st_size, 6 * 1024 * 1024)
            serial = struct.unpack_from("<I", out_img.read_bytes(), 0x64)[0]
            self.assertEqual(serial, create_servo_disk.EXFAT_VOLUME_SERIAL)

            missing_rc = create_disk_nosudo.main(
                [str(tmp_path / "bad.img"), str(tmp_path / "does_not_exist.hr")]
            )
            self.assertNotEqual(missing_rc, 0)


if __name__ == "__main__":
    unittest.main()
