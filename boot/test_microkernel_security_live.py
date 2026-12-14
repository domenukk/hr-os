#!/usr/bin/env python3
"""Live bare-metal QEMU microkernel security, Ring-3/EL0t isolation, and OVMF UEFI suite.

Gated behind `HROS_RUN_LIVE_TESTS=1` or `--live` so offline `unittest discover` skips live QEMU
runs while direct invocations (`python3 -B boot/test_microkernel_security_live.py --live` or
`HROS_RUN_LIVE_TESTS=1 python3 -B -m unittest boot/test_microkernel_security_live.py`) execute all
hardware security, Ring-3 (`CPL=3`), AArch64 (`EL0t`), and OVMF GPT/UEFI boot assertions.
"""

from __future__ import annotations

import os
import pathlib
import re
import selectors
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True

BOOT_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = BOOT_DIR.parent
if str(BOOT_DIR) not in sys.path:
    sys.path.insert(0, str(BOOT_DIR))

import create_servo_disk
import package_os_release

X86_ELF = PROJECT_ROOT / "boot/kernel_full.elf"
X86_MB_ELF = PROJECT_ROOT / "boot/kernel_full_mb.elf"
AARCH64_PRIMARY_ELF = PROJECT_ROOT / "boot/kernel_aarch64.elf"
AARCH64_LEGACY_ELF = PROJECT_ROOT / "boot/kernel_servo_aarch64.elf"
X86_EXPECTED_SEC_FLAGS = 0x7FF  # WP|NXE|SMEP|SMAP|UMIP|PGE|IOPB|SWAPGS|NULL|WX_CLEAN|KPTI
AARCH64_EXPECTED_SEC_FLAGS = 0x3FF  # WP|NXE|SMEP|SMAP(PAN)|UMIP|PGE|IOPB|VBAR|NULL|WX_CLEAN
AARCH64_TTBR1_MARKER = "[AARCH64-MMU] TTBR1_EL1 configured (EPD1=0, T1SZ=25)"
SMP_TEST_CPUS = 4
MAX_SLIM_BSS_BYTES = 64 * 1024 * 1024
AARCH64_MMIO_DISK_BASE = 0x4800_0000
LIVE_QEMU_TIMEOUT_SEC = 45.0
SHELL_READY_PROMPT = "HR> "
BENCH_BANNER_PREFIX = "[HROS-MK-BENCH] ring3_1000_syscalls"
OVMF_CODE_CANDIDATES = (
    pathlib.Path("/usr/share/OVMF/OVMF_CODE_4M.fd"),
    pathlib.Path("/usr/share/OVMF/OVMF_CODE.fd"),
    pathlib.Path("/usr/share/ovmf/OVMF.fd"),
)
OVMF_DIR_ENV = "HROS_OVMF_DIR"
OVMF_VARS_CANDIDATES = (
    pathlib.Path("/usr/share/OVMF/OVMF_VARS_4M.fd"),
    pathlib.Path("/usr/share/OVMF/OVMF_VARS.fd"),
)


def _live_tests_enabled() -> bool:
    return os.environ.get("HROS_RUN_LIVE_TESTS") == "1" or "--live" in sys.argv


def _resolve_aarch64_elf() -> pathlib.Path:
    if AARCH64_PRIMARY_ELF.is_file():
        return AARCH64_PRIMARY_ELF
    return AARCH64_LEGACY_ELF


def _ovmf_candidates(defaults: tuple[pathlib.Path, ...]) -> tuple[pathlib.Path, ...]:
    """Prefers same-named firmware under `HROS_OVMF_DIR` (unprivileged sysroot installs)."""
    override_dir = os.environ.get(OVMF_DIR_ENV)
    if override_dir is None:
        return defaults
    return tuple(pathlib.Path(override_dir) / p.name for p in defaults) + defaults


def _resolve_ovmf_firmware() -> tuple[pathlib.Path | None, pathlib.Path | None]:
    code = next((p for p in _ovmf_candidates(OVMF_CODE_CANDIDATES) if p.is_file()), None)
    vars_tpl = next((p for p in _ovmf_candidates(OVMF_VARS_CANDIDATES) if p.is_file()), None)
    return code, vars_tpl


def _x86_64_security_accel_args() -> list[str]:
    """Use KVM/HVF when host CPU exposes full SMEP+SMAP+UMIP, else deterministic TCG `-cpu max`."""
    args = package_os_release.qemu_accel_args("x86_64")
    if args[:2] == ["-accel", "kvm"]:
        cpuinfo = pathlib.Path("/proc/cpuinfo")
        if cpuinfo.is_file():
            flags_text = cpuinfo.read_text(encoding="utf-8", errors="replace")
            required = ("smep", "smap", "umip")
            if not all(re.search(rf"\b{feat}\b", flags_text) for feat in required):
                return ["-accel", "tcg", "-cpu", "max"]
    return args


def _read_elf_program_headers(elf_path: pathlib.Path) -> list[tuple[int, int, str]]:
    """Returns `(vaddr, memsz, flags)` for all `PT_LOAD` segments via `readelf -lW`."""
    res = subprocess.run(
        ["readelf", "-lW", str(elf_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    loads: list[tuple[int, int, str]] = []
    for line in res.stdout.splitlines():
        stripped = line.strip()
        if not stripped.startswith("LOAD "):
            continue
        match = re.match(
            r"^LOAD\s+0x[0-9a-fA-F]+\s+(0x[0-9a-fA-F]+)\s+0x[0-9a-fA-F]+\s+"
            r"0x[0-9a-fA-F]+\s+(0x[0-9a-fA-F]+)\s+([RWE ]+?)\s+0x[0-9a-fA-F]+$",
            stripped,
        )
        if match:
            loads.append(
                (int(match.group(1), 16), int(match.group(2), 16), match.group(3).strip())
            )
    return loads


def _terminate_qemu(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired as exc:
            sys.stderr.write(f"[HROS-MK-TEST] QEMU kill wait note: {exc}\n")


def _all_stop_markers_seen(text: str, stop_markers: tuple[str, ...]) -> bool:
    if not stop_markers:
        return False
    for marker in stop_markers:
        pos = text.find(marker)
        if pos < 0:
            return False
        # Require newline-terminated banner lines except for live interactive prompts (`HR> `).
        if not marker.endswith(" ") and text.find("\n", pos + len(marker)) < 0:
            return False
    return True


def run_qemu_capture(
    cmd: list[str],
    timeout_sec: float = LIVE_QEMU_TIMEOUT_SEC,
    stop_markers: tuple[str, ...] = (),
    prompt_commands: tuple[str, ...] = (),
) -> str:
    """Streams QEMU serial output, optionally sending `prompt_commands` after `HR> `, terminating once `stop_markers` arrive."""
    proc = subprocess.Popen(
        cmd,
        cwd=PROJECT_ROOT,
        stdin=subprocess.PIPE if prompt_commands else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    sent_commands = False
    chunks = bytearray()
    try:
        assert proc.stdout is not None
        fd = proc.stdout.fileno()
        os.set_blocking(fd, False)
        deadline = time.monotonic() + timeout_sec
        with selectors.DefaultSelector() as sel:
            sel.register(fd, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                events = sel.select(timeout=min(0.2, remaining))
                if events:
                    data = os.read(fd, 65536)
                    if not data:
                        break
                    chunks.extend(data)
                    decoded = chunks.decode("utf-8", errors="replace")
                    if prompt_commands and not sent_commands and SHELL_READY_PROMPT in decoded:
                        sent_commands = True
                        if proc.stdin is not None:
                            payload = "".join(f"{line}\n" for line in prompt_commands).encode("utf-8")
                            proc.stdin.write(payload)
                            proc.stdin.flush()
                    if _all_stop_markers_seen(decoded, stop_markers):
                        break
                elif proc.poll() is not None:
                    break
    finally:
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError as exc:
                sys.stderr.write(f"[HROS-MK-TEST] stdin close note: {exc}\n")
        _terminate_qemu(proc)
        if proc.stdout is not None:
            try:
                tail = proc.stdout.read()
                if tail:
                    chunks.extend(tail)
            except (BlockingIOError, OSError) as exc:
                if not isinstance(exc, BlockingIOError):
                    sys.stderr.write(f"[HROS-MK-TEST] trailing pipe read note: {exc}\n")
            proc.stdout.close()
    return chunks.decode("utf-8", errors="replace")


@unittest.skipUnless(
    _live_tests_enabled(),
    "Live QEMU microkernel & OVMF tests require HROS_RUN_LIVE_TESTS=1 or --live",
)
class TestLiveMicrokernelSecurity(unittest.TestCase):
    """Genuine bare-metal QEMU hardware security, AArch64 EL0t, and OVMF UEFI verification."""

    def test_01_elf_wx_and_slim_bss_invariants(self) -> None:
        aarch64_elf = _resolve_aarch64_elf()
        self.assertTrue(X86_ELF.is_file(), f"Missing {X86_ELF}")
        self.assertTrue(X86_MB_ELF.is_file(), f"Missing {X86_MB_ELF}")
        self.assertTrue(aarch64_elf.is_file(), f"Missing {aarch64_elf}")

        x86_loads = _read_elf_program_headers(X86_ELF)
        self.assertGreaterEqual(len(x86_loads), 4, "Expected split W^X PT_LOAD segments on x86_64")
        for vaddr, memsz, flags in x86_loads:
            self.assertFalse(
                "W" in flags and "E" in flags,
                f"x86_64 ELF has forbidden RWE segment at {vaddr:#x} ({flags})",
            )
            self.assertLess(
                memsz,
                MAX_SLIM_BSS_BYTES,
                f"x86_64 standalone kernel segment too large ({memsz:#x})",
            )

        aa64_loads = _read_elf_program_headers(aarch64_elf)
        self.assertGreaterEqual(len(aa64_loads), 3, "Expected split W^X PT_LOAD segments on AArch64")
        for vaddr, memsz, flags in aa64_loads:
            self.assertFalse(
                "W" in flags and "E" in flags,
                f"AArch64 ELF has forbidden RWE segment at {vaddr:#x} ({flags})",
            )
            self.assertLess(
                vaddr + memsz,
                AARCH64_MMIO_DISK_BASE,
                f"AArch64 segment [{vaddr:#x}..{vaddr + memsz:#x}) collides with MMIO_DISK_BASE",
            )

    def test_02_live_qemu_x86_64_ring3_isolation_ipc_and_supervisor_recovery(self) -> None:
        qemu = shutil.which("qemu-system-x86_64")
        self.assertIsNotNone(qemu, "qemu-system-x86_64 not installed")
        assert qemu is not None
        out = run_qemu_capture(
            [
                qemu,
                *_x86_64_security_accel_args(),
                "-kernel",
                str(X86_MB_ELF),
                "-m",
                "4G",
                "-display",
                "none",
                "-monitor",
                "none",
                "-serial",
                "stdio",
                "-no-reboot",
                "-no-shutdown",
            ],
            timeout_sec=LIVE_QEMU_TIMEOUT_SEC,
            stop_markers=(BENCH_BANNER_PREFIX, SHELL_READY_PROMPT),
        )

        self.assertNotIn("hr_enforce_boot_wx failed", out, f"Boot W^X failed:\n{out}")
        self.assertNotIn("DOUBLE FAULT", out, f"Unexpected double fault:\n{out}")
        self.assertIn(
            f"[HROS-MK] cpu_security_flags={X86_EXPECTED_SEC_FLAGS}",
            out,
            f"Expected all 11 hardware security flags including KPTI (0x7FF=2047):\n{out}",
        )
        self.assertIn(
            "[HROS-MK] ring3_ipc exit=11 sender=11 type=77 p0=1337 badge=4242",
            out,
            f"Live Ring-3 SMAP-safe capability IPC failed:\n{out}",
        )
        self.assertIn(
            "[HROS-MK] ring3_fault_isolation gp=-1013 pf=-1014 iopb=-1013 umip=-1013 "
            "wrgsbase=-1006 isolation=VERIFIED",
            out,
            f"Live Ring-3 hardware fault isolation failed:\n{out}",
        )
        self.assertIn(
            "[HROS-MK] supervisor_recovery ok=1 old_cap_alive=0 respawn_sandboxed=1",
            out,
            f"Live Ring-3 daemon crash + supervisor recovery failed:\n{out}",
        )
        bench_match = re.search(
            r"\[HROS-MK-BENCH\] ring3_1000_syscalls exit_pid=(\d+) elapsed_ns=(\d+)",
            out,
        )
        self.assertIsNotNone(bench_match, f"Missing live Ring-3 syscall benchmark:\n{out}")
        assert bench_match is not None
        self.assertGreater(int(bench_match.group(1)), 1)
        self.assertGreater(int(bench_match.group(2)), 0)
        self.assertIn(
            "[HROS-MK] ring3_elf64 exit=77 wx_reject=-22",
            out,
            f"Live Ring-3 ELF64 hr_ring3_run_elf check failed:\n{out}",
        )
        self.assertIn(SHELL_READY_PROMPT, out, f"Missing interactive HR> shell prompt:\n{out}")

    def test_03_live_qemu_aarch64_boot_and_el0t_isolation(self) -> None:
        qemu = shutil.which("qemu-system-aarch64")
        self.assertIsNotNone(qemu, "qemu-system-aarch64 not installed")
        assert qemu is not None
        aarch64_elf = _resolve_aarch64_elf()
        out = run_qemu_capture(
            [
                qemu,
                "-M",
                "virt,highmem-ecam=off",
                *package_os_release.qemu_accel_args("aarch64"),
                "-m",
                "2G",
                "-kernel",
                str(aarch64_elf),
                "-display",
                "none",
                "-monitor",
                "none",
                "-serial",
                "stdio",
                "-no-reboot",
            ],
            timeout_sec=LIVE_QEMU_TIMEOUT_SEC,
            stop_markers=(BENCH_BANNER_PREFIX, SHELL_READY_PROMPT),
        )
        self.assertNotIn("[AARCH64-TRAP] EL1 fault", out, f"Unexpected AArch64 EL1 trap:\n{out}")
        self.assertIn("[HR-OS] Full kernel boot complete", out, f"AArch64 boot incomplete:\n{out}")
        self.assertIn(
            f"[HROS-MK] cpu_security_flags={AARCH64_EXPECTED_SEC_FLAGS}",
            out,
            f"Expected honest 10-bit AArch64 security flags (0x3FF=1023):\n{out}",
        )
        self.assertIn(
            AARCH64_TTBR1_MARKER,
            out,
            f"Missing AArch64 TTBR1_EL1 boot diagnostic marker:\n{out}",
        )
        self.assertIn("[HR-OS] Microkernel Ring 3 Daemons & Capability IPC Ports active", out)
        self.assertIn(
            "[HROS-MK] ring3_ipc exit=11 sender=11 type=77 p0=1337 badge=4242",
            out,
            f"AArch64 EL0t capability IPC failed:\n{out}",
        )
        self.assertIn(
            "[HROS-MK] aarch64_el0_isolation priv=-1000 pf=-1036 isolation=VERIFIED",
            out,
            f"AArch64 EL0t hardware isolation failed:\n{out}",
        )
        self.assertIn(
            "[HROS-MK] supervisor_recovery ok=1 old_cap_alive=0 respawn_sandboxed=1",
            out,
            f"AArch64 EL0t daemon crash + supervisor recovery failed:\n{out}",
        )
        bench_match = re.search(
            r"\[HROS-MK-BENCH\] ring3_1000_syscalls exit_pid=(\d+) elapsed_ns=(\d+)",
            out,
        )
        self.assertIsNotNone(bench_match, f"Missing AArch64 EL0t 1000-SVC benchmark:\n{out}")
        assert bench_match is not None
        self.assertGreater(int(bench_match.group(1)), 1)
        self.assertGreater(int(bench_match.group(2)), 0)
        self.assertIn(SHELL_READY_PROMPT, out, f"Missing AArch64 interactive HR> prompt:\n{out}")

    def test_04_live_qemu_ovmf_uefi_gpt_boot(self) -> None:
        qemu = shutil.which("qemu-system-x86_64")
        self.assertIsNotNone(qemu, "qemu-system-x86_64 not installed")
        assert qemu is not None
        ovmf_code, ovmf_vars_tpl = _resolve_ovmf_firmware()
        self.assertIsNotNone(ovmf_code, "OVMF firmware (ovmf package) required for UEFI boot test")
        assert ovmf_code is not None
        self.assertTrue(X86_MB_ELF.is_file(), f"Missing {X86_MB_ELF}")

        with tempfile.TemporaryDirectory(prefix="hros_ovmf_live_") as tmp_dir:
            tmp_path = pathlib.Path(tmp_dir)
            uefi_disk = tmp_path / "hros_uefi_live.img"
            create_servo_disk.build_ovmf_uefi_gpt_disk_image(
                output_path=uefi_disk,
                kernel_path=X86_MB_ELF,
                size_mb=48,
                arch="x86_64",
                exfat_files={"readme.txt": b"HR-OS OVMF UEFI Live Boot\n"},
            )
            gpt_info = create_servo_disk.verify_gpt_disk_image(uefi_disk.read_bytes())
            self.assertIs(gpt_info["valid"], True, f"Invalid GPT UEFI image: {gpt_info}")
            self.assertEqual(gpt_info["esp_fs_type"], "FAT32")

            cmd = [
                qemu,
                "-machine",
                "pc",
                *_x86_64_security_accel_args(),
                "-m",
                "4G",
                "-device",
                "VGA",
                "-drive",
                f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            ]
            if ovmf_vars_tpl is not None and ovmf_code.name != "OVMF.fd":
                ovmf_vars = tmp_path / "OVMF_VARS.fd"
                ovmf_vars.write_bytes(ovmf_vars_tpl.read_bytes())
                cmd.extend(["-drive", f"if=pflash,format=raw,file={ovmf_vars}"])
            cmd.extend(
                [
                    "-drive",
                    f"if=ide,format=raw,file={uefi_disk}",
                    "-display",
                    "none",
                    "-monitor",
                    "none",
                    "-serial",
                    "stdio",
                    "-no-reboot",
                ]
            )
            out = run_qemu_capture(
                cmd,
                timeout_sec=LIVE_QEMU_TIMEOUT_SEC,
                stop_markers=(BENCH_BANNER_PREFIX, SHELL_READY_PROMPT),
            )

        self.assertIn("Booting `HR-OS Microkernel'", out, f"GRUB EFI did not boot kernel:\n{out}")
        self.assertNotIn("!!! #PF Page Fault", out, f"Unexpected page fault under OVMF:\n{out}")
        self.assertNotIn("DOUBLE FAULT", out, f"Unexpected double fault under OVMF:\n{out}")
        self.assertIn("[HR-OS] Full kernel boot complete", out, f"OVMF boot did not complete:\n{out}")
        self.assertIn(
            f"[HROS-MK] cpu_security_flags={X86_EXPECTED_SEC_FLAGS}",
            out,
            f"OVMF microkernel hardware security flags check failed:\n{out}",
        )
        self.assertIn(SHELL_READY_PROMPT, out, f"Missing OVMF interactive HR> prompt:\n{out}")

    def test_05_live_qemu_x86_64_smp4_ap_trampoline_online(self) -> None:
        qemu = shutil.which("qemu-system-x86_64")
        self.assertIsNotNone(qemu, "qemu-system-x86_64 not installed")
        assert qemu is not None
        out = run_qemu_capture(
            [
                qemu,
                "-machine",
                "pc",
                *_x86_64_security_accel_args(),
                "-smp",
                str(SMP_TEST_CPUS),
                "-kernel",
                str(X86_MB_ELF),
                "-m",
                "4G",
                "-display",
                "none",
                "-monitor",
                "none",
                "-serial",
                "stdio",
                "-no-reboot",
                "-no-shutdown",
            ],
            timeout_sec=LIVE_QEMU_TIMEOUT_SEC,
            stop_markers=(BENCH_BANNER_PREFIX, SHELL_READY_PROMPT),
        )
        self.assertNotIn("DOUBLE FAULT", out, f"Unexpected double fault under SMP-4:\n{out}")
        self.assertNotIn("— timeout!", out, f"AP SIPI bringup timed out under SMP-4:\n{out}")
        self.assertIn(f"[SMP] Discovered {SMP_TEST_CPUS} CPU(s)", out, f"MADT SMP-4 discovery failed:\n{out}")
        for ap_idx in range(1, SMP_TEST_CPUS):
            self.assertRegex(
                out,
                rf"\[SMP\]\s+Booting AP{ap_idx} LAPIC ID=\d+ — online!",
                f"AP{ap_idx} did not come online via SIPI trampoline:\n{out}",
            )
        self.assertIn(
            f"[SMP] Initialization complete online_cpus={SMP_TEST_CPUS}",
            out,
            f"Expected online_cpus={SMP_TEST_CPUS} on x86_64 SMP-4:\n{out}",
        )
        self.assertIn(
            f"[HROS-MK] cpu_security_flags={X86_EXPECTED_SEC_FLAGS}",
            out,
            f"Expected 0x7FF (KPTI) under x86_64 SMP-4:\n{out}",
        )
        self.assertIn(
            "[HROS-MK] ring3_fault_isolation gp=-1013 pf=-1014 iopb=-1013 umip=-1013 "
            "wrgsbase=-1006 isolation=VERIFIED",
            out,
            f"Ring-3 isolation failed under active 4-CPU SMP:\n{out}",
        )
        self.assertIn(SHELL_READY_PROMPT, out, f"Missing x86_64 SMP-4 HR> prompt:\n{out}")

    def test_06_live_qemu_aarch64_smp4_psci_cpu_on_online(self) -> None:
        qemu = shutil.which("qemu-system-aarch64")
        self.assertIsNotNone(qemu, "qemu-system-aarch64 not installed")
        assert qemu is not None
        aarch64_elf = _resolve_aarch64_elf()
        out = run_qemu_capture(
            [
                qemu,
                "-M",
                "virt,highmem-ecam=off",
                *package_os_release.qemu_accel_args("aarch64"),
                "-smp",
                str(SMP_TEST_CPUS),
                "-m",
                "2G",
                "-kernel",
                str(aarch64_elf),
                "-display",
                "none",
                "-monitor",
                "none",
                "-serial",
                "stdio",
                "-no-reboot",
            ],
            timeout_sec=LIVE_QEMU_TIMEOUT_SEC,
            stop_markers=(BENCH_BANNER_PREFIX, SHELL_READY_PROMPT),
        )
        self.assertNotIn("[AARCH64-TRAP] EL1 fault", out, f"Unexpected AArch64 SMP-4 EL1 trap:\n{out}")
        self.assertIn(
            f"[SMP] Discovered {SMP_TEST_CPUS} CPU(s)",
            out,
            f"AArch64 PSCI CPU_ON discovery failed:\n{out}",
        )
        self.assertIn(
            f"[SMP] Initialization complete online_cpus={SMP_TEST_CPUS}",
            out,
            f"Expected online_cpus={SMP_TEST_CPUS} on AArch64 SMP-4:\n{out}",
        )
        self.assertIn(
            f"[HROS-MK] cpu_security_flags={AARCH64_EXPECTED_SEC_FLAGS}",
            out,
            f"Expected honest 10-bit AArch64 security flags (0x3FF=1023) under SMP-4:\n{out}",
        )
        self.assertIn(
            AARCH64_TTBR1_MARKER,
            out,
            f"Missing AArch64 TTBR1_EL1 boot diagnostic marker under SMP-4:\n{out}",
        )
        self.assertIn(
            "[HROS-MK] aarch64_el0_isolation priv=-1000 pf=-1036 isolation=VERIFIED",
            out,
            f"AArch64 EL0t isolation failed under SMP-4:\n{out}",
        )
        self.assertIn(SHELL_READY_PROMPT, out, f"Missing AArch64 SMP-4 HR> prompt:\n{out}")

    def test_07_live_qemu_cit_wx_decommit_and_compile_x86_64_and_aarch64(self) -> None:
        cit_cmds = (
            "cit",
            "cit cook main || ~> d-_-b {uwu} cooked 19 *_* 70 +_+ 7 >_< {owo}",
        )
        cit_markers = ("[CIT] Selftest result: 42", "[CIT] Result: 1337")

        qemu_x86 = shutil.which("qemu-system-x86_64")
        self.assertIsNotNone(qemu_x86, "qemu-system-x86_64 not installed")
        assert qemu_x86 is not None
        out_x86 = run_qemu_capture(
            [
                qemu_x86,
                "-M",
                "pc",
                *_x86_64_security_accel_args(),
                "-smp",
                "2",
                "-kernel",
                str(X86_MB_ELF),
                "-m",
                "4G",
                "-display",
                "none",
                "-monitor",
                "none",
                "-serial",
                "stdio",
                "-no-reboot",
                "-no-shutdown",
            ],
            timeout_sec=LIVE_QEMU_TIMEOUT_SEC,
            stop_markers=cit_markers,
            prompt_commands=cit_cmds,
        )
        self.assertNotIn("DOUBLE FAULT", out_x86, f"x86_64 fault during CIT selftest:\n{out_x86}")
        self.assertNotIn("EXCEPTION", out_x86, f"x86_64 exception during CIT selftest:\n{out_x86}")
        for marker in cit_markers:
            self.assertIn(marker, out_x86, f"Missing {marker!r} on x86_64 QEMU:\n{out_x86}")

        qemu_aa64 = shutil.which("qemu-system-aarch64")
        self.assertIsNotNone(qemu_aa64, "qemu-system-aarch64 not installed")
        assert qemu_aa64 is not None
        aarch64_elf = _resolve_aarch64_elf()
        out_aa64 = run_qemu_capture(
            [
                qemu_aa64,
                "-M",
                "virt,highmem-ecam=off",
                *package_os_release.qemu_accel_args("aarch64"),
                "-smp",
                "2",
                "-m",
                "2G",
                "-kernel",
                str(aarch64_elf),
                "-display",
                "none",
                "-monitor",
                "none",
                "-serial",
                "stdio",
                "-no-reboot",
            ],
            timeout_sec=LIVE_QEMU_TIMEOUT_SEC,
            stop_markers=cit_markers,
            prompt_commands=cit_cmds,
        )
        self.assertNotIn(
            "[AARCH64-TRAP] EL1 fault",
            out_aa64,
            f"AArch64 EL1 trap during CIT selftest:\n{out_aa64}",
        )
        for marker in cit_markers:
            self.assertIn(marker, out_aa64, f"Missing {marker!r} on AArch64 QEMU:\n{out_aa64}")


if __name__ == "__main__":
    if "--live" in sys.argv:
        os.environ["HROS_RUN_LIVE_TESTS"] = "1"
        sys.argv = [a for a in sys.argv if a != "--live"]
    unittest.main(verbosity=2)
