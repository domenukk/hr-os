#!/usr/bin/env python3
"""HR-OS Bare-Metal SpiderMonkey JS_CODEGEN_X64 JIT, Wasm & Hardware Trap Suite.

1. Offline unittest (<5s): Wasm assemblers, report/log validators, ELF X64 JIT & 0 boa_* checks.
2. Live QEMU (--live): boots boot/kernel32.elf, runs JS/Irregexp/Wasm/hr_frontend.wasm + >=36
   IST3 #PF/#UD/#DE WasmTrapHandler recoveries, verifies POST /api/submit, PNG UI, and 0 faults.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import pathlib
import re
import socket
import struct
import subprocess
import sys

sys.dont_write_bytecode = True

import threading
import time
from typing import Dict, List, Optional, Tuple
import unittest

import numpy as np
from PIL import Image

BOOT_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = BOOT_DIR.parent
for _p in (str(PROJECT_ROOT), str(BOOT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ui_test_framework.server import ReusableTCPServer, TestbedHTTPHandler, UITestbedServer

DEFAULT_PORT = 18080
DEFAULT_TIMEOUT = 180

EXPECTED_JS_ITERATIONS = 100000
EXPECTED_JS_CHECKSUM_U32 = 1189299252
EXPECTED_JS_FLOAT_SCALED = 97526224470

EXPECTED_REGEX_ITERATIONS = 25000
EXPECTED_REGEX_MATCHES = 65000
EXPECTED_REGEX_HASH_U32 = 4170943493

EXPECTED_WASM_ITERATIONS = 60000
EXPECTED_WASM_CHECKSUM_U32 = 2957938857
EXPECTED_WASM_PRIME_COUNT = 564
EXPECTED_WASM_F64_SCALED = 5571424963

EXPECTED_HR_FRONTEND_RESULT = 55765
EXPECTED_IN_BOUNDS_SENTINEL = 0xCAFEBABE

CRASH_SIGNATURES: Tuple[str, ...] = (
    "KERNEL PANIC", "Triple Fault", "Double Fault",
    "!!! #PF Page Fault at", "!!! #UD Invalid Opcode at",
    "!!! #DE Divide Error at", "!!! #GP General Protection at",
    "Unhandled Page Fault", "Page Fault at", "EXCEPTION 14",
    "abort() called", "mozalloc_abort", "assertion failed:",
    "fatal runtime error", "Segmentation fault", "Out of Memory",
    "RECOVERED from jemalloc abort",
)

REQUIRED_SPIDERMONKEY_TEXT_SYMBOLS: Tuple[str, ...] = (
    "_ZN2js3jit27InitProcessExecutableMemoryEv",
    "_ZN2js4wasm32EnsureEagerProcessSignalHandlersEv",
    "_ZN2js3jit15BaselineCompileEP9JSContextP8JSScriptNS_9EnumFlagsINS0_14BaselineOptionEEE",
    "_ZN2js3jit11WarpBuilder10build_CallENS_16BytecodeLocationE",
    "libc_exception_signal_bridge", "hr_vma_commit_pages",
    "hr_protect_pages", "hr_madvise_dontneed_pages", "hr_str_char_code_at",
    "hr_enforce_boot_wx", "hr_count_rwx_pages", "hr_get_vma_aslr_base",
    "is_kernel_rpc_authorized",
)

MICROKERNEL_READY_BANNER = "[HR-OS] Microkernel Ring 3 Daemons & Capability IPC Ports active"
VMA_ASLR_MIN_BASE = 0x0000_0080_0000_0000
VMA_ASLR_MAX_EXCL = 0x0000_00C0_0000_0000
VMA_ASLR_ALIGN = 2 * 1024 * 1024
HROS_SEC_RE = re.compile(
    r"\[HROS-SEC\]\s+rwx_pages=(0x[0-9a-fA-F]+|\d+)\s+"
    r"cr0_wp=(0x[0-9a-fA-F]+|\d+)\s+vma_base=(0x[0-9a-fA-F]+|\d+)"
)


def _uleb(val: int) -> List[int]:
    out: List[int] = []
    v = val
    while True:
        b, v = v & 0x7F, v >> 7
        out.append(b | 0x80 if v else b)
        if not v:
            return out


def _sleb(val: int) -> List[int]:
    out: List[int] = []
    v = val
    while True:
        b, v = v & 0x7F, v >> 7
        if (v == 0 and (b & 0x40) == 0) or (v == -1 and (b & 0x40) != 0):
            out.append(b)
            return out
        out.append(b | 0x80)


def _wasm_section(sec_id: int, payload: List[int]) -> List[int]:
    return [sec_id, *_uleb(len(payload)), *payload]


def _wasm_str(text: str) -> List[int]:
    raw = list(text.encode("utf-8"))
    return [*_uleb(len(raw)), *raw]


def _f64_le(val: float) -> List[int]:
    return list(struct.pack("<d", val))


def build_compute_wasm_bytes() -> bytes:
    """Assembles the 2-page linear-memory Eratosthenes sieve + Collatz/LCG + f64 Wasm module."""
    type_sec = [2, 0x60, 1, 0x7F, 1, 0x7F, 0x60, 2, 0x7F, 0x7C, 1, 0x7C]
    import_sec = [1, *_wasm_str("env"), *_wasm_str("mem"), 0x02, 0x01, *_uleb(2), *_uleb(16)]
    func_sec = [2, 0, 1]
    export_sec = [2, *_wasm_str("sieve_and_mix"), 0x00, 0, *_wasm_str("f64_dot_kernel"), 0x00, 1]
    f0_body = [
        1, 6, 0x7F, 0x41, *_sleb(0), 0x21, 1, 0x02, 0x40, 0x03, 0x40,
        0x20, 1, 0x41, *_sleb(4096), 0x4E, 0x0D, 1, 0x20, 1, 0x41, *_sleb(0), 0x3A, 0x00, 0x00,
        0x20, 1, 0x41, *_sleb(1), 0x6A, 0x21, 1, 0x0C, 0, 0x0B, 0x0B,
        0x41, *_sleb(0), 0x41, *_sleb(1), 0x3A, 0x00, 0x00, 0x41, *_sleb(1), 0x41, *_sleb(1), 0x3A, 0x00, 0x00,
        0x41, *_sleb(2), 0x21, 1, 0x02, 0x40, 0x03, 0x40,
        0x20, 1, 0x20, 1, 0x6C, 0x41, *_sleb(4096), 0x4E, 0x0D, 1, 0x20, 1, 0x2D, 0x00, 0x00, 0x45,
        0x04, 0x40, 0x20, 1, 0x20, 1, 0x6C, 0x21, 2, 0x02, 0x40, 0x03, 0x40,
        0x20, 2, 0x41, *_sleb(4096), 0x4E, 0x0D, 1, 0x20, 2, 0x41, *_sleb(1), 0x3A, 0x00, 0x00,
        0x20, 2, 0x20, 1, 0x6A, 0x21, 2, 0x0C, 0, 0x0B, 0x0B, 0x0B,
        0x20, 1, 0x41, *_sleb(1), 0x6A, 0x21, 1, 0x0C, 0, 0x0B, 0x0B,
        0x41, *_sleb(0), 0x21, 3, 0x41, *_sleb(2), 0x21, 1, 0x02, 0x40, 0x03, 0x40,
        0x20, 1, 0x41, *_sleb(4096), 0x4E, 0x0D, 1, 0x20, 1, 0x2D, 0x00, 0x00, 0x45,
        0x04, 0x40, 0x20, 3, 0x41, *_sleb(1), 0x6A, 0x21, 3, 0x0B,
        0x20, 1, 0x41, *_sleb(1), 0x6A, 0x21, 1, 0x0C, 0, 0x0B, 0x0B,
        0x41, *_sleb(4352), 0x20, 3, 0x36, 0x02, 0x00,
        0x41, *_sleb(0), 0x21, 1, 0x02, 0x40, 0x03, 0x40,
        0x20, 1, 0x41, *_sleb(64), 0x4E, 0x0D, 1, 0x41, *_sleb(4096), 0x20, 1, 0x41, *_sleb(2), 0x74, 0x6A,
        0x20, 1, 0x41, *_sleb(-1640531527), 0x6C, 0x36, 0x02, 0x00,
        0x20, 1, 0x41, *_sleb(1), 0x6A, 0x21, 1, 0x0C, 0, 0x0B, 0x0B,
        0x20, 3, 0x41, *_sleb(0x045D9F3B), 0x6C, 0x21, 4, 0x41, *_sleb(27), 0x21, 5,
        0x41, *_sleb(0), 0x21, 1, 0x02, 0x40, 0x03, 0x40,
        0x20, 1, 0x20, 0, 0x4E, 0x0D, 1, 0x20, 5, 0x41, *_sleb(1), 0x4C,
        0x04, 0x7F, 0x20, 1, 0x41, *_sleb(255), 0x71, 0x41, *_sleb(19), 0x6A,
        0x05, 0x20, 5, 0x41, *_sleb(1), 0x71,
        0x04, 0x7F, 0x20, 5, 0x41, *_sleb(3), 0x6C, 0x41, *_sleb(1), 0x6A,
        0x05, 0x20, 5, 0x41, *_sleb(1), 0x76, 0x0B, 0x0B, 0x21, 5,
        0x41, *_sleb(4096), 0x20, 1, 0x41, *_sleb(63), 0x71, 0x41, *_sleb(2), 0x74, 0x6A, 0x21, 6,
        0x20, 4, 0x20, 6, 0x28, 0x02, 0x00, 0x73, 0x41, *_sleb(1664525), 0x6C, 0x20, 5, 0x6A, 0x20, 1, 0x6A, 0x21, 4,
        0x20, 6, 0x20, 4, 0x20, 4, 0x41, *_sleb(13), 0x76, 0x73, 0x36, 0x02, 0x00,
        0x20, 1, 0x41, *_sleb(1), 0x6A, 0x21, 1, 0x0C, 0, 0x0B, 0x0B,
        0x20, 4, 0x20, 3, 0x73, 0x0B,
    ]
    f1_body = [
        2, 2, 0x7F, 2, 0x7C, 0x41, *_sleb(0), 0x21, 2, 0x02, 0x40, 0x03, 0x40,
        0x20, 2, 0x41, *_sleb(8), 0x4E, 0x0D, 1, 0x41, *_sleb(8192), 0x20, 2, 0x41, *_sleb(3), 0x74, 0x6A,
        0x20, 1, 0x20, 2, 0xB7, 0x44, *_f64_le(0.125), 0xA2, 0xA0, 0x39, 0x03, 0x00,
        0x20, 2, 0x41, *_sleb(1), 0x6A, 0x21, 2, 0x0C, 0, 0x0B, 0x0B,
        0x20, 1, 0x21, 4, 0x41, *_sleb(0), 0x21, 2, 0x02, 0x40, 0x03, 0x40,
        0x20, 2, 0x20, 0, 0x4E, 0x0D, 1, 0x41, *_sleb(8192), 0x20, 2, 0x41, *_sleb(7), 0x71, 0x41, *_sleb(3), 0x74, 0x6A, 0x21, 3,
        0x20, 3, 0x2B, 0x03, 0x00, 0x44, *_f64_le(0.9998779296875), 0xA2, 0x44, *_f64_le(0.00048828125), 0xA0, 0x21, 5,
        0x20, 3, 0x20, 5, 0x39, 0x03, 0x00,
        0x20, 4, 0x20, 5, 0x44, *_f64_le(1.0), 0xA1, 0x44, *_f64_le(0.0625), 0xA2, 0xA0, 0x21, 4,
        0x20, 2, 0x41, *_sleb(1), 0x6A, 0x21, 2, 0x0C, 0, 0x0B, 0x0B, 0x20, 4, 0x0B,
    ]
    code_sec = [2, *_uleb(len(f0_body)), *f0_body, *_uleb(len(f1_body)), *f1_body]
    return bytes([
        0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,
        *_wasm_section(1, type_sec), *_wasm_section(2, import_sec),
        *_wasm_section(3, func_sec), *_wasm_section(7, export_sec), *_wasm_section(10, code_sec),
    ])


def build_trap_wasm_bytes() -> bytes:
    """Assembles the 1-page hardware #PF / #UD / #DE Wasm trap verification module."""
    type_sec = [5, 0x60, 1, 0x7F, 1, 0x7F, 0x60, 2, 0x7F, 0x7F, 0, 0x60, 0, 0, 0x60, 2, 0x7F, 0x7F, 1, 0x7F, 0x60, 2, 0x7C, 0x7F, 1, 0x7C]
    import_sec = [1, *_wasm_str("env"), *_wasm_str("mem"), 0x02, 0x01, *_uleb(1), *_uleb(1)]
    func_sec = [5, 0, 1, 2, 3, 4]
    export_sec = [
        5, *_wasm_str("i32_load"), 0x00, 0, *_wasm_str("i32_store"), 0x00, 1,
        *_wasm_str("trap_unreachable"), 0x00, 2, *_wasm_str("i32_div_s"), 0x00, 3,
        *_wasm_str("xmm_around_load"), 0x00, 4,
    ]
    bodies = [
        [0, 0x20, 0, 0x28, 0x02, 0x00, 0x0B],
        [0, 0x20, 0, 0x20, 1, 0x36, 0x02, 0x00, 0x0B],
        [0, 0x00, 0x0B],
        [0, 0x20, 0, 0x20, 1, 0x6D, 0x0B],
        [0, 0x20, 0, 0x44, *_f64_le(3.125), 0xA2, 0x20, 1, 0x28, 0x02, 0x00, 0xB7, 0xA0, 0x0B],
    ]
    code_sec = [5, *[x for b in bodies for x in (*_uleb(len(b)), *b)]]
    return bytes([
        0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,
        *_wasm_section(1, type_sec), *_wasm_section(2, import_sec),
        *_wasm_section(3, func_sec), *_wasm_section(7, export_sec), *_wasm_section(10, code_sec),
    ])


def _as_dict(obj: object) -> Dict[str, object]:
    return obj if isinstance(obj, dict) else {}


def _as_int(obj: object, default: int = -1) -> int:
    if isinstance(obj, bool):
        return default
    if isinstance(obj, (int, float)):
        return int(obj)
    return default


def validate_spidermonkey_jit_report(report: Dict[str, object]) -> Tuple[bool, List[str]]:
    """Validates the JSON telemetry payload posted by `spidermonkey_jit_suite.html`."""
    errors: List[str] = []
    if report.get("suite") != "spidermonkey_jit_x64_live":
        errors.append(f"Unexpected suite id: {report.get('suite')!r}")
    if report.get("all_passed") is not True:
        errors.append(f"Top-level all_passed is not True: {report.get('all_passed')!r}")

    js = _as_dict(report.get("js_jit"))
    if _as_int(js.get("iterations")) < 80000:
        errors.append(f"js_jit iterations < 80,000: {js.get('iterations')!r}")
    if _as_int(js.get("checksum_u32")) != EXPECTED_JS_CHECKSUM_U32:
        errors.append(f"js_jit checksum mismatch: {js.get('checksum_u32')!r} != {EXPECTED_JS_CHECKSUM_U32}")
    if _as_int(js.get("float_scaled")) != EXPECTED_JS_FLOAT_SCALED:
        errors.append(f"js_jit float_scaled mismatch: {js.get('float_scaled')!r} != {EXPECTED_JS_FLOAT_SCALED}")
    if js.get("passed") is not True:
        errors.append("js_jit.passed is not True")

    rx = _as_dict(report.get("regex_jit"))
    if _as_int(rx.get("iterations")) < 20000:
        errors.append(f"regex_jit iterations < 20,000: {rx.get('iterations')!r}")
    if _as_int(rx.get("match_count")) != EXPECTED_REGEX_MATCHES:
        errors.append(f"regex_jit match_count mismatch: {rx.get('match_count')!r} != {EXPECTED_REGEX_MATCHES}")
    if _as_int(rx.get("hash_u32")) != EXPECTED_REGEX_HASH_U32:
        errors.append(f"regex_jit hash_u32 mismatch: {rx.get('hash_u32')!r} != {EXPECTED_REGEX_HASH_U32}")
    if rx.get("passed") is not True:
        errors.append("regex_jit.passed is not True")

    wc = _as_dict(report.get("wasm_compute"))
    if _as_int(wc.get("iterations")) < 50000:
        errors.append(f"wasm_compute iterations < 50,000: {wc.get('iterations')!r}")
    if _as_int(wc.get("checksum_u32")) != EXPECTED_WASM_CHECKSUM_U32:
        errors.append(f"wasm_compute checksum mismatch: {wc.get('checksum_u32')!r} != {EXPECTED_WASM_CHECKSUM_U32}")
    if _as_int(wc.get("prime_count")) != EXPECTED_WASM_PRIME_COUNT:
        errors.append(f"wasm_compute prime_count mismatch: {wc.get('prime_count')!r} != {EXPECTED_WASM_PRIME_COUNT}")
    if _as_int(wc.get("f64_scaled")) != EXPECTED_WASM_F64_SCALED:
        errors.append(f"wasm_compute f64_scaled mismatch: {wc.get('f64_scaled')!r} != {EXPECTED_WASM_F64_SCALED}")
    if wc.get("passed") is not True:
        errors.append("wasm_compute.passed is not True")

    hrf = _as_dict(report.get("hr_frontend_wasm"))
    if hrf.get("loaded") is not True or hrf.get("used_rust_wasm_frontend") is not True:
        errors.append(f"hr_frontend_wasm did not run real Rust wasm32 frontend: {hrf!r}")
    if _as_int(hrf.get("emitted_wasm_bytes")) <= 64:
        errors.append(f"hr_frontend_wasm emitted_wasm_bytes too small: {hrf.get('emitted_wasm_bytes')!r}")
    if _as_int(hrf.get("result")) != EXPECTED_HR_FRONTEND_RESULT:
        errors.append(f"hr_frontend_wasm result mismatch: {hrf.get('result')!r} != {EXPECTED_HR_FRONTEND_RESULT}")
    if hrf.get("passed") is not True:
        errors.append("hr_frontend_wasm.passed is not True")

    tr = _as_dict(report.get("wasm_traps"))
    if _as_int(tr.get("in_bounds_before_u32")) != EXPECTED_IN_BOUNDS_SENTINEL:
        errors.append(f"in_bounds_before_u32 mismatch: {tr.get('in_bounds_before_u32')!r}")
    if _as_int(tr.get("in_bounds_after_u32")) != EXPECTED_IN_BOUNDS_SENTINEL:
        errors.append(f"in_bounds_after_u32 mismatch: {tr.get('in_bounds_after_u32')!r}")
    if _as_int(tr.get("pf_oob_traps")) < 5:
        errors.append(f"pf_oob_traps < 5: {tr.get('pf_oob_traps')!r}")
    if _as_int(tr.get("ud_unreachable_traps")) < 5:
        errors.append(f"ud_unreachable_traps < 5: {tr.get('ud_unreachable_traps')!r}")
    if _as_int(tr.get("de_div_traps")) < 5:
        errors.append(f"de_div_traps < 5: {tr.get('de_div_traps')!r}")
    if _as_int(tr.get("total_traps")) < 15:
        errors.append(f"total_traps < 15: {tr.get('total_traps')!r}")
    if _as_int(tr.get("non_runtime_errors"), 1) != 0:
        errors.append(f"non_runtime_errors != 0: {tr.get('non_runtime_errors')!r}")
    if tr.get("xmm_preserved") is not True:
        errors.append("xmm_preserved is not True")
    if tr.get("passed") is not True:
        errors.append("wasm_traps.passed is not True")

    pt = _as_dict(report.get("post_trap_consistency"))
    if pt.get("passed") is not True:
        errors.append("post_trap_consistency.passed is not True")
    if _as_int(pt.get("wasm_after_u32")) != EXPECTED_WASM_CHECKSUM_U32:
        errors.append(f"post-trap wasm checksum drift: {pt.get('wasm_after_u32')!r}")
    if _as_int(pt.get("js_after_u32")) != EXPECTED_JS_CHECKSUM_U32:
        errors.append(f"post-trap js checksum drift: {pt.get('js_after_u32')!r}")

    sec = _as_dict(report.get("security_isolation"))
    if sec.get("external_kill_blocked") is not True:
        errors.append(f"security_isolation.external_kill_blocked is not True: {sec!r}")
    if sec.get("backslash_kill_blocked") is not True:
        errors.append(f"security_isolation.backslash_kill_blocked is not True: {sec!r}")
    if sec.get("empty_jsonp_blocked") is not True:
        errors.append(f"security_isolation.empty_jsonp_blocked is not True: {sec!r}")
    if sec.get("passed") is not True:
        errors.append("security_isolation.passed is not True")

    return len(errors) == 0, errors


def audit_qemu_serial_log(serial_text: str) -> Tuple[bool, List[str]]:
    """Verifies zero panics, double faults, unhandled CPU exceptions, or aborts in QEMU serial output."""
    matched = [sig for sig in CRASH_SIGNATURES if sig in serial_text]
    return len(matched) == 0, matched


def parse_and_validate_hros_sec_attestations(
    serial_text: str,
) -> Tuple[bool, List[Tuple[int, int, int]], List[str]]:
    """Parses all `[HROS-SEC]` hardware W^X / CR0.WP / PML4[1] ASLR attestations from serial output."""
    errors: List[str] = []
    attestations: List[Tuple[int, int, int]] = []
    for match in HROS_SEC_RE.finditer(serial_text):
        rwx_pages = int(match.group(1), 0)
        cr0_wp = int(match.group(2), 0)
        vma_base = int(match.group(3), 0)
        attestations.append((rwx_pages, cr0_wp, vma_base))

    if len(attestations) < 2:
        errors.append(f"Expected >= 2 [HROS-SEC] attestations, found {len(attestations)}")

    expected_vma: Optional[int] = attestations[0][2] if attestations else None
    for idx, (rwx_pages, cr0_wp, vma_base) in enumerate(attestations):
        if rwx_pages != 0:
            errors.append(f"[HROS-SEC] #{idx} rwx_pages != 0: {rwx_pages}")
        if cr0_wp != 1:
            errors.append(f"[HROS-SEC] #{idx} cr0_wp != 1: {cr0_wp}")
        if not (VMA_ASLR_MIN_BASE <= vma_base < VMA_ASLR_MAX_EXCL):
            errors.append(f"[HROS-SEC] #{idx} vma_base out of PML4[1] ASLR range: 0x{vma_base:x}")
        if (vma_base % VMA_ASLR_ALIGN) != 0:
            errors.append(f"[HROS-SEC] #{idx} vma_base not 2 MiB-aligned: 0x{vma_base:x}")
        if expected_vma is not None and vma_base != expected_vma:
            errors.append(
                f"[HROS-SEC] #{idx} vma_base drifted mid-boot: 0x{vma_base:x} != 0x{expected_vma:x}"
            )
    return len(errors) == 0, attestations, errors


def validate_live_serial_invariants(
    serial_text: str,
) -> Tuple[bool, List[Tuple[int, int, int]], List[str]]:
    """Validates crash-free serial log, microkernel Ring 3 IPC readiness, and >= 2 W^X/ASLR attestations."""
    errors: List[str] = []
    crash_ok, crash_hits = audit_qemu_serial_log(serial_text)
    if not crash_ok:
        errors.append(f"Crash signatures detected: {crash_hits}")
    if MICROKERNEL_READY_BANNER not in serial_text:
        errors.append(f"Missing microkernel readiness banner: {MICROKERNEL_READY_BANNER!r}")
    sec_ok, attestations, sec_errs = parse_and_validate_hros_sec_attestations(serial_text)
    if not sec_ok:
        errors.extend(sec_errs)
    return len(errors) == 0, attestations, errors


def disassemble_symbol_window(elf_path: pathlib.Path, sym_addr: int, byte_span: int = 384) -> str:
    import shutil
    tool = shutil.which("llvm-objdump") or "objdump"
    cmd = [tool, "-d", f"--start-address=0x{sym_addr:x}", f"--stop-address=0x{sym_addr + byte_span:x}", str(elf_path)]
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout


class SpiderMonkeyTestbedHandler(TestbedHTTPHandler):
    """Extends TestbedHTTPHandler with ASCII-safe `/api/wasm/hr_frontend.b64` for data:-origin JSONP."""

    def do_GET(self) -> None:
        if self._normalize_path().startswith("/api/wasm/hr_frontend.b64"):
            self._record_transaction("GET")
            from hr_lang_paths import resolve_hr_frontend_wasm

            wasm_path = resolve_hr_frontend_wasm(PROJECT_ROOT)
            if not wasm_path.is_file():
                self.send_response(404)
                self.end_headers()
                return
            b64_payload = base64.b64encode(wasm_path.read_bytes())
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(b64_payload)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(b64_payload)
            return
        super().do_GET()


class SpiderMonkeyTestbedServer(UITestbedServer):
    """UITestbedServer bound with SpiderMonkeyTestbedHandler."""

    def start(self, retries: int = 10) -> bool:
        self._stopped = False
        for _ in range(retries):
            try:
                handler = lambda *a: SpiderMonkeyTestbedHandler(*a, directory=self.static_dir)
                self.httpd = ReusableTCPServer(("", self.port), handler)
                self.httpd.transactions = self.transactions
                self.httpd.hros_persona = self.hros_persona
                self.httpd.start_time = time.time()
                self.port = int(self.httpd.server_address[1])
                break
            except OSError:
                time.sleep(0.5)
        if not self.httpd:
            return False
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return True


class QemuMonitorClient:
    """UNIX domain socket QEMU HMP monitor client with deterministic close."""

    def __init__(self, sock_path: str) -> None:
        self.sock_path = sock_path
        self.sock: Optional[socket.socket] = None

    def connect(self, retries: int = 80, delay: float = 0.25) -> bool:
        for _ in range(retries):
            if os.path.exists(self.sock_path):
                s: Optional[socket.socket] = None
                try:
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.settimeout(3.0)
                    s.connect(self.sock_path)
                    self.sock = s
                    self._drain()
                    return True
                except OSError as exc:
                    if s is not None:
                        try:
                            s.close()
                        except OSError as close_exc:
                            sys.stderr.write(f"[SM-JIT] socket close note: {close_exc}\n")
                    self.sock = None
                    sys.stderr.write(f"[SM-JIT] monitor connect retry: {exc}\n")
            time.sleep(delay)
        return False

    def _drain(self, timeout: float = 0.8) -> bytes:
        if self.sock is None:
            return b""
        buf = b""
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                self.sock.settimeout(0.1)
                chunk = self.sock.recv(1024)
                if not chunk:
                    break
                buf += chunk
                if b"(qemu)" in buf:
                    break
            except socket.timeout:
                if b"(qemu)" in buf:
                    break
            except OSError as exc:
                sys.stderr.write(f"[SM-JIT] monitor drain note: {exc}\n")
                break
        return buf

    def cmd(self, command: str, pace: float = 0.08) -> bool:
        if self.sock is None and not self.connect(retries=5, delay=0.2):
            return False
        assert self.sock is not None
        try:
            self.sock.sendall((command.strip() + "\n").encode("utf-8"))
            self._drain()
            if pace > 0:
                time.sleep(pace)
            return True
        except OSError as exc:
            sys.stderr.write(f"[SM-JIT] monitor cmd error ({command}): {exc}\n")
            self.close()
            return False

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError as exc:
                sys.stderr.write(f"[SM-JIT] monitor close note: {exc}\n")
            self.sock = None


def _live_tests_enabled() -> bool:
    return (
        os.environ.get("HROS_RUN_LIVE_TESTS") == "1"
        or "--live" in sys.argv
        or "--unit-only" in sys.argv
    )


@unittest.skipUnless(
    _live_tests_enabled(),
    "Live/artifact SpiderMonkey JIT suite requires HROS_RUN_LIVE_TESTS=1, --live, or --unit-only",
)
class TestSpiderMonkeyJitSuiteOffline(unittest.TestCase):
    """Fast (< 5s) offline unit tests for Wasm builders, report/log validators, and ELF JIT symbols."""

    def test_01_wasm_builders_match_html_and_execute_end_to_end_in_js(self) -> None:
        html_path = BOOT_DIR / "test_pages" / "spidermonkey_jit_suite.html"
        self.assertTrue(html_path.is_file(), f"Missing {html_path}")
        html_text = html_path.read_text(encoding="utf-8")
        self.assertLess(len(html_text.splitlines()), 650)

        comp_csv = ",".join(str(b) for b in build_compute_wasm_bytes())
        trap_csv = ",".join(str(b) for b in build_trap_wasm_bytes())
        normalized_html = re.sub(r"\s+", "", html_text)
        self.assertIn(f"newUint8Array([{comp_csv}])", normalized_html)
        self.assertIn(f"newUint8Array([{trap_csv}])", normalized_html)

        srv = SpiderMonkeyTestbedServer(port=0, static_dir=str(BOOT_DIR / "test_pages"))
        self.assertTrue(srv.start())
        try:
            script_match = re.search(r"<script>([\s\S]*?)</script>", html_text)
            self.assertIsNotNone(script_match)
            assert script_match is not None
            node_driver = (
                "const fs = require('fs'); const ts = require('typescript');"
                "const tsSrc = fs.readFileSync('boot/web_shell/desktop_shell.ts', 'utf8')"
                ".replace(/import\\s+[\\s\\S]*?from\\s+['\"][^'\"]+['\"];?\\n?/g, '')"
                ".replace(/\\bexport\\s+class\\s+DesktopShell[\\s\\S]*$/m, '')"
                ".replace(/\\bexport\\s+/g, '');"
                "const allowUrl = new Function(ts.transpileModule(tsSrc, { compilerOptions: { target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.None } }).outputText + '\\nreturn (u) => isAllowedShellFetchTarget(u);')();"
                "const elems = {};"
                "global.document = { getElementById: (id) => (elems[id] = elems[id] || { textContent: '', className: '', value: '' }) };"
                f"const srvOrigin = 'http://127.0.0.1:{srv.port}';"
                "const guardedFetch = (input, init) => {"
                "  const rawUrl = typeof input === 'string' ? input : String(input && input.url || input);"
                "  if (!allowUrl(rawUrl)) return Promise.reject(new Error('Blocked /api/kernel RPC'));"
                "  const mapped = rawUrl.replace(/^http:\\/\\/10\\.0\\.2\\.2:18080/i, srvOrigin);"
                "  if (!mapped.startsWith(srvOrigin)) return Promise.reject(new Error('External host blocked in offline test'));"
                "  return globalThis.fetch(mapped, init);"
                "};"
                "global.window = { location: { protocol: 'http:', origin: srvOrigin }, fetch: guardedFetch };"
                + script_match.group(1)
                + "\nconst poll = setInterval(() => { if (elems['jit-telemetry-status'] && elems['jit-telemetry-status'].textContent.startsWith('TELEMETRY_SUBMITTED_OK')) {"
                " clearInterval(poll); console.log(JSON.stringify(global.window.__SPIDERMONKEY_JIT_REPORT__)); process.exit(0); } }, 20);"
                "setTimeout(() => { console.error('Timeout:', elems); process.exit(1); }, 8000);"
            )
            res = subprocess.run(["node", "-e", node_driver], cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=12, check=True)
            report = json.loads(res.stdout.strip().splitlines()[-1])
            ok, errs = validate_spidermonkey_jit_report(report)
            self.assertTrue(ok, f"Report validation failed: {errs}")
            posts = [tx for tx in srv.get_transactions() if tx.method == "POST" and tx.path.startswith("/api/submit")]
            self.assertEqual(len(posts), 1)
            post_ok, post_errs = validate_spidermonkey_jit_report(json.loads(posts[0].body.decode("utf-8")))
            self.assertTrue(post_ok, f"Posted report failed validation: {post_errs}")
        finally:
            srv.stop()

    def test_02_validator_and_serial_auditor_reject_corrupted_inputs(self) -> None:
        valid_report: Dict[str, object] = {
            "suite": "spidermonkey_jit_x64_live",
            "all_passed": True,
            "js_jit": {"iterations": EXPECTED_JS_ITERATIONS, "checksum_u32": EXPECTED_JS_CHECKSUM_U32, "float_scaled": EXPECTED_JS_FLOAT_SCALED, "passed": True},
            "regex_jit": {"iterations": EXPECTED_REGEX_ITERATIONS, "match_count": EXPECTED_REGEX_MATCHES, "hash_u32": EXPECTED_REGEX_HASH_U32, "passed": True},
            "wasm_compute": {"iterations": EXPECTED_WASM_ITERATIONS, "checksum_u32": EXPECTED_WASM_CHECKSUM_U32, "prime_count": EXPECTED_WASM_PRIME_COUNT, "f64_scaled": EXPECTED_WASM_F64_SCALED, "passed": True},
            "hr_frontend_wasm": {"loaded": True, "used_rust_wasm_frontend": True, "emitted_wasm_bytes": 242, "result": EXPECTED_HR_FRONTEND_RESULT, "passed": True},
            "wasm_traps": {"in_bounds_before_u32": EXPECTED_IN_BOUNDS_SENTINEL, "in_bounds_after_u32": EXPECTED_IN_BOUNDS_SENTINEL, "pf_oob_traps": 24, "ud_unreachable_traps": 6, "de_div_traps": 12, "total_traps": 42, "non_runtime_errors": 0, "xmm_preserved": True, "passed": True},
            "post_trap_consistency": {"passed": True, "wasm_after_u32": EXPECTED_WASM_CHECKSUM_U32, "js_after_u32": EXPECTED_JS_CHECKSUM_U32},
            "security_isolation": {
                "external_kill_blocked": True,
                "backslash_kill_blocked": True,
                "empty_jsonp_blocked": True,
                "passed": True,
            },
        }
        ok, errs = validate_spidermonkey_jit_report(valid_report)
        self.assertTrue(ok, f"Unexpected errors: {errs}")

        bad_js = json.loads(json.dumps(valid_report))
        bad_js["js_jit"]["checksum_u32"] = 999
        self.assertFalse(validate_spidermonkey_jit_report(bad_js)[0])

        bad_traps = json.loads(json.dumps(valid_report))
        bad_traps["wasm_traps"]["pf_oob_traps"] = 3
        self.assertFalse(validate_spidermonkey_jit_report(bad_traps)[0])

        bad_xmm = json.loads(json.dumps(valid_report))
        bad_xmm["wasm_traps"]["xmm_preserved"] = False
        self.assertFalse(validate_spidermonkey_jit_report(bad_xmm)[0])

        for sec_field in ("external_kill_blocked", "backslash_kill_blocked", "empty_jsonp_blocked", "passed"):
            bad_sec = json.loads(json.dumps(valid_report))
            bad_sec["security_isolation"][sec_field] = False
            self.assertFalse(validate_spidermonkey_jit_report(bad_sec)[0])

        clean_log = (
            f"{MICROKERNEL_READY_BANNER}\n"
            "[SERVO-ELF] _servo_start entered\n"
            "[SERVO-ELF] PRESENT_FRAME\n"
            "[HROS-SEC] rwx_pages=0x0 cr0_wp=0x1 vma_base=0x92a0000000\n"
            "[SERVO-ELF] PRESENT_FRAME\n"
            "[HROS-SEC] rwx_pages=0x0 cr0_wp=0x1 vma_base=0x92a0000000\n"
        )
        self.assertEqual(audit_qemu_serial_log(clean_log), (True, []))
        inv_ok, attestations, inv_errs = validate_live_serial_invariants(clean_log)
        self.assertTrue(inv_ok, f"Unexpected serial invariant errors: {inv_errs}")
        self.assertEqual(attestations, [(0, 1, 0x92A0000000), (0, 1, 0x92A0000000)])

        self.assertFalse(validate_live_serial_invariants(clean_log.replace(MICROKERNEL_READY_BANNER, ""))[0])
        self.assertFalse(
            parse_and_validate_hros_sec_attestations(
                "[HROS-SEC] rwx_pages=0x0 cr0_wp=0x1 vma_base=0x8020000000\n"
            )[0]
        )
        for bad_sec_line in (
            "[HROS-SEC] rwx_pages=0x1 cr0_wp=0x1 vma_base=0x92a0000000",
            "[HROS-SEC] rwx_pages=0x0 cr0_wp=0x0 vma_base=0x92a0000000",
            "[HROS-SEC] rwx_pages=0x0 cr0_wp=0x1 vma_base=0x7fe0000000",
            "[HROS-SEC] rwx_pages=0x0 cr0_wp=0x1 vma_base=0xc000000000",
            "[HROS-SEC] rwx_pages=0x0 cr0_wp=0x1 vma_base=0x8000100000",
            "[HROS-SEC] rwx_pages=0x0 cr0_wp=0x1 vma_base=0x9400000000",
        ):
            corrupted = (
                "[HROS-SEC] rwx_pages=0x0 cr0_wp=0x1 vma_base=0x92a0000000\n" + bad_sec_line + "\n"
            )
            self.assertFalse(parse_and_validate_hros_sec_attestations(corrupted)[0])

        pf_log = clean_log + "\n!!! #PF Page Fault at RIP=0x8000001234 error=0x4 CR2=0x8100000000\n"
        aud_ok, aud_hits = audit_qemu_serial_log(pf_log)
        self.assertFalse(aud_ok)
        self.assertIn("!!! #PF Page Fault at", aud_hits)

    def test_03_kernel_elf_spidermonkey_x64_jit_and_zero_boa_symbols(self) -> None:
        elf_path = BOOT_DIR / "kernel_servo_mb.elf"
        self.assertTrue(elf_path.is_file(), f"Missing {elf_path}")
        nm_res = subprocess.run(
            ["nm", "--defined-only", str(elf_path)],
            capture_output=True,
            text=True,
            check=True,
        )
        sym_addrs: Dict[str, int] = {}
        boa_syms: List[str] = []
        for line in nm_res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                name = parts[2]
                if "boa_" in name:
                    boa_syms.append(name)
                if parts[1] in ("T", "t", "W", "w"):
                    if name in REQUIRED_SPIDERMONKEY_TEXT_SYMBOLS:
                        sym_addrs[name] = int(parts[0], 16)
                    elif name.endswith("libc_exception_signal_bridge"):
                        sym_addrs["libc_exception_signal_bridge"] = int(parts[0], 16)
                    elif name.endswith("24is_kernel_rpc_authorized"):
                        sym_addrs["is_kernel_rpc_authorized"] = int(parts[0], 16)

        self.assertEqual(boa_syms, [], f"Expected 0 boa_* symbols in {elf_path.name}, found {boa_syms[:8]}")
        for req_sym in REQUIRED_SPIDERMONKEY_TEXT_SYMBOLS:
            self.assertIn(req_sym, sym_addrs, f"Missing required SpiderMonkey/kernel symbol: {req_sym}")

        exec_mem_asm = disassemble_symbol_window(
            elf_path, sym_addrs["_ZN2js3jit27InitProcessExecutableMemoryEv"], 320
        )
        self.assertIn("7fc00000", exec_mem_asm.lower())
        first_insns = "\n".join(exec_mem_asm.splitlines()[:14])
        self.assertNotIn("mozalloc_abort", first_insns)

        wasm_sig_asm = disassemble_symbol_window(
            elf_path, sym_addrs["_ZN2js4wasm32EnsureEagerProcessSignalHandlersEv"], 384
        )
        self.assertIn("sigaction", wasm_sig_asm)
        self.assertRegex(wasm_sig_asm, r"\$0xb\b")
        self.assertRegex(wasm_sig_asm, r"\$0x4\b")

    def test_04_window_manager_alt_j_shortcut_present(self) -> None:
        wm_ts = (BOOT_DIR / "web_shell" / "core" / "window_manager.ts").read_text(encoding="utf-8")
        gestures_ts = (BOOT_DIR / "web_shell" / "core" / "window_gestures.ts").read_text(encoding="utf-8")
        shell_html = (BOOT_DIR / "desktop_shell.html").read_text(encoding="utf-8")

        self.assertIn("handleBrowserQuickNavShortcut", wm_ts)
        self.assertIn("handleBrowserQuickNavShortcut(keyStr, charStr, stopEvt)", wm_ts)
        self.assertIn("activeAppId === 'app-browser'", wm_ts)

        nav_start = gestures_ts.index("const BROWSER_QUICK_NAV_URLS")
        nav_end = gestures_ts.index("export function renderDesktopModal", nav_start)
        nav_block = gestures_ts[nav_start:nav_end]
        self.assertIn("export function handleBrowserQuickNavShortcut(", nav_block)
        self.assertIn("j: 'http://10.0.2.2:18080/spidermonkey_jit_suite.html'", nav_block)
        self.assertIn("J: 'http://10.0.2.2:18080/spidermonkey_jit_suite.html'", nav_block)
        self.assertIn("hr:browser-navigate", nav_block)
        self.assertIn("spidermonkey_jit_suite.html", shell_html)

        node_probe = subprocess.run(
            [
                "node",
                "-e",
                r"""
                const fs = require('fs');
                const vm = require('vm');
                const ts = require('typescript');
                const gesturesSrc = fs.readFileSync('boot/web_shell/core/window_gestures.ts', 'utf8');
                const jsCode = ts.transpileModule(gesturesSrc, {
                  compilerOptions: { target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.CommonJS }
                }).outputText;
                const urls = [];
                class MockCustomEvent {
                  constructor(type, init) {
                    this.type = type;
                    this.detail = init && init.detail ? init.detail : null;
                  }
                }
                const fakeExports = {};
                const sandbox = {
                  exports: fakeExports,
                  module: { exports: fakeExports },
                  require: (spec) => spec === './types'
                    ? { BOUND_DOM_ELEMENTS: new WeakSet(), WINDOW_STATE_BY_EL: new WeakMap() }
                    : { applySolidSurface: () => {}, isStandardRgbBrowser: () => true },
                  CustomEvent: MockCustomEvent,
                  window: {
                    dispatchEvent: (ev) => {
                      if (ev.type === 'hr:browser-navigate' && ev.detail && ev.detail.url) {
                        urls.push(String(ev.detail.url));
                      }
                    },
                  },
                };
                vm.createContext(sandbox);
                vm.runInContext(jsCode, sandbox);
                let stops = 0;
                const stopEvt = () => { stops += 1; };
                const hitLower = fakeExports.handleBrowserQuickNavShortcut('j', 'j', stopEvt);
                const hitUpper = fakeExports.handleBrowserQuickNavShortcut('KeyJ', 'J', stopEvt);
                const missOther = fakeExports.handleBrowserQuickNavShortcut('x', 'x', stopEvt);
                console.log(JSON.stringify({ hitLower, hitUpper, missOther, stops, urls }));
                """,
            ],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        probe_out = json.loads(node_probe.stdout.strip())
        self.assertIs(probe_out["hitLower"], True)
        self.assertIs(probe_out["hitUpper"], True)
        self.assertIs(probe_out["missOther"], False)
        self.assertEqual(probe_out["stops"], 2)
        self.assertEqual(
            probe_out["urls"],
            [
                "http://10.0.2.2:18080/spidermonkey_jit_suite.html",
                "http://10.0.2.2:18080/spidermonkey_jit_suite.html",
            ],
        )


def _send_url_via_omnibox(mon: QemuMonitorClient, url: str) -> None:
    key_map = {":": "shift-semicolon", "/": "slash", ".": "dot", "-": "minus", "_": "shift-minus"}
    mon.cmd("sendkey alt-d", pace=0.25)
    mon.cmd("sendkey backspace", pace=0.1)
    for ch in url:
        if ch in key_map:
            mon.cmd(f"sendkey {key_map[ch]}", pace=0.04)
        elif ch.isupper():
            mon.cmd(f"sendkey shift-{ch.lower()}", pace=0.04)
        else:
            mon.cmd(f"sendkey {ch}", pace=0.04)
    mon.cmd("sendkey ret", pace=0.2)


def run_live_qemu_suite(port: int, timeout_sec: int, output_dir: str) -> int:
    os.makedirs(output_dir, exist_ok=True)
    kernel_elf = BOOT_DIR / "kernel32.elf"
    disk_img = BOOT_DIR / "disk.img"
    if not kernel_elf.is_file() or not disk_img.is_file():
        sys.stderr.write(f"ERROR: Missing {kernel_elf} or {disk_img}\n")
        return 1

    srv = SpiderMonkeyTestbedServer(port=port, static_dir=str(BOOT_DIR / "test_pages"))
    if not srv.start():
        sys.stderr.write(f"ERROR: Failed to bind SpiderMonkeyTestbedServer on port {port}\n")
        return 1
    actual_port = srv.port

    pid = os.getpid()
    sock_path = f"/tmp/qemu_sm_jit_{pid}.sock"
    log_path = os.path.join(output_dir, "qemu_spidermonkey_jit_serial.log")
    ppm_path = os.path.join(output_dir, "spidermonkey_jit_live.ppm")
    png_path = os.path.join(output_dir, "spidermonkey_jit_live.png")
    report_path = os.path.join(output_dir, "spidermonkey_jit_report.json")

    for p in (sock_path, log_path, ppm_path, png_path, report_path):
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError as exc:
                sys.stderr.write(f"[SM-JIT] pre-clean note ({p}): {exc}\n")

    qemu_cmd = [
        "stdbuf", "-oL", "-eL", "qemu-system-x86_64", "-machine", "accel=kvm:tcg",
        "-kernel", str(kernel_elf), "-device", "VGA,vgamem_mb=16", "-serial", "stdio",
        "-m", "8192", "-cpu", "Haswell", "-no-reboot", "-display", "none",
        "-usb", "-device", "usb-mouse", "-monitor", f"unix:{sock_path},server,nowait",
        "-drive", f"file={disk_img},format=raw,if=ide,snapshot=on",
        "-netdev", "user,id=net0", "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56",
    ]
    print("=" * 78)
    print(f"  HR-OS SPIDERMONKEY JS_CODEGEN_X64 LIVE QEMU SUITE (port={actual_port})")
    print(f"  Kernel: {kernel_elf} | Log: {log_path}")
    print("=" * 78)

    log_fp = open(log_path, "wb", buffering=0)
    proc = subprocess.Popen(qemu_cmd, cwd=PROJECT_ROOT, stdout=log_fp, stderr=subprocess.STDOUT)
    mon = QemuMonitorClient(sock_path)

    try:
        if not mon.connect(retries=100, delay=0.25):
            print("FAIL: Could not connect to QEMU monitor socket")
            return 1

        boot_t0 = time.time()
        first_paint_sec: Optional[float] = None
        desktop_ready = False
        while time.time() - boot_t0 < float(timeout_sec):
            if proc.poll() is not None:
                print(f"FAIL: QEMU exited prematurely during boot (rc={proc.returncode})")
                break
            if os.path.exists(log_path):
                log_txt = pathlib.Path(log_path).read_text(encoding="utf-8", errors="replace")
                ok_boot, hits = audit_qemu_serial_log(log_txt)
                if not ok_boot:
                    print(f"FAIL: Crash signature during boot: {hits}")
                    return 1
                if first_paint_sec is None and "[SERVO-ELF] PRESENT_FRAME" in log_txt:
                    first_paint_sec = time.time() - boot_t0
                if (
                    "[SERVO-ELF] PRESENT_FRAME" in log_txt
                    and log_txt.count("[SERVO] LoadStatus ready! Complete") >= 2
                ):
                    desktop_ready = True
                    print(
                        f"Desktop initial frame ready in {time.time() - boot_t0:.1f}s "
                        f"(first paint {first_paint_sec:.1f}s)"
                    )
                    break
            time.sleep(1.0)

        if not desktop_ready:
            print("FAIL: Timed out waiting for initial [SERVO-ELF] PRESENT_FRAME")
            return 1

        time.sleep(2.0)
        target_url = f"http://10.0.2.2:{actual_port}/spidermonkey_jit_suite.html"
        print(f"Navigating CosmoBrowse to {target_url} ...")
        nav_t0 = time.time()
        page_fetched = False
        while time.time() - nav_t0 < float(timeout_sec):
            if actual_port == 18080:
                mon.cmd("sendkey alt-j", pace=0.3)
            else:
                _send_url_via_omnibox(mon, target_url)
            for _ in range(30):
                time.sleep(1.0)
                if any("spidermonkey_jit_suite.html" in tx.path for tx in srv.get_transactions()):
                    page_fetched = True
                    break
            if page_fetched:
                print(f"Fetched spidermonkey_jit_suite.html in {time.time() - nav_t0:.1f}s")
                break

        if not page_fetched:
            print("FAIL: CosmoBrowse never fetched spidermonkey_jit_suite.html")
            return 1

        post_t0 = time.time()
        submit_body: Optional[bytes] = None
        while time.time() - post_t0 < float(timeout_sec):
            if proc.poll() is not None:
                print(f"FAIL: QEMU exited while running JIT suite (rc={proc.returncode})")
                break
            if os.path.exists(log_path):
                cur_log = pathlib.Path(log_path).read_text(encoding="utf-8", errors="replace")
                ok_mid, hits_mid = audit_qemu_serial_log(cur_log)
                if not ok_mid:
                    print(f"FAIL: Kernel/Servo fault during JIT execution: {hits_mid}")
                    return 1
            fatals = [tx for tx in srv.get_transactions() if "/api/echo?fatal_stage=" in tx.path]
            if fatals:
                print(f"FAIL: JS reported fatal stage: {fatals[-1].path}")
                break
            posts = [
                tx for tx in srv.get_transactions()
                if tx.method == "POST" and tx.path.startswith("/api/submit") and len(tx.body) > 2
            ]
            if posts:
                submit_body = posts[-1].body
                print(f"Received POST /api/submit ({len(submit_body)} bytes) in {time.time() - post_t0:.1f}s")
                break
            time.sleep(1.0)

        if submit_body is None:
            mon.cmd(f"screendump {ppm_path}", pace=0.5)
            time.sleep(1.0)
            if os.path.exists(ppm_path):
                Image.open(ppm_path).convert("RGB").save(png_path)
            print(f"FAIL: Timed out waiting for POST /api/submit (transactions={srv.get_transactions()})")
            return 1

        # Allow final PASS summary frame to composite before screendump
        frames_before_dump = pathlib.Path(log_path).read_text(encoding="utf-8", errors="replace").count(
            "[SERVO-ELF] PRESENT_FRAME"
        )
        dump_wait = time.time()
        while time.time() - dump_wait < 20.0:
            cur_cnt = pathlib.Path(log_path).read_text(encoding="utf-8", errors="replace").count(
                "[SERVO-ELF] PRESENT_FRAME"
            )
            if cur_cnt > frames_before_dump:
                break
            time.sleep(1.0)
        time.sleep(2.0)

        mon.cmd(f"screendump {ppm_path}", pace=0.5)
        flush_t0 = time.time()
        while time.time() - flush_t0 < 6.0:
            if os.path.exists(ppm_path) and os.path.getsize(ppm_path) >= 1000000:
                break
            time.sleep(0.25)

        ui_ok = False
        if os.path.exists(ppm_path) and os.path.getsize(ppm_path) >= 1000000:
            img = Image.open(ppm_path).convert("RGB")
            img.save(png_path)
            arr = np.array(img, dtype=np.uint8)
            non_black_ratio = float(np.count_nonzero(arr.sum(axis=2) > 20)) / float(arr.shape[0] * arr.shape[1])
            green_pixels = int(
                np.sum((arr[:, :, 1] > 160) & (arr[:, :, 0] < 90) & (arr[:, :, 2] < 130))
            )
            ui_ok = non_black_ratio > 0.25 and green_pixels >= 40
            print(f"Screenshot saved: {png_path} (non_black={non_black_ratio:.2%}, green_px={green_pixels})")
        else:
            print("FAIL: Screendump PPM missing or truncated")

        report = json.loads(submit_body.decode("utf-8"))
        pathlib.Path(report_path).write_text(json.dumps(report, indent=2), encoding="utf-8")
        rep_ok, rep_errs = validate_spidermonkey_jit_report(report)
        print(f"Telemetry Validation: {'PASS' if rep_ok else 'FAIL'}")
        if not rep_ok:
            for err in rep_errs:
                print(f"  - {err}")
        else:
            traps = _as_dict(report.get("wasm_traps"))
            hrf = _as_dict(report.get("hr_frontend_wasm"))
            print(
                f"  JS u32={_as_dict(report.get('js_jit')).get('checksum_u32')} | "
                f"Regex matches={_as_dict(report.get('regex_jit')).get('match_count')} | "
                f"Wasm u32={_as_dict(report.get('wasm_compute')).get('checksum_u32')} | "
                f"hr_frontend={hrf.get('result')} ({hrf.get('emitted_wasm_bytes')}B) | "
                f"Traps=#PF:{traps.get('pf_oob_traps')} #UD:{traps.get('ud_unreachable_traps')} #DE:{traps.get('de_div_traps')}"
            )

        final_serial = pathlib.Path(log_path).read_text(encoding="utf-8", errors="replace")
        serial_ok, attestations, serial_errs = validate_live_serial_invariants(final_serial)
        print(f"Serial & Hardware Security Audit: {'PASS' if serial_ok else 'FAIL'}")
        if attestations:
            first_rwx, first_wp, first_vma = attestations[0]
            last_rwx, last_wp, last_vma = attestations[-1]
            print(
                f"  [HROS-SEC] count={len(attestations)} | "
                f"initial(rwx={first_rwx}, wp={first_wp}, vma_base=0x{first_vma:x}) | "
                f"post_jit(rwx={last_rwx}, wp={last_wp}, vma_base=0x{last_vma:x})"
            )
        if not serial_ok:
            for s_err in serial_errs:
                print(f"  - {s_err}")

        overall = rep_ok and ui_ok and serial_ok
        print("=" * 78)
        print(f"OVERALL SPIDERMONKEY LIVE QEMU STATUS: {'PASS' if overall else 'FAIL'}")
        print("=" * 78)
        return 0 if overall else 1
    finally:
        mon.cmd("quit", pace=0.15)
        mon.close()
        try:
            proc.terminate()
            proc.wait(timeout=3.0)
        except (subprocess.SubprocessError, OSError):
            try:
                proc.kill()
                proc.wait(timeout=2.0)
            except (subprocess.SubprocessError, OSError) as kill_exc:
                sys.stderr.write(f"[SM-JIT] proc kill note: {kill_exc}\n")
        try:
            log_fp.close()
        except OSError as fp_exc:
            sys.stderr.write(f"[SM-JIT] log close note: {fp_exc}\n")
        srv.stop()
        if os.path.exists(sock_path):
            try:
                os.remove(sock_path)
            except OSError as rm_exc:
                sys.stderr.write(f"[SM-JIT] sock cleanup note: {rm_exc}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="HR-OS Bare-Metal SpiderMonkey X64 JIT & Wasm Trap Suite")
    parser.add_argument("--live", action="store_true", default=False, help="Boot QEMU and run live bare-metal suite")
    parser.add_argument("--unit-only", action="store_true", default=False, help="Run fast offline unittest suite")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Testbed HTTP server port")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="Per-stage QEMU timeout in seconds")
    parser.add_argument("--output-dir", type=str, default="/tmp/spidermonkey_jit_results", help="Artifact directory")
    args, remaining = parser.parse_known_args()

    if args.live and not args.unit_only:
        return run_live_qemu_suite(args.port, args.timeout, args.output_dir)

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestSpiderMonkeyJitSuiteOffline)
    runner = unittest.TextTestRunner(verbosity=2 if "-v" in remaining else 1)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
