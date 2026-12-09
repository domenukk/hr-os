"""
Thread-Safe Kernel Process, Pipe Ring & Host Telemetry Helpers for UITestbedServer
==================================================================================
Provides lock-Synchronized process table mutations, a 16-slot in-memory kernel pipe
ring buffer (`/api/kernel/pipe`), strict query integer parsing, and scrubbed `/proc`
telemetry helpers.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import os
import platform
import threading
from typing import Dict, List, Optional

_KERNEL_LOCK = threading.Lock()
_APP_PROCESS_TABLE: Dict[int, Dict[str, object]] = {}
_NEXT_APP_PID: int = 500
_MAX_PIPE_SLOTS: int = 16
_MAX_PIPE_BUFFER_BYTES: int = 65536
_PIPE_RINGS: List[Dict[str, object]] = [
    {"active": False, "buf": bytearray()} for _ in range(_MAX_PIPE_SLOTS)
]

_ALLOWED_PROC_STATES: frozenset[str] = frozenset(
    {"RUNNING", "READY", "SLEEPING", "BLOCKED", "TRACED (BKPT)", "TRACED"}
)


def parse_strict_query_int(
    qs: Dict[str, List[str]],
    key: str,
    default: int,
    min_val: Optional[int] = None,
    max_val: Optional[int] = None,
) -> int:
    raw_list = qs.get(key)
    if not raw_list or raw_list[0] == "":
        val = default
    else:
        val = int(raw_list[0].strip(), 10)
    if min_val is not None and val < min_val:
        raise ValueError(f"{key} below minimum {min_val}")
    if max_val is not None and val > max_val:
        raise ValueError(f"{key} above maximum {max_val}")
    return val


def handle_kernel_proc_mutation(route: str, qs: Dict[str, List[str]]) -> None:
    global _NEXT_APP_PID
    if route.startswith("spawn"):
        name = (qs.get("name", ["app.elf"])[0] or "").strip()[:64] or "app.elf"
        app_id = (qs.get("app_id", [""])[0] or "").strip()[:64]
        mem_kb = parse_strict_query_int(qs, "mem_kb", 4096, min_val=0, max_val=16_777_216)
        prio = parse_strict_query_int(qs, "prio", 1, min_val=-20, max_val=40)
        with _KERNEL_LOCK:
            existing_pid: Optional[int] = None
            for pid_val, proc in _APP_PROCESS_TABLE.items():
                if proc.get("name") == name or (app_id and proc.get("appId") == app_id):
                    existing_pid = pid_val
                    break
            if existing_pid is not None:
                _APP_PROCESS_TABLE[existing_pid]["state"] = "RUNNING"
                _APP_PROCESS_TABLE[existing_pid]["memoryMb"] = round(max(1.0, mem_kb / 1024.0), 1)
            else:
                pid_val = _NEXT_APP_PID
                _NEXT_APP_PID += 1
                _APP_PROCESS_TABLE[pid_val] = {
                    "pid": pid_val,
                    "name": name,
                    "appId": app_id,
                    "state": "RUNNING",
                    "cpuPercent": 1.2,
                    "memoryMb": round(max(1.0, mem_kb / 1024.0), 1),
                    "threads": 1,
                    "priority": prio,
                }
    elif route.startswith("state"):
        pid_val = parse_strict_query_int(qs, "pid", 0, min_val=0, max_val=2_000_000_000)
        state = (qs.get("state", ["RUNNING"])[0] or "RUNNING").strip().upper()
        mem_kb = parse_strict_query_int(qs, "mem_kb", 0, min_val=0, max_val=16_777_216)
        with _KERNEL_LOCK:
            if pid_val in _APP_PROCESS_TABLE:
                eff_st = state if state in _ALLOWED_PROC_STATES else "RUNNING"
                _APP_PROCESS_TABLE[pid_val]["state"] = (
                    "TRACED (BKPT)" if eff_st == "TRACED" else eff_st
                )
                if mem_kb > 0:
                    _APP_PROCESS_TABLE[pid_val]["memoryMb"] = round(max(1.0, mem_kb / 1024.0), 1)
                _APP_PROCESS_TABLE[pid_val]["cpuPercent"] = (
                    1.4 if state == "RUNNING" else (0.4 if state == "READY" else 0.0)
                )
    elif route.startswith("kill"):
        pid_val = parse_strict_query_int(qs, "pid", 0, min_val=0, max_val=2_000_000_000)
        if pid_val > 2:
            with _KERNEL_LOCK:
                _APP_PROCESS_TABLE.pop(pid_val, None)


def snapshot_app_processes() -> List[Dict[str, object]]:
    with _KERNEL_LOCK:
        return [dict(p) for p in _APP_PROCESS_TABLE.values()]


def handle_kernel_pipe_op(qs: Dict[str, List[str]], body: bytes = b"") -> Dict[str, object]:
    op = (qs.get("op", ["status"])[0] or "status").strip().lower()
    if op == "dup2":
        oldfd = parse_strict_query_int(qs, "oldfd", 0, min_val=0, max_val=1024)
        newfd = parse_strict_query_int(qs, "newfd", 0, min_val=0, max_val=1024)
        return {"status": "ok", "op": "dup2", "oldfd": oldfd, "newfd": newfd}

    slot = parse_strict_query_int(qs, "slot", 0, min_val=0, max_val=_MAX_PIPE_SLOTS - 1)
    with _KERNEL_LOCK:
        entry = _PIPE_RINGS[slot]
        ring = entry["buf"]
        assert isinstance(ring, bytearray)
        if op == "open":
            entry["active"] = True
            ring.clear()
            return {"status": "ok", "op": "open", "slot": slot, "count": 0}
        if op == "close":
            entry["active"] = False
            ring.clear()
            return {"status": "ok", "op": "close", "slot": slot, "count": 0}
        if op == "write":
            hex_data = (qs.get("data", [""])[0] or "").strip()
            raw_bytes = bytes.fromhex(hex_data) if hex_data else body
            max_len = parse_strict_query_int(
                qs, "len", len(raw_bytes), min_val=0, max_val=_MAX_PIPE_BUFFER_BYTES
            )
            chunk = raw_bytes[:max_len]
            entry["active"] = True
            space = max(0, _MAX_PIPE_BUFFER_BYTES - len(ring))
            ring.extend(chunk[:space])
            return {"status": "ok", "op": "write", "slot": slot, "written": min(len(chunk), space), "count": len(ring)}
        if op == "read":
            req_len = parse_strict_query_int(
                qs, "len", 512, min_val=0, max_val=_MAX_PIPE_BUFFER_BYTES
            )
            taken = bytes(ring[:req_len])
            del ring[:req_len]
            return {
                "status": "ok",
                "op": "read",
                "slot": slot,
                "count": len(ring),
                "data_hex": taken.hex(),
            }
        return {"status": "ok", "op": op, "slot": slot, "active": bool(entry["active"]), "count": len(ring)}


def read_host_uptime_and_memory() -> tuple[float, int, int, int]:
    uptime_float = 1.0
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            uptime_float = max(0.01, float(f.read().split()[0]))
    except (OSError, ValueError) as err:
        sys.stderr.write(f"[UITestbedServer] /proc/uptime fallback: {err}\n")

    arena_total_bytes = 536_870_912
    arena_used_bytes = 67_108_864
    try:
        mem_total_kb = 0
        mem_avail_kb = 0
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    mem_total_kb = int(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    mem_avail_kb = int(line.split()[1])
        if mem_total_kb > 0:
            arena_total_bytes = mem_total_kb * 1024
            arena_used_bytes = max(4096, (mem_total_kb - mem_avail_kb) * 1024)
    except (OSError, ValueError) as err:
        sys.stderr.write(f"[UITestbedServer] /proc/meminfo fallback: {err}\n")

    return uptime_float, int(uptime_float * 100), arena_total_bytes, arena_used_bytes


def read_host_cpu_info() -> tuple[int, float, str, str, int, List[str]]:
    alloc_calls = 0
    cpu_usage = 0.0
    try:
        with open("/proc/stat", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("cpu "):
                    parts = [int(x) for x in line.split()[1:]]
                    total_jiffies = sum(parts)
                    idle_jiffies = parts[3] + (parts[4] if len(parts) > 4 else 0)
                    if total_jiffies > 0:
                        cpu_usage = round((1.0 - (idle_jiffies / total_jiffies)) * 100.0, 1)
                elif line.startswith("ctxt "):
                    alloc_calls = int(line.split()[1])
    except (OSError, ValueError) as err:
        sys.stderr.write(f"[UITestbedServer] /proc/stat fallback: {err}\n")

    cpu_model = platform.processor() or platform.machine() or "x86_64"
    cpu_vendor = platform.machine() or "GenuineIntel"
    cpu_cores = os.cpu_count() or 1
    cpu_features: List[str] = []
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("model name") and ":" in line:
                    cpu_model = line.split(":", 1)[1].strip()
                elif line.startswith("vendor_id") and ":" in line:
                    cpu_vendor = line.split(":", 1)[1].strip()
                elif line.startswith("flags") and ":" in line and not cpu_features:
                    cpu_features = [fl.upper() for fl in line.split(":", 1)[1].strip().split()[:24]]
    except OSError as err:
        sys.stderr.write(f"[UITestbedServer] /proc/cpuinfo fallback: {err}\n")

    return alloc_calls, cpu_usage, cpu_model, cpu_vendor, cpu_cores, cpu_features


def read_host_network_info() -> Dict[str, object]:
    net_rx_bytes = 0
    net_rx_packets = 0
    net_tx_bytes = 0
    net_tx_packets = 0
    net_name = "eth0"
    try:
        with open("/proc/net/dev", "r", encoding="utf-8") as f:
            for line in f:
                if ":" not in line:
                    continue
                iface, stats_str = line.split(":", 1)
                iface_clean = iface.strip()
                if iface_clean == "lo":
                    continue
                net_name = iface_clean
                fields = [int(x) for x in stats_str.split()]
                if len(fields) >= 10:
                    net_rx_bytes += fields[0]
                    net_rx_packets += fields[1]
                    net_tx_bytes += fields[8]
                    net_tx_packets += fields[9]
    except (OSError, ValueError) as err:
        sys.stderr.write(f"[UITestbedServer] /proc/net/dev fallback: {err}\n")

    return {
        "net_name": net_name,
        "net_mac": "52:54:00:12:34:56",
        "net_dns": "10.0.2.3",
        "net_status": "UP",
        "net_rx_bytes": net_rx_bytes,
        "net_rx_packets": net_rx_packets,
        "net_tx_bytes": net_tx_bytes,
        "net_tx_packets": net_tx_packets,
    }


def enumerate_host_processes(uptime_float: float) -> List[Dict[str, object]]:
    clk_tck = (
        float(os.sysconf(os.sysconf_names.get("SC_CLK_TCK", "SC_CLK_TCK")))
        if hasattr(os, "sysconf")
        else 100.0
    )
    page_sz = int(os.sysconf("SC_PAGE_SIZE")) if hasattr(os, "sysconf") else 4096
    processes: List[Dict[str, object]] = []
    try:
        self_pid = os.getpid()
        if self_pid > 0 and os.path.exists(f"/proc/{self_pid}/stat"):
            with open(f"/proc/{self_pid}/stat", "r", encoding="utf-8", errors="ignore") as stf:
                stat_raw = stf.read().strip()
            lparen, rparen = stat_raw.find("("), stat_raw.rfind(")")
            if lparen != -1 and rparen > lparen:
                p_name = stat_raw[lparen + 1 : rparen]
                rest = stat_raw[rparen + 2 :].split()
                if len(rest) >= 22:
                    state_map = {"R": "RUNNING", "S": "READY", "I": "READY", "D": "BLOCKED", "Z": "DONE"}
                    proc_elapsed = max(0.01, uptime_float - (int(rest[19]) / clk_tck))
                    proc_cpu_sec = (int(rest[11]) + int(rest[12])) / clk_tck
                    processes.append(
                        {
                            "pid": self_pid,
                            "name": p_name,
                            "state": state_map.get(rest[0], "SLEEPING"),
                            "cpuPercent": round(min(100.0, (proc_cpu_sec / proc_elapsed) * 100.0), 1),
                            "memoryMb": round(max(0.1, (int(rest[21]) * page_sz) / (1024.0 * 1024.0)), 1),
                            "threads": int(rest[17]),
                            "priority": int(rest[15]),
                        }
                    )
    except (OSError, ValueError) as err:
        sys.stderr.write(f"[UITestbedServer] /proc stat fallback: {err}\n")

    processes.extend(snapshot_app_processes())
    return processes


def build_persona_kernel_status_payload(session_sec: int, tx_cnt: int) -> Dict[str, object]:
    persona_procs: List[Dict[str, object]] = [
        {"pid": 1, "name": "kernel", "state": "RUNNING", "cpuPercent": 0.8, "memoryMb": 16.0, "threads": 4, "priority": 0},
        {"pid": 2, "name": "shell", "state": "RUNNING", "cpuPercent": 0.5, "memoryMb": 8.0, "threads": 1, "priority": 1},
        {"pid": 3, "name": "exfat_service", "state": "READY", "cpuPercent": 0.2, "memoryMb": 4.0, "threads": 1, "priority": 1},
        *snapshot_app_processes(),
    ]
    used_mb = sum(float(str(p.get("memoryMb", 2.0))) for p in persona_procs)
    cpu_sum = sum(float(str(p.get("cpuPercent", 0.2))) for p in persona_procs)
    return {
        "arena_used_bytes": int(used_mb * 1024 * 1024),
        "arena_total_bytes": 536870912,
        "alloc_calls": 18420 + tx_cnt * 64,
        "ticks": session_sec * 100,
        "cpu_usage": round(cpu_sum, 1),
        "cpu_model": "x86_64 SMP Processor (4-Core AVX2)",
        "cpu_vendor": "GenuineIntel",
        "cpu_cores": 4,
        "cpu_features": ["FPU", "PSE", "TSC", "MSR", "PAE", "APIC", "FXSR", "SSE", "SSE2", "AVX", "AVX2", "HR_TIMER"],
        "arch": "x86_64",
        "os_name": "HR-OS",
        "os_version": "6.0.2600 (Web Shell)",
        "os_edition": "SMP PREEMPT_DYNAMIC x86_64 Microkernel",
        "hostname": "hros-workstation",
        "username": "CosmoPilot",
        "page_size": 4096,
        "net_name": "eth0",
        "net_mac": "52:54:00:12:34:56",
        "net_dns": "10.0.2.3",
        "net_status": "UP",
        "net_rx_bytes": 1048576 + tx_cnt * 14600,
        "net_rx_packets": 740 + tx_cnt * 12,
        "net_tx_bytes": 28672 + tx_cnt * 640,
        "net_tx_packets": 84 + tx_cnt * 4,
        "processes": persona_procs,
    }
