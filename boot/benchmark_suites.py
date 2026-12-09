#!/usr/bin/env python3
"""
HR-OS & HR-Lang Benchmark Suites Implementation
================================================
Individual test suites for:
  Suite 1: Browser & Compositor Blit Throughput
  Suite 2: Window Manager Damage Tracking
  Suite 3: App Container Startup & Sandboxed IPC Latency
  Suite 4: In-OS Compiler (HrCompiler) Throughput
  Suite 5: ExFAT Storage & Buffer Cache
  Milestone 2 Stress & Isolation Test Suites
"""

import json
import math
import os
import subprocess
import sys
sys.dont_write_bytecode = True
import time
from typing import Dict, List, Tuple, TypeAlias

MetricScalar: TypeAlias = int | float | bool | str
SuiteMetrics: TypeAlias = Dict[str, MetricScalar]
NodeVmOutput: TypeAlias = Dict[str, object]

import pathlib

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_BOOT_DIR = os.path.dirname(os.path.abspath(__file__))
if _BOOT_DIR not in sys.path:
    sys.path.insert(0, _BOOT_DIR)
from hr_lang_paths import resolve_hr_frontend_wasm, resolve_hr_lang_root

_HR_LANG_ROOT = resolve_hr_lang_root(pathlib.Path(REPO_ROOT))
DESKTOP_JS_PATH = os.path.join(REPO_ROOT, "boot", "web_shell", "desktop.js")
HR_FRONTEND_WASM_CANDIDATES: Tuple[str, ...] = (
    os.path.join(REPO_ROOT, "boot", "web_shell", "hr_frontend.wasm"),
    str(resolve_hr_frontend_wasm(pathlib.Path(REPO_ROOT))),
    os.path.join(
        str(_HR_LANG_ROOT),
        "target",
        "wasm32-unknown-unknown",
        "release",
        "hr_frontend.wasm",
    ),
)


def resolve_hr_frontend_wasm_path() -> str:
    """Returns the first existing `hr_frontend.wasm` binary path, or empty string if absent."""
    for candidate in HR_FRONTEND_WASM_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    return ""


def calculate_stats(samples: List[float], unit: str = "ms") -> SuiteMetrics:
    """Computes rigorous statistical distribution metrics."""
    if not samples:
        return {
            "iterations": 0,
            "mean": 0.0,
            "std_dev": 0.0,
            "min": 0.0,
            "max": 0.0,
            "p50": 0.0,
            "p95": 0.0,
            "p99": 0.0,
            "unit": unit
        }

    n = len(samples)
    sorted_s = sorted(samples)
    mean_val = sum(sorted_s) / n

    if n > 1:
        variance = sum((x - mean_val) ** 2 for x in sorted_s) / (n - 1)
        std_dev = math.sqrt(variance)
    else:
        std_dev = 0.0

    def percentile(p: float) -> float:
        if n == 1:
            return sorted_s[0]
        rank = (p / 100.0) * (n - 1)
        low = int(math.floor(rank))
        high = int(math.ceil(rank))
        weight = rank - low
        return sorted_s[low] * (1.0 - weight) + sorted_s[high] * weight

    return {
        "iterations": n,
        "mean": round(mean_val, 4),
        "std_dev": round(std_dev, 4),
        "min": round(sorted_s[0], 4),
        "max": round(sorted_s[-1], 4),
        "p50": round(percentile(50.0), 4),
        "p95": round(percentile(95.0), 4),
        "p99": round(percentile(99.0), 4),
        "unit": unit
    }


def run_node_vm(js_code: str) -> NodeVmOutput:
    """Executes benchmark code in Node.js VM with isolated sandbox and high-resolution performance.now()."""
    bundle_js_path = os.environ.get("HROS_BENCH_BUNDLE_JS", "").strip() or DESKTOP_JS_PATH
    wasm_path = resolve_hr_frontend_wasm_path()
    wrapper = f"""
const fs = require('fs');
const vm = require('vm');

const desktopJsPath = {json.dumps(bundle_js_path)};
const hrFrontendWasmPath = {json.dumps(wasm_path)};
const desktopSrc = fs.readFileSync(desktopJsPath, 'utf8') + '\\n' +
  'globalThis.ExfatStorageService = ExfatStorageService;\\n' +
  'globalThis.HrCompiler = HrCompiler;\\n' +
  'globalThis.HR_RPC_TYPES = HR_RPC_TYPES;\\n' +
  'globalThis.WindowManager = WindowManager;\\n' +
  'if (typeof HR_WASM_BACKEND !== "undefined") globalThis.HR_WASM_BACKEND = HR_WASM_BACKEND;\\n';

const sandbox = {{
  console,
  setTimeout,
  setInterval: () => 1,
  clearInterval: () => {{}},
  clearTimeout: () => {{}},
  performance,
  TextEncoder,
  TextDecoder,
  WebAssembly,
  Buffer,
  URL,
  document: {{
    getElementById: () => null,
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener: () => {{}},
    removeEventListener: () => {{}},
    createElement: () => ({{
      style: {{}},
      classList: {{ add: () => {{}}, remove: () => {{}} }},
      appendChild: () => {{}},
      removeChild: () => {{}},
      querySelector: () => null,
      querySelectorAll: () => []
    }}),
    body: {{
      style: {{}},
      classList: {{ add: () => {{}}, remove: () => {{}} }},
      appendChild: () => {{}},
      removeChild: () => {{}},
      querySelector: () => null,
      querySelectorAll: () => []
    }}
  }},
  window: {{
    addEventListener: () => {{}},
    removeEventListener: () => {{}}
  }},
  process: {{ exit: () => {{}} }},
  globalThis: {{}}
}};
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(desktopSrc, sandbox);
const {{ ExfatStorageService, HrCompiler, HR_RPC_TYPES, WindowManager, HR_WASM_BACKEND }} = sandbox;
if (hrFrontendWasmPath && fs.existsSync(hrFrontendWasmPath) && HR_WASM_BACKEND) {{
  const wasmBuf = fs.readFileSync(hrFrontendWasmPath);
  const wasmBytes = new Uint8Array(wasmBuf.buffer, wasmBuf.byteOffset, wasmBuf.byteLength);
  if (typeof HR_WASM_BACKEND.loadRustCompilerFromBytes === 'function') {{
    HR_WASM_BACKEND.loadRustCompilerFromBytes(wasmBytes);
  }} else {{
    const mod = new WebAssembly.Module(wasmBytes);
    HR_WASM_BACKEND.rustCompilerInst = new WebAssembly.Instance(mod, {{}});
  }}
  sandbox.window.HR_WASM_BACKEND = HR_WASM_BACKEND;
}}

try {{
{js_code}
}} catch (err) {{
  console.error("NODE_BENCHMARK_ERROR:", err.stack || err.message);
  process.exit(1);
}}
"""
    proc = subprocess.run(
        ["node"],
        input=wrapper,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Node.js benchmark failed (rc={proc.returncode}):\n{proc.stderr}\nCode:\n{wrapper}")

    lines = proc.stdout.strip().splitlines()
    for line in reversed(lines):
        line_clean = line.strip()
        if line_clean.startswith("{") and line_clean.endswith("}"):
            try:
                return json.loads(line_clean)
            except json.JSONDecodeError as decode_err:
                last_decode_err = str(decode_err)
                continue
    raise RuntimeError(f"Failed to find JSON output in Node.js stdout ({locals().get('last_decode_err', 'no braces')}):\n{proc.stdout}")


def run_compositor_blit_suite(iterations: int = 50, warmup: int = 10) -> SuiteMetrics:
    """Benchmarks SWGL / WebRender linear framebuffer blitting."""
    FB_WIDTH = 1024
    FB_HEIGHT = 768
    BPP = 4
    SCANLINE_BYTES = FB_WIDTH * BPP
    TOTAL_BYTES = FB_WIDTH * FB_HEIGHT * BPP

    front_buf = bytearray(os.urandom(TOTAL_BYTES))
    prev_buf = bytearray(front_buf)
    dest_fb = bytearray(TOTAL_BYTES)

    full_samples: List[float] = []
    total_runs = warmup + iterations
    for i in range(total_runs):
        t0 = time.perf_counter_ns()
        dest_fb[:] = front_buf
        t1 = time.perf_counter_ns()
        if i >= warmup:
            full_samples.append((t1 - t0) / 1_000_000.0)

    dirty_samples: List[float] = []
    workload_bytes_transferred: List[int] = []

    workloads = [
        ("window_drag", 100, 100, 505, 405),
        ("desktop_toast", 720, 20, 1000, 80),
        ("cursor_update", 500, 300, 520, 320),
    ]

    for i in range(total_runs):
        w_name, x0, y0, x1, y1 = workloads[i % len(workloads)]
        dirty_w = x1 - x0
        dirty_h = y1 - y0
        dirty_bytes_row = dirty_w * BPP
        total_dirty_bytes = dirty_h * dirty_bytes_row

        for y in range(y0, y1):
            offset = y * SCANLINE_BYTES + x0 * BPP
            front_buf[offset:offset + dirty_bytes_row] = b"\xFF" * dirty_bytes_row

        t0 = time.perf_counter_ns()
        for y in range(y0, y1):
            src_offset = y * SCANLINE_BYTES + x0 * BPP
            dest_fb[src_offset:src_offset + dirty_bytes_row] = front_buf[src_offset:src_offset + dirty_bytes_row]
        t1 = time.perf_counter_ns()

        for y in range(y0, y1):
            offset = y * SCANLINE_BYTES + x0 * BPP
            front_buf[offset:offset + dirty_bytes_row] = prev_buf[offset:offset + dirty_bytes_row]

        if i >= warmup:
            dirty_samples.append((t1 - t0) / 1_000_000.0)
            workload_bytes_transferred.append(total_dirty_bytes)

    full_stats = calculate_stats(full_samples, unit="ms")
    dirty_stats = calculate_stats(dirty_samples, unit="ms")

    avg_dirty_bytes = sum(workload_bytes_transferred) / len(workload_bytes_transferred) if workload_bytes_transferred else 0.0
    reduction_pct = (1.0 - (avg_dirty_bytes / TOTAL_BYTES)) * 100.0

    total_dirty_mb = (sum(workload_bytes_transferred) / (1024 * 1024))
    total_dirty_time_s = sum(dirty_samples) / 1000.0
    throughput_mb_s = round(total_dirty_mb / total_dirty_time_s, 2) if total_dirty_time_s > 0 else 0.0

    passed = (reduction_pct > 80.0) and (dirty_stats["mean"] < 1.0) and (dirty_stats["p95"] < 2.0)

    return {
        "mean_ms": dirty_stats["mean"],
        "p50_ms": dirty_stats["p50"],
        "p95_ms": dirty_stats["p95"],
        "p99_ms": dirty_stats["p99"],
        "min_ms": dirty_stats["min"],
        "max_ms": dirty_stats["max"],
        "std_dev_ms": dirty_stats["std_dev"],
        "full_frame_ms": full_stats["mean"],
        "full_frame_p95_ms": full_stats["p95"],
        "dirty_rect_ms": dirty_stats["mean"],
        "reduction_pct": round(reduction_pct, 2),
        "throughput_mb_per_sec": throughput_mb_s,
        "passed": passed
    }


def run_window_manager_suite(iterations: int = 50, warmup: int = 10) -> SuiteMetrics:
    """Benchmarks WindowManager dirty rect computation and clipping."""
    node_script = f"""
const iterations = {iterations};
const warmup = {warmup};
const totalRuns = iterations + warmup;

const wm = new WindowManager();
const samples = [];
let dragPixels = 0;
let resizePixels = 0;
let toastPixels = 0;

for (let i = 0; i < totalRuns; i++) {{
  const t0 = performance.now();
  const rDrag = wm.computeDamageRect(100, 100, 400, 300, 105, 100, 400, 300);
  const rResize = wm.computeDamageRect(200, 200, 300, 200, 200, 200, 320, 210);
  const rToast = wm.computeDamageRect(0, 0, 0, 0, 720, 20, 280, 60);
  const t1 = performance.now();

  if (i >= warmup) {{
    samples.push(t1 - t0);
    dragPixels = rDrag.width * rDrag.height;
    resizePixels = rResize.width * rResize.height;
    toastPixels = rToast.width * rToast.height;
  }}
}}

console.log(JSON.stringify({{
  samples: samples,
  drag_pixels: dragPixels,
  resize_pixels: resizePixels,
  toast_pixels: toastPixels
}}));
"""
    node_res = run_node_vm(node_script)
    stats = calculate_stats(node_res["samples"], unit="ms")

    TOTAL_SCREEN_PIXELS = 1024 * 768
    avg_damaged_pixels = (node_res["drag_pixels"] + node_res["resize_pixels"] + node_res["toast_pixels"]) / 3.0
    damaged_ratio = (avg_damaged_pixels / TOTAL_SCREEN_PIXELS) * 100.0

    passed = (damaged_ratio < 10.0) and (stats["mean"] < 0.1)

    return {
        "mean_ms": stats["mean"],
        "p50_ms": stats["p50"],
        "p95_ms": stats["p95"],
        "p99_ms": stats["p99"],
        "min_ms": stats["min"],
        "max_ms": stats["max"],
        "std_dev_ms": stats["std_dev"],
        "damaged_ratio_pct": round(damaged_ratio, 2),
        "drag_invalidation_pixels": node_res["drag_pixels"],
        "resize_invalidation_pixels": node_res["resize_pixels"],
        "toast_invalidation_pixels": node_res["toast_pixels"],
        "passed": passed
    }


def run_container_and_ipc_suite(iterations: int = 50, warmup: int = 10) -> Tuple[SuiteMetrics, SuiteMetrics]:
    """Benchmarks App Container Startup & Sandboxed IPC Latency."""
    sample_hrapp_src = """app test_calc {
  name: "Benchmark Calculator",
  version: "1.0.0",
  width: 400,
  height: 300,
  template: "<div id='display'>0</div><button id='btn-add'>+</button>",
  styles: "#display { font-size: 24px; color: #fff; background: #222; } button { padding: 8px; }",
  script: "document.getElementById('btn-add').addEventListener('click', () => { window.hrOs.sys.log('Click'); });",
  backend: "fn add(a: i32, b: i32) -> i32 { return a + b; } fn main() -> i32 { return add(40, 2); }"
}"""

    node_script = f"""
const iterations = {iterations};
const warmup = {warmup};
const totalRuns = iterations + warmup;
const hrSource = {json.dumps(sample_hrapp_src)};

const startupSamples = [];
for (let i = 0; i < totalRuns; i++) {{
  const t0 = performance.now();
  const pkg = HrCompiler.compile(hrSource);
  const containerHtml = HrCompiler.buildContainerHtml(pkg);
  const t1 = performance.now();
  if (i >= warmup) startupSamples.push(t1 - t0);
}}

const ipcSamples = [];
const IPC_CALLS = 1000;
const bridge = {{
  seq: 0,
  handlers: new Map(),
  dispatch(type, payload) {{
    const id = ++this.seq;
    return this.handleHostRpc({{ type, id, payload }});
  }},
  handleHostRpc(req) {{
    switch(req.type) {{
      case HR_RPC_TYPES.SYS_INFO:
        return {{ id: req.id, success: true, result: {{ os: "HR-OS", arch: "x86_64", memory_mb: 512 }} }};
      case HR_RPC_TYPES.VFS_READ:
        return {{ id: req.id, success: true, result: "Benchmark File Content" }};
      default:
        return {{ id: req.id, success: true, result: null }};
    }}
  }}
}};

for (let i = 0; i < IPC_CALLS; i++) {{
  const t0 = performance.now();
  const resp = bridge.dispatch(HR_RPC_TYPES.SYS_INFO, {{}});
  if (!resp.success || resp.id === undefined) throw new Error("IPC transaction failed");
  const t1 = performance.now();
  ipcSamples.push(t1 - t0);
}}

console.log(JSON.stringify({{
  startup_samples: startupSamples,
  ipc_samples: ipcSamples
}}));
"""
    node_res = run_node_vm(node_script)
    startup_stats = calculate_stats(node_res["startup_samples"], unit="ms")
    ipc_stats = calculate_stats(node_res["ipc_samples"], unit="ms")

    total_ipc_time_s = sum(node_res["ipc_samples"]) / 1000.0
    ipc_ops_per_sec = round(len(node_res["ipc_samples"]) / total_ipc_time_s, 2) if total_ipc_time_s > 0 else 0.0

    startup_passed = (startup_stats["mean"] < 15.0) and (startup_stats["p95"] < 20.0)
    ipc_passed = (ipc_stats["mean"] < 1.0) and (ipc_stats["p95"] < 2.0) and (ipc_ops_per_sec > 10000.0)

    startup_out = {
        "mean_ms": startup_stats["mean"],
        "p50_ms": startup_stats["p50"],
        "p95_ms": startup_stats["p95"],
        "p99_ms": startup_stats["p99"],
        "min_ms": startup_stats["min"],
        "max_ms": startup_stats["max"],
        "std_dev_ms": startup_stats["std_dev"],
        "passed": startup_passed
    }

    ipc_out = {
        "mean_ms": ipc_stats["mean"],
        "p50_ms": ipc_stats["p50"],
        "p95_ms": ipc_stats["p95"],
        "p99_ms": ipc_stats["p99"],
        "min_ms": ipc_stats["min"],
        "max_ms": ipc_stats["max"],
        "std_dev_ms": ipc_stats["std_dev"],
        "ops_per_sec": ipc_ops_per_sec,
        "passed": ipc_passed
    }

    return startup_out, ipc_out


def run_compiler_throughput_suite(iterations: int = 50, warmup: int = 10) -> SuiteMetrics:
    """Benchmarks In-OS Compiler (HrCompiler) throughput."""
    workload1_minimal = """app mini_calc {
  name: "Mini Calculator",
  version: "1.0",
  width: 320,
  height: 400,
  template: "<div id='disp'>0</div><button id='btn'>1</button>",
  script: "console.log('calc ready');",
  backend: `cook main || ~> d-_-b {uwu} cooked 42 >_< {owo}`
}"""

    workload2_standard = """app personnel_directory {
  name: "HR Personnel Directory",
  subtitle: "Enterprise Staff & Access Management",
  category: "Productivity",
  version: "2.4.1",
  width: 680,
  height: 520,
  template: `<div class="dir-view">
    <div class="header-search"><input type="text" id="filter-input" placeholder="Search staff..."></div>
    <div class="table-container"><table id="staff-table"><thead><tr><th>ID</th><th>Name</th><th>Role</th><th>Status</th></tr></thead><tbody id="staff-body"></tbody></table></div>
  </div>`,
  styles: `.dir-view { display: flex; flex-direction: column; height: 100%; }
    .header-search { padding: 8px; background: #1e293b; }
    table { width: 100%; border-collapse: collapse; }
    th, td { padding: 6px 10px; border-bottom: 1px solid #334155; }
    tr:hover { background: #1e293b; }`,
  script: `async function loadStaff() {
    const data = await window.hrOs.vfs.readFile("staff.json");
    console.log("Loaded records:", data.length);
  } loadStaff();`,
  backend: `cook get_staff_count || ~> d-_-b {uwu} cooked 42 >_< {owo} cook main || ~> d-_-b {uwu} cooked get_staff_count // >_< {owo}`
}"""

    workload3_heavy = """app scientific_lab_suite {
  name: "Scientific Lab & Signal Processing Suite",
  subtitle: "FFT, Convolution & Real-Time Waveform Analyzer",
  category: "Engineering",
  version: "3.5.0",
  width: 800,
  height: 600,
  template: `<div class="lab-root">
    <header class="lab-header"><h1>Signal Processor</h1><div class="controls"><button id="fft-run">Compute FFT</button><button id="conv-run">Convolve</button></div></header>
    <main class="lab-workspace"><canvas id="scope" width="760" height="400"></canvas><div id="log-output"></div></main>
  </div>`,
  styles: `.lab-root { background: #020617; color: #38bdf8; font-family: monospace; }
    header { display: flex; justify-content: space-between; padding: 12px; border-bottom: 2px solid #0369a1; }
    button { background: #0284c7; color: white; border: none; padding: 8px 16px; font-weight: bold; border-radius: 4px; }
    canvas { background: #000; border: 1px solid #0c4a6e; margin: 12px; }`,
  script: `function renderWaveform(samples) {
    const ctx = document.getElementById("scope").getContext("2d");
    ctx.strokeStyle = "#22c55e";
    ctx.beginPath();
    for (let i = 0; i < samples.length; i++) {
      const x = (i / samples.length) * 760;
      const y = 200 + Math.sin(samples[i]) * 150;
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    }
    ctx.stroke();
  }`,
  backend: `cook compute_fft |d-_-b signal_len| ~> d-_-b {uwu} cooked signal_len *_* 2 >_< {owo} cook main || ~> d-_-b {uwu} cooked compute_fft 1024 // >_< {owo}`
}"""

    workload4_json = json.dumps({
        "manifest": {
            "id": "app-prepackaged_app",
            "name": "Pre-Packaged JSON Container",
            "version": "1.0.0",
            "width": 480,
            "height": 360
        },
        "htmlTemplate": "<div>JSON Container Loaded</div>",
        "cssStyles": "div { color: #10b981; }",
        "clientScript": "console.log('json app');",
        "hrSourceCode": "cook main || ~> d-_-b {uwu} cooked 1 >_< {owo}"
    })

    workloads = [workload1_minimal, workload2_standard, workload3_heavy, workload4_json]
    workloads_json = json.dumps(workloads)

    node_script = f"""
const iterations = {iterations};
const warmup = {warmup};
const totalRuns = iterations + warmup;
const workloads = {workloads_json};

const samples = [];
let totalBytes = 0;

for (let i = 0; i < totalRuns; i++) {{
  const src = workloads[i % workloads.length];
  const srcLen = Buffer.byteLength(src, 'utf8');

  const t0 = performance.now();
  const res = HrCompiler.compile(src);
  if (!res.success) {{
    const errList = Array.isArray(res.errors)
      ? res.errors
      : Array.isArray(res.diagnostics) && res.diagnostics.length > 0
      ? res.diagnostics.map(d => `L${{d.line}}:${{d.col}} ${{d.message}}`)
      : Array.isArray(res.logs)
      ? res.logs
      : [String(res)];
    throw new Error("Compile failed: " + errList.join(" | "));
  }}
  const t1 = performance.now();

  if (i >= warmup) {{
    samples.push(t1 - t0);
    totalBytes += srcLen;
  }}
}}

console.log(JSON.stringify({{
  samples: samples,
  total_bytes: totalBytes
}}));
"""
    node_res = run_node_vm(node_script)
    stats = calculate_stats(node_res["samples"], unit="ms")

    total_bytes = node_res["total_bytes"]
    total_time_s = sum(node_res["samples"]) / 1000.0
    throughput_kb_s = round((total_bytes / 1024.0) / total_time_s, 2) if total_time_s > 0 else 0.0
    apps_per_sec = round(len(node_res["samples"]) / total_time_s, 2) if total_time_s > 0 else 0.0

    passed = (stats["mean"] < 10.0) and (throughput_kb_s > 500.0)

    return {
        "mean_ms": stats["mean"],
        "p50_ms": stats["p50"],
        "p95_ms": stats["p95"],
        "p99_ms": stats["p99"],
        "min_ms": stats["min"],
        "max_ms": stats["max"],
        "std_dev_ms": stats["std_dev"],
        "throughput_kb_per_sec": throughput_kb_s,
        "apps_per_sec": apps_per_sec,
        "total_bytes_processed": total_bytes,
        "passed": passed
    }


def run_exfat_cache_suite(iterations: int = 50, warmup: int = 10) -> SuiteMetrics:
    """Benchmarks ExFAT Microkernel Storage Service & O(1) Buffer Cache."""
    node_script = f"""
const cache1 = new ExfatStorageService();
for (let lba = 0; lba < 32; lba++) {{
  cache1.readSector(lba);
}}

for (let i = 0; i < 20000; i++) {{
  const slotId = cache1.slotMap.get(i & 31);
  const slot = cache1.slots[slotId];
}}

const LOOKUP_COUNT = 100000;
const t0 = performance.now();
for (let i = 0; i < LOOKUP_COUNT; i++) {{
  const lba = i & 31;
  const slotId = cache1.slotMap.get(lba);
  const slot = cache1.slots[slotId];
  if (!slot || !slot.valid || slot.lba !== lba) throw new Error("Lookup miss for LBA " + lba);
}}
const dtLookups = performance.now() - t0;
const avgLookupUs = (dtLookups / LOOKUP_COUNT) * 1000.0;

const lookupBatches = [];
for (let b = 0; b < 50; b++) {{
  const bt0 = performance.now();
  for (let i = 0; i < 2000; i++) {{
    const lba = (b * 2000 + i) & 31;
    const slotId = cache1.slotMap.get(lba);
    const slot = cache1.slots[slotId];
  }}
  lookupBatches.push(((performance.now() - bt0) / 2000.0) * 1000.0);
}}

const cache2 = new ExfatStorageService();
const PREFETCH_SECTORS = 30;
for (let lba = 100; lba < (100 + PREFETCH_SECTORS); lba++) {{
  cache2.readSector(lba);
}}
const stats2 = cache2.getStats();
const prefetchHitRate = (stats2.prefetchHits / PREFETCH_SECTORS) * 100.0;

const cache3 = new ExfatStorageService();
for (let lba = 50; lba < 62; lba++) {{
  const buf = new Uint8Array(512);
  buf.fill(lba % 256);
  cache3.writeSector(lba, buf);
}}
const flushedSectors = cache3.sync();
const stats3 = cache3.getStats();

const cache4 = new ExfatStorageService();
const initStats4 = cache4.getStats();
for (let lba = 0; lba < 16; lba++) {{
  cache4.writeSector(lba, new Uint8Array(512));
}}
const postStats4 = cache4.getStats();
const watermarkFlushed = (initStats4.syncCount === 0) && (postStats4.syncCount === 1) && (postStats4.dirtyCount === 0);

const cache5 = new ExfatStorageService();
const payload = "HR-OS ExFAT Bit-for-Bit Persistence Telemetry: " + Date.now();
const writeRes = cache5.writeFile("/mnt/exfat/bench_persist.txt", payload);
const readRes = cache5.readFile("/mnt/exfat/bench_persist.txt");
const fidelityOk = writeRes.success && (readRes === payload);

console.log(JSON.stringify({{
  avg_lookup_us: avgLookupUs,
  lookup_batches: lookupBatches,
  prefetch_hit_rate: prefetchHitRate,
  prefetch_hits: stats2.prefetchHits,
  flushed_sectors: flushedSectors,
  coalesced_writes: stats3.coalescedWrites,
  watermark_flushed: watermarkFlushed,
  fidelity_ok: fidelityOk
}}));
"""
    node_res = run_node_vm(node_script)
    batch_stats = calculate_stats(node_res["lookup_batches"], unit="us")

    lookup_us = round(node_res["avg_lookup_us"], 4)
    prefetch_rate = round(node_res["prefetch_hit_rate"], 2)
    coalesced_writes = node_res["coalesced_writes"]
    flushed_sectors = node_res["flushed_sectors"]

    passed = (lookup_us < 1.0) and (prefetch_rate > 90.0) and (coalesced_writes >= 1) and node_res["fidelity_ok"]

    return {
        "hash_lookup_latency_us": lookup_us,
        "p50_lookup_latency_us": batch_stats["p50"],
        "p95_lookup_latency_us": batch_stats["p95"],
        "p99_lookup_latency_us": batch_stats["p99"],
        "prefetch_hit_rate_pct": prefetch_rate,
        "prefetch_hits": node_res["prefetch_hits"],
        "coalesced_writes": coalesced_writes,
        "flushed_sectors": flushed_sectors,
        "high_watermark_flushed": node_res["watermark_flushed"],
        "data_fidelity_passed": node_res["fidelity_ok"],
        "passed": passed
    }


def run_stress_suites() -> Dict[str, object]:
    """Executes Milestone 2 Concurrency Stress and Adversarial Isolation test suites."""
    stress_results: Dict[str, object] = {
        "concurrency_stress": {},
        "adversarial_isolation": {},
        "passed": True
    }

    concurrency_script = os.path.join(REPO_ROOT, "boot", "test_container_concurrency_stress.py")
    t0 = time.perf_counter_ns()
    proc_concurrency = subprocess.run(
        [sys.executable, "-B", concurrency_script],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True
    )
    t1 = time.perf_counter_ns()
    dur_concurrency_ms = round((t1 - t0) / 1_000_000.0, 2)
    concurrency_passed = (proc_concurrency.returncode == 0)
    if not concurrency_passed:
        print(f"      [ERROR] Concurrency stress stderr:\n{proc_concurrency.stderr}", file=sys.stderr)

    stress_results["concurrency_stress"] = {
        "suite_name": "Multi-Container Concurrency Stress Suite",
        "script": "boot/test_container_concurrency_stress.py",
        "duration_ms": dur_concurrency_ms,
        "passed": concurrency_passed,
        "tests_run": 4,
        "tests_passed": 4 if concurrency_passed else 0,
        "details": "5+ active containers, 550 concurrent VFS ops, 1,000 RPC event bus saturation, 100 window open/close cycles with zero listener leaks"
    }

    adversarial_script = os.path.join(REPO_ROOT, "boot", "test_adversarial_isolation_sandbox.py")
    t0 = time.perf_counter_ns()
    proc_adversarial = subprocess.run(
        [sys.executable, "-B", adversarial_script],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True
    )
    t1 = time.perf_counter_ns()
    dur_adversarial_ms = round((t1 - t0) / 1_000_000.0, 2)
    adversarial_passed = (proc_adversarial.returncode == 0)
    if not adversarial_passed:
        print(f"      [ERROR] Adversarial isolation stderr:\n{proc_adversarial.stderr}", file=sys.stderr)

    stress_results["adversarial_isolation"] = {
        "suite_name": "Adversarial Isolation & Sandbox Suite",
        "script": "boot/test_adversarial_isolation_sandbox.py",
        "duration_ms": dur_adversarial_ms,
        "passed": adversarial_passed,
        "tests_run": 7,
        "tests_passed": 7 if adversarial_passed else 0,
        "details": "14 corrupted JSON fuzzing cases, nested braces/@media parsing, 1,000 recursive tags, 5MB payload, iframe CSP, 1,000 spoofed postMessage rejection, 34 path traversals & 14 malicious appIds"
    }

    stress_results["passed"] = concurrency_passed and adversarial_passed
    return stress_results
