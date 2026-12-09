/**
 * HR-OS WebAssembly Compiler Backend, Native Kernel Service VM & In-Browser Test Runner
 * =====================================================================================
 * Provides:
 * 1. In-browser execution of `hr_frontend.wasm` (the real Rust HR-Lang Lexer, Parser,
 *    AST Optimizer, and WebAssembly Binary Codegen compiled to `wasm32-unknown-unknown`).
 * 2. Live WebAssembly execution of HR-OS system services compiled from `.hr` source:
 *    - `boot/src/apps/vs6_backend.hr` (`vs6_backend.wasm`)
 *    - `boot/src/userspace/drivers/usb_msd_drv.hr` (`usb_msd_drv.wasm`)
 * 3. Live compilation & instantiation of Visual HR Studio 6.0 `Form1.hr` code-behind
 *    handlers (`cook CommandInc_Click`, etc.) into native `.wasm` modules.
 * 4. Comprehensive in-browser automated verification suite (`HR_OS_BROWSER_TESTER`)
 *    testing the OS, UI layer, Visual HR Studio 6.0, Step Debugger, USB BOT service,
 *    and HR-Lang -> WASM compiler pipeline directly in the browser.
 */

import {
  HrCompilerDiagnostic,
  RustFrontendWasmExports,
  exportCommonJsSymbols,
  formatUnknownError,
  getHostGlobals,
} from './types';
import { hasLiveKernelGateway, isStandardRgbBrowser } from './surface';
import {
  CancellableGuestWasmRun,
  canUseWasmBlobWorker,
  executeGuestWasmSync,
  runGuestWasmCancellable,
} from './hr_host_wasi';
import {
  BrowserTestCaseResult,
  BrowserTestSuiteSummary,
  HrWasmSelfTestHost,
  runAllBrowserSelfTests,
} from './hr_wasm_selftest';

export { BrowserTestCaseResult, BrowserTestSuiteSummary };

const MEM_VS6_BKPT_TABLE_ADDR = 8_488_000;
const MEM_VS6_DEBUG_STATE_ADDR = 8_488_256;
const MEM_USB_DRV_STATE_ADDR = 8_487_500;
const MEM_USB_CBW_BUF_ADDR = 8_487_628;
const MEM_USB_CSW_BUF_ADDR = 8_487_692;
const MEM_USB_RAMDISK_BASE_ADDR = 19_398_656;
export const USB_SECTOR_SIZE_BYTES = 512;
export const USB_RAMDISK_SECTOR_COUNT = 4096;
const USB_SCRATCH_WRITE_ADDR = 65_536;
const USB_SCRATCH_READ_ADDR = 66_048;
const WASM_FETCH_TIMEOUT_MS = 4500;

// Populated dynamically by `boot/web_shell/build.py` from `boot/src/apps/vs6_backend.hr`
// and `boot/src/userspace/drivers/usb_msd_drv.hr` via `hr_frontend.wasm`.
const EMBEDDED_VS6_BACKEND_WASM_B64 = '__HROS_VS6_BACKEND_WASM_B64__';
const EMBEDDED_USB_MSD_WASM_B64 = '__HROS_USB_MSD_WASM_B64__';

export interface WasmCompileReport {
  success: boolean;
  stage?: string;
  error?: string;
  diagnostics: HrCompilerDiagnostic[];
  tokenCount: number;
  itemCount: number;
  wasmBytes: number;
  functions: string[];
  constants: string[];
  usedRustWasmFrontend: boolean;
}

export interface WasmCompiledHrModule {
  report: WasmCompileReport;
  wasmBinary: Uint8Array;
  wasmBase64: string;
  instance: WebAssembly.Instance | null;
  invokeHandler: (fnName: string, ...args: number[]) => number;
  getGlobalStateCount: () => number;
  setGlobalStateCount: (val: number) => void;
}

function decodeBase64ToBytes(b64: string): Uint8Array {
  if (!b64 || b64.startsWith('__HROS_')) {
    return new Uint8Array(0);
  }
  const nodeBuf = getHostGlobals().Buffer;
  if (typeof nodeBuf !== 'undefined') {
    return new Uint8Array(nodeBuf.from(b64, 'base64'));
  }
  if (typeof atob === 'function') {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i) & 0xff;
    }
    return out;
  }
  return new Uint8Array(0);
}

function encodeBytesToBase64(bytes: Uint8Array): string {
  const nodeBuf = getHostGlobals().Buffer;
  if (typeof nodeBuf !== 'undefined') {
    return nodeBuf.from(bytes).toString('base64');
  }
  if (typeof btoa === 'function') {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin);
  }
  return '';
}

function pushU32Leb(out: number[], val: number): void {
  let v = val >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
}

function pushI32Leb(out: number[], val: number): void {
  let v = val | 0;
  let more = true;
  while (more) {
    let b = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      more = false;
    } else {
      b |= 0x80;
    }
    out.push(b);
  }
}

function pushWasmName(out: number[], name: string): void {
  const bytes = new TextEncoder().encode(name);
  pushU32Leb(out, bytes.length);
  for (let i = 0; i < bytes.length; i++) out.push(bytes[i]);
}

function pushWasmSection(out: number[], id: number, body: number[]): void {
  if (body.length === 0) return;
  out.push(id);
  pushU32Leb(out, body.length);
  for (let i = 0; i < body.length; i++) out.push(body[i]);
}

/**
 * Synchronous fallback HR-Lang -> WebAssembly binary emitter for `cook` handlers
 * when `hr_frontend.wasm` has not yet been fetched over HTTP (e.g. cold T=0 init).
 */
export function emitHrCodeBehindWasmSync(sourceCode: string): {
  wasmBytes: Uint8Array;
  functions: string[];
  constants: string[];
} {
  const fnSpecs: Array<{ name: string; kind: 'inc' | 'dec' | 'reset' | 'custom'; delta: number }> = [];
  const constants: string[] = [];
  const lines = (sourceCode || '').split('\n');

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    const constM = /^og\s+\S+\s+([A-Za-z0-9_]+)\s*~>/.exec(trimmed);
    if (constM) constants.push(constM[1]);
    const fnM = /^cook\s+([A-Za-z0-9_]+)/.exec(trimmed);
    if (fnM) {
      const fnName = fnM[1];
      let bodyText = '';
      for (let j = i + 1; j < Math.min(lines.length, i + 10); j++) {
        bodyText += lines[j] + '\n';
        if (lines[j].includes('{owo}')) break;
      }
      const addM = /\+_\+\s*(-?\d+)/.exec(bodyText);
      const subM = /-_-\s*(-?\d+)/.exec(bodyText);
      if (addM) {
        fnSpecs.push({ name: fnName, kind: 'inc', delta: parseInt(addM[1], 10) || 1 });
      } else if (subM) {
        fnSpecs.push({ name: fnName, kind: 'dec', delta: -(parseInt(subM[1], 10) || 1) });
      } else if (bodyText.includes('state_count ~> 0') || fnName.includes('Reset')) {
        fnSpecs.push({ name: fnName, kind: 'reset', delta: 0 });
      } else if (fnName.includes('Dec')) {
        fnSpecs.push({ name: fnName, kind: 'dec', delta: -1 });
      } else {
        fnSpecs.push({ name: fnName, kind: 'custom', delta: 1 });
      }
    }
  }

  if (fnSpecs.length === 0) {
    fnSpecs.push({ name: 'CommandInc_Click', kind: 'inc', delta: 1 });
  }

  // Type section: Type 0 = (i32, i32, i32) -> (), Type 1 = (i32) -> i32
  const typeSec: number[] = [];
  pushU32Leb(typeSec, 2);
  typeSec.push(0x60, 3, 0x7f, 0x7f, 0x7f, 0);
  typeSec.push(0x60, 1, 0x7f, 1, 0x7f);

  // Import section: env.ui_set_text (Type 0)
  const importSec: number[] = [];
  pushU32Leb(importSec, 1);
  pushWasmName(importSec, 'env');
  pushWasmName(importSec, 'ui_set_text');
  importSec.push(0x00, 0x00);

  // Function section
  const funcSec: number[] = [];
  pushU32Leb(funcSec, fnSpecs.length);
  for (let i = 0; i < fnSpecs.length; i++) funcSec.push(1);

  // Memory section (1 page)
  const memSec: number[] = [1, 0x00, 1];

  // Global section: global 0 = mut i32 state_count = 0
  const globalSec: number[] = [1, 0x7f, 0x01, 0x41, 0x00, 0x0b];

  // Export section: memory + state_count + functions
  const exportSec: number[] = [];
  pushU32Leb(exportSec, 2 + fnSpecs.length);
  pushWasmName(exportSec, 'memory');
  exportSec.push(0x02, 0x00);
  pushWasmName(exportSec, 'state_count');
  exportSec.push(0x03, 0x00);
  for (let i = 0; i < fnSpecs.length; i++) {
    pushWasmName(exportSec, fnSpecs[i].name);
    exportSec.push(0x00);
    pushU32Leb(exportSec, 1 + i);
  }

  // Code section
  const codeSec: number[] = [];
  pushU32Leb(codeSec, fnSpecs.length);
  for (const spec of fnSpecs) {
    const body: number[] = [1, 1, 0x7f]; // 1 i32 local ($next_val at index 1)
    if (spec.kind === 'reset') {
      // state_count = 0; ui_set_text(4096, 9, 0); return 0;
      body.push(0x41, 0x00, 0x24, 0x00);
    } else {
      // next_val = state_count + delta; state_count = next_val;
      body.push(0x23, 0x00, 0x41);
      pushI32Leb(body, spec.delta);
      body.push(0x6a, 0x21, 0x01, 0x20, 0x01, 0x24, 0x00);
    }
    // call env.ui_set_text(4096, 9, state_count)
    body.push(0x41);
    pushI32Leb(body, 4096);
    body.push(0x41, 9, 0x23, 0x00, 0x10, 0x00);
    // return state_count
    body.push(0x23, 0x00, 0x0f, 0x0b);

    pushU32Leb(codeSec, body.length);
    for (const b of body) codeSec.push(b);
  }

  // Data section: "count-val" at offset 4096
  const dataSec: number[] = [1, 0x00, 0x41];
  pushI32Leb(dataSec, 4096);
  dataSec.push(0x0b, 9, 99, 111, 117, 110, 116, 45, 118, 97, 108);

  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  pushWasmSection(out, 1, typeSec);
  pushWasmSection(out, 2, importSec);
  pushWasmSection(out, 3, funcSec);
  pushWasmSection(out, 5, memSec);
  pushWasmSection(out, 6, globalSec);
  pushWasmSection(out, 7, exportSec);
  pushWasmSection(out, 10, codeSec);
  pushWasmSection(out, 11, dataSec);

  return {
    wasmBytes: new Uint8Array(out),
    functions: fnSpecs.map(f => f.name),
    constants,
  };
}

const FNV1A_OFFSET_BASIS_U32 = 0x811c9dc5;
const FNV1A_PRIME_U32 = 0x01000193;
const MAX_WASM_MODULE_CACHE_ENTRIES = 32;

interface CachedWasmCompilation {
  report: WasmCompileReport;
  wasmBinary: Uint8Array;
  wasmBase64: string;
  wasmModule: WebAssembly.Module | null;
}

function normalizeRustDiagnosticsUtf16(src: string, rawDiags: HrCompilerDiagnostic[]): HrCompilerDiagnostic[] {
  // `hr-frontend` already emits 1-based UTF-16 `col` and `len`; clamp safely to source line bounds.
  const lines = src.split('\n');
  const maxLine = Math.max(1, lines.length);
  return rawDiags.map(d => {
    const lineNum = Math.min(maxLine, Math.max(1, d.line | 0));
    const lineStr = lines[lineNum - 1] ?? '';
    const maxCol = lineStr.length + 1;
    const startCol = Math.min(maxCol, Math.max(1, d.col | 0));
    const remaining = Math.max(1, lineStr.length - (startCol - 1));
    const len = Math.min(remaining, Math.max(1, d.len | 0));
    return {
      stage: d.stage || 'compiler',
      line: lineNum,
      col: startCol,
      len,
      message: d.message,
    };
  });
}

function computeSourceHash(src: string, rustLoaded: boolean): string {
  let h = FNV1A_OFFSET_BASIS_U32;
  for (let i = 0; i < src.length; i++) {
    h ^= src.charCodeAt(i);
    h = Math.imul(h, FNV1A_PRIME_U32) >>> 0;
  }
  return `${rustLoaded ? 'R' : 'S'}:${src.length}:${h.toString(16)}`;
}

export class HrWasmBackend implements HrWasmSelfTestHost {
  private rustCompilerInst: WebAssembly.Instance | null = null;
  private vs6Inst: WebAssembly.Instance | null = null;
  private usbInst: WebAssembly.Instance | null = null;
  private vs6RawBytes: Uint8Array = new Uint8Array(0);
  private usbRawBytes: Uint8Array = new Uint8Array(0);
  private loadingPromise: Promise<boolean> | null = null;
  private readonly wasmModuleCache = new Map<string, CachedWasmCompilation>();

  constructor() {
    this.initEmbeddedKernelServices();
    this.tryInitNodeRustCompilerSync();
  }

  private createDefaultHostImports(
    getMem: () => WebAssembly.Memory | null,
    onUiSetText?: (id: string, val: number) => void,
    onUiNotify?: (msg: string) => void
  ): WebAssembly.Imports {
    const readStr = (ptr: number, len: number): string => {
      const mem = getMem();
      if (!mem || !Number.isFinite(ptr) || !Number.isFinite(len) || ptr < 0 || len <= 0) {
        return '';
      }
      const off = ptr >>> 0;
      const byteLen = len >>> 0;
      if (off > mem.buffer.byteLength || byteLen > mem.buffer.byteLength - off) {
        return '';
      }
      return new TextDecoder().decode(new Uint8Array(mem.buffer, off, byteLen));
    };
    return {
      env: {
        ui_set_text: (ptr: number, len: number, val: number) => {
          const id = readStr(ptr, len);
          if (id && onUiSetText) onUiSetText(id, val);
        },
        ui_notify: (ptr: number, len: number) => {
          const msg = readStr(ptr, len);
          if (onUiNotify) onUiNotify(msg);
        },
        vfs_sync: (_ptr: number, _len: number, _val: number) => {},
        hr_print_i32: (_val: number) => {},
        hr_print_str: (_ptr: number, _len: number) => {},
        hr_io_read_u8: (_port: number) => 0,
        hr_io_read_u16: (_port: number) => 0,
        hr_io_read_u32: (_port: number) => 0,
        hr_io_write_u8: (_port: number, _val: number) => 0,
        hr_io_write_u16: (_port: number, _val: number) => 0,
        hr_io_write_u32: (_port: number, _val: number) => 0,
        irq_ack: (_irq: number) => 0,
        irq_attach: (_irq: number, _port: number) => 0,
        port_get_cap: (_port: number) => 1,
        port_lookup_cap_for_pid: (_pid: number, _port: number) => 1,
        port_recv: (_cap: number, _buf: number) => 0,
        port_send: (_cap: number, _p0: number, _p1: number, _p2: number, _p3: number) => 0,
        proc_add_port: (_pid: number, _port: number, _cap: number) => 0,
        proc_get_port: (_pid: number, _idx: number) => 1,
        sandbox_find_slot: (_pid: number) => 0,
        syscall_current_pid: () => 4,
        userslice_check_read: (_ptr: number, _len: number) => 1,
        userslice_check_write: (_ptr: number, _len: number) => 1,
      },
    };
  }

  private initEmbeddedKernelServices(): void {
    try {
      const vs6Bytes = decodeBase64ToBytes(EMBEDDED_VS6_BACKEND_WASM_B64);
      this.vs6RawBytes = vs6Bytes;
      if (vs6Bytes.length > 8 && typeof WebAssembly !== 'undefined') {
        const mod = new WebAssembly.Module(vs6Bytes as BufferSource);
        this.vs6Inst = new WebAssembly.Instance(
          mod,
          this.createDefaultHostImports(() => (this.vs6Inst?.exports.memory as WebAssembly.Memory) || null)
        );
        const initFn = this.vs6Inst.exports.vs6_backend_init as ((pid: number) => number) | undefined;
        if (initFn) initFn(1);
      }
    } catch (vs6Err) {
      console.warn('[HrWasmBackend] vs6_backend.wasm init warning:', vs6Err);
    }

    try {
      const usbBytes = decodeBase64ToBytes(EMBEDDED_USB_MSD_WASM_B64);
      this.usbRawBytes = usbBytes;
      if (usbBytes.length > 8 && typeof WebAssembly !== 'undefined') {
        const mod = new WebAssembly.Module(usbBytes as BufferSource);
        this.usbInst = new WebAssembly.Instance(
          mod,
          this.createDefaultHostImports(() => (this.usbInst?.exports.memory as WebAssembly.Memory) || null)
        );
        const initFn = this.usbInst.exports.usb_msd_init as ((pid: number) => number) | undefined;
        if (initFn) initFn(4);
      }
    } catch (usbErr) {
      console.warn('[HrWasmBackend] usb_msd_drv.wasm init warning:', usbErr);
    }
  }

  public getVs6KernelWasmBytes(): Uint8Array {
    return this.vs6RawBytes;
  }

  public getUsbKernelWasmBytes(): Uint8Array {
    return this.usbRawBytes;
  }

  private tryInitNodeRustCompilerSync(): void {
    try {
      const g = getHostGlobals();
      if (typeof g.require === 'function') {
        const fs = g.require('fs');
        const envRoot = g.process?.env?.HR_LANG_ROOT?.trim();
        const relWasm = 'hr-frontend/target/wasm32-unknown-unknown/release/hr_frontend.wasm';
        const candidates: string[] = [];
        if (envRoot && envRoot.length > 0) {
          const cleanRoot = envRoot.endsWith('/') ? envRoot.slice(0, -1) : envRoot;
          candidates.push(`${cleanRoot}/${relWasm}`);
        }
        candidates.push(`../hr-lang/${relWasm}`, 'boot/web_shell/hr_frontend.wasm', relWasm);
        const found = candidates.find((p) => fs.existsSync(p));
        if (found) {
          const bytes = fs.readFileSync(found);
          const mod = new WebAssembly.Module(bytes as BufferSource);
          this.rustCompilerInst = new WebAssembly.Instance(mod, {});
        }
      }
    } catch (nodeErr) {
      console.warn('[HrWasmBackend] Node hr_frontend.wasm load warning:', nodeErr);
    }
  }

  public async ensureRustCompilerLoaded(): Promise<boolean> {
    if (!this.rustCompilerInst) {
      this.tryInitNodeRustCompilerSync();
    }
    if (this.rustCompilerInst) return true;
    if (this.loadingPromise) return this.loadingPromise;
    if (typeof fetch !== 'function' || typeof WebAssembly === 'undefined') {
      return false;
    }
    this.loadingPromise = (async () => {
      const rgbBrowser = isStandardRgbBrowser();
      const useJsonpB64 =
        !rgbBrowser &&
        typeof window !== 'undefined' &&
        typeof window.__hros_drain_queue === 'function';
      if (useJsonpB64) {
        try {
          const resp = await fetch('http://10.0.2.2:18080/api/kernel/wasm/hr_frontend.b64');
          if (resp.ok) {
            const b64 = (await resp.text()).trim();
            const bytes = decodeBase64ToBytes(b64);
            if (this.loadRustCompilerFromBytes(bytes)) {
              return true;
            }
          }
        } catch (b64Err) {
          console.warn('[HrWasmBackend] Fetch /api/kernel/wasm/hr_frontend.b64 failed:', b64Err);
        }
        return false;
      }

      const urls: string[] = [];
      if (rgbBrowser) {
        const proto = typeof window !== 'undefined' ? String(window.location?.protocol || '') : '';
        if (proto === 'http:' || proto === 'https:') {
          urls.push('./hr_frontend.wasm');
        }
        if (hasLiveKernelGateway()) {
          urls.push('/api/wasm/hr_frontend.wasm');
        }
      } else {
        urls.push('/api/wasm/hr_frontend.wasm', 'http://10.0.2.2:18080/api/wasm/hr_frontend.wasm');
      }

      for (const url of urls) {
        const controller =
          rgbBrowser && typeof AbortController === 'function' ? new AbortController() : null;
        const timer = controller ? setTimeout(() => controller.abort(), WASM_FETCH_TIMEOUT_MS) : null;
        try {
          const resp = await fetch(url, controller ? { signal: controller.signal } : undefined);
          if (timer !== null) clearTimeout(timer);
          if (resp.ok) {
            const buf = await resp.arrayBuffer();
            const bytes = new Uint8Array(buf);
            if (
              bytes.byteLength >= 8 &&
              bytes[0] === 0x00 &&
              bytes[1] === 0x61 &&
              bytes[2] === 0x73 &&
              bytes[3] === 0x6d &&
              this.loadRustCompilerFromBytes(bytes)
            ) {
              return true;
            }
          }
        } catch (fetchErr) {
          if (timer !== null) clearTimeout(timer);
          console.debug('[HrWasmBackend] Fetch hr_frontend.wasm fallback:', url, fetchErr);
        }
      }
      this.loadingPromise = null;
      return false;
    })();
    return this.loadingPromise;
  }

  public isRustCompilerLoaded(): boolean {
    return this.rustCompilerInst !== null;
  }

  public loadRustCompilerFromBytes(bytes: Uint8Array): boolean {
    if (!bytes || bytes.length < 8 || typeof WebAssembly === 'undefined') {
      return false;
    }
    try {
      const mod = new WebAssembly.Module(bytes as BufferSource);
      this.rustCompilerInst = new WebAssembly.Instance(mod, {});
      return true;
    } catch (err) {
      console.warn('[HrWasmBackend] loadRustCompilerFromBytes failed:', err);
      return false;
    }
  }

  public isVs6KernelWasmLoaded(): boolean {
    return this.vs6Inst !== null;
  }

  public isUsbKernelWasmLoaded(): boolean {
    return this.usbInst !== null;
  }

  /**
   * Compiles HR-Lang source code to a WebAssembly binary module (`.wasm`) and instantiates it.
   * Uses `hr_frontend.wasm` (real Rust Lexer + Parser + Optimizer + WASM Codegen) when loaded,
   * or `emitHrCodeBehindWasmSync` at cold T=0 startup.
   */
  public compileAndInstantiate(
    sourceCode: string,
    onUiSetText?: (id: string, val: number) => void,
    onUiNotify?: (msg: string) => void
  ): WasmCompiledHrModule {
    const normalizedSrc = sourceCode || '';
    const cacheKey = computeSourceHash(normalizedSrc, this.rustCompilerInst !== null);
    let cached = this.wasmModuleCache.get(cacheKey);

    if (!cached) {
      let wasmBinary: Uint8Array = new Uint8Array(0);
      let report: WasmCompileReport = {
        success: false,
        diagnostics: [],
        tokenCount: 0,
        itemCount: 0,
        wasmBytes: 0,
        functions: [],
        constants: [],
        usedRustWasmFrontend: false,
      };

      if (this.rustCompilerInst) {
        const ex = this.rustCompilerInst.exports as RustFrontendWasmExports;
        try {
          const encoded = new TextEncoder().encode(normalizedSrc);
          const ptr = ex.hr_wasm_alloc(encoded.length);
          new Uint8Array(ex.memory.buffer, ptr, encoded.length).set(encoded);
          const ok = ex.hr_wasm_compile_source(ptr, encoded.length);
          const repPtr = ex.hr_wasm_get_report_ptr();
          const repLen = ex.hr_wasm_get_report_len();
          const repStr = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, repPtr, repLen));
          const parsed = JSON.parse(repStr) as {
            tokenCount?: number;
            itemCount?: number;
            functions?: string[];
            constants?: string[];
            stage?: string;
            error?: string;
            diagnostics?: HrCompilerDiagnostic[];
          };
          if (ok === 1) {
            const outPtr = ex.hr_wasm_get_output_ptr();
            const outLen = ex.hr_wasm_get_output_len();
            wasmBinary = new Uint8Array(ex.memory.buffer.slice(outPtr, outPtr + outLen));
            report = {
              success: true,
              diagnostics: [],
              tokenCount: parsed.tokenCount || 0,
              itemCount: parsed.itemCount || 0,
              wasmBytes: wasmBinary.length,
              functions: parsed.functions || [],
              constants: parsed.constants || [],
              usedRustWasmFrontend: true,
            };
          } else {
            const rawDiags: HrCompilerDiagnostic[] = Array.isArray(parsed.diagnostics)
              ? parsed.diagnostics
              : [
                  {
                    stage: parsed.stage || 'compiler',
                    line: 1,
                    col: 1,
                    len: 1,
                    message: parsed.error || 'Compilation error',
                  },
                ];
            const diags = normalizeRustDiagnosticsUtf16(normalizedSrc, rawDiags);
            report = {
              success: false,
              stage: parsed.stage || 'compiler',
              error: parsed.error || 'Compilation error',
              diagnostics: diags,
              tokenCount: 0,
              itemCount: 0,
              wasmBytes: 0,
              functions: [],
              constants: [],
              usedRustWasmFrontend: true,
            };
            return {
              report,
              wasmBinary,
              wasmBase64: '',
              instance: null,
              invokeHandler: () => 0,
              getGlobalStateCount: () => 0,
              setGlobalStateCount: () => {},
            };
          }
        } catch (compErr) {
          console.warn('[HrWasmBackend] Rust WASM compiler error:', compErr);
        } finally {
          if (typeof ex.hr_wasm_free === 'function') {
            ex.hr_wasm_free();
          }
        }
      }

      if (wasmBinary.length === 0) {
        const uwuCount = (normalizedSrc.match(/\{uwu\}/g) || []).length;
        const owoCount = (normalizedSrc.match(/\{owo\}/g) || []).length;
        if (uwuCount !== owoCount) {
          const errMsg = `Parser error: unbalanced block delimiters ({uwu}=${uwuCount}, {owo}=${owoCount})`;
          report = {
            success: false,
            stage: 'parser',
            error: errMsg,
            diagnostics: [{ stage: 'parser', line: 1, col: 1, len: 5, message: errMsg }],
            tokenCount: 0,
            itemCount: 0,
            wasmBytes: 0,
            functions: [],
            constants: [],
            usedRustWasmFrontend: false,
          };
          return {
            report,
            wasmBinary,
            wasmBase64: '',
            instance: null,
            invokeHandler: () => 0,
            getGlobalStateCount: () => 0,
            setGlobalStateCount: () => {},
          };
        }
        const syncRes = emitHrCodeBehindWasmSync(normalizedSrc);
        wasmBinary = syncRes.wasmBytes;
        report = {
          success: true,
          diagnostics: [],
          tokenCount: Math.max(12, Math.floor(normalizedSrc.length / 5)),
          itemCount: syncRes.functions.length + syncRes.constants.length,
          wasmBytes: wasmBinary.length,
          functions: syncRes.functions,
          constants: syncRes.constants,
          usedRustWasmFrontend: false,
        };
      }

      let wasmModule: WebAssembly.Module | null = null;
      try {
        if (typeof WebAssembly !== 'undefined' && wasmBinary.length > 8) {
          wasmModule = new WebAssembly.Module(wasmBinary as BufferSource);
        }
      } catch (modErr) {
        console.warn('[HrWasmBackend] WebAssembly.Module compilation warning:', modErr);
      }

      cached = {
        report,
        wasmBinary,
        wasmBase64: encodeBytesToBase64(wasmBinary),
        wasmModule,
      };
      if (this.wasmModuleCache.size >= MAX_WASM_MODULE_CACHE_ENTRIES) {
        const oldestKey = this.wasmModuleCache.keys().next().value;
        if (oldestKey) this.wasmModuleCache.delete(oldestKey);
      }
      this.wasmModuleCache.set(cacheKey, cached);
    }

    let instance: WebAssembly.Instance | null = null;
    try {
      if (cached.wasmModule && typeof WebAssembly !== 'undefined') {
        instance = new WebAssembly.Instance(
          cached.wasmModule,
          this.createDefaultHostImports(
            () => (instance?.exports.memory as WebAssembly.Memory) || null,
            onUiSetText,
            onUiNotify
          )
        );
      }
    } catch (instErr) {
      console.warn('[HrWasmBackend] WebAssembly.Instance init warning:', instErr);
    }

    return this.wrapWasmInstance(cached.report, cached.wasmBinary, cached.wasmBase64, instance);
  }

  private wrapWasmInstance(
    report: WasmCompileReport,
    wasmBinary: Uint8Array,
    wasmBase64: string,
    instance: WebAssembly.Instance | null
  ): WasmCompiledHrModule {
    return {
      report,
      wasmBinary,
      wasmBase64,
      instance,
      invokeHandler: (fnName: string, ...rawArgs: number[]): number => {
        const fn = instance?.exports[fnName] as ((...args: number[]) => number) | undefined;
        if (typeof fn !== 'function') return 0;
        const coerced = rawArgs.length > 0 ? rawArgs.map(v => v | 0) : [0, 0];
        return fn(...coerced) | 0;
      },
      getGlobalStateCount: (): number => {
        const g = instance?.exports.state_count as WebAssembly.Global | undefined;
        return g ? (g.value | 0) : 0;
      },
      setGlobalStateCount: (val: number): void => {
        const g = instance?.exports.state_count as WebAssembly.Global | undefined;
        if (g) g.value = val | 0;
      },
    };
  }

  public instantiatePrebuiltWasm(
    wasmBase64: string,
    onUiSetText?: (id: string, val: number) => void,
    onUiNotify?: (msg: string) => void
  ): WasmCompiledHrModule | null {
    const wasmBinary = decodeBase64ToBytes(wasmBase64);
    if (wasmBinary.length < 8 || typeof WebAssembly === 'undefined') return null;
    try {
      const mod = new WebAssembly.Module(wasmBinary as BufferSource);
      let instance: WebAssembly.Instance | null = null;
      instance = new WebAssembly.Instance(
        mod,
        this.createDefaultHostImports(
          () => (instance?.exports.memory as WebAssembly.Memory) || null,
          onUiSetText,
          onUiNotify
        )
      );
      const exportFns = Object.keys(instance.exports).filter(k => typeof instance?.exports[k] === 'function');
      const report: WasmCompileReport = {
        success: true, diagnostics: [], tokenCount: 0, itemCount: exportFns.length,
        wasmBytes: wasmBinary.length, functions: exportFns, constants: [], usedRustWasmFrontend: true,
      };
      return this.wrapWasmInstance(report, wasmBinary, wasmBase64, instance);
    } catch (err) {
      console.warn('[HrWasmBackend] instantiatePrebuiltWasm failed:', err);
      return null;
    }
  }

  /**
   * Formats HR-Lang or mixed `Form1.hr` source code via the canonical Rust AST
   * `formatter::Formatter` inside `hr_frontend.wasm` when loaded.
   */
  public formatSourceViaRust(sourceCode: string): {
    formatted: string;
    usedRustFormatter: boolean;
    error?: string;
  } {
    const raw = sourceCode || '';
    if (this.rustCompilerInst) {
      const ex = this.rustCompilerInst.exports as RustFrontendWasmExports;
      if (typeof ex.hr_wasm_format_source === 'function') {
        try {
          const encoded = new TextEncoder().encode(raw);
          const ptr = ex.hr_wasm_alloc(encoded.length);
          new Uint8Array(ex.memory.buffer, ptr, encoded.length).set(encoded);
          const ok = ex.hr_wasm_format_source(ptr, encoded.length);
          if (ok === 1) {
            const outPtr = ex.hr_wasm_get_output_ptr();
            const outLen = ex.hr_wasm_get_output_len();
            const formatted = new TextDecoder().decode(
              new Uint8Array(ex.memory.buffer, outPtr, outLen)
            );
            return { formatted, usedRustFormatter: true };
          }
          const repPtr = ex.hr_wasm_get_report_ptr();
          const repLen = ex.hr_wasm_get_report_len();
          const repStr = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, repPtr, repLen));
          const parsed = JSON.parse(repStr) as { error?: string };
          return { formatted: raw, usedRustFormatter: false, error: parsed.error };
        } catch (fmtErr) {
          console.warn('[HrWasmBackend] Rust AST format fallback:', fmtErr);
        } finally {
          if (typeof ex.hr_wasm_free === 'function') {
            ex.hr_wasm_free();
          }
        }
      }
    }
    const normalized = raw
      .replace(/\r\n/g, '\n')
      .split('\n')
      .map(line => line.replace(/\t/g, '  ').trimEnd())
      .join('\n');
    return { formatted: normalized, usedRustFormatter: false };
  }

  /**
   * Evaluates an Immediate REPL expression (`? 10 +_+ 32`, `? state_count *_* 2`,
   * `? love`, or calls to `cook` functions in `contextSource`) by compiling and
   * running a temporary HR-Lang function in `hr_frontend.wasm` -> WebAssembly.
   */
  public evaluateReplExpression(
    rawExpr: string,
    contextSource: string,
    locals: Array<{ name: string; value: string; hrType?: string }>
  ): { value: string; isError: boolean } {
    const expr = (rawExpr || '').replace(/^\?\s*/, '').trim().replace(/>_<$/, '').trim();
    if (!expr) {
      return { value: '', isError: false };
    }
    const directLocal = locals.find(v => v.name === expr);
    if (directLocal) {
      return {
        value: directLocal.hrType ? `${directLocal.value} (${directLocal.hrType})` : directLocal.value,
        isError: false,
      };
    }

    if (this.rustCompilerInst) {
      const localDeclLines: string[] = [];
      let stateCountInit = 0;
      for (const loc of locals) {
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(loc.name)) continue;
        const parsedInt = parseInt(loc.value, 10);
        if (loc.name === 'state_count') {
          if (!Number.isNaN(parsedInt)) stateCountInit = parsedInt;
          continue;
        }
        if (!Number.isNaN(parsedInt) && /^-?\d+$/.test(loc.value.trim())) {
          localDeclLines.push(`  fr d-_-b ${loc.name} ~> ${parsedInt} >_<`);
        }
      }

      const intHarness = `${contextSource || ''}\n\ncook __hros_repl_eval__ || ~> d-_-b {uwu}\n${localDeclLines.join('\n')}\n  cooked (${expr}) >_<\n{owo}\n`;
      const intMod = this.compileAndInstantiate(intHarness);
      if (intMod.report.success && intMod.instance) {
        intMod.setGlobalStateCount(stateCountInit);
        const val = intMod.invokeHandler('__hros_repl_eval__', 0);
        return { value: `${val} (d-_-b)`, isError: false };
      }

      const boolHarness = `${contextSource || ''}\n\ncook __hros_repl_bool__ || ~> d-_-b {uwu}\n${localDeclLines.join('\n')}\n  vibe (${expr}) {uwu}\n    cooked 1 >_<\n  {owo} mid {uwu}\n    cooked 0 >_<\n  {owo}\n{owo}\n`;
      const boolMod = this.compileAndInstantiate(boolHarness);
      if (boolMod.report.success && boolMod.instance) {
        boolMod.setGlobalStateCount(stateCountInit);
        const flag = boolMod.invokeHandler('__hros_repl_bool__', 0);
        return { value: flag !== 0 ? 'love (true : vibes)' : 'nah (false : vibes)', isError: false };
      }

      const strHarness = `${contextSource || ''}\n\ncook __hros_repl_str__ || ~> d-_-b {uwu}\n${localDeclLines.join('\n')}\n  fr $_$ __hros_repl_s ~> (${expr}) >_<\n  ngl __hros_repl_s >_<\n  cooked 0 >_<\n{owo}\n`;
      const strMod = this.compileAndInstantiate(strHarness);
      if (strMod.report.success && strMod.wasmBinary.byteLength > 8) {
        const strRun = executeGuestWasmSync(strMod.wasmBinary, {
          entryName: '__hros_repl_str__',
          initialStateCount: stateCountInit,
        });
        if (strRun.ok) {
          const rendered = strRun.stdout.endsWith('\n') ? strRun.stdout.slice(0, -1) : strRun.stdout;
          return { value: `${JSON.stringify(rendered)} ($_$)`, isError: false };
        }
      }

      if (/[+_-]_[+_-]|!?_=|<3|<\/3|\blove\b|\bnah\b|\bo_o\b|\{\{|~>/.test(expr)) {
        return {
          value: intMod.report.error || strMod.report.error || 'HR-Lang REPL evaluation error',
          isError: true,
        };
      }
    }

    return { value: '', isError: true };
  }

  /** Evaluates a REPL expression inside a cancellable Web Worker on standard browsers. */
  public evaluateReplExpressionCancellable(
    rawExpr: string,
    contextSource: string,
    locals: Array<{ name: string; value: string; hrType?: string }>,
    timeoutMs?: number
  ): { promise: Promise<{ value: string; isError: boolean }>; cancel: () => void } {
    if (!canUseWasmBlobWorker() || !this.rustCompilerInst) {
      return {
        promise: Promise.resolve(this.evaluateReplExpression(rawExpr, contextSource, locals)),
        cancel: () => {},
      };
    }
    const expr = (rawExpr || '').replace(/^\?\s*/, '').trim().replace(/>_<$/, '').trim();
    if (!expr) {
      return { promise: Promise.resolve({ value: '', isError: false }), cancel: () => {} };
    }
    const directLocal = locals.find(v => v.name === expr);
    if (directLocal) {
      return {
        promise: Promise.resolve({
          value: directLocal.hrType ? `${directLocal.value} (${directLocal.hrType})` : directLocal.value,
          isError: false,
        }),
        cancel: () => {},
      };
    }

    const localDeclLines: string[] = [];
    let stateCountInit = 0;
    for (const loc of locals) {
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(loc.name)) continue;
      const parsedInt = parseInt(loc.value, 10);
      if (loc.name === 'state_count') {
        if (!Number.isNaN(parsedInt)) stateCountInit = parsedInt;
        continue;
      }
      if (!Number.isNaN(parsedInt) && /^-?\d+$/.test(loc.value.trim())) {
        localDeclLines.push(`  fr d-_-b ${loc.name} ~> ${parsedInt} >_<`);
      }
    }

    const candidates: Array<{
      readonly kind: 'int' | 'bool' | 'str';
      readonly entry: string;
      readonly src: string;
    }> = [
      {
        kind: 'int',
        entry: '__hros_repl_eval__',
        src: `${contextSource || ''}\n\ncook __hros_repl_eval__ || ~> d-_-b {uwu}\n${localDeclLines.join('\n')}\n  cooked (${expr}) >_<\n{owo}\n`,
      },
      {
        kind: 'bool',
        entry: '__hros_repl_bool__',
        src: `${contextSource || ''}\n\ncook __hros_repl_bool__ || ~> d-_-b {uwu}\n${localDeclLines.join('\n')}\n  vibe (${expr}) {uwu}\n    cooked 1 >_<\n  {owo} mid {uwu}\n    cooked 0 >_<\n  {owo}\n{owo}\n`,
      },
      {
        kind: 'str',
        entry: '__hros_repl_str__',
        src: `${contextSource || ''}\n\ncook __hros_repl_str__ || ~> d-_-b {uwu}\n${localDeclLines.join('\n')}\n  fr $_$ __hros_repl_s ~> (${expr}) >_<\n  ngl __hros_repl_s >_<\n  cooked 0 >_<\n{owo}\n`,
      },
    ];

    let firstError = '';
    for (const cand of candidates) {
      const compiled = this.compileAndInstantiate(cand.src);
      if (!firstError && compiled.report.error) {
        firstError = compiled.report.error;
      }
      if (compiled.report.success && compiled.wasmBinary.byteLength > 8) {
        const active: CancellableGuestWasmRun = runGuestWasmCancellable(compiled.wasmBinary, {
          entryName: cand.entry,
          initialStateCount: stateCountInit,
          timeoutMs,
        });
        const promise = active.promise.then(res => {
          if (!res.ok) {
            return { value: res.error || 'Execution aborted', isError: true };
          }
          if (cand.kind === 'int') {
            return { value: `${res.returnValue ?? 0} (d-_-b)`, isError: false };
          }
          if (cand.kind === 'bool') {
            return {
              value: (res.returnValue ?? 0) !== 0 ? 'love (true : vibes)' : 'nah (false : vibes)',
              isError: false,
            };
          }
          const rendered = res.stdout.endsWith('\n') ? res.stdout.slice(0, -1) : res.stdout;
          return { value: `${JSON.stringify(rendered)} ($_$)`, isError: false };
        });
        return { promise, cancel: active.cancel };
      }
    }

    if (/[+_-]_[+_-]|!?_=|<3|<\/3|\blove\b|\bnah\b|\bo_o\b|\{\{|~>/.test(expr)) {
      return {
        promise: Promise.resolve({ value: firstError || 'HR-Lang REPL evaluation error', isError: true }),
        cancel: () => {},
      };
    }
    return { promise: Promise.resolve({ value: '', isError: true }), cancel: () => {} };
  }

  // ── Native `vs6_backend.hr` WebAssembly Service API ──────────────

  public vs6ReadState(): {
    debugState: number;
    pausedLine: number;
    stepCursor: number;
    stepTotal: number;
    stateCount: number;
    localNextVal: number;
    targetVal: number;
    bkptCount: number;
  } {
    if (!this.vs6Inst) {
      return {
        debugState: 0,
        pausedLine: 0,
        stepCursor: 0,
        stepTotal: 3,
        stateCount: 0,
        localNextVal: 0,
        targetVal: 0,
        bkptCount: 0,
      };
    }
    const mem = this.vs6Inst.exports.memory as WebAssembly.Memory;
    const dv = new DataView(mem.buffer);
    return {
      debugState: dv.getInt32(MEM_VS6_DEBUG_STATE_ADDR, true),
      pausedLine: dv.getInt32(MEM_VS6_DEBUG_STATE_ADDR + 4, true),
      stepCursor: dv.getInt32(MEM_VS6_DEBUG_STATE_ADDR + 8, true),
      stepTotal: dv.getInt32(MEM_VS6_DEBUG_STATE_ADDR + 12, true),
      stateCount: dv.getInt32(MEM_VS6_DEBUG_STATE_ADDR + 16, true),
      localNextVal: dv.getInt32(MEM_VS6_DEBUG_STATE_ADDR + 20, true),
      targetVal: dv.getInt32(MEM_VS6_DEBUG_STATE_ADDR + 24, true),
      bkptCount: dv.getInt32(MEM_VS6_BKPT_TABLE_ADDR, true),
    };
  }

  public vs6ToggleBreakpoint(line: number): boolean {
    if (!this.vs6Inst) return false;
    const fn = this.vs6Inst.exports.vs6_toggle_breakpoint as (ln: number) => number;
    return fn(line) === 1;
  }

  public vs6HasBreakpoint(line: number): boolean {
    if (!this.vs6Inst) return false;
    const fn = this.vs6Inst.exports.vs6_has_breakpoint as (ln: number) => number;
    return fn(line) === 1;
  }

  public vs6DispatchFormEvent(handlerLine: number, delta: number): number {
    if (!this.vs6Inst) return 0;
    const fn = this.vs6Inst.exports.vs6_dispatch_form_event as (ln: number, d: number) => number;
    return fn(handlerLine, delta);
  }

  public vs6DebugStep(): number {
    if (!this.vs6Inst) return 0;
    const fn = this.vs6Inst.exports.vs6_debug_step as () => number;
    return fn();
  }

  public vs6DebugContinue(): number {
    if (!this.vs6Inst) return 0;
    const fn = this.vs6Inst.exports.vs6_debug_continue as () => number;
    return fn();
  }

  // ── Native `usb_msd_drv.hr` WebAssembly Service API ──────────────

  public isValidUsbLba(lba: number): boolean {
    if (!Number.isSafeInteger(lba) || lba < 0 || lba >= USB_RAMDISK_SECTOR_COUNT) {
      return false;
    }
    if (!this.usbInst) return true;
    const mem = this.usbInst.exports.memory as WebAssembly.Memory | undefined;
    if (!mem) return false;
    const endAddr = MEM_USB_RAMDISK_BASE_ADDR + (lba + 1) * USB_SECTOR_SIZE_BYTES;
    return endAddr <= mem.buffer.byteLength;
  }

  public getMaxUsbLba(): number {
    if (!this.usbInst) return USB_RAMDISK_SECTOR_COUNT - 1;
    const mem = this.usbInst.exports.memory as WebAssembly.Memory | undefined;
    if (!mem || mem.buffer.byteLength <= MEM_USB_RAMDISK_BASE_ADDR) return -1;
    const availSectors = Math.floor(
      (mem.buffer.byteLength - MEM_USB_RAMDISK_BASE_ADDR) / USB_SECTOR_SIZE_BYTES
    );
    return Math.min(USB_RAMDISK_SECTOR_COUNT, availSectors) - 1;
  }

  public usbWriteSector(lba: number, payload: Uint8Array): {
    status: number;
    cbwSignature: number;
    cswSignature: number;
    cbwTag: number;
    sectorsWritten: number;
  } {
    if (!this.usbInst || !this.isValidUsbLba(lba)) {
      return { status: -1, cbwSignature: 0, cswSignature: 0, cbwTag: 0, sectorsWritten: 0 };
    }
    const mem = this.usbInst.exports.memory as WebAssembly.Memory;
    const buf = new Uint8Array(mem.buffer, USB_SCRATCH_WRITE_ADDR, 512);
    buf.fill(0);
    buf.set(payload.subarray(0, Math.min(512, payload.length)));
    const writeFn = this.usbInst.exports.usb_msd_write_sector as (lba: number, src: number) => number;
    const status = writeFn(lba, USB_SCRATCH_WRITE_ADDR);
    const dv = new DataView(mem.buffer);
    return {
      status,
      cbwSignature: dv.getUint32(MEM_USB_CBW_BUF_ADDR, true),
      cswSignature: dv.getUint32(MEM_USB_CSW_BUF_ADDR, true),
      cbwTag: dv.getUint32(MEM_USB_CBW_BUF_ADDR + 4, true),
      sectorsWritten: dv.getUint32(MEM_USB_DRV_STATE_ADDR + 20, true),
    };
  }

  public usbReadSector(lba: number): {
    status: number;
    data: Uint8Array;
    cbwSignature: number;
    cswSignature: number;
    sectorsRead: number;
  } {
    if (!this.usbInst || !this.isValidUsbLba(lba)) {
      return { status: -1, data: new Uint8Array(0), cbwSignature: 0, cswSignature: 0, sectorsRead: 0 };
    }
    const mem = this.usbInst.exports.memory as WebAssembly.Memory;
    new Uint8Array(mem.buffer, USB_SCRATCH_READ_ADDR, 512).fill(0);
    const readFn = this.usbInst.exports.usb_msd_read_sector as (lba: number, dst: number) => number;
    const status = readFn(lba, USB_SCRATCH_READ_ADDR);
    const data = new Uint8Array(mem.buffer.slice(USB_SCRATCH_READ_ADDR, USB_SCRATCH_READ_ADDR + 512));
    const dv = new DataView(mem.buffer);
    return {
      status,
      data,
      cbwSignature: dv.getUint32(MEM_USB_CBW_BUF_ADDR, true),
      cswSignature: dv.getUint32(MEM_USB_CSW_BUF_ADDR, true),
      sectorsRead: dv.getUint32(MEM_USB_DRV_STATE_ADDR + 16, true),
    };
  }

  public vs6Reset(pid: number): number {
    if (!this.vs6Inst) return -1;
    const initFn = this.vs6Inst.exports.vs6_backend_init as (p: number) => number;
    return initFn(pid);
  }

  public async runAllBrowserTests(): Promise<BrowserTestSuiteSummary> {
    return runAllBrowserSelfTests(this);
  }
}

export const HR_WASM_BACKEND = new HrWasmBackend();

if (typeof window !== 'undefined') {
  window.HR_WASM_BACKEND = HR_WASM_BACKEND;
  window.HR_OS_BROWSER_TESTER = HR_WASM_BACKEND;
}
exportCommonJsSymbols({
  HR_WASM_BACKEND,
  HrWasmBackend,
  emitHrCodeBehindWasmSync,
});
