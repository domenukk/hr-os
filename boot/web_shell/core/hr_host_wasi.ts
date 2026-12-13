/**
 * HR-OS Host SDK — WASI Preview 1 Runner & System Descriptor Helpers
 * ==================================================================
 * Extracted from `hr_host_sdk.ts` to keep all Web Shell modules concise (< 950 lines).
 */

import { ExfatCacheStats, HrSystemInfo, KernelTelemetrySnapshot, VfsNode, WasiErrno, WasiExecResult, WasiFd, formatUnknownError, getHostGlobals } from './types';
import { isStandardRgbBrowser } from './surface';

export class WasiExitSignal extends Error {
  public readonly exitCode: number;
  constructor(code: number) {
    const normalized = code | 0;
    super(`[WASI] proc_exit called with code ${normalized}`);
    this.name = 'WasiExitSignal';
    this.exitCode = normalized;
  }
}

export const MAX_WASI_IO_TOTAL_BYTES = Number.MAX_SAFE_INTEGER;
const WASI_IOVEC_BYTE_SIZE = 8;
const WASI_PTR_BYTE_SIZE = 4;
const WASI_WHENCE_SET = 0;
const WASI_WHENCE_CUR = 1;
const WASI_WHENCE_END = 2;

export interface ValidatedWasiIovec {
  ptr: number;
  len: number;
}

export type WasiIovecValidationResult =
  | { ok: true; iovecs: ValidatedWasiIovec[]; totalLen: number }
  | { ok: false; errno: number };

export function isWasmRangeInBounds(memory: WebAssembly.Memory, rawPtr: number, rawLen: number): boolean {
  if (!Number.isFinite(rawPtr) || !Number.isFinite(rawLen) || rawPtr < 0 || rawLen < 0) {
    // Allow signed i32 Wasm arguments normalized as uint32 below, reject NaN/Infinity
    if (!Number.isFinite(rawPtr) || !Number.isFinite(rawLen)) return false;
  }
  const ptr = rawPtr >>> 0;
  const len = rawLen >>> 0;
  const total = memory.buffer.byteLength;
  return ptr <= total && len <= total - ptr;
}

export function isWasmArrayInBounds(
  memory: WebAssembly.Memory,
  rawPtr: number,
  rawCount: number,
  elemSize: number
): boolean {
  const ptr = rawPtr >>> 0;
  const count = rawCount >>> 0;
  const total = memory.buffer.byteLength;
  if (ptr > total || elemSize <= 0) return false;
  const maxElems = Math.floor((total - ptr) / elemSize);
  return count <= maxElems;
}

export function validateWasiIovecs(
  memory: WebAssembly.Memory,
  rawIovsPtr: number,
  rawIovsLen: number,
  maxTotalBytes: number = MAX_WASI_IO_TOTAL_BYTES
): WasiIovecValidationResult {
  const iovsPtr = rawIovsPtr >>> 0;
  const iovsLen = rawIovsLen >>> 0;
  if (!isWasmArrayInBounds(memory, iovsPtr, iovsLen, WASI_IOVEC_BYTE_SIZE)) {
    return { ok: false, errno: WasiErrno.EFAULT };
  }
  const view = new DataView(memory.buffer);
  const iovecs: ValidatedWasiIovec[] = [];
  let totalLen = 0;
  for (let i = 0; i < iovsLen; i++) {
    const entryOff = iovsPtr + i * WASI_IOVEC_BYTE_SIZE;
    const ptr = view.getUint32(entryOff, true);
    const len = view.getUint32(entryOff + 4, true);
    if (!isWasmRangeInBounds(memory, ptr, len)) {
      return { ok: false, errno: WasiErrno.EFAULT };
    }
    if (len > maxTotalBytes - totalLen) {
      return { ok: false, errno: WasiErrno.EINVAL };
    }
    totalLen += len;
    iovecs.push({ ptr, len });
  }
  return { ok: true, iovecs, totalLen };
}

export function fillCsprngBytes(target: Uint8Array): void {
  if (target.byteLength === 0) return;
  const maxChunk = 65536;
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    if (target.buffer instanceof ArrayBuffer) {
      const directView = new Uint8Array(target.buffer, target.byteOffset, target.byteLength);
      for (let off = 0; off < directView.byteLength; off += maxChunk) {
        crypto.getRandomValues(directView.subarray(off, Math.min(directView.byteLength, off + maxChunk)));
      }
    } else {
      const scratch = new Uint8Array(Math.min(target.byteLength, maxChunk));
      for (let off = 0; off < target.byteLength; off += maxChunk) {
        const len = Math.min(target.byteLength - off, maxChunk);
        const chunk = scratch.subarray(0, len);
        crypto.getRandomValues(chunk);
        target.set(chunk, off);
      }
    }
    return;
  }
  const hostReq = getHostGlobals().require as unknown as ((mod: string) => { randomFillSync?: (b: Uint8Array) => void }) | undefined;
  if (typeof hostReq === 'function') {
    const nodeCrypto = hostReq('crypto');
    if (nodeCrypto && typeof nodeCrypto.randomFillSync === 'function') {
      nodeCrypto.randomFillSync(target);
      return;
    }
  }
  throw new Error('CSPRNG unavailable in WASI host environment');
}

export interface PipeIoHooks {
  onFdWrite: (fd: number, data: Uint8Array) => void;
  tryFdReadPipe: (fd: number, memory: WebAssembly.Memory, iovsPtr: number, iovsLen: number, nreadPtr: number) => number | null;
}

export async function runWasiPreview1Bytecode(
  bytecode: Uint8Array,
  args: string[],
  env: Record<string, string>,
  hooks: PipeIoHooks
): Promise<{ result: WasiExecResult; durationMs: number }> {
  const startTime = performance.now();
  let stdout = '';
  let stderr = '';
  let exitCode = 0;
  let memory: WebAssembly.Memory | null = null;

  const encoder = new TextEncoder();
  const encodedArgs: Uint8Array[] = args.map(a => encoder.encode(`${a}\0`));
  const totalArgsByteLen = encodedArgs.reduce((acc, b) => acc + b.byteLength, 0);
  const encodedEnv: Uint8Array[] = Object.entries(env).map(([k, v]) => encoder.encode(`${k}=${v}\0`));
  const totalEnvByteLen = encodedEnv.reduce((acc, b) => acc + b.byteLength, 0);

  const fdOffsets = new Map<number, bigint>();

  const readIovs = (rawIovsPtr: number, rawIovsLen: number): { data: Uint8Array } | { errno: number } => {
    if (!memory) return { errno: WasiErrno.EINVAL };
    const checked = validateWasiIovecs(memory, rawIovsPtr, rawIovsLen, MAX_WASI_IO_TOTAL_BYTES);
    if (!checked.ok) return { errno: checked.errno };
    const out = new Uint8Array(checked.totalLen);
    let offset = 0;
    for (const iov of checked.iovecs) {
      if (iov.len > 0) {
        out.set(new Uint8Array(memory.buffer, iov.ptr, iov.len), offset);
        offset += iov.len;
      }
    }
    return { data: out };
  };

  const wasiImports = {
    wasi_snapshot_preview1: {
      fd_write: (fd: number, iovsPtr: number, iovsLen: number, nwrittenPtr: number): number => {
        if (!memory) return WasiErrno.EINVAL;
        const uNwritten = nwrittenPtr >>> 0;
        if (!isWasmRangeInBounds(memory, uNwritten, 4)) {
          return WasiErrno.EFAULT;
        }
        const readRes = readIovs(iovsPtr, iovsLen);
        if ('errno' in readRes) return readRes.errno;
        const data = readRes.data;
        hooks.onFdWrite(fd, data);
        const str = new TextDecoder().decode(data);
        if (fd === 1) {
          stdout += str;
        } else if (fd === 2) {
          stderr += str;
        }
        const prevOff = fdOffsets.get(fd) ?? BigInt(0);
        fdOffsets.set(fd, prevOff + BigInt(data.byteLength));
        new DataView(memory.buffer).setUint32(uNwritten, data.byteLength, true);
        return WasiErrno.ESUCCESS;
      },

      fd_read: (fd: number, iovsPtr: number, iovsLen: number, nreadPtr: number): number => {
        if (!memory) return WasiErrno.EINVAL;
        const uIovsPtr = iovsPtr >>> 0;
        const uIovsLen = iovsLen >>> 0;
        const uNread = nreadPtr >>> 0;
        if (!isWasmRangeInBounds(memory, uNread, 4)) {
          return WasiErrno.EFAULT;
        }
        const checked = validateWasiIovecs(memory, uIovsPtr, uIovsLen, MAX_WASI_IO_TOTAL_BYTES);
        if (!checked.ok) {
          return checked.errno;
        }
        const pipeStatus = hooks.tryFdReadPipe(fd, memory, uIovsPtr, uIovsLen, uNread);
        if (pipeStatus !== null) {
          if (pipeStatus === WasiErrno.ESUCCESS) {
            const bytesRead = new DataView(memory.buffer).getUint32(uNread, true);
            const prevOff = fdOffsets.get(fd) ?? BigInt(0);
            fdOffsets.set(fd, prevOff + BigInt(bytesRead));
          }
          return pipeStatus;
        }
        new DataView(memory.buffer).setUint32(uNread, 0, true);
        return WasiErrno.ESUCCESS;
      },

      fd_close: (fd: number): number => {
        fdOffsets.delete(fd);
        return WasiErrno.ESUCCESS;
      },

      fd_seek: (fd: number, offset: bigint, whence: number, newOffsetPtr: number): number => {
        if (!memory) return WasiErrno.EINVAL;
        const uNewOff = newOffsetPtr >>> 0;
        if (!isWasmRangeInBounds(memory, uNewOff, 8)) return WasiErrno.EFAULT;
        const delta = typeof offset === 'bigint' ? offset : BigInt(Math.trunc(Number(offset)));
        const curOff = fdOffsets.get(fd) ?? BigInt(0);
        let nextOff: bigint;
        if (whence === WASI_WHENCE_SET) {
          nextOff = delta;
        } else if (whence === WASI_WHENCE_CUR || whence === WASI_WHENCE_END) {
          nextOff = curOff + delta;
        } else {
          return WasiErrno.EINVAL;
        }
        if (nextOff < BigInt(0)) {
          return WasiErrno.EINVAL;
        }
        fdOffsets.set(fd, nextOff);
        new DataView(memory.buffer).setBigUint64(uNewOff, nextOff, true);
        return WasiErrno.ESUCCESS;
      },

      proc_exit: (rval: number): void => {
        throw new WasiExitSignal(rval);
      },

      environ_sizes_get: (countPtr: number, bufSizePtr: number): number => {
        if (!memory) return WasiErrno.EINVAL;
        const uCountPtr = countPtr >>> 0;
        const uBufSizePtr = bufSizePtr >>> 0;
        if (!isWasmRangeInBounds(memory, uCountPtr, 4) || !isWasmRangeInBounds(memory, uBufSizePtr, 4)) {
          return WasiErrno.EFAULT;
        }
        const view = new DataView(memory.buffer);
        view.setUint32(uCountPtr, encodedEnv.length, true);
        view.setUint32(uBufSizePtr, totalEnvByteLen, true);
        return WasiErrno.ESUCCESS;
      },

      environ_get: (environPtr: number, environBufPtr: number): number => {
        if (!memory) return WasiErrno.EINVAL;
        const uEnvPtr = environPtr >>> 0;
        const uEnvBufPtr = environBufPtr >>> 0;
        if (
          !isWasmArrayInBounds(memory, uEnvPtr, encodedEnv.length, WASI_PTR_BYTE_SIZE) ||
          !isWasmRangeInBounds(memory, uEnvBufPtr, totalEnvByteLen)
        ) {
          return WasiErrno.EFAULT;
        }
        const view = new DataView(memory.buffer);
        const buf = new Uint8Array(memory.buffer);
        let currentBufOffset = uEnvBufPtr;

        for (let i = 0; i < encodedEnv.length; i++) {
          view.setUint32(uEnvPtr + i * 4, currentBufOffset, true);
          const bytes = encodedEnv[i];
          buf.set(bytes, currentBufOffset);
          currentBufOffset += bytes.byteLength;
        }
        return WasiErrno.ESUCCESS;
      },

      args_sizes_get: (argcPtr: number, argvBufSizePtr: number): number => {
        if (!memory) return WasiErrno.EINVAL;
        const uArgcPtr = argcPtr >>> 0;
        const uArgvBufSizePtr = argvBufSizePtr >>> 0;
        if (!isWasmRangeInBounds(memory, uArgcPtr, 4) || !isWasmRangeInBounds(memory, uArgvBufSizePtr, 4)) {
          return WasiErrno.EFAULT;
        }
        const view = new DataView(memory.buffer);
        view.setUint32(uArgcPtr, encodedArgs.length, true);
        view.setUint32(uArgvBufSizePtr, totalArgsByteLen, true);
        return WasiErrno.ESUCCESS;
      },

      args_get: (argvPtr: number, argvBufPtr: number): number => {
        if (!memory) return WasiErrno.EINVAL;
        const uArgvPtr = argvPtr >>> 0;
        const uArgvBufPtr = argvBufPtr >>> 0;
        if (
          !isWasmArrayInBounds(memory, uArgvPtr, encodedArgs.length, WASI_PTR_BYTE_SIZE) ||
          !isWasmRangeInBounds(memory, uArgvBufPtr, totalArgsByteLen)
        ) {
          return WasiErrno.EFAULT;
        }
        const view = new DataView(memory.buffer);
        const buf = new Uint8Array(memory.buffer);
        let currentOffset = uArgvBufPtr;

        for (let i = 0; i < encodedArgs.length; i++) {
          view.setUint32(uArgvPtr + i * 4, currentOffset, true);
          const bytes = encodedArgs[i];
          buf.set(bytes, currentOffset);
          currentOffset += bytes.byteLength;
        }
        return WasiErrno.ESUCCESS;
      },

      clock_time_get: (_clockId: number, _precision: bigint, timePtr: number): number => {
        if (!memory) return WasiErrno.EINVAL;
        const uTimePtr = timePtr >>> 0;
        if (!isWasmRangeInBounds(memory, uTimePtr, 8)) return WasiErrno.EFAULT;
        const nowNanos = BigInt(Date.now()) * BigInt(1_000_000);
        new DataView(memory.buffer).setBigUint64(uTimePtr, nowNanos, true);
        return WasiErrno.ESUCCESS;
      },

      random_get: (bufPtr: number, bufLen: number): number => {
        if (!memory) return WasiErrno.EINVAL;
        const uPtr = bufPtr >>> 0;
        const uLen = bufLen >>> 0;
        if (uLen > MAX_WASI_IO_TOTAL_BYTES) return WasiErrno.EINVAL;
        if (!isWasmRangeInBounds(memory, uPtr, uLen)) return WasiErrno.EFAULT;
        const buf = new Uint8Array(memory.buffer, uPtr, uLen);
        fillCsprngBytes(buf);
        return WasiErrno.ESUCCESS;
      },

      sched_yield: (): number => WasiErrno.ESUCCESS,
    },
  };

  try {
    const module = await WebAssembly.compile(bytecode as unknown as BufferSource);
    const decoder = new TextDecoder('utf-8');
    const emitHostLine = (line: string): void => {
      const text = `${line}\n`;
      hooks.onFdWrite(1, encoder.encode(text));
      stdout += text;
    };
    const readHostUtf8 = (rawPtr: number, rawLen: number): string => {
      if (!memory) return '';
      const ptr = rawPtr >>> 0;
      const len = rawLen >>> 0;
      if (len === 0 || !isWasmRangeInBounds(memory, ptr, len)) return '';
      return decoder.decode(new Uint8Array(memory.buffer, ptr, len));
    };
    const envImports: Record<string, WebAssembly.ImportValue> = {
      hr_print_i32: (val: number): void => emitHostLine(String(val | 0)),
      hr_print_str: (ptr: number, len: number): void => emitHostLine(readHostUtf8(ptr, len)),
      ui_set_text: (idPtr: number, idLen: number, val: number): void =>
        emitHostLine(`[UI] #${readHostUtf8(idPtr, idLen)} = ${val | 0}`),
      ui_notify: (msgPtr: number, msgLen: number): void =>
        emitHostLine(`[NOTIFY] ${readHostUtf8(msgPtr, msgLen)}`),
      vfs_sync: (pathPtr: number, pathLen: number, val: number): void =>
        emitHostLine(`[VFS] ${readHostUtf8(pathPtr, pathLen)} = ${val | 0}`),
      port_get_cap: (): number => 1,
      port_lookup_cap_for_pid: (): number => 1,
      proc_get_port: (): number => 1,
      syscall_current_pid: (): number => 4,
      userslice_check_read: (): number => 1,
      userslice_check_write: (): number => 1,
    };
    if (typeof WebAssembly.Module.imports === 'function') {
      for (const imp of WebAssembly.Module.imports(module)) {
        if (imp.module === 'env' && imp.kind === 'function' && !(imp.name in envImports)) {
          envImports[imp.name] = (): number => 0;
        }
      }
    }
    const instance = await WebAssembly.instantiate(module, {
      ...wasiImports,
      env: envImports,
    });
    memory = instance.exports.memory as WebAssembly.Memory;

    const startFunc = (instance.exports._start || instance.exports.main) as (() => unknown) | undefined;
    if (typeof startFunc === 'function') {
      try {
        const ret = startFunc();
        if (typeof ret === 'number' && instance.exports.main === startFunc) {
          exitCode = ret | 0;
        }
      } catch (e: unknown) {
        if (e instanceof WasiExitSignal) {
          exitCode = e.exitCode;
        } else {
          const msg = e instanceof Error ? e.message : String(e);
          stderr += `\nRuntime error: ${msg}`;
          exitCode = -1;
        }
      }
    } else {
      stdout += '[WASI] Module loaded successfully. No _start or main entry point.\n';
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    stderr += `WASM instantiation failed: ${msg}`;
    exitCode = -1;
  }

  const durationMs = parseFloat((performance.now() - startTime).toFixed(2));
  return {
    result: { exitCode, stdout, stderr, durationMs },
    durationMs,
  };
}

export function buildHostSystemInfo(
  t: KernelTelemetrySnapshot | null,
  bcache: ExfatCacheStats,
  volMetrics: { filesystem: string; usedBytes: number },
  homeEntries: VfsNode[]
): HrSystemInfo {
  const width = t?.fb_width || (typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 0);
  const height = t?.fb_height || (typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 0);
  const bpp = t?.fb_bpp || (typeof window !== 'undefined' && window.screen?.colorDepth ? window.screen.colorDepth : 0);
  const navCores = (typeof navigator !== 'undefined' && navigator.hardwareConcurrency) ? navigator.hardwareConcurrency : 1;
  const homeDirs = homeEntries.filter(e => e.type === 'dir');
  const rawUser = t?.username || (homeDirs.length > 0 ? homeDirs[0].name : 'CosmoPilot');
  const detectedUser = (!rawUser || rawUser !== 'CosmoPilot')
    ? 'CosmoPilot'
    : rawUser;
  const rawHost = t?.hostname || (typeof window !== 'undefined' && window.location?.hostname ? window.location.hostname : 'hros-workstation');
  const detectedHost = (!rawHost || rawHost === '127.0.0.1' || rawHost === 'localhost' || rawHost.includes('.') || !rawHost.toLowerCase().startsWith('hros'))
    ? 'hros-workstation'
    : rawHost;
  const pageSize = t?.page_size || (bcache.slotsTotal * 32);
  const vramMb = Math.max(1, Math.ceil((width * height * (bpp / 8) * 2) / (1024 * 1024)));
  const resMode = `${width}x${height} (${bpp}-bit)`;
  const rawPlat = (typeof navigator !== 'undefined' && navigator.platform) ? navigator.platform : 'x86_64';
  const isArm64 = /aarch64|arm64/i.test(rawPlat) || (typeof navigator !== 'undefined' && /aarch64|arm64/i.test(navigator.userAgent || ''));
  const uaPlatform = isArm64 ? 'aarch64' : (!rawPlat || /^linux/i.test(rawPlat)) ? 'x86_64' : rawPlat;
  const rawVendor = (typeof navigator !== 'undefined' && navigator.vendor) ? navigator.vendor : '';
  const uaVendor = (!rawVendor || /^linux/i.test(rawVendor)) ? (isArm64 ? 'ARM Ltd.' : 'GenuineIntel') : rawVendor;

  const runtimeFeatures: string[] = [];
  if (typeof WebAssembly !== 'undefined') runtimeFeatures.push('WASM');
  if (typeof SharedArrayBuffer !== 'undefined') runtimeFeatures.push('SHARED_MEM');
  if (typeof BigInt !== 'undefined') runtimeFeatures.push('BIGINT64');
  if (typeof performance !== 'undefined') runtimeFeatures.push('HR_TIMER');

  const resolvedArch = t?.arch || uaPlatform;
  const isArmArch = /aarch64|arm64/i.test(resolvedArch);
  const resolvedVendor = (!rawVendor || /^linux/i.test(rawVendor)) ? (isArmArch ? 'ARM Ltd.' : 'GenuineIntel') : rawVendor;
  const rawVer = t?.os_version || '';
  const verMatch = rawVer.match(/^(\d+\.\d+(?:\.\d+)?)/);
  const cleanOsVersion = !rawVer
    ? '6.0.2600 (Bare-Metal)'
    : (verMatch ? `${verMatch[1]}-hros-${resolvedArch}` : rawVer);
  const rawEdition = t?.os_edition || '';
  const cleanOsEdition = (!rawEdition || rawEdition.startsWith('#'))
    ? `SMP PREEMPT_DYNAMIC ${resolvedArch} Microkernel`
    : rawEdition;

  return {
    osName: t?.os_name || 'HR-OS Cosmic Edition',
    osVersion: cleanOsVersion,
    osEdition: cleanOsEdition,
    buildNumber: t ? `2.0.${Math.max(100, t.alloc_calls % 10000)}` : '2.0.100',
    arch: resolvedArch,
    cpuModel: t?.cpu_model || `${resolvedArch} SMP Processor (${navCores}-Core ${isArmArch ? 'NEON' : 'AVX2'})`,
    cpuVendor: t?.cpu_vendor || resolvedVendor || uaVendor,
    cpuCores: t?.cpu_cores || navCores,
    cpuFeatures: (t?.cpu_features && t.cpu_features.length > 0) ? t.cpu_features : runtimeFeatures,
    pageSize,
    vramBase: `${vramMb} MB (${resMode})`,
    vramSizeMb: vramMb,
    activeResolution: resMode,
    colorDepth: `${bpp}-bit`,
    graphicsSubsystem: `${width}x${height}x${bpp}bpp`,
    uiSubsystem: 'Cobalt Compositor',
    linearBlitter: `Stride ${width * Math.max(1, bpp / 8)} B/row`,
    vblankPort: `Ticks ${t?.ticks || 0}`,
    storageSubsystem: `${volMetrics.filesystem} (${volMetrics.usedBytes} B used, ${bcache.slotsValid}/${bcache.slotsTotal} cache slots)`,
    registeredUser: detectedUser,
    computerName: detectedHost,
  };
}

export const DEFAULT_GUEST_WASM_TIMEOUT_MS = 3000;

export interface GuestWasmUiUpdate {
  readonly id: string;
  readonly value: number;
}

export interface GuestWasmVfsSync {
  readonly path: string;
  readonly value: number;
}

export interface GuestWasmRunOptions {
  readonly entryName?: string;
  readonly callArgs?: readonly number[];
  readonly wasiArgs?: readonly string[];
  readonly initialStateCount?: number;
  readonly timeoutMs?: number;
}

export interface GuestWasmRunResult {
  readonly ok: boolean;
  readonly timedOut: boolean;
  readonly cancelled: boolean;
  readonly entryCalled: string | null;
  readonly returnValue: number | null;
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly uiUpdates: readonly GuestWasmUiUpdate[];
  readonly notifications: readonly string[];
  readonly vfsSyncs: readonly GuestWasmVfsSync[];
  readonly memoryPages: number;
  readonly memoryBytes: number;
  readonly exportNames: readonly string[];
  readonly durationMs: number;
  readonly error?: string;
}

export interface CancellableGuestWasmRun {
  readonly promise: Promise<GuestWasmRunResult>;
  readonly cancel: () => void;
}

export function canUseWasmBlobWorker(): boolean {
  return (
    typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser() &&
    typeof Worker === 'function' &&
    typeof Blob === 'function' &&
    typeof URL !== 'undefined' &&
    typeof URL.createObjectURL === 'function'
  );
}

/** Builds HR-Lang `env` host imports (plus dynamic stubs for any `jailbreak` externs). */
export function buildHrEnvImportNamespace(
  mod: WebAssembly.Module,
  getMem: () => WebAssembly.Memory | null,
  hooks: {
    onPrintI32: (val: number) => void;
    onPrintStr: (text: string) => void;
    onUiSetText: (id: string, val: number) => void;
    onUiNotify: (msg: string) => void;
    onVfsSync: (path: string, val: number) => void;
  }
): Record<string, WebAssembly.ImportValue> {
  const decoder = new TextDecoder('utf-8');
  const readUtf8 = (rawPtr: number, rawLen: number): string => {
    const mem = getMem();
    if (!mem) return '';
    const ptr = rawPtr >>> 0;
    const len = rawLen >>> 0;
    if (len === 0 || !isWasmRangeInBounds(mem, ptr, len)) return '';
    return decoder.decode(new Uint8Array(mem.buffer, ptr, len));
  };

  const envMap: Record<string, WebAssembly.ImportValue> = {
    hr_print_i32: (val: number): void => hooks.onPrintI32(val | 0),
    hr_print_str: (ptr: number, len: number): void => hooks.onPrintStr(readUtf8(ptr, len)),
    ui_set_text: (idPtr: number, idLen: number, val: number): void =>
      hooks.onUiSetText(readUtf8(idPtr, idLen), val | 0),
    ui_notify: (msgPtr: number, msgLen: number): void => hooks.onUiNotify(readUtf8(msgPtr, msgLen)),
    vfs_sync: (pathPtr: number, pathLen: number, val: number): void =>
      hooks.onVfsSync(readUtf8(pathPtr, pathLen), val | 0),
    hr_io_read_u8: (): number => 0,
    hr_io_read_u16: (): number => 0,
    hr_io_read_u32: (): number => 0,
    hr_io_write_u8: (): number => 0,
    hr_io_write_u16: (): number => 0,
    hr_io_write_u32: (): number => 0,
    hr_memory_read_u8: (): number => 0,
    hr_memory_read_u16: (): number => 0,
    hr_memory_read_u32: (): number => 0,
    hr_memory_read_i64: (): number => 0,
    hr_memory_write_u8: (): number => 0,
    hr_memory_write_u16: (): number => 0,
    hr_memory_write_u32: (): number => 0,
    hr_memory_write_i64: (): number => 0,
    irq_ack: (): number => 0,
    irq_attach: (): number => 0,
    port_get_cap: (): number => 1,
    port_lookup_cap_for_pid: (): number => 1,
    port_recv: (): number => 0,
    port_send: (): number => 0,
    proc_add_port: (): number => 0,
    proc_get_port: (): number => 1,
    sandbox_find_slot: (): number => 0,
    syscall_current_pid: (): number => 4,
    userslice_check_read: (): number => 1,
    userslice_check_write: (): number => 1,
  };

  if (typeof WebAssembly.Module.imports === 'function') {
    for (const imp of WebAssembly.Module.imports(mod)) {
      if (imp.module === 'env' && imp.kind === 'function' && !(imp.name in envMap)) {
        envMap[imp.name] = (): number => 0;
      }
    }
  }
  return envMap;
}

/** Synchronously executes a guest `.wasm` module with both `env` and WASI Preview 1 imports. */
export function executeGuestWasmSync(
  wasmBytes: Uint8Array,
  opts: GuestWasmRunOptions = {}
): GuestWasmRunResult {
  const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const stdoutChunks: string[] = [];
  const stderrChunks: string[] = [];
  const uiUpdates: GuestWasmUiUpdate[] = [];
  const notifications: string[] = [];
  const vfsSyncs: GuestWasmVfsSync[] = [];
  let exitCode = 0;
  let memory: WebAssembly.Memory | null = null;

  const appendOut = (target: string[], text: string): boolean => {
    target.push(text);
    return true;
  };

  try {
    const encoder = new TextEncoder();
    const decoder = new TextDecoder('utf-8');
    const encodedArgs = (opts.wasiArgs || ['guest.wasm'])
      .map(a => encoder.encode(`${String(a).replace(/\0/g, '')}\0`));
    const totalArgsBytes = encodedArgs.reduce((s, b) => s + b.byteLength, 0);

    const mod = new WebAssembly.Module(wasmBytes as BufferSource);
    const envImports = buildHrEnvImportNamespace(mod, () => memory, {
      onPrintI32: val => {
        appendOut(stdoutChunks, `${val}\n`);
      },
      onPrintStr: text => {
        appendOut(stdoutChunks, `${text}\n`);
      },
      onUiSetText: (id, val) => {
        uiUpdates.push({ id, value: val });
      },
      onUiNotify: msg => {
        notifications.push(msg);
        appendOut(stdoutChunks, `${msg}\n`);
      },
      onVfsSync: (path, val) => {
        vfsSyncs.push({ path, value: val });
      },
    });

    const wasiNs: Record<string, WebAssembly.ImportValue> = {
      fd_write: (fd: number, iovsPtr: number, iovsLen: number, nwrittenPtr: number): number => {
        if (!memory) return WasiErrno.EINVAL;
        if (fd !== WasiFd.STDOUT && fd !== WasiFd.STDERR) return WasiErrno.EBADF;
        const uIovs = iovsPtr >>> 0;
        const uLen = iovsLen >>> 0;
        const uOut = nwrittenPtr >>> 0;
        if (uLen > 1024 || !isWasmRangeInBounds(memory, uIovs, uLen * 8) || !isWasmRangeInBounds(memory, uOut, 4)) {
          return WasiErrno.EFAULT;
        }
        const dv = new DataView(memory.buffer);
        const raw = new Uint8Array(memory.buffer);
        let written = 0;
        for (let i = 0; i < uLen; i++) {
          const ptr = dv.getUint32(uIovs + i * 8, true);
          const len = dv.getUint32(uIovs + i * 8 + 4, true);
          if (!isWasmRangeInBounds(memory, ptr, len)) return WasiErrno.EFAULT;
          const chunk = decoder.decode(raw.subarray(ptr, ptr + len));
          if (!appendOut(fd === WasiFd.STDOUT ? stdoutChunks : stderrChunks, chunk)) {
            return WasiErrno.EFBIG;
          }
          written += len;
        }
        dv.setUint32(uOut, written, true);
        return WasiErrno.ESUCCESS;
      },
      fd_read: (_fd: number, _iovs: number, _len: number, nreadPtr: number): number => {
        if (!memory || !isWasmRangeInBounds(memory, nreadPtr >>> 0, 4)) return WasiErrno.EFAULT;
        new DataView(memory.buffer).setUint32(nreadPtr >>> 0, 0, true);
        return WasiErrno.ESUCCESS;
      },
      fd_close: (): number => WasiErrno.ESUCCESS,
      fd_seek: (): number => WasiErrno.ESPIPE,
      fd_fdstat_get: (fd: number, statPtr: number): number => {
        if (!memory || !isWasmRangeInBounds(memory, statPtr >>> 0, 24)) return WasiErrno.EFAULT;
        if (fd !== WasiFd.STDOUT && fd !== WasiFd.STDERR) return WasiErrno.EBADF;
        const dv = new DataView(memory.buffer);
        const u = statPtr >>> 0;
        dv.setUint8(u, 2);
        dv.setUint16(u + 2, 0, true);
        dv.setBigUint64(u + 8, BigInt(0x40), true);
        dv.setBigUint64(u + 16, BigInt(0), true);
        return WasiErrno.ESUCCESS;
      },
      fd_prestat_get: (): number => WasiErrno.EBADF,
      fd_prestat_dir_name: (): number => WasiErrno.EBADF,
      path_open: (): number => WasiErrno.EBADF,
      environ_sizes_get: (cPtr: number, sPtr: number): number => {
        if (!memory || !isWasmRangeInBounds(memory, cPtr >>> 0, 4) || !isWasmRangeInBounds(memory, sPtr >>> 0, 4)) {
          return WasiErrno.EFAULT;
        }
        const dv = new DataView(memory.buffer);
        dv.setUint32(cPtr >>> 0, 0, true);
        dv.setUint32(sPtr >>> 0, 0, true);
        return WasiErrno.ESUCCESS;
      },
      environ_get: (): number => WasiErrno.ESUCCESS,
      args_sizes_get: (cPtr: number, sPtr: number): number => {
        if (!memory || !isWasmRangeInBounds(memory, cPtr >>> 0, 4) || !isWasmRangeInBounds(memory, sPtr >>> 0, 4)) {
          return WasiErrno.EFAULT;
        }
        const dv = new DataView(memory.buffer);
        dv.setUint32(cPtr >>> 0, encodedArgs.length, true);
        dv.setUint32(sPtr >>> 0, totalArgsBytes, true);
        return WasiErrno.ESUCCESS;
      },
      args_get: (argvPtr: number, bufPtr: number): number => {
        if (
          !memory ||
          !isWasmRangeInBounds(memory, argvPtr >>> 0, encodedArgs.length * 4) ||
          !isWasmRangeInBounds(memory, bufPtr >>> 0, totalArgsBytes)
        ) {
          return WasiErrno.EFAULT;
        }
        const dv = new DataView(memory.buffer);
        const buf = new Uint8Array(memory.buffer);
        let off = bufPtr >>> 0;
        for (let i = 0; i < encodedArgs.length; i++) {
          dv.setUint32((argvPtr >>> 0) + i * 4, off, true);
          buf.set(encodedArgs[i], off);
          off += encodedArgs[i].byteLength;
        }
        return WasiErrno.ESUCCESS;
      },
      clock_time_get: (_id: number, _prec: bigint, outPtr: number): number => {
        if (!memory || !isWasmRangeInBounds(memory, outPtr >>> 0, 8)) return WasiErrno.EFAULT;
        const ns = BigInt(Math.floor((typeof performance !== 'undefined' ? performance.now() : Date.now()) * 1_000_000));
        new DataView(memory.buffer).setBigUint64(outPtr >>> 0, ns, true);
        return WasiErrno.ESUCCESS;
      },
      random_get: (ptr: number, len: number): number => {
        const uPtr = ptr >>> 0;
        const uLen = len >>> 0;
        if (!memory || !isWasmRangeInBounds(memory, uPtr, uLen)) return WasiErrno.EFAULT;
        fillCsprngBytes(new Uint8Array(memory.buffer, uPtr, uLen));
        return WasiErrno.ESUCCESS;
      },
      sched_yield: (): number => WasiErrno.ESUCCESS,
      proc_exit: (code: number): void => {
        exitCode = code | 0;
        throw new WasiExitSignal(code | 0);
      },
    };

    const inst = new WebAssembly.Instance(mod, { env: envImports, wasi_snapshot_preview1: wasiNs });
    if (inst.exports.memory instanceof WebAssembly.Memory) {
      memory = inst.exports.memory;
    }
    if (typeof opts.initialStateCount === 'number' && inst.exports.state_count instanceof WebAssembly.Global) {
      inst.exports.state_count.value = opts.initialStateCount | 0;
    }

    const exportNames = Object.keys(inst.exports);
    const preferred = opts.entryName
      ? [opts.entryName]
      : ['main', '_start', ...exportNames.filter(n => typeof inst.exports[n] === 'function')];
    let entryCalled: string | null = null;
    let returnValue: number | null = null;
    for (const cand of preferred) {
      const fn = inst.exports[cand];
      if (typeof fn === 'function') {
        entryCalled = cand;
        const callArgs = opts.callArgs ? [...opts.callArgs] : [];
        try {
          const rawRet = (fn as (...a: number[]) => unknown)(...callArgs);
          if (typeof rawRet === 'number') {
            returnValue = rawRet | 0;
          }
        } catch (runErr: unknown) {
          if (runErr instanceof WasiExitSignal) {
            exitCode = runErr.exitCode;
          } else {
            throw runErr;
          }
        }
        break;
      }
    }

    const memBytes = memory ? memory.buffer.byteLength : 0;
    const endMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
    return {
      ok: true,
      timedOut: false,
      cancelled: false,
      entryCalled,
      returnValue,
      exitCode,
      stdout: stdoutChunks.join(''),
      stderr: stderrChunks.join(''),
      uiUpdates,
      notifications,
      vfsSyncs,
      memoryPages: Math.floor(memBytes / 65_536),
      memoryBytes: memBytes,
      exportNames,
      durationMs: Math.max(0, endMs - t0),
    };
  } catch (err: unknown) {
    const memBytes = memory ? (memory as WebAssembly.Memory).buffer.byteLength : 0;
    const endMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
    return {
      ok: false,
      timedOut: false,
      cancelled: false,
      entryCalled: opts.entryName || null,
      returnValue: null,
      exitCode: -1,
      stdout: stdoutChunks.join(''),
      stderr: stderrChunks.join(''),
      uiUpdates,
      notifications,
      vfsSyncs,
      memoryPages: Math.floor(memBytes / 65_536),
      memoryBytes: memBytes,
      exportNames: [],
      durationMs: Math.max(0, endMs - t0),
      error: formatUnknownError(err),
    };
  }
}

const GUEST_WORKER_SOURCE = `
"use strict";
self.onmessage = function(ev) {
  var d = ev.data || {};
  var t0 = performance.now();
  var out = [], errOut = [], ui = [], notes = [], syncs = [];
  var exitCode = 0, mem = null;
  var enc = new TextEncoder(), dec = new TextDecoder("utf-8");
  function inBounds(p, l) {
    if (!mem) return false;
    var up = p >>> 0, ul = l >>> 0, tot = mem.buffer.byteLength;
    return up <= tot && ul <= tot - up;
  }
  function pushOut(arr, s) {
    arr.push(s);
    return true;
  }
  function readStr(p, l) {
    var up = p >>> 0, ul = l >>> 0;
    if (!mem || ul === 0 || !inBounds(up, ul)) return "";
    return dec.decode(new Uint8Array(mem.buffer, up, ul));
  }
  function ExitSig(c) { this.code = c | 0; }
  try {
    var encArgs = (d.wasiArgs || ["guest.wasm"]).map(function(a) {
      return enc.encode(String(a).replace(/\\0/g, "") + "\\0");
    });
    var argsBytes = encArgs.reduce(function(s, b) { return s + b.byteLength; }, 0);
    var mod = new WebAssembly.Module(d.wasmBytes);
    var envMap = {
      hr_print_i32: function(v) { pushOut(out, String(v | 0) + "\\n"); },
      hr_print_str: function(p, l) { pushOut(out, readStr(p, l) + "\\n"); },
      ui_set_text: function(p, l, v) { ui.push({ id: readStr(p, l), value: v | 0 }); },
      ui_notify: function(p, l) { var m = readStr(p, l); notes.push(m); pushOut(out, m + "\\n"); },
      vfs_sync: function(p, l, v) { syncs.push({ path: readStr(p, l), value: v | 0 }); },
      port_get_cap: function() { return 1; },
      port_lookup_cap_for_pid: function() { return 1; },
      proc_get_port: function() { return 1; },
      syscall_current_pid: function() { return 4; },
      userslice_check_read: function() { return 1; },
      userslice_check_write: function() { return 1; }
    };
    var imps = WebAssembly.Module.imports(mod);
    for (var ii = 0; ii < imps.length; ii++) {
      if (imps[ii].module === "env" && imps[ii].kind === "function" && !(imps[ii].name in envMap)) {
        envMap[imps[ii].name] = function() { return 0; };
      }
    }
    var wasi = {
      fd_write: function(fd, iovs, len, nw) {
        if (!mem) return 28;
        if (fd !== 1 && fd !== 2) return 8;
        var uI = iovs >>> 0, uL = len >>> 0, uN = nw >>> 0;
        if (uL > 1024 || !inBounds(uI, uL * 8) || !inBounds(uN, 4)) return 21;
        var dv = new DataView(mem.buffer), raw = new Uint8Array(mem.buffer), tot = 0;
        for (var i = 0; i < uL; i++) {
          var bp = dv.getUint32(uI + i * 8, true), bl = dv.getUint32(uI + i * 8 + 4, true);
          if (!inBounds(bp, bl)) return 21;
          if (!pushOut(fd === 1 ? out : errOut, dec.decode(raw.subarray(bp, bp + bl)))) return 22;
          tot += bl;
        }
        dv.setUint32(uN, tot, true);
        return 0;
      },
      fd_read: function(_f, _i, _l, nr) {
        if (!inBounds(nr, 4)) return 21;
        new DataView(mem.buffer).setUint32(nr >>> 0, 0, true);
        return 0;
      },
      fd_close: function() { return 0; },
      fd_seek: function() { return 70; },
      fd_fdstat_get: function(fd, sp) {
        if (!inBounds(sp, 24)) return 21;
        if (fd !== 1 && fd !== 2) return 8;
        var dv = new DataView(mem.buffer), u = sp >>> 0;
        dv.setUint8(u, 2); dv.setUint16(u + 2, 0, true);
        dv.setBigUint64(u + 8, BigInt(64), true); dv.setBigUint64(u + 16, BigInt(0), true);
        return 0;
      },
      fd_prestat_get: function() { return 8; },
      fd_prestat_dir_name: function() { return 8; },
      path_open: function() { return 8; },
      environ_sizes_get: function(cp, sp) {
        if (!inBounds(cp, 4) || !inBounds(sp, 4)) return 21;
        var dv = new DataView(mem.buffer);
        dv.setUint32(cp >>> 0, 0, true); dv.setUint32(sp >>> 0, 0, true);
        return 0;
      },
      environ_get: function() { return 0; },
      args_sizes_get: function(cp, sp) {
        if (!inBounds(cp, 4) || !inBounds(sp, 4)) return 21;
        var dv = new DataView(mem.buffer);
        dv.setUint32(cp >>> 0, encArgs.length, true); dv.setUint32(sp >>> 0, argsBytes, true);
        return 0;
      },
      args_get: function(ap, bp) {
        if (!inBounds(ap, encArgs.length * 4) || !inBounds(bp, argsBytes)) return 21;
        var dv = new DataView(mem.buffer), raw = new Uint8Array(mem.buffer), off = bp >>> 0;
        for (var i = 0; i < encArgs.length; i++) {
          dv.setUint32((ap >>> 0) + i * 4, off, true);
          raw.set(encArgs[i], off);
          off += encArgs[i].byteLength;
        }
        return 0;
      },
      clock_time_get: function(_c, _p, tp) {
        if (!inBounds(tp, 8)) return 21;
        new DataView(mem.buffer).setBigUint64(tp >>> 0, BigInt(Math.floor(performance.now() * 1000000)), true);
        return 0;
      },
      random_get: function(p, l) {
        var up = p >>> 0, ul = l >>> 0;
        if (!inBounds(up, ul)) return 21;
        for (var off = 0; off < ul; off += 65536) {
          crypto.getRandomValues(new Uint8Array(mem.buffer, up + off, Math.min(65536, ul - off)));
        }
        return 0;
      },
      sched_yield: function() { return 0; },
      proc_exit: function(c) { throw new ExitSig(c); }
    };
    var inst = new WebAssembly.Instance(mod, { env: envMap, wasi_snapshot_preview1: wasi });
    if (inst.exports.memory instanceof WebAssembly.Memory) {
      mem = inst.exports.memory;
    }
    if (typeof d.initialStateCount === "number" && inst.exports.state_count instanceof WebAssembly.Global) {
      inst.exports.state_count.value = d.initialStateCount | 0;
    }
    var exNames = Object.keys(inst.exports);
    var cands = d.entryName ? [d.entryName] : ["main", "_start"].concat(exNames);
    var called = null, retVal = null;
    for (var ci = 0; ci < cands.length; ci++) {
      var fn = inst.exports[cands[ci]];
      if (typeof fn === "function") {
        called = cands[ci];
        try {
          var rv = fn.apply(null, d.callArgs || []);
          if (typeof rv === "number") retVal = rv | 0;
        } catch (re) {
          if (re instanceof ExitSig) exitCode = re.code;
          else throw re;
        }
        break;
      }
    }
    var mb = mem ? mem.buffer.byteLength : 0;
    self.postMessage({
      ok: true, timedOut: false, cancelled: false, entryCalled: called, returnValue: retVal,
      exitCode: exitCode, stdout: out.join(""), stderr: errOut.join(""), uiUpdates: ui,
      notifications: notes, vfsSyncs: syncs, memoryPages: Math.floor(mb / 65536),
      memoryBytes: mb, exportNames: exNames, durationMs: Math.max(0, performance.now() - t0)
    });
  } catch (e) {
    var mbE = mem ? mem.buffer.byteLength : 0;
    self.postMessage({
      ok: false, timedOut: false, cancelled: false, entryCalled: d.entryName || null,
      returnValue: null, exitCode: -1, stdout: out.join(""), stderr: errOut.join(""),
      uiUpdates: ui, notifications: notes, vfsSyncs: syncs, memoryPages: Math.floor(mbE / 65536),
      memoryBytes: mbE, exportNames: [], durationMs: Math.max(0, performance.now() - t0),
      error: e && e.message ? String(e.message) : String(e)
    });
  }
};
`;

let activeGlobalCancelFn: (() => void) | null = null;

export function cancelActiveGuestWasmRun(): void {
  if (activeGlobalCancelFn) {
    const fn = activeGlobalCancelFn;
    activeGlobalCancelFn = null;
    fn();
  }
}

const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function decodeBase64Wasm(b64: string): Uint8Array {
  const clean = (b64 || '').replace(/[^A-Za-z0-9+/=]/g, '');
  if (!clean) return new Uint8Array(0);
  if (typeof atob === 'function') {
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i) & 0xff;
    return out;
  }
  const out: number[] = [];
  for (let i = 0; i + 3 < clean.length; i += 4) {
    const c0 = B64_CHARS.indexOf(clean[i]);
    const c1 = B64_CHARS.indexOf(clean[i + 1]);
    const c2 = clean[i + 2] === '=' ? -1 : B64_CHARS.indexOf(clean[i + 2]);
    const c3 = clean[i + 3] === '=' ? -1 : B64_CHARS.indexOf(clean[i + 3]);
    if (c0 < 0 || c1 < 0) break;
    const trip = (c0 << 18) | (c1 << 12) | (Math.max(0, c2) << 6) | Math.max(0, c3);
    out.push((trip >>> 16) & 0xff);
    if (c2 >= 0) out.push((trip >>> 8) & 0xff);
    if (c3 >= 0) out.push(trip & 0xff);
  }
  return new Uint8Array(out);
}

/** Executes guest `.wasm` in a cancellable Blob Worker (falling back synchronously if unavailable). */
export function runGuestWasmCancellable(
  wasmBytes: Uint8Array,
  opts: GuestWasmRunOptions = {}
): CancellableGuestWasmRun {
  if (!canUseWasmBlobWorker()) {
    return {
      promise: Promise.resolve(executeGuestWasmSync(wasmBytes, opts)),
      cancel: () => {},
    };
  }
  const timeoutMs = Math.max(100, opts.timeoutMs ?? DEFAULT_GUEST_WASM_TIMEOUT_MS);
  const startMs = performance.now();
  let worker: Worker | null = null;
  let blobUrl: string | null = null;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let settled = false;
  let resolveFn: ((res: GuestWasmRunResult) => void) | null = null;

  const cleanup = (): void => {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
    if (worker !== null) {
      worker.terminate();
      worker = null;
    }
    if (blobUrl !== null) {
      URL.revokeObjectURL(blobUrl);
      blobUrl = null;
    }
  };

  const makeAbortedResult = (timedOut: boolean, message: string): GuestWasmRunResult => ({
    ok: false,
    timedOut,
    cancelled: !timedOut,
    entryCalled: opts.entryName || null,
    returnValue: null,
    exitCode: -1,
    stdout: '',
    stderr: '',
    uiUpdates: [],
    notifications: [],
    vfsSyncs: [],
    memoryPages: 0,
    memoryBytes: 0,
    exportNames: [],
    durationMs: Math.max(0, performance.now() - startMs),
    error: message,
  });

  const promise = new Promise<GuestWasmRunResult>(resolve => {
    resolveFn = resolve;
    try {
      const blob = new Blob([GUEST_WORKER_SOURCE], { type: 'application/javascript' });
      blobUrl = URL.createObjectURL(blob);
      worker = new Worker(blobUrl);
    } catch (workerErr: unknown) {
      console.debug('[HrWasmWorker] Blob Worker unavailable, running synchronously:', workerErr);
      cleanup();
      settled = true;
      resolve(executeGuestWasmSync(wasmBytes, opts));
      return;
    }

    timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(makeAbortedResult(true, `Execution timed out after ${timeoutMs} ms`));
    }, timeoutMs);

    worker.onmessage = (ev: MessageEvent<GuestWasmRunResult>) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(ev.data);
    };
    worker.onerror = (ev: ErrorEvent) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(makeAbortedResult(false, ev.message || 'WebAssembly worker execution failed'));
    };

    const copy = wasmBytes.slice();
    worker.postMessage(
      {
        wasmBytes: copy.buffer,
        entryName: opts.entryName,
        callArgs: opts.callArgs ? [...opts.callArgs] : [],
        wasiArgs: opts.wasiArgs ? [...opts.wasiArgs] : ['guest.wasm'],
        initialStateCount: opts.initialStateCount,
      },
      [copy.buffer]
    );
  });

  const cancel = (): void => {
    if (settled) return;
    settled = true;
    if (activeGlobalCancelFn === cancel) activeGlobalCancelFn = null;
    cleanup();
    if (resolveFn) {
      resolveFn(makeAbortedResult(false, 'Execution stopped by user'));
    }
  };

  activeGlobalCancelFn = cancel;
  void promise.finally(() => {
    if (activeGlobalCancelFn === cancel) activeGlobalCancelFn = null;
  });

  return { promise, cancel };
}
