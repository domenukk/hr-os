/**
 * HR-OS Shared WASI Preview 1 Core Syscall Builders (SSoT)
 * =======================================================
 * Canonical bounds-checked implementations of `args_*`, `environ_*`,
 * `clock_*`, `random_get`, `sched_yield`, and `proc_exit` shared between
 * `hr_host_wasi.ts` and `wasm_runner.ts`.
 */

import { WasiErrno } from './types';

export interface CoreWasiPreview1Options {
  getMemory: () => WebAssembly.Memory | null;
  checkMemoryCap?: () => boolean;
  encodedArgs: readonly Uint8Array[];
  totalArgsBytes: number;
  encodedEnv: readonly Uint8Array[];
  totalEnvBytes: number;
  isRangeInBounds: (mem: WebAssembly.Memory, ptr: number, len: number) => boolean;
  fillRandom: (target: Uint8Array) => void;
  onProcExit: (code: number) => never;
}

export function writeWasiStringVector(
  mem: WebAssembly.Memory,
  ptrsOffset: number,
  bufOffset: number,
  items: readonly Uint8Array[],
  totalBytes: number,
  isRangeInBounds: (m: WebAssembly.Memory, ptr: number, len: number) => boolean
): number {
  const uPtrs = ptrsOffset >>> 0;
  const uBuf = bufOffset >>> 0;
  if (
    !isRangeInBounds(mem, uPtrs, items.length * 4) ||
    !isRangeInBounds(mem, uBuf, totalBytes)
  ) {
    return WasiErrno.EFAULT;
  }
  const view = new DataView(mem.buffer);
  const dst = new Uint8Array(mem.buffer);
  let cursor = uBuf;
  for (let i = 0; i < items.length; i++) {
    view.setUint32(uPtrs + i * 4, cursor, true);
    dst.set(items[i], cursor);
    cursor += items[i].byteLength;
  }
  return WasiErrno.ESUCCESS;
}

export function buildSharedWasiPreview1Syscalls(
  opts: CoreWasiPreview1Options
): Record<string, WebAssembly.ImportValue> {
  const guardMem = (): WebAssembly.Memory | number => {
    const mem = opts.getMemory();
    if (!mem) return WasiErrno.EINVAL;
    if (opts.checkMemoryCap && !opts.checkMemoryCap()) return WasiErrno.EFBIG;
    return mem;
  };
  const writeSizes = (countPtr: number, sizePtr: number, count: number, total: number): number => {
    const mem = guardMem();
    if (typeof mem === 'number') return mem;
    const uCount = countPtr >>> 0;
    const uSize = sizePtr >>> 0;
    if (!opts.isRangeInBounds(mem, uCount, 4) || !opts.isRangeInBounds(mem, uSize, 4)) {
      return WasiErrno.EFAULT;
    }
    const view = new DataView(mem.buffer);
    view.setUint32(uCount, count, true);
    view.setUint32(uSize, total, true);
    return WasiErrno.ESUCCESS;
  };
  return {
    args_sizes_get: (argcPtr: number, argvBufSizePtr: number): number =>
      writeSizes(argcPtr, argvBufSizePtr, opts.encodedArgs.length, opts.totalArgsBytes),
    args_get: (argvPtr: number, argvBufPtr: number): number => {
      const mem = guardMem();
      if (typeof mem === 'number') return mem;
      return writeWasiStringVector(
        mem, argvPtr, argvBufPtr, opts.encodedArgs, opts.totalArgsBytes, opts.isRangeInBounds
      );
    },
    environ_sizes_get: (countPtr: number, bufSizePtr: number): number =>
      writeSizes(countPtr, bufSizePtr, opts.encodedEnv.length, opts.totalEnvBytes),
    environ_get: (environPtr: number, environBufPtr: number): number => {
      const mem = guardMem();
      if (typeof mem === 'number') return mem;
      return writeWasiStringVector(
        mem, environPtr, environBufPtr, opts.encodedEnv, opts.totalEnvBytes, opts.isRangeInBounds
      );
    },
    clock_res_get: (_id: number, resPtr: number): number => {
      const mem = guardMem();
      if (typeof mem === 'number') return mem;
      const uRes = resPtr >>> 0;
      if (!opts.isRangeInBounds(mem, uRes, 8)) return WasiErrno.EFAULT;
      new DataView(mem.buffer).setBigUint64(uRes, BigInt(1_000_000), true);
      return WasiErrno.ESUCCESS;
    },
    clock_time_get: (id: number, _precision: bigint, timePtr: number): number => {
      const mem = guardMem();
      if (typeof mem === 'number') return mem;
      const uTime = timePtr >>> 0;
      if (!opts.isRangeInBounds(mem, uTime, 8)) return WasiErrno.EFAULT;
      const ns =
        id === 0
          ? BigInt(Date.now()) * BigInt(1_000_000)
          : BigInt(Math.floor(performance.now() * 1_000_000));
      new DataView(mem.buffer).setBigUint64(uTime, ns, true);
      return WasiErrno.ESUCCESS;
    },
    random_get: (bufPtr: number, bufLen: number): number => {
      const mem = guardMem();
      if (typeof mem === 'number') return mem;
      const uPtr = bufPtr >>> 0;
      const uLen = bufLen >>> 0;
      if (!opts.isRangeInBounds(mem, uPtr, uLen)) return WasiErrno.EFAULT;
      if (uLen > 0) {
        opts.fillRandom(new Uint8Array(mem.buffer, uPtr, uLen));
      }
      return WasiErrno.ESUCCESS;
    },
    sched_yield: (): number => WasiErrno.ESUCCESS,
    proc_exit: (code: number): void => opts.onProcExit(code),
  };
}
