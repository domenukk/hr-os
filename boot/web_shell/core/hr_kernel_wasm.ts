/**
 * Browser WebAssembly Runtime for the Real HR-OS Microkernel (`hros_kernel.wasm`)
 * ===============================================================================
 * Boots the unmodified 80-module HR-Lang microkernel (`boot/kernel_full.hr`, 1,409
 * functions compiled via `hr-lang build --emit-wasm64`) inside standard WebAssembly
 * (`i32` linear memory + `i64` BigInt values — compatible with Chrome, Firefox, and Safari).
 * Provides a 64 MiB virtual physical RAM arena and COM1 (`0x3F8`/`0x3FD`) UART bridge.
 */

import { hasLiveKernelGateway } from './surface';

const KERNEL_WASM_URL = './hros_kernel.wasm';
const VIRTUAL_RAM_BYTES = 64 * 1024 * 1024;
const SHELL_CMD_BUF_ADDR = 0x0180_0000;
const SHELL_CMD_MAX_BYTES = 1024;
const WASM_DATA_LOW_BOUND = 4096;
const WASM_DATA_HIGH_BOUND = 0x0010_0000;
const COM1_DATA_PORT = 0x3f8;
const COM1_LSR_PORT = 0x3fd;
const COM1_TX_EMPTY_BIT = 0x20n;
const ARCH_X86_64 = 1n;
const REPORTED_HEAP_USED = 1048576n;
const REPORTED_HEAP_TOTAL = BigInt(VIRTUAL_RAM_BYTES);
const REPORTED_CPU_SEC_FLAGS = 0x7ffn;
const REPORTED_SMP_CPUS = 4n;
const MAX_CSTR_SCAN = 4096;
const MAX_MEMCPY_BYTES = 1 << 20;

interface HrKernelWasmExports extends WebAssembly.Exports {
  memory: WebAssembly.Memory;
  cap_mix_boot_entropy: (seed: bigint) => bigint;
  cap_generate_64: (portId: bigint, gen: bigint, rights: bigint) => bigint;
  cap_token_port_id: (tok: bigint) => bigint;
  cap_token_gen: (tok: bigint) => bigint;
  ipc_init: () => bigint;
  proc_init: () => bigint;
  serial_create: () => bigint;
  shell_exec: (bufAddr: bigint, bufLen: bigint, serial: bigint) => bigint;
  SerialPort_flush_tx: (serial: bigint) => bigint;
}

export interface KernelWasmExecResult {
  readonly output: string;
  readonly durationMs: number;
  readonly wasmBytes: number;
  readonly exportCount: number;
}

export interface KernelCapRoundtripResult {
  readonly tokenHex: string;
  readonly portId: bigint;
  readonly generation: bigint;
  readonly matched: boolean;
}

interface LiveKernelInstance {
  readonly exports: HrKernelWasmExports;
  readonly ram: Uint8Array;
  readonly serialHandle: bigint;
  readonly uartOut: number[];
  readonly wasmBytes: number;
  readonly exportCount: number;
}

let cachedKernelPromise: Promise<LiveKernelInstance> | null = null;

function sampleEntropy64(fallbackTick: bigint): bigint {
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    const buf = new Uint32Array(2);
    crypto.getRandomValues(buf);
    return (BigInt(buf[0]) << 32n) | BigInt(buf[1]);
  }
  return 0x9e37_79b9_7f4a_7c15n ^ (fallbackTick * 0xbf58_476d_1ce4_e5b9n);
}

async function bootBrowserMicrokernel(): Promise<LiveKernelInstance> {
  if (typeof fetch !== 'function' || typeof WebAssembly === 'undefined') {
    throw new Error('Browser fetch/WebAssembly APIs are unavailable');
  }
  const resp = await fetch(KERNEL_WASM_URL);
  if (!resp.ok) {
    const hint = hasLiveKernelGateway()
      ? ' (running against live QEMU/gateway kernel; hros_kernel.wasm is bundled in dist/site)'
      : '';
    throw new Error(`Failed to fetch ${KERNEL_WASM_URL}: HTTP ${resp.status}${hint}`);
  }
  const bytes = new Uint8Array(await resp.arrayBuffer());
  const mod = await WebAssembly.compile(bytes);
  const ram = new Uint8Array(VIRTUAL_RAM_BYTES);
  const dv = new DataView(ram.buffer);
  const uartOut: number[] = [];
  let wasmMem: WebAssembly.Memory | null = null;
  let ticks = 100n;

  const addrOf = (raw: bigint): number => Number(BigInt.asUintN(32, raw));
  const inRam = (ptr: number, size: number): boolean => ptr >= 0 && ptr + size <= ram.length;
  const readU8 = (raw: bigint): number => {
    const p = addrOf(raw);
    if (wasmMem && p >= WASM_DATA_LOW_BOUND && p < WASM_DATA_HIGH_BOUND && p < wasmMem.buffer.byteLength) {
      return new Uint8Array(wasmMem.buffer)[p];
    }
    return inRam(p, 1) ? ram[p] : 0;
  };
  const writeU8 = (raw: bigint, val: bigint): bigint => {
    const p = addrOf(raw);
    if (inRam(p, 1)) ram[p] = Number(val & 0xffn);
    return 0n;
  };
  const readU64 = (raw: bigint): bigint => {
    const p = addrOf(raw);
    return inRam(p, 8) ? dv.getBigInt64(p, true) : 0n;
  };
  const writeU64 = (raw: bigint, val: bigint): bigint => {
    const p = addrOf(raw);
    if (inRam(p, 8)) dv.setBigInt64(p, BigInt(val), true);
    return 0n;
  };

  const encoder = new TextEncoder();
  const impls: Record<string, (...args: bigint[]) => bigint | void> = {
    hr_memory_read_u8: (a) => BigInt(readU8(a)),
    hr_memory_write_u8: writeU8,
    hr_memory_read_u16: (a) => {
      const p = addrOf(a);
      return inRam(p, 2) ? BigInt(dv.getUint16(p, true)) : 0n;
    },
    hr_memory_write_u16: (a, v) => {
      const p = addrOf(a);
      if (inRam(p, 2)) dv.setUint16(p, Number(v & 0xffffn), true);
      return 0n;
    },
    hr_memory_read_u32: (a) => {
      const p = addrOf(a);
      return inRam(p, 4) ? BigInt(dv.getUint32(p, true)) : 0n;
    },
    hr_memory_write_u32: (a, v) => {
      const p = addrOf(a);
      if (inRam(p, 4)) dv.setUint32(p, Number(v & 0xffff_ffffn), true);
      return 0n;
    },
    hr_memory_read_u64: readU64,
    hr_memory_write_u64: writeU64,
    hr_io_write_u8: (port, v) => {
      if (Number(port) === COM1_DATA_PORT) uartOut.push(Number(v & 0xffn));
      return 0n;
    },
    hr_io_read_u8: (port) => (Number(port) === COM1_LSR_PORT ? COM1_TX_EMPTY_BIT : 0n),
    hr_arch_id: () => ARCH_X86_64,
    hr_alloc_used: () => REPORTED_HEAP_USED,
    hr_alloc_total: () => REPORTED_HEAP_TOTAL,
    hr_get_ticks: () => {
      ticks += 7n;
      return ticks;
    },
    hr_hw_entropy_u64: () => sampleEntropy64(ticks),
    hr_atomic_load: readU64,
    hr_atomic_store: writeU64,
    hr_atomic_add: (a, v) => {
      const prev = readU64(a);
      writeU64(a, prev + v);
      return prev;
    },
    hr_atomic_cas: (a, expected, desired) => {
      if (readU64(a) === expected) {
        writeU64(a, desired);
        return 1n;
      }
      return 0n;
    },
    hr_str_len: (ptr) => {
      let n = 0;
      while (n < MAX_CSTR_SCAN && readU8(ptr + BigInt(n)) !== 0) n++;
      return BigInt(n);
    },
    hr_memcpy: (dst, src, len) => {
      const count = Math.max(0, Math.min(Number(len), MAX_MEMCPY_BYTES));
      for (let i = 0; i < count; i++) {
        writeU8(dst + BigInt(i), BigInt(readU8(src + BigInt(i))));
      }
      return dst;
    },
    hr_cpu_security_flags: () => REPORTED_CPU_SEC_FLAGS,
    hr_smp_online_cpu_count: () => REPORTED_SMP_CPUS,
    hr_print_i64: (v) => {
      encoder.encode(String(v)).forEach((b) => uartOut.push(b));
    },
    hr_print_u64: (v) => {
      encoder.encode(String(BigInt.asUintN(64, v))).forEach((b) => uartOut.push(b));
    },
    hr_print_f64: (v) => {
      encoder.encode(String(v)).forEach((b) => uartOut.push(b));
    },
    hr_print_str: (ptr, len) => {
      if (len === undefined) {
        for (let i = 0; i < MAX_CSTR_SCAN; i++) {
          const b = readU8(ptr + BigInt(i));
          if (b === 0) break;
          uartOut.push(b);
        }
        return 0n;
      }
      if (wasmMem) {
        const u8 = new Uint8Array(wasmMem.buffer, Number(ptr) >>> 0, Number(len) >>> 0);
        u8.forEach((b) => uartOut.push(b));
      }
      return undefined;
    },
  };

  const env: Record<string, WebAssembly.ImportValue> = {};
  const ffi: Record<string, WebAssembly.ImportValue> = {};
  for (const imp of WebAssembly.Module.imports(mod)) {
    const target = imp.module === 'ffi' ? ffi : env;
    target[imp.name] = (impls[imp.name] ?? (() => 0n)) as WebAssembly.ImportValue;
  }

  const inst = await WebAssembly.instantiate(mod, { env, ffi });
  const exports = inst.exports as HrKernelWasmExports;
  wasmMem = exports.memory;
  exports.cap_mix_boot_entropy(sampleEntropy64(ticks));
  exports.ipc_init();
  exports.proc_init();
  const serialHandle = exports.serial_create();
  uartOut.length = 0;

  return {
    exports,
    ram,
    serialHandle,
    uartOut,
    wasmBytes: bytes.byteLength,
    exportCount: WebAssembly.Module.exports(mod).length,
  };
}

function getOrBootKernel(): Promise<LiveKernelInstance> {
  if (!cachedKernelPromise) {
    cachedKernelPromise = bootBrowserMicrokernel().catch((err: unknown) => {
      cachedKernelPromise = null;
      throw err;
    });
  }
  return cachedKernelPromise;
}

export async function runBrowserKernelShellCommand(command: string): Promise<KernelWasmExecResult> {
  const startMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const kernel = await getOrBootKernel();
  const trimmed = command.trim() || 'help';
  const encoded = new TextEncoder().encode(trimmed).slice(0, SHELL_CMD_MAX_BYTES - 1);
  kernel.uartOut.length = 0;
  kernel.ram.set(encoded, SHELL_CMD_BUF_ADDR);
  kernel.ram[SHELL_CMD_BUF_ADDR + encoded.byteLength] = 0;
  kernel.exports.shell_exec(
    BigInt(SHELL_CMD_BUF_ADDR),
    BigInt(encoded.byteLength),
    kernel.serialHandle
  );
  kernel.exports.SerialPort_flush_tx(kernel.serialHandle);
  const output = new TextDecoder().decode(new Uint8Array(kernel.uartOut)).replace(/\r\n/g, '\n');
  const endMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
  return {
    output,
    durationMs: Math.max(0, endMs - startMs),
    wasmBytes: kernel.wasmBytes,
    exportCount: kernel.exportCount,
  };
}

export async function runBrowserKernelCapRoundtrip(
  portId: number,
  generation: number,
  rights: number
): Promise<KernelCapRoundtripResult> {
  const kernel = await getOrBootKernel();
  const p = BigInt(Math.max(0, portId | 0));
  const g = BigInt(Math.max(0, generation | 0));
  const r = BigInt(Math.max(0, rights | 0));
  const tok = kernel.exports.cap_generate_64(p, g, r);
  const unpackedPort = kernel.exports.cap_token_port_id(tok);
  const unpackedGen = kernel.exports.cap_token_gen(tok);
  return {
    tokenHex: `0x${BigInt.asUintN(64, tok).toString(16).padStart(16, '0')}`,
    portId: unpackedPort,
    generation: unpackedGen,
    matched: unpackedPort === p && unpackedGen === g,
  };
}
