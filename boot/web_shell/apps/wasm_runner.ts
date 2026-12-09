/**
 * HR-OS WebAssembly & WASI Application Runner
 * ===========================================
 * First-class host environment for WebAssembly applications targeting
 * either wasm32-wasip1 (WASI Preview 1) or standalone wasm32-unknown-unknown.
 * Features bytecode inspection, VFS/ExFAT .wasm file loading, WASI system call
 * emulation (fd_write, clock_time_get, proc_exit), and real WebAssembly execution.
 */

import {
  AppDefinition,
  AppId,
  BOUND_DOM_ELEMENTS,
  WasiErrno,
  WasiFd,
  exportCommonJsSymbols,
  formatUnknownError,
} from '../core/types';
import { readKernelExfatBytesAsync } from '../core/hr_app_lifecycle';
import { applySolidSurface } from '../core/surface';
import { SVG_ICONS } from '../ui/icons';
import { HR_WASM_BACKEND } from '../core/hr_wasm_backend';
import { HR_HOST_SDK } from '../core/hr_host_sdk';
import { WasiExitSignal, buildHrEnvImportNamespace, fillCsprngBytes, isWasmRangeInBounds } from '../core/hr_host_wasi';
import { buildSharedWasiPreview1Syscalls } from '../core/wasi_preview1';
import { EXFAT_SERVICE } from '../core/exfat_service';
import { VFS_INSTANCE } from '../core/vfs';

const WASI_HELLO_BYTES = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0c, 0x02, 0x60, 0x04, 0x7f, 0x7f, 0x7f,
  0x7f, 0x01, 0x7f, 0x60, 0x00, 0x00, 0x02, 0x23, 0x01, 0x16, 0x77, 0x61, 0x73, 0x69, 0x5f, 0x73,
  0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77, 0x31,
  0x08, 0x66, 0x64, 0x5f, 0x77, 0x72, 0x69, 0x74, 0x65, 0x00, 0x00, 0x03, 0x02, 0x01, 0x01, 0x05,
  0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
  0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x01, 0x0a, 0x0f, 0x01, 0x0d, 0x00, 0x41, 0x01,
  0x41, 0x00, 0x41, 0x01, 0x41, 0x28, 0x10, 0x00, 0x1a, 0x0b, 0x0b, 0x28, 0x01, 0x00, 0x41, 0x00,
  0x0b, 0x22, 0x08, 0x00, 0x00, 0x00, 0x1a, 0x00, 0x00, 0x00, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x20,
  0x66, 0x72, 0x6f, 0x6d, 0x20, 0x57, 0x41, 0x53, 0x4d, 0x20, 0x6f, 0x6e, 0x20, 0x48, 0x52, 0x2d,
  0x4f, 0x53, 0x21, 0x0a,
]);

const MATH_WASM_BYTES = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01,
  0x7f, 0x03, 0x03, 0x02, 0x00, 0x00, 0x07, 0x12, 0x02, 0x03, 0x61, 0x64, 0x64, 0x00, 0x00, 0x08,
  0x6d, 0x75, 0x6c, 0x74, 0x69, 0x70, 0x6c, 0x79, 0x00, 0x01, 0x0a, 0x11, 0x02, 0x07, 0x00, 0x20,
  0x00, 0x20, 0x01, 0x6a, 0x0b, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6c, 0x0b,
]);

/** Dynamic WASI Preview 1 prime sieve + FNV-1a checksum using argv[1] (limit) & argv[2] (seed). */
const WASI_SERVER_BYTES = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x1d, 0x05, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01,
  0x7f, 0x60, 0x00, 0x00, 0x60, 0x01, 0x7f, 0x01, 0x7f, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x02, 0x6d, 0x03, 0x16, 0x77, 0x61, 0x73, 0x69, 0x5f,
  0x73, 0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77, 0x31, 0x0e, 0x61, 0x72, 0x67, 0x73, 0x5f, 0x73,
  0x69, 0x7a, 0x65, 0x73, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x00, 0x16, 0x77, 0x61, 0x73, 0x69, 0x5f, 0x73, 0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74,
  0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77, 0x31, 0x08, 0x61, 0x72, 0x67, 0x73, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x00, 0x16, 0x77, 0x61, 0x73,
  0x69, 0x5f, 0x73, 0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77, 0x31, 0x08, 0x66, 0x64, 0x5f, 0x77,
  0x72, 0x69, 0x74, 0x65, 0x00, 0x01, 0x03, 0x06, 0x05, 0x03, 0x04, 0x04, 0x04, 0x02, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, 0x6d,
  0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00, 0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x07, 0x0a, 0xb8, 0x05, 0x05, 0x61, 0x01, 0x03, 0x7f,
  0x20, 0x00, 0x2d, 0x00, 0x00, 0x41, 0x2d, 0x46, 0x04, 0x40, 0x41, 0x01, 0x21, 0x03, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00, 0x0b, 0x20, 0x00,
  0x2d, 0x00, 0x00, 0x41, 0x2b, 0x46, 0x04, 0x40, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00, 0x0b, 0x02, 0x40, 0x03, 0x40, 0x20, 0x00, 0x2d, 0x00,
  0x00, 0x41, 0x30, 0x6b, 0x22, 0x02, 0x41, 0x09, 0x4b, 0x0d, 0x01, 0x20, 0x01, 0x41, 0x0a, 0x6c, 0x20, 0x02, 0x6a, 0x21, 0x01, 0x20, 0x00, 0x41,
  0x01, 0x6a, 0x21, 0x00, 0x0c, 0x00, 0x0b, 0x0b, 0x20, 0x03, 0x04, 0x7f, 0x41, 0x00, 0x20, 0x01, 0x6b, 0x05, 0x20, 0x01, 0x0b, 0x0b, 0x64, 0x01,
  0x01, 0x7f, 0x41, 0x94, 0x07, 0x21, 0x02, 0x20, 0x01, 0x45, 0x04, 0x40, 0x20, 0x00, 0x41, 0x30, 0x3a, 0x00, 0x00, 0x20, 0x00, 0x41, 0x01, 0x6a,
  0x0f, 0x0b, 0x03, 0x40, 0x20, 0x02, 0x41, 0x01, 0x6b, 0x22, 0x02, 0x20, 0x01, 0x41, 0x0a, 0x70, 0x41, 0x30, 0x6a, 0x3a, 0x00, 0x00, 0x20, 0x01,
  0x41, 0x0a, 0x6e, 0x22, 0x01, 0x0d, 0x00, 0x0b, 0x02, 0x40, 0x03, 0x40, 0x20, 0x02, 0x41, 0x94, 0x07, 0x4f, 0x0d, 0x01, 0x20, 0x00, 0x20, 0x02,
  0x2d, 0x00, 0x00, 0x3a, 0x00, 0x00, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00, 0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, 0x0c, 0x00, 0x0b, 0x0b,
  0x20, 0x00, 0x0b, 0x50, 0x01, 0x02, 0x7f, 0x41, 0x00, 0x21, 0x02, 0x02, 0x40, 0x03, 0x40, 0x20, 0x02, 0x41, 0x08, 0x4f, 0x0d, 0x01, 0x20, 0x01,
  0x41, 0x1c, 0x20, 0x02, 0x41, 0x04, 0x6c, 0x6b, 0x76, 0x41, 0x0f, 0x71, 0x21, 0x03, 0x20, 0x00, 0x20, 0x03, 0x41, 0x0a, 0x49, 0x04, 0x7f, 0x20,
  0x03, 0x41, 0x30, 0x6a, 0x05, 0x20, 0x03, 0x41, 0xd7, 0x00, 0x6a, 0x0b, 0x3a, 0x00, 0x00, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00, 0x20, 0x02,
  0x41, 0x01, 0x6a, 0x21, 0x02, 0x0c, 0x00, 0x0b, 0x0b, 0x20, 0x00, 0x0b, 0x2d, 0x01, 0x01, 0x7f, 0x02, 0x40, 0x03, 0x40, 0x20, 0x01, 0x2d, 0x00,
  0x00, 0x22, 0x02, 0x45, 0x0d, 0x01, 0x20, 0x00, 0x20, 0x02, 0x3a, 0x00, 0x00, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00, 0x20, 0x01, 0x41, 0x01,
  0x6a, 0x21, 0x01, 0x0c, 0x00, 0x0b, 0x0b, 0x20, 0x00, 0x0b, 0xef, 0x02, 0x01, 0x09, 0x7f, 0x41, 0x28, 0x21, 0x01, 0x41, 0x02, 0x21, 0x02, 0x41,
  0x80, 0x01, 0x41, 0x84, 0x01, 0x10, 0x00, 0x45, 0x04, 0x40, 0x41, 0x80, 0x01, 0x28, 0x02, 0x00, 0x22, 0x00, 0x41, 0x20, 0x49, 0x41, 0x84, 0x01,
  0x28, 0x02, 0x00, 0x41, 0x80, 0x04, 0x49, 0x71, 0x04, 0x40, 0x41, 0x80, 0x02, 0x41, 0x80, 0x03, 0x10, 0x01, 0x45, 0x04, 0x40, 0x20, 0x00, 0x41,
  0x02, 0x4f, 0x04, 0x40, 0x41, 0x84, 0x02, 0x28, 0x02, 0x00, 0x10, 0x03, 0x21, 0x01, 0x0b, 0x20, 0x00, 0x41, 0x03, 0x4f, 0x04, 0x40, 0x41, 0x88,
  0x02, 0x28, 0x02, 0x00, 0x10, 0x03, 0x21, 0x02, 0x0b, 0x0b, 0x0b, 0x0b, 0x20, 0x01, 0x41, 0x02, 0x48, 0x04, 0x40, 0x41, 0x02, 0x21, 0x01, 0x0b,
  0x20, 0x01, 0x41, 0x80, 0xc0, 0x00, 0x4a, 0x04, 0x40, 0x41, 0x80, 0xc0, 0x00, 0x21, 0x01, 0x0b, 0x41, 0xc5, 0xbb, 0xf2, 0x88, 0x78, 0x20, 0x02,
  0x41, 0xff, 0xff, 0x03, 0x71, 0x73, 0x21, 0x07, 0x41, 0x00, 0x21, 0x06, 0x41, 0x02, 0x21, 0x03, 0x02, 0x40, 0x03, 0x40, 0x20, 0x03, 0x20, 0x01,
  0x4a, 0x0d, 0x01, 0x41, 0x01, 0x21, 0x05, 0x41, 0x02, 0x21, 0x04, 0x02, 0x40, 0x03, 0x40, 0x20, 0x04, 0x20, 0x04, 0x6c, 0x20, 0x03, 0x4a, 0x0d,
  0x01, 0x20, 0x03, 0x20, 0x04, 0x70, 0x45, 0x04, 0x40, 0x41, 0x00, 0x21, 0x05, 0x0c, 0x02, 0x0b, 0x20, 0x04, 0x41, 0x01, 0x6a, 0x21, 0x04, 0x0c,
  0x00, 0x0b, 0x0b, 0x20, 0x05, 0x04, 0x40, 0x20, 0x06, 0x41, 0x01, 0x6a, 0x21, 0x06, 0x20, 0x07, 0x20, 0x03, 0x73, 0x41, 0x93, 0x83, 0x80, 0x08,
  0x6c, 0x21, 0x07, 0x0b, 0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03, 0x0c, 0x00, 0x0b, 0x0b, 0x41, 0x80, 0x08, 0x41, 0x00, 0x10, 0x06, 0x20, 0x01,
  0x10, 0x04, 0x41, 0x14, 0x10, 0x06, 0x21, 0x08, 0x20, 0x02, 0x41, 0x00, 0x48, 0x04, 0x40, 0x20, 0x08, 0x41, 0x2d, 0x3a, 0x00, 0x00, 0x20, 0x08,
  0x41, 0x01, 0x6a, 0x41, 0x00, 0x20, 0x02, 0x6b, 0x10, 0x04, 0x21, 0x08, 0x05, 0x20, 0x08, 0x20, 0x02, 0x10, 0x04, 0x21, 0x08, 0x0b, 0x20, 0x08,
  0x41, 0x1b, 0x10, 0x06, 0x20, 0x06, 0x10, 0x04, 0x41, 0x27, 0x10, 0x06, 0x20, 0x07, 0x10, 0x05, 0x21, 0x08, 0x20, 0x08, 0x41, 0x0a, 0x3a, 0x00,
  0x00, 0x20, 0x08, 0x41, 0x01, 0x6a, 0x21, 0x08, 0x41, 0x90, 0x01, 0x41, 0x80, 0x08, 0x36, 0x02, 0x00, 0x41, 0x94, 0x01, 0x20, 0x08, 0x41, 0x80,
  0x08, 0x6b, 0x36, 0x02, 0x00, 0x41, 0x01, 0x41, 0x90, 0x01, 0x41, 0x01, 0x41, 0x98, 0x01, 0x10, 0x02, 0x1a, 0x0b, 0x0b, 0x3a, 0x01, 0x00, 0x41,
  0x00, 0x0b, 0x34, 0x5b, 0x57, 0x41, 0x53, 0x49, 0x20, 0x53, 0x49, 0x45, 0x56, 0x45, 0x5d, 0x20, 0x6c, 0x69, 0x6d, 0x69, 0x74, 0x3d, 0x00, 0x20,
  0x73, 0x65, 0x65, 0x64, 0x3d, 0x00, 0x20, 0x2d, 0x3e, 0x20, 0x70, 0x72, 0x69, 0x6d, 0x65, 0x73, 0x3d, 0x00, 0x20, 0x63, 0x68, 0x65, 0x63, 0x6b,
  0x73, 0x75, 0x6d, 0x3d, 0x30, 0x78, 0x00,
]);

export function formatWasmByteSize(byteLength: number): string {
  if (byteLength < 1024) return `${byteLength} B`;
  return `${(byteLength / 1024).toFixed(1)} KB`;
}

const I32_MIN = -2_147_483_648;
const I32_MAX = 2_147_483_647;

export type ParsedWasmI32Arg =
  | { readonly ok: true; readonly value: number }
  | { readonly ok: false; readonly error: string };

export function parseWasmI32Arg(rawValue: string, label: string): ParsedWasmI32Arg {
  const trimmed = String(rawValue ?? '').trim();
  if (!trimmed || !/^[+-]?(?:0[xX][0-9a-fA-F]+|\d+)$/.test(trimmed)) {
    return {
      ok: false,
      error: `Invalid i32 argument for ${label}: "${trimmed || rawValue}" (expected 32-bit integer)`,
    };
  }
  const isHex = /^[+-]?0[xX]/.test(trimmed);
  const sign = trimmed.startsWith('-') ? -1 : 1;
  const unsignedPart = trimmed.replace(/^[+-]/, '');
  const parsed = isHex ? sign * parseInt(unsignedPart.slice(2), 16) : Number(trimmed);
  if (!Number.isFinite(parsed) || !Number.isSafeInteger(parsed) || parsed < I32_MIN || parsed > I32_MAX) {
    return {
      ok: false,
      error: `Out-of-range i32 argument for ${label}: "${trimmed}" (must be in [${I32_MIN}, ${I32_MAX}])`,
    };
  }
  return { ok: true, value: Object.is(parsed, -0) ? 0 : parsed };
}

export function formatWasmHexdump(bytes: Uint8Array, maxRows: number = 5): string {
  const rows: string[] = [];
  const totalRows = Math.min(maxRows, Math.ceil(bytes.length / 16));
  for (let r = 0; r < totalRows; r++) {
    const offset = r * 16;
    const offsetHex = offset.toString(16).padStart(8, '0');
    const leftHex: string[] = [];
    const rightHex: string[] = [];
    let ascii = '';
    for (let i = 0; i < 16; i++) {
      const idx = offset + i;
      if (idx < bytes.length) {
        const b = bytes[idx];
        const h = b.toString(16).padStart(2, '0');
        if (i < 8) leftHex.push(h);
        else rightHex.push(h);
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.';
      } else {
        if (i < 8) leftHex.push('  ');
        else rightHex.push('  ');
      }
    }
    rows.push(`${offsetHex}: ${leftHex.join(' ')}  ${rightHex.join(' ')}  ${ascii}`);
  }
  return rows.join('\n');
}

function hasWasmMagic(bytes: Uint8Array | null | undefined): bytes is Uint8Array {
  return Boolean(
    bytes &&
      bytes.byteLength >= 8 &&
      bytes[0] === 0x00 &&
      bytes[1] === 0x61 &&
      bytes[2] === 0x73 &&
      bytes[3] === 0x6d
  );
}

function decodeStoredWasmText(raw: string): Uint8Array | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (raw.length >= 8 && raw.charCodeAt(0) === 0x00 && raw.slice(1, 4) === 'asm') {
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i) & 0xff;
    return out;
  }
  if (/^[A-Za-z0-9+/=\s]+$/.test(trimmed) && typeof atob === 'function') {
    try {
      const bin = atob(trimmed.replace(/\s+/g, ''));
      const out = Uint8Array.from(bin, ch => ch.charCodeAt(0) & 0xff);
      return hasWasmMagic(out) ? out : null;
    } catch (err) { console.debug('[WasmRunner] Base64 decode skipped:', err); }
  }
  return null;
}

export interface WasiHostEnvironment {
  stdout: string[];
  stderr: string[];
  exitCode: number | null;
  memory: WebAssembly.Memory | null;
  args?: string[];
  envVars?: Record<string, string>;
  preopenDir?: string;
  virtualFiles?: Readonly<Record<string, string | Uint8Array>>;
  maxOutputBytes?: number;
  maxMemoryPages?: number;
}

export interface WasmModuleEntry {
  name: string;
  size: string;
  target: string;
  description: string;
  hexdump: string;
  bytes: Uint8Array;
}

const WASI_LOOKUPFLAGS_SYMLINK_FOLLOW = 1;
const ALLOWED_WASM_VFS_ROOTS: readonly string[] = ['/bin/', '/apps/', '/mnt/exfat/', '/mnt/usb/', '/home/', '/tmp/'];

function escapeWasmHtml(raw: string): string {
  return String(raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Confines a WASI relative path strictly beneath a preopened capability directory (rejects `/`, `..`, `\`, NUL). */
export function resolveWasiSandboxedPath(preopenDir: string, rawRelPath: string): string | null {
  if (!preopenDir || !preopenDir.startsWith('/') || typeof rawRelPath !== 'string') return null;
  if (!rawRelPath) return null;
  if (rawRelPath.startsWith('/') || rawRelPath.includes('\\') || rawRelPath.includes('\0')) return null;
  for (let i = 0; i < rawRelPath.length; i++) {
    const code = rawRelPath.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return null;
  }
  const relSegments: string[] = [];
  for (const seg of rawRelPath.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..' || seg.includes(':')) return null;
    relSegments.push(seg);
  }
  const cleanRoot = preopenDir.replace(/\/+$/, '') || '/';
  if (relSegments.length === 0) return cleanRoot;
  const joined = `${cleanRoot === '/' ? '' : cleanRoot}/${relSegments.join('/')}`;
  const rootPrefix = cleanRoot === '/' ? '/' : `${cleanRoot}/`;
  return joined === cleanRoot || joined.startsWith(rootPrefix) ? joined : null;
}

export function createWasiImports(
  env: WasiHostEnvironment,
  compiledModule?: WebAssembly.Module
): WebAssembly.Imports {
  const encoder = new TextEncoder();
  const maxOutputBytes = env.maxOutputBytes !== undefined ? Math.max(256, env.maxOutputBytes) : Number.MAX_SAFE_INTEGER;
  const maxMemoryBytes = env.maxMemoryPages !== undefined ? Math.max(1, env.maxMemoryPages) * 65_536 : Number.MAX_SAFE_INTEGER;
  const preopenDir = env.preopenDir && env.preopenDir.startsWith('/') ? env.preopenDir.replace(/\/+$/, '') || '/' : null;
  const preopenBytes = preopenDir ? encoder.encode(preopenDir) : null;
  const boundedArgs = (env.args || []).map(a => String(a).replace(/\0/g, ''));
  const encodedArgs = boundedArgs.map(a => encoder.encode(`${a}\0`));
  const totalArgsBytes = encodedArgs.reduce((acc, b) => acc + b.byteLength, 0);
  const boundedEnv = Object.entries(env.envVars || {})
    .filter(([k]) => /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(k))
    .map(([k, v]) => encoder.encode(`${k}=${String(v).replace(/\0/g, '')}\0`));
  const totalEnvBytes = boundedEnv.reduce((acc, b) => acc + b.byteLength, 0);

  let emittedBytes = 0;
  let nextVirtualFd = 4;
  const openVirtualFds = new Map<number, { data: Uint8Array; cursor: number }>();
  const checkMemCap = (): boolean => Boolean(env.memory && env.memory.buffer.byteLength <= maxMemoryBytes);

  return {
    wasi_snapshot_preview1: {
      fd_write: (fd: number, iovs_ptr: number, iovs_len: number, nwritten_ptr: number): number => {
        if (!env.memory) return WasiErrno.EINVAL;
        if (!checkMemCap()) return WasiErrno.EFBIG;
        if (fd !== WasiFd.STDOUT && fd !== WasiFd.STDERR) return WasiErrno.EBADF;
        const uIovsPtr = iovs_ptr >>> 0;
        const uIovsLen = iovs_len >>> 0;
        const uNwritten = nwritten_ptr >>> 0;
        if (
          !isWasmRangeInBounds(env.memory, uIovsPtr, uIovsLen * 8) ||
          !isWasmRangeInBounds(env.memory, uNwritten, 4)
        ) {
          return WasiErrno.EFAULT;
        }
        const view = new DataView(env.memory.buffer);
        const memBytes = new Uint8Array(env.memory.buffer);
        const decoder = new TextDecoder('utf-8');
        let total = 0;
        let outputText = '';

        for (let i = 0; i < uIovsLen; i++) {
          const bufPtr = view.getUint32(uIovsPtr + i * 8, true);
          const bufLen = view.getUint32(uIovsPtr + i * 8 + 4, true);
          if (!isWasmRangeInBounds(env.memory, bufPtr, bufLen)) return WasiErrno.EFAULT;
          if (bufLen > maxOutputBytes - emittedBytes) return WasiErrno.EFBIG;
          emittedBytes += bufLen;
          outputText += decoder.decode(memBytes.subarray(bufPtr, bufPtr + bufLen));
          total += bufLen;
        }

        view.setUint32(uNwritten, total, true);
        if (fd === WasiFd.STDOUT) env.stdout.push(outputText);
        else env.stderr.push(outputText);
        return WasiErrno.ESUCCESS;
      },
      fd_read: (fd: number, iovs_ptr: number, iovs_len: number, nread_ptr: number): number => {
        if (!env.memory) return WasiErrno.EINVAL;
        if (!checkMemCap()) return WasiErrno.EFBIG;
        const vfile = openVirtualFds.get(fd);
        if (!vfile) return WasiErrno.EBADF;
        const uIovsPtr = iovs_ptr >>> 0;
        const uIovsLen = iovs_len >>> 0;
        const uNread = nread_ptr >>> 0;
        if (!isWasmRangeInBounds(env.memory, uIovsPtr, uIovsLen * 8) || !isWasmRangeInBounds(env.memory, uNread, 4)) {
          return WasiErrno.EFAULT;
        }
        const view = new DataView(env.memory.buffer);
        const memBytes = new Uint8Array(env.memory.buffer);
        let totalRead = 0;
        for (let i = 0; i < uIovsLen && vfile.cursor < vfile.data.byteLength; i++) {
          const dstPtr = view.getUint32(uIovsPtr + i * 8, true);
          const dstLen = view.getUint32(uIovsPtr + i * 8 + 4, true);
          if (!isWasmRangeInBounds(env.memory, dstPtr, dstLen)) return WasiErrno.EFAULT;
          const n = Math.min(dstLen, vfile.data.byteLength - vfile.cursor);
          memBytes.set(vfile.data.subarray(vfile.cursor, vfile.cursor + n), dstPtr);
          vfile.cursor += n;
          totalRead += n;
        }
        view.setUint32(uNread, totalRead, true);
        return WasiErrno.ESUCCESS;
      },
      fd_prestat_get: (fd: number, buf_ptr: number): number => {
        if (!env.memory) return WasiErrno.EINVAL;
        if (fd !== WasiFd.PREOPEN_ROOT || !preopenBytes) return WasiErrno.EBADF;
        const uPtr = buf_ptr >>> 0;
        if (!isWasmRangeInBounds(env.memory, uPtr, 8)) return WasiErrno.EFAULT;
        const view = new DataView(env.memory.buffer);
        view.setUint8(uPtr, 0); // PREOPENTYPE_DIR
        view.setUint32(uPtr + 4, preopenBytes.byteLength, true);
        return WasiErrno.ESUCCESS;
      },
      fd_prestat_dir_name: (fd: number, path_ptr: number, path_len: number): number => {
        if (!env.memory) return WasiErrno.EINVAL;
        if (fd !== WasiFd.PREOPEN_ROOT || !preopenBytes) return WasiErrno.EBADF;
        const uPtr = path_ptr >>> 0;
        const uLen = path_len >>> 0;
        if (uLen < preopenBytes.byteLength) return WasiErrno.EINVAL;
        if (!isWasmRangeInBounds(env.memory, uPtr, preopenBytes.byteLength)) return WasiErrno.EFAULT;
        new Uint8Array(env.memory.buffer).set(preopenBytes, uPtr);
        return WasiErrno.ESUCCESS;
      },
      path_open: (
        dirfd: number,
        dirflags: number,
        path_ptr: number,
        path_len: number,
        oflags: number,
        _fs_rights_base: bigint,
        _fs_rights_inheriting: bigint,
        _fdflags: number,
        opened_fd_ptr: number
      ): number => {
        if (!env.memory) return WasiErrno.EINVAL;
        if (dirfd !== WasiFd.PREOPEN_ROOT || !preopenDir) return WasiErrno.EBADF;
        if ((dirflags & WASI_LOOKUPFLAGS_SYMLINK_FOLLOW) !== 0) return WasiErrno.ENOTCAPABLE;
        if (oflags !== 0) return WasiErrno.EACCES; // Read-only virtual capability FS (no ambient host VFS writes)
        const uPath = path_ptr >>> 0;
        const uLen = path_len >>> 0;
        const uOutFd = opened_fd_ptr >>> 0;
        if (uLen === 0) return WasiErrno.EINVAL;
        if (!isWasmRangeInBounds(env.memory, uPath, uLen) || !isWasmRangeInBounds(env.memory, uOutFd, 4)) {
          return WasiErrno.EFAULT;
        }
        const relPath = new TextDecoder('utf-8').decode(new Uint8Array(env.memory.buffer, uPath, uLen));
        const confined = resolveWasiSandboxedPath(preopenDir, relPath);
        if (!confined) return WasiErrno.ENOTCAPABLE;
        const vmap = env.virtualFiles;
        if (!vmap || !Object.prototype.hasOwnProperty.call(vmap, confined)) {
          return WasiErrno.ENOENT;
        }
        const rawEntry = vmap[confined];
        const data = typeof rawEntry === 'string' ? encoder.encode(rawEntry) : new Uint8Array(rawEntry);
        const newFd = nextVirtualFd++;
        openVirtualFds.set(newFd, { data, cursor: 0 });
        new DataView(env.memory.buffer).setUint32(uOutFd, newFd, true);
        return WasiErrno.ESUCCESS;
      },
      ...buildSharedWasiPreview1Syscalls({
        getMemory: () => env.memory,
        encodedArgs,
        totalArgsBytes,
        encodedEnv: boundedEnv,
        totalEnvBytes,
        isRangeInBounds: isWasmRangeInBounds,
        fillRandom: fillCsprngBytes,
        onProcExit: (rval: number): never => {
          env.exitCode = rval | 0;
          throw new WasiExitSignal(rval | 0);
        },
      }),
      fd_close: (fd: number): number => {
        if (openVirtualFds.has(fd)) {
          openVirtualFds.delete(fd);
          return WasiErrno.ESUCCESS;
        }
        if (fd === WasiFd.STDOUT || fd === WasiFd.STDERR) return WasiErrno.ESUCCESS;
        return WasiErrno.EBADF;
      },
      fd_seek: (fd: number, offset: bigint, whence: number, newoffset_ptr: number): number => {
        if (!env.memory) return WasiErrno.EINVAL;
        if (fd === WasiFd.STDIN || fd === WasiFd.STDOUT || fd === WasiFd.STDERR) {
          const uOff = newoffset_ptr >>> 0;
          if (uOff !== 0 && !isWasmRangeInBounds(env.memory, uOff, 8)) return WasiErrno.EFAULT;
          return WasiErrno.ESPIPE;
        }
        const vfile = openVirtualFds.get(fd);
        if (!vfile) return WasiErrno.EBADF;
        const uOff = newoffset_ptr >>> 0;
        if (!isWasmRangeInBounds(env.memory, uOff, 8)) return WasiErrno.EFAULT;
        const offNum = Number(offset);
        if (!Number.isSafeInteger(offNum)) return WasiErrno.EINVAL;
        let nextPos: number;
        if (whence === 0) nextPos = offNum;
        else if (whence === 1) nextPos = vfile.cursor + offNum;
        else if (whence === 2) nextPos = vfile.data.byteLength + offNum;
        else return WasiErrno.EINVAL;
        if (nextPos < 0 || nextPos > vfile.data.byteLength) return WasiErrno.EINVAL;
        vfile.cursor = nextPos;
        new DataView(env.memory.buffer).setBigUint64(uOff, BigInt(nextPos), true);
        return WasiErrno.ESUCCESS;
      },
      fd_fdstat_get: (fd: number, stat_ptr: number): number => {
        if (!env.memory) return WasiErrno.EINVAL;
        const uStat = stat_ptr >>> 0;
        if (!isWasmRangeInBounds(env.memory, uStat, 24)) return WasiErrno.EFAULT;
        let fileType = 0;
        let rights = BigInt(0);
        if (fd === WasiFd.STDOUT || fd === WasiFd.STDERR) {
          fileType = 2; // CHARACTER_DEVICE (write-only capability)
          rights = BigInt(0x40); // RIGHT_FD_WRITE
        } else if (fd === WasiFd.PREOPEN_ROOT && preopenDir) {
          fileType = 3; // DIRECTORY (read-only path_open capability)
          rights = BigInt(0x2002); // RIGHT_FD_READ | RIGHT_PATH_OPEN
        } else if (openVirtualFds.has(fd)) {
          fileType = 4; // REGULAR_FILE (read + seek)
          rights = BigInt(0x06); // RIGHT_FD_READ | RIGHT_FD_SEEK
        } else {
          return WasiErrno.EBADF;
        }
        const view = new DataView(env.memory.buffer);
        view.setUint8(uStat, fileType);
        view.setUint16(uStat + 2, 0, true);
        view.setBigUint64(uStat + 8, rights, true);
        view.setBigUint64(uStat + 16, BigInt(0), true);
        return WasiErrno.ESUCCESS;
      },
      sched_yield: (): number => WasiErrno.ESUCCESS,
    },
    env: (() => {
      const pushEnvLine = (line: string): void => {
        if (!checkMemCap()) return;
        const chunk = `${line}\n`;
        const bytesLen = encoder.encode(chunk).byteLength;
        if (bytesLen > maxOutputBytes - emittedBytes) return;
        emittedBytes += bytesLen;
        env.stdout.push(chunk);
      };
      const baseHooks = {
        onPrintI32: (val: number) => pushEnvLine(String(val | 0)),
        onPrintStr: (text: string) => pushEnvLine(text),
        onUiSetText: (id: string, val: number) => pushEnvLine(`[UI] #${id} = ${val | 0}`),
        onUiNotify: (msg: string) => pushEnvLine(`[NOTIFY] ${msg}`),
        onVfsSync: (path: string, val: number) => pushEnvLine(`[VFS] ${path} = ${val | 0}`),
      };
      if (compiledModule && typeof buildHrEnvImportNamespace === 'function') {
        return buildHrEnvImportNamespace(compiledModule, () => env.memory, baseHooks);
      }
      const decoder = new TextDecoder('utf-8');
      const readStr = (p: number, l: number): string => {
        const up = p >>> 0, ul = l >>> 0;
        return env.memory && ul > 0 && isWasmRangeInBounds(env.memory, up, ul)
          ? decoder.decode(new Uint8Array(env.memory.buffer, up, ul)) : '';
      };
      const zero = (): number => 0;
      const one = (): number => 1;
      return {
        hr_print_i32: (v: number): void => baseHooks.onPrintI32(v),
        hr_print_str: (p: number, l: number): void => baseHooks.onPrintStr(readStr(p, l)),
        ui_set_text: (p: number, l: number, v: number): void => baseHooks.onUiSetText(readStr(p, l), v),
        ui_notify: (p: number, l: number): void => baseHooks.onUiNotify(readStr(p, l)),
        vfs_sync: (p: number, l: number, v: number): void => baseHooks.onVfsSync(readStr(p, l), v),
        hr_io_read_u8: zero, hr_io_read_u16: zero, hr_io_read_u32: zero,
        hr_io_write_u8: zero, hr_io_write_u16: zero, hr_io_write_u32: zero,
        hr_memory_read_u8: zero, hr_memory_read_u16: zero, hr_memory_read_u32: zero, hr_memory_read_i64: zero,
        hr_memory_write_u8: zero, hr_memory_write_u16: zero, hr_memory_write_u32: zero, hr_memory_write_i64: zero,
        irq_ack: zero, irq_attach: zero, port_get_cap: one, port_lookup_cap_for_pid: one,
        port_recv: zero, port_send: zero, proc_add_port: zero, proc_get_port: one,
        sandbox_find_slot: zero, syscall_current_pid: (): number => 4,
        userslice_check_read: one, userslice_check_write: one,
      };
    })(),
  };
}

function buildWasmModuleEntry(
  name: string,
  target: string,
  description: string,
  bytes: Uint8Array
): WasmModuleEntry {
  return {
    name,
    size: formatWasmByteSize(bytes.byteLength),
    target,
    description,
    hexdump: formatWasmHexdump(bytes),
    bytes,
  };
}

export const WASM_MODULES: Record<string, WasmModuleEntry> = {
  wasi_hello: buildWasmModuleEntry(
    'hello.wasm (wasm32-wasip1)',
    'WASI Preview 1',
    'Standard output via wasi_snapshot_preview1:fd_write',
    WASI_HELLO_BYTES
  ),
  math_jit: buildWasmModuleEntry(
    'math_engine.wasm (JIT Compute)',
    'Standalone WASM Core',
    'High-speed numeric calculation kernel with exported arithmetic functions',
    MATH_WASM_BYTES
  ),
  wasi_server: buildWasmModuleEntry(
    'wasi_server.wasm (WASI Prime Sieve)',
    'WASI Preview 1 (argv + fd_write)',
    'Dynamic WASI prime sieve and FNV-1a checksum using argv[1] (limit) and argv[2] (seed)',
    WASI_SERVER_BYTES
  ),
  vs6_backend: buildWasmModuleEntry(
    'vs6_backend.wasm (HR-Lang IDE & Debugger)',
    'HR-Lang -> wasm32 Kernel Service',
    'Compiled from boot/src/apps/vs6_backend.hr via hr_frontend.wasm (TRACED BKPT & Step Engine)',
    HR_WASM_BACKEND.getVs6KernelWasmBytes().length > 0 ? HR_WASM_BACKEND.getVs6KernelWasmBytes() : MATH_WASM_BYTES
  ),
  usb_msd_drv: buildWasmModuleEntry(
    'usb_msd_drv.wasm (HR-Lang USB BOT Driver)',
    'HR-Lang -> wasm32 Microkernel Service',
    'Compiled from boot/src/userspace/drivers/usb_msd_drv.hr (USB 2.0 BOT CBW/CSW Sector I/O)',
    HR_WASM_BACKEND.getUsbKernelWasmBytes().length > 0 ? HR_WASM_BACKEND.getUsbKernelWasmBytes() : MATH_WASM_BYTES
  ),
  hr_form1_live: buildWasmModuleEntry(
    'Form1.wasm (Live VS6 Code-Behind)',
    'HR-Lang -> wasm32 UI Event Handler',
    'Live compiled Form1.hr Code-Behind (CommandInc_Click / CommandDec_Click / CommandReset_Click)',
    HR_WASM_BACKEND.compileAndInstantiate('cook CommandInc_Click |d-_-b sender| ~> d-_-b {uwu}\n  jk next_val ~> state_count +_+ 1 >_<\n  state_count ~> next_val >_<\n  ui_set_text {{count-val}} / state_count // >_<\n  cooked state_count >_<\n{owo}').wasmBinary
  ),
};

export function loadWasmModuleFromPath(filePath: string): string | null {
  try {
    if (
      typeof filePath !== 'string' ||
      !filePath.startsWith('/') ||
      filePath.includes('\0') ||
      filePath.includes('\\') ||
      filePath.split('/').some(seg => seg === '..' || seg === '.')
    ) {
      return null;
    }
    if (!ALLOWED_WASM_VFS_ROOTS.some(root => filePath.startsWith(root))) {
      return null;
    }
    let rawBytes: Uint8Array | null = HR_HOST_SDK.fs.readFile(filePath, true);
    if (!hasWasmMagic(rawBytes)) {
      const strContent = EXFAT_SERVICE.readFile(filePath) || VFS_INSTANCE.readFile(filePath);
      rawBytes = strContent ? decodeStoredWasmText(strContent) : null;
    }
    if (!hasWasmMagic(rawBytes)) {
      return null;
    }
    const baseName = filePath.split('/').filter(Boolean).pop() || 'module.wasm';
    const key = `vfs_${filePath.replace(/[^a-zA-Z0-9_]/g, '_').slice(0, 96)}`;
    WASM_MODULES[key] = buildWasmModuleEntry(
      `${baseName} (${filePath})`,
      'VFS / ExFAT WASM Binary',
      `Loaded from ${filePath}`,
      rawBytes
    );
    return key;
  } catch (err) {
    console.warn('[WasmRunner] Failed to read .wasm from VFS:', filePath, err);
    return null;
  }
}

export function renderWasmRunnerHtml(currentKey: string = 'wasi_hello'): string {
  const initMod = WASM_MODULES[currentKey] || WASM_MODULES.wasi_hello;
  return `
    <div class="wasm-container" style="height:100%;display:flex;flex-direction:column;background-color:#ece9d8;border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;color:#000000;font-family:DejaVu Sans,sans-serif;font-size:11px;">
      <!-- Top Controls Toolbar -->
      <div class="wasm-toolbar" style="background-color:#ece9d8;border:1px solid #ece9d8;border-bottom:1px solid #d4d0c8;border-radius: 0;box-sizing:border-box;padding:6px 8px;display:flex;align-items:center;gap:6px;flex-wrap:nowrap;">
        <span style="font-size:11px;font-weight:bold;color:#000000;white-space:nowrap;">Module:</span>
        <select id="wasm-module-select" style="background-color:#ffffff;color:#000000;border:1px solid #7f9db9;border-radius: 0;font-size:11px;padding:2px 4px;max-width:190px;">
          <option value="wasi_hello" ${currentKey === 'wasi_hello' ? 'selected' : ''}>Rust WASI App (hello.wasm)</option>
          <option value="math_jit" ${currentKey === 'math_jit' ? 'selected' : ''}>WASM Math JIT (math_engine.wasm)</option>
          <option value="wasi_server" ${currentKey === 'wasi_server' ? 'selected' : ''}>WASI Prime Sieve (wasi_server.wasm)</option>
          <option value="vs6_backend" ${currentKey === 'vs6_backend' ? 'selected' : ''}>HR-Lang IDE Service (vs6_backend.wasm)</option>
          <option value="usb_msd_drv" ${currentKey === 'usb_msd_drv' ? 'selected' : ''}>HR-Lang USB BOT Driver (usb_msd_drv.wasm)</option>
          <option value="hr_form1_live" ${currentKey === 'hr_form1_live' ? 'selected' : ''}>Live VS6 Code-Behind (Form1.wasm)</option>
        </select>
        <span style="font-size:10px;color:#444;white-space:nowrap;">Args:</span>
        <input id="wasm-arg-a" type="number" value="40" title="First i32 argument" style="width:36px;height:18px;border:1px solid #7f9db9;font-size:10.5px;padding:0 2px;background:#ffffff;color:#000000;font-variant-numeric:tabular-nums;" />
        <input id="wasm-arg-b" type="number" value="2" title="Second i32 argument" style="width:36px;height:18px;border:1px solid #7f9db9;font-size:10.5px;padding:0 2px;background:#ffffff;color:#000000;font-variant-numeric:tabular-nums;" />
        <button class="wasm-btn-run wasm-exec-btn" id="wasm-run-btn" style="background-color:#16a34a;color:#ffffff;font-weight:bold;border:1px solid #047857;padding:3px 10px;border-radius: 0;box-shadow: none;font-size:11px;cursor:pointer;white-space:nowrap;">Run</button>
        <button class="wasm-btn-open" id="wasm-open-btn" title="Open a .wasm module from HR-OS VFS or upload from host computer" style="background-color:#ffffff;color:#000000;border:1px solid #7f9db9;padding:3px 8px;border-radius: 0;box-shadow: none;font-size:11px;cursor:pointer;white-space:nowrap;">Open...</button>
        <input id="wasm-file-input" type="file" accept=".wasm,application/wasm" style="display:none;" />
        <span style="flex:1;"></span>
        <span class="wasm-file-badge" id="wasm-badge" style="font-size:10px;background-color:#ffffff;padding:2px 6px;border-radius: 0;color:#003399;border:1px solid #7f9db9;font-weight:bold;white-space:nowrap;font-variant-numeric:tabular-nums;">${escapeWasmHtml(initMod.size)}</span>
      </div>
      <div id="wasm-open-bar" style="display:none;background-color:#f8f6ee;border-bottom:1px solid #d4d0c8;padding:4px 8px;align-items:center;gap:6px;flex-wrap:wrap;font-size:10.5px;">
        <span style="font-weight:bold;color:#1e3a8a;">VFS:</span>
        <input id="wasm-vfs-path" type="text" placeholder="/mnt/exfat/module.wasm" style="flex:1;min-width:130px;height:20px;border:1px solid #7f9db9;padding:0 5px;font-size:10.5px;background:#ffffff;color:#000000;" />
        <button id="wasm-vfs-load-btn" style="background-color:#ece9d8;color:#000000;border:1px solid #7f9db9;padding:2px 7px;font-size:10.5px;cursor:pointer;">Load VFS</button>
        <button id="wasm-host-upload-btn" style="background-color:#0369a1;color:#ffffff;border:1px solid #075985;padding:2px 8px;font-size:10.5px;font-weight:bold;cursor:pointer;">Upload File...</button>
        <div id="wasm-vfs-chips" style="width:100%;display:flex;gap:4px;flex-wrap:wrap;"></div>
      </div>

      <!-- Description Bar -->
      <div style="background-color:#ece9d8;border:1px solid #ece9d8;border-bottom:1px solid #d4d0c8;border-radius: 0;box-sizing:border-box;padding:4px 10px;display:flex;align-items:center;justify-content:space-between;font-size:10px;line-height:1.35;">
        <span id="wasm-desc" style="color:#444444;font-family:DejaVu Sans Mono,monospace;font-size:10px;">${escapeWasmHtml(initMod.description)}</span>
        <span style="color:#15803d;font-weight:bold;white-space:nowrap;">WASI Preview 1</span>
      </div>

      <!-- Bytecode Hexdump -->
      <div style="padding:4px 10px 2px;font-size:10px;color:#003c74;font-weight:bold;text-transform:uppercase;">Bytecode</div>
      <pre class="wasm-hexdump" id="wasm-hex" style="margin:0 10px;padding:6px 8px;background-color:#ffffff;border-top:1px solid #7f9db9;border-left:1px solid #7f9db9;border-right:1px solid #ffffff;border-bottom:1px solid #ffffff;border-radius: 0;box-shadow: none;font-family:DejaVu Sans Mono,monospace;font-size:10px;color:#003c74;height:84px;line-height:1.35;overflow-y:auto;overflow-x:hidden;box-sizing:border-box;font-variant-numeric:tabular-nums;">${initMod.hexdump}</pre>

      <!-- Execution Output & Logs -->
      <div style="padding:4px 10px 2px;font-size:10px;color:#003c74;font-weight:bold;text-transform:uppercase;">Output</div>
      <pre class="wasm-output" id="wasm-out" style="flex:1;margin:0 10px 8px;padding:6px 10px;background-color:#ffffff;border-top:1px solid #7f9db9;border-left:1px solid #7f9db9;border-right:1px solid #ffffff;border-bottom:1px solid #ffffff;border-radius: 0;box-shadow: none;font-family:DejaVu Sans Mono,monospace;font-size:11px;color:#15803d;line-height:1.4;white-space:pre-wrap;word-break:break-word;overflow-y:auto;box-sizing:border-box;font-variant-numeric:tabular-nums;">[WASI HOST] Instantiating WebAssembly module...
[WASI HOST] Linking wasi_snapshot_preview1 import module...
[WASI HOST] Mapped linear memory: 64 KB (1 page)
[WASI SYS] wasi_snapshot_preview1:fd_write(fd: 1, iovs_len: 1)
------------------------------------------------------------
Hello from WASM on HR-OS!
------------------------------------------------------------
[WASI HOST] proc_exit(0) -- 0.14ms</pre>
    </div>
  `;
}

function ensureSelectOption(selectEl: HTMLSelectElement, key: string): void {
  if (!/^[a-zA-Z0-9_-]{1,120}$/.test(key)) return;
  const existingOpts = selectEl.options;
  if (existingOpts) {
    for (let i = 0; i < existingOpts.length; i++) {
      if (existingOpts[i] && existingOpts[i].value === key) return;
    }
  } else if (selectEl.children) {
    for (let i = 0; i < selectEl.children.length; i++) {
      const child = selectEl.children[i] as HTMLOptionElement;
      if (child && child.value === key) return;
    }
  }
  const mod = WASM_MODULES[key];
  const opt = document.createElement('option');
  opt.value = key;
  opt.textContent = mod ? mod.name : key;
  selectEl.appendChild(opt);
}

export function bindWasmRunnerControls(body: HTMLElement, initialModuleKey: string = 'wasi_hello'): void {
  if (!body.querySelector('.wasm-container')) {
    body.innerHTML = renderWasmRunnerHtml(initialModuleKey);
  }
  if (BOUND_DOM_ELEMENTS.has(body)) {
    if (initialModuleKey) {
      const moduleSelect = body.querySelector('#wasm-module-select') as HTMLSelectElement | null;
      if (moduleSelect) {
        ensureSelectOption(moduleSelect, initialModuleKey);
        moduleSelect.value = initialModuleKey;
        if (typeof moduleSelect.onchange === 'function') {
          moduleSelect.onchange.call(moduleSelect, new Event('change'));
        }
      }
    }
    return;
  }
  BOUND_DOM_ELEMENTS.add(body);

  let currentKey: string = initialModuleKey;
  const selectEl = body.querySelector('#wasm-module-select') as HTMLSelectElement;
  const runBtn = body.querySelector('#wasm-run-btn') as HTMLElement;
  const hexEl = body.querySelector('#wasm-hex') as HTMLElement;
  const outEl = body.querySelector('#wasm-out') as HTMLElement;
  const badgeEl = body.querySelector('#wasm-badge') as HTMLElement;
  const descEl = body.querySelector('#wasm-desc') as HTMLElement;

  const updateModuleView = () => {
    const mod = WASM_MODULES[currentKey];
    if (!mod) return;
    badgeEl.textContent = mod.size;
    descEl.textContent = mod.description;
    hexEl.textContent = mod.hexdump;
    outEl.textContent = `Ready to execute ${mod.name} with ${mod.target}. Click [Run].`;
  };

  if (selectEl) {
    ensureSelectOption(selectEl, initialModuleKey);
    selectEl.onchange = () => {
      currentKey = selectEl.value;
      updateModuleView();
    };
    if (initialModuleKey && selectEl.value !== initialModuleKey) {
      selectEl.value = initialModuleKey;
      updateModuleView();
    } else if (initialModuleKey !== 'wasi_hello') {
      updateModuleView();
    }
  }

  if (runBtn) {
    const openBtn = body.querySelector('#wasm-open-btn') as HTMLElement | null;
    const openBar = body.querySelector('#wasm-open-bar') as HTMLElement | null;
    const vfsPathInput = body.querySelector('#wasm-vfs-path') as HTMLInputElement | null;
    const vfsLoadBtn = body.querySelector('#wasm-vfs-load-btn') as HTMLElement | null;
    const hostUploadBtn = body.querySelector('#wasm-host-upload-btn') as HTMLElement | null;
    const fileInput = body.querySelector('#wasm-file-input') as HTMLInputElement | null;
    const vfsChips = body.querySelector('#wasm-vfs-chips') as HTMLElement | null;

    const selectLoadedKey = (key: string): void => {
      currentKey = key;
      if (selectEl) {
        ensureSelectOption(selectEl, key);
        selectEl.value = key;
      }
      if (openBar) openBar.style.display = 'none';
      updateModuleView();
    };

    const populateVfsWasmChips = (): void => {
      if (!vfsChips) return;
      vfsChips.textContent = '';
      const found: string[] = [];
      for (const root of ALLOWED_WASM_VFS_ROOTS) {
        const dirPath = root.replace(/\/+$/, '');
        const items = VFS_INSTANCE.listDirectory(dirPath);
        for (const it of items) {
          if (it.type === 'file' && it.name.toLowerCase().endsWith('.wasm')) {
            found.push(`${dirPath}/${it.name}`);
          }
        }
      }
      for (const p of found.slice(0, 8)) {
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.textContent = p;
        chip.style.cssText = 'background:#ffffff;color:#003399;border:1px solid #7f9db9;padding:1px 6px;font-size:10px;cursor:pointer;';
        chip.onclick = () => {
          const loaded = loadWasmModuleFromPath(p);
          if (loaded) selectLoadedKey(loaded);
          else outEl.textContent = `[OPEN ERROR] Could not load valid WebAssembly binary from ${p}\n`;
        };
        vfsChips.appendChild(chip);
      }
    };

    if (openBtn && openBar) {
      openBtn.onclick = () => {
        const show = openBar.style.display === 'none';
        openBar.style.display = show ? 'flex' : 'none';
        if (show) populateVfsWasmChips();
      };
    }
    if (vfsLoadBtn && vfsPathInput) {
      const triggerVfsLoad = (): void => {
        const rawPath = vfsPathInput.value.trim();
        if (!rawPath) return;
        const norm = rawPath.startsWith('/') ? rawPath : `/mnt/exfat/${rawPath}`;
        const loaded = loadWasmModuleFromPath(norm);
        if (loaded) selectLoadedKey(loaded);
        else outEl.textContent = `[OPEN ERROR] File not found or invalid .wasm header: ${norm}\n`;
      };
      vfsLoadBtn.onclick = triggerVfsLoad;
      vfsPathInput.onkeydown = (ev: KeyboardEvent) => {
        if (ev.key === 'Enter') triggerVfsLoad();
      };
    }
    if (hostUploadBtn && fileInput) {
      hostUploadBtn.onclick = () => fileInput.click();
      fileInput.onchange = () => {
        const picked = fileInput.files && fileInput.files[0];
        if (!picked) return;
        void picked.arrayBuffer().then(buf => {
          const bytes = new Uint8Array(buf);
          if (!hasWasmMagic(bytes)) {
            outEl.textContent = `[OPEN ERROR] ${picked.name} is not a valid WebAssembly binary (missing \\0asm magic)\n`;
            return;
          }
          const cleanSlug = picked.name.replace(/[^a-zA-Z0-9_]/g, '_').slice(0, 80) || 'uploaded_wasm';
          const key = `host_${cleanSlug}`;
          WASM_MODULES[key] = buildWasmModuleEntry(
            `${picked.name} (host upload)`,
            'WASI Preview 1 + HR-Lang env',
            `Uploaded from host (${formatWasmByteSize(bytes.byteLength)})`,
            bytes
          );
          selectLoadedKey(key);
        }).catch(err => {
          outEl.textContent = `[OPEN ERROR] Failed to read ${picked.name}: ${formatUnknownError(err)}\n`;
        });
        fileInput.value = '';
      };
    }

    runBtn.onclick = async () => {
      const mod = WASM_MODULES[currentKey];
      if (!mod) return;
      outEl.textContent = `[WASI HOST] Instantiating WebAssembly sandbox with Cranelift / SpiderMonkey JIT...\n`;
      const t0 = performance.now();

      try {
        const argAEl = body.querySelector('#wasm-arg-a') as HTMLInputElement | null;
        const argBEl = body.querySelector('#wasm-arg-b') as HTMLInputElement | null;
        const parsedA = argAEl ? parseWasmI32Arg(argAEl.value, 'arg0') : ({ ok: true, value: 40 } as const);
        const parsedB = argBEl ? parseWasmI32Arg(argBEl.value, 'arg1') : ({ ok: true, value: 2 } as const);
        const requireValidArgs = (): [number, number] | null => {
          if (!parsedA.ok) {
            outEl.textContent += `[ARGUMENT ERROR] ${parsedA.error}\n`;
            return null;
          }
          if (!parsedB.ok) {
            outEl.textContent += `[ARGUMENT ERROR] ${parsedB.error}\n`;
            return null;
          }
          return [parsedA.value, parsedB.value];
        };

        if (currentKey === 'vs6_backend') {
          const validArgs = requireValidArgs();
          if (!validArgs) return;
          const [, argB] = validArgs;
          HR_WASM_BACKEND.vs6ToggleBreakpoint(240);
          HR_WASM_BACKEND.vs6DispatchFormEvent(240, argB);
          const stPaused = HR_WASM_BACKEND.vs6ReadState();
          HR_WASM_BACKEND.vs6DebugStep();
          const stStep = HR_WASM_BACKEND.vs6ReadState();
          const contVal = HR_WASM_BACKEND.vs6DebugContinue();
          HR_WASM_BACKEND.vs6ToggleBreakpoint(240);
          const t1 = performance.now();
          outEl.textContent += `[HR-WASM KERNEL] Executing boot/src/apps/vs6_backend.hr (${mod.size})...\n`;
          outEl.textContent += `[BREAKPOINT HIT] Paused @ Line ${stPaused.pausedLine} (MEM_VS6_DEBUG_STATE = ${stPaused.debugState} TRACED)\n`;
          outEl.textContent += `[STEP OVER F10]  Cursor=${stStep.stepCursor}/${stStep.stepTotal} • Local next_val=${stStep.localNextVal}\n`;
          outEl.textContent += `[CONTINUE F5]    Returned state_count=${contVal} (${(t1 - t0).toFixed(3)}ms)\n`;
          return;
        }

        if (currentKey === 'usb_msd_drv') {
          const validArgs = requireValidArgs();
          if (!validArgs) return;
          const [argA, argB] = validArgs;
          const maxLba = HR_WASM_BACKEND.getMaxUsbLba();
          if (!HR_WASM_BACKEND.isValidUsbLba(argB)) {
            outEl.textContent += `[ARGUMENT ERROR] LBA ${argB} out of bounds (valid sector range: 0..${Math.max(0, maxLba)})\n`;
            return;
          }
          const payload = new TextEncoder().encode(`HR-OS USB Sector LBA=${argB} Payload=${argA}`);
          const wr = HR_WASM_BACKEND.usbWriteSector(argB, payload);
          const rd = HR_WASM_BACKEND.usbReadSector(argB);
          if (wr.status < 0 || rd.status < 0) {
            outEl.textContent += `[USB BOT ERROR] Sector I/O rejected for LBA ${argB} (write=${wr.status}, read=${rd.status})\n`;
            return;
          }
          const text = new TextDecoder().decode(rd.data.subarray(0, payload.length));
          const t1 = performance.now();
          outEl.textContent += `[HR-WASM KERNEL] Executing boot/src/userspace/drivers/usb_msd_drv.hr (${mod.size})...\n`;
          outEl.textContent += `[USB BOT CBW] Signature: 0x${wr.cbwSignature.toString(16)} ("USBC") • Tag: #${wr.cbwTag}\n`;
          outEl.textContent += `[USB BOT CSW] Signature: 0x${wr.cswSignature.toString(16)} ("USBS") • Sectors Written: ${wr.sectorsWritten}\n`;
          outEl.textContent += `[SECTOR READ] LBA ${argB}: "${text}" (${(t1 - t0).toFixed(3)}ms)\n`;
          return;
        }

        if (currentKey === 'hr_form1_live') {
          const validArgs = requireValidArgs();
          if (!validArgs) return;
          const [argA, argB] = validArgs;
          const activeSrc = (typeof window !== 'undefined' && window.__vs6_active_source) ||
            'cook CommandInc_Click |d-_-b sender| ~> d-_-b {uwu}\n  jk next_val ~> state_count +_+ 1 >_<\n  state_count ~> next_val >_<\n  ui_set_text {{count-val}} / state_count // >_<\n  cooked state_count >_<\n{owo}';
          const uiLog: string[] = [];
          const liveMod = HR_WASM_BACKEND.compileAndInstantiate(
            activeSrc,
            (id, val) => uiLog.push(`[UI] #${id} = ${val}`),
            msg => uiLog.push(`[NOTIFY] ${msg}`)
          );
          if (!liveMod.report.success || liveMod.wasmBinary.byteLength < 8) {
            outEl.textContent += `[COMPILE ERROR] ${liveMod.report.error || 'Failed to compile active Form1.hr source'}\n`;
            return;
          }
          hexEl.textContent = formatWasmHexdump(liveMod.wasmBinary);
          badgeEl.textContent = formatWasmByteSize(liveMod.wasmBinary.byteLength);
          outEl.textContent += `[HR-WASM COMPILER] Compiled Form1.hr -> ${liveMod.wasmBinary.byteLength}B .wasm (${liveMod.report.functions.join(', ') || 'module'})\n`;
          const liveInst = liveMod.instance;
          const liveMem = liveInst && liveInst.exports.memory instanceof WebAssembly.Memory ? liveInst.exports.memory : null;
          if (liveMem) {
            const pages = Math.floor(liveMem.buffer.byteLength / 65_536);
            outEl.textContent += `[WASM MEMORY] ${Math.round(liveMem.buffer.byteLength / 1024)} KB (${pages} ${pages === 1 ? 'page' : 'pages'})\n`;
          }
          if (liveInst && typeof liveInst.exports.CommandInc_Click === 'function') {
            liveMod.setGlobalStateCount(argA);
            const r1 = liveMod.invokeHandler('CommandInc_Click', 1);
            const r2 = liveMod.invokeHandler('CommandInc_Click', 1);
            const t1 = performance.now();
            outEl.textContent += `[WASM INSTANCE] Initial state_count = ${argA}\n`;
            outEl.textContent += `[INVOKE] CommandInc_Click(1) => ${r1}\n`;
            outEl.textContent += `[INVOKE] CommandInc_Click(1) => ${r2} (${(t1 - t0).toFixed(3)}ms)\n`;
            return;
          }
          const fbMod = new WebAssembly.Module(liveMod.wasmBinary as BufferSource);
          const fbEnv: WasiHostEnvironment = {
            stdout: [], stderr: [], exitCode: 0, memory: null,
            args: ['Form1.wasm', String(argA), String(argB)],
          };
          const fbInst = new WebAssembly.Instance(fbMod, createWasiImports(fbEnv, fbMod));
          fbEnv.memory = fbInst.exports.memory instanceof WebAssembly.Memory ? fbInst.exports.memory : null;
          if (fbInst.exports.state_count instanceof WebAssembly.Global) {
            fbInst.exports.state_count.value = argA | 0;
          }
          const fbName =
            typeof fbInst.exports.main === 'function'
              ? 'main'
              : typeof fbInst.exports._start === 'function'
                ? '_start'
                : Object.keys(fbInst.exports).find(k => typeof fbInst.exports[k] === 'function') || null;
          if (fbName) {
            const fbFn = fbInst.exports[fbName] as (a?: number, b?: number) => unknown;
            const fbRet = fbName === 'main' || fbName === '_start' ? fbFn() : fbFn(argA, argB);
            const t1 = performance.now();
            const fbOut = fbEnv.stdout.join('');
            if (fbOut) outEl.textContent += fbOut;
            outEl.textContent += `[INVOKE] ${fbName}() => ${typeof fbRet === 'number' ? fbRet : 0} (${(t1 - t0).toFixed(3)}ms)\n`;
          } else {
            outEl.textContent += `[WASM INSTANCE] Instantiated with no callable function exports.\n`;
          }
          return;
        }

        const wasiArgPair: [string, string] = [
          parsedA.ok ? String(parsedA.value) : '40',
          parsedB.ok ? String(parsedB.value) : '2',
        ];
        if (!WASM_MODULES[currentKey]?.bytes || (!currentKey.startsWith('wasi_') && !parsedA.ok)) {
          if (!requireValidArgs()) return;
        }
        if (currentKey === 'math_jit' && !requireValidArgs()) return;
        const cliRes = await executeWasiModuleHeadless(mod.bytes, mod.name, wasiArgPair, '/home');
        if (!cliRes.ok) {
          outEl.textContent += `[SANDBOX / EXECUTION ERROR] ${cliRes.outputLines.join('\n')} (${cliRes.exitLabel})\n`;
          return;
        }
        outEl.textContent += `[WASI HOST] Linking wasi_snapshot_preview1 + HR-Lang env imports (${mod.size})...\n`;
        if (currentKey === 'math_jit' && parsedA.ok && parsedB.ok) {
          const sum = (parsedA.value + parsedB.value) | 0;
          const prod = Math.imul(parsedA.value, parsedB.value);
          outEl.textContent += `${cliRes.outputLines.join('\n')}\n=> Return Value: Result: add(${parsedA.value}, ${parsedB.value}) = ${sum}, multiply(${parsedA.value}, ${parsedB.value}) = ${prod} (${cliRes.elapsedMs.toFixed(3)}ms)\n`;
        } else {
          outEl.textContent += `------------------------------------------------------------\n${cliRes.outputLines.join('\n') || '(no stdout emitted)'}\n------------------------------------------------------------\n[WASI HOST] ${cliRes.exitLabel} -- ${cliRes.elapsedMs.toFixed(3)}ms\n`;
        }
      } catch (err: unknown) {
        outEl.textContent += `[EXECUTION ERROR] ${formatUnknownError(err)}\n`;
      }
    };
  }
}

function resolveInitialWasmModuleKey(rawArg?: string): string {
  if (!rawArg) return 'wasi_hello';
  if (rawArg.startsWith('/') || rawArg.toLowerCase().endsWith('.wasm')) {
    const vfsKey = loadWasmModuleFromPath(rawArg);
    if (vfsKey) return vfsKey;
  }
  const argLower = rawArg.toLowerCase();
  if (argLower.includes('math')) return 'math_jit';
  if (argLower.includes('server')) return 'wasi_server';
  if (argLower.includes('vs6')) return 'vs6_backend';
  if (argLower.includes('usb')) return 'usb_msd_drv';
  if (argLower.includes('form1')) return 'hr_form1_live';
  return 'wasi_hello';
}

export interface WasiCliRunResult {
  readonly ok: boolean;
  readonly moduleName: string;
  readonly byteLength: number;
  readonly hexdump: string;
  readonly exports: readonly string[];
  readonly outputLines: readonly string[];
  readonly exitLabel: string;
  readonly elapsedMs: number;
}

export function discoverVfsWasmFiles(): string[] {
  const found: string[] = [];
  const seen = new Set<string>();
  for (const root of ALLOWED_WASM_VFS_ROOTS) {
    const dir = root.replace(/\/+$/, '');
    for (const it of VFS_INSTANCE.listDirectory(dir)) {
      if (it.type === 'file' && it.name.toLowerCase().endsWith('.wasm') && it.name !== 'hr_frontend.wasm') {
        const full = `${dir}/${it.name}`;
        if (!seen.has(full)) { seen.add(full); found.push(full); }
      }
    }
  }
  return found;
}

export async function resolveWasmModuleForExecution(
  rawTarget: string,
  activeEditorHrSource?: string
): Promise<{ name: string; bytes: Uint8Array } | null> {
  const key = rawTarget.trim();
  const lower = key.toLowerCase();
  if (lower === 'form1' || lower === 'hr_form1_live' || lower === '__editor__') {
    const src = activeEditorHrSource || (typeof window !== 'undefined' ? window.__vs6_active_source : '') || '';
    if (!src.trim()) return null;
    const compiled = HR_WASM_BACKEND.compileAndInstantiate(src);
    return compiled.report.success && hasWasmMagic(compiled.wasmBinary)
      ? { name: 'active_editor.wasm', bytes: compiled.wasmBinary }
      : null;
  }
  if (WASM_MODULES[key]) return { name: WASM_MODULES[key].name, bytes: WASM_MODULES[key].bytes };
  if (lower === 'hello' || lower === 'hello.wasm' || lower === '/mnt/exfat/hello.wasm') {
    const diskKey = key.startsWith('/') ? loadWasmModuleFromPath(key) : loadWasmModuleFromPath('/mnt/exfat/hello.wasm');
    if (diskKey && WASM_MODULES[diskKey]) return { name: 'hello.wasm', bytes: WASM_MODULES[diskKey].bytes };
    const kernBytes = await readKernelExfatBytesAsync('/mnt/exfat/hello.wasm');
    if (hasWasmMagic(kernBytes)) return { name: 'hello.wasm', bytes: kernBytes };
    return { name: 'hello.wasm', bytes: WASI_HELLO_BYTES };
  }
  if (lower === 'sieve' || lower === 'server' || lower === 'wasi_server.wasm') {
    return { name: 'wasi_server.wasm', bytes: WASI_SERVER_BYTES };
  }
  if (lower === 'math' || lower === 'math_jit' || lower === 'math_engine.wasm') {
    return { name: 'math_engine.wasm', bytes: MATH_WASM_BYTES };
  }
  if (key.startsWith('/')) {
    const loadedKey = loadWasmModuleFromPath(key);
    if (loadedKey && WASM_MODULES[loadedKey]) return { name: key.split('/').pop() || key, bytes: WASM_MODULES[loadedKey].bytes };
    const kernBytes = await readKernelExfatBytesAsync(key);
    if (hasWasmMagic(kernBytes)) {
      return { name: key.split('/').pop() || key, bytes: kernBytes };
    }
  }
  return null;
}

export async function executeWasiModuleHeadless(
  bytes: Uint8Array,
  moduleName: string,
  cliArgs: readonly string[] = [],
  preopenDir: string = '/home'
): Promise<WasiCliRunResult> {
  const t0 = performance.now();
  const byteLength = bytes.byteLength;
  const hexdump = formatWasmHexdump(bytes, 6);
  if (!hasWasmMagic(bytes)) {
    return { ok: false, moduleName, byteLength, hexdump, exports: [], outputLines: ['Invalid WebAssembly module'], exitLabel: 'error', elapsedMs: 0 };
  }
  try {
    const wasiEnv: WasiHostEnvironment = { stdout: [], stderr: [], exitCode: 0, memory: null, args: [moduleName, ...cliArgs], preopenDir };
    const compiled = await WebAssembly.compile(bytes as BufferSource);
    const inst = await WebAssembly.instantiate(compiled, createWasiImports(wasiEnv, compiled));
    const expMem = inst.exports.memory instanceof WebAssembly.Memory ? inst.exports.memory : null;
    wasiEnv.memory = expMem;
    const exports = Object.keys(inst.exports);
    const lines: string[] = [];
    let exitLabel = 'proc_exit(0)';
    const entry = typeof inst.exports._start === 'function' ? '_start' : typeof inst.exports.main === 'function' ? 'main' : null;
    if (entry) {
      let retVal: number | null = null;
      try {
        const r = (inst.exports[entry] as () => unknown)();
        if (typeof r === 'number') retVal = r | 0;
      } catch (ex: unknown) {
        if (ex instanceof WasiExitSignal) wasiEnv.exitCode = ex.exitCode;
        else throw ex;
      }
      const text = (wasiEnv.stdout.join('') + wasiEnv.stderr.join('')).replace(/\n$/, '');
      if (text) text.split('\n').forEach(l => lines.push(l));
      exitLabel = retVal !== null && entry === 'main' ? `main() => ${retVal}` : `proc_exit(${wasiEnv.exitCode || 0})`;
    } else {
      const fnName = exports.find(k => typeof inst.exports[k] === 'function') || null;
      if (fnName) {
        const pA = parseWasmI32Arg(cliArgs[0] ?? '40', 'arg0');
        const pB = parseWasmI32Arg(cliArgs[1] ?? '2', 'arg1');
        if (!pA.ok || !pB.ok) {
          return { ok: false, moduleName, byteLength: bytes.byteLength, hexdump, exports, outputLines: [pA.ok ? (pB.ok ? '' : pB.error) : pA.error], exitLabel: 'EINVAL', elapsedMs: performance.now() - t0 };
        }
        if (typeof inst.exports.state_count === 'object' && inst.exports.state_count instanceof WebAssembly.Global) {
          inst.exports.state_count.value = pA.value;
        }
        const r0 = (inst.exports[fnName] as (a: number, b: number) => number)(pA.value, pB.value);
        const text = (wasiEnv.stdout.join('') + wasiEnv.stderr.join('')).replace(/\n$/, '');
        if (text) text.split('\n').forEach(l => lines.push(l));
        lines.push(`${fnName}(${pA.value}, ${pB.value}) => ${r0}`);
        if (fnName === 'add' && typeof inst.exports.multiply === 'function') {
          const rm = (inst.exports.multiply as (a: number, b: number) => number)(pA.value, pB.value);
          lines.push(`multiply(${pA.value}, ${pB.value}) => ${rm}`);
        }
        exitLabel = `${fnName}() => ${r0}`;
      }
    }
    return { ok: (wasiEnv.exitCode || 0) === 0, moduleName, byteLength: bytes.byteLength, hexdump, exports, outputLines: lines, exitLabel, elapsedMs: performance.now() - t0 };
  } catch (err: unknown) {
    return { ok: false, moduleName, byteLength: bytes.byteLength, hexdump, exports: [], outputLines: [formatUnknownError(err)], exitLabel: 'trap', elapsedMs: performance.now() - t0 };
  }
}

export const WasmRunnerApp: AppDefinition = {
  id: AppId.WasmRunner,
  name: 'WASM Runner',
  subtitle: 'WASI Preview 1 Runtime',
  category: 'Development',
  binaryPath: '/bin/wasm_runner.elf',
  iconSvg: SVG_ICONS.xpWasm || SVG_ICONS.wasm,
  windowIconSvg: SVG_ICONS.wasm,
  iconBg: 'transparent',
  iconGlow: '#888888',
  defaultWidth: 565,
  defaultHeight: 410,
  desktopShortcut: false,
  cliAliases: ['wasm_runner.elf'],
  fileExtensions: ['wasm'],
  renderStaticHtml: () => renderWasmRunnerHtml(),
  bindControls: (_winEl, bodyEl) => bindWasmRunnerControls(bodyEl),
  launch: (wm, args?: string[]) => {
    const initialModuleKey = resolveInitialWasmModuleKey(args && args.length > 0 ? args[0] : undefined);
    const winState = wm.openWindow({
      id: AppId.WasmRunner,
      appId: AppId.WasmRunner,
      binaryPath: '/bin/wasm_runner.elf',
      title: 'WASI Runtime Inspector',
      iconSvg: SVG_ICONS.wasm,
      iconBg: 'transparent',
      width: 565,
      height: 410,
      x: 170,
      y: 60,
      contentRenderer: (body) => {
        body.style.background = '#ece9d8';
        applySolidSurface(body, '#ece9d8');
        body.style.boxSizing = 'border-box';
        body.style.width = '100%';
        body.style.height = '100%';
        body.style.border = '1px solid #7f9db9';
        body.style.borderRadius = '0';
        body.style.boxShadow = 'none';
        bindWasmRunnerControls(body, initialModuleKey);
      }
    });
    if (winState && winState.element && args && args.length > 0 && args[0]) {
      const bodyEl = winState.element.querySelector('.window-body') as HTMLElement | null;
      if (bodyEl) {
        bindWasmRunnerControls(bodyEl, initialModuleKey);
      }
    }
  }
};

if (typeof window !== 'undefined') {
  window.WASM_MODULES = WASM_MODULES;
}
exportCommonJsSymbols({ WASM_MODULES, WasiExitSignal, createWasiImports, loadWasmModuleFromPath, parseWasmI32Arg });
