/**
 * HR-OS Application Package Lifecycle, Uninstall, Boot Rehydration & Kernel ExFAT Sync
 * ====================================================================================
 * Keeps `hr_sdk.ts` strictly below 1,200 lines while providing:
 * - Declarative `permissions: [...]` and `backend: { routes: { ... } }` parser for `.hr` app blocks
 * - Full `uninstallInstalledApp(appId, wm)` removing desktop icons, Start Menu entries, APPS, and `.hrapp` files
 * - Boot-time rehydration of user-installed `.hrapp` packages (`localStorage` + `/apps/*.hrapp`)
 * - Kernel ExFAT root directory hydration via `/api/kernel/exfat/list`
 */

import { AppDefinition, AppId, HrAppBackendSpec, ShellEvent, VfsNode, WindowManagerInterface, escapeHtml } from './types';
import { VFS_INSTANCE, createEmptyVfsChildren } from './vfs';
import { EXFAT_SERVICE } from './exfat_service';
import { HR_APP_BUS, SAFE_APP_ID_RE } from './hr_app_bus';
import { hasLiveKernelGateway } from './surface';
import { renderDesktopModal } from './window_gestures';
import type { HrAppManifest, HrAppPackage } from './hr_sdk';

const INSTALLED_STORAGE_KEY = 'hros_installed_hrapp_registry_v1';
const PROTECTED_SYSTEM_APP_IDS: ReadonlySet<string> = new Set<string>(Object.values(AppId));
const FORBIDDEN_OBJ_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);
const VALID_CAPABILITY_RE = /^[a-z0-9:_-]{1,32}$/;
const VALID_ROUTE_FN_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const VALID_NATIVE_API_PREFIX_RE = /^\/api\/kernel\/app\/[a-z0-9_-]{1,48}$/;

export interface ParsedManifestExtensions {
  readonly permissions?: string[];
  readonly backend?: HrAppBackendSpec;
}

export interface InstalledAppRecord {
  readonly id: string;
  readonly name: string;
  readonly subtitle: string;
  readonly version: string;
  readonly category: string;
  readonly iconSvg: string;
  readonly iconBg: string;
  readonly isBuiltIn: boolean;
  readonly isRunning: boolean;
  readonly desktopPinned: boolean;
  readonly startMenuPinned: boolean;
  readonly wasmBytes: number;
  readonly packageBytes: number;
  readonly permissions: readonly string[];
  readonly packagePath: string | null;
  readonly sourcePath: string | null;
}

export interface UninstallAppResult {
  readonly ok: boolean;
  readonly appId: string;
  readonly removedFiles: readonly string[];
  readonly reason?: string;
}

export interface KernelExfatVolumeInfo {
  readonly label: string;
  readonly serial: number;
  readonly bytes_per_sector: number;
  readonly bytes_per_cluster: number;
  readonly total_clusters: number;
  readonly free_clusters: number;
  readonly total_bytes: number;
  readonly free_bytes: number;
  readonly capacity_sectors: number;
}

export interface KernelDriverEntry {
  readonly name: string;
  readonly transport: string;
  readonly ring: number;
  readonly ring_label: string;
  readonly status: string;
  readonly cap_mask: number;
  readonly pid: number;
  readonly ipc_port: number;
  readonly ops: number;
  readonly bytes: number;
}

export interface KernelDriversSnapshot {
  readonly source: string;
  readonly drivers: readonly KernelDriverEntry[];
  readonly volume?: KernelExfatVolumeInfo;
}

export let KERNEL_EXFAT_SYNCED = false;
export let KERNEL_EXFAT_ENTRY_COUNT = 0;
export let KERNEL_EXFAT_SOURCE: 'el0_exfat_drv' | 'kernel_exfat' | 'fallback_vfs' = 'fallback_vfs';
export let KERNEL_EXFAT_VOLUME: KernelExfatVolumeInfo | null = null;

export function isBuiltInSystemApp(appId: string): boolean {
  return PROTECTED_SYSTEM_APP_IDS.has(appId);
}

/**
 * Parses optional `permissions: [...]` and `backend: { routes: { ... } }` stanzas
 * from an HR-Lang `app <id> { ... }` declaration block.
 */
export function parseManifestExtensions(appBody: string): ParsedManifestExtensions {
  let permissions: string[] | undefined;
  const permMatch = /\bpermissions\s*:\s*\[([^\]]*)\]/.exec(appBody);
  if (permMatch) {
    const rawItems = permMatch[1].match(/["'`]([^"'`]+)["'`]/g) || [];
    const cleaned = rawItems
      .map(tok => tok.slice(1, -1).trim())
      .filter(cap => VALID_CAPABILITY_RE.test(cap));
    permissions = Array.from(new Set(cleaned));
  }

  let backend: HrAppBackendSpec | undefined;
  const routesMatch = /\broutes\s*:\s*\{([^}]*)\}/.exec(appBody);
  const kindMatch = /\bkind\s*:\s*["'`](hr-wasm|wasi-p1|native-elf)["'`]/.exec(appBody);
  const entryMatch = /\bentry\s*:\s*["'`]([^"'`]+)["'`]/.exec(appBody);
  const nativeBinMatch = /\bnativeBinary\s*:\s*["'`]([^"'`]+)["'`]/.exec(appBody);
  const nativePrefixMatch = /\bnativeApiPrefix\s*:\s*["'`]([^"'`]+)["'`]/.exec(appBody);
  const wasmFallbackMatch = /\bwasmFallback\s*:\s*["'`](hr-wasm|wasi-p1)["'`]/.exec(appBody);
  if (routesMatch || kindMatch || nativeBinMatch || nativePrefixMatch) {
    const routes: Record<string, string> = {};
    if (routesMatch) {
      const pairRe = /["'`]([^"'`]+)["'`]\s*:\s*["'`]([^"'`]+)["'`]/g;
      let m: RegExpExecArray | null;
      while ((m = pairRe.exec(routesMatch[1])) !== null) {
        const routeKey = m[1].trim();
        const fnName = m[2].trim();
        if (routeKey && VALID_ROUTE_FN_RE.test(fnName)) {
          routes[routeKey] = fnName;
        }
      }
    }
    const rawKind = kindMatch ? kindMatch[1] : nativeBinMatch ? 'native-elf' : 'hr-wasm';
    const kind: HrAppBackendSpec['kind'] =
      rawKind === 'native-elf' ? 'native-elf' : rawKind === 'wasi-p1' ? 'wasi-p1' : 'hr-wasm';
    const nativeBinary = nativeBinMatch ? nativeBinMatch[1].trim() : '';
    const nativeApiPrefix = nativePrefixMatch ? nativePrefixMatch[1].trim() : '';
    const wasmFallback: 'hr-wasm' | 'wasi-p1' | undefined =
      wasmFallbackMatch && (wasmFallbackMatch[1] === 'hr-wasm' || wasmFallbackMatch[1] === 'wasi-p1')
        ? wasmFallbackMatch[1]
        : undefined;
    backend = {
      kind,
      ...(entryMatch ? { entry: entryMatch[1].trim() } : {}),
      ...(nativeBinary.startsWith('/') && !nativeBinary.includes('..') ? { nativeBinary } : {}),
      ...(VALID_NATIVE_API_PREFIX_RE.test(nativeApiPrefix) ? { nativeApiPrefix } : {}),
      ...(wasmFallback ? { wasmFallback } : {}),
      ...(Object.keys(routes).length > 0 ? { routes } : {}),
    };
  }

  return { permissions, backend };
}

function readPersistedPackageMap(): Record<string, string> {
  if (typeof window === 'undefined') return {};
  try {
    const raw = window.localStorage?.getItem(INSTALLED_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof v === 'string' && SAFE_APP_ID_RE.test(k)) {
        out[k] = v;
      }
    }
    return out;
  } catch (err) {
    console.debug('[AppLifecycle] localStorage unavailable on this origin:', err);
    return {};
  }
}

function writePersistedPackageMap(map: Record<string, string>): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage?.setItem(INSTALLED_STORAGE_KEY, JSON.stringify(map));
  } catch (err) {
    console.debug('[AppLifecycle] Skipping localStorage write:', err);
  }
}

export function notifyAppsChanged(appId: string, action: 'install' | 'uninstall' | 'rehydrate'): void {
  if (typeof window !== 'undefined' && typeof window.dispatchEvent === 'function') {
    window.dispatchEvent(new CustomEvent(ShellEvent.AppsChanged, { detail: { appId, action } }));
  }
}

export function persistInstalledPackageState(pkg: HrAppPackage, serializedJson: string): void {
  const id = pkg.manifest?.id;
  if (!id || isBuiltInSystemApp(id)) return;
  const map = readPersistedPackageMap();
  map[id] = serializedJson;
  writePersistedPackageMap(map);
  notifyAppsChanged(id, 'install');
}

function normalizeTargetAppId(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  return trimmed.startsWith('app-') ? trimmed : `app-${trimmed}`;
}

function removeVfsPathIfPresent(path: string, removed: string[]): void {
  if (VFS_INSTANCE.resolvePath(path)) {
    VFS_INSTANCE.removeNode(path);
    removed.push(path);
  }
  EXFAT_SERVICE.deleteFile(path);
}

/**
 * Fully uninstalls a user-installed `.hrapp` package:
 * closes running window, unregisters IPC bus endpoint, removes desktop & Start Menu icons,
 * removes from `window.APPS`, deletes `.hrapp` files (and optional `/apps/data/<id>` jail),
 * updates persisted storage, and emits `ShellEvent.AppsChanged`.
 */
export function uninstallInstalledApp(
  rawAppId: string,
  wm?: WindowManagerInterface,
  opts?: { purgeData?: boolean }
): UninstallAppResult {
  const appId = normalizeTargetAppId(rawAppId);
  if (!appId || !SAFE_APP_ID_RE.test(appId)) {
    return {
      ok: false,
      appId: rawAppId,
      removedFiles: [],
      reason: !appId ? 'Missing application ID' : `Invalid application ID "${rawAppId}"`,
    };
  }
  if (isBuiltInSystemApp(appId)) {
    return {
      ok: false,
      appId,
      removedFiles: [],
      reason: `Cannot uninstall core OS application "${appId}"`,
    };
  }
  const cleanId = appId.replace(/^app-/, '');
  HR_APP_BUS.unregisterEndpoint(appId);
  if (wm && typeof wm.getWindow === 'function' && wm.getWindow(appId)) {
    wm.closeWindow(appId);
  }

  let existedInShell = false;
  if (typeof window !== 'undefined' && Array.isArray(window.APPS)) {
    const idx = window.APPS.findIndex(a => a.id === appId);
    if (idx !== -1) {
      window.APPS.splice(idx, 1);
      existedInShell = true;
    }
  }

  if (typeof document !== 'undefined') {
    const desktopGrid = document.getElementById('desktop-app-grid');
    if (desktopGrid) {
      const byId = document.getElementById(`desktop-${appId}`);
      if (byId && byId.parentNode) {
        byId.parentNode.removeChild(byId);
        existedInShell = true;
      }
      desktopGrid.querySelectorAll(`[data-app-id="${appId}"]`).forEach(el => {
        el.parentNode?.removeChild(el);
        existedInShell = true;
      });
    }
    const startList = document.getElementById('start-menu-app-list');
    if (startList) {
      startList
        .querySelectorAll(`[data-app-id="${appId}"], [data-start-app-id="${appId}"]`)
        .forEach(el => {
          el.parentNode?.removeChild(el);
          existedInShell = true;
        });
    }
    const flyout = document.getElementById('xp-all-programs-flyout');
    if (flyout) {
      flyout.querySelectorAll(`[data-app-id="${appId}"]`).forEach(el => {
        el.parentNode?.removeChild(el);
      });
    }
  }

  const removedFiles: string[] = [];
  for (const candidate of [
    `/apps/${cleanId}.hrapp`,
    `/mnt/exfat/${cleanId}.hrapp`,
    `/mnt/usb/${cleanId}.hrapp`,
  ]) {
    removeVfsPathIfPresent(candidate, removedFiles);
  }
  if (opts?.purgeData) {
    removeVfsPathIfPresent(`/apps/data/${cleanId}`, removedFiles);
  }

  const persisted = readPersistedPackageMap();
  if (Object.prototype.hasOwnProperty.call(persisted, appId)) {
    delete persisted[appId];
    writePersistedPackageMap(persisted);
    existedInShell = true;
  }

  if (!existedInShell && removedFiles.length === 0) {
    return {
      ok: false,
      appId,
      removedFiles,
      reason: `Application "${appId}" is not installed`,
    };
  }

  notifyAppsChanged(appId, 'uninstall');
  wm?.notify(`Uninstalled ${appId}`, 'info', 'Add or Remove Programs');
  return { ok: true, appId, removedFiles };
}

export function listInstalledPackages(wm?: WindowManagerInterface): InstalledAppRecord[] {
  const registry: AppDefinition[] =
    typeof window !== 'undefined' && Array.isArray(window.APPS) ? window.APPS : [];
  const openIds = new Set(wm ? wm.getOpenWindows().map(w => w.id) : []);
  const desktopGrid = typeof document !== 'undefined' ? document.getElementById('desktop-app-grid') : null;
  const startList = typeof document !== 'undefined' ? document.getElementById('start-menu-app-list') : null;

  return registry.map(app => {
    const builtIn = isBuiltInSystemApp(app.id);
    const cleanId = app.id.replace(/^app-/, '');
    const pkgPath = !builtIn && VFS_INSTANCE.resolvePath(`/apps/${cleanId}.hrapp`)
      ? `/apps/${cleanId}.hrapp`
      : VFS_INSTANCE.resolvePath(`/mnt/exfat/${cleanId}.hrapp`)
      ? `/mnt/exfat/${cleanId}.hrapp`
      : null;
    const srcPath = VFS_INSTANCE.resolvePath(`/mnt/exfat/${cleanId}.hr`)
      ? `/mnt/exfat/${cleanId}.hr`
      : null;
    let version = '1.0';
    let wasmBytes = 0;
    let packageBytes = 0;
    let permissions: string[] = [];
    if (pkgPath) {
      const raw = VFS_INSTANCE.readFile(pkgPath);
      if (typeof raw === 'string' && raw.length > 0) {
        packageBytes = raw.length;
        try {
          const parsed = JSON.parse(raw) as HrAppPackage;
          const m = parsed.manifest as HrAppManifest | undefined;
          if (m?.version) version = m.version;
          if (Array.isArray(m?.permissions)) permissions = [...m.permissions];
          wasmBytes = parsed.wasmBytes || (parsed.wasmBase64 ? Math.floor((parsed.wasmBase64.length * 3) / 4) : 0);
        } catch (err) {
          console.debug('[AppLifecycle] Failed to inspect package metadata:', pkgPath, err);
        }
      }
    }
    return {
      id: app.id,
      name: app.name,
      subtitle: app.subtitle || '',
      version,
      category: app.category || 'Utilities',
      iconSvg: app.iconSvg,
      iconBg: app.iconBg || 'transparent',
      isBuiltIn: builtIn,
      isRunning: openIds.has(app.id) || HR_APP_BUS.isRunning(app.id),
      desktopPinned: Boolean(
        desktopGrid?.querySelector(`[data-app-id="${app.id}"]`) ||
        (typeof document !== 'undefined' && document.getElementById(`desktop-${app.id}`))
      ),
      startMenuPinned: Boolean(
        startList?.querySelector(`[data-app-id="${app.id}"], [data-start-app-id="${app.id}"]`)
      ),
      wasmBytes,
      packageBytes,
      permissions,
      packagePath: pkgPath,
      sourcePath: srcPath,
    };
  });
}

/**
 * Rehydrates user-installed `.hrapp` packages stored in `localStorage` onto the Desktop & Start Menu
 * at shell startup (`launchImmediately = false`).
 */
export function rehydrateInstalledApps(wm: WindowManagerInterface): number {
  const installer =
    typeof window !== 'undefined'
      ? (window.HrAppInstaller as { installAndLaunch?: (pkg: HrAppPackage, wm: WindowManagerInterface, launch: boolean) => unknown } | undefined)
      : undefined;
  if (!installer || typeof installer.installAndLaunch !== 'function') return 0;
  const persisted = readPersistedPackageMap();
  let count = 0;
  for (const [appId, rawJson] of Object.entries(persisted)) {
    if (isBuiltInSystemApp(appId)) continue;
    try {
      const pkg = JSON.parse(rawJson) as HrAppPackage;
      if (pkg?.manifest?.id === appId) {
        installer.installAndLaunch(pkg, wm, false);
        count++;
      }
    } catch (err) {
      console.warn('[AppLifecycle] Failed to rehydrate package:', appId, err);
    }
  }
  if (count > 0) {
    notifyAppsChanged('*', 'rehydrate');
  }
  return count;
}

function extractExfatRelPath(path: string, allowRoot: boolean = false): string | null {
  const clean = String(path || '').trim().replace(/\/+/g, '/').replace(/\/$/, '');
  if (clean === '/mnt/exfat') return allowRoot ? '' : null;
  if (!clean.startsWith('/mnt/exfat/')) return null;
  const rel = clean.slice('/mnt/exfat/'.length);
  if (!rel || rel.includes('\\') || rel.includes('\0')) return null;
  const parts = rel.split('/');
  for (const seg of parts) {
    if (
      !seg ||
      seg === '.' ||
      seg === '..' ||
      seg.startsWith('.') ||
      seg.endsWith(' ') ||
      seg.endsWith('.') ||
      seg.length > 255 ||
      FORBIDDEN_OBJ_KEYS.has(seg) ||
      /["*/:<>?\\|\x00-\x1f\x7f]/.test(seg)
    ) {
      return null;
    }
  }
  return parts.join('/');
}

function ensureVfsDirectory(dirPath: string): { children: Record<string, VfsNode> } | null {
  const clean = dirPath.replace(/\/+/g, '/').replace(/\/$/, '') || '/';
  const existing = VFS_INSTANCE.resolvePath(clean);
  if (existing && existing.type === 'dir') return existing;
  VFS_INSTANCE.mkdir(clean);
  const created = VFS_INSTANCE.resolvePath(clean);
  return created && created.type === 'dir' ? created : null;
}

function finiteNonNegInt(val: unknown): number | null {
  return typeof val === 'number' && Number.isFinite(val) && val >= 0 ? Math.trunc(val) : null;
}

function parseExfatVolumeInfo(raw: unknown): KernelExfatVolumeInfo | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const o = raw as Record<string, unknown>;
  const serial = finiteNonNegInt(o.serial);
  const bytes_per_sector = finiteNonNegInt(o.bytes_per_sector);
  const bytes_per_cluster = finiteNonNegInt(o.bytes_per_cluster);
  const total_clusters = finiteNonNegInt(o.total_clusters);
  const free_clusters = finiteNonNegInt(o.free_clusters);
  const total_bytes = finiteNonNegInt(o.total_bytes);
  const free_bytes = finiteNonNegInt(o.free_bytes);
  const capacity_sectors = finiteNonNegInt(o.capacity_sectors);
  if (
    serial === null ||
    bytes_per_sector === null ||
    bytes_per_cluster === null ||
    total_clusters === null ||
    free_clusters === null ||
    total_bytes === null ||
    free_bytes === null ||
    capacity_sectors === null
  ) {
    return null;
  }
  return {
    label: typeof o.label === 'string' ? o.label : '',
    serial,
    bytes_per_sector,
    bytes_per_cluster,
    total_clusters,
    free_clusters,
    total_bytes,
    free_bytes,
    capacity_sectors,
  };
}

function parseDriverEntry(raw: unknown): KernelDriverEntry | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const o = raw as Record<string, unknown>;
  const ring = finiteNonNegInt(o.ring);
  const cap_mask = finiteNonNegInt(o.cap_mask);
  const pid = finiteNonNegInt(o.pid);
  const ipc_port = finiteNonNegInt(o.ipc_port);
  const ops = finiteNonNegInt(o.ops);
  const bytes = finiteNonNegInt(o.bytes);
  if (
    typeof o.name !== 'string' ||
    typeof o.transport !== 'string' ||
    typeof o.ring_label !== 'string' ||
    typeof o.status !== 'string' ||
    ring === null ||
    cap_mask === null ||
    pid === null ||
    ipc_port === null ||
    ops === null ||
    bytes === null
  ) {
    return null;
  }
  return {
    name: o.name,
    transport: o.transport,
    ring,
    ring_label: o.ring_label,
    status: o.status,
    cap_mask,
    pid,
    ipc_port,
    ops,
    bytes,
  };
}

/**
 * Hydrates `/mnt/exfat` (or a nested `/mnt/exfat/<subdir>`) directly from the live
 * `EL0t` microkernel ExFAT driver (`/api/kernel/exfat/list?dir=...`).
 */
export async function hydrateExfatDirectoryFromKernel(dirPath: string = '/mnt/exfat'): Promise<number> {
  const canQueryKernel = KERNEL_EXFAT_SYNCED || (typeof hasLiveKernelGateway === 'function' && hasLiveKernelGateway());
  if (!canQueryKernel || typeof fetch !== 'function') return 0;
  const rel = extractExfatRelPath(dirPath, true);
  if (rel === null) return 0;
  try {
    const url = rel ? `/api/kernel/exfat/list?dir=${encodeURIComponent(rel)}` : '/api/kernel/exfat/list';
    const resp = await fetch(url);
    if (!resp.ok) return 0;
    const body = (await resp.json()) as {
      source?: string;
      entries?: Array<{ name?: string; size?: number; is_dir?: boolean }>;
      volume?: unknown;
    };
    const isEl0 = body.source === 'el0_exfat_drv';
    const isLegacy = body.source === 'kernel_exfat';
    if ((!isEl0 && !isLegacy) || !Array.isArray(body.entries)) return 0;
    KERNEL_EXFAT_SOURCE = isEl0 ? 'el0_exfat_drv' : 'kernel_exfat';
    const parsedVol = parseExfatVolumeInfo(body.volume);
    if (parsedVol) KERNEL_EXFAT_VOLUME = parsedVol;
    const targetPath = rel ? `/mnt/exfat/${rel}` : '/mnt/exfat';
    const targetDir = ensureVfsDirectory(targetPath);
    if (!targetDir) return 0;
    const seen = new Set<string>();
    let synced = 0;
    for (const item of body.entries) {
      const name = typeof item.name === 'string' ? item.name.trim() : '';
      const isDir = item.is_dir === true;
      const size = typeof item.size === 'number' && Number.isFinite(item.size) ? Math.max(0, Math.trunc(item.size)) : 0;
      if (!name || FORBIDDEN_OBJ_KEYS.has(name) || name.startsWith('.') || name.includes('/') || name.includes('..')) continue;
      seen.add(name);
      const existing = Object.prototype.hasOwnProperty.call(targetDir.children, name) ? targetDir.children[name] : undefined;
      if (isDir) {
        if (!existing || existing.type !== 'dir') {
          Object.defineProperty(targetDir.children, name, {
            value: {
              name,
              type: 'dir',
              size: 0,
              children: createEmptyVfsChildren(),
              dateModified: '2026-12-04 11:00',
              attributes: 'drwxr-xr-x',
            },
            writable: true,
            enumerable: true,
            configurable: true,
          });
        }
      } else if (existing && existing.type === 'file') {
        existing.size = size;
      } else {
        const ext = name.includes('.') ? name.split('.').pop() : '';
        Object.defineProperty(targetDir.children, name, {
          value: {
            name,
            type: 'file',
            size,
            content: '',
            extension: ext,
            dateModified: '2026-12-04 11:00',
            attributes: '-rw-r--r--',
          },
          writable: true,
          enumerable: true,
          configurable: true,
        });
      }
      synced++;
    }
    if (isEl0) {
      for (const existingKey of Object.keys(targetDir.children)) {
        if (!existingKey.startsWith('.') && !seen.has(existingKey)) {
          delete targetDir.children[existingKey];
        }
      }
    }
    if (isEl0 || synced > 0) KERNEL_EXFAT_SYNCED = true;
    if (!rel) KERNEL_EXFAT_ENTRY_COUNT = synced;
    return synced;
  } catch (err) {
    console.warn('[AppLifecycle] Kernel ExFAT list unavailable:', err);
    return 0;
  }
}

export function isKernelExfatMounted(): boolean {
  return KERNEL_EXFAT_SYNCED;
}

/**
 * Reads raw file bytes from the `EL0t` ExFAT driver (`/api/kernel/exfat/read?name=<rel>`).
 */
export async function readKernelExfatBytesAsync(path: string): Promise<Uint8Array | null> {
  const rel = extractExfatRelPath(path, false);
  const canQueryKernel = KERNEL_EXFAT_SYNCED || (typeof hasLiveKernelGateway === 'function' && hasLiveKernelGateway());
  if (!rel || !canQueryKernel || typeof fetch !== 'function' || typeof atob !== 'function') {
    return null;
  }
  try {
    const resp = await fetch(`/api/kernel/exfat/read?name=${encodeURIComponent(rel)}`);
    if (!resp.ok) return null;
    const b64 = (await resp.text()).trim();
    if (!b64) return new Uint8Array(0);
    const bin = atob(b64.replace(/\s+/g, ''));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i) & 0xff;
    return out;
  } catch (err) {
    console.debug('[AppLifecycle] Kernel ExFAT read fallback:', path, err);
    return null;
  }
}

export async function readKernelExfatTextAsync(path: string): Promise<string | null> {
  const bytes = await readKernelExfatBytesAsync(path);
  if (!bytes) return null;
  const text = new TextDecoder().decode(bytes);
  VFS_INSTANCE.writeFile(path, text);
  return text;
}

const EXFAT_JSONP_WRITE_CHUNK_BYTES = 16_384;

/**
 * Flushes a `/mnt/exfat/<rel>` write directly to the `EL0t` ExFAT driver, automatically
 * streaming large payloads in chunked `?append=1` writes so arbitrarily large files persist.
 */
export async function writeKernelExfatFileAsync(path: string, content: string): Promise<boolean> {
  const rel = extractExfatRelPath(path, false);
  if (!rel || !KERNEL_EXFAT_SYNCED || typeof fetch !== 'function') return false;
  try {
    const encoded = new TextEncoder().encode(content);
    if (encoded.byteLength <= EXFAT_JSONP_WRITE_CHUNK_BYTES) {
      const resp = await fetch(`/api/kernel/exfat/write?name=${encodeURIComponent(rel)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: content,
      });
      return resp.ok;
    }
    const decoder = new TextDecoder('utf-8');
    let off = 0;
    let chunkIdx = 0;
    while (off < encoded.byteLength) {
      let end = Math.min(off + EXFAT_JSONP_WRITE_CHUNK_BYTES, encoded.byteLength);
      // Avoid splitting multi-byte UTF-8 sequences when slicing string chunks.
      while (end > off && end < encoded.byteLength && (encoded[end] & 0xc0) === 0x80) {
        end -= 1;
      }
      if (end <= off) {
        end = Math.min(off + EXFAT_JSONP_WRITE_CHUNK_BYTES, encoded.byteLength);
      }
      const chunkStr = decoder.decode(encoded.subarray(off, end));
      const appendParam = chunkIdx > 0 ? '&append=1' : '';
      const resp = await fetch(`/api/kernel/exfat/write?name=${encodeURIComponent(rel)}${appendParam}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: chunkStr,
      });
      if (!resp.ok) return false;
      off = end;
      chunkIdx += 1;
    }
    return true;
  } catch (err) {
    console.debug('[AppLifecycle] Kernel ExFAT write sync skipped:', path, err);
    return false;
  }
}

/**
 * Creates a directory under `/mnt/exfat/<rel>` via the `EL0t` ExFAT driver.
 */
export async function mkdirKernelExfatAsync(path: string): Promise<boolean> {
  const rel = extractExfatRelPath(path, false);
  if (!rel || !KERNEL_EXFAT_SYNCED || typeof fetch !== 'function') return false;
  try {
    const resp = await fetch(`/api/kernel/exfat/mkdir?path=${encodeURIComponent(rel)}`);
    return resp.ok;
  } catch (err) {
    console.debug('[AppLifecycle] Kernel ExFAT mkdir skipped:', path, err);
    return false;
  }
}

/**
 * Deletes a regular file or empty directory under `/mnt/exfat/<rel>` via the `EL0t` ExFAT driver.
 */
export async function deleteKernelExfatAsync(path: string): Promise<{ ok: boolean; reason?: string }> {
  const rel = extractExfatRelPath(path, false);
  if (!rel) return { ok: false, reason: 'invalid_path' };
  if (!KERNEL_EXFAT_SYNCED || typeof fetch !== 'function') {
    return { ok: false, reason: 'not_mounted' };
  }
  try {
    const resp = await fetch(`/api/kernel/exfat/delete?path=${encodeURIComponent(rel)}`);
    if (resp.ok) return { ok: true };
    const reason = (await resp.text()).trim() || `http_${resp.status}`;
    return { ok: false, reason };
  } catch (err) {
    console.debug('[AppLifecycle] Kernel ExFAT delete failed:', path, err);
    return { ok: false, reason: err instanceof Error ? err.message : 'io_error' };
  }
}

/**
 * Renames or moves a file or directory across `/mnt/exfat/...` via the `EL0t` ExFAT driver.
 */
export async function renameKernelExfatAsync(
  fromPath: string,
  toPath: string
): Promise<{ ok: boolean; reason?: string }> {
  const fromRel = extractExfatRelPath(fromPath, false);
  const toRel = extractExfatRelPath(toPath, false);
  if (!fromRel || !toRel) return { ok: false, reason: 'invalid_path' };
  if (!KERNEL_EXFAT_SYNCED || typeof fetch !== 'function') {
    return { ok: false, reason: 'not_mounted' };
  }
  try {
    const resp = await fetch(
      `/api/kernel/exfat/rename?from=${encodeURIComponent(fromRel)}&to=${encodeURIComponent(toRel)}`
    );
    if (resp.ok) return { ok: true };
    const reason = (await resp.text()).trim() || `http_${resp.status}`;
    return { ok: false, reason };
  } catch (err) {
    console.debug('[AppLifecycle] Kernel ExFAT rename failed:', fromPath, toPath, err);
    return { ok: false, reason: err instanceof Error ? err.message : 'io_error' };
  }
}

/**
 * Queries live microkernel driver telemetry (`HROS_SYS_DRV_INFO`) via `/api/kernel/drivers`.
 */
export async function fetchKernelDriversAsync(): Promise<KernelDriversSnapshot | null> {
  const canQueryKernel = KERNEL_EXFAT_SYNCED || (typeof hasLiveKernelGateway === 'function' && hasLiveKernelGateway());
  if (!canQueryKernel || typeof fetch !== 'function') return null;
  try {
    const resp = await fetch('/api/kernel/drivers');
    if (!resp.ok) return null;
    const raw = (await resp.json()) as { source?: unknown; drivers?: unknown; volume?: unknown };
    if (!raw || !Array.isArray(raw.drivers)) return null;
    const drivers: KernelDriverEntry[] = [];
    for (const item of raw.drivers) {
      const parsed = parseDriverEntry(item);
      if (parsed) drivers.push(parsed);
    }
    const volume = parseExfatVolumeInfo(raw.volume) ?? undefined;
    if (volume) {
      KERNEL_EXFAT_VOLUME = volume;
      if (drivers.some(d => d.name === 'exfat_drv' && d.status === 'active')) {
        KERNEL_EXFAT_SOURCE = 'el0_exfat_drv';
        KERNEL_EXFAT_SYNCED = true;
      }
    }
    return {
      source: typeof raw.source === 'string' ? raw.source : 'unknown',
      drivers,
      ...(volume ? { volume } : {}),
    };
  } catch (err) {
    console.debug('[AppLifecycle] Kernel drivers query unavailable:', err);
    return null;
  }
}

const UNINSTALL_CONFIRM_MODAL_ID = 'hros-uninstall-confirm-modal';

/**
 * Prompts the user with a confirmation modal before uninstalling a `.hrapp` package
 * from any GUI entry point (Add or Remove Programs or Desktop Icon context menu).
 */
export function confirmAndUninstallApp(
  rawAppId: string,
  displayName: string,
  wm?: WindowManagerInterface,
  opts?: { purgeData?: boolean; onCompleted?: (res: UninstallAppResult) => void }
): void {
  const appId = normalizeTargetAppId(rawAppId);
  if (!appId || !SAFE_APP_ID_RE.test(appId)) {
    wm?.notify(`Invalid application ID "${rawAppId}"`, 'error', 'Add or Remove Programs');
    return;
  }
  if (isBuiltInSystemApp(appId)) {
    wm?.notify(`Cannot uninstall core OS application "${appId}"`, 'error', 'Add or Remove Programs');
    return;
  }
  if (typeof document === 'undefined' || typeof renderDesktopModal !== 'function') {
    const res = uninstallInstalledApp(appId, wm, { purgeData: opts?.purgeData ?? true });
    if (!res.ok && res.reason) wm?.notify(res.reason, 'error', 'Add or Remove Programs');
    opts?.onCompleted?.(res);
    return;
  }
  document.getElementById(UNINSTALL_CONFIRM_MODAL_ID)?.remove();
  const label = (displayName || appId).trim();
  const bodyHtml =
    `<div style="font-size:12.5px;color:#f8fafc;margin-bottom:8px;">Are you sure you want to uninstall <b>${escapeHtml(label)}</b> <span style="color:#94a3b8;font-family:'DejaVu Sans Mono',monospace;font-size:11px;">(${escapeHtml(appId)})</span>?</div>` +
    `<div style="font-size:11px;color:#94a3b8;">This will close the app if running and remove its Desktop shortcut, Start Menu entry, package files, and saved local data from HR-OS.</div>`;
  renderDesktopModal('Uninstall Application', bodyHtml, {
    width: 420,
    modalId: UNINSTALL_CONFIRM_MODAL_ID,
    buttons: [
      {
        id: 'hros-uninstall-cancel-btn',
        label: 'Cancel',
        primary: false,
        onClick: close => close(),
      },
      {
        id: 'hros-uninstall-confirm-btn',
        label: 'Uninstall',
        danger: true,
        onClick: close => {
          close();
          const res = uninstallInstalledApp(appId, wm, { purgeData: opts?.purgeData ?? true });
          if (!res.ok && res.reason) {
            wm?.notify(res.reason, 'error', 'Add or Remove Programs');
          }
          opts?.onCompleted?.(res);
        },
      },
    ],
  });
}

if (typeof window !== 'undefined') {
  const g = window as unknown as Record<string, unknown>;
  g.uninstallInstalledApp = uninstallInstalledApp;
  g.confirmAndUninstallApp = confirmAndUninstallApp;
  g.listInstalledPackages = listInstalledPackages;
  g.rehydrateInstalledApps = rehydrateInstalledApps;
  g.hydrateExfatDirectoryFromKernel = hydrateExfatDirectoryFromKernel;
  g.readKernelExfatBytesAsync = readKernelExfatBytesAsync;
  g.readKernelExfatTextAsync = readKernelExfatTextAsync;
  g.writeKernelExfatFileAsync = writeKernelExfatFileAsync;
  g.mkdirKernelExfatAsync = mkdirKernelExfatAsync;
  g.deleteKernelExfatAsync = deleteKernelExfatAsync;
  g.renameKernelExfatAsync = renameKernelExfatAsync;
  g.fetchKernelDriversAsync = fetchKernelDriversAsync;
}
