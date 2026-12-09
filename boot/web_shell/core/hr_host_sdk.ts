/**
 * HR-OS Host SDK & Kernel Bridge
 * ===============================
 * Exposes top-level `window.hrOs` and `window.HR_SDK` providing:
 * 1. fs: ExFAT and VFS filesystem operations
 * 2. sys: Kernel process management, system telemetry, POSIX pipes, and audio
 * 3. wasi: Full WebAssembly WASI Preview 1 execution runtime
 * 4. net: Network fetch pipeline and NIC interface telemetry
 * 5. compiler: In-OS HR-Lang compiler pipeline
 * 6. ui: Desktop notifications and modal dialogs
 */

import {
  VFS_INSTANCE,
  clearVfsBinaryBytes,
  getVfsBinaryBytes,
  isPathWithinJail,
  setVfsBinaryBytes,
} from './vfs';
import {
  ExfatCacheStats,
  HrApiResponse,
  HrHostSdkInterface,
  HrNetworkInterface,
  HrProcessInfo,
  HrSystemInfo,
  HrSystemStats,
  KernelFdEntry,
  KernelPipeSlot,
  KernelTelemetrySnapshot,
  VfsNode,
  WasiExecResult,
} from './types';
import { EXFAT_SERVICE } from './exfat_service';
import { hasLiveKernelGateway, markKernelGatewayUnavailable } from './surface';
import { HrCompiler, CompilationResult } from './hr_sdk';
import {
  MAX_WASI_IO_TOTAL_BYTES,
  buildHostSystemInfo,
  isWasmRangeInBounds,
  runWasiPreview1Bytecode,
  validateWasiIovecs,
} from './hr_host_wasi';

export {
  HrProcessInfo,
  HrSystemStats,
  HrSystemInfo,
  HrNetworkInterface,
  WasiExecResult,
  KernelTelemetrySnapshot,
  KernelPipeSlot,
  KernelFdEntry,
};

const FD_TYPE_SERIAL = 1;
const FD_TYPE_PIPE = 3;
const MIN_USER_FD = 3;
const POSIX_EBADF = 8;
const PIPE_RING_CAPACITY = 65536;
const PIPE_RPC_BATCH_BYTES = 4096;
const MAX_PIPE_RPC_SYNC_BYTES = 16384;

function createEmptyPipeSlot(): KernelPipeSlot {
  return {
    state: 0,
    readHead: 0,
    writeTail: 0,
    count: 0,
    readers: 0,
    writers: 0,
    buffer: new Uint8Array(PIPE_RING_CAPACITY),
    onReadable: new Set(),
  };
}

export class HrHostSdk implements HrHostSdkInterface {
  private static instance: HrHostSdk;
  private bootTimeMs: number;
  private liveTelemetry: KernelTelemetrySnapshot | null = null;
  private telemetryInFlight: Promise<KernelTelemetrySnapshot | null> | null = null;
  private readyPromise: Promise<KernelTelemetrySnapshot | null>;
  private telemetryListeners: Set<(snapshot: KernelTelemetrySnapshot) => void> = new Set();
  private lastTelemetryPollMs: number = 0;
  private netRxPackets: number = 0;
  private netTxPackets: number = 0;
  private netRxBytes: number = 0;
  private netTxBytes: number = 0;
  private fsOpsCount: number = 0;
  private wasiExecCount: number = 0;
  private wasiTotalDurationMs: number = 0;
  private terminatedPids: Set<number> = new Set();
  private appProcesses: Map<string, HrProcessInfo> = new Map();
  private killingPids: Set<number> = new Set();
  private nextLocalPid: number = 3;
  private pipeTable: KernelPipeSlot[] = [];
  private fdTable: Map<number, KernelFdEntry> = new Map([
    [0, { type: FD_TYPE_SERIAL, pipeSlot: -1, flags: 1 }],
    [1, { type: FD_TYPE_SERIAL, pipeSlot: -1, flags: 2 }],
    [2, { type: FD_TYPE_SERIAL, pipeSlot: -1, flags: 2 }],
  ]);
  private nextPipeFd: number = MIN_USER_FD;
  private recycledFds: number[] = [];
  private lastFdErrno: number = 0;

  private constructor() {
    this.bootTimeMs = Date.now();
    this.hydrateBootstrapTelemetry();
    if (this.resolveTelemetryOrigin()) {
      this.readyPromise = this.pollKernelTelemetryAsync(true);
    } else {
      this.readyPromise = Promise.resolve(this.liveTelemetry);
    }
  }

  private hydrateBootstrapTelemetry(): void {
    if (this.liveTelemetry !== null) return;
    if (typeof window !== 'undefined' && window.__HROS_INITIAL_TELEMETRY) {
      const bootSnap = window.__HROS_INITIAL_TELEMETRY;
      if (bootSnap && typeof bootSnap.arena_used_bytes === 'number') {
        this.liveTelemetry = bootSnap;
      }
    }
  }

  private resolveTelemetryOrigin(): string {
    if (typeof window === 'undefined' || !window.location) return '';
    if (typeof hasLiveKernelGateway === 'function' && !hasLiveKernelGateway()) {
      return '';
    }
    if (typeof window.location.origin === 'string' && window.location.origin.startsWith('http')) {
      return window.location.origin;
    }
    const g = globalThis as unknown as { process?: { versions?: { node?: string } } };
    const isNodeCli =
      Boolean(g.process?.versions?.node) ||
      (typeof navigator !== 'undefined' && typeof navigator.userAgent === 'string' && navigator.userAgent.includes('Node.js'));
    if (isNodeCli) return '';
    const proto = window.location.protocol || '';
    if (proto === 'about:' || proto === 'data:' || proto === 'file:' || !window.location.hostname) {
      return 'http://10.0.2.2:18080';
    }
    return '';
  }

  private notifyTelemetryListeners(snapshot: KernelTelemetrySnapshot): void {
    if (
      typeof window !== 'undefined' &&
      typeof snapshot.tz_offset_min === 'number' &&
      Number.isFinite(snapshot.tz_offset_min) &&
      typeof window.__hros_tz_offset !== 'number'
    ) {
      window.__hros_tz_offset = snapshot.tz_offset_min / 60;
      if (typeof window.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
        try {
          window.dispatchEvent(new CustomEvent('hr:timezone-change', { detail: { offsetHours: window.__hros_tz_offset } }));
        } catch (err) {
          console.debug('[HrHostSdk] Timezone sync event skipped:', err);
        }
      }
    }
    this.telemetryListeners.forEach(listener => {
      try {
        listener(snapshot);
      } catch (err) {
        console.debug('[HrHostSdk] Telemetry listener error:', err);
      }
    });
    if (typeof window !== 'undefined' && typeof window.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
      try {
        window.dispatchEvent(new CustomEvent('hr:telemetry-update', { detail: snapshot }));
      } catch (err) {
        console.debug('[HrHostSdk] Telemetry CustomEvent dispatch fallback:', err);
      }
    }
  }

  private isBareMetalOrigin(): boolean {
    if (typeof window === 'undefined') return false;
    const orig = window.location?.origin;
    return typeof orig !== 'string' || !orig.startsWith('http');
  }

  private pollKernelTelemetryAsync(force: boolean = false): Promise<KernelTelemetrySnapshot | null> {
    this.hydrateBootstrapTelemetry();
    if (this.isBareMetalOrigin() && this.liveTelemetry !== null && !force) {
      return Promise.resolve(this.liveTelemetry);
    }
    if (!force && this.telemetryInFlight) {
      return this.telemetryInFlight;
    }
    const now = Date.now();
    if (!force && this.lastTelemetryPollMs > 0 && now - this.lastTelemetryPollMs < 2000) {
      return Promise.resolve(this.liveTelemetry);
    }
    const origin = this.resolveTelemetryOrigin();
    if (!origin || typeof fetch !== 'function') {
      return Promise.resolve(this.liveTelemetry);
    }
    this.lastTelemetryPollMs = now;
    try {
      this.netTxPackets += 1;
      this.netTxBytes += 96;
      const p = fetch(`${origin}/api/kernel/status`);
      if (p && typeof p.then === 'function') {
        const inFlight = p
          .then(res => {
            if (!res) return null;
            if (typeof res.ok === 'boolean' && !res.ok) {
              if (res.status === 404 || res.status === 405) {
                markKernelGatewayUnavailable();
              }
              return null;
            }
            return typeof res.json === 'function' ? res.json() : null;
          })
          .then((data: KernelTelemetrySnapshot | null) => {
            this.telemetryInFlight = null;
            if (data && typeof data.arena_used_bytes === 'number') {
              this.liveTelemetry = data;
              this.netRxPackets += 1;
              this.netRxBytes += 256;
              this.notifyTelemetryListeners(data);
              return data;
            }
            return this.liveTelemetry;
          })
          .catch(err => {
            this.telemetryInFlight = null;
            markKernelGatewayUnavailable();
            console.debug('[HrHostSdk] Kernel telemetry poll fallback:', err);
            return this.liveTelemetry;
          });
        this.telemetryInFlight = inFlight;
        return inFlight;
      }
    } catch (err) {
      console.debug('[HrHostSdk] Kernel telemetry fetch unavailable:', err);
    }
    return Promise.resolve(this.liveTelemetry);
  }

  private pollKernelTelemetry(): void {
    void this.pollKernelTelemetryAsync(false);
  }

  private dispatchKernelProcRpc(routeAndQuery: string): void {
    const origin = this.resolveTelemetryOrigin();
    if (!origin || typeof fetch !== 'function') return;
    try {
      this.netTxPackets += 1;
      this.netTxBytes += 96;
      const p = fetch(`${origin}/api/kernel/${routeAndQuery}`);
      if (p && typeof p.then === 'function') {
        p.then(res => {
          if (!res) return null;
          if (typeof res.ok === 'boolean' && !res.ok) {
            if (res.status === 404 || res.status === 405) {
              markKernelGatewayUnavailable();
            }
            return null;
          }
          return typeof res.json === 'function' ? res.json() : null;
        })
          .then((data: KernelTelemetrySnapshot | null) => {
            if (data) {
              if (typeof data.pipe_read_hex === 'string' && data.pipe_read_hex.length > 0 && typeof data.pipe_read_slot === 'number') {
                this.ingestKernelPipeHex(data.pipe_read_slot, data.pipe_read_hex);
              }
              if (typeof data.arena_used_bytes === 'number') {
                this.liveTelemetry = data;
                this.lastTelemetryPollMs = Date.now();
                this.netRxPackets += 1;
                this.netRxBytes += 256;
                this.notifyTelemetryListeners(data);
              }
            }
          })
          .catch(err => {
            markKernelGatewayUnavailable();
            console.debug('[HrHostSdk] Kernel proc RPC fallback:', err);
          });
      }
    } catch (err) {
      console.debug('[HrHostSdk] Kernel proc RPC unavailable:', err);
    }
  }

  public ready(): Promise<KernelTelemetrySnapshot | null> {
    this.hydrateBootstrapTelemetry();
    if (this.liveTelemetry !== null) {
      return Promise.resolve(this.liveTelemetry);
    }
    if (this.telemetryInFlight) {
      return this.telemetryInFlight;
    }
    this.readyPromise = this.pollKernelTelemetryAsync(true);
    return this.readyPromise;
  }

  public refreshTelemetry(): Promise<KernelTelemetrySnapshot | null> {
    return this.pollKernelTelemetryAsync(true);
  }

  public onTelemetryUpdate(listener: (snapshot: KernelTelemetrySnapshot) => void): () => void {
    this.telemetryListeners.add(listener);
    return () => {
      this.telemetryListeners.delete(listener);
    };
  }

  public static getInstance(): HrHostSdk {
    if (!HrHostSdk.instance) {
      HrHostSdk.instance = new HrHostSdk();
    }
    return HrHostSdk.instance;
  }

  // ==========================================================================
  // Filesystem Bridge
  // ==========================================================================
  public readonly fs = {
    readdir: async (path: string): Promise<string[]> => {
      const normalized = path.replace(/\/+/g, '/').replace(/\/$/, '') || '/';
      const entries = this.fs.listDirectory(normalized);
      return entries.map(e => e.name);
    },

    listDirectory: (path: string): VfsNode[] => {
      this.fsOpsCount += 1;
      const normalized = path.replace(/\/+/g, '/').replace(/\/$/, '') || '/';
      EXFAT_SERVICE.readDirectoryCluster(normalized);
      return VFS_INSTANCE.listDirectory(normalized);
    },

    readFile: ((path: string, binary: boolean = false): string | Uint8Array | null => {
      this.fsOpsCount += 1;
      const normalized = path.replace(/\/+/g, '/');
      if (binary) {
        const rawBytes = getVfsBinaryBytes(normalized);
        if (rawBytes !== null) return rawBytes;
      }
      let content: string | null = null;
      if (isPathWithinJail(normalized, '/mnt/exfat')) {
        content = EXFAT_SERVICE.readFile(normalized);
      }
      if (content === null) {
        content = VFS_INSTANCE.readFile(normalized);
      }
      if (content === null) return null;
      if (binary) {
        return new TextEncoder().encode(content);
      }
      return content;
    }) as HrHostSdkInterface['fs']['readFile'],

    writeFile: (path: string, data: string | Uint8Array): boolean => {
      this.fsOpsCount += 1;
      const normalized = path.replace(/\/+/g, '/');
      const isBin = typeof data !== 'string';
      const contentStr = isBin ? new TextDecoder().decode(data) : data;
      if (!VFS_INSTANCE.writeFile(normalized, contentStr)) {
        return false;
      }
      let ok = true;
      if (isPathWithinJail(normalized, '/mnt/exfat') && normalized !== '/mnt/exfat') {
        ok = EXFAT_SERVICE.writeFile(normalized, contentStr).success;
      }
      if (ok) {
        if (isBin) {
          setVfsBinaryBytes(normalized, data);
        } else {
          clearVfsBinaryBytes(normalized);
        }
      }
      return ok;
    },

    deleteFile: (path: string): boolean => {
      this.fsOpsCount += 1;
      const normalized = path.replace(/\/+/g, '/');
      clearVfsBinaryBytes(normalized);
      if (isPathWithinJail(normalized, '/mnt/exfat') && normalized !== '/mnt/exfat') {
        return EXFAT_SERVICE.deleteFile(normalized);
      }
      return VFS_INSTANCE.removeNode(normalized);
    },

    exists: (path: string): boolean => {
      this.fsOpsCount += 1;
      return VFS_INSTANCE.resolvePath(path) !== null;
    },
    sync: (): void => {
      this.fsOpsCount += 1;
      EXFAT_SERVICE.sync();
    },
    getStats: (): ExfatCacheStats => EXFAT_SERVICE.getStats(),
  };

  private allocateUserFd(): number {
    while (this.recycledFds.length > 0) {
      const reused = this.recycledFds.shift()!;
      if (reused >= MIN_USER_FD && !this.fdTable.has(reused)) {
        this.lastFdErrno = 0;
        return reused;
      }
    }
    while (this.fdTable.has(this.nextPipeFd)) {
      this.nextPipeFd += 1;
    }
    const cand = this.nextPipeFd++;
    this.lastFdErrno = 0;
    return cand;
  }

  private recycleUserFd(fd: number): void {
    if (fd < MIN_USER_FD) return;
    let lo = 0;
    let hi = this.recycledFds.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (this.recycledFds[mid] < fd) lo = mid + 1;
      else hi = mid;
    }
    if (this.recycledFds[lo] !== fd) {
      this.recycledFds.splice(lo, 0, fd);
    }
  }

  private writeRingBatched(pipe: KernelPipeSlot, bytes: Uint8Array, writeLen: number): void {
    if (writeLen <= 0) return;
    const cap = pipe.buffer.length;
    const firstSpan = Math.min(writeLen, cap - pipe.writeTail);
    pipe.buffer.set(bytes.subarray(0, firstSpan), pipe.writeTail);
    if (writeLen > firstSpan) {
      pipe.buffer.set(bytes.subarray(firstSpan, writeLen), 0);
    }
    pipe.writeTail = (pipe.writeTail + writeLen) & (cap - 1);
    pipe.count += writeLen;
  }

  private readRingBatched(pipe: KernelPipeSlot, toRead: number): Uint8Array {
    const out = new Uint8Array(toRead);
    if (toRead <= 0) return out;
    const cap = pipe.buffer.length;
    const firstSpan = Math.min(toRead, cap - pipe.readHead);
    out.set(pipe.buffer.subarray(pipe.readHead, pipe.readHead + firstSpan), 0);
    if (toRead > firstSpan) {
      out.set(pipe.buffer.subarray(0, toRead - firstSpan), firstSpan);
    }
    pipe.readHead = (pipe.readHead + toRead) & (cap - 1);
    pipe.count -= toRead;
    return out;
  }

  public getLastErrno(): number {
    return this.lastFdErrno;
  }

  public allocateFdOrThrow(entry: KernelFdEntry = { type: FD_TYPE_SERIAL, pipeSlot: -1, flags: 3 }): number {
    const fd = this.allocateUserFd();
    if (fd < 0) {
      const err = new Error('EMFILE: too many open file descriptors');
      err.name = 'EMFILE';
      throw err;
    }
    this.fdTable.set(fd, { type: entry.type, pipeSlot: entry.pipeSlot, flags: entry.flags });
    return fd;
  }
  public readonly sys = {
    ready: (): Promise<KernelTelemetrySnapshot | null> => this.ready(),
    refreshTelemetry: (): Promise<KernelTelemetrySnapshot | null> => this.refreshTelemetry(),
    onTelemetryUpdate: (listener: (snapshot: KernelTelemetrySnapshot) => void): () => void =>
      this.onTelemetryUpdate(listener),

    getProcesses: (): HrProcessInfo[] => {
      this.pollKernelTelemetry();
      const result: HrProcessInfo[] = [];
      const matchedAppIds = new Set<string>();
      const usedPids = new Set<number>();

      if (!this.isBareMetalOrigin()) {
        result.push(
          { pid: 1, name: 'kernel', state: 'RUNNING', cpuPercent: 0.8, memoryMb: 16, threads: 4, priority: 0 },
          { pid: 2, name: 'cobalt_compositor', state: 'RUNNING', cpuPercent: 0.5, memoryMb: 12, threads: 2, priority: 1 },
          { pid: 3, name: 'exfat_service', state: 'READY', cpuPercent: 0.2, memoryMb: 4, threads: 1, priority: 1 }
        );
        usedPids.add(1);
        usedPids.add(2);
        usedPids.add(3);
      }

      if (this.liveTelemetry && Array.isArray(this.liveTelemetry.processes)) {
        for (const kProc of this.liveTelemetry.processes) {
          if (this.terminatedPids.has(kProc.pid)) continue;
          let matchedApp: HrProcessInfo | undefined;
          this.appProcesses.forEach(ap => {
            if (ap.name === kProc.name || (kProc.appId && ap.appId === kProc.appId)) {
              matchedApp = ap;
            }
          });
          if (matchedApp && matchedApp.appId) {
            matchedApp.pid = kProc.pid;
            matchedAppIds.add(matchedApp.appId);
            usedPids.add(kProc.pid);
            result.push({
              ...kProc,
              appId: matchedApp.appId,
              windowId: matchedApp.windowId || matchedApp.appId,
              binaryPath: matchedApp.binaryPath,
              state: matchedApp.state || kProc.state,
              memoryMb: Math.max(kProc.memoryMb || 0, matchedApp.memoryMb || 1),
              cpuPercent: matchedApp.state === 'SLEEPING' ? 0.0 : Math.max(kProc.cpuPercent || 0, matchedApp.cpuPercent || 0.2),
            });
          } else if (!usedPids.has(kProc.pid)) {
            usedPids.add(kProc.pid);
            result.push(kProc);
          }
        }
      } else if (this.isBareMetalOrigin() && this.appProcesses.size > 0) {
        result.push(
          { pid: 1, name: 'kernel', state: 'RUNNING', cpuPercent: 0.8, memoryMb: 16, threads: 4, priority: 0 },
          { pid: 2, name: 'shell', state: 'RUNNING', cpuPercent: 0.5, memoryMb: 8, threads: 1, priority: 1 },
          { pid: 3, name: 'exfat_service', state: 'READY', cpuPercent: 0.2, memoryMb: 4, threads: 1, priority: 1 }
        );
        usedPids.add(1);
        usedPids.add(2);
        usedPids.add(3);
      }

      this.appProcesses.forEach((ap, appId) => {
        if (!matchedAppIds.has(appId) && !this.terminatedPids.has(ap.pid)) {
          while (usedPids.has(ap.pid)) {
            ap.pid = ++this.nextLocalPid;
          }
          usedPids.add(ap.pid);
          result.push({ ...ap });
        }
      });

      return result;
    },

    spawnProcess: (
      appId: string,
      name: string,
      binaryPath?: string,
      memoryMb: number = 6,
      priority: number = 1
    ): HrProcessInfo => {
      const cleanBinaryName = binaryPath
        ? (binaryPath.split('/').filter(Boolean).pop() || name)
        : name;
      const existing = this.appProcesses.get(appId);
      if (existing) {
        existing.state = 'RUNNING';
        existing.memoryMb = Math.max(1, memoryMb);
        existing.cpuPercent = 1.6;
        this.terminatedPids.delete(existing.pid);
        this.dispatchKernelProcRpc(
          `proc/spawn?name=${encodeURIComponent(existing.name)}&app_id=${encodeURIComponent(appId)}&mem_kb=${Math.round(existing.memoryMb * 1024)}&prio=${priority}`
        );
        return existing;
      }

      let assignedPid = 0;
      if (this.liveTelemetry && Array.isArray(this.liveTelemetry.processes)) {
        const kMatch = this.liveTelemetry.processes.find(
          p => p.name === cleanBinaryName && !this.terminatedPids.has(p.pid)
        );
        if (kMatch) {
          assignedPid = kMatch.pid;
        }
      }
      if (assignedPid === 0) {
        assignedPid = ++this.nextLocalPid;
      }
      this.terminatedPids.delete(assignedPid);

      const proc: HrProcessInfo = {
        pid: assignedPid, name: cleanBinaryName, appId, windowId: appId,
        binaryPath: binaryPath || `/bin/${cleanBinaryName}`, state: 'RUNNING',
        cpuPercent: 1.8, memoryMb: Math.max(1, Math.round(memoryMb)), threads: 1, priority,
      };
      this.appProcesses.set(appId, proc);
      this.dispatchKernelProcRpc(
        `proc/spawn?name=${encodeURIComponent(cleanBinaryName)}&app_id=${encodeURIComponent(appId)}&mem_kb=${Math.round(proc.memoryMb * 1024)}&prio=${priority}`
      );
      return proc;
    },

    setProcessState: (appIdOrPid: string | number, state: 'RUNNING' | 'READY' | 'SLEEPING' | 'TRACED' | 'TRACED (BKPT)', memoryMb?: number): void => {
      let target: HrProcessInfo | undefined;
      if (typeof appIdOrPid === 'string') {
        target = this.appProcesses.get(appIdOrPid);
      } else {
        this.appProcesses.forEach(ap => { if (ap.pid === appIdOrPid) target = ap; });
      }
      if (!target) return;
      target.state = state;
      target.cpuPercent = state === 'RUNNING' ? 1.8 : state === 'READY' ? 0.4 : 0.0;
      if (memoryMb !== undefined && memoryMb > 0) target.memoryMb = Math.max(1, Math.round(memoryMb));
      this.dispatchKernelProcRpc(
        `proc/state?pid=${target.pid}&state=${encodeURIComponent(state)}&mem_kb=${Math.round(target.memoryMb * 1024)}`
      );
    },

    terminateAppProcess: (appId: string): boolean => {
      const proc = this.appProcesses.get(appId);
      if (!proc) return false;
      this.appProcesses.delete(appId);
      if (proc.pid > 2) {
        this.terminatedPids.add(proc.pid);
        if (!this.killingPids.has(proc.pid)) this.dispatchKernelProcRpc(`proc/kill?pid=${proc.pid}`);
      }
      return true;
    },

    getStats: (): HrSystemStats => {
      this.pollKernelTelemetry();
      const t = this.liveTelemetry;
      const now = Date.now();
      const uptimeSec = t && t.ticks > 0 ? Math.max(1, Math.floor(t.ticks / 100)) : Math.max(1, Math.floor((now - this.bootTimeMs) / 1000));
      const bcache = EXFAT_SERVICE.getStats();
      const procs = this.sys.getProcesses();
      const procMemSum = procs.reduce((acc, p) => acc + p.memoryMb, 0);
      const procCpuSum = procs.reduce((acc, p) => acc + p.cpuPercent, 0);
      const procThreadsSum = procs.reduce((acc, p) => acc + p.threads, 0);
      const totalMb = t && t.arena_total_bytes > 0 ? Math.round(t.arena_total_bytes / (1024 * 1024)) : Math.max(512, procMemSum);
      const usedMb = t && t.arena_used_bytes > 0 ? Math.round(t.arena_used_bytes / (1024 * 1024)) : procMemSum;
      const freeMb = Math.max(0, totalMb - usedMb);
      const cpuUsage = t && typeof t.cpu_usage === 'number' ? t.cpu_usage : parseFloat(procCpuSum.toFixed(1));
      const liveIrqs = t && typeof t.alloc_calls === 'number' ? t.alloc_calls : (this.fsOpsCount + this.netRxPackets + this.netTxPackets + bcache.readHits + bcache.readMisses);
      return {
        cpuUsage, memoryUsedMb: usedMb, memoryTotalMb: totalMb, memoryFreeMb: freeMb,
        uptimeSeconds: uptimeSec, interruptCount: liveIrqs, threadCount: procThreadsSum,
        processCount: procs.length, bcacheHits: bcache.readHits, bcacheMisses: bcache.readMisses, dirtySectors: bcache.dirtyCount,
      };
    },

    getSystemInfo: (): HrSystemInfo => {
      this.pollKernelTelemetry();
      return buildHostSystemInfo(
        this.liveTelemetry,
        EXFAT_SERVICE.getStats(),
        VFS_INSTANCE.getVolumeMetrics(),
        VFS_INSTANCE.listDirectory('/home')
      );
    },

    killProcess: (pid: number): boolean => {
      if (pid <= 3) {
        console.warn(`[HrHostSdk] Cannot terminate system critical PID ${pid}`);
        return false;
      }
      if (this.killingPids.has(pid)) return true;
      const procs = this.sys.getProcesses();
      const targetProc = procs.find(p => p.pid === pid);
      if (!targetProc) {
        return false;
      }
      this.killingPids.add(pid);
      this.terminatedPids.add(pid);
      let targetAppId = targetProc.appId || targetProc.windowId;
      this.appProcesses.forEach((ap, appId) => {
        if (ap.pid === pid) {
          targetAppId = appId;
          this.appProcesses.delete(appId);
        }
      });
      this.dispatchKernelProcRpc(`proc/kill?pid=${pid}`);
      if (targetAppId && typeof window !== 'undefined' && window.__hros_wm) {
        try {
          window.__hros_wm.closeWindow(targetAppId);
        } catch (err) {
          console.debug('[HrHostSdk] Window close on killProcess fallback:', err);
        }
      }
      this.killingPids.delete(pid);
      return true;
    },

    pipe: (): [number, number] => {
      let slot = this.pipeTable.findIndex(p => p.state === 0);
      if (slot < 0) {
        slot = this.pipeTable.length;
        this.pipeTable.push(createEmptyPipeSlot());
      }
      const rfd = this.allocateUserFd();
      this.fdTable.set(rfd, { type: FD_TYPE_PIPE, pipeSlot: slot, flags: 1 });
      const wfd = this.allocateUserFd();
      const p = this.pipeTable[slot];
      p.state = 1;
      p.readHead = 0;
      p.writeTail = 0;
      p.count = 0;
      p.readers = 1;
      p.writers = 1;
      p.onReadable.clear();
      this.fdTable.set(wfd, { type: FD_TYPE_PIPE, pipeSlot: slot, flags: 2 });
      this.dispatchKernelProcRpc(`pipe?op=open&slot=${slot}`);
      return [rfd, wfd];
    },

    registerPipeConsumer: (fd: number, onReadable: () => void): (() => void) => {
      const entry = this.fdTable.get(fd);
      if (!entry || entry.type !== FD_TYPE_PIPE || entry.pipeSlot < 0 || entry.pipeSlot >= this.pipeTable.length) {
        return () => {};
      }
      const pipe = this.pipeTable[entry.pipeSlot];
      pipe.onReadable.add(onReadable);
      return () => {
        pipe.onReadable.delete(onReadable);
      };
    },

    isPipeEof: (fd: number): boolean => {
      const e = this.fdTable.get(fd);
      if (!e || e.type !== FD_TYPE_PIPE) return true;
      const p = this.pipeTable[e.pipeSlot];
      return !p || p.state === 0 || p.writers === 0;
    },

    pipeWrite: (fd: number, data: Uint8Array | string): number => {
      const entry = this.fdTable.get(fd);
      if (!entry || entry.type !== FD_TYPE_PIPE || entry.pipeSlot < 0 || entry.pipeSlot >= this.pipeTable.length) {
        this.lastFdErrno = POSIX_EBADF;
        return -1;
      }
      const slot = entry.pipeSlot;
      const pipe = this.pipeTable[slot];
      if (pipe.state === 0 || (entry.flags & 2) === 0) {
        this.lastFdErrno = POSIX_EBADF;
        return -1;
      }
      const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
      const toWrite = bytes.byteLength;
      if (toWrite === 0) {
        return 0;
      }
      this.ensurePipeCapacity(pipe, toWrite);
      this.writeRingBatched(pipe, bytes, toWrite);
      const rpcSyncLen = Math.min(toWrite, MAX_PIPE_RPC_SYNC_BYTES);
      for (let off = 0; off < rpcSyncLen; off += PIPE_RPC_BATCH_BYTES) {
        const chunkLen = Math.min(PIPE_RPC_BATCH_BYTES, rpcSyncLen - off);
        const hexParts = new Array<string>(chunkLen);
        for (let i = 0; i < chunkLen; i++) {
          hexParts[i] = bytes[off + i].toString(16).padStart(2, '0');
        }
        this.dispatchKernelProcRpc(`pipe?op=write&slot=${slot}&len=${chunkLen}&data=${hexParts.join('')}`);
      }
      pipe.onReadable.forEach(cb => cb());
      return toWrite;
    },

    pipeRead: (fd: number, maxBytes?: number): Uint8Array => {
      const entry = this.fdTable.get(fd);
      if (!entry || entry.type !== FD_TYPE_PIPE || entry.pipeSlot < 0 || entry.pipeSlot >= this.pipeTable.length) {
        return new Uint8Array(0);
      }
      const slot = entry.pipeSlot;
      const pipe = this.pipeTable[slot];
      if (pipe.state === 0) return new Uint8Array(0);
      if (pipe.count === 0) {
        this.syncPipeFromKernel(slot, maxBytes ?? 512);
      }
      if (pipe.count === 0) return new Uint8Array(0);
      const reqMax = maxBytes !== undefined ? Math.max(0, Math.trunc(maxBytes)) : pipe.count;
      const toRead = Math.min(reqMax, pipe.count);
      const out = this.readRingBatched(pipe, toRead);
      if (pipe.readers === 0 && pipe.writers === 0 && pipe.count === 0) {
        pipe.state = 0;
        pipe.readHead = 0;
        pipe.writeTail = 0;
        if (pipe.buffer.length > PIPE_RING_CAPACITY) {
          pipe.buffer = new Uint8Array(PIPE_RING_CAPACITY);
        }
        pipe.onReadable.clear();
      }
      if (toRead > 0) {
        this.dispatchKernelProcRpc(`pipe?op=read&slot=${slot}&len=${toRead}`);
      }
      return out;
    },

    isFdPipe: (fd: number): boolean => this.fdTable.get(fd)?.type === FD_TYPE_PIPE,
    dup2: (oldfd: number, newfd: number): number => {
      if (!Number.isInteger(newfd) || newfd < 0) {
        this.lastFdErrno = POSIX_EBADF;
        return -1;
      }
      const oldEntry = this.fdTable.get(oldfd);
      if (!oldEntry || oldEntry.type === 0) {
        this.lastFdErrno = POSIX_EBADF;
        return -1;
      }
      if (oldfd === newfd) return newfd;
      const existing = this.fdTable.get(newfd);
      if (existing && existing.type === FD_TYPE_PIPE) this.sys.closeFd(newfd);
      const freeIdx = this.recycledFds.indexOf(newfd);
      if (freeIdx >= 0) this.recycledFds.splice(freeIdx, 1);
      this.fdTable.set(newfd, { type: oldEntry.type, pipeSlot: oldEntry.pipeSlot, flags: oldEntry.flags });
      if (oldEntry.type === FD_TYPE_PIPE && oldEntry.pipeSlot >= 0 && oldEntry.pipeSlot < this.pipeTable.length) {
        const pipe = this.pipeTable[oldEntry.pipeSlot];
        if ((oldEntry.flags & 1) !== 0) pipe.readers += 1;
        if ((oldEntry.flags & 2) !== 0) pipe.writers += 1;
      }
      this.lastFdErrno = 0;
      this.dispatchKernelProcRpc(`pipe?op=dup2&oldfd=${oldfd}&newfd=${newfd}`);
      return newfd;
    },

    closeFd: (fd: number): number => {
      const entry = this.fdTable.get(fd);
      if (!entry || entry.type === 0) {
        this.lastFdErrno = POSIX_EBADF;
        return -1;
      }
      const slot = entry.pipeSlot;
      if (entry.type === FD_TYPE_PIPE && slot >= 0 && slot < this.pipeTable.length) {
        const pipe = this.pipeTable[slot];
        if ((entry.flags & 1) !== 0 && pipe.readers > 0) pipe.readers -= 1;
        if ((entry.flags & 2) !== 0 && pipe.writers > 0) pipe.writers -= 1;
        if (fd !== 0 && (entry.flags & 1) !== 0) {
          const stdinEntry = this.fdTable.get(0);
          if (stdinEntry && stdinEntry.type === FD_TYPE_PIPE && stdinEntry.pipeSlot === slot) {
            if ((stdinEntry.flags & 1) !== 0 && pipe.readers > 0) pipe.readers -= 1;
            this.fdTable.set(0, { type: FD_TYPE_SERIAL, pipeSlot: -1, flags: 1 });
          }
        }
        if (fd !== 1 && (entry.flags & 2) !== 0) {
          const stdoutEntry = this.fdTable.get(1);
          if (stdoutEntry && stdoutEntry.type === FD_TYPE_PIPE && stdoutEntry.pipeSlot === slot) {
            if ((stdoutEntry.flags & 2) !== 0 && pipe.writers > 0) pipe.writers -= 1;
            this.fdTable.set(1, { type: FD_TYPE_SERIAL, pipeSlot: -1, flags: 2 });
          }
        }
        if ((entry.flags & 2) !== 0 && pipe.writers === 0) {
          pipe.onReadable.forEach(cb => cb());
        }
        if (pipe.readers === 0 && pipe.writers === 0) {
          pipe.state = 0;
          pipe.readHead = 0;
          pipe.writeTail = 0;
          pipe.count = 0;
          if (pipe.buffer.length > PIPE_RING_CAPACITY) {
            pipe.buffer = new Uint8Array(PIPE_RING_CAPACITY);
          }
          pipe.onReadable.clear();
        }
        this.dispatchKernelProcRpc(`pipe?op=close&slot=${slot}`);
      }
      if (fd <= 2) {
        this.fdTable.set(fd, { type: FD_TYPE_SERIAL, pipeSlot: -1, flags: fd === 0 ? 1 : 2 });
      } else {
        this.fdTable.delete(fd);
        this.recycleUserFd(fd);
      }
      this.lastFdErrno = 0;
      return 0;
    },

    playKernelTone: (freqHz: number, durationMs: number, volume: number = 128): number => {
      const frames = Math.max(48, Math.round(durationMs * 48));
      this.dispatchKernelProcRpc(`audio?op=pcm&freq=${Math.round(freqHz)}&dur_ms=${Math.round(durationMs)}&vol=${Math.round(volume)}`);
      return frames;
    },
  };

  public ingestKernelPipeHex(slot: number, hexStr: string): Uint8Array {
    const clean = typeof hexStr === 'string' ? hexStr.trim() : '';
    const pairs = Math.floor(clean.length / 2);
    const decoded = new Uint8Array(pairs);
    for (let i = 0; i < pairs; i++) {
      decoded[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16) || 0;
    }
    if (slot >= 0 && slot < this.pipeTable.length && decoded.length > 0) {
      const pipe = this.pipeTable[slot];
      if (pipe.state === 0) return decoded;
      const toIngest = decoded.length;
      this.ensurePipeCapacity(pipe, toIngest);
      this.writeRingBatched(pipe, decoded, toIngest);
      pipe.onReadable.forEach(cb => cb());
    }
    return decoded;
  }

  public syncPipeFromKernel(slot: number, maxBytes: number = 512): void {
    const bounded = Math.max(1, Math.min(MAX_PIPE_RPC_SYNC_BYTES, Math.trunc(maxBytes)));
    if (typeof window !== 'undefined' && typeof window.__hros_kernel_pipe_read_hex === 'function') {
      this.ingestKernelPipeHex(slot, window.__hros_kernel_pipe_read_hex(slot, bounded));
    }
    this.dispatchKernelProcRpc(`pipe?op=read&slot=${slot}&len=${bounded}`);
  }

  private ensurePipeCapacity(pipe: KernelPipeSlot, additionalBytes: number): void {
    const needed = pipe.count + Math.max(0, additionalBytes);
    if (needed <= pipe.buffer.length) return;
    let nextCap = pipe.buffer.length;
    while (nextCap < needed) {
      nextCap *= 2;
    }
    const nextBuf = new Uint8Array(nextCap);
    if (pipe.count > 0) {
      const oldCap = pipe.buffer.length;
      const firstSpan = Math.min(pipe.count, oldCap - pipe.readHead);
      nextBuf.set(pipe.buffer.subarray(pipe.readHead, pipe.readHead + firstSpan), 0);
      if (pipe.count > firstSpan) {
        nextBuf.set(pipe.buffer.subarray(0, pipe.count - firstSpan), firstSpan);
      }
    }
    pipe.buffer = nextBuf;
    pipe.readHead = 0;
    pipe.writeTail = pipe.count & (nextCap - 1);
  }

  // ==========================================================================
  // WASI Preview 1 Bytecode Execution Runtime
  // ==========================================================================
  public readonly wasi = {
    executeWasi: async (
      bytecode: Uint8Array,
      args: string[] = ['main.wasm'],
      env: Record<string, string> = { USER: 'root', OS: 'HR-OS', ARCH: 'x86_64' }
    ): Promise<WasiExecResult> => {
      const { result, durationMs } = await runWasiPreview1Bytecode(bytecode, args, env, {
        onFdWrite: (fd: number, data: Uint8Array) => {
          if (this.fdTable.get(fd)?.type === FD_TYPE_PIPE) {
            this.sys.pipeWrite(fd, data);
          }
        },
        tryFdReadPipe: (fd: number, memory: WebAssembly.Memory, iovsPtr: number, iovsLen: number, nreadPtr: number): number | null => {
          if (this.fdTable.get(fd)?.type === FD_TYPE_PIPE) {
            const uNread = nreadPtr >>> 0;
            if (!isWasmRangeInBounds(memory, uNread, 4)) {
              return 21;
            }
            const checked = validateWasiIovecs(memory, iovsPtr, iovsLen, MAX_WASI_IO_TOTAL_BYTES);
            if (!checked.ok) {
              return checked.errno;
            }
            const chunk = this.sys.pipeRead(fd, checked.totalLen);
            let offset = 0;
            for (let i = 0; i < checked.iovecs.length && offset < chunk.length; i++) {
              const iov = checked.iovecs[i];
              const copyLen = Math.min(iov.len, chunk.length - offset);
              if (copyLen > 0) {
                new Uint8Array(memory.buffer, iov.ptr, copyLen).set(chunk.subarray(offset, offset + copyLen));
                offset += copyLen;
              }
            }
            new DataView(memory.buffer).setUint32(uNread, offset, true);
            return 0;
          }
          return null;
        },
      });
      this.wasiExecCount += 1;
      this.wasiTotalDurationMs += durationMs;
      return result;
    },
  };

  // ==========================================================================
  // Networking Pipeline
  // ==========================================================================
  public readonly net = {
    fetch: async (url: string, options?: RequestInit): Promise<Response> => {
      this.netTxPackets += 1;
      const payloadLen = typeof options?.body === 'string' ? options.body.length : 128;
      this.netTxBytes += payloadLen;
      try {
        const resp = await fetch(url, options);
        this.netRxPackets += 1;
        const cl = resp?.headers?.get ? resp.headers.get('content-length') : null;
        this.netRxBytes += cl ? parseInt(cl, 10) : 512;
        return resp;
      } catch (err) {
        this.netRxPackets += 1;
        this.netRxBytes += 64;
        throw err;
      }
    },

    getInterfaceInfo: (): HrNetworkInterface => {
      this.pollKernelTelemetry();
      const t = this.liveTelemetry;
      const rxPkts = (t?.net_rx_packets || 0) + this.netRxPackets;
      const txPkts = (t?.net_tx_packets || 0) + this.netTxPackets;
      const rxBytes = (t?.net_rx_bytes || 0) + this.netRxBytes;
      const txBytes = (t?.net_tx_bytes || 0) + this.netTxBytes;
      const locHost = (typeof window !== 'undefined' && window.location?.hostname) ? window.location.hostname : '';
      const uaName = (typeof navigator !== 'undefined' && navigator.userAgent) ? navigator.userAgent.split(' ')[0] : '';
      const onlineState = (typeof navigator !== 'undefined' && navigator.onLine === false) ? 'DOWN' : 'UP';
      const isBareMetal = this.isBareMetalOrigin();
      const fallbackIp = locHost || (isBareMetal ? '10.0.2.15' : '127.0.0.1');
      const fallbackGw = locHost || (isBareMetal ? '10.0.2.2' : '127.0.0.1');

      return {
        name: t?.net_name || (locHost ? 'net0' : 'eth0'),
        adapterModel: t?.net_model || (t?.net_name ? `Intel(R) PRO/1000 MT (${t.net_name})` : uaName),
        ipAddress: t?.net_ip || fallbackIp,
        netmask: t?.net_netmask || '255.255.255.0',
        gateway: t?.net_gateway || fallbackGw,
        dnsServer: t?.net_dns || (isBareMetal ? '10.0.2.3' : fallbackGw),
        macAddress: t?.net_mac || '52:54:00:12:34:56',
        linkStatus: t?.net_status || `${onlineState} (${rxPkts + txPkts} pkts)`,
        packetsReceived: rxPkts,
        packetsSent: txPkts,
        bytesReceived: rxBytes,
        bytesSent: txBytes,
      };
    },
  };

  // ==========================================================================
  // Compiler Pipeline
  // ==========================================================================
  public readonly compiler = {
    compile: (source: string): CompilationResult => {
      return HrCompiler.compile(source);
    },
  };

  // ==========================================================================
  // Desktop UI & Notifications
  // ==========================================================================
  public readonly ui = {
    notify: (title: string, message: string, type: 'info' | 'success' | 'warn' | 'error' = 'info'): void => {
      const wm = typeof window !== 'undefined' ? window.__hros_wm : undefined;
      if (wm && typeof wm.notify === 'function') {
        const levelMap = { info: 'info', success: 'success', warn: 'warning', error: 'error' } as const;
        wm.notify(message, levelMap[type] || 'info', title);
      } else {
        console.info(`[Notification] ${title}: ${message}`);
      }
    },
  };

  // ==========================================================================
  // Unified REST API Layer (Kernel / ExFAT / System Services)
  // ==========================================================================
  public readonly api = {
    request: async <T = unknown>(
      method: 'GET' | 'POST',
      path: string,
      payload?: unknown
    ): Promise<HrApiResponse<T>> => {
      const cleanPath = String(path || '').trim();
      if (!cleanPath.startsWith('/api/')) {
        return { status: 400, ok: false, data: null as unknown as T, error: 'Route must start with /api/' };
      }
      if (cleanPath === '/api/exfat/list' || cleanPath.startsWith('/api/exfat/list?')) {
        const qIdx = cleanPath.indexOf('?');
        const rawDir = qIdx >= 0 ? new URLSearchParams(cleanPath.slice(qIdx + 1)).get('path') || '/mnt/exfat' : '/mnt/exfat';
        const safeDir = isPathWithinJail(rawDir, '/mnt/exfat') ? rawDir : '/mnt/exfat';
        const entries = this.fs.listDirectory(safeDir);
        return { status: 200, ok: true, data: { path: safeDir, entries } as unknown as T };
      }
      if (cleanPath === '/api/kernel/status' || cleanPath === '/api/kernel/processes') {
        const snap = await this.pollKernelTelemetryAsync(true);
        if (snap) {
          return { status: 200, ok: true, data: snap as unknown as T };
        }
        return {
          status: 200,
          ok: true,
          data: { stats: this.sys.getStats(), info: this.sys.getSystemInfo(), processes: this.sys.getProcesses() } as unknown as T,
        };
      }
      const origin = this.resolveTelemetryOrigin();
      if (!origin || typeof fetch !== 'function') {
        return { status: 503, ok: false, data: null as unknown as T, error: 'Kernel REST gateway unavailable' };
      }
      try {
        const init: RequestInit | undefined =
          method === 'POST' && payload !== undefined
            ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) }
            : { method };
        const res = await fetch(`${origin}${cleanPath}`, init);
        const text = await res.text();
        let parsed: unknown = text;
        try {
          parsed = text ? JSON.parse(text) : null;
        } catch (_jsonErr) {
          parsed = text;
        }
        return { status: res.status || 200, ok: res.ok !== false, data: parsed as T };
      } catch (err) {
        return { status: 502, ok: false, data: null as unknown as T, error: String(err) };
      }
    },
    get: <T = unknown>(path: string): Promise<HrApiResponse<T>> => this.api.request<T>('GET', path),
    post: <T = unknown>(path: string, payload?: unknown): Promise<HrApiResponse<T>> =>
      this.api.request<T>('POST', path, payload),
  };
}

export const HR_HOST_SDK = HrHostSdk.getInstance();

if (typeof window !== 'undefined') {
  window.hrOs = HR_HOST_SDK;
  window.HR_SDK = HR_HOST_SDK;
}
