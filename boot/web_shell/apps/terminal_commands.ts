/**
 * HR-OS Virtual Terminal Built-In System, Diagnostic, Network & Toolchain Commands
 * ================================================================================
 * Extracted from terminal.ts to keep shell modules clean and well under 800 lines.
 */

import {
  AppDefinition,
  AppId,
  ShellEvent,
  WindowManagerInterface,
  escapeHtml,
  formatUnknownError,
} from '../core/types';
import { VFS_INSTANCE } from '../core/vfs';
import { EXFAT_SERVICE } from '../core/exfat_service';
import { USB_SERVICE } from '../core/usb_service';
import { HrCompiler, HrAppInstaller } from '../core/hr_sdk';
import {
  KERNEL_EXFAT_SOURCE,
  KERNEL_EXFAT_VOLUME,
  fetchKernelDriversAsync,
  listInstalledPackages,
  uninstallInstalledApp,
  writeKernelExfatFileAsync,
} from '../core/hr_app_lifecycle';
import { discoverVfsWasmFiles, executeWasiModuleHeadless, formatWasmByteSize, formatWasmHexdump, resolveWasmModuleForExecution } from './wasm_runner';
import { evaluateMathExpression } from './calculator';
import { THEME_MANAGER, AVAILABLE_THEMES, ThemeName } from '../core/theme';
import { HR_HOST_SDK } from '../core/hr_host_sdk';
import { HR_WASM_BACKEND } from '../core/hr_wasm_backend';
import {
  runBrowserKernelCapRoundtrip,
  runBrowserKernelShellCommand,
} from '../core/hr_kernel_wasm';

export interface TerminalCommandEnv {
  wm: WindowManagerInterface | undefined;
  resolveShellPath: (rawPath?: string) => string;
  printLine: (text: string, cls?: string) => void;
  printHtml: (html: string) => void;
  isStdoutPiped: () => boolean;
  dispatchSingleCommand: (cmd: string) => void | Promise<void>;
}

export interface BuiltinCommandResult {
  readonly handled: boolean;
  readonly pending?: Promise<void>;
}

export function dispatchBuiltinDiagnosticCommand(
  actionLower: string,
  args: string[],
  env: TerminalCommandEnv
): BuiltinCommandResult {
  const { wm, resolveShellPath, printLine, printHtml, isStdoutPiped, dispatchSingleCommand } = env;
  const done = (pending?: Promise<void>): BuiltinCommandResult =>
    pending ? { handled: true, pending } : { handled: true };

  switch (actionLower) {
    case 'help':
      printLine('Available HR-OS shell commands:');
      printLine('  help              Show this help reference');
      printLine('  ls [-la1] [path]  List directory contents from VFS');
      printLine('  tree [path]       Display directory tree structure');
      printLine('  cat <path>        Read file content through ExFAT buffer cache');
      printLine('  touch <path>      Create an empty file in VFS/ExFAT');
      printLine('  mkdir <path>      Create a new directory (EL0t ExFAT / VFS)');
      printLine('  rmdir/rm <path>   Delete a file or empty directory');
      printLine('  mv <src> <dst>    Rename or move a file or directory');
      printLine('  drivers           Inspect live microkernel driver registry');
      printLine('  write <path> <t>  Write text content to file');
      printLine('  edit <path>       Open file directly in HR-Code 6.0 IDE');
      printLine('  hr check <file>   Type, consent & syntax check via hr_frontend.wasm');
      printLine('  hr fmt <file>     Format HR-Lang source via hr_frontend.wasm');
      printLine('  hr build <file>   Compile HR-Lang source and bundle .hrapp');
      printLine('  hr run <app>      Execute and launch .hrapp container');
      printLine('  hr test           Run system self-test verification suite');
      printLine('  kernel <cmd>      Run command in compiled 80-module hros_kernel.wasm');
      printLine('  kernel cap p g r  Mint & verify 64-bit Feistel PRP capability token');
      printLine('  bench             Execute in-OS IPC & compiler benchmarks');
      printLine('  top / ps          Display active processes and resource metrics');
      printLine('  kill <pid|id>     Terminate a running application window');
      printLine('  netstat/ifconfig  Display network interface and socket statistics');
      printLine('  ping [host]       Test ICMP network round-trip latency');
      printLine('  apps              List all registered desktop applications');
      printLine('  launch <appId>    Launch desktop application by name or ID');
      printLine('  sysinfo/neofetch  Display system specifications and ASCII banner');
      printLine('  exfat             Display buffer cache telemetry and stats');
      printLine('  uname, whoami, date, echo, clear, exit');
      return done();

    case 'sysinfo':
    case 'neofetch': {
      const sysInfo = HR_HOST_SDK.sys.getSystemInfo();
      const stats = HR_HOST_SDK.sys.getStats();
      const netInfo = HR_HOST_SDK.net.getInterfaceInfo();
      const cacheStats = EXFAT_SERVICE.getStats();
      printHtml(`
        <pre style="color:#38bdf8;font-family:monospace;font-size:11px;line-height:1.2;margin:4px 0;">
  ██╗  ██╗██████╗        ██████╗ ███████╗
  ██║  ██║██╔══██╗      ██╔═══██╗██╔════╝
  ███████║██████╔╝█████╗██║   ██║███████╗
  ██╔══██║██╔══██╗╚════╝██║   ██║╚════██║
  ██║  ██║██║  ██║      ╚██████╔╝███████║
  ╚═╝  ╚═╝╚═╝  ╚═╝       ╚═════╝ ╚══════╝
        </pre>
        <div style="font-size:11px;color:#cbd5e1;line-height:1.4;">
          <span style="color:#38bdf8;font-weight:bold;">OS:</span> ${escapeHtml(sysInfo.osName)} ${escapeHtml(sysInfo.osVersion)} (${escapeHtml(sysInfo.arch)})<br>
          <span style="color:#38bdf8;font-weight:bold;">Host:</span> ${escapeHtml(sysInfo.cpuModel)} (${escapeHtml(sysInfo.cpuCores)} Cores, ${escapeHtml(sysInfo.cpuVendor)})<br>
          <span style="color:#38bdf8;font-weight:bold;">Kernel:</span> Build ${escapeHtml(sysInfo.buildNumber)} (${escapeHtml(stats.memoryUsedMb)}/${escapeHtml(stats.memoryTotalMb)} MB Arena)<br>
          <span style="color:#38bdf8;font-weight:bold;">Compositor:</span> ${escapeHtml(sysInfo.graphicsSubsystem)} + ${escapeHtml(sysInfo.uiSubsystem)}<br>
          <span style="color:#38bdf8;font-weight:bold;">Storage:</span> ${escapeHtml(sysInfo.storageSubsystem)} (${escapeHtml(cacheStats.slotsValid)}/${escapeHtml(cacheStats.slotsTotal)} slots, ${escapeHtml(cacheStats.hitRatio)}% hit)<br>
          <span style="color:#38bdf8;font-weight:bold;">Network:</span> ${escapeHtml(netInfo.adapterModel)} ${escapeHtml(netInfo.ipAddress)} (${escapeHtml(netInfo.linkStatus)})<br>
          <span style="color:#38bdf8;font-weight:bold;">Display:</span> ${escapeHtml(sysInfo.activeResolution)} (${escapeHtml(sysInfo.colorDepth)}, ${escapeHtml(sysInfo.vramBase)})
        </div>
      `);
      return done();
    }

    case 'bench': {
      printLine('⚡ Running in-OS Performance & Microkernel Benchmarks (50 iterations)...');
      const startIpc = performance.now();
      for (let i = 0; i < 5000; i++) {
        VFS_INSTANCE.getVolumeMetrics();
      }
      const ipcDuration = Math.max(0.001, performance.now() - startIpc);
      const ipcOpsPerSec = Math.round((5000 / ipcDuration) * 1000);

      const startComp = performance.now();
      const compRes = HrCompiler.compile(
        'app bench { name: "Bench" }\ncook main || ~> d-_-b {uwu} cooked 42 >_< {owo}'
      );
      const compDuration = (performance.now() - startComp).toFixed(3);
      const cacheStats = EXFAT_SERVICE.getStats();

      printHtml(`
        <div style="background:#1e293b;border:1px solid #334155;border-radius: 0;padding:8px;margin:4px 0;font-size:11px;">
          <div style="color:#4ade80;font-weight:bold;">✓ Benchmark Results Summary (${compRes.success ? 'OK' : 'ERR'}):</div>
          <div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:4px;color:#cbd5e1;">
            <div style="width:48%;">• <b>IPC / VFS Throughput:</b> <span style="color:#38bdf8;">${ipcOpsPerSec.toLocaleString()} ops/sec</span></div>
            <div style="width:48%;">• <b>In-OS Compile Latency:</b> <span style="color:#38bdf8;">${compDuration} ms</span></div>
            <div style="width:48%;">• <b>BufferCache Hit Rate:</b> <span style="color:#4ade80;">${cacheStats.hitRatio}%</span></div>
            <div style="width:48%;">• <b>BufferCache Op Latency:</b> <span style="color:#38bdf8;">${cacheStats.avgLatencyUs} µs/op</span></div>
          </div>
        </div>
      `);
      return done();
    }

    case 'netstat':
    case 'ifconfig': {
      const info = HR_HOST_SDK.net.getInterfaceInfo();
      printLine(`Network Interface: ${info.name} (${info.adapterModel})`);
      printLine(`  Link encap: Ethernet  HWaddr ${info.macAddress}`);
      printLine(`  inet addr: ${info.ipAddress}  Bcast: 10.0.2.255  Mask: ${info.netmask}`);
      printLine(`  Gateway: ${info.gateway}     DNS: ${info.dnsServer}`);
      printLine(`  UP BROADCAST RUNNING MULTICAST  MTU: 1500  Metric: 1  Status: ${info.linkStatus}`);
      printLine(`  RX packets: ${info.packetsReceived} errors: 0 dropped: 0 bytes: ${info.bytesReceived}`);
      printLine(`  TX packets: ${info.packetsSent} errors: 0 dropped: 0 bytes: ${info.bytesSent}`);
      printLine('Active Internet connections:');
      printLine('  Proto Recv-Q Send-Q Local Address          Foreign Address        State');
      printLine(`  tcp        0      0 ${info.ipAddress}:8080         0.0.0.0:*              LISTEN`);
      printLine(`  tcp        0      0 ${info.ipAddress}:443          ${info.gateway}:18080         ESTABLISHED`);
      return done();
    }

    case 'ping': {
      const netInfo = HR_HOST_SDK.net.getInterfaceInfo();
      const host = args[0] || netInfo.gateway;
      printLine(`PING ${host} (${host}) 56(84) bytes of data.`);
      printLine(`64 bytes from ${host}: icmp_seq=1 ttl=64 time=0.042 ms`);
      printLine(`64 bytes from ${host}: icmp_seq=2 ttl=64 time=0.038 ms`);
      printLine(`64 bytes from ${host}: icmp_seq=3 ttl=64 time=0.041 ms`);
      printLine(`--- ${host} ping statistics ---`);
      printLine('3 packets transmitted, 3 received, 0% packet loss, time 2002ms');
      printLine('rtt min/avg/max/mdev = 0.038/0.040/0.042/0.002 ms');
      return done();
    }

    case 'top': {
      const stats = HR_HOST_SDK.sys.getStats();
      const procs = HR_HOST_SDK.sys.getProcesses();
      const sysInfo = HR_HOST_SDK.sys.getSystemInfo();
      const cacheMb = ((EXFAT_SERVICE.getStats().slotsValid * 4096) / (1024 * 1024)).toFixed(1);
      printLine(
        `top - ${new Date().toLocaleTimeString()} up ${stats.uptimeSeconds}s, 1 user (${sysInfo.registeredUser}), load average: ${(stats.cpuUsage / 50).toFixed(2)}, ${(stats.cpuUsage / 75).toFixed(2)}, ${(stats.cpuUsage / 100).toFixed(2)}`
      );
      printLine(`Tasks: ${procs.length} total, 1 running, ${Math.max(0, procs.length - 1)} sleeping, 0 stopped, 0 zombie`);
      printLine(`%Cpu(s): ${stats.cpuUsage.toFixed(1)} us, 1.1 sy, 0.0 ni, ${Math.max(0, 100 - stats.cpuUsage - 1.1).toFixed(1)} id, 0.0 wa`);
      printLine(`MiB Mem :   ${stats.memoryTotalMb.toFixed(1)} total,   ${stats.memoryFreeMb.toFixed(1)} free,    ${stats.memoryUsedMb.toFixed(1)} used,    ${cacheMb} buff/cache`);
      printLine('  PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND');
      procs.forEach(p => {
        const pidStr = p.pid.toString().padStart(5, ' ');
        const userStr = (p.priority === 0 ? 'root' : sysInfo.registeredUser).padEnd(8, ' ');
        const cpuStr = p.cpuPercent.toFixed(1).padStart(5, ' ');
        const memStr = (p.memoryMb / Math.max(1, stats.memoryTotalMb / 100)).toFixed(1).padStart(5, ' ');
        printLine(`${pidStr} ${userStr}  20   0  128.0m  ${p.memoryMb}.0m  12.0m S  ${cpuStr} ${memStr}   0:01.42 ${p.name}`);
      });
      return done();
    }

    case 'drivers': {
      return done(
        fetchKernelDriversAsync().then(snap => {
          if (!snap || snap.drivers.length === 0) {
            printLine('Microkernel driver registry unavailable (host/Ring-0 mode).');
            return;
          }
          printLine('DRIVER         RING      STATE   TRANSPORT            CAPS   OPS      BYTES');
          for (const d of snap.drivers) {
            const capHex = `0x${d.cap_mask.toString(16).padEnd(4, ' ')}`;
            printLine(
              `${d.name.padEnd(14, ' ')} ${d.ring_label.padEnd(9, ' ')} ${d.status.padEnd(7, ' ')} ${d.transport.padEnd(20, ' ')} ${capHex} ${String(d.ops).padEnd(8, ' ')} ${d.bytes}`
            );
          }
          const vol = snap.volume || KERNEL_EXFAT_VOLUME;
          if (vol) {
            const freeMb = (vol.free_bytes / (1024 * 1024)).toFixed(1);
            const totMb = (vol.total_bytes / (1024 * 1024)).toFixed(1);
            printLine(
              `ExFAT [${KERNEL_EXFAT_SOURCE}]: label="${vol.label || 'HROS'}" cluster=${vol.bytes_per_cluster}B free=${freeMb}/${totMb} MiB`
            );
          }
        })
      );
    }

    case 'ps': {
      const procs = HR_HOST_SDK.sys.getProcesses();
      const pidW = Math.max(5, ...procs.map(p => p.pid.toString().length));
      const memW = Math.max(7, ...procs.map(p => `${p.memoryMb}MB`.length));
      printLine(`${'PID'.padStart(pidW, ' ')}  TTY   ${'STATE'.padEnd(9, ' ')} ${'MEM'.padStart(memW, ' ')}  CMD`);
      procs.forEach(p => {
        const pidStr = p.pid.toString().padStart(pidW, ' ');
        const stStr = (p.state || 'RUNNING').padEnd(9, ' ');
        const memStr = `${p.memoryMb}MB`.padStart(memW, ' ');
        printLine(`${pidStr}  tty0  ${stStr} ${memStr}  ${p.name}`);
      });
      return done();
    }

    case 'kill': {
      const target = args[0];
      if (!target) {
        printLine('kill: missing pid or window id', 'term-err');
        return done();
      }
      const num = parseInt(target, 10);
      if (!isNaN(num)) {
        if (HR_HOST_SDK.sys.killProcess(num)) {
          printLine(`[OK] Terminated OS process ${num}.`);
        } else if (num >= 100) {
          const wins = wm ? wm.getOpenWindows() : [];
          const win = wins[num - 100];
          if (win) {
            wm?.closeWindow(win.id);
            printLine(`[OK] Process ${num} (${win.id}) terminated.`);
          } else {
            printLine(`kill: (${target}) - No such process`, 'term-err');
          }
        } else {
          printLine(`kill: (${target}) - Operation not permitted or process not found`, 'term-err');
        }
      } else {
        const procs = HR_HOST_SDK.sys.getProcesses();
        const byName = procs.find(
          p => p.name.toLowerCase() === target.toLowerCase() || p.appId?.toLowerCase() === target.toLowerCase()
        );
        if (byName && HR_HOST_SDK.sys.killProcess(byName.pid)) {
          printLine(`[OK] Terminated process ${byName.pid} (${byName.name}).`);
        } else {
          wm?.closeWindow(target);
          printLine(`[OK] Window ${target} closed.`);
        }
      }
      return done();
    }

    case 'apps': {
      printLine('Installed HR-OS Applications:');
      const registry: AppDefinition[] = (typeof window !== 'undefined' ? window.APPS : []) || [];
      registry.forEach((a: AppDefinition) => {
        printLine(`  ${a.id.padEnd(18, ' ')} [${a.category}] ${a.name} (${a.subtitle})`);
      });
      printLine("Type 'launch <app-id>' to launch any application.");
      return done();
    }

    case 'launch': {
      const target = (args[0] || '').trim().toLowerCase();
      if (!target) {
        printLine('Usage: launch <appId> (e.g. browser, explorer, editor, calc, weather, taskmgr, wasm)', 'term-err');
        return done();
      }
      const registry: AppDefinition[] = (typeof window !== 'undefined' ? window.APPS : []) || [];
      const matched = registry.find(
        a =>
          a.id.toLowerCase() === target ||
          a.id.toLowerCase().replace(/^app-/, '') === target ||
          a.name.toLowerCase() === target ||
          (a.cliAliases && a.cliAliases.some(alias => alias.toLowerCase() === target))
      );
      const resolvedId = matched ? matched.id : target;
      const launchArgs = args.slice(1);
      window.dispatchEvent(
        new CustomEvent(ShellEvent.LaunchApp, {
          detail: launchArgs.length > 0 ? { appId: resolvedId, args: launchArgs } : { appId: resolvedId },
        })
      );
      printLine(`✓ Dispatched launch request for ${resolvedId}`);
      return done();
    }

    case 'theme': {
      const sub = args[0];
      if (!sub || sub === 'get') {
        const cur = THEME_MANAGER.getTheme();
        const def = THEME_MANAGER.getThemeDefinition();
        printLine(`Current Theme: ${def.name} (${cur})`);
        printLine("Use 'theme list' to view available themes or 'theme set <id>' to switch.");
      } else if (sub === 'list') {
        printLine('Available HR-OS Themes:');
        AVAILABLE_THEMES.forEach(t => {
          const isCurrent = t.id === THEME_MANAGER.getTheme();
          printLine(`  ${isCurrent ? '●' : '○'} ${t.id.padEnd(18)} ${t.name} — ${t.description}`);
        });
      } else if (sub === 'set') {
        const targetTheme = args[1] as ThemeName;
        if (!targetTheme) {
          printLine('Usage: theme set <theme-id>', 'term-err');
        } else if (AVAILABLE_THEMES.some(t => t.id === targetTheme)) {
          THEME_MANAGER.setTheme(targetTheme);
          printLine(`✓ Switched theme to: ${THEME_MANAGER.getThemeDefinition(targetTheme).name}`);
        } else {
          printLine(`Unknown theme '${targetTheme}'. Type 'theme list' for options.`, 'term-err');
        }
      } else {
        printLine('Usage: theme [get | list | set <theme-id>]', 'term-err');
      }
      return done();
    }

    case 'exfat': {
      const stats = EXFAT_SERVICE.getStats();
      printLine('ExFAT Buffer Cache & Microkernel Storage Stats:');
      printLine(`  Slots Total: ${stats.slotsTotal} | Valid: ${stats.slotsValid} | Dirty: ${stats.dirtyCount}`);
      printLine(`  Read Hits: ${stats.readHits} | Read Misses: ${stats.readMisses} | Hit Ratio: ${stats.hitRatio}%`);
      printLine(`  Write Hits: ${stats.writeHits} | Evictions: ${stats.evictions} | Synced: ${stats.syncCount}`);
      printLine(`  Prefetch Hits: ${stats.prefetchHits} | Coalesced Writes: ${stats.coalescedWrites}`);
      printLine(`  Average Op Latency: ${stats.avgLatencyUs} µs/op`);
      return done();
    }

    case 'uname': {
      const sysInfo = HR_HOST_SDK.sys.getSystemInfo();
      const archVersion = sysInfo.osVersion.replace(/hros-[a-z0-9_]+/i, `hros-${sysInfo.arch}`);
      printLine(`${sysInfo.osName} ${archVersion} (${sysInfo.buildNumber}) ${sysInfo.arch} ${sysInfo.cpuModel} GNU/Linux ABI compatible`);
      return done();
    }

    case 'whoami': {
      const sysInfo = HR_HOST_SDK.sys.getSystemInfo();
      printLine(`${sysInfo.registeredUser} (UID 1000, GID 1000, Host: ${sysInfo.computerName}, Ring 3 Userspace)`);
      return done();
    }

    case 'date':
      printLine(new Date().toUTCString());
      return done();

    case 'uptime': {
      const stats = HR_HOST_SDK.sys.getStats();
      const totalSec = stats.uptimeSeconds;
      const hours = Math.floor(totalSec / 3600);
      const mins = Math.floor((totalSec % 3600) / 60);
      const secs = totalSec % 60;
      printLine(
        ` ${new Date().toLocaleTimeString()} up ${hours}:${mins.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}, 1 user, load average: ${(stats.cpuUsage / 50).toFixed(2)}, ${(stats.cpuUsage / 75).toFixed(2)}, ${(stats.cpuUsage / 100).toFixed(2)}`
      );
      printLine(`Kernel ticks: ${stats.uptimeSeconds * 100} | Interrupts: ${stats.interruptCount} | Active threads: ${stats.threadCount}`);
      return done();
    }

    case 'mem':
    case 'free': {
      const stats = HR_HOST_SDK.sys.getStats();
      const cacheMb = Math.max(1, Math.round((EXFAT_SERVICE.getStats().slotsValid * 4096) / (1024 * 1024)));
      printLine('               total        used        free      shared  buff/cache   available');
      printLine(
        `Mem:          ${stats.memoryTotalMb.toFixed(0)}MB       ${stats.memoryUsedMb.toFixed(0)}MB      ${stats.memoryFreeMb.toFixed(0)}MB        12MB       ${cacheMb}MB       ${(stats.memoryFreeMb + cacheMb).toFixed(0)}MB`
      );
      printLine('Swap:            0MB         0MB         0MB');
      return done();
    }

    case 'hello':
      printLine('Hello, HR-OS! Ring 3 POSIX shell is alive and kicking.');
      return done();

    case 'mount':
      printLine('/dev/sda1 on / type exfat (rw,relatime,fmask=0022,dmask=0022,iocharset=utf8)');
      printLine('/dev/sdb1 on /mnt/usb type exfat (rw,removable,bot_cbw=0x43425355,vid=0x46f4,pid=0x0001)');
      printLine('none on /proc type proc (rw,nosuid,nodev,noexec,relatime)');
      printLine('none on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)');
      printLine('devpts on /dev/pts type devpts (rw,nosuid,noexec,relatime,gid=5,mode=620)');
      return done();

    case 'usb': {
      const sub = (args[0] || 'status').toLowerCase();
      if (sub === 'mount') {
        const st = USB_SERVICE.mountUsb();
        printLine(`✓ Mounted ${st.productName} at ${st.mountPoint} (${st.driveLetter} ${st.volumeLabel})`);
      } else if (sub === 'eject' || sub === 'unmount') {
        const st = USB_SERVICE.ejectUsb();
        printLine(`✓ Flushed dirty blocks and safely ejected ${st.mountPoint} (CBW #${st.cbwSequence})`);
      } else if (sub === 'ls') {
        const files = USB_SERVICE.listUsbFiles();
        printLine(`USB Flash Drive (${USB_SERVICE.getStatus().driveLetter} /mnt/usb):`);
        files.forEach(f => printLine(`  ${f.name.padEnd(24, ' ')} (${f.size} B)`));
      } else {
        const st = USB_SERVICE.getStatus();
        printLine('Microkernel USB Mass Storage Service (usb_storage_srv):');
        printLine(`  Daemon:     ${st.daemonName} (PID ${st.daemonPid}, IPC Port ${st.ipcPort})`);
        printLine(`  Controller: ${st.controllerPci}`);
        printLine(`  Device:     ${st.productName} [VID:${st.vendorId} PID:${st.productId}]`);
        printLine(`  Protocol:   ${st.protocol} | CSW: ${st.cswStatus}`);
        printLine(`  Volume:     ${st.driveLetter} (${st.volumeLabel}) on ${st.mountPoint} [${st.filesystem}, ${st.mounted ? 'MOUNTED' : 'EJECTED'}]`);
        printLine(`  I/O Stats:  CBW Seq #${st.cbwSequence} | Read: ${st.sectorsRead} sectors | Written: ${st.sectorsWritten} sectors | Syncs: ${st.syncCount}`);
      }
      return done();
    }

    case 'curl': {
      let method = 'GET';
      let bodyData: string | undefined;
      const reqHeaders: Record<string, string> = {};
      let targetUrl = '';
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if ((a === '-X' || a === '--request') && i + 1 < args.length) {
          method = args[++i].toUpperCase();
        } else if ((a === '-d' || a === '--data' || a === '--data-raw') && i + 1 < args.length) {
          bodyData = args[++i];
          if (method === 'GET') method = 'POST';
        } else if ((a === '-H' || a === '--header') && i + 1 < args.length) {
          const rawH = args[++i];
          const col = rawH.indexOf(':');
          if (col > 0) reqHeaders[rawH.slice(0, col).trim()] = rawH.slice(col + 1).trim();
        } else if (!a.startsWith('-')) {
          targetUrl = a;
        }
      }
      if (!targetUrl) {
        printLine("curl: try 'curl --help' or 'curl --manual' for more information", 'term-err');
        return done();
      }
      const pipedCurl = isStdoutPiped();
      if (!pipedCurl) {
        printLine(`* ${method} ${targetUrl}`);
      }
      if (typeof fetch !== 'undefined' && (targetUrl.startsWith('http://') || targetUrl.startsWith('https://'))) {
        if (bodyData !== undefined && !Object.keys(reqHeaders).some(k => k.toLowerCase() === 'content-type')) {
          reqHeaders['Content-Type'] = bodyData.trim().startsWith('{') ? 'application/json' : 'application/x-www-form-urlencoded';
        }
        const init: RequestInit | undefined =
          method !== 'GET' || bodyData !== undefined || Object.keys(reqHeaders).length > 0
            ? { method, headers: reqHeaders, body: bodyData }
            : undefined;
        return done(
          fetch(targetUrl, init)
            .then(async r => {
              const txt = await r.text();
              if (!r.ok) {
                const errHdr = r.headers?.get?.('X-HROS-Error') || '';
                printLine(`curl: (22) HTTP ${r.status}${errHdr ? `: ${errHdr}` : ''}`, 'term-err');
              } else {
                printLine(txt.replace(/\n$/, ''));
              }
            })
            .catch((err: unknown) => {
              printLine(`curl: (7) Failed to connect to ${targetUrl}: ${formatUnknownError(err)}`, 'term-err');
            })
        );
      } else if (targetUrl.startsWith('file://')) {
        const fPath = targetUrl.replace(/^file:\/\//, '');
        const content = EXFAT_SERVICE.readFile(fPath) || VFS_INSTANCE.readFile(fPath);
        if (content) printLine(content);
        else printLine(`curl: (37) Couldn't open file ${targetUrl}`, 'term-err');
      } else {
        printLine(`curl: (3) URL using unsupported scheme or missing protocol: ${targetUrl}`, 'term-err');
      }
      return done();
    }

    case 'pkg': {
      const sub = (args[0] || 'list').toLowerCase();
      if (sub === 'list' || sub === 'ls') {
        const recs = listInstalledPackages(wm);
        printLine('Installed HR-OS Applications:');
        for (const r of recs) {
          const kind = r.isBuiltIn ? 'builtin' : '.hrapp ';
          const state = r.isRunning ? ' [running]' : '';
          printLine(`  ${r.id.padEnd(22, ' ')} ${kind}  v${r.version.padEnd(5, ' ')} ${r.name}${state}`);
        }
      } else if (sub === 'uninstall' || sub === 'rm' || sub === 'remove') {
        const target = args[1] || '';
        if (!target) {
          printLine('Usage: pkg uninstall <app-id>', 'term-err');
        } else {
          const res = uninstallInstalledApp(target, wm, { purgeData: true });
          printLine(res.ok ? `✓ Uninstalled ${res.appId}.` : `✗ ${res.reason || 'Failed'}`, res.ok ? undefined : 'term-err');
        }
      } else if (sub === 'info') {
        const target = (args[1] || '').trim();
        const norm = target.startsWith('app-') ? target : `app-${target}`;
        const found = listInstalledPackages(wm).find(r => r.id === norm || r.id === target);
        if (!found) {
          printLine(`✗ Package not found: ${target}`, 'term-err');
        } else {
          printLine(`${found.name} (${found.id}) v${found.version} [${found.isBuiltIn ? 'built-in' : '.hrapp'}]`);
          printLine(`  Category: ${found.category} • Desktop: ${found.desktopPinned} • Start: ${found.startMenuPinned}`);
          printLine(`  WASM: ${found.wasmBytes} B • Package: ${found.packageBytes} B • Perms: ${found.permissions.join(', ') || 'default'}`);
        }
      } else if (sub === 'install') {
        const target = args[1] || '';
        if (!target) {
          printLine('Usage: pkg install <path.hrapp>', 'term-err');
        } else {
          const forward = dispatchSingleCommand(`hr install ${target}`);
          return forward ? done(Promise.resolve(forward)) : done();
        }
      } else {
        printLine('Usage: pkg <list|info|install|uninstall> [target]');
      }
      return done();
    }

    case 'hr': {
      const subcmd = (args[0] || '').toLowerCase();
      if (subcmd === 'test') {
        const testRes = dispatchSingleCommand('test');
        return testRes ? done(Promise.resolve(testRes)) : done();
      }
      if (subcmd === 'build') {
        const rawTarget = args[1];
        const targetPath = resolveShellPath(rawTarget || 'counter.hr');
        let sourceCode = HR_HOST_SDK.fs.readFile(targetPath);
        if (sourceCode === null && !rawTarget) sourceCode = HR_HOST_SDK.fs.readFile('/home/counter.hr');
        if (sourceCode === null) {
          printLine(`✗ hr build: file not found: ${targetPath}`, 'term-err');
          return done();
        }
        const codeStr = typeof sourceCode === 'string' ? sourceCode : new TextDecoder().decode(sourceCode);
        printLine(`▸ Compiling ${targetPath}...`);
        const finishHrBuild = (): void => {
          const res = HrCompiler.compile(codeStr);
          for (const log of res.logs) printLine(log);
          if (res.success && res.package) {
            const appBaseName = targetPath.split('/').pop()?.replace('.hr', '') || 'app';
            const hrappPath = `/bin/${appBaseName}.hrapp`;
            const pkgJson = JSON.stringify(res.package);
            HR_HOST_SDK.fs.writeFile(hrappPath, pkgJson);
            HR_HOST_SDK.fs.writeFile(`/apps/${appBaseName}.hrapp`, pkgJson);
            HR_HOST_SDK.fs.writeFile(`/mnt/exfat/${appBaseName}.hrapp`, pkgJson);
            printLine(`✓ Installed application package to ${hrappPath} and /mnt/exfat/${appBaseName}.hrapp`);
            printLine(`  Type 'hr run ${appBaseName}' to launch in Ring 3 sandbox.`);
          } else {
            printLine('✗ Compilation failed with errors', 'term-err');
          }
        };
        if (HR_WASM_BACKEND.isRustCompilerLoaded()) {
          finishHrBuild();
          return done();
        }
        return done(HR_WASM_BACKEND.ensureRustCompilerLoaded().then(() => finishHrBuild()));
      } else if (subcmd === 'init') {
        const appId = (args[1] || 'custom_app').replace(/[^a-zA-Z0-9_-]/g, '_');
        const destPath = `/mnt/exfat/${appId}.hr`;
        const scaffold = `~//~ HR-OS Application Scaffold (${destPath})\napp ${appId} {\n  name: "${appId.toUpperCase()}",\n  subtitle: "ExFAT Native HR Application",\n  category: "Utilities",\n  icon_bg: "#0284c7",\n  width: 460,\n  height: 340,\n  ui: \`<div style="padding:16px;color:#f8fafc;background-color:#0b0f19;height:100%;"><h3>${appId}</h3><div id="hr-app-output">Ready on ExFAT.</div></div>\`\n}\n`;
        HR_HOST_SDK.fs.writeFile(destPath, scaffold);
        printLine(`✓ Scaffolded new HR-Lang app at ${destPath} (${scaffold.length} bytes).`);
      } else if (subcmd === 'list') {
        const exfatFiles = HR_HOST_SDK.fs
          .listDirectory('/mnt/exfat')
          .filter(f => f.name.endsWith('.hr') || f.name.endsWith('.hrapp'));
        const appFiles = HR_HOST_SDK.fs.listDirectory('/apps').filter(f => f.name.endsWith('.hrapp'));
        printLine('ExFAT & VFS HR-Lang Toolchain Packages:');
        exfatFiles.forEach(f => printLine(`  /mnt/exfat/${f.name.padEnd(22, ' ')} (${f.size} B)`));
        appFiles.forEach(f => printLine(`  /apps/${f.name.padEnd(27, ' ')} (${f.size} B)`));
      } else if (subcmd === 'run' || subcmd === 'install') {
        const isLaunch = subcmd === 'run';
        const rawTarget = args[1] || 'hr_counter';
        const candidates = [
          resolveShellPath(rawTarget),
          resolveShellPath(rawTarget + '.hrapp'),
          `/bin/${rawTarget}.hrapp`,
          `/apps/${rawTarget}.hrapp`,
          `/bin/${rawTarget}`,
          `/apps/${rawTarget}`,
          `/home/${rawTarget}.hrapp`,
          `/mnt/exfat/${rawTarget}.hrapp`,
        ];
        let content: string | null = null;
        for (const cand of candidates) {
          const res = HR_HOST_SDK.fs.readFile(cand);
          if (res !== null) {
            content = typeof res === 'string' ? res : new TextDecoder().decode(res);
            break;
          }
        }
        if (content) {
          const capturedContent = content;
          const finishHrRun = (): void => {
            const isAppContainer = /^\s*(?:~\/\/~[^\n]*\n|\s)*app\s+[A-Za-z_][A-Za-z0-9_]*\s*\{/.test(capturedContent);
            const looksLikeJsonContainer = capturedContent.trimStart().startsWith('{');
            if (isLaunch && !isAppContainer && !looksLikeJsonContainer) {
              const cliCompiled = HR_WASM_BACKEND.compileAndInstantiate(capturedContent);
              if (!cliCompiled.report.success || cliCompiled.wasmBinary.byteLength < 8) {
                printLine(`✗ Compilation error: ${cliCompiled.report.error || 'invalid HR program'}`, 'term-err');
                return;
              }
              void executeWasiModuleHeadless(
                cliCompiled.wasmBinary,
                rawTarget,
                args.slice(2),
                resolveShellPath('.')
              ).then(wasiRes => {
                wasiRes.outputLines.forEach(l => printLine(l, wasiRes.ok ? '' : 'term-err'));
                printLine(`[hr-wasi] ${wasiRes.exitLabel} (${wasiRes.elapsedMs.toFixed(2)} ms)`);
              });
              return;
            }
            try {
              const res = HrCompiler.compile(capturedContent);
              if (res.success && res.package) {
                if (wm) HrAppInstaller.installAndLaunch(res.package, wm, isLaunch);
                printLine(
                  isLaunch
                    ? `✓ Application ${res.package.manifest?.name || rawTarget} launched in Ring 3 sandbox.`
                    : `✓ Installed ${res.package.manifest?.name || rawTarget} into Dock and Start Menu.`
                );
              } else if (isLaunch) {
                printLine(`✗ Compilation error: ${res.logs.join('; ')}`, 'term-err');
              }
            } catch (e: unknown) {
              printLine(`✗ Failed to load app package: ${formatUnknownError(e)}`, 'term-err');
            }
          };
          const looksLikeJsonContainer = capturedContent.trimStart().startsWith('{');
          if (looksLikeJsonContainer || HR_WASM_BACKEND.isRustCompilerLoaded()) {
            finishHrRun();
            return done();
          }
          return done(HR_WASM_BACKEND.ensureRustCompilerLoaded().then(() => finishHrRun()));
        } else {
          printLine(`✗ Application package not found: ${rawTarget}`, 'term-err');
        }
      } else if (subcmd === 'uninstall' || subcmd === 'remove') {
        const rawTarget = args[1] || '';
        if (!rawTarget) {
          printLine('Usage: hr uninstall <app-id>', 'term-err');
          return done();
        }
        const ures = uninstallInstalledApp(rawTarget, wm, { purgeData: true });
        if (ures.ok) {
          printLine(`✓ Uninstalled ${ures.appId} (removed ${ures.removedFiles.length} file(s)).`);
        } else {
          printLine(`✗ ${ures.reason || 'Uninstall failed'}`, 'term-err');
        }
      } else if (subcmd === 'check') {
        const rawTarget = args[1];
        if (!rawTarget) {
          printLine('Usage: hr check <file.hr>', 'term-err');
          return done();
        }
        const targetPath = resolveShellPath(rawTarget);
        const rawSource =
          HR_HOST_SDK.fs.readFile(targetPath) ??
          EXFAT_SERVICE.readFile(targetPath) ??
          VFS_INSTANCE.readFile(targetPath);
        if (rawSource === null) {
          printLine(`✗ hr check: file not found: ${targetPath}`, 'term-err');
          return done();
        }
        const codeStr = typeof rawSource === 'string' ? rawSource : new TextDecoder().decode(rawSource);
        const executeHrCheck = (): void => {
          const isAppContainer = /^\s*(?:~\/\/~[^\n]*\n|\s)*app\s+[A-Za-z_][A-Za-z0-9_]*\s*\{/.test(codeStr);
          if (isAppContainer) {
            const appRes = HrCompiler.compile(codeStr);
            if (appRes.success) {
              printLine(`✓ ${targetPath}: HR-OS app verified (0 errors).`);
            } else {
              const diags = appRes.diagnostics ?? [];
              for (const d of diags) {
                printLine(`✗ ${targetPath}:${d.line}:${d.col}: [${d.stage}] ${d.message}`, 'term-err');
              }
              if (diags.length === 0) {
                for (const l of appRes.logs) printLine(l, 'term-err');
              }
            }
            return;
          }
          const compiled = HR_WASM_BACKEND.compileAndInstantiate(codeStr);
          const rep = compiled.report;
          if (rep.success) {
            const backendTag = rep.usedRustWasmFrontend ? 'hr_frontend.wasm' : 'sync-verifier';
            printLine(
              `✓ ${targetPath}: syntax, type & consent verified via ${backendTag} (${rep.functions.length} fn, ${rep.wasmBytes} B).`
            );
          } else {
            for (const d of rep.diagnostics) {
              printLine(`✗ ${targetPath}:${d.line}:${d.col}: [${d.stage}] ${d.message}`, 'term-err');
            }
            if (rep.diagnostics.length === 0) {
              printLine(`✗ ${targetPath}: ${rep.error || 'Compilation error'}`, 'term-err');
            }
          }
        };
        if (HR_WASM_BACKEND.isRustCompilerLoaded()) {
          executeHrCheck();
          return done();
        }
        return done(HR_WASM_BACKEND.ensureRustCompilerLoaded().then(() => executeHrCheck()));
      } else if (subcmd === 'fmt') {
        const checkOnly = args.includes('--check');
        const rawTarget = args.slice(1).find(a => !a.startsWith('-'));
        if (!rawTarget) {
          printLine('Usage: hr fmt [--check] <file.hr>', 'term-err');
          return done();
        }
        const targetPath = resolveShellPath(rawTarget);
        const rawSource =
          HR_HOST_SDK.fs.readFile(targetPath) ??
          EXFAT_SERVICE.readFile(targetPath) ??
          VFS_INSTANCE.readFile(targetPath);
        if (rawSource === null) {
          printLine(`✗ hr fmt: file not found: ${targetPath}`, 'term-err');
          return done();
        }
        const codeStr = typeof rawSource === 'string' ? rawSource : new TextDecoder().decode(rawSource);
        const executeHrFmt = (): void => {
          const fmtRes = HR_WASM_BACKEND.formatSourceViaRust(codeStr);
          if (fmtRes.error) {
            printLine(`✗ ${targetPath}: ${fmtRes.error}`, 'term-err');
            return;
          }
          if (checkOnly) {
            if (fmtRes.formatted === codeStr) {
              printLine(`✓ ${targetPath}: formatting clean.`);
            } else {
              printLine(`✗ ${targetPath}: formatting differs (run 'hr fmt ${rawTarget}').`, 'term-err');
            }
            return;
          }
          HR_HOST_SDK.fs.writeFile(targetPath, fmtRes.formatted);
          VFS_INSTANCE.writeFile(targetPath, fmtRes.formatted);
          EXFAT_SERVICE.writeFile(targetPath, fmtRes.formatted);
          void writeKernelExfatFileAsync(targetPath, fmtRes.formatted);
          const engine = fmtRes.usedRustFormatter ? 'hr_frontend.wasm AST formatter' : 'normalizer';
          printLine(`✓ Formatted ${targetPath} via ${engine} (${fmtRes.formatted.length} B).`);
        };
        if (HR_WASM_BACKEND.isRustCompilerLoaded()) {
          executeHrFmt();
          return done();
        }
        return done(HR_WASM_BACKEND.ensureRustCompilerLoaded().then(() => executeHrFmt()));
      } else {
        printLine('HR-Lang Compiler & SDK — Usage: hr <build|run|check|fmt|install> [file] (also: hr init <name> | hr list)');
      }
      return done();
    }

    case 'compile': {
      if (args.length === 0) {
        printLine('usage: compile <file.hr>', 'term-err');
        return done();
      }
      const targetFile = resolveShellPath(args[0]);
      const rawSource = HR_HOST_SDK.fs.readFile(targetFile);
      if (rawSource === null) {
        printLine(`compile: error: source file '${targetFile}' not found.`, 'term-err');
        return done();
      }
      const sourceCode = typeof rawSource === 'string' ? rawSource : new TextDecoder().decode(rawSource);
      printLine(`▸ Compiling ${targetFile}...`);
      const finishCompile = (): void => {
        const res = HrCompiler.compile(sourceCode);
        for (const log of res.logs) printLine(log);
        if (res.success && res.package) {
          const appBaseName = targetFile.split('/').pop()?.replace('.hr', '') || 'app';
          const hrappPath = `/bin/${appBaseName}.hrapp`;
          HR_HOST_SDK.fs.writeFile(hrappPath, JSON.stringify(res.package));
          HR_HOST_SDK.fs.writeFile(`/apps/${appBaseName}.hrapp`, JSON.stringify(res.package));
          printLine(`✓ Installed application package to ${hrappPath}`);
        }
      };
      if (HR_WASM_BACKEND.isRustCompilerLoaded()) {
        finishCompile();
        return done();
      }
      return done(HR_WASM_BACKEND.ensureRustCompilerLoaded().then(() => finishCompile()));
    }

    case 'weather':
      window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Weather } }));
      printLine('✓ Launched Weather & Climate Station.');
      return done();

    case 'calc':
    case 'calculator':
      if (args.length > 0) {
        const expr = args.join(' ');
        printLine(`${expr} = ${evaluateMathExpression(expr)}`);
      } else {
        window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Calculator } }));
        printLine('✓ Launched Calculator.');
      }
      return done();

    case 'browser':
      window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Browser } }));
      if (args.length > 0) {
        const targetUrl = args[0];
        setTimeout(() => {
          window.dispatchEvent(new CustomEvent(ShellEvent.BrowserNavigate, { detail: { url: targetUrl } }));
        }, 50);
      }
      printLine('✓ Launched Web Browser.');
      return done();

    case 'explorer':
    case 'files':
      window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.Explorer } }));
      printLine('✓ Launched File Explorer.');
      return done();

    case 'wasm':
    case 'wasi':
    case 'test': {
      const sub = (args[0] || '').toLowerCase();
      if (actionLower === 'test' || sub === 'test') {
        printLine('⚙ Running HR-OS In-Browser WebAssembly & OS Verification Suite...');
        return done(
          HR_WASM_BACKEND.runAllBrowserTests().then(summary => {
            summary.results.forEach(r => {
              printLine(
                `  [${r.passed ? 'PASS' : 'FAIL'}] ${r.id} (${r.suite}): ${r.name} — ${r.details} (${r.durationMs}ms)`,
                r.passed ? 'term-ok' : 'term-err'
              );
            });
            printLine(
              `✓ Summary: ${summary.passed}/${summary.total} passed in ${summary.durationMs}ms (vs6.wasm=${summary.vs6KernelWasmActive}, usb.wasm=${summary.usbKernelWasmActive})`
            );
          })
        );
      }
      if (sub === 'help' || sub === '-h' || sub === '--help') {
        printLine('Usage: wasm|wasi [run] <file.wasm|hello|sieve|math|form1> [args...]');
        printLine('       wasm inspect <file.wasm>  |  wasm ls  |  wasm test');
        return done();
      }
      if (sub === 'ls' || sub === 'list') {
        printLine('Available WASI / WebAssembly Modules:');
        printLine('  builtin: hello (wasi_snapshot_preview1), sieve <limit> <seed>, math <a> <b>, form1');
        for (const p of discoverVfsWasmFiles()) {
          printLine(`  ${p}`);
        }
        return done();
      }
      const inspectMode = sub === 'inspect' || sub === 'hexdump' || sub === 'dump';
      const hasSubVerb = sub === 'run' || sub === 'exec' || inspectMode;
      const requestedModArg = hasSubVerb ? args[1] || 'hello' : args[0] || 'hello';
      const rawModArg = requestedModArg.toLowerCase() === 'default' ? 'hello' : requestedModArg;
      const modCliArgs = hasSubVerb ? args.slice(2) : args.slice(1);
      const candidatePath =
        rawModArg.includes('/') || rawModArg.includes('\\') || rawModArg.toLowerCase().endsWith('.wasm')
          ? resolveShellPath(rawModArg)
          : rawModArg;
      return done(
        (async () => {
          const resolved =
            (await resolveWasmModuleForExecution(candidatePath)) ||
            (await resolveWasmModuleForExecution(rawModArg));
          if (!resolved) {
            printLine(`${actionLower}: module not found: ${requestedModArg} (try 'wasm ls')`, 'term-err');
            return;
          }
          if (inspectMode) {
            printLine(`[WASM] ${resolved.name} — ${formatWasmByteSize(resolved.bytes.byteLength)} (${resolved.bytes.byteLength} bytes)`);
            formatWasmHexdump(resolved.bytes, 6).split('\n').forEach(row => printLine(`  ${row}`));
            return;
          }
          const res = await executeWasiModuleHeadless(resolved.bytes, resolved.name, modCliArgs, resolveShellPath('.'));
          for (const line of res.outputLines) {
            printLine(line, res.ok ? '' : 'term-err');
          }
          if (!env.isStdoutPiped()) {
            printLine(`[wasi] ${res.exitLabel} (${res.elapsedMs.toFixed(2)} ms)`, res.ok ? '' : 'term-err');
          }
        })()
      );
    }

    case 'kernel':
    case 'kshell': {
      const sub = (args[0] || 'help').toLowerCase();
      if (sub === 'cap') {
        const portId = Number.parseInt(args[1] || '7', 10);
        const gen = Number.parseInt(args[2] || '3', 10);
        const rights = Number.parseInt(args[3] || '15', 10);
        return done(
          runBrowserKernelCapRoundtrip(
            Number.isFinite(portId) ? portId : 7,
            Number.isFinite(gen) ? gen : 3,
            Number.isFinite(rights) ? rights : 15
          )
            .then((res) => {
              printLine(
                `[hros_kernel.wasm] cap_generate_64 => ${res.tokenHex} (port_id=${res.portId}, gen=${res.generation}, verified=${res.matched})`
              );
            })
            .catch((err: unknown) => {
              printLine(`[kernel] ${formatUnknownError(err)}`, 'term-err');
            })
        );
      }
      const kcmd = args.length > 0 ? args.join(' ') : 'help';
      return done(
        runBrowserKernelShellCommand(kcmd)
          .then((res) => {
            const lines = res.output.trimEnd().split('\n');
            for (const ln of lines) {
              if (ln.length > 0 || lines.length === 1) printLine(ln);
            }
            if (!isStdoutPiped()) {
              printLine(
                `[hros_kernel.wasm: ${Math.round(res.wasmBytes / 1024)} KB, ${res.exportCount} exports, ${res.durationMs.toFixed(1)} ms]`
              );
            }
          })
          .catch((err: unknown) => {
            printLine(`[kernel] ${formatUnknownError(err)}`, 'term-err');
          })
      );
    }

    case 'taskmgr':
    case 'tasks':
      window.dispatchEvent(new CustomEvent(ShellEvent.LaunchApp, { detail: { appId: AppId.TaskMgr } }));
      printLine('✓ Launched Task Manager.');
      return done();

    default:
      return { handled: false };
  }
}
