/**
 * HR-OS Task Manager Application
 * ===============================
 * Real-time process telemetry, CPU/Memory gauges, and process table.
 * Styled with HR-OS Cobalt Classic palette and live kernel telemetry
 * piped directly from HR_HOST_SDK with zero fallback mocks.
 */

import {
  AppDefinition,
  AppId,
  BOUND_DOM_ELEMENTS,
  StartMenuSlot,
  WINDOW_CLOSE_HOOKS,
  WINDOW_FOCUS_HOOKS,
  WindowManagerInterface,
  escapeHtml,
} from '../core/types';
import { applySolidSurface } from '../core/surface';
import { HR_HOST_SDK, HrProcessInfo } from '../core/hr_host_sdk';
import { EXFAT_SERVICE } from '../core/exfat_service';
import { SVG_ICONS } from '../ui/icons';

function formatShortUptime(sec: number): string {
  const days = Math.floor(sec / 86400);
  const hrs = Math.floor((sec % 86400) / 3600);
  const mins = Math.floor((sec % 3600) / 60);
  if (days > 0) return `${days}d ${hrs}h`;
  if (hrs > 0) return `${hrs}h ${mins}m`;
  return `${mins}m ${sec % 60}s`;
}

export function formatTaskMemoryMb(mb: number): string {
  if (!Number.isFinite(mb) || mb < 0) return '0 MB';
  if (mb >= 1024) {
    return `${(mb / 1024).toFixed(1)} GB`;
  }
  return `${Math.round(mb)} MB`;
}

export function computeExfatHitRatePercent(hits: number, misses: number): number {
  const safeHits = Math.max(0, hits);
  const safeMisses = Math.max(0, misses);
  const total = safeHits + safeMisses;
  if (total <= 0) return 0;
  return Math.min(100, Math.max(0, Math.round((safeHits / total) * 100)));
}

export function renderTaskMgrRowsHtml(rawProcs: HrProcessInfo[]): string {
  return rawProcs.map((p) => {
    const safeName = escapeHtml(p.name);
    const safeWinId = escapeHtml(p.windowId || p.appId || '');
    const safeState = escapeHtml(p.state);
    const safePid = Number(p.pid) || 0;
    return `
    <tr class="tm-proc-row ${p.appId ? 'tm-proc-link' : ''}" data-win-id="${safeWinId}" style="border-bottom:1px solid #e0dfdb;${p.appId ? 'cursor:pointer;' : ''}">
      <td class="tm-cell-pid" style="padding:3px 5px;color:#000000;border-right:1px solid #f0efe9;white-space:nowrap;text-align:right;font-variant-numeric:tabular-nums;">${safePid}</td>
      <td class="tm-cell-name" style="padding:3px 5px;font-weight:bold;color:${p.appId ? '#003399' : '#000000'};border-right:1px solid #f0efe9;max-width:155px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">
        <span class="tm-name-text" title="${safeName}" style="${p.appId ? 'text-decoration:underline;color:#003399;' : 'color:#000000;'}">${safeName}</span>
      </td>
      <td class="tm-cell-cpu" style="padding:3px 5px;color:#000000;border-right:1px solid #f0efe9;white-space:nowrap;text-align:right;font-variant-numeric:tabular-nums;">${Number(p.cpuPercent) || 0}%</td>
      <td class="tm-cell-mem" style="padding:3px 5px;color:#000000;border-right:1px solid #f0efe9;white-space:nowrap;text-align:right;font-variant-numeric:tabular-nums;">${formatTaskMemoryMb(p.memoryMb)}</td>
      <td class="tm-cell-threads" style="padding:3px 5px;color:#000000;border-right:1px solid #f0efe9;white-space:nowrap;text-align:right;font-variant-numeric:tabular-nums;">${Number(p.threads) || 1}</td>
      <td class="tm-cell-prio" style="padding:3px 5px;color:#000000;border-right:1px solid #f0efe9;white-space:nowrap;text-align:right;font-variant-numeric:tabular-nums;">${Number(p.priority) || 0}</td>
      <td style="padding:3px 5px;border-right:1px solid #f0efe9;white-space:nowrap;">
        <span class="tm-proc-state" style="color:${p.state === 'SLEEPING' ? '#5f6368' : '#0d652d'};font-weight:bold;font-size:10px;">${safeState}</span>
      </td>
      <td style="padding:3px 5px;text-align:right;white-space:nowrap;">
        <span class="tm-sys-label" style="color:#777777;display:${safePid <= 3 ? 'inline' : 'none'};">System</span><button class="tm-kill-proc-btn tm-end-task-btn" data-pid="${safePid}" data-win-id="${safeWinId}" style="background-color:#ece9d8;color:#334155;border:1px solid #7f9db9;padding:1px 6px;font-size:10px;cursor:pointer;display:${safePid > 3 ? 'inline-block' : 'none'};">End</button>
      </td>
    </tr>
  `;
  }).join('');
}

export function renderTaskMgrHtml(wm?: WindowManagerInterface): string {
  const openWins = wm ? wm.getOpenWindows() : [];
  const sysInfo = HR_HOST_SDK.sys.getSystemInfo();
  const stats = HR_HOST_SDK.sys.getStats();
  const cacheStats = EXFAT_SERVICE.getStats();
  const rawProcs = HR_HOST_SDK.sys.getProcesses();
  const cpuBarW = Math.min(100, Math.max(2, Math.round(stats.cpuUsage)));
  const memBarW = Math.min(100, Math.max(2, Math.round((stats.memoryUsedMb / Math.max(1, stats.memoryTotalMb)) * 100)));
  const hitCount = Math.max(stats.bcacheHits, cacheStats.readHits);
  const missCount = Math.max(stats.bcacheMisses || 0, cacheStats.readMisses);
  const bcacheBarW = computeExfatHitRatePercent(hitCount, missCount);

  return `
    <div class="taskmgr-container" style="height:100%;display:flex;flex-direction:column;background-color:#ece9d8;box-sizing:border-box;position:relative;color:#000000;font-family:DejaVu Sans,sans-serif;font-size:11px;user-select:none;">
      <!-- Cobalt Menu Bar -->
      <div class="tm-menubar" style="display:flex;gap:12px;padding:2px 8px;border-bottom:1px solid #d4d0c8;background-color:#ece9d8;font-size:11px;position:relative;">
        <span class="tm-menu-trigger" data-tm-menu="file" style="cursor:pointer;padding:1px 3px;"><u>F</u>ile</span>
        <span class="tm-menu-trigger" data-tm-menu="options" style="cursor:pointer;padding:1px 3px;"><u>O</u>ptions</span>
        <span class="tm-menu-trigger" data-tm-menu="view" style="cursor:pointer;padding:1px 3px;"><u>V</u>iew</span>
        <span class="tm-menu-trigger" data-tm-menu="windows" style="cursor:pointer;padding:1px 3px;"><u>W</u>indows</span>
        <span class="tm-menu-trigger" data-tm-menu="help" style="cursor:pointer;padding:1px 3px;"><u>H</u>elp</span>
      </div>
      <!-- Metrics Telemetry Cards -->
      <div class="tm-metrics-row" style="display:flex;gap:8px;padding:6px 10px;background-color:#ece9d8;box-sizing:border-box;font-variant-numeric:tabular-nums;">
        <div class="tm-card" style="flex:1;background-color:#ffffff;border:1px solid #7f9db9;box-sizing:border-box;padding:5px 8px;">
          <div class="tm-label" style="font-size:10px;color:#555555;">CPU</div>
          <div class="tm-value" id="tm-cpu-val" style="font-size:16px;font-weight:bold;color:#0369a1;font-variant-numeric:tabular-nums;">${stats.cpuUsage}%</div>
          <div style="height:6px;background-color:#e2e8f0;border:1px solid #94a3b8;margin:3px 0;"><div id="tm-cpu-bar" style="height:100%;width:${cpuBarW}%;background-color:#0284c7;"></div></div>
          <div class="tm-sub" id="tm-cpu-sub" style="font-size:9.5px;color:#666666;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-variant-numeric:tabular-nums;">${escapeHtml(sysInfo.arch)} &#8226; Up ${formatShortUptime(stats.uptimeSeconds)}</div>
        </div>
        <div class="tm-card" style="flex:1;background-color:#ffffff;border:1px solid #7f9db9;box-sizing:border-box;padding:5px 8px;">
          <div class="tm-label" style="font-size:10px;color:#555555;">Memory</div>
          <div class="tm-value" id="tm-ram-val" style="font-size:16px;font-weight:bold;color:#0a7a28;font-variant-numeric:tabular-nums;">${formatTaskMemoryMb(stats.memoryUsedMb)}</div>
          <div style="height:6px;background-color:#e2e8f0;border:1px solid #94a3b8;margin:3px 0;"><div id="tm-ram-bar" style="height:100%;width:${memBarW}%;background-color:#16a34a;"></div></div>
          <div class="tm-sub" id="tm-ram-sub" style="font-size:9.5px;color:#666666;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-variant-numeric:tabular-nums;">${formatTaskMemoryMb(stats.memoryTotalMb)} total</div>
        </div>
        <div class="tm-card" style="flex:1;background-color:#ffffff;border:1px solid #7f9db9;box-sizing:border-box;padding:5px 8px;">
          <div class="tm-label" style="font-size:10px;color:#555555;">ExFAT Cache</div>
          <div class="tm-value" id="tm-bcache-val" style="font-size:16px;font-weight:bold;color:#003399;font-variant-numeric:tabular-nums;">${hitCount} hits (${bcacheBarW}%)</div>
          <div style="height:6px;background-color:#e2e8f0;border:1px solid #94a3b8;margin:3px 0;"><div id="tm-bcache-bar" style="height:100%;width:${bcacheBarW}%;background-color:#2563eb;"></div></div>
          <div class="tm-sub" id="tm-bcache-sub" style="font-size:9.5px;color:#666666;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-variant-numeric:tabular-nums;">${stats.dirtySectors} dirty &#8226; ${missCount} misses</div>
        </div>
      </div>

      <!-- Header Bar -->
      <div class="tm-table-header" id="tm-table-header" style="padding:2px 10px 4px;font-size:11px;font-weight:bold;color:#333333;font-variant-numeric:tabular-nums;">
        Processes (${rawProcs.length}) &#8226; Windows (${openWins.length})
      </div>

      <!-- Table Container -->
      <div style="flex:1;overflow-y:auto;overflow-x:hidden;padding:0 10px 6px;box-sizing:border-box;">
        <table class="tm-table" style="width:100%;table-layout:fixed;border-collapse:collapse;font-size:11px;text-align:left;background-color:#ffffff;border:1px solid #7f9db9;">
          <thead>
            <tr style="background-color:#ece9d8;border-bottom:1px solid #7f9db9;color:#333333;font-size:10.5px;">
              <th style="width:56px;padding:3px 5px;border-right:1px solid #d4d0c8;text-align:right;">PID</th>
              <th style="width:140px;padding:3px 5px;border-right:1px solid #d4d0c8;">Process Name</th>
              <th style="width:48px;padding:3px 5px;border-right:1px solid #d4d0c8;text-align:right;">CPU%</th>
              <th style="width:74px;padding:3px 5px;border-right:1px solid #d4d0c8;text-align:right;">Memory</th>
              <th style="width:48px;padding:3px 5px;border-right:1px solid #d4d0c8;text-align:right;">Threads</th>
              <th style="width:36px;padding:3px 5px;border-right:1px solid #d4d0c8;text-align:right;">Prio</th>
              <th style="width:58px;padding:3px 5px;border-right:1px solid #d4d0c8;">Status</th>
              <th style="width:52px;padding:3px 5px;text-align:right;">Action</th>
            </tr>
          </thead>
          <tbody id="tm-process-rows">
            ${renderTaskMgrRowsHtml(rawProcs)}
          </tbody>
        </table>
      </div>

      <!-- Footer Action Bar -->
      <div style="display:flex;align-items:center;justify-content:flex-end;padding:4px 10px 6px;border-top:1px solid #d4d0c8;background-color:#ece9d8;box-sizing:border-box;">
        <div style="display:flex;gap:6px;">
          <button id="tm-new-task-btn" style="background-color:#ece9d8;color:#000000;border:1px solid #7f9db9;padding:2px 8px;font-size:10.5px;cursor:pointer;font-weight:bold;">New Task</button>
          <button id="tm-refresh-btn" style="background-color:#ece9d8;color:#000000;border:1px solid #7f9db9;padding:2px 8px;font-size:10.5px;cursor:pointer;">Refresh</button>
        </div>
      </div>
    </div>
  `;
}

export function bindTaskMgrControls(winEl: HTMLElement, body: HTMLElement, wm: WindowManagerInterface): void {
  if (!body.querySelector('.taskmgr-container')) {
    body.innerHTML = renderTaskMgrHtml(wm);
  }
  if (BOUND_DOM_ELEMENTS.has(body)) {
    const focusHook = winEl ? WINDOW_FOCUS_HOOKS.get(winEl) : undefined;
    if (focusHook) {
      focusHook();
    }
    return;
  }
  BOUND_DOM_ELEMENTS.add(body);

  const launchNewTask = () => {
    const apps = (typeof window !== 'undefined' && Array.isArray(window.APPS)) ? window.APPS : [];
    const runApp = apps.find((a: AppDefinition) => a.id === AppId.Run);
    if (runApp) runApp.launch(wm);
  };

  const bindRowHandlers = () => {
    body.querySelectorAll('.tm-proc-row').forEach(row => {
      (row as HTMLElement).onclick = (e) => {
        e.stopPropagation();
        const winId = (row as HTMLElement).getAttribute('data-win-id');
        if (winId && wm.getWindow(winId)) {
          wm.focusWindow(winId);
        }
      };
    });

    body.querySelectorAll('.tm-kill-proc-btn').forEach(btn => {
      (btn as HTMLElement).onclick = (e) => {
        e.stopPropagation();
        const pid = parseInt((btn as HTMLElement).getAttribute('data-pid') || '0', 10);
        const winId = (btn as HTMLElement).getAttribute('data-win-id');
        if (pid > 3) {
          HR_HOST_SDK.sys.killProcess(pid);
          if (winId && wm.getWindow(winId)) {
            wm.closeWindow(winId);
          }
          setTimeout(renderTaskManager, 50);
        }
      };
    });
  };

  const renderTaskManager = () => {
    const openWins = wm.getOpenWindows();
    const sysInfo = HR_HOST_SDK.sys.getSystemInfo();
    const stats = HR_HOST_SDK.sys.getStats();
    const cacheStats = EXFAT_SERVICE.getStats();
    const rawProcs = HR_HOST_SDK.sys.getProcesses();

    const cpuBarW = Math.min(100, Math.max(2, Math.round(stats.cpuUsage)));
    const memBarW = Math.min(100, Math.max(2, Math.round((stats.memoryUsedMb / Math.max(1, stats.memoryTotalMb)) * 100)));
    const hitCount = Math.max(stats.bcacheHits, cacheStats.readHits);
    const missCount = Math.max(stats.bcacheMisses || 0, cacheStats.readMisses);
    const bcacheBarW = computeExfatHitRatePercent(hitCount, missCount);

    const cpuVal = body.querySelector('#tm-cpu-val');
    if (cpuVal) cpuVal.textContent = `${stats.cpuUsage}%`;
    const cpuBar = body.querySelector('#tm-cpu-bar') as HTMLElement | null;
    if (cpuBar) cpuBar.style.width = `${cpuBarW}%`;
    const cpuSub = body.querySelector('#tm-cpu-sub');
    if (cpuSub) cpuSub.textContent = `${sysInfo.arch} • Up ${formatShortUptime(stats.uptimeSeconds)}`;

    const ramVal = body.querySelector('#tm-ram-val');
    if (ramVal) ramVal.textContent = formatTaskMemoryMb(stats.memoryUsedMb);
    const ramBar = body.querySelector('#tm-ram-bar') as HTMLElement | null;
    if (ramBar) ramBar.style.width = `${memBarW}%`;
    const ramSub = body.querySelector('#tm-ram-sub');
    if (ramSub) ramSub.textContent = `${formatTaskMemoryMb(stats.memoryTotalMb)} total`;

    const bcacheVal = body.querySelector('#tm-bcache-val');
    if (bcacheVal) bcacheVal.textContent = `${hitCount} hits (${bcacheBarW}%)`;
    const bcacheBar = body.querySelector('#tm-bcache-bar') as HTMLElement | null;
    if (bcacheBar) bcacheBar.style.width = `${bcacheBarW}%`;
    const bcacheSub = body.querySelector('#tm-bcache-sub');
    if (bcacheSub) bcacheSub.textContent = `${stats.dirtySectors} dirty • ${missCount} misses`;

    const hdrEl = body.querySelector('#tm-table-header');
    if (hdrEl) hdrEl.textContent = `Processes (${rawProcs.length}) • Windows (${openWins.length})`;

    const existingRows = body.querySelectorAll('.tm-proc-row');
    if (existingRows.length >= rawProcs.length && rawProcs.length > 0) {
      for (let i = 0; i < existingRows.length; i++) {
        const rowEl = existingRows[i] as HTMLElement;
        const p = rawProcs[i];
        if (!p) {
          rowEl.style.display = 'none';
          rowEl.setAttribute('data-win-id', '');
          continue;
        }
        rowEl.style.display = 'table-row';
        const winId = p.windowId || p.appId || '';
        rowEl.setAttribute('data-win-id', winId);
        rowEl.style.cursor = p.appId ? 'pointer' : 'default';

        const pidCell = rowEl.querySelector('.tm-cell-pid');
        if (pidCell) pidCell.textContent = `${p.pid}`;
        const nameSpan = rowEl.querySelector('.tm-name-text') as HTMLElement | null;
        if (nameSpan) {
          nameSpan.textContent = p.name;
          nameSpan.style.textDecoration = p.appId ? 'underline' : 'none';
          nameSpan.style.color = p.appId ? '#003399' : '#000000';
        }
        const cpuCell = rowEl.querySelector('.tm-cell-cpu');
        if (cpuCell) cpuCell.textContent = `${p.cpuPercent}%`;
        const memCell = rowEl.querySelector('.tm-cell-mem');
        if (memCell) memCell.textContent = formatTaskMemoryMb(p.memoryMb);
        const thrCell = rowEl.querySelector('.tm-cell-threads');
        if (thrCell) thrCell.textContent = `${p.threads}`;
        const prioCell = rowEl.querySelector('.tm-cell-prio');
        if (prioCell) prioCell.textContent = `${p.priority}`;
        const stateBadge = rowEl.querySelector('.tm-proc-state') as HTMLElement | null;
        if (stateBadge) {
          stateBadge.textContent = p.state;
          stateBadge.style.color = p.state === 'SLEEPING' ? '#5f6368' : '#0d652d';
        }
        const sysLbl = rowEl.querySelector('.tm-sys-label') as HTMLElement | null;
        const killBtn = rowEl.querySelector('.tm-kill-proc-btn') as HTMLElement | null;
        if (sysLbl) sysLbl.style.display = p.pid <= 3 ? 'inline' : 'none';
        if (killBtn) {
          killBtn.style.display = p.pid > 3 ? 'inline-block' : 'none';
          killBtn.setAttribute('data-pid', `${p.pid}`);
          killBtn.setAttribute('data-win-id', winId);
        }
      }
    } else if (rawProcs.length > 0) {
      const tbody = body.querySelector('#tm-process-rows');
      if (tbody) {
        tbody.innerHTML = renderTaskMgrRowsHtml(rawProcs);
        bindRowHandlers();
      }
    }
  };

  const closeMenuDropdown = () => {
    body.querySelector('#tm-menubar-dropdown')?.remove();
  };

  const menuActions: Record<string, Array<{ label: string; action: () => void }>> = {
    file: [
      { label: 'New Task (Run...)', action: launchNewTask },
      { label: 'Exit Task Manager', action: () => wm.closeWindow(AppId.TaskMgr) },
    ],
    options: [
      { label: 'Sync Kernel Telemetry', action: () => { void HR_HOST_SDK.sys.refreshTelemetry().then(() => renderTaskManager()); } },
    ],
    view: [
      { label: 'Refresh Now (F5)', action: renderTaskManager },
    ],
    windows: [
      { label: 'Close', action: () => wm.closeWindow(AppId.TaskMgr) },
    ],
    help: [
      { label: 'About Task Manager', action: () => wm.notify('HR-OS Task Manager — Real-time kernel telemetry & ExFAT cache monitor.', 'info', 'Task Manager') },
    ],
  };

  body.querySelectorAll('.tm-menu-trigger').forEach(trigger => {
    (trigger as HTMLElement).onclick = (ev: MouseEvent) => {
      ev.stopPropagation();
      const key = (trigger as HTMLElement).getAttribute('data-tm-menu') || '';
      const existing = body.querySelector('#tm-menubar-dropdown') as HTMLElement | null;
      if (existing && existing.getAttribute('data-menu') === key) {
        existing.remove();
        return;
      }
      closeMenuDropdown();
      const items = menuActions[key];
      if (!items || items.length === 0) return;
      const menubar = body.querySelector('.tm-menubar') as HTMLElement | null;
      if (!menubar) return;
      const drop = document.createElement('div');
      drop.id = 'tm-menubar-dropdown';
      drop.setAttribute('data-menu', key);
      drop.style.cssText = `position:absolute;top:20px;left:${Math.max(4, (trigger as HTMLElement).offsetLeft)}px;min-width:155px;background-color:#ffffff;border:1px solid #7f9db9;padding:2px 0;z-index:999;color:#000000;font-size:11px;`;
      items.forEach(item => {
        const row = document.createElement('div');
        row.className = 'tm-menu-action-row';
        row.textContent = item.label;
        row.style.cssText = 'padding:3px 12px;cursor:pointer;color:#000000;';
        row.onmouseenter = () => { row.style.backgroundColor = '#316ac5'; row.style.color = '#ffffff'; };
        row.onmouseleave = () => { row.style.backgroundColor = 'transparent'; row.style.color = '#000000'; };
        row.onclick = (clickEv: MouseEvent) => {
          clickEv.stopPropagation();
          closeMenuDropdown();
          item.action();
        };
        drop.appendChild(row);
      });
      menubar.appendChild(drop);
    };
  });

  body.addEventListener('click', () => closeMenuDropdown());

  bindRowHandlers();
  if (winEl) {
    WINDOW_FOCUS_HOOKS.set(winEl, renderTaskManager);
  }

  const newTaskBtn = body.querySelector('#tm-new-task-btn') as HTMLElement | null;
  if (newTaskBtn) {
    newTaskBtn.onclick = launchNewTask;
  }

  const refreshBtn = body.querySelector('#tm-refresh-btn') as HTMLElement | null;
  if (refreshBtn) {
    refreshBtn.onclick = () => {
      renderTaskManager();
    };
  }

  const unsubTelemetry = HR_HOST_SDK.sys.onTelemetryUpdate(() => {
    const winState = wm.getWindow(AppId.TaskMgr);
    if (!winState || winState.isMinimized || !winState.element.classList.contains('active')) return;
    renderTaskManager();
  });
  const isHttpOrigin = typeof window !== 'undefined' && typeof window.location?.origin === 'string' && window.location.origin.startsWith('http');
  const refreshTimer = isHttpOrigin ? setInterval(() => {
    const winState = wm.getWindow(AppId.TaskMgr);
    if (!winState) {
      clearInterval(refreshTimer);
      unsubTelemetry();
      return;
    }
    if (winState.isMinimized || !winState.element.classList.contains('active')) return;
    renderTaskManager();
  }, 15000) : undefined;

  if (winEl) {
    WINDOW_CLOSE_HOOKS.set(winEl, () => {
      if (refreshTimer !== undefined) clearInterval(refreshTimer);
      unsubTelemetry();
      closeMenuDropdown();
      BOUND_DOM_ELEMENTS.delete(body);
    });
  }
}

export const TaskMgrApp: AppDefinition = {
  id: AppId.TaskMgr,
  name: 'Task Manager',
  subtitle: 'System Monitor',
  category: 'Accessories',
  binaryPath: '/bin/taskmgr.elf',
  iconSvg: SVG_ICONS.xpTaskmgr || SVG_ICONS.taskmgr,
  windowIconSvg: SVG_ICONS.taskmgr,
  iconBg: '#be185d',
  iconGlow: '#888888',
  defaultWidth: 560,
  defaultHeight: 446,
  startMenuSlot: StartMenuSlot.SystemRight,
  startMenuLabel: 'Task Manager',
  desktopShortcut: true,
  desktopShortcutLabel: 'Task Manager',
  desktopIconBadgeHtml: `<div class="app-icon-wrapper" style="background: #000000; border: 2px solid #7f9db9; border-top: 4px solid #0054e3;"><span style="color:#7fba00;font-family:monospace;font-size:10px;font-weight:bold;">CPU</span><span style="display:none;">${SVG_ICONS.taskmgr}</span></div>`,
  cliAliases: ['taskmgr', 'taskmgr.elf', 'tasks', 'top'],
  hotkeys: ['F5', 'f5', '5', 'Digit5', 'Numpad5'],
  ctrlAltShortcut: 'm',
  renderStaticHtml: () => renderTaskMgrHtml(),
  bindControls: (winEl, bodyEl, wm) => bindTaskMgrControls(winEl, bodyEl, wm),
  launch: (wm) => {
    wm.openWindow({
      id: AppId.TaskMgr,
      appId: AppId.TaskMgr,
      binaryPath: '/bin/taskmgr.elf',
      title: 'Task Manager',
      iconSvg: SVG_ICONS.taskmgr,
      iconBg: '#be185d',
      width: 560,
      height: 446,
      x: 176,
      y: 36,
      contentRenderer: (body: HTMLElement, winState) => {
        body.style.background = '#ece9d8';
        applySolidSurface(body, '#ece9d8');
        body.style.boxSizing = 'border-box';
        body.style.width = '100%';
        body.style.height = '100%';
        body.style.border = '1px solid #7f9db9';
        body.style.borderRadius = '0';
        body.style.boxShadow = 'none';
        body.style.fontFamily = "DejaVu Sans, sans-serif";
        body.style.fontSize = '11px';
        body.style.color = '#000000';
        bindTaskMgrControls(winState?.element || (typeof body.closest === 'function' ? (body.closest('.window-frame') as HTMLElement) : null) || body, body, wm);
      }
    });
  }
};
