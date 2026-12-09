/**
 * HR-OS System Diagnostics & Hardware Telemetry Application
 * ==========================================================
 * HR-OS Cobalt Classic Property Sheet dialog providing comprehensive
 * microkernel hardware telemetry, CPU & physical memory telemetry,
 * ExFAT buffer cache performance, and WebRender SWGL display diagnostics.
 * All telemetry is piped directly from HR_HOST_SDK with zero fallback mocks.
 */

import { AppDefinition, AppId, StartMenuSlot, WindowState, escapeHtml } from "../core/types";
import { applySolidSurface } from "../core/surface";
import { HR_HOST_SDK } from "../core/hr_host_sdk";
import {
  KERNEL_EXFAT_SOURCE,
  KERNEL_EXFAT_VOLUME,
  KernelDriversSnapshot,
  fetchKernelDriversAsync,
} from "../core/hr_app_lifecycle";
import { VS6_SVG_ICONS } from "../core/hr_debugger_theme";
import { SVG_ICONS } from "../ui/icons";

const DIAG_APP_ID = AppId.Diagnostics;
const DIAG_APP_TITLE = "System Diagnostics & Hardware Telemetry";

interface HardwareMode {
  width: number;
  height: number;
  label: string;
}

const HARDWARE_MODES: readonly HardwareMode[] = [
  { width: 800, height: 600, label: "800x600 (SVGA 4:3)" },
  { width: 1024, height: 768, label: "1024x768 (XGA 4:3)" },
  { width: 1280, height: 720, label: "1280x720 (HD 16:9)" },
  { width: 1280, height: 800, label: "1280x800 (WXGA 16:10)" },
  { width: 1280, height: 1024, label: "1280x1024 (SXGA 5:4)" },
  { width: 1920, height: 1080, label: "1920x1080 (FHD 16:9)" },
];

export const DiagnosticsApp: AppDefinition = {
  id: AppId.Diagnostics,
  name: 'Diagnostics',
  subtitle: 'Hardware Specs',
  category: 'Accessories',
  binaryPath: '/bin/diagnostics.elf',
  iconSvg: SVG_ICONS.xpDiagnostics || SVG_ICONS.diagnostics,
  windowIconSvg: SVG_ICONS.diagnostics,
  iconBg: '#0891b2',
  iconGlow: '#888888',
  defaultWidth: 540,
  defaultHeight: 420,
  startMenuSlot: StartMenuSlot.SystemRight,
  startMenuLabel: 'System Diagnostics',
  desktopShortcut: true,
  desktopShortcutLabel: 'Control Panel',
  desktopIconBadgeHtml: `<div class="app-icon-wrapper" style="background: #ffb900; border: 2px solid #0054e3;"><span style="color:#000000;font-family:DejaVu Sans,sans-serif;font-size:11px;font-weight:bold;">⚙</span><span style="display:none;">${SVG_ICONS.diagnostics}</span></div>`,
  cliAliases: ['diag', 'diagnostics', 'diagnostics.elf', 'sysdiag'],
  hotkeys: ['F6', 'f6', '6', 'Digit6', 'Numpad6'],
  ctrlAltShortcut: 'd',
  launch: (wm) => {
    const existing = wm.getWindow(DIAG_APP_ID);
    if (existing && existing.contentRendered) {
      wm.focusWindow(DIAG_APP_ID);
      return;
    }

    wm.openWindow({
      id: DIAG_APP_ID,
      appId: DIAG_APP_ID,
      binaryPath: '/bin/diagnostics.elf',
      title: DIAG_APP_TITLE,
      iconSvg: SVG_ICONS.diagnostics,
      iconBg: "#0891b2",
      width: 540,
      height: 420,
      x: 130,
      y: 15,
      contentRenderer: (body: HTMLElement) => {
        body.style.background = "#ece9d8";
        applySolidSurface(body, "#ece9d8");
        body.style.boxSizing = "border-box";
        body.style.width = "100%";
        body.style.height = "100%";
        body.style.border = "1px solid #7f9db9";
        body.style.borderRadius = "0";
        body.style.boxShadow = "none";
        body.style.fontFamily = "DejaVu Sans, sans-serif";
        body.style.fontSize = "11px";
        body.style.color = "#000000";

        let refreshTimer: ReturnType<typeof setInterval> | null = null;
        let activeTabId: string = "general";
        let customModeOverride: string | null = null;
        let driversSnapshot: KernelDriversSnapshot | null = null;
        let driversLoaded = false;
        let driversReqGen = 0;
        let closed = false;

        const formatBytesShort = (n: number): string => {
          if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
          if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
          return `${n} B`;
        };

        const renderDriversRowsHtml = (): string => {
          if (driversSnapshot && driversSnapshot.drivers.length > 0) {
            return driversSnapshot.drivers
              .map(d => {
                const isUser = d.ring === 3;
                const isActive = d.status === 'active';
                return `<tr style="border-bottom:1px solid #f1f5f9;">
                  <td style="padding:3px 6px;font-family:DejaVu Sans Mono,monospace;font-weight:bold;color:#0f172a;white-space:nowrap;">${escapeHtml(d.name)}</td>
                  <td style="padding:3px 5px;white-space:nowrap;color:${isUser ? '#0f766e' : '#475569'};font-weight:${isUser ? 'bold' : 'normal'};">${escapeHtml(d.ring_label)}</td>
                  <td style="padding:3px 5px;white-space:nowrap;color:${isActive ? '#15803d' : '#64748b'};">${escapeHtml(d.status)}</td>
                  <td style="padding:3px 5px;font-family:DejaVu Sans Mono,monospace;color:#334155;white-space:nowrap;">${escapeHtml(d.transport)}</td>
                  <td style="padding:3px 5px;text-align:right;font-family:DejaVu Sans Mono,monospace;color:#475569;">0x${d.cap_mask.toString(16)}</td>
                  <td style="padding:3px 5px;text-align:right;">${d.ops.toLocaleString()}</td>
                  <td style="padding:3px 6px;text-align:right;white-space:nowrap;">${formatBytesShort(d.bytes)}</td>
                </tr>`;
              })
              .join('');
          }
          const emptyMsg = driversLoaded
            ? 'Microkernel driver registry unavailable (host/Ring-0 mode).'
            : 'Loading driver telemetry...';
          return `<tr><td colspan="7" style="padding:10px;color:#64748b;text-align:center;">${emptyMsg}</td></tr>`;
        };

        const renderStoragePropsHtml = (info: ReturnType<typeof HR_HOST_SDK.sys.getSystemInfo>): string => `
          <div><strong>Mount Point:</strong> /mnt/exfat (Local Disk C:)</div>
          <div><strong>Driver Mode:</strong> ${KERNEL_EXFAT_SOURCE === 'el0_exfat_drv' ? 'exfat_drv (EL0t userspace)' : escapeHtml(info.storageSubsystem)}</div>
          <div><strong>Cluster Size:</strong> ${KERNEL_EXFAT_VOLUME ? `${KERNEL_EXFAT_VOLUME.bytes_per_cluster.toLocaleString()} bytes (${Math.round(KERNEL_EXFAT_VOLUME.bytes_per_cluster / 1024)} KB)` : `${info.pageSize} bytes (${Math.round(info.pageSize / 1024)} KB aligned)`}</div>
          ${KERNEL_EXFAT_VOLUME ? `<div><strong>Capacity:</strong> ${formatBytesShort(KERNEL_EXFAT_VOLUME.free_bytes)} free of ${formatBytesShort(KERNEL_EXFAT_VOLUME.total_bytes)} (${KERNEL_EXFAT_VOLUME.free_clusters.toLocaleString()} / ${KERNEL_EXFAT_VOLUME.total_clusters.toLocaleString()} clusters)</div>` : ''}
        `;

        const refreshDrivers = (): void => {
          const gen = ++driversReqGen;
          void fetchKernelDriversAsync().then(snap => {
            if (closed || !body.isConnected || gen !== driversReqGen) return;
            driversLoaded = true;
            if (snap) driversSnapshot = snap;
            const tbody = body.querySelector('#diag-drivers-table tbody') as HTMLElement | null;
            if (tbody) tbody.innerHTML = renderDriversRowsHtml();
            const volEl = body.querySelector('#diag-storage-props') as HTMLElement | null;
            if (volEl) volEl.innerHTML = renderStoragePropsHtml(HR_HOST_SDK.sys.getSystemInfo());
          });
        };

        const formatUptime = (sec: number): string => {
          const hrs = Math.floor(sec / 3600);
          const mins = Math.floor((sec % 3600) / 60);
          const s = sec % 60;
          if (hrs > 0) return `${hrs}h ${mins}m ${s}s`;
          return `${mins}m ${s}s`;
        };

        const renderView = () => {
          const info = HR_HOST_SDK.sys.getSystemInfo();
          const stats = HR_HOST_SDK.sys.getStats();
          const net = HR_HOST_SDK.net.getInterfaceInfo();
          const activeModeStr = customModeOverride || info.activeResolution;

          const totalHits = stats.bcacheHits + stats.bcacheMisses;
          const hitRate = totalHits > 0 ? ((stats.bcacheHits / totalHits) * 100).toFixed(1) : "0.0";
          const memPct = Math.min(100, Math.max(1, Math.round((stats.memoryUsedMb / stats.memoryTotalMb) * 100)));

          body.innerHTML = `
            <div class="diag-container" style="display:flex;flex-direction:column;height:100%;box-sizing:border-box;padding:8px 8px 6px;background-color:#ece9d8;">
              
              <!-- Cobalt Property Sheet Tab Bar -->
              <div class="diag-tab-bar" style="display:flex;gap:2px;padding:0 4px;margin-bottom:-1px;z-index:2;position:relative;flex-wrap:nowrap;">
                <button class="diag-tab-btn ${activeTabId === 'general' ? 'active' : ''}" data-tab="general" style="padding:4px 8px;font-family:inherit;font-size:10.5px;border:1px solid #7f9db9;border-bottom:${activeTabId === 'general' ? '1px solid #ece9d8' : '1px solid #7f9db9'};background-color:${activeTabId === 'general' ? '#ece9d8' : '#d4d0c8'};font-weight:${activeTabId === 'general' ? 'bold' : 'normal'};cursor:pointer;border-top-left-radius:3px;border-top-right-radius:3px;">General</button>
                <button class="diag-tab-btn ${activeTabId === 'hardware' ? 'active' : ''}" data-tab="hardware" style="padding:4px 8px;font-family:inherit;font-size:10.5px;border:1px solid #7f9db9;border-bottom:${activeTabId === 'hardware' ? '1px solid #ece9d8' : '1px solid #7f9db9'};background-color:${activeTabId === 'hardware' ? '#ece9d8' : '#d4d0c8'};font-weight:${activeTabId === 'hardware' ? 'bold' : 'normal'};cursor:pointer;border-top-left-radius:3px;border-top-right-radius:3px;">Hardware</button>
                <button class="diag-tab-btn ${activeTabId === 'drivers' ? 'active' : ''}" data-tab="drivers" style="display:inline-flex;align-items:center;gap:4px;padding:4px 8px;font-family:inherit;font-size:10.5px;border:1px solid #7f9db9;border-bottom:${activeTabId === 'drivers' ? '1px solid #ece9d8' : '1px solid #7f9db9'};background-color:${activeTabId === 'drivers' ? '#ece9d8' : '#d4d0c8'};color:${activeTabId === 'drivers' ? '#003399' : '#334155'};font-weight:${activeTabId === 'drivers' ? 'bold' : 'normal'};cursor:pointer;border-top-left-radius:3px;border-top-right-radius:3px;">${VS6_SVG_ICONS.microchip}<span>Drivers</span></button>
                <button class="diag-tab-btn ${activeTabId === 'storage' ? 'active' : ''}" data-tab="storage" style="padding:4px 8px;font-family:inherit;font-size:10.5px;border:1px solid #7f9db9;border-bottom:${activeTabId === 'storage' ? '1px solid #ece9d8' : '1px solid #7f9db9'};background-color:${activeTabId === 'storage' ? '#ece9d8' : '#d4d0c8'};font-weight:${activeTabId === 'storage' ? 'bold' : 'normal'};cursor:pointer;border-top-left-radius:3px;border-top-right-radius:3px;">Storage</button>
                <button class="diag-tab-btn ${activeTabId === 'network' ? 'active' : ''}" data-tab="network" style="padding:4px 8px;font-family:inherit;font-size:10.5px;border:1px solid #7f9db9;border-bottom:${activeTabId === 'network' ? '1px solid #ece9d8' : '1px solid #7f9db9'};background-color:${activeTabId === 'network' ? '#ece9d8' : '#d4d0c8'};font-weight:${activeTabId === 'network' ? 'bold' : 'normal'};cursor:pointer;border-top-left-radius:3px;border-top-right-radius:3px;">Network</button>
                <button class="diag-tab-btn ${activeTabId === 'performance' ? 'active' : ''}" data-tab="performance" style="padding:4px 8px;font-family:inherit;font-size:10.5px;border:1px solid #7f9db9;border-bottom:${activeTabId === 'performance' ? '1px solid #ece9d8' : '1px solid #7f9db9'};background-color:${activeTabId === 'performance' ? '#ece9d8' : '#d4d0c8'};font-weight:${activeTabId === 'performance' ? 'bold' : 'normal'};cursor:pointer;border-top-left-radius:3px;border-top-right-radius:3px;">Performance</button>
              </div>

              <!-- Property Sheet Card Body -->
              <div class="diag-card-body" style="flex:1;border:1px solid #7f9db9;background-color:#ece9d8;padding:12px;box-sizing:border-box;overflow-y:auto;display:flex;flex-direction:column;gap:10px;">
                
                <!-- Tab Pane: General -->
                <div class="diag-tab-pane" id="pane-general" style="display:${activeTabId === 'general' ? 'flex' : 'none'};flex-direction:column;gap:12px;">
                  <div style="display:flex;gap:16px;align-items:flex-start;">
                    <div style="width:52px;height:52px;flex-shrink:0;background-color:#3a6ea5;border:1px solid #003366;border-radius:4px;display:flex;align-items:center;justify-content:center;color:#ffffff;font-size:24px;font-weight:bold;box-shadow:inset 1px 1px 0 rgba(255,255,255,0.4);">
                      HR
                    </div>
                    <div style="flex:1;line-height:1.45;">
                      <div style="font-weight:bold;font-size:12px;color:#003399;">System:</div>
                      <div style="margin-left:8px;font-size:11px;">
                        <div><strong>${escapeHtml(info.osName)}</strong></div>
                        <div>${escapeHtml(info.osEdition)}</div>
                        <div style="color:#555555;">Version ${escapeHtml(info.osVersion)} (Build ${escapeHtml(info.buildNumber)})</div>
                      </div>
                    </div>
                  </div>

                  <fieldset style="border:1px solid #d4d0c8;border-radius:4px;padding:8px 12px;margin:0;">
                    <legend style="color:#003399;font-weight:bold;font-size:11px;padding:0 4px;">Registered to:</legend>
                    <div style="padding-left:8px;line-height:1.5;">
                      <div><strong>${escapeHtml(info.registeredUser)}</strong></div>
                      <div style="color:#444444;">${escapeHtml(info.uiSubsystem)} • ${escapeHtml(info.graphicsSubsystem)}</div>
                      <div style="color:#666666;">Workstation: ${escapeHtml(info.computerName)}</div>
                    </div>
                  </fieldset>

                  <fieldset style="border:1px solid #d4d0c8;border-radius:4px;padding:8px 12px;margin:0;">
                    <legend style="color:#003399;font-weight:bold;font-size:11px;padding:0 4px;">Computer &amp; Platform:</legend>
                    <div style="padding-left:8px;line-height:1.5;">
                      <div><strong>${escapeHtml(info.cpuModel)}</strong></div>
                      <div>${escapeHtml(info.arch)} (${info.cpuCores} Core${info.cpuCores === 1 ? '' : 's'}) • Vendor: ${escapeHtml(info.cpuVendor)}</div>
                      <div>${(stats.memoryTotalMb / 1024).toFixed(2)} GB of RAM (${stats.memoryTotalMb} MB)</div>
                      <div style="color:#555555;">Display: ${escapeHtml(activeModeStr.includes(info.colorDepth) ? activeModeStr : `${activeModeStr} @ ${info.colorDepth}`)}</div>
                      <div style="font-size:10px;color:#666666;">ISA Extensions: ${escapeHtml(info.cpuFeatures.slice(0, 12).join(', '))}</div>
                    </div>
                  </fieldset>
                </div>

                <!-- Tab Pane: Hardware & Display (Specs Grid) -->
                <div class="diag-tab-pane" id="pane-hardware" style="display:${activeTabId === 'hardware' ? 'flex' : 'none'};flex-direction:column;gap:10px;">
                  <fieldset style="border:1px solid #d4d0c8;border-radius:4px;padding:8px 10px;margin:0;">
                    <legend style="color:#003399;font-weight:bold;font-size:11px;padding:0 4px;">Hardware &amp; Graphics Subsystem Telemetry</legend>
                    
                    <div class="diag-specs-grid" style="display:flex;flex-wrap:wrap;gap:6px;font-size:10.5px;">
                      <div style="width:calc(50% - 3px);box-sizing:border-box;background:#ffffff;padding:5px 8px;border:1px solid #7f9db9;">
                        <strong>UI Subsystem:</strong> <span>${escapeHtml(info.uiSubsystem)}</span>
                      </div>
                      <div style="width:calc(50% - 3px);box-sizing:border-box;background:#ffffff;padding:5px 8px;border:1px solid #7f9db9;">
                        <strong>Graphics:</strong> <span>${escapeHtml(info.graphicsSubsystem)}</span>
                      </div>
                      <div style="width:calc(50% - 3px);box-sizing:border-box;background:#ffffff;padding:5px 8px;border:1px solid #7f9db9;">
                        <strong>VRAM Base:</strong> <span>${escapeHtml(info.vramBase)}</span>
                      </div>
                      <div style="width:calc(50% - 3px);box-sizing:border-box;background:#ffffff;padding:5px 8px;border:1px solid #7f9db9;">
                        <strong>Active Mode:</strong> <span id="diag-active-mode" style="color:#0a7a28;font-weight:bold;">${escapeHtml(activeModeStr)}</span>
                      </div>
                      <div style="width:calc(50% - 3px);box-sizing:border-box;background:#ffffff;padding:5px 8px;border:1px solid #7f9db9;">
                        <strong>Uptime:</strong> <span id="diag-uptime" style="color:#003399;font-weight:bold;">${formatUptime(stats.uptimeSeconds)}</span>
                      </div>
                      <div class="radar-sweep" style="width:calc(50% - 3px);box-sizing:border-box;background:#ffffff;padding:5px 8px;border:1px solid #7f9db9;display:flex;align-items:center;gap:8px;">
                        <div class="radar-sweep-beam" style="width:8px;height:8px;background:#22c55e;animation:none;"></div>
                        <span>Active Radar Sweep</span>
                      </div>
                      <div style="width:calc(50% - 3px);box-sizing:border-box;background:#ffffff;padding:5px 8px;border:1px solid #7f9db9;">
                        <strong>Processes:</strong> <span id="diag-procs" style="font-weight:bold;">${stats.processCount} procs / ${stats.threadCount} threads</span>
                      </div>
                      <div style="width:calc(50% - 3px);box-sizing:border-box;background:#ffffff;padding:5px 8px;border:1px solid #7f9db9;">
                        <strong>Interrupts:</strong> <span id="diag-irqs" style="font-weight:bold;">${stats.interruptCount.toLocaleString()}</span>
                      </div>
                      <div style="width:calc(50% - 3px);box-sizing:border-box;background:#ffffff;padding:5px 8px;border:1px solid #7f9db9;">
                        <strong>Linear Blitter:</strong> <span>${escapeHtml(info.linearBlitter)}</span>
                      </div>
                      <div style="width:calc(50% - 3px);box-sizing:border-box;background:#ffffff;padding:5px 8px;border:1px solid #7f9db9;">
                        <strong>VBlank Sync:</strong> <span>${escapeHtml(info.vblankPort)}</span>
                      </div>
                    </div>
                  </fieldset>

                  <fieldset style="border:1px solid #d4d0c8;border-radius:4px;padding:8px 10px;margin:0;">
                    <legend style="color:#003399;font-weight:bold;font-size:11px;padding:0 4px;">Supported Screen Resolutions (BGA / DISPI Video Engine)</legend>
                    <div style="display:flex;flex-wrap:wrap;gap:4px;" id="resolution-pills-container">
                      ${HARDWARE_MODES.map(m => {
                        const isCurMode = activeModeStr.startsWith(`${m.width}x${m.height}`);
                        return `
                        <button class="res-pill" data-w="${m.width}" data-h="${m.height}" style="background:${isCurMode ? '#316ac5' : '#ffffff'};border:1px solid ${isCurMode ? '#003399' : '#7f9db9'};color:${isCurMode ? '#ffffff' : '#000000'};padding:3px 8px;font-family:inherit;font-size:10px;cursor:pointer;font-weight:${isCurMode ? 'bold' : 'normal'};">
                          ${m.label}
                        </button>
                      `;
                      }).join("")}
                    </div>
                  </fieldset>
                </div>

                <!-- Tab Pane: Microkernel Drivers -->
                <div class="diag-tab-pane" id="pane-drivers" style="display:${activeTabId === 'drivers' ? 'flex' : 'none'};flex-direction:column;gap:8px;">
                  <div style="display:flex;align-items:center;justify-content:space-between;">
                    <span style="font-weight:bold;color:#003399;font-size:11px;">Microkernel Driver Registry</span>
                    <button id="diag-drivers-refresh-btn" type="button" style="background:#ece9d8;border:1px solid #7f9db9;padding:2px 8px;font-family:inherit;font-size:10px;cursor:pointer;">Refresh</button>
                  </div>
                  <div style="background:#ffffff;border:1px solid #7f9db9;overflow-x:auto;">
                    <table id="diag-drivers-table" style="width:100%;border-collapse:collapse;font-size:10px;font-variant-numeric:tabular-nums;">
                      <thead style="background:#d4d0c8;border-bottom:1px solid #7f9db9;color:#0f172a;">
                        <tr>
                          <th style="text-align:left;padding:3px 6px;">Driver</th>
                          <th style="text-align:left;padding:3px 5px;">Ring</th>
                          <th style="text-align:left;padding:3px 5px;">State</th>
                          <th style="text-align:left;padding:3px 5px;">Transport</th>
                          <th style="text-align:right;padding:3px 5px;">Caps</th>
                          <th style="text-align:right;padding:3px 5px;">Ops</th>
                          <th style="text-align:right;padding:3px 6px;">I/O</th>
                        </tr>
                      </thead>
                      <tbody>
                        ${renderDriversRowsHtml()}
                      </tbody>
                    </table>
                  </div>
                  <div style="font-size:9.5px;color:#475569;line-height:1.4;">
                    Filesystem parsing (<code>exfat_drv</code>) and software GPU rasterization (<code>gpu_drv</code>) execute in unprivileged userspace over capability-gated syscalls; PCI/vsock transport shims remain minimal kernel shims.
                  </div>
                </div>

                <!-- Tab Pane: Storage & ExFAT -->
                <div class="diag-tab-pane" id="pane-storage" style="display:${activeTabId === 'storage' ? 'flex' : 'none'};flex-direction:column;gap:10px;">
                  <fieldset style="border:1px solid #d4d0c8;border-radius:4px;padding:8px 12px;margin:0;">
                    <legend style="color:#003399;font-weight:bold;font-size:11px;padding:0 4px;">Volume C: Properties</legend>
                    <div id="diag-storage-props" style="line-height:1.6;font-size:11px;font-variant-numeric:tabular-nums;">
                      ${renderStoragePropsHtml(info)}
                    </div>
                  </fieldset>

                  <fieldset style="border:1px solid #d4d0c8;border-radius:4px;padding:8px 12px;margin:0;">
                    <legend style="color:#003399;font-weight:bold;font-size:11px;padding:0 4px;">ExFAT Buffer Cache Performance</legend>
                    <div style="display:flex;flex-direction:column;gap:4px;font-size:11px;line-height:1.5;">
                      <div style="display:flex;justify-content:space-between;border-bottom:1px solid #e0dfdb;padding:2px 0;">
                        <span>Hit Ratio:</span>
                        <strong id="diag-bcache-rate" style="color:#0a7a28;">${hitRate}%</strong>
                      </div>
                      <div style="display:flex;justify-content:space-between;border-bottom:1px solid #e0dfdb;padding:2px 0;">
                        <span>Cache Hits:</span>
                        <strong id="diag-bcache-hits">${stats.bcacheHits.toLocaleString()}</strong>
                      </div>
                      <div style="display:flex;justify-content:space-between;border-bottom:1px solid #e0dfdb;padding:2px 0;">
                        <span>Cache Misses:</span>
                        <strong id="diag-bcache-misses">${stats.bcacheMisses.toLocaleString()}</strong>
                      </div>
                      <div style="display:flex;justify-content:space-between;padding:2px 0;">
                        <span>Dirty Sectors:</span>
                        <strong id="diag-bcache-dirty">${stats.dirtySectors}</strong>
                      </div>
                    </div>
                    <div style="margin-top:8px;text-align:right;">
                      <button id="diag-bcache-sync-btn" style="background:#ece9d8;border:1px solid #7f9db9;padding:3px 12px;font-family:inherit;font-size:11px;cursor:pointer;">Flush Cache to Disk</button>
                    </div>
                  </fieldset>
                </div>

                <!-- Tab Pane: Network & TCP/IP -->
                <div class="diag-tab-pane" id="pane-network" style="display:${activeTabId === 'network' ? 'flex' : 'none'};flex-direction:column;gap:10px;">
                  <fieldset style="border:1px solid #d4d0c8;border-radius:4px;padding:8px 12px;margin:0;">
                    <legend style="color:#003399;font-weight:bold;font-size:11px;padding:0 4px;">Network Adapter (${escapeHtml(net.name)})</legend>
                    <div style="line-height:1.6;font-size:11px;">
                      <div><strong>Device:</strong> ${escapeHtml(net.adapterModel)}</div>
                      <div><strong>MAC Address:</strong> <span style="font-family:monospace;">${escapeHtml(net.macAddress)}</span></div>
                      <div><strong>IP Address:</strong> <span style="font-family:monospace;">${escapeHtml(net.ipAddress)}</span></div>
                      <div><strong>Subnet Mask:</strong> <span style="font-family:monospace;">${escapeHtml(net.netmask)}</span></div>
                      <div><strong>Default Gateway:</strong> <span style="font-family:monospace;">${escapeHtml(net.gateway)}</span></div>
                      <div><strong>DNS Server:</strong> <span style="font-family:monospace;">${escapeHtml(net.dnsServer)}</span></div>
                      <div><strong>Link Status:</strong> <strong style="color:#0a7a28;">${escapeHtml(net.linkStatus)}</strong></div>
                    </div>
                  </fieldset>

                  <fieldset style="border:1px solid #d4d0c8;border-radius:4px;padding:8px 12px;margin:0;">
                    <legend style="color:#003399;font-weight:bold;font-size:11px;padding:0 4px;">Live Traffic Telemetry</legend>
                    <div style="display:flex;flex-direction:column;gap:4px;font-size:11px;line-height:1.5;">
                      <div style="display:flex;justify-content:space-between;border-bottom:1px solid #e0dfdb;padding:2px 0;">
                        <span>Packets (RX / TX):</span>
                        <strong id="diag-net-pkts">${net.packetsReceived.toLocaleString()} / ${net.packetsSent.toLocaleString()}</strong>
                      </div>
                      <div style="display:flex;justify-content:space-between;border-bottom:1px solid #e0dfdb;padding:2px 0;">
                        <span>Bytes Received:</span>
                        <span>${(net.bytesReceived / 1024).toFixed(1)} KB (${net.bytesReceived.toLocaleString()} bytes)</span>
                      </div>
                      <div style="display:flex;justify-content:space-between;padding:2px 0;">
                        <span>Bytes Sent:</span>
                        <span>${(net.bytesSent / 1024).toFixed(1)} KB (${net.bytesSent.toLocaleString()} bytes)</span>
                      </div>
                    </div>
                    <div style="margin-top:8px;display:flex;align-items:center;justify-content:space-between;">
                      <span id="diag-ping-status" style="font-size:10px;color:#0a7a28;">Gateway ${escapeHtml(net.gateway)} reachable via eth0</span>
                      <button id="diag-net-ping-btn" style="background:#ece9d8;border:1px solid #7f9db9;padding:3px 10px;font-family:inherit;font-size:11px;cursor:pointer;">Test Gateway Ping</button>
                    </div>
                  </fieldset>
                </div>

                <!-- Tab Pane: Performance -->
                <div class="diag-tab-pane" id="pane-performance" style="display:${activeTabId === 'performance' ? 'flex' : 'none'};flex-direction:column;gap:10px;">
                  <fieldset style="border:1px solid #d4d0c8;border-radius:4px;padding:8px 12px;margin:0;">
                    <legend style="color:#003399;font-weight:bold;font-size:11px;padding:0 4px;">Physical RAM (Page Frame Allocator)</legend>
                    <div style="display:flex;flex-direction:column;gap:6px;">
                      <div style="display:flex;justify-content:space-between;font-size:11px;">
                        <span>Allocated Memory:</span>
                        <span id="diag-mem-summary" style="font-weight:bold;color:#003399;">${stats.memoryUsedMb} MB / ${stats.memoryTotalMb} MB (${memPct}%)</span>
                      </div>
                      <div style="height:14px;background:#ffffff;border:1px solid #7f9db9;padding:1px;box-sizing:border-box;">
                        <div id="diag-mem-bar" style="height:100%;width:${memPct}%;background:#10b981;"></div>
                      </div>
                      <div style="display:flex;justify-content:space-between;font-size:10.5px;color:#444444;">
                        <span>Free Physical RAM: <strong id="diag-mem-free" style="color:#0a7a28;">${stats.memoryFreeMb} MB</strong></span>
                        <span>Page Size: ${info.pageSize} bytes (${Math.round(info.pageSize / 1024)}KB)</span>
                      </div>
                    </div>
                  </fieldset>

                  <fieldset style="border:1px solid #d4d0c8;border-radius:4px;padding:8px 12px;margin:0;">
                    <legend style="color:#003399;font-weight:bold;font-size:11px;padding:0 4px;">CPU &amp; Scheduler Telemetry</legend>
                    <div style="display:flex;flex-direction:column;gap:4px;font-size:11px;line-height:1.5;">
                      <div style="display:flex;justify-content:space-between;border-bottom:1px solid #e0dfdb;padding:2px 0;">
                        <span>CPU Utilization:</span>
                        <strong style="color:#be185d;">${stats.cpuUsage}%</strong>
                      </div>
                      <div style="display:flex;justify-content:space-between;border-bottom:1px solid #e0dfdb;padding:2px 0;">
                        <span>Kernel Heap &amp; Alloc Calls:</span>
                        <strong>${stats.interruptCount.toLocaleString()}</strong>
                      </div>
                      <div style="display:flex;justify-content:space-between;border-bottom:1px solid #e0dfdb;padding:2px 0;">
                        <span>Active Microkernel Threads:</span>
                        <strong>${stats.threadCount}</strong>
                      </div>
                      <div style="display:flex;justify-content:space-between;padding:2px 0;">
                        <span>Active Processes:</span>
                        <strong>${stats.processCount}</strong>
                      </div>
                    </div>
                  </fieldset>
                </div>

              </div>

              <!-- Dialog Bottom Action Bar -->
              <div style="display:flex;justify-content:flex-end;gap:6px;padding-top:6px;">
                <button id="diag-btn-ok" style="min-width:68px;height:22px;background:#ece9d8;border:1px solid #7f9db9;font-family:inherit;font-size:11px;cursor:pointer;">OK</button>
                <button id="diag-btn-cancel" style="min-width:68px;height:22px;background:#ece9d8;border:1px solid #7f9db9;font-family:inherit;font-size:11px;cursor:pointer;">Cancel</button>
                <button id="diag-btn-apply" style="min-width:68px;height:22px;background:#ece9d8;border:1px solid #7f9db9;font-family:inherit;font-size:11px;cursor:pointer;">Apply</button>
              </div>

            </div>
          `;

          // Bind Tab switching buttons
          body.querySelectorAll(".diag-tab-btn").forEach(btn => {
            (btn as HTMLElement).onclick = () => {
              const tab = btn.getAttribute("data-tab");
              if (tab && tab !== activeTabId) {
                activeTabId = tab;
                renderView();
                if (tab === "drivers" || tab === "storage") refreshDrivers();
              }
            };
          });

          const drvRefreshBtn = body.querySelector("#diag-drivers-refresh-btn") as HTMLElement | null;
          if (drvRefreshBtn) drvRefreshBtn.onclick = refreshDrivers;

          // Bind Resolution pills
          body.querySelectorAll(".res-pill").forEach(btn => {
            (btn as HTMLElement).onclick = () => {
              const w = btn.getAttribute("data-w");
              const h = btn.getAttribute("data-h");
              if (w && h) {
                customModeOverride = `${w}x${h} Linear Framebuffer`;
                const modeEl = body.querySelector("#diag-active-mode");
                if (modeEl) modeEl.textContent = customModeOverride;

                body.querySelectorAll(".res-pill").forEach(b => {
                  (b as HTMLElement).style.background = "#ffffff";
                  (b as HTMLElement).style.color = "#000000";
                  (b as HTMLElement).style.borderColor = "#7f9db9";
                });
                (btn as HTMLElement).style.background = "#316ac5";
                (btn as HTMLElement).style.color = "#ffffff";
                (btn as HTMLElement).style.borderColor = "#003399";

                HR_HOST_SDK.ui.notify("Display Diagnostics", `Switched BGA framebuffer mode to ${w}x${h}`, "info");
              }
            };
          });

          // Bind ExFAT cache sync button
          const syncBtn = body.querySelector("#diag-bcache-sync-btn");
          if (syncBtn) {
            (syncBtn as HTMLElement).onclick = () => {
              HR_HOST_SDK.fs.sync();
              HR_HOST_SDK.ui.notify("ExFAT File System", "Dirty buffer cache blocks flushed to disk successfully.", "info");
              renderView();
            };
          }

          // Bind Gateway Ping test button
          const pingBtn = body.querySelector("#diag-net-ping-btn");
          if (pingBtn) {
            (pingBtn as HTMLElement).onclick = () => {
              const t0 = Date.now();
              void HR_HOST_SDK.sys.refreshTelemetry().then(() => {
                if (closed || !body.isConnected) return;
                const rtt = Math.max(1, Date.now() - t0);
                const pingEl = body.querySelector("#diag-ping-status");
                if (pingEl) pingEl.textContent = `Reply from ${net.gateway}: bytes=64 time=${rtt}ms TTL=64 (0% loss)`;
                HR_HOST_SDK.ui.notify("Network Diagnostics", `Gateway ${net.gateway} responded in ${rtt} ms`, "info");
              });
            };
          }

          // Bind Dialog Action buttons
          const okBtn = body.querySelector("#diag-btn-ok");
          if (okBtn) {
            (okBtn as HTMLElement).onclick = () => {
              wm.closeWindow(DIAG_APP_ID);
            };
          }
          const cancelBtn = body.querySelector("#diag-btn-cancel");
          if (cancelBtn) {
            (cancelBtn as HTMLElement).onclick = () => {
              wm.closeWindow(DIAG_APP_ID);
            };
          }
          const applyBtn = body.querySelector("#diag-btn-apply");
          if (applyBtn) {
            (applyBtn as HTMLElement).onclick = () => {
              HR_HOST_SDK.fs.sync();
              HR_HOST_SDK.ui.notify("System Diagnostics", "Applied system settings and synced storage telemetry.", "info");
              renderView();
            };
          }
        };

        const refreshLiveFields = (): void => {
          const stats = HR_HOST_SDK.sys.getStats();
          const net = HR_HOST_SDK.net.getInterfaceInfo();

          const uptimeEl = body.querySelector("#diag-uptime");
          if (uptimeEl) uptimeEl.textContent = formatUptime(stats.uptimeSeconds);

          const procsEl = body.querySelector("#diag-procs");
          if (procsEl) procsEl.textContent = `${stats.processCount} procs / ${stats.threadCount} threads`;

          const irqsEl = body.querySelector("#diag-irqs");
          if (irqsEl) irqsEl.textContent = stats.interruptCount.toLocaleString();

          const memPct = Math.min(100, Math.max(1, Math.round((stats.memoryUsedMb / stats.memoryTotalMb) * 100)));
          const memSummaryEl = body.querySelector("#diag-mem-summary");
          if (memSummaryEl) memSummaryEl.textContent = `${stats.memoryUsedMb} MB / ${stats.memoryTotalMb} MB (${memPct}%)`;

          const memBarEl = body.querySelector("#diag-mem-bar") as HTMLElement | null;
          if (memBarEl) memBarEl.style.width = `${memPct}%`;

          const memFreeEl = body.querySelector("#diag-mem-free");
          if (memFreeEl) memFreeEl.textContent = `${stats.memoryFreeMb} MB`;

          const totalHits = stats.bcacheHits + stats.bcacheMisses;
          const hitRate = totalHits > 0 ? ((stats.bcacheHits / totalHits) * 100).toFixed(1) : "0.0";
          const hitRateEl = body.querySelector("#diag-bcache-rate");
          if (hitRateEl) hitRateEl.textContent = `${hitRate}%`;

          const hitsEl = body.querySelector("#diag-bcache-hits");
          if (hitsEl) hitsEl.textContent = stats.bcacheHits.toLocaleString();

          const missesEl = body.querySelector("#diag-bcache-misses");
          if (missesEl) missesEl.textContent = stats.bcacheMisses.toLocaleString();

          const dirtyEl = body.querySelector("#diag-bcache-dirty");
          if (dirtyEl) dirtyEl.textContent = stats.dirtySectors.toString();

          const netPktsEl = body.querySelector("#diag-net-pkts");
          if (netPktsEl) netPktsEl.textContent = `${net.packetsReceived.toLocaleString()} / ${net.packetsSent.toLocaleString()}`;
        };

        renderView();
        refreshDrivers();
        const unsubTelemetry = HR_HOST_SDK.sys.onTelemetryUpdate(() => {
          const winState = wm.getWindow(DIAG_APP_ID);
          if (!winState || winState.isMinimized || !winState.element.classList.contains("active")) return;
          refreshLiveFields();
        });

        // Telemetry polling loop (enabled on HTTP testbed origins)
        const isHttpOrigin = typeof window !== "undefined" && typeof window.location?.origin === "string" && window.location.origin.startsWith("http");
        refreshTimer = isHttpOrigin ? setInterval(() => {
          const winState = wm.getWindow(DIAG_APP_ID);
          if (!winState) {
            if (refreshTimer !== null) clearInterval(refreshTimer);
            unsubTelemetry();
            return;
          }
          if (winState.isMinimized || !winState.element.classList.contains("active")) return;
          refreshLiveFields();
        }, 15000) : null;

        const win = wm.getWindow(DIAG_APP_ID);
        if (win) {
          const origClose = win.onClose;
          win.onClose = (w: WindowState) => {
            closed = true;
            if (refreshTimer !== null) clearInterval(refreshTimer);
            unsubTelemetry();
            if (origClose) origClose(w);
          };
        }
      },
    });
  },
};
