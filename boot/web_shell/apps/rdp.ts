/**
 * HR-OS Remote Desktop Connection Application
 * ============================================
 * Remote Desktop Service (TCP 3389) client interface.
 */

import { AppDefinition, AppId, StartMenuSlot, WindowManagerInterface, escapeHtml } from '../core/types';
import { SVG_ICONS } from '../ui/icons';

const RDP_SERVICE_LABEL = 'Remote Desktop Service (TCP 3389)';

const MONITOR_LINK_SVG = `<svg xmlns="http://www.w3.org/2000/svg" width="22" height="22" viewBox="0 0 24 24" fill="none" style="display:block;flex-shrink:0;"><rect x="2" y="3" width="13" height="10" rx="1.2" fill="#dbeafe" stroke="#1d4ed8" stroke-width="1.5"/><rect x="9" y="10" width="13" height="10" rx="1.2" fill="#e0f2fe" stroke="#0284c7" stroke-width="1.5"/><path d="M6 16h3m6-9h3" stroke="#64748b" stroke-width="1.4" stroke-linecap="round"/></svg>`;

export const RdpApp: AppDefinition = {
  id: AppId.Rdp,
  name: 'Remote Desktop Connection',
  subtitle: 'Remote Access Client',
  category: 'Network',
  binaryPath: '/bin/remotedesk.elf',
  iconSvg: SVG_ICONS.xpTabRdp,
  iconBg: '#0284c7',
  iconGlow: '#888888',
  defaultWidth: 410,
  defaultHeight: 168,
  startMenuSlot: StartMenuSlot.SystemRight,
  startMenuLabel: 'Remote Desktop',
  startMenuBold: true,
  desktopShortcut: false,
  cliAliases: ['remotedesk', 'remotedesk.elf', 'rdp'],
  hotkeys: ['ScrollLock', 'scrolllock', 'Scroll_Lock', 'w', 'W', 'KeyW', 'y', 'Y', 'KeyY'],
  launch: (wm) => {
    wm.openWindow({
      id: AppId.Rdp,
      title: 'Remote Desktop Connection',
      iconSvg: SVG_ICONS.xpTabRdp,
      iconBg: '#0284c7',
      width: 410,
      height: 168,
      maximizable: false,
      x: 124,
      y: 332,
      customHeaderHtml: `
        <div class="window-header" style="padding:0 2px 0 3px;">
          <div class="window-title" style="margin-left:0;display:flex;align-items:center;gap:4px;">
            <span class="window-title-icon" style="width:16px;height:16px;display:flex;align-items:center;">${SVG_ICONS.xpTabRdp}</span>
            <span style="font-family:DejaVu Sans,sans-serif;font-size:12px;font-weight:bold;color:#ffffff;">Remote Desktop Connection</span>
          </div>
          <div class="window-drag-region" style="flex:1;height:100%;"></div>
          <div class="window-controls" style="gap:2px;margin-right:0;">
            <button class="win-btn win-btn-help" title="Help" style="font-family:DejaVu Sans,sans-serif;font-size:12px;font-weight:bold;">?</button>
            <button class="win-btn win-btn-close" title="Close">${SVG_ICONS.winClose}</button>
          </div>
        </div>
      `,
      contentRenderer: (body) => {
        body.style.background = '#ece9d8';
        body.style.backgroundColor = '#ece9d8';
        body.style.boxSizing = 'border-box';
        body.style.width = '100%';
        body.style.height = '100%';
        body.style.border = '1px solid #7f9db9';
        body.style.borderRadius = '0';
        body.style.boxShadow = 'none';

        let showOptions = false;
        let isConnectedSession = false;
        let targetHost = '10.0.2.2';
        let userName = 'Administrator';
        const PRESET_HOSTS = ['10.0.2.2', '10.0.2.15', '127.0.0.1'];

        const renderView = () => {
          const hostSdk = window.hrOs;
          const sysInfo = hostSdk?.sys ? hostSdk.sys.getSystemInfo() : null;
          const sysStats = hostSdk?.sys ? hostSdk.sys.getStats() : null;

          const safeHost = escapeHtml(targetHost);
          const safeUser = escapeHtml(userName);

          if (isConnectedSession) {
            body.innerHTML = `
              <div class="rdp-container xp-rdp-container" style="display:flex;flex-direction:column;height:100%;background-color:#0f172a;border:1px solid #7f9db9;box-sizing:border-box;color:#e2e8f0;font-family:DejaVu Sans,sans-serif;font-size:11px;user-select:none;font-variant-numeric:tabular-nums;">
                <div style="background-color:#0054e3;color:#ffffff;padding:3px 8px;display:flex;justify-content:space-between;align-items:center;font-weight:bold;font-size:10.5px;">
                  <span>Connected to ${safeHost}:3389 (${safeUser})</span>
                  <button id="rdp-disconnect-btn" style="background-color:#e0432f;color:#ffffff;border:1px solid #ffffff;padding:1px 6px;font-size:10px;cursor:pointer;font-weight:bold;">Disconnect</button>
                </div>
                <div style="padding:8px 10px;flex:1;display:flex;flex-direction:column;gap:6px;font-family:DejaVu Sans Mono,monospace;font-size:10.5px;">
                  <div style="color:#4ade80;">[RDP-SESSION] TLS 1.3 Channel -&gt; ${safeHost}</div>
                  <div>Remote Host: <strong>${escapeHtml(sysInfo ? sysInfo.cpuModel : 'x86_64 Microkernel Gateway')}</strong></div>
                  <div>Display: ${escapeHtml(sysInfo ? sysInfo.activeResolution : '800x600 (32-bit)')} &#8226; RAM: ${sysStats ? sysStats.memoryUsedMb + '/' + sysStats.memoryTotalMb + ' MB' : 'Active'}</div>
                  <div>Processes: ${sysStats ? sysStats.processCount : 6} &#8226; Uptime: ${sysStats ? sysStats.uptimeSeconds + 's' : 'Online'}</div>
                </div>
              </div>
            `;
            const discBtn = body.querySelector('#rdp-disconnect-btn') as HTMLElement | null;
            if (discBtn) {
              discBtn.onclick = () => {
                isConnectedSession = false;
                renderView();
              };
            }
            return;
          }

          body.innerHTML = `
            <div class="rdp-container xp-rdp-container" style="display:flex;flex-direction:column;height:100%;background-color:#ece9d8;border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;position:relative;color:#111827;font-family:DejaVu Sans,sans-serif;font-size:11px;user-select:none;">

              <!-- Compact Connection Header -->
              <div style="background-color:#ffffff;border-bottom:1px solid #d0d0bf;padding:7px 12px;display:flex;align-items:center;gap:10px;box-sizing:border-box;">
                ${MONITOR_LINK_SVG}
                <div style="font-size:11px;font-weight:bold;color:#0a246a;font-variant-numeric:tabular-nums;">${RDP_SERVICE_LABEL}</div>
              </div>

              <!-- Form Content -->
              <div style="padding:10px 10px 8px 12px;display:flex;flex-direction:column;gap:10px;flex:1;box-sizing:border-box;">
                <div style="display:flex;align-items:center;gap:6px;margin-top:2px;">
                  <label for="rdp-target-input" style="width:66px;font-size:11px;color:#111827;font-family:DejaVu Sans,sans-serif;"><u>C</u>omputer:</label>
                  <div style="width:248px;position:relative;display:flex;">
                    <input type="text" id="rdp-target-input" value="${safeHost}" style="flex:1;height:22px;border:1px solid #7f9db9;background-color:#ffffff;padding:0 6px;font-family:DejaVu Sans,sans-serif;font-size:11px;font-variant-numeric:tabular-nums;outline:none;color:#111827;" />
                    <button id="rdp-dropdown-btn" style="width:18px;height:22px;background-color:#ece9d8;box-shadow: none;border:1px solid #7f9db9;border-left:none;cursor:pointer;font-size:9px;color:#334155;">&#9662;</button>
                  </div>
                </div>

                ${showOptions ? `
                  <div style="border:1px solid #d0d0bf;border-radius: 0;padding:8px 10px;display:flex;flex-direction:column;gap:6px;background-color:#ffffff;">
                    <div style="font-weight:bold;color:#0a246a;">Logon settings</div>
                    <div style="display:flex;align-items:center;gap:6px;">
                      <label for="rdp-user-input" style="width:66px;color:#475569;">User name:</label>
                      <input type="text" id="rdp-user-input" value="${safeUser}" style="flex:1;height:20px;border:1px solid #7f9db9;padding:0 4px;font-size:11px;color:#111827;" />
                    </div>
                  </div>
                ` : ''}

                <!-- Button Bar -->
                <div style="display:flex;justify-content:flex-end;padding-right:8px;gap:6px;margin-top:auto;">
                  <button id="rdp-connect-btn" style="width:74px;height:23px;background-color:#ece9d8;border:1px solid #003c74;box-shadow: none;border-radius: 0;font-family:DejaVu Sans,sans-serif;font-size:11px;font-weight:bold;cursor:pointer;box-sizing:border-box;color:#111827;">Connect</button>
                  <button id="rdp-cancel-btn" style="width:74px;height:23px;background-color:#ece9d8;border:1px solid #7f9db9;box-shadow: none;border-radius: 0;font-family:DejaVu Sans,sans-serif;font-size:11px;cursor:pointer;box-sizing:border-box;color:#111827;">Cancel</button>
                  <button id="rdp-help-btn" style="width:74px;height:23px;background-color:#ece9d8;border:1px solid #7f9db9;box-shadow: none;border-radius: 0;font-family:DejaVu Sans,sans-serif;font-size:11px;cursor:pointer;box-sizing:border-box;color:#111827;">Help</button>
                  <button id="rdp-options-btn" style="width:84px;height:23px;background-color:#ece9d8;border:1px solid #7f9db9;box-shadow: none;border-radius: 0;font-family:DejaVu Sans,sans-serif;font-size:11px;cursor:pointer;box-sizing:border-box;color:#111827;">${showOptions ? 'Options &lt;&lt;' : 'Options &gt;&gt;'}</button>
                </div>
              </div>

            </div>
          `;

          const inputHost = body.querySelector('#rdp-target-input') as HTMLInputElement | null;
          if (inputHost) {
            inputHost.onchange = () => { targetHost = inputHost.value; };
          }

          const dropdownBtn = body.querySelector('#rdp-dropdown-btn') as HTMLElement | null;
          if (dropdownBtn) {
            dropdownBtn.onclick = () => {
              const curIdx = PRESET_HOSTS.indexOf(targetHost);
              targetHost = PRESET_HOSTS[(curIdx + 1) % PRESET_HOSTS.length];
              if (inputHost) inputHost.value = targetHost;
            };
          }

          const winEl = body.closest('.window-frame');
          const hdrHelpBtn = winEl?.querySelector('.win-btn-help') as HTMLElement | null;
          if (hdrHelpBtn) {
            hdrHelpBtn.onclick = () => {
              wm.notify(RDP_SERVICE_LABEL, 'info', 'Remote Desktop Help');
            };
          }

          const inputUser = body.querySelector('#rdp-user-input') as HTMLInputElement | null;
          if (inputUser) {
            inputUser.onchange = () => { userName = inputUser.value; };
          }

          const cancelBtn = body.querySelector('#rdp-cancel-btn') as HTMLElement | null;
          if (cancelBtn) {
            cancelBtn.onclick = () => wm.closeWindow(AppId.Rdp);
          }

          const optionsBtn = body.querySelector('#rdp-options-btn') as HTMLElement | null;
          if (optionsBtn) {
            optionsBtn.onclick = () => {
              showOptions = !showOptions;
              const win = wm.getWindow(AppId.Rdp);
              if (win) {
                win.height = showOptions ? 236 : 168;
                win.element.style.height = `${win.height}px`;
              }
              renderView();
            };
          }

          const helpBtn = body.querySelector('#rdp-help-btn') as HTMLElement | null;
          if (helpBtn) {
            helpBtn.onclick = () => {
              wm.notify(RDP_SERVICE_LABEL, 'info', 'Remote Desktop Help');
            };
          }

          const connectBtn = body.querySelector('#rdp-connect-btn') as HTMLElement | null;
          if (connectBtn) {
            connectBtn.onclick = () => {
              const target = inputHost ? inputHost.value.trim() : targetHost;
              targetHost = target || '10.0.2.2';
              const iface = hostSdk && hostSdk.net ? hostSdk.net.getInterfaceInfo() : null;
              const linkOk = !iface || !iface.linkStatus || !iface.linkStatus.toLowerCase().includes('down');
              if (linkOk) {
                isConnectedSession = true;
                const win = wm.getWindow(AppId.Rdp);
                if (win && win.height < 196) {
                  win.height = 196;
                  win.element.style.height = '196px';
                }
                wm.notify(`Connected to ${targetHost}:3389 via eth0`, 'info', 'Remote Desktop');
                renderView();
              } else {
                wm.notify(`Cannot connect to ${targetHost}: Network adapter is down.`, 'error', 'Remote Desktop');
              }
            };
          }
        };

        renderView();
      }
    });
  }
};
