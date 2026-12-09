/**
 * HR-OS Local Area Connection Status
 * ==================================
 * Network status dialog showing link speed, duration, and live packet activity.
 * Directly integrates with HR-OS Host SDK network interface telemetry.
 */

import { AppDefinition, AppId, HrNetworkInterface, StartMenuSlot, WINDOW_CLOSE_HOOKS, WindowManagerInterface, WindowState, escapeHtml } from "../core/types";
import { HR_HOST_SDK } from "../core/hr_host_sdk";
import { SVG_ICONS } from "../ui/icons";
import { AUDIO_ENGINE } from "../core/audio";

// Strongly-typed constants
const NET_APP_ID = AppId.NetworkStatus;
const NET_APP_TITLE = "Local Area Connection Status";
const STATUS_CONNECTED = "Connected";
const STATUS_DISCONNECTED = "Disconnected";
const DEFAULT_SPEED = "1000.0 Mbps (Gigabit)";
const COLOR_LED_ACTIVE = "#22c55e";
const COLOR_LED_DIM = "#334155";

function renderTerminalMonitorSvg(ledId: string, screenColor: string, isTx: boolean): string {
  const arrowPath = isTx ? "M14 5 L17 8 H15 V12 H13 V8 H11 Z" : "M14 13 L11 10 H13 V6 H15 V10 H17 Z";
  return `<svg xmlns="http://www.w3.org/2000/svg" width="28" height="24" viewBox="0 0 28 24" style="display:block;"><rect x="3" y="2" width="22" height="15" rx="1.5" fill="#cbd5e1" stroke="#475569" stroke-width="1.2"/><rect id="${ledId}" x="5" y="4" width="18" height="11" fill="${screenColor}"/><path d="${arrowPath}" fill="#0f172a" opacity="0.55"/><rect x="11" y="17" width="6" height="3" fill="#94a3b8"/><line x1="7" y1="20.5" x2="21" y2="20.5" stroke="#475569" stroke-width="1.6"/><line x1="14" y1="20.5" x2="14" y2="23" stroke="#64748b" stroke-width="1.4"/><line x1="4" y1="23" x2="24" y2="23" stroke="#64748b" stroke-width="1.4"/></svg>`;
}

export function formatNetworkBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx++;
  }
  if (unitIdx === 0) return `${Math.round(value)} B`;
  const decimals = value >= 100 ? 1 : 2;
  return `${value.toFixed(decimals)} ${units[unitIdx]}`;
}

type ActiveTab = "general" | "support";

export const NetworkStatusApp: AppDefinition = {
  id: NET_APP_ID,
  name: "Network Connections",
  subtitle: "Local Area Connection",
  binaryPath: "/bin/network.elf",
  iconSvg: SVG_ICONS.xpNetworkOffline,
  iconBg: "transparent",
  category: "System",
  startMenuSlot: StartMenuSlot.SystemRight,
  startMenuLabel: "Network Status",
  startMenuBold: true,
  desktopShortcut: false,
  desktopShortcutLabel: "My Network Places",
  cliAliases: ["network", "network.elf", "netstatus"],
  hotkeys: ["F12", "f12", "=", "Equal"],
  trayBadgeHtml: `<span style="width:15px;height:15px;display:inline-flex;align-items:center;justify-content:center;">${SVG_ICONS.xpNetworkOffline}</span>`,
  launch: (wm: WindowManagerInterface) => {
    const existing = wm.getWindow(NET_APP_ID);
    if (existing && existing.contentRendered) {
      wm.focusWindow(NET_APP_ID);
      return;
    }

    AUDIO_ENGINE.playClick();

    let currentTab: ActiveTab = "general";
    let isAdapterEnabled = true;

    wm.openWindow({
      id: NET_APP_ID,
      appId: NET_APP_ID,
      title: NET_APP_TITLE,
      iconSvg: SVG_ICONS.network,
      width: 380,
      height: 384,
      maximizable: false,
      x: 210,
      y: 100,
      contentRenderer: (body: HTMLElement, winState: WindowState) => {
        body.style.background = "#ece9d8";
        body.style.backgroundColor = "#ece9d8";
        body.style.boxSizing = "border-box";
        body.style.width = "100%";
        body.style.height = "100%";
        body.style.border = "1px solid #7f9db9";
        body.style.borderRadius = "0";
        body.style.boxShadow = "none";
        body.style.color = "#111827";

        let updateInterval: ReturnType<typeof setInterval> | null = null;

        const getIfInfo = (): HrNetworkInterface => {
          return HR_HOST_SDK.net.getInterfaceInfo();
        };

        const calculateDuration = (): string => {
          const diffSec = HR_HOST_SDK.sys.getStats().uptimeSeconds;
          const hrs = Math.floor(diffSec / 3600);
          const mins = Math.floor((diffSec % 3600) / 60);
          const secs = diffSec % 60;
          return `${hrs.toString().padStart(2, "0")}:${mins.toString().padStart(2, "0")}:${secs.toString().padStart(2, "0")}`;
        };

        const showDetailsModal = (iface: HrNetworkInterface) => {
          if (typeof document !== "undefined" && typeof document.getElementById === "function") {
            document.getElementById("net-details-dialog")?.remove();
          }
          const modal = document.createElement("div");
          modal.id = "net-details-dialog";
          modal.style.cssText = `
            position: fixed;
            inset: 0;
            background: rgba(15, 23, 42, 0.55);
            display: flex;
            align-items: center;
            justify-content: center;
            z-index: 999999;
            font-family: DejaVu Sans, sans-serif;
            font-size: 11px;
            color: #111827;
          `;
          modal.innerHTML = `
            <div style="width:330px;background:#ece9d8;border:2px solid #0054e3;box-shadow: none;display:flex;flex-direction:column;">
              <div style="background-color:#0054e3;color:#ffffff;font-weight:bold;padding:4px 8px;display:flex;justify-content:space-between;align-items:center;">
                <span>Network Connection Details</span>
                <span id="net-modal-close-x" style="cursor:pointer;font-size:12px;">&#10005;</span>
              </div>
              <div style="padding:10px;display:flex;flex-direction:column;gap:8px;background:#ece9d8;">
                <div style="background:#ffffff;border:1px solid #7f9db9;padding:6px 8px;height:160px;overflow-y:auto;display:flex;flex-direction:column;gap:4px;font-variant-numeric:tabular-nums;">
                  <div style="display:flex;justify-content:space-between;border-bottom:1px solid #f1f5f9;padding:2px 0;">
                    <span style="color:#64748b;">Physical Address</span>
                    <span style="font-family:monospace;font-weight:bold;">${escapeHtml(iface.macAddress)}</span>
                  </div>
                  <div style="display:flex;justify-content:space-between;border-bottom:1px solid #f1f5f9;padding:2px 0;">
                    <span style="color:#64748b;">IP Address</span>
                    <span style="font-family:monospace;font-weight:bold;">${escapeHtml(iface.ipAddress)}</span>
                  </div>
                  <div style="display:flex;justify-content:space-between;border-bottom:1px solid #f1f5f9;padding:2px 0;">
                    <span style="color:#64748b;">Subnet Mask</span>
                    <span style="font-family:monospace;">${escapeHtml(iface.netmask)}</span>
                  </div>
                  <div style="display:flex;justify-content:space-between;border-bottom:1px solid #f1f5f9;padding:2px 0;">
                    <span style="color:#64748b;">Default Gateway</span>
                    <span style="font-family:monospace;">${escapeHtml(iface.gateway)}</span>
                  </div>
                  <div style="display:flex;justify-content:space-between;border-bottom:1px solid #f1f5f9;padding:2px 0;">
                    <span style="color:#64748b;">DHCP Server</span>
                    <span style="font-family:monospace;">10.0.2.2</span>
                  </div>
                  <div style="display:flex;justify-content:space-between;">
                    <span style="color:#64748b;">DNS Server</span>
                    <span style="font-family:monospace;">${escapeHtml(iface.dnsServer)}</span>
                  </div>
                </div>
                <div style="display:flex;justify-content:flex-end;">
                  <button id="net-modal-close-btn" style="min-width:70px;padding:3px 10px;border:1px solid #7f9db9;background:#ece9d8;color:#111827;cursor:pointer;border-radius: 0;">Close</button>
                </div>
              </div>
            </div>
          `;
          modal.onclick = (ev: MouseEvent) => {
            if (ev.target === modal) modal.remove();
          };
          document.body.appendChild(modal);

          const closeModal = () => modal.remove();
          const closeX = modal.querySelector("#net-modal-close-x") as HTMLElement | null;
          const closeBtn = modal.querySelector("#net-modal-close-btn") as HTMLElement | null;
          if (closeX) closeX.onclick = closeModal;
          if (closeBtn) closeBtn.onclick = closeModal;
        };

        const renderGeneralTabHtml = (iface: HrNetworkInterface, statusText: string, statusColor: string) => {
          const ledHex = isAdapterEnabled ? COLOR_LED_ACTIVE : COLOR_LED_DIM;
          return `
            <div style="border:1px solid #d0d0bf;border-radius: 0;padding:8px 10px;display:flex;flex-direction:column;gap:5px;background:#ffffff;color:#111827;">
              <div style="margin-top:-16px;background:#ffffff;padding:0 4px;width:fit-content;font-weight:bold;color:#0a246a;">
                Connection
              </div>
              <div style="display:flex;flex-direction:column;gap:4px;line-height:1.4;color:#111827;">
                <div style="display:flex;justify-content:space-between;">
                  <span style="color:#555555;">Status:</span>
                  <span style="font-weight:bold;color:${statusColor};">${statusText}</span>
                </div>
                <div style="display:flex;justify-content:space-between;">
                  <span style="color:#555555;">Duration:</span>
                  <span id="net-val-duration" style="color:#111827;font-weight:bold;min-width:68px;text-align:right;font-variant-numeric:tabular-nums;">${calculateDuration()}</span>
                </div>
                <div style="display:flex;justify-content:space-between;">
                  <span style="color:#555555;">Speed:</span>
                  <span style="color:#111827;font-variant-numeric:tabular-nums;">${isAdapterEnabled ? DEFAULT_SPEED : "0.0 Mbps"}</span>
                </div>
              </div>
            </div>

            <div style="border:1px solid #d0d0bf;border-radius: 0;padding:8px 10px;display:flex;flex-direction:column;gap:6px;background:#ffffff;color:#111827;">
              <div style="margin-top:-16px;background:#ffffff;padding:0 4px;width:fit-content;font-weight:bold;color:#0a246a;">
                Activity
              </div>
              <div style="display:flex;justify-content:space-between;align-items:center;padding:2px 0;">
                <span style="width:68px;"></span>
                <div style="flex:1;display:flex;flex-direction:column;align-items:center;gap:2px;">
                  <span style="font-size:10px;color:#555555;">Sent</span>
                  <div id="net-mon-sent" style="display:flex;align-items:center;justify-content:center;">
                    ${renderTerminalMonitorSvg("net-led-sent", ledHex, true)}
                  </div>
                </div>
                <div style="flex:1;display:flex;flex-direction:column;align-items:center;gap:2px;">
                  <span style="font-size:10px;color:#555555;">Received</span>
                  <div id="net-mon-recv" style="display:flex;align-items:center;justify-content:center;">
                    ${renderTerminalMonitorSvg("net-led-recv", ledHex, false)}
                  </div>
                </div>
              </div>
              <div style="display:flex;justify-content:space-between;align-items:center;border-top:1px solid #e2e8f0;padding-top:4px;line-height:1.4;color:#111827;font-size:10.5px;">
                <span style="color:#555555;width:68px;">Packets:</span>
                <span id="net-pkts-sent" style="flex:1;min-width:86px;text-align:center;font-family:monospace;font-weight:bold;font-variant-numeric:tabular-nums;">${isAdapterEnabled ? iface.packetsSent.toLocaleString() : "0"}</span>
                <span id="net-pkts-recv" style="flex:1;min-width:86px;text-align:center;font-family:monospace;font-weight:bold;font-variant-numeric:tabular-nums;">${isAdapterEnabled ? iface.packetsReceived.toLocaleString() : "0"}</span>
              </div>
              <div style="display:flex;justify-content:space-between;align-items:center;line-height:1.4;color:#111827;font-size:10px;">
                <span style="color:#555555;width:68px;">Bytes:</span>
                <span id="net-bytes-sent" style="flex:1;min-width:86px;text-align:center;font-family:monospace;font-variant-numeric:tabular-nums;">${isAdapterEnabled ? formatNetworkBytes(iface.bytesSent) : "0 B"}</span>
                <span id="net-bytes-recv" style="flex:1;min-width:86px;text-align:center;font-family:monospace;font-variant-numeric:tabular-nums;">${isAdapterEnabled ? formatNetworkBytes(iface.bytesReceived) : "0 B"}</span>
              </div>
            </div>
          `;
        };

        const renderSupportTabHtml = (iface: HrNetworkInterface) => {
          return `
            <div style="border:1px solid #d0d0bf;border-radius: 0;padding:8px 10px;display:flex;flex-direction:column;gap:6px;background:#ffffff;color:#111827;">
              <div style="margin-top:-16px;background:#ffffff;padding:0 4px;width:fit-content;font-weight:bold;color:#0a246a;">
                Internet Protocol (TCP/IP)
              </div>
              <div style="display:flex;flex-direction:column;gap:4px;line-height:1.4;color:#111827;font-variant-numeric:tabular-nums;">
                <div style="display:flex;justify-content:space-between;">
                  <span style="color:#555555;">Address Type:</span>
                  <span style="font-weight:bold;color:#111827;">Assigned by DHCP</span>
                </div>
                <div style="display:flex;justify-content:space-between;">
                  <span style="color:#555555;">IP Address:</span>
                  <span style="font-family:monospace;font-size:11px;font-weight:bold;color:#111827;">${escapeHtml(iface.ipAddress)}</span>
                </div>
                <div style="display:flex;justify-content:space-between;">
                  <span style="color:#555555;">Subnet Mask:</span>
                  <span style="font-family:monospace;font-size:11px;color:#111827;">${escapeHtml(iface.netmask)}</span>
                </div>
                <div style="display:flex;justify-content:space-between;">
                  <span style="color:#555555;">Default Gateway:</span>
                  <span style="font-family:monospace;font-size:11px;color:#111827;">${escapeHtml(iface.gateway)}</span>
                </div>
              </div>
            </div>

            <div style="display:flex;justify-content:space-between;margin-top:auto;">
              <button id="net-btn-details" style="min-width:75px;height:23px;border:1px solid #003c74;background:#ece9d8;color:#111827;border-radius: 0;cursor:pointer;font-family:DejaVu Sans,sans-serif;font-size:11px;box-shadow: none;"><u>D</u>etails...</button>
              <button id="net-btn-repair" style="min-width:75px;height:23px;border:1px solid #003c74;background:#ece9d8;color:#111827;border-radius: 0;cursor:pointer;font-family:DejaVu Sans,sans-serif;font-size:11px;box-shadow: none;"><u>R</u>epair</button>
            </div>
          `;
        };

        const renderView = () => {
          const iface = getIfInfo();
          const isConnected = isAdapterEnabled;
          const statusText = isConnected ? STATUS_CONNECTED : STATUS_DISCONNECTED;
          const statusColor = isConnected ? "#16a34a" : "#dc2626";

          body.innerHTML = `
            <div class="network-container" style="font-family:DejaVu Sans,sans-serif;font-size:11px;color:#111827;background: #ece9d8; background-color: #ece9d8;border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;position:relative;height:100%;display:flex;flex-direction:column;padding:8px 10px;user-select:none;">
              <div style="display:flex;gap:2px;border-bottom:1px solid #7f9db9;padding-left:6px;background: #ece9d8; background-color: #ece9d8;">
                <div id="tab-btn-general" style="padding:4px 10px;background:${currentTab === "general" ? "#ffffff" : "#ece9d8"};color:#111827;border:1px solid ${currentTab === "general" ? "#7f9db9" : "transparent"};border-bottom:${currentTab === "general" ? "1px solid #ffffff" : "none"};border-top-left-radius: 0;border-top-right-radius: 0;margin-bottom:-1px;font-weight:${currentTab === "general" ? "bold" : "normal"};cursor:pointer;">
                  General
                </div>
                <div id="tab-btn-support" style="padding:4px 10px;background:${currentTab === "support" ? "#ffffff" : "#ece9d8"};color:#111827;border:1px solid ${currentTab === "support" ? "#7f9db9" : "transparent"};border-bottom:${currentTab === "support" ? "1px solid #ffffff" : "none"};border-top-left-radius: 0;border-top-right-radius: 0;margin-bottom:-1px;font-weight:${currentTab === "support" ? "bold" : "normal"};cursor:pointer;">
                  Support
                </div>
              </div>

              <div id="net-tab-body" style="flex:1;background: #ffffff; background-color: #ffffff;border:1px solid #7f9db9;box-sizing:border-box;color:#111827;border-top:none;padding:8px 12px;display:flex;flex-direction:column;gap:8px;">
                ${currentTab === "general" ? renderGeneralTabHtml(iface, statusText, statusColor) : renderSupportTabHtml(iface)}
              </div>

              <div style="display:flex;justify-content:flex-end;gap:6px;margin-top:6px;flex-shrink:0;background: #ece9d8; background-color: #ece9d8;">
                <button id="net-btn-props" style="min-width:75px;height:23px;border:1px solid #003c74;background:#ece9d8;color:#111827;border-radius: 0;cursor:pointer;font-family:DejaVu Sans,sans-serif;font-size:11px;box-shadow: none;"><u>P</u>roperties</button>
                <button id="net-btn-disable" style="min-width:75px;height:23px;border:1px solid #003c74;background:#ece9d8;color:#111827;border-radius: 0;cursor:pointer;font-family:DejaVu Sans,sans-serif;font-size:11px;box-shadow: none;"><u>${isAdapterEnabled ? "D" : "E"}</u>${isAdapterEnabled ? "isable" : "nable"}</button>
                <button id="net-btn-close" style="min-width:75px;height:23px;border:1px solid #003c74;background:#ece9d8;color:#111827;border-radius: 0;cursor:pointer;font-family:DejaVu Sans,sans-serif;font-size:11px;font-weight:bold;box-shadow: none;">Close</button>
              </div>
            </div>
          `;

          const tabGen = body.querySelector("#tab-btn-general") as HTMLElement | null;
          const tabSup = body.querySelector("#tab-btn-support") as HTMLElement | null;
          if (tabGen) {
            tabGen.onclick = () => {
              currentTab = "general";
              renderView();
            };
          }
          if (tabSup) {
            tabSup.onclick = () => {
              currentTab = "support";
              renderView();
            };
          }

          const btnClose = body.querySelector("#net-btn-close") as HTMLElement | null;
          if (btnClose) btnClose.onclick = () => wm.closeWindow(NET_APP_ID);

          const btnDisable = body.querySelector("#net-btn-disable") as HTMLElement | null;
          if (btnDisable) {
            btnDisable.onclick = () => {
              isAdapterEnabled = !isAdapterEnabled;
              AUDIO_ENGINE.playClick();
              const hostSdk = window.hrOs;
              if (hostSdk && hostSdk.ui) {
                hostSdk.ui.notify(
                  "Network Adapter",
                  isAdapterEnabled ? "Ethernet interface eth0 enabled." : "Ethernet interface eth0 disabled.",
                  isAdapterEnabled ? "info" : "warn"
                );
              }
              renderView();
            };
          }

          const btnProps = body.querySelector("#net-btn-props") as HTMLElement | null;
          if (btnProps) {
            btnProps.onclick = () => {
              const hostSdk = window.hrOs;
              if (hostSdk && hostSdk.ui) {
                hostSdk.ui.notify(
                  "Connection Properties",
                  `${iface.adapterModel} (${iface.ipAddress} / MAC ${iface.macAddress})`,
                  "info"
                );
              }
            };
          }

          const btnDetails = body.querySelector("#net-btn-details") as HTMLElement | null;
          if (btnDetails) {
            btnDetails.onclick = () => showDetailsModal(iface);
          }

          const btnRepair = body.querySelector("#net-btn-repair") as HTMLElement | null;
          if (btnRepair) {
            btnRepair.onclick = () => {
              AUDIO_ENGINE.playClick();
              const hostSdk = window.hrOs;
              if (hostSdk && hostSdk.ui) {
                hostSdk.ui.notify(
                  "Repair Connection",
                  "DHCP lease renewed successfully. ARP cache flushed for eth0 (10.0.2.15).",
                  "info"
                );
              }
              renderView();
            };
          }
        };

        const refreshTelemetryMetrics = () => {
          if (currentTab !== "general" || !isAdapterEnabled) return;
          const durationEl = body.querySelector("#net-val-duration") as HTMLElement | null;
          const sentPktsEl = body.querySelector("#net-pkts-sent") as HTMLElement | null;
          const recvPktsEl = body.querySelector("#net-pkts-recv") as HTMLElement | null;
          const sentBytesEl = body.querySelector("#net-bytes-sent") as HTMLElement | null;
          const recvBytesEl = body.querySelector("#net-bytes-recv") as HTMLElement | null;
          const ledSent = body.querySelector("#net-led-sent") as SVGElement | null;
          const ledRecv = body.querySelector("#net-led-recv") as SVGElement | null;

          const iface = getIfInfo();
          if (durationEl) durationEl.textContent = calculateDuration();
          if (sentPktsEl) sentPktsEl.textContent = iface.packetsSent.toLocaleString();
          if (recvPktsEl) recvPktsEl.textContent = iface.packetsReceived.toLocaleString();
          if (sentBytesEl) sentBytesEl.textContent = formatNetworkBytes(iface.bytesSent);
          if (recvBytesEl) recvBytesEl.textContent = formatNetworkBytes(iface.bytesReceived);

          if (ledSent) ledSent.setAttribute("fill", COLOR_LED_ACTIVE);
          if (ledRecv) ledRecv.setAttribute("fill", COLOR_LED_ACTIVE);
        };

        renderView();
        const unsubTelemetry = HR_HOST_SDK.sys.onTelemetryUpdate(() => {
          const curWin = wm.getWindow(NET_APP_ID);
          if (!curWin || curWin.isMinimized || !curWin.element.classList.contains("active")) return;
          refreshTelemetryMetrics();
        });

        const isHttpOrigin = typeof window !== "undefined" && typeof window.location?.origin === "string" && window.location.origin.startsWith("http");
        updateInterval = isHttpOrigin ? setInterval(() => {
          const curWin = wm.getWindow(NET_APP_ID);
          if (!curWin) {
            if (updateInterval) clearInterval(updateInterval);
            unsubTelemetry();
            return;
          }
          if (curWin.isMinimized || !curWin.element.classList.contains("active")) return;
          refreshTelemetryMetrics();
        }, 15000) : null;

        const onNetKeyDown = (e: KeyboardEvent): void => {
          if (e.defaultPrevented) return;
          if (!e.ctrlKey && !e.altKey && !e.metaKey && (e.key === "Escape" || e.key === "Esc")) {
            const detailsEl =
              typeof document !== "undefined" && typeof document.getElementById === "function"
                ? document.getElementById("net-details-dialog")
                : null;
            if (detailsEl) {
              e.preventDefault();
              e.stopPropagation();
              detailsEl.remove();
            }
          }
        };
        if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
          window.addEventListener("keydown", onNetKeyDown);
        }

        let cleanedUp = false;
        const cleanupNetworkStatus = (): void => {
          if (cleanedUp) return;
          cleanedUp = true;
          if (updateInterval) {
            clearInterval(updateInterval);
            updateInterval = null;
          }
          unsubTelemetry();
          if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
            window.removeEventListener("keydown", onNetKeyDown);
          }
          if (typeof document !== "undefined" && typeof document.getElementById === "function") {
            document.getElementById("net-details-dialog")?.remove();
          }
        };

        WINDOW_CLOSE_HOOKS.set(winState.element, cleanupNetworkStatus);
        const origClose = winState.onClose;
        winState.onClose = (w: WindowState) => {
          cleanupNetworkStatus();
          if (origClose) origClose(w);
        };
      },
    });
  },
};
