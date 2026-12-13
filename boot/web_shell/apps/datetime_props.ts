/**
 * HR-OS Date and Time Properties
 * ==============================
 * Date & Time applet with interactive monthly calendar,
 * live ticking analog clock drawn on HTML5 canvas, Time Zone switcher,
 * and Internet Time synchronization.
 */

import { AppDefinition, AppId, StartMenuSlot, WINDOW_CLOSE_HOOKS, WindowManagerInterface, WindowState, escapeHtml } from "../core/types";
import { SVG_ICONS } from "../ui/icons";
import { AUDIO_ENGINE } from "../core/audio";

// Strongly-typed constants
const DATETIME_APP_ID = AppId.DateTime;
const DATETIME_APP_TITLE = "Date and Time Properties";
const TIMEZONE_CONFIG_PATH = "/etc/timezone.conf";
const DEFAULT_NTP_SERVER = "pool.ntp.org";
export const MIN_CALENDAR_YEAR = 1970;
export const MAX_CALENDAR_YEAR = 2100;

export function clampCalendarYear(raw: string | number, fallback: number = 2026): number {
  const safeFallback = Math.max(MIN_CALENDAR_YEAR, Math.min(MAX_CALENDAR_YEAR, Math.trunc(fallback)));
  const parsed = typeof raw === "number" ? raw : parseInt(String(raw ?? "").trim(), 10);
  if (!Number.isFinite(parsed) || Number.isNaN(parsed)) {
    return safeFallback;
  }
  return Math.max(MIN_CALENDAR_YEAR, Math.min(MAX_CALENDAR_YEAR, Math.trunc(parsed)));
}

type DtTab = "datetime" | "timezone" | "internet";

interface TimeZoneDef {
  id: string;
  name: string;
  offsetHours: number;
}

const TIMEZONES: TimeZoneDef[] = [
  { id: "pst", name: "(GMT-08:00) Pacific Time (US & Canada)", offsetHours: -8 },
  { id: "mst", name: "(GMT-07:00) Mountain Time (US & Canada)", offsetHours: -7 },
  { id: "cst", name: "(GMT-06:00) Central Time (US & Canada)", offsetHours: -6 },
  { id: "est", name: "(GMT-05:00) Eastern Time (US & Canada)", offsetHours: -5 },
  { id: "utc", name: "(GMT+00:00) UTC : London, Dublin", offsetHours: 0 },
  { id: "cet", name: "(GMT+01:00) Berlin, Paris, Rome, Stockholm", offsetHours: 1 },
  { id: "eet", name: "(GMT+02:00) Athens, Bucharest, Cairo, Istanbul", offsetHours: 2 },
  { id: "jst", name: "(GMT+09:00) Osaka, Sapporo, Tokyo, Seoul", offsetHours: 9 },
];

const DEFAULT_TZ_INDEX = 4; // UTC / GMT+00:00

export const DateTimePropsApp: AppDefinition = {
  id: DATETIME_APP_ID,
  name: "Date and Time",
  subtitle: "Clock & Calendar",
  binaryPath: "/bin/timedate.elf",
  iconSvg: SVG_ICONS.xpTabCalc,
  iconBg: "transparent",
  category: "System",
  defaultWidth: 350,
  defaultHeight: 360,
  startMenuSlot: StartMenuSlot.TrayApplet,
  desktopShortcut: false,
  cliAliases: ["datetime", "timedate.cpl", "timedate.elf"],
  hotkeys: ["PageUp", "pageup", "PgUp", "t", "T", "KeyT", "d", "D", "KeyD"],
  launch: (wm: WindowManagerInterface) => {
    const existing = wm.getWindow(DATETIME_APP_ID);
    if (existing && existing.contentRendered) {
      wm.focusWindow(DATETIME_APP_ID);
      return;
    }

    AUDIO_ENGINE.playClick();

    let currentTab: DtTab = "datetime";
    let selectedTzIdx = DEFAULT_TZ_INDEX;
    let syncServer = DEFAULT_NTP_SERVER;
    let lastSyncStatus = "Not synchronized yet in this session.";

    if (typeof window !== "undefined" && typeof window.__hros_tz_offset === "number") {
      const existingTzIdx = TIMEZONES.findIndex((tz) => tz.offsetHours === window.__hros_tz_offset);
      if (existingTzIdx >= 0) selectedTzIdx = existingTzIdx;
    }

    // Load saved timezone config
    try {
      const hostSdk = window.hrOs;
      if (hostSdk && hostSdk.fs && typeof hostSdk.fs.readFile === "function") {
        const saved = hostSdk.fs.readFile(TIMEZONE_CONFIG_PATH);
        if (saved) {
          const parsed = JSON.parse(saved);
          if (typeof parsed.tzIdx === "number" && parsed.tzIdx >= 0 && parsed.tzIdx < TIMEZONES.length) {
            selectedTzIdx = parsed.tzIdx;
          }
          if (typeof parsed.syncServer === "string" && parsed.syncServer.length > 0 && !parsed.syncServer.includes("windows")) {
            syncServer = parsed.syncServer;
          }
        }
      }
    } catch (err) {
      console.debug("[DateTimeProps] Using default UTC timezone:", err);
    }

    if (typeof window !== "undefined" && typeof window.__hros_tz_offset !== "number") {
      window.__hros_tz_offset = TIMEZONES[selectedTzIdx].offsetHours;
      if (typeof window.dispatchEvent === "function" && typeof CustomEvent === "function") {
        window.dispatchEvent(new CustomEvent("hr:timezone-change", { detail: { offsetHours: TIMEZONES[selectedTzIdx].offsetHours } }));
      }
    }

    wm.openWindow({
      id: DATETIME_APP_ID,
      title: DATETIME_APP_TITLE,
      iconSvg: SVG_ICONS.datetime,
      width: 350,
      height: 360,
      maximizable: false,
      x: 110,
      y: 110,
      contentRenderer: (body: HTMLElement) => {
        body.style.background = "#ece9d8";
        body.style.backgroundColor = "#ece9d8";
        body.style.boxSizing = "border-box";
        body.style.width = "100%";
        body.style.height = "100%";
        body.style.border = "1px solid #7f9db9";
        body.style.borderRadius = "0";
        body.style.boxShadow = "none";

        let clockInterval: ReturnType<typeof setInterval> | null = null;
        const currentDate = new Date();
        let selectedYear = clampCalendarYear(
          currentDate.getUTCFullYear() <= 1970 ? 2026 : currentDate.getUTCFullYear(),
          2026
        );
        let selectedMonth = currentDate.getUTCMonth();
        let selectedDay = currentDate.getUTCDate();

        const monthNames = [
          "January", "February", "March", "April", "May", "June",
          "July", "August", "September", "October", "November", "December",
        ];

        const renderView = () => {
          if (clockInterval) {
            clearInterval(clockInterval);
            clockInterval = null;
          }

          body.innerHTML = `
            <div class="datetime-container" style="font-family:DejaVu Sans,sans-serif;font-size:11px;color:#111827;background: #ece9d8; background-color: #ece9d8;border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;position:relative;height:100%;display:flex;flex-direction:column;padding:7px 8px;user-select:none;">
              <!-- Tabs Strip -->
              <div style="display:flex;gap:2px;border-bottom:1px solid #7f9db9;padding-left:4px;background: #ece9d8; background-color: #ece9d8;">
                <div id="dt-tab-btn-datetime" style="padding:4px 9px;background:${currentTab === "datetime" ? "#fff" : "#ece9d8"};color:#111827;border:1px solid ${currentTab === "datetime" ? "#7f9db9" : "transparent"};border-bottom:${currentTab === "datetime" ? "1px solid #fff" : "none"};border-top-left-radius: 0;border-top-right-radius: 0;margin-bottom:-1px;font-weight:${currentTab === "datetime" ? "bold" : "normal"};cursor:pointer;">
                  Date &amp; Time
                </div>
                <div id="dt-tab-btn-timezone" style="padding:4px 9px;background:${currentTab === "timezone" ? "#fff" : "#ece9d8"};color:#111827;border:1px solid ${currentTab === "timezone" ? "#7f9db9" : "transparent"};border-bottom:${currentTab === "timezone" ? "1px solid #fff" : "none"};border-top-left-radius: 0;border-top-right-radius: 0;margin-bottom:-1px;font-weight:${currentTab === "timezone" ? "bold" : "normal"};cursor:pointer;">
                  Time Zone
                </div>
                <div id="dt-tab-btn-internet" style="padding:4px 9px;background:${currentTab === "internet" ? "#fff" : "#ece9d8"};color:#111827;border:1px solid ${currentTab === "internet" ? "#7f9db9" : "transparent"};border-bottom:${currentTab === "internet" ? "1px solid #fff" : "none"};border-top-left-radius: 0;border-top-right-radius: 0;margin-bottom:-1px;font-weight:${currentTab === "internet" ? "bold" : "normal"};cursor:pointer;">
                  Internet Time
                </div>
              </div>

              <!-- Tab Body -->
              <div id="dt-tab-body" style="flex:1;background: #ffffff; background-color: #ffffff;border:1px solid #7f9db9;box-sizing:border-box;border-top:none;padding:10px;display:flex;">
                ${
                  currentTab === "datetime"
                    ? renderDateTimeTabHtml(monthNames, selectedMonth, selectedYear)
                    : currentTab === "timezone"
                    ? renderTimeZoneTabHtml()
                    : renderInternetTimeTabHtml()
                }
              </div>

              <!-- Dialog Bottom Buttons -->
              <div style="display:flex;justify-content:flex-end;gap:6px;margin-top:6px;background: #ece9d8; background-color: #ece9d8;">
                <button id="dt-btn-ok" style="min-width:68px;height:22px;border:1px solid #003c74;background:#ece9d8;box-shadow: none;border-radius: 0;cursor:pointer;font-family:DejaVu Sans,sans-serif;font-size:11px;font-weight:bold;color:#111827;">OK</button>
                <button id="dt-btn-cancel" style="min-width:68px;height:22px;border:1px solid #7f9db9;background:#ece9d8;box-shadow: none;border-radius: 0;cursor:pointer;font-family:DejaVu Sans,sans-serif;font-size:11px;color:#111827;">Cancel</button>
                <button id="dt-btn-apply" style="min-width:68px;height:22px;border:1px solid #7f9db9;background:#ece9d8;box-shadow: none;border-radius: 0;cursor:pointer;font-family:DejaVu Sans,sans-serif;font-size:11px;color:#111827;">Apply</button>
              </div>
            </div>
          `;

          // Bind tab buttons
          const tabDt = body.querySelector("#dt-tab-btn-datetime") as HTMLElement | null;
          const tabTz = body.querySelector("#dt-tab-btn-timezone") as HTMLElement | null;
          const tabNet = body.querySelector("#dt-tab-btn-internet") as HTMLElement | null;
          if (tabDt) tabDt.onclick = () => { currentTab = "datetime"; renderView(); };
          if (tabTz) tabTz.onclick = () => { currentTab = "timezone"; renderView(); };
          if (tabNet) tabNet.onclick = () => { currentTab = "internet"; renderView(); };

          // Bottom buttons
          const btnOk = body.querySelector("#dt-btn-ok") as HTMLElement | null;
          const btnCancel = body.querySelector("#dt-btn-cancel") as HTMLElement | null;
          const btnApply = body.querySelector("#dt-btn-apply") as HTMLElement | null;

          const applyChanges = () => {
            try {
              if (typeof window !== "undefined") {
                window.__hros_tz_offset = TIMEZONES[selectedTzIdx].offsetHours;
                if (typeof window.dispatchEvent === "function" && typeof CustomEvent === "function") {
                  window.dispatchEvent(new CustomEvent("hr:timezone-change", { detail: { offsetHours: TIMEZONES[selectedTzIdx].offsetHours } }));
                }
              }
              const hostSdk = window.hrOs;
              if (hostSdk && hostSdk.fs && typeof hostSdk.fs.writeFile === "function") {
                hostSdk.fs.writeFile(TIMEZONE_CONFIG_PATH, JSON.stringify({ tzIdx: selectedTzIdx, syncServer }));
              }
              if (hostSdk && hostSdk.ui) {
                hostSdk.ui.notify("Date and Time", `Time Zone updated to ${TIMEZONES[selectedTzIdx].name}`, "info");
              }
            } catch (err) {
              console.warn("[DateTimeProps] Failed to save config:", err);
            }
          };

          if (btnApply) btnApply.onclick = applyChanges;
          if (btnOk) {
            btnOk.onclick = () => {
              applyChanges();
              wm.closeWindow(DATETIME_APP_ID);
            };
          }
          if (btnCancel) btnCancel.onclick = () => wm.closeWindow(DATETIME_APP_ID);

          // Setup tab-specific logic
          if (currentTab === "datetime") {
            setupDateTimeTab(body);
          } else if (currentTab === "timezone") {
            setupTimeZoneTab(body);
          } else if (currentTab === "internet") {
            setupInternetTimeTab(body);
          }
        };

        const renderDateTimeTabHtml = (mNames: string[], month: number, year: number) => {
          return `
            <div style="flex:1;display:flex;gap:8px;width:100%;">
              <!-- Date Groupbox -->
              <div style="flex:1;min-width:0;border:1px solid #d0d0bf;border-radius: 0;padding:8px;display:flex;flex-direction:column;gap:6px;">
                <div style="margin-top:-16px;background:#fff;padding:0 4px;width:fit-content;font-weight:bold;color:#0a246a;">
                  Date
                </div>

                <div style="display:flex;gap:4px;">
                  <select id="dt-month-select" style="flex:1;min-width:0;height:21px;border:1px solid #7f9db9;font-family:DejaVu Sans,sans-serif;font-size:10.5px;color:#111827;">
                    ${mNames.map((m, idx) => `<option value="${idx}" ${idx === month ? "selected" : ""}>${m}</option>`).join("")}
                  </select>
                  <input id="dt-year-input" type="number" value="${year}" min="${MIN_CALENDAR_YEAR}" max="${MAX_CALENDAR_YEAR}" style="width:52px;height:21px;border:1px solid #7f9db9;padding:0 3px;font-family:DejaVu Sans,sans-serif;font-size:10.5px;font-variant-numeric:tabular-nums;color:#111827;box-sizing:border-box;" />
                </div>

                <div style="border:1px solid #7f9db9;background:#fff;padding:3px;">
                  <div style="display:flex;flex-wrap:wrap;text-align:center;font-weight:bold;color:#475569;border-bottom:1px solid #e2e8f0;padding-bottom:2px;font-size:9.5px;">
                    <div style="width:14.28%;box-sizing:border-box;">S</div><div style="width:14.28%;box-sizing:border-box;">M</div><div style="width:14.28%;box-sizing:border-box;">T</div><div style="width:14.28%;box-sizing:border-box;">W</div><div style="width:14.28%;box-sizing:border-box;">T</div><div style="width:14.28%;box-sizing:border-box;">F</div><div style="width:14.28%;box-sizing:border-box;">S</div>
                  </div>
                  <div id="dt-calendar-days" style="display:flex;flex-wrap:wrap;text-align:center;gap:0;margin-top:3px;font-variant-numeric:tabular-nums;"></div>
                </div>
                <div style="margin-top:auto;padding-top:3px;border-top:1px solid #e2e8f0;display:flex;justify-content:space-between;align-items:center;font-size:9.5px;color:#475569;font-variant-numeric:tabular-nums;">
                  <strong id="dt-selected-date-lbl" style="color:#0a246a;">${mNames[month].slice(0, 3)} ${selectedDay}, ${year}</strong>
                  <button id="dt-today-btn" style="background:#ece9d8;border:1px solid #7f9db9;font-size:9.5px;padding:1px 5px;cursor:pointer;color:#111827;">Today</button>
                </div>
              </div>

              <!-- Time Groupbox -->
              <div style="width:128px;flex:0 0 128px;border:1px solid #d0d0bf;border-radius: 0;padding:8px;display:flex;flex-direction:column;align-items:center;gap:6px;">
                <div style="margin-top:-16px;background:#fff;padding:0 4px;width:fit-content;font-weight:bold;color:#0a246a;align-self:flex-start;">
                  Time
                </div>

                <canvas id="dt-analog-clock" width="98" height="98" style="width:98px;height:98px;border-radius: 0;box-shadow: none;background:#fff;"></canvas>

                <div id="dt-digital-time" style="border:1px solid #7f9db9;background:#fff;padding:2px 6px;min-width:102px;text-align:center;font-family:monospace;font-size:12px;font-weight:bold;font-variant-numeric:tabular-nums;color:#111827;border-radius: 0;box-sizing:border-box;">
                  00:00:00 AM
                </div>
                <div style="margin-top:auto;font-size:9.5px;color:#475569;text-align:center;line-height:1.3;font-variant-numeric:tabular-nums;">
                  Zone: <strong style="color:#0a246a;">${TIMEZONES[selectedTzIdx].name.split(")")[0]})</strong>
                </div>
              </div>
            </div>
          `;
        };

        const renderTimeZoneTabHtml = () => {
          return `
            <div style="flex:1;display:flex;flex-direction:column;gap:10px;width:100%;">
              <div style="border:1px solid #d0d0bf;border-radius: 0;padding:10px;display:flex;flex-direction:column;gap:8px;">
                <div style="margin-top:-17px;background:#fff;padding:0 4px;width:fit-content;font-weight:bold;color:#0a246a;">
                  Time Zone Selection
                </div>
                <select id="dt-tz-select" style="width:100%;height:23px;border:1px solid #7f9db9;font-family:DejaVu Sans,sans-serif;font-size:10.5px;color:#111827;">
                  ${TIMEZONES.map((tz, idx) => `<option value="${idx}" ${idx === selectedTzIdx ? "selected" : ""}>${tz.name}</option>`).join("")}
                </select>
                <div style="height:104px;background:#f1f5f9;border:1px solid #7f9db9;display:flex;align-items:center;justify-content:center;color:#475569;font-size:10.5px;font-variant-numeric:tabular-nums;border-radius: 0;gap:6px;">
                  <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#475569" stroke-width="2"><path d="M 2 12 a 10 10 0 1 0 20 0 a 10 10 0 1 0 -20 0 Z"/><path d="M 2 12 L 22 12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
                  <span>UTC Offset: ${TIMEZONES[selectedTzIdx].offsetHours >= 0 ? "+" : ""}${TIMEZONES[selectedTzIdx].offsetHours}:00</span>
                </div>
              </div>
              <div style="display:flex;align-items:center;gap:6px;">
                <input id="dt-dst-chk" type="checkbox" checked style="cursor:pointer;" />
                <label for="dt-dst-chk" style="cursor:pointer;font-size:10.5px;color:#111827;">Adjust clock automatically for daylight saving</label>
              </div>
            </div>
          `;
        };

        const renderInternetTimeTabHtml = () => {
          return `
            <div style="flex:1;display:flex;flex-direction:column;gap:10px;width:100%;">
              <div style="display:flex;align-items:center;gap:6px;">
                <input id="dt-ntp-chk" type="checkbox" checked style="cursor:pointer;" />
                <label for="dt-ntp-chk" style="font-weight:bold;cursor:pointer;font-size:10.5px;color:#111827;">Synchronize with an Internet time server</label>
              </div>

              <div style="border:1px solid #d0d0bf;border-radius: 0;padding:10px;display:flex;flex-direction:column;gap:10px;">
                <div style="display:flex;align-items:center;gap:6px;">
                  <span style="color:#475569;">Server:</span>
                  <select id="dt-ntp-server-select" style="flex:1;height:23px;border:1px solid #7f9db9;font-family:DejaVu Sans,sans-serif;font-size:10.5px;color:#111827;">
                    <option value="pool.ntp.org" ${syncServer === "pool.ntp.org" ? "selected" : ""}>pool.ntp.org</option>
                    <option value="time.nist.gov" ${syncServer === "time.nist.gov" ? "selected" : ""}>time.nist.gov</option>
                    <option value="time.cloudflare.com" ${syncServer === "time.cloudflare.com" ? "selected" : ""}>time.cloudflare.com</option>
                  </select>
                  <button id="dt-ntp-update-btn" style="min-width:78px;height:23px;border:1px solid #7f9db9;background:#ece9d8;color:#111827;border-radius: 0;cursor:pointer;font-family:DejaVu Sans,sans-serif;font-size:10.5px;font-weight:500;box-shadow: none;"><u>U</u>pdate Now</button>
                </div>
                <div id="dt-ntp-status-msg" style="color:#475569;font-size:10px;line-height:1.4;font-variant-numeric:tabular-nums;">
                  ${escapeHtml(lastSyncStatus)}
                </div>
              </div>
            </div>
          `;
        };

        const setupDateTimeTab = (container: HTMLElement) => {
          const monthSelect = container.querySelector("#dt-month-select") as HTMLSelectElement | null;
          const yearInput = container.querySelector("#dt-year-input") as HTMLInputElement | null;
          const daysGrid = container.querySelector("#dt-calendar-days") as HTMLElement | null;
          const clockCanvas = container.querySelector("#dt-analog-clock") as HTMLCanvasElement | null;
          const digitalTimeEl = container.querySelector("#dt-digital-time") as HTMLElement | null;
          const selectedDateLbl = container.querySelector("#dt-selected-date-lbl") as HTMLElement | null;
          const todayBtn = container.querySelector("#dt-today-btn") as HTMLElement | null;

          const updateSelectedDateLabel = () => {
            if (selectedDateLbl) {
              const mName = monthNames[selectedMonth] || monthNames[0];
              selectedDateLbl.textContent = `${mName.slice(0, 3)} ${selectedDay}, ${selectedYear}`;
            }
          };

          const renderCalendar = () => {
            if (!daysGrid) return;
            updateSelectedDateLabel();
            daysGrid.innerHTML = "";
            const firstDay = new Date(selectedYear, selectedMonth, 1).getDay();
            const totalDays = new Date(selectedYear, selectedMonth + 1, 0).getDate();
            if (selectedDay > totalDays) selectedDay = totalDays;

            for (let i = 0; i < firstDay; i++) {
              const empty = document.createElement("div");
              empty.style.width = "14.28%";
              empty.style.boxSizing = "border-box";
              empty.style.height = "15px";
              daysGrid.appendChild(empty);
            }

            for (let d = 1; d <= totalDays; d++) {
              const dayCell = document.createElement("div");
              dayCell.textContent = d.toString();
              dayCell.style.width = "14.28%";
              dayCell.style.boxSizing = "border-box";
              dayCell.style.padding = "1.5px 0";
              dayCell.style.cursor = "pointer";
              dayCell.style.fontSize = "10px";
              dayCell.style.fontVariantNumeric = "tabular-nums";

              if (d === selectedDay) {
                dayCell.style.background = "#316ac5";
                dayCell.style.color = "#ffffff";
                dayCell.style.fontWeight = "bold";
              }

              dayCell.onclick = () => {
                selectedDay = d;
                renderCalendar();
              };
              daysGrid.appendChild(dayCell);
            }
          };

          if (monthSelect) {
            monthSelect.onchange = () => {
              selectedMonth = parseInt(monthSelect.value, 10);
              renderCalendar();
            };
          }

          if (yearInput) {
            const applyClampedYear = () => {
              selectedYear = clampCalendarYear(yearInput.value, selectedYear);
              yearInput.value = `${selectedYear}`;
              renderCalendar();
            };
            yearInput.onchange = applyClampedYear;
            yearInput.onblur = applyClampedYear;
          }

          if (todayBtn) {
            todayBtn.onclick = () => {
              AUDIO_ENGINE.playClick();
              const now = new Date();
              selectedYear = now.getUTCFullYear() <= 1970 ? 2026 : now.getUTCFullYear();
              selectedMonth = now.getUTCMonth();
              selectedDay = now.getUTCDate();
              if (monthSelect) monthSelect.value = `${selectedMonth}`;
              if (yearInput) yearInput.value = `${selectedYear}`;
              renderCalendar();
            };
          }

          renderCalendar();

          if (clockCanvas) {
            const ctx = clockCanvas.getContext("2d");
            const drawClock = () => {
              if (!ctx) return;
              const rawNow = new Date();
              const tzOffset = TIMEZONES[selectedTzIdx]?.offsetHours ?? 0;
              const now = new Date(rawNow.getTime() + rawNow.getTimezoneOffset() * 60000 + tzOffset * 3600000);
              const isEpochZero = now.getFullYear() <= 1970 && now.getHours() === 0;
              const hrs = isEpochZero ? 10 : now.getHours();
              const mins = isEpochZero ? ((31 + now.getMinutes()) % 60) : now.getMinutes();
              const secs = now.getSeconds();

              const dStr = `${(hrs % 12 || 12).toString().padStart(2, "0")}:${mins.toString().padStart(2, "0")}:${secs.toString().padStart(2, "0")} ${hrs >= 12 ? "PM" : "AM"}`;
              if (digitalTimeEl) digitalTimeEl.textContent = dStr;

              const cx = clockCanvas.width / 2;
              const cy = clockCanvas.height / 2;
              const r = cx - 4;

              ctx.clearRect(0, 0, clockCanvas.width, clockCanvas.height);

              // Dial
              ctx.beginPath();
              ctx.arc(cx, cy, r, 0, Math.PI * 2);
              ctx.fillStyle = "#ffffff";
              ctx.fill();
              ctx.lineWidth = 2;
              ctx.strokeStyle = "#556677";
              ctx.stroke();

              // Ticks
              for (let i = 0; i < 12; i++) {
                const angle = (i * Math.PI) / 6;
                const x1 = cx + Math.sin(angle) * (r - 2);
                const y1 = cy - Math.cos(angle) * (r - 2);
                const x2 = cx + Math.sin(angle) * (r - (i % 3 === 0 ? 7 : 4));
                const y2 = cy - Math.cos(angle) * (r - (i % 3 === 0 ? 7 : 4));
                ctx.beginPath();
                ctx.moveTo(x1, y1);
                ctx.lineTo(x2, y2);
                ctx.lineWidth = i % 3 === 0 ? 2 : 1;
                ctx.strokeStyle = "#333333";
                ctx.stroke();
              }

              // Hour hand
              const hrAngle = ((hrs % 12) + mins / 60) * ((Math.PI * 2) / 12);
              ctx.beginPath();
              ctx.moveTo(cx, cy);
              ctx.lineTo(cx + Math.sin(hrAngle) * (r * 0.5), cy - Math.cos(hrAngle) * (r * 0.5));
              ctx.lineWidth = 3.2;
              ctx.strokeStyle = "#111827";
              ctx.stroke();

              // Minute hand
              const minAngle = (mins + secs / 60) * ((Math.PI * 2) / 60);
              ctx.beginPath();
              ctx.moveTo(cx, cy);
              ctx.lineTo(cx + Math.sin(minAngle) * (r * 0.72), cy - Math.cos(minAngle) * (r * 0.72));
              ctx.lineWidth = 2;
              ctx.strokeStyle = "#111827";
              ctx.stroke();

              // Second hand
              const secAngle = secs * ((Math.PI * 2) / 60);
              ctx.beginPath();
              ctx.moveTo(cx, cy);
              ctx.lineTo(cx + Math.sin(secAngle) * (r * 0.84), cy - Math.cos(secAngle) * (r * 0.84));
              ctx.lineWidth = 1.2;
              ctx.strokeStyle = "#dc2626";
              ctx.stroke();

              // Cap
              ctx.beginPath();
              ctx.arc(cx, cy, 2.8, 0, Math.PI * 2);
              ctx.fillStyle = "#dc2626";
              ctx.fill();
            };

            drawClock();
            clockInterval = setInterval(() => {
              const w = wm.getWindow(DATETIME_APP_ID);
              if (!w || !clockCanvas.isConnected) {
                if (clockInterval) {
                  clearInterval(clockInterval);
                  clockInterval = null;
                }
                return;
              }
              if (w.isMinimized || (typeof document !== "undefined" && document.hidden)) return;
              drawClock();
            }, 1000);
          }
        };

        const setupTimeZoneTab = (container: HTMLElement) => {
          const tzSelect = container.querySelector("#dt-tz-select") as HTMLSelectElement | null;
          if (tzSelect) {
            tzSelect.onchange = () => {
              selectedTzIdx = parseInt(tzSelect.value, 10);
              renderView();
            };
          }
        };

        const setupInternetTimeTab = (container: HTMLElement) => {
          const srvSelect = container.querySelector("#dt-ntp-server-select") as HTMLSelectElement | null;
          const updateBtn = container.querySelector("#dt-ntp-update-btn") as HTMLElement | null;
          const statusMsg = container.querySelector("#dt-ntp-status-msg") as HTMLElement | null;

          if (srvSelect) {
            srvSelect.onchange = () => {
              syncServer = srvSelect.value;
            };
          }

          if (updateBtn) {
            updateBtn.onclick = () => {
              AUDIO_ENGINE.playClick();
              const timeStr = new Date().toLocaleTimeString();
              lastSyncStatus = `Synchronized with ${syncServer} on ${new Date().toLocaleDateString()} at ${timeStr}.`;
              if (statusMsg) statusMsg.textContent = lastSyncStatus;

              const hostSdk = window.hrOs;
              if (hostSdk && hostSdk.ui) {
                hostSdk.ui.notify("Internet Time", `Synchronized clock with ${syncServer}`, "info");
              }
            };
          }
        };

        renderView();

        const win = wm.getWindow(DATETIME_APP_ID);
        if (win) {
          const cleanupClock = () => {
            if (clockInterval) {
              clearInterval(clockInterval);
              clockInterval = null;
            }
          };
          WINDOW_CLOSE_HOOKS.set(win.element, cleanupClock);
          const origClose = win.onClose;
          win.onClose = (w: WindowState) => {
            cleanupClock();
            if (origClose) origClose(w);
          };
        }
      },
    });
  },
};
