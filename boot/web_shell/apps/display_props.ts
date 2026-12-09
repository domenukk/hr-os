/**
 * HR-OS Display Properties Application
 * ====================================
 * Control panel applet for dynamic theme switching, wallpaper configuration,
 * appearance customization, and hardware display resolution settings.
 */

import { AppDefinition, AppId, StartMenuSlot, WindowManagerInterface, hasInlineStyle } from "../core/types";
import { applySolidSurface, isStandardRgbBrowser } from "../core/surface";
import { SVG_ICONS } from "../ui/icons";
import { THEME_MANAGER, AVAILABLE_THEMES, ThemeName } from "../core/theme";
import { AUDIO_ENGINE } from "../core/audio";

// Strongly-typed constants
const DP_APP_ID = AppId.DisplayProps;
const DP_APP_TITLE = "Display Properties";
const DEFAULT_WALLPAPER_ID = "horizon_meadow";
const MEADOW_BG_CACHE = new WeakMap<HTMLElement, string>();

type DpTab = "themes" | "desktop" | "appearance" | "settings";
export type WallpaperPosition = "stretch" | "tile" | "center";

export interface WallpaperOption {
  id: string;
  name: string;
  bgCss: string;
  isBgrRaster?: boolean;
}

export const WALLPAPERS: readonly WallpaperOption[] = [
  { id: DEFAULT_WALLPAPER_ID, name: "Horizon Meadow (HR-OS Default)", bgCss: "#004e98", isBgrRaster: true },
  { id: "azul", name: "Azul (Deep Ocean Blue)", bgCss: "#0284c7" },
  { id: "autumn", name: "Autumn (Golden Sunset)", bgCss: "#d97706" },
  { id: "desert", name: "Red Moon Desert", bgCss: "#991b1b" },
  { id: "silver", name: "Silver Metal (Minimal)", bgCss: "#94a3b8" },
];

function findDirectWallpaperImage(bgGrid: HTMLElement): HTMLImageElement | null {
  if (bgGrid.children) {
    for (let i = 0; i < bgGrid.children.length; i++) {
      const ch = bgGrid.children[i] as HTMLElement;
      if (ch && ch.tagName === "IMG") {
        return ch as HTMLImageElement;
      }
    }
  }
  const candidate = bgGrid.querySelector("img") as HTMLImageElement | null;
  if (candidate && typeof candidate.closest === "function" && candidate.closest(".hros-svg-warmer")) {
    return null;
  }
  return candidate;
}

export function applyDesktopWallpaper(
  bgGrid: HTMLElement,
  wp: WallpaperOption,
  position: WallpaperPosition = "stretch"
): void {
  const bgImg = findDirectWallpaperImage(bgGrid);
  if (!MEADOW_BG_CACHE.has(bgGrid)) {
    const existingBg = bgGrid.style.backgroundImage || "";
    const imgSrc = bgImg ? bgImg.getAttribute?.("src") || bgImg.src || "" : "";
    MEADOW_BG_CACHE.set(
      bgGrid,
      existingBg || (imgSrc.startsWith("data:image/") ? `url("${imgSrc}")` : "")
    );
  }
  const warmer = bgGrid.querySelector(".hros-svg-warmer") as HTMLElement | null;
  if (warmer && hasInlineStyle(warmer)) {
    warmer.style.position = "absolute";
    warmer.style.left = "-9999px";
    warmer.style.top = "-9999px";
    warmer.style.visibility = "hidden";
    warmer.style.opacity = "0";
    warmer.style.pointerEvents = "none";
  }

  const rgbBrowser = typeof isStandardRgbBrowser === "function" && isStandardRgbBrowser();
  const cachedMeadow = MEADOW_BG_CACHE.get(bgGrid) || "";

  if (wp.isBgrRaster) {
    bgGrid.style.backgroundColor = wp.bgCss;
    if (bgImg && hasInlineStyle(bgImg)) {
      if (position === "tile") {
        bgImg.style.display = "none";
        bgGrid.style.backgroundImage = cachedMeadow;
        bgGrid.style.backgroundSize = "280px 210px";
        bgGrid.style.backgroundRepeat = "repeat";
        bgGrid.style.backgroundPosition = "top left";
      } else if (position === "center") {
        bgImg.style.display = "block";
        bgImg.style.opacity = "1";
        bgImg.style.width = "280px";
        bgImg.style.height = "210px";
        bgImg.style.position = "absolute";
        bgImg.style.left = "50%";
        bgImg.style.top = "50%";
        bgImg.style.transform = "translate(-50%, -50%)";
        bgGrid.style.backgroundImage = "none";
      } else {
        bgImg.style.display = "block";
        bgImg.style.opacity = "1";
        bgImg.style.width = "100%";
        bgImg.style.height = "100%";
        bgImg.style.position = "relative";
        bgImg.style.left = "";
        bgImg.style.top = "";
        bgImg.style.transform = "";
        bgGrid.style.backgroundImage = "none";
      }
    } else {
      bgGrid.style.backgroundImage = cachedMeadow;
      bgGrid.style.backgroundSize = position === "stretch" ? "100% 100%" : "280px 210px";
      bgGrid.style.backgroundRepeat = position === "tile" ? "repeat" : "no-repeat";
      bgGrid.style.backgroundPosition = position === "center" ? "center" : "top left";
    }
    bgGrid.style.filter = "none";
    bgGrid.setAttribute?.("data-wallpaper-position", position);
  } else {
    if (bgImg && hasInlineStyle(bgImg)) {
      bgImg.style.display = "none";
    }
    bgGrid.style.filter = "none";
    if (rgbBrowser) {
      if (position === "center") {
        bgGrid.style.backgroundColor = "#0b0f19";
        bgGrid.style.backgroundImage = `linear-gradient(${wp.bgCss}, ${wp.bgCss})`;
        bgGrid.style.backgroundSize = "60% 60%";
        bgGrid.style.backgroundRepeat = "no-repeat";
        bgGrid.style.backgroundPosition = "center";
      } else {
        bgGrid.style.backgroundImage = "none";
        bgGrid.style.backgroundColor = wp.bgCss;
        bgGrid.style.backgroundPosition = "";
        bgGrid.style.backgroundSize = "";
      }
    } else {
      applySolidSurface(bgGrid, wp.bgCss);
    }
    bgGrid.setAttribute?.("data-wallpaper-position", position);
  }
}

export const DisplayPropsApp: AppDefinition = {
  id: DP_APP_ID,
  name: "Display Properties",
  subtitle: "Themes & Appearance",
  category: "Accessories",
  binaryPath: "/bin/display_props.elf",
  iconSvg: SVG_ICONS.xpControlPanel || SVG_ICONS.xpDisplayProps || SVG_ICONS.diagnostics,
  windowIconSvg: SVG_ICONS.display,
  iconBg: "#3b82f6",
  iconGlow: "#888888",
  defaultWidth: 430,
  defaultHeight: 465,
  startMenuSlot: StartMenuSlot.SystemRight,
  startMenuLabel: "Display Settings",
  desktopShortcut: false,
  desktopShortcutLabel: "Display Properties",
  cliAliases: ["control", "desk.cpl", "display", "display_props.elf", "theme"],
  hotkeys: ["Insert", "insert", "p", "P", "KeyP"],
  launch: (wm: WindowManagerInterface) => {
    const existing = wm.getWindow(DP_APP_ID);
    if (existing && existing.contentRendered) {
      wm.focusWindow(DP_APP_ID);
      return;
    }

    AUDIO_ENGINE.playClick();

    let currentTab: DpTab = "themes";
    let selectedTheme: ThemeName = THEME_MANAGER.getTheme();
    let selectedWallpaperIdx = 0;
    let selectedWallpaperPos: WallpaperPosition = "stretch";
    let selectedResWidth = window.innerWidth || 800;
    let selectedResHeight = window.innerHeight || 600;

    wm.openWindow({
      id: DP_APP_ID,
      title: DP_APP_TITLE,
      iconSvg: SVG_ICONS.display,
      iconBg: "#3b82f6",
      width: 430,
      height: 465,
      maximizable: false,
      x: Math.max(20, Math.floor((window.innerWidth - 430) / 2)),
      y: Math.max(30, Math.floor((window.innerHeight - 465) / 2)),
      contentRenderer: (body: HTMLElement) => {
        body.style.background = '#ece9d8';
        body.style.backgroundColor = '#ece9d8';
        body.style.boxSizing = 'border-box';
        body.style.width = '100%';
        body.style.height = '100%';
        body.style.border = '1px solid #7f9db9';
        body.style.borderRadius = '0';
        body.style.boxShadow = 'none';
        
        const renderView = () => {
          body.innerHTML = `
            <div class="display-props-container" style="display:flex;flex-direction:column;height:100%;background: #ece9d8; background-color: #ece9d8;border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;position:relative;color:#000000;font-family:DejaVu Sans,sans-serif;font-size:11px;padding:8px;user-select:none;">
              
              <!-- Tab Strip -->
              <div class="dp-tabs" style="display:flex;gap:2px;border-bottom:1px solid #919b9c;margin-bottom:8px;">
                <div id="dp-tab-themes" class="dp-tab ${currentTab === "themes" ? "active" : ""}" style="background:${currentTab === "themes" ? "#ffffff" : "#ece9d8"};border:1px solid #919b9c;border-bottom:${currentTab === "themes" ? "none" : "1px solid #919b9c"};padding:4px 10px;border-top-left-radius: 0;border-top-right-radius: 0;font-weight:${currentTab === "themes" ? "bold" : "normal"};cursor:pointer;">Themes</div>
                <div id="dp-tab-desktop" class="dp-tab ${currentTab === "desktop" ? "active" : ""}" style="background:${currentTab === "desktop" ? "#ffffff" : "#ece9d8"};border:1px solid #919b9c;border-bottom:${currentTab === "desktop" ? "none" : "1px solid #919b9c"};padding:4px 10px;border-top-left-radius: 0;border-top-right-radius: 0;font-weight:${currentTab === "desktop" ? "bold" : "normal"};cursor:pointer;">Desktop</div>
                <div id="dp-tab-appearance" class="dp-tab ${currentTab === "appearance" ? "active" : ""}" style="background:${currentTab === "appearance" ? "#ffffff" : "#ece9d8"};border:1px solid #919b9c;border-bottom:${currentTab === "appearance" ? "none" : "1px solid #919b9c"};padding:4px 10px;border-top-left-radius: 0;border-top-right-radius: 0;font-weight:${currentTab === "appearance" ? "bold" : "normal"};cursor:pointer;">Appearance</div>
                <div id="dp-tab-settings" class="dp-tab ${currentTab === "settings" ? "active" : ""}" style="background:${currentTab === "settings" ? "#ffffff" : "#ece9d8"};border:1px solid #919b9c;border-bottom:${currentTab === "settings" ? "none" : "1px solid #919b9c"};padding:4px 10px;border-top-left-radius: 0;border-top-right-radius: 0;font-weight:${currentTab === "settings" ? "bold" : "normal"};cursor:pointer;">Settings</div>
              </div>

              <!-- Main Panel Content -->
              <div class="dp-panel" style="flex:1;display:flex;flex-direction:column;gap:10px;box-sizing:border-box;">
                ${
                  currentTab === "themes"
                    ? renderThemesTabHtml()
                    : currentTab === "desktop"
                    ? renderDesktopTabHtml()
                    : currentTab === "appearance"
                    ? renderAppearanceTabHtml()
                    : renderSettingsTabHtml()
                }
              </div>

              <!-- Dialog Bottom Buttons (OK, Cancel, Apply) -->
              <div style="display:flex;justify-content:flex-end;gap:6px;margin-top:auto;padding-top:8px;border-top:1px solid #d1cbba;">
                <button id="dp-btn-ok" style="width:72px;height:23px;background:#ece9d8;border:1px solid #003c74;box-shadow: none;border-radius: 0;font-weight:bold;cursor:pointer;color:#000;">OK</button>
                <button id="dp-btn-cancel" style="width:72px;height:23px;background:#ece9d8;border:1px solid #7f9db9;box-shadow: none;border-radius: 0;cursor:pointer;color:#000;">Cancel</button>
                <button id="dp-btn-apply" style="width:72px;height:23px;background:#ece9d8;border:1px solid #7f9db9;box-shadow: none;border-radius: 0;cursor:pointer;color:#000;">Apply</button>
              </div>

            </div>
          `;

          // Tab click events
          const tabTh = body.querySelector("#dp-tab-themes") as HTMLElement;
          const tabDk = body.querySelector("#dp-tab-desktop") as HTMLElement;
          const tabAp = body.querySelector("#dp-tab-appearance") as HTMLElement;
          const tabSt = body.querySelector("#dp-tab-settings") as HTMLElement;

          if (tabTh) tabTh.onclick = () => { currentTab = "themes"; renderView(); };
          if (tabDk) tabDk.onclick = () => { currentTab = "desktop"; renderView(); };
          if (tabAp) tabAp.onclick = () => { currentTab = "appearance"; renderView(); };
          if (tabSt) tabSt.onclick = () => { currentTab = "settings"; renderView(); };

          // Bottom buttons
          const btnApply = body.querySelector("#dp-btn-apply") as HTMLElement;
          const btnOk = body.querySelector("#dp-btn-ok") as HTMLElement;
          const btnCancel = body.querySelector("#dp-btn-cancel") as HTMLElement;

          const applyAllSettings = () => {
            THEME_MANAGER.setTheme(selectedTheme);
            const wp = WALLPAPERS[selectedWallpaperIdx];
            const bgGrid = document.querySelector(".desktop-background-grid") as HTMLElement | null;
            if (bgGrid && wp) {
              applyDesktopWallpaper(bgGrid, wp, selectedWallpaperPos);
            }
            const hostSdk = window.hrOs;
            if (hostSdk && hostSdk.ui) {
              hostSdk.ui.notify("Display Properties", `Applied theme: ${THEME_MANAGER.getThemeDefinition(selectedTheme).name} — ${wp ? wp.name : "Horizon Meadow"}`, "success");
            }
          };

          if (btnApply) btnApply.onclick = applyAllSettings;
          if (btnOk) {
            btnOk.onclick = () => {
              applyAllSettings();
              wm.closeWindow(DP_APP_ID);
            };
          }
          if (btnCancel) btnCancel.onclick = () => wm.closeWindow(DP_APP_ID);

          // Setup tab controls
          if (currentTab === "themes") {
            const themeSelect = body.querySelector("#dp-theme-select") as HTMLSelectElement;
            if (themeSelect) {
              themeSelect.onchange = () => {
                selectedTheme = themeSelect.value as ThemeName;
                renderView();
              };
            }
            const saveThemeBtn = body.querySelector("#dp-theme-save-btn") as HTMLElement | null;
            if (saveThemeBtn) {
              saveThemeBtn.onclick = () => {
                const hostSdk = window.hrOs;
                if (hostSdk && hostSdk.fs) {
                  hostSdk.fs.writeFile(
                    "/etc/theme.conf",
                    JSON.stringify({
                      theme: selectedTheme,
                      wallpaper: WALLPAPERS[selectedWallpaperIdx]?.id || DEFAULT_WALLPAPER_ID,
                      position: selectedWallpaperPos,
                    })
                  );
                }
                if (hostSdk && hostSdk.ui) {
                  hostSdk.ui.notify("Display Properties", "Saved theme profile to /etc/theme.conf", "info");
                }
              };
            }
          } else if (currentTab === "desktop") {
            const wpList = body.querySelectorAll(".dp-wp-item");
            wpList.forEach((item) => {
              (item as HTMLElement).onclick = () => {
                const idxStr = item.getAttribute("data-idx");
                if (idxStr !== null) {
                  selectedWallpaperIdx = parseInt(idxStr, 10);
                  renderView();
                }
              };
            });
            const browseBtn = body.querySelector("#dp-wp-browse") as HTMLElement | null;
            if (browseBtn) {
              browseBtn.onclick = () => {
                selectedWallpaperIdx = (selectedWallpaperIdx + 1) % WALLPAPERS.length;
                renderView();
              };
            }
            const posSelect = body.querySelector("#dp-wp-position") as HTMLSelectElement | null;
            if (posSelect) {
              posSelect.onchange = () => {
                const raw = posSelect.value;
                selectedWallpaperPos =
                  raw === "tile" || raw === "center" ? raw : "stretch";
                renderView();
              };
            }
          } else if (currentTab === "appearance") {
            const styleSelect = body.querySelector("#dp-style-select") as HTMLSelectElement | null;
            if (styleSelect) {
              styleSelect.onchange = () => {
                selectedTheme = styleSelect.value === "classic" ? "classic-bevel" : "cobalt-blue";
                renderView();
              };
            }
            const colorSelect = body.querySelector("#dp-color-select") as HTMLSelectElement;
            if (colorSelect) {
              colorSelect.onchange = () => {
                selectedTheme = colorSelect.value as ThemeName;
                renderView();
              };
            }
          } else if (currentTab === "settings") {
            const slider = body.querySelector("#dp-res-slider") as HTMLInputElement;
            if (slider) {
              slider.oninput = () => {
                const val = parseInt(slider.value, 10);
                const modes = [
                  { w: 800, h: 600 },
                  { w: 1024, h: 768 },
                  { w: 1280, h: 720 },
                  { w: 1280, h: 1024 },
                  { w: 1920, h: 1080 },
                ];
                const m = modes[val] || modes[0];
                selectedResWidth = m.w;
                selectedResHeight = m.h;
                const txt = body.querySelector("#dp-res-text");
                if (txt) txt.textContent = `${m.w} by ${m.h} pixels`;
              };
            }
          }
        };

        const getThemeDesktopPreviewHex = (): string =>
          selectedTheme === "classic-bevel"
            ? "#008080"
            : selectedTheme.startsWith("cobalt-")
              ? "#245edb"
              : "#0b0f19";

        const renderMonitorHtml = (bgStyle: string, wpPos?: WallpaperPosition) => {
          const isClassic = selectedTheme === "classic-bevel";
          const titleBg = isClassic
            ? "#000080"
            : selectedTheme === "cobalt-blue"
              ? "#0055ea"
              : selectedTheme === "cobalt-silver"
                ? "#808090"
                : selectedTheme === "cobalt-olive"
                  ? "#506830"
                  : "#1e293b";
          const taskBg = isClassic
            ? "#c0c0c0"
            : selectedTheme === "cobalt-blue"
              ? "#245edb"
              : selectedTheme === "cobalt-silver"
                ? "#b0b0c0"
                : selectedTheme === "cobalt-olive"
                  ? "#738a4c"
                  : "#0f172a";
          const startBg = isClassic
            ? "#c0c0c0"
            : selectedTheme.startsWith("cobalt-")
              ? "#388e3c"
              : "#0284c7";
          const startFg = isClassic ? "#000000" : "#ffffff";
          const startBorder = isClassic ? "border:1px outset #ffffff;" : "";
          const startLabel = isClassic ? "Start" : "start";
          const winBorder = isClassic
            ? "#c0c0c0"
            : selectedTheme === "cobalt-blue"
              ? "#0855dd"
              : selectedTheme === "cobalt-silver"
                ? "#808090"
                : selectedTheme === "cobalt-olive"
                  ? "#637a3c"
                  : "#334155";
          const winSurface = isClassic ? "#c0c0c0" : "#ece9d8";
          const posOverlay =
            wpPos === "center"
              ? `<div style="position:absolute;top:14px;left:36px;width:112px;height:62px;background-color:${bgStyle};border:1px solid #1e293b;"></div>`
              : wpPos === "tile"
                ? `<div style="position:absolute;inset:0;background-image:linear-gradient(90deg,rgba(255,255,255,0.14) 1px,transparent 1px),linear-gradient(rgba(255,255,255,0.14) 1px,transparent 1px);background-size:32px 24px;"></div>`
                : "";
          const screenBg = wpPos === "center" ? "#0b0f19" : bgStyle;
          return `
            <div style="display:flex;justify-content:center;margin:4px 0;">
              <div class="dp-monitor" style="width:200px;height:140px;background-color:#d8d4c8;border:3px solid #808080;border-radius: 0;padding:5px;box-shadow: none;display:flex;flex-direction:column;align-items:center;">
                <div id="dp-screen-preview" style="width:100%;height:105px;background-color:${screenBg};border:2px solid #000;border-radius: 0;position:relative;overflow:hidden;">
                  ${posOverlay}
                  <div style="position:absolute;top:8px;left:12px;width:110px;height:60px;background-color:${winSurface};border:2px solid ${winBorder};border-radius: 0;box-shadow: none;">
                    <div style="height:13px;background-color:${titleBg};color:#fff;font-size:7.5px;font-weight:bold;padding:1px 4px;display:flex;align-items:center;justify-content:space-between;">
                      <span>Active Window</span>
                      <span style="font-size:6.5px;">_ □ ✕</span>
                    </div>
                    <div style="padding:3px;font-size:7.5px;color:#000;">Window Text</div>
                  </div>
                  <div style="position:absolute;bottom:0;left:0;right:0;height:13px;background-color:${taskBg};border-top:1px solid ${isClassic ? "#ffffff" : taskBg};display:flex;align-items:center;padding:0 2px;">
                    <div style="height:10px;padding:0 4px;background-color:${startBg};${startBorder}border-radius: 0;color:${startFg};font-size:6.5px;font-weight:bold;display:flex;align-items:center;">${startLabel}</div>
                  </div>
                </div>
                <div style="width:35px;height:10px;background:#b8b4a8;background-color:#b8b4a8;margin-top:2px;"></div>
                <div style="width:60px;height:4px;background:#989488;background-color:#989488;border-radius: 0;"></div>
              </div>
            </div>
          `;
        };

        const renderThemesTabHtml = () => {
          return `
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label style="font-weight:bold;">Theme:</label>
              <div style="display:flex;gap:8px;align-items:center;">
                <select id="dp-theme-select" style="flex:1;height:22px;background:#ffffff;border:1px solid #7f9db9;padding:0 4px;font-family:DejaVu Sans,sans-serif;font-size:11px;">
                  ${AVAILABLE_THEMES.map((t) => `<option value="${t.id}" ${t.id === selectedTheme ? "selected" : ""}>${t.name}</option>`).join("")}
                </select>
                <button id="dp-theme-save-btn" style="padding:2px 10px;background:#ece9d8;border:1px solid #7f9db9;border-radius: 0;cursor:pointer;font-family:DejaVu Sans,sans-serif;font-size:11px;">Save As...</button>
              </div>
            </div>
            ${renderMonitorHtml(getThemeDesktopPreviewHex())}
          `;
        };

        const renderDesktopTabHtml = () => {
          const wp = WALLPAPERS[selectedWallpaperIdx];
          return `
            <div>Select a background image or wallpaper for your desktop:</div>
            ${renderMonitorHtml(wp.bgCss, selectedWallpaperPos)}
            <div style="display:flex;gap:10px;flex:1;">
              <div style="flex:1;border:1px solid #7f9db9;background:#fff;max-height:100px;overflow-y:auto;padding:2px;">
                ${WALLPAPERS.map((w, idx) => `
                  <div class="dp-wp-item" data-idx="${idx}" style="padding:2px 6px;cursor:pointer;background:${idx === selectedWallpaperIdx ? "#316ac5" : "transparent"};color:${idx === selectedWallpaperIdx ? "#fff" : "#000"};border-radius: 0;">
                    ${w.name}
                  </div>
                `).join("")}
              </div>
              <div style="display:flex;flex-direction:column;gap:6px;">
                <button id="dp-wp-browse" style="min-width:75px;height:23px;border:1px solid #7f9db9;background:#ece9d8;border-radius: 0;cursor:pointer;font-family:DejaVu Sans,sans-serif;font-size:11px;">Browse...</button>
                <select id="dp-wp-position" style="height:22px;border:1px solid #7f9db9;font-family:DejaVu Sans,sans-serif;font-size:11px;">
                  <option value="stretch" ${selectedWallpaperPos === "stretch" ? "selected" : ""}>Stretch</option>
                  <option value="tile" ${selectedWallpaperPos === "tile" ? "selected" : ""}>Tile</option>
                  <option value="center" ${selectedWallpaperPos === "center" ? "selected" : ""}>Center</option>
                </select>
              </div>
            </div>
          `;
        };

        const renderAppearanceTabHtml = () => {
          return `
            <div>Select the style, color scheme, and size for window chrome and buttons:</div>
            ${renderMonitorHtml(getThemeDesktopPreviewHex())}
            <div style="display:flex;flex-direction:column;gap:8px;">
              <div>
                <label style="display:block;margin-bottom:2px;">Window and button style:</label>
                <select id="dp-style-select" style="width:100%;height:22px;border:1px solid #7f9db9;font-family:'DejaVu Sans',sans-serif;font-size:11px;">
                  <option value="cobalt" ${selectedTheme !== "classic-bevel" ? "selected" : ""}>HR-OS Cobalt style</option>
                  <option value="classic" ${selectedTheme === "classic-bevel" ? "selected" : ""}>HR-OS Classic style</option>
                </select>
              </div>
              <div>
                <label style="display:block;margin-bottom:2px;">Color scheme:</label>
                <select id="dp-color-select" style="width:100%;height:22px;border:1px solid #7f9db9;font-family:'DejaVu Sans',sans-serif;font-size:11px;">
                  <option value="cobalt-blue" ${selectedTheme === "cobalt-blue" ? "selected" : ""}>Default (blue)</option>
                  <option value="cobalt-olive" ${selectedTheme === "cobalt-olive" ? "selected" : ""}>Olive Green</option>
                  <option value="cobalt-silver" ${selectedTheme === "cobalt-silver" ? "selected" : ""}>Silver</option>
                  <option value="classic-bevel" ${selectedTheme === "classic-bevel" ? "selected" : ""}>Classic Standard</option>
                  <option value="modern-dark" ${selectedTheme === "modern-dark" ? "selected" : ""}>Obsidian Dark (Modern)</option>
                </select>
              </div>
            </div>
          `;
        };

        const renderSettingsTabHtml = () => {
          const sliderVal =
            selectedResWidth >= 1920
              ? 4
              : selectedResWidth >= 1280
              ? selectedResHeight >= 1024
                ? 3
                : 2
              : selectedResWidth >= 1024
              ? 1
              : 0;
          return `
            <div>Drag the slider to adjust screen resolution, or select color quality:</div>
            ${renderMonitorHtml("#245edb")}
            <div style="display:flex;gap:12px;margin-top:4px;">
              <!-- Screen Resolution Slider -->
              <div style="flex:1;border:1px solid #d0d0bf;border-radius: 0;padding:8px 10px;">
                <div style="font-weight:bold;color:#0a246a;margin-bottom:6px;">Screen resolution</div>
                <div style="display:flex;align-items:center;gap:6px;">
                  <span style="font-size:10px;">Less</span>
                  <input id="dp-res-slider" type="range" min="0" max="4" value="${sliderVal}" style="flex:1;cursor:pointer;" />
                  <span style="font-size:10px;">More</span>
                </div>
                <div id="dp-res-text" style="text-align:center;font-weight:bold;margin-top:6px;font-size:11px;font-variant-numeric:tabular-nums;">${selectedResWidth} by ${selectedResHeight} pixels</div>
              </div>

              <!-- Color Quality -->
              <div style="flex:1;border:1px solid #d0d0bf;border-radius: 0;padding:8px 10px;">
                <div style="font-weight:bold;color:#0a246a;margin-bottom:6px;">Color quality</div>
                <select style="width:100%;height:22px;border:1px solid #7f9db9;font-family:DejaVu Sans,sans-serif;font-size:11px;margin-top:6px;">
                  <option>Highest (32 bit)</option>
                  <option>Medium (16 bit)</option>
                </select>
              </div>
            </div>
          `;
        };

        renderView();
      },
    });
  },
};
