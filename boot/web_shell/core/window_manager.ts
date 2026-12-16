/**
 * HR-OS Window Manager
 * ====================
 * High-performance, modular Window Manager handling dragging, 8-way resizing,
 * Aero-Snap, Cascade/Tile layouts, System Menus, z-index stacking, and MRU focus.
 */

import {
  AppDefinition,
  WINDOW_CLOSE_HOOKS,
  WINDOW_FOCUS_HOOKS,
  WindowConfig,
  WindowGeometry,
  WindowManagerInterface,
  WindowState,
  escapeHtml,
  hasInlineStyle,
} from './types';
import { applySolidSurface, isStandardRgbBrowser } from './surface';
import { applyWindowChromeSurfaces, bindTaskbarTabHover, getActiveThemeChromePalette, isCobaltThemeId } from './theme';
import {
  applyToggleMaximizeGeometry,
  applyWindowRestoredDomCoords,
  bindWindowDragGesture,
  bindWindowResizeGestures,
  cascadeOpenWindows,
  clampWindowToViewport,
  computeAltTabOrderedWindows,
  cycleAltTabOverlay,
  handleAltShiftResizeShortcut,
  handleAltSnapShortcut,
  handleBrowserQuickNavShortcut,
  isNonMaximizableAppId,
  isWindowMaximizable,
  openWindowSystemMenuOverlay,
  renderDesktopModal,
  renderDesktopToast,
  restoreWindowBounds,
  syncWindowMaxButtonIcon,
  tileOpenWindows,
} from './window_gestures';
import { SVG_ICONS, SvgCacheScope, scopeSvgMarkup } from '../ui/icons';
import { AUDIO_ENGINE } from './audio';
import { ClipboardManager } from './clipboard';
import { bindBrowserControls } from '../apps/browser';

const FOCUS_BOUND_WINDOWS = new WeakSet<HTMLElement>();

const INTERACTIVE_KEY_APP_IDS: ReadonlySet<string> = new Set<string>([
  'app-editor',
  'app-browser',
  'app-explorer',
  'app-minesweeper',
  'app-terminal',
  'app-calculator',
]);

function normalizeHotkeyLookupKey(raw: string): string {
  const lower = raw.trim().toLowerCase().replace(/_/g, '');
  if (lower === 'pgup') return 'pageup';
  if (lower === 'pgdn') return 'pagedown';
  if (lower === 'ins') return 'insert';
  if (lower === 'del') return 'delete';
  return lower;
}

function blurContainedFocusIfRgb(el: HTMLElement | null | undefined): void {
  if (!el || typeof isStandardRgbBrowser !== 'function' || !isStandardRgbBrowser() || typeof document === 'undefined') {
    return;
  }
  const activeEl = document.activeElement as HTMLElement | null | undefined;
  if (
    activeEl &&
    activeEl !== document.body &&
    (activeEl === el || (typeof el.contains === 'function' && el.contains(activeEl))) &&
    typeof activeEl.blur === 'function'
  ) {
    activeEl.blur();
  }
}

export class WindowManager implements WindowManagerInterface {
  private findAppDef(id?: string): AppDefinition | undefined {
    if (!id || typeof window === 'undefined') return undefined;
    const appsList: AppDefinition[] = Array.isArray(window.APPS) ? window.APPS : [];
    const norm = id.toLowerCase();
    const pref = norm.startsWith('app-') ? norm : `app-${norm}`;
    return appsList.find(a => a.id.toLowerCase() === norm || a.id.toLowerCase() === pref);
  }

  private syncProcessSpawn(win: WindowState, app?: AppDefinition): void {
    const sys = typeof window !== 'undefined' ? window.hrOs?.sys : null;
    if (!sys || typeof sys.spawnProcess !== 'function') return;
    this.windows.forEach(w => {
      if (w.id !== win.id && !w.isMinimized && !w.isUnlaunched && typeof sys.setProcessState === 'function') {
        sys.setProcessState(w.appId || w.id, 'READY');
      }
    });
    const appId = win.appId || win.id;
    const binaryPath = win.binaryPath || app?.binaryPath || `/bin/${appId.replace(/^app-/, '')}.elf`;
    const binName = binaryPath.split('/').filter(Boolean).pop() || `${appId}.elf`;
    const domNodes = win.element && typeof win.element.querySelectorAll === 'function' ? win.element.querySelectorAll('*').length : 64;
    const memMb = Math.max(2, Math.round(((win.width * win.height * 4) + domNodes * 2048) / (1024 * 1024)));
    const proc = sys.spawnProcess(appId, binName, binaryPath, memMb, 1);
    if (proc && typeof proc.pid === 'number') {
      win.pid = proc.pid;
      win.binaryPath = binaryPath;
    }
  }

  public getOpenWindows(): WindowState[] {
    return Array.from(this.windows.values()).filter(w => !w.isUnlaunched);
  }

  public getWindow(id: string): WindowState | undefined {
    const w = this.windows.get(id);
    return w && !w.isUnlaunched ? w : undefined;
  }

  public getActiveWindow(): WindowState | null {
    let topWin: WindowState | null = null;
    this.windows.forEach(w => {
      if (!w.isMinimized && !w.isUnlaunched && (!topWin || w.zIndex > topWin.zIndex)) topWin = w;
    });
    return topWin;
  }

  private static globalRpcHandlers: Map<Window, (e: MessageEvent) => void> = new Map();
  public static registerRpcHandler(sourceWindow: Window, handler: (e: MessageEvent) => void): void {
    WindowManager.globalRpcHandlers.set(sourceWindow, handler);
  }
  public static unregisterRpcHandler(sourceWindow: Window): void {
    WindowManager.globalRpcHandlers.delete(sourceWindow);
  }

  private windows: Map<string, WindowState> = new Map();
  private mruHistory: string[] = [];
  private showDesktopSavedIds: string[] = [];
  private showDesktopSavedActiveId: string | null = null;
  private isRestoringShowDesktop: boolean = false;
  private activeZIndex: number = 200;
  private desktopEl: HTMLElement | null;
  private taskbarTabsEl: HTMLElement | null;

  public getMruHistory(): string[] {
    return [...this.mruHistory];
  }

  public getAltTabOrderedWindows(): WindowState[] {
    return computeAltTabOrderedWindows(this.getOpenWindows(), this.mruHistory);
  }

  public restoreMinimizedWindow(id: string): void {
    const w = this.windows.get(id);
    if (!w || w.isUnlaunched) return;
    if (!this.isRestoringShowDesktop) {
      this.showDesktopSavedIds = [];
      this.showDesktopSavedActiveId = null;
    }
    applyWindowRestoredDomCoords(w);
  }

  public cascadeWindows(): void {
    cascadeOpenWindows(this, this.getOpenWindows());
  }

  public tileWindows(mode: 'horizontal' | 'vertical'): void {
    tileOpenWindows(this, this.getOpenWindows(), mode);
  }

  public openWindowSystemMenu(id: string, anchorX?: number, anchorY?: number): void {
    const w = this.getWindow(id);
    if (!w) return;
    openWindowSystemMenuOverlay(this, w, anchorX, anchorY);
  }

  public refreshThemeSurfaces(): void {
    const palette = getActiveThemeChromePalette();
    this.windows.forEach(w => {
      if (w.isUnlaunched) return;
      const isWinActive = !w.isMinimized && w.element.classList.contains('active');
      applyWindowChromeSurfaces(w.element, isWinActive, palette);
      if (w.taskbarButton) {
        this.applyXpSurfaceColor(w.taskbarButton, isWinActive ? palette.activeTab : palette.inactiveTab);
        if (hasInlineStyle(w.taskbarButton)) w.taskbarButton.style.color = '#ffffff';
      }
    });
  }

  private bindWindowFocusOnMouseDown(winEl: HTMLElement, winId: string): void {
    if (typeof winEl.addEventListener === 'function') {
      if (FOCUS_BOUND_WINDOWS.has(winEl)) return;
      FOCUS_BOUND_WINDOWS.add(winEl);
      winEl.addEventListener(
        'mousedown',
        () => {
          if (!winEl.classList.contains('active')) {
            this.focusWindow(winId);
          }
        },
        true
      );
    } else {
      winEl.onmousedown = () => {
        if (!winEl.classList.contains('active')) {
          this.focusWindow(winId);
        }
      };
    }
  }

  public computeDamageRect(x1: number, y1: number, w1: number, h1: number, x2: number, y2: number, w2: number, h2: number): WindowGeometry {
    if (w1 === 0 && h1 === 0) return { x: x2, y: y2, width: w2, height: h2 };
    if (w2 === 0 && h2 === 0) return { x: x1, y: y1, width: w1, height: h1 };
    const minX = Math.min(x1, x2), minY = Math.min(y1, y2), maxX = Math.max(x1 + w1, x2 + w2), maxY = Math.max(y1 + h1, y2 + h2);
    return { x: minX, y: minY, width: maxX - minX, height: maxY - minY };
  }

  private getDesktopEl(): HTMLElement {
    if (!this.desktopEl || this.desktopEl === document.body) {
      const el = document.getElementById('windows-container') || document.getElementById('desktop-area');
      if (el) this.desktopEl = el;
    }
    return this.desktopEl || document.body;
  }

  private getTaskbarTabsEl(): HTMLElement {
    if (!this.taskbarTabsEl || this.taskbarTabsEl === document.body) {
      const el = document.getElementById('taskbar-window-tabs');
      if (el) this.taskbarTabsEl = el;
    }
    return this.taskbarTabsEl || document.body;
  }

  constructor() {
    this.desktopEl = typeof document !== 'undefined' ? (document.getElementById('desktop-area') || document.body) : null;
    this.taskbarTabsEl = typeof document !== 'undefined' ? (document.getElementById('taskbar-window-tabs') || document.body) : null;
  }

  private bindTaskbarButton(tbBtn: HTMLElement, winState: WindowState): void {
    bindTaskbarTabHover(tbBtn);
    tbBtn.onclick = () => {
      if (winState.isMinimized) {
        this.restoreMinimizedWindow(winState.id);
        this.focusWindow(winState.id);
      } else if (winState.element.classList.contains('active')) {
        this.minimizeWindow(winState.id);
      } else {
        this.focusWindow(winState.id);
      }
    };
  }

  private renderTaskbarTabHtml(iconSvg: string, rawTitle: string): string {
    const shortTitle = rawTitle.length > 18 ? `${rawTitle.slice(0, 17).trimEnd()}\u2026` : rawTitle;
    const tabIcon = scopeSvgMarkup(iconSvg, SvgCacheScope.Taskbar);
    return `<span class="tb-tab-icon" style="width:16px;height:16px;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;">${tabIcon}</span><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1;min-width:0;color:#ffffff;">${escapeHtml(shortTitle)}</span>`;
  }

  public openWindow(config: WindowConfig): WindowState {
    if (!this.isRestoringShowDesktop) {
      this.showDesktopSavedIds = [];
      this.showDesktopSavedActiveId = null;
    }
    const palette = getActiveThemeChromePalette();
    const isCobalt = isCobaltThemeId(palette.id);

    if (this.windows.has(config.id)) {
      const existing = this.windows.get(config.id)!;
      existing.title = config.title || existing.title || '';
      existing.iconSvg = config.iconSvg || existing.iconSvg || '';
      if (config.iconBg) existing.iconBg = config.iconBg;
      if (config.onClose) existing.onClose = config.onClose;
      if (config.maximizable !== undefined) existing.maximizable = config.maximizable;
      if (config.x !== undefined) existing.x = config.x;
      if (config.y !== undefined) existing.y = config.y;
      const wasUnlaunchedOrTransformed = Boolean(
        existing.isUnlaunched || existing.isMaximized || existing.isSnapped
      );
      existing.isMaximized = false;
      existing.isSnapped = false;
      existing.element.classList.remove('maximized', 'snapped');
      syncWindowMaxButtonIcon(existing);
      if (wasUnlaunchedOrTransformed) {
        const nextW = config.width || existing.prevW || existing.width;
        const nextH = config.height || existing.prevH || existing.height;
        if (nextW) { existing.width = nextW; existing.element.style.width = `${nextW}px`; }
        if (nextH) { existing.height = nextH; existing.element.style.height = `${nextH}px`; }
        existing.prevX = undefined; existing.prevY = undefined;
        existing.prevW = undefined; existing.prevH = undefined;
      }
      const evW = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800;
      const evH = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600;
      const clampedExisting = clampWindowToViewport(existing.x, existing.y, existing.width, existing.height, evW, evH);
      existing.x = clampedExisting.x;
      existing.y = clampedExisting.y;
      existing.element.style.display = 'flex';
      existing.element.style.visibility = 'visible';
      existing.element.style.left = `${existing.x}px`;
      existing.element.style.top = `${existing.y}px`;
      if (typeof existing.element.removeAttribute === 'function') {
        existing.element.removeAttribute('data-is-minimized');
      }
      existing.isMinimized = false;
      existing.isUnlaunched = false;
      this.bindWindowFocusOnMouseDown(existing.element, config.id);
      this.syncProcessSpawn(existing, this.findAppDef(existing.appId || existing.id));

      const titleSpan =
        existing.element.querySelector('.window-title > span:last-child') ||
        existing.element.querySelector('.window-title > span') ||
        existing.element.querySelector('.window-title span');
      if (titleSpan) titleSpan.textContent = existing.title;
      const iconDiv = existing.element.querySelector('.window-title-icon');
      if (iconDiv && existing.iconSvg && iconDiv.children.length === 0) iconDiv.innerHTML = existing.iconSvg;

      if (!existing.taskbarButton) {
        const tbBtn = document.createElement('div');
        tbBtn.className = 'taskbar-tab active';
        tbBtn.id = `tb-${config.id}`;
        tbBtn.title = existing.title;
        tbBtn.innerHTML = this.renderTaskbarTabHtml(existing.iconSvg, existing.title);
        this.bindTaskbarButton(tbBtn, existing);
        existing.taskbarButton = tbBtn;
        this.getTaskbarTabsEl().appendChild(tbBtn);
      } else {
        existing.taskbarButton.style.display = 'flex';
        existing.taskbarButton.classList.remove('minimized');
        existing.taskbarButton.title = existing.title;
        const tbTitle = existing.taskbarButton.querySelector('span:last-child');
        const shortLbl = existing.title.length > 18 ? `${existing.title.slice(0, 17).trimEnd()}\u2026` : existing.title;
        if (tbTitle) tbTitle.textContent = shortLbl;
        const tbIcon = existing.taskbarButton.querySelector('.tb-tab-icon');
        if (tbIcon && existing.iconSvg) {
          tbIcon.innerHTML = scopeSvgMarkup(existing.iconSvg, SvgCacheScope.Taskbar);
        }
      }

      const headerEl = existing.element.querySelector('.window-header') as HTMLElement | null;
      if (headerEl) {
        this.setupWindowDragging(headerEl, existing);
      }
      if (config.contentRenderer && !existing.contentRendered) {
        const bodyEl = existing.element.querySelector('.window-body') as HTMLElement;
        if (bodyEl) {
          config.contentRenderer(bodyEl, existing);
          existing.contentRendered = true;
        }
      }

      this.setupWindowResizing(existing);
      this.focusWindow(config.id);
      return existing;
    }

    const existingDomEl = document.getElementById(`win-${config.id}`) || document.getElementById(config.id);
    const isAdopted = !!existingDomEl;
    const winEl = existingDomEl || document.createElement('div');
    const domAttrX = existingDomEl && typeof existingDomEl.getAttribute === 'function' ? parseInt(existingDomEl.getAttribute('data-x') || '', 10) : NaN;
    const domAttrY = existingDomEl && typeof existingDomEl.getAttribute === 'function' ? parseInt(existingDomEl.getAttribute('data-y') || '', 10) : NaN;
    const rawX = config.x ?? (!isNaN(domAttrX) ? domAttrX : (96 + (this.windows.size * 25) % 150));
    const rawY = config.y ?? (!isNaN(domAttrY) ? domAttrY : (10 + (this.windows.size * 25) % 100));
    const viewW = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800;
    const viewH = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600;
    const clampedSpawn = clampWindowToViewport(rawX, rawY, config.width || 400, config.height || 300, viewW, viewH);
    const defaultX = clampedSpawn.x;
    const defaultY = clampedSpawn.y;
    const allowMaximize = !isNonMaximizableAppId(config.appId || config.id) && !isNonMaximizableAppId(config.id) && config.maximizable !== false;
    const frameRadius = isCobalt ? '6px 6px 0 0' : '0';

    if (!isAdopted) {
      winEl.className = 'window-frame active';
      winEl.id = `win-${config.id}`;
      winEl.setAttribute(
        'style',
        `position: absolute; width: ${config.width}px; height: ${config.height}px; left: ${defaultX}px; top: ${defaultY}px; z-index: ${++this.activeZIndex}; background: ${palette.activeWindowFrame}; background-color: ${palette.activeWindowFrame}; display: flex; flex-direction: column; visibility: visible; border: 1px solid ${palette.activeBorder}; border-top: 2px solid ${palette.activeBorderTop}; padding: 3px; border-radius: ${frameRadius}; box-shadow: none; box-sizing: border-box;`
      );
      const handlesHtml = `<div class="window-resize-handle resize-se" data-dir="se" title="Resize"></div><div class="window-resize-handle resize-e" data-dir="e"></div><div class="window-resize-handle resize-s" data-dir="s"></div><div class="window-resize-handle resize-w" data-dir="w"></div><div class="window-resize-handle resize-n" data-dir="n"></div><div class="window-resize-handle resize-ne" data-dir="ne"></div><div class="window-resize-handle resize-nw" data-dir="nw"></div><div class="window-resize-handle resize-sw" data-dir="sw"></div>`;
      const bodyHtml = `<div class="window-body" style="background: #ece9d8; background-color: #ece9d8; border: 1px solid #7f9db9; border-radius: 0; box-shadow: none; box-sizing: border-box; width: 100%; height: 100%; display: flex; flex-direction: column; flex: 1 1 auto;"></div>`;

      if (config.customHeaderHtml) {
        winEl.innerHTML = config.customHeaderHtml + bodyHtml + handlesHtml;
      } else {
        winEl.innerHTML = `
          <div class="window-header" style="display:flex;align-items:center;justify-content:space-between;gap:4px;">
            <div class="window-title" style="flex:0 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">
              <div class="window-title-icon" title="System Menu" style="flex-shrink:0;">${config.iconSvg}</div>
              <span style="min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(config.title)}</span>
            </div>
            <div class="window-drag-region" style="flex:1 1 4px;height:100%;min-width:4px;"></div>
            <div class="window-controls" style="margin-left:auto;flex-shrink:0;">
              <button class="win-btn win-btn-min" title="Minimize">${SVG_ICONS.winMin}</button>
              ${allowMaximize ? `<button class="win-btn win-btn-max" title="Maximize">${SVG_ICONS.winMax}</button>` : ''}
              <button class="win-btn win-btn-close" title="Close">${SVG_ICONS.winClose}</button>
            </div>
          </div>
          ${bodyHtml}
          ${handlesHtml}
        `;
      }
      applyWindowChromeSurfaces(winEl, true, palette);
      this.applyXpSurfaceColor(winEl.querySelector('.window-body') as HTMLElement | null, '#ece9d8');
    } else {
      winEl.style.display = 'flex';
      winEl.style.visibility = 'visible';
      winEl.style.left = `${defaultX}px`;
      winEl.style.top = `${defaultY}px`;
      if (typeof winEl.removeAttribute === 'function') winEl.removeAttribute('data-is-minimized');
      if (config.width) winEl.style.width = `${config.width}px`;
      if (config.height) winEl.style.height = `${config.height}px`;
      winEl.style.padding = '3px';
      winEl.style.boxShadow = 'none';
      winEl.classList.remove('inactive', 'maximized', 'snapped');
      winEl.classList.add('active');
      const adoptedTitleSpan = winEl.querySelector('.window-title > span:last-child') || winEl.querySelector('.window-title span');
      if (adoptedTitleSpan) adoptedTitleSpan.textContent = config.title;
      applyWindowChromeSurfaces(winEl, true, palette);
    }

    const bodyEl = winEl.querySelector('.window-body') as HTMLElement;
    const hasMaxControl =
      config.maximizable !== undefined
        ? config.maximizable
        : config.customHeaderHtml
        ? config.customHeaderHtml.includes('win-btn-max')
        : !isAdopted
        ? allowMaximize
        : Boolean(typeof winEl.querySelector === 'function' && winEl.querySelector('.win-btn-max'));

    const matchedApp = this.findAppDef(config.appId || config.id);
    const winState: WindowState = {
      id: config.id,
      appId: config.appId || matchedApp?.id || config.id,
      binaryPath: config.binaryPath || matchedApp?.binaryPath,
      title: config.title,
      iconSvg: config.iconSvg,
      iconBg: config.iconBg,
      x: defaultX,
      y: defaultY,
      width: config.width,
      height: config.height,
      isMaximized: false,
      isMinimized: false,
      isUnlaunched: false,
      isSnapped: false,
      maximizable: hasMaxControl,
      zIndex: ++this.activeZIndex,
      element: winEl,
      onClose: config.onClose,
    };
    winEl.style.zIndex = `${winState.zIndex}`;
    if (!isAdopted) {
      this.getDesktopEl().appendChild(winEl);
    }
    this.windows.set(config.id, winState);
    this.syncProcessSpawn(winState, matchedApp);

    if (config.contentRenderer) {
      config.contentRenderer(bodyEl, winState);
      winState.contentRendered = true;
    }

    const headerEl = winEl.querySelector('.window-header') as HTMLElement;
    if (headerEl) {
      this.setupWindowDragging(headerEl, winState);
    }
    this.setupWindowResizing(winState);

    const minBtn = winEl.querySelector('.win-btn-min') as HTMLButtonElement;
    const maxBtn = winEl.querySelector('.win-btn-max') as HTMLButtonElement;
    const closeBtn = winEl.querySelector('.win-btn-close') as HTMLButtonElement;

    if (minBtn) minBtn.onclick = e => { e.stopPropagation(); this.minimizeWindow(config.id); };
    if (maxBtn) maxBtn.onclick = e => { e.stopPropagation(); this.toggleMaximize(config.id); };
    if (closeBtn) closeBtn.onclick = e => { e.stopPropagation(); this.closeWindow(config.id); };

    this.bindWindowFocusOnMouseDown(winEl, config.id);

    let tbBtn = document.getElementById(`tb-${config.id}`);
    const resolvedTitle = winState.title || config.title;
    if (!tbBtn) {
      tbBtn = document.createElement('div');
      tbBtn.className = 'taskbar-tab active';
      tbBtn.id = `tb-${config.id}`;
      tbBtn.title = resolvedTitle;
      tbBtn.innerHTML = this.renderTaskbarTabHtml(config.iconSvg, resolvedTitle);
      this.bindTaskbarButton(tbBtn, winState);
      this.getTaskbarTabsEl().appendChild(tbBtn);
    } else {
      tbBtn.className = 'taskbar-tab active';
      tbBtn.title = resolvedTitle;
      tbBtn.style.display = 'flex';
      tbBtn.innerHTML = this.renderTaskbarTabHtml(config.iconSvg, resolvedTitle);
      this.bindTaskbarButton(tbBtn, winState);
    }

    winState.taskbarButton = tbBtn;
    this.windows.set(config.id, winState);
    this.focusWindow(config.id);
    return winState;
  }

  private applyXpSurfaceColor(el: HTMLElement | null | undefined, hex: string): void {
    applySolidSurface(el, hex);
  }

  public focusWindow(id: string): void {
    const win = this.windows.get(id);
    if (!win) return;

    if (!this.isRestoringShowDesktop) {
      this.showDesktopSavedIds = [];
      this.showDesktopSavedActiveId = null;
    }

    const palette = getActiveThemeChromePalette();
    this.mruHistory = [id, ...this.mruHistory.filter(wId => wId !== id)];

    const sys = typeof window !== 'undefined' ? window.hrOs?.sys : null;
    this.windows.forEach(w => {
      if (w.id === id) return;
      blurContainedFocusIfRgb(w.element);
      if (w.element.classList.contains('active') || !w.element.classList.contains('inactive')) {
        w.element.classList.remove('active');
        w.element.classList.add('inactive');
        applyWindowChromeSurfaces(w.element, false, palette);
        this.applyXpSurfaceColor(w.taskbarButton, palette.inactiveTab);
        if (hasInlineStyle(w.taskbarButton)) w.taskbarButton.style.color = '#ffffff';
      }
      w.taskbarButton?.classList.remove('active');
      if (!w.isMinimized && sys && typeof sys.setProcessState === 'function') {
        sys.setProcessState(w.appId || w.id, 'READY');
      }
    });

    win.isMinimized = false;
    win.isUnlaunched = false;
    if (!win.pid) {
      this.syncProcessSpawn(win, this.findAppDef(win.appId || win.id));
    } else if (sys && typeof sys.setProcessState === 'function') {
      sys.setProcessState(win.appId || win.id, 'RUNNING');
    }
    if (!win.taskbarButton) {
      let tbBtn = document.getElementById(`tb-${win.id}`);
      if (!tbBtn) {
        tbBtn = document.createElement('div');
        tbBtn.className = 'taskbar-tab active';
        tbBtn.id = `tb-${win.id}`;
        tbBtn.title = win.title;
        tbBtn.innerHTML = this.renderTaskbarTabHtml(win.iconSvg, win.title);
        this.getTaskbarTabsEl().appendChild(tbBtn);
      }
      this.bindTaskbarButton(tbBtn, win);
      win.taskbarButton = tbBtn;
    }
    win.taskbarButton.style.display = 'flex';
    win.element.style.display = 'flex';
    win.element.style.visibility = 'visible';
    win.element.style.left = `${win.x}px`;
    win.element.style.top = `${win.y}px`;
    win.zIndex = ++this.activeZIndex;
    win.element.style.zIndex = `${win.zIndex}`;
    win.element.classList.remove('inactive');
    win.element.classList.add('active');
    applyWindowChromeSurfaces(win.element, true, palette);
    win.taskbarButton?.classList.add('active');
    win.taskbarButton?.classList.remove('minimized');
    this.applyXpSurfaceColor(win.taskbarButton, palette.activeTab);
    if (hasInlineStyle(win.taskbarButton)) win.taskbarButton.style.color = '#ffffff';
    const focusHook = WINDOW_FOCUS_HOOKS.get(win.element);
    if (focusHook) {
      focusHook();
    }
  }

  public minimizeWindow(id: string): void {
    const win = this.windows.get(id);
    if (!win) return;
    blurContainedFocusIfRgb(win.element);
    const palette = getActiveThemeChromePalette();
    win.isMinimized = true;
    const sys = typeof window !== 'undefined' ? window.hrOs?.sys : null;
    if (sys && typeof sys.setProcessState === 'function') {
      sys.setProcessState(win.appId || win.id, 'SLEEPING');
    }
    win.element.style.display = 'flex';
    win.element.style.visibility = 'visible';
    win.element.style.left = '-3000px';
    win.element.style.top = '-3000px';
    win.element.style.zIndex = '0';
    win.element.classList.remove('active');
    win.element.classList.add('inactive');
    applyWindowChromeSurfaces(win.element, false, palette);
    win.taskbarButton?.classList.remove('active');
    win.taskbarButton?.classList.add('minimized');
    this.applyXpSurfaceColor(win.taskbarButton, palette.inactiveTab);
    if (hasInlineStyle(win.taskbarButton)) win.taskbarButton.style.color = '#ffffff';

    const nextId = this.mruHistory.find(wId => {
      const w = this.windows.get(wId);
      return w && !w.isMinimized && wId !== id;
    });
    if (nextId) {
      this.focusWindow(nextId);
    }
  }

  public toggleMaximize(id: string): void {
    const win = this.windows.get(id);
    if (!win) return;
    if (!win.isMaximized && !isWindowMaximizable(win)) return;
    applyToggleMaximizeGeometry(win);
    AUDIO_ENGINE.playClick();
  }

  public unsnapWindow(id: string): void {
    const win = this.windows.get(id);
    if (!win || !win.isSnapped) return;
    win.isSnapped = false;
    win.element.classList.remove('snapped');
    restoreWindowBounds(win);
    syncWindowMaxButtonIcon(win);
  }

  public closeWindow(id: string): void {
    const win = this.windows.get(id);
    if (!win) return;

    try {
      win.onClose?.(win);
      const closeHook = WINDOW_CLOSE_HOOKS.get(win.element);
      if (closeHook) closeHook();
    } catch (err) {
      console.error(`[WindowManager] Error in onClose handler for window ${id}:`, err);
    }
    blurContainedFocusIfRgb(win.element);

    const sys = typeof window !== 'undefined' ? window.hrOs?.sys : null;
    if (sys && typeof sys.terminateAppProcess === 'function') {
      sys.terminateAppProcess(win.appId || id);
    }

    win.isMaximized = false;
    win.isSnapped = false;
    if (win.prevW !== undefined) win.width = win.prevW;
    if (win.prevH !== undefined) win.height = win.prevH;
    if (win.prevX !== undefined) win.x = win.prevX;
    if (win.prevY !== undefined) win.y = win.prevY;
    win.prevX = undefined;
    win.prevY = undefined;
    win.prevW = undefined;
    win.prevH = undefined;

    const matchedApp = this.findAppDef(win.appId || id);
    win.element.classList.remove('active', 'maximized', 'snapped');
    win.element.classList.add('inactive');
    syncWindowMaxButtonIcon(win);
    if (matchedApp?.renderStaticHtml) {
      win.element.style.width = `${win.width}px`;
      win.element.style.height = `${win.height}px`;
      win.element.style.left = '-3000px';
      win.element.style.top = '-3000px';
      win.element.style.zIndex = '0';
      win.element.setAttribute('data-is-minimized', 'true');
    } else {
      win.element.remove();
    }
    win.taskbarButton?.remove();
    win.taskbarButton = undefined;
    this.windows.delete(id);
    this.mruHistory = this.mruHistory.filter(wId => wId !== id);
    this.showDesktopSavedIds = this.showDesktopSavedIds.filter(wId => wId !== id);
    if (this.showDesktopSavedActiveId === id) {
      this.showDesktopSavedActiveId = null;
    }

    const nextId = this.mruHistory.find(wId => {
      const w = this.windows.get(wId);
      return w && !w.isMinimized && !w.isUnlaunched;
    });
    if (nextId) {
      this.focusWindow(nextId);
    }
  }

  public setupWindowDragging(headerEl: HTMLElement, winState: WindowState): void {
    bindWindowDragGesture(this, headerEl, winState);
  }

  public setupWindowResizing(winState: WindowState): void {
    bindWindowResizeGestures(this, winState);
  }

  public adoptExistingWindows(): void {
    const palette = getActiveThemeChromePalette();
    const desktop = document.getElementById('windows-container') || this.getDesktopEl();
    const existing = desktop.querySelectorAll('.window-frame');
    existing.forEach(rawWinEl => {
      const winEl = rawWinEl as HTMLElement;
      const id = winEl.id.replace('window-', '').replace('win-', '');
      if (this.windows.has(id) || id === 'app-hr_counter') return;

      const headerEl = winEl.querySelector('.window-header') as HTMLElement;
      const minBtn = winEl.querySelector('.win-btn-min') as HTMLButtonElement;
      const maxBtn = winEl.querySelector('.win-btn-max') as HTMLButtonElement;
      const closeBtn = winEl.querySelector('.win-btn-close') as HTMLButtonElement;

      const adoptedApp = this.findAppDef(id);
      const computedW = adoptedApp?.defaultWidth || winEl.offsetWidth || parseInt(winEl.style.width, 10) || (window.innerWidth - 98);
      const computedH = adoptedApp?.defaultHeight || winEl.offsetHeight || parseInt(winEl.style.height, 10) || (window.innerHeight - 54);
      const isBrowser = id === 'app-browser' || id === 'browser';
      const isDisplayNone = winEl.style.display === 'none';
      const parsedLeft = parseInt(winEl.style.left, 10);
      const isHidden =
        isDisplayNone ||
        winEl.style.visibility === 'hidden' ||
        parsedLeft < -1000 ||
        winEl.getAttribute('data-is-minimized') === 'true';
      const attrX = winEl.getAttribute('data-x');
      const attrY = winEl.getAttribute('data-y');
      const targetX = attrX ? parseInt(attrX, 10) : parsedLeft >= -1000 ? parsedLeft : 86;
      const targetY = attrY ? parseInt(attrY, 10) : parseInt(winEl.style.top, 10) || 8;
      const titleSpan =
        winEl.querySelector('.window-title > span:last-child') ||
        winEl.querySelector('.window-title > span') ||
        winEl.querySelector('.window-title span');
      const winTitle =
        titleSpan?.textContent ||
        (isBrowser ? 'CosmoBrowse' : adoptedApp?.name || id);
      const iconEl = winEl.querySelector('.window-title-icon svg, .window-title-icon img') as HTMLElement | null;
      const iconSvg =
        adoptedApp?.windowIconSvg ||
        (iconEl ? iconEl.outerHTML : isBrowser ? SVG_ICONS.browser : SVG_ICONS[id] || SVG_ICONS.browser);

      const titleContainer = winEl.querySelector('.window-title') as HTMLElement | null;
      if (titleContainer) {
        const existingIconBox = titleContainer.querySelector('.window-title-icon') as HTMLElement | null;
        if (existingIconBox) {
          existingIconBox.innerHTML = iconSvg;
        } else {
          titleContainer.innerHTML = `<div class="window-title-icon" title="System Menu" style="flex-shrink:0;">${iconSvg}</div><span style="min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(winTitle)}</span>`;
        }
      }
      if (minBtn) minBtn.innerHTML = SVG_ICONS.winMin;
      if (maxBtn) maxBtn.innerHTML = SVG_ICONS.winMax;
      if (closeBtn) closeBtn.innerHTML = SVG_ICONS.winClose;

      const bodyEl = winEl.querySelector('.window-body') as HTMLElement | null;
      const hasContent = bodyEl ? bodyEl.children.length > 0 : false;

      const winState: WindowState = {
        id,
        appId: adoptedApp?.id || id,
        binaryPath: adoptedApp?.binaryPath,
        title: winTitle,
        iconSvg,
        iconBg: adoptedApp?.iconBg || '#0284c7',
        x: isNaN(targetX) ? 86 : targetX,
        y: isNaN(targetY) ? 8 : targetY,
        width: computedW,
        height: computedH,
        isMaximized: false,
        isMinimized: isHidden,
        isUnlaunched: isHidden,
        isSnapped: false,
        maximizable: Boolean(maxBtn) && !isNonMaximizableAppId(id),
        zIndex: this.activeZIndex,
        element: winEl,
        contentRendered: !isHidden && hasContent,
      };
      if (!isBrowser && adoptedApp?.defaultWidth && adoptedApp?.defaultHeight) {
        winEl.style.width = `${computedW}px`;
        winEl.style.height = `${computedH}px`;
      }

      winEl.style.display = 'flex';
      winEl.style.visibility = 'visible';
      if (isHidden) {
        blurContainedFocusIfRgb(winEl);
        winEl.style.left = '-3000px';
        winEl.style.top = '-3000px';
        winEl.style.zIndex = '0';
      } else {
        winEl.style.left = `${winState.x}px`;
        winEl.style.top = `${winState.y}px`;
      }

      if (hasInlineStyle(winEl)) {
        winEl.style.padding = '3px';
        winEl.style.boxShadow = 'none';
        winEl.style.boxSizing = 'border-box';
        applyWindowChromeSurfaces(winEl, !isHidden, palette);
      }
      if (hasInlineStyle(bodyEl)) {
        if (!bodyEl.style.backgroundColor && !bodyEl.style.backgroundImage) {
          this.applyXpSurfaceColor(bodyEl, '#ece9d8');
        }
        bodyEl.style.border = '1px solid #7f9db9';
        bodyEl.style.borderRadius = '0';
        bodyEl.style.boxShadow = 'none';
        bodyEl.style.boxSizing = 'border-box';
      }

      if (!isHidden) {
        const mbEl = winEl.querySelector('.xp-menubar, .window-menubar') as HTMLElement | null;
        if (hasInlineStyle(mbEl)) this.applyXpSurfaceColor(mbEl, '#ece9d8');
        const tbEl = winEl.querySelector('.xp-toolbar, .window-toolbar') as HTMLElement | null;
        if (hasInlineStyle(tbEl)) this.applyXpSurfaceColor(tbEl, '#ece9d8');
        const abEl = winEl.querySelector('.xp-addressbar, .window-addressbar') as HTMLElement | null;
        if (hasInlineStyle(abEl)) this.applyXpSurfaceColor(abEl, '#ece9d8');
        const sbEl = winEl.querySelector('.xp-statusbar, .window-statusbar') as HTMLElement | null;
        if (hasInlineStyle(sbEl)) this.applyXpSurfaceColor(sbEl, '#ece9d8');
        const tsEl = winEl.querySelector('.browser-tab-strip, #browser-tab-strip') as HTMLElement | null;
        if (hasInlineStyle(tsEl)) this.applyXpSurfaceColor(tsEl, '#d4d0c8');
        const acEl = winEl.querySelector('.browser-app-container') as HTMLElement | null;
        if (hasInlineStyle(acEl)) this.applyXpSurfaceColor(acEl, '#ffffff');
        const vsEl = winEl.querySelector('.browser-viewport, #browser-view-surface') as HTMLElement | null;
        if (hasInlineStyle(vsEl)) this.applyXpSurfaceColor(vsEl, '#ffffff');

        if (headerEl) this.setupWindowDragging(headerEl, winState);
        this.setupWindowResizing(winState);
        this.syncProcessSpawn(winState, adoptedApp);
        if (adoptedApp?.bindControls && bodyEl) {
          adoptedApp.bindControls(winEl, bodyEl, this);
        } else if (typeof bindBrowserControls === 'function' && isBrowser) {
          bindBrowserControls(winEl);
        }
      }

      if (minBtn) minBtn.onclick = e => { e.stopPropagation(); this.minimizeWindow(id); };
      if (maxBtn) maxBtn.onclick = e => { e.stopPropagation(); this.toggleMaximize(id); };
      if (closeBtn) closeBtn.onclick = e => { e.stopPropagation(); this.closeWindow(id); };

      this.bindWindowFocusOnMouseDown(winEl, id);

      const tbBtn = document.getElementById(`tb-${id}`);
      if (tbBtn) {
        tbBtn.innerHTML = this.renderTaskbarTabHtml(iconSvg, winState.title);
        winState.taskbarButton = tbBtn;
        this.bindTaskbarButton(tbBtn, winState);
      }

      this.windows.set(id, winState);
      if (!isHidden && !this.mruHistory.includes(id)) {
        this.mruHistory.push(id);
      }
    });

    const initialActive =
      Array.from(this.windows.values()).find(w => w.element.classList.contains('active')) ||
      this.windows.get('app-browser') ||
      this.windows.get('browser');
    if (initialActive) {
      this.focusWindow(initialActive.id);
      if (!initialActive.contentRendered) {
        const appsList: AppDefinition[] = typeof window !== 'undefined' && window.APPS ? window.APPS : [];
        const app = appsList.find((a: AppDefinition) => a.id === initialActive.appId || a.id === initialActive.id);
        if (app) {
          app.launch(this);
        }
      }
    }
  }

  public switchOrLaunchApp(appId: string): void {
    const turnoffOverlay = document.getElementById('xp-turnoff-overlay');
    if (turnoffOverlay && appId !== 'app-turnoff') {
      turnoffOverlay.style.display = 'none';
    }
    const volPopup = document.getElementById('xp-volume-popup');
    if (volPopup && appId !== 'app-volume') {
      volPopup.remove();
    }

    const found = Array.from(this.windows.values()).find(w => w.appId === appId || w.id === appId);
    if (found && found.contentRendered) {
      if (found.isMinimized) {
        this.restoreMinimizedWindow(found.id);
      }
      this.focusWindow(found.id);
    } else {
      const appsList: AppDefinition[] = typeof window !== 'undefined' && window.APPS ? window.APPS : [];
      const app = appsList.find((a: AppDefinition) => a.id === appId);
      if (app) {
        app.launch(this);
      } else {
        window.dispatchEvent(new CustomEvent('hr:launch-app', { detail: { appId } }));
      }
    }
  }

  public toggleShowDesktop(): void {
    const palette = getActiveThemeChromePalette();
    const sys = typeof window !== 'undefined' ? window.hrOs?.sys : null;
    const visibleWins = this.getOpenWindows().filter(w => !w.isMinimized).sort((a, b) => a.zIndex - b.zIndex);
    if (visibleWins.length > 0) {
      this.showDesktopSavedIds = visibleWins.map(w => w.id);
      this.showDesktopSavedActiveId = this.getActiveWindow()?.id ?? visibleWins[visibleWins.length - 1].id;
      for (const w of visibleWins) {
        blurContainedFocusIfRgb(w.element);
        w.isMinimized = true;
        if (sys && typeof sys.setProcessState === 'function') sys.setProcessState(w.appId || w.id, 'SLEEPING');
        w.element.style.display = 'flex';
        w.element.style.visibility = 'visible';
        w.element.style.left = '-3000px';
        w.element.style.top = '-3000px';
        w.element.style.zIndex = '0';
        w.element.classList.remove('active');
        w.element.classList.add('inactive');
        applyWindowChromeSurfaces(w.element, false, palette);
        w.taskbarButton?.classList.remove('active');
        w.taskbarButton?.classList.add('minimized');
        this.applyXpSurfaceColor(w.taskbarButton, palette.inactiveTab);
        if (hasInlineStyle(w.taskbarButton)) w.taskbarButton.style.color = '#ffffff';
      }
      return;
    }

    const savedActiveId = this.showDesktopSavedActiveId;
    let winsToRestore = this.showDesktopSavedIds
      .map(id => this.getWindow(id))
      .filter((w): w is WindowState => Boolean(w && w.isMinimized));
    if (winsToRestore.length === 0) {
      winsToRestore = this.getOpenWindows().filter(w => w.isMinimized).sort((a, b) => a.zIndex - b.zIndex);
    }
    this.isRestoringShowDesktop = true;
    try {
      for (const w of winsToRestore) {
        if (w.zIndex <= 0) w.zIndex = ++this.activeZIndex;
        w.isMinimized = false;
        w.element.style.display = 'flex';
        w.element.style.visibility = 'visible';
        w.element.style.left = `${w.x}px`;
        w.element.style.top = `${w.y}px`;
        w.element.style.width = `${w.width}px`;
        w.element.style.height = `${w.height}px`;
        w.element.style.zIndex = `${w.zIndex}`;
        if (typeof w.element.removeAttribute === 'function') w.element.removeAttribute('data-is-minimized');
        w.element.classList.remove('active');
        w.element.classList.add('inactive');
        w.taskbarButton?.classList.remove('minimized', 'active');
        applyWindowChromeSurfaces(w.element, false, palette);
        this.applyXpSurfaceColor(w.taskbarButton, palette.inactiveTab);
        if (hasInlineStyle(w.taskbarButton)) w.taskbarButton.style.color = '#ffffff';
        if (sys && typeof sys.setProcessState === 'function') sys.setProcessState(w.appId || w.id, 'READY');
      }
      const topId =
        savedActiveId && winsToRestore.some(w => w.id === savedActiveId)
          ? savedActiveId
          : winsToRestore[winsToRestore.length - 1]?.id;
      if (topId) this.focusWindow(topId);
    } finally {
      this.isRestoringShowDesktop = false;
      this.showDesktopSavedIds = [];
      this.showDesktopSavedActiveId = null;
    }
  }

  public setupKeyboardShortcuts(): void {
    let cachedAppsRef: AppDefinition[] | null = null;
    let cachedAppsLen = -1;
    let appKeyMap: Record<string, string> = {};
    let ctrlAltMap: Record<string, string> = {};
    const syncHotkeyMaps = (): void => {
      const list: AppDefinition[] = typeof window !== 'undefined' && Array.isArray(window.APPS) ? window.APPS : [];
      if (list === cachedAppsRef && list.length === cachedAppsLen) return;
      cachedAppsRef = list; cachedAppsLen = list.length; appKeyMap = {}; ctrlAltMap = {};
      for (const app of list) {
        for (const hk of app.hotkeys || []) { appKeyMap[hk] = app.id; appKeyMap[normalizeHotkeyLookupKey(hk)] = app.id; }
        if (app.ctrlAltShortcut) ctrlAltMap[app.ctrlAltShortcut.toLowerCase()] = app.id;
      }
    };
    syncHotkeyMaps();

    const handleKey = (e: KeyboardEvent) => {
      if (e.type !== 'keydown') return;

      const charCode = e.charCode || e.keyCode || e.which || 0;
      const charStr = charCode > 0 ? String.fromCharCode(charCode) : '';
      const keyStr = e.key || charStr || e.code || '';

      const stopEvt = () => {
        e.preventDefault();
        e.stopPropagation();
        if (typeof e.stopImmediatePropagation === 'function') e.stopImmediatePropagation();
      };

      const turnoffOverlay = document.getElementById('xp-turnoff-overlay');
      if (turnoffOverlay && turnoffOverlay.style.display !== 'none') {
        stopEvt();
        if (!e.ctrlKey && !e.altKey && (keyStr === 'Escape' || keyStr === 'Esc' || charCode === 27)) {
          turnoffOverlay.style.display = 'none';
        }
        return;
      }

      const activeWin = this.getActiveWindow();
      const target = e.target as HTMLElement | null;
      const inSyntaxEditor = Boolean(
        target && typeof target.closest === 'function' && target.closest('#ed-syntax-view')
      );
      const inInput = Boolean(
        target &&
          (target.tagName === 'INPUT' ||
            target.tagName === 'TEXTAREA' ||
            target.isContentEditable ||
            inSyntaxEditor)
      );

      if (ClipboardManager.handleKeyEvent(e)) return;

      const isEscKey = keyStr === 'Escape' || keyStr === 'Esc' || charCode === 27;
      if (!e.ctrlKey && isEscKey) {
        const altTabOverlay = document.getElementById('xp-alttab-overlay');
        if (altTabOverlay) { stopEvt(); altTabOverlay.remove(); return; }
        const startPopup = document.getElementById('start-menu-popup');
        if (startPopup && startPopup.classList.contains('open')) {
          stopEvt();
          startPopup.classList.remove('open');
          startPopup.style.left = '-3000px';
          document.getElementById('start-menu-btn')?.classList.remove('active');
          const flyout = document.getElementById('xp-all-programs-flyout');
          if (flyout) {
            flyout.style.left = '-3000px';
            flyout.querySelectorAll('.xp-all-programs-submenu').forEach(s => s.remove());
          }
          return;
        }
        const ctxSub = document.getElementById('desktop-context-submenu');
        const ctxMenu = document.getElementById('desktop-context-menu');
        if (ctxMenu || ctxSub) { stopEvt(); ctxSub?.remove(); ctxMenu?.remove(); return; }
        if (activeWin && !e.altKey) {
          const activeAppDef = this.findAppDef(activeWin.appId || activeWin.id);
          if (activeAppDef?.dismissOnEscape || activeWin.id === 'app-run' || activeWin.id === 'app-turnoff' || activeWin.id === 'app-volume') {
            stopEvt();
            this.closeWindow(activeWin.id);
            return;
          }
        }
      }

      if ((keyStr === 'Enter' || charCode === 13) && activeWin && activeWin.id === 'app-run' && !inInput) {
        const runOkBtn = document.getElementById('run-btn-ok') as HTMLButtonElement | null;
        if (runOkBtn) { stopEvt(); runOkBtn.click(); return; }
      }

      if (e.ctrlKey && (keyStr === 'Escape' || keyStr === 'Esc' || charCode === 27)) {
        const startBtn = document.getElementById('start-menu-btn') as HTMLElement | null;
        if (startBtn) { stopEvt(); startBtn.click(); return; }
      }

      if (e.altKey && !e.ctrlKey && !e.shiftKey && (e.key === ' ' || e.code === 'Space') && activeWin) {
        stopEvt();
        this.openWindowSystemMenu(activeWin.id);
        return;
      }

      syncHotkeyMaps();

      if (e.altKey && e.key === 'Tab' && !e.ctrlKey) {
        stopEvt();
        const orderedWins = this.getAltTabOrderedWindows();
        cycleAltTabOverlay(orderedWins, e.shiftKey, () => AUDIO_ENGINE.playClick());
        return;
      }

      const hasWinKey = e.metaKey || Boolean((e as KeyboardEvent & { winKey?: boolean }).winKey);
      if (hasWinKey && (e.key === 'd' || e.key === 'D' || keyStr === 'd' || keyStr === 'D')) {
        stopEvt();
        this.toggleShowDesktop();
        return;
      }

      if (hasWinKey && (e.key === 'r' || e.key === 'R' || keyStr === 'r' || keyStr === 'R')) {
        stopEvt();
        window.dispatchEvent(new CustomEvent('hr:launch-app', { detail: { appId: 'app-run' } }));
        const runWin = this.getWindow('app-run');
        if (!runWin || runWin.isMinimized) {
          this.switchOrLaunchApp('app-run');
        }
        return;
      }

      if (e.ctrlKey && e.altKey && keyStr) {
        const targetApp = ctrlAltMap[keyStr.toLowerCase()];
        if (targetApp) {
          stopEvt();
          this.switchOrLaunchApp(targetApp);
          return;
        }
      }

      const rgbBrowser = isStandardRgbBrowser();
      const isCtrlW = e.ctrlKey && !e.altKey && (keyStr === 'w' || keyStr === 'W' || charStr === 'w' || charStr === 'W');
      const isCtrlF4 = e.ctrlKey && !e.altKey && (keyStr === 'F4' || keyStr === 'f4');
      const isAltF4 = e.altKey && !e.ctrlKey && !e.shiftKey && (keyStr === 'F4' || keyStr === 'f4');
      if (activeWin && (isCtrlW || isCtrlF4 || (isAltF4 && rgbBrowser))) {
        stopEvt();
        if (isCtrlW && (activeWin.appId === 'app-browser' || activeWin.id === 'app-browser') && typeof activeWin.element.querySelectorAll === 'function') {
          const tabs = activeWin.element.querySelectorAll('.b-tab');
          const closeEl = tabs.length > 1 ? ((activeWin.element.querySelector('.b-tab.active .b-tab-close') || tabs[tabs.length - 1]?.querySelector('.b-tab-close')) as HTMLElement | null) : null;
          if (closeEl && typeof closeEl.click === 'function') { closeEl.click(); return; }
        }
        this.closeWindow(activeWin.id);
        return;
      }
      const matchedApp = appKeyMap[keyStr] || appKeyMap[normalizeHotkeyLookupKey(keyStr)] ||
        (charStr ? appKeyMap[charStr] : undefined) ||
        (e.code ? appKeyMap[e.code] || appKeyMap[normalizeHotkeyLookupKey(e.code)] : undefined) ||
        (e.key ? appKeyMap[e.key] || appKeyMap[normalizeHotkeyLookupKey(e.key)] : undefined);
      if (activeWin && isAltF4 && !matchedApp) { stopEvt(); this.closeWindow(activeWin.id); return; }

      const isFunctionKey = /^[Ff](?:[1-9]|1[0-2])$/.test(keyStr);
      const isBrowserReservedFnKey = rgbBrowser && !e.altKey && !e.ctrlKey && !e.metaKey && !e.shiftKey && /^[Ff](?:5|11|12)$/.test(keyStr);
      const isNavKey = /^(?:Home|End|PageUp|PgUp|PageDown|PgDn|Insert|Ins|Delete|Del|ScrollLock|Scroll_Lock)$/i.test(keyStr);
      const activeAppId = activeWin ? activeWin.appId || activeWin.id : '';
      const activeAppCapturesBareKeys = Boolean(
        activeWin && (INTERACTIVE_KEY_APP_IDS.has(activeWin.id) || INTERACTIVE_KEY_APP_IDS.has(activeAppId))
      );
      const allowBareAppShortcut = !isBrowserReservedFnKey && !inInput && !activeAppCapturesBareKeys && (isFunctionKey || isNavKey);
      const allowAltAppShortcut = e.altKey && (!inInput || isFunctionKey || isNavKey);

      if (matchedApp && !e.ctrlKey && !e.shiftKey && (allowAltAppShortcut || allowBareAppShortcut)) {
        stopEvt();
        try {
          this.switchOrLaunchApp(matchedApp);
        } catch (err) {
          console.error('[WM] Error switching/launching app:', matchedApp, err);
        }
        return;
      }

      if (e.altKey && !e.ctrlKey && !e.shiftKey && activeWin && activeAppId === 'app-browser') {
        if (handleBrowserQuickNavShortcut(keyStr, charStr, stopEvt)) return;
      }

      if (!activeWin) return;

      if (e.altKey && !e.shiftKey && !e.ctrlKey) {
        if (handleAltSnapShortcut(this, activeWin, e, stopEvt)) return;
      }

      if (e.altKey && e.shiftKey && !e.ctrlKey) {
        if (handleAltShiftResizeShortcut(activeWin, e, stopEvt)) return;
      }
    };

    if (typeof window !== 'undefined') {
      window.addEventListener('keydown', handleKey as EventListener, true);
    }

    window.__hros_switch_app = (appId: string) => this.switchOrLaunchApp(appId);
    window.addEventListener('hr:switch-app', (ev: Event) => {
      const ce = ev as CustomEvent<{ appId?: string }>;
      if (ce.detail && ce.detail.appId) this.switchOrLaunchApp(ce.detail.appId);
    });

    const handleKeyUp = (e: KeyboardEvent) => {
      if (e.key === 'Alt' || !e.altKey) {
        const overlay = document.getElementById('xp-alttab-overlay');
        if (overlay) {
          const turnoffOverlay = document.getElementById('xp-turnoff-overlay');
          if (turnoffOverlay && turnoffOverlay.style.display !== 'none') {
            overlay.remove();
            return;
          }
          const orderedWins = this.getAltTabOrderedWindows();
          const targetIdx = parseInt(overlay.getAttribute('data-index') || '0', 10);
          const targetWin = orderedWins[targetIdx];
          overlay.remove();
          if (targetWin) {
            if (targetWin.isMinimized) {
              this.restoreMinimizedWindow(targetWin.id);
            }
            this.focusWindow(targetWin.id);
          }
        }
      }
    };
    if (typeof window !== 'undefined') {
      window.addEventListener('keyup', handleKeyUp, true);
      window.addEventListener('blur', () => { document.getElementById('xp-alttab-overlay')?.remove(); });
    }
  }

  public notify(message: string, level: 'info' | 'success' | 'warning' | 'error' = 'info', appName: string = 'System', durationMs: number = 3500): void {
    renderDesktopToast(message, level, appName, durationMs);
  }

  public showModal(
    title: string,
    bodyContent: HTMLElement | string,
    options?: { width?: number; buttons?: Array<{ label: string; primary?: boolean; onClick: (close: () => void, modalEl: HTMLElement) => void }> }
  ): { close: () => void; modalElement: HTMLElement } {
    return renderDesktopModal(title, bodyContent, options);
  }
}
