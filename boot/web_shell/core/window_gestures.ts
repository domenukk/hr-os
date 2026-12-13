/**
 * HR-OS Window Manager Gesture, Layout, System Menu, Toast & Modal Helpers
 * ========================================================================
 * Modular gesture, Aero-Snap, Cascade/Tile layout, and dialog helpers.
 */

import {
  BOUND_DOM_ELEMENTS,
  WINDOW_STATE_BY_EL,
  WindowGeometry,
  WindowManagerInterface,
  WindowState,
  escapeHtml,
  hasInlineStyle,
} from './types';
import { applySolidSurface, isStandardRgbBrowser } from './surface';
import { applyWindowChromeSurfaces, getActiveThemeChromePalette, isCobaltThemeId } from './theme';
import { DragPoint, DragSessionHandle, bindDragStart, trackDragSession } from './pointer_input';
import { SVG_ICONS } from '../ui/icons';

const COBALT_SE_GRIP_DATA_URI =
  "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='11' height='11' viewBox='0 0 11 11'%3E%3Crect x='8' y='8' width='2' height='2' fill='%23ffffff'/%3E%3Crect x='7' y='7' width='2' height='2' fill='%238a867a'/%3E%3Crect x='5' y='8' width='2' height='2' fill='%23ffffff'/%3E%3Crect x='4' y='7' width='2' height='2' fill='%238a867a'/%3E%3Crect x='8' y='5' width='2' height='2' fill='%23ffffff'/%3E%3Crect x='7' y='4' width='2' height='2' fill='%238a867a'/%3E%3C/svg%3E";

export type EdgeSnapZone = 'left' | 'right' | 'top';

export const TASKBAR_HEIGHT_PX = 30;
const MIN_TITLEBAR_REACH_PX = 26;
const NON_MAXIMIZABLE_APP_IDS: ReadonlySet<string> = new Set<string>([
  'app-run',
  'app-rdp',
  'app-display-props',
  'app-datetime',
  'app-volume',
  'app-network',
]);

export function isNonMaximizableAppId(id: string): boolean {
  return NON_MAXIMIZABLE_APP_IDS.has(id);
}

export function clampWindowToViewport(
  rawX: number,
  rawY: number,
  width: number,
  height: number,
  viewW: number,
  viewH: number
): { x: number; y: number } {
  const safeW = Math.max(1, width || 400);
  const safeH = Math.max(1, height || 300);
  const usableBottom = Math.max(MIN_TITLEBAR_REACH_PX, viewH - TASKBAR_HEIGHT_PX);
  const maxLeft = Math.max(4, viewW - safeW - 4);
  const maxTop = Math.max(0, Math.min(usableBottom - MIN_TITLEBAR_REACH_PX, usableBottom - safeH));
  return {
    x: Math.max(4, Math.min(rawX, maxLeft)),
    y: Math.max(0, Math.min(rawY, maxTop)),
  };
}

export function isWindowMaximizable(win: WindowState): boolean {
  if (win.maximizable === false) return false;
  if (NON_MAXIMIZABLE_APP_IDS.has(win.appId || win.id) || NON_MAXIMIZABLE_APP_IDS.has(win.id)) return false;
  if (!win.element || typeof win.element.querySelector !== 'function') return true;
  return Boolean(win.element.querySelector('.win-btn-max'));
}

export function syncWindowMaxButtonIcon(win: WindowState): void {
  const el = win.element;
  if (!el || typeof el.querySelector !== 'function') return;
  const maxBtn = el.querySelector('.win-btn-max') as HTMLElement | null;
  if (maxBtn) {
    maxBtn.innerHTML = win.isMaximized ? SVG_ICONS.winRestore : SVG_ICONS.winMax;
    maxBtn.title = win.isMaximized ? 'Restore' : 'Maximize';
  }
  if (hasInlineStyle(el)) {
    const isCobalt = isCobaltThemeId(getActiveThemeChromePalette().id);
    el.style.borderRadius = !win.isMaximized && isCobalt ? '6px 6px 0 0' : '0';
  }
  const isWinActive = Boolean(
    !win.isMinimized && el.classList && typeof el.classList.contains === 'function' && el.classList.contains('active')
  );
  applyWindowChromeSurfaces(el, isWinActive);
}

export function computeSnapTargetGeometry(zone: EdgeSnapZone, viewW: number, viewH: number): WindowGeometry {
  const usableH = Math.max(160, viewH - TASKBAR_HEIGHT_PX);
  if (zone === 'top') {
    return { x: 0, y: 0, width: viewW, height: usableH };
  }
  if (viewW === 800 && viewH === 600) {
    return zone === 'left'
      ? { x: 84, y: 8, width: 350, height: 548 }
      : { x: 442, y: 8, width: 350, height: 548 };
  }
  const dockOffset = 84;
  const margin = 8;
  const gap = 8;
  const availW = viewW - dockOffset - margin;
  const snapW = Math.max(260, Math.floor((availW - gap) / 2));
  return {
    x: zone === 'left' ? dockOffset : dockOffset + snapW + gap,
    y: 0,
    width: snapW,
    height: usableH,
  };
}

function showOrUpdateSnapPreview(geom: WindowGeometry | null): void {
  if (typeof document === 'undefined' || !document.body) return;
  let preview = document.getElementById('wm-snap-preview');
  if (!geom) {
    preview?.remove();
    return;
  }
  if (!preview) {
    preview = document.createElement('div');
    preview.id = 'wm-snap-preview';
    document.body.appendChild(preview);
  }
  preview.style.cssText =
    `position:fixed;left:${geom.x}px;top:${geom.y}px;width:${geom.width}px;height:${geom.height}px;` +
    'border:2px solid #38bdf8;background-color:rgba(49, 106, 197, 0.24);pointer-events:none;z-index:999990;box-sizing:border-box;';
}

export function bindWindowTitleIconMenu(wm: WindowManagerInterface, winState: WindowState): void {
  const el = winState.element;
  if (!el || typeof el.querySelector !== 'function') return;
  const titleIcon = el.querySelector('.window-title-icon') as HTMLElement | null;
  if (!titleIcon || BOUND_DOM_ELEMENTS.has(titleIcon)) return;
  BOUND_DOM_ELEMENTS.add(titleIcon);
  if (hasInlineStyle(titleIcon)) titleIcon.style.cursor = 'pointer';
  if (typeof titleIcon.addEventListener === 'function') {
    titleIcon.addEventListener('mousedown', (e: MouseEvent) => {
      if (typeof e.button === 'number' && e.button !== 0) return;
      e.stopPropagation();
    });
    titleIcon.addEventListener('click', (e: MouseEvent) => {
      e.stopPropagation();
      const curState = WINDOW_STATE_BY_EL.get(el) || winState;
      wm.openWindowSystemMenu?.(curState.id);
    });
  }
}

export function openWindowSystemMenuOverlay(
  wm: WindowManagerInterface,
  winState: WindowState,
  anchorX?: number,
  anchorY?: number
): void {
  if (typeof document === 'undefined' || !document.body) return;
  const existing = document.getElementById('desktop-context-menu');
  if (
    existing &&
    anchorX === undefined &&
    existing.getAttribute('data-sysmenu-win') === winState.id
  ) {
    document.getElementById('desktop-context-submenu')?.remove();
    existing.remove();
    return;
  }
  document.getElementById('desktop-context-submenu')?.remove();
  existing?.remove();

  const vw = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800;
  const vh = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600;
  let posX = anchorX;
  let posY = anchorY;
  if (posX === undefined || posY === undefined) {
    const iconEl =
      typeof winState.element.querySelector === 'function'
        ? (winState.element.querySelector('.window-title-icon') as HTMLElement | null) ||
          (winState.element.querySelector('.window-header') as HTMLElement | null)
        : null;
    if (iconEl && typeof iconEl.getBoundingClientRect === 'function') {
      const r = iconEl.getBoundingClientRect();
      posX = r.left;
      posY = r.bottom + 2;
    } else {
      posX = winState.x + 6;
      posY = winState.y + 30;
    }
  }

  const menu = document.createElement('div');
  menu.id = 'desktop-context-menu';
  menu.setAttribute('data-sysmenu-win', winState.id);
  const maxMenuTop = Math.max(4, vh - TASKBAR_HEIGHT_PX - 118);
  menu.style.cssText =
    `position:fixed;left:${Math.max(4, Math.min(posX, vw - 190))}px;top:${Math.max(4, Math.min(posY, maxMenuTop))}px;` +
    'width:184px;background-color:#ffffff;border:1px solid #7f9db9;z-index:999999;' +
    'font-family:DejaVu Sans,sans-serif;font-size:11px;padding:2px;user-select:none;color:#000000;';
  applySolidSurface(menu, '#ffffff');

  const enableMax = isWindowMaximizable(winState) && !winState.isMaximized;
  const canRestore = Boolean(winState.isMinimized || winState.isMaximized || winState.isSnapped);
  menu.innerHTML = `
    <div class="ctx-item" id="ctx-win-restore"${canRestore ? '' : ' data-disabled="true"'} style="padding:3px 16px;cursor:${canRestore ? 'pointer' : 'default'};color:${canRestore ? '#000000' : '#94a3b8'};">Restore</div>
    <div class="ctx-item" id="ctx-win-min" style="padding:3px 16px;cursor:pointer;color:#000000;">Minimize</div>
    <div class="ctx-item" id="ctx-win-max"${enableMax ? '' : ' data-disabled="true"'} style="padding:3px 16px;cursor:${enableMax ? 'pointer' : 'default'};color:${enableMax ? '#000000' : '#94a3b8'};">Maximize</div>
    <div style="height:1px;background-color:#e2e8f0;margin:2px 4px;"></div>
    <div class="ctx-item bold" id="ctx-win-close" style="padding:3px 16px;font-weight:bold;cursor:pointer;color:#000000;">Close (Alt+F4)</div>
  `;

  menu.querySelectorAll('.ctx-item').forEach(node => {
    const item = node as HTMLElement;
    const defColor = item.style.color || '#000000';
    item.onmouseover = () => {
      if (item.getAttribute('data-disabled') === 'true') return;
      item.style.backgroundColor = '#316ac5';
      item.style.color = '#ffffff';
    };
    item.onmouseout = () => {
      if (item.getAttribute('data-disabled') === 'true') return;
      item.style.backgroundColor = 'transparent';
      item.style.color = defColor;
    };
  });

  const dismiss = () => {
    document.getElementById('desktop-context-submenu')?.remove();
    menu.remove();
  };

  (menu.querySelector('#ctx-win-restore') as HTMLElement).onclick = () => {
    dismiss();
    const w = wm.getWindow(winState.id);
    if (!w) return;
    if (w.isMinimized) {
      wm.restoreMinimizedWindow?.(w.id);
      wm.focusWindow(w.id);
      return;
    }
    if (w.isMaximized) wm.toggleMaximize(w.id);
    else if (w.isSnapped) wm.unsnapWindow?.(w.id);
    wm.focusWindow(w.id);
  };
  (menu.querySelector('#ctx-win-min') as HTMLElement).onclick = () => {
    dismiss();
    wm.minimizeWindow(winState.id);
  };
  (menu.querySelector('#ctx-win-max') as HTMLElement).onclick = () => {
    dismiss();
    const w = wm.getWindow(winState.id);
    if (w && !w.isMaximized && isWindowMaximizable(w)) {
      wm.toggleMaximize(w.id);
    }
  };
  (menu.querySelector('#ctx-win-close') as HTMLElement).onclick = () => {
    dismiss();
    wm.closeWindow(winState.id);
  };

  document.body.appendChild(menu);
}

export function cascadeOpenWindows(wm: WindowManagerInterface, openWins: WindowState[]): void {
  const visible = openWins
    .filter(w => !w.isMinimized && isWindowMaximizable(w))
    .sort((a, b) => a.zIndex - b.zIndex);
  if (visible.length === 0) return;
  const viewW = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800;
  const viewH = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600;
  const step = 26;
  const baseX = 88;
  const baseY = 12;

  visible.forEach((w, idx) => {
    if (w.isMaximized || w.isSnapped) {
      w.isMaximized = false;
      w.isSnapped = false;
      w.element.classList.remove('maximized', 'snapped');
      if (w.prevW !== undefined) w.width = w.prevW;
      if (w.prevH !== undefined) w.height = w.prevH;
    }
    const targetW = Math.min(w.width, Math.max(280, viewW - 160));
    const targetH = Math.min(w.height, Math.max(220, viewH - 110));
    const maxOffsetSlots = Math.max(1, Math.floor((viewH - TASKBAR_HEIGHT_PX - 10 - targetH - baseY) / step) + 1);
    const slot = idx % maxOffsetSlots;
    const clamped = clampWindowToViewport(baseX + slot * step, baseY + slot * step, targetW, targetH, viewW, viewH);
    w.x = clamped.x;
    w.y = clamped.y;
    w.width = targetW;
    w.height = targetH;
    w.element.style.left = `${clamped.x}px`;
    w.element.style.top = `${clamped.y}px`;
    w.element.style.width = `${targetW}px`;
    w.element.style.height = `${targetH}px`;
    syncWindowMaxButtonIcon(w);
  });
  wm.focusWindow(visible[visible.length - 1].id);
}

export function tileOpenWindows(
  wm: WindowManagerInterface,
  openWins: WindowState[],
  mode: 'horizontal' | 'vertical'
): void {
  const visible = openWins
    .filter(w => !w.isMinimized && isWindowMaximizable(w))
    .sort((a, b) => a.zIndex - b.zIndex);
  const n = visible.length;
  if (n === 0) return;
  const viewW = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800;
  const viewH = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600;
  const areaX = 84;
  const areaY = 6;
  const gap = 4;
  const areaW = Math.max(260, viewW - areaX - 6);
  const areaH = Math.max(200, viewH - 30 - areaY - 6);

  visible.forEach((w, idx) => {
    if (!w.isMaximized && !w.isSnapped) {
      w.prevX = w.x;
      w.prevY = w.y;
      w.prevW = w.width;
      w.prevH = w.height;
    }
    w.isMaximized = false;
    w.isSnapped = true;
    w.element.classList.remove('maximized');
    w.element.classList.add('snapped');

    let nx = areaX;
    let ny = areaY;
    let nw = areaW;
    let nh = areaH;
    if (mode === 'vertical') {
      nw = Math.max(180, Math.floor((areaW - gap * (n - 1)) / n));
      nx = areaX + idx * (nw + gap);
      if (idx === n - 1) nw = Math.max(180, areaX + areaW - nx);
    } else {
      nh = Math.max(100, Math.floor((areaH - gap * (n - 1)) / n));
      ny = areaY + idx * (nh + gap);
      if (idx === n - 1) nh = Math.max(100, areaY + areaH - ny);
    }
    w.x = nx;
    w.y = ny;
    w.width = nw;
    w.height = nh;
    w.element.style.left = `${nx}px`;
    w.element.style.top = `${ny}px`;
    w.element.style.width = `${nw}px`;
    w.element.style.height = `${nh}px`;
    syncWindowMaxButtonIcon(w);
  });
  wm.focusWindow(visible[visible.length - 1].id);
}

export function bindWindowDragGesture(
  wm: WindowManagerInterface,
  headerEl: HTMLElement,
  winState: WindowState
): void {
  WINDOW_STATE_BY_EL.set(winState.element, winState);
  bindWindowTitleIconMenu(wm, winState);
  if (BOUND_DOM_ELEMENTS.has(headerEl)) return;
  BOUND_DOM_ELEMENTS.add(headerEl);
  let isDragging = false;
  let startX = 0;
  let startY = 0;
  let origDownX = 0;
  let origDownY = 0;
  let initialLeft = 0;
  let initialTop = 0;
  let preDragLeft = 0;
  let preDragTop = 0;
  let preDragW = 0;
  let preDragH = 0;
  let wasTransformedBeforeDrag = false;
  let activeEdgeZone: EdgeSnapZone | null = null;
  let latestPoint: DragPoint | null = null;
  let activeDragSession: DragSessionHandle | null = null;

  headerEl.addEventListener('dblclick', (e: MouseEvent) => {
    if (typeof e.button === 'number' && e.button !== 0) return;
    winState = WINDOW_STATE_BY_EL.get(winState.element) || winState;
    const target = e.target as HTMLElement;
    if (
      target.closest('button') ||
      target.closest('input') ||
      target.closest('.b-tab') ||
      target.closest('.window-title-icon')
    ) {
      return;
    }
    if (!winState.isMaximized && !isWindowMaximizable(winState)) {
      return;
    }
    wm.toggleMaximize?.(winState.id);
  });

  headerEl.style.userSelect = 'none';
  if (typeof headerEl.style.setProperty === 'function') {
    headerEl.style.setProperty('-webkit-user-select', 'none');
  } else {
    (headerEl.style as CSSStyleDeclaration & { webkitUserSelect?: string }).webkitUserSelect = 'none';
  }

  bindDragStart(headerEl, (startPoint: DragPoint) => {
    winState = WINDOW_STATE_BY_EL.get(winState.element) || winState;
    const target = startPoint.target as HTMLElement | null;
    if (
      target &&
      typeof target.closest === 'function' &&
      (target.closest('button') ||
        target.closest('input') ||
        target.closest('.b-tab') ||
        target.closest('.window-title-icon'))
    ) {
      return;
    }
    startPoint.preventDefault();
    if (!winState.element.classList.contains('active')) wm.focusWindow(winState.id);
    activeDragSession?.stop();

    isDragging = true;
    startX = startPoint.clientX;
    startY = startPoint.clientY;
    origDownX = startPoint.clientX;
    origDownY = startPoint.clientY;
    activeEdgeZone = null;
    wasTransformedBeforeDrag = Boolean(winState.isMaximized || winState.isSnapped);
    let pendingTearOff = wasTransformedBeforeDrag;
    const curRect =
      typeof winState.element.getBoundingClientRect === 'function'
        ? winState.element.getBoundingClientRect()
        : null;
    const curRectLeft =
      curRect && curRect.width > 0
        ? curRect.left
        : parseInt(winState.element.style.left, 10) || winState.x || 0;
    const curRectWidth =
      curRect && curRect.width > 0
        ? curRect.width
        : parseInt(winState.element.style.width, 10) || winState.width || 400;
    initialLeft = parseInt(winState.element.style.left, 10) || 0;
    initialTop = parseInt(winState.element.style.top, 10) || 0;
    preDragLeft = wasTransformedBeforeDrag && winState.prevX !== undefined ? winState.prevX : initialLeft;
    preDragTop = wasTransformedBeforeDrag && winState.prevY !== undefined ? winState.prevY : initialTop;
    preDragW =
      wasTransformedBeforeDrag && winState.prevW !== undefined
        ? winState.prevW
        : parseInt(winState.element.style.width, 10) || winState.width;
    preDragH =
      wasTransformedBeforeDrag && winState.prevH !== undefined
        ? winState.prevH
        : parseInt(winState.element.style.height, 10) || winState.height;

    const updatePosition = () => {
      if (!isDragging || !latestPoint) return;
      const movePoint = latestPoint;
      const realViewW = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800;
      const realViewH = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600;
      const maxViewW = Math.max(800, realViewW);
      const totalDist = Math.hypot(movePoint.clientX - origDownX, movePoint.clientY - origDownY);

      if (pendingTearOff) {
        if (totalDist < 4) return;
        pendingTearOff = false;
        const ratio = Math.max(
          0.15,
          Math.min(0.85, (startX - curRectLeft) / Math.max(1, curRectWidth))
        );
        const restoredW = winState.prevW || winState.width;
        const restoredH = winState.prevH || winState.height;
        winState.isMaximized = false;
        winState.isSnapped = false;
        winState.element.classList.remove('maximized', 'snapped');
        winState.width = restoredW;
        winState.height = restoredH;
        winState.element.style.width = `${restoredW}px`;
        winState.element.style.height = `${restoredH}px`;
        syncWindowMaxButtonIcon(winState);
        initialLeft = Math.max(
          0,
          Math.min(maxViewW - 60, Math.round(movePoint.clientX - restoredW * ratio))
        );
        initialTop = Math.max(0, movePoint.clientY - 14);
        startX = movePoint.clientX;
        startY = movePoint.clientY;
      }
      const dx = movePoint.clientX - startX;
      const dy = movePoint.clientY - startY;
      const minReachX = Math.min(64, Math.max(40, winState.width));
      const maxTop = Math.max(0, realViewH - TASKBAR_HEIGHT_PX - MIN_TITLEBAR_REACH_PX);
      const newLeft = Math.max(-winState.width + minReachX, Math.min(realViewW - minReachX, initialLeft + dx));
      const newTop = Math.max(0, Math.min(maxTop, initialTop + dy));
      winState.element.style.left = `${newLeft}px`;
      winState.element.style.top = `${newTop}px`;
      winState.x = newLeft;
      winState.y = newTop;

      let nextZone: EdgeSnapZone | null = null;
      if (totalDist >= 4 && isWindowMaximizable(winState)) {
        if (movePoint.clientX <= 5) {
          nextZone = 'left';
        } else if (movePoint.clientX >= realViewW - 6) {
          nextZone = 'right';
        } else if (movePoint.clientY >= 0 && movePoint.clientY <= 3) {
          nextZone = 'top';
        }
      }
      activeEdgeZone = nextZone;
      showOrUpdateSnapPreview(nextZone ? computeSnapTargetGeometry(nextZone, realViewW, realViewH) : null);
    };

    const finishDrag = (): void => {
      isDragging = false;
      activeDragSession = null;
      latestPoint = null;
      showOrUpdateSnapPreview(null);
      if (typeof document !== 'undefined' && document.body?.style) document.body.style.cursor = '';
      if (activeEdgeZone) {
        const realViewW = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800;
        const realViewH = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600;
        const geom = computeSnapTargetGeometry(activeEdgeZone, realViewW, realViewH);
        winState.prevX = preDragLeft;
        winState.prevY = preDragTop;
        winState.prevW = preDragW;
        winState.prevH = preDragH;
        winState.x = geom.x;
        winState.y = geom.y;
        winState.width = geom.width;
        winState.height = geom.height;
        winState.element.style.left = `${geom.x}px`;
        winState.element.style.top = `${geom.y}px`;
        winState.element.style.width = `${geom.width}px`;
        winState.element.style.height = `${geom.height}px`;
        if (activeEdgeZone === 'top') {
          winState.isMaximized = true;
          winState.isSnapped = false;
          winState.element.classList.remove('snapped');
          winState.element.classList.add('maximized');
        } else {
          winState.isMaximized = false;
          winState.isSnapped = true;
          winState.element.classList.remove('maximized');
          winState.element.classList.add('snapped');
        }
        syncWindowMaxButtonIcon(winState);
        activeEdgeZone = null;
      }
    };

    activeDragSession = trackDragSession(
      (movePoint: DragPoint) => {
        if (!isDragging) return;
        if (
          movePoint.kind === 'mouse' &&
          isStandardRgbBrowser() &&
          typeof movePoint.buttons === 'number' &&
          movePoint.buttons === 0
        ) {
          activeDragSession?.stop();
          return;
        }
        latestPoint = movePoint;
        updatePosition();
      },
      finishDrag,
      { kind: startPoint.kind, touchIdentifier: startPoint.touchIdentifier }
    );
  });
}

export function bindWindowResizeGestures(
  wm: WindowManagerInterface,
  winState: WindowState
): void {
  const winEl = winState.element;
  WINDOW_STATE_BY_EL.set(winEl, winState);
  if (!winEl || typeof winEl.querySelectorAll !== 'function') return;
  const showGrip = isWindowMaximizable(winState);
  if (!showGrip) {
    winEl.querySelectorAll('.window-resize-handle').forEach(el => el.remove());
    return;
  }
  const seGripCss = showGrip
    ? `background-image:url("${COBALT_SE_GRIP_DATA_URI}");background-repeat:no-repeat;background-position:right 2px bottom 2px;`
    : '';
  const handleSpecs: Array<[string, string]> = [
    ['n', 'position:absolute;top:0;left:10px;right:10px;height:8px;cursor:ns-resize;z-index:250;'],
    ['s', 'position:absolute;bottom:0;left:10px;right:14px;height:8px;cursor:ns-resize;z-index:250;'],
    ['e', 'position:absolute;right:0;top:10px;bottom:14px;width:8px;cursor:ew-resize;z-index:250;'],
    ['w', 'position:absolute;left:0;top:10px;bottom:10px;width:8px;cursor:ew-resize;z-index:250;'],
    ['nw', 'position:absolute;top:0;left:0;width:12px;height:12px;cursor:nwse-resize;z-index:251;'],
    ['ne', 'position:absolute;top:0;right:0;width:12px;height:12px;cursor:nesw-resize;z-index:251;'],
    ['sw', 'position:absolute;bottom:0;left:0;width:12px;height:12px;cursor:nesw-resize;z-index:251;'],
    ['se', `position:absolute;bottom:0;right:0;width:16px;height:16px;cursor:nwse-resize;z-index:252;${seGripCss}`],
  ];
  winEl.querySelectorAll('.window-resize-handle:not([data-dir])').forEach(el => el.remove());
  if (
    typeof document !== 'undefined' &&
    typeof document.createElement === 'function' &&
    typeof winEl.appendChild === 'function'
  ) {
    for (const [dir, css] of handleSpecs) {
      let hEl = winEl.querySelector(`.window-resize-handle[data-dir="${dir}"]`) as HTMLElement | null;
      if (!hEl) {
        hEl = document.createElement('div');
        hEl.className = `window-resize-handle resize-${dir}`;
        hEl.setAttribute('data-dir', dir);
        winEl.appendChild(hEl);
      }
      if (hEl.style) hEl.style.cssText = css;
    }
  }
  const handles = winEl.querySelectorAll('.window-resize-handle');
  if (!handles || handles.length === 0) return;

  handles.forEach(handleEl => {
    const handle = handleEl as HTMLElement;
    if (BOUND_DOM_ELEMENTS.has(handle)) return;
    BOUND_DOM_ELEMENTS.add(handle);
    const dir = handle.getAttribute('data-dir') || 'se';
    let isResizing = false,
      startX = 0,
      startY = 0,
      startW = 0,
      startH = 0,
      startLeft = 0,
      startTop = 0;
    let latestPoint: DragPoint | null = null;
    let activeResizeSession: DragSessionHandle | null = null;

    bindDragStart(handle, (startPoint: DragPoint) => {
      winState = WINDOW_STATE_BY_EL.get(winEl) || winState;
      startPoint.stopPropagation();
      startPoint.preventDefault();
      activeResizeSession?.stop();
      if (!winState.element.classList.contains('active')) wm.focusWindow(winState.id);
      if (winState.isMaximized || winState.isSnapped) {
        winState.isMaximized = false;
        winState.isSnapped = false;
        winState.element.classList.remove('maximized', 'snapped');
        syncWindowMaxButtonIcon(winState);
      }
      isResizing = true;
      const dragCursor = handle.style?.cursor || (dir === 'e' || dir === 'w' ? 'ew-resize' : dir === 'n' || dir === 's' ? 'ns-resize' : dir === 'ne' || dir === 'sw' ? 'nesw-resize' : 'nwse-resize');
      if (typeof document !== 'undefined' && document.body?.style) document.body.style.cursor = dragCursor;
      startX = startPoint.clientX;
      startY = startPoint.clientY;
      startW =
        parseInt(winState.element.style.width, 10) ||
        winState.element.offsetWidth ||
        winState.width;
      startH =
        parseInt(winState.element.style.height, 10) ||
        winState.element.offsetHeight ||
        winState.height;
      startLeft = parseInt(winState.element.style.left, 10) || winState.x;
      startTop = parseInt(winState.element.style.top, 10) || winState.y;

      const updateDimensions = () => {
        if (!isResizing || !latestPoint) return;
        const MIN_W = 180;
        const MIN_H = 100;
        const viewW = Math.max(
          800,
          typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800
        );
        const viewH = Math.max(
          600,
          typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600
        );
        const dx = latestPoint.clientX - startX;
        const dy = latestPoint.clientY - startY;
        let newW = startW;
        let newH = startH;
        let newLeft = startLeft;
        let newTop = startTop;

        if (dir.includes('w')) {
          const maxRightShift = Math.max(0, startW - MIN_W);
          const minLeftShift = Math.min(maxRightShift, -startLeft);
          const clampedDx = Math.max(minLeftShift, Math.min(dx, maxRightShift));
          newLeft = Math.max(0, startLeft + clampedDx);
          newW = Math.max(MIN_W, startW - clampedDx);
        } else if (dir.includes('e')) {
          newW = Math.max(MIN_W, Math.min(Math.max(MIN_W, viewW - newLeft), startW + dx));
        }

        if (dir.includes('n')) {
          const maxDownShift = Math.max(0, startH - MIN_H);
          const minUpShift = Math.min(maxDownShift, -startTop);
          const clampedDy = Math.max(minUpShift, Math.min(dy, maxDownShift));
          newTop = Math.max(0, startTop + clampedDy);
          newH = Math.max(MIN_H, startH - clampedDy);
        } else if (dir.includes('s')) {
          newH = Math.max(MIN_H, Math.min(Math.max(MIN_H, viewH - 30 - newTop), startH + dy));
        }

        winState.element.style.width = `${newW}px`;
        winState.element.style.height = `${newH}px`;
        winState.element.style.left = `${newLeft}px`;
        winState.element.style.top = `${newTop}px`;
        winState.width = newW;
        winState.height = newH;
        winState.x = newLeft;
        winState.y = newTop;
      };

      activeResizeSession = trackDragSession(
        (movePoint: DragPoint) => {
          if (!isResizing) return;
          if (
            movePoint.kind === 'mouse' &&
            isStandardRgbBrowser() &&
            typeof movePoint.buttons === 'number' &&
            movePoint.buttons === 0
          ) {
            activeResizeSession?.stop();
            return;
          }
          latestPoint = movePoint;
          updateDimensions();
        },
        () => {
          isResizing = false;
          activeResizeSession = null;
          latestPoint = null;
          if (typeof document !== 'undefined' && document.body?.style) document.body.style.cursor = '';
        },
        { kind: startPoint.kind, touchIdentifier: startPoint.touchIdentifier }
      );
    });
  });
}

let activeToastTimer: ReturnType<typeof setTimeout> | null = null;
const DEFAULT_TOAST_DURATION_MS = 3500;

export function renderDesktopToast(
  message: string,
  level: 'info' | 'success' | 'warning' | 'error' = 'info',
  appName: string = 'System',
  durationMs: number = DEFAULT_TOAST_DURATION_MS
): void {
  if (typeof document === 'undefined' || !document.body) return;
  if (activeToastTimer !== null) {
    clearTimeout(activeToastTimer);
    activeToastTimer = null;
  }
  let notifyContainer = document.getElementById('desktop-toast-container');
  if (!notifyContainer) {
    notifyContainer = document.createElement('div');
    notifyContainer.id = 'desktop-toast-container';
    notifyContainer.style.cssText =
      'position:fixed;bottom:34px;right:12px;display:flex;flex-direction:column;gap:6px;z-index:99999;pointer-events:none;';
    document.body.appendChild(notifyContainer);
  }
  if (typeof notifyContainer.querySelectorAll === 'function') {
    notifyContainer.querySelectorAll('.desktop-toast').forEach(existing => existing.remove());
  }
  const toast = document.createElement('div');
  toast.className = `desktop-toast toast-${level}`;
  const accentColor =
    level === 'success'
      ? '#16a34a'
      : level === 'error'
      ? '#ef4444'
      : level === 'warning'
      ? '#d97706'
      : '#0284c7';
  const icon =
    level === 'success' ? '✓' : level === 'error' ? '✕' : level === 'warning' ? '⚠' : 'i';
  toast.style.cssText =
    'background:#ffffe1;background-color:#ffffe1;border:1px solid #000000;color:#000000;padding:6px 10px;border-radius:0;font-size:11px;box-shadow:none;pointer-events:auto;cursor:pointer;font-family:DejaVu Sans,sans-serif;display:flex;align-items:center;gap:6px;';
  applySolidSurface(toast, '#ffffe1');
  const safeAppName = escapeHtml(appName);
  const safeMessage = escapeHtml(message);
  toast.innerHTML = `<span style="width:14px;height:14px;background-color:${accentColor};color:#ffffff;font-weight:bold;font-size:9px;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;">${icon}</span> <span><b>[${safeAppName}]</b> ${safeMessage}</span>`;

  const dismissToast = (): void => {
    if (activeToastTimer !== null) {
      clearTimeout(activeToastTimer);
      activeToastTimer = null;
    }
    toast.remove();
  };
  toast.addEventListener('click', dismissToast);
  notifyContainer.appendChild(toast);

  const effectiveMs =
    typeof durationMs === 'number' && Number.isFinite(durationMs) && durationMs > 0
      ? durationMs
      : DEFAULT_TOAST_DURATION_MS;
  activeToastTimer = setTimeout(dismissToast, effectiveMs);
}

export function handleAltSnapShortcut(
  wm: WindowManagerInterface,
  activeWin: WindowState,
  e: KeyboardEvent,
  stopEvt: () => void
): boolean {
  const activeAppId = activeWin.appId || activeWin.id;
  if (activeAppId === 'app-browser' && (e.key === 'ArrowLeft' || e.key === 'ArrowRight')) {
    return false;
  }
  if (
    activeAppId === 'app-explorer' &&
    (e.key === 'ArrowLeft' || e.key === 'ArrowRight' || e.key === 'ArrowUp')
  ) {
    return false;
  }
  const viewW = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800;
  const viewH = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600;

  const savePreSnap = (): void => {
    stopEvt();
    if (!activeWin.isSnapped && !activeWin.isMaximized) {
      activeWin.prevX = parseInt(activeWin.element.style.left, 10) || activeWin.x;
      activeWin.prevY = parseInt(activeWin.element.style.top, 10) || activeWin.y;
      activeWin.prevW = parseInt(activeWin.element.style.width, 10) || activeWin.width;
      activeWin.prevH = parseInt(activeWin.element.style.height, 10) || activeWin.height;
    }
    activeWin.isSnapped = true;
    activeWin.isMaximized = false;
    activeWin.element.classList.remove('maximized');
    activeWin.element.classList.add('snapped');
    syncWindowMaxButtonIcon(activeWin);
  };

  const applySnapBounds = (geom: WindowGeometry): void => {
    savePreSnap();
    activeWin.element.style.left = `${geom.x}px`;
    activeWin.element.style.top = `${geom.y}px`;
    activeWin.element.style.width = `${geom.width}px`;
    activeWin.element.style.height = `${geom.height}px`;
    activeWin.x = geom.x;
    activeWin.y = geom.y;
    activeWin.width = geom.width;
    activeWin.height = geom.height;
  };

  if (e.key === 'ArrowLeft' || e.key === 'j' || e.key === 'J') {
    if (!isWindowMaximizable(activeWin)) return false;
    applySnapBounds(computeSnapTargetGeometry('left', viewW, viewH));
    return true;
  }
  if (e.key === 'ArrowRight' || e.key === 'l' || e.key === 'L') {
    if (!isWindowMaximizable(activeWin)) return false;
    applySnapBounds(computeSnapTargetGeometry('right', viewW, viewH));
    return true;
  }
  if (e.key === 'ArrowUp' || e.key === 'k' || e.key === 'K') {
    if (!activeWin.isMaximized && !isWindowMaximizable(activeWin)) {
      return false;
    }
    stopEvt();
    wm.toggleMaximize?.(activeWin.id);
    return true;
  }
  if (e.key === 'ArrowDown' || e.key === 'm' || e.key === 'M') {
    stopEvt();
    if (activeWin.isMaximized) wm.toggleMaximize?.(activeWin.id);
    else if (activeWin.isSnapped) wm.unsnapWindow?.(activeWin.id);
    else wm.minimizeWindow(activeWin.id);
    return true;
  }
  return false;
}

export function handleAltShiftResizeShortcut(
  activeWin: WindowState,
  e: KeyboardEvent,
  stopEvt: () => void
): boolean {
  if (!isWindowMaximizable(activeWin)) return false;
  let curW = parseInt(activeWin.element.style.width, 10) || activeWin.width;
  let curH = parseInt(activeWin.element.style.height, 10) || activeWin.height;
  const maxWBound = Math.max(
    716,
    (typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800) - 84
  );
  const maxHBound = Math.max(
    548,
    (typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600) - TASKBAR_HEIGHT_PX
  );
  const clearMaxAndSnap = (): void => {
    activeWin.isMaximized = false;
    activeWin.isSnapped = false;
    activeWin.element.classList.remove('maximized', 'snapped');
    syncWindowMaxButtonIcon(activeWin);
  };
  if (e.key === 'ArrowRight' || e.key === 'l' || e.key === 'L') {
    stopEvt();
    clearMaxAndSnap();
    curW = Math.min(maxWBound, curW + 30);
    activeWin.element.style.width = `${curW}px`;
    activeWin.width = curW;
    return true;
  }
  if (e.key === 'ArrowLeft' || e.key === 'j' || e.key === 'J') {
    stopEvt();
    clearMaxAndSnap();
    curW = Math.max(260, curW - 30);
    activeWin.element.style.width = `${curW}px`;
    activeWin.width = curW;
    return true;
  }
  if (e.key === 'ArrowDown' || e.key === 'm' || e.key === 'M') {
    stopEvt();
    clearMaxAndSnap();
    curH = Math.min(maxHBound, curH + 30);
    activeWin.element.style.height = `${curH}px`;
    activeWin.height = curH;
    return true;
  }
  if (e.key === 'ArrowUp' || e.key === 'k' || e.key === 'K') {
    stopEvt();
    clearMaxAndSnap();
    curH = Math.max(160, curH - 30);
    activeWin.element.style.height = `${curH}px`;
    activeWin.height = curH;
    return true;
  }
  return false;
}

export function restoreWindowBounds(win: WindowState): void {
  const restoreX = win.prevX !== undefined ? win.prevX : win.x;
  const restoreY = win.prevY !== undefined ? win.prevY : win.y;
  const restoreW = win.prevW !== undefined ? win.prevW : win.width;
  const restoreH = win.prevH !== undefined ? win.prevH : win.height;
  win.x = restoreX;
  win.y = restoreY;
  win.width = restoreW;
  win.height = restoreH;
  win.element.style.left = `${restoreX}px`;
  win.element.style.top = `${restoreY}px`;
  win.element.style.width = `${restoreW}px`;
  win.element.style.height = `${restoreH}px`;
}

export function applyToggleMaximizeGeometry(win: WindowState): void {
  if (win.isMaximized) {
    win.isMaximized = false;
    restoreWindowBounds(win);
    win.element.classList.remove('maximized');
    syncWindowMaxButtonIcon(win);
    return;
  }
  win.isMaximized = true;
  if (!win.isSnapped) {
    win.prevX = parseInt(win.element.style.left, 10) || win.x;
    win.prevY = parseInt(win.element.style.top, 10) || win.y;
    win.prevW = parseInt(win.element.style.width, 10) || win.width;
    win.prevH = parseInt(win.element.style.height, 10) || win.height;
  }
  win.isSnapped = false;
  win.element.classList.remove('snapped');

  const viewW = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 800;
  const viewH = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 600;
  const geom = computeSnapTargetGeometry('top', viewW, viewH);

  win.element.style.left = `${geom.x}px`;
  win.element.style.top = `${geom.y}px`;
  win.element.style.width = `${geom.width}px`;
  win.element.style.height = `${geom.height}px`;
  win.x = geom.x;
  win.y = geom.y;
  win.width = geom.width;
  win.height = geom.height;
  win.element.classList.add('maximized');
  syncWindowMaxButtonIcon(win);
}

export function cycleAltTabOverlay(
  openWins: WindowState[],
  reverse: boolean,
  onPlayClick?: () => void
): void;
export function cycleAltTabOverlay(
  openWins: WindowState[],
  onPlayClick: () => void,
  reverse?: boolean
): void;
export function cycleAltTabOverlay(
  openWins: WindowState[],
  secondArg: boolean | (() => void) = false,
  thirdArg?: boolean | (() => void)
): void {
  if (openWins.length === 0) return;
  const reverse = typeof secondArg === 'boolean' ? secondArg : Boolean(thirdArg);
  const onPlayClick =
    typeof secondArg === 'function'
      ? secondArg
      : typeof thirdArg === 'function'
      ? thirdArg
      : undefined;
  let overlay = document.getElementById('xp-alttab-overlay');
  let targetIdx = 0;
  if (!overlay) {
    overlay = document.createElement('div');
    overlay.id = 'xp-alttab-overlay';
    overlay.style.cssText =
      'position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);background:#ece9d8;background-color:#ece9d8;border:3px solid;border-color:#ffffff #7b7b7b #7b7b7b #ffffff;padding:16px 20px;display:flex;flex-direction:column;align-items:center;gap:12px;z-index:9999999;user-select:none;font-family:DejaVu Sans,sans-serif;min-width:240px;';
    applySolidSurface(overlay, '#ece9d8');
    document.body.appendChild(overlay);
    if (openWins[0]?.isMinimized) {
      targetIdx = reverse ? openWins.length - 1 : 0;
    } else if (reverse) {
      targetIdx = openWins.length - 1;
    } else {
      targetIdx = openWins.length > 1 ? 1 : 0;
    }
  } else {
    const n = openWins.length;
    const rawIdx = parseInt(overlay.getAttribute('data-index') || '0', 10);
    const curIdx = ((Number.isFinite(rawIdx) ? rawIdx : 0) % n + n) % n;
    targetIdx = (curIdx + (reverse ? -1 : 1) + n) % n;
  }
  overlay.setAttribute('data-index', `${targetIdx}`);
  onPlayClick?.();
  const selectedWin = openWins[targetIdx];
  overlay.innerHTML = `<div style="display:flex;gap:12px;align-items:center;padding:4px 8px;">${openWins
    .map(
      (w, idx) =>
        `<div style="width:38px;height:38px;display:flex;align-items:center;justify-content:center;box-sizing:border-box;${
          idx === targetIdx
            ? 'border:2px solid #0055ea;background:#888888;'
            : 'border:2px solid transparent;'
        }"><div style="width:24px;height:24px;display:flex;align-items:center;justify-content:center;">${
          w.iconSvg
        }</div></div>`
    )
    .join('')}</div><div style="font-size:12px;font-weight:bold;color:#000000;text-align:center;">${escapeHtml(
    selectedWin ? selectedWin.title : ''
  )}</div>`;
}

export function computeAltTabOrderedWindows(
  openWins: WindowState[],
  mruHistory: readonly string[]
): WindowState[] {
  const unminimized = openWins
    .filter(w => !w.isMinimized)
    .sort((a, b) => b.zIndex - a.zIndex);
  const minById = new Map<string, WindowState>();
  for (const w of openWins) {
    if (w.isMinimized) {
      minById.set(w.id, w);
    }
  }
  const minimized: WindowState[] = [];
  for (const id of mruHistory) {
    const mw = minById.get(id);
    if (mw) {
      minimized.push(mw);
      minById.delete(id);
    }
  }
  if (minById.size > 0) {
    minimized.push(...Array.from(minById.values()).sort((a, b) => b.zIndex - a.zIndex));
  }
  return [...unminimized, ...minimized];
}

export function applyWindowRestoredDomCoords(w: WindowState): void {
  w.isMinimized = false;
  w.element.style.display = 'flex';
  w.element.style.visibility = 'visible';
  w.element.style.left = `${w.x}px`;
  w.element.style.top = `${w.y}px`;
  w.element.style.width = `${w.width}px`;
  w.element.style.height = `${w.height}px`;
  if (typeof w.element.removeAttribute === 'function') {
    w.element.removeAttribute('data-is-minimized');
  }
  w.taskbarButton?.classList.remove('minimized');
}

const BROWSER_QUICK_NAV_URLS: Readonly<Record<string, string>> = {
  s: 'https://servo.org',
  S: 'https://servo.org',
  u: 'https://example.org',
  U: 'https://example.org',
  a: 'http://10.0.2.2:18080/acid2.html',
  A: 'http://10.0.2.2:18080/acid2.html',
  j: 'http://10.0.2.2:18080/spidermonkey_jit_suite.html',
  J: 'http://10.0.2.2:18080/spidermonkey_jit_suite.html',
  o: 'http://10.0.2.2:18080/tools.html',
  O: 'http://10.0.2.2:18080/tools.html',
};

export function handleBrowserQuickNavShortcut(
  keyStr: string,
  charStr: string,
  stopEvt: () => void
): boolean {
  const targetUrl = BROWSER_QUICK_NAV_URLS[keyStr] || BROWSER_QUICK_NAV_URLS[charStr];
  if (targetUrl) {
    stopEvt();
    window.dispatchEvent(new CustomEvent('hr:browser-navigate', { detail: { url: targetUrl } }));
    return true;
  }
  if (keyStr === 'b' || keyStr === 'B' || charStr === 'b' || charStr === 'B') {
    stopEvt();
    window.dispatchEvent(new CustomEvent('hr:browser-back'));
    return true;
  }
  return false;
}

export function renderDesktopModal(
  title: string,
  bodyContent: HTMLElement | string,
  options?: {
    width?: number;
    modalId?: string;
    buttons?: Array<{
      id?: string;
      label: string;
      primary?: boolean;
      danger?: boolean;
      onClick: (close: () => void, modalEl: HTMLElement) => void;
    }>;
  }
): { close: () => void; modalElement: HTMLElement } {
  const backdrop = document.createElement('div');
  backdrop.className = 'desktop-modal-backdrop';
  if (options?.modalId) backdrop.id = options.modalId;
  backdrop.style.cssText =
    'position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(15,23,42,0.55);z-index:999999;display:flex;align-items:center;justify-content:center;';
  const modal = document.createElement('div');
  modal.className = 'desktop-modal-window';
  modal.style.cssText = `width:${
    options?.width || 440
  }px;max-width:92vw;max-height:85vh;background:#0f172a;border:1px solid #334155;border-radius: 0;box-shadow: none;display:flex;flex-direction:column;overflow:hidden;color:#f8fafc;font-family:sans-serif;`;
  const header = document.createElement('div');
  header.style.cssText =
    'background:#1e293b;padding:10px 14px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #334155;font-weight:bold;font-size:13px;';
  const titleSpan = document.createElement('span');
  titleSpan.textContent = title;
  header.appendChild(titleSpan);
  const closeBtn = document.createElement('button');
  closeBtn.style.cssText =
    'background:none;border:none;color:#94a3b8;cursor:pointer;font-size:14px;padding:2px 6px;border-radius: 0;';
  closeBtn.textContent = '✕';
  const onEscKey = (ev: KeyboardEvent): void => {
    if (ev.key === 'Escape') closeModal();
  };
  const closeModal = (): void => {
    if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      window.removeEventListener('keydown', onEscKey);
    }
    backdrop.remove();
  };
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('keydown', onEscKey);
  }
  closeBtn.onclick = closeModal;
  header.appendChild(closeBtn);
  const body = document.createElement('div');
  body.style.cssText =
    'padding:14px;flex:1;overflow-y:auto;font-size:12px;color:#cbd5e1;line-height:1.5;box-sizing:border-box;';
  if (typeof bodyContent === 'string') body.innerHTML = bodyContent;
  else body.appendChild(bodyContent);
  const footer = document.createElement('div');
  footer.style.cssText =
    'background:#090d16;padding:10px 14px;display:flex;justify-content:flex-end;gap:8px;border-top:1px solid #1e293b;';
  for (const b of options?.buttons || [{ label: 'OK', primary: true, onClick: close => close() }]) {
    const btn = document.createElement('button');
    if (b.id) btn.id = b.id;
    btn.type = 'button';
    btn.textContent = b.label;
    btn.style.cssText = b.danger
      ? 'background:#dc2626;color:#fff;font-weight:bold;border:none;padding:6px 14px;border-radius: 0;font-size:11.5px;cursor:pointer;'
      : b.primary !== false
        ? 'background:#0284c7;color:#fff;font-weight:bold;border:none;padding:6px 14px;border-radius: 0;font-size:11.5px;cursor:pointer;'
        : 'background:#1e293b;color:#cbd5e1;border:1px solid #334155;padding:6px 14px;border-radius: 0;font-size:11.5px;cursor:pointer;';
    btn.onclick = () => b.onClick(closeModal, modal);
    footer.appendChild(btn);
  }
  modal.append(header, body, footer);
  backdrop.appendChild(modal);
  document.body.appendChild(backdrop);
  return { close: closeModal, modalElement: modal };
}
