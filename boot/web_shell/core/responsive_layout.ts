/**
 * HR-OS Responsive Cobalt Layout, Auto-IME Bridge & Wheel Scroll Controller
 * =========================================================================
 * Adapts the Cobalt Classic desktop seamlessly across phone (portrait/narrow),
 * tablet (unfolded foldable), and standard desktop viewports while notifying
 * the host OS whenever an editable text field receives or loses focus so the
 * soft keyboard opens automatically when no physical keyboard is attached.
 */

import { hasLiveKernelGateway } from './surface';
import { installTextContextMenu } from './text_context_menu';
import { installTextSelectionController } from './text_selection';
import { WindowManagerInterface, WindowState, hasInlineStyle } from './types';
import { clampWindowToViewport, isWindowMaximizable } from './window_gestures';
import { SVG_ICONS } from '../ui/icons';

export type ResponsiveLayoutMode = 'phone' | 'tablet' | 'desktop';
type ImeInputKind = 'none' | 'text' | 'url' | 'search' | 'number' | 'password' | 'email';
type ImeActionKind = 'done' | 'go' | 'search' | 'send' | 'next';

const PHONE_MAX_WIDTH_PX = 560;
const PHONE_PORTRAIT_MAX_WIDTH_PX = 680;
const PHONE_PORTRAIT_ASPECT_RATIO = 1.15;
const TABLET_MAX_WIDTH_PX = 960;
const TABLET_MAX_HEIGHT_PX = 680;
const PHONE_TASKBAR_HEIGHT_PX = 38;
const DESKTOP_TASKBAR_HEIGHT_PX = 30;
const IME_GATEWAY_ENDPOINT = 'http://10.0.2.2:18080/api/ime';
const RESPONSIVE_STYLE_ID = 'hros-responsive-theme';
const TRAY_IME_BUTTON_ID = 'tray-ime-toggle';

const NON_TEXT_INPUT_TYPES: ReadonlySet<string> = new Set([
  'button',
  'checkbox',
  'color',
  'file',
  'hidden',
  'image',
  'radio',
  'range',
  'reset',
  'submit',
]);

// Compact utility, dialog, and fixed-board windows that must keep their intrinsic
// dimensions instead of stretching full-screen on narrow/portrait phone viewports.
const COMPACT_INTRINSIC_APP_IDS: ReadonlySet<string> = new Set([
  'app-minesweeper',
  'app-calculator',
  'app-run',
  'app-rdp',
  'app-display-props',
  'app-datetime',
  'app-volume',
  'app-network',
  'app-turnoff',
  'app-weather',
]);

function isCompactIntrinsicWindow(win: WindowState): boolean {
  const key = win.appId || win.id;
  return !isWindowMaximizable(win) || COMPACT_INTRINSIC_APP_IDS.has(key) || COMPACT_INTRINSIC_APP_IDS.has(win.id);
}

let imeSignalSeq = 0;
let lastImeSignature = '';
let activeEditableEl: HTMLElement | null = null;
let currentLayoutMode: ResponsiveLayoutMode = 'desktop';

const KEYBOARD_TRAY_SVG = SVG_ICONS.trayKeyboard;

export function classifyLayoutMode(viewW: number, viewH: number): ResponsiveLayoutMode {
  const safeW = viewW > 0 ? viewW : 800;
  const safeH = viewH > 0 ? viewH : 600;
  if (
    safeW < PHONE_MAX_WIDTH_PX ||
    (safeW < PHONE_PORTRAIT_MAX_WIDTH_PX && safeH > safeW * PHONE_PORTRAIT_ASPECT_RATIO)
  ) {
    return 'phone';
  }
  if (safeW < TABLET_MAX_WIDTH_PX || safeH < TABLET_MAX_HEIGHT_PX) {
    return 'tablet';
  }
  return 'desktop';
}

export function getActiveLayoutMode(): ResponsiveLayoutMode {
  return currentLayoutMode;
}

function resolveEditableElement(raw: EventTarget | null): HTMLElement | null {
  if (!raw || typeof raw !== 'object') {
    return null;
  }
  const el = raw as HTMLElement;
  const tag = typeof el.tagName === 'string' ? el.tagName.toUpperCase() : '';
  if (tag === 'INPUT') {
    const inputEl = el as HTMLInputElement;
    if (inputEl.disabled || inputEl.readOnly) {
      return null;
    }
    const kind = String(inputEl.type || 'text').toLowerCase();
    return NON_TEXT_INPUT_TYPES.has(kind) ? null : inputEl;
  }
  if (tag === 'TEXTAREA') {
    const area = el as HTMLTextAreaElement;
    return area.disabled || area.readOnly ? null : area;
  }
  if (el.isContentEditable) {
    return el;
  }
  if (typeof el.closest === 'function') {
    const syntaxEd = el.closest('#ed-syntax-view') as HTMLElement | null;
    if (syntaxEd) {
      return syntaxEd;
    }
  }
  return null;
}

function classifyImeDescriptor(el: HTMLElement): { kind: ImeInputKind; action: ImeActionKind } {
  const tag = el.tagName.toUpperCase();
  const idLower = String(el.id || '').toLowerCase();
  const typeLower = tag === 'INPUT' ? String((el as HTMLInputElement).type || 'text').toLowerCase() : 'text';
  const hint = typeof el.getAttribute === 'function' ? String(el.getAttribute('enterkeyhint') || '').toLowerCase() : '';

  let kind: ImeInputKind = 'text';
  if (typeLower === 'password') kind = 'password';
  else if (typeLower === 'email') kind = 'email';
  else if (typeLower === 'number' || typeLower === 'tel') kind = 'number';
  else if (typeLower === 'url' || idLower.includes('url') || idLower.includes('address')) kind = 'url';
  else if (typeLower === 'search' || idLower.includes('search') || idLower.includes('find')) kind = 'search';

  let action: ImeActionKind = 'done';
  if (hint === 'go' || kind === 'url') action = 'go';
  else if (hint === 'search' || kind === 'search') action = 'search';
  else if (hint === 'send' || idLower.includes('term') || idLower.includes('cmd')) action = 'send';
  else if (hint === 'next') action = 'next';
  return { kind, action };
}

function sendHostImeSignal(
  active: boolean,
  kind: ImeInputKind,
  action: ImeActionKind,
  fieldY: number,
  fieldH: number,
  force: boolean,
  manualToggle: boolean
): void {
  if (!hasLiveKernelGateway() || typeof Image === 'undefined') {
    return;
  }
  const yClamped = Math.max(0, Math.round(fieldY));
  const hClamped = Math.max(0, Math.round(fieldH));
  const sig = `${active ? 1 : 0}:${kind}:${action}:${Math.round(yClamped / 16)}`;
  if (!force && !manualToggle && sig === lastImeSignature) {
    return;
  }
  lastImeSignature = sig;
  imeSignalSeq += 1;
  const beacon = new Image();
  beacon.src =
    `${IME_GATEWAY_ENDPOINT}?active=${active ? 1 : 0}&kind=${kind}&action=${action}` +
    `&y=${yClamped}&h=${hClamped}&toggle=${manualToggle ? 1 : 0}&s=${imeSignalSeq}`;
}

function notifyEditableFocused(el: HTMLElement, force: boolean): void {
  activeEditableEl = el;
  const { kind, action } = classifyImeDescriptor(el);
  const rect = typeof el.getBoundingClientRect === 'function' ? el.getBoundingClientRect() : null;
  const fy = rect ? rect.top : 0;
  const fh = rect ? rect.height : 26;
  sendHostImeSignal(true, kind, action, fy, fh, force, false);
}

function notifyEditableBlurred(): void {
  activeEditableEl = null;
  sendHostImeSignal(false, 'none', 'done', 0, 0, false, false);
}

function buildResponsiveStylesheetText(): string {
  return `
html[data-hros-layout="tablet"] .window-header {
  min-height: 28px;
  padding: 2px 6px;
}
html[data-hros-layout="tablet"] .win-btn {
  width: 22px;
  height: 21px;
}
html[data-hros-layout="tablet"] .window-resize-handle.resize-e,
html[data-hros-layout="tablet"] .window-resize-handle.resize-w {
  width: 12px;
}
html[data-hros-layout="tablet"] .window-resize-handle.resize-n,
html[data-hros-layout="tablet"] .window-resize-handle.resize-s {
  height: 12px;
}
html[data-hros-layout="tablet"] .window-resize-handle.resize-se,
html[data-hros-layout="tablet"] .window-resize-handle.resize-sw,
html[data-hros-layout="tablet"] .window-resize-handle.resize-ne,
html[data-hros-layout="tablet"] .window-resize-handle.resize-nw {
  width: 18px;
  height: 18px;
}
html[data-hros-layout="phone"] #desktop-taskbar,
html[data-hros-layout="phone"] #taskbar {
  height: ${PHONE_TASKBAR_HEIGHT_PX}px;
}
html[data-hros-layout="phone"] #start-menu-btn {
  width: 68px;
  min-width: 68px;
  max-width: 68px;
  height: ${PHONE_TASKBAR_HEIGHT_PX}px;
  padding: 0 8px;
  font-size: 12px;
}
html[data-hros-layout="phone"] #taskbar-system-tray {
  padding: 0 6px;
  gap: 4px;
}
html[data-hros-layout="phone"] #tray-hros-home {
  display: none;
}
@media (max-width: 350px) {
  html[data-hros-layout="phone"] #tray-hrlang-home {
    display: none;
  }
}
html[data-hros-layout="phone"] .window-frame {
  max-width: 100%;
  max-height: calc(100vh - ${PHONE_TASKBAR_HEIGHT_PX}px);
  max-height: calc(100dvh - ${PHONE_TASKBAR_HEIGHT_PX}px);
}
html[data-hros-layout="phone"] #taskbar-window-tabs {
  overflow: hidden;
  flex-wrap: nowrap;
  gap: 2px;
  padding: 0 2px;
}
html[data-hros-layout="phone"] .taskbar-tab {
  min-width: 34px;
  max-width: 38px;
  flex: 0 0 36px;
  height: 28px;
  padding: 0;
  gap: 0;
  justify-content: center;
  font-size: 0;
  overflow: hidden;
}
html[data-hros-layout="phone"] #desktop-icons-container,
html[data-hros-layout="phone"] .desktop-icons {
  display: flex;
  flex-direction: row;
  flex-wrap: wrap;
  align-content: flex-start;
  width: 100%;
  max-width: 100%;
  padding: 10px 8px ${PHONE_TASKBAR_HEIGHT_PX + 10}px 8px;
  gap: 8px;
}
html[data-hros-layout="phone"] .desktop-icon {
  width: 72px;
  min-height: 68px;
  font-size: 11px;
}
html[data-hros-layout="phone"] .window-header {
  min-height: 32px;
  padding: 3px 6px;
}
html[data-hros-layout="phone"] .window-title {
  font-size: 12px;
}
html[data-hros-layout="phone"] .win-btn {
  width: 26px;
  height: 24px;
}
html[data-hros-layout="phone"] #start-menu-popup {
  width: calc(100vw - 12px);
  max-width: 344px;
  max-height: calc(100vh - ${PHONE_TASKBAR_HEIGHT_PX + 10}px);
  max-height: calc(100dvh - ${PHONE_TASKBAR_HEIGHT_PX + 10}px);
  overflow-y: auto;
  bottom: ${PHONE_TASKBAR_HEIGHT_PX}px;
}
html[data-hros-layout="phone"] .xp-toolbar {
  overflow: hidden;
  gap: 2px;
  padding: 2px 4px;
}
html[data-hros-layout="phone"] .xp-toolbar .tb-btn {
  padding: 2px 3px;
  gap: 2px;
}
html[data-hros-layout="phone"] #bnav-stop span,
html[data-hros-layout="phone"] #bnav-search span,
html[data-hros-layout="phone"] #bnav-favorites span,
html[data-hros-layout="phone"] #bnav-media span {
  display: none;
}
html[data-hros-layout="phone"] .xp-addressbar {
  height: 30px;
  max-height: 30px;
  flex-basis: 30px;
}
html[data-hros-layout="phone"] .bnav-url-box {
  height: 24px;
  overflow: hidden;
}
html[data-hros-layout="phone"] #bnav-url,
html[data-hros-layout="phone"] .browser-omnibox {
  height: 20px;
  min-height: 0;
  line-height: 20px;
  font-size: 12px;
  padding: 0;
  margin: 0;
}
html[data-hros-layout="phone"] #vs6-right-dock,
html[data-hros-layout="phone"] #ed-dock-splitter,
html[data-hros-layout="phone"] #ed-outline-badge,
html[data-hros-layout="phone"] #ed-debug-mode-badge {
  display: none;
}
html[data-hros-layout="phone"] .editor-toolbar {
  overflow-x: auto;
  overflow-y: hidden;
  scrollbar-width: none;
}
html[data-hros-layout="phone"] #vs6-toolbox {
  width: 34px;
  flex: 0 0 34px;
}
html[data-hros-layout="phone"] #vs6-form-window {
  max-width: 100%;
  box-sizing: border-box;
}
#${TRAY_IME_BUTTON_ID} {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 22px;
  height: 22px;
  margin-right: 4px;
  border: 0;
  background: transparent;
  cursor: pointer;
  padding: 0;
  opacity: 0.92;
}
`;
}

function ensureResponsiveStylesheet(): void {
  if (typeof document === 'undefined' || !document.head) {
    return;
  }
  if (document.getElementById(RESPONSIVE_STYLE_ID)) {
    return;
  }
  const styleEl = document.createElement('style');
  styleEl.id = RESPONSIVE_STYLE_ID;
  styleEl.textContent = buildResponsiveStylesheetText();
  document.head.appendChild(styleEl);
}

function ensureTrayKeyboardButton(): void {
  if (typeof document === 'undefined' || !hasLiveKernelGateway()) {
    return;
  }
  const tray = document.getElementById('taskbar-system-tray');
  if (!tray || document.getElementById(TRAY_IME_BUTTON_ID)) {
    return;
  }
  const btn = document.createElement('button');
  btn.id = TRAY_IME_BUTTON_ID;
  btn.type = 'button';
  btn.title = 'Toggle Keyboard';
  btn.setAttribute('aria-label', 'Toggle Keyboard');
  btn.innerHTML = KEYBOARD_TRAY_SVG;
  btn.onclick = (ev: MouseEvent) => {
    ev.stopPropagation();
    const cur = activeEditableEl;
    const desc = cur ? classifyImeDescriptor(cur) : { kind: 'text' as ImeInputKind, action: 'done' as ImeActionKind };
    const rect = cur && typeof cur.getBoundingClientRect === 'function' ? cur.getBoundingClientRect() : null;
    sendHostImeSignal(true, desc.kind, desc.action, rect ? rect.top : 0, rect ? rect.height : 24, true, true);
  };
  tray.insertBefore(btn, tray.firstChild);
}

function adaptWindowForViewport(win: WindowState, mode: ResponsiveLayoutMode, vw: number, vh: number): void {
  const el = win.element;
  if (!el || win.isMinimized || !hasInlineStyle(el)) {
    return;
  }
  const tbH = mode === 'phone' ? PHONE_TASKBAR_HEIGHT_PX : DESKTOP_TASKBAR_HEIGHT_PX;
  const usableH = Math.max(160, vh - tbH);
  if (mode === 'phone') {
    if (el.getAttribute('data-phone-fitted') !== 'true') {
      el.setAttribute('data-pre-phone-geom', `${win.x},${win.y},${win.width},${win.height}`);
      el.setAttribute('data-phone-fitted', 'true');
    }
    const saved = (el.getAttribute('data-pre-phone-geom') || '').split(',').map(v => parseInt(v, 10));
    const naturalW = saved.length === 4 && Number.isFinite(saved[2]) && saved[2] > 0 ? saved[2] : win.width;
    const naturalH = saved.length === 4 && Number.isFinite(saved[3]) && saved[3] > 0 ? saved[3] : win.height;
    if (isCompactIntrinsicWindow(win)) {
      const targetW = Math.max(180, Math.min(naturalW, vw - 16));
      const targetH = Math.max(140, Math.min(naturalH, usableH - 16));
      const targetX = Math.max(8, Math.floor((vw - targetW) / 2));
      const targetY = Math.max(8, Math.floor((usableH - targetH) / 2));
      win.x = targetX;
      win.y = targetY;
      win.width = targetW;
      win.height = targetH;
      el.style.left = `${targetX}px`;
      el.style.top = `${targetY}px`;
      el.style.width = `${targetW}px`;
      el.style.height = `${targetH}px`;
      el.style.borderRadius = '6px 6px 0 0';
      return;
    }
    win.x = 0;
    win.y = 0;
    win.width = vw;
    win.height = usableH;
    el.style.left = '0px';
    el.style.top = '0px';
    el.style.width = `${vw}px`;
    el.style.height = `${usableH}px`;
    el.style.borderRadius = '0';
    return;
  }
  if (el.getAttribute('data-phone-fitted') === 'true') {
    el.removeAttribute('data-phone-fitted');
    const saved = (el.getAttribute('data-pre-phone-geom') || '').split(',').map(v => parseInt(v, 10));
    if (saved.length === 4 && saved.every(n => Number.isFinite(n) && n >= 0)) {
      win.x = saved[0];
      win.y = saved[1];
      win.width = Math.min(vw - 8, Math.max(240, saved[2]));
      win.height = Math.min(usableH, Math.max(180, saved[3]));
    }
  }
  if (win.isMaximized) {
    win.x = 0;
    win.y = 0;
    win.width = vw;
    win.height = usableH;
  } else {
    const reserveDock = mode === 'tablet' && !isCompactIntrinsicWindow(win) && win.x >= 50 && vw >= 640;
    const minLeft = reserveDock ? 88 : 4;
    const maxW = Math.max(240, vw - minLeft - 8);
    win.width = Math.min(maxW, win.width);
    if (reserveDock && win.width < maxW && (win.appId === 'app-browser' || win.id === 'app-browser')) {
      win.width = maxW;
    }
    win.height = Math.min(usableH - 8, win.height);
    const clamped = clampWindowToViewport(Math.max(minLeft, win.x), win.y, win.width, win.height, vw, vh);
    win.x = Math.max(minLeft, clamped.x);
    win.y = clamped.y;
  }
  el.style.left = `${win.x}px`;
  el.style.top = `${win.y}px`;
  el.style.width = `${win.width}px`;
  el.style.height = `${win.height}px`;
}

function scrollNearestContainer(startTarget: EventTarget | null, deltaX: number, deltaY: number): void {
  let node = startTarget && typeof startTarget === 'object' ? (startTarget as HTMLElement | null) : null;
  while (node && node !== document.documentElement) {
    const canY = deltaY !== 0 && node.scrollHeight > node.clientHeight + 2;
    const canX = deltaX !== 0 && node.scrollWidth > node.clientWidth + 2;
    if (canY || canX) {
      const prevTop = node.scrollTop;
      const prevLeft = node.scrollLeft;
      if (canY) node.scrollTop += deltaY;
      if (canX) node.scrollLeft += deltaX;
      if (node.scrollTop !== prevTop || node.scrollLeft !== prevLeft) {
        return;
      }
    }
    node = node.parentElement;
  }
}

export function installResponsiveShellController(wm: WindowManagerInterface): void {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return;
  }
  ensureResponsiveStylesheet();
  ensureTrayKeyboardButton();
  installTextSelectionController();
  installTextContextMenu();

  const readViewportSize = (): { vw: number; vh: number } => {
    const innerW = window.innerWidth || 0;
    const clientW = document.documentElement ? document.documentElement.clientWidth || 0 : 0;
    const innerH = window.innerHeight || 0;
    const clientH = document.documentElement ? document.documentElement.clientHeight || 0 : 0;
    const vw = innerW > 0 && clientW > 0 ? Math.min(innerW, clientW) : innerW || clientW || 800;
    const vh = innerH > 0 && clientH > 0 ? Math.min(innerH, clientH) : innerH || clientH || 600;
    return { vw, vh };
  };

  const applyViewportLayout = () => {
    const { vw, vh } = readViewportSize();
    const nextMode = classifyLayoutMode(vw, vh);
    currentLayoutMode = nextMode;
    if (document.documentElement && typeof document.documentElement.setAttribute === 'function') {
      document.documentElement.setAttribute('data-hros-layout', nextMode);
    }
    wm.getOpenWindows().forEach(win => adaptWindowForViewport(win, nextMode, vw, vh));
  };

  applyViewportLayout();
  window.addEventListener('resize', applyViewportLayout);

  const origOpenWindow = wm.openWindow.bind(wm);
  wm.openWindow = config => {
    const win = origOpenWindow(config);
    const { vw, vh } = readViewportSize();
    if (classifyLayoutMode(vw, vh) === 'phone') {
      adaptWindowForViewport(win, 'phone', vw, vh);
    }
    return win;
  };

  if (typeof document.addEventListener === 'function') {
    document.addEventListener('focusin', (evt: Event) => {
      const editable = resolveEditableElement(evt.target);
      if (editable) {
        notifyEditableFocused(editable, false);
      }
    });
    document.addEventListener('click', (evt: Event) => {
      const editable = resolveEditableElement(evt.target);
      if (editable) {
        notifyEditableFocused(editable, true);
      } else if (activeEditableEl && evt.target !== document.getElementById(TRAY_IME_BUTTON_ID)) {
        const focused = resolveEditableElement(document.activeElement);
        if (!focused) {
          notifyEditableBlurred();
        }
      }
    });
    document.addEventListener('focusout', () => {
      setTimeout(() => {
        const nextFocused = resolveEditableElement(document.activeElement);
        if (!nextFocused) {
          notifyEditableBlurred();
        }
      }, 60);
    });
    document.addEventListener(
      'wheel',
      (evt: Event) => {
        const we = evt as WheelEvent;
        if (we.defaultPrevented) {
          return;
        }
        scrollNearestContainer(we.target, we.deltaX || 0, we.deltaY || 0);
      },
      { passive: true }
    );
  }
}
