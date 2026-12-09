/**
 * Typed bridge between `about:desktop` CosmoBrowse chrome and native per-tab embedded Servo
 * `WebView`s (`boot/servo_port/src/browser_views/`), including geometry/occluder syncing and
 * per-tab partitioned cookie jar controls.
 */

import { isGatewayLocalHostUrl } from './browser_offline_game';
import { DEFAULT_ZOOM_PCT, clampZoomPct } from './browser_zoom';

export interface NativeScreenRect {
  readonly x: number;
  readonly y: number;
  readonly w: number;
  readonly h: number;
}

export interface NativeBrowserStateUpdate {
  readonly tabId: string;
  readonly url: string;
  readonly title: string;
  readonly loading: boolean;
  readonly canBack: boolean;
  readonly canForward: boolean;
  readonly cookies: number;
  readonly error: string;
}

type QueuedNativeBrowserCmd =
  | { readonly op: 'navigate'; readonly tabId: string; readonly url: string }
  | {
      readonly op: 'layout';
      readonly tabId: string;
      readonly visible: boolean;
      readonly rect: NativeScreenRect;
      readonly occluders: readonly NativeScreenRect[];
    }
  | { readonly op: 'back'; readonly tabId: string }
  | { readonly op: 'forward'; readonly tabId: string }
  | { readonly op: 'reload'; readonly tabId: string }
  | { readonly op: 'stop'; readonly tabId: string }
  | { readonly op: 'closeTab'; readonly tabId: string }
  | { readonly op: 'clearCookies'; readonly tabId: string; readonly siteOnly: boolean }
  | { readonly op: 'setZoom'; readonly tabId: string; readonly zoomPct: number }
  | { readonly op: 'focus'; readonly focused: boolean };

const PENDING_NATIVE_BROWSER_CMDS: QueuedNativeBrowserCmd[] = [];
const POPUP_OCCLUDER_SELECTOR =
  '#start-menu-popup, #xp-all-programs-flyout, #bnav-history-popup, #hros-vfs-file-picker, #browser-menubar-dropdown, #desktop-context-menu, .desktop-modal-backdrop, #xp-alttab-overlay';

if (typeof window !== 'undefined') {
  window.__hros_drain_browser_cmds = (): string => {
    if (PENDING_NATIVE_BROWSER_CMDS.length === 0) return '';
    const batch = PENDING_NATIVE_BROWSER_CMDS.splice(0, PENDING_NATIVE_BROWSER_CMDS.length);
    return JSON.stringify(batch);
  };
}

export function isNativeServoWebViewHost(): boolean {
  return typeof window !== 'undefined' && window.__hros_native_webview_host === true;
}

function enqueueNativeCmd(cmd: QueuedNativeBrowserCmd): void {
  if (!isNativeServoWebViewHost()) return;
  if (cmd.op === 'layout' && PENDING_NATIVE_BROWSER_CMDS.length > 0) {
    const last = PENDING_NATIVE_BROWSER_CMDS[PENDING_NATIVE_BROWSER_CMDS.length - 1];
    if (last.op === 'layout') {
      PENDING_NATIVE_BROWSER_CMDS[PENDING_NATIVE_BROWSER_CMDS.length - 1] = cmd;
      return;
    }
  }
  PENDING_NATIVE_BROWSER_CMDS.push(cmd);
}

export function sendNativeBrowserNavigate(tabId: string, url: string): void {
  enqueueNativeCmd({ op: 'navigate', tabId, url });
}

export function sendNativeBrowserBack(tabId: string): void {
  enqueueNativeCmd({ op: 'back', tabId });
}

export function sendNativeBrowserForward(tabId: string): void {
  enqueueNativeCmd({ op: 'forward', tabId });
}

export function sendNativeBrowserReload(tabId: string): void {
  enqueueNativeCmd({ op: 'reload', tabId });
}

export function sendNativeBrowserStop(tabId: string): void {
  enqueueNativeCmd({ op: 'stop', tabId });
}

export function sendNativeBrowserCloseTab(tabId: string): void {
  enqueueNativeCmd({ op: 'closeTab', tabId });
}

export function sendNativeBrowserClearCookies(tabId: string, siteOnly: boolean = false): void {
  enqueueNativeCmd({ op: 'clearCookies', tabId, siteOnly });
}

export function sendNativeBrowserFocus(focused: boolean): void {
  enqueueNativeCmd({ op: 'focus', focused });
}

export function sendNativeBrowserSetZoom(tabId: string, zoomPct: number): void {
  enqueueNativeCmd({ op: 'setZoom', tabId, zoomPct: clampZoomPct(zoomPct) });
}

export function setZoom(tabId: string, zoomPct: number): void {
  sendNativeBrowserSetZoom(tabId, zoomPct);
}

function parseElementZIndex(el: HTMLElement): number {
  const inlineZ = parseInt(el.style?.zIndex || '', 10);
  if (Number.isFinite(inlineZ)) return inlineZ;
  if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
    const compZ = parseInt(window.getComputedStyle(el).zIndex || '', 10);
    if (Number.isFinite(compZ)) return compZ;
  }
  return 0;
}

function isElementRendered(el: HTMLElement): boolean {
  if (el.style?.display === 'none' || el.style?.visibility === 'hidden') return false;
  if (el.classList?.contains('minimized')) return false;
  if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
    const cs = window.getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden') return false;
  }
  return true;
}

function rectsOverlap(a: NativeScreenRect, b: NativeScreenRect): boolean {
  return a.w > 0 && a.h > 0 && b.w > 0 && b.h > 0 && a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.h && a.y + a.h > b.y;
}

function toScreenRect(domRect: DOMRect, insetPx: number = 0): NativeScreenRect {
  const x = Math.round(domRect.left) + insetPx;
  const y = Math.round(domRect.top) + insetPx;
  const w = Math.max(0, Math.round(domRect.width) - insetPx * 2);
  const h = Math.max(0, Math.round(domRect.height) - insetPx * 2);
  return { x, y, w, h };
}

export function collectNativeBrowserOccluders(
  winEl: HTMLElement,
  paneRect: NativeScreenRect
): NativeScreenRect[] {
  if (typeof document === 'undefined' || paneRect.w <= 0 || paneRect.h <= 0) return [];
  const browserZ = parseElementZIndex(winEl);
  const occluders: NativeScreenRect[] = [];
  const pushIfOverlapping = (el: HTMLElement): void => {
    if (!isElementRendered(el) || typeof el.getBoundingClientRect !== 'function') return;
    const r = toScreenRect(el.getBoundingClientRect(), 0);
    if (r.x + r.w <= 0 || r.y + r.h <= 0) return;
    if (rectsOverlap(paneRect, r)) occluders.push(r);
  };
  document.querySelectorAll('.window-frame').forEach(node => {
    const other = node as HTMLElement;
    if (other === winEl) return;
    if (parseElementZIndex(other) >= browserZ) {
      if (parseElementZIndex(other) > browserZ || other.classList.contains('active')) {
        pushIfOverlapping(other);
      }
    }
  });
  document.querySelectorAll(POPUP_OCCLUDER_SELECTOR).forEach(node => {
    pushIfOverlapping(node as HTMLElement);
  });
  return occluders;
}

export interface NativeLayoutSyncController {
  syncNow: (force?: boolean) => void;
  hideNow: () => void;
  dispose: () => void;
}

export type BrowserSecurityBadgeMode = 'tls' | 'http' | 'local' | 'opaque' | 'offline';

export const SECURITY_BADGE_META: Readonly<
  Record<BrowserSecurityBadgeMode, { readonly label: string; readonly color: string }>
> = {
  tls: { label: 'TLS 1.3', color: '#166534' },
  http: { label: 'HTTP', color: '#92400e' },
  opaque: { label: 'Data', color: '#475569' },
  local: { label: 'Local', color: '#333333' },
  offline: { label: 'Offline', color: '#991b1b' },
};

export function securityBadgeModeForNativeUrl(url: string): BrowserSecurityBadgeMode {
  if (url.startsWith('https://')) return 'tls';
  if (url.startsWith('http://') && !isGatewayLocalHostUrl(url)) return 'http';
  if (url.startsWith('data:') || url.startsWith('blob:')) return 'opaque';
  return 'local';
}

const STATIC_TEST_PAGE_URL_RE =
  /^(?:http:\/\/(?:10\.0\.2\.2|127\.0\.0\.1|localhost):18080\/|file:\/\/\/mnt\/exfat\/)([A-Za-z0-9_-]+\.html)([?#].*)?$/;

export function resolveStaticBundledTestPageUrl(rawUrl: string): string | null {
  const m = STATIC_TEST_PAGE_URL_RE.exec(rawUrl.trim());
  if (!m) return null;
  return `./test_pages/${m[1]}${m[2] || ''}`;
}

export function shouldRouteUrlToNativeWebView(
  url: string,
  trustedLocalTestRe: RegExp
): boolean {
  if (!isNativeServoWebViewHost()) return false;
  if (url.startsWith('file://') || url.startsWith('exfat://')) return true;
  if (
    (url.startsWith('http://') || url.startsWith('https://')) &&
    !isGatewayLocalHostUrl(url) &&
    !trustedLocalTestRe.test(url)
  ) {
    return true;
  }
  return false;
}

export interface NativeBrowserHostCallbacks {
  readonly winEl: HTMLElement;
  readonly viewSurface: HTMLElement | null;
  readonly omnibox: HTMLInputElement | null;
  readonly statusText: HTMLElement | null;
  readonly cookiesBtn: HTMLElement | null;
  readonly getActiveTabId: () => string;
  readonly getSessionById: (tabId: string) => {
    currentUrl: string;
    title: string;
    cachedHtml: string;
    isNativeView?: boolean;
    nativeCanBack?: boolean;
    nativeCanForward?: boolean;
    cookieCount?: number;
    pendingNativeError?: string;
    zoomPct?: number;
  } | undefined;
  readonly onSyncActiveTab: (url: string, title: string) => void;
  readonly onSetSecurityBadge: (mode: BrowserSecurityBadgeMode) => void;
  readonly onStartProgress: () => void;
  readonly onFinishProgress: (title: string) => void;
  readonly onOfflineError: (url: string, detail: string) => void;
  readonly onUpdateNavButtons: () => void;
  readonly isOmniboxFocused: () => boolean;
  readonly onClearOmniboxFocus: () => void;
}

export function bindNativeBrowserHostCallbacks(cb: NativeBrowserHostCallbacks): NativeLayoutSyncController {
  const layoutSync = createNativeBrowserLayoutSync(cb.winEl, cb.viewSurface, () => {
    const tid = cb.getActiveTabId();
    const s = cb.getSessionById(tid);
    return { tabId: tid, activeNative: Boolean(s?.isNativeView) };
  });
  const renderCookieCount = (count: number): void => {
    if (cb.cookiesBtn) cb.cookiesBtn.textContent = `Jar: ${Math.max(0, count | 0)}`;
  };
  if (cb.cookiesBtn) {
    cb.cookiesBtn.onclick = () => {
      const tid = cb.getActiveTabId();
      sendNativeBrowserClearCookies(tid, false);
      renderCookieCount(0);
      if (cb.statusText) cb.statusText.textContent = 'Cleared isolated cookie jar for tab';
    };
  }
  if (typeof window !== 'undefined') {
    window.__hros_on_native_browser_focus = () => {
      cb.onClearOmniboxFocus();
      if (cb.omnibox && typeof cb.omnibox.blur === 'function') cb.omnibox.blur();
      document.getElementById('bnav-history-popup')?.remove();
      const wm = window.WindowManager as { focusWindow?: (id: string) => void } | undefined;
      if (!cb.winEl.classList.contains('active') && wm && typeof wm.focusWindow === 'function') {
        wm.focusWindow('app-browser');
      }
      layoutSync.syncNow(false);
    };
    window.__hros_on_native_browser_evicted = (tabId: string) => {
      const evictedSess = cb.getSessionById(tabId);
      if (!evictedSess) return;
      evictedSess.isNativeView = false;
      evictedSess.cachedHtml = '';
      evictedSess.pendingNativeError = undefined;
    };
    window.__hros_on_native_browser_state = (st: NativeBrowserStateUpdate) => {
      const sess = cb.getSessionById(st.tabId);
      if (!sess) return;
      const urlChanged = Boolean(st.url && st.url !== 'about:blank' && st.url !== sess.currentUrl);
      if (st.url && st.url !== 'about:blank') sess.currentUrl = st.url;
      if (urlChanged && sess.zoomPct !== undefined && clampZoomPct(sess.zoomPct) !== DEFAULT_ZOOM_PCT) {
        sendNativeBrowserSetZoom(st.tabId, sess.zoomPct);
      }
      if (st.title) sess.title = st.title;
      else if (urlChanged) sess.title = '';
      sess.nativeCanBack = st.canBack;
      sess.nativeCanForward = st.canForward;
      sess.cookieCount = st.cookies;
      if (st.error) {
        sess.isNativeView = false;
        sess.cachedHtml = '';
        if (st.tabId !== cb.getActiveTabId()) {
          sess.pendingNativeError = st.error;
          return;
        }
        sess.pendingNativeError = undefined;
        renderCookieCount(st.cookies);
        layoutSync.hideNow();
        cb.onOfflineError(st.url || sess.currentUrl, st.error);
        return;
      }
      if (st.tabId !== cb.getActiveTabId()) return;
      renderCookieCount(st.cookies);
      const omniboxFocused = cb.isOmniboxFocused();
      const savedInput = omniboxFocused && cb.omnibox ? cb.omnibox.value : '';
      cb.onSyncActiveTab(sess.currentUrl, sess.title);
      if (omniboxFocused && cb.omnibox) cb.omnibox.value = savedInput;
      cb.onSetSecurityBadge(securityBadgeModeForNativeUrl(sess.currentUrl));
      if (st.loading) cb.onStartProgress();
      else cb.onFinishProgress(sess.title || 'Done');
      cb.onUpdateNavButtons();
      layoutSync.syncNow(false);
    };
  }
  return layoutSync;
}

export function createNativeBrowserLayoutSync(
  winEl: HTMLElement,
  viewSurface: HTMLElement | null,
  getState: () => { tabId: string; activeNative: boolean }
): NativeLayoutSyncController {
  let lastSig = '';
  const pushLayout = (force: boolean, forceHide: boolean): void => {
    if (!isNativeServoWebViewHost()) return;
    const { tabId, activeNative } = getState();
    let visible = false;
    let rect: NativeScreenRect = { x: 0, y: 0, w: 0, h: 0 };
    let occluders: NativeScreenRect[] = [];
    if (
      !forceHide &&
      activeNative &&
      viewSurface &&
      isElementRendered(winEl) &&
      typeof viewSurface.getBoundingClientRect === 'function'
    ) {
      rect = toScreenRect(viewSurface.getBoundingClientRect(), 1);
      if (rect.w > 0 && rect.h > 0) {
        visible = true;
        occluders = collectNativeBrowserOccluders(winEl, rect);
      }
    }
    const sig = `${tabId}|${visible ? 1 : 0}|${rect.x},${rect.y},${rect.w},${rect.h}|${occluders.map(o => `${o.x},${o.y},${o.w},${o.h}`).join(';')}`;
    if (!force && sig === lastSig) return;
    lastSig = sig;
    enqueueNativeCmd({ op: 'layout', tabId, visible, rect, occluders });
  };
  const timerId = setInterval(() => pushLayout(false, false), 120);
  return {
    syncNow: (force: boolean = false) => pushLayout(force, false),
    hideNow: () => pushLayout(true, true),
    dispose: () => {
      clearInterval(timerId);
      pushLayout(true, true);
    },
  };
}
