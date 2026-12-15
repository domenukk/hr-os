/**
 * HR-OS CosmoBrowse Web Browser (Servo WebEngine)
 * ===============================================
 * Multi-tab web browser powered by bare-metal Servo WebEngine, TLS 1.3 / gateway
 * HTTP fetching, ExFAT local document loading, WHATWG HTML5/CSS sanitization,
 * exact <mark> Find-in-Page, and an unhinted offline horizon-rover mini-game.
 * Contains zero hardcoded web pages.
 */

import {
  AppDefinition,
  AppId,
  BOUND_DOM_ELEMENTS,
  BROWSER_URLS,
  StartMenuSlot,
  WINDOW_CLOSE_HOOKS,
  WindowState,
} from '../core/types';
import { applySolidSurface, hasLiveKernelGateway, isStandardRgbBrowser, solidifyDomSurfaces } from '../core/surface';
import { SVG_ICONS } from '../ui/icons';
import { EXFAT_SERVICE } from '../core/exfat_service';
import { HR_HOST_SDK } from '../core/hr_host_sdk';
import { readKernelExfatTextAsync } from '../core/hr_app_lifecycle';
import { bindOfflineRoverGame, isGatewayLocalHostUrl } from './browser_offline_game';
import {
  BrowserTabSession,
  bindBrowserFindBar,
  bindBrowserViewportInteractions,
  bindRenderedPageFallbacks,
  deriveBrowserTabTitle,
  extractSafeHtmlRootMeta,
  fetchScopedExternalStylesHtml,
  escapeBrowserHtml,
  executeScripts,
  formatShortTabLabel,
  hasDangerousSchemePrefix,
  isPrivilegedHostApiUrl,
  loadPersistedBookmarks,
  normalizeBrowserPageDomHtml,
  renderBrowserContainerHtml,
  renderNetworkErrorHtml,
  sanitizeUntrustedBrowserHtml,
  togglePersistedBookmark,
} from './browser_chrome';
import {
  BrowserSecurityBadgeMode,
  SECURITY_BADGE_META,
  bindNativeBrowserHostCallbacks,
  resolveStaticBundledTestPageUrl,
  securityBadgeModeForNativeUrl,
  sendNativeBrowserBack,
  sendNativeBrowserCloseTab,
  sendNativeBrowserFocus,
  sendNativeBrowserForward,
  sendNativeBrowserNavigate,
  sendNativeBrowserReload,
  sendNativeBrowserSetZoom,
  sendNativeBrowserStop,
  shouldRouteUrlToNativeWebView,
} from './browser_native_bridge';
import { DEFAULT_ZOOM_PCT, createBrowserZoomController } from './browser_zoom';
import {
  bindBrowserFavoritesAndHistory,
  bindBrowserMenubarDropdown,
  createBrowserOmniboxController,
} from './browser_menus';
import {
  bindCosmoBuiltinPage,
  renderCosmoMediaHubHtml,
  renderCosmoStartPageHtml,
} from './browser_startpage';

export { renderBrowserContainerHtml };

const TRUSTED_BUILTIN_LOCAL_TEST_URL_RE =
  /^http:\/\/(?:10\.0\.2\.2|127\.0\.0\.1):18080\/(?:tools|test_dashboard|acid2|wasm_test_runner|test_async_fetch|spidermonkey_jit_suite)\.html$/;
const JIT_BENCHMARK_SUITE_URL = 'http://10.0.2.2:18080/spidermonkey_jit_suite.html';
const GATEWAY_EXFAT_HTML_RE =
  /^http:\/\/(?:10\.0\.2\.2|127\.0\.0\.1):18080\/([A-Za-z0-9_-]+\.html)(?:[?#].*)?$/;
const JIT_BENCHMARK_SUITE_PATH_RE = /\/spidermonkey_jit_suite\.html(?:[?#]|$)/i;

function isJitSuiteNavigationUrl(url: string): boolean {
  return JIT_BENCHMARK_SUITE_PATH_RE.test(url);
}

function extractHtmlTitle(docHtml: string): string {
  const match = docHtml.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (!match) return '';
  return match[1]
    .replace(/<[^>]*>/g, '')
    .replace(/\s+/g, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&bull;|&#8226;/gi, '•')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .trim();
}

export function bindBrowserControls(winEl: HTMLElement): void {
  if (BOUND_DOM_ELEMENTS.has(winEl)) return;
  BOUND_DOM_ELEMENTS.add(winEl);

  const body = (winEl.querySelector('.window-body') as HTMLElement | null) || winEl;
  const viewSurface = body.querySelector('#browser-view-surface') as HTMLElement | null;
  const omnibox = body.querySelector('#bnav-url') as HTMLInputElement | null;
  const backBtn = body.querySelector('#bnav-back') as HTMLElement | null;
  const fwdBtn = body.querySelector('#bnav-fwd') as HTMLElement | null;
  const stopBtn = body.querySelector('#bnav-stop') as HTMLElement | null;
  const reloadBtn = body.querySelector('#bnav-reload') as HTMLElement | null;
  const homeBtn = body.querySelector('#bnav-home') as HTMLElement | null;
  const goBtn = body.querySelector('#bnav-go') as HTMLElement | null;
  const progressBar = body.querySelector('#bnav-progress') as HTMLElement | null;
  const progressInner = body.querySelector('#bnav-progress-inner') as HTMLElement | null;
  const statusText = body.querySelector('#bnav-status-text') as HTMLElement | null;
  const securityLabel = body.querySelector('#bnav-security-label') as HTMLElement | null;
  const securityIcon = body.querySelector('#bnav-security-icon') as HTMLElement | null;
  const cookiesBtn = body.querySelector('#bnav-cookies-btn') as HTMLElement | null;
  const zoomPill = body.querySelector('#browser-zoom-pill') as HTMLElement | null;
  const securityModeForUrl = (url: string): BrowserSecurityBadgeMode =>
    securityBadgeModeForNativeUrl(url);
  const setSecurityBadge = (mode: BrowserSecurityBadgeMode): void => {
    if (securityLabel) {
      const meta = SECURITY_BADGE_META[mode];
      securityLabel.textContent = meta.label;
      securityLabel.style.color = meta.color;
    }
    if (securityIcon) {
      securityIcon.innerHTML = mode === 'tls' ? SVG_ICONS.xpSecurityShield : mode === 'offline' ? SVG_ICONS.xpNetworkOffline : SVG_ICONS.globe;
    }
  };
  const starBtn = body.querySelector('#bnav-bookmark-star') as HTMLElement | null;
  const tabStrip = (winEl.querySelector('#browser-tab-strip') ||
    body.querySelector('.browser-tab-strip')) as HTMLElement | null;
  const addTabBtn = (winEl.querySelector('#browser-add-tab-btn') ||
    body.querySelector('.browser-add-tab-btn')) as HTMLElement | null;

  let tabSeq = 10;
  let activeOfflineGameCleanup: (() => void) | null = null;
  const disposeOfflineGame = (): void => {
    if (activeOfflineGameCleanup) {
      activeOfflineGameCleanup();
      activeOfflineGameCleanup = null;
    }
  };

  const makeTabSession = (id: string, url: string, title: string): BrowserTabSession => ({
    id, title, currentUrl: url, historyStack: [url], historyIndex: 0, scrollTop: 0, cachedHtml: '', zoomPct: DEFAULT_ZOOM_PCT,
  });
  const tabSessions = new Map<string, BrowserTabSession>();
  let activeTabId = 'tab-1';
  winEl.querySelectorAll('.b-tab').forEach((el, idx) => {
    const tabEl = el as HTMLElement;
    const tid = tabEl.getAttribute('data-tab-id') || `tab-${idx + 1}`;
    tabEl.setAttribute('data-tab-id', tid);
    const initUrl = tabEl.getAttribute('data-url') || BROWSER_URLS.DEFAULT_HOME;
    const initTitle = (tabEl.querySelector('.b-tab-title')?.textContent || deriveBrowserTabTitle(initUrl)).trim();
    tabSessions.set(tid, makeTabSession(tid, initUrl, initTitle));
    if (tabEl.classList.contains('active')) activeTabId = tid;
  });

  const getActiveSession = (): BrowserTabSession => {
    let s = tabSessions.get(activeTabId);
    if (!s) {
      s = makeTabSession(activeTabId, BROWSER_URLS.DEFAULT_HOME, deriveBrowserTabTitle(BROWSER_URLS.DEFAULT_HOME));
      tabSessions.set(activeTabId, s);
    }
    return s;
  };
  const zoomCtrl = createBrowserZoomController({
    viewSurface, zoomPill, statusText, getActiveSession, sendNativeZoom: sendNativeBrowserSetZoom,
  });

  let currentNavUrl = getActiveSession().currentUrl;
  let navGeneration = 0;
  let activeAbortController: AbortController | null = null;
  let activeFetchTimeout: ReturnType<typeof setTimeout> | null = null;
  let inFlightNavUrl: string | null = null;
  let lastRenderedContent = '';
  let lastRenderedTrusted = false;
  const pageCache = new Map<string, { html: string; title: string }>();
  const trustedPageKeys = new Set<string>();

  const cancelPendingFetch = (): void => {
    inFlightNavUrl = null;
    if (activeFetchTimeout !== null) {
      clearTimeout(activeFetchTimeout);
      activeFetchTimeout = null;
    }
    if (activeAbortController) {
      try {
        activeAbortController.abort();
      } catch (abortErr) {
        console.debug('[CosmoBrowse] Abort note:', abortErr);
      }
      activeAbortController = null;
    }
  };

  const updateStarIcon = (url: string): void => {
    if (!starBtn) return;
    const isSaved = loadPersistedBookmarks().some(b => b.url === url);
    starBtn.textContent = isSaved ? '\u2605' : '\u2606';
    starBtn.style.color = isSaved ? '#d97706' : '#64748b';
  };

  const cachePage = (key: string, html: string, title: string, trusted: boolean = false): void => {
    if (pageCache.size >= 24 && !pageCache.has(key)) {
      const oldest = pageCache.keys().next().value;
      if (oldest !== undefined) {
        pageCache.delete(oldest);
        trustedPageKeys.delete(oldest);
      }
    }
    pageCache.set(key, { html, title });
    if (trusted) trustedPageKeys.add(key);
    else trustedPageKeys.delete(key);
    const sess = getActiveSession();
    if (sess.currentUrl === key) {
      sess.cachedHtml = html;
      sess.cachedTrusted = trusted;
      sess.cachedIsOfflineError = false;
      sess.title = title;
    }
  };

  const updateNavButtons = (): void => {
    const sess = getActiveSession();
    const canBack = sess.historyIndex > 0 || Boolean(sess.nativeCanBack);
    const canFwd = sess.historyIndex < sess.historyStack.length - 1 || Boolean(sess.nativeCanForward);
    if (backBtn) {
      backBtn.style.color = canBack ? '#000000' : '#a0a0a0';
      backBtn.style.cursor = canBack ? 'pointer' : 'default';
    }
    if (fwdBtn) {
      fwdBtn.style.color = canFwd ? '#000000' : '#a0a0a0';
      fwdBtn.style.cursor = canFwd ? 'pointer' : 'default';
    }
    if (cookiesBtn) cookiesBtn.textContent = `Jar: ${sess.cookieCount ?? 0}`;
  };

  const updateWindowTitle = (pageTitle: string): void => {
    const titleEl =
      winEl.querySelector('.window-title > span:last-child') || winEl.querySelector('.window-title > span');
    const fullTitle = pageTitle ? `${pageTitle} - CosmoBrowse` : 'CosmoBrowse';
    if (titleEl && titleEl.textContent !== fullTitle) {
      titleEl.textContent = fullTitle;
    }
    const winTitleContainer = winEl.querySelector('.window-title');
    if (winTitleContainer && !titleEl) {
      winTitleContainer.innerHTML = `<div class="window-title-icon" style="width:16px;height:16px;display:flex;align-items:center;justify-content:center;">${SVG_ICONS.browser}</div><span>${escapeBrowserHtml(fullTitle)}</span>`;
    }
    const tbTitle = document.querySelector('#tb-app-browser span:last-child');
    const tbLabel = fullTitle.length > 18 ? `${fullTitle.slice(0, 17).trimEnd()}\u2026` : fullTitle;
    if (tbTitle && tbTitle.textContent !== tbLabel) {
      tbTitle.textContent = tbLabel;
    }
  };

  const updateActiveTabTitleDom = (targetUrl: string, explicitTitle?: string): void => {
    const activeSess = getActiveSession();
    const rawTabTitle = deriveBrowserTabTitle(targetUrl, explicitTitle);
    const shortLabel = formatShortTabLabel(rawTabTitle);
    activeSess.title = explicitTitle || rawTabTitle;
    winEl.querySelectorAll('.b-tab').forEach(tabEl => {
      const tab = tabEl as HTMLElement;
      if (tab.getAttribute('data-tab-id') !== activeTabId) return;
      tab.setAttribute('data-url', targetUrl);
      tab.title = rawTabTitle;
      const titleSpan = tab.querySelector('.b-tab-title');
      if (titleSpan && titleSpan.textContent !== shortLabel) {
        titleSpan.textContent = shortLabel;
      }
    });
  };

  const startProgress = (): void => {
    if (statusText && statusText.textContent !== 'Opening page...') {
      statusText.textContent = 'Opening page...';
    }
    if (progressBar) progressBar.style.display = 'block';
    if (progressInner) progressInner.style.width = '55%';
  };

  const finishProgress = (title: string = 'Done'): void => {
    if (progressInner) progressInner.style.width = '100%';
    if (progressBar && progressBar.style.display !== 'none') progressBar.style.display = 'none';
    if (statusText && statusText.textContent !== title) statusText.textContent = title;
    updateActiveTabTitleDom(currentNavUrl, title);
    updateWindowTitle(title);
  };

  const { toggleFindBar, clearFindHighlights, handleUnfocusedFindKey } = bindBrowserFindBar(
    body,
    viewSurface
  );
  const nativeLayoutSync = bindNativeBrowserHostCallbacks({
    winEl, viewSurface, omnibox, statusText, cookiesBtn,
    getActiveTabId: () => activeTabId,
    getSessionById: tid => tabSessions.get(tid),
    onSyncActiveTab: (u, t) => { currentNavUrl = u; syncActiveTabAndBookmarks(u, t); },
    onSetSecurityBadge: setSecurityBadge,
    onStartProgress: startProgress,
    onFinishProgress: finishProgress,
    onOfflineError: (u, d) => renderOfflineSurface(u, d, 'Cannot find server'),
    onUpdateNavButtons: updateNavButtons,
    isOmniboxFocused: () => omniboxCtrl.isOmniboxFocused(),
    onClearOmniboxFocus: () => omniboxCtrl.clearOmniboxFocus(),
  });

  const setPageContent = (
    html: string,
    allowTrustedScripts: boolean = false,
    isBuiltinErrorSurface: boolean = false,
    extraScopedStyleTag: string = ''
  ): void => {
    if (!viewSurface) return;
    disposeOfflineGame();
    clearFindHighlights();
    const preparedHtml =
      allowTrustedScripts || isBuiltinErrorSurface
        ? html
        : sanitizeUntrustedBrowserHtml(html, currentNavUrl);
    const cacheSig = extraScopedStyleTag ? `${extraScopedStyleTag.length}:${preparedHtml}` : preparedHtml;
    if (
      cacheSig === lastRenderedContent &&
      allowTrustedScripts === lastRenderedTrusted &&
      !isBuiltinErrorSurface &&
      preparedHtml.length > 0
    ) {
      viewSurface.scrollTop = 0;
      zoomCtrl.syncActiveTabZoom(false);
      return;
    }
    lastRenderedContent = cacheSig;
    lastRenderedTrusted = allowTrustedScripts;
    const rootMeta = isBuiltinErrorSurface || allowTrustedScripts ? { classes: [], dir: '' } : extractSafeHtmlRootMeta(preparedHtml);
    viewSurface.className = rootMeta.classes.length > 0 ? `browser-viewport ${rootMeta.classes.join(' ')}` : 'browser-viewport';
    if (viewSurface.style && typeof viewSurface.style.setProperty === 'function') {
      viewSurface.style.setProperty('--hros-page-rem', '16px');
    }
    if (typeof viewSurface.setAttribute === 'function' && typeof viewSurface.removeAttribute === 'function') {
      if (rootMeta.dir) viewSurface.setAttribute('dir', rootMeta.dir);
      else viewSurface.removeAttribute('dir');
    }
    const scopedHtml = normalizeBrowserPageDomHtml(preparedHtml, rootMeta.classes);
    viewSurface.innerHTML = extraScopedStyleTag ? `${extraScopedStyleTag}${scopedHtml}` : scopedHtml;
    viewSurface.scrollTop = 0;
    applySolidSurface(viewSurface, '#ffffff');
    zoomCtrl.syncActiveTabZoom(false);
    if (allowTrustedScripts) {
      executeScripts(viewSurface);
    }
    if (isBuiltinErrorSurface) {
      activeOfflineGameCleanup = bindOfflineRoverGame(viewSurface);
    } else {
      bindRenderedPageFallbacks(viewSurface);
    }
  };

  const renderOfflineSurface = (targetUrl: string, detail: string, statusTitle: string): void => {
    const errHtml = renderNetworkErrorHtml(targetUrl, detail);
    const sess = getActiveSession();
    sess.isNativeView = false;
    nativeLayoutSync.hideNow();
    if (sess.currentUrl === targetUrl) {
      sess.cachedHtml = errHtml;
      sess.cachedTrusted = false;
      sess.cachedIsOfflineError = true;
      sess.title = statusTitle;
    }
    setPageContent(errHtml, false, true);
    setSecurityBadge('offline');
    finishProgress(statusTitle);
  };

  const syncActiveTabAndBookmarks = (targetUrl: string, titleHint?: string): void => {
    const activeSess = getActiveSession();
    activeSess.currentUrl = targetUrl;
    if (omnibox && omnibox.value !== targetUrl) omnibox.value = targetUrl;
    updateStarIcon(targetUrl);
    body.querySelectorAll('.bm-pill').forEach(pill => {
      const pUrl = pill.getAttribute('data-url') || pill.getAttribute('href');
      pill.classList.toggle('active', Boolean(pUrl && targetUrl.includes(pUrl)));
    });
    updateActiveTabTitleDom(targetUrl, titleHint);
    winEl.querySelectorAll('.b-tab').forEach(tabEl => {
      const tab = tabEl as HTMLElement;
      const isMatch = (tab.getAttribute('data-tab-id') || '') === activeTabId;
      if (tab.classList.contains('active') === isMatch) return;
      tab.classList.toggle('active', isMatch);
      tab.style.cssText = isMatch
        ? 'background:#ffffff;background-color:#ffffff;color:#000000;border:1px solid #7f9db9;border-top:2px solid #e68a00;border-bottom:none;font-weight:bold;padding:2px 8px;height:21px;max-height:24px;min-width:0;overflow:hidden;white-space:nowrap;box-sizing:border-box;display:flex;align-items:center;gap:5px;font-size:11px;cursor:pointer;'
        : 'background:#ece9d8;background-color:#ece9d8;color:#333333;border:1px solid #919b9c;border-bottom:none;font-weight:normal;padding:2px 8px;height:20px;max-height:24px;min-width:0;overflow:hidden;white-space:nowrap;box-sizing:border-box;display:flex;align-items:center;gap:5px;font-size:11px;cursor:pointer;';
      solidifyDomSurfaces(tab);
    });
    updateNavButtons();
  };

  const switchToTab = (nextTabId: string): void => {
    if (!tabSessions.has(nextTabId)) return;
    if (viewSurface && activeTabId !== nextTabId) {
      getActiveSession().scrollTop = viewSurface.scrollTop;
    }
    activeTabId = nextTabId;
    const nextSess = getActiveSession();
    currentNavUrl = nextSess.currentUrl;
    if (nextSess.pendingNativeError) {
      const errDetail = nextSess.pendingNativeError;
      nextSess.pendingNativeError = undefined;
      syncActiveTabAndBookmarks(nextSess.currentUrl, 'Cannot find server');
      renderOfflineSurface(nextSess.currentUrl, errDetail, 'Cannot find server');
      return;
    }
    if (nextSess.isNativeView) {
      syncActiveTabAndBookmarks(nextSess.currentUrl, nextSess.title);
      setSecurityBadge(securityModeForUrl(nextSess.currentUrl));
      nativeLayoutSync.syncNow(true);
      zoomCtrl.syncActiveTabZoom(true);
      finishProgress(nextSess.title);
      return;
    }
    nativeLayoutSync.hideNow();
    if (nextSess.cachedHtml) {
      syncActiveTabAndBookmarks(nextSess.currentUrl, nextSess.title);
      lastRenderedContent = '';
      setPageContent(
        nextSess.cachedHtml,
        Boolean(nextSess.cachedTrusted),
        Boolean(nextSess.cachedIsOfflineError)
      );
      setSecurityBadge(
        nextSess.cachedIsOfflineError ? 'offline' : securityModeForUrl(nextSess.currentUrl)
      );
      if (viewSurface) viewSurface.scrollTop = nextSess.scrollTop;
      finishProgress(nextSess.title);
    } else {
      navigateTo(nextSess.currentUrl, false);
    }
  };

  const isHostHttpBrowser = (): boolean =>
    typeof window !== 'undefined' &&
    typeof window.location?.protocol === 'string' &&
    window.location.protocol.startsWith('http') &&
    window.location.hostname !== '10.0.2.15';

  const navigateTo = (url: string, pushHistory: boolean = true): void => {
    if (!url || hasDangerousSchemePrefix(url)) return;
    let targetUrl = url.trim();
    if (/^(?:javascript|vbscript):/i.test(targetUrl)) return;
    const rawIsPrivileged = isPrivilegedHostApiUrl(targetUrl, currentNavUrl);
    if (
      targetUrl.startsWith('http://') ||
      targetUrl.startsWith('https://') ||
      targetUrl.startsWith('about:') ||
      targetUrl.startsWith('file://')
    ) {
      // Canonical URL
    } else if (targetUrl.startsWith('//')) {
      targetUrl = `https:${targetUrl}`;
    } else if (rawIsPrivileged && targetUrl.startsWith('/')) {
      targetUrl = `${BROWSER_URLS.GATEWAY_BASE.replace(/\/$/, '')}${targetUrl}`;
    } else if (targetUrl.startsWith('/mnt/exfat/')) {
      targetUrl = `file://${targetUrl}`;
    } else if (/^(?:10\.0\.2\.2|127\.0\.0\.1|localhost)(?::\d+)?(?:\/|$)/i.test(targetUrl)) {
      targetUrl = `http://${targetUrl}`;
    } else if (targetUrl.includes('.') && !targetUrl.includes(' ')) {
      targetUrl = `https://${targetUrl}`;
    } else {
      cancelPendingFetch();
      ++navGeneration;
      currentNavUrl = targetUrl;
      getActiveSession().currentUrl = targetUrl;
      syncActiveTabAndBookmarks(targetUrl, 'Address Error');
      renderOfflineSurface(targetUrl, `Unable to resolve host or address: ${targetUrl}`, 'Address Error');
      return;
    }

    if (rawIsPrivileged || isPrivilegedHostApiUrl(targetUrl, currentNavUrl)) {
      cancelPendingFetch();
      ++navGeneration;
      currentNavUrl = targetUrl;
      getActiveSession().currentUrl = targetUrl;
      syncActiveTabAndBookmarks(targetUrl, 'Access Blocked');
      renderOfflineSurface(targetUrl, 'Blocked privileged host API endpoint in CosmoBrowse', 'Access Blocked');
      return;
    }

    if (inFlightNavUrl !== null && isJitSuiteNavigationUrl(inFlightNavUrl) && isJitSuiteNavigationUrl(targetUrl)) {
      return;
    }
    cancelPendingFetch();
    const myNavGen = ++navGeneration;
    currentNavUrl = targetUrl;
    const sess = getActiveSession();
    sess.currentUrl = targetUrl;
    sess.pendingNativeError = undefined;
    if (pushHistory) {
      if (sess.historyIndex < sess.historyStack.length - 1) {
        sess.historyStack.splice(sess.historyIndex + 1);
      }
      if (sess.historyStack[sess.historyStack.length - 1] !== targetUrl) {
        sess.historyStack.push(targetUrl);
      }
      sess.historyIndex = sess.historyStack.length - 1;
    }

    if (targetUrl === BROWSER_URLS.DEFAULT_HOME || targetUrl === BROWSER_URLS.MEDIA_HUB) {
      sess.isNativeView = false;
      nativeLayoutSync.hideNow();
      const isMedia = targetUrl === BROWSER_URLS.MEDIA_HUB;
      const pageTitle = isMedia ? 'Media Hub' : 'Start Page';
      const builtinHtml = isMedia
        ? renderCosmoMediaHubHtml()
        : renderCosmoStartPageHtml(loadPersistedBookmarks());
      sess.title = pageTitle;
      sess.cachedHtml = builtinHtml;
      sess.cachedTrusted = false;
      sess.cachedIsOfflineError = false;
      setSecurityBadge('local');
      syncActiveTabAndBookmarks(targetUrl, pageTitle);
      if (viewSurface) {
        viewSurface.innerHTML = builtinHtml;
        viewSurface.scrollTop = 0;
        bindCosmoBuiltinPage(viewSurface, targetUrl, u => navigateTo(u));
      }
      zoomCtrl.syncActiveTabZoom(false);
      finishProgress(pageTitle);
      return;
    }

    if (shouldRouteUrlToNativeWebView(targetUrl, TRUSTED_BUILTIN_LOCAL_TEST_URL_RE)) {
      disposeOfflineGame();
      clearFindHighlights();
      sess.isNativeView = true;
      sess.cachedIsOfflineError = false;
      if (viewSurface) {
        viewSurface.innerHTML = '';
        applySolidSurface(viewSurface, '#ffffff');
      }
      syncActiveTabAndBookmarks(targetUrl, deriveBrowserTabTitle(targetUrl));
      setSecurityBadge(securityModeForUrl(targetUrl));
      startProgress();
      nativeLayoutSync.syncNow(true);
      sendNativeBrowserNavigate(activeTabId, targetUrl);
      zoomCtrl.syncActiveTabZoom(true);
      return;
    }
    sess.isNativeView = false;
    nativeLayoutSync.hideNow();

    const cachedEntry = pageCache.get(targetUrl);
    syncActiveTabAndBookmarks(targetUrl, cachedEntry?.title);
    if (cachedEntry) {
      setPageContent(cachedEntry.html, trustedPageKeys.has(targetUrl), false);
      setSecurityBadge(securityModeForUrl(targetUrl));
      finishProgress(cachedEntry.title);
      return;
    }
    startProgress();

    const liveGateway = typeof hasLiveKernelGateway === 'function' ? hasLiveKernelGateway() : true;

    if (targetUrl.startsWith('http://') || targetUrl.startsWith('https://')) {
      inFlightNavUrl = targetUrl;
      const handleFetchError = (err: unknown): void => {
        if (myNavGen !== navGeneration) return;
        inFlightNavUrl = null;
        console.warn(`[CosmoBrowse] Fetch failed for ${targetUrl}:`, err);
        syncActiveTabAndBookmarks(targetUrl);
        const errMsg = err instanceof Error ? err.message : '';
        renderOfflineSurface(targetUrl, errMsg || 'Connection refused', 'Cannot find server');
      };

      const staticBundledUrl = resolveStaticBundledTestPageUrl(targetUrl);
      if (!liveGateway && isGatewayLocalHostUrl(targetUrl) && !staticBundledUrl) {
        handleFetchError(new Error('Page only available when connected to a live HR-OS kernel gateway'));
        return;
      }

      const hostBrowser = isHostHttpBrowser();
      const hostOrigin = hostBrowser ? window.location.origin : 'http://127.0.0.1:18080';
      const isGatewayUrl = targetUrl.includes('10.0.2.2:18080');
      const localHostUrl = isGatewayUrl ? targetUrl.replace('http://10.0.2.2:18080', 'http://127.0.0.1:18080') : '';
      const hostOriginUrl = isGatewayUrl ? targetUrl.replace('http://10.0.2.2:18080', hostOrigin) : '';
      const fetchUrls = !liveGateway && staticBundledUrl
        ? [staticBundledUrl]
        : hostBrowser && isGatewayUrl
          ? (staticBundledUrl && hostOrigin !== 'http://127.0.0.1:18080' && hostOrigin !== 'http://localhost:18080'
              ? [staticBundledUrl, hostOriginUrl, localHostUrl]
              : [hostOriginUrl, ...(staticBundledUrl ? [staticBundledUrl] : []), ...(hostOriginUrl !== localHostUrl ? [localHostUrl] : [])])
          : isGatewayUrl ? [targetUrl, localHostUrl] : [targetUrl];

      if (fetchUrls.some(u => isPrivilegedHostApiUrl(u, currentNavUrl))) {
        handleFetchError(new Error('Blocked privileged host API endpoint in CosmoBrowse'));
        return;
      }

      let fetched = false;
      let fallbackShown = false;
      activeFetchTimeout = setTimeout(() => {
        if (myNavGen !== navGeneration) return;
        if (!fetched && !fallbackShown) {
          fallbackShown = true;
          handleFetchError(new Error('Network connection timed out'));
        }
      }, 90000);

      const tryFetch = (index: number): void => {
        if (myNavGen !== navGeneration) return;
        if (index >= fetchUrls.length) {
          if (!fetched && !fallbackShown) {
            fallbackShown = true;
            cancelPendingFetch();
            handleFetchError(new Error('Network connection failed across all endpoints'));
          }
          return;
        }
        const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
        activeAbortController = controller;
        const abortTimer = controller ? setTimeout(() => controller.abort(), 60000) : null;

        let resolvedNavUrl = targetUrl;
        fetch(fetchUrls[index], controller ? { signal: controller.signal } : undefined)
          .then(res => {
            if (abortTimer) clearTimeout(abortTimer);
            const hdrFinal = (res.headers?.get?.('X-HROS-Final-URL') || '').trim();
            const candidateFinal = hdrFinal || (typeof res.url === 'string' ? res.url.trim() : '');
            if (candidateFinal && isPrivilegedHostApiUrl(candidateFinal, targetUrl)) {
              throw new Error('Blocked redirect to privileged host API endpoint');
            }
            if (hdrFinal && /^https?:\/\//i.test(hdrFinal) && !(targetUrl.startsWith('https://') && hdrFinal.startsWith('http://'))) {
              resolvedNavUrl = hdrFinal;
            }
            if (!res.ok) {
              const errHdr = (res.headers?.get?.('X-HROS-Error') || '').trim();
              throw new Error(errHdr ? `${errHdr} (HTTP ${res.status})` : `HTTP ${res.status} ${res.statusText}`);
            }
            return res.text();
          })
          .then(html => {
            if (fetched || myNavGen !== navGeneration) return;
            fetched = true;
            cancelPendingFetch();
            const effectiveUrl = resolvedNavUrl;
            currentNavUrl = effectiveUrl;
            const rawExtractedTitle = extractHtmlTitle(html);
            const simpleName = deriveBrowserTabTitle(effectiveUrl, rawExtractedTitle);
            const isTrustedBuiltinLocalTestUrl = TRUSTED_BUILTIN_LOCAL_TEST_URL_RE.test(effectiveUrl);
            const commitLoadedPage = (extStyleTag: string): void => {
              if (myNavGen !== navGeneration) return;
              const htmlToCache = extStyleTag ? `${extStyleTag}${html}` : html;
              cachePage(effectiveUrl, htmlToCache, simpleName, isTrustedBuiltinLocalTestUrl);
              if (effectiveUrl !== targetUrl) cachePage(targetUrl, htmlToCache, simpleName, isTrustedBuiltinLocalTestUrl);
              syncActiveTabAndBookmarks(effectiveUrl, simpleName);
              setPageContent(html, isTrustedBuiltinLocalTestUrl, false, extStyleTag);
              setSecurityBadge(securityModeForUrl(effectiveUrl));
              finishProgress(simpleName);
            };
            if (!isTrustedBuiltinLocalTestUrl && /^https?:\/\//i.test(effectiveUrl) && /<link\b[^>]*stylesheet/i.test(html)) {
              void fetchScopedExternalStylesHtml(html, effectiveUrl)
                .then(commitLoadedPage)
                .catch(cssErr => {
                  console.warn('[CosmoBrowse] External CSS pipeline fallback:', cssErr);
                  commitLoadedPage('');
                });
            } else {
              commitLoadedPage('');
            }
          })
          .catch(err => {
            if (abortTimer) clearTimeout(abortTimer);
            if (myNavGen !== navGeneration) return;
            if (index + 1 < fetchUrls.length) tryFetch(index + 1);
            else if (!fetched && !fallbackShown) {
              const localHtmlMatch = GATEWAY_EXFAT_HTML_RE.exec(targetUrl);
              if (localHtmlMatch) {
                const exfatPath = `/mnt/exfat/${localHtmlMatch[1]}`;
                void readKernelExfatTextAsync(exfatPath).then(kernHtml => {
                  if (myNavGen !== navGeneration || fetched || fallbackShown) return;
                  if (kernHtml !== null && kernHtml.length > 0) {
                    fetched = true;
                    cancelPendingFetch();
                    const sName = deriveBrowserTabTitle(targetUrl, extractHtmlTitle(kernHtml));
                    const trustedLocal = TRUSTED_BUILTIN_LOCAL_TEST_URL_RE.test(targetUrl);
                    cachePage(targetUrl, kernHtml, sName, trustedLocal);
                    syncActiveTabAndBookmarks(targetUrl, sName);
                    setPageContent(kernHtml, trustedLocal, false);
                    setSecurityBadge('local');
                    finishProgress(sName);
                  } else {
                    fallbackShown = true;
                    cancelPendingFetch();
                    handleFetchError(err);
                  }
                });
                return;
              }
              fallbackShown = true;
              cancelPendingFetch();
              handleFetchError(err);
            }
          });
      };
      tryFetch(0);
    } else if (targetUrl.startsWith('file://')) {
      setSecurityBadge('local');
      const filePath = targetUrl.replace(/^file:\/\//, '');
      const normalizedPath = filePath.startsWith('/') ? filePath : `/${filePath}`;
      try {
        const readRes = HR_HOST_SDK.fs.readFile(normalizedPath);
        const localDoc = typeof readRes === 'string' ? readRes : EXFAT_SERVICE.readFile(normalizedPath);
        const renderLocalFileHtml = (content: string): void => {
          const resolvedTitle = deriveBrowserTabTitle(targetUrl, extractHtmlTitle(content));
          cachePage(targetUrl, content, resolvedTitle, false);
          syncActiveTabAndBookmarks(targetUrl, resolvedTitle);
          setPageContent(content, false);
          finishProgress(resolvedTitle);
        };
        if (localDoc !== null && localDoc.length > 0) {
          renderLocalFileHtml(localDoc);
        } else if (normalizedPath.startsWith('/mnt/exfat/')) {
          const staticFileUrl = isHostHttpBrowser() ? resolveStaticBundledTestPageUrl(targetUrl) : null;
          void readKernelExfatTextAsync(normalizedPath).then(kernDoc => {
            if (myNavGen !== navGeneration) return;
            if (kernDoc !== null && kernDoc.length > 0) {
              renderLocalFileHtml(kernDoc);
            } else if (localDoc !== null && localDoc.length > 0) {
              renderLocalFileHtml(localDoc);
            } else if (staticFileUrl) {
              void fetch(staticFileUrl).then(r => (r.ok ? r.text() : Promise.reject(new Error(`HTTP ${r.status}`)))).then(
                h => { if (myNavGen === navGeneration) renderLocalFileHtml(h); },
                e => { console.warn('[CosmoBrowse] Static test_page fetch failed:', e); if (myNavGen === navGeneration) renderOfflineSurface(targetUrl, `File not found on local disk: ${normalizedPath}`, 'File Not Found'); }
              );
            } else {
              renderOfflineSurface(targetUrl, `File not found on local disk: ${normalizedPath}`, 'File Not Found');
            }
          });
        } else if (localDoc !== null) {
          renderLocalFileHtml(localDoc);
        } else {
          renderOfflineSurface(targetUrl, `File not found on local disk: ${normalizedPath}`, 'File Not Found');
        }
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : 'Read error';
        renderOfflineSurface(targetUrl, msg, 'File Error');
      }
    } else if (targetUrl === 'about:blank') {
      setSecurityBadge('local');
      setPageContent('', false, false);
      finishProgress('Blank');
    } else {
      renderOfflineSurface(targetUrl, `Unsupported protocol or address: ${targetUrl}`, 'Address Error');
    }
  };

  const goBack = (): void => {
    const sess = getActiveSession();
    if (sess.isNativeView && sess.nativeCanBack) {
      sendNativeBrowserBack(activeTabId);
      return;
    }
    if (sess.historyIndex > 0) {
      sess.historyIndex--;
      navigateTo(sess.historyStack[sess.historyIndex], false);
    }
  };
  const goForward = (): void => {
    const sess = getActiveSession();
    if (sess.isNativeView && sess.nativeCanForward) {
      sendNativeBrowserForward(activeTabId);
      return;
    }
    if (sess.historyIndex < sess.historyStack.length - 1) {
      sess.historyIndex++;
      navigateTo(sess.historyStack[sess.historyIndex], false);
    }
  };
  const reloadActiveTab = (): void => {
    const sess = getActiveSession();
    if (sess.isNativeView) {
      startProgress();
      sendNativeBrowserReload(activeTabId);
      zoomCtrl.syncActiveTabZoom(true);
      return;
    }
    pageCache.delete(sess.currentUrl);
    trustedPageKeys.delete(sess.currentUrl);
    if (sess.historyIndex >= 0 && sess.historyIndex < sess.historyStack.length) {
      navigateTo(sess.historyStack[sess.historyIndex], false);
    } else {
      navigateTo(sess.currentUrl, false);
    }
  };
  const stopActiveNavigation = (): void => {
    ++navGeneration;
    cancelPendingFetch();
    if (getActiveSession().isNativeView) sendNativeBrowserStop(activeTabId);
    if (progressBar) progressBar.style.display = 'none';
    if (statusText) statusText.textContent = 'Stopped';
  };

  window.__hros_browser_navigate = (u: string) => navigateTo(u);
  window.__hros_browser_reload = reloadActiveTab;
  window.__hros_browser_forward = goForward;

  const onBrowserNavEvt = (e: Event): void => {
    const ce = e as CustomEvent<{ url?: string }>;
    if (ce.detail && ce.detail.url) navigateTo(ce.detail.url);
  };
  const onBrowserBackEvt = (): void => goBack();
  const onBrowserFwdEvt = (): void => goForward();
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('hr:browser-navigate', onBrowserNavEvt);
    window.addEventListener('hr:browser-back', onBrowserBackEvt);
    window.addEventListener('hr:browser-forward', onBrowserFwdEvt);
  }

  const bindPress = (el: HTMLElement | null, action: (e: MouseEvent) => void): void => {
    if (!el) return;
    let downMs = 0;
    el.onmousedown = (e: MouseEvent) => {
      downMs = Date.now();
      action(e);
    };
    el.onclick = (e: MouseEvent) => {
      if (Date.now() - downMs < 350) return;
      action(e);
    };
  };

  const unbindViewportInteractions = bindBrowserViewportInteractions(viewSurface, {
    getCurrentUrl: () => currentNavUrl,
    reloadActiveTab,
    navigateTo: (url, pushHistory) => navigateTo(url, pushHistory ?? true),
    onRenderPostHtml: (url, html, title) => {
      const isErr = title === 'Access Blocked';
      if (!isErr) cachePage(url, html, title);
      syncActiveTabAndBookmarks(url, title);
      setPageContent(html, false, isErr);
      finishProgress(title);
    },
  });

  bindPress(backBtn, () => goBack());
  bindPress(fwdBtn, () => goForward());
  bindPress(stopBtn, () => stopActiveNavigation());
  bindPress(reloadBtn, () => reloadActiveTab());
  bindPress(homeBtn, () => navigateTo(BROWSER_URLS.DEFAULT_HOME));

  const { toggleFavoritesBar } = bindBrowserFavoritesAndHistory({
    body,
    starBtn,
    statusText,
    bindPress,
    getCurrentNavUrl: () => currentNavUrl,
    getActiveSession,
    updateStarIcon,
    navigateTo: u => navigateTo(u),
  });

  bindPress(body.querySelector('#bnav-search') as HTMLElement | null, () => toggleFindBar());
  const findWebBtn = body.querySelector('#browser-find-web') as HTMLElement | null;
  if (findWebBtn) {
    findWebBtn.onclick = () => {
      const findIn = body.querySelector('#browser-find-input') as HTMLInputElement | null;
      const q = (findIn?.value || '').trim();
      if (q) {
        if (/^(?:https?|about|file):/i.test(q) || (q.includes('.') && !q.includes(' '))) {
          navigateTo(q);
        } else {
          navigateTo(`${BROWSER_URLS.GATEWAY_BASE}test_search_results.html?q=${encodeURIComponent(q)}`);
        }
      }
    };
  }
  bindPress(body.querySelector('#bnav-favorites') as HTMLElement | null, () => toggleFavoritesBar());
  bindPress(body.querySelector('#bnav-media') as HTMLElement | null, () =>
    navigateTo(BROWSER_URLS.MEDIA_HUB)
  );

  const omniboxCtrl = createBrowserOmniboxController(omnibox, goBtn, viewSurface, bindPress, u => navigateTo(u));

  const closeTabById = (tid: string): void => {
    const allTabs = Array.from(winEl.querySelectorAll('.b-tab')) as HTMLElement[];
    if (allTabs.length <= 1) return;
    const idx = allTabs.findIndex(t => t.getAttribute('data-tab-id') === tid);
    if (idx === -1) return;
    allTabs[idx].remove();
    tabSessions.delete(tid);
    sendNativeBrowserCloseTab(tid);
    if (activeTabId === tid) {
      const neighbor = allTabs[idx - 1] || allTabs[idx + 1];
      const nextTid = neighbor?.getAttribute('data-tab-id');
      if (nextTid) switchToTab(nextTid);
    }
  };

  const bindTabElement = (tab: HTMLElement): void => {
    const tid = tab.getAttribute('data-tab-id') || `tab-${++tabSeq}`;
    tab.setAttribute('data-tab-id', tid);
    if (tab.style) {
      tab.style.maxHeight = '24px';
      tab.style.overflow = 'hidden';
      tab.style.minWidth = '0';
      tab.style.whiteSpace = 'nowrap';
      tab.style.boxSizing = 'border-box';
    }
    const titleEl = tab.querySelector('.b-tab-title') as HTMLElement | null;
    if (titleEl && titleEl.style) {
      titleEl.style.whiteSpace = 'nowrap';
      titleEl.style.overflow = 'hidden';
      titleEl.style.textOverflow = 'ellipsis';
      titleEl.style.minWidth = '0';
      titleEl.style.paddingRight = '2px';
    }
    tab.onmouseenter = () => { if (!tab.classList.contains('active')) { applySolidSurface(tab, '#f7f5ed'); tab.style.borderColor = '#7f9db9'; } };
    tab.onmouseleave = () => { if (!tab.classList.contains('active')) { applySolidSurface(tab, '#ece9d8'); tab.style.borderColor = '#919b9c'; } };
    tab.onclick = e => {
      const target = e.target as HTMLElement;
      if (target.closest('.b-tab-close')) {
        e.stopPropagation();
        closeTabById(tid);
        return;
      }
      switchToTab(tid);
    };
    const closeBtn = tab.querySelector('.b-tab-close') as HTMLElement | null;
    if (closeBtn) {
      closeBtn.onclick = e => {
        e.stopPropagation();
        closeTabById(tid);
      };
    }
  };
  winEl.querySelectorAll('.b-tab').forEach(tabEl => bindTabElement(tabEl as HTMLElement));

  const openNewBrowserTab = (
    initialTabUrl: string = BROWSER_URLS.TOOLS_PORTAL,
    label: string = 'New Tab'
  ): void => {
    if (!tabStrip) return;
    if (viewSurface) getActiveSession().scrollTop = viewSurface.scrollTop;
    const tid = `tab-${++tabSeq}`;
    const resolvedTitle = deriveBrowserTabTitle(initialTabUrl, label);
    tabSessions.set(tid, makeTabSession(tid, initialTabUrl, resolvedTitle));
    const tab = document.createElement('div');
    tab.className = 'b-tab';
    tab.setAttribute('data-tab-id', tid);
    tab.setAttribute('data-url', initialTabUrl);
    tab.style.cssText =
      'background:#ece9d8;background-color:#ece9d8;border:1px solid #919b9c;border-bottom:none;padding:2px 8px;height:20px;max-height:24px;min-width:0;overflow:hidden;white-space:nowrap;box-sizing:border-box;font-size:11px;color:#333333;display:flex;align-items:center;gap:5px;cursor:pointer;';
    tab.innerHTML = `<span class="b-tab-title" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;">${escapeBrowserHtml(formatShortTabLabel(resolvedTitle))}</span><button class="b-tab-close" style="background:none;border:none;font-size:9px;color:#666666;cursor:pointer;padding:0 1px;flex-shrink:0;">✕</button>`;
    bindTabElement(tab);
    if (addTabBtn) tabStrip.insertBefore(tab, addTabBtn);
    else tabStrip.appendChild(tab);
    activeTabId = tid;
    navigateTo(initialTabUrl, false);
  };

  if (addTabBtn && tabStrip) {
    addTabBtn.onclick = () => openNewBrowserTab(BROWSER_URLS.DEFAULT_HOME, 'Start Page');
  }

  const onWindowKeyDown = (e: KeyboardEvent): void => {
    if (e.defaultPrevented || !winEl.classList.contains('active')) return;
    const k = (e.key || '').toLowerCase();
    if (e.key === 'F5' && !e.altKey) {
      e.preventDefault();
      reloadActiveTab();
      return;
    }
    if (e.key === 'F6' && !e.altKey && !e.ctrlKey && !e.metaKey) {
      e.preventDefault();
      sendNativeBrowserFocus(false);
      omniboxCtrl.focusOmniboxSelectAll();
      return;
    }
    if (e.key === 'Escape') {
      if (handleUnfocusedFindKey(e)) return;
    }
    if (e.altKey && !e.ctrlKey && !e.metaKey) {
      if (e.key === 'ArrowLeft') {
        e.preventDefault();
        goBack();
        return;
      }
      if (e.key === 'ArrowRight') {
        e.preventDefault();
        goForward();
        return;
      }
      if (k === 's') {
        e.preventDefault();
        navigateTo('https://servo.org');
        return;
      }
      if (k === 'o') {
        e.preventDefault();
        navigateTo(BROWSER_URLS.TOOLS_PORTAL);
        return;
      }
      if (k === 'j') {
        e.preventDefault();
        if (!(inFlightNavUrl !== null && isJitSuiteNavigationUrl(inFlightNavUrl))) {
          navigateTo(JIT_BENCHMARK_SUITE_URL);
        }
        return;
      }
      if (k === 'd') {
        e.preventDefault();
        sendNativeBrowserFocus(false);
        omniboxCtrl.focusOmniboxSelectAll();
        return;
      }
    }
    if ((e.ctrlKey || e.metaKey) && !e.altKey) {
      if (zoomCtrl.handleZoomKeydown(e)) return;
      if (k === 'r') {
        e.preventDefault();
        reloadActiveTab();
        return;
      }
      if (k === 'l') {
        e.preventDefault();
        sendNativeBrowserFocus(false);
        omniboxCtrl.focusOmniboxSelectAll();
        return;
      }
      if (k === 't') {
        e.preventDefault();
        openNewBrowserTab(BROWSER_URLS.DEFAULT_HOME, 'Start Page');
        return;
      }
      if (k === 'w') {
        const openTabs = winEl.querySelectorAll('.b-tab');
        if (openTabs.length > 1) {
          e.preventDefault();
          e.stopImmediatePropagation();
          closeTabById(activeTabId);
          return;
        }
      }
      if (k === 'f') {
        e.preventDefault();
        sendNativeBrowserFocus(false);
        toggleFindBar();
        return;
      }
      if (e.key === 'Tab') {
        const allTabs = Array.from(winEl.querySelectorAll('.b-tab')) as HTMLElement[];
        if (allTabs.length > 1) {
          e.preventDefault();
          const curIdx = allTabs.findIndex(t => t.getAttribute('data-tab-id') === activeTabId);
          const nextIdx = (curIdx + (e.shiftKey ? -1 : 1) + allTabs.length) % allTabs.length;
          const nextTid = allTabs[nextIdx].getAttribute('data-tab-id');
          if (nextTid) switchToTab(nextTid);
          return;
        }
      }
    }
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    if (handleUnfocusedFindKey(e)) return;
    omniboxCtrl.handleFallbackKeydown(e);
  };
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('keydown', onWindowKeyDown);
  }

  body.querySelectorAll('.bm-pill').forEach(pill => {
    (pill as HTMLElement).onclick = e => {
      e.preventDefault();
      const url = pill.getAttribute('data-url') || pill.getAttribute('href');
      if (url) navigateTo(url);
    };
  });

  const unbindMenubarDropdown = bindBrowserMenubarDropdown({
    body,
    viewSurface,
    statusText,
    starBtn,
    getCurrentNavUrl: () => currentNavUrl,
    getActiveTabId: () => activeTabId,
    openNewBrowserTab,
    closeTabById,
    reloadActiveTab,
    toggleFindBar,
    focusOmniboxSelectAll: omniboxCtrl.focusOmniboxSelectAll,
    navigateTo: u => navigateTo(u),
    stepZoom: zoomCtrl.stepZoom,
    resetZoom: zoomCtrl.resetZoom,
    getZoomPct: zoomCtrl.getZoomPct,
  });

  WINDOW_CLOSE_HOOKS.set(winEl, () => {
    zoomCtrl.dispose();
    for (const tid of tabSessions.keys()) {
      sendNativeBrowserCloseTab(tid);
    }
    nativeLayoutSync.dispose();
    disposeOfflineGame();
    if (typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser() && typeof document !== 'undefined') {
      const activeEl = document.activeElement as HTMLElement | null;
      if (
        activeEl &&
        activeEl !== document.body &&
        (activeEl === omnibox ||
          (typeof winEl.contains === 'function' && winEl.contains(activeEl)) ||
          (typeof body.contains === 'function' && body.contains(activeEl))) &&
        typeof activeEl.blur === 'function'
      ) {
        activeEl.blur();
      }
    }
    omniboxCtrl.clearOmniboxFocus();
    stopActiveNavigation();
    clearFindHighlights();
    const findBarEl = body.querySelector('#browser-find-bar') as HTMLElement | null;
    if (findBarEl) findBarEl.style.display = 'none';
    const findInpEl = body.querySelector('#browser-find-input') as HTMLInputElement | null;
    if (findInpEl) findInpEl.value = '';
    unbindMenubarDropdown();
    omniboxCtrl.unbindOmnibox();
    unbindViewportInteractions();
    if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      window.removeEventListener('keydown', onWindowKeyDown);
      window.removeEventListener('hr:browser-navigate', onBrowserNavEvt);
      window.removeEventListener('hr:browser-back', onBrowserBackEvt);
      window.removeEventListener('hr:browser-forward', onBrowserFwdEvt);
    }
    BOUND_DOM_ELEMENTS.delete(winEl);
  });

  const initialUrl = omnibox?.value || BROWSER_URLS.DEFAULT_HOME;
  navigateTo(initialUrl, true);
}

export const BrowserApp: AppDefinition = {
  id: AppId.Browser,
  name: 'Web Browser',
  subtitle: 'CosmoBrowse WebEngine',
  category: 'Internet',
  binaryPath: '/bin/cosmobrowse.elf',
  iconSvg: SVG_ICONS.cosmoGlobe,
  windowIconSvg: SVG_ICONS.browser,
  iconBg: '#0284c7',
  iconGlow: '#888888',
  defaultWidth: 712,
  defaultHeight: 546,
  startMenuSlot: StartMenuSlot.PinnedLeft,
  startMenuLabel: 'CosmoBrowse',
  startMenuSublabel: 'Web Browser',
  startMenuBold: true,
  desktopShortcut: true,
  desktopShortcutLabel: 'CosmoBrowse',
  desktopIconBadgeHtml: `<div class="app-icon-wrapper" style="background: #0284c7; border: 2px solid #bae6fd; border-radius: 16px;"><span style="color:#ffffff;font-family:'DejaVu Sans',sans-serif;font-size:11px;font-weight:bold;line-height:1;">CB</span><span style="display:none;">${SVG_ICONS.browser}</span></div>`,
  cliAliases: ['browser', 'cosmobrowse', 'cosmobrowse.elf', 'web'],
  fileExtensions: ['html', 'htm'],
  hotkeys: ['F2', 'f2', '2', 'Digit2', 'Numpad2'],
  ctrlAltShortcut: 'b',
  renderStaticHtml: () => renderBrowserContainerHtml(),
  bindControls: (winEl: HTMLElement) => bindBrowserControls(winEl),
  launch: (wm, args?: string[]) => {
    wm.openWindow({
      id: AppId.Browser,
      appId: AppId.Browser,
      binaryPath: '/bin/cosmobrowse.elf',
      title: 'CosmoBrowse',
      iconSvg: SVG_ICONS.browser,
      iconBg: 'transparent',
      width: 712,
      height: 546,
      x: 82,
      y: 8,
      contentRenderer: (body: HTMLElement, winState: WindowState) => {
        applySolidSurface(body, '#ffffff');
        body.style.border = '1px solid #7f9db9';
        body.style.boxSizing = 'border-box';
        if (!body.querySelector('.browser-app-container')) {
          body.innerHTML = renderBrowserContainerHtml();
        }
        bindBrowserControls(winState.element);
      },
    });
    if (args && args.length > 0 && args[0]) {
      const targetUrl = args[0].startsWith('/') ? `file://${args[0]}` : args[0];
      setTimeout(() => {
        window.dispatchEvent(new CustomEvent('hr:browser-navigate', { detail: { url: targetUrl } }));
      }, 40);
    }
  },
};
