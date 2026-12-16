/**
 * CosmoBrowse — Menu Bar Dropdown & Servo Omnibox Key Controller
 * ==============================================================
 * Modularized menu bar dropdown actions and Servo virtual omnibox editing
 * controller for CosmoBrowse.
 */

import { BROWSER_URLS } from '../core/types';
import { ClipboardManager } from '../core/clipboard';
import { applySolidSurface, isStandardRgbBrowser } from '../core/surface';
import { EXFAT_SERVICE } from '../core/exfat_service';
import {
  deriveBrowserTabTitle,
  escapeBrowserHtml,
  loadPersistedBookmarks,
  togglePersistedBookmark,
} from './browser_chrome';
import { renderFavoritesBarHtml } from './browser_startpage';
import { DEFAULT_ZOOM_PCT, formatZoomPct } from './browser_zoom';

export interface BrowserOmniboxController {
  focusOmniboxSelectAll: () => void;
  clearOmniboxFocus: () => void;
  isOmniboxFocused: () => boolean;
  handleFallbackKeydown: (e: KeyboardEvent) => void;
  unbindOmnibox: () => void;
}

export function createBrowserOmniboxController(
  omnibox: HTMLInputElement | null,
  goBtn: HTMLElement | null,
  viewSurface: HTMLElement | null,
  bindPress: (el: HTMLElement | null, action: (e: MouseEvent) => void) => void,
  navigateTo: (url: string) => void
): BrowserOmniboxController {
  let servoOmniboxFocused = false;
  let omniboxReplaceOnType = false;
  let omniboxCursorPos = (omnibox?.value || '').length;

  const focusOmniboxSelectAll = (): void => {
    if (!omnibox) return;
    servoOmniboxFocused = true;
    omniboxReplaceOnType = true;
    omniboxCursorPos = (omnibox.value || '').length;
    if (typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser()) {
      if (typeof omnibox.focus === 'function') omnibox.focus();
      if (typeof omnibox.select === 'function') omnibox.select();
    }
  };

  const clearOmniboxFocus = (): void => {
    servoOmniboxFocused = false;
    omniboxReplaceOnType = false;
  };

  if (goBtn && omnibox) {
    bindPress(goBtn, () => {
      clearOmniboxFocus();
      navigateTo(omnibox.value);
    });
  }
  if (omnibox) {
    omnibox.onclick = () => {
      if (!servoOmniboxFocused) {
        focusOmniboxSelectAll();
      } else {
        omniboxReplaceOnType = false;
        omniboxCursorPos =
          typeof omnibox.selectionStart === 'number' ? omnibox.selectionStart : (omnibox.value || '').length;
      }
    };
    omnibox.onkeydown = e => {
      if (e.key === 'Enter') {
        clearOmniboxFocus();
        navigateTo(omnibox.value);
      }
    };
  }
  const onSurfaceMouseDown = (): void => clearOmniboxFocus();
  if (viewSurface && typeof viewSurface.addEventListener === 'function') {
    viewSurface.addEventListener('mousedown', onSurfaceMouseDown);
  }

  const handleFallbackKeydown = (e: KeyboardEvent): void => {
    if (!servoOmniboxFocused || !omnibox) return;
    const targetTag = (e.target as HTMLElement)?.tagName;
    if (e.target === omnibox || targetTag === 'INPUT' || targetTag === 'TEXTAREA') return;
    const curVal = omnibox.value || '';
    omniboxCursorPos = Math.max(0, Math.min(curVal.length, omniboxCursorPos));
    if (e.ctrlKey && !e.altKey && !e.metaKey) {
      const lower = (e.key || '').toLowerCase();
      if (lower === 'a') {
        e.preventDefault();
        omniboxReplaceOnType = true;
        omniboxCursorPos = curVal.length;
        return;
      }
      if (lower === 'c') {
        e.preventDefault();
        if (curVal) ClipboardManager.setText(curVal);
        return;
      }
      if (lower === 'x') {
        e.preventDefault();
        if (curVal) ClipboardManager.setText(curVal);
        omnibox.value = '';
        omniboxCursorPos = 0;
        omniboxReplaceOnType = false;
        return;
      }
      if (lower === 'v') {
        e.preventDefault();
        const clip = ClipboardManager.getText();
        if (clip) {
          if (omniboxReplaceOnType) {
            omnibox.value = clip;
            omniboxCursorPos = clip.length;
            omniboxReplaceOnType = false;
          } else {
            omnibox.value = curVal.slice(0, omniboxCursorPos) + clip + curVal.slice(omniboxCursorPos);
            omniboxCursorPos += clip.length;
          }
        }
        return;
      }
      return;
    }
    if (e.altKey || e.metaKey) {
      return;
    }
    if (e.key === 'Enter') {
      e.preventDefault();
      clearOmniboxFocus();
      navigateTo(omnibox.value);
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      omniboxReplaceOnType = false;
      omniboxCursorPos = Math.max(0, omniboxCursorPos - 1);
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      omniboxReplaceOnType = false;
      omniboxCursorPos = Math.min(curVal.length, omniboxCursorPos + 1);
    } else if (e.key === 'Home') {
      e.preventDefault();
      omniboxReplaceOnType = false;
      omniboxCursorPos = 0;
    } else if (e.key === 'End') {
      e.preventDefault();
      omniboxReplaceOnType = false;
      omniboxCursorPos = curVal.length;
    } else if (e.key === 'Backspace') {
      e.preventDefault();
      if (omniboxReplaceOnType) {
        omnibox.value = '';
        omniboxCursorPos = 0;
        omniboxReplaceOnType = false;
      } else if (omniboxCursorPos > 0) {
        omnibox.value = curVal.slice(0, omniboxCursorPos - 1) + curVal.slice(omniboxCursorPos);
        omniboxCursorPos--;
      }
    } else if (e.key === 'Delete') {
      e.preventDefault();
      if (omniboxReplaceOnType) {
        omnibox.value = '';
        omniboxCursorPos = 0;
        omniboxReplaceOnType = false;
      } else if (omniboxCursorPos < curVal.length) {
        omnibox.value = curVal.slice(0, omniboxCursorPos) + curVal.slice(omniboxCursorPos + 1);
      }
    } else if (e.key && e.key.length === 1) {
      e.preventDefault();
      if (omniboxReplaceOnType) {
        omnibox.value = e.key;
        omniboxCursorPos = 1;
        omniboxReplaceOnType = false;
      } else {
        omnibox.value = curVal.slice(0, omniboxCursorPos) + e.key + curVal.slice(omniboxCursorPos);
        omniboxCursorPos++;
      }
    }
  };

  return {
    focusOmniboxSelectAll,
    clearOmniboxFocus,
    isOmniboxFocused: () =>
      servoOmniboxFocused || (typeof document !== 'undefined' && omnibox !== null && document.activeElement === omnibox),
    handleFallbackKeydown,
    unbindOmnibox: () => {
      if (viewSurface && typeof viewSurface.removeEventListener === 'function') {
        viewSurface.removeEventListener('mousedown', onSurfaceMouseDown);
      }
    },
  };
}

export interface BrowserMenubarContext {
  body: HTMLElement;
  viewSurface: HTMLElement | null;
  statusText: HTMLElement | null;
  starBtn: HTMLElement | null;
  getCurrentNavUrl: () => string;
  getActiveTabId: () => string;
  openNewBrowserTab: (url: string, label: string) => void;
  closeTabById: (tid: string) => void;
  reloadActiveTab: () => void;
  toggleFindBar: () => void;
  focusOmniboxSelectAll: () => void;
  navigateTo: (url: string) => void;
  stepZoom: (dir: 1 | -1) => void;
  resetZoom: () => void;
  getZoomPct: () => number;
}

export function bindBrowserMenubarDropdown(ctx: BrowserMenubarContext): () => void {
  let activeDismiss: ((ev: Event) => void) | null = null;
  let activeKeyDismiss: ((ev: KeyboardEvent) => void) | null = null;
  let pendingTimer: ReturnType<typeof setTimeout> | null = null;

  const cleanupDropdown = (): void => {
    if (pendingTimer !== null) {
      clearTimeout(pendingTimer);
      pendingTimer = null;
    }
    if (activeDismiss) {
      if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
        document.removeEventListener('mousedown', activeDismiss, true);
        document.removeEventListener('click', activeDismiss);
      }
      activeDismiss = null;
    }
    if (activeKeyDismiss) {
      if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
        document.removeEventListener('keydown', activeKeyDismiss, true);
      }
      activeKeyDismiss = null;
    }
    if (typeof document !== 'undefined' && typeof document.getElementById === 'function') {
      document.getElementById('browser-menubar-dropdown')?.remove();
    }
    activeMenuLabel = '';
    menuTriggers.forEach(tr => syncTriggerAppearance(tr, false));
  };

  let activeMenuLabel = '';
  const menuTriggers: HTMLElement[] = [];
  const syncTriggerAppearance = (trigger: HTMLElement, highlighted: boolean): void => {
    const isOpen = trigger === openTriggerEl && activeMenuLabel !== '';
    trigger.classList.toggle('menu-open', isOpen);
    if (highlighted || isOpen) {
      applySolidSurface(trigger, '#316ac5');
      trigger.style.color = '#ffffff';
    } else {
      trigger.style.backgroundImage = '';
      trigger.style.backgroundColor = 'transparent';
      trigger.style.color = '#000000';
    }
  };
  let openTriggerEl: HTMLElement | null = null;

  const openMenuForTrigger = (triggerEl: HTMLElement): void => {
    const label = (triggerEl.textContent || '').trim().toLowerCase();
    cleanupDropdown();
    activeMenuLabel = label;
    openTriggerEl = triggerEl;
    syncTriggerAppearance(triggerEl, true);
    const rect = triggerEl.getBoundingClientRect();
    const drop = document.createElement('div');
    drop.id = 'browser-menubar-dropdown';
    drop.style.cssText = `position:fixed;left:${rect.left}px;top:${rect.bottom + 1}px;min-width:176px;background-color:#ffffff;border:1px solid #7f9db9;border-right:2px solid #415c80;border-bottom:2px solid #415c80;z-index:1000001;font-family:'DejaVu Sans',sans-serif;font-size:11px;padding:2px;user-select:none;color:#000000;`;
    applySolidSurface(drop, '#ffffff');
    const curZoom = ctx.getZoomPct();
    const resetZoomText =
      curZoom === DEFAULT_ZOOM_PCT
        ? 'Reset Zoom (100%, Ctrl+0)'
        : `Reset Zoom (100%, Ctrl+0) · ${formatZoomPct(curZoom)}`;
    const toggleViewportDarkSurface = (): void => {
      if (!ctx.viewSurface) return;
      const isDark = ctx.viewSurface.getAttribute('data-dark-surface') === '1';
      ctx.viewSurface.setAttribute('data-dark-surface', isDark ? '0' : '1');
      ctx.viewSurface.style.backgroundColor = isDark ? '#ffffff' : '#0f172a';
      ctx.viewSurface.style.color = isDark ? '#202122' : '#e2e8f0';
    };
    const menuDefs: Record<string, Array<{ text: string; run: () => void }>> = {
      file: [
        { text: 'New Tab (Ctrl+T)', run: () => ctx.openNewBrowserTab(BROWSER_URLS.DEFAULT_HOME, 'Start Page') },
        { text: 'Close Active Tab (Ctrl+W)', run: () => ctx.closeTabById(ctx.getActiveTabId()) },
        { text: 'Refresh Current Page (F5)', run: ctx.reloadActiveTab },
        {
          text: 'Save Page to ExFAT...',
          run: () => {
            EXFAT_SERVICE.writeFile('/mnt/exfat/saved_page.html', ctx.viewSurface?.innerHTML || '');
            if (ctx.statusText) ctx.statusText.textContent = 'Saved page to C:\\saved_page.html';
          },
        },
      ],
      edit: [
        { text: 'Find on This Page (Ctrl+F)', run: () => ctx.toggleFindBar() },
        {
          text: 'Copy Current URL (Ctrl+C)',
          run: () => {
            const curUrl = ctx.getCurrentNavUrl();
            if (typeof window !== 'undefined') window.__hros_clipboard = curUrl;
            if (ctx.statusText) ctx.statusText.textContent = `Copied URL: ${curUrl}`;
          },
        },
        { text: 'Focus Address Bar (Ctrl+L)', run: ctx.focusOmniboxSelectAll },
      ],
      view: [
        { text: 'W3C Acid2 Standards Test', run: () => ctx.navigateTo(BROWSER_URLS.ACID2) },
        { text: 'Zoom In (Ctrl++)', run: () => ctx.stepZoom(1) },
        { text: 'Zoom Out (Ctrl+-)', run: () => ctx.stepZoom(-1) },
        { text: resetZoomText, run: () => ctx.resetZoom() },
        { text: 'Toggle Light / Dark Theme', run: toggleViewportDarkSurface },
      ],
      favorites: [
        { text: '★ Bookmark Current Page...', run: () => ctx.starBtn?.click() },
        ...loadPersistedBookmarks().map(b => ({ text: b.title, run: () => ctx.navigateTo(b.url) })),
      ],
      tools: [
        { text: 'Developer Tools Hub', run: () => ctx.navigateTo('http://10.0.2.2:18080/tools.html') },
        { text: 'Async Fetch & XHR Suite', run: () => ctx.navigateTo('http://10.0.2.2:18080/test_async_fetch.html') },
      ],
      help: [
        { text: 'HR-OS Cluster Control Center', run: () => ctx.navigateTo('http://10.0.2.2:18080/test_dashboard.html') },
        {
          text: 'About CosmoBrowse 6.0',
          run: () => {
            if (ctx.statusText) ctx.statusText.textContent = 'CosmoBrowse 6.0 — Powered by Servo WebEngine & Stylo CSS';
          },
        },
      ],
    };
    const items = menuDefs[label] || menuDefs.file;
    items.forEach(it => {
      const row = document.createElement('div');
      row.className = 'xp-menu-dropdown-row';
      row.style.cssText = 'padding:4px 12px;cursor:pointer;color:#000000;background-color:#ffffff;';
      applySolidSurface(row, '#ffffff');
      row.textContent = it.text;
      row.onmouseenter = () => {
        applySolidSurface(row, '#316ac5');
        row.style.color = '#ffffff';
      };
      row.onmouseleave = () => {
        applySolidSurface(row, '#ffffff');
        row.style.color = '#000000';
      };
      row.onclick = ev => {
        ev.stopPropagation();
        openTriggerEl = null;
        cleanupDropdown();
        it.run();
      };
      drop.appendChild(row);
    });
    document.body.appendChild(drop);
    const dismiss = (ev: Event) => {
      const tgt = ev?.target as HTMLElement | null;
      if (tgt && typeof tgt.closest === 'function') {
        if (tgt.closest('#browser-menubar-dropdown') || tgt.closest('.xp-menubar .xp-menu-item')) {
          return;
        }
      }
      openTriggerEl = null;
      cleanupDropdown();
    };
    const keyDismiss = (ke: KeyboardEvent) => {
      if (ke.key === 'Escape' || ke.key === 'Esc') {
        openTriggerEl = null;
        cleanupDropdown();
      }
    };
    activeDismiss = dismiss;
    activeKeyDismiss = keyDismiss;
    pendingTimer = setTimeout(() => {
      pendingTimer = null;
      if (activeDismiss === dismiss && typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
        document.addEventListener('mousedown', dismiss, true);
        document.addEventListener('click', dismiss);
        document.addEventListener('keydown', keyDismiss, true);
      }
    }, 0);
  };

  ctx.body.querySelectorAll(".xp-menubar .xp-menu-item, .xp-menubar span[style*='cursor']").forEach(menuItem => {
    const trigger = menuItem as HTMLElement;
    trigger.classList.add('xp-menu-item');
    menuTriggers.push(trigger);
    trigger.style.padding = '1px 5px';
    trigger.onmouseenter = () => {
      if (activeMenuLabel && openTriggerEl !== trigger) {
        openMenuForTrigger(trigger);
      } else {
        syncTriggerAppearance(trigger, true);
      }
    };
    trigger.onmouseleave = () => {
      syncTriggerAppearance(trigger, false);
    };
    trigger.onclick = e => {
      e.stopPropagation();
      const label = (trigger.textContent || '').trim().toLowerCase();
      if (activeMenuLabel === label && openTriggerEl === trigger) {
        openTriggerEl = null;
        cleanupDropdown();
        syncTriggerAppearance(trigger, true);
        return;
      }
      openMenuForTrigger(trigger);
    };
  });

  return cleanupDropdown;
}

export interface BrowserFavoritesAndHistoryDeps {
  readonly body: HTMLElement;
  readonly starBtn: HTMLElement | null;
  readonly statusText: HTMLElement | null;
  readonly bindPress: (el: HTMLElement | null, action: (e: MouseEvent) => void) => void;
  readonly getCurrentNavUrl: () => string;
  readonly getActiveSession: () => { currentUrl: string; title: string; historyStack: string[] };
  readonly updateStarIcon: (url: string) => void;
  readonly navigateTo: (url: string) => void;
}

export function bindBrowserFavoritesAndHistory(deps: BrowserFavoritesAndHistoryDeps): {
  toggleFavoritesBar: () => void;
} {
  const favoritesBar = deps.body.querySelector('#browser-favorites-bar') as HTMLElement | null;
  const renderFavoritesBar = (): void => {
    if (!favoritesBar) return;
    favoritesBar.innerHTML = renderFavoritesBarHtml(loadPersistedBookmarks(), deps.getCurrentNavUrl());
    applySolidSurface(favoritesBar, '#eef4fc');
    const pinBtn = favoritesBar.querySelector('#fav-bar-pin') as HTMLElement | null;
    if (pinBtn) {
      pinBtn.onmouseenter = () => { applySolidSurface(pinBtn, '#dbeafe'); pinBtn.style.borderColor = '#316ac5'; };
      pinBtn.onmouseleave = () => { applySolidSurface(pinBtn, '#ece9d8'); pinBtn.style.borderColor = '#7f9db9'; };
      pinBtn.onclick = () => {
        const sess = deps.getActiveSession();
        const res = togglePersistedBookmark(sess.currentUrl, sess.title);
        deps.updateStarIcon(sess.currentUrl);
        renderFavoritesBar();
        if (deps.statusText) {
          deps.statusText.textContent = res.added
            ? `Bookmarked "${sess.title}" to C:\\bookmarks.json`
            : `Removed "${sess.title}" from Favorites`;
        }
      };
    }
    const closeFav = favoritesBar.querySelector('#fav-bar-close') as HTMLElement | null;
    if (closeFav) {
      closeFav.onmouseenter = () => { applySolidSurface(closeFav, '#fee2e2'); closeFav.style.borderColor = '#dc2626'; closeFav.style.color = '#b91c1c'; };
      closeFav.onmouseleave = () => { applySolidSurface(closeFav, '#ece9d8'); closeFav.style.borderColor = '#7f9db9'; closeFav.style.color = '#334155'; };
      closeFav.onclick = () => { favoritesBar.style.display = 'none'; };
    }
    favoritesBar.querySelectorAll('.fav-bar-open').forEach(el => {
      const btn = el as HTMLElement;
      const chip = btn.parentElement as HTMLElement | null;
      const restBg = chip?.getAttribute('data-solid-hex') || '#ffffff';
      btn.onmouseenter = () => { if (chip) { applySolidSurface(chip, '#dbeafe'); chip.style.borderColor = '#316ac5'; } };
      btn.onmouseleave = () => { if (chip) { applySolidSurface(chip, restBg); chip.style.borderColor = '#919b9c'; } };
      btn.onclick = () => {
        const u = btn.getAttribute('data-url');
        if (u) deps.navigateTo(u);
      };
    });
    favoritesBar.querySelectorAll('.fav-bar-del').forEach(el => {
      const btn = el as HTMLElement;
      btn.onmouseenter = () => { applySolidSurface(btn, '#fee2e2'); btn.style.color = '#b91c1c'; };
      btn.onmouseleave = () => { btn.style.backgroundImage = ''; btn.style.backgroundColor = 'transparent'; btn.style.color = '#64748b'; };
      btn.onclick = () => {
        const u = btn.getAttribute('data-url');
        if (u) {
          togglePersistedBookmark(u, u);
          deps.updateStarIcon(deps.getCurrentNavUrl());
          renderFavoritesBar();
        }
      };
    });
  };
  const toggleFavoritesBar = (): void => {
    if (!favoritesBar) return;
    const isHidden = favoritesBar.style.display === 'none' || !favoritesBar.style.display;
    favoritesBar.style.display = isHidden ? 'flex' : 'none';
    if (isHidden) renderFavoritesBar();
  };
  if (deps.starBtn) {
    deps.bindPress(deps.starBtn, () => {
      const sess = deps.getActiveSession();
      const res = togglePersistedBookmark(sess.currentUrl, sess.title);
      deps.updateStarIcon(sess.currentUrl);
      if (favoritesBar && favoritesBar.style.display === 'flex') renderFavoritesBar();
      if (deps.statusText) {
        deps.statusText.textContent = res.added
          ? `Bookmarked "${sess.title}" to C:\\bookmarks.json`
          : `Removed "${sess.title}" from Favorites`;
      }
    });
  }
  const histDropBtn = deps.body.querySelector('#bnav-history-btn') as HTMLElement | null;
  if (histDropBtn) {
    histDropBtn.onclick = (e: MouseEvent) => {
      e.stopPropagation();
      if (typeof document === 'undefined' || !document.body) return;
      const existing = document.getElementById('bnav-history-popup');
      if (existing) { existing.remove(); return; }
      const urlBox = deps.body.querySelector('.bnav-url-box') as HTMLElement | null;
      const r = (urlBox || histDropBtn).getBoundingClientRect();
      const pop = document.createElement('div');
      pop.id = 'bnav-history-popup';
      pop.style.cssText =
        `position:fixed;left:${Math.max(4, r.left)}px;top:${r.bottom + 1}px;width:${Math.max(220, r.width)}px;max-height:200px;overflow-y:auto;` +
        'background-color:#ffffff;border:1px solid #7f9db9;z-index:1000002;font-family:DejaVu Sans,sans-serif;font-size:11px;padding:2px;color:#000000;';
      applySolidSurface(pop, '#ffffff');
      const seen = new Set<string>();
      const items: Array<{ url: string; title: string }> = [];
      for (const u of [...deps.getActiveSession().historyStack].reverse()) {
        if (!seen.has(u)) { seen.add(u); items.push({ url: u, title: deriveBrowserTabTitle(u) }); }
      }
      for (const b of loadPersistedBookmarks()) {
        if (!seen.has(b.url)) { seen.add(b.url); items.push({ url: b.url, title: b.title }); }
      }
      items.forEach(it => {
        const row = document.createElement('div');
        row.style.cssText = 'padding:3px 7px;cursor:pointer;display:flex;justify-content:space-between;gap:8px;color:#0f172a;white-space:nowrap;overflow:hidden;';
        row.innerHTML = `<span style="font-weight:bold;overflow:hidden;text-overflow:ellipsis;">${escapeBrowserHtml(it.title)}</span><span class="bnav-hist-url" style="color:#64748b;font-size:10px;overflow:hidden;text-overflow:ellipsis;">${escapeBrowserHtml(it.url)}</span>`;
        const urlSpan = row.querySelector('.bnav-hist-url') as HTMLElement | null;
        row.onmouseenter = () => { applySolidSurface(row, '#316ac5'); row.style.color = '#ffffff'; if (urlSpan) urlSpan.style.color = '#dbeafe'; };
        row.onmouseleave = () => { applySolidSurface(row, '#ffffff'); row.style.color = '#0f172a'; if (urlSpan) urlSpan.style.color = '#64748b'; };
        row.onclick = () => { pop.remove(); deps.navigateTo(it.url); };
        pop.appendChild(row);
      });
      document.body.appendChild(pop);
      const dismiss = (ev: Event): void => {
        const tgt = ev?.target as HTMLElement | null;
        if (tgt && typeof tgt.closest === 'function' && (tgt.closest('#bnav-history-popup') || tgt.closest('#bnav-history-btn'))) {
          return;
        }
        pop.remove();
        document.removeEventListener('mousedown', dismiss, true);
        document.removeEventListener('click', dismiss);
      };
      setTimeout(() => {
        document.addEventListener('mousedown', dismiss, true);
        document.addEventListener('click', dismiss);
      }, 0);
    };
  }
  return { toggleFavoritesBar };
}
