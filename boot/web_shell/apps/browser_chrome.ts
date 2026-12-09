/**
 * HR-OS CosmoBrowse Window Chrome, Tab Session Model, Exact <mark> Find Bar & ExFAT Bookmarks
 * ===========================================================================================
 * Pure browser window chrome, tab session state, network error page (hosting the unhinted
 * offline horizon rover canvas), form handler, and Find-in-Page controller. Contains zero
 * hardcoded web pages.
 */

import { BROWSER_URLS } from '../core/types';
import { applySolidSurface, hasLiveKernelGateway, isStandardRgbBrowser } from '../core/surface';
import { SVG_ICONS } from '../ui/icons';
import { VS6_SVG_ICONS } from '../core/hr_debugger_theme';
import { EXFAT_SERVICE } from '../core/exfat_service';
import { VFS_INSTANCE } from '../core/vfs';
import { OFFLINE_GAME_HEIGHT, OFFLINE_GAME_WIDTH } from './browser_offline_game';
import {
  decodeHtml5AttributeValueExact,
  escapeBrowserHtml,
  hasDangerousSchemePrefix,
  hasDangerousUntrustedSchemePrefix,
  isDangerousOrPrivilegedBrowserUri,
  isPrivilegedHostApiUrl,
  isSsrfSubresourceBrowserUri,
  sanitizeCssStyleBlock,
  sanitizeUntrustedBrowserHtml,
} from './browser_sanitizer';

export {
  escapeBrowserHtml,
  hasDangerousSchemePrefix,
  hasDangerousUntrustedSchemePrefix,
  isDangerousOrPrivilegedBrowserUri,
  isPrivilegedHostApiUrl,
  sanitizeUntrustedBrowserHtml,
};

export function safeDecodeUriComponent(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch (err) {
    console.debug('[CosmoBrowse] Safe URI decode fallback:', err);
    return raw;
  }
}

export function deriveBrowserTabTitle(url: string, explicitTitle?: string): string {
  const cleanedExplicit = (explicitTitle || '')
    .replace(/\s*-\s*CosmoBrowse\s*$/i, '')
    .trim();
  if (
    cleanedExplicit &&
    cleanedExplicit !== 'New Tab' &&
    cleanedExplicit !== 'Tab' &&
    cleanedExplicit !== 'Done' &&
    cleanedExplicit !== 'Opening page...'
  ) {
    return cleanedExplicit;
  }
  const u = (url || '').trim();
  if (!u || u === 'about:blank') return 'Blank';
  if (u === 'about:home') return 'Start Page';
  if (u === 'about:media') return 'Media Hub';
  if (u.includes('tools.html')) return 'Tools Hub';
  if (u.includes('acid2.html')) return 'Acid2';
  if (u.includes('test_dashboard.html')) return 'Cluster Monitor';
  if (u.includes('test_async_fetch.html')) return 'Async APIs';
  if (u.includes('spidermonkey_jit_suite.html')) return 'JS JIT Suite';
  if (u.startsWith('file://')) {
    return safeDecodeUriComponent(u.replace(/^file:\/\//, '').split('/').pop() || '') || 'Document';
  }
  try {
    const parsed = new URL(u);
    const seg = parsed.pathname.split('/').filter(Boolean).pop();
    return seg
      ? safeDecodeUriComponent(seg).replace(/_/g, ' ').replace(/\.(?:html?|php|asp)$/i, '') || parsed.hostname
      : parsed.hostname || 'Web Page';
  } catch (err) {
    console.debug('[CosmoBrowse] Tab title URL parse fallback:', err);
    return u.split('/').filter(Boolean).pop()?.replace(/\.html?$/i, '') || 'Web Page';
  }
}

export function formatShortTabLabel(rawTitle: string): string {
  const clean = (rawTitle || 'Tab').trim() || 'Tab';
  return clean.length > 16 ? `${clean.slice(0, 15).trimEnd()}\u2026` : clean;
}

/** Execute script tags within a freshly injected trusted local document container. */
export function executeScripts(container: HTMLElement): void {
  for (const oldScript of Array.from(container.querySelectorAll('script'))) {
    const newScript = document.createElement('script');
    if (oldScript.type) newScript.type = oldScript.type;
    if (oldScript.src) newScript.src = oldScript.src;
    newScript.textContent = oldScript.textContent;
    oldScript.parentNode?.replaceChild(newScript, oldScript);
  }
}

const SAFE_BGCOLOR_RE = /^(?:#[0-9a-fA-F]{3,8}|[a-zA-Z]{3,20})$/;
const SAFE_HTML_ROOT_CLASS_RE = /^[a-zA-Z_-][a-zA-Z0-9_-]{0,80}$/;
const RESERVED_SHELL_CLASS_PREFIX_RE = /^(?:window-|xp-|desktop-|browser-viewport$|active$)/i;

export function extractSafeHtmlRootMeta(rawHtml: string): { classes: string[]; dir: string } {
  const m = /<html(?=[\t\n\f\r >])([^>]*)>/i.exec(rawHtml);
  if (!m) return { classes: [], dir: '' };
  const attrs = m[1] || '';
  const cm = /\bclass\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i.exec(attrs);
  const rawClasses = (cm ? cm[1] || cm[2] || cm[3] || '' : '').trim();
  const classes: string[] = [];
  if (rawClasses) {
    for (const tok of rawClasses.split(/\s+/)) {
      if (tok && SAFE_HTML_ROOT_CLASS_RE.test(tok) && !RESERVED_SHELL_CLASS_PREFIX_RE.test(tok) && !classes.includes(tok)) {
        classes.push(tok);
      }
    }
  }
  const dm = /\bdir\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i.exec(attrs);
  const rawDir = (dm ? dm[1] || dm[2] || dm[3] || '' : '').trim().toLowerCase();
  const dir = rawDir === 'ltr' || rawDir === 'rtl' || rawDir === 'auto' ? rawDir : '';
  return { classes, dir };
}

export function normalizeBrowserPageDomHtml(preparedHtml: string, rootClasses: readonly string[]): string {
  if (preparedHtml.includes('class="acid2-root"')) return preparedHtml;
  const headStyles: string[] = [];
  let scopedHtml = preparedHtml
    .replace(/<!doctype[^>]*>/gi, '')
    .replace(/<\/?html(?=[\t\n\f\r />]|$)[^>]*>/gi, '')
    .replace(/<head(?=[\t\n\f\r />]|$)[^>]*>([\s\S]*?)<\/head(?=[\t\n\f\r />]|$)[^>]*>/gi, (_m, headInner: string) => {
      const styleRe = /<style(?=[\t\n\f\r />])[^>]*>[\s\S]*?<\/style(?=[\t\n\f\r />])[^>]*>/gi;
      let sm: RegExpExecArray | null;
      while ((sm = styleRe.exec(headInner)) !== null) headStyles.push(sm[0]);
      return '';
    })
    .replace(
      /(<style(?=[\t\n\f\r />])[^>]*>)([\s\S]*?)(<\/style(?=[\t\n\f\r />])[^>]*>)/gi,
      (_m, openTag: string, css: string) => `${openTag}${css.replace(/(^|\}|,|\s)(?:html|body)(?=\s*[,{])/gi, '$1.browser-page-body')}</style>`
    )
    .replace(/<body(?=[\t\n\f\r />]|$)([^>]*)>/gi, (_m, rawAttrs: string) => {
      let cleanAttrs = rawAttrs.replace(/\/\s*$/, '').trim();
      if (!cleanAttrs) return '<div class="browser-page-body">';
      let mergedClass = false;
      cleanAttrs = cleanAttrs.replace(
        /\bclass\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i,
        (_cm, dq?: string, sq?: string, uq?: string) => {
          mergedClass = true;
          const existing = (dq ?? sq ?? uq ?? '').trim();
          return existing ? `class="browser-page-body ${existing}"` : 'class="browser-page-body"';
        }
      );
      return mergedClass ? `<div ${cleanAttrs}>` : `<div class="browser-page-body" ${cleanAttrs}>`;
    })
    .replace(/<\/body(?=[\t\n\f\r />])[^>]*>/gi, '</div>');
  if (!/\bclass="browser-page-body(?:"|\s)/.test(scopedHtml)) {
    scopedHtml = `<div class="browser-page-body">${scopedHtml}</div>`;
  }
  if (headStyles.length > 0) {
    const joinedHeadStyles = headStyles
      .map(s => s.replace(/(<style(?=[\t\n\f\r />])[^>]*>)([\s\S]*?)(<\/style(?=[\t\n\f\r />])[^>]*>)/i, (_m, o: string, c: string) => `${o}${c.replace(/(^|\}|,|\s)(?:html|body)(?=\s*[,{])/gi, '$1.browser-page-body')}</style>`))
      .join('');
    scopedHtml = `${joinedHeadStyles}${scopedHtml}`;
  }
  return rootClasses.length > 0 ? `<div class="browser-page-html ${rootClasses.join(' ')}">${scopedHtml}</div>` : scopedHtml;
}

export function bindRenderedPageFallbacks(root: HTMLElement): void {
  root.querySelectorAll('table[bgcolor], tr[bgcolor], td[bgcolor], th[bgcolor]').forEach(el => {
    const htmlEl = el as HTMLElement;
    const bg = (htmlEl.getAttribute('bgcolor') || '').trim();
    if (htmlEl.style && !htmlEl.style.backgroundColor && SAFE_BGCOLOR_RE.test(bg)) {
      if (bg.startsWith('#') && typeof applySolidSurface === 'function') applySolidSurface(htmlEl, bg);
      else htmlEl.style.backgroundColor = bg;
    }
  });
  root.querySelectorAll('img').forEach(imgEl => {
    const img = imgEl as HTMLImageElement;
    if (img.style && !img.style.maxWidth) img.style.maxWidth = '100%';
    img.onerror = () => {
      const alt = (img.getAttribute('alt') || '').trim();
      if (!alt) {
        img.style.display = 'none';
        return;
      }
      const span = document.createElement('span');
      span.style.cssText = 'display:inline-block;padding:1px 5px;font-size:10.5px;color:#475569;border:1px solid #cbd5e1;background:#f8fafc;';
      span.textContent = alt;
      img.parentNode?.replaceChild(span, img);
    };
  });
}

export function renderNetworkErrorHtml(url: string, errorDetail: string): string {
  const safeDetail = escapeBrowserHtml(errorDetail || 'Connection failed');
  const safeUrl = escapeBrowserHtml(url);
  return `
    <div style="padding:24px 30px 32px 30px;color:#0f172a;font-family:'DejaVu Sans',sans-serif;background:#ffffff;min-height:100%;box-sizing:border-box;">
      <div style="max-width:520px;margin:0 auto;">
        <canvas class="cosmo-offline-canvas" width="${OFFLINE_GAME_WIDTH}" height="${OFFLINE_GAME_HEIGHT}" style="display:block;width:${OFFLINE_GAME_WIDTH}px;max-width:100%;height:${OFFLINE_GAME_HEIGHT}px;margin:0 0 14px 0;background:#ffffff;"></canvas>
        <div style="display:flex;align-items:flex-start;gap:14px;">
          <div style="width:28px;height:28px;flex-shrink:0;display:flex;align-items:center;justify-content:center;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="26" height="26"><polygon points="12,2 22,20 2,20" fill="#facc15" stroke="#b45309" stroke-width="1.5"/><rect x="11" y="8" width="2" height="6" fill="#0f172a"/><rect x="11" y="16" width="2" height="2" fill="#0f172a"/></svg></div>
          <div style="flex:1;min-width:0;">
            <h2 style="margin:0 0 8px 0;font-size:15px;color:#003399;font-weight:bold;">The page cannot be displayed</h2>
            <p style="margin:0 0 12px 0;font-size:12px;color:#334155;line-height:1.5;">Unable to connect to the requested server. Check your network connection or open a local document from the ExFAT volume.</p>
            <div style="margin:12px 0;border-top:1px solid #d4d0c8;padding-top:10px;">
              <ul style="margin:0 0 14px 18px;font-size:11.5px;color:#475569;line-height:1.6;padding:0;">
                <li>Click <a href="#" class="net-err-reload" style="color:#0044cc;">Refresh</a> to retry the request.</li>
                <li>Verify that the address in the location bar is spelled accurately.</li>
              </ul>
            </div>
            <div style="font-size:11px;color:#64748b;font-family:'DejaVu Sans Mono',monospace;background:#f8fafc;padding:8px 10px;border:1px solid #e2e8f0;word-break:break-all;">Network Error: ${safeDetail} (${safeUrl})</div>
            <div style="margin-top:16px;display:flex;gap:8px;flex-wrap:wrap;">
              <button data-url="${BROWSER_URLS.EXFAT_TOOLS}" class="net-err-nav-btn" style="background:#ece9d8;border:1px solid #7f9db9;padding:4px 12px;font-family:'DejaVu Sans',sans-serif;font-size:11px;cursor:pointer;">Local Tools (ExFAT)</button>
              <button data-url="${BROWSER_URLS.EXFAT_DASHBOARD}" class="net-err-nav-btn" style="background:#ece9d8;border:1px solid #7f9db9;padding:4px 12px;font-family:'DejaVu Sans',sans-serif;font-size:11px;cursor:pointer;">System Dashboard</button>
            </div>
          </div>
        </div>
      </div>
    </div>`;
}

export const BOOKMARKS_EXFAT_PATH = '/mnt/exfat/bookmarks.json';

export interface BrowserBookmarkEntry {
  title: string;
  url: string;
}

export interface BrowserTabSession {
  id: string;
  title: string;
  currentUrl: string;
  historyStack: string[];
  historyIndex: number;
  scrollTop: number;
  cachedHtml: string;
  cachedTrusted?: boolean;
  cachedIsOfflineError?: boolean;
  isNativeView?: boolean;
  nativeCanBack?: boolean;
  nativeCanForward?: boolean;
  cookieCount?: number;
  pendingNativeError?: string;
  zoomPct?: number;
}

const DEFAULT_BOOKMARKS: BrowserBookmarkEntry[] = [
  { title: 'Example Domain (HTTPS)', url: BROWSER_URLS.EXAMPLE_ORG },
  { title: 'Servo Browser Engine', url: 'https://servo.org' },
  { title: 'HR-OS Tools Hub', url: BROWSER_URLS.TOOLS_PORTAL },
  { title: 'W3C Acid2 Standards Test', url: BROWSER_URLS.ACID2 },
];

export function loadPersistedBookmarks(): BrowserBookmarkEntry[] {
  try {
    const raw = EXFAT_SERVICE.readFile(BOOKMARKS_EXFAT_PATH) || VFS_INSTANCE.readFile(BOOKMARKS_EXFAT_PATH);
    if (raw) {
      const parsed = JSON.parse(raw) as unknown;
      if (Array.isArray(parsed)) {
        const valid = parsed.filter(
          (b): b is BrowserBookmarkEntry =>
            typeof b === 'object' &&
            b !== null &&
            typeof (b as { title?: unknown }).title === 'string' &&
            typeof (b as { url?: unknown }).url === 'string'
        );
        if (valid.length > 0) return valid;
      }
    }
  } catch (err) {
    console.warn('[CosmoBrowse] Bookmark read fallback:', err);
  }
  return [...DEFAULT_BOOKMARKS];
}

export function savePersistedBookmarks(entries: BrowserBookmarkEntry[]): void {
  try {
    const serialized = JSON.stringify(entries, null, 2);
    EXFAT_SERVICE.writeFile(BOOKMARKS_EXFAT_PATH, serialized);
    VFS_INSTANCE.writeFile(BOOKMARKS_EXFAT_PATH, serialized);
  } catch (err) {
    console.warn('[CosmoBrowse] Bookmark persist warning:', err);
  }
}

export function togglePersistedBookmark(
  url: string,
  title: string
): { added: boolean; entries: BrowserBookmarkEntry[] } {
  const entries = loadPersistedBookmarks();
  const idx = entries.findIndex(b => b.url === url);
  if (idx !== -1) {
    entries.splice(idx, 1);
    savePersistedBookmarks(entries);
    return { added: false, entries };
  }
  entries.push({ title: title || url, url });
  savePersistedBookmarks(entries);
  return { added: true, entries };
}

const SKIP_FIND_PARENT_TAGS: ReadonlySet<string> = new Set<string>(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEXTAREA', 'MARK']);

function collectLeafTextNodes(root: Node, doc: Document): Text[] {
  const textNodes: Text[] = [];
  const showTextMask = typeof NodeFilter !== 'undefined' ? NodeFilter.SHOW_TEXT : 4;
  if (typeof doc.createTreeWalker === 'function') {
    const walker = doc.createTreeWalker(root, showTextMask);
    for (let cur = walker.nextNode(); cur; cur = walker.nextNode()) {
      const parentTag = (cur.parentElement?.tagName || '').toUpperCase();
      if (!SKIP_FIND_PARENT_TAGS.has(parentTag) && (cur.nodeValue || '').length > 0) textNodes.push(cur as Text);
    }
    return textNodes;
  }
  const visit = (n: Node): void => {
    if (n.nodeType === 3) {
      const parentTag = ((n.parentNode as HTMLElement | null)?.tagName || '').toUpperCase();
      if (!SKIP_FIND_PARENT_TAGS.has(parentTag) && (n.nodeValue || '').length > 0) textNodes.push(n as Text);
      return;
    }
    if (SKIP_FIND_PARENT_TAGS.has(((n as HTMLElement).tagName || '').toUpperCase())) return;
    for (const child of Array.from(n.childNodes || [])) visit(child);
  };
  visit(root);
  return textNodes;
}

export function unwrapBrowserFindMarks(root: HTMLElement | null): void {
  if (!root || typeof root.querySelectorAll !== 'function') return;
  const doc = root.ownerDocument || (typeof document !== 'undefined' ? document : null);
  if (!doc) return;
  const parents = new Set<Node>();
  root.querySelectorAll('mark.browser-find-mark').forEach(markEl => {
    const parent = markEl.parentNode;
    if (!parent) return;
    parents.add(parent);
    parent.replaceChild(doc.createTextNode(markEl.textContent || ''), markEl);
  });
  parents.forEach(p => {
    if (typeof p.normalize === 'function') p.normalize();
  });
}

export function highlightBrowserFindMatches(root: HTMLElement | null, rawQuery: string): HTMLElement[] {
  unwrapBrowserFindMarks(root);
  const query = rawQuery.trim();
  const doc = root ? root.ownerDocument || (typeof document !== 'undefined' ? document : null) : null;
  if (!root || !query || !doc) return [];

  const qLower = query.toLowerCase();
  const qLen = qLower.length;
  const marks: HTMLElement[] = [];
  for (const textNode of collectLeafTextNodes(root, doc)) {
    const text = textNode.nodeValue || '';
    const lower = text.toLowerCase();
    let searchFrom = 0;
    let matchIdx = lower.indexOf(qLower, searchFrom);
    const parent = textNode.parentNode;
    if (matchIdx === -1 || !parent) continue;
    while (matchIdx !== -1) {
      if (matchIdx > searchFrom) parent.insertBefore(doc.createTextNode(text.slice(searchFrom, matchIdx)), textNode);
      const mark = doc.createElement('mark');
      mark.className = 'browser-find-mark';
      mark.style.cssText = 'background-color:#fef08a;color:#0f172a;padding:0;border-radius:0;font-weight:inherit;';
      if (typeof applySolidSurface === 'function') applySolidSurface(mark, '#fef08a');
      else mark.style.backgroundColor = '#fef08a';
      mark.textContent = text.slice(matchIdx, matchIdx + qLen);
      parent.insertBefore(mark, textNode);
      marks.push(mark);
      searchFrom = matchIdx + qLen;
      matchIdx = lower.indexOf(qLower, searchFrom);
    }
    if (searchFrom < text.length) parent.insertBefore(doc.createTextNode(text.slice(searchFrom)), textNode);
    parent.removeChild(textNode);
  }
  return marks;
}

export function bindBrowserFindBar(
  body: ParentNode,
  viewSurface: HTMLElement | null
): {
  toggleFindBar: () => void;
  clearFindHighlights: () => void;
  handleUnfocusedFindKey: (e: KeyboardEvent) => boolean;
} {
  const findBar = body.querySelector('#browser-find-bar') as HTMLElement | null;
  const findInput = body.querySelector('#browser-find-input') as HTMLInputElement | null;
  const findPrev = body.querySelector('#browser-find-prev') as HTMLElement | null;
  const findNext = body.querySelector('#browser-find-next') as HTMLElement | null;
  const findClose = body.querySelector('#browser-find-close') as HTMLElement | null;
  const findCount = body.querySelector('#browser-find-count') as HTMLElement | null;
  let markHits: HTMLElement[] = [];
  let hitIdx = 0;

  const styleActiveHit = (scrollIntoViewFlag: boolean): void => {
    markHits.forEach((m, idx) => {
      const bgHex = idx === hitIdx ? '#fdba74' : '#fef08a';
      if (typeof applySolidSurface === 'function') applySolidSurface(m, bgHex);
      else m.style.backgroundColor = bgHex;
      m.style.outline = idx === hitIdx ? '1px solid #ea580c' : 'none';
    });
    const active = markHits[hitIdx];
    if (scrollIntoViewFlag && active && typeof active.scrollIntoView === 'function') active.scrollIntoView();
  };
  const clearFindHighlights = (): void => {
    markHits = [];
    hitIdx = 0;
    unwrapBrowserFindMarks(viewSurface);
    if (findCount) findCount.textContent = '0 matches';
  };
  const recomputeHits = (scrollToFirst: boolean): void => {
    const q = (findInput?.value || '').trim();
    markHits = q ? highlightBrowserFindMatches(viewSurface, q) : (unwrapBrowserFindMarks(viewSurface), []);
    hitIdx = 0;
    if (findCount) findCount.textContent = markHits.length === 0 ? '0 matches' : `${hitIdx + 1}/${markHits.length}`;
    if (markHits.length > 0) styleActiveHit(scrollToFirst);
  };
  const stepHit = (delta: number): void => {
    if (markHits.length === 0) return;
    hitIdx = (hitIdx + delta + markHits.length) % markHits.length;
    if (findCount) findCount.textContent = `${hitIdx + 1}/${markHits.length}`;
    styleActiveHit(true);
  };
  const toggleFindBar = (): void => {
    if (!findBar) return;
    const hidden = findBar.style.display === 'none' || !findBar.style.display;
    findBar.style.display = hidden ? 'flex' : 'none';
    if (hidden && findInput) {
      if (typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser() && typeof findInput.focus === 'function') findInput.focus();
      recomputeHits(true);
    } else {
      clearFindHighlights();
    }
  };
  if (findClose) findClose.onclick = toggleFindBar;
  if (findPrev) findPrev.onclick = () => stepHit(-1);
  if (findNext) findNext.onclick = () => stepHit(1);
  if (findInput) {
    findInput.oninput = () => recomputeHits(true);
    findInput.onkeydown = (e: KeyboardEvent) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        stepHit(e.shiftKey ? -1 : 1);
      } else if (e.key === 'Escape') {
        e.preventDefault();
        toggleFindBar();
      }
    };
  }
  const handleUnfocusedFindKey = (e: KeyboardEvent): boolean => {
    if (!findBar || !findInput || findBar.style.display !== 'flex') return false;
    const tgt = e.target as HTMLElement | null;
    if (tgt === findInput) return false;
    const tag = (tgt?.tagName || '').toUpperCase();
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return false;
    if (e.key === 'Escape') {
      e.preventDefault();
      toggleFindBar();
      return true;
    }
    if (e.altKey || e.ctrlKey || e.metaKey) return false;
    if (e.key === 'Enter') {
      e.preventDefault();
      stepHit(e.shiftKey ? -1 : 1);
      return true;
    }
    if (e.key === 'Backspace') {
      e.preventDefault();
      findInput.value = (findInput.value || '').slice(0, -1);
      recomputeHits(true);
      return true;
    }
    if (e.key && e.key.length === 1) {
      e.preventDefault();
      findInput.value = (findInput.value || '') + e.key;
      recomputeHits(true);
      return true;
    }
    return false;
  };
  return { toggleFindBar, clearFindHighlights, handleUnfocusedFindKey };
}

export function renderStaticPreviewPostHtml(url: string, encodedBody: string): string {
  const safeUrl = escapeBrowserHtml(url);
  const safeBody = escapeBrowserHtml(encodedBody || '(empty payload)');
  return `
    <div style="padding:36px 28px;color:#0f172a;font-family:'DejaVu Sans',sans-serif;background:#ffffff;min-height:100%;box-sizing:border-box;">
      <div style="display:flex;align-items:flex-start;gap:14px;">
        <div style="width:28px;height:28px;flex-shrink:0;display:flex;align-items:center;justify-content:center;"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24"><circle cx="12" cy="12" r="10" fill="#dbeafe" stroke="#1d4ed8" stroke-width="1.5"/><rect x="11" y="10" width="2" height="7" fill="#1d4ed8"/><rect x="11" y="7" width="2" height="2" fill="#1d4ed8"/></svg></div>
        <div>
          <h2 style="margin:0 0 8px 0;font-size:15px;color:#003399;font-weight:bold;">Form POST Unavailable in Static Web Preview</h2>
          <p style="margin:0 0 10px 0;font-size:12px;color:#334155;line-height:1.5;">You are running the static hosted preview of the HR-OS Cobalt Web Shell without a live HR-OS kernel gateway. Outbound POST form submissions are only sent when running inside bare-metal HR-OS or connected to the local kernel gateway.</p>
          <div style="font-size:11px;color:#475569;font-family:'DejaVu Sans Mono',monospace;background:#f8fafc;padding:8px 10px;border:1px solid #cbd5e1;margin-bottom:14px;word-break:break-all;">POST ${safeUrl}<br>Payload: ${safeBody}</div>
          <div style="display:flex;gap:10px;">
            <button data-url="${BROWSER_URLS.EXFAT_TOOLS}" class="net-err-nav-btn" style="background:#ece9d8;border:1px solid #7f9db9;padding:4px 12px;font-family:'DejaVu Sans',sans-serif;font-size:11px;cursor:pointer;">Local Tools</button>
            <button data-url="${BROWSER_URLS.DEFAULT_HOME}" class="net-err-nav-btn" style="background:#ece9d8;border:1px solid #7f9db9;padding:4px 12px;font-family:'DejaVu Sans',sans-serif;font-size:11px;cursor:pointer;">Home</button>
          </div>
        </div>
      </div>
    </div>`;
}

const BROWSER_VFS_PICKER_ID = 'hros-vfs-file-picker';
const BROWSER_PICK_DIRS: readonly string[] = ['/mnt/usb', '/mnt/exfat', '/apps', '/root/Documents'];

interface BrowserUploadFileEntry {
  readonly fieldName: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly content: string;
}

interface VfsPickableFile {
  readonly path: string;
  readonly name: string;
  readonly size: number;
}

export function stripBrowserFieldPrefix(rawName: string): string {
  return rawName.startsWith('bview-') ? rawName.slice(6) : rawName;
}

function collectVfsPickableFiles(): VfsPickableFile[] {
  const seen = new Set<string>();
  const results: VfsPickableFile[] = [];
  for (const dir of BROWSER_PICK_DIRS) {
    const entries = VFS_INSTANCE.listDirectory(dir);
    for (const entry of entries) {
      if (entry.type !== 'file') continue;
      const fullPath = `${dir}/${entry.name}`;
      if (seen.has(fullPath)) continue;
      seen.add(fullPath);
      results.push({ path: fullPath, name: entry.name, size: entry.size || 0 });
    }
  }
  return results;
}

function readVfsUploadPayload(path: string): string | null {
  const raw = EXFAT_SERVICE.readFile(path) ?? VFS_INSTANCE.readFile(path);
  if (raw === null || raw === undefined) return null;
  if (typeof raw === 'string') return raw;
  return new TextDecoder().decode(raw);
}

function setVfsPickedBadge(inputEl: HTMLInputElement, labelText: string): void {
  const parent = inputEl.parentElement;
  if (!parent || typeof document === 'undefined') return;
  let badge = parent.querySelector(`.hros-vfs-picked-badge[data-for="${inputEl.id || inputEl.name}"]`) as HTMLElement | null;
  if (!badge) {
    badge = document.createElement('span');
    badge.className = 'hros-vfs-picked-badge';
    badge.setAttribute('data-for', inputEl.id || inputEl.name || 'file');
    badge.style.cssText =
      'display:inline-block;margin-left:6px;padding:1px 6px;font-size:10px;background-color:#dbeafe;' +
      'border:1px solid #245edb;color:#0f2b5b;font-family:DejaVu Sans Mono,monospace;';
    applySolidSurface(badge, '#dbeafe');
    if (inputEl.nextSibling) parent.insertBefore(badge, inputEl.nextSibling);
    else parent.appendChild(badge);
  }
  badge.textContent = labelText;
}

export function openVfsFilePickerForInput(inputEl: HTMLInputElement, viewSurface: HTMLElement): void {
  if (typeof document === 'undefined' || !document.body) return;
  document.getElementById(BROWSER_VFS_PICKER_ID)?.remove();
  const files = collectVfsPickableFiles();
  const modal = document.createElement('div');
  modal.id = BROWSER_VFS_PICKER_ID;
  modal.style.cssText =
    'position:fixed;left:50%;top:50%;transform:translate(-50%,-50%);width:340px;max-height:280px;' +
    'background-color:#ece9d8;border:2px solid #0054e3;z-index:1000005;display:flex;flex-direction:column;' +
    'font-family:DejaVu Sans,sans-serif;font-size:11px;box-sizing:border-box;';
  applySolidSurface(modal, '#ece9d8');

  const header = document.createElement('div');
  header.style.cssText =
    'background-color:#0054e3;color:#ffffff;font-weight:bold;padding:4px 8px;display:flex;' +
    'justify-content:space-between;align-items:center;';
  applySolidSurface(header, '#0054e3');
  header.innerHTML = '<span>Select File from HR-OS Storage</span>';
  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.textContent = '×';
  closeBtn.style.cssText = 'background:#dc2626;color:#ffffff;border:1px solid #ffffff;cursor:pointer;padding:0 5px;font-weight:bold;';
  closeBtn.onclick = () => modal.remove();
  header.appendChild(closeBtn);
  modal.appendChild(header);

  const list = document.createElement('div');
  list.style.cssText = 'flex:1;overflow-y:auto;background-color:#ffffff;margin:6px;border:1px solid #7f9db9;padding:2px;';
  applySolidSurface(list, '#ffffff');
  if (files.length === 0) {
    list.innerHTML = '<div style="padding:10px;color:#64748b;">No files found in /mnt/usb, /mnt/exfat, or /apps.</div>';
  } else {
    for (const item of files) {
      const row = document.createElement('div');
      row.setAttribute('data-vfs-path', item.path);
      row.style.cssText =
        'display:flex;justify-content:space-between;align-items:center;padding:4px 6px;cursor:pointer;' +
        'border-bottom:1px solid #e2e8f0;background-color:#ffffff;color:#0f172a;';
      applySolidSurface(row, '#ffffff');
      row.innerHTML =
        `<span style="font-family:DejaVu Sans Mono,monospace;font-size:10px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeBrowserHtml(item.path)}</span>` +
        `<span style="font-size:9.5px;color:#475569;margin-left:8px;flex-shrink:0;">${item.size} B</span>`;
      row.onmouseenter = () => {
        applySolidSurface(row, '#316ac5');
        row.style.color = '#ffffff';
      };
      row.onmouseleave = () => {
        applySolidSurface(row, '#ffffff');
        row.style.color = '#0f172a';
      };
      row.onclick = () => {
        if (inputEl.dataset) {
          inputEl.dataset.hrosVfsPath = item.path;
          inputEl.dataset.hrosVfsName = item.name;
          delete inputEl.dataset.hrosVfsContent;
        }
        setVfsPickedBadge(inputEl, `${item.name} (${item.size} B)`);
        inputEl.dispatchEvent?.(new Event('change', { bubbles: true }));
        modal.remove();
      };
      list.appendChild(row);
    }
  }
  modal.appendChild(list);
  const anchorParent = viewSurface.closest('.window-frame')?.parentElement || document.body;
  anchorParent.appendChild(modal);
}

export function buildMultipartFormPayload(
  boundary: string,
  textFields: ReadonlyArray<readonly [string, string]>,
  files: ReadonlyArray<BrowserUploadFileEntry>
): string {
  const chunks: string[] = [];
  for (const [name, value] of textFields) {
    const safeName = name.replace(/["\r\n]/g, '_');
    chunks.push(
      `--${boundary}\r\n` +
        `Content-Disposition: form-data; name="${safeName}"\r\n\r\n` +
        `${value}\r\n`
    );
  }
  for (const file of files) {
    const safeField = file.fieldName.replace(/["\r\n]/g, '_');
    const safeFile = file.fileName.replace(/["\r\n]/g, '_');
    const safeCt = file.contentType.replace(/[\r\n]/g, '') || 'application/octet-stream';
    chunks.push(
      `--${boundary}\r\n` +
        `Content-Disposition: form-data; name="${safeField}"; filename="${safeFile}"\r\n` +
        `Content-Type: ${safeCt}\r\n\r\n` +
        `${file.content}\r\n`
    );
  }
  chunks.push(`--${boundary}--\r\n`);
  return chunks.join('');
}

async function tryInstallDroppedHrapp(
  fileName: string,
  rawText: string,
  onStatusHtml: (url: string, html: string, title: string) => void
): Promise<boolean> {
  if (!fileName.toLowerCase().endsWith('.hrapp') && !rawText.includes('"htmlTemplate"')) {
    return false;
  }
  const parsed = JSON.parse(rawText) as { manifest?: { id?: string; name?: string } };
  if (!parsed || !parsed.manifest || typeof parsed.manifest.id !== 'string') {
    throw new Error('Dropped .hrapp is missing manifest.id');
  }
  const safeName = fileName.replace(/[^a-zA-Z0-9._-]/g, '_') || `${parsed.manifest.id}.hrapp`;
  const destPath = `/mnt/usb/${safeName}`;
  VFS_INSTANCE.writeFile(destPath, rawText);
  EXFAT_SERVICE.writeFile(destPath, rawText);
  const installer =
    typeof window !== 'undefined'
      ? (window.HrAppInstaller as { installAndLaunch?: (pkg: unknown, wm: unknown, launch: boolean) => unknown } | undefined)
      : undefined;
  const activeWm = typeof window !== 'undefined' ? (window.__hros_wm || window.wm) : undefined;
  if (installer && typeof installer.installAndLaunch === 'function' && activeWm) {
    installer.installAndLaunch(parsed, activeWm, true);
  }
  onStatusHtml(
    `about:install/${encodeURIComponent(safeName)}`,
    `<div style="padding:24px;font-family:DejaVu Sans,sans-serif;color:#0f172a;background:#ffffff;">` +
      `<h2 style="margin:0 0 8px 0;font-size:15px;color:#15803d;">Installed ${escapeBrowserHtml(parsed.manifest.name || safeName)}</h2>` +
      `<p style="margin:0;font-size:12px;color:#334155;">Saved to <b>${escapeBrowserHtml(destPath)}</b> (${rawText.length} bytes) and launched via HR-OS package installer.</p>` +
    `</div>`,
    'Package Installed'
  );
  return true;
}

export function bindBrowserFormSubmissions(
  viewSurface: HTMLElement | null,
  getCurrentUrl: () => string,
  onNavigateGet: (url: string) => void,
  onRenderPostHtml: (url: string, html: string, title: string) => void
): () => void {
  if (!viewSurface) return () => {};
  const onFormSubmit = (e: Event): void => {
    const targetEl = e.target as HTMLElement | null;
    const form = targetEl?.closest('form') as HTMLFormElement | null;
    if (!form) return;
    e.preventDefault();
    const submitEvt = e as SubmitEvent;
    const submitter =
      (submitEvt.submitter as HTMLElement | null) ||
      (targetEl && typeof targetEl.getAttribute === 'function' && targetEl.getAttribute('formaction')
        ? targetEl
        : null);
    const curUrl = getCurrentUrl();
    const base = curUrl && curUrl.startsWith('http') ? curUrl : BROWSER_URLS.GATEWAY_BASE;
    const rawFormAction = form.getAttribute('action');
    const rawSubmitterAction = submitter?.getAttribute('formaction') || null;
    const rawAction = rawSubmitterAction || rawFormAction || curUrl;
    const method = (submitter?.getAttribute('formmethod') || form.getAttribute('method') || 'GET').toUpperCase();
    const enctype = (submitter?.getAttribute('formenctype') || form.getAttribute('enctype') || 'application/x-www-form-urlencoded').toLowerCase();
    let targetAction = rawAction;
    try {
      targetAction = new URL(rawAction, base).href;
    } catch (urlErr) {
      console.warn('[CosmoBrowse] Form action URL fallback:', urlErr);
    }

    const blockSubmission = (blockedUrl: string): void => {
      onRenderPostHtml(
        blockedUrl,
        renderNetworkErrorHtml(blockedUrl, 'Blocked privileged host API access from browser form'),
        'Access Blocked'
      );
    };
    if (
      isDangerousOrPrivilegedBrowserUri(rawAction, base) ||
      (rawFormAction !== null && isDangerousOrPrivilegedBrowserUri(rawFormAction, base)) ||
      (rawSubmitterAction !== null && isDangerousOrPrivilegedBrowserUri(rawSubmitterAction, base)) ||
      isPrivilegedHostApiUrl(targetAction, base)
    ) {
      blockSubmission(targetAction);
      return;
    }

    const textFields: Array<[string, string]> = [];
    const fileInputs: HTMLInputElement[] = [];
    form.querySelectorAll('input, textarea, select').forEach(field => {
      const el = field as HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement;
      if (!el.name || el.disabled) return;
      const cleanName = stripBrowserFieldPrefix(el.name);
      const maybeInput = el as HTMLInputElement;
      if ((maybeInput.type === 'checkbox' || maybeInput.type === 'radio') && !maybeInput.checked) {
        return;
      }
      if (maybeInput.type === 'file') {
        fileInputs.push(maybeInput);
        return;
      }
      textFields.push([cleanName, el.value || '']);
    });
    const encodedBody = textFields
      .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
      .join('&');

    if (method === 'POST') {
      const liveGateway = typeof hasLiveKernelGateway === 'function' ? hasLiveKernelGateway() : true;
      if (!liveGateway) {
        onRenderPostHtml(
          targetAction,
          renderStaticPreviewPostHtml(targetAction, encodedBody),
          'Static Preview Mode'
        );
        return;
      }
      const sendPostAsync = async (): Promise<void> => {
        const uploadFiles: BrowserUploadFileEntry[] = [];
        for (const fInput of fileInputs) {
          const cleanName = stripBrowserFieldPrefix(fInput.name);
          const nativeFile = fInput.files && fInput.files.length > 0 ? fInput.files[0] : null;
          if (nativeFile && typeof nativeFile.text === 'function') {
            const content = await nativeFile.text();
            uploadFiles.push({
              fieldName: cleanName,
              fileName: nativeFile.name || 'upload.bin',
              contentType: nativeFile.type || 'application/octet-stream',
              content,
            });
          } else if (fInput.dataset && typeof fInput.dataset.hrosVfsContent === 'string') {
            uploadFiles.push({
              fieldName: cleanName,
              fileName: fInput.dataset.hrosVfsName || 'dropped.hrapp',
              contentType: 'application/json',
              content: fInput.dataset.hrosVfsContent,
            });
          } else if (fInput.dataset && fInput.dataset.hrosVfsPath) {
            const vfsBody = readVfsUploadPayload(fInput.dataset.hrosVfsPath);
            if (vfsBody === null) {
              throw new Error(`Unable to read selected VFS file ${fInput.dataset.hrosVfsPath}`);
            }
            uploadFiles.push({
              fieldName: cleanName,
              fileName: fInput.dataset.hrosVfsName || fInput.dataset.hrosVfsPath.split('/').pop() || 'upload.hrapp',
              contentType: 'application/json',
              content: vfsBody,
            });
          }
        }
        const useMultipart = enctype.includes('multipart/form-data') || uploadFiles.length > 0;
        let reqContentType = 'application/x-www-form-urlencoded';
        let reqBody = encodedBody;
        if (useMultipart) {
          const boundary = `----HrOsFormBoundary${Date.now().toString(36)}`;
          reqContentType = `multipart/form-data; boundary=${boundary}`;
          reqBody = buildMultipartFormPayload(boundary, textFields, uploadFiles);
        }
        const res = await fetch(targetAction, {
          method: 'POST',
          headers: { 'Content-Type': reqContentType },
          body: reqBody,
        });
        if (typeof res.url === 'string' && res.url && isPrivilegedHostApiUrl(res.url, targetAction)) {
          throw new Error('Blocked form redirect to privileged host API');
        }
        const html = await res.text();
        onRenderPostHtml(targetAction, html, 'Form Response');
      };
      void sendPostAsync().catch(postErr => {
        console.warn('[CosmoBrowse] Form POST error:', postErr);
        const msg = postErr instanceof Error ? postErr.message : String(postErr);
        if (msg.includes('Blocked')) {
          blockSubmission(targetAction);
          return;
        }
        onRenderPostHtml(
          targetAction,
          renderNetworkErrorHtml(targetAction, `Form POST failed: ${msg}`),
          'Form POST Error'
        );
      });
    } else {
      const sep = targetAction.includes('?') ? '&' : '?';
      const finalGetUrl = encodedBody ? `${targetAction}${sep}${encodedBody}` : targetAction;
      if (isPrivilegedHostApiUrl(finalGetUrl, base)) {
        blockSubmission(finalGetUrl);
        return;
      }
      onNavigateGet(finalGetUrl);
    }
  };
  if (typeof viewSurface.addEventListener === 'function') {
    viewSurface.addEventListener('submit', onFormSubmit);
  }
  return () => {
    if (typeof viewSurface.removeEventListener === 'function') {
      viewSurface.removeEventListener('submit', onFormSubmit);
    }
  };
}

export interface BrowserViewportInteractionCallbacks {
  getCurrentUrl: () => string;
  reloadActiveTab: () => void;
  navigateTo: (url: string, pushHistory?: boolean) => void;
  onRenderPostHtml: (url: string, html: string, title: string) => void;
}

export function bindBrowserViewportInteractions(
  viewSurface: HTMLElement | null,
  cb: BrowserViewportInteractionCallbacks
): () => void {
  if (!viewSurface) return () => {};
  const handleLinkEvent = (e: Event): boolean => {
    const target = e.target as HTMLElement | null;
    if (!target || typeof target.closest !== 'function') return false;
    if (target.closest('.net-err-reload')) {
      e.preventDefault();
      cb.reloadActiveTab();
      return true;
    }
    const navBtn = target.closest('.net-err-nav-btn');
    if (navBtn) {
      e.preventDefault();
      const btnUrl = navBtn.getAttribute('data-url');
      if (btnUrl) cb.navigateTo(btnUrl);
      return true;
    }
    const linkEl = target.closest('a, area, [data-url]');
    if (!linkEl) return false;
    const xlinkNsHref =
      typeof linkEl.getAttributeNS === 'function'
        ? linkEl.getAttributeNS('http://www.w3.org/1999/xlink', 'href')
        : null;
    const candidateHrefs = [
      linkEl.getAttribute('data-url'),
      linkEl.getAttribute('href'),
      linkEl.getAttribute('xlink:href'),
      xlinkNsHref,
    ].filter((v): v is string => typeof v === 'string' && v.length > 0);
    if (candidateHrefs.length === 0) return false;
    if (candidateHrefs.some(h => hasDangerousUntrustedSchemePrefix(h) || /^(?:javascript|vbscript|file):/i.test(h.trim()))) {
      e.preventDefault();
      return true;
    }
    const rawHref = candidateHrefs[0];
    if (rawHref.startsWith('#') && rawHref.length > 1 && candidateHrefs.length === 1) {
      e.preventDefault();
      const targetId = rawHref.slice(1).replace(/["\\]/g, '');
      const targetEl =
        viewSurface.querySelector(`[id="bview-${targetId}"]`) ||
        viewSurface.querySelector(`[id="${targetId}"]`) ||
        viewSurface.querySelector(`a[name="${targetId}"]`);
      if (targetEl && typeof targetEl.scrollIntoView === 'function') targetEl.scrollIntoView();
      return true;
    }
    if (rawHref !== '#') {
      e.preventDefault();
      const currentNavUrl = cb.getCurrentUrl();
      const base = currentNavUrl && currentNavUrl.startsWith('http') ? currentNavUrl : BROWSER_URLS.GATEWAY_BASE;
      const privCandidate = candidateHrefs.find(h => isPrivilegedHostApiUrl(h, base));
      if (privCandidate) {
        cb.navigateTo(privCandidate);
        return true;
      }
      let resolvedUrl = rawHref;
      try {
        resolvedUrl = new URL(rawHref, base).href;
      } catch (err) {
        console.warn('[CosmoBrowse] URL resolution fallback:', err);
      }
      cb.navigateTo(resolvedUrl);
      return true;
    }
    return false;
  };

  let lastLinkDownMs = 0;
  const onSurfaceMouseDown = (e: MouseEvent): void => {
    if (typeof e.button === 'number' && e.button !== 0) return;
    if (handleLinkEvent(e)) {
      lastLinkDownMs = Date.now();
    }
  };
  const onSurfaceClick = (e: MouseEvent): void => {
    const target = e.target as HTMLElement | null;
    if (
      target &&
      target.tagName === 'INPUT' &&
      (target as HTMLInputElement).type === 'file' &&
      !(typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser())
    ) {
      e.preventDefault();
      openVfsFilePickerForInput(target as HTMLInputElement, viewSurface);
      return;
    }
    const isLinkTarget = Boolean(
      target &&
      typeof target.closest === 'function' &&
      target.closest('a, area, [data-url], .net-err-reload, .net-err-nav-btn')
    );
    if (isLinkTarget && Date.now() - lastLinkDownMs < 350) {
      e.preventDefault();
      return;
    }
    handleLinkEvent(e);
  };
  const onSurfaceDragOver = (e: DragEvent): void => {
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
  };
  const onSurfaceDrop = (e: DragEvent): void => {
    e.preventDefault();
    const dt = e.dataTransfer;
    if (!dt) return;
    const target = e.target as HTMLElement | null;
    const droppedFileInput = (
      target && target.tagName === 'INPUT' && (target as HTMLInputElement).type === 'file'
        ? target
        : target?.closest?.('form')?.querySelector('input[type="file"]')
    ) as HTMLInputElement | null;
    const firstFile = dt.files && dt.files.length > 0 ? dt.files[0] : null;
    if (firstFile && typeof firstFile.text === 'function') {
      void firstFile.text().then(async rawText => {
        if (droppedFileInput) {
          if (droppedFileInput.dataset) {
            droppedFileInput.dataset.hrosVfsName = firstFile.name || 'dropped.bin';
            droppedFileInput.dataset.hrosVfsContent = rawText;
            delete droppedFileInput.dataset.hrosVfsPath;
          }
          setVfsPickedBadge(droppedFileInput, `${firstFile.name} (${rawText.length} B)`);
          droppedFileInput.dispatchEvent?.(new Event('change', { bubbles: true }));
          return;
        }
        const installed = await tryInstallDroppedHrapp(firstFile.name, rawText, cb.onRenderPostHtml);
        if (!installed) {
          cb.onRenderPostHtml(
            cb.getCurrentUrl(),
            renderNetworkErrorHtml(cb.getCurrentUrl(), `Dropped file "${firstFile.name}" has no matching upload input and is not a .hrapp package.`),
            'Dropped File'
          );
        }
      }).catch(dropErr => {
        const msg = dropErr instanceof Error ? dropErr.message : String(dropErr);
        cb.onRenderPostHtml(
          cb.getCurrentUrl(),
          renderNetworkErrorHtml(cb.getCurrentUrl(), `Drop failed: ${msg}`),
          'Drop Error'
        );
      });
      return;
    }
    const plain = typeof dt.getData === 'function' ? dt.getData('text/plain').trim() : '';
    if (!plain) return;
    const vfsPayload = plain.startsWith('/') ? readVfsUploadPayload(plain) : null;
    if (droppedFileInput && vfsPayload !== null) {
      const baseName = plain.split('/').pop() || 'upload.hrapp';
      if (droppedFileInput.dataset) {
        droppedFileInput.dataset.hrosVfsPath = plain;
        droppedFileInput.dataset.hrosVfsName = baseName;
        delete droppedFileInput.dataset.hrosVfsContent;
      }
      setVfsPickedBadge(droppedFileInput, `${baseName} (${vfsPayload.length} B)`);
      droppedFileInput.dispatchEvent?.(new Event('change', { bubbles: true }));
    } else if (vfsPayload !== null) {
      const baseName = plain.split('/').pop() || 'dropped.hrapp';
      void tryInstallDroppedHrapp(baseName, vfsPayload, cb.onRenderPostHtml).catch(err => {
        console.warn('[CosmoBrowse] Dropped VFS .hrapp install failed:', err);
      });
    }
  };
  if (typeof viewSurface.addEventListener === 'function') {
    viewSurface.addEventListener('mousedown', onSurfaceMouseDown);
    viewSurface.addEventListener('click', onSurfaceClick);
    viewSurface.addEventListener('dragover', onSurfaceDragOver as EventListener);
    viewSurface.addEventListener('drop', onSurfaceDrop as EventListener);
  }
  const unbindForms = bindBrowserFormSubmissions(
    viewSurface,
    cb.getCurrentUrl,
    url => cb.navigateTo(url, true),
    cb.onRenderPostHtml
  );
  return () => {
    if (typeof viewSurface.removeEventListener === 'function') {
      viewSurface.removeEventListener('mousedown', onSurfaceMouseDown);
      viewSurface.removeEventListener('click', onSurfaceClick);
      viewSurface.removeEventListener('dragover', onSurfaceDragOver as EventListener);
      viewSurface.removeEventListener('drop', onSurfaceDrop as EventListener);
    }
    unbindForms();
  };
}

export function renderBrowserContainerHtml(initialViewportHtml: string = ''): string {
  const content =
    initialViewportHtml ||
    `<div class="browser-loading-splash" style="display:flex;flex-direction:column;align-items:center;justify-content:center;height:100%;color:#444444;font-family:'DejaVu Sans',sans-serif;font-size:12px;padding:30px;text-align:center;"><div style="font-size:15px;font-weight:bold;margin-bottom:6px;color:#003399;">CosmoBrowse</div><div style="font-size:11px;color:#666666;">Connecting...</div></div>`;
  return `<div class="browser-app-container" style="background-color: #ffffff; border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;height:100%;display:flex;flex-direction:column;font-family:'DejaVu Sans',sans-serif;font-size:11px;width:100%;">
      <div class="xp-menubar" style="flex-shrink:0;background-color: #ece9d8; border-bottom:1px solid #d4d0c8;border-radius: 0;box-shadow: none;padding:0 0 0 4px;display:flex;align-items:center;justify-content:space-between;height:21px;box-sizing:border-box;width:100%;">
        <div style="display:flex;align-items:center;gap:10px;color:#000000;font-size:11px;"><span style="width:3px;height:15px;background:#d4d0c8;background-color:#d4d0c8;border-left:1px solid #ffffff;border-right:1px solid #aca899;display:inline-block;"></span><span style="cursor:pointer;"><u>F</u>ile</span><span style="cursor:pointer;"><u>E</u>dit</span><span style="cursor:pointer;"><u>V</u>iew</span><span style="cursor:pointer;">F<u>a</u>vorites</span><span style="cursor:pointer;"><u>T</u>ools</span><span style="cursor:pointer;"><u>H</u>elp</span></div>
        <div class="xp-menubar-throbber" title="CosmoBrowse — HR-OS WebEngine" style="width:32px;height:20px;background:#062233;background-color:#062233;border-left:1px solid #5c6b73;display:flex;align-items:center;justify-content:center;overflow:hidden;">${SVG_ICONS.hrThrobber}</div>
      </div>
      <div class="xp-toolbar browser-toolbar compact-unified-toolbar" style="flex-shrink:0;background-color: #ece9d8; color:#000000;border-bottom:1px solid #d4d0c8;border-radius: 0;box-shadow: none;padding:2px 4px;display:flex;align-items:center;gap:3px;height:32px;box-sizing:border-box;width:100%;">
        <span style="width:3px;height:24px;background:#d4d0c8;background-color:#d4d0c8;border-left:1px solid #ffffff;border-right:1px solid #aca899;display:inline-block;margin-right:2px;"></span>
        <div class="tb-btn b-btn-back" id="bnav-back" title="Back (Alt+Left)" style="display:flex;align-items:center;gap:3px;cursor:pointer;padding:2px 4px;border-radius: 0;color:#000000;">${SVG_ICONS.back}<span style="font-size:11px;color:#000000;">Back</span><span style="font-size:8px;color:#444444;">▾</span></div>
        <div class="tb-btn b-btn-fwd" id="bnav-fwd" title="Forward (Alt+Right)" style="display:flex;align-items:center;gap:2px;cursor:pointer;padding:2px 4px;color:#000000;">${SVG_ICONS.forward}<span style="font-size:8px;color:#444444;">▾</span></div>
        <div class="tb-btn" id="bnav-stop" title="Stop" style="display:flex;align-items:center;gap:3px;cursor:pointer;padding:2px 4px;color:#000000;">${SVG_ICONS.closeRed}<span style="font-size:11px;color:#000000;">Stop</span></div>
        <div class="tb-btn b-btn-reload b-btn-refresh" id="bnav-reload" title="Refresh (F5 / Ctrl+R)" style="display:flex;align-items:center;gap:3px;cursor:pointer;padding:2px 4px;color:#000000;">${SVG_ICONS.reload}<span style="font-size:11px;color:#000000;">Refresh</span></div>
        <div class="tb-btn b-btn-home" id="bnav-home" title="Home" style="display:flex;align-items:center;gap:3px;cursor:pointer;padding:2px 4px;color:#000000;">${SVG_ICONS.home}<span style="font-size:11px;color:#000000;">Home</span></div>
        <div style="height:20px;width:1px;background:#aca899;background-color:#aca899;margin:0 2px;"></div>
        <div class="tb-btn" id="bnav-search" title="Find on This Page / Web Search (Ctrl+F)" style="display:flex;align-items:center;gap:3px;cursor:pointer;padding:2px 4px;color:#000000;">${SVG_ICONS.xpTbSearch}<span style="font-size:11px;color:#000000;">Search</span></div>
        <div class="tb-btn" id="bnav-favorites" title="Toggle Favorites Bar" style="display:flex;align-items:center;gap:3px;cursor:pointer;padding:2px 4px;color:#000000;">${SVG_ICONS.star}<span style="font-size:11px;color:#000000;">Favorites</span></div>
        <div class="tb-btn" id="bnav-media" title="Open Media &amp; Audio Hub (about:media)" style="display:flex;align-items:center;gap:3px;cursor:pointer;padding:2px 4px;color:#000000;">${SVG_ICONS.media}<span style="font-size:11px;color:#000000;">Media</span></div>
      </div>
      <div class="xp-addressbar browser-omnibox-wrapper" style="flex:0 0 25px;max-height:25px;background: #ece9d8; background-color: #ece9d8; border-bottom:1px solid #d4d0c8;border-radius: 0;box-shadow: none;padding:2px 6px 2px 4px;display:flex;align-items:center;gap:5px;height:25px;box-sizing:border-box;width:100%;">
        <span style="width:3px;height:18px;background:#d4d0c8;background-color:#d4d0c8;border-left:1px solid #ffffff;border-right:1px solid #aca899;display:inline-block;"></span>
        <span style="color:#444444;font-size:11px;">A<u>d</u>dress</span>
        <div class="bnav-url-box" style="flex:1;min-width:0;height:20px;background:#ffffff;background-color:#ffffff;border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;display:flex;align-items:center;padding:0 2px 0 3px;gap:4px;overflow:hidden;">
          ${SVG_ICONS.xpAddressIcon || SVG_ICONS.lock}
          <input type="text" id="bnav-url" class="browser-omnibox" value="${BROWSER_URLS.DEFAULT_HOME}" spellcheck="false" style="flex:1;min-width:0;width:100%;height:16px;min-height:0;line-height:16px;padding:0;margin:0;border:none;outline:none;font-family:'DejaVu Sans',sans-serif;font-size:11px;color:#000000;background:#ffffff;background-color:#ffffff;box-sizing:border-box;" />
          <button id="browser-zoom-pill" type="button" title="Reset zoom (Ctrl+0)" data-zoom-pct="100" style="display:none;align-items:center;justify-content:center;min-width:34px;height:16px;padding:0 4px;margin:0;background:#eef4fc;background-color:#eef4fc;border:none;color:#1e3a8a;font-family:'DejaVu Sans',sans-serif;font-size:10px;font-weight:bold;font-variant-numeric:tabular-nums;line-height:1;cursor:pointer;flex-shrink:0;white-space:nowrap;">100%</button>
          <button id="bnav-bookmark-star" title="Bookmark This Page to ExFAT (/mnt/exfat/bookmarks.json)" style="background:none;border:none;color:#d97706;font-size:12px;line-height:1;cursor:pointer;padding:0 2px;">&#9733;</button>
          <span id="bnav-history-btn" title="Recent Addresses &amp; Favorites" style="width:15px;height:16px;background:#c1d2ee;background-color:#c1d2ee;border:1px solid #7f9db9;color:#1e395b;font-size:9px;display:flex;align-items:center;justify-content:center;cursor:pointer;">▾</span>
        </div>
        <div id="bnav-go" style="display:flex;align-items:center;gap:4px;cursor:pointer;padding:1px 6px;background:#ece9d8;background-color:#ece9d8;color:#000000;border:1px solid #d4d0c8;border-radius: 0;box-shadow: none;font-size:11px;">${SVG_ICONS.goArrow}<span style="color:#000000;font-size:11px;">Go</span></div>
        <div class="browser-compact-bookmarks" style="display:none;align-items:center;gap:4px;">
          <a class="bm-pill active" href="#" data-url="${BROWSER_URLS.DEFAULT_HOME}" style="color:#ffffff;text-decoration:none;font-size:10.5px;padding:1px 4px;">Home</a>
          <a class="bm-pill" href="#" data-url="${BROWSER_URLS.TEST_DASHBOARD}" style="color:#cbd5e1;text-decoration:none;font-size:10.5px;padding:1px 4px;">Dash</a>
          <a class="bm-pill" href="#" data-url="${BROWSER_URLS.ACID2}" style="color:#cbd5e1;text-decoration:none;font-size:10.5px;padding:1px 4px;">Acid2</a>
          <a class="bm-pill" href="#" data-url="${BROWSER_URLS.ASYNC_FETCH}" style="color:#cbd5e1;text-decoration:none;font-size:10.5px;padding:1px 4px;">APIs</a>
        </div>
      </div>
      <div class="browser-tab-strip integrated-tab-header" id="browser-tab-strip" style="display:flex;align-items:flex-end;justify-content:flex-start;flex-wrap:nowrap;overflow:hidden;height:23px;max-height:23px;flex-shrink:0;background: #d4d0c8; background-color: #d4d0c8; padding:2px 6px 0 6px;gap:2px;border-bottom:1px solid #7f9db9;box-sizing:border-box;width:100%;">
        <div class="b-tab active" data-tab-id="tab-1" data-url="${BROWSER_URLS.DEFAULT_HOME}" style="background: #ffffff; background-color: #ffffff; color:#000000;border:1px solid #7f9db9;border-top:2px solid #e68a00;border-bottom:none;font-weight:bold;padding:2px 8px;height:21px;max-height:24px;min-width:0;overflow:hidden;white-space:nowrap;box-sizing:border-box;font-size:11px;display:flex;align-items:center;gap:5px;cursor:pointer;">${SVG_ICONS.tabWiki}<span class="b-tab-title" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;">Start Page</span><button class="b-tab-close" style="background:none;border:none;font-size:9px;color:#666666;cursor:pointer;padding:0 1px;flex-shrink:0;">${SVG_ICONS.close}</button></div>
        <button class="b-tab-plus browser-add-tab-btn" id="browser-add-tab-btn" style="background:#ece9d8;background-color:#ece9d8;border:1px solid #919b9c;border-bottom:none;width:20px;height:20px;flex-shrink:0;display:flex;align-items:center;justify-content:center;cursor:pointer;font-weight:bold;color:#333333;font-size:12px;" title="New Tab (Ctrl+T)">+</button>
      </div>
      <div id="browser-find-bar" style="display:none;flex:0 0 23px;height:23px;background-color:#fefce8;border-bottom:1px solid #ca8a04;padding:2px 8px;align-items:center;gap:6px;box-sizing:border-box;width:100%;">
        <span style="font-size:10px;font-weight:bold;color:#854d0e;">Find:</span>
        <input id="browser-find-input" type="text" placeholder="Search page or web..." style="width:160px;height:18px;border:1px solid #ca8a04;background-color:#ffffff;color:#0f172a;font-size:10.5px;padding:1px 5px;outline:none;" />
        <button id="browser-find-prev" title="Previous match" aria-label="Previous match" style="display:inline-flex;align-items:center;justify-content:center;background-color:#ece9d8;border:1px solid #7f9db9;color:#334155;width:20px;height:18px;padding:0;cursor:pointer;">${VS6_SVG_ICONS.chevronUp}</button>
        <button id="browser-find-next" title="Next match" aria-label="Next match" style="display:inline-flex;align-items:center;justify-content:center;background-color:#ece9d8;border:1px solid #7f9db9;color:#334155;width:20px;height:18px;padding:0;cursor:pointer;">${VS6_SVG_ICONS.chevronDown}</button>
        <button id="browser-find-web" title="Search the web for this query" aria-label="Search Web" style="display:inline-flex;align-items:center;gap:3px;background-color:#dbeafe;border:1px solid #5b7ea8;color:#0f2b5b;font-size:10px;height:18px;padding:0 5px;cursor:pointer;font-weight:bold;">${VS6_SVG_ICONS.webGlobe}<span>Web</span></button>
        <span id="browser-find-count" style="font-size:10px;color:#713f12;font-variant-numeric:tabular-nums;">0 matches</span>
        <span style="flex:1;"></span>
        <button id="browser-find-close" title="Close Find bar" aria-label="Close" style="display:inline-flex;align-items:center;justify-content:center;background-color:#ece9d8;border:1px solid #7f9db9;color:#334155;width:20px;height:18px;padding:0;cursor:pointer;">${VS6_SVG_ICONS.closeX}</button>
      </div>
      <div id="browser-favorites-bar" style="display:none;flex:0 0 24px;height:24px;background-color:#eef4fc;border-bottom:1px solid #7f9db9;padding:2px 8px;align-items:center;gap:6px;box-sizing:border-box;width:100%;"></div>
      <div class="browser-viewport" id="browser-view-surface" style="position:relative;--hros-page-rem:16px;flex:1;min-height:200px;max-width:none;margin:0;background: #ffffff; background-color: #ffffff; border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;color:#202122;padding:0;width:100%;overflow-y:auto;user-select:text;-webkit-user-select:text;">${content}</div>
      <div class="xp-statusbar" style="flex-shrink:0;background: #ece9d8; background-color: #ece9d8; border:1px solid #ece9d8;border-top:1px solid #d4d0c8;border-radius: 0;box-shadow: none;height:20px;padding:2px 8px;display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:11px;color:#333333;box-sizing:border-box;width:100%;overflow:hidden;">
        <div style="display:flex;align-items:center;gap:5px;flex:1;min-width:0;overflow:hidden;">${SVG_ICONS.globe}<span id="bnav-status-text" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0;">Done</span></div>
        <div style="display:flex;align-items:center;gap:8px;flex-shrink:0;">
          <div id="bnav-progress" style="width:70px;height:10px;border:1px solid #7f9db9;border-radius: 0;box-shadow: none;background:#ffffff;display:none;"><div id="bnav-progress-inner" style="height:100%;background:#388e3c;width:0%;"></div></div>
          <button id="bnav-cookies-btn" title="Isolated cookie jar for this tab (click to clear)" style="background:none;border:none;border-left:1px solid #aca899;padding:0 0 0 8px;margin:0;color:#333333;font-family:'DejaVu Sans',sans-serif;font-size:10.5px;font-variant-numeric:tabular-nums;cursor:pointer;white-space:nowrap;">Jar: 0</button>
          <div id="bnav-security-wrap" style="display:flex;align-items:center;gap:4px;border-left:1px solid #aca899;padding-left:8px;white-space:nowrap;"><span id="bnav-security-icon" style="display:inline-flex;align-items:center;">${SVG_ICONS.xpSecurityShield}</span><span id="bnav-security-label">TLS 1.3</span></div>
        </div>
      </div>
    </div>`;
}

const BROWSER_CSS_CACHE_MAX = 12;
const BROWSER_EXT_CSS_CACHE = new Map<string, string>();

function rewriteExternalCssRelativeUrls(rawCss: string, cssUrl: string): string {
  try {
    const parsed = new URL(cssUrl);
    const proto = parsed.protocol;
    const origin = `${proto}//${parsed.host}`;
    return rawCss
      .replace(/url\(\s*"\/\//gi, `url("${proto}//`)
      .replace(/url\(\s*'\/\//gi, `url('${proto}//`)
      .replace(/url\(\s*\/\//gi, `url(${proto}//`)
      .replace(/url\(\s*"\//gi, `url("${origin}/`)
      .replace(/url\(\s*'\//gi, `url('${origin}/`)
      .replace(/url\(\s*\//gi, `url(${origin}/`);
  } catch (err) {
    console.warn('[CosmoBrowse] Failed to parse stylesheet URL:', cssUrl, err);
    return rawCss;
  }
}

/**
 * Fetches, caches, sanitizes, and scopes `<link rel="stylesheet">` stylesheets directly inside
 * CosmoBrowse before DOM mount, avoiding FOUC and redundant Servo Stylo/WebRender cascades.
 */
export async function fetchScopedExternalStylesHtml(
  rawHtml: string,
  pageUrl: string
): Promise<string> {
  if (!rawHtml || !/^https?:\/\//i.test(pageUrl) || typeof fetch !== 'function') return '';
  const linkRe = /<link\b[^>]*\brel\s*=\s*(?:"[^"]*\bstylesheet\b[^"]*"|'[^']*\bstylesheet\b[^']*'|stylesheet\b)[^>]*>/gi;
  const hrefRe = /\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/i;
  const seen = new Set<string>();
  const sheetUrls: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = linkRe.exec(rawHtml)) !== null) {
    const hm = hrefRe.exec(match[0]);
    if (!hm) continue;
    const rawHref = decodeHtml5AttributeValueExact((hm[1] || hm[2] || hm[3] || '').trim());
    if (!rawHref || /^data:/i.test(rawHref)) continue;
    let absUrl = '';
    try {
      absUrl = new URL(rawHref, pageUrl).href;
    } catch (err) {
      console.warn('[CosmoBrowse] Skipping invalid stylesheet href:', rawHref, err);
      continue;
    }
    if (seen.has(absUrl)) continue;
    if (isDangerousOrPrivilegedBrowserUri(absUrl, pageUrl) || isSsrfSubresourceBrowserUri(absUrl, pageUrl)) continue;
    seen.add(absUrl);
    sheetUrls.push(absUrl);
  }
  const blocks: string[] = [];
  for (const cssUrl of sheetUrls) {
    const cached = BROWSER_EXT_CSS_CACHE.get(cssUrl);
    if (cached !== undefined) {
      if (cached) blocks.push(cached);
      continue;
    }
    try {
      const res = await fetch(cssUrl);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const cssText = await res.text();
      const resolved = rewriteExternalCssRelativeUrls(cssText, cssUrl);
      const scoped = sanitizeCssStyleBlock(resolved, cssUrl, '#browser-view-surface');
      if (BROWSER_EXT_CSS_CACHE.size >= BROWSER_CSS_CACHE_MAX) {
        const oldestKey = BROWSER_EXT_CSS_CACHE.keys().next().value;
        if (oldestKey !== undefined) BROWSER_EXT_CSS_CACHE.delete(oldestKey);
      }
      BROWSER_EXT_CSS_CACHE.set(cssUrl, scoped);
      if (scoped) blocks.push(scoped);
    } catch (err) {
      console.warn('[CosmoBrowse] Stylesheet fetch failed:', cssUrl, err);
    }
  }
  return blocks.length > 0 ? `<style data-hros-ext-css="1">${blocks.join('\n')}</style>` : '';
}
