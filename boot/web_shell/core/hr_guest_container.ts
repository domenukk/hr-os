/**
 * Sandboxed Guest Container HTML5 Document Builder (`window.hrOs` Guest SDK)
 */

import { escapeHtml, HrApiResponse, HR_RPC_TYPES, WindowManagerInterface } from './types';
import { dispatchGuestApiRequest } from './hr_guest_api';
import { ExtendedGuestCapability, HR_APP_BUS, buildGuestBusMessageHandlerScript, buildGuestBusSdkScript, dispatchExtendedGuestRpc } from './hr_app_bus';
import { VFS_INSTANCE, clearVfsBinaryBytes, getVfsBinaryBytes, setVfsBinaryBytes } from './vfs';
import { EXFAT_SERVICE } from './exfat_service';
import type { WasmCompiledHrModule } from './hr_wasm_backend';
import type { HrAppManifest, HrAppPackage } from './hr_sdk';

export interface GuestRpcHostDeps {
  manifest: HrAppManifest;
  iframe: HTMLIFrameElement;
  activeWm: WindowManagerInterface;
  compiledWasmMod: WasmCompiledHrModule;
  drainWasmPrintBuffer?: () => string[];
  rpcToken?: string;
  mirrorSurface?: HTMLElement | null;
  onShowToast: (appName: string, message: string, level?: string) => void;
  onPlayTone?: (freqHz: number, durationMs: number, volume?: number) => void;
  onSystemApiGet?: (path: string) => Promise<HrApiResponse<unknown>>;
  onNativeApiRequest?: (method: 'GET' | 'POST', path: string, payload: unknown) => Promise<HrApiResponse<unknown>>;
  getLiveSysStats: () => { memoryUsedMb: number; memoryTotalMb: number; osLabel: string; arch: string };
}

export type GuestCapability = ExtendedGuestCapability;

const MAX_GUEST_MIRROR_ITEMS = 128;
const MAX_GUEST_MIRROR_TEXT_LEN = 4096;
const MAX_GUEST_TITLE_LEN = 512;
const MAX_GUEST_NOTIFY_LEN = 4096;
const MAX_GUEST_ACTION_LEN = 512;
const MAX_GUEST_RPC_PATH_LEN = 4096;
const MAX_GUEST_VFS_WRITE_BYTES = 16 * 1024 * 1024;
const MAX_GUEST_RPC_PER_WINDOW = 10000;
const GUEST_RPC_RATE_WINDOW_MS = 1000;
const SAFE_GUEST_MIRROR_ID_RE = /^[a-zA-Z0-9_-]{1,32}$/;
const SAFE_GUEST_FN_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const REQUIRED_IFRAME_SANDBOX_POLICY = 'allow-scripts';

export function mintGuestRpcCapabilityToken(): string {
  const bytes = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes);
  } else {
    // Deterministic build-time static extraction environment lacks runtime RPC frames; return non-empty sentinel
    let state = (Date.now() ^ 0x9e3779b9) >>> 0;
    for (let i = 0; i < bytes.length; i++) {
      state ^= state << 13;
      state ^= state >>> 17;
      state ^= state << 5;
      bytes[i] = state & 0xff;
    }
  }
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function constantTimeTokenEquals(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length === 0 || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function hasGuestCapability(manifest: HrAppManifest, required: GuestCapability): boolean {
  const perms = manifest.permissions;
  if (!Array.isArray(perms)) return false;
  if (perms.includes(required)) return true;
  if ((required === 'vfs:read' || required === 'vfs:write') && perms.includes('vfs')) return true;
  return false;
}

function isStrictOpaqueSandboxedIframe(iframe: HTMLIFrameElement): boolean {
  if (!iframe || typeof iframe.getAttribute !== 'function') return true;
  const rawSandbox = iframe.getAttribute('sandbox');
  if (rawSandbox === null) return false;
  const tokens = rawSandbox.trim().toLowerCase().split(/\s+/).filter(Boolean);
  return tokens.length === 1 && tokens[0] === REQUIRED_IFRAME_SANDBOX_POLICY;
}
const SVG_XMLNS_URI = 'http://www.w3.org/2000/svg';
const MAX_ICON_SVG_LEN = 65536;
const MAX_ICON_SVG_NODES = 256;
const MAX_ICON_SVG_DEPTH = 16;
const SAFE_SVG_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const SAFE_SVG_LOCAL_URL_RE = /^url\(#([A-Za-z0-9_-]{1,64})\)$/;
const SAFE_SVG_COLOR_RE =
  /^(?:none|currentColor|transparent|#[0-9a-fA-F]{3,8}|[a-zA-Z]{2,24}|(?:rgba?|hsla?)\(\s*[0-9.%\s,+-]{3,40}\))$/;
const SAFE_SVG_LEN_RE = /^[+-]?(?:\d+\.?\d*|\.\d+)(?:px|%|em|rem|pt)?$/;
const SAFE_SVG_OPACITY_RE = /^(?:\d+\.?\d*|\.\d+)%?$/;
const SAFE_SVG_VIEWBOX_RE = /^\s*[+-]?(?:\d+\.?\d*|\.\d+)(?:[\s,]+[+-]?(?:\d+\.?\d*|\.\d+)){3}\s*$/;
const SAFE_SVG_TRANSFORM_RE = /^(?:\s*(?:matrix|translate|scale|rotate|skewX|skewY)\(\s*[0-9eE.,+\-\s]+\)\s*)+$/;
const ALLOWED_SVG_ICON_TAGS: ReadonlyMap<string, string> = new Map([
  ['svg', 'svg'], ['g', 'g'], ['path', 'path'], ['rect', 'rect'], ['circle', 'circle'],
  ['ellipse', 'ellipse'], ['line', 'line'], ['polyline', 'polyline'], ['polygon', 'polygon'],
  ['defs', 'defs'], ['lineargradient', 'linearGradient'], ['radialgradient', 'radialGradient'],
  ['stop', 'stop'], ['clippath', 'clipPath'],
]);
const ALLOWED_SVG_ICON_ATTRS: ReadonlyMap<string, string> = new Map([
  ['xmlns', 'xmlns'], ['width', 'width'], ['height', 'height'], ['viewbox', 'viewBox'],
  ['fill', 'fill'], ['fill-opacity', 'fill-opacity'], ['fill-rule', 'fill-rule'],
  ['stroke', 'stroke'], ['stroke-width', 'stroke-width'], ['stroke-linecap', 'stroke-linecap'],
  ['stroke-linejoin', 'stroke-linejoin'], ['stroke-dasharray', 'stroke-dasharray'],
  ['stroke-opacity', 'stroke-opacity'], ['opacity', 'opacity'], ['d', 'd'],
  ['x', 'x'], ['y', 'y'], ['x1', 'x1'], ['y1', 'y1'], ['x2', 'x2'], ['y2', 'y2'],
  ['cx', 'cx'], ['cy', 'cy'], ['r', 'r'], ['rx', 'rx'], ['ry', 'ry'], ['points', 'points'],
  ['transform', 'transform'], ['offset', 'offset'], ['stop-color', 'stop-color'],
  ['stop-opacity', 'stop-opacity'], ['id', 'id'], ['gradientunits', 'gradientUnits'],
  ['gradienttransform', 'gradientTransform'], ['clippathunits', 'clipPathUnits'], ['clip-path', 'clip-path'],
]);
const SVG_ICON_LEN_ATTRS: ReadonlySet<string> = new Set([
  'width', 'height', 'x', 'y', 'x1', 'y1', 'x2', 'y2', 'cx', 'cy', 'r', 'rx', 'ry', 'stroke-width', 'offset',
]);
const SVG_ICON_OPACITY_ATTRS: ReadonlySet<string> = new Set(['opacity', 'fill-opacity', 'stroke-opacity', 'stop-opacity']);

interface ParsedSvgIconNode {
  tag: string;
  attrs: Array<[string, string]>;
  children: ParsedSvgIconNode[];
}

function decodeSvgXmlAttrValue(raw: string): string | null {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '&') {
      const semi = raw.indexOf(';', i + 1);
      if (semi < 0 || semi - i > 12) return null;
      const ent = raw.slice(i + 1, semi);
      if (ent === 'amp') out += '&';
      else if (ent === 'quot') out += '"';
      else if (ent === 'apos') out += "'";
      else if (ent === 'lt' || ent === 'gt') return null;
      else if (/^#[0-9]{1,6}$/.test(ent) || /^#[xX][0-9a-fA-F]{1,5}$/.test(ent)) {
        const cp = ent[1] === 'x' || ent[1] === 'X' ? parseInt(ent.slice(2), 16) : parseInt(ent.slice(1), 10);
        if (cp < 0x20 || cp === 0x7f || cp === 0x3c || cp === 0x3e || cp === 0x5c || (cp >= 0xd800 && cp <= 0xdfff)) return null;
        out += String.fromCodePoint(cp);
      } else return null;
      i = semi;
      continue;
    }
    const c = raw.charCodeAt(i);
    if (c === 0x09 || c === 0x0a || c === 0x0d) { out += ' '; continue; }
    if (c < 0x20 || c === 0x7f || ch === '<' || ch === '>' || ch === '\\') return null;
    out += ch;
  }
  return out;
}

let svgIconNamespaceSeq = 0;

function nextSvgIconNamespace(): string {
  svgIconNamespaceSeq = (svgIconNamespaceSeq + 1) >>> 0;
  return `hricon-${svgIconNamespaceSeq.toString(36)}`;
}

function validateSvgIconAttr(
  tag: string, name: string, val: string, nsPrefix: string, declaredIds: ReadonlySet<string>
): string | null {
  const trimmed = val.trim();
  if (!trimmed) return null;
  if (name === 'xmlns') return tag === 'svg' && trimmed === SVG_XMLNS_URI ? SVG_XMLNS_URI : null;
  if (name === 'id') return SAFE_SVG_ID_RE.test(trimmed) ? `${nsPrefix}-${trimmed}` : null;
  if (name === 'clip-path') {
    if (trimmed === 'none') return 'none';
    const m = SAFE_SVG_LOCAL_URL_RE.exec(trimmed);
    return m && declaredIds.has(m[1]) ? `url(#${nsPrefix}-${m[1]})` : null;
  }
  if (name === 'fill' || name === 'stroke') {
    if (/url/i.test(trimmed)) {
      const m = SAFE_SVG_LOCAL_URL_RE.exec(trimmed);
      return m && declaredIds.has(m[1]) ? `url(#${nsPrefix}-${m[1]})` : null;
    }
    return SAFE_SVG_COLOR_RE.test(trimmed) ? trimmed : null;
  }
  if (/url/i.test(trimmed)) return null;
  if (name === 'stop-color') return SAFE_SVG_COLOR_RE.test(trimmed) ? trimmed : null;
  if (SVG_ICON_LEN_ATTRS.has(name)) return SAFE_SVG_LEN_RE.test(trimmed) ? trimmed : null;
  if (SVG_ICON_OPACITY_ATTRS.has(name)) return SAFE_SVG_OPACITY_RE.test(trimmed) ? trimmed : null;
  if (name === 'viewBox') return SAFE_SVG_VIEWBOX_RE.test(trimmed) ? trimmed.replace(/\s+/g, ' ') : null;
  if (name === 'd') return trimmed.length <= 16384 && /^[MmZzLlHhVvCcSsQqTtAa0-9eE.,+\-\s]+$/.test(trimmed) ? trimmed : null;
  if (name === 'points') return trimmed.length <= 8192 && /^[0-9eE.,+\-\s]+$/.test(trimmed) ? trimmed : null;
  if (name === 'stroke-dasharray') return /^(?:none|[0-9.,%\s]+)$/.test(trimmed) ? trimmed : null;
  if (name === 'fill-rule') return trimmed === 'nonzero' || trimmed === 'evenodd' ? trimmed : null;
  if (name === 'stroke-linecap') return trimmed === 'butt' || trimmed === 'round' || trimmed === 'square' ? trimmed : null;
  if (name === 'stroke-linejoin') return /^(?:miter|round|bevel|arcs|miter-clip)$/.test(trimmed) ? trimmed : null;
  if (name === 'gradientUnits' || name === 'clipPathUnits') {
    return trimmed === 'userSpaceOnUse' || trimmed === 'objectBoundingBox' ? trimmed : null;
  }
  if (name === 'transform' || name === 'gradientTransform') return SAFE_SVG_TRANSFORM_RE.test(trimmed) ? trimmed : null;
  return null;
}

/** Strictly parses a single-root static geometry/gradient `<svg>` icon; returns `fallback` on any violation. */
export function sanitizeSvgIconStrict(raw: string, fallback: string): string {
  if (typeof raw !== 'string') return fallback;
  const src = raw.trim();
  if (!src || src.length > MAX_ICON_SVG_LEN) return fallback;
  if (src === fallback) return fallback;
  if (src[0] !== '<' || src.includes('<!--') || src.includes('<!') || src.includes('<?')) return fallback;

  const declaredIds = new Set<string>();
  const stack: ParsedSvgIconNode[] = [];
  let root: ParsedSvgIconNode | null = null;
  let nodeCount = 0;
  let pos = 0;
  const isWs = (c: string): boolean => c === ' ' || c === '\t' || c === '\n' || c === '\r';

  while (pos < src.length) {
    while (pos < src.length && isWs(src[pos])) pos++;
    if (pos >= src.length) break;
    if (root !== null && stack.length === 0) return fallback;
    if (src[pos] !== '<') return fallback;
    pos++;
    if (pos >= src.length) return fallback;
    if (src[pos] === '/') {
      pos++;
      const nameStart = pos;
      while (pos < src.length && /[A-Za-z0-9]/.test(src[pos])) pos++;
      const canonEnd = ALLOWED_SVG_ICON_TAGS.get(src.slice(nameStart, pos).toLowerCase());
      while (pos < src.length && isWs(src[pos])) pos++;
      if (!canonEnd || src[pos] !== '>' || stack.length === 0 || stack[stack.length - 1].tag !== canonEnd) {
        return fallback;
      }
      stack.pop();
      pos++;
      continue;
    }
    const nameStart = pos;
    while (pos < src.length && /[A-Za-z0-9]/.test(src[pos])) pos++;
    const canonTag = ALLOWED_SVG_ICON_TAGS.get(src.slice(nameStart, pos).toLowerCase());
    if (!canonTag || (root === null ? canonTag !== 'svg' : canonTag === 'svg')) return fallback;
    if (++nodeCount > MAX_ICON_SVG_NODES || stack.length >= MAX_ICON_SVG_DEPTH) return fallback;

    const attrs: Array<[string, string]> = [];
    const seenAttrs = new Set<string>();
    let selfClosing = false;
    while (pos < src.length) {
      while (pos < src.length && isWs(src[pos])) pos++;
      if (pos >= src.length) return fallback;
      if (src[pos] === '>') { pos++; break; }
      if (src[pos] === '/' && src[pos + 1] === '>') { selfClosing = true; pos += 2; break; }
      const attrStart = pos;
      while (pos < src.length && /[A-Za-z0-9_:-]/.test(src[pos])) pos++;
      if (pos === attrStart) return fallback;
      const rawAttr = src.slice(attrStart, pos).toLowerCase();
      if (rawAttr.startsWith('on')) return fallback;
      const canonAttr = ALLOWED_SVG_ICON_ATTRS.get(rawAttr);
      if (!canonAttr || seenAttrs.has(canonAttr)) return fallback;
      seenAttrs.add(canonAttr);
      while (pos < src.length && isWs(src[pos])) pos++;
      if (src[pos] !== '=') return fallback;
      pos++;
      while (pos < src.length && isWs(src[pos])) pos++;
      const q = src[pos];
      if (q !== '"' && q !== "'") return fallback;
      pos++;
      const valStart = pos;
      while (pos < src.length && src[pos] !== q) pos++;
      if (pos >= src.length) return fallback;
      const decoded = decodeSvgXmlAttrValue(src.slice(valStart, pos));
      if (decoded === null) return fallback;
      pos++;
      if (canonAttr === 'id') {
        const cleanId = decoded.trim();
        if (!SAFE_SVG_ID_RE.test(cleanId) || declaredIds.has(cleanId)) return fallback;
        declaredIds.add(cleanId);
      }
      attrs.push([canonAttr, decoded]);
    }
    const node: ParsedSvgIconNode = { tag: canonTag, attrs, children: [] };
    if (root === null) root = node;
    else stack[stack.length - 1].children.push(node);
    if (!selfClosing) stack.push(node);
  }

  if (!root || stack.length !== 0) return fallback;
  const nsPrefix = declaredIds.size > 0 ? nextSvgIconNamespace() : '';
  const renderNode = (node: ParsedSvgIconNode): string | null => {
    const outAttrs: string[] = [];
    if (node.tag === 'svg') outAttrs.push(`xmlns="${SVG_XMLNS_URI}"`);
    for (const [k, v] of node.attrs) {
      const checked = validateSvgIconAttr(node.tag, k, v, nsPrefix, declaredIds);
      if (checked === null) return null;
      if (node.tag === 'svg' && k === 'xmlns') continue;
      outAttrs.push(`${k}="${escapeGuestHtml(checked)}"`);
    }
    const attrPart = outAttrs.length > 0 ? ` ${outAttrs.join(' ')}` : '';
    if (node.children.length === 0 && node.tag !== 'svg') return `<${node.tag}${attrPart}/>`;
    let inner = '';
    for (const child of node.children) {
      const rendered = renderNode(child);
      if (rendered === null) return null;
      inner += rendered;
    }
    return `<${node.tag}${attrPart}>${inner}</${node.tag}>`;
  };
  return renderNode(root) ?? fallback;
}

function escapeGuestHtml(raw: string): string {
  return String(raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function serializeInlineScriptJson(value: unknown): string {
  return JSON.stringify(value)
    .replace(/&/g, '\\u0026')
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e');
}

export function escapeInlineStyleTagCss(rawCss: string): string {
  return String(rawCss || '')
    .replace(/<\/(style)/gi, '\\3c /$1')
    .replace(/<!--/g, '\\3c !--');
}

export function escapeInlineScriptTagJs(rawScript: string): string {
  return String(rawScript || '')
    .replace(/<\/(script)/gi, '<\\/$1')
    .replace(/<!--/g, '\\x3c!--')
    .replace(/-->/g, '--\\x3e')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

export function applyWindowAndTaskbarTitle(
  activeWm: WindowManagerInterface,
  appId: string,
  rawTitle: unknown
): void {
  const safeTitle = String(rawTitle ?? '');
  const winState = typeof activeWm.getWindow === 'function' ? activeWm.getWindow(appId) : undefined;
  if (winState) {
    winState.title = safeTitle;
  }
  const winEl =
    winState?.element ||
    (typeof document !== 'undefined'
      ? document.getElementById(`win-${appId}`) || document.querySelector(`[data-window-id="${appId}"]`)
      : null);
  if (winEl && typeof winEl.querySelector === 'function') {
    const titleSpan = winEl.querySelector('.window-title > span:last-child');
    if (titleSpan && !titleSpan.classList?.contains('window-title-icon')) {
      titleSpan.textContent = safeTitle;
    } else {
      const titleRoot = winEl.querySelector('.window-title');
      if (titleRoot && !titleRoot.querySelector('.window-title-icon')) {
        titleRoot.textContent = safeTitle;
      }
    }
  }
  const tbBtn =
    winState?.taskbarButton ||
    (typeof document !== 'undefined' ? document.getElementById(`tb-${appId}`) : null);
  if (tbBtn && typeof tbBtn.querySelector === 'function') {
    const tbTitle = tbBtn.querySelector('.tb-tab-title') || tbBtn.querySelector('span:last-child');
    if (tbTitle && !tbTitle.classList?.contains('tb-tab-icon')) {
      tbTitle.textContent = safeTitle;
    }
  }
}

export function sanitizeServoGuestHtml(rawHtml: string): string {
  if (typeof window !== 'undefined' && typeof window.__hros_sanitize_browser_html === 'function') {
    return window.__hros_sanitize_browser_html(rawHtml);
  }
  let cur = String(rawHtml || '');
  for (let pass = 0; pass < 8; pass++) {
    const next = cur
      .replace(/<(script|iframe|object|embed|applet|base|meta|link|foreignobject|feimage|style)\b[^>]*>[\s\S]*?<\/\1>/gi, '')
      .replace(/<\/?(?:script|iframe|object|embed|applet|base|meta|link|foreignobject|feimage|style)\b[^>]*>/gi, '')
      .replace(/\s+on[a-z0-9_-]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
      .replace(/\s+(?:srcdoc|sandbox|allow|ping|attributionsrc|formaction)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
      .replace(/\s+(?:href|src|xlink:href|action|filter|fill|stroke|clip-path|mask)\s*=\s*(?:"\s*(?:javascript:|vbscript:|data:(?!image\/png)|file:|url\()[^"]*"|'\s*(?:javascript:|vbscript:|data:(?!image\/png)|file:|url\()[^']*')/gi, '');
    if (next === cur) break;
    cur = next;
  }
  return cur;
}

export function sanitizeServoGuestCss(rawCss: string, scopeRoot: string): string {
  if (typeof window !== 'undefined' && typeof window.__hros_sanitize_css_block === 'function') {
    return window.__hros_sanitize_css_block(rawCss, undefined, scopeRoot);
  }
  return String(rawCss || '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/@(?:import|charset)\b[^;{}]*;?/gi, '')
    .replace(/\b(?:url|src|image-set|expression)\s*\([^)]*\)/gi, 'none')
    .replace(/\bposition\s*:\s*fixed\b/gi, 'position: absolute')
    .replace(/</g, '\\3c ');
}

export interface DirectMountTimerTracker {
  setTimeout: (cb: unknown, delay?: number, ...args: unknown[]) => ReturnType<typeof setTimeout> | number;
  clearTimeout: (handle: ReturnType<typeof setTimeout> | number | undefined) => void;
  setInterval: (cb: unknown, delay?: number, ...args: unknown[]) => ReturnType<typeof setInterval> | number;
  clearInterval: (handle: ReturnType<typeof setInterval> | number | undefined) => void;
  registerDisposer: (fn: () => void) => void;
  dispose: () => void;
  reset: () => void;
  activeCount: () => number;
}

export function createDirectMountTimerTracker(): DirectMountTimerTracker {
  const activeTimeouts = new Set<ReturnType<typeof setTimeout>>();
  const activeIntervals = new Set<ReturnType<typeof setInterval>>();
  const extraDisposers = new Set<() => void>();
  let disposed = false;

  const clearTrackedTimeout = (handle: ReturnType<typeof setTimeout> | number | undefined): void => {
    if (handle === undefined) return;
    activeTimeouts.delete(handle as ReturnType<typeof setTimeout>);
    if (typeof clearTimeout === 'function') clearTimeout(handle as ReturnType<typeof setTimeout>);
  };
  const clearTrackedInterval = (handle: ReturnType<typeof setInterval> | number | undefined): void => {
    if (handle === undefined) return;
    activeIntervals.delete(handle as ReturnType<typeof setInterval>);
    if (typeof clearInterval === 'function') clearInterval(handle as ReturnType<typeof setInterval>);
  };
  const scheduleTrackedTimeout = (cb: unknown, delay?: number, ...cbArgs: unknown[]) => {
    if (disposed || typeof cb !== 'function' || typeof setTimeout !== 'function') return 0;
    const fn = cb as (...a: unknown[]) => void;
    const handle = setTimeout(() => {
      activeTimeouts.delete(handle);
      if (!disposed) fn(...cbArgs);
    }, Math.max(0, Number(delay) || 0));
    activeTimeouts.add(handle);
    return handle;
  };
  const scheduleTrackedInterval = (cb: unknown, delay?: number, ...cbArgs: unknown[]) => {
    if (disposed || typeof cb !== 'function' || typeof setInterval !== 'function') return 0;
    const fn = cb as (...a: unknown[]) => void;
    const handle = setInterval(() => {
      if (disposed) {
        clearTrackedInterval(handle);
        return;
      }
      fn(...cbArgs);
    }, Math.max(1, Number(delay) || 0));
    activeIntervals.add(handle);
    return handle;
  };
  const dispose = (): void => {
    disposed = true;
    if (typeof clearTimeout === 'function') activeTimeouts.forEach(h => clearTimeout(h));
    activeTimeouts.clear();
    if (typeof clearInterval === 'function') activeIntervals.forEach(h => clearInterval(h));
    activeIntervals.clear();
    extraDisposers.forEach(fn => {
      try {
        fn();
      } catch (err) {
        console.debug('[HR-APP] Guest sandbox disposer note:', err);
      }
    });
    extraDisposers.clear();
  };
  return {
    setTimeout: scheduleTrackedTimeout,
    clearTimeout: clearTrackedTimeout,
    setInterval: scheduleTrackedInterval,
    clearInterval: clearTrackedInterval,
    registerDisposer: (fn: () => void) => {
      if (disposed) fn();
      else extraDisposers.add(fn);
    },
    dispose,
    reset: () => { dispose(); disposed = false; },
    activeCount: () => activeTimeouts.size + activeIntervals.size,
  };
}

/**
 * Host-realm guest script execution is permanently forbidden (prevents Function
 * constructor and DOM `ownerDocument.defaultView` escapes into `about:desktop`).
 * All `.hrapp` guest code MUST execute inside `<iframe sandbox="allow-scripts">`
 * (opaque `null` origin, never `allow-same-origin`) via structured-clone `postMessage`.
 */
export function runSandboxedDirectMountScript(
  _scriptCode: string,
  _scopedDoc: object,
  _guestHrOs: object,
  _timers: DirectMountTimerTracker
): never {
  throw new Error(
    'SecurityError: In-realm guest script execution is forbidden; launch inside <iframe sandbox="allow-scripts">'
  );
}

export function buildSandboxedGuestSrcdoc(
  manifest: HrAppManifest,
  pkg: HrAppPackage,
  rpcToken: string = ''
): string {
  const csp = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; frame-src 'none'; worker-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';">`;
  const safeAppIdJson = serializeInlineScriptJson(manifest.id);
  const safeTokenJson = serializeInlineScriptJson(rpcToken);
  const safeManifestJson = serializeInlineScriptJson(manifest);
  const safeInlineCss = escapeInlineStyleTagCss(sanitizeServoGuestCss(pkg.cssStyles || '', '.hr-custom-app-root'));
  const safeBodyTemplate = sanitizeServoGuestHtml(pkg.htmlTemplate || '');
  const safeClientScript = escapeInlineScriptTagJs(pkg.clientScript || pkg.initScript || '');
  return `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  ${csp}
  <style>
    * { box-sizing: border-box; }
    body, html { margin: 0; padding: 0; width: 100%; height: 100%; overflow: hidden; background: #ece9d8; color: #0f172a; font-family: DejaVu Sans, system-ui, sans-serif; }
    ${safeInlineCss}
  </style>
</head>
<body>
  <div class="hr-custom-app-root" style="height:100%;display:flex;flex-direction:column;background:#ece9d8;overflow-y:auto;">
    <div class="hr-app-body" style="flex:1;height:100%;overflow-y:auto;display:flex;flex-direction:column;">
      ${safeBodyTemplate}
    </div>
  </div>
  <script>
    /* HR-OS Opaque-Origin Sandboxed Guest SDK (postMessage capability RPC only) */
    (function() {
      "use strict";
      const RPC_TYPES = Object.freeze(${serializeInlineScriptJson(HR_RPC_TYPES)});
      const APP_ID = ${safeAppIdJson};
      const RPC_TOKEN = ${safeTokenJson};
      const MAX_PENDING_RPC = 4096;
      const hostTarget = window.parent;
      let msgSeq = 0;
      const pendingCallbacks = new Map();
      const messageListeners = [];

      function postRpc(payload, transfer) {
        const envelope = RPC_TOKEN ? Object.assign({}, payload, { appId: APP_ID, rpcToken: RPC_TOKEN }) : Object.assign({}, payload, { appId: APP_ID });
        if (transfer && transfer.length > 0) {
          hostTarget.postMessage(envelope, '*', transfer);
        } else {
          hostTarget.postMessage(envelope, '*');
        }
      }

      function enqueueRpc(payload, transfer) {
        return new Promise((resolve, reject) => {
          if (pendingCallbacks.size >= MAX_PENDING_RPC) {
            reject(new Error('TooManyPendingRpcRequests'));
            return;
          }
          const reqId = ++msgSeq;
          pendingCallbacks.set(reqId, { resolve, reject });
          postRpc(Object.assign({}, payload, { reqId }), transfer);
        });
      }

      window.hrOs = {
        appId: APP_ID,
        manifest: Object.freeze(${safeManifestJson}),
        vfs: {
          readFile(path) {
            const asBinary = Boolean(arguments[1]);
            return enqueueRpc({ type: RPC_TYPES.VFS_READ, path: String(path ?? ''), asBinary });
          },
          writeFile(path, content) {
            const transferBuffers = arguments[2] || [];
            const transfer = Array.isArray(transferBuffers) ? transferBuffers.filter(b => b instanceof ArrayBuffer) : [];
            if (content instanceof ArrayBuffer && !transfer.includes(content)) {
              transfer.push(content);
            } else if (content && content.buffer instanceof ArrayBuffer && !transfer.includes(content.buffer)) {
              transfer.push(content.buffer);
            }
            if (transfer.length > 0) {
              return enqueueRpc({ type: RPC_TYPES.VFS_WRITE, path: String(path ?? ''), content, isBinary: true }, transfer);
            }
            return enqueueRpc({ type: RPC_TYPES.VFS_WRITE, path: String(path ?? ''), content: String(content ?? '') });
          },
          listDirectory(path) {
            return enqueueRpc({ type: RPC_TYPES.VFS_LIST, path: String(path ?? '') });
          },
          deleteFile(path) {
            return enqueueRpc({ type: RPC_TYPES.VFS_DELETE, path: String(path ?? '') });
          }
        },
        audio: {
          playTone(freqHz, durationMs = 180, volume = 128) {
            postRpc({ type: RPC_TYPES.AUDIO_PLAY_TONE, freqHz: Number(freqHz) || 440, durationMs: Number(durationMs) || 180, volume: Number(volume) });
          }
        },
        ipc: {
          send(action, payload) {
            postRpc({ type: RPC_TYPES.APP_ACTION, action: String(action ?? ''), payload });
          },
          onMessage(handler) {
            if (typeof handler === 'function' && messageListeners.length < 64) {
              messageListeners.push(handler);
            }
          },
          invokeHr(fnName, ...args) {
            const flat = args.length === 1 && Array.isArray(args[0]) ? args[0] : args;
            const numericArgs = flat.slice(0, 8).map(v => Number(v) || 0);
            return enqueueRpc({ type: RPC_TYPES.INVOKE_HR, fnName: String(fnName ?? ''), args: numericArgs });
          },
          invokeHrCall(fnName, ...args) {
            const flat = args.length === 1 && Array.isArray(args[0]) ? args[0] : args;
            const numericArgs = flat.slice(0, 8).map(v => Number(v) || 0);
            return enqueueRpc({ type: RPC_TYPES.INVOKE_HR, fnName: String(fnName ?? ''), args: numericArgs, detailed: true });
          }
        },
        ui: {
          notify(message, level = 'info') {
            postRpc({ type: RPC_TYPES.UI_NOTIFY, message: String(message ?? ''), level: String(level || 'info') });
          },
          setTitle(title) {
            postRpc({ type: RPC_TYPES.UI_SET_TITLE, title: String(title ?? '') });
          },
          close() {
            postRpc({ type: RPC_TYPES.UI_CLOSE });
          }
        },
        system: {
          getStats() {
            const compact = Boolean(arguments[0]);
            return enqueueRpc({ type: RPC_TYPES.SYS_STATS, compact });
          }
        },
        api: {
          request(method, path, payload) {
            return enqueueRpc({ type: RPC_TYPES.API_REQUEST, method: String(method || 'GET').toUpperCase(), path: String(path || '/'), payload: payload === undefined ? null : payload });
          },
          get(path) {
            return enqueueRpc({ type: RPC_TYPES.API_REQUEST, method: 'GET', path: String(path || '/'), payload: null });
          },
          post(path, payload) {
            return enqueueRpc({ type: RPC_TYPES.API_REQUEST, method: 'POST', path: String(path || '/'), payload: payload === undefined ? null : payload });
          }
        }
      };
      Object.freeze(window.hrOs.vfs);
      Object.freeze(window.hrOs.audio);
      Object.freeze(window.hrOs.ipc);
      Object.freeze(window.hrOs.ui);
      Object.freeze(window.hrOs.system);
      Object.freeze(window.hrOs.api);
      ${buildGuestBusSdkScript()}
      Object.freeze(window.hrOs);
      Object.defineProperty(window, 'hrOs', { value: window.hrOs, writable: false, configurable: false, enumerable: true });

      function findGuestElById(rawId) {
        const clean = String(rawId || '');
        return document.getElementById(clean) || document.getElementById('bview-' + clean);
      }

      const origGetById = document.getElementById.bind(document);
      document.getElementById = function(id) {
        return origGetById(id) || origGetById('bview-' + String(id || ''));
      };

      document.addEventListener('DOMContentLoaded', () => {
        document.querySelectorAll('[data-hr-action]').forEach(el => {
          el.addEventListener('click', () => {
            const action = el.getAttribute('data-hr-action');
            if (action) window.hrOs.ipc.send(action);
          });
        });
      });

      let mirrorSeq = 0;
      const syncReadoutsToHost = () => {
        try {
          const items = [];
          const nodes = document.querySelectorAll('[id]');
          for (let idx = 0; idx < nodes.length && items.length < ${MAX_GUEST_MIRROR_ITEMS}; idx++) {
            const el = nodes[idx];
            const rawId = el.getAttribute('id') || '';
            const id = rawId.startsWith('bview-') ? rawId.slice(6) : rawId;
            const tag = (el.tagName || '').toUpperCase();
            if (!/^[a-zA-Z0-9_-]{1,32}$/.test(id)) continue;
            if (tag === 'SCRIPT' || tag === 'STYLE') continue;
            const r = typeof el.getBoundingClientRect === 'function' ? el.getBoundingClientRect() : { left: 0, top: 0, width: 0, height: 0 };
            items.push({
              domId: id, isControl: tag === 'BUTTON' || tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT',
              text: (el.textContent || '').slice(0, ${MAX_GUEST_MIRROR_TEXT_LEN}),
              left: r.left, top: r.top, width: r.width, height: r.height,
            });
          }
          postRpc({ type: RPC_TYPES.UI_MIRROR_TEXT, seq: ++mirrorSeq, items });
        } catch (syncErr) {
          console.debug('[HR-APP MIRROR]', syncErr);
        }
      };

      window.addEventListener('message', (e) => {
        if (e.source !== hostTarget || !e.data || typeof e.data !== 'object') return;
        if (typeof e.data.reqId === 'number' && pendingCallbacks.has(e.data.reqId)) {
          const cb = pendingCallbacks.get(e.data.reqId);
          pendingCallbacks.delete(e.data.reqId);
          if (e.data.error) {
            cb.reject(new Error(String(e.data.error)));
          } else {
            cb.resolve(e.data.result);
          }
          return;
        }

        ${buildGuestBusMessageHandlerScript()}
        if (e.data.type === RPC_TYPES.DOM_EVENT && typeof e.data.domId === 'string') {
          const ctrl = findGuestElById(e.data.domId);
          if (ctrl && e.data.eventType === 'click' && typeof ctrl.click === 'function') {
            ctrl.click();
            syncReadoutsToHost();
          }
          return;
        }

        if (e.data.type === RPC_TYPES.WASM_UI_SET_TEXT && typeof e.data.domId === 'string') {
          const targetEl = findGuestElById(e.data.domId);
          if (targetEl) {
            const valStr = String(e.data.val ?? '');
            const tag = (targetEl.tagName || '').toUpperCase();
            if (tag === 'INPUT' || tag === 'TEXTAREA') {
              targetEl.value = valStr;
            } else if (targetEl.getAttribute && targetEl.getAttribute('data-hr-kind') === 'progress') {
              const pct = Math.max(0, Math.min(100, Number(e.data.val) || 0));
              const fill = targetEl.querySelector('.vs6-progress-fill');
              const lbl = targetEl.querySelector('.vs6-progress-label');
              if (fill) fill.style.width = pct + '%';
              if (lbl) lbl.textContent = pct + '%';
            } else {
              targetEl.textContent = valStr;
            }
          }
        }

        if (e.data.type === RPC_TYPES.RPC_RESPONSE) {
          const outEl = findGuestElById('hr-app-output');
          if (outEl) {
            outEl.textContent = typeof e.data.action === 'string'
              ? '[HR EVENT] Action: ' + e.data.action + (e.data.timestamp ? ' at ' + e.data.timestamp : '')
              : String(e.data.payload ?? '');
          }
        }

        messageListeners.forEach(fn => {
          try { fn(e.data); } catch(err) { console.error(err); }
        });
      });

      try {
        (function() {
          ${safeClientScript}
        }).call(undefined);
      } catch (scriptErr) {
        console.error('[HR-APP SCRIPT ERROR]', scriptErr);
        const errContainer = findGuestElById('hr-app-output');
        if (errContainer) {
          const errMsg = scriptErr && scriptErr.message ? String(scriptErr.message) : String(scriptErr);
          errContainer.textContent = '';
          const errSpan = document.createElement('span');
          errSpan.style.color = '#ef4444';
          errSpan.textContent = 'Script Error: ' + errMsg;
          errContainer.appendChild(errSpan);
        }
      }
      let mirrorScheduled = false;
      const scheduleSyncReadouts = () => {
        if (mirrorScheduled) return;
        mirrorScheduled = true;
        const flush = () => {
          mirrorScheduled = false;
          syncReadoutsToHost();
        };
        if (typeof requestAnimationFrame === 'function') {
          requestAnimationFrame(flush);
        } else {
          setTimeout(flush, 16);
        }
      };
      syncReadoutsToHost();
      window.addEventListener('load', () => syncReadoutsToHost());
      window.addEventListener('resize', () => scheduleSyncReadouts());
      if (typeof MutationObserver === 'function' && document.body) {
        const obs = new MutationObserver(() => scheduleSyncReadouts());
        obs.observe(document.body, { subtree: true, childList: true, characterData: true, attributes: true });
      }
    })();
  </script>
</body>
</html>`;
}

export function createGuestRpcMessageHandler(deps: GuestRpcHostDeps): (e: MessageEvent) => void {
  const { manifest, iframe, activeWm, compiledWasmMod, drainWasmPrintBuffer, rpcToken, mirrorSurface, onShowToast, onPlayTone, onSystemApiGet, onNativeApiRequest, getLiveSysStats } = deps;
  if (
    iframe &&
    typeof iframe.getAttribute === 'function' &&
    iframe.getAttribute('sandbox') === null &&
    typeof iframe.setAttribute === 'function'
  ) {
    iframe.setAttribute('sandbox', REQUIRED_IFRAME_SANDBOX_POLICY);
  }
  let windowStartMs = 0;
  let windowCount = 0;

  const postReply = (payload: Record<string, unknown>, transfer?: Transferable[]): void => {
    if (!iframe.contentWindow) return;
    if (transfer && transfer.length > 0) {
      iframe.contentWindow.postMessage(payload, '*', transfer);
    } else {
      iframe.contentWindow.postMessage(payload, '*');
    }
  };

  HR_APP_BUS.registerEndpoint(manifest.id, payload => postReply(payload));
  return (e: MessageEvent): void => {
    if (!iframe.contentWindow || e.source !== iframe.contentWindow) return;
    if (!isStrictOpaqueSandboxedIframe(iframe)) return;
    if (e.origin !== undefined && e.origin !== '' && e.origin !== 'null') return;
    if (!e.data || typeof e.data !== 'object') return;
    const msg = e.data as Record<string, unknown>;
    if (msg.appId !== manifest.id || typeof msg.type !== 'string') return;
    if (rpcToken && (typeof msg.rpcToken !== 'string' || !constantTimeTokenEquals(msg.rpcToken, rpcToken))) {
      return;
    }

    const nowMs = Date.now();
    if (nowMs - windowStartMs >= GUEST_RPC_RATE_WINDOW_MS) {
      windowStartMs = nowMs;
      windowCount = 0;
    }
    if (++windowCount > MAX_GUEST_RPC_PER_WINDOW) {
      if (typeof msg.reqId === 'number' && Number.isSafeInteger(msg.reqId)) {
        postReply({ reqId: msg.reqId, error: 'RateLimitExceeded: Guest RPC quota exceeded' });
      }
      return;
    }

    const validReqId =
      typeof msg.reqId === 'number' && Number.isSafeInteger(msg.reqId) && msg.reqId > 0 ? msg.reqId : null;

    switch (msg.type) {
      case HR_RPC_TYPES.APP_ACTION: {
        if (!hasGuestCapability(manifest, 'ipc')) break;
        const rawAction = String(msg.action ?? '').slice(0, MAX_GUEST_ACTION_LEN);
        const safeAction = escapeHtml(rawAction);
        const tsStr = new Date().toLocaleTimeString();
        postReply({
          type: HR_RPC_TYPES.RPC_RESPONSE,
          action: safeAction,
          timestamp: tsStr,
          payload: `[HR EVENT] Action: ${safeAction} at ${tsStr}`,
        });
        break;
      }
      case HR_RPC_TYPES.VFS_READ: {
        if (validReqId === null) break;
        if (!hasGuestCapability(manifest, 'vfs:read')) {
          postReply({ reqId: validReqId, error: 'PermissionDenied: Missing vfs:read capability' });
          break;
        }
        const rawPath = typeof msg.path === 'string' ? msg.path : '';
        if (!rawPath || rawPath.length > MAX_GUEST_RPC_PATH_LEN || rawPath.includes('\0')) {
          postReply({ reqId: validReqId, error: 'PermissionDenied: Invalid VFS path' });
          break;
        }
        const fullPath = VFS_INSTANCE.getAppFullPath(manifest.id, rawPath);
        if (!fullPath) {
          postReply({
            reqId: validReqId,
            error: 'PermissionDenied: Path traversal or unauthorized access outside container jail',
          });
          break;
        }
        if (msg.asBinary === true) {
          const rawBin = getVfsBinaryBytes(fullPath);
          const bytes = rawBin !== null
            ? rawBin
            : new TextEncoder().encode(EXFAT_SERVICE.readFile(fullPath) ?? '');
          const ab = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
          postReply({ reqId: validReqId, result: ab, isBinary: true }, [ab]);
        } else {
          const content = EXFAT_SERVICE.readFile(fullPath);
          postReply({ reqId: validReqId, result: content !== null ? content : '' });
        }
        break;
      }
      case HR_RPC_TYPES.VFS_WRITE: {
        if (validReqId === null) break;
        if (!hasGuestCapability(manifest, 'vfs:write')) {
          postReply({
            reqId: validReqId,
            result: { success: false, message: 'PermissionDenied: Missing vfs:write capability' },
          });
          break;
        }
        const rawPath = typeof msg.path === 'string' ? msg.path : '';
        if (!rawPath || rawPath.length > MAX_GUEST_RPC_PATH_LEN || rawPath.includes('\0')) {
          postReply({
            reqId: validReqId,
            result: { success: false, message: 'PermissionDenied: Invalid VFS path' },
          });
          break;
        }
        const fullPath = VFS_INSTANCE.getAppFullPath(manifest.id, rawPath);
        if (!fullPath) {
          postReply({
            reqId: validReqId,
            result: {
              success: false,
              message: 'PermissionDenied: Path traversal or unauthorized access outside container jail',
            },
          });
          break;
        }
        let strContent = '';
        let binPayload: Uint8Array | null = null;
        const rawContent = msg.content;
        if (rawContent instanceof ArrayBuffer) {
          if (rawContent.byteLength > MAX_GUEST_VFS_WRITE_BYTES) {
            postReply({ reqId: validReqId, result: { success: false, message: 'PayloadTooLarge: Exceeds VFS write limit' } });
            break;
          }
          binPayload = new Uint8Array(rawContent);
          strContent = new TextDecoder().decode(binPayload);
        } else if (ArrayBuffer.isView(rawContent)) {
          if (rawContent.byteLength > MAX_GUEST_VFS_WRITE_BYTES) {
            postReply({ reqId: validReqId, result: { success: false, message: 'PayloadTooLarge: Exceeds VFS write limit' } });
            break;
          }
          binPayload = new Uint8Array(rawContent.buffer, rawContent.byteOffset, rawContent.byteLength);
          strContent = new TextDecoder().decode(binPayload);
        } else {
          strContent = String(rawContent ?? '');
          if (strContent.length > MAX_GUEST_VFS_WRITE_BYTES) {
            postReply({ reqId: validReqId, result: { success: false, message: 'PayloadTooLarge: Exceeds VFS write limit' } });
            break;
          }
        }
        VFS_INSTANCE.ensureAppJail(manifest.id);
        const res = EXFAT_SERVICE.writeFile(fullPath, strContent);
        if (res.success) {
          if (binPayload !== null) {
            setVfsBinaryBytes(fullPath, binPayload);
          } else {
            clearVfsBinaryBytes(fullPath);
          }
        }
        postReply({ reqId: validReqId, result: { success: res.success, message: res.message } });
        break;
      }
      case HR_RPC_TYPES.VFS_DELETE: {
        if (validReqId === null) break;
        if (!hasGuestCapability(manifest, 'vfs:write')) {
          postReply({ reqId: validReqId, result: { success: false, message: 'PermissionDenied: Missing vfs:write capability' } });
          break;
        }
        const rawPath = typeof msg.path === 'string' ? msg.path : '';
        const fullPath = rawPath && rawPath.length <= MAX_GUEST_RPC_PATH_LEN && !rawPath.includes('\0')
          ? VFS_INSTANCE.getAppFullPath(manifest.id, rawPath)
          : null;
        if (!fullPath) {
          postReply({ reqId: validReqId, result: { success: false, message: 'PermissionDenied: Invalid or out-of-jail VFS path' } });
          break;
        }
        clearVfsBinaryBytes(fullPath);
        const deleted = EXFAT_SERVICE.deleteFile(fullPath) || VFS_INSTANCE.removeNode(fullPath);
        postReply({ reqId: validReqId, result: { success: deleted } });
        break;
      }
      case HR_RPC_TYPES.AUDIO_PLAY_TONE: {
        if (!hasGuestCapability(manifest, 'audio') || !onPlayTone) break;
        const rawFreq = Number(msg.freqHz);
        const rawDur = Number(msg.durationMs);
        const rawVol = Number(msg.volume);
        const freq = Number.isFinite(rawFreq) ? Math.max(20, Math.min(20000, Math.round(rawFreq))) : 440;
        const dur = Number.isFinite(rawDur) ? Math.max(1, Math.min(5000, Math.round(rawDur))) : 180;
        const vol = Number.isFinite(rawVol) ? Math.max(0, Math.min(255, Math.round(rawVol))) : 128;
        onPlayTone(freq, dur, vol);
        break;
      }
      case HR_RPC_TYPES.VFS_LIST: {
        if (validReqId === null) break;
        if (!hasGuestCapability(manifest, 'vfs:read')) {
          postReply({ reqId: validReqId, error: 'PermissionDenied: Missing vfs:read capability' });
          break;
        }
        const rawPath = typeof msg.path === 'string' ? msg.path : '';
        if (rawPath.length > MAX_GUEST_RPC_PATH_LEN || rawPath.includes('\0')) {
          postReply({ reqId: validReqId, result: [] });
          break;
        }
        const fullPath = VFS_INSTANCE.getAppFullPath(manifest.id, rawPath);
        if (!fullPath) {
          postReply({ reqId: validReqId, result: [] });
          break;
        }
        const files = VFS_INSTANCE.listDirectory(fullPath);
        postReply({
          reqId: validReqId,
          result: files.map(f => ({ name: f.name, type: f.type, size: f.size })),
        });
        break;
      }
      case HR_RPC_TYPES.UI_NOTIFY: {
        if (!hasGuestCapability(manifest, 'ui')) break;
        const safeMsg = String(msg.message ?? '').slice(0, MAX_GUEST_NOTIFY_LEN);
        const rawLvl = typeof msg.level === 'string' ? msg.level : 'info';
        const safeLvl = rawLvl === 'success' || rawLvl === 'warning' || rawLvl === 'error' ? rawLvl : 'info';
        onShowToast(manifest.name, safeMsg, safeLvl);
        break;
      }
      case HR_RPC_TYPES.UI_SET_TITLE: {
        if (!hasGuestCapability(manifest, 'ui')) break;
        const cleanTitle = String(msg.title ?? '').replace(/[\x00-\x1f\x7f]/g, '').slice(0, MAX_GUEST_TITLE_LEN);
        applyWindowAndTaskbarTitle(activeWm, manifest.id, cleanTitle);
        break;
      }
      case HR_RPC_TYPES.UI_CLOSE: {
        if (!hasGuestCapability(manifest, 'ui')) break;
        activeWm.closeWindow(manifest.id);
        break;
      }
      case HR_RPC_TYPES.SYS_STATS: {
        if (validReqId === null) break;
        if (!hasGuestCapability(manifest, 'system')) {
          postReply({ reqId: validReqId, error: 'PermissionDenied: Missing system capability' });
          break;
        }
        const stats = EXFAT_SERVICE.getStats();
        const sysSnap = getLiveSysStats();
        if (msg.compact === true) {
          const buf = new ArrayBuffer(32);
          const view = new Uint32Array(buf);
          const now = Date.now();
          view[0] = Math.floor(now / 1000);
          view[1] = now % 1000;
          view[2] = sysSnap.memoryUsedMb;
          view[3] = sysSnap.memoryTotalMb;
          view[4] = stats.readHits || 0;
          view[5] = stats.readMisses || 0;
          view[6] = stats.dirtyCount || 0;
          view[7] = Math.floor(performance.now() / 1000);
          postReply({ reqId: validReqId, result: buf, compact: true }, [buf]);
        } else {
          postReply({
            reqId: validReqId,
            result: {
              os: sysSnap.osLabel || 'HR-OS 2.0 (Ring 3 Sandboxed)',
              arch: sysSnap.arch || 'x86_64',
              memory: `${sysSnap.memoryUsedMb} MB / ${sysSnap.memoryTotalMb} MB`,
              vfs: stats,
              timestamp: Date.now(),
            },
          });
        }
        break;
      }
      case HR_RPC_TYPES.API_REQUEST: {
        if (validReqId === null) break;
        dispatchGuestApiRequest(msg.method, msg.path, msg.payload, {
          manifest,
          compiledWasmMod,
          hasCapability: cap => hasGuestCapability(manifest, cap),
          onSystemApiGet,
          onNativeApiRequest,
          getLiveSysStats,
          reply: result => postReply({ reqId: validReqId, result }),
        });
        break;
      }
      case HR_RPC_TYPES.INVOKE_HR: {
        if (validReqId === null) break;
        if (!hasGuestCapability(manifest, 'wasm')) {
          postReply({ reqId: validReqId, error: 'PermissionDenied: Missing wasm capability' });
          break;
        }
        const rawFn = typeof msg.fnName === 'string' && msg.fnName ? msg.fnName : 'CommandInc_Click';
        if (!SAFE_GUEST_FN_NAME_RE.test(rawFn)) {
          postReply({ reqId: validReqId, error: 'InvalidFunctionName: Rejected unsafe export identifier' });
          break;
        }
        const rawArgs = Array.isArray(msg.args) ? msg.args.slice(0, 16) : [];
        const numericArgs = rawArgs.length > 0
          ? rawArgs.map(v => (Number.isFinite(Number(v)) ? (Number(v) | 0) : 0))
          : [0, 0];
        const found = typeof compiledWasmMod.hasExport === 'function' ? compiledWasmMod.hasExport(rawFn) : true;
        drainWasmPrintBuffer?.();
        let wasmRet = 0;
        try {
          if (found) wasmRet = compiledWasmMod.invokeHandler(rawFn, ...numericArgs);
        } catch (err) {
          postReply({ reqId: validReqId, error: `WasmHandlerError: ${String(err)}` });
          break;
        }
        const stdoutLines = drainWasmPrintBuffer ? drainWasmPrintBuffer() : [];
        const stdout = stdoutLines.join(' | ');
        const summary = `Native HR WASM function ${rawFn} returned ${wasmRet} (exit code 0)`;
        if (msg.detailed === true) {
          postReply({ reqId: validReqId, result: { found, returnValue: wasmRet, stdout, summary } });
        } else {
          postReply({ reqId: validReqId, result: summary, returnValue: wasmRet });
        }
        break;
      }
      case HR_RPC_TYPES.UI_MIRROR_TEXT: {
        if (typeof document === 'undefined') break;
        const hostBody = iframe.parentElement;
        if (!hostBody || typeof hostBody.querySelector !== 'function') break;
        let mirrorWrap = hostBody.querySelector('.hr-sandbox-readout-mirror') as HTMLElement | null;
        if (!mirrorWrap) {
          mirrorWrap = document.createElement('div');
          mirrorWrap.className = 'hr-sandbox-readout-mirror';
          mirrorWrap.style.cssText = 'display:none;width:0;height:0;overflow:hidden;pointer-events:none;';
          hostBody.appendChild(mirrorWrap);
        }
        if (typeof msg.seq === 'number' && Number.isFinite(msg.seq)) {
          mirrorWrap.setAttribute('data-mirror-seq', String(Math.trunc(msg.seq)));
        }
        const rawItems: ReadonlyArray<Record<string, unknown>> = Array.isArray(msg.items)
          ? (msg.items as ReadonlyArray<Record<string, unknown>>)
          : typeof msg.domId === 'string'
          ? [{ domId: msg.domId, text: msg.text, isControl: false }]
          : [];
        const boundedItems = rawItems.slice(0, MAX_GUEST_MIRROR_ITEMS);
        for (const item of boundedItems) {
          if (!item || typeof item !== 'object') continue;
          const domId = typeof item.domId === 'string' ? item.domId : '';
          if (!SAFE_GUEST_MIRROR_ID_RE.test(domId)) continue;
          const isCtrl = Boolean(item.isControl);
          const safeText = String(item.text ?? '').slice(0, MAX_GUEST_MIRROR_TEXT_LEN);
          let span = mirrorWrap.querySelector(`[data-guest-mirror-id="${domId}"]`) as HTMLElement | null;
          if (!span) {
            if (mirrorWrap.childNodes && mirrorWrap.childNodes.length >= MAX_GUEST_MIRROR_ITEMS) {
              continue;
            }
            span = document.createElement('span');
            span.setAttribute('data-guest-mirror-id', domId);
            if (isCtrl) {
              span.setAttribute('data-ctrl-mirror-id', domId);
            }
            mirrorWrap.appendChild(span);
          } else if (isCtrl) {
            span.setAttribute('data-ctrl-mirror-id', domId);
          }
          if (!isCtrl) {
            span.textContent = safeText;
            if (mirrorSurface && typeof mirrorSurface.querySelector === 'function') {
              const surfNode =
                mirrorSurface.querySelector(`[id="bview-${domId}"]`) ||
                mirrorSurface.querySelector(`[id="${domId}"]`);
              if (surfNode && surfNode.children && surfNode.children.length === 0) {
                surfNode.textContent = safeText;
              }
            }
          }
          const lx = Number(item.left);
          const ty = Number(item.top);
          const rw = Number(item.width);
          const rh = Number(item.height);
          if (Number.isFinite(lx) && Number.isFinite(ty) && Number.isFinite(rw) && Number.isFinite(rh)) {
            span.setAttribute('data-hr-rect', `${lx},${ty},${rw},${rh}`);
          }
        }
        break;
      }
      default:
        dispatchExtendedGuestRpc(msg, validReqId, { manifest, activeWm, hasCapability: cap => hasGuestCapability(manifest, cap), postReply });
        break;
    }
  };
}
