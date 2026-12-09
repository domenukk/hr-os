/**
 * HR-OS WebRender SWGL Surface Solidification Engine
 * ===================================================
 * Dynamically generates and memoizes 72-byte 1x1 BGR-swizzled PNG textures
 * for any hex color (`#rgb` or `#rrggbb`) at runtime, ensuring WebRender SWGL
 * allocates 100% opaque backing quads on static stylesheets and dynamic DOM
 * mutations with zero hardcoded base64 tables and exact Bochs VBE BGRX8888
 * channel ordering.
 */

import { hasInlineStyle, isParentDomNode } from './types';

const SURFACE_PNG_CACHE: Map<string, string> = new Map();
const MAX_SURFACE_PNG_CACHE_ENTRIES = 256;
export const MAX_SURFACE_DIMENSION = 4096;
export const MAX_SURFACE_BYTES = MAX_SURFACE_DIMENSION * MAX_SURFACE_DIMENSION * 4;

/** Validates surface pixel dimensions & guards against integer overflow in `width * height * 4`. */
export function validateSurfaceDimensions(width: number, height: number): boolean {
  if (!Number.isSafeInteger(width) || !Number.isSafeInteger(height)) return false;
  if (width <= 0 || height <= 0 || width > MAX_SURFACE_DIMENSION || height > MAX_SURFACE_DIMENSION) {
    return false;
  }
  const totalBytes = width * height * 4;
  return Number.isSafeInteger(totalBytes) && totalBytes > 0 && totalBytes <= MAX_SURFACE_BYTES;
}

/** Validates a draw rectangle `(x, y, w, h)` fits strictly inside a `(surfW, surfH)` surface. */
export function validateSurfaceRect(
  surfW: number,
  surfH: number,
  x: number,
  y: number,
  w: number,
  h: number
): boolean {
  if (!validateSurfaceDimensions(surfW, surfH)) return false;
  if (
    !Number.isSafeInteger(x) ||
    !Number.isSafeInteger(y) ||
    !Number.isSafeInteger(w) ||
    !Number.isSafeInteger(h)
  ) {
    return false;
  }
  return x >= 0 && y >= 0 && w > 0 && h > 0 && x <= surfW - w && y <= surfH - h;
}

const CRC32_TABLE: Uint32Array = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32Bytes(bytes: Uint8Array, start: number, len: number): number {
  let crc = 0xffffffff;
  for (let i = 0; i < len; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[start + i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function writeU32BE(buf: Uint8Array, offset: number, val: number): void {
  buf[offset] = (val >>> 24) & 0xff;
  buf[offset + 1] = (val >>> 16) & 0xff;
  buf[offset + 2] = (val >>> 8) & 0xff;
  buf[offset + 3] = val & 0xff;
}

function readU32BE(buf: Uint8Array, offset: number): number {
  return (
    ((buf[offset] << 24) |
      (buf[offset + 1] << 16) |
      (buf[offset + 2] << 8) |
      buf[offset + 3]) >>>
    0
  );
}

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function encodeBase64(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const trip = (b0 << 16) | (b1 << 8) | b2;
    out += B64_ALPHABET[(trip >>> 18) & 0x3f];
    out += B64_ALPHABET[(trip >>> 12) & 0x3f];
    out += i + 1 < bytes.length ? B64_ALPHABET[(trip >>> 6) & 0x3f] : '=';
    out += i + 2 < bytes.length ? B64_ALPHABET[trip & 0x3f] : '=';
  }
  return out;
}

function decodeBase64Prefix(b64: string, maxBytes: number): { bytes: Uint8Array; length: number } {
  const clean = b64.slice(0, maxBytes * 2 + 16).replace(/[^A-Za-z0-9+/]/g, '');
  const out = new Uint8Array(maxBytes);
  let outIdx = 0;
  for (let i = 0; i + 3 < clean.length && outIdx < maxBytes; i += 4) {
    const c0 = B64_ALPHABET.indexOf(clean[i]);
    const c1 = B64_ALPHABET.indexOf(clean[i + 1]);
    const c2 = B64_ALPHABET.indexOf(clean[i + 2]);
    const c3 = B64_ALPHABET.indexOf(clean[i + 3]);
    if (c0 < 0 || c1 < 0) break;
    const trip = (c0 << 18) | (c1 << 12) | (Math.max(0, c2) << 6) | Math.max(0, c3);
    if (outIdx < maxBytes) out[outIdx++] = (trip >>> 16) & 0xff;
    if (outIdx < maxBytes && c2 >= 0) out[outIdx++] = (trip >>> 8) & 0xff;
    if (outIdx < maxBytes && c3 >= 0) out[outIdx++] = trip & 0xff;
  }
  return { bytes: out, length: outIdx };
}

/**
 * Inspects a CSS `background-image` value and returns true if its embedded
 * PNG data URI has valid PNG signature, IHDR chunk, and exact 1x1 dimensions.
 */
export function isSolid1x1PngCss(cssFragment: string): boolean {
  const m = /data:image\/png;base64,([A-Za-z0-9+/=]+)/.exec(cssFragment);
  if (!m || !m[1] || m[1].length > 512) return false;
  const decoded = decodeBase64Prefix(m[1], 24);
  if (decoded.length < 24) return false;
  const header = decoded.bytes;
  if (
    header[0] !== 0x89 || header[1] !== 0x50 || header[2] !== 0x4e || header[3] !== 0x47 ||
    header[12] !== 0x49 || header[13] !== 0x48 || header[14] !== 0x44 || header[15] !== 0x52
  ) {
    return false;
  }
  const width = readU32BE(header, 16);
  const height = readU32BE(header, 20);
  return width === 1 && height === 1;
}

export function normalizeHexColor(raw: string): string | null {
  const s = raw.trim().toLowerCase();
  if (/^#[0-9a-f]{6}$/.test(s)) {
    return s;
  }
  if (/^#[0-9a-f]{3}$/.test(s)) {
    return `#${s[1]}${s[1]}${s[2]}${s[2]}${s[3]}${s[3]}`;
  }
  return null;
}

export function isStandardRgbBrowser(): boolean {
  if (typeof window === 'undefined' || typeof navigator === 'undefined') {
    return false;
  }
  const ua = String(navigator.userAgent || '');
  const proto = String((window.location && window.location.protocol) || '');
  if (/Servo/i.test(ua) || proto === 'data:' || proto === 'about:' || proto === 'hros:') {
    return false;
  }
  return /Chrome|Chromium|Firefox|Safari|Edg/i.test(ua);
}

const LIVE_GATEWAY_PORT = '18080';
const LIVE_GATEWAY_HOSTS: ReadonlySet<string> = new Set(['127.0.0.1', 'localhost', '10.0.2.2']);
let kernelGatewayLatchedOff = false;

function extractLocationPort(loc: Location): string {
  if (typeof loc.port === 'string' && loc.port.length > 0) {
    return loc.port;
  }
  const originStr = typeof loc.origin === 'string' ? loc.origin : '';
  const match = /:(\d+)$/.exec(originStr);
  return match ? match[1] : '';
}

/**
 * Latches the optional `/api/*` kernel gateway off after a 404/405 or transport
 * failure in standard desktop browsers so static hosts never emit repeated errors.
 */
export function markKernelGatewayUnavailable(): void {
  if (isStandardRgbBrowser() && !(typeof window !== 'undefined' && window.__HROS_LIVE_GATEWAY__ === true)) {
    kernelGatewayLatchedOff = true;
  }
}

export function resetKernelGatewayLatch(): void {
  kernelGatewayLatchedOff = false;
}

/**
 * Returns `true` when running inside bare-metal Servo or against the live
 * Python `UITestbedServer` / kernel gateway (`127.0.0.1:18080` / `localhost:18080`
 * or an active CDP test session). Returns `false` on HTTPS hosts (e.g. GitHub Pages),
 * `file://` in desktop browsers, and plain static HTTP servers.
 */
export function hasLiveKernelGateway(): boolean {
  if (typeof window === 'undefined') {
    return false;
  }
  if (window.__HROS_LIVE_GATEWAY__ === false) {
    return false;
  }
  if (window.__HROS_LIVE_GATEWAY__ === true) {
    return !kernelGatewayLatchedOff;
  }
  const loc = window.location;
  const proto = String(loc?.protocol || '');
  const host = String(loc?.hostname || '').toLowerCase();
  const origin = String(loc?.origin || '');

  if (!isStandardRgbBrowser()) {
    return !origin.startsWith('https://') && Boolean(loc);
  }

  if (kernelGatewayLatchedOff) {
    return false;
  }
  if (proto !== 'http:' || !LIVE_GATEWAY_HOSTS.has(host)) {
    return false;
  }
  return extractLocationPort(loc) === LIVE_GATEWAY_PORT;
}

/** Returns `true` when hosted as a standalone static HTTP/HTTPS page without a kernel gateway. */
export function isStaticWebHost(): boolean {
  if (!isStandardRgbBrowser() || hasLiveKernelGateway() || typeof window === 'undefined') {
    return false;
  }
  const proto = String(window.location?.protocol || '');
  return proto === 'https:' || proto === 'http:';
}

if (typeof window !== 'undefined') {
  window.hasLiveKernelGateway = hasLiveKernelGateway;
  window.markKernelGatewayUnavailable = markKernelGatewayUnavailable;
}

/**
 * Generates and memoizes a standard sRGB 72-byte 1x1 8-bit PNG data URI (`[0, R, G, B]`).
 * SWGL's `convert_copy` (`copy_bgra8_to_rgba8`) performs SIMD RGBA->BGRA swizzling on upload,
 * so Servo and standard desktop browsers share identical sRGB PNG bytes.
 */
export function bgrSolidPngDataUri(hexColor: string): string {
  const norm = normalizeHexColor(hexColor);
  if (!norm) return '';
  const cacheKey = `rgb:${norm}`;
  const cached = SURFACE_PNG_CACHE.get(cacheKey);
  if (cached) return cached;

  const r = parseInt(norm.slice(1, 3), 16);
  const g = parseInt(norm.slice(3, 5), 16);
  const b = parseInt(norm.slice(5, 7), 16);
  const c0 = r;
  const c1 = g;
  const c2 = b;

  // Total 72 bytes: 8-byte signature + 25-byte IHDR + 27-byte IDAT + 12-byte IEND
  const png = new Uint8Array(72);
  // Signature
  png.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  // IHDR chunk (length 13)
  writeU32BE(png, 8, 13);
  png.set([0x49, 0x48, 0x44, 0x52, 0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0], 12);
  writeU32BE(png, 29, crc32Bytes(png, 12, 17));

  // IDAT chunk (length 15: 2B zlib hdr + 5B stored block hdr + 4B scanline [0, c0, c1, c2] + 4B Adler32)
  const s1 = (1 + c0 + c1 + c2) % 65521;
  const s2 = (4 + 3 * c0 + 2 * c1 + c2) % 65521;
  const adler = ((s2 << 16) | s1) >>> 0;

  writeU32BE(png, 33, 15);
  png.set([0x49, 0x44, 0x41, 0x54, 0x78, 0x01, 0x01, 0x04, 0x00, 0xfb, 0xff, 0x00, c0, c1, c2], 37);
  writeU32BE(png, 52, adler);
  writeU32BE(png, 56, crc32Bytes(png, 37, 19));

  // IEND chunk (length 0)
  writeU32BE(png, 60, 0);
  png.set([0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82], 64);

  const uri = `data:image/png;base64,${encodeBase64(png)}`;
  if (SURFACE_PNG_CACHE.size >= MAX_SURFACE_PNG_CACHE_ENTRIES) {
    const oldest = SURFACE_PNG_CACHE.keys().next().value;
    if (oldest !== undefined) SURFACE_PNG_CACHE.delete(oldest);
  }
  SURFACE_PNG_CACHE.set(cacheKey, uri);
  return uri;
}

/**
 * Creates a dynamic Proxy mapping any hex color string key to its `url("data:image/png;base64,...")` CSS value.
 */
export function createSolidPngCssMapProxy(): Record<string, string> {
  return new Proxy({} as Record<string, string>, {
    get(_target, prop: string | symbol): string {
      if (typeof prop !== 'string') return '';
      const uri = bgrSolidPngDataUri(prop);
      return uri ? `url("${uri}")` : '';
    },
    has(_target, prop: string | symbol): boolean {
      return typeof prop === 'string' && normalizeHexColor(prop) !== null;
    },
  });
}

export function applySolidSurface(el: HTMLElement | null | undefined, hexColor: string): void {
  if (!hasInlineStyle(el)) return;
  const norm = normalizeHexColor(hexColor);
  const uri = bgrSolidPngDataUri(norm || hexColor);
  if (
    uri &&
    typeof el.style.backgroundImage === 'string' &&
    el.style.backgroundImage.includes(uri)
  ) {
    if (norm && typeof el.setAttribute === 'function') {
      el.setAttribute('data-solid-hex', norm);
    }
    return;
  }
  el.style.backgroundColor = hexColor;
  if (uri) {
    el.style.backgroundImage = `url("${uri}")`;
    el.style.backgroundRepeat = 'repeat';
    if (norm && typeof el.setAttribute === 'function') {
      el.setAttribute('data-solid-hex', norm);
    }
  }
}

const INLINE_BG_HEX_GLOBAL_RE = /(?:^|;)\s*background(?:-color)?\s*:\s*(#[0-9a-fA-F]{3,6})\b/g;

function extractLastInlineBgHex(cssBody: string): string | null {
  INLINE_BG_HEX_GLOBAL_RE.lastIndex = 0;
  let lastHex: string | null = null;
  let m: RegExpExecArray | null = INLINE_BG_HEX_GLOBAL_RE.exec(cssBody);
  while (m !== null) {
    if (m[1]) {
      lastHex = m[1];
    }
    m = INLINE_BG_HEX_GLOBAL_RE.exec(cssBody);
  }
  return lastHex;
}
const STYLE_ATTR_RE = /\bstyle="([^"]*)"/gi;
const STYLE_TAG_RE = /(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi;
const SCRIPT_TAG_RE = /<(script|textarea)\b[^>]*>[\s\S]*?<\/\1>/gi;
const CSS_RULE_BLOCK_RE = /([^{}]+)\{([^\\{}]*(?:\\.[^\\{}]*)*)\}/g;
const SOLIDIFIED_HTML_CACHE: Map<string, string> = new Map();
const MAX_SOLIDIFIED_HTML_CACHE_ENTRIES = 128;
const MAX_SOLIDIFIED_HTML_CACHE_LEN = 262144;

/**
 * Dynamically synthesizes or updates 1x1 BGR PNG `background-image` declarations
 * inside CSS rule blocks (`<style>...</style>`).
 * When `onlyExistingOrIsolated` is true (e.g. root shell stylesheet), only rules
 * that already declare a 1x1 PNG `background-image` or `isolation: isolate` are updated.
 */
export function solidifyCssText(cssText: string, onlyExistingOrIsolated: boolean = false): string {
  if (!cssText || typeof cssText !== 'string') return cssText;
  return cssText.replace(CSS_RULE_BLOCK_RE, (fullRule, selector: string, body: string) => {
    const cleanSelector = selector.replace(/\/\*[\s\S]*?\*\//g, '').trim();
    if (
      cleanSelector.includes('@keyframes') ||
      /^(?:from|to|\d+%)$/i.test(cleanSelector) ||
      cleanSelector.includes('.desktop-background-grid')
    ) {
      return fullRule;
    }
    const hasBgImg = /background-image\s*:/i.test(body);
    if (hasBgImg && !isSolid1x1PngCss(body)) {
      return fullRule;
    }
    if (onlyExistingOrIsolated && !hasBgImg && !/isolation\s*:\s*isolate/i.test(body)) {
      return fullRule;
    }
    const bgHex = extractLastInlineBgHex(body);
    if (!bgHex) return fullRule;
    const uri = bgrSolidPngDataUri(bgHex);
    if (!uri) return fullRule;
    if (hasBgImg) {
      const updatedBody = body.replace(
        /background-image\s*:\s*url\([^)]*\)/gi,
        `background-image: url("${uri}")`
      );
      return `${selector}{${updatedBody}}`;
    }
    const trimmed = body.trimEnd().replace(/;\s*$/, '');
    return `${selector}{${trimmed}; background-image: url("${uri}"); background-repeat: repeat; }`;
  });
}

export function solidifyHtmlString(html: string): string {
  if (!html || typeof html !== 'string') return html;
  if (!html.includes('style') && !html.includes('STYLE')) return html;
  const cacheable = html.length <= MAX_SOLIDIFIED_HTML_CACHE_LEN;
  if (cacheable) {
    const cached = SOLIDIFIED_HTML_CACHE.get(html);
    if (cached !== undefined) {
      SOLIDIFIED_HTML_CACHE.delete(html);
      SOLIDIFIED_HTML_CACHE.set(html, cached);
      return cached;
    }
  }
  // Pick collision-free sentinels and stash <script>, <textarea>, AND <style> blocks
  // BEFORE running STYLE_ATTR_RE so CSS string literals inside <style> can NEVER break out!
  let sentinel = '__HROS_STASH_';
  let salt = 0;
  while (html.includes(sentinel)) {
    salt += 1;
    sentinel = `__HROS_STASH_${salt}_`;
  }
  const stashedBlocks: string[] = [];
  const stashBlock = (rendered: string): string => {
    const idx = stashedBlocks.length;
    stashedBlocks.push(rendered);
    return `<!--${sentinel}${idx}__-->`;
  };
  const withoutScripts = html.replace(SCRIPT_TAG_RE, (match) => stashBlock(match));
  const withoutStyles = withoutScripts.replace(
    STYLE_TAG_RE,
    (_m, openTag: string, cssBody: string, closeTag: string) =>
      stashBlock(`${openTag}${solidifyCssText(cssBody, false)}${closeTag}`)
  );
  const withInline = withoutStyles.replace(STYLE_ATTR_RE, (fullMatch, styleContent: string) => {
    if (styleContent.includes('background-image') && !isSolid1x1PngCss(styleContent)) {
      return fullMatch;
    }
    const bgHex = extractLastInlineBgHex(styleContent);
    if (!bgHex) return fullMatch;
    const uri = bgrSolidPngDataUri(bgHex);
    if (!uri) return fullMatch;
    const cleaned = styleContent
      .replace(/background-image\s*:\s*url\([^)]*\)\s*;?/gi, '')
      .replace(/background-repeat\s*:\s*[^;"]+;?/gi, '')
      .replace(/["<>]/g, '')
      .replace(/;\s*$/, '');
    return `style="${cleaned};background-image:url('${uri}');background-repeat:repeat;"`;
  });
  const result =
    stashedBlocks.length === 0
      ? withInline
      : withInline.replace(new RegExp(`<!--${sentinel}(\\d+)__-->`, 'g'), (_m, idxStr: string) => {
          const idx = parseInt(idxStr, 10);
          return idx >= 0 && idx < stashedBlocks.length ? stashedBlocks[idx] : '';
        });
  if (cacheable) {
    if (SOLIDIFIED_HTML_CACHE.size >= MAX_SOLIDIFIED_HTML_CACHE_ENTRIES) {
      const oldestKey = SOLIDIFIED_HTML_CACHE.keys().next().value;
      if (oldestKey !== undefined) SOLIDIFIED_HTML_CACHE.delete(oldestKey);
    }
    SOLIDIFIED_HTML_CACHE.set(html, result);
  }
  return result;
}

export function solidifyDomSurfaces(root: ParentNode | HTMLElement | null | undefined): void {
  if (!isParentDomNode(root)) return;

  const inspectOne = (el: HTMLElement) => {
    if (!el || typeof el.getAttribute !== 'function') return;
    if (el.classList && typeof el.classList.contains === 'function' && el.classList.contains('desktop-background-grid')) {
      return;
    }
    if (typeof el.closest === 'function') {
      const acidRoot = el.closest('.acid2-root');
      if (acidRoot && acidRoot !== el) return;
    }
    const rawStyle = el.getAttribute('style');
    const styleAttr = typeof rawStyle === 'string'
      ? rawStyle
      : (el.style && typeof el.style.cssText === 'string' ? el.style.cssText : '');
    if (!styleAttr) return;
    if (styleAttr.includes('background-image') && !isSolid1x1PngCss(styleAttr)) {
      return;
    }
    const bgHex = extractLastInlineBgHex(styleAttr);
    if (bgHex) {
      const uri = bgrSolidPngDataUri(bgHex);
      if (uri && styleAttr.includes(uri)) {
        return;
      }
      applySolidSurface(el, bgHex);
    }
  };

  if (typeof (root as HTMLElement).getAttribute === 'function') {
    inspectOne(root as HTMLElement);
  }
  const nodes = root.querySelectorAll('[style]');
  for (let i = 0; i < nodes.length; i++) {
    inspectOne(nodes[i] as HTMLElement);
  }
}

let innerHtmlHookInstalled = false;

export function normalizeBrowserRgbSurfaces(): void {
  // All 1x1 solid PNGs and wallpapers are now standard sRGB across Servo SWGL and desktop browsers.
}

export function installSurfaceInnerHtmlHook(): void {
  normalizeBrowserRgbSurfaces();
  if (innerHtmlHookInstalled || typeof Element === 'undefined' || !Element.prototype) return;
  try {
    const desc =
      Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML') ||
      (typeof HTMLElement !== 'undefined' ? Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'innerHTML') : undefined);
    if (desc && typeof desc.set === 'function' && typeof desc.get === 'function') {
      const origSet = desc.set;
      const origGet = desc.get;
      Object.defineProperty(Element.prototype, 'innerHTML', {
        configurable: true,
        enumerable: desc.enumerable ?? true,
        get() {
          return origGet.call(this);
        },
        set(val: string) {
          const solidified = typeof val === 'string' ? solidifyHtmlString(val) : val;
          origSet.call(this, solidified);
        },
      });
      innerHtmlHookInstalled = true;
    }
  } catch (err) {
    console.debug('[Surface] innerHTML hook skipped:', err);
  }
}

if (typeof window !== 'undefined') {
  window.bgrSolidPngDataUri = bgrSolidPngDataUri;
  window.applySolidSurface = applySolidSurface;
  window.solidifyCssText = solidifyCssText;
  window.solidifyHtmlString = solidifyHtmlString;
  window.solidifyDomSurfaces = solidifyDomSurfaces;
}
