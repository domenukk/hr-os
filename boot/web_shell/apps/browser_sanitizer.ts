/**
 * HR-OS CosmoBrowse WHATWG HTML5, CSS Syntax & Canonical URI/IPv6 Sanitizer.
 */
import { BROWSER_URLS } from '../core/types';
import {
  cssEscapeSeqLen,
  decodeCssEscapes,
  hasRootSiblingEscape,
  readCssIdentToken,
  readCssQuotedToken,
  rewriteBodyTypeSelectorsInSelector,
  scaleScopedRuleRemUnits,
  scanBalancedCssDelimEnd,
  splitCssSelectorsTopLevel,
  stripCssCommentsPreservingStrings,
} from './browser_css_scope';
const MAX_BROWSER_URL_DECODE_PASSES = 16;
const stripBrowserUrlControls = (raw: string): string => raw.replace(/^[\x00-\x20]+|[\x00-\x20]+$/g, '').replace(/[\t\n\r]+/g, '');

function percentDecodeBrowserOnce(raw: string, plusAsSpace: boolean): string | null {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (plusAsSpace && ch === '+') out += ' ';
    else if (ch === '%' && i + 2 < raw.length && /^[0-9a-fA-F]{2}$/.test(raw.slice(i + 1, i + 3))) {
      const b = parseInt(raw.slice(i + 1, i + 3), 16), isWs = b === 0x09 || b === 0x0a || b === 0x0d;
      if (b === 0 || b === 0x7f || (b < 0x20 && !isWs)) return null;
      if (!isWs) out += String.fromCharCode(b);
      i += 2;
    } else out += ch;
  }
  return out;
}

function percentDecodeBrowserConvergent(raw: string, plusFirst: boolean = false): string | null {
  let cur = plusFirst ? percentDecodeBrowserOnce(raw, true) : raw;
  for (let pass = 0; cur !== null && pass < MAX_BROWSER_URL_DECODE_PASSES; pass++) {
    const next = percentDecodeBrowserOnce(cur, false);
    if (next === null || next === cur) return next;
    cur = next;
  }
  return null;
}

function isLocalOrPrivateIpv4Uint32(ipv4: number): boolean {
  const u = ipv4 >>> 0, b0 = (u >>> 24) & 0xff, b1 = (u >>> 16) & 0xff, b2 = (u >>> 8) & 0xff;
  return (
    b0 === 0 || b0 === 10 || b0 === 127 || b0 >= 224 || (b0 === 100 && b1 >= 64 && b1 <= 127) ||
    (b0 === 169 && b1 === 254) || (b0 === 172 && b1 >= 16 && b1 <= 31) || (b0 === 192 && b1 === 168) ||
    (b0 === 192 && b1 === 0 && (b2 === 0 || b2 === 2)) || (b0 === 203 && b1 === 0 && b2 === 113) ||
    (b0 === 198 && (b1 === 18 || b1 === 19 || (b1 === 51 && b2 === 100)))
  );
}

function parseBrowserIpv4NumericHost(host: string): number | 'ambiguous' | null {
  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(host)) {
    const radix = /^0x/i.test(host) ? 16 : host.startsWith('0') && host.length > 1 ? 8 : 10;
    const val = parseInt(radix === 16 ? host.slice(2) : host, radix);
    return Number.isFinite(val) && val >= 0 && val <= 0xffffffff ? val >>> 0 : 'ambiguous';
  }
  const parts = host.split('.');
  if (parts.length < 2 || parts.length > 4 || !parts.every(p => /^(?:0x[0-9a-f]+|\d+)$/i.test(p))) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (/^0[0-7]+$/.test(part)) nums.push(parseInt(part, 8));
    else if (/^0\d+$/.test(part)) return 'ambiguous';
    else nums.push(/^0x/i.test(part) ? parseInt(part.slice(2), 16) : parseInt(part, 10));
  }
  const last = nums.length - 1;
  if (nums.slice(0, last).some(v => v < 0 || v > 255) || nums[last] < 0 || nums[last] > 2 ** (8 * (4 - last)) - 1) return 'ambiguous';
  return nums.slice(0, last).reduce((acc, v, i) => ((acc >>> 0) + ((v << (8 * (3 - i))) >>> 0)) >>> 0, nums[last]) >>> 0;
}

export function parseIpv6Groups(rawIpv6: string): number[] | null {
  if (!rawIpv6 || rawIpv6.includes('%') || rawIpv6.includes(':::')) return null;
  const dbl = rawIpv6.split('::');
  if (dbl.length > 2) return null;
  const parseSide = (toks: string[], allowV4: boolean): number[] | null => {
    const out: number[] = [];
    for (let i = 0; i < toks.length; i++) {
      const t = toks[i];
      if (!t) return null;
      if (allowV4 && i === toks.length - 1 && t.includes('.')) {
        const oc = t.split('.');
        if (oc.length !== 4 || !oc.every(o => /^(?:0|[1-9]\d{0,2})$/.test(o))) return null;
        const vs = oc.map(Number);
        if (vs.some(n => n < 0 || n > 255)) return null;
        out.push((vs[0] << 8) | vs[1], (vs[2] << 8) | vs[3]);
      } else if (/^[0-9a-fA-F]{1,4}$/.test(t)) out.push(parseInt(t, 16));
      else return null;
    }
    return out;
  };
  if (dbl.length === 2) {
    const lg = parseSide(dbl[0] === '' ? [] : dbl[0].split(':'), false);
    const rt = dbl[1] === '' ? [] : dbl[1].split(':');
    const rg = parseSide(rt, rt.length > 0);
    return lg && rg && lg.length + rg.length <= 7 ? [...lg, ...new Array<number>(8 - lg.length - rg.length).fill(0), ...rg] : null;
  }
  const fg = parseSide(rawIpv6.split(':'), rawIpv6.length > 0);
  return fg && fg.length === 8 ? fg : null;
}

function isLocalOrLoopbackIpv6Groups(g: readonly number[]): boolean {
  if (g.length !== 8 || g.every(x => x === 0)) return true;
  const g0 = g[0] & 0xffff, g1 = g[1] & 0xffff, g2 = g[2] & 0xffff;
  const z4 = g0 === 0 && g1 === 0 && g2 === 0 && g[3] === 0;
  if ((z4 && g[4] === 0 && (g[5] === 0 || g[5] === 0xffff)) || (z4 && g[4] === 0xffff && g[5] === 0)) return true;
  if (g0 === 0x2002 || (g0 === 0x2001 && (g1 === 0 || g1 === 0x0db8)) || (g0 === 0x0100 && g1 === 0 && g2 === 0 && g[3] === 0)) return true;
  if (g0 === 0x0064 && g1 === 0xff9b && ((g2 === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) || g2 === 1)) return true;
  return (g0 & 0xfe00) === 0xfc00 || (g0 & 0xffc0) === 0xfe80 || (g0 & 0xffc0) === 0xfec0 || (g0 & 0xff00) === 0xff00;
}

function isLocalOrLoopbackBrowserAuthority(rawAuthority: string): boolean | 'malformed' {
  if (!rawAuthority || rawAuthority.includes('\\') || rawAuthority.includes('@')) return 'malformed';
  const decAuth = percentDecodeBrowserConvergent(rawAuthority);
  if (decAuth === null || !decAuth || /[@/\\?#\s]/.test(decAuth)) return 'malformed';
  if (decAuth.startsWith('[')) {
    const closeIdx = decAuth.indexOf(']');
    const tail = closeIdx >= 0 ? decAuth.slice(closeIdx + 1) : '';
    if (closeIdx < 0 || (tail && (!/^:[1-9]\d{0,4}$/.test(tail) || Number(tail.slice(1)) > 65535))) return 'malformed';
    const groups = parseIpv6Groups(decAuth.slice(1, closeIdx));
    return groups ? isLocalOrLoopbackIpv6Groups(groups) : 'malformed';
  }
  const colonIdx = decAuth.indexOf(':');
  const rawHost = colonIdx >= 0 ? decAuth.slice(0, colonIdx) : decAuth;
  const portNum = colonIdx >= 0 && /^\d{1,5}$/.test(decAuth.slice(colonIdx + 1)) ? Number(decAuth.slice(colonIdx + 1)) : 80;
  if (!rawHost || /[[\]]/.test(rawHost) || portNum < 1 || portNum > 65535) return 'malformed';
  const host = rawHost.toLowerCase().replace(/\.+$/, '');
  if (!host || host === 'localhost' || host.endsWith('.localhost') || host.includes('%')) return true;
  const ipv4 = parseBrowserIpv4NumericHost(host);
  return ipv4 === 'ambiguous' ? true : typeof ipv4 === 'number' ? isLocalOrPrivateIpv4Uint32(ipv4) : false;
}

export function escapeBrowserHtml(raw: string): string {
  return String(raw).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
const escapeBrowserAttrDoubleQuoted = (raw: string): string =>
  raw.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const escapeRcdataText = (raw: string): string => raw.replace(/</g, '&lt;').replace(/>/g, '&gt;');
const isHtml5TagSpace = (ch: string): boolean => ch === ' ' || ch === '\t' || ch === '\n' || ch === '\f' || ch === '\r';

const MAX_SANITIZE_CONVERGENCE_PASSES = 64;
const MAX_ENTITY_DECODE_PASSES = 4;
const MAX_BROWSER_PROXY_UNWRAP_DEPTH = 4;
const STRICT_TAG_NAME_RE = /^[a-z][a-z0-9]*$/;
const STRICT_ATTR_NAME_RE = /^[a-z][a-z0-9_:-]*$/;
const SAFE_DATA_IMAGE_RE = /^data:image\/(?:png|jpe?g|gif|webp|bmp|x-icon)(?:;[a-z0-9=+-]+)*,/i;
const DANGEROUS_SCHEME_RE =
  /^(?:javascript|vbscript|livescript|jscript|ecmascript|mocha|blob|filesystem|jar|view-source|mhtml|wyciwyg|chrome|chrome-extension|moz-extension|safari-extension|resource|ms-appx|ms-appx-web|intent):/;
const PRE_STAGE_FORBIDDEN_TAG_RE = /<\/?\s*(?:script|iframe|object|embed|applet|base|meta|link)(?=[\t\n\f\r />]|$)/i;
const POST_STAGE_FORBIDDEN_TAG_RE =
  /<\/?\s*(?:script|iframe|object|embed|applet|base|meta|link|dialog|frameset|frame|portal|fencedframe|template|noscript|xmp|noembed|noframes|plaintext|foreignobject|feimage|use|math|annotation-xml|desc|metadata|switch)(?=[\t\n\f\r />]|$)/i;

const FORBIDDEN_CONTAINER_TAGS: ReadonlySet<string> = new Set('script iframe object applet dialog noembed noframes noscript xmp plaintext template portal fencedframe frameset title math annotation-xml foreignobject desc metadata'.split(' '));
const FORBIDDEN_STANDALONE_TAGS: ReadonlySet<string> = new Set('embed base meta link frame param feimage use mglyph malignmark animate set animatemotion animatetransform animatecolor mpath discard handler listener switch font glyph missing-glyph hkern vkern tref altglyph altglyphdef altglyphitem'.split(' '));
const FORBIDDEN_ATTR_NAMES: ReadonlySet<string> = new Set('srcdoc allow sandbox ping attributionsrc attributiondestination browsingtopics http-equiv is xlink:actuate formtarget form formaction target autofocus popover popovertarget popovertargetaction command commandfor onbegin onend onrepeat accesskey contenteditable'.split(' '));
const SVG_HREF_SSRF_TAGS: ReadonlySet<string> = new Set(['image', 'svg', 'pattern', 'filter', 'lineargradient', 'radialgradient', 'mpath', 'textpath', 'cursor']);
const FORM_CONTROL_NAME_TAGS: ReadonlySet<string> = new Set(['input', 'select', 'textarea', 'button', 'output']);
const IDREF_REWRITE_ATTRS: ReadonlySet<string> = new Set(['for', 'list', 'aria-labelledby', 'aria-describedby']);
const SUBRESOURCE_SSRF_ATTRS: ReadonlySet<string> = new Set('src action formaction data poster background manifest archive codebase dynsrc lowsrc'.split(' '));
const PRIVILEGED_API_SEGMENTS: ReadonlySet<string> = new Set(['kernel', 'telemetry', 'status', 'apps']);
const SRCSET_ATTRS: ReadonlySet<string> = new Set(['srcset', 'imagesrcset']);
const SVG_FUNCIRI_ATTRS: ReadonlySet<string> = new Set('filter fill stroke clip-path mask marker marker-start marker-mid marker-end cursor'.split(' '));
const URL_BEARING_ATTRS: ReadonlySet<string> = new Set('href xlink:href src action formaction data poster background cite longdesc profile usemap manifest archive codebase dynsrc lowsrc data-url to from values'.split(' '));
const HTML5_C1_REPLACEMENTS: Readonly<Record<number, string>> = {
  0x80: '\u20ac', 0x82: '\u201a', 0x83: '\u0192', 0x84: '\u201e', 0x85: '\u2026', 0x86: '\u2020', 0x87: '\u2021', 0x88: '\u02c6', 0x89: '\u2030', 0x8a: '\u0160', 0x8b: '\u2039', 0x8c: '\u0152', 0x8e: '\u017d',
  0x91: '\u2018', 0x92: '\u2019', 0x93: '\u201c', 0x94: '\u201d', 0x95: '\u2022', 0x96: '\u2013', 0x97: '\u2014', 0x98: '\u02dc', 0x99: '\u2122', 0x9a: '\u0161', 0x9b: '\u203a', 0x9c: '\u0153', 0x9e: '\u017e', 0x9f: '\u0178',
};
const HTML5_EXACT_ASCII_NAMED_ENTITIES: ReadonlyMap<string, string> = new Map<string, string>([
  ['amp', '&'], ['AMP', '&'], ['apos', "'"], ['ast', '*'], ['bne', '=\u20e5'], ['bsol', '\\'], ['colon', ':'], ['comma', ','], ['commat', '@'], ['DiacriticalGrave', '`'], ['dollar', '$'], ['equals', '='], ['excl', '!'],
  ['fjlig', 'fj'], ['grave', '`'], ['gt', '>'], ['GT', '>'], ['Hat', '^'], ['lbrace', '{'], ['lbrack', '['], ['lcub', '{'], ['lowbar', '_'], ['lpar', '('], ['lsqb', '['], ['lt', '<'], ['LT', '<'], ['midast', '*'],
  ['nbsp', '\u00a0'], ['NewLine', '\n'], ['NonBreakingSpace', '\u00a0'], ['num', '#'], ['nvgt', '>\u20d2'], ['nvlt', '<\u20d2'], ['percnt', '%'], ['period', '.'], ['plus', '+'], ['quest', '?'], ['quot', '"'], ['QUOT', '"'],
  ['rbrace', '}'], ['rbrack', ']'], ['rcub', '}'], ['rpar', ')'], ['rsqb', ']'], ['semi', ';'], ['sol', '/'], ['Tab', '\t'], ['UnderBar', '_'], ['verbar', '|'], ['vert', '|'], ['VerticalLine', '|'],
]);
const HTML5_LEGACY_NAMED_ENTITIES: ReadonlyMap<string, string> = new Map<string, string>([['amp', '&'], ['AMP', '&'], ['gt', '>'], ['GT', '>'], ['lt', '<'], ['LT', '<'], ['nbsp', '\u00a0'], ['quot', '"'], ['QUOT', '"']]);
const HTML5_LONGER_GT_LT_ENTITIES: ReadonlySet<string> = new Set<string>('gtcc gtcir gtdot gtlPar gtquest gtrapprox gtrarr gtrdot gtreqless gtreqqless gtrless gtsim ltcc ltcir ltdot lthree ltimes ltlarr ltquest ltri ltrie ltrif ltrPar'.split(' '));
const BROWSER_SUPERSET_HTML_ENTITIES: ReadonlyMap<string, string> = new Map<string, string>([
  ...Array.from(HTML5_EXACT_ASCII_NAMED_ENTITIES.entries(), ([k, v]): [string, string] => [k.toLowerCase(), v]), ['dash', '-'], ['hyphen', '-'],
]);

function codePointToHtml5NumericEntityChar(code: number): string {
  if (!Number.isFinite(code) || code <= 0 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return '\ufffd';
  if (code >= 0x80 && code <= 0x9f) return HTML5_C1_REPLACEMENTS[code] ?? String.fromCodePoint(code);
  return String.fromCodePoint(code);
}

function decodeNumericHtmlEntityDigits(digits: string, radix: number, maxLen: number): string {
  const stripped = digits.replace(/^0+/, '') || '0';
  return stripped.length > maxLen ? '\ufffd' : codePointToHtml5NumericEntityChar(parseInt(stripped, radix));
}

function decodeNumericHtmlEntitiesOnly(raw: string): string {
  if (!raw.includes('&#')) return raw;
  return raw.replace(
    /&#(?:[xX]0*([0-9a-fA-F]+)|0*([0-9]+));?/g,
    (_m, hex?: string, dec?: string) =>
      hex !== undefined ? decodeNumericHtmlEntityDigits(hex, 16, 6) : decodeNumericHtmlEntityDigits(dec ?? '0', 10, 7)
  );
}

const isAsciiAlpha = (c: number): boolean => (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
const isAsciiDigit = (c: number): boolean => c >= 0x30 && c <= 0x39;
const isAsciiHex = (c: number): boolean => isAsciiDigit(c) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66);

function decodeHtml5ExactOnce(raw: string, inAttribute: boolean): string {
  if (!raw.includes('&')) return raw;
  const matchLegacyPrefix = (name: string): [string, number] | null => {
    for (const len of [4, 3, 2]) {
      const v = name.length >= len ? HTML5_LEGACY_NAMED_ENTITIES.get(name.slice(0, len)) : undefined;
      if (v !== undefined) return [v, len];
    }
    return null;
  };
  let out = '', i = 0;
  const n = raw.length;
  while (i < n) {
    const amp = raw.indexOf('&', i);
    if (amp < 0) { out += raw.slice(i); break; }
    if (amp > i) out += raw.slice(i, amp);
    i = amp;
    if (i + 1 >= n) { out += '&'; break; }
    const nextCode = raw.charCodeAt(i + 1);
    if (nextCode === 0x23) {
      const xCode = i + 2 < n ? raw.charCodeAt(i + 2) : 0;
      const isHex = xCode === 0x78 || xCode === 0x58, digitStart = isHex ? i + 3 : i + 2;
      let j = digitStart;
      while (j < n && (isHex ? isAsciiHex(raw.charCodeAt(j)) : isAsciiDigit(raw.charCodeAt(j)))) j++;
      if (j > digitStart) {
        const digits = raw.slice(digitStart, j);
        if (j < n && raw.charCodeAt(j) === 0x3b) j++;
        out += decodeNumericHtmlEntityDigits(digits, isHex ? 16 : 10, isHex ? 6 : 7);
        i = j;
        continue;
      }
    } else if (isAsciiAlpha(nextCode)) {
      let j = i + 1;
      while (j < n && j - (i + 1) < 32 && (isAsciiAlpha(raw.charCodeAt(j)) || isAsciiDigit(raw.charCodeAt(j)))) j++;
      const name = raw.slice(i + 1, j);
      if (j < n && raw.charCodeAt(j) === 0x3b) {
        const exact = HTML5_EXACT_ASCII_NAMED_ENTITIES.get(name);
        if (exact !== undefined) { out += exact; i = j + 1; continue; }
        const leg = !inAttribute && !HTML5_LONGER_GT_LT_ENTITIES.has(name) ? matchLegacyPrefix(name) : null;
        if (leg) { out += leg[0]; i += 1 + leg[1]; continue; }
      } else if (inAttribute) {
        const ac = j < n ? raw.charCodeAt(j) : 0;
        const leg = ac !== 0x3d && !isAsciiAlpha(ac) && !isAsciiDigit(ac) ? HTML5_LEGACY_NAMED_ENTITIES.get(name) : undefined;
        if (leg !== undefined) { out += leg; i = j; continue; }
      } else {
        const leg = matchLegacyPrefix(name);
        if (leg) { out += leg[0]; i += 1 + leg[1]; continue; }
      }
    }
    out += '&';
    i++;
  }
  return out;
}

export const decodeHtml5AttributeValueExact = (raw: string): string => decodeHtml5ExactOnce(raw, true);
export const decodeHtml5DataStateExact = (raw: string): string => decodeHtml5ExactOnce(raw, false);

function decodeHtmlEntitiesSupersetOnce(raw: string): string {
  if (!raw.includes('&')) return raw;
  return raw.replace(
    /&(?:#(?:[xX]0*([0-9a-fA-F]+)|0*([0-9]+));?|([a-zA-Z][a-zA-Z0-9]{1,30})(;|(?![a-zA-Z0-9=])))/g,
    (full, hex?: string, dec?: string, name?: string) => {
      if (hex !== undefined) return decodeNumericHtmlEntityDigits(hex, 16, 6);
      if (dec !== undefined) return decodeNumericHtmlEntityDigits(dec, 10, 7);
      if (name !== undefined) return BROWSER_SUPERSET_HTML_ENTITIES.get(name.toLowerCase()) ?? full;
      return full;
    }
  );
}

function getHtmlEntityDecodeStages(raw: string): string[] {
  if (!raw.includes('&')) return [raw];
  const stages: string[] = [];
  const push = (s: string): void => { if (!stages.includes(s)) stages.push(s); };
  push(raw);
  push(decodeNumericHtmlEntitiesOnly(raw));
  let curAttr = decodeHtml5AttributeValueExact(raw);
  push(curAttr);
  push(decodeHtml5DataStateExact(raw));
  for (let p = 1; p < MAX_ENTITY_DECODE_PASSES; p++) {
    const next = decodeHtml5AttributeValueExact(curAttr);
    if (next === curAttr) break;
    push((curAttr = next));
  }
  let curSup = raw;
  for (let p = 0; p < MAX_ENTITY_DECODE_PASSES; p++) {
    const next = decodeHtmlEntitiesSupersetOnce(curSup);
    push(next);
    if (next === curSup) break;
    curSup = next;
  }
  return stages;
}

interface BrowserPathWalkResult {
  touchedPrivilegedApi: boolean; touchedJsonpProxy: boolean; touchedMediaProxy: boolean;
  touchedPageProxy: boolean; decodedInlineQuery: string | null;
}

function walkBrowserPathSegments(pathStr: string, out: BrowserPathWalkResult): void {
  const stack: string[] = [];
  const checkStack = (hadSemiParam: boolean): void => {
    if (stack.length < 2 || stack[0] !== 'api') return;
    const second = stack[1];
    if (PRIVILEGED_API_SEGMENTS.has(second) || hadSemiParam) out.touchedPrivilegedApi = true;
    else if (second.startsWith('jsonp_fetch') || second.startsWith('proxy_fetch')) out.touchedJsonpProxy = true;
    else if (second.startsWith('media_proxy') || second.startsWith('wiki_proxy')) out.touchedMediaProxy = true;
    else if (second === 'page_proxy') out.touchedPageProxy = true;
  };
  let sawSemiInApi = false;
  for (const rawSeg of pathStr.replace(/\\/g, '/').split('/')) {
    if (!rawSeg) continue;
    const hasSemi = rawSeg.includes(';');
    const seg = rawSeg.split(';', 1)[0].toLowerCase();
    if (!seg || seg === '.') { if (hasSemi && stack[0] === 'api') sawSemiInApi = true; continue; }
    if (seg === '..') stack.pop();
    else { stack.push(seg); if (hasSemi && stack[0] === 'api') sawSemiInApi = true; }
    if (stack.length === 0) sawSemiInApi = false;
    checkStack(sawSemiInApi);
  }
  checkStack(sawSemiInApi);
}

function inspectBrowserApiPath(rawPath: string): BrowserPathWalkResult | null {
  const decoded = percentDecodeBrowserConvergent(rawPath);
  if (decoded === null) return null;
  const out: BrowserPathWalkResult = {
    touchedPrivilegedApi: false, touchedJsonpProxy: false, touchedMediaProxy: false, touchedPageProxy: false, decodedInlineQuery: null,
  };
  walkBrowserPathSegments(rawPath, out);
  const beforeFrag = decoded.split('#')[0] || '';
  const qIdx = beforeFrag.indexOf('?');
  if (qIdx >= 0) {
    out.decodedInlineQuery = beforeFrag.slice(qIdx + 1);
    walkBrowserPathSegments(beforeFrag.slice(0, qIdx), out);
  }
  walkBrowserPathSegments(beforeFrag, out);
  walkBrowserPathSegments(decoded, out);
  return out;
}

interface BrowserProxyQueryTargets {
  hasUrlParam: boolean;
  urlTargets: string[];
  pageTargets: string[];
}

function collectBrowserProxyQueryTargets(queryStr: string, out: BrowserProxyQueryTargets): boolean {
  const pushOnceTail = (re: RegExp, list: string[], isUrl: boolean): boolean => {
    const m = re.exec(queryStr);
    if (!m) return true;
    if (isUrl) out.hasUrlParam = true;
    const once = percentDecodeBrowserOnce(m[1], false);
    if (once === null) return false;
    const cleaned = stripBrowserUrlControls(once);
    if (isUrl && !cleaned) return false;
    if (cleaned && !list.includes(cleaned)) list.push(cleaned);
    return true;
  };
  if (!pushOnceTail(/(?:^|[&;])url=([\s\S]*)$/i, out.urlTargets, true)) return false;
  if (!pushOnceTail(/(?:^|[&;])page=([\s\S]*)$/i, out.pageTargets, false)) return false;
  for (const pair of queryStr.split(/[&;]/)) {
    if (!pair) continue;
    const eqIdx = pair.indexOf('=');
    const decKey = percentDecodeBrowserConvergent(eqIdx >= 0 ? pair.slice(0, eqIdx) : pair, true);
    if (decKey === null) return false;
    const kl = decKey.trim().toLowerCase();
    if (kl !== 'url' && kl !== 'page') continue;
    const decVal = eqIdx >= 0 ? percentDecodeBrowserConvergent(pair.slice(eqIdx + 1), true) : null;
    const cleaned = decVal !== null ? stripBrowserUrlControls(decVal) : '';
    if (kl === 'url') out.hasUrlParam = true;
    if (!cleaned) return false;
    const target = kl === 'url' ? out.urlTargets : out.pageTargets;
    if (!target.includes(cleaned)) target.push(cleaned);
  }
  return true;
}

function splitAuthorityAndPath(rest: string): { authority: string; remainder: string } | null {
  const m = /[/\\?#]/.exec(rest);
  if (m && rest[m.index] === '\\') return null;
  const authEnd = m ? m.index : rest.length;
  return { authority: rest.slice(0, authEnd), remainder: rest.slice(authEnd) || '/' };
}

function isPrivilegedSingleStageUrl(rawStage: string, depth: number, requireExternalHttpAuthority: boolean): boolean {
  if (depth > MAX_BROWSER_PROXY_UNWRAP_DEPTH) return true;
  if (!rawStage) return requireExternalHttpAuthority;
  for (let i = 0; i < rawStage.length; i++) {
    const c = rawStage.charCodeAt(i);
    if (c === 0 || c === 0x7f || c === 0xfffd) return true;
  }
  const trimmed = stripBrowserUrlControls(rawStage);
  if (!trimmed || trimmed.startsWith('#')) return requireExternalHttpAuthority;
  if (trimmed.startsWith('\\') || trimmed.startsWith('/\\')) return true;

  let hasExplicitHttpScheme = false;
  let authority: string | null = null;
  let remainder = trimmed;
  const firstDelim = /[/\\?#]/.exec(trimmed)?.index ?? trimmed.length;
  const colonIdx = trimmed.slice(0, firstDelim).indexOf(':');
  if (trimmed.startsWith('//')) {
    if (requireExternalHttpAuthority) return true;
    const sp = splitAuthorityAndPath(trimmed.slice(2));
    if (!sp) return true;
    authority = sp.authority;
    remainder = sp.remainder;
  } else if (colonIdx > 0 && /^[a-z][a-z0-9+.-]*$/i.test(trimmed.slice(0, colonIdx))) {
    const scheme = trimmed.slice(0, colonIdx).toLowerCase();
    if (scheme === 'about' || scheme === 'data' || scheme === 'mailto' || scheme === 'tel') {
      return requireExternalHttpAuthority;
    }
    const afterColon = trimmed.slice(colonIdx + 1);
    if (scheme === 'http' || scheme === 'https') {
      if (!afterColon.startsWith('//')) return true;
      const sp = splitAuthorityAndPath(afterColon.slice(2));
      if (!sp || !sp.authority) return true;
      hasExplicitHttpScheme = true;
      authority = sp.authority;
      remainder = sp.remainder;
    } else {
      if (requireExternalHttpAuthority) return true;
      remainder = afterColon.startsWith('//') ? afterColon.slice(2) : afterColon;
    }
  } else if (trimmed.includes('%')) {
    const decWhole = percentDecodeBrowserConvergent(trimmed);
    if (decWhole === null) return true;
    if (decWhole !== trimmed && /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(decWhole)) {
      return isPrivilegedBrowserUrlAcrossStages(decWhole, depth + 1, requireExternalHttpAuthority);
    }
  }

  if (requireExternalHttpAuthority && (!hasExplicitHttpScheme || authority === null)) return true;
  if (authority !== null) {
    const localCheck = isLocalOrLoopbackBrowserAuthority(authority);
    if (localCheck === 'malformed' || (requireExternalHttpAuthority && localCheck)) return true;
  }

  const fullWalk: BrowserPathWalkResult = {
    touchedPrivilegedApi: false, touchedJsonpProxy: false, touchedMediaProxy: false, touchedPageProxy: false, decodedInlineQuery: null,
  };
  walkBrowserPathSegments(remainder, fullWalk);
  if (fullWalk.touchedPrivilegedApi) return true;

  const beforeHash = remainder.split('#')[0] || '/';
  const qIdx = beforeHash.indexOf('?');
  const rawPath = qIdx >= 0 ? beforeHash.slice(0, qIdx) || '/' : beforeHash || '/';
  const rawQuery = qIdx >= 0 ? beforeHash.slice(qIdx + 1) : null;
  const insp = inspectBrowserApiPath(rawPath);
  if (insp === null || insp.touchedPrivilegedApi) return true;
  if (insp.touchedJsonpProxy || insp.touchedMediaProxy || insp.touchedPageProxy) {
    const qTargets: BrowserProxyQueryTargets = { hasUrlParam: false, urlTargets: [], pageTargets: [] };
    if (rawQuery !== null && !collectBrowserProxyQueryTargets(rawQuery, qTargets)) return true;
    if (insp.decodedInlineQuery !== null && !collectBrowserProxyQueryTargets(insp.decodedInlineQuery, qTargets)) return true;
    if ((insp.touchedJsonpProxy || insp.touchedMediaProxy) && qTargets.urlTargets.length === 0) return true;
    if (qTargets.hasUrlParam && qTargets.urlTargets.length === 0) return true;
    if (qTargets.urlTargets.some(inner => isPrivilegedBrowserUrlAcrossStages(inner, depth + 1, true))) return true;
    if (qTargets.pageTargets.some(inner => isPrivilegedBrowserUrlAcrossStages(inner, depth + 1, insp.touchedMediaProxy))) return true;
  }
  return false;
}

function isPrivilegedBrowserUrlAcrossStages(rawCandidate: string, depth: number, requireExternalHttpAuthority: boolean): boolean {
  if (depth > MAX_BROWSER_PROXY_UNWRAP_DEPTH) return true;
  if (!rawCandidate) return requireExternalHttpAuthority;
  const stages = getHtmlEntityDecodeStages(rawCandidate);
  for (let idx = 0; idx < stages.length; idx++) {
    const stage = stages[idx];
    if (isPrivilegedSingleStageUrl(stage, depth, requireExternalHttpAuthority)) return true;
    const cleanStage = typeof URL !== 'undefined' ? stripBrowserUrlControls(stage) : '';
    if (cleanStage && !cleanStage.startsWith('#')) {
      try {
        const resolved = new URL(cleanStage, BROWSER_URLS.GATEWAY_BASE);
        const pathInsp = inspectBrowserApiPath(resolved.pathname);
        if (isPrivilegedSingleStageUrl(resolved.href, depth, requireExternalHttpAuthority) || !pathInsp || pathInsp.touchedPrivilegedApi) return true;
      } catch (err) { void err; if (idx === stages.length - 1 || requireExternalHttpAuthority) return true; }
    }
  }
  return false;
}

export function isPrivilegedHostApiUrl(rawUrl: string, baseUrl?: string): boolean {
  if (!rawUrl) return false;
  if (isPrivilegedBrowserUrlAcrossStages(rawUrl, 0, false)) return true;
  if (!baseUrl) return false;
  const baseStages = getHtmlEntityDecodeStages(baseUrl);
  for (const rStage of getHtmlEntityDecodeStages(rawUrl)) {
    const cleanRaw = stripBrowserUrlControls(rStage);
    if (!cleanRaw || cleanRaw.startsWith('#')) continue;
    for (const bStage of baseStages) {
      const cleanBase = stripBrowserUrlControls(bStage);
      if (!cleanBase) continue;
      try {
        const resolved = new URL(cleanRaw, /^https?:\/\//i.test(cleanBase) ? cleanBase : new URL(cleanBase, BROWSER_URLS.GATEWAY_BASE).href);
        const pathInsp = inspectBrowserApiPath(resolved.pathname);
        if (isPrivilegedSingleStageUrl(resolved.href, 0, false) || !pathInsp || pathInsp.touchedPrivilegedApi) return true;
      } catch (err) { void err; return true; }
    }
  }
  return false;
}

function hasDangerousSchemeCore(rawVal: string, blockFileScheme: boolean): boolean {
  for (const stage of getHtmlEntityDecodeStages(rawVal)) {
    let normalized = '';
    for (let i = 0; i < stage.length; i++) {
      const c = stage.charCodeAt(i);
      if (c > 0x20 && c !== 0x7f) normalized += stage[i];
    }
    const lower = normalized.toLowerCase();
    if (DANGEROUS_SCHEME_RE.test(lower)) return true;
    if (blockFileScheme && lower.startsWith('file:')) return true;
    if (blockFileScheme && lower.startsWith('about:') && lower !== 'about:blank') return true;
    if (lower.startsWith('data:') && !SAFE_DATA_IMAGE_RE.test(lower)) return true;
  }
  return false;
}

export const hasDangerousSchemePrefix = (rawVal: string): boolean => hasDangerousSchemeCore(rawVal, false);
export const hasDangerousUntrustedSchemePrefix = (rawVal: string): boolean => hasDangerousSchemeCore(rawVal, true);

export const isDangerousOrPrivilegedBrowserUri = (rawVal: string, baseUrl?: string): boolean =>
  hasDangerousUntrustedSchemePrefix(rawVal) || isPrivilegedHostApiUrl(rawVal, baseUrl);

function classifyExternalPageBase(baseUrl?: string): { checkSsrf: boolean; allowMediaProxy: boolean; originBase: string } {
  if (!baseUrl) return { checkSsrf: true, allowMediaProxy: true, originBase: '' };
  const cleaned = stripBrowserUrlControls(baseUrl);
  const m = /^(https?):\/\/([^/?#\\]+)/i.exec(cleaned);
  if (!m || isLocalOrLoopbackBrowserAuthority(m[2]) !== false) return { checkSsrf: false, allowMediaProxy: false, originBase: '' };
  return { checkSsrf: true, allowMediaProxy: m[1].toLowerCase() === 'https', originBase: cleaned };
}

function isAllowedMediaProxySubresource(resolved: URL): boolean {
  const h = resolved.hostname.toLowerCase();
  if ((h !== '127.0.0.1' && h !== 'localhost' && h !== '10.0.2.2') || resolved.pathname !== '/api/media_proxy') return false;
  const inner = resolved.searchParams.get('url') || '';
  if (!/^https:\/\//i.test(inner) || isPrivilegedBrowserUrlAcrossStages(inner, 1, true)) return false;
  try {
    const parsedInner = new URL(inner);
    const innerAuth = parsedInner.port ? `${parsedInner.hostname}:${parsedInner.port}` : parsedInner.hostname;
    return !parsedInner.username && !parsedInner.password && isLocalOrLoopbackBrowserAuthority(innerAuth) === false;
  } catch (err) { void err; return false; }
}

export function isSsrfSubresourceBrowserUri(rawVal: string, baseUrl?: string): boolean {
  const ctx = classifyExternalPageBase(baseUrl);
  if (!ctx.checkSsrf) return false;
  for (const stage of getHtmlEntityDecodeStages(rawVal)) {
    const cleaned = stripBrowserUrlControls(stage);
    if (!cleaned || cleaned.startsWith('#') || SAFE_DATA_IMAGE_RE.test(cleaned)) continue;
    if (cleaned.startsWith('\\') || cleaned.startsWith('/\\')) return true;
    const rawAuthMatch = /^(?:(https?):)?\/\/([^/?#\\]*)/i.exec(cleaned);
    if (!rawAuthMatch && !ctx.originBase) continue;
    if (rawAuthMatch) {
      const ac = isLocalOrLoopbackBrowserAuthority(rawAuthMatch[2]);
      if (ac === 'malformed') return true;
      if (ac === true) {
        if (!ctx.allowMediaProxy || typeof URL === 'undefined') return true;
        try {
          const candUrl = rawAuthMatch[1] ? cleaned : `https:${cleaned}`;
          if (!isAllowedMediaProxySubresource(new URL(candUrl))) return true;
        } catch (err) { void err; return true; }
      }
    }
    if (typeof URL !== 'undefined' && (ctx.originBase || rawAuthMatch)) {
      try {
        const u = ctx.originBase ? new URL(cleaned, ctx.originBase) : new URL(rawAuthMatch?.[1] ? cleaned : `https:${cleaned}`);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') return true;
        const hostAuth = u.port ? `${u.hostname}:${u.port}` : u.hostname;
        if (isLocalOrLoopbackBrowserAuthority(hostAuth) !== false && !(ctx.allowMediaProxy && isAllowedMediaProxySubresource(u))) return true;
      } catch (err) { void err; return true; }
    }
  }
  return false;
}

const STATIC_SVG_DATA_ALLOWED_TAGS: ReadonlySet<string> = new Set([
  'svg', 'g', 'path', 'circle', 'ellipse', 'rect', 'line', 'polyline', 'polygon',
  'defs', 'lineargradient', 'radialgradient', 'stop', 'clippath', 'mask',
]);

function isSafeStaticSvgDataUri(raw: string): boolean {
  const trimmed = stripBrowserUrlControls(raw);
  const hdr = /^data:image\/svg\+xml((?:;[a-zA-Z0-9=+-]+)*),([\s\S]*)$/i.exec(trimmed);
  if (!hdr || trimmed.length > 262144) return false;
  const params = hdr[1].toLowerCase();
  const payload = hdr[2];
  let decoded = '';
  if (params.includes(';base64')) {
    if (!/^[A-Za-z0-9+/=\s]+$/.test(payload) || typeof atob !== 'function') return false;
    try {
      decoded = atob(payload.replace(/\s+/g, ''));
    } catch (err) {
      void err;
      return false;
    }
  } else {
    const pct = percentDecodeBrowserOnce(payload, false);
    if (pct === null) return false;
    decoded = pct;
  }
  const cleanSvg = decoded.trim();
  if (!/^<svg[\s>]/i.test(cleanSvg) || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(cleanSvg)) return false;
  if (/\bon[a-z]+\s*=|(?:javascript|vbscript|data|file):|@import|expression\s*\(|url\s*\(\s*["']?(?!#)/i.test(cleanSvg)) {
    return false;
  }
  const withoutStdXmlns = cleanSvg.replace(/\bxmlns(?::xlink)?\s*=\s*(?:"http:\/\/www\.w3\.org\/(?:2000\/svg|1999\/xlink)"|'http:\/\/www\.w3\.org\/(?:2000\/svg|1999\/xlink)')/gi, '');
  if (/(?:https?:|\/\/)/i.test(withoutStdXmlns)) return false;
  const tagRe = /<\s*\/?\s*([a-zA-Z0-9:_-]+)/g;
  let tm: RegExpExecArray | null;
  let sawTag = false;
  while ((tm = tagRe.exec(cleanSvg)) !== null) {
    sawTag = true;
    if (!STATIC_SVG_DATA_ALLOWED_TAGS.has(tm[1].toLowerCase())) return false;
  }
  return sawTag;
}

function isDangerousCssUriCandidate(rawCssUrl: string, baseUrl?: string): boolean {
  const dec = decodeCssEscapes(rawCssUrl);
  if (isSafeStaticSvgDataUri(dec)) return false;
  if (isDangerousOrPrivilegedBrowserUri(dec, baseUrl) || isSsrfSubresourceBrowserUri(dec, baseUrl)) return true;
  for (const stage of getHtmlEntityDecodeStages(rawCssUrl)) {
    const decStage = decodeCssEscapes(stage);
    if (isSafeStaticSvgDataUri(decStage)) continue;
    if (isDangerousOrPrivilegedBrowserUri(decStage, baseUrl) || isSsrfSubresourceBrowserUri(decStage, baseUrl)) return true;
  }
  return false;
}

function extractCssUrlArgument(innerRaw: string): string | null {
  const trimmed = innerRaw.replace(/^[ \t\r\n\f]+|[ \t\r\n\f]+$/g, '');
  if (!trimmed) return '';
  if (trimmed[0] === '"' || trimmed[0] === "'") {
    const tok = readCssQuotedToken(trimmed, 0);
    return trimmed.slice(tok.nextIdx).replace(/^[ \t\r\n\f]+|[ \t\r\n\f]+$/g, '').length === 0 ? tok.content : null;
  }
  return /["'() \t\r\n\f\x00-\x08\x0b\x0e-\x1f\x7f]/.test(trimmed) ? null : trimmed;
}

function neutralizePositionDeclarations(segment: string): string {
  let out = '', i = 0;
  while (i < segment.length) {
    const ch = segment[i];
    if (ch === '"' || ch === "'") { const t = readCssQuotedToken(segment, i); out += t.rawClosed; i = t.nextIdx; continue; }
    if (/[a-zA-Z_-]/.test(ch) || ch === '\\' || segment.charCodeAt(i) >= 0x80) {
      const prop = readCssIdentToken(segment, i);
      if (prop) {
        let ws = prop.endIdx;
        while (ws < segment.length && /\s/.test(segment[ws])) ws++;
        if (prop.decoded.toLowerCase() === 'position' && segment[ws] === ':') {
          let k = ws + 1, valOut = '', rewrotePos = false;
          while (k < segment.length && segment[k] !== ';' && segment[k] !== '}') {
            const vc = segment[k];
            if (vc === '"' || vc === "'") { const qt = readCssQuotedToken(segment, k); valOut += qt.rawClosed; k = qt.nextIdx; }
            else if (/[a-zA-Z_-]/.test(vc) || vc === '\\' || segment.charCodeAt(k) >= 0x80) {
              const vt = readCssIdentToken(segment, k);
              if (!vt) { valOut += vc; k++; continue; }
              const vl = vt.decoded.toLowerCase();
              if (vl === 'fixed') { valOut += 'absolute'; rewrotePos = true; }
              else if (vl === 'sticky' || vl.endsWith('-sticky')) { valOut += 'relative'; rewrotePos = true; }
              else valOut += vt.raw;
              k = vt.endIdx;
            } else { valOut += vc; k++; }
          }
          out += rewrotePos && !/^\s/.test(valOut) ? `position: ${valOut}` : `position:${valOut}`;
          i = k;
          continue;
        }
        out += prop.raw;
        i = prop.endIdx;
        continue;
      }
    }
    out += ch;
    i++;
  }
  return out;
}

const neutralizeFixedPositionCss = (css: string): string => neutralizePositionDeclarations(css);

function prefixCssSelectorIds(sel: string, scopeRoot: string): string {
  const rootId = scopeRoot.startsWith('#') ? scopeRoot.slice(1) : '';
  let out = '', bracket = 0, i = 0;
  while (i < sel.length) {
    const ch = sel[i];
    if (ch === '\\') { const st = cssEscapeSeqLen(sel, i); out += sel.slice(i, i + st); i += st; continue; }
    if (ch === '"' || ch === "'") { const t = readCssQuotedToken(sel, i); out += t.rawClosed; i = t.nextIdx; continue; }
    if (ch === '[') { bracket++; out += ch; i++; continue; }
    if (ch === ']' && bracket > 0) { bracket--; out += ch; i++; continue; }
    if (ch === '#' && bracket === 0) {
      const idTok = readCssIdentToken(sel, i + 1);
      if (idTok) {
        const d = idTok.decoded;
        out += d === rootId ? scopeRoot : d.startsWith('bview-') ? `#${idTok.raw}` : `#bview-${d.replace(/[^a-zA-Z0-9_:-]/g, '_')}`;
        i = idTok.endIdx;
        continue;
      }
    }
    out += ch; i++;
  }
  return out;
}

function containsUnquotedCssAmpersand(sel: string): boolean {
  for (let i = 0; i < sel.length; i++) {
    if (sel[i] === '\\') i++;
    else if (sel[i] === '"' || sel[i] === "'") i = readCssQuotedToken(sel, i).nextIdx - 1;
    else if (sel[i] === '&') return true;
  }
  return false;
}

// `cssEscapeSeqLen`, `compoundTargetsRootOrBody`, and `hasRootSiblingEscape` live in `browser_css_scope.ts`.

function flattenStyleRuleBody(
  parentSels: readonly string[],
  body: string,
  scopeRoot: string,
  depth: number,
  targetsRootElement: boolean = false
): string {
  if (depth > 8) return '';
  let decls = '', nestedRules = '', i = 0, segStart = 0;
  while (i < body.length) {
    const ch = body[i];
    if (ch === '\\') { i += cssEscapeSeqLen(body, i); continue; }
    if (ch === '"' || ch === "'") { i = readCssQuotedToken(body, i).nextIdx; continue; }
    if (ch === ';') { decls += body.slice(segStart, i + 1); i++; segStart = i; continue; }
    if (ch === '{') {
      const subPrelude = body.slice(segStart, i).trim(), j = scanBalancedCssDelimEnd(body, i, '{', '}');
      const subBody = body.slice(i + 1, body[j - 1] === '}' ? j - 1 : j);
      if (/^@(?:media|supports|layer|container)\b/i.test(subPrelude)) {
        const inner = flattenStyleRuleBody(parentSels, subBody, scopeRoot, depth + 1, targetsRootElement).trim();
        if (inner) nestedRules += `${subPrelude} { ${inner} } `;
      } else if (subPrelude && !subPrelude.startsWith('@')) {
        const combined: string[] = [];
        for (const rawSub of splitCssSelectorsTopLevel(subPrelude)) {
          const sub = rewriteBodyTypeSelectorsInSelector(prefixCssSelectorIds(rawSub.trim(), scopeRoot));
          if (!sub || /:host(?:-context)?\b/i.test(decodeCssEscapes(sub))) continue;
          if (!containsUnquotedCssAmpersand(sub)) {
            for (const p of parentSels) { const cand = `${p} ${sub}`; if (!hasRootSiblingEscape(cand, scopeRoot)) combined.push(cand); }
          } else if (sub.startsWith('&') && !containsUnquotedCssAmpersand(sub.slice(1))) {
            const tail = sub.slice(1);
            for (const p of parentSels) {
              const cand = `${p}${tail}`;
              if ((!tail || /^[\s>+~.:[#]/.test(tail)) && !hasRootSiblingEscape(cand, scopeRoot)) combined.push(cand);
            }
          }
        }
        if (combined.length > 0) nestedRules += flattenStyleRuleBody(combined, subBody, scopeRoot, depth + 1, false);
      }
      i = j; segStart = j; continue;
    }
    i++;
  }
  if (segStart < body.length) decls += body.slice(segStart);
  const cleanDecls = scaleScopedRuleRemUnits(neutralizeFixedPositionCss(decls).trim(), targetsRootElement);
  return `${cleanDecls ? `${parentSels.join(', ')} { ${cleanDecls} } ` : ''}${nestedRules}`;
}

export function scopeUntrustedCssRules(rawCss: string, scopeRoot: string = '#browser-view-surface'): string {
  if (!rawCss.includes('{')) return neutralizeFixedPositionCss(rawCss);
  let out = '', i = 0, ruleStart = 0;
  while (i < rawCss.length) {
    const ch = rawCss[i];
    if (ch === '\\') { i += cssEscapeSeqLen(rawCss, i); continue; }
    if (ch === '"' || ch === "'") { i = readCssQuotedToken(rawCss, i).nextIdx; continue; }
    if (ch === ';' && rawCss.slice(ruleStart, i).trim().startsWith('@')) { i++; ruleStart = i; continue; }
    if (ch === '{') {
      const prelude = rawCss.slice(ruleStart, i).trim(), j = scanBalancedCssDelimEnd(rawCss, i, '{', '}');
      const body = rawCss.slice(i + 1, rawCss[j - 1] === '}' ? j - 1 : j);
      if (prelude.startsWith('@')) {
        if (/^@(?:media|supports|layer|container)\b/i.test(prelude)) out += `${prelude} { ${scopeUntrustedCssRules(body, scopeRoot).trim()} } `;
        else if (/^@(?:-[a-z]+-)?keyframes\b/i.test(prelude)) {
          const kfMatch = /^(@(?:-[a-z]+-)?keyframes\s+)([a-zA-Z_][a-zA-Z0-9_-]*)$/.exec(prelude);
          if (kfMatch) out += `${kfMatch[1]}${kfMatch[2].startsWith('bview-') ? kfMatch[2] : `bview-${kfMatch[2]}`} { ${neutralizeFixedPositionCss(body).trim()} } `;
        }
      } else if (prelude) {
        const scopedSels: string[] = [];
        let targetsRoot = false;
        for (const rawSel of splitCssSelectorsTopLevel(prelude)) {
          const ts = rawSel.trim();
          if (!ts || containsUnquotedCssAmpersand(ts) || /:host(?:-context)?\b/i.test(decodeCssEscapes(ts))) continue;
          const sel = prefixCssSelectorIds(ts, scopeRoot);
          if (!sel || hasRootSiblingEscape(sel, scopeRoot)) continue;
          if (/^(?:html|:root)$/i.test(sel) || sel === scopeRoot) targetsRoot = true;
          let scoped: string;
          if (sel === scopeRoot || (sel.startsWith(scopeRoot) && /^[\s>.:[#]/.test(sel.slice(scopeRoot.length)))) {
            scoped = rewriteBodyTypeSelectorsInSelector(sel);
          } else if (/^(?:html\s+body|body)(?=$|[\s>.:[#])/i.test(sel)) {
            scoped = rewriteBodyTypeSelectorsInSelector(sel.replace(/^(?:html\s+body|body)/i, `${scopeRoot} .browser-page-body`));
          } else if (/^(?:html|:root)(?=$|[\s>.:[#])/i.test(sel)) {
            scoped = rewriteBodyTypeSelectorsInSelector(sel.replace(/^(?:html|:root)/i, scopeRoot));
          } else {
            scoped = `${scopeRoot} ${rewriteBodyTypeSelectorsInSelector(sel)}`;
          }
          if (!hasRootSiblingEscape(scoped, scopeRoot)) scopedSels.push(scoped);
        }
        if (scopedSels.length > 0) out += flattenStyleRuleBody(scopedSels, body, scopeRoot, 0, targetsRoot);
      }
      i = j; ruleStart = j; continue;
    }
    i++;
  }
  return out.trim();
}

function sanitizeCssCore(
  cssInput: string, baseUrl?: string, escapeRawLt: boolean = false, insideImageSet: boolean = false, prefixFragIds: boolean = false
): { css: string; poisoned: boolean } {
  const noComments = stripCssCommentsPreservingStrings(cssInput);
  let out = '', poisoned = false, i = 0;
  while (i < noComments.length) {
    const ch = noComments[i];
    if (ch === '"' || ch === "'") {
      const tok = readCssQuotedToken(noComments, i);
      if (insideImageSet && isDangerousCssUriCandidate(tok.content, baseUrl)) poisoned = true;
      out += tok.rawClosed;
      i = tok.nextIdx;
    } else if (ch === '@') {
      let atPos = i + 1;
      while (atPos < noComments.length && /\s/.test(noComments[atPos])) atPos++;
      const atIdent = readCssIdentToken(noComments, atPos);
      const atLower = atIdent ? atIdent.decoded.toLowerCase() : '';
      if (atLower === 'import' || atLower === 'charset' || atLower === 'namespace') {
        if (!escapeRawLt) return { css: '', poisoned: true };
        let k = atIdent ? atIdent.endIdx : atPos;
        while (k < noComments.length && noComments[k] !== ';' && noComments[k] !== '{') {
          const c = noComments[k];
          k = c === '"' || c === "'" ? readCssQuotedToken(noComments, k).nextIdx : c === '(' ? scanBalancedCssDelimEnd(noComments, k, '(', ')') : k + (c === '\\' ? 2 : 1);
        }
        if (k >= noComments.length) return { css: '', poisoned: true };
        i = noComments[k] === '{' ? scanBalancedCssDelimEnd(noComments, k, '{', '}') : k + 1;
        continue;
      }
      out += '@';
      i++;
    } else if (/[a-zA-Z_-]/.test(ch) || ch === '\\' || noComments.charCodeAt(i) >= 0x80) {
      const ident = readCssIdentToken(noComments, i);
      if (!ident) { out += ch; i++; continue; }
      const lowerIdent = ident.decoded.toLowerCase();
      let afterWs = ident.endIdx;
      while (afterWs < noComments.length && /\s/.test(noComments[afterWs])) afterWs++;
      const nextSym = noComments[afterWs];
      if ((lowerIdent === 'expression' && nextSym === '(') || ((lowerIdent === '-moz-binding' || lowerIdent === 'behavior') && nextSym === ':')) {
        return { css: '', poisoned: true };
      }
      const isCssUrlOrSrcFunc = lowerIdent === 'url' || lowerIdent === 'src' || /^(?:-[a-z0-9-]+-)(?:url|src)$/.test(lowerIdent);
      const isCssImageSetFunc = /^(?:-[a-z0-9-]+-)?image-set$/.test(lowerIdent);
      if (nextSym === '(' && (isCssUrlOrSrcFunc || isCssImageSetFunc)) {
        const endIdx = scanBalancedCssDelimEnd(noComments, afterWs, '(', ')');
        const rawArg = noComments.slice(afterWs + 1, noComments[endIdx - 1] === ')' ? endIdx - 1 : endIdx);
        if (isCssUrlOrSrcFunc) {
          const extracted = extractCssUrlArgument(rawArg);
          if (extracted === null || isDangerousCssUriCandidate(extracted, baseUrl)) {
            if (insideImageSet) poisoned = true;
            out += 'none';
          } else {
            let cleanUrl = decodeCssEscapes(extracted);
            if (prefixFragIds && cleanUrl.startsWith('#') && cleanUrl.length > 1) {
              const frag = cleanUrl.slice(1);
              if (!frag.startsWith('bview-') && /^[a-zA-Z0-9_.:-]+$/.test(frag)) cleanUrl = `#bview-${frag}`;
            }
            const canonicalFn = lowerIdent.endsWith('src') ? lowerIdent : 'url';
            out += `${canonicalFn}("${cleanUrl.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}")`;
          }
        } else {
          const innerRes = sanitizeCssCore(rawArg, baseUrl, escapeRawLt, true, prefixFragIds);
          if (innerRes.poisoned) { if (insideImageSet) poisoned = true; out += 'none'; }
          else out += `${lowerIdent}(${innerRes.css})`;
        }
        i = endIdx;
      } else { out += ident.raw; i = ident.endIdx; }
    } else { out += ch; i++; }
  }
  const finalized = neutralizeFixedPositionCss(out);
  return { css: escapeRawLt ? finalized.replace(/</g, '\\3c ') : finalized, poisoned };
}

export const sanitizeCssStyleBlock = (rawCss: string, baseUrl?: string, scopeRoot: string = '#browser-view-surface'): string =>
  scopeUntrustedCssRules(sanitizeCssCore(rawCss, baseUrl, true, false, true).css, scopeRoot);

export function sanitizeCssInlineStyle(rawAttrCss: string, baseUrl?: string): string {
  let cur = sanitizeCssCore(rawAttrCss, baseUrl, false, false, true).css;
  for (let pass = 0; pass < MAX_ENTITY_DECODE_PASSES; pass++) {
    const decOnce = decodeHtml5AttributeValueExact(cur);
    const next = sanitizeCssCore(decOnce, baseUrl, false, false, true).css;
    if (next === cur) break;
    cur = next;
  }
  return cur;
}

const VALID_SRCSET_DESCRIPTOR_RE = /^(?:\d+[wh]|(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?x)$/i;

export function parseSrcsetCandidateUrls(rawSrcset: string): string[] {
  const candidates: string[] = [], n = rawSrcset.length;
  let i = 0;
  const push = (tok: string): void => { if (tok && !candidates.includes(tok)) candidates.push(tok); };
  while (i < n) {
    while (i < n && (isHtml5TagSpace(rawSrcset[i]) || rawSrcset[i] === ',')) i++;
    if (i >= n) break;
    const urlStart = i;
    while (i < n && !isHtml5TagSpace(rawSrcset[i])) i++;
    const rawUrlToken = rawSrcset.slice(urlStart, i);
    if (rawUrlToken.endsWith(',')) { push(rawUrlToken.replace(/,+$/, '')); continue; }
    push(rawUrlToken);
    let parenDepth = 0, descTok = '';
    const flushDesc = (): void => {
      const td = descTok.replace(/,+$/, '');
      descTok = '';
      if (!td || VALID_SRCSET_DESCRIPTOR_RE.test(td)) return;
      push(td);
      const cp = td.indexOf(',');
      if (cp >= 0 && cp + 1 < td.length) push(td.slice(cp + 1));
      for (const sub of [...td.split(/[()]+/), ...td.split(/[(),]+/)]) {
        if (sub && !VALID_SRCSET_DESCRIPTOR_RE.test(sub) && /[:/\\%&?]|\.\./.test(sub)) push(sub);
      }
    };
    while (i < n) {
      const ch = rawSrcset[i];
      if (parenDepth === 0 && ch === ',') { i++; break; }
      if (isHtml5TagSpace(ch)) { flushDesc(); i++; continue; }
      if (parenDepth === 0 && ch === '(') parenDepth = 1;
      else if (parenDepth !== 0 && ch === ')') parenDepth = 0;
      descTok += ch;
      i++;
    }
    flushDesc();
  }
  return candidates;
}

function isDangerousSrcsetValue(rawSrcset: string, baseUrl?: string): boolean {
  if (!rawSrcset.trim()) return true;
  for (const stage of getHtmlEntityDecodeStages(rawSrcset)) {
    const cands = parseSrcsetCandidateUrls(stage);
    if (cands.length === 0 || cands.some(u => isDangerousOrPrivilegedBrowserUri(u, baseUrl) || isSsrfSubresourceBrowserUri(u, baseUrl))) return true;
  }
  return false;
}

interface ParsedHtmlAttr { name: string; value: string; hasEq: boolean; }

function parseHtml5TagAttributes(html: string, startPos: number): { attrs: ParsedHtmlAttr[]; endIdx: number; selfClosing: boolean; closed: boolean } {
  const attrs: ParsedHtmlAttr[] = [], n = html.length;
  let i = startPos;
  while (i < n) {
    while (i < n && isHtml5TagSpace(html[i])) i++;
    if (i >= n) break;
    if (html[i] === '>') return { attrs, endIdx: i + 1, selfClosing: false, closed: true };
    if (html[i] === '/') { i++; if (html[i] === '>') return { attrs, endIdx: i + 1, selfClosing: true, closed: true }; continue; }
    const nameStart = i;
    if (html[i] === '=') i++;
    while (i < n && !isHtml5TagSpace(html[i]) && html[i] !== '=' && html[i] !== '/' && html[i] !== '>') i++;
    const name = html.slice(nameStart, i);
    while (i < n && isHtml5TagSpace(html[i])) i++;
    let hasEq = false, value = '';
    if (html[i] === '=') {
      hasEq = true; i++;
      while (i < n && isHtml5TagSpace(html[i])) i++;
      if (i >= n) break;
      if (html[i] === '"' || html[i] === "'") {
        const q = html[i++], vs = i;
        while (i < n && html[i] !== q) i++;
        if (i >= n) break;
        value = html.slice(vs, i++);
      } else {
        const vs = i;
        while (i < n && !isHtml5TagSpace(html[i]) && html[i] !== '>') i++;
        if (i >= n) break;
        value = html.slice(vs, i);
      }
    }
    if (name) attrs.push({ name, value, hasEq });
  }
  return { attrs, endIdx: n, selfClosing: false, closed: false };
}

function serializeSanitizedStartTag(lowerTag: string, attrs: readonly ParsedHtmlAttr[], selfClosing: boolean, baseUrl?: string): string {
  const kept: string[] = [];
  const seenLower = new Set<string>();
  const keepAttr = (k: string, v?: string): void => { kept.push(v === undefined ? k : `${k}="${v}"`); };
  for (const attr of attrs) {
    const lowerName = attr.name.toLowerCase();
    if (!STRICT_ATTR_NAME_RE.test(lowerName) || seenLower.has(lowerName)) continue;
    seenLower.add(lowerName);
    if (lowerName.startsWith('on') || FORBIDDEN_ATTR_NAMES.has(lowerName)) continue;
    const decodedVal = attr.hasEq ? decodeHtml5AttributeValueExact(attr.value) : '';
    if (lowerName === 'xmlns') {
      const ns = decodedVal.trim();
      if (ns !== 'http://www.w3.org/2000/svg' && ns !== 'http://www.w3.org/1999/xhtml') continue;
    } else if (lowerName === 'xmlns:xlink') {
      if (decodedVal.trim() !== 'http://www.w3.org/1999/xlink') continue;
    } else if (lowerName.startsWith('xmlns:')) continue;

    if (!attr.hasEq) {
      if (
        !URL_BEARING_ATTRS.has(lowerName) && !SRCSET_ATTRS.has(lowerName) && !SVG_FUNCIRI_ATTRS.has(lowerName) &&
        !IDREF_REWRITE_ATTRS.has(lowerName) && lowerName !== 'style' && lowerName !== 'id' && lowerName !== 'name'
      ) keepAttr(lowerName);
    } else if (lowerName === 'name') {
      // Eliminate DOM clobbering (`<img name="cookie">`, `<form name="location">`, `<a name="...">`):
      // only retain `name` on actual form controls and prefix with `bview-` so `window`/`document` globals never collide.
      if (FORM_CONTROL_NAME_TAGS.has(lowerTag)) {
        const cleanName = decodedVal.trim();
        if (/^[a-zA-Z0-9_.:-]{1,64}$/.test(cleanName)) {
          keepAttr('name', escapeBrowserAttrDoubleQuoted(cleanName.startsWith('bview-') ? cleanName : `bview-${cleanName}`));
        }
      }
    } else if (lowerName === 'id') {
      const cleanId = decodedVal.trim();
      if (/^[a-zA-Z0-9_.:-]+$/.test(cleanId)) {
        keepAttr('id', escapeBrowserAttrDoubleQuoted(cleanId.startsWith('bview-') ? cleanId : `bview-${cleanId}`));
      }
    } else if (IDREF_REWRITE_ATTRS.has(lowerName)) {
      const tokens = decodedVal.trim().split(/\s+/).filter(Boolean);
      const validList = tokens.length > 0 && (lowerName !== 'list' || tokens.length === 1) && tokens.every(t => /^[a-zA-Z0-9_.:-]+$/.test(t));
      if (validList) {
        const prefixed = tokens.map(t => (t.startsWith('bview-') ? t : `bview-${t}`)).join(' ');
        keepAttr(lowerName, escapeBrowserAttrDoubleQuoted(prefixed));
      }
    } else if (SRCSET_ATTRS.has(lowerName)) {
      if (!isDangerousSrcsetValue(decodedVal, baseUrl)) {
        let resolvedSrcset = decodedVal;
        if (baseUrl && /^https?:\/\//i.test(baseUrl) && typeof URL !== 'undefined') {
          const resolveCand = (u: string): string => {
            if (!u || /^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|#)/.test(u)) return u;
            try {
              const abs = new URL(u, baseUrl).href;
              if (!isSsrfSubresourceBrowserUri(abs, baseUrl) && !isDangerousOrPrivilegedBrowserUri(abs, baseUrl)) return abs;
            } catch (e) { console.debug('[Sanitizer] srcset URL keep:', e); }
            return u;
          };
          const outParts: string[] = [], sn = decodedVal.length;
          let si = 0;
          while (si < sn) {
            while (si < sn && (isHtml5TagSpace(decodedVal[si]) || decodedVal[si] === ',')) si++;
            if (si >= sn) break;
            const us = si;
            while (si < sn && !isHtml5TagSpace(decodedVal[si])) si++;
            const tok = decodedVal.slice(us, si);
            if (tok.endsWith(',')) { outParts.push(resolveCand(tok.replace(/,+$/, ''))); continue; }
            const ds = si;
            let pd = 0;
            while (si < sn) {
              if (pd === 0 && decodedVal[si] === ',') { si++; break; }
              if (pd === 0 && decodedVal[si] === '(') pd = 1;
              else if (pd !== 0 && decodedVal[si] === ')') pd = 0;
              si++;
            }
            const rawDesc = decodedVal.slice(ds, decodedVal[si - 1] === ',' ? si - 1 : si).trim();
            outParts.push(rawDesc ? `${resolveCand(tok)} ${rawDesc}` : resolveCand(tok));
          }
          if (outParts.length > 0) resolvedSrcset = outParts.join(', ');
        }
        keepAttr(lowerName, escapeBrowserAttrDoubleQuoted(resolvedSrcset));
      }
    } else if (lowerName === 'style') {
      const cleanStyle = sanitizeCssInlineStyle(decodedVal, baseUrl);
      if (cleanStyle.trim()) keepAttr('style', escapeBrowserAttrDoubleQuoted(cleanStyle));
    } else if (SVG_FUNCIRI_ATTRS.has(lowerName)) {
      let cleanFuncIri = sanitizeCssInlineStyle(decodedVal, baseUrl);
      if (lowerName !== 'cursor') {
        cleanFuncIri = cleanFuncIri.replace(/\b(?:url|src)\(\s*"(?![#]bview-)[^"]*"\s*\)/gi, 'none');
      }
      if (cleanFuncIri.trim()) keepAttr(lowerName, escapeBrowserAttrDoubleQuoted(cleanFuncIri));
    } else if (URL_BEARING_ATTRS.has(lowerName)) {
      const checkSubSsrf =
        SUBRESOURCE_SSRF_ATTRS.has(lowerName) ||
        ((lowerName === 'href' || lowerName === 'xlink:href') && (lowerName === 'xlink:href' || SVG_HREF_SSRF_TAGS.has(lowerTag)));
      const allowStaticSvgImg = lowerTag === 'img' && lowerName === 'src' && isSafeStaticSvgDataUri(decodedVal);
      const isBadUrl =
        !allowStaticSvgImg &&
        (isDangerousOrPrivilegedBrowserUri(decodedVal, baseUrl) ||
          (checkSubSsrf && isSsrfSubresourceBrowserUri(decodedVal, baseUrl)));
      if (isBadUrl) {
        if ((lowerName === 'href' || lowerName === 'action') && !SVG_HREF_SSRF_TAGS.has(lowerTag)) keepAttr(lowerName, '#');
      } else {
        let finalUrl = decodedVal;
        if ((lowerTag === 'img' || lowerTag === 'source') && lowerName === 'src' && baseUrl && /^https?:\/\//i.test(baseUrl) && !/^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|#)/.test(decodedVal.trim())) {
          try { const abs = new URL(decodedVal.trim(), baseUrl).href; if (!isSsrfSubresourceBrowserUri(abs, baseUrl) && !isDangerousOrPrivilegedBrowserUri(abs, baseUrl)) finalUrl = abs; } catch (e) { console.debug('[Sanitizer] img URL keep:', e); }
        }
        keepAttr(lowerName, escapeBrowserAttrDoubleQuoted(finalUrl));
      }
    } else if (!hasDangerousUntrustedSchemePrefix(decodedVal)) keepAttr(lowerName, escapeBrowserAttrDoubleQuoted(decodedVal));
  }
  return `<${lowerTag}${kept.length > 0 ? ` ${kept.join(' ')}` : ''}${selfClosing ? ' /' : ''}>`;
}

function findMatchingRawEndTag(html: string, fromIdx: number, targetLowerTag: string): { contentEnd: number; afterCloseIdx: number } {
  const n = html.length, prefixLen = targetLowerTag.length + 2;
  for (let k = fromIdx; k < n; ) {
    const lt = html.indexOf('</', k);
    if (lt < 0) break;
    const b = html[lt + prefixLen];
    if (html.slice(lt + 2, lt + prefixLen).toLowerCase() === targetLowerTag && (b === undefined || isHtml5TagSpace(b) || b === '/' || b === '>')) {
      const ep = parseHtml5TagAttributes(html, lt + prefixLen);
      return { contentEnd: lt, afterCloseIdx: ep.closed ? ep.endIdx : n };
    }
    k = lt + 2;
  }
  return { contentEnd: n, afterCloseIdx: n };
}

function tokenizeAndSanitizeHtmlOnce(html: string, baseUrl?: string): string {
  let out = '', pos = 0, svgDepth = 0;
  const n = html.length;
  while (pos < n) {
    const ltIdx = html.indexOf('<', pos);
    if (ltIdx < 0) { out += html.slice(pos); break; }
    if (ltIdx > pos) out += html.slice(pos, ltIdx);
    pos = ltIdx;
    if (pos + 1 >= n) { out += '&lt;'; break; }
    const next = html[pos + 1];
    if (next === '!') {
      if (html.slice(pos, pos + 4) === '<!--') {
        pos += 4;
        if (html[pos] === '>') pos++;
        else if (html.slice(pos, pos + 2) === '->') pos += 2;
        else while (pos < n) {
          if (html.slice(pos, pos + 3) === '-->') { pos += 3; break; }
          if (html.slice(pos, pos + 4) === '--!>') { pos += 4; break; }
          pos++;
        }
      } else { const cd = html.indexOf('>', pos + 2); pos = cd < 0 ? n : cd + 1; }
    } else if (next === '?') { const cp = html.indexOf('>', pos + 2); pos = cp < 0 ? n : cp + 1; }
    else if (next === '/') {
      if (pos + 2 >= n) { out += '&lt;/'; break; }
      if (!/[a-zA-Z]/.test(html[pos + 2])) { const cb = html.indexOf('>', pos + 2); pos = cb < 0 ? n : cb + 1; continue; }
      let ne = pos + 2;
      while (ne < n && !isHtml5TagSpace(html[ne]) && html[ne] !== '/' && html[ne] !== '>') ne++;
      const tag = html.slice(pos + 2, ne).toLowerCase(), pe = parseHtml5TagAttributes(html, ne);
      if (!pe.closed) { out += escapeBrowserHtml(html.slice(pos)); break; }
      pos = pe.endIdx;
      if (tag === 'svg' && svgDepth > 0) svgDepth--;
      if (STRICT_TAG_NAME_RE.test(tag) && !FORBIDDEN_CONTAINER_TAGS.has(tag) && !FORBIDDEN_STANDALONE_TAGS.has(tag) && tag !== 'style' && tag !== 'textarea') out += `</${tag}>`;
    } else if (/[a-zA-Z]/.test(next)) {
      let ne = pos + 1;
      while (ne < n && !isHtml5TagSpace(html[ne]) && html[ne] !== '/' && html[ne] !== '>') ne++;
      const tag = html.slice(pos + 1, ne).toLowerCase(), po = parseHtml5TagAttributes(html, ne);
      if (!po.closed) { out += escapeBrowserHtml(html.slice(pos)); break; }
      pos = po.endIdx;
      if (!STRICT_TAG_NAME_RE.test(tag) || FORBIDDEN_STANDALONE_TAGS.has(tag)) continue;
      if (FORBIDDEN_CONTAINER_TAGS.has(tag)) pos = findMatchingRawEndTag(html, pos, tag).afterCloseIdx;
      else if (tag === 'style' || tag === 'textarea') {
        const re = findMatchingRawEndTag(html, pos, tag), raw = html.slice(pos, re.contentEnd);
        pos = re.afterCloseIdx;
        if (svgDepth > 0) continue; // Drop foreign-content <svg><style>/<svg><textarea> to prevent mXSS.
        const inner = tag === 'style' ? sanitizeCssStyleBlock(raw, baseUrl) : escapeRcdataText(raw);
        out += `${serializeSanitizedStartTag(tag, po.attrs, false, baseUrl)}${inner}</${tag}>`;
      } else { if (tag === 'svg' && !po.selfClosing) svgDepth++; out += serializeSanitizedStartTag(tag, po.attrs, po.selfClosing, baseUrl); }
    } else { out += '&lt;'; pos++; }
  }
  return out;
}

export function sanitizeUntrustedBrowserHtml(rawHtml: string, baseUrl?: string): string {
  if (!rawHtml) return '';
  let cur = rawHtml, preConverged = false;
  for (let pass = 0; pass < MAX_SANITIZE_CONVERGENCE_PASSES; pass++) {
    const next = cur
      .replace(/<script(?=[\t\n\f\r />])(?:[^>"']|"[^"]*"|'[^']*')*>[\s\S]*?(?:<\/script(?=[\t\n\f\r />])[^>]*>|$)/gi, '')
      .replace(/<\/?script(?=[\t\n\f\r />])(?:[^>"']|"[^"]*"|'[^']*')*>/gi, '')
      .replace(/<(iframe|object|applet)(?=[\t\n\f\r />])(?:[^>"']|"[^"]*"|'[^']*')*>[\s\S]*?(?:<\/\1(?=[\t\n\f\r />])[^>]*>|$)/gi, '')
      .replace(/<\/?(?:iframe|object|embed|applet|base|meta|link)(?=[\t\n\f\r />])(?:[^>"']|"[^"]*"|'[^']*')*>/gi, '');
    if (next === cur) { preConverged = true; break; }
    cur = next;
  }
  if (!preConverged || PRE_STAGE_FORBIDDEN_TAG_RE.test(cur)) return escapeBrowserHtml(cur);
  let tokenized = tokenizeAndSanitizeHtmlOnce(cur, baseUrl), postConverged = false;
  for (let pass = 0; pass < MAX_SANITIZE_CONVERGENCE_PASSES; pass++) {
    const next = tokenizeAndSanitizeHtmlOnce(tokenized, baseUrl);
    if (next === tokenized) { postConverged = true; break; }
    tokenized = next;
  }
  return !postConverged || POST_STAGE_FORBIDDEN_TAG_RE.test(tokenized) ? escapeBrowserHtml(tokenized) : tokenized;
}
if (typeof window !== 'undefined') { window.__hros_sanitize_browser_html = sanitizeUntrustedBrowserHtml; window.__hros_sanitize_css_block = sanitizeCssStyleBlock; }
