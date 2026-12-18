/**
 * HR-OS Desktop Shell Orchestrator & Bootstrap
 * ============================================
 * Strongly-typed top-level desktop shell coordinator binding WindowManager,
 * DockComponent, TaskbarComponent, ThemeManager, and VFS/ExFAT services.
 */

import { APPS, syncAppBinariesToVfs } from './apps/registry';
import { EXFAT_SERVICE } from './core/exfat_service';
import { HR_HOST_SDK } from './core/hr_host_sdk';
import { installSurfaceInnerHtmlHook, isStandardRgbBrowser, isStaticWebHost, solidifyDomSurfaces } from './core/surface';
import { SVG_ICONS, SvgCacheScope, scopeSvgMarkup } from './ui/icons';
import { VS6_SVG_ICONS } from './core/hr_debugger_theme';
import { THEME_MANAGER } from './core/theme';
import {
  AppId,
  CustomAppLaunchEvent,
  normalizeThemeChromeId,
  ShellEvent,
  ThemeChromeId,
  ThemeName,
} from './core/types';
import { VFS_INSTANCE } from './core/vfs';
import { WindowManager } from './core/window_manager';
import { installResponsiveShellController } from './core/responsive_layout';
import { hydrateExfatDirectoryFromKernel, rehydrateInstalledApps } from './core/hr_app_lifecycle';
import { DockComponent } from './ui/dock';
import { TaskbarComponent } from './ui/taskbar';

const MAX_SHELL_JSONP_DEPTH = 4;
const MAX_PERCENT_DECODE_PASSES_TS = 16;
const SHELL_JSONP_TIMEOUT_MS = 90000;

const NAMED_HTML_ENTITIES_TS: Record<string, string> = {
  amp: '&',
  colon: ':',
  sol: '/',
  bsol: '\\',
  quest: '?',
  num: '#',
  equals: '=',
  semi: ';',
  percnt: '%',
  period: '.',
  commat: '@',
  plus: '+',
  lowbar: '_',
  underbar: '_',
  hyphen: '-',
  dash: '-',
  lsqb: '[',
  lbrack: '[',
  rsqb: ']',
  rbrack: ']',
  excl: '!',
  dollar: '$',
  apos: "'",
  quot: '"',
  lt: '<',
  gt: '>',
  lpar: '(',
  rpar: ')',
  ast: '*',
  midast: '*',
  comma: ',',
  hat: '^',
  grave: '`',
  diacriticalgrave: '`',
  lcub: '{',
  lbrace: '{',
  verbar: '|',
  vert: '|',
  verticalline: '|',
  rcub: '}',
  rbrace: '}',
};

function hasControlCharsTs(raw: string): boolean {
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function percentDecodeOnceTs(raw: string, plusAsSpace: boolean): string {
  let out = '';
  let i = 0;
  while (i < raw.length) {
    const ch = raw[i];
    if (plusAsSpace && ch === '+') {
      out += ' ';
      i += 1;
      continue;
    }
    if (ch === '%' && i + 2 < raw.length) {
      const hex = raw.slice(i + 1, i + 3);
      if (/^[0-9A-Fa-f]{2}$/.test(hex)) {
        out += String.fromCharCode(parseInt(hex, 16));
        i += 3;
        continue;
      }
    }
    out += ch;
    i += 1;
  }
  return out;
}

function isAllowedQueryWsCodeTs(code: number): boolean {
  return code === 0x09 || code === 0x0a || code === 0x0d;
}

function hasForbiddenQueryValueCharsTs(raw: string): boolean {
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if ((code <= 0x1f || code === 0x7f) && !isAllowedQueryWsCodeTs(code)) {
      return true;
    }
  }
  return false;
}

function percentDecodeConvergentTs(raw: string): string | null {
  if (hasControlCharsTs(raw)) return null;
  let cur = raw;
  for (let pass = 0; pass < MAX_PERCENT_DECODE_PASSES_TS; pass++) {
    const next = percentDecodeOnceTs(cur, false);
    if (hasControlCharsTs(next)) return null;
    if (next === cur) {
      return cur;
    }
    cur = next;
  }
  return null;
}

function percentDecodeQueryValueConvergentTs(raw: string): string | null {
  if (hasControlCharsTs(raw)) return null;
  let cur = percentDecodeOnceTs(raw, true);
  if (hasForbiddenQueryValueCharsTs(cur)) return null;
  for (let pass = 0; pass < MAX_PERCENT_DECODE_PASSES_TS; pass++) {
    const next = percentDecodeOnceTs(cur, false);
    if (hasForbiddenQueryValueCharsTs(next)) return null;
    if (next === cur) {
      return cur;
    }
    cur = next;
  }
  return null;
}

function decodeQueryValuePreservingWsOnceTs(rawV: string): string | null {
  let out = '';
  let i = 0;
  while (i < rawV.length) {
    const ch = rawV[i];
    if (ch === '%' && i + 2 < rawV.length) {
      const hex = rawV.slice(i + 1, i + 3);
      if (/^[0-9A-Fa-f]{2}$/.test(hex)) {
        const dec = parseInt(hex, 16);
        if (dec === 0x09) {
          out += '%09';
        } else if (dec === 0x0a) {
          out += '%0A';
        } else if (dec === 0x0d) {
          out += '%0D';
        } else if (dec <= 0x1f || dec === 0x7f) {
          return null;
        } else {
          out += String.fromCharCode(dec);
        }
        i += 3;
        continue;
      }
    }
    const code = rawV.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return null;
    out += ch;
    i += 1;
  }
  return out;
}

function decodeQueryAndFragPreservingWsOnceTs(afterQ: string): string | null {
  const hashIdx = afterQ.indexOf('#');
  const queryPart = hashIdx >= 0 ? afterQ.slice(0, hashIdx) : afterQ;
  const fragPart = hashIdx >= 0 ? afterQ.slice(hashIdx + 1) : null;
  let out = '';
  let start = 0;
  for (let idx = 0; idx <= queryPart.length; idx++) {
    const isDelim = idx === queryPart.length || queryPart[idx] === '&' || queryPart[idx] === ';';
    if (!isDelim) continue;
    const pair = queryPart.slice(start, idx);
    if (pair) {
      const eqIdx = pair.indexOf('=');
      if (eqIdx >= 0) {
        const decK = percentDecodeOnceTs(pair.slice(0, eqIdx), false);
        if (hasControlCharsTs(decK)) return null;
        const decV = decodeQueryValuePreservingWsOnceTs(pair.slice(eqIdx + 1));
        if (decV === null) return null;
        out += `${decK}=${decV}`;
      } else {
        const decK = percentDecodeOnceTs(pair, false);
        if (hasControlCharsTs(decK)) return null;
        out += decK;
      }
    }
    if (idx < queryPart.length) {
      out += queryPart[idx];
    }
    start = idx + 1;
  }
  if (fragPart !== null) {
    const decF = percentDecodeOnceTs(fragPart, false);
    if (hasControlCharsTs(decF)) return null;
    out += `#${decF}`;
  }
  return out;
}

function percentDecodeUrlPreservingQueryWsTs(raw: string): string | null {
  if (hasControlCharsTs(raw)) return null;
  let cur = raw;
  for (let pass = 0; pass < MAX_PERCENT_DECODE_PASSES_TS; pass++) {
    const fragIdx = cur.indexOf('#');
    const beforeFrag = fragIdx >= 0 ? cur.slice(0, fragIdx) : cur;
    const qIdx = beforeFrag.indexOf('?');
    let next: string;
    if (qIdx < 0) {
      next = percentDecodeOnceTs(cur, false);
      if (hasControlCharsTs(next)) return null;
    } else {
      const pStr = percentDecodeOnceTs(cur.slice(0, qIdx), false);
      if (hasControlCharsTs(pStr)) return null;
      const qStr = decodeQueryAndFragPreservingWsOnceTs(cur.slice(qIdx + 1));
      if (qStr === null) return null;
      next = `${pStr}?${qStr}`;
    }
    if (next === cur) {
      return cur;
    }
    cur = next;
  }
  return null;
}

function isValidUrlQueryTs(query: string): boolean {
  if (hasControlCharsTs(query)) return false;
  for (const pair of query.split(/[&;]/)) {
    if (!pair) continue;
    const eqIdx = pair.indexOf('=');
    if (eqIdx >= 0) {
      const keyConv = percentDecodeConvergentTs(percentDecodeOnceTs(pair.slice(0, eqIdx), true));
      if (keyConv === null || percentDecodeQueryValueConvergentTs(pair.slice(eqIdx + 1)) === null) {
        return false;
      }
    } else if (percentDecodeConvergentTs(percentDecodeOnceTs(pair, true)) === null) {
      return false;
    }
  }
  return true;
}

function unescapeHtmlEntitiesTs(raw: string): string | null {
  if (hasControlCharsTs(raw)) return null;
  let out = '';
  let i = 0;
  while (i < raw.length) {
    if (raw[i] === '&' && i + 1 < raw.length) {
      const rest = raw.slice(i + 1);
      const numMatch = /^#(?:([xX])([0-9A-Fa-f]{1,6})|(\d{1,7}))(;?)/.exec(rest);
      if (numMatch) {
        const code = numMatch[1] ? parseInt(numMatch[2], 16) : parseInt(numMatch[3], 10);
        if (code <= 0x1f || code === 0x7f || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) {
          return null;
        }
        out += String.fromCodePoint(code);
        i += 1 + numMatch[0].length;
        continue;
      }
      const nameMatch = /^([A-Za-z0-9]{1,24})(;?)/.exec(rest);
      if (nameMatch) {
        const lower = nameMatch[1].toLowerCase();
        const hasSemi = nameMatch[2] === ';';
        const nextChar = rest[nameMatch[0].length] || '';
        const allowBare =
          (lower === 'amp' || lower === 'lt' || lower === 'gt' || lower === 'quot') && nextChar !== '=';
        if (hasSemi || allowBare) {
          if (lower === 'tab' || lower === 'newline') {
            return null;
          }
          const mapped = NAMED_HTML_ENTITIES_TS[lower];
          if (mapped !== undefined) {
            out += mapped;
            i += 1 + nameMatch[1].length + (hasSemi ? 1 : 0);
            continue;
          }
        }
      }
    }
    out += raw[i];
    i += 1;
  }
  return hasControlCharsTs(out) ? null : out;
}

function isValidPortDigitsTs(portStr: string): boolean {
  if (!/^\d{1,5}$/.test(portStr)) return false;
  const num = Number(portStr);
  return num >= 1 && num <= 65535;
}

function splitAndValidateHostPortTs(auth: string): string | null {
  if (!auth || auth.includes('@')) return null;
  if (auth.startsWith('[')) {
    const closeIdx = auth.indexOf(']');
    if (closeIdx < 0) return null;
    const host = auth.slice(0, closeIdx + 1);
    const after = auth.slice(closeIdx + 1);
    if (!after) return host;
    if (!after.startsWith(':')) return null;
    return isValidPortDigitsTs(after.slice(1)) ? host : null;
  }
  const colonIdx = auth.indexOf(':');
  if (colonIdx < 0) {
    return auth.includes('[') || auth.includes(']') ? null : auth;
  }
  const host = auth.slice(0, colonIdx);
  const portStr = auth.slice(colonIdx + 1);
  if (!host || host.includes('[') || host.includes(']') || !isValidPortDigitsTs(portStr)) {
    return null;
  }
  return host;
}

function validateAuthorityHostTs(rawAuth: string): string | null {
  if (!rawAuth || rawAuth.includes('\\') || hasControlCharsTs(rawAuth)) return null;
  if (splitAndValidateHostPortTs(rawAuth) === null) return null;
  const decAuth = percentDecodeConvergentTs(rawAuth);
  if (decAuth === null || !decAuth || /[@/\\?# ]/.test(decAuth) || hasControlCharsTs(decAuth)) {
    return null;
  }
  const host = splitAndValidateHostPortTs(decAuth);
  return host ? host.toLowerCase() : null;
}

interface SplitUrlPartsTs {
  scheme: string | null;
  authority: string | null;
  rawPath: string;
  rawQuery: string | null;
  entityRawQuery: string | null;
}

type UrlParseOutcomeTs =
  | { kind: 'empty' }
  | { kind: 'malformed' }
  | { kind: 'valid'; parts: SplitUrlPartsTs };

function stripUrlFragmentTs(rem: string): string {
  const idx = rem.indexOf('#');
  return idx >= 0 ? rem.slice(0, idx) : rem;
}

function stripNonEntityFragmentTs(rem: string): string {
  for (let i = 0; i < rem.length; i++) {
    if (rem[i] === '#' && (i === 0 || rem[i - 1] !== '&')) {
      return rem.slice(0, i);
    }
  }
  return rem;
}

function splitPathAndQueryTs(rem: string): {
  rawPath: string;
  rawQuery: string | null;
  entityRawQuery: string | null;
} {
  const noFrag = stripUrlFragmentTs(rem);
  const qIdx = noFrag.indexOf('?');
  const rawPath = qIdx >= 0 ? noFrag.slice(0, qIdx) || '/' : noFrag || '/';
  const rawQuery = qIdx >= 0 ? noFrag.slice(qIdx + 1) : null;
  const noNonEntFrag = stripNonEntityFragmentTs(rem);
  let entityRawQuery: string | null = null;
  if (noNonEntFrag.length > noFrag.length) {
    const eqIdx = noNonEntFrag.indexOf('?');
    if (eqIdx >= 0) {
      const cand = noNonEntFrag.slice(eqIdx + 1);
      if (cand !== rawQuery) {
        entityRawQuery = cand;
      }
    }
  }
  return { rawPath, rawQuery, entityRawQuery };
}

function finalizeUrlPartsTs(parts: SplitUrlPartsTs): UrlParseOutcomeTs {
  if (
    (parts.rawQuery !== null && !isValidUrlQueryTs(parts.rawQuery)) ||
    (parts.entityRawQuery !== null && !isValidUrlQueryTs(parts.entityRawQuery))
  ) {
    return { kind: 'malformed' };
  }
  return { kind: 'valid', parts };
}

function parseUrlStructureTs(rawUrl: string): UrlParseOutcomeTs {
  if (hasControlCharsTs(rawUrl)) return { kind: 'malformed' };
  const trimmed = rawUrl.replace(/^ +| +$/g, '');
  if (!trimmed) return { kind: 'empty' };
  if (trimmed.startsWith('\\') || trimmed.startsWith('/\\')) {
    return { kind: 'malformed' };
  }

  if (trimmed.startsWith('//')) {
    const rest = trimmed.slice(2);
    const m = /[/?#]/.exec(rest);
    const authEnd = m ? m.index : rest.length;
    const authority = rest.slice(0, authEnd);
    if (validateAuthorityHostTs(authority) === null) {
      return { kind: 'malformed' };
    }
    return finalizeUrlPartsTs({ scheme: '', authority, ...splitPathAndQueryTs(rest.slice(authEnd)) });
  }

  const delimMatch = /[/\\?#]/.exec(trimmed);
  const firstDelim = delimMatch ? delimMatch.index : trimmed.length;
  const colonIdx = trimmed.slice(0, firstDelim).indexOf(':');
  if (colonIdx > 0) {
    const scheme = trimmed.slice(0, colonIdx);
    if (/^[A-Za-z][A-Za-z0-9+.-]*$/.test(scheme)) {
      const afterColon = trimmed.slice(colonIdx + 1);
      if (/^https?$/i.test(scheme)) {
        if (!afterColon.startsWith('//')) {
          return { kind: 'malformed' };
        }
        const stripped = afterColon.slice(2);
        const m = /[/?#]/.exec(stripped);
        const authEnd = m ? m.index : stripped.length;
        const authority = stripped.slice(0, authEnd);
        if (validateAuthorityHostTs(authority) === null) {
          return { kind: 'malformed' };
        }
        return finalizeUrlPartsTs({ scheme, authority, ...splitPathAndQueryTs(stripped.slice(authEnd)) });
      }
      if (afterColon.startsWith('\\') || afterColon.startsWith('/\\')) {
        return { kind: 'malformed' };
      }
      let rest = afterColon;
      if (afterColon.startsWith('//')) {
        const afterSlashes = afterColon.slice(2);
        const pm = /[/?#]/.exec(afterSlashes);
        const pathOff = pm ? pm.index : afterSlashes.length;
        if (afterSlashes.slice(0, pathOff).includes('\\')) {
          return { kind: 'malformed' };
        }
        rest = afterSlashes.slice(pathOff);
      }
      return finalizeUrlPartsTs({ scheme, authority: null, ...splitPathAndQueryTs(rest) });
    }
  }
  return finalizeUrlPartsTs({ scheme: null, authority: null, ...splitPathAndQueryTs(trimmed) });
}

interface PathInspectionTs {
  touchedKernelApi: boolean;
  touchedJsonpProxy: boolean;
  touchedWikiProxy: boolean;
  hasTraversalOrBackslash: boolean;
  decodedInlineQuery: string | null;
}

function checkSegmentStackTs(stack: string[], out: PathInspectionTs): void {
  if (stack.length < 2 || stack[0] !== 'api') return;
  const second = stack[1];
  if (second === 'kernel' || second === 'telemetry' || second === 'status' || second === 'apps') {
    out.touchedKernelApi = true;
  } else if (second.startsWith('jsonp_fetch') || second.startsWith('proxy_fetch')) {
    out.touchedJsonpProxy = true;
  } else if (
    second.startsWith('media_proxy') ||
    second.startsWith('page_proxy') ||
    second.startsWith('wiki_proxy')
  ) {
    out.touchedWikiProxy = true;
  }
}

function walkPathSegmentsTs(pathStr: string, out: PathInspectionTs): void {
  if (pathStr.includes('\\') || pathStr.includes(';')) {
    out.hasTraversalOrBackslash = true;
  }
  const stack: string[] = [];
  for (const rawSeg of pathStr.replace(/\\/g, '/').split('/')) {
    if (!rawSeg) continue;
    const seg = rawSeg.split(';', 1)[0].toLowerCase();
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      out.hasTraversalOrBackslash = true;
      stack.pop();
      checkSegmentStackTs(stack, out);
    } else {
      stack.push(seg);
      checkSegmentStackTs(stack, out);
    }
  }
  checkSegmentStackTs(stack, out);
}

function inspectUrlPathTs(rawPath: string): PathInspectionTs | null {
  const decoded = percentDecodeConvergentTs(rawPath);
  if (decoded === null) return null;
  const out: PathInspectionTs = {
    touchedKernelApi: false,
    touchedJsonpProxy: false,
    touchedWikiProxy: false,
    hasTraversalOrBackslash: false,
    decodedInlineQuery: null,
  };
  walkPathSegmentsTs(rawPath, out);
  const beforeFrag = decoded.split('#')[0] || '';
  if (decoded.includes('#') || beforeFrag.includes('?')) {
    out.hasTraversalOrBackslash = true;
  }
  const qIdx = beforeFrag.indexOf('?');
  if (qIdx >= 0) {
    out.decodedInlineQuery = beforeFrag.slice(qIdx + 1);
    walkPathSegmentsTs(beforeFrag.slice(0, qIdx), out);
  }
  walkPathSegmentsTs(beforeFrag, out);
  return out;
}

function pushDedupTs(list: string[], candidate: string): void {
  const clean = candidate.replace(/^ +| +$/g, '');
  if (clean && !list.includes(clean)) {
    list.push(clean);
  }
}

function collectQueryUrlValuesIntoTs(query: string, isWikiProxy: boolean, urls: string[]): boolean {
  if (hasControlCharsTs(query)) return false;
  if (isWikiProxy) {
    const m = /url=/i.exec(query);
    if (m) {
      const tail = query.slice(m.index + 4);
      const once = percentDecodeOnceTs(tail, false);
      if (hasControlCharsTs(once)) return false;
      const unesc = unescapeHtmlEntitiesTs(once);
      if (unesc === null) return false;
      pushDedupTs(urls, unesc);
      const conv = percentDecodeUrlPreservingQueryWsTs(unesc);
      if (conv === null) return false;
      const convUnesc = unescapeHtmlEntitiesTs(conv);
      if (convUnesc === null) return false;
      pushDedupTs(urls, convUnesc);
    }
  }
  const pairs = [...query.split('&'), ...query.split(/[&;]/)];
  for (const pair of pairs) {
    if (!pair) continue;
    const eqIdx = pair.indexOf('=');
    const rawK = eqIdx >= 0 ? pair.slice(0, eqIdx) : pair;
    const rawV = eqIdx >= 0 ? pair.slice(eqIdx + 1) : '';
    const keyConv = percentDecodeConvergentTs(percentDecodeOnceTs(rawK, true));
    if (keyConv === null) return false;
    const valOnce = percentDecodeOnceTs(rawV, true);
    if (hasControlCharsTs(valOnce)) return false;
    if (keyConv.toLowerCase() !== 'url') continue;
    const valConv = percentDecodeUrlPreservingQueryWsTs(valOnce);
    if (valConv === null) return false;
    if (isWikiProxy) {
      const u1 = unescapeHtmlEntitiesTs(valOnce);
      const u2 = unescapeHtmlEntitiesTs(valConv);
      if (u1 === null || u2 === null) return false;
      pushDedupTs(urls, u1);
      pushDedupTs(urls, u2);
    } else {
      pushDedupTs(urls, valOnce);
      if (valConv !== valOnce) {
        pushDedupTs(urls, valConv);
      }
    }
  }
  return true;
}

function extractProxyInnerUrlsTs(
  rawQuery: string | null,
  entityRawQuery: string | null,
  inlineQuery: string | null,
  isWikiProxy: boolean,
): string[] | null {
  const out: string[] = [];
  if (rawQuery !== null && !collectQueryUrlValuesIntoTs(rawQuery, isWikiProxy, out)) {
    return null;
  }
  if (inlineQuery !== null && !collectQueryUrlValuesIntoTs(inlineQuery, isWikiProxy, out)) {
    return null;
  }
  if (out.length === 0) {
    return out;
  }
  if (entityRawQuery !== null && !collectQueryUrlValuesIntoTs(entityRawQuery, isWikiProxy, out)) {
    return null;
  }
  return out;
}

function isLocalKernelTargetHostTs(rawUrl: string): boolean {
  const parsed = parseUrlStructureTs(rawUrl);
  if (parsed.kind !== 'valid') return false;
  const parts = parsed.parts;
  if (parts.scheme === null && parts.authority === null) {
    if (rawUrl.includes('%')) {
      const dec = percentDecodeUrlPreservingQueryWsTs(rawUrl);
      if (dec === null) return false;
      if (dec !== rawUrl) {
        const decParsed = parseUrlStructureTs(dec);
        if (decParsed.kind === 'malformed') return false;
        if (
          decParsed.kind === 'valid' &&
          (decParsed.parts.scheme !== null || decParsed.parts.authority !== null)
        ) {
          return isLocalKernelTargetHostTs(dec);
        }
      }
    }
    return true;
  }
  if (!parts.scheme || !/^https?$/i.test(parts.scheme) || !parts.authority) {
    return false;
  }
  const host = validateAuthorityHostTs(parts.authority);
  return host === '127.0.0.1' || host === '10.0.2.2' || host === '10.0.2.15' || host === 'localhost';
}

function targetsKernelPrivilegedApiTs(rawUrl: string, depth: number = 0): boolean {
  if (depth > MAX_SHELL_JSONP_DEPTH) return true;
  const parsed = parseUrlStructureTs(rawUrl);
  if (parsed.kind === 'empty') return false;
  if (parsed.kind === 'malformed') return true;
  const parts = parsed.parts;
  if (parts.scheme === null && parts.authority === null && rawUrl.includes('%')) {
    const dec = percentDecodeUrlPreservingQueryWsTs(rawUrl);
    if (dec === null) return true;
    if (dec !== rawUrl) {
      const decParsed = parseUrlStructureTs(dec);
      if (decParsed.kind === 'malformed') return true;
      if (
        decParsed.kind === 'valid' &&
        (decParsed.parts.scheme !== null || decParsed.parts.authority !== null)
      ) {
        return targetsKernelPrivilegedApiTs(dec, depth + 1);
      }
    }
  }
  const insp = inspectUrlPathTs(parts.rawPath);
  if (insp === null) return true;
  if (insp.touchedKernelApi) return true;
  if (insp.touchedJsonpProxy || insp.touchedWikiProxy) {
    const decPath = percentDecodeConvergentTs(parts.rawPath);
    if (decPath === null || decPath.includes(';')) return true;
    const innerUrls = extractProxyInnerUrlsTs(
      parts.rawQuery,
      parts.entityRawQuery,
      insp.decodedInlineQuery,
      insp.touchedWikiProxy,
    );
    if (innerUrls === null || innerUrls.length === 0) return true;
    return innerUrls.some(u => targetsKernelPrivilegedApiTs(u, depth + 1));
  }
  return false;
}

export function isAllowedShellFetchTarget(rawUrl: string, depth: number = 0): boolean {
  if (depth > MAX_SHELL_JSONP_DEPTH) return false;
  if (!targetsKernelPrivilegedApiTs(rawUrl, depth)) {
    return true;
  }
  if (!isLocalKernelTargetHostTs(rawUrl)) {
    return false;
  }
  const parsed = parseUrlStructureTs(rawUrl);
  if (parsed.kind !== 'valid') return false;
  const insp = inspectUrlPathTs(parsed.parts.rawPath);
  if (insp === null || insp.hasTraversalOrBackslash || insp.touchedWikiProxy) {
    return false;
  }
  if (insp.touchedJsonpProxy) {
    if (
      (parsed.parts.rawQuery !== null && parsed.parts.rawQuery.includes(';')) ||
      (parsed.parts.entityRawQuery !== null && parsed.parts.entityRawQuery.includes(';'))
    ) {
      return false;
    }
    const innerUrls = extractProxyInnerUrlsTs(
      parsed.parts.rawQuery,
      parsed.parts.entityRawQuery,
      insp.decodedInlineQuery,
      false,
    );
    return (
      innerUrls !== null &&
      innerUrls.length > 0 &&
      innerUrls.every(u => isLocalKernelTargetHostTs(u) && isAllowedShellFetchTarget(u, depth + 1))
    );
  }
  return true;
}

export class DesktopShell {
  private wm: WindowManager;
  private dock: DockComponent;
  private taskbar: TaskbarComponent;

  constructor() {
    this.wm = new WindowManager();
    this.dock = new DockComponent();
    this.taskbar = new TaskbarComponent();
  }

  public bootstrap(): void {
    // 0. Use CORS-free script-tag JSONP transport on bare-metal data: origin without re-entrant JS borrows
    const rgbBrowser = typeof isStandardRgbBrowser === 'function' && isStandardRgbBrowser();
    if (!rgbBrowser && typeof window !== 'undefined' && typeof document !== 'undefined') {
      window.__hros_drain_queue = () => '';
      const nativeFetch = typeof window.fetch === 'function' ? window.fetch.bind(window) : null;
      const isSameOriginGateway =
        typeof window.location?.origin === 'string' &&
        (window.location.origin === 'http://10.0.2.2:18080' ||
          window.location.origin === 'http://127.0.0.1:18080');
      let seq = 0;
      window.fetch = (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
        const rawUrl = typeof input === 'string' ? input : (input instanceof URL ? input.href : input.url);
        if (!isAllowedShellFetchTarget(rawUrl)) {
          return Promise.reject(new Error('Blocked external-host /api/kernel RPC request'));
        }
        const isDirectKernelApi =
          rawUrl.startsWith('http://10.0.2.2:18080/api/kernel/') ||
          rawUrl.startsWith('http://127.0.0.1:18080/api/kernel/') ||
          rawUrl.startsWith('/api/kernel/');
        const isSameOriginTarget =
          isDirectKernelApi ||
          (rawUrl.startsWith('/') && !rawUrl.startsWith('//')) ||
          rawUrl.startsWith('http://10.0.2.2:18080/') ||
          rawUrl.startsWith('http://127.0.0.1:18080/');
        // Prefer direct binary/JSON native fetch() (zero DOM <script> injection, zero base64 query bloat)
        // whenever executing on a same-origin gateway document.
        if (nativeFetch && isSameOriginGateway) {
          const target = isSameOriginTarget
            ? rawUrl
            : `/api/proxy_fetch?url=${encodeURIComponent(rawUrl)}`;
          return nativeFetch(target, init);
        }
        const reqMethod = (init?.method || 'GET').toUpperCase();
        let postQuerySuffix = '';
        if (reqMethod === 'POST') {
          let contentType = 'application/x-www-form-urlencoded';
          const hdrs = init?.headers;
          if (hdrs instanceof Headers) {
            contentType = hdrs.get('content-type') || hdrs.get('Content-Type') || contentType;
          } else if (Array.isArray(hdrs)) {
            const pair = hdrs.find(([k]) => k.toLowerCase() === 'content-type');
            if (pair) contentType = pair[1];
          } else if (hdrs && typeof hdrs === 'object') {
            for (const [k, v] of Object.entries(hdrs)) {
              if (k.toLowerCase() === 'content-type' && typeof v === 'string') {
                contentType = v;
                break;
              }
            }
          }
          const rawBody = typeof init?.body === 'string' ? init.body : '';
          const bytes = new TextEncoder().encode(rawBody);
          let bin = '';
          for (let i = 0; i < bytes.length; i++) {
            bin += String.fromCharCode(bytes[i]);
          }
          const b64 = btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
          postQuerySuffix =
            `&method=POST&ct=${encodeURIComponent(contentType)}&body_b64=${encodeURIComponent(b64)}`;
        }
        return new Promise<Response>((resolve, reject) => {
          const idx = ++seq;
          const globalFn: `__hros_j_${number}` = `__hros_j_${idx}`;
          const script = document.createElement('script');
          let settled = false;
          let timeoutId: ReturnType<typeof setTimeout> | null = null;
          const cleanup = (): void => {
            if (timeoutId !== null) {
              clearTimeout(timeoutId);
              timeoutId = null;
            }
            delete window[globalFn];
            script.onload = null;
            script.onerror = null;
            if (script.parentNode && typeof script.parentNode.removeChild === 'function') {
              script.parentNode.removeChild(script);
            } else if (typeof script.remove === 'function') {
              script.remove();
            }
          };
          timeoutId = setTimeout(() => {
            if (settled) return;
            settled = true;
            cleanup();
            reject(new Error('JSONP script request timed out'));
          }, SHELL_JSONP_TIMEOUT_MS);
          window[globalFn] = (payload: { status: number; body: string; final_url?: string; error?: string }) => {
            if (settled) return;
            settled = true;
            cleanup();
            if (!payload || typeof payload.status !== 'number' || payload.status < 200 || payload.status >= 600) {
              reject(new Error(`HTTP ${payload ? payload.status : 502}`));
              return;
            }
            const bodyStr = payload.body || '';
            const respHeaders: Record<string, string> = {};
            if (typeof payload.final_url === 'string' && /^https?:\/\//i.test(payload.final_url)) {
              respHeaders['X-HROS-Final-URL'] = payload.final_url;
            }
            if (payload.status >= 400 && typeof payload.error === 'string' && payload.error.trim()) {
              respHeaders['X-HROS-Error'] = payload.error.replace(/[\r\n]+/g, ' ').trim().slice(0, 200);
            }
            resolve(
              new Response(bodyStr, {
                status: payload.status,
                statusText: payload.status >= 400 ? 'Error' : 'OK',
                headers: respHeaders,
              })
            );
          };
          script.onload = () => {
            if (settled) return;
            settled = true;
            cleanup();
            reject(new Error('JSONP script loaded without invoking callback'));
          };
          script.onerror = () => {
            if (settled) return;
            settled = true;
            cleanup();
            reject(new Error('JSONP script network error'));
          };
          const isSameOriginJsonpFallback = isDirectKernelApi;
          if (isSameOriginJsonpFallback) {
            const absUrl = rawUrl.startsWith('/') ? `http://10.0.2.2:18080${rawUrl}` : rawUrl;
            const sep = absUrl.includes('?') ? '&' : '?';
            script.src = `${absUrl}${sep}cb=${globalFn}${postQuerySuffix}`;
          } else {
            script.src = `http://10.0.2.2:18080/api/jsonp_fetch?url=${encodeURIComponent(rawUrl)}&cb=${globalFn}${postQuerySuffix}`;
          }
          (document.head || document.body).appendChild(script);
        });
      };
      if (typeof window.__HROS_LIVE_GATEWAY__ === 'boolean') {
        delete window.__HROS_LIVE_GATEWAY__;
      }
      if (typeof HR_HOST_SDK.api?.get === 'function') {
        void HR_HOST_SDK.api.get('/api/kernel/status').catch(err => {
          console.debug('[DesktopShell] Initial kernel status fetch note:', err);
        });
      }
    }
    // 1. Install SWGL surface solidification hook, sync app binaries to VFS, mount ExFAT volume, and initialize theme manager
    installSurfaceInnerHtmlHook();
    syncAppBinariesToVfs(APPS);
    EXFAT_SERVICE.mountVolume();
    THEME_MANAGER.init();
    window.__hros_theme = THEME_MANAGER;
    window.setTheme = (name: ThemeName | ThemeChromeId | string) => {
      const normalized = normalizeThemeChromeId(String(name || ''));
      if (normalized) {
        THEME_MANAGER.setTheme(normalized);
      }
    };
    window.getTheme = () => THEME_MANAGER.getTheme();

    window.__hros_wm = this.wm;
    window.wm = this.wm;
    window.WINDOW_MANAGER = this.wm;
    window.__hros_vfs = VFS_INSTANCE;

    // 1. Adopt pre-rendered static HTML windows (with resizing and dragging)
    this.wm.adoptExistingWindows();
    rehydrateInstalledApps(this.wm);
    if (typeof setTimeout === 'function') {
      setTimeout(() => {
        void hydrateExfatDirectoryFromKernel();
      }, 250);
    }

    // 2. Setup global keyboard shortcuts & window snapping
    this.wm.setupKeyboardShortcuts();

    // 3. Bind dock tiles & desktop shortcuts
    this.dock.bindOrRender(APPS, this.wm);

    // 4. Initialize taskbar start menu, system tray, and clock loop
    this.taskbar.initialize(APPS, this.wm);
    if (typeof document !== 'undefined' && isStaticWebHost()) {
      const trayEl = document.getElementById('taskbar-system-tray');
      if (trayEl && !document.getElementById('tray-hros-home') && typeof document.createElement === 'function') {
        const trayLinkCss =
          'color:inherit;text-decoration:none;font-family:DejaVu Sans,sans-serif;font-size:10px;font-weight:bold;opacity:0.92;padding:1px 5px;margin-right:2px;white-space:nowrap;border-radius:2px;';
        const langLink = document.createElement('a');
        langLink.id = 'tray-hrlang-home';
        langLink.className = 'tray-ext-link';
        langLink.href = 'https://dmnk.co/hr-lang/#playground';
        langLink.target = '_blank';
        langLink.rel = 'noopener';
        langLink.title = 'Try HR-Lang in the browser playground';
        langLink.textContent = 'HR-Lang';
        langLink.style.cssText = trayLinkCss;
        const homeLink = document.createElement('a');
        homeLink.id = 'tray-hros-home';
        homeLink.className = 'tray-ext-link';
        homeLink.href = './';
        homeLink.target = '_top';
        homeLink.title = 'Return to HR-OS home page';
        homeLink.textContent = 'HR-OS';
        homeLink.style.cssText = trayLinkCss;
        trayEl.insertBefore(langLink, trayEl.firstChild);
        trayEl.insertBefore(homeLink, langLink);
      }
    }
    if (typeof document !== 'undefined' && document.body && rgbBrowser) {
      solidifyDomSurfaces(document.body);
    }

    // 5. Setup dynamic app launch event listener
    window.addEventListener(ShellEvent.LaunchApp, (evt: Event) => {
      const customEvt = evt as CustomAppLaunchEvent;
      const appId = customEvt.detail?.appId;
      const app = APPS.find(a => a.id === appId);
      if (app) {
        app.launch(this.wm, customEvt.detail?.args);
      }
    });

    // 6. Theme change listener to re-render dynamic components if needed
    window.addEventListener(ShellEvent.ThemeChange, () => {
      this.taskbar.renderStartMenu(APPS, this.wm);
    });

    window.APPS = APPS;

    // 7. Apply optional theme and initial app URL parameters if present
    let requestedAppId: string | null = null;
    if (typeof window !== 'undefined' && window.location) {
      try {
        const params = new URLSearchParams(window.location.search);
        const themeParam = params.get('theme') || '';
        const normalizedParam = themeParam ? normalizeThemeChromeId(themeParam) : null;
        if (normalizedParam) {
          THEME_MANAGER.setTheme(normalizedParam);
        }
        const rawApp = (params.get('app') || '').trim().toLowerCase();
        if (rawApp) {
          requestedAppId = rawApp.startsWith('app-') ? rawApp : `app-${rawApp}`;
        }
      } catch (err) {
        console.warn('Shell URL parameter parse skipped:', err);
      }
    }

    // 8. Ensure initial windows are active
    if (
      !this.wm.getWindow(AppId.Browser) &&
      !document.getElementById(AppId.Browser) &&
      !document.getElementById(`window-${AppId.Browser}`) &&
      !document.getElementById(`win-${AppId.Browser}`)
    ) {
      APPS[0].launch(this.wm);
    }
    if (requestedAppId && requestedAppId !== AppId.Browser) {
      const requestedApp = APPS.find(a => a.id === requestedAppId);
      if (requestedApp) {
        requestedApp.launch(this.wm);
      }
    }

    // 9. Install responsive phone/tablet/desktop layout, auto-IME focus bridge, and wheel scroll
    installResponsiveShellController(this.wm);

    // 10. Pre-warm Servo's ImageCache for core Explorer/Taskbar SVGs & Cobalt sidebar PNGs
    if (
      typeof document !== 'undefined' &&
      document.body &&
      typeof window !== 'undefined' &&
      typeof window.setTimeout === 'function' &&
      !document.getElementById('hros-svg-preload-bin')
    ) {
      window.setTimeout(() => {
        if (!document.body || document.getElementById('hros-svg-preload-bin')) return;
        const bin = document.createElement('div');
        bin.id = 'hros-svg-preload-bin';
        bin.setAttribute('aria-hidden', 'true');
        bin.style.cssText =
          'position:fixed;left:-4000px;top:-4000px;width:48px;height:48px;overflow:hidden;opacity:0;pointer-events:none;';
        const warmColors = ['#7ba2e7', '#d6dff7', '#c6d3f7', '#ece9d8', '#ffffff', '#316ac5', '#e4e0d8'];
        const colorChips = warmColors
          .map(hex => `<span style="display:inline-block;width:2px;height:2px;background-color:${hex};"></span>`)
          .join('');
        const warmIcons = [
          SVG_ICONS.xpFolder,
          SVG_ICONS.xpFileHtml,
          SVG_ICONS.xpFont,
          SVG_ICONS.xpFileWasm,
          SVG_ICONS.xpFileCode,
          SVG_ICONS.xpRecentDocs,
          SVG_ICONS.xpTbUp,
          SVG_ICONS.xpTbFolders,
          SVG_ICONS.xpTbViews,
          SVG_ICONS.xpTaskSysInfo,
          SVG_ICONS.xpTaskAddRemove,
          SVG_ICONS.xpTaskSettings,
          SVG_ICONS.xpOtherComputer,
          SVG_ICONS.xpSafelyRemove,
          SVG_ICONS.xpDocs,
          SVG_ICONS.xpOtherControl,
          VS6_SVG_ICONS.folderUp,
          VS6_SVG_ICONS.folderPlus,
          VS6_SVG_ICONS.filePlus,
          VS6_SVG_ICONS.trashDel,
          VS6_SVG_ICONS.closeX,
          VS6_SVG_ICONS.closeXWhite,
          VS6_SVG_ICONS.chevronUp,
          VS6_SVG_ICONS.chevronDown,
          VS6_SVG_ICONS.webGlobe,
          VS6_SVG_ICONS.microchip,
          VS6_SVG_ICONS.viewForm,
          VS6_SVG_ICONS.viewCode,
          VS6_SVG_ICONS.autoSpark,
          VS6_SVG_ICONS.addFn,
          VS6_SVG_ICONS.findGlass,
          VS6_SVG_ICONS.rawToggle,
          VS6_SVG_ICONS.renameEdit,
          VS6_SVG_ICONS.starFav,
          scopeSvgMarkup(SVG_ICONS.wasm, SvgCacheScope.Taskbar),
          scopeSvgMarkup(SVG_ICONS.doom, SvgCacheScope.Taskbar),
          scopeSvgMarkup(SVG_ICONS.xpDriveC, SvgCacheScope.Taskbar),
          scopeSvgMarkup(SVG_ICONS.explorer, SvgCacheScope.Taskbar),
        ].join('');
        bin.innerHTML = `${colorChips}${warmIcons}`;
        solidifyDomSurfaces(bin);
        document.body.appendChild(bin);
      }, 120);
    }
  }
}

export function initDesktopShell(): void {
  const shell = new DesktopShell();
  shell.bootstrap();
}

if (
  typeof document !== 'undefined' &&
  typeof window !== 'undefined' &&
  (window.location || document.getElementById('desktop-area'))
) {
  initDesktopShell();
  if (typeof document.addEventListener === 'function') {
    document.addEventListener('DOMContentLoaded', () => {
      if (typeof document.querySelector === 'function' && !document.querySelector('.window-frame')) {
        initDesktopShell();
      }
    });
  }
}
