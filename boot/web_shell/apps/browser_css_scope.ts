/**
 * Spec-accurate CSS lexical scanner, root/body selector rewriter, `--hros-page-rem` unit scaler,
 * and sibling-combinator scope-escape detector for untrusted `<style>` rules inside `#browser-view-surface`.
 */

export const codePointToCssChar = (code: number): string =>
  Number.isFinite(code) && code > 0 && code <= 0x10ffff && (code < 0xd800 || code > 0xdfff)
    ? String.fromCodePoint(code)
    : '\ufffd';

/** Returns the byte/UTF-16 code-unit length of a CSS escape sequence starting at `s[i] === '\\'`. */
export function cssEscapeSeqLen(s: string, i: number): number {
  if (s[i] !== '\\') return 1;
  const m = /^\\(?:\r\n|[0-9a-fA-F]{1,6}(?:\r\n|[ \t\r\n\f])?|[\s\S])/.exec(s.slice(i));
  return m ? m[0].length : 1;
}

export function readCssQuotedToken(
  css: string,
  quoteIdx: number
): { content: string; rawClosed: string; nextIdx: number } {
  const q = css[quoteIdx];
  let i = quoteIdx + 1;
  let content = '';
  while (i < css.length) {
    if (css[i] === '\\' && i + 1 < css.length) {
      if (css[i + 1] === '\r' && css[i + 2] === '\n') {
        i += 3;
        continue;
      }
      if (css[i + 1] === '\r' || css[i + 1] === '\n' || css[i + 1] === '\f') {
        i += 2;
        continue;
      }
      content += css.slice(i, i + 2);
      i += 2;
      continue;
    }
    if (css[i] === '\n' || css[i] === '\r' || css[i] === '\f') {
      return { content, rawClosed: `${css.slice(quoteIdx, i)}${q}`, nextIdx: i };
    }
    if (css[i] === q) {
      return { content, rawClosed: css.slice(quoteIdx, i + 1), nextIdx: i + 1 };
    }
    content += css[i++];
  }
  return { content, rawClosed: `${css.slice(quoteIdx)}${q}`, nextIdx: css.length };
}

export function stripCssCommentsPreservingStrings(rawCss: string): string {
  let out = '';
  let i = 0;
  while (i < rawCss.length) {
    const ch = rawCss[i];
    if (ch === '\\') {
      const st = cssEscapeSeqLen(rawCss, i);
      out += rawCss.slice(i, i + st);
      i += st;
    } else if (ch === '"' || ch === "'") {
      const t = readCssQuotedToken(rawCss, i);
      out += t.rawClosed;
      i = t.nextIdx;
    } else if (ch === '/' && rawCss[i + 1] === '*') {
      const end = rawCss.indexOf('*/', i + 2);
      i = end < 0 ? rawCss.length : end + 2;
      out += ' ';
    } else {
      out += ch;
      i++;
    }
  }
  return out;
}

export const decodeCssEscapes = (rawCss: string): string =>
  rawCss.replace(
    /\\(?:\r\n|[\r\n\f]|([0-9a-fA-F]{1,6})(?:\r\n|[ \t\r\n\f])?|([^\r\n\f0-9a-fA-F]))/g,
    (_m, hex?: string, ch?: string) =>
      hex !== undefined ? codePointToCssChar(parseInt(hex, 16)) : ch ?? ''
  );

export function readCssIdentToken(
  css: string,
  start: number
): { raw: string; decoded: string; endIdx: number } | null {
  let k = start;
  let decoded = '';
  while (k < css.length) {
    const ch = css[k];
    if (ch === '\\' && k + 1 < css.length) {
      if (css[k + 1] === '\r' && css[k + 2] === '\n') {
        k += 3;
        continue;
      }
      if (/[\r\n\f]/.test(css[k + 1])) {
        k += 2;
        continue;
      }
      const hm = /^\\([0-9a-fA-F]{1,6})(?:\r\n|[ \t\r\n\f])?/.exec(css.slice(k));
      if (hm) {
        decoded += codePointToCssChar(parseInt(hm[1], 16));
        k += hm[0].length;
      } else {
        decoded += css[k + 1];
        k += 2;
      }
    } else if (/[a-zA-Z0-9_-]/.test(ch) || css.charCodeAt(k) >= 0x80) {
      decoded += ch;
      k++;
    } else {
      break;
    }
  }
  return k > start && decoded.length > 0 ? { raw: css.slice(start, k), decoded, endIdx: k } : null;
}

export function scanBalancedCssDelimEnd(
  css: string,
  openIdx: number,
  openCh: string,
  closeCh: string
): number {
  let j = openIdx + 1;
  let depth = 1;
  while (j < css.length && depth > 0) {
    const ch = css[j];
    if (ch === '\\') {
      j += css[j + 1] === '\r' && css[j + 2] === '\n' ? 3 : 2;
    } else if (ch === '"' || ch === "'") {
      j = readCssQuotedToken(css, j).nextIdx;
    } else {
      if (ch === openCh) depth++;
      else if (ch === closeCh) depth--;
      j++;
    }
  }
  return j;
}

export function splitCssSelectorsTopLevel(prelude: string): string[] {
  const parts: string[] = [];
  let start = 0;
  let paren = 0;
  let bracket = 0;
  let i = 0;
  while (i < prelude.length) {
    const ch = prelude[i];
    if (ch === '\\') {
      i += cssEscapeSeqLen(prelude, i);
      continue;
    }
    if (ch === '"' || ch === "'") {
      i = readCssQuotedToken(prelude, i).nextIdx;
      continue;
    }
    if (ch === '(') paren++;
    else if (ch === ')' && paren > 0) paren--;
    else if (ch === '[') bracket++;
    else if (ch === ']' && bracket > 0) bracket--;
    else if (ch === ',' && paren === 0 && bracket === 0) {
      parts.push(prelude.slice(start, i));
      start = i + 1;
    }
    i++;
  }
  parts.push(prelude.slice(start));
  return parts;
}

/** Extracts the trailing compound selector using quote-, bracket-, paren-, and escape-aware scanning. */
function extractTrailingCssCompound(rawSel: string): string {
  const clean = stripCssCommentsPreservingStrings(rawSel).trim();
  let cur = '';
  let i = 0;
  while (i < clean.length) {
    const ch = clean[i];
    if (ch === '\\') {
      const st = cssEscapeSeqLen(clean, i);
      cur += clean.slice(i, i + st);
      i += st;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const tok = readCssQuotedToken(clean, i);
      cur += tok.rawClosed;
      i = tok.nextIdx;
      continue;
    }
    if (ch === '[') {
      const end = scanBalancedCssDelimEnd(clean, i, '[', ']');
      cur += clean.slice(i, end);
      i = end;
      continue;
    }
    if (ch === '(') {
      const end = scanBalancedCssDelimEnd(clean, i, '(', ')');
      cur += clean.slice(i, end);
      i = end;
      continue;
    }
    if (ch === '+' || ch === '~' || ch === '>' || /\s/.test(ch)) {
      let k = i + 1;
      while (k < clean.length && /\s/.test(clean[k])) k++;
      if (/\s/.test(ch) && (clean[k] === '+' || clean[k] === '~' || clean[k] === '>')) {
        k++;
        while (k < clean.length && /\s/.test(clean[k])) k++;
      }
      if (k < clean.length) cur = '';
      i = k;
      continue;
    }
    cur += ch;
    i++;
  }
  return cur.trim();
}

/** Returns `true` when a raw `[...]` attribute selector can match `scopeRoot` ID or `.browser-page-{body,html}`. */
function attrSelectorTargetsRootOrBody(rawBracket: string, scopeRoot: string): boolean {
  const inner = rawBracket.replace(/^\[/, '').replace(/\]$/, '').trim();
  if (!inner) return false;
  let i = 0;
  let rawName = '';
  while (i < inner.length) {
    const ch = inner[i];
    if (ch === '\\') {
      const st = cssEscapeSeqLen(inner, i);
      rawName += inner.slice(i, i + st);
      i += st;
      continue;
    }
    if (/\s/.test(ch) || ch === '=' || ('~|^$*'.includes(ch) && inner[i + 1] === '=')) break;
    rawName += ch;
    i++;
  }
  const pipeIdx = rawName.lastIndexOf('|');
  const attrName = decodeCssEscapes(pipeIdx >= 0 ? rawName.slice(pipeIdx + 1) : rawName)
    .trim()
    .toLowerCase();
  if (attrName !== 'id' && attrName !== 'class') return false;

  while (i < inner.length && /\s/.test(inner[i])) i++;
  if (i >= inner.length) return false;
  let op = '';
  if (inner[i] === '=') {
    op = '=';
    i += 1;
  } else if ('~|^$*'.includes(inner[i]) && inner[i + 1] === '=') {
    op = inner.slice(i, i + 2);
    i += 2;
  } else {
    return false;
  }
  while (i < inner.length && /\s/.test(inner[i])) i++;
  if (i >= inner.length) return false;

  let rawVal = '';
  if (inner[i] === '"' || inner[i] === "'") {
    rawVal = readCssQuotedToken(inner, i).content;
  } else {
    while (i < inner.length && !/\s/.test(inner[i])) {
      if (inner[i] === '\\') {
        const st = cssEscapeSeqLen(inner, i);
        rawVal += inner.slice(i, i + st);
        i += st;
      } else {
        rawVal += inner[i++];
      }
    }
  }
  const val = decodeCssEscapes(rawVal).trim().toLowerCase();
  if (!val) return false;
  const targets =
    attrName === 'id'
      ? [scopeRoot.replace(/^#/, '').toLowerCase()]
      : ['browser-page-body', 'browser-page-html'];
  return targets.some(target => {
    if (op === '=' || op === '~=') return val === target;
    if (op === '|=') return val === target || target.startsWith(`${val}-`);
    if (op === '^=') return target.startsWith(val);
    if (op === '$=') return target.endsWith(val);
    if (op === '*=') return target.includes(val);
    return false;
  });
}

/** Extracts the selector list after an `of` keyword (with arbitrary CSS escapes) in `:nth-(last-)?child(...)`. */
function extractNthChildOfSelectorList(rawInner: string): string | null {
  const clean = stripCssCommentsPreservingStrings(rawInner);
  let i = 0;
  while (i < clean.length) {
    const ch = clean[i];
    if (ch === '"' || ch === "'") {
      i = readCssQuotedToken(clean, i).nextIdx;
      continue;
    }
    if (ch === '[') {
      i = scanBalancedCssDelimEnd(clean, i, '[', ']');
      continue;
    }
    if (ch === '(') {
      i = scanBalancedCssDelimEnd(clean, i, '(', ')');
      continue;
    }
    if (ch === '\\' || /[a-zA-Z_-]/.test(ch)) {
      let rawTok = '';
      while (i < clean.length) {
        if (clean[i] === '\\') {
          const st = cssEscapeSeqLen(clean, i);
          rawTok += clean.slice(i, i + st);
          i += st;
        } else if (/[a-zA-Z0-9_-]/.test(clean[i])) {
          rawTok += clean[i++];
        } else {
          break;
        }
      }
      if (decodeCssEscapes(rawTok).toLowerCase() === 'of') {
        const rest = clean.slice(i).trim();
        return rest.length > 0 ? rest : null;
      }
      continue;
    }
    i++;
  }
  return null;
}

/**
 * Returns `true` when `rawCompound` (scanned BEFORE decoding CSS escapes so `.\22 ` cannot inject
 * synthetic quotes into paren/bracket matching) can match `html`, `body`, `:root`, `scopeRoot`,
 * `.browser-page-html`, or `.browser-page-body` directly or via `[id...]`/`[class...]`/`:is()`.
 */
export function compoundTargetsRootOrBody(rawCompound: string, scopeRoot: string): boolean {
  const s = stripCssCommentsPreservingStrings(rawCompound).trim();
  if (!s) return false;
  let rawHead = '';
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    if (ch === '\\') {
      const st = cssEscapeSeqLen(s, i);
      rawHead += s.slice(i, i + st);
      i += st;
      continue;
    }
    if (ch === '"' || ch === "'") {
      i = readCssQuotedToken(s, i).nextIdx;
      continue;
    }
    if (ch === '[') {
      const end = scanBalancedCssDelimEnd(s, i, '[', ']');
      if (attrSelectorTargetsRootOrBody(s.slice(i, end), scopeRoot)) return true;
      i = end;
      continue;
    }
    if (ch === '(') {
      const end = scanBalancedCssDelimEnd(s, i, '(', ')');
      const inner = s.slice(i + 1, s[end - 1] === ')' ? end - 1 : end);
      const pseudoTail = decodeCssEscapes(rawHead).toLowerCase();
      if (/:(?:is|where|matches|-webkit-any|-moz-any)$/.test(pseudoTail)) {
        for (const branch of splitCssSelectorsTopLevel(inner)) {
          const tail = extractTrailingCssCompound(branch);
          if (tail && compoundTargetsRootOrBody(tail, scopeRoot)) return true;
        }
      } else if (/:nth-(?:last-)?child$/.test(pseudoTail)) {
        const ofSelList = extractNthChildOfSelectorList(inner);
        if (ofSelList !== null) {
          for (const branch of splitCssSelectorsTopLevel(ofSelList)) {
            const tail = extractTrailingCssCompound(branch);
            if (tail && compoundTargetsRootOrBody(tail, scopeRoot)) return true;
          }
        }
      }
      i = end;
      continue;
    }
    rawHead += ch;
    i++;
  }
  const head = decodeCssEscapes(rawHead).trim();
  const escRoot = scopeRoot.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return (
    /^(?:html|body)(?=$|[:.#])/i.test(head) ||
    /(?:^|[^:]):root(?=$|[^a-zA-Z0-9_-])/i.test(head) ||
    new RegExp(`(?:${escRoot}|\\.browser-page-(?:body|html))(?=$|[^a-zA-Z0-9_-])`, 'i').test(head)
  );
}

/**
 * Returns `true` when `sel` (top-level or inside `:is()`/`:where()`/`:not()`/`:has()` functional
 * pseudo-classes) applies a sibling combinator (`+` or `~`) to `scopeRoot`, `html`, `:root`,
 * `body`, `.browser-page-html`, or `.browser-page-body`.
 */
export function hasRootSiblingEscape(sel: string, scopeRoot: string): boolean {
  const clean = stripCssCommentsPreservingStrings(sel);
  let cur = '';
  let i = 0;
  while (i < clean.length) {
    const ch = clean[i];
    if (ch === '\\') {
      const st = cssEscapeSeqLen(clean, i);
      cur += clean.slice(i, i + st);
      i += st;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const tok = readCssQuotedToken(clean, i);
      cur += tok.rawClosed;
      i = tok.nextIdx;
      continue;
    }
    if (ch === '[') {
      const end = scanBalancedCssDelimEnd(clean, i, '[', ']');
      cur += clean.slice(i, end);
      i = end;
      continue;
    }
    if (ch === '(') {
      const end = scanBalancedCssDelimEnd(clean, i, '(', ')');
      const inner = clean.slice(i + 1, clean[end - 1] === ')' ? end - 1 : end);
      for (const branch of splitCssSelectorsTopLevel(inner)) {
        if (hasRootSiblingEscape(branch, scopeRoot)) return true;
      }
      cur += clean.slice(i, end);
      i = end;
      continue;
    }
    if (ch === '+' || ch === '~' || ch === '>' || /\s/.test(ch)) {
      let comb = ch;
      let k = i + 1;
      while (k < clean.length && /\s/.test(clean[k])) k++;
      if (/\s/.test(comb) && (clean[k] === '+' || clean[k] === '~' || clean[k] === '>')) {
        comb = clean[k++];
        while (k < clean.length && /\s/.test(clean[k])) k++;
      }
      if ((comb === '+' || comb === '~') && compoundTargetsRootOrBody(cur, scopeRoot)) return true;
      cur = '';
      i = k;
      continue;
    }
    cur += ch;
    i++;
  }
  return false;
}

/**
 * Rewrites standalone `body` type selectors anywhere inside a complex selector (e.g.
 * `.client-nojs body.skin-vector-2022 .foo` -> `.client-nojs .browser-page-body.skin-vector-2022 .foo`)
 * while leaving classes, IDs, attributes, strings, and pseudo-names untouched.
 */
export function rewriteBodyTypeSelectorsInSelector(sel: string): string {
  let out = '';
  let i = 0;
  while (i < sel.length) {
    const ch = sel[i];
    if (ch === '\\') {
      const st = cssEscapeSeqLen(sel, i);
      out += sel.slice(i, i + st);
      i += st;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const tok = readCssQuotedToken(sel, i);
      out += tok.rawClosed;
      i = tok.nextIdx;
      continue;
    }
    if (ch === '[') {
      const end = scanBalancedCssDelimEnd(sel, i, '[', ']');
      out += sel.slice(i, end);
      i = end;
      continue;
    }
    if (ch === '(') {
      const end = scanBalancedCssDelimEnd(sel, i, '(', ')');
      const inner = sel.slice(i + 1, sel[end - 1] === ')' ? end - 1 : end);
      const close = sel[end - 1] === ')' ? ')' : '';
      const prevLower = out.toLowerCase();
      if (/:(?:is|where|not|has|matches|-webkit-any|-moz-any)$/.test(prevLower)) {
        out += `(${rewriteBodyTypeSelectorsInSelector(inner)}${close}`;
      } else {
        out += sel.slice(i, end);
      }
      i = end;
      continue;
    }
    if ((ch === '.' || ch === '#' || ch === ':') && i + 1 < sel.length) {
      out += ch;
      i++;
      if (sel[i] === ':') {
        out += ':';
        i++;
      }
      const idTok = readCssIdentToken(sel, i);
      if (idTok) {
        out += idTok.raw;
        i = idTok.endIdx;
      }
      continue;
    }
    if (/[a-zA-Z_-]/.test(ch)) {
      const prev = i > 0 ? sel[i - 1] : '';
      const idTok = readCssIdentToken(sel, i);
      if (idTok) {
        const next = idTok.endIdx < sel.length ? sel[idTok.endIdx] : '';
        const atCompoundStart = !prev || /[\s>+~,(|]/.test(prev);
        const validAfterType = !next || /[\s>+~,.:[#)]/.test(next);
        if (atCompoundStart && validAfterType && idTok.decoded.toLowerCase() === 'body') {
          out += '.browser-page-body';
        } else {
          out += idTok.raw;
        }
        i = idTok.endIdx;
        continue;
      }
    }
    out += ch;
    i++;
  }
  return out;
}

function parseRootFontSizePx(decls: string): string | null {
  const re = /(?:^|[;\s])font-size\s*:\s*([^;!}]+)/gi;
  let lastPx: string | null = null;
  let m: RegExpExecArray | null;
  while ((m = re.exec(decls)) !== null) {
    const val = m[1].trim().toLowerCase();
    const pct = /^(\d+(?:\.\d+)?)%$/.exec(val);
    if (pct) {
      lastPx = `${Number(((parseFloat(pct[1]) / 100) * 16).toFixed(4))}px`;
      continue;
    }
    const px = /^(\d+(?:\.\d+)?)px$/.exec(val);
    if (px) {
      lastPx = `${Number(parseFloat(px[1]).toFixed(4))}px`;
      continue;
    }
    const em = /^(\d+(?:\.\d+)?)r?em$/.exec(val);
    if (em) {
      lastPx = `${Number((parseFloat(em[1]) * 16).toFixed(4))}px`;
    }
  }
  return lastPx;
}

/**
 * Scales `<num>rem` units in declaration values against `var(--hros-page-rem, 16px)` and, when a
 * rule targets the page root (`html` / `:root`) and sets `font-size`, syncs `--hros-page-rem` so
 * pages like `rust-lang.org` (`html { font-size: 62.5% / 75% }`) render at exact root scale.
 */
export function scaleScopedRuleRemUnits(
  decls: string,
  targetsRootElement: boolean
): string {
  const rootRemPx = targetsRootElement ? parseRootFontSizePx(decls) : null;
  if (!/rem\b/i.test(decls) && rootRemPx === null) return decls;
  let out = '';
  let inValue = false;
  let i = 0;
  while (i < decls.length) {
    const ch = decls[i];
    if (ch === '\\') {
      const st = cssEscapeSeqLen(decls, i);
      out += decls.slice(i, i + st);
      i += st;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const tok = readCssQuotedToken(decls, i);
      out += tok.rawClosed;
      i = tok.nextIdx;
      continue;
    }
    if (ch === ':') {
      inValue = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === ';') {
      inValue = false;
      out += ch;
      i++;
      continue;
    }
    if (inValue && /[a-zA-Z_-]/.test(ch)) {
      const idTok = readCssIdentToken(decls, i);
      if (idTok) {
        const lower = idTok.decoded.toLowerCase();
        if ((lower === 'url' || lower === 'src') && decls[idTok.endIdx] === '(') {
          const end = scanBalancedCssDelimEnd(decls, idTok.endIdx, '(', ')');
          out += decls.slice(i, end);
          i = end;
          continue;
        }
        out += idTok.raw;
        i = idTok.endIdx;
        continue;
      }
    }
    if (inValue && (/[0-9.]/.test(ch) || ((ch === '+' || ch === '-') && /[0-9.]/.test(decls[i + 1] || '')))) {
      const prev = i > 0 ? decls[i - 1] : '';
      if (!/[a-zA-Z0-9_.-]/.test(prev)) {
        const nm = /^([+-]?(?:\d+(?:\.\d+)?|\.\d+))rem(?![a-zA-Z0-9_-])/i.exec(decls.slice(i));
        if (nm) {
          const num = parseFloat(nm[1]);
          out += num === 0 ? '0px' : `calc(${nm[1]} * var(--hros-page-rem, 16px))`;
          i += nm[0].length;
          continue;
        }
      }
    }
    out += ch;
    i++;
  }
  if (rootRemPx !== null) {
    const trimmed = out.trimEnd();
    out = `${trimmed}${trimmed.endsWith(';') ? '' : ';'} --hros-page-rem: ${rootRemPx};`;
  }
  return out;
}
